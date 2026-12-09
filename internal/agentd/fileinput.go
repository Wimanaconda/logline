// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/Wimanaconda/logline/internal/agent"
)

// fileScanEvery is how often the file input looks for new and rotated
// files (a variable for the tests).
var fileScanEvery = 10 * time.Second

// How the file input paces itself.
const (
	filePollMin      = 250 * time.Millisecond
	filePollMax      = 2 * time.Second
	fileChunk        = 64 << 10         // read at a time
	filePassBytes    = 256 << 10        // per file per pass, so one busy file cannot starve the others
	filePartialAfter = 5 * time.Second  // a last line with no newline is sent after this long
	fileGoneKeep     = 8                // rotated files kept open per input until read
	fileGoneMax      = 24 * time.Hour   // and for at most this long
	fileGoneIdle     = 30 * time.Second // a rotated file is closed this long after its last read
	fingerprintBytes = 64
	binaryProbe      = 4 << 10
	multilineIdle    = 2 * time.Second
	multilineLines   = 500
)

// filePos is a file's acknowledged position.
type filePos struct {
	Offset int64  `json:"o"`
	Path   string `json:"p"`
	FP     string `json:"fp,omitempty"` // a hash of the first bytes, to tell a new file on a reused inode
	Seen   int64  `json:"seen"`         // unix seconds it was last read, to forget files gone long ago
}

// env is what every input is given.
type env struct {
	log interface {
		Warn(string, ...any)
		Info(string, ...any)
	}
	pipe     *Pipeline
	gov      *Governor
	state    *State
	settings agent.Settings
}

// fileInput tails the files its globs match (D118-6 for its limits).
type fileInput struct {
	spec  agent.Input
	env   *env
	multi *regexp.Regexp

	mu      sync.Mutex
	files   map[string]*tailFile // by file key
	skipped map[string]string    // file key -> why it is not read
	acked   map[string]int64
	note    atomic.Value // string
	state   atomic.Value // string
	// unreadable is set when the last scan matched files and could open
	// none of them: the input reports itself failed (D310-4).
	unreadable atomic.Bool

	events, bytes, dropped atomic.Int64

	// What the scan in progress could and could not open (scan's
	// goroutine alone).
	openFails, opened int
}

// tailFile is one open file.
type tailFile struct {
	key     string
	path    string
	f       *os.File
	readOff int64  // read up to here
	buf     []byte // a partial line, starting at bufOff
	bufOff  int64
	skip    bool  // dropping the rest of an over-long line
	utf16   int   // 0 none, 1 little-endian, 2 big-endian, 3 Latin-1 (decodeLine's mode)
	head    int64 // the byte-order mark's bytes, skipped
	fp      string
	last    time.Time // the last time bytes were read
	gone    bool      // no longer at a path the globs match
	goneAt  time.Time
	agg     *aggregate
	seen    atomic.Int64 // the size at the last pass, for Status
}

// aggregate is a multiline event being put together.
type aggregate struct {
	lines [][]byte
	size  int
	end   int64 // the offset after its last line
	at    time.Time
}

func newFileInput(spec agent.Input, e *env) (*fileInput, error) {
	in := &fileInput{spec: spec, env: e, files: map[string]*tailFile{}, skipped: map[string]string{}, acked: map[string]int64{}}
	if spec.Multiline != "" {
		re, err := regexp.Compile(spec.Multiline)
		if err != nil {
			return nil, err
		}
		in.multi = re
	}
	in.note.Store("")
	in.state.Store("starting")
	return in, nil
}

func (in *fileInput) setNote(format string, args ...any) {
	n := fmt.Sprintf(format, args...)
	if old, _ := in.note.Load().(string); old != n {
		in.env.log.Warn(n, "input", in.spec.ID)
	}
	in.note.Store(n)
}

// Run tails until ctx ends.
func (in *fileInput) Run(ctx context.Context) error {
	defer in.closeAll()
	first := true
	lastScan := time.Time{}
	poll := filePollMin
	for {
		if time.Since(lastScan) >= fileScanEvery {
			in.scan(first)
			first = false
			lastScan = time.Now()
		}
		in.state.Store("reading")
		read, err := in.pass(ctx)
		if err != nil {
			return err
		}
		if read > 0 {
			poll = filePollMin
		} else {
			in.state.Store("waiting")
			poll *= 2
			if poll > filePollMax {
				poll = filePollMax
			}
		}
		if err := in.flushIdle(ctx); err != nil {
			return err
		}
		t := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// scan matches the globs, opens new files, follows renamed ones and marks
// the ones gone.
func (in *fileInput) scan(first bool) {
	present := map[string]string{} // key -> path
	cut := false
	in.openFails, in.opened = 0, 0
	for _, pattern := range in.spec.Paths {
		paths, c := expandGlob(pattern)
		cut = cut || c
		for _, p := range paths {
			if excluded(p, in.spec.Exclude) {
				continue
			}
			key, fi, err := fileKey(p)
			if err != nil {
				continue
			}
			if _, dup := present[key]; dup {
				continue
			}
			present[key] = p
			in.consider(key, p, fi, first)
		}
	}
	if cut {
		in.setNote("a path pattern matches more than the agent walks (%d files, %d levels); narrow it", globMaxMatches, globMaxDepth)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.unreadable.Store(in.openFails > 0 && in.opened == 0 && len(in.files) == 0)
	now := time.Now()
	var gone []*tailFile
	for key, tf := range in.files {
		if p, ok := present[key]; ok {
			tf.path, tf.gone = p, false
			continue
		}
		if !tf.gone {
			tf.gone, tf.goneAt = true, now
		}
		gone = append(gone, tf)
	}
	// Rotated files are kept until read, within caps; past them the
	// unread tail is given up, and said.
	sort.Slice(gone, func(i, j int) bool { return gone[i].goneAt.Before(gone[j].goneAt) })
	for i, tf := range gone {
		size := tf.size()
		done := tf.readOff >= size && in.acked[tf.key] >= tf.readOff && now.Sub(tf.last) > fileGoneIdle
		over := len(gone)-i > fileGoneKeep || now.Sub(tf.goneAt) > fileGoneMax
		if done || over {
			if !done && size > tf.readOff {
				in.dropped.Add(1)
				in.setNote("gave up %d unread bytes of %s, rotated away %s ago", size-tf.readOff, tf.path, now.Sub(tf.goneAt).Round(time.Second))
			}
			tf.f.Close()
			delete(in.files, tf.key)
			if done {
				in.env.state.DropPosition(in.spec.ID, tf.key)
			}
		}
	}
	// Forget skipped files that are gone, and the positions of files
	// not seen for a week.
	for key := range in.skipped {
		if _, ok := present[key]; !ok {
			delete(in.skipped, key)
		}
	}
	for key, raw := range in.env.state.Positions(in.spec.ID) {
		if _, ok := present[key]; ok {
			continue
		}
		if _, ok := in.files[key]; ok {
			continue
		}
		var p filePos
		if json.Unmarshal(raw, &p) == nil && now.Unix()-p.Seen > 7*24*3600 {
			in.env.state.DropPosition(in.spec.ID, key)
		}
	}
}

// consider opens a file the scan found, unless it is open, skipped, too
// old, or over the open-file budget.
func (in *fileInput) consider(key, path string, fi os.FileInfo, first bool) {
	in.mu.Lock()
	_, open := in.files[key]
	_, skip := in.skipped[key]
	n := len(in.files)
	in.mu.Unlock()
	if open {
		in.opened++
	}
	if open || skip {
		return
	}
	var pos filePos
	known := in.env.state.Position(in.spec.ID, key, &pos)
	if !known && in.spec.IgnoreOlder > 0 && time.Since(fi.ModTime()) > time.Duration(in.spec.IgnoreOlder)*time.Hour {
		return
	}
	if n >= in.env.settings.MaxOpenFiles {
		in.setNote("more files than the open-file budget (%d); the others wait", in.env.settings.MaxOpenFiles)
		return
	}
	f, err := openShared(path)
	if err != nil {
		in.openFails++
		in.setNote("cannot open %s: %v", path, err)
		return
	}
	in.opened++
	tf := &tailFile{key: key, path: path, f: f, last: time.Now()}
	head := make([]byte, binaryProbe)
	hn, _ := f.ReadAt(head, 0) // best effort: a short or failed read is a file too small to probe
	head = head[:hn]
	leBOM, beBOM := bytes.HasPrefix(head, []byte{0xFF, 0xFE}), bytes.HasPrefix(head, []byte{0xFE, 0xFF})
	switch in.spec.Encoding {
	case agent.EncodingUTF16LE:
		tf.utf16 = 1
		if leBOM {
			tf.head = 2
		}
	case agent.EncodingUTF16BE:
		tf.utf16 = 2
		if beBOM {
			tf.head = 2
		}
	case agent.EncodingLatin1:
		tf.utf16 = 3
	case agent.EncodingUTF8:
		if bytes.HasPrefix(head, []byte{0xEF, 0xBB, 0xBF}) {
			tf.head = 3
		}
	default:
		if leBOM {
			tf.utf16, tf.head = 1, 2
		} else if beBOM {
			tf.utf16, tf.head = 2, 2
		}
	}
	if (tf.utf16 == 0 || tf.utf16 == 3) && bytes.IndexByte(head, 0) >= 0 {
		f.Close()
		in.mu.Lock()
		in.skipped[key] = "binary"
		in.mu.Unlock()
		in.setNote("%s is skipped: it has NUL bytes, so it is not a text log", path)
		return
	}
	if len(head) >= fingerprintBytes {
		sum := sha256.Sum256(head[:fingerprintBytes])
		tf.fp = hex.EncodeToString(sum[:8])
	}
	size := fi.Size()
	switch {
	case known && (pos.FP == "" || tf.fp == "" || pos.FP == tf.fp) && pos.Offset <= size:
		tf.readOff = pos.Offset // where the engine last acknowledged
	case known && pos.Offset > size && (pos.FP == "" || pos.FP == tf.fp):
		tf.readOff = 0 // truncated while the agent was away
	case first && in.spec.StartAt != "beginning":
		tf.readOff = size // present at start: from the end, as configured
	default:
		tf.readOff = 0 // a file that appeared while running: all of it
	}
	if tf.readOff < tf.head {
		tf.readOff = tf.head // past the byte-order mark
	}
	tf.bufOff = tf.readOff
	in.mu.Lock()
	in.files[key] = tf
	in.acked[key] = tf.readOff
	in.mu.Unlock()
	if !known {
		// Where reading starts is the file's first acknowledged
		// position: a restart before anything is sent goes on from
		// here, not from the end the file has grown to by then.
		in.env.state.SetPosition(in.spec.ID, key, filePos{Offset: tf.readOff, Path: path, FP: tf.fp, Seen: time.Now().Unix()})
	}
}

func (tf *tailFile) size() int64 {
	st, err := tf.f.Stat()
	if err != nil {
		return tf.readOff
	}
	return st.Size()
}

// pass reads what is new in every open file, up to filePassBytes each.
func (in *fileInput) pass(ctx context.Context) (int64, error) {
	in.mu.Lock()
	files := make([]*tailFile, 0, len(in.files))
	for _, tf := range in.files {
		files = append(files, tf)
	}
	in.mu.Unlock()
	sort.Slice(files, func(i, j int) bool { return files[i].key < files[j].key })
	var total int64
	chunk := make([]byte, fileChunk)
	for _, tf := range files {
		size := tf.size()
		tf.seen.Store(size)
		if size < tf.readOff {
			// Truncated in place (copytruncate): start over.
			in.setNote("%s was truncated; reading it from the start", tf.path)
			tf.readOff, tf.buf, tf.bufOff, tf.skip, tf.agg = tf.head, nil, tf.head, false, nil
		}
		var thisFile int64
		for tf.readOff < size && thisFile < filePassBytes {
			n, err := tf.f.ReadAt(chunk, tf.readOff)
			if n > 0 {
				tf.readOff += int64(n)
				tf.last = time.Now()
				thisFile += int64(n)
				if err := in.consume(ctx, tf, chunk[:n]); err != nil {
					return total + thisFile, err
				}
			}
			if err != nil && !errors.Is(err, io.EOF) {
				in.setNote("reading %s: %v", tf.path, err)
				break
			}
			if n == 0 {
				break
			}
			if err := in.env.gov.Pace(ctx); err != nil {
				return total + thisFile, err
			}
		}
		total += thisFile
	}
	return total, nil
}

// consume splits a chunk into lines and emits them.
func (in *fileInput) consume(ctx context.Context, tf *tailFile, chunk []byte) error {
	tf.buf = append(tf.buf, chunk...)
	nl := []byte{'\n'}
	width := 1
	switch tf.utf16 {
	case 1:
		nl, width = []byte{'\n', 0}, 2
	case 2:
		nl, width = []byte{0, '\n'}, 2
	}
	maxLine := in.env.settings.MaxLineBytes * width
	for {
		i := indexAligned(tf.buf, nl, width)
		if i < 0 {
			break
		}
		line := tf.buf[:i]
		end := tf.bufOff + int64(i+len(nl))
		tf.buf = tf.buf[i+len(nl):]
		tf.bufOff = end
		if tf.skip {
			tf.skip = false
			continue
		}
		cut := len(line) > maxLine
		if cut {
			line = line[:maxLine]
		}
		if err := in.line(ctx, tf, decodeLine(line, tf.utf16), end, cut); err != nil {
			return err
		}
	}
	if len(tf.buf) > maxLine {
		// No newline within the budget: send what fits, marked, and drop
		// the rest of the line.
		cut := tf.buf[:maxLine]
		end := tf.bufOff + int64(len(tf.buf))
		tf.buf, tf.bufOff = nil, end
		if !tf.skip {
			tf.skip = true
			if err := in.line(ctx, tf, decodeLine(cut, tf.utf16), end, true); err != nil {
				return err
			}
		}
	}
	// Keep the partial line's buffer from holding a large array.
	if cap(tf.buf) > 4*fileChunk && len(tf.buf) < fileChunk {
		tf.buf = append([]byte(nil), tf.buf...)
	}
	return nil
}

// indexAligned finds sep in b at a multiple of width.
func indexAligned(b, sep []byte, width int) int {
	off := 0
	for {
		i := bytes.Index(b[off:], sep)
		if i < 0 {
			return -1
		}
		if (off+i)%width == 0 {
			return off + i
		}
		off += i + 1
	}
}

// decodeLine turns a line's bytes into UTF-8 text, without its carriage
// return, with invalid bytes replaced.
func decodeLine(b []byte, mode int) string {
	if mode == 3 {
		// Latin-1: each byte is the code point of the same number.
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return strings.TrimSuffix(string(r), "")
	}
	if mode != 0 {
		u := make([]uint16, len(b)/2)
		for i := range u {
			if mode == 1 {
				u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
			} else {
				u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
			}
		}
		s := string(utf16.Decode(u))
		return strings.TrimSuffix(s, "\r")
	}
	b = bytes.TrimSuffix(b, []byte{'\r'})
	return strings.ToValidUTF8(string(b), "�")
}

// line is one complete line: sent alone, or added to the multiline event.
func (in *fileInput) line(ctx context.Context, tf *tailFile, text string, end int64, truncated bool) error {
	if in.multi == nil {
		return in.emit(ctx, tf, text, end, truncated)
	}
	starts := in.multi.MatchString(text)
	if tf.agg != nil && (starts || len(tf.agg.lines) >= multilineLines || tf.agg.size+len(text) > agent.MaxEventBytes) {
		if err := in.flushAgg(ctx, tf); err != nil {
			return err
		}
	}
	if tf.agg == nil {
		tf.agg = &aggregate{}
	}
	tf.agg.lines = append(tf.agg.lines, []byte(text))
	tf.agg.size += len(text) + 1
	tf.agg.end = end
	tf.agg.at = time.Now()
	return nil
}

func (in *fileInput) flushAgg(ctx context.Context, tf *tailFile) error {
	a := tf.agg
	tf.agg = nil
	if a == nil || len(a.lines) == 0 {
		return nil
	}
	return in.emit(ctx, tf, string(bytes.Join(a.lines, []byte{'\n'})), a.end, false)
}

// flushIdle sends multiline events no line has joined for a while, and a
// last line with no newline once the file has stopped growing.
func (in *fileInput) flushIdle(ctx context.Context) error {
	in.mu.Lock()
	files := make([]*tailFile, 0, len(in.files))
	for _, tf := range in.files {
		files = append(files, tf)
	}
	in.mu.Unlock()
	now := time.Now()
	for _, tf := range files {
		if tf.agg != nil && now.Sub(tf.agg.at) > multilineIdle {
			if err := in.flushAgg(ctx, tf); err != nil {
				return err
			}
		}
		if len(tf.buf) > 0 && !tf.skip && now.Sub(tf.last) > filePartialAfter {
			text := decodeLine(tf.buf, tf.utf16)
			end := tf.bufOff + int64(len(tf.buf))
			tf.buf, tf.bufOff = nil, end
			if err := in.line(ctx, tf, text, end, false); err != nil {
				return err
			}
			if err := in.flushAgg(ctx, tf); err != nil {
				return err
			}
		}
	}
	return nil
}

func (in *fileInput) emit(ctx context.Context, tf *tailFile, text string, end int64, truncated bool) error {
	if text == "" {
		// An empty line is not an event; its position moves with the next.
		return nil
	}
	if len(text) > agent.MaxEventBytes {
		text, truncated = text[:agent.MaxEventBytes], true
	}
	src := in.spec.Source
	if src == "" {
		src = tf.path
	}
	ev := agent.Event{Time: float64(time.Now().UnixMilli()) / 1000, Raw: text, Input: in.spec.ID, Source: src, Sourcetype: in.spec.Sourcetype, Index: in.spec.Index}
	if truncated {
		ev.Fields = map[string]string{"truncated": "true"}
	}
	pos := filePos{Offset: end, Path: tf.path, FP: tf.fp, Seen: time.Now().Unix()}
	if err := in.env.pipe.Emit(ctx, item{ev: ev, c: in, source: tf.key, pos: pos}); err != nil {
		return err
	}
	in.events.Add(1)
	in.bytes.Add(int64(len(text)))
	return nil
}

// Commit records a file's acknowledged position.
func (in *fileInput) Commit(source string, pos any) {
	p, ok := pos.(filePos)
	if !ok {
		return
	}
	in.mu.Lock()
	if p.Offset > in.acked[source] {
		in.acked[source] = p.Offset
	}
	in.mu.Unlock()
	in.env.state.SetPosition(in.spec.ID, source, p)
}

func (in *fileInput) closeAll() {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, tf := range in.files {
		tf.f.Close()
	}
	in.files = map[string]*tailFile{}
}

// Status is the input's state for the check-in.
func (in *fileInput) Status() agent.InputStatus {
	in.mu.Lock()
	var lag int64
	for key, tf := range in.files {
		if l := tf.seen.Load() - in.acked[key]; l > 0 {
			lag += l
		}
	}
	n := len(in.files)
	in.mu.Unlock()
	st, _ := in.state.Load().(string)
	note, _ := in.note.Load().(string)
	errText := ""
	if in.unreadable.Load() && n == 0 {
		st, errText = "failed", "cannot open any of the files it matches: "+note
	}
	return agent.InputStatus{ID: in.spec.ID, Type: in.spec.Type, State: st, Error: errText, Sources: n, Events: in.events.Load(), Bytes: in.bytes.Load(),
		LagBytes: lag, Dropped: in.dropped.Load(), Note: note}
}
