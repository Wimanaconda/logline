// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Wimanaconda/logline/internal/agent"
)

// recorder is a Sender that keeps what it was sent; fail, when set, is
// asked first and may refuse a batch.
type recorder struct {
	mu   sync.Mutex
	evs  []agent.Event
	fail func(evs []agent.Event) error
}

func (r *recorder) SendEvents(ctx context.Context, evs []agent.Event) error {
	if r.fail != nil {
		if err := r.fail(evs); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, evs...)
	return nil
}

func (r *recorder) raws() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.evs))
	for i, e := range r.evs {
		out[i] = e.Raw
	}
	return out
}

// waitFor polls until cond holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestMain(m *testing.M) {
	fileScanEvery = 300 * time.Millisecond
	os.Exit(m.Run())
}

// harness runs one file input over a pipeline into a recorder.
type harness struct {
	t      *testing.T
	rec    *recorder
	state  *State
	cancel context.CancelFunc
	done   chan struct{}
	in     *fileInput
}

func startFiles(t *testing.T, stateDir string, spec agent.Input, rec *recorder) *harness {
	t.Helper()
	st, err := OpenState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	gov := NewGovernor(400, 256)
	s := agent.Settings{MaxLineBytes: 64}.WithDefaults()
	pipe := NewPipeline(quiet, rec, gov, s)
	in, err := newFileInput(spec, &env{log: quiet, pipe: pipe, gov: gov, state: st, settings: s})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{t: t, rec: rec, state: st, cancel: cancel, done: make(chan struct{}), in: in}
	go pipe.Run(ctx)
	go func() { defer close(h.done); in.Run(ctx) }()
	return h
}

func (h *harness) stop() {
	h.cancel()
	<-h.done
	if err := h.state.Flush(0, true); err != nil {
		h.t.Fatal(err)
	}
}

func appendFile(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func joined(r *recorder) string { return strings.Join(r.raws(), "|") }

func TestFileInputLines(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	os.MkdirAll(logs, 0o755)
	old := filepath.Join(logs, "old.log")
	appendFile(t, old, "before start\n")
	rec := &recorder{}
	h := startFiles(t, filepath.Join(dir, "state"), agent.Input{ID: "f", Type: agent.InputFile, Paths: []string{filepath.Join(logs, "*.log")}, Sourcetype: "app"}, rec)
	// A file present at start is read from its end; one that appears
	// later from its start.
	time.Sleep(300 * time.Millisecond)
	appendFile(t, old, "one\r\ntwo\n\nthree")
	appendFile(t, filepath.Join(logs, "new.log"), "fresh\n")
	waitFor(t, "lines", func() bool { return len(rec.raws()) >= 4 })
	// The last line, with no newline, goes once the file is quiet.
	waitFor(t, "the partial line", func() bool { return strings.Contains(joined(rec), "three") })
	got := map[string]bool{}
	for _, r := range rec.raws() {
		got[r] = true
	}
	for _, want := range []string{"one", "two", "three", "fresh"} {
		if !got[want] {
			t.Errorf("missing %q in %v", want, rec.raws())
		}
	}
	if got["before start"] || got[""] {
		t.Errorf("unexpected: %v", rec.raws())
	}
	// A line over the budget is cut and marked, the rest of it dropped.
	appendFile(t, old, "\n"+strings.Repeat("x", 200)+"\nafter\n")
	waitFor(t, "the long line", func() bool { return strings.Contains(joined(rec), "after") })
	rec.mu.Lock()
	var long *agent.Event
	for i := range rec.evs {
		if strings.HasPrefix(rec.evs[i].Raw, "xxx") {
			long = &rec.evs[i]
		}
	}
	rec.mu.Unlock()
	if long == nil || len(long.Raw) != 64 || long.Fields["truncated"] != "true" {
		t.Errorf("long line: %+v", long)
	}
	h.stop()
}

func TestFileInputRotationAndRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	appendFile(t, path, "")
	stateDir := filepath.Join(dir, "state")
	rec := &recorder{}
	spec := agent.Input{ID: "f", Type: agent.InputFile, Paths: []string{path}}
	h := startFiles(t, stateDir, spec, rec)
	time.Sleep(300 * time.Millisecond)
	appendFile(t, path, "a1\na2\n")
	waitFor(t, "a2", func() bool { return len(rec.raws()) == 2 })
	// Rotate by rename, and write to both before the agent looks again:
	// the tail of the old one and the new one both arrive.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, path+".1", "a3\n")
	appendFile(t, path, "b1\n")
	waitFor(t, "after rotation", func() bool { return len(rec.raws()) == 4 })
	h.stop()
	if strings.Join(sortedCopy(rec.raws()), "|") != "a1|a2|a3|b1" {
		t.Errorf("after rotation: %v", rec.raws())
	}
	// Written while the agent is stopped: read on restart, nothing twice.
	appendFile(t, path, "b2\nb3\n")
	rec2 := &recorder{}
	h = startFiles(t, stateDir, spec, rec2)
	waitFor(t, "after restart", func() bool { return len(rec2.raws()) == 2 })
	time.Sleep(500 * time.Millisecond)
	h.stop()
	if joined(rec2) != "b2|b3" {
		t.Errorf("after restart: %v", rec2.raws())
	}
	// Truncated in place (copytruncate): read again from the start.
	if err := os.WriteFile(path, []byte("c1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec3 := &recorder{}
	h = startFiles(t, stateDir, spec, rec3)
	waitFor(t, "after truncation", func() bool { return len(rec3.raws()) == 1 })
	h.stop()
	if joined(rec3) != "c1" {
		t.Errorf("after truncation: %v", rec3.raws())
	}
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func TestFileInputNotAckedIsSentAgain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	appendFile(t, path, "")
	stateDir := filepath.Join(dir, "state")
	spec := agent.Input{ID: "f", Type: agent.InputFile, Paths: []string{path}}
	// The engine is down: nothing is acknowledged, so nothing moves.
	down := &recorder{fail: func([]agent.Event) error { return &SendError{Status: 503, Kind: "busy"} }}
	h := startFiles(t, stateDir, spec, down)
	time.Sleep(300 * time.Millisecond)
	appendFile(t, path, "kept1\nkept2\n")
	time.Sleep(1500 * time.Millisecond)
	h.stop()
	rec := &recorder{}
	h = startFiles(t, stateDir, spec, rec)
	waitFor(t, "resent", func() bool { return len(rec.raws()) == 2 })
	h.stop()
	if joined(rec) != "kept1|kept2" {
		t.Errorf("resent: %v", rec.raws())
	}
}

func TestFileInputMultilineUTF16Binary(t *testing.T) {
	dir := t.TempDir()
	rec := &recorder{}
	h := startFiles(t, filepath.Join(dir, "state"), agent.Input{ID: "f", Type: agent.InputFile, Paths: []string{filepath.Join(dir, "*.log")},
		Multiline: `^\d{4}-`, StartAt: "beginning"}, rec)
	appendFile(t, filepath.Join(dir, "trace.log"), "2026-11-10 error\n  at a\n  at b\n2026-11-10 next\n")
	// UTF-16LE with a byte-order mark, as some Windows programs write.
	u := utf16.Encode([]rune("2026-11-10 wide é\r\n"))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	// Each file appears whole, under a name the input does not match and
	// then renamed: the input reads a file's first bytes once, when it
	// opens it, to tell UTF-16 and binary from text, and a scan that
	// caught the file created but not yet written would read it as text.
	for name, data := range map[string][]byte{"wide.log": b, "blob.log": []byte("text\x00binary\n")} {
		part := filepath.Join(dir, name+".part")
		if err := os.WriteFile(part, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(part, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "events", func() bool { return len(rec.raws()) >= 3 })
	time.Sleep(2500 * time.Millisecond) // the multiline idle flush
	h.stop()
	got := sortedCopy(rec.raws())
	want := []string{"2026-11-10 error\n  at a\n  at b", "2026-11-10 next", "2026-11-10 wide é"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}
	if st := h.in.Status(); !strings.Contains(st.Note, "NUL") {
		t.Errorf("the binary file was not noted: %+v", st)
	}
}

// TestFileInputEncodings: an input's encoding reads UTF-16 without a
// byte-order mark and Latin-1.
func TestFileInputEncodings(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) {
		part := filepath.Join(dir, name+".part")
		if err := os.WriteFile(part, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(part, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	le := agent.Input{ID: "le", Type: agent.InputFile, Paths: []string{filepath.Join(dir, "*.u16")}, StartAt: "beginning", Encoding: agent.EncodingUTF16LE}
	lat := agent.Input{ID: "lat", Type: agent.InputFile, Paths: []string{filepath.Join(dir, "*.l1")}, StartAt: "beginning", Encoding: agent.EncodingLatin1}
	r1, r2 := &recorder{}, &recorder{}
	h1 := startFiles(t, filepath.Join(dir, "s1"), le, r1)
	h2 := startFiles(t, filepath.Join(dir, "s2"), lat, r2)
	var b []byte
	for _, c := range utf16.Encode([]rune("no mark é\n")) {
		b = append(b, byte(c), byte(c>>8))
	}
	write("a.u16", b)
	write("b.l1", []byte("caf\xe9 au lait\r\n"))
	waitFor(t, "events", func() bool { return len(r1.raws()) == 1 && len(r2.raws()) == 1 })
	h1.stop()
	h2.stop()
	if got := r1.raws()[0]; got != "no mark é" {
		t.Errorf("utf-16le: %q", got)
	}
	if got := r2.raws()[0]; got != "café au lait" {
		t.Errorf("latin-1: %q", got)
	}
}

func TestGlob(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"a/x.log", "a/b/y.log", "a/b/c/z.log", "a/b/c/z.txt", "a/skip.log"} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("x\n"), 0o644)
	}
	got, cut := expandGlob(filepath.Join(dir, "a", "**", "*.log"))
	var rel []string
	for _, g := range got {
		r, _ := filepath.Rel(dir, g)
		if !excluded(g, []string{"skip.log"}) {
			rel = append(rel, filepath.ToSlash(r))
		}
	}
	if cut || strings.Join(rel, ",") != "a/b/c/z.log,a/b/y.log,a/x.log" {
		t.Errorf("glob: %v %v", rel, cut)
	}
	if runtime.GOOS == "linux" && !forbiddenRoot("/proc/1/fd") {
		t.Error("/proc is not forbidden")
	}
}
