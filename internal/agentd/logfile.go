// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/Wimanaconda/logline/internal/agent"
)

// LogFile is the agent's own log: agent.log in the state directory,
// rotated at MaxBytes into agent.log.1 and agent.log.2, so the agent's
// log never takes more than three times MaxBytes of the host's disk.
type LogFile struct {
	Path     string
	MaxBytes int64

	mu   sync.Mutex
	f    *os.File
	size int64
	// tail is the lines written since TakeTail last ran, the last
	// agent.MaxLogTailLines of them, for the live tail.
	tail []string
}

// TakeTail answers the lines written since it last ran and forgets them.
func (l *LogFile) TakeTail() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.tail
	l.tail = nil
	return out
}

func (l *LogFile) keepTail(p []byte) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if len(line) > agent.MaxLogTailLine {
			line = strings.ToValidUTF8(line[:agent.MaxLogTailLine], "") + "..."
		}
		l.tail = append(l.tail, line)
	}
	if n := len(l.tail); n > agent.MaxLogTailLines {
		l.tail = append(l.tail[:0:0], l.tail[n-agent.MaxLogTailLines:]...)
	}
}

// OpenLogFile opens (appends to) the log.
func OpenLogFile(dir string) (*LogFile, error) {
	l := &LogFile{Path: filepath.Join(dir, "agent.log"), MaxBytes: 2 << 20}
	return l, l.open()
}

func (l *LogFile) open() error {
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Write appends, rotating first when the line would pass MaxBytes.
// Errors are swallowed after the first attempt to reopen: the agent's own
// log must never stop the agent.
func (l *LogFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keepTail(p)
	if l.f == nil {
		if err := l.open(); err != nil {
			return len(p), nil
		}
	}
	if l.size+int64(len(p)) > l.MaxBytes {
		l.rotate()
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	if err != nil {
		l.f.Close()
		l.f = nil
	}
	return len(p), nil
}

func (l *LogFile) rotate() {
	l.f.Close()
	l.f = nil
	os.Remove(l.Path + ".2")            // best effort: the oldest goes
	os.Rename(l.Path+".1", l.Path+".2") // best effort
	os.Rename(l.Path, l.Path+".1")      // best effort
	if err := l.open(); err != nil && runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "logline-agent: cannot reopen its log:", err)
	}
}

// Close closes the log.
func (l *LogFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

var _ io.Writer = (*LogFile)(nil)
