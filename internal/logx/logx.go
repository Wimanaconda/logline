// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package logx builds the engine's structured logger. Under systemd the
// output is one JSON object per line, which journald stores as MESSAGE and
// the self-monitoring input parses with the logline:engine sourcetype; on a
// terminal it is key=value text.
package logx

import (
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
)

// Format returns "json" or "text": $LOGLINE_LOG_FORMAT when set, else json
// when stdout goes to the journal ($JOURNAL_STREAM is set by systemd), else
// text.
func Format() string {
	switch strings.ToLower(os.Getenv("LOGLINE_LOG_FORMAT")) {
	case "json":
		return "json"
	case "text":
		return "text"
	}
	if os.Getenv("JOURNAL_STREAM") != "" {
		return "json"
	}
	return "text"
}

// Verbose is set by `logline --verbose`: loggers made after that log at
// Debug instead of Info. It is the CLI's one verbosity switch, so there
// is no environment variable for the level.
var Verbose bool

// Level is the level loggers from New use: Debug under --verbose, else Info.
func Level() slog.Level {
	if Verbose {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

// New returns a logger writing to w in the given format ("json" or "text").
func New(w io.Writer, format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: Level()}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// Std adapts a logger for code that wants the standard library's type
// (net/http's ErrorLog); every line is logged at the given level.
func Std(l *slog.Logger, level slog.Level) *log.Logger {
	return slog.NewLogLogger(l.Handler(), level)
}

// Discard is a logger that drops everything, for tests.
func Discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
