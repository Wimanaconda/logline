// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package health is the one implementation behind `logline doctor`, the
// installer's preflight and (later) the Health page. A check returns a
// status, one sentence about what it saw and, when it is not ok, what to do.
package health

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Status of a check.
type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
	Skip Status = "skip"
)

// Check is one observation.
type Check struct {
	Name    string `json:"name"`
	Status  Status `json:"status"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

// Report is an ordered list of checks.
type Report []Check

// Add appends a check.
func (r *Report) Add(name string, status Status, message, fix string) {
	*r = append(*r, Check{Name: name, Status: status, Message: message, Fix: fix})
}

// Failed is true when any check failed.
func (r Report) Failed() bool {
	for _, c := range r {
		if c.Status == Fail {
			return true
		}
	}
	return false
}

// Warned is true when any check warned.
func (r Report) Warned() bool {
	for _, c := range r {
		if c.Status == Warn {
			return true
		}
	}
	return false
}

// Count returns how many checks have each status.
func (r Report) Count() (ok, warn, fail int) {
	for _, c := range r {
		switch c.Status {
		case OK:
			ok++
		case Warn:
			warn++
		case Fail:
			fail++
		}
	}
	return
}

// Print writes the report as aligned text.
func (r Report) Print(w io.Writer) {
	width := 0
	for _, c := range r {
		if len(c.Name) > width {
			width = len(c.Name)
		}
	}
	for _, c := range r {
		fmt.Fprintf(w, "  %-4s  %-*s  %s\n", strings.ToUpper(string(c.Status)), width, c.Name, c.Message)
		if c.Fix != "" && c.Status != OK {
			fmt.Fprintf(w, "        %*s  -> %s\n", width, "", c.Fix)
		}
	}
	ok, warn, fail := r.Count()
	fmt.Fprintf(w, "  %d ok, %d warnings, %d failures\n", ok, warn, fail)
}

// JSON encodes the report.
func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
