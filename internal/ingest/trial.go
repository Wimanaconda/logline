// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"fmt"
	"time"

	"github.com/Wimanaconda/logline/internal/vector"
)

// Components are the names an input's Vector components get: the source
// and the transform that tags its events. Vector's own log names them in
// component_id, which is how a message is tied back to the input.
func (in *Input) Components() (source, tag string) {
	return componentName("in_", in.ID), componentName("tag_", in.ID)
}

// Trial replays sample lines through the three VRL programs Vector runs
// for an input in production: the input's tagging, the sourcetype's
// parsing (none when st is nil) and finalize. What comes back is the row
// the events table would get, so an input can be tried before it is
// saved.
func Trial(ctx context.Context, r *vector.Runner, in *Input, st *Sourcetype, lines []string, host string) ([]map[string]any, error) {
	if host == "" {
		host = "test-host"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	events := make([]map[string]any, len(lines))
	for i, l := range lines {
		ev := map[string]any{"message": l, "timestamp": now, "host": host}
		if in.Type == InputFile {
			ev["file"] = in.Path
		}
		events[i] = ev
	}
	stages := []struct{ name, program string }{{"input", TagVRL(in)}}
	if st != nil {
		stages = append(stages, struct{ name, program string }{"parse", SourcetypeVRL(st)})
	}
	stages = append(stages, struct{ name, program string }{"finalize", FinalizeVRL})
	out := events
	for _, s := range stages {
		var err error
		if out, err = r.RunVRL(ctx, s.program, out); err != nil {
			return nil, fmt.Errorf("%s stage: %w", s.name, err)
		}
	}
	return out, nil
}
