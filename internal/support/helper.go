// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
)

// On an installed host the configuration and the journals are root's to
// read, so the root helper builds the bundle (the support-bundle action)
// and leaves the archive where only the engine's user can read it; the
// engine lists it, serves the preview and uploads it, then removes it.

// HelperAction is the helper's action name.
const HelperAction = "support-bundle"

// HelperTimeout bounds one build in the helper: doctor's checks, the
// journals and the ClickHouse queries.
const HelperTimeout = 10 * time.Minute

// helperRequest is the action's data, from the engine.
type helperRequest struct {
	Since   string   `json:"since"`
	Parts   []string `json:"parts"`
	Version string   `json:"version"`
}

// Dir is where the helper leaves bundles for the engine: under the
// engine's data directory, owned by the engine's user, mode 0700. (The
// state store keeps its documents under the same data directory, so the
// archives get a name of their own.)
func Dir(p install.Paths) string { return filepath.Join(p.EngineData(), "support-bundles") }

// HelperFunc is the helper's support-bundle action for the host under
// p: it builds the bundle with the request's window and parts into
// Dir(p), gives the directory and the archive to the engine's user, and
// answers with the Result as JSON. Registered by the helper command
// (install.RegisterHelperAction).
func HelperFunc(p install.Paths) install.HelperActionFunc {
	return func(ctx context.Context, data string, log *slog.Logger) (string, error) {
		var req helperRequest
		if err := json.Unmarshal([]byte(data), &req); err != nil {
			return "", fmt.Errorf("bad request: %w", err)
		}
		since, err := ParseSince(req.Since)
		if err != nil {
			return "", err
		}
		parts, err := NormalizeParts(req.Parts)
		if err != nil {
			return "", err
		}
		sys := &install.Sys{Log: &install.Log{Out: io.Discard}, Rehearsal: p.Root != "/"}
		// The directory and the archive are where the engine's user
		// writes: made, chowned and written without following a link out
		// of its data directory (install/system_inside.go, readPart).
		dir := Dir(p)
		if err := sys.DirInside(p.EngineData(), dir, 0o700, install.EngineUser, install.EngineUser); err != nil {
			return "", fmt.Errorf("cannot give %s to the engine: %w", dir, err)
		}
		res, err := buildInside(ctx, p.EngineData(), dir, Options{Paths: p, Sys: sys, Since: since, Parts: parts, Version: req.Version})
		if err != nil {
			return "", err
		}
		if err := sys.OwnInside(p.EngineData(), res.Path, 0o600, install.EngineUser, install.EngineUser); err != nil {
			os.Remove(res.Path) // best effort: a bundle the engine cannot read is worth nothing
			return "", fmt.Errorf("cannot give the bundle to the engine: %w", err)
		}
		log.Info("support bundle built", "files", len(res.Manifest.Files), "bytes", res.Manifest.Bytes, "since", since.String(), "parts", parts)
		out, _ := json.Marshal(res) // cannot fail: strings, integers and string lists
		return string(out), nil
	}
}

// ViaHelper asks the helper to build a bundle and returns where it is
// and what it holds. The helper's refusal is the error's text.
func ViaHelper(ctx context.Context, hc install.HelperClient, since time.Duration, parts []string, version string) (*Result, error) {
	data, _ := json.Marshal(helperRequest{Since: since.String(), Parts: parts, Version: version}) // cannot fail: a string and a list
	resp, err := hc.Do(ctx, install.HelperRequest{Action: HelperAction, Data: string(data)})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	var res Result
	if err := json.Unmarshal([]byte(resp.Output), &res); err != nil || res.Path == "" || res.Manifest == nil {
		return nil, errors.New("helper: bad reply to support-bundle")
	}
	return &res, nil
}

// ParseSince reads the window the form or --since gives: a Go duration
// ("6h", "24h", "168h"), or "" for an hour; at least a minute, at most
// 30 days.
func ParseSince(s string) (time.Duration, error) {
	if s == "" {
		return time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("bad --since %q: give a duration such as 6h or 24h", s)
	}
	if d < time.Minute || d > 30*24*time.Hour {
		return 0, fmt.Errorf("--since %s is out of range: between 1m and 720h", d)
	}
	return d, nil
}
