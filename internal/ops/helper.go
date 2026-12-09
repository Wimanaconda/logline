// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Wimanaconda/logline/internal/install"
)

// HelperAction is the helper's action name: start a step, read a job,
// list the jobs.
const HelperAction = "ops"

// helperRequest is the action's data.
type helperRequest struct {
	Do     string   `json:"do"` // start, status, list
	Start  *Request `json:"start,omitempty"`
	ID     string   `json:"id,omitempty"`
	Offset int64    `json:"offset,omitempty"`
}

// HelperFunc is the helper's ops action over the runner (registered by
// the helper command, install.RegisterHelperAction).
func HelperFunc(r *Runner) install.HelperActionFunc {
	return func(ctx context.Context, data string, log *slog.Logger) (string, error) {
		var req helperRequest
		if err := json.Unmarshal([]byte(data), &req); err != nil {
			return "", fmt.Errorf("bad request: %w", err)
		}
		var out any
		switch req.Do {
		case "start":
			if req.Start == nil {
				return "", errors.New("bad request: nothing to start")
			}
			req.Start.Peer = install.HelperPeerUID(ctx)
			j, err := r.Start(*req.Start)
			if err != nil {
				return "", err
			}
			log.Info("step started", "op", j.Op, "job", j.ID, "actor", j.Actor, "unit", j.Unit)
			out = j
		case "status":
			j, err := r.Status(req.ID, req.Offset)
			if err != nil {
				return "", err
			}
			out = j
		case "list":
			jobs, err := r.List()
			if err != nil {
				return "", err
			}
			if jobs == nil {
				jobs = []*Job{}
			}
			out = jobs
		default:
			return "", fmt.Errorf("bad request: %q", req.Do)
		}
		b, err := json.Marshal(out)
		return string(b), err
	}
}

// Client asks the helper for the steps (the engine's side).
type Client struct {
	Helper install.HelperClient
}

func (c Client) do(ctx context.Context, req helperRequest, v any) error {
	data, _ := json.Marshal(req) // cannot fail: strings, a map of strings and an integer
	resp, err := c.Helper.Do(ctx, install.HelperRequest{Action: HelperAction, Data: string(data)})
	if err != nil {
		return err
	}
	if !resp.OK {
		return &Refusal{Message: resp.Error}
	}
	if err := json.Unmarshal([]byte(resp.Output), v); err != nil {
		return fmt.Errorf("helper: bad reply to %s: %w", HelperAction, err)
	}
	return nil
}

// Refusal is the helper's answer when it would not do what was asked:
// the words the page shows.
type Refusal struct{ Message string }

func (r *Refusal) Error() string { return r.Message }

// Start asks for a step.
func (c Client) Start(ctx context.Context, req Request) (*Job, error) {
	// A release step gets the engine's release server and proxies, for
	// the helper to give its job when it has none of its own.
	if op, ok := Lookup(req.Op); ok && op.Release && req.Env == nil {
		if env := ReleaseEnv(); len(env) > 0 {
			req.Env = env
		}
	}
	var j Job
	if err := c.do(ctx, helperRequest{Do: "start", Start: &req}, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// Status reads a job with its output from offset on.
func (c Client) Status(ctx context.Context, id string, offset int64) (*Job, error) {
	var j Job
	if err := c.do(ctx, helperRequest{Do: "status", ID: id, Offset: offset}, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// List reads the jobs, newest first.
func (c Client) List(ctx context.Context) ([]*Job, error) {
	var jobs []*Job
	if err := c.do(ctx, helperRequest{Do: "list"}, &jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}
