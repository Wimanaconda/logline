// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Test cases for process.yml (`semgrep --test`). Not built: the go tool
// skips directories that begin with a dot.
package install

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
)

func restartLater(unit, action string) error {
	// ruleid: logline-no-shell
	cmd := exec.Command("sh", "-c", "sleep 1; exec systemctl "+action+" "+unit)
	return cmd.Start()
}

func restartLaterBash(ctx context.Context, unit string) error {
	// ruleid: logline-no-shell
	return exec.CommandContext(ctx, "/bin/bash", "-c", "systemctl restart "+unit).Run()
}

func restartDirect(ctx context.Context, unit string) error {
	// ok: logline-no-shell
	return exec.CommandContext(ctx, "systemctl", "restart", "--", unit).Run()
}

func gunzipAll(body io.Reader) ([]byte, error) {
	// ruleid: logline-unbounded-decompression
	zr, err := gzip.NewReader(body)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

func gunzipCapped(body io.Reader, max int64) ([]byte, error) {
	// ok: logline-unbounded-decompression
	zr, err := gzip.NewReader(body)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, max+1))
}

func gunzipHead(body io.Reader) []byte {
	// ok: logline-unbounded-decompression
	zr, err := gzip.NewReader(body)
	if err != nil {
		return nil
	}
	head := make([]byte, 64)
	n, _ := io.ReadFull(zr, head) // best effort: a short head
	return head[:n]
}

func zipEntries(data []byte, max int64) ([][]byte, error) {
	// ok: logline-unbounded-decompression
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, max))
		rc.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	// ruleid: logline-unbounded-request-body
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	w.Write(data)
}

func handleUploadCapped(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	// ok: logline-unbounded-request-body
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	w.Write(data)
}

type handler struct{}

func (h *handler) decode(w http.ResponseWriter, r *http.Request) {
	var v map[string]any
	// ruleid: logline-unbounded-request-body
	json.NewDecoder(r.Body).Decode(&v)
}
