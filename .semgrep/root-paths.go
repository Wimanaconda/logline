// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Test cases for root-paths.yml (`semgrep --test`). Not built: the go
// tool skips directories that begin with a dot.
package support

import (
	"os"
	"path/filepath"

	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/install"
)

func vectorPart(p install.Paths) ([]byte, error) {
	// ruleid: logline-root-follows-engine-path
	return os.ReadFile(filepath.Join(p.VectorConfig(), "vector.yaml"))
}

func statusPart(p install.Paths) ([]byte, error) {
	path := confgit.StatusPath(p.EngineData())
	// ruleid: logline-root-follows-engine-path
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return nil, nil
}

func bundleDir(p install.Paths, uid, gid int) error {
	dir := filepath.Join(p.EngineData(), "support")
	// ruleid: logline-root-follows-engine-path
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// ruleid: logline-root-follows-engine-path
	return os.Chown(dir, uid, gid)
}

func insideRoot(p install.Paths) ([]byte, error) {
	r, err := os.OpenRoot(p.EngineData())
	if err != nil {
		return nil, err
	}
	defer r.Close()
	// ok: logline-root-follows-engine-path
	return r.ReadFile("vector/vector.yaml")
}

func rootsOwnFile(p install.Paths) ([]byte, error) {
	// ok: logline-root-follows-engine-path
	return os.ReadFile(p.EngineEnv())
}
