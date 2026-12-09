// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// CacheFile is the engine's copy of the setting in its data directory,
// without the proxy's password: what root reads to write ClickHouse's
// proxy configuration (the installer, tune, an upgrade, a cold tier
// added, the helper's clickhouse-egress action) without opening the
// state store, which on a cluster is ClickHouse itself and may be down
// while they run.
const CacheFile = "egress-cache.json"

// OnLoad names a function called with the setting each time it is read
// anew (at Use and when the store's version changes), under the
// manager's lock: the engine keeps CacheFile with it.
func (m *Manager) OnLoad(fn func(Settings)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onLoad = fn
}

// WriteCache writes s, without the password and the change stamp, to
// path when it differs from what is there.
func WriteCache(path string, s Settings) error {
	s.Proxy.Password = ""
	s.Updated, s.UpdatedBy = s.Updated.UTC(), ""
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, b) { // #nosec G304 -- egress-cache.json in the engine's data directory
		return nil
	}
	return fsutil.WriteAtomic(path, b, 0o640)
}

// ReadCache reads the engine's copy; ok is false when there is none
// (the engine never ran here), which is the environment mode.
func ReadCache(path string) (s Settings, ok bool, err error) {
	b, err := os.ReadFile(path) // #nosec G304 -- egress-cache.json in the engine's data directory
	if errors.Is(err, os.ErrNotExist) {
		return Settings{Proxy: Proxy{Mode: ModeEnvironment}}, false, nil
	}
	if err != nil {
		return Settings{Proxy: Proxy{Mode: ModeEnvironment}}, false, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return Settings{Proxy: Proxy{Mode: ModeEnvironment}}, false, fmt.Errorf("%s: %w", path, err)
	}
	if s.Proxy.Mode == "" {
		s.Proxy.Mode = ModeEnvironment
	}
	return s, true, nil
}
