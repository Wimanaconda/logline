// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"path/filepath"
	"testing"
)

// The state mirror and the store migration chown what they write under
// the engine's data directory; the directories Vector opens keep its
// group, or Vector cannot reach its configuration after the next
// nightly backup (#262).
func TestDirGroupKeepsVectorsDirectories(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	for _, c := range []struct{ dir, want string }{
		{p.VectorConfig(), VectorUser},
		{p.VectorConfig() + string(filepath.Separator), VectorUser},
		{p.AuditDir(), VectorUser},
		{filepath.Join(p.EngineData(), "dashboards"), EngineUser},
		{filepath.Join(p.EngineData(), "vector-not"), EngineUser},
		{p.EngineData(), EngineUser},
	} {
		if got := dirGroup(p, c.dir); got != c.want {
			t.Errorf("dirGroup(%s) = %s, want %s", c.dir, got, c.want)
		}
	}
}
