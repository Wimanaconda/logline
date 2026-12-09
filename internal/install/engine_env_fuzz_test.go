// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"reflect"
	"strings"
	"testing"
)

// FuzzEngineEnv carries an operator's engine.env, edited by hand, over a
// rewrite as install, upgrade and tune do as root. Nothing may panic, the
// rendered file comes first unchanged, and a second rewrite changes
// nothing (#366).
func FuzzEngineEnv(f *testing.F) {
	rendered := "# Written by the installer.\nLOGLINE_ADDR=0.0.0.0:443\nLOGLINE_SEARCH_TIMEOUT=60\n"
	for _, old := range []string{
		"# Written by `logline install`.\nLOGLINE_ADDR=0.0.0.0:443\n\n# No update check.\nLOGLINE_UPDATE_CHECK=off\n#LOGLINE_RELEASE_SERVER=https://mirror.example.test\nLOGLINE_ADDR=0.0.0.0:8443\n",
		"export FOO=1\n# FOO=2\n1BAD=x\nFOO\n\r\n",
		keptEnvHeader + "\nLOGLINE_X=1\n",
		"",
	} {
		f.Add(old)
	}
	f.Fuzz(func(t *testing.T, old string) {
		merged, kept := keepOperatorEnv(old, rendered)
		if !strings.HasPrefix(merged, rendered) {
			t.Fatalf("the rendered file is not first:\n%q", merged)
		}
		again, kept2 := keepOperatorEnv(merged, rendered)
		if again != merged || !reflect.DeepEqual(kept, kept2) {
			t.Fatalf("a second rewrite changed the file:\n%q\n%q\nfrom\n%q", merged, again, old)
		}
		for _, name := range kept {
			if !validEnvName(name) {
				t.Fatalf("kept %q, not a variable name", name)
			}
		}
	})
}
