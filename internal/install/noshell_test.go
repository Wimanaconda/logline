// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoShell reads the root code's source (this package, the helper's
// steps in internal/ops and the support bundle's action) and fails on an
// exec.Command or exec.CommandContext that starts a shell: everything
// the helper and the installer run gets its arguments as arguments
// (docs/SECURITY-SCANNING.md).
func TestNoShell(t *testing.T) {
	shells := map[string]bool{"sh": true, "bash": true, "dash": true, "/bin/sh": true, "/bin/bash": true, "/usr/bin/sh": true, "/usr/bin/bash": true}
	fset := token.NewFileSet()
	for _, dir := range []string{".", filepath.Join("..", "ops"), filepath.Join("..", "support")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "exec" {
					return true
				}
				i := 0
				if sel.Sel.Name == "CommandContext" {
					i = 1
				}
				if len(call.Args) <= i {
					return true
				}
				if lit, ok := call.Args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if v, err := strconv.Unquote(lit.Value); err == nil && shells[v] {
						t.Errorf("%s: exec.%s starts a shell (%s)", fset.Position(call.Pos()), sel.Sel.Name, v)
					}
				}
				return true
			})
		}
	}
}
