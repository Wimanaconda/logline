// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package lint holds tests that read the module's own source. There is no
// code here to import; `go test ./internal/lint` is the whole interface.
package lint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// TestNoSwallowedErrors fails on an error that is thrown away without a
// word: a call whose error result lands in the blank identifier (`_ =
// f()`, `x, _ := f()`, `var _ = f()`) on a line with no `//` comment. The
// comment is the rule, not a particular wording: it says why ignoring the
// error is right here (`// best effort: ...`, `// cannot fail: ...`). Every
// other blank is left alone: results that are not errors (`s, _ :=
// ToString(v)`), type assertions, map lookups and unused variables.
//
// Types come from go/types, so a bool in the error's position is not a
// finding and a call through an interface is. Dependencies are read as
// export data from one `go list -export` call, which the build cache
// makes cheap; the module's own packages are type-checked from source.
func TestNoSwallowedErrors(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	pkgs, err := listPackages(root)
	if err != nil {
		t.Fatal(err)
	}
	exports := map[string]string{}
	var ours []listedPackage
	for _, p := range pkgs {
		if p.Export != "" {
			exports[p.ImportPath] = p.Export
		}
		if !p.DepOnly && p.Module != nil && p.Module.Main {
			ours = append(ours, p)
		}
	}
	if len(ours) == 0 {
		t.Fatal("go list found no packages of this module")
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})

	var findings []string
	for _, p := range ours {
		files := make([]*ast.File, 0, len(p.GoFiles))
		for _, name := range p.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
		var typeErrs []error
		conf := types.Config{Importer: imp, Error: func(err error) { typeErrs = append(typeErrs, err) }}
		if _, err := conf.Check(p.ImportPath, fset, files, info); err != nil {
			// The package compiles (go vet runs before this), so a type
			// error here is the test's own setup, not the code.
			t.Fatalf("type-checking %s: %v (first of %d)", p.ImportPath, typeErrs[0], len(typeErrs))
		}
		for _, f := range files {
			findings = append(findings, swallowed(fset, f, info)...)
		}
	}
	sort.Strings(findings)
	failed := 0
	for _, f := range findings {
		failed++
		t.Error(f)
	}
	if failed > 0 {
		t.Logf("%d errors are dropped without a comment saying why; return or log them, or end the line with `// best effort: ...` or `// cannot fail: ...`", failed)
	}
}

// swallowed returns one line per blank identifier in f that receives an
// error from a call on a line without a comment.
func swallowed(fset *token.FileSet, f *ast.File, info *types.Info) []string {
	commented := map[int]bool{}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//") {
				commented[fset.Position(c.Pos()).Line] = true
			}
		}
	}
	var out []string
	check := func(lhs []ast.Expr, rhs []ast.Expr, pos token.Pos) {
		if len(rhs) != 1 {
			return // a, _ := 1, f(): each side has its own value, and the blank's is not a call
		}
		call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr)
		if !ok {
			return
		}
		tv, ok := info.Types[call]
		if !ok {
			return // a conversion or a builtin with no recorded type
		}
		for i, l := range lhs {
			id, ok := l.(*ast.Ident)
			if !ok || id.Name != "_" {
				continue
			}
			typ := tv.Type
			if tup, isTuple := typ.(*types.Tuple); isTuple {
				if i >= tup.Len() {
					continue
				}
				typ = tup.At(i).Type()
			} else if len(lhs) != 1 {
				continue
			}
			if !isError(typ) {
				continue
			}
			p := fset.Position(pos)
			if commented[p.Line] {
				continue
			}
			rel, err := filepath.Rel(filepath.Join(filepath.Dir(p.Filename), "..", ".."), p.Filename)
			if err != nil || strings.HasPrefix(rel, "..") {
				rel = p.Filename
			}
			out = append(out, fmt.Sprintf("%s:%d: an error from %s is dropped without a comment", filepath.ToSlash(rel), p.Line, callName(call)))
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			check(x.Lhs, x.Rhs, x.Pos())
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(x.Names))
			for i, name := range x.Names {
				lhs[i] = name
			}
			check(lhs, x.Values, x.Pos())
		}
		return true
	})
	return out
}

var errorType = types.Universe.Lookup("error").Type()

func isError(t types.Type) bool {
	return types.Identical(t, errorType)
}

// callName is the called expression as written, for the message.
func callName(call *ast.CallExpr) string {
	var b bytes.Buffer
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		b.WriteString(fn.Name)
	case *ast.SelectorExpr:
		if x, ok := fn.X.(*ast.Ident); ok {
			b.WriteString(x.Name + ".")
		}
		b.WriteString(fn.Sel.Name)
	default:
		b.WriteString("a call")
	}
	return b.String()
}

type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Export     string
	DepOnly    bool
	Module     *struct {
		Path string
		Main bool
	}
}

// listPackages runs go list over the module and its dependencies with
// export data built, as the go command's own tools do.
func listPackages(root string) ([]listedPackage, error) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(goBin, "list", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,Export,DepOnly,Module", "./...")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	var pkgs []listedPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var p listedPackage
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}
