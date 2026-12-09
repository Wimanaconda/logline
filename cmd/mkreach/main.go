// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Command mkreach records which functions the engine and each agent
// build can call, from a call graph of their source: rapid type analysis
// from main and the package initializers (golang.org/x/tools), as
// govulncheck's source mode does with a finer analysis. The vulnerability
// check then says whether a vulnerable function is called, not only
// linked into the binary (#349, docs/VULNERABILITIES.md). A release runs
// it before building the engine with -tags reach, which embeds what it
// wrote (internal/vuln/calls):
//
//	go run ./cmd/mkagents --version 1.4.0
//	go run ./cmd/mkreach --version 1.4.0
//	go build -tags agents,reach -ldflags "-X main.version=1.4.0" ./cmd/logline
//
// Each file holds the functions outside Logline's own module, one per
// line, named as the binary's function table names them; the version
// must be the one the engine is built with, or the engine ignores it.
package main

import (
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/Wimanaconda/logline/internal/vuln/calls"
)

const module = "github.com/Wimanaconda/logline"

var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// target is one program and the platforms its record is written for: the
// call graph is drawn once per operating system (the architecture
// changes nothing a vulnerability check asks about).
type target struct {
	pkg   string
	goos  string
	users []string // calls.User names: "engine", "agent linux/amd64"
}

var targets = []target{
	{"./cmd/logline", "linux", []string{"engine"}},
	{"./cmd/logline-agent", "linux", []string{"agent linux/amd64", "agent linux/arm64"}},
	{"./cmd/logline-agent", "darwin", []string{"agent darwin/amd64", "agent darwin/arm64"}},
	{"./cmd/logline-agent", "windows", []string{"agent windows/amd64"}},
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "mkreach:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("mkreach", flag.ContinueOnError)
	version := fs.String("version", "", "the release version the engine is built with (required)")
	out := fs.String("out", filepath.Join("internal", "vuln", "calls", "dist"), "the directory to write to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !versionRe.MatchString(*version) {
		return errors.New("--version must be a release version, such as 1.4.0")
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	for _, t := range targets {
		start := time.Now()
		names, err := reachable(t.pkg, t.goos)
		if err != nil {
			return fmt.Errorf("%s for %s: %w", t.pkg, t.goos, err)
		}
		for _, u := range t.users {
			path := filepath.Join(*out, calls.FileName(u))
			if err := write(path, calls.Header(*version, u), names); err != nil {
				return err
			}
		}
		fmt.Printf("%s (%s): %d functions reachable outside the module, %s, for %s\n", t.pkg, t.goos, len(names), time.Since(start).Round(time.Second), strings.Join(t.users, ", "))
	}
	return nil
}

// reachable is every function outside the module that the program's
// main and initializers can reach, by name.
func reachable(pkg, goos string) ([]string, error) {
	cfg := &packages.Config{
		Mode: packages.LoadAllSyntax,
		Env:  append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, pkg)
	if err != nil {
		return nil, err
	}
	if n := packages.PrintErrors(pkgs); n > 0 {
		return nil, fmt.Errorf("%d errors loading the packages", n)
	}
	prog, ssaPkgs := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	var roots []*ssa.Function
	for _, p := range ssaPkgs {
		if p == nil || p.Pkg.Name() != "main" {
			continue
		}
		for _, n := range []string{"main", "init"} {
			if f := p.Func(n); f != nil {
				roots = append(roots, f)
			}
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("no main package")
	}
	res := rta.Analyze(roots, false)
	seen := map[string]bool{}
	for f := range res.Reachable {
		n := funcName(f)
		if n == "" || n == module || strings.HasPrefix(n, module+"/") || strings.HasPrefix(n, module+".") {
			continue
		}
		seen[n] = true
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

var typeParams = regexp.MustCompile(`\[[^\[\]]*\]`)

// funcName names f as the binary's function table does, normalized as
// vuln.ReadFuncs normalizes it: pkg.Func, pkg.Type.Method, without type
// parameters. A closure is named by the function it is in; a wrapper by
// the method it wraps.
func funcName(f *ssa.Function) string {
	for f.Parent() != nil {
		f = f.Parent()
	}
	if o := f.Origin(); o != nil {
		f = o
	}
	if obj, ok := f.Object().(*types.Func); ok && obj != nil {
		n := obj.FullName()
		for typeParams.MatchString(n) {
			n = typeParams.ReplaceAllString(n, "")
		}
		n = strings.ReplaceAll(n, "(*", "")
		n = strings.ReplaceAll(n, "(", "")
		return strings.ReplaceAll(n, ")", "")
	}
	if f.Pkg != nil {
		return f.Pkg.Pkg.Path() + "." + f.Name()
	}
	return ""
}

func write(path, header string, names []string) error {
	tmp := path + ".tmp"
	file, err := os.Create(tmp) // #nosec G304 -- the output file the release recipe names
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(file, gzip.BestCompression) // cannot fail: BestCompression is a valid level
	fmt.Fprintln(zw, header)
	for _, n := range names {
		fmt.Fprintln(zw, n)
	}
	if err := zw.Close(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
