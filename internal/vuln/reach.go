// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"errors"
	"io"
	"strings"
)

// Funcs is the set of functions a Go binary holds, as its line table
// names them, normalized: a method as pkg.Type.Method whatever its
// receiver, without type parameters, and the package path unescaped.
// Govulncheck reads a binary the same way; a function the compiler
// inlined into every caller has no entry, so "not in the binary" is a
// strong hint, not a proof.
type Funcs map[string]bool

// ReadFuncs reads the function table of an ELF, Mach-O or PE binary.
// A stripped Windows binary keeps no way to find it; that is an error.
func ReadFuncs(r io.ReaderAt) (Funcs, error) {
	data, text, err := pclntab(r)
	if err != nil {
		return nil, err
	}
	t, err := gosym.NewTable(nil, gosym.NewLineTable(data, text))
	if err != nil {
		return nil, err
	}
	out := Funcs{}
	for _, f := range t.Funcs {
		out[normFunc(f.Name)] = true
	}
	if len(out) == 0 {
		return nil, errors.New("the binary's function table is empty")
	}
	return out, nil
}

func pclntab(r io.ReaderAt) ([]byte, uint64, error) {
	if f, err := elf.NewFile(r); err == nil {
		defer f.Close()
		s, t := f.Section(".gopclntab"), f.Section(".text")
		if s == nil || t == nil {
			return nil, 0, errors.New("the ELF binary has no Go line table")
		}
		d, err := s.Data()
		return d, t.Addr, err
	}
	if f, err := macho.NewFile(r); err == nil {
		defer f.Close()
		s, t := f.Section("__gopclntab"), f.Section("__text")
		if s == nil || t == nil {
			return nil, 0, errors.New("the Mach-O binary has no Go line table")
		}
		d, err := s.Data()
		return d, t.Addr, err
	}
	f, err := pe.NewFile(r)
	if err != nil {
		return nil, 0, errors.New("not an ELF, Mach-O or PE binary")
	}
	defer f.Close()
	var start, end int64 = -1, -1
	var sect int16
	for _, s := range f.Symbols {
		switch s.Name {
		case "runtime.pclntab":
			start, sect = int64(s.Value), s.SectionNumber
		case "runtime.epclntab":
			end = int64(s.Value)
		}
	}
	if start < 0 || end <= start || sect < 1 || int(sect) > len(f.Sections) {
		return nil, 0, errors.New("the PE binary is stripped: its Go line table cannot be found")
	}
	d, err := f.Sections[sect-1].Data()
	if err != nil || end > int64(len(d)) {
		return nil, 0, errors.New("the PE binary's line table does not read")
	}
	var text uint64
	if t := f.Section(".text"); t != nil {
		var base uint64
		switch oh := f.OptionalHeader.(type) {
		case *pe.OptionalHeader64:
			base = oh.ImageBase
		case *pe.OptionalHeader32:
			base = uint64(oh.ImageBase)
		}
		text = base + uint64(t.VirtualAddress)
	}
	return bytes.Clone(d[start:end]), text, nil
}

// normFunc writes "golang.org/x/net/http2.(*Framer).ReadFrame" as
// "golang.org/x/net/http2.Framer.ReadFrame" and drops "[...]".
func normFunc(name string) string {
	name = strings.ReplaceAll(name, "%2e", ".")
	name = strings.ReplaceAll(name, "[...]", "")
	name = strings.ReplaceAll(name, "(*", "")
	return strings.ReplaceAll(name, ")", "")
}

// Present says which of an import path's vulnerable symbols the binary
// holds; with no symbols named, whether it holds anything of the path.
func (f Funcs) Present(path string, symbols []string) (found []string, any bool) {
	if len(symbols) == 0 {
		prefix := path + "."
		for name := range f {
			if strings.HasPrefix(name, prefix) && !strings.Contains(name[len(prefix):], "/") {
				return nil, true
			}
		}
		return nil, false
	}
	for _, s := range symbols {
		if f[path+"."+s] {
			found = append(found, path+"."+s)
		}
	}
	return found, len(found) > 0
}
