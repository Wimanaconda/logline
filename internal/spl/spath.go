// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// PathStep is one step of an spath path: a JSON object key (over XML an
// element's name), Each, which steps into every element of an array
// (`{}` in the path), Indexed, which steps into the element at Index
// (`{2}`: counting from 0 in JSON, from 1 over XML), or Attr, the XML
// attribute of the element before it (`{@id}`), which ends the path.
type PathStep struct {
	Key     string
	Each    bool
	Indexed bool
	Index   int
	Attr    string
}

// xmlName is an XML attribute name as an spath path writes one: a letter,
// an underscore or a colon, then those, digits and hyphens.
var xmlName = regexp.MustCompile(`^[A-Za-z_:][A-Za-z0-9_:-]*$`)

// ParseSpathPath splits an spath path such as `a.b{}.c` or `a{2}.c` into
// steps: keys separated by dots, each optionally followed by `{}` for every
// element of the array it holds, or `{N}` for the element N, counting
// from 0 as mvindex does (from 1 over XML, as the public documentation's
// XML examples count), and last `{@name}` for an XML attribute of the
// element before it.
func ParseSpathPath(path string) ([]PathStep, error) {
	if path == "" {
		return nil, fmt.Errorf("spath path is empty")
	}
	var steps []PathStep
	for _, seg := range strings.Split(path, ".") {
		if n := len(steps); n > 0 && steps[n-1].Attr != "" {
			return nil, fmt.Errorf("spath path %q: an attribute {@...} ends the path", path)
		}
		key := seg
		braces := ""
		if i := strings.IndexByte(seg, '{'); i >= 0 {
			key, braces = seg[:i], seg[i:]
		}
		if key == "" && braces == "" {
			return nil, fmt.Errorf("spath path %q has an empty step", path)
		}
		if strings.ContainsAny(key, "}") {
			return nil, fmt.Errorf("spath path %q has an unbalanced }", path)
		}
		if key != "" {
			steps = append(steps, PathStep{Key: key})
		}
		for braces != "" {
			end := strings.IndexByte(braces, '}')
			if braces[0] != '{' || end < 0 {
				return nil, fmt.Errorf("spath path %q has an unbalanced {", path)
			}
			switch inner := braces[1:end]; {
			case inner == "":
				steps = append(steps, PathStep{Each: true})
			case strings.HasPrefix(inner, "@"):
				if !xmlName.MatchString(inner[1:]) {
					return nil, fmt.Errorf("spath path %q: {%s} is not an XML attribute", path, inner)
				}
				if key == "" || braces[end+1:] != "" {
					return nil, fmt.Errorf("spath path %q: an attribute {@...} follows an element's name and ends its step", path)
				}
				steps = append(steps, PathStep{Attr: inner[1:]})
			default:
				n, err := strconv.Atoi(inner)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("spath path %q: {%s} is not an array index; use {N} counting from 0, or {} for every element", path, inner)
				}
				steps = append(steps, PathStep{Indexed: true, Index: n})
			}
			braces = braces[end+1:]
		}
	}
	return steps, nil
}

// SpathCmd extracts JSON or XML from Input, whichever each event holds
// (an input whose text starts with an element is XML): the value at
// Path into the field Output (Path itself when Output is empty), or with
// no Path every field.
type SpathCmd struct {
	Input  string
	Output string
	Path   string
	Steps  []PathStep
}

func (*SpathCmd) Name() string { return "spath" }

// OutputField is the field a path extraction writes.
func (c *SpathCmd) OutputField() string {
	if c.Output != "" {
		return c.Output
	}
	return c.Path
}
