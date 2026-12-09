// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import "regexp"

// spath over XML (docs/COMPATIBILITY.md, spath; D276-4 to D276-7).
//
// ClickHouse has no XML reader, so XML is read with regular expressions,
// the same ones in SQL (chsql/spathxml.go) and in the engine
// (exec/spathxml.go): RE2 in both, so the two forms agree. These are
// they. An input is XML when its text, past leading white space, starts
// with an element, a declaration or a comment and ends with `>`; any
// other input is read as JSON, as before.

// XMLDetect matches an input spath reads as XML.
const XMLDetect = `^\s*<[A-Za-z_:?!](?s:.*)>\s*$`

// XMLElement is the expression of every element named name in a
// fragment of XML, outermost first: group 1 is the white space and
// attributes of its start tag, group 2 its content (empty for `<a/>`).
// An element nested in one of the same name ends at the first closing
// tag, which spath accepts as its limit (D276-7).
func XMLElement(name string) string {
	n := regexp.QuoteMeta(name)
	return `(?s)<` + n + `(\s[^>]*?)?(?:/>|>(.*?)</` + n + `\s*>)`
}

// XMLAttr is the expression of the attribute name in a start tag's
// attributes: its value in group 1 (double quotes) or group 2 (single).
func XMLAttr(name string) string {
	return `\s` + regexp.QuoteMeta(name) + `\s*=\s*(?:"([^"]*)"|'([^']*)')`
}

// XMLAnyAttr is every attribute of a start tag: its name, then its value
// as XMLAttr has it.
const XMLAnyAttr = `\s([A-Za-z_:][A-Za-z0-9_:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`

// XMLTokens splits XML into CDATA sections, comments, tags and text, in
// order; spath without a path folds them into fields.
const XMLTokens = `<!\[CDATA\[(?s:.*?)\]\]>|<!--(?s:.*?)-->|<[^>]*>|[^<]+` // #nosec G101 -- a tokenizer pattern, not a credential

// XMLTagName is the name of a start tag's element (group 1).
const XMLTagName = `^<([^\s/>]+)`

// XMLCDATA matches content that is one CDATA section; group 1 is its text.
const XMLCDATA = `^\s*<!\[CDATA\[((?s:.*))\]\]>\s*$`

// XMLTrim matches the white space spath trims from an element's text.
const XMLTrim = `^\s+|\s+$`
