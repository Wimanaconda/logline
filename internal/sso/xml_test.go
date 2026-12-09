// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"strings"
	"testing"
)

// TestCanonicalize checks the canonical forms against cases worked out
// from the specifications: namespace declarations first and sorted,
// attributes by namespace then name, escaping, exclusive
// canonicalization dropping declarations nothing visible uses and the
// inclusive one keeping every namespace in scope, and the enveloped
// signature left out.
func TestCanonicalize(t *testing.T) {
	cases := []struct {
		name, in, exc, inc string
		prefixes           []string
	}{
		{
			name: "attributes and namespaces sorted, empty element expanded",
			in:   `<a:root xmlns:a="urn:a" xmlns:z="urn:z" z="1" a:y="2" b="3" xmlns:b="urn:b"><a:e/></a:root>`,
			exc:  `<a:root xmlns:a="urn:a" b="3" z="1" a:y="2"><a:e></a:e></a:root>`,
			inc:  `<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:z="urn:z" b="3" z="1" a:y="2"><a:e></a:e></a:root>`,
		},
		{
			name: "declaration used only in a value is dropped by exclusive, kept by the prefix list",
			in:   `<r xmlns="urn:r" xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xsi:type="xs:string">x</r>`,
			exc:  `<r xmlns="urn:r" xmlns:xsi="urn:xsi" xsi:type="xs:string">x</r>`,
			inc:  `<r xmlns="urn:r" xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xsi:type="xs:string">x</r>`,
		},
		{
			name:     "prefix list",
			in:       `<r xmlns="urn:r" xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xsi:type="xs:string">x</r>`,
			prefixes: []string{"xs"},
			exc:      `<r xmlns="urn:r" xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xsi:type="xs:string">x</r>`,
			inc:      `<r xmlns="urn:r" xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xsi:type="xs:string">x</r>`,
		},
		{
			name: "a child's redundant declaration goes, a changed one stays, the default namespace is undone",
			in:   `<p:r xmlns:p="urn:p" xmlns="urn:d"><p:c xmlns:p="urn:p"/><p:c xmlns:p="urn:q"/><d/><e xmlns=""/></p:r>`,
			exc:  `<p:r xmlns:p="urn:p"><p:c></p:c><p:c xmlns:p="urn:q"></p:c><d xmlns="urn:d"></d><e></e></p:r>`,
			inc:  `<p:r xmlns="urn:d" xmlns:p="urn:p"><p:c></p:c><p:c xmlns:p="urn:q"></p:c><d></d><e xmlns=""></e></p:r>`,
		},
		{
			name: "text and attribute escaping, CDATA, comments dropped, whitespace kept",
			in:   "<r a=\"x&amp;y&lt;&quot;\t\">A &amp; B <![CDATA[<c>]]> &gt; <!-- gone -->\n<?pi data?></r>",
			exc:  "<r a=\"x&amp;y&lt;&quot;&#x9;\">A &amp; B &lt;c&gt; &gt; \n<?pi data?></r>",
			inc:  "<r a=\"x&amp;y&lt;&quot;&#x9;\">A &amp; B &lt;c&gt; &gt; \n<?pi data?></r>",
		},
	}
	for _, c := range cases {
		root, err := parseXML([]byte(c.in))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := (c14n{exclusive: true, inclusive: c.prefixes}).canonicalize(root, nil)
		if err != nil || string(got) != c.exc {
			t.Errorf("%s: exclusive\n got %s\nwant %s\n%v", c.name, got, c.exc, err)
		}
		got, err = (c14n{}).canonicalize(root, nil)
		if err != nil || string(got) != c.inc {
			t.Errorf("%s: inclusive\n got %s\nwant %s\n%v", c.name, got, c.inc, err)
		}
	}
}

// TestCanonicalizeSubset canonicalizes an element inside a document:
// the exclusive form renders only what it uses, the inclusive one every
// namespace in scope and the inherited xml: attributes; the enveloped
// signature is left out.
func TestCanonicalizeSubset(t *testing.T) {
	doc := `<o:outer xmlns:o="urn:o" xmlns:u="urn:u" xml:lang="en" xml:space="preserve"><o:inner xml:space="default" o:k="v"><ds:Signature xmlns:ds="urn:ds">sig</ds:Signature><t>x</t></o:inner></o:outer>`
	root, err := parseXML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	inner := root.children[0]
	sig := inner.children[0]
	got, _ := (c14n{exclusive: true}).canonicalize(inner, sig)
	if want := `<o:inner xmlns:o="urn:o" xml:space="default" o:k="v"><t>x</t></o:inner>`; string(got) != want {
		t.Errorf("exclusive subset:\n got %s\nwant %s", got, want)
	}
	got, _ = (c14n{}).canonicalize(inner, sig)
	if want := `<o:inner xmlns:o="urn:o" xmlns:u="urn:u" xml:lang="en" xml:space="default" o:k="v"><t>x</t></o:inner>`; string(got) != want {
		t.Errorf("inclusive subset:\n got %s\nwant %s", got, want)
	}
	got, _ = (c14n{exclusive: true}).canonicalize(inner, nil)
	if !strings.Contains(string(got), `<ds:Signature xmlns:ds="urn:ds">sig</ds:Signature>`) {
		t.Errorf("without omission the signature stays: %s", got)
	}
}

func TestParseXMLRefusals(t *testing.T) {
	for _, bad := range []string{
		`<!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>`,
		`<!DOCTYPE r><r/>`,
		`<a/><b/>`,
		`<a><b></a>`,
		`<a>&nbsp;</a>`,
		``,
		`<a xmlns:p="urn:p"><q:b/></a>`,
	} {
		root, err := parseXML([]byte(bad))
		if err == nil {
			// An undeclared prefix parses; canonicalizing it fails.
			if _, err = (c14n{exclusive: true}).canonicalize(root, nil); err == nil {
				t.Errorf("%q was accepted", bad)
			}
		}
	}
	root, err := parseXML([]byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<!-- c -->\n" + `<a:r xmlns:a="urn:a"><a:c>t</a:c></a:r>` + "\n"))
	if err != nil || !root.is("urn:a", "r") || root.child("urn:a", "c").content() != "t" {
		t.Errorf("a good document: %v %+v", err, root)
	}
}
