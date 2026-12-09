// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// A small document model for XML signatures (xmldsig.go). SAML messages
// are signed over their canonical form, and canonicalization needs what
// encoding/xml's Unmarshal throws away: the prefixes as written, the
// namespace declarations, the whitespace between elements. The tree
// below keeps all of it, from Decoder.RawToken, and renders it in the
// two canonical forms signatures use: exclusive (what every identity
// provider emits) and inclusive (the specification's default).

const (
	xmlElem = iota
	xmlText
	xmlComment
	xmlPI
)

// XML namespaces that come up.
const (
	nsXML   = "http://www.w3.org/XML/1998/namespace"
	nsDS    = "http://www.w3.org/2000/09/xmldsig#"
	nsEC    = "http://www.w3.org/2001/10/xml-exc-c14n#"
	nsSAML  = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsSAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsMD    = "urn:oasis:names:tc:SAML:2.0:metadata"
)

type xmlNode struct {
	kind          int
	prefix, local string    // element
	attrs         []xmlAttr // without the namespace declarations
	ns            []xmlNS   // namespace declarations on this element
	children      []*xmlNode
	parent        *xmlNode
	text          string // text, comment or processing instruction data
	target        string // processing instruction
}

type xmlAttr struct{ prefix, local, value string }

// xmlNS is a namespace declaration; the default namespace has the empty
// prefix.
type xmlNS struct{ prefix, uri string }

// maxXML bounds a document the engine parses: a SAML response with a
// few attributes is a few kilobytes, metadata some tens.
const maxXML = 1 << 20

// parseXML reads a document into the tree. Entities beyond the five
// predefined ones, document type declarations and other directives are
// refused: a signed message needs none, and they are where XML attacks
// start.
func parseXML(data []byte) (*xmlNode, error) {
	if len(data) > maxXML {
		return nil, errors.New("the document is larger than 1 MiB")
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	root := &xmlNode{kind: xmlElem} // a holder for the document's children
	cur := root
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("malformed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xmlNode{kind: xmlElem, prefix: t.Name.Space, local: t.Name.Local, parent: cur}
			for _, a := range t.Attr {
				switch {
				case a.Name.Space == "xmlns":
					// Namespaces in XML 1.0 has no way to undeclare a
					// prefix; canonicalization would drop the empty
					// declaration and leave the prefix unbound.
					if a.Value == "" {
						return nil, fmt.Errorf("malformed XML: the prefix %s is declared empty", a.Name.Local)
					}
					n.ns = append(n.ns, xmlNS{a.Name.Local, a.Value})
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					n.ns = append(n.ns, xmlNS{"", a.Value})
				default:
					n.attrs = append(n.attrs, xmlAttr{a.Name.Space, a.Name.Local, a.Value})
				}
			}
			cur.children = append(cur.children, n)
			cur = n
		case xml.EndElement:
			if cur == root || cur.prefix != t.Name.Space || cur.local != t.Name.Local {
				return nil, fmt.Errorf("malformed XML: unexpected end of %s", qname(t.Name.Space, t.Name.Local))
			}
			cur = cur.parent
		case xml.CharData:
			if cur == root {
				continue // whitespace around the root element
			}
			if k := len(cur.children); k > 0 && cur.children[k-1].kind == xmlText {
				cur.children[k-1].text += string(t)
			} else {
				cur.children = append(cur.children, &xmlNode{kind: xmlText, text: string(t), parent: cur})
			}
		case xml.Comment:
			if cur != root {
				cur.children = append(cur.children, &xmlNode{kind: xmlComment, text: string(t), parent: cur})
			}
		case xml.ProcInst:
			if t.Target == "xml" {
				continue
			}
			if cur != root {
				cur.children = append(cur.children, &xmlNode{kind: xmlPI, target: t.Target, text: string(t.Inst), parent: cur})
			}
		case xml.Directive:
			return nil, errors.New("the document has a DOCTYPE or another directive, which is refused")
		}
	}
	if cur != root {
		return nil, fmt.Errorf("malformed XML: %s is not closed", qname(cur.prefix, cur.local))
	}
	var elems []*xmlNode
	for _, c := range root.children {
		if c.kind == xmlElem {
			elems = append(elems, c)
		}
	}
	if len(elems) != 1 {
		return nil, errors.New("the document does not have exactly one root element")
	}
	elems[0].parent = nil
	return elems[0], nil
}

func qname(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

// resolve finds the namespace a prefix is bound to at this element.
func (n *xmlNode) resolve(prefix string) (string, bool) {
	if prefix == "xml" {
		return nsXML, true
	}
	for e := n; e != nil; e = e.parent {
		for _, d := range e.ns {
			if d.prefix == prefix {
				return d.uri, true
			}
		}
	}
	return "", prefix == ""
}

// is says whether the element is the named one.
func (n *xmlNode) is(ns, local string) bool {
	if n.kind != xmlElem || n.local != local {
		return false
	}
	uri, _ := n.resolve(n.prefix)
	return uri == ns
}

// child returns the first child element of that name, or nil.
func (n *xmlNode) child(ns, local string) *xmlNode {
	for _, c := range n.children {
		if c.is(ns, local) {
			return c
		}
	}
	return nil
}

// elems returns every child element of that name.
func (n *xmlNode) elems(ns, local string) []*xmlNode {
	var out []*xmlNode
	for _, c := range n.children {
		if c.is(ns, local) {
			out = append(out, c)
		}
	}
	return out
}

// attr returns an attribute without a namespace, "" when absent.
func (n *xmlNode) attr(local string) string {
	for _, a := range n.attrs {
		if a.prefix == "" && a.local == local {
			return a.value
		}
	}
	return ""
}

// content is the element's text, with child elements' text joined.
func (n *xmlNode) content() string {
	var b strings.Builder
	for _, c := range n.children {
		switch c.kind {
		case xmlText:
			b.WriteString(c.text)
		case xmlElem:
			b.WriteString(c.content())
		}
	}
	return b.String()
}

// walk calls f for every element in document order, the node first.
func (n *xmlNode) walk(f func(*xmlNode)) {
	if n.kind != xmlElem {
		return
	}
	f(n)
	for _, c := range n.children {
		c.walk(f)
	}
}

// ---- canonicalization -----------------------------------------------------------

// Canonicalization methods and transforms (by algorithm URI).
const (
	algC14N          = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	algC14NComments  = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
	algC14N11        = "http://www.w3.org/2006/12/xml-c14n11"
	algExcC14N       = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algExcC14NCmts   = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
	algEnveloped     = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	defaultC14N      = algC14N
	inclusiveDefault = "#default"
)

// c14n is a canonicalization: which form, and for the exclusive one the
// prefixes treated inclusively (InclusiveNamespaces PrefixList).
type c14n struct {
	exclusive bool
	inclusive []string
}

// c14nFor reads a canonicalization method or transform element.
func c14nFor(alg string, elem *xmlNode) (c14n, error) {
	switch alg {
	case algC14N, algC14NComments, algC14N11:
		return c14n{}, nil
	case algExcC14N, algExcC14NCmts:
		c := c14n{exclusive: true}
		if elem != nil {
			if inc := elem.child(nsEC, "InclusiveNamespaces"); inc != nil {
				c.inclusive = strings.Fields(inc.attr("PrefixList"))
			}
		}
		return c, nil
	}
	return c14n{}, fmt.Errorf("unsupported canonicalization %q", alg)
}

// canonicalize renders the subtree at n in canonical form, without
// comments, leaving out the element omit (the enveloped signature) and
// its subtree.
func (c c14n) canonicalize(n *xmlNode, omit *xmlNode) ([]byte, error) {
	var b bytes.Buffer
	w := &c14nWriter{c: c, omit: omit, b: &b}
	if err := w.element(n, map[string]string{}, true); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type c14nWriter struct {
	c    c14n
	omit *xmlNode
	b    *bytes.Buffer
}

// element renders one element. rendered maps each prefix to the
// namespace the nearest output ancestor rendered it with; apex says the
// element is the root of the rendered subset, which in the inclusive
// form inherits its ancestors' xml: attributes.
func (w *c14nWriter) element(n *xmlNode, rendered map[string]string, apex bool) error {
	if n == w.omit {
		return nil
	}
	// The namespaces to render on this element.
	var decls []xmlNS
	want := map[string]bool{}
	if w.c.exclusive {
		want[n.prefix] = true
		for _, a := range n.attrs {
			if a.prefix != "" && a.prefix != "xml" {
				want[a.prefix] = true
			}
		}
		for _, p := range w.c.inclusive {
			if p == inclusiveDefault {
				p = ""
			}
			if _, ok := n.resolve(p); ok {
				want[p] = true
			}
		}
	} else {
		// Every namespace in scope.
		for e := n; e != nil; e = e.parent {
			for _, d := range e.ns {
				want[d.prefix] = true
			}
		}
		want[n.prefix] = true
	}
	for p := range want {
		if p == "xml" {
			continue
		}
		uri, ok := n.resolve(p)
		if !ok {
			return fmt.Errorf("the prefix %q is not declared", p)
		}
		if uri != rendered[p] {
			decls = append(decls, xmlNS{p, uri})
		}
	}
	sort.Slice(decls, func(i, j int) bool { return decls[i].prefix < decls[j].prefix })
	// The attributes, by namespace then name; those without a namespace
	// first. The apex of an inclusive subset inherits xml: attributes.
	attrs := make([]xmlAttr, 0, len(n.attrs))
	attrs = append(attrs, n.attrs...)
	if apex && !w.c.exclusive {
		have := map[string]bool{}
		for _, a := range n.attrs {
			if a.prefix == "xml" {
				have[a.local] = true
			}
		}
		for e := n.parent; e != nil; e = e.parent {
			for _, a := range e.attrs {
				if a.prefix == "xml" && !have[a.local] {
					have[a.local] = true
					attrs = append(attrs, a)
				}
			}
		}
	}
	type sortable struct {
		uri string
		xmlAttr
	}
	sorted := make([]sortable, 0, len(attrs))
	for _, a := range attrs {
		uri := ""
		if a.prefix != "" {
			u, ok := n.resolve(a.prefix)
			if !ok {
				return fmt.Errorf("the prefix %q is not declared", a.prefix)
			}
			uri = u
		}
		sorted = append(sorted, sortable{uri, a})
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].uri != sorted[j].uri {
			return sorted[i].uri < sorted[j].uri
		}
		return sorted[i].local < sorted[j].local
	})

	w.b.WriteByte('<')
	w.b.WriteString(qname(n.prefix, n.local))
	for _, d := range decls {
		if d.prefix == "" {
			w.b.WriteString(` xmlns="`)
		} else {
			w.b.WriteString(` xmlns:` + d.prefix + `="`)
		}
		w.b.WriteString(escapeAttr(d.uri))
		w.b.WriteByte('"')
	}
	for _, a := range sorted {
		w.b.WriteByte(' ')
		w.b.WriteString(qname(a.prefix, a.local))
		w.b.WriteString(`="`)
		w.b.WriteString(escapeAttr(a.value))
		w.b.WriteByte('"')
	}
	w.b.WriteByte('>')
	inner := make(map[string]string, len(rendered)+len(decls))
	for k, v := range rendered {
		inner[k] = v
	}
	for _, d := range decls {
		inner[d.prefix] = d.uri
	}
	for _, ch := range n.children {
		switch ch.kind {
		case xmlElem:
			if err := w.element(ch, inner, false); err != nil {
				return err
			}
		case xmlText:
			w.b.WriteString(escapeText(ch.text))
		case xmlPI:
			w.b.WriteString("<?" + ch.target)
			if ch.text != "" {
				w.b.WriteString(" " + ch.text)
			}
			w.b.WriteString("?>")
		}
	}
	w.b.WriteString("</" + qname(n.prefix, n.local) + ">")
	return nil
}

var (
	textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	attrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
)

func escapeText(s string) string { return textEscaper.Replace(s) }
func escapeAttr(s string) string { return attrEscaper.Replace(s) }
