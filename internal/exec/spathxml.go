// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/spl"
)

// spath over XML in the engine: the same regular expressions as the SQL
// form (spl/spathxml.go, chsql/spathxml.go), so the two read alike.

var (
	xmlDetectRe  = regexp.MustCompile(spl.XMLDetect)
	xmlAnyAttrRe = regexp.MustCompile(spl.XMLAnyAttr)
	xmlTokensRe  = regexp.MustCompile(spl.XMLTokens)
	xmlTagNameRe = regexp.MustCompile(spl.XMLTagName)
	xmlCDATARe   = regexp.MustCompile(spl.XMLCDATA)
	xmlTrimRe    = regexp.MustCompile(spl.XMLTrim)
)

// isXML says spath reads src as XML.
func isXML(src string) bool { return xmlDetectRe.MatchString(src) }

// xmlElem is one element a path reached: its start tag's attributes and
// its content.
type xmlElem struct{ attrs, content string }

// spathXMLValue follows steps through the XML text src as the SQL form
// does (chsql.xmlPath): a string, or with {} a multivalue; nil when
// nothing is there.
func spathXMLValue(src string, steps []spl.PathStep) any {
	cur := []xmlElem{{content: src}}
	multi := false
	var vals []string
	attr := false
	for _, st := range steps {
		switch {
		case st.Attr != "":
			attr = true
			re := regexp.MustCompile(spl.XMLAttr(st.Attr))
			for _, e := range cur {
				if m := re.FindStringSubmatch(e.attrs); m != nil {
					vals = append(vals, decodeXML(m[1]+m[2]))
				}
			}
		case st.Each:
			multi = true
		case st.Indexed:
			if st.Index < 1 || st.Index > len(cur) {
				cur = nil
			} else {
				cur = cur[st.Index-1 : st.Index]
			}
		default:
			re := regexp.MustCompile(spl.XMLElement(st.Key))
			var next []xmlElem
			for _, e := range cur {
				for _, m := range re.FindAllStringSubmatch(e.content, -1) {
					next = append(next, xmlElem{attrs: m[1], content: m[2]})
				}
			}
			cur = next
		}
	}
	if !attr {
		for _, e := range cur {
			vals = append(vals, xmlText(e.content))
		}
	}
	out := []any{}
	for _, v := range vals {
		if v != "" {
			out = append(out, v)
		}
	}
	if multi {
		return out
	}
	if len(out) == 0 {
		return nil
	}
	return out[0]
}

// xmlText is the value of an element's content, as chsql.xmlText: a
// CDATA section's text, content with child elements trimmed, text
// trimmed with its entities decoded.
func xmlText(s string) string {
	if m := xmlCDATARe.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	t := xmlTrimRe.ReplaceAllString(s, "")
	if strings.Contains(s, "<") {
		return t
	}
	return decodeXML(t)
}

// spathXMLFields collects every field spath without a path reads from
// the XML text src, as chsql.xmlPairs does: element text under its path
// from the root, attributes under the element's path and {@name}.
func spathXMLFields(src string, fields map[string][]any, order *[]string) {
	add := func(name, value string) {
		if name == "" {
			return
		}
		if _, seen := fields[name]; !seen {
			*order = append(*order, name)
		}
		fields[name] = append(fields[name], value)
	}
	var stack []string
	for _, t := range xmlTokensRe.FindAllString(src, -1) {
		switch {
		case strings.HasPrefix(t, "<![CDATA["):
			add(strings.Join(stack, "."), t[9:len(t)-3])
		case strings.HasPrefix(t, "<?"), strings.HasPrefix(t, "<!"):
		case strings.HasPrefix(t, "</"):
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case strings.HasPrefix(t, "<"):
			name := ""
			if m := xmlTagNameRe.FindStringSubmatch(t); m != nil {
				name = m[1]
			}
			elem := strings.Join(append(append([]string(nil), stack...), name), ".")
			for _, m := range xmlAnyAttrRe.FindAllStringSubmatch(t, -1) {
				add(elem+"{@"+m[1]+"}", decodeXML(m[2]+m[3]))
			}
			if !strings.HasSuffix(t, "/>") {
				stack = append(stack, name)
			}
		default:
			if v := xmlTrimRe.ReplaceAllString(t, ""); v != "" {
				add(strings.Join(stack, "."), decodeXML(v))
			}
		}
	}
}

// decodeXML replaces the five predefined entities and numeric character
// references, leaving anything else as it is, as ClickHouse's
// decodeXMLComponent does.
func decodeXML(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '&' {
			b.WriteByte(s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i:], ';')
		if end < 0 {
			b.WriteString(s[i:])
			break
		}
		ent := s[i+1 : i+end]
		repl, ok := "", true
		switch ent {
		case "lt":
			repl = "<"
		case "gt":
			repl = ">"
		case "amp":
			repl = "&"
		case "quot":
			repl = `"`
		case "apos":
			repl = "'"
		default:
			repl, ok = numericRef(ent)
		}
		if !ok {
			b.WriteByte('&')
			i++
			continue
		}
		b.WriteString(repl)
		i += end + 1
	}
	return b.String()
}

// numericRef is the character of a reference such as #65 or #x42.
func numericRef(ent string) (string, bool) {
	if !strings.HasPrefix(ent, "#") || len(ent) < 2 {
		return "", false
	}
	var n uint64
	var err error
	if ent[1] == 'x' || ent[1] == 'X' {
		n, err = strconv.ParseUint(ent[2:], 16, 32)
	} else {
		n, err = strconv.ParseUint(ent[1:], 10, 32)
	}
	if err != nil || !utf8.ValidRune(rune(n)) {
		return "", false
	}
	return string(rune(n)), true
}
