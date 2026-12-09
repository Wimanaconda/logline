// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"

	"github.com/Wimanaconda/logline/internal/spl"
)

// spath over XML (spl/spathxml.go has the expressions and the reading).
// Whether an input is XML is known only per event, so both readings are
// compiled and the event's text picks one: the column's type is the same
// either way, a value (or with {} a multivalue) per event.

// isXML is the condition that src, a string, is XML for spath.
func isXML(src string) string {
	return "match(" + src + ", " + lit(spl.XMLDetect) + ")"
}

// xmlTrim trims the white space around s, tabs and line breaks included
// (trimBoth trims spaces only).
func xmlTrim(s string) string {
	return "replaceRegexpAll(" + s + ", " + lit(spl.XMLTrim) + ", '')"
}

// xmlText is the value spath gives an element's content s: a CDATA
// section's text as it is; content with child elements trimmed and
// otherwise as it is; text trimmed with its entities decoded.
func xmlText(s string) string {
	return "multiIf(match(" + s + ", " + lit(spl.XMLCDATA) + "), replaceRegexpOne(" + s + ", " + lit(spl.XMLCDATA) + ", '\\\\1'), " +
		"position(" + s + ", '<') > 0, " + xmlTrim(s) + ", decodeXMLComponent(" + xmlTrim(s) + "))"
}

// xmlPath compiles an spath path over the XML text src. Each key steps
// into every element of that name inside what the path reached so far
// (the first key may be the root element, or any element below it); {}
// marks the result multivalue and otherwise changes nothing, since every
// element is reached anyway; {N} keeps the Nth of what was reached,
// counting from 1; {@name} is that attribute of each. Without {} the
// value is the first one reached; with it, every one. Empty values are no
// values.
func xmlPath(src string, steps []spl.PathStep) (string, Kind) {
	// cur is an Array(Tuple(String, String)): per element reached, its
	// start tag's attributes and its content (a tuple, since arrayFlatten
	// flattens nested arrays all the way down).
	cur := "[('', " + src + ")]"
	multi := false
	var vals string
	for _, st := range steps {
		switch {
		case st.Attr != "":
			re := lit(spl.XMLAttr(st.Attr))
			vals = "arrayMap(__x -> decodeXMLComponent(arrayStringConcat(extractAllGroupsVertical(__x.1, " + re + ")[1])), arrayFilter(__x -> match(__x.1, " + re + "), " + cur + "))"
		case st.Each:
			multi = true
		case st.Indexed && st.Index < 1:
			cur = "CAST([], 'Array(Tuple(String, String))')"
		case st.Indexed:
			cur = fmt.Sprintf("arraySlice(%s, %d, 1)", cur, st.Index)
		default:
			cur = "arrayFlatten(arrayMap(__x -> arrayMap(__g -> (__g[1], __g[2]), extractAllGroupsVertical(__x.2, " + lit(spl.XMLElement(st.Key)) + ")), " + cur + "))"
		}
	}
	if vals == "" {
		vals = "arrayMap(__x -> " + xmlText("__x.2") + ", " + cur + ")"
	}
	vals = "arrayFilter(__v -> __v != '', " + vals + ")"
	if multi {
		return vals, KArray
	}
	return "arrayElementOrNull(" + vals + ", 1)", KString
}

// xmlPairsAlias names xmlPairs in the layer of spath without a path.
const xmlPairsAlias = "__spath_xml"

// xmlPairs is every field spath without a path reads from src when it is
// XML, as (name, value) pairs in document order, and none otherwise:
// each element's text under its path from the root (catalog.book.title),
// each attribute under its element's path and {@name}
// (catalog.book{@id}). It folds the tokens with a stack of the open
// elements' names.
func xmlPairs(src string) string {
	tag := "extract(__t, " + lit(spl.XMLTagName) + ")"
	path := "arrayStringConcat(__a.1, '.')"
	attrs := "arrayMap(__g -> (concat(arrayStringConcat(arrayPushBack(__a.1, " + tag + "), '.'), '{@', __g[1], '}'), decodeXMLComponent(concat(__g[2], __g[3]))), " +
		"extractAllGroupsVertical(__t, " + lit(spl.XMLAnyAttr) + "))"
	step := "multiIf(" +
		"startsWith(__t, '<![CDATA['), (__a.1, arrayPushBack(__a.2, (" + path + ", substring(__t, 10, length(__t) - 12)))), " +
		"startsWith(__t, '<?') OR startsWith(__t, '<!'), __a, " +
		"startsWith(__t, '</'), (arrayPopBack(__a.1), __a.2), " +
		"startsWith(__t, '<'), (if(endsWith(__t, '/>'), __a.1, arrayPushBack(__a.1, " + tag + ")), arrayConcat(__a.2, " + attrs + ")), " +
		xmlTrim("__t") + " = '', __a, " +
		"(__a.1, arrayPushBack(__a.2, (" + path + ", decodeXMLComponent(" + xmlTrim("__t") + ")))))"
	pairs := "arrayFold((__a, __t) -> " + step + ", extractAll(" + src + ", " + lit(spl.XMLTokens) + "), " +
		"(CAST([], 'Array(String)'), CAST([], 'Array(Tuple(String, String))'))).2"
	// Text outside every element (after the root closed) has no path.
	pairs = "arrayFilter(__p -> __p.1 != '', " + pairs + ")"
	return "if(" + isXML(src) + ", " + pairs + ", CAST([], 'Array(Tuple(String, String))'))"
}

// xmlObject is the JSON object text of the pairs xmlPairs gives, under
// the name pairs: a name met once its value, one met more than once a
// JSON array of its values in order.
func xmlObject(pairs string) string {
	names := "arrayDistinct(arrayMap(__p -> __p.1, " + pairs + "))"
	value := "if(countEqual(arrayMap(__p -> __p.1, " + pairs + "), __k) = 1, toJSONString(arrayFirst(__p -> __p.1 = __k, " + pairs + ").2), " +
		"toJSONString(arrayMap(__p -> __p.2, arrayFilter(__p -> __p.1 = __k, " + pairs + "))))"
	return "concat('{', arrayStringConcat(arrayMap(__k -> concat(toJSONString(__k), ':', " + value + "), " + names + "), ','), '}')"
}
