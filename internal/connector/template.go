// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Templates are strings with placeholders: {{name}} is a setting (or
// window.start, window.end, cursor), {{window.start|unix}} a time as
// epoch seconds. Filters: rfc3339 (the default for times), unix,
// unix_ms, date (YYYY-MM-DD), datetime (YYYY-MM-DDTHH:MM:SS in UTC
// without a zone, as Microsoft 365's content listing wants).
var placeholderRe = regexp.MustCompile(`\{\{\s*([a-z][a-z0-9_.]*)\s*(?:\|\s*([a-z0-9_]+)\s*)?\}\}`)

var filters = map[string]bool{"rfc3339": true, "unix": true, "unix_ms": true, "date": true, "datetime": true}

func templateVars(t string) []string {
	var out []string
	for _, m := range placeholderRe.FindAllStringSubmatch(t, -1) {
		out = append(out, m[1])
	}
	return out
}

func checkTemplate(t string) error {
	for _, m := range placeholderRe.FindAllStringSubmatch(t, -1) {
		if m[2] != "" && !filters[m[2]] {
			return fmt.Errorf("%q: the filter %s is not one of rfc3339, unix, unix_ms, date, datetime", t, m[2])
		}
	}
	rest := placeholderRe.ReplaceAllString(t, "")
	if strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
		return fmt.Errorf("%q: a placeholder that does not read", t)
	}
	return nil
}

// vars are a template's values: the settings and the window.
type vars struct {
	settings map[string]string
	start    time.Time
	end      time.Time
	cursor   string
}

func (v vars) value(name, filter string) (string, bool) {
	var t time.Time
	switch name {
	case "window.start":
		t = v.start
	case "window.end":
		t = v.end
	case "cursor":
		return v.cursor, false
	default:
		return v.settings[name], false
	}
	switch filter {
	case "unix":
		return strconv.FormatInt(t.Unix(), 10), true
	case "unix_ms":
		return strconv.FormatInt(t.UnixMilli(), 10), true
	case "date":
		return t.UTC().Format("2006-01-02"), false
	case "datetime":
		return t.UTC().Format("2006-01-02T15:04:05"), false
	}
	return t.UTC().Format(time.RFC3339), false
}

// render fills a template; escape is applied to every value (path
// escaping in a URL's path, nothing elsewhere).
func (v vars) render(t string, escape func(string) string) string {
	return placeholderRe.ReplaceAllStringFunc(t, func(m string) string {
		sm := placeholderRe.FindStringSubmatch(m)
		s, _ := v.value(sm[1], sm[2])
		if escape != nil {
			return escape(s)
		}
		return s
	})
}

// single says whether a template is exactly one placeholder, and its
// value and whether that is a number.
func (v vars) single(t string) (val string, number, ok bool) {
	m := placeholderRe.FindStringSubmatch(strings.TrimSpace(t))
	if m == nil || m[0] != strings.TrimSpace(t) {
		return "", false, false
	}
	val, number = v.value(m[1], m[2])
	return val, number, true
}

// renderURL fills a URL template: a value in the host part (a host
// setting) is put in as it is, a value in the path is path-escaped, and
// the query part is left to the request's query map.
func (v vars) renderURL(t string) (string, error) {
	scheme, rest, _ := strings.Cut(t, "://")
	host, path, _ := strings.Cut(rest, "/")
	out := scheme + "://" + v.render(host, nil)
	if path != "" || strings.HasSuffix(rest, "/") || strings.Contains(rest, "/") {
		out += "/" + v.render(path, url.PathEscape)
	}
	u, err := url.Parse(out)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("%q is not an https URL", out)
	}
	return u.String(), nil
}

// renderBody fills a JSON body's strings; a string that is one
// placeholder coming out empty is left out, and one with a number filter
// becomes a number.
func (v vars) renderBody(body any) any {
	switch x := body.(type) {
	case string:
		if val, number, ok := v.single(x); ok {
			if val == "" {
				return nil
			}
			if number {
				n, _ := strconv.ParseInt(val, 10, 64) // cannot fail: a number filter writes digits
				return n
			}
			return val
		}
		return v.render(x, nil)
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if r := v.renderBody(e); r != nil {
				out[k] = r
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			out = append(out, v.renderBody(e))
		}
		return out
	}
	return body
}
