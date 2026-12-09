// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// stixObject is the part of a STIX 2.1 object the parser reads.
type stixObject struct {
	Type           string            `json:"type"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Description    string            `json:"description"`
	Pattern        string            `json:"pattern"`
	PatternType    string            `json:"pattern_type"`
	Confidence     *int              `json:"confidence"`
	Labels         []string          `json:"labels"`
	IndicatorTypes []string          `json:"indicator_types"`
	ValidFrom      string            `json:"valid_from"`
	ValidUntil     string            `json:"valid_until"`
	Created        string            `json:"created"`
	Modified       string            `json:"modified"`
	Revoked        bool              `json:"revoked"`
	Value          string            `json:"value"`
	Hashes         map[string]string `json:"hashes"`
	ExternalRefs   []struct {
		URL string `json:"url"`
	} `json:"external_references"`
}

// patternRe finds the comparisons of a STIX pattern that name a value:
// `ipv4-addr:value = '198.51.100.1'`, `file:hashes.'SHA-256' = '...'`,
// `domain-name:value IN ('a.example', 'b.example')`.
var (
	patternRe = regexp.MustCompile(`([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*(=|IN)\s*('(?:[^'\\]|\\.)*'|\((?:[^)'\\]|'(?:[^'\\]|\\.)*')*\))`)
	quotedRe  = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`)
)

// stixPaths are the object paths a pattern's value is an indicator at,
// and the type it is.
func stixPath(object, path string) string {
	path = strings.ToLower(strings.ReplaceAll(path, "'", ""))
	switch object {
	case "ipv4-addr", "ipv6-addr":
		if path == "value" {
			return TypeIP
		}
	case "domain-name":
		if path == "value" {
			return TypeDomain
		}
	case "url":
		if path == "value" {
			return TypeURL
		}
	case "email-addr":
		if path == "value" {
			return TypeEmail
		}
	case "network-traffic":
		if path == "dst_ref.value" || path == "src_ref.value" {
			return TypeIP
		}
	case "file", "artifact":
		switch path {
		case "hashes.md5":
			return TypeMD5
		case "hashes.sha-1", "hashes.sha1":
			return TypeSHA1
		case "hashes.sha-256", "hashes.sha256":
			return TypeSHA256
		}
	}
	return ""
}

// PatternValues are the indicators a STIX pattern names by equality.
// Comparisons of other kinds (LIKE, MATCHES, ranges) and other object
// paths are left out: they are not values a lookup can match.
func PatternValues(pattern string) []Indicator {
	var out []Indicator
	for _, m := range patternRe.FindAllStringSubmatch(pattern, -1) {
		typ := stixPath(m[1], m[2])
		if typ == "" {
			continue
		}
		for _, q := range quotedRe.FindAllStringSubmatch(m[4], -1) {
			v := strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(q[1])
			out = append(out, Indicator{Type: typ, Value: v})
		}
	}
	return out
}

func stixTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// stixIndicators turns STIX objects into indicators: each indicator's
// pattern values, and the cyber observables that carry a value or
// hashes. Revoked objects and indicators whose valid_until passed are
// left out.
func stixIndicators(objs []stixObject, p *Parsed, now time.Time) {
	for _, o := range objs {
		var found []Indicator
		switch o.Type {
		case "indicator":
			if o.PatternType != "" && o.PatternType != "stix" {
				p.Skipped++
				p.Read++
				continue
			}
			found = PatternValues(o.Pattern)
		case "ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr":
			if typ := stixPath(o.Type, "value"); typ != "" && o.Value != "" {
				found = []Indicator{{Type: typ, Value: o.Value}}
			}
		case "file":
			for k, v := range o.Hashes {
				if typ := stixPath("file", "hashes."+k); typ != "" {
					found = append(found, Indicator{Type: typ, Value: v})
				}
			}
		default:
			continue
		}
		p.Read++
		if len(p.Rows) < sampleRows {
			p.Rows = append(p.Rows, []string{o.Type, o.Name, o.Pattern + o.Value})
		}
		if o.Revoked {
			p.Skipped++
			continue
		}
		until := stixTime(o.ValidUntil)
		if !until.IsZero() && until.Before(now) {
			p.Skipped++
			continue
		}
		if len(found) == 0 {
			p.Skipped++
			continue
		}
		tags := append(append([]string(nil), o.IndicatorTypes...), o.Labels...)
		ref := ""
		for _, r := range o.ExternalRefs {
			if r.URL != "" {
				ref = r.URL
				break
			}
		}
		threat := o.Name
		if threat == "" {
			threat = o.Description
		}
		for _, in := range found {
			if o.Confidence != nil {
				in.Confidence = *o.Confidence
			}
			in.Threat, in.Tags, in.Ref = threat, tags, ref
			in.FirstSeen = stixTime(o.ValidFrom)
			if in.FirstSeen.IsZero() {
				in.FirstSeen = stixTime(o.Created)
			}
			in.LastSeen = stixTime(o.Modified)
			in.ValidUntil = until
			if !in.Clean() {
				p.Skipped++
				continue
			}
			p.Indicators = append(p.Indicators, in)
		}
	}
}

// parseSTIX reads a STIX 2.1 bundle, a list of objects, or a TAXII
// envelope.
func parseSTIX(data []byte) (*Parsed, error) {
	var env struct {
		Type    string       `json:"type"`
		Objects []stixObject `json:"objects"`
	}
	body := bytes.TrimSpace(data)
	p := &Parsed{Columns: []string{"type", "name", "pattern"}}
	if len(body) > 0 && body[0] == '[' {
		if err := json.Unmarshal(body, &env.Objects); err != nil {
			return nil, fmt.Errorf("the STIX objects do not read: %w", err)
		}
	} else if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("the STIX bundle does not read: %w", err)
	}
	stixIndicators(env.Objects, p, time.Now())
	return p, nil
}

// ---- TAXII 2.1 -----------------------------------------------------------------------

// The TAXII 2.1 media type.
const taxiiType = "application/taxii+json;version=2.1"

// Collection is a TAXII collection as discovery lists it.
type Collection struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	CanRead     bool     `json:"can_read"`
	MediaTypes  []string `json:"media_types,omitempty"`
}

// APIRoot is a TAXII API root and its collections.
type APIRoot struct {
	URL         string       `json:"url"`
	Title       string       `json:"title,omitempty"`
	Error       string       `json:"error,omitempty"`
	Collections []Collection `json:"collections"`
}

// Discovery is what a TAXII server says it has.
type Discovery struct {
	Title   string    `json:"title,omitempty"`
	Contact string    `json:"contact,omitempty"`
	Roots   []APIRoot `json:"api_roots"`
	Notes   []string  `json:"notes,omitempty"`
}

// taxiiGet requests a TAXII URL and decodes its JSON.
func (fe *fetcher) taxiiGet(ctx context.Context, u string, v any) (http.Header, error) {
	data, hdr, err := fe.get(ctx, u, taxiiType, 50<<20)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return nil, fmt.Errorf("%s did not answer TAXII JSON: %w", fe.redact(u), err)
	}
	return hdr, nil
}

func resolveRef(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

func slash(u string) string {
	if strings.HasSuffix(u, "/") {
		return u
	}
	return u + "/"
}

// Discover asks a TAXII 2.1 server for its API roots and each root's
// collections. The URL may be the discovery endpoint (…/taxii2/) or an
// API root itself.
func (fe *fetcher) Discover(ctx context.Context, server string) (*Discovery, error) {
	var disc struct {
		Title    string   `json:"title"`
		Contact  string   `json:"contact"`
		Default  string   `json:"default"`
		APIRoots []string `json:"api_roots"`
	}
	d := &Discovery{}
	server = slash(server)
	var roots []string
	if _, err := fe.taxiiGet(ctx, server, &disc); err == nil && (len(disc.APIRoots) > 0 || disc.Default != "") {
		d.Title, d.Contact = disc.Title, disc.Contact
		for _, r := range append([]string{disc.Default}, disc.APIRoots...) {
			if r == "" {
				continue
			}
			r = slash(resolveRef(server, r))
			dup := false
			for _, x := range roots {
				dup = dup || x == r
			}
			if !dup {
				roots = append(roots, r)
			}
		}
	} else {
		roots = []string{server}
		d.Notes = append(d.Notes, "no discovery document there; read as an API root")
	}
	for _, r := range roots {
		root := APIRoot{URL: r}
		var info struct {
			Title string `json:"title"`
		}
		if _, err := fe.taxiiGet(ctx, r, &info); err == nil {
			root.Title = info.Title
		}
		var cols struct {
			Collections []Collection `json:"collections"`
		}
		if _, err := fe.taxiiGet(ctx, r+"collections/", &cols); err != nil {
			root.Error = err.Error()
		} else {
			root.Collections = cols.Collections
			if root.Collections == nil {
				root.Collections = []Collection{}
			}
		}
		d.Roots = append(d.Roots, root)
	}
	if len(d.Roots) == 1 && d.Roots[0].Error != "" {
		return nil, errors.New(d.Roots[0].Error)
	}
	return d, nil
}

// maxTAXIIPages bounds one refresh's pages.
const maxTAXIIPages = 200

// taxiiObjects reads a collection's objects added after a date ("" for
// all), following the server's pages up to maxPages, and parses them as
// STIX.
func (fe *fetcher) taxiiObjects(ctx context.Context, root, collection, after string, limit, maxPages int) (*Parsed, int64, error) {
	p := &Parsed{Format: FormatSTIX, Columns: []string{"type", "name", "pattern"}}
	base := slash(root) + "collections/" + url.PathEscape(collection) + "/objects/"
	next := ""
	var total int64
	for page := 0; page < maxPages; page++ {
		q := url.Values{}
		if after != "" {
			q.Set("added_after", after)
		}
		if next != "" {
			q.Set("next", next)
		}
		if limit > 0 {
			q.Set("limit", fmt.Sprint(limit))
		}
		u := base
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		var env struct {
			More    bool         `json:"more"`
			Next    string       `json:"next"`
			Objects []stixObject `json:"objects"`
		}
		data, hdr, err := fe.get(ctx, u, taxiiType, MaxFetchBytes)
		if err != nil {
			return nil, total, err
		}
		total += int64(len(data))
		if err := json.Unmarshal(data, &env); err != nil {
			return nil, total, fmt.Errorf("the collection did not answer a TAXII envelope: %w", err)
		}
		stixIndicators(env.Objects, p, time.Now())
		if last := hdr.Get("X-TAXII-Date-Added-Last"); last != "" && last > p.Cursor {
			p.Cursor = last
		}
		if !env.More || env.Next == "" {
			if env.More && env.Next == "" && len(env.Objects) > 0 {
				// A server that pages by date: ask again after the last.
				if last := hdr.Get("X-TAXII-Date-Added-Last"); last != "" && last != after {
					after, next = last, ""
					continue
				}
			}
			return p, total, nil
		}
		next = env.Next
	}
	p.Notes = append(p.Notes, fmt.Sprintf("stopped after %d pages; the next refresh reads on", maxPages))
	return p, total, nil
}
