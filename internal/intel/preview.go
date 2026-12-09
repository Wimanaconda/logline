// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"fmt"
	"strings"
)

// Preview is a source read the way a refresh reads it, before it is a
// feed: what the parser saw and what it found.
type Preview struct {
	*Parsed
	Bytes  int64          `json:"bytes"`
	Count  int            `json:"count"`
	ByType map[string]int `json:"by_type"`
	Sample []Indicator    `json:"sample"`
	// Kept is how many the feed's type filter keeps.
	Kept int `json:"kept"`
}

// previewSample is how many indicators a preview shows.
const previewSample = 25

// Preview reads a would-be feed's source (text given for a list) and
// says what it holds; nothing is stored. A preset's URL and form are
// the preset's.
func (m *Manager) Preview(ctx context.Context, f Feed, text string) (*Preview, error) {
	if f.Kind == KindPreset {
		p, ok := PresetByID(f.Preset)
		if !ok {
			return nil, invalid("no preset %q", f.Preset)
		}
		f.URL, f.Format = p.URL, p.Format
		if f.Mapping == nil {
			f.Mapping = cloneMapping(p.Mapping)
		}
		if p.NeedsKey {
			f.Auth.Kind = "key"
			if strings.TrimSpace(f.Auth.Secret) == "" {
				return nil, invalid("%s needs your key: %s", p.Name, p.KeyHelp)
			}
		}
	}
	var parsed *Parsed
	var size int64
	switch f.Kind {
	case KindList:
		if strings.TrimSpace(text) == "" {
			return nil, invalid("paste or upload indicators to read")
		}
		if len(text) > MaxFetchBytes {
			return nil, invalid("the text is larger than %d MiB", MaxFetchBytes>>20)
		}
		p, err := Parse([]byte(text), f.Format, f.Mapping)
		if err != nil {
			return nil, invalid("%v", err)
		}
		parsed, size = p, int64(len(text))
	case KindTAXII:
		if err := checkURL(f.URL); err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.Collection) == "" {
			return nil, invalid("choose a collection")
		}
		fe := &fetcher{client: m.client(), auth: f.Auth, secret: f.Auth.Secret}
		p, n, err := fe.taxiiObjects(ctx, f.URL, f.Collection, "", 200, 1)
		if err != nil {
			return nil, err
		}
		parsed, size = p, n
	case KindURL, KindPreset:
		if err := checkURL(f.URL); err != nil {
			return nil, err
		}
		fe := &fetcher{client: m.client(), auth: f.Auth, secret: f.Auth.Secret}
		data, _, err := fe.get(ctx, f.URL, "", MaxFetchBytes)
		if err != nil {
			return nil, err
		}
		p, err := Parse(data, f.Format, f.Mapping)
		if err != nil {
			return nil, invalid("%v", err)
		}
		parsed, size = p, int64(len(data))
	default:
		return nil, invalid("kind %q: preset, url, taxii or list", f.Kind)
	}
	pv := &Preview{Parsed: parsed, Bytes: size, Count: len(parsed.Indicators), ByType: map[string]int{}, Sample: []Indicator{}}
	types, err := checkTypes(f.Types)
	if err != nil {
		return nil, err
	}
	for _, in := range parsed.Indicators {
		pv.ByType[in.Type]++
		if len(types) == 0 || contains(types, in.Type) {
			pv.Kept++
			if len(pv.Sample) < previewSample {
				pv.Sample = append(pv.Sample, in)
			}
		}
	}
	if pv.Count == 0 && parsed.Read > 0 {
		pv.Notes = append(pv.Notes, fmt.Sprintf("none of the %d rows read held an indicator: check the format and the column mapping", parsed.Read))
	}
	return pv, nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// Discover lists a TAXII server's API roots and collections, with the
// authentication given (its secret as typed).
func (m *Manager) Discover(ctx context.Context, server string, a Auth) (*Discovery, error) {
	if err := checkURL(server); err != nil {
		return nil, err
	}
	if a.Kind == "key" {
		return nil, invalid("a TAXII server takes a header or basic authentication")
	}
	fe := &fetcher{client: m.client(), auth: a, secret: a.Secret}
	return fe.Discover(ctx, server)
}

// BuildTracked is Build with its progress kept as "_build", for the
// page's builds.
func (m *Manager) BuildTracked(ctx context.Context, by string) (Active, error) {
	if err := m.begin("_build", by, "building"); err != nil {
		return Active{}, err
	}
	a, err := m.Build(ctx, by, true)
	if err == ErrNone {
		m.end("_build", nil)
	} else {
		m.end("_build", err)
	}
	return a, err
}

// OnlyFrom counts the build's indicators that one feed alone lists:
// what removing it takes away.
func (m *Manager) OnlyFrom(ctx context.Context, id string) (int64, error) {
	a, err := m.ActiveDoc()
	if err != nil || a.Version == 0 {
		return 0, err
	}
	n, err := m.first()
	if err != nil {
		return 0, err
	}
	res, err := n.Client.Query(ctx, fmt.Sprintf("SELECT count() FROM %s.%s WHERE `version` = %d AND `feeds` = %s", q(m.DB), q(ActiveTable), a.Version, lit(id)))
	if err != nil {
		return 0, err
	}
	if len(res.Rows) == 1 {
		return toInt(res.Rows[0][0]), nil
	}
	return 0, nil
}
