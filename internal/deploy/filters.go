// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// Saved filters of the fleet view (docs/AGENT.md, "The fleet"): a name
// for a search and its filters, shared by everyone who sees the Agents
// page, in agent-filters.json.

import (
	"slices"
	"strings"
	"time"
)

const filtersDoc = "agent-filters.json"

// MaxFilters is how many saved filters there may be.
const MaxFilters = 100

// Filter is a saved filter: the fleet view's query parameters by name
// (q, status, os, version, group, tag, proxy, sort, dir).
type Filter struct {
	Name    string            `json:"name"`
	Params  map[string]string `json:"params"`
	By      string            `json:"by,omitempty"`
	Created time.Time         `json:"created"`
}

// filterParams are the parameters a saved filter keeps.
var filterParams = []string{"q", "status", "os", "version", "group", "tag", "proxy", "sort", "dir"}

// Filters lists the saved filters by name.
func (r *Registry) Filters() ([]Filter, error) {
	all, err := cached[[]Filter](r, filtersDoc)
	out := append([]Filter{}, all...)
	slices.SortFunc(out, func(a, b Filter) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, err
}

// SaveFilter saves a filter under a name, replacing one of that name.
func (r *Registry) SaveFilter(name string, params map[string]string, by string) (Filter, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\n\r\x00/") {
		return Filter{}, invalid("a filter's name is 1 to 80 characters, without '/'")
	}
	kept := map[string]string{}
	for k, v := range params {
		if !slices.Contains(filterParams, k) {
			return Filter{}, invalid("a filter keeps %s, not %s", strings.Join(filterParams, ", "), k)
		}
		if len(v) > 1000 {
			return Filter{}, invalid("%s is at most 1000 characters", k)
		}
		if v != "" {
			kept[k] = v
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var all []Filter
	if err := getJSON(r, filtersDoc, &all); err != nil {
		return Filter{}, err
	}
	f := Filter{Name: name, Params: kept, By: by, Created: r.Now().UTC().Truncate(time.Second)}
	if i := slices.IndexFunc(all, func(x Filter) bool { return x.Name == name }); i >= 0 {
		all[i] = f
	} else {
		if len(all) >= MaxFilters {
			return Filter{}, invalid("there are %d saved filters, the most", MaxFilters)
		}
		all = append(all, f)
	}
	return f, r.put(filtersDoc, all)
}

// DeleteFilter removes a saved filter.
func (r *Registry) DeleteFilter(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var all []Filter
	if err := getJSON(r, filtersDoc, &all); err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(x Filter) bool { return x.Name == name })
	if i < 0 {
		return ErrNotFound
	}
	return r.put(filtersDoc, slices.Delete(all, i, i+1))
}
