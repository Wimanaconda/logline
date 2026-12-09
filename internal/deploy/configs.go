// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// Configurations as versioned objects (docs/AGENT.md, "Configurations";
// D310-3). A configuration is a named set of inputs in the agents' own
// format (agent.Input), kept with its versions: every save that changes
// the inputs is a new version, numbered from 1, and the last
// MaxConfigVersions are kept. A group runs a configuration at the version
// deployed to it (Group.Configs); a staged rollout moves it from one
// version to another (configrollout.go). The configuration builder on
// the Agents page writes them; every change is a commit in the
// configuration history (agent-configs/<name>.json).

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

const configsDoc = "agent-configs.json"

// Limits on configurations.
const (
	MaxConfigs        = 200
	MaxConfigVersions = 50
	MaxConfigInputs   = 100
)

// Configuration is one named configuration and its versions.
type Configuration struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Versions    []ConfigVersion `json:"versions"` // oldest first
	Updated     time.Time       `json:"updated"`
	UpdatedBy   string          `json:"updated_by,omitempty"`
}

// ConfigVersion is one version of a configuration: its inputs, what the
// author said of it, when and by whom.
type ConfigVersion struct {
	Version int           `json:"version"`
	Inputs  []agent.Input `json:"inputs"`
	Note    string        `json:"note,omitempty"`
	Created time.Time     `json:"created"`
	By      string        `json:"by,omitempty"`
}

// Latest is the newest version; nil for none.
func (c *Configuration) Latest() *ConfigVersion {
	if len(c.Versions) == 0 {
		return nil
	}
	return &c.Versions[len(c.Versions)-1]
}

// Version finds a version; nil when it is not kept.
func (c *Configuration) Version(v int) *ConfigVersion {
	for i := range c.Versions {
		if c.Versions[i].Version == v {
			return &c.Versions[i]
		}
	}
	return nil
}

func findVersion(all []Configuration, name string, v int) *ConfigVersion {
	for i := range all {
		if all[i].Name == name {
			return all[i].Version(v)
		}
	}
	return nil
}

// InputProblem is a problem of one input of a configuration, by its
// place, for the builder to show beside the field.
type InputProblem struct {
	Input int `json:"input"` // from 0; -1 for the configuration as a whole
	agent.Problem
}

// CheckInputs is every problem of a configuration's inputs, as the
// builder shows them: each input's own (agent.Input.Problems), an id
// used twice, an id with a '/', and too many inputs.
func CheckInputs(inputs []agent.Input) []InputProblem {
	out := []InputProblem{}
	if len(inputs) > MaxConfigInputs {
		out = append(out, InputProblem{Input: -1, Problem: agent.Problem{Field: "inputs", Msg: fmt.Sprintf("a configuration has at most %d inputs", MaxConfigInputs)}})
	}
	seen := map[string]int{}
	for i := range inputs {
		in := &inputs[i]
		if strings.Contains(in.ID, "/") {
			out = append(out, InputProblem{Input: i, Problem: agent.Problem{Field: "id", Msg: "an input's id has no '/'; the configuration's name is put in front"}})
		} else {
			for _, p := range in.Problems() {
				out = append(out, InputProblem{Input: i, Problem: p})
			}
		}
		if j, ok := seen[in.ID]; ok && in.ID != "" {
			out = append(out, InputProblem{Input: i, Problem: agent.Problem{Field: "id", Msg: fmt.Sprintf("input %d has the id %s too", j+1, in.ID)}})
		}
		seen[in.ID] = i
	}
	return out
}

// Render is a version's inputs as an agent runs them: each id behind the
// configuration's name.
func Render(name string, inputs []agent.Input) []agent.Input {
	out := make([]agent.Input, 0, len(inputs))
	for _, in := range inputs {
		in.ID = name + "/" + in.ID
		out = append(out, in)
	}
	return out
}

func (r *Registry) configs() ([]Configuration, error) {
	var all []Configuration
	err := getJSON(r, configsDoc, &all)
	return all, err
}

// Configs lists the configurations by name. The records are shared with
// the cache: a caller changes none of them.
func (r *Registry) Configs() ([]Configuration, error) {
	all, err := cached[[]Configuration](r, configsDoc)
	if err != nil {
		return nil, err
	}
	out := append([]Configuration{}, all...)
	slices.SortFunc(out, func(a, b Configuration) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Config is one configuration, ErrNotFound when there is none.
func (r *Registry) Config(name string) (Configuration, error) {
	all, err := cached[[]Configuration](r, configsDoc)
	if err != nil {
		return Configuration{}, err
	}
	for _, c := range all {
		if c.Name == name {
			return c, nil
		}
	}
	return Configuration{}, ErrNotFound
}

// ErrStale is a save made from a version that is not the latest any
// more: someone saved in between.
var ErrStale = fmt.Errorf("the configuration changed since it was opened; open it again")

// SaveConfig saves a configuration's inputs as its next version, made
// from version base (0 for a new configuration): a different latest
// version is ErrStale. Inputs equal to the latest version's make no new
// version (the description and note may still change). It answers the
// configuration and the version saved.
func (r *Registry) SaveConfig(name, description string, inputs []agent.Input, note string, base int, by string) (Configuration, ConfigVersion, error) {
	if !nameRe.MatchString(name) {
		return Configuration{}, ConfigVersion{}, invalid("a configuration's name is 1 to 63 of a-z, 0-9, _ and -")
	}
	if len(description) > 2000 || len(note) > 2000 {
		return Configuration{}, ConfigVersion{}, invalid("the description and the note are at most 2000 characters")
	}
	if ps := CheckInputs(inputs); len(ps) > 0 {
		p := ps[0]
		if p.Input < 0 {
			return Configuration{}, ConfigVersion{}, invalid("%s", p.Msg)
		}
		return Configuration{}, ConfigVersion{}, invalid("input %d (%s): %s", p.Input+1, inputs[p.Input].ID, p.Msg)
	}
	if inputs == nil {
		inputs = []agent.Input{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	groups, err := r.groups()
	if err != nil {
		return Configuration{}, ConfigVersion{}, err
	}
	if slices.ContainsFunc(groups, func(g Group) bool { return g.Name == name }) {
		// An input's id is "<group>/<input>" or "<configuration>/<input>":
		// the names must not meet.
		return Configuration{}, ConfigVersion{}, invalid("a group is named %s; a configuration takes another name", name)
	}
	all, err := r.configs()
	if err != nil {
		return Configuration{}, ConfigVersion{}, err
	}
	now := r.Now().UTC().Truncate(time.Second)
	idx := slices.IndexFunc(all, func(c Configuration) bool { return c.Name == name })
	if idx < 0 {
		if base != 0 {
			return Configuration{}, ConfigVersion{}, ErrStale
		}
		if len(all) >= MaxConfigs {
			return Configuration{}, ConfigVersion{}, invalid("there are %d configurations, the most", MaxConfigs)
		}
		v := ConfigVersion{Version: 1, Inputs: inputs, Note: note, Created: now, By: by}
		c := Configuration{Name: name, Description: description, Versions: []ConfigVersion{v}, Updated: now, UpdatedBy: by}
		all = append(all, c)
		return c, v, r.put(configsDoc, all)
	}
	c := &all[idx]
	latest := c.Latest()
	if latest == nil || latest.Version != base {
		return Configuration{}, ConfigVersion{}, ErrStale
	}
	c.Description, c.Updated, c.UpdatedBy = description, now, by
	if sameInputs(latest.Inputs, inputs) {
		if note != "" {
			latest.Note = note
		}
		return *c, *latest, r.put(configsDoc, all)
	}
	v := ConfigVersion{Version: latest.Version + 1, Inputs: inputs, Note: note, Created: now, By: by}
	c.Versions = append(c.Versions, v)
	// Old versions go, but never one a group runs or a rollout uses.
	used := r.usedVersions(groups, name)
	for len(c.Versions) > MaxConfigVersions {
		drop := slices.IndexFunc(c.Versions, func(x ConfigVersion) bool { return !used[x.Version] })
		if drop < 0 || drop == len(c.Versions)-1 {
			break
		}
		c.Versions = slices.Delete(c.Versions, drop, drop+1)
	}
	return *c, v, r.put(configsDoc, all)
}

func sameInputs(a, b []agent.Input) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !reflect.DeepEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

// usedVersions are the versions of a configuration the groups run and
// the running rollouts move between. Caller holds r.mu.
func (r *Registry) usedVersions(groups []Group, name string) map[int]bool {
	used := map[int]bool{}
	for _, g := range groups {
		for _, ref := range g.Configs {
			if ref.Name == name {
				used[ref.Version] = true
			}
		}
	}
	if rolls, err := r.configRollouts(); err == nil {
		for _, ro := range rolls {
			if ro.Config == name && ro.active() {
				used[ro.From], used[ro.To] = true, true
			}
		}
	}
	return used
}

// DeleteConfig removes a configuration no group runs.
func (r *Registry) DeleteConfig(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	groups, err := r.groups()
	if err != nil {
		return err
	}
	for _, g := range groups {
		for _, ref := range g.Configs {
			if ref.Name == name {
				return invalid("the group %s runs %s; take it off the group first", g.Name, name)
			}
		}
	}
	all, err := r.configs()
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(all, func(c Configuration) bool { return c.Name == name })
	if idx < 0 {
		return ErrNotFound
	}
	return r.put(configsDoc, slices.Delete(all, idx, idx+1))
}

// ReplaceConfigs sets every configuration at once: a configuration
// history restore (internal/confgit). Each version is checked.
func (r *Registry) ReplaceConfigs(all []Configuration, by string) error {
	if len(all) > MaxConfigs {
		return invalid("there are %d configurations, the most is %d", len(all), MaxConfigs)
	}
	seen := map[string]bool{}
	for i := range all {
		c := &all[i]
		if !nameRe.MatchString(c.Name) || seen[c.Name] {
			return invalid("configuration %q: a bad or repeated name", c.Name)
		}
		seen[c.Name] = true
		for _, v := range c.Versions {
			if ps := CheckInputs(v.Inputs); len(ps) > 0 {
				return invalid("configuration %s version %d: %s", c.Name, v.Version, ps[0].Msg)
			}
		}
		if c.Versions == nil {
			c.Versions = []ConfigVersion{}
		}
		if c.UpdatedBy == "" {
			c.UpdatedBy = by
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.put(configsDoc, all)
}

// checkConfigRefs checks a group's configurations: each is there, with
// the version named, and none twice. Caller holds r.mu.
func (r *Registry) checkConfigRefs(g *Group) error {
	if len(g.Configs) == 0 {
		return nil
	}
	all, err := r.configs()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, ref := range g.Configs {
		if seen[ref.Name] {
			return invalid("the configuration %s is on the group twice", ref.Name)
		}
		seen[ref.Name] = true
		if ref.Version == 0 {
			continue // its first rollout runs
		}
		if findVersion(all, ref.Name, ref.Version) == nil {
			return invalid("the configuration %s has no version %d", ref.Name, ref.Version)
		}
	}
	return nil
}
