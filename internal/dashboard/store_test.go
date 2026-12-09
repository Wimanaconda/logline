// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package dashboard

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func sample() Dashboard {
	return Dashboard{
		Title: "Web traffic", Owner: "admin",
		Searches: []BaseSearch{{ID: "web", Query: "index=web sourcetype=nginx:access"}},
		Panels: []Panel{
			{ID: "status", Title: "By status", Type: "pie", Base: "web", Query: "| stats count by status", Layout: Layout{X: 0, Y: 0, W: 4, H: 4}},
			{Title: "Volume", Type: "line", Query: "index=web | timechart count", Layout: Layout{X: 4, Y: 0, W: 8, H: 4}},
			{Title: "Raw", Type: "table", Base: "web", Layout: Layout{X: 0, Y: 4, W: 12, H: 6}, Options: map[string]any{"rows": 20}},
		},
	}
}

func TestStoreCRUD(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	st.Now = func() time.Time { return clock }

	d, err := st.Create(sample())
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "web-traffic" || d.Earliest != "-24h" || d.Latest != "now" || d.Panels[1].ID != "p2" || d.UpdatedBy != "admin" {
		t.Errorf("defaults: %+v", d)
	}
	if !d.CreatedAt.Equal(clock) || !d.UpdatedAt.Equal(clock) {
		t.Errorf("times: %v %v", d.CreatedAt, d.UpdatedAt)
	}
	// A second dashboard with the same title gets a numbered id; an
	// explicit id that is taken is refused.
	d2, err := st.Create(sample())
	if err != nil || d2.ID != "web-traffic-2" {
		t.Fatalf("second create: %v %q", err, d2.ID)
	}
	if _, err := st.Create(Dashboard{ID: "web-traffic", Title: "x", Owner: "admin"}); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate id: %v", err)
	}
	// The list has the built-ins too, sorted in by title.
	all, err := st.List()
	var mine []Dashboard
	for _, d := range all {
		if !d.Builtin {
			mine = append(mine, d)
		}
	}
	if err != nil || len(all) != 2+len(Builtins()) || len(mine) != 2 || mine[0].ID != "web-traffic" {
		t.Fatalf("list: %v %+v", err, all)
	}
	got, err := st.Get("web-traffic")
	if err != nil || got.Title != "Web traffic" || len(got.Panels) != 3 {
		t.Fatalf("get: %v %+v", err, got)
	}
	if got.PanelQuery(got.Panels[0]) != "index=web sourcetype=nginx:access | stats count by status" || got.PanelQuery(got.Panels[2]) != "index=web sourcetype=nginx:access" || got.PanelQuery(got.Panels[1]) != "index=web | timechart count" {
		t.Errorf("panel queries: %q %q", got.PanelQuery(got.Panels[0]), got.PanelQuery(got.Panels[2]))
	}

	// Update keeps the owner and creation time, moves the version, and
	// refuses a stale version.
	clock = clock.Add(time.Minute)
	got.Title, got.Owner, got.UpdatedBy = "Web", "someone-else", "ann"
	upd, err := st.Update(got, d.UpdatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if upd.Owner != "admin" || !upd.CreatedAt.Equal(d.CreatedAt) || !upd.UpdatedAt.Equal(clock) || upd.Title != "Web" || upd.UpdatedBy != "ann" {
		t.Errorf("update: %+v", upd)
	}
	if _, err := st.Update(got, d.UpdatedAt); !errors.Is(err, ErrConflict) {
		t.Errorf("stale update: %v", err)
	}
	if _, err := st.Update(got, time.Time{}); err != nil {
		t.Errorf("update without a version: %v", err)
	}
	if _, err := st.Update(Dashboard{ID: "nope", Title: "x"}, time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}
	if err := st.Delete("web-traffic"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("web-traffic"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if _, err := st.Get("web-traffic"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get deleted: %v", err)
	}
	// The file survives a reopen.
	st2 := OpenStore(st.st)
	all, _ = st2.List()
	mine = mine[:0]
	for _, d := range all {
		if !d.Builtin {
			mine = append(mine, d)
		}
	}
	if len(mine) != 1 || mine[0].ID != "web-traffic-2" {
		t.Errorf("after reopen: %+v", mine)
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Dashboard)
		want string
	}{
		{"bad id", func(d *Dashboard) { d.ID = "Web Traffic" }, "id"},
		{"no title", func(d *Dashboard) { d.Title = " " }, "title is empty"},
		{"bad range", func(d *Dashboard) { d.Earliest = "yesterday-ish" }, "earliest"},
		{"refresh too fast", func(d *Dashboard) { d.RefreshS = 5 }, "refresh_s"},
		{"search without query", func(d *Dashboard) { d.Searches[0].Query = "" }, "query is empty"},
		{"search does not parse", func(d *Dashboard) { d.Searches[0].Query = "index=web | stats count by" }, `base search "web"`},
		{"search twice", func(d *Dashboard) { d.Searches = append(d.Searches, d.Searches[0]) }, "defined twice"},
		{"bad type", func(d *Dashboard) { d.Panels[0].Type = "sunburst" }, "type"},
		{"missing base", func(d *Dashboard) { d.Panels[0].Base = "nope" }, "does not exist"},
		{"post without pipe", func(d *Dashboard) { d.Panels[0].Query = "stats count" }, "starts with a pipe"},
		{"post does not parse", func(d *Dashboard) { d.Panels[0].Query = "| stats count by" }, `panel "status"`},
		{"own query empty", func(d *Dashboard) { d.Panels[1].Query = "" }, "query is empty"},
		{"too wide", func(d *Dashboard) { d.Panels[0].Layout = Layout{X: 6, W: 8, H: 2} }, "columns"},
		{"no height", func(d *Dashboard) { d.Panels[0].Layout = Layout{W: 4, H: 0} }, "rows"},
		{"panel range", func(d *Dashboard) { d.Panels[0].Latest = "later" }, "latest"},
		{"panel id twice", func(d *Dashboard) { d.Panels[1].ID = "status" }, "used twice"},
		{"options too big", func(d *Dashboard) { d.Panels[0].Options = map[string]any{"x": strings.Repeat("y", MaxOptions)} }, "options"},
		{"unknown token", func(d *Dashboard) { d.Panels[1].Query = "index=web status=$status$ | timechart count" }, "$status$ is not a dashboard input"},
		{"token in base", func(d *Dashboard) { d.Searches[0].Query = "index=web host=$host$" }, "$host$ is not a dashboard input"},
		{"input id with dash", func(d *Dashboard) { d.Inputs = []Input{{ID: "my-host", Type: "text"}} }, "input 1"},
		{"input type", func(d *Dashboard) { d.Inputs = []Input{{ID: "h", Type: "radio"}} }, "type"},
		{"input search", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "h", Type: "dropdown", Search: "index=web | stats count by"}}
		}, `input "h"`},
		{"input twice", func(d *Dashboard) { d.Inputs = []Input{{ID: "h"}, {ID: "h"}} }, "defined twice"},
		{"fix too long", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "h", Type: "multiselect", Prefix: strings.Repeat("(", MaxFix+1)}}
		}, "prefix is longer"},
		{"time input in a search", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "t", Type: "time"}}
			d.Panels[1].Query = "index=web earliest=$t$ | timechart count"
		}, "$t$ is a time input"},
		{"range names no time input", func(d *Dashboard) { d.Panels[0].Earliest = "$t$" }, "range $t$ is not a time input"},
		{"range names a text input", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "t", Type: "text"}}
			d.Searches[0].Earliest = "$t$"
		}, "range $t$ is not a time input"},
		{"range ends differ", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "t", Type: "time"}}
			d.Panels[0].Earliest, d.Panels[0].Latest = "$t$", "now"
		}, "both earliest and latest"},
		{"token as latest only", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "t", Type: "time"}}
			d.Panels[0].Earliest, d.Panels[0].Latest = "-1h", "$t$"
		}, "earliest and latest both"},
		{"time input default range", func(d *Dashboard) { d.Inputs = []Input{{ID: "t", Type: "time", Earliest: "soon"}} }, "input t: earliest"},
		{"bad tag", func(d *Dashboard) { d.Tags = []string{"web", "no spaces"} }, `tag "no spaces"`},
		{"bad time zone", func(d *Dashboard) { d.TZ = "Mars/Olympus" }, "is not an IANA zone"},
		{"reuse too old", func(d *Dashboard) { d.Searches[0].ReuseS = 7200 }, "reuse_s must be 0 to 3600"},
		{"report schedule", func(d *Dashboard) { d.Reports = []Report{{Cron: "every day", To: []string{"a@example.com"}}} }, "report \"r1\": schedule"},
		{"report recipient", func(d *Dashboard) { d.Reports = []Report{{Cron: "0 8 * * 1", To: []string{"not an address"}}} }, "is not an email address"},
		{"report without recipient", func(d *Dashboard) { d.Reports = []Report{{Cron: "0 8 * * 1"}} }, "no recipient"},
		{"report format", func(d *Dashboard) {
			d.Reports = []Report{{Cron: "0 8 * * 1", To: []string{"a@example.com"}, Format: "png"}}
		}, "not pdf or svg"},
		{"report range", func(d *Dashboard) {
			d.Reports = []Report{{Cron: "0 8 * * 1", To: []string{"a@example.com"}, Earliest: "soon"}}
		}, "report r1: earliest"},
		{"too many reports", func(d *Dashboard) {
			for i := 0; i <= MaxReports; i++ {
				d.Reports = append(d.Reports, Report{Cron: "0 8 * * 1", To: []string{"a@example.com"}})
			}
		}, "more than 5 reports"},
		{"local time zone", func(d *Dashboard) { d.TZ = "Local" }, "is not an IANA zone"},
		{"panel input of no panel", func(d *Dashboard) { d.Inputs = []Input{{ID: "n", Panel: "nope"}} }, `panel "nope" does not exist`},
		{"panel input in a base", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "n", Panel: "status"}}
			d.Searches[0].Query = "index=web | head $n$"
		}, "a base search is shared"},
		{"panel input in another panel", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "n", Panel: "status"}}
			d.Panels[1].Query = "index=web | head $n$ | timechart count"
		}, "$n$ belongs to panel status"},
		{"panel time input on another panel", func(d *Dashboard) {
			d.Inputs = []Input{{ID: "t", Type: "time", Panel: "status"}}
			d.Panels[1].Earliest = "$t$"
		}, "range $t$ belongs to panel status"},
		{"unknown drilldown", func(d *Dashboard) { d.Panels[0].Options = map[string]any{"drilldown": "teleport"} }, `drilldown "teleport"`},
		{"drilldown to no id", func(d *Dashboard) { d.Panels[0].Options = map[string]any{"drilldown": "dashboard"} }, "drilldown_dashboard"},
		{"drilldown input id", func(d *Dashboard) {
			d.Panels[0].Options = map[string]any{"drilldown": "dashboard", "drilldown_dashboard": "web", "drilldown_input": "a-b"}
		}, "drilldown_input"},
		{"too many tags", func(d *Dashboard) {
			for i := 0; i <= MaxTags; i++ {
				d.Tags = append(d.Tags, fmt.Sprintf("t%d", i))
			}
		}, "more than 10 tags"},
	}
	for _, c := range cases {
		d := sample()
		d.ID = "web"
		c.edit(&d)
		err := d.Validate()
		var ve *ValidationError
		if err == nil || !errors.As(err, &ve) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one containing %q", c.name, err, c.want)
		}
	}
	d := sample()
	d.ID = "web"
	if err := d.Validate(); err != nil {
		t.Errorf("sample: %v", err)
	}
	// Empty optional ranges on a base search and a panel are fine; the
	// dashboard's are filled in.
	if d.Searches[0].Earliest != "" || d.Earliest != "-24h" {
		t.Errorf("ranges: %q %q", d.Searches[0].Earliest, d.Earliest)
	}
	// A time input: a base search and a panel follow it by naming it as
	// their earliest (the latest filled in to match); a multi-select's
	// defaults are joined with its fixes for the parse.
	d = sample()
	d.ID = "web"
	d.Inputs = []Input{{ID: "t", Type: "time", Earliest: "-7d", Latest: "now"},
		{ID: "hosts", Type: "multiselect", Default: "a, b", Prefix: "(", Suffix: ")", ValuePrefix: `host="`, ValueSuffix: `"`}}
	d.Searches[0].Earliest = "$t$"
	d.Panels[1].Earliest, d.Panels[1].Latest = "$t$", "$t$"
	d.Panels[1].Query = "index=web $hosts$ | timechart count"
	if err := d.Validate(); err != nil {
		t.Fatalf("time input: %v", err)
	}
	if d.Searches[0].Latest != "$t$" || d.Panels[1].Latest != "$t$" || RangeToken(d.Searches[0].Earliest) != "t" || RangeToken("-7d") != "" {
		t.Errorf("range tokens: %+v %+v", d.Searches[0], d.Panels[1])
	}
	if got := d.Substitute(d.Panels[1].Query, nil); got != `index=web (host="a" OR host="b") | timechart count` {
		t.Errorf("multi-select defaults: %s", got)
	}
	if got := d.Substitute(d.Panels[1].Query, map[string]string{"hosts": ""}); got != `index=web (host="*") | timechart count` {
		t.Errorf("multi-select empty: %s", got)
	}
	if got := d.Substitute(d.Panels[1].Query, map[string]string{"hosts": "x"}); got != `index=web (host="x") | timechart count` {
		t.Errorf("multi-select one: %s", got)
	}
	if got := (Input{Delimiter: ","}).Join([]string{"a", "b"}); got != "a,b" {
		t.Errorf("join: %s", got)
	}
	if got := d.Substitute("earliest=$t$", nil); got != "earliest=$t$" {
		t.Errorf("time token in a query: %s", got)
	}
	// A panel's own input: its own commands mention it, and its time
	// input sets its range (D132-1); a zone and a drilldown into another
	// dashboard (D132-2, 3).
	d = sample()
	d.ID = "web"
	d.TZ = " Europe/Berlin "
	d.Inputs = []Input{{ID: "n", Default: "5", Panel: "status"}, {ID: "pt", Type: "time", Panel: "status"}}
	d.Panels[0].Query = "| stats count by status | head $n$"
	d.Panels[0].Earliest = "$pt$"
	d.Panels[0].Options = map[string]any{"drilldown": "dashboard", "drilldown_dashboard": "status-detail", "drilldown_input": "status"}
	if err := d.Validate(); err != nil {
		t.Fatalf("panel input: %v", err)
	}
	if d.TZ != "Europe/Berlin" {
		t.Errorf("tz = %q", d.TZ)
	}
	d.TZ = "utc"
	if err := d.Validate(); err != nil || d.TZ != "" {
		t.Errorf("UTC is the default, kept empty: %q %v", d.TZ, err)
	}
}

func TestTokens(t *testing.T) {
	d := sample()
	d.ID = "web"
	d.Inputs = []Input{{ID: "svc", Type: "dropdown", Default: "checkout", Choices: []Choice{{Label: "Checkout", Value: "checkout"}}}, {ID: "status", Type: "text"}}
	d.Searches[0].Query = "index=web service=$svc$ status=$status$"
	d.Panels[1].Query = "index=app service=$svc$ | timechart count"
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := Tokens(d.Searches[0].Query); strings.Join(got, ",") != "svc,status" {
		t.Errorf("Tokens = %v", got)
	}
	if got := Tokens("index=web $svc$ $svc$ $Bad$"); strings.Join(got, ",") != "svc" {
		t.Errorf("Tokens = %v", got)
	}
	// Defaults stand in for the tokens; a blank text input becomes *,
	// a value given wins, and an unknown token stays as it is.
	if got := d.Substitute(d.Searches[0].Query, nil); got != "index=web service=checkout status=*" {
		t.Errorf("defaults: %q", got)
	}
	if got := d.Substitute("a=$svc$ b=$status$ c=$nope$", map[string]string{"svc": "auth-svc", "status": "500"}); got != "a=auth-svc b=500 c=$nope$" {
		t.Errorf("values: %q", got)
	}
	// The parse check sees the substituted query, so a token in a place
	// the parser needs a value is fine.
	d.Panels[0].Query = "| stats count by $svc$"
	if err := d.Validate(); err != nil {
		t.Errorf("token as a field name: %v", err)
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"Web traffic":         "web-traffic",
		"  NGINX: 5xx / day ": "nginx-5xx-day",
		"---":                 "dashboard",
		"ümlaut café":         "mlaut-caf",
		// The built-ins' namespace is kept clear: such a title slugs to
		// the owner's. A word that merely starts with logline is fine.
		"Logline metrics": "ann-logline-metrics",
		"Logline":         "ann-logline",
		"Loglines by day": "loglines-by-day",
	} {
		if got := Slug(in, "ann"); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Slug(strings.Repeat("a", 80), "ann"); len(got) != 64 {
		t.Errorf("long slug: %d", len(got))
	}
	// Without an owner, or with the built-ins' own, a plain word stands in.
	if got := Slug("Logline metrics", ""); got != "dashboard-logline-metrics" {
		t.Errorf("no owner: %q", got)
	}
	if got := Slug("Logline metrics", BuiltinOwner); got != "dashboard-logline-metrics" {
		t.Errorf("built-in owner: %q", got)
	}
}

// Any logline- id is the built-ins', the four shipped today and any
// added later, so a tenant never creates, imports or updates one; a title
// that would slug into the namespace gets an id outside it, and that
// dashboard is the tenant's to delete.
func TestReservedIDs(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"logline-metrics", "logline-", "logline"} {
		d := sample()
		d.ID = id
		_, err := st.Create(d)
		var ve *ValidationError
		if !errors.Is(err, ErrReserved) || !errors.As(err, &ve) || !strings.Contains(err.Error(), id) {
			t.Errorf("create %q: %v", id, err)
		}
		if _, err := st.Update(d, time.Time{}); !errors.Is(err, ErrReserved) {
			t.Errorf("update %q: %v", id, err)
		}
	}
	d := sample()
	d.Title, d.Owner = "Logline metrics", "ann"
	got, err := st.Create(d)
	if err != nil || got.ID != "ann-logline-metrics" {
		t.Fatalf("slugged: %v %q", err, got.ID)
	}
	if got2, err := st.Create(d); err != nil || got2.ID != "ann-logline-metrics-2" {
		t.Errorf("numbered: %v %q", err, got2.ID)
	}
	if err := st.Delete(got.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
	if _, err := st.Get("logline-metrics"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get a reserved id nobody has: %v", err)
	}
}

// The built-ins ship in the binary: listed and read like any other,
// never changed or deleted, their ids reserved; a copy is the tenant's.
func TestBuiltins(t *testing.T) {
	bs := Builtins()
	if len(bs) < 4 {
		t.Fatalf("%d built-ins", len(bs))
	}
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bs {
		if !b.Builtin || b.Owner != BuiltinOwner || len(b.Reads) == 0 || !strings.HasPrefix(b.ID, "logline-") {
			t.Errorf("%s: %+v", b.ID, b)
		}
		got, err := st.Get(b.ID)
		if err != nil || !got.Builtin {
			t.Errorf("get %s: %v", b.ID, err)
		}
		if _, err := st.Update(got, time.Time{}); !errors.Is(err, ErrBuiltin) {
			t.Errorf("update %s: %v", b.ID, err)
		}
		if err := st.Delete(b.ID); !errors.Is(err, ErrBuiltin) {
			t.Errorf("delete %s: %v", b.ID, err)
		}
		if _, err := st.Create(Dashboard{ID: b.ID, Title: "mine", Owner: "ann"}); !errors.Is(err, ErrReserved) {
			t.Errorf("create over %s: %v", b.ID, err)
		}
	}
	// Changing what Builtins returned does not change the next call.
	bs[0].Title = "changed"
	if Builtins()[0].Title == "changed" {
		t.Error("the built-ins are shared")
	}
	// Clone: a copy of a built-in under a new title is the tenant's.
	c := bs[1]
	c.ID, c.Title, c.Owner = "", "Audit (copy)", "ann"
	copied, err := st.Create(c)
	if err != nil || copied.Builtin || copied.Reads != nil || copied.ID != "audit-copy" {
		t.Fatalf("clone: %v %+v", err, copied)
	}
	copied.Description = "ours"
	if _, err := st.Update(copied, time.Time{}); err != nil {
		t.Errorf("the copy is editable: %v", err)
	}
}

func TestTagsAndFavorites(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := sample()
	d.Tags = []string{"Web", "ops", "web", " "}
	got, err := st.Create(d)
	if err != nil || strings.Join(got.Tags, ",") != "ops,web" {
		t.Fatalf("tags: %v %v", err, got.Tags)
	}
	d.Tags = []string{"no spaces allowed"}
	if _, err := st.Create(d); err == nil {
		t.Error("bad tag accepted")
	}
	if err := st.SetFavorite("ann", got.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFavorite("ann", "logline-audit", true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFavorite("ann", "nope", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if favs, _ := st.Favorites("ann"); strings.Join(favs, ",") != "logline-audit,web-traffic" {
		t.Errorf("favorites: %v", favs)
	}
	if favs, _ := st.Favorites("bob"); len(favs) != 0 {
		t.Errorf("bob: %v", favs)
	}
	if err := st.SetFavorite("ann", got.ID, false); err != nil {
		t.Fatal(err)
	}
	if favs, _ := st.Favorites("ann"); strings.Join(favs, ",") != "logline-audit" {
		t.Errorf("after unmark: %v", favs)
	}
	if err := st.ClearFavorites("ann"); err != nil {
		t.Fatal(err)
	}
	if favs, _ := st.Favorites("ann"); len(favs) != 0 {
		t.Errorf("after clear: %v", favs)
	}
	// Deleting a dashboard unstars it for everyone; other stars stay, and
	// an account left with none leaves the file.
	d.Tags = nil
	d.Title = "Doomed"
	doomed, err := st.Create(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"ann", "bob"} {
		if err := st.SetFavorite(u, doomed.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetFavorite("ann", got.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(doomed.ID); err != nil {
		t.Fatal(err)
	}
	if favs, _ := st.Favorites("ann"); strings.Join(favs, ",") != got.ID {
		t.Errorf("ann after delete: %v", favs)
	}
	if favs, _ := st.Favorites("bob"); len(favs) != 0 {
		t.Errorf("bob after delete: %v", favs)
	}
	fav, err := st.loadFavorites()
	if err != nil || len(fav) != 1 || fav["bob"] != nil {
		t.Errorf("favorites file: %v %v", err, fav)
	}
}

// TestReportsAndEmbeds: a report's defaults; an embed link found by its
// token only with the right secret, counted, revoked, and gone with its
// dashboard; a report's minute taken once (D132-12, 13).
func TestReportsAndEmbeds(t *testing.T) {
	d := sample()
	d.ID = "web"
	d.Reports = []Report{{Cron: " 0 8 * * 1-5 ", To: []string{" ops@example.com", "ops@example.com", "lead@example.com"}}}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if r := d.Reports[0]; r.ID != "r1" || r.Format != FormatPDF || r.Cron != "0 8 * * 1-5" || len(r.To) != 2 {
		t.Errorf("report defaults: %+v", r)
	}

	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	created, err := st.Create(Dashboard{Title: "Web", Owner: "ann", Searches: []BaseSearch{}, Panels: []Panel{{ID: "p1", Type: "table", Query: "index=web | head 5", Layout: Layout{W: 6, H: 4}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateEmbed(created.ID, "nope", "ann"); err == nil {
		t.Error("an embed of a missing panel was made")
	}
	if _, _, err := st.CreateEmbed("logline-ingest", "x", "ann"); !errors.Is(err, ErrBuiltin) {
		t.Errorf("an embed of a built-in: %v", err)
	}
	e, token, err := st.CreateEmbed(created.ID, "p1", "ann")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, e.ID+".") || strings.Contains(e.Hash, strings.SplitN(token, ".", 2)[1]) {
		t.Errorf("token %q, hash %q", token, e.Hash)
	}
	if got, err := st.FindEmbed(token); err != nil || got.ID != e.ID || got.Panel != "p1" {
		t.Errorf("find: %+v %v", got, err)
	}
	for _, bad := range []string{e.ID + ".wrong", e.ID, "." + strings.SplitN(token, ".", 2)[1], "nope." + strings.SplitN(token, ".", 2)[1]} {
		if _, err := st.FindEmbed(bad); !errors.Is(err, ErrEmbedNotFound) {
			t.Errorf("find %q: %v", bad, err)
		}
	}
	if err := st.CountDraw(e.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.Embeds(created.ID); len(list) != 1 || list[0].Draws != 1 || list[0].LastDraw.IsZero() {
		t.Errorf("embeds: %+v", list)
	}
	_, token2, _ := st.CreateEmbed(created.ID, "p1", "ann")
	if err := st.DeleteEmbed(created.ID, e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindEmbed(token); !errors.Is(err, ErrEmbedNotFound) {
		t.Error("a revoked link still answers")
	}
	if err := st.Delete(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindEmbed(token2); !errors.Is(err, ErrEmbedNotFound) {
		t.Error("a deleted dashboard's link still answers")
	}

	// A report's minute is taken once; a later minute again.
	key := ReportKey("web", "r1")
	m := time.Date(2026, 11, 11, 8, 0, 0, 0, time.UTC)
	if ok, err := st.TakeReportMinute(key, m); !ok || err != nil {
		t.Fatalf("take: %v %v", ok, err)
	}
	if ok, _ := st.TakeReportMinute(key, m); ok {
		t.Error("the same minute was taken twice")
	}
	if err := st.SetReportState(key, ReportState{LastDue: m, OK: true, Bytes: 10}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.TakeReportMinute(key, m.Add(24*time.Hour)); !ok {
		t.Error("the next day's minute was refused")
	}
	if all, _ := st.ReportStates(); !all[key].LastDue.Equal(m.Add(24 * time.Hour)) {
		t.Errorf("states: %+v", all)
	}
}
