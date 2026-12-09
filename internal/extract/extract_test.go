// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
)

func apply(t *testing.T, x Extraction, raw string) map[string]string {
	t.Helper()
	c, err := Prepare(x)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, v := range c.Apply(raw) {
		out[k] = v.Value
	}
	return out
}

func TestValidate(t *testing.T) {
	ok := []Extraction{
		{Sourcetype: "linux_secure", Method: MethodRegex, Regex: `for (?<user>\S+) from (?<src>\S+)`},
		{Sourcetype: "app:csv", Method: MethodDelimited, Delimited: &Delimited{Delimiter: ","}, Fields: []Field{{Name: "b", Column: 2}, {Name: "a", Column: 1}}},
		{Sourcetype: "kv", Method: MethodKV, Fields: []Field{{Name: "user", Key: "user"}, {Name: "src_ip", Key: "src.ip"}}},
		{Sourcetype: "json", Method: MethodJSON, Fields: []Field{{Name: "user", Path: "$.actor.name"}, {Name: "first", Path: "items[0].id"}}},
		{Sourcetype: "win:xml", Method: MethodXML, Fields: []Field{{Name: "event_id", Path: "Event/System/EventID"}, {Name: "provider", Path: "Event/System/Provider/@Name"}, {Name: "target", Path: "EventData/Data[@Name=TargetUserName]"}}},
	}
	for i, x := range ok {
		if err := x.Validate(); err != nil {
			t.Errorf("%d: %v", i, err)
		}
	}
	// The regex methods' fields are the groups.
	x := ok[0]
	_ = x.Validate()
	if len(x.Fields) != 2 || x.Fields[0].Name != "user" || x.Fields[1].Name != "src" {
		t.Errorf("fields from groups: %+v", x.Fields)
	}
	// Delimited columns come in order; JSON paths lose $.
	d := ok[1]
	_ = d.Validate()
	if d.Fields[0].Column != 1 {
		t.Errorf("columns not sorted: %+v", d.Fields)
	}
	j := ok[3]
	_ = j.Validate()
	if j.Fields[0].Path != "actor.name" {
		t.Errorf("json path: %q", j.Fields[0].Path)
	}
	bad := map[string]Extraction{
		"no sourcetype":   {Method: MethodRegex, Regex: `(?<a>x)`},
		"no group":        {Sourcetype: "s", Regex: `abc`},
		"bad regex":       {Sourcetype: "s", Regex: `(?<a>x`},
		"lookahead":       {Sourcetype: "s", Regex: `(?=x)(?<a>y)`},
		"no delimiter":    {Sourcetype: "s", Method: MethodDelimited, Fields: []Field{{Name: "a", Column: 1}}},
		"column twice":    {Sourcetype: "s", Method: MethodDelimited, Delimited: &Delimited{Delimiter: ","}, Fields: []Field{{Name: "a", Column: 1}, {Name: "b", Column: 1}}},
		"bad key":         {Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "a", Key: "a b"}}},
		"bad separator":   {Sourcetype: "s", Method: MethodKV, KV: &KV{Separator: "->"}, Fields: []Field{{Name: "a", Key: "a"}}},
		"bad json path":   {Sourcetype: "s", Method: MethodJSON, Fields: []Field{{Name: "a", Path: "a..b"}}},
		"bad xml path":    {Sourcetype: "s", Method: MethodXML, Fields: []Field{{Name: "a", Path: "a//b"}}},
		"no fields":       {Sourcetype: "s", Method: MethodKV},
		"reserved":        {Sourcetype: "s", Regex: `(?<host>\S+)`},
		"underscore":      {Sourcetype: "s", Regex: `(?<_time>\S+)`},
		"field twice":     {Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "a", Key: "a"}, {Name: "a", Key: "b"}}},
		"cim is a field":  {Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "a", Key: "a", CIM: "b"}, {Name: "b", Key: "b"}}},
		"cim twice":       {Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "a", Key: "a", CIM: "user"}, {Name: "b", Key: "b", CIM: "user"}}},
		"bad method":      {Sourcetype: "s", Method: "magic", Regex: `(?<a>x)`},
		"bad role":        {Sourcetype: "s", Regex: `(?<a>x)`, Roles: []string{"no such role!"}},
		"bad id":          {ID: "Bad Id", Sourcetype: "s", Regex: `(?<a>x)`},
		"long name":       {Name: strings.Repeat("n", MaxName+1), Sourcetype: "s", Regex: `(?<a>x)`},
		"bad cim name":    {Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "a", Key: "a", CIM: "index"}}},
		"bad column":      {Sourcetype: "s", Method: MethodDelimited, Delimited: &Delimited{Delimiter: ","}, Fields: []Field{{Name: "a", Column: 0}}},
		"bad field name":  {Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "1a", Key: "a"}}},
		"empty regex":     {Sourcetype: "s", Method: MethodHighlight},
		"bad sourcetype":  {Sourcetype: "a b", Regex: `(?<a>x)`},
		"group dup names": {Sourcetype: "s", Regex: `(?<a>x)(?<a>y)`},
	}
	for name, x := range bad {
		err := x.Validate()
		var ve *ValidationError
		if err == nil || !errors.As(err, &ve) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCompileRegexMethod(t *testing.T) {
	x := Extraction{Sourcetype: "s", Regex: `for (?<user>\S+) from (?P<src>\S+)`, Fields: []Field{{Name: "src", CIM: "src_ip"}}}
	if err := x.Validate(); err != nil {
		t.Fatal(err)
	}
	st := x.SearchTime()
	if len(st.Extract) != 1 || st.Calculated["src_ip"] != "coalesce(src, src_ip)" {
		t.Errorf("search time %+v", st)
	}
	got := apply(t, x, "Accepted password for alice from 10.0.0.5 port 22")
	if got["user"] != "alice" || got["src"] != "10.0.0.5" {
		t.Errorf("%v", got)
	}
}

func TestCompileDelimited(t *testing.T) {
	x := Extraction{Sourcetype: "s", Method: MethodDelimited, Delimited: &Delimited{Delimiter: ","},
		Fields: []Field{{Name: "user", Column: 2}, {Name: "action", Column: 4}}}
	got := apply(t, x, "2026-11-17,alice,10.0.0.5,login,ok")
	if got["user"] != "alice" || got["action"] != "login" || len(got) != 2 {
		t.Errorf("%v", got)
	}
	// An empty column is an empty value.
	got = apply(t, x, "2026-11-17,,10.0.0.5,logout")
	if v, ok := got["user"]; !ok || v != "" || got["action"] != "logout" {
		t.Errorf("empty column: %v", got)
	}
	// Too few columns: no match.
	if got = apply(t, x, "a,b"); len(got) != 0 {
		t.Errorf("short line: %v", got)
	}
	// Tabs, and text before the columns.
	x.Delimited = &Delimited{Delimiter: "\t", After: "app: "}
	got = apply(t, x, "<13>Nov 17 10:00:00 h app: 1\tbob\tx\tupload")
	if got["user"] != "bob" || got["action"] != "upload" {
		t.Errorf("tab after prefix: %v (%s)", got, x.SearchTime().Extract[0])
	}
	// Quoted columns with the delimiter inside.
	x.Delimited = &Delimited{Delimiter: ",", Quoted: true}
	got = apply(t, x, `1,"smith, jane",x,"log in",y`)
	if got["user"] != "smith, jane" || got["action"] != "log in" {
		t.Errorf("quoted: %v (%s)", got, x.SearchTime().Extract[0])
	}
	got = apply(t, x, `1,bob,x,"upload"`)
	if got["user"] != "bob" || got["action"] != "upload" {
		t.Errorf("quoted mixed: %v", got)
	}
	// A longer delimiter.
	x.Delimited = &Delimited{Delimiter: " | "}
	got = apply(t, x, "1 | carol | x | delete")
	if got["user"] != "carol" || got["action"] != "delete" {
		t.Errorf("long delimiter: %v", got)
	}
}

func TestCompileKV(t *testing.T) {
	x := Extraction{Sourcetype: "s", Method: MethodKV, Fields: []Field{
		{Name: "user", Key: "user", CIM: "src_user"}, {Name: "reason", Key: "reason"}, {Name: "ip", Key: "src.ip"}}}
	got := apply(t, x, `level=warn user=bob src.ip=10.0.0.9 reason="too slow" other_user=eve`)
	if got["user"] != "bob" || got["reason"] != "too slow" || got["ip"] != "10.0.0.9" {
		t.Errorf("%v", got)
	}
	// The key is a word of its own: other_user= is not user=.
	got = apply(t, x, `other_user=eve`)
	if _, ok := got["user"]; ok {
		t.Errorf("matched inside another key: %v", got)
	}
	// Values end at a comma or bracket; spaces around the separator.
	got = apply(t, x, `{user = carol, reason=none}`)
	if got["user"] != "carol" || got["reason"] != "none" {
		t.Errorf("%v", got)
	}
	st := x.SearchTime()
	if len(st.Extract) != 3 || st.Calculated["user"] == "" || st.Calculated["src_user"] != "coalesce("+st.Calculated["user"]+", src_user)" {
		t.Errorf("search time %+v", st)
	}
	x.KV = &KV{Separator: ":"}
	got = apply(t, x, `user: dave reason: "locked out"`)
	if got["user"] != "dave" || got["reason"] != "locked out" {
		t.Errorf("colon: %v", got)
	}
}

func TestCompileJSON(t *testing.T) {
	x := Extraction{Sourcetype: "s", Method: MethodJSON, Fields: []Field{
		{Name: "user", Path: "actor.name", CIM: "src_user"}, {Name: "first", Path: "items[0].id"}, {Name: "ok", Path: "ok"}}}
	whole := `{"actor":{"name":"alice"},"items":[{"id":7},{"id":8}],"ok":true}`
	got := apply(t, x, whole)
	if got["user"] != "alice" || got["first"] != "7" || got["ok"] != "true" {
		t.Errorf("whole event: %v", got)
	}
	got = apply(t, x, `2026-11-17 INFO audit `+whole+` (done)`)
	if got["user"] != "alice" || got["first"] != "7" {
		t.Errorf("embedded: %v", got)
	}
	got = apply(t, x, `no json here`)
	if len(got) != 0 {
		t.Errorf("no json: %v", got)
	}
	st := x.SearchTime()
	if !strings.HasPrefix(st.Calculated["src_user"], "coalesce(spath(") || len(st.Extract) != 0 {
		t.Errorf("search time %+v", st)
	}
}

func TestCompileXML(t *testing.T) {
	x := Extraction{Sourcetype: "s", Method: MethodXML, Fields: []Field{
		{Name: "event_id", Path: "Event/System/EventID"},
		{Name: "provider", Path: "Event/System/Provider/@Name"},
		{Name: "target", Path: "Event/EventData/Data[@Name=TargetUserName]"},
		{Name: "domain", Path: "Event/EventData/Data[@Name=TargetDomainName]"}}}
	ev := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625}"/><EventID>4625</EventID><Level>0</Level></System>` +
		`<EventData><Data Name="SubjectUserName">WS01$</Data><Data Name="TargetUserName">jdoe</Data><Data Name="TargetDomainName">CORP</Data></EventData></Event>`
	got := apply(t, x, ev)
	if got["event_id"] != "4625" || got["provider"] != "Microsoft-Windows-Security-Auditing" || got["target"] != "jdoe" || got["domain"] != "CORP" {
		t.Errorf("%v", got)
	}
}

func TestMergeKeepsSourcetypeFirst(t *testing.T) {
	sts := []ingest.Sourcetype{{Name: "linux_secure", SearchTime: &ingest.SearchTime{Extract: []string{`(?<own>x)`}, Aliases: map[string]string{"a": "own"}}}, {Name: "syslog"}}
	xs := []Extraction{
		{Sourcetype: "linux_secure", Regex: `sudo: (?<sudo_user>\S+)`, Fields: []Field{{Name: "sudo_user", CIM: "user"}}},
		{Sourcetype: "hec:custom", Method: MethodKV, Fields: []Field{{Name: "k", Key: "k"}}},
		{Sourcetype: "syslog", Regex: `(?<off>y)`, Disabled: true},
	}
	for i := range xs {
		if err := xs[i].Validate(); err != nil {
			t.Fatal(err)
		}
	}
	out := Merge(sts, xs, func(x *Extraction) bool { return x.Applies(nil, false) })
	if len(out) != 3 {
		t.Fatalf("merged %d sourcetypes", len(out))
	}
	ls := out[0].SearchTime
	if len(ls.Extract) != 2 || ls.Extract[0] != `(?<own>x)` || ls.Calculated["user"] != "coalesce(sudo_user, user)" || ls.Aliases["a"] != "own" {
		t.Errorf("linux_secure %+v", ls)
	}
	if out[1].SearchTime != nil && len(out[1].SearchTime.Extract) != 0 {
		t.Errorf("a disabled one was merged: %+v", out[1].SearchTime)
	}
	if out[2].Name != "hec:custom" || len(out[2].SearchTime.Extract) != 1 {
		t.Errorf("an undefined sourcetype: %+v", out[2])
	}
	// The input is untouched.
	if len(sts[0].SearchTime.Extract) != 1 || len(sts[0].SearchTime.Aliases) != 1 {
		t.Errorf("input changed: %+v", sts[0].SearchTime)
	}
}

// Two extractions giving one CIM name: the later's value where it has
// one, else the earlier's, else what the event had.
func TestMergeLayersCIMNames(t *testing.T) {
	xs := []Extraction{
		{Sourcetype: "s", Regex: `sudo: (?<sudo_user>\S+)`, Fields: []Field{{Name: "sudo_user", CIM: "user"}}},
		{Sourcetype: "s", Method: MethodKV, Fields: []Field{{Name: "account", Key: "acct", CIM: "user"}}},
	}
	for i := range xs {
		if err := xs[i].Validate(); err != nil {
			t.Fatal(err)
		}
	}
	got := Merge(nil, xs, nil)[0].SearchTime.Calculated["user"]
	want := `coalesce(replace(account, "^\"|\"$", ""), (coalesce(sudo_user, user)))`
	if got != want {
		t.Errorf("user = %s, want %s", got, want)
	}
}

func TestApplies(t *testing.T) {
	x := Extraction{Roles: []string{"secops"}}
	if x.Applies([]string{"user"}, false) || !x.Applies([]string{"user", "secops"}, false) || !x.Applies(nil, true) {
		t.Error("roles")
	}
	x.Disabled = true
	if x.Applies([]string{"secops"}, true) {
		t.Error("disabled applies")
	}
	if !(&Extraction{}).Applies(nil, false) {
		t.Error("no roles is everyone")
	}
}

func TestFieldNameAndSlug(t *testing.T) {
	for in, want := range map[string]string{"src.ip": "src_ip", "Event/System/EventID": "Event_System_EventID", "9lives": "f_9lives", "@timestamp": "timestamp", "host": "host_value", "--": "field", "a  b": "a_b"} {
		if got := FieldName(in); got != want {
			t.Errorf("FieldName(%q) = %q, want %q", in, got, want)
		}
	}
	if Slug("Sudo: the user, and the command!") != "sudo-the-user-and-the-command" || Slug("***") != "extraction" {
		t.Error("slug")
	}
}

func TestStore(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := Open(st)
	now := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	x, err := s.Create(Extraction{Sourcetype: "linux_secure", Regex: `sudo: +(?<sudo_user>\S+) :`}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if x.ID != "linux_secure-sudo_user" && x.ID != "linux-secure-sudo-user" {
		t.Errorf("id %q from %q", x.ID, x.Name)
	}
	y, err := s.Create(Extraction{Sourcetype: "linux_secure", Regex: `sudo: +(?<sudo_user>\S+) :`}, "alice")
	if err != nil || y.ID != x.ID+"-2" {
		t.Errorf("second id %q %v", y.ID, err)
	}
	if _, err := s.Create(Extraction{ID: x.ID, Sourcetype: "s", Regex: `(?<a>b)`}, "alice"); !errors.Is(err, ErrExists) {
		t.Errorf("same id: %v", err)
	}
	all, err := s.List()
	if err != nil || len(all) != 2 {
		t.Fatalf("list %d %v", len(all), err)
	}
	// Update with the time it was loaded at; a stale time conflicts.
	now = now.Add(time.Minute)
	x.Description = "who ran sudo"
	if _, err := s.Update(x, "bob", x.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(x, "bob", x.UpdatedAt); !errors.Is(err, ErrConflict) {
		t.Errorf("stale update: %v", err)
	}
	got, _ := s.Get(x.ID)
	if got.Description != "who ran sudo" || got.CreatedBy != "alice" || got.UpdatedBy != "bob" {
		t.Errorf("updated %+v", got)
	}
	if d, err := s.SetDisabled(x.ID, true, "bob"); err != nil || !d.Disabled {
		t.Errorf("disable %v %v", d, err)
	}
	if _, err := s.Delete(y.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(y.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete %v", err)
	}
	if _, err := s.Get("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get missing %v", err)
	}
	if err := s.Replace([]Extraction{{ID: "a", Sourcetype: "s", Regex: `(?<a>b)`}}, "cli"); err != nil {
		t.Fatal(err)
	}
	all, _ = s.List()
	if len(all) != 1 || all[0].ID != "a" {
		t.Errorf("replaced %+v", all)
	}
	if err := s.Replace([]Extraction{{ID: "a", Sourcetype: "s", Regex: `(?<a>b)`}, {ID: "a", Sourcetype: "s", Regex: `(?<a>b)`}}, "cli"); err == nil {
		t.Error("a repeated id replaced")
	}
}
