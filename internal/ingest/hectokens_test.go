// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"strings"
	"testing"
	"time"
)

// A HEC input with several tokens: every live one is valid for Vector
// under its own secret key, the configuration carries hashes only, and
// the tagging stage applies each token's defaults, allowed indexes and
// expiry before the sender's own metadata.
func TestHECTokensRender(t *testing.T) {
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	in := Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Index: "main", Tokens: []HECToken{
		{Name: "team-a", Enabled: true, Secret: "aaaa-1", Index: "team", Sourcetype: "app", Indexes: []string{"team", "main"}, Expires: &exp},
		{Name: "old", Enabled: false, Secret: "oooo-1"},
		{Name: "gone", Enabled: true, Secret: "gggg-1", Expires: &time.Time{}},
		{Name: "fixed-host", Enabled: true, Secret: "ffff-1", Host: "gw-1", Source: "gw"},
	}}
	r, err := Render([]Input{in}, nil, "pw", RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"hec_hec_team_a": "aaaa-1", "hec_hec_fixed_host": "ffff-1"} {
		if r.Secrets[key] != want || !strings.Contains(r.YAML, "SECRET[logline."+key+"]") {
			t.Errorf("secret %s: %q in %v", key, r.Secrets[key], r.Secrets)
		}
	}
	for _, key := range []string{"hec_hec_old", "hec_hec_gone"} {
		if _, ok := r.Secrets[key]; ok || strings.Contains(r.YAML, key) {
			t.Errorf("a disabled or expired token is still valid: %s", key)
		}
	}
	for _, secret := range []string{"aaaa-1", "oooo-1", "gggg-1", "ffff-1"} {
		if strings.Contains(r.YAML, secret) {
			t.Errorf("the configuration holds the secret %s", secret)
		}
	}
	vrl := TagVRL(&in)
	a := in.Tokens[0]
	for _, want := range []string{
		`store_hec_token: true`,
	} {
		if !strings.Contains(r.YAML, want) {
			t.Errorf("YAML lacks %q", want)
		}
	}
	for _, want := range []string{
		`.fields.hec_input = "hec"`,
		`tok = sha2(to_string(get_secret("splunk_hec_token")), variant: "SHA-256")`,
		`if tok == "` + a.Hash() + `" {`,
		`if now() > t'2030-01-02T03:04:05Z' { abort }`,
		`.fields.hec_token = "team-a"`,
		`if .splunk_index == null { .splunk_index = "team" }`,
		`if .splunk_sourcetype == null { .splunk_sourcetype = "app" }`,
		`if .splunk_index != null && !includes(["team", "main"], .splunk_index) {`,
		`.fields.index_denied = .splunk_index`,
		`.splunk_index = "team"`,
		`.fields.hec_token = "fixed-host"`,
		`.host = "gw-1"`,
		`if .splunk_source == null { .splunk_source = "gw" }`,
	} {
		if !strings.Contains(vrl, want) {
			t.Errorf("tag VRL lacks %q:\n%s", want, vrl)
		}
	}
	if strings.Contains(vrl, `"old"`) || strings.Contains(vrl, in.Tokens[1].Hash()) {
		t.Errorf("a disabled token is in the tag VRL")
	}
	// The token block comes before the sender's metadata is honored, so
	// a token's default index is what an event without one gets.
	if strings.Index(vrl, `.fields.hec_token = "team-a"`) > strings.Index(vrl, `if .splunk_index != null { .index = del(.splunk_index) }`) {
		t.Errorf("the token block comes after the sender's metadata")
	}
	// No live token: the input cannot render; the error says what to do.
	none := in
	none.Tokens = []HECToken{{Name: "x", Enabled: false, Secret: "s"}}
	if _, err := Render([]Input{none}, nil, "pw", RenderOptions{}); err == nil || !strings.Contains(err.Error(), "none of its tokens") {
		t.Errorf("no live token: %v", err)
	}
}

// Inputs written before tokens were named carry one Token; reading them
// makes it the "default" token, and the store writes the new shape.
func TestHECTokensMigrateLegacyToken(t *testing.T) {
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddInput(Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Token: "legacy-secret"}); err != nil {
		t.Fatal(err)
	}
	in, err := s.Input("hec")
	if err != nil {
		t.Fatal(err)
	}
	d := in.FindToken(DefaultTokenName)
	if in.Token != "" || d == nil || d.Secret != "legacy-secret" || !d.Enabled {
		t.Fatalf("migrated: %+v", in)
	}
	// Tokens are managed on the input; the last one cannot go.
	if _, err := in.AddToken(HECToken{Name: "Bad Name"}); err == nil {
		t.Error("a bad name was accepted")
	}
	if _, err := in.AddToken(HECToken{Name: DefaultTokenName}); err == nil {
		t.Error("a duplicate name was accepted")
	}
	made, err := in.AddToken(HECToken{Name: "team-b", Index: "b", Indexes: []string{"b", "shared"}})
	if err != nil || made.Secret == "" || !made.Enabled || made.Created.IsZero() {
		t.Fatalf("add: %+v, %v", made, err)
	}
	if _, err := in.AddToken(HECToken{Name: "team-c", Index: "c", Indexes: []string{"b"}}); err == nil {
		t.Error("a default index outside the allowed list was accepted")
	}
	if err := s.UpdateInput(*in); err != nil {
		t.Fatal(err)
	}
	again, _ := s.Input("hec")
	if len(again.Tokens) != 2 || again.Tokens[0].Name != DefaultTokenName || again.Tokens[1].Name != "team-b" || again.Tokens[1].Secret != made.Secret {
		t.Errorf("stored: %+v", again.Tokens)
	}
	if err := again.RemoveToken("nope"); err == nil {
		t.Error("removing an unknown token succeeded")
	}
	if err := again.RemoveToken(DefaultTokenName); err != nil {
		t.Error(err)
	}
	if err := again.RemoveToken("team-b"); err == nil || !strings.Contains(err.Error(), "last token") {
		t.Errorf("the last token went: %v", err)
	}
	pub := again.Public()
	if pub.Tokens[0].Secret != "" || again.Tokens[0].Secret == "" {
		t.Errorf("Public leaks or clears the secret: %+v / %+v", pub.Tokens, again.Tokens)
	}
	// A non-HEC input may not carry tokens.
	if err := (&Input{ID: "t", Type: InputTCP, Port: 1, Tokens: []HECToken{{Name: "x", Secret: "s"}}}).Validate(); err == nil {
		t.Error("tokens on a TCP input were accepted")
	}
}
