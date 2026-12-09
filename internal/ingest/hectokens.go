// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// HECToken is one of the tokens a HEC input accepts. One team or
// application gets one token, named, with its own defaults for the
// events it sends, the indexes it may write to, and an expiry. The
// secret is the token value senders put in the Authorization header; it
// is kept in inputs.json (mode 0600) and rendered into secrets.json for
// Vector, and it never leaves the server after the one answer that shows
// it. Vector's configuration carries only its SHA-256, which the tagging
// stage compares against the token the event arrived under.
type HECToken struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Secret  string `json:"secret,omitempty"`

	// Defaults for an event that names none of its own; they come before
	// the input's own defaults.
	Index      string `json:"index,omitempty"`
	Sourcetype string `json:"sourcetype,omitempty"`
	Source     string `json:"source,omitempty"`
	// Host, when set, names every event this token sends, whatever the
	// event says.
	Host string `json:"host,omitempty"`
	// Indexes, when set, are the only indexes the token may write to. An
	// event naming another lands in the token's default index (or the
	// input's) with the name it asked for in fields.index_denied. Unset,
	// the token may write any index but the platform's own (_alerts,
	// _audit, _internal and _metrics, reserved.go); a list allows one of
	// those by naming it, or every index starting with "_" with "_*".
	Indexes []string `json:"indexes,omitempty"`
	// Expires, when set, is when the token stops being accepted: the
	// tagging stage drops its events after that instant, and the next
	// apply leaves it out of Vector's valid tokens.
	Expires *time.Time `json:"expires,omitempty"`
	Created time.Time  `json:"created"`
}

var tokenNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// DefaultTokenName is the token an input gets when it is created, so a
// HEC input always has one; it is a token like any other after that.
const DefaultTokenName = "default"

// Validate checks a token's own fields.
func (t *HECToken) Validate() error {
	if !tokenNameRe.MatchString(t.Name) {
		return fmt.Errorf("token name %q: lowercase letters, digits, _ and -, up to 63 characters", t.Name)
	}
	if t.Secret == "" {
		return fmt.Errorf("token %s has no secret", t.Name)
	}
	for _, ix := range t.Indexes {
		if ix == "" || strings.ContainsAny(ix, " \t\"'\\") {
			return fmt.Errorf("token %s: bad index name %q", t.Name, ix)
		}
	}
	if t.Indexes != nil && t.Index != "" && !contains(t.Indexes, t.Index) {
		return fmt.Errorf("token %s: its default index %s is not among the indexes it may write to", t.Name, t.Index)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Expired says whether the token is past its expiry at now.
func (t *HECToken) Expired(now time.Time) bool {
	return t.Expires != nil && !now.Before(*t.Expires)
}

// Live says whether Vector should accept the token: enabled and not
// expired at now.
func (t *HECToken) Live(now time.Time) bool { return t.Enabled && !t.Expired(now) }

// SecretKey is the token's key in secrets.json: hec_<input>_<token>.
func (t *HECToken) SecretKey(inputID string) string {
	return "hec_" + componentRe.ReplaceAllString(strings.ToLower(inputID), "_") + "_" + componentRe.ReplaceAllString(strings.ToLower(t.Name), "_")
}

// Hash is the SHA-256 of the secret as hex, which is what the rendered
// configuration carries.
func (t *HECToken) Hash() string {
	sum := sha256.Sum256([]byte(t.Secret))
	return hex.EncodeToString(sum[:])
}

// normalizeTokens carries an input written before tokens were named: its
// single Token becomes the token "default". It also keeps the tokens
// sorted by name so files and diffs are stable.
func (in *Input) normalizeTokens() {
	if in.Type != InputHEC {
		in.Token = ""
		in.Tokens = nil
		return
	}
	if in.Token != "" {
		if in.FindToken(DefaultTokenName) == nil {
			in.Tokens = append(in.Tokens, HECToken{Name: DefaultTokenName, Enabled: true, Secret: in.Token, Created: time.Now().UTC().Truncate(time.Second)})
		}
		in.Token = ""
	}
	sortTokens(in.Tokens)
}

func sortTokens(ts []HECToken) {
	for i := 1; i < len(ts); i++ {
		for j := i; j > 0 && ts[j].Name < ts[j-1].Name; j-- {
			ts[j], ts[j-1] = ts[j-1], ts[j]
		}
	}
}

// FindToken returns the token of that name, or nil.
func (in *Input) FindToken(name string) *HECToken {
	for i := range in.Tokens {
		if in.Tokens[i].Name == name {
			return &in.Tokens[i]
		}
	}
	return nil
}

// AddToken appends a token with a fresh secret and returns it.
func (in *Input) AddToken(t HECToken) (*HECToken, error) {
	if in.Type != InputHEC {
		return nil, fmt.Errorf("input %s is not a HEC input", in.ID)
	}
	if in.FindToken(t.Name) != nil {
		return nil, fmt.Errorf("input %s already has a token named %s", in.ID, t.Name)
	}
	t.Secret = NewToken()
	t.Enabled = true
	t.Created = time.Now().UTC().Truncate(time.Second)
	if err := t.Validate(); err != nil {
		return nil, err
	}
	in.Tokens = append(in.Tokens, t)
	sortTokens(in.Tokens)
	return in.FindToken(t.Name), nil
}

// RemoveToken drops a token; the last one cannot go, since a HEC input
// without a token accepts nothing and could not be told from a broken
// one (disable it instead).
func (in *Input) RemoveToken(name string) error {
	i := -1
	for k := range in.Tokens {
		if in.Tokens[k].Name == name {
			i = k
		}
	}
	if i < 0 {
		return fmt.Errorf("input %s has no token named %s", in.ID, name)
	}
	if len(in.Tokens) == 1 {
		return fmt.Errorf("input %s: its last token cannot be removed; disable it, or remove the input", in.ID)
	}
	in.Tokens = append(in.Tokens[:i], in.Tokens[i+1:]...)
	return nil
}

// Public is the input as it may leave the server: no token secrets.
func (in Input) Public() Input {
	in.Token = ""
	// A connector's secrets: which are set, never their values.
	if in.Secrets != nil {
		set := make(map[string]string, len(in.Secrets))
		for k := range in.Secrets {
			set[k] = ""
		}
		in.Secrets = set
	}
	if in.Tokens != nil {
		ts := make([]HECToken, len(in.Tokens))
		for i, t := range in.Tokens {
			t.Secret = ""
			ts[i] = t
		}
		in.Tokens = ts
	}
	return in
}

// tokenVRL is the per-token part of a HEC input's tagging stage: which
// token the event arrived under (with store_hec_token Vector keeps it as
// the event secret splunk_hec_token, read with get_secret; it is not in
// the %metadata namespace), compared by SHA-256 so the configuration never
// holds a secret; then the token's expiry, name, defaults, fixed host and
// allowed indexes. The input's own defaults follow in TagVRL.
func tokenVRL(in *Input) string {
	if len(in.Tokens) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, ".fields.hec_input = %s\n", vrlString(in.ID))
	b.WriteString(`tok = sha2(to_string(get_secret("splunk_hec_token")), variant: "SHA-256")
`)
	for i := range in.Tokens {
		t := &in.Tokens[i]
		if !t.Enabled {
			continue
		}
		fmt.Fprintf(&b, "if tok == %s {\n", vrlString(t.Hash()))
		if t.Expires != nil {
			fmt.Fprintf(&b, "  if now() > t'%s' { abort }\n", t.Expires.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(&b, "  .fields.hec_token = %s\n", vrlString(t.Name))
		fallback := t.Index
		if fallback == "" {
			fallback = in.Index
		}
		if fallback == "" {
			fallback = "main"
		}
		if t.Indexes == nil && in.ID != AgentsInputID {
			// No list: any index but the platform's own (D-SEC-4), judged
			// on what the sender named, before the token's default.
			fmt.Fprintf(&b, "  if .splunk_index != null && %s {\n    .fields.index_denied = .splunk_index\n    .splunk_index = %s\n  }\n", reservedVRL(".splunk_index"), vrlString(fallback))
		}
		if t.Host != "" {
			fmt.Fprintf(&b, "  .host = %s\n", vrlString(t.Host))
		}
		if t.Index != "" {
			fmt.Fprintf(&b, "  if .splunk_index == null { .splunk_index = %s }\n", vrlString(t.Index))
		}
		if t.Sourcetype != "" {
			fmt.Fprintf(&b, "  if .splunk_sourcetype == null { .splunk_sourcetype = %s }\n", vrlString(t.Sourcetype))
		}
		if t.Source != "" {
			fmt.Fprintf(&b, "  if .splunk_source == null { .splunk_source = %s }\n", vrlString(t.Source))
		}
		if t.Indexes != nil {
			cond := "!includes(" + vrlStringList(t.Indexes) + ", .splunk_index)"
			for _, ix := range t.Indexes {
				if ix == AllReserved {
					cond += " && !" + underscoreVRL(".splunk_index")
					break
				}
			}
			fmt.Fprintf(&b, "  if .splunk_index != null && %s {\n    .fields.index_denied = .splunk_index\n    .splunk_index = %s\n  }\n", cond, vrlString(fallback))
		}
		// An "index" key in a JSON event's body (or its fields object)
		// lands at the top of the event, where it names the index only
		// when no metadata index and no token default does (they replace
		// it below). It keeps exactly that reach, and meets the token's
		// list and the platform rule there, which it passed before (#416,
		// D416-10).
		if in.ID != AgentsInputID {
			bodyCond := ""
			switch {
			case t.Indexes != nil:
				bodyCond = "!includes(" + vrlStringList(t.Indexes) + ", .index)"
				for _, ix := range t.Indexes {
					if ix == AllReserved {
						bodyCond += " && !" + underscoreVRL(".index")
						break
					}
				}
			default:
				bodyCond = reservedVRL(".index")
			}
			fmt.Fprintf(&b, "  if .splunk_index == null && .index != null && %s {\n    .fields.index_denied = .index\n    .index = %s\n  }\n", bodyCond, vrlString(fallback))
		}
		b.WriteString("}\n")
	}
	return b.String()
}
