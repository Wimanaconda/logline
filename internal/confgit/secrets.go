// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// The secret check (D29-5): the exporter leaves secrets out, so a hit
// means a new field leaked through and needs a code fix. The commit is
// refused, the error names the file and the rule, never the value.
var secretRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"an API token", regexp.MustCompile(`\bll_[A-Za-z0-9_-]{16,}`)},
	{"a password hash", regexp.MustCompile(`\$argon2id\$`)},
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"an AWS access key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"a sealed secret", regexp.MustCompile(regexp.QuoteMeta(secrets.Prefix))},
}

var (
	uuidRE      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	secretKeyRE = regexp.MustCompile(`(?i)(token|secret|password|passwd|(^|_)key$)`)
)

// SecretError is a refused commit.
type SecretError struct {
	Path, Rule string
}

func (e *SecretError) Error() string {
	return fmt.Sprintf("secret check: %s holds %s; the commit is refused", e.Path, e.Rule)
}

// Scan checks every file of the tree and returns the first hit.
func Scan(t Tree) error {
	for _, p := range t.Paths() {
		if err := scanFile(p, t[p]); err != nil {
			return err
		}
	}
	return nil
}

func scanFile(path string, data []byte) error {
	for _, rule := range secretRules {
		if rule.re.Match(data) {
			return &SecretError{Path: path, Rule: rule.name}
		}
	}
	if !strings.HasSuffix(path, ".json") {
		return nil
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil // not JSON; the regexes above are the check
	}
	if key := secretValue("", v); key != "" {
		return &SecretError{Path: path, Rule: "a key-shaped value under " + key}
	}
	if path == egress.File {
		// The proxy's password never belongs in the history, sealed or
		// not, nor credentials in its URL.
		if o, ok := v.(map[string]any); ok {
			if p, ok := o["proxy"].(map[string]any); ok {
				if pw, _ := p["password"].(string); pw != "" {
					return &SecretError{Path: path, Rule: "the proxy password"}
				}
				if u, _ := p["url"].(string); strings.Contains(u, "@") {
					return &SecretError{Path: path, Rule: "credentials in the proxy URL"}
				}
			}
		}
	}
	return nil
}

// secretValue walks a decoded JSON value and returns the name of the
// first key named like a secret whose value is UUID-shaped, or "".
func secretValue(key string, v any) string {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if hit := secretValue(k, e); hit != "" {
				return hit
			}
		}
	case []any:
		for _, e := range x {
			if hit := secretValue(key, e); hit != "" {
				return hit
			}
		}
	case string:
		if key != "" && secretKeyRE.MatchString(key) && uuidRE.MatchString(x) {
			return key
		}
	}
	return ""
}
