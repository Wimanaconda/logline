// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Tokens in an alert's actions (docs/ALERTS.md, "Tokens, modes and
// limits"; D390-1, D390-2). A token is a name between dollar signs:
//
//	$result.email$     the field email of the row the send reads
//	$email$            the same, short: any name that is not alert.<x>
//	$alert.title$      one of the alert's own values (alertNames)
//	$result.user|someone$  with a fallback when the value is missing
//	$$                 a dollar sign
//
// A dollar sign that does not start a token is text, so "$5" and
// "costs $5 to $10" stay as written. A token's value is encoded for
// where it lands (an address, a mail header, a URL's query, JSON, text)
// and never adds a header, a recipient or a host of its own.

// Token namespaces.
const (
	nsResult = "result"
	nsAlert  = "alert"
)

// alertNames are the alert's own values a token reads, $alert.<name>$.
var alertNames = []string{"id", "title", "description", "severity", "condition", "count", "message", "owner", "query", "earliest", "latest",
	"health", "host", "link", "page", "time", "group", "detection", "item", "item_link", "details"}

// AlertTokens lists the alert's own values for the editor.
func AlertTokens() []string { return slices.Clone(alertNames) }

// payloadKeys are the webhook body's own fields, which an added body
// field may not take.
var payloadKeys = []string{"alert", "title", "description", "severity", "condition", "message", "count", "fired_at", "owner", "query", "earliest", "latest",
	"health", "host", "link", "page", "items", "detection", "attack", "group", "suppressed", "correlation", "columns", "results", "row"}

// tokenRe is a token at the start of the text: a name and an optional
// fallback after a bar.
var tokenRe = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_.:@-]{0,127})(?:\|([^$\r\n]{0,200}))?\$`)

type token struct {
	ns, name string
	def      string
	hasDef   bool
	raw      string
}

type segment struct {
	lit string
	tok *token
}

// template is text with tokens, parsed.
type template struct{ segs []segment }

func parseTemplate(s string) template {
	var t template
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			t.segs = append(t.segs, segment{lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); {
		if s[i] != '$' {
			lit.WriteByte(s[i])
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			lit.WriteByte('$')
			i += 2
			continue
		}
		m := tokenRe.FindStringSubmatchIndex(s[i:])
		if m == nil {
			lit.WriteByte('$')
			i++
			continue
		}
		flush()
		name := s[i+m[2] : i+m[3]]
		tok := &token{raw: s[i : i+m[1]]}
		if m[4] >= 0 {
			tok.hasDef, tok.def = true, s[i+m[4]:i+m[5]]
		}
		switch {
		case strings.HasPrefix(name, nsAlert+"."):
			tok.ns, tok.name = nsAlert, name[len(nsAlert)+1:]
		case strings.HasPrefix(name, nsResult+"."):
			tok.ns, tok.name = nsResult, name[len(nsResult)+1:]
		default:
			tok.ns, tok.name = nsResult, name
		}
		t.segs = append(t.segs, segment{tok: tok})
		i += m[1]
	}
	flush()
	return t
}

func (t template) hasTokens() bool {
	for _, s := range t.segs {
		if s.tok != nil {
			return true
		}
	}
	return false
}

// literal is the template's text without its tokens.
func (t template) literal() string {
	var b strings.Builder
	for _, s := range t.segs {
		b.WriteString(s.lit)
	}
	return b.String()
}

// single is the template's one token when it is nothing else.
func (t template) single() *token {
	if len(t.segs) == 1 && t.segs[0].tok != nil {
		return t.segs[0].tok
	}
	return nil
}

func (t template) tokens() []token {
	var out []token
	for _, s := range t.segs {
		if s.tok != nil {
			out = append(out, *s.tok)
		}
	}
	return out
}

func (t template) usesResult() bool {
	for _, tok := range t.tokens() {
		if tok.ns == nsResult {
			return true
		}
	}
	return false
}

// checkTemplate parses text and refuses a token that can never have a
// value: an alert value that does not exist, a field name that is not
// one.
func checkTemplate(s, what string) (template, error) {
	t := parseTemplate(s)
	for _, tok := range t.tokens() {
		switch tok.ns {
		case nsAlert:
			if !slices.Contains(alertNames, tok.name) {
				return t, fmt.Errorf("%s: %s is not one of the alert's values ($alert.<name>$, the names: %s)", what, tok.raw, strings.Join(alertNames, ", "))
			}
		default:
			if !fieldRe.MatchString(tok.name) {
				return t, fmt.Errorf("%s: %s does not name a field", what, tok.raw)
			}
		}
	}
	return t, nil
}

// checkURLTemplate keeps a webhook URL's tokens in its query string:
// the scheme, the host and the path are the operator's alone.
func checkURLTemplate(raw string) error {
	prefix, query, _ := strings.Cut(raw, "?")
	if parseTemplate(prefix).hasTokens() {
		return fmt.Errorf("url: tokens go in the query string's values (after the ?), never in the scheme, the host or the path")
	}
	_, err := checkTemplate(query, "url")
	return err
}

// ---- values ----------------------------------------------------------------------

// tokenEnv is what a send's tokens read: the firing and its row.
type tokenEnv struct {
	p   Payload
	row map[string]any
}

// values is a token's value, as text (several for a multivalue field)
// and as it is; ok is false when it is missing or empty.
func (e tokenEnv) values(t token) (vals []string, native any, ok bool) {
	if t.ns == nsAlert {
		s, n := e.alert(t.name)
		if s == "" {
			return nil, nil, false
		}
		return []string{s}, n, true
	}
	v, has := e.row[t.name]
	if !has || v == nil {
		return nil, nil, false
	}
	switch x := v.(type) {
	case []any:
		for _, y := range x {
			if y == nil {
				continue
			}
			if s := fmt.Sprint(y); s != "" {
				vals = append(vals, s)
			}
		}
	case []string:
		for _, s := range x {
			if s != "" {
				vals = append(vals, s)
			}
		}
	default:
		if s := fmt.Sprint(v); s != "" {
			vals = []string{s}
		}
	}
	return vals, v, len(vals) > 0
}

// alert is one of the alert's own values.
func (e tokenEnv) alert(name string) (string, any) {
	p := e.p
	switch name {
	case "id":
		return p.Alert, p.Alert
	case "title":
		return p.Title, p.Title
	case "description":
		return p.Description, p.Description
	case "severity":
		return p.Severity, p.Severity
	case "condition":
		return p.Condition, p.Condition
	case "count":
		return strconv.Itoa(p.Count), p.Count
	case "message":
		return p.Message, p.Message
	case "owner":
		return p.Owner, p.Owner
	case "query":
		return p.Query, p.Query
	case "earliest":
		return p.Earliest, p.Earliest
	case "latest":
		return p.Latest, p.Latest
	case "health":
		return p.Health, p.Health
	case "host":
		return p.Host, p.Host
	case "link":
		return p.Link, p.Link
	case "page":
		return p.Page, p.Page
	case "time":
		t := p.FiredAt.UTC().Format(time.RFC3339)
		return t, t
	case "group":
		if len(p.Group) == 0 {
			return "", nil
		}
		g := groupText(p.Group)
		return g, g
	case "detection":
		return p.Detection, p.Detection
	case "item":
		if len(p.Items) == 0 {
			return "", nil
		}
		return "#" + strconv.FormatInt(p.Items[0].ID, 10), p.Items[0].ID
	case "item_link":
		if len(p.Items) == 0 {
			return "", nil
		}
		return p.Items[0].Link, p.Items[0].Link
	case "details":
		t := Text(p)
		return t, t
	}
	return "", nil
}

// ---- rendering --------------------------------------------------------------------

// render is the template's text with each token's value encoded by
// enc, several values joined by join; missing lists the tokens that
// had no value and no fallback, which read as empty.
func (t template) render(e tokenEnv, enc func(string) string, join string) (out string, missing []string) {
	var b strings.Builder
	for _, s := range t.segs {
		if s.tok == nil {
			b.WriteString(s.lit)
			continue
		}
		vals, _, ok := e.values(*s.tok)
		v := strings.Join(vals, join)
		if !ok {
			v = s.tok.def
			if !s.tok.hasDef {
				missing = append(missing, s.tok.raw)
			}
		}
		b.WriteString(enc(v))
	}
	return b.String(), missing
}

// encText keeps text as it is, line breaks and tabs included, without
// the other control characters.
func encText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, strings.ReplaceAll(s, "\r\n", "\n"))
}

// encLine keeps text on one line: a mail header, a subject. A line break
// or any control character is a space, so a value never adds a header.
func encLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// addrPartBad are the characters a value composed into an address may
// not hold: they would make it a list, a name or a route.
const addrPartBad = " ,;<>()[]\"\\:"

// recipients renders an address template to the addresses it sends to.
// A plain address is as written. A token whose value is one address is
// that address; a multivalue field's values are each an address of
// their own (D390-4); a value with a comma, or anything else that is
// not one address, is refused rather than split. A value composed into
// an address ($result.user$@example.com) must be a plain word. empty
// says the address had no value.
func (t template) recipients(e tokenEnv) (addrs []string, empty bool, problem string) {
	if !t.hasTokens() {
		return []string{t.literal()}, false, ""
	}
	if tok := t.single(); tok != nil {
		vals, _, ok := e.values(*tok)
		if !ok {
			if !tok.hasDef || strings.TrimSpace(tok.def) == "" {
				return nil, true, ""
			}
			vals = []string{tok.def}
		}
		for _, v := range vals {
			a, why := oneAddress(v)
			if why != "" {
				return nil, false, fmt.Sprintf("%s: %s", tok.raw, why)
			}
			addrs = append(addrs, a)
		}
		return addrs, false, ""
	}
	var b strings.Builder
	for _, s := range t.segs {
		if s.tok == nil {
			b.WriteString(s.lit)
			continue
		}
		vals, _, ok := e.values(*s.tok)
		if !ok {
			if !s.tok.hasDef || s.tok.def == "" {
				return nil, true, ""
			}
			vals = []string{s.tok.def}
		}
		if len(vals) > 1 {
			return nil, false, fmt.Sprintf("%s has %d values; a multivalue field is a whole recipient, not part of one", s.tok.raw, len(vals))
		}
		if strings.ContainsAny(vals[0], addrPartBad) || strings.IndexFunc(vals[0], unicode.IsControl) >= 0 {
			return nil, false, fmt.Sprintf("%s is %q, which cannot be part of an address", s.tok.raw, clipText(vals[0], 80))
		}
		b.WriteString(vals[0])
	}
	a, why := oneAddress(b.String())
	if why != "" {
		return nil, false, why
	}
	return []string{a}, false, ""
}

// oneAddress is v as one bare address, or why it is not one.
func oneAddress(v string) (string, string) {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, ",;") {
		return "", fmt.Sprintf("%q is a list, not one address; a list is sent to only as a multivalue field", clipText(v, 80))
	}
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return "", "the address holds a line break or a control character"
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address == "" || strings.ContainsAny(a.Address, addrPartBad) || strings.IndexFunc(a.Address, unicode.IsControl) >= 0 {
		return "", fmt.Sprintf("%q is not an email address", clipText(v, 80))
	}
	return a.Address, ""
}

// domainAllowed says an address is in one of the domains or below one.
func domainAllowed(addr string, domains []string) bool {
	_, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return false
	}
	dom = strings.ToLower(strings.TrimSuffix(dom, "."))
	for _, d := range domains {
		if dom == d || strings.HasSuffix(dom, "."+d) {
			return true
		}
	}
	return false
}

// renderURL fills a webhook URL's query tokens, each value URL-encoded,
// and checks the result goes where the URL went: the scheme, the host
// and the path cannot change.
func renderURL(raw string, e tokenEnv) (string, []string, error) {
	prefix, query, hasQuery := strings.Cut(raw, "?")
	if !hasQuery {
		return raw, nil, nil
	}
	q, missing := parseTemplate(query).render(e, url.QueryEscape, ",")
	out := prefix + "?" + q
	want, err1 := url.Parse(prefix)
	got, err2 := url.Parse(out)
	if err1 != nil || err2 != nil || got.Scheme != want.Scheme || got.Host != want.Host || got.Path != want.Path || got.User.String() != want.User.String() {
		return "", missing, fmt.Errorf("the tokens changed where the webhook goes")
	}
	return out, missing, nil
}

// shownURL is a webhook URL as a preview shows it: the scheme and the
// host, and of the query only the parameters a token fills, rendered;
// the rest may be a secret.
func shownURL(raw string, e tokenEnv) string {
	base := notify.Redact(raw)
	_, query, ok := strings.Cut(raw, "?")
	if !ok {
		return base
	}
	var parts []string
	for _, part := range strings.Split(query, "&") {
		t := parseTemplate(part)
		if !t.hasTokens() {
			continue
		}
		s, _ := t.render(e, url.QueryEscape, ",")
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return base
	}
	return base + "/…?" + strings.Join(parts, "&")
}

// renderField is a webhook body field's value: one token alone keeps
// its value's type (a number, a list); anything else is text.
func renderField(raw string, e tokenEnv) any {
	t := parseTemplate(raw)
	if tok := t.single(); tok != nil {
		_, native, ok := e.values(*tok)
		if !ok {
			return tok.def
		}
		return native
	}
	s, _ := t.render(e, encText, ", ")
	return s
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// ---- what the actions read --------------------------------------------------------

// templates are every text of the action that takes tokens.
func (a Action) templates() []string {
	var out []string
	out = append(out, a.To...)
	out = append(out, a.Cc...)
	out = append(out, a.Subject, a.Message)
	if _, q, ok := strings.Cut(a.URL, "?"); ok {
		out = append(out, q)
	}
	keys := make([]string, 0, len(a.BodyFields))
	for k := range a.BodyFields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, a.BodyFields[k])
	}
	return out
}

// usesResult says a text of the action reads the rows.
func (a Action) usesResult() bool {
	for _, s := range a.templates() {
		if parseTemplate(s).usesResult() {
			return true
		}
	}
	return false
}

// resultTokens are the fields the action's tokens read, in order.
func (a Action) resultTokens() []token {
	var out []token
	seen := map[string]bool{}
	for _, s := range a.templates() {
		for _, tok := range parseTemplate(s).tokens() {
			if tok.ns == nsResult && !seen[tok.name] {
				seen[tok.name] = true
				out = append(out, tok)
			}
		}
	}
	return out
}

// recipientsFromResults says an email's address comes from the rows.
func (a Action) recipientsFromResults() bool {
	for _, s := range append(slices.Clone(a.To), a.Cc...) {
		if parseTemplate(s).usesResult() {
			return true
		}
	}
	return false
}

// OutputFields are the fields a search's rows can carry, when that can
// be known from its commands: after stats, top, table or fields the
// columns are named; over raw events any field may be there and known
// is false. A command this does not follow makes them unknown too.
func OutputFields(query string) (fields []string, known bool) {
	p, err := spl.Parse(query)
	if err != nil || p == nil {
		return nil, false
	}
	var cur map[string]bool
	set := func(names ...[]string) map[string]bool {
		m := map[string]bool{}
		for _, list := range names {
			for _, n := range list {
				m[n] = true
			}
		}
		return m
	}
	wild := func(list []string) bool {
		return slices.ContainsFunc(list, func(f string) bool { return strings.Contains(f, "*") })
	}
	aggNames := func(aggs []spl.Agg) []string {
		out := make([]string, len(aggs))
		for i, a := range aggs {
			out[i] = a.DefaultName()
		}
		return out
	}
	for _, c := range p.Commands {
		switch c := c.(type) {
		case *spl.SearchCmd, *spl.WhereCmd, *spl.SortCmd, *spl.HeadCmd, *spl.DedupCmd, *spl.TailCmd, *spl.ReverseCmd, *spl.RegexCmd, *spl.MvexpandCmd:
		case *spl.StatsCmd:
			cur = set(c.By, aggNames(c.Aggs))
		case *spl.TopCmd:
			extra := []string{}
			if c.ShowCount {
				extra = append(extra, orName(c.CountField, "count"))
			}
			if c.ShowPerc {
				extra = append(extra, orName(c.PercentField, "percent"))
			}
			cur = set(c.Fields, c.By, extra)
		case *spl.TableCmd:
			if wild(c.Fields) {
				cur = nil
			} else {
				cur = set(c.Fields)
			}
		case *spl.FieldsCmd:
			switch {
			case wild(c.Fields):
				if !c.Remove {
					cur = nil
				}
			case c.Remove:
				for _, f := range c.Fields {
					delete(cur, f)
				}
			case cur == nil:
				cur = set(c.Fields)
			default:
				keep := map[string]bool{}
				for _, f := range c.Fields {
					if cur[f] {
						keep[f] = true
					}
				}
				cur = keep
			}
		case *spl.EvalCmd:
			for _, as := range c.Assigns {
				if cur != nil {
					cur[as.Field] = true
				}
			}
		case *spl.RenameCmd:
			if cur == nil {
				continue
			}
			for _, pr := range c.Pairs {
				if strings.Contains(pr.From, "*") || strings.Contains(pr.To, "*") {
					cur = nil
					break
				}
				if cur[pr.From] {
					delete(cur, pr.From)
					cur[pr.To] = true
				}
			}
		case *spl.EventstatsCmd:
			for _, n := range aggNames(c.Aggs) {
				if cur != nil {
					cur[n] = true
				}
			}
		case *spl.StreamstatsCmd:
			for _, n := range aggNames(c.Aggs) {
				if cur != nil {
					cur[n] = true
				}
			}
		case *spl.FillnullCmd:
			for _, f := range c.Fields {
				if cur != nil {
					cur[f] = true
				}
			}
		default:
			cur = nil
		}
	}
	if cur == nil {
		return nil, false
	}
	for f := range cur {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	return fields, true
}

func orName(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// TokenWarnings are what the search's actions' tokens may get wrong,
// said on save and in the preview but not refused: a field the search
// does not return (where its fields can be known), an address read
// from the first row only, result tokens with no rows to read (D390-9).
func (s Search) TokenWarnings() []string {
	if s.Alert == nil {
		return nil
	}
	var fields []string
	known := false
	switch {
	case s.Health != "":
		fields, known = []string{"check", "fix", "message", "status"}, true
	case s.Correlation != nil:
	default:
		fields, known = OutputFields(s.Query)
	}
	has := map[string]bool{}
	for _, f := range fields {
		has[f] = true
	}
	var out []string
	for i, a := range s.Alert.Actions {
		n := i + 1
		toks := a.resultTokens()
		if len(toks) == 0 {
			continue
		}
		if known {
			for _, tok := range toks {
				if has[tok.name] {
					continue
				}
				fall := "reads as empty"
				if tok.hasDef {
					fall = fmt.Sprintf("reads as its fallback %q", tok.def)
				}
				returns := "nothing"
				if len(fields) > 0 {
					returns = strings.Join(fields, ", ")
				}
				out = append(out, fmt.Sprintf("action %d (%s): %s names a field the search does not return (it returns %s); it %s", n, a.Type, tok.raw, returns, fall))
			}
		}
		if s.Alert.Condition == CondNoResults {
			out = append(out, fmt.Sprintf("action %d (%s): the alert fires when there are no rows, so its result tokens read as empty or their fallbacks", n, a.Type))
		}
		if a.Type == ActionEmail && !a.EachRow() && a.recipientsFromResults() {
			first := "the first row"
			if len(s.Alert.ThrottleFields) > 0 {
				first = "the first row of each combination of " + strings.Join(s.Alert.ThrottleFields, ", ")
			}
			out = append(out, fmt.Sprintf("action %d (email) sends once per firing, to the address in %s, with every row in the message; choose \"for each result row\" to write to each row's address with its own row", n, first))
		}
	}
	return out
}
