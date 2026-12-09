// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
)

// ---- the indicator browser ---------------------------------------------------------

// Row is one indicator of the build searches read.
type Row struct {
	Value      string    `json:"value"`
	Type       string    `json:"type"`
	Feeds      []string  `json:"feeds"`
	Confidence int       `json:"confidence"`
	Threat     string    `json:"threat,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	Ref        string    `json:"ref,omitempty"`
	FirstSeen  time.Time `json:"first_seen,omitzero"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
	Expires    time.Time `json:"expires,omitzero"`
	// Matches and LastMatch are its sightings in the last 30 days that
	// the reader may see.
	Matches   int64     `json:"matches"`
	LastMatch time.Time `json:"last_match,omitzero"`
}

// Query is what the browser asks for.
type Query struct {
	Q       string   `json:"q,omitempty"`
	Types   []string `json:"types,omitempty"`
	Feeds   []string `json:"feeds,omitempty"`
	Conf    []string `json:"confidence,omitempty"` // buckets: 90, 70, 40, 0
	Expiry  []string `json:"expiry,omitempty"`     // never, 1d, 7d, 30d, later
	Matched bool     `json:"matched,omitempty"`
	Sort    string   `json:"sort,omitempty"` // value, type, confidence, first_seen, last_seen, expires, matches
	Desc    bool     `json:"desc,omitempty"`
	Offset  int      `json:"offset,omitempty"`
	Limit   int      `json:"limit,omitempty"`
	// Access is the reader's index list, which decides the sightings
	// counted (chsql.IndexAccess).
	Access []string `json:"-"`
}

// Page is a page of the browser with the facet counts.
type Page struct {
	Version int                         `json:"version"`
	Total   int64                       `json:"total"`
	Rows    []Row                       `json:"rows"`
	Facets  map[string]map[string]int64 `json:"facets"`
}

// ConfBuckets are the confidence facet's buckets: the bucket's name and
// its lower bound.
var ConfBuckets = []struct {
	Name string
	Low  int
	High int
}{{"90", 90, 100}, {"70", 70, 89}, {"40", 40, 69}, {"0", 0, 39}}

const confBucketSQL = "multiIf(`confidence` >= 90, '90', `confidence` >= 70, '70', `confidence` >= 40, '40', '0')"
const expiryBucketSQL = "multiIf(`expires` = toDateTime(0, 'UTC'), 'never', `expires` <= now() + INTERVAL 1 DAY, '1d', `expires` <= now() + INTERVAL 7 DAY, '7d', `expires` <= now() + INTERVAL 30 DAY, '30d', 'later')"

func (m *Manager) sightingsFilter(access []string) string {
	cond := chsql.IndexAccess(access)
	if access == nil {
		cond = "0"
	}
	if cond == "" {
		return "1"
	}
	return cond
}

// Indicators answers the browser: the build's indicators filtered,
// sorted and paged, with each facet's counts under the other filters.
func (m *Manager) Indicators(ctx context.Context, qr Query) (Page, error) {
	a, err := m.ActiveDoc()
	if err != nil {
		return Page{}, err
	}
	page := Page{Version: a.Version, Rows: []Row{}, Facets: map[string]map[string]int64{"type": {}, "feed": {}, "confidence": {}, "expiry": {}}}
	if a.Version == 0 {
		return page, nil
	}
	n, err := m.first()
	if err != nil {
		return page, err
	}
	if qr.Limit <= 0 || qr.Limit > 500 {
		qr.Limit = 50
	}
	if qr.Offset < 0 {
		qr.Offset = 0
	}
	seen := "SELECT `indicator`, sum(`count`) AS `n`, max(`last`) AS `at` FROM " + q(m.DB) + "." + q(SightingsTable) +
		" WHERE `time` > now() - INTERVAL 30 DAY AND " + m.sightingsFilter(qr.Access) + " GROUP BY `indicator`"
	conds := func(skip string) string {
		c := []string{fmt.Sprintf("`version` = %d", a.Version)}
		if s := strings.ToLower(strings.TrimSpace(qr.Q)); s != "" {
			c = append(c, "(positionCaseInsensitive(`value`, "+lit(s)+") > 0 OR positionCaseInsensitive(`threat`, "+lit(s)+") > 0 OR positionCaseInsensitive(`tags`, "+lit(s)+") > 0)")
		}
		if skip != "type" && len(qr.Types) > 0 {
			c = append(c, "`type` IN ("+strings.Join(quoteAll(qr.Types), ", ")+")")
		}
		if skip != "feed" && len(qr.Feeds) > 0 {
			c = append(c, "hasAny(splitByChar(',', `feeds`), "+lits(qr.Feeds)+")")
		}
		if skip != "confidence" && len(qr.Conf) > 0 {
			c = append(c, confBucketSQL+" IN ("+strings.Join(quoteAll(qr.Conf), ", ")+")")
		}
		if skip != "expiry" && len(qr.Expiry) > 0 {
			c = append(c, expiryBucketSQL+" IN ("+strings.Join(quoteAll(qr.Expiry), ", ")+")")
		}
		if qr.Matched {
			c = append(c, "`value` IN (SELECT `indicator` FROM ("+seen+"))")
		}
		return strings.Join(c, " AND ")
	}
	from := q(m.DB) + "." + q(ActiveTable)
	res, err := n.Client.Query(ctx, "SELECT count() FROM "+from+" WHERE "+conds(""))
	if err != nil {
		return page, err
	}
	if len(res.Rows) == 1 {
		page.Total = toInt(res.Rows[0][0])
	}
	order := "`value`"
	switch qr.Sort {
	case "type", "confidence", "first_seen", "last_seen", "expires":
		order = q(qr.Sort) + ", `value`"
	case "matches":
		order = "`n`, `value`"
	}
	if qr.Desc {
		order = strings.ReplaceAll(order, ",", " DESC,") + " DESC"
	}
	sql := fmt.Sprintf("SELECT a.`value`, a.`type`, a.`feeds`, a.`confidence`, a.`threat`, a.`tags`, a.`ref`, toUnixTimestamp(a.`first_seen`), toUnixTimestamp(a.`last_seen`), toUnixTimestamp(a.`expires`), s.`n`, toUnixTimestamp(s.`at`)\n"+
		"FROM (SELECT * FROM %s WHERE %s) AS a LEFT JOIN (%s) AS s ON s.`indicator` = a.`value`\nORDER BY %s LIMIT %d OFFSET %d",
		from, conds(""), seen, order, qr.Limit, qr.Offset)
	res, err = n.Client.Query(ctx, sql)
	if err != nil {
		return page, err
	}
	for _, r := range res.Rows {
		page.Rows = append(page.Rows, rowOf(r))
	}
	for facet, expr := range map[string]string{"type": "`type`", "feed": "arrayJoin(splitByChar(',', `feeds`))", "confidence": confBucketSQL, "expiry": expiryBucketSQL} {
		res, err := n.Client.Query(ctx, "SELECT "+expr+" AS k, count() FROM "+from+" WHERE "+conds(facet)+" GROUP BY k")
		if err != nil {
			return page, err
		}
		for _, r := range res.Rows {
			page.Facets[facet][str(r[0])] = toInt(r[1])
		}
	}
	return page, nil
}

func rowOf(r []any) Row {
	row := Row{Value: str(r[0]), Type: str(r[1]), Confidence: int(toInt(r[3])), Threat: str(r[4]), Ref: str(r[6]),
		FirstSeen: fromUnix(toInt(r[7])), LastSeen: fromUnix(toInt(r[8])), Expires: fromUnix(toInt(r[9]))}
	if f := str(r[2]); f != "" {
		row.Feeds = strings.Split(f, ",")
	}
	if t := str(r[5]); t != "" {
		row.Tags = strings.Split(t, ",")
	}
	if len(r) > 11 {
		row.Matches = toInt(r[10])
		row.LastMatch = fromUnix(toInt(r[11]))
	}
	return row
}

// ---- checking a value ------------------------------------------------------------

// Listing is one feed's word on an indicator.
type Listing struct {
	Feed       string    `json:"feed"`
	Name       string    `json:"name,omitempty"`
	Confidence int       `json:"confidence"`
	Threat     string    `json:"threat,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	Ref        string    `json:"ref,omitempty"`
	FirstSeen  time.Time `json:"first_seen,omitzero"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
	ValidUntil time.Time `json:"valid_until,omitzero"`
}

// Verdict is what the check box says of a value.
type Verdict struct {
	Input string `json:"input"`
	// Type and Value are the input classified; Valid false when it is no
	// kind of indicator.
	Type  string `json:"type,omitempty"`
	Value string `json:"value,omitempty"`
	Valid bool   `json:"valid"`
	// Match is the indicator it matches, which may be wider than the
	// input (a network holding the address, a parent domain, the host
	// of a URL), and How says which.
	Match *Row   `json:"match,omitempty"`
	How   string `json:"how,omitempty"`
	// Allowed is the allowlist entry that keeps it from matching.
	Allowed *Allow `json:"allowed,omitempty"`
	// Listings are the feeds that list the indicator; Inactive the feeds
	// that list the value but do not count (expired, disabled).
	Listings []Listing `json:"listings,omitempty"`
	Inactive []string  `json:"inactive,omitempty"`
}

// MaxCheck is how many values one check takes.
const MaxCheck = 100

// Check says of each value whether it matches an indicator, through the
// same dictionaries and rules the ioc command uses.
func (m *Manager) Check(ctx context.Context, values []string) ([]Verdict, error) {
	if len(values) > MaxCheck {
		values = values[:MaxCheck]
	}
	out := make([]Verdict, len(values))
	allow, err := m.Allowlist()
	if err != nil {
		return nil, err
	}
	now := m.now()
	var keys []string
	for i, v := range values {
		out[i].Input = strings.TrimSpace(v)
		typ, value, ok := Classify(v)
		if !ok {
			continue
		}
		out[i].Type, out[i].Value, out[i].Valid = typ, value, true
		keys = append(keys, value)
		if al := allowedBy(allow, typ, value, now); al != nil {
			out[i].Allowed = al
		}
	}
	a, err := m.ActiveDoc()
	if err != nil || a.Version == 0 || len(keys) == 0 {
		return out, err
	}
	n, err := m.first()
	if err != nil {
		return out, err
	}
	db := m.DB
	net, val, ind := lit(db+"."+NetDict(a.Version)), lit(db+"."+ValDict(a.Version)), lit(db+"."+IndDict(a.Version))
	match := chsql.IocMatch(net, val, "k", "h")
	keep := chsql.IocKeep(ind, "id", 0, nil, nil)
	sql := fmt.Sprintf("SELECT k, id, if(%s, 1, 0) AS live, dictGet(%s, 'value', id), dictGet(%s, 'type', id), dictGet(%s, 'feeds', id), dictGet(%s, 'confidence', id), dictGet(%s, 'threat', id), dictGet(%s, 'tags', id), dictGet(%s, 'ref', id), toUnixTimestamp(dictGet(%s, 'first_seen', id)), toUnixTimestamp(dictGet(%s, 'last_seen', id)), toUnixTimestamp(dictGet(%s, 'expires', id))\n"+
		"FROM (SELECT k, %s AS id FROM (SELECT k, %s AS h FROM (SELECT arrayJoin(%s) AS k)))",
		keep, ind, ind, ind, ind, ind, ind, ind, ind, ind, ind, match, chsql.IocHost("k"), lits(keys))
	res, err := n.Client.Query(ctx, sql)
	if err != nil {
		return out, fmt.Errorf("checking: %w", err)
	}
	found := map[string]Row{}
	for _, r := range res.Rows {
		if toInt(r[1]) == 0 || toInt(r[2]) == 0 {
			continue
		}
		found[str(r[0])] = rowOf(append(append([]any{}, r[3:]...), nil, nil))
	}
	feeds, err := m.Feeds()
	if err != nil {
		return out, err
	}
	names := map[string]string{}
	for _, f := range feeds {
		names[f.ID] = f.Name
	}
	for i := range out {
		v := &out[i]
		if !v.Valid {
			continue
		}
		if row, ok := found[v.Value]; ok {
			r := row
			v.Match = &r
			v.How = howMatched(v.Type, v.Value, r)
			v.Listings, err = m.listings(ctx, n.Client, a, r.Value, names)
			if err != nil {
				return out, err
			}
			continue
		}
		v.Inactive, err = m.inactive(ctx, n.Client, v.Value, feeds)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// howMatched says in words how an input reached its indicator.
func howMatched(typ, value string, r Row) string {
	switch {
	case r.Value == value:
		return "listed as it is"
	case r.Type == TypeCIDR:
		return "inside the listed network " + r.Value
	case typ == TypeURL && (r.Type == TypeDomain || r.Type == TypeIP):
		return "the URL's host is listed: " + r.Value
	case typ == TypeEmail:
		return "the address's domain is listed: " + r.Value
	case r.Type == TypeDomain:
		return "a parent domain is listed: " + r.Value
	}
	return "matches " + r.Value
}

// listings are the active feeds' rows for an indicator.
func (m *Manager) listings(ctx context.Context, c *ch.Client, a Active, value string, names map[string]string) ([]Listing, error) {
	if len(a.Feeds) == 0 {
		return nil, nil
	}
	var pairs []string
	for _, fb := range a.Feeds {
		pairs = append(pairs, fmt.Sprintf("(%s, %d)", lit(fb.Feed), fb.Batch))
	}
	res, err := c.Query(ctx, fmt.Sprintf("SELECT `feed`, `confidence`, `threat`, `tags`, `ref`, toUnixTimestamp(`first_seen`), toUnixTimestamp(`last_seen`), toUnixTimestamp(`valid_until`) FROM %s.%s WHERE (`feed`, `batch`) IN (%s) AND `value` = %s ORDER BY `feed`",
		q(m.DB), q(IndicatorsTable), strings.Join(pairs, ", "), lit(value)))
	if err != nil {
		return nil, err
	}
	conf := map[string]FeedBatch{}
	for _, fb := range a.Feeds {
		conf[fb.Feed] = fb
	}
	var out []Listing
	for _, r := range res.Rows {
		l := Listing{Feed: str(r[0]), Threat: str(r[2]), Ref: str(r[4]), FirstSeen: fromUnix(toInt(r[5])), LastSeen: fromUnix(toInt(r[6])), ValidUntil: fromUnix(toInt(r[7]))}
		l.Name = names[l.Feed]
		fb := conf[l.Feed]
		l.Confidence = fb.Confidence
		if src := int(toInt(r[1])); src > 0 && fb.SourceConfidence {
			l.Confidence = src
		}
		if t := str(r[3]); t != "" {
			l.Tags = strings.Split(t, ",")
		}
		out = append(out, l)
	}
	return out, nil
}

// inactive are the feeds whose latest batch lists a value that does not
// match: the feed is off, or the indicator expired or is allowlisted.
func (m *Manager) inactive(ctx context.Context, c *ch.Client, value string, feeds []Feed) ([]string, error) {
	var pairs []string
	for _, f := range feeds {
		if f.Status.Batch > 0 {
			pairs = append(pairs, fmt.Sprintf("(%s, %d)", lit(f.ID), f.Status.Batch))
		}
	}
	if len(pairs) == 0 {
		return nil, nil
	}
	res, err := c.Query(ctx, fmt.Sprintf("SELECT DISTINCT `feed` FROM %s.%s WHERE (`feed`, `batch`) IN (%s) AND `value` = %s", q(m.DB), q(IndicatorsTable), strings.Join(pairs, ", "), lit(value)))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range res.Rows {
		out = append(out, str(r[0]))
	}
	sort.Strings(out)
	return out, nil
}

// allowedBy is the allowlist entry that covers a value, nil for none.
func allowedBy(allow []Allow, typ, value string, now time.Time) *Allow {
	addr, _ := netip.ParseAddr(value) // best effort: only an address is looked up in the networks
	host := value
	switch typ {
	case TypeURL:
		if i := strings.Index(value, "://"); i >= 0 {
			host = value[i+3:]
			if j := strings.IndexAny(host, "/?#:"); j >= 0 {
				host = host[:j]
			}
		}
	case TypeEmail:
		host = value[strings.LastIndexByte(value, '@')+1:]
	}
	for i := range allow {
		al := allow[i]
		if !al.Active(now) {
			continue
		}
		switch al.Type {
		case TypeCIDR:
			if p, err := netip.ParsePrefix(al.Value); err == nil && addr.IsValid() && p.Contains(addr.Unmap()) {
				return &allow[i]
			}
		case TypeDomain:
			if host == al.Value || strings.HasSuffix(host, "."+al.Value) {
				return &allow[i]
			}
		default:
			if al.Value == value || (al.Type == TypeIP && host == al.Value) {
				return &allow[i]
			}
		}
	}
	return nil
}

// ---- sightings -------------------------------------------------------------------

// Sighting is a match the detection made: an indicator seen in events
// about an entity, counted per run.
type Sighting struct {
	Time       time.Time `json:"time"`
	Indicator  string    `json:"indicator"`
	Type       string    `json:"type"`
	Field      string    `json:"field"`
	Entity     string    `json:"entity"`
	Index      string    `json:"index"`
	Sourcetype string    `json:"sourcetype"`
	Host       string    `json:"host"`
	Feeds      string    `json:"feeds"`
	Confidence int       `json:"confidence"`
	Count      int       `json:"count"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Item       int64     `json:"item,omitempty"`
	Rule       string    `json:"rule,omitempty"`
}

// SightingsOf turns a firing's rows (with the ioc fields) into
// sightings: one per indicator, field, entity, index, sourcetype and
// host, with the count and the first and last event times. entity
// labels a row's entity and names the inbox item it went to.
func SightingsOf(rows []map[string]any, at time.Time, rule string, entity func(map[string]any) (string, int64)) []Sighting {
	type key struct{ ind, field, ent, index, st, host string }
	pos := map[key]int{}
	var out []Sighting
	get := func(r map[string]any, k string) string {
		if v, ok := r[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	for _, r := range rows {
		ind := get(r, "ioc_value")
		if ind == "" {
			continue
		}
		ent, item := entity(r)
		k := key{ind, get(r, "ioc_field"), ent, get(r, "index"), get(r, "sourcetype"), get(r, "host")}
		t := eventTime(r["_time"])
		i, ok := pos[k]
		if !ok {
			conf := 0
			fmt.Sscan(get(r, "ioc_confidence"), &conf) // best effort: a missing confidence counts as 0
			i = len(out)
			pos[k] = i
			out = append(out, Sighting{Time: at, Indicator: ind, Type: get(r, "ioc_type"), Field: k.field, Entity: ent, Index: k.index, Sourcetype: k.st, Host: k.host,
				Feeds: get(r, "ioc_feeds"), Confidence: conf, First: t, Last: t, Item: item, Rule: rule})
		}
		s := &out[i]
		s.Count++
		if !t.IsZero() && (s.First.IsZero() || t.Before(s.First)) {
			s.First = t
		}
		if t.After(s.Last) {
			s.Last = t
		}
	}
	for i := range out {
		if out[i].First.IsZero() {
			out[i].First, out[i].Last = at, at
		}
	}
	return out
}

func eventTime(v any) time.Time {
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case string:
		for _, l := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(l, x); err == nil {
				return t.UTC()
			}
		}
	case float64:
		return time.UnixMilli(int64(x * 1000)).UTC()
	}
	return time.Time{}
}

// Record writes sightings.
func (m *Manager) Record(ctx context.Context, ss []Sighting) error {
	if len(ss) == 0 {
		return nil
	}
	n, err := m.first()
	if err != nil {
		return err
	}
	repl, err := m.replicated(ctx, n)
	if err != nil {
		return err
	}
	if err := ensureTables(ctx, n.Client, m.DB, repl); err != nil {
		return err
	}
	rows := make([]map[string]any, 0, len(ss))
	ms := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }
	for _, s := range ss {
		rows = append(rows, map[string]any{"time": ms(s.Time), "indicator": s.Indicator, "type": s.Type, "field": s.Field, "entity": s.Entity,
			"index": s.Index, "sourcetype": s.Sourcetype, "host": s.Host, "feeds": s.Feeds, "confidence": s.Confidence, "count": s.Count,
			"first": ms(s.First), "last": ms(s.Last), "item": s.Item, "rule": s.Rule})
	}
	return n.Client.InsertWith(ctx, q(m.DB)+"."+q(SightingsTable), rows, map[string]string{"async_insert": "0"})
}

// Overview is the Threat Intel page's top half: matches over time, the
// most matched indicators and entities, and the matches per feed.
type Overview struct {
	Hours      int              `json:"hours"`
	Step       int              `json:"step_s"`
	Series     []Point          `json:"series"`
	Matches    int64            `json:"matches"`
	Previous   int64            `json:"previous"`
	Indicators int64            `json:"indicators"`
	Entities   int64            `json:"entities"`
	LastMatch  time.Time        `json:"last_match,omitzero"`
	Top        []TopIndicator   `json:"top_indicators"`
	TopEntity  []TopEntity      `json:"top_entities"`
	ByFeed     map[string]int64 `json:"by_feed"`
	ByType     map[string]int64 `json:"by_type"`
}

// Point is one bucket of matches, by type.
type Point struct {
	Time   time.Time        `json:"t"`
	Count  int64            `json:"n"`
	ByType map[string]int64 `json:"by_type,omitempty"`
}

// TopIndicator is a matched indicator with its counts.
type TopIndicator struct {
	Indicator  string    `json:"indicator"`
	Type       string    `json:"type"`
	Feeds      []string  `json:"feeds"`
	Confidence int       `json:"confidence"`
	Matches    int64     `json:"matches"`
	Entities   int64     `json:"entities"`
	Last       time.Time `json:"last"`
}

// TopEntity is an entity with its matches.
type TopEntity struct {
	Entity     string    `json:"entity"`
	Matches    int64     `json:"matches"`
	Indicators int64     `json:"indicators"`
	Last       time.Time `json:"last"`
	Item       int64     `json:"item,omitempty"`
}

// MatchOverview answers the overview for the last hours, counting the
// sightings from the indexes access reads.
func (m *Manager) MatchOverview(ctx context.Context, hours int, access []string) (Overview, error) {
	if hours <= 0 {
		hours = 24
	}
	ov := Overview{Hours: hours, Series: []Point{}, Top: []TopIndicator{}, TopEntity: []TopEntity{}, ByFeed: map[string]int64{}, ByType: map[string]int64{}}
	n, err := m.first()
	if err != nil {
		return ov, err
	}
	step := 3600
	if hours > 72 {
		step = 86400
	}
	ov.Step = step
	repl, err := m.replicated(ctx, n)
	if err != nil {
		return ov, err
	}
	if err := ensureTables(ctx, n.Client, m.DB, repl); err != nil {
		return ov, err
	}
	from := q(m.DB) + "." + q(SightingsTable)
	where := fmt.Sprintf("`time` > now() - INTERVAL %d HOUR AND %s", hours, m.sightingsFilter(access))
	res, err := n.Client.Query(ctx, fmt.Sprintf("SELECT toUnixTimestamp(toStartOfInterval(`time`, INTERVAL %d SECOND)) AS b, `type`, sum(`count`) FROM %s WHERE %s GROUP BY b, `type` ORDER BY b", step, from, where))
	if err != nil {
		return ov, err
	}
	at := map[int64]int{}
	for _, r := range res.Rows {
		b, typ, c := toInt(r[0]), str(r[1]), toInt(r[2])
		i, ok := at[b]
		if !ok {
			i = len(ov.Series)
			at[b] = i
			ov.Series = append(ov.Series, Point{Time: time.Unix(b, 0).UTC(), ByType: map[string]int64{}})
		}
		ov.Series[i].Count += c
		ov.Series[i].ByType[typ] += c
		ov.ByType[typ] += c
		ov.Matches += c
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT uniqExact(`indicator`), uniqExactIf(`entity`, `entity` != ''), toUnixTimestamp(max(`last`)) FROM %s WHERE %s", from, where))
	if err != nil {
		return ov, err
	}
	if len(res.Rows) == 1 {
		ov.Indicators, ov.Entities = toInt(res.Rows[0][0]), toInt(res.Rows[0][1])
		if ov.Matches > 0 {
			ov.LastMatch = fromUnix(toInt(res.Rows[0][2]))
		}
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT sum(`count`) FROM %s WHERE `time` > now() - INTERVAL %d HOUR AND `time` <= now() - INTERVAL %d HOUR AND %s", from, 2*hours, hours, m.sightingsFilter(access)))
	if err != nil {
		return ov, err
	}
	if len(res.Rows) == 1 {
		ov.Previous = toInt(res.Rows[0][0])
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT `indicator`, any(`type`), argMax(`feeds`, `last`), max(`confidence`), sum(`count`) AS c, uniqExactIf(`entity`, `entity` != ''), toUnixTimestamp(max(`last`)) FROM %s WHERE %s GROUP BY `indicator` ORDER BY c DESC, `indicator` LIMIT 10", from, where))
	if err != nil {
		return ov, err
	}
	for _, r := range res.Rows {
		t := TopIndicator{Indicator: str(r[0]), Type: str(r[1]), Confidence: int(toInt(r[3])), Matches: toInt(r[4]), Entities: toInt(r[5]), Last: fromUnix(toInt(r[6]))}
		if f := str(r[2]); f != "" {
			t.Feeds = strings.Split(f, ",")
		}
		ov.Top = append(ov.Top, t)
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT `entity`, sum(`count`) AS c, uniqExact(`indicator`), toUnixTimestamp(max(`last`)), argMax(`item`, `last`) FROM %s WHERE %s AND `entity` != '' GROUP BY `entity` ORDER BY c DESC, `entity` LIMIT 10", from, where))
	if err != nil {
		return ov, err
	}
	for _, r := range res.Rows {
		ov.TopEntity = append(ov.TopEntity, TopEntity{Entity: str(r[0]), Matches: toInt(r[1]), Indicators: toInt(r[2]), Last: fromUnix(toInt(r[3])), Item: toInt(r[4])})
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT f, sum(`count`) FROM %s ARRAY JOIN splitByChar(',', `feeds`) AS f WHERE %s AND f != '' GROUP BY f", from, where))
	if err != nil {
		return ov, err
	}
	for _, r := range res.Rows {
		ov.ByFeed[str(r[0])] = toInt(r[1])
	}
	return ov, nil
}

// FeedMatches are each feed's matches per day for the last days, for
// the feed cards' sparklines.
func (m *Manager) FeedMatches(ctx context.Context, days int, access []string) (map[string][]int64, error) {
	out := map[string][]int64{}
	n, err := m.first()
	if err != nil {
		return out, err
	}
	res, err := n.Client.Query(ctx, fmt.Sprintf("SELECT f, dateDiff('day', toDate(`time`), today()) AS d, sum(`count`) FROM %s.%s ARRAY JOIN splitByChar(',', `feeds`) AS f WHERE `time` > now() - INTERVAL %d DAY AND %s AND f != '' GROUP BY f, d",
		q(m.DB), q(SightingsTable), days, m.sightingsFilter(access)))
	if err != nil {
		return out, err
	}
	for _, r := range res.Rows {
		f, d, c := str(r[0]), int(toInt(r[1])), toInt(r[2])
		if d < 0 || d >= days {
			continue
		}
		if out[f] == nil {
			out[f] = make([]int64, days)
		}
		out[f][days-1-d] += c
	}
	return out, nil
}

// Seen is where an indicator matched: its sightings in the last days,
// by entity, index and day, and the latest ones.
type Seen struct {
	Total    int64            `json:"total"`
	Entities []TopEntity      `json:"entities"`
	ByIndex  map[string]int64 `json:"by_index"`
	ByField  map[string]int64 `json:"by_field"`
	Days     []Point          `json:"days"`
	Latest   []Sighting       `json:"latest"`
}

// SeenOf answers where an indicator matched in the last 30 days.
func (m *Manager) SeenOf(ctx context.Context, indicator string, access []string) (Seen, error) {
	s := Seen{Entities: []TopEntity{}, ByIndex: map[string]int64{}, ByField: map[string]int64{}, Days: []Point{}, Latest: []Sighting{}}
	n, err := m.first()
	if err != nil {
		return s, err
	}
	repl, err := m.replicated(ctx, n)
	if err != nil {
		return s, err
	}
	if err := ensureTables(ctx, n.Client, m.DB, repl); err != nil {
		return s, err
	}
	from := q(m.DB) + "." + q(SightingsTable)
	where := "`indicator` = " + lit(indicator) + " AND `time` > now() - INTERVAL 30 DAY AND " + m.sightingsFilter(access)
	res, err := n.Client.Query(ctx, fmt.Sprintf("SELECT `entity`, sum(`count`) AS c, toUnixTimestamp(max(`last`)), argMax(`item`, `last`) FROM %s WHERE %s GROUP BY `entity` ORDER BY c DESC LIMIT 20", from, where))
	if err != nil {
		return s, err
	}
	for _, r := range res.Rows {
		c := toInt(r[1])
		s.Total += c
		s.Entities = append(s.Entities, TopEntity{Entity: str(r[0]), Matches: c, Last: fromUnix(toInt(r[2])), Item: toInt(r[3])})
	}
	for _, g := range []struct {
		col string
		to  map[string]int64
	}{{"index", s.ByIndex}, {"field", s.ByField}} {
		res, err := n.Client.Query(ctx, fmt.Sprintf("SELECT %s, sum(`count`) FROM %s WHERE %s GROUP BY %s", q(g.col), from, where, q(g.col)))
		if err != nil {
			return s, err
		}
		for _, r := range res.Rows {
			g.to[str(r[0])] = toInt(r[1])
		}
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT toUnixTimestamp(toStartOfDay(`time`)) AS d, sum(`count`) FROM %s WHERE %s GROUP BY d ORDER BY d", from, where))
	if err != nil {
		return s, err
	}
	for _, r := range res.Rows {
		s.Days = append(s.Days, Point{Time: fromUnix(toInt(r[0])), Count: toInt(r[1])})
	}
	res, err = n.Client.Query(ctx, fmt.Sprintf("SELECT toUnixTimestamp64Milli(`time`), `field`, `entity`, `index`, `sourcetype`, `host`, `count`, toUnixTimestamp64Milli(`first`), toUnixTimestamp64Milli(`last`), `item`, `rule` FROM %s WHERE %s ORDER BY `time` DESC LIMIT 20", from, where))
	if err != nil {
		return s, err
	}
	for _, r := range res.Rows {
		s.Latest = append(s.Latest, Sighting{Time: time.UnixMilli(toInt(r[0])).UTC(), Indicator: indicator, Field: str(r[1]), Entity: str(r[2]), Index: str(r[3]), Sourcetype: str(r[4]), Host: str(r[5]),
			Count: int(toInt(r[6])), First: time.UnixMilli(toInt(r[7])).UTC(), Last: time.UnixMilli(toInt(r[8])).UTC(), Item: toInt(r[9]), Rule: str(r[10])})
	}
	return s, nil
}

// AllowEffect counts the indicators of the enabled feeds each allowlist
// entry keeps from matching (or would): the preview before an
// allowlist is saved, and the allowlist's column of what it suppresses.
func (m *Manager) AllowEffect(ctx context.Context, entries []Allow) ([]int64, error) {
	out := make([]int64, len(entries))
	a, err := m.ActiveDoc()
	if err != nil || a.Version == 0 || len(entries) == 0 || len(a.Feeds) == 0 {
		return out, err
	}
	var pairs []string
	for _, fb := range a.Feeds {
		pairs = append(pairs, fmt.Sprintf("(%s, %d)", lit(fb.Feed), fb.Batch))
	}
	n, err := m.first()
	if err != nil {
		return out, err
	}
	var exprs []string
	for _, al := range entries {
		switch al.Type {
		case TypeCIDR, TypeIP:
			cidr := al.Value
			if al.Type == TypeIP {
				cidr += map[bool]string{true: "/128", false: "/32"}[strings.Contains(al.Value, ":")]
			}
			exprs = append(exprs, "uniqExactIf(`value`, `type` IN ('ip', 'cidr') AND isIPAddressInRange(splitByChar('/', `value`)[1], "+lit(cidr)+"))")
		case TypeDomain:
			host := "multiIf(`type` = 'url', domain(`value`), `type` = 'email', splitByChar('@', `value`)[-1], `value`)"
			exprs = append(exprs, "uniqExactIf(`value`, `type` IN ('domain', 'url', 'email') AND ("+host+" = "+lit(al.Value)+" OR endsWith("+host+", "+lit("."+al.Value)+")))")
		default:
			exprs = append(exprs, "uniqExactIf(`value`, `value` = "+lit(al.Value)+")")
		}
	}
	res, err := n.Client.Query(ctx, fmt.Sprintf("SELECT %s FROM %s.%s WHERE (`feed`, `batch`) IN (%s)", strings.Join(exprs, ", "), q(m.DB), q(IndicatorsTable), strings.Join(pairs, ", ")))
	if err != nil {
		return out, err
	}
	if len(res.Rows) == 1 {
		for i := range out {
			if i < len(res.Rows[0]) {
				out[i] = toInt(res.Rows[0][i])
			}
		}
	}
	return out, nil
}
