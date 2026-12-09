// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// The tables, in the events database.
const (
	IndicatorsTable = "intel_indicators"
	ActiveTable     = "intel_active"
	SightingsTable  = "intel_sightings"
)

// The dictionaries of a build.
func NetDict(v int) string { return fmt.Sprintf("intel_v%d_net", v) }
func ValDict(v int) string { return fmt.Sprintf("intel_v%d_val", v) }
func IndDict(v int) string { return fmt.Sprintf("intel_v%d_ind", v) }

// SightingsTTLDays is how long a match is kept.
const SightingsTTLDays = 180

// Node is a data node's ClickHouse as the engine's own account reaches
// it; Search the account searches run as there, when known.
type Node struct {
	Name   string
	Client *ch.Client
	Search *ch.Client
}

func q(name string) string {
	return "`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(name) + "`"
}

func lit(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

func lits(xs []string) string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = lit(x)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// engineFor is a table's engine: on a cluster's data nodes replicated
// under the first shard's path, so every node holds the whole of it
// whatever its shard (as the GeoIP table, D319-3).
func engineFor(db, table string, replicated bool) string {
	if replicated {
		return "ReplicatedMergeTree(" + lit("/clickhouse/tables/1/"+db+"/"+table) + ", '{replica}')"
	}
	return "MergeTree"
}

func tablesDDL(db string, replicated bool) []string {
	return []string{
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (\n"+
			"    `feed` String, `batch` UInt32, `type` LowCardinality(String), `value` String, `prefix` String,\n"+
			"    `confidence` UInt8, `threat` String, `tags` String, `ref` String,\n"+
			"    `first_seen` DateTime('UTC'), `last_seen` DateTime('UTC'), `valid_until` DateTime('UTC')\n"+
			") ENGINE = %s PARTITION BY (`feed`, `batch`) ORDER BY (`feed`, `batch`, `value`)",
			q(db), q(IndicatorsTable), engineFor(db, IndicatorsTable, replicated)),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (\n"+
			"    `version` UInt32, `id` UInt64, `type` LowCardinality(String), `value` String, `prefix` String,\n"+
			"    `feeds` String, `feed_count` UInt16, `confidence` UInt8, `threat` String, `tags` String, `ref` String,\n"+
			"    `first_seen` DateTime('UTC'), `last_seen` DateTime('UTC'), `expires` DateTime('UTC')\n"+
			") ENGINE = %s PARTITION BY `version` ORDER BY (`version`, `id`)",
			q(db), q(ActiveTable), engineFor(db, ActiveTable, replicated)),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (\n"+
			"    `time` DateTime64(3, 'UTC'), `indicator` String, `type` LowCardinality(String), `field` String,\n"+
			"    `entity` String, `index` LowCardinality(String), `sourcetype` LowCardinality(String), `host` String,\n"+
			"    `feeds` String, `confidence` UInt8, `count` UInt32, `first` DateTime64(3, 'UTC'), `last` DateTime64(3, 'UTC'),\n"+
			"    `item` Int64, `rule` String\n"+
			") ENGINE = %s PARTITION BY toYYYYMM(`time`) ORDER BY (`time`, `indicator`)\n"+
			"TTL toDateTime(`time`) + INTERVAL %d DAY",
			q(db), q(SightingsTable), engineFor(db, SightingsTable, replicated), SightingsTTLDays),
	}
}

// ensureTables makes the tables on a node.
func ensureTables(ctx context.Context, c *ch.Client, db string, replicated bool) error {
	for _, stmt := range tablesDDL(db, replicated) {
		if err := c.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func unix(t time.Time) int64 {
	if t.IsZero() || t.Unix() < 0 {
		return 0
	}
	return t.Unix()
}

// insertBatch is how many rows one INSERT carries.
const insertBatch = 100000

// writeBatch writes a feed's indicators as one batch (a partition of
// its own) on a node: the partition is emptied first, so a batch
// written twice holds one copy.
func writeBatch(ctx context.Context, c *ch.Client, db, feed string, batch uint32, inds []Indicator) error {
	part := fmt.Sprintf("(%s, %d)", lit(feed), batch)
	if err := c.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %s", q(db), q(IndicatorsTable), part)); err != nil {
		return err
	}
	table := q(db) + "." + q(IndicatorsTable)
	for start := 0; start < len(inds); start += insertBatch {
		end := min(start+insertBatch, len(inds))
		rows := make([]map[string]any, 0, end-start)
		for _, in := range inds[start:end] {
			rows = append(rows, map[string]any{
				"feed": feed, "batch": batch, "type": in.Type, "value": in.Value, "prefix": TriePrefix(in.Type, in.Value),
				"confidence": in.Confidence, "threat": in.Threat, "tags": strings.Join(in.Tags, ","), "ref": in.Ref,
				"first_seen": unix(in.FirstSeen), "last_seen": unix(in.LastSeen), "valid_until": unix(in.ValidUntil),
			})
		}
		if err := c.InsertWith(ctx, table, rows, map[string]string{"insert_deduplicate": "0", "async_insert": "0"}); err != nil {
			return err
		}
	}
	return nil
}

// readBatch reads a batch back, for a feed that keeps what it stops
// listing and for a TAXII collection read since its last refresh.
func readBatch(ctx context.Context, c *ch.Client, db, feed string, batch uint32) ([]Indicator, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT `type`, `value`, `confidence`, `threat`, `tags`, `ref`, toUnixTimestamp(`first_seen`), toUnixTimestamp(`last_seen`), toUnixTimestamp(`valid_until`) FROM %s.%s WHERE `feed` = %s AND `batch` = %d",
		q(db), q(IndicatorsTable), lit(feed), batch))
	if err != nil {
		return nil, err
	}
	out := make([]Indicator, 0, len(res.Rows))
	for _, r := range res.Rows {
		if len(r) < 9 {
			continue
		}
		in := Indicator{Type: str(r[0]), Value: str(r[1]), Confidence: int(toInt(r[2])), Threat: str(r[3]), Ref: str(r[5]),
			FirstSeen: fromUnix(toInt(r[6])), LastSeen: fromUnix(toInt(r[7])), ValidUntil: fromUnix(toInt(r[8]))}
		if t := str(r[4]); t != "" {
			in.Tags = strings.Split(t, ",")
		}
		out = append(out, in)
	}
	return out, nil
}

func fromUnix(n int64) time.Time {
	if n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64) // best effort: ClickHouse quotes 64-bit numbers in JSON
		return n
	}
	n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64) // best effort: as above
	return n
}

// batchCount is how many rows a batch holds on a node.
func batchCount(ctx context.Context, c *ch.Client, db, feed string, batch uint32) (int64, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT count() FROM %s.%s WHERE `feed` = %s AND `batch` = %d", q(db), q(IndicatorsTable), lit(feed), batch))
	if err != nil {
		return 0, err
	}
	if len(res.Rows) != 1 || len(res.Rows[0]) != 1 {
		return 0, errors.New("no count")
	}
	return toInt(res.Rows[0][0]), nil
}

// ---- a build ---------------------------------------------------------------------

// buildInput is what a build merges: the enabled feeds' batches with
// their settings, and the allowlist.
type buildInput struct {
	Feeds []FeedBatch
	Allow []Allow
	Now   time.Time
}

// FeedBatch is one feed's batch in a build, with the feed's settings
// that apply at build time.
type FeedBatch struct {
	Feed             string `json:"feed"`
	Batch            uint32 `json:"batch"`
	Rows             int64  `json:"rows"`
	Confidence       int    `json:"confidence"`
	SourceConfidence bool   `json:"source_confidence,omitempty"`
	ExpireDays       int    `json:"expire_days,omitempty"`
}

// allowParts splits the allowlist into the forms the SQL needs: exact
// values, networks (an address as /32 or /128) and domains, which
// cover their subdomains.
func allowParts(allow []Allow, now time.Time) (exact, nets, domains []string) {
	for _, a := range allow {
		if !a.Active(now) {
			continue
		}
		switch a.Type {
		case TypeIP:
			exact = append(exact, a.Value)
			if strings.Contains(a.Value, ":") {
				nets = append(nets, a.Value+"/128")
			} else {
				nets = append(nets, a.Value+"/32")
			}
		case TypeCIDR:
			nets = append(nets, a.Value)
		case TypeDomain:
			domains = append(domains, a.Value)
		default:
			exact = append(exact, a.Value)
		}
	}
	sort.Strings(exact)
	sort.Strings(nets)
	sort.Strings(domains)
	return exact, nets, domains
}

// mergeSQL is the SELECT a build inserts into the active table as
// version: every enabled feed's batch, each row's confidence and expiry
// by its feed's settings, the expired and the allowlisted left out, one
// row per value with the feeds that list it (D334-3).
func mergeSQL(db string, version int, in buildInput) string {
	ids := make([]string, len(in.Feeds))
	confs := make([]string, len(in.Feeds))
	days := make([]string, len(in.Feeds))
	var useSrc, pairs []string
	for i, f := range in.Feeds {
		ids[i] = lit(f.Feed)
		confs[i] = strconv.Itoa(f.Confidence)
		days[i] = strconv.Itoa(f.ExpireDays)
		if f.SourceConfidence {
			useSrc = append(useSrc, lit(f.Feed))
		}
		pairs = append(pairs, fmt.Sprintf("(%s, %d)", lit(f.Feed), f.Batch))
	}
	exact, nets, domains := allowParts(in.Allow, in.Now)
	var allowed []string
	if len(exact) > 0 {
		allowed = append(allowed, "`value` IN ("+strings.Join(quoteAll(exact), ", ")+")")
	}
	if len(nets) > 0 {
		allowed = append(allowed, "(`type` IN ('ip', 'cidr') AND arrayExists(n -> isIPAddressInRange(splitByChar('/', `value`)[1], n), "+lits(nets)+"))")
	}
	if len(domains) > 0 {
		host := "multiIf(`type` = 'url', domain(`value`), `type` = 'email', splitByChar('@', `value`)[-1], `value`)"
		allowed = append(allowed, "(`type` IN ('domain', 'url', 'email') AND arrayExists(d -> "+host+" = d OR endsWith("+host+", concat('.', d)), "+lits(domains)+"))")
	}
	where := "(`feed`, `batch`) IN (" + strings.Join(pairs, ", ") + ") AND (`exp` = toDateTime(0, 'UTC') OR `exp` > now())"
	if len(allowed) > 0 {
		where += " AND NOT (" + strings.Join(allowed, " OR ") + ")"
	}
	ia := "[" + strings.Join(ids, ", ") + "]"
	conf := fmt.Sprintf("transform(`feed`, %s, [%s], 70)", ia, strings.Join(confs, ", "))
	if len(useSrc) > 0 {
		conf = fmt.Sprintf("if(`confidence` > 0 AND has([%s], `feed`), `confidence`, %s)", strings.Join(useSrc, ", "), conf)
	}
	day := fmt.Sprintf("transform(`feed`, %s, [%s], 0)", ia, strings.Join(days, ", "))
	exp := fmt.Sprintf("if(`valid_until` > toDateTime(0, 'UTC'), `valid_until`, if(%s > 0, `last_seen` + toIntervalDay(%s), toDateTime(0, 'UTC')))", day, day)
	// The inner query names its columns apart from the outer one's
	// aliases, which ClickHouse would otherwise read in each other's
	// place; the filter is there too, before the merge.
	return fmt.Sprintf("SELECT %d AS `version`, cityHash64(`v`) AS `id`, any(`ty`) AS `type`, `v` AS `value`, any(`pf`) AS `prefix`,\n"+
		"    arrayStringConcat(arraySort(groupUniqArray(`fd`)), ',') AS `feeds`, toUInt16(uniqExact(`fd`)) AS `feed_count`,\n"+
		"    toUInt8(max(`conf`)) AS `confidence`, argMax(`th`, `conf`) AS `threat`, argMax(`tg`, `conf`) AS `tags`, argMax(`rf`, `conf`) AS `ref`,\n"+
		"    min(`fs`) AS `first_seen`, max(`ls`) AS `last_seen`, if(countIf(`exp` = toDateTime(0, 'UTC')) > 0, toDateTime(0, 'UTC'), max(`exp`)) AS `expires`\n"+
		"FROM (\n"+
		"    SELECT `feed` AS `fd`, `type` AS `ty`, `value` AS `v`, `prefix` AS `pf`, `threat` AS `th`, `tags` AS `tg`, `ref` AS `rf`,\n"+
		"        `first_seen` AS `fs`, `last_seen` AS `ls`, %s AS `conf`, %s AS `exp`\n"+
		"    FROM %s.%s\n"+
		"    WHERE %s\n"+
		")\n"+
		"GROUP BY `v`",
		version, conf, exp, q(db), q(IndicatorsTable), where)
}

func quoteAll(xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = lit(x)
	}
	return out
}

// dictDDL are a build's three dictionaries, read from the active table
// through the engine's account (D319-7's reasons hold here). The trie
// and the values carry the allowlist's networks and domains with id 0,
// so a lookup that reaches one stops with no match.
func dictDDL(c *ch.Client, db string, version int, allow []Allow, now time.Time) []string {
	user, password := c.Credentials()
	auth := ""
	if user != "" {
		auth = " USER " + lit(user) + " PASSWORD " + lit(password)
	}
	source := func(query string) string { return "SOURCE(CLICKHOUSE(QUERY " + lit(query) + auth + "))" }
	from := fmt.Sprintf("FROM %s.%s WHERE `version` = %d", q(db), q(ActiveTable), version)
	_, nets, domains := allowParts(allow, now)
	var trieHoles []string
	for _, n := range nets {
		if p := TriePrefix(TypeCIDR, n); p != "" {
			trieHoles = append(trieHoles, p)
		} else if a, _, ok := strings.Cut(n, "/"); ok {
			trieHoles = append(trieHoles, TriePrefix(TypeIP, a))
		}
	}
	netQ := "SELECT `prefix`, `id` " + from + " AND `prefix` != ''"
	if len(trieHoles) > 0 {
		netQ += " UNION ALL SELECT p AS `prefix`, toUInt64(0) AS `id` FROM (SELECT arrayJoin(" + lits(trieHoles) + ") AS p) WHERE p NOT IN (SELECT `prefix` " + from + ")"
	}
	valQ := "SELECT `value`, `id` " + from + " AND `prefix` = ''"
	if len(domains) > 0 {
		valQ += " UNION ALL SELECT d AS `value`, toUInt64(0) AS `id` FROM (SELECT arrayJoin(" + lits(domains) + ") AS d) WHERE d NOT IN (SELECT `value` " + from + ")"
	}
	indQ := "SELECT `id`, `type`, `value`, `feeds`, `confidence`, `threat`, `tags`, `ref`, `first_seen`, `last_seen`, `expires` " + from
	return []string{
		fmt.Sprintf("CREATE DICTIONARY IF NOT EXISTS %s.%s (`prefix` String, `id` UInt64) PRIMARY KEY `prefix` %s LAYOUT(IP_TRIE()) LIFETIME(0) COMMENT 'logline intel'",
			q(db), q(NetDict(version)), source(netQ)),
		fmt.Sprintf("CREATE DICTIONARY IF NOT EXISTS %s.%s (`value` String, `id` UInt64) PRIMARY KEY `value` %s LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0) COMMENT 'logline intel'",
			q(db), q(ValDict(version)), source(valQ)),
		fmt.Sprintf("CREATE DICTIONARY IF NOT EXISTS %s.%s (`id` UInt64, `type` String, `value` String, `feeds` String, `confidence` UInt8, `threat` String, `tags` String, `ref` String, `first_seen` DateTime('UTC'), `last_seen` DateTime('UTC'), `expires` DateTime('UTC')) PRIMARY KEY `id` %s LAYOUT(HASHED()) LIFETIME(0) COMMENT 'logline intel'",
			q(db), q(IndDict(version)), source(indQ)),
	}
}

func dictNames(v int) []string { return []string{NetDict(v), ValDict(v), IndDict(v)} }

// dictState is a dictionary's status on a node ("" when it is not
// there) and its last error.
func dictState(ctx context.Context, c *ch.Client, db, name string) (status, lastErr string, err error) {
	res, err := c.Query(ctx, "SELECT status, last_exception FROM system.dictionaries WHERE database = "+lit(db)+" AND name = "+lit(name))
	if err != nil {
		return "", "", err
	}
	if len(res.Rows) == 0 {
		return "", "", nil
	}
	return str(res.Rows[0][0]), str(res.Rows[0][1]), nil
}

// ready says a build's dictionaries are on a node and loaded, loading
// one that ClickHouse has not yet (after it restarted).
func ready(ctx context.Context, c *ch.Client, db string, version int) (bool, error) {
	for _, name := range dictNames(version) {
		st, _, err := dictState(ctx, c, db, name)
		if err != nil {
			return false, err
		}
		switch st {
		case "LOADED", "LOADED_AND_RELOADING":
		case "NOT_LOADED", "LOADING":
			if err := c.Exec(ctx, "SYSTEM RELOAD DICTIONARY "+q(db)+"."+q(name)); err != nil {
				return false, nil // made again by prepare
			}
			if st, _, err = dictState(ctx, c, db, name); err != nil || st != "LOADED" {
				return false, err
			}
		default:
			return false, nil
		}
	}
	return true, nil
}

// activeCount is a build's rows on a node.
func activeCount(ctx context.Context, c *ch.Client, db string, version int) (int64, error) {
	res, err := c.Query(ctx, fmt.Sprintf("SELECT count() FROM %s.%s WHERE `version` = %d", q(db), q(ActiveTable), version))
	if err != nil {
		return 0, err
	}
	if len(res.Rows) != 1 || len(res.Rows[0]) != 1 {
		return 0, errors.New("no count")
	}
	return toInt(res.Rows[0][0]), nil
}

// prepare makes a build's dictionaries on a node once its copy of the
// active table holds the build whole; a node that holds fewer rows is
// refused, so no search reads part of a build.
func prepare(ctx context.Context, c *ch.Client, db string, version int, rows int64, allow []Allow, now time.Time, replicated bool) error {
	if err := ensureTables(ctx, c, db, replicated); err != nil {
		return err
	}
	have, err := activeCount(ctx, c, db, version)
	if err != nil {
		return err
	}
	if have != rows && replicated {
		if err := c.Exec(ctx, "SYSTEM SYNC REPLICA "+q(db)+"."+q(ActiveTable)); err != nil {
			return fmt.Errorf("waiting for the indicators' replica: %w", err)
		}
		if have, err = activeCount(ctx, c, db, version); err != nil {
			return err
		}
	}
	if have != rows {
		return fmt.Errorf("the indicators table here holds %d of the build's %d rows", have, rows)
	}
	stmts := dictDDL(c, db, version, allow, now)
	for i, name := range dictNames(version) {
		if err := c.Exec(ctx, "DROP DICTIONARY IF EXISTS "+q(db)+"."+q(name)+" SYNC"); err != nil {
			return err
		}
		if err := c.Exec(ctx, stmts[i]); err != nil {
			return err
		}
		if err := c.Exec(ctx, "SYSTEM RELOAD DICTIONARY "+q(db)+"."+q(name)); err != nil {
			return fmt.Errorf("loading the dictionary %s: %w", name, err)
		}
		st, lastErr, err := dictState(ctx, c, db, name)
		if err != nil {
			return err
		}
		if st != "LOADED" {
			return fmt.Errorf("the dictionary %s did not load (%s): %s", name, st, lastErr)
		}
	}
	return nil
}

var dictRe = regexp.MustCompile(`^intel_v([0-9]+)_(net|val|ind)$`)

// dropBelow removes from a node the dictionaries of every build below
// keep (every build when keep is 0), and with partitions the active
// table's rows too; on a cluster one node's partition drop reaches
// every replica.
func dropBelow(ctx context.Context, c *ch.Client, db string, keep int, partitions bool) error {
	res, err := c.Query(ctx, "SELECT name FROM system.dictionaries WHERE database = "+lit(db)+" AND startsWith(name, 'intel_v')")
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range res.Rows {
		name := str(r[0])
		m := dictRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		v, _ := strconv.Atoi(m[1]) // cannot fail: the expression matched digits
		if keep != 0 && v >= keep {
			continue
		}
		if err := c.Exec(ctx, "DROP DICTIONARY IF EXISTS "+q(db)+"."+q(name)); err != nil {
			errs = append(errs, err)
		}
	}
	if !partitions {
		return errors.Join(errs...)
	}
	res, err = c.Query(ctx, "SELECT DISTINCT partition FROM system.parts WHERE database = "+lit(db)+" AND table = "+lit(ActiveTable)+" AND active")
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, r := range res.Rows {
		v, err := strconv.Atoi(str(r[0]))
		if err != nil || (keep != 0 && v >= keep) {
			continue
		}
		if err := c.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %d", q(db), q(ActiveTable), v)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// dropBatches removes a feed's batches other than keep (every one when
// keep is empty) from the indicators table.
func dropBatches(ctx context.Context, c *ch.Client, db, feed string, keep []uint32) error {
	res, err := c.Query(ctx, "SELECT DISTINCT partition FROM system.parts WHERE database = "+lit(db)+" AND table = "+lit(IndicatorsTable)+" AND active")
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range res.Rows {
		// The partition id prints as ('feed',3).
		p := str(r[0])
		f, b, ok := parsePartition(p)
		if !ok || f != feed {
			continue
		}
		kept := false
		for _, k := range keep {
			kept = kept || k == b
		}
		if kept {
			continue
		}
		if err := c.Exec(ctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION (%s, %d)", q(db), q(IndicatorsTable), lit(f), b)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

var partRe = regexp.MustCompile(`^\('((?:[^'\\]|\\.)*)',\s*([0-9]+)\)$`)

func parsePartition(p string) (string, uint32, bool) {
	m := partRe.FindStringSubmatch(p)
	if m == nil {
		return "", 0, false
	}
	n, err := strconv.ParseUint(m[2], 10, 32)
	if err != nil {
		return "", 0, false
	}
	return strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(m[1]), uint32(n), true
}
