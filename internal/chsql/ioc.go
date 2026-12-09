// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// IntelDef is the threat intelligence the ioc command matches against,
// as the compiler reads it (internal/intel): three dictionaries in the
// search's database, the indicators of one build. Net is an ip_trie
// from each network (an address is a /32 or /128, IPv4 kept as
// IPv4-mapped IPv6) to an indicator id, Val a hash from every other
// indicator's value to its id, Ind the indicators by id. An id of 0 in
// Net or Val is an allowlisted network or domain: a match there stops
// and matches nothing. Fields are the fields ioc tries when a search
// names none; Auto says events searches are enriched without one.
type IntelDef struct {
	Net, Val, Ind string
	Fields        []string
	Auto          bool
}

// ErrNoIntel is what ioc says when no indicators are loaded.
var ErrNoIntel = errors.New("ioc needs threat intelligence indicators, and none are loaded; an administrator adds a feed on the Threat Intel page (docs/INTEL.md)")

// iocColumns are the indicators dictionary's attribute behind each of
// ioc's fields, and the kind of field it makes.
var iocColumns = map[string]struct {
	attr string
	kind Kind
}{
	"value": {"value", KString}, "type": {"type", KString}, "field": {"", KString}, "feeds": {"feeds", KString},
	"confidence": {"confidence", KNumber}, "threat": {"threat", KString}, "tags": {"tags", KString},
	"first_seen": {"first_seen", KString}, "last_seen": {"last_seen", KString}, "expires": {"expires", KString},
	"ref": {"ref", KString},
}

// IocKey is how a value is made ready to match: trimmed and in lower
// case, the form the indicators are kept in.
func IocKey(expr string) string { return "lowerUTF8(trimBoth(" + expr + "))" }

// IocHost is a key's host: a URL's, an email address's domain, or the
// key itself.
func IocHost(key string) string {
	return "multiIf(position(" + key + ", '://') > 0, domain(" + key + "), position(" + key + ", '@') > 0, splitByChar('@', " + key + ")[-1], " + key + ")"
}

// IocMatch is the SQL that finds the indicator a key (an IocKey) matches,
// as an id, 0 for none: an address through the trie (the longest network
// that holds it); any other value whole through the values; then its
// host (IocHost: a URL's, an email address's domain), an address through
// the trie and a name with each of its parent domains (a.b.evil.example
// tries a.b.evil.example, b.evil.example, evil.example and example
// never), the first one listed winning. An allowlisted network or
// domain is listed with id 0, so it stops the walk with no match. net
// and val are the dictionaries' names as SQL strings; key and host are
// columns.
func IocMatch(net, val, key, host string) string {
	isIP := func(x string) string { return "(isIPv4String(" + x + ") OR isIPv6String(" + x + "))" }
	trie := func(x string) string {
		return "dictGetOrDefault(" + net + ", 'id', tuple(toIPv6(" + x + ")), toUInt64(0))"
	}
	labels := "splitByChar('.', " + host + ")"
	parents := "arrayMap(i -> arrayStringConcat(arraySlice(" + labels + ", i), '.'), range(1, length(" + labels + ")))"
	walk := "dictGetOrDefault(" + val + ", 'id', tuple(arrayFirst(x -> dictHas(" + val + ", tuple(x)), " + parents + ")), toUInt64(0))"
	return "multiIf(" + key + " = '', toUInt64(0), " +
		isIP(key) + ", " + trie(key) + ", " +
		"dictHas(" + val + ", tuple(" + key + ")), dictGet(" + val + ", 'id', tuple(" + key + ")), " +
		isIP(host) + ", " + trie(host) + ", " +
		walk + ")"
}

// IocKeep is the condition a matched id must meet to count: an
// indicator not expired, and the command's confidence, types and feeds.
func IocKeep(ind, id string, minConfidence int, types, feeds []string) string {
	attr := func(a string) string { return "dictGet(" + ind + ", " + lit(a) + ", " + id + ")" }
	conds := []string{id + " != 0", "(" + attr("expires") + " = toDateTime(0) OR " + attr("expires") + " > now())"}
	if minConfidence > 0 {
		conds = append(conds, fmt.Sprintf("%s >= %d", attr("confidence"), minConfidence))
	}
	if set := spl.IocTypeSet(types); len(set) > 0 {
		conds = append(conds, attr("type")+" IN ("+litList(set)+")")
	}
	if len(feeds) > 0 {
		conds = append(conds, "hasAny(splitByChar(',', "+attr("feeds")+"), ["+litList(feeds)+"])")
	}
	return strings.Join(conds, " AND ")
}

func litList(xs []string) string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = lit(x)
	}
	return strings.Join(out, ", ")
}

// ioc compiles `ioc` as five layers: each field's key, its host, the
// indicator each key matches, the first field whose match counts (with
// its name),
// then the indicator's attributes as the command's fields, null where
// nothing matched, and with only=true just the rows that matched. Row
// by row, so on a cluster it stays on each shard, which keeps its own
// copy of the dictionaries (internal/intel).
func (b *Builder) ioc(cmd *spl.IocCmd) error {
	if b.opts.Intel == nil {
		return ErrNoIntel
	}
	def, err := b.opts.Intel()
	if err != nil {
		return err
	}
	fields := cmd.Fields
	if len(fields) == 0 {
		fields = def.Fields
	}
	if len(fields) == 0 {
		return errors.New("ioc needs fields to match: name them (ioc src_ip dest_ip), or set the match fields on the Threat Intel page")
	}
	dict := func(name string) string { return lit(b.opts.Database + "." + name) }
	net, val, ind := dict(def.Net), dict(def.Val), dict(def.Ind)
	key := func(i int) string { return fmt.Sprintf("__iock%d", i) }
	host := func(i int) string { return fmt.Sprintf("__ioch%d", i) }
	hit := func(i int) string { return fmt.Sprintf("__iocm%d", i) }

	// Each field's key.
	var sel []string
	for i, f := range fields {
		v := "''"
		if expr, kind, ok := b.ref(f); ok {
			if kind == KArray {
				v = "coalesce(arrayElement(" + expr + ", 1), '')"
			} else {
				v = "coalesce(" + strOf(expr, kind) + ", '')"
			}
		}
		sel = append(sel, IocKey(v)+" AS "+q(key(i)))
	}
	b.commit(b.wrap("*, "+strings.Join(sel, ", ")), b.schema)
	b.begin()

	// Each key's host.
	sel = nil
	for i := range fields {
		sel = append(sel, IocHost(b.column(key(i)))+" AS "+q(host(i)))
	}
	b.commit(b.wrap("*, "+strings.Join(sel, ", ")), b.schema)
	b.begin()

	// The indicator each key matches.
	var keys, hits []string
	sel = nil
	for i := range fields {
		keys = append(keys, q(key(i)), q(host(i)))
		hits = append(hits, q(hit(i)))
		sel = append(sel, IocMatch(net, val, b.column(key(i)), b.column(host(i)))+" AS "+q(hit(i)))
	}
	b.commit(b.wrap("* EXCEPT ("+strings.Join(keys, ", ")+"), "+strings.Join(sel, ", ")), b.schema)
	b.begin()

	// The first field whose match counts.
	var ids, names []string
	for i, f := range fields {
		keep := IocKeep(ind, b.column(hit(i)), cmd.MinConfidence, cmd.Types, cmd.Feeds)
		ids = append(ids, keep, b.column(hit(i)))
		names = append(names, keep, lit(f))
	}
	b.commit(b.wrap("* EXCEPT ("+strings.Join(hits, ", ")+"), multiIf("+strings.Join(ids, ", ")+", toUInt64(0)) AS `__ioc`, multiIf("+strings.Join(names, ", ")+", '') AS `__iocf`"), b.schema)
	b.begin()

	// The indicator's attributes.
	schema := b.schema.clone()
	except := []string{"`__ioc`", "`__iocf`"}
	id := b.column("__ioc")
	sel = nil
	for _, n := range spl.IocOutputs {
		out := cmd.Prefix + n
		if _, exists := b.schema.Lookup(out); exists {
			except = append(except, q(out))
		}
		var expr string
		switch n {
		case "field":
			expr = "nullIf(" + b.column("__iocf") + ", '')"
		case "confidence":
			expr = "if(" + id + " = 0, NULL, toFloat64(dictGet(" + ind + ", 'confidence', " + id + ")))"
		case "first_seen", "last_seen", "expires":
			t := "dictGet(" + ind + ", " + lit(n) + ", " + id + ")"
			expr = "if(" + id + " = 0 OR " + t + " = toDateTime(0), NULL, formatDateTime(" + t + ", '%Y-%m-%dT%H:%i:%SZ', 'UTC'))"
		default:
			expr = "if(" + id + " = 0, NULL, dictGet(" + ind + ", " + lit(iocColumns[n].attr) + ", " + id + "))"
		}
		sel = append(sel, expr+" AS "+q(out))
		schema.set(out, iocColumns[n].kind)
	}
	var clauses []string
	if cmd.Only {
		clauses = append(clauses, "WHERE "+id+" != 0")
	}
	b.commit(b.wrap("* EXCEPT ("+strings.Join(except, ", ")+"), "+strings.Join(sel, ", "), clauses...), schema)
	return nil
}

// FinishEnriched is FinishWith for an events search with the automatic
// threat intelligence enrichment (docs/INTEL.md): the events the search
// keeps, after its order and cap, take ioc's fields from the match
// fields, so the enrichment costs one dictionary read per kept event
// rather than per event read. A search that is not an events search, or
// with no indicators loaded, is FinishWith alone.
func (b *Builder) FinishEnriched(eventLimit, resultLimit int) string {
	sql := b.FinishWith(eventLimit, resultLimit)
	if !b.events || b.opts.Intel == nil {
		return sql
	}
	def, err := b.opts.Intel()
	if err != nil || def == nil || !def.Auto || len(def.Fields) == 0 {
		return sql
	}
	order := b.order
	b.sql, b.in, b.hidden, b.shards, b.gather = sql, "", nil, false, false
	b.n++
	b.begin()
	if err := b.ioc(&spl.IocCmd{Prefix: spl.DefaultIocPrefix, Auto: true}); err != nil {
		return sql
	}
	b.order = order
	b.begin()
	o := b.orderSQL()
	if o == "" {
		return b.sql
	}
	return b.wrap("*", "ORDER BY "+o)
}
