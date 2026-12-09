// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package schema holds the ClickHouse DDL for the events table. The
// installer, the dev loader and the tests all create it from here, and
// the installer brings an existing table up to it (Reconcile), so an
// upgrade adds the indexes and codecs a version introduces. On a
// cluster the same columns make the Distributed table that routes an
// insert to its shard (DistributedStatement).
package schema

import (
	"fmt"
	"strings"
)

// Index is a skip index of the events table, in the terms
// system.data_skipping_indices reports it.
type Index struct {
	Name string
	// Expr is the indexed expression and Type the index type with its
	// parameters, as ClickHouse prints them (type_full).
	Expr, Type  string
	Granularity int
}

// Indexes are the skip indexes of the events table. Both are over
// lower(_raw), the expression the planner's term predicates use
// (chsql termCond) so that the indexes serve them: tokenbf_v1 serves
// hasToken (a bare word) and a LIKE whose pattern holds whole words;
// ngrambf_v1 serves a LIKE with any substring of four characters or
// more (a phrase, a wildcard). A bloom filter of 32 KiB (tokens) or
// 64 KiB (4-grams) with three hash functions covers an index block of
// four granules, 32,768 rows: at 20,000 distinct tokens in a block,
// about one block in a hundred is read for nothing; docs/BENCH.md
// ("Searches over long ranges") has the measured rates.
var Indexes = []Index{
	{Name: "raw_tokens", Expr: "lower(_raw)", Type: "tokenbf_v1(32768, 3, 0)", Granularity: 4},
	{Name: "raw_ngrams", Expr: "lower(_raw)", Type: "ngrambf_v1(4, 65536, 3, 0)", Granularity: 4},
}

// Codec is a column's compression codec, as system.columns reports it
// inside CODEC(...).
type Codec struct {
	Column, Codec string
}

// Codecs are the columns with a codec of their own. The two times are
// sorted within a sorting key prefix and arrive in order, so a delta
// of the previous value compresses them to little; the raw event keeps
// ZSTD at level 3, which every installed table already carries: on the
// sample measured, level 1 gave the same size and level 6 a sixth less
// for slower inserts (docs/BENCH.md). The other columns keep the server
// default, LZ4.
var Codecs = []Codec{
	{Column: "_time", Codec: "Delta(8), ZSTD(1)"},
	{Column: "_indextime", Codec: "Delta(8), ZSTD(1)"},
	{Column: "_raw", Codec: "ZSTD(3)"},
}

// PartitionBy and OrderBy are the events table's keys. A table that is
// to take the events table's partitions (ALTER TABLE ... PARTITION ...
// FROM, as a restore on a cluster node does) must share them.
const (
	PartitionBy = "PARTITION BY toDate(`_time`)"
	OrderBy     = "ORDER BY (`index`, `sourcetype`, `_time`)"
)

// DistributedTable is the Distributed table over the shards' events
// tables, on every data node of a cluster (docs/CLUSTER.md, "Shards"):
// an insert into it lands on the shard the sending host's hash picks,
// and a read of it unions every shard. Vector writes to it on a cluster
// node, and so does the engine for the events it writes itself; searches
// read the shards through cluster(view()) instead (chsql/shards.go).
const DistributedTable = "events_all"

// InsertSettings are the query settings for an insert into table: none
// for the events table, and async_insert off for the Distributed table.
// ClickHouse turns async_insert on by default, and the flush of an async
// insert reaches the other shards without the sender's address, which
// their login through the cluster's secret checks against the account's
// networks and refuses.
func InsertSettings(table string) map[string]string {
	if table == DistributedTable {
		return map[string]string{"async_insert": "0"}
	}
	return nil
}

// Statements returns the DDL that creates the database and events table.
func Statements(db string) []string {
	return StatementsOn(db, false)
}

// ClusterStatements is StatementsOn with every statement run ON CLUSTER
// cluster: the database and a replicated events table on every node,
// each shard's replicas sharing a path, and the Distributed table over
// them. The e2e suite loads its dataset on a cluster of shards with it.
func ClusterStatements(db, cluster string) []string {
	on := fmt.Sprintf(" ON CLUSTER `%s`", cluster)
	return []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`%s", db, on),
		tableStatement(db, "events", on, true),
		distributedStatement(db, DistributedTable, cluster, on),
	}
}

// DistributedStatement creates DistributedTable in db over cluster's
// shards: `events` on each, the sending host's hash picking the shard.
func DistributedStatement(db, cluster string) string {
	return distributedStatement(db, DistributedTable, cluster, "")
}

// IngestEventsStatement creates an ingest node's events table: the same
// Distributed table under the name events, so whatever writes or reads
// the node's events table routes to the shards, which hold the events
// (docs/CLUSTER.md, "Ingest nodes").
func IngestEventsStatement(db, cluster string) string {
	return distributedStatement(db, "events", cluster, "")
}

func distributedStatement(db, table, cluster, on string) string {
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS `%s`.`%s`%s (\n%s\n) ENGINE = Distributed(`%s`, `%s`, `events`, cityHash64(`host`))",
		db, table, on, columns(false), cluster, db)
}

// StatementsOn is Statements with the table on the plain or the
// replicated engine. The replicated form names no path and no replica:
// a cluster node's ClickHouse carries default_replica_path and
// default_replica_name (install.ClusterXML), which is also what `ATTACH
// TABLE ... AS REPLICATED` uses when `cluster init` converts an existing
// table, so a table created this way on a joining node and one converted
// on the first node are replicas of each other.
func StatementsOn(db string, replicated bool) []string {
	return []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", db),
		TableStatement(db, "events", replicated),
	}
}

// TableStatement is the events table's CREATE statement under another
// name, in the plain or the replicated form: the scratch table a
// restore fills, or the table that keeps what a restore replaced.
func TableStatement(db, table string, replicated bool) string {
	return tableStatement(db, table, "", replicated)
}

func tableStatement(db, table, on string, replicated bool) string {
	engine := "MergeTree"
	if replicated {
		engine = "ReplicatedMergeTree"
	}
	indexes := make([]string, 0, len(Indexes))
	for _, ix := range Indexes {
		indexes = append(indexes, fmt.Sprintf("    INDEX %s %s TYPE %s GRANULARITY %d", ix.Name, ix.Expr, ix.Type, ix.Granularity))
	}
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS `%s`.`%s`%s (\n%s,\n%s\n) ENGINE = "+engine+"\n"+PartitionBy+"\n"+OrderBy,
		db, table, on, columns(true), strings.Join(indexes, ",\n"))
}

// columns is the events table's column list, with the codecs when asked
// (a Distributed table carries the columns alone).
func columns(withCodecs bool) string {
	codec := func(column string) string {
		if !withCodecs {
			return ""
		}
		for _, c := range Codecs {
			if c.Column == column {
				return " CODEC(" + c.Codec + ")"
			}
		}
		return ""
	}
	return fmt.Sprintf("    `_time` DateTime64(3, 'UTC')%s,\n"+
		"    `_indextime` DateTime64(3, 'UTC')%s,\n"+
		"    `index` LowCardinality(String),\n"+
		"    `host` LowCardinality(String),\n"+
		"    `source` String,\n"+
		"    `sourcetype` LowCardinality(String),\n"+
		"    `_raw` String%s,\n"+
		"    `fields` JSON", codec("_time"), codec("_indextime"), codec("_raw"))
}
