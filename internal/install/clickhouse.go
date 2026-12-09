// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/limits"
)

// ClickHouseConfig renders config.xml: loopback only, everything under the
// data root, memory from the profile, no crash reports, query log kept for
// self-monitoring.
func ClickHouseConfig(p Paths, prof Profile) string {
	return ClickHouseConfigOn(p, prof, nil)
}

// ClickHouseConfigOn is ClickHouseConfig listening on the given hosts:
// loopback when none; on a cluster node loopback and the node's address,
// so the other nodes reach it (the cluster's ports and the rest of its
// configuration are config.d/cluster.xml, ClusterXML).
func ClickHouseConfigOn(p Paths, prof Profile, listen []string) string {
	if len(listen) == 0 {
		listen = []string{"127.0.0.1"}
	}
	data := p.Host(p.ClickHouseData())
	logs := p.Host(p.ClickHouseLogs())
	var b strings.Builder
	b.WriteString("<!-- Written by `logline install`. Re-running the installer rewrites it. -->\n")
	b.WriteString("<clickhouse>\n")
	fmt.Fprintf(&b, "    <logger>\n        <level>information</level>\n        <log>%s/clickhouse-server.log</log>\n        <errorlog>%s/clickhouse-server.err.log</errorlog>\n        <size>100M</size>\n        <count>5</count>\n    </logger>\n", logs, logs)
	for _, h := range listen {
		fmt.Fprintf(&b, "    <listen_host>%s</listen_host>\n", xmlText(h))
	}
	fmt.Fprintf(&b, "    <http_port>%d</http_port>\n    <tcp_port>%d</tcp_port>\n", ClickHouseHTTPPort, ClickHouseTCPPort)
	b.WriteString("    <max_connections>256</max_connections>\n    <keep_alive_timeout>10</keep_alive_timeout>\n")
	fmt.Fprintf(&b, "    <max_concurrent_queries>%d</max_concurrent_queries>\n", prof.CHMaxConcurrent)
	fmt.Fprintf(&b, "    <max_server_memory_usage>%d</max_server_memory_usage>\n", prof.CHMaxServerMemory)
	fmt.Fprintf(&b, "    <mark_cache_size>%d</mark_cache_size>\n", prof.CHMarkCache)
	fmt.Fprintf(&b, "    <uncompressed_cache_size>%d</uncompressed_cache_size>\n", prof.CHUncompressedCache)
	fmt.Fprintf(&b, "    <background_pool_size>%d</background_pool_size>\n", prof.CHBackgroundPool)
	fmt.Fprintf(&b, "    <path>%s/</path>\n    <tmp_path>%s/tmp/</tmp_path>\n    <user_files_path>%s/user_files/</user_files_path>\n    <format_schema_path>%s/format_schemas/</format_schema_path>\n", data, data, data, data)
	fmt.Fprintf(&b, "    <user_directories>\n        <users_xml>\n            <path>%s</path>\n        </users_xml>\n        <local_directory>\n            <path>%s/access/</path>\n        </local_directory>\n    </user_directories>\n", p.Host(p.ClickHouseUsers()), data)
	// The backups disk `logline backup` writes to. Only this disk is
	// allowed as a BACKUP or RESTORE destination.
	fmt.Fprintf(&b, "    <storage_configuration>\n        <disks>\n            <%[1]s>\n                <type>local</type>\n                <path>%[2]s/</path>\n            </%[1]s>\n        </disks>\n    </storage_configuration>\n", ClickHouseBackupDisk, p.Host(p.ClickHouseBackups()))
	fmt.Fprintf(&b, "    <backups>\n        <allowed_disk>%s</allowed_disk>\n    </backups>\n", ClickHouseBackupDisk)
	b.WriteString("    <default_profile>default</default_profile>\n    <default_database>default</default_database>\n    <timezone>UTC</timezone>\n    <mlock_executable>true</mlock_executable>\n")
	b.WriteString("    <send_crash_reports>\n        <enabled>false</enabled>\n    </send_crash_reports>\n")
	b.WriteString("    <query_log>\n        <database>system</database>\n        <table>query_log</table>\n        <partition_by>toYYYYMM(event_date)</partition_by>\n        <ttl>event_date + INTERVAL 30 DAY</ttl>\n        <flush_interval_milliseconds>7500</flush_interval_milliseconds>\n    </query_log>\n")
	b.WriteString("    <part_log>\n        <database>system</database>\n        <table>part_log</table>\n        <partition_by>toYYYYMM(event_date)</partition_by>\n        <ttl>event_date + INTERVAL 30 DAY</ttl>\n        <flush_interval_milliseconds>7500</flush_interval_milliseconds>\n    </part_log>\n")
	b.WriteString("    <builtin_dictionaries_reload_interval>3600</builtin_dictionaries_reload_interval>\n")
	// The system tables and information_schema are read only with a
	// grant, which the search account has none of: the query log (other
	// accounts' searches), the accounts, the running queries. ClickHouse
	// 26.8 already defaults to this; it is written so a later default
	// cannot open them (D411-7). Tables every account may read whatever
	// it holds (system.one, system.tables filtered to what it may see,
	// system.functions) stay readable.
	b.WriteString("    <access_control_improvements>\n        <select_from_system_db_requires_grant>true</select_from_system_db_requires_grant>\n        <select_from_information_schema_requires_grant>true</select_from_information_schema_requires_grant>\n    </access_control_improvements>\n")
	b.WriteString("</clickhouse>\n")
	return b.String()
}

// SearchGrants are the search account's grants, and all of them: SELECT
// and dictGet on the logline database (the events, lookups, summaries,
// baselines and intel tables, the GeoIP and intel dictionaries
// iplocation and ioc read), and on a cluster node REMOTE, which
// cluster(view()) needs to read the shards (docs/CLUSTER.md, "Shards").
//
// REMOTE reaches only the clusters config.d/cluster.xml lists: remote()
// and remoteSecure(), which name any address, also need CREATE
// TEMPORARY TABLE, which the account never holds, as do executable(),
// url(), file(), s3() and the other table functions that reach out
// (checked on ClickHouse 26.8, D411-6). ClickHouse 26.8 accepts a grant
// limited to hosts (READ ON REMOTE('regexp')) but such a grant never
// satisfies cluster(), so REMOTE is whole or absent. A single host has
// no cluster to read and no REMOTE (D411-5). The system tables are
// closed to the account (select_from_system_db_requires_grant,
// ClickHouseConfigOn): it needs none.
func SearchGrants(inCluster bool) []string {
	g := []string{"GRANT SELECT ON " + ClickHouseDatabase + ".*", "GRANT dictGet ON " + ClickHouseDatabase + ".*"}
	if inCluster {
		g = append(g, "GRANT REMOTE ON *.*")
	}
	return g
}

// SearchGrantsXML is SearchGrants as users.xml's <grants>.
func SearchGrantsXML(inCluster bool) string {
	var b strings.Builder
	b.WriteString("            <grants>\n")
	for _, g := range SearchGrants(inCluster) {
		b.WriteString("                <query>" + g + "</query>\n")
	}
	b.WriteString("            </grants>\n")
	return b.String()
}

// ClickHouseUsers renders users.xml with two accounts, both reachable from
// loopback only; there is no `default` user. The engine and Vector use the
// first for ingest, the schema, backups and health. The engine runs
// searches as the second, whose profile bounds every query (see
// limits.ClickHouseSettings) and whose constraints pin those bounds so no
// query can raise them; it may only read the logline database.
func ClickHouseUsers(password, searchPassword string, prof Profile, lim limits.Limits) string {
	return ClickHouseUsersFrom(password, searchPassword, prof, lim, nil, false)
}

// ClickHouseUsersFrom is ClickHouseUsers with the accounts reachable from
// the given addresses: loopback when none; on a cluster node loopback and
// every node's address, since the other engines search this replica and
// the other replicas read it. inCluster says the host is a cluster node,
// whose search account reads the other nodes through cluster().
func ClickHouseUsersFrom(password, searchPassword string, prof Profile, lim limits.Limits, networks []string, inCluster bool) string {
	if len(networks) == 0 {
		networks = []string{"127.0.0.1", "::1"}
	}
	var b strings.Builder
	b.WriteString("<!-- Written by `logline install`. The password hashes match /etc/logline/engine.env. -->\n")
	b.WriteString("<clickhouse>\n    <profiles>\n        <default>\n")
	fmt.Fprintf(&b, "            <max_memory_usage>%d</max_memory_usage>\n", prof.CHMaxQueryMemory)
	b.WriteString("            <max_execution_time>600</max_execution_time>\n")
	b.WriteString("            <input_format_try_infer_datetimes>0</input_format_try_infer_datetimes>\n")
	b.WriteString("            <input_format_try_infer_dates>0</input_format_try_infer_dates>\n")
	b.WriteString("            <load_balancing>random</load_balancing>\n")
	// An insert through the Distributed table (Vector's, on a cluster
	// node) is on its shard when acknowledged, not in a queue on disk.
	b.WriteString("            <distributed_foreground_insert>1</distributed_foreground_insert>\n")
	b.WriteString("        </default>\n")
	settings := lim.ClickHouseSettings()
	fmt.Fprintf(&b, "        <%s>\n", ClickHouseSearchProfile)
	for _, st := range settings {
		fmt.Fprintf(&b, "            <%[1]s>%[2]s</%[1]s>\n", st.Name, st.Value)
	}
	b.WriteString("            <constraints>\n")
	for _, st := range settings {
		if st.Const {
			fmt.Fprintf(&b, "                <%[1]s>\n                    <const/>\n                </%[1]s>\n", st.Name)
		}
	}
	b.WriteString("            </constraints>\n")
	fmt.Fprintf(&b, "        </%s>\n", ClickHouseSearchProfile)
	b.WriteString("    </profiles>\n")
	b.WriteString("    <users>\n")
	user := func(name, pw, profile, extra string) {
		sum := sha256.Sum256([]byte(pw))
		fmt.Fprintf(&b, "        <%s>\n", name)
		fmt.Fprintf(&b, "            <password_sha256_hex>%s</password_sha256_hex>\n", hex.EncodeToString(sum[:]))
		b.WriteString("            <networks>\n")
		for _, n := range networks {
			fmt.Fprintf(&b, "                <ip>%s</ip>\n", xmlText(n))
		}
		b.WriteString("            </networks>\n")
		fmt.Fprintf(&b, "            <profile>%s</profile>\n            <quota>default</quota>\n", profile)
		b.WriteString(extra)
		fmt.Fprintf(&b, "        </%s>\n", name)
	}
	user(ClickHouseDBUser, password, "default", "            <access_management>1</access_management>\n")
	user(ClickHouseSearchUser, searchPassword, ClickHouseSearchProfile, SearchGrantsXML(inCluster))
	b.WriteString("    </users>\n")
	b.WriteString("    <quotas>\n        <default>\n            <interval>\n                <duration>3600</duration>\n                <queries>0</queries>\n                <errors>0</errors>\n                <result_rows>0</result_rows>\n                <read_rows>0</read_rows>\n                <execution_time>0</execution_time>\n            </interval>\n        </default>\n    </quotas>\n")
	b.WriteString("</clickhouse>\n")
	return b.String()
}
