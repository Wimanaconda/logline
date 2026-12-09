// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// A sender that names one of the platform's own indexes without being
// allowed to (#416, D-SEC-4, ingest.ReservedIndex) has its event put in
// its default index with the name it asked for in fields.index_denied:
// nothing is lost, and the attempt is searchable. These are the counts
// the Health page and doctor show, and the engine's hourly lines in
// index=_internal.

// ReservedRefusal is one sender's events that named a platform index
// and landed elsewhere.
type ReservedRefusal struct {
	Input string    `json:"input"`           // fields.input_id
	Token string    `json:"token,omitempty"` // fields.hec_token
	Agent string    `json:"agent,omitempty"` // fields.agent_id
	Asked string    `json:"asked"`           // fields.index_denied
	Index string    `json:"index"`           // where the events went
	Count int64     `json:"count"`
	Last  time.Time `json:"last"`
}

// Sender names the sender: the agent, else the input and token.
func (r ReservedRefusal) Sender() string {
	switch {
	case r.Agent != "":
		return "agent " + r.Agent
	case r.Token != "":
		return "input " + r.Input + ", token " + r.Token
	}
	return "input " + r.Input
}

// ReservedRefusals counts the events indexed in the last `within` that
// named a platform index and were put elsewhere, per sender and index
// asked for, the most first (at most 50 rows). Events are looked for by
// their time within the last two days as well, which keeps the query on
// the newest partitions: an event a sender dated further back is not
// counted.
func ReservedRefusals(ctx context.Context, client *ch.Client, db string, within time.Duration) ([]ReservedRefusal, error) {
	if client == nil {
		return nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	secs := int64(within / time.Second)
	if secs < 60 {
		secs = 60
	}
	sql := "SELECT toString(`fields`.`input_id`) AS input, toString(`fields`.`hec_token`) AS token, toString(`fields`.`agent_id`) AS agent, " +
		"toString(`fields`.`index_denied`) AS asked, `index`, count(), max(`_indextime`) " +
		fmt.Sprintf("FROM `%s`.`events` WHERE `_time` >= now() - INTERVAL 2 DAY AND `_indextime` >= now() - INTERVAL %d SECOND ", db, secs) +
		"AND has(" + platformIndexList() + ", toString(`fields`.`index_denied`)) " +
		"GROUP BY input, token, agent, asked, `index` ORDER BY count() DESC LIMIT 50"
	res, err := client.Query(cctx, sql)
	if err != nil {
		return nil, err
	}
	var out []ReservedRefusal
	for _, row := range res.Rows {
		if len(row) < 7 {
			continue
		}
		out = append(out, ReservedRefusal{Input: fmt.Sprint(row[0]), Token: fmt.Sprint(row[1]), Agent: fmt.Sprint(row[2]), Asked: fmt.Sprint(row[3]),
			Index: fmt.Sprint(row[4]), Count: int64(toFloat(row[5])), Last: toTime(row[6])})
	}
	return out, nil
}

// platformIndexList is ingest.PlatformIndexes as a ClickHouse array:
// only a refusal of the platform's own is counted, not an index a
// token's or agent group's list leaves out (D416-18).
func platformIndexList() string {
	q := make([]string, len(ingest.PlatformIndexes))
	for i, ix := range ingest.PlatformIndexes {
		q[i] = "'" + ix + "'" // the names are constants of a-z and _
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// reservedIndexes reports the last day's refusals: a warning naming the
// senders, since a sender that names _audit or _internal is either
// misconfigured or forging the platform's own lines.
func (c *checker) reservedIndexes(ctx context.Context) {
	const name = "reserved indexes"
	if c.client == nil {
		return
	}
	rows, err := ReservedRefusals(ctx, c.client, c.db, 24*time.Hour)
	if err != nil {
		c.r.Add(name, health.Skip, "the senders' refusals could not be counted: "+err.Error(), "")
		return
	}
	if len(rows) == 0 {
		c.r.Add(name, health.OK, "no sender named a platform index ("+strings.Join(ingest.PlatformIndexes, ", ")+") in the last day", "")
		return
	}
	var total int64
	var parts []string
	for _, r := range rows {
		total += r.Count
		parts = append(parts, fmt.Sprintf("%s asked for %s, %d events went to %s", r.Sender(), r.Asked, r.Count, r.Index))
	}
	c.r.Add(name, health.Warn, fmt.Sprintf("%d events in the last day named a platform index their sender may not write and went to its default index instead (index_denied holds the name): %s", total, listSome(parts)),
		"if a sender is meant to write there, name the index in its HEC token's or agent group's index list (settings.write); otherwise find it with: index=* index_denied=_*")
}
