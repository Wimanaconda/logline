// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// ClickHouse keeps the documents in a table every engine of the tenant
// can reach: `<db>.documents`, a ReplacingMergeTree by version, one row
// per write, the newest row the document and a deleted row its removal.
// A poll every few seconds reads each name's newest version, which is
// what Stat answers and what tells the content cache a document changed,
// so an engine sees another engine's write within a poll. A name the
// poll has not seen is looked up on the spot, so a session created on
// one engine is honoured on the other at once.
//
// Versions are nanoseconds of the writer's clock, raised past the
// current version when the clock is behind it.
//
// A write is a compare-and-swap (#338, docs/decisions/STATE-CAS.md): it
// reads the current version, then inserts with an insert deduplication
// token naming the row it replaces ("<name>@v<version>"). ClickHouse
// commits one block per token: on a cluster the token is checked in
// Keeper, which every replica of the table shares, and on one server in
// the table's own deduplication window. Of two engines writing on top of
// the same version, in the same instant or with one of them reading a
// replica that has not caught up, one insert lands and the other is
// dropped, and ClickHouse answers both as done. Which one landed is
// told by the row's lineage (#420): every row carries a mark per write,
// "<row it replaced>=<random write id>", its own first and then those
// of the rows before it, so the newest row names the write that
// replaced each of the last versions even after a merge has dropped
// those rows. A write that was dropped is ErrConflict, after waiting
// briefly for this replica to show the write that won so the caller's
// next read sees it. An insert whose answer did not arrive is sent
// again as it was (same token, same mark: it can be committed once),
// and the lineage then tells whether it was kept. Unconditional writes
// and removals take the same token and start over when they lose, so
// they cannot slip between a read and a versioned write either.
type ClickHouse struct {
	client *ch.Client
	db     string
	table  string
	poll   time.Duration

	mu       sync.Mutex
	versions map[string]uint64 // live documents, as the last poll (and this engine's writes) saw them
	absent   map[string]bool   // looked up since the last poll and not there
	cache    map[string]cached
	stop     chan struct{}
	done     chan struct{}
	// OnError hears about a poll that failed; the last good poll stands.
	OnError func(error)
}

type cached struct {
	version uint64
	data    []byte
}

// DefaultPoll is how often the ClickHouse backend reads the versions.
const DefaultPoll = 2 * time.Second

// MetaDatabase is where the tenant's state lives in ClickHouse.
const MetaDatabase = "logline_meta"

// Statements is the DDL for the documents table in db.
func Statements(db string) []string {
	return StatementsOn(db, false)
}

// StatementsOn is Statements with the table on the plain or the
// replicated engine (ReplicatedReplacingMergeTree keeps the version
// semantics; the replica path and name are the server's defaults, as
// schema.StatementsOn explains).
func StatementsOn(db string, replicated bool) []string {
	engine := "ReplacingMergeTree(`version`)"
	settings := "\nSETTINGS non_replicated_deduplication_window = " + strconv.Itoa(DedupWindow)
	if replicated {
		// A replicated table deduplicates in Keeper, by its own window
		// (replicated_deduplication_window: 10,000 blocks and an hour
		// on the pinned ClickHouse).
		engine = "ReplicatedReplacingMergeTree(`version`)"
		settings = ""
	}
	return []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", db),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS `%s`.`documents` (\n"+
			"    `name` String,\n"+
			"    `version` UInt64,\n"+
			"    `deleted` UInt8,\n"+
			"    `data` String CODEC(ZSTD(3)),\n"+
			"    "+lineageColumn+",\n"+
			"    `written` DateTime64(3, 'UTC') DEFAULT now64(3)\n"+
			") ENGINE = "+engine+"\n"+
			"ORDER BY `name`"+settings, db),
	}
}

// DedupWindow is how many recent inserts the plain (one-server) table
// remembers the deduplication tokens of, which is what makes its writes
// a compare-and-swap when two engines share one ClickHouse.
const DedupWindow = 10000

// lineageColumn is the documents table's column of write marks (see
// the ClickHouse type). A row written before #420 has none.
const lineageColumn = "`lineage` Array(String) CODEC(ZSTD(3))"

// lineageLen is how many marks a row keeps: its own and those of the
// rows before it. A write is told kept or lost from the newest row as
// long as fewer writes than this landed on top of it before it looked,
// which is milliseconds after its insert.
const lineageLen = 32

// Waiting out the other engines' ALTER of the documents table, when the
// engines of a cluster start at once on a table made before #420.
const (
	alterTries = 40
	alterStep  = 250 * time.Millisecond
)

// upgradeTable brings a documents table made by an earlier engine up to
// this one: a plain table made before #338 gets its deduplication
// window (a replicated table has Keeper's), and a table made before
// #420 its lineage column. On a replicated table the ALTER reaches
// every replica through Keeper, and one that another engine's ALTER is
// under way for is refused (CANNOT_ASSIGN_ALTER) until it is done; the
// engine waits until this replica's table has the column.
func upgradeTable(ctx context.Context, client *ch.Client, db string) error {
	def := func() (engine, create string, err error) {
		res, err := client.Query(ctx, "SELECT engine, create_table_query FROM system.tables WHERE database = '"+db+"' AND name = 'documents'")
		if err != nil {
			return "", "", fmt.Errorf("the state table: %w", err)
		}
		if len(res.Rows) == 0 || len(res.Rows[0]) < 2 {
			return "", "", nil
		}
		return fmt.Sprint(res.Rows[0][0]), fmt.Sprint(res.Rows[0][1]), nil
	}
	engine, create, err := def()
	if err != nil || engine == "" {
		return err
	}
	if !strings.HasPrefix(engine, "Replicated") && !strings.Contains(create, "non_replicated_deduplication_window") {
		if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`documents` MODIFY SETTING non_replicated_deduplication_window = %d", db, DedupWindow)); err != nil {
			return fmt.Errorf("the state table's deduplication window: %w", err)
		}
	}
	for try := 0; !strings.Contains(create, "`lineage`"); try++ {
		aerr := client.Exec(ctx, fmt.Sprintf("ALTER TABLE `%s`.`documents` ADD COLUMN IF NOT EXISTS %s AFTER `data`", db, lineageColumn))
		if aerr == nil {
			return nil
		}
		if try >= alterTries || ctx.Err() != nil {
			return fmt.Errorf("the state table's lineage column: %w", aerr)
		}
		time.Sleep(alterStep)
		if _, create, err = def(); err != nil {
			return err
		}
	}
	return nil
}

// OpenClickHouse creates the database and table when missing, reads the
// versions once and starts the poll. poll 0 is DefaultPoll.
func OpenClickHouse(ctx context.Context, client *ch.Client, db string, poll time.Duration) (*ClickHouse, error) {
	if poll <= 0 {
		poll = DefaultPoll
	}
	for _, stmt := range Statements(db) {
		if err := client.Exec(ctx, stmt); err != nil {
			return nil, fmt.Errorf("the state table: %w", err)
		}
	}
	if err := upgradeTable(ctx, client, db); err != nil {
		return nil, err
	}
	s := &ClickHouse{client: client, db: db, table: fmt.Sprintf("`%s`.`documents`", db), poll: poll,
		versions: map[string]uint64{}, absent: map[string]bool{}, cache: map[string]cached{}, stop: make(chan struct{}), done: make(chan struct{})}
	if err := s.refresh(ctx); err != nil {
		return nil, err
	}
	go s.run() // #nosec G118 -- the store's own loop, for the life of the store
	return s, nil
}

func (s *ClickHouse) run() {
	defer close(s.done)
	t := time.NewTicker(s.poll)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), s.poll*5)
			if err := s.refresh(ctx); err != nil && s.OnError != nil {
				s.OnError(err)
			}
			cancel()
		}
	}
}

// refresh reads every name's newest version and whether it is deleted.
func (s *ClickHouse) refresh(ctx context.Context) error {
	res, err := s.client.Query(ctx, "SELECT name, max(version), argMax(deleted, version) FROM "+s.table+" GROUP BY name")
	if err != nil {
		return fmt.Errorf("the state table: %w", err)
	}
	live := map[string]uint64{}
	for _, row := range res.Rows {
		if len(row) < 3 {
			continue
		}
		name := fmt.Sprint(row[0])
		if toUint(row[2]) != 0 {
			continue
		}
		live[name] = toUint(row[1])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// This engine's own writes since the poll began may be newer than
	// what the poll saw; keep the higher version.
	for name, v := range s.versions {
		if lv, ok := live[name]; ok && lv < v {
			live[name] = v
		}
	}
	for name, c := range s.cache {
		if v, ok := live[name]; !ok || v != c.version {
			delete(s.cache, name)
		}
	}
	s.versions = live
	s.absent = map[string]bool{}
	return nil
}

func toUint(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case int64:
		return uint64(x)
	case int:
		return uint64(x)
	case float64:
		return uint64(x)
	case string:
		n, _ := strconv.ParseUint(x, 10, 64) // best effort: a value that is not a number reads as 0
		return n
	}
	n, _ := strconv.ParseUint(fmt.Sprint(v), 10, 64) // best effort: as above
	return n
}

// current reads one name's newest row from the table.
func (s *ClickHouse) current(ctx context.Context, name string) (version uint64, deleted bool, data []byte, found bool, err error) {
	res, err := s.client.Query(ctx, "SELECT version, deleted, data FROM "+s.table+" WHERE name = '"+name+"' ORDER BY version DESC LIMIT 1")
	if err != nil {
		return 0, false, nil, false, fmt.Errorf("the state table: %w", err)
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 3 {
		return 0, false, nil, false, nil
	}
	row := res.Rows[0]
	return toUint(row[0]), toUint(row[1]) != 0, []byte(fmt.Sprint(row[2])), true, nil
}

func (s *ClickHouse) Read(name string) ([]byte, string, error) {
	if err := ValidName(name); err != nil {
		return nil, "", err
	}
	s.mu.Lock()
	v, known := s.versions[name]
	if known {
		if c, ok := s.cache[name]; ok && c.version == v {
			s.mu.Unlock()
			return c.data, strconv.FormatUint(v, 10), nil
		}
	} else if s.absent[name] {
		s.mu.Unlock()
		return nil, "", ErrNotFound
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cv, deleted, data, found, err := s.current(ctx, name)
	if err != nil {
		return nil, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !found || deleted {
		delete(s.versions, name)
		delete(s.cache, name)
		s.absent[name] = true
		return nil, "", ErrNotFound
	}
	if cur := s.versions[name]; cv >= cur {
		s.versions[name] = cv
		s.cache[name] = cached{version: cv, data: data}
	}
	return data, strconv.FormatUint(cv, 10), nil
}

func (s *ClickHouse) Stat(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	s.mu.Lock()
	v, ok := s.versions[name]
	s.mu.Unlock()
	if !ok {
		return Absent, nil
	}
	return strconv.FormatUint(v, 10), nil
}

func (s *ClickHouse) Write(name string, data []byte, expect string) (string, error) {
	return s.put(name, data, expect, false)
}

func (s *ClickHouse) Remove(name string) error {
	_, err := s.put(name, nil, Any, true)
	return err
}

// Settling times for a write that lost, and for one whose insert went
// unanswered (see the type's comment).
const (
	// awaitWinner is how long a write that lost waits for this replica
	// to show the write that won.
	awaitWinner = 3 * time.Second
	awaitStep   = 20 * time.Millisecond
	// unconditionalTries bounds the start-overs of a write without a
	// version (Any) or a removal that keeps losing.
	unconditionalTries = 50
	// resendTries is how many times an insert that went unanswered is
	// sent again, resendStep apart, each with resendTimeout to answer.
	resendTries   = 3
	resendStep    = 200 * time.Millisecond
	resendTimeout = 10 * time.Second
)

// head is the newest row of a name, as a write reads it.
type head struct {
	version uint64
	deleted bool
	found   bool
	lineage []string
}

// put writes a row: the document's new version, or its removal.
func (s *ClickHouse) put(name string, data []byte, expect string, deleted bool) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for try := 0; ; try++ {
		h, err := s.head(ctx, name)
		if err != nil {
			return "", err
		}
		cv := h.version
		cur := Absent
		if h.found && !h.deleted {
			cur = strconv.FormatUint(cv, 10)
		}
		if expect != Any && cur != expect {
			s.saw(name, cv, h.found, h.deleted)
			return "", fmt.Errorf("%s: %w", name, ErrConflict)
		}
		if deleted && cur == Absent {
			return "", nil // nothing to remove
		}
		v := uint64(time.Now().UnixNano())
		if v <= cv {
			v = cv + 1
		}
		del := 0
		if deleted {
			del = 1
		}
		over := h.replaces()
		mark := over + "=" + writeID()
		lineage := append([]string{mark}, h.lineage[:min(len(h.lineage), lineageLen-1)]...)
		row := map[string]any{"name": name, "version": v, "deleted": del, "data": string(data), "lineage": lineage}
		kept, err := s.commit(ctx, name, row, h, v, over, mark)
		if err != nil {
			return "", err
		}
		if kept {
			s.mu.Lock()
			delete(s.absent, name)
			if deleted {
				delete(s.versions, name)
				delete(s.cache, name)
				s.mu.Unlock()
				return "", nil
			}
			s.versions[name] = v
			s.cache[name] = cached{version: v, data: data}
			s.mu.Unlock()
			return strconv.FormatUint(v, 10), nil
		}
		// Another engine wrote on top of the same row first.
		s.awaitPast(ctx, name, cv, h.found)
		if expect != Any {
			return "", fmt.Errorf("%s: %w", name, ErrConflict)
		}
		if try >= unconditionalTries {
			return "", fmt.Errorf("%s: other engines kept writing it: %w", name, ErrConflict)
		}
	}
}

// head reads one name's newest row with its lineage.
func (s *ClickHouse) head(ctx context.Context, name string) (head, error) {
	res, err := s.client.Query(ctx, "SELECT version, deleted, lineage FROM "+s.table+" WHERE name = '"+name+"' ORDER BY version DESC LIMIT 1")
	if err != nil {
		return head{}, fmt.Errorf("the state table: %w", err)
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) < 3 {
		return head{}, nil
	}
	row := res.Rows[0]
	h := head{version: toUint(row[0]), deleted: toUint(row[1]) != 0, found: true}
	if marks, ok := row[2].([]any); ok {
		for _, m := range marks {
			h.lineage = append(h.lineage, fmt.Sprint(m))
		}
	}
	return h, nil
}

// replaces names the row a write on top of h replaces: "v<version>",
// "d<version>" for a removal, "none" for a name never written. The
// name and it are the write's deduplication token, so every row is
// replaced at most once, and it begins the write's mark.
func (h head) replaces() string {
	switch {
	case !h.found:
		return "none"
	case h.deleted:
		return "d" + strconv.FormatUint(h.version, 10)
	}
	return "v" + strconv.FormatUint(h.version, 10)
}

// writeID is a write's own random id, for its mark.
func writeID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // cannot fail: crypto/rand.Read never returns an error
	return hex.EncodeToString(b)
}

// commit inserts the row of a write on top of h and says whether it is
// the one that replaced h (false: another engine's write did). An
// insert whose answer did not arrive (a timeout, a cut connection,
// ClickHouse unsure of the outcome) may have been committed or not; it
// is sent again as it was, which ClickHouse commits at most once
// whichever arrives first, and the newest row then says whose mark
// follows h. A write whose outcome cannot be told is an error, never a
// conflict: the caller of a conflict makes its change again, and a
// change made twice is what #420 kept.
func (s *ClickHouse) commit(ctx context.Context, name string, row map[string]any, h head, v uint64, over, mark string) (bool, error) {
	rows := []map[string]any{row}
	settings := map[string]string{"async_insert": "0", "insert_deduplicate": "1", "insert_deduplication_token": name + "@" + over}
	ierr := s.client.InsertWith(ctx, s.table, rows, settings)
	for try := 0; ierr != nil && try < resendTries; try++ {
		time.Sleep(resendStep)
		rctx, cancel := context.WithTimeout(context.Background(), resendTimeout)
		ierr = s.client.InsertWith(rctx, s.table, rows, settings)
		cancel()
	}
	rctx, cancel := context.WithTimeout(context.Background(), resendTimeout)
	defer cancel()
	now, err := s.head(rctx, name)
	if err != nil {
		if ierr != nil {
			return false, fmt.Errorf("the state table: %w; whether the write was kept is not known", ierr)
		}
		return false, fmt.Errorf("%s: whether the write was kept is not known: %w", name, err)
	}
	for _, m := range now.lineage {
		if strings.HasPrefix(m, over+"=") {
			return m == mark, nil // the write that replaced h: this one, or another engine's
		}
	}
	if now.found == h.found && now.version == h.version {
		// Nothing on top of h here. An answered insert is in this
		// replica once committed, so it was dropped: another engine's
		// write replaced h, and this replica has not fetched it yet.
		if ierr != nil {
			return false, fmt.Errorf("the state table: %w", ierr)
		}
		return false, nil
	}
	// Rows on top of h, none naming what replaced it: more than
	// lineageLen writes since, or a row of an engine from before #420
	// on top. The row itself tells while no merge has dropped it.
	res, err := s.client.Query(rctx, "SELECT count() FROM "+s.table+" WHERE name = '"+name+"' AND version = "+strconv.FormatUint(v, 10)+" AND has(lineage, '"+mark+"')")
	if err == nil && len(res.Rows) == 1 && len(res.Rows[0]) == 1 && toUint(res.Rows[0][0]) > 0 {
		return true, nil
	}
	if ierr != nil {
		return false, fmt.Errorf("the state table: %w; whether the write was kept is not known", ierr)
	}
	return false, fmt.Errorf("%s: whether the write was kept is not known (newer writes on top of it); read it before changing it again", name)
}

// awaitPast waits, up to awaitWinner, until this replica holds a row of
// name newer than cv (any row when there was none), and records what it
// then holds, so the caller's next Read is of the write that won.
func (s *ClickHouse) awaitPast(ctx context.Context, name string, cv uint64, found bool) {
	deadline := time.Now().Add(awaitWinner)
	for {
		nv, del, _, nfound, err := s.current(ctx, name)
		if err == nil && nfound && (!found || nv > cv) {
			s.saw(name, nv, true, del)
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return
		}
		time.Sleep(awaitStep)
	}
}

// saw records what a write read from the table when it was not what
// this engine knew, and drops the cached bytes, so the next Read asks
// the table rather than answering what the last poll saw.
func (s *ClickHouse) saw(name string, v uint64, found, deleted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cache, name)
	if !found || deleted {
		delete(s.versions, name)
		return
	}
	delete(s.absent, name)
	if v > s.versions[name] {
		s.versions[name] = v
	}
}

func (s *ClickHouse) List(prefix string) ([]string, error) {
	// Fresh: the names are read from the table, not the last poll, so
	// a listing after another engine's write is complete.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.refresh(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range s.versions {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (s *ClickHouse) Close() error {
	select {
	case <-s.stop:
	default:
		close(s.stop)
		<-s.done
	}
	return nil
}
