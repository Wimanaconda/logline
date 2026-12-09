// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/support"
)

// threadSite implements the conversation's routes of the site contract
// for the engine: POST /cases/sync answers the cases it holds to their
// claims (a case without a claim stands for one sent with a license
// before 1.9.0, which a 1.8 engine reached with its license), POST
// /cases/{id}/replies appends an account reply. status refuses every request with Retry-After retry.
type threadSite struct {
	mu     sync.Mutex
	cases  []*support.Thread
	claims map[string]string
	next   int64
	poll   int
	status int
	retry  string
	syncs  int
	posts  []map[string]any // the reply requests
	last   map[string]any   // the last sync's body
}

func newThreadSite() *threadSite {
	return &threadSite{claims: map[string]string{}, next: 10, poll: 600}
}

func (s *threadSite) add(id, state string) *support.Thread {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := &support.Thread{ID: id, State: state, Subject: "Subject of " + id, URL: "https://logline.cloud/account/support/" + id, UpdatedAt: time.Now().UTC(), Replies: []support.Reply{}}
	s.cases = append(s.cases, t)
	return t
}

func (s *threadSite) reply(id, author, name, text string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.cases {
		if t.ID == id {
			r := support.Reply{ID: s.next, Author: author, Name: name, Text: text, At: time.Now().UTC().Truncate(time.Second)}
			s.next++
			t.Replies = append(t.Replies, r)
			t.UpdatedAt = r.At
			if author == support.AuthorStaff {
				t.State = support.StateAnswered
			}
			return r.ID
		}
	}
	panic("no case " + id)
}

func (s *threadSite) set(id, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.cases {
		if t.ID == id {
			t.State = state
		}
	}
}

func (s *threadSite) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.syncs, len(s.posts)
}

func (s *threadSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body := map[string]any{}
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &body)
	if s.status != 0 {
		if r.URL.Path == "/cases/sync" {
			s.syncs++
		}
		if s.retry != "" {
			w.Header().Set("Retry-After", s.retry)
		}
		w.WriteHeader(s.status)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "slow down"})
		return
	}
	licensed := body["license"] != nil && body["license"] != "" && body["host"] != nil
	switch {
	case r.Method == "POST" && r.URL.Path == "/cases":
		// Opening a case, with the upload and its confirmation, so a
		// send from the page lands as a case here.
		id := fmt.Sprintf("SC-N%03d", len(s.cases)+1)
		t := &support.Thread{ID: id, State: support.StateOpen, URL: "https://logline.cloud/account/support/" + id, UpdatedAt: time.Now().UTC(), Replies: []support.Reply{}}
		t.Subject, _ = body["subject"].(string)
		s.cases = append(s.cases, t)
		out := map[string]any{"id": id, "url": t.URL}
		if !licensed {
			s.claims[id] = "CLAIM" + id
			out["claim"] = s.claims[id]
		}
		if body["bundle_bytes"] != nil {
			out["upload"] = map[string]any{"url": "http://" + r.Host + "/upload/" + id, "method": "PUT"}
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/upload/"):
	case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/complete"):
		_ = json.NewEncoder(w).Encode(map[string]string{"id": strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/cases/"), "/complete")})
	case r.Method == "POST" && r.URL.Path == "/cases/sync":
		s.syncs++
		s.last = body
		out := []support.Thread{}
		claims := map[string]string{}
		if list, ok := body["claims"].([]any); ok {
			for _, c := range list {
				m := c.(map[string]any)
				claims[m["id"].(string)], _ = m["claim"].(string)
			}
		}
		for _, t := range s.cases {
			if code := s.claims[t.ID]; code != "" && claims[t.ID] == code || code == "" && licensed {
				out = append(out, *t)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cases": out, "poll_seconds": s.poll})
	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/cases/") && strings.HasSuffix(r.URL.Path, "/replies"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/cases/"), "/replies")
		s.posts = append(s.posts, body)
		for _, t := range s.cases {
			if t.ID != id {
				continue
			}
			if code := s.claims[id]; code != "" && body["claim"] != code || code == "" && !licensed {
				break
			}
			name, _ := body["name"].(string)
			rp := support.Reply{ID: s.next, Author: support.AuthorAccount, Name: name, Text: body["text"].(string), At: time.Now().UTC().Truncate(time.Second)}
			s.next++
			t.Replies = append(t.Replies, rp)
			t.State = support.StateWaiting
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"reply": rp, "state": t.State})
			return
		}
		w.WriteHeader(404)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "no such case"})
	default:
		w.WriteHeader(404)
	}
}

// atomicStore makes a store's compare-and-set atomic within the
// process, as the cluster's ClickHouse store is across engines; the
// file store checks the version and writes in two steps.
type atomicStore struct {
	state.Store
	mu sync.Mutex
}

func (a *atomicStore) Write(name string, data []byte, expect string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Store.Write(name, data, expect)
}

// threadsEnv is an engine with a state store and an inbox, its support
// server the fake site.
func threadsEnv(t *testing.T, configure ...func(*Config)) (*testEnv, *threadSite) {
	t.Helper()
	site := newThreadSite()
	svc := httptest.NewServer(site)
	t.Cleanup(svc.Close)
	env := newTest(t, countRows, func(c *Config) {
		st, err := state.OpenFiles(filepath.Join(c.Root, "state"))
		if err != nil {
			t.Fatal(err)
		}
		c.State, c.Inbox, c.SupportServer = st, inbox.Open(st), svc.URL+"/cases"
		for _, f := range configure {
			f(c)
		}
	})
	return env, site
}

func supportItems(t *testing.T, env *testEnv) []inbox.Item {
	t.Helper()
	all, err := env.server.cfg.Inbox.Items()
	if err != nil {
		t.Fatal(err)
	}
	var out []inbox.Item
	for _, it := range all {
		if it.Source == SourceSupport {
			out = append(out, it)
		}
	}
	return out
}

func supportNotices(t *testing.T, env *testEnv, account string) []inbox.Notification {
	t.Helper()
	list, _, err := env.server.cfg.Inbox.Notifications(account)
	if err != nil {
		t.Fatal(err)
	}
	var out []inbox.Notification
	for _, n := range list {
		if n.Kind == supportNoticeKind {
			out = append(out, n)
		}
	}
	return out
}

// TestSupportSyncLoop: nothing is asked while no case is open; the sent
// cases are asked about with their claims and nothing else; a new staff
// reply files exactly one item firing and one notice to the accounts
// that may answer; a sync without a new reply files nothing; further
// replies are firings of the same item; a closed case stops the asking;
// a follower does not ask; a 429 waits as long as the site said.
func TestSupportSyncLoop(t *testing.T) {
	env, site := threadsEnv(t)
	s := env.server
	ctx := context.Background()
	now := time.Now().UTC()

	// No case at all: no traffic.
	if err := s.supportTick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != 0 {
		t.Fatalf("%d syncs with no case open", n)
	}

	// Two cases sent, each with its claim code.
	site.add("SC-AAAA", support.StateOpen)
	site.add("SC-BBBB", support.StateOpen)
	site.claims["SC-AAAA"] = "CLAIMAAAAAAA"
	site.claims["SC-BBBB"] = "CLAIMCLAIM12"
	s.recordSent(sentCase{ID: "SC-AAAA", Claim: "CLAIMAAAAAAA", Subject: "Subject of SC-AAAA", At: now.Add(-time.Hour), Kind: "message"})
	s.recordSent(sentCase{ID: "SC-BBBB", Claim: "CLAIMCLAIM12", Subject: "Subject of SC-BBBB", At: now.Add(-time.Minute), Kind: "message"})
	if err := s.supportTick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != 1 {
		t.Fatalf("%d syncs with two cases open", n)
	}
	site.mu.Lock()
	body := site.last
	site.mu.Unlock()
	claims, _ := body["claims"].([]any)
	if _, has := body["license"]; has || body["host"] != nil || len(claims) != 2 || claims[0].(map[string]any)["claim"] != "CLAIMCLAIM12" || claims[1].(map[string]any)["claim"] != "CLAIMAAAAAAA" {
		t.Fatalf("sync body: %v", body)
	}
	d := s.readThreads()
	if len(d.Cases) != 2 || d.find("SC-AAAA") == nil || d.find("SC-BBBB") == nil || d.SyncedAt.IsZero() || d.PollSeconds != 600 {
		t.Fatalf("threads: %+v", d)
	}
	if len(supportItems(t, env)) != 0 {
		t.Fatal("an item was filed with no reply")
	}

	// Not due yet: nothing asked.
	if err := s.supportTick(ctx, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != 1 {
		t.Fatalf("asked before the interval: %d", n)
	}

	// A staff reply: one item, one firing, one notice to the admin (who
	// may answer), none to the viewer.
	long := strings.Repeat("word ", 100)
	site.reply("SC-AAAA", support.AuthorStaff, "Sam", "Can you send the doctor output? "+long)
	at := now.Add(11 * time.Minute)
	if err := s.supportTick(ctx, at); err != nil {
		t.Fatal(err)
	}
	items := supportItems(t, env)
	if len(items) != 1 {
		t.Fatalf("items: %+v", items)
	}
	it := items[0]
	if it.Rule != SupportReplyRule || it.Count != 1 || it.Severity != "info" || it.RuleTitle != "Reply from the Logline team" ||
		!strings.HasPrefix(it.Message, "SC-AAAA: Can you send the doctor output?") || !strings.HasSuffix(it.Message, "…") || len([]rune(it.Message)) != len("SC-AAAA: ")+replyExcerpt+1 {
		t.Fatalf("item: %+v", it)
	}
	if it.Entity["case"] != "SC-AAAA" || len(it.Rows) != 1 || it.Rows[0].Fields["from"] != "Sam" {
		t.Fatalf("item entity and row: %v %v", it.Entity, it.Rows)
	}
	notes := supportNotices(t, env, "admin")
	if len(notes) != 1 || notes[0].Item != it.ID || !strings.Contains(notes[0].Title, "SC-AAAA") || !strings.HasPrefix(notes[0].Text, "Sam: ") {
		t.Fatalf("notices: %+v", notes)
	}
	if n := supportNotices(t, env, "viewer"); len(n) != 0 {
		t.Fatalf("the viewer was told: %+v", n)
	}
	if d := s.readThreads(); d.find("SC-AAAA").State != support.StateAnswered || len(d.find("SC-AAAA").Replies) != 1 || d.find("SC-AAAA").Seen != d.find("SC-AAAA").Replies[0].ID {
		t.Fatalf("thread: %+v", d.find("SC-AAAA"))
	}

	// A sync with no new reply files nothing.
	at = at.Add(11 * time.Minute)
	if err := s.supportTick(ctx, at); err != nil {
		t.Fatal(err)
	}
	if items := supportItems(t, env); len(items) != 1 || items[0].Count != 1 {
		t.Fatalf("a sync without a reply filed: %+v", items)
	}
	if n := supportNotices(t, env, "admin"); len(n) != 1 {
		t.Fatalf("a sync without a reply told: %d", len(n))
	}

	// The deployment's own reply files nothing; two staff replies are
	// two firings of the same item and one notice.
	site.reply("SC-AAAA", support.AuthorAccount, "ops", "Attached.")
	site.reply("SC-AAAA", support.AuthorStaff, "Sam", "Thanks.")
	site.reply("SC-AAAA", support.AuthorStaff, "Ana", "Found it.")
	at = at.Add(11 * time.Minute)
	if err := s.supportTick(ctx, at); err != nil {
		t.Fatal(err)
	}
	if items := supportItems(t, env); len(items) != 1 || items[0].Count != 3 || items[0].Message != "SC-AAAA: Found it." {
		t.Fatalf("further replies: %+v", items)
	}
	if n := supportNotices(t, env, "admin"); len(n) != 2 || !strings.HasPrefix(n[0].Title, "2 replies") {
		t.Fatalf("further notices: %+v", n)
	}

	// A follower does not ask.
	lead := false
	s.cfg.Leader = func() bool { return lead }
	before, _ := site.counts()
	if err := s.supportTick(ctx, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != before {
		t.Fatal("a follower asked")
	}
	lead = true

	// Both cases closed: the last sync learns it, and then nothing is
	// asked.
	site.set("SC-AAAA", support.StateClosed)
	site.set("SC-BBBB", support.StateClosed)
	at = at.Add(11 * time.Minute)
	if err := s.supportTick(ctx, at); err != nil {
		t.Fatal(err)
	}
	before, _ = site.counts()
	if err := s.supportTick(ctx, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != before {
		t.Fatal("asked with every case closed")
	}
}

// TestSupportSyncThrottle: a 429 keeps the wait the site asked for; a
// sync someone asks for within a minute of the last is refused here.
func TestSupportSyncThrottle(t *testing.T) {
	env, site := threadsEnv(t)
	s := env.server
	ctx := context.Background()
	site.add("SC-CCCC", support.StateOpen)
	site.claims["SC-CCCC"] = "CLAIMCCCCCCC"
	s.recordSent(sentCase{ID: "SC-CCCC", Claim: "CLAIMCCCCCCC", At: time.Now().UTC(), Kind: "message"})

	site.mu.Lock()
	site.status, site.retry = 429, "300"
	site.mu.Unlock()
	if err := s.syncSupport(ctx, false); err == nil {
		t.Fatal("a 429 was not an error")
	}
	d := s.readThreads()
	if wait := time.Until(d.RetryAt); wait < 4*time.Minute || wait > 5*time.Minute || d.Error == "" {
		t.Fatalf("retry at %v (in %v), error %q", d.RetryAt, wait, d.Error)
	}
	site.mu.Lock()
	site.status, site.retry = 0, ""
	site.mu.Unlock()
	before, _ := site.counts()
	if err := s.supportTick(ctx, time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var th *errThrottled
	if err := s.syncSupport(ctx, true); !errors.As(err, &th) {
		t.Fatalf("a manual sync inside the wait: %v", err)
	}
	if n, _ := site.counts(); n != before {
		t.Fatal("asked inside the site's wait")
	}

	// The wait over: a manual sync goes, a second within the minute does
	// not.
	if err := s.updateThreads(func(d *threadsState) error { d.RetryAt, d.CheckedAt = time.Time{}, time.Time{}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.syncSupport(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := s.syncSupport(ctx, true); !errors.As(err, &th) || th.wait <= 0 || th.wait > time.Minute {
		t.Fatalf("a second manual sync: %v", err)
	}
	if n, _ := site.counts(); n != before+1 {
		t.Fatalf("syncs: %d, want %d", n, before+1)
	}
	if d := s.readThreads(); d.Error != "" || !d.RetryAt.IsZero() {
		t.Fatalf("after a good sync: %+v", d)
	}
}

// TestSupportSyncCluster: two engines on one state store sync at once
// after a staff reply; the reply is filed once.
func TestSupportSyncCluster(t *testing.T) {
	env, site := threadsEnv(t, func(c *Config) { c.State = &atomicStore{Store: c.State} })
	other := New(env.server.cfg)
	t.Cleanup(other.Close)
	site.add("SC-DDDD", support.StateOpen)
	site.claims["SC-DDDD"] = "CLAIMDDDDDDD"
	env.server.recordSent(sentCase{ID: "SC-DDDD", Claim: "CLAIMDDDDDDD", At: time.Now().UTC(), Kind: "message"})
	if err := env.server.syncSupport(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	site.reply("SC-DDDD", support.AuthorStaff, "Sam", "Hello from staff.")
	var wg sync.WaitGroup
	for _, s := range []*Server{env.server, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.syncSupport(context.Background(), false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if items := supportItems(t, env); len(items) != 1 || items[0].Count != 1 {
		t.Fatalf("items: %+v", items)
	}
	if n := supportNotices(t, env, "admin"); len(n) != 1 {
		t.Fatalf("notices: %d", len(n))
	}
}

// TestSupportConversationAPI: the cases carry their threads; a reply
// goes to the site under the account's name with the case's claim and
// nothing else, is kept and audited without its text; a case this host
// did not send is 404 before the site, and one it sent with a license
// before 1.9.0 (no claim code) is a 409 that says to answer it on
// logline.cloud; the site's refusals come
// through; Check for replies syncs at most once a minute; a viewer gets
// 403.
func TestSupportConversationAPI(t *testing.T) {
	env, site := threadsEnv(t)
	s := env.server
	viewer := env.login(t, "viewer", testPassword)
	for _, c := range []struct{ method, path string }{{"POST", "/api/support/cases/SC-EEEE/reply"}, {"POST", "/api/support/sync"}} {
		if code, _ := call2(t, viewer, env.srv, c.method, c.path, `{"text":"hi"}`); code != 403 {
			t.Errorf("a viewer on %s %s: %d", c.method, c.path, code)
		}
	}

	// Two cases sent with claim codes, staff answered the first; and one
	// sent with a license before 1.9.0, which has no claim code.
	site.add("SC-EEEE", support.StateOpen)
	site.add("SC-FFFF", support.StateOpen)
	site.add("SC-OLD1", support.StateOpen)
	site.claims["SC-EEEE"] = "CLAIMEEEEEEE"
	site.claims["SC-FFFF"] = "CLAIMFFFFFFF"
	s.recordSent(sentCase{ID: "SC-OLD1", Subject: "Subject of SC-OLD1", At: time.Now().UTC().Add(-2 * time.Hour), Kind: "message"})
	s.recordSent(sentCase{ID: "SC-EEEE", Claim: "CLAIMEEEEEEE", Subject: "Subject of SC-EEEE", At: time.Now().UTC().Add(-time.Hour), Kind: "message"})
	s.recordSent(sentCase{ID: "SC-FFFF", Claim: "CLAIMFFFFFFF", Subject: "Subject of SC-FFFF", At: time.Now().UTC(), Kind: "message"})
	site.reply("SC-EEEE", support.AuthorStaff, "Sam", "Which version?")

	// Check for replies: the cases come back with their threads.
	code, body := call(t, env.admin, env.srv, "POST", "/api/support/sync", `{}`)
	if code != 200 {
		t.Fatalf("sync: %d %v", code, body)
	}
	cases := body["cases"].([]any)
	byID := map[string]map[string]any{}
	for _, c := range cases {
		m := c.(map[string]any)
		byID[m["id"].(string)] = m
	}
	e := byID["SC-EEEE"]
	if e == nil || e["state"] != "answered" || len(e["replies"].([]any)) != 1 || e["replies"].([]any)[0].(map[string]any)["name"] != "Sam" || e["updated_at"] == nil {
		t.Fatalf("SC-EEEE: %v", e)
	}
	if f := byID["SC-FFFF"]; f == nil || f["state"] != "open" || len(f["replies"].([]any)) != 0 || f["claim"] != "CLAIMFFFFFFF" {
		t.Fatalf("SC-FFFF: %v", f)
	}
	conv := body["conversation"].(map[string]any)
	if conv["synced_at"] == nil || conv["poll_seconds"].(float64) != 600 {
		t.Fatalf("conversation: %v", conv)
	}
	if ev := auditLines(t, env.dir, "support.sync"); len(ev) != 1 || ev[0].Actor != "admin" || !ev[0].OK {
		t.Fatalf("sync audit: %+v", ev)
	}
	if items := supportItems(t, env); len(items) != 1 {
		t.Fatalf("items after the check: %+v", items)
	}
	// Again within the minute: 429 with a wait, nothing asked.
	before, _ := site.counts()
	res := post(t, env.admin, env.srv.URL+"/api/support/sync", `{}`)
	if res.StatusCode != 429 || res.Header.Get("Retry-After") == "" {
		t.Fatalf("a second check: %d %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if n, _ := site.counts(); n != before {
		t.Fatal("the second check reached the site")
	}

	// A reply: to the site with the claim and the account's name.
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/cases/SC-EEEE/reply", `{"text":"  1.7.0, on two hosts.  "}`)
	if code != 201 || body["state"] != "waiting" || body["reply"].(map[string]any)["text"] != "1.7.0, on two hosts." {
		t.Fatalf("reply: %d %v", code, body)
	}
	site.mu.Lock()
	sent := site.posts[len(site.posts)-1]
	site.mu.Unlock()
	if sent["name"] != "admin" || sent["claim"] != "CLAIMEEEEEEE" || sent["license"] != nil || sent["host"] != nil {
		t.Fatalf("reply body: %v", sent)
	}
	d := s.readThreads()
	if th := d.find("SC-EEEE"); th == nil || th.State != "waiting" || len(th.Replies) != 2 || th.Replies[1].Author != "account" {
		t.Fatalf("the kept thread: %+v", th)
	}
	ev := auditLines(t, env.dir, "support.reply")
	if len(ev) != 1 || ev[0].Target != "SC-EEEE" || ev[0].Details["chars"] != float64(len("1.7.0, on two hosts.")) || !ev[0].OK {
		t.Fatalf("reply audit: %+v", ev)
	}
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), "two hosts") {
		t.Fatal("the audit line has the reply's text")
	}
	// The other case answers with its own claim.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/support/cases/SC-FFFF/reply", `{"text":"Any news?"}`); code != 201 {
		t.Fatalf("claim reply: %d %v", code, body)
	}
	site.mu.Lock()
	sent = site.posts[len(site.posts)-1]
	site.mu.Unlock()
	if sent["claim"] != "CLAIMFFFFFFF" || sent["license"] != nil {
		t.Fatalf("claim reply body: %v", sent)
	}

	// Refused here: an empty text, a case this host did not send.
	_, posts := site.counts()
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/support/cases/SC-EEEE/reply", `{"text":"   "}`); code != 400 {
		t.Fatalf("an empty reply: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/support/cases/SC-ZZZZ/reply", `{"text":"hello"}`); code != 404 {
		t.Fatalf("a stranger's case: %d", code)
	}
	if _, n := site.counts(); n != posts {
		t.Fatal("a refused reply reached the site")
	}
	// The site's refusals: a 404 is a 404, a 429 keeps its wait.
	site.mu.Lock()
	site.claims["SC-FFFF"] = "SOMEONEELSES"
	site.mu.Unlock()
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/support/cases/SC-FFFF/reply", `{"text":"hello"}`); code != 404 {
		t.Fatalf("the site's 404: %d", code)
	}
	site.mu.Lock()
	site.status, site.retry = 429, "30"
	site.mu.Unlock()
	res = post(t, env.admin, env.srv.URL+"/api/support/cases/SC-EEEE/reply", `{"text":"hello"}`)
	if res.StatusCode != 429 || res.Header.Get("Retry-After") != "30" {
		t.Fatalf("the site's 429: %d %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if ev := auditLines(t, env.dir, "support.reply"); len(ev) != 5 || ev[4].OK {
		t.Fatalf("audit lines of the replies: %d", len(ev))
	}
	// The case sent with a license before 1.9.0: answered on the site.
	_, posts = site.counts()
	if code, body := call(t, env.admin, env.srv, "POST", "/api/support/cases/SC-OLD1/reply", `{"text":"hello"}`); code != 409 || body["error"] != noClaimAnswer || !strings.Contains(noClaimAnswer, "logline.cloud") {
		t.Fatalf("a case without a claim: %d %v", code, body)
	}
	if _, n := site.counts(); n != posts {
		t.Fatal("a reply without a claim reached the site")
	}

	// A send asks for the threads right after, so the new case has its
	// conversation before the next timed sync.
	site.mu.Lock()
	site.status, site.retry = 0, ""
	site.mu.Unlock()
	if err := s.updateThreads(func(d *threadsState) error { d.RetryAt = time.Time{}; return nil }); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/support/send", `{"kind":"message","subject":"New one","text":"Hello."}`)
	if code != 200 {
		t.Fatalf("send: %d %v", code, body)
	}
	newID := body["id"].(string)
	deadline := time.Now().Add(5 * time.Second)
	for d := s.readThreads(); d.find(newID) == nil; d = s.readThreads() {
		if time.Now().After(deadline) {
			t.Fatalf("no thread for %s after the send: %+v", newID, d)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSupportSyncNothingToAsk: a host that sent no case with a claim
// code has nothing to ask with: 409, and the site hears nothing.
func TestSupportSyncNothingToAsk(t *testing.T) {
	env, site := threadsEnv(t)
	env.server.recordSent(sentCase{ID: "SC-OLD2", At: time.Now().UTC(), Kind: "message"}) // sent with a license before 1.9.0
	if code, body := call(t, env.admin, env.srv, "POST", "/api/support/sync", `{}`); code != 409 || !strings.Contains(body["error"].(string), "no case with a claim code") {
		t.Fatalf("sync: %d %v", code, body)
	}
	if n, _ := site.counts(); n != 0 {
		t.Fatal("the site was asked")
	}
	if err := env.server.supportTick(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != 0 {
		t.Fatal("the timed sync asked")
	}
}

func post(t *testing.T, c *http.Client, url, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res
}

// TestSupportThreadsKept: a sent case the sync never returns is asked
// about once, not at every interval; trimming keeps every case this
// host sent.
func TestSupportThreadsKept(t *testing.T) {
	env, site := threadsEnv(t)
	s := env.server
	ctx := context.Background()
	s.recordSent(sentCase{ID: "SC-GGGG", Claim: "CLAIMGGGGGGG", Subject: "Elsewhere", At: time.Now().UTC(), Kind: "message"})
	now := time.Now().UTC()
	if err := s.supportTick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != 1 {
		t.Fatalf("syncs for the sent case: %d", n)
	}
	if err := s.supportTick(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, _ := site.counts(); n != 1 {
		t.Fatalf("the case the site does not return is asked about again: %d syncs", n)
	}

	d := threadsState{}
	sent := map[string]bool{"SC-OLD1": true}
	d.Cases = append(d.Cases, caseThread{ID: "SC-OLD1", State: support.StateClosed, UpdatedAt: now.Add(-1000 * time.Hour)})
	for i := range keepThreads + 20 {
		d.Cases = append(d.Cases, caseThread{ID: fmt.Sprintf("SC-%04d", i), State: support.StateClosed, UpdatedAt: now.Add(-time.Duration(i) * time.Hour)})
	}
	d.Cases = append(d.Cases, caseThread{ID: "SC-OPEN", State: support.StateOpen, UpdatedAt: now.Add(-2000 * time.Hour)})
	trimThreads(&d, sent)
	if len(d.Cases) != keepThreads || d.find("SC-OLD1") == nil || d.find("SC-OPEN") == nil || d.find("SC-0000") == nil || d.find(fmt.Sprintf("SC-%04d", keepThreads+19)) != nil {
		t.Fatalf("trimmed to %d cases; sent kept %v, open kept %v", len(d.Cases), d.find("SC-OLD1") != nil, d.find("SC-OPEN") != nil)
	}
	for i := 1; i < len(d.Cases); i++ {
		if d.Cases[i].UpdatedAt.After(d.Cases[i-1].UpdatedAt) {
			t.Fatal("the kept cases are not newest first")
		}
	}
}
