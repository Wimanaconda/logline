// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeThreads implements the conversation's two routes: POST
// /cases/sync answers the threads of the cases whose claim codes it is
// given, and POST
// /cases/{id}/replies appends a reply. A set status refuses either.
type fakeThreads struct {
	mu     sync.Mutex
	status int
	retry  string
	bodies []map[string]any
	paths  []string
	cases  map[string]*Thread
	claims map[string]string // case id -> claim code
	next   int64
}

func newFakeThreads() *fakeThreads {
	at := time.Date(2026, 12, 3, 9, 59, 0, 0, time.UTC)
	return &fakeThreads{
		cases: map[string]*Thread{
			"SC-LIC1": {ID: "SC-LIC1", State: StateAnswered, Subject: "Search is slow", URL: "https://logline.cloud/account/support/SC-LIC1", UpdatedAt: at,
				Replies: []Reply{{ID: 123, Author: AuthorStaff, Name: "Sam", Text: "Can you send the doctor output?", At: at}}},
			"SC-CLM1": {ID: "SC-CLM1", State: StateOpen, Subject: "No license yet", URL: "https://logline.cloud/account/support/SC-CLM1", UpdatedAt: at, Replies: []Reply{}},
		},
		claims: map[string]string{"SC-LIC1": "MNPQRSTUVWXY", "SC-CLM1": "ABCDEFGHJKLM"},
		next:   124,
	}
}

func (f *fakeThreads) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.bodies = append(f.bodies, body)
	f.paths = append(f.paths, r.URL.Path)
	if f.status != 0 {
		if f.retry != "" {
			w.Header().Set("Retry-After", f.retry)
		}
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": http.StatusText(f.status)})
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/cases/sync":
		out := []Thread{}
		claims, _ := body["claims"].([]any)
		for _, c := range claims {
			m := c.(map[string]any)
			if id, _ := m["id"].(string); f.claims[id] != "" && f.claims[id] == m["claim"] {
				out = append(out, *f.cases[id])
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cases": out, "poll_seconds": 30})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/replies"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/cases/"), "/replies")
		c := f.cases[id]
		if c == nil || f.claims[id] == "" || body["claim"] != f.claims[id] {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "no such case"})
			return
		}
		name, _ := body["name"].(string)
		rp := Reply{ID: f.next, Author: AuthorAccount, Name: name, Text: body["text"].(string), At: time.Now().UTC()}
		f.next++
		c.Replies = append(c.Replies, rp)
		c.State = StateWaiting
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"reply": rp, "state": c.State})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeThreads) last() (string, map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) == 0 {
		return "", nil
	}
	return f.paths[len(f.paths)-1], f.bodies[len(f.bodies)-1]
}

// TestSync: the claim codes bring the cases they name, and nothing else
// is sent (no license, no host, since 1.9.0); nothing is sent without a
// claim; the claims are capped; the interval has a floor.
func TestSync(t *testing.T) {
	fake := newFakeThreads()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	s := Sender{URL: srv.URL + "/cases", HTTP: srv.Client(), Version: "test"}
	ctx := context.Background()

	if _, err := s.Sync(ctx, nil); !errors.Is(err, ErrNoOpener) {
		t.Fatalf("no claims: %v", err)
	}
	if path, _ := fake.last(); path != "" {
		t.Fatal("a sync with nothing to prove went out")
	}

	ans, err := s.Sync(ctx, []Claim{{ID: "SC-LIC1", Claim: "MNPQRSTUVWXY"}, {ID: "SC-CLM1", Claim: "ABCDEFGHJKLM"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Cases) != 2 || ans.Cases[0].ID != "SC-LIC1" || ans.Cases[1].ID != "SC-CLM1" {
		t.Fatalf("cases: %+v", ans.Cases)
	}
	r := ans.Cases[0].Replies
	if len(r) != 1 || r[0].ID != 123 || r[0].Author != AuthorStaff || r[0].Name != "Sam" || r[0].At.IsZero() {
		t.Fatalf("replies: %+v", r)
	}
	if ans.PollSeconds != 30 || ans.Poll() != MinPoll {
		t.Fatalf("poll: %d, %v", ans.PollSeconds, ans.Poll())
	}
	if (SyncAnswer{}).Poll() != DefaultPoll || (SyncAnswer{PollSeconds: 900}).Poll() != 15*time.Minute {
		t.Fatal("the default or a long interval is wrong")
	}
	path, body := fake.last()
	if path != "/cases/sync" || len(body) != 1 || body["claims"] == nil {
		t.Fatalf("request: %s %v", path, body)
	}

	// A wrong claim learns nothing.
	ans, err = s.Sync(ctx, []Claim{{ID: "SC-CLM1", Claim: "ABCDEFGHJKLM"}, {ID: "SC-LIC1", Claim: "WRONGWRONGWR"}})
	if err != nil || len(ans.Cases) != 1 || ans.Cases[0].ID != "SC-CLM1" {
		t.Fatalf("a wrong claim: %v %+v", err, ans.Cases)
	}

	// At most MaxClaims claims go out.
	many := make([]Claim, MaxClaims+7)
	for i := range many {
		many[i] = Claim{ID: "SC-X", Claim: "C"}
	}
	if _, err := s.Sync(ctx, many); err != nil {
		t.Fatal(err)
	}
	if _, body := fake.last(); len(body["claims"].([]any)) != MaxClaims {
		t.Fatalf("claims sent: %d", len(body["claims"].([]any)))
	}
}

// TestReply: a reply goes with the name and the claim, and nothing else,
// comes back with its id and the state; a case the claim does not open
// is 404; an empty or long text, or no claim, is refused before anything
// is sent.
func TestReply(t *testing.T) {
	fake := newFakeThreads()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	s := Sender{URL: srv.URL + "/cases", HTTP: srv.Client(), Version: "test"}
	ctx := context.Background()

	ans, err := s.Reply(ctx, "SC-LIC1", "  Here is the output.  ", "ops", Opener{Claim: "MNPQRSTUVWXY"})
	if err != nil {
		t.Fatal(err)
	}
	if ans.Reply.ID != 124 || ans.Reply.Author != AuthorAccount || ans.Reply.Text != "Here is the output." || ans.State != StateWaiting {
		t.Fatalf("answer: %+v", ans)
	}
	path, body := fake.last()
	if path != "/cases/SC-LIC1/replies" || body["name"] != "ops" || body["claim"] != "MNPQRSTUVWXY" || len(body) != 3 {
		t.Fatalf("request: %s %v", path, body)
	}
	if _, err := s.Reply(ctx, "SC-CLM1", "Thanks.", strings.Repeat("n", 100), Opener{Claim: "ABCDEFGHJKLM"}); err != nil {
		t.Fatal(err)
	}
	if _, body := fake.last(); body["claim"] != "ABCDEFGHJKLM" || len(body["name"].(string)) != MaxReplyName {
		t.Fatalf("claim reply: %v", body)
	}

	// Another case's claim: 404, said as the service's refusal.
	_, err = s.Reply(ctx, "SC-CLM1", "hello", "", Opener{Claim: "MNPQRSTUVWXY"})
	var se *ServerError
	if !errors.As(err, &se) || se.Status != http.StatusNotFound {
		t.Fatalf("a stranger's case: %v", err)
	}

	n := len(fake.bodies)
	if _, err := s.Reply(ctx, "SC-LIC1", "   ", "", Opener{Claim: "MNPQRSTUVWXY"}); err == nil {
		t.Fatal("an empty reply was taken")
	}
	if _, err := s.Reply(ctx, "SC-LIC1", strings.Repeat("x", MaxReplyText+1), "", Opener{Claim: "MNPQRSTUVWXY"}); err == nil {
		t.Fatal("a long reply was taken")
	}
	if _, err := s.Reply(ctx, "SC-LIC1", "hi", "", Opener{}); !errors.Is(err, ErrNoOpener) {
		t.Fatalf("no opener: %v", err)
	}
	if _, err := s.Reply(ctx, "../x", "hi", "", Opener{Claim: "C"}); err == nil {
		t.Fatal("a path in the case id was taken")
	}
	if len(fake.bodies) != n {
		t.Fatal("a refused reply reached the service")
	}
}

// TestSyncThrottled: a 429 is a *ServerError with the wait the service
// asked for, in seconds or as a date.
func TestSyncThrottled(t *testing.T) {
	fake := newFakeThreads()
	fake.status, fake.retry = http.StatusTooManyRequests, "120"
	srv := httptest.NewServer(fake)
	defer srv.Close()
	s := Sender{URL: srv.URL + "/cases", HTTP: srv.Client(), Version: "test"}
	claims := []Claim{{ID: "SC-LIC1", Claim: "MNPQRSTUVWXY"}}
	_, err := s.Sync(context.Background(), claims)
	var se *ServerError
	if !errors.As(err, &se) || se.Status != http.StatusTooManyRequests || se.RetryAfter != 2*time.Minute {
		t.Fatalf("429: %v", err)
	}
	_, err = s.Reply(context.Background(), "SC-LIC1", "hi", "", Opener{Claim: "MNPQRSTUVWXY"})
	if !errors.As(err, &se) || se.RetryAfter != 2*time.Minute {
		t.Fatalf("429 on a reply: %v", err)
	}
	if d := retryAfter(time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)); d < 59*time.Minute || d > time.Hour {
		t.Fatalf("a date: %v", d)
	}
	if retryAfter("soon") != 0 || retryAfter("-5") != 0 || retryAfter("") != 0 {
		t.Fatal("an unreadable Retry-After is not 0")
	}
	fake.status, fake.retry = http.StatusBadRequest, ""
	if _, err := s.Sync(context.Background(), claims); !errors.As(err, &se) || se.Status != 400 || se.RetryAfter != 0 {
		t.Fatalf("400: %v", err)
	}
}
