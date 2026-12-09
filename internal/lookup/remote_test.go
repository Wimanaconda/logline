// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/secrets"
)

func TestSafeAddr(t *testing.T) {
	for addr, ok := range map[string]bool{
		"8.8.8.8": true, "10.1.2.3": true, "192.168.1.5": true, "127.0.0.1": false, "::1": false,
		"169.254.169.254": false, "fe80::1": false, "0.0.0.0": false, "224.0.0.1": false, "::ffff:127.0.0.1": false,
	} {
		if got := SafeAddr(netip.MustParseAddr(addr)); got != ok {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestCheckSource(t *testing.T) {
	for _, bad := range []Source{
		{URL: "ftp://x/y"}, {URL: "https://"}, {URL: "https://u:p@x/y"}, {URL: "https://x", Format: "xml"},
		{URL: "https://x", Every: 60}, {URL: "https://x", Every: 30 * 86400}, {URL: "https://x", Header: "Bad Header"},
		{URL: "https://x", Value: "v"}, {URL: "https://x", Header: "Host", Value: "v"},
	} {
		src := bad
		if err := checkSource(&src); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	ok := Source{URL: " https://feeds.example/threats.csv ", Every: 3600, Header: "Authorization", Value: "Bearer x"}
	if err := checkSource(&ok); err != nil || ok.URL != "https://feeds.example/threats.csv" {
		t.Errorf("good source: %+v %v", ok, err)
	}
}

func TestFetch(t *testing.T) {
	var body atomic.Value
	body.Store("ip,list\n203.0.113.9,bad\n")
	var auth atomic.Value
	auth.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		b := body.Load().(string)
		switch {
		case b == "fail":
			http.Error(w, "down", http.StatusServiceUnavailable)
		case strings.HasPrefix(b, "{"):
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(strings.TrimPrefix(b, "{")))
		default:
			w.Write([]byte(b))
		}
	}))
	defer srv.Close()
	key := secrets.Key(make([]byte, 32))
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.Key = key
	f := &Fetcher{Store: st, Allow: func(netip.Addr) bool { return true }}
	ctx := context.Background()

	// The default rule refuses loopback.
	src, err := st.PrepareSource("threats", Source{URL: srv.URL}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := (&Fetcher{Store: st}).Create(ctx, "threats", "", src, "pat"); err == nil || !strings.Contains(err.Error(), "not fetched from 127.0.0.1") {
		t.Errorf("loopback fetched: %v", err)
	}
	if _, err := st.Get("threats"); err == nil {
		t.Error("a failed first fetch left a lookup")
	}

	src, err = st.PrepareSource("threats", Source{URL: srv.URL, Every: 3600, Header: "Authorization", Value: "Bearer s3cret"}, false)
	if err != nil || !secrets.IsSealed(src.Value) {
		t.Fatalf("prepared: %+v %v", src, err)
	}
	m, tab, err := f.Create(ctx, "threats", "bad addresses", src, "pat")
	if err != nil || m.Kind != KindURL || m.Rows != 1 || len(tab.Rows) != 1 || m.Source.LastRows != 1 || m.Source.LastError != "" {
		t.Fatalf("create: %+v %v", m, err)
	}
	if auth.Load() != "Bearer s3cret" {
		t.Errorf("header sent: %q", auth.Load())
	}
	if pub := m.Public(); pub.Source.Value != "" || !pub.Source.ValueSet {
		t.Errorf("public: %+v", pub.Source)
	}
	// JSON told by the content type.
	body.Store(`{[{"ip":"198.51.100.77","list":"bad"},{"ip":"45.33.32.156","list":"scan"}]`)
	if m, _, err = f.Fetch(ctx, "threats", "schedule"); err != nil || m.Rows != 2 || m.Source.LastRows != 2 {
		t.Fatalf("json fetch: %+v %v", m, err)
	}
	// A failed fetch keeps the contents and says why.
	body.Store("fail")
	m, _, err = f.Fetch(ctx, "threats", "schedule")
	if err == nil || m.Rows != 2 || !strings.Contains(m.Source.LastError, "503") || m.Source.LastOK.IsZero() {
		t.Errorf("failed fetch: %+v %v", m, err)
	}
	// Changing the source with no value keeps the sealed one.
	again, err := st.PrepareSource("threats", Source{URL: srv.URL, Every: 7200, Header: "Authorization"}, true)
	if err != nil || again.Value != src.Value || again.LastError == "" {
		t.Errorf("kept value: %+v %v", again, err)
	}
	// Due: fetched a moment ago, due an hour on; a manual one never.
	if due, _ := st.Due(time.Now()); len(due) != 0 {
		t.Errorf("due now: %v", due)
	}
	if due, _ := st.Due(time.Now().Add(2 * time.Hour)); len(due) != 1 {
		t.Errorf("due later: %v", due)
	}
	// Another kind is not turned into a URL lookup.
	if _, err := st.Put(&Table{Name: "plain", Fields: []string{"a"}}, "", "pat"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PrepareSource("plain", Source{URL: srv.URL}, false); err == nil {
		t.Error("a CSV lookup became a URL one")
	}
}
