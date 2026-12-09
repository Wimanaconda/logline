// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
)

// TestTokenIndexes: a token narrowed to some of its owner's indexes reads
// those and no more, following the owner's access as it changes.
func TestTokenIndexes(t *testing.T) {
	// ClickHouse knows three indexes; the data sources page shows each
	// caller the ones it may read, and every search's SQL is kept to
	// check its index condition.
	var mu sync.Mutex
	var searches []string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		sql := string(q)
		if strings.Contains(sql, "query_id") || strings.Contains(r.URL.RawQuery, "query_id") {
			mu.Lock()
			searches = append(searches, sql)
			mu.Unlock()
		}
		switch {
		case strings.Contains(sql, "version()"):
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
		case strings.Contains(sql, "`sourcetype`"):
			io.WriteString(w, "[\"index\",\"sourcetype\",\"c\",\"last\"]\n[\"String\",\"String\",\"UInt64\",\"DateTime64(3, 'UTC')\"]\n"+
				"[\"web\",\"nginx:access\",\"900\",\"2026-11-07 12:00:05.000\"]\n[\"app\",\"app:json\",\"100\",\"2026-11-07 12:00:09.000\"]\n[\"os\",\"syslog\",\"40\",\"2026-11-07 11:59:00.000\"]\n")
		case strings.Contains(sql, "`host`"):
			io.WriteString(w, "[\"index\",\"host\",\"c\"]\n[\"String\",\"String\",\"UInt64\"]\n[\"web\",\"web-01\",\"900\"]\n[\"app\",\"app-01\",\"100\"]\n[\"os\",\"os-01\",\"40\"]\n")
		case strings.Contains(sql, "`source`"):
			io.WriteString(w, "[\"index\",\"source\",\"c\"]\n[\"String\",\"String\",\"UInt64\"]\n[\"web\",\"tcp:5140\",\"900\"]\n[\"app\",\"hec\",\"100\"]\n[\"os\",\"journald\",\"40\"]\n")
		case strings.Contains(sql, "intDiv"):
			io.WriteString(w, "[\"index\",\"b\",\"c\"]\n[\"String\",\"Int64\",\"UInt64\"]\n[\"web\",\"23\",\"900\"]\n[\"app\",\"23\",\"100\"]\n[\"os\",\"23\",\"40\"]\n")
		default:
			io.WriteString(w, "[\"c\"]\n[\"UInt64\"]\n[\"0\"]\n")
		}
	})
	if _, err := env.auth.CreateUser("dana", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"indexes":["web","app"]}`); code != 200 {
		t.Fatalf("dana's indexes: %d %v", code, body)
	}
	dana := env.login(t, "dana", testPassword)
	// Beyond her own is refused; within it the token carries the list.
	if code, body := call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"wide","indexes":["os"]}`); code != 400 || !strings.Contains(body["error"].(string), "within the account's own (app, web)") {
		t.Errorf("beyond her own: %d %v", code, body)
	}
	code, body := call(t, dana, env.srv, "POST", "/api/tokens", `{"name":"ci","scope":"full","indexes":["app"]}`)
	if code != 201 || fmt.Sprint(body["token"].(map[string]any)["indexes"]) != "[app]" {
		t.Fatalf("create: %d %v", code, body)
	}
	secret := body["secret"].(string)
	bearer := func(method, path, payload string) (int, map[string]any) {
		req, _ := http.NewRequest(method, env.srv.URL+path, strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	// The token's access is hers cut down to app; the data sources follow.
	code, body = bearer("GET", "/api/auth/me", "")
	if code != 200 || fmt.Sprint(body["access"].(map[string]any)["indexes"]) != "[app]" || fmt.Sprint(body["token"].(map[string]any)["indexes"]) != "[app]" {
		t.Errorf("me: %d %v", code, body)
	}
	code, body = bearer("GET", "/api/datasources", "")
	if code != 200 || fmt.Sprint(sourceNames(body)) != "[app]" {
		t.Errorf("datasources: %d %v", code, body)
	}
	// A search through the token is bound to app in its SQL, as a request
	// and as a job (which resolves the owner's access when it runs).
	lastSearch := func() string {
		mu.Lock()
		defer mu.Unlock()
		if len(searches) == 0 {
			return ""
		}
		return searches[len(searches)-1]
	}
	if code, _ := bearer("POST", "/api/search", `{"query":"index=* | stats count"}`); code != 200 {
		t.Errorf("token search: %d", code)
	}
	if sql := lastSearch(); !strings.Contains(sql, "`index` = 'app'") || strings.Contains(sql, "'web'") {
		t.Errorf("token search SQL: %s", sql)
	}
	if code, body := bearer("POST", "/api/v1/jobs", `{"query":"index=* | stats count","wait_s":5}`); code != 200 && code != 202 {
		t.Errorf("token job: %d %v", code, body)
	}
	if sql := lastSearch(); !strings.Contains(sql, "`index` = 'app'") || strings.Contains(sql, "'web'") {
		t.Errorf("token job SQL: %s", sql)
	}
	if code, _ := call(t, dana, env.srv, "POST", "/api/search", `{"query":"index=* | stats count"}`); code != 200 {
		t.Errorf("session search: %d", code)
	}
	if sql := lastSearch(); !strings.Contains(sql, "`index` IN ('app', 'web')") {
		t.Errorf("session search SQL: %s", sql)
	}
	// Her session is unchanged, and the listing shows the token's indexes.
	if code, body := call(t, dana, env.srv, "GET", "/api/auth/me", ""); code != 200 || fmt.Sprint(body["access"].(map[string]any)["indexes"]) != "[app web]" {
		t.Errorf("session me: %d %v", code, body)
	}
	if code, body := call(t, dana, env.srv, "GET", "/api/tokens", ""); code != 200 || fmt.Sprint(body["tokens"].([]any)[0].(map[string]any)["indexes"]) != "[app]" {
		t.Errorf("list: %d %v", code, body)
	}
	// The owner loses app: the token reads nothing, and says so.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"indexes":["web"]}`); code != 200 {
		t.Fatalf("narrow dana: %d %v", code, body)
	}
	code, body = bearer("GET", "/api/auth/me", "")
	if code != 200 || fmt.Sprint(body["access"].(map[string]any)["indexes"]) != "[]" {
		t.Errorf("me after: %d %v", code, body["access"])
	}
	code, body = bearer("GET", "/api/datasources", "")
	if code != 200 || len(sourceNames(body)) != 0 {
		t.Errorf("datasources after: %d %v", code, body)
	}
	if code, _ := bearer("POST", "/api/search", `{"query":"index=* | stats count"}`); code != 200 {
		t.Errorf("token search after: %d", code)
	}
	if sql := lastSearch(); !strings.Contains(sql, " AND 0") && !strings.Contains(sql, " 0 AND") && !strings.Contains(sql, "WHERE 0") {
		t.Errorf("token search SQL after the owner narrowed: %s", sql)
	}
	// The audit line carries the list.
	cs := auditLines(t, env.dir, "token.create")
	if len(cs) == 0 || fmt.Sprint(cs[len(cs)-1].Details["indexes"]) != "[app]" {
		t.Errorf("audit: %+v", cs)
	}
}

// sourceNames lists the index names in a data sources answer.
func sourceNames(body map[string]any) []string {
	var out []string
	list, _ := body["indexes"].([]any)
	for _, x := range list {
		out = append(out, fmt.Sprint(x.(map[string]any)["name"]))
	}
	return out
}
