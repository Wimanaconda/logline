// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
)

// TestStorageView: /api/storage is `logline storage list` for the Storage
// page: ClickHouse's disks with their space and parts, the disks added,
// the cold tier with what it holds, and the forecast; ClickHouse down is
// an error beside the state, not a failed request.
func TestStorageView(t *testing.T) {
	root := t.TempDir()
	down := false
	chStub := func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := string(b) + r.URL.Query().Get("query")
		if down {
			http.Error(w, "Code: 210. Connection refused", http.StatusInternalServerError)
			return
		}
		switch {
		case strings.Contains(q, "storage_policy FROM system.tables"):
			io.WriteString(w, "[\"storage_policy\"]\n[\"String\"]\n[\"logline\"]\n")
		case strings.Contains(q, "FROM system.disks"):
			io.WriteString(w, "[\"name\",\"path\",\"free\",\"total\",\"keep\",\"volume\",\"parts\",\"bytes\"]\n[\"String\",\"String\",\"UInt64\",\"UInt64\",\"UInt64\",\"String\",\"UInt64\",\"UInt64\"]\n"+
				"[\"default\",\"/var/lib/clickhouse/\",400,1000,0,\"default\",12,300]\n"+
				"[\"disk1\",\"/mnt/data2/clickhouse/\",900,1000,0,\"default\",3,100]\n"+
				"[\"cold\",\"/mnt/cold/clickhouse/\",5000,8000,0,\"cold\",40,3000]\n")
		case strings.Contains(q, "system.moves"):
			io.WriteString(w, "[\"c\"]\n[\"UInt64\"]\n[0]\n")
		case strings.Contains(q, "GROUP BY partition"):
			io.WriteString(w, "[\"p\",\"b\"]\n[\"String\",\"UInt64\"]\n[\"20261130\",50]\n[\"20261129\",50]\n")
		default:
			io.WriteString(w, "[\"x\"]\n[\"UInt8\"]\n")
		}
	}
	env := newTest(t, chStub, func(c *Config) { c.Root = root })
	p := install.Paths{Root: root}
	if err := os.MkdirAll(p.Etc(), 0o755); err != nil {
		t.Fatal(err)
	}
	st := `{"disks":[{"name":"disk1","path":"/mnt/data2","added":"` + time.Now().UTC().Format(time.RFC3339) + `"}],` +
		`"tiers":[{"name":"cold","kind":"path","path":"/mnt/cold","added":"` + time.Now().UTC().Format(time.RFC3339) + `"}]}`
	if err := os.WriteFile(p.StorageState(), []byte(st), 0o644); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/storage", "")
	if code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	if body["on_policy"] != true || body["cold"] != "cold" || body["error"] != nil {
		t.Errorf("policy, cold, error: %v %v %v", body["on_policy"], body["cold"], body["error"])
	}
	s, _ := body["status"].(map[string]any)
	if disks, _ := s["disks"].([]any); len(disks) != 3 || s["free"] != float64(1300) || s["daily_bytes"] != float64(50) {
		t.Errorf("status: %v", s)
	}
	if added, _ := body["added"].([]any); len(added) != 1 || added[0].(map[string]any)["name"] != "disk1" {
		t.Errorf("added: %v", body["added"])
	}
	tiers, _ := body["tiers"].([]any)
	if len(tiers) != 1 {
		t.Fatalf("tiers: %v", body["tiers"])
	}
	if tr := tiers[0].(map[string]any); tr["known"] != true || tr["parts"] != float64(40) || tr["bytes"] != float64(3000) {
		t.Errorf("tier: %v", tr)
	}

	down = true
	code, body = call(t, env.admin, env.srv, "GET", "/api/storage", "")
	if code != 200 || body["error"] == nil || body["status"] != nil || body["cold"] != "cold" {
		t.Errorf("ClickHouse down: %d %v", code, body)
	}
	if tiers, _ := body["tiers"].([]any); len(tiers) != 1 || tiers[0].(map[string]any)["known"] != false {
		t.Errorf("tiers with ClickHouse down: %v", body["tiers"])
	}
}
