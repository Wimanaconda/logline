// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/notify"
)

func reportEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query_id") == "" {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		io.WriteString(w, "[\"status\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"200\",\"5\"]\n[\"500\",\"1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		m, err := notify.OpenMail(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards, c.Mail = st, m
	})
}

// TestDashboardExportAndEmbeds: a viewer downloads a dashboard as PDF and
// SVG; an editor with dashboards.share makes an embed link, which draws
// without a sign-in and may be framed, until it is revoked (D132-11, 13).
func TestDashboardExportAndEmbeds(t *testing.T) {
	env := reportEnv(t)
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, env.admin, env.srv, "POST", "/api/dashboards", sampleDashboard)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	id := body["dashboard"].(map[string]any)["id"].(string)

	get := func(c *http.Client, path string) (*http.Response, string) {
		t.Helper()
		resp, err := c.Get(env.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	resp, pdf := get(viewer, "/api/dashboards/"+id+"/export?format=pdf&earliest=-1h")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/pdf" || !strings.HasPrefix(pdf, "%PDF-1.4") || !strings.Contains(resp.Header.Get("Content-Disposition"), id+"-") {
		t.Fatalf("pdf: %d %s %q", resp.StatusCode, resp.Header.Get("Content-Type"), pdf[:min(len(pdf), 40)])
	}
	resp, svg := get(viewer, "/api/dashboards/"+id+"/export?format=svg")
	if resp.StatusCode != 200 || !strings.HasPrefix(svg, "<svg") || !strings.Contains(svg, "By status") {
		t.Fatalf("svg: %d %q", resp.StatusCode, svg[:min(len(svg), 60)])
	}
	if resp, _ := get(viewer, "/api/dashboards/"+id+"/export?format=png"); resp.StatusCode != 400 {
		t.Errorf("png: %d", resp.StatusCode)
	}

	// Ann can neither edit the admin's dashboard nor share: no link.
	if code, _ := call(t, ann, env.srv, "POST", "/api/dashboards/"+id+"/embeds", `{"panel":"p1"}`); code != 403 {
		t.Errorf("ann makes a link: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/dashboards/"+id+"/embeds", `{"panel":"p1"}`)
	if code != 201 {
		t.Fatalf("embed: %d %v", code, body)
	}
	url := body["url"].(string)
	eid := body["embed"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(url, "/embed/"+eid+".") {
		t.Fatalf("url %s", url)
	}
	// The list never carries the secret.
	_, list := call(t, env.admin, env.srv, "GET", "/api/dashboards/"+id+"/embeds", "")
	if b, _ := json.Marshal(list); strings.Contains(string(b), strings.SplitN(url, ".", 2)[1]) || strings.Contains(string(b), "hash") {
		t.Errorf("the list shows the secret: %s", b)
	}
	anon := &http.Client{}
	resp, page := get(anon, url)
	if resp.StatusCode != 200 || !strings.Contains(page, "<svg") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors *") || resp.Header.Get("X-Frame-Options") != "" {
		t.Fatalf("page: %d %s %q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"), page[:min(len(page), 80)])
	}
	// Other sites frame the page and load the image: no cross-origin
	// isolation on either (#413).
	if resp.Header.Get("Cross-Origin-Resource-Policy") != "" || resp.Header.Get("Cross-Origin-Opener-Policy") != "" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "base-uri 'none'") {
		t.Errorf("page isolation: CORP %q COOP %q CSP %q", resp.Header.Get("Cross-Origin-Resource-Policy"), resp.Header.Get("Cross-Origin-Opener-Policy"), resp.Header.Get("Content-Security-Policy"))
	}
	resp, img := get(anon, url+".svg")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(img, "<svg") {
		t.Fatalf("image: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Cross-Origin-Resource-Policy") != "" {
		t.Errorf("image CORP %q", resp.Header.Get("Cross-Origin-Resource-Policy"))
	}
	// Two draws within the minute ran one search.
	_, list = call(t, env.admin, env.srv, "GET", "/api/dashboards/"+id+"/embeds", "")
	if n := list["embeds"].([]any)[0].(map[string]any)["draws"]; n != 1.0 {
		t.Errorf("draws %v", n)
	}
	if resp, _ := get(anon, "/embed/"+eid+".wrongsecret"); resp.StatusCode != 404 {
		t.Errorf("wrong secret: %d", resp.StatusCode)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/dashboards/"+id+"/embeds/"+eid, ""); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if resp, _ := get(anon, url); resp.StatusCode != 404 {
		t.Errorf("revoked: %d", resp.StatusCode)
	}
}

// TestDashboardReports: scheduling a report needs searches.schedule and
// alerts.write; a due report runs as the owner and mails the PDF; the
// minute runs once (D132-12).
func TestDashboardReports(t *testing.T) {
	env := reportEnv(t)
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	withReport := strings.Replace(sampleDashboard, `{"title":"Web traffic",`, `{"title":"Web traffic","private":true,"tz":"Europe/Berlin","reports":[{"cron":"0 8 * * *","to":["ops@example.com"]}],`, 1)
	code, body := call(t, ann, env.srv, "POST", "/api/dashboards", withReport)
	if code != 403 || !strings.Contains(body["error"].(string), "searches.schedule") {
		t.Fatalf("a user schedules a report: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/dashboards", withReport)
	if code != 201 {
		t.Fatalf("admin: %d %v", code, body)
	}
	id := body["dashboard"].(map[string]any)["id"].(string)

	smtp := newServerSMTP(t)
	host, port, _ := net.SplitHostPort(smtp.ln.Addr().String())
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/mail", `{"host":"`+host+`","port":`+port+`,"security":"none","from":"logline@example.com"}`); code != 200 {
		t.Fatalf("mail: %d %v", code, body)
	}
	berlin, _ := time.LoadLocation("Europe/Berlin")
	due := time.Date(2026, 11, 11, 8, 0, 0, 0, berlin)
	env.server.dueReports(context.Background(), due)
	select {
	case msg := <-smtp.got:
		if !strings.Contains(msg, "Logline report: Web traffic") || !strings.Contains(msg, "application/pdf") || !strings.Contains(msg, id+"-20261111-0700.pdf") {
			t.Errorf("message: %.600s", msg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no report mailed")
	}
	if got := <-smtp.rcpt; strings.Join(got, ",") != "ops@example.com" {
		t.Errorf("recipients %v", got)
	}
	// The state says so, and the minute does not run twice.
	env.server.waitBackground()
	_, body = call(t, env.admin, env.srv, "GET", "/api/dashboards/"+id+"/reports", "")
	r1, _ := body["reports"].(map[string]any)["r1"].(map[string]any)
	if last, _ := r1["last"].(map[string]any); last == nil || last["ok"] != true || r1["next"] == nil || r1["schedule"] == nil {
		t.Fatalf("report entry: %v", body)
	}
	env.server.dueReports(context.Background(), due)
	env.server.waitBackground()
	select {
	case <-smtp.got:
		t.Error("the same minute ran twice")
	default:
	}
	// Another minute is not due.
	env.server.dueReports(context.Background(), due.Add(time.Minute))
}

// serverSMTP speaks enough SMTP for one message in the clear.
type serverSMTP struct {
	ln   net.Listener
	got  chan string
	rcpt chan []string
}

func newServerSMTP(t *testing.T) *serverSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &serverSMTP{ln: ln, got: make(chan string, 2), rcpt: make(chan []string, 2)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *serverSMTP) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	w := func(s string) { io.WriteString(conn, s+"\r\n") }
	w("220 fake ESMTP")
	var rcpts []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "EHLO"):
			w("250-fake")
			w("250 8BITMIME")
		case strings.HasPrefix(line, "RCPT TO"):
			rcpts = append(rcpts, strings.TrimSuffix(strings.TrimPrefix(line, "RCPT TO:<"), ">"))
			w("250 ok")
		case line == "DATA":
			w("354 go")
			var msg strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				msg.WriteString(l)
			}
			f.got <- msg.String()
			f.rcpt <- rcpts
			w("250 queued")
		case line == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}
