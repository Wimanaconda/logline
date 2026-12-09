// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// fakeSMTP speaks enough SMTP for one message in the clear and records
// what it was sent.
type fakeSMTP struct {
	ln   net.Listener
	got  chan string
	rcpt chan []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, got: make(chan string, 1), rcpt: make(chan []string, 1)}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSMTP) serve() {
	conn, err := f.ln.Accept()
	if err != nil {
		return
	}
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
		case strings.HasPrefix(line, "MAIL FROM"):
			w("250 ok")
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

func TestSend(t *testing.T) {
	f := newFakeSMTP(t)
	host, port, _ := net.SplitHostPort(f.ln.Addr().String())
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	m := MailSettings{Host: host, Port: p, Security: SecurityNone, From: "Logline <logline@example.test>"}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	err := Send(context.Background(), m, []string{"ops@example.test", "oncall@example.test"}, "Disk space: high", "The disk is 91% full.\n.\nSecond paragraph.")
	if err != nil {
		t.Fatal(err)
	}
	msg := <-f.got
	rcpts := <-f.rcpt
	if len(rcpts) != 2 || rcpts[0] != "ops@example.test" {
		t.Errorf("recipients = %v", rcpts)
	}
	for _, want := range []string{"Subject: Disk space: high\r\n", "To: ops@example.test, oncall@example.test\r\n", "Content-Type: text/plain; charset=utf-8", "\r\n..\r\n", "Second paragraph."} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if got := headerText("Café ☕"); !strings.HasPrefix(got, "=?utf-8?Q?") {
		t.Errorf("headerText = %q", got)
	}
}

func TestMailStore(t *testing.T) {
	dir := t.TempDir()
	key := secrets.Generate()
	s, err := OpenMail(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if s.Configured() || s.View().Configured {
		t.Error("configured before anything was set")
	}
	if err := s.Set(MailSettings{Host: "smtp.example.test", From: "x"}, "admin"); err == nil {
		t.Error("a bad from passed")
	}
	if err := s.Set(MailSettings{Host: "smtp.example.test", Username: "u", Password: "p", From: "logline@example.test"}, "admin"); err != nil {
		t.Fatal(err)
	}
	v := s.View()
	if !v.Configured || !v.PasswordSet || v.Port != 587 || v.Security != SecurityStartTLS || v.UpdatedBy != "admin" {
		t.Errorf("view = %+v", v)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, MailFile))
	if strings.Contains(string(raw), `"p"`) || !strings.Contains(string(raw), secrets.Prefix) {
		t.Errorf("the password is not sealed in the file: %s", raw)
	}
	var onDisk map[string]any
	json.Unmarshal(raw, &onDisk)
	// A write without the password keeps it for the same username.
	if err := s.Set(MailSettings{Host: "smtp.example.test", Username: "u", From: "logline@example.test", Security: SecurityTLS}, "admin"); err != nil {
		t.Fatal(err)
	}
	if st := s.settings(); st.Password != "p" || st.Port != 465 {
		t.Errorf("after a write without the password: %+v", st)
	}
	// A reopen with the key reads it back; without the key it is refused.
	again, err := OpenMail(dir, key)
	if err != nil || again.settings().Password != "p" {
		t.Fatalf("reopen: %v %+v", err, again.settings())
	}
	if _, err := OpenMail(dir, nil); err == nil {
		t.Error("a sealed password opened without the key")
	}
	// A restore keeps the password for the same host and user, and says
	// so when it cannot.
	without, err := s.Restore(MailSettings{Host: "smtp.example.test", Username: "u", From: "logline@example.test"}, "admin")
	if err != nil || without || s.settings().Password != "p" {
		t.Errorf("restore same: %v %v %+v", err, without, s.settings())
	}
	without, err = s.Restore(MailSettings{Host: "other.example.test", Username: "u", From: "logline@example.test"}, "admin")
	if err != nil || !without || s.settings().Password != "" {
		t.Errorf("restore other: %v %v %+v", err, without, s.settings())
	}
	// Off: everything empty.
	if err := s.Set(MailSettings{}, "admin"); err != nil || s.Configured() {
		t.Errorf("off: %v %v", err, s.Configured())
	}
}

func TestWebhookAddressPolicy(t *testing.T) {
	// ClickHouse's HTTP port on loopback: refused before any connection,
	// with the policy's words (the loopback rule for a webhook; the
	// own-port rule where the engine names its ports).
	err := Webhook(context.Background(), "http://127.0.0.1:8123/?query=SELECT+1", map[string]any{"alert": "x"})
	if pe := egress.AsPolicy(err); pe == nil || pe.Purpose != egress.PurposeWebhook {
		t.Fatalf("not the policy's refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "http://127.0.0.1:8123: egress: 127.0.0.1") || strings.Contains(err.Error(), "query=") {
		t.Fatalf("error: %v", err)
	}
	// The cloud metadata address, for any webhook.
	if err := Webhook(context.Background(), "http://169.254.169.254/latest/meta-data/", nil); !egress.IsPolicy(err) {
		t.Fatalf("metadata: %v", err)
	}
}

func TestWebhookAnswerIsShort(t *testing.T) {
	defer egress.LoopbackForTests()()
	page := "SECRET-INTERNAL-PAGE\r\n\x1b[31m" + strings.Repeat("row of an internal page that must not come back; ", 20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, page, http.StatusForbidden)
	}))
	defer srv.Close()
	err := Webhook(context.Background(), srv.URL+"/x", nil)
	if err == nil {
		t.Fatal("a 403 is a failure")
	}
	_, hint, _ := strings.Cut(err.Error(), "answered 403: ")
	if len(hint) > AnswerBytes || strings.ContainsAny(hint, "\r\n\x1b") || !strings.HasPrefix(hint, "SECRET-INTERNAL-PAGE") {
		t.Fatalf("hint %q (%d bytes)", hint, len(hint))
	}
	if AnswerHint([]byte("a\x00b\tc\n")) != "a b c" || AnswerHint([]byte{0xff, 'o', 'k'}) != "ok" {
		t.Fatal("AnswerHint")
	}
}

func TestWebhook(t *testing.T) {
	defer egress.LoopbackForTests()()
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "nope", 500)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	if err := Webhook(context.Background(), srv.URL+"/hook/secret", map[string]any{"alert": "x"}); err != nil {
		t.Fatal(err)
	}
	if got["alert"] != "x" {
		t.Errorf("payload = %v", got)
	}
	err := Webhook(context.Background(), srv.URL+"/fail", nil)
	if err == nil || !strings.Contains(err.Error(), "answered 500") || strings.Contains(err.Error(), "/fail") {
		t.Errorf("failure = %v", err)
	}
	if ValidateURL("ftp://x") == nil || ValidateURL("https://") == nil || ValidateURL("https://hooks.example.test/a/b") != nil {
		t.Error("ValidateURL")
	}
	if Redact("https://hooks.example.test/services/T0/B0/secret") != "https://hooks.example.test" {
		t.Error("Redact")
	}
}

func TestMessageWithAttachment(t *testing.T) {
	data := []byte(strings.Repeat("host,count\nweb-1,3\n", 20))
	raw := Message("Logline <logline@example.test>", []string{"ops@example.test"}, "Report", "Rows attached.\n", time.Unix(1, 0),
		Attachment{Name: "daily-\"x\".csv", ContentType: "text/csv; charset=utf-8", Data: data})
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("content type %q: %v", mt, err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	text, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(text); string(b) != "Rows attached." || !strings.HasPrefix(text.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("text part %q (%s)", b, text.Header.Get("Content-Type"))
	}
	att, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if att.FileName() != "daily-x.csv" || att.Header.Get("Content-Transfer-Encoding") != "base64" {
		t.Errorf("attachment %q %v", att.FileName(), att.Header)
	}
	enc, _ := io.ReadAll(att)
	for _, line := range strings.Split(strings.TrimSpace(string(enc)), "\r\n") {
		if len(line) > 76 {
			t.Fatalf("a base64 line of %d characters", len(line))
		}
	}
	dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
	if err != nil || string(dec) != string(data) {
		t.Errorf("decoded %q: %v", dec, err)
	}
	if _, err := mr.NextPart(); err != io.EOF {
		t.Errorf("a third part: %v", err)
	}
	// Without attachments the message stays plain text.
	if plain := Message("a@example.test", []string{"b@example.test"}, "s", "b", time.Unix(1, 0)); !strings.Contains(plain, "Content-Type: text/plain; charset=utf-8\r\n") || strings.Contains(plain, "multipart") {
		t.Errorf("plain message:\n%s", plain)
	}
}
