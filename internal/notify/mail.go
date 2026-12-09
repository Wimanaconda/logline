// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package notify delivers what the alerts send: email through an SMTP
// server the operator sets up on the Email page (mail.json under the
// data directory, the password encrypted with the master key), and
// webhooks. Nothing here decides when to send; docs/ALERTS.md.
package notify

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// MailFile is the settings file under the data directory.
const MailFile = "mail.json"

// How a connection is secured.
const (
	SecurityStartTLS = "starttls" // plain connection, upgraded with STARTTLS (port 587)
	SecurityTLS      = "tls"      // TLS from the first byte (port 465)
	SecurityNone     = "none"     // in the clear; for a relay on the same host
)

// Securities lists the choices in the order the page shows them.
var Securities = []string{SecurityStartTLS, SecurityTLS, SecurityNone}

// SendTimeout bounds one delivery.
const SendTimeout = 30 * time.Second

// MailSettings is the SMTP server and the sender. An empty Host turns
// email off.
type MailSettings struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	Username string `json:"username,omitempty"`
	// Password is sealed with the master key in the file and never
	// returned by the API; "" on a write keeps the stored one.
	Password  string    `json:"password,omitempty"`
	From      string    `json:"from"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Validate normalizes the settings. Everything empty is "off" and valid.
func (m *MailSettings) Validate() error {
	m.Host = strings.TrimSpace(m.Host)
	m.Username = strings.TrimSpace(m.Username)
	m.From = strings.TrimSpace(m.From)
	m.Security = strings.ToLower(strings.TrimSpace(m.Security))
	if m.Host == "" {
		if m.From != "" || m.Username != "" || m.Password != "" {
			return errors.New("the SMTP host is required")
		}
		m.Port, m.Security = 0, ""
		return nil
	}
	if strings.ContainsAny(m.Host, " /:") {
		return errors.New("the SMTP host is a host name or address, without a port or a scheme")
	}
	if m.Security == "" {
		m.Security = SecurityStartTLS
	}
	switch m.Security {
	case SecurityStartTLS, SecurityTLS, SecurityNone:
	default:
		return fmt.Errorf("security must be %s", strings.Join(Securities, ", "))
	}
	if m.Port == 0 {
		switch m.Security {
		case SecurityTLS:
			m.Port = 465
		case SecurityNone:
			m.Port = 25
		default:
			m.Port = 587
		}
	}
	if m.Port < 1 || m.Port > 65535 {
		return errors.New("the port must be 1 to 65535")
	}
	if m.From == "" {
		return errors.New("the sender address (from) is required")
	}
	if _, err := mail.ParseAddress(m.From); err != nil {
		return fmt.Errorf("from: %v", err)
	}
	if m.Password != "" && m.Username == "" {
		return errors.New("a password needs a username")
	}
	return nil
}

// Configured says email can be sent.
func (m MailSettings) Configured() bool { return m.Host != "" }

// MailView is what the API returns: the settings without the password.
type MailView struct {
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Security    string    `json:"security"`
	Username    string    `json:"username,omitempty"`
	From        string    `json:"from"`
	PasswordSet bool      `json:"password_set"`
	Configured  bool      `json:"configured"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
}

// MailStore keeps the settings.
type MailStore struct {
	st  state.Store
	key secrets.Key
	mu  sync.Mutex
	set MailSettings
	Now func() time.Time
}

// OpenMail loads the settings, creating nothing until the first write.
// The password is decrypted with key as it is read and encrypted as it
// is written; a file written before the key existed is re-saved
// encrypted at once. A nil key keeps it in the clear, and refuses a
// file holding an encrypted one.
func OpenMail(dir string, key secrets.Key) (*MailStore, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, err
	}
	return OpenMailStore(st, key)
}

// OpenMailStore is OpenMail on the documents in st.
func OpenMailStore(st state.Store, key secrets.Key) (*MailStore, error) {
	s := &MailStore{st: st, key: key, Now: time.Now}
	version, err := state.ReadJSON(st, MailFile, &s.set)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", MailFile, err)
	}
	if version == state.Absent {
		return s, nil
	}
	inClear := false
	switch {
	case s.set.Password == "":
	case secrets.IsSealed(s.set.Password):
		plain, err := key.Open(secrets.PurposeMail, s.set.Password)
		if err != nil {
			return nil, fmt.Errorf("%s: the password: %w", MailFile, err)
		}
		s.set.Password = plain
	default:
		inClear = true
	}
	if inClear && key != nil {
		if err := s.save(); err != nil {
			return nil, fmt.Errorf("%s: encrypting the stored password: %w", MailFile, err)
		}
	}
	return s, nil
}

// save writes the settings with the password sealed. The caller holds
// the lock, or is Open.
func (s *MailStore) save() error {
	out := s.set
	if out.Password != "" && s.key != nil {
		sealed, err := s.key.Seal(secrets.PurposeMail, out.Password)
		if err != nil {
			return err
		}
		out.Password = sealed
	}
	return state.Put(s.st, MailFile, out)
}

// View returns the settings without the password.
func (s *MailStore) View() MailView {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.set
	return MailView{Host: m.Host, Port: m.Port, Security: m.Security, Username: m.Username, From: m.From, PasswordSet: m.Password != "",
		Configured: m.Configured(), UpdatedAt: m.UpdatedAt, UpdatedBy: m.UpdatedBy}
}

// Configured says email can be sent.
func (s *MailStore) Configured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set.Configured()
}

// Set validates and saves. An empty password keeps the stored one when
// the username is unchanged; a changed username with no password drops
// it.
func (s *MailStore) Set(m MailSettings, by string) error {
	if err := m.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.Password == "" && m.Username != "" && m.Username == s.set.Username {
		m.Password = s.set.Password
	}
	m.UpdatedAt, m.UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
	prev := s.set
	s.set = m
	if err := s.save(); err != nil {
		s.set = prev
		return err
	}
	return nil
}

// Restore puts settings from the configuration history in place: they
// never carry the password, so the stored one is kept when the host and
// username match, and the result says when the settings came back
// without one.
func (s *MailStore) Restore(m MailSettings, by string) (withoutPassword bool, err error) {
	if err := m.Validate(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.Host != "" && m.Username != "" {
		if m.Username == s.set.Username && m.Host == s.set.Host && s.set.Password != "" {
			m.Password = s.set.Password
		} else {
			withoutPassword = true
		}
	}
	m.UpdatedAt, m.UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
	prev := s.set
	s.set = m
	if err := s.save(); err != nil {
		s.set = prev
		return false, err
	}
	return withoutPassword, nil
}

// Settings returns a copy with the password, for sending.
func (s *MailStore) settings() MailSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set
}

// Attachment is a file sent with a message.
type Attachment struct {
	Name        string
	ContentType string
	Data        []byte
}

// Send delivers one plain-text message to the recipients, with any
// attachments.
func (s *MailStore) Send(ctx context.Context, to []string, subject, body string, atts ...Attachment) error {
	return Send(ctx, s.settings(), to, subject, body, atts...)
}

// SendCc delivers one plain-text message to the recipients and the
// copies, with any attachments.
func (s *MailStore) SendCc(ctx context.Context, to, cc []string, subject, body string, atts ...Attachment) error {
	return SendCc(ctx, s.settings(), to, cc, subject, body, atts...)
}

// Send delivers one plain-text message with the given settings, with
// any attachments.
func Send(ctx context.Context, m MailSettings, to []string, subject, body string, atts ...Attachment) error {
	return SendCc(ctx, m, to, nil, subject, body, atts...)
}

// SendCc is Send with copies: each is a recipient of the envelope and
// named in the Cc header.
func SendCc(ctx context.Context, m MailSettings, to, cc []string, subject, body string, atts ...Attachment) error {
	if !m.Configured() {
		return errors.New("email is not set up: Settings, Email")
	}
	if len(to) == 0 {
		return errors.New("no recipient")
	}
	for _, a := range append(append([]string{}, to...), cc...) {
		if strings.ContainsAny(a, "\r\n") {
			return errors.New("a recipient holds a line break")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, SendTimeout)
	defer cancel()
	addr := net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	if err := egress.Check(egress.PurposeMail, addr); err != nil {
		return err
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("connecting to %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl) // best effort: the dial already honoured the context
	}
	tlsCfg := &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}
	if m.Security == SecurityTLS {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("%s: %w", addr, err)
	}
	defer c.Close()
	if m.Security == SecurityStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%s does not offer STARTTLS; choose tls or none", addr)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS with %s: %w", addr, err)
		}
	}
	if m.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.Username, m.Password, m.Host)); err != nil {
			return fmt.Errorf("signing in to %s as %s: %w", addr, m.Username, err)
		}
	}
	if err := c.Mail(m.From); err != nil {
		return fmt.Errorf("%s refused the sender %s: %w", addr, m.From, err)
	}
	for _, rcpt := range append(append([]string{}, to...), cc...) {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("%s refused the recipient %s: %w", addr, rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("%s: %w", addr, err)
	}
	if _, err := w.Write([]byte(MessageCc(m.From, to, cc, subject, body, time.Now(), atts...))); err != nil {
		return fmt.Errorf("%s: %w", addr, err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("%s did not take the message: %w", addr, err)
	}
	return c.Quit()
}

// Message is the wire form of a plain-text message: the headers, a
// blank line and the body with CRLF line endings. With attachments it
// is multipart/mixed: the text first, then each file in base64.
func Message(from string, to []string, subject, body string, at time.Time, atts ...Attachment) string {
	return MessageCc(from, to, nil, subject, body, at, atts...)
}

// MessageCc is Message with a Cc header naming the copies.
func MessageCc(from string, to, cc []string, subject, body string, at time.Time, atts ...Attachment) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", oneLine(strings.Join(to, ", ")))
	if len(cc) > 0 {
		fmt.Fprintf(&b, "Cc: %s\r\n", oneLine(strings.Join(cc, ", ")))
	}
	fmt.Fprintf(&b, "Subject: %s\r\n", headerText(subject))
	fmt.Fprintf(&b, "Date: %s\r\n", at.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%d.%s@logline>\r\n", at.UnixNano(), hostPart(from))
	b.WriteString("MIME-Version: 1.0\r\n")
	// The SMTP client's data writer dot-stuffs the lines itself.
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if !strings.HasSuffix(body, "\r\n") {
		body += "\r\n"
	}
	const text = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
	if len(atts) == 0 {
		b.WriteString(text)
		b.WriteString(body)
		return b.String()
	}
	boundary := fmt.Sprintf("logline-%x", at.UnixNano())
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\n%s%s", boundary, text, body)
	for _, a := range atts {
		ct := a.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		name := strings.NewReplacer("\"", "", "\r", "", "\n", "", "\\", "").Replace(a.Name)
		fmt.Fprintf(&b, "--%s\r\nContent-Type: %s; name=\"%s\"\r\nContent-Disposition: attachment; filename=\"%s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", boundary, ct, name, name)
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		if enc != "" {
			b.WriteString(enc + "\r\n")
		}
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.String()
}

// oneLine keeps an address header on its line: a line break in an
// address, which SendCc refuses anyway, cannot start a header.
func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// headerText keeps a header on one line and in 7-bit where it can.
func headerText(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	for _, r := range s {
		if r > 126 {
			return "=?utf-8?Q?" + qEncode(s) + "?="
		}
	}
	return s
}

func qEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c == ' ':
			b.WriteByte('_')
		case c >= 33 && c <= 126 && c != '=' && c != '?' && c != '_':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	return b.String()
}

func hostPart(from string) string {
	if a, err := mail.ParseAddress(from); err == nil {
		if _, host, ok := strings.Cut(a.Address, "@"); ok {
			return host
		}
	}
	return "localhost"
}
