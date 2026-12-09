// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package ch is a minimal ClickHouse client over the HTTP interface. It has
// no third-party dependencies, which keeps the engine a single static binary.
package ch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// Client talks to one ClickHouse server.
type Client struct {
	base     string
	user     string
	password string
	Database string
	http     *http.Client
}

// Redact returns a DSN with its password hidden, for logs and reports.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return "(unparseable dsn)"
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), "xxxxx")
		}
	}
	return u.String()
}

// Open parses a DSN of the form http://user:password@host:8123 and returns a
// client bound to database.
func Open(dsn, database string) (*Client, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		// url.Error quotes the whole DSN, password included: keep only the reason.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("bad ClickHouse DSN: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("ClickHouse DSN must start with http:// or https://")
	}
	// ClickHouse is internal traffic: never through a proxy, whatever
	// the environment says (D-PX-8).
	c := &Client{base: u.Scheme + "://" + u.Host, Database: database, http: &http.Client{Timeout: 5 * time.Minute, Transport: egress.Direct()}}
	if u.User != nil {
		c.user = u.User.Username()
		c.password, _ = u.User.Password()
	}
	return c, nil
}

// As returns a client for the same server and database that signs in as
// another user: the search user. Its requests have no overall HTTP
// timeout, since a search's context bounds it and, when that context
// ends, the engine kills the query by id; a fixed client timeout would
// cut the connection without the kill.
func (c *Client) As(user, password string) *Client {
	n := *c
	n.user, n.password = user, password
	n.http = &http.Client{Transport: egress.Direct()}
	return &n
}

// ForServer returns a client with the same account, database and
// timeouts for another server: base is its scheme, host and port, such
// as https://10.0.0.12:8443 for another node's ClickHouse.
func (c *Client) ForServer(base string) *Client {
	n := *c
	n.base = base
	return &n
}

// WithCA returns a client for the same server that trusts the CA
// certificates in caPEM alone: another node's ClickHouse over HTTPS with
// the tenant's own CA.
func (c *Client) WithCA(caPEM []byte) (*Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no certificate in the CA PEM")
	}
	n := *c
	tr := egress.Direct().Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	n.http = &http.Client{Timeout: c.http.Timeout, Transport: tr}
	return &n, nil
}

// WithClientCert returns a client for the same server that presents the
// certificate get returns when the server asks for one: another node's
// ClickHouse once the cluster's traffic is authenticated (docs/CLUSTER.md,
// "Encrypting the cluster's own traffic"). get is asked at each
// handshake, so a certificate rotated on disk is taken up without a
// restart; one that returns an empty certificate presents none.
func (c *Client) WithClientCert(get func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) *Client {
	n := *c
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	tr := egress.Direct().Clone()
	if have, ok := c.http.Transport.(*http.Transport); ok && have != nil {
		tr = have.Clone()
		if have.TLSClientConfig != nil {
			conf = have.TLSClientConfig.Clone()
		}
	}
	conf.GetClientCertificate = get
	tr.TLSClientConfig = conf
	n.http = &http.Client{Timeout: c.http.Timeout, Transport: tr}
	return &n
}

// User is the account the client signs in as.
func (c *Client) User() string { return c.user }

// Credentials are the account and password the client signs in with,
// for DDL that names them to ClickHouse itself (a dictionary's source
// on the same server, internal/geoip); never for a log or an answer.
func (c *Client) Credentials() (user, password string) { return c.user, c.password }

// Result is a decoded result set.
type Result struct {
	Columns []string
	Types   []string
	Rows    [][]any
	// Truncated says QueryOptions.MaxBytes cut the rows short.
	Truncated bool
}

func (c *Client) do(ctx context.Context, sql string, params url.Values, body io.Reader) (*http.Response, error) {
	if params == nil {
		params = url.Values{}
	}
	if c.Database != "" && params.Get("database") == "" {
		params.Set("database", c.Database)
	}
	if params.Get("wait_end_of_query") == "" {
		params.Set("wait_end_of_query", "1")
	}
	var req *http.Request
	var err error
	if body != nil {
		params.Set("query", sql)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/?"+params.Encode(), body)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/?"+params.Encode(), strings.NewReader(sql))
	}
	if err != nil {
		return nil, err
	}
	if c.user != "" {
		req.Header.Set("X-ClickHouse-User", c.user)
		req.Header.Set("X-ClickHouse-Key", c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ClickHouse request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10)) // best effort: whatever of the error message arrived
		resp.Body.Close()
		return nil, newError(resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp, nil
}

// Error is a query ClickHouse refused or failed, with its error code and
// name when the message carries them ("Code: 159. ... (TIMEOUT_EXCEEDED)").
type Error struct {
	Status  int    // HTTP status
	Code    int    // ClickHouse error code, 0 when unknown
	Name    string // such as TIMEOUT_EXCEEDED
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("ClickHouse returned HTTP %d: %s", e.Status, e.Message)
}

var (
	errCode = regexp.MustCompile(`^Code: (\d+)\.`)
	errName = regexp.MustCompile(`\(([A-Z][A-Z0-9_]+)\)`)
)

func newError(status int, msg string) *Error {
	e := &Error{Status: status, Message: msg}
	if m := errCode.FindStringSubmatch(msg); m != nil {
		e.Code, _ = strconv.Atoi(m[1]) // cannot fail: the regexp matched digits (an absurd length leaves Code 0)
	}
	if m := errName.FindStringSubmatch(msg); m != nil {
		e.Name = m[1]
	}
	return e
}

// QueryOptions tune one query.
type QueryOptions struct {
	// QueryID names the query in system.processes so KillQuery can stop
	// it. Empty lets ClickHouse pick one.
	QueryID string
	// MaxBytes stops reading the result once the rows decoded so far
	// came to more than this many bytes of the response; the last one is
	// dropped and Result.Truncated set. 0 means no cap.
	MaxBytes int64
	// Settings are ClickHouse settings sent with the query, by name
	// (`bench search` turns the skip indexes off with use_skip_indexes).
	// A name that is not lower-case letters, digits and underscores is
	// refused.
	Settings map[string]string
}

var settingName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Exec runs a statement that returns no rows.
func (c *Client) Exec(ctx context.Context, sql string) error {
	resp, err := c.do(ctx, sql, nil, nil)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// ExecWith is Exec under a query id, so a long statement can be
// followed in system.processes and killed.
func (c *Client) ExecWith(ctx context.Context, sql, queryID string) error {
	params := url.Values{}
	if queryID != "" {
		if !validQueryID(queryID) {
			return fmt.Errorf("bad query id %q", queryID)
		}
		params.Set("query_id", queryID)
	}
	resp, err := c.do(ctx, sql, params, nil)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// QueryTo runs a query whose FORMAT clause names the output (Parquet,
// say) and copies the answer to w as it arrives, without holding it
// whole on either side; it returns the bytes copied. An error in the
// middle of the stream shows as a short or failed copy, and the caller
// checks what it wrote (a Parquet file ends with its footer).
func (c *Client) QueryTo(ctx context.Context, sql string, w io.Writer) (int64, error) {
	resp, err := c.do(ctx, sql, url.Values{"wait_end_of_query": {"0"}}, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return io.Copy(w, resp.Body)
}

// Ping checks connectivity and returns the server version.
func (c *Client) Ping(ctx context.Context) (string, error) {
	r, err := c.Query(ctx, "SELECT version()")
	if err != nil {
		return "", err
	}
	if len(r.Rows) == 0 || len(r.Rows[0]) == 0 {
		return "", errors.New("empty version response")
	}
	return fmt.Sprint(r.Rows[0][0]), nil
}

// Query runs a SELECT and decodes the result with its column names and types.
func (c *Client) Query(ctx context.Context, sql string) (*Result, error) {
	return c.QueryWith(ctx, sql, QueryOptions{})
}

// QueryWith is Query with options.
func (c *Client) QueryWith(ctx context.Context, sql string, o QueryOptions) (*Result, error) {
	params := url.Values{}
	if o.QueryID != "" {
		if !validQueryID(o.QueryID) {
			return nil, fmt.Errorf("bad query id %q", o.QueryID)
		}
		params.Set("query_id", o.QueryID)
	}
	for name, value := range o.Settings {
		if !settingName.MatchString(name) {
			return nil, fmt.Errorf("bad setting name %q", name)
		}
		params.Set(name, value)
	}
	params.Set("default_format", "JSONCompactEachRowWithNamesAndTypes")
	params.Set("output_format_json_quote_64bit_integers", "0")
	params.Set("output_format_json_quote_denormals", "1")
	params.Set("date_time_output_format", "iso")
	resp, err := c.do(ctx, sql, params, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	dec.UseNumber()
	res := &Result{}
	line := 0
	for {
		var arr []any
		if err := dec.Decode(&arr); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decoding ClickHouse response: %w", err)
		}
		switch line {
		case 0:
			res.Columns = toStrings(arr)
		case 1:
			res.Types = toStrings(arr)
		default:
			if o.MaxBytes > 0 && dec.InputOffset() > o.MaxBytes {
				// Closing the body unread ends the request; the
				// caller kills the query if it is still running.
				res.Truncated = true
				return res, nil
			}
			row := make([]any, len(arr))
			for i, v := range arr {
				t := ""
				if i < len(res.Types) {
					t = res.Types[i]
				}
				row[i] = convert(v, t)
			}
			res.Rows = append(res.Rows, row)
		}
		line++
	}
	if line < 2 {
		return nil, errors.New("ClickHouse response had no header")
	}
	return res, nil
}

// validQueryID keeps query ids to letters, digits, '-' and '_', so they can
// be quoted into KILL QUERY without escaping.
func validQueryID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// KillQuery stops the queries with these ids and waits until they have
// stopped. It returns how many were still running; 0 means they had
// already finished. Run it as an account that may kill other users'
// queries, the engine's main one, not the read-only search user.
func (c *Client) KillQuery(ctx context.Context, ids ...string) (int, error) {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		if !validQueryID(id) {
			return 0, fmt.Errorf("bad query id %q", id)
		}
		quoted = append(quoted, "'"+id+"'")
	}
	if len(quoted) == 0 {
		return 0, nil
	}
	res, err := c.Query(ctx, "KILL QUERY WHERE query_id IN ("+strings.Join(quoted, ", ")+") SYNC")
	if err != nil {
		return 0, err
	}
	return len(res.Rows), nil
}

// Insert writes rows as JSONEachRow.
func (c *Client) Insert(ctx context.Context, table string, rows []map[string]any) error {
	return c.InsertWith(ctx, table, rows, nil)
}

// InsertWith is Insert with query settings, such as async_insert=0 for an
// insert into a Distributed table.
func (c *Client) InsertWith(ctx context.Context, table string, rows []map[string]any, settings map[string]string) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	params := url.Values{}
	params.Set("input_format_import_nested_json", "1")
	for k, v := range settings {
		params.Set(k, v)
	}
	resp, err := c.do(ctx, "INSERT INTO "+table+" FORMAT JSONEachRow", params, &buf)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// InsertFrom runs an INSERT whose rows are the body, read as it goes
// (sql names the table and the format: INSERT INTO t FORMAT
// TabSeparated), so rows of any number are never held whole.
func (c *Client) InsertFrom(ctx context.Context, sql string, body io.Reader, settings map[string]string) error {
	params := url.Values{}
	for k, v := range settings {
		params.Set(k, v)
	}
	resp, err := c.do(ctx, sql, params, body)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body) // best effort: an INSERT answers nothing worth reading
	return resp.Body.Close()
}

func toStrings(arr []any) []string {
	out := make([]string, len(arr))
	for i, v := range arr {
		out[i] = fmt.Sprint(v)
	}
	return out
}

var timeLayouts = []string{
	"2006-01-02T15:04:05.999999999Z07:00",
	"2006-01-02T15:04:05Z07:00",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02",
}

// convert turns decoded JSON into Go values guided by the ClickHouse type.
func convert(v any, typ string) any {
	switch x := v.(type) {
	case nil:
		return nil
	case json.Number:
		if i, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return i
		}
		f, err := x.Float64()
		if err != nil {
			return string(x)
		}
		return f
	case string:
		if strings.HasPrefix(typ, "DateTime") || strings.HasPrefix(typ, "Nullable(DateTime") || strings.HasPrefix(typ, "Date") {
			for _, layout := range timeLayouts {
				if t, err := time.Parse(layout, x); err == nil {
					return t.UTC()
				}
			}
		}
		// Denormal floats and 64-bit ints may still arrive quoted.
		if strings.Contains(typ, "Float") {
			switch x {
			case "nan":
				return nil
			case "inf", "-inf":
				return x
			}
			if f, err := strconv.ParseFloat(x, 64); err == nil {
				return f
			}
		}
		return x
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = convert(e, "")
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = convert(e, "")
		}
		return out
	}
	return v
}
