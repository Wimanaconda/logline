// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package s3 is a small client for S3-compatible object stores (AWS S3,
// MinIO and the like), written for the backup copies: put, head, get,
// delete and list, signed with AWS Signature Version 4. Standard library
// only; path-style URLs (https://endpoint/bucket/key), which every
// compatible store and AWS's regional endpoints accept.
package s3

import (
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- Content-MD5 is what S3 asks for, an integrity check against corruption
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// Config says where the objects go and how to sign for them.
type Config struct {
	// Endpoint is the store's URL, scheme and host only: AWS's regional
	// endpoint, or a MinIO at http://10.0.0.5:9000. Empty means AWS in
	// Region.
	Endpoint string `json:"endpoint,omitempty"`
	// Region is the signing region; us-east-1 when empty (what most
	// compatible stores expect).
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix,omitempty"` // a key prefix inside the bucket, without slashes at the ends
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// Validate checks the configuration without talking to the store.
func (c Config) Validate() error {
	if !bucketRE.MatchString(c.Bucket) {
		return fmt.Errorf("bucket %q: 3 to 63 characters of a-z, 0-9, dot and dash", c.Bucket)
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return errors.New("an access key and a secret key are needed")
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("endpoint %q: a scheme and a host, such as https://s3.eu-west-1.amazonaws.com or http://10.0.0.5:9000", c.Endpoint)
		}
	}
	if strings.ContainsAny(c.Prefix, "\\?#") {
		return fmt.Errorf("prefix %q has characters a key cannot carry", c.Prefix)
	}
	return nil
}

func (c Config) region() string {
	if c.Region == "" {
		return "us-east-1"
	}
	return c.Region
}

func (c Config) endpoint() string {
	if c.Endpoint == "" {
		return "https://s3." + c.region() + ".amazonaws.com"
	}
	return strings.TrimRight(c.Endpoint, "/")
}

func (c Config) prefix() string { return strings.Trim(c.Prefix, "/") }

// Location is the target as people write it: s3://bucket/prefix.
func (c Config) Location() string {
	if p := c.prefix(); p != "" {
		return "s3://" + c.Bucket + "/" + p
	}
	return "s3://" + c.Bucket
}

// Key is the object key for a name under the prefix.
func (c Config) Key(name string) string {
	if p := c.prefix(); p != "" {
		return p + "/" + strings.TrimLeft(name, "/")
	}
	return strings.TrimLeft(name, "/")
}

// Client talks to one bucket.
type Client struct {
	cfg  Config
	HTTP *http.Client
	Now  func() time.Time
}

// New makes a client; the configuration is validated.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, HTTP: egress.Client(egress.PurposeBackup, 30*time.Minute), Now: time.Now}, nil
}

// Config returns the client's configuration.
func (c *Client) Config() Config { return c.cfg }

// Object is one stored object as the store describes it.
type Object struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
}

// ErrNotFound says the object (or the bucket) is not there.
var ErrNotFound = errors.New("not found")

// Error is the store's refusal of a request.
type Error struct {
	Op      string
	Key     string
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	what := e.Op
	if e.Key != "" {
		what += " " + e.Key
	}
	msg := e.Code
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%s: HTTP %d %s", what, e.Status, msg)
}

// Is makes a 404 match ErrNotFound.
func (e *Error) Is(target error) bool {
	return target == ErrNotFound && e.Status == http.StatusNotFound
}

// emptyHash is the SHA-256 of nothing, the payload hash of a request
// without a body.
const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Put stores body as key. size is the body's length and sha256Hex its
// SHA-256, both known before the upload (the backup manifest has them),
// so the payload is signed and the store checks it. The store's ETag is
// compared with the body's MD5 when it is one (a plain single-part
// upload), so a copy that arrived damaged is an error here, not a
// surprise at restore. Objects up to 5 GB; larger ones need a multipart
// upload, which is not built.
func (c *Client) Put(ctx context.Context, key string, body io.Reader, size int64, sha256Hex string) (string, error) {
	if size > 5<<30 {
		return "", fmt.Errorf("put %s: %d bytes is over the 5 GB single upload limit", key, size)
	}
	sum := md5.New() // #nosec G401 -- Content-MD5 is what S3 asks for, an integrity check against corruption
	resp, err := c.do(ctx, "PUT", key, nil, io.TeeReader(body, sum), size, sha256Hex, nil)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	if want := hex.EncodeToString(sum.Sum(nil)); len(etag) == 32 && !strings.EqualFold(etag, want) {
		return etag, fmt.Errorf("put %s: the store's checksum %s differs from the upload's %s", key, etag, want)
	}
	return etag, nil
}

// Head describes an object; ErrNotFound when there is none.
func (c *Client) Head(ctx context.Context, key string) (Object, error) {
	resp, err := c.do(ctx, "HEAD", key, nil, nil, 0, emptyHash, nil)
	if err != nil {
		return Object{}, err
	}
	resp.Body.Close()
	o := Object{Key: key, Size: resp.ContentLength, ETag: strings.Trim(resp.Header.Get("ETag"), `"`)}
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		o.LastModified = t
	}
	return o, nil
}

// Get opens an object for reading; the caller closes it.
func (c *Client) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	resp, err := c.do(ctx, "GET", key, nil, nil, 0, emptyHash, nil)
	if err != nil {
		return nil, 0, err
	}
	return resp.Body, resp.ContentLength, nil
}

// Delete removes an object; one already gone is not an error.
func (c *Client) Delete(ctx context.Context, key string) error {
	resp, err := c.do(ctx, "DELETE", key, nil, nil, 0, emptyHash, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// List returns every object whose key starts with prefix (a full key
// prefix, not relative to the configuration's), sorted by key.
func (c *Client) List(ctx context.Context, prefix string) ([]Object, error) {
	var out []Object
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := c.do(ctx, "GET", "", q, nil, 0, emptyHash, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key          string    `xml:"Key"`
				Size         int64     `xml:"Size"`
				ETag         string    `xml:"ETag"`
				LastModified time.Time `xml:"LastModified"`
			} `xml:"Contents"`
		}
		err = xml.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("list %s: reading the listing: %w", prefix, err)
		}
		for _, o := range page.Contents {
			out = append(out, Object{Key: o.Key, Size: o.Size, ETag: strings.Trim(o.ETag, `"`), LastModified: o.LastModified})
		}
		if !page.IsTruncated || page.NextContinuationToken == "" {
			break
		}
		token = page.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// do sends one signed request and returns the response when the store
// accepted it; a refusal is an *Error with the store's code and message.
func (c *Client) do(ctx context.Context, method, key string, query url.Values, body io.Reader, size int64, payloadHash string, headers map[string]string) (*http.Response, error) {
	u, err := url.Parse(c.cfg.endpoint())
	if err != nil {
		return nil, err
	}
	u.Path = "/" + c.cfg.Bucket
	if key != "" {
		u.Path += "/" + key
	}
	u.RawPath = escapePath(u.Path)
	u.RawQuery = canonicalQuery(query)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	Sign(req, c.cfg.AccessKey, c.cfg.SecretKey, c.cfg.region(), payloadHash, c.Now())
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", strings.ToLower(method), key, err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		e := &Error{Op: strings.ToLower(method), Key: key, Status: resp.StatusCode}
		var body struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		}
		if data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10)); err == nil && xml.Unmarshal(data, &body) == nil {
			e.Code, e.Message = body.Code, body.Message
		}
		return nil, e
	}
	return resp, nil
}

// ---- Signature Version 4 ----------------------------------------------------

// Sign adds the x-amz-date, x-amz-content-sha256 and Authorization
// headers of AWS Signature Version 4 to a request. The signed headers
// are host, the x-amz-* headers, and content-type, content-md5 and range
// when present. payloadHash is the hex SHA-256 of the body.
func Sign(req *http.Request, accessKey, secretKey, region, payloadHash string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	signed := signedHeaders(req)
	canonical := canonicalRequest(req, signed, payloadHash)
	scope := date + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hexSHA256([]byte(canonical))
	key := hmacSHA256([]byte("AWS4"+secretKey), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+strings.Join(signed, ";")+", Signature="+sig)
}

// signedHeaders lists, sorted, the header names a request's signature
// covers.
func signedHeaders(req *http.Request) []string {
	names := []string{"host"}
	for k := range req.Header {
		l := strings.ToLower(k)
		if strings.HasPrefix(l, "x-amz-") || l == "content-type" || l == "content-md5" || l == "range" {
			names = append(names, l)
		}
	}
	sort.Strings(names)
	return names
}

// canonicalRequest renders the request as the signature sees it.
func canonicalRequest(req *http.Request, signed []string, payloadHash string) string {
	var b strings.Builder
	b.WriteString(req.Method)
	b.WriteByte('\n')
	uri := req.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	b.WriteString(uri)
	b.WriteByte('\n')
	b.WriteString(canonicalQuery(req.URL.Query()))
	b.WriteByte('\n')
	for _, name := range signed {
		v := req.Host
		if name != "host" {
			v = strings.Join(req.Header.Values(name), ",")
		}
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(strings.Join(strings.Fields(v), " "))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	b.WriteString(strings.Join(signed, ";"))
	b.WriteByte('\n')
	b.WriteString(payloadHash)
	return b.String()
}

// canonicalQuery encodes query parameters the way the signature wants
// them: sorted, every byte outside the unreserved set percent-encoded.
func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	var parts []string
	for k, vs := range q {
		for _, v := range vs {
			parts = append(parts, escape(k)+"="+escape(v))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

// escapePath encodes a path, keeping the slashes.
func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = escape(s)
	}
	return strings.Join(segs, "/")
}

// escape percent-encodes every byte but the unreserved ones (A-Z a-z
// 0-9 - _ . ~), as RFC 3986 and the signature require; url.PathEscape
// leaves more alone and would not match the store's canonical form.
func escape(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
