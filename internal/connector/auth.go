// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/oauth2/jwt"
)

// authorizer signs a request just before it is sent.
type authorizer interface {
	authorize(ctx context.Context, r *http.Request, body []byte) error
}

func newAuthorizer(a Auth, v vars, hc *http.Client) (authorizer, error) {
	switch a.Type {
	case AuthNone:
		return noAuth{}, nil
	case AuthHeader:
		return headerAuth{name: a.Name, value: v.render(a.Value, nil)}, nil
	case AuthQuery:
		return queryAuth{name: a.Name, value: v.render(a.Value, nil)}, nil
	case AuthBasic:
		return basicAuth{user: v.render(a.Username, nil), pass: v.render(a.Password, nil)}, nil
	case AuthOAuth2:
		tokenURL := v.render(a.TokenURL, nil)
		if !strings.HasPrefix(tokenURL, "https://") {
			return nil, errors.New("the token URL is not https")
		}
		cc := &clientcredentials.Config{ClientID: v.render(a.ClientID, nil), ClientSecret: v.render(a.ClientSecret, nil), TokenURL: tokenURL, Scopes: a.Scopes}
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, hc)
		return tokenAuth{src: oauth2.ReuseTokenSource(nil, cc.TokenSource(ctx))}, nil
	case AuthGoogle:
		var key struct {
			Type        string `json:"type"`
			ClientEmail string `json:"client_email"`
			PrivateKey  string `json:"private_key"`
			KeyID       string `json:"private_key_id"`
			TokenURI    string `json:"token_uri"`
		}
		if err := json.Unmarshal([]byte(v.render(a.Key, nil)), &key); err != nil {
			return nil, errors.New("the service account key is not the JSON key file")
		}
		if key.ClientEmail == "" || key.PrivateKey == "" {
			return nil, errors.New("the service account key has no client_email or private_key")
		}
		if key.TokenURI == "" {
			key.TokenURI = "https://oauth2.googleapis.com/token"
		}
		if !strings.HasPrefix(key.TokenURI, "https://") {
			return nil, errors.New("the key's token_uri is not https")
		}
		jc := &jwt.Config{Email: key.ClientEmail, PrivateKey: []byte(key.PrivateKey), PrivateKeyID: key.KeyID, Scopes: a.Scopes, TokenURL: key.TokenURI, Subject: v.render(a.Subject, nil)}
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, hc)
		return tokenAuth{src: oauth2.ReuseTokenSource(nil, jc.TokenSource(ctx))}, nil
	case AuthAWSSig4:
		return &awsSigner{region: v.render(a.Region, nil), service: a.Service, access: v.render(a.AccessKey, nil),
			secret: v.render(a.SecretKey, nil), session: v.render(a.SessionToken, nil), now: time.Now}, nil
	case AuthDuo:
		return &duoSigner{ikey: v.render(a.IntegrationKey, nil), skey: v.render(a.SecretKey, nil), now: time.Now}, nil
	}
	return nil, fmt.Errorf("auth type %q", a.Type)
}

type noAuth struct{}

func (noAuth) authorize(context.Context, *http.Request, []byte) error { return nil }

type headerAuth struct{ name, value string }

func (h headerAuth) authorize(_ context.Context, r *http.Request, _ []byte) error {
	r.Header.Set(h.name, h.value)
	return nil
}

type queryAuth struct{ name, value string }

func (q queryAuth) authorize(_ context.Context, r *http.Request, _ []byte) error {
	qs := r.URL.Query()
	qs.Set(q.name, q.value)
	r.URL.RawQuery = qs.Encode()
	return nil
}

type basicAuth struct{ user, pass string }

func (b basicAuth) authorize(_ context.Context, r *http.Request, _ []byte) error {
	r.SetBasicAuth(b.user, b.pass)
	return nil
}

// tokenAuth is a bearer token from an OAuth 2.0 token source, renewed
// before it expires.
type tokenAuth struct{ src oauth2.TokenSource }

func (t tokenAuth) authorize(_ context.Context, r *http.Request, _ []byte) error {
	tok, err := t.src.Token()
	if err != nil {
		return fmt.Errorf("getting a token: %w", err)
	}
	tok.SetAuthHeader(r)
	return nil
}

// awsSigner signs with AWS Signature Version 4, as AWS's documentation of
// the signing process describes it.
type awsSigner struct {
	region, service, access, secret, session string
	now                                      func() time.Time
}

func (s *awsSigner) authorize(_ context.Context, r *http.Request, body []byte) error {
	t := s.now().UTC()
	amzDate := t.Format("20060102T150405Z")
	date := t.Format("20060102")
	r.Header.Set("X-Amz-Date", amzDate)
	if s.session != "" {
		r.Header.Set("X-Amz-Security-Token", s.session)
	}
	payload := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payload[:])
	// The signed headers: host, content-type and every x-amz-* header.
	headers := map[string]string{"host": r.URL.Host}
	if r.Host != "" {
		headers["host"] = r.Host
	}
	for k, v := range r.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			headers[lk] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{r.Method, awsPath(r.URL, s.service), awsQuery(r.URL.Query()), canonHeaders.String(), signed, payloadHex}, "\n")
	cr := sha256.Sum256([]byte(canonical))
	scope := date + "/" + s.region + "/" + s.service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(cr[:])
	key := awsHMAC([]byte("AWS4"+s.secret), date)
	key = awsHMAC(key, s.region)
	key = awsHMAC(key, s.service)
	key = awsHMAC(key, "aws4_request")
	sig := hex.EncodeToString(awsHMAC(key, toSign))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.access+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
	return nil
}

func awsHMAC(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data)) // cannot fail: a hash takes every write
	return h.Sum(nil)
}

// awsEscape is the URI encoding of the signing process: everything but
// the unreserved characters, upper-case hex.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// awsPath is the canonical URI: each segment encoded, twice for every
// service but S3.
func awsPath(u *url.URL, service string) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		raw, err := url.PathUnescape(s)
		if err != nil {
			raw = s
		}
		e := awsEscape(raw)
		if service != "s3" {
			e = awsEscape(e)
		}
		segs[i] = e
	}
	return strings.Join(segs, "/")
}

func awsQuery(q url.Values) string {
	type kv struct{ k, v string }
	var all []kv
	for k, vs := range q {
		for _, v := range vs {
			all = append(all, kv{awsEscape(k), awsEscape(v)})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].k != all[j].k {
			return all[i].k < all[j].k
		}
		return all[i].v < all[j].v
	})
	parts := make([]string, len(all))
	for i, x := range all {
		parts[i] = x.k + "=" + x.v
	}
	return strings.Join(parts, "&")
}

// duoSigner signs as Duo's Admin API documents its request signing,
// version 5: the canonical text is the date, the method in upper case,
// the host in lower case, the path, the parameters sorted and encoded as
// RFC 3986 wants (~ unreserved, the encoding awsQuery makes), the
// SHA-512 of the body and the SHA-512 of the X-Duo-* headers (none here,
// so the hash of nothing), one a line; HMAC-SHA512 with the secret key,
// in hex, is the password of an HTTP basic authorization whose user is
// the integration key. The Date header carries the date the signature
// used.
type duoSigner struct {
	ikey, skey string
	now        func() time.Time
}

func (s *duoSigner) authorize(_ context.Context, r *http.Request, body []byte) error {
	date := s.now().UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700")
	r.Header.Set("Date", date)
	host := r.URL.Host
	if r.Host != "" {
		host = r.Host
	}
	sig := duoSign(s.skey, duoCanonical(date, r.Method, host, r.URL.Path, r.URL.Query(), body, nil))
	r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(s.ikey+":"+sig)))
	return nil
}

// duoCanonical is the version 5 canonical text.
func duoCanonical(date, method, host, path string, q url.Values, body []byte, xDuo map[string]string) string {
	bodySum := sha512.Sum512(body)
	names := make([]string, 0, len(xDuo))
	lower := map[string]string{}
	for k, v := range xDuo {
		names = append(names, strings.ToLower(k))
		lower[strings.ToLower(k)] = v
	}
	sort.Strings(names)
	var hdr []string
	for _, k := range names {
		hdr = append(hdr, k, lower[k])
	}
	hdrSum := sha512.Sum512([]byte(strings.Join(hdr, "\x00")))
	return strings.Join([]string{date, strings.ToUpper(method), strings.ToLower(host), path, awsQuery(q), hex.EncodeToString(bodySum[:]), hex.EncodeToString(hdrSum[:])}, "\n")
}

// duoSign is the hex HMAC-SHA512 of the canonical text.
func duoSign(skey, canonical string) string {
	h := hmac.New(sha512.New, []byte(skey))
	h.Write([]byte(canonical)) // cannot fail: a hash takes every write
	return hex.EncodeToString(h.Sum(nil))
}
