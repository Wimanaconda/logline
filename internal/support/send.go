// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/egress"
)

// DefaultServer is where support cases are opened.
const DefaultServer = "https://logline.cloud/api/support/cases"

// ServerEnv names the environment variable that moves the support
// endpoint elsewhere (a test server).
const ServerEnv = "LOGLINE_SUPPORT_SERVER"

// MaxBundleBytes is the size the service takes for a bundle; a larger
// one is refused here before anything is sent.
const MaxBundleBytes = 64 << 20

// The kinds of a case.
const (
	// KindBundle is a diagnostic bundle with a description; the bundle
	// is required.
	KindBundle = "bundle"
	// KindBug is a bug report: the panic banner's or a failing check's
	// text, with a bundle when the person ticked it.
	KindBug = "bug"
	// KindMessage is a message to the maintainers, no bundle.
	KindMessage = "message"
)

// Limits the service states for the subject and the text, checked here
// so the person sees the refusal before the upload.
const (
	MaxSubject = 200
	MaxText    = 20000
)

// Case is what one send carries. Since 1.9.0 Logline needs no license,
// so a case carries no license and no host fingerprint: the service
// answers a claim code, which attaches the case to an account on
// logline.cloud and proves this host opened it.
type Case struct {
	Kind    string
	Subject string
	Text    string
	// Parts names the bundle's parts, for the case's record.
	Parts []string
	// Bundle is the archive's path, "" for none.
	Bundle string
}

// Receipt is the service's answer: the case, its page, and the claim
// code that proves this host opened it.
type Receipt struct {
	ID    string `json:"id"`
	URL   string `json:"url"`
	Claim string `json:"claim,omitempty"`
}

// ServerError is a refusal from the service, with its message as the
// service wrote it.
type ServerError struct {
	Status  int
	Message string
	// RetryAfter is how long a 429 asks the caller to wait, from its
	// Retry-After header; 0 when it named none.
	RetryAfter time.Duration
}

func (e *ServerError) Error() string { return e.Message }

// UploadError says the case was opened but the bundle did not reach it:
// the upload or its confirmation failed. The case stays open without
// a bundle; the person is told so with the case's link.
type UploadError struct {
	Receipt Receipt
	Err     error
}

func (e *UploadError) Error() string {
	return "case " + e.Receipt.ID + " is open, but the bundle did not reach it: " + e.Err.Error()
}

func (e *UploadError) Unwrap() error { return e.Err }

// Sender posts cases.
type Sender struct {
	// URL is the endpoint; "" is ServerEnv when set, else DefaultServer.
	URL string
	// HTTP is the client; nil uses one with a five-minute timeout, the
	// time a 64 MiB upload may take on a slow line.
	HTTP    *http.Client
	Version string
}

// Server is the endpoint this sender posts to.
func (s Sender) Server() string {
	if s.URL != "" {
		return s.URL
	}
	if v := os.Getenv(ServerEnv); v != "" {
		return v
	}
	return DefaultServer
}

// Validate checks a case against the service's limits without sending
// it: the kind, the subject and text lengths, and that a bundle case
// has a bundle under the cap.
func Validate(c Case) (bundleSize int64, err error) {
	switch c.Kind {
	case KindBundle, KindBug, KindMessage:
	default:
		return 0, fmt.Errorf("unknown kind %q: a case is a bundle, a bug or a message", c.Kind)
	}
	if strings.TrimSpace(c.Subject) == "" {
		return 0, errors.New("a subject is needed")
	}
	if n := utf8.RuneCountInString(c.Subject); n > MaxSubject {
		return 0, fmt.Errorf("the subject is %d characters; the limit is %d", n, MaxSubject)
	}
	if strings.TrimSpace(c.Text) == "" {
		return 0, errors.New("a text is needed")
	}
	if n := utf8.RuneCountInString(c.Text); n > MaxText {
		return 0, fmt.Errorf("the text is %d characters; the limit is %d", n, MaxText)
	}
	if c.Bundle == "" {
		if c.Kind == KindBundle {
			return 0, errors.New("a bundle case needs a bundle")
		}
		return 0, nil
	}
	st, err := os.Stat(c.Bundle)
	if err != nil {
		return 0, err
	}
	if st.Size() > MaxBundleBytes {
		return 0, fmt.Errorf("the bundle is %.1f MiB; the service takes up to %d MiB: narrow --since or leave a part out", float64(st.Size())/(1<<20), MaxBundleBytes>>20)
	}
	return st.Size(), nil
}

// openRequest is step one's JSON body.
type openRequest struct {
	Kind        string   `json:"kind"`
	Subject     string   `json:"subject"`
	Text        string   `json:"text"`
	Version     string   `json:"version,omitempty"`
	Parts       []string `json:"parts,omitempty"`
	BundleBytes int64    `json:"bundle_bytes,omitempty"`
}

// openAnswer is step one's answer: the receipt and, for a bundle, where
// to put it.
type openAnswer struct {
	Receipt
	Upload *struct {
		URL     string            `json:"url"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		Expires string            `json:"expires"`
	} `json:"upload,omitempty"`
}

// completeRequest is step three's JSON body: the archive's size and
// digest, and the opener's proof: the claim code.
type completeRequest struct {
	BundleBytes int64  `json:"bundle_bytes"`
	SHA256      string `json:"sha256"`
	Claim       string `json:"claim,omitempty"`
}

// Send opens the case and, when there is a bundle, uploads it and
// confirms it: the service's route takes JSON only, so the archive goes
// straight to storage through the signed URL the service answers, and
// a third request tells the service it is there. A refusal of the
// first step is a *ServerError with the service's message; a failure
// after it is an *UploadError carrying the receipt, since the case is
// open; anything else (no route, a timeout) is the transport's error.
func (s Sender) Send(ctx context.Context, c Case) (Receipt, error) {
	size, err := Validate(c)
	if err != nil {
		return Receipt{}, err
	}
	req := openRequest{Kind: c.Kind, Subject: c.Subject, Text: c.Text, Version: s.Version}
	if c.Bundle != "" {
		req.Parts, req.BundleBytes = c.Parts, size
	}
	var ans openAnswer
	status, err := s.postJSON(ctx, s.Server(), req, &ans)
	if err != nil {
		return Receipt{}, err
	}
	if (status != http.StatusCreated && status != http.StatusOK) || ans.ID == "" {
		return Receipt{}, fmt.Errorf("the service answered %d without a case id", status)
	}
	rc := ans.Receipt
	if c.Bundle == "" {
		return rc, nil
	}
	if ans.Upload == nil || ans.Upload.URL == "" {
		return rc, &UploadError{Receipt: rc, Err: errors.New("the service gave no upload address for the bundle")}
	}
	sum, err := fileSHA256(c.Bundle)
	if err != nil {
		return rc, &UploadError{Receipt: rc, Err: err}
	}
	if err := s.putFile(ctx, ans.Upload.Method, ans.Upload.URL, ans.Upload.Headers, c.Bundle, size); err != nil {
		return rc, &UploadError{Receipt: rc, Err: err}
	}
	done := completeRequest{BundleBytes: size, SHA256: sum, Claim: rc.Claim}
	var fin Receipt
	if status, err := s.postJSON(ctx, CompleteURL(s.Server(), rc.ID), done, &fin); err != nil {
		return rc, &UploadError{Receipt: rc, Err: err}
	} else if status != http.StatusOK {
		return rc, &UploadError{Receipt: rc, Err: fmt.Errorf("the service answered %d to the confirmation", status)}
	}
	return rc, nil
}

// CompleteURL is step three's address for a case: the cases endpoint
// with the id and /complete appended.
func CompleteURL(server, id string) string {
	return strings.TrimRight(server, "/") + "/" + id + "/complete"
}

func (s Sender) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return egress.Client(egress.PurposeSupport, 5*time.Minute)
}

// postJSON posts v and decodes a 2xx answer into out; a 4xx or 5xx is a
// *ServerError with the body's message.
func (s Sender) postJSON(ctx context.Context, url string, v any, out any) (int, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "logline/"+s.Version)
	res, err := s.client().Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20)) // best effort: a truncated body fails the parse below
	if res.StatusCode >= 400 {
		se := serverError(res.StatusCode, raw)
		if res.StatusCode == http.StatusTooManyRequests {
			se.RetryAfter = retryAfter(res.Header.Get("Retry-After"))
		}
		return res.StatusCode, se
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return res.StatusCode, fmt.Errorf("the service answered %d with a body that is not JSON", res.StatusCode)
		}
	}
	return res.StatusCode, nil
}

// putFile uploads the archive to the signed address with the headers
// the service named, the length known so the request is not chunked.
func (s Sender) putFile(ctx context.Context, method, url string, headers map[string]string, path string, size int64) error {
	f, err := os.Open(path) // #nosec G304 -- the bundle being sent, which the bundle step made
	if err != nil {
		return err
	}
	defer f.Close()
	if method == "" {
		method = http.MethodPut
	}
	req, err := http.NewRequestWithContext(ctx, method, url, f)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/gzip")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "logline/"+s.Version)
	res, err := s.client().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10)) // best effort: the body only decorates the error
	if res.StatusCode >= 300 {
		return fmt.Errorf("the upload answered %d %s", res.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// serverError reads {"message": ...} (or {"error": ...}) from a refusal.
func serverError(status int, raw []byte) *ServerError {
	var e struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(raw, &e) // a non-JSON body is reported by status below
	msg := e.Message
	if msg == "" {
		msg = e.Error
	}
	if msg == "" {
		msg = fmt.Sprintf("%d %s", status, http.StatusText(status))
	}
	return &ServerError{Status: status, Message: msg}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- the bundle being sent, which the bundle step made
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ClaimSentence is what the sender of a case is told with its claim
// code.
const ClaimSentence = "sign in at logline.cloud/account/support/claim to attach this case to your account"
