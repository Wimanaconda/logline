// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// DefaultServer is where releases are found: GET <server>/latest or
// <server>/<version> answers the signed manifest, POST
// <server>/<version>/<file> answers the file.
const DefaultServer = "https://logline.cloud/api/releases"

// ServerEnv moves the release server elsewhere (a test server). Nothing
// is gained by pointing it at another host: a manifest must carry the
// issuer's signature, and a file its sum.
const ServerEnv = "LOGLINE_RELEASE_SERVER"

// Server is the release server: ServerEnv when set, else DefaultServer.
func Server() string {
	if s := strings.TrimSpace(os.Getenv(ServerEnv)); s != "" {
		return strings.TrimRight(s, "/")
	}
	return DefaultServer
}

// MaxBinary bounds a release file the client and the upload accept: the
// engine with the agents built in is about 150 MB.
const MaxBinary = 1 << 30

// Client talks to the release server.
type Client struct {
	// URL is the server; "" is Server().
	URL string
	// HTTP is the client; nil uses one without an overall timeout (a
	// download takes as long as it takes) and a 30-second wait for the
	// answer's headers.
	HTTP *http.Client
	// Version is the engine's, for the User-Agent.
	Version string
}

func (c Client) base() string {
	if c.URL != "" {
		return strings.TrimRight(c.URL, "/")
	}
	return Server()
}

func (c Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Transport: egress.TransportWith(egress.PurposeRelease, egress.Options{ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 15 * time.Second})}
}

// ServerError is the release server's refusal: its status and the
// message it gave.
type ServerError struct {
	Host    string
	Status  int
	Message string
}

func (e *ServerError) Error() string {
	return fmt.Sprintf("%s answered %d: %s", e.Host, e.Status, e.Message)
}

// serverError reads the server's {"message"} or {"error"} answer.
func serverError(res *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10)) // best effort: the status says enough without it
	var body struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(raw, &body) // a body that is not JSON leaves the status alone
	msg := body.Message
	if msg == "" {
		msg = body.Error
	}
	if msg == "" {
		msg = http.StatusText(res.StatusCode)
	}
	return &ServerError{Host: res.Request.URL.Host, Status: res.StatusCode, Message: msg}
}

// TruncatedError is a download that ended before the size the server
// announced: the connection was cut.
type TruncatedError struct {
	Name      string
	Got, Want int64
}

func (e *TruncatedError) Error() string {
	return fmt.Sprintf("%s: %d of %d bytes arrived", e.Name, e.Got, e.Want)
}

// Manifest fetches a release's manifest ("latest" or a version) and
// verifies it; an unverified manifest is never returned.
func (c Client) Manifest(ctx context.Context, version string) (*Manifest, error) {
	if version != "latest" && !ValidVersion(version) {
		return nil, fmt.Errorf("%q is not a release version", version)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+"/"+url.PathEscape(version), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "logline/"+c.Version)
	res, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, serverError(res)
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("the release server's manifest: %w", err)
	}
	if err := m.Verify(); err != nil {
		return nil, err
	}
	if version != "latest" && m.Version != version {
		return nil, fmt.Errorf("asked for %s, the server answered %s", version, m.Version)
	}
	return &m, nil
}

// Download fetches one file of a release into w. The request is a POST
// with an empty JSON object: Logline is open source since 1.9.0 and the
// site gives release files to anyone, so no license and no host are
// sent (the site no longer reads the body). progress, when set, is
// called as bytes arrive with the total when the server said it.
func (c Client) Download(ctx context.Context, version, name string, w io.Writer, progress func(done, total int64)) (int64, error) {
	if !ValidVersion(version) {
		return 0, fmt.Errorf("%q is not a release version", version)
	}
	if !nameRE.MatchString(name) {
		return 0, fmt.Errorf("%q is not a release file's name", name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/"+url.PathEscape(version)+"/"+url.PathEscape(name), strings.NewReader("{}"))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "logline/"+c.Version)
	res, err := c.http().Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, serverError(res)
	}
	total := res.ContentLength
	if total > MaxBinary {
		return 0, fmt.Errorf("%s is %d bytes, more than a release file is", name, total)
	}
	var done int64
	buf := make([]byte, 256<<10)
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return done, err
			}
			done += int64(n)
			if done > MaxBinary {
				return done, fmt.Errorf("%s is larger than a release file is", name)
			}
			if progress != nil {
				progress(done, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if total > 0 && done < total {
				return done, fmt.Errorf("%w (%v)", &TruncatedError{Name: name, Got: done, Want: total}, rerr)
			}
			return done, rerr
		}
	}
	if total > 0 && done != total {
		return done, &TruncatedError{Name: name, Got: done, Want: total}
	}
	return done, nil
}
