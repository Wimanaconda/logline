// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/exec"
)

// The terminal's searches as someone (docs/AUTH.md, "Terminal"; D131-5).
// With a token the search goes to the engine's API and runs with the
// token's access, under the caps, audited there; with --as the terminal
// plans with that account's indexes. Without either it reads every
// index, as root's way in, and says so on stderr.

// apiToken is --token, or LOGLINE_TOKEN.
func (f *searchFlags) apiToken() string {
	if f.token != "" {
		return f.token
	}
	return os.Getenv("LOGLINE_TOKEN")
}

// indexAccess is the index access a terminal search runs with: the
// account's for --as, else every index with a note on stderr.
func (f *searchFlags) indexAccess() ([]string, error) {
	if f.as == "" {
		fmt.Fprintln(os.Stderr, "logline: searching every index, as the engine: the terminal reads ClickHouse directly; --token or --as <user> searches as someone (docs/AUTH.md, Terminal)")
		return auth.EveryIndex(), nil
	}
	st, err := openState(defaultDataDir())
	if err != nil {
		return nil, err
	}
	store, err := auth.OpenStore(st)
	if err != nil {
		return nil, fmt.Errorf("auth store: %w", err)
	}
	a, err := store.Access(f.as)
	if err != nil {
		return nil, fmt.Errorf("--as %s: %w", f.as, err)
	}
	if !a.Can(auth.CapSearch) {
		return nil, fmt.Errorf("--as %s: the account may not search", f.as)
	}
	return a.Indexes, nil
}

// apiClient is the HTTP client for --url: the system's roots and --ca;
// --insecure skips the check, only for a loopback address.
func (f *searchFlags) apiClient() (*http.Client, error) {
	u, err := url.Parse(f.url)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("--url %q: an http or https URL of the engine", f.url)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if f.ca != "" {
		pem, err := os.ReadFile(f.ca)
		if err != nil {
			return nil, fmt.Errorf("--ca: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca %s: no certificate in it", f.ca)
		}
		cfg.RootCAs = pool
	}
	if f.insecure {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("--insecure is for the engine on this host (localhost, 127.0.0.1); give --ca for another")
		}
		cfg.InsecureSkipVerify = true // #nosec G402 -- loopback only, to this host's own engine, asked for by name
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("--url: a token goes over https unless the engine is on this host")
		}
	}
	// The CLI to the engine the operator names, trusting its CA; the environment's proxy, as egress's environment mode.
	// nosemgrep: logline-http-outside-egress
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment}}, nil
}

// runRemote sends the search to the engine's API with the token and
// prints the answer as runSearch prints a local one.
func runRemote(f *searchFlags, q string) error {
	client, err := f.apiClient()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"query": q, "earliest": f.earliest, "latest": f.latest, "limit": f.limit, "tz": f.tz}) // cannot fail: plain values
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(f.url, "/")+"/api/search", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+f.apiToken())
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "certificate") {
			return fmt.Errorf("%w\n(give --ca with the engine's certificate, or --insecure for the engine on this host)", err)
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
	if err != nil {
		return err
	}
	var out struct {
		Columns []string   `json:"columns"`
		Rows    []exec.Row `json:"rows"`
		Error   string     `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("the engine answered %s: %.200s", resp.Status, raw)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the engine answered %s: %s", resp.Status, out.Error)
	}
	table := &exec.Table{Columns: out.Columns, Rows: out.Rows}
	switch f.format {
	case "json":
		return printJSON(table)
	case "csv":
		return printCSV(table)
	}
	printTable(table)
	fmt.Fprintf(os.Stderr, "%d result(s) in %s through %s\n", len(table.Rows), time.Since(start).Round(time.Millisecond), f.url)
	return nil
}
