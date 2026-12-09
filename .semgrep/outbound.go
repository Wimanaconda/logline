// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Test cases for outbound.yml (`semgrep --test`). Not built: the go tool
// skips directories that begin with a dot.
package notify

import (
	"crypto/tls"
	"net/http"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

func postWebhook(req *http.Request) (*http.Response, error) {
	// ruleid: logline-http-outside-egress
	return http.DefaultClient.Do(req)
}

func fetchFeed(url string) (*http.Response, error) {
	// ruleid: logline-http-outside-egress
	return http.Get(url)
}

func ownClient() *http.Client {
	// ruleid: logline-http-outside-egress
	return &http.Client{Timeout: 10 * time.Second}
}

func ownTransport(cfg *tls.Config) *http.Client {
	// ruleid: logline-http-outside-egress
	tr := &http.Transport{TLSClientConfig: cfg}
	// ruleid: logline-http-outside-egress
	return &http.Client{Transport: tr}
}

func egressClient() *http.Client {
	// ok: logline-http-outside-egress
	return egress.Client(egress.PurposeWebhook, 30*time.Second)
}

func egressTransport() *http.Client {
	// ok: logline-http-outside-egress
	return &http.Client{Timeout: time.Minute, Transport: egress.Transport(egress.PurposeIntel)}
}

func directWithCA(cfg *tls.Config) *http.Client {
	tr := egress.Direct().Clone()
	tr.TLSClientConfig = cfg
	// ok: logline-http-outside-egress
	return &http.Client{Timeout: 4 * time.Second, Transport: tr}
}
