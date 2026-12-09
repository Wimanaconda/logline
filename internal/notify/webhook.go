// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/Wimanaconda/logline/internal/egress"
)

// WebhookTimeout bounds one POST.
const WebhookTimeout = 15 * time.Second

// ValidateURL checks a webhook URL: http or https with a host.
func ValidateURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("url: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("the url must start with http:// or https://")
	}
	if u.Host == "" {
		return errors.New("the url has no host")
	}
	return nil
}

// Redact is a webhook URL as the runs and the API show it: the scheme
// and host, since the path often carries the secret.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "webhook"
	}
	return u.Scheme + "://" + u.Host
}

// Webhook POSTs the payload as JSON and expects a 2xx.
func Webhook(ctx context.Context, rawURL string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, WebhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "logline-alert")
	resp, err := egress.Client(egress.PurposeWebhook, 0).Do(req)
	if err != nil {
		if pe := egress.AsPolicy(err); pe != nil {
			// The address policy's refusal names its rule and the
			// setting; the transport's wrapping adds nothing to it.
			return fmt.Errorf("%s: %w", Redact(rawURL), pe)
		}
		return fmt.Errorf("%s: %w", Redact(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, AnswerBytes)) // best effort: the status is the error, the body a hint
		text := AnswerHint(snippet)
		if text != "" {
			text = ": " + text
		}
		return fmt.Errorf("%s answered %d%s", Redact(rawURL), resp.StatusCode, text)
	}
	return nil
}

// AnswerBytes is how much of a refusing answer's body a run's error
// keeps (#416): enough for "invalid token", too little for a webhook
// pointed at an internal page to read it back.
const AnswerBytes = 64

// AnswerHint is the start of an answer's body as an error carries it:
// at most AnswerBytes bytes, control characters (line breaks included)
// replaced by spaces, invalid UTF-8 dropped, trimmed.
func AnswerHint(b []byte) string {
	if len(b) > AnswerBytes {
		b = b[:AnswerBytes]
	}
	s := strings.ToValidUTF8(string(b), "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}
