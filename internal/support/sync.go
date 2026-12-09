// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The conversation on a case (docs/SELF-LOGGING.md, "The conversation"):
// the engine asks the service for the threads of the cases it opened,
// and posts the replies people write on the About page. Both requests
// prove the opener as the confirmation of a bundle does: the case's
// claim code.

// The states of a case.
const (
	// StateOpen is a new case nobody answered.
	StateOpen = "open"
	// StateAnswered is a case staff replied to; the next word is the
	// deployment's.
	StateAnswered = "answered"
	// StateWaiting is a case the deployment replied to; the next word
	// is staff's.
	StateWaiting = "waiting"
	// StateClosed is a closed case; a reply opens it again.
	StateClosed = "closed"
)

// The authors of a reply.
const (
	// AuthorStaff is the Logline team.
	AuthorStaff = "staff"
	// AuthorAccount is the deployment: an engine account, or the
	// account on logline.cloud that claimed the case.
	AuthorAccount = "account"
)

// Limits the service states for the conversation.
const (
	// MaxClaims is how many claim codes one sync may carry.
	MaxClaims = 50
	// MaxReplyText is the longest reply the service takes.
	MaxReplyText = 20000
	// MaxReplyName is the longest name a reply may carry.
	MaxReplyName = 80
	// MinPoll is the shortest interval the engine asks at, whatever the
	// service says.
	MinPoll = time.Minute
	// DefaultPoll is the interval when the service names none.
	DefaultPoll = 10 * time.Minute
)

// Reply is one message on a case.
type Reply struct {
	// ID grows over time: the replies with an id above the last one
	// seen are the new ones.
	ID int64 `json:"id"`
	// Author is staff or account.
	Author string `json:"author"`
	// Name is a display name or a role word, never an address.
	Name string    `json:"name,omitempty"`
	Text string    `json:"text"`
	At   time.Time `json:"at"`
}

// Thread is one case with its replies, oldest first.
type Thread struct {
	ID        string    `json:"id"`
	State     string    `json:"state"`
	Subject   string    `json:"subject"`
	URL       string    `json:"url"`
	UpdatedAt time.Time `json:"updated_at"`
	Replies   []Reply   `json:"replies"`
}

// Claim names a case by its claim code.
type Claim struct {
	ID    string `json:"id"`
	Claim string `json:"claim"`
}

// Opener proves who opened a case: the case's claim code.
type Opener struct {
	Claim string
}

// SyncAnswer is the service's answer to a sync.
type SyncAnswer struct {
	// Cases are the open cases and those closed in the last 14 days,
	// newest first.
	Cases []Thread `json:"cases"`
	// PollSeconds is how often the service would like to be asked while
	// a case is not closed.
	PollSeconds int `json:"poll_seconds"`
}

// Poll is the interval the answer asks for, never under MinPoll.
func (a SyncAnswer) Poll() time.Duration {
	if a.PollSeconds <= 0 {
		return DefaultPoll
	}
	return max(time.Duration(a.PollSeconds)*time.Second, MinPoll)
}

// ReplyAnswer is the service's answer to a reply: the reply as stored
// and the case's state after it.
type ReplyAnswer struct {
	Reply Reply  `json:"reply"`
	State string `json:"state"`
}

// ErrNoOpener is a sync or a reply without a claim code: the service
// would refuse it, so it is not sent.
var ErrNoOpener = errors.New("there is no claim code to ask about the cases with")

type syncRequest struct {
	Claims []Claim `json:"claims,omitempty"`
}

// Sync asks the service for the threads of the cases named by claims;
// claims past MaxClaims are left out. A refusal is a *ServerError, a 429
// carrying the wait the service asked for.
func (s Sender) Sync(ctx context.Context, claims []Claim) (SyncAnswer, error) {
	req := syncRequest{Claims: claims}
	if len(req.Claims) > MaxClaims {
		req.Claims = req.Claims[:MaxClaims]
	}
	if len(req.Claims) == 0 {
		return SyncAnswer{}, ErrNoOpener
	}
	var ans SyncAnswer
	status, err := s.postJSON(ctx, SyncURL(s.Server()), req, &ans)
	if err != nil {
		return SyncAnswer{}, err
	}
	if status != http.StatusOK {
		return SyncAnswer{}, fmt.Errorf("the service answered %d to the sync", status)
	}
	for i := range ans.Cases {
		if ans.Cases[i].ID == "" {
			return SyncAnswer{}, errors.New("the service answered a case without an id")
		}
	}
	return ans, nil
}

type replyRequest struct {
	Text  string `json:"text"`
	Name  string `json:"name,omitempty"`
	Claim string `json:"claim,omitempty"`
}

// CheckReply checks a reply's text against the service's limits and
// returns it trimmed.
func CheckReply(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", errors.New("a reply needs a text")
	}
	if n := utf8.RuneCountInString(text); n > MaxReplyText {
		return "", fmt.Errorf("the reply is %d characters; the limit is %d", n, MaxReplyText)
	}
	return text, nil
}

// Reply posts a reply to a case as name (the engine account that wrote
// it; "" lets the service choose). The opener is the case's claim code.
// An unknown case, or one this opener did not open, is a *ServerError
// with status 404.
func (s Sender) Reply(ctx context.Context, caseID, text, name string, opener Opener) (ReplyAnswer, error) {
	text, err := CheckReply(text)
	if err != nil {
		return ReplyAnswer{}, err
	}
	if caseID == "" || strings.ContainsAny(caseID, "/?#") {
		return ReplyAnswer{}, fmt.Errorf("%q is not a case id", caseID)
	}
	req := replyRequest{Text: text, Name: cutRunes(strings.TrimSpace(name), MaxReplyName)}
	if opener.Claim == "" {
		return ReplyAnswer{}, ErrNoOpener
	}
	req.Claim = opener.Claim
	var ans ReplyAnswer
	status, err := s.postJSON(ctx, RepliesURL(s.Server(), caseID), req, &ans)
	if err != nil {
		return ReplyAnswer{}, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return ReplyAnswer{}, fmt.Errorf("the service answered %d to the reply", status)
	}
	return ans, nil
}

// SyncURL is the sync's address: the cases endpoint with /sync.
func SyncURL(server string) string {
	return strings.TrimRight(server, "/") + "/sync"
}

// RepliesURL is the address of a case's replies.
func RepliesURL(server, id string) string {
	return strings.TrimRight(server, "/") + "/" + id + "/replies"
}

// retryAfter reads a Retry-After header in seconds; an HTTP date is
// taken too. 0 for none or a value it cannot read.
func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}
