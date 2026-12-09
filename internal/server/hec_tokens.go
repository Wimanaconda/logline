// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// The tokens of a HEC input: one per team or application, each with its
// own defaults, the indexes it may write to and an expiry. Secrets are
// answered once, when a token is made, and never again; the list carries
// each token's events in the last hour and day and when it was last
// seen, from the hec_token field the tagging stage puts on every event
// a token sends.

type hecTokenState struct {
	ingest.HECToken
	Events1h  int64      `json:"events_1h"`
	Events24h int64      `json:"events_24h"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

func (s *Server) hecInput(w http.ResponseWriter, r *http.Request) *ingest.Input {
	if !s.inputsWritable(w) {
		return nil
	}
	in, err := s.cfg.Store.Input(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error(), "kind": "not_found"})
		return nil
	}
	if in.Type != ingest.InputHEC {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "input " + in.ID + " is not a HEC input", "kind": "invalid"})
		return nil
	}
	return in
}

func (s *Server) handleHECTokens(w http.ResponseWriter, r *http.Request) {
	in := s.hecInput(w, r)
	if in == nil {
		return
	}
	pub := in.Public()
	out := make([]hecTokenState, len(pub.Tokens))
	for i, t := range pub.Tokens {
		out[i] = hecTokenState{HECToken: t}
	}
	body := map[string]any{"input": in.ID, "tokens": out}
	if r.URL.Query().Get("state") == "1" && len(out) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), dataSourcesTimeout)
		defer cancel()
		st, err := s.hecTokenState(ctx, in.ID)
		if err != nil {
			body["state_error"] = "ClickHouse: " + err.Error()
		} else {
			for i := range out {
				x := st[out[i].Name]
				out[i].Events1h, out[i].Events24h, out[i].LastSeen = x.Events1h, x.Events24h, x.LastSeen
			}
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// hecTokenState counts the last day's events per token name for one
// input, from the fields the tagging stage writes (hec_input, hec_token).
func (s *Server) hecTokenState(ctx context.Context, inputID string) (map[string]hecTokenState, error) {
	table := s.eventsRead()
	q := "SELECT toString(`fields`.`hec_token`) AS t, countIf(`_time` >= now() - INTERVAL 1 HOUR), count(), max(`_time`) FROM " + table +
		" WHERE `_time` >= now() - INTERVAL 1 DAY AND toString(`fields`.`hec_input`) = '" + strings.ReplaceAll(inputID, "'", "\\'") + "' GROUP BY t"
	res, err := s.cfg.SearchClient.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	out := map[string]hecTokenState{}
	for _, row := range res.Rows {
		x := hecTokenState{Events1h: asInt(row, 1), Events24h: asInt(row, 2)}
		if t := asTime(row, 3); t != nil && t.Year() > 1970 {
			x.LastSeen = t
		}
		out[asString(row, 0)] = x
	}
	return out, nil
}

// tokenRequest is what the page or a client sends to make or change a
// token. Pointers tell a field left out from one set empty.
type tokenRequest struct {
	Name       string    `json:"name"`
	Enabled    *bool     `json:"enabled"`
	Index      *string   `json:"index"`
	Sourcetype *string   `json:"sourcetype"`
	Source     *string   `json:"source"`
	Host       *string   `json:"host"`
	Indexes    *[]string `json:"indexes"`
	// Expires is RFC 3339, or "" for never; TTLHours is the alternative
	// the page's menu sends (0 is never).
	Expires  *string `json:"expires"`
	TTLHours int     `json:"ttl_hours"`
}

func (req *tokenRequest) apply(t *ingest.HECToken) error {
	if req.Enabled != nil {
		t.Enabled = *req.Enabled
	}
	if req.Index != nil {
		t.Index = strings.TrimSpace(*req.Index)
	}
	if req.Sourcetype != nil {
		t.Sourcetype = strings.TrimSpace(*req.Sourcetype)
	}
	if req.Source != nil {
		t.Source = strings.TrimSpace(*req.Source)
	}
	if req.Host != nil {
		t.Host = strings.TrimSpace(*req.Host)
	}
	if req.Indexes != nil {
		var list []string
		for _, ix := range *req.Indexes {
			if ix = strings.TrimSpace(ix); ix != "" {
				list = append(list, ix)
			}
		}
		t.Indexes = list // nil when empty: any index
	}
	if req.Expires != nil {
		if *req.Expires == "" {
			t.Expires = nil
		} else {
			at, err := time.Parse(time.RFC3339, *req.Expires)
			if err != nil {
				return fmt.Errorf("expires: %w", err)
			}
			at = at.UTC()
			t.Expires = &at
		}
	} else if req.TTLHours > 0 {
		at := time.Now().UTC().Add(time.Duration(req.TTLHours) * time.Hour).Truncate(time.Second)
		t.Expires = &at
	}
	return nil
}

func (s *Server) handleCreateHECToken(w http.ResponseWriter, r *http.Request) {
	in := s.hecInput(w, r)
	if in == nil {
		return
	}
	var req tokenRequest
	if !decode(w, r, &req) {
		return
	}
	t := ingest.HECToken{Name: strings.TrimSpace(req.Name)}
	if err := req.apply(&t); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	if !s.mayNameReserved(w, r, nil, reservedOfToken(t)) {
		return
	}
	made, err := in.AddToken(t)
	if err == nil {
		err = s.cfg.Store.UpdateInput(*in)
	}
	s.audit(r, "hec.token.create", in.ID, err, map[string]any{"token": t.Name, "index": t.Index, "sourcetype": t.Sourcetype, "indexes": t.Indexes, "expires": t.Expires})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	secret := made.Secret
	pub := *made
	pub.Secret = ""
	// The secret, this once: senders need it, and it is never in the
	// list, the audit log or a later answer.
	writeJSON(w, http.StatusCreated, map[string]any{"token": pub, "secret": secret, "pending": true})
}

func (s *Server) handleUpdateHECToken(w http.ResponseWriter, r *http.Request) {
	in := s.hecInput(w, r)
	if in == nil {
		return
	}
	t := in.FindToken(r.PathValue("name"))
	if t == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no token named " + r.PathValue("name"), "kind": "not_found"})
		return
	}
	var req tokenRequest
	if !decode(w, r, &req) {
		return
	}
	before := *t
	before.Secret = ""
	err := req.apply(t)
	if err == nil && !s.mayNameReserved(w, r, reservedOfToken(before), reservedOfToken(*t)) {
		return
	}
	if err == nil {
		err = s.cfg.Store.UpdateInput(*in)
	}
	after := *t
	after.Secret = ""
	s.audit(r, "hec.token.update", in.ID, err, map[string]any{"token": t.Name, "before": before, "after": after})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": after, "pending": true})
}

func (s *Server) handleDeleteHECToken(w http.ResponseWriter, r *http.Request) {
	in := s.hecInput(w, r)
	if in == nil {
		return
	}
	name := r.PathValue("name")
	err := in.RemoveToken(name)
	if err == nil {
		err = s.cfg.Store.UpdateInput(*in)
	}
	s.audit(r, "hec.token.delete", in.ID, err, map[string]any{"token": name})
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "no token named") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": true})
}
