// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Entra's groups overage (docs/AUTH.md, "SSO sign-in"; D131-7). When a
// user is in more groups than fit in a token, Entra leaves the groups
// claim out and says so with _claim_names (or hasgroups); Microsoft's
// guidance is to read the memberships from Microsoft Graph, relying only
// on the overage claim's presence. The engine does that with the
// sign-in's own access token: the signed-in user's memberships need only
// the delegated User.Read.

// DefaultGraphURL is Microsoft Graph's global endpoint.
const DefaultGraphURL = "https://graph.microsoft.com"

// MaxGraphGroups bounds the groups read from Graph, and MaxGraphPages the
// pages.
const (
	MaxGraphGroups = 5000
	MaxGraphPages  = 10
)

// overage says the claims declare that the groups did not fit.
func overage(claims map[string]any, groupsClaim string) bool {
	if names, ok := claims["_claim_names"].(map[string]any); ok {
		if _, over := names[groupsClaim]; over {
			return true
		}
	}
	return claims["hasgroups"] == true
}

// readsGraph says the provider reads the groups from Graph on an overage.
func (p Provider) readsGraph() bool { return p.GraphGroups || p.Preset == PresetEntra }

// graphGroups reads the signed-in user's group memberships, direct and
// transitive, from Graph with the access token: each group's object id
// and, when Graph returns it, its display name. It follows
// @odata.nextLink only on the Graph host it started from.
func (o *OIDC) graphGroups(ctx context.Context, p Provider, accessToken string) ([]string, error) {
	if accessToken == "" {
		return nil, errors.New("the token response has no access token to read the groups from Microsoft Graph with")
	}
	base := strings.TrimRight(o.GraphURL, "/")
	if base == "" {
		base = DefaultGraphURL
	}
	start, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	next := base + "/v1.0/me/transitiveMemberOf/microsoft.graph.group?$count=true&$select=id,displayName&$top=999"
	var groups []string
	seen := map[string]bool{}
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			groups = append(groups, s)
		}
	}
	for page := 0; next != "" && page < MaxGraphPages && len(groups) < MaxGraphGroups; page++ {
		u, err := url.Parse(next)
		if err != nil || u.Scheme != start.Scheme || u.Host != start.Host {
			return nil, fmt.Errorf("Microsoft Graph's next page is not on %s", start.Host)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		// The OData cast needs the advanced query headers.
		req.Header.Set("ConsistencyLevel", "eventual")
		req.Header.Set("Accept", "application/json")
		resp, err := o.client(p).Do(req)
		if err != nil {
			return nil, fmt.Errorf("Microsoft Graph: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("Microsoft Graph: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			var e struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			_ = json.Unmarshal(body, &e) // best effort: the status alone says enough
			msg := fmt.Sprintf("Microsoft Graph answered %s", resp.Status)
			if e.Error.Code != "" {
				msg += ": " + e.Error.Code + " " + e.Error.Message
			}
			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
				msg += "; the application needs the delegated permission User.Read, and User.Read among the provider's scopes"
			}
			return nil, errors.New(msg)
		}
		var out struct {
			Value []struct {
				ID          string `json:"id"`
				DisplayName string `json:"displayName"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("Microsoft Graph's answer: %w", err)
		}
		for _, g := range out.Value {
			add(g.ID)
			add(g.DisplayName)
		}
		next = out.Next
	}
	if len(groups) > MaxGraphGroups {
		groups = groups[:MaxGraphGroups]
	}
	return groups, nil
}
