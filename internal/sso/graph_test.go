// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

// fakeGraph answers /me/transitiveMemberOf as Graph does: the groups in
// pages of two, with the next page's link, for the access token the fake
// issuer handed out.
func fakeGraph(t *testing.T, groups [][2]string, status int) (*httptest.Server, *[]*http.Request) {
	var seen []*http.Request
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		if status != 200 {
			w.WriteHeader(status)
			fmt.Fprint(w, `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}`)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer at-") || r.URL.Path != "/v1.0/me/transitiveMemberOf/microsoft.graph.group" {
			w.WriteHeader(401)
			return
		}
		page := 0
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		out := map[string]any{"value": []map[string]any{}}
		for i := page * 2; i < len(groups) && i < page*2+2; i++ {
			g := map[string]any{"id": groups[i][0]}
			if groups[i][1] != "" {
				g["displayName"] = groups[i][1]
			}
			out["value"] = append(out["value"].([]map[string]any), g)
		}
		if (page+1)*2 < len(groups) {
			out["@odata.nextLink"] = fmt.Sprintf("%s/v1.0/me/transitiveMemberOf/microsoft.graph.group?page=%d", srv.URL, page+1)
		}
		json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func signInWith(t *testing.T, o *sso.OIDC, p sso.Provider) sso.Identity {
	t.Helper()
	ctx := context.Background()
	authURL, state, err := o.Begin(ctx, p, redirect, false)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := ssotest.Authorize(t, authURL)
	id, err := o.Complete(ctx, p, state, state, code)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestEntraOverage: a token that says the groups did not fit has them
// read from Microsoft Graph, by id and display name, across pages; a
// provider that does not read Graph, or a Graph that refuses, leaves the
// groups empty with a warning that says why (D131-7).
func TestEntraOverage(t *testing.T) {
	idp := ssotest.New(t)
	delete(idp.Claims, "groups")
	idp.Claims["_claim_names"] = map[string]any{"groups": "src1"}
	idp.Claims["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": "https://graph.windows.net/legacy/getMemberObjects"}}
	graph, seen := fakeGraph(t, [][2]string{{"0760b6cf-0001", "Logline Admins"}, {"3b2b0c93-0002", ""}, {"9a1c-0003", "Ops"}}, 200)
	o := sso.NewOIDC()
	o.GraphURL = graph.URL
	p := idp.Provider()
	p.Preset = sso.PresetEntra

	id := signInWith(t, o, p)
	if strings.Join(id.Groups, ",") != "0760b6cf-0001,Logline Admins,3b2b0c93-0002,9a1c-0003,Ops" {
		t.Errorf("groups = %v", id.Groups)
	}
	if len(*seen) != 2 || (*seen)[0].Header.Get("ConsistencyLevel") != "eventual" || !strings.Contains((*seen)[0].URL.RawQuery, "%24select=id%2CdisplayName") && !strings.Contains((*seen)[0].URL.RawQuery, "$select=id,displayName") {
		t.Errorf("graph requests: %d %v", len(*seen), (*seen)[0].URL)
	}
	if w := strings.Join(id.Warnings, "; "); !strings.Contains(w, "5 were read from Microsoft Graph") || strings.Contains(w, "default role") {
		t.Errorf("warnings: %v", id.Warnings)
	}

	// hasgroups (the implicit flow's sign) counts too.
	delete(idp.Claims, "_claim_names")
	idp.Claims["hasgroups"] = true
	if id := signInWith(t, o, p); len(id.Groups) != 5 {
		t.Errorf("hasgroups: %v", id.Groups)
	}

	// Another preset without graph_groups does not call Graph.
	before := len(*seen)
	p.Preset = sso.PresetGeneric
	if id := signInWith(t, o, p); len(id.Groups) != 0 || len(*seen) != before {
		t.Errorf("a provider without graph_groups: %v, %d calls", id.Groups, len(*seen)-before)
	}
	p.GraphGroups = true
	if id := signInWith(t, o, p); len(id.Groups) != 5 {
		t.Errorf("graph_groups set: %v", id.Groups)
	}

	// Graph refuses: no groups, and the warning names the permission.
	refusing, _ := fakeGraph(t, nil, 403)
	o.GraphURL = refusing.URL
	id = signInWith(t, o, p)
	if w := strings.Join(id.Warnings, "; "); len(id.Groups) != 0 || !strings.Contains(w, "Authorization_RequestDenied") || !strings.Contains(w, "User.Read") || !strings.Contains(w, "default role") {
		t.Errorf("refused: %v %v", id.Groups, id.Warnings)
	}

	// A next page on another host is not followed with the token.
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"value":[{"id":"g1"}],"@odata.nextLink":"https://graph.evil.example/v1.0/steal"}`)
	}))
	defer evil.Close()
	o.GraphURL = evil.URL
	if id := signInWith(t, o, p); len(id.Groups) != 0 || !strings.Contains(strings.Join(id.Warnings, " "), "next page is not on") {
		t.Errorf("a next link elsewhere: %v %v", id.Groups, id.Warnings)
	}
}
