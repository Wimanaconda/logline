// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"

	"context"
	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/history"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/state"
	"time"
)

// storeBackend is the backend `serve --store` chose; "" reads
// LOGLINE_STORE (engine.env on an installed host), files when unset.
var storeBackend string

func backendName() string {
	if storeBackend != "" {
		return storeBackend
	}
	return envOr(install.StoreEnv, state.BackendFiles)
}

// openState opens the engine's state: the documents every store reads
// and writes. The files backend is the data directory, the one-host
// default; the clickhouse backend is the logline_meta database of the
// engine's ClickHouse, shared by every engine on it (docs/STORE.md).
func openState(dir string) (state.Store, error) {
	switch backendName() {
	case state.BackendFiles:
		st, err := state.OpenFiles(dir)
		if err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
		return st, nil
	case state.BackendClickHouse:
		client, err := ch.Open(defaultDSN(), "")
		if err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st, err := state.OpenClickHouse(ctx, client, state.MetaDatabase, 0)
		if err != nil {
			return nil, fmt.Errorf("state (clickhouse): %w", err)
		}
		return st, nil
	}
	return nil, fmt.Errorf("%s=%q: the backends are files and clickhouse", install.StoreEnv, backendName())
}

// stores are every store on one state, opened the same way by serve
// and by the commands that change what serve serves.
type stores struct {
	state      state.Store
	inputs     *ingest.Store
	dashboards *dashboard.Store
	auth       *auth.Store
	history    *history.Store
	sso        *sso.Store
	retention  *retention.Store
	saved      *saved.Store
	mail       *notify.MailStore
	lookups    *lookup.Store
	macros     *macro.Store
	// extractions are the field extractions of the field extractor.
	extractions *extract.Store
	deploy      *deploy.Registry
	apps        *apps.Manager
	detections  *detections.Store
	inbox       *inbox.Store
	// destinations are where the chat and paging actions send.
	destinations *destinations.Store
	// egress is the outbound proxy and trusted CA setting.
	egress *egress.Store
}

// openStores opens every store on the state in dir.
func openStores(dir string) (*stores, error) {
	st, err := openState(dir)
	if err != nil {
		return nil, err
	}
	s := &stores{state: st}
	s.inputs = ingest.NewStoreOn(st)
	s.inputs.Dir = dir
	s.inputs.Key = masterKey
	s.dashboards = dashboard.OpenStore(st)
	s.history = history.OpenStore(st)
	if s.auth, err = auth.OpenStore(st); err != nil {
		return nil, fmt.Errorf("auth store: %w", err)
	}
	if s.sso, err = sso.OpenStore(st, masterKey); err != nil {
		return nil, fmt.Errorf("sso store: %w", err)
	}
	if s.retention, err = retention.OpenStore(st); err != nil {
		return nil, fmt.Errorf("retention policy: %w", err)
	}
	if s.saved, err = saved.OpenStore(st, masterKey); err != nil {
		return nil, fmt.Errorf("saved searches: %w", err)
	}
	if s.mail, err = notify.OpenMailStore(st, masterKey); err != nil {
		return nil, fmt.Errorf("email settings: %w", err)
	}
	if s.lookups, err = lookup.OpenStore(st); err != nil {
		return nil, fmt.Errorf("lookups: %w", err)
	}
	s.deploy = deploy.New(st)
	s.macros = macro.OpenStore(st)
	s.extractions = extract.Open(st)
	s.detections = detections.Open(st, s.saved)
	s.inbox = inbox.Open(st)
	s.destinations = destinations.Open(st, masterKey)
	s.egress = egress.OpenStore(st, masterKey)
	s.apps = &apps.Manager{St: st, Sourcetypes: s.inputs, Dashboards: s.dashboards, Searches: s.saved, Detections: s.detections, Version: version,
		InUse: func(app string) []string { return connectorInputsOf(s.inputs, app) }}
	return s, nil
}

// connectorInputsOf are the connector inputs that use an app.
func connectorInputsOf(store *ingest.Store, app string) []string {
	inputs, err := store.Inputs()
	if err != nil {
		return []string{"(the inputs do not read: " + err.Error() + ")"}
	}
	var out []string
	for _, in := range inputs {
		if a, _, _ := strings.Cut(in.Connector, "/"); in.Type == ingest.InputConnector && a == app {
			out = append(out, in.ID)
		}
	}
	return out
}

// confgitStores are the stores a configuration restore writes through.
func (s *stores) confgitStores() confgit.Stores {
	return confgit.Stores{Inputs: s.inputs, Dashboards: s.dashboards, Auth: s.auth, SSO: s.sso, Retention: s.retention, Saved: s.saved, Mail: s.mail, Egress: s.egress, Deploy: s.deploy, Lookups: s.lookups, Macros: s.macros, Extractions: s.extractions,
		// On the host the rules are written as the commit has them: no
		// trial and no self-check, the operator is on the host.
		Firewall: func(data []byte) error { return restoreFirewallHost(s.state, data) }}
}

// openAuth opens the auth store alone, for the account and role commands.
func openAuth(dir string) (*auth.Store, error) {
	st, err := openState(dir)
	if err != nil {
		return nil, err
	}
	return auth.OpenStore(st)
}

// openRetention opens the retention store alone.
func openRetention(dir string) (*retention.Store, error) {
	st, err := openState(dir)
	if err != nil {
		return nil, err
	}
	return retention.OpenStore(st)
}
