// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/Wimanaconda/logline/internal/spl"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/acme"
	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/hec"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/selfmetrics"
	"github.com/Wimanaconda/logline/internal/server"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/summary"
	"github.com/Wimanaconda/logline/internal/support"
	"github.com/Wimanaconda/logline/internal/vuln"
)

func serveCmd(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", envOr("LOGLINE_ADDR", "127.0.0.1:8000"), "listen address (default $LOGLINE_ADDR)")
	dsn := fs.String("dsn", defaultDSN(), "ClickHouse HTTP URL")
	db := fs.String("db", "logline", "ClickHouse database")
	data := fs.String("data", defaultDataDir(), "data directory: inputs, sourcetypes, dashboards, users, sessions, audit log")
	storeFlag := fs.String("store", envOr(install.StoreEnv, state.BackendFiles), "where the state lives: files (the data directory, one engine) or clickhouse (logline_meta, shared by every engine on it; docs/STORE.md) (default $LOGLINE_STORE)")
	lim, err := searchLimits()
	if err != nil {
		return err
	}
	maxEvents := fs.Int("max-events", lim.Events, "hard cap on raw events per search (default $LOGLINE_MAX_EVENTS)")
	timeout := fs.Duration("timeout", lim.EngineTimeout(), "search timeout; past it the engine kills the query (default $LOGLINE_SEARCH_TIMEOUT plus a margin)")
	certFile := fs.String("tls-cert", os.Getenv("LOGLINE_TLS_CERT"), "TLS certificate file; with --tls-key, serve HTTPS (default $LOGLINE_TLS_CERT)")
	keyFile := fs.String("tls-key", os.Getenv("LOGLINE_TLS_KEY"), "TLS private key file (default $LOGLINE_TLS_KEY)")
	acmeDomains := fs.String("acme-domains", os.Getenv("LOGLINE_ACME_DOMAINS"), "comma-separated DNS names to get a public certificate for from an ACME CA; the certificate files above are then the fallback (default $LOGLINE_ACME_DOMAINS)")
	acmeEmail := fs.String("acme-email", os.Getenv("LOGLINE_ACME_EMAIL"), "the ACME account's contact; setting it accepts the CA's terms of service (default $LOGLINE_ACME_EMAIL)")
	acmeDir := fs.String("acme-dir", os.Getenv("LOGLINE_ACME_DIR"), "where ACME keeps its account, certificates and the exported current.crt and current.key (default $LOGLINE_ACME_DIR or <data>/acme)")
	acmeURL := fs.String("acme-directory", os.Getenv("LOGLINE_ACME_DIRECTORY"), "the CA's directory URL (default $LOGLINE_ACME_DIRECTORY, else Let's Encrypt)")
	acmeHTTP := fs.String("acme-http", os.Getenv("LOGLINE_ACME_HTTP"), "also listen here for HTTP-01 challenges and redirect the rest to https, e.g. 0.0.0.0:80; empty answers TLS-ALPN-01 on the main port only (default $LOGLINE_ACME_HTTP)")
	metricsEvery := fs.Duration("metrics-interval", envDuration("LOGLINE_METRICS_INTERVAL", selfmetrics.DefaultInterval), "how often to sample the host, the services and ClickHouse into index=_metrics; 0 turns it off (default $LOGLINE_METRICS_INTERVAL)")
	secureCookies := fs.Bool("secure-cookies", false, "mark the session cookie Secure even without --tls-cert (behind a TLS proxy)")
	// --license and --license-server (and $LOGLINE_LICENSE in engine.env)
	// are accepted and ignored: Logline needs no license since 1.9.0.
	// They go away in 2.0.
	fs.String("license", "", "ignored: Logline is open source and needs no license since 1.9.0 (goes away in 2.0)")
	fs.String("license-server", "", "ignored: there is no license check-in since 1.9.0 (goes away in 2.0)")
	supportServer := fs.String("support-server", envOr(support.ServerEnv, support.DefaultServer), "where support cases are opened from the UI (default $"+support.ServerEnv+")")
	clusterCA := fs.String("cluster-ca", envOr("LOGLINE_CLUSTER_CA", "/etc/logline/tls/ca.crt"), "on a cluster node, the CA the other nodes' ClickHouse certificates chain to (default $LOGLINE_CLUSTER_CA)")
	// What the Inputs page applies with: the settings `logline vector
	// apply` takes, from engine.env on an installed host.
	vectorOut := fs.String("vector-config", os.Getenv("LOGLINE_VECTOR_CONFIG"), "directory of vector.yaml and secrets.json the Inputs page writes (default $LOGLINE_VECTOR_CONFIG or <data>/vector)")
	vectorCH := fs.String("vector-ch-endpoint", envOr("LOGLINE_VECTOR_CH_ENDPOINT", "http://127.0.0.1:8123"), "ClickHouse URL as Vector sees it (default $LOGLINE_VECTOR_CH_ENDPOINT)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*certFile == "") != (*keyFile == "") {
		return fmt.Errorf("--tls-cert and --tls-key go together")
	}
	logger := logx.New(os.Stderr, logx.Format())
	// The agents' builds (docs/AGENT.md): a broken set is logged and
	// none offered, rather than the engine not starting.
	agentBuilds, err := agentbuilds.Load(os.Getenv("LOGLINE_AGENT_DIR"))
	if err != nil {
		logger.Error("agent builds not offered", "err", err.Error())
		agentBuilds = nil
	}
	ownCert := *certFile
	var acmeMgr *acme.Manager
	if *acmeDomains != "" {
		if *acmeDir == "" {
			*acmeDir = filepath.Join(*data, "acme")
		}
		var err error
		acmeMgr, err = acme.New(acme.Options{Domains: strings.Split(*acmeDomains, ","), Email: *acmeEmail, CacheDir: *acmeDir, DirectoryURL: *acmeURL, FallbackCert: *certFile, FallbackKey: *keyFile, Logger: logger})
		if err != nil {
			return err
		}
		// What the engine serves is what the HEC front and Vector's
		// listeners get: the exported files, the fallback until the CA
		// has answered.
		*certFile, *keyFile = acmeMgr.CertFile(), acmeMgr.KeyFile()
	}

	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if v, err := client.Ping(ctx); err != nil {
		logger.Warn("ClickHouse is not reachable yet", "dsn", ch.Redact(*dsn), "err", err.Error())
	} else {
		logger.Info("ClickHouse connected", "version", v, "dsn", ch.Redact(*dsn), "database", *db)
	}
	cancel()

	if err := os.MkdirAll(*data, 0o750); err != nil {
		return err
	}
	// What the last `logline install` did, once, into index=_internal
	// (the journal input turns this line into an event).
	if _, err := install.LogInstallSummary(logger, filepath.Join(*data, install.InstallSummaryFile)); err != nil {
		logger.Warn("install summary", "err", err.Error())
	}
	storeBackend = *storeFlag
	all, err := openStores(*data)
	if err != nil {
		return err
	}
	store := all.inputs
	if cs, ok := all.state.(*state.ClickHouse); ok {
		cs.OnError = func(err error) {
			logger.Warn("state: the poll of logline_meta failed; serving from memory", "err", err.Error())
		}
	}
	logger.Info("state store", "backend", *storeFlag)
	// The outbound proxy and trusted CAs (docs/OUTBOUND.md): every
	// outbound call reads the setting from here on; ClickHouse's host and
	// the cluster's nodes never go through a proxy (D-PX-5).
	// The allow-list's lines go to the engine's log (index=_internal);
	// each read of the setting refreshes the copy root writes
	// ClickHouse's proxy configuration from (egress.CacheFile).
	egress.SetLogger(logger)
	egressCache := filepath.Join(*data, egress.CacheFile)
	egress.Default.OnLoad(func(s egress.Settings) {
		if err := egress.WriteCache(egressCache, s); err != nil {
			logger.Warn("the outbound setting's copy for ClickHouse could not be written", "file", egressCache, "err", err.Error())
		}
	})
	if err := egress.Use(all.egress); err != nil {
		logger.Warn("the outbound setting could not be read in full; what could be read applies", "err", egress.Redact(err.Error()))
	}
	egress.SetAlwaysDirect(alwaysDirectHosts(*dsn))
	// The outbound address policy (#416) refuses this deployment's own
	// service ports on its own addresses, whatever the feature.
	egress.SetProtectedPorts(protectedPorts(*addr, *dsn))
	if r := egress.Default.RouteOf(release.Server()); r.Via == "proxy" {
		logger.Info("outbound calls go through a proxy", "mode", egress.Default.Settings().Proxy.Mode, "proxy", r.Proxy)
	}
	if masterKey != nil {
		logger.Info("master key loaded; stored secrets are encrypted with it", "from", masterKeySource)
	} else {
		logger.Warn("no master key; HEC tokens and SSO secrets are stored in the clear", "hint", "set "+secrets.EnvVar+" to a key file (logline install makes one on a host)")
	}
	if n, err := store.EncryptSecrets(); err != nil {
		return fmt.Errorf("inputs store: %w (restore master.key from a backup, or give each HEC input new tokens: logline inputs tokens reset <input>)", err)
	} else if n > 0 {
		logger.Info("encrypted the HEC token secrets in inputs.json with the master key", "inputs", n)
	}
	authStore := all.auth
	authStore.OnError = func(err error) { logger.Error("auth store write failed", "data", *data, "err", err.Error()) }
	dashboards, hist, ssoStore, retentionStore, savedStore, mailStore, lookupStore := all.dashboards, all.history, all.sso, all.retention, all.saved, all.mail, all.lookups
	// Every query is parsed with its macros expanded (D131-6).
	spl.SetMacroExpander(all.macros.Expand)
	lookupStore.Key = masterKey // a URL lookup's header value is sealed with it
	reconciler := retention.New(retentionStore, client, *db, logger)
	reconciler.ColdVolume = func() string { return install.ColdVolume(install.Paths{Root: "/"}) }
	audit := auth.NewAudit(*data)
	// The configuration history: without git the engine runs without it
	// and the Health page says so.
	// On a cluster node the engines elect a leader (below); the things
	// one engine must run ask leads.
	var lease *cluster.Lease
	var holder func() (string, bool, error)
	leads := func() bool { return lease == nil || lease.Held() }
	var picker *cluster.Picker
	node := ""
	// eventsTable is where this node writes events: Vector's sink, the
	// self-monitoring samples and a saved search's index action.
	eventsTable := "events"
	if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
		lease = &cluster.Lease{Store: all.state, Node: loc.This}
		holder = lease.Holder
		node = loc.This
		reconciler.Leader = leads
		if t := install.EventsTable(&loc); t != "events" {
			// On a cluster node Vector and the engine write through the
			// Distributed table over the shards (docs/CLUSTER.md, "Shards"),
			// so a host's events sit on one shard; on an ingest node it is
			// the only way in. `cluster init` and the join create it; a
			// node from before shards gets it here, before the Vector
			// follower renders the sink.
			eventsTable = t
			ectx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := client.Exec(ectx, schema.DistributedStatement(*db, install.ClusterName)); err != nil {
				logger.Warn("the Distributed table over the shards is not in place; Vector's writes through it fail until it is", "table", *db+"."+schema.DistributedTable, "err", err.Error())
			}
			cancel()
		}
	}
	history, err := confgit.Open(context.Background(), confgit.Options{DataDir: *data, State: all.state, Logger: logger, Leader: leads})
	if err != nil {
		logger.Error("configuration history off", "dir", filepath.Join(*data, confgit.DirName), "err", err.Error())
		history = nil
	} else if history.Err() != nil {
		logger.Warn("configuration history off: "+history.Err().Error(), "fix", "apt install git openssh-client, then restart the engine")
		history = nil
	}
	audit.OnError = func(err error) { logger.Error("audit log write failed", "err", err.Error()) }
	if pw, created, err := authStore.EnsureAdmin(); err != nil {
		return err
	} else if created {
		fmt.Fprintf(os.Stderr, "\n"+
			"  First run: created the admin account.\n"+
			"    username: admin\n"+
			"    password: %s\n"+
			"  Sign in and change it; this password is not stored and will not be shown again.\n\n", pw)
		audit.Log(auth.AuditEvent{Event: "user.create", Actor: "system", Via: "cli", Target: "admin", OK: true, Details: map[string]any{"role": "admin", "first_run": true}})
	}

	// The firewall (docs/FIREWALL.md): the rules from the store, read
	// now so the listeners start with them, then every ten seconds; the
	// last good copy is kept in the data directory for a store outage.
	fwNode := node
	if fwNode == "" {
		fwNode = "local"
	}
	fw := firewall.New(firewall.Options{
		State: all.state, CacheFile: filepath.Join(*data, firewall.CacheFile), Node: fwNode, Logger: logger,
		Proxies: ssoStore.TrustedProxies,
		// LOGLINE_FIREWALL=off in engine.env: the break-glass of a node
		// whose store cannot be written.
		Off: strings.EqualFold(os.Getenv(firewall.EnvVar), "off"),
		Audit: func(event string, details map[string]any) {
			audit.Log(auth.AuditEvent{Event: event, Actor: "system", Via: "engine", Target: firewall.Doc, OK: true, Details: details})
			if history != nil {
				history.Enqueue(confgit.Change{Event: event, Target: firewall.Doc, Actor: "system", Via: "engine"})
			}
		},
	})
	fwctx, fwcancel := context.WithTimeout(context.Background(), 15*time.Second)
	fw.Load(fwctx)
	fwcancel()
	tls := *certFile != "" || acmeMgr != nil
	if !tls && !isLoopback(*addr) {
		msg := "TLS is off on a non-loopback address; passwords and session cookies travel in the clear. Use --tls-cert/--tls-key or a TLS proxy."
		if doc, _ := fw.Document(); len(doc.Scopes[firewall.ScopeUI].Allow) == 0 {
			msg += " The firewall's ui scope has no allow list either, so anyone who reaches the host can try (Settings, Firewall)."
		}
		logger.Warn(msg, "addr", *addr)
	}
	searches := searchClient(client)
	if searches == client {
		logger.Warn("no search user configured (LOGLINE_CH_SEARCH_USER); searches run as the main ClickHouse user, without the search profile's limits")
	} else {
		logger.Info("searches run as the ClickHouse search user", "user", searches.User())
	}
	if lease != nil {
		// Searches bind to a replica: this node's while it is fit, else
		// another data node's ClickHouse over HTTPS with the tenant's CA.
		picker = &cluster.Picker{Local: cluster.Replica{Node: lease.Node, Local: true, Client: client, Search: searches}, Database: *db, Logger: logger}
		if caPEM, err := os.ReadFile(*clusterCA); err != nil {
			logger.Warn("cluster CA not readable; searches stay on this node's replica", "path", *clusterCA, "err", err.Error())
		} else {
			// On a cluster of shards the leader applies the retention
			// policy on one in-step replica of every shard.
			reconciler.Shards = func() []retention.Target {
				if !picker.ReadsShards() {
					return nil
				}
				var ts []retention.Target
				for _, pk := range picker.ShardPicks() {
					t := retention.Target{Shard: pk.Shard, Node: pk.Replica.Node, Client: pk.Replica.Client}
					if !pk.OK {
						t.Node, t.Err = "", fmt.Sprintf("no replica of the shard is in step (answering, writable, no more than %d s behind)", cluster.LagMax)
					}
					ts = append(ts, t)
				}
				return ts
			}
			clientCert := install.EngineClientCert(install.Paths{Root: "/"})
			picker.Open = func(n cluster.Node) (cluster.Replica, error) {
				base := "https://" + net.JoinHostPort(n.Addr, strconv.Itoa(cluster.HTTPSPort))
				c, err := client.ForServer(base).WithCA(caPEM)
				if err != nil {
					return cluster.Replica{}, err
				}
				s, err := searches.ForServer(base).WithCA(caPEM)
				if err != nil {
					return cluster.Replica{}, err
				}
				// The engine's own certificate for the other nodes, which
				// ask for one once the cluster is strict (docs/CLUSTER.md,
				// "Encrypting the cluster's own traffic"); read from disk at
				// each handshake, so a rotation needs no restart.
				return cluster.Replica{Client: c.WithClientCert(clientCert), Search: s.WithClientCert(clientCert)}, nil
			}
		}
	}
	// The HEC front: the engine listens on each HEC input's port (TLS
	// with its own certificate when the input asks) and forwards to
	// Vector's source on loopback, so /raw's query parameters and
	// channel-less clients work as they do against Splunk.
	// Resource protection (docs/RESOURCE-PROTECTION.md): this node's
	// disks and memory, watched every few seconds; a critical one halts
	// new events (the HEC front, the agents, Vector's inputs) or rolls
	// off the oldest days, as the settings say. The server makes the
	// hold real once it exists (srv below).
	var srv *server.Server
	resGuard := guard.New(guard.Options{
		Node: node, State: all.state, Logger: logger,
		Prober:  &guard.HostProber{Uses: guardUses(*data), Client: client, DB: *db},
		Planner: &guard.Planner{Client: client, DB: *db, ColdVolume: install.ColdVolume(install.Paths{Root: "/"}), State: all.state, Node: node},
		Audit: func(event string, details map[string]any) {
			audit.Log(auth.AuditEvent{Event: event, Actor: "system", Via: "engine", Target: guard.SettingsDoc, OK: true, Details: details})
		},
		OnHold: func(h guard.Hold) {
			if srv != nil {
				srv.GuardHold(h)
			}
		},
		Shed: func(ctx context.Context) string {
			if srv == nil {
				return ""
			}
			return srv.GuardShed(ctx)
		},
		UDPDropped: func(ctx context.Context) (int64, bool) {
			if srv == nil {
				return 0, false
			}
			return srv.GuardUDPDropped(ctx)
		},
		Vector: func() string {
			if srv == nil {
				return ""
			}
			return srv.GuardVector()
		},
		Exported: func() []string {
			if p, err := retentionStore.Policy(); err == nil {
				return p.Export
			}
			return nil
		},
		// The guard's first start on this node watches what is already
		// past critical without acting, so an upgrade halts nothing that
		// ran before it (D448-21).
		GraceOnStart: guard.FirstStart(all.state, node, unguardedAt()),
	})
	front := hec.New(hec.Options{Logger: logger, CertFile: *certFile, KeyFile: *keyFile, Load: store.Inputs, Firewall: fw, Halt: resGuard.Halted, HaltRetry: guard.RetryAfter})
	vs := vectorSettings(*data, *vectorOut, *vectorCH, *db, eventsTable, *certFile, *keyFile)
	vs.Front = front
	cfg := server.Config{
		Client: client, SearchClient: searches, Database: *db, EventsTable: eventsTable, Store: store, StoreBackend: *storeFlag, Dashboards: dashboards, History: hist, Auth: authStore, Audit: audit, SSO: ssoStore, Version: version, Logger: logger,
		MaxEvents: *maxEvents, Timeout: *timeout, Limits: lim, SecureCookies: tls || *secureCookies,
		// LOGLINE_HSTS=off: no Strict-Transport-Security (docs/AUTH.md,
		// "Sessions"); LOGLINE_REQUEST_BUDGET: the expensive endpoints'
		// calls a minute (docs/SEARCH-LIMITS.md, "Budgets").
		NoHSTS: os.Getenv(server.HSTSEnv) == "off", BudgetPerMinute: requestBudget(os.Getenv(server.BudgetEnv)),
		Vector: vs, ConfGit: history, Retention: reconciler, Saved: savedStore, Mail: mailStore, Lookups: lookupStore, Macros: all.macros, Extractions: all.extractions, Deploy: all.deploy, Apps: all.apps, Detections: all.detections, Inbox: all.inbox, Destinations: all.destinations, SupportServer: *supportServer,
		Replicas: picker, Leader: leads, LeaseHolder: holder, Node: node, ClusterState: all.state, State: all.state,
		// Jobs that end are kept in ClickHouse (docs/JOBS.md).
		KeepJobs: true,
		// LOGLINE_UPDATE_CHECK=off: a host that must not call out never
		// asks logline.cloud for the newest release (#357).
		UpdateCheck: os.Getenv(server.UpdateCheckEnv),
		// The GeoIP database iplocation reads (docs/LOOKUPS.md, "GeoIP");
		// uploads wait under the data directory.
		GeoIP: &geoip.Manager{State: all.state, DB: *db, Dir: *data, Logger: logger},
		// The threat intelligence feeds and their indicators
		// (docs/INTEL.md); a feed's secret is sealed with the master key.
		Intel:  &intel.Manager{State: all.state, DB: *db, Key: masterKey, Logger: logger},
		Egress: all.egress,
		// The Unusual activity alerts and their baselines
		// (docs/BASELINES.md).
		Baselines: &baseline.Manager{State: all.state, DB: *db, Logger: logger},
		// The platform's own vulnerabilities (docs/VULNERABILITIES.md):
		// its components checked against OSV.dev, on the leader.
		Vulns: &vuln.Manager{State: all.state, Logger: logger},
		// The summaries searches read in place of the events
		// (docs/SUMMARIES.md); their fills run on the leader.
		Summaries: &summary.Manager{State: all.state, Database: *db, Logger: logger},
		// Who may connect (docs/FIREWALL.md), shared with the HEC front.
		Firewall: fw,
		Guard:    resGuard,
	}
	if acmeMgr != nil {
		cfg.TLSConfig = acmeMgr.TLSConfig()
		cfg.ACMEDirectory = *acmeURL
		if cfg.ACMEDirectory == "" {
			cfg.ACMEDirectory = acme.LetsEncrypt
		}
	}
	cfg.AgentBuilds = agentBuilds
	caPath := install.Paths{Root: "/"}.CACert()
	cfg.AgentTrust = func() (string, bool) { return agentbuilds.Trust(caPath, ownCert, acmeMgr != nil) }
	cfg.AgentPin = func() string {
		if acmeMgr != nil || ownCert == "" {
			return ""
		}
		return agentbuilds.Pin(ownCert)
	}
	srv = server.New(cfg)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	guardDone := make(chan struct{})
	go func() {
		defer close(guardDone)
		resGuard.Run(ctx)
	}()
	// The lookups' ClickHouse tables are made to match the store once at
	// start, best effort: a lookup whose table is still missing is pushed
	// when a search first uses it.
	go func() {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		pushed, dropped, err := (&lookup.Syncer{Store: lookupStore, Client: client, DB: *db}).Reconcile(rctx)
		if err != nil {
			logger.Warn("lookup tables not reconciled with ClickHouse; a lookup's table is pushed when a search first uses it", "pushed", pushed, "dropped", dropped, "err", err.Error())
			return
		}
		if pushed > 0 || dropped > 0 {
			logger.Info("lookup tables reconciled", "pushed", pushed, "dropped", dropped)
		}
		// GeoIP dictionaries of a database no longer loaded go, here.
		local := geoip.Node{Name: "local", Client: client}
		if err := cfg.GeoIP.Tidy(rctx, local); err != nil {
			logger.Warn("GeoIP dictionaries not tidied; a load or a search does it", "err", err.Error())
		}
		// The loaded database's dictionaries are loaded now rather than
		// by the first search that uses iplocation (a City database
		// takes a minute or so).
		if _, err := cfg.GeoIP.Resolve(rctx, []geoip.Node{local}); err != nil && !errors.Is(err, chsql.ErrNoGeoIP) {
			logger.Warn("the GeoIP database is not ready here; a search with iplocation says why", "err", err.Error())
		}
		// Likewise the threat intelligence build's dictionaries.
		ilocal := intel.Node{Name: "local", Client: client}
		if err := cfg.Intel.Tidy(rctx, ilocal); err != nil {
			logger.Warn("threat intelligence dictionaries not tidied; a build does it", "err", err.Error())
		}
		if _, err := cfg.Intel.Resolve(rctx, []intel.Node{ilocal}); err != nil && !errors.Is(err, chsql.ErrNoIntel) {
			logger.Warn("the threat intelligence indicators are not ready here; a search with ioc says why", "err", err.Error())
		}
	}()
	acmeDone := make(chan struct{})
	close(acmeDone)
	if acmeMgr != nil {
		acmeDone = make(chan struct{})
		go func() {
			defer close(acmeDone)
			acmeMgr.Run(ctx)
		}()
		logger.Info("ACME on", "domains", *acmeDomains, "dir", *acmeDir, "http01", *acmeHTTP, "fallback", acmeMgr.Status().Exported == false)
		if *acmeHTTP != "" {
			hs := &http.Server{Addr: *acmeHTTP, Handler: acmeMgr.HTTPHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10}
			go func() {
				if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("ACME: the HTTP-01 listener failed; the CA can still use TLS-ALPN-01 on the main port", "addr", *acmeHTTP, "err", err)
				}
			}()
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				hs.Shutdown(sctx) // best effort: the process is ending
			}()
		}
	}
	// Reconciled now, after every apply through the engine, and every ten
	// seconds so an apply from the command line is picked up too.
	frontDone := make(chan struct{})
	go func() {
		defer close(frontDone)
		front.Run(ctx, 10*time.Second)
	}()
	// The firewall follows the store, looks its names up again and
	// writes this node's peers for the preview.
	firewallDone := make(chan struct{})
	go func() {
		defer close(firewallDone)
		fw.Run(ctx)
	}()
	// On a cluster node the engine takes part in the leader election
	// (docs/CLUSTER.md): whoever holds the lease runs the things one
	// engine must run; the lease is given up at shutdown.
	leaseDone := make(chan struct{})
	close(leaseDone)
	reconcileDone := make(chan struct{})
	close(reconcileDone)
	pickDone := make(chan struct{})
	close(pickDone)
	followDone := make(chan struct{})
	close(followDone)
	versionsDone := make(chan struct{})
	close(versionsDone)
	if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err != nil {
		logger.Warn("cluster.json not readable; this engine stays out of the leader election", "err", err.Error())
	} else if ok {
		leaseDone = make(chan struct{})
		// A drained data node stays out of the election (D318-2): the
		// reconciler below says when the membership drains it or puts it
		// back.
		var drained atomic.Bool
		if self := loc.Self(); self != nil {
			drained.Store(self.IsDrained())
		}
		if self := loc.Self(); self != nil && self.Has(cluster.RoleData) {
			go func() {
				defer close(leaseDone)
				runLease(ctx, lease, drained.Load, logger)
			}()
		} else {
			// An ingest node holds no events and never leads: the leader's
			// work (retention, backups, schedules) belongs on a data node.
			close(leaseDone)
			logger.Info("this node holds no events and does not stand for leader")
		}
		// The membership reconciler keeps this node's ClickHouse
		// configuration in step with the nodes that join and leave; the
		// root helper writes the files, ClickHouse reloads them.
		helper := install.HelperClient{SocketPath: install.Paths{Root: "/"}.HelperSocket()}
		rec := &cluster.Reconciler{Store: all.state, Logger: logger, Self: loc.This, Apply: func(ctx context.Context, m cluster.Membership) error {
			if n := m.Node(loc.This); n != nil {
				drained.Store(n.IsDrained())
			}
			data, err := m.Marshal()
			if err != nil {
				return err
			}
			// A new address of this node's own restarts its ClickHouse
			// in the helper (cluster set-address), which takes a while.
			actx, cancel := context.WithTimeout(ctx, 4*time.Minute)
			defer cancel()
			resp, err := helper.Do(actx, install.HelperRequest{Action: "cluster-apply", Data: string(data)})
			if err != nil {
				return err
			}
			if !resp.OK {
				return errors.New(resp.Error)
			}
			if resp.Output != "nothing changed" {
				logger.Info("cluster configuration rewritten", "changed", resp.Output)
				if err := client.Exec(ctx, "SYSTEM RELOAD CONFIG"); err != nil {
					logger.Warn("SYSTEM RELOAD CONFIG after the cluster configuration changed; ClickHouse reloads it on its own within a minute", "err", err.Error())
				}
			}
			if picker != nil {
				picker.SetMembership(m)
			}
			return nil
		}}
		reconcileDone = make(chan struct{})
		go func() {
			defer close(reconcileDone)
			rec.Run(ctx)
		}()
		// Each node records what it runs, for the upgrade's checks,
		// `cluster status`, the Cluster page and doctor (D234-5); a
		// witness's record, left in Keeper by its upgrade, is copied in.
		versionsDone = make(chan struct{})
		go func() {
			defer close(versionsDone)
			// The Cluster page's upgrade of a node runs on that node: this
			// engine takes the requests addressed to it from the store and
			// runs them through its own helper (docs/decisions/UPGRADE-UI.md).
			go srv.RunClusterUpgrades(ctx, loc.This)
			runNodeVersions(ctx, all.state, client, loc, version, logger)
		}()
		if picker != nil {
			picker.SetMembership(loc.Membership)
			pickDone = make(chan struct{})
			go func() {
				defer close(pickDone)
				picker.Run(ctx)
			}()
			// On a cluster of shards the leader records which node backs
			// up each shard: itself for its own, the replica it finds
			// furthest ahead for the others (docs/CLUSTER.md, "Shards").
			go recordBackupNodes(ctx, all.state, picker, lease, leads, logger)
		}
		// Each node's Vector follows the inputs applied on any engine
		// (docs/CLUSTER.md, "Ingest on every node").
		followDone = make(chan struct{})
		go func() {
			defer close(followDone)
			srv.FollowVector(ctx, 10*time.Second)
		}()
		logger.Info("cluster node", "cluster", loc.Name, "node", loc.This, "nodes", len(loc.Nodes))
	}
	// The retention policy goes on the events table at start, every
	// fifteen minutes (a hand edit, a restore, the command line) and
	// right after a change through the API.
	retentionDone := make(chan struct{})
	go func() {
		defer close(retentionDone)
		reconciler.Run(ctx, 15*time.Minute)
	}()
	// The newest release, asked for on start and every twelve hours by
	// the leader, and the notice of an upgrade or a rollback the signed-in
	// users see, followed to its end (docs/decisions/UPGRADE-NOTICES.md).
	go srv.RunUpdateCheck(ctx)
	go srv.RunUpgradeNotices(ctx)
	// The connector inputs poll their APIs, on the leader.
	connectorsDone := make(chan struct{})
	go func() {
		defer close(connectorsDone)
		srv.RunConnectors(ctx)
	}()
	// URL lookups are fetched on their schedules, by the leader.
	fetchDone := make(chan struct{})
	go func() {
		defer close(fetchDone)
		srv.RunLookupFetches(ctx)
	}()
	// The scheduled searches and alerts run at their minute; a run in
	// flight at shutdown finishes or is cut by its timeout.
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		srv.Scheduler().Run(ctx)
	}()
	// The threat intelligence feeds refresh on their schedules, on the
	// leader (docs/INTEL.md).
	// The summaries' roll-ups and backfills, on the leader
	// (docs/SUMMARIES.md).
	summariesDone := make(chan struct{})
	go func() {
		defer close(summariesDone)
		srv.RunSummaries(ctx)
	}()
	intelDone := make(chan struct{})
	go func() {
		defer close(intelDone)
		cfg.Intel.Run(ctx, leads)
	}()
	// The Unusual activity alerts' baselines are built when due, on the
	// leader (docs/BASELINES.md).
	baselineDone := make(chan struct{})
	go func() {
		defer close(baselineDone)
		cfg.Baselines.Run(ctx, leads)
	}()
	// The platform's vulnerability check on its schedule, and the
	// accepted risks' expiry, on the leader (docs/VULNERABILITIES.md).
	vulnsDone := make(chan struct{})
	go func() {
		defer close(vulnsDone)
		srv.RunVulns(ctx)
	}()
	// The alert inbox's retention sweep, on the leader (docs/INBOX.md).
	inboxDone := make(chan struct{})
	go func() {
		defer close(inboxDone)
		srv.RunInbox(ctx)
	}()
	// The senders that named a platform index they may not write, an
	// hourly line each in index=_internal, on the leader (#416).
	reservedDone := make(chan struct{})
	go func() {
		defer close(reservedDone)
		srv.RunReservedIndexes(ctx)
	}()
	// The backup target checked inside the nightly backup's sandbox twice
	// a day, through the root helper (docs/BACKUP.md).
	backupCheckDone := make(chan struct{})
	go func() {
		defer close(backupCheckDone)
		srv.RunBackupChecks(ctx)
	}()
	// The chat and paging destinations follow the inbox items, on the
	// leader (docs/NOTIFICATIONS.md).
	destDone := make(chan struct{})
	go func() {
		defer close(destDone)
		srv.RunDestinations(ctx)
	}()
	// The dashboards' scheduled reports, on the leader.
	reportsDone := make(chan struct{})
	go func() {
		defer close(reportsDone)
		srv.RunDashboardReports(ctx)
	}()
	// The conversations on the support cases this host sent, while one
	// is open, on the leader (docs/SELF-LOGGING.md, "The conversation").
	supportDone := make(chan struct{})
	go func() {
		defer close(supportDone)
		srv.RunSupportSync(ctx)
	}()
	// Commits changes as the handlers record them, and every minute
	// picks up a store edited by hand.
	historyDone := make(chan struct{})
	close(historyDone)
	if history != nil {
		historyDone = make(chan struct{})
		go func() {
			defer close(historyDone)
			history.Run(ctx, time.Minute)
		}()
	}
	scheme := "http"
	if tls {
		scheme = "https"
	}
	// The collector stops with the server and is waited for, so a write
	// in flight at shutdown finishes rather than ending with the process.
	metricsDone := make(chan struct{})
	close(metricsDone)
	if *metricsEvery > 0 {
		p := install.Paths{Root: "/"}
		disk := *data
		if p.Installed() {
			disk = p.Data()
		}
		collector := selfmetrics.New(selfmetrics.Options{
			Client: client, DB: *db, Table: eventsTable, Interval: *metricsEvery, Logger: logger,
			Disks: map[string]string{"data": disk}, Services: install.MetricsServices(), Engine: srv.EngineStats,
			VectorMetrics: envOr("LOGLINE_VECTOR_METRICS", ingest.DefaultMetricsAddress),
			SearchUser:    envOr("LOGLINE_CH_SEARCH_USER", install.ClickHouseSearchUser),
		})
		metricsDone = make(chan struct{})
		go func() {
			defer close(metricsDone)
			collector.Run(ctx)
		}()
		logger.Info("sampling into index=_metrics", "interval", metricsEvery.String())
	}
	logger.Info("listening", "version", version, "url", scheme+"://"+*addr, "data", *data, "log_format", logx.Format())
	err = srv.ListenAndServe(ctx, *addr, *certFile, *keyFile)
	stop() // a listen error ends the run too
	<-metricsDone
	<-guardDone
	<-frontDone
	<-firewallDone
	<-retentionDone
	<-schedDone
	<-inboxDone
	<-reservedDone
	<-backupCheckDone
	<-intelDone
	<-baselineDone
	<-vulnsDone
	<-summariesDone
	<-destDone
	<-reportsDone
	<-fetchDone
	<-connectorsDone
	<-historyDone
	<-supportDone
	<-acmeDone
	<-leaseDone
	<-reconcileDone
	<-pickDone
	<-followDone
	<-versionsDone
	return err
}

// unguardedAt is when this host last moved from an engine without
// resource protection, as its last upgrade records it (zero when it did
// not, or there is no record): a guard whose node wrote its last status
// before then starts as a first start (D448-21), as after a rollback to
// such an engine and the upgrade back.
func unguardedAt() time.Time {
	p := install.Paths{Root: "/"}
	if !p.Installed() {
		return time.Time{}
	}
	rec, err := install.ReadUpgradeRecord(p)
	if err != nil {
		return time.Time{}
	}
	if c, ok := install.CompareVersions(rec.FromEngine, guard.FirstVersion); ok && c < 0 {
		return rec.At
	}
	return time.Time{}
}

// guardUses are the paths of this host the resource guard watches
// beside ClickHouse's own disks (which it reads from ClickHouse): the
// engine's data, Vector's buffer, the logs and the backups.
func guardUses(data string) []guard.Use {
	p := install.Paths{Root: "/"}
	uses := []guard.Use{{Path: data, What: guard.UseEngine}}
	if !p.Installed() {
		return uses
	}
	return append(uses,
		guard.Use{Path: envOr("LOGLINE_VECTOR_DATA", p.VectorData()), What: guard.UseVector},
		guard.Use{Path: p.Logs(), What: guard.UseLogs},
		guard.Use{Path: p.Backups(), What: guard.UseBackups},
		guard.Use{Path: p.ClickHouseBackups(), What: guard.UseClickHouseBackups},
	)
}

// runNodeVersions writes this node's version record at start and every
// cluster.NodeVersionsEvery, and copies the records a witness's upgrade
// left in Keeper into the store, until ctx ends
// (docs/decisions/CLUSTER-UPGRADE.md, D234-5).
func runNodeVersions(ctx context.Context, st state.Store, client *ch.Client, loc cluster.Local, engine string, logger *slog.Logger) {
	self := loc.Self()
	if self == nil {
		return
	}
	t := time.NewTicker(cluster.NodeVersionsEvery)
	defer t.Stop()
	for {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		comps := install.Components(install.Paths{Root: "/"})
		chv, err := client.Ping(pctx)
		if err != nil {
			chv = comps["clickhouse"] // the installed one; the running one is not answering now
		}
		v := cluster.NodeVersions{Node: self.Name, Engine: engine, ClickHouse: chv, Vector: comps["vector"], Roles: self.Roles, Seen: time.Now().UTC(), Via: "engine", TLSClient: install.EngineClientCertState(install.Paths{Root: "/"})}
		if !self.Has(cluster.RoleIngest) {
			v.Vector = ""
		}
		if _, err := cluster.WriteNodeVersions(st, v); err != nil {
			logger.Warn("this node's versions not recorded", "err", err.Error())
		}
		if recs, err := install.KeeperNodeRecords(pctx, client); err == nil {
			for _, r := range recs {
				if _, err := cluster.WriteNodeVersions(st, r); err != nil {
					logger.Warn("a witness's versions not copied from Keeper", "node", r.Node, "err", err.Error())
				}
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// recordBackupNodes writes, while this engine leads a cluster of shards,
// the node that takes each shard's nightly backup, every
// cluster.BackupNodesEvery until ctx ends.
func recordBackupNodes(ctx context.Context, st state.Store, picker *cluster.Picker, lease *cluster.Lease, leads func() bool, logger *slog.Logger) {
	t := time.NewTicker(cluster.BackupNodesEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !leads() || !picker.Sharded() {
			continue
		}
		nodes := map[int]string{}
		for _, pk := range picker.ShardPicks() {
			switch {
			case pk.Shard == picker.Local.Shard:
				nodes[pk.Shard] = lease.Node
			case pk.OK:
				nodes[pk.Shard] = pk.Replica.Node
			}
		}
		if err := cluster.WriteBackupNodes(st, lease.Node, nodes, time.Now()); err != nil {
			logger.Warn("the shards' backup nodes not recorded", "err", err.Error())
		}
	}
}

// runLease tries for the leader lease every cluster.LeaseRenew until the
// context ends, logging when this engine takes or loses it, and gives it
// up at the end so the next engine takes over at once.
func runLease(ctx context.Context, lease *cluster.Lease, drained func() bool, logger *slog.Logger) {
	t := time.NewTicker(cluster.LeaseRenew)
	defer t.Stop()
	was, out := false, false
	for {
		var held bool
		var err error
		if drained() {
			// A drained node gives the lease up and does not try again
			// until it is back in service.
			if err = lease.Release(); err == nil && !out {
				logger.Info("this node is drained: it does not stand for leader")
			}
			out = true
		} else {
			out = false
			held, err = lease.Try()
		}
		switch {
		case err != nil:
			logger.Warn("leader lease", "err", err.Error())
		case held && !was:
			logger.Info("this engine leads the cluster")
		case !held && was:
			holder, _, _ := lease.Holder() // best effort: the log line names the new leader when the store answers
			logger.Info("this engine no longer leads the cluster", "leader", holder)
		}
		was = held
		select {
		case <-ctx.Done():
			if err := lease.Release(); err != nil {
				logger.Warn("leader lease not released", "err", err.Error())
			}
			return
		case <-t.C:
		}
	}
}

// searchLimits are the limits from the environment (engine.env on an
// installed host), the defaults filling what is not set.
func searchLimits() (limits.Limits, error) {
	l, err := limits.FromEnv(os.Getenv)
	if err != nil {
		return l, err
	}
	return l.WithDefaults(limits.Defaults()), nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// requestBudget reads LOGLINE_REQUEST_BUDGET: a number of calls a
// minute, 0 or off for no budgets, empty (or not a number) for the
// default.
func requestBudget(v string) int {
	switch v = strings.TrimSpace(v); v {
	case "":
		return 0
	case "off", "0":
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt64(key string, def int64) int64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// vectorSettings is what the Inputs page renders Vector's configuration
// with: the same values `logline vector apply` defaults to.
func vectorSettings(data, out, chEndpoint, db, table, tlsCert, tlsKey string) *server.VectorSettings {
	if out == "" {
		out = filepath.Join(data, "vector")
	}
	v := &server.VectorSettings{
		Render: ingest.RenderOptions{
			ClickHouseEndpoint: chEndpoint, ClickHouseDatabase: db, ClickHouseTable: table, ClickHouseUser: envOr("LOGLINE_CH_USER", "default"),
			DataDir: envOr("LOGLINE_VECTOR_DATA", "/var/lib/vector"), ConfigDir: envOr("LOGLINE_VECTOR_CONFIG", "/etc/vector"),
			APIAddress: os.Getenv("LOGLINE_VECTOR_API"), BufferBytes: envInt64("LOGLINE_VECTOR_BUFFER", 0),
			MetricsAddress: os.Getenv("LOGLINE_VECTOR_METRICS"),
		},
		Password: os.Getenv("LOGLINE_CH_PASSWORD"),
		OutDir:   out,
		Unit:     install.VectorUnit,
	}
	// Listeners with TLS use the engine's own certificate, copied for
	// Vector on apply; the configuration names the copies.
	if tlsCert != "" && tlsKey != "" {
		v.TLSCert, v.TLSKey = tlsCert, tlsKey
		v.Render.TLSCert, v.Render.TLSKey = path.Join(v.Render.ConfigDir, ingest.TLSCertFileName), path.Join(v.Render.ConfigDir, ingest.TLSKeyFileName)
	}
	return v
}
