// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package server is the HTTP API and the web UI. The UI is static files
// embedded in the binary; everything it shows comes from the JSON API, so
// the API is the product surface and the UI is one client of it.
package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/macro"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/connector"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/geoip"
	rguard "github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/history"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/ingest/library"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/summary"
	"github.com/Wimanaconda/logline/internal/vector"
	"github.com/Wimanaconda/logline/internal/vuln"
)

//go:embed ui
var ui embed.FS

// Config wires the server to its backends.
type Config struct {
	// Client is the engine's ClickHouse account: health, KILL QUERY and
	// everything that is not a search.
	Client *ch.Client
	// SearchClient runs searches, as the search user whose ClickHouse
	// profile bounds them. nil means Client.
	SearchClient *ch.Client
	Database     string
	// ClusterState is the shared state store on a cluster node, where the
	// Cluster page reads the shards' backup records; nil elsewhere.
	ClusterState state.Store
	// State is the engine's state store, for the record of SAML
	// assertions from sign-ins started at the identity provider; nil
	// leaves those refused.
	State state.Store
	// EventsTable is the table the engine writes events to (a saved
	// search's index action): "" is events, and a data node of a cluster
	// writes through the Distributed table (schema.DistributedTable).
	EventsTable  string
	Store        *ingest.Store // nil disables the inputs and sourcetypes endpoints
	StoreBackend string        // where the state lives, files or clickhouse, for the Settings page
	// Dashboards stores the dashboards; nil disables their endpoints.
	Dashboards *dashboard.Store
	// History keeps each account's search history; nil disables it.
	History *history.Store
	Auth    *auth.Store
	Audit   *auth.Audit
	// SSO holds the identity providers (sso.json); nil leaves the engine
	// with local accounts only and the SSO endpoints answering 404.
	SSO     *sso.Store
	Version string
	Logger  *slog.Logger
	// SecureCookies marks the session cookie Secure; on when serving TLS.
	SecureCookies bool
	// NoHSTS leaves out Strict-Transport-Security, which the engine
	// otherwise sends over TLS and with SecureCookies
	// (LOGLINE_HSTS=off; requestlimits.go).
	NoHSTS bool
	// BudgetPerMinute is how many calls a minute an account may make to
	// each expensive endpoint that is not a search (requestlimits.go):
	// 0 is DefaultBudget, negative turns the budgets off
	// (LOGLINE_REQUEST_BUDGET).
	BudgetPerMinute int
	// TLSConfig, when set, serves HTTPS with it (ACME's per-handshake
	// certificate) and ListenAndServe ignores the certificate files.
	TLSConfig *tls.Config
	// MaxEvents caps raw events per search; requests may ask for less.
	MaxEvents int
	// Timeout bounds one search end to end; it should sit a little above
	// the search profile's max_execution_time (limits.EngineTimeout). When
	// it passes, or the client goes away, the engine kills the query.
	Timeout time.Duration
	// Limits caps concurrent searches (Concurrency, PerUser, PerAdmin);
	// unset fields take limits.Defaults.
	Limits limits.Limits
	// JobsPerUser caps the search jobs an account holds at once: queued,
	// running and finished with the result still kept. 0 is jobs.PerUser.
	JobsPerUser int
	// KeepJobs writes every job that ends to ClickHouse, so it outlives
	// the engine and every engine of a cluster reads it (docs/JOBS.md,
	// "Kept in ClickHouse"); the engine's command sets it.
	KeepJobs bool
	// Vector is how the Inputs page renders, validates and writes Vector's
	// configuration; nil leaves the inputs read-only.
	Vector *VectorSettings
	// ConfGit is the configuration history (docs/CONFIG-HISTORY.md):
	// every successful configuration change is committed to it, with the
	// account as the author and the request id in the message. nil
	// keeps no history.
	ConfGit *confgit.Repo
	// Retention applies the retention policy to the events table
	// (docs/RETENTION.md); nil turns /api/retention off.
	Retention *retention.Reconciler
	// Saved holds the saved searches, schedules and alerts
	// (docs/ALERTS.md); nil turns /api/saved and the scheduler off.
	Saved *saved.Store
	// Summaries are the summaries searches read in place of the events
	// (docs/SUMMARIES.md); nil turns /api/summaries off and searches
	// read the events alone. The server sets its ClickHouse client, its
	// cluster and its planning options.
	Summaries *summary.Manager
	// Detections are the Sigma rules of the Detections page
	// (docs/DETECTIONS.md), which run as saved searches in Saved; nil
	// turns /api/detections off.
	Detections *detections.Store
	// Inbox is the alert inbox and its cases (docs/INBOX.md), fed by the
	// scheduler's firings; nil turns /api/inbox and /api/cases off.
	Inbox *inbox.Store
	// Destinations are where the chat and paging actions send
	// (docs/NOTIFICATIONS.md); nil turns /api/destinations off and
	// leaves those actions failing.
	Destinations *destinations.Store
	// Macros are the search macros (internal/macro), expanded before
	// parsing; nil without a data directory.
	Macros *macro.Store
	// Extractions are the field extractions made with the field
	// extractor (docs/EXTRACTIONS.md), applied with the sourcetypes'
	// search-time halves; nil turns /api/extractions off.
	Extractions *extract.Store
	// Mail holds the SMTP settings alerts email with; nil turns
	// /api/mail off and leaves the email action failing.
	Mail *notify.MailStore
	// Egress is the outbound proxy and trusted CA setting
	// (docs/OUTBOUND.md); nil turns /api/egress off. EgressManager is
	// the manager the page tests and reports with, egress.Default when
	// nil (tests set their own).
	Egress        *egress.Store
	EgressManager *egress.Manager
	// ACMEDirectory is the ACME CA's directory URL when ACME is on, for
	// the outbound destinations list.
	ACMEDirectory string
	// Lookups holds the lookup tables (docs/LOOKUPS.md); nil turns
	// /api/lookups off and makes the lookup commands fail.
	Lookups *lookup.Store
	// GeoIP is the GeoIP database iplocation reads (docs/LOOKUPS.md,
	// "GeoIP"); nil turns /api/geoip off and makes iplocation fail.
	GeoIP *geoip.Manager
	// Intel is the threat intelligence of the Threat Intel page
	// (docs/INTEL.md): the feeds, the build ioc and the enrichment read;
	// nil turns /api/intel off and makes ioc fail.
	Intel *intel.Manager
	// Baselines are the Unusual activity alerts (docs/BASELINES.md): the
	// rules, their builds and what `baseline model=` reads; nil turns
	// /api/baselines off and makes model= fail.
	Baselines *baseline.Manager
	// Vulns is the platform's own vulnerability management, the
	// Vulnerabilities page (docs/VULNERABILITIES.md); nil turns
	// /api/vulns off.
	Vulns *vuln.Manager
	// Deploy is the collection agents' registry (docs/AGENT.md); nil
	// turns the agents' endpoints and the Agents page off.
	Deploy *deploy.Registry
	// Apps are the installed apps and their connectors (docs/APPS.md); nil
	// turns the Apps page and the connector inputs off.
	Apps *apps.Manager
	// AppLibrary is the library on logline.cloud the Apps page searches;
	// "" is DefaultAppLibrary.
	AppLibrary string
	// AgentBuilds are the agent builds offered for download and upgrades
	// (internal/agentbuilds); nil or empty offers none.
	AgentBuilds *agentbuilds.Set
	// AgentTrust says what a download's agents trust: the engine's CA,
	// and whether the system's roots too (agentbuilds.Trust).
	AgentTrust func() (caPEM string, public bool)
	// AgentPin is the engine certificate's public key pin for the
	// one-line install's curl ("sha256//<base64>", agentbuilds.Pin);
	// "" when the certificate is public or there is none.
	AgentPin func() string
	// SupportServer is where support cases are opened (support.go); ""
	// is support.DefaultServer, or $LOGLINE_SUPPORT_SERVER when set.
	SupportServer string
	// Root is the filesystem root the Health page reads the installation
	// under (/etc/logline, /var/lib/logline, the helper socket); "" is /.
	// Tests point it at an empty directory so they never see the host.
	Root string
	// Replicas binds each search to a replica on a cluster node
	// (docs/CLUSTER.md); nil runs every search on Client and SearchClient.
	Replicas *cluster.Picker
	// Leader says whether this engine leads the cluster, so the things
	// one engine must run (the scheduled searches and alerts) run here;
	// nil is a single host, which always does.
	Leader func() bool
	// LeaseHolder says which engine the leader lease names and whether
	// that is still believed, for the Cluster page; nil on a single host.
	LeaseHolder func() (node string, valid bool, err error)
	// Node is this node's name on a cluster, "" on one host. An apply
	// records it for the other nodes' engines to follow (FollowVector).
	Node string
	// ReleaseServer is where the Upgrade page finds releases; "" is
	// release.Server() (logline.cloud, or $LOGLINE_RELEASE_SERVER).
	ReleaseServer string
	// UpdateCheck is $LOGLINE_UPDATE_CHECK: "off" keeps the engine from
	// asking logline.cloud for the newest release, whatever the Upgrade
	// page says (upgrade_notice.go).
	UpdateCheck string
	// Firewall holds the main listener's connections and requests to the
	// rules (docs/FIREWALL.md, firewall.go) and serves /api/firewall;
	// nil lets everyone in and answers /api/firewall 404.
	Firewall *firewall.Guard
	// Guard is resource protection (docs/RESOURCE-PROTECTION.md): the
	// disks and the memory watched, ingestion halted or old days rolled
	// off when one is critical; nil turns /api/guard off and never
	// halts.
	Guard *rguard.Guard
}

// Server serves the API and UI.
type Server struct {
	cfg Config
	// fetchAllow, when set (tests), is the address rule URL lookups are
	// fetched under instead of lookup.SafeAddr.
	fetchAllow func(netip.Addr) bool
	mux        *routeMux
	// refused keeps the audit of refused requests to one line a minute
	// per account and route (authz.go).
	refused refusals
	started time.Time
	// embeds caches the embedded panels' drawings.
	embeds embedCache
	// kept holds the jobs kept in ClickHouse; nil when jobs are not kept.
	kept     *jobStore
	searches *limits.Limiter
	quota    quotas
	jobs     *jobs.Manager
	oidc     *sso.OIDC
	saml     *sso.SAML
	// scheduler runs the scheduled searches and alerts; nil without a
	// saved-search store. The engine's command runs it.
	scheduler *saved.Scheduler
	// notifier sends the chat and paging messages; nil without a store.
	notifier *destinations.Sender
	// bound is the replica each running search is on, by query id, so
	// its progress is read and its kill sent where it runs.
	bound sync.Map
	memo  memo
	// indexParts keeps what each part of the events table holds per
	// index, for the Indexes page's figures (indexes.go).
	indexParts partCounts
	// bg is the work started in the background (background.go).
	bg background

	// The collection agents (agents.go): set up on first use.
	agentOnce sync.Once
	agentSt   *agentState
	connOnce  sync.Once
	connSt    *connectorState
	// connectorTestOptions lets tests reach their fake APIs.
	connectorTestOptions *connector.Options
	// applyMu guards what is known of Vector's reloads: the counters last
	// read and the latest configuration write's outcome.
	applyMu   sync.Mutex
	reloads   vector.Reloads
	reloadsAt time.Time
	lastApply *applyRecord
	// support holds the prepared bundles and, without a state store,
	// the cases sent (support.go).
	support supportState
	threads supportThreads
	// latest is the newest release as the release server last said
	// (upgrade.go), asked at most every latestEvery.
	latestMu  sync.Mutex
	latest    *release.Manifest
	latestErr string
	latestAt  time.Time
	// notices caches the update check and the upgrade notice for the
	// sessions' polls (upgrade_notice.go).
	notices noticeCache
	// vbins is what the Vulnerabilities page read once from the engine
	// binary and the agents it carries (vulns.go).
	vbins vulnBinaries
	// listenAddr and listenTLS are the main listener as Serve opened it,
	// for the firewall's Health check.
	listenAddr string
	listenTLS  bool
	// readTimeout replaces readTimeout in tests; budgets are the
	// per-account budgets of the expensive endpoints (budget.go).
	readTimeout time.Duration
	budgets     budgets
	// guardSt is how Vector's inputs follow resource protection's hold
	// (guard.go).
	guardSt guardState
}

// New builds the handler.
func New(cfg Config) *Server {
	if cfg.MaxEvents == 0 {
		cfg.MaxEvents = 10000
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = limits.Defaults().EngineTimeout()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.SearchClient == nil {
		cfg.SearchClient = cfg.Client
	}
	cfg.Limits = cfg.Limits.WithDefaults(limits.Defaults())
	if cfg.Audit == nil {
		cfg.Audit = &auth.Audit{} // nil-safe no-op until a path is set
	}
	s := &Server{cfg: cfg, mux: newRouteMux(), started: time.Now(), searches: limits.NewLimiter(cfg.Limits), oidc: sso.NewOIDC(), saml: sso.NewSAML()}
	if cfg.State != nil {
		s.saml.Seen = sso.AssertionRecord(cfg.State, time.Now)
	}
	if cfg.GeoIP != nil && cfg.GeoIP.Nodes == nil {
		cfg.GeoIP.Nodes = s.geoipNodes // a load writes to the nodes searches run on
	}
	if cfg.Intel != nil && cfg.Intel.Nodes == nil {
		cfg.Intel.Nodes = s.intelNodes // the indicators live on the nodes searches run on
	}
	if cfg.Baselines != nil {
		if cfg.Baselines.Nodes == nil {
			cfg.Baselines.Nodes = s.baselineNodes // the builds live on every data node
		}
		if cfg.Baselines.Plan == nil {
			cfg.Baselines.Plan = s.baselinePlan
		}
		if cfg.Baselines.Audit == nil {
			cfg.Baselines.Audit = s.baselineAudit
		}
		if cfg.Baselines.Saved == nil {
			cfg.Baselines.Saved = cfg.Saved
		}
	}
	if cfg.Intel != nil {
		s.registerIntelDetection()
		if cfg.Detections != nil {
			if err := cfg.Detections.EnsureBuiltins(saved.SystemOwner); err != nil {
				cfg.Logger.Warn("the built-in detections are not on the Detections page yet", "err", err.Error())
			}
		}
	}
	jc := jobs.Config{Limiter: s.searches, Run: s.runJob, Cancelled: search.ErrCancelled, Timeout: cfg.Timeout, PerUser: cfg.JobsPerUser}
	if cfg.KeepJobs && cfg.Client != nil {
		s.kept = newJobStore(cfg.Client, cfg.Logger)
		jc.Finished = func(snap jobs.Snapshot) {
			s.goBackground(func(ctx context.Context) { s.jobFinished(ctx, snap) })
		}
	}
	s.jobs = jobs.New(jc)
	if cfg.Destinations != nil {
		s.notifier = destinations.NewSender(cfg.Destinations, cfg.Logger)
	}
	s.migrateRoles()
	s.migrateEgress()
	s.scheduler = s.newScheduler()
	s.wireSummaries()
	if cfg.Inbox != nil {
		cfg.Inbox.Notify = s.inboxNotify
		cfg.Inbox.Changed = s.itemChanged
	}
	// What each endpoint asks of its caller; docs/AUTH.md has the matrix.
	// .tokens() lets a search-scoped token call it.
	signedIn := guard{}
	search := needs(auth.CapSearch).tokens()
	s.public("POST /api/auth/login", "the sign-in itself", s.handleLogin)
	s.public("GET /api/auth/providers", "the sign-in page lists the providers before anyone is signed in", s.handleAuthProviders)
	s.public("GET /api/auth/oidc/{id}/start", "starts an OIDC sign-in", s.handleOIDCStart)
	s.public("GET /api/auth/oidc/{id}/callback", "the OIDC provider returns the browser here; the state and the code are checked", s.handleOIDCCallback)
	s.public("GET /api/auth/saml/{id}/start", "starts a SAML sign-in", s.handleSAMLStart)
	s.public("POST /api/auth/saml/{id}/acs", "the SAML provider posts its signed response here", s.handleSAMLACS)
	s.public("GET /api/auth/saml/{id}/acs", "the SAML provider redirects its signed response here", s.handleSAMLACS)
	s.public("GET /api/auth/saml/{id}/slo", "SAML single logout from the provider, signed", s.handleSAMLSLO)
	s.public("POST /api/auth/saml/{id}/slo", "SAML single logout from the provider, signed", s.handleSAMLSLO)
	s.public("GET /api/auth/saml/{id}/metadata", "the service provider metadata a SAML provider reads", s.handleSAMLMetadata)
	s.mux.HandleFunc("POST /api/auth/logout", s.require(signedIn.mustChange(), s.handleLogout))
	s.mux.HandleFunc("GET /api/auth/me", s.require(signedIn.tokens().mustChange(), s.handleMe))
	s.mux.HandleFunc("POST /api/auth/password", s.require(signedIn.mustChange(), s.handleChangePassword))
	s.mux.HandleFunc("POST /api/auth/link/{id}", s.require(signedIn, s.handleLinkStart))
	s.mux.HandleFunc("DELETE /api/auth/link/{id}", s.require(signedIn, s.handleUnlinkOwn))
	s.mux.HandleFunc("POST /api/search", s.require(search, s.handleSearch))
	s.mux.HandleFunc("GET /api/saved/{id}/results", s.require(search.savedToken(), s.handleSavedResults))
	s.mux.HandleFunc("GET /api/macros", s.require(search, s.handleMacros))
	s.mux.HandleFunc("PUT /api/macros/{id}", s.require(needs(auth.CapMacrosWrite), s.handlePutMacro))
	s.mux.HandleFunc("DELETE /api/macros/{id}", s.require(needs(auth.CapMacrosWrite), s.handleDeleteMacro))
	s.mux.HandleFunc("POST /api/macros/expand", s.require(search, s.handleExpandMacros))
	s.mux.HandleFunc("GET /api/summaries", s.require(search, s.handleSummaries))
	s.mux.HandleFunc("POST /api/summaries", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleCreateSummary))
	s.mux.HandleFunc("POST /api/summaries/check", s.require(search, s.handleSummaryCheck))
	s.mux.HandleFunc("GET /api/summaries/{id}", s.require(search, s.handleSummary))
	s.mux.HandleFunc("PUT /api/summaries/{id}", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleUpdateSummary))
	s.mux.HandleFunc("GET /api/summaries/{id}/preview", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleSummaryPreview))
	s.mux.HandleFunc("POST /api/summaries/{id}/pause", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleSummaryAction("pause")))
	s.mux.HandleFunc("POST /api/summaries/{id}/resume", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleSummaryAction("resume")))
	s.mux.HandleFunc("POST /api/summaries/{id}/backfill", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleSummaryAction("backfill")))
	s.mux.HandleFunc("DELETE /api/summaries/{id}/backfill", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleSummaryAction("cancel-backfill")))
	s.mux.HandleFunc("POST /api/summaries/{id}/rebuild", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleRebuildSummary))
	s.mux.HandleFunc("DELETE /api/summaries/{id}", s.require(needs(auth.CapSummariesWrite, auth.CapSummariesAdmin), s.handleDeleteSummary))
	s.mux.HandleFunc("GET /api/extractions", s.require(search, s.handleExtractions))
	s.mux.HandleFunc("POST /api/extractions", s.require(needs(auth.CapFieldsWrite), s.handleCreateExtraction))
	s.mux.HandleFunc("POST /api/extractions/detect", s.require(search, s.handleExtractDetect))
	s.mux.HandleFunc("POST /api/extractions/generate", s.require(search, s.handleExtractGenerate))
	s.mux.HandleFunc("POST /api/extractions/preview", s.require(search, s.handleExtractPreview))
	s.mux.HandleFunc("POST /api/extractions/explain", s.require(search, s.handleExtractExplain))
	s.mux.HandleFunc("GET /api/extractions/{id}", s.require(search, s.handleExtraction))
	s.mux.HandleFunc("PUT /api/extractions/{id}", s.require(needs(auth.CapFieldsWrite), s.handleUpdateExtraction))
	s.mux.HandleFunc("POST /api/extractions/{id}/enable", s.require(needs(auth.CapFieldsWrite), s.handleToggleExtraction(false)))
	s.mux.HandleFunc("POST /api/extractions/{id}/disable", s.require(needs(auth.CapFieldsWrite), s.handleToggleExtraction(true)))
	s.mux.HandleFunc("DELETE /api/extractions/{id}", s.require(needs(auth.CapFieldsWrite), s.handleDeleteExtraction))
	s.mux.HandleFunc("GET /api/searches", s.require(search, s.handleRunningSearches))
	s.mux.HandleFunc("DELETE /api/searches/{id}", s.require(search, s.handleCancelSearch))
	s.mux.HandleFunc("POST /api/parse", s.require(search, s.handleParse))
	s.mux.HandleFunc("GET /api/spl/vocabulary", s.require(search, s.handleVocabulary))
	s.mux.HandleFunc("GET /api/datasources", s.require(search, s.handleDataSources))
	s.mux.HandleFunc("GET /api/fields", s.require(search, s.handleFields))
	s.mux.HandleFunc("GET /api/history", s.require(search, s.handleHistory))
	s.mux.HandleFunc("DELETE /api/history", s.require(needs(auth.CapSearch), s.handleClearHistory))
	s.mux.HandleFunc("DELETE /api/history/{id}", s.require(needs(auth.CapSearch), s.handleDeleteHistory))
	s.mux.HandleFunc("GET /api/v1", s.require(signedIn.tokens(), s.handleAPIIndex))
	s.mux.HandleFunc("GET /api/v1/openapi.json", s.require(signedIn.tokens(), s.handleOpenAPI))
	s.mux.HandleFunc("POST /api/v1/jobs", s.require(search, s.handleCreateJob))
	s.mux.HandleFunc("GET /api/v1/jobs", s.require(search, s.handleJobs))
	s.mux.HandleFunc("GET /api/v1/jobs/{id}", s.require(search, s.handleJob))
	s.mux.HandleFunc("GET /api/v1/jobs/{id}/results", s.require(search, s.handleJobResults))
	s.mux.HandleFunc("POST /api/v1/jobs/{id}/search", s.require(search, s.handleJobSearch))
	s.mux.HandleFunc("DELETE /api/v1/jobs/{id}", s.require(search, s.handleDeleteJob))
	s.mux.HandleFunc("POST /api/v1/jobs/{id}/share", s.require(search, s.handleShareJob))
	s.mux.HandleFunc("DELETE /api/v1/jobs/{id}/share", s.require(search, s.handleUnshareJob))
	s.mux.HandleFunc("GET /api/health", s.require(signedIn.tokens(), s.handleHealth))
	s.mux.HandleFunc("GET /api/health/report", s.require(needs(auth.CapHealthRead), s.handleStatus))
	s.mux.HandleFunc("GET /api/backups", s.require(needs(auth.CapHealthRead), s.handleBackups))
	s.mux.HandleFunc("GET /api/cluster", s.require(needs(auth.CapHealthRead), s.handleCluster))
	s.mux.HandleFunc("POST /api/services/{name}/restart", s.require(needs(auth.CapServicesControl), s.handleServiceRestart))
	s.mux.HandleFunc("GET /api/services/{name}/logs", s.require(needs(auth.CapServicesControl), s.handleServiceLogs))
	// The License page and the first-run agreement page before 1.9.0:
	// Logline needs no license now, and these answer that, change nothing
	// and go away in 2.0 (license.go). The capability is the one they had.
	s.mux.HandleFunc("GET /api/license/beacon", s.require(needs(auth.CapServicesControl), s.handleLicenseBeacon))
	s.mux.HandleFunc("GET /api/license/agreement", s.require(signedIn.mustChange(), s.handleAgreement))
	s.mux.HandleFunc("POST /api/license/agreement", s.require(needs(auth.CapServicesControl).mustChange(), s.handleAcceptAgreement))
	s.mux.HandleFunc("PUT /api/license", s.require(needs(auth.CapServicesControl), s.handlePutLicense))
	s.mux.HandleFunc("PUT /api/license/lease", s.require(needs(auth.CapServicesControl), s.handlePutLease))
	s.mux.HandleFunc("POST /api/license/check-in", s.require(needs(auth.CapServicesControl), s.handleLicenseCheckin))
	// Support cases (docs/SELF-LOGGING.md, "Sending a bundle"): the same
	// capability, since the bundle is the host's configuration and logs.
	s.mux.HandleFunc("POST /api/support/prepare", s.require(needs(auth.CapServicesControl), s.handleSupportPrepare))
	s.mux.HandleFunc("GET /api/support/bundle/{token}/file", s.require(needs(auth.CapServicesControl), s.handleSupportBundleFile))
	s.mux.HandleFunc("POST /api/support/send", s.require(needs(auth.CapServicesControl), s.handleSupportSend))
	s.mux.HandleFunc("GET /api/support/cases", s.require(needs(auth.CapServicesControl), s.handleSupportCases))
	// The conversation on a case (docs/SELF-LOGGING.md, "The
	// conversation"): a reply goes to logline.cloud under the account's
	// name; a sync asks for the replies now, at most once a minute.
	s.mux.HandleFunc("POST /api/support/cases/{id}/reply", s.require(needs(auth.CapServicesControl), s.handleSupportReply))
	s.mux.HandleFunc("POST /api/support/sync", s.require(needs(auth.CapServicesControl), s.handleSupportSync))
	// The steps that need root, run by the helper as jobs the pages poll
	// (docs/SETTINGS.md, "Steps through the helper").
	s.mux.HandleFunc("GET /api/ops", s.require(needs(auth.CapOperationsRun, auth.CapUpgradesRun), s.handleOps))
	s.mux.HandleFunc("POST /api/ops", s.require(needs(auth.CapOperationsRun, auth.CapUpgradesRun), s.handleStartOp))
	s.mux.HandleFunc("GET /api/ops/{id}", s.require(needs(auth.CapOperationsRun, auth.CapUpgradesRun), s.handleOp))
	// The Upgrade page and the Cluster page's upgrade of a node
	// (docs/decisions/UPGRADE-UI.md); the steps are the helper's jobs.
	s.mux.HandleFunc("GET /api/upgrade", s.require(needs(auth.CapUpgradesRun), s.handleUpgradeState))
	// What every session polls: an upgrade that runs, and for an
	// administrator a newer release (upgrade_notice.go).
	s.mux.HandleFunc("GET /api/upgrade/notice", s.require(signedIn.mustChange(), s.handleUpgradeNotice))
	s.mux.HandleFunc("POST /api/upgrade/notice/dismiss", s.require(needs(auth.CapUpgradesRun), s.handleDismissUpdate))
	s.mux.HandleFunc("PUT /api/upgrade/check", s.require(needs(auth.CapUpgradesRun), s.handlePutUpdateCheck))
	s.mux.HandleFunc("POST /api/upgrade/uploads", s.require(needs(auth.CapUpgradesRun), s.handleUpgradeUpload))
	s.mux.HandleFunc("PUT /api/upgrade/uploads/{id}/manifest", s.require(needs(auth.CapUpgradesRun), s.handleUpgradeManifest))
	s.mux.HandleFunc("GET /api/cluster/upgrades", s.require(needs(auth.CapUpgradesRun), s.handleClusterUpgrades))
	s.mux.HandleFunc("POST /api/cluster/upgrades/{node}", s.require(needs(auth.CapUpgradesRun), s.handleClusterUpgradeRequest))
	s.mux.HandleFunc("GET /api/inputs", s.require(needs(auth.CapInputsRead), s.handleInputs))
	inputsWrite := needs(auth.CapInputsWrite)
	s.mux.HandleFunc("POST /api/inputs", s.require(inputsWrite, s.handleCreateInput))
	s.mux.HandleFunc("PUT /api/inputs/{id}", s.require(inputsWrite, s.handleUpdateInput))
	s.mux.HandleFunc("DELETE /api/inputs/{id}", s.require(inputsWrite, s.handleDeleteInput))
	s.mux.HandleFunc("POST /api/inputs/try", s.require(inputsWrite, s.handleTryInput))
	s.mux.HandleFunc("GET /api/inputs/glob", s.require(inputsWrite, s.handleInputGlob))
	s.mux.HandleFunc("GET /api/inputs/units", s.require(inputsWrite, s.handleInputUnits))
	s.mux.HandleFunc("GET /api/inputs/{id}/tokens", s.require(inputsWrite, s.handleHECTokens))
	s.mux.HandleFunc("POST /api/inputs/{id}/tokens", s.require(inputsWrite, s.handleCreateHECToken))
	s.mux.HandleFunc("PATCH /api/inputs/{id}/tokens/{name}", s.require(inputsWrite, s.handleUpdateHECToken))
	s.mux.HandleFunc("DELETE /api/inputs/{id}/tokens/{name}", s.require(inputsWrite, s.handleDeleteHECToken))
	s.mux.HandleFunc("GET /api/vector/diff", s.require(inputsWrite, s.handleVectorDiff))
	s.mux.HandleFunc("POST /api/vector/apply", s.require(inputsWrite, s.handleVectorApply))
	s.mux.HandleFunc("GET /api/sourcetypes", s.require(needs(auth.CapInputsRead), s.handleSourcetypes))
	s.mux.HandleFunc("GET /api/sourcetypes/{name}", s.require(needs(auth.CapInputsRead), s.handleSourcetype))
	s.mux.HandleFunc("PUT /api/sourcetypes/{name}", s.require(needs(auth.CapSourcetypesWrite), s.handleSourcetypeSave))
	s.mux.HandleFunc("DELETE /api/sourcetypes/{name}", s.require(needs(auth.CapSourcetypesWrite), s.handleSourcetypeDelete))
	s.mux.HandleFunc("GET /api/sourcetypes/{name}/upgrade", s.require(needs(auth.CapInputsRead), s.handlePendingUpgrade))
	s.mux.HandleFunc("POST /api/sourcetypes/{name}/upgrade", s.require(needs(auth.CapSourcetypesWrite), s.handleUpgrade))
	s.mux.HandleFunc("POST /api/sourcetypes/try", s.require(needs(auth.CapWorkbench), s.handleTry))
	s.mux.HandleFunc("POST /api/sourcetypes/guess", s.require(needs(auth.CapWorkbench), s.handleGuess))
	s.mux.HandleFunc("GET /api/library", s.require(needs(auth.CapInputsRead), s.handleLibrary))
	s.mux.HandleFunc("GET /api/library/{name}", s.require(needs(auth.CapInputsRead), s.handleLibraryEntry))
	s.mux.HandleFunc("POST /api/library/{name}/import", s.require(needs(auth.CapSourcetypesWrite), s.handleLibraryImport))
	users := needs(auth.CapUsersWrite)
	s.mux.HandleFunc("GET /api/users", s.require(users, s.handleUsers))
	s.mux.HandleFunc("POST /api/users", s.require(users, s.handleCreateUser))
	s.mux.HandleFunc("PATCH /api/users/{name}", s.require(users, s.handleUpdateUser))
	s.mux.HandleFunc("POST /api/users/{name}/password", s.require(users, s.handleResetPassword))
	s.mux.HandleFunc("DELETE /api/users/{name}", s.require(users, s.handleDeleteUser))
	s.mux.HandleFunc("DELETE /api/users/{name}/links/{provider}", s.require(users, s.handleUnlinkUser))
	roles := needs(auth.CapRolesWrite)
	s.mux.HandleFunc("GET /api/roles", s.require(needs(auth.CapUsersWrite, auth.CapRolesWrite), s.handleRoles))
	s.mux.HandleFunc("POST /api/roles", s.require(roles, s.handleCreateRole))
	s.mux.HandleFunc("PATCH /api/roles/{name}", s.require(roles, s.handleUpdateRole))
	s.mux.HandleFunc("DELETE /api/roles/{name}", s.require(roles, s.handleDeleteRole))
	s.mux.HandleFunc("GET /api/sso/mapping", s.require(roles, s.handleSSO))
	s.mux.HandleFunc("PUT /api/sso/mapping", s.require(roles, s.handleSetSSO))
	settings := needs(auth.CapSettingsWrite)
	s.mux.HandleFunc("GET /api/sso/providers", s.require(settings, s.handleSSOProviders))
	s.mux.HandleFunc("PUT /api/sso/providers/{id}", s.require(settings, s.handlePutSSOProvider))
	s.mux.HandleFunc("DELETE /api/sso/providers/{id}", s.require(settings, s.handleDeleteSSOProvider))
	s.mux.HandleFunc("POST /api/sso/providers/{id}/test", s.require(settings, s.handleTestSSOProvider))
	s.mux.HandleFunc("POST /api/sso/providers/{id}/sp-key", s.require(settings, s.handleRenewSPKey))
	history := needs(auth.CapConfigHistory)
	s.mux.HandleFunc("GET /api/config/log", s.require(history, s.handleConfigLog))
	s.mux.HandleFunc("GET /api/config/diff", s.require(history, s.handleConfigDiff))
	s.mux.HandleFunc("POST /api/config/restore", s.require(history, s.handleConfigRestore))
	s.mux.HandleFunc("GET /api/config/remote", s.require(history, s.handleConfigRemote))
	s.mux.HandleFunc("PUT /api/config/remote", s.require(history, s.handleSetConfigRemote))
	s.mux.HandleFunc("DELETE /api/config/remote", s.require(history, s.handleDeleteConfigRemote))
	s.mux.HandleFunc("GET /api/sso/providers/{id}/try", s.require(settings, s.handleSSOTry))
	s.mux.HandleFunc("PUT /api/sso/public-url", s.require(settings, s.handlePutPublicURL))
	s.mux.HandleFunc("PUT /api/sso/trusted-proxies", s.require(settings, s.handlePutTrustedProxies))
	s.mux.HandleFunc("GET /api/dashboards", s.require(needs(auth.CapDashboardsRead), s.handleDashboards))
	s.mux.HandleFunc("GET /api/dashboards/{id}", s.require(needs(auth.CapDashboardsRead), s.handleDashboard))
	s.mux.HandleFunc("POST /api/dashboards", s.require(needs(auth.CapDashboardsWrite), s.handleCreateDashboard))
	s.mux.HandleFunc("PUT /api/dashboards/{id}", s.require(needs(auth.CapDashboardsWrite, auth.CapDashboardsAdmin), s.handleUpdateDashboard))
	s.mux.HandleFunc("DELETE /api/dashboards/{id}", s.require(needs(auth.CapDashboardsWrite, auth.CapDashboardsAdmin), s.handleDeleteDashboard))
	s.mux.HandleFunc("PUT /api/dashboards/{id}/favorite", s.require(needs(auth.CapDashboardsRead), s.handleFavorite))
	s.mux.HandleFunc("GET /api/dashboards/{id}/export", s.require(needs(auth.CapDashboardsRead), s.handleExportDashboard))
	s.mux.HandleFunc("GET /api/dashboards/{id}/reports", s.require(needs(auth.CapDashboardsRead), s.handleReportStates))
	s.mux.HandleFunc("GET /api/dashboards/{id}/embeds", s.require(needs(auth.CapDashboardsRead), s.handleEmbeds))
	s.mux.HandleFunc("POST /api/dashboards/{id}/embeds", s.require(needs(auth.CapDashboardsWrite, auth.CapDashboardsAdmin), s.handleCreateEmbed))
	s.mux.HandleFunc("DELETE /api/dashboards/{id}/embeds/{eid}", s.require(needs(auth.CapDashboardsWrite, auth.CapDashboardsAdmin), s.handleDeleteEmbed))
	s.public("GET /embed/{token}", "an embed link: the token in the path is the credential", s.handleEmbed)
	s.mux.HandleFunc("GET /api/dashboard-home", s.require(needs(auth.CapDashboardsRead), s.handleHome))
	s.mux.HandleFunc("PUT /api/dashboard-home", s.require(needs(auth.CapDashboardsRead), s.handleHome))
	tokens := needs(auth.CapTokensWrite, auth.CapTokensAdmin)
	s.mux.HandleFunc("GET /api/tokens", s.require(tokens, s.handleTokens))
	s.mux.HandleFunc("GET /api/settings", s.require(settings, s.handleSettings))
	s.mux.HandleFunc("PUT /api/settings/limits", s.require(settings, s.handlePutLimits))
	s.mux.HandleFunc("GET /api/retention", s.require(settings, s.handleRetention))
	// The Storage and backups page's disks and cold tiers (storage.go).
	s.mux.HandleFunc("GET /api/storage", s.require(settings, s.handleStorage))
	s.mux.HandleFunc("PUT /api/retention", s.require(settings, s.handlePutRetention))
	s.mux.HandleFunc("POST /api/retention/preview", s.require(settings, s.handleRetentionPreview))
	// The Indexes page: each index's figures, and the indexes made there
	// with what each is for (indexes.go).
	s.mux.HandleFunc("GET /api/indexes", s.require(settings, s.handleIndexes))
	s.mux.HandleFunc("PUT /api/indexes/{name}", s.require(settings, s.handlePutIndex))
	s.mux.HandleFunc("DELETE /api/indexes/{name}", s.require(settings, s.handleDeleteIndex))
	// Resource protection (docs/RESOURCE-PROTECTION.md): every session
	// polls the notice for the banner; the page and its actions are an
	// administrator's.
	s.mux.HandleFunc("GET /api/guard/notice", s.require(signedIn.mustChange(), s.handleGuardNotice))
	s.mux.HandleFunc("GET /api/guard", s.require(settings, s.handleGuard))
	s.mux.HandleFunc("PUT /api/guard/settings", s.require(settings, s.handlePutGuardSettings))
	s.mux.HandleFunc("POST /api/guard/preview", s.require(settings, s.handleGuardPreview))
	s.mux.HandleFunc("POST /api/guard/rolloff", s.require(settings, s.handleGuardRollOff))
	s.mux.HandleFunc("POST /api/guard/resume", s.require(settings, s.handleGuardResume))
	// Saved searches and alerts (docs/ALERTS.md): the handlers check the
	// owner and the finer capabilities.
	s.mux.HandleFunc("GET /api/saved", s.require(search, s.handleSaved))
	s.mux.HandleFunc("GET /api/saved/checks", s.require(search, s.handleSavedChecks))
	s.mux.HandleFunc("POST /api/saved", s.require(needs(auth.CapSearchesSave, auth.CapSearchesAdmin), s.handleCreateSaved))
	s.mux.HandleFunc("POST /api/saved/builtins", s.require(needs(auth.CapSearchesAdmin), s.handleSeedSaved))
	s.mux.HandleFunc("POST /api/saved/preview", s.require(needs(auth.CapAlertsWrite, auth.CapSearchesAdmin), s.handlePreviewSaved))
	s.mux.HandleFunc("GET /api/saved/{id}", s.require(search, s.handleSavedSearch))
	s.mux.HandleFunc("PUT /api/saved/{id}", s.require(needs(auth.CapSearchesSave, auth.CapSearchesAdmin), s.handleUpdateSaved))
	s.mux.HandleFunc("DELETE /api/saved/{id}", s.require(needs(auth.CapSearchesSave, auth.CapSearchesAdmin), s.handleDeleteSaved))
	s.mux.HandleFunc("POST /api/saved/{id}/run", s.require(needs(auth.CapSearchesSave, auth.CapSearchesAdmin), s.handleRunSaved))
	s.mux.HandleFunc("GET /api/mail", s.require(settings, s.handleMail))
	s.mux.HandleFunc("PUT /api/mail", s.require(settings, s.handlePutMail))
	s.mux.HandleFunc("POST /api/mail/test", s.require(settings, s.handleTestMail))
	// Lookups (docs/LOOKUPS.md): anyone who can search reads them;
	// lookups.write changes them.
	s.registerAgentRoutes()
	s.registerAppRoutes()
	s.registerDetectionRoutes()
	s.registerInboxRoutes()
	s.registerDestinationRoutes()
	s.registerGeoIPRoutes()
	s.registerIntelRoutes()
	s.registerBaselineRoutes()
	s.registerVulnRoutes()
	s.registerFirewallRoutes()
	s.registerEgressRoutes()
	s.mux.HandleFunc("GET /api/lookups", s.require(search, s.handleLookups))
	s.mux.HandleFunc("GET /api/lookups/{name}", s.require(search, s.handleLookup))
	s.mux.HandleFunc("PUT /api/lookups/{name}", s.require(needs(auth.CapLookupsWrite), s.handlePutLookup))
	s.mux.HandleFunc("DELETE /api/lookups/{name}", s.require(needs(auth.CapLookupsWrite), s.handleDeleteLookup))
	s.mux.HandleFunc("PATCH /api/lookups/{name}", s.require(needs(auth.CapLookupsWrite), s.handleEditLookup))
	s.mux.HandleFunc("GET /api/lookups/{name}/try", s.require(search, s.handleTryLookup))
	s.mux.HandleFunc("POST /api/lookups/{name}/fetch", s.require(needs(auth.CapLookupsWrite), s.handleFetchLookup))
	s.mux.HandleFunc("GET /api/lookups/{name}/rows/{key}", s.require(search, s.handleKVRow))
	s.mux.HandleFunc("POST /api/lookups/{name}/rows", s.require(needs(auth.CapLookupsWrite), s.handleKVWrite(lookup.KVInsert)))
	s.mux.HandleFunc("PUT /api/lookups/{name}/rows/{key}", s.require(needs(auth.CapLookupsWrite), s.handleKVWrite(lookup.KVReplace)))
	s.mux.HandleFunc("PATCH /api/lookups/{name}/rows/{key}", s.require(needs(auth.CapLookupsWrite), s.handleKVWrite(lookup.KVMerge)))
	s.mux.HandleFunc("DELETE /api/lookups/{name}/rows/{key}", s.require(needs(auth.CapLookupsWrite), s.handleKVDelete))
	s.mux.HandleFunc("POST /api/tokens", s.require(needs(auth.CapTokensWrite), s.handleCreateToken))
	s.mux.HandleFunc("DELETE /api/tokens/{id}", s.require(tokens, s.handleRevokeToken))
	s.public("GET /healthz", "the liveness probe: ok and nothing else", s.handleHealthz)
	static, _ := fs.Sub(ui, "ui") // cannot fail: the directory is embedded at build
	fileServer := http.FileServer(http.FS(static))
	s.mux.public("GET /static/", "the UI's own files", http.StripPrefix("/static/", fileServer))
	index, _ := fs.ReadFile(static, "index.html") // cannot fail: embedded at build
	s.public("GET /{$}", "the UI's page; it signs in through the API", func(w http.ResponseWriter, r *http.Request) {
		// Served by hand: FileServer redirects /index.html to / and would loop.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index) // best effort: a client that went away gets nothing
	})
	// An API path nothing answers, whatever the method, is a JSON 404
	// like every other API error, not the mux's text page.
	s.public("/api/", "the JSON 404 for an API path nothing answers", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no endpoint answers "+r.Method+" "+r.URL.Path)
	})
	s.public("/", "the 404 for any other path", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	return s
}

// ServeHTTP applies the security headers, the request id and the request
// log around the mux, and turns a handler panic into a 500 with a stack
// trace in the log instead of a dropped connection.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r = s.fromProxy(r)
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", uiCSP)
	setIsolation(h, r)
	s.setHSTS(h, r)
	ri := &reqInfo{id: newRequestID()}
	h.Set("X-Request-Id", ri.id)
	r = r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, ri))
	start := time.Now()
	rec := &recorder{ResponseWriter: w, status: 200}
	defer func() {
		if p := recover(); p != nil {
			if p == http.ErrAbortHandler {
				panic(p)
			}
			s.cfg.Logger.Error("panic", "request_id", ri.id, "method", r.Method, "path", r.URL.Path,
				"panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			if !rec.wrote {
				writeJSON(rec, http.StatusInternalServerError, map[string]any{"error": "internal error", "kind": "panic", "request_id": ri.id})
			} else {
				rec.status = http.StatusInternalServerError
			}
		}
		if strings.HasPrefix(r.URL.Path, "/static/") {
			return
		}
		attrs := []any{"request_id", ri.id, "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration_ms", float64(time.Since(start).Microseconds()) / 1000, "bytes", rec.bytes, "ip", clientIP(r)}
		if ri.user != "" {
			attrs = append(attrs, "user", ri.user, "via", ri.via)
		}
		if rec.status >= 500 {
			s.cfg.Logger.Error("request", attrs...)
		} else {
			s.cfg.Logger.Info("request", attrs...)
		}
	}()
	// The firewall's verdict on the client the proxies resolved, before
	// any handler: the 403 is logged and carries the request id.
	if s.firewallRefused(rec, r) {
		return
	}
	s.mux.ServeHTTP(rec, r)
}

// reqInfo is what the request log needs from deeper in the stack: the
// auth guard fills in who the caller turned out to be.
type reqInfo struct {
	id   string
	user string
	via  string
}

type reqInfoKey struct{}

// RequestID returns the request id the server assigned, or "" outside a
// request. It is also the X-Request-Id response header.
func RequestID(ctx context.Context) string {
	if ri, ok := ctx.Value(reqInfoKey{}).(*reqInfo); ok {
		return ri.id
	}
	return ""
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
}

func (r *recorder) WriteHeader(code int) {
	if r.wrote {
		return
	}
	r.wrote = true
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(p []byte) (int, error) {
	r.wrote = true
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the connection, for the
// upload handlers' longer read deadline (budget.go).
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func writeJSON(w http.ResponseWriter, status int, v any) {
	// Every error answer carries its kind and the request id, whichever
	// handler wrote it, so the UI and a client see one shape.
	if m, ok := v.(map[string]any); ok && status >= 400 {
		if _, isErr := m["error"]; isErr {
			if _, has := m["kind"]; !has {
				m["kind"] = errorKind(status)
			}
			if id := w.Header().Get("X-Request-Id"); id != "" {
				m["request_id"] = id
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // best effort: a client that went away gets nothing
}

// writeError answers a failure in the API's one shape,
// {"error","kind","request_id"}: kind from the status unless the handler
// said a finer one (writeJSON fills both), so a client can tell a
// validation error from a limit from a failure.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

// errorKind is the kind a status implies when the handler names none.
func errorKind(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "invalid"
	case http.StatusUnauthorized:
		return "auth"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusRequestEntityTooLarge:
		return "limit"
	case http.StatusTooManyRequests:
		return "busy"
	case http.StatusServiceUnavailable:
		return "unavailable"
	case http.StatusGatewayTimeout:
		return "timeout"
	}
	return "failure"
}

// SearchRequest is the body of POST /api/search.
type SearchRequest struct {
	Query    string `json:"query"`
	Earliest string `json:"earliest"` // Splunk modifier, default -24h
	Latest   string `json:"latest"`   // default now
	Limit    int    `json:"limit"`    // raw events cap, default 1000
	Timeline bool   `json:"timeline"` // also compute the histogram for event searches
	Fields   bool   `json:"fields"`   // also compute the field sidebar
	TZ       string `json:"tz"`       // IANA time zone for earliest=/latest=, default UTC
	// History remembers the search in the caller's history when it
	// succeeds; the search page sets it, dashboards and scripts do not.
	History bool `json:"history"`
	// NoSummary reads the events even where a summary matches the search
	// (the page's bypass).
	NoSummary bool `json:"no_summary,omitempty"`
}

// timeZone resolves the tz of a search request: empty means UTC (nil), and
// anything else must be an IANA zone name.
func timeZone(name string) (*time.Location, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, "UTC") {
		return nil, nil
	}
	if name == "Local" {
		return nil, fmt.Errorf("unknown time zone %q; use an IANA name such as Europe/Berlin", name)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q; use an IANA name such as Europe/Berlin", name)
	}
	return loc, nil
}

// SearchResponse is what the UI renders.
type SearchResponse struct {
	Query     string                `json:"query"`
	Events    bool                  `json:"events"`
	Columns   []string              `json:"columns"`
	Rows      []map[string]any      `json:"rows"`
	Count     int                   `json:"count"`
	Limited   bool                  `json:"limited"`
	LimitedBy string                `json:"limited_by,omitempty"` // events, rows or bytes: the cap that cut the result
	Earliest  time.Time             `json:"earliest"`
	Latest    time.Time             `json:"latest"`
	ElapsedMS float64               `json:"elapsed_ms"`
	SQL       string                `json:"sql"`
	Residual  []string              `json:"residual,omitempty"`
	Timeline  []search.Bucket       `json:"timeline,omitempty"`
	Fields    []search.FieldSummary `json:"fields,omitempty"`
	// Stages is where the time went: parse, plan, the ClickHouse query,
	// each command run in the engine, then the field summary and the
	// timeline when they were asked for.
	Stages []search.Stage `json:"stages,omitempty"`
	// Summary says the search read a summary in place of the events, for
	// which times, and which; the page's badge and its bypass.
	Summary *plan.SummaryUse `json:"summary,omitempty"`
	// Table is the result with its values as the executor holds them
	// (times as times), kept with a job's result so that commands can
	// run over it in-process later; it is not sent.
	Table *exec.Table `json:"-"`
	// Indexes are the index patterns the search ran with, kept with a
	// job's result so that reading it later can check the reader still
	// holds them; it is not sent.
	Indexes []string `json:"-"`
	// Messages are notes about the search for the person who ran it
	// (an outputlookup that copied rows where every searcher reads them).
	Messages []string `json:"messages,omitempty"`
	// kept says the rows are in ClickHouse, not here: a kept job read
	// back, or one whose large result the engine let go of.
	kept bool
	// keptShared says a kept result's rows are read from its shared copy
	// (jobshare.go).
	keptShared bool
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	var req SearchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return
	}
	s.serveSearch(w, r, req, nil)
}

// serveSearch runs a search request under the caller's access and the
// concurrency caps and writes the response; extra joins the audit line.
func (s *Server) serveSearch(w http.ResponseWriter, r *http.Request, req SearchRequest, extra map[string]any) {
	loc, err := s.normalizeSearch(&req, roleLimits(r).MaxEvents)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Cancelling base with search.ErrCancelled is how DELETE
	// /api/searches/{id} stops this search; the timeout sits under it.
	base, cancelSearch := context.WithCancelCause(r.Context())
	defer cancelSearch(nil)
	ctx, cancel := context.WithTimeout(base, s.cfg.Timeout)
	defer cancel()
	id := RequestID(r.Context())
	p, _ := principalFrom(r.Context())
	if err := s.checkQuota(r.Context(), p.User.Name, p.Access.SearchLimits); err != nil {
		var qe *QuotaError
		if errors.As(err, &qe) {
			s.quotaRefused(w, r, qe, "search.rejected", req.Query)
			return
		}
	}
	slot, err := s.searches.TryAcquire(limits.Search{ID: id, User: p.User.Name, Admin: p.can(auth.CapSearchesAdmin), Via: p.Via, Query: req.Query, Cap: p.Access.SearchLimits.Concurrent}, cancelSearch)
	if err != nil {
		s.searchBusy(w, r, err, req)
		return
	}
	defer slot.Release() // on every return, and a panic too
	resp, err := s.runSearch(ctx, req, loc, id, actorOf(r), extra)
	if err != nil {
		s.searchError(w, err)
		return
	}
	s.recordHistory(r, req, resp)
	writeJSON(w, http.StatusOK, resp)
}

// normalizeSearch trims the query, fills the defaults, bounds the event
// limit (by maxEvents, the account's role's, when it is set; else the
// engine's) and resolves the time zone; a request it refuses is a 400.
func (s *Server) normalizeSearch(req *SearchRequest, maxEvents int) (*time.Location, error) {
	if maxEvents <= 0 {
		maxEvents = s.cfg.MaxEvents
	}
	req.Query = strings.TrimSpace(req.Query)
	if req.Query == "" {
		return nil, errors.New("query is empty")
	}
	if req.Earliest == "" {
		req.Earliest = "-24h"
	}
	if req.Latest == "" {
		req.Latest = "now"
	}
	if req.Limit <= 0 || req.Limit > maxEvents {
		req.Limit = min(1000, maxEvents)
	}
	return timeZone(req.TZ)
}

// roleLimits is the caller's search limits from its roles (zero fields
// mean the engine's defaults).
func roleLimits(r *http.Request) auth.SearchLimits {
	p, _ := principalFrom(r.Context())
	return p.Access.SearchLimits
}

// runSearch runs a normalized request under ctx with queryID as the
// ClickHouse query id, audits it as a (extra joins the details), and
// returns the response. It is the one path for a request's search and a
// job's.
func (s *Server) runSearch(ctx context.Context, req SearchRequest, loc *time.Location, queryID string, a actor, extra map[string]any) (*SearchResponse, error) {
	// On a cluster node the search, its subsearches, its timeline and
	// its kill go to one replica, the local one while it is fit.
	client, searches, node := s.cfg.Client, s.cfg.SearchClient, ""
	if s.cfg.Replicas != nil {
		if r := s.cfg.Replicas.Pick(); r.Client != nil && r.Search != nil {
			client, searches, node = r.Client, r.Search, r.Node
			s.bound.Store(queryID, node)
			defer s.bound.Delete(queryID)
		}
	}
	opts := search.Options{Database: s.cfg.Database, Earliest: req.Earliest, Latest: req.Latest, Limit: req.Limit, TimeZone: loc,
		QueryID: queryID, Killer: client, TableRows: s.cfg.Limits.TableRows, MaxBytes: s.cfg.Limits.TableBytes, SearchTime: s.searchTime(a),
		Lookups: lookupResolver{s: s, ctx: ctx}, GeoIP: s.geoipResolver(ctx, client, searches, node, false), Intel: s.intelResolver(ctx, client, searches, node, false),
	}
	opts.Baselines = s.baselineResolver(ctx, client, node, a.user, func() []string { return opts.Indexes })
	// Every query of the search names its account, so system.query_log
	// can count an account's hour for the quotas (D135-5).
	if a.user != "" {
		opts.Settings = map[string]string{"log_comment": a.user}
	}
	// With the events table split across shards the bound replica is the
	// initiator: the search reads a replica of every shard through
	// cluster(view()) and aggregates in two stages (docs/CLUSTER.md,
	// "Shards"; chsql/shards.go), and a lookup joins each shard's own
	// copy of its table.
	if s.cfg.Replicas != nil && s.cfg.Replicas.ReadsShards() {
		opts.Cluster = install.ClusterName
		opts.Lookups = lookupResolver{s: s, ctx: ctx, shards: true}
		opts.GeoIP = s.geoipResolver(ctx, client, searches, node, true)
		opts.Intel = s.intelResolver(ctx, client, searches, node, true)
	}
	// The indexes are the account's as they are when the search runs, not
	// when it was asked for: a job that waited in the queue gets its
	// owner's access of now.
	access, err := s.cfg.Auth.Access(a.user)
	if err != nil {
		access = auth.Access{Indexes: []string{}} // a deleted account reads nothing
	}
	access = auth.NarrowIndexes(access, a.indexes) // a token's own list, out of the owner's of now
	if a.system {
		access.Indexes = auth.EveryIndex() // a built-in alert watches the platform's own indexes
	}
	opts.Indexes = access.Indexes
	// The summaries the account may read stand in for the events where a
	// search matches one (docs/SUMMARIES.md); the bypass reads the events.
	if !a.system {
		opts.Summaries = s.summaryDefs(a.user, access.Indexes)
	}
	opts.NoSummary = req.NoSummary
	// Subsearches: the host's limits, a role's own rows and time when it
	// sets them (docs/LOOKUPS.md, "Subsearches").
	opts.Subsearch = search.SubsearchLimits{Rows: s.cfg.Limits.SubsearchRows, Timeout: s.cfg.Limits.SubsearchTimeout, Depth: s.cfg.Limits.SubsearchDepth}
	if n := access.SearchLimits.SubsearchRows; n > 0 {
		opts.Subsearch.Rows = n
	}
	if n := access.SearchLimits.SubsearchSeconds; n > 0 {
		opts.Subsearch.Timeout = time.Duration(n) * time.Second
	}
	res, err := search.Run(ctx, searches, req.Query, opts)
	details := map[string]any{"query": req.Query, "earliest": req.Earliest, "latest": req.Latest, "limit": req.Limit, "query_id": queryID}
	// The query as typed is what the audit names; with macros, the text
	// they expanded to as well (D131-6).
	if exp, err := spl.Expand(req.Query); err == nil && exp != req.Query {
		details["expanded"] = exp
	}
	if node != "" {
		details["node"] = node
	}
	var messages []string
	if err == nil && res.OutputLookup != "" {
		// The results replace a lookup: the account needs lookups.write,
		// as for an upload; a built-in's search runs as the platform.
		details["outputlookup"] = res.OutputLookup
		switch {
		case !a.system && !access.Can(auth.CapLookupsWrite):
			err = fmt.Errorf("outputlookup needs the %s capability", auth.CapLookupsWrite)
		default:
			var m lookup.Meta
			var wrote bool
			m, wrote, err = s.writeOutputLookup(ctx, res.OutputLookup, res.Output, res.Columns, res.Rows, a.user)
			if wrote && err == nil {
				messages = append(messages, s.stampOutputLookup(res.OutputLookup, access.Indexes))
			}
			if wrote || err != nil {
				s.auditAs(a, "lookup.update", res.OutputLookup, err, map[string]any{"via": "outputlookup", "rows": len(res.Rows), "fields": m.Fields, "query": req.Query,
					"append": res.Output != nil && res.Output.Append})
			}
		}
	}
	for k, v := range extra {
		details[k] = v
	}
	if loc != nil {
		details["tz"] = loc.String()
	}
	s.stopDetails(a.reqID, err, details)
	if res != nil {
		details["count"] = len(res.Rows)
		details["limited"] = res.Limited
		if res.Limited {
			details["limited_by"] = res.LimitedBy
			s.cfg.Logger.Info("search capped", "request_id", a.reqID, "limited_by", res.LimitedBy, "count", len(res.Rows))
		}
		details["elapsed_ms"] = float64(res.Elapsed.Microseconds()) / 1000
		details["sql"] = res.SQL
		if len(res.Residual) > 0 {
			details["residual"] = res.Residual
		}
		details["stages"] = res.Stages
		if res.Summary != nil {
			details["summary"] = res.Summary.Name
			s.noteSummaryUse(res.Summary)
		}
	}
	if req.NoSummary {
		details["no_summary"] = true
	}
	s.auditAs(a, "search", "", err, details)
	if err != nil {
		return nil, err
	}
	resp := &SearchResponse{
		Query: res.Query, Events: res.Events, Columns: res.Columns, Count: len(res.Rows), Limited: res.Limited, LimitedBy: res.LimitedBy,
		Earliest: res.Earliest, Latest: res.Latest, ElapsedMS: float64(res.Elapsed.Microseconds()) / 1000, SQL: res.SQL, Residual: res.Residual,
		Stages: res.Stages, Table: &exec.Table{Columns: res.Columns, Rows: res.Rows}, Indexes: access.Indexes, Summary: res.Summary,
		Messages: messages,
	}
	resp.Rows = make([]map[string]any, len(res.Rows))
	for i, row := range res.Rows {
		resp.Rows[i] = jsonRow(row)
	}
	if req.Fields {
		start := time.Now()
		resp.Fields = search.Summarize(res, 10)
		resp.Stages = append(resp.Stages, search.NewStage("fields", search.Count(len(resp.Fields), "field"), -1, time.Since(start)))
	}
	if req.Timeline && res.Events {
		start := time.Now()
		tl, err := search.Timeline(ctx, searches, req.Query, opts)
		if err != nil {
			s.cfg.Logger.Error("timeline failed", "request_id", a.reqID, "query", req.Query, "err", err.Error())
		} else {
			resp.Timeline = tl
			resp.Stages = append(resp.Stages, search.NewStage("timeline", search.Count(len(tl), "bucket"), -1, time.Since(start)))
		}
	}
	return resp, nil
}

// searchBusy answers a search refused by the concurrency caps: 429 with
// Retry-After, audited and logged with the cap that was full.
func (s *Server) searchBusy(w http.ResponseWriter, r *http.Request, err error, req SearchRequest) {
	var busy *limits.BusyError
	if !errors.As(err, &busy) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	retry := int((busy.RetryAfter + time.Second - 1) / time.Second)
	details := map[string]any{"query": req.Query, "reason": "busy", "scope": busy.Scope, "running": busy.Running, "cap": busy.Cap}
	s.audit(r, "search.rejected", "", err, details)
	s.cfg.Logger.Warn("search rejected", "request_id", RequestID(r.Context()), "scope", busy.Scope, "running", busy.Running, "cap", busy.Cap)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error(), "kind": "busy", "scope": busy.Scope,
		"running": busy.Running, "cap": busy.Cap, "retry_after_s": retry})
}

// handleRunningSearches lists the searches running now: an admin's view
// has everyone's, anyone else's only their own.
func (s *Server) handleRunningSearches(w http.ResponseWriter, r *http.Request) {
	st := s.visibleSearches(r)
	// mine is the caller's own caps as they resolve: its role's where set,
	// else the engine's.
	p, _ := principalFrom(r.Context())
	or := func(v, def int) int {
		if v > 0 {
			return v
		}
		return def
	}
	perUser := st.PerUser
	if p.can(auth.CapSearchesAdmin) {
		perUser = st.PerAdmin
	}
	jobsDefault := or(s.cfg.JobsPerUser, jobs.PerUser)
	subRows, subSecs := s.cfg.Limits.SubsearchRows, int(s.cfg.Limits.SubsearchTimeout/time.Second)
	mine := map[string]any{"concurrent": or(p.Access.SearchLimits.Concurrent, perUser), "jobs": or(p.Access.SearchLimits.Jobs, jobsDefault), "max_events": or(p.Access.SearchLimits.MaxEvents, s.cfg.MaxEvents),
		"subsearch_rows": or(p.Access.SearchLimits.SubsearchRows, subRows), "subsearch_seconds": or(p.Access.SearchLimits.SubsearchSeconds, subSecs)}
	// The quotas, when the account has any, with its use of the last hour.
	if l := p.Access.SearchLimits; l.SearchesPerHour > 0 || l.RowsPerHour > 0 {
		mine["searches_per_hour"], mine["rows_per_hour"] = l.SearchesPerHour, l.RowsPerHour
		if u, err := s.quotaUseOf(r.Context(), p.User.Name); err == nil {
			mine["used"] = u
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"searches": st.Searches, "running": st.Running, "concurrency": st.Concurrency,
		"per_user": st.PerUser, "per_admin": st.PerAdmin, "max_events": s.cfg.MaxEvents, "jobs_per_user": jobsDefault, "jobs": s.jobs.Status(), "mine": mine,
		"subsearch_rows": subRows, "subsearch_seconds": subSecs})
}

// handleCancelSearch stops a running search: the account's own, or any
// for an admin. Someone else's reads as not found, so ids do not leak.
func (s *Server) handleCancelSearch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, _ := principalFrom(r.Context())
	x, ok := s.searches.Get(id)
	if !ok || (!p.can(auth.CapSearchesAdmin) && x.User != p.User.Name) {
		writeError(w, http.StatusNotFound, "no such running search")
		return
	}
	s.searches.Cancel(id, search.ErrCancelled)
	s.audit(r, "search.cancel", id, nil, map[string]any{"owner": x.User, "query": x.Query})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// stopDetails records on the audit line, and in the engine's log, why a
// search ended early: stopped (timeout, cancelled, client gone) and
// whether KILL QUERY found it still running, or the profile limit it hit.
func (s *Server) stopDetails(id string, err error, details map[string]any) {
	var se *search.StoppedError
	var le *search.LimitError
	switch {
	case errors.As(err, &se):
		details["stopped"], details["killed"] = se.Reason, se.Killed
		attrs := []any{"request_id", id, "query_id", se.QueryID, "reason", se.Reason, "killed", se.Killed}
		if se.KillErr != nil {
			details["kill_error"] = se.KillErr.Error()
			attrs = append(attrs, "kill_error", se.KillErr.Error())
			s.cfg.Logger.Error("search stopped; KILL QUERY failed", attrs...)
			return
		}
		s.cfg.Logger.Warn("search stopped", attrs...)
	case errors.As(err, &le):
		details["clickhouse_limit"] = le.Limit // "limit" is the request's event cap
		s.cfg.Logger.Warn("search stopped by a ClickHouse limit", "request_id", id, "limit", le.Limit, "clickhouse_error", le.Err.Name)
	}
}

func (s *Server) searchError(w http.ResponseWriter, err error) {
	status, body := searchErrorBody(err)
	writeJSON(w, status, body)
}

// searchErrorBody maps a failed search to its status and error body: the
// same ones whether the search ran in a request or as a job.
func searchErrorBody(err error) (int, map[string]any) {
	var pe *spl.ParseError
	var me *spl.MacroError
	var qe *search.QueryError
	var se *search.StoppedError
	var le *search.LimitError
	switch {
	case errors.As(err, &me):
		return http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "macro"}
	case errors.As(err, &pe):
		return http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "parse", "pos": pe.Pos}
	case errors.As(err, &se):
		status := http.StatusGatewayTimeout
		switch se.Reason {
		case search.StopCancelled:
			status = http.StatusConflict
		case search.StopClosed:
			status = 499 // nobody reads it; the request log shows it
		}
		return status, map[string]any{"error": err.Error(), "kind": se.Reason}
	case errors.As(err, &le):
		status := http.StatusUnprocessableEntity
		if le.Limit == search.LimitTime {
			status = http.StatusGatewayTimeout
		}
		return status, map[string]any{"error": err.Error(), "kind": "limit", "limit": le.Limit, "sql": le.SQL}
	case errors.As(err, &qe):
		return http.StatusBadGateway, map[string]any{"error": "ClickHouse: " + qe.Err.Error(), "kind": "query", "sql": qe.SQL}
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, map[string]any{"error": "search timed out", "kind": "timeout"}
	case errors.As(err, new(keptError)):
		var ke keptError
		errors.As(err, &ke)
		body := map[string]any{"error": ke.e.Error, "kind": ke.e.Kind}
		for k, v := range ke.e.Detail {
			body[k] = v
		}
		return ke.e.Status, body
	default:
		return http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "plan"}
	}
}

// jsonRow makes a row JSON-friendly: times become RFC 3339 with
// milliseconds in UTC and NaN-like values become null.
func jsonRow(row exec.Row) map[string]any {
	out := make(map[string]any, len(row))
	for k, v := range row {
		switch x := v.(type) {
		case time.Time:
			out[k] = x.UTC().Format("2006-01-02T15:04:05.000Z")
		default:
			out[k] = v
		}
	}
	return out
}

func (s *Server) handleParse(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return
	}
	pl, err := spl.Parse(req.Query)
	if err != nil {
		s.searchError(w, err)
		return
	}
	cmds := make([]string, len(pl.Commands))
	for i, c := range pl.Commands {
		cmds[i] = spl.FormatCommand(c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": cmds})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out := map[string]any{"version": s.cfg.Version, "status": "ok", "license": openLicense()}
	if c := s.clusterBrief(); c != nil {
		out["cluster"] = c
	}
	if f := s.firewallBrief(); f != nil {
		out["firewall"] = f
	}
	ver, err := s.cfg.Client.Ping(ctx)
	if err != nil {
		out["status"] = "degraded"
		out["clickhouse"] = map[string]any{"ok": false, "error": err.Error()}
		writeJSON(w, http.StatusServiceUnavailable, out)
		return
	}
	out["clickhouse"] = map[string]any{"ok": true, "version": ver}
	writeJSON(w, http.StatusOK, out)
}

// handleHealthz is the unauthenticated liveness probe: it says whether the
// engine can reach ClickHouse and nothing else.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain")
	if _, err := s.cfg.Client.Ping(ctx); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("degraded\n")) // best effort: a client that went away gets nothing
		return
	}
	_, _ = w.Write([]byte("ok\n")) // best effort: a client that went away gets nothing
}

func (s *Server) handleSourcetypes(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	sts, err := s.cfg.Store.Sourcetypes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type item struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Decoder     string         `json:"decoder"`
		Builtin     bool           `json:"builtin"`
		Library     *library.State `json:"library,omitempty"`
	}
	items := make([]item, len(sts))
	for i, st := range sts {
		items[i] = item{st.Name, st.Description, st.Decoder, st.Builtin, library.StateOf(st)}
	}
	// The CIM vocabulary rides along for the workbench's model picker.
	writeJSON(w, http.StatusOK, map[string]any{"sourcetypes": items, "cim": ingest.CIMModels})
}

func (s *Server) handleSourcetype(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	st, err := s.cfg.Store.Sourcetype(r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sourcetype": st, "builtin": st.Builtin, "vrl": ingest.SourcetypeVRL(st)})
}

// ListenAndServe runs the server until ctx is cancelled. With certFile and
// keyFile set it serves TLS.
func (s *Server) ListenAndServe(ctx context.Context, addr, certFile, keyFile string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln, certFile, keyFile)
}

// Server timeouts and limits that need no setting (D-FW-10): a slow or
// oversized client is bounded, and no legitimate one comes near them.
// readTimeout bounds reading a whole request, body included (#413):
// the uploads that may take longer (releases, GeoIP databases,
// vulnerability imports) extend their own deadline (uploadReadTimeout).
// There is no write timeout: searches stream their results, exports
// and long polls run for minutes, and the search timeout and each
// handler's own context bound them instead.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 5 * time.Minute
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 64 << 10
)

// Serve runs the server on ln until ctx is cancelled. The firewall
// wraps the listener, so a peer on an enforced deny list is closed
// before its TLS handshake (D-FW-6). With certFile and keyFile set, or
// Config.TLSConfig, it serves TLS.
func (s *Server) Serve(ctx context.Context, ln net.Listener, certFile, keyFile string) error {
	srv := s.httpServer()
	tlsCfg := s.cfg.TLSConfig
	if tlsCfg == nil && certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			ln.Close() // best effort: the listen is abandoned
			return err
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	s.listenAddr, s.listenTLS = ln.Addr().String(), tlsCfg != nil
	ln = s.cfg.Firewall.Listener(ln, "")
	errc := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			// The agents' connections are asked for a client certificate
			// (agents_tls.go); the TLS minimum follows the ui scope.
			srv.TLSConfig = s.listenerTLS(tlsCfg)
			errc <- srv.ServeTLS(ln, "", "")
			return
		}
		errc <- srv.Serve(ln)
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		s.Close()
		return nil
	}
}

// httpServer is the main listener's http.Server.
func (s *Server) httpServer() *http.Server {
	rt := readTimeout
	if s.readTimeout > 0 {
		rt = s.readTimeout
	}
	return &http.Server{Handler: s, ReadHeaderTimeout: min(readHeaderTimeout, rt), ReadTimeout: rt, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderBytes,
		ErrorLog: slog.NewLogLogger(s.cfg.Logger.Handler(), slog.LevelWarn)}
}

// Close stops the search jobs: each one's query is cancelled and killed,
// as a request's search is when its client goes away. It then cancels
// the background work (background.go) and waits for it.
func (s *Server) Close() {
	s.jobs.Close(5 * time.Second)
	if !s.closeBackground() {
		s.cfg.Logger.Warn("background work was still running when the server closed")
	}
}
