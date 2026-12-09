// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// The Apps page and the connector inputs' editor (docs/APPS.md): the
// apps installed, the ones built in, the library on logline.cloud, and
// installing from any of them or from a file.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/connector"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// DefaultAppLibrary is the library the Apps page searches; AppLibraryEnv
// overrides it for a lab or a test, as the license and support servers
// are overridden.
const (
	DefaultAppLibrary = "https://logline.cloud"
	AppLibraryEnv     = "LOGLINE_APP_LIBRARY"
)

func (s *Server) appsOn(w http.ResponseWriter) bool {
	if s.cfg.Apps == nil || s.cfg.Store == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "apps are not available on this engine", "kind": "not_found"})
		return false
	}
	return true
}

// appView is an app as the page lists it.
type appView struct {
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Publisher   string          `json:"publisher"`
	Connects    []string        `json:"connects,omitempty"`
	Hosts       []string        `json:"hosts,omitempty"`
	Docs        []string        `json:"docs,omitempty"`
	Connectors  []connectorView `json:"connectors,omitempty"`
	Sourcetypes []string        `json:"sourcetypes,omitempty"`
	Dashboards  []string        `json:"dashboards,omitempty"`
	Searches    []string        `json:"searches,omitempty"`
}

// connectorView is what the connector input's editor needs.
type connectorView struct {
	Ref         string              `json:"ref"`
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Hosts       []string            `json:"hosts"`
	Settings    []connector.Setting `json:"settings"`
	Sourcetype  string              `json:"sourcetype"`
	Interval    string              `json:"interval"`
	Docs        []string            `json:"docs,omitempty"`
}

func viewApp(a *apps.App) appView {
	v := appView{Name: a.Name, Version: a.Version, Title: a.Title, Description: a.Description, Publisher: a.Publisher,
		Connects: a.Connects, Hosts: a.Hosts(), Docs: a.Docs}
	for _, c := range a.Connectors {
		v.Connectors = append(v.Connectors, connectorView{Ref: a.Name + "/" + c.Name, Title: c.Title, Description: c.Description, Hosts: c.Hosts,
			Settings: c.Settings, Sourcetype: c.Event.Sourcetype, Interval: connector.FormatDuration(c.Interval.D()), Docs: c.Docs})
	}
	for _, st := range a.Sourcetypes {
		v.Sourcetypes = append(v.Sourcetypes, st.Name)
	}
	for _, d := range a.Dashboards {
		v.Dashboards = append(v.Dashboards, d.Title)
	}
	for _, sv := range a.Searches {
		v.Searches = append(v.Searches, sv.Title)
	}
	return v
}

// handleApps lists the installed apps (with what each is, where it came
// from, the inputs that use it) and the built-in ones.
func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	if !s.appsOn(w) {
		return
	}
	list, err := s.cfg.Apps.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type installedView struct {
		apps.Installed
		App    appView  `json:"app"`
		Inputs []string `json:"inputs"`
		Error  string   `json:"error,omitempty"`
	}
	installed := []installedView{}
	for _, in := range list {
		x := installedView{Installed: in, Inputs: s.appInputs(in.Name)}
		if _, a, err := s.cfg.Apps.Get(in.Name); err != nil {
			x.Error = err.Error()
		} else {
			x.App = viewApp(a)
		}
		installed = append(installed, x)
	}
	builtin := []appView{}
	all, err := apps.Builtins()
	for _, a := range all {
		builtin = append(builtin, viewApp(a))
	}
	out := map[string]any{"installed": installed, "builtin": builtin, "library": s.appLibrary(), "version": s.cfg.Version}
	if err != nil {
		out["builtin_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) appLibrary() string {
	if s.cfg.AppLibrary != "" {
		return strings.TrimRight(s.cfg.AppLibrary, "/")
	}
	return DefaultAppLibrary
}

// appInputs are the connector inputs that use an app's connectors.
func (s *Server) appInputs(app string) []string {
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		return nil
	}
	out := []string{}
	for _, in := range inputs {
		if a, _, _ := cutRef(in.Connector); in.Type == ingest.InputConnector && a == app {
			out = append(out, in.ID)
		}
	}
	return out
}

// handleInstallApp installs or upgrades an app: a built-in one by name,
// a library version by its item and number, or a document (an app, or a
// library envelope saved to a file). A bare app document from a file
// installs only when the request says unsigned (D117-7).
func (s *Server) handleInstallApp(w http.ResponseWriter, r *http.Request) {
	if !s.appsOn(w) {
		return
	}
	var req struct {
		Builtin  string          `json:"builtin"`
		Library  string          `json:"library"`
		Version  int             `json:"version"`
		Document json.RawMessage `json:"document"`
		Unsigned bool            `json:"unsigned"`
		DryRun   bool            `json:"dry_run"`
		// InternalEndpoints acknowledges that the app's connectors reach
		// addresses inside the network (#416): required when they name
		// an address, and it exempts their calls from the outbound
		// address policy's loopback and private rules.
		InternalEndpoints bool `json:"internal_endpoints"`
	}
	if !decodeUpTo(w, r, &req, apps.MaxSize*2) {
		return
	}
	var a *apps.App
	var src apps.Source
	var err error
	switch {
	case req.Builtin != "":
		b, ok := apps.Builtin(req.Builtin)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "no built-in app named " + req.Builtin, "kind": "not_found"})
			return
		}
		a, src = b, apps.Source{Kind: apps.FromBuiltin, Publisher: b.Publisher, Official: true}
	case req.Library != "":
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		a, src, err = s.fetchLibraryApp(ctx, req.Library, req.Version)
	case len(req.Document) > 0:
		a, src, err = s.readAppDocument(req.Document, req.Unsigned)
	default:
		err = errors.New("say what to install: builtin, library or document")
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	addrHosts := a.AddressHosts()
	if req.DryRun {
		// What the page shows before the operator says yes: the app, its
		// source, the hosts its connectors talk to, and those that are
		// addresses, which need the internal endpoints acknowledged.
		writeJSON(w, http.StatusOK, map[string]any{"app": viewApp(a), "source": src, "address_hosts": addrHosts})
		return
	}
	if len(addrHosts) > 0 && !req.InternalEndpoints {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":         fmt.Sprintf("app %s's connectors reach addresses (%s), not host names: install it only if they are services inside your network, and say so (internal_endpoints)", a.Name, strings.Join(addrHosts, ", ")),
			"kind":          "internal_endpoints",
			"address_hosts": addrHosts,
		})
		return
	}
	src.InternalEndpoints = req.InternalEndpoints
	p, _ := principalFrom(r.Context())
	res, err := s.cfg.Apps.Install(a, src, p.User.Name)
	event := "app.install"
	if res != nil && res.From != "" {
		event = "app.upgrade"
	}
	s.audit(r, event, a.Name, err, map[string]any{"version": a.Version, "source": src, "hosts": a.Hosts(), "internal_endpoints": req.InternalEndpoints})
	var ce *apps.ConflictError
	switch {
	case errors.As(err, &ce):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict", "objects": ce.Objects})
		return
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "app": viewApp(a), "pending": res.SourcetypesChanged()})
}

// readAppDocument reads a file's document: a library envelope, which must
// verify, or a bare app, which must be allowed unsigned.
func (s *Server) readAppDocument(doc json.RawMessage, unsigned bool) (*apps.App, apps.Source, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(doc, &probe); err != nil {
		return nil, apps.Source{}, fmt.Errorf("the file is not JSON: %w", err)
	}
	if _, ok := probe["signature"]; ok {
		var env apps.Envelope
		if err := json.Unmarshal(doc, &env); err != nil {
			return nil, apps.Source{}, err
		}
		data, err := env.Open()
		if err != nil {
			return nil, apps.Source{}, err
		}
		a, err := apps.Parse(data, s.cfg.Version)
		return a, env.Source(), err
	}
	if !unsigned {
		return nil, apps.Source{}, errors.New("this app is not signed by the library, so nobody reviewed it: install it only if you trust where it came from, and say so (unsigned)")
	}
	a, err := apps.Parse(doc, s.cfg.Version)
	if err != nil {
		return nil, apps.Source{}, err
	}
	return a, apps.Source{Kind: apps.FromFile, Publisher: a.Publisher}, nil
}

// fetchLibraryApp gets a version (0: the latest) of a library item as a
// signed envelope. The library serves versions its staff approved and
// nothing else (a submitted, declined or withdrawn version is a 404 like
// one that does not exist), so the engine asks for no state: the site's
// signature is the proof the version was approved (D279-1).
func (s *Server) fetchLibraryApp(ctx context.Context, item string, version int) (*apps.App, apps.Source, error) {
	u := s.appLibrary() + "/api/library/apps/" + url.PathEscape(item)
	if version > 0 {
		u += "?v=" + strconv.Itoa(version)
	}
	body, err := s.libraryGet(ctx, u, apps.MaxSize*2)
	if err != nil {
		return nil, apps.Source{}, err
	}
	return s.readAppDocument(body, false)
}

func (s *Server) libraryGet(ctx context.Context, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "logline/"+s.cfg.Version)
	hc := egress.Client(egress.PurposeApps, 30*time.Second)
	res, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the library at %s does not answer: %w", s.appLibrary(), err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, errors.New("the library's answer is too large")
	}
	if res.StatusCode != http.StatusOK {
		var e struct{ Error string }
		json.Unmarshal(body, &e) // best effort: the status says enough without it
		if e.Error == "" {
			e.Error = res.Status
		}
		return nil, fmt.Errorf("the library: %s", e.Error)
	}
	return body, nil
}

// handleAppLibrary searches the library's apps, through the engine so
// the page needs no other origin. The site lists apps with an approved
// version only, each with `latest_version` (the latest approved),
// `state` ("approved") and `reviewed` (when staff approved it, or null
// for one published before review existed); the answer passes through
// as it came.
func (s *Server) handleAppLibrary(w http.ResponseWriter, r *http.Request) {
	if !s.appsOn(w) {
		return
	}
	q := url.Values{}
	for _, k := range []string{"q", "connects"} {
		if v := r.URL.Query().Get(k); v != "" {
			q.Set(k, v)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	body, err := s.libraryGet(ctx, s.appLibrary()+"/api/library/apps?"+q.Encode(), 4<<20)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "kind": "unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body) // best effort: the client's connection
}

// handleRemoveApp uninstalls an app.
func (s *Server) handleRemoveApp(w http.ResponseWriter, r *http.Request) {
	if !s.appsOn(w) {
		return
	}
	name := r.PathValue("name")
	res, err := s.cfg.Apps.Remove(name)
	s.audit(r, "app.remove", name, err, nil)
	switch {
	case errors.Is(err, apps.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no app named " + name + " is installed", "kind": "not_found"})
	case errors.Is(err, apps.ErrInUse):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"result": res, "pending": res.SourcetypesChanged()})
	}
}

// prepareConnector checks a connector input's settings against its
// connector and splits the secret ones out; a secret left empty on an
// edit keeps the stored one. The connectors' loopback input is made the
// first time.
func (s *Server) prepareConnector(in *ingest.Input, cur *ingest.Input) error {
	if s.cfg.Apps == nil {
		return errors.New("apps are not available on this engine")
	}
	a, i, err := s.cfg.Apps.Connector(in.Connector)
	if err != nil {
		return err
	}
	spec := &a.Connectors[i]
	all := map[string]string{}
	for k, v := range in.Settings {
		all[k] = v
	}
	for k, v := range in.Secrets {
		if v != "" {
			all[k] = v
		}
	}
	if cur != nil && cur.Connector == in.Connector {
		for k, v := range cur.Secrets {
			if strings.TrimSpace(all[k]) == "" {
				all[k] = v
			}
		}
	}
	clean, err := spec.CleanSettings(all)
	if err != nil {
		return err
	}
	in.Settings, in.Secrets = map[string]string{}, map[string]string{}
	for k, v := range clean {
		if spec.Secret(k) {
			in.Secrets[k] = v
		} else {
			in.Settings[k] = v
		}
	}
	if len(in.Secrets) == 0 {
		in.Secrets = nil
	}
	if in.Sourcetype == "" {
		in.Sourcetype = spec.Event.Sourcetype
	}
	_, err = ensureLoopbackInput(s.cfg.Store, ConnectorsInput, connectorsToken, connectorsPort)
	return err
}

func (s *Server) registerAppRoutes() {
	read := needs(auth.CapInputsRead)
	write := needs(auth.CapAppsWrite)
	s.mux.HandleFunc("GET /api/apps", s.require(read, s.handleApps))
	s.mux.HandleFunc("GET /api/apps/library", s.require(read, s.handleAppLibrary))
	s.mux.HandleFunc("POST /api/apps/install", s.require(write, s.handleInstallApp))
	s.mux.HandleFunc("DELETE /api/apps/{name}", s.require(write, s.handleRemoveApp))
	s.mux.HandleFunc("GET /api/connectors/status", s.require(read, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"connectors": s.ConnectorStatuses()})
	}))
}
