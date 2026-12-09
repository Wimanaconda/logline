// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// DefaultOSV is OSV.dev's API. It needs no account; what it is sent is
// each component's ecosystem, name and version, nothing about the host
// (docs/VULNERABILITIES.md, "What is sent").
const DefaultOSV = "https://api.osv.dev"

// OSV is an advisory in the OSV schema (https://ossf.github.io/osv-schema/),
// the fields Logline reads.
type OSV struct {
	ID               string          `json:"id"`
	Modified         time.Time       `json:"modified"`
	Published        time.Time       `json:"published,omitzero"`
	Withdrawn        time.Time       `json:"withdrawn,omitzero"`
	Aliases          []string        `json:"aliases,omitempty"`
	Summary          string          `json:"summary,omitempty"`
	Details          string          `json:"details,omitempty"`
	Severity         []Score         `json:"severity,omitempty"`
	Affected         []Affected      `json:"affected,omitempty"`
	References       []Reference     `json:"references,omitempty"`
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
}

// Score is a severity entry: CVSS_V3, CVSS_V4 or Ubuntu with its vector
// or word.
type Score struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Affected is one package an advisory covers.
type Affected struct {
	Package           Package         `json:"package"`
	Severity          []Score         `json:"severity,omitempty"`
	Ranges            []Range         `json:"ranges,omitempty"`
	Versions          []string        `json:"versions,omitempty"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific,omitempty"`
}

// Package names a package in an ecosystem.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl,omitempty"`
}

// Range is a run of affected versions as events.
type Range struct {
	Type   string  `json:"type"`
	Repo   string  `json:"repo,omitempty"`
	Events []Event `json:"events"`
}

// Event opens or closes a range.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Reference is a link an advisory gives.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Imports are the Go packages and symbols an affected Go module's
// advisory names (ecosystem_specific.imports).
type Imports struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols,omitempty"`
}

func (a Affected) imports() []Imports {
	var es struct {
		Imports []Imports `json:"imports"`
	}
	if len(a.EcosystemSpecific) == 0 || json.Unmarshal(a.EcosystemSpecific, &es) != nil {
		return nil
	}
	return es.Imports
}

// dbSeverity is database_specific.severity: GitHub's CRITICAL, HIGH,
// MODERATE, LOW.
func (o OSV) dbSeverity() string {
	var ds struct {
		Severity string `json:"severity"`
	}
	if len(o.DatabaseSpecific) == 0 || json.Unmarshal(o.DatabaseSpecific, &ds) != nil {
		return ""
	}
	switch strings.ToUpper(ds.Severity) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MODERATE", "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	}
	return ""
}

// rating is what an advisory says of its severity. For an Ubuntu
// package, Ubuntu's priority: the distribution's judgment of the issue
// in the build it ships, which a CVSS score written for the upstream
// project often overstates (a fresh 24.04 rated git and systemd issues
// "high" by CVSS that Ubuntu rates low or medium, #456); the CVSS score
// is still given. Otherwise the CVSS 3 score when it gives a vector,
// else the database's word, else Ubuntu's priority.
type rating struct {
	severity string
	score    float64
	vector   string
	source   string
}

func (o OSV) rate(a *Affected) rating {
	scores := slices.Clone(o.Severity)
	if a != nil {
		scores = append(scores, a.Severity...)
	}
	var r rating
	for _, s := range scores {
		switch s.Type {
		case "CVSS_V3":
			if v, ok := CVSS3(s.Score); ok && v >= r.score {
				r = rating{severity: SeverityOf(v), score: v, vector: s.Score, source: strings.Replace(strings.SplitN(s.Score, "/", 2)[0], ":", " ", 1)}
			}
		case "CVSS_V4":
			if r.vector == "" {
				r.vector = s.Score
			}
		}
	}
	// The source names where the score came from, which the page shows
	// beside it; with no score it names where the severity came from.
	if w := ubuntuPriority(scores); w != "" {
		r.severity = w
		if r.score == 0 {
			r.source = "Ubuntu priority"
		}
		return r
	}
	if r.score > 0 {
		return r
	}
	if s := o.dbSeverity(); s != "" {
		r.severity, r.source = s, "advisory database"
		return r
	}
	r.severity = "unknown"
	return r
}

// ubuntuPriority is the Ubuntu priority among an advisory's
// severities, as a severity word ("negligible" reads low); "" when it
// gives none, or one this engine does not know.
func ubuntuPriority(scores []Score) string {
	for _, s := range scores {
		if s.Type != "Ubuntu" {
			continue
		}
		w := strings.ToLower(s.Score)
		if w == "negligible" {
			w = "low"
		}
		if SeverityRank(w) < len(Severities)-1 {
			return w
		}
	}
	return ""
}

// cve is the advisory's CVE id, its own or an alias.
func (o OSV) cve() string {
	if strings.HasPrefix(o.ID, "CVE-") {
		return o.ID
	}
	for _, a := range o.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return ""
}

// ---- matching -----------------------------------------------------------------------

// affects answers whether an affected entry covers a version, and the
// first fixed version past it when one is known. known is false when
// the entry has only git ranges, which cannot be told without the
// repository.
func (a Affected) affects(version string) (hit bool, fixed string, known bool) {
	eco := a.Package.Ecosystem
	v := queryVersion(eco, version)
	if slices.Contains(a.Versions, v) || slices.Contains(a.Versions, version) {
		hit, known = true, true
	}
	for _, r := range a.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		known = true
		in, fix := inRange(eco, r.Events, v)
		if in {
			hit = true
			if fix != "" && (fixed == "" || Compare(eco, fix, fixed) < 0) {
				fixed = fix
			}
		}
	}
	return hit, fixed, known
}

// inRange evaluates one range's events, ordered by version with an
// introduction before a fix at the same version: the version is
// affected when the last event at or below it introduced, or it is no
// later than a last_affected. fixed is the first fix after it.
func inRange(eco string, events []Event, v string) (bool, string) {
	type ev struct {
		kind, at string
	}
	var evs []ev
	for _, e := range events {
		switch {
		case e.Introduced != "":
			evs = append(evs, ev{"i", e.Introduced})
		case e.Fixed != "":
			evs = append(evs, ev{"f", e.Fixed})
		case e.LastAffected != "":
			evs = append(evs, ev{"l", e.LastAffected})
		}
	}
	at := func(x string) string {
		if x == "0" {
			return ""
		}
		return x
	}
	sort.SliceStable(evs, func(i, j int) bool {
		a, b := at(evs[i].at), at(evs[j].at)
		if a == "" || b == "" {
			return a == "" && b != ""
		}
		return Compare(eco, a, b) < 0
	})
	in := false
	fixed := ""
	for _, e := range evs {
		x := at(e.at)
		switch e.kind {
		case "i":
			if x == "" || Compare(eco, v, x) >= 0 {
				in = true
			}
		case "f":
			if Compare(eco, v, x) >= 0 {
				in = false
			} else if in && fixed == "" {
				fixed = x
			}
		case "l":
			if Compare(eco, v, x) > 0 {
				in = false
			}
		}
	}
	return in, fixed
}

// queryVersion is a version as OSV writes it for the ecosystem: Go's
// without the leading v.
func queryVersion(eco, v string) string {
	if eco == "Go" || eco == "npm" {
		return strings.TrimPrefix(v, "v")
	}
	return v
}

// ---- the OSV.dev client ----------------------------------------------------------------

// Client asks OSV.dev, or a server that answers as it does.
type Client struct {
	Base string
	HTTP *http.Client
	// Agent is the User-Agent: the product and version, nothing else.
	Agent string
}

func (c Client) base() string {
	if c.Base == "" {
		return DefaultOSV
	}
	return strings.TrimRight(c.Base, "/")
}

func (c Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return egress.Client(egress.PurposeVulns, 60*time.Second)
}

func (c Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Agent != "" {
		req.Header.Set("User-Agent", c.Agent)
	}
	res, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 300)) // best effort: the status says enough without it
		return fmt.Errorf("%s answered %d: %s", req.URL.Host, res.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
}

// Hit is an advisory OSV says covers a query, with its modified time.
type Hit struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

// QueryBatch asks which advisories cover each component, in batches of
// at most 500 queries, following each result's page token.
func (c Client) QueryBatch(ctx context.Context, comps []Component) ([][]Hit, error) {
	out := make([][]Hit, len(comps))
	type q struct {
		Package   map[string]string `json:"package"`
		Version   string            `json:"version"`
		PageToken string            `json:"page_token,omitempty"`
	}
	type ans struct {
		Results []struct {
			Vulns         []Hit  `json:"vulns"`
			NextPageToken string `json:"next_page_token"`
		} `json:"results"`
	}
	pending := make([]int, len(comps))
	for i := range comps {
		pending[i] = i
	}
	tokens := map[int]string{}
	for round := 0; len(pending) > 0 && round < 20; round++ {
		var next []int
		for start := 0; start < len(pending); start += 500 {
			idx := pending[start:min(start+500, len(pending))]
			qs := make([]q, len(idx))
			for k, i := range idx {
				cp := comps[i]
				qs[k] = q{Package: map[string]string{"ecosystem": cp.Ecosystem, "name": cp.Name}, Version: queryVersion(cp.Ecosystem, cp.Version), PageToken: tokens[i]}
			}
			var a ans
			if err := c.do(ctx, http.MethodPost, "/v1/querybatch", map[string]any{"queries": qs}, &a); err != nil {
				return nil, err
			}
			if len(a.Results) != len(idx) {
				return nil, fmt.Errorf("OSV answered %d results to %d queries", len(a.Results), len(idx))
			}
			for k, r := range a.Results {
				i := idx[k]
				out[i] = append(out[i], r.Vulns...)
				if r.NextPageToken != "" {
					tokens[i] = r.NextPageToken
					next = append(next, i)
				}
			}
		}
		pending = next
	}
	return out, nil
}

// Get fetches one advisory.
func (c Client) Get(ctx context.Context, id string) (OSV, error) {
	var o OSV
	err := c.do(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, &o)
	if err == nil && o.ID != id {
		err = fmt.Errorf("asked for %s, OSV answered %q", id, o.ID)
	}
	return o, err
}

// GetAll fetches advisories four at a time; progress hears each one.
func (c Client) GetAll(ctx context.Context, ids []string, progress func(done int)) (map[string]OSV, error) {
	out := map[string]OSV{}
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	done := 0
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			o, err := c.Get(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			done++
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			out[id] = o
			if progress != nil {
				progress(done)
			}
		}(id)
	}
	wg.Wait()
	return out, firstErr
}

// ---- files ------------------------------------------------------------------------------

// ResultFormat names the file `logline vulns fetch` writes on a host
// that reaches OSV, for a host that does not.
const ResultFormat = "logline-osv-result/1"

// Result is that file.
type Result struct {
	Format     string    `json:"format"`
	FetchedAt  time.Time `json:"fetched_at"`
	Source     string    `json:"source"`
	Components int       `json:"components"`
	Advisories []OSV     `json:"advisories"`
	// KEV are the CVE ids on CISA's catalog when the fetch asked it.
	KEV []string `json:"kev,omitempty"`
}

// Parsed is what an uploaded file held.
type Parsed struct {
	Kind       string // osv (records or an export), result, kev, epss
	Advisories []OSV
	AsOf       time.Time
	KEV        []string
	EPSS       map[string]EPSS // FIRST's scores, by CVE (kind epss)
	Model      string          // FIRST's model version (kind epss)
	Files      int
}

// ParseFile reads an uploaded advisory file: an OSV export (a zip of
// records, as osv.dev's per-ecosystem all.zip), one record or an array
// of them, a result file, or CISA's KEV catalog. keep, when set, says
// which records to hold on to (those that name a component here), so a
// large export is read without keeping it.
func ParseFile(name string, r io.ReaderAt, size int64, keep func(OSV) bool) (Parsed, error) {
	head := make([]byte, 4)
	n, _ := r.ReadAt(head, 0) // best effort: a short file fails below
	if n >= 4 && bytes.Equal(head, []byte("PK\x03\x04")) {
		return parseZip(r, size, keep)
	}
	if size > MaxImport {
		return Parsed{}, invalid("%s is larger than %d MiB", name, MaxImport>>20)
	}
	// FIRST's EPSS CSV, gzipped as FIRST publishes it or not (#349).
	if n >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		if !looksEPSS(gunzipHead(r, size)) {
			return Parsed{}, invalid("%s is gzipped but not FIRST's EPSS CSV; OSV exports are zip archives", name)
		}
		zr, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
		if err != nil {
			return Parsed{}, invalid("%s does not gunzip: %v", name, err)
		}
		defer zr.Close()
		return parseEPSS(io.LimitReader(zr, 4*MaxImport))
	}
	start := make([]byte, 64)
	n, _ = r.ReadAt(start, 0) // best effort: a short file is read whole below
	if looksEPSS(start[:n]) {
		return parseEPSS(io.NewSectionReader(r, 0, size))
	}
	data, err := io.ReadAll(io.NewSectionReader(r, 0, size))
	if err != nil {
		return Parsed{}, err
	}
	return parseJSON(data, keep)
}

func parseZip(r io.ReaderAt, size int64, keep func(OSV) bool) (Parsed, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return Parsed{}, invalid("the file is not a zip archive OSV writes: %v", err)
	}
	p := Parsed{Kind: "osv"}
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".json") || f.UncompressedSize64 > 32<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return Parsed{}, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 32<<20))
		rc.Close()
		if err != nil {
			return Parsed{}, err
		}
		var o OSV
		if json.Unmarshal(data, &o) != nil || o.ID == "" {
			continue
		}
		p.Files++
		if o.Modified.After(p.AsOf) {
			p.AsOf = o.Modified
		}
		if keep == nil || keep(o) {
			p.Advisories = append(p.Advisories, o)
		}
	}
	if p.Files == 0 {
		return Parsed{}, invalid("the archive holds no OSV records")
	}
	return p, nil
}

func parseJSON(data []byte, keep func(OSV) bool) (Parsed, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return Parsed{}, invalid("the file is empty")
	}
	add := func(p *Parsed, list []OSV) {
		for _, o := range list {
			if o.ID == "" {
				continue
			}
			p.Files++
			if o.Modified.After(p.AsOf) {
				p.AsOf = o.Modified
			}
			if keep == nil || keep(o) {
				p.Advisories = append(p.Advisories, o)
			}
		}
	}
	if data[0] == '[' {
		var list []OSV
		if err := json.Unmarshal(data, &list); err != nil {
			return Parsed{}, invalid("the file is not a list of OSV records: %v", err)
		}
		p := Parsed{Kind: "osv"}
		add(&p, list)
		if p.Files == 0 {
			return Parsed{}, invalid("the list holds no OSV records")
		}
		return p, nil
	}
	var probe struct {
		Format          string          `json:"format"`
		ID              string          `json:"id"`
		CatalogVersion  string          `json:"catalogVersion"`
		DateReleased    time.Time       `json:"dateReleased"`
		Vulnerabilities json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return Parsed{}, invalid("the file is not JSON: %v", err)
	}
	switch {
	case probe.Format == ResultFormat:
		var res Result
		if err := json.Unmarshal(data, &res); err != nil {
			return Parsed{}, invalid("the result file does not read: %v", err)
		}
		p := Parsed{Kind: "result", KEV: res.KEV}
		add(&p, res.Advisories)
		p.AsOf = res.FetchedAt
		return p, nil
	case probe.Format != "":
		return Parsed{}, invalid("%q is not a format this version reads (it reads %s)", probe.Format, ResultFormat)
	case probe.CatalogVersion != "" && len(probe.Vulnerabilities) > 0:
		ids, err := parseKEV(data)
		if err != nil {
			return Parsed{}, err
		}
		return Parsed{Kind: "kev", KEV: ids, AsOf: probe.DateReleased, Files: len(ids)}, nil
	case probe.ID != "":
		var o OSV
		if err := json.Unmarshal(data, &o); err != nil {
			return Parsed{}, invalid("the record does not read: %v", err)
		}
		p := Parsed{Kind: "osv"}
		add(&p, []OSV{o})
		return p, nil
	}
	return Parsed{}, errors.New("the file is neither OSV records, a result file nor CISA's KEV catalog")
}
