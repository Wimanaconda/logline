// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

// Component is one piece of software the platform runs, as the SBOM
// lists it and the check asks about it.
type Component struct {
	Part    string `json:"part"`
	Kind    string `json:"kind"` // application, library, os-package, data
	Name    string `json:"name"`
	Version string `json:"version"`
	// Ecosystem is OSV's for the component ("Go", "npm", "Ubuntu:24.04:LTS",
	// "GIT"); "" is a component that is listed but not checked.
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
	// Source says where the version was read: build info, the vendored
	// file's table, the server, versions.json, the pinned version, dpkg.
	Source  string `json:"source"`
	SHA256  string `json:"sha256,omitempty"`
	License string `json:"license,omitempty"`
	// Package is the distribution's binary package an OS component was
	// read from, when its name is the source package's.
	Package string `json:"package,omitempty"`
	// UsedBy names what runs it: engine, agent linux/amd64, or a
	// ClickHouse node.
	UsedBy []string `json:"used_by,omitempty"`
	Note   string   `json:"note,omitempty"`
}

// Ref is the component's identity: ecosystem, name and version.
func (c Component) Ref() string {
	eco := c.Ecosystem
	if eco == "" {
		eco = c.Part
	}
	return eco + "/" + c.Name + "@" + c.Version
}

// Display is the component's name for people.
func (c Component) Display() string {
	switch {
	case c.Ecosystem == "Go" && c.Name == "stdlib":
		return "Go standard library"
	case c.Part == PartClickHouse:
		return "ClickHouse"
	case c.Part == PartVector:
		return "Vector"
	}
	return c.Name
}

// The repositories the release tags of ClickHouse and Vector are asked
// about in OSV's GIT ecosystem.
const (
	ClickHouseRepo = "https://github.com/ClickHouse/ClickHouse"
	VectorRepo     = "https://github.com/vectordotdev/vector"
)

// FromBuildInfo lists a Go binary's modules and its standard library.
// used names the binary (engine, agent linux/amd64). The main module is
// listed as the application and not checked: it is Logline itself.
func FromBuildInfo(bi *debug.BuildInfo, app, version, used string) []Component {
	if bi == nil {
		return nil
	}
	part := PartEngine
	if strings.HasPrefix(used, "agent") {
		part = PartAgent
	}
	out := []Component{{Part: part, Kind: "application", Name: app, Version: version, Source: "build info", UsedBy: []string{used},
		PURL: "pkg:generic/" + app + "@" + version, License: "Apache-2.0"}}
	gov := strings.TrimPrefix(bi.GoVersion, "go")
	if i := strings.IndexAny(gov, " "); i >= 0 {
		gov = gov[:i]
	}
	if gov != "" {
		out = append(out, Component{Part: part, Kind: "library", Name: "stdlib", Version: gov, Ecosystem: "Go", Source: "build info", UsedBy: []string{used},
			PURL: "pkg:golang/stdlib@v" + gov, License: "BSD-3-Clause"})
	}
	for _, d := range bi.Deps {
		m := d
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Version == "" || m.Version == "(devel)" {
			continue
		}
		out = append(out, Component{Part: part, Kind: "library", Name: m.Path, Version: m.Version, Ecosystem: "Go", Source: "build info",
			PURL: "pkg:golang/" + m.Path + "@" + m.Version, UsedBy: []string{used}})
	}
	return out
}

var vendorRow = regexp.MustCompile("^\\| `([^`]+)` \\| (.+?) \\| ([0-9][0-9A-Za-z.+-]*) \\| (.+?) \\| `([0-9a-f]{64})` \\|")
var linkText = regexp.MustCompile(`\[([^\]]+)\]\([^)]*\)`)

// FromVendorTable lists the UI's vendored libraries from the table in
// internal/server/ui/vendor/README.md: file, project, version, license,
// SHA-256. A library spread over several files is one component, the
// first file's sum its hash. Each is checked as its npm package.
func FromVendorTable(readme []byte) []Component {
	var out []Component
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(readme))
	for sc.Scan() {
		m := vendorRow.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		file, project, version, lic, sum := m[1], m[2], m[3], m[4], m[5]
		project = strings.TrimSpace(linkText.ReplaceAllString(project, "$1"))
		pkg := npmName(file, project)
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		kind := "library"
		if strings.HasSuffix(file, ".json") {
			kind = "data"
		}
		licID, _, _ := strings.Cut(strings.TrimSpace(lic), " ")
		out = append(out, Component{Part: PartUI, Kind: kind, Name: pkg, Version: version, Ecosystem: "npm", Source: "vendored " + file, SHA256: sum,
			PURL: "pkg:npm/" + pkg + "@" + version, License: licID, UsedBy: []string{"engine"}})
	}
	return out
}

func npmName(file, project string) string {
	p := strings.ToLower(project)
	switch {
	case strings.Contains(p, "echarts"):
		return "echarts"
	case strings.Contains(p, "gridstack"):
		return "gridstack"
	case strings.Contains(p, "world-atlas"):
		return "world-atlas"
	}
	base := strings.TrimSuffix(file, filepath.Ext(file))
	return strings.TrimSuffix(base, ".min")
}

// Pinned lists ClickHouse and Vector at the versions a Logline release
// pins (internal/install/layout.go); the host's own answer replaces
// them when it has one.
func Pinned(clickhouse, vector string) []Component {
	return []Component{ClickHouse(clickhouse, "pinned by this release", nil), Vector(vector, "pinned by this release")}
}

// ClickHouse is the database at a version, checked in OSV's GIT
// ecosystem by its release tag.
func ClickHouse(version, source string, nodes []string) Component {
	tag := "v" + strings.TrimPrefix(version, "v")
	if !strings.HasSuffix(tag, "-lts") && !strings.HasSuffix(tag, "-stable") {
		tag += "-lts"
	}
	return Component{Part: PartClickHouse, Kind: "application", Name: ClickHouseRepo, Version: tag, Ecosystem: "GIT", Source: source, UsedBy: nodes,
		PURL: "pkg:github/clickhouse/clickhouse@" + tag, License: "Apache-2.0"}
}

// Vector is the collector at a version, checked like ClickHouse.
func Vector(version, source string) Component {
	tag := "v" + strings.TrimPrefix(version, "v")
	return Component{Part: PartVector, Kind: "application", Name: VectorRepo, Version: tag, Ecosystem: "GIT", Source: source, UsedBy: []string{"vector"},
		PURL: "pkg:github/vectordotdev/vector@" + tag, License: "MPL-2.0"}
}

// OSPackages are the distribution packages Logline depends on: systemd
// (the package's Depends), and git and openssh-client, which the
// installer adds for the configuration history.
var OSPackages = []string{"systemd", "git", "openssh-client"}

// FromDpkg reads the distribution and the packages from a root
// directory ("/" on a host): /etc/os-release names OSV's ecosystem,
// /var/lib/dpkg/status the installed versions. A host without them
// lists none.
func FromDpkg(root string, packages []string) ([]Component, error) {
	osr, err := os.ReadFile(filepath.Join(root, "etc", "os-release")) // #nosec G304 -- a fixed path under the root being described
	if err != nil {
		return nil, nil
	}
	eco := ecosystemOf(osr)
	if eco == "" {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(root, "var", "lib", "dpkg", "status")) // #nosec G304 -- a fixed path under the root being described
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	return parseDpkg(f, eco, packages)
}

func ecosystemOf(osRelease []byte) string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(osRelease), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	switch kv["ID"] {
	case "ubuntu":
		eco := "Ubuntu:" + kv["VERSION_ID"]
		if strings.Contains(kv["VERSION"], "LTS") {
			eco += ":LTS"
		}
		return eco
	case "debian":
		return "Debian:" + kv["VERSION_ID"]
	}
	return ""
}

func parseDpkg(r io.Reader, eco string, packages []string) ([]Component, error) {
	want := map[string]bool{}
	for _, p := range packages {
		want[p] = true
	}
	var out []Component
	distro := strings.ToLower(strings.SplitN(eco, ":", 2)[0])
	rel := strings.SplitN(eco+":", ":", 3)[1]
	flush := func(f map[string]string) {
		name := f["Package"]
		if !want[name] || !strings.Contains(f["Status"], "installed") || strings.Contains(f["Status"], "not-installed") || f["Version"] == "" {
			return
		}
		src := name
		if s := f["Source"]; s != "" {
			src, _, _ = strings.Cut(s, " ")
		}
		c := Component{Part: PartOS, Kind: "os-package", Name: src, Version: f["Version"], Ecosystem: eco, Source: "dpkg", UsedBy: []string{"host"},
			PURL: fmt.Sprintf("pkg:deb/%s/%s@%s?distro=%s-%s", distro, name, f["Version"], distro, rel)}
		if src != name {
			c.Package = name
		}
		out = append(out, c)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	f := map[string]string{}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush(f)
			f = map[string]string{}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			f[k] = strings.TrimSpace(v)
		}
	}
	flush(f)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, sc.Err()
}

// Merge folds components that are the same ecosystem, name and version
// into one, their users together, and sorts them by part and name.
func Merge(list []Component) []Component {
	at := map[string]int{}
	var out []Component
	for _, c := range list {
		key := c.Part + "|" + c.Ref()
		if c.Kind != "application" {
			key = c.Ref()
		}
		if i, ok := at[key]; ok {
			for _, u := range c.UsedBy {
				if !contains(out[i].UsedBy, u) {
					out[i].UsedBy = append(out[i].UsedBy, u)
				}
			}
			continue
		}
		at[key] = len(out)
		c.UsedBy = append([]string(nil), c.UsedBy...)
		out = append(out, c)
	}
	partAt := map[string]int{}
	for i, p := range Parts {
		partAt[p] = i
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Part != out[j].Part {
			return partAt[out[i].Part] < partAt[out[j].Part]
		}
		if (out[i].Kind == "application") != (out[j].Kind == "application") {
			return out[i].Kind == "application"
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- the formats ------------------------------------------------------------------------

// SBOM is the bill of materials a document is written from.
type SBOM struct {
	Name       string
	Version    string
	Created    time.Time
	Components []Component
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // cannot fail: crypto/rand reads the system source
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func props(c Component) []map[string]string {
	p := []map[string]string{{"name": "logline:part", "value": c.Part}, {"name": "logline:source", "value": c.Source}}
	if c.Ecosystem != "" {
		p = append(p, map[string]string{"name": "logline:osv-ecosystem", "value": c.Ecosystem})
	}
	if len(c.UsedBy) > 0 {
		p = append(p, map[string]string{"name": "logline:used-by", "value": strings.Join(c.UsedBy, ", ")})
	}
	if c.Package != "" {
		p = append(p, map[string]string{"name": "logline:package", "value": c.Package})
	}
	return p
}

// CycloneDX writes the SBOM as CycloneDX 1.6 JSON.
func (s SBOM) CycloneDX() ([]byte, error) {
	root := "logline@" + s.Version
	var comps []map[string]any
	var refs []string
	for _, c := range s.Components {
		typ := c.Kind
		switch typ {
		case "os-package":
			typ = "library"
		case "":
			typ = "library"
		}
		ref := c.Part + ":" + c.Ref()
		m := map[string]any{"type": typ, "bom-ref": ref, "name": c.Name, "version": c.Version, "properties": props(c)}
		if c.PURL != "" {
			m["purl"] = c.PURL
		}
		if c.SHA256 != "" {
			m["hashes"] = []map[string]string{{"alg": "SHA-256", "content": c.SHA256}}
		}
		if c.License != "" {
			m["licenses"] = []map[string]any{{"license": map[string]string{"id": c.License}}}
		}
		comps = append(comps, m)
		refs = append(refs, ref)
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + uuid(), "version": 1,
		"metadata": map[string]any{
			"timestamp": s.Created.UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "logline", "version": s.Version}}},
			"component": map[string]any{"type": "application", "bom-ref": root, "name": s.Name, "version": s.Version,
				"supplier": map[string]any{"name": "Carbon Hammer LLC", "url": []string{"https://logline.cloud"}}},
		},
		"components":   comps,
		"dependencies": []map[string]any{{"ref": root, "dependsOn": refs}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

var spdxID = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// SPDX writes the SBOM as SPDX 2.3 JSON.
func (s SBOM) SPDX() ([]byte, error) {
	root := "SPDXRef-Package-logline"
	pkgs := []map[string]any{{"name": s.Name, "SPDXID": root, "versionInfo": s.Version, "supplier": "Organization: Carbon Hammer LLC",
		"downloadLocation": "https://logline.cloud", "filesAnalyzed": false, "licenseConcluded": "NOASSERTION", "licenseDeclared": "Apache-2.0", "copyrightText": "Copyright (c) 2026 Carbon Hammer LLC"}}
	rels := []map[string]string{{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root}}
	used := map[string]int{}
	for _, c := range s.Components {
		id := "SPDXRef-" + strings.Trim(spdxID.ReplaceAllString(c.Part+"-"+c.Name+"-"+c.Version, "-"), "-")
		used[id]++
		if used[id] > 1 {
			id = fmt.Sprintf("%s-%d", id, used[id])
		}
		lic := "NOASSERTION"
		if c.License != "" && !strings.HasPrefix(c.License, "LicenseRef-") {
			lic = c.License
		}
		p := map[string]any{"name": c.Name, "SPDXID": id, "versionInfo": c.Version, "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
			"licenseConcluded": "NOASSERTION", "licenseDeclared": lic, "copyrightText": "NOASSERTION", "comment": "part: " + c.Part + "; read from " + c.Source}
		if c.PURL != "" {
			p["externalRefs"] = []map[string]string{{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.PURL}}
		}
		if c.SHA256 != "" {
			p["checksums"] = []map[string]string{{"algorithm": "SHA256", "checksumValue": c.SHA256}}
		}
		if c.Part == PartEngine && c.Kind == "application" {
			p["licenseDeclared"] = "Apache-2.0"
		}
		pkgs = append(pkgs, p)
		rels = append(rels, map[string]string{"spdxElementId": root, "relationshipType": "CONTAINS", "relatedSpdxElement": id})
	}
	doc := map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": s.Name + "-" + s.Version, "documentNamespace": "https://logline.cloud/spdx/" + s.Name + "-" + s.Version + "-" + uuid(),
		"creationInfo": map[string]any{"created": s.Created.UTC().Format(time.RFC3339), "creators": []string{"Tool: logline-" + s.Version, "Organization: Carbon Hammer LLC"}},
		"packages":     pkgs, "relationships": rels,
	}
	return json.MarshalIndent(doc, "", "  ")
}

// Text writes the SBOM as a table for a terminal.
func (s SBOM) Text() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s, %d components, %s\n\n", s.Name, s.Version, len(s.Components), s.Created.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "%-11s %-48s %-28s %s\n", "PART", "COMPONENT", "VERSION", "CHECKED AS")
	for _, c := range s.Components {
		eco := c.Ecosystem
		if eco == "" {
			eco = "-"
		}
		fmt.Fprintf(&b, "%-11s %-48s %-28s %s\n", c.Part, c.Display(), c.Version, eco)
	}
	return []byte(b.String())
}

// ParseCycloneDX reads the components of a CycloneDX JSON document as
// Logline writes it: a release's SBOM, or an air-gapped host's for
// `logline vulns fetch`. A component whose ecosystem property is
// missing is told from its purl.
func ParseCycloneDX(data []byte) (name, version string, comps []Component, err error) {
	var doc struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Component struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Type       string `json:"type"`
			Name       string `json:"name"`
			Version    string `json:"version"`
			PURL       string `json:"purl"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", nil, invalid("the SBOM is not JSON: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return "", "", nil, errors.New("the SBOM is not CycloneDX JSON")
	}
	for _, c := range doc.Components {
		cp := Component{Kind: c.Type, Name: c.Name, Version: c.Version, PURL: c.PURL, Source: "SBOM"}
		for _, p := range c.Properties {
			switch p.Name {
			case "logline:part":
				cp.Part = p.Value
			case "logline:osv-ecosystem":
				cp.Ecosystem = p.Value
			case "logline:source":
				cp.Source = p.Value
			case "logline:used-by":
				cp.UsedBy = strings.Split(p.Value, ", ")
			case "logline:package":
				cp.Package = p.Value
			}
		}
		if cp.Ecosystem == "" && cp.Kind != "application" {
			switch {
			case strings.HasPrefix(c.PURL, "pkg:golang/"):
				cp.Ecosystem = "Go"
			case strings.HasPrefix(c.PURL, "pkg:npm/"):
				cp.Ecosystem = "npm"
			}
		}
		if cp.Part == "" {
			cp.Part = PartEngine
		}
		comps = append(comps, cp)
	}
	return doc.Metadata.Component.Name, doc.Metadata.Component.Version, comps, nil
}
