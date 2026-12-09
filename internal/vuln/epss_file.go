// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// EPSSDoc keeps the EPSS scores read from an uploaded file (FIRST's daily
// CSV), for the CVEs of the advisories kept here: an offline host's
// scores (#349).
const EPSSDoc = "vulns/epss.json"

// epssFile is EPSSDoc.
type epssFile struct {
	At     time.Time       `json:"at"`              // the scores' date
	Model  string          `json:"model,omitempty"` // FIRST's model version
	Name   string          `json:"name"`            // the file uploaded
	Scores map[string]EPSS `json:"scores"`
}

// looksEPSS says whether a file's start is FIRST's EPSS CSV: a
// "#model_version:..." comment, or the header row.
func looksEPSS(head []byte) bool {
	h := bytes.TrimLeft(head, "\uFEFF \r\n")
	return bytes.HasPrefix(h, []byte("#model_version")) || bytes.HasPrefix(h, []byte("cve,epss"))
}

// gunzipHead is the first bytes of a gzip file, uncompressed.
func gunzipHead(r io.ReaderAt, size int64) []byte {
	zr, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil
	}
	defer zr.Close()
	head := make([]byte, 64)
	n, _ := io.ReadFull(zr, head) // best effort: a short or broken file has a short head, which is not EPSS
	return head[:n]
}

// parseEPSS reads FIRST's EPSS CSV (epss_scores-YYYY-MM-DD.csv, gzipped
// or not): an optional "#model_version:v2025.03.14,score_date:..." line,
// the header "cve,epss,percentile", then a row per CVE.
func parseEPSS(r io.Reader) (Parsed, error) {
	p := Parsed{Kind: "epss", EPSS: map[string]EPSS{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	header := false
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			for _, kv := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				k, v, _ := strings.Cut(kv, ":")
				switch strings.TrimSpace(k) {
				case "model_version":
					p.Model = strings.TrimSpace(v)
				case "score_date":
					if d := strings.TrimSpace(v); len(d) >= 10 {
						if t, err := time.Parse("2006-01-02", d[:10]); err == nil {
							p.AsOf = t
						}
					}
				}
			}
			continue
		case !header:
			if !strings.HasPrefix(strings.ToLower(line), "cve,epss") {
				return Parsed{}, invalid("the file is not FIRST's EPSS CSV: the first row is not cve,epss,percentile")
			}
			header = true
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || !strings.HasPrefix(f[0], "CVE-") {
			continue
		}
		s, err1 := strconv.ParseFloat(f[1], 64)
		pc, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || s < 0 || s > 1 || pc < 0 || pc > 1 {
			continue
		}
		p.EPSS[f[0]] = EPSS{Score: s, Percentile: pc}
	}
	if err := sc.Err(); err != nil {
		return Parsed{}, invalid("the EPSS file does not read: %v", err)
	}
	if len(p.EPSS) == 0 {
		return Parsed{}, invalid("the EPSS file holds no scores")
	}
	p.Files = len(p.EPSS)
	return p, nil
}

// keepEPSS stores the scores of an uploaded file for the CVEs of the
// advisories kept here, and says how many it kept.
func (m *Manager) keepEPSS(p Parsed, name string, advs map[string]OSV) (int, error) {
	doc := epssFile{At: p.AsOf, Model: p.Model, Name: name, Scores: map[string]EPSS{}}
	if doc.At.IsZero() {
		doc.At = m.now()
	}
	for _, o := range advs {
		for _, id := range append([]string{o.ID}, o.Aliases...) {
			if e, ok := p.EPSS[id]; ok {
				doc.Scores[id] = e
			}
		}
	}
	return len(doc.Scores), state.Put(m.State, EPSSDoc, doc)
}

// storedEPSS is the scores last uploaded, nil when none were.
func (m *Manager) storedEPSS() map[string]EPSS {
	var doc epssFile
	if v, err := state.ReadJSON(m.State, EPSSDoc, &doc); err != nil || v == state.Absent {
		return nil
	}
	day := doc.At.Format("2006-01-02")
	for k, e := range doc.Scores {
		e.Date = day
		doc.Scores[k] = e
	}
	return doc.Scores
}
