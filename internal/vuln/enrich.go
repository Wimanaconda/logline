// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The exploitability sources, each off until an administrator turns it
// on (docs/VULNERABILITIES.md records their terms): CISA's catalog of
// known exploited vulnerabilities, distributed under CC0 1.0, and
// FIRST's EPSS scores, free with no registration, attribution asked.
const (
	DefaultKEV  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSS = "https://api.first.org/data/v1/epss"
)

func parseKEV(data []byte) ([]string, error) {
	var cat struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, invalid("the KEV catalog does not read: %v", err)
	}
	var ids []string
	for _, v := range cat.Vulnerabilities {
		if strings.HasPrefix(v.CVE, "CVE-") {
			ids = append(ids, v.CVE)
		}
	}
	return ids, nil
}

func getJSON(ctx context.Context, hc *http.Client, agent, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if agent != "" {
		req.Header.Set("User-Agent", agent)
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", req.URL.Host, res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// FetchKEV reads CISA's catalog: the CVE ids on it.
func FetchKEV(ctx context.Context, hc *http.Client, agent, u string) ([]string, error) {
	if u == "" {
		u = DefaultKEV
	}
	data, err := getJSON(ctx, hc, agent, u, 32<<20)
	if err != nil {
		return nil, err
	}
	return parseKEV(data)
}

// EPSS is a CVE's exploit prediction: the probability and its
// percentile among all scored CVEs.
type EPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	// Date is the scores' day when they come from an uploaded file;
	// empty when FIRST's API answered at the check.
	Date string `json:"date,omitempty"`
}

// FetchEPSS asks FIRST's API for the CVEs' scores, 50 at a time; only
// the CVE ids are sent.
func FetchEPSS(ctx context.Context, hc *http.Client, agent, base string, cves []string) (map[string]EPSS, error) {
	if base == "" {
		base = DefaultEPSS
	}
	out := map[string]EPSS{}
	for start := 0; start < len(cves); start += 50 {
		part := cves[start:min(start+50, len(cves))]
		data, err := getJSON(ctx, hc, agent, base+"?cve="+url.QueryEscape(strings.Join(part, ",")), 4<<20)
		if err != nil {
			return out, err
		}
		var ans struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		if err := json.Unmarshal(data, &ans); err != nil {
			return out, fmt.Errorf("FIRST's EPSS answer does not read: %w", err)
		}
		for _, d := range ans.Data {
			s, err1 := strconv.ParseFloat(d.EPSS, 64)
			p, err2 := strconv.ParseFloat(d.Percentile, 64)
			if err1 == nil && err2 == nil {
				out[d.CVE] = EPSS{Score: s, Percentile: p}
			}
		}
	}
	return out, nil
}
