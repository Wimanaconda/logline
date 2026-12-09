// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import "slices"

// Preset is a public feed the page offers by name. Logline ships no
// indicators: a preset is the source's address, its form and the terms
// it is offered under, read on 2026-11-17 and recorded in docs/INTEL.md
// ("Presets and their terms"); the administrator's choice to add one
// fetches it from the source.
type Preset struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Provider    string   `json:"provider"`
	Description string   `json:"description"`
	URL         string   `json:"url"`
	Format      string   `json:"format"`
	Mapping     *Mapping `json:"mapping,omitempty"`
	// Types are the indicator types it lists.
	Types []string `json:"types"`
	// Every is the default refresh; MinEvery the shortest the source's
	// terms allow.
	Every            int  `json:"every"`
	MinEvery         int  `json:"min_every"`
	Confidence       int  `json:"confidence"`
	SourceConfidence bool `json:"source_confidence,omitempty"`
	ExpireDays       int  `json:"expire_days"`
	Keep             bool `json:"keep,omitempty"`
	// NeedsKey says the source wants a key of the administrator's own,
	// put in the URL in place of {key}; KeyHelp says where to get one.
	NeedsKey bool   `json:"needs_key,omitempty"`
	KeyHelp  string `json:"key_help,omitempty"`
	// License, Terms and TermsURL are the source's terms in short, and
	// where they are; Caution is what to know before adding it.
	License  string `json:"license"`
	Terms    string `json:"terms"`
	TermsURL string `json:"terms_url"`
	Homepage string `json:"homepage"`
	Caution  string `json:"caution,omitempty"`
	// Informational marks a list of context rather than of threats (Tor
	// exits): matches are worth knowing, not alerting on alone.
	Informational bool `json:"informational,omitempty"`
}

var abusechTerms = "abuse.ch's terms of use: free use for not-for-profit purposes; use for profit may require a subscription through Spamhaus. Fetch no more than every 5 minutes."

// Presets are the public feeds whose terms allow an organization to
// fetch them for its own monitoring (D334-8).
var Presets = []Preset{
	{
		ID: "feodo-c2", Name: "Feodo Tracker botnet C2 addresses", Provider: "abuse.ch",
		Description: "Addresses of botnet command-and-control servers (Dridex, Emotet, TrickBot, QakBot and kin) seen online, the recommended list.",
		URL:         "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", Format: FormatText,
		Types: []string{TypeIP}, Every: 1800, MinEvery: 900, Confidence: 90,
		License: "CC0", Terms: "Released under CC0 for commercial and non-commercial use; no attribution required. Regenerated every 5 minutes; the provider suggests fetching every 5 to 15 minutes.",
		TermsURL: "https://abuse.ch/terms-of-use/", Homepage: "https://feodotracker.abuse.ch/blocklist/",
		Caution: "Takedowns have left the list nearly empty since March 2026; it costs little to keep.",
	},
	{
		ID: "spamhaus-drop-v4", Name: "Spamhaus DROP (IPv4)", Provider: "The Spamhaus Project",
		Description: "Netblocks hijacked or leased by professional spam and cyber-crime operations: traffic to or from them is never legitimate.",
		URL:         "https://www.spamhaus.org/drop/drop_v4.json", Format: FormatJSON,
		Mapping: &Mapping{Value: "cidr", Ref: "sblid", Tags: "rir"},
		Types:   []string{TypeCIDR}, Every: 43200, MinEvery: 3600, Confidence: 95,
		License: "Free for any use under the DROP fair use policy", Terms: "Free for any use. Do not fetch more than once an hour (once a day is enough); the copyright and date lines stay with the data; the Spamhaus name may not be used in marketing.",
		TermsURL: "https://www.spamhaus.org/blocklists/drop-fair-use-policy/", Homepage: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
	},
	{
		ID: "spamhaus-drop-v6", Name: "Spamhaus DROP (IPv6)", Provider: "The Spamhaus Project",
		Description: "The IPv6 netblocks of the DROP list.",
		URL:         "https://www.spamhaus.org/drop/drop_v6.json", Format: FormatJSON,
		Mapping: &Mapping{Value: "cidr", Ref: "sblid", Tags: "rir"},
		Types:   []string{TypeCIDR}, Every: 43200, MinEvery: 3600, Confidence: 95,
		License: "Free for any use under the DROP fair use policy", Terms: "As the IPv4 list: free for any use, at most hourly, copyright and date kept with the data.",
		TermsURL: "https://www.spamhaus.org/blocklists/drop-fair-use-policy/", Homepage: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
	},
	{
		ID: "certpl-domains", Name: "CERT Polska warning list", Provider: "CERT Polska",
		Description: "Domains used for phishing and fraud, blocked by Polish internet providers; each stays listed for six months.",
		URL:         "https://hole.cert.pl/domains/v2/domains.txt", Format: FormatText,
		Types: []string{TypeDomain}, Every: 3600, MinEvery: 900, Confidence: 80,
		License: "Free for any purpose", Terms: "May be used for any purpose, commercial included; no attribution required, but do not suggest CERT Polska endorses your use.",
		TermsURL: "https://cert.pl/en/warning-list/", Homepage: "https://cert.pl/en/warning-list/",
	},
	{
		ID: "cins-army", Name: "CINS Army list", Provider: "Sentinel IPS (CINS)",
		Description: "Up to 15,000 addresses with poor reputation scores that are not on other major threat lists.",
		URL:         "http://cinsscore.com/list/ci-badguys.txt", Format: FormatText,
		Types: []string{TypeIP}, Every: 21600, MinEvery: 3600, Confidence: 60, ExpireDays: 0,
		License: "Free to use", Terms: "The provider invites use of the list in any way you see fit; commercial use is not mentioned either way.",
		TermsURL: "https://cinsscore.com/", Homepage: "https://cinsscore.com/",
		Caution: "Served over plain HTTP only.",
	},
	{
		ID: "tor-exits", Name: "Tor exit nodes", Provider: "The Tor Project",
		Description: "Addresses of Tor exit relays: traffic from them is anonymised, which is context for an alert rather than a threat in itself.",
		URL:         "https://check.torproject.org/torbulkexitlist", Format: FormatText,
		Types: []string{TypeIP}, Every: 3600, MinEvery: 1800, Confidence: 40, Informational: true,
		License: "CC0 (Tor Metrics data)", Terms: "Tor Metrics publishes its data under CC0; the list refreshes at most every 40 minutes, so hourly is enough.",
		TermsURL: "https://metrics.torproject.org/about.html", Homepage: "https://check.torproject.org/",
	},
	{
		ID: "urlhaus-recent", Name: "URLhaus recent malware URLs", Provider: "abuse.ch",
		Description: "URLs serving malware, added in the last days, with the threat and tags.",
		URL:         "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", Format: FormatCSV,
		Types: []string{TypeURL}, Every: 3600, MinEvery: 900, Confidence: 80, ExpireDays: 30, Keep: true,
		NeedsKey: true, KeyHelp: "An Auth-Key from abuse.ch Authentication Portal (auth.abuse.ch), free with an account.",
		License: "abuse.ch terms of use", Terms: abusechTerms,
		TermsURL: "https://abuse.ch/terms-of-use/", Homepage: "https://urlhaus.abuse.ch/",
		Caution: "Organizations using it for profit may need a commercial subscription; read the terms first.",
	},
	{
		ID: "threatfox-recent", Name: "ThreatFox recent indicators", Provider: "abuse.ch",
		Description: "Addresses, domains, URLs and hashes of malware infrastructure shared in the last 48 hours, with the provider's confidence.",
		URL:         "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv", Format: FormatCSV,
		Types: []string{TypeIP, TypeDomain, TypeURL, TypeMD5, TypeSHA1, TypeSHA256}, Every: 3600, MinEvery: 900, Confidence: 75, SourceConfidence: true, ExpireDays: 30, Keep: true,
		NeedsKey: true, KeyHelp: "An Auth-Key from abuse.ch Authentication Portal (auth.abuse.ch), free with an account.",
		License: "abuse.ch terms of use", Terms: abusechTerms,
		TermsURL: "https://abuse.ch/terms-of-use/", Homepage: "https://threatfox.abuse.ch/",
		Caution: "Organizations using it for profit may need a commercial subscription; read the terms first.",
	},
	{
		ID: "malwarebazaar-recent", Name: "MalwareBazaar recent samples", Provider: "abuse.ch",
		Description: "SHA-256 hashes of malware samples shared in the last 48 hours, with the family as the threat.",
		URL:         "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv", Format: FormatCSV,
		Mapping: &Mapping{Value: "sha256_hash", Threat: "signature", FirstSeen: "first_seen_utc", Tags: "file_type_guess"},
		Types:   []string{TypeSHA256}, Every: 3600, MinEvery: 900, Confidence: 85, ExpireDays: 90, Keep: true,
		NeedsKey: true, KeyHelp: "An Auth-Key from abuse.ch Authentication Portal (auth.abuse.ch), free with an account.",
		License: "abuse.ch terms of use", Terms: abusechTerms,
		TermsURL: "https://abuse.ch/terms-of-use/", Homepage: "https://bazaar.abuse.ch/",
		Caution: "Organizations using it for profit may need a commercial subscription; read the terms first.",
	},
}

// PresetByID finds a preset.
func PresetByID(id string) (Preset, bool) {
	i := slices.IndexFunc(Presets, func(p Preset) bool { return p.ID == id })
	if i < 0 {
		return Preset{}, false
	}
	return Presets[i], true
}

// FromPreset is a new feed from a preset with its defaults.
func FromPreset(p Preset) Feed {
	return Feed{
		ID: p.ID, Name: p.Name, Kind: KindPreset, Preset: p.ID, Description: p.Description,
		URL: p.URL, Format: p.Format, Mapping: cloneMapping(p.Mapping), Every: p.Every,
		Confidence: p.Confidence, SourceConfidence: p.SourceConfidence, ExpireDays: p.ExpireDays, Keep: p.Keep,
		Terms: p.Terms, Enabled: true, Auth: presetAuth(p),
	}
}

func presetAuth(p Preset) Auth {
	if p.NeedsKey {
		return Auth{Kind: "key"}
	}
	return Auth{}
}
