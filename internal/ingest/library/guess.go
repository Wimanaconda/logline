// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package library

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// GuessMaxLines is how many lines a guess reads; more say nothing new.
const GuessMaxLines = 200

// Candidate is one sourcetype that may fit a set of lines, with how well
// and why. Score is 0 to 1; a candidate below guessFloor is not returned.
type Candidate struct {
	Name string `json:"name"`
	// Title is the library entry's, when the candidate is or came from one.
	Title string `json:"title,omitempty"`
	// Library is true for an entry that is not imported yet: trying it
	// names the entry, saving it means importing it. False is a
	// sourcetype of this host (built in, imported or hand-written).
	Library bool `json:"library"`
	// CIM lists the data models the sourcetype maps to.
	CIM     []string `json:"cim,omitempty"`
	Score   float64  `json:"score"`
	Decoded int      `json:"decoded"`   // lines the decoder accepted
	Matched int      `json:"extracted"` // lines some extraction matched
	Fields  int      `json:"fields"`    // of the sourcetype's known fields, how many some line produced
	Why     string   `json:"why"`
	// Preview is a first look at what the decoder and the extractions
	// read from the lines: each field once, with the first value it
	// took, in the order they came. It is read here, before the
	// sourcetype's own VRL renames or adds anything; a trial through
	// Vector shows the real result.
	Preview []Field `json:"preview,omitempty"`
}

// Field is one field of a preview and its value as text.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// A preview holds at most previewMax fields, each value cut at
// previewValueMax bytes.
const (
	previewMax      = 16
	previewValueMax = 120
)

// guessFloor is the score below which a sourcetype is no candidate: a
// decoder that accepts nothing, or "none" with no extraction that matches.
const guessFloor = 0.1

// How much each kind of evidence weighs. A regex decoder that matches is
// nearly proof; the format decoders accept anything of their shape, so a
// JSON or key=value fit says less than the fields found inside it; the
// extractions and the known fields they or the decoder produce tell the
// specific sourcetypes of one shape apart (linux_secure from plain syslog,
// zeek from suricata).
// The syslog decoder weighs as much as CEF's: both need a header of their
// own (a priority, timestamp, host and tag; "CEF:0|") before they take a
// line, and the syslog header's parts count as fields found.
var decoderWeight = map[string]float64{"regex": 0.45, "cef": 0.3, "syslog": 0.3, "xml": 0.25, "json": 0.2, "csv": 0.2, "kv": 0.15}

// syslogFields are the fields the syslog decoder makes from a line's
// header (ingest.SourcetypeVRL): every sourcetype that decodes syslog
// knows them, whether or not its entry lists them.
var syslogFields = []string{"app", "pid", "severity", "facility", "msgid", "message", "structured_data"}

const (
	extractWeight = 0.3
	fieldsWeight  = 0.25
)

var (
	// A syslog line as parse_syslog takes it: RFC 3164 ("<13>Nov  5
	// 14:22:01 host app[1]: ...", the priority optional, the timestamp
	// also in the ISO form rsyslog forwards) or RFC 5424 ("<13>1
	// 2026-11-05T14:22:01Z host app - - - ...").
	// After the timestamp come the host and the tag ("sshd[4242]:",
	// "postfix/smtpd[4120]:", "kernel:"); a bare timestamp followed by
	// words is an application's own line, not syslog.
	// The groups name what parse_syslog makes of each part: the priority
	// gives facility and severity, the tag app and pid.
	syslog3164Re = regexp.MustCompile(`^(?:<(?P<pri>\d{1,3})>)?(?:[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) \S+ (?P<app>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)`)
	syslog5424Re = regexp.MustCompile(`^(?:<(?P<pri>\d{1,3})>)?1 \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}`)
	// The rest of an RFC 5424 header after the version: timestamp, host,
	// app, process id and message id (each "-" when absent), then the
	// structured data ("-", or [id param="value" ...] elements) and the
	// message. A line syslog5424Re takes and this does not still decodes;
	// only its priority's fields are counted then.
	syslog5424FullRe = regexp.MustCompile(`^(?:<\d{1,3}>)?1 \S+ \S+ (?P<app>\S+) (?P<pid>\S+) (?P<msgid>\S+) (?P<structured_data>-|(?:\[(?:[^\]"\\]|\\.|"(?:[^"\\]|\\.)*")*\])+)(?: (?P<message>.*))?$`)
	// A key=value pair as parse_key_value reads one.
	kvPairRe = regexp.MustCompile(`(?:^|\s)([A-Za-z_][\w.-]*)=("[^"]*"|\S+)`)
)

// Guess ranks the sourcetypes that fit the lines: the host's own (built
// in, imported, hand-written) and the library entries not imported yet.
// It runs no Vector: each sourcetype's decoder and extraction regexes are
// applied here, with Go's regexp, which is the engine Vector's VRL uses
// too, and for the JSON, key=value and CEF decoders the keys found are
// compared with the fields the sourcetype is known to produce. The
// result is a ranking to try, not a verdict: the workbench's trial shows
// what each candidate really makes of the lines.
func Guess(lines []string, own []ingest.Sourcetype) []Candidate {
	if len(lines) > GuessMaxLines {
		lines = lines[:GuessMaxLines]
	}
	var clean []string
	for _, l := range lines {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			clean = append(clean, l)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	covered := map[string]bool{}
	var out []Candidate
	for _, st := range own {
		covered[st.Name] = true
		var entry *Entry
		if st.Library != nil {
			if e, ok := Get(st.Library.Name); ok {
				entry = &e
				covered[e.Name] = true
			}
		} else if e, ok := Get(st.Name); ok && e.Shipped {
			entry = &e
		}
		if c, ok := score(clean, st, entry, false); ok {
			out = append(out, c)
		}
	}
	for _, e := range All() {
		if covered[e.Name] {
			continue
		}
		if c, ok := score(clean, e.Sourcetype, &e, true); ok {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// score weighs one sourcetype against the lines.
func score(lines []string, st ingest.Sourcetype, entry *Entry, fromLibrary bool) (Candidate, bool) {
	c := Candidate{Name: st.Name, Library: fromLibrary}
	if entry != nil {
		c.Title = entry.Title
	}
	if st.CIM != nil {
		c.CIM = st.CIM.Models
	}
	// The fields the sourcetype is known to produce: the entry's
	// documented list, the named groups of its regexes, and for the
	// syslog decoder the header's fields.
	known := map[string]bool{}
	if entry != nil {
		for f := range entryKeys(*entry) {
			known[f] = true
		}
	}
	// A sourcetype written without an entry (the platform's own, one of
	// the host's) still names some of its fields: the numbers and the
	// time it reads.
	for _, f := range st.Numeric {
		known[f] = true
	}
	if st.Timestamp != nil && st.Timestamp.Field != "" {
		known[st.Timestamp.Field] = true
	}
	if st.Decoder == "syslog" {
		for _, f := range syslogFields {
			known[f] = true
		}
	}
	var decoderRe *regexp.Regexp
	if st.Decoder == "regex" {
		if decoderRe = compile(st.Regex); decoderRe == nil {
			return c, false
		}
		for _, n := range decoderRe.SubexpNames() {
			if n != "" {
				known[n] = true
			}
		}
	}
	var extracts []*regexp.Regexp
	for _, re := range st.Extract {
		if r := compile(re); r != nil {
			extracts = append(extracts, r)
			for _, n := range r.SubexpNames() {
				if n != "" {
					known[n] = true
				}
			}
		}
	}
	seen := map[string]bool{}
	fromDecoder := map[string]bool{}
	// The first value each field took, for the preview.
	shown := map[string]bool{}
	show := func(f Field) {
		if shown[f.Name] || len(c.Preview) >= previewMax {
			return
		}
		shown[f.Name] = true
		f.Value = cut(f.Value)
		c.Preview = append(c.Preview, f)
	}
	for _, line := range lines {
		if fs, ok := decode(st.Decoder, decoderRe, st.Columns, line); ok {
			c.Decoded++
			for _, f := range fs {
				seen[f.Name] = true
				fromDecoder[f.Name] = true
				show(f)
			}
		}
		matched := false
		for _, re := range extracts {
			m := re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			matched = true
			for i, n := range re.SubexpNames() {
				if n != "" && m[i] != "" {
					seen[n] = true
					show(Field{n, m[i]})
				}
			}
		}
		if matched {
			c.Matched++
		}
	}
	// A produced key counts as known under either name a flattening
	// gives a nested one: the dotted path or the underscore-joined path
	// the entries use. Its bare leaf is not evidence: resource.type in
	// one format is no type field of another, and status.message no
	// message.
	for k := range seen {
		if known[k] || known[strings.ReplaceAll(k, ".", "_")] {
			c.Fields++
		}
	}
	n := float64(len(lines))
	decoded := float64(c.Decoded) / n
	if decoderRe != nil {
		// A regex whose groups are mostly optional matches by way of a
		// catch-all ("(?P<message>.*)") nearly anything; the match counts
		// for the share of its groups that took part, squared, so one
		// group of three is a weak sign and all of them a strong one.
		groups := 0
		for _, g := range decoderRe.SubexpNames() {
			if g != "" {
				groups++
			}
		}
		if groups > 0 {
			decoded *= math.Pow(float64(len(fromDecoder))/float64(groups), 2)
		}
	}
	c.Score = decoderWeight[st.Decoder] * decoded
	if len(extracts) > 0 {
		c.Score += extractWeight * float64(c.Matched) / n
		if c.Matched == 0 {
			// Its extractions know none of the lines: the generic
			// sourcetype of the same shape fits them better.
			c.Score /= 2
		}
	}
	// For the decoders that take a whole shape (any JSON object, any
	// key=value line), a key that many formats share (time, level, msg,
	// status) says nothing about which one this is: only a key of the
	// format's own (FortiOS's devid, CloudTrail's eventSource) does.
	// Without one, the generic sourcetype of the shape fits better.
	own := c.Fields
	if shapeDecoders[st.Decoder] && c.Matched == 0 {
		own = 0
		for k := range seen {
			if (known[k] || known[strings.ReplaceAll(k, ".", "_")]) && !commonKey(k) {
				own++
			}
		}
	}
	if len(known) > 0 && own == 0 {
		// None of the fields it knows appear, or only the ones every
		// format of its shape has: its decoder takes the shape (any
		// key=value or JSON line), not this format, and the generic
		// sourcetype of the shape fits better.
		c.Score /= 2
		if shapeDecoders[st.Decoder] {
			// Listing it beside the generic sourcetype would only say
			// that the line is JSON, or key=value, again.
			return c, false
		}
	}
	if len(known) > 0 && len(seen) > 0 && own > 0 {
		// How much of what it knows was seen, and how much of what was
		// seen it knows: a JSON entry gets credit for the keys it reads,
		// less the keys that mean nothing to it.
		recall := float64(c.Fields) / float64(len(known))
		precision := float64(c.Fields) / float64(len(seen))
		c.Score += fieldsWeight * math.Sqrt(recall*precision)
	}
	if st.Decoder != "" && st.Decoder != "none" && c.Decoded == 0 {
		// Its decoder takes none of the lines: not this one, whatever
		// an extraction happens to match.
		return c, false
	}
	if c.Score < guessFloor {
		return c, false
	}
	var why []string
	if st.Decoder != "" && st.Decoder != "none" {
		why = append(why, fmt.Sprintf("the %s decoder takes %d of %d lines", st.Decoder, c.Decoded, len(lines)))
	}
	if len(extracts) > 0 {
		why = append(why, fmt.Sprintf("extractions match %d", c.Matched))
	}
	if len(known) > 0 {
		why = append(why, fmt.Sprintf("%d of its %d fields appear", c.Fields, len(known)))
	}
	c.Why = strings.Join(why, "; ")
	return c, true
}

// decode says whether the decoder would accept the line and which fields
// it would produce, with their values (for the decoders that make fields
// from the line). columns names the csv decoder's values.
func decode(decoder string, re *regexp.Regexp, columns []string, line string) ([]Field, bool) {
	switch decoder {
	case "json":
		var obj map[string]any
		if !strings.HasPrefix(strings.TrimSpace(line), "{") || json.Unmarshal([]byte(line), &obj) != nil {
			return nil, false
		}
		return jsonFields(obj, "", nil), true
	case "syslog":
		return syslogFieldsOf(line)
	case "kv":
		ms := kvPairRe.FindAllStringSubmatch(line, -1)
		if len(ms) < 2 {
			return nil, false
		}
		fs := make([]Field, 0, len(ms))
		for _, m := range ms {
			fs = append(fs, Field{m[1], strings.Trim(m[2], `"`)})
		}
		return fs, true
	case "cef":
		loc := cefHeadRe.FindStringSubmatchIndex(line)
		if loc == nil {
			return nil, false
		}
		// The extension's key=value pairs are the keys that tell one
		// device from another; the header's parts have CEF's own names,
		// which parse_cef gives them, and are shown but not counted.
		var fs []Field
		for _, m := range kvPairRe.FindAllStringSubmatch(line[loc[1]:], -1) {
			fs = append(fs, Field{m[1], m[2]})
		}
		m := cefHeadRe.FindStringSubmatch(line)
		head := []Field{{"deviceVendor", m[1]}, {"deviceProduct", m[2]}, {"deviceVersion", m[3]}, {"deviceEventClassId", m[4]}, {"name", m[5]}, {"severity", m[6]}}
		return append(head, fs...), true
	case "csv":
		return csvFields(columns, line)
	case "xml":
		return xmlFields(line)
	case "regex":
		m := re.FindStringSubmatch(line)
		if m == nil {
			return nil, false
		}
		var fs []Field
		for i, n := range re.SubexpNames() {
			if n != "" && m[i] != "" {
				fs = append(fs, Field{n, m[i]})
			}
		}
		return fs, true
	}
	// No decoder: the line is taken as it is.
	return nil, true
}

// cefHeadRe is a CEF header and where its extension starts: parse_cef
// takes one after a syslog header too.
var cefHeadRe = regexp.MustCompile(`CEF:\d+\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|`)

// syslogKeys says whether parse_syslog would take the line and which of
// syslogFields its header and message give: a part that is absent ("-"
// in RFC 5424, no priority, no process id) gives none.
func syslogKeys(line string) ([]string, bool) {
	fs, ok := syslogFieldsOf(line)
	var keys []string
	for _, f := range fs {
		keys = append(keys, f.Name)
	}
	return keys, ok
}

// syslogFieldsOf is syslogKeys with the values: the priority as
// parse_syslog words it (facility auth, severity crit).
func syslogFieldsOf(line string) ([]Field, bool) {
	var fs []Field
	add := func(re *regexp.Regexp, m []string) {
		for i, n := range re.SubexpNames() {
			switch {
			case n == "" || m[i] == "" || m[i] == "-":
			case n == "pri":
				fac, sev := priWords(m[i])
				fs = append(fs, Field{"facility", fac}, Field{"severity", sev})
			default:
				fs = append(fs, Field{n, m[i]})
			}
		}
	}
	if m := syslog3164Re.FindStringSubmatch(line); m != nil {
		add(syslog3164Re, m)
		return fs, true
	}
	m := syslog5424Re.FindStringSubmatch(line)
	if m == nil {
		return nil, false
	}
	add(syslog5424Re, m)
	if full := syslog5424FullRe.FindStringSubmatch(line); full != nil {
		add(syslog5424FullRe, full)
	}
	return fs, true
}

// The words parse_syslog gives a priority's facility and severity.
var (
	facilityWords = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
		"ntp", "security", "console", "solaris-cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"}
	severityWords = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
)

func priWords(pri string) (string, string) {
	n, err := strconv.Atoi(pri)
	if err != nil || n < 0 || n/8 >= len(facilityWords) {
		return pri, pri
	}
	return facilityWords[n/8], severityWords[n%8]
}

// jsonFields lists an object's leaf keys as dotted paths, three levels
// down, with their values as text.
func jsonFields(obj map[string]any, prefix string, fs []Field) []Field {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := obj[k]
		if sub, ok := v.(map[string]any); ok && len(sub) > 0 && strings.Count(prefix, ".") < 2 {
			fs = jsonFields(sub, prefix+k+".", fs)
			continue
		}
		fs = append(fs, Field{prefix + k, valueText(v)})
	}
	return fs
}

func valueText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return "null"
	}
	b, _ := json.Marshal(v) // cannot fail: v came from json.Unmarshal
	return string(b)
}

// csvMinValues is how many values a line needs to be taken for CSV: a
// sentence has a comma or two, a record has more.
const csvMinValues = 3

// csvFields reads a line as parse_csv does: one record, the values
// named by columns and then column1, column2, ... by their place. A
// line that is JSON, XML or a syslog priority is not CSV, whatever
// commas it has.
func csvFields(columns []string, line string) ([]Field, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.ContainsAny(t[:1], "{[<") {
		return nil, false
	}
	r := csv.NewReader(strings.NewReader(line))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rec, err := r.Read()
	if err != nil || len(rec) < csvMinValues {
		return nil, false
	}
	if _, err := r.Read(); err != io.EOF {
		return nil, false // a value with a line break: two records, or none
	}
	fs := make([]Field, len(rec))
	for i, v := range rec {
		name := "column" + strconv.Itoa(i+1)
		if i < len(columns) {
			name = columns[i]
		}
		fs[i] = Field{name, v}
	}
	return fs, true
}

// xmlFields reads a line as one XML document: well formed, with one root
// element. The fields are its leaves as dotted paths the way parse_xml
// nests them (Event.System.EventID), attributes as @name, three levels
// down; repeated elements are listed once.
func xmlFields(line string) ([]Field, bool) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "<") || syslogPriRe.MatchString(t) {
		return nil, false
	}
	d := xml.NewDecoder(strings.NewReader(t))
	d.Strict = true
	var fs []Field
	var path []string
	roots := 0
	text := ""
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch x := tok.(type) {
		case xml.StartElement:
			if len(path) == 0 {
				roots++
			}
			path = append(path, x.Name.Local)
			text = ""
			if len(path) <= 4 {
				for _, a := range x.Attr {
					if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
						continue
					}
					fs = append(fs, Field{strings.Join(path, ".") + ".@" + a.Name.Local, a.Value})
				}
			}
		case xml.CharData:
			text += string(x)
		case xml.EndElement:
			if s := strings.TrimSpace(text); s != "" && len(path) <= 4 {
				fs = append(fs, Field{strings.Join(path, "."), s})
			}
			text = ""
			path = path[:len(path)-1]
		}
	}
	if roots != 1 || len(path) != 0 {
		return nil, false
	}
	return fs, true
}

// syslogPriRe is a syslog priority, which starts with < too.
var syslogPriRe = regexp.MustCompile(`^<\d{1,3}>`)

// cut shortens a value for a preview at a character's edge.
func cut(s string) string {
	if len(s) <= previewValueMax {
		return s
	}
	i := previewValueMax
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "..."
}

// shapeDecoders take any line of their shape and give its keys as they
// are, so the keys, not the decoder, say which format a line is.
var shapeDecoders = map[string]bool{"json": true, "kv": true}

// genericKeys are keys that logs of every kind use, whichever format
// writes them; commonKey adds the ones many library entries know.
var genericKeys = map[string]bool{
	"ts": true, "time": true, "timestamp": true, "@timestamp": true, "date": true, "datetime": true,
	"level": true, "lvl": true, "loglevel": true, "severity": true, "msg": true, "message": true, "log": true,
	"type": true, "host": true, "hostname": true, "name": true, "id": true, "caller": true, "error": true,
	"err": true, "event": true, "service": true, "component": true, "module": true, "thread": true,
	"logger": true, "path": true, "method": true, "status": true, "duration": true, "version": true,
	"source": true, "user": true, "pid": true, "app": true,
}

// commonAt is how many library entries must know a key for it to count
// as common: about one in fourteen of them.
const commonAt = 4

var (
	commonOnce sync.Once
	commonDF   map[string]int
)

// commonKey says whether a key is shared by too many formats to tell
// them apart: a generic one, or one at least commonAt entries know.
func commonKey(k string) bool {
	if genericKeys[k] || genericKeys[strings.ToLower(k)] {
		return true
	}
	commonOnce.Do(func() {
		commonDF = map[string]int{}
		for _, e := range All() {
			for f := range entryKeys(e) {
				commonDF[f]++
			}
		}
	})
	return commonDF[k] >= commonAt || commonDF[strings.ReplaceAll(k, ".", "_")] >= commonAt
}

var entryKeyCache sync.Map // entry name -> map[string]bool

// entryKeys are the fields an entry is known to make: the ones it
// documents (what its VRL gives) and the keys its decoder reads from
// its own samples (what the format's lines carry: CloudTrail's
// eventSource, Winlogbeat's winlog.event_id), which the documented
// list, written in the shared names, often leaves out.
func entryKeys(e Entry) map[string]bool {
	if v, ok := entryKeyCache.Load(e.Name); ok {
		return v.(map[string]bool)
	}
	keys := map[string]bool{}
	for _, f := range e.Fields {
		keys[f] = true
	}
	if !e.SampleEvents {
		var re *regexp.Regexp
		if e.Decoder == "regex" {
			re = compile(e.Regex)
		}
		if e.Decoder != "regex" || re != nil {
			for _, s := range e.Samples {
				fs, _ := decode(e.Decoder, re, e.Columns, s)
				for _, f := range fs {
					keys[f.Name] = true
				}
			}
		}
	}
	entryKeyCache.Store(e.Name, keys)
	return keys
}

// compile returns nil for a regex Go cannot take; a saved sourcetype's
// were checked when it was saved, so that is a hand-edited file.
func compile(re string) *regexp.Regexp {
	r, err := regexp.Compile(re)
	if err != nil {
		return nil
	}
	return r
}
