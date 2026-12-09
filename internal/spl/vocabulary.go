// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

// Vocabulary is what the parser knows by name: the commands its switch
// dispatches, the options each of them reads and the words that are
// keywords in some clause. The search editor (docs/SEARCH.md, "The
// editor") colours and completes from this list through
// GET /api/spl/vocabulary, so the UI never carries a list of its own;
// the tests in vocabulary_test.go hold it to the parser's source.
type Vocabulary struct {
	// Commands are the names the parser knows after a pipe, `search`
	// included; a word in command position that is not here parses as
	// a GenericCmd and is refused when the search is planned.
	Commands []string `json:"commands"`
	// Options maps a command to the `name=value` options it accepts;
	// commands that take none are absent.
	Options map[string][]string `json:"options"`
	// Keywords are the bare words with a meaning in some clause: BY and
	// AS in the aggregating commands, OVER and WHERE in chart, OUTPUT
	// and OUTPUTNEW in lookup, sortby in dedup, eval() around an
	// aggregation's expression, IN in a search, AND, OR and NOT.
	Keywords []string `json:"keywords"`
}

// Words is the parser's vocabulary. The slices are fresh copies.
func Words() Vocabulary {
	v := Vocabulary{
		Commands: append([]string(nil), commandNames...),
		Options:  make(map[string][]string, len(commandOptions)),
		Keywords: append([]string(nil), keywordNames...),
	}
	for cmd, opts := range commandOptions {
		v.Options[cmd] = append([]string(nil), opts...)
	}
	return v
}

// commandNames follows the switch in (*parser).command, plus search,
// which the pipeline reads before the first pipe.
var commandNames = []string{
	"search", "where", "fields", "rename", "eval", "stats", "sort", "head", "dedup",
	"top", "rare", "timechart", "bin", "bucket", "table", "rex", "fillnull", "chart",
	"spath", "mvexpand", "eventstats", "streamstats", "lookup", "inputlookup",
	"outputlookup", "join", "append", "return", "format", "appendcols", "appendpipe",
	"union", "multisearch", "transaction", "selfjoin", "tail", "reverse", "regex",
	"makeresults", "eventcount", "addtotals", "addcoltotals", "convert", "makemv", "nomv",
	"strcat", "addinfo", "rangemap", "delta", "accum", "foreach", "timewrap", "iplocation", "ioc",
	"baseline", "from",
	"fieldsummary",
}

// commandOptions lists, per command, the options its parser accepts
// (the ones it refuses as "not supported yet" are left out, so the
// editor does not offer them).
var commandOptions = map[string][]string{
	"search":       {"earliest", "latest", "_index_earliest", "_index_latest"},
	"head":         {"limit", "keeplast", "null"},
	"top":          {"limit", "showcount", "showperc", "countfield", "percentfield", "useother", "otherstr"},
	"rare":         {"limit", "showcount", "showperc", "countfield", "percentfield", "useother", "otherstr"},
	"timechart":    {"span", "limit", "usenull", "nullstr", "useother", "otherstr", "cont"},
	"bin":          {"span"},
	"bucket":       {"span"},
	"rex":          {"field", "max_match", "mode"},
	"fillnull":     {"value"},
	"chart":        {"limit", "useother", "otherstr", "usenull", "nullstr", "span", "bins"},
	"spath":        {"input", "output", "path"},
	"mvexpand":     {"limit"},
	"streamstats":  {"current", "window", "global", "reset_on_change", "reset_before", "reset_after", "time_window", "allnum"},
	"lookup":       {"local", "update"},
	"inputlookup":  {"append", "strict", "start", "max"},
	"outputlookup": {"append", "create_empty", "override_if_empty", "max", "key_field"},
	"join":         {"type", "overwrite", "max", "usetime", "earlier"},
	"append":       {"maxtime", "maxout"},
	"format":       {"mvsep", "maxresults", "emptystr"},
	"appendcols":   {"override", "maxtime", "maxout"},
	"appendpipe":   {"run_in_preview"},
	"union":        {"maxtime", "maxout"},
	"transaction":  {"startswith", "endswith", "maxspan", "maxpause", "maxevents", "keepevicted", "connected", "mvlist"},
	"selfjoin":     {"overwrite", "keepsingle", "max"},
	"dedup":        {"keepevents", "keepempty", "consecutive"},
	"makeresults":  {"count", "annotate"},
	"eventcount":   {"index", "summarize"},
	"addtotals":    {"row", "col", "labelfield", "label", "fieldname"},
	"addcoltotals": {"labelfield", "label"},
	"convert":      {"timeformat"},
	"makemv":       {"delim", "tokenizer", "allowempty"},
	"strcat":       {"allrequired"},
	"rangemap":     {"field", "default"},
	"delta":        {"p"},
	"foreach":      {"fieldstr", "matchstr", "matchseg1", "matchseg2", "matchseg3"},
	"timewrap":     {"align", "series", "time_format"},
	"iplocation":   {"prefix", "allfields"},
	"ioc":          {"field", "type", "min_confidence", "feed", "prefix", "only"},
	"baseline":     {"span", "season", "weeks", "sensitivity", "threshold", "factor", "direction", "min_volume", "warmup", "max_entities", "entities", "recent", "only", "summary", "model"},
	"fieldsummary": {"maxvals"},
	"from":         {"summary", "span"},
}

var keywordNames = []string{
	"by", "as", "over", "where", "output", "outputnew", "sortby", "eval",
	"in", "notin", "like", "and", "or", "not", "desc", "asc",
}
