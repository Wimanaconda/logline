// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

// The function names the SQL compiler knows, for the search editor
// (GET /api/spl/vocabulary, docs/SEARCH.md "The editor"); the tests in
// vocabulary_test.go hold them to the switches in eval.go and stats.go.

// EvalFunctions are the functions eval and where accept, as
// (*Builder).call dispatches them. The slice is a fresh copy.
func EvalFunctions() []string { return append([]string(nil), evalFunctions...) }

// AggFunctions are the aggregation functions stats and its relatives
// accept, as (*Builder).aggOver dispatches them, the aliases (c,
// distinct_count, mean) included. Percentiles are a pattern instead:
// PercentilePattern. The slice is a fresh copy.
func AggFunctions() []string { return append([]string(nil), aggFunctions...) }

// PercentilePattern is the regular expression a percentile aggregation
// matches (p95, perc99.9, exactperc50, upperperc90).
func PercentilePattern() string { return percRe.String() }

var evalFunctions = []string{
	"if", "case", "coalesce", "nullif", "null", "isnull", "isnotnull", "isnum", "isint", "isstr",
	"true", "false", "exact", "len", "lower", "upper", "trim", "ltrim", "rtrim", "substr",
	"replace", "split", "mvcount", "mvindex", "mvjoin", "round", "abs", "floor", "sqrt", "exp",
	"ceil", "ceiling", "ln", "log", "pow", "max", "min", "random", "tonumber", "tostring",
	"mvfilter", "now", "strftime", "strptime", "match", "like", "cidrmatch", "md5", "sha1",
	"sha256", "sha512", "urldecode", "json_extract", "spath", "relative_time",
}

var aggFunctions = []string{
	"count", "c", "dc", "distinct_count", "estdc", "sum", "avg", "mean", "min", "max", "sumsq",
	"median", "stdev", "stdevp", "var", "varp", "range", "mode", "first", "latest", "last",
	"earliest", "values", "list", "rate",
}
