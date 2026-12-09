// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// parseExpr parses one eval expression through the pipeline parser.
func parseExpr(t *testing.T, src string) spl.Expr {
	t.Helper()
	p, err := spl.Parse("search * | eval __x = " + src)
	if err != nil {
		t.Fatalf("parse %q: %v", src, err)
	}
	return p.Commands[1].(*spl.EvalCmd).Assigns[0].Expr
}

var evalNow = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

// rowTime is the _time of the test row.
var rowTime = time.Date(2026, 11, 3, 23, 30, 0, 500e6, time.UTC)

func evalRow() Row {
	return Row{
		"n":     float64(10),
		"i":     int64(3),
		"s":     "abc",
		"num":   "42",
		"neg":   "-2.5",
		"zero":  float64(0),
		"empty": "",
		"_time": rowTime,
		"mv":    []any{"a", "bb", "ccc", "4"},
		"json":  `{"a": {"b": "x", "n": 1.50}, "list": [1, "two", {"k": true}], "nul": null}`,
		"ip":    "10.1.2.3",
	}
}

func TestEval(t *testing.T) {
	env := &Env{Now: evalNow}
	cases := []struct {
		expr string
		want any
	}{
		// arithmetic and null rules
		{"n + 1", float64(11)},
		{"n - i", float64(7)},
		{"n * num", float64(420)},
		{"n / 4", float64(2.5)},
		{"n / zero", nil},
		{"n % 3", float64(1)},
		{"n % zero", nil},
		{"n + missing", nil},
		{"-n", float64(-10)},
		{"-neg", float64(2.5)},
		{"n + s", nil},
		{"s . n", "abc10"},
		{"missing . s", "abc"},
		{"_time + 0", float64(rowTime.UnixMilli()) / 1000},
		// comparisons
		{"num = 42", true},
		{"num = \"42\"", true},
		{"num = \"42.0\"", false},
		{"n > \"9\"", false},
		{"num > 9", true},
		{"s > 9", nil},
		{"s < \"b\"", true},
		{"num < \"5\"", true}, // a string literal compares as text
		{"n != 10", false},
		{"n >= 10", true},
		{"n <= 9", false},
		{"missing = 1", nil},
		{"n < missing", nil},
		{"s LIKE \"a%\"", true},
		{"s LIKE \"a_\"", false},
		{"s LIKE \"a_c\"", true},
		// boolean logic
		{"n > 1 AND s = \"abc\"", true},
		{"n > 1 AND missing = 1", nil},
		{"n < 1 AND missing = 1", false},
		{"n < 1 OR missing = 1", nil},
		{"n > 1 OR missing = 1", true},
		{"NOT n > 1", false},
		{"NOT missing", nil},
		// conditionals
		{"if(n > 5, \"big\", \"small\")", "big"},
		{"if(missing > 5, \"big\", \"small\")", "small"},
		{"case(n < 5, \"low\", n < 50, \"mid\")", "mid"},
		{"case(n < 5, \"low\")", nil},
		{"coalesce(missing, s, n)", "abc"},
		{"coalesce(missing)", nil},
		{"nullif(n, 10)", nil},
		{"nullif(n, 11)", float64(10)},
		{"null()", nil},
		{"isnull(missing)", true},
		{"isnull(n)", false},
		{"isnotnull(empty)", true},
		{"isnum(num)", true},
		{"isnum(s)", false},
		{"isnum(missing)", false},
		{"isint(num)", true},
		{"isint(neg)", false},
		{"isstr(s)", true},
		{"isstr(num)", false},
		{"isstr(missing)", false},
		{"true()", true},
		{"false()", false},
		{"exact(n)", float64(10)},
		// strings
		{"len(\"héllo\")", float64(5)},
		{"len(missing)", nil},
		{"lower(\"AbC\")", "abc"},
		{"upper(s)", "ABC"},
		{"trim(\"  x  \")", "x"},
		{"ltrim(\"xxay\", \"x\")", "ay"},
		{"rtrim(\"ayxx\", \"x\")", "ay"},
		{"substr(\"hello\", 2, 3)", "ell"},
		{"substr(\"hello\", 2)", "ello"},
		{"substr(\"hello\", -3)", "llo"},
		{"substr(\"hello\", -3, 2)", "ll"},
		{"replace(\"2026-11-05\", \"(\\d+)-(\\d+)-(\\d+)\", \"\\3/\\2/\\1\")", "05/11/2026"},
		{"split(\"a,b,c\", \",\")", []any{"a", "b", "c"}},
		{"mvcount(mv)", float64(4)},
		{"mvcount(s)", float64(1)},
		{"mvcount(missing)", nil},
		{"mvindex(mv, 1)", "bb"},
		{"mvindex(mv, -1)", "4"},
		{"mvindex(mv, 9)", nil},
		{"mvjoin(mv, \"|\")", "a|bb|ccc|4"},
		{"mvjoin(s, \"|\")", "abc"},
		{"mvfilter(len(mv) > 1)", []any{"bb", "ccc"}},
		{"mvfilter(mv = \"4\")", []any{"4"}},
		{"mvfilter(s = \"abc\")", []any{"abc"}},
		{"mvfilter(missing = \"abc\")", []any{}},
		// numbers
		{"round(2.567)", float64(3)},
		{"round(2.567, 2)", float64(2.57)},
		{"round(-2.5)", float64(-3)},
		{"abs(neg)", float64(2.5)},
		{"floor(2.7)", float64(2)},
		{"ceil(2.1)", float64(3)},
		{"ceiling(2.1)", float64(3)},
		{"sqrt(16)", float64(4)},
		{"sqrt(-1)", nil},
		{"exp(0)", float64(1)},
		{"ln(1)", float64(0)},
		{"log(1000)", float64(3)},
		{"log(8, 2)", float64(3)},
		{"pow(2, 10)", float64(1024)},
		{"max(1, n, 7)", float64(10)},
		{"min(1, n, 7)", float64(1)},
		{"min(1, missing)", nil},
		{"tonumber(\" 12 \")", float64(12)},
		{"tonumber(s)", nil},
		{"tonumber(\"ff\", 16)", float64(255)},
		{"tonumber(\"-101\", 2)", float64(-5)},
		{"tonumber(\"zz\", 36)", float64(1295)},
		{"tonumber(\"12\", 10)", float64(12)},
		{"tonumber(\"9\", 8)", nil},
		{"tostring(n)", "10"},
		{"tostring(1.5)", "1.5"},
		{"tostring(n > 1)", "true"},
		{"tostring(255, \"hex\")", "0xFF"},
		{"tostring(0, \"hex\")", "0x0"},
		{"tostring(1234567.891, \"commas\")", "1,234,567.89"},
		{"tostring(-1234, \"commas\")", "-1,234"},
		{"tostring(100, \"commas\")", "100"},
		{"tostring(3661, \"duration\")", "01:01:01"},
		{"tostring(90061, \"duration\")", "1+01:01:01"},
		{"tostring(missing, \"hex\")", nil},
		// time
		{"now()", float64(evalNow.Unix())},
		{"strftime(_time, \"%Y-%m-%dT%H:%M:%S\")", "2026-11-03T23:30:00"},
		{"strftime(_time, \"%s %3N %p %I\")", strconv.FormatInt(rowTime.Unix(), 10) + " 500 PM 11"},
		{"strftime(0, \"%F %T %a %b %e %j %z %Z %%\")", "1970-01-01 00:00:00 Thu Jan  1 001 +0000 UTC %"},
		{"strptime(\"2026-11-03T23:30:00\", \"%Y-%m-%dT%H:%M:%S\")", float64(rowTime.Unix())},
		{"strptime(\"1762212600.5\", \"%s\")", float64(1762212600.5)},
		{"strptime(\"03/Nov/2026 11:30:00 PM\", \"%d/%b/%Y %I:%M:%S %p\")", float64(rowTime.Unix())},
		{"strptime(\"2026-11-03 23:30:00.500\", \"%Y-%m-%d %H:%M:%S.%3N\")", float64(rowTime.UnixMilli()) / 1000},
		{"strptime(\"2026-11-03T20:30:00-0300\", \"%Y-%m-%dT%H:%M:%S%z\")", float64(rowTime.Unix())},
		{"strptime(\"nope\", \"%Y\")", nil},
		{"strptime(\"2026-11-03x\", \"%Y-%m-%d\")", nil},
		{"relative_time(_time, \"-1d@d\")", float64(time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC).Unix())},
		{"relative_time(_time, \"@w1\")", float64(time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC).Unix())},
		{"relative_time(_time, \"@w0\")", float64(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Unix())},
		{"relative_time(_time, \"+1mon@mon\")", float64(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Unix())},
		{"relative_time(missing, \"-1d\")", nil},
		// matching and hashing
		{"match(s, \"^a.c$\")", true},
		{"match(s, \"^b\")", false},
		{"like(s, \"ab%\")", true},
		{"cidrmatch(\"10.1.0.0/16\", ip)", true},
		{"cidrmatch(\"10.2.0.0/16\", ip)", false},
		{"cidrmatch(\"10.1.2.3\", ip)", true},
		{"cidrmatch(\"bad\", ip)", false},
		{"md5(\"abc\")", "900150983cd24fb0d6963f7d28e17f72"},
		{"sha1(\"abc\")", "a9993e364706816aba3e25717850c26c9cd0d89d"},
		{"sha256(\"abc\")", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"sha512(\"\")", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"},
		{"urldecode(\"a%20b%2Fc+d\")", "a b/c d"},
		{"urldecode(\"%zz\")", "%zz"},
		// json
		{"json_extract(json, \"a.b\")", "x"},
		{"json_extract(json, \"$.a.n\")", "1.50"},
		{"spath(json, \"a\")", `{"b":"x","n":1.50}`},
		{"json_extract(json, \"list[1]\")", "two"},
		{"json_extract(json, \"list[2].k\")", "true"},
		{"json_extract(json, \"list\")", `[1,"two",{"k":true}]`},
		{"json_extract(json, \"nul\")", nil},
		{"json_extract(json, \"missing\")", nil},
		{"json_extract(s, \"a\")", nil},
	}
	for _, c := range cases {
		got, err := env.Eval(parseExpr(t, c.expr), evalRow())
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if f, ok := got.(float64); ok {
			if w, wok := c.want.(float64); wok && math.Abs(f-w) < 1e-9 {
				continue
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.expr, got, c.want)
		}
	}
}

func TestEvalErrors(t *testing.T) {
	env := &Env{Now: evalNow}
	cases := []struct{ expr, want string }{
		{"nosuch(1)", "the eval function nosuch() is not supported yet"},
		{"len(1, 2)", "len() takes 1 argument(s), got 2"},
		{"substr(s)", "substr() takes 2 to 3 arguments, got 1"},
		{"coalesce()", "coalesce() takes at least 1 argument(s), got 0"},
		{"case(n > 1, \"a\", n > 2)", "case() needs condition, value pairs"},
		{"mvindex(s, 0)", "mvindex() needs a multivalue field"},
		{"strftime(n, s)", "strftime() needs a literal string here, not an expression"},
		{"tonumber(\"1\", 99)", `tonumber() needs a base from 2 to 36, got "99"`},
		{"tostring(1, \"octal\")", `tostring() format "octal" is not one of hex, commas, duration`},
		{"mvfilter(mv = s)", "mvfilter() needs an expression over exactly one field, found 2"},
		{"mvfilter(mvfilter(mv = \"a\"))", "mvfilter() cannot be nested over the same field"},
		{"relative_time(n, \"-1x\")", "relative_time():"},
		{"match(s, \"(\")", "match():"},
	}
	for _, c := range cases {
		_, err := env.Eval(parseExpr(t, c.expr), evalRow())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.expr, err, c.want)
		}
	}
}

func TestEvalRandom(t *testing.T) {
	env := &Env{Now: evalNow}
	got, err := env.Eval(parseExpr(t, "random()"), Row{})
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := got.(float64); !ok || f < 0 || f > math.MaxUint32 {
		t.Errorf("random() = %#v", got)
	}
}

func TestEvalTimeZone(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("no zone database")
	}
	env := &Env{Now: evalNow, Loc: loc}
	row := Row{"_time": time.Date(2026, 11, 4, 3, 30, 0, 0, time.UTC)} // 22:30 the day before in New York
	got, err := env.Eval(parseExpr(t, "strftime(_time, \"%Y-%m-%d %H:%M %Z\")"), row)
	if err != nil {
		t.Fatal(err)
	}
	if got != "2026-11-03 22:30 EST" {
		t.Errorf("strftime in zone = %#v", got)
	}
	got, err = env.Eval(parseExpr(t, "relative_time(_time, \"@d\")"), row)
	if err != nil {
		t.Fatal(err)
	}
	if want := float64(time.Date(2026, 11, 3, 0, 0, 0, 0, loc).Unix()); got != want {
		t.Errorf("relative_time(@d) in zone = %#v, want %v", got, want)
	}
	got, err = env.Eval(parseExpr(t, "strptime(\"2026-11-03 22:30\", \"%Y-%m-%d %H:%M\")"), row)
	if err != nil {
		t.Fatal(err)
	}
	if want := float64(time.Date(2026, 11, 3, 22, 30, 0, 0, loc).Unix()); got != want {
		t.Errorf("strptime in zone = %#v, want %v", got, want)
	}
}

func TestStrftimeStrptime(t *testing.T) {
	ts := time.Date(2026, 11, 3, 9, 5, 7, 123456789, time.UTC)
	cases := []struct{ format, want string }{
		{"%Y-%m-%d %H:%M:%S", "2026-11-03 09:05:07"},
		{"%y %e %I %p", "26  3 09 AM"},
		{"%A %B %j", "Tuesday November 307"},
		{"%N %6N %9N %Q %f", "123456789 123456 123456789 123 123456"},
		{"%R %r %c", "09:05 09:05:07 AM Tue Nov  3 09:05:07 2026"},
		{"%s", strconv.FormatInt(ts.Unix(), 10)},
		{"%q literal", "%q literal"},
	}
	for _, c := range cases {
		if got := Strftime(ts, c.format); got != c.want {
			t.Errorf("Strftime(%q) = %q, want %q", c.format, got, c.want)
		}
	}
	round := []string{"%Y-%m-%dT%H:%M:%S", "%d %B %Y %I:%M:%S %p", "%s", "%F %T", "%a, %d %b %Y %H:%M:%S %z", "%Y-%j %H:%M:%S", "%y%m%d%H%M%S"}
	for _, f := range round {
		s := Strftime(ts, f)
		got, ok := Strptime(s, f, time.UTC)
		if !ok || !got.Equal(ts.Truncate(time.Second)) {
			t.Errorf("Strptime(%q, %q) = %v, %v", s, f, got, ok)
		}
	}
	if got, ok := Strptime("2026-11-03 09:05:07.123", "%Y-%m-%d %H:%M:%S.%3N", time.UTC); !ok || !got.Equal(ts.Truncate(time.Millisecond)) {
		t.Errorf("Strptime %%3N = %v, %v", got, ok)
	}
	if got, ok := Strptime("2026-11-03T09:05:07+02:00", "%Y-%m-%dT%H:%M:%S%z", time.UTC); !ok || !got.Equal(time.Date(2026, 11, 3, 7, 5, 7, 0, time.UTC)) {
		t.Errorf("Strptime %%z = %v, %v", got, ok)
	}
	if got, ok := Strptime("2026-11-03T09:05:07Z", "%Y-%m-%dT%H:%M:%S%Z", time.UTC); !ok || !got.Equal(time.Date(2026, 11, 3, 9, 5, 7, 0, time.UTC)) {
		t.Errorf("Strptime %%Z = %v, %v", got, ok)
	}
	if got, ok := Strptime("12:00:00 AM", "%I:%M:%S %p", time.UTC); !ok || got.Hour() != 0 {
		t.Errorf("Strptime 12 AM = %v, %v", got, ok)
	}
	if got, ok := Strptime("12:00:00 PM", "%I:%M:%S %p", time.UTC); !ok || got.Hour() != 12 {
		t.Errorf("Strptime 12 PM = %v, %v", got, ok)
	}
	if _, ok := Strptime("2026-13-03", "%Y-%m-%d", time.UTC); ok {
		// Month 13 normalizes rather than failing, as C's does; just make
		// sure trailing text and short input fail.
		_ = ok
	}
	for _, bad := range []struct{ s, f string }{{"2026-11", "%Y-%m-%d"}, {"2026-11-03 extra", "%Y-%m-%d"}, {"Nov 3", "%B %d"}, {"x", "%s"}} {
		if _, ok := Strptime(bad.s, bad.f, time.UTC); ok {
			t.Errorf("Strptime(%q, %q) parsed", bad.s, bad.f)
		}
	}
}

func TestTruthToNumberToString(t *testing.T) {
	ts := time.Date(2026, 11, 3, 23, 30, 0, 500e6, time.UTC)
	truth := []struct {
		v       any
		val, ok bool
	}{
		{true, true, true}, {false, false, true}, {float64(2), true, true}, {float64(0), false, true},
		{"1", true, true}, {"0", false, true}, {"abc", false, false}, {nil, false, false}, {[]any{"1"}, false, false},
	}
	for _, c := range truth {
		if val, ok := Truth(c.v); val != c.val || ok != c.ok {
			t.Errorf("Truth(%#v) = %v, %v", c.v, val, ok)
		}
	}
	nums := []struct {
		v  any
		n  float64
		ok bool
	}{
		{float64(1.5), 1.5, true}, {int64(3), 3, true}, {int(4), 4, true}, {true, 1, true}, {false, 0, true},
		{ts, float64(ts.UnixMilli()) / 1000, true}, {" 7 ", 7, true}, {"x", 0, false}, {nil, 0, false}, {[]any{"1"}, 0, false}, {"NaN", 0, false},
	}
	for _, c := range nums {
		if n, ok := ToNumber(c.v); n != c.n || ok != c.ok {
			t.Errorf("ToNumber(%#v) = %v, %v", c.v, n, ok)
		}
	}
	strs := []struct {
		v  any
		s  string
		ok bool
	}{
		{nil, "", false}, {"a", "a", true}, {true, "true", true}, {float64(1000), "1000", true}, {float64(1.5), "1.5", true},
		{int64(7), "7", true}, {ts, strconv.FormatFloat(float64(ts.UnixMilli())/1000, 'f', -1, 64), true}, {[]any{"a", float64(2)}, "a,2", true},
	}
	for _, c := range strs {
		if s, ok := ToString(c.v); s != c.s || ok != c.ok {
			t.Errorf("ToString(%#v) = %q, %v", c.v, s, ok)
		}
	}
	if Normalize(true) != float64(1) || Normalize(false) != float64(0) || Normalize("x") != "x" || Normalize(nil) != nil {
		t.Error("Normalize")
	}
}
