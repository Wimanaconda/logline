// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"crypto/md5"  // #nosec G501 -- the SPL md5() function a search asks for by name
	"crypto/sha1" // #nosec G505 -- the SPL sha1() function a search asks for by name
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"math"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Env is what expressions see besides the row: the search's clock, time
// zone and range, which the SQL side also uses.
type Env struct {
	Now              time.Time
	Loc              *time.Location // nil means UTC
	Earliest, Latest time.Time
	// MaxBuckets bounds the buckets an in-process timechart fills in
	// (spl.CheckBuckets); 0 is spl.DefaultMaxBuckets.
	MaxBuckets int
}

// Location is the search's time zone, UTC when none was given.
func (env *Env) Location() *time.Location {
	if env == nil || env.Loc == nil {
		return time.UTC
	}
	return env.Loc
}

// Eval evaluates e against row, with the semantics the SQL side gives the
// same expression in ClickHouse: null spreads through arithmetic and
// comparisons, division by zero is null, strings compare numerically when
// both parse as numbers. It returns nil (null), string, float64, bool or
// []any (a multivalue field: elements are strings).
func (env *Env) Eval(e spl.Expr, row Row) (any, error) {
	ev := &evaluator{env: env, row: row}
	return ev.eval(e)
}

// evaluator carries the row and the mvfilter binding through one Eval.
type evaluator struct {
	env   *Env
	row   Row
	bound map[string]any // the field mvfilter binds to each element
}

func (ev *evaluator) eval(e spl.Expr) (any, error) {
	switch x := e.(type) {
	case *spl.NumLit:
		return x.Value, nil
	case *spl.StrLit:
		return x.Value, nil
	case *spl.FieldRef:
		if v, ok := ev.bound[x.Name]; ok {
			return v, nil
		}
		return fieldValue(ev.row[x.Name]), nil
	case *spl.Unary:
		v, err := ev.eval(x.X)
		if err != nil {
			return nil, err
		}
		if x.Op == "NOT" {
			b, ok := Truth(v)
			if !ok {
				return nil, nil
			}
			return !b, nil
		}
		n, ok := ToNumber(v)
		if !ok {
			return nil, nil
		}
		return -n, nil
	case *spl.Binary:
		return ev.binary(x)
	case *spl.Call:
		return ev.call(x)
	case *spl.SubsearchVal:
		return nil, fmt.Errorf("a [subsearch] in an expression is only read in eval and where, where the planner runs it")
	}
	return nil, fmt.Errorf("unknown expression %T", e)
}

// fieldValue is a row value as an expression sees it: a time as epoch
// seconds, integers as floats, a multivalue as strings.
func fieldValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case time.Time:
		return float64(x.UnixMilli()) / 1000
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case float64, bool, string:
		return x
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			s, _ := ToString(e)
			out[i] = s
		}
		return out
	}
	return Format(v)
}

// Truth reads a value as a condition the way the SQL side's boolOf does:
// a bool as itself, anything else as "its number != 0"; ok is false when
// the value is null or has no number (a SQL NULL condition).
func Truth(v any) (val bool, ok bool) {
	if b, isBool := v.(bool); isBool {
		return b, true
	}
	n, ok := ToNumber(v)
	if !ok {
		return false, false
	}
	return n != 0, true
}

// ToNumber is the SQL side's numOf: numbers, bools (1 or 0) and times
// (epoch seconds) as numbers, strings parsed; a multivalue or null has
// none.
func ToNumber(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case time.Time:
		return float64(x.UnixMilli()) / 1000, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

// ToString is the SQL side's strOf: a string itself, a bool as true or
// false, a number as ClickHouse prints it, a time as its epoch seconds, a
// multivalue joined with commas; ok is false for null.
func ToString(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", false
	case string:
		return x, true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case int:
		return strconv.Itoa(x), true
	case time.Time:
		return strconv.FormatFloat(float64(x.UnixMilli())/1000, 'f', -1, 64), true
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i], _ = ToString(e)
		}
		return strings.Join(parts, ","), true
	}
	return Format(v), true
}

// Normalize turns a bool into 1 or 0 so a stored eval result reads like
// the UInt8 ClickHouse gives; other values pass through.
func Normalize(v any) any {
	if b, ok := v.(bool); ok {
		if b {
			return float64(1)
		}
		return float64(0)
	}
	return v
}

// ---- operators ----------------------------------------------------------------

func (ev *evaluator) binary(x *spl.Binary) (any, error) {
	l, err := ev.eval(x.L)
	if err != nil {
		return nil, err
	}
	r, err := ev.eval(x.R)
	if err != nil {
		return nil, err
	}
	switch x.Op {
	case "AND", "OR":
		lb, lok := Truth(l)
		rb, rok := Truth(r)
		if x.Op == "AND" {
			if (lok && !lb) || (rok && !rb) {
				return false, nil
			}
			if lok && rok {
				return true, nil
			}
			return nil, nil
		}
		if (lok && lb) || (rok && rb) {
			return true, nil
		}
		if lok && rok {
			return false, nil
		}
		return nil, nil
	case "+", "-", "*", "/", "%":
		ln, lok := ToNumber(l)
		rn, rok := ToNumber(r)
		if !lok || !rok {
			return nil, nil
		}
		switch x.Op {
		case "+":
			return ln + rn, nil
		case "-":
			return ln - rn, nil
		case "*":
			return ln * rn, nil
		case "/":
			if rn == 0 {
				return nil, nil
			}
			return ln / rn, nil
		}
		if rn == 0 {
			return nil, nil
		}
		return math.Mod(ln, rn), nil
	case ".":
		ls, _ := ToString(l)
		rs, _ := ToString(r)
		return ls + rs, nil
	case "LIKE":
		ls, lok := ToString(l)
		rs, rok := ToString(r)
		if !lok || !rok {
			return nil, nil
		}
		return sqlLike(ls, rs), nil
	case "=", "!=", "<", "<=", ">", ">=":
		_, lLit := x.L.(*spl.StrLit)
		_, rLit := x.R.(*spl.StrLit)
		c, ok := compareValues(l, r, lLit || rLit)
		if !ok {
			return nil, nil
		}
		switch x.Op {
		case "=":
			return c == 0, nil
		case "!=":
			return c != 0, nil
		case "<":
			return c < 0, nil
		case "<=":
			return c <= 0, nil
		case ">":
			return c > 0, nil
		}
		return c >= 0, nil
	}
	return nil, fmt.Errorf("unknown operator %s", x.Op)
}

// compareValues orders two values for a comparison operator: as strings
// when a side is a string literal, numerically when a side is a number
// (a string that does not parse makes the result null), otherwise as
// numbers when both strings parse and lexicographically when not. ok is
// false for a null result.
func compareValues(l, r any, stringy bool) (int, bool) {
	if l == nil || r == nil {
		return 0, false
	}
	if stringy {
		ls, _ := ToString(l)
		rs, _ := ToString(r)
		return strings.Compare(ls, rs), true
	}
	if isNumber(l) || isNumber(r) {
		ln, lok := ToNumber(l)
		rn, rok := ToNumber(r)
		if !lok || !rok {
			return 0, false
		}
		return cmpFloat(ln, rn), true
	}
	ls, _ := ToString(l)
	rs, _ := ToString(r)
	ln, lok := ToNumber(ls)
	rn, rok := ToNumber(rs)
	if lok && rok {
		return cmpFloat(ln, rn), true
	}
	return strings.Compare(ls, rs), true
}

func isNumber(v any) bool {
	switch v.(type) {
	case float64, int64, int, bool:
		return true
	}
	return false
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// sqlLike matches s against a SQL LIKE pattern: % any run, _ any one
// character, a backslash escaping the next character.
func sqlLike(s, pattern string) bool {
	var sb strings.Builder
	sb.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c == '\\' && i+1 < len(pattern):
			i++
			sb.WriteString(regexp.QuoteMeta(string(pattern[i])))
		case c == '%':
			sb.WriteString("(?s:.*)")
		case c == '_':
			sb.WriteString("(?s:.)")
		default:
			sb.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

// ---- functions ----------------------------------------------------------------

func (ev *evaluator) args(c *spl.Call, min, max int) ([]any, error) {
	if len(c.Args) < min || (max >= 0 && len(c.Args) > max) {
		if min == max {
			return nil, fmt.Errorf("%s() takes %d argument(s), got %d", c.Func, min, len(c.Args))
		}
		if max < 0 {
			return nil, fmt.Errorf("%s() takes at least %d argument(s), got %d", c.Func, min, len(c.Args))
		}
		return nil, fmt.Errorf("%s() takes %d to %d arguments, got %d", c.Func, min, max, len(c.Args))
	}
	out := make([]any, len(c.Args))
	for i, a := range c.Args {
		v, err := ev.eval(a)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// constString returns the literal text of an argument that must be
// constant.
func constString(fn string, e spl.Expr) (string, error) {
	switch x := e.(type) {
	case *spl.StrLit:
		return x.Value, nil
	case *spl.NumLit:
		return x.Text, nil
	}
	return "", fmt.Errorf("%s() needs a literal string here, not an expression", fn)
}

// num1 applies a numeric function to one argument, null in, null out.
func num1(v any, f func(float64) float64) any {
	n, ok := ToNumber(v)
	if !ok {
		return nil
	}
	out := f(n)
	if math.IsNaN(out) || math.IsInf(out, 0) {
		return nil
	}
	return out
}

func (ev *evaluator) call(c *spl.Call) (any, error) {
	switch c.Func {
	case "if":
		a, err := ev.args(c, 3, 3)
		if err != nil {
			return nil, err
		}
		if b, ok := Truth(a[0]); ok && b {
			return a[1], nil
		}
		return a[2], nil
	case "case":
		a, err := ev.args(c, 2, -1)
		if err != nil {
			return nil, err
		}
		if len(a)%2 != 0 {
			return nil, fmt.Errorf("case() needs condition, value pairs")
		}
		for i := 0; i < len(a); i += 2 {
			if b, ok := Truth(a[i]); ok && b {
				return a[i+1], nil
			}
		}
		return nil, nil
	case "coalesce":
		a, err := ev.args(c, 1, -1)
		if err != nil {
			return nil, err
		}
		for _, v := range a {
			if v != nil {
				return v, nil
			}
		}
		return nil, nil
	case "nullif":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		if c, ok := compareValues(a[0], a[1], !isNumber(a[0]) && !isNumber(a[1])); ok && c == 0 {
			return nil, nil
		}
		return a[0], nil
	case "null":
		if _, err := ev.args(c, 0, 0); err != nil {
			return nil, err
		}
		return nil, nil
	case "isnull", "isnotnull":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		return (a[0] == nil) == (c.Func == "isnull"), nil
	case "isnum", "isint", "isstr":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		switch c.Func {
		case "isnum":
			_, isNum := ToNumber(s)
			return ok && isNum, nil
		case "isint":
			_, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
			return ok && err == nil, nil
		}
		_, isNum := ToNumber(s)
		return ok && !isNum, nil
	case "true", "false":
		if _, err := ev.args(c, 0, 0); err != nil {
			return nil, err
		}
		return c.Func == "true", nil
	case "exact":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		return a[0], nil
	case "len":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		return float64(utf8.RuneCountInString(s)), nil
	case "lower", "upper":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		if c.Func == "lower" {
			return strings.ToLower(s), nil
		}
		return strings.ToUpper(s), nil
	case "trim", "ltrim", "rtrim":
		a, err := ev.args(c, 1, 2)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		cutset := " "
		if len(a) == 2 {
			if cutset, err = constString(c.Func, c.Args[1]); err != nil {
				return nil, err
			}
		}
		switch c.Func {
		case "ltrim":
			return strings.TrimLeft(s, cutset), nil
		case "rtrim":
			return strings.TrimRight(s, cutset), nil
		}
		return strings.Trim(s, cutset), nil
	case "substr":
		a, err := ev.args(c, 2, 3)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		start, sok := ToNumber(a[1])
		if !ok || !sok {
			return nil, nil
		}
		length := -1.0
		if len(a) == 3 {
			var lok bool
			if length, lok = ToNumber(a[2]); !lok {
				return nil, nil
			}
		}
		return substr(s, int(start), int(length)), nil
	case "replace":
		a, err := ev.args(c, 3, 3)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		pat, pok := ToString(a[1])
		rep, rok := ToString(a[2])
		if !ok || !pok || !rok {
			return nil, nil
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("replace(): %v", err)
		}
		return re.ReplaceAllString(s, groupRefs(rep)), nil
	case "split":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		sep, sok := ToString(a[1])
		if !ok || !sok {
			return nil, nil
		}
		var parts []string
		if sep == "" {
			for _, r := range s {
				parts = append(parts, string(r))
			}
		} else {
			parts = strings.Split(s, sep)
		}
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out, nil
	case "mvcount":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		switch x := a[0].(type) {
		case nil:
			return nil, nil
		case []any:
			return float64(len(x)), nil
		}
		return float64(1), nil
	case "mvindex":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		list, ok := a[0].([]any)
		if !ok {
			return nil, fmt.Errorf("mvindex() needs a multivalue field")
		}
		idx, iok := ToNumber(a[1])
		if !iok {
			return nil, nil
		}
		i := int(idx)
		if i < 0 {
			i += len(list)
		}
		if i < 0 || i >= len(list) {
			return nil, nil
		}
		return list[i], nil
	case "mvjoin":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		list, ok := a[0].([]any)
		if !ok {
			s, sok := ToString(a[0])
			if !sok {
				return nil, nil
			}
			return s, nil
		}
		sep, sok := ToString(a[1])
		if !sok {
			return nil, nil
		}
		parts := make([]string, len(list))
		for i, e := range list {
			parts[i], _ = ToString(e)
		}
		return strings.Join(parts, sep), nil
	case "mvfilter":
		return ev.mvfilter(c)
	case "round":
		a, err := ev.args(c, 1, 2)
		if err != nil {
			return nil, err
		}
		places := 0
		if len(a) == 2 {
			if places, err = spl.RoundPlaces(c.Args[1]); err != nil {
				return nil, err
			}
		}
		return num1(a[0], func(n float64) float64 { return roundTo(n, places) }), nil
	case "abs", "floor", "sqrt", "exp", "ceil", "ceiling", "ln":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		f := map[string]func(float64) float64{
			"abs": math.Abs, "floor": math.Floor, "sqrt": math.Sqrt, "exp": math.Exp,
			"ceil": math.Ceil, "ceiling": math.Ceil, "ln": math.Log,
		}[c.Func]
		return num1(a[0], f), nil
	case "log":
		a, err := ev.args(c, 1, 2)
		if err != nil {
			return nil, err
		}
		if len(a) == 1 {
			return num1(a[0], math.Log10), nil
		}
		base, ok := ToNumber(a[1])
		if !ok {
			return nil, nil
		}
		return num1(a[0], func(n float64) float64 { return math.Log(n) / math.Log(base) }), nil
	case "pow":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		y, ok := ToNumber(a[1])
		if !ok {
			return nil, nil
		}
		return num1(a[0], func(n float64) float64 { return math.Pow(n, y) }), nil
	case "max", "min":
		a, err := ev.args(c, 2, -1)
		if err != nil {
			return nil, err
		}
		var best float64
		for i, v := range a {
			n, ok := ToNumber(v)
			if !ok {
				return nil, nil
			}
			if i == 0 || (c.Func == "max" && n > best) || (c.Func == "min" && n < best) {
				best = n
			}
		}
		return best, nil
	case "random":
		if _, err := ev.args(c, 0, 0); err != nil {
			return nil, err
		}
		return float64(rand.Uint32()), nil
	case "tonumber":
		a, err := ev.args(c, 1, 2)
		if err != nil {
			return nil, err
		}
		if len(a) == 2 {
			return tonumberBase(c, a[0])
		}
		n, ok := ToNumber(a[0])
		if !ok {
			return nil, nil
		}
		return n, nil
	case "tostring":
		a, err := ev.args(c, 1, 2)
		if err != nil {
			return nil, err
		}
		if len(a) == 2 {
			return tostringFormat(c, a[0])
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		return s, nil
	case "now":
		if _, err := ev.args(c, 0, 0); err != nil {
			return nil, err
		}
		return float64(ev.env.Now.Unix()), nil
	case "strftime":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		format, err := constString("strftime", c.Args[1])
		if err != nil {
			return nil, err
		}
		n, ok := ToNumber(a[0])
		if !ok {
			return nil, nil
		}
		return Strftime(epochTime(n).In(ev.env.Location()), format), nil
	case "strptime":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		format, err := constString("strptime", c.Args[1])
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		t, ok := Strptime(s, format, ev.env.Location())
		if !ok {
			return nil, nil
		}
		return float64(t.UnixMilli()) / 1000, nil
	case "match":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		pat, pok := ToString(a[1])
		if !ok || !pok {
			return nil, nil
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("match(): %v", err)
		}
		return re.MatchString(s), nil
	case "like":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		pat, pok := ToString(a[1])
		if !ok || !pok {
			return nil, nil
		}
		return sqlLike(s, pat), nil
	case "cidrmatch":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		cidr, ok := ToString(a[0])
		ip, iok := ToString(a[1])
		if !ok || !iok {
			return nil, nil
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			if addr, err := netip.ParseAddr(strings.TrimSpace(cidr)); err == nil {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				return false, nil
			}
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			return false, nil
		}
		return prefix.Contains(addr.Unmap()) || prefix.Contains(addr), nil
	case "md5", "sha1", "sha256", "sha512":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		var h hash.Hash
		switch c.Func {
		case "md5":
			h = md5.New() // #nosec G401 -- the SPL md5() and sha1() functions a search asks for by name
		case "sha1":
			h = sha1.New() // #nosec G401 -- the SPL md5() and sha1() functions a search asks for by name
		case "sha256":
			h = sha256.New()
		default:
			h = sha512.New()
		}
		h.Write([]byte(s))
		return hex.EncodeToString(h.Sum(nil)), nil
	case "urldecode":
		a, err := ev.args(c, 1, 1)
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		if out, err := url.QueryUnescape(s); err == nil {
			return out, nil
		}
		return s, nil
	case "json_extract", "spath":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		path, err := constString(c.Func, c.Args[1])
		if err != nil {
			return nil, err
		}
		s, ok := ToString(a[0])
		if !ok {
			return nil, nil
		}
		return jsonExtract(s, path), nil
	case "relative_time":
		a, err := ev.args(c, 2, 2)
		if err != nil {
			return nil, err
		}
		mod, err := constString("relative_time", c.Args[1])
		if err != nil {
			return nil, err
		}
		steps, err := spl.ParseRelative(mod)
		if err != nil {
			return nil, fmt.Errorf("relative_time(): %v", err)
		}
		n, ok := ToNumber(a[0])
		if !ok {
			return nil, nil
		}
		t := spl.ApplyRelative(steps, epochTime(n).In(ev.env.Location()))
		return float64(t.UnixMilli()) / 1000, nil
	}
	return nil, fmt.Errorf("the eval function %s() is not supported yet", c.Func)
}

// epochTime is the time of a number of epoch seconds, to the millisecond
// as the SQL side keeps it.
func epochTime(n float64) time.Time {
	return time.UnixMilli(int64(math.Round(n * 1000))).UTC()
}

// substr is ClickHouse's substringUTF8: start counts from 1, or from the
// end when negative; length -1 means the rest.
func substr(s string, start, length int) string {
	r := []rune(s)
	n := len(r)
	switch {
	case start > 0:
		start--
	case start < 0:
		start += n
		if start < 0 {
			start = 0
		}
	default:
		return ""
	}
	if start >= n {
		return ""
	}
	end := n
	if length >= 0 && start+length < n {
		end = start + length
	}
	if end < start {
		return ""
	}
	return string(r[start:end])
}

// groupRefs turns Splunk's \1 group references into Go's ${1}.
var groupRef = regexp.MustCompile(`\\(\d)`)

func groupRefs(rep string) string {
	return groupRef.ReplaceAllString(rep, "$${$1}")
}

// roundTo rounds half away from zero to places decimal places, as
// ClickHouse's round does for floats to within its precision.
func roundTo(n float64, places int) float64 {
	p := math.Pow(10, float64(places))
	v := math.Round(n*p) / p
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return n
	}
	return v
}

// mvfilter evaluates mvfilter(predicate): the values of the one field the
// predicate mentions for which it holds. A single value counts as a list
// of one, a null as an empty list.
func (ev *evaluator) mvfilter(c *spl.Call) (any, error) {
	if len(c.Args) != 1 {
		return nil, fmt.Errorf("mvfilter() takes 1 argument(s), got %d", len(c.Args))
	}
	names := map[string]bool{}
	fieldRefs(c.Args[0], names)
	if len(names) != 1 {
		return nil, fmt.Errorf("mvfilter() needs an expression over exactly one field, found %d", len(names))
	}
	var name string
	for n := range names {
		name = n
	}
	if _, nested := ev.bound[name]; nested {
		return nil, fmt.Errorf("mvfilter() cannot be nested over the same field")
	}
	var list []any
	switch x := fieldValue(ev.row[name]).(type) {
	case nil:
	case []any:
		list = x
	default:
		s, _ := ToString(x)
		list = []any{s}
	}
	if ev.bound == nil {
		ev.bound = map[string]any{}
	}
	defer delete(ev.bound, name)
	out := []any{}
	for _, v := range list {
		ev.bound[name] = v
		pred, err := ev.eval(c.Args[0])
		if err != nil {
			return nil, err
		}
		if b, ok := Truth(pred); ok && b {
			out = append(out, v)
		}
	}
	return out, nil
}

// fieldRefs collects the field names an expression mentions.
func fieldRefs(e spl.Expr, out map[string]bool) {
	switch x := e.(type) {
	case *spl.FieldRef:
		out[x.Name] = true
	case *spl.Binary:
		fieldRefs(x.L, out)
		fieldRefs(x.R, out)
	case *spl.Unary:
		fieldRefs(x.X, out)
	case *spl.Call:
		for _, a := range x.Args {
			fieldRefs(a, out)
		}
	}
}

// tostringFormat is tostring(x, "hex"|"commas"|"duration"): 0xF for 15,
// 1,234,567.89 for 1234567.891 (two decimals at most), and [D+]HH:MM:SS
// for a number of seconds.
func tostringFormat(c *spl.Call, x any) (any, error) {
	f, err := constString("tostring", c.Args[1])
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(f) {
	case "hex", "commas", "duration":
	default:
		return nil, fmt.Errorf("tostring() format %q is not one of hex, commas, duration", f)
	}
	n, ok := ToNumber(x)
	if !ok {
		return nil, nil
	}
	switch strings.ToLower(f) {
	case "hex":
		return "0x" + strings.ToUpper(strconv.FormatInt(int64(n), 16)), nil
	case "commas":
		r := roundTo(n, 2)
		abs := strconv.FormatFloat(math.Abs(r), 'f', -1, 64)
		whole, frac, _ := strings.Cut(abs, ".")
		var sb strings.Builder
		for i, ch := range whole {
			if i > 0 && (len(whole)-i)%3 == 0 {
				sb.WriteByte(',')
			}
			sb.WriteRune(ch)
		}
		out := sb.String()
		if frac != "" {
			out += "." + frac
		}
		if r < 0 {
			out = "-" + out
		}
		return out, nil
	}
	sec := int64(math.Floor(n))
	days, rem := sec/86400, sec%86400
	out := fmt.Sprintf("%02d:%02d:%02d", rem/3600, rem%3600/60, rem%60)
	if days > 0 {
		out = fmt.Sprintf("%d+%s", days, out)
	}
	return out, nil
}

// tonumberBase is tonumber(x, base) for a literal base from 2 to 36:
// digits and letters, case-insensitive, with an optional minus sign;
// anything else gives null, as in Splunk.
func tonumberBase(c *spl.Call, x any) (any, error) {
	bs, err := constString("tonumber", c.Args[1])
	if err != nil {
		return nil, err
	}
	base, err := strconv.Atoi(bs)
	if err != nil || base < 2 || base > 36 {
		return nil, fmt.Errorf("tonumber() needs a base from 2 to 36, got %q", bs)
	}
	s, ok := ToString(x)
	if !ok {
		return nil, nil
	}
	if base == 10 {
		n, ok := ToNumber(s)
		if !ok {
			return nil, nil
		}
		return n, nil
	}
	s = strings.ToUpper(strings.TrimSpace(s))
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	if s == "" {
		return nil, nil
	}
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	value := 0.0
	for _, ch := range s {
		d := strings.IndexRune(digits, ch)
		if d < 0 || d >= base {
			return nil, nil
		}
		value = value*float64(base) + float64(d)
	}
	if neg {
		value = -value
	}
	return value, nil
}

// jsonExtract reads the value at path ($.a.b[0].c, the $. optional) out
// of JSON text: a string unquoted, anything else as compact JSON, nothing
// for a missing path, a null, or text that is not JSON.
func jsonExtract(s, path string) any {
	var v any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber() // keeps 1.50 as written
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	path = strings.TrimPrefix(path, "$")
	path = strings.TrimPrefix(path, ".")
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			continue
		}
		key := seg
		var idx []int
		for {
			i := strings.IndexByte(key, '[')
			j := strings.IndexByte(key, ']')
			if i < 0 || j < i {
				break
			}
			n, err := strconv.Atoi(key[i+1 : j])
			if err != nil {
				return nil
			}
			idx = append(idx, n)
			key = key[:i] + key[j+1:]
		}
		if key != "" {
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			if v, ok = m[key]; !ok {
				return nil
			}
		}
		for _, n := range idx {
			arr, ok := v.([]any)
			if !ok || n < 0 || n >= len(arr) {
				return nil
			}
			v = arr[n]
		}
	}
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		if x == "" {
			return nil
		}
		return x
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return string(b)
}
