// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// evalExpr compiles an eval expression to SQL and reports its static kind.
func (b *Builder) evalExpr(e spl.Expr) (string, Kind, error) {
	switch x := e.(type) {
	case *spl.NumLit:
		return numberSQL(x.Text), KNumber, nil
	case *spl.StrLit:
		return lit(x.Value), KString, nil
	case *spl.FieldRef:
		if v, ok := b.bound[x.Name]; ok {
			return v, KString, nil
		}
		expr, kind, ok := b.ref(x.Name)
		if !ok {
			return "NULL", KString, nil
		}
		if kind == KTime {
			// Inside eval, Splunk exposes time fields as epoch seconds.
			return numOf(expr, kind), KNumber, nil
		}
		return expr, kind, nil
	case *spl.Unary:
		inner, kind, err := b.evalExpr(x.X)
		if err != nil {
			return "", 0, err
		}
		if x.Op == "NOT" {
			return "not(" + boolOf(inner, kind) + ")", KBool, nil
		}
		return negate(numOf(inner, kind)), KNumber, nil
	case *spl.Binary:
		return b.binary(x)
	case *spl.Call:
		return b.call(x)
	case *spl.SubsearchVal:
		return "", 0, fmt.Errorf("a [subsearch] in an expression is only read in eval and where, where the planner runs it")
	}
	return "", 0, fmt.Errorf("unknown expression %T", e)
}

func (b *Builder) binary(x *spl.Binary) (string, Kind, error) {
	l, lk, err := b.evalExpr(x.L)
	if err != nil {
		return "", 0, err
	}
	r, rk, err := b.evalExpr(x.R)
	if err != nil {
		return "", 0, err
	}
	switch x.Op {
	case "AND", "OR":
		return strings.ToLower(x.Op) + "(" + boolOf(l, lk) + ", " + boolOf(r, rk) + ")", KBool, nil
	case "+", "-", "*":
		// x.Op is +, - or * here (the case above).
		// nosemgrep: logline-sql-raw-text
		return "(" + numOf(l, lk) + " " + x.Op + " " + numOf(r, rk) + ")", KNumber, nil
	case "/":
		return "(" + numOf(l, lk) + " / nullIf(" + numOf(r, rk) + ", 0))", KNumber, nil
	case "%":
		return "modulo(" + numOf(l, lk) + ", nullIf(" + numOf(r, rk) + ", 0))", KNumber, nil
	case ".":
		return "concat(ifNull(" + strOf(l, lk) + ", ''), ifNull(" + strOf(r, rk) + ", ''))", KString, nil
	case "LIKE":
		return "like(" + strOrNull(l, lk) + ", " + strOrNull(r, rk) + ")", KBool, nil
	case "=", "!=", "<", "<=", ">", ">=":
		_, lLit := x.L.(*spl.StrLit)
		_, rLit := x.R.(*spl.StrLit)
		c, err := b.compare(x.Op, l, lk, lLit, r, rk, rLit)
		return c, KBool, err
	}
	return "", 0, fmt.Errorf("unknown operator %s", x.Op)
}

// compare compiles a comparison; lLit and rLit say a side is a string
// literal. A side that may hold several values (multivalue.go) compares
// each of them: true when one does, and for != when it has values and
// none is equal.
func (b *Builder) compare(op, l string, lk Kind, lLit bool, r string, rk Kind, rLit bool) (string, error) {
	// A value of a multivalue column is a string; one of a search-time
	// field keeps the field's kind, so numbers still compare as numbers.
	// Either is there: a missing field has no values.
	elem := func(v string, k Kind) cmpSide {
		if k == KArray {
			k = KString
		}
		return cmpSide{sql: v, kind: k, value: true}
	}
	right := func(op string, ls cmpSide) (string, error) {
		if !b.multi(rk) {
			return compareOne(op, ls, cmpSide{sql: r, kind: rk, lit: rLit}), nil
		}
		return anyValue(valuesOfMulti(r, rk), op, "__r", func(op, v string) (string, error) {
			return compareOne(op, ls, elem(v, rk)), nil
		})
	}
	if !b.multi(lk) {
		return right(op, cmpSide{sql: l, kind: lk, lit: lLit})
	}
	return anyValue(valuesOfMulti(l, lk), op, "__l", func(op, v string) (string, error) {
		return right(op, elem(v, lk))
	})
}

// cmpSide is one side of a comparison: lit says it is a string literal,
// value that it is one of a multivalue field's values, never null.
type cmpSide struct {
	sql        string
	kind       Kind
	lit, value bool
}

// str is the side as text, null where the field is missing (strOrNull).
func (s cmpSide) str() string {
	if s.value {
		return strOf(s.sql, s.kind)
	}
	return strOrNull(s.sql, s.kind)
}

// compareOne compiles a comparison of one value with another.
func compareOne(op string, l, r cmpSide) string {
	numeric := "(" + numOf(l.sql, l.kind) + " " + op + " " + numOf(r.sql, r.kind) + ")"
	stringy := "(" + l.str() + " " + op + " " + r.str() + ")"
	switch {
	case l.lit || r.lit:
		return stringy
	case l.kind == KNumber || r.kind == KNumber || l.kind == KBool || r.kind == KBool:
		return numeric
	case l.kind == KString && r.kind == KString:
		return stringy
	}
	// Both sides are strings or dynamic: compare numerically when both
	// parse as numbers, otherwise lexicographically, as Splunk does.
	return "ifNull(" + numeric + ", " + stringy + ")"
}

type compiledArg struct {
	sql  string
	kind Kind
	expr spl.Expr
}

func (b *Builder) args(c *spl.Call, min, max int) ([]compiledArg, error) {
	if len(c.Args) < min || (max >= 0 && len(c.Args) > max) {
		if min == max {
			return nil, fmt.Errorf("%s() takes %d argument(s), got %d", c.Func, min, len(c.Args))
		}
		if max < 0 {
			return nil, fmt.Errorf("%s() takes at least %d argument(s), got %d", c.Func, min, len(c.Args))
		}
		return nil, fmt.Errorf("%s() takes %d to %d arguments, got %d", c.Func, min, max, len(c.Args))
	}
	out := make([]compiledArg, len(c.Args))
	for i, a := range c.Args {
		sql, kind, err := b.evalExpr(a)
		if err != nil {
			return nil, err
		}
		out[i] = compiledArg{sql, kind, a}
	}
	return out, nil
}

func (a compiledArg) str() string { return strOf(a.sql, a.kind) }

// strNull is str with a missing value kept null (strOrNull).
func (a compiledArg) strNull() string { return strOrNull(a.sql, a.kind) }
func (a compiledArg) num() string     { return numOf(a.sql, a.kind) }
func (a compiledArg) cond() string    { return boolOf(a.sql, a.kind) }

// constString returns the literal value of a string argument, which some
// ClickHouse functions require to be constant.
func constString(fn string, a compiledArg) (string, error) {
	switch x := a.expr.(type) {
	case *spl.StrLit:
		return x.Value, nil
	case *spl.NumLit:
		return x.Text, nil
	}
	return "", fmt.Errorf("%s() needs a literal string here, not an expression", fn)
}

// numberSQL renders a number the search wrote, text strconv.ParseFloat
// accepts, as a SQL literal: plain decimal text as written, anything else
// that reads as a finite number (hexadecimal, underscores) as num writes
// it. Text that does not read as a finite number (nan, inf, a number out
// of range) is NULL. The SQL never carries the written text otherwise.
func numberSQL(text string) string {
	if plainDecimal(text) && finite(text) {
		return text
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return "NULL"
	}
	s, err := num(f)
	if err != nil {
		return "NULL"
	}
	return s
}

// plainDecimal reports whether s is an optional minus sign, digits with
// at most one decimal point, and an optional exponent: 12, -0.5, 1e-3.
func plainDecimal(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	digits, dot := 0, false
	for ; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c == '.' && !dot:
			dot = true
		case (c == 'e' || c == 'E') && digits > 0:
			j := i + 1
			if j < len(s) && (s[j] == '+' || s[j] == '-') {
				j++
			}
			if j == len(s) {
				return false
			}
			for ; j < len(s); j++ {
				if s[j] < '0' || s[j] > '9' {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return digits > 0
}

// negate negates a numeric expression: -(x), in parentheses of its own,
// so a negative operand never makes "--", which SQL reads as the start
// of a comment, and the minus binds to the whole of x.
func negate(x string) string {
	return "(-(" + x + "))"
}

// timeFormat translates the strftime directives Splunk uses into
// ClickHouse's formatDateTime and parseDateTime ones where the two read the
// same letter differently: %M is the minute in Splunk and the month name in
// ClickHouse (%i is its minute), %h is the abbreviated month in Splunk and
// the 12-hour hour in ClickHouse, %r is %I:%M:%S %p in Splunk and has no
// seconds in ClickHouse. The rest of the common set means the same.
func timeFormat(f string) string {
	var out strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 >= len(f) {
			out.WriteByte(f[i])
			continue
		}
		i++
		switch f[i] {
		case 'M':
			out.WriteString("%i")
		case 'h':
			out.WriteString("%b")
		case 'r':
			out.WriteString("%I:%i:%S %p")
		default:
			out.WriteByte('%')
			out.WriteByte(f[i])
		}
	}
	return out.String()
}

// unify coerces values that must share a type, as in if() branches.
func unify(args ...compiledArg) ([]string, Kind) {
	allNum, allArr := true, true
	for _, a := range args {
		if a.kind != KNumber && a.kind != KBool {
			allNum = false
		}
		if a.kind != KArray {
			allArr = false
		}
	}
	out := make([]string, len(args))
	switch {
	case allNum:
		for i, a := range args {
			out[i] = a.num()
		}
		return out, KNumber
	case allArr:
		for i, a := range args {
			out[i] = a.sql
		}
		return out, KArray
	}
	for i, a := range args {
		out[i] = a.str()
	}
	return out, KString
}

func (b *Builder) call(c *spl.Call) (string, Kind, error) {
	switch c.Func {
	case "if":
		a, err := b.args(c, 3, 3)
		if err != nil {
			return "", 0, err
		}
		vals, kind := unify(a[1], a[2])
		return "if(" + a[0].cond() + ", " + vals[0] + ", " + vals[1] + ")", kind, nil
	case "case":
		a, err := b.args(c, 2, -1)
		if err != nil {
			return "", 0, err
		}
		if len(a)%2 != 0 {
			return "", 0, fmt.Errorf("case() needs condition, value pairs")
		}
		var vals []compiledArg
		for i := 1; i < len(a); i += 2 {
			vals = append(vals, a[i])
		}
		coerced, kind := unify(vals...)
		var parts []string
		for i := 0; i < len(a); i += 2 {
			parts = append(parts, a[i].cond(), coerced[i/2])
		}
		parts = append(parts, "NULL")
		return "multiIf(" + strings.Join(parts, ", ") + ")", kind, nil
	case "coalesce":
		a, err := b.args(c, 1, -1)
		if err != nil {
			return "", 0, err
		}
		vals, kind := unify(a...)
		if kind == KString {
			// A search-time field an event lacks is null, and coalesce
			// passes over it; toString of a missing JSON path would be an
			// empty string, which coalesce would return.
			for i, x := range a {
				if x.kind == KDynamic {
					vals[i] = strKeepNull(x.sql, x.kind)
				}
			}
		}
		return "coalesce(" + strings.Join(vals, ", ") + ")", kind, nil
	case "nullif":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		vals, kind := unify(a[0], a[1])
		return "nullIf(" + vals[0] + ", " + vals[1] + ")", kind, nil
	case "null":
		if _, err := b.args(c, 0, 0); err != nil {
			return "", 0, err
		}
		return "NULL", KString, nil
	case "isnull", "isnotnull":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		if c.Func == "isnull" {
			return "isNull(" + a[0].sql + ")", KBool, nil
		}
		return "isNotNull(" + a[0].sql + ")", KBool, nil
	case "isnum", "isint", "isstr":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		switch c.Func {
		case "isnum":
			return "isNotNull(toFloat64OrNull(" + a[0].str() + "))", KBool, nil
		case "isint":
			return "isNotNull(toInt64OrNull(" + a[0].str() + "))", KBool, nil
		}
		return "and(isNotNull(" + a[0].sql + "), isNull(toFloat64OrNull(" + a[0].str() + ")))", KBool, nil
	case "true", "false":
		if _, err := b.args(c, 0, 0); err != nil {
			return "", 0, err
		}
		if c.Func == "true" {
			return "1", KBool, nil
		}
		return "0", KBool, nil
	case "exact":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		return a[0].sql, a[0].kind, nil
	case "len":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		return "lengthUTF8(" + a[0].str() + ")", KNumber, nil
	case "lower", "upper":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		// c.Func is lower or upper here (the case above).
		// nosemgrep: logline-sql-raw-text
		return c.Func + "UTF8(" + a[0].str() + ")", KString, nil
	case "trim", "ltrim", "rtrim":
		a, err := b.args(c, 1, 2)
		if err != nil {
			return "", 0, err
		}
		side := map[string]string{"trim": "BOTH", "ltrim": "LEADING", "rtrim": "TRAILING"}[c.Func]
		if len(a) == 1 {
			return "trim(" + side + " ' ' FROM " + a[0].str() + ")", KString, nil
		}
		chars, err := constString(c.Func, a[1])
		if err != nil {
			return "", 0, err
		}
		return "trim(" + side + " " + lit(chars) + " FROM " + a[0].str() + ")", KString, nil
	case "substr":
		a, err := b.args(c, 2, 3)
		if err != nil {
			return "", 0, err
		}
		if len(a) == 2 {
			return "substringUTF8(" + a[0].str() + ", toInt64(" + a[1].num() + "))", KString, nil
		}
		return "substringUTF8(" + a[0].str() + ", toInt64(" + a[1].num() + "), toInt64(" + a[2].num() + "))", KString, nil
	case "replace":
		a, err := b.args(c, 3, 3)
		if err != nil {
			return "", 0, err
		}
		return "replaceRegexpAll(" + a[0].str() + ", " + a[1].str() + ", " + a[2].str() + ")", KString, nil
	case "split":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		return "splitByString(" + a[1].str() + ", " + a[0].str() + ")", KArray, nil
	case "mvcount":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		if a[0].kind == KArray {
			return "length(" + a[0].sql + ")", KNumber, nil
		}
		if a[0].kind == KDynamic {
			return "if(isNull(" + a[0].sql + "), NULL, length(" + dynamicValues(a[0].sql) + "))", KNumber, nil
		}
		return "if(isNull(" + a[0].sql + "), NULL, 1)", KNumber, nil
	case "mvindex":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		i := a[1].num()
		if a[0].kind == KDynamic {
			// A search-time field's values (a JSON array, repeated XML
			// elements); no value past the end or when it is missing.
			arr := dynamicValues(a[0].sql)
			return fmt.Sprintf("arrayElementOrNull(%s, toInt64(if(%s < 0, length(%s) + %s + 1, %s + 1)))", arr, i, arr, i, i), KString, nil
		}
		if a[0].kind != KArray {
			return "", 0, fmt.Errorf("mvindex() needs a multivalue field")
		}
		return fmt.Sprintf("arrayElement(%s, toInt64(if(%s < 0, length(%s) + %s + 1, %s + 1)))", a[0].sql, i, a[0].sql, i, i), KString, nil
	case "mvjoin":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		if a[0].kind == KDynamic {
			return "if(isNull(" + a[0].sql + "), NULL, arrayStringConcat(" + dynamicValues(a[0].sql) + ", " + a[1].str() + "))", KString, nil
		}
		if a[0].kind != KArray {
			return a[0].str(), KString, nil
		}
		return "arrayStringConcat(" + a[0].sql + ", " + a[1].str() + ")", KString, nil
	case "round":
		a, err := b.args(c, 1, 2)
		if err != nil {
			return "", 0, err
		}
		if len(a) == 1 {
			return "round(" + a[0].num() + ")", KNumber, nil
		}
		// The places are a whole number formatted here: the text of a
		// literal never reaches the SQL as written.
		places, err := spl.RoundPlaces(a[1].expr)
		if err != nil {
			return "", 0, err
		}
		return "round(" + a[0].num() + ", " + strconv.Itoa(places) + ")", KNumber, nil
	case "abs", "floor", "sqrt", "exp":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		// c.Func is abs, floor, sqrt or exp here (the case above).
		// nosemgrep: logline-sql-raw-text
		return c.Func + "(" + a[0].num() + ")", KNumber, nil
	case "ceil", "ceiling":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		return "ceil(" + a[0].num() + ")", KNumber, nil
	case "ln":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		return "log(" + a[0].num() + ")", KNumber, nil
	case "log":
		a, err := b.args(c, 1, 2)
		if err != nil {
			return "", 0, err
		}
		if len(a) == 1 {
			return "log10(" + a[0].num() + ")", KNumber, nil
		}
		return "(log(" + a[0].num() + ") / log(" + a[1].num() + "))", KNumber, nil
	case "pow":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		return "pow(" + a[0].num() + ", " + a[1].num() + ")", KNumber, nil
	case "max", "min":
		a, err := b.args(c, 2, -1)
		if err != nil {
			return "", 0, err
		}
		parts := make([]string, len(a))
		for i, x := range a {
			parts[i] = x.num()
		}
		fn := map[string]string{"max": "greatest", "min": "least"}[c.Func]
		return fn + "(" + strings.Join(parts, ", ") + ")", KNumber, nil
	case "random":
		if _, err := b.args(c, 0, 0); err != nil {
			return "", 0, err
		}
		return "rand()", KNumber, nil
	case "tonumber":
		a, err := b.args(c, 1, 2)
		if err != nil {
			return "", 0, err
		}
		if len(a) == 2 {
			return tonumberBase(a[0], a[1])
		}
		return a[0].num(), KNumber, nil
	case "tostring":
		a, err := b.args(c, 1, 2)
		if err != nil {
			return "", 0, err
		}
		if len(a) == 2 {
			return tostringFormat(a[0], a[1])
		}
		return a[0].str(), KString, nil
	case "mvfilter":
		return b.mvfilter(c)
	case "now":
		if _, err := b.args(c, 0, 0); err != nil {
			return "", 0, err
		}
		return strconv.FormatInt(b.opts.Now.Unix(), 10), KNumber, nil
	case "strftime":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		format, err := constString("strftime", a[1])
		if err != nil {
			return "", 0, err
		}
		tz := lit(b.timeZone())
		return "formatDateTime(toDateTime64(" + a[0].num() + ", 3, " + tz + "), " + lit(timeFormat(format)) + ", " + tz + ")", KString, nil
	case "strptime":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		format, err := constString("strptime", a[1])
		if err != nil {
			return "", 0, err
		}
		return "toFloat64(toUnixTimestamp(parseDateTimeOrNull(" + a[0].str() + ", " + lit(timeFormat(format)) + ", " + lit(b.timeZone()) + ")))", KNumber, nil
	case "match":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		return "match(" + a[0].strNull() + ", " + a[1].strNull() + ")", KBool, nil
	case "like":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		return "like(" + a[0].strNull() + ", " + a[1].strNull() + ")", KBool, nil
	case "cidrmatch":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		// A value that is not an address is false, as in-process, rather
		// than an error that fails the whole search: isIPAddressInRange
		// sees '::' in its place. It runs on a LowCardinality column's
		// whole dictionary (its empty default value included) whatever
		// an if() around it says, so the value is substituted inside.
		ip := a[1].str()
		ok := "isNotNull(toIPv6OrNull(" + ip + "))"
		return "(" + ok + " AND isIPAddressInRange(if(" + ok + ", CAST(" + ip + " AS String), '::'), " + a[0].str() + "))", KBool, nil
	case "md5", "sha1", "sha256", "sha512":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		return "lower(hex(" + strings.ToUpper(c.Func) + "(" + a[0].str() + ")))", KString, nil
	case "urldecode":
		a, err := b.args(c, 1, 1)
		if err != nil {
			return "", 0, err
		}
		return "decodeURLComponent(" + a[0].str() + ")", KString, nil
	case "json_extract", "spath":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		path, err := constString(c.Func, a[1])
		if err != nil {
			return "", 0, err
		}
		if !strings.HasPrefix(path, "$") {
			// A JSON path, not SQL yet: it reaches the SQL through lit() below.
			// nosemgrep: logline-sql-raw-text
			path = "$." + path
		}
		return "nullIf(JSON_VALUE(" + a[0].str() + ", " + lit(path) + "), '')", KString, nil
	case "relative_time":
		a, err := b.args(c, 2, 2)
		if err != nil {
			return "", 0, err
		}
		mod, err := constString("relative_time", a[1])
		if err != nil {
			return "", 0, err
		}
		steps, err := spl.ParseRelative(mod)
		if err != nil {
			return "", 0, fmt.Errorf("relative_time(): %v", err)
		}
		tz := lit(b.timeZone())
		t := "toDateTime64(" + a[0].num() + ", 3, " + tz + ")"
		for _, st := range steps {
			t = relStep(t, st, tz)
		}
		return "(toFloat64(toUnixTimestamp64Milli(" + t + ")) / 1000)", KNumber, nil
	}
	return "", 0, fmt.Errorf("the eval function %s() is not supported yet", c.Func)
}

// relStep applies one step of a relative time modifier to a DateTime64
// expression; snaps happen in the time zone tz, a SQL literal.
func relStep(t string, st spl.RelStep, tz string) string {
	if !st.Snap {
		fn := map[spl.TimeUnit]string{
			spl.UnitSecond: "addSeconds", spl.UnitMinute: "addMinutes", spl.UnitHour: "addHours",
			spl.UnitDay: "addDays", spl.UnitWeek: "addWeeks", spl.UnitMonth: "addMonths",
			spl.UnitQuarter: "addQuarters", spl.UnitYear: "addYears",
		}[st.Unit]
		return fmt.Sprintf("%s(%s, %d)", fn, t, st.N)
	}
	dt64 := func(e string) string { return "toDateTime64(" + e + ", 3, " + tz + ")" }
	switch st.Unit {
	case spl.UnitSecond:
		return dt64("toStartOfSecond(" + t + ")")
	case spl.UnitMinute:
		return dt64("toStartOfMinute(" + t + ")")
	case spl.UnitHour:
		return dt64("toStartOfHour(" + t + ")")
	case spl.UnitDay:
		return dt64("toStartOfDay(" + t + ")")
	case spl.UnitWeek:
		// toDayOfWeek is 1 (Monday) to 7 (Sunday); the modifier counts
		// from 0, Sunday.
		return fmt.Sprintf("addDays(%s, -((toDayOfWeek(%s) %% 7 - %d + 7) %% 7))", dt64("toStartOfDay("+t+")"), t, st.Weekday)
	case spl.UnitMonth:
		return dt64("toStartOfMonth(" + t + ")")
	case spl.UnitQuarter:
		return dt64("toStartOfQuarter(" + t + ")")
	}
	return dt64("toStartOfYear(" + t + ")")
}

// mvfilter compiles mvfilter(predicate): the values of the one field the
// predicate mentions for which it holds. A single value counts as a list
// of one.
func (b *Builder) mvfilter(c *spl.Call) (string, Kind, error) {
	if len(c.Args) != 1 {
		return "", 0, fmt.Errorf("mvfilter() takes 1 argument(s), got %d", len(c.Args))
	}
	names := map[string]bool{}
	fieldRefs(c.Args[0], names)
	if len(names) != 1 {
		return "", 0, fmt.Errorf("mvfilter() needs an expression over exactly one field, found %d", len(names))
	}
	var name string
	for n := range names {
		name = n
	}
	if _, nested := b.bound[name]; nested {
		return "", 0, fmt.Errorf("mvfilter() cannot be nested over the same field")
	}
	expr, kind, ok := b.ref(name)
	if !ok {
		return "CAST([], 'Array(String)')", KArray, nil
	}
	list := expr
	if kind != KArray {
		list = "if(" + expr + " IS NULL, CAST([], 'Array(String)'), [" + strOf(expr, kind) + "])"
	}
	if b.bound == nil {
		b.bound = map[string]string{}
	}
	b.bound[name] = "__mv"
	pred, pk, err := b.evalExpr(c.Args[0])
	delete(b.bound, name)
	if err != nil {
		return "", 0, err
	}
	return "arrayFilter(__mv -> ifNull(" + boolOf(pred, pk) + ", 0), " + list + ")", KArray, nil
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

// tostringFormat compiles tostring(x, "hex"|"commas"|"duration"): 0xF for
// 15, 1,234,567.89 for 1234567.891 (two decimals at most), and
// [D+]HH:MM:SS for a number of seconds.
func tostringFormat(x, format compiledArg) (string, Kind, error) {
	f, err := constString("tostring", format)
	if err != nil {
		return "", 0, err
	}
	n := x.num()
	switch strings.ToLower(f) {
	case "hex":
		h := "trim(LEADING '0' FROM hex(toInt64(" + n + ")))"
		return "if(" + n + " IS NULL, NULL, concat('0x', if(" + h + " = '', '0', " + h + ")))", KString, nil
	case "commas":
		r := "round(" + n + ", 2)"
		abs := "toString(abs(" + r + "))"
		whole := "splitByChar('.', " + abs + ")[1]"
		frac := "if(position(" + abs + ", '.') > 0, concat('.', splitByChar('.', " + abs + ")[2]), '')"
		grouped := "reverse(arrayStringConcat(arrayMap(__i -> substring(reverse(" + whole + "), __i, 3), range(1, length(" + whole + ") + 1, 3)), ','))"
		return "if(" + n + " IS NULL, NULL, concat(if(" + r + " < 0, '-', ''), " + grouped + ", " + frac + "))", KString, nil
	case "duration":
		sec := "toInt64(floor(" + n + "))"
		rem := "(" + sec + " % 86400)"
		pad := func(e string) string { return "leftPad(toString(" + e + "), 2, '0')" }
		days := "intDiv(" + sec + ", 86400)"
		return "if(" + n + " IS NULL, NULL, concat(if(" + days + " > 0, concat(toString(" + days + "), '+'), ''), " +
			pad("intDiv("+rem+", 3600)") + ", ':', " + pad("intDiv("+rem+" % 3600, 60)") + ", ':', " + pad(rem+" % 60") + "))", KString, nil
	}
	return "", 0, fmt.Errorf("tostring() format %q is not one of hex, commas, duration", f)
}

// tonumberBase compiles tonumber(x, base) for a literal base from 2 to 36:
// digits and letters, case-insensitive, with an optional minus sign;
// anything else gives null, as in Splunk.
func tonumberBase(x, baseArg compiledArg) (string, Kind, error) {
	bs, err := constString("tonumber", baseArg)
	if err != nil {
		return "", 0, err
	}
	base, err := strconv.Atoi(bs)
	if err != nil || base < 2 || base > 36 {
		return "", 0, fmt.Errorf("tonumber() needs a base from 2 to 36, got %q", bs)
	}
	if base == 10 {
		return x.num(), KNumber, nil
	}
	s := "upper(trim(BOTH ' ' FROM ifNull(" + x.str() + ", '')))"
	neg := "startsWith(" + s + ", '-')"
	digits := "if(" + neg + ", substring(" + s + ", 2), " + s + ")"
	vals := "arrayMap(__c -> toInt64(position('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ', __c)) - 1, splitByString('', " + digits + "))"
	valid := fmt.Sprintf("and(length(%s) > 0, arrayAll(__v -> __v >= 0 AND __v < %d, %s))", vals, base, vals)
	value := fmt.Sprintf("arrayFold((__acc, __v) -> __acc * %d + __v, %s, toFloat64(0))", base, vals)
	return "if(" + valid + ", if(" + neg + ", -" + value + ", " + value + "), NULL)", KNumber, nil
}
