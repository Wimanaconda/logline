// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"math"
	"strings"
	"testing"
)

// round()'s places are a whole number from -15 to 15, written as a
// number or a string that holds one; the in-process evaluator reads them
// as the SQL side does.
func TestEvalRoundPlaces(t *testing.T) {
	env := &Env{Now: evalNow}
	ok := []struct {
		expr string
		want float64
	}{
		{`round(1234.5678, 2)`, 1234.57},
		{`round(1234.5678, "2")`, 1234.57},
		{`round(1234.5678, -1)`, 1230},
		{`round(1234.5678, "-2")`, 1200},
		{`round(1234.5678, 0)`, 1235},
		{`round(1234.5678, 15)`, 1234.5678},
	}
	for _, c := range ok {
		got, err := env.Eval(parseExpr(t, c.expr), evalRow())
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if f, isNum := got.(float64); !isNum || math.Abs(f-c.want) > 1e-9 {
			t.Errorf("%s = %#v, want %v", c.expr, got, c.want)
		}
	}
	refused := []string{
		`round(n, "0) + 1 + round(0, 0")`,
		`round(n, "1; SELECT 1")`,
		`round(n, "abc")`,
		`round(n, "")`,
		`round(n, " 2")`,
		`round(n, 1.5)`,
		`round(n, 16)`,
		`round(n, -16)`,
		`round(n, "99999999999999999999")`,
		`round(n, i)`,
		`round(n, 1 + 1)`,
		`round(n, -"2")`,
	}
	for _, expr := range refused {
		_, err := env.Eval(parseExpr(t, expr), evalRow())
		if err == nil || !strings.Contains(err.Error(), "round(): the number of places is a whole number from -15 to 15") {
			t.Errorf("%s: error %v, want the places error", expr, err)
		}
	}
}
