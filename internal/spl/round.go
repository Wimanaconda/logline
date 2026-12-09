// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"errors"
	"strconv"
)

// MaxRoundPlaces bounds round()'s number of places either way; a float64
// carries about 15 significant decimal digits.
const MaxRoundPlaces = 15

// errRoundPlaces is the one error for a number of places round() does
// not take, whatever was written.
var errRoundPlaces = errors.New("round(): the number of places is a whole number from -15 to 15")

// RoundPlaces reads round()'s second argument: a whole number from -15
// to 15, written as a number (2, -1) or a string that holds one ("2").
// Anything else, an expression included, is refused, so the value that
// reaches SQL is always one the caller formats itself.
func RoundPlaces(e Expr) (int, error) {
	neg := false
	if u, ok := e.(*Unary); ok && u.Op == "-" {
		neg, e = true, u.X
	}
	var text string
	switch x := e.(type) {
	case *NumLit:
		text = x.Text
	case *StrLit:
		if neg {
			return 0, errRoundPlaces
		}
		text = x.Value
	default:
		return 0, errRoundPlaces
	}
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0, errRoundPlaces
	}
	if neg {
		n = -n
	}
	if n < -MaxRoundPlaces || n > MaxRoundPlaces {
		return 0, errRoundPlaces
	}
	return n, nil
}
