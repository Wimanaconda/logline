// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import "reflect"

// CheckDepth refuses a pipeline, command or expression nested more than
// MaxDepth levels, counting what the parser counts: NOT and unary minus
// (Unary, NotExpr), a function call with arguments (Call) and every
// pipeline inside another ([subsearches], a join's or an append's). The
// parser never builds a deeper one, so this guards the walks over a tree
// built some other way: the compiler (internal/chsql), the planner and
// Format. It walks with a stack of its own, never recursing, so it is
// safe on any tree. The error is a *ParseError with Pos -1.
func CheckDepth(root any) error {
	if root == nil {
		return nil
	}
	type item struct {
		v     reflect.Value
		depth int
	}
	stack := []item{{reflect.ValueOf(root), 0}}
	first := true
	// seen keeps a node shared by two parents, or a cycle, from being
	// walked again at a depth it was walked at already.
	seen := map[uintptr]int{}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		v, depth := it.v, it.depth
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				stack = append(stack, item{v.Elem(), depth})
			}
			continue
		case reflect.Pointer:
			if v.IsNil() {
				continue
			}
			if counted(v.Interface()) && !(first && isPipeline(v.Interface())) {
				depth++
				if depth > MaxDepth {
					return &ParseError{Pos: -1, Msg: DepthMessage}
				}
			}
			first = false
			if d, ok := seen[v.Pointer()]; ok && d >= depth {
				continue
			}
			seen[v.Pointer()] = depth
			stack = append(stack, item{v.Elem(), depth})
			continue
		}
		first = false
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					stack = append(stack, item{v.Field(i), depth})
				}
			}
		case reflect.Slice, reflect.Array:
			if v.Type().Elem().Kind() == reflect.String || v.Type().Elem().Kind() == reflect.Uint8 {
				continue
			}
			for i := 0; i < v.Len(); i++ {
				stack = append(stack, item{v.Index(i), depth})
			}
		case reflect.Map:
			it := v.MapRange()
			for it.Next() {
				stack = append(stack, item{it.Value(), depth})
			}
		}
	}
	return nil
}

// counted reports whether a node is one level of nesting.
func counted(n any) bool {
	switch x := n.(type) {
	case *Unary, *NotExpr, *Pipeline:
		return true
	case *Call:
		return len(x.Args) > 0
	}
	return false
}

func isPipeline(n any) bool {
	_, ok := n.(*Pipeline)
	return ok
}
