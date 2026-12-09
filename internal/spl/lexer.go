// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import "fmt"

// Kind classifies a token.
type Kind int

const (
	EOF      Kind = iota
	Word          // bare word in search mode: terms, field names, option values, numbers
	Ident         // identifier in eval mode
	Number        // numeric literal in eval mode
	String        // "double-quoted" string
	Quoted        // 'single-quoted' field reference in eval mode
	Pipe          // |
	LParen        // (
	RParen        // )
	LBracket      // [
	RBracket      // ]
	Comma         // ,
	Op            // operator: = != == < <= > >= + - * / % .
)

func (k Kind) String() string {
	switch k {
	case EOF:
		return "end of input"
	case Word:
		return "word"
	case Ident:
		return "identifier"
	case Number:
		return "number"
	case String:
		return "string"
	case Quoted:
		return "quoted field"
	case Pipe:
		return "'|'"
	case LParen:
		return "'('"
	case RParen:
		return "')'"
	case LBracket:
		return "'['"
	case RBracket:
		return "']'"
	case Comma:
		return "','"
	case Op:
		return "operator"
	}
	return "?"
}

// Token is one lexical unit of SPL text.
type Token struct {
	Kind Kind
	Text string
	Pos  int
}

func (t Token) String() string {
	if t.Kind == EOF {
		return "end of input"
	}
	return fmt.Sprintf("%q", t.Text)
}

// Mode selects the tokenization rules. SPL is context sensitive: in search
// syntax `web-01*` and `-count` are single words and `*` is a wildcard, while
// in eval syntax `-` and `*` are operators and `.` is concatenation.
type Mode int

const (
	ModeSearch Mode = iota
	ModeEval
)

// lexer scans on demand. The parser asks for the next token in a given mode;
// a cached lookahead is discarded if it was produced in a different mode.
type lexer struct {
	src      string
	pos      int
	err      error
	hasPeek  bool
	peekTok  Token
	peekMode Mode
	peekEnd  int
}

type lexState struct {
	pos int
}

func (l *lexer) save() lexState { return lexState{pos: l.pos} }

func (l *lexer) restore(s lexState) {
	l.pos = s.pos
	l.hasPeek = false
}

func (l *lexer) peek(m Mode) Token {
	if l.hasPeek && l.peekMode == m {
		return l.peekTok
	}
	tok, end := l.scan(m, l.pos)
	if l.err != nil {
		// A lexical error (unterminated string) is reported immediately so
		// it is not masked by a later, less precise parse error.
		panic(l.err)
	}
	l.hasPeek, l.peekTok, l.peekMode, l.peekEnd = true, tok, m, end
	return tok
}

func (l *lexer) next(m Mode) Token {
	t := l.peek(m)
	l.pos = l.peekEnd
	l.hasPeek = false
	return t
}

var searchOps = []string{"!=", "<=", ">=", "=", "<", ">"}
var evalOps = []string{"==", "!=", "<=", ">=", "=", "<", ">", "+", "-", "*", "/", "%", "."}

func (l *lexer) scan(m Mode, pos int) (Token, int) {
	src := l.src
	for pos < len(src) && isSpace(src[pos]) {
		pos++
	}
	if pos >= len(src) {
		return Token{Kind: EOF, Pos: pos}, pos
	}
	c := src[pos]
	switch c {
	case '|':
		return Token{Pipe, "|", pos}, pos + 1
	case '(':
		return Token{LParen, "(", pos}, pos + 1
	case ')':
		return Token{RParen, ")", pos}, pos + 1
	case '[':
		return Token{LBracket, "[", pos}, pos + 1
	case ']':
		return Token{RBracket, "]", pos}, pos + 1
	case ',':
		return Token{Comma, ",", pos}, pos + 1
	case '"':
		return l.scanString(pos)
	}
	if m == ModeEval && c == '\'' {
		end := pos + 1
		for end < len(src) && src[end] != '\'' {
			end++
		}
		if end >= len(src) {
			l.err = &ParseError{Pos: pos, Msg: "unterminated single-quoted field name"}
			return Token{Kind: EOF, Pos: pos}, len(src)
		}
		return Token{Quoted, src[pos+1 : end], pos}, end + 1
	}
	ops := searchOps
	if m == ModeEval {
		ops = evalOps
	}
	for _, op := range ops {
		if len(src)-pos >= len(op) && src[pos:pos+len(op)] == op {
			// In eval mode a '.' followed by a digit starts a number, not concatenation.
			if m == ModeEval && op == "." && pos+1 < len(src) && isDigit(src[pos+1]) {
				break
			}
			return Token{Op, op, pos}, pos + len(op)
		}
	}
	if m == ModeSearch {
		end := pos
		for end < len(src) && isWordByte(src, end) {
			end++
		}
		if end == pos {
			return Token{Op, string(c), pos}, pos + 1
		}
		return Token{Word, src[pos:end], pos}, end
	}
	// eval mode
	if isDigit(c) || (c == '.' && pos+1 < len(src) && isDigit(src[pos+1])) {
		end := pos
		for end < len(src) && isDigit(src[end]) {
			end++
		}
		if end < len(src) && src[end] == '.' {
			end++
			for end < len(src) && isDigit(src[end]) {
				end++
			}
		}
		if end < len(src) && (src[end] == 'e' || src[end] == 'E') {
			e := end + 1
			if e < len(src) && (src[e] == '+' || src[e] == '-') {
				e++
			}
			if e < len(src) && isDigit(src[e]) {
				for e < len(src) && isDigit(src[e]) {
					e++
				}
				end = e
			}
		}
		return Token{Number, src[pos:end], pos}, end
	}
	if isIdentStart(c) {
		end := pos
		for end < len(src) && isIdentByte(src[end]) {
			end++
		}
		return Token{Ident, src[pos:end], pos}, end
	}
	return Token{Op, string(c), pos}, pos + 1
}

// scanString reads a double-quoted string starting at pos. Only \" and \\ are
// unescaped; every other backslash sequence is kept verbatim so regular
// expressions such as "\d+" survive untouched, as they do in Splunk.
func (l *lexer) scanString(pos int) (Token, int) {
	src := l.src
	var out []byte
	i := pos + 1
	for i < len(src) {
		c := src[i]
		if c == '\\' && i+1 < len(src) {
			n := src[i+1]
			if n == '"' || n == '\\' {
				out = append(out, n)
				i += 2
				continue
			}
			out = append(out, c, n)
			i += 2
			continue
		}
		if c == '"' {
			return Token{String, string(out), pos}, i + 1
		}
		out = append(out, c)
		i++
	}
	l.err = &ParseError{Pos: pos, Msg: "unterminated string"}
	return Token{Kind: EOF, Pos: pos}, len(src)
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentByte(c byte) bool { return isIdentStart(c) || isDigit(c) }

// isWordByte reports whether src[i] continues a search-mode word.
func isWordByte(src string, i int) bool {
	c := src[i]
	if isSpace(c) {
		return false
	}
	switch c {
	case '|', '(', ')', '[', ']', ',', '"', '=', '<', '>':
		return false
	case '!':
		return !(i+1 < len(src) && src[i+1] == '=')
	}
	return true
}
