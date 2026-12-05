// Package expr finds GitHub Actions expressions (`${{ ... }}`) in a string
// and lists the context values each one reads, such as
// github.event.issue.title.
//
// It is not a full evaluator. It only needs to answer one question for the
// rules: which values could end up inside this string?
package expr

import "strings"

// Expr is one `${{ ... }}` found in a string.
type Expr struct {
	Start int    // byte offset of "${{"
	End   int    // byte offset just after "}}"
	Body  string // the text between the braces, trimmed
}

// Find returns the expressions in s, in order. A `}}` inside a quoted string
// ('...', with ” as an escaped quote) does not end the expression. An
// expression that is never closed is ignored, as GitHub would reject it.
func Find(s string) []Expr {
	var out []Expr
	for i := 0; i < len(s); {
		j := strings.Index(s[i:], "${{")
		if j < 0 {
			break
		}
		start := i + j
		k, inStr := start+3, false
		end := -1
		for k < len(s) {
			c := s[k]
			switch {
			case inStr && c == '\'':
				if k+1 < len(s) && s[k+1] == '\'' {
					k += 2
					continue
				}
				inStr = false
			case !inStr && c == '\'':
				inStr = true
			case !inStr && c == '}' && k+1 < len(s) && s[k+1] == '}':
				end = k + 2
			}
			if end >= 0 {
				break
			}
			k++
		}
		if end < 0 {
			break
		}
		out = append(out, Expr{Start: start, End: end, Body: strings.TrimSpace(s[start+3 : end-2])})
		i = end
	}
	return out
}

type tokKind int

const (
	tIdent tokKind = iota
	tDot
	tLBrack
	tRBrack
	tLParen
	tString
	tNumber
	tStar
	tOther
)

type token struct {
	kind tokKind
	text string
}

func tokenize(s string) []token {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case isIdentStart(c):
			j := i + 1
			for j < len(s) && isIdentPart(s[j]) {
				j++
			}
			toks = append(toks, token{tIdent, s[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < len(s) && (isIdentPart(s[j]) || s[j] == '.') {
				j++
			}
			toks = append(toks, token{tNumber, s[i:j]})
			i = j
		case c == '\'':
			var b strings.Builder
			j := i + 1
			for j < len(s) {
				if s[j] == '\'' {
					if j+1 < len(s) && s[j+1] == '\'' {
						b.WriteByte('\'')
						j += 2
						continue
					}
					break
				}
				b.WriteByte(s[j])
				j++
			}
			toks = append(toks, token{tString, b.String()})
			i = j + 1
		case c == '.':
			toks = append(toks, token{tDot, "."})
			i++
		case c == '[':
			toks = append(toks, token{tLBrack, "["})
			i++
		case c == ']':
			toks = append(toks, token{tRBrack, "]"})
			i++
		case c == '(':
			toks = append(toks, token{tLParen, "("})
			i++
		case c == '*':
			toks = append(toks, token{tStar, "*"})
			i++
		default:
			toks = append(toks, token{tOther, string(c)})
			i++
		}
	}
	return toks
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool { return isIdentStart(c) || c == '-' || (c >= '0' && c <= '9') }

// Refs returns the context paths an expression body reads, lower-cased and
// with dots between parts. Indexes become parts too: github.event['issue']
// gives github.event.issue, and commits[0] or commits.* gives commits.*.
// Function names (contains, toJSON, ...) and literals are not refs; the
// arguments of a function are read like any other part of the expression.
func Refs(body string) []string {
	toks := tokenize(body)
	var refs []string
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind != tIdent {
			continue
		}
		if i > 0 && toks[i-1].kind == tDot {
			continue // a property name, already part of the ref before it
		}
		if i+1 < len(toks) && toks[i+1].kind == tLParen {
			continue // a function call
		}
		switch strings.ToLower(t.text) {
		case "true", "false", "null":
			continue
		}
		parts := []string{strings.ToLower(t.text)}
		j := i + 1
	loop:
		for j < len(toks) {
			switch toks[j].kind {
			case tDot:
				if j+1 < len(toks) && toks[j+1].kind == tIdent {
					parts = append(parts, strings.ToLower(toks[j+1].text))
					j += 2
				} else if j+1 < len(toks) && toks[j+1].kind == tStar {
					parts = append(parts, "*")
					j += 2
				} else {
					break loop
				}
			case tLBrack:
				if j+2 < len(toks) && toks[j+2].kind == tRBrack {
					switch toks[j+1].kind {
					case tString:
						parts = append(parts, strings.ToLower(toks[j+1].text))
						j += 3
						continue
					case tNumber, tStar:
						parts = append(parts, "*")
						j += 3
						continue
					}
				}
				// A computed index such as x[matrix.key]: any part could be
				// read. The inner refs are still found by the outer loop.
				parts = append(parts, "*")
				depth := 0
				for ; j < len(toks); j++ {
					if toks[j].kind == tLBrack {
						depth++
					} else if toks[j].kind == tRBrack {
						depth--
						if depth == 0 {
							j++
							break
						}
					}
				}
			default:
				break loop
			}
		}
		refs = append(refs, strings.Join(parts, "."))
	}
	return refs
}

// Match reports whether a ref equals a pattern, where a "*" part in either
// matches any one part. Both are dot-separated and lower-case.
func Match(ref, pattern string) bool {
	r, p := strings.Split(ref, "."), strings.Split(pattern, ".")
	if len(r) != len(p) {
		return false
	}
	return partsMatch(r, p)
}

// Covers reports whether reading ref reads the value at pattern: the ref is
// the pattern itself or an object that contains it (toJSON(github.event)
// prints the issue title too).
func Covers(ref, pattern string) bool {
	r, p := strings.Split(ref, "."), strings.Split(pattern, ".")
	if len(r) > len(p) {
		return false
	}
	return partsMatch(r, p[:len(r)])
}

func partsMatch(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] && a[i] != "*" && b[i] != "*" {
			return false
		}
	}
	return true
}
