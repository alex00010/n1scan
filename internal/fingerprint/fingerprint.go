// Package fingerprint turns SQL text into a stable "shape": literals and
// placeholders become ?, IN/VALUES lists collapse, comments and whitespace go
// away and keywords are lower-cased. Two executions of the same code path get
// the same fingerprint even when their values differ.
package fingerprint

import (
	"strings"
	"unicode"
)

// Result of fingerprinting a statement.
type Result struct {
	Fingerprint string
	Values      []string // inline literal values, in order
}

type tok struct {
	s   string
	lit bool // literal or placeholder, rendered as ?
}

// Of fingerprints sql.
func Of(sql string) Result {
	toks, vals := lex(sql)
	toks = collapse(toks)
	return Result{Fingerprint: render(toks), Values: vals}
}

// Fingerprint is a shortcut for Of(sql).Fingerprint.
func Fingerprint(sql string) string { return Of(sql).Fingerprint }

func isIdentStart(r byte) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r >= 0x80
}

func isIdentChar(r byte) bool {
	return isIdentStart(r) || (r >= '0' && r <= '9') || r == '$'
}

func isDigit(r byte) bool { return r >= '0' && r <= '9' }

func lex(s string) ([]tok, []string) {
	var toks []tok
	var vals []string
	i := 0
	n := len(s)
	for i < n {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
		case c == '-' && i+1 < n && s[i+1] == '-':
			for i < n && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && s[i+1] == '*':
			depth := 0
			for i < n {
				if i+1 < n && s[i] == '/' && s[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < n && s[i] == '*' && s[i+1] == '/' {
					depth--
					i += 2
					if depth == 0 {
						break
					}
				} else {
					i++
				}
			}
		case c == '\'':
			v, j := quoted(s, i, false)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true})
			i = j
		case (c == 'e' || c == 'E') && i+1 < n && s[i+1] == '\'':
			v, j := quoted(s, i+1, true)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true})
			i = j
		case (c == 'b' || c == 'B' || c == 'x' || c == 'X' || c == 'n' || c == 'N') && i+1 < n && s[i+1] == '\'':
			v, j := quoted(s, i+1, false)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true})
			i = j
		case (c == 'u' || c == 'U') && i+2 < n && s[i+1] == '&' && s[i+2] == '\'':
			v, j := quoted(s, i+2, false)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true})
			i = j
		case c == '"':
			j := i + 1
			for j < n {
				if s[j] == '"' {
					if j+1 < n && s[j+1] == '"' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			toks = append(toks, tok{s: s[i:j]})
			i = j
		case c == '$' && i+1 < n && isDigit(s[i+1]):
			j := i + 1
			for j < n && isDigit(s[j]) {
				j++
			}
			toks = append(toks, tok{lit: true})
			i = j
		case c == '$':
			// dollar-quoted string: $tag$ ... $tag$
			j := i + 1
			for j < n && (isIdentChar(s[j]) && s[j] != '$') {
				j++
			}
			if j < n && s[j] == '$' {
				tag := s[i : j+1]
				end := strings.Index(s[j+1:], tag)
				if end >= 0 {
					vals = append(vals, s[j+1:j+1+end])
					toks = append(toks, tok{lit: true})
					i = j + 1 + end + len(tag)
					continue
				}
			}
			toks = append(toks, tok{s: "$"})
			i++
		case isDigit(c) || (c == '.' && i+1 < n && isDigit(s[i+1])):
			j := i
			for j < n && (isDigit(s[j]) || s[j] == '.' || s[j] == '_') {
				j++
			}
			if j < n && (s[j] == 'e' || s[j] == 'E') {
				k := j + 1
				if k < n && (s[k] == '+' || s[k] == '-') {
					k++
				}
				if k < n && isDigit(s[k]) {
					j = k
					for j < n && isDigit(s[j]) {
						j++
					}
				}
			}
			vals = append(vals, s[i:j])
			toks = append(toks, tok{lit: true})
			i = j
		case isIdentStart(c):
			j := i
			for j < n && isIdentChar(s[j]) {
				j++
			}
			toks = append(toks, tok{s: strings.ToLower(s[i:j])})
			i = j
		case c == ':' && i+1 < n && s[i+1] == ':':
			toks = append(toks, tok{s: "::"})
			i += 2
		case c == ';':
			i++
		default:
			// operators: group runs of operator characters
			if strings.IndexByte("+-*/<>=~!@#%^&|`?", c) >= 0 {
				j := i
				for j < n && strings.IndexByte("+-*/<>=~!@#%^&|`?", s[j]) >= 0 {
					if j+1 < n && ((s[j] == '-' && s[j+1] == '-') || (s[j] == '/' && s[j+1] == '*')) {
						break
					}
					j++
				}
				if j == i {
					j = i + 1
				}
				toks = append(toks, tok{s: s[i:j]})
				i = j
			} else {
				toks = append(toks, tok{s: string(c)})
				i++
			}
		}
	}
	return toks, vals
}

// quoted reads a '...' string starting at the opening quote. backslash enables
// E” escape handling.
func quoted(s string, i int, backslash bool) (string, int) {
	var b strings.Builder
	j := i + 1
	for j < len(s) {
		c := s[j]
		if backslash && c == '\\' && j+1 < len(s) {
			b.WriteByte(s[j+1])
			j += 2
			continue
		}
		if c == '\'' {
			if j+1 < len(s) && s[j+1] == '\'' {
				b.WriteByte('\'')
				j += 2
				continue
			}
			return b.String(), j + 1
		}
		b.WriteByte(c)
		j++
	}
	return b.String(), j
}

const listTok = "?..."

// collapse folds "( ? , ? , ? )" into "( ?... )", "array [ ?, ? ]" into
// "array [ ?... ]", and repeated "(?...), (?...)" VALUES groups into one.
func collapse(toks []tok) []tok {
	out := make([]tok, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if !t.lit && (t.s == "(" || t.s == "[") {
			closer := ")"
			if t.s == "[" {
				closer = "]"
			}
			j := i + 1
			ok := false
			for j < len(toks) {
				if !toks[j].lit && toks[j].s != listTok {
					break
				}
				j++
				if j < len(toks) && toks[j].s == closer && !toks[j].lit {
					ok = true
					break
				}
				if j < len(toks) && toks[j].s == "," && !toks[j].lit {
					j++
					continue
				}
				break
			}
			if ok && j > i+1 {
				out = append(out, t, tok{s: listTok}, toks[j])
				i = j
				continue
			}
		}
		out = append(out, t)
	}
	// fold repeated VALUES groups: ( ?... ) , ( ?... ) -> ( ?... )
	res := make([]tok, 0, len(out))
	for i := 0; i < len(out); i++ {
		if i+3 < len(out) && out[i].s == "," && out[i+1].s == "(" && out[i+2].s == listTok && out[i+3].s == ")" &&
			len(res) >= 3 && res[len(res)-1].s == ")" && res[len(res)-2].s == listTok && res[len(res)-3].s == "(" {
			i += 3
			continue
		}
		res = append(res, out[i])
	}
	return res
}

func render(toks []tok) string {
	var b strings.Builder
	prev := ""
	for i, t := range toks {
		s := t.s
		if t.lit {
			s = "?"
		}
		if i > 0 {
			noSpace := s == "," || s == ")" || s == "]" || s == "." || s == "::" ||
				prev == "(" || prev == "[" || prev == "." || prev == "::" ||
				(s == "(" && isWordish(prev)) || (s == "[" && isWordish(prev))
			if !noSpace {
				b.WriteByte(' ')
			}
		}
		b.WriteString(s)
		prev = s
	}
	return b.String()
}

func isWordish(s string) bool {
	if s == "" {
		return false
	}
	r := rune(s[0])
	return unicode.IsLetter(r) || r == '_' || r == '"'
}

// Split cuts a multi-statement string at top-level semicolons, respecting
// quotes, dollar quotes and comments. Empty statements are dropped.
func Split(s string) []string {
	var out []string
	start := 0
	i := 0
	n := len(s)
	add := func(end int) {
		if st := strings.TrimSpace(s[start:end]); st != "" {
			out = append(out, st)
		}
	}
	for i < n {
		c := s[i]
		switch {
		case c == '-' && i+1 < n && s[i+1] == '-':
			for i < n && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && s[i+1] == '*':
			depth := 0
			for i < n {
				if i+1 < n && s[i] == '/' && s[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < n && s[i] == '*' && s[i+1] == '/' {
					depth--
					i += 2
					if depth == 0 {
						break
					}
				} else {
					i++
				}
			}
		case c == '\'':
			backslash := i > 0 && (s[i-1] == 'e' || s[i-1] == 'E')
			_, i = quoted(s, i, backslash)
		case c == '"':
			i++
			for i < n && s[i] != '"' {
				i++
			}
			i++
		case c == '$' && i+1 < n && !isDigit(s[i+1]):
			j := i + 1
			for j < n && isIdentChar(s[j]) && s[j] != '$' {
				j++
			}
			if j < n && s[j] == '$' {
				tag := s[i : j+1]
				if end := strings.Index(s[j+1:], tag); end >= 0 {
					i = j + 1 + end + len(tag)
					continue
				}
			}
			i++
		case c == ';':
			add(i)
			i++
			start = i
		default:
			i++
		}
	}
	if start < n {
		add(n)
	}
	return out
}
