// Package fingerprint turns SQL text into a stable "shape": literals and
// placeholders become ?, IN/VALUES lists collapse, comments and whitespace go
// away and keywords are lower-cased. Two executions of the same code path get
// the same fingerprint even when their values differ.
package fingerprint

import (
	"regexp"
	"strings"
	"unicode"
)

// Version identifies the fingerprint format. Baselines and reports record it;
// any change that alters fingerprints of existing statements must bump it.
const Version = 1

// Result of fingerprinting a statement.
type Result struct {
	Fingerprint string
	Values      []string // inline literal values, in order
	Redacted    string   // the input with literal values replaced, as Redact
}

type tok struct {
	s   string
	lit bool // literal or placeholder, rendered as ?
	// for literals that carry a value (not $n placeholders): the byte span in
	// the input, used by Redact
	secret     bool
	start, end int
}

// Of fingerprints sql.
// It lexes once and also returns the redacted text.
func Of(sql string) Result {
	toks, vals := lex(sql)
	red := redactToks(sql, toks)
	toks = collapse(toks)
	return Result{Fingerprint: render(toks), Values: vals, Redacted: red}
}

// Redact returns sql with every literal value (strings, numbers, dollar-quoted
// bodies, bit/hex strings) replaced by "?". Placeholders ($1), identifiers,
// keywords, comments and whitespace are kept, so the text still reads like
// the original statement. An unterminated quote hides the rest of the text.
func Redact(sql string) string {
	toks, _ := lex(sql)
	return redactToks(sql, toks)
}

func redactToks(sql string, toks []tok) string {
	var b strings.Builder
	last := 0
	for _, t := range toks {
		if !t.secret || t.end <= t.start || t.start < last {
			continue
		}
		b.WriteString(sql[last:t.start])
		b.WriteByte('?')
		last = t.end
	}
	if last == 0 {
		return sql
	}
	b.WriteString(sql[last:])
	return b.String()
}

var quotedInMessage = regexp.MustCompile(`"[^"]*"|'[^']*'|\([^()]*\)=\([^()]*\)`)

// RedactMessage hides quoted parts of a server error message, where
// PostgreSQL echoes input values (invalid input syntax for type integer:
// "abc"; Key (email)=(a@b.c) already exists).
func RedactMessage(msg string) string {
	return quotedInMessage.ReplaceAllString(msg, `"?"`)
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
			toks = append(toks, tok{lit: true, secret: true, start: i, end: j})
			i = j
		case (c == 'e' || c == 'E') && i+1 < n && s[i+1] == '\'':
			v, j := quoted(s, i+1, true)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true, secret: true, start: i, end: j})
			i = j
		case (c == 'b' || c == 'B' || c == 'x' || c == 'X' || c == 'n' || c == 'N') && i+1 < n && s[i+1] == '\'':
			v, j := quoted(s, i+1, false)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true, secret: true, start: i, end: j})
			i = j
		case (c == 'u' || c == 'U') && i+2 < n && s[i+1] == '&' && s[i+2] == '\'':
			v, j := quoted(s, i+2, false)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true, secret: true, start: i, end: j})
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
			toks = foldMinus(toks)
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
					toks = append(toks, tok{lit: true, secret: true, start: i, end: j + 1 + end + len(tag)})
					i = j + 1 + end + len(tag)
					continue
				}
				// unterminated dollar quote: the rest is the string body
				vals = append(vals, s[j+1:])
				toks = append(toks, tok{lit: true, secret: true, start: i, end: n})
				i = n
				continue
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
			v := s[i:j]
			if len(toks) > 0 && toks[len(toks)-1].s == "-" && unaryContext(toks[:len(toks)-1]) {
				v = "-" + v
			}
			toks = foldMinus(toks)
			vals = append(vals, v)
			toks = append(toks, tok{lit: true, secret: true, start: i, end: j})
			i = j
		case isIdentStart(c):
			j := i
			for j < n && isIdentChar(s[j]) {
				j++
			}
			w := strings.ToLower(s[i:j])
			if (w == "true" || w == "false") && len(toks) > 0 && boolContext[toks[len(toks)-1].s] && !toks[len(toks)-1].lit {
				vals = append(vals, w)
				toks = append(toks, tok{lit: true})
			} else {
				toks = append(toks, tok{s: w})
			}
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

// unaryContext reports whether a "-" following toks is a sign, not a
// subtraction: after an operator, an opening bracket, a comma or a keyword
// that cannot end an operand.
func unaryContext(toks []tok) bool {
	if len(toks) == 0 {
		return true
	}
	p := toks[len(toks)-1]
	if p.lit {
		return false
	}
	switch p.s {
	case "(", "[", ",", "select", "where", "and", "or", "not", "then", "else", "when",
		"values", "in", "by", "limit", "offset", "between", "return", "is", "set":
		return true
	case ")", "]":
		return false
	}
	return strings.IndexByte("+-*/<>=~!@#%^&|`?", p.s[0]) >= 0
}

// foldMinus removes a sign token in front of a number or placeholder so that
// "x = -1" and "x = 5" share a shape. The sign itself is kept in the value by
// the caller for numbers.
func foldMinus(toks []tok) []tok {
	n := len(toks)
	if n == 0 || toks[n-1].s != "-" || toks[n-1].lit || !unaryContext(toks[:n-1]) {
		return toks
	}
	return toks[:n-1]
}

// boolContext lists the tokens after which true/false are values.
var boolContext = map[string]bool{"=": true, "<>": true, "!=": true, ",": true, "(": true}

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
				(s == "(" && isWordish(prev) && !keywordBeforeParen[prev]) || (s == "[" && isWordish(prev))
			if !noSpace {
				b.WriteByte(' ')
			}
		}
		b.WriteString(s)
		prev = s
	}
	return b.String()
}

// keywordBeforeParen lists keywords that keep a space before "(" so that
// "from (select" does not render like a function call "from(select".
var keywordBeforeParen = map[string]bool{
	"from": true, "in": true, "values": true, "join": true, "on": true, "and": true,
	"or": true, "not": true, "exists": true, "where": true, "select": true, "as": true,
	"using": true, "union": true, "all": true, "intersect": true, "except": true,
	"lateral": true, "then": true, "else": true, "when": true, "case": true, "set": true,
	"returning": true, "by": true, "with": true,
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
