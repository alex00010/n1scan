// Package hints turns an N+1 finding into an ORM-specific fix. Each ORM is
// one YAML file in rules/ (embedded in the binary): regexps that recognise the
// SQL the ORM writes, and a fix template. Adding an ORM is a one-file
// contribution plus a test case with real SQL from that ORM.
package hints

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"github.com/alex00010/n1scan/internal/fingerprint"
	"gopkg.in/yaml.v3"
)

//go:embed rules/*.yaml
var rulesFS embed.FS

// Pack is one ORM's rules.
type Pack struct {
	ID         string   `yaml:"id"`
	Name       string   `yaml:"name"`
	Maintainer string   `yaml:"maintainer"`
	Docs       string   `yaml:"docs"`
	Detect     []string `yaml:"detect"`
	// Tags are regexps on the key=value pairs of the statement's
	// sqlcommenter / query-log comment; a match names the ORM before any
	// SQL pattern is tried.
	Tags []string `yaml:"tags"`
	// Reject are regexps on the SQL that rule this ORM out even when a
	// detect pattern matches (SQL it never writes).
	Reject   []string `yaml:"reject"`
	Fix      string   `yaml:"fix"`
	Verified string   `yaml:"verified"`

	res, tagRes, rejectRes []*regexp.Regexp
	tpl                    *template.Template
}

// Hint is the fix suggested for one finding.
type Hint struct {
	ORM  string `json:"orm,omitempty"` // empty when no ORM was recognised
	Fix  string `json:"fix"`
	Docs string `json:"docs,omitempty"`
}

var packs []*Pack

func init() {
	var err error
	packs, err = load(rulesFS)
	if err != nil {
		panic(err) // a broken embedded rule is a build-time mistake; tests catch it
	}
}

func load(fsys fs.FS) ([]*Pack, error) {
	names, err := fs.Glob(fsys, "rules/*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []*Pack
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		var p Pack
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if p.ID == "" || p.Name == "" || len(p.Detect) == 0 || p.Fix == "" {
			return nil, fmt.Errorf("%s: id, name, detect and fix are required", n)
		}
		for _, set := range []struct {
			src []string
			dst *[]*regexp.Regexp
		}{{p.Detect, &p.res}, {p.Tags, &p.tagRes}, {p.Reject, &p.rejectRes}} {
			for _, d := range set.src {
				re, err := regexp.Compile(d)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", n, err)
				}
				*set.dst = append(*set.dst, re)
			}
		}
		p.tpl, err = template.New(p.ID).Option("missingkey=error").Parse(strings.TrimSpace(p.Fix))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, &p)
	}
	return out, nil
}

// Packs returns the loaded ORM packs, sorted by id.
func Packs() []*Pack { return packs }

var (
	fromRe = regexp.MustCompile(`(?i)\bfrom\s+(?:"?\w+"?\.)?"?(\w+)"?`)
	// "posts"."author_id" = $1, posts.author_id = ?, author_id = $1, or reversed
	fkRe    = regexp.MustCompile(`(?i)\bwhere\s+(?:"?\w+"?\.){0,2}"?(\w+)"?\s*=\s*(?:\$\d+|\?)`)
	fkRevRe = regexp.MustCompile(`(?i)\bwhere\s+(?:\$\d+|\?)(?:::\w+)?\s*=\s*(?:"?\w+"?\.){0,2}"?(\w+)"?`)
)

// Fields used by the fix templates.
type Fields struct {
	Child, Parent, FK string
}

func fields(child, parent string) Fields {
	f := Fields{Child: "<relation>", Parent: "<parent>", FK: "<foreign key>"}
	if m := fromRe.FindStringSubmatch(child); m != nil {
		f.Child = m[1]
	}
	if m := fromRe.FindStringSubmatch(parent); m != nil {
		f.Parent = m[1]
	}
	if m := fkRe.FindStringSubmatch(child); m != nil {
		f.FK = m[1]
	} else if m := fkRevRe.FindStringSubmatch(child); m != nil {
		f.FK = m[1]
	}
	return f
}

// For returns a fix for an N+1 whose repeated query is child (original or
// redacted text) and whose parent is parent (may be empty). It names the ORM
// when one of the packs recognises the SQL, and otherwise gives the batched
// SQL form.
//
// The statement's comment tags are the strongest signal: a pack whose tags
// match wins, and a framework tag that no pack knows means no ORM is named
// at all. Otherwise the SQL patterns decide, and a pack whose reject
// patterns match is skipped: no ORM-specific fix is better than a wrong one.
func For(child, parent string) Hint {
	f := fields(child, parent)
	text := strings.TrimSpace(child)
	if p, decided := packForTags(fingerprint.Tags(text)); p != nil {
		if h, ok := p.hint(f); ok {
			return h
		}
	} else if !decided {
		for _, p := range packs {
			if p.matchesSQL(text) {
				if h, ok := p.hint(f); ok {
					return h
				}
			}
		}
	}
	return Hint{Fix: fmt.Sprintf("fetch all rows at once: one query on %s with WHERE %s = ANY($1) and the list of ids from the %s query, or a JOIN", f.Child, f.FK, f.Parent)}
}

// Batch returns the fix for a write repeated once per row.
func Batch(child string) Hint {
	f := fields(child, "")
	return Hint{Fix: fmt.Sprintf("write all rows in one statement: a multi-row INSERT ... VALUES (...), (...), INSERT ... SELECT FROM unnest($1, $2), or COPY; for UPDATE/DELETE, one statement with WHERE %s = ANY($1)", f.FK)}
}

// packForTags returns the pack that a statement's comment tags name. decided
// is true when the tags settle the question, with or without a pack: a
// framework tag that no pack knows (framework='laravel', 'express') means
// the SQL patterns of other ORMs must not be tried.
func packForTags(tags map[string]string) (p *Pack, decided bool) {
	if len(tags) == 0 {
		return nil, false
	}
	pairs := make([]string, 0, len(tags))
	for k, v := range tags {
		pairs = append(pairs, k+"="+v)
	}
	sort.Strings(pairs)
	fw, hasFW := tags["framework"]
	for _, p := range packs {
		for _, re := range p.tagRes {
			for _, kv := range pairs {
				if hasFW && !strings.HasPrefix(kv, "framework=") {
					continue // the framework tag alone decides
				}
				if re.MatchString(kv) {
					return p, true
				}
			}
		}
	}
	return nil, hasFW && fw != ""
}

func (p *Pack) matchesSQL(text string) bool {
	for _, re := range p.rejectRes {
		if re.MatchString(text) {
			return false
		}
	}
	for _, re := range p.res {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

func (p *Pack) hint(f Fields) (Hint, bool) {
	var b strings.Builder
	if err := p.tpl.Execute(&b, f); err != nil {
		return Hint{}, false
	}
	return Hint{ORM: p.Name, Fix: strings.Join(strings.Fields(b.String()), " "), Docs: p.Docs}, true
}
