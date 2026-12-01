// Package report keeps the running summary and renders findings as JSON
// lines or plain text.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/hints"
)

// Entry aggregates every burst of one fingerprint.
type Entry struct {
	Kind        string            `json:"kind"`
	Fingerprint string            `json:"fingerprint"`
	Example     string            `json:"example_sql"`
	Parent      string            `json:"parent_sql,omitempty"`
	Lineage     *event.Lineage    `json:"lineage,omitempty"`
	Route       string            `json:"route,omitempty"`
	Source      string            `json:"source,omitempty"`
	Fix         *hints.Hint       `json:"fix,omitempty"`
	Params      []string          `json:"example_params,omitempty"`
	Distinct    int               `json:"distinct_values"`
	Bursts      int               `json:"bursts"`
	Executions  int               `json:"executions"`
	MaxBurst    int               `json:"max_burst"`
	Total       time.Duration     `json:"total_ns"`
	Suggestion  *event.Suggestion `json:"suggestion,omitempty"`
}

// Summary is safe for concurrent use.
type Summary struct {
	mu      sync.Mutex
	entries map[string]*Entry
	order   []string
	shapes  map[string]int // executions per fingerprint (capped)
	routes  map[string]int // statements per route tag (capped)
	Queries int64
	Conns   int64
	Started time.Time
	// EmptyHint replaces the "nothing measured" line when no query was seen
	EmptyHint string
	// Span, when set, is the time the queries covered (log time for n1scan
	// logs) and replaces the wall-clock time in the text summary
	Span time.Duration
}

// NewSummary returns an empty summary.
func NewSummary() *Summary {
	return &Summary{entries: map[string]*Entry{}, shapes: map[string]int{}, routes: map[string]int{}, Started: time.Now()}
}

const maxShapes = 20000

// AddQuery counts a query, its fingerprint and, when tagged, its route.
func (s *Summary) AddQuery(fp, route string) {
	s.mu.Lock()
	s.Queries++
	if _, ok := s.shapes[fp]; ok || len(s.shapes) < maxShapes {
		s.shapes[fp]++
	}
	if route != "" {
		if _, ok := s.routes[route]; ok || len(s.routes) < maxShapes {
			s.routes[route]++
		}
	}
	s.mu.Unlock()
}

// Routes returns statements per route, most first.
func (s *Summary) Routes() []RouteCount {
	s.mu.Lock()
	out := make([]RouteCount, 0, len(s.routes))
	for r, n := range s.routes {
		out = append(out, RouteCount{Route: r, Queries: n})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Queries != out[j].Queries {
			return out[i].Queries > out[j].Queries
		}
		return out[i].Route < out[j].Route
	})
	return out
}

// Shapes returns executions per fingerprint, most executed first.
func (s *Summary) Shapes() []Statement {
	s.mu.Lock()
	out := make([]Statement, 0, len(s.shapes))
	for fp, n := range s.shapes {
		out = append(out, Statement{Fingerprint: fp, Executions: n})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Executions != out[j].Executions {
			return out[i].Executions > out[j].Executions
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

// AddConn counts a connection.
func (s *Summary) AddConn() { s.mu.Lock(); s.Conns++; s.mu.Unlock() }

// AddFinding merges a final finding.
func (s *Summary) AddFinding(f event.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[f.Fingerprint]
	if e == nil {
		e = &Entry{Kind: f.Kind, Fingerprint: f.Fingerprint, Example: f.FirstSQL, Params: f.FirstParams, Parent: f.ParentSQL, Lineage: f.Lineage, Route: f.Route, Source: f.Source}
		s.entries[f.Fingerprint] = e
		s.order = append(s.order, f.Fingerprint)
	}
	if f.Kind != event.KindDuplicate {
		e.Kind = f.Kind
	}
	if f.Lineage != nil && (e.Lineage == nil || f.Lineage.Matched > e.Lineage.Matched) {
		e.Lineage, e.Parent = f.Lineage, f.ParentSQL
	}
	e.Fix = fixFor(e)
	if f.Distinct > e.Distinct {
		e.Distinct = f.Distinct
	}
	e.Bursts++
	e.Executions += f.Count
	if f.Count > e.MaxBurst {
		e.MaxBurst = f.Count
	}
	e.Total += f.Total
	if f.Suggestion != nil {
		e.Suggestion = f.Suggestion
	}
}

// SetSuggestion attaches a suggestion to an existing entry.
func (s *Summary) SetSuggestion(fp string, sg *event.Suggestion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.entries[fp]; e != nil && sg != nil {
		e.Suggestion = sg
	}
}

// Entries returns the entries, worst (most executions) first.
func (s *Summary) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.order))
	for _, fp := range s.order {
		out = append(out, *s.entries[fp])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Executions > out[j].Executions })
	return out
}

// NPlusOneCount returns how many fingerprints were flagged as N+1.
func (s *Summary) NPlusOneCount() int {
	n := 0
	for _, e := range s.Entries() {
		if e.Kind == event.KindNPlusOne {
			n++
		}
	}
	return n
}

// JSON writes newline-delimited JSON events.
type JSON struct {
	mu      sync.Mutex
	w       io.Writer
	Queries bool
}

// NewJSON returns a JSON writer.
func NewJSON(w io.Writer, queries bool) *JSON { return &JSON{w: w, Queries: queries} }

func (j *JSON) write(typ string, v any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	b, err := json.Marshal(struct {
		Type string `json:"type"`
		Data any    `json:"data"`
	}{typ, v})
	if err != nil {
		return
	}
	j.w.Write(append(b, '\n'))
}

// Query writes a query event when enabled.
func (j *JSON) Query(q event.Query) {
	if j.Queries {
		j.write("query", q)
	}
}

// Finding writes a finding event.
func (j *JSON) Finding(f event.Finding) { j.write("finding", f) }

// Suggestion writes an index suggestion event.
func (j *JSON) Suggestion(fp string, s *event.Suggestion) {
	j.write("suggestion", map[string]any{"fingerprint": fp, "suggestion": s})
}

// Summary writes the summary event.
func (j *JSON) Summary(s *Summary) {
	j.write("summary", map[string]any{
		"queries":     s.Queries,
		"connections": s.Conns,
		"entries":     s.Entries(),
		"n_plus_one":  s.NPlusOneCount(),
		"elapsed_ns":  time.Since(s.Started),
	})
}

// Text writes human-readable lines (used when stdout is not a terminal or with --log).
type Text struct {
	mu    sync.Mutex
	w     io.Writer
	Color bool
}

// NewText returns a text writer.
func NewText(w io.Writer, color bool) *Text { return &Text{w: w, Color: color} }

func (t *Text) c(code, s string) string {
	if !t.Color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Finding prints a finding when a burst is first reported and when a
// suggestion arrives. Final updates are left to the summary.
func (t *Text) Finding(f event.Finding) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.Final {
		return
	}
	label, code := Label(f.Kind)
	fmt.Fprintf(t.w, "%s %s conn %d: same query %d+ times in %s\n    %s\n", t.c(code, label), f.First.Format("15:04:05"), f.ConnID, f.Count, Dur(f.Span), Short(f.FirstSQL, 200))
	if f.ParentSQL != "" {
		fmt.Fprintf(t.w, "    %s %s\n", t.c("2", "after:"), Short(f.ParentSQL, 200))
	}
	if f.Lineage != nil {
		fmt.Fprintf(t.w, "    %s\n", t.c("2", LineageText(f.Lineage)))
	}
	if w := Where(f.Route, f.Source); w != "" {
		fmt.Fprintf(t.w, "    %s %s\n", t.c("2", "in"), w)
	}
	if len(f.FirstParams) > 0 {
		fmt.Fprintf(t.w, "    params: %s … %s\n", strings.Join(f.FirstParams, ", "), strings.Join(f.LastParams, ", "))
	} else if f.Distinct > 1 {
		fmt.Fprintf(t.w, "    %s\n", t.c("2", fmt.Sprintf("values: %d distinct so far (hidden; --show-values prints them)", f.Distinct)))
	}
}

// Suggestion prints the EXPLAIN result for a fingerprint.
func (t *Text) Suggestion(fp string, s *event.Suggestion) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.PlanError != "" {
		fmt.Fprintf(t.w, "    %s\n", t.c("2", "explain: "+s.PlanError))
	} else if s.DDL != "" {
		fmt.Fprintf(t.w, "    %s %s\n    %s\n", t.c("1;32", "index:"), s.DDL, t.c("2", s.Reason))
	} else if s.Reason != "" {
		fmt.Fprintf(t.w, "    %s\n", t.c("2", s.Reason))
	}
}

func (s *Summary) elapsed() time.Duration {
	if s.Span > 0 {
		return s.Span
	}
	return time.Since(s.Started)
}

// Summary prints the final report.
func (t *Text) Summary(s *Summary) {
	t.mu.Lock()
	defer t.mu.Unlock()
	es := s.Entries()
	fmt.Fprintf(t.w, "\n%s %s on %s in %s\n", t.c("1", "n1scan summary:"), plural(int(s.Queries), "query", "queries"), plural(int(s.Conns), "connection", "connections"), Dur(s.elapsed()))
	if s.Queries == 0 {
		msg := "no queries went through the proxy: nothing was measured"
		if s.EmptyHint != "" {
			msg = s.EmptyHint
		}
		fmt.Fprintln(t.w, t.c("1;33", "  "+msg))
		return
	}
	if len(es) == 0 {
		fmt.Fprintln(t.w, t.c("32", "  no N+1 patterns found"))
		return
	}
	for i, e := range es {
		label, code := Label(e.Kind)
		spent := ""
		if e.Total > 0 { // a log without durations (log_statement = 'all') has none
			spent = ", " + Dur(e.Total) + " spent"
		}
		fmt.Fprintf(t.w, "\n  %d. %s  %d executions in %d burst(s), largest %d%s\n     %s\n", i+1, t.c(code, label), e.Executions, e.Bursts, e.MaxBurst, spent, Short(e.Fingerprint, 300))
		if e.Parent != "" {
			fmt.Fprintf(t.w, "     %s %s\n", t.c("2", "after:"), Short(e.Parent, 300))
		}
		if e.Lineage != nil {
			fmt.Fprintf(t.w, "     %s\n", t.c("2", LineageText(e.Lineage)))
		}
		if w := Where(e.Route, e.Source); w != "" {
			fmt.Fprintf(t.w, "     %s %s\n", t.c("2", "in"), w)
		}
		if e.Fix != nil {
			fmt.Fprintf(t.w, "     %s %s\n", t.c("1;36", FixLabel(e.Fix)+":"), e.Fix.Fix)
		}
		if e.Suggestion != nil && e.Suggestion.DDL != "" {
			fmt.Fprintf(t.w, "     %s %s\n", t.c("1;32", "index:"), e.Suggestion.DDL)
		}
	}
	fmt.Fprintln(t.w)
}

// fixFor picks the fix for an aggregated finding.
func fixFor(e *Entry) *hints.Hint {
	var h hints.Hint
	switch e.Kind {
	case event.KindNPlusOne:
		h = hints.For(e.Example, e.Parent)
	case event.KindBatchable:
		h = hints.Batch(e.Example)
	default:
		return nil
	}
	return &h
}

// FixLabel is "fix" or "fix (looks like Prisma)".
func FixLabel(h *hints.Hint) string {
	if h.ORM == "" {
		return "fix"
	}
	return "fix (looks like " + h.ORM + ")"
}

// Where joins a route and a source location for display.
func Where(route, source string) string {
	switch {
	case route != "" && source != "":
		return route + " (" + source + ")"
	case route != "":
		return route
	}
	return source
}

// LineageText explains the lineage evidence in one line.
func LineageText(l *event.Lineage) string {
	order := ""
	if l.InOrder {
		order = ", in row order"
	}
	col := fmt.Sprintf("its column %q", l.Column)
	if strings.HasPrefix(l.Column, "column ") {
		// the client never asked for column names (cached prepared statement)
		col = "its " + ordinal(l.Column[len("column "):]) + " column"
	}
	return fmt.Sprintf("parent proven: %d/%d values of $%d came from %s%s", l.Matched, l.Of, l.Param, col, order)
}

func ordinal(n string) string {
	switch {
	case strings.HasSuffix(n, "11"), strings.HasSuffix(n, "12"), strings.HasSuffix(n, "13"):
		return n + "th"
	case strings.HasSuffix(n, "1"):
		return n + "st"
	case strings.HasSuffix(n, "2"):
		return n + "nd"
	case strings.HasSuffix(n, "3"):
		return n + "rd"
	}
	return n + "th"
}

// Label returns the display name and ANSI colour of a finding kind.
func Label(kind string) (string, string) {
	switch kind {
	case event.KindDuplicate:
		return "DUPLICATE", "1;33"
	case event.KindBatchable:
		return "BATCHABLE", "1;35"
	case event.KindParallel:
		return "PARALLEL", "1;36"
	case event.KindPagination:
		return "PAGINATION", "1;36"
	}
	return "N+1", "1;31"
}

// Dur formats a duration compactly.
func Dur(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case d < time.Second:
		return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000)
	default:
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
}

// Short collapses whitespace and truncates.
func Short(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > n {
		r := []rune(s)
		return string(r[:n-1]) + "…"
	}
	return s
}
