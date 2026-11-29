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
)

// Entry aggregates every burst of one fingerprint.
type Entry struct {
	Kind        string            `json:"kind"`
	Fingerprint string            `json:"fingerprint"`
	Example     string            `json:"example_sql"`
	Parent      string            `json:"parent_sql,omitempty"`
	Params      []string          `json:"example_params,omitempty"`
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
	Queries int64
	Conns   int64
	Started time.Time
}

// NewSummary returns an empty summary.
func NewSummary() *Summary {
	return &Summary{entries: map[string]*Entry{}, Started: time.Now()}
}

// AddQuery counts a query.
func (s *Summary) AddQuery() { s.mu.Lock(); s.Queries++; s.mu.Unlock() }

// AddConn counts a connection.
func (s *Summary) AddConn() { s.mu.Lock(); s.Conns++; s.mu.Unlock() }

// AddFinding merges a final finding.
func (s *Summary) AddFinding(f event.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[f.Fingerprint]
	if e == nil {
		e = &Entry{Kind: f.Kind, Fingerprint: f.Fingerprint, Example: f.FirstSQL, Params: f.FirstParams, Parent: f.ParentSQL}
		s.entries[f.Fingerprint] = e
		s.order = append(s.order, f.Fingerprint)
	}
	if f.Kind == event.KindNPlusOne {
		e.Kind = f.Kind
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
	label := "N+1"
	code := "1;31"
	if f.Kind == event.KindDuplicate {
		label, code = "DUPLICATE", "1;33"
	}
	fmt.Fprintf(t.w, "%s %s conn %d: same query %d+ times in %s\n    %s\n", t.c(code, label), time.Now().Format("15:04:05"), f.ConnID, f.Count, Dur(f.Span), Short(f.FirstSQL, 200))
	if f.ParentSQL != "" {
		fmt.Fprintf(t.w, "    %s %s\n", t.c("2", "after:"), Short(f.ParentSQL, 200))
	}
	if len(f.FirstParams) > 0 {
		fmt.Fprintf(t.w, "    params: %s … %s\n", strings.Join(f.FirstParams, ", "), strings.Join(f.LastParams, ", "))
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

// Summary prints the final report.
func (t *Text) Summary(s *Summary) {
	t.mu.Lock()
	defer t.mu.Unlock()
	es := s.Entries()
	fmt.Fprintf(t.w, "\n%s %d queries on %d connections in %s\n", t.c("1", "n1scan summary:"), s.Queries, s.Conns, Dur(time.Since(s.Started)))
	if len(es) == 0 {
		fmt.Fprintln(t.w, t.c("32", "  no N+1 patterns found"))
		return
	}
	for i, e := range es {
		label, code := "N+1", "1;31"
		if e.Kind == event.KindDuplicate {
			label, code = "DUPLICATE", "1;33"
		}
		fmt.Fprintf(t.w, "\n  %d. %s  %d executions in %d burst(s), largest %d, %s spent\n     %s\n", i+1, t.c(code, label), e.Executions, e.Bursts, e.MaxBurst, Dur(e.Total), Short(e.Fingerprint, 300))
		if e.Parent != "" {
			fmt.Fprintf(t.w, "     %s %s\n", t.c("2", "after:"), Short(e.Parent, 300))
		}
		if e.Suggestion != nil && e.Suggestion.DDL != "" {
			fmt.Fprintf(t.w, "     %s %s\n", t.c("1;32", "index:"), e.Suggestion.DDL)
		}
	}
	fmt.Fprintln(t.w)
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
