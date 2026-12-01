package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/alex00010/n1scan/internal/event"
)

func TestHTMLReport(t *testing.T) {
	s := slowSummary()
	evil := nplus
	evil.FirstSQL = "SELECT '</pre><script>alert(1)</script>' FROM posts WHERE author_id = $1"
	s.AddFinding(evil)
	s.SetSuggestion(slowFP, &event.Suggestion{DDL: "CREATE INDEX CONCURRENTLY ON public.posts (title);", Reason: "sequential scan"})
	d := Build(s, "test", "npm test", true)
	d.Budgets = []BudgetResult{{Budget: "whole run", Metric: "max_n1", Limit: 0, Actual: 1}}
	var b bytes.Buffer
	if err := WriteHTML(&b, d); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "<script>") {
		t.Fatal("SQL text reached the page unescaped")
	}
	for _, want := range []string{"<!doctype html>", "N+1 queries", "Slow queries", "Query budgets", "exceeded", "CREATE INDEX CONCURRENTLY ON public.posts (title);", "2 / 5", "Runs after", "npm test", "values redacted"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "http://") || strings.Contains(out, "<link") || strings.Contains(out, "<script") {
		t.Error("the page must not load anything")
	}
	b.Reset()
	if err := WriteHTML(&b, Build(NewSummary(), "test", "", true)); err != nil || !strings.Contains(b.String(), "nothing was measured") {
		t.Fatalf("empty run: %v", err)
	}
}
