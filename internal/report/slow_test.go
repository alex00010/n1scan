package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/event"
)

const slowFP = "select * from posts where title like ?"

func exec(fp string, d time.Duration) event.Query {
	return event.Query{Fingerprint: fp, SQL: "SELECT * FROM posts WHERE title LIKE $1", Duration: d}
}

// slowSummary: three fast executions, then two slow ones (250ms, 400ms).
func slowSummary() *Summary {
	s := NewSummary()
	s.SlowThreshold = 100 * time.Millisecond
	for i := 0; i < 3; i++ {
		s.AddExecution(exec(slowFP, 10*time.Millisecond), "", "", false)
	}
	s.AddExecution(exec(slowFP, 250*time.Millisecond), "GET /posts", "app.go:12", true)
	s.AddExecution(exec(slowFP, 400*time.Millisecond), "", "", true)
	s.AddExecution(exec("select * from authors", 50*time.Millisecond), "", "", false)
	return s
}

func TestSlowEntryCountsEveryExecution(t *testing.T) {
	s := NewSummary()
	if s.AddExecution(exec(slowFP, 10*time.Millisecond), "", "", false) {
		t.Fatal("a fast execution reported as the first slow one")
	}
	if !s.AddExecution(exec(slowFP, 250*time.Millisecond), "", "", true) {
		t.Fatal("first slow execution not reported as first")
	}
	if s.AddExecution(exec(slowFP, 300*time.Millisecond), "", "", true) {
		t.Fatal("second slow execution reported as first")
	}
	es := slowSummary().SlowEntries()
	if len(es) != 1 {
		t.Fatalf("%d slow entries, want 1 (the fast shape is not slow)", len(es))
	}
	e := es[0]
	if e.Executions != 5 || e.SlowExecutions != 2 || e.Max != 400*time.Millisecond || e.Total != 680*time.Millisecond {
		t.Fatalf("entry %+v", e)
	}
	if e.Avg() != 136*time.Millisecond {
		t.Fatalf("avg %v, want 136ms", e.Avg())
	}
	if e.Route != "GET /posts" || e.Source != "app.go:12" {
		t.Fatalf("route/source %q %q", e.Route, e.Source)
	}
	if q := slowSummary().Queries; q != 6 {
		t.Fatalf("queries %d, want 6", q)
	}
}

func TestSlowInDocument(t *testing.T) {
	s := slowSummary()
	s.AddFinding(nplus)
	s.SetSuggestion(slowFP, &event.Suggestion{DDL: "CREATE INDEX CONCURRENTLY ON public.posts (title);", Reason: "sequential scan"})
	d := Build(s, "test", "", true)
	var slow *Finding
	for i := range d.Findings {
		if d.Findings[i].Kind == event.KindSlow {
			slow = &d.Findings[i]
		}
	}
	if slow == nil {
		t.Fatal("no slow finding in the document")
	}
	if slow.ID != SlowID(slowFP) || slow.ID == FindingID(slowFP) {
		t.Fatalf("slow id %q must differ from the n+1 id of the same shape", slow.ID)
	}
	if slow.MaxMS != 400 || slow.AvgMS != 136 || slow.SlowExecutions != 2 || slow.Executions != 5 || slow.Suggestion == nil {
		t.Fatalf("slow finding %+v", slow)
	}
	if d.SlowThresholdMS != 100 {
		t.Fatalf("threshold %v", d.SlowThresholdMS)
	}
	if d.Count(event.KindNPlusOne) != 1 {
		t.Fatal("the n+1 count must not include slow findings")
	}
	var md bytes.Buffer
	WriteMarkdown(&md, d)
	for _, want := range []string{"Slow queries (an execution took 100.0ms or more)", "| 2 / 5 | 400.0ms | 136.0ms |", "CREATE INDEX CONCURRENTLY ON public.posts (title);", "| N+1 |"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md.String())
		}
	}
}

func TestSlowTextSummaryWithoutNPlusOne(t *testing.T) {
	var b bytes.Buffer
	NewText(&b, false).Summary(slowSummary())
	out := b.String()
	for _, want := range []string{"no N+1 patterns found", "slow queries (an execution took 100.0ms or more):", "SLOW  2 of 5 executions slow, max 400.0ms, avg 136.0ms, 680.0ms in all", "in GET /posts (app.go:12)"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
}

func TestSlowLivePrintedOncePerShape(t *testing.T) {
	var b bytes.Buffer
	tx := NewText(&b, false)
	f := event.Finding{Kind: event.KindSlow, Fingerprint: slowFP, FirstSQL: "SELECT 1", Count: 1, Total: 250 * time.Millisecond}
	tx.Finding(f)
	tx.Finding(f)
	if n := strings.Count(b.String(), "SLOW"); n != 1 {
		t.Fatalf("SLOW printed %d times:\n%s", n, b.String())
	}
	if !strings.Contains(b.String(), "250.0ms") {
		t.Fatalf("no duration:\n%s", b.String())
	}
}

func TestSlowDiffNeverWorse(t *testing.T) {
	base := Build(slowSummary(), "t", "x", true)
	head := Build(slowSummary(), "t", "x", true)
	df := Compare(base, head, CompareOptions{})
	for _, c := range df.Changes {
		if c.Kind == event.KindSlow && c.Status != StatusSame {
			t.Fatalf("unchanged slow query has status %s", c.Status)
		}
	}
	// a new slow shape fails only when slow is a failing kind
	head2 := Build(NewSummary(), "t", "x", true)
	head2.Queries = 1
	df = Compare(head2, base, CompareOptions{})
	if len(df.Failing("new", []string{event.KindNPlusOne})) != 0 {
		t.Fatal("a slow query failed the default gate")
	}
	if len(df.Failing("new", []string{event.KindSlow})) != 1 {
		t.Fatal("--fail-kinds slow did not fail on a new slow query")
	}
	var b bytes.Buffer
	df.WriteText(&b)
	if !strings.Contains(b.String(), "NEW    SLOW      max 400.0ms") {
		t.Fatalf("diff text:\n%s", b.String())
	}
}
