package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/event"
)

func summaryWith(fs ...event.Finding) *Summary {
	s := NewSummary()
	for i := 0; i < 60; i++ {
		s.AddQuery("select * from posts where author_id = ?", "")
	}
	s.AddQuery("select * from authors", "")
	for _, f := range fs {
		s.AddFinding(f)
	}
	return s
}

var nplus = event.Finding{Kind: event.KindNPlusOne, Fingerprint: "select * from posts where author_id = ?", FirstSQL: "SELECT * FROM posts WHERE author_id = $1", ParentSQL: "SELECT * FROM authors", Count: 50, Distinct: 50, Total: 12 * time.Millisecond, Final: true}

func TestFindingIDStable(t *testing.T) {
	a := FindingID("select * from t where id = ?")
	if a != FindingID("select * from t where id = ?") || len(a) != 12 {
		t.Fatalf("id %q", a)
	}
	if a == FindingID("select * from u where id = ?") {
		t.Fatal("different fingerprints share an id")
	}
}

func TestDocumentRoundTrip(t *testing.T) {
	d := Build(summaryWith(nplus), "test", "npm test", true)
	path := filepath.Join(t.TempDir(), "r.json")
	if err := d.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Schema != Schema || got.Queries != 61 || len(got.Findings) != 1 || got.Findings[0].ID != FindingID(nplus.Fingerprint) || !got.Redacted {
		t.Fatalf("round trip: %+v", got)
	}
	if got.Executions("select * from authors") != 1 || got.Executions("select 1") != 0 {
		t.Error("statement counts lost")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"schema":"other"}`), 0o644)
	if _, err := ReadFile(bad); err == nil {
		t.Error("wrong schema accepted")
	}
}

func TestCompare(t *testing.T) {
	base := Build(summaryWith(nplus), "t", "npm test", true)
	other := nplus
	other.Fingerprint = "select * from comments where post_id = ?"
	head := Build(summaryWith(nplus, other), "t", "npm test", true)
	df := Compare(base, head, CompareOptions{AllowGrowth: 20})
	c := df.Counts()
	if c[StatusNew] != 1 || c[StatusSame] != 1 || len(df.Problems) != 0 {
		t.Fatalf("counts %v problems %v", c, df.Problems)
	}
	if bad := df.Failing("new", []string{event.KindNPlusOne}); len(bad) != 1 || bad[0].Fingerprint != other.Fingerprint {
		t.Fatalf("failing %+v", bad)
	}
	if bad := df.Failing("new", []string{event.KindBatchable}); len(bad) != 0 {
		t.Fatal("kind filter ignored")
	}
	// reverse: the new finding is fixed, nothing fails
	back := Compare(head, base, CompareOptions{})
	if back.Counts()[StatusFixed] != 1 || len(back.Failing("new", []string{event.KindNPlusOne})) != 0 {
		t.Fatalf("fixed: %+v", back.Changes)
	}
	// grown burst is worse
	big := nplus
	big.Count = 200
	grown := Build(summaryWith(big), "t", "npm test", true)
	w := Compare(base, grown, CompareOptions{AllowGrowth: 20})
	if w.Counts()[StatusWorse] != 1 || len(w.Failing("new", []string{event.KindNPlusOne})) != 0 || len(w.Failing("worse", []string{event.KindNPlusOne})) != 1 {
		t.Fatalf("worse: %+v", w.Changes)
	}
}

func TestCompareRefusesEmptyAndDifferentCommand(t *testing.T) {
	base := Build(summaryWith(nplus), "t", "npm test", true)
	empty := Build(NewSummary(), "t", "npm test", true)
	if df := Compare(base, empty, CompareOptions{}); len(df.Problems) == 0 {
		t.Error("empty head run was trusted")
	}
	other := Build(summaryWith(), "t", "pytest", true)
	if df := Compare(base, other, CompareOptions{}); len(df.Problems) == 0 {
		t.Error("different commands compared")
	}
	if df := Compare(base, other, CompareOptions{AllowDifferentCommand: true}); len(df.Problems) != 0 {
		t.Errorf("allowed: %v", df.Problems)
	}
}

func TestMarkdown(t *testing.T) {
	var b bytes.Buffer
	WriteMarkdown(&b, Build(summaryWith(nplus), "t", "", true))
	out := b.String()
	for _, want := range []string{Marker, "1 N+1 query found", "| N+1 |", "author_id = ?", "<details>", "Runs after:"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q:\n%s", want, out)
		}
	}
	b.Reset()
	WriteMarkdown(&b, Build(NewSummary(), "t", "", true))
	if !strings.Contains(b.String(), "nothing measured") {
		t.Errorf("empty run: %s", b.String())
	}
	b.Reset()
	base := Build(summaryWith(), "t", "x", true)
	head := Build(summaryWith(nplus), "t", "x", true)
	Compare(base, head, CompareOptions{}).WriteMarkdown(&b, "new", []string{event.KindNPlusOne})
	if !strings.Contains(b.String(), "1 new problem") || !strings.Contains(b.String(), "| new | N+1 |") {
		t.Errorf("diff markdown:\n%s", b.String())
	}
}

func TestLineageText(t *testing.T) {
	if s := LineageText(&event.Lineage{Param: 1, Column: "id", Matched: 3, Of: 3, InOrder: true}); s != `parent proven: 3/3 values of $1 came from its column "id", in row order` {
		t.Error(s)
	}
	if s := LineageText(&event.Lineage{Param: 2, Column: "column 1", Matched: 4, Of: 5}); s != "parent proven: 4/5 values of $2 came from its 1st column" {
		t.Error(s)
	}
	if ordinal("12") != "12th" || ordinal("2") != "2nd" || ordinal("23") != "23rd" {
		t.Error("ordinal")
	}
}

func TestDiffMarkdownShowsBudgets(t *testing.T) {
	base := Build(summaryWith(nplus), "t", "x", true)
	head := Build(summaryWith(nplus), "t", "x", true)
	head.Budgets = []BudgetResult{{Budget: "whole run", Index: 1, Metric: "max_queries", Limit: 10, Actual: 61}}
	var b bytes.Buffer
	Compare(base, head, CompareOptions{}).WriteMarkdown(&b, "new", []string{event.KindNPlusOne})
	out := b.String()
	if !strings.Contains(out, "Query budget exceeded") || strings.Index(out, "Query budget exceeded") > strings.Index(out, "<sub>") {
		t.Fatalf("budgets missing or after the footer:\n%s", out)
	}
}
