package explain

import (
	"strings"
	"testing"
)

// Output of EXPLAIN on CockroachDB v26.4 for a count over 200,000 posts.
const crdbPlan = `distribution: local
vectorized: true

• group (scalar)
│ estimated row count: 1
│
└── • filter
    │ estimated row count: 100
    │ filter: author_id = 0
    │
    └── • scan
          estimated row count: 200,000 (100% of the table; stats collected 2 minutes ago)
          table: posts@posts_pkey
          spans: FULL SCAN

index recommendations: 1
1. type: index creation
   SQL command: CREATE INDEX ON n1demo.public.posts (author_id) STORING (title);`

func TestCRDBSuggestion(t *testing.T) {
	s := CRDBSuggestion(strings.Split(crdbPlan, "\n"), 1000)
	if s == nil {
		t.Fatal("no suggestion")
	}
	if s.DDL != "CREATE INDEX ON n1demo.public.posts (author_id) STORING (title);" || s.Table != "n1demo.public.posts" || s.EstRows != 200000 {
		t.Fatalf("%+v", s)
	}
	if len(s.Columns) != 1 || s.Columns[0] != "author_id" {
		t.Fatalf("columns %v", s.Columns)
	}
	if s := CRDBSuggestion(strings.Split(crdbPlan, "\n"), 500000); s == nil || s.EstRows != 200000 {
		t.Fatal("a count under --min-rows is left for the caller to check")
	}
	if CRDBSuggestion([]string{"• scan", "  estimated row count: 10 (100% of the table)"}, 1) != nil {
		t.Fatal("suggestion without a recommendation")
	}
}

func TestSampleValue(t *testing.T) {
	for typ, want := range map[string]string{
		"bigint":      "0::bigint",
		"text":        "''::text",
		"uuid":        "'00000000-0000-0000-0000-000000000000'::uuid",
		"bigint[]":    "'{}'::bigint[]",
		"timestamptz": "'2000-01-01'::timestamptz",
		"bool":        "false",
	} {
		if got := sampleValue(typ); got != want {
			t.Errorf("sampleValue(%q) = %q, want %q", typ, got, want)
		}
	}
}

// YugabyteDB pushes filters to storage and names them "Storage Filter".
func TestYugabyteStorageFilter(t *testing.T) {
	plan := `[{"Plan": {"Node Type": "Aggregate", "Plans": [{"Node Type": "Seq Scan", "Relation Name": "posts", "Schema": "public", "Alias": "posts", "Plan Rows": 100, "Storage Filter": "(posts.author_id = $1)"}]}}]`
	scans, err := SeqScans([]byte(plan))
	if err != nil || len(scans) != 1 || scans[0].Filter != "(posts.author_id = $1)" {
		t.Fatalf("%+v %v", scans, err)
	}
}

// Right after loading data CockroachDB has no statistics: the plan says
// "missing stats" and the row count is left for the caller to count.
func TestCRDBSuggestionMissingStats(t *testing.T) {
	plan := strings.Replace(crdbPlan, "200,000 (100% of the table; stats collected 2 minutes ago)", "1,000 (missing stats)", 1)
	s := CRDBSuggestion(strings.Split(plan, "\n"), 1000)
	if s == nil || s.EstRows != 0 || s.Table != "n1demo.public.posts" {
		t.Fatalf("%+v", s)
	}
	for name, ok := range map[string]bool{"n1demo.public.posts": true, `"my db".public.posts`: true, "posts; drop table x": false} {
		if crdbTable.MatchString(name) != ok {
			t.Errorf("crdbTable(%q) = %v", name, !ok)
		}
	}
}
