package explain

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestFilterColumns(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		ok   bool
	}{
		{"(posts.author_id = $1)", []string{"author_id"}, true},
		{`("Post"."authorId" = $1)`, []string{`"authorId"`}, true},
		{`(("Post"."authorId" > 5) AND (("Post".title)::text = $1))`, []string{"title", `"authorId"`}, true},
		{`("Post"."authorId" = ANY ($1))`, []string{`"authorId"`}, true},
		{"((a = 1) OR (b = 2))", nil, false},
		{"(lower(email) = $1)", nil, true},
		{"(status <> 'x'::text)", nil, true},
		{"((t.created_at >= $1) AND (t.user_id = 4))", []string{"user_id", "created_at"}, true},
		{"($1 = posts.author_id)", []string{"author_id"}, true},
		{"((5 < posts.author_id) AND ('x'::text = posts.title))", []string{"title", "author_id"}, true},
		{"($1 = lower(email))", nil, true},
	}
	for _, c := range cases {
		got, ok := FilterColumns(c.in)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q %v want %q %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestSeqScans(t *testing.T) {
	plan := `[{"Plan":{"Node Type":"Limit","Plans":[{"Node Type":"Seq Scan","Relation Name":"posts","Schema":"public","Alias":"p","Filter":"(p.author_id = $1)","Plan Rows":100}]}}]`
	s, err := SeqScans([]byte(plan))
	if err != nil || len(s) != 1 || s[0].Relation != "posts" || s[0].Filter != "(p.author_id = $1)" {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestExplainable(t *testing.T) {
	for q, want := range map[string]bool{
		"SELECT * FROM posts WHERE id = $1":              true,
		"WITH x AS (SELECT 1) SELECT * FROM x":           true,
		"UPDATE posts SET a = 1":                         false,
		"SELECT * FROM t FOR UPDATE":                     false,
		"SELECT 1; DROP TABLE x":                         false,
		"WITH d AS (DELETE FROM t RETURNING *) SELECT 1": false,
		"SELECT * INTO newt FROM t":                      false,
	} {
		if got := Explainable(q); got != want {
			t.Errorf("%q: got %v", q, got)
		}
	}
}

// Needs N1SCAN_TEST_DSN pointing at a database with the demo schema
// (authors/posts, see testdata/demo.sql).
func TestSuggestLive(t *testing.T) {
	dsn := os.Getenv("N1SCAN_TEST_DSN")
	if dsn == "" {
		t.Skip("N1SCAN_TEST_DSN not set")
	}
	e := New(Config{DSN: dsn})
	defer e.Close()
	s, err := e.Suggest(context.Background(), "SELECT * FROM posts WHERE author_id = $1")
	if err != nil {
		t.Fatal(err)
	}
	if s == nil || s.DDL != "CREATE INDEX CONCURRENTLY ON public.posts (author_id);" {
		t.Fatalf("got %+v", s)
	}
	s, err = e.Suggest(context.Background(), "SELECT * FROM authors WHERE id = 5")
	if err != nil || s != nil {
		t.Fatalf("primary key lookup should not suggest: %+v %v", s, err)
	}
	// a table that was never analyzed (reltuples = -1)
	if _, err := e.conn.Exec(context.Background(), "SET default_transaction_read_only = off"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.conn.Exec(context.Background(), "DROP TABLE IF EXISTS n1_fresh; CREATE TABLE n1_fresh AS SELECT g AS id, g % 10 AS k FROM generate_series(1, 5000) g"); err != nil {
		t.Fatal(err)
	}
	defer e.conn.Exec(context.Background(), "DROP TABLE IF EXISTS n1_fresh")
	s, err = e.Suggest(context.Background(), "SELECT * FROM n1_fresh WHERE k = $1")
	if err != nil || s == nil || s.DDL != "CREATE INDEX CONCURRENTLY ON public.n1_fresh (k);" {
		t.Fatalf("unanalyzed table: %+v %v", s, err)
	}
	s, err = e.Suggest(context.Background(), `SELECT id FROM "Post" WHERE "authorId" = $1`)
	if err != nil || s == nil || !strings.Contains(s.DDL, `("authorId")`) {
		t.Fatalf("camelCase: %+v %v", s, err)
	}
}

func TestFilterExpressions(t *testing.T) {
	for in, want := range map[string][]string{
		"(lower((email)::text) = $1)":         {"lower(email)"},
		"(upper((u.code)::text) = 'X'::text)": {"upper(code)"},
		`(lower(("Email")::text) = $1)`:       {`lower("Email")`},
		"((lower(email) = $1) OR (id = 2))":   nil,
		"(posts.author_id = $1)":              nil,
	} {
		if got := FilterExpressions(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}

// The PostgreSQL 12-15 path (PREPARE + forced generic plan), exercised on
// whatever server N1SCAN_TEST_DSN points at, plus expression indexes.
func TestSuggestPrepareAndExpressions(t *testing.T) {
	dsn := os.Getenv("N1SCAN_TEST_DSN")
	if dsn == "" {
		t.Skip("N1SCAN_TEST_DSN not set")
	}
	ctx := context.Background()
	e := New(Config{DSN: dsn, PrepareOnly: true})
	defer e.Close()
	for i := 0; i < 2; i++ { // twice: the prepared statement must have been dropped
		s, err := e.Suggest(ctx, "SELECT * FROM posts WHERE author_id = $1 AND title <> $2")
		if err != nil {
			t.Fatal(err)
		}
		if s == nil || s.DDL != "CREATE INDEX CONCURRENTLY ON public.posts (author_id);" {
			t.Fatalf("prepare path: %+v", s)
		}
		delete(e.cache, "select * from posts where author_id = ? and title <> ?")
	}
	if _, err := e.conn.Exec(ctx, "SET default_transaction_read_only = off"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.conn.Exec(ctx, "DROP TABLE IF EXISTS n1_users; CREATE TABLE n1_users AS SELECT g AS id, 'User' || g || '@example.com' AS email FROM generate_series(1, 5000) g; ANALYZE n1_users"); err != nil {
		t.Fatal(err)
	}
	defer e.conn.Exec(ctx, "DROP TABLE IF EXISTS n1_users")
	s, err := e.Suggest(ctx, "SELECT id FROM n1_users WHERE lower(email) = $1")
	if err != nil || s == nil || s.DDL != "CREATE INDEX CONCURRENTLY ON public.n1_users ((lower(email)));" {
		t.Fatalf("expression: %+v %v", s, err)
	}
}
