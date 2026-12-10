package explain

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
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
		delete(e.cache, "\x00select * from posts where author_id = ? and title <> ?")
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

func TestNormalisedTextIsNotExplainable(t *testing.T) {
	for q, want := range map[string]bool{
		// what Rails sends, and fingerprints / redacted text of the same
		`SELECT "settings".* FROM "settings" WHERE "settings"."var" = $1 LIMIT $2`:          true,
		`SELECT "settings".* FROM "settings" WHERE "settings"."var" = 'site_title' LIMIT 1`: true,
		`select "settings".* from "settings" where "settings"."var" = ? limit ?`:            false,
		`SELECT * FROM posts WHERE author_id IN (?...)`:                                     false,
		`SELECT * FROM posts WHERE author_id = ANY(?) AND title <> ?`:                       false,
		`SELECT * FROM t WHERE (a, b) IN ((?, ?))`:                                          false,
		`SELECT ? AS one FROM "statuses" WHERE "statuses"."id" = ? LIMIT ?`:                 false,
		// jsonb ? operators and question marks in strings, identifiers, comments
		`SELECT * FROM docs WHERE data ? 'tag' AND data ?| array['a'] AND data->'k' ? $1`: true,
		`SELECT * FROM t WHERE note = 'why?' AND "who?" = $1 /* really? */`:               true,
		`SELECT $$what? = ?$$ FROM t`:                                                         true,
		`SELECT * FROM t WHERE x = 1 -- or = ?` + "\n" + ` AND y = $1`:                        true,
		`SELECT "settings".* FROM "settings" WHERE "settings"."var" = $1 /*controller='a?'*/`: true,
	} {
		if got := Explainable(q); got != want {
			t.Errorf("%s: got %v want %v", q, got, want)
		}
	}
}

// Rails-style settings lookups, explained in the database they ran in while
// the DSN names another one; a statement on a missing table is skipped (a
// *SkipError and no suggestion), not an error to show.
func TestSuggestRailsSettingsInAppDatabase(t *testing.T) {
	dsn := os.Getenv("N1SCAN_TEST_DSN")
	if dsn == "" {
		t.Skip("N1SCAN_TEST_DSN not set")
	}
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	appDB := cfg.Database
	setup, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close(ctx)
	if _, err := setup.Exec(ctx, `DROP TABLE IF EXISTS settings;
		CREATE TABLE settings (id bigserial PRIMARY KEY, var varchar NOT NULL, value text, created_at timestamp(6), updated_at timestamp(6));
		INSERT INTO settings (var, value) SELECT 'key_' || g, '--- x' FROM generate_series(1, 5000) g;
		ANALYZE settings`); err != nil {
		t.Fatal(err)
	}
	defer setup.Exec(ctx, "DROP TABLE IF EXISTS settings")
	maint := strings.Replace(dsn, "/"+appDB+"?", "/postgres?", 1)
	if maint == dsn {
		t.Skip("N1SCAN_TEST_DSN has no /dbname? part to swap")
	}
	queries := []string{
		`SELECT "settings".* FROM "settings" WHERE "settings"."var" = $1 LIMIT $2`,
		`SELECT "settings"."id", "settings"."created_at", "settings"."updated_at", "settings"."value", "settings"."var" FROM "settings" WHERE "settings"."var" = $1 LIMIT $2`,
		`SELECT "settings".* FROM "settings" WHERE "settings"."var" = 'site_title' LIMIT 1 /*action='index',application='shop',controller='reports'*/`,
	}
	for _, prepareOnly := range []bool{false, true} {
		e := New(Config{DSN: maint, PrepareOnly: prepareOnly})
		for _, q := range queries {
			s, err := e.SuggestIn(ctx, appDB, q)
			if err != nil || s == nil || s.DDL != "CREATE INDEX CONCURRENTLY ON public.settings (var);" {
				t.Errorf("prepare-only %v: %s: %+v %v", prepareOnly, q, s, err)
			}
		}
		// in the DSN's own database the table does not exist
		s, err := e.Suggest(ctx, queries[0])
		var skip *SkipError
		if s != nil || !errors.As(err, &skip) || skip.Code != "42P01" || !skip.IdentifiersOnly() {
			t.Errorf("missing table: %+v %v", s, err)
		}
		if s, err := e.Suggest(ctx, queries[0]); s != nil || err != nil {
			t.Errorf("a skipped statement is cached as no suggestion: %+v %v", s, err)
		}
		e.Close()
	}
}
