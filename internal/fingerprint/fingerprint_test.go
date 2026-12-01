package fingerprint

import (
	"strings"
	"testing"
)

func TestSameShape(t *testing.T) {
	groups := [][]string{
		{
			"SELECT * FROM posts WHERE author_id = 1",
			"select *   from posts\nwhere author_id = 42;",
			"SELECT * FROM posts WHERE author_id = $1",
			"/* trace=abc */ SELECT * FROM posts WHERE author_id = 7 -- hi",
		},
		{
			`SELECT "id" FROM "User" WHERE "id" IN ($1)`,
			`SELECT "id" FROM "User" WHERE "id" IN ($1,$2,$3)`,
			`SELECT "id" FROM "User" WHERE "id" IN (1, 2, 3, 4)`,
		},
		{
			"INSERT INTO t (a, b) VALUES (1, 'x')",
			"INSERT INTO t (a, b) VALUES (2, 'y'), (3, 'z'), (4, 'w')",
			"INSERT INTO t (a, b) VALUES ($1, $2)",
		},
		{
			"SELECT 'it''s' , E'a\\'b', $$dollar$$, $q$x$q$",
			"SELECT 'other', E'c', $$x$$, $q$yy$q$",
		},
		{
			"SELECT 1.5e10, .5, 3",
			"SELECT 2, 7, 8.0",
		},
		{
			"SELECT * FROM t WHERE id = ANY(ARRAY[1,2,3])",
			"SELECT * FROM t WHERE id = ANY(ARRAY[9])",
		},
	}
	for _, g := range groups {
		want := Fingerprint(g[0])
		for _, q := range g[1:] {
			if got := Fingerprint(q); got != want {
				t.Errorf("fingerprint mismatch\n  %q -> %q\n  %q -> %q", g[0], want, q, got)
			}
		}
	}
}

func TestDifferentShape(t *testing.T) {
	pairs := [][2]string{
		{"SELECT * FROM posts WHERE author_id = 1", "SELECT * FROM posts WHERE id = 1"},
		{`SELECT "Id" FROM t`, `SELECT "id" FROM t`},
		{"SELECT a FROM t WHERE (a = 1)", "SELECT a FROM t WHERE (a = 1 OR a = 2)"},
		{"SELECT * FROM t1", "SELECT * FROM t2"},
	}
	for _, p := range pairs {
		if Fingerprint(p[0]) == Fingerprint(p[1]) {
			t.Errorf("expected different fingerprints: %q vs %q -> %q", p[0], p[1], Fingerprint(p[0]))
		}
	}
}

func TestValuesAndRender(t *testing.T) {
	r := Of("SELECT * FROM posts WHERE author_id = 42 AND title = 'it''s'")
	if r.Fingerprint != "select * from posts where author_id = ? and title = ?" {
		t.Errorf("render: %q", r.Fingerprint)
	}
	if len(r.Values) != 2 || r.Values[0] != "42" || r.Values[1] != "it's" {
		t.Errorf("values: %#v", r.Values)
	}
	if got := Fingerprint(`SELECT "User"."id" FROM "User" WHERE "User"."id" IN ($1,$2)`); got != `select "User"."id" from "User" where "User"."id" in (?...)` {
		t.Errorf("render prisma: %q", got)
	}
}

// TestVersion1 freezes fingerprint format 1: baselines written by users depend
// on these exact strings. Changing any of them requires bumping Version.
func TestVersion1(t *testing.T) {
	cases := map[string]string{
		"SELECT * FROM (SELECT id FROM t) AS s":                  "select * from (select id from t) as s",
		"SELECT * FROM t WHERE a IN (1,2) AND EXISTS (SELECT 1)": "select * from t where a in (?...) and exists (select ?)",
		"INSERT INTO t (a, b) VALUES (1, 'x')":                   "insert into t(a, b) values (?...)",
		"SELECT * FROM t WHERE x = -1":                           "select * from t where x = ?",
		"SELECT * FROM t WHERE x = 5":                            "select * from t where x = ?",
		"SELECT a - 1 FROM t":                                    "select a - ? from t",
		"SELECT * FROM t WHERE active = true":                    "select * from t where active = ?",
		"SELECT * FROM t WHERE deleted_at IS NULL":               "select * from t where deleted_at is null",
		"SELECT count(*) FROM t":                                 "select count(*) from t",
		"SELECT * FROM a JOIN b ON (a.id = b.a_id)":              "select * from a join b on (a.id = b.a_id)",
	}
	for in, want := range cases {
		if got := Fingerprint(in); got != want {
			t.Errorf("%q\n got  %q\n want %q", in, got, want)
		}
	}
	if Version != 1 {
		t.Errorf("Version changed: update this test with the new expectations")
	}
	r := Of("SELECT * FROM t WHERE x = -1")
	if len(r.Values) != 1 || r.Values[0] != "-1" {
		t.Errorf("signed value: %#v", r.Values)
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"SELECT * FROM users WHERE email = 'ann@example.com' AND age > 41": "SELECT * FROM users WHERE email = ? AND age > ?",
		"SELECT * FROM t WHERE id = $1":                                    "SELECT * FROM t WHERE id = $1",
		"SELECT $$secret$$, E'x\\'y', x'ff'":                               "SELECT ?, ?, ?",
		"SELECT 'unterminated secret":                                      "SELECT ?",
		"SELECT $tag$never closed secret":                                  "SELECT ?",
		"/* route='/a' */ SELECT \"col\" FROM t":                           "/* route='/a' */ SELECT \"col\" FROM t",
		"SELECT * FROM t WHERE x = -7":                                     "SELECT * FROM t WHERE x = -?",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}

func FuzzRedact(f *testing.F) {
	f.Add("SELECT * FROM t WHERE a = 'secret' AND b = 42 AND c = $$x$$")
	f.Add("SELECT $a$unterminated")
	f.Fuzz(func(t *testing.T, s string) {
		r := Redact(s)
		// a quoted canary never survives
		if strings.Contains(s, "'zzcanaryzz'") && strings.Contains(r, "zzcanaryzz") && !strings.Contains(s, "--") && !strings.Contains(s, "/*") && !strings.Contains(s, "\"") {
			t.Fatalf("canary survived: %q -> %q", s, r)
		}
	})
}

func TestUnterminated(t *testing.T) {
	// must not panic or loop
	for _, q := range []string{"SELECT 'abc", "SELECT /* x", "SELECT $$abc", `SELECT "x`, "$", "E'", "--"} {
		_ = Fingerprint(q)
	}
}

func FuzzFingerprint(f *testing.F) {
	f.Add("SELECT * FROM t WHERE a = $1 AND b IN (1,2) /* c */")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Of(s)
	})
}

func TestSplit(t *testing.T) {
	got := Split("SELECT 1; SELECT ';' ; /* ; */ SELECT $$;$$;; -- x;\n SELECT E'\\';'")
	want := []string{"SELECT 1", "SELECT ';'", "/* ; */ SELECT $$;$$", "-- x;\n SELECT E'\\';'"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %q want %q", i, got[i], want[i])
		}
	}
	if s := Split("SELECT 1"); len(s) != 1 {
		t.Errorf("single: %q", s)
	}
}

var benchSQL = "SELECT abalance FROM pgbench_accounts WHERE aid = 412345 AND bid = 'branch-7' /* app */"

func BenchmarkOf(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Of(benchSQL)
	}
}

func BenchmarkRedact(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Redact(benchSQL)
	}
}
