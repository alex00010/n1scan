package fingerprint

import "testing"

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
	if got := Fingerprint(`SELECT "User"."id" FROM "User" WHERE "User"."id" IN ($1,$2)`); got != `select "User"."id" from "User" where "User"."id" in(?...)` {
		t.Errorf("render prisma: %q", got)
	}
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
