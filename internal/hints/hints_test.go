package hints

import (
	"strings"
	"testing"
)

// Real SQL captured from the client matrix (clients/), one per ORM.
func TestRecognisesRealORMOutput(t *testing.T) {
	cases := []struct {
		orm, child, parent, want string
	}{
		{"Prisma",
			`SELECT "public"."posts"."id", "public"."posts"."author_id", "public"."posts"."title", "public"."posts"."created_at" FROM "public"."posts" WHERE "public"."posts"."author_id" = $1 OFFSET $2`,
			`SELECT "public"."authors"."id", "public"."authors"."name" FROM "public"."authors" WHERE 1=1 ORDER BY "public"."authors"."id" ASC LIMIT $1 OFFSET $2`,
			"include: { posts: true }"},
		{"SQLAlchemy",
			"SELECT posts.id, posts.author_id, posts.title \nFROM posts \nWHERE $1::INTEGER = posts.author_id",
			"SELECT authors.id, authors.name \nFROM authors ORDER BY authors.id \n LIMIT $1::INTEGER",
			"selectinload(<Parent>.posts)"},
		{"Drizzle",
			`select "id", "author_id", "title" from "posts" where "posts"."author_id" = $1`,
			`select "id", "name" from "authors" order by "authors"."id" asc limit $1`,
			"db.query.authors.findMany({ with: { posts: true } })"},
		{"Django",
			`SELECT "posts"."id", "posts"."author_id", "posts"."title" FROM "posts" WHERE "posts"."author_id" = 7`,
			`SELECT "authors"."id", "authors"."name" FROM "authors" ORDER BY "authors"."id" ASC LIMIT 21`,
			`.prefetch_related("posts")`},
	}
	for _, c := range cases {
		h := For(c.child, c.parent)
		if h.ORM != c.orm || !strings.Contains(h.Fix, c.want) || h.Docs == "" {
			t.Errorf("%s: got %+v, want fix containing %q", c.orm, h, c.want)
		}
	}
}

// Rails lists the columns of a model with ignored_columns, which looks like
// Django's SQL. SQL captured from a Rails 8 app (prepared statements).
func TestRailsExplicitColumnsAreNotDjango(t *testing.T) {
	const accounts = `SELECT "accounts"."id", "accounts"."username", "accounts"."domain", "accounts"."created_at" FROM "accounts" WHERE "accounts"."id" = $1 LIMIT $2`
	const users = `SELECT "users"."id", "users"."account_id", "users"."approved" FROM "users" WHERE "users"."account_id" = $1 LIMIT $2`
	const reports = `SELECT "reports".* FROM "reports" ORDER BY "reports"."id" DESC LIMIT $1`
	cases := []struct {
		name, child, orm string
	}{
		{"explicit columns, LIMIT $n", accounts, "Rails (Active Record)"},
		{"sqlcommenter tags", users + ` /*action='index',application='shop',controller='reports'*/`, "Rails (Active Record)"},
		{"marginalia tags in front", `/*application:shop,controller:reports,action:index*/ ` + users, "Rails (Active Record)"},
		{"namespaced controller, literal values", `SELECT "accounts"."id", "accounts"."username" FROM "accounts" WHERE "accounts"."id" = ? LIMIT ? /*namespaced_controller='admin%2Freports',action='index'*/`, "Rails (Active Record)"},
		{"table.* without tags", `SELECT "users".* FROM "users" WHERE "users"."account_id" = $1`, "Rails (Active Record)"},
		// ambiguous: explicit columns with a bound value and no LIMIT. Not
		// Django (which binds on the client), not provably Rails: no ORM
		{"ambiguous", `SELECT "accounts"."id", "accounts"."username" FROM "accounts" WHERE "accounts"."id" = $1`, ""},
		// a framework tag that no pack knows: never guess from the SQL
		{"other framework", `SELECT "posts"."id", "posts"."title" FROM "posts" WHERE "posts"."author_id" = 7 /*framework='laravel-11',action='index'*/`, ""},
		// Django's own sqlcommenter tags (no action tag)
		{"django tags", `SELECT "posts"."id", "posts"."title" FROM "posts" WHERE "posts"."author_id" = 7 /*controller='author_list',framework='django%3A5.1',route='authors%2F'*/`, "Django"},
		{"redacted django", `SELECT "posts"."id", "posts"."author_id" FROM "posts" WHERE "posts"."author_id" = ?`, "Django"},
	}
	for _, c := range cases {
		h := For(c.child, reports)
		if h.ORM != c.orm {
			t.Errorf("%s: ORM %q want %q (%s)", c.name, h.ORM, c.orm, h.Fix)
		}
		if c.orm == "Rails (Active Record)" && !strings.Contains(h.Fix, ".includes(:") {
			t.Errorf("%s: fix %q", c.name, h.Fix)
		}
	}
}

func TestPlainSQLGetsTheBatchedForm(t *testing.T) {
	h := For("SELECT id, title FROM posts WHERE author_id = $1", "SELECT id, name FROM authors ORDER BY id LIMIT 20")
	if h.ORM != "" || !strings.Contains(h.Fix, "one query on posts with WHERE author_id = ANY($1)") || !strings.Contains(h.Fix, "authors query") {
		t.Errorf("got %+v", h)
	}
	if h := For("SELECT * FROM t WHERE $1 = t.owner_id", ""); !strings.Contains(h.Fix, "owner_id = ANY") {
		t.Errorf("reversed comparison: %+v", h)
	}
	if b := Batch("INSERT INTO posts (author_id, title) VALUES ($1, $2)"); !strings.Contains(b.Fix, "multi-row INSERT") {
		t.Errorf("batch: %+v", b)
	}
}

func TestPacksAreValid(t *testing.T) {
	if len(Packs()) < 4 {
		t.Fatalf("packs: %d", len(Packs()))
	}
	for _, p := range Packs() {
		if p.Maintainer == "" || p.Docs == "" || p.Verified == "" {
			t.Errorf("%s: maintainer, docs and verified are required for a pack", p.ID)
		}
	}
}
