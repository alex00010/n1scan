package app

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/jackc/pgx/v5"
)

// suggestionSink keeps the index suggestions.
type suggestionSink struct {
	mu  sync.Mutex
	got map[string]*event.Suggestion
}

func (s *suggestionSink) Conn(int64, bool, map[string]string) {}
func (s *suggestionSink) Query(event.Query)                   {}
func (s *suggestionSink) Finding(event.Finding)               {}
func (s *suggestionSink) Suggestion(fp string, g *event.Suggestion) {
	s.mu.Lock()
	s.got[fp] = g
	s.mu.Unlock()
}

// TestExplainUsesTheAppsDatabase reproduces a Rails app whose
// settings lookups ran in its own database while --dsn named another one on
// the same server: EXPLAIN must run where the statement ran, not fail with
// "relation does not exist" (shown redacted as relation "?"). Needs
// N1SCAN_TEST_UPSTREAM, N1SCAN_TEST_PASSWORD and N1SCAN_TEST_DSN.
func TestExplainUsesTheAppsDatabase(t *testing.T) {
	up, appDSN := os.Getenv("N1SCAN_TEST_UPSTREAM"), os.Getenv("N1SCAN_TEST_DSN")
	if up == "" || appDSN == "" {
		t.Skip("N1SCAN_TEST_UPSTREAM / N1SCAN_TEST_DSN not set")
	}
	ctx := context.Background()
	u, err := url.Parse(appDSN)
	if err != nil {
		t.Fatal(err)
	}
	setup, err := pgx.Connect(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close(ctx)
	if _, err := setup.Exec(ctx, `DROP TABLE IF EXISTS n1_settings;
		CREATE TABLE n1_settings (id bigserial PRIMARY KEY, var text NOT NULL, value text, created_at timestamp, updated_at timestamp);
		INSERT INTO n1_settings (var, value) SELECT 'key_' || g, 'v' FROM generate_series(1, 5000) g;
		ANALYZE n1_settings`); err != nil {
		t.Fatal(err)
	}
	defer setup.Exec(ctx, "DROP TABLE IF EXISTS n1_settings")

	// --dsn names the maintenance database, as in "--dsn postgres://…/postgres"
	other := *u
	other.Path = "/postgres"
	sink := &suggestionSink{got: map[string]*event.Suggestion{}}
	var notes []string
	var mu sync.Mutex
	a, err := Start(Options{Listen: "127.0.0.1:0", Upstream: up, DSN: other.String(), Threshold: 5, Redact: true,
		Logf: func(f string, args ...any) { mu.Lock(); notes = append(notes, fmt.Sprintf(f, args...)); mu.Unlock() }}, sink)
	if err != nil {
		t.Fatal(err)
	}
	via := *u
	via.Host = a.Addr()
	c, err := pgx.Connect(ctx, via.String())
	if err != nil {
		t.Fatal(err)
	}
	// the statements Rails writes for Setting lookups, and one on a table
	// that exists in no database
	queries := []string{
		`SELECT "n1_settings".* FROM "n1_settings" WHERE "n1_settings"."var" = $1 LIMIT $2`,
		`SELECT "n1_settings"."id", "n1_settings"."created_at", "n1_settings"."updated_at", "n1_settings"."value", "n1_settings"."var" FROM "n1_settings" WHERE "n1_settings"."var" = $1 LIMIT $2 /*action='index',application='shop',controller='reports'*/`,
	}
	for _, sql := range queries {
		for i := 0; i < 6; i++ {
			rows, err := c.Query(ctx, sql, fmt.Sprintf("key_%d", i+1), 1)
			if err != nil {
				t.Fatal(err)
			}
			rows.Close()
		}
		time.Sleep(300 * time.Millisecond) // end the burst
	}
	c.Close(ctx)
	a.Stop()

	if len(sink.got) != len(queries) {
		t.Fatalf("want a suggestion per query, got %d: %+v (notes %q)", len(sink.got), sink.got, notes)
	}
	for fp, g := range sink.got {
		if g.PlanError != "" || g.DDL != "CREATE INDEX CONCURRENTLY ON public.n1_settings (var);" {
			t.Errorf("%s: %+v", fp, g)
		}
	}
}
