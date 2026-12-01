package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
	"github.com/jackc/pgx/v5"
)

// jsonSink sends every event to a report.JSON writer.
type jsonSink struct {
	mu sync.Mutex
	js *report.JSON
}

func (s *jsonSink) Conn(int64, bool, map[string]string)       {}
func (s *jsonSink) Query(q event.Query)                       { s.js.Query(q) }
func (s *jsonSink) Finding(f event.Finding)                   { s.js.Finding(f) }
func (s *jsonSink) Suggestion(fp string, g *event.Suggestion) { s.js.Suggestion(fp, g) }

// TestCanaryNeverLeaks puts a secret in bound parameters, in SQL literals and
// in a server error message, then checks that no output contains it. Needs
// N1SCAN_TEST_UPSTREAM (and N1SCAN_TEST_PASSWORD).
func TestCanaryNeverLeaks(t *testing.T) {
	up := os.Getenv("N1SCAN_TEST_UPSTREAM")
	if up == "" {
		t.Skip("N1SCAN_TEST_UPSTREAM not set")
	}
	const canary = "zzcanary7319zz"
	var out bytes.Buffer
	js := report.NewJSON(&out, true)
	var text bytes.Buffer
	tx := report.NewText(&text, false)
	a, err := Start(Options{Listen: "127.0.0.1:0", Upstream: up, Threshold: 3, Redact: true, Logf: t.Logf}, &jsonSink{js: js}, textSink{tx})
	if err != nil {
		t.Fatal(err)
	}
	dsn := fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", os.Getenv("N1SCAN_TEST_PASSWORD"), a.Addr())
	ctx := context.Background()
	for _, mode := range []pgx.QueryExecMode{pgx.QueryExecModeCacheStatement, pgx.QueryExecModeSimpleProtocol} {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.DefaultQueryExecMode = mode
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			var s string
			// bound parameter (or an inlined literal in simple mode)
			if err := c.QueryRow(ctx, "SELECT $1::text || 'x'", fmt.Sprintf("%s-%d", canary, i)).Scan(&s); err != nil {
				t.Fatal(err)
			}
			// literal in the SQL text
			if _, err := c.Exec(ctx, fmt.Sprintf("SELECT length('%s-%d')", canary, i)); err != nil {
				t.Fatal(err)
			}
		}
		// the server echoes the bad value in its error message
		_, err = c.Exec(ctx, fmt.Sprintf("SELECT '%s'::int", canary))
		if err == nil {
			t.Fatal("expected an error")
		}
		c.Close(ctx)
	}
	a.Stop()
	js.Summary(a.Summary)
	tx.Summary(a.Summary)
	var md bytes.Buffer
	report.WriteMarkdown(&md, report.Build(a.Summary, "test", "", true))

	if a.Summary.Queries < 20 {
		t.Fatalf("only %d queries seen", a.Summary.Queries)
	}
	for name, b := range map[string]string{"json": out.String(), "text": text.String(), "markdown": md.String()} {
		if strings.Contains(b, canary) {
			i := strings.Index(b, canary)
			t.Errorf("%s output leaks the canary: …%s…", name, b[max(0, i-120):min(len(b), i+40)])
		}
	}
	if !strings.Contains(out.String(), `"type":"finding"`) {
		t.Error("expected findings in the JSON output")
	}
}

type textSink struct{ t *report.Text }

func (s textSink) Conn(int64, bool, map[string]string)       {}
func (s textSink) Query(event.Query)                         {}
func (s textSink) Finding(f event.Finding)                   { s.t.Finding(f) }
func (s textSink) Suggestion(fp string, g *event.Suggestion) { s.t.Suggestion(fp, g) }
