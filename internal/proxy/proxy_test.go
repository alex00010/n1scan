package proxy

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/jackc/pgx/v5"
)

// Integration tests need a real server:
//   N1SCAN_TEST_UPSTREAM=127.0.0.1:5432 N1SCAN_TEST_PASSWORD=postgres go test ./...

type sink struct {
	mu sync.Mutex
	qs []event.Query
}

func (s *sink) add(q event.Query) { s.mu.Lock(); s.qs = append(s.qs, q); s.mu.Unlock() }
func (s *sink) all() []event.Query {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]event.Query(nil), s.qs...)
}

func startProxy(t *testing.T) (*Server, *sink, string) {
	t.Helper()
	up := os.Getenv("N1SCAN_TEST_UPSTREAM")
	if up == "" {
		t.Skip("N1SCAN_TEST_UPSTREAM not set")
	}
	s := &sink{}
	srv, err := Listen(Config{Listen: "127.0.0.1:0", Upstream: up, OnQuery: s.add, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	pw := os.Getenv("N1SCAN_TEST_PASSWORD")
	dsn := fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=prefer", pw, srv.Addr())
	return srv, s, dsn
}

func waitFor(t *testing.T, s *sink, pred func([]event.Query) bool) []event.Query {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if qs := s.all(); pred(qs) {
			return qs
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s.all()
}

func TestPgxThroughProxy(t *testing.T) {
	_, s, dsn := startProxy(t)
	ctx := context.Background()
	for _, mode := range []pgx.QueryExecMode{pgx.QueryExecModeCacheStatement, pgx.QueryExecModeExec, pgx.QueryExecModeSimpleProtocol, pgx.QueryExecModeDescribeExec} {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.DefaultQueryExecMode = mode
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("mode %v: connect: %v", mode, err)
		}
		for i := 1; i <= 6; i++ {
			var n int
			if err := c.QueryRow(ctx, "SELECT $1::int + 1 AS n /* mode */", i).Scan(&n); err != nil {
				t.Fatalf("mode %v: %v", mode, err)
			}
			if n != i+1 {
				t.Fatalf("mode %v: got %d", mode, n)
			}
		}
		// error inside the extended protocol must not desync anything
		if _, err := c.Exec(ctx, "SELECT 1/0"); err == nil {
			t.Fatal("expected division by zero")
		}
		var v string
		if err := c.QueryRow(ctx, "SELECT 'after error'").Scan(&v); err != nil || v != "after error" {
			t.Fatalf("mode %v after error: %v %q", mode, err, v)
		}
		// batch = pipelined Parse/Bind/Execute ... Sync
		b := &pgx.Batch{}
		for i := 0; i < 5; i++ {
			b.Queue("SELECT $1::int", i)
		}
		if err := c.SendBatch(ctx, b).Close(); err != nil {
			t.Fatalf("mode %v batch: %v", mode, err)
		}
		c.Close(ctx)
	}
	qs := waitFor(t, s, func(qs []event.Query) bool { return len(qs) >= 4*(6+2+5) })
	count := map[string]int{}
	errs := 0
	for _, q := range qs {
		count[q.Fingerprint]++
		if q.Err != "" {
			errs++
		}
	}
	if count["select ?::int + ? as n"] != 24 {
		t.Errorf("want 24 executions of the parameterised query, got %v", count)
	}
	if count["select ?::int"] != 20 {
		t.Errorf("want 20 batch executions, got %v", count)
	}
	if count["select ? / ?"] != 4 || count["select ?"] != 4 {
		t.Errorf("error/after-error queries: %v", count)
	}
	if errs != 4 {
		t.Errorf("want 4 errors, got %d", errs)
	}
}

func TestCopyAndMultiStatement(t *testing.T) {
	_, s, dsn := startProxy(t)
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, "CREATE TEMP TABLE cp (a int, b text)"); err != nil {
		t.Fatal(err)
	}
	rows := [][]any{}
	for i := 0; i < 1000; i++ {
		rows = append(rows, []any{i, strings.Repeat("x", 50)})
	}
	n, err := c.CopyFrom(ctx, pgx.Identifier{"cp"}, []string{"a", "b"}, pgx.CopyFromRows(rows))
	if err != nil || n != 1000 {
		t.Fatalf("copy: %v %d", err, n)
	}
	// big result
	var total int
	r, err := c.Query(ctx, "SELECT a FROM cp, generate_series(1,50)")
	if err != nil {
		t.Fatal(err)
	}
	for r.Next() {
		var a int
		r.Scan(&a)
		total++
	}
	if total != 50000 {
		t.Fatalf("rows %d", total)
	}
	// multi-statement simple query
	if _, err := c.Exec(ctx, "SELECT 1; SELECT 2", pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	qs := waitFor(t, s, func(qs []event.Query) bool {
		for _, q := range qs {
			if q.SQL == "SELECT 2" {
				return true
			}
		}
		return false
	})
	found := false
	for _, q := range qs {
		if strings.Contains(q.SQL, "SELECT a FROM cp") && q.Tag == "SELECT 50000" {
			found = true
		}
	}
	if !found {
		t.Errorf("big select not recorded with tag; got %d queries", len(qs))
	}
}

func TestCancel(t *testing.T) {
	_, _, dsn := startProxy(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	c, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	start := time.Now()
	_, err = c.Exec(ctx, "SELECT pg_sleep(10)")
	if err == nil {
		t.Fatal("expected cancellation")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancel did not reach the server (%v)", time.Since(start))
	}
}

func TestRefuseRemote(t *testing.T) {
	if _, err := Listen(Config{Listen: "0.0.0.0:0", Upstream: "127.0.0.1:1"}); err == nil {
		t.Fatal("expected refusal")
	}
	for _, a := range []string{"127.0.0.1:5433", "[::1]:5433", "localhost:5433"} {
		if !IsLoopback(a) {
			t.Errorf("%s should be loopback", a)
		}
	}
}

func TestLargeMessages(t *testing.T) {
	_, s, dsn := startProxy(t)
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	big := strings.Repeat("abcdefghij", 500_000) // 5 MB parameter and result
	var back string
	if err := c.QueryRow(ctx, "SELECT $1::text", big).Scan(&back); err != nil {
		t.Fatal(err)
	}
	if back != big {
		t.Fatalf("round trip changed the value (len %d)", len(back))
	}
	var n int
	if err := c.QueryRow(ctx, "SELECT length(repeat('x', 20000000))").Scan(&n); err != nil || n != 20000000 {
		t.Fatal(err, n)
	}
	var r string
	if err := c.QueryRow(ctx, "SELECT repeat('y', 3000000)").Scan(&r); err != nil || len(r) != 3000000 {
		t.Fatal(err, len(r))
	}
	qs := waitFor(t, s, func(qs []event.Query) bool { return len(qs) >= 3 })
	if len(qs) < 3 || qs[0].Fingerprint != "select ?::text" {
		t.Fatalf("tracking after large frames: %+v", len(qs))
	}
}
