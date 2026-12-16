package proxy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/pgfake"
	"github.com/jackc/pgx/v5"
)

// These tests run the proxy against the in-process fake server, so they need
// no PostgreSQL and run in every clean clone and on every CI OS.

var reLookup = regexp.MustCompile(`(?i)where author_id = \s*'?(\d+)'?`)

func fakeHandler(sql string) (*pgfake.Result, error) {
	if m := reLookup.FindStringSubmatch(sql); m != nil {
		return &pgfake.Result{Columns: []pgfake.Column{{Name: "title", OID: 25}}, Rows: [][]*string{{pgfake.Str("post of " + m[1])}}}, nil
	}
	res := &pgfake.Result{Columns: []pgfake.Column{{Name: "id", OID: 20}}}
	for i := 1; i <= 6; i++ {
		res.Rows = append(res.Rows, []*string{pgfake.Str(i)})
	}
	return res, nil
}

func TestProxyAgainstFake(t *testing.T) {
	testProxyAgainstFake(t, pgx.QueryExecModeSimpleProtocol)
}

func TestProxyAgainstFakeExtendedProtocol(t *testing.T) {
	testProxyAgainstFake(t, pgx.QueryExecModeCacheStatement)
}

func testProxyAgainstFake(t *testing.T, mode pgx.QueryExecMode) {
	t.Helper()
	fake, err := pgfake.Start(fakeHandler, pgfake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	s := &sink{}
	srv, err := Listen(Config{Listen: "127.0.0.1:0", Upstream: fake.Addr(), OnQuery: s.add, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	defer srv.Close()

	ctx := context.Background()
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://u@%s/db?sslmode=prefer", srv.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = mode
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := c.Query(ctx, "SELECT id FROM authors ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if len(ids) != 6 {
		t.Fatalf("ids %v %v", ids, rows.Err())
	}
	for _, id := range ids {
		var title string
		if err := c.QueryRow(ctx, "SELECT title FROM posts WHERE author_id = $1", id).Scan(&title); err != nil || title != "post of "+strconv.FormatInt(id, 10) {
			t.Fatalf("lookup %d: %q %v", id, title, err)
		}
	}
	c.Close(ctx)

	qs := waitFor(t, s, func(qs []event.Query) bool { return len(qs) >= 7 })
	if len(qs) != 7 {
		t.Fatalf("got %d queries", len(qs))
	}
	// With a cached statement PostgreSQL sends the RowDescription only when
	// the statement is prepared, not with the rows, so the column has no name.
	column := "id"
	if mode != pgx.QueryExecModeSimpleProtocol {
		column = "column 1"
	}
	if qs[0].Sample == nil || len(qs[0].Sample.Cols) != 1 || len(qs[0].Sample.Cols[0]) != 6 || qs[0].Sample.Column(0) != column {
		t.Fatalf("parent result not sampled: %+v", qs[0].Sample)
	}
	for i, q := range qs[1:] {
		if q.Fingerprint != "select title from posts where author_id = ?" || len(q.ParamHashes) != 1 || !qs[0].Sample.Has(0, q.ParamHashes[0]) {
			t.Fatalf("lookup %d: %+v", i, q)
		}
	}
}

// A statement the server rejects must still be recorded: PostgreSQL reports
// the error at Execute, after a successful prepare.
func TestProxyRecordsFailingStatementOnFake(t *testing.T) {
	fake, err := pgfake.Start(func(sql string) (*pgfake.Result, error) {
		if strings.Contains(sql, "missing") {
			return nil, errors.New(`relation "missing" does not exist`)
		}
		return fakeHandler(sql)
	}, pgfake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	s := &sink{}
	srv, err := Listen(Config{Listen: "127.0.0.1:0", Upstream: fake.Addr(), OnQuery: s.add, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	defer srv.Close()

	ctx := context.Background()
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://u@%s/db?sslmode=disable", srv.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeCacheStatement
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var n int64
	if err := c.QueryRow(ctx, "SELECT id FROM missing WHERE id = $1", 1).Scan(&n); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("got %v", err)
	}
	qs := waitFor(t, s, func(qs []event.Query) bool { return len(qs) >= 1 })
	if len(qs) != 1 || qs[0].Fingerprint != "select id from missing where id = ?" || !strings.Contains(qs[0].Err, "does not exist") {
		t.Fatalf("got %+v", qs)
	}
}
