package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/alex00010/n1scan/internal/app"
	"github.com/alex00010/n1scan/internal/pgfake"
	"github.com/alex00010/n1scan/internal/report"
	"github.com/jackc/pgx/v5"
)

// The demo's simulated database: 12 authors, a few posts each.
const demoAuthors = 12

func demoPosts(author int) int { return (author*7)%5 + 1 }

var (
	reAuthors = regexp.MustCompile(`(?i)^\s*select id, name from authors order by id limit\s*'?(\d+)'?`)
	reCount   = regexp.MustCompile(`(?i)^\s*select count\(\*\) from posts where author_id = \s*'?(\d+)'?`)
	reGrouped = regexp.MustCompile(`(?i)^\s*select author_id, count\(\*\) from posts where author_id in \(([\d, ]+)\) group by author_id`)
)

func demoHandler(sql string) (*pgfake.Result, error) {
	if m := reAuthors.FindStringSubmatch(sql); m != nil {
		n, _ := strconv.Atoi(m[1])
		res := &pgfake.Result{Columns: []pgfake.Column{{Name: "id", OID: 20}, {Name: "name", OID: 25}}}
		for i := 1; i <= n && i <= demoAuthors; i++ {
			res.Rows = append(res.Rows, []*string{pgfake.Str(i), pgfake.Str("Author " + strconv.Itoa(i))})
		}
		return res, nil
	}
	if m := reCount.FindStringSubmatch(sql); m != nil {
		id, _ := strconv.Atoi(m[1])
		return &pgfake.Result{Columns: []pgfake.Column{{Name: "count", OID: 20}}, Rows: [][]*string{{pgfake.Str(demoPosts(id))}}}, nil
	}
	if m := reGrouped.FindStringSubmatch(sql); m != nil {
		res := &pgfake.Result{Columns: []pgfake.Column{{Name: "author_id", OID: 20}, {Name: "count", OID: 20}}}
		for _, s := range strings.Split(m[1], ",") {
			id, _ := strconv.Atoi(strings.TrimSpace(s))
			res.Rows = append(res.Rows, []*string{pgfake.Str(id), pgfake.Str(demoPosts(id))})
		}
		return res, nil
	}
	return nil, fmt.Errorf("the demo database does not know this query: %s", sql)
}

type demoAuthor struct {
	id    int64
	name  string
	posts int64
}

func listAuthors(ctx context.Context, c *pgx.Conn) ([]demoAuthor, error) {
	rows, err := c.Query(ctx, "SELECT id, name FROM authors ORDER BY id LIMIT $1", demoAuthors)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []demoAuthor
	for rows.Next() {
		var a demoAuthor
		if err := rows.Scan(&a.id, &a.name); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// the code as written: one count per author
func demoSlow(ctx context.Context, c *pgx.Conn) error {
	authors, err := listAuthors(ctx, c)
	if err != nil {
		return err
	}
	for i := range authors {
		if err := c.QueryRow(ctx, "SELECT count(*) FROM posts WHERE author_id = $1", authors[i].id).Scan(&authors[i].posts); err != nil {
			return err
		}
	}
	return nil
}

// the fix: one grouped query
func demoFast(ctx context.Context, c *pgx.Conn) error {
	authors, err := listAuthors(ctx, c)
	if err != nil {
		return err
	}
	ids := make([]string, len(authors))
	for i, a := range authors {
		ids[i] = strconv.FormatInt(a.id, 10)
	}
	rows, err := c.Query(ctx, "SELECT author_id, count(*) FROM posts WHERE author_id IN ("+strings.Join(ids, ", ")+") GROUP BY author_id")
	if err != nil {
		return err
	}
	rows.Close()
	return rows.Err()
}

func demoCmd(args []string) int {
	fs := flag.NewFlagSet("n1scan demo", flag.ContinueOnError)
	noColor := fs.Bool("no-color", false, "disable colours")
	forceColor := fs.Bool("color", false, "force colours even when the output is not a terminal (recordings)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: n1scan demo\n\nRuns a small app with an N+1 against a simulated PostgreSQL inside this\nbinary, shows what n1scan reports, then runs the fixed version and compares.\nNothing to install, no network.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	out := os.Stdout
	color := colorOK(out, *noColor) || *forceColor
	bold := func(s string) string {
		if !color {
			return s
		}
		return "\x1b[1m" + s + "\x1b[0m"
	}
	fake, err := pgfake.Start(demoHandler, pgfake.Options{Delay: 2 * time.Millisecond})
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan demo:", err)
		return 1
	}
	defer fake.Close()

	fmt.Fprintf(out, "%s a small app lists %d authors and how many posts each one has.\n", bold("n1scan demo:"), demoAuthors)
	fmt.Fprintln(out, "It runs against a simulated PostgreSQL inside this binary: nothing to install, no network.")

	run := func(fn func(context.Context, *pgx.Conn) error, live io.Writer) (*report.Document, time.Duration, error) {
		var p printer
		if live != nil {
			p.text = report.NewText(live, color)
		}
		a, err := app.Start(app.Options{Listen: "127.0.0.1:0", Upstream: fake.Addr(), Threshold: 5, Redact: true, Logf: func(string, ...any) {}}, p)
		if err != nil {
			return nil, 0, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cfg, err := pgx.ParseConfig("postgres://demo@" + a.Addr() + "/demo?sslmode=disable&application_name=demo-app")
		if err != nil {
			a.Stop()
			return nil, 0, err
		}
		cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			a.Stop()
			return nil, 0, err
		}
		t0 := time.Now()
		err = fn(ctx, c)
		took := time.Since(t0)
		c.Close(ctx)
		a.Stop()
		if err != nil {
			return nil, 0, err
		}
		if live != nil {
			p.text.Summary(a.Summary)
		}
		return report.Build(a.Summary, version, "demo", true), took, nil
	}

	fmt.Fprintf(out, "\n%s\n", bold("1) The code as written: one count query per author"))
	before, slow, err := run(demoSlow, out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan demo:", err)
		return 1
	}
	fmt.Fprintf(out, "   page built in %s with %d queries\n", report.Dur(slow), before.Queries)

	fmt.Fprintf(out, "\n%s\n", bold("2) The fix: one grouped query (what include/prefetch does in an ORM)"))
	after, fast, err := run(demoFast, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan demo:", err)
		return 1
	}
	fmt.Fprintf(out, "   page built in %s with %d queries\n\n", report.Dur(fast), after.Queries)
	report.Compare(before, after, report.CompareOptions{AllowDifferentCommand: true}).WriteText(out)

	fmt.Fprintf(out, "\n%s n1scan run -- npm test   (any test command that reads DATABASE_URL)\n", bold("Now on your app:"))
	fmt.Fprintln(out, "Index suggestions need a real server; the simulated one has no planner.")
	return 0
}
