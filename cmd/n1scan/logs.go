package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/alex00010/n1scan/internal/app"
	"github.com/alex00010/n1scan/internal/detect"
	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/pglog"
	"github.com/alex00010/n1scan/internal/report"
)

const logsUsage = `Usage: n1scan logs [flags] FILE...   (- or nothing reads stdin)

Finds N+1 and slow queries in PostgreSQL server logs: staging, production or a CI
database, with no proxy and no change to the app. Each query of a loop is
fast, so the slow-query log alone never shows it; with every statement
logged, n1scan groups them per session the same way it does on the wire.

What the server has to log (postgresql.conf, ALTER SYSTEM or ALTER DATABASE):
  log_min_duration_statement = 0      every statement with its duration
  (or log_statement = 'all')          every statement, without duration
Bind parameters are logged by default (log_parameter_max_length = -1); they
tell a loop over different values from repeated identical queries.
Formats: stderr with a log_line_prefix holding a timestamp (%m is best, %t
works with coarser grouping) and the process id (%p) or session id (%c);
csvlog; jsonlog. Gzipped files are read as they are.

Slow queries need only the usual setting: with log_min_duration_statement
at any value (250ms is common in production), every statement above it is
logged with its duration, and n1scan lists the shapes that took --slow or
more, with an index suggestion when --dsn is given.

Not available from logs: the proof of which query a loop came from (that
needs the rows, which only the proxy sees). The parent shown is the
statement the session ran just before the loop.

Examples:
  n1scan logs /var/log/postgresql/postgresql-18-main.log
  n1scan logs --format csv --db shop postgresql-*.csv.gz
  kubectl logs db-0 | n1scan logs --ci --report n1.md
  n1scan logs --dsn postgres://ro@db/shop pg.log     (adds index suggestions)

Flags:
`

func logsCmd(args []string) int {
	var f flags
	f.logs = true
	var format, onlyDB, onlyUser string
	fs := flag.NewFlagSet("n1scan logs", flag.ContinueOnError)
	fs.IntVar(&f.threshold, "threshold", 5, "repetitions of one query shape that count as N+1")
	fs.DurationVar(&f.gap, "gap", 200*time.Millisecond, "longest pause between repetitions of the same burst (at least 1.1s when the log has whole-second timestamps)")
	fs.DurationVar(&f.idleGap, "idle-gap", detect.DefaultIdleGap, "a session idle this long is between two requests: its bursts end (0 turns it off; at least 2.1s with whole-second timestamps)")
	fs.StringVar(&f.scope, "scope", "conn", "group repetitions per session (conn) or across all sessions (global)")
	fs.DurationVar(&f.slow, "slow", 100*time.Millisecond, "report query shapes with a logged duration at least this long (0 turns it off)")
	fs.BoolVar(&f.duplicates, "duplicates", false, "also report identical queries repeated with the same values")
	fs.BoolVar(&f.all, "all", false, "also report duplicate, parallel and pagination patterns")
	fs.Var(&f.ignore, "ignore", "regexp; skip query fingerprints that match (repeatable)")
	fs.StringVar(&f.dsn, "dsn", "", "connection string for read-only EXPLAIN (index suggestions); off when empty")
	fs.Float64Var(&f.minRows, "min-rows", 1000, "only suggest indexes for tables with at least this many rows")
	fs.BoolVar(&f.jsonOut, "json", false, "write findings as JSON lines to stdout")
	fs.BoolVar(&f.jsonQueries, "json-queries", false, "with --json, also write every statement")
	fs.BoolVar(&f.ci, "ci", false, "exit with status 1 if an N+1 was found (with --baseline: a new one)")
	fs.BoolVar(&f.noColor, "no-color", false, "disable colours")
	fs.BoolVar(&f.showValues, "show-values", false, "print literal values and parameters (hidden by default)")
	fs.Var(&f.reports, "report", "write a report to FILE when done: .md for Markdown, .html for a page, otherwise JSON (repeatable)")
	fs.StringVar(&f.configPath, "config", "", "query budgets file (default: .n1scan.yaml when it exists)")
	fs.StringVar(&f.baseline, "baseline", "", "compare with this report; with --ci only findings missing from it fail")
	fs.BoolVar(&f.updateBaseline, "update-baseline", false, "write the --baseline file from this run instead of comparing")
	addGateFlags(fs, &f.failOn, &f.failKinds, &f.allowGrowth)
	fs.StringVar(&format, "format", "auto", "log format: auto, stderr, csv or json")
	fs.StringVar(&onlyDB, "db", "", "only statements of this database (csvlog, jsonlog, or db=%d in log_line_prefix)")
	fs.StringVar(&onlyUser, "user", "", "only statements of this user (csvlog, jsonlog, or user=%u in log_line_prefix)")
	fs.Usage = func() {
		io.WriteString(fs.Output(), logsUsage)
		fs.PrintDefaults()
	}
	// accept flags after the file names too
	var files []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		files = append(files, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	switch format {
	case pglog.FormatAuto, pglog.FormatStderr, pglog.FormatCSV, pglog.FormatJSON:
	default:
		fmt.Fprintln(os.Stderr, "n1scan logs: --format must be auto, stderr, csv or json")
		return 2
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	opts, err := baseOptions(&f)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan logs:", err)
		return 2
	}
	opts.DSN = f.dsn

	// open everything first: a typo in the last file should not cost a long
	// read of the first ones
	type input struct {
		name string
		r    *bufio.Reader
		c    io.Closer
	}
	var ins []input
	defer func() {
		for _, in := range ins {
			if in.c != nil {
				in.c.Close()
			}
		}
	}()
	for _, name := range files {
		var rc io.ReadCloser = os.Stdin
		if name != "-" {
			fh, err := os.Open(name)
			if err != nil {
				fmt.Fprintln(os.Stderr, "n1scan logs:", err)
				return 2
			}
			rc = fh
		}
		br, err := pglog.Prepare(rc)
		if err != nil {
			rc.Close()
			fmt.Fprintf(os.Stderr, "n1scan logs: %s: %v\n", name, err)
			return 2
		}
		ins = append(ins, input{name: name, r: br, c: rc})
	}
	if head, _ := ins[0].r.Peek(64 << 10); pglog.WholeSeconds(head) && opts.Gap < 1100*time.Millisecond {
		opts.Gap = 1100 * time.Millisecond
		io.WriteString(os.Stderr, "n1scan logs: timestamps have whole seconds only (%t); grouping with --gap 1.1s. Use %m in log_line_prefix for finer grouping.\n")
	}
	if head, _ := ins[0].r.Peek(64 << 10); pglog.WholeSeconds(head) && opts.IdleGap > 0 && opts.IdleGap < 2100*time.Millisecond {
		// a timestamp can be off by up to a second: never split a session
		// on a pause that rounding made up
		opts.IdleGap = 2100 * time.Millisecond
	}

	p := printer{batch: true}
	if f.jsonOut {
		p.js = report.NewJSON(os.Stdout, f.jsonQueries)
	} else {
		p.text = report.NewText(os.Stdout, colorOK(os.Stdout, f.noColor))
	}
	a := app.Offline(opts, p)
	a.Summary.EmptyHint = "no statements found in the logs: set log_min_duration_statement = 0 (or log_statement = 'all')"
	n := 0
	var first, last time.Time
	rd := pglog.NewReader(func(q event.Query) {
		if first.IsZero() || q.Start.Before(first) {
			first = q.Start
		}
		if end := q.Start.Add(q.Duration); end.After(last) {
			last = end
		}
		if onlyDB != "" && q.Database != onlyDB {
			return
		}
		if onlyUser != "" && q.User != onlyUser {
			return
		}
		a.Feed(q)
		if n++; n%256 == 0 {
			a.Advance(q.Start)
		}
	})
	for _, in := range ins {
		if err := rd.Read(in.r, format); err != nil {
			fmt.Fprintf(os.Stderr, "n1scan logs: %s: %v\n", in.name, err)
			return 2
		}
	}
	if last.After(first) {
		a.Summary.Span = last.Sub(first)
	}
	for i := 0; i < rd.Sessions(); i++ {
		a.Summary.AddConn()
	}
	a.Stop()
	p.Summary(a.Summary)
	st := rd.Stats()
	if st.NoParams > 0 && st.WithParams == 0 {
		fmt.Fprintf(os.Stderr, "n1scan logs: %d prepared executions were logged without their parameters, so every repetition counts as a different value; check log_parameter_max_length\n", st.NoParams)
	}
	return finish(a, &f, "logs "+strings.Join(files, " "), nil, os.Stderr)
}
