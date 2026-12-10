// Command n1scan is a local PostgreSQL proxy that spots N+1 queries and
// suggests indexes, without changing your application's code.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/app"
	"github.com/alex00010/n1scan/internal/config"
	"github.com/alex00010/n1scan/internal/detect"
	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
	"github.com/alex00010/n1scan/internal/tui"
	"github.com/mattn/go-isatty"
)

var version = "dev"

const usage = `n1scan - find N+1 and slow queries by watching your app's PostgreSQL traffic.

Usage:
  n1scan [flags]                 run the proxy (live screen in a terminal)
  n1scan run [flags] -- CMD...   run CMD with $DATABASE_URL pointed at the proxy,
                                 print a report when it exits
  n1scan logs [flags] FILE...    find N+1 and slow queries in PostgreSQL server logs
                                 (staging or production, no proxy needed)
  n1scan diff [flags] BASE HEAD  compare two reports written with --report
  n1scan demo                    see it work in seconds (simulated database)
  n1scan mcp                     MCP server over stdio for coding agents
  n1scan version

Point your app at the proxy (default 127.0.0.1:5433) with sslmode=disable.
The proxy forwards everything unchanged to --upstream.

Examples:
  n1scan --dsn postgres://me:pw@localhost:5432/app
  n1scan run --ci -- npm test
  n1scan run --env DB_URL -- go test ./...
  n1scan run --ci --baseline n1scan.baseline.json -- pytest
  n1scan run --report before.json -- npm test     (then fix the code)
  n1scan run --report after.json -- npm test
  n1scan diff before.json after.json

Values are hidden in every output unless you pass --show-values.
Exit status: 0 clean; 1 findings with --ci (or new ones against --baseline);
2 bad usage, or nothing measured with --ci. With run, a failing CMD's status
is returned as is.

Flags:
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type flags struct {
	listen, upstream, upstreamSSL, dsn, scope, envVar string
	threshold                                         int
	gap, slow, idleGap                                time.Duration
	minRows                                           float64
	duplicates, noExplain, jsonOut, jsonQueries       bool
	logMode, ci, allowRemote, noColor                 bool
	showValues, updateBaseline, all                   bool
	ignore, reports                                   stringList
	baseline, failOn, failKinds, configPath           string
	cfg                                               *config.Config
	allowGrowth                                       float64
	logs                                              bool // n1scan logs: input is server logs, not the proxy
}

func newFlagSet(name string, f *flags, run bool) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&f.listen, "listen", "127.0.0.1:5433", "address the proxy listens on (loopback only unless --allow-remote)")
	fs.StringVar(&f.upstream, "upstream", "", "host:port of the real PostgreSQL server (default: from --dsn, else 127.0.0.1:5432)")
	fs.StringVar(&f.upstreamSSL, "upstream-ssl", "", "TLS to the upstream: disable, prefer, require, verify-full (default: from --dsn, else disable)")
	fs.StringVar(&f.dsn, "dsn", "", "connection string of the real server, used for read-only EXPLAIN (index suggestions)")
	fs.IntVar(&f.threshold, "threshold", 5, "repetitions of one query shape that count as N+1")
	fs.DurationVar(&f.gap, "gap", 200*time.Millisecond, "longest pause between repetitions of the same burst")
	fs.DurationVar(&f.idleGap, "idle-gap", detect.DefaultIdleGap, "a connection idle this long is between two requests: its bursts end (0 turns it off)")
	fs.DurationVar(&f.slow, "slow", 100*time.Millisecond, "report query shapes with an execution at least this long (0 turns it off)")
	fs.StringVar(&f.scope, "scope", "conn", "group repetitions per connection (conn) or across all connections (global)")
	fs.BoolVar(&f.duplicates, "duplicates", false, "also report identical queries repeated with the same values")
	fs.BoolVar(&f.all, "all", false, "also report duplicate, parallel (independent requests) and pagination patterns")
	fs.Var(&f.ignore, "ignore", "regexp; skip query fingerprints that match (repeatable)")
	fs.Float64Var(&f.minRows, "min-rows", 1000, "only suggest indexes for tables with at least this many rows")
	fs.BoolVar(&f.noExplain, "no-explain", false, "never run EXPLAIN")
	fs.BoolVar(&f.jsonOut, "json", false, "write findings as JSON lines to stdout")
	fs.BoolVar(&f.jsonQueries, "json-queries", false, "with --json, also write every query")
	fs.BoolVar(&f.logMode, "log", false, "plain log output instead of the live screen")
	fs.BoolVar(&f.ci, "ci", false, "exit with status 1 if an N+1 was found (with --baseline: a new one)")
	fs.BoolVar(&f.allowRemote, "allow-remote", false, "allow listening on a non-loopback address (exposes query text)")
	fs.BoolVar(&f.noColor, "no-color", false, "disable colours")
	fs.BoolVar(&f.showValues, "show-values", false, "print literal values and query parameters (hidden by default)")
	fs.Var(&f.reports, "report", "write a report to FILE when done: .md for Markdown, .html for a page, otherwise JSON (repeatable)")
	fs.StringVar(&f.configPath, "config", "", "query budgets file (default: .n1scan.yaml when it exists)")
	fs.StringVar(&f.baseline, "baseline", "", "compare with this report; with --ci only findings missing from it fail")
	fs.BoolVar(&f.updateBaseline, "update-baseline", false, "write the --baseline file from this run instead of comparing")
	addGateFlags(fs, &f.failOn, &f.failKinds, &f.allowGrowth)
	if run {
		fs.StringVar(&f.envVar, "env", "DATABASE_URL", "environment variable holding the connection string to rewrite")
	}
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	return fs
}

func main() {
	os.Exit(realMain(os.Args[1:]))
}

func realMain(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-version":
			fmt.Println("n1scan", version)
			return 0
		case "run":
			return runCmd(args[1:])
		case "diff":
			return diffCmd(args[1:])
		case "logs":
			return logsCmd(args[1:])
		case "demo":
			return demoCmd(args[1:])
		case "mcp":
			return mcpCmd(args[1:])
		case "help", "--help", "-help", "-h":
			var f flags
			fs := newFlagSet("n1scan", &f, false)
			fs.SetOutput(os.Stdout)
			fs.Usage()
			return 0
		}
		if !strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(os.Stderr, "n1scan: unknown command %q (commands: run, logs, diff, demo, mcp, version, help)\n", args[0])
			return 2
		}
	}
	return proxyCmd(args)
}

func compileIgnore(list []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, s := range list {
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("--ignore %q: %w", s, err)
		}
		out = append(out, re)
	}
	return out, nil
}

func baseOptions(f *flags) (app.Options, error) {
	ign, err := compileIgnore(f.ignore)
	if err != nil {
		return app.Options{}, err
	}
	if f.scope != "conn" && f.scope != "global" {
		return app.Options{}, fmt.Errorf("--scope must be conn or global")
	}
	if err := validate(f); err != nil {
		return app.Options{}, err
	}
	return app.Options{
		Listen:      f.listen,
		AllowRemote: f.allowRemote,
		Threshold:   f.threshold,
		Gap:         f.gap,
		IdleGap:     idleGap(f.idleGap),
		Scope:       f.scope,
		Duplicates:  f.duplicates,
		All:         f.all,
		Ignore:      ign,
		MinRows:     f.minRows,
		Slow:        f.slow,
		Redact:      !f.showValues,
	}, nil
}

// idleGap maps the --idle-gap flag to the detector's setting, where 0 means
// the default and a negative value turns the split off.
func idleGap(v time.Duration) time.Duration {
	if v == 0 {
		return -1
	}
	return v
}

// printer adapts report writers to app.Sink.
type printer struct {
	text *report.Text
	js   *report.JSON
	// batch: text findings are not printed as they happen (n1scan logs reads
	// a whole log at once), only in the summary
	batch bool
}

func (p printer) Conn(int64, bool, map[string]string) {}
func (p printer) Query(q event.Query) {
	if p.js != nil {
		p.js.Query(q)
	}
}
func (p printer) Finding(f event.Finding) {
	if p.js != nil {
		p.js.Finding(f)
	}
	if p.text != nil && !p.batch {
		p.text.Finding(f)
	}
}
func (p printer) Suggestion(fp string, s *event.Suggestion) {
	if p.js != nil {
		p.js.Suggestion(fp, s)
	}
	if p.text != nil && !p.batch {
		p.text.Suggestion(fp, s)
	}
}
func (p printer) Summary(s *report.Summary) {
	if p.js != nil {
		p.js.Summary(s)
	}
	if p.text != nil {
		p.text.Summary(s)
	}
}

func colorOK(w *os.File, noColor bool) bool {
	return !noColor && os.Getenv("NO_COLOR") == "" && isatty.IsTerminal(w.Fd())
}

func proxyCmd(args []string) int {
	var f flags
	fs := newFlagSet("n1scan", &f, false)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	opts, err := baseOptions(&f)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan:", err)
		return 2
	}
	opts.Upstream = f.upstream
	opts.UpstreamSSL = f.upstreamSSL
	if f.dsn != "" {
		rw, err := app.RewriteDSN(f.dsn, f.listen)
		if err != nil {
			fmt.Fprintln(os.Stderr, "n1scan: --dsn:", err)
			return 2
		}
		if opts.Upstream == "" {
			opts.Upstream = rw.Upstream
		}
		if opts.UpstreamSSL == "" {
			opts.UpstreamSSL = rw.UpstreamSSL
		}
		if !f.noExplain {
			opts.DSN = rw.ExplainDSN
		}
	}
	if opts.Upstream == "" {
		opts.Upstream = "127.0.0.1:5432"
	}

	useTUI := !f.jsonOut && !f.logMode && isatty.IsTerminal(os.Stdout.Fd()) && isatty.IsTerminal(os.Stdin.Fd())
	if useTUI {
		return runTUI(opts, &f)
	}

	var p printer
	logger := log.New(os.Stderr, "", log.LstdFlags)
	opts.Logf = logger.Printf
	if f.jsonOut {
		p.js = report.NewJSON(os.Stdout, f.jsonQueries)
	} else {
		p.text = report.NewText(os.Stdout, colorOK(os.Stdout, f.noColor))
	}
	a, err := app.Start(opts, p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "n1scan %s listening on %s -> %s (explain: %s). Ctrl+C to stop.\n", version, a.Addr(), opts.Upstream, onOff(opts.DSN != ""))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	select {
	case <-sig:
	case err := <-a.Served():
		if err != nil {
			fmt.Fprintln(os.Stderr, "n1scan:", err)
		}
	}
	a.Stop()
	p.Summary(a.Summary)
	return finish(a, &f, "", nil, os.Stderr)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off (pass --dsn to get index suggestions)"
}

func runTUI(opts app.Options, f *flags) int {
	header := fmt.Sprintf("%s → %s", opts.Listen, opts.Upstream)
	prog, sink := tui.New(header)
	logBuf := &lineBuf{}
	opts.Logf = func(format string, args ...any) { fmt.Fprintf(logBuf, format+"\n", args...) }
	a, err := app.Start(opts, sink)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan:", err)
		return 1
	}
	if _, err := prog.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "n1scan:", err)
	}
	a.Stop()
	report.NewText(os.Stdout, colorOK(os.Stdout, f.noColor)).Summary(a.Summary)
	if s := logBuf.String(); s != "" {
		fmt.Fprint(os.Stderr, s)
	}
	return finish(a, f, "", nil, os.Stderr)
}

// lineBuf collects log lines from proxy goroutines while the live screen owns
// the terminal.
type lineBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lineBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lineBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func runCmd(args []string) int {
	var f flags
	fs := newFlagSet("n1scan run", &f, true)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "n1scan run: missing command, e.g. n1scan run -- npm test")
		return 2
	}
	opts, err := baseOptions(&f)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan:", err)
		return 2
	}
	src := f.dsn
	if src == "" {
		src = os.Getenv(f.envVar)
	}
	if src == "" {
		fmt.Fprintf(os.Stderr, "n1scan run: $%s is empty; set it or pass --dsn\n", f.envVar)
		return 2
	}
	// pick a free port when the default one is taken
	if f.listen == "127.0.0.1:5433" {
		if ln, err := net.Listen("tcp", f.listen); err == nil {
			ln.Close()
		} else {
			opts.Listen = "127.0.0.1:0"
		}
	}
	rw, err := app.RewriteDSN(src, opts.Listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "n1scan run: $%s: %v\n", f.envVar, err)
		return 2
	}
	opts.Upstream = rw.Upstream
	if f.upstream != "" {
		opts.Upstream = f.upstream
	}
	opts.UpstreamSSL = rw.UpstreamSSL
	if f.upstreamSSL != "" {
		opts.UpstreamSSL = f.upstreamSSL
	}
	if !f.noExplain {
		opts.DSN = rw.ExplainDSN
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	opts.Logf = logger.Printf

	var p printer
	if f.jsonOut {
		p.js = report.NewJSON(os.Stdout, f.jsonQueries)
	} else {
		p.text = report.NewText(os.Stderr, colorOK(os.Stderr, f.noColor))
	}
	a, err := app.Start(opts, p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan:", err)
		return 1
	}
	if opts.Listen != a.Addr() {
		rw, _ = app.RewriteDSN(src, a.Addr())
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	if f.jsonOut {
		cmd.Stdout = os.Stderr // keep stdout for JSON
	}
	cmd.Env = append(os.Environ(), f.envVar+"="+rw.ClientDSN, "N1SCAN=1")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		for range sig {
			// the child gets the console's Ctrl+C too; just keep running
		}
	}()
	runErr := cmd.Run()
	signal.Stop(sig)
	a.Stop()
	p.Summary(a.Summary)

	code := 0
	var ee *exec.ExitError
	switch {
	case errors.As(runErr, &ee):
		code = ee.ExitCode()
	case runErr != nil:
		fmt.Fprintln(os.Stderr, "n1scan run:", runErr)
		code = 127
	}
	gate := finish(a, &f, strings.Join(cmdArgs, " "), &code, os.Stderr)
	if code != 0 {
		fmt.Fprintf(os.Stderr, "n1scan: the command exited with status %d\n", code)
		return code
	}
	return gate
}

var _ io.Writer = (*lineBuf)(nil)
