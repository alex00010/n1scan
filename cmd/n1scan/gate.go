package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/alex00010/n1scan/internal/app"
	"github.com/alex00010/n1scan/internal/config"
	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/report"
)

func addGateFlags(fs *flag.FlagSet, failOn, failKinds *string, allowGrowth *float64) {
	fs.StringVar(failOn, "fail-on", "new", "with a baseline, what fails: new, worse (new or grown) or any")
	fs.StringVar(failKinds, "fail-kinds", "n+1", "comma-separated finding kinds that can fail: n+1, batchable, duplicate, slow")
	fs.Float64Var(allowGrowth, "allow-growth", 20, "percent a known finding's largest burst may grow before it counts as worse")
}

func kindList(s string) ([]string, error) {
	var out []string
	for _, k := range strings.Split(s, ",") {
		k = strings.TrimSpace(k)
		switch k {
		case "":
		case event.KindNPlusOne, event.KindBatchable, event.KindDuplicate, event.KindParallel, event.KindPagination, event.KindSlow:
			out = append(out, k)
		default:
			return nil, fmt.Errorf("--fail-kinds: unknown kind %q (n+1, batchable, duplicate, parallel, pagination, slow)", k)
		}
	}
	return out, nil
}

func checkGate(failOn string) error {
	switch failOn {
	case "new", "worse", "any":
		return nil
	}
	return fmt.Errorf("--fail-on must be new, worse or any")
}

func validate(f *flags) error {
	if f.slow < 0 {
		return fmt.Errorf("--slow cannot be negative (0 turns it off)")
	}
	if f.idleGap < 0 {
		return fmt.Errorf("--idle-gap cannot be negative (0 turns it off)")
	}
	if _, err := kindList(f.failKinds); err != nil {
		return err
	}
	if err := checkGate(f.failOn); err != nil {
		return err
	}
	if f.updateBaseline && f.baseline == "" {
		return fmt.Errorf("--update-baseline needs --baseline FILE")
	}
	path := f.configPath
	if path == "" {
		if _, err := os.Stat(config.DefaultPath); err == nil {
			path = config.DefaultPath
		}
	}
	if path != "" {
		c, err := config.Load(path)
		if err != nil {
			return fmt.Errorf("--config: %w", err)
		}
		f.cfg = c
	}
	return nil
}

const diffUsage = `Usage: n1scan diff [flags] BASE.json HEAD.json

Compares two reports written with --report, matching findings by id.
Exit status: 0 no new problems; 1 new findings (with --fail-on worse, also
grown ones); 2 the comparison cannot be trusted, for example because HEAD
captured no queries or the two runs used different commands.

Flags:
`

func diffCmd(args []string) int {
	fs := flag.NewFlagSet("n1scan diff", flag.ContinueOnError)
	var failOn, failKinds, format string
	var allowGrowth float64
	var anyCmd bool
	addGateFlags(fs, &failOn, &failKinds, &allowGrowth)
	fs.StringVar(&format, "format", "text", "output: text, md or json")
	fs.BoolVar(&anyCmd, "allow-different-command", false, "compare reports even when they ran different commands")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), diffUsage)
		fs.PrintDefaults()
	}
	// accept flags after the file names too: n1scan diff a.json b.json --format md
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
	if len(files) != 2 {
		fs.Usage()
		return 2
	}
	kinds, err := kindList(failKinds)
	if err == nil {
		err = checkGate(failOn)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan diff:", err)
		return 2
	}
	base, err := report.ReadFile(files[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan diff:", err)
		return 2
	}
	head, err := report.ReadFile(files[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "n1scan diff:", err)
		return 2
	}
	df := report.Compare(base, head, report.CompareOptions{AllowGrowth: allowGrowth, AllowDifferentCommand: anyCmd})
	switch format {
	case "md", "markdown":
		df.WriteMarkdown(os.Stdout, failOn, kinds)
	case "json":
		df.WriteJSON(os.Stdout, failOn, kinds)
	case "text":
		df.WriteText(os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, "n1scan diff: --format must be text, md or json")
		return 2
	}
	if len(df.Problems) > 0 {
		return 2
	}
	if len(df.Failing(failOn, kinds)) > 0 {
		return 1
	}
	return 0
}

// finish writes reports, applies --ci and the baseline, and returns the exit
// status of a finished session (a failing child command is handled by the
// caller).
func finish(a *app.App, f *flags, command string, childCode *int, log io.Writer) int {
	doc := report.Build(a.Summary, version, command, !f.showValues)
	doc.ExitCode = childCode
	code := 0
	if f.cfg != nil {
		doc.Budgets = f.cfg.Evaluate(doc)
		if bad := doc.BudgetFailures(); len(bad) > 0 {
			for _, b := range bad {
				fmt.Fprintf(log, "n1scan: query budget exceeded: %s %s %d > %d\n", b.Budget, b.Metric, b.Actual, b.Limit)
			}
			if f.ci && f.cfg.Mode == "fail" {
				code = 1
			}
		}
	}
	for _, path := range f.reports {
		if err := doc.WriteFile(path); err != nil {
			fmt.Fprintln(os.Stderr, "n1scan: --report:", err)
			code = 2
		}
	}
	kinds, _ := kindList(f.failKinds)
	switch {
	case f.baseline != "" && f.updateBaseline:
		if doc.Queries == 0 {
			fmt.Fprintln(log, "n1scan: not writing the baseline: nothing was measured")
			return 2
		}
		if err := doc.WriteFile(f.baseline); err != nil {
			fmt.Fprintln(os.Stderr, "n1scan: --baseline:", err)
			return 2
		}
		fmt.Fprintf(log, "n1scan: baseline written to %s (%s)\n", f.baseline, plural(len(doc.Findings), "finding", "findings"))
		return code
	case f.baseline != "":
		base, err := report.ReadFile(f.baseline)
		if err != nil {
			fmt.Fprintf(os.Stderr, "n1scan: --baseline: %v (create it with --update-baseline)\n", err)
			return 2
		}
		// a baseline is often written by a different command (locally, or by
		// the action, which wraps the command in bash -c)
		df := report.Compare(base, doc, report.CompareOptions{AllowGrowth: f.allowGrowth, AllowDifferentCommand: true})
		df.WriteText(log)
		for _, path := range f.reports {
			if strings.HasSuffix(strings.ToLower(path), ".md") {
				if w, err := os.Create(path); err == nil {
					df.WriteMarkdown(w, f.failOn, kinds)
					w.Close()
				}
			}
		}
		if bad := df.Failing(f.failOn, kinds); f.ci && len(bad) > 0 {
			fmt.Fprintf(log, "n1scan: failing: %s not in the baseline %s (--ci)\n", plural(len(bad), "finding", "findings"), f.baseline)
			code = 1
		}
		if f.ci && len(df.Problems) > 0 && code == 0 {
			code = 2
		}
	default:
		if n := doc.Count(kinds...); f.ci && n > 0 {
			fmt.Fprintf(log, "n1scan: failing because %s found (--ci)\n", plural(n, "finding was", "findings were"))
			code = 1
		}
	}
	if doc.Queries == 0 && f.logs {
		fmt.Fprintln(log, "n1scan: no statements found in the logs, so nothing was measured; the server needs log_min_duration_statement = 0 or log_statement = 'all' (see n1scan logs -h)")
		if f.ci && code == 0 {
			code = 2
		}
	} else if doc.Queries == 0 {
		hint := "point your app at the proxy"
		if f.envVar != "" {
			hint = "does the command read the connection string from $" + f.envVar + "? (--env changes it)"
		}
		fmt.Fprintln(log, "n1scan: no queries went through the proxy, so nothing was measured; "+hint)
		if f.ci && code == 0 {
			code = 2
		}
	}
	return code
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
