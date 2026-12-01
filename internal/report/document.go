package report

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/fingerprint"
	"github.com/alex00010/n1scan/internal/hints"
)

// Schema identifies the report document format.
const Schema = "n1scan/report/v1"

// maxStatements caps the per-fingerprint execution list kept in a report.
const maxStatements = 500

// Document is the versioned report written by --report and read by diff and
// --baseline. Fields are only ever added within one schema version.
type Document struct {
	Schema             string         `json:"schema"`
	ToolVersion        string         `json:"tool_version"`
	FingerprintVersion int            `json:"fingerprint_version"`
	Command            string         `json:"command,omitempty"`
	ExitCode           *int           `json:"exit_code,omitempty"`
	Redacted           bool           `json:"redacted"`
	Started            time.Time      `json:"started"`
	ElapsedMS          float64        `json:"elapsed_ms"`
	Queries            int64          `json:"queries"`
	Connections        int64          `json:"connections"`
	Findings           []Finding      `json:"findings"`
	UniqueQueries      int            `json:"unique_queries"`
	SlowThresholdMS    float64        `json:"slow_threshold_ms,omitempty"`
	Statements         []Statement    `json:"statements,omitempty"`
	Routes             []RouteCount   `json:"routes,omitempty"`
	Budgets            []BudgetResult `json:"budgets,omitempty"`
}

// RouteCount counts the statements tagged with one route.
type RouteCount struct {
	Route   string `json:"route"`
	Queries int    `json:"queries"`
}

// BudgetResult is one limit of .n1scan.yaml checked against the run.
type BudgetResult struct {
	Budget string `json:"budget"`
	Index  int    `json:"index"` // position in the file, 1-based
	Metric string `json:"metric"`
	Limit  int    `json:"limit"`
	Actual int    `json:"actual"`
	OK     bool   `json:"ok"`
}

// BudgetFailures returns the exceeded limits.
func (d *Document) BudgetFailures() []BudgetResult {
	var out []BudgetResult
	for _, b := range d.Budgets {
		if !b.OK {
			out = append(out, b)
		}
	}
	return out
}

// Finding is one fingerprint flagged during the run.
type Finding struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Fingerprint string            `json:"fingerprint"`
	Example     string            `json:"example_sql"`
	Parent      string            `json:"parent_sql,omitempty"`
	Lineage     *event.Lineage    `json:"lineage,omitempty"`
	Route       string            `json:"route,omitempty"`
	Source      string            `json:"source,omitempty"`
	Fix         *hints.Hint       `json:"fix,omitempty"`
	Bursts      int               `json:"bursts"`
	Executions  int               `json:"executions"`
	MaxBurst    int               `json:"max_burst"`
	Distinct    int               `json:"distinct_values"`
	TotalMS     float64           `json:"total_ms"`
	Suggestion  *event.Suggestion `json:"suggestion,omitempty"`
	// slow findings only: executions over the threshold, the longest one
	// and the average of all executions of the shape
	SlowExecutions int     `json:"slow_executions,omitempty"`
	MaxMS          float64 `json:"max_ms,omitempty"`
	AvgMS          float64 `json:"avg_ms,omitempty"`
}

// Statement counts the executions of one fingerprint.
type Statement struct {
	Fingerprint string `json:"fingerprint"`
	Executions  int    `json:"executions"`
}

// FindingID is the stable identity of a finding: it depends only on the
// fingerprint format version and the fingerprint, never on timing or on the
// guessed parent, so it survives reruns.
func FindingID(fp string) string {
	h := sha1.Sum([]byte(strconv.Itoa(fingerprint.Version) + "\x00" + fp))
	return hex.EncodeToString(h[:6])
}

// SlowID is the stable identity of a slow finding. It differs from the N+1
// id of the same fingerprint, so one shape can be both without the two
// findings matching each other in a diff.
func SlowID(fp string) string { return FindingID("slow\x00" + fp) }

// Build turns a finished summary into a document.
func Build(s *Summary, toolVersion, command string, redacted bool) *Document {
	d := &Document{
		Schema:             Schema,
		ToolVersion:        toolVersion,
		FingerprintVersion: fingerprint.Version,
		Command:            command,
		Redacted:           redacted,
		Started:            s.Started.UTC().Truncate(time.Millisecond),
		ElapsedMS:          ms(time.Since(s.Started)),
		Findings:           []Finding{},
	}
	s.mu.Lock()
	d.Queries, d.Connections = s.Queries, s.Conns
	s.mu.Unlock()
	for _, e := range s.Entries() {
		d.Findings = append(d.Findings, Finding{
			ID:          FindingID(e.Fingerprint),
			Kind:        e.Kind,
			Fingerprint: e.Fingerprint,
			Example:     e.Example,
			Parent:      e.Parent,
			Lineage:     e.Lineage,
			Route:       e.Route,
			Source:      e.Source,
			Fix:         e.Fix,
			Bursts:      e.Bursts,
			Executions:  e.Executions,
			MaxBurst:    e.MaxBurst,
			Distinct:    e.Distinct,
			TotalMS:     ms(e.Total),
			Suggestion:  e.Suggestion,
		})
	}
	for _, e := range s.SlowEntries() {
		d.Findings = append(d.Findings, Finding{
			ID:             SlowID(e.Fingerprint),
			Kind:           event.KindSlow,
			Fingerprint:    e.Fingerprint,
			Example:        e.Example,
			Route:          e.Route,
			Source:         e.Source,
			Executions:     e.Executions,
			SlowExecutions: e.SlowExecutions,
			TotalMS:        ms(e.Total),
			MaxMS:          ms(e.Max),
			AvgMS:          ms(e.Avg()),
			Suggestion:     e.Suggestion,
		})
	}
	d.SlowThresholdMS = ms(s.SlowThreshold)
	st := s.Shapes()
	d.UniqueQueries = len(st)
	d.Routes = s.Routes()
	if len(d.Routes) > maxStatements {
		d.Routes = d.Routes[:maxStatements]
	}
	if len(st) > maxStatements {
		st = st[:maxStatements]
	}
	d.Statements = st
	return d
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Count returns how many findings have one of the kinds.
func (d *Document) Count(kinds ...string) int {
	n := 0
	for _, f := range d.Findings {
		for _, k := range kinds {
			if f.Kind == k {
				n++
			}
		}
	}
	return n
}

// Executions returns how many times a fingerprint ran, or -1 when unknown
// (not in the statement list).
func (d *Document) Executions(fp string) int {
	for _, f := range d.Findings {
		if f.Fingerprint == fp {
			return f.Executions
		}
	}
	for _, s := range d.Statements {
		if s.Fingerprint == fp {
			return s.Executions
		}
	}
	if len(d.Statements) < maxStatements {
		return 0
	}
	return -1
}

// WriteFile writes the document as indented JSON, as Markdown when the file
// name ends in .md, or as a self-contained HTML page for .html.
func (d *Document) WriteFile(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	switch low := strings.ToLower(path); {
	case strings.HasSuffix(low, ".md"):
		WriteMarkdown(f, d)
	case strings.HasSuffix(low, ".html"), strings.HasSuffix(low, ".htm"):
		err = WriteHTML(f, d)
	default:
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		err = enc.Encode(d)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// ErrInvalid marks a report that cannot be used for a comparison.
var ErrInvalid = errors.New("invalid report")

// ReadFile loads a report document.
func ReadFile(path string) (*Document, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d Document
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalid, path, err)
	}
	if d.Schema != Schema {
		return nil, fmt.Errorf("%w: %s: schema %q, this n1scan reads %q", ErrInvalid, path, d.Schema, Schema)
	}
	return &d, nil
}

// Change statuses.
const (
	StatusNew   = "new"
	StatusWorse = "worse"
	StatusSame  = "same"
	StatusFixed = "fixed"
)

// Change is one finding compared across two runs.
type Change struct {
	Status               string
	Kind                 string
	Fingerprint          string
	ID                   string
	Before               int // executions in the base run (-1 unknown)
	After                int // executions in the head run (-1 unknown)
	BaseBurst, HeadBurst int
	Finding              *Finding // head finding, or base finding when fixed
}

// CompareOptions tune Compare.
type CompareOptions struct {
	AllowGrowth           float64 // percent a known finding's largest burst may grow before it is "worse"
	AllowDifferentCommand bool
}

// Diff is the result of comparing a base run with a head run.
type Diff struct {
	Base, Head *Document
	Changes    []Change
	Problems   []string // reasons the comparison cannot be trusted (exit 2)
}

// Compare matches findings by id. A finding missing from the head run is
// "fixed"; it never fails a build.
func Compare(base, head *Document, opt CompareOptions) *Diff {
	df := &Diff{Base: base, Head: head}
	if base.FingerprintVersion != head.FingerprintVersion {
		df.Problems = append(df.Problems, fmt.Sprintf("fingerprint format differs (base %d, head %d): regenerate the baseline with this n1scan", base.FingerprintVersion, head.FingerprintVersion))
	}
	if head.Queries == 0 {
		df.Problems = append(df.Problems, "the new run captured no queries: the command did not connect through n1scan, so nothing was verified")
	}
	if base.Queries == 0 {
		df.Problems = append(df.Problems, "the base run captured no queries")
	}
	if !opt.AllowDifferentCommand && base.Command != "" && head.Command != "" && base.Command != head.Command {
		df.Problems = append(df.Problems, fmt.Sprintf("the runs used different commands (%q vs %q)", base.Command, head.Command))
	}
	if head.ExitCode != nil && *head.ExitCode != 0 {
		df.Problems = append(df.Problems, fmt.Sprintf("the new run's command exited with status %d, so its measurement may be incomplete", *head.ExitCode))
	}
	baseByID := map[string]*Finding{}
	for i := range base.Findings {
		baseByID[base.Findings[i].ID] = &base.Findings[i]
	}
	seen := map[string]bool{}
	for i := range head.Findings {
		h := &head.Findings[i]
		seen[h.ID] = true
		c := Change{Kind: h.Kind, Fingerprint: h.Fingerprint, ID: h.ID, After: h.Executions, HeadBurst: h.MaxBurst, Finding: h}
		if b := baseByID[h.ID]; b != nil {
			c.Before, c.BaseBurst = b.Executions, b.MaxBurst
			c.Status = StatusSame
			if float64(h.MaxBurst) > float64(b.MaxBurst)*(1+opt.AllowGrowth/100) {
				c.Status = StatusWorse
			}
		} else {
			c.Status = StatusNew
			c.Before = base.Executions(h.Fingerprint)
		}
		df.Changes = append(df.Changes, c)
	}
	for i := range base.Findings {
		b := &base.Findings[i]
		if seen[b.ID] {
			continue
		}
		df.Changes = append(df.Changes, Change{Status: StatusFixed, Kind: b.Kind, Fingerprint: b.Fingerprint, ID: b.ID,
			Before: b.Executions, After: head.Executions(b.Fingerprint), BaseBurst: b.MaxBurst, Finding: b})
	}
	return df
}

// Failing returns the changes that should fail a build. failOn is "new"
// (new findings), "worse" (new or grown) or "any" (every head finding).
func (df *Diff) Failing(failOn string, kinds []string) []Change {
	var out []Change
	for _, c := range df.Changes {
		if !hasKind(kinds, c.Kind) {
			continue
		}
		switch {
		case c.Status == StatusNew,
			c.Status == StatusWorse && (failOn == "worse" || failOn == "any"),
			c.Status == StatusSame && failOn == "any":
			out = append(out, c)
		}
	}
	return out
}

func hasKind(kinds []string, k string) bool {
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

// Counts returns how many changes have each status.
func (df *Diff) Counts() map[string]int {
	m := map[string]int{}
	for _, c := range df.Changes {
		m[c.Status]++
	}
	return m
}

func msStr(v float64) string { return Dur(time.Duration(v * float64(time.Millisecond))) }

func countStr(n int) string {
	if n < 0 {
		return "?"
	}
	return strconv.Itoa(n)
}

// WriteText prints a diff for a terminal or a CI log.
func (df *Diff) WriteText(w io.Writer) {
	c := df.Counts()
	fmt.Fprintf(w, "n1scan diff: %d new, %d worse, %d fixed, %d unchanged; queries %d -> %d\n",
		c[StatusNew], c[StatusWorse], c[StatusFixed], c[StatusSame], df.Base.Queries, df.Head.Queries)
	for _, ch := range df.Changes {
		if ch.Status == StatusSame {
			continue
		}
		label, _ := Label(ch.Kind)
		if ch.Kind == event.KindSlow && ch.Finding != nil {
			fmt.Fprintf(w, "  %-6s %-9s max %s  %s\n", strings.ToUpper(ch.Status), label, msStr(ch.Finding.MaxMS), Short(ch.Fingerprint, 160))
			continue
		}
		fmt.Fprintf(w, "  %-6s %-9s %s -> %s executions  %s\n", strings.ToUpper(ch.Status), label, countStr(ch.Before), countStr(ch.After), Short(ch.Fingerprint, 160))
	}
	for _, p := range df.Problems {
		fmt.Fprintf(w, "  NOT VERIFIED: %s\n", p)
	}
}

// Marker is the hidden HTML comment that identifies n1scan's PR comment.
const Marker = "<!-- n1scan-report -->"

func mdCell(s string, n int) string {
	s = Short(s, n)
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "|", "\\|")
	return "`" + s + "`"
}

func mdKind(k string) string {
	l, _ := Label(k)
	return l
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// mdFooter writes the budget results (if any) and the closing line.
func mdFooter(w io.Writer, d *Document) {
	mdBudgets(w, d)
	red := "values redacted"
	if !d.Redacted {
		red = "values shown"
	}
	fmt.Fprintf(w, "\n<sub>%s on %s in %s · %s · n1scan %s</sub>\n", plural(int(d.Queries), "query", "queries"), plural(int(d.Connections), "connection", "connections"), Dur(time.Duration(d.ElapsedMS*float64(time.Millisecond))), red, d.ToolVersion)
}

func mdDetails(w io.Writer, fs []*Finding) {
	if len(fs) == 0 {
		return
	}
	fmt.Fprint(w, "\n<details><summary>Details</summary>\n\n")
	for i, f := range fs {
		if f.Kind == event.KindSlow {
			fmt.Fprintf(w, "**%d. %s** `%s`, %s, max %s, avg %s\n\n```sql\n%s\n```\n", i+1, mdKind(f.Kind), f.ID, SlowCount(f.SlowExecutions, f.Executions), msStr(f.MaxMS), msStr(f.AvgMS), Short(f.Example, 1000))
		} else {
			fmt.Fprintf(w, "**%d. %s** `%s`, %s, largest burst %d\n\n```sql\n%s\n```\n", i+1, mdKind(f.Kind), f.ID, plural(f.Executions, "execution", "executions"), f.MaxBurst, Short(f.Example, 1000))
		}
		if wh := Where(f.Route, f.Source); wh != "" {
			fmt.Fprintf(w, "In `%s`\n\n", strings.ReplaceAll(wh, "`", "'"))
		}
		if f.Parent != "" {
			fmt.Fprintf(w, "Runs after:\n\n```sql\n%s\n```\n", Short(f.Parent, 1000))
			if f.Lineage != nil {
				fmt.Fprintf(w, "%s\n\n", LineageText(f.Lineage))
			}
		}
		if f.Fix != nil {
			fmt.Fprintf(w, "Suggested %s: %s", FixLabel(f.Fix), f.Fix.Fix)
			if f.Fix.Docs != "" {
				fmt.Fprintf(w, " ([docs](%s))", f.Fix.Docs)
			}
			fmt.Fprint(w, "\n\n")
		}
		if sg := f.Suggestion; sg != nil && sg.DDL != "" {
			fmt.Fprintf(w, "Suggested index (not applied; %s):\n\n```sql\n%s\n```\n", sg.Reason, sg.DDL)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprint(w, "</details>\n")
}

func mdBudgets(w io.Writer, d *Document) {
	bad := d.BudgetFailures()
	if len(bad) == 0 {
		if len(d.Budgets) > 0 {
			fmt.Fprintf(w, "\nQuery budgets: all %d limits met.\n", len(d.Budgets))
		}
		return
	}
	fmt.Fprintf(w, "\n**Query budget exceeded** (`.n1scan.yaml`):\n\n| Budget | Limit | Allowed | Actual |\n|---|---|---:|---:|\n")
	for _, b := range bad {
		fmt.Fprintf(w, "| %s | `%s` | %d | %d |\n", strings.ReplaceAll(b.Budget, "|", "\\|"), b.Metric, b.Limit, b.Actual)
	}
}

// WriteMarkdown renders a single run as a PR comment / step summary.
func WriteMarkdown(w io.Writer, d *Document) {
	fmt.Fprintln(w, Marker)
	n := d.Count(event.KindNPlusOne)
	switch {
	case d.Queries == 0:
		fmt.Fprint(w, "### n1scan: nothing measured\n\nNo queries went through the proxy. Check that the command reads the connection string n1scan rewrites (`DATABASE_URL` by default, `--env` to change it).\n")
		mdFooter(w, d)
		return
	case len(d.Findings) == 0:
		fmt.Fprint(w, "### n1scan: no N+1 queries found\n")
		mdFooter(w, d)
		return
	case n > 0:
		fmt.Fprintf(w, "### n1scan: %s found\n\n", plural(n, "N+1 query", "N+1 queries"))
	default:
		fmt.Fprintf(w, "### n1scan: no N+1 queries, %s\n\n", plural(len(d.Findings), "other finding", "other findings"))
	}
	var fs, slow []*Finding
	for i := range d.Findings {
		f := &d.Findings[i]
		if f.Kind == event.KindSlow {
			slow = append(slow, f)
			continue
		}
		if len(fs) == 0 {
			fmt.Fprint(w, "| Kind | Query | Executions | Largest burst | Time |\n|---|---|---:|---:|---:|\n")
		}
		fs = append(fs, f)
		fmt.Fprintf(w, "| %s | %s | %d | %d | %.1f ms |\n", mdKind(f.Kind), mdCell(f.Fingerprint, 120), f.Executions, f.MaxBurst, f.TotalMS)
	}
	if len(slow) > 0 {
		head := "Slow queries"
		if d.SlowThresholdMS > 0 {
			head += " (an execution took " + msStr(d.SlowThresholdMS) + " or more)"
		}
		if len(fs) > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "**%s**\n\n| Query | Slow / all | Max | Avg | Time |\n|---|---:|---:|---:|---:|\n", head)
		for _, f := range slow {
			fmt.Fprintf(w, "| %s | %d / %d | %s | %s | %.1f ms |\n", mdCell(f.Fingerprint, 120), f.SlowExecutions, f.Executions, msStr(f.MaxMS), msStr(f.AvgMS), f.TotalMS)
		}
	}
	mdDetails(w, append(fs, slow...))
	mdFooter(w, d)
}

// WriteMarkdown renders a comparison as a PR comment / step summary.
func (df *Diff) WriteMarkdown(w io.Writer, failOn string, kinds []string) {
	fmt.Fprintln(w, Marker)
	c := df.Counts()
	failing := df.Failing(failOn, kinds)
	title := "no new N+1 queries"
	if len(failing) > 0 {
		title = plural(len(failing), "new problem", "new problems")
	}
	if len(df.Problems) > 0 {
		title = "not verified"
	}
	fmt.Fprintf(w, "### n1scan: %s\n\n", title)
	for _, p := range df.Problems {
		fmt.Fprintf(w, "> **Not verified:** %s\n\n", p)
	}
	fmt.Fprintf(w, "%d new · %d worse · %d fixed · %d unchanged · queries %d → %d\n\n", c[StatusNew], c[StatusWorse], c[StatusFixed], c[StatusSame], df.Base.Queries, df.Head.Queries)
	var rows []Change
	for _, ch := range df.Changes {
		if ch.Status != StatusSame {
			rows = append(rows, ch)
		}
	}
	if len(rows) > 0 {
		fmt.Fprint(w, "| Status | Kind | Query | Before | After |\n|---|---|---|---:|---:|\n")
		var fs []*Finding
		for _, ch := range rows {
			fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", ch.Status, mdKind(ch.Kind), mdCell(ch.Fingerprint, 120), countStr(ch.Before), countStr(ch.After))
			if ch.Status != StatusFixed {
				fs = append(fs, ch.Finding)
			}
		}
		mdDetails(w, fs)
	}
	mdFooter(w, df.Head)
}

// WriteJSON writes a machine-readable diff.
func (df *Diff) WriteJSON(w io.Writer, failOn string, kinds []string) error {
	type row struct {
		Status      string `json:"status"`
		ID          string `json:"id"`
		Kind        string `json:"kind"`
		Fingerprint string `json:"fingerprint"`
		Before      int    `json:"before"`
		After       int    `json:"after"`
		Failing     bool   `json:"failing"`
	}
	fail := map[string]bool{}
	for _, c := range df.Failing(failOn, kinds) {
		fail[c.ID] = true
	}
	out := struct {
		Schema        string   `json:"schema"`
		Verified      bool     `json:"verified"`
		Problems      []string `json:"problems,omitempty"`
		QueriesBefore int64    `json:"queries_before"`
		QueriesAfter  int64    `json:"queries_after"`
		Changes       []row    `json:"changes"`
	}{Schema: "n1scan/diff/v1", Verified: len(df.Problems) == 0, Problems: df.Problems, QueriesBefore: df.Base.Queries, QueriesAfter: df.Head.Queries, Changes: []row{}}
	for _, c := range df.Changes {
		out.Changes = append(out.Changes, row{c.Status, c.ID, c.Kind, c.Fingerprint, c.Before, c.After, fail[c.ID]})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
