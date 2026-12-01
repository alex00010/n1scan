package report

import (
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/alex00010/n1scan/internal/event"
)

// WriteHTML renders a run as one self-contained page: no scripts, no
// external files, light and dark themes. It is the file to keep as a CI
// artifact or to send to someone who will not read JSON.
func WriteHTML(w io.Writer, d *Document) error {
	var loops, slow []Finding
	for _, f := range d.Findings {
		if f.Kind == event.KindSlow {
			slow = append(slow, f)
		} else {
			loops = append(loops, f)
		}
	}
	top := d.Statements
	if len(top) > 15 {
		top = top[:15]
	}
	routes := d.Routes
	if len(routes) > 15 {
		routes = routes[:15]
	}
	return htmlPage.Execute(w, struct {
		D       *Document
		Loops   []Finding
		Slow    []Finding
		NPlus   int
		Top     []Statement
		Routes  []RouteCount
		Elapsed string
		Failing int
	}{d, loops, slow, d.Count(event.KindNPlusOne), top, routes, Dur(time.Duration(d.ElapsedMS * float64(time.Millisecond))), len(d.BudgetFailures())})
}

var htmlFuncs = template.FuncMap{
	"label":   func(k string) string { l, _ := Label(k); return l },
	"kindcss": func(k string) string { return strings.NewReplacer("+", "", " ", "").Replace(k) },
	"short":   func(s string, n int) string { return Short(s, n) },
	"ms":      msStr,
	"lineage": func(l *event.Lineage) string { return LineageText(l) },
	"where":   Where,
	"fixlbl":  FixLabel,
	"slowcnt": SlowCount,
	"utc":     func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"plural":  plural,
	"int64":   func(n int64) int { return int(n) },
	"deref":   func(p *int) int { return *p },
	"sub":     func(a, b int) int { return a - b },
}

var htmlPage = template.Must(template.New("report").Funcs(htmlFuncs).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>n1scan report</title>
<style>
:root{--bg:#fff;--fg:#1d1f24;--muted:#5f6672;--line:#e3e6eb;--card:#f6f7f9;--code:#f1f3f6;--n1:#c4302b;--slow:#2f6fd6;--other:#8a5a00;--ok:#1d7f3f;--bad:#c4302b}
@media (prefers-color-scheme: dark){:root{--bg:#121417;--fg:#e6e8eb;--muted:#9aa1ab;--line:#2a2e35;--card:#1a1d22;--code:#1f2329;--n1:#ff6b63;--slow:#6ea8ff;--other:#e0b050;--ok:#4cc27a;--bad:#ff6b63}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px}
.meta{color:var(--muted);font-size:13px;margin:0 0 20px;word-break:break-word}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px}
.card b{display:block;font-size:24px}.card span{color:var(--muted);font-size:13px}
.table{width:100%;border-collapse:collapse;font-size:14px}
.table th,.table td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
.table th{color:var(--muted);font-weight:600}.num{text-align:right!important;white-space:nowrap}
.scroll{overflow-x:auto}
code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}
pre{background:var(--code);border-radius:6px;padding:10px;margin:6px 0;white-space:pre-wrap;word-break:break-word}
td code{word-break:break-word}
.badge{display:inline-block;font-size:12px;font-weight:700;padding:1px 7px;border-radius:10px;border:1px solid currentColor;white-space:nowrap}
.k-n1{color:var(--n1)}.k-slow{color:var(--slow)}.k-batchable,.k-duplicate,.k-parallel,.k-pagination{color:var(--other)}
details{margin:4px 0 0}summary{cursor:pointer;color:var(--muted);font-size:13px}
.d{padding:4px 0 8px}.d p{margin:6px 0}.lbl{color:var(--muted);font-size:13px}
.ok{color:var(--ok)}.bad{color:var(--bad)}
footer{margin-top:36px;color:var(--muted);font-size:12px}
a{color:var(--slow)}
.table tr.dt td{border-bottom:1px solid var(--line);padding-top:0}.table tr.hd td{border-bottom:0}
@media (max-width:640px){.sm-hide{display:none}.table th,.table td{padding:6px 4px}}
</style>
</head>
<body><main>
<h1>n1scan report</h1>
<p class="meta">{{if .D.Command}}<code>{{.D.Command}}</code> · {{end}}{{utc .D.Started}} · {{plural (int64 .D.Queries) "query" "queries"}} on {{plural (int64 .D.Connections) "connection" "connections"}} in {{.Elapsed}} · {{if .D.Redacted}}values redacted{{else}}values shown{{end}} · n1scan {{.D.ToolVersion}}{{if .D.ExitCode}}{{if ne (deref .D.ExitCode) 0}} · <span class="bad">the command exited with status {{deref .D.ExitCode}}</span>{{end}}{{end}}</p>
{{if eq .D.Queries 0}}<p class="bad">No queries went through n1scan: nothing was measured.</p>{{else}}
<div class="cards">
<div class="card"><b class="{{if .NPlus}}bad{{else}}ok{{end}}">{{.NPlus}}</b><span>N+1 queries</span></div>
<div class="card"><b>{{len .Slow}}</b><span>slow queries{{if .D.SlowThresholdMS}} (≥ {{ms .D.SlowThresholdMS}}){{end}}</span></div>
<div class="card"><b>{{sub (len .Loops) .NPlus}}</b><span>other findings</span></div>
<div class="card"><b>{{.D.UniqueQueries}}</b><span>query shapes</span></div>
{{if .D.Budgets}}<div class="card"><b class="{{if .Failing}}bad{{else}}ok{{end}}">{{if .Failing}}{{.Failing}} over{{else}}all met{{end}}</b><span>query budgets</span></div>{{end}}
</div>
{{if .D.Budgets}}<h2>Query budgets</h2>
<div class="scroll"><table class="table"><tr><th>Budget</th><th>Limit</th><th class="num">Allowed</th><th class="num">Actual</th><th></th></tr>
{{range .D.Budgets}}<tr><td>{{.Budget}}</td><td><code>{{.Metric}}</code></td><td class="num">{{.Limit}}</td><td class="num">{{.Actual}}</td><td>{{if .OK}}<span class="ok">ok</span>{{else}}<span class="bad">exceeded</span>{{end}}</td></tr>{{end}}
</table></div>{{end}}
<h2>Repeated queries</h2>
{{if not .Loops}}<p class="ok">No N+1 patterns found.</p>{{else}}
<div class="scroll"><table class="table"><tr><th>Kind</th><th>Query</th><th class="num">Executions</th><th class="num sm-hide">Largest burst</th><th class="num">Time</th></tr>
{{range .Loops}}<tr class="hd"><td><span class="badge k-{{kindcss .Kind}}">{{label .Kind}}</span></td><td><code>{{short .Fingerprint 220}}</code></td><td class="num">{{.Executions}}</td><td class="num sm-hide">{{.MaxBurst}}</td><td class="num">{{printf "%.1f" .TotalMS}} ms</td></tr>
<tr class="dt"><td colspan="5"><details><summary>details · id {{.ID}}</summary><div class="d">
<pre>{{short .Example 2000}}</pre>
{{if .Parent}}<p class="lbl">Runs after (the query whose rows the loop iterates over):</p><pre>{{short .Parent 2000}}</pre>{{end}}
{{if .Lineage}}<p>{{lineage .Lineage}}</p>{{end}}
{{with where .Route .Source}}<p><span class="lbl">In</span> <code>{{.}}</code></p>{{end}}
{{if .Fix}}<p><span class="lbl">{{fixlbl .Fix}}:</span> {{.Fix.Fix}}{{if .Fix.Docs}} (<a href="{{.Fix.Docs}}">docs</a>){{end}}</p>{{end}}
{{if .Suggestion}}{{if .Suggestion.DDL}}<p class="lbl">Suggested index (not applied; {{.Suggestion.Reason}}):</p><pre>{{.Suggestion.DDL}}</pre>{{end}}{{end}}
</div></details></td></tr>
{{end}}</table></div>{{end}}
{{if .Slow}}<h2>Slow queries</h2>
<div class="scroll"><table class="table"><tr><th>Query</th><th class="num">Slow / all</th><th class="num">Max</th><th class="num sm-hide">Avg</th><th class="num sm-hide">Time</th></tr>
{{range .Slow}}<tr class="hd"><td><code>{{short .Fingerprint 220}}</code></td><td class="num">{{.SlowExecutions}} / {{.Executions}}</td><td class="num">{{ms .MaxMS}}</td><td class="num sm-hide">{{ms .AvgMS}}</td><td class="num sm-hide">{{printf "%.1f" .TotalMS}} ms</td></tr>
<tr class="dt"><td colspan="5"><details><summary>details · id {{.ID}}</summary><div class="d">
<pre>{{short .Example 2000}}</pre>
{{with where .Route .Source}}<p><span class="lbl">In</span> <code>{{.}}</code></p>{{end}}
<p>{{slowcnt .SlowExecutions .Executions}}: max {{ms .MaxMS}}, avg {{ms .AvgMS}}, {{printf "%.1f" .TotalMS}} ms in all</p>
{{if .Suggestion}}{{if .Suggestion.DDL}}<p class="lbl">Suggested index (not applied; {{.Suggestion.Reason}}):</p><pre>{{.Suggestion.DDL}}</pre>{{end}}{{end}}
</div></details></td></tr>
{{end}}</table></div>{{end}}
{{if .Routes}}<h2>Queries per route</h2>
<div class="scroll"><table class="table"><tr><th>Route</th><th class="num">Queries</th></tr>
{{range .Routes}}<tr><td><code>{{.Route}}</code></td><td class="num">{{.Queries}}</td></tr>{{end}}
</table></div>{{end}}
{{if .Top}}<h2>Most executed query shapes</h2>
<div class="scroll"><table class="table"><tr><th>Query</th><th class="num">Executions</th></tr>
{{range .Top}}<tr><td><code>{{short .Fingerprint 220}}</code></td><td class="num">{{.Executions}}</td></tr>{{end}}
</table></div>{{end}}
{{end}}
<footer>Generated by <a href="https://github.com/alex00010/n1scan">n1scan</a> · report schema {{.D.Schema}} · index suggestions are proposals, nothing was created</footer>
</main></body></html>
`))
