// Package app wires the proxy, the detector, the explainer and the outputs.
package app

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/detect"
	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/explain"
	"github.com/alex00010/n1scan/internal/fingerprint"
	"github.com/alex00010/n1scan/internal/proxy"
	"github.com/alex00010/n1scan/internal/report"
)

// Options configure a session.
type Options struct {
	Listen      string
	Upstream    string
	UpstreamSSL string
	AllowRemote bool
	DSN         string // for EXPLAIN; empty disables suggestions
	Threshold   int
	Gap         time.Duration
	IdleGap     time.Duration // see detect.Config.IdleGap
	Scope       string
	Duplicates  bool
	All         bool // also report duplicate, parallel and pagination bursts
	Ignore      []*regexp.Regexp
	MinRows     float64
	// Slow reports query shapes with an execution at least this long; 0 turns
	// it off.
	Slow time.Duration
	// Redact hides literal values and bound parameters before any output
	// sees a statement. The raw text is only used for EXPLAIN.
	Redact bool
	Logf   func(string, ...any)
}

// Sink receives events. Methods may be called from many goroutines.
type Sink interface {
	Conn(id int64, open bool, params map[string]string)
	Query(event.Query)
	Finding(event.Finding)
	Suggestion(fingerprint string, s *event.Suggestion)
}

// App is one running n1scan session.
type App struct {
	opts    Options
	Summary *report.Summary
	srv     *proxy.Server
	det     *detect.Detector
	exp     *explain.Explainer
	sinks   []Sink

	mu        sync.Mutex
	suggested map[string]*event.Suggestion
	asked     map[string]bool
	explains  sync.WaitGroup
	stop      chan struct{}
	served    chan error
}

func newApp(opts Options, sinks []Sink, busy func(int64) bool) *App {
	a := &App{
		opts:      opts,
		Summary:   report.NewSummary(),
		sinks:     sinks,
		suggested: map[string]*event.Suggestion{},
		asked:     map[string]bool{},
		stop:      make(chan struct{}),
		served:    make(chan error, 1),
	}
	a.Summary.SlowThreshold = opts.Slow
	a.det = detect.New(detect.Config{
		Threshold:  opts.Threshold,
		Gap:        opts.Gap,
		IdleGap:    opts.IdleGap,
		Scope:      opts.Scope,
		Duplicates: opts.Duplicates,
		All:        opts.All,
		Ignore:     opts.Ignore,
		Busy:       busy,
	}, a.onFinding)
	if opts.DSN != "" {
		a.exp = explain.New(explain.Config{DSN: opts.DSN, MinRows: opts.MinRows})
	}
	return a
}

// Start listens and begins proxying.
func Start(opts Options, sinks ...Sink) (*App, error) {
	var a *App
	a = newApp(opts, sinks, func(conn int64) bool {
		srv := a.server()
		return srv != nil && srv.Busy(conn)
	})
	srv, err := proxy.Listen(proxy.Config{
		Listen:      opts.Listen,
		Upstream:    opts.Upstream,
		UpstreamSSL: opts.UpstreamSSL,
		AllowRemote: opts.AllowRemote,
		OnQuery:     a.onQuery,
		OnConn:      a.onConn,
		Logf:        opts.Logf,
	})
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.srv = srv
	a.mu.Unlock()
	go func() { a.served <- srv.Serve() }()
	go a.sweep()
	return a, nil
}

// Offline returns a session without a proxy: queries are fed with Feed, in
// the order they ran (n1scan logs reads them from server logs). Time is the
// queries' own time, advanced with Advance.
func Offline(opts Options, sinks ...Sink) *App {
	return newApp(opts, sinks, nil)
}

// Feed passes one recorded query through redaction, the outputs and the
// detector.
func (a *App) Feed(q event.Query) { a.onQuery(q) }

// Advance closes bursts that have been quiet since before now (log time).
func (a *App) Advance(now time.Time) { a.det.Sweep(now) }

func (a *App) server() *proxy.Server {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.srv
}

// Addr is the listening address.
func (a *App) Addr() string { return a.srv.Addr().String() }

// Served reports a fatal accept-loop error.
func (a *App) Served() <-chan error { return a.served }

func (a *App) sweep() {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-a.stop:
			return
		case now := <-t.C:
			a.det.Sweep(now)
		}
	}
}

// Stop closes the proxy, closes open bursts and waits (bounded) for pending
// EXPLAINs so the summary is complete.
func (a *App) Stop() {
	close(a.stop)
	if srv := a.server(); srv != nil {
		srv.Close()
	}
	a.det.Flush()
	done := make(chan struct{})
	go func() { a.explains.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
	if a.exp != nil {
		a.exp.Close()
	}
}

func (a *App) onConn(id int64, open bool, params map[string]string) {
	if open {
		a.Summary.AddConn()
	} else {
		a.det.Forget(id)
	}
	for _, s := range a.sinks {
		s.Conn(id, open, params)
	}
}

func (a *App) onQuery(q event.Query) {
	if q.App == "n1scan-explain" {
		return
	}
	if a.opts.Redact {
		q.RawSQL = q.SQL
		if q.RedactedSQL != "" {
			q.SQL = q.RedactedSQL
		} else {
			q.SQL = fingerprint.Redact(q.SQL)
		}
		q.Params = nil
		if q.Err != "" {
			q.Err = fingerprint.RedactMessage(q.Err)
		}
	}
	route, source := fingerprint.Route(q.Tags), fingerprint.Source(q.Tags)
	slow := a.opts.Slow > 0 && q.Duration >= a.opts.Slow && a.det.Interesting(q.Fingerprint) && detect.CanBeSlow(q.Fingerprint)
	first := a.Summary.AddExecution(q, route, source, slow)
	for _, s := range a.sinks {
		s.Query(q)
	}
	a.det.Observe(q)
	if slow {
		a.onSlow(q, route, source, first)
	}
}

// onSlow tells the outputs about one slow execution and, for the first one
// of a shape, asks EXPLAIN for an index.
func (a *App) onSlow(q event.Query, route, source string, first bool) {
	f := event.Finding{
		Kind:        event.KindSlow,
		ConnID:      q.ConnID,
		Fingerprint: q.Fingerprint,
		FirstSQL:    q.SQL,
		RawSQL:      q.RawSQL,
		Database:    q.Database,
		LastSQL:     q.SQL,
		FirstParams: q.Params,
		LastParams:  q.Params,
		Count:       1,
		Distinct:    1,
		Total:       q.Duration,
		Span:        q.Duration,
		First:       q.Start,
		Last:        q.Start.Add(q.Duration),
		Route:       route,
		Source:      source,
	}
	raw := q.RawSQL
	if raw == "" {
		raw = q.SQL
	}
	a.mu.Lock()
	if sg, ok := a.suggested[q.Fingerprint]; ok {
		f.Suggestion = sg
	}
	needExplain := first && a.exp != nil && !a.asked[q.Fingerprint] && explain.Explainable(raw)
	if needExplain {
		a.asked[q.Fingerprint] = true
		a.explains.Add(1)
	}
	a.mu.Unlock()
	for _, s := range a.sinks {
		s.Finding(f)
	}
	if needExplain {
		go a.explainFor(q.Fingerprint, q.Database, raw)
	}
}

func (a *App) onFinding(f event.Finding) {
	a.mu.Lock()
	if sg, ok := a.suggested[f.Fingerprint]; ok {
		f.Suggestion = sg
	}
	raw := f.RawSQL
	if raw == "" {
		raw = f.FirstSQL
	}
	needExplain := a.exp != nil && f.Kind == event.KindNPlusOne && !a.asked[f.Fingerprint] && explain.Explainable(raw)
	if needExplain {
		a.asked[f.Fingerprint] = true
		a.explains.Add(1)
	}
	a.mu.Unlock()

	if f.Final && !f.Withdrawn {
		a.Summary.AddFinding(f)
	}
	for _, s := range a.sinks {
		s.Finding(f)
	}
	if needExplain {
		go a.explainFor(f.Fingerprint, f.Database, raw)
	}
}

// explainFor asks for an index suggestion for a statement that ran in
// database db.
func (a *App) explainFor(fp, db, sql string) {
	defer a.explains.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sg, err := a.exp.SuggestIn(ctx, db, sql)
	var skip *explain.SkipError
	if errors.As(err, &skip) {
		// the server could not plan the statement here: no suggestion,
		// only a note for whoever reads the log
		msg := skip.Error()
		if a.opts.Redact && !skip.IdentifiersOnly() {
			msg = fingerprint.RedactMessage(msg)
		}
		if a.opts.Logf != nil {
			a.opts.Logf("n1scan: no index suggestion for %s: EXPLAIN failed: %s", report.Short(fp, 80), msg)
		}
		return
	}
	if err != nil {
		msg := err.Error()
		if a.opts.Redact {
			msg = fingerprint.RedactMessage(msg)
		}
		sg = &event.Suggestion{PlanError: msg}
	}
	if sg == nil {
		return
	}
	a.mu.Lock()
	a.suggested[fp] = sg
	a.mu.Unlock()
	a.Summary.SetSuggestion(fp, sg)
	for _, s := range a.sinks {
		s.Suggestion(fp, sg)
	}
}
