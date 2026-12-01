// Package detect finds bursts of repeated statements: the N+1 pattern (same
// statement shape, different values, executed again and again) and plain
// duplicate queries (same shape and same values).
package detect

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/lineage"
)

// Scope decides which executions can belong to the same burst.
const (
	ScopeConn   = "conn"   // only executions on the same connection
	ScopeGlobal = "global" // any connection (catches N+1 spread over a pool)
)

// Config of the detector.
type Config struct {
	Threshold int           // executions needed to report, default 5
	Gap       time.Duration // max pause between two executions of a burst, default 200ms
	Scope     string        // conn or global, default conn
	Ignore    []*regexp.Regexp
	// Duplicates also reports bursts where every execution has identical values.
	Duplicates bool
	// Busy, when set, reports whether a connection has a statement in flight.
	// A burst is not closed by Sweep while its connection is busy, so loops of
	// slow statements (each longer than Gap) are still seen as one burst.
	Busy func(conn int64) bool
}

type key struct {
	conn int64
	fp   string
}

type burst struct {
	f          event.Finding
	values     map[uint64]struct{}
	lastEnd    time.Time
	lastConn   int64
	reported   bool
	params     lineage.Values // distinct parameter values, for lineage
	lineageCol string
	before     []recentQ // statements seen on the connection before the burst began
}

// Detector is safe for concurrent use.
type Detector struct {
	cfg    Config
	notify func(event.Finding)

	mu     sync.Mutex
	bursts map[key]*burst
	recent map[int64][]recentQ // last statements per connection, newest last
	pool   []recentQ           // last row-bearing statements on any connection, newest last
	nextID int64
}

type recentQ struct {
	fp, sql string
	sample  *lineage.Sample
}

const recentKeep = 8

// poolKeep is how many results from any connection are kept, so that a loop
// spread over a connection pool can still be traced to its parent.
const poolKeep = 32

// New returns a detector that calls notify when a burst crosses the threshold
// (Final=false) and again when it ends (Final=true).
func New(cfg Config, notify func(event.Finding)) *Detector {
	if cfg.Threshold <= 1 {
		cfg.Threshold = 5
	}
	if cfg.Gap <= 0 {
		cfg.Gap = 200 * time.Millisecond
	}
	if cfg.Scope == "" {
		cfg.Scope = ScopeConn
	}
	return &Detector{cfg: cfg, notify: notify, bursts: map[key]*burst{}, recent: map[int64][]recentQ{}}
}

var skipFirstWord = map[string]bool{
	"begin": true, "start": true, "commit": true, "end": true, "rollback": true,
	"savepoint": true, "release": true, "set": true, "reset": true, "show": true,
	"deallocate": true, "discard": true, "listen": true, "unlisten": true, "notify": true,
	"prepare": true, "close": true, "fetch": true, "move": true, "lock": true,
}

var healthChecks = map[string]bool{
	"select ?": true, "select version()": true, "select current_schema()": true,
	"select current_database()": true, "select pg_backend_pid()": true,
}

// Interesting reports whether a fingerprint can take part in a finding.
func (d *Detector) Interesting(fp string) bool {
	if fp == "" || healthChecks[fp] {
		return false
	}
	first := fp
	if i := strings.IndexAny(fp, " ("); i >= 0 {
		first = fp[:i]
	}
	if skipFirstWord[first] {
		return false
	}
	for _, re := range d.cfg.Ignore {
		if re.MatchString(fp) {
			return false
		}
	}
	return true
}

// Observe feeds one completed execution.
func (d *Detector) Observe(q event.Query) {
	if q.Tag == "ROLLBACK" && d.cfg.Scope != ScopeGlobal {
		// test frameworks roll back after every test: a burst never spans one
		d.closeConn(q.ConnID)
		return
	}
	if !d.Interesting(q.Fingerprint) {
		return
	}
	k := key{fp: q.Fingerprint}
	if d.cfg.Scope != ScopeGlobal {
		k.conn = q.ConnID
	}
	end := q.Start.Add(q.Duration)

	d.mu.Lock()
	var out []event.Finding
	b := d.bursts[k]
	if b != nil && q.Start.Sub(b.lastEnd) > d.cfg.Gap {
		if f, ok := d.closeLocked(k, b); ok {
			out = append(out, f)
		}
		b = nil
	}
	if b == nil {
		b = &burst{values: map[uint64]struct{}{}}
		b.f = event.Finding{
			Kind:        event.KindNPlusOne,
			ConnID:      k.conn,
			Fingerprint: q.Fingerprint,
			FirstSQL:    q.SQL,
			RawSQL:      q.RawSQL,
			FirstParams: q.Params,
			First:       q.Start,
		}
		b.before = append([]recentQ(nil), d.recent[q.ConnID]...)
		d.bursts[k] = b
	}
	d.remember(q)
	b.params.Add(q.ParamHashes)
	b.f.Count++
	b.f.LastSQL = q.SQL
	b.f.LastParams = q.Params
	b.f.Last = end
	b.f.Total += q.Duration
	b.f.Span = end.Sub(b.f.First)
	if len(b.values) < 10000 {
		b.values[q.ValuesKey] = struct{}{}
	}
	b.f.Distinct = len(b.values)
	if end.After(b.lastEnd) {
		b.lastEnd = end
	}
	b.lastConn = q.ConnID
	if !b.reported && b.f.Count >= d.cfg.Threshold {
		b.f.Kind = kindOf(b.f.Fingerprint, b.f.Distinct)
		if b.f.Kind != event.KindDuplicate || d.cfg.Duplicates {
			d.nextID++
			b.f.ID = d.nextID
			b.f.ParentSQL, b.f.Lineage = d.parentLocked(b, q.ConnID)
			b.reported = true
			out = append(out, b.f)
		}
	}
	d.mu.Unlock()
	d.send(out)
}

// parentLocked returns the statement that ran on the same connection just
// before this burst started and is not itself part of an open burst there:
// usually the "1" of the N+1, the query whose rows the loop iterates over.
//
// When an earlier result on the connection contains the loop's parameter
// values, that statement is the parent and the evidence is returned too.
func (d *Detector) parentLocked(b *burst, conn int64) (string, *event.Lineage) {
	vals := b.params.Order()
	var best lineage.Match
	bestSQL := ""
	for i := len(b.before) - 1; i >= 0; i-- {
		r := b.before[i]
		if r.sample == nil || r.fp == b.f.Fingerprint {
			continue
		}
		if m, ok := r.sample.Best(vals); ok && (bestSQL == "" || betterMatch(m, best)) {
			best, bestSQL = m, r.sql
			best.Column = m.Column
			b.lineageCol = r.sample.Column(m.Column)
		}
	}
	if bestSQL == "" {
		// the parent may have run on another connection of the pool
		for i := len(d.pool) - 1; i >= 0; i-- {
			r := d.pool[i]
			if r.fp == b.f.Fingerprint {
				continue
			}
			if m, ok := r.sample.Best(vals); ok && (bestSQL == "" || betterMatch(m, best)) {
				best, bestSQL = m, r.sql
				b.lineageCol = r.sample.Column(m.Column)
			}
		}
	}
	if bestSQL != "" {
		return bestSQL, &event.Lineage{Param: best.Param + 1, Column: b.lineageCol, Matched: best.Matched, Of: best.Of, InOrder: best.InOrder}
	}
	return d.guessParentLocked(b, conn), nil
}

func betterMatch(a, b lineage.Match) bool {
	// strictly better only: on a tie the more recent statement (seen first) wins
	ra, rb := a.Matched*b.Of, b.Matched*a.Of
	if ra != rb {
		return ra > rb
	}
	return a.InOrder && !b.InOrder
}

// guessParentLocked is the fallback without lineage: the previous statement
// on the connection that is not a sibling loop body.
func (d *Detector) guessParentLocked(b *burst, conn int64) string {
	for i := len(b.before) - 1; i >= 0; i-- {
		r := b.before[i]
		if r.fp == b.f.Fingerprint {
			continue
		}
		k := key{fp: r.fp}
		if d.cfg.Scope != ScopeGlobal {
			k.conn = conn
		}
		if sib := d.bursts[k]; sib != nil && sib.f.Count > 1 {
			continue // a sibling loop body, not the parent
		}
		return r.sql
	}
	return ""
}

func (d *Detector) remember(q event.Query) {
	rs := d.recent[q.ConnID]
	if n := len(rs); n > 0 && rs[n-1].fp == q.Fingerprint {
		if q.Sample != nil && rs[n-1].sample == nil {
			rs[n-1].sample = q.Sample
		}
		return
	}
	rs = append(rs, recentQ{fp: q.Fingerprint, sql: q.SQL, sample: q.Sample})
	if q.Sample != nil {
		d.pool = append(d.pool, rs[len(rs)-1])
		if len(d.pool) > poolKeep {
			d.pool = d.pool[len(d.pool)-poolKeep:]
		}
	}
	if len(rs) > recentKeep {
		rs = rs[len(rs)-recentKeep:]
	}
	d.recent[q.ConnID] = rs
}

// Forget drops what the detector remembers about a closed connection.
func (d *Detector) Forget(conn int64) {
	d.mu.Lock()
	delete(d.recent, conn)
	d.mu.Unlock()
}

func kindOf(fp string, distinct int) string {
	if distinct <= 1 {
		return event.KindDuplicate
	}
	if IsWrite(fp) {
		return event.KindBatchable
	}
	return event.KindNPlusOne
}

// IsWrite reports whether a fingerprint is a data-modifying statement.
func IsWrite(fp string) bool {
	first := fp
	if i := strings.IndexAny(fp, " ("); i >= 0 {
		first = fp[:i]
	}
	switch first {
	case "insert", "update", "delete", "merge", "copy":
		return true
	case "with":
		// a CTE wrapping a write: "with x as (...) insert into ..."
		return strings.Contains(fp, ") insert into ") || strings.Contains(fp, ") update ") || strings.Contains(fp, ") delete from ")
	}
	return false
}

// closeConn closes the bursts of one connection.
func (d *Detector) closeConn(conn int64) {
	d.mu.Lock()
	var out []event.Finding
	for k, b := range d.bursts {
		if k.conn == conn {
			if f, ok := d.closeLocked(k, b); ok {
				out = append(out, f)
			}
		}
	}
	d.mu.Unlock()
	d.send(out)
}

func (d *Detector) closeLocked(k key, b *burst) (event.Finding, bool) {
	delete(d.bursts, k)
	if !b.reported {
		return event.Finding{}, false
	}
	f := b.f
	f.Kind = kindOf(f.Fingerprint, f.Distinct)
	f.Final = true
	if p, l := d.parentLocked(b, b.lastConn); l != nil {
		// more values are known now than when the burst was first reported
		f.ParentSQL, f.Lineage = p, l
	}
	return f, true
}

// maxHold bounds how long a busy connection keeps a quiet burst open.
const maxHold = 2 * time.Minute

// Sweep closes bursts that have been quiet for longer than the gap, unless
// their connection is still running a statement (which may be the next
// repetition).
func (d *Detector) Sweep(now time.Time) { d.sweep(now, false) }

func (d *Detector) sweep(now time.Time, force bool) {
	d.mu.Lock()
	var out []event.Finding
	for k, b := range d.bursts {
		quiet := now.Sub(b.lastEnd)
		if !force && d.cfg.Busy != nil && quiet < maxHold && d.cfg.Busy(b.lastConn) {
			continue
		}
		if force || quiet > d.cfg.Gap {
			if f, ok := d.closeLocked(k, b); ok {
				out = append(out, f)
			}
		}
	}
	d.mu.Unlock()
	d.send(out)
}

// Flush closes every open burst.
func (d *Detector) Flush() { d.sweep(time.Now(), true) }

func (d *Detector) send(fs []event.Finding) {
	if d.notify == nil {
		return
	}
	for _, f := range fs {
		d.notify(f)
	}
}
