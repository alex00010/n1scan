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
	"github.com/alex00010/n1scan/internal/fingerprint"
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
	// All also reports duplicate, parallel and pagination bursts.
	All bool
	// Busy, when set, reports whether a connection has a statement in flight.
	// A burst is not closed by Sweep while its connection is busy, so loops of
	// slow statements (each longer than Gap) are still seen as one burst.
	Busy func(conn int64) bool
	// IdleGap ends every open burst of a connection (per-connection scope,
	// without request tags) when the connection ran no statement at all for
	// longer than this: a pooled connection that went quiet is between two
	// requests. Default 1s; negative turns it off.
	IdleGap time.Duration
}

// DefaultIdleGap is the default Config.IdleGap.
const DefaultIdleGap = time.Second

type key struct {
	conn  int64
	fp    string
	trace string // W3C trace id: one request, whatever connections it used
}

type burst struct {
	f          event.Finding
	values     map[uint64]struct{}
	lastEnd    time.Time
	lastConn   int64
	reported   bool
	params     lineage.Values // distinct parameter values, for lineage
	lineageCol string
	// cand is the result the loop's first values came from; later executions
	// whose values are in the same column continue the burst after a pause
	cand               *lineage.Sample
	candParam, candCol int
	candFP             string          // fingerprint of the statement cand came from
	candConn           int64           // and its connection
	concurrent         bool            // overlapped the same query on another connection
	prevSample         *lineage.Sample // rows of the previous execution
	chained            int             // executions whose values came from the previous one's rows
	lastCheck          int             // count at the last lineage computation
	trace              string          // trace id when grouped by request
	before             []recentQ       // statements seen on the connection before the burst began
}

// Detector is safe for concurrent use.
type Detector struct {
	cfg    Config
	notify func(event.Finding)

	mu     sync.Mutex
	bursts map[key]*burst
	recent map[int64][]recentQ // last statements per connection, newest last
	pool   []recentQ           // last row-bearing statements on any connection, newest last
	active map[string][]span   // last executions per fingerprint, any connection
	conns  map[int64]*connState
	nextID int64
}

// connState is what the detector knows about a connection's last request.
type connState struct {
	lastEnd time.Time // end of the last statement, of any kind
	route   string    // route tags of the last tagged statement
}

type span struct {
	conn       int64
	start, end time.Time
}

// activeKeep is how many executions per fingerprint are kept to detect
// overlap between connections.
const activeKeep = 16

// lineageGap is the longest pause a loop may make between iterations when
// its values keep coming from the same parent column.
const lineageGap = 10 * time.Second

type recentQ struct {
	fp, sql string
	sample  *lineage.Sample
	conn    int64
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
	if cfg.IdleGap == 0 {
		cfg.IdleGap = DefaultIdleGap
	}
	return &Detector{cfg: cfg, notify: notify, bursts: map[key]*burst{}, recent: map[int64][]recentQ{},
		active: map[string][]span{}, conns: map[int64]*connState{}}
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
	route := fingerprint.Route(q.Tags)
	if d.cfg.Scope != ScopeGlobal {
		d.mu.Lock()
		out := d.requestLocked(q, route)
		if q.Tag == "ROLLBACK" {
			// test frameworks roll back after every test: a burst never spans one
			out = append(out, d.closeConnLocked(q.ConnID)...)
		}
		d.mu.Unlock()
		d.send(out)
		if q.Tag == "ROLLBACK" {
			return
		}
	}
	if !d.Interesting(q.Fingerprint) {
		return
	}
	k := key{fp: q.Fingerprint}
	if t := fingerprint.RequestKey(q.Tags); t != "" {
		// sqlcommenter traceparent or a request id tag: group by request
		// instead of connection
		k.trace = t
	} else if d.cfg.Scope != ScopeGlobal {
		k.conn = q.ConnID
	}
	end := q.Start.Add(q.Duration)

	d.mu.Lock()
	var out []event.Finding
	b := d.bursts[k]
	if b != nil && q.Start.Sub(b.lastEnd) > d.cfg.Gap && !d.continues(b, q) {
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
			Database:    q.Database,
			FirstParams: q.Params,
			First:       q.Start,
			Route:       route,
			Source:      fingerprint.Source(q.Tags),
		}
		b.trace = k.trace
		b.before = append([]recentQ(nil), d.recent[q.ConnID]...)
		d.bursts[k] = b
	}
	// overlap inside one traced request is the request fanning out (still an
	// N+1); only overlap between untraced executions means independent traffic.
	// Per connection, another connection running the same query during the
	// burst counts too: a loop that awaits each query stays on one pooled
	// connection, while independent requests alternate between connections
	// even when the client happens to serialise them.
	since := time.Time{}
	if k.conn != 0 {
		// also just before the burst: the tail of independent traffic can
		// end up on one connection after the others went idle
		since = b.f.First.Add(-d.cfg.Gap)
	}
	if others := d.overlaps(q, end, since); len(others) > 0 && k.trace == "" {
		b.concurrent = true
		// and the other side: an open untraced burst of the same query on
		// those connections was not alone either
		for _, c := range others {
			if ob := d.bursts[key{conn: c, fp: q.Fingerprint}]; ob != nil {
				ob.concurrent = true
			}
		}
	}
	if b.prevSample != nil && b.prevSample.HasAny(q.ParamHashes) {
		b.chained++
	}
	b.prevSample = q.Sample
	if b.cand == nil {
		d.findCandidate(b, q.ParamHashes)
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
	if !b.reported && b.f.Count >= d.cfg.Threshold && (b.lastCheck == 0 || b.f.Count >= 2*b.lastCheck) {
		// lineage is checked at the threshold and again each time the burst
		// doubles, so an unreported burst does not cost a search per query
		b.lastCheck = b.f.Count
		b.f.ParentSQL, b.f.Lineage = d.parentLocked(b, q.ConnID)
		b.f.Kind = d.kindLocked(b)
		if d.reportable(b.f.Kind) {
			d.nextID++
			b.f.ID = d.nextID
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
		k := key{fp: r.fp, trace: b.trace}
		if b.trace == "" && d.cfg.Scope != ScopeGlobal {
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
	rs = append(rs, recentQ{fp: q.Fingerprint, sql: q.SQL, sample: q.Sample, conn: q.ConnID})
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
	delete(d.conns, conn)
	d.mu.Unlock()
}

// requestLocked notes one statement on a connection and, when it starts a
// new request there, closes the connection's open bursts. Without a request
// id in the tags, a pooled connection serves request after request, and the
// same loop in two requests would otherwise add up to one burst. A new
// request is recognised when the connection was idle for longer than
// IdleGap, or when the route tags (controller#action, route, job) changed.
func (d *Detector) requestLocked(q event.Query, route string) []event.Finding {
	c := d.conns[q.ConnID]
	if c == nil {
		c = &connState{}
		d.conns[q.ConnID] = c
	}
	boundary := false
	if !c.lastEnd.IsZero() {
		boundary = d.cfg.IdleGap > 0 && q.Start.Sub(c.lastEnd) > d.cfg.IdleGap ||
			route != "" && c.route != "" && route != c.route
	}
	if end := q.Start.Add(q.Duration); end.After(c.lastEnd) {
		c.lastEnd = end
	}
	if route != "" {
		c.route = route
	}
	if !boundary || q.ConnID == 0 { // 0 is the key of traced and global bursts
		return nil
	}
	return d.closeConnLocked(q.ConnID)
}

// parentRanLocked reports whether the statement a burst's values came from
// ran again after the burst began, on its connection or the burst's: the
// loop's source was read anew, so a later repetition belongs to a new loop
// (typically the same page requested again), not to a paced one.
func (d *Detector) parentRanLocked(b *burst) bool {
	if b.candFP == "" {
		return false
	}
	for _, s := range d.active[b.candFP] {
		if (s.conn == b.candConn || s.conn == b.lastConn) && s.start.After(b.f.First) {
			return true
		}
	}
	return false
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

// kindLocked classifies a burst. A read burst whose parent is proven by
// lineage is an N+1 even when it ran in parallel (Promise.all over a pool).
// Without lineage, a burst that overlapped the same query on other
// connections is independent traffic (parallel), and one where each
// execution used a value from the previous execution's rows walks pages.
func (d *Detector) kindLocked(b *burst) string {
	k := kindOf(b.f.Fingerprint, b.f.Distinct)
	if k != event.KindNPlusOne || b.f.Lineage != nil {
		return k
	}
	if b.f.Count >= 2 && b.chained >= b.f.Count-1 {
		return event.KindPagination
	}
	if b.concurrent {
		return event.KindParallel
	}
	return k
}

func (d *Detector) reportable(kind string) bool {
	switch kind {
	case event.KindNPlusOne, event.KindBatchable:
		return true
	case event.KindDuplicate:
		return d.cfg.Duplicates || d.cfg.All
	}
	return d.cfg.All
}

// overlaps records an execution and returns the other connections on which
// the same fingerprint overlapped it.
//
// With since set, any execution on another connection that ended after since
// also counts.
func (d *Detector) overlaps(q event.Query, end, since time.Time) []int64 {
	if end.Sub(q.Start) < time.Millisecond {
		// clock granularity makes fast statements look instantaneous
		end = q.Start.Add(time.Millisecond)
	}
	list := d.active[q.Fingerprint]
	var hit []int64
	for _, s := range list {
		if s.conn != q.ConnID && (s.start.Before(end) && q.Start.Before(s.end) || !since.IsZero() && s.end.After(since)) {
			dup := false
			for _, c := range hit {
				dup = dup || c == s.conn
			}
			if !dup {
				hit = append(hit, s.conn)
			}
		}
	}
	list = append(list, span{conn: q.ConnID, start: q.Start, end: end})
	if len(list) > activeKeep {
		list = list[len(list)-activeKeep:]
	}
	d.active[q.Fingerprint] = list
	if len(d.active) > 20000 {
		d.active = map[string][]span{} // bound memory on very varied traffic
	}
	return hit
}

// findCandidate remembers the most recent result (on the burst's connection
// first, then any) whose rows contain one of the execution's values.
func (d *Detector) findCandidate(b *burst, hashes []uint64) {
	try := func(rs []recentQ) bool {
		for i := len(rs) - 1; i >= 0; i-- {
			r := rs[i]
			if r.sample == nil || r.fp == b.f.Fingerprint {
				continue
			}
			for p, h := range hashes {
				if !r.sample.HasValue(h) {
					continue
				}
				for c := range r.sample.Cols {
					if r.sample.Has(c, h) {
						b.cand, b.candParam, b.candCol = r.sample, p, c
						b.candFP, b.candConn = r.fp, r.conn
						return true
					}
				}
			}
		}
		return false
	}
	if !try(b.before) {
		try(d.pool)
	}
}

// continues reports whether q carries on a burst after a pause longer than
// the gap: its value comes from the same parent column as the loop's first
// values, the pause is under lineageGap, and that parent did not run again
// in the meantime (a new parent result starts a new loop).
func (d *Detector) continues(b *burst, q event.Query) bool {
	if b.cand == nil || q.Start.Sub(b.lastEnd) > lineageGap || b.candParam >= len(q.ParamHashes) {
		return false
	}
	if d.parentRanLocked(b) {
		return false
	}
	return b.cand.Has(b.candCol, q.ParamHashes[b.candParam])
}

// CanBeSlow reports whether a fingerprint is a statement worth reporting as
// slow: reads and writes, not schema changes, maintenance or session commands
// (a migration's CREATE INDEX or a COMMIT waiting on disk is slow by nature).
func CanBeSlow(fp string) bool {
	first := fp
	if i := strings.IndexAny(fp, " ("); i >= 0 {
		first = fp[:i]
	}
	switch first {
	case "select", "with", "insert", "update", "delete", "merge", "values", "table":
		return true
	}
	return false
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

// closeConnLocked closes the per-connection bursts of one connection.
func (d *Detector) closeConnLocked(conn int64) []event.Finding {
	var out []event.Finding
	for k, b := range d.bursts {
		if k.conn == conn {
			if f, ok := d.closeLocked(k, b); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

func (d *Detector) closeLocked(k key, b *burst) (event.Finding, bool) {
	delete(d.bursts, k)
	if !b.reported {
		// reconsider a burst that was hidden at its last checkpoint: more
		// values may prove its parent now
		if b.f.Count < d.cfg.Threshold || b.lastCheck == b.f.Count {
			return event.Finding{}, false
		}
		b.f.ParentSQL, b.f.Lineage = d.parentLocked(b, b.lastConn)
		b.f.Kind = d.kindLocked(b)
		if !d.reportable(b.f.Kind) {
			return event.Finding{}, false
		}
		d.nextID++
		b.f.ID = d.nextID
		b.reported = true
	}
	f := b.f
	f.Final = true
	if p, l := d.parentLocked(b, b.lastConn); l != nil {
		// more values are known now than when the burst was first reported
		f.ParentSQL, f.Lineage = p, l
	}
	b.f.Lineage = f.Lineage
	f.Kind = d.kindLocked(b)
	if !d.reportable(f.Kind) {
		// it was shown live as one kind and turned out to be another: tell
		// the outputs so they can drop it (not counted in the summary)
		f.Withdrawn = true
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
		if force || (quiet > d.cfg.Gap && (b.cand == nil || quiet > lineageGap || d.parentRanLocked(b) || d.idleLocked(k.conn, now))) {
			if f, ok := d.closeLocked(k, b); ok {
				out = append(out, f)
			}
		}
	}
	d.mu.Unlock()
	d.send(out)
}

// idleLocked reports whether a connection (of a per-connection burst) has
// run nothing for longer than IdleGap.
func (d *Detector) idleLocked(conn int64, now time.Time) bool {
	if conn == 0 || d.cfg.IdleGap <= 0 {
		return false
	}
	c := d.conns[conn]
	return c != nil && now.Sub(c.lastEnd) > d.cfg.IdleGap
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
