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
}

type key struct {
	conn int64
	fp   string
}

type burst struct {
	f        event.Finding
	values   map[uint64]struct{}
	lastEnd  time.Time
	reported bool
}

// Detector is safe for concurrent use.
type Detector struct {
	cfg    Config
	notify func(event.Finding)

	mu     sync.Mutex
	bursts map[key]*burst
	nextID int64
}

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
	return &Detector{cfg: cfg, notify: notify, bursts: map[key]*burst{}}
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
			FirstParams: q.Params,
			First:       q.Start,
		}
		d.bursts[k] = b
	}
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
	if !b.reported && b.f.Count >= d.cfg.Threshold {
		b.f.Kind = kindOf(b.f.Distinct)
		if b.f.Kind == event.KindNPlusOne || d.cfg.Duplicates {
			d.nextID++
			b.f.ID = d.nextID
			b.reported = true
			out = append(out, b.f)
		}
	}
	d.mu.Unlock()
	d.send(out)
}

func kindOf(distinct int) string {
	if distinct > 1 {
		return event.KindNPlusOne
	}
	return event.KindDuplicate
}

func (d *Detector) closeLocked(k key, b *burst) (event.Finding, bool) {
	delete(d.bursts, k)
	if !b.reported {
		return event.Finding{}, false
	}
	f := b.f
	f.Kind = kindOf(f.Distinct)
	f.Final = true
	return f, true
}

// Sweep closes bursts that have been quiet for longer than the gap.
func (d *Detector) Sweep(now time.Time) {
	d.mu.Lock()
	var out []event.Finding
	for k, b := range d.bursts {
		if now.Sub(b.lastEnd) > d.cfg.Gap {
			if f, ok := d.closeLocked(k, b); ok {
				out = append(out, f)
			}
		}
	}
	d.mu.Unlock()
	d.send(out)
}

// Flush closes every open burst.
func (d *Detector) Flush() { d.Sweep(time.Now().Add(100 * 365 * 24 * time.Hour)) }

func (d *Detector) send(fs []event.Finding) {
	if d.notify == nil {
		return
	}
	for _, f := range fs {
		d.notify(f)
	}
}
