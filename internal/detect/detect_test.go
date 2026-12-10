package detect

import (
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/fingerprint"
	"github.com/alex00010/n1scan/internal/lineage"
)

type rec struct{ fs []event.Finding }

func (r *rec) add(f event.Finding) { r.fs = append(r.fs, f) }

func q(conn int64, sql string, vkey uint64, at time.Time) event.Query {
	return event.Query{ConnID: conn, SQL: sql, Fingerprint: fingerprint.Fingerprint(sql), ValuesKey: vkey, Start: at, Duration: time.Millisecond}
}

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestNPlusOneBurst(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	d.Observe(q(1, "SELECT * FROM posts", 0, t0))
	for i := 0; i < 10; i++ {
		d.Observe(q(1, "SELECT * FROM users WHERE id = $1", uint64(i), t0.Add(time.Duration(i+1)*2*time.Millisecond)))
	}
	if len(r.fs) != 1 || r.fs[0].Kind != event.KindNPlusOne || r.fs[0].Count != 5 || r.fs[0].Final {
		t.Fatalf("want one non-final n+1 at count 5, got %+v", r.fs)
	}
	d.Flush()
	if len(r.fs) != 2 || !r.fs[1].Final || r.fs[1].Count != 10 || r.fs[1].Distinct != 10 || r.fs[1].ID != r.fs[0].ID {
		t.Fatalf("final: %+v", r.fs)
	}
	if r.fs[1].Total != 10*time.Millisecond {
		t.Errorf("total = %v", r.fs[1].Total)
	}
}

func TestBelowThresholdAndGap(t *testing.T) {
	r := &rec{}
	d := New(Config{Threshold: 5, Gap: 100 * time.Millisecond}, r.add)
	// 4 quick ones, a long pause, 4 more: never 5 in one burst
	for i := 0; i < 4; i++ {
		d.Observe(q(1, "SELECT * FROM users WHERE id = 1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond)))
	}
	for i := 0; i < 4; i++ {
		d.Observe(q(1, "SELECT * FROM users WHERE id = 1", uint64(i), t0.Add(time.Second+time.Duration(i)*time.Millisecond)))
	}
	d.Flush()
	if len(r.fs) != 0 {
		t.Fatalf("want nothing, got %+v", r.fs)
	}
}

func TestScope(t *testing.T) {
	for _, tc := range []struct {
		scope string
		want  int
	}{{ScopeConn, 0}, {ScopeGlobal, 1}} {
		r := &rec{}
		d := New(Config{Scope: tc.scope}, r.add)
		for i := 0; i < 6; i++ {
			d.Observe(q(int64(i%3), "SELECT * FROM users WHERE id = $1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond)))
		}
		if len(r.fs) != tc.want {
			t.Errorf("scope %s: got %d findings", tc.scope, len(r.fs))
		}
	}
}

func TestDuplicatesAndSkips(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	for i := 0; i < 6; i++ {
		at := t0.Add(time.Duration(i) * time.Millisecond)
		d.Observe(q(1, "SELECT * FROM settings WHERE k = 'a'", 7, at))
		d.Observe(q(1, "BEGIN", 0, at))
		d.Observe(q(1, "SELECT 1", uint64(i), at))
	}
	d.Flush()
	if len(r.fs) != 0 {
		t.Fatalf("duplicates disabled: got %+v", r.fs)
	}
	r = &rec{}
	d = New(Config{Duplicates: true}, r.add)
	for i := 0; i < 6; i++ {
		d.Observe(q(1, "SELECT * FROM settings WHERE k = 'a'", 7, t0.Add(time.Duration(i)*time.Millisecond)))
	}
	d.Flush()
	if len(r.fs) != 2 || r.fs[0].Kind != event.KindDuplicate {
		t.Fatalf("got %+v", r.fs)
	}
}

func TestIgnore(t *testing.T) {
	r := &rec{}
	d := New(Config{Ignore: []*regexp.Regexp{regexp.MustCompile(`from users`)}}, r.add)
	for i := 0; i < 6; i++ {
		d.Observe(q(1, "SELECT * FROM users WHERE id = $1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond)))
	}
	d.Flush()
	if len(r.fs) != 0 {
		t.Fatal("ignored fingerprint reported")
	}
}

func TestSweep(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	for i := 0; i < 5; i++ {
		d.Observe(q(1, "SELECT * FROM users WHERE id = $1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond)))
	}
	d.Sweep(t0.Add(50 * time.Millisecond))
	if len(r.fs) != 1 {
		t.Fatalf("closed too early: %+v", r.fs)
	}
	d.Sweep(t0.Add(time.Second))
	if len(r.fs) != 2 || !r.fs[1].Final {
		t.Fatalf("not closed: %+v", r.fs)
	}
}

func TestParentQuery(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	at := func(i int) time.Time { return t0.Add(time.Duration(i) * time.Millisecond) }
	d.Observe(q(1, "BEGIN", 0, at(0)))
	d.Observe(q(1, "SELECT * FROM authors LIMIT 50", 0, at(1)))
	// two interleaved loop bodies: posts and comments per author
	for i := 0; i < 6; i++ {
		d.Observe(q(1, "SELECT * FROM posts WHERE author_id = $1", uint64(i), at(2+2*i)))
		d.Observe(q(1, "SELECT * FROM comments WHERE author_id = $1", uint64(i), at(3+2*i)))
	}
	// another connection's statements are not a parent
	d.Observe(q(2, "SELECT * FROM unrelated", 0, at(1)))
	d.Flush()
	got := map[string]string{}
	for _, f := range r.fs {
		got[f.FirstSQL] = f.ParentSQL
	}
	for _, child := range []string{"SELECT * FROM posts WHERE author_id = $1", "SELECT * FROM comments WHERE author_id = $1"} {
		if got[child] != "SELECT * FROM authors LIMIT 50" {
			t.Errorf("parent of %q = %q", child, got[child])
		}
	}
	d.Forget(1)
	if len(d.recent[1]) != 0 {
		t.Error("Forget kept state")
	}
}

func TestWriteLoopIsBatchable(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	for i := 0; i < 8; i++ {
		d.Observe(q(1, "INSERT INTO posts (author_id, title) VALUES ($1, $2)", uint64(i), t0.Add(time.Duration(i)*time.Millisecond)))
	}
	d.Flush()
	if len(r.fs) != 2 || r.fs[1].Kind != event.KindBatchable {
		t.Fatalf("want a batchable finding, got %+v", r.fs)
	}
	for _, fp := range []string{"update t set a = ?", "delete from t where id = ?", "with x as (select ?) insert into t select * from x"} {
		if !IsWrite(fp) {
			t.Errorf("IsWrite(%q) = false", fp)
		}
	}
	if IsWrite("select * from t") {
		t.Error("select is not a write")
	}
}

func TestRollbackEndsBursts(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	at := t0
	// three tests, each doing 3 lookups and rolling back: never 5 in one test
	for test := 0; test < 3; test++ {
		for i := 0; i < 3; i++ {
			at = at.Add(time.Millisecond)
			d.Observe(q(1, "SELECT * FROM users WHERE id = $1", uint64(test*10+i), at))
		}
		at = at.Add(time.Millisecond)
		rb := q(1, "ROLLBACK", 0, at)
		rb.Tag = "ROLLBACK"
		d.Observe(rb)
	}
	d.Flush()
	if len(r.fs) != 0 {
		t.Fatalf("lookups in separate rolled-back tests are not an N+1: %+v", r.fs)
	}
}

func TestSlowStatementsStayInOneBurst(t *testing.T) {
	r := &rec{}
	busy := true
	d := New(Config{Gap: 100 * time.Millisecond, Busy: func(int64) bool { return busy }}, r.add)
	at := t0
	for i := 0; i < 6; i++ {
		// each statement takes 300ms, longer than the gap; the sweeper runs
		// while the next one is in flight
		qq := q(1, "SELECT * FROM big WHERE owner_id = $1", uint64(i), at)
		qq.Duration = 300 * time.Millisecond
		d.Observe(qq)
		at = at.Add(300 * time.Millisecond)
		d.Sweep(at.Add(200 * time.Millisecond))
	}
	busy = false
	d.Flush()
	if len(r.fs) != 2 || r.fs[1].Count != 6 {
		t.Fatalf("want one burst of 6 slow statements, got %+v", r.fs)
	}
}

func TestLineageChoosesParent(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	parent := q(1, "SELECT id FROM authors ORDER BY id", 0, t0)
	parent.Sample = &lineage.Sample{Names: []string{"id"}}
	for i := 1; i <= 10; i++ {
		parent.Sample.AddRow([][]byte{[]byte(strconv.Itoa(i))})
	}
	d.Observe(parent)
	// an unrelated statement runs between the parent and the loop
	d.Observe(q(1, "SELECT now()", 0, t0.Add(time.Millisecond)))
	for i := 1; i <= 10; i++ {
		c := q(1, "SELECT * FROM posts WHERE author_id = $1", uint64(i), t0.Add(time.Duration(i+1)*time.Millisecond))
		c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(i))}
		d.Observe(c)
	}
	d.Flush()
	last := r.fs[len(r.fs)-1]
	if last.ParentSQL != parent.SQL || last.Lineage == nil || last.Lineage.Matched != 10 || !last.Lineage.InOrder || last.Lineage.Column != "id" {
		t.Fatalf("parent %q lineage %+v", last.ParentSQL, last.Lineage)
	}
}

func TestLineageAcrossConnections(t *testing.T) {
	r := &rec{}
	d := New(Config{Scope: ScopeGlobal}, r.add)
	parent := q(7, "SELECT id FROM authors", 0, t0)
	parent.Sample = &lineage.Sample{Names: []string{"id"}}
	for i := 1; i <= 8; i++ {
		parent.Sample.AddRow([][]byte{[]byte(strconv.Itoa(i))})
	}
	d.Observe(parent)
	for i := 1; i <= 8; i++ {
		c := q(int64(i%3), "SELECT * FROM posts WHERE author_id = $1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond))
		c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(i))}
		d.Observe(c)
	}
	d.Flush()
	last := r.fs[len(r.fs)-1]
	if last.ParentSQL != parent.SQL || last.Lineage == nil || last.Lineage.Matched != 8 {
		t.Fatalf("parent %q lineage %+v", last.ParentSQL, last.Lineage)
	}
}

func TestParallelIndependentLookupsAreNotNPlusOne(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	// two connections run the same lookup at the same time, values from nowhere
	for i := 0; i < 10; i++ {
		at := t0.Add(time.Duration(i) * 2 * time.Millisecond)
		for conn := int64(1); conn <= 2; conn++ {
			c := q(conn, "SELECT * FROM posts WHERE id = $1", uint64(int(conn)*100+i), at)
			c.Duration = 3 * time.Millisecond
			c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(int(conn)*100 + i))}
			d.Observe(c)
		}
	}
	d.Flush()
	if len(r.fs) != 0 {
		t.Fatalf("parallel lookups reported: %+v", r.fs)
	}
	all := &rec{}
	d = New(Config{All: true}, all.add)
	for i := 0; i < 10; i++ {
		at := t0.Add(time.Duration(i) * 2 * time.Millisecond)
		for conn := int64(1); conn <= 2; conn++ {
			c := q(conn, "SELECT * FROM posts WHERE id = $1", uint64(int(conn)*100+i), at)
			c.Duration = 3 * time.Millisecond
			d.Observe(c)
		}
	}
	d.Flush()
	if len(all.fs) == 0 || all.fs[len(all.fs)-1].Kind != event.KindParallel {
		t.Fatalf("with All: %+v", all.fs)
	}
}

func TestPaginationIsNotNPlusOne(t *testing.T) {
	r := &rec{}
	d := New(Config{All: true}, r.add)
	last := 0
	for page := 0; page < 8; page++ {
		c := q(1, "SELECT id FROM posts WHERE id > $1 ORDER BY id LIMIT 3", uint64(page), t0.Add(time.Duration(page)*time.Millisecond))
		c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(last))}
		c.Sample = &lineage.Sample{}
		for j := 1; j <= 3; j++ {
			c.Sample.AddRow([][]byte{[]byte(strconv.Itoa(last + j))})
		}
		last += 3
		d.Observe(c)
	}
	d.Flush()
	if len(r.fs) == 0 || r.fs[len(r.fs)-1].Kind != event.KindPagination {
		t.Fatalf("got %+v", r.fs)
	}
}

func TestPausedLoopContinuesByLineage(t *testing.T) {
	r := &rec{}
	d := New(Config{Gap: 100 * time.Millisecond}, r.add)
	parent := q(1, "SELECT id FROM authors", 0, t0)
	parent.Sample = &lineage.Sample{Names: []string{"id"}}
	for i := 1; i <= 8; i++ {
		parent.Sample.AddRow([][]byte{[]byte(strconv.Itoa(i))})
	}
	d.Observe(parent)
	at := t0
	for i := 1; i <= 8; i++ {
		at = at.Add(300 * time.Millisecond) // work between iterations, longer than the gap
		c := q(1, "SELECT * FROM posts WHERE author_id = $1", uint64(i), at)
		c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(i))}
		d.Observe(c)
		d.Sweep(at.Add(200 * time.Millisecond))
	}
	// an unrelated value after a pause does not join the loop
	stray := q(1, "SELECT * FROM posts WHERE author_id = $1", 999, at.Add(400*time.Millisecond))
	stray.ParamHashes = []uint64{lineage.HashString("999")}
	d.Observe(stray)
	d.Flush()
	last := r.fs[len(r.fs)-1]
	if last.Count != 8 || last.Lineage == nil || last.Kind != event.KindNPlusOne {
		t.Fatalf("paced loop: %+v", last)
	}
}

func TestTraceGroupsOneRequestAcrossConnections(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	tags := func(trace string) map[string]string {
		return map[string]string{"traceparent": "00-" + trace + "-b7ad6b7169203331-01", "route": "/orders"}
	}
	a := "0af7651916cd43dd8448eb211c80319c"
	b := "1af7651916cd43dd8448eb211c80319c"
	// request a's loop hops over 3 pooled connections; request b runs the
	// same query twice at the same time on those connections
	for i := 0; i < 6; i++ {
		qa := q(int64(i%3+1), "SELECT * FROM items WHERE order_id = $1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond))
		qa.Tags = tags(a)
		d.Observe(qa)
		if i < 2 {
			qb := q(int64(i%3+1), "SELECT * FROM items WHERE order_id = $1", uint64(100+i), t0.Add(time.Duration(i)*time.Millisecond))
			qb.Tags = tags(b)
			d.Observe(qb)
		}
	}
	d.Flush()
	if len(r.fs) != 2 || r.fs[1].Count != 6 || r.fs[1].Route != "/orders" {
		t.Fatalf("got %+v", r.fs)
	}
}

func TestTracedFanOutIsNotParallel(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	tp := map[string]string{"traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}
	for i := 0; i < 8; i++ {
		// one request runs 8 lookups at once over 4 connections (Promise.all)
		c := q(int64(i%4+1), "SELECT * FROM items WHERE order_id = $1", uint64(i), t0)
		c.Duration = 5 * time.Millisecond
		c.Tags = tp
		d.Observe(c)
	}
	d.Flush()
	if len(r.fs) != 2 || r.fs[1].Kind != event.KindNPlusOne || r.fs[1].Count != 8 {
		t.Fatalf("got %+v", r.fs)
	}
}

func TestSerialisedRequestsOnSeveralConnectionsAreParallel(t *testing.T) {
	r := &rec{}
	d := New(Config{All: true}, r.add)
	// 24 independent lookups, never overlapping in time, alternating over 4
	// pooled connections (a busy client serialised them)
	for i := 0; i < 24; i++ {
		c := q(int64(i%4+1), "SELECT * FROM authors WHERE id = $1", uint64(i), t0.Add(time.Duration(i)*3*time.Millisecond))
		c.Duration = time.Millisecond
		d.Observe(c)
	}
	d.Flush()
	for _, f := range r.fs {
		if f.Final && f.Kind != event.KindParallel {
			t.Fatalf("got %+v", f)
		}
	}
	if len(r.fs) == 0 {
		t.Fatal("nothing reported with All")
	}
	// the same loop on one connection is an N+1
	one := &rec{}
	d = New(Config{}, one.add)
	for i := 0; i < 24; i++ {
		d.Observe(q(1, "SELECT * FROM authors WHERE id = $1", uint64(i), t0.Add(time.Duration(i)*3*time.Millisecond)))
	}
	d.Flush()
	if len(one.fs) != 2 || one.fs[1].Kind != event.KindNPlusOne {
		t.Fatalf("one connection: %+v", one.fs)
	}
}

func TestLateOtherConnectionMarksTheBurst(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	// a pool opened its other connections late: conn 1 ran almost everything,
	// conn 2 ran the same lookup once at the end, during conn 1's burst
	for i := 0; i < 8; i++ {
		d.Observe(q(1, "SELECT * FROM posts WHERE id = $1", uint64(i), t0.Add(time.Duration(i)*time.Millisecond)))
	}
	d.Observe(q(2, "SELECT * FROM posts WHERE id = $1", 99, t0.Add(8*time.Millisecond)))
	d.Flush()
	for _, f := range r.fs {
		if f.Final && !f.Withdrawn {
			t.Fatalf("independent lookups reported as %s: %+v", f.Kind, f)
		}
	}
	if last := r.fs[len(r.fs)-1]; !last.Withdrawn || last.Kind != event.KindParallel {
		t.Fatalf("the live N+1 must be withdrawn as parallel: %+v", last)
	}
}

func TestHiddenBurstIsReconsideredAtClose(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	parent := q(1, "SELECT id FROM authors", 0, t0)
	parent.Sample = &lineage.Sample{Names: []string{"id"}}
	for i := 1; i <= 16; i++ {
		parent.Sample.AddRow([][]byte{[]byte(strconv.Itoa(i))})
	}
	d.Observe(parent)
	// another connection runs the same lookup, so without lineage the burst
	// looks parallel; at the checkpoints (5 and 10 executions) only 60% and
	// 70% of the values are in the parent's rows, at the end 16 of 19 (84%)
	d.Observe(q(2, "SELECT * FROM posts WHERE author_id = $1", 500, t0))
	vals := []int{1, 70, 71, 72, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	for i, v := range vals {
		c := q(1, "SELECT * FROM posts WHERE author_id = $1", uint64(v), t0.Add(time.Duration(i+1)*time.Millisecond))
		c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(v))}
		d.Observe(c)
	}
	d.Flush()
	var final *event.Finding
	for i := range r.fs {
		if r.fs[i].Final && !r.fs[i].Withdrawn {
			final = &r.fs[i]
		}
	}
	if final == nil || final.Kind != event.KindNPlusOne || final.Lineage == nil || final.Count != 19 || final.Lineage.Matched != 16 {
		t.Fatalf("the loop's parent is proven by the end (16/19 values): %+v", r.fs)
	}
}

func TestCanBeSlow(t *testing.T) {
	for fp, want := range map[string]bool{
		"select * from posts where id = ?":           true,
		"with x as (select ?) select * from x":       true,
		"update posts set title = ? where id = ?":    true,
		"insert into posts (title) values (?)":       true,
		"create index concurrently on posts (title)": false,
		"commit":                    false,
		"vacuum analyze posts":      false,
		"truncate posts":            false,
		"alter table posts add c ?": false,
	} {
		if CanBeSlow(fp) != want {
			t.Errorf("CanBeSlow(%q) = %v", fp, !want)
		}
	}
}

// railsTags are the default Rails query-log tags (no request id, no trace).
func railsTags(controller, action string) map[string]string {
	return map[string]string{"application": "shop", "controller": controller, "action": action}
}

func finals(fs []event.Finding) []event.Finding {
	var out []event.Finding
	for _, f := range fs {
		if f.Final {
			out = append(out, f)
		}
	}
	return out
}

// One Rails request on a pooled connection: the reports page, then one
// users lookup per report, values from the reports query's rows.
func reportsRequest(d *Detector, at time.Time, n int, tags map[string]string) time.Time {
	parent := q(1, `SELECT "reports".* FROM "reports" ORDER BY "reports"."id" DESC LIMIT $1`, 0, at)
	parent.Tags = tags
	parent.Sample = &lineage.Sample{Names: []string{"target_account_id"}}
	for i := 1; i <= n; i++ {
		parent.Sample.AddRow([][]byte{[]byte(strconv.Itoa(i))})
	}
	d.Observe(parent)
	for i := 1; i <= n; i++ {
		at = at.Add(3 * time.Millisecond)
		c := q(1, `SELECT "users".* FROM "users" WHERE "users"."account_id" = $1 LIMIT $2`, uint64(i), at)
		c.Tags = tags
		c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(i)), lineage.HashString("1")}
		d.Observe(c)
	}
	return at
}

func TestSamePageTwiceOnOneConnectionIsTwoBursts(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	tags := railsTags("reports", "index")
	at := reportsRequest(d, t0, 40, tags)
	// the same page again 400 ms later on the same pooled connection: longer
	// than --gap, shorter than the idle gap, and every value is in the first
	// request's parent rows, so lineage alone would carry the burst on
	reportsRequest(d, at.Add(400*time.Millisecond), 40, tags)
	d.Flush()
	fs := finals(r.fs)
	if len(fs) != 2 || fs[0].Count != 40 || fs[1].Count != 40 {
		t.Fatalf("want two bursts of 40, got %+v", fs)
	}
	for _, f := range fs {
		if f.Kind != event.KindNPlusOne || f.Lineage == nil || f.Route != "reports#index" {
			t.Errorf("finding %+v", f)
		}
	}
}

func TestRouteChangeOnConnectionEndsBursts(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	at := t0
	for i, route := range [][2]string{{"reports", "index"}, {"statuses", "show"}} {
		for j := 0; j < 6; j++ {
			at = at.Add(2 * time.Millisecond)
			c := q(1, "SELECT * FROM users WHERE id = $1", uint64(i*10+j), at)
			c.Tags = railsTags(route[0], route[1])
			d.Observe(c)
		}
	}
	d.Flush()
	fs := finals(r.fs)
	if len(fs) != 2 || fs[0].Count != 6 || fs[1].Count != 6 || fs[0].Route == fs[1].Route {
		t.Fatalf("want one burst of 6 per route, got %+v", fs)
	}
}

func TestIdleConnectionEndsBursts(t *testing.T) {
	run := func(idle time.Duration) []event.Finding {
		r := &rec{}
		d := New(Config{IdleGap: idle}, r.add)
		at := reportsRequest(d, t0, 6, nil)
		// a later request repeats the lookups with ids it got elsewhere (a
		// cache): the parent does not run again, the connection was idle
		for i := 1; i <= 6; i++ {
			at = at.Add(3 * time.Millisecond)
			if i == 1 {
				at = at.Add(1500 * time.Millisecond)
			}
			c := q(1, `SELECT "users".* FROM "users" WHERE "users"."account_id" = $1 LIMIT $2`, uint64(i), at)
			c.ParamHashes = []uint64{lineage.HashString(strconv.Itoa(i)), lineage.HashString("1")}
			d.Observe(c)
		}
		d.Flush()
		return finals(r.fs)
	}
	if fs := run(0); len(fs) != 2 || fs[0].Count != 6 || fs[1].Count != 6 {
		t.Fatalf("default idle gap: want two bursts of 6, got %+v", fs)
	}
	if fs := run(-1); len(fs) != 1 || fs[0].Count != 12 {
		t.Fatalf("idle gap off: want one burst of 12, got %+v", fs)
	}
}

func TestOneRequestKeepsItsBurstAcrossUntaggedStatements(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	tags := railsTags("reports", "index")
	at := t0
	for i := 0; i < 10; i++ {
		at = at.Add(4 * time.Millisecond)
		c := q(1, "SELECT * FROM users WHERE id = $1", uint64(i), at)
		c.Tags = tags
		d.Observe(c)
		// statements without tags (BEGIN, a clock read) are not a new request
		d.Observe(q(1, "SELECT now()", 0, at.Add(time.Millisecond)))
		d.Observe(q(1, "BEGIN", 0, at.Add(2*time.Millisecond)))
	}
	d.Flush()
	fs := finals(r.fs)
	if len(fs) != 1 || fs[0].Count != 10 || fs[0].Fingerprint != "select * from users where id = ?" {
		t.Fatalf("want one burst of 10, got %+v", fs)
	}
}

func TestRequestIDTagGroupsPerRequest(t *testing.T) {
	r := &rec{}
	d := New(Config{}, r.add)
	at := t0
	for req := 0; req < 2; req++ {
		for j := 0; j < 6; j++ {
			at = at.Add(2 * time.Millisecond)
			c := q(1, "SELECT * FROM users WHERE id = $1", uint64(req*10+j), at)
			c.Tags = map[string]string{"controller": "reports", "action": "index", "request_id": "req-" + strconv.Itoa(req)}
			d.Observe(c)
		}
	}
	d.Flush()
	fs := finals(r.fs)
	if len(fs) != 2 || fs[0].Count != 6 || fs[1].Count != 6 {
		t.Fatalf("want one burst of 6 per request id, got %+v", fs)
	}
}
