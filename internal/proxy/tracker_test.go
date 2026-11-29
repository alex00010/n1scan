package proxy

import (
	"encoding/binary"
	"testing"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/pgwire"
)

// Protocol-level tests of the tracker, no server needed.

func msg(t byte, parts ...any) pgwire.Frame {
	var body []byte
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			body = append(body, v...)
			body = append(body, 0)
		case []byte:
			body = append(body, v...)
		case int16:
			body = binary.BigEndian.AppendUint16(body, uint16(v))
		case int32:
			body = binary.BigEndian.AppendUint32(body, uint32(v))
		}
	}
	raw := []byte{t, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(raw[1:], uint32(4+len(body)))
	return pgwire.Frame{Type: t, Raw: append(raw, body...)}
}

func parse(name, sql string) pgwire.Frame { return msg('P', name, sql, int16(0)) }
func bind(portal, stmt string, params ...string) pgwire.Frame {
	parts := []any{portal, stmt, int16(0), int16(len(params))}
	for _, p := range params {
		parts = append(parts, int32(len(p)), []byte(p))
	}
	parts = append(parts, int16(0))
	return msg('B', parts...)
}
func execute(portal string) pgwire.Frame { return msg('E', portal, int32(0)) }

var (
	sync_      = msg('S')
	parseOK    = msg('1')
	bindOK     = msg('2')
	ready      = msg('Z', []byte{'I'})
	complete   = func(tag string) pgwire.Frame { return msg('C', tag) }
	errorResp  = msg('E', []byte{'S'}, "ERROR", []byte{'C'}, "22012", []byte{'M'}, "division by zero", []byte{0})
	funcResult = msg('V', int32(-1))
)

func newTestTracker() (*tracker, *[]event.Query) {
	var got []event.Query
	tr := newTracker(1, map[string]string{"application_name": "test"}, func(q event.Query) { got = append(got, q) })
	return tr, &got
}

func TestTrackerPipelineWithError(t *testing.T) {
	tr, got := newTestTracker()
	// three executions pipelined in one Sync; the second fails, the third is skipped by the server
	for _, f := range []pgwire.Frame{
		parse("", "SELECT $1::int"), bind("", "", "1"), execute(""),
		parse("", "SELECT 1/$1"), bind("", "", "0"), execute(""),
		parse("", "SELECT 3"), bind("", ""), execute(""),
		sync_,
	} {
		tr.client(f)
	}
	for _, f := range []pgwire.Frame{parseOK, bindOK, complete("SELECT 1"), parseOK, bindOK, errorResp, ready} {
		tr.server(f)
	}
	// next pipeline must still line up
	tr.client(parse("s1", "SELECT 4"))
	tr.client(bind("", "s1"))
	tr.client(execute(""))
	tr.client(sync_)
	for _, f := range []pgwire.Frame{parseOK, bindOK, complete("SELECT 1"), ready} {
		tr.server(f)
	}
	if len(*got) != 3 {
		t.Fatalf("want 3 queries, got %d: %+v", len(*got), *got)
	}
	q := *got
	if q[0].SQL != "SELECT $1::int" || q[0].Params[0] != "1" || q[0].Err != "" || q[0].Tag != "SELECT 1" {
		t.Errorf("q0 %+v", q[0])
	}
	if q[1].SQL != "SELECT 1/$1" || q[1].Err != "division by zero" {
		t.Errorf("q1 %+v", q[1])
	}
	if q[2].SQL != "SELECT 4" || q[2].Err != "" || q[2].App != "test" {
		t.Errorf("q2 %+v", q[2])
	}
}

func TestTrackerSimpleMultiStatement(t *testing.T) {
	tr, got := newTestTracker()
	tr.client(msg('Q', "SELECT 1; SELECT 2; SELECT 1/0; SELECT 4"))
	for _, f := range []pgwire.Frame{complete("SELECT 1"), complete("SELECT 1"), errorResp, ready} {
		tr.server(f)
	}
	if len(*got) != 3 || (*got)[2].SQL != "SELECT 1/0" || (*got)[2].Err == "" || (*got)[1].SQL != "SELECT 2" {
		t.Fatalf("%+v", *got)
	}
}

func TestTrackerFunctionCallKeepsAlignment(t *testing.T) {
	tr, got := newTestTracker()
	tr.client(msg('F', int32(1234), int16(0), int16(0), int16(0)))
	tr.client(msg('Q', "SELECT 'after'"))
	tr.server(funcResult)
	tr.server(ready) // answers the FunctionCall
	if len(*got) != 0 {
		t.Fatalf("FunctionCall's ReadyForQuery consumed the next query: %+v", *got)
	}
	tr.server(complete("SELECT 1"))
	tr.server(ready)
	if len(*got) != 1 || (*got)[0].SQL != "SELECT 'after'" {
		t.Fatalf("%+v", *got)
	}
}

func TestTrackerNamedStatementsAndClose(t *testing.T) {
	tr, got := newTestTracker()
	tr.client(parse("st", "SELECT * FROM t WHERE id = $1"))
	tr.client(sync_)
	tr.server(parseOK)
	tr.server(ready)
	for i := 0; i < 3; i++ {
		tr.client(bind("", "st", "7"))
		tr.client(execute(""))
		tr.client(sync_)
		tr.server(bindOK)
		tr.server(complete("SELECT 1"))
		tr.server(ready)
	}
	tr.client(msg('C', []byte{'S'}, "st"))
	if _, ok := tr.stmts["st"]; ok {
		t.Error("Close did not forget the statement")
	}
	if len(*got) != 3 || (*got)[2].SQL != "SELECT * FROM t WHERE id = $1" || (*got)[0].ValuesKey != (*got)[2].ValuesKey {
		t.Fatalf("%+v", *got)
	}
}

func TestTrackerIgnoresGarbage(t *testing.T) {
	tr, _ := newTestTracker()
	for _, f := range []pgwire.Frame{msg('B'), msg('P'), msg('E'), msg('C'), msg('Q')} {
		safe(func() { tr.client(f) })
	}
	for _, f := range []pgwire.Frame{msg('C'), msg('E'), msg('Z'), msg('R')} {
		safe(func() { tr.server(f) })
	}
}

func TestRenderParam(t *testing.T) {
	cases := []struct {
		v    []byte
		fmt  int16
		oid  uint32
		want string
	}{
		{nil, 0, 0, "NULL"},
		{[]byte("abc"), 0, 0, "abc"},
		{[]byte{0, 0, 0, 42}, 1, 23, "42"},
		{[]byte{0, 0, 0, 0, 0, 0, 1, 0}, 1, 20, "256"},
		{[]byte{1}, 1, 16, "true"},
		{[]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}, 1, 2950, "12345678-9abc-def0-1234-56789abcdef0"},
		{[]byte{0xde, 0xad}, 1, 17, `\xdead`},
	}
	for _, c := range cases {
		if got := renderParam(c.v, c.fmt, c.oid); got != c.want {
			t.Errorf("renderParam(%v,%d,%d) = %q want %q", c.v, c.fmt, c.oid, got, c.want)
		}
	}
}
