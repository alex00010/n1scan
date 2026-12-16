package pgfake

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/pgwire"
)

// wire is a raw protocol client, for checking exactly what the fake sends.
type wire struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

type reply struct {
	t    byte
	body []byte
}

func dial(t *testing.T, h Handler) *wire {
	t.Helper()
	s, err := Start(h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	startup := append(u32(196608), "user\x00u\x00\x00"...)
	c.Write(append(u32(uint32(4+len(startup))), startup...))
	w := &wire{t: t, c: c, r: bufio.NewReader(c)}
	w.ready()
	return w
}

func (w *wire) send(t byte, parts ...[]byte) {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	if _, err := w.c.Write(append(append([]byte{t}, u32(uint32(4+len(body)))...), body...)); err != nil {
		w.t.Fatal(err)
	}
}

// sync sends Sync and returns everything up to and including ReadyForQuery.
func (w *wire) sync() []reply {
	w.t.Helper()
	w.send('S')
	return w.ready()
}

func (w *wire) ready() []reply {
	w.t.Helper()
	var out []reply
	for {
		t, body, err := read(w.r)
		if err != nil {
			w.t.Fatal(err)
		}
		out = append(out, reply{t, body})
		if t == 'Z' {
			return out
		}
	}
}

func (w *wire) parse(name, sql string) { w.send('P', cstr(name), cstr(sql), u16(0)) }

func (w *wire) bind(portal, statement string, paramFormats []int16, params [][]byte, resultFormats []int16) {
	b := append(cstr(portal), cstr(statement)...)
	b = append(b, u16(uint16(len(paramFormats)))...)
	for _, f := range paramFormats {
		b = append(b, u16(uint16(f))...)
	}
	b = append(b, u16(uint16(len(params)))...)
	for _, p := range params {
		if p == nil {
			b = append(b, u32(0xffffffff)...)
			continue
		}
		b = append(b, u32(uint32(len(p)))...)
		b = append(b, p...)
	}
	b = append(b, u16(uint16(len(resultFormats)))...)
	for _, f := range resultFormats {
		b = append(b, u16(uint16(f))...)
	}
	w.send('B', b)
}

func (w *wire) describe(kind byte, name string) { w.send('D', []byte{kind}, cstr(name)) }
func (w *wire) execute(portal string)           { w.send('E', cstr(portal), u32(0)) }

func types(replies []reply) string {
	var b []byte
	for _, r := range replies {
		b = append(b, r.t)
	}
	return string(b)
}

func errorCode(t *testing.T, replies []reply) string {
	t.Helper()
	for _, r := range replies {
		if r.t == 'E' {
			code, _ := pgwire.DecodeError(r.body)
			return code
		}
	}
	t.Fatalf("no error in %q", types(replies))
	return ""
}

func TestExecuteSendsRowsInBindFormats(t *testing.T) {
	w := dial(t, func(string) (*Result, error) {
		return &Result{
			Columns: []Column{{Name: "a", OID: 21}, {Name: "b", OID: 23}, {Name: "c", OID: 20}, {Name: "d", OID: 16}, {Name: "e"}, {Name: "f", OID: 20}},
			Rows:    [][]*string{{Str(7), Str(-8), Str(9), Str("t"), Str("x"), nil}},
		}, nil
	})
	w.parse("", "SELECT")
	w.bind("", "", nil, nil, []int16{1})
	w.describe('P', "")
	w.execute("")
	got := w.sync()
	// No RowDescription after Execute: the client has it from Describe.
	if types(got) != "12TDCZ" {
		t.Fatalf("got %q", types(got))
	}
	desc := got[2].body
	if format := binary.BigEndian.Uint16(desc[len(desc)-2:]); format != 1 {
		t.Fatalf("described format %d, want binary", format)
	}
	var cells [][]byte
	pgwire.DataRowCells(got[3].body, 8, func(_ int, c []byte) { cells = append(cells, c) })
	want := [][]byte{{0, 7}, {0xff, 0xff, 0xff, 0xf8}, {0, 0, 0, 0, 0, 0, 0, 9}, {1}, []byte("x"), nil}
	if len(cells) != len(want) {
		t.Fatalf("cells %v", cells)
	}
	for i := range want {
		if !bytes.Equal(cells[i], want[i]) || (cells[i] == nil) != (want[i] == nil) {
			t.Fatalf("cell %d: %v, want %v", i, cells[i], want[i])
		}
	}

	// Text unless asked otherwise, per column when there is one code each.
	w.bind("", "", nil, nil, []int16{0, 0, 1, 0, 0, 0})
	w.execute("")
	got = w.sync()
	cells = nil
	pgwire.DataRowCells(got[1].body, 8, func(_ int, c []byte) { cells = append(cells, c) })
	if types(got) != "2DCZ" || string(cells[0]) != "7" || !bytes.Equal(cells[2], []byte{0, 0, 0, 0, 0, 0, 0, 9}) || string(cells[3]) != "t" {
		t.Fatalf("got %q %q", types(got), cells)
	}
}

func TestDataRowsErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		col   Column
		value string
		codes []int16
		want  string
	}{
		{"numeric in binary", Column{Name: "n", OID: 1700}, "1.5", []int16{1}, "0A000"},
		{"not an int8", Column{Name: "n", OID: 20}, "x", []int16{1}, "22P02"},
		{"int2 out of range", Column{Name: "n", OID: 21}, "70000", []int16{1}, "22P02"},
		{"unknown format code", Column{Name: "n", OID: 20}, "1", []int16{2}, "22023"},
		{"format count mismatch", Column{Name: "n", OID: 20}, "1", []int16{0, 1}, "08P01"},
	} {
		res := &Result{Columns: []Column{tc.col}, Rows: [][]*string{{Str(tc.value)}}}
		_, err := dataRows(res, tc.codes)
		if e, ok := err.(sqlError); !ok || e.code != tc.want {
			t.Errorf("%s: got %v, want %s", tc.name, err, tc.want)
		}
	}
}

func TestHandlerErrorIsReportedAtExecute(t *testing.T) {
	w := dial(t, func(sql string) (*Result, error) {
		return nil, errors.New("relation \"missing\" does not exist")
	})
	w.parse("s1", "SELECT * FROM missing WHERE id = $1")
	w.describe('S', "s1")
	if got := w.sync(); types(got) != "1tnZ" {
		t.Fatalf("prepare: got %q", types(got))
	}
	w.bind("", "s1", nil, [][]byte{[]byte("1")}, nil)
	w.describe('P', "")
	w.execute("")
	got := w.sync()
	if types(got) != "2nEZ" || errorCode(t, got) != "42601" {
		t.Fatalf("execute: got %q", types(got))
	}
}

func TestPortalKeepsItsSQLFromBind(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	w := dial(t, func(sql string) (*Result, error) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, sql)
		return &Result{Tag: "SELECT 0"}, nil
	})
	w.parse("", "SELECT $1")
	w.bind("", "", nil, [][]byte{[]byte("bound")}, nil)
	w.parse("", "SELECT 'replaced'") // replaces the unnamed statement only
	w.execute("")
	if got := w.sync(); types(got) != "121CZ" {
		t.Fatalf("got %q", types(got))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "SELECT 'bound'" {
		t.Fatalf("ran %q", seen)
	}
}

func TestBindChecksParameters(t *testing.T) {
	w := dial(t, func(string) (*Result, error) { return &Result{Tag: "SELECT 0"}, nil })
	w.parse("s", "SELECT $1, $2")
	if got := w.sync(); types(got) != "1Z" {
		t.Fatalf("parse: got %q", types(got))
	}
	for _, tc := range []struct {
		name    string
		formats []int16
		params  [][]byte
		want    string
	}{
		{"missing parameter", nil, [][]byte{[]byte("1")}, "08P01"},
		{"extra parameter", nil, [][]byte{[]byte("1"), []byte("2"), []byte("3")}, "08P01"},
		{"binary parameter", []int16{1}, [][]byte{{0, 0, 0, 1}, {0, 0, 0, 2}}, "0A000"},
	} {
		w.bind("", "s", tc.formats, tc.params, nil)
		w.execute("")
		got := w.sync()
		if types(got) != "EZ" || errorCode(t, got) != tc.want {
			t.Errorf("%s: got %q", tc.name, types(got))
		}
	}
	// Text values, and NULL whatever its format code, are fine.
	w.bind("", "s", []int16{0, 1}, [][]byte{[]byte("1"), nil}, nil)
	w.execute("")
	if got := w.sync(); types(got) != "2CZ" {
		t.Fatalf("valid bind: got %q", types(got))
	}
}

func TestUnsupportedMessageIsNamed(t *testing.T) {
	w := dial(t, func(string) (*Result, error) { return &Result{}, nil })
	for _, tc := range []struct {
		t    byte
		body []byte
		want string
	}{
		{'F', append(u32(1234), 0, 0, 0, 0, 0, 0), "function calls"},
		{'d', []byte("1\t2\n"), "COPY"},
		{'f', cstr("stop"), "COPY"},
		{'?', nil, `message type '?'`},
	} {
		w.send(tc.t, tc.body)
		got := w.sync()
		var msg string
		if len(got) == 2 && got[0].t == 'E' {
			_, msg = pgwire.DecodeError(got[0].body)
		}
		if types(got) != "EZ" || errorCode(t, got) != "0A000" || !strings.Contains(msg, tc.want) {
			t.Errorf("%q: got %q %q", tc.t, types(got), msg)
		}
	}
}

func TestBindParams(t *testing.T) {
	ten := [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d"), []byte("e"), []byte("f"), []byte("g"), []byte("h"), []byte("i"), []byte("j")}
	for _, tc := range []struct {
		sql    string
		params [][]byte
		want   string
	}{
		{"SELECT $1", ten, "SELECT 'a'"},
		{"SELECT $10, $1", ten, "SELECT 'j', 'a'"},
		{"SELECT $1", [][]byte{nil}, "SELECT NULL"},
		{"SELECT $1", [][]byte{[]byte("it's")}, "SELECT 'it''s'"},
		{"SELECT '$1', $1", ten, "SELECT '$1', 'a'"},
		{"SELECT 'it''s $1', $1", ten, "SELECT 'it''s $1', 'a'"},
		{`SELECT E'\' $1', $1`, ten, `SELECT E'\' $1', 'a'`},
		{`SELECT "$1", "a""$1", $1`, ten, `SELECT "$1", "a""$1", 'a'`},
		{"SELECT a$1 FROM t WHERE x = $1", ten, "SELECT a$1 FROM t WHERE x = 'a'"},
		{"SELECT $1 -- $1\n, $2", ten, "SELECT 'a' -- $1\n, 'b'"},
		{"SELECT /* $1 /* $1 */ $1 */ $1", ten, "SELECT /* $1 /* $1 */ $1 */ 'a'"},
		{"SELECT $$ $1 $$, $tag$ $1 $$ $tag$, $1", ten, "SELECT $$ $1 $$, $tag$ $1 $$ $tag$, 'a'"},
		{"SELECT $2", ten[:1], "SELECT $2"},
		{"SELECT $0", ten, "SELECT $0"},
		{"SELECT '$1", ten, "SELECT '$1"},
	} {
		if got := bindParams(tc.sql, tc.params); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.sql, got, tc.want)
		}
	}
}
