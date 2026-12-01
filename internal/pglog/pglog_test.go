package pglog

import (
	"bytes"
	"compress/gzip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alex00010/n1scan/internal/detect"
	"github.com/alex00010/n1scan/internal/event"
)

func readAll(t *testing.T, in string, format string) ([]event.Query, Stats) {
	t.Helper()
	var qs []event.Query
	r := NewReader(func(q event.Query) { qs = append(qs, q) })
	if err := r.Read(strings.NewReader(in), format); err != nil {
		t.Fatal(err)
	}
	return qs, r.Stats()
}

// findings runs a log through the detector, as n1scan logs does.
func findings(t *testing.T, data []byte) []event.Finding {
	t.Helper()
	var out []event.Finding
	d := detect.New(detect.Config{}, func(f event.Finding) {
		if f.Final && !f.Withdrawn {
			out = append(out, f)
		}
	})
	r := NewReader(func(q event.Query) { d.Observe(q) })
	if err := r.Read(bytes.NewReader(data), FormatAuto); err != nil {
		t.Fatal(err)
	}
	d.Flush()
	return out
}

// Real PostgreSQL 18.1 logs of the client matrix (pgx, database/sql, ...),
// in every destination and with both ways of logging all statements.
func TestRealLogs(t *testing.T) {
	for _, name := range []string{"pg18-duration.log", "pg18-statement.log", "pg18.csv", "pg18.json"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			fs := findings(t, data)
			// the file starts with the end of a psql run, whose loop has no
			// parent; the loops after it must show the authors query
			var loop *event.Finding
			for i := range fs {
				f := &fs[i]
				if f.Kind == event.KindNPlusOne && strings.Contains(f.Fingerprint, "posts where author_id") && f.Count >= 20 && (loop == nil || f.ParentSQL != "") {
					loop = f
				}
			}
			if loop == nil {
				t.Fatalf("no 20x posts loop in %d findings: %+v", len(fs), fs)
			}
			if !strings.Contains(strings.ToLower(loop.ParentSQL), "from authors") {
				t.Errorf("parent = %q, want the authors query", loop.ParentSQL)
			}
			if loop.Distinct < 20 {
				t.Errorf("distinct values = %d, want 20 (parameters from DETAIL)", loop.Distinct)
			}
		})
	}
}

func TestDetectFormat(t *testing.T) {
	cases := map[string]string{
		`{"timestamp":"2026-12-01 13:06:29.088 CET","pid":1}`:                             FormatJSON,
		`2026-12-01 13:06:40.249 CET,"postgres","n1demo",34356,"127.0.0.1:63262",6b0e,1,`: FormatCSV,
		`2026-12-01 13:06:40.249 CET [34356] LOG:  statement: select 1`:                   FormatStderr,
		`2026-12-01 13:06:40 UTC:10.0.0.1(5432):app@shop:[123]:LOG:  statement: select 1`: FormatStderr,
		"\n\n": FormatStderr,
	}
	for in, want := range cases {
		if got := Detect([]byte(in)); got != want {
			t.Errorf("Detect(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestStderrPrefixes(t *testing.T) {
	log := strings.Join([]string{
		// RDS default prefix %t:%r:%u@%d:[%p]:
		`2026-12-01 10:00:00 UTC:10.0.0.7(51000):app@shop:[4242]:LOG:  statement: SELECT 1 FROM t WHERE id = 1`,
		// '%m [%p] user=%u,db=%d,app=%a ' with a multi-line statement
		`2026-12-01 10:00:01.250 UTC [77] user=bob,db=shop,app=web worker LOG:  duration: 0.500 ms  statement: SELECT *`,
		"\tFROM posts",
		"\tWHERE author_id = 3",
		// a session id instead of a pid
		`2026-12-01 10:00:02.000 UTC 656e1f00.4d2 LOG:  statement: SELECT 2`,
	}, "\n") + "\n"
	qs, st := readAll(t, log, FormatAuto)
	if len(qs) != 3 {
		t.Fatalf("got %d queries: %+v", len(qs), qs)
	}
	if qs[0].ConnID == qs[1].ConnID || qs[1].ConnID == qs[2].ConnID {
		t.Errorf("sessions not told apart: %d %d %d", qs[0].ConnID, qs[1].ConnID, qs[2].ConnID)
	}
	if qs[1].SQL != "SELECT *\nFROM posts\nWHERE author_id = 3" {
		t.Errorf("multi-line statement = %q", qs[1].SQL)
	}
	if qs[1].User != "bob" || qs[1].Database != "shop" || qs[1].App != "web worker" {
		t.Errorf("prefix fields = %q %q %q", qs[1].User, qs[1].Database, qs[1].App)
	}
	if qs[1].Duration != 500*time.Microsecond {
		t.Errorf("duration = %v", qs[1].Duration)
	}
	// duration lines are written at the end: start = log time - duration
	want := time.Date(2026, 12, 1, 10, 0, 1, 250e6, time.UTC).Add(-500 * time.Microsecond)
	if !qs[1].Start.Equal(want) {
		t.Errorf("start = %v, want %v", qs[1].Start, want)
	}
	if !st.Coarse {
		t.Error("whole-second timestamp not noticed")
	}
}

func TestStatementThenBareDuration(t *testing.T) {
	// log_statement = 'all' with log_duration = on: the text, then a bare
	// duration; parse and bind lines of log_min_duration_statement are skipped
	log := strings.Join([]string{
		`2026-12-01 10:00:00.100 UTC [9] LOG:  statement: SELECT 1 FROM a WHERE x = 1`,
		`2026-12-01 10:00:00.102 UTC [9] LOG:  duration: 2.000 ms`,
		`2026-12-01 10:00:00.200 UTC [9] LOG:  duration: 0.010 ms  parse <unnamed>: SELECT * FROM b WHERE id = $1`,
		`2026-12-01 10:00:00.201 UTC [9] LOG:  duration: 0.020 ms  bind <unnamed>: SELECT * FROM b WHERE id = $1`,
		`2026-12-01 10:00:00.201 UTC [9] DETAIL:  Parameters: $1 = '7'`,
		`2026-12-01 10:00:00.202 UTC [9] LOG:  duration: 0.030 ms  execute <unnamed>: SELECT * FROM b WHERE id = $1`,
		`2026-12-01 10:00:00.202 UTC [9] DETAIL:  Parameters: $1 = '7'`,
		`2026-12-01 10:00:00.300 UTC [9] LOG:  connection authorized: user=x database=y`,
	}, "\n")
	qs, st := readAll(t, log, FormatStderr)
	if len(qs) != 2 {
		t.Fatalf("got %d queries: %+v", len(qs), qs)
	}
	if qs[0].Duration != 2*time.Millisecond {
		t.Errorf("bare duration not attached: %v", qs[0].Duration)
	}
	if !qs[1].Extended || len(qs[1].Params) != 1 || qs[1].Params[0] != "7" {
		t.Errorf("execute = %+v", qs[1])
	}
	if st.WithParams != 1 || st.Statements != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestParseParams(t *testing.T) {
	got, ok := ParseParams(`Parameters: $1 = 'it''s', $2 = NULL, $3 = '42', $4 = 'a, $5 = b'`)
	want := []string{"it's", "NULL", "42", "a, $5 = b"}
	if !ok || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q", got)
	}
	if _, ok := ParseParams("parameters: $1 = '1'"); !ok {
		t.Error("lower-case prefix (PostgreSQL 12 and older) not read")
	}
	if _, ok := ParseParams("Key (id)=(1) already exists."); ok {
		t.Error("an unrelated DETAIL was read as parameters")
	}
}

func TestMultiStatementMessage(t *testing.T) {
	// psql -c 'SELECT ...; SELECT ...;' is one log line but several statements
	var b strings.Builder
	b.WriteString(`2026-12-01 10:00:00.100 UTC [5] LOG:  duration: 2.000 ms  statement: `)
	for i := 1; i <= 6; i++ {
		b.WriteString("SELECT title FROM posts WHERE author_id = ")
		b.WriteString(string(rune('0' + i)))
		b.WriteString("; ")
	}
	qs, _ := readAll(t, b.String(), FormatStderr)
	if len(qs) != 6 {
		t.Fatalf("got %d queries", len(qs))
	}
	if qs[0].ValuesKey == qs[1].ValuesKey {
		t.Error("literal values not told apart")
	}
}

func TestMissingParametersCountAsDistinct(t *testing.T) {
	var lines []string
	for i := 0; i < 6; i++ {
		lines = append(lines, `2026-12-01 10:00:00.10`+string(rune('0'+i))+` UTC [5] LOG:  execute s1: SELECT * FROM b WHERE id = $1`)
	}
	qs, st := readAll(t, strings.Join(lines, "\n"), FormatStderr)
	if len(qs) != 6 || st.NoParams != 6 {
		t.Fatalf("queries %d, stats %+v", len(qs), st)
	}
	if qs[0].ValuesKey == qs[1].ValuesKey {
		t.Error("executions without logged parameters look identical (would be reported as duplicates)")
	}
}

func TestGzipAndWholeSeconds(t *testing.T) {
	plain := "2026-12-01 10:00:00 UTC [5] LOG:  statement: SELECT 1\n"
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(plain))
	zw.Close()
	var qs []event.Query
	r := NewReader(func(q event.Query) { qs = append(qs, q) })
	if err := r.Read(&buf, FormatAuto); err != nil {
		t.Fatal(err)
	}
	if len(qs) != 1 {
		t.Fatalf("gzip: got %d queries", len(qs))
	}
	if !WholeSeconds([]byte(plain)) || WholeSeconds([]byte("2026-12-01 10:00:00.123 UTC [5] LOG:  x")) {
		t.Error("WholeSeconds")
	}
}

func TestTimezoneOffsets(t *testing.T) {
	a, _, _ := parseTS("2026-12-01 10:00:00.5+01")
	b, _, _ := parseTS("2026-12-01 09:00:00.5 UTC")
	if !a.Equal(b) {
		t.Errorf("+01 offset: %v vs %v", a, b)
	}
	c, frac, ok := parseTS("2026-12-01T09:00:00Z")
	if !ok || frac || !c.Equal(b.Add(-500*time.Millisecond)) {
		t.Errorf("ISO form: %v %v %v", c, frac, ok)
	}
}

func FuzzRead(f *testing.F) {
	for _, name := range []string{"pg18-duration.log", "pg18.csv", "pg18.json"} {
		if data, err := os.ReadFile("testdata/" + name); err == nil {
			f.Add(data[:min(len(data), 4096)])
		}
	}
	f.Add([]byte("2026-12-01 10:00:00.1 UTC [1] LOG:  execute x: SELECT $1\n2026-12-01 10:00:00.1 UTC [1] DETAIL:  Parameters: $1 = '"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := NewReader(func(event.Query) {})
		for _, format := range []string{FormatAuto, FormatStderr, FormatCSV, FormatJSON} {
			_ = r.Read(bytes.NewReader(data), format)
		}
		ParseParams(string(data))
	})
}
