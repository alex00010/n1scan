// Package pglog reads PostgreSQL server logs and turns the statements they
// record into queries for the detector, so N+1 loops can be found in logs a
// server already writes (staging, production, a CI database) without a proxy.
//
// It understands the three log_destination formats: stderr (any
// log_line_prefix that contains a timestamp and, ideally, the process id),
// csvlog and jsonlog. Statements are taken from log_statement = 'all' lines
// ("statement:", "execute ...:") and from log_min_duration_statement lines
// ("duration: ... statement:"). Bind parameters come from the DETAIL line.
package pglog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/fingerprint"
	"github.com/alex00010/n1scan/internal/lineage"
)

// Formats.
const (
	FormatAuto   = "auto"
	FormatStderr = "stderr"
	FormatCSV    = "csv"
	FormatJSON   = "json"
)

// Stats counts what a Reader saw.
type Stats struct {
	Lines      int // physical lines or records read
	Statements int // statements turned into queries
	WithParams int // extended-protocol executions whose parameters were logged
	NoParams   int // extended-protocol executions logged without parameters
	Skipped    int // log records that were not statements (errors, plans, connections, ...)
	Coarse     bool
}

// record is one log entry, whatever the format.
type record struct {
	ts       time.Time
	frac     bool // timestamp had sub-second precision
	session  string
	severity string
	message  string
	detail   string
	user, db string
	app      string
}

// pending is a statement waiting for its DETAIL line (stderr format) or for a
// bare "duration:" line (log_statement together with log_duration).
type pending struct {
	q        event.Query
	extended bool
	params   bool
	timed    bool // the record carried its own duration
}

// Reader turns log records into queries.
type Reader struct {
	emit     func(event.Query)
	sessions map[string]int64
	// last is the statement from the previous record: a DETAIL line or a
	// bare duration line for the same session completes it, anything else
	// emits it (PostgreSQL writes a message and its DETAIL together)
	last     *pending
	lastSess string
	stats    Stats
	salt     uint64 // makes unknown parameter values distinct per execution
}

// NewReader returns a Reader that calls emit for each statement, in log order.
func NewReader(emit func(event.Query)) *Reader {
	return &Reader{emit: emit, sessions: map[string]int64{}}
}

// Stats reports what was read so far.
func (r *Reader) Stats() Stats { return r.stats }

// Prepare buffers a log stream and decompresses it when it is gzipped.
func Prepare(in io.Reader) (*bufio.Reader, error) {
	br := bufio.NewReaderSize(in, 1<<20)
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		return bufio.NewReaderSize(gz, 1<<20), nil
	}
	return br, nil
}

// WholeSeconds reports whether the timestamps in the first bytes of a log
// have no fraction of a second (%t instead of %m).
func WholeSeconds(head []byte) bool {
	seen := 0
	for _, m := range tsRe.FindAllSubmatch(head, 200) {
		if len(m[2]) > 0 {
			return false
		}
		seen++
	}
	return seen > 0
}

// Sessions is the number of distinct sessions seen.
func (r *Reader) Sessions() int { return len(r.sessions) }

// Read parses one log stream. format is auto, stderr, csv or json; gzip input
// is detected and decompressed.
func (r *Reader) Read(in io.Reader, format string) error {
	br, ok := in.(*bufio.Reader)
	if !ok {
		var err error
		if br, err = Prepare(in); err != nil {
			return err
		}
	}
	if format == "" || format == FormatAuto {
		head, _ := br.Peek(64 << 10)
		format = Detect(head)
	}
	var err error
	switch format {
	case FormatStderr:
		err = r.readStderr(br)
	case FormatCSV:
		err = r.readCSV(br)
	case FormatJSON:
		err = r.readJSON(br)
	default:
		return fmt.Errorf("unknown log format %q (auto, stderr, csv, json)", format)
	}
	r.Flush()
	return err
}

// Flush emits the statement still waiting for a DETAIL or duration line.
func (r *Reader) Flush() {
	if r.last != nil {
		r.finish(r.last)
		r.last = nil
	}
}

// Detect guesses the format from the first bytes of a log.
func Detect(head []byte) string {
	for _, line := range bytes.Split(head, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if line[0] == '{' {
			return FormatJSON
		}
		// csvlog: the line starts with the timestamp and a comma follows it
		if loc := tsRe.FindIndex(line); loc != nil && loc[0] == 0 && loc[1] < len(line) && line[loc[1]] == ',' {
			return FormatCSV
		}
		return FormatStderr
	}
	return FormatStderr
}

// tsRe matches the timestamps PostgreSQL writes (%t, %m, csvlog, jsonlog),
// with an optional zone abbreviation or numeric offset.
var tsRe = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(\.\d+)?( ?(?:[A-Z]{1,5}\b|[+-]\d{2}(?::?\d{2})?|Z))?`)

// sevRe finds the severity that ends the log_line_prefix.
var sevRe = regexp.MustCompile(`(?:^|[^A-Za-z])(LOG|DETAIL|STATEMENT|ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DEBUG[1-5]?|HINT|CONTEXT|LOCATION|QUERY):  `)

// pidRe finds %p in a prefix: "[12345]", "pid=12345" or "[12345-1]"'s first part.
var pidRe = regexp.MustCompile(`\[(\d+)\]|\bpid=(\d+)|\[(\d+)-\d+\]`)

// sessRe finds %c (session id: hex start time "." hex pid).
var sessRe = regexp.MustCompile(`\b([0-9a-f]{6,}\.[0-9a-f]{1,8})\b`)

func parseTS(s string) (time.Time, bool, bool) {
	m := tsRe.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false, false
	}
	layout := "2006-01-02 15:04:05"
	base := strings.Replace(m[1], "T", " ", 1)
	t, err := time.Parse(layout, base)
	if err != nil {
		return time.Time{}, false, false
	}
	frac := m[2] != ""
	if frac {
		if ns, err := strconv.ParseFloat("0"+m[2], 64); err == nil {
			t = t.Add(time.Duration(ns * float64(time.Second)))
		}
	}
	// numeric offsets shift to UTC; zone names are kept as is: only the
	// distance between statements matters
	if z := strings.TrimSpace(m[3]); z != "" && (z[0] == '+' || z[0] == '-') {
		z = strings.ReplaceAll(z, ":", "")
		if len(z) == 3 {
			z += "00"
		}
		if h, err := strconv.Atoi(z[1:3]); err == nil {
			mi, _ := strconv.Atoi(z[3:5])
			off := time.Duration(h)*time.Hour + time.Duration(mi)*time.Minute
			if z[0] == '+' {
				t = t.Add(-off)
			} else {
				t = t.Add(off)
			}
		}
	}
	return t, frac, true
}

func (r *Reader) readStderr(br *bufio.Reader) error {
	var cur *record
	flush := func() {
		if cur != nil {
			r.handle(cur)
			cur = nil
		}
	}
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			r.stats.Lines++
			line = strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(line, "\t") {
				// continuation of a multi-line message
				if cur != nil {
					if cur.severity == "DETAIL" {
						cur.detail += "\n" + line[1:]
					} else {
						cur.message += "\n" + line[1:]
					}
				}
			} else if loc := sevRe.FindStringSubmatchIndex(line); loc != nil {
				flush()
				prefix := line[:loc[2]]
				sev := line[loc[2]:loc[3]]
				body := line[loc[1]:]
				rec := &record{severity: sev}
				rec.ts, rec.frac, _ = parseTS(prefix)
				rec.session = sessionOf(prefix)
				rec.user, rec.db, rec.app = prefixField(prefix, "user"), prefixField(prefix, "db"), prefixField(prefix, "app")
				if sev == "DETAIL" {
					rec.detail = body
				} else {
					rec.message = body
				}
				cur = rec
			} else if cur != nil && line != "" {
				// a line without prefix inside a message (some collectors drop the tab)
				cur.message += "\n" + line
			}
		}
		if err == io.EOF {
			flush()
			return nil
		}
		if err != nil {
			flush()
			return err
		}
	}
}

func sessionOf(prefix string) string {
	if m := pidRe.FindStringSubmatch(prefix); m != nil {
		for _, g := range m[1:] {
			if g != "" {
				return g
			}
		}
	}
	if m := sessRe.FindStringSubmatch(prefix); m != nil {
		return m[1]
	}
	return ""
}

var fieldRe = map[string]*regexp.Regexp{
	"user": regexp.MustCompile(`\buser=([^,\s\]]+)`),
	"db":   regexp.MustCompile(`\b(?:db|database)=([^,\s\]]+)`),
	"app":  regexp.MustCompile(`\b(?:app|application)=([^,\]]*?)(?:,|\s[a-z]+=|\s*$)`),
}

// prefixField reads user=, db= and app= from a log_line_prefix.
func prefixField(prefix, name string) string {
	if m := fieldRe[name].FindStringSubmatch(prefix); m != nil {
		v := strings.TrimSpace(m[1])
		if v == "[unknown]" {
			return ""
		}
		return v
	}
	return ""
}

// csvlog columns (stable since 9.x; later versions only append)
const (
	csvTime     = 0
	csvUser     = 1
	csvDB       = 2
	csvPID      = 3
	csvSession  = 5
	csvSeverity = 11
	csvMessage  = 13
	csvDetail   = 14
	csvApp      = 22
)

func (r *Reader) readCSV(br *bufio.Reader) error {
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	for {
		f, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				continue
			}
			return err
		}
		r.stats.Lines++
		if len(f) <= csvDetail {
			continue
		}
		rec := &record{severity: f[csvSeverity], message: f[csvMessage], detail: f[csvDetail], user: f[csvUser], db: f[csvDB]}
		rec.ts, rec.frac, _ = parseTS(f[csvTime])
		rec.session = f[csvSession]
		if rec.session == "" {
			rec.session = f[csvPID]
		}
		if len(f) > csvApp {
			rec.app = f[csvApp]
		}
		r.handle(rec)
	}
}

type jsonRec struct {
	Timestamp string          `json:"timestamp"`
	PID       json.RawMessage `json:"pid"`
	Session   string          `json:"session_id"`
	Severity  string          `json:"error_severity"`
	Message   string          `json:"message"`
	Detail    string          `json:"detail"`
	User      string          `json:"user"`
	DB        string          `json:"dbname"`
	App       string          `json:"application_name"`
}

func (r *Reader) readJSON(br *bufio.Reader) error {
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			r.stats.Lines++
			var j jsonRec
			if json.Unmarshal(line, &j) == nil {
				rec := &record{severity: j.Severity, message: j.Message, detail: j.Detail, user: j.User, db: j.DB, app: j.App}
				rec.ts, rec.frac, _ = parseTS(j.Timestamp)
				rec.session = j.Session
				if rec.session == "" {
					rec.session = strings.Trim(string(j.PID), `"`)
				}
				r.handle(rec)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

var durRe = regexp.MustCompile(`(?s)^duration: ([0-9]+(?:\.[0-9]+)?) ms(?:  (.*))?$`)

// handle applies one record.
func (r *Reader) handle(rec *record) {
	if rec.ts.IsZero() {
		r.stats.Skipped++
		return
	}
	if !rec.frac {
		r.stats.Coarse = true
	}
	sess := rec.session
	same := r.last != nil && r.lastSess == sess
	switch rec.severity {
	case "DETAIL":
		if same {
			r.attachParams(r.last, rec.detail)
		}
		return
	case "ERROR":
		if same {
			r.last.q.Err = firstLine(rec.message)
		}
		return
	case "LOG":
	default:
		return
	}
	msg := rec.message
	var dur time.Duration
	timed := false
	if m := durRe.FindStringSubmatch(msg); m != nil {
		ms, _ := strconv.ParseFloat(m[1], 64)
		dur = time.Duration(ms * float64(time.Millisecond))
		timed = true
		msg = m[2]
		if msg == "" {
			// bare duration (log_duration, or log_statement already printed
			// the text): it belongs to this session's previous statement
			if same && !r.last.timed {
				r.last.q.Duration = dur
				r.last.timed = true
			}
			return
		}
	}
	r.Flush()
	sql, extended, ok := statementOf(msg)
	if !ok {
		r.stats.Skipped++
		return
	}
	start := rec.ts
	if timed {
		// duration lines are written when the statement ends
		start = rec.ts.Add(-dur)
	}
	p := &pending{q: event.Query{
		ConnID:   r.conn(sess),
		App:      rec.app,
		Database: rec.db,
		User:     rec.user,
		SQL:      sql,
		Extended: extended,
		Start:    start,
		Duration: dur,
	}, extended: extended, timed: timed}
	if rec.detail != "" {
		r.attachParams(p, rec.detail)
	}
	r.last, r.lastSess = p, sess
}

// statementOf extracts the SQL from a LOG message.
func statementOf(msg string) (sql string, extended, ok bool) {
	switch {
	case strings.HasPrefix(msg, "statement: "):
		return msg[len("statement: "):], false, true
	case strings.HasPrefix(msg, "execute "):
		rest := msg[len("execute "):]
		if i := strings.Index(rest, ": "); i >= 0 {
			// "execute fetch from" (a cursor) is a FETCH, not a new execution
			return rest[i+2:], true, !strings.HasPrefix(rest, "fetch from ")
		}
	}
	return "", false, false
}

func (r *Reader) conn(sess string) int64 {
	if id, ok := r.sessions[sess]; ok {
		return id
	}
	id := int64(len(r.sessions) + 1)
	r.sessions[sess] = id
	return id
}

func (r *Reader) attachParams(p *pending, detail string) {
	vals, ok := ParseParams(detail)
	if !ok {
		return
	}
	p.q.Params = vals
	p.params = true
}

// ParseParams reads a "parameters: $1 = '42', $2 = NULL" detail line.
func ParseParams(detail string) ([]string, bool) {
	d := strings.TrimSpace(detail)
	var rest string
	switch {
	case strings.HasPrefix(d, "parameters: "):
		rest = d[len("parameters: "):]
	case strings.HasPrefix(d, "Parameters: "):
		rest = d[len("Parameters: "):]
	default:
		return nil, false
	}
	var out []string
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, ", ")
		if !strings.HasPrefix(rest, "$") {
			break
		}
		eq := strings.Index(rest, " = ")
		if eq < 0 {
			break
		}
		rest = rest[eq+3:]
		if strings.HasPrefix(rest, "'") {
			var b strings.Builder
			i := 1
			for i < len(rest) {
				if rest[i] == '\'' {
					if i+1 < len(rest) && rest[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					break
				}
				b.WriteByte(rest[i])
				i++
			}
			out = append(out, b.String())
			if i < len(rest) {
				i++
			}
			rest = rest[i:]
		} else {
			end := strings.Index(rest, ", $")
			if end < 0 {
				end = len(rest)
			}
			out = append(out, strings.TrimSpace(rest[:end]))
			rest = rest[end:]
		}
	}
	return out, len(out) > 0
}

// finish emits a logged statement. A simple-protocol message with several
// statements ("SELECT ...; SELECT ...;", as psql -c or a script sends) is
// logged once but ran as several statements: each one is emitted, sharing
// the logged duration.
func (r *Reader) finish(p *pending) {
	if !p.extended && strings.Contains(p.q.SQL, ";") {
		if parts := fingerprint.Split(p.q.SQL); len(parts) > 1 {
			step := p.q.Duration / time.Duration(len(parts))
			for i, sql := range parts {
				one := *p
				one.q.SQL = sql
				one.q.Start = p.q.Start.Add(time.Duration(i) * step)
				one.q.Duration = step
				r.finishOne(&one)
			}
			return
		}
	}
	r.finishOne(p)
}

// finishOne computes the fingerprint and value hashes and emits the query.
func (r *Reader) finishOne(p *pending) {
	q := p.q
	fp := fingerprint.Of(q.SQL)
	q.Fingerprint = fp.Fingerprint
	q.RedactedSQL = fp.Redacted
	if t := firstWord(q.SQL); t == "rollback" || t == "abort" {
		q.Tag = "ROLLBACK"
	}
	if strings.Contains(q.SQL, "/*") {
		q.Tags = fingerprint.Tags(q.SQL)
	}
	vals := fp.Values
	if p.extended {
		vals = q.Params
		if p.params {
			r.stats.WithParams++
		} else if strings.Contains(q.SQL, "$") {
			r.stats.NoParams++
		}
	}
	h := fnv.New64a()
	for _, v := range vals {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	if p.extended && !p.params && strings.Contains(q.SQL, "$") {
		// the log did not record the values: count every execution as
		// distinct rather than report a loop as identical duplicates
		r.salt++
		fmt.Fprintf(h, "\x01%d", r.salt)
	}
	q.ValuesKey = h.Sum64()
	if len(vals) > 0 {
		q.ParamHashes = make([]uint64, len(vals))
		for i, v := range vals {
			q.ParamHashes[i] = lineage.HashString(v)
		}
	}
	r.stats.Statements++
	if r.emit != nil {
		r.emit(q)
	}
}

func firstWord(sql string) string {
	s := strings.TrimLeft(sql, " \t\r\n;(")
	end := strings.IndexAny(s, " \t\r\n;(")
	if end < 0 {
		end = len(s)
	}
	return strings.ToLower(s[:end])
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
