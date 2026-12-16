// Package pgfake is a tiny in-process PostgreSQL server for the demo and for
// tests that should not need a real database. It speaks the startup phase
// (trust authentication, no TLS) and the simple and extended query protocols.
// Answers come from a Handler.
package pgfake

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alex00010/n1scan/internal/pgwire"
)

// Result of one statement. Values are in text format; nil is NULL.
type Result struct {
	Columns []Column
	Rows    [][]*string
	Tag     string // CommandComplete tag; default "SELECT <rows>"
}

// Column of a result.
type Column struct {
	Name string
	OID  uint32 // 20 int8, 25 text, 16 bool, ...
}

// Handler answers one SQL statement.
type Handler func(sql string) (*Result, error)

// Server is a running fake.
type Server struct {
	ln      net.Listener
	handler Handler
	delay   time.Duration
	wg      sync.WaitGroup
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
}

// Options of a fake server.
type Options struct {
	// Delay is added before every statement's answer, so timings look like a
	// real server's.
	Delay time.Duration
}

// portal is a bound prepared statement. Its SQL is fixed at Bind, so a later
// Parse that replaces the statement does not change what the portal runs.
type portal struct {
	bind pgwire.Bind
	sql  string
}

// Start listens on a free loopback port.
func Start(h Handler, opt Options) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, handler: h, delay: opt.Delay, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Addr is host:port.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close stops the server and its connections.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.ln.Close()
	s.wg.Wait()
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				c.Close()
			}()
			s.handle(c)
		}()
	}
}

const (
	sslRequest    = 80877103
	gssRequest    = 80877104
	cancelRequest = 80877102
)

func (s *Server) handle(c net.Conn) {
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	for {
		var hdr [8]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(hdr[:4]))
		code := binary.BigEndian.Uint32(hdr[4:])
		if n < 8 || n > 10000 {
			return
		}
		if _, err := io.CopyN(io.Discard, r, int64(n-8)); err != nil {
			return
		}
		switch code {
		case sslRequest, gssRequest:
			c.Write([]byte{'N'})
			continue
		case cancelRequest:
			return
		}
		break
	}
	msg(w, 'R', u32(0)) // AuthenticationOk
	for _, kv := range [][2]string{{"server_version", "16.0 (n1scan simulated)"}, {"client_encoding", "UTF8"}, {"server_encoding", "UTF8"},
		{"standard_conforming_strings", "on"}, {"DateStyle", "ISO, MDY"}, {"integer_datetimes", "on"}, {"TimeZone", "UTC"}} {
		msg(w, 'S', cstr(kv[0]), cstr(kv[1]))
	}
	msg(w, 'K', u32(4242), u32(1)) // BackendKeyData
	msg(w, 'Z', []byte{'I'})
	if w.Flush() != nil {
		return
	}
	statements := make(map[string]pgwire.Parse)
	portals := make(map[string]portal)
	var skipUntilSync bool
	var unhandled byte // first message type the fake does not answer
	failExtended := func(code, detail string) {
		errorMsg(w, code, detail)
		skipUntilSync = true
	}
	for {
		t, body, err := read(r)
		if err != nil {
			return
		}
		if skipUntilSync && strings.ContainsRune("PBDEC", rune(t)) {
			continue
		}
		switch t {
		case 'X':
			return
		case 'Q':
			sql := strings.TrimRight(string(body), "\x00")
			s.query(w, sql)
			msg(w, 'Z', []byte{'I'})
		case 'P':
			p, err := pgwire.DecodeParse(body)
			if err != nil {
				failExtended("08P01", err.Error())
				break
			}
			statements[p.Name] = p
			msg(w, '1')
		case 'B':
			b, err := pgwire.DecodeBind(body)
			if err != nil {
				failExtended("08P01", err.Error())
				break
			}
			statement, ok := statements[b.Statement]
			if !ok {
				failExtended("26000", fmt.Sprintf("prepared statement %q does not exist", b.Statement))
				break
			}
			if n := numParams(statement); len(b.Params) != n {
				failExtended("08P01", fmt.Sprintf("bind message supplies %d parameters, but prepared statement %q requires %d", len(b.Params), b.Statement, n))
				break
			}
			if binaryParam(b) {
				failExtended("0A000", "the simulated server does not support binary parameters")
				break
			}
			portals[b.Portal] = portal{bind: b, sql: bindParams(statement.Query, b.Params)}
			msg(w, '2')
		case 'D':
			// Describe and Close have the same kind-and-name payload.
			kind, name := pgwire.DecodeClose(body)
			if len(body) < 2 || bytes.IndexByte(body[1:], 0) != len(body)-2 {
				failExtended("08P01", "invalid Describe message")
				break
			}
			var sql string
			var statement pgwire.Parse
			var paramCount int
			switch kind {
			case 'S':
				var ok bool
				statement, ok = statements[name]
				if !ok {
					failExtended("26000", fmt.Sprintf("prepared statement %q does not exist", name))
					break
				}
				// Handlers can match literals (for example, a regex on author_id).
				// Probe with a quoted '1' so the handler returns the expected columns.
				sql = replacePlaceholders(statement.Query, func(int) string { return "'1'" })
				paramCount = numParams(statement)
				if paramCount > math.MaxUint16 {
					failExtended("08P01", "too many parameters")
				}
			case 'P':
				p, ok := portals[name]
				if !ok {
					failExtended("34000", fmt.Sprintf("portal %q does not exist", name))
					break
				}
				sql = p.sql
			default:
				failExtended("08P01", "invalid Describe kind")
			}
			if skipUntilSync {
				break
			}
			res, err := s.handler(sql)
			if err != nil {
				// PostgreSQL reports this when the statement runs: describe
				// it as returning nothing and let Execute send the error.
				res = nil
			}
			if kind == 'S' {
				parameterDescription(w, paramCount, statement.ParamOIDs)
			}
			if res == nil || len(res.Columns) == 0 {
				msg(w, 'n')
			} else {
				var formats []int16
				if kind == 'P' {
					// A portal's description carries the formats asked for
					// in Bind; a statement's says text until it is bound.
					formats, _ = resultFormats(portals[name].bind.ResultFormats, len(res.Columns))
				}
				rowDescription(w, res.Columns, formats)
			}
		case 'E':
			if bytes.IndexByte(body, 0) < 0 {
				failExtended("08P01", "invalid Execute message")
				break
			}
			name := pgwire.DecodeExecute(body)
			p, ok := portals[name]
			if !ok {
				failExtended("34000", fmt.Sprintf("portal %q does not exist", name))
				break
			}
			res, err := s.run(p.sql)
			if err != nil {
				failExtended("42601", err.Error())
				break
			}
			// Like PostgreSQL, send no RowDescription here: the client has
			// it from Describe and gets the rows in the formats it asked for
			// in Bind (pgx asks for binary int8, for example).
			rows, err := dataRows(res, p.bind.ResultFormats)
			if err != nil {
				e := err.(sqlError)
				failExtended(e.code, e.text)
				break
			}
			writeResult(w, res, rows)
		case 'C':
			kind, name := pgwire.DecodeClose(body)
			switch kind {
			case 'S':
				delete(statements, name)
				for portalName, p := range portals {
					if p.bind.Statement == name {
						delete(portals, portalName)
					}
				}
			case 'P':
				delete(portals, name)
			}
			msg(w, '3')
		case 'S':
			skipUntilSync = false
			if unhandled != 0 {
				errorMsg(w, "0A000", unsupported(unhandled))
				unhandled = 0
			}
			msg(w, 'Z', []byte{'I'})
		case 'H':
		default:
			if unhandled == 0 {
				unhandled = t
			}
		}
		if w.Flush() != nil {
			return
		}
	}
}

// unsupported is the error for a message type the fake does not answer.
func unsupported(t byte) string {
	switch t {
	case 'F':
		return "the simulated server does not support function calls"
	case 'd', 'c', 'f':
		return "the simulated server does not support COPY"
	}
	return fmt.Sprintf("the simulated server does not support message type %q", t)
}

func (s *Server) query(w *bufio.Writer, sql string) {
	if strings.TrimSpace(strings.TrimRight(strings.TrimSpace(sql), ";")) == "" {
		msg(w, 'I', nil)
		return
	}
	res, err := s.run(sql)
	if err != nil {
		errorMsg(w, "42601", err.Error())
		return
	}
	if res != nil && len(res.Columns) > 0 {
		rowDescription(w, res.Columns, nil)
	}
	rows, _ := dataRows(res, nil) // all text, cannot fail
	writeResult(w, res, rows)
}

func (s *Server) run(sql string) (*Result, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.handler(sql)
}

func parameterDescription(w *bufio.Writer, count int, oids []uint32) {
	b := u16(uint16(count))
	for i := range count {
		var oid uint32
		if i < len(oids) {
			oid = oids[i]
		}
		b = append(b, u32(oid)...)
	}
	msg(w, 't', b)
}

// rowDescription describes cols; formats holds one format code per column,
// or nil for all text.
func rowDescription(w *bufio.Writer, cols []Column, formats []int16) {
	b := u16(uint16(len(cols)))
	for i, col := range cols {
		var format int16
		if formats != nil {
			format = formats[i]
		}
		b = append(b, cstr(col.Name)...)
		b = append(b, u32(0)...)             // table oid
		b = append(b, u16(0)...)             // attnum
		b = append(b, u32(col.typeOID())...) // type oid
		b = append(b, u16(0xffff)...)        // typlen -1
		b = append(b, u32(0xffffffff)...)
		b = append(b, u16(uint16(format))...)
	}
	msg(w, 'T', b)
}

func (c Column) typeOID() uint32 {
	if c.OID == 0 {
		return 25
	}
	return c.OID
}

// resultFormats expands the result format codes of a Bind to one per
// column, the way PostgreSQL reads them: none means all text, one applies to
// every column.
func resultFormats(codes []int16, columns int) ([]int16, error) {
	formats := make([]int16, columns)
	switch len(codes) {
	case 0:
	case 1:
		for i := range formats {
			formats[i] = codes[0]
		}
	case columns:
		copy(formats, codes)
	default:
		return nil, sqlError{"08P01", fmt.Sprintf("bind message has %d result formats but query has %d columns", len(codes), columns)}
	}
	return formats, nil
}

// sqlError is an error the client gets with its own SQLSTATE.
type sqlError struct{ code, text string }

func (e sqlError) Error() string { return e.text }

// dataRows encodes the rows of res as DataRow bodies, each value in the
// format asked for in Bind (no codes: all text). Binary is supported for the
// integer, bool and text types; the values in a Result are text either way.
// Errors are sqlErrors.
func dataRows(res *Result, codes []int16) ([][]byte, error) {
	if res == nil || len(res.Columns) == 0 {
		return nil, nil
	}
	formats, err := resultFormats(codes, len(res.Columns))
	if err != nil {
		return nil, err
	}
	var rows [][]byte
	for _, row := range res.Rows {
		d := u16(uint16(len(row)))
		for i, v := range row {
			if v == nil {
				d = append(d, u32(0xffffffff)...)
				continue
			}
			value := []byte(*v)
			if i < len(formats) && formats[i] != 0 {
				if value, err = binaryValue(res.Columns[i].typeOID(), formats[i], *v); err != nil {
					return nil, err
				}
			}
			d = append(d, u32(uint32(len(value)))...)
			d = append(d, value...)
		}
		rows = append(rows, d)
	}
	return rows, nil
}

func binaryValue(oid uint32, format int16, v string) ([]byte, error) {
	if format != 1 {
		return nil, sqlError{"22023", fmt.Sprintf("unsupported format code: %d", format)}
	}
	bits := map[uint32]int{21: 16, 23: 32, 20: 64}[oid]
	switch {
	case bits > 0:
		n, err := strconv.ParseInt(v, 10, bits)
		if err != nil {
			return nil, sqlError{"22P02", fmt.Sprintf("invalid input syntax for type oid %d: %q", oid, v)}
		}
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(n))
		return b[8-bits/8:], nil
	case oid == 16:
		t, err := strconv.ParseBool(v)
		if err != nil {
			return nil, sqlError{"22P02", fmt.Sprintf("invalid input syntax for type boolean: %q", v)}
		}
		if t {
			return []byte{1}, nil
		}
		return []byte{0}, nil
	case oid == 25 || oid == 1043 || oid == 19: // text, varchar, name
		return []byte(v), nil
	}
	return nil, sqlError{"0A000", fmt.Sprintf("the simulated server cannot send type oid %d in binary", oid)}
}

func writeResult(w *bufio.Writer, res *Result, rows [][]byte) {
	if res == nil {
		res = &Result{}
	}
	for _, d := range rows {
		msg(w, 'D', d)
	}
	tag := res.Tag
	if tag == "" {
		tag = "SELECT " + strconv.Itoa(len(res.Rows))
	}
	msg(w, 'C', cstr(tag))
}

// numParams is the number of parameters a statement takes: the highest $n,
// or more if Parse declared more types.
func numParams(p pgwire.Parse) int {
	n := len(p.ParamOIDs)
	replacePlaceholders(p.Query, func(i int) string {
		n = max(n, i)
		return ""
	})
	return n
}

// binaryParam reports whether a Bind sends a value in binary; the fake would
// paste the raw bytes into the SQL.
func binaryParam(b pgwire.Bind) bool {
	for i, f := range b.Formats {
		if f != 0 && b.Params[i] != nil {
			return true
		}
	}
	return false
}

func bindParams(sql string, params [][]byte) string {
	return replacePlaceholders(sql, func(n int) string {
		if n > len(params) {
			return ""
		}
		param := params[n-1]
		if param == nil {
			return "NULL"
		}
		return "'" + strings.ReplaceAll(string(param), "'", "''") + "'"
	})
}

// replacePlaceholders rewrites $n tokens outside quoted text, identifiers and
// comments. An empty replacement leaves the token as written.
func replacePlaceholders(sql string, value func(int) string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(sql); {
		c := sql[i]
		switch {
		case strings.HasPrefix(sql[i:], "--"):
			end := strings.IndexAny(sql[i+2:], "\r\n")
			if end < 0 {
				i = len(sql)
			} else {
				i += 2 + end
			}
		case strings.HasPrefix(sql[i:], "/*"):
			i = blockCommentEnd(sql, i)
		case c == '\'' || c == '"':
			i = quotedEnd(sql, i, false)
		case (c == 'e' || c == 'E') && i+1 < len(sql) && sql[i+1] == '\'':
			i = quotedEnd(sql, i+1, true)
		case isIdentStart(c):
			i++
			for i < len(sql) && (isIdentStart(sql[i]) || isDigit(sql[i]) || sql[i] == '$') {
				i++
			}
		case c == '$' && i+1 < len(sql) && isDigit(sql[i+1]):
			start := i
			i += 2
			for i < len(sql) && isDigit(sql[i]) {
				i++
			}
			if i < len(sql) && isIdentStart(sql[i]) {
				continue
			}
			if n, err := strconv.Atoi(sql[start+1 : i]); err == nil && n > 0 {
				if replacement := value(n); replacement != "" {
					b.WriteString(sql[last:start])
					b.WriteString(replacement)
					last = i
				}
			}
		case c == '$':
			i = dollarQuoteEnd(sql, i)
		default:
			i++
		}
	}
	if last == 0 {
		return sql
	}
	b.WriteString(sql[last:])
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdentStart(c byte) bool {
	return c == '_' || c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func quotedEnd(sql string, start int, escapes bool) int {
	quote := sql[start]
	for i := start + 1; i < len(sql); i++ {
		if escapes && sql[i] == '\\' {
			i++
		} else if sql[i] == quote {
			if i+1 == len(sql) || sql[i+1] != quote {
				return i + 1
			}
			i++
		}
	}
	return len(sql)
}

func dollarQuoteEnd(sql string, start int) int {
	end := start + 1
	if end < len(sql) && isIdentStart(sql[end]) {
		end++
		for end < len(sql) && (isIdentStart(sql[end]) || isDigit(sql[end])) {
			end++
		}
	}
	if end == len(sql) || sql[end] != '$' {
		return start + 1
	}
	end++
	tag := sql[start:end]
	if close := strings.Index(sql[end:], tag); close >= 0 {
		return end + close + len(tag)
	}
	return len(sql)
}

func blockCommentEnd(sql string, start int) int {
	depth := 1
	for i := start + 2; i+1 < len(sql); {
		switch sql[i : i+2] {
		case "/*":
			depth++
			i += 2
		case "*/":
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return len(sql)
}

func read(r *bufio.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n < 4 || n > 1<<24 {
		return 0, nil, errors.New("pgfake: bad message length")
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

func msg(w *bufio.Writer, t byte, parts ...[]byte) {
	n := 4
	for _, p := range parts {
		n += len(p)
	}
	w.WriteByte(t)
	w.Write(u32(uint32(n)))
	for _, p := range parts {
		w.Write(p)
	}
}

func errorMsg(w *bufio.Writer, code, text string) {
	var b []byte
	b = append(b, 'S')
	b = append(b, cstr("ERROR")...)
	b = append(b, 'V')
	b = append(b, cstr("ERROR")...)
	b = append(b, 'C')
	b = append(b, cstr(code)...)
	b = append(b, 'M')
	b = append(b, cstr(text)...)
	b = append(b, 0)
	msg(w, 'E', b)
}

func u16(v uint16) []byte  { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func u32(v uint32) []byte  { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func cstr(s string) []byte { return append([]byte(s), 0) }

// Str is a helper for building rows.
func Str(v any) *string {
	s := fmt.Sprint(v)
	return &s
}
