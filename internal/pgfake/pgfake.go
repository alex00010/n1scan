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

// portal is a bound prepared statement. described records whether a
// Describe ('P') was answered for this portal since it was bound.
type portal struct {
	bind      pgwire.Bind
	described bool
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
	var skipUntilSync, unhandled bool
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
			if _, ok := statements[b.Statement]; !ok {
				failExtended("26000", fmt.Sprintf("prepared statement %q does not exist", b.Statement))
				break
			}
			portals[b.Portal] = portal{bind: b}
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
				sql = replacePlaceholders(statement.Query, func(n int) string {
					paramCount = max(paramCount, n)
					return "'1'"
				})
				if paramCount > math.MaxUint16 {
					failExtended("08P01", "too many parameters")
				}
			case 'P':
				p, ok := portals[name]
				if !ok {
					failExtended("34000", fmt.Sprintf("portal %q does not exist", name))
					break
				}
				sql = bindParams(statements[p.bind.Statement].Query, p.bind.Params)
			default:
				failExtended("08P01", "invalid Describe kind")
			}
			if skipUntilSync {
				break
			}
			res, err := s.handler(sql)
			if err != nil {
				failExtended("42601", err.Error())
				break
			}
			if kind == 'S' {
				parameterDescription(w, paramCount, statement.ParamOIDs)
			}
			if res == nil || len(res.Columns) == 0 {
				msg(w, 'n')
			} else {
				rowDescription(w, res.Columns)
				if kind == 'P' {
					p := portals[name]
					p.described = true
					portals[name] = p
				}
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
			res, err := s.run(bindParams(statements[p.bind.Statement].Query, p.bind.Params))
			if err != nil {
				failExtended("42601", err.Error())
				break
			}
			// pgfake only speaks text, but drivers in extended mode ask for
			// binary results for some column types (pgx asks for binary for
			// int8) and decode the rows in the format they asked for unless
			// a RowDescription precedes them. Repeat the RowDescription
			// here, unless the portal was already described, so the text
			// rows are decoded as text. Real PostgreSQL never sends
			// RowDescription on Execute; this is a deliberate simplification
			// so the fake stays text-only.
			if res != nil && len(res.Columns) > 0 && !p.described {
				rowDescription(w, res.Columns)
			}
			writeResult(w, res)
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
			if unhandled {
				errorMsg(w, "0A000", "the simulated server only speaks the simple query protocol")
				unhandled = false
			}
			msg(w, 'Z', []byte{'I'})
		case 'H':
		default:
			unhandled = true
		}
		if w.Flush() != nil {
			return
		}
	}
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
		rowDescription(w, res.Columns)
	}
	writeResult(w, res)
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

func rowDescription(w *bufio.Writer, cols []Column) {
	b := u16(uint16(len(cols)))
	for _, col := range cols {
		oid := col.OID
		if oid == 0 {
			oid = 25
		}
		b = append(b, cstr(col.Name)...)
		b = append(b, u32(0)...)      // table oid
		b = append(b, u16(0)...)      // attnum
		b = append(b, u32(oid)...)    // type oid
		b = append(b, u16(0xffff)...) // typlen -1
		b = append(b, u32(0xffffffff)...)
		b = append(b, u16(0)...) // text format
	}
	msg(w, 'T', b)
}

func writeResult(w *bufio.Writer, res *Result) {
	if res == nil {
		res = &Result{}
	}
	if len(res.Columns) > 0 {
		for _, row := range res.Rows {
			d := u16(uint16(len(row)))
			for _, v := range row {
				if v == nil {
					d = append(d, u32(0xffffffff)...)
					continue
				}
				d = append(d, u32(uint32(len(*v)))...)
				d = append(d, *v...)
			}
			msg(w, 'D', d)
		}
	}
	tag := res.Tag
	if tag == "" {
		tag = "SELECT " + strconv.Itoa(len(res.Rows))
	}
	msg(w, 'C', cstr(tag))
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
