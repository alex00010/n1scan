// Package pgfake is a tiny in-process PostgreSQL server for the demo and for
// tests that should not need a real database. It speaks the startup phase
// (trust authentication, no TLS) and the simple query protocol; extended
// protocol messages get an error. Answers come from a Handler.
package pgfake

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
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
	extErr := false
	for {
		t, body, err := read(r)
		if err != nil {
			return
		}
		switch t {
		case 'X':
			return
		case 'Q':
			sql := strings.TrimRight(string(body), "\x00")
			s.query(w, sql)
			msg(w, 'Z', []byte{'I'})
		case 'S':
			if extErr {
				errorMsg(w, "0A000", "the simulated server only speaks the simple query protocol")
				extErr = false
			}
			msg(w, 'Z', []byte{'I'})
		case 'H':
		default:
			extErr = true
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
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	res, err := s.handler(sql)
	if err != nil {
		errorMsg(w, "42601", err.Error())
		return
	}
	if res == nil {
		res = &Result{Tag: "SELECT 0"}
	}
	if len(res.Columns) > 0 {
		var b []byte
		b = append(b, u16(uint16(len(res.Columns)))...)
		for _, col := range res.Columns {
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
