// Package proxy is a transparent PostgreSQL proxy. It forwards every byte
// unchanged and, on the side, decodes enough of the protocol to report each
// statement with its duration. If decoding ever fails the connection drops to
// raw byte copying; the application never sees an error caused by n1scan.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/pgwire"
)

// SSL modes for the upstream connection.
const (
	SSLDisable    = "disable"
	SSLPrefer     = "prefer"      // try TLS without verification, fall back to plain text
	SSLRequire    = "require"     // encrypt, do not verify the certificate
	SSLVerifyFull = "verify-full" // encrypt and verify certificate + host name
)

// Config of a proxy.
type Config struct {
	Listen      string // host:port to listen on
	Upstream    string // host:port of the real server
	UpstreamSSL string // disable | prefer | require | verify-full
	AllowRemote bool   // permit listening on non-loopback addresses
	OnQuery     func(event.Query)
	OnConn      func(id int64, open bool, params map[string]string)
	Logf        func(format string, args ...any)
}

// Server is a running proxy.
type Server struct {
	cfg    Config
	ln     net.Listener
	nextID atomic.Int64
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	trs    sync.Map // connection id -> *tracker
}

// Busy reports whether connection id has a statement in flight (sent to the
// server and not yet answered). It never blocks on the traffic path.
func (s *Server) Busy(id int64) bool {
	v, ok := s.trs.Load(id)
	return ok && v.(*tracker).busy.Load()
}

// IsLoopback reports whether a listen address only binds to loopback.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Listen starts listening. Call Serve to accept connections.
func Listen(cfg Config) (*Server, error) {
	if cfg.UpstreamSSL == "" {
		cfg.UpstreamSSL = SSLDisable
	}
	switch cfg.UpstreamSSL {
	case SSLDisable, SSLPrefer, SSLRequire, SSLVerifyFull:
	default:
		return nil, fmt.Errorf("unknown upstream ssl mode %q", cfg.UpstreamSSL)
	}
	if !cfg.AllowRemote && !IsLoopback(cfg.Listen) {
		return nil, fmt.Errorf("refusing to listen on %s: n1scan shows query text and parameters, so it only listens on loopback (127.0.0.1, ::1, localhost) unless you pass --allow-remote", cfg.Listen)
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, ln: ln, conns: map[net.Conn]struct{}{}}, nil
}

// Addr is the address the proxy listens on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts connections until Close is called.
func (s *Server) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		s.track(c, true)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(c, false)
			s.handle(c)
		}()
	}
}

func (s *Server) track(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

// Close stops listening and closes open client connections.
func (s *Server) Close() error {
	s.closed.Store(true)
	err := s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

func (s *Server) dialUpstream(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	up, err := d.DialContext(ctx, "tcp", s.cfg.Upstream)
	if err != nil {
		return nil, err
	}
	if s.cfg.UpstreamSSL == SSLDisable {
		return up, nil
	}
	req := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f} // SSLRequest
	if _, err := up.Write(req); err != nil {
		up.Close()
		return nil, err
	}
	var ans [1]byte
	if _, err := io.ReadFull(up, ans[:]); err != nil {
		up.Close()
		return nil, err
	}
	if ans[0] != 'S' && s.cfg.UpstreamSSL == SSLPrefer {
		return up, nil
	}
	if ans[0] != 'S' {
		up.Close()
		return nil, errors.New("upstream server does not support SSL")
	}
	host, _, _ := net.SplitHostPort(s.cfg.Upstream)
	tc := &tls.Config{ServerName: host, InsecureSkipVerify: s.cfg.UpstreamSSL != SSLVerifyFull} //nolint:gosec // documented "require" semantics, as libpq
	t := tls.Client(up, tc)
	if err := t.HandshakeContext(ctx); err != nil {
		up.Close()
		return nil, fmt.Errorf("upstream TLS: %w", err)
	}
	return t, nil
}

func (s *Server) handle(client net.Conn) {
	defer client.Close()
	id := s.nextID.Add(1)
	cr := bufio.NewReaderSize(client, 64<<10)

	// Startup phase: answer SSL/GSS requests ourselves with "N" so local
	// clients continue in plain text, then forward the StartupMessage.
	var startup pgwire.Frame
	for {
		f, err := pgwire.ReadStartup(cr)
		if err != nil {
			return
		}
		code := pgwire.StartupCode(f)
		if code == pgwire.SSLRequestCode || code == pgwire.GSSENCRequestCode {
			if _, err := client.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		}
		startup = f
		break
	}

	up, err := s.dialUpstream(context.Background())
	if err != nil {
		s.cfg.Logf("n1scan: conn %d: cannot reach upstream %s: %v", id, s.cfg.Upstream, err)
		writeFatal(client, "08006", fmt.Sprintf("n1scan: cannot reach upstream %s: %v", s.cfg.Upstream, err))
		return
	}
	defer up.Close()

	if pgwire.StartupCode(startup) == pgwire.CancelRequestCode {
		up.Write(startup.Raw)
		return
	}
	if _, err := up.Write(startup.Raw); err != nil {
		return
	}

	var params map[string]string
	var tr *tracker
	if pgwire.StartupCode(startup)>>16 == 3 { // protocol 3.x
		params = pgwire.StartupParams(startup)
		tr = newTracker(id, params, s.cfg.OnQuery)
		s.trs.Store(id, tr)
		defer s.trs.Delete(id)
	}
	if s.cfg.OnConn != nil {
		s.cfg.OnConn(id, true, params)
		defer s.cfg.OnConn(id, false, params)
	}

	done := make(chan struct{}, 2)
	go func() {
		pump(cr, up, tr, true, nil)
		closeWrite(up)
		done <- struct{}{}
	}()
	go func() {
		var rewrite func(pgwire.Frame) pgwire.Frame
		if _, isTLS := up.(*tls.Conn); isTLS {
			rewrite = pgwire.StripChannelBinding
		}
		pump(bufio.NewReaderSize(up, 64<<10), client, tr, false, rewrite)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	// give the other direction a moment to drain, then tear down
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func closeWrite(c net.Conn) {
	switch t := c.(type) {
	case *net.TCPConn:
		t.CloseWrite()
	case *tls.Conn:
		t.CloseWrite()
	default:
		c.Close()
	}
}

// pump copies frames from r to w, feeding them to the tracker. On any framing
// problem it forwards what it has and switches to raw copying.
func pump(r *bufio.Reader, w io.Writer, tr *tracker, fromClient bool, rewrite func(pgwire.Frame) pgwire.Frame) {
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	for {
		f, rest, err := readFrame(r)
		if err != nil {
			if len(f.Raw) > 0 {
				// framing problem: stop decoding, keep the bytes flowing
				bw.Write(f.Raw)
				bw.Flush()
				io.Copy(w, r)
			}
			return
		}
		if rewrite != nil && f.Type == 'R' {
			f = rewrite(f)
		}
		if tr != nil {
			safe(func() {
				if fromClient {
					tr.client(f)
				} else {
					tr.server(f)
				}
			})
		}
		if _, err := bw.Write(f.Raw); err != nil {
			return
		}
		if rest > 0 {
			// large message: stream the remainder instead of buffering it
			if _, err := io.CopyN(bw, r, rest); err != nil {
				return
			}
		}
		if r.Buffered() == 0 {
			if err := bw.Flush(); err != nil {
				return
			}
		}
	}
}

// bufferLimit is the largest message held in memory whole. Larger ones (big
// DataRows, bytea uploads) are streamed after the first prefixLen bytes.
const (
	bufferLimit = 1 << 20
	prefixLen   = 8 << 10
)

// readFrame returns the next frame, or for a large one its first bytes plus
// the number of bytes still to copy.
func readFrame(r *bufio.Reader) (pgwire.Frame, int64, error) {
	hdr, err := r.Peek(5)
	if err != nil {
		f, err := pgwire.ReadFrame(r) // short read: let ReadFrame report it
		return f, 0, err
	}
	n := int64(binary.BigEndian.Uint32(hdr[1:]))
	if n < 4 || n > pgwire.MaxProtocolFrame {
		raw := make([]byte, 5)
		r.Read(raw)
		return pgwire.Frame{Type: hdr[0], Raw: raw}, 0, fmt.Errorf("pgwire: bad length %d", n)
	}
	if n+1 <= bufferLimit {
		f, err := pgwire.ReadFrame(r)
		return f, 0, err
	}
	pre := int64(prefixLen)
	raw := make([]byte, 5+pre)
	if _, err := io.ReadFull(r, raw); err != nil {
		return pgwire.Frame{}, 0, err
	}
	return pgwire.Frame{Type: raw[0], Raw: raw, Partial: true}, n - 4 - pre, nil
}

// safe runs fn and swallows panics: observation must never break traffic.
func safe(fn func()) {
	defer func() { recover() }()
	fn()
}

func writeFatal(w io.Writer, code, msg string) {
	body := []byte{'S'}
	body = append(body, "FATAL"...)
	body = append(body, 0, 'V')
	body = append(body, "FATAL"...)
	body = append(body, 0, 'C')
	body = append(body, code...)
	body = append(body, 0, 'M')
	body = append(body, msg...)
	body = append(body, 0, 0)
	n := len(body) + 4
	hdr := []byte{'E', byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	w.Write(append(hdr, body...))
}
