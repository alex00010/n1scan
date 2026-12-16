// Package pgwire reads PostgreSQL wire-protocol frames without interpreting
// more than n1scan needs. Every frame keeps its raw bytes so the proxy can
// forward it untouched.
package pgwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Special startup-phase request codes.
const (
	SSLRequestCode    = 80877103
	GSSENCRequestCode = 80877104
	CancelRequestCode = 80877102
	ProtocolV3        = 196608
)

// MaxFrame is the largest frame ReadFrame will buffer.
const MaxFrame = 64 << 20

// MaxProtocolFrame is the largest length PostgreSQL itself accepts; anything
// above it means the stream is not the PostgreSQL protocol.
const MaxProtocolFrame = 1<<30 + 1<<20

// ErrTooLarge is returned when a frame claims a length above MaxFrame.
var ErrTooLarge = errors.New("pgwire: frame too large")

// Frame is one protocol message. Type is 0 for startup-phase messages.
type Frame struct {
	Type    byte
	Raw     []byte // the whole message, header included (or a prefix if Partial)
	Partial bool   // Raw holds only the header and the start of the body
}

// Body returns the payload after the header.
func (f Frame) Body() []byte {
	if f.Type == 0 {
		return f.Raw[4:]
	}
	return f.Raw[5:]
}

// ReadStartup reads an untyped startup-phase message (StartupMessage,
// SSLRequest, GSSENCRequest or CancelRequest).
func ReadStartup(r io.Reader) (Frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 8 || n > 10000 {
		return Frame{}, fmt.Errorf("pgwire: bad startup length %d", n)
	}
	raw := make([]byte, n)
	copy(raw, hdr[:])
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		return Frame{}, err
	}
	return Frame{Raw: raw}, nil
}

// StartupCode returns the protocol version or request code of a startup frame.
func StartupCode(f Frame) uint32 {
	return binary.BigEndian.Uint32(f.Raw[4:8])
}

// StartupParams parses the key/value pairs of a StartupMessage.
func StartupParams(f Frame) map[string]string {
	out := map[string]string{}
	b := f.Raw[8:]
	for {
		k, rest, ok := cstring(b)
		if !ok || k == "" {
			return out
		}
		v, rest2, ok := cstring(rest)
		if !ok {
			return out
		}
		out[k] = v
		b = rest2
	}
}

// ReadFrame reads one typed message.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n < 4 {
		return Frame{Raw: append([]byte(nil), hdr[:]...)}, fmt.Errorf("pgwire: bad length %d", n)
	}
	if n > MaxFrame {
		return Frame{Type: hdr[0], Raw: append([]byte(nil), hdr[:]...)}, ErrTooLarge
	}
	raw := make([]byte, n+1)
	copy(raw, hdr[:])
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return Frame{}, err
	}
	return Frame{Type: hdr[0], Raw: raw}, nil
}

func cstring(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

// Parse is a decoded Parse ('P') message.
type Parse struct {
	Name      string
	Query     string
	ParamOIDs []uint32
}

// DecodeParse decodes a Parse message body.
func DecodeParse(body []byte) (Parse, error) {
	var p Parse
	var ok bool
	if p.Name, body, ok = cstring(body); !ok {
		return p, errors.New("pgwire: short Parse")
	}
	if p.Query, body, ok = cstring(body); !ok {
		return p, errors.New("pgwire: short Parse")
	}
	if len(body) >= 2 {
		n := int(binary.BigEndian.Uint16(body))
		body = body[2:]
		for i := 0; i < n && len(body) >= 4; i++ {
			p.ParamOIDs = append(p.ParamOIDs, binary.BigEndian.Uint32(body))
			body = body[4:]
		}
	}
	return p, nil
}

// Bind is a decoded Bind ('B') message. Params holds nil for SQL NULL.
type Bind struct {
	Portal    string
	Statement string
	Formats   []int16 // per-parameter format codes, already expanded
	Params    [][]byte
	// ResultFormats are the result column format codes as sent: none means
	// all text, one applies to every column, otherwise one per column.
	ResultFormats []int16
}

// DecodeBind decodes a Bind message body.
func DecodeBind(body []byte) (Bind, error) {
	var b Bind
	var ok bool
	short := errors.New("pgwire: short Bind")
	if b.Portal, body, ok = cstring(body); !ok {
		return b, short
	}
	if b.Statement, body, ok = cstring(body); !ok {
		return b, short
	}
	if len(body) < 2 {
		return b, short
	}
	nf := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	if len(body) < 2*nf {
		return b, short
	}
	fmts := make([]int16, nf)
	for i := range fmts {
		fmts[i] = int16(binary.BigEndian.Uint16(body))
		body = body[2:]
	}
	if len(body) < 2 {
		return b, short
	}
	np := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	for i := 0; i < np; i++ {
		if len(body) < 4 {
			return b, short
		}
		l := int32(binary.BigEndian.Uint32(body))
		body = body[4:]
		if l < 0 {
			b.Params = append(b.Params, nil)
			continue
		}
		if len(body) < int(l) {
			return b, short
		}
		b.Params = append(b.Params, body[:l:l])
		body = body[l:]
	}
	if len(body) >= 2 {
		nr := int(binary.BigEndian.Uint16(body))
		body = body[2:]
		if len(body) < 2*nr {
			return b, short
		}
		b.ResultFormats = make([]int16, nr)
		for i := range b.ResultFormats {
			b.ResultFormats[i] = int16(binary.BigEndian.Uint16(body))
			body = body[2:]
		}
	}
	b.Formats = make([]int16, np)
	for i := range b.Formats {
		switch nf {
		case 0:
			b.Formats[i] = 0
		case 1:
			b.Formats[i] = fmts[0]
		default:
			if i < nf {
				b.Formats[i] = fmts[i]
			}
		}
	}
	return b, nil
}

// DecodeExecute returns the portal name of an Execute ('E') message.
func DecodeExecute(body []byte) string {
	s, _, _ := cstring(body)
	return s
}

// DecodeClose returns the kind ('S' statement or 'P' portal) and name of a
// Close message.
func DecodeClose(body []byte) (byte, string) {
	if len(body) < 1 {
		return 0, ""
	}
	s, _, _ := cstring(body[1:])
	return body[0], s
}

// DecodeQuery returns the SQL text of a simple Query ('Q') message.
func DecodeQuery(body []byte) string {
	s, _, _ := cstring(body)
	return s
}

// DecodeCommandTag returns the tag of a CommandComplete message.
func DecodeCommandTag(body []byte) string {
	s, _, _ := cstring(body)
	return s
}

// DecodeError returns the SQLSTATE and message of an ErrorResponse.
func DecodeError(body []byte) (code, msg string) {
	for len(body) > 0 && body[0] != 0 {
		t := body[0]
		v, rest, ok := cstring(body[1:])
		if !ok {
			return
		}
		switch t {
		case 'C':
			code = v
		case 'M':
			msg = v
		}
		body = rest
	}
	return
}

// StripChannelBinding removes SCRAM "-PLUS" mechanisms from an
// AuthenticationSASL message. The proxy terminates the client's connection in
// plain text while the upstream leg may use TLS; channel binding cannot work
// across that boundary and libpq refuses a -PLUS offer on a non-TLS
// connection. Other frames are returned unchanged.
func StripChannelBinding(f Frame) Frame {
	if f.Type != 'R' {
		return f
	}
	body := f.Body()
	if len(body) < 4 || binary.BigEndian.Uint32(body) != 10 {
		return f
	}
	rest := body[4:]
	var keep []string
	changed := false
	for {
		m, r, ok := cstring(rest)
		if !ok {
			return f
		}
		if m == "" {
			break
		}
		if len(m) > 5 && m[len(m)-5:] == "-PLUS" {
			changed = true
		} else {
			keep = append(keep, m)
		}
		rest = r
	}
	if !changed || len(keep) == 0 {
		return f
	}
	nb := []byte{0, 0, 0, 10}
	for _, m := range keep {
		nb = append(nb, m...)
		nb = append(nb, 0)
	}
	nb = append(nb, 0)
	raw := make([]byte, 5, 5+len(nb))
	raw[0] = 'R'
	binary.BigEndian.PutUint32(raw[1:], uint32(4+len(nb)))
	return Frame{Type: 'R', Raw: append(raw, nb...)}
}

// BindNames returns the portal and statement names from the start of a Bind body.
func BindNames(body []byte) (portal, statement string) {
	p, rest, ok := cstring(body)
	if !ok {
		return "", ""
	}
	s, _, _ := cstring(rest)
	return p, s
}

// DataRowCells calls fn with each cell of a DataRow ('D') body, up to max
// cells (nil for NULL). The slices alias body. It stops at the first
// malformed length and reports whether the row was well formed.
func DataRowCells(body []byte, max int, fn func(i int, cell []byte)) bool {
	if len(body) < 2 {
		return false
	}
	n := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	for i := 0; i < n && i < max; i++ {
		if len(body) < 4 {
			return false
		}
		l := int32(binary.BigEndian.Uint32(body))
		body = body[4:]
		if l < 0 {
			fn(i, nil)
			continue
		}
		if int(l) > len(body) {
			return false
		}
		fn(i, body[:l])
		body = body[l:]
	}
	return true
}

// RowDescriptionNames returns the column names of a RowDescription ('T') body.
func RowDescriptionNames(body []byte) []string {
	if len(body) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	var out []string
	for i := 0; i < n; i++ {
		name, rest, ok := cstring(body)
		if !ok || len(rest) < 18 {
			return out
		}
		out = append(out, name)
		body = rest[18:]
	}
	return out
}
