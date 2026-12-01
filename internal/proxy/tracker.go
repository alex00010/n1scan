package proxy

import (
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alex00010/n1scan/internal/event"
	"github.com/alex00010/n1scan/internal/fingerprint"
	"github.com/alex00010/n1scan/internal/lineage"
	"github.com/alex00010/n1scan/internal/pgwire"
)

type itemKind int

const (
	itemSimple itemKind = iota
	itemExec
	itemSync
)

type item struct {
	kind   itemKind
	sql    string
	params []string
	vkey   uint64
	sent   time.Time
	err    string
	tag    string
	stmts  []string // simple query split at top-level semicolons
	idx    int      // next statement of stmts to complete
	phash  []uint64 // parameter value hashes (extended protocol)
	sample *lineage.Sample
}

type stmt struct {
	sql  string
	oids []uint32
}

type portal struct {
	sql    string
	params []string
	vkey   uint64
	phash  []uint64
}

// tracker follows one connection's protocol state and emits a Query for every
// completed statement. Client-side methods run on the client->server
// goroutine, server-side methods on the server->client goroutine.
type tracker struct {
	conn    int64
	app     string
	db      string
	user    string
	emit    func(event.Query)
	stmts   map[string]stmt   // client goroutine only
	portals map[string]portal // client goroutine only

	mu       sync.Mutex
	queue    []item
	lastDone time.Time
	busy     atomic.Bool // queue not empty; read without t.mu
}

func newTracker(conn int64, params map[string]string, emit func(event.Query)) *tracker {
	return &tracker{
		conn:    conn,
		app:     params["application_name"],
		db:      params["database"],
		user:    params["user"],
		emit:    emit,
		stmts:   map[string]stmt{},
		portals: map[string]portal{},
	}
}

func (t *tracker) push(it item) {
	t.mu.Lock()
	t.queue = append(t.queue, it)
	t.busy.Store(true)
	t.mu.Unlock()
}

// client handles a frontend message. It must be called before the frame is
// forwarded so the server's answer always finds the queue entry.
func (t *tracker) client(f pgwire.Frame) {
	now := time.Now()
	switch f.Type {
	case 'Q':
		sql := pgwire.DecodeQuery(f.Body())
		parts := fingerprint.Split(sql)
		if len(parts) == 0 {
			parts = []string{sql}
		}
		t.push(item{kind: itemSimple, sql: sql, stmts: parts, sent: now})
	case 'P':
		p, err := pgwire.DecodeParse(f.Body())
		if err == nil {
			t.stmts[p.Name] = stmt{sql: p.Query, oids: p.ParamOIDs}
		}
	case 'B':
		b, err := pgwire.DecodeBind(f.Body())
		if err != nil {
			// huge Bind (streamed): we only know the names
			portalName, statement := pgwire.BindNames(f.Body())
			t.portals[portalName] = portal{sql: t.stmts[statement].sql, params: []string{"(large parameters not shown)"}}
			return
		}
		st := t.stmts[b.Statement]
		params := make([]string, len(b.Params))
		phash := make([]uint64, len(b.Params))
		h := fnv.New64a()
		for i, v := range b.Params {
			var oid uint32
			if i < len(st.oids) {
				oid = st.oids[i]
			}
			params[i] = renderParam(v, b.Formats[i], oid)
			phash[i] = lineage.Hash(v)
			if v == nil {
				h.Write([]byte{0xff})
			} else {
				var l [4]byte
				binary.BigEndian.PutUint32(l[:], uint32(len(v)))
				h.Write(l[:])
				h.Write(v)
			}
		}
		t.portals[b.Portal] = portal{sql: st.sql, params: params, vkey: h.Sum64(), phash: phash}
	case 'E':
		p := t.portals[pgwire.DecodeExecute(f.Body())]
		t.push(item{kind: itemExec, sql: p.sql, params: p.params, vkey: p.vkey, phash: p.phash, sent: now})
	case 'S':
		t.push(item{kind: itemSync, sent: now})
	case 'F':
		// FunctionCall: answered with FunctionCallResponse + ReadyForQuery,
		// so it needs a queue entry for that ReadyForQuery to consume.
		t.push(item{kind: itemSync, sent: now})
	case 'C':
		kind, name := pgwire.DecodeClose(f.Body())
		if kind == 'S' {
			delete(t.stmts, name)
		} else if kind == 'P' {
			delete(t.portals, name)
		}
	}
}

// server handles a backend message.
func (t *tracker) server(f pgwire.Frame) {
	switch f.Type {
	case 'C', 'I', 's', 'E', 'Z':
		defer func() {
			t.mu.Lock()
			t.busy.Store(len(t.queue) > 0)
			t.mu.Unlock()
		}()
	}
	switch f.Type {
	case 'D': // DataRow: hash the first rows for lineage (bounded work)
		if f.Partial {
			return
		}
		t.mu.Lock()
		if len(t.queue) > 0 {
			head := &t.queue[0]
			if head.kind == itemSimple || head.kind == itemExec {
				if head.sample == nil {
					head.sample = &lineage.Sample{}
				}
				if head.sample.Rows < lineage.MaxRows {
					var cells [lineage.MaxCols][]byte
					n := 0
					if pgwire.DataRowCells(f.Body(), lineage.MaxCols, func(i int, c []byte) { cells[i] = c; n = i + 1 }) {
						head.sample.AddRow(cells[:n])
					}
				}
			}
		}
		t.mu.Unlock()
	case 'T': // RowDescription: column names for the lineage message
		t.mu.Lock()
		if len(t.queue) > 0 {
			head := &t.queue[0]
			if head.kind == itemSimple || head.kind == itemExec {
				if head.sample == nil {
					head.sample = &lineage.Sample{}
				}
				head.sample.Names = pgwire.RowDescriptionNames(f.Body())
			}
		}
		t.mu.Unlock()
	case 'C', 'I', 's': // CommandComplete, EmptyQueryResponse, PortalSuspended
		tag := ""
		if f.Type == 'C' {
			tag = pgwire.DecodeCommandTag(f.Body())
		}
		t.mu.Lock()
		if len(t.queue) > 0 {
			head := &t.queue[0]
			switch head.kind {
			case itemSimple:
				if head.idx < len(head.stmts) {
					it := *head
					it.sql = head.stmts[head.idx]
					it.tag = tag
					head.idx++
					head.sample = nil // the next statement gets its own
					t.finishLocked(it, false)
				}
			case itemExec:
				it := *head
				it.tag = tag
				t.queue = t.queue[1:]
				t.finishLocked(it, true)
			}
		}
		t.mu.Unlock()
	case 'E': // ErrorResponse
		_, msg := pgwire.DecodeError(f.Body())
		t.mu.Lock()
		if len(t.queue) > 0 {
			head := &t.queue[0]
			switch head.kind {
			case itemSimple:
				head.err = msg
			case itemExec:
				it := *head
				it.err = msg
				t.queue = t.queue[1:]
				t.finishLocked(it, true)
				// the server skips everything until the next Sync
				for len(t.queue) > 0 && t.queue[0].kind == itemExec {
					t.queue = t.queue[1:]
				}
			}
		}
		t.mu.Unlock()
	case 'Z': // ReadyForQuery
		t.mu.Lock()
		for len(t.queue) > 0 {
			it := t.queue[0]
			t.queue = t.queue[1:]
			if it.kind == itemSimple {
				if it.err != "" && it.idx < len(it.stmts) {
					it.sql = it.stmts[it.idx]
					t.finishLocked(it, false)
				}
				break
			}
			if it.kind == itemSync {
				break
			}
		}
		t.lastDone = time.Now()
		t.mu.Unlock()
	}
}

func (t *tracker) finishLocked(it item, extended bool) {
	// runs with t.mu held: a panic in the analysis below must not escape and
	// leave the mutex locked (safe() in pump would recover it, but the next
	// frame would then block forever)
	defer func() { recover() }()
	now := time.Now()
	start := it.sent
	if t.lastDone.After(start) {
		start = t.lastDone // pipelined: it could not start before the previous one ended
	}
	t.lastDone = now
	if it.sql == "" {
		return
	}
	fp := fingerprint.Of(it.sql)
	q := event.Query{
		ConnID:      t.conn,
		App:         t.app,
		Database:    t.db,
		User:        t.user,
		SQL:         it.sql,
		Fingerprint: fp.Fingerprint,
		RedactedSQL: fp.Redacted,
		Params:      it.params,
		ValuesKey:   it.vkey,
		Extended:    extended,
		Start:       start,
		Duration:    now.Sub(start),
		Tag:         it.tag,
		Err:         it.err,
		ParamHashes: it.phash,
	}
	if strings.Contains(it.sql, "/*") {
		q.Tags = fingerprint.Tags(it.sql)
	}
	if it.sample != nil && it.sample.Rows > 0 {
		q.Sample = it.sample
	}
	if !extended {
		h := fnv.New64a()
		for _, v := range fp.Values {
			h.Write([]byte(v))
			h.Write([]byte{0})
		}
		q.ValuesKey = h.Sum64()
		if len(fp.Values) > 0 {
			q.ParamHashes = make([]uint64, len(fp.Values))
			for i, v := range fp.Values {
				q.ParamHashes[i] = lineage.HashString(v)
			}
		}
	}
	if t.emit != nil {
		t.emit(q)
	}
}

const maxParamLen = 80

func renderParam(v []byte, format int16, oid uint32) string {
	if v == nil {
		return "NULL"
	}
	if format == 0 {
		return trunc(string(v))
	}
	switch {
	case oid == 16 && len(v) == 1:
		return strconv.FormatBool(v[0] != 0)
	case (oid == 21 || oid == 0) && len(v) == 2:
		return strconv.Itoa(int(int16(binary.BigEndian.Uint16(v))))
	case (oid == 23 || oid == 26 || oid == 0) && len(v) == 4:
		return strconv.Itoa(int(int32(binary.BigEndian.Uint32(v))))
	case (oid == 20 || oid == 0) && len(v) == 8:
		return strconv.FormatInt(int64(binary.BigEndian.Uint64(v)), 10)
	case oid == 700 && len(v) == 4:
		return strconv.FormatFloat(float64(math.Float32frombits(binary.BigEndian.Uint32(v))), 'g', -1, 32)
	case oid == 701 && len(v) == 8:
		return strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(v)), 'g', -1, 64)
	case oid == 2950 && len(v) == 16:
		x := hex.EncodeToString(v)
		return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
	case oid == 25 || oid == 1043 || oid == 1042 || oid == 19:
		return trunc(string(v))
	}
	return trunc("\\x" + hex.EncodeToString(v))
}

func trunc(s string) string {
	if len(s) > maxParamLen {
		return s[:maxParamLen] + "…"
	}
	return s
}
