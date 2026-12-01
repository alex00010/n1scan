// Package lineage hashes the values that flow through the wire so that the
// parameters of a repeated query can be matched against the rows an earlier
// query returned: if every author_id the loop asks for came out of the
// "SELECT id FROM authors" just before it, that query is the parent of the
// N+1, as a fact rather than a guess.
//
// Values are never stored, only salted in-memory hashes. Matching is
// typeless: text cells are used as they are and binary cells are rendered the
// way their text form would look (2, 4 and 8 bytes as integers, 16 bytes as a
// uuid), which covers the ids that loops iterate over.
package lineage

import (
	"encoding/binary"
	"encoding/hex"
	"hash/maphash"
	"strconv"
)

var seed = maphash.MakeSeed()

// MaxValueLen is the longest value that is hashed; longer ones (text bodies,
// json, bytea) are never loop keys worth matching.
const MaxValueLen = 64

// Hash returns the hash of a value's canonical form, or 0 for NULL and for
// values that are not useful as keys.
func Hash(v []byte) uint64 {
	if v == nil || len(v) == 0 || len(v) > MaxValueLen {
		return 0
	}
	var buf [40]byte
	c := canon(v, buf[:0])
	h := maphash.Bytes(seed, c)
	if h == 0 {
		h = 1
	}
	return h
}

// HashString is Hash for a literal taken from SQL text.
func HashString(s string) uint64 { return Hash([]byte(s)) }

func printable(v []byte) bool {
	for _, c := range v {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func canon(v []byte, dst []byte) []byte {
	if printable(v) {
		if len(v) == 36 && v[8] == '-' {
			// uuid text: lower-case so it matches the binary form
			for _, c := range v {
				if c >= 'A' && c <= 'F' {
					c += 'a' - 'A'
				}
				dst = append(dst, c)
			}
			return dst
		}
		return append(dst, v...)
	}
	switch len(v) {
	case 2:
		return strconv.AppendInt(dst, int64(int16(binary.BigEndian.Uint16(v))), 10)
	case 4:
		return strconv.AppendInt(dst, int64(int32(binary.BigEndian.Uint32(v))), 10)
	case 8:
		return strconv.AppendInt(dst, int64(binary.BigEndian.Uint64(v)), 10)
	case 16:
		x := hex.EncodeToString(v)
		return append(dst, x[0:8]+"-"+x[8:12]+"-"+x[12:16]+"-"+x[16:20]+"-"+x[20:]...)
	}
	return append(dst, v...)
}

// Limits of a result sample.
const (
	MaxRows = 500
	MaxCols = 16
)

// Sample is the hashed content of the first rows of a result: for each
// column, its distinct value hashes in the order they first appeared.
type Sample struct {
	Names []string
	Cols  [][]uint64
	seen  []map[uint64]struct{}
	any   map[uint64]struct{} // every value of every column
	Rows  int
}

// AddRow adds the cells of one DataRow (nil cells are NULL).
func (s *Sample) AddRow(cells [][]byte) {
	if s.Rows >= MaxRows {
		return
	}
	s.Rows++
	n := len(cells)
	if n > MaxCols {
		n = MaxCols
	}
	for len(s.Cols) < n {
		s.Cols = append(s.Cols, nil)
		s.seen = append(s.seen, map[uint64]struct{}{})
	}
	for i := 0; i < n; i++ {
		h := Hash(cells[i])
		if h == 0 {
			continue
		}
		if _, ok := s.seen[i][h]; ok {
			continue
		}
		s.seen[i][h] = struct{}{}
		s.Cols[i] = append(s.Cols[i], h)
		if s.any == nil {
			s.any = map[uint64]struct{}{}
		}
		s.any[h] = struct{}{}
	}
}

// HasValue reports whether h is in any column of the sample (one lookup).
func (s *Sample) HasValue(h uint64) bool {
	if s == nil || h == 0 {
		return false
	}
	_, ok := s.any[h]
	return ok
}

// Has reports whether value hash h is in column col of the sample.
func (s *Sample) Has(col int, h uint64) bool {
	if s == nil || col < 0 || col >= len(s.seen) || h == 0 {
		return false
	}
	_, ok := s.seen[col][h]
	return ok
}

// HasAny reports whether any of the hashes is in any column of the sample.
func (s *Sample) HasAny(hashes []uint64) bool {
	if s == nil {
		return false
	}
	for _, h := range hashes {
		if s.HasValue(h) {
			return true
		}
	}
	return false
}

// Column returns the name of column i, or "column N" when the result's
// description was not on the wire (cached prepared statements).
func (s *Sample) Column(i int) string {
	if i < len(s.Names) && s.Names[i] != "" {
		return s.Names[i]
	}
	return "column " + strconv.Itoa(i+1)
}

// Match is the best explanation of a loop's parameter values by one column of
// an earlier result.
type Match struct {
	Param   int // 0-based parameter position in the repeated query
	Column  int
	Matched int // distinct parameter values found in the column
	Of      int // distinct parameter values of the loop
	InOrder bool
}

// MinMatched is the fewest distinct values that count as evidence.
const MinMatched = 3

// Best compares the distinct values of each parameter position (in the order
// the loop used them) with every column of s. It needs at least MinMatched
// values and 80% of them found.
func (s *Sample) Best(params [][]uint64) (Match, bool) {
	var best Match
	found := false
	for p, vals := range params {
		if len(vals) < MinMatched {
			continue
		}
		for c, col := range s.Cols {
			if len(col) < MinMatched {
				continue
			}
			pos := s.positions(c)
			matched, last, inOrder := 0, -1, true
			for _, v := range vals {
				i, ok := pos[v]
				if !ok {
					continue
				}
				matched++
				if i < last {
					inOrder = false
				}
				last = i
			}
			if matched < MinMatched || matched*10 < len(vals)*8 {
				continue
			}
			m := Match{Param: p, Column: c, Matched: matched, Of: len(vals), InOrder: inOrder}
			if !found || better(m, best) {
				best, found = m, true
			}
		}
	}
	return best, found
}

func better(a, b Match) bool {
	ra := float64(a.Matched) / float64(a.Of)
	rb := float64(b.Matched) / float64(b.Of)
	if ra != rb {
		return ra > rb
	}
	if a.InOrder != b.InOrder {
		return a.InOrder
	}
	return a.Matched > b.Matched
}

func (s *Sample) positions(c int) map[uint64]int {
	m := make(map[uint64]int, len(s.Cols[c]))
	for i, h := range s.Cols[c] {
		m[h] = i
	}
	return m
}

// Values tracks the distinct values of each parameter position of a
// repeated query, in first-use order.
type Values struct {
	order [][]uint64
	seen  []map[uint64]struct{}
}

// maxDistinct caps the values kept per parameter.
const maxDistinct = 1000

// Add records one execution's parameter hashes.
func (v *Values) Add(hashes []uint64) {
	for len(v.order) < len(hashes) {
		v.order = append(v.order, nil)
		v.seen = append(v.seen, map[uint64]struct{}{})
	}
	for i, h := range hashes {
		if h == 0 || len(v.order[i]) >= maxDistinct {
			continue
		}
		if _, ok := v.seen[i][h]; ok {
			continue
		}
		v.seen[i][h] = struct{}{}
		v.order[i] = append(v.order[i], h)
	}
}

// Order returns the distinct values per position.
func (v *Values) Order() [][]uint64 { return v.order }
