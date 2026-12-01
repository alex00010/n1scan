package lineage

import (
	"encoding/binary"
	"strconv"
	"testing"
)

func be4(n int32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, uint32(n)); return b }
func be8(n int64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, uint64(n)); return b }

func TestTextAndBinaryMatch(t *testing.T) {
	if Hash([]byte("42")) != Hash(be4(42)) || Hash([]byte("42")) != Hash(be8(42)) {
		t.Fatal("text and binary forms of 42 differ")
	}
	u := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}
	if Hash(u) != Hash([]byte("12345678-9ABC-DEF0-1234-56789abcdef0")) {
		t.Fatal("uuid forms differ")
	}
	if Hash(nil) != 0 || Hash(make([]byte, MaxValueLen+1)) != 0 {
		t.Fatal("NULL and long values must not be hashed")
	}
	if Hash([]byte("42")) == Hash([]byte("43")) {
		t.Fatal("collision")
	}
}

func rowsOf(ids ...int) *Sample {
	s := &Sample{Names: []string{"id", "name"}}
	for _, id := range ids {
		s.AddRow([][]byte{be4(int32(id)), []byte("author " + strconv.Itoa(id))})
	}
	return s
}

func hashes(ids ...int) []uint64 {
	var out []uint64
	for _, id := range ids {
		out = append(out, HashString(strconv.Itoa(id)))
	}
	return out
}

func TestBest(t *testing.T) {
	s := rowsOf(10, 20, 30, 40, 50)
	m, ok := s.Best([][]uint64{hashes(10, 20, 30, 40, 50)})
	if !ok || m.Column != 0 || m.Matched != 5 || m.Of != 5 || !m.InOrder || s.Column(m.Column) != "id" {
		t.Fatalf("got %+v %v", m, ok)
	}
	m, ok = s.Best([][]uint64{hashes(50, 10, 30)})
	if !ok || m.InOrder {
		t.Fatalf("out of order: %+v %v", m, ok)
	}
	// second parameter position is the id ($2)
	m, ok = s.Best([][]uint64{hashes(7, 7, 7), hashes(10, 20, 30, 40)})
	if !ok || m.Param != 1 {
		t.Fatalf("param position: %+v", m)
	}
	if _, ok := s.Best([][]uint64{hashes(10, 20, 99, 98, 97)}); ok {
		t.Fatal("2 of 5 is not evidence")
	}
	if _, ok := s.Best([][]uint64{hashes(10, 20)}); ok {
		t.Fatal("2 values are not evidence")
	}
}

func TestValues(t *testing.T) {
	var v Values
	v.Add([]uint64{1, 5})
	v.Add([]uint64{2, 5})
	v.Add([]uint64{1, 0})
	o := v.Order()
	if len(o) != 2 || len(o[0]) != 2 || len(o[1]) != 1 {
		t.Fatalf("%v", o)
	}
}

func FuzzSample(f *testing.F) {
	f.Add([]byte("abc"), []byte{0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		s := &Sample{}
		s.AddRow([][]byte{a, b, nil})
		s.Best([][]uint64{{Hash(a), Hash(b), 1}})
	})
}
