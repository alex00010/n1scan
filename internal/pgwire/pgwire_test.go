package pgwire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func frame(t byte, body []byte) Frame {
	raw := []byte{t, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(raw[1:], uint32(4+len(body)))
	return Frame{Type: t, Raw: append(raw, body...)}
}

func TestReadFrameAndStartup(t *testing.T) {
	f := frame('Q', []byte("SELECT 1\x00"))
	got, err := ReadFrame(bytes.NewReader(f.Raw))
	if err != nil || got.Type != 'Q' || DecodeQuery(got.Body()) != "SELECT 1" {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{'Q', 0, 0, 0, 1})); err == nil {
		t.Fatal("want bad length error")
	}
	st := []byte{0, 0, 0, 0, 0, 3, 0, 0}
	st = append(st, "user\x00bob\x00database\x00app\x00\x00"...)
	binary.BigEndian.PutUint32(st, uint32(len(st)))
	sf, err := ReadStartup(bytes.NewReader(st))
	if err != nil || StartupCode(sf) != ProtocolV3 {
		t.Fatal(err)
	}
	p := StartupParams(sf)
	if p["user"] != "bob" || p["database"] != "app" {
		t.Fatalf("%v", p)
	}
}

func TestDecodeBind(t *testing.T) {
	var b []byte
	b = append(b, "p1\x00s1\x00"...)
	b = append(b, 0, 1, 0, 1) // one format code: binary for all
	b = append(b, 0, 2)       // two params
	b = append(b, 0, 0, 0, 4, 0, 0, 0, 42)
	b = append(b, 0xff, 0xff, 0xff, 0xff) // NULL
	b = append(b, 0, 2, 0, 1, 0, 0)       // result formats: binary, text
	bind, err := DecodeBind(b)
	if err != nil || bind.Portal != "p1" || bind.Statement != "s1" || len(bind.Params) != 2 || bind.Params[1] != nil || bind.Formats[1] != 1 ||
		len(bind.ResultFormats) != 2 || bind.ResultFormats[0] != 1 || bind.ResultFormats[1] != 0 {
		t.Fatalf("%v %+v", err, bind)
	}
	if _, err := DecodeBind(b[:len(b)-2]); err == nil {
		t.Fatal("short result formats should fail")
	}
	if _, err := DecodeBind([]byte("p\x00s\x00\x00")); err == nil {
		t.Fatal("short bind should fail")
	}
}

func TestStripChannelBinding(t *testing.T) {
	body := append([]byte{0, 0, 0, 10}, "SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"...)
	out := StripChannelBinding(frame('R', body))
	want := append([]byte{0, 0, 0, 10}, "SCRAM-SHA-256\x00\x00"...)
	if !bytes.Equal(out.Body(), want) || int(binary.BigEndian.Uint32(out.Raw[1:])) != len(out.Raw)-1 {
		t.Fatalf("got %q", out.Raw)
	}
	plain := frame('R', append([]byte{0, 0, 0, 10}, "SCRAM-SHA-256\x00\x00"...))
	if !bytes.Equal(StripChannelBinding(plain).Raw, plain.Raw) {
		t.Fatal("unchanged frame modified")
	}
	ok := frame('R', []byte{0, 0, 0, 0})
	if !bytes.Equal(StripChannelBinding(ok).Raw, ok.Raw) {
		t.Fatal("AuthenticationOk modified")
	}
}

func FuzzDecoders(f *testing.F) {
	f.Add([]byte("\x00\x02\x00\x00\x00\x01x\xff\xff\xff\xff"))
	f.Add([]byte("p\x00s\x00\x00\x01\x00\x01\x00\x01\x00\x00\x00\x01x\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		DecodeBind(b)
		DecodeParse(b)
		DecodeError(b)
		DecodeClose(b)
		StripChannelBinding(frame('R', b))
		DataRowCells(b, 16, func(int, []byte) {})
		RowDescriptionNames(b)
		ReadFrame(bytes.NewReader(b))
		if f, err := ReadStartup(bytes.NewReader(b)); err == nil {
			StartupParams(f)
		}
	})
}
