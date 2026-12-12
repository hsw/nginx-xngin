package xngin

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

func TestVarintRoundTrip(t *testing.T) {
	for _, v := range []uint64{0, 1, 127, 128, 300, 16384, 1 << 32, ^uint64(0)} {
		var buf []byte
		buf = appendVarint(buf, v)
		d := &decoder{buf: buf}
		got, err := d.varint()
		if err != nil || got != v {
			t.Fatalf("varint %d -> %d (err=%v)", v, got, err)
		}
	}
}

func TestSvarintRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, -1, 42, -300, 1 << 40, -(1 << 40)} {
		var buf []byte
		buf = appendSvarint(buf, v)
		d := &decoder{buf: buf}
		got, err := d.svarint()
		if err != nil || got != v {
			t.Fatalf("svarint %d -> %d (err=%v)", v, got, err)
		}
	}
}

func TestValueRoundTrip(t *testing.T) {
	cases := []Value{
		nil, true, false,
		int64(-42), uint64(300),
		"hello", []byte{1, 2, 3},
		net.ParseIP("10.0.0.7"),
		[]string{"a", "b", "c"},
		[]Pair{{"k1", "v1"}, {"k2", int64(7)}},
	}
	for _, c := range cases {
		buf, err := appendValue(nil, c)
		if err != nil {
			t.Fatalf("encode %v: %v", c, err)
		}
		d := &decoder{buf: buf}
		got, err := d.value()
		if err != nil {
			t.Fatalf("decode %v: %v", c, err)
		}
		switch want := c.(type) {
		case net.IP:
			if got.(net.IP).String() != want.String() {
				t.Fatalf("ip %v -> %v", want, got)
			}
		case []Pair:
			gp := got.([]Pair)
			if len(gp) != len(want) || gp[0].Name != want[0].Name {
				t.Fatalf("kvl %v -> %v", want, gp)
			}
		case []string:
			gs := got.([]string)
			if len(gs) != len(want) || gs[0] != want[0] {
				t.Fatalf("strlist %v -> %v", want, gs)
			}
		case []byte:
			if string(got.([]byte)) != string(want) {
				t.Fatalf("bin %v -> %v", want, got)
			}
		default:
			if got != c {
				t.Fatalf("%T %v -> %v", c, c, got)
			}
		}
	}
}

func TestFrameRoundTrip(t *testing.T) {
	payload := KVPairs(Pair{"action", "allow"}, Pair{"score", int64(7)})
	f := &Frame{Type: FrameVerdict, Flags: FlagFin, SID: 41, FID: 2,
		Payload: payload}
	wire := f.Marshal()

	frames, rest, err := ParseFrames(wire)
	if err != nil || len(rest) != 0 || len(frames) != 1 {
		t.Fatalf("parse: frames=%d rest=%d err=%v", len(frames), len(rest), err)
	}
	g := frames[0]
	if g.Type != FrameVerdict || g.SID != 41 || g.FID != 2 {
		t.Fatalf("bad header %+v", g)
	}
	pairs, err := ParseKV(g.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := PairsGet(pairs, "action"); v != "allow" {
		t.Fatalf("action=%v", v)
	}
	if v, _ := PairsGet(pairs, "score"); v != int64(7) {
		t.Fatalf("score=%v", v)
	}
}

func TestNotifyFlagsRoundTrip(t *testing.T) {
	if FlagNotifyFullBody != 1<<10 ||
		FlagNotifyFullBody&(FlagNotifyHasBody|FlagNotifyAsync) != 0 {
		t.Fatalf("FlagNotifyFullBody=%#x", FlagNotifyFullBody)
	}
	// FULL_BODY and a bit no SDK knows yet both survive the frame
	for _, fl := range []uint32{
		FlagNotifyAsync | FlagNotifyHasBody | FlagNotifyFullBody,
		FlagNotifyAsync | 1<<15,
	} {
		f := &Frame{Type: FrameNotify, Flags: fl, SID: 1}
		frames, rest, err := ParseFrames(f.Marshal())
		if err != nil || len(rest) != 0 || len(frames) != 1 {
			t.Fatalf("parse: frames=%d rest=%d err=%v",
				len(frames), len(rest), err)
		}
		if frames[0].Flags != fl {
			t.Fatalf("flags %#x want %#x", frames[0].Flags, fl)
		}
	}
}

func TestParseFramesPartial(t *testing.T) {
	f := (&Frame{Type: FramePing, SID: 1, Payload: []byte("ab")}).Marshal()
	for cut := 1; cut < len(f); cut++ {
		frames, rest, _ := ParseFrames(f[:cut])
		if len(frames) != 0 || len(rest) != cut {
			t.Fatalf("cut=%d frames=%d rest=%d", cut, len(frames), len(rest))
		}
	}
}

func TestKVLNested(t *testing.T) {
	inner := []Pair{{"host", "x"}, {"ua", "y"}}
	payload := KVPairs(Pair{"headers", inner})
	pairs, _ := ParseKV(payload)
	v, ok := PairsGet(pairs, "headers")
	if !ok {
		t.Fatal("no headers")
	}
	ps := v.([]Pair)
	if len(ps) != 2 || ps[0].Value != "x" {
		t.Fatalf("nested kvl: %v", ps)
	}
}

func TestUintTagsDecodeAlike(t *testing.T) {
	// UINT32 and UINT64 both decode to uint64
	for _, c := range []struct {
		tag byte
		v   uint64
	}{{VTUint32, 1234}, {VTUint64, 1234}, {VTUint64, 5 << 30}} {
		b := append([]byte{8}, "body-len"...)
		b = appendVarint(append(b, c.tag), c.v)
		pairs, err := ParseKV(b)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := PairsGet(pairs, "body-len")
		if !ok || v != c.v {
			t.Fatalf("tag %#x: got %#v", c.tag, v)
		}
	}
}

const kvlDepth = MaxKVLDepth

// nestedKVL is a KVL levels deep, innermost holding one STR.
func nestedKVL(levels int) []Pair {
	v := []Pair{{"k", "v"}}
	for i := 1; i < levels; i++ {
		v = []Pair{{"k", v}}
	}
	return v
}

func TestKVLDepthCap(t *testing.T) {
	for _, tc := range []struct {
		levels int
		ok     bool
	}{{kvlDepth, true}, {kvlDepth + 1, false}} {
		// the encoder refuses what the decoder would reject
		enc, err := appendValue(nil, nestedKVL(tc.levels))
		if (err == nil) != tc.ok ||
			(err != nil && !errors.Is(err, ErrProtocol)) {
			t.Fatalf("encode %d levels: err=%v", tc.levels, err)
		}
		val := deepKVL(tc.levels)
		if tc.ok && !bytes.Equal(enc, val) {
			t.Fatalf("encode %d levels: %x, want %x", tc.levels, enc, val)
		}
		d := &decoder{buf: val}
		if _, err := d.value(); (err == nil) != tc.ok ||
			(err != nil && !errors.Is(err, ErrProtocol)) {
			t.Fatalf("value %d levels: err=%v", tc.levels, err)
		}

		payload := KVPairs(Pair{"action", "allow"})
		payload = appendVarint(payload, uint64(len("vars")))
		payload = append(append(payload, "vars"...), val...)
		if _, err := ParseKV(payload); (err == nil) != tc.ok ||
			(err != nil && !errors.Is(err, ErrProtocol)) {
			t.Fatalf("payload %d levels: err=%v", tc.levels, err)
		}
	}
}

// ReqURI/ReqArgs marshal as "req-uri"/"req-args" STR entries; an empty
// *ReqArgs still marshals — it clears the query.
func TestVerdictMarshalReqURIReqArgs(t *testing.T) {
	empty := ""
	v := &Verdict{Action: "allow", ReqURI: "/new?x=1", ReqArgs: &empty}
	wire, err := v.marshal()
	if err != nil {
		t.Fatal(err)
	}
	pairs, err := ParseKV(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := PairsGet(pairs, "req-uri"); got != "/new?x=1" {
		t.Fatalf("req-uri=%v", got)
	}
	if got, ok := PairsGet(pairs, "req-args"); got != "" || !ok {
		t.Fatalf("req-args=%q ok=%v, want empty-but-present", got, ok)
	}

	v = &Verdict{Action: "allow"}
	wire, err = v.marshal()
	if err != nil {
		t.Fatal(err)
	}
	pairs, err = ParseKV(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := PairsGet(pairs, "req-uri"); ok {
		t.Fatalf("plain allow carries req-uri=%v", got)
	}
	if got, ok := PairsGet(pairs, "req-args"); ok {
		t.Fatalf("plain allow carries req-args=%v", got)
	}
}
