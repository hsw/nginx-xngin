// Package xngin implements the XNAP wire protocol (SPEC.md v1) used to
// build xngin agents: external traffic-decision services for nginx.
package xngin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const Version = 2

// Frame types.
const (
	FrameEngineHello = 0x01
	FrameAgentHello  = 0x02
	FrameDiscon      = 0x03
	FrameNotify      = 0x04
	FrameVerdict     = 0x05
	FrameBody        = 0x06
	FrameAbort       = 0x07
	FramePing        = 0x08
	FramePong        = 0x09
	FrameControl     = 0x0A
)

// Value types.
const (
	VTNull    = 0x00
	VTTrue    = 0x01
	VTFalse   = 0x02
	VTInt32   = 0x03
	VTInt64   = 0x04
	VTUint32  = 0x05
	VTUint64  = 0x06
	VTIPv4    = 0x07
	VTIPv6    = 0x08
	VTStr     = 0x09
	VTBin     = 0x0A
	VTKVL     = 0x0B
	VTStrList = 0x0C
)

// vtReserved is the first reserved value type: a value of it or of any
// type above is framed as STR and BIN are (SPEC §2.2).
const vtReserved = 0x0D

// Stream lifecycle flags.
const (
	FlagFin   = 0x01
	FlagAbort = 0x02
)

// Frame-specific flags.
const (
	FlagNotifyHasBody = 1 << 8
	FlagNotifyAsync   = 1 << 9
	// BODY is the upstream body from byte 0, not the client's Range
	// window (SPEC §4.5.1).
	FlagNotifyFullBody = 1 << 10
	FlagBodyLast       = 1 << 8
	FlagBodyTruncated  = 1 << 9
)

// Capability bits exchanged in HELLO.
const (
	CapBody   = 0x01
	CapAsync  = 0x02
	CapVCache = 0x04
	CapResp   = 0x08
	CapPush   = 0x10
)

// DefaultMaxFrame is the SPEC default max-frame-size.
const DefaultMaxFrame = 16384

// minMaxFrame is the smallest max-frame-size the engine negotiates
// (SPEC §5).
const minMaxFrame = 1024

// MaxKVLDepth is the deepest KVL nesting the decoder accepts (SPEC
// §3.2); a payload's KVL value is level 1. A deeper frame is
// ErrProtocol.
const MaxKVLDepth = 32

// maxVarintLen is the longest valid varint encoding of a uint64.
const maxVarintLen = 10

// ErrProtocol is returned for malformed frames.
var ErrProtocol = errors.New("xngin: protocol error")

// Value is a decoded KV value. Go mapping:
//
//	NULL->nil, TRUE/FALSE->bool, INT->int64, UINT->uint64,
//	IPV4/IPV6->net.IP, STR->string, BIN->[]byte,
//	KVL->[]Pair, STRLIST->[]string
type Value = any

// Pair is one entry of a KV list (order preserved).
type Pair struct {
	Name  string
	Value Value
}

// ---------- varint ----------

func appendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func varintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

func appendSvarint(dst []byte, v int64) []byte {
	return appendVarint(dst, uint64(v<<1)^uint64(v>>63))
}

// ---------- value encode ----------

// errKVLTooDeep: a value to encode nests KVLs past MaxKVLDepth, so
// every peer would reject the frame (and close its conn).
var errKVLTooDeep = fmt.Errorf("%w: KVL nested deeper than %d levels",
	ErrProtocol, MaxKVLDepth)

func appendValue(dst []byte, v Value) ([]byte, error) {
	return appendValueAt(dst, v, 0)
}

// appendValueAt encodes v inside depth enclosing KVLs.
func appendValueAt(dst []byte, v Value, depth int) ([]byte, error) {
	switch t := v.(type) {
	case nil:
		return append(dst, VTNull), nil
	case bool:
		if t {
			return append(dst, VTTrue), nil
		}
		return append(dst, VTFalse), nil
	case int:
		dst = append(dst, VTInt64)
		return appendSvarint(dst, int64(t)), nil
	case int32:
		dst = append(dst, VTInt32)
		return appendSvarint(dst, int64(t)), nil
	case int64:
		dst = append(dst, VTInt64)
		return appendSvarint(dst, t), nil
	case uint32:
		dst = append(dst, VTUint32)
		return appendVarint(dst, uint64(t)), nil
	case uint64:
		dst = append(dst, VTUint64)
		return appendVarint(dst, t), nil
	case net.IP:
		if v4 := t.To4(); v4 != nil {
			dst = append(dst, VTIPv4)
			return append(dst, v4...), nil
		}
		dst = append(dst, VTIPv6)
		return append(dst, t.To16()...), nil
	case string:
		dst = append(dst, VTStr)
		dst = appendVarint(dst, uint64(len(t)))
		return append(dst, t...), nil
	case []byte:
		dst = append(dst, VTBin)
		dst = appendVarint(dst, uint64(len(t)))
		return append(dst, t...), nil
	case []string:
		dst = append(dst, VTStrList)
		dst = appendVarint(dst, uint64(len(t)))
		for _, s := range t {
			dst = appendVarint(dst, uint64(len(s)))
			dst = append(dst, s...)
		}
		return dst, nil
	case []Pair:
		if depth >= MaxKVLDepth {
			return nil, errKVLTooDeep
		}
		var inner []byte
		var err error
		for _, p := range t {
			inner, err = appendKVAt(inner, p.Name, p.Value, depth+1)
			if err != nil {
				return nil, err
			}
		}
		dst = append(dst, VTKVL)
		dst = appendVarint(dst, uint64(len(inner)))
		return append(dst, inner...), nil
	default:
		return nil, fmt.Errorf("xngin: cannot encode %T", v)
	}
}

func appendKV(dst []byte, name string, v Value) ([]byte, error) {
	return appendKVAt(dst, name, v, 0)
}

func appendKVAt(dst []byte, name string, v Value, depth int) ([]byte,
	error) {
	dst = appendVarint(dst, uint64(len(name)))
	dst = append(dst, name...)
	return appendValueAt(dst, v, depth)
}

// KVPairs builds a KV payload from a map (order not preserved) or pairs.
func KVPairs(kv ...Pair) []byte {
	var out []byte
	for _, p := range kv {
		out, _ = appendKV(out, p.Name, p.Value)
	}
	return out
}

// KVMap is a convenience for building KVL values from a map.
func KVMap(m map[string]Value) []Pair {
	out := make([]Pair, 0, len(m))
	for k, v := range m {
		out = append(out, Pair{k, v})
	}
	return out
}

// ---------- decoding ----------

type decoder struct {
	buf   []byte
	pos   int
	depth int // KVLs enclosing the values decoded here
}

func (d *decoder) varint() (uint64, error) {
	var v uint64
	var shift uint
	for {
		if d.pos >= len(d.buf) {
			return 0, ErrProtocol
		}
		b := d.buf[d.pos]
		d.pos++
		v |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, nil
		}
		shift += 7
		if shift >= 70 {
			return 0, ErrProtocol
		}
	}
}

func (d *decoder) svarint() (int64, error) {
	v, err := d.varint()
	if err != nil {
		return 0, err
	}
	return int64(v>>1) ^ -int64(v&1), nil
}

func (d *decoder) need(n int) error {
	if len(d.buf)-d.pos < n {
		return ErrProtocol
	}
	return nil
}

// remaining is the number of undecoded bytes.
func (d *decoder) remaining() uint64 {
	return uint64(len(d.buf) - d.pos)
}

// take consumes n bytes, comparing the wire length as uint64 so huge
// values can never wrap to a negative int.
func (d *decoder) take(n uint64) ([]byte, error) {
	if n > d.remaining() {
		return nil, ErrProtocol
	}
	b := d.buf[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return b, nil
}

// lenBytes reads a varint length followed by that many bytes.
func (d *decoder) lenBytes() ([]byte, error) {
	n, err := d.varint()
	if err != nil {
		return nil, ErrProtocol
	}
	return d.take(n)
}

func (d *decoder) value() (Value, error) {
	if err := d.need(1); err != nil {
		return nil, err
	}
	t := d.buf[d.pos]
	d.pos++
	switch t {
	case VTNull:
		return nil, nil
	case VTTrue:
		return true, nil
	case VTFalse:
		return false, nil
	case VTInt32, VTInt64:
		return d.svarint()
	case VTUint32, VTUint64:
		return d.varint()
	case VTIPv4:
		if err := d.need(4); err != nil {
			return nil, err
		}
		// copy: the decoded value may outlive a borrowed payload
		ip := make(net.IP, net.IPv4len)
		copy(ip, d.buf[d.pos:d.pos+4])
		d.pos += 4
		return ip, nil
	case VTIPv6:
		if err := d.need(16); err != nil {
			return nil, err
		}
		ip := make(net.IP, net.IPv6len)
		copy(ip, d.buf[d.pos:d.pos+16])
		d.pos += 16
		return ip, nil
	case VTStr, VTBin:
		b, err := d.lenBytes()
		if err != nil {
			return nil, err
		}
		if t == VTStr {
			return string(b), nil
		}
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	case VTKVL:
		if d.depth >= MaxKVLDepth {
			return nil, ErrProtocol
		}
		b, err := d.lenBytes()
		if err != nil {
			return nil, err
		}
		sub := &decoder{buf: b, depth: d.depth + 1}
		var pairs []Pair
		for {
			name, v, err := sub.kv()
			if err != nil {
				return nil, err
			}
			if name == "" {
				break
			}
			pairs = append(pairs, Pair{name, v})
		}
		return pairs, nil
	case VTStrList:
		n, err := d.varint()
		if err != nil {
			return nil, err
		}
		// every entry needs at least its 1-byte length varint
		if n > d.remaining() {
			return nil, ErrProtocol
		}
		var out []string
		for i := uint64(0); i < n; i++ {
			b, err := d.lenBytes()
			if err != nil {
				return nil, err
			}
			out = append(out, string(b))
		}
		if out == nil {
			out = []string{}
		}
		return out, nil
	}
	return nil, ErrProtocol
}

// kv returns the next (name, value); name=="" signals end of list. An
// entry of a reserved type is skipped, whatever its name (SPEC §2.2).
func (d *decoder) kv() (string, Value, error) {
	for d.pos < len(d.buf) {
		b, err := d.lenBytes()
		if err != nil {
			return "", nil, err
		}
		if d.remaining() > 0 && d.buf[d.pos] >= vtReserved {
			d.pos++
			if _, err := d.lenBytes(); err != nil {
				return "", nil, err
			}
			continue
		}
		name := string(b)
		v, err := d.value()
		return name, v, err
	}
	return "", nil, nil
}

// ParseKV decodes a KV payload into ordered pairs. Entries of a value
// type this SDK does not know (the reserved tags of SPEC §2.2) are left
// out, in nested KVLs too.
func ParseKV(payload []byte) ([]Pair, error) {
	d := &decoder{buf: payload}
	var out []Pair
	for {
		name, v, err := d.kv()
		if err != nil {
			return nil, err
		}
		if name == "" {
			return out, nil
		}
		out = append(out, Pair{name, v})
	}
}

// PairsGet returns the first value for name from a pair list.
func PairsGet(ps []Pair, name string) (Value, bool) {
	for _, p := range ps {
		if p.Name == name {
			return p.Value, true
		}
	}
	return nil, false
}

// ---------- frames ----------

// Frame is one XNAP frame.
type Frame struct {
	Type    byte
	Flags   uint32
	SID     uint64
	FID     uint64
	Payload []byte
}

// Marshal encodes the frame to wire bytes.
func (f *Frame) Marshal() []byte {
	return appendFrame(nil, f)
}

// frameLenOf is the frame-len of a frame with this sid, fid and
// payload length, as the engine measures it against max-frame-size:
// the bytes after the length varint (SPEC §3).
func frameLenOf(sid, fid uint64, payloadLen int) int {
	return 1 + 4 + varintLen(sid) + varintLen(fid) + payloadLen
}

// appendFrame encodes the frame onto dst with a single growth: the
// frame-len varint prefix length and body length are both computable
// up front, so no scratch body buffer is needed.
func appendFrame(dst []byte, f *Frame) []byte {
	blen := frameLenOf(f.SID, f.FID, len(f.Payload))
	if cap(dst)-len(dst) < varintLen(uint64(blen))+blen {
		grown := make([]byte, len(dst), len(dst)+varintLen(uint64(blen))+blen)
		copy(grown, dst)
		dst = grown
	}
	dst = appendVarint(dst, uint64(blen))
	dst = append(dst, f.Type)
	var fb [4]byte
	binary.BigEndian.PutUint32(fb[:], f.Flags)
	dst = append(dst, fb[:]...)
	dst = appendVarint(dst, f.SID)
	dst = appendVarint(dst, f.FID)
	return append(dst, f.Payload...)
}

// ParseFrames decodes complete frames from buf using the SPEC default
// max-frame-size; see ParseFramesMax.
func ParseFrames(buf []byte) ([]Frame, []byte, error) {
	return ParseFramesMax(buf, DefaultMaxFrame)
}

// ParseFramesMax decodes complete frames from buf and returns them with
// the unconsumed tail (a partial frame). Call feed-style: append read
// bytes to buf and call again. Frames whose frame-len exceeds maxFrame
// are rejected with ErrProtocol before any payload is buffered.
// Returned payloads are owned copies; see scanFrames for the zero-copy
// variant used by the server read loop.
func ParseFramesMax(buf []byte, maxFrame uint32) ([]Frame, []byte, error) {
	spans, consumed, err := scanFrames(buf, maxFrame)
	if err != nil {
		return nil, nil, err
	}
	frames := make([]Frame, 0, len(spans))
	for _, s := range spans {
		frames = append(frames, Frame{
			Type:    s.typ,
			Flags:   s.flags,
			SID:     s.sid,
			FID:     s.fid,
			Payload: append([]byte(nil), s.payload...),
		})
	}
	return frames, buf[consumed:], nil
}

// frameSpan is one parsed frame; payload borrows the scanned buffer and
// is only valid until that buffer is appended to or compacted.
type frameSpan struct {
	typ     byte
	flags   uint32
	sid     uint64
	fid     uint64
	payload []byte
}

// scanFrames walks complete frames in buf without copying. It returns
// the frame spans (payloads alias buf) and the number of bytes consumed;
// the caller must dispatch all spans before mutating buf's contents.
// The wire bounds checks are identical to ParseFramesMax, which is
// implemented on top of this scanner.
func scanFrames(buf []byte, maxFrame uint32) ([]frameSpan, int, error) {
	var spans []frameSpan
	off := 0
	for {
		d := &decoder{buf: buf[off:]}
		flen, err := d.varint()
		if err != nil {
			if len(buf)-off >= maxVarintLen {
				return nil, 0, ErrProtocol // overlong varint
			}
			return spans, off, nil // need more
		}
		if flen < 6 || flen > uint64(maxFrame) {
			return nil, 0, ErrProtocol
		}
		if flen > d.remaining() {
			return spans, off, nil
		}
		fstart := off + d.pos
		fend := fstart + int(flen)
		// header fields must lie within the declared frame
		h := &decoder{buf: buf[fstart:fend]}
		ftype := h.buf[0]
		flags := binary.BigEndian.Uint32(h.buf[1:5])
		h.pos = 5
		sid, err := h.varint()
		if err != nil {
			return nil, 0, ErrProtocol
		}
		fid, err := h.varint()
		if err != nil {
			return nil, 0, ErrProtocol
		}
		spans = append(spans, frameSpan{
			typ: ftype, flags: flags, sid: sid, fid: fid,
			payload: h.buf[h.pos:],
		})
		off = fend
	}
}
