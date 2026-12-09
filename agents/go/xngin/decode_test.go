package xngin

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const testCap = 1024

func gz(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func undecodable(t *testing.T, err error) {
	t.Helper()
	e, ok := err.(*DecodeError)
	if !ok || e.OverCap {
		t.Fatalf("want undecodable DecodeError, got %v", err)
	}
}

func TestDecodeIdentityAndAbsent(t *testing.T) {
	for _, enc := range []string{"", "identity", "Identity"} {
		out, err := DecodeBody(enc, []byte("raw"), testCap)
		if err != nil || string(out) != "raw" {
			t.Fatalf("%q: %v %q", enc, err, out)
		}
	}
}

func TestDecodeGzip(t *testing.T) {
	out, err := DecodeBody("gzip", gz(t, []byte("hello world")), testCap)
	if err != nil || string(out) != "hello world" {
		t.Fatalf("%v %q", err, out)
	}
	out, err = DecodeBody("x-gzip", gz(t, []byte("x")), testCap)
	if err != nil || string(out) != "x" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestDecodeGzipMultiMember(t *testing.T) {
	wire := append(gz(t, []byte("member one ")),
		gz(t, []byte("member two"))...)
	out, err := DecodeBody("gzip", wire, testCap)
	if err != nil || string(out) != "member one member two" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestDecodeGzipTrailingGarbage(t *testing.T) {
	wire := append(gz(t, []byte("ok")), []byte("TRAILING-GARBAGE")...)
	undecodable(t, mustErr(DecodeBody("gzip", wire, testCap)))
}

func TestDecodeGzipTruncated(t *testing.T) {
	wire := gz(t, []byte("some longer body"))
	undecodable(t, mustErr(DecodeBody("gzip", wire[:len(wire)-4], testCap)))
}

func TestDecodeDeflateBothFlavors(t *testing.T) {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write([]byte("zlib-wrapped"))
	w.Close()
	out, err := DecodeBody("deflate", b.Bytes(), testCap)
	if err != nil || string(out) != "zlib-wrapped" {
		t.Fatalf("zlib: %v %q", err, out)
	}

	b.Reset()
	fw, _ := flate.NewWriter(&b, flate.DefaultCompression)
	fw.Write([]byte("raw deflate"))
	fw.Close()
	out, err = DecodeBody("deflate", b.Bytes(), testCap)
	if err != nil || string(out) != "raw deflate" {
		t.Fatalf("raw: %v %q", err, out)
	}
}

func TestDecodeBrotli(t *testing.T) {
	var b bytes.Buffer
	w := brotli.NewWriter(&b)
	w.Write([]byte("brotli body"))
	w.Close()
	out, err := DecodeBody("br", b.Bytes(), testCap)
	if err != nil || string(out) != "brotli body" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestDecodeZstd(t *testing.T) {
	var b bytes.Buffer
	w, _ := zstd.NewWriter(&b)
	w.Write([]byte("zstd body"))
	w.Close()
	out, err := DecodeBody("zstd", b.Bytes(), testCap)
	if err != nil || string(out) != "zstd body" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestDecodeStackedUnknownCorrupt(t *testing.T) {
	undecodable(t, mustErr(DecodeBody("gzip, gzip", []byte("x"), testCap)))
	undecodable(t, mustErr(DecodeBody("br2", []byte("x"), testCap)))
	undecodable(t, mustErr(DecodeBody("gzip", []byte("not-gzip"), testCap)))
}

func TestDecodeOverCap(t *testing.T) {
	wire := gz(t, bytes.Repeat([]byte("P"), testCap*4))
	_, err := DecodeBody("gzip", wire, testCap)
	e, ok := err.(*DecodeError)
	if !ok || !e.OverCap || e.Cap != testCap {
		t.Fatalf("want OverCap, got %v", err)
	}
}

func TestRequestDecodedBody(t *testing.T) {
	r := &Request{Body: []byte("plain")}
	if out, err := r.DecodedBody(testCap); err != nil ||
		string(out) != "plain" {
		t.Fatalf("%v %q", err, out)
	}

	r.Header = map[string][]string{
		"content-encoding": {"gzip", "gzip"},
	}
	undecodable(t, mustErr(r.DecodedBody(testCap)))

	r.Header = map[string][]string{"content-encoding": {"gzip"}}
	r.Body = gz(t, []byte("via header"))
	out, err := r.DecodedBody(testCap)
	if err != nil || string(out) != "via header" {
		t.Fatalf("%v %q", err, out)
	}
}

func mustErr(_ []byte, err error) error { return err }

// ---- strict decoding: trailing bytes, OverCap, empty bodies ----

func zlibEnc(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func rawDeflate(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func brEnc(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := brotli.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func zstdEnc(t *testing.T, data []byte) []byte {
	t.Helper()
	e, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	return e.EncodeAll(data, nil)
}

type coded struct {
	what, enc string
	wire      []byte
}

// codings returns p in each coding.
func codings(t *testing.T, p []byte) []coded {
	return []coded{
		{"gzip", "gzip", gz(t, p)},
		{"zlib", "deflate", zlibEnc(t, p)},
		{"raw deflate", "deflate", rawDeflate(t, p)},
		{"br", "br", brEnc(t, p)},
		{"zstd", "zstd", zstdEnc(t, p)},
	}
}

// page is about 3 KiB of text: compresses well, decodes past testCap.
func page() []byte {
	var b bytes.Buffer
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "<p>row %d host-%d.example.com</p>\n", i, i)
	}
	return b.Bytes()
}

func wantUndecodable(t *testing.T, out []byte, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("want undecodable DecodeError, got ok %q", out)
	}
	undecodable(t, err)
}

func TestDecodeTrailingBytes(t *testing.T) {
	for _, c := range codings(t, []byte("body")) {
		for _, tail := range []string{"X", "\x00", "TRAILING-GARBAGE"} {
			t.Run(fmt.Sprintf("%s+%q", c.what, tail), func(t *testing.T) {
				wire := append(append([]byte(nil), c.wire...), tail...)
				out, err := DecodeBody(c.enc, wire, testCap)
				wantUndecodable(t, out, err)
			})
		}
	}
}

func TestDecodeTruncated(t *testing.T) {
	for _, c := range codings(t, page()) {
		for _, n := range []int{1, len(c.wire) / 2, len(c.wire) - 1} {
			t.Run(fmt.Sprintf("%s/%d", c.what, n), func(t *testing.T) {
				out, err := DecodeBody(c.enc, c.wire[:n], 1<<20)
				wantUndecodable(t, out, err)
			})
		}
	}
}

// "large-window brotli body" with a 1 GiB window (large-window
// brotli, beyond RFC 7932): the Rust brotli crate's encoder output
// (quality 5, lgwin 30, large_window; versions 7 and 9 agree), which
// andybalholm/brotli v1.3.0 NewReaderOptions with LargeWindow decodes.
func TestDecodeBrotliLargeWindow(t *testing.T) {
	wire := []byte("\x11\x1e\x2e\x00\x02large-window brotli body\x03")
	out, err := DecodeBody("br", wire, testCap)
	wantUndecodable(t, out, err)
}

func TestDecodeZlibDeflateOverCap(t *testing.T) {
	_, err := DecodeBody("deflate",
		zlibEnc(t, bytes.Repeat([]byte("P"), testCap*4)), testCap)
	e, ok := err.(*DecodeError)
	if !ok || !e.OverCap || e.Cap != testCap {
		t.Fatalf("want OverCap, got %v", err)
	}

	p := page()
	_, err = DecodeBody("deflate", zlibEnc(t, p), int64(len(p)-1))
	if e, ok := err.(*DecodeError); !ok || !e.OverCap {
		t.Fatalf("n-1: want OverCap, got %v", err)
	}
}

// HEAD, 204, 304 and empty upstream bodies keep Content-Encoding with
// no body: a client shows them as empty.
func TestDecodeEmptyCodedBody(t *testing.T) {
	for _, enc := range []string{"gzip", "x-gzip", "deflate", "br", "zstd"} {
		for _, cap := range []int64{0, testCap} {
			t.Run(fmt.Sprintf("%s/cap%d", enc, cap), func(t *testing.T) {
				out, err := DecodeBody(enc, nil, cap)
				if err != nil || len(out) != 0 {
					t.Fatalf("want empty, got %v %q", err, out)
				}
			})
		}
	}
}

// Only a supported coding makes an empty body decodable.
func TestDecodeEmptyBodyUnknownCoding(t *testing.T) {
	for _, enc := range []string{"br2", "compress", "gzip, br"} {
		out, err := DecodeBody(enc, nil, testCap)
		wantUndecodable(t, out, err)
	}
}

func TestRequestDecodedBodyEmptyCoded(t *testing.T) {
	r := &Request{Header: map[string][]string{"content-encoding": {"gzip"}}}
	out, err := r.DecodedBody(testCap)
	if err != nil || len(out) != 0 {
		t.Fatalf("want empty, got %v %q", err, out)
	}
}

// ---- regressions that must stay green ----

func TestDecodeEachCodingUpToCap(t *testing.T) {
	p := page()
	n := int64(len(p))
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			for _, cap := range []int64{n, n + 1} {
				out, err := DecodeBody(c.enc, c.wire, cap)
				if err != nil || !bytes.Equal(out, p) {
					t.Fatalf("cap %d: %v, %d bytes", cap, err, len(out))
				}
			}
			_, err := DecodeBody(c.enc, c.wire, n-1)
			if e, ok := err.(*DecodeError); !ok || !e.OverCap || e.Cap != n-1 {
				t.Fatalf("cap n-1: want OverCap, got %v", err)
			}
		})
	}
}

// A raw deflate stream whose first two bytes pass the zlib header
// check: a non-final stored block of one byte, "A", with set padding
// bits (78 01 00 fe ff 41), then more raw blocks.
func TestDecodeDeflateZlibLookingRaw(t *testing.T) {
	p := page()
	wire := append([]byte{0x78, 0x01, 0x00, 0xfe, 0xff, 'A'},
		rawDeflate(t, p)...)
	out, err := DecodeBody("deflate", wire, 4096)
	if err != nil || !bytes.Equal(out, append([]byte("A"), p...)) {
		t.Fatalf("%v, %d bytes", err, len(out))
	}
	// one stored byte, then a final empty block
	out, err = DecodeBody("deflate",
		[]byte("\x78\x01\x00\xfe\xff\x41\x03\x00"), testCap)
	if err != nil || string(out) != "A" {
		t.Fatalf("%v %q", err, out)
	}
}

// gzFlags gzips p with FEXTRA, FNAME and FCOMMENT set, and FHCRC patched
// in (gzip.Writer does not write it).
func gzFlags(t *testing.T, p, extra []byte, name, comment string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Extra, w.Name, w.Comment = extra, name, comment
	if _, err := w.Write(p); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	v := b.Bytes()
	hl := 10 + 2 + len(extra) + len(name) + 1 + len(comment) + 1
	v[3] |= 0x02
	crc := binary.LittleEndian.AppendUint16(nil,
		uint16(crc32.ChecksumIEEE(v[:hl])))
	return append(v[:hl:hl], append(crc, v[hl:]...)...)
}

func TestDecodeGzipHeaderFields(t *testing.T) {
	p := []byte("gzip body with header fields")
	wire := gzFlags(t, p, []byte("AB\x04\x00test"), "index.html", "a comment")
	out, err := DecodeBody("gzip", wire, testCap)
	if err != nil || !bytes.Equal(out, p) {
		t.Fatalf("%v %q", err, out)
	}
}

// compress/gzip refuses an FNAME or FCOMMENT of 512 bytes or more
// (ErrHeader), so DecodeBody does; the Rust SDK decodes such a body.
func TestDecodeGzipLongHeaderStrings(t *testing.T) {
	p := []byte("gzip body with a long header string")
	for _, n := range []int{511, 512, 600} {
		for _, field := range []string{"name", "comment"} {
			t.Run(fmt.Sprintf("%s/%d", field, n), func(t *testing.T) {
				s := string(bytes.Repeat([]byte("n"), n))
				name, comment := s, "c"
				if field == "comment" {
					name, comment = "n", s
				}
				wire := gzFlags(t, p, []byte("AB\x04\x00test"), name, comment)
				out, err := DecodeBody("gzip", wire, testCap)
				if n >= 512 {
					wantUndecodable(t, out, err)
				} else if err != nil || !bytes.Equal(out, p) {
					t.Fatalf("%v %q", err, out)
				}
			})
		}
	}
}

func TestDecodeZstdTwoFrames(t *testing.T) {
	wire := append(zstdEnc(t, []byte("frame one ")),
		zstdEnc(t, []byte("frame two"))...)
	out, err := DecodeBody("zstd", wire, testCap)
	if err != nil || string(out) != "frame one frame two" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestDecodeStackedCodings(t *testing.T) {
	wire := gz(t, []byte("x"))
	for _, enc := range []string{
		"gzip,br", "gzip, identity", "identity,gzip", " br , zstd",
	} {
		out, err := DecodeBody(enc, wire, testCap)
		wantUndecodable(t, out, err)
	}
}

// RFC 1952 section 2.3.1.2: a decoder must fail on set reserved FLG
// bits, in every member.
func TestDecodeGzipReservedFlags(t *testing.T) {
	one, two := gz(t, []byte("one ")), gz(t, []byte("two"))
	both := append(append([]byte(nil), one...), two...)
	out, err := DecodeBody("gzip", both, testCap)
	if err != nil || string(out) != "one two" {
		t.Fatalf("%v %q", err, out)
	}
	for _, bit := range []byte{0x20, 0x40, 0x80} {
		for i, flg := range []int{3, len(one) + 3} {
			t.Run(fmt.Sprintf("%#x/member%d", bit, i+1), func(t *testing.T) {
				m := append([]byte(nil), both...)
				m[flg] |= bit
				out, err := DecodeBody("gzip", m, testCap)
				wantUndecodable(t, out, err)
			})
		}
	}
}

// A zlib stream with FDICT set needs a preset dictionary the client
// does not have (RFC 1950 section 2.2). DICTID 1 is the Adler-32 of an
// empty dictionary, which zlib.NewReader's nil dictionary matches. Not
// zlib: tried as raw deflate, which these bytes are not.
func TestDecodeZlibPresetDictionary(t *testing.T) {
	// 78 bb: FLEVEL 2, FDICT, FCHECK; DICTID 1; an empty final block;
	// Adler-32 of nothing
	wire := []byte("\x78\xbb\x00\x00\x00\x01\x03\x00\x00\x00\x00\x01")
	out, err := DecodeBody("deflate", wire, testCap)
	wantUndecodable(t, out, err)
}

// Content-codings are case-insensitive ASCII tokens: "GZIP" is gzip,
// "gzİp" (U+0130, which Unicode lowercases to "i") is not.
func TestDecodeTokenASCIICase(t *testing.T) {
	wire := gz(t, []byte("body"))
	out, err := DecodeBody("GZip", wire, testCap)
	if err != nil || string(out) != "body" {
		t.Fatalf("%v %q", err, out)
	}
	for _, enc := range []string{"gzİp", "GZİP"} {
		out, err := DecodeBody(enc, wire, testCap)
		wantUndecodable(t, out, err)
	}
}

// A body whose valid output passes the cap is OverCap, also when the
// decoder reports the trailing byte in the same read, like the Rust SDK.
func TestDecodeOverCapBeforeError(t *testing.T) {
	p := []byte("body")
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			wire := append(append([]byte(nil), c.wire...), 'X')
			_, err := DecodeBody(c.enc, wire, int64(len(p)-1))
			if e, ok := err.(*DecodeError); !ok || !e.OverCap {
				t.Fatalf("want OverCap, got %v", err)
			}
		})
	}
}

// math.MaxInt64 as "no limit": the cap+1 read limit must not wrap.
func TestDecodeNoLimitCap(t *testing.T) {
	p := page()
	for _, c := range codings(t, p) {
		out, err := DecodeBody(c.enc, c.wire, math.MaxInt64)
		if err != nil || !bytes.Equal(out, p) {
			t.Fatalf("%s: %v, %d bytes", c.what, err, len(out))
		}
	}
}

// zstdWindow is a zstd frame (RFC 8878 section 3.1.1) of p in one raw
// block, with Window_Descriptor wd: window log 10 + wd>>3, plus wd&7
// eighths.
func zstdWindow(wd byte, p []byte) []byte {
	bh := uint32(len(p))<<3 | 1 // last block, raw
	v := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, wd, byte(bh), byte(bh >> 8), byte(bh >> 16)}
	return append(v, p...)
}

// zstdSingleSegment is a single-segment zstd frame of n bytes of 'z'
// in RLE blocks: its window is the content size.
func zstdSingleSegment(n int) []byte {
	v := []byte{0x28, 0xb5, 0x2f, 0xfd, 0xa0} // 4-byte FCS
	v = binary.LittleEndian.AppendUint32(v, uint32(n))
	for left := n; left > 0; {
		k := min(left, 128<<10)
		left -= k
		bh := uint32(k)<<3 | 1<<1 // RLE
		if left == 0 {
			bh |= 1
		}
		v = append(v, byte(bh), byte(bh>>8), byte(bh>>16), 'z')
	}
	return v
}

// RFC 9659 section 3: zstd content coding encoders don't send windows
// over 8 MB, so a larger one is refused before its window is allocated.
func TestDecodeZstdWindowOver8MiB(t *testing.T) {
	p := []byte("zstd window body")
	out, err := DecodeBody("zstd", zstdWindow(0x68, p), testCap)
	if err != nil || !bytes.Equal(out, p) {
		t.Fatalf("8 MiB: %v %q", err, out)
	}
	for _, wd := range []byte{0x69, 0x70, 0x90} { // 9, 16, 256 MiB
		out, err := DecodeBody("zstd", zstdWindow(wd, p), testCap)
		wantUndecodable(t, out, err)
	}
	n := 8 << 20
	out, err = DecodeBody("zstd", zstdSingleSegment(n), int64(2*n))
	if err != nil || !bytes.Equal(out, bytes.Repeat([]byte("z"), n)) {
		t.Fatalf("single segment, 8 MiB: %v, %d bytes", err, len(out))
	}
	out, err = DecodeBody("zstd", zstdSingleSegment(n+1), int64(2*n))
	wantUndecodable(t, out, err)
}

// ---- decoded prefix of an over-cap body ----

func wantPrefix(t *testing.T, out []byte, truncated bool, err error,
	want []byte, wantTruncated bool) {
	t.Helper()
	if err != nil {
		t.Fatalf("want %d bytes, got %v", len(want), err)
	}
	if !bytes.Equal(out, want) || truncated != wantTruncated {
		t.Fatalf("want %d bytes truncated=%v, got %d bytes truncated=%v",
			len(want), wantTruncated, len(out), truncated)
	}
}

func wantPrefixUndecodable(t *testing.T, out []byte, truncated bool,
	err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("want undecodable DecodeError, got ok %d bytes, "+
			"truncated=%v", len(out), truncated)
	}
	undecodable(t, err)
}

func TestDecodePrefixAroundCap(t *testing.T) {
	p := page()
	n := int64(len(p))
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			for _, tc := range []struct {
				cap       int64
				want      []byte
				truncated bool
			}{
				{n - 1, p[:n-1], true},
				{n, p, false},
				{n + 1, p, false},
				{100, p[:100], true},
				{0, []byte{}, true},
			} {
				out, tr, err := DecodePrefix(c.enc, c.wire, tc.cap)
				if err != nil || !bytes.Equal(out, tc.want) ||
					tr != tc.truncated {
					t.Fatalf("cap %d: want %d bytes truncated=%v, "+
						"got %d bytes truncated=%v, %v", tc.cap,
						len(tc.want), tc.truncated, len(out), tr, err)
				}
			}
		})
	}
}

// A long brotli body cut at caps well inside the decoded stream.
func TestDecodePrefixBrotliManyBuffers(t *testing.T) {
	p := bytes.Repeat(page(), 50)
	wire := brEnc(t, p)
	for _, cap := range []int{16384 + 1000, 100000, len(p) - 1} {
		out, tr, err := DecodePrefix("br", wire, int64(cap))
		wantPrefix(t, out, tr, err, p[:cap], true)
	}
	out, tr, err := DecodePrefix("br", wire, int64(len(p)))
	wantPrefix(t, out, tr, err, p, false)
}

// The zlib reading's cap must not turn into a raw-deflate retry.
func TestDecodePrefixZlibOverCap(t *testing.T) {
	p := bytes.Repeat([]byte("P"), testCap*4)
	out, tr, err := DecodePrefix("deflate", zlibEnc(t, p), testCap)
	wantPrefix(t, out, tr, err, p[:testCap], true)
}

// Decoding stops at the cap: trailing bytes after the stream are not
// read, as DecodeBody reports OverCap for them.
func TestDecodePrefixIgnoresBytesPastCap(t *testing.T) {
	p := []byte("body")
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			wire := append(append([]byte(nil), c.wire...), 'X')
			out, tr, err := DecodePrefix(c.enc, wire, int64(len(p)-1))
			wantPrefix(t, out, tr, err, p[:len(p)-1], true)
		})
	}
}

func TestDecodePrefixUndecodable(t *testing.T) {
	p := page()
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			wire := append(append([]byte(nil), c.wire...), 'X')
			out, tr, err := DecodePrefix(c.enc, wire, 1<<20)
			wantPrefixUndecodable(t, out, tr, err)
			for _, n := range []int{1, len(c.wire) / 2, len(c.wire) - 1} {
				out, tr, err := DecodePrefix(c.enc, c.wire[:n], 1<<20)
				wantPrefixUndecodable(t, out, tr, err)
			}
		})
	}
	wire := gz(t, p)
	for _, enc := range []string{"br2", "compress", "gzip, gzip", "gzip,br"} {
		out, tr, err := DecodePrefix(enc, wire, testCap)
		wantPrefixUndecodable(t, out, tr, err)
	}
	out, tr, err := DecodePrefix("gzip", []byte("not-gzip"), testCap)
	wantPrefixUndecodable(t, out, tr, err)
}

func TestDecodePrefixEmptyCodedBody(t *testing.T) {
	for _, enc := range []string{"gzip", "x-gzip", "deflate", "br", "zstd"} {
		for _, cap := range []int64{0, testCap} {
			t.Run(fmt.Sprintf("%s/cap%d", enc, cap), func(t *testing.T) {
				out, tr, err := DecodePrefix(enc, nil, cap)
				wantPrefix(t, out, tr, err, []byte{}, false)
			})
		}
	}
	out, tr, err := DecodePrefix("br2", nil, testCap)
	wantPrefixUndecodable(t, out, tr, err)
}

// The cap bounds decoding only, as in DecodeBody.
func TestDecodePrefixPlainBody(t *testing.T) {
	p := page()
	for _, enc := range []string{"", "identity"} {
		out, tr, err := DecodePrefix(enc, p, 100)
		wantPrefix(t, out, tr, err, p, false)
	}
}

// A cap below 0 is cap 0: the stream is checked up to its first decoded
// byte. DecodeBody keeps reporting OverCap for it.
func TestDecodePrefixNegativeCap(t *testing.T) {
	p := page()
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			for _, cap := range []int64{-1, math.MinInt64} {
				out, tr, err := DecodePrefix(c.enc, c.wire, cap)
				wantPrefix(t, out, tr, err, []byte{}, true)
				r := &Request{
					Header: map[string][]string{
						"content-encoding": {c.enc}},
					Body: c.wire,
				}
				out, tr, err = r.DecodedPrefix(cap)
				wantPrefix(t, out, tr, err, []byte{}, true)
			}
		})
	}
	for _, c := range codings(t, nil) {
		out, tr, err := DecodePrefix(c.enc, c.wire, -1)
		wantPrefix(t, out, tr, err, []byte{}, false)
	}
	for _, enc := range []string{"gzip", "deflate", "br", "zstd"} {
		out, tr, err := DecodePrefix(enc, []byte("not a coded body"), -1)
		wantPrefixUndecodable(t, out, tr, err)
	}
	_, err := DecodeBody("gzip", gz(t, p), -1)
	if e, ok := err.(*DecodeError); !ok || !e.OverCap || e.Cap != -1 {
		t.Fatalf("DecodeBody cap -1: want OverCap, got %v", err)
	}
}

func TestDecodePrefixNoLimitCap(t *testing.T) {
	p := page()
	for _, c := range codings(t, p) {
		t.Run(c.what, func(t *testing.T) {
			out, tr, err := DecodePrefix(c.enc, c.wire, math.MaxInt64)
			wantPrefix(t, out, tr, err, p, false)
		})
	}
}

func TestRequestDecodedPrefix(t *testing.T) {
	p := page()
	r := &Request{Body: p}
	out, tr, err := r.DecodedPrefix(100)
	wantPrefix(t, out, tr, err, p, false)

	r.Header = map[string][]string{"content-encoding": {"gzip"}}
	r.Body = gz(t, p)
	out, tr, err = r.DecodedPrefix(100)
	wantPrefix(t, out, tr, err, p[:100], true)
	out, tr, err = r.DecodedPrefix(int64(len(p)))
	wantPrefix(t, out, tr, err, p, false)

	r.Header = map[string][]string{"content-encoding": {"gzip", "gzip"}}
	out, tr, err = r.DecodedPrefix(testCap)
	wantPrefixUndecodable(t, out, tr, err)
}

// These tests run guardDecode, decodePrefix's guard, around stand-in
// decoders: no real decoder panics on demand.
func TestGuardDecodePanic(t *testing.T) {
	// the nil case expects the default *runtime.PanicNilError, also
	// when the suite runs under GODEBUG=panicnil=1
	t.Setenv("GODEBUG", "panicnil=0")
	// fmt's %v walks this slice until the stack overflows, a fatal
	// error: the message must not format it
	loop := []any{nil}
	loop[0] = loop
	var nilValue any
	for _, tc := range []struct {
		v   any
		why string // after "decoder panic: "
	}{
		{"boom", "boom"},
		{fmt.Errorf("index out of range"), "index out of range"},
		{loop, "value of type []interface {}"},
		// a *runtime.PanicNilError by default; its text varies by
		// Go release
		{nilValue, ""},
	} {
		out, tr, err := guardDecode(func() ([]byte, bool, error) {
			panic(tc.v)
		})
		undecodable(t, err)
		if out != nil || tr {
			t.Fatalf("%s: want no body, got %q truncated %v", tc.why, out, tr)
		}
		want := "xngin: undecodable body: decoder panic: " + tc.why
		if got := err.Error(); got != want && (tc.why != "" ||
			!strings.Contains(got, "panic called with nil argument")) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// panicNilCompat sets GODEBUG=panicnil=1 for the test, under which a
// panic(nil) recovers as nil, and checks that the mode is in effect.
func panicNilCompat(t *testing.T) {
	t.Helper()
	t.Setenv("GODEBUG", "panicnil=1")
	var nilValue any
	recovered := func() (v any) {
		defer func() { v = recover() }()
		panic(nilValue)
	}()
	if recovered != nil {
		t.Fatalf("GODEBUG=panicnil=1 not in effect: recovered %T", recovered)
	}
}

// Under GODEBUG=panicnil=1 a panic(nil) recovers as nil: the guard
// still sees a decode that did not return.
func TestGuardDecodeNilPanicCompat(t *testing.T) {
	panicNilCompat(t)
	var nilValue any
	out, tr, err := guardDecode(func() ([]byte, bool, error) {
		panic(nilValue)
	})
	undecodable(t, err)
	if out != nil || tr ||
		err.Error() != "xngin: undecodable body: decoder panic" {
		t.Fatalf("got %q %v %v", out, tr, err)
	}
}

func TestGuardDecodeNoPanic(t *testing.T) {
	out, tr, err := guardDecode(func() ([]byte, bool, error) {
		return []byte("ok"), true, nil
	})
	if err != nil || string(out) != "ok" || !tr {
		t.Fatalf("got %q %v %v", out, tr, err)
	}
	want := errors.New("bad")
	if _, _, err := guardDecode(func() ([]byte, bool, error) {
		return nil, false, want
	}); err != want {
		t.Fatalf("got %v, want the decoder's own error", err)
	}
}
