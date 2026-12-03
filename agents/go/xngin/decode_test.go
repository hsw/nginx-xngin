package xngin

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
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
