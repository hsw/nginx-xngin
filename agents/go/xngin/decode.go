// Body decoding (XNAP v2, SPEC §4.2, §4.5).
//
// BODY frames carry bodies undecoded: http-response ones the
// response's wire bytes as xngin captures them (a later nginx filter
// can still change what the client receives, SPEC §4.5) and
// http-request ones (xngin_body_inspect) the client's body with the
// transfer framing removed but its Content-Encoding still applied
// (SPEC §4.1, §4.2). When Content-Encoding applies the agent decodes
// itself and owns the policies that come with it: bounded decoded
// size (decompression bombs) and an undecodable verdict for anything
// that doesn't decode exactly.

package xngin

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// DecodeError reports why a wire body can't be inspected. OverCap is
// true when the decoded plaintext exceeded the caller's cap; otherwise
// Why carries the undecodable reason. A body whose valid output passes
// the cap is OverCap; a corrupt body past the cap may be either.
type DecodeError struct {
	Why     string
	OverCap bool
	Cap     int64
}

func (e *DecodeError) Error() string {
	if e.OverCap {
		return fmt.Sprintf("xngin: decoded body over cap (%d bytes)", e.Cap)
	}
	return "xngin: undecodable body: " + e.Why
}

// readCapped returns the first cap bytes r yields, truncated when it
// yields more.
func readCapped(r io.Reader, cap int64) ([]byte, bool, error) {
	limit := cap
	if limit < math.MaxInt64 { // cap+1 would wrap
		limit++
	}
	out, err := io.ReadAll(io.LimitReader(r, limit))
	// past the cap is truncated even if the same read also failed;
	// DecodeBody may pass a negative cap
	if int64(len(out)) > cap {
		return out[:max(cap, 0)], true, nil
	}
	if err != nil {
		return nil, false, &DecodeError{Why: err.Error()}
	}
	return out, false, nil
}

// whole returns out decoded from src: bytes past the end of the
// compressed stream make it undecodable. A truncated decoding stopped
// before the stream's end: nothing to check.
func whole(out []byte, truncated bool, src *bytes.Reader) ([]byte, bool,
	error) {
	if !truncated && src.Len() != 0 {
		return nil, false, &DecodeError{
			Why: "trailing bytes after the compressed stream"}
	}
	return out, truncated, nil
}

// inflate decodes a "deflate" body: zlib first, raw deflate (RFC 1951)
// when the zlib reading is undecodable. flate reads a bytes.Reader one
// byte at a time, so src.Len() is what follows the stream.
func inflate(wire []byte, cap int64) ([]byte, bool, error) {
	src := bytes.NewReader(wire)
	// FDICT: a preset dictionary the client doesn't have; zlib.NewReader
	// takes one with DICTID 1 (an empty dictionary). Not zlib: try raw.
	fdict := len(wire) > 1 && wire[1]&0x20 != 0
	if !fdict {
		if r, err := zlib.NewReader(src); err == nil {
			out, truncated, err := readCapped(r, cap)
			r.Close()
			if err == nil {
				return whole(out, truncated, src)
			}
		}
	}
	// not a zlib stream: raw deflate
	src.Reset(wire)
	fr := flate.NewReader(src)
	defer fr.Close()
	out, truncated, err := readCapped(fr, cap)
	if err != nil {
		return nil, false, err
	}
	return whole(out, truncated, src)
}

// gzipMembers reads the members of a gzip body one after another.
// gzip.Reader ignores the reserved FLG bits, which RFC 1952 makes an
// error: check them at the start of every member. gzip reads a
// bytes.Reader one byte at a time, so src is at the next member when
// one ends.
type gzipMembers struct {
	wire []byte
	src  *bytes.Reader
	zr   gzip.Reader
	in   bool
}

func (m *gzipMembers) Read(p []byte) (int, error) {
	for {
		if m.in {
			n, err := m.zr.Read(p)
			if err != io.EOF {
				return n, err
			}
			if n > 0 { // the member's io.EOF stays: 0, io.EOF next
				return n, nil
			}
			if m.src.Len() == 0 {
				return 0, io.EOF
			}
		}
		if h := m.wire[len(m.wire)-m.src.Len():]; len(h) > 3 && h[3]&0xe0 != 0 {
			return 0, errors.New("gzip: reserved header flags set")
		}
		if err := m.zr.Reset(m.src); err != nil {
			return 0, err
		}
		m.zr.Multistream(false)
		m.in = true
	}
}

// asciiLower folds A-Z only: a content-coding is an ASCII token, and
// strings.ToLower would turn "gzİp" into "gzip".
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// DecodeBody decodes wire per a single Content-Encoding token, bounding
// the decoded output at cap bytes: past the cap is a *DecodeError with
// OverCap set. An empty token or "identity" passes the bytes through
// unchanged. Anything that doesn't decode exactly — unknown token,
// stacked values, corrupt, truncated, or trailing bytes — is a
// *DecodeError. An empty wire with a supported coding decodes to an
// empty body (HEAD, 204, 304).
//
// A gzip body is a series of members: every member is decoded, like the
// client's decoder. A gzip FNAME or FCOMMENT field of 512 bytes or
// more is undecodable (a compress/gzip limit). "deflate" accepts the
// zlib wrapper first and falls back to raw deflate; a zlib header with
// FDICT is not zlib (no preset dictionaries). A zstd frame needing a
// window over 8 MB is undecodable (RFC 9659).
//
// A panic inside a decoder is recovered and returned as an undecodable
// *DecodeError (Why "decoder panic: ..."); this covers only the calling
// goroutine. DecodePrefix, Request.DecodedBody and Request.DecodedPrefix
// do the same.
func DecodeBody(enc string, wire []byte, cap int64) ([]byte, error) {
	out, truncated, err := decodePrefix(enc, wire, cap)
	return wholeBody(out, truncated, err, cap)
}

// wholeBody is DecodeBody's view of a prefix: past the cap is OverCap.
func wholeBody(out []byte, truncated bool, err error, cap int64) ([]byte,
	error) {
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, &DecodeError{OverCap: true, Cap: cap}
	}
	return out, nil
}

// DecodePrefix is DecodeBody for a body that may decode past cap: the
// first cap decoded bytes and truncated set instead of an OverCap
// error, which it never returns. Decoding stops at the cap, so
// corruption or trailing bytes after that point may go unseen; only
// corruption detected before the cap is a *DecodeError, as in
// DecodeBody. A body of at most cap decoded bytes, an empty one, and an
// "identity" or empty-token one (passed through whole, whatever its
// size) come back with truncated false. A cap below 0 is taken as 0.
func DecodePrefix(enc string, wire []byte, cap int64) (body []byte,
	truncated bool, err error) {
	return decodePrefix(enc, wire, max(cap, 0))
}

// decodePrefix is DecodePrefix without the cap clamp: DecodeBody keeps
// reporting a negative cap as OverCap.
func decodePrefix(enc string, wire []byte, cap int64) ([]byte, bool,
	error) {
	return guardDecode(func() ([]byte, bool, error) {
		return decodeWire(enc, wire, cap)
	})
}

// guardDecode runs decode and turns a decode that did not return — a
// decoder panic — into an undecodable body: a crafted wire body that
// trips a decoder bug must fail its own decode, not the agent process.
// It goes by whether decode returned, not by recover's value alone:
// under GODEBUG=panicnil=1 a panic(nil) recovers as nil. It only sees
// panics raised in the decoding goroutine. The panic's stack is not
// kept: Why carries the panic value alone (panicText).
func guardDecode(decode func() ([]byte, bool, error)) (body []byte,
	truncated bool, err error) {
	finished := false
	defer func() {
		if finished {
			return
		}
		v := recover()
		why := "decoder panic"
		if v != nil {
			why += ": " + panicText(v)
		}
		body, truncated, err = nil, false, &DecodeError{Why: why}
	}()
	body, truncated, err = decode()
	finished = true
	return body, truncated, err
}

// decodeWire is decodePrefix's work, unguarded.
func decodeWire(enc string, wire []byte, cap int64) (body []byte,
	truncated bool, err error) {
	enc = strings.TrimSpace(enc)
	if strings.Contains(enc, ",") {
		return nil, false, &DecodeError{Why: "stacked content-encoding"}
	}
	src := bytes.NewReader(wire)
	token := asciiLower(enc)
	if len(wire) == 0 {
		switch token {
		case "gzip", "x-gzip", "deflate", "br", "zstd":
			// HEAD, 204, 304 and empty upstream bodies keep the header
			return []byte{}, false, nil
		}
	}
	switch token {
	case "gzip", "x-gzip":
		// all members decoded; trailing garbage is a bad next header
		return readCapped(&gzipMembers{wire: wire, src: src}, cap)
	case "deflate":
		return inflate(wire, cap)
	case "br":
		return readCapped(brotli.NewReader(src), cap)
	case "zstd":
		// RFC 9659: zstd content coding windows are at most 8 MB.
		// One in-memory body: decode it in this goroutine. Concurrency
		// 1 starts no decoder goroutines, so a zstd panic reaches
		// guardDecode instead of killing the process.
		r, err := zstd.NewReader(src, zstd.WithDecoderMaxWindow(8<<20),
			zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, false, &DecodeError{Why: err.Error()}
		}
		defer r.Close()
		return readCapped(r.IOReadCloser(), cap)
	case "identity", "":
		return append([]byte(nil), wire...), false, nil
	default:
		return nil, false, &DecodeError{
			Why: "unsupported content-encoding: " + enc}
	}
}

// DecodedBody decodes r.Body per the content-encoding header in
// r.Header (SPEC §4.1, §4.5). cap bounds the size a decompression
// may reach — a wire body under xngin_body_max or xngin_res_body_max
// may still inflate far past it. Without the header, or with an empty
// or identity value, nothing is decoded and r.Body comes back whole,
// whatever its size.
//
// Otherwise exactly one header value carrying one token is decodable;
// anything else is a *DecodeError.
func (r *Request) DecodedBody(cap int64) ([]byte, error) {
	out, truncated, err := r.decodedPrefix(cap)
	return wholeBody(out, truncated, err, cap)
}

// DecodedPrefix is DecodedBody as DecodePrefix: the first cap decoded
// bytes and truncated set for a body that decodes past cap. A cap below
// 0 is taken as 0.
func (r *Request) DecodedPrefix(cap int64) (body []byte, truncated bool,
	err error) {
	return r.decodedPrefix(max(cap, 0))
}

// decodedPrefix is DecodedPrefix without the cap clamp, for DecodedBody.
func (r *Request) decodedPrefix(cap int64) (body []byte, truncated bool,
	err error) {
	vals := r.Header["content-encoding"]
	switch len(vals) {
	case 0:
		return append([]byte(nil), r.Body...), false, nil
	case 1:
		return decodePrefix(vals[0], r.Body, cap)
	default:
		return nil, false, &DecodeError{Why: "duplicated content-encoding"}
	}
}
