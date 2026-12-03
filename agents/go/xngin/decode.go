// Response body decoding (XNAP v2, SPEC §4.5).
//
// http-response BODY frames carry the response's wire bytes — the same
// bytes the client receives. When Content-Encoding applies the agent
// decodes itself and owns the policies the engine used to enforce:
// bounded decoded size (decompression bombs) and an undecodable
// verdict for anything that doesn't decode exactly.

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

func readCapped(r io.Reader, cap int64) ([]byte, error) {
	limit := cap
	if limit < math.MaxInt64 { // cap+1 would wrap
		limit++
	}
	out, err := io.ReadAll(io.LimitReader(r, limit))
	// past the cap is OverCap even if the same read also failed
	if int64(len(out)) > cap {
		return nil, &DecodeError{OverCap: true, Cap: cap}
	}
	if err != nil {
		return nil, &DecodeError{Why: err.Error()}
	}
	return out, nil
}

// whole returns out decoded from src: bytes past the end of the
// compressed stream make it undecodable.
func whole(out []byte, src *bytes.Reader) ([]byte, error) {
	if src.Len() != 0 {
		return nil, &DecodeError{
			Why: "trailing bytes after the compressed stream"}
	}
	return out, nil
}

// inflate decodes a "deflate" body: zlib first, raw deflate (RFC 1951)
// when the zlib reading is undecodable. flate reads a bytes.Reader one
// byte at a time, so src.Len() is what follows the stream.
func inflate(wire []byte, cap int64) ([]byte, error) {
	src := bytes.NewReader(wire)
	// FDICT: a preset dictionary the client doesn't have; zlib.NewReader
	// takes one with DICTID 1 (an empty dictionary). Not zlib: try raw.
	fdict := len(wire) > 1 && wire[1]&0x20 != 0
	if !fdict {
		if r, err := zlib.NewReader(src); err == nil {
			out, err := readCapped(r, cap)
			r.Close()
			if err == nil {
				return whole(out, src)
			}
			if e, ok := err.(*DecodeError); ok && e.OverCap {
				return nil, err
			}
		}
	}
	// not a zlib stream: raw deflate
	src.Reset(wire)
	fr := flate.NewReader(src)
	defer fr.Close()
	out, err := readCapped(fr, cap)
	if err != nil {
		return nil, err
	}
	return whole(out, src)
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
// the decoded output at cap bytes. An empty token or "identity" passes
// the bytes through unchanged. Anything that doesn't decode exactly —
// unknown token, stacked values, corrupt, truncated, or trailing bytes
// — is a *DecodeError. An empty wire with a supported coding decodes
// to an empty body (HEAD, 204, 304).
//
// A gzip body is a series of members: every member is decoded, like the
// client's decoder. A gzip FNAME or FCOMMENT field of 512 bytes or
// more is undecodable (a compress/gzip limit). "deflate" accepts the
// zlib wrapper first and falls back to raw deflate; a zlib header with
// FDICT is not zlib (no preset dictionaries). A zstd frame needing a
// window over 8 MB is undecodable (RFC 9659).
func DecodeBody(enc string, wire []byte, cap int64) ([]byte, error) {
	enc = strings.TrimSpace(enc)
	if strings.Contains(enc, ",") {
		return nil, &DecodeError{Why: "stacked content-encoding"}
	}
	src := bytes.NewReader(wire)
	token := asciiLower(enc)
	if len(wire) == 0 {
		switch token {
		case "gzip", "x-gzip", "deflate", "br", "zstd":
			// HEAD, 204, 304 and empty upstream bodies keep the header
			return []byte{}, nil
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
		// One in-memory body: decode it in this goroutine.
		r, err := zstd.NewReader(src, zstd.WithDecoderMaxWindow(8<<20),
			zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, &DecodeError{Why: err.Error()}
		}
		defer r.Close()
		return readCapped(r.IOReadCloser(), cap)
	case "identity", "":
		return append([]byte(nil), wire...), nil
	default:
		return nil, &DecodeError{Why: "unsupported content-encoding: " + enc}
	}
}

// DecodedBody decodes r.Body per the response's content-encoding
// header (SPEC §4.5). cap bounds the decoded size — a wire body under
// xngin_res_body_max may still inflate far past it.
//
// Exactly one header value carrying one token is decodable; anything
// else is a *DecodeError.
func (r *Request) DecodedBody(cap int64) ([]byte, error) {
	vals := r.Header["content-encoding"]
	switch len(vals) {
	case 0:
		return append([]byte(nil), r.Body...), nil
	case 1:
		return DecodeBody(vals[0], r.Body, cap)
	default:
		return nil, &DecodeError{Why: "duplicated content-encoding"}
	}
}
