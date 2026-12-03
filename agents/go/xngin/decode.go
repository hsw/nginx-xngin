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
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// DecodeError reports why a wire body can't be inspected. OverCap is
// true when the decoded plaintext exceeded the caller's cap; otherwise
// Why carries the undecodable reason.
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
	out, err := io.ReadAll(io.LimitReader(r, cap+1))
	if err != nil {
		return nil, &DecodeError{Why: err.Error()}
	}
	if int64(len(out)) > cap {
		return nil, &DecodeError{OverCap: true, Cap: cap}
	}
	return out, nil
}

// DecodeBody decodes wire per a single Content-Encoding token, bounding
// the decoded output at cap bytes. An empty token or "identity" passes
// the bytes through unchanged. Anything that doesn't decode exactly —
// unknown token, stacked values, corrupt, truncated, or trailing bytes
// — is a *DecodeError.
//
// A gzip body is a series of members: every member is decoded, like the
// client's decoder. "deflate" accepts the zlib wrapper first and falls
// back to raw deflate.
func DecodeBody(enc string, wire []byte, cap int64) ([]byte, error) {
	enc = strings.TrimSpace(enc)
	if strings.Contains(enc, ",") {
		return nil, &DecodeError{Why: "stacked content-encoding"}
	}
	src := bytes.NewReader(wire)
	switch strings.ToLower(enc) {
	case "gzip", "x-gzip":
		// Multistream is the default: all members decoded, trailing
		// garbage errors.
		r, err := gzip.NewReader(src)
		if err != nil {
			return nil, &DecodeError{Why: err.Error()}
		}
		return readCapped(r, cap)
	case "deflate":
		r, err := zlib.NewReader(src)
		if err != nil {
			// raw deflate (RFC 1951); the header probe consumed src
			return readCapped(
				flate.NewReader(bytes.NewReader(wire)), cap)
		}
		return readCapped(r, cap)
	case "br":
		return readCapped(brotli.NewReader(src), cap)
	case "zstd":
		r, err := zstd.NewReader(src)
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
