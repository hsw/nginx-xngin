// bodystreamagent is a test helper for test/cases/test_sdk_body_stream.py,
// not an example: it answers a blocking stream with an allow whose
// replacement body goes out as BODY frames (Verdict.BodyStream), or
// with a deny whose page is too large for one VERDICT frame, so the
// SDK streams it as BODY frames too.
//
//   - an http-request stream whose uri starts with /q/stream gets a
//     ReqBody of 200 KiB, /q/flag the flag with no ReqBody, /q/deny a
//     Deny(403) with a 200 KiB text/html Body;
//   - an http-response stream whose uri starts with /r/stream gets a
//     ResBody of 200 KiB, /r/flag the flag with no ResBody, /r/deny a
//     Deny(403) with a 200 KiB text/html Body;
//   - everything else is allowed as is.
//
// Byte i of the replacement or page is (i*7 + seed) % 251, seed 1 on a
// request, 2 on a response, 3 on a request deny page and 4 on a
// response deny page, so the test can rebuild it and a reordered or
// lost frame shows.
//
// Flags:
//
//	-listen unix:/tmp/xngin-bs.sock   (or tcp:host:port)
package main

import (
	"context"
	"flag"
	"log"
	"strings"

	"github.com/xngin/xngin-go/xngin"
)

func fill(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*7 + seed) % 251)
	}
	return b
}

// size is the replacement body size, N in the test.
const size = 200 * 1024

type agent struct{}

// page is a deny whose Body is too large for one VERDICT frame: the
// SDK streams it as the deny page.
func page(seed int) *xngin.Verdict {
	v := xngin.Deny(403, "page")
	v.Body, v.ContentType = fill(size, seed), "text/html"
	return v
}

func (agent) Handle(_ context.Context, r *xngin.Request) (*xngin.Verdict, error) {
	v := xngin.Allow()
	uri := r.Get("uri")
	switch {
	case r.Msg == "http-request" && strings.HasPrefix(uri, "/q/deny"):
		return page(3), nil
	case r.Msg == "http-response" && strings.HasPrefix(uri, "/r/deny"):
		return page(4), nil
	case r.Msg == "http-request" && strings.HasPrefix(uri, "/q/stream"):
		v.BodyStream, v.ReqBody = true, fill(size, 1)
	case r.Msg == "http-request" && strings.HasPrefix(uri, "/q/flag"):
		v.BodyStream = true
	case r.Msg == "http-response" && strings.HasPrefix(uri, "/r/stream"):
		v.BodyStream, v.ResBody = true, fill(size, 2)
	case r.Msg == "http-response" && strings.HasPrefix(uri, "/r/flag"):
		v.BodyStream = true
	}
	return v, nil
}

func main() {
	listen := flag.String("listen", "unix:/tmp/xngin-bs.sock",
		"unix:/path or tcp:host:port")
	flag.Parse()

	srv := &xngin.Server{
		Handler: agent{},
		AgentID: "body-stream-test/1.0",
		Logger:  log.Default(),
	}
	log.Printf("body-stream test agent listening on %s", *listen)
	log.Fatal(srv.ListenAndServe(*listen))
}
