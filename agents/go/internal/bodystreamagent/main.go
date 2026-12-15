// bodystreamagent is a test helper for test/cases/test_sdk_body_stream.py,
// not an example: it answers a blocking stream with an allow whose
// replacement body goes out as BODY frames (Verdict.BodyStream).
//
//   - an http-request stream whose uri starts with /q/stream gets a
//     ReqBody of 200 KiB, /q/flag the flag with no ReqBody;
//   - an http-response stream whose uri starts with /r/stream gets a
//     ResBody of 200 KiB, /r/flag the flag with no ResBody;
//   - everything else is allowed as is.
//
// Byte i of the replacement is (i*7 + seed) % 251, seed 1 on a request
// and 2 on a response, so the test can rebuild it and a reordered or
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

func (agent) Handle(_ context.Context, r *xngin.Request) (*xngin.Verdict, error) {
	v := xngin.Allow()
	uri := r.Get("uri")
	switch {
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
