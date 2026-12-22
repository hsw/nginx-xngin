// abortagent is a test helper for test/cases/test_sdk_abort.py, not an
// example. A request whose uri holds /slow keeps its handler until ctx is
// cancelled; everything else is allowed at once. It logs a line for each
// conn it accepts, each slow handler it starts and each it sees cancelled.
//
// Flags:
//
//	-listen unix:/tmp/xngin-abort.sock
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"strings"

	"github.com/xngin/xngin-go/xngin"
)

func handle(ctx context.Context, r *xngin.Request) (*xngin.Verdict, error) {
	if !strings.Contains(r.Get("uri"), "/slow") {
		return xngin.Allow(), nil
	}
	log.Print("slow started")
	<-ctx.Done()
	log.Print("slow cancelled")
	return nil, ctx.Err()
}

type loggedListener struct{ net.Listener }

func (l loggedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		log.Print("conn accepted")
	}
	return c, err
}

func main() {
	listen := flag.String("listen", "unix:/tmp/xngin-abort.sock",
		"unix:/path")
	flag.Parse()

	l, err := net.Listen("unix", strings.TrimPrefix(*listen, "unix:"))
	if err != nil {
		log.Fatal(err)
	}
	srv := &xngin.Server{
		Handler: xngin.HandlerFunc(handle),
		AgentID: "abort-test/1.0",
		Logger:  log.Default(),
	}
	log.Fatal(srv.Serve(loggedListener{l}))
}
