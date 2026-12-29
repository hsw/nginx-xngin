package xngin

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func notifyPayload(msg string, kvs ...Pair) []byte {
	var p []byte
	p = appendVarint(p, uint64(len(msg)))
	p = append(p, msg...)
	return append(p, KVPairs(kvs...)...)
}

func msgNotify(sid uint64, msg string, flags uint32, kvs ...Pair) *Frame {
	return &Frame{Type: FrameNotify, Flags: flags, SID: sid,
		Payload: notifyPayload(msg, kvs...)}
}

// readThrough reads frames until one of type typ arrives; it returns
// every frame seen (the caller inspects ordering, e.g. "no VERDICT
// preceded this PONG").
func readThrough(t *testing.T, a net.Conn, typ byte) []Frame {
	t.Helper()
	a.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf []byte
	tmp := make([]byte, 4096)
	var out []Frame
	for {
		n, err := a.Read(tmp)
		if err != nil {
			t.Fatalf("no frame type %x: %v (saw %d)", typ, err, len(out))
		}
		buf = append(buf, tmp[:n]...)
		frames, rest, err := ParseFrames(buf)
		if err != nil {
			t.Fatal(err)
		}
		buf = rest
		for _, f := range frames {
			out = append(out, f)
			if f.Type == typ {
				return out
			}
		}
	}
}

type earlyHandler struct{}

func (earlyHandler) Handle(_ context.Context, _ *Request) (*Verdict, error) {
	return &Verdict{Action: "deny", Status: 500, Reason: "should not run"}, nil
}

func (earlyHandler) EarlyVerdict(_ context.Context, r *Request) (*Verdict, error) {
	if len(r.Body) != 0 {
		return Deny(500, "body visible in early callback"), nil
	}
	return &Verdict{Action: "allow", Reason: "early"}, nil
}

func TestEarlyVerdictBeforeBody(t *testing.T) {
	srv := &Server{Handler: earlyHandler{}}
	a, b := net.Pipe()
	defer a.Close()
	go srv.serveConn(b)
	handshake(t, a)

	go a.Write((&Frame{Type: FrameNotify, Flags: FlagNotifyHasBody,
		SID: 1,
		Payload: notifyPayload("http-request",
			Pair{"method", "GET"}, Pair{"uri", "/"})}).Marshal())

	f := readThrough(t, a, FrameVerdict)[0]
	pairs, err := ParseKV(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := PairsGet(pairs, "action"); got != "allow" {
		t.Fatalf("early verdict action = %v", got)
	}
	if got, _ := PairsGet(pairs, "reason"); got != "early" {
		t.Fatalf("early verdict reason = %v", got)
	}

	// BODY arriving after the verdict is ignored; the conn must keep
	// serving — a PONG proves the read loop got past the dead frames.
	go func() {
		a.Write((&Frame{Type: FrameBody, Flags: FlagBodyLast,
			SID: 1, Payload: []byte("late body")}).Marshal())
		a.Write((&Frame{Type: FramePing, Payload: []byte("x")}).Marshal())
	}()
	for _, f := range readThrough(t, a, FramePong) {
		if f.Type == FrameVerdict {
			t.Fatal("second verdict for an already-decided stream")
		}
	}
}

type bodyHandler struct {
	got chan []byte
}

func (h bodyHandler) Handle(_ context.Context, r *Request) (*Verdict, error) {
	h.got <- append([]byte(nil), r.Body...)
	return Allow(), nil
}

func BenchmarkRoundTrip(b *testing.B) {
	srv := &Server{Handler: HandlerFunc(
		func(_ context.Context, _ *Request) (*Verdict, error) {
			return Allow(), nil
		})}
	a, c := net.Pipe()
	defer a.Close()
	go srv.serveConn(c)

	notify := (&Frame{Type: FrameNotify, SID: 1,
		Payload: notifyPayload("http-request",
			Pair{"method", "GET"}, Pair{"uri", "/"},
			Pair{"scheme", "http"}, Pair{"host", "x"},
			Pair{"http-version", "1.1"},
			Pair{"src-ip", net.ParseIP("192.0.2.1").To4()},
			Pair{"src-port", uint32(12345)},
			Pair{"headers", KVMap(map[string]Value{
				"user-agent":   "bench/1",
				"accept":       "*/*",
				"x-request-id": "r1",
			})})}).Marshal()

	go a.Write((&Frame{Type: FrameEngineHello,
		Payload: KVPairs(Pair{"version", uint32(Version)})}).Marshal())
	readThroughB(b, a, FrameAgentHello)

	b.ReportAllocs()
	b.ResetTimer()
	var buf []byte
	tmp := make([]byte, 8192)
	for i := 0; i < b.N; i++ {
		if _, err := a.Write(notify); err != nil {
			b.Fatal(err)
		}
		for {
			n, err := a.Read(tmp)
			if err != nil {
				b.Fatal(err)
			}
			buf = append(buf, tmp[:n]...)
			frames, rest, _ := ParseFrames(buf)
			buf = rest
			done := false
			for _, f := range frames {
				if f.Type == FrameVerdict {
					done = true
				}
			}
			if done {
				break
			}
		}
	}
}

func readThroughB(b *testing.B, a net.Conn, typ byte) {
	b.Helper()
	a.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := a.Read(tmp)
		if err != nil {
			b.Fatalf("no frame type %x: %v", typ, err)
		}
		buf = append(buf, tmp[:n]...)
		frames, rest, err := ParseFrames(buf)
		if err != nil {
			b.Fatal(err)
		}
		buf = rest
		for _, f := range frames {
			if f.Type == typ {
				a.SetReadDeadline(time.Time{})
				return
			}
		}
	}
}

func TestNoEarlyHandlerWaitsForLast(t *testing.T) {
	h := bodyHandler{got: make(chan []byte, 1)}
	srv := &Server{Handler: h}
	a, b := net.Pipe()
	defer a.Close()
	go srv.serveConn(b)
	handshake(t, a)

	// NOTIFY + PING: the conn answers the PONG before any BODY, so a
	// verdict must not precede it.
	go func() {
		a.Write((&Frame{Type: FrameNotify, Flags: FlagNotifyHasBody,
			SID: 1,
			Payload: notifyPayload("http-request",
				Pair{"method", "POST"})}).Marshal())
		a.Write((&Frame{Type: FramePing, Payload: []byte("x")}).Marshal())
	}()
	for _, f := range readThrough(t, a, FramePong) {
		if f.Type == FrameVerdict {
			t.Fatal("verdict emitted before body LAST without EarlyHandler")
		}
	}

	go func() {
		a.Write((&Frame{Type: FrameBody, SID: 1,
			Payload: []byte("hello ")}).Marshal())
		a.Write((&Frame{Type: FrameBody, Flags: FlagBodyLast,
			SID: 1, Payload: []byte("world")}).Marshal())
	}()

	select {
	case body := <-h.got:
		if string(body) != "hello world" {
			t.Fatalf("body = %q", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler never ran at LAST")
	}
	readThrough(t, a, FrameVerdict)
}

// drainConn pushes every decoded frame to ch until the conn errors.
func drainConn(a net.Conn, ch chan<- Frame) {
	drainConnMax(a, ch, DefaultMaxFrame)
}

// drainConnMax is drainConn reading frames of up to maxFrame bytes.
func drainConnMax(a net.Conn, ch chan<- Frame, maxFrame uint32) {
	defer close(ch)
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := a.Read(tmp)
		if err != nil {
			return
		}
		buf = append(buf, tmp[:n]...)
		frames, rest, err := ParseFramesMax(buf, maxFrame)
		if err != nil {
			return
		}
		buf = rest
		for _, f := range frames {
			ch <- f
		}
	}
}

func awaitFrame(t *testing.T, ch <-chan Frame, typ byte) Frame {
	t.Helper()
	fs := framesUntil(t, ch, typ)
	return fs[len(fs)-1]
}

// Closing the conn must end serveConn while streams are still open — one
// waiting for its body LAST, one in a handler blocked on its ctx — and
// cancel the handler's ctx on the way out.
func TestConnCloseEndsOpenStreams(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	srv := &Server{Handler: HandlerFunc(
		func(ctx context.Context, _ *Request) (*Verdict, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return Allow(), nil
		})}
	a, b := net.Pipe()
	served := make(chan struct{})
	go func() {
		srv.serveConn(b)
		close(served)
	}()
	handshake(t, a)

	go func() {
		a.Write((&Frame{Type: FrameNotify, Flags: FlagNotifyHasBody,
			SID: 1,
			Payload: notifyPayload("http-request",
				Pair{"method", "POST"})}).Marshal())
		a.Write((&Frame{Type: FrameNotify, SID: 3,
			Payload: notifyPayload("http-request",
				Pair{"method", "GET"})}).Marshal())
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never started")
	}
	a.Close()

	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("serveConn did not return after the conn closed")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("handler ctx not cancelled when the conn closed")
	}
}

// PushControl must deliver a private frame buffer to every conn —
// enqueue returns its buffer to marshalPool after the write, so sharing
// one pooled slice across conns would double-Put and alias memory.
func TestPushControlBroadcast(t *testing.T) {
	srv := &Server{Handler: HandlerFunc(
		func(_ context.Context, _ *Request) (*Verdict, error) {
			return Allow(), nil
		})}
	a1, b1 := net.Pipe()
	a2, b2 := net.Pipe()
	defer a1.Close()
	defer a2.Close()
	go srv.serveConn(b1)
	go srv.serveConn(b2)
	handshake(t, a1)
	handshake(t, a2)

	// net.Pipe writes block until read; drain both conns concurrently so
	// PushControl's inline writes can complete.
	ch1 := make(chan Frame, 64)
	ch2 := make(chan Frame, 64)
	go drainConn(a1, ch1)
	go drainConn(a2, ch2)

	if err := srv.PushControl(ControlOp{Op: "ban-ip", IP: "203.0.113.7",
		TTL: 60}); err != nil {
		t.Fatal(err)
	}

	for i, ch := range []<-chan Frame{ch1, ch2} {
		f := awaitFrame(t, ch, FrameControl)
		if f.SID != 2 {
			t.Fatalf("conn %d: control sid = %d, want 2", i, f.SID)
		}
		pairs, err := ParseKV(f.Payload)
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		if got, _ := PairsGet(pairs, "op"); got != "ban-ip" {
			t.Fatalf("conn %d: op = %v", i, got)
		}
		if got, _ := PairsGet(pairs, "ip"); got != "203.0.113.7" {
			t.Fatalf("conn %d: ip = %v", i, got)
		}
	}

	// a verdict after the broadcast must not see recycled CONTROL bytes
	go a1.Write((&Frame{Type: FrameNotify, SID: 1,
		Payload: notifyPayload("http-request",
			Pair{"method", "GET"}, Pair{"uri", "/"})}).Marshal())
	v := awaitFrame(t, ch1, FrameVerdict)
	pairs, err := ParseKV(v.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := PairsGet(pairs, "action"); got != "allow" {
		t.Fatalf("post-broadcast verdict action = %v", got)
	}
}

// TestAgentHelloMaxStreams: AGENT_HELLO advertises Server.MaxStreams,
// DefaultMaxStreams (the engine's default) when unset — the engine
// uses the smaller of the two, so a lower default would cap every
// conn's open taps.
func TestAgentHelloMaxStreams(t *testing.T) {
	if DefaultMaxStreams != 4096 {
		t.Fatalf("DefaultMaxStreams = %d", DefaultMaxStreams)
	}
	for _, tc := range []struct {
		set  uint32
		want uint64
	}{{0, DefaultMaxStreams}, {77, 77}} {
		srv := &Server{Handler: earlyHandler{}, MaxStreams: tc.set}
		a, b := net.Pipe()
		go srv.serveConn(b)
		go a.Write((&Frame{Type: FrameEngineHello,
			Payload: KVPairs(Pair{"version", uint32(Version)})}).Marshal())
		fs := readThrough(t, a, FrameAgentHello)
		pairs, err := ParseKV(fs[len(fs)-1].Payload)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := PairsGet(pairs, "max-streams")
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Fatalf("MaxStreams %d: AGENT_HELLO max-streams = %v, want %d",
				tc.set, got, tc.want)
		}
		a.Close()
	}
}

type ctxHandler struct{ ctxs chan context.Context }

func (h ctxHandler) Handle(ctx context.Context, _ *Request) (*Verdict, error) {
	h.ctxs <- ctx
	return Allow(), nil
}

// A stream's context ends with the stream, not with the conn: each one
// is a child of the conn's context, and a child that is never cancelled
// stays registered with its parent, so a long-lived conn would keep one
// per stream it ever carried.
func TestStreamContextCancelledAfterVerdict(t *testing.T) {
	h := ctxHandler{ctxs: make(chan context.Context, 1)}
	srv := &Server{Handler: h}
	a, b := net.Pipe()
	defer a.Close()
	go srv.serveConn(b)
	handshake(t, a)

	go a.Write((&Frame{Type: FrameNotify, SID: 1,
		Payload: notifyPayload("http-request",
			Pair{"method", "GET"})}).Marshal())
	readThrough(t, a, FrameVerdict)

	ctx := <-h.ctxs
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stream context still live after its verdict, conn open")
	}
}

// tapCall is what a buffered Handle saw for one response tap.
type tapCall struct {
	msg   string
	async bool
	full  bool
	body  string
	trunc bool
}

// tapRecorder records every Handle call and answers allow.
type tapRecorder struct {
	calls chan tapCall
}

func (h tapRecorder) Handle(_ context.Context, r *Request) (*Verdict, error) {
	h.calls <- tapCall{msg: r.Msg, async: r.Async, full: r.FullBody,
		body: string(r.Body), trunc: r.BodyTruncated}
	return Allow(), nil
}

// tapConn starts a server conn, completes the handshake and hands every
// later frame to a channel, so the server never blocks on an unread
// write (net.Pipe is unbuffered).
func tapConn(t *testing.T, srv *Server) (net.Conn, <-chan Frame, <-chan struct{}) {
	t.Helper()
	a, b := net.Pipe()
	served := make(chan struct{})
	go func() {
		srv.serveConn(b)
		close(served)
	}()
	handshake(t, a)
	a.SetReadDeadline(time.Time{})
	ch := make(chan Frame, 64)
	go drainConn(a, ch)
	t.Cleanup(func() { a.Close() })
	return a, ch, served
}

func send(t *testing.T, a net.Conn, f *Frame) {
	t.Helper()
	if _, err := a.Write(f.Marshal()); err != nil {
		t.Fatalf("write frame type %x: %v", f.Type, err)
	}
}

// tapNotify opens a response tap whose id field is its sid.
func tapNotify(sid uint64, hasBody bool) *Frame {
	flags := uint32(FlagNotifyAsync)
	if hasBody {
		flags |= FlagNotifyHasBody
	}
	return msgNotify(sid, "http-response", flags,
		Pair{"status", uint32(200)}, Pair{"id", fmt.Sprint(sid)})
}

// framesUntil collects frames from ch up to and including the first of
// type typ.
func framesUntil(t *testing.T, ch <-chan Frame, typ byte) []Frame {
	t.Helper()
	var out []Frame
	for {
		select {
		case f, ok := <-ch:
			if !ok {
				t.Fatalf("conn closed waiting for frame type %x", typ)
			}
			out = append(out, f)
			if f.Type == typ {
				return out
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for frame type %x", typ)
		}
	}
}

func awaitTapCall(t *testing.T, calls <-chan tapCall) tapCall {
	t.Helper()
	select {
	case c := <-calls:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("handler never ran")
	}
	return tapCall{}
}

// An ASYNC http-response NOTIFY is a tap (SPEC 4.5.1): nothing is
// answered while the copy runs, since a verdict before LAST would stop
// it. The buffered handler runs once at LAST. The allow it returns is
// written after LAST, where the engine ignores it.
func TestAsyncResponseTapCallsBufferedHandlerAtLast(t *testing.T) {
	h := tapRecorder{calls: make(chan tapCall, 4)}
	a, ch, _ := tapConn(t, &Server{Handler: h})

	send(t, a, tapNotify(1, true))
	send(t, a, &Frame{Type: FrameBody, SID: 1, Payload: []byte("hello ")})
	send(t, a, &Frame{Type: FramePing, Payload: []byte("x")})
	for _, f := range framesUntil(t, ch, FramePong) {
		if f.Type == FrameVerdict {
			t.Fatal("verdict before LAST on a response tap")
		}
	}

	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("world")})
	c := awaitTapCall(t, h.calls)
	want := tapCall{msg: "http-response", async: true, body: "hello world"}
	if c != want {
		t.Fatalf("handler saw %+v, want %+v", c, want)
	}

	v := awaitFrame(t, ch, FrameVerdict)
	if v.SID != 1 {
		t.Fatalf("verdict sid = %d, want 1", v.SID)
	}
	pairs, err := ParseKV(v.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := PairsGet(pairs, "action"); got != "allow" {
		t.Fatalf("verdict action = %v", got)
	}

	send(t, a, &Frame{Type: FramePing, Payload: []byte("y")})
	for _, f := range framesUntil(t, ch, FramePong) {
		if f.Type == FrameVerdict {
			t.Fatal("second verdict for the tap")
		}
	}
	select {
	case c := <-h.calls:
		t.Fatalf("second handler call: %+v", c)
	default:
	}
}

// LAST|TRUNCATED ends a tap with a prefix of the body: the handler
// gets it with BodyTruncated set.
func TestAsyncResponseTapLastTruncated(t *testing.T) {
	h := tapRecorder{calls: make(chan tapCall, 4)}
	a, ch, _ := tapConn(t, &Server{Handler: h})

	send(t, a, tapNotify(1, true))
	send(t, a, &Frame{Type: FrameBody, SID: 1, Payload: []byte("pre")})
	send(t, a, &Frame{Type: FrameBody,
		Flags: FlagBodyLast | FlagBodyTruncated, SID: 1,
		Payload: []byte("fix")})

	c := awaitTapCall(t, h.calls)
	want := tapCall{msg: "http-response", async: true, body: "prefix",
		trunc: true}
	if c != want {
		t.Fatalf("handler saw %+v, want %+v", c, want)
	}
	awaitFrame(t, ch, FrameVerdict)
}

// A NOTIFY flagged FULL_BODY (a Range window nginx cut, tapped from
// byte 0) reaches the handler with FullBody set; without the flag it
// is unset.
func TestAsyncResponseTapFullBody(t *testing.T) {
	for _, full := range []bool{true, false} {
		h := tapRecorder{calls: make(chan tapCall, 4)}
		a, ch, _ := tapConn(t, &Server{Handler: h})
		n := tapNotify(1, true)
		if full {
			n.Flags |= FlagNotifyFullBody
		}
		send(t, a, n)
		send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
			Payload: []byte("whole")})
		c := awaitTapCall(t, h.calls)
		want := tapCall{msg: "http-response", async: true, full: full,
			body: "whole"}
		if c != want {
			t.Fatalf("full=%v: handler saw %+v, want %+v", full, c, want)
		}
		awaitFrame(t, ch, FrameVerdict)
	}
}

// ABORT ends a tap before its copy did: the handler is never called
// and no verdict is written, even when a stray BODY LAST follows.
func TestAsyncResponseTapAbort(t *testing.T) {
	h := tapRecorder{calls: make(chan tapCall, 4)}
	a, ch, _ := tapConn(t, &Server{Handler: h})

	send(t, a, tapNotify(1, true))
	send(t, a, &Frame{Type: FrameBody, SID: 1, Payload: []byte("part")})
	send(t, a, &Frame{Type: FrameAbort, SID: 1})
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("late")})
	send(t, a, &Frame{Type: FramePing, Payload: []byte("x")})
	for _, f := range framesUntil(t, ch, FramePong) {
		if f.Type == FrameVerdict {
			t.Fatalf("verdict for an aborted tap (sid %d)", f.SID)
		}
	}

	// a later request on the conn is answered, and it is the only
	// verdict: the aborted tap's goroutine wrote nothing.
	send(t, a, &Frame{Type: FrameNotify, SID: 3,
		Payload: notifyPayload("http-request", Pair{"method", "GET"})})
	if v := awaitFrame(t, ch, FrameVerdict); v.SID != 3 {
		t.Fatalf("verdict sid = %d, want 3", v.SID)
	}
	c := awaitTapCall(t, h.calls)
	if c.msg != "http-request" {
		t.Fatalf("handler ran for the aborted tap: %+v", c)
	}
	select {
	case c := <-h.calls:
		t.Fatalf("extra handler call: %+v", c)
	default:
	}
}

// The Go server advertises MaxStreams but gates no request on it: every
// stream gets its own goroutine. So taps parked in Handle, as many as
// MaxStreams, cannot delay a request NOTIFY's verdict.
func TestParkedTapsDoNotDelayRequestVerdict(t *testing.T) {
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv := &Server{MaxStreams: 2, Handler: HandlerFunc(
		func(_ context.Context, r *Request) (*Verdict, error) {
			if r.Msg == "http-response" {
				entered <- struct{}{}
				<-release
			}
			return Allow(), nil
		})}
	a, ch, _ := tapConn(t, srv)

	send(t, a, tapNotify(1, true))
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("body")})
	send(t, a, tapNotify(3, false))
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d of 2 taps reached Handle", i)
		}
	}

	send(t, a, &Frame{Type: FrameNotify, SID: 5,
		Payload: notifyPayload("http-request", Pair{"method", "GET"})})
	if v := awaitFrame(t, ch, FrameVerdict); v.SID != 5 {
		t.Fatalf("verdict sid = %d, want 5 (a parked tap answered?)",
			v.SID)
	}
}

// A conn that drops while a tap still waits for LAST must end: the tap
// is dropped (taps are not replayed) and serveConn returns.
func TestConnCloseEndsOpenTap(t *testing.T) {
	h := tapRecorder{calls: make(chan tapCall, 4)}
	a, ch, served := tapConn(t, &Server{Handler: h})

	send(t, a, tapNotify(1, true))
	send(t, a, &Frame{Type: FrameBody, SID: 1, Payload: []byte("part")})
	send(t, a, &Frame{Type: FramePing, Payload: []byte("x")})
	framesUntil(t, ch, FramePong)
	a.Close()

	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("serveConn did not return after the conn closed")
	}
	select {
	case c := <-h.calls:
		t.Fatalf("handler ran for a dropped tap: %+v", c)
	default:
	}
}

// tapEarly answers every response tap early (an allow with its own
// reason) and records any Handle call.
type tapEarly struct {
	handled chan string
}

func (h tapEarly) Handle(_ context.Context, r *Request) (*Verdict, error) {
	h.handled <- r.Msg
	return Allow(), nil
}

func (tapEarly) EarlyVerdict(_ context.Context, r *Request) (*Verdict, error) {
	if r.Msg != "http-response" || !r.Async {
		return nil, nil
	}
	return &Verdict{Action: "allow", Reason: "tap stop"}, nil
}

// EarlyVerdict fires for a response tap with a body: its verdict goes
// out before LAST (it stops the engine's copy), later BODY frames are
// ignored, and Handle never runs for the tap.
func TestEarlyVerdictStopsAResponseTap(t *testing.T) {
	h := tapEarly{handled: make(chan string, 4)}
	a, ch, _ := tapConn(t, &Server{Handler: h})

	send(t, a, tapNotify(1, true))
	v := awaitFrame(t, ch, FrameVerdict)
	if v.SID != 1 {
		t.Fatalf("verdict sid = %d, want 1", v.SID)
	}
	pairs, err := ParseKV(v.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := PairsGet(pairs, "reason"); got != "tap stop" {
		t.Fatalf("verdict reason = %v, want the early one", got)
	}

	send(t, a, &Frame{Type: FrameBody, SID: 1, Payload: []byte("queued")})
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("late")})
	send(t, a, &Frame{Type: FramePing, Payload: []byte("x")})
	for _, f := range framesUntil(t, ch, FramePong) {
		if f.Type == FrameVerdict {
			t.Fatalf("second verdict (sid %d)", f.SID)
		}
	}

	// a later request is answered by Handle: the only Handle call
	send(t, a, &Frame{Type: FrameNotify, SID: 3,
		Payload: notifyPayload("http-request", Pair{"method", "GET"})})
	if v := awaitFrame(t, ch, FrameVerdict); v.SID != 3 {
		t.Fatalf("verdict sid = %d, want 3", v.SID)
	}
	select {
	case msg := <-h.handled:
		if msg != "http-request" {
			t.Fatalf("Handle ran for the tap (%s)", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle never ran for the request")
	}
	select {
	case msg := <-h.handled:
		t.Fatalf("extra Handle call (%s)", msg)
	default:
	}
}

// deepKVL encodes a KVL value levels deep, innermost holding one STR,
// by hand: the SDK's encoder would refuse past MaxKVLDepth.
func deepKVL(levels int) []byte {
	v := []byte{VTStr, 1, 'v'}
	for i := 0; i < levels; i++ {
		kv := append([]byte{1, 'k'}, v...)
		v = append(appendVarint([]byte{VTKVL}, uint64(len(kv))), kv...)
	}
	return v
}

// deepNotify is an http-request NOTIFY with id=<id> and then a "vars"
// KVL levels deep.
func deepNotify(sid uint64, flags uint32, id string, levels int) *Frame {
	p := notifyPayload("http-request", Pair{"id", id})
	p = appendVarint(p, uint64(len("vars")))
	p = append(p, "vars"...)
	p = append(p, deepKVL(levels)...)
	return &Frame{Type: FrameNotify, Flags: flags, SID: sid, Payload: p}
}

// idRecorder records each callback with the request's id; EarlyVerdict
// panics for the id panicID, when set.
type idRecorder struct {
	ids     chan string
	panicID string
}

func (h idRecorder) Handle(_ context.Context, r *Request) (*Verdict, error) {
	h.ids <- "handle:" + r.Fields["id"].(string)
	return Allow(), nil
}

func (h idRecorder) EarlyVerdict(_ context.Context, r *Request) (*Verdict,
	error) {
	id := r.Fields["id"].(string)
	h.ids <- "early:" + id
	if h.panicID != "" && id == h.panicID {
		panic("early boom")
	}
	return nil, nil
}

// A NOTIFY nested past the cap is malformed: it starts no stream and
// reaches no callback, even with its body sent; the conn stays up for
// the next NOTIFY, at the cap.
func TestTooDeepNotifyRejected(t *testing.T) {
	h := idRecorder{ids: make(chan string, 8)}
	a, ch, _ := tapConn(t, &Server{Handler: h})

	send(t, a, deepNotify(1, FlagNotifyHasBody, "deep", MaxKVLDepth+1))
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("x")})
	send(t, a, deepNotify(3, FlagNotifyHasBody, "ok", MaxKVLDepth))
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 3,
		Payload: []byte("x")})

	for _, f := range framesUntil(t, ch, FrameVerdict) {
		if f.Type == FrameVerdict && f.SID != 3 {
			t.Fatalf("verdict for sid %d", f.SID)
		}
	}
	time.Sleep(100 * time.Millisecond)
	close(h.ids)
	var got []string
	for id := range h.ids {
		got = append(got, id)
	}
	if len(got) != 2 || got[0] != "early:ok" || got[1] != "handle:ok" {
		t.Fatalf("callbacks: %v", got)
	}
	select {
	case f := <-ch:
		t.Fatalf("frame type %x sid %d after the verdict", f.Type, f.SID)
	default:
	}
}

// peer-down / peer-up carry their upstream and server as STR fields and
// the ttl as a UINT32 (the engine drops a ttl of any other type); a
// ControlOp without them sends neither field.
func TestPushControlPeerOps(t *testing.T) {
	srv := &Server{Handler: HandlerFunc(
		func(_ context.Context, _ *Request) (*Verdict, error) {
			return Allow(), nil
		})}
	a, b := net.Pipe()
	defer a.Close()
	go srv.serveConn(b)
	handshake(t, a)
	ch := make(chan Frame, 64)
	go drainConn(a, ch)

	for _, op := range []ControlOp{
		{Op: "peer-down", Upstream: "pool", Server: "app1:8080", TTL: 45},
		{Op: "peer-up", Upstream: "pool", Server: "app1:8080"},
	} {
		if err := srv.PushControl(op); err != nil {
			t.Fatal(err)
		}
		f := awaitFrame(t, ch, FrameControl)
		pairs, err := ParseKV(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := PairsGet(pairs, "op"); got != op.Op {
			t.Fatalf("op = %v, want %s", got, op.Op)
		}
		if got, _ := PairsGet(pairs, "upstream"); got != "pool" {
			t.Fatalf("%s: upstream = %v", op.Op, got)
		}
		if got, _ := PairsGet(pairs, "server"); got != "app1:8080" {
			t.Fatalf("%s: server = %v", op.Op, got)
		}
		got, ok := PairsGet(pairs, "ttl")
		if op.TTL == 0 {
			if ok {
				t.Fatalf("%s: ttl sent as %v, want none", op.Op, got)
			}
			continue
		}
		// ParseKV widens every UINT to uint64
		if v, isU := got.(uint64); !ok || !isU || v != uint64(op.TTL) {
			t.Fatalf("%s: ttl = %#v (%T), want UINT %d",
				op.Op, got, got, op.TTL)
		}
	}
}

// PushControl must refuse args nested past the cap before anything is
// sent: every engine would reject the frame and close its conn.
func TestPushControlTooDeep(t *testing.T) {
	srv := &Server{Handler: HandlerFunc(
		func(_ context.Context, _ *Request) (*Verdict, error) {
			return Allow(), nil
		})}
	_, ch1, _ := tapConn(t, srv)
	_, ch2, _ := tapConn(t, srv)

	err := srv.PushControl(ControlOp{Op: "x",
		Args: map[string]Value{"deep": nestedKVL(MaxKVLDepth + 1)}})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("PushControl 33 levels: err=%v", err)
	}
	if err := srv.PushControl(ControlOp{Op: "y",
		Args: map[string]Value{"deep": nestedKVL(MaxKVLDepth)}}); err != nil {
		t.Fatal(err)
	}
	for i, ch := range []<-chan Frame{ch1, ch2} {
		// the first CONTROL on each conn is the one at the cap
		f := awaitFrame(t, ch, FrameControl)
		pairs, err := ParseKV(f.Payload)
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		if got, _ := PairsGet(pairs, "op"); got != "y" {
			t.Fatalf("conn %d: first CONTROL op = %v", i, got)
		}
	}
}

// verdictOf decodes a VERDICT frame's action, status and reason.
func verdictOf(t *testing.T, f Frame) (action string, status int64,
	reason string) {
	t.Helper()
	pairs := verdictPairs(t, f)
	a, _ := PairsGet(pairs, "action")
	st, _ := PairsGet(pairs, "status")
	r, _ := PairsGet(pairs, "reason")
	action, _ = a.(string)
	status, _ = st.(int64) // int32 on the wire, decoded as int64
	reason, _ = r.(string)
	return action, status, reason
}

// isAgentError reports whether f is the agent's answer to a failed
// callback, agentError(): Deny(500, "agent error").
func isAgentError(t *testing.T, f Frame) bool {
	t.Helper()
	v := agentError()
	action, status, reason := verdictOf(t, f)
	return action == v.Action && status == int64(v.Status) &&
		reason == v.Reason
}

// The answer to a failed callback is part of the documented contract.
func TestAgentErrorVerdict(t *testing.T) {
	v := agentError()
	if v.Action != "deny" || v.Status != 500 || v.Reason != "agent error" {
		t.Fatalf("agentError() = %+v, want Deny(500, \"agent error\")", v)
	}
}

// verdicts collects the VERDICT frames read from ch until want of them
// arrived, keyed by sid; a second verdict for a sid fails the test.
func verdicts(t *testing.T, ch <-chan Frame, want int) map[uint64]Frame {
	t.Helper()
	got := map[uint64]Frame{}
	for len(got) < want {
		f := awaitFrame(t, ch, FrameVerdict)
		if _, dup := got[f.SID]; dup {
			t.Fatalf("second verdict for sid %d", f.SID)
		}
		got[f.SID] = f
	}
	return got
}

func idNotify(sid uint64, flags uint32, id string) *Frame {
	return msgNotify(sid, "http-request", flags, Pair{"id", id})
}

// A Handle that panics fails only its own stream: the agent answers it
// deny 500 (never ABORT, which the engine would retry and then send to
// its fail policy), logs the panic, and the next stream on the same
// conn still gets its verdict. (A panic the SDK did not recover would
// kill the test binary.) Only the first panic's stack is logged; a
// second panic soon after gets the one-line message alone.
func TestHandlerPanicFailsOnlyItsStream(t *testing.T) {
	logs := &lockedBuf{}
	srv := &Server{
		Logger: log.New(logs, "", 0),
		Handler: failingCallbacks{id: "boom",
			handle: func() { panic("handler boom") }},
	}
	a, ch, _ := tapConn(t, srv)

	send(t, a, idNotify(1, 0, "boom"))
	send(t, a, idNotify(3, 0, "ok"))

	got := verdicts(t, ch, 2)
	if !isAgentError(t, got[1]) {
		a, st, r := verdictOf(t, got[1])
		t.Fatalf("panicking stream: action=%v status=%v reason=%v",
			a, st, r)
	}
	if action, _, _ := verdictOf(t, got[3]); action != "allow" {
		t.Fatalf("second stream: action=%v", action)
	}

	// the conn is still up for later streams
	send(t, a, idNotify(5, 0, "boom"))
	send(t, a, idNotify(7, 0, "ok"))
	got = verdicts(t, ch, 2)
	if !isAgentError(t, got[5]) {
		t.Fatal("second panicking stream: not deny 500 agent error")
	}
	if action, _, _ := verdictOf(t, got[7]); action != "allow" {
		t.Fatalf("stream 7: action=%v", action)
	}

	// each log line follows its verdict: wait for both
	logged := func(out string) bool {
		return strings.Contains(out, "xngin: sid 1: panic: handler boom") &&
			strings.Contains(out, "xngin: sid 5: panic: handler boom")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !logged(logs.String()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	out := logs.String()
	if !logged(out) {
		t.Fatalf("panics not logged:\n%s", out)
	}
	// one stack, and the panic's own: it holds the panicking handler
	if n := strings.Count(out, "[running]:"); n != 1 ||
		!strings.Contains(out, "TestHandlerPanicFailsOnlyItsStream.func") {
		t.Fatalf("%d stacks logged, want 1 of the panic:\n%s", n, out)
	}
}

// recursiveStringer formats itself with %v: fmt recurses until the
// stack overflows, a fatal error no recover stops.
type recursiveStringer struct{ depth int }

func (v recursiveStringer) String() string {
	return fmt.Sprintf("%v", recursiveStringer{v.depth + 1})
}

// panickyError is an error whose Error method panics.
type panickyError struct{}

func (panickyError) Error() string { panic("Error boom") }

// nilPanicError is an error whose Error method panics with nil.
type nilPanicError struct{}

func (nilPanicError) Error() string {
	var v any
	panic(v)
}

// The log line of a recovered panic never formats the panic value with
// %v: a value fmt would recurse on (a String method that formats its
// own type, a self-referential slice) is logged by its type, or the
// agent would crash on the log line. Strings and errors keep their
// text, cut to panicTextMax bytes, with line breaks escaped so that one
// panic is one log line. An Error method that panics leaves the error's
// type, also with a nil panic under GODEBUG=panicnil=1, where recover
// returns nil.
func TestPanicLogNeverFormatsValue(t *testing.T) {
	for _, compat := range []bool{false, true} {
		t.Run(fmt.Sprint("panicnil=", compat), func(t *testing.T) {
			if compat {
				panicNilCompat(t)
			}
			testPanicLogNeverFormatsValue(t)
		})
	}
}

func testPanicLogNeverFormatsValue(t *testing.T) {
	loop := []any{nil}
	loop[0] = loop
	long := strings.Repeat("x", 3*panicTextMax)
	values := map[string]any{
		"stringer":  recursiveStringer{},
		"loop":      loop,
		"error":     errors.New("bad input"),
		"errpanic":  panickyError{},
		"errnil":    nilPanicError{},
		"long":      long,
		"multiline": "line one\r\nline two\n",
		"errlines":  errors.New("bad\ninput"),
	}
	logs := &lockedBuf{}
	srv := &Server{Logger: log.New(logs, "", 0), Handler: HandlerFunc(
		func(_ context.Context, r *Request) (*Verdict, error) {
			panic(values[r.Get("id")])
		})}
	a, ch, _ := tapConn(t, srv)
	sids := map[string]uint64{}
	sid := uint64(1)
	for id := range values {
		sids[id] = sid
		send(t, a, idNotify(sid, 0, id))
		sid += 2
	}
	for _, f := range verdicts(t, ch, len(values)) {
		if !isAgentError(t, f) {
			t.Fatalf("sid %d: not agentError()", f.SID)
		}
	}
	want := map[string]string{
		"stringer":  "panic: value of type xngin.recursiveStringer\n",
		"loop":      "panic: value of type []interface {}\n",
		"error":     "panic: bad input\n",
		"errpanic":  "panic: xngin.panickyError (Error panicked)\n",
		"errnil":    "panic: xngin.nilPanicError (Error panicked)\n",
		"long":      "panic: " + long[:panicTextMax] + "...\n",
		"multiline": `panic: line one\r\nline two\n` + "\n",
		"errlines":  `panic: bad\ninput` + "\n",
	}
	lines := func(out string) bool {
		for id, w := range want {
			if !strings.Contains(out,
				fmt.Sprintf("xngin: sid %d: %s", sids[id], w)) {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(2 * time.Second)
	for !lines(logs.String()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if out := logs.String(); !lines(out) {
		t.Fatalf("log lines missing, want %q in:\n%s", want, out)
	}
}

// blockingError is an error whose Error method counts its calls and
// blocks until release is closed.
type blockingError struct {
	calls   *atomic.Int64
	release chan struct{}
}

func (e blockingError) Error() string {
	e.calls.Add(1)
	<-e.release
	return "blocked"
}

// goroutineID returns the calling goroutine's number, as stacks print it.
func goroutineID() string {
	buf := make([]byte, 64)
	buf = buf[:runtime.Stack(buf, false)]
	return strings.Fields(string(buf))[1]
}

// goroutineAlive reports whether goroutine id still exists.
func goroutineAlive(id string) bool {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Contains("\n"+string(buf[:n]),
				"\ngoroutine "+id+" [")
		}
		buf = make([]byte, 2*len(buf))
	}
}

func awaitGoroutineEnd(t *testing.T, id string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for goroutineAlive(id) {
		if time.Now().After(deadline) {
			t.Fatalf("goroutine %s still runs", id)
		}
		time.Sleep(time.Millisecond)
	}
}

// Without a Logger the panic value is never formatted: its Error method
// (the caller's code, which may block) is not called for a line nobody
// logs, and the stream's goroutine ends once the deny is out.
func TestPanicNoLoggerNeverFormats(t *testing.T) {
	var calls atomic.Int64
	release := make(chan struct{})
	defer close(release)
	gid := make(chan string, 1)
	srv := &Server{Handler: HandlerFunc(
		func(context.Context, *Request) (*Verdict, error) {
			gid <- goroutineID()
			panic(blockingError{&calls, release})
		})}
	a, ch, _ := tapConn(t, srv)
	send(t, a, idNotify(1, 0, "boom"))
	if f := awaitFrame(t, ch, FrameVerdict); !isAgentError(t, f) {
		t.Fatal("not agentError()")
	}
	awaitGoroutineEnd(t, <-gid)
	if n := calls.Load(); n != 0 {
		t.Fatalf("Error called %d times without a Logger", n)
	}
}

// blockingWriter is a log sink whose Write blocks until release is
// closed; entered is closed when the first Write starts.
type blockingWriter struct {
	once             sync.Once
	entered, release chan struct{}
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

// A Logger that blocks holds back nothing of a panicking stream: the
// deny goes out first, the stream's context is cancelled, and the conn
// still tears down while the log write is stuck.
func TestPanicLogBlockedReleasesStream(t *testing.T) {
	w := &blockingWriter{entered: make(chan struct{}),
		release: make(chan struct{})}
	defer close(w.release)
	ctxs := make(chan context.Context, 1)
	srv := &Server{Logger: log.New(w, "", 0), Handler: HandlerFunc(
		func(ctx context.Context, _ *Request) (*Verdict, error) {
			ctxs <- ctx
			panic("boom")
		})}
	a, ch, served := tapConn(t, srv)
	send(t, a, idNotify(1, 0, "boom"))
	if f := awaitFrame(t, ch, FrameVerdict); !isAgentError(t, f) {
		t.Fatal("not agentError()")
	}
	ctx := <-ctxs
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("panic never logged")
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stream context not cancelled while the log write blocks")
	}
	a.Close()
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("serveConn did not return while the log write blocks")
	}
}

// panicConn is a conn that fails on demand. The Write numbered panicAt
// (from 1) panics, with nil when nilPanic is set, or calls
// runtime.Goexit when goexit is set, once hold (when set) is closed;
// entered, when set, gets a token as each Write starts. Close, when
// closeGate is set, sends a token on closing and waits for closeGate
// before it closes the conn. closePanic makes Close close the conn and
// then panic, closeEarly makes it panic without closing the conn;
// readPanic and addrPanic make Read and RemoteAddr panic, and addr,
// when set, is RemoteAddr's.
type panicConn struct {
	net.Conn
	writes     atomic.Int64
	panicAt    int64
	nilPanic   bool
	goexit     bool
	entered    chan struct{}
	hold       chan struct{}
	closing    chan struct{}
	closeGate  chan struct{}
	closePanic bool
	closeEarly bool
	readPanic  bool
	addrPanic  bool
	addr       net.Addr
	addrCalls  atomic.Int64
}

func (c *panicConn) Write(b []byte) (int, error) {
	n := c.writes.Add(1)
	if c.entered != nil {
		c.entered <- struct{}{}
	}
	if n == c.panicAt {
		if c.hold != nil {
			<-c.hold
		}
		if c.goexit {
			runtime.Goexit()
		}
		var v any = "write boom"
		if c.nilPanic {
			v = nil
		}
		panic(v)
	}
	return c.Conn.Write(b)
}

func (c *panicConn) Read(b []byte) (int, error) {
	if c.readPanic {
		panic("read boom")
	}
	return c.Conn.Read(b)
}

func (c *panicConn) Close() error {
	if c.closeGate != nil {
		c.closing <- struct{}{}
		<-c.closeGate
	}
	if c.closeEarly {
		panic("close boom")
	}
	err := c.Conn.Close()
	if c.closePanic {
		panic("close boom")
	}
	return err
}

func (c *panicConn) RemoteAddr() net.Addr {
	c.addrCalls.Add(1)
	if c.addrPanic {
		panic("addr boom")
	}
	if c.addr != nil {
		return c.addr
	}
	return c.Conn.RemoteAddr()
}

// A conn Write that panics — Serve takes any net.Listener, so the conn
// is the caller's — is a failed write: the agent closes that conn and
// serveConn returns, with no crash, both for a verdict and for the deny
// that answers a panicking handler. A frame queued behind the failed
// write never goes out: the write may have left part of a frame on the
// wire. A nil panic (GODEBUG=panicnil=1) and a runtime.Goexit fail the
// write too — a Goexit in the deny's write still releases the stream,
// or serveConn would wait for it forever. A Close that panics in turn
// is contained, and one that panics before closing the conn expires
// its deadline instead, so serveConn's Read still returns.
func TestConnWritePanicClosesConn(t *testing.T) {
	panicky := failingCallbacks{handle: func() { panic("boom") }}
	for _, tc := range []struct {
		name                       string
		h                          Handler
		queued, nilPanic, badClose bool
		goexit, closeEarly         bool
	}{
		{name: "verdict", h: failingCallbacks{}},
		{name: "panic deny", h: panicky},
		{name: "verdict, frame queued", h: failingCallbacks{}, queued: true},
		{name: "panic deny, frame queued", h: panicky, queued: true},
		{name: "verdict, nil panic", h: failingCallbacks{}, nilPanic: true},
		{name: "panic deny, nil panic", h: panicky, nilPanic: true},
		{name: "verdict, Goexit", h: failingCallbacks{}, goexit: true},
		{name: "panic deny, Goexit", h: panicky, goexit: true},
		{name: "verdict, frame queued, Goexit", h: failingCallbacks{},
			queued: true, goexit: true},
		{name: "verdict, Close panics", h: failingCallbacks{},
			badClose: true},
		{name: "verdict, Close panics before closing",
			h: failingCallbacks{}, closeEarly: true},
		{name: "panic deny, Goexit, Close panics before closing",
			h: panicky, goexit: true, closeEarly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.nilPanic {
				panicNilCompat(t)
			}
			a, b := net.Pipe()
			defer a.Close()
			// write 1 is AGENT_HELLO, write 2 the stream's verdict
			c := &panicConn{Conn: b, panicAt: 2, nilPanic: tc.nilPanic,
				goexit: tc.goexit, closePanic: tc.badClose,
				closeEarly: tc.closeEarly, entered: make(chan struct{}, 8)}
			if tc.queued {
				c.hold = make(chan struct{})
			}
			srv := &Server{Handler: tc.h}
			served := make(chan struct{})
			go func() {
				srv.serveConn(c)
				close(served)
			}()
			handshake(t, a)
			a.SetReadDeadline(time.Time{})
			ch := make(chan Frame, 8)
			go drainConn(a, ch)
			send(t, a, idNotify(1, 0, "x"))
			if tc.queued {
				<-c.entered // AGENT_HELLO
				<-c.entered // the verdict, held before it panics
				// the verdict holds the writer claim: this frame
				// is queued behind it
				if err := srv.PushControl(ControlOp{Op: "ban-ip",
					IP: "203.0.113.7"}); err != nil {
					t.Fatal(err)
				}
				close(c.hold)
			}
			if tc.closeEarly {
				// the conn stays open: only serveConn ends
				select {
				case <-served:
				case <-time.After(2 * time.Second):
					t.Fatal("serveConn did not return")
				}
				select {
				case f := <-ch:
					t.Fatalf("frame type %x sid %d after the failed write",
						f.Type, f.SID)
				default:
				}
			} else {
				select {
				case f, ok := <-ch:
					if ok {
						t.Fatalf("frame type %x sid %d after the failed "+
							"write", f.Type, f.SID)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("conn not closed after a panicking write")
				}
				select {
				case <-served:
				case <-time.After(2 * time.Second):
					t.Fatal("serveConn did not return")
				}
			}
			if n := c.writes.Load(); n != 2 {
				t.Fatalf("%d writes, want 2", n)
			}
		})
	}
}

// readUntilClosed reads frames from a until the other end closes it,
// or fails after 2 s.
func readUntilClosed(a net.Conn) ([]Frame, error) {
	a.SetReadDeadline(time.Now().Add(2 * time.Second))
	var frames []Frame
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := a.Read(tmp)
		if err == io.EOF {
			return frames, nil
		}
		if err != nil {
			return frames, fmt.Errorf("conn not closed: %w", err)
		}
		buf = append(buf, tmp[:n]...)
		var fs []Frame
		if fs, buf, err = ParseFrames(buf); err != nil {
			return frames, err
		}
		frames = append(frames, fs...)
	}
}

// enqueueAll writes its frames in order: inline when the queue is idle,
// queued behind a write in flight otherwise, ahead of a frame enqueued
// after it; on a closed queue it drops them.
func TestWriteQueueEnqueueAll(t *testing.T) {
	a, b := net.Pipe()
	q := newWriteQueue(b)
	frame := func(sid uint64) []byte {
		return marshalBuf(&Frame{Type: FramePong, SID: sid})
	}
	read := make(chan []Frame, 1)
	go func() {
		fs, _ := readUntilClosed(a)
		read <- fs
	}()
	q.enqueueAll([][]byte{frame(1), frame(3)})
	// sid 5 holds the writer claim while 7, 9 and 11 queue behind it
	q.mu.Lock()
	q.writing = true
	q.mu.Unlock()
	q.enqueueAll([][]byte{frame(7), frame(9)})
	q.enqueue(frame(11))
	q.write(frame(5), nil)
	deadline := time.Now().Add(2 * time.Second)
	for {
		q.mu.Lock()
		idle := len(q.queue) == 0 && !q.writing
		q.mu.Unlock()
		if idle {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("queue not drained")
		}
		runtime.Gosched()
	}
	q.close()
	q.enqueueAll([][]byte{frame(13), frame(15)})
	b.Close()
	var sids []uint64
	for _, f := range <-read {
		sids = append(sids, f.SID)
	}
	if fmt.Sprint(sids) != "[1 3 5 7 9 11]" {
		t.Fatalf("sids %v, want [1 3 5 7 9 11]", sids)
	}
}

// A Write that panics in the writer goroutine (frames queued behind a
// write in flight, sent alone or as one batch) releases the writer
// claim and closes the conn instead of crashing the agent; so do a nil
// panic under GODEBUG=panicnil=1 and a runtime.Goexit. A frame
// enqueued after the failure, before the conn is closed, is dropped,
// not written after the failed one.
func TestWriteQueueRunWritePanic(t *testing.T) {
	for _, tc := range []struct {
		queued           int
		nilPanic, goexit bool
	}{{1, false, false}, {2, false, false}, {1, true, false},
		{2, true, false}, {1, false, true}, {2, false, true}} {
		t.Run(fmt.Sprint(tc.queued, tc.nilPanic, tc.goexit), func(t *testing.T) {
			if tc.nilPanic {
				panicNilCompat(t)
			}
			a, b := net.Pipe()
			defer a.Close()
			c := &panicConn{Conn: b, panicAt: 2, nilPanic: tc.nilPanic,
				goexit:    tc.goexit,
				entered:   make(chan struct{}, 8),
				closing:   make(chan struct{}, 1),
				closeGate: make(chan struct{})}
			q := newWriteQueue(c)
			frame := func(sid uint64) []byte {
				return marshalBuf(&Frame{Type: FramePong, SID: sid})
			}
			// write 1 claims the writer and blocks: nobody reads yet
			go q.enqueue(frame(1))
			<-c.entered
			for i := 0; i < tc.queued; i++ {
				q.enqueue(frame(uint64(3 + 2*i)))
			}
			type result struct {
				frames []Frame
				err    error
			}
			read := make(chan result, 1)
			go func() {
				fs, err := readUntilClosed(a)
				read <- result{fs, err}
			}()
			select {
			case <-c.closing:
			case <-time.After(2 * time.Second):
				t.Fatal("conn not closed after a panicking write")
			}
			q.enqueue(frame(99))
			close(c.closeGate)
			r := <-read
			if r.err != nil {
				t.Fatal(r.err)
			}
			if got := r.frames; len(got) != 1 || got[0].SID != 1 {
				t.Fatalf("frames %+v, want sid 1 alone", got)
			}
			if n := c.writes.Load(); n != 2 {
				t.Fatalf("%d writes, want 2", n)
			}
			q.close() // returns once run() has ended
			q.mu.Lock()
			writing := q.writing
			q.mu.Unlock()
			if writing {
				t.Fatal("writer claim left set")
			}
		})
	}
}

// testAddr is a net.Addr with a given String.
type testAddr string

func (testAddr) Network() string  { return "test" }
func (a testAddr) String() string { return string(a) }

// A conn whose Read panics ends its serveConn without a crash, and so
// do a RemoteAddr and a Close that panic in turn. With a Logger the
// panic is logged, the address as "unknown" (or with its line breaks
// escaped); without one RemoteAddr is never called.
func TestConnReadPanicContained(t *testing.T) {
	for _, tc := range []struct {
		logged bool
		addr   string
	}{{false, ""}, {true, ""}, {true, "host\r\nxngin: forged"}} {
		t.Run(fmt.Sprint(tc.logged, tc.addr != ""), func(t *testing.T) {
			logged := tc.logged
			a, b := net.Pipe()
			defer a.Close()
			c := &panicConn{Conn: b, readPanic: true,
				addrPanic: tc.addr == "", closePanic: true}
			if tc.addr != "" {
				c.addr = testAddr(tc.addr)
			}
			logs := &lockedBuf{}
			srv := &Server{Handler: failingCallbacks{}}
			if logged {
				srv.Logger = log.New(logs, "", 0)
			}
			served := make(chan struct{})
			go func() {
				srv.serveConn(c)
				close(served)
			}()
			select {
			case <-served:
			case <-time.After(2 * time.Second):
				t.Fatal("serveConn did not return")
			}
			want := "xngin: connection unknown: panic: read boom\n"
			if tc.addr != "" {
				want = `xngin: connection host\r\nxngin: forged: ` +
					"panic: read boom\n"
			}
			if got := logs.String(); logged && !strings.HasPrefix(got, want) {
				t.Fatalf("log %q, want it to start %q", got, want)
			}
			wantCalls := int64(0)
			if logged {
				wantCalls = 1
			}
			if n := c.addrCalls.Load(); n != wantCalls {
				t.Fatalf("RemoteAddr called %d times, want %d", n, wantCalls)
			}
		})
	}
}

// An EarlyVerdict that panics answers its stream deny 500 at once:
// Handle never runs for it, its later BODY frames bring no second
// verdict, and a later stream on the conn is still answered. That the
// stream leaves the stream map is TestStreamTaskCallbackFailure's.
func TestEarlyVerdictPanicFailsOnlyItsStream(t *testing.T) {
	h := idRecorder{ids: make(chan string, 8), panicID: "boom"}
	a, ch, served := tapConn(t, &Server{Handler: h})

	send(t, a, idNotify(1, FlagNotifyHasBody, "boom"))
	f := awaitFrame(t, ch, FrameVerdict)
	if f.SID != 1 || !isAgentError(t, f) {
		a, st, r := verdictOf(t, f)
		t.Fatalf("sid %d: action=%v status=%v reason=%v", f.SID, a, st, r)
	}
	send(t, a, &Frame{Type: FrameBody, SID: 1, Payload: []byte("a")})
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("b")})

	send(t, a, idNotify(3, FlagNotifyHasBody, "ok"))
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 3,
		Payload: []byte("x")})
	f = awaitFrame(t, ch, FrameVerdict)
	if action, _, _ := verdictOf(t, f); f.SID != 3 || action != "allow" {
		t.Fatalf("sid %d: action=%v, want sid 3 allow", f.SID, action)
	}

	// a PING round trip orders every frame the server wrote before it
	send(t, a, &Frame{Type: FramePing, Payload: []byte("p")})
	if fs := framesUntil(t, ch, FramePong); len(fs) != 1 {
		t.Fatalf("frame type %x sid %d after the last verdict",
			fs[0].Type, fs[0].SID)
	}
	// serveConn waits for every stream goroutine before it returns, so
	// none can still record a call once served is closed
	a.Close()
	<-served
	close(h.ids)
	var calls []string
	for c := range h.ids {
		calls = append(calls, c)
	}
	want := "early:boom early:ok handle:ok"
	if got := strings.Join(calls, " "); got != want {
		t.Fatalf("callbacks: %q, want %q", got, want)
	}
}

// failingCallbacks makes EarlyVerdict or Handle panic or call
// runtime.Goexit, per its fields: for every request, or only for those
// whose id field is id when it is set.
type failingCallbacks struct {
	id            string
	early, handle func()
}

func (h failingCallbacks) fails(r *Request) bool {
	return h.id == "" || r.Get("id") == h.id
}

func (h failingCallbacks) Handle(_ context.Context, r *Request) (*Verdict,
	error) {
	if h.handle != nil && h.fails(r) {
		h.handle()
	}
	return Allow(), nil
}

func (h failingCallbacks) EarlyVerdict(_ context.Context, r *Request) (
	*Verdict, error) {
	if h.early != nil && h.fails(r) {
		h.early()
	}
	return nil, nil
}

// openStream is a request stream open on sid 1 of a conn of its own.
func openStream(hasBody bool) *streamState {
	st := newStream(context.Background(), newConnStreams(), 1,
		&Request{Msg: "http-request"}, hasBody, false)
	st.conn.add(st)
	return st
}

// runStreamTask runs streamTask for st, waits for it to end and returns
// the frames it sent.
func runStreamTask(srv *Server, st *streamState) []Frame {
	a, b := net.Pipe()
	ch := make(chan Frame, 8)
	go drainConn(a, ch)
	wq := newWriteQueue(b)
	early, _ := srv.Handler.(EarlyHandler)
	// own goroutine: a Goexit ends the goroutine it runs in
	go srv.streamTask(st, early, wq)
	st.conn.wg.Wait()
	wq.close()
	b.Close()
	var got []Frame
	for f := range ch {
		got = append(got, f)
	}
	return got
}

// streamTask answers a callback that panics or calls runtime.Goexit
// with exactly one Deny(500, "agent error") and removes the stream
// from the conn's map; a stream that ends normally gets its own
// verdict alone.
func TestStreamTaskCallbackFailure(t *testing.T) {
	fail := func() { panic("boom") }
	for _, tc := range []struct {
		name    string
		hasBody bool
		h       failingCallbacks
		action  string
	}{
		{"early panic", true, failingCallbacks{early: fail}, "deny"},
		{"early goexit", true, failingCallbacks{early: runtime.Goexit},
			"deny"},
		{"handle panic", false, failingCallbacks{handle: fail}, "deny"},
		{"handle goexit", false, failingCallbacks{handle: runtime.Goexit},
			"deny"},
		{"no failure", false, failingCallbacks{}, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStream(tc.hasBody)
			got := runStreamTask(&Server{Handler: tc.h}, st)
			if n := len(st.conn.open); n != 0 {
				t.Fatalf("%d streams left in the map", n)
			}
			if len(got) != 1 || got[0].Type != FrameVerdict ||
				got[0].SID != 1 {
				t.Fatalf("frames: %+v, want one VERDICT for sid 1", got)
			}
			action, _, _ := verdictOf(t, got[0])
			if action != tc.action {
				t.Fatalf("action %q, want %q", action, tc.action)
			}
			if tc.action == "deny" && !isAgentError(t, got[0]) {
				t.Fatal("not Deny(500, \"agent error\")")
			}
		})
	}
}

// callbacks is a Handler and EarlyHandler made of two functions.
type callbacks struct{ early, handle HandlerFunc }

func (h callbacks) Handle(ctx context.Context, r *Request) (*Verdict,
	error) {
	return h.handle(ctx, r)
}

func (h callbacks) EarlyVerdict(ctx context.Context, r *Request) (*Verdict,
	error) {
	return h.early(ctx, r)
}

// eachCallback runs test twice: with a stream whose Handle returns what
// fn does, then with one whose EarlyVerdict does; prefix starts the
// error's log line.
func eachCallback(t *testing.T, fn HandlerFunc,
	test func(t *testing.T, h Handler, st *streamState, prefix string)) {
	t.Run("handle", func(t *testing.T) {
		test(t, fn, openStream(false), "xngin: handler error: ")
	})
	t.Run("early", func(t *testing.T) {
		test(t, callbacks{early: fn, handle: func(context.Context,
			*Request) (*Verdict, error) {
			t.Error("Handle ran after EarlyVerdict failed")
			return nil, nil
		}}, openStream(true), "xngin: early handler error: ")
	})
}

// An error a callback returns is answered with exactly one agent error,
// whatever verdict comes with it, and logged; context.Canceled too, when
// it is not the stream's own ctx that ended.
func TestCallbackErrorIsAnswered(t *testing.T) {
	for _, tc := range []struct {
		name string
		v    *Verdict
		err  error
	}{
		{"no verdict", nil, errors.New("no")},
		{"with an allow", Allow(), errors.New("no")},
		{"canceled", nil, context.Canceled},
	} {
		for _, logged := range []bool{true, false} {
			name := tc.name + "/logger"
			if !logged {
				name = tc.name + "/no logger"
			}
			t.Run(name, func(t *testing.T) {
				eachCallback(t, func(context.Context, *Request) (*Verdict,
					error) {
					return tc.v, tc.err
				}, func(t *testing.T, h Handler, st *streamState,
					prefix string) {
					var logs lockedBuf
					srv := &Server{Handler: h}
					if logged {
						srv.Logger = log.New(&logs, "", 0)
					}
					got := runStreamTask(srv, st)
					if len(got) != 1 || got[0].Type != FrameVerdict ||
						got[0].SID != 1 || !isAgentError(t, got[0]) {
						t.Fatalf("frames %+v, want one agent error", got)
					}
					want := prefix + tc.err.Error() + "\n"
					if out := logs.String(); logged && out != want {
						t.Fatalf("logged %q, want %q", out, want)
					}
				})
			})
		}
	}
}

// When the conn ended, a callback that returns ctx.Err() is not logged:
// each stream open on the conn would add a line. Another error is.
func TestCallbackErrorAtConnEnd(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    func(ctx context.Context) error
		logged string
	}{
		{"ctx error", func(ctx context.Context) error {
			return ctx.Err()
		}, ""},
		{"wrapped ctx error", func(ctx context.Context) error {
			return fmt.Errorf("lookup: %w", ctx.Err())
		}, ""},
		{"other error", func(context.Context) error {
			return errors.New("no")
		}, "no\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachCallback(t, func(ctx context.Context, _ *Request) (*Verdict,
				error) {
				return nil, tc.err(ctx)
			}, func(t *testing.T, h Handler, st *streamState,
				prefix string) {
				var logs lockedBuf
				st.cancel()
				runStreamTask(&Server{Handler: h,
					Logger: log.New(&logs, "", 0)}, st)
				want := tc.logged
				if want != "" {
					want = prefix + want
				}
				if out := logs.String(); out != want {
					t.Fatalf("logged %q, want %q", out, want)
				}
			})
		})
	}
}

// A Logger that does not return from a line written before the verdict
// is queued (a handler error, a body-stream verdict without its body)
// must not leave the stream without a verdict: it gets the agent error,
// once.
func TestLoggerFailsBeforeVerdictQueued(t *testing.T) {
	noBody := &Verdict{Action: "allow", BodyStream: true}
	for _, lg := range []struct {
		name string
		fail func()
	}{
		{"panic", func() { panic("writer") }},
		{"goexit", runtime.Goexit},
	} {
		for _, tc := range []struct {
			name    string
			hasBody bool
			h       Handler
		}{
			{"handle", false, fixedVerdict(noBody)},
			{"early", true, earlyFixed{noBody}},
			{"handler error", false, HandlerFunc(func(context.Context,
				*Request) (*Verdict, error) {
				return nil, errors.New("no")
			})},
		} {
			t.Run(lg.name+"/"+tc.name, func(t *testing.T) {
				got := runStreamTask(&Server{Handler: tc.h,
					Logger: log.New(failingWriter{lg.fail}, "", 0)},
					openStream(tc.hasBody))
				if len(got) != 1 || got[0].Type != FrameVerdict ||
					!isAgentError(t, got[0]) {
					t.Fatalf("frames %+v, want one agent error", got)
				}
			})
		}
	}
}

// wantBareAllow checks that f is an allow without any other field.
func wantBareAllow(t *testing.T, f Frame) {
	t.Helper()
	allow, err := Allow().marshal()
	if err != nil {
		t.Fatal(err)
	}
	if f.Flags != FlagFin || !bytes.Equal(f.Payload, allow) {
		t.Fatalf("verdict %+v, want a bare allow", f)
	}
}

// A Handle that returns neither a verdict nor an error allows.
func TestNilVerdictIsAllow(t *testing.T) {
	got := runStreamTask(&Server{Handler: fixedVerdict(nil)},
		openStream(false))
	if len(got) != 1 || got[0].Type != FrameVerdict || got[0].SID != 1 {
		t.Fatalf("frames %+v, want one verdict", got)
	}
	wantBareAllow(t, got[0])
}

// ---------- body-stream replacements ----------

// fixedVerdict answers every stream with a copy-free shared verdict, so
// a test can check the SDK never mutates the handler's Verdict.
func fixedVerdict(v *Verdict) Handler {
	return HandlerFunc(func(context.Context, *Request) (*Verdict, error) {
		return v, nil
	})
}

// streamNotify is a blocking NOTIFY with no body, so Handle runs at once.
func streamNotify(sid uint64, msg string, flags uint32) *Frame {
	return &Frame{Type: FrameNotify, Flags: flags, SID: sid,
		Payload: notifyPayload(msg, Pair{"status", uint32(200)})}
}

// sidFrames collects the frames of sid from ch until a PING sent after
// the stream's last frame comes back: it reads up to and including the
// frame that ends the stream (VERDICT with FIN, or BODY with LAST),
// then proves no further frame for sid follows it.
func sidFrames(t *testing.T, a net.Conn, ch <-chan Frame,
	sid uint64) []Frame {
	t.Helper()
	var out []Frame
	ended := false
	for !ended {
		select {
		case f, ok := <-ch:
			if !ok {
				t.Fatalf("conn closed after %d frames of sid %d",
					len(out), sid)
			}
			if f.SID != sid {
				continue
			}
			out = append(out, f)
			ended = (f.Type == FrameVerdict && f.Flags&FlagFin != 0) ||
				(f.Type == FrameBody && f.Flags&FlagBodyLast != 0)
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout after %d frames of sid %d", len(out), sid)
		}
	}
	settle(t, a, ch, sid)
	return out
}

// settle sends a PING and reads through its PONG, failing on any frame
// of sids in between: every stream of sids has already ended.
func settle(t *testing.T, a net.Conn, ch <-chan Frame, sids ...uint64) {
	t.Helper()
	send(t, a, &Frame{Type: FramePing, Payload: []byte("p")})
	for _, f := range framesUntil(t, ch, FramePong) {
		if slices.Contains(sids, f.SID) {
			t.Fatalf("frame type %x for sid %d after its end", f.Type,
				f.SID)
		}
	}
}

// verdictPairs decodes a VERDICT frame's fields, failing on any other
// frame type.
func verdictPairs(t *testing.T, f Frame) []Pair {
	t.Helper()
	if f.Type != FrameVerdict {
		t.Fatalf("frame type %x, want VERDICT", f.Type)
	}
	pairs, err := ParseKV(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return pairs
}

func hasField(pairs []Pair, name string) bool {
	_, ok := PairsGet(pairs, name)
	return ok
}

// checkStreamed asserts frames are a streamed replacement of body: a
// VERDICT with flags 0 and fid 0 that carries body-stream and neither
// req-body nor res-body, then BODY frames fid 1..n, flags 0 except
// LAST|FIN on the last one, each within cap, concatenating to body.
func checkStreamed(t *testing.T, frames []Frame, body []byte, limit int) {
	t.Helper()
	checkStreamedAs(t, frames, body, limit, "allow")
}

// checkPage is checkStreamed for a streamed deny page: the VERDICT is a
// deny and carries no body either.
func checkPage(t *testing.T, frames []Frame, body []byte, limit int) {
	t.Helper()
	checkStreamedAs(t, frames, body, limit, "deny")
	if hasField(verdictPairs(t, frames[0]), "body") {
		t.Fatal("VERDICT inlines the streamed page")
	}
}

// checkStreamedAs is checkStreamed for a VERDICT of action.
func checkStreamedAs(t *testing.T, frames []Frame, body []byte, limit int,
	action string) {
	t.Helper()
	if len(frames) < 2 {
		t.Fatalf("%d frames, want a VERDICT and BODY frames", len(frames))
	}
	vf := frames[0]
	pairs := verdictPairs(t, vf)
	if vf.Flags != 0 || vf.FID != 0 {
		t.Fatalf("VERDICT flags %#x fid %d, want 0 and 0", vf.Flags, vf.FID)
	}
	if bs, _ := PairsGet(pairs, "body-stream"); bs != uint64(1) {
		t.Fatalf("VERDICT body-stream = %v, want 1", bs)
	}
	if hasField(pairs, "req-body") || hasField(pairs, "res-body") {
		t.Fatal("VERDICT inlines the streamed body")
	}
	if a, _ := PairsGet(pairs, "action"); a != action {
		t.Fatalf("VERDICT action %v, want %s", a, action)
	}
	if frameLen(vf) > limit {
		t.Fatalf("VERDICT %d bytes > cap %d", frameLen(vf), limit)
	}
	var got []byte
	for i, f := range frames[1:] {
		if f.Type != FrameBody {
			t.Fatalf("frame %d type %x, want BODY", i+1, f.Type)
		}
		if f.FID != uint64(i+1) {
			t.Fatalf("BODY %d fid %d, want %d", i+1, f.FID, i+1)
		}
		want := uint32(0)
		if i == len(frames)-2 {
			want = FlagBodyLast | FlagFin
		}
		if f.Flags != want {
			t.Fatalf("BODY %d flags %#x, want %#x", i+1, f.Flags, want)
		}
		if frameLen(f) > limit {
			t.Fatalf("BODY %d is %d bytes > cap %d", i+1, frameLen(f),
				limit)
		}
		got = append(got, f.Payload...)
	}
	if len(got) != len(body) {
		t.Fatalf("streamed %d bytes, want %d", len(got), len(body))
	}
	for i := range got {
		if got[i] != body[i] {
			t.Fatalf("streamed byte %d is %#x, want %#x", i, got[i],
				body[i])
		}
	}
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}

// An allow with BodyStream streams the stream kind's body field: ReqBody
// on an http-request stream, ResBody on an http-response stream. The
// first chunk budget is cap minus the BODY header of sid 1, fid 1.
func TestBodyStreamSendsBodyFrames(t *testing.T) {
	const limit = DefaultMaxFrame
	budget := limit - frameLenOf(1, 1, 0)
	for _, kind := range []string{"http-request", "http-response"} {
		for _, n := range []int{0, 1, budget - 1, budget, budget + 1,
			2 * budget, 1 << 20} {
			t.Run(fmt.Sprintf("%s/%d", kind, n), func(t *testing.T) {
				body := pattern(n)
				v := &Verdict{Action: "allow", BodyStream: true,
					Reason: "r"}
				if kind == "http-request" {
					v.ReqBody = body
				} else {
					v.ResBody = body
				}
				a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v)})
				send(t, a, streamNotify(1, kind, 0))
				frames := sidFrames(t, a, ch, 1)
				checkStreamed(t, frames, body, limit)
				if n == budget && frameLen(frames[1]) != limit {
					t.Fatalf("one-chunk BODY is %d bytes, want cap %d",
						frameLen(frames[1]), limit)
				}
				if !v.BodyStream || (v.ReqBody == nil && v.ResBody == nil) {
					t.Fatal("the handler's Verdict was mutated")
				}
			})
		}
	}
}

// Server.MaxFrame below the default lowers the chunk size: the agent
// announced it, so the negotiated max-frame-size is that.
func TestBodyStreamHonoursMaxFrame(t *testing.T) {
	body := pattern(10000)
	v := &Verdict{Action: "allow", BodyStream: true, ReqBody: body}
	a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v),
		MaxFrame: 4096})
	send(t, a, streamNotify(1, "http-request", 0))
	frames := sidFrames(t, a, ch, 1)
	checkStreamed(t, frames, body, 4096)
	if len(frames) != 4 {
		t.Fatalf("%d frames, want VERDICT + 3 BODY", len(frames))
	}
}

// Server.MaxFrame above the default is clamped to the engine's
// max-frame-size (here none announced: DefaultMaxFrame). A cap below
// the SPEC minimum, minMaxFrame, is raised to it for the chunk budget:
// the engine fails such a handshake, so no stream ever comes on it.
func TestBodyStreamFrameCapBounds(t *testing.T) {
	for _, tc := range []struct{ maxFrame, limit int }{
		{65536, DefaultMaxFrame}, {512, minMaxFrame},
	} {
		t.Run(fmt.Sprint(tc.maxFrame), func(t *testing.T) {
			// exactly two full frames at sid 1, fid 1 and 2
			n := 2 * (tc.limit - frameLenOf(1, 1, 0))
			body := pattern(n)
			v := &Verdict{Action: "allow", BodyStream: true,
				ReqBody: body}
			a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v),
				MaxFrame: uint32(tc.maxFrame)})
			send(t, a, streamNotify(1, "http-request", 0))
			frames := sidFrames(t, a, ch, 1)
			checkStreamed(t, frames, body, tc.limit)
			if len(frames) != 3 {
				t.Fatalf("%d frames, want VERDICT + 2 BODY", len(frames))
			}
			for _, f := range frames[1:] {
				if frameLen(f) != tc.limit {
					t.Fatalf("BODY fid %d is %d bytes, want cap %d",
						f.FID, frameLen(f), tc.limit)
				}
			}
		})
	}
}

// The chunks follow the conn's negotiated max-frame-size, the smaller
// of the ENGINE_HELLO value and Server.MaxFrame, below and above the
// 16384 default alike: every BODY frame but the last is exactly that
// cap, and none exceeds it.
func TestBodyStreamNegotiatedCap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		engine Value
		own    uint32
		limit  int
	}{
		{"engine-4096", uint64(4096), 0, 4096},
		{"own-2048", uint64(65536), 2048, 2048},
		{"engine-65536", uint64(65536), 65536, 65536},
		{"engine-32768-own-65536", uint64(32768), 65536, 32768},
		{"own-default", uint64(65536), 0, DefaultMaxFrame},
		{"engine-absent", nil, 65536, DefaultMaxFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// two full frames at fid 1 and 2, then one byte
			body := pattern(2*(tc.limit-frameLenOf(1, 1, 0)) + 1)
			srv := &Server{MaxFrame: tc.own, Handler: fixedVerdict(
				&Verdict{Action: "allow", BodyStream: true,
					ResBody: body})}
			a, ch := capConnMax(t, srv, tc.engine, 1<<20)
			send(t, a, streamNotify(1, "http-response", 0))
			frames := sidFrames(t, a, ch, 1)
			checkStreamed(t, frames, body, tc.limit)
			if len(frames) != 4 {
				t.Fatalf("%d frames, want VERDICT + 3 BODY", len(frames))
			}
			for _, f := range frames[1:3] {
				if frameLen(f) != tc.limit {
					t.Fatalf("BODY fid %d is %d bytes, want cap %d",
						f.FID, frameLen(f), tc.limit)
				}
			}
		})
	}
}

// An oversize body-stream VERDICT degrades like any other: an allow
// that fits once Reason is dropped still streams its body; one that
// still does not fit becomes the agent-error deny, with FIN and no
// BODY frames after it.
func TestBodyStreamOversizeVerdict(t *testing.T) {
	big := strings.Repeat("x", DefaultMaxFrame)
	body := pattern(3 * DefaultMaxFrame)
	t.Run("reason-dropped", func(t *testing.T) {
		srv := &Server{Handler: fixedVerdict(&Verdict{Action: "allow",
			BodyStream: true, ReqBody: body, Reason: big})}
		a, ch, _ := tapConn(t, srv)
		send(t, a, streamNotify(1, "http-request", 0))
		frames := sidFrames(t, a, ch, 1)
		checkStreamed(t, frames, body, DefaultMaxFrame)
		if hasField(verdictPairs(t, frames[0]), "reason") {
			t.Fatal("reason kept in the degraded VERDICT")
		}
		if srv.OversizeVerdicts() != 1 {
			t.Fatalf("OversizeVerdicts = %d, want 1",
				srv.OversizeVerdicts())
		}
	})
	t.Run("agent-error", func(t *testing.T) {
		srv := &Server{Handler: fixedVerdict(&Verdict{Action: "allow",
			BodyStream: true, ReqBody: body,
			SetHeaders: map[string]string{"x-big": big}})}
		a, ch, _ := tapConn(t, srv)
		send(t, a, streamNotify(1, "http-request", 0))
		frames := sidFrames(t, a, ch, 1)
		if len(frames) != 1 || frames[0].Flags != FlagFin ||
			!isAgentError(t, frames[0]) {
			t.Fatalf("%d frames, first flags %#x: want one agent-error "+
				"VERDICT with FIN", len(frames), frames[0].Flags)
		}
		if srv.OversizeVerdicts() != 1 {
			t.Fatalf("OversizeVerdicts = %d, want 1",
				srv.OversizeVerdicts())
		}
	})
}

// The chunk budget counts the sid and fid varints: a sid of two or
// three varint bytes (the engine's sids pass 127 after 64 streams on a
// conn) leaves that much less room, so a body of exactly the budget is
// one frame of exactly the cap, and one byte more is two frames.
func TestBodyStreamBudgetCountsSidVarint(t *testing.T) {
	const limit = DefaultMaxFrame
	for _, sid := range []uint64{129, 16385} {
		budget := limit - frameLenOf(sid, 1, 0)
		for _, n := range []int{budget, budget + 1} {
			t.Run(fmt.Sprintf("%d/%d", sid, n), func(t *testing.T) {
				body := pattern(n)
				v := &Verdict{Action: "allow", BodyStream: true,
					ReqBody: body}
				a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v)})
				send(t, a, streamNotify(sid, "http-request", 0))
				frames := sidFrames(t, a, ch, sid)
				checkStreamed(t, frames, body, limit)
				if n == budget && (len(frames) != 2 ||
					frameLen(frames[1]) != limit) {
					t.Fatalf("%d frames, want one BODY of cap %d",
						len(frames), limit)
				}
				if n == budget+1 && len(frames) != 3 {
					t.Fatalf("%d frames, want 2 BODY", len(frames))
				}
			})
		}
	}
}

// The chunk budget shrinks by one byte once the fid needs a two-byte
// varint (fid 128 on): with the smallest cap a body spans ~140 frames,
// every one but the last exactly the cap.
func TestBodyStreamBudgetCountsFidVarint(t *testing.T) {
	const limit = minMaxFrame
	body := pattern(140 * 1000)
	v := &Verdict{Action: "allow", BodyStream: true, ReqBody: body}
	a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v),
		MaxFrame: limit})
	send(t, a, streamNotify(1, "http-request", 0))
	frames := sidFrames(t, a, ch, 1)
	checkStreamed(t, frames, body, limit)
	if len(frames) < 130 {
		t.Fatalf("%d frames, want fids past 127", len(frames))
	}
	for _, f := range frames[1 : len(frames)-1] {
		want := limit - frameLenOf(1, f.FID, 0)
		if len(f.Payload) != want {
			t.Fatalf("BODY fid %d carries %d bytes, want %d", f.FID,
				len(f.Payload), want)
		}
	}
}

// An early verdict streams the same way.
func TestBodyStreamEarlyVerdict(t *testing.T) {
	body := pattern(40000)
	v := &Verdict{Action: "allow", BodyStream: true, ReqBody: body}
	a, ch, _ := tapConn(t, &Server{Handler: earlyFixed{v}})
	send(t, a, streamNotify(1, "http-request", FlagNotifyHasBody))
	checkStreamed(t, sidFrames(t, a, ch, 1), body, DefaultMaxFrame)
}

type earlyFixed struct{ v *Verdict }

func (earlyFixed) Handle(context.Context, *Request) (*Verdict, error) {
	return Deny(500, "should not run"), nil
}

func (h earlyFixed) EarlyVerdict(context.Context, *Request) (*Verdict,
	error) {
	return h.v, nil
}

// Without BodyStream a verdict encodes as before: one VERDICT with FIN,
// the body fields inline.
func TestVerdictWithoutBodyStreamUnchanged(t *testing.T) {
	args := ""
	v := &Verdict{Action: "allow", ReqBody: []byte("rb"),
		ResBody: []byte{}, ReqArgs: &args, Reason: "x", Score: 3,
		SetHeaders: map[string]string{"a": "b"}}
	want, err := v.marshal()
	if err != nil {
		t.Fatal(err)
	}
	a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v)})
	send(t, a, streamNotify(1, "http-request", 0))
	frames := sidFrames(t, a, ch, 1)
	if len(frames) != 1 {
		t.Fatalf("%d frames, want one VERDICT", len(frames))
	}
	f := frames[0]
	if f.Type != FrameVerdict || f.Flags != FlagFin || f.FID != 0 ||
		!bytes.Equal(f.Payload, want) {
		t.Fatalf("VERDICT %+v differs from the plain encoding", f)
	}
}

// BodyStream with a nil body field is a handler bug: answered like a
// failed callback (deny 500, never ABORT) and logged.
func TestBodyStreamNilBodyIsAgentError(t *testing.T) {
	for _, kind := range []string{"http-request", "http-response"} {
		t.Run(kind, func(t *testing.T) {
			v := &Verdict{Action: "allow", BodyStream: true}
			// the other kind's field does not count
			if kind == "http-request" {
				v.ResBody = []byte("x")
			} else {
				v.ReqBody = []byte("x")
			}
			logs := &lockedBuf{}
			a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(v),
				Logger: log.New(logs, "", 0)})
			send(t, a, streamNotify(1, kind, 0))
			frames := sidFrames(t, a, ch, 1)
			oneVerdict(t, frames)
			if !isAgentError(t, frames[0]) {
				t.Fatal("not Deny(500, \"agent error\")")
			}
			if !strings.Contains(logs.String(), "body-stream") {
				t.Fatalf("no log line: %q", logs.String())
			}
		})
	}
}

// Where the engine reads no replacement — an async step, or a verdict
// other than allow — the flag and the stream kind's body field are
// dropped, so a large body never lands inline in the VERDICT. A deny's
// page is its Body, not that field: a deny with the flag and no Body
// is a plain deny (TestDenyPageFlagWithoutBody).
func TestBodyStreamDroppedWhereNotStreamed(t *testing.T) {
	big := pattern(1 << 20)
	for _, tc := range []struct {
		name  string
		kind  string
		flags uint32
		v     Verdict
	}{
		{"async request", "http-request", FlagNotifyAsync,
			Verdict{Action: "allow", BodyStream: true, ReqBody: big}},
		{"response tap", "http-response",
			FlagNotifyAsync | FlagNotifyHasBody,
			Verdict{Action: "allow", BodyStream: true, ResBody: big}},
		{"deny request", "http-request", 0,
			Verdict{Action: "deny", Status: 403, BodyStream: true,
				ReqBody: big}},
		{"redirect response", "http-response", 0,
			Verdict{Action: "redirect", Location: "/x",
				BodyStream: true, ResBody: big}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := tc.v
			a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(&v)})
			send(t, a, streamNotify(1, tc.kind, tc.flags))
			if tc.flags&FlagNotifyHasBody != 0 {
				// a tap copies the body; Handle runs at LAST
				send(t, a, &Frame{Type: FrameBody,
					Flags: FlagBodyLast, SID: 1, Payload: []byte("b")})
			}
			frames := sidFrames(t, a, ch, 1)
			oneVerdict(t, frames)
			pairs := verdictPairs(t, frames[0])
			for _, name := range []string{"body-stream", "req-body",
				"res-body"} {
				if hasField(pairs, name) {
					t.Fatalf("VERDICT carries %s", name)
				}
			}
			if a, _ := PairsGet(pairs, "action"); a != tc.v.Action {
				t.Fatalf("action %v, want %s", a, tc.v.Action)
			}
			if frameLen(frames[0]) > DefaultMaxFrame {
				t.Fatalf("VERDICT %d bytes > cap", frameLen(frames[0]))
			}
		})
	}
}

// Two streams replacing at once on one conn: each verdict's frames go
// out as one batch, so a sid's frames are contiguous, in order and
// complete, and nothing follows them.
func TestBodyStreamConcurrentStreams(t *testing.T) {
	bodies := map[string][]byte{"a": pattern(300000),
		"b": bytes.Repeat([]byte("z"), 200000)}
	var ready sync.WaitGroup
	ready.Add(2)
	h := HandlerFunc(func(_ context.Context, r *Request) (*Verdict, error) {
		ready.Done()
		ready.Wait()
		return &Verdict{Action: "allow", BodyStream: true,
			ReqBody: bodies[r.Get("id")]}, nil
	})
	a, ch, _ := tapConn(t, &Server{Handler: h})
	send(t, a, idNotify(1, 0, "a"))
	send(t, a, idNotify(3, 0, "b"))
	per := map[uint64][]Frame{}
	var order []uint64 // sid of each run of frames
	done := 0
	for done < 2 {
		select {
		case f, ok := <-ch:
			if !ok {
				t.Fatal("conn closed")
			}
			per[f.SID] = append(per[f.SID], f)
			if len(order) == 0 || order[len(order)-1] != f.SID {
				order = append(order, f.SID)
			}
			if f.Type == FrameBody && f.Flags&FlagBodyLast != 0 {
				done++
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timeout")
		}
	}
	if len(order) != 2 {
		t.Fatalf("frames of sids %v interleave", order)
	}
	settle(t, a, ch, 1, 3)
	checkStreamed(t, per[1], bodies["a"], DefaultMaxFrame)
	checkStreamed(t, per[3], bodies["b"], DefaultMaxFrame)
}

// ---------- deny page: an oversize deny streams its Body ----------

// pageDeny is a deny whose Body is body, with every other field a deny
// page keeps.
func pageDeny(body []byte, flag bool) *Verdict {
	return &Verdict{Action: "deny", Status: 451, Body: body,
		ContentType: "text/html", Reason: "page", Score: 4,
		Vars: map[string]string{"rule": "942100"}, CacheTTL: 30,
		BodyStream: flag}
}

// wantPageVerdict fails unless the streamed page's VERDICT kept every
// field of pageDeny but its body.
func wantPageVerdict(t *testing.T, f Frame) {
	t.Helper()
	kv := verdictKV(t, f)
	wantFields(t, "page", kv, "action", "status", "content-type",
		"reason", "score", "vars", "cache-ttl", "body-stream")
	if kv["status"] != int64(451) || kv["content-type"] != "text/html" ||
		kv["reason"] != "page" || kv["cache-ttl"] != uint64(30) {
		t.Fatalf("page VERDICT %v lost a field", kv)
	}
}

// A deny whose VERDICT would exceed the conn's cap streams its Body as
// the deny page (SPEC §6 body-stream) on a request and a response
// stream alike: the VERDICT keeps every other field, carries
// body-stream and no body, goes without FIN, and BODY frames within the
// cap follow, LAST|FIN on the last. It is no degrade: OversizeVerdicts
// stays 0 and nothing is logged. The flag changes nothing here.
func TestDenyPageStreamsOversizeBody(t *testing.T) {
	const limit = DefaultMaxFrame
	for _, kind := range []string{"http-request", "http-response"} {
		for _, flag := range []bool{false, true} {
			for _, n := range []int{limit, 200 << 10} {
				name := fmt.Sprintf("%s/flag=%v/%d", kind, flag, n)
				t.Run(name, func(t *testing.T) {
					body := pattern(n)
					v := pageDeny(body, flag)
					logs := &lockedBuf{}
					srv := &Server{Handler: fixedVerdict(v),
						Logger: log.New(logs, "", 0)}
					a, ch, served := tapConn(t, srv)
					send(t, a, streamNotify(1, kind, 0))
					frames := sidFrames(t, a, ch, 1)
					checkPage(t, frames, body, limit)
					wantPageVerdict(t, frames[0])
					if got := srv.OversizeVerdicts(); got != 0 {
						t.Fatalf("OversizeVerdicts = %d, want 0", got)
					}
					// a degrade line is written after its frames are
					// queued: serveConn returns only once every stream
					// task has, so the log is complete then
					a.Close()
					select {
					case <-served:
					case <-time.After(2 * time.Second):
						t.Fatal("serveConn did not return")
					}
					if logs.String() != "" {
						t.Fatalf("logged %q", logs.String())
					}
					if len(v.Body) != n || v.BodyStream != flag {
						t.Fatal("the handler's Verdict was mutated")
					}
				})
			}
		}
	}
}

// The page's frames follow the conn's negotiated max-frame-size, below
// the default too: a 5000-byte page is over a 4096 cap, so it streams.
func TestDenyPageNegotiatedCap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		engine Value
		own    uint32
		limit  int
	}{
		{"engine-4096", uint64(4096), 0, 4096},
		{"own-2048", uint64(16384), 2048, 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := pattern(5000)
			srv := &Server{MaxFrame: tc.own,
				Handler: fixedVerdict(pageDeny(body, false))}
			a, ch := capConn(t, srv, tc.engine)
			send(t, a, streamNotify(1, "http-response", 0))
			frames := sidFrames(t, a, ch, 1)
			checkPage(t, frames, body, tc.limit)
			if len(frames) < 3 {
				t.Fatalf("%d frames, want VERDICT + at least 2 BODY",
					len(frames))
			}
		})
	}
}

// An early verdict, and one from Handle after the body arrived, stream
// a page the same way.
func TestDenyPageEarlyAndAfterBody(t *testing.T) {
	body := pattern(40000)
	t.Run("early", func(t *testing.T) {
		a, ch, _ := tapConn(t, &Server{Handler: earlyFixed{
			pageDeny(body, false)}})
		send(t, a, streamNotify(1, "http-request", FlagNotifyHasBody))
		checkPage(t, sidFrames(t, a, ch, 1), body, DefaultMaxFrame)
	})
	for _, kind := range []string{"http-request", "http-response"} {
		t.Run("after-body/"+kind, func(t *testing.T) {
			a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(
				pageDeny(body, true))})
			send(t, a, streamNotify(1, kind, FlagNotifyHasBody))
			send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast,
				SID: 1, Payload: []byte("b")})
			checkPage(t, sidFrames(t, a, ch, 1), body, DefaultMaxFrame)
		})
	}
}

// A deny with BodyStream whose VERDICT fits one frame goes inline, the
// flag dropped: an engine without deny pages would drop a streamed one.
// The boundary is the engine's measure: a frame of exactly the cap is
// inline, one byte more streams.
func TestDenyPageFitsInline(t *testing.T) {
	// the largest body whose inline frame at sid 1 still fits
	at := DefaultMaxFrame
	for {
		p, _ := pageDeny(bytesOf(at), false).marshal()
		if frameLen(Frame{SID: 1, Payload: p}) <= DefaultMaxFrame {
			break
		}
		at--
	}
	for _, kind := range []string{"http-request", "http-response"} {
		for _, n := range []int{0, 1000, at} {
			t.Run(fmt.Sprintf("%s/%d", kind, n), func(t *testing.T) {
				srv := &Server{Handler: fixedVerdict(
					pageDeny(bytesOf(n), true))}
				a, ch, _ := tapConn(t, srv)
				send(t, a, streamNotify(1, kind, 0))
				kv := oneVerdict(t, sidFrames(t, a, ch, 1))
				if _, ok := kv["body-stream"]; ok {
					t.Fatal("inline deny carries body-stream")
				}
				if b, _ := kv["body"].([]byte); len(b) != n {
					t.Fatalf("inline body %d bytes, want %d", len(b), n)
				}
				if srv.OversizeVerdicts() != 0 {
					t.Fatalf("OversizeVerdicts = %d, want 0",
						srv.OversizeVerdicts())
				}
			})
		}
		t.Run(kind+"/over", func(t *testing.T) {
			body := bytesOf(at + 1)
			a, ch, _ := tapConn(t, &Server{Handler: fixedVerdict(
				pageDeny(body, true))})
			send(t, a, streamNotify(1, kind, 0))
			checkPage(t, sidFrames(t, a, ch, 1), body, DefaultMaxFrame)
		})
	}
}

// A deny with BodyStream and no Body is a plain deny, the flag
// dropped: a deny without a page is a valid deny, not a handler bug.
func TestDenyPageFlagWithoutBody(t *testing.T) {
	for _, kind := range []string{"http-request", "http-response"} {
		t.Run(kind, func(t *testing.T) {
			logs := &lockedBuf{}
			srv := &Server{Logger: log.New(logs, "", 0),
				Handler: fixedVerdict(&Verdict{Action: "deny",
					Status: 403, BodyStream: true})}
			a, ch, _ := tapConn(t, srv)
			send(t, a, streamNotify(1, kind, 0))
			kv := oneVerdict(t, sidFrames(t, a, ch, 1))
			wantFields(t, kind, kv, "action", "status")
			if kv["action"] != "deny" || kv["status"] != int64(403) {
				t.Fatalf("verdict %v, want deny 403", kv)
			}
			if logs.String() != "" {
				t.Fatalf("logged %q", logs.String())
			}
		})
	}
}

// Where the engine reads no BODY frames — an async step or a response
// tap — an oversize deny streams nothing, flag or not: it degrades to
// action and status as any oversize deny did before deny pages.
func TestDenyPageNotStreamedAsync(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  string
		flags uint32
	}{
		{"async request", "http-request", FlagNotifyAsync},
		{"response tap", "http-response",
			FlagNotifyAsync | FlagNotifyHasBody},
	} {
		for _, flag := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/flag=%v", tc.name, flag),
				func(t *testing.T) {
					srv := &Server{Handler: fixedVerdict(
						pageDeny(pattern(20000), flag))}
					a, ch, _ := tapConn(t, srv)
					send(t, a, streamNotify(1, tc.kind, tc.flags))
					if tc.flags&FlagNotifyHasBody != 0 {
						send(t, a, &Frame{Type: FrameBody,
							Flags: FlagBodyLast, SID: 1,
							Payload: []byte("b")})
					}
					wantFields(t, tc.name,
						oneVerdict(t, sidFrames(t, a, ch, 1)),
						"action", "status")
					if srv.OversizeVerdicts() != 1 {
						t.Fatalf("OversizeVerdicts = %d, want 1",
							srv.OversizeVerdicts())
					}
				})
		}
	}
}

// A deny still over the cap once its Body is moved out (a huge Reason,
// or response headers) streams no page: it degrades to action and
// status, counted and logged. A redirect never streams its Body.
func TestDenyPageStillOversizeDegrades(t *testing.T) {
	huge := strings.Repeat("r", 20000)
	reason := pageDeny(pattern(20000), true)
	reason.Reason = huge
	hdrs := pageDeny(pattern(20000), false)
	hdrs.ResHeaders = map[string]string{"x-echo": huge}
	redirect := &Verdict{Action: "redirect", Status: 302, Location: "/x",
		Body: pattern(20000), BodyStream: true}
	for _, tc := range []struct {
		name   string
		kind   string
		v      *Verdict
		fields []string
	}{
		{"reason request", "http-request", reason,
			[]string{"action", "status"}},
		{"reason response", "http-response", reason,
			[]string{"action", "status"}},
		{"res-headers response", "http-response", hdrs,
			[]string{"action", "status"}},
		{"redirect request", "http-request", redirect,
			[]string{"action", "status", "location"}},
		{"redirect response", "http-response", redirect,
			[]string{"action", "status", "location"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuf{}
			srv := &Server{Handler: fixedVerdict(tc.v),
				Logger: log.New(logs, "", 0)}
			a, ch, _ := tapConn(t, srv)
			send(t, a, streamNotify(1, tc.kind, 0))
			wantFields(t, tc.name,
				oneVerdict(t, sidFrames(t, a, ch, 1)), tc.fields...)
			if srv.OversizeVerdicts() != 1 {
				t.Fatalf("OversizeVerdicts = %d, want 1",
					srv.OversizeVerdicts())
			}
			// the log line follows the verdict
			const want = "exceeds max-frame-size"
			deadline := time.Now().Add(2 * time.Second)
			for !strings.Contains(logs.String(), want) &&
				time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if out := logs.String(); !strings.Contains(out, want) {
				t.Fatalf("no degrade log line: %q", out)
			}
		})
	}
}

// ---------- frame cap: every agent frame fits the negotiated cap ----------

// frameLen is a frame's frame-len as the engine measures it: the bytes
// after the length varint (SPEC §3), counted on the wire encoding.
func frameLen(f Frame) int {
	b := f.Marshal()
	_, n := binary.Uvarint(b)
	return len(b) - n
}

// capConn starts a server conn with an ENGINE_HELLO carrying
// engineMax as max-frame-size (nil: no such field) and hands every
// later frame to a channel. Frames are read as the engine reads them,
// capped at 16384: a larger one ends the read and closes the channel.
func capConn(t *testing.T, srv *Server, engineMax Value) (net.Conn,
	<-chan Frame) {
	t.Helper()
	return capConnMax(t, srv, engineMax, DefaultMaxFrame)
}

// capConnMax is capConn reading frames of up to readMax bytes: an
// engine that announced a max-frame-size above 16384.
func capConnMax(t *testing.T, srv *Server, engineMax Value,
	readMax uint32) (net.Conn, <-chan Frame) {
	t.Helper()
	a, b := net.Pipe()
	go srv.serveConn(b)
	t.Cleanup(func() { a.Close() })
	kv := []Pair{{"version", uint32(Version)}}
	if engineMax != nil {
		kv = append(kv, Pair{"max-frame-size", engineMax})
	}
	go a.Write((&Frame{Type: FrameEngineHello,
		Payload: KVPairs(kv...)}).Marshal())
	readThrough(t, a, FrameAgentHello)
	a.SetReadDeadline(time.Time{})
	ch := make(chan Frame, 64)
	go drainConnMax(a, ch, readMax)
	return a, ch
}

// verdictTable answers each request with the verdict stored under its
// id.
type verdictTable map[string]*Verdict

func (h verdictTable) Handle(_ context.Context, r *Request) (*Verdict,
	error) {
	return h[r.Fields["id"].(string)], nil
}

// askVerdict sends a NOTIFY for id on sid and returns its VERDICT.
func askVerdict(t *testing.T, a net.Conn, ch <-chan Frame, sid uint64,
	id string) Frame {
	t.Helper()
	go a.Write(idNotify(sid, 0, id).Marshal())
	f := awaitFrame(t, ch, FrameVerdict)
	if f.SID != sid {
		t.Fatalf("verdict sid %d, want %d", f.SID, sid)
	}
	return f
}

// oneVerdict fails unless a stream's frames are one VERDICT with FIN,
// and returns its fields as verdictKV does.
func oneVerdict(t *testing.T, frames []Frame) map[string]Value {
	t.Helper()
	if len(frames) != 1 || frames[0].Type != FrameVerdict ||
		frames[0].Flags != FlagFin {
		t.Fatalf("frames %+v, want one VERDICT with FIN", frames)
	}
	return verdictKV(t, frames[0])
}

// verdictKV decodes a VERDICT payload into a name -> value map.
func verdictKV(t *testing.T, f Frame) map[string]Value {
	t.Helper()
	pairs, err := ParseKV(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Value{}
	for _, p := range pairs {
		m[p.Name] = p.Value
	}
	return m
}

// wantFields fails unless the verdict carries exactly the named fields.
func wantFields(t *testing.T, id string, kv map[string]Value,
	names ...string) {
	t.Helper()
	if len(kv) != len(names) {
		t.Fatalf("%s: verdict fields %v, want exactly %v", id, kv, names)
	}
	for _, n := range names {
		if _, ok := kv[n]; !ok {
			t.Fatalf("%s: verdict fields %v lack %q", id, kv, n)
		}
	}
}

func bytesOf(n int) []byte { return []byte(strings.Repeat("b", n)) }

// denyBody is a Deny(403, "x") with an n-byte body.
func denyBody(n int) *Verdict {
	v := Deny(403, "x")
	v.Body = bytesOf(n)
	return v
}

// denyReason is a Deny(403) with an n-byte reason and no body: over the
// cap it has no page to stream and degrades.
func denyReason(n int) *Verdict {
	return Deny(403, strings.Repeat("x", n))
}

// askPage sends a NOTIFY for id on sid and returns the frames of its
// answer, checking the stream ends there.
func askPage(t *testing.T, a net.Conn, ch <-chan Frame, sid uint64,
	id string) []Frame {
	t.Helper()
	go a.Write(idNotify(sid, 0, id).Marshal())
	return sidFrames(t, a, ch, sid)
}

// The boundary is the engine's own measure: at sid 1 a Deny(403, "x")
// with a 16336-byte body is a 16384-byte frame and goes out unchanged;
// one more byte and the body streams as the deny page: the VERDICT
// keeps every other field (content type, reason, vars, cache-ttl,
// score) and the body follows in BODY frames. That is no degrade. At
// sid 129 the sid takes two varint bytes, so the body that fits is one
// byte shorter.
func TestVerdictFrameCapBoundary(t *testing.T) {
	big := denyBody(20000)
	big.ContentType = "text/html"
	big.Vars = map[string]string{"rule": "942100"}
	big.CacheTTL = 60
	big.Score = 7
	srv := &Server{Handler: verdictTable{
		"fit": denyBody(16336), "over": denyBody(16337), "big": big,
		"fit129": denyBody(16335), "over129": denyBody(16336)}}
	a, ch := capConn(t, srv, nil)

	f := askVerdict(t, a, ch, 1, "fit")
	if frameLen(f) != DefaultMaxFrame || f.Flags != FlagFin {
		t.Fatalf("fit: frame-len %d flags %#x, want %d and FIN",
			frameLen(f), f.Flags, DefaultMaxFrame)
	}
	kv := verdictKV(t, f)
	if b, _ := kv["body"].([]byte); len(b) != 16336 || kv["reason"] != "x" {
		t.Fatalf("fit: verdict changed: body %d bytes, reason %v",
			len(b), kv["reason"])
	}

	frames := askPage(t, a, ch, 1, "over")
	checkPage(t, frames, bytesOf(16337), DefaultMaxFrame)
	wantFields(t, "over", verdictKV(t, frames[0]), "action", "status",
		"reason", "body-stream")
	frames = askPage(t, a, ch, 1, "big")
	checkPage(t, frames, bytesOf(20000), DefaultMaxFrame)
	wantFields(t, "big", verdictKV(t, frames[0]), "action", "status",
		"content-type", "reason", "vars", "cache-ttl", "score",
		"body-stream")

	f = askVerdict(t, a, ch, 129, "fit129")
	if b, _ := verdictKV(t, f)["body"].([]byte); frameLen(f) !=
		DefaultMaxFrame || len(b) != 16335 {
		t.Fatalf("fit129: frame-len %d, body %d bytes", frameLen(f), len(b))
	}
	checkPage(t, askPage(t, a, ch, 129, "over129"), bytesOf(16336),
		DefaultMaxFrame)
	if got := srv.OversizeVerdicts(); got != 0 {
		t.Fatalf("OversizeVerdicts = %d, want 0", got)
	}
}

// An oversize verdict that is not a deny or a redirect cannot be cut
// down without changing what reaches upstream or the client: it
// becomes the agent-error deny 500, never cached. An allow whose
// replacement body is lost would otherwise pass the original.
func TestVerdictFrameCapAllowFailsClosed(t *testing.T) {
	huge := strings.Repeat("v", 20000)
	withTTL := func(v *Verdict) *Verdict { v.CacheTTL = 60; return v }
	table := verdictTable{
		"req-body": withTTL(&Verdict{Action: "allow", ReqBody: bytesOf(20000)}),
		"res-body": withTTL(&Verdict{Action: "allow", ResBody: bytesOf(20000)}),
		"vars": withTTL(&Verdict{Action: "allow",
			Vars: map[string]string{"echo": huge}}),
		"hdr-set": withTTL(&Verdict{Action: "allow",
			SetHeaders: map[string]string{"X-Echo": huge}}),
		"res-hdr-set": withTTL(&Verdict{Action: "allow",
			ResHeaders: map[string]string{"X-Echo": huge}}),
		"unknown": {Action: "tarpit", Reason: huge},
		"redirect-huge": {Action: "redirect", Status: 302,
			Location: "/" + huge},
	}
	srv := &Server{Handler: table}
	a, ch := capConn(t, srv, nil)
	n := uint64(0)
	for id := range table {
		f := askVerdict(t, a, ch, 1, id)
		n++
		if frameLen(f) > DefaultMaxFrame {
			t.Fatalf("%s: frame-len %d over the cap", id, frameLen(f))
		}
		if !isAgentError(t, f) {
			t.Fatalf("%s: verdict %v, want the agent-error deny 500", id,
				verdictKV(t, f))
		}
		wantFields(t, id, verdictKV(t, f), "action", "status", "reason")
		if got := srv.OversizeVerdicts(); got != n {
			t.Fatalf("%s: OversizeVerdicts = %d, want %d", id, got, n)
		}
	}
}

// An oversize redirect keeps its target: action, status and location.
func TestVerdictFrameCapRedirectKeepsLocation(t *testing.T) {
	srv := &Server{Handler: verdictTable{"r": {Action: "redirect",
		Status: 302, Location: "/login", Reason: strings.Repeat("r", 20000),
		CacheTTL: 30}}}
	a, ch := capConn(t, srv, nil)
	f := askVerdict(t, a, ch, 1, "r")
	if frameLen(f) > DefaultMaxFrame {
		t.Fatalf("frame-len %d over the cap", frameLen(f))
	}
	kv := verdictKV(t, f)
	wantFields(t, "r", kv, "action", "status", "location")
	if kv["action"] != "redirect" || kv["status"] != int64(302) ||
		kv["location"] != "/login" {
		t.Fatalf("verdict %v, want redirect 302 /login", kv)
	}
}

// An oversize redirect whose location the engine rejects (empty, or
// with CR, LF or NUL) cannot keep it: the engine would answer the
// reduced redirect with its fail policy, and on a held response
// `xngin_fail open` passes the original. It becomes the agent-error
// deny 500, on a request stream and on a held response alike.
func TestVerdictFrameCapRedirectBadLocationFailsClosed(t *testing.T) {
	huge := strings.Repeat("r", 20000)
	table := verdictTable{}
	for id, loc := range map[string]string{"none": "", "cr": "/a\rb",
		"lf": "/a\nb", "nul": "/a\x00b"} {
		table[id] = &Verdict{Action: "redirect", Status: 302,
			Location: loc, Reason: huge, CacheTTL: 30}
	}
	srv := &Server{Handler: table}
	a, ch := capConn(t, srv, nil)
	sid, n := uint64(0), uint64(0)
	for id := range table {
		for _, msg := range []string{"http-request", "http-response"} {
			sid += 2
			go a.Write((&Frame{Type: FrameNotify, SID: sid,
				Payload: notifyPayload(msg, Pair{"id", id})}).Marshal())
			f := awaitFrame(t, ch, FrameVerdict)
			what := id + " " + msg
			n++
			if f.SID != sid {
				t.Fatalf("%s: verdict sid %d, want %d", what, f.SID, sid)
			}
			if frameLen(f) > DefaultMaxFrame {
				t.Fatalf("%s: frame-len %d over the cap", what, frameLen(f))
			}
			if !isAgentError(t, f) {
				t.Fatalf("%s: verdict %v, want the agent-error deny 500",
					what, verdictKV(t, f))
			}
			wantFields(t, what, verdictKV(t, f), "action", "status",
				"reason")
			if got := srv.OversizeVerdicts(); got != n {
				t.Fatalf("%s: OversizeVerdicts = %d, want %d", what, got, n)
			}
		}
	}
}

func TestUsableLocation(t *testing.T) {
	for loc, want := range map[string]bool{"": false, "/": true,
		"https://example.com/x?y": true, "/a\rb": false, "/a\nb": false,
		"/a\x00b": false} {
		if got := usableLocation(loc); got != want {
			t.Fatalf("usableLocation(%q) = %v, want %v", loc, got, want)
		}
	}
}

// The send cap is min(engine HELLO max-frame-size, Server.MaxFrame);
// an engine HELLO without the field, or with 0, means 16384 (the
// other fallbacks: TestSendCapFallbacks). A deny whose body fits that
// cap goes inline; one byte more and the body streams as the deny page
// within it.
func TestVerdictFrameCapNegotiated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		engine    Value
		own       uint32
		wantLimit int
	}{
		{"engine-4096", uint64(4096), 0, 4096},
		{"engine-absent", nil, 0, DefaultMaxFrame},
		{"engine-0", uint64(0), 0, DefaultMaxFrame},
		{"own-2048", uint64(16384), 2048, 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the largest body whose frame still fits the limit
			at := tc.wantLimit
			for {
				p, _ := denyBody(at).marshal()
				if frameLen(Frame{SID: 1, Payload: p}) <= tc.wantLimit {
					break
				}
				at--
			}
			srv := &Server{MaxFrame: tc.own, Handler: verdictTable{
				"at": denyBody(at), "over": denyBody(at + 1)}}
			a, ch := capConn(t, srv, tc.engine)
			f := askVerdict(t, a, ch, 1, "at")
			if frameLen(f) != tc.wantLimit {
				t.Fatalf("at: frame-len %d, want %d", frameLen(f),
					tc.wantLimit)
			}
			if _, ok := verdictKV(t, f)["body"]; !ok {
				t.Fatal("at: body dropped below the cap")
			}
			checkPage(t, askPage(t, a, ch, 1, "over"), bytesOf(at+1),
				tc.wantLimit)
			if srv.OversizeVerdicts() != 0 {
				t.Fatalf("OversizeVerdicts = %d, want 0",
					srv.OversizeVerdicts())
			}
		})
	}
}

// The early-verdict and failed-callback paths share the check: an
// early deny that does not fit even without its body degrades like a
// final one.
func TestVerdictFrameCapEarly(t *testing.T) {
	v := denyReason(20000)
	v.Body = bytesOf(100)
	srv := &Server{Handler: earlyTable{v}}
	a, ch := capConn(t, srv, nil)
	go a.Write(idNotify(1, FlagNotifyHasBody, "e").Marshal())
	f := awaitFrame(t, ch, FrameVerdict)
	if frameLen(f) > DefaultMaxFrame {
		t.Fatalf("frame-len %d over the cap", frameLen(f))
	}
	wantFields(t, "early", verdictKV(t, f), "action", "status")
}

type earlyTable struct{ v *Verdict }

func (earlyTable) Handle(_ context.Context, _ *Request) (*Verdict, error) {
	return Allow(), nil
}

func (h earlyTable) EarlyVerdict(_ context.Context, _ *Request) (*Verdict,
	error) {
	return h.v, nil
}

// The degrade is logged with sid, action, frame-len, cap, what was
// sent and the counter total, at most once a minute; a verdict that
// fits is neither logged nor counted. sendVerdict is called directly
// on a bare write queue.
func TestVerdictFrameCapLogThrottled(t *testing.T) {
	send := func(srv *Server, vs map[uint64]*Verdict, sids ...uint64) []Frame {
		a, b := net.Pipe()
		ch := make(chan Frame, 8)
		go drainConn(a, ch)
		wq := newWriteQueue(b)
		for _, sid := range sids {
			srv.sendVerdict(wq, sid, &Request{}, vs[sid])
		}
		wq.close()
		b.Close()
		var got []Frame
		for f := range ch {
			got = append(got, f)
		}
		return got
	}

	logs := &lockedBuf{}
	srv := &Server{Logger: log.New(logs, "", 0)}
	got := send(srv, map[uint64]*Verdict{5: denyReason(20000),
		7: denyReason(20000), 9: denyBody(10)}, 5, 7, 9)
	out := logs.String()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("want one log line, got %q", out)
	}
	for _, want := range []string{
		"sid 5:",
		"deny verdict frame of 20041 bytes",
		"max-frame-size 16384",
		"sent deny 403 instead",
		"(1 oversize verdicts so far)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log line %q lacks %q", out, want)
		}
	}
	if srv.OversizeVerdicts() != 2 {
		t.Fatalf("OversizeVerdicts = %d, want 2", srv.OversizeVerdicts())
	}
	if len(got) != 3 {
		t.Fatalf("%d frames, want 3", len(got))
	}
	for i, sid := range []uint64{5, 7, 9} {
		if got[i].SID != sid || frameLen(got[i]) > DefaultMaxFrame {
			t.Fatalf("frame %d: sid %d frame-len %d, want sid %d within "+
				"the cap", i, got[i].SID, frameLen(got[i]), sid)
		}
	}

	// an agent's action is cut to one bounded line
	logs = &lockedBuf{}
	srv = &Server{Logger: log.New(logs, "", 0)}
	send(srv, map[uint64]*Verdict{1: {Action: "a\nb" +
		strings.Repeat("é", 20000)}}, 1)
	out = strings.TrimSuffix(logs.String(), "\n")
	if strings.Contains(out, "\n") {
		t.Fatalf("log line %q has a line break", out)
	}
	if !strings.HasPrefix(out, `xngin: sid 1: a\nb`) ||
		!strings.Contains(out, "... verdict frame of") || len(out) >= 1300 {
		t.Fatalf("log line not bounded: %d bytes, starts %q", len(out),
			out[:min(len(out), 40)])
	}

	// a Logger whose writer panics changes nothing of what is sent
	srv = &Server{Logger: log.New(failingWriter{func() {
		panic("writer")
	}}, "", 0)}
	got = send(srv, map[uint64]*Verdict{3: denyReason(20000)}, 3)
	if len(got) != 1 || got[0].SID != 3 {
		t.Fatalf("frames: %+v, want one VERDICT for sid 3", got)
	}
	if action, status, _ := verdictOf(t, got[0]); action != "deny" ||
		status != 403 {
		t.Fatalf("sent %s %d, want deny 403", action, status)
	}
}

// failingWriter is a log writer that calls fail on every write.
type failingWriter struct{ fail func() }

func (w failingWriter) Write(p []byte) (int, error) {
	w.fail()
	return len(p), nil
}

// A Logger that panics or calls runtime.Goexit while it logs a
// degraded verdict neither replaces the verdict nor gets the stream a
// second one: streamTask sends the deny 403 alone.
func TestVerdictFrameCapFailingLogger(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func()
	}{
		{"panic", func() { panic("writer") }},
		{"goexit", runtime.Goexit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{Logger: log.New(failingWriter{tc.fail}, "", 0),
				Handler: fixedVerdict(denyReason(20000))}
			got := runStreamTask(srv, openStream(false))
			if len(got) != 1 || got[0].Type != FrameVerdict ||
				got[0].SID != 1 {
				t.Fatalf("frames: %+v, want one VERDICT for sid 1", got)
			}
			if action, status, _ := verdictOf(t, got[0]); action !=
				"deny" || status != 403 {
				t.Fatalf("sent %s %d, want deny 403", action, status)
			}
			if srv.OversizeVerdicts() != 1 {
				t.Fatalf("OversizeVerdicts = %d, want 1",
					srv.OversizeVerdicts())
			}
		})
	}
}

// A CONTROL frame over a conn's cap is never queued there: PushControl
// returns an error and the conn sees nothing of it.
func TestPushControlOverCap(t *testing.T) {
	srv := &Server{Handler: verdictTable{"ok": Allow()}}
	a, ch := capConn(t, srv, uint64(4096))
	err := srv.PushControl(ControlOp{Op: "cache-drop",
		Key: strings.Repeat("k", 5000)})
	if err == nil {
		t.Fatal("PushControl over the cap returned nil")
	}
	if !strings.Contains(err.Error(), "max-frame-size") {
		t.Fatalf("error %q does not name max-frame-size", err)
	}
	// the next frame on the conn is the verdict, not the CONTROL
	verdictFirst(t, a, ch)
	// one that fits still goes out
	if err := srv.PushControl(ControlOp{Op: "cache-drop",
		Key: strings.Repeat("k", 3000)}); err != nil {
		t.Fatal(err)
	}
	if f := awaitFrame(t, ch, FrameControl); frameLen(f) > 4096 {
		t.Fatalf("CONTROL frame-len %d over the cap", frameLen(f))
	}
}

// With conns of different caps, PushControl queues the op where it
// fits, skips the others and still returns an error naming how many.
func TestPushControlOverCapPartial(t *testing.T) {
	srv := &Server{Handler: verdictTable{"ok": Allow()}}
	small, smallCh := capConn(t, srv, uint64(4096))
	_, bigCh := capConn(t, srv, uint64(16384))
	err := srv.PushControl(ControlOp{Op: "cache-drop",
		Key: strings.Repeat("k", 5000)})
	if err == nil || !strings.Contains(err.Error(), "on 1 of 2 engine") {
		t.Fatalf("PushControl error %v, want one naming 1 of 2", err)
	}
	if f := awaitFrame(t, bigCh, FrameControl); frameLen(f) <= 4096 {
		t.Fatalf("CONTROL frame-len %d, want over 4096", frameLen(f))
	}
	verdictFirst(t, small, smallCh)
}

// A conn joins PushControl only after its handshake: a push before
// the ENGINE_HELLO finds no conn and queues nothing, and pushes that
// race the hello never put a CONTROL ahead of the AGENT_HELLO or over
// the cap the hello lowers.
func TestPushControlDuringHandshake(t *testing.T) {
	srv := &Server{Handler: verdictTable{"ok": Allow()}}
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close() })
	go srv.serveConn(b)
	ch := make(chan Frame, 64)
	go drainConn(a, ch)

	big := ControlOp{Op: "cache-drop", Key: strings.Repeat("k", 5000)}
	small := ControlOp{Op: "cache-drop", Key: "k"}
	err := srv.PushControl(big)
	if err == nil || !strings.Contains(err.Error(), "no engine connections") {
		t.Fatalf("PushControl before the hello: err=%v", err)
	}

	stop := make(chan struct{})
	pushed := make(chan struct{})
	go func() {
		defer close(pushed)
		for {
			select {
			case <-stop:
				return
			default:
			}
			srv.PushControl(big)
			srv.PushControl(small)
		}
	}()
	var once sync.Once
	stopPush := func() {
		once.Do(func() {
			close(stop)
			<-pushed
		})
	}
	defer stopPush()
	go a.Write((&Frame{Type: FrameEngineHello, Payload: KVPairs(
		Pair{"version", uint32(Version)},
		Pair{"max-frame-size", uint64(4096)})}).Marshal())

	next := func() Frame {
		t.Helper()
		select {
		case f := <-ch:
			if f.Type == FrameControl && frameLen(f) > 4096 {
				t.Fatalf("CONTROL frame-len %d over the cap", frameLen(f))
			}
			return f
		case <-time.After(2 * time.Second):
			t.Fatal("no frame")
		}
		return Frame{}
	}
	if f := next(); f.Type != FrameAgentHello {
		t.Fatalf("frame type %x (len %d) before the AGENT_HELLO", f.Type,
			frameLen(f))
	}
	// a CONTROL got through after the hello; then every frame up to a
	// verdict is checked against the cap
	for next().Type != FrameControl {
	}
	stopPush()
	go a.Write(idNotify(1, 0, "ok").Marshal())
	for next().Type != FrameVerdict {
	}
}

// verdictFirst sends a NOTIFY for "ok" on sid 1 and fails unless the
// next frame the conn sees is its verdict: nothing was queued before.
func verdictFirst(t *testing.T, a net.Conn, ch <-chan Frame) {
	t.Helper()
	go a.Write(idNotify(1, 0, "ok").Marshal())
	select {
	case f := <-ch:
		if f.Type != FrameVerdict {
			t.Fatalf("frame type %x (len %d) before the verdict", f.Type,
				frameLen(f))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no verdict")
	}
}

// The send cap falls back to 16384 on anything but a non-zero UINT64
// max-frame-size (SPEC types it so; the engine encodes a UINT), and on
// a HELLO that does not decode; the agent's own cap still bounds it. An
// entry of a reserved type counts as absent.
func TestSendCapFallbacks(t *testing.T) {
	hello := func(v Value) []byte {
		return KVPairs(Pair{"version", uint32(Version)},
			Pair{"max-frame-size", v})
	}
	reserved := reservedEntry("max-frame-size")
	for _, tc := range []struct {
		name  string
		hello []byte
		own   uint32
		want  uint32
	}{
		{"uint", hello(uint64(4096)), 16384, 4096},
		{"int", hello(int64(1500)), 16384, 16384},
		{"negative int", hello(int64(-1)), 16384, 16384},
		{"str", hello("x"), 16384, 16384},
		{"reserved type before", cat(reserved, hello(uint64(4096))), 16384,
			4096},
		{"reserved type after", cat(hello(uint64(4096)), reserved), 16384,
			4096},
		{"reserved type only", cat(KVPairs(Pair{"version",
			uint32(Version)}), reserved), 16384, 16384},
		{"malformed", []byte{0xff, 0xff, 0xff}, 16384, 16384},
		{"malformed, own 2048", []byte{0xff, 0xff, 0xff}, 2048, 2048},
	} {
		if got := negotiatedCap(tc.hello, tc.own); got != tc.want {
			t.Errorf("%s: negotiatedCap = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// An oversize allow first drops Reason and Score (and cache-ttl),
// which set only log variables: what it changes still goes out. Still
// too big, it fails closed.
func TestVerdictFrameCapAllowDropsReasonScore(t *testing.T) {
	info := &Verdict{Action: "allow", Reason: strings.Repeat("r", 20000),
		Score: 9, CacheTTL: 60, Vars: map[string]string{"rule": "942100"}}
	both := *info
	both.ReqBody = bytesOf(20000)
	srv := &Server{Handler: verdictTable{"info": info, "both": &both}}
	a, ch := capConn(t, srv, nil)
	kv := verdictKV(t, askVerdict(t, a, ch, 1, "info"))
	wantFields(t, "info", kv, "action", "vars")
	if kv["action"] != "allow" {
		t.Fatalf("info: verdict %v, want allow", kv)
	}
	if f := askVerdict(t, a, ch, 1, "both"); !isAgentError(t, f) {
		t.Fatalf("both: verdict %v, want the agent-error deny 500",
			verdictKV(t, f))
	}
	if got := srv.OversizeVerdicts(); got != 2 {
		t.Fatalf("OversizeVerdicts = %d, want 2", got)
	}
}

// An oversize deny without a status (here its reason does not fit)
// degrades to a bare deny: no status field, so the engine answers its
// default 403.
func TestVerdictFrameCapDenyDefaultStatus(t *testing.T) {
	srv := &Server{Handler: verdictTable{"d": {Action: "deny",
		Reason: strings.Repeat("r", 20000)}}}
	a, ch := capConn(t, srv, nil)
	kv := verdictKV(t, askVerdict(t, a, ch, 1, "d"))
	wantFields(t, "d", kv, "action")
	if kv["action"] != "deny" {
		t.Fatalf("verdict %v, want deny", kv)
	}
}

// A body-carrying stream's verdict from Handle (after LAST) goes
// through the same check: an oversize deny streams its page, one that
// does not fit even without its body degrades.
func TestVerdictFrameCapAfterBody(t *testing.T) {
	still := denyReason(20000)
	still.Body = bytesOf(100)
	srv := &Server{Handler: verdictTable{"b": denyBody(20000),
		"s": still}}
	a, ch := capConn(t, srv, nil)
	ask := func(sid uint64, id string) []Frame {
		go func() {
			a.Write(idNotify(sid, FlagNotifyHasBody, id).Marshal())
			a.Write((&Frame{Type: FrameBody, Flags: FlagBodyLast,
				SID: sid, Payload: []byte("a")}).Marshal())
		}()
		return sidFrames(t, a, ch, sid)
	}
	checkPage(t, ask(1, "b"), bytesOf(20000), DefaultMaxFrame)
	frames := ask(3, "s")
	if len(frames) != 1 {
		t.Fatalf("%d frames, want one VERDICT", len(frames))
	}
	kv := verdictKV(t, frames[0])
	wantFields(t, "after body", kv, "action", "status")
	if kv["status"] != int64(403) || srv.OversizeVerdicts() != 1 {
		t.Fatalf("verdict %v, OversizeVerdicts %d", kv,
			srv.OversizeVerdicts())
	}
}

// A log line names what was sent; an allow says what it lost and a
// deny without status that the engine's default applies.
func TestOversizeSentLabel(t *testing.T) {
	for v, want := range map[*Verdict]string{
		Deny(403, "x"):                    "deny 403",
		agentError():                      "deny 500",
		{Action: "deny"}:                  "deny (default status)",
		{Action: "allow"}:                 "allow without reason and score",
		{Action: "redirect", Status: 302}: "redirect 302",
	} {
		if got := sentLabel(v); got != want {
			t.Errorf("sentLabel(%+v) = %q, want %q", v, got, want)
		}
	}
}

// A NOTIFY's headers-truncated sets HeadersTruncated as body-truncated
// sets BodyTruncated: the last BOOL counts, other types are ignored,
// and neither lands in Fields. headers-dropped stays a raw field.
func TestParseNotifyHeadersTruncated(t *testing.T) {
	ht := func(v Value) Pair { return Pair{"headers-truncated", v} }
	hd := Pair{"headers-dropped", "cookie,x-pad"}
	cases := []struct {
		kvs     []Pair
		want    bool
		dropped string
	}{
		{nil, false, ""},
		{[]Pair{ht(true), hd}, true, "cookie,x-pad"},
		{[]Pair{ht(true), ht(false)}, false, ""},
		{[]Pair{ht(false), ht(true)}, true, ""},
		{[]Pair{ht(int64(1))}, false, ""},
		{[]Pair{ht("true")}, false, ""},
	}
	for i, c := range cases {
		kvs := append([]Pair{{"uri", "/h"}}, c.kvs...)
		r, err := parseNotify(notifyPayload("http-request", kvs...))
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if r.HeadersTruncated != c.want || r.BodyTruncated {
			t.Fatalf("case %d: HeadersTruncated %v BodyTruncated %v, want %v false",
				i, r.HeadersTruncated, r.BodyTruncated, c.want)
		}
		if _, ok := r.Fields["headers-truncated"]; ok {
			t.Fatalf("case %d: headers-truncated left in Fields", i)
		}
		if got := r.Get("headers-dropped"); got != c.dropped {
			t.Fatalf("case %d: headers-dropped %q, want %q", i, got, c.dropped)
		}
	}
}

// The handler gets HeadersTruncated on a buffered request too.
func TestHandlerSeesHeadersTruncated(t *testing.T) {
	seen := make(chan *Request, 1)
	h := HandlerFunc(func(_ context.Context, r *Request) (*Verdict, error) {
		seen <- r
		return Allow(), nil
	})
	a, ch, _ := tapConn(t, &Server{Handler: h})
	send(t, a, &Frame{Type: FrameNotify, Flags: FlagNotifyHasBody, SID: 1,
		Payload: notifyPayload("http-request", Pair{"uri", "/b"},
			Pair{"headers-truncated", true},
			Pair{"headers-dropped", "x-pad"})})
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("x")})
	select {
	case r := <-seen:
		if !r.HeadersTruncated || r.BodyTruncated ||
			r.Get("headers-dropped") != "x-pad" || string(r.Body) != "x" {
			t.Fatalf("handler saw %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no handler call")
	}
	awaitFrame(t, ch, FrameVerdict)
}

// A NOTIFY with entries of reserved types, top level and in headers, is
// served: the handler gets every other field and its verdict goes out.
func TestNotifyReservedTypesServed(t *testing.T) {
	seen := make(chan *Request, 1)
	h := HandlerFunc(func(_ context.Context, r *Request) (*Verdict, error) {
		seen <- r
		return &Verdict{Action: "deny", Status: 418}, nil
	})
	a, ch, _ := tapConn(t, &Server{Handler: h})
	headers := cat(reservedEntry("x-a"), KVPairs(Pair{"x-a", "1"}),
		reservedEntry(""), KVPairs(Pair{"x-b", "2"}), reservedEntry("x-c"))
	send(t, a, &Frame{Type: FrameNotify, SID: 1, Payload: cat(
		notifyPayload("http-request"), reservedEntry(""),
		KVPairs(Pair{"uri", "/r"}), reservedEntry("uri"),
		lenEntry("headers", VTKVL, headers),
		KVPairs(Pair{"method", "GET"}), reservedEntry("later"))})

	f := awaitFrame(t, ch, FrameVerdict)
	if action, status, _ := verdictOf(t, f); f.SID != 1 ||
		action != "deny" || status != 418 {
		t.Fatalf("sid %d: verdict %s %d, want sid 1 deny 418", f.SID, action,
			status)
	}
	r := <-seen
	fields := map[string]Value{"uri": "/r", "method": "GET"}
	header := map[string][]string{"x-a": {"1"}, "x-b": {"2"}}
	if r.Msg != "http-request" || !reflect.DeepEqual(r.Fields, fields) ||
		!reflect.DeepEqual(r.Header, header) {
		t.Fatalf("handler saw %q %v %v, want fields %v header %v", r.Msg,
			r.Fields, r.Header, fields, header)
	}
}
