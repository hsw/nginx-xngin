package xngin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Request is one NOTIFY stream delivered to a Handler.
//
// An "http-response" NOTIFY flagged ASYNC is a response tap (SPEC
// §4.5.1): the engine copies the body without waiting for the agent.
// Its stream ends with BODY LAST or LAST|TRUNCATED (Handle runs then),
// with the NOTIFY alone when the response has no body (Handle runs at
// once), with ABORT (no Handle call), or with no further frame after
// the agent's verdict or a conn failure. A verdict is optional and only
// stops the copy: a non-nil EarlyVerdict does that; the verdict Handle
// returns comes after the copy ended, and the engine ignores it.
type Request struct {
	// Msg is the NOTIFY message name: "http-request", or
	// "http-response" (response inspection or a tap).
	Msg string
	// Fields are the flat KV fields of the NOTIFY message.
	Fields map[string]Value
	// Header multi-map (lowercased names -> values).
	Header map[string][]string
	// Body chunks accumulated so far (nil unless HAS_BODY).
	Body []byte
	// Async is true when the engine flagged NOTIFY ASYNC.
	Async bool
	// FullBody is true when the engine flagged NOTIFY FULL_BODY: the
	// BODY frames carry the upstream body from byte 0, not the Range
	// window the client gets (status 206); content-length and body-len
	// give the full upstream length (SPEC §4.5.1).
	FullBody bool
	// BodyTruncated reports the body is not complete: the NOTIFY
	// carried body-truncated (over xngin_body_max, or no capture ran at
	// all, so Body may be empty; SPEC §4.1), or the last BODY frame was
	// LAST|TRUNCATED (Body is a prefix: over the cap or, in a response
	// tap, the copy stopped early, SPEC §4.5.1). An agent with body
	// rules SHOULD treat it as a deny signal (SPEC §4.2).
	BodyTruncated bool
}

// Get returns a string field or "".
func (r *Request) Get(name string) string {
	if s, ok := r.Fields[name].(string); ok {
		return s
	}
	return ""
}

// GetIP returns an IP field as net.IP or nil.
func (r *Request) GetIP(name string) net.IP {
	ip, _ := r.Fields[name].(net.IP)
	return ip
}

// Verdict is the agent's decision for one stream.
type Verdict struct {
	Action      string            // "allow" | "deny" | "redirect" (required)
	Status      int               // deny status (0 -> engine default 403)
	Body        []byte            // optional deny body
	ContentType string            // for Body
	Location    string            // for redirect
	SetHeaders  map[string]string // applied to upstream request
	UnsetHeader []string
	// ReqBody replaces the request body forwarded upstream (non-nil to
	// send; requires the engine captured the body). With BodyStream on
	// an http-request stream it is streamed as BODY frames instead.
	ReqBody []byte
	// ReqURI rewrites the request target forwarded upstream:
	// "/path[?args]" in escaped form, applied like nginx's
	// "rewrite ... break" — no '?' keeps the request's args,
	// "/path?" clears them (SPEC §6). Non-empty to send.
	ReqURI string
	// ReqArgs replaces the query string forwarded upstream (no leading
	// '?'; a pointer because an empty string is meaningful: it clears
	// the query). Non-nil to send; ReqURI wins over it when both are
	// set.
	ReqArgs *string
	// ResHeaders are applied to the client-bound response headers.
	ResHeaders map[string]string
	// ResUnsetHeaders removes client-bound response headers.
	ResUnsetHeaders []string
	// ResBody replaces the response body (non-nil to send). With
	// BodyStream on an http-response stream it is streamed as BODY
	// frames instead.
	ResBody  []byte
	Vars     map[string]string // exposed as $xngin_<name>
	CacheTTL uint32            // >0 lets engine cache this verdict
	// BodyStream sends the replacement body as BODY frames after the
	// VERDICT instead of inline in it: the path for a replacement
	// larger than one frame. On an allow the SDK takes the body from
	// ReqBody on an http-request stream and from ResBody on an
	// http-response stream, leaves that field out of the VERDICT, and
	// sends the bytes in frames within max-frame-size, LAST on the
	// final one (an empty body is one empty LAST frame). The body is
	// copied once into the frames. With that field nil the verdict is a
	// handler bug: the SDK logs it (Server.Logger) and answers
	// Deny(500, "agent error"), as for a failed callback. On an async
	// step or a response tap, and on a verdict other than allow, the
	// engine reads no BODY frames: the SDK drops the flag and that
	// field there.
	//
	// The engine applies the replacement only when it fits
	// xngin_body_max (request) or xngin_res_body_max (response), 64 KiB
	// by default — over it the engine sends ABORT and answers 503 — and
	// on the request stream only under xngin_body_replace on (the
	// default; off passes the original). The request stream needs
	// xngin_body_inspect on and a request with a body, otherwise the
	// engine answers 503 (the verdict voided the original); the
	// response stream needs xngin_response on. An ABORT from the
	// engine mid-replacement needs nothing from the handler: the engine
	// drops the remaining frames.
	BodyStream bool
	Reason     string
	Score      int64
}

// Allow is a shorthand allow verdict.
func Allow() *Verdict { return &Verdict{Action: "allow"} }

// Deny is a shorthand deny verdict.
func Deny(status int, reason string) *Verdict {
	return &Verdict{Action: "deny", Status: status, Reason: reason}
}

func (v *Verdict) marshal() ([]byte, error) {
	return v.marshalInto(nil)
}

// marshalInto encodes the verdict KV payload onto dst, for callers
// supplying a pooled buffer.
func (v *Verdict) marshalInto(out []byte) ([]byte, error) {
	var err error
	put := func(name string, val Value) {
		if err == nil {
			out, err = appendKV(out, name, val)
		}
	}
	put("action", v.Action)
	if v.Status != 0 {
		put("status", int32(v.Status))
	}
	if len(v.Body) > 0 {
		put("body", v.Body)
	}
	if v.ContentType != "" {
		put("content-type", v.ContentType)
	}
	if v.Location != "" {
		put("location", v.Location)
	}
	if len(v.SetHeaders) > 0 {
		put("hdr-set", KVMap(anyMap(v.SetHeaders)))
	}
	if len(v.UnsetHeader) > 0 {
		put("hdr-unset", v.UnsetHeader)
	}
	if v.ReqBody != nil {
		put("req-body", v.ReqBody)
	}
	if v.ReqURI != "" {
		put("req-uri", v.ReqURI)
	}
	if v.ReqArgs != nil {
		put("req-args", *v.ReqArgs)
	}
	if len(v.ResHeaders) > 0 {
		put("res-hdr-set", KVMap(anyMap(v.ResHeaders)))
	}
	if len(v.ResUnsetHeaders) > 0 {
		put("res-hdr-unset", v.ResUnsetHeaders)
	}
	if v.ResBody != nil {
		put("res-body", v.ResBody)
	}
	if len(v.Vars) > 0 {
		put("vars", KVMap(anyMap(v.Vars)))
	}
	if v.CacheTTL > 0 {
		put("cache-ttl", v.CacheTTL)
	}
	if v.BodyStream {
		put("body-stream", uint32(1))
	}
	if v.Reason != "" {
		put("reason", v.Reason)
	}
	if v.Score != 0 {
		put("score", v.Score)
	}
	return out, err
}

func anyMap(m map[string]string) map[string]Value {
	out := make(map[string]Value, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Handler decides one request. It must be safe for concurrent use;
// each stream is handled in its own goroutine. A panic in Handle or
// EarlyVerdict (or a runtime.Goexit there) fails only its stream: it is
// answered Deny(500, "agent error") whatever the engine's fail policy,
// then logged through Server.Logger, and the conn and the process stay
// up. The engine applies that verdict as any other: an async request
// inspection only logs it, and a response tap only stops its copy.
// Goroutines a handler starts itself are not covered.
type Handler interface {
	Handle(ctx context.Context, req *Request) (*Verdict, error)
}

// EarlyHandler is an optional interface a Handler may implement to
// answer a stream before its request body finishes uploading
// (SPEC §4.2). It is called once per NOTIFY that carries HAS_BODY, on
// the stream's own goroutine — a slow EarlyVerdict cannot stall the
// connection's read loop. A non-nil verdict is sent immediately and the
// stream is closed (the engine stops sending BODY); nil keeps
// accumulating BODY frames and calls Handle at LAST, as today.
// req.Body is always empty at this point. It also fires for a response
// tap with a body, where a non-nil verdict stops the engine's copy.
type EarlyHandler interface {
	EarlyVerdict(ctx context.Context, req *Request) (*Verdict, error)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, req *Request) (*Verdict, error)

func (f HandlerFunc) Handle(ctx context.Context, r *Request) (*Verdict, error) {
	return f(ctx, r)
}

// DefaultMaxStreams is the AGENT_HELLO max-streams when
// Server.MaxStreams is 0: the engine's default, so a conn can keep
// that many response taps open at once.
const DefaultMaxStreams = 4096

// Server is an XNAP agent server.
type Server struct {
	Handler Handler
	AgentID string
	// MaxStreams is the AGENT_HELLO max-streams (0: DefaultMaxStreams).
	// The engine uses the smaller of this and its own max_streams.
	MaxStreams uint32
	MaxFrame   uint32
	// TLSConfig enables TLS (optionally mutual) on the listener — the
	// engine connects as the TLS client. Build it with TLSConfig().
	TLSConfig *tls.Config
	// Logger gets errors and recovered panics: one line per panic,
	// with its stack at most once a minute. A panic value is logged by
	// its text when it is a string or an error (line breaks escaped),
	// else by its type only. Writes are synchronous, so a Logger must not block: one that does
	// stalls the code that logs (a panicking stream logs after its
	// verdict and its release).
	// nil -> silent, panic logs included: a panic value's Error method
	// is then never called.
	Logger *log.Logger

	connsMu sync.Mutex
	conns   map[*writeQueue]struct{}

	panicStackAt atomic.Int64 // unix ns of the last panic stack logged
}

// panicStackEvery spaces out the stacks of recovered panics: a request
// that trips a handler bug can be repeated at will, and each stack is a
// multi-KB log line. The one-line message is logged for every panic.
const panicStackEvery = time.Minute

// logPanic logs a recovered panic: the message every time, with the
// goroutine's stack at most once per panicStackEvery. Call it from the
// recovering deferred function, after the stream's verdict went out:
// the panicking frames are still on the stack there. A Logger that
// panics in turn is ignored: a recovered panic must not become a crash.
func (s *Server) logPanic(format string, args ...any) {
	if s.Logger == nil {
		return
	}
	defer func() { _ = recover() }()
	now := time.Now().UnixNano()
	last := s.panicStackAt.Load()
	if (last != 0 && now-last < int64(panicStackEvery)) ||
		!s.panicStackAt.CompareAndSwap(last, now) {
		s.Logger.Printf(format, args...)
		return
	}
	s.Logger.Printf(format+"\n%s",
		append(args[:len(args):len(args)], debug.Stack())...)
}

// panicTextMax bounds a panic message in a log line.
const panicTextMax = 1024

// panicText renders a recovered panic value for a log line without
// formatting it with %v: fmt walks a self-referential slice or map, or
// a String method that formats its own receiver, until the stack
// overflows — a fatal error no recover stops. A string is logged as
// is, an error by its Error method; any other value by its type only.
// The text is one line (logText). An Error method that panics, with
// nil under GODEBUG=panicnil=1 too, leaves its type and "Error
// panicked"; one that never returns or recurses is not caught, as in
// any other log line that prints that error.
func panicText(v any) (text string) {
	switch x := v.(type) {
	case string:
		return logText(x)
	case error:
		// set before Error runs: if it does not return, this stays
		text = fmt.Sprintf("%T (Error panicked)", x)
		defer func() { _ = recover() }()
		return logText(x.Error())
	default:
		return fmt.Sprintf("value of type %T", v)
	}
}

// logLineBreaks escapes the line breaks of a log text.
var logLineBreaks = strings.NewReplacer("\r", `\r`, "\n", `\n`)

// logText makes a caller-supplied text one bounded log line: cut to
// panicTextMax bytes (at a rune boundary, "..." appended), then CR and
// LF escaped as \r and \n, so one message cannot pass for several.
func logText(text string) string {
	if len(text) > panicTextMax {
		i := panicTextMax
		for i > 0 && !utf8.RuneStart(text[i]) {
			i--
		}
		text = text[:i] + "..."
	}
	return logLineBreaks.Replace(text)
}

// agentError is the verdict for a stream whose callback failed: it
// returned an error, panicked or called runtime.Goexit.
func agentError() *Verdict { return Deny(500, "agent error") }

// acceptPause is how long Serve waits after a temporary accept error.
// Out of descriptors (EMFILE, ENFILE), every accept fails until
// something is freed, so retrying at once would spin.
const acceptPause = 100 * time.Millisecond

// Serve accepts XNAP connections on l until it is closed, and returns
// the error that ended it. A temporary accept error (one whose
// Temporary method says so, as EMFILE and ENFILE do) does not end it:
// the first of a run is logged, and Serve waits 100 ms before the next
// accept, as net/http does. Any other error is returned.
func (s *Server) Serve(l net.Listener) error {
	failing := false
	for {
		c, err := l.Accept()
		if err != nil {
			var t interface{ Temporary() bool }
			if errors.Is(err, net.ErrClosed) || !errors.As(err, &t) || !t.Temporary() {
				return err
			}
			if !failing && s.Logger != nil {
				s.Logger.Printf("xngin: accept: %v; retrying every %v", err, acceptPause)
			}
			failing = true
			time.Sleep(acceptPause)
			continue
		}
		failing = false
		go s.serveConn(c)
	}
}

// ListenAndServe is a convenience for "unix:/path", "tcp:port" or
// "tcp:host:port" listen addresses.
func (s *Server) ListenAndServe(addr string) error {
	var (
		l   net.Listener
		err error
	)
	switch {
	case strings.HasPrefix(addr, "unix:"):
		l, err = net.Listen("unix", addr[5:])
	case strings.HasPrefix(addr, "tcp:"):
		l, err = net.Listen("tcp", addr[4:])
	default:
		l, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return err
	}
	return s.Serve(l)
}

type streamState struct {
	req      *Request
	ctx      context.Context
	cancel   context.CancelFunc
	body     []byte // raw accumulation; lands in req.Body at LAST
	trunc    bool
	bodyDone bool          // LAST seen: body is now read-only
	done     chan struct{} // closed at LAST; wakes the stream task
	decided  bool          // early verdict sent; BODY is ignored
}

// marshalPool recycles VERDICT/PONG/HELLO wire buffers: the writer
// goroutine returns each buffer after it hits the socket.
var marshalPool = sync.Pool{New: func() any {
	return make([]byte, 0, 512)
}}

// marshalBuf encodes f into a pooled buffer; callers hand the buffer to
// wq.enqueue (or return it to the pool themselves).
func marshalBuf(f *Frame) []byte {
	return appendFrame(marshalPool.Get().([]byte)[:0], f)
}

// writeQueue owns the conn's write side. The `writing` flag is a
// single-writer claim taken atomically under mu: an uncontended
// producer writes its frame inline (no scheduler hop), while a
// producer that finds a write in flight or queued work appends to the
// queue for the writer goroutine to batch into one net.Buffers writev.
type writeQueue struct {
	c        net.Conn
	mu       sync.Mutex
	queue    [][]byte
	wake     chan struct{}
	stop     chan struct{}
	finished chan struct{}
	closed   bool
	writing  bool
}

func newWriteQueue(c net.Conn) *writeQueue {
	q := &writeQueue{
		c:        c,
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		finished: make(chan struct{}),
	}
	go q.run()
	return q
}

// enqueue queues one frame; an uncontended producer writes it inline.
func (q *writeQueue) enqueue(b []byte) { q.push(b, nil) }

// enqueueAll queues bufs as one batch: no other producer's frame lands
// between them. Like enqueue, an uncontended producer writes them
// inline, here as one ordered net.Buffers write.
func (q *writeQueue) enqueueAll(bufs [][]byte) { q.push(nil, bufs) }

// push queues one frame b (batch nil) or a batch, the convention of
// write; enqueue passes b alone so its hot path allocates no slice.
func (q *writeQueue) push(b []byte, batch [][]byte) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		if batch == nil {
			marshalPool.Put(b[:0])
		}
		for _, b := range batch {
			marshalPool.Put(b[:0])
		}
		return
	}
	if len(q.queue) == 0 && !q.writing {
		// fast path: take the claim and write inline — the frames are
		// ordered first because the queue is empty.
		q.writing = true
		q.mu.Unlock()
		q.write(b, batch)
		return
	}
	if batch == nil {
		q.queue = append(q.queue, b)
	} else {
		q.queue = append(q.queue, batch...)
	}
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *writeQueue) run() {
	defer close(q.finished)
	for {
		select {
		case <-q.stop:
			return
		case <-q.wake:
		}
		q.mu.Lock()
		if q.writing || len(q.queue) == 0 {
			// someone holds the claim; when it is released it
			// re-signals wake if work is pending
			q.mu.Unlock()
			continue
		}
		q.writing = true
		batch := q.queue
		q.queue = nil
		q.mu.Unlock()

		var ok bool
		if len(batch) == 1 {
			ok = q.write(batch[0], nil)
		} else {
			ok = q.write(nil, batch)
		}
		if !ok {
			return
		}
	}
}

// write writes one frame b, or a batch when batch is not nil, under
// the writer claim the caller took, then returns the buffers to the
// pool and releases the claim. The conn is the caller's (Serve takes
// any net.Listener), so all of that is deferred: a Write that panics
// (with nil under GODEBUG=panicnil=1 too) or calls runtime.Goexit is a
// failed write, not a crash or a claim left set that strands every
// later frame. A failed write shuts the queue before the claim is
// released — it may have left part of a frame on the wire, so no
// other frame may follow it — and closes the conn so serveConn
// returns. write reports whether the write succeeded.
func (q *writeQueue) write(b []byte, batch [][]byte) (ok bool) {
	defer func() {
		_ = recover()
		if batch == nil {
			marshalPool.Put(b[:0])
		}
		for _, b := range batch {
			marshalPool.Put(b[:0])
		}
		q.mu.Lock()
		q.writing = false
		if !ok {
			q.shutLocked()
		} else if len(q.queue) > 0 {
			// run() may have skipped a wake while the claim was held
			select {
			case q.wake <- struct{}{}:
			default:
			}
		}
		q.mu.Unlock()
		if !ok {
			closeConn(q.c)
		}
	}()
	var err error
	if batch == nil {
		_, err = q.c.Write(b)
	} else {
		// WriteTo consumes the slice it is given; pass a copy so the
		// originals stay whole for the pool return.
		v := make(net.Buffers, len(batch))
		copy(v, batch)
		_, err = v.WriteTo(q.c)
	}
	ok = err == nil
	return ok
}

// shutLocked closes the queue, q.mu held: queued frames are dropped,
// later enqueues drop theirs, and run() stops. A failed write calls it
// before it releases the writer claim (write).
func (q *writeQueue) shutLocked() {
	if q.closed {
		return
	}
	q.closed = true
	for _, b := range q.queue {
		marshalPool.Put(b[:0])
	}
	q.queue = nil
	close(q.stop)
}

func (q *writeQueue) close() {
	q.mu.Lock()
	q.shutLocked()
	q.mu.Unlock()
	<-q.finished
}

// closeConn closes a conn the caller's net.Listener gave. A Close that
// does not return (it panics, with nil under GODEBUG=panicnil=1 too,
// or calls runtime.Goexit) may have left the transport open, with
// serveConn blocked in Read on it: the conn's deadline is then set to
// now, best effort, which fails that Read and any Write.
func closeConn(c net.Conn) {
	closed := false
	defer func() {
		_ = recover()
		if !closed {
			defer func() { _ = recover() }()
			c.SetDeadline(time.Now())
		}
	}()
	c.Close()
	closed = true
}

// remoteAddr names a conn in a log line (logText); "unknown" when its
// RemoteAddr is nil or RemoteAddr or String panics.
func remoteAddr(c net.Conn) (addr string) {
	addr = "unknown"
	defer func() { _ = recover() }()
	return logText(c.RemoteAddr().String())
}

func (s *Server) serveConn(c net.Conn) {
	defer closeConn(c)
	defer func() {
		// the log arguments call into the caller's conn: only build
		// them when there is a Logger
		if r := recover(); r != nil && s.Logger != nil {
			s.logPanic("xngin: connection %s: panic: %s",
				remoteAddr(c), panicText(r))
		}
	}()

	if s.TLSConfig != nil {
		c = tls.Server(c, s.TLSConfig)
	}

	maxStreams := s.MaxStreams
	if maxStreams == 0 {
		maxStreams = DefaultMaxStreams
	}
	maxFrame := s.MaxFrame
	if maxFrame == 0 {
		maxFrame = 16384
	}
	agentID := s.AgentID
	if agentID == "" {
		agentID = "xngin-go/1"
	}

	early, _ := s.Handler.(EarlyHandler)

	connCtx, connCancel := context.WithCancel(context.Background())

	var (
		streams = map[uint64]*streamState{}
		mu      sync.Mutex
		wg      sync.WaitGroup
	)
	wq := newWriteQueue(c)

	s.connsMu.Lock()
	if s.conns == nil {
		s.conns = make(map[*writeQueue]struct{})
	}
	s.conns[wq] = struct{}{}
	s.connsMu.Unlock()

	// teardown order: cancel handlers -> stop writer -> wait for stream
	// goroutines -> close the socket. Defers run LIFO, so they are
	// listed in reverse.
	defer wg.Wait()
	defer wq.close()
	defer connCancel()
	defer func() {
		s.connsMu.Lock()
		delete(s.conns, wq)
		s.connsMu.Unlock()
	}()

	buf := make([]byte, 0, 64*1024)
	for {
		if len(buf) == cap(buf) {
			nb := make([]byte, len(buf), cap(buf)*2)
			copy(nb, buf)
			buf = nb
		}
		n, err := c.Read(buf[len(buf):cap(buf)])
		if err != nil {
			return
		}
		buf = buf[:len(buf)+n]

		spans, consumed, err := scanFrames(buf, maxFrame)
		if err != nil {
			return
		}

		for _, fr := range spans {
			switch fr.typ {

			case FrameEngineHello:
				hello := KVPairs(
					Pair{"version", uint32(Version)},
					Pair{"max-frame-size", maxFrame},
					Pair{"max-streams", maxStreams},
					Pair{"capabilities",
						uint32(CapBody | CapAsync | CapVCache | CapResp |
							CapPush)},
					Pair{"agent-id", agentID},
				)
				wq.enqueue(marshalBuf(&Frame{Type: FrameAgentHello,
					Payload: hello}))

			case FramePing:
				wq.enqueue(marshalBuf(&Frame{Type: FramePong,
					SID: fr.sid, FID: fr.fid, Payload: fr.payload}))

			case FrameAbort:
				mu.Lock()
				if st := streams[fr.sid]; st != nil {
					delete(streams, fr.sid)
					st.cancel()
				}
				mu.Unlock()

			case FrameBody:
				mu.Lock()
				st := streams[fr.sid]
				if st != nil && !st.decided && !st.bodyDone {
					st.body = append(st.body, fr.payload...)
					if fr.flags&FlagBodyLast != 0 {
						st.bodyDone = true
						st.trunc = st.trunc ||
							fr.flags&FlagBodyTruncated != 0
						close(st.done)
					}
				}
				mu.Unlock()

			case FrameNotify:
				msg, fields, hdrs, trunc, err := parseNotify(fr.payload)
				if err != nil {
					// malformed: no stream, no callback, no verdict;
					// its BODY frames find no stream and are dropped
					if s.Logger != nil {
						s.Logger.Printf("xngin: NOTIFY sid %d: %v",
							fr.sid, err)
					}
					continue
				}
				ctx, cancel := context.WithCancel(connCtx)
				st := &streamState{
					req: &Request{
						Msg: msg, Fields: fields, Header: hdrs,
						Async:         fr.flags&FlagNotifyAsync != 0,
						FullBody:      fr.flags&FlagNotifyFullBody != 0,
						BodyTruncated: trunc,
					},
					ctx:    ctx,
					cancel: cancel,
					done:   make(chan struct{}),
				}
				mu.Lock()
				streams[fr.sid] = st
				mu.Unlock()
				wg.Add(1)
				go s.streamTask(st, fr.sid,
					fr.flags&FlagNotifyHasBody != 0, early,
					wq, &wg, &mu, streams)

			case FrameDiscon:
				return
			}
		}

		if consumed > 0 {
			copy(buf, buf[consumed:])
			buf = buf[:len(buf)-consumed]
		}
	}
}

// streamTask runs one stream to a verdict: the optional early callback
// first, then (when the request has a body) the wait for LAST, then
// Handle — all off the read loop so a slow handler stalls only its own
// stream.
func (s *Server) streamTask(st *streamState, sid uint64, hasBody bool,
	early EarlyHandler, wq *writeQueue, wg *sync.WaitGroup,
	mu *sync.Mutex, streams map[uint64]*streamState) {
	// finished is set once runStream returned, its verdict (if any)
	// sent. Anything else is a callback that panicked or called
	// runtime.Goexit: that fails only this stream, answered like a
	// handler error, and the conn and the process stay up. Never ABORT
	// here — the engine would retry and then apply its fail policy, so
	// under fail open a request that panics the agent would pass.
	finished := false
	defer func() {
		if finished {
			// release the stream's context: it is a child of the
			// conn's, and an uncancelled child stays registered until
			// the conn ends
			st.cancel()
			wg.Done()
			return
		}
		r := recover()
		mu.Lock()
		if streams[sid] == st {
			delete(streams, sid)
		}
		mu.Unlock()
		// answer and release the stream before logging: a slow Logger
		// must hold back neither the verdict nor the handler's context
		// nor serveConn's teardown. The panicking frames stay on the
		// stack for logPanic: this deferred call is still running. The
		// release is deferred around the send: a conn Write that calls
		// runtime.Goexit ends this goroutine inside it.
		func() {
			defer func() {
				st.cancel()
				wg.Done()
			}()
			s.sendVerdict(wq, sid, st.req, agentError())
		}()
		if s.Logger == nil {
			// panicText may call the panic value's Error method: not
			// for a line nobody logs
			return
		}
		if r != nil {
			s.logPanic("xngin: sid %d: panic: %s", sid, panicText(r))
		} else {
			// runtime.Goexit, or panic(nil) under GODEBUG=panicnil=1
			s.logPanic("xngin: sid %d: callback did not return "+
				"(runtime.Goexit or nil panic)", sid)
		}
	}()

	s.runStream(st, sid, hasBody, early, wq, mu, streams)
	finished = true
}

// runStream is streamTask's work. Nothing may run after a verdict is
// sent: streamTask answers a stream whose runStream did not return.
func (s *Server) runStream(st *streamState, sid uint64, hasBody bool,
	early EarlyHandler, wq *writeQueue, mu *sync.Mutex,
	streams map[uint64]*streamState) {
	if hasBody {
		if early != nil {
			v, err := early.EarlyVerdict(st.ctx, st.req)
			if err != nil {
				if s.Logger != nil {
					s.Logger.Printf("xngin: early handler error: %v", err)
				}
				v = agentError()
			}
			if v != nil {
				mu.Lock()
				st.decided = true
				delete(streams, sid)
				mu.Unlock()
				s.sendVerdict(wq, sid, st.req, v)
				return
			}
		}
		select {
		case <-st.done:
		case <-st.ctx.Done():
			mu.Lock()
			delete(streams, sid)
			mu.Unlock()
			return
		}
		mu.Lock()
		st.req.Body = st.body
		st.req.BodyTruncated = st.req.BodyTruncated || st.trunc
		mu.Unlock()
	}
	s.handleStream(st, sid, wq, mu, streams)
}

func (s *Server) handleStream(st *streamState, sid uint64,
	wq *writeQueue, mu *sync.Mutex, streams map[uint64]*streamState) {
	mu.Lock()
	delete(streams, sid)
	mu.Unlock()

	v, err := s.Handler.Handle(st.ctx, st.req)
	if err != nil {
		if s.Logger != nil {
			s.Logger.Printf("xngin: handler error: %v", err)
		}
		v = agentError()
	}
	if v == nil {
		v = Allow()
	}
	s.sendVerdict(wq, sid, st.req, v)
}

// ControlOp is an agent-pushed engine control action (CONTROL frame,
// agent-allocated even sid 2). It requires the engine's CAP_PUSH,
// which the engine leaves out when no op can take effect: both ban
// kinds off and no verdict cache.
//
// IP is a bare IPv4 or IPv6 address in text form: no brackets, port,
// prefix length, zone id or host name (the engine drops such a ban).
// An "ip" in Args may also be a net.IP. The engine bans the address,
// so "::ffff:1.2.3.4" also bans a client at 1.2.3.4. TTL 0 is not sent
// and the engine applies its default (300 s). A ttl sent through Args
// must be a uint32 or uint64: the engine drops a ban whose ttl has
// another type, a plain int (sent as INT64) included; a ttl of 0
// stores nothing and does not lift a ban. A re-ban never shortens a
// live one; the engine caps the ttl at 86400 s.
type ControlOp struct {
	Op   string            // "ban-ip" | "ban-ja4" | "cache-drop"
	IP   string            // for ban-ip: a bare IPv4/IPv6 address
	JA4  string            // for ban-ja4
	Key  string            // for cache-drop
	TTL  uint32            // ban lifetime seconds (0 -> engine default)
	Args map[string]Value  // extra/forward-compat fields
}

// PushControl broadcasts a CONTROL op to every live engine conn.
func (s *Server) PushControl(op ControlOp) error {
	payload, err := appendKV(nil, "op", op.Op)
	if err != nil {
		return err
	}
	put := func(name string, val Value) {
		if err == nil {
			payload, err = appendKV(payload, name, val)
		}
	}
	if op.IP != "" {
		put("ip", op.IP)
	}
	if op.JA4 != "" {
		put("ja4", op.JA4)
	}
	if op.Key != "" {
		put("key", op.Key)
	}
	if op.TTL != 0 {
		put("ttl", op.TTL)
	}
	for k, v := range op.Args {
		put(k, v)
	}
	if err != nil {
		return err
	}

	buf := marshalBuf(&Frame{Type: FrameControl, SID: 2, Payload: payload})

	// snapshot the conn set: enqueue can write to the socket inline,
	// and a stalled conn must not block registration/teardown under
	// connsMu
	s.connsMu.Lock()
	conns := make([]*writeQueue, 0, len(s.conns))
	for wq := range s.conns {
		conns = append(conns, wq)
	}
	s.connsMu.Unlock()

	if len(conns) == 0 {
		marshalPool.Put(buf[:0])
		return errors.New("xngin: no engine connections")
	}

	// enqueue takes ownership of its buffer (Puts it back after the
	// write), so every conn needs a private copy — sharing buf would
	// double-Put and let later frames alias recycled memory
	for i, wq := range conns {
		if i == len(conns)-1 {
			wq.enqueue(buf)
			break
		}
		wq.enqueue(append(marshalPool.Get().([]byte)[:0], buf...))
	}
	return nil
}

// sendVerdict answers stream sid, whose NOTIFY was req, with v. A
// BodyStream verdict goes out as the VERDICT without FIN, then its
// body as BODY frames (bodyStream, bodyFrames), all queued as one
// batch (enqueueAll): in order, back-to-back, with no other frame
// between them.
func (s *Server) sendVerdict(wq *writeQueue, sid uint64, req *Request,
	v *Verdict) {
	var body []byte
	if v.BodyStream {
		v, body = s.bodyStream(sid, req, v)
	}
	payload, err := v.marshalInto(marshalPool.Get().([]byte)[:0])
	if err != nil {
		payload = append(payload[:0],
			KVPairs(Pair{"action", "deny"},
				Pair{"status", int32(500)})...)
		body = nil
	}
	flags := uint32(FlagFin)
	if body != nil {
		// BODY frames follow: FIN goes on the last of them
		flags = 0
	}
	buf := marshalBuf(&Frame{Type: FrameVerdict, Flags: flags,
		SID: sid, Payload: payload})
	marshalPool.Put(payload[:0])
	if body == nil {
		wq.enqueue(buf)
		return
	}
	wq.enqueueAll(bodyFrames([][]byte{buf}, sid, body, s.frameCap()))
}

// bodyStream applies the BodyStream rules to v for a stream whose
// NOTIFY was req. It returns the verdict to send, a copy (the handler's
// Verdict may be shared), and the body to stream after it: nil when no
// BODY frames follow. The streamed field is ReqBody on a request stream
// and ResBody on an http-response stream; it never stays inline while
// the flag is set.
func (s *Server) bodyStream(sid uint64, req *Request, v *Verdict) (
	*Verdict, []byte) {
	cp := *v
	field, name := &cp.ReqBody, "ReqBody"
	if req.Msg == "http-response" {
		field, name = &cp.ResBody, "ResBody"
	}
	body := *field
	*field = nil
	if req.Async || cp.Action != "allow" {
		// the engine reads no BODY frames here
		cp.BodyStream = false
		return &cp, nil
	}
	if body == nil {
		if s.Logger != nil {
			s.Logger.Printf("xngin: sid %d: body-stream verdict "+
				"without %s", sid, name)
		}
		return agentError(), nil
	}
	return &cp, body
}

// frameCap is the largest frame the agent sends: the negotiated
// max-frame-size, the smaller of Server.MaxFrame (0: DefaultMaxFrame)
// and the engine's, which is DefaultMaxFrame. The minMaxFrame floor
// (the engine's minimum) guards a misconfigured MaxFrame.
func (s *Server) frameCap() int {
	c := int(s.MaxFrame)
	if c == 0 || c > DefaultMaxFrame {
		c = DefaultMaxFrame
	}
	return max(c, minMaxFrame)
}

// bodyFrames appends body to bufs as BODY frames on sid, fid 1..n,
// each frame within limit bytes (frame-len varint excluded, SPEC §3);
// the last carries LAST|FIN. An empty body is one empty LAST|FIN
// frame. Each frame is its own pooled buffer: the pool never holds a
// buffer larger than one frame.
func bodyFrames(bufs [][]byte, sid uint64, body []byte,
	limit int) [][]byte {
	for fid := uint64(1); ; fid++ {
		n := limit - frameHeaderLen(sid, fid)
		var flags uint32
		if len(body) <= n {
			n = len(body)
			flags = FlagBodyLast | FlagFin
		}
		bufs = append(bufs, marshalBuf(&Frame{Type: FrameBody,
			Flags: flags, SID: sid, FID: fid, Payload: body[:n]}))
		if flags != 0 {
			return bufs
		}
		body = body[n:]
	}
}

// parseNotify decodes a NOTIFY payload. A malformed one (a KVL nested
// past MaxKVLDepth included) is an error, not the fields read so far.
func parseNotify(payload []byte) (string, map[string]Value,
	map[string][]string, bool, error) {
	d := &decoder{buf: payload}
	b, err := d.lenBytes()
	if err != nil {
		return "", nil, nil, false, err
	}
	msg := string(b)
	fields := make(map[string]Value, 16)
	hdrs := make(map[string][]string, 8)
	trunc := false
	for {
		name, v, err := d.kv()
		if err != nil {
			return "", nil, nil, false, err
		}
		if name == "" {
			break
		}
		if name == "headers" {
			if pairs, ok := v.([]Pair); ok {
				for _, p := range pairs {
					if s, ok := p.Value.(string); ok {
						hdrs[p.Name] = append(hdrs[p.Name], s)
					}
				}
			}
			continue
		}
		if name == "body-truncated" {
			if b, ok := v.(bool); ok {
				trunc = b
			}
			continue
		}
		fields[name] = v
	}
	return msg, fields, hdrs, trunc, nil
}
