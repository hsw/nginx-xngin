package xngin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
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
// returns comes after the copy ended, and the engine ignores it. A tap
// over the conn's budget reaches no callback: see Server.MaxTapStreams.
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
	// HeadersTruncated reports the NOTIFY carried headers-truncated:
	// the engine dropped whole entries of Header to fit the frame cap
	// (xngin_head_uninspectable trim). Fields["headers-dropped"] names
	// them, comma-joined and lowercased. A header a rule needs may be
	// missing: an agent with header rules SHOULD treat it as a deny
	// signal, as it does BodyTruncated.
	HeadersTruncated bool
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
//
// A verdict goes out as one VERDICT frame, so its fields together
// (Body, ReqBody, ResBody above all) must fit the conn's negotiated
// max-frame-size: the smaller of the engine's and MaxFrame, 16384 by
// default. A deny whose Body makes it too big goes out without Body,
// flagged body-stream, and the Body follows as BODY frames within the
// cap: a streamed deny page (SPEC §6), on a blocking stream only, with
// BodyStream set or not. A deny that fits goes inline. Any other
// verdict over the cap, and a deny still over it without its Body, is
// sent reduced instead, as OversizeVerdicts describes.
//
// The engine answers the deny once the page's LAST lands; its caps,
// caching and failures are the engine's (SPEC §6). An engine without
// deny pages answers the status alone. A large static page is better
// served from nginx: a deny without Body and an error_page for its
// status.
type Verdict struct {
	Action      string            // "allow" | "deny" | "redirect" (required)
	Status      int               // deny status (0 -> engine default 403)
	Body        []byte            // optional deny body (page)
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
	// sends the bytes in frames within the conn's negotiated
	// max-frame-size (see Verdict), LAST on the final one (an empty
	// body is one empty LAST frame). The body is
	// copied once into the frames. With that field nil the verdict is a
	// handler bug: the SDK logs it (Server.Logger) and answers
	// Deny(500, "agent error"), as for a failed callback. On an async
	// step or a response tap, and on a verdict other than allow, the
	// SDK drops the flag and that field: a deny's Body streams by the
	// frame size alone (see Verdict), and the engine reads no BODY
	// frames for the rest.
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
//
// ctx is cancelled by an ABORT, when the conn ends, and once the verdict
// is out. The engine aborts a blocking stream when xngin_timeout runs
// out or the request ends, an async request only if it is still open at
// xngin_timeout or ends mid-body, a response tap only before its LAST;
// with no ABORT ctx stays live. A running handler cannot be stopped: one
// that works long should watch ctx. Once the SDK has read the ABORT
// (late, when short of CPU), a handler not yet started is skipped, and
// what a running one returns is dropped, an error not even logged; a
// panic is logged but not answered. The end of the conn skips no
// handler of a stream that arrived whole. Work that must finish anyway
// (an audit write) needs context.WithoutCancel(ctx).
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
// ctx and an ABORT work as for Handle, but xngin_timeout does not run
// while the body still streams to the agent, so a slow EarlyVerdict is
// not aborted for it before the body has ended. An ABORT read while
// EarlyVerdict runs also skips Handle.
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
	// MaxTapStreams is how many response taps (see Request) a conn
	// holds at once (0: twice the MaxStreams in effect). The engine
	// frees its side of a tap once it queued LAST, or on an ABORT, so
	// its own limit does not bound taps whose handler is slower than
	// the responses. This one counts what the agent still holds: a tap
	// takes a slot at its NOTIFY and gives it back once it is over and
	// no callback of it runs; an ABORT alone does not free the slot of
	// a running one.
	//
	// A tap that finds no slot free is skipped: its response is NOT
	// inspected. No callback runs, a plain allow stops the engine's
	// copy, BODY frames already on their way are dropped, and the
	// engine does not send the tap again. Only TapsSkipped counts them:
	// to the engine such a tap is an answered one.
	//
	// The default only stops a runaway: each slot can hold a body of up
	// to xngin_res_body_max, so 8192 slots of 64 KiB are 512 MiB a conn.
	// Set it lower to bound memory; raise it when TapsSkipped grows and
	// the agent has the memory and the CPU, else make the handler
	// faster or tap fewer responses.
	// Requests and blocking response inspection never use the budget.
	MaxTapStreams uint32
	// MaxFrame is the AGENT_HELLO max-frame-size (0: DefaultMaxFrame):
	// the largest frame the agent takes, and also a bound on what it
	// sends, as a conn's send cap is the smaller of this and the
	// engine's ENGINE_HELLO value. A lower value also caps the engine's
	// request NOTIFY: a head that no longer fits is denied 400 by
	// default (xngin_head_uninspectable, SPEC §4.1, §4.4).
	MaxFrame uint32
	// TLSConfig enables TLS (optionally mutual) on the listener — the
	// engine connects as the TLS client. Build it with TLSConfig().
	TLSConfig *tls.Config
	// Logger gets errors, recovered panics, degraded oversize verdicts
	// and skipped response taps (of these two the first, then at most
	// one a minute each; see OversizeVerdicts and TapsSkipped): one
	// line per panic, with its stack at most once a minute. A panic
	// value is logged by its text when it is a string or an error (line
	// breaks escaped), else by its type only. Writes are synchronous,
	// so a Logger must not block: one that does stalls the code that
	// logs (a panicking stream logs after its verdict and its release,
	// a degraded verdict after it is queued). Only the line of a
	// skipped tap has a goroutine of its own. A panic while logging a
	// degraded verdict or a skipped tap is ignored.
	// nil -> silent, panic logs included: a panic value's Error method
	// is then never called.
	Logger *log.Logger

	connsMu sync.Mutex
	conns   map[*writeQueue]struct{}

	panicStackAt atomic.Int64 // unix ns of the last panic stack logged

	oversize      atomic.Uint64 // verdicts degraded to fit the frame cap
	oversizeLogAt atomic.Int64  // unix ns of the last oversize log line

	tapsSkipped  atomic.Uint64 // taps that found no free slot
	tapSkipLogAt atomic.Int64  // unix ns of the last skipped-tap log line
}

// OversizeVerdicts is the number of verdicts sent in a degraded form
// because their frame exceeded the conn's negotiated max-frame-size:
// a deny cut to its action and status, a redirect to action, status
// and location, an allow without its Reason and Score, and anything
// else (or an allow still too big) replaced by the agent-error deny
// 500. None of them carries a cache-ttl. A deny whose Body went out
// as a streamed deny page instead (see Verdict) is not counted. The
// first one, and then at most one a minute, is also written to Logger,
// after the verdict is queued.
func (s *Server) OversizeVerdicts() uint64 { return s.oversize.Load() }

// oversizeLogEvery spaces out the log lines of degraded verdicts: an
// agent that echoes client data into its verdicts degrades on demand.
const oversizeLogEvery = time.Minute

// TapsSkipped is the number of response taps skipped because their conn
// had no tap slot free (see MaxTapStreams), over all conns: responses
// the agent did not inspect. The first one, and then at most one a
// minute, is also written to Logger.
func (s *Server) TapsSkipped() uint64 { return s.tapsSkipped.Load() }

// tapSkipLogEvery spaces out the log lines of skipped taps: an
// overloaded agent skips many a second.
const tapSkipLogEvery = time.Minute

// maxStreams is the MaxStreams in effect.
func (s *Server) maxStreams() uint32 {
	if s.MaxStreams == 0 {
		return DefaultMaxStreams
	}
	return s.MaxStreams
}

// tapSlots is a conn's tap budget; an int64 holds twice any MaxStreams.
func (s *Server) tapSlots() int64 {
	if s.MaxTapStreams == 0 {
		return 2 * int64(s.maxStreams())
	}
	return int64(s.MaxTapStreams)
}

// skipTap answers a response tap that found none of its conn's slots
// free: a plain allow, which stops the engine's copy. It runs on the
// read loop, so it leaves the write to the writer goroutine: skipped
// taps come in a stream when the agent is overloaded, and an inline
// write that blocks would keep the loop from reading the next ABORT.
// The log line gets a goroutine of its own (due allows one a minute): a
// Logger that blocks or calls runtime.Goexit must not stop the conn,
// nor one that panics the process.
func (s *Server) skipTap(wq *writeQueue, sid uint64, slots int64) {
	n := s.tapsSkipped.Add(1)
	// no check of the cap: a plain allow fits any the engine takes
	wq.enqueueHeld(marshalBuf(&Frame{Type: FrameVerdict, Flags: FlagFin,
		SID: sid, Payload: KVPairs(Pair{"action", "allow"})}))
	wq.wakeWriter()
	if s.Logger == nil || !due(&s.tapSkipLogAt, tapSkipLogEvery) {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		s.Logger.Printf("xngin: response tap not inspected: its "+
			"connection has no tap slot free (MaxTapStreams %d, "+
			"%d skipped so far)", slots, n)
	}()
}

// due reports whether an event throttled to one per every may fire
// now, and claims the slot when it may: at holds the unix ns of the
// last one (0: none yet).
func due(at *atomic.Int64, every time.Duration) bool {
	now := time.Now().UnixNano()
	last := at.Load()
	if last != 0 && now-last < int64(every) {
		return false
	}
	return at.CompareAndSwap(last, now)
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
	if !due(&s.panicStackAt, panicStackEvery) {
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
// accept, as net/http does. That log line is the only sign of it: with
// a nil Logger an agent out of descriptors stops taking conns silently.
// Any other error is returned, and so is os.ErrDeadlineExceeded (a
// listener past its SetDeadline): it calls itself temporary, but every
// later accept fails the same way.
func (s *Server) Serve(l net.Listener) error {
	failing := false
	for {
		c, err := l.Accept()
		if err != nil {
			var t interface{ Temporary() bool }
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) ||
				!errors.As(err, &t) || !t.Temporary() {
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
// "tcp:host:port" listen addresses ("tcp:" may be left out). A port
// with no host listens on every address, IPv6 included (the Rust SDK:
// 0.0.0.0, IPv4 only). ListenAndServe returns the error of the listen,
// or the one that ended Serve with the listener closed: the caller may
// call it again.
//
// A stale socket at a "unix:" path (left by an earlier run: a connect
// to it is refused) is removed before binding. A socket a server still
// accepts on, or anything else there, a symlink included, is left alone
// and ListenAndServe returns an error naming the path: EADDRINUSE, or
// that of the check itself (EACCES for a socket it may not connect to).
// A path starting with "@" or NUL is a Linux abstract address and is
// bound as is.
//
// Limits: two servers starting at once on the same stale path can still
// race (there is no lock file), so run one instance per path. On macOS
// and FreeBSD a live socket whose accept backlog is full refuses a
// connect too, and looks stale there; Linux fails that connect with
// EAGAIN, which counts as in use. On Windows a stale socket is not
// recognized and stays: remove it before the start.
func (s *Server) ListenAndServe(addr string) error {
	var (
		l   net.Listener
		err error
	)
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		l, err = listenUnix(path)
	} else {
		a := strings.TrimPrefix(addr, "tcp:")
		if !strings.Contains(a, ":") {
			a = ":" + a
		}
		l, err = net.Listen("tcp", a)
	}
	if err != nil {
		return err
	}
	defer l.Close()
	return s.Serve(l)
}

// connStreams is what a conn's read loop shares with its stream tasks.
type connStreams struct {
	mu   sync.Mutex
	open map[uint64]*streamState // by sid: what an ABORT can still end
	wg   sync.WaitGroup          // stream tasks not yet released
	// taps counts the tap slots taken: only the read loop adds, so its
	// check of the budget cannot be overtaken
	taps atomic.Int64
}

func newConnStreams() *connStreams {
	return &connStreams{open: map[uint64]*streamState{}}
}

// add opens st on its sid and takes what its release gives back: a
// place in wg and a tap's slot. A sid reused while open: nobody waits
// for the stream it replaces.
func (c *connStreams) add(st *streamState) {
	c.wg.Add(1)
	if st.tap {
		c.taps.Add(1)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.open[st.sid]; old != nil {
		old.cancel()
	}
	c.open[st.sid] = st
}

// end ends the stream open on sid, if any: it gets no answer, and its
// later BODY frames find no stream and are dropped.
func (c *connStreams) end(sid uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st := c.open[sid]; st != nil {
		delete(c.open, sid)
		st.cancel()
	}
}

// body takes one BODY frame for the stream open on sid, if any. After
// LAST the body is the handler's: later frames are dropped.
func (c *connStreams) body(sid uint64, payload []byte, flags uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.open[sid]
	if st == nil || st.bodyDone {
		return
	}
	st.body = append(st.body, payload...)
	if flags&FlagBodyLast != 0 {
		st.bodyDone = true
		st.trunc = st.trunc || flags&FlagBodyTruncated != 0
		close(st.done)
	}
}

type streamState struct {
	conn     *connStreams
	sid      uint64
	req      *Request
	ctx      context.Context
	cancel   context.CancelFunc
	hasBody  bool
	tap      bool   // holds one of the conn's tap slots
	body     []byte // raw accumulation; lands in req.Body at LAST
	trunc    bool
	bodyDone bool          // LAST seen or no body: body is read-only
	done     chan struct{} // closed at LAST; wakes the stream task
	taken    bool          // take succeeded (stream task's own)
	answered bool          // verdict queued (stream task's own)
}

// release gives back what add took and ends st's context, on every way
// out of the stream task: the context is a child of the conn's and
// would stay registered until the conn ends.
func (st *streamState) release() {
	st.cancel()
	if st.tap {
		st.conn.taps.Add(-1)
	}
	st.conn.wg.Done()
}

// newStream is the state of a stream just opened by a NOTIFY. Without a
// body its bodyDone is set from the start: the stream stays in the map
// while Handle runs, and stray BODY frames must not pile up in it.
func newStream(connCtx context.Context, conn *connStreams, sid uint64,
	req *Request, hasBody, tap bool) *streamState {
	ctx, cancel := context.WithCancel(connCtx)
	return &streamState{
		conn:     conn,
		sid:      sid,
		req:      req,
		ctx:      ctx,
		cancel:   cancel,
		hasBody:  hasBody,
		tap:      tap,
		bodyDone: !hasBody,
		done:     make(chan struct{}),
	}
}

// take removes st from the conn's streams and reports whether it was
// still there: only then may the stream task answer it. False means the
// engine ended the stream, by an ABORT or by a new NOTIFY on its sid,
// whose entry stays. An ABORT that comes after take finds nothing: the
// verdict goes out, and the engine ignores it.
func (st *streamState) take() bool {
	c := st.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[st.sid] != st {
		return false
	}
	delete(c.open, st.sid)
	st.taken = true
	return true
}

// ended reports whether the engine ended the stream: then no callback
// starts for it. A ctx cancelled by the end of the conn does not count:
// an async request or a tap received by then still goes to its handler.
func (st *streamState) ended() bool {
	if st.ctx.Err() == nil {
		return false // spares the lock: what ends a stream cancels it
	}
	st.conn.mu.Lock()
	defer st.conn.mu.Unlock()
	return st.conn.open[st.sid] != st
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
	// sendCap is the conn's negotiated max-frame-size: no frame whose
	// frame-len exceeds it may be queued, or the engine closes the
	// conn (its in-flight streams replayed once elsewhere or left to
	// xngin_fail).
	sendCap atomic.Uint32
}

// negotiatedCap is a conn's send cap: the smaller of the ENGINE_HELLO
// max-frame-size and the agent's own, which the engine enforces on
// what it receives. An absent, zero or unreadable value (anything but
// the UINT64 SPEC §4.4 gives it) means the SPEC default.
func negotiatedCap(hello []byte, own uint32) uint32 {
	c := uint64(DefaultMaxFrame)
	if pairs, err := ParseKV(hello); err == nil {
		if n, _ := PairsGet(pairs, "max-frame-size"); n != nil {
			if u, ok := n.(uint64); ok && u != 0 {
				c = u
			}
		}
	}
	return uint32(min(c, uint64(own)))
}

func newWriteQueue(c net.Conn) *writeQueue {
	q := &writeQueue{
		c:        c,
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		finished: make(chan struct{}),
	}
	q.sendCap.Store(DefaultMaxFrame)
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
	q.wakeWriter()
}

// enqueueHeld queues b without writing it or waking the writer: it is
// ordered before any later enqueue, and goes out at the next wake
// (wakeWriter, or the one a later enqueue sends).
func (q *writeQueue) enqueueHeld(b []byte) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		marshalPool.Put(b[:0])
		return
	}
	q.queue = append(q.queue, b)
	q.mu.Unlock()
}

func (q *writeQueue) wakeWriter() {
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

	maxStreams := s.maxStreams()
	tapSlots := s.tapSlots()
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

	streams := newConnStreams()
	wq := newWriteQueue(c)
	wq.sendCap.Store(min(DefaultMaxFrame, maxFrame))

	// teardown order: cancel handlers -> stop writer -> wait for stream
	// goroutines -> close the socket. Defers run LIFO, so they are
	// listed in reverse.
	defer streams.wg.Wait()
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
				wq.sendCap.Store(negotiatedCap(fr.payload, maxFrame))
				hello := KVPairs(
					Pair{"version", uint32(Version)},
					Pair{"max-frame-size", maxFrame},
					Pair{"max-streams", maxStreams},
					Pair{"capabilities",
						uint32(CapBody | CapAsync | CapVCache | CapResp |
							CapPush)},
					Pair{"agent-id", agentID},
				)
				// PushControl sees the conn only from here: its cap is
				// the negotiated one, and the AGENT_HELLO is queued
				// ahead of any CONTROL (the engine ignores one before
				// it). The hello goes out after the registration, so
				// a peer that read it finds the conn registered.
				wq.enqueueHeld(marshalBuf(&Frame{Type: FrameAgentHello,
					Payload: hello}))
				s.connsMu.Lock()
				if s.conns == nil {
					s.conns = make(map[*writeQueue]struct{})
				}
				s.conns[wq] = struct{}{}
				s.connsMu.Unlock()
				wq.wakeWriter()

			case FramePing:
				wq.enqueue(marshalBuf(&Frame{Type: FramePong,
					SID: fr.sid, FID: fr.fid, Payload: fr.payload}))

			case FrameAbort:
				streams.end(fr.sid)

			case FrameBody:
				streams.body(fr.sid, fr.payload, fr.flags)

			case FrameNotify:
				req, err := parseNotify(fr.payload)
				if err != nil {
					// malformed: no stream, no callback, no verdict;
					// its BODY frames find no stream and are dropped
					if s.Logger != nil {
						s.Logger.Printf("xngin: NOTIFY sid %d: %v",
							fr.sid, err)
					}
					continue
				}
				req.Async = fr.flags&FlagNotifyAsync != 0
				req.FullBody = fr.flags&FlagNotifyFullBody != 0
				hasBody := fr.flags&FlagNotifyHasBody != 0
				tap := req.Async && req.Msg == "http-response"
				if tap && streams.taps.Load() >= tapSlots {
					streams.end(fr.sid) // as any NOTIFY on its sid
					s.skipTap(wq, fr.sid, tapSlots)
					continue
				}
				st := newStream(connCtx, streams, fr.sid, req, hasBody,
					tap)
				streams.add(st)
				go s.streamTask(st, early, wq)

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
// stream. The stream stays in the map until take, so an ABORT cancels
// the context of a running callback; an aborted stream gets no verdict,
// whatever its callback does.
func (s *Server) streamTask(st *streamState, early EarlyHandler,
	wq *writeQueue) {
	// finished is set once runStream returned, its verdict (if any)
	// sent. Anything else is a callback that panicked or called
	// runtime.Goexit: that fails only this stream, answered like a
	// handler error, and the conn and the process stay up. Never ABORT
	// here — the engine would retry and then apply its fail policy, so
	// under fail open a request that panics the agent would pass.
	finished := false
	defer func() {
		// answered: the stream's verdict is queued and only its
		// oversize log line was being written, by a Logger that called
		// runtime.Goexit (logOversize recovers a panic). A second
		// verdict for the sid would follow the first.
		if finished || st.answered {
			st.release()
			return
		}
		r := recover()
		// taken: a Logger called on the way to the verdict did not
		// return; the stream still needs its answer
		answer := st.taken || st.take()
		// answer and release the stream before logging: a slow Logger
		// must hold back neither the verdict nor the handler's context
		// nor serveConn's teardown. The panicking frames stay on the
		// stack for logPanic: this deferred call is still running. The
		// release is deferred around the send: a conn Write that calls
		// runtime.Goexit ends this goroutine inside it.
		func() {
			defer st.release()
			if answer {
				s.sendVerdict(wq, st.sid, st.req, agentError())
			}
		}()
		if s.Logger == nil {
			// panicText may call the panic value's Error method: not
			// for a line nobody logs
			return
		}
		if r != nil {
			s.logPanic("xngin: sid %d: panic: %s", st.sid, panicText(r))
		} else {
			// runtime.Goexit, or panic(nil) under GODEBUG=panicnil=1
			s.logPanic("xngin: sid %d: callback did not return "+
				"(runtime.Goexit or nil panic)", st.sid)
		}
	}()

	s.runStream(st, early, wq)
	finished = true
}

// runStream is streamTask's work. Nothing but the verdict's own log
// line may run after a verdict is sent: streamTask answers a stream
// whose runStream did not return, unless answer marked it answered.
// Every verdict goes out after a successful take, and only then. A
// stream the engine ended starts no callback.
func (s *Server) runStream(st *streamState, early EarlyHandler,
	wq *writeQueue) {
	if st.hasBody {
		if early != nil && !st.ended() {
			v, err := early.EarlyVerdict(st.ctx, st.req)
			if v != nil || err != nil {
				if !st.take() {
					return
				}
				if err != nil {
					s.logError(st, "early handler", err)
					v = agentError()
				}
				s.answer(st, wq, v)
				return
			}
		}
		select {
		case <-st.done:
		case <-st.ctx.Done():
			select {
			case <-st.done: // the conn ended, but the body is whole
			default:
				return
			}
		}
		st.conn.mu.Lock()
		st.req.Body = st.body
		st.req.BodyTruncated = st.req.BodyTruncated || st.trunc
		st.conn.mu.Unlock()
	}
	s.handleStream(st, wq)
}

func (s *Server) handleStream(st *streamState, wq *writeQueue) {
	if st.ended() {
		return
	}
	v, err := s.Handler.Handle(st.ctx, st.req)
	if !st.take() {
		return
	}
	if err != nil {
		s.logError(st, "handler", err)
		v = agentError()
	}
	if v == nil {
		v = Allow()
	}
	s.answer(st, wq, v)
}

// logError logs the error a callback of st returned, unless it is only
// ctx.Err() after the conn ended: a lost conn would log a line for every
// stream open on it.
func (s *Server) logError(st *streamState, callback string, err error) {
	if s.Logger == nil {
		return
	}
	if end := st.ctx.Err(); end != nil && errors.Is(err, end) {
		return
	}
	s.Logger.Printf("xngin: %s error: %v", callback, err)
}

// ControlOp is an agent-pushed engine control action (CONTROL frame,
// agent-allocated even sid 2). It requires the engine's CAP_PUSH,
// which the engine leaves out when no op can take effect: both ban
// kinds off, no verdict cache and no group `upstream_control`.
//
// "peer-down" takes the server named by Server (its `server` text in
// the upstream block, e.g. "app1:8080", or the address it resolved to)
// out of rotation in the nginx upstream Upstream for TTL seconds
// (0 -> the engine's default, 30 s; capped at 86400); "peer-up" lifts
// such a mark early (TTL is not read). The engine applies both only to
// an upstream the agent's group lists in `upstream_control` (it needs a
// `zone`, so the mark reaches every worker), only to servers that are
// not down in the nginx configuration, and a reload drops all marks.
// A re-mark never shortens a live one; a peer-up for a server with no
// mark does nothing. Like every op it is broadcast to all conns.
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
	Op       string           // "ban-ip" | "ban-ja4" | "cache-drop" | "peer-down" | "peer-up"
	IP       string           // for ban-ip: a bare IPv4/IPv6 address
	JA4      string           // for ban-ja4
	Key      string           // for cache-drop
	Upstream string           // for peer-down / peer-up: the upstream block's name
	Server   string           // for peer-down / peer-up: the server's text or address
	TTL      uint32           // ban or mark lifetime seconds (0 -> engine default)
	Args     map[string]Value // extra/forward-compat fields
}

// controlSID is the stream id of agent-initiated CONTROL frames (SPEC §3.4).
const controlSID = 2

// PushControl broadcasts a CONTROL op to every live engine conn whose
// handshake is done (ENGINE_HELLO answered); a conn still in its
// handshake is not counted, and with no such conn PushControl returns
// an error. A conn the frame does not fit (its negotiated
// max-frame-size) is skipped, and PushControl then returns an error,
// also when other conns got the op.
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
	if op.Upstream != "" {
		put("upstream", op.Upstream)
	}
	if op.Server != "" {
		put("server", op.Server)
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

	// snapshot the conn set: enqueue can write to the socket inline,
	// and a stalled conn must not block registration/teardown under
	// connsMu
	s.connsMu.Lock()
	total := len(s.conns)
	conns := make([]*writeQueue, 0, total)
	for wq := range s.conns {
		conns = append(conns, wq)
	}
	s.connsMu.Unlock()

	if total == 0 {
		return errors.New("xngin: no engine connections")
	}

	// a frame over a conn's cap is never queued there: the engine
	// would close that conn
	flen := frameLenOf(controlSID, 0, len(payload))
	fit := conns[:0]
	for _, wq := range conns {
		if flen <= int(wq.sendCap.Load()) {
			fit = append(fit, wq)
		}
	}
	conns = fit
	var capErr error
	if len(conns) < total {
		capErr = fmt.Errorf("xngin: CONTROL frame of %d bytes exceeds "+
			"max-frame-size on %d of %d engine connections",
			flen, total-len(conns), total)
	}
	if len(conns) == 0 {
		return capErr
	}

	buf := marshalBuf(&Frame{Type: FrameControl, SID: controlSID,
		Payload: payload})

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
	return capErr
}

// sendVerdict queues v for sid, whose NOTIFY was req, then logs its
// degrade if it had one.
func (s *Server) sendVerdict(wq *writeQueue, sid uint64, req *Request,
	v *Verdict) {
	s.logOversize(s.queueVerdict(wq, sid, req, v))
}

// answer is sendVerdict for st's stream: st is marked answered once
// the verdict is queued, before the log, so a Logger that calls
// runtime.Goexit does not get the stream a second verdict from
// streamTask.
func (s *Server) answer(st *streamState, wq *writeQueue, v *Verdict) {
	line := s.queueVerdict(wq, st.sid, st.req, v)
	st.answered = true
	s.logOversize(line)
}

// oversizeLine is the log line of a degraded verdict: format and args
// for Logger.Printf.
type oversizeLine struct {
	format string
	args   []any
}

// queueVerdict encodes v for sid, whose NOTIFY was req, and queues it.
// When its frame exceeds the conn's cap, a deny on a blocking stream
// streams its Body as the deny page (denyPage), and anything else, or
// a deny that still does not fit without its Body, is degraded by
// fitVerdict. A BodyStream allow or a deny page goes out as the
// VERDICT without FIN, then the body as BODY frames (bodyStream,
// bodyFrames), all queued as one batch (enqueueAll): in order,
// back-to-back, with no other frame between them; a degrade to
// anything but an allow drops the body. It returns the degrade's log
// line when one is due, for the caller to write once the verdict is on
// its way, else nil.
func (s *Server) queueVerdict(wq *writeQueue, sid uint64, req *Request,
	v *Verdict) *oversizeLine {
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
	var line *oversizeLine
	limit := int(wq.sendCap.Load())
	if flen := frameLenOf(sid, 0, len(payload)); flen > limit {
		var page []byte
		payload, page = denyPage(payload[:0], sid, req, v, limit)
		if page != nil {
			body = page
		} else {
			var sent *Verdict
			payload, sent = fitVerdict(payload[:0], v, sid, limit)
			if sent.Action != "allow" {
				// only an allow keeps its BodyStream
				body = nil
			}
			n := s.oversize.Add(1)
			if s.Logger != nil && due(&s.oversizeLogAt, oversizeLogEvery) {
				line = &oversizeLine{"xngin: sid %d: %s verdict frame " +
					"of %d bytes exceeds max-frame-size %d, sent %s " +
					"instead (%d oversize verdicts so far)", []any{sid,
					logText(v.Action), flen, limit, sentLabel(sent), n}}
			}
		}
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
		return line
	}
	// the BODY frames share the VERDICT's cap; the floor only keeps the
	// chunk budget positive on a conn whose cap is below the SPEC
	// minimum, a handshake the engine fails, so no stream comes on it
	wq.enqueueAll(bodyFrames([][]byte{buf}, sid, body,
		max(limit, minMaxFrame)))
	return line
}

// bodyStream applies the BodyStream rules to v for a stream whose
// NOTIFY was req. It returns the verdict to send, a copy (the handler's
// Verdict may be shared), and the body to stream after it: nil when no
// BODY frames follow. The streamed field is ReqBody on a request stream
// and ResBody on an http-response stream; it never stays inline while
// the flag is set. On a deny the flag is dropped here: whether its Body
// streams as the deny page depends on the frame size alone (denyPage).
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

// denyPage encodes onto dst the VERDICT of a deny page for v, a deny
// whose inline frame exceeds limit: v without its Body, flagged
// body-stream, the Body to stream after it as BODY frames (SPEC §6
// body-stream). It returns the payload and the page, or dst emptied
// and a nil page when v is not a deny with a Body on a blocking stream
// (the engine reads no BODY frames on an async step or a response tap)
// or still does not fit without its Body: fitVerdict degrades it then.
// A deny that fits goes inline, flag or not: an engine without deny
// pages drops a streamed one and answers the status alone.
func denyPage(dst []byte, sid uint64, req *Request, v *Verdict,
	limit int) ([]byte, []byte) {
	if v.Action != "deny" || req.Async || len(v.Body) == 0 {
		return dst[:0], nil
	}
	cp := *v
	cp.Body, cp.BodyStream = nil, true
	out, err := cp.marshalInto(dst[:0])
	if err != nil || frameLenOf(sid, 0, len(out)) > limit {
		return out[:0], nil
	}
	return out, v.Body
}

// bodyFrames appends body to bufs as BODY frames on sid, fid 1..n,
// each frame's frame-len within limit, the conn's negotiated
// max-frame-size (the length varint excluded, SPEC §3);
// the last carries LAST|FIN. An empty body is one empty LAST|FIN
// frame. Each frame is its own pooled buffer: the pool never holds a
// buffer larger than one frame.
func bodyFrames(bufs [][]byte, sid uint64, body []byte,
	limit int) [][]byte {
	for fid := uint64(1); ; fid++ {
		n := limit - frameLenOf(sid, fid, 0)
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

// logOversize writes line (nil: nothing to log) to Logger. The verdict
// is already queued; a Logger that panics is ignored, as in logPanic,
// so it can neither crash the agent nor get the stream a second
// verdict.
func (s *Server) logOversize(line *oversizeLine) {
	if line == nil || s.Logger == nil {
		return
	}
	defer func() { _ = recover() }()
	s.Logger.Printf(line.format, line.args...)
}

// fitVerdict encodes onto dst a verdict for v whose frame fits limit,
// and returns it with the verdict it encoded. It always fails closed
// and never carries a cache-ttl, so nothing degraded is cached: a deny
// keeps only its action and status (a deny without body is answered by
// nginx's page or the location's error_page), a redirect with a usable
// location its action, status and location, and an allow drops only
// Reason and Score, which set nothing but log variables. Anything
// else, or a form that still does not fit, becomes the agent-error
// deny 500: an allow cut further would let the original request or
// response through unsanitised, an ABORT would be retried and then
// left to the engine's fail policy, and so would a redirect the engine
// rejects for its location.
func fitVerdict(dst []byte, v *Verdict, sid uint64, limit int) ([]byte,
	*Verdict) {
	var c *Verdict
	switch v.Action {
	case "deny":
		c = &Verdict{Action: "deny", Status: v.Status}
	case "redirect":
		if usableLocation(v.Location) {
			c = &Verdict{Action: "redirect", Status: v.Status,
				Location: v.Location}
		}
	case "allow":
		r := *v
		r.Reason, r.Score, r.CacheTTL = "", 0, 0
		c = &r
	}
	if c != nil {
		out, err := c.marshalInto(dst)
		if err == nil && frameLenOf(sid, 0, len(out)) <= limit {
			return out, c
		}
		dst = out[:0]
	}
	c = agentError()
	out, _ := c.marshalInto(dst)
	return out, c
}

// usableLocation reports whether the engine accepts loc as a
// redirect's location: not empty and free of CR, LF and NUL. It
// rejects any other redirect, which leaves the stream to its fail
// policy.
func usableLocation(loc string) bool {
	return loc != "" && !strings.ContainsAny(loc, "\r\n\x00")
}

// sentLabel names a degraded verdict in a log line.
func sentLabel(v *Verdict) string {
	switch {
	case v.Action == "allow":
		return "allow without reason and score"
	case v.Status == 0:
		return v.Action + " (default status)"
	}
	return fmt.Sprintf("%s %d", v.Action, v.Status)
}

// parseNotify decodes a NOTIFY payload into a Request (Async and
// FullBody, which are frame flags, left unset). A malformed one (a KVL
// nested past MaxKVLDepth included) is an error, not the fields read
// so far.
func parseNotify(payload []byte) (*Request, error) {
	d := &decoder{buf: payload}
	b, err := d.lenBytes()
	if err != nil {
		return nil, err
	}
	r := &Request{
		Msg:    string(b),
		Fields: make(map[string]Value, 16),
		Header: make(map[string][]string, 8),
	}
	for {
		name, v, err := d.kv()
		if err != nil {
			return nil, err
		}
		if name == "" {
			break
		}
		switch name {
		case "headers":
			if pairs, ok := v.([]Pair); ok {
				for _, p := range pairs {
					if s, ok := p.Value.(string); ok {
						r.Header[p.Name] = append(r.Header[p.Name], s)
					}
				}
			}
		case "body-truncated":
			if b, ok := v.(bool); ok {
				r.BodyTruncated = b
			}
		case "headers-truncated":
			if b, ok := v.(bool); ok {
				r.HeadersTruncated = b
			}
		default:
			r.Fields[name] = v
		}
	}
	return r, nil
}
