package xngin

import (
	"context"
	"log"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- streams the engine ends early ----------

// gateCall is one callback parked by a gate: the test sees what it got
// and says through leave how it ends.
type gateCall struct {
	name  string // "early" or "handle"
	ctx   context.Context
	req   *Request
	gid   string // goroutine running the callback
	leave chan func() (*Verdict, error)
}

// ways for a parked callback to end
func allowed() (*Verdict, error)   { return Allow(), nil }
func undecided() (*Verdict, error) { return nil, nil }
func boom() (*Verdict, error)      { panic("boom") }
func goexit() (*Verdict, error)    { runtime.Goexit(); return nil, nil }

// gate parks every callback, except for requests with the id "ok": they
// get an allow at once.
type gate struct{ calls chan *gateCall }

func newGate() gate { return gate{calls: make(chan *gateCall, 8)} }

func (g gate) park(ctx context.Context, name string, r *Request) (*Verdict,
	error) {
	c := &gateCall{name: name, ctx: ctx, req: r, gid: goroutineID(),
		leave: make(chan func() (*Verdict, error), 1)}
	g.calls <- c
	return (<-c.leave)()
}

func (g gate) Handle(ctx context.Context, r *Request) (*Verdict, error) {
	if r.Get("id") == "ok" {
		return Allow(), nil
	}
	return g.park(ctx, "handle", r)
}

// earlyGate is a gate that parks EarlyVerdict too.
type earlyGate struct{ gate }

func (g earlyGate) EarlyVerdict(ctx context.Context, r *Request) (*Verdict,
	error) {
	return g.park(ctx, "early", r)
}

// await returns the next parked callback, which must be the one named.
func (g gate) await(t *testing.T, name string) *gateCall {
	t.Helper()
	select {
	case c := <-g.calls:
		if c.name != name {
			t.Fatalf("callback %q runs, want %q", c.name, name)
		}
		return c
	case <-time.After(2 * time.Second):
		t.Fatalf("callback %q never ran", name)
	}
	return nil
}

// awaitCancel waits until the callback's ctx is cancelled.
func (c *gateCall) awaitCancel(t *testing.T) {
	t.Helper()
	select {
	case <-c.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("ctx of the running callback not cancelled")
	}
}

// end lets the callback finish with fn and waits until its stream task
// is over. A frame the task sent is then ahead of any later one.
func (c *gateCall) end(t *testing.T, fn func() (*Verdict, error)) {
	t.Helper()
	c.leave <- fn
	c.awaitEnd(t)
}

// awaitEnd waits until the callback's stream task is over.
func (c *gateCall) awaitEnd(t *testing.T) {
	t.Helper()
	awaitGoroutineEnd(t, c.gid)
}

// wantOkVerdict asks for a verdict on a new stream and checks that it
// is the next frame: nothing went out for the streams before it.
func wantOkVerdict(t *testing.T, a net.Conn, ch <-chan Frame, sid uint64) {
	t.Helper()
	send(t, a, idNotify(sid, 0, "ok"))
	fs := framesUntil(t, ch, FrameVerdict)
	if len(fs) != 1 || fs[0].SID != sid {
		t.Fatalf("frames %+v, want only the verdict of sid %d", fs, sid)
	}
	if action, _, _ := verdictOf(t, fs[0]); action != "allow" {
		t.Fatalf("sid %d: action %q, want allow", sid, action)
	}
}

// ABORT reaches a stream whose Handle already runs: ctx is cancelled
// and the verdict Handle returns later is not sent. Other streams of
// the conn are answered as usual, before and after that.
func TestAbortReachesRunningHandle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frames []*Frame
	}{
		{"no body", []*Frame{idNotify(1, 0, "slow")}},
		{"after LAST", []*Frame{
			idNotify(1, FlagNotifyHasBody, "slow"),
			{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
				Payload: []byte("body")},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate()
			a, ch, _ := tapConn(t, &Server{Handler: g})
			for _, f := range tc.frames {
				send(t, a, f)
			}
			c := g.await(t, "handle")

			send(t, a, &Frame{Type: FrameAbort, SID: 1})
			c.awaitCancel(t)
			wantOkVerdict(t, a, ch, 3)
			c.end(t, func() (*Verdict, error) {
				return Deny(403, "late"), nil
			})
			wantOkVerdict(t, a, ch, 5)
		})
	}
}

// However a callback ends after its stream's ABORT, no verdict goes out
// and the conn stays up. An error is not logged: ctx.Err() is what an
// aborted callback should return. A panic still is.
func TestAbortedCallbackIsNotAnswered(t *testing.T) {
	verdict := func() (*Verdict, error) { return Deny(403, "late"), nil }
	for _, tc := range []struct {
		name, callback string
		fn             func() (*Verdict, error) // nil: return ctx.Err()
		log            string                   // "": nothing logged
	}{
		{"handle verdict", "handle", verdict, ""},
		{"handle nil", "handle", undecided, ""},
		{"handle error", "handle", nil, ""},
		{"handle panic", "handle", boom, "xngin: sid 1: panic: boom"},
		{"handle goexit", "handle", goexit,
			"xngin: sid 1: callback did not return"},
		{"early verdict", "early", verdict, ""},
		{"early nil", "early", undecided, ""},
		{"early error", "early", nil, ""},
		{"early panic", "early", boom, "xngin: sid 1: panic: boom"},
		{"early goexit", "early", goexit,
			"xngin: sid 1: callback did not return"},
	} {
		check := func(t *testing.T, notify *Frame) {
			g := newGate()
			var (
				h    Handler = g
				logs lockedBuf
			)
			if tc.callback == "early" {
				h = earlyGate{g}
				notify.Flags |= FlagNotifyHasBody
			}
			a, ch, _ := tapConn(t, &Server{Handler: h,
				Logger: log.New(&logs, "", 0)})
			send(t, a, notify)
			c := g.await(t, tc.callback)

			send(t, a, &Frame{Type: FrameAbort, SID: 1})
			c.awaitCancel(t)
			fn := tc.fn
			if fn == nil {
				fn = func() (*Verdict, error) { return nil, c.ctx.Err() }
			}
			// an aborted EarlyVerdict that starts Handle parks there,
			// which end reports
			c.end(t, fn)
			wantOkVerdict(t, a, ch, 3)

			out := logs.String()
			if tc.log == "" && out != "" {
				t.Fatalf("logged %q, want nothing", out)
			}
			if !strings.Contains(out, tc.log) {
				t.Fatalf("logged %q, want %q in it", out, tc.log)
			}
		}
		t.Run(tc.name+"/request", func(t *testing.T) {
			check(t, idNotify(1, 0, "slow"))
		})
		t.Run(tc.name+"/async request", func(t *testing.T) {
			check(t, idNotify(1, FlagNotifyAsync, "slow"))
		})
		t.Run(tc.name+"/tap", func(t *testing.T) {
			check(t, tapNotify(1, false))
		})
	}
}

// A stream that ends before its goroutine got a CPU: after an ABORT no
// callback starts, also when its body is complete. The end of the conn
// takes away only a Handle whose body is not complete.
func TestStreamEndsBeforeItsTaskRuns(t *testing.T) {
	for _, tc := range []struct {
		name          string
		hasBody, last bool
		connEnd       string // callbacks that still run when the conn ends
	}{
		{"no body", false, false, "handle:x"},
		{"waiting for the body", true, false, "early:x"},
		{"body complete", true, true, "early:x handle:x"},
	} {
		for _, abort := range []bool{true, false} {
			name, want := "conn end/", tc.connEnd
			if abort {
				name, want = "abort/", ""
			}
			t.Run(name+tc.name, func(t *testing.T) {
				// repeated: with LAST and the cancel both there, either
				// may end the wait for the body
				for i := 0; i < 20; i++ {
					h := idRecorder{ids: make(chan string, 2)}
					st := openStream(tc.hasBody)
					st.req.Fields = map[string]Value{"id": "x"}
					if tc.last {
						st.conn.body(st.sid, nil, FlagBodyLast)
					}
					if abort {
						st.conn.end(st.sid)
					} else {
						st.cancel()
					}
					got := runStreamTask(&Server{Handler: h}, st)
					if abort && len(got) != 0 {
						t.Fatalf("frames %+v, want none", got)
					}
					close(h.ids)
					var calls []string
					for c := range h.ids {
						calls = append(calls, c)
					}
					if got := strings.Join(calls, " "); got != want {
						t.Fatalf("callbacks %q, want %q", got, want)
					}
				}
			})
		}
	}
}

// The end of the conn is no ABORT: every stream received whole before it
// still reaches Handle, with ctx cancelled. For an async request or a tap
// that call is all the stream is for.
func TestConnEndStillRunsHandle(t *testing.T) {
	const n = 200
	for _, tc := range []struct {
		name    string
		notify  func(sid uint64) *Frame
		hasBody bool
	}{
		{"async request", func(sid uint64) *Frame {
			return idNotify(sid, FlagNotifyAsync, "x")
		}, false},
		{"tap with a body", func(sid uint64) *Frame {
			return tapNotify(sid, true)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var runs atomic.Int64
			a, ch, served := tapConn(t, &Server{Handler: HandlerFunc(
				func(context.Context, *Request) (*Verdict, error) {
					runs.Add(1)
					return nil, nil
				})})
			go func() {
				for range ch {
				}
			}()
			// one write, so that the read loop ends the conn right
			// after it started the last stream
			var b []byte
			for i := uint64(0); i < n; i++ {
				b = appendFrame(b, tc.notify(2*i+1))
				if tc.hasBody {
					b = appendFrame(b, &Frame{Type: FrameBody,
						Flags: FlagBodyLast, SID: 2*i + 1,
						Payload: []byte("body")})
				}
			}
			b = appendFrame(b, &Frame{Type: FrameDiscon})
			if _, err := a.Write(b); err != nil {
				t.Fatal(err)
			}
			select {
			case <-served:
			case <-time.After(10 * time.Second):
				t.Fatal("serveConn did not return")
			}
			if got := runs.Load(); got != n {
				t.Fatalf("Handle ran for %d of %d streams", got, n)
			}
		})
	}
}

// A second NOTIFY on a sid that is still open replaces the stream: the
// first one's ctx is cancelled and it is not answered, and its end does
// not take the second one out of the map.
func TestRepeatedNotifyReplacesStream(t *testing.T) {
	want := func(t *testing.T, a net.Conn, ch <-chan Frame) {
		t.Helper()
		fs := framesUntil(t, ch, FrameVerdict)
		if len(fs) != 1 || fs[0].SID != 1 {
			t.Fatalf("frames %+v, want one verdict of sid 1", fs)
		}
		if _, _, reason := verdictOf(t, fs[0]); reason != "second" {
			t.Fatalf("reason %q, want the second stream's", reason)
		}
		settle(t, a, ch, 1)
	}
	second := func() (*Verdict, error) { return Deny(403, "second"), nil }

	t.Run("Handle runs", func(t *testing.T) {
		g := newGate()
		a, ch, _ := tapConn(t, &Server{Handler: g})
		send(t, a, idNotify(1, 0, "first"))
		c1 := g.await(t, "handle")
		send(t, a, idNotify(1, 0, "second"))
		c2 := g.await(t, "handle")
		c1.awaitCancel(t)
		c1.end(t, func() (*Verdict, error) {
			return Deny(403, "first"), nil
		})
		settle(t, a, ch, 1)
		if c2.ctx.Err() != nil {
			t.Fatal("the second stream was cancelled with the first")
		}
		c2.end(t, second)
		want(t, a, ch)
	})

	t.Run("waiting for the body", func(t *testing.T) {
		g := newGate()
		a, ch, _ := tapConn(t, &Server{Handler: earlyGate{g}})
		send(t, a, idNotify(1, FlagNotifyHasBody, "first"))
		c1 := g.await(t, "early")
		send(t, a, idNotify(1, FlagNotifyHasBody, "second"))
		c2 := g.await(t, "early")
		c1.awaitCancel(t)
		c1.end(t, undecided)
		c2.leave <- undecided
		// reaches the second stream only if its entry is still there
		send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
			Payload: []byte("two")})
		c := g.await(t, "handle")
		if id := c.req.Get("id"); id != "second" ||
			string(c.req.Body) != "two" {
			t.Fatalf("Handle got id %q body %q", id, c.req.Body)
		}
		c.end(t, second)
		want(t, a, ch)
	})
}

// A stream without a body stays in the map while Handle runs: stray
// BODY frames are not kept, nor are those after LAST.
func TestStreamKeepsNoStrayBody(t *testing.T) {
	st := openStream(false)
	defer st.cancel()
	st.conn.body(st.sid, []byte("stray"), 0)
	st.conn.body(st.sid, []byte("stray"), FlagBodyLast|FlagBodyTruncated)
	if st.body != nil || st.trunc {
		t.Fatalf("no body: kept %q, truncated %v", st.body, st.trunc)
	}

	st = openStream(true)
	defer st.cancel()
	st.conn.body(st.sid, []byte("bo"), 0)
	st.conn.body(st.sid, []byte("dy"), FlagBodyLast)
	st.conn.body(st.sid, []byte("stray"), FlagBodyLast|FlagBodyTruncated)
	if string(st.body) != "body" || st.trunc {
		t.Fatalf("after LAST: kept %q, truncated %v", st.body, st.trunc)
	}
	select {
	case <-st.done:
	default:
		t.Fatal("LAST did not wake the stream task")
	}
}

// BODY frames that come while Handle runs (after LAST, or on a stream
// without a body) leave the body to the handler: the entry is still in
// the map then. The handler owns the slice, its spare capacity too; the
// race detector sees a read loop that still writes there.
func TestStrayBodyWhileHandleRuns(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string // "": no HAS_BODY
	}{
		{"no body", ""},
		{"after LAST", "body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate()
			a, ch, _ := tapConn(t, &Server{Handler: g})
			if tc.body == "" {
				send(t, a, idNotify(1, 0, "slow"))
			} else {
				send(t, a, idNotify(1, FlagNotifyHasBody, "slow"))
				send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast,
					SID: 1, Payload: []byte(tc.body)})
			}
			c := g.await(t, "handle")
			own := append(c.req.Body, "own"...)
			for _, flags := range []uint32{0, FlagBodyLast,
				FlagBodyLast | FlagBodyTruncated} {
				send(t, a, &Frame{Type: FrameBody, Flags: flags, SID: 1,
					Payload: []byte("bad")})
			}
			settle(t, a, ch, 1)
			if string(c.req.Body) != tc.body || c.req.BodyTruncated ||
				string(own) != tc.body+"own" {
				t.Fatalf("body %q truncated %v, the handler's copy %q",
					c.req.Body, c.req.BodyTruncated, own)
			}
			c.end(t, allowed)
			if v := awaitFrame(t, ch, FrameVerdict); v.SID != 1 {
				t.Fatalf("verdict sid = %d, want 1", v.SID)
			}
		})
	}
}
