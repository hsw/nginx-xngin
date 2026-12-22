package xngin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

// A second tap on the sid of one whose handler still runs takes a slot of
// its own: the first keeps its slot while its handler runs.
func TestRepeatedTapKeepsBothSlots(t *testing.T) {
	g := newGate()
	a, ch, _ := tapConn(t, &Server{Handler: g, MaxTapStreams: 2})
	send(t, a, tapNotify(1, false))
	c1 := g.await(t, "handle")
	send(t, a, tapNotify(1, false))
	c2 := g.await(t, "handle")
	c1.awaitCancel(t)
	wantSkipped(t, a, ch, 3, false)

	c1.end(t, allowed)
	send(t, a, tapNotify(5, false))
	c5 := g.await(t, "handle")
	wantSkipped(t, a, ch, 7, false)
	c2.end(t, allowed)
	c5.end(t, allowed)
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

// ---------- the budget for response taps ----------

// wantSkipped sends a tap that must find no free slot: the next frame
// is its verdict, a bare allow.
func wantSkipped(t *testing.T, a net.Conn, ch <-chan Frame, sid uint64,
	hasBody bool) {
	t.Helper()
	send(t, a, tapNotify(sid, hasBody))
	fs := framesUntil(t, ch, FrameVerdict)
	if len(fs) != 1 || fs[0].SID != sid {
		t.Fatalf("frames %+v, want only the verdict of sid %d", fs, sid)
	}
	wantBareAllow(t, fs[0])
}

// wantNoCall checks that no callback is parked.
func (g gate) wantNoCall(t *testing.T) {
	t.Helper()
	select {
	case c := <-g.calls:
		t.Fatalf("callback %q runs", c.name)
	default:
	}
}

// A tap over the budget is answered allow at once and counted. Its
// handler never runs, whatever BODY frames follow, and the next tap
// gets the slot a finished one gave back.
func TestTapOverBudgetIsSkipped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGate()
		srv := &Server{Handler: g, MaxTapStreams: 2}
		a, ch, _ := tapConn(t, srv)
		await := func(sid uint64) *gateCall {
			t.Helper()
			c := g.await(t, "handle")
			if id := c.req.Get("id"); id != fmt.Sprint(sid) {
				t.Fatalf("Handle runs for sid %v, want %d", id, sid)
			}
			return c
		}
		allow := func(c *gateCall, sid uint64) {
			t.Helper()
			c.end(t, allowed)
			if v := awaitFrame(t, ch, FrameVerdict); v.SID != sid {
				t.Fatalf("verdict sid = %d, want %d", v.SID, sid)
			}
		}
		send(t, a, tapNotify(1, false))
		c1 := await(1)
		send(t, a, tapNotify(3, true))
		send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 3,
			Payload: []byte("body")})
		c3 := await(3)
		if n := srv.TapsSkipped(); n != 0 {
			t.Fatalf("TapsSkipped = %d within the budget", n)
		}

		wantSkipped(t, a, ch, 5, true)
		wantSkipped(t, a, ch, 7, false)
		if n := srv.TapsSkipped(); n != 2 {
			t.Fatalf("TapsSkipped = %d, want 2", n)
		}
		send(t, a, &Frame{Type: FrameBody, SID: 5, Payload: []byte("bo")})
		send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 5,
			Payload: []byte("dy")})
		settle(t, a, ch, 5, 7)

		allow(c1, 1)
		send(t, a, tapNotify(9, false))
		allow(await(9), 9)
		allow(c3, 3)
		// on the fake clock a callback that starts late has run by now
		time.Sleep(time.Minute)
		g.wantNoCall(t)
	})
}

// However a tap ends, its slot is free again: the one slot is taken
// (the next tap is skipped), and once the stream task is over another
// tap gets it.
func TestTapSlotFreedOnEveryWayOut(t *testing.T) {
	failed := func() (*Verdict, error) { return nil, errors.New("no") }
	for _, tc := range []struct {
		name, callback string
		fn             func() (*Verdict, error)
	}{
		{"handle verdict", "handle", allowed},
		{"handle error", "handle", failed},
		{"handle panic", "handle", boom},
		{"handle goexit", "handle", goexit},
		{"early verdict", "early", allowed},
		{"early error", "early", failed},
		{"early panic", "early", boom},
		{"early goexit", "early", goexit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGate()
			var h Handler = g
			if tc.callback == "early" {
				h = earlyGate{g}
			}
			srv := &Server{Handler: h, MaxTapStreams: 1}
			a, ch, _ := tapConn(t, srv)
			hasBody := tc.callback == "early"
			send(t, a, tapNotify(1, hasBody))
			c := g.await(t, tc.callback)
			wantSkipped(t, a, ch, 3, hasBody)
			c.end(t, tc.fn)
			if v := awaitFrame(t, ch, FrameVerdict); v.SID != 1 {
				t.Fatalf("verdict sid = %d, want 1", v.SID)
			}

			send(t, a, tapNotify(5, hasBody))
			c = g.await(t, tc.callback)
			// one slot, not two
			wantSkipped(t, a, ch, 7, hasBody)
			c.end(t, allowed)
		})
	}
}

// An ABORT does not free the slot of a tap whose handler still runs:
// the budget counts handlers and bodies the agent holds, not the
// engine's streams.
func TestAbortedTapKeepsSlotUntilHandlerReturns(t *testing.T) {
	g := newGate()
	a, ch, _ := tapConn(t, &Server{Handler: g, MaxTapStreams: 1})
	send(t, a, tapNotify(1, false))
	c := g.await(t, "handle")
	send(t, a, &Frame{Type: FrameAbort, SID: 1})
	c.awaitCancel(t)
	wantSkipped(t, a, ch, 3, false)

	c.end(t, func() (*Verdict, error) { return nil, c.ctx.Err() })
	settle(t, a, ch, 1)
	send(t, a, tapNotify(5, false))
	g.await(t, "handle").end(t, allowed)
	if v := awaitFrame(t, ch, FrameVerdict); v.SID != 5 {
		t.Fatalf("verdict sid = %d, want 5", v.SID)
	}
}

// A tap aborted while it waits for its body gives the slot back too.
func TestTapAbortedBeforeLastFreesSlot(t *testing.T) {
	g := newGate()
	a, ch, _ := tapConn(t, &Server{Handler: earlyGate{g}, MaxTapStreams: 1})
	send(t, a, tapNotify(1, true))
	c := g.await(t, "early")
	c.leave <- undecided
	wantSkipped(t, a, ch, 3, true)
	send(t, a, &Frame{Type: FrameAbort, SID: 1})
	c.awaitEnd(t)
	send(t, a, tapNotify(5, true))
	g.await(t, "early").end(t, allowed)
}

// The verdict of a skipped tap does not hold up the read loop: while its
// Write blocks on a peer that does not read, an ABORT still cancels the
// ctx of a running handler.
func TestSkippedTapWriteDoesNotBlockReads(t *testing.T) {
	g := newGate()
	a, b := net.Pipe()
	defer a.Close()
	go (&Server{Handler: g, MaxTapStreams: 1}).serveConn(b)
	handshake(t, a)
	// a pipe has no buffer: a read loop that is stuck fails the sends
	a.SetDeadline(time.Now().Add(2 * time.Second))
	send(t, a, tapNotify(1, false))
	c := g.await(t, "handle")

	send(t, a, tapNotify(3, false))
	want := (&Frame{Type: FrameVerdict, Flags: FlagFin, SID: 3,
		Payload: KVPairs(Pair{"action", "allow"})}).Marshal()
	got := make([]byte, len(want))
	// one byte read: the Write has begun, and blocks on the rest
	if _, err := io.ReadFull(a, got[:1]); err != nil {
		t.Fatalf("no verdict for the skipped tap: %v", err)
	}
	send(t, a, &Frame{Type: FrameAbort, SID: 1})
	c.awaitCancel(t)

	if _, err := io.ReadFull(a, got[1:]); err != nil {
		t.Fatalf("rest of the verdict: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("read %x, want the skipped tap's allow %x", got, want)
	}
	c.end(t, allowed)
}

// Only taps use the budget: a request, an async request and a blocking
// response inspection neither take a slot nor need one.
func TestTapBudgetIsForTapsOnly(t *testing.T) {
	others := func(sid uint64, id string) []*Frame {
		return []*Frame{
			idNotify(sid, 0, id),
			idNotify(sid+2, FlagNotifyAsync, id),
			msgNotify(sid+4, "http-response", 0, Pair{"id", id}),
		}
	}
	g := newGate()
	srv := &Server{Handler: g, MaxTapStreams: 1}
	a, ch, _ := tapConn(t, srv)
	var parked []*gateCall
	for _, f := range others(1, "slow") {
		send(t, a, f)
		parked = append(parked, g.await(t, "handle"))
	}
	send(t, a, tapNotify(7, false))
	parked = append(parked, g.await(t, "handle"))

	wantSkipped(t, a, ch, 9, false)
	for _, f := range others(11, "ok") {
		send(t, a, f)
		if v := awaitFrame(t, ch, FrameVerdict); v.SID != f.SID {
			t.Fatalf("verdict sid = %d, want %d", v.SID, f.SID)
		}
	}
	if n := srv.TapsSkipped(); n != 1 {
		t.Fatalf("TapsSkipped = %d, want 1", n)
	}
	for _, c := range parked {
		c.end(t, allowed)
	}
}

// Unset, the budget is twice MaxStreams (its default too), without an
// overflow.
func TestTapBudgetDefault(t *testing.T) {
	for _, tc := range []struct {
		taps, streams uint32
		want          int64
	}{
		{0, 0, 2 * DefaultMaxStreams},
		{0, 3, 6},
		{0, 1 << 31, 1 << 32},
		{5, 0, 5},
		{5, 100, 5},
	} {
		srv := &Server{MaxTapStreams: tc.taps, MaxStreams: tc.streams}
		if got := srv.tapSlots(); got != tc.want {
			t.Errorf("MaxTapStreams %d, MaxStreams %d: %d slots, want %d",
				tc.taps, tc.streams, got, tc.want)
		}
	}

	g := newGate()
	a, ch, _ := tapConn(t, &Server{Handler: g, MaxStreams: 1})
	send(t, a, tapNotify(1, false))
	c1 := g.await(t, "handle")
	send(t, a, tapNotify(3, false))
	c3 := g.await(t, "handle")
	wantSkipped(t, a, ch, 5, false)
	c1.end(t, allowed)
	c3.end(t, allowed)
}

// Each conn has its own budget; TapsSkipped counts over all of them.
func TestTapBudgetPerConn(t *testing.T) {
	g := newGate()
	srv := &Server{Handler: g, MaxTapStreams: 1}
	a1, ch1, _ := tapConn(t, srv)
	a2, ch2, _ := tapConn(t, srv)
	send(t, a1, tapNotify(1, false))
	c1 := g.await(t, "handle")
	send(t, a2, tapNotify(1, false))
	c2 := g.await(t, "handle")
	wantSkipped(t, a1, ch1, 3, false)
	wantSkipped(t, a2, ch2, 3, false)
	if n := srv.TapsSkipped(); n != 2 {
		t.Fatalf("TapsSkipped = %d, want 2", n)
	}
	c1.end(t, allowed)
	c2.end(t, allowed)
}

// A skipped tap on a sid still open ends the stream it replaces, as any
// NOTIFY does: its BODY frames must not land in that stream.
func TestSkippedTapEndsStreamOnItsSid(t *testing.T) {
	g := newGate()
	a, ch, _ := tapConn(t, &Server{Handler: earlyGate{g}, MaxTapStreams: 1})
	send(t, a, tapNotify(3, true))
	tap := g.await(t, "early")
	send(t, a, idNotify(1, FlagNotifyHasBody, "old"))
	old := g.await(t, "early")

	wantSkipped(t, a, ch, 1, true)
	old.awaitCancel(t)
	send(t, a, &Frame{Type: FrameBody, Flags: FlagBodyLast, SID: 1,
		Payload: []byte("the tap's")})
	old.end(t, func() (*Verdict, error) { return Deny(403, "old"), nil })
	settle(t, a, ch, 1)
	g.wantNoCall(t)
	tap.end(t, allowed)
}

// tillCancel holds every stream until its ctx ends.
var tillCancel = HandlerFunc(func(ctx context.Context, _ *Request) (
	*Verdict, error) {
	<-ctx.Done()
	return nil, ctx.Err()
})

// Skipped taps are logged at most once a minute, with the budget and
// the total so far. Without a Logger they are only counted.
func TestSkippedTapsLogThrottled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs lockedBuf
		srv := &Server{Handler: tillCancel, MaxTapStreams: 1,
			Logger: log.New(&logs, "", 0)}
		a, ch, _ := tapConn(t, srv)
		send(t, a, tapNotify(1, false))
		sid := uint64(3)
		skip := func(n int) {
			for ; n > 0; n-- {
				wantSkipped(t, a, ch, sid, false)
				sid += 2
			}
			synctest.Wait()
		}
		skip(5)
		time.Sleep(time.Minute - time.Nanosecond)
		skip(1)
		lines := strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n")
		if len(lines) != 1 || !strings.Contains(lines[0], "not inspected") ||
			!strings.Contains(lines[0], "MaxTapStreams 1") ||
			!strings.Contains(lines[0], "1 skipped so far") {
			t.Fatalf("logged %q, want one line for the first skip", lines)
		}
		time.Sleep(time.Nanosecond)
		skip(2)
		lines = strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n")
		if len(lines) != 2 ||
			!strings.Contains(lines[1], "7 skipped so far") {
			t.Fatalf("logged %q, want a second line for the 7th", lines)
		}
	})

	srv := &Server{Handler: tillCancel, MaxTapStreams: 1}
	a, ch, _ := tapConn(t, srv)
	send(t, a, tapNotify(1, false))
	wantSkipped(t, a, ch, 3, false)
	if n := srv.TapsSkipped(); n != 1 {
		t.Fatalf("TapsSkipped = %d, want 1", n)
	}
	// the read loop is past the skip, whose verdict goes out first
	settle(t, a, ch)
	if srv.tapSkipLogAt.Load() != 0 {
		t.Fatal("a log line was due without a Logger")
	}
}

// Whatever the Logger does with the line of a skipped tap (block, panic,
// runtime.Goexit), the read loop goes on: the tap is answered, and so
// are later streams. A blocked line does not hold up the conn's end.
func TestSkippedTapFailingLogger(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	for _, tc := range []struct {
		name string
		fail func()
	}{
		{"block", func() { <-release }},
		{"panic", func() { panic("writer") }},
		{"goexit", runtime.Goexit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{}, 1)
			srv := &Server{Handler: HandlerFunc(func(ctx context.Context,
				r *Request) (*Verdict, error) {
				if r.Msg == "http-response" {
					<-ctx.Done()
				}
				return Allow(), nil
			}), MaxTapStreams: 1,
				Logger: log.New(failingWriter{func() {
					entered <- struct{}{}
					tc.fail()
				}}, "", 0)}
			a, ch, served := tapConn(t, srv)
			send(t, a, tapNotify(1, false))
			wantSkipped(t, a, ch, 3, false)
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("the skip was not logged")
			}
			wantOkVerdict(t, a, ch, 5)
			wantSkipped(t, a, ch, 7, false)
			a.Close()
			select {
			case <-served:
			case <-time.After(2 * time.Second):
				t.Fatal("serveConn did not return")
			}
		})
	}
}
