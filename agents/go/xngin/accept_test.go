package xngin

import (
	"bytes"
	"errors"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// scriptListener returns its errs from Accept first (a nil one waits
// for a conn instead), then the conns sent on conns, until it is
// closed.
type scriptListener struct {
	errs  []error
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newScriptListener(errs ...error) *scriptListener {
	return &scriptListener{errs: errs, conns: make(chan net.Conn, 1),
		done: make(chan struct{})}
}

func (l *scriptListener) Accept() (net.Conn, error) {
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		if err != nil {
			return nil, err
		}
	}
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, &net.OpError{Op: "accept", Net: "pipe", Err: net.ErrClosed}
	}
}

func (l *scriptListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *scriptListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// lockedBuf is a log sink safe to read while a server may still write.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuf) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// shakeHands runs the XNAP handshake on a: a server serves the conn.
func shakeHands(t *testing.T, a net.Conn) {
	t.Helper()
	go a.Write((&Frame{Type: FrameEngineHello,
		Payload: KVPairs(Pair{"version", uint32(Version)})}).Marshal())
	readThrough(t, a, FrameAgentHello)
}

// EMFILE (no descriptor for the next conn) does not end Serve, nor does
// a timeout that is not the listener's deadline: it logs the first error
// of the run, waits, and serves the next conn. Closing the listener
// still ends it.
func TestServeSurvivesTemporaryAcceptErrors(t *testing.T) {
	emfile := &net.OpError{Op: "accept", Net: "unix",
		Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	l := newScriptListener(emfile, os.NewSyscallError("accept4", syscall.ETIMEDOUT))
	var logs lockedBuf
	srv := &Server{Handler: earlyHandler{}, Logger: log.New(&logs, "", 0)}
	served := make(chan error, 1)
	t0 := time.Now()
	go func() { served <- srv.Serve(l) }()

	a, b := net.Pipe()
	defer a.Close()
	l.conns <- b
	shakeHands(t, a)
	if d := time.Since(t0); d < 2*acceptPause {
		t.Fatalf("served after %v: no pause after each accept error", d)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve returned: %v", err)
	default:
	}
	if n := strings.Count(logs.String(), "xngin: accept:"); n != 1 {
		t.Fatalf("%d accept lines logged, want 1:\n%s", n, logs.String())
	}

	l.Close()
	select {
	case err := <-served:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after the listener closed")
	}
}

// An accept error that is not temporary still ends Serve, as before.
func TestServeReturnsPermanentAcceptError(t *testing.T) {
	broken := errors.New("listener broken")
	srv := &Server{Handler: earlyHandler{}}
	if err := srv.Serve(newScriptListener(broken)); err != broken {
		t.Fatalf("Serve returned %v, want %v", err, broken)
	}
}

// Each run of temporary accept errors is logged, not only the first
// one: a conn accepted in between ends a run.
func TestServeLogsEachRunOfAcceptErrors(t *testing.T) {
	emfile := os.NewSyscallError("accept4", syscall.EMFILE)
	l := newScriptListener(emfile, nil, emfile)
	defer l.Close()
	var logs lockedBuf
	srv := &Server{Handler: earlyHandler{}, Logger: log.New(&logs, "", 0)}
	go srv.Serve(l)

	for run := 1; run <= 2; run++ {
		a, b := net.Pipe()
		defer a.Close()
		l.conns <- b
		shakeHands(t, a)
		if n := strings.Count(logs.String(), "xngin: accept:"); n < run {
			t.Fatalf("%d accept lines logged after run %d:\n%s", n, run,
				logs.String())
		}
	}
}

// A listener past its deadline fails every accept with an error that is
// both a timeout and temporary: Serve returns it instead of retrying
// forever.
func TestServeReturnsAcceptTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.(*net.TCPListener).SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Handler: earlyHandler{}}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	select {
	case err := <-served:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Serve returned %v, want the timeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve still retries an accept past the deadline")
	}
}

// A port alone is a listen address. The port is taken, so
// ListenAndServe returns, and its error has the address it tried.
func TestListenAndServePortAlone(t *testing.T) {
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"tcp:" + port, port} {
		err := (&Server{Handler: earlyHandler{}}).ListenAndServe(addr)
		var op *net.OpError
		if !errors.As(err, &op) || op.Addr == nil || op.Addr.String() != ":"+port {
			t.Errorf("ListenAndServe(%q) = %v, want a failed bind of :%s",
				addr, err, port)
		}
	}
}
