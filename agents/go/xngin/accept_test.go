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

// scriptListener returns its errs from Accept first, then the conns
// sent on conns, until it is closed.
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
		return nil, err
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

// EMFILE (no descriptor for the next conn) does not end Serve: it logs
// the first error of the run, waits, and serves the next conn. Closing
// the listener still ends it.
func TestServeSurvivesTemporaryAcceptErrors(t *testing.T) {
	emfile := &net.OpError{Op: "accept", Net: "unix",
		Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	l := newScriptListener(emfile, emfile)
	var logs lockedBuf
	srv := &Server{Handler: earlyHandler{}, Logger: log.New(&logs, "", 0)}
	served := make(chan error, 1)
	t0 := time.Now()
	go func() { served <- srv.Serve(l) }()

	a, b := net.Pipe()
	defer a.Close()
	l.conns <- b
	go a.Write((&Frame{Type: FrameEngineHello,
		Payload: KVPairs(Pair{"version", uint32(Version)})}).Marshal())
	readThrough(t, a, FrameAgentHello)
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
