package xngin

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// sockDir is a temp dir with a short path: sun_path holds 108 bytes,
// and t.TempDir puts the test's name in the path.
func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xngin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// staleSocket leaves at path what a killed agent does: a socket file
// nothing listens on.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
}

// startUnix runs ListenAndServe on a unix path until a conn to it is
// served, and returns the channel its error comes on.
func startUnix(t *testing.T, path string) <-chan error {
	t.Helper()
	served := make(chan error, 1)
	srv := &Server{Handler: earlyHandler{}}
	go func() { served <- srv.ListenAndServe("unix:" + path) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("unix", path)
		if err == nil {
			defer c.Close()
			shakeHands(t, c)
			return served
		}
		select {
		case err := <-served:
			t.Fatalf("ListenAndServe(unix:%s): %v", path, err)
		case <-time.After(time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("unix:%s does not come up: %v", path, err)
		}
	}
}

// listenerFd finds this process's listener on a unix path by its
// descriptor, as ListenAndServe hands out none; -1 if there is none.
func listenerFd(t *testing.T, path string) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range fds {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		sa, err := syscall.Getsockname(fd)
		if err != nil {
			continue
		}
		if u, ok := sa.(*syscall.SockaddrUnix); !ok || u.Name != path {
			continue
		}
		// a conn accepted on the listener has its name too
		if on, _ := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET,
			syscall.SO_ACCEPTCONN); on != 0 {
			return fd
		}
	}
	return -1
}

// breakListener makes accept on ListenAndServe's listener fail with
// EINVAL, which ends Serve, and checks that ListenAndServe returns that
// error with the listener closed.
func breakListener(t *testing.T, path string, served <-chan error) {
	t.Helper()
	fd := listenerFd(t, path)
	if fd < 0 {
		t.Fatalf("no listener on %q", path)
	}
	// a socket that does not listen takes over the descriptor. The
	// shutdown of the real one, kept open for it, wakes the accept.
	other, err := syscall.Socket(syscall.AF_UNIX,
		syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(other)
	old, err := syscall.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(old)
	if err := syscall.Dup3(other, fd, syscall.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Shutdown(old, syscall.SHUT_RDWR); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-served:
		if !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("ListenAndServe returned %v, want EINVAL", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return after its listener broke")
	}
	// "socket:[inode]": a descriptor reused since names another one
	link := func(fd int) string {
		s, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		return s
	}
	if link(fd) == link(other) {
		t.Fatal("ListenAndServe returned with its listener open")
	}
}

// refused runs ListenAndServe on a unix path it must not take: the
// error names the path, says why and is still the EADDRINUSE of a bind.
func refused(t *testing.T, path, why string) {
	t.Helper()
	served := make(chan error, 1)
	srv := &Server{Handler: earlyHandler{}}
	go func() { served <- srv.ListenAndServe("unix:" + path) }()
	select {
	case err := <-served:
		if err == nil || !strings.Contains(err.Error(), "unix:"+path+": "+why) {
			t.Fatalf("ListenAndServe returned %v, want %q for %s", err, why, path)
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Errorf("%v is not EADDRINUSE", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ListenAndServe did not refuse %s", path)
	}
}

// An agent starts again on the socket file its killed predecessor left.
func TestListenAndServeRemovesStaleSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	staleSocket(t, path)
	breakListener(t, path, startUnix(t, path))
}

// ListenAndServe closes its listener when Serve fails, so that a second
// call can bind the path again.
func TestListenAndServeAgainAfterServeError(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	for range 2 {
		breakListener(t, path, startUnix(t, path))
	}
}

// ListenAndServe does not unlink the path when it closes its listener:
// another server's socket may be there by then.
func TestListenAndServeCloseKeepsOtherSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	served := startUnix(t, path)
	other, err := net.Listen("unix", path+".new")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	breakListener(t, path, served)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the other server's socket is gone: %v", err)
	}
	c.Close()
}

// A socket a server still accepts on stays, and so does the server.
func TestListenAndServeRefusesLiveSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	served := startUnix(t, path)
	refused(t, path, "in use by a running server")
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the running server lost its socket: %v", err)
	}
	defer c.Close()
	shakeHands(t, c)
	breakListener(t, path, served)
}

// A server too busy to accept (its backlog is full) is a live one: the
// probe neither waits for it nor takes its socket for a stale one.
func TestListenAndServeRefusesFullBacklog(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	fd, err := syscall.Socket(syscall.AF_UNIX,
		syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	for {
		c, err := net.Dial("unix", path)
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	refused(t, path, "in use by a running server")
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the busy server lost its socket: %v", err)
	}
}

// Anything but a socket stays, a symlink to a stale socket included.
func TestListenAndServeRefusesNonSocket(t *testing.T) {
	dir := sockDir(t)
	file, sock, link := filepath.Join(dir, "f"), filepath.Join(dir, "s"),
		filepath.Join(dir, "l")
	if err := os.WriteFile(file, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	staleSocket(t, sock)
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, link} {
		refused(t, path, "exists and is not a socket")
	}
	for _, path := range []string{file, sock, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("removed: %v", err)
		}
	}
}

// A socket put at the path after the probe is another server's: only
// the one that refused the connect is removed.
func TestRemoveProbedKeepsReplacement(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	staleSocket(t, path)
	probed, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	// made while the first still exists, so it has an inode of its own
	staleSocket(t, path+".new")
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if err := removeProbed(path, probed); err == nil ||
		!strings.Contains(err.Error(), "unix:"+path+": replaced") {
		t.Errorf("removeProbed returned %v, want the path replaced", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the replacement is gone: %v", err)
	}
}

// A probed socket that is gone by the time it is to be removed leaves
// the path free for the bind.
func TestRemoveProbedAlreadyGone(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	staleSocket(t, path)
	probed, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := removeProbed(path, probed); err != nil {
		t.Errorf("removeProbed returned %v for a path already free", err)
	}
}

// Servers starting at once on one stale path all clear it: the ones that
// find the file already gone go on to the bind.
func TestRemoveStaleSocketTogether(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	const servers = 8
	for range 100 {
		staleSocket(t, path)
		start := make(chan struct{})
		errs := make(chan error, servers)
		for range servers {
			go func() {
				<-start
				errs <- removeStaleSocket(path)
			}()
		}
		close(start)
		for range servers {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// An abstract address has no file: a file of that name does not matter,
// and a leading NUL, no valid path, is taken.
func TestListenAndServeAbstractAddress(t *testing.T) {
	t.Chdir(sockDir(t))
	name := "@xngin-test-" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	breakListener(t, name, startUnix(t, name))
	// Getsockname gives the NUL as "@"
	breakListener(t, name, startUnix(t, "\x00"+name[1:]))
}
