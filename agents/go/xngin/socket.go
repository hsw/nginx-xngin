//go:build !plan9

package xngin

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
)

// listenUnix listens on a "unix:" address of ListenAndServe, after
// clearing a stale socket off the path.
func listenUnix(path string) (net.Listener, error) {
	if !abstractAddr(path) {
		if err := removeStaleSocket(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Close would unlink the path whatever is there by then, another
	// server's socket included. The file it leaves is stale: the next
	// listenUnix removes it.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	return l, nil
}

// abstractAddr reports a Linux abstract address: no file. Package net
// takes a leading "@" for the leading NUL; elsewhere "@" starts an
// ordinary file name.
func abstractAddr(path string) bool {
	return (runtime.GOOS == "linux" || runtime.GOOS == "android") &&
		(strings.HasPrefix(path, "@") || strings.HasPrefix(path, "\x00"))
}

// removeStaleSocket clears path for a bind. Nothing there: fine. A
// socket that refuses a connect is stale and removed; one that accepts
// it belongs to a running server and is refused, as is anything but a
// socket. Lstat does not follow a symlink, so a link to a socket is
// refused too.
func removeStaleSocket(path string) error {
	probed, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("unix:%s: %w", path, err)
	}
	if probed.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("unix:%s: exists and is not a socket: %w",
			path, syscall.EADDRINUSE)
	}
	// package net connects without blocking: on Linux a server whose
	// backlog is full fails the connect (EAGAIN) rather than stall it
	c, err := net.Dial("unix", path)
	if err == nil {
		c.Close()
	}
	switch {
	case err == nil, errors.Is(err, syscall.EAGAIN):
		return fmt.Errorf("unix:%s: in use by a running server: %w",
			path, syscall.EADDRINUSE)
	case errors.Is(err, syscall.ECONNREFUSED):
		return removeProbed(path, probed)
	case errors.Is(err, fs.ErrNotExist):
		return nil // removed since the Lstat
	}
	return fmt.Errorf("unix:%s: %w", path, err)
}

// removeProbed removes path if it is still the socket probed describes:
// the one that refused the connect. A file or socket put in its place
// since the probe (a new server's) is left alone, unless it comes
// between this check and the removal (see Limits at ListenAndServe). A
// path already gone is fine: another server starting on the same stale
// socket removed it first, and the bind decides between the two.
func removeProbed(path string, probed fs.FileInfo) error {
	now, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("unix:%s: %w", path, err)
	}
	if !os.SameFile(now, probed) {
		return fmt.Errorf("unix:%s: replaced while it was checked", path)
	}
	if err := os.Remove(path); err != nil &&
		!errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("unix:%s: %w", path, err)
	}
	return nil
}
