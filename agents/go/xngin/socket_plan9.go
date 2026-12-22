package xngin

import "net"

// listenUnix leaves the error to package net: Plan 9 has no unix
// sockets.
func listenUnix(path string) (net.Listener, error) {
	return net.Listen("unix", path)
}
