"""A receiver for the `--events unix:PATH` of leak_watch and crs_waf, and
what the agents' stderr says about that socket."""

import os
import re
import selectors
import socket
import threading

from stacklib import poll

# what a connect to a path where no socket is fails with
NO_SOCKET = "No such file or directory (os error 2)"


class EventReceiver:
    """a receiver of events on a thread of its own: listens on `path`,
    takes every connection and keeps what each one sends. With `read`
    off it only accepts"""

    def __init__(self, path, read=True):
        self.path, self.read = str(path), read
        self.got = []               # one bytearray per connection
        self.conns = []
        self._stop, self._wake = socket.socketpair()
        self._l = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # at `path` only once it listens: a connect before that is refused
        self._l.bind(self.path + ".new")
        self._l.listen(8)
        os.rename(self.path + ".new", self.path)
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        with selectors.DefaultSelector() as sel:
            sel.register(self._wake, selectors.EVENT_READ)
            sel.register(self._l, selectors.EVENT_READ)
            while True:
                for key, _ in sel.select():
                    if key.fileobj is self._wake:
                        return
                    if key.fileobj is self._l:
                        c = self._l.accept()[0]
                        self.got.append(bytearray())
                        self.conns.append(c)
                        if self.read:
                            sel.register(c, selectors.EVENT_READ,
                                         self.got[-1])
                        continue
                    d = key.fileobj.recv(65536)
                    if d:
                        key.data.extend(d)
                    else:
                        sel.unregister(key.fileobj)

    def lines(self, n, timeout=10.0):
        """the lines (newline included) of every connection once there
        are `n`, or at the timeout; a connection holds nothing but whole
        lines then"""
        poll(lambda: sum(g.count(b"\n") for g in list(self.got)),
             lambda k: k >= n, timeout)
        data = [bytes(g) for g in list(self.got)]
        assert all(d == b"" or d.endswith(b"\n") for d in data), data
        return [x.decode() for d in data for x in d.splitlines(True)]

    def close(self):
        """go away as a receiver that exits: the listener and every
        connection closed, the socket file removed"""
        if self._t is None:
            return
        self._stop.close()
        self._t.join(5)
        assert not self._t.is_alive()
        self._t = None
        for c in (self._wake, self._l, *self.conns):
            c.close()
        os.unlink(self.path)


def socket_lines(log):
    """what an agent's stderr (`log`, its text) says of its events
    socket, the common start and end of each line dropped"""
    return [m[1] for m in re.finditer(
        r"^event socket \S+: (.*?)(?:; events wait in the queue)?$",
        log, re.M)]
