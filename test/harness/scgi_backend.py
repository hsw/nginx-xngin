"""A minimal SCGI (and uwsgi) responder for tests.

CgiResponder(routes, proto) is a connection handler, handler(sock,
_req), for one request per connection as nginx sends it:
  scgi:  a netstring of NUL-separated params ("<len>:...,"), then the
         request body (CONTENT_LENGTH)
  uwsgi: a 4-byte header (modifier1, little-endian vars size,
         modifier2), the vars as 16-bit little-endian length-prefixed
         key/value strings, then the request body (CONTENT_LENGTH)
The reply is CGI-style for both: a Status line, the route's headers, an
empty line and the body, then the handler shuts its side down (the body
ends at the close when the reply has no Content-Length).  The route is
looked up by the path of the REQUEST_URI param
(scgi_param / uwsgi_param REQUEST_URI $request_uri), unknown -> 404.
"""

import socket
import struct


class _Reader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def need(self, n):
        while len(self.buf) < n:
            d = self.sock.recv(65536)
            if not d:
                return False
            self.buf += d
        return True

    def take(self, n):
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def until(self, sep):
        while sep not in self.buf:
            d = self.sock.recv(65536)
            if not d:
                return None
            self.buf += d
        out, _, self.buf = self.buf.partition(sep)
        return out


def encode_scgi(params, body=b""):
    """a request as nginx sends it (for tests of the responder)"""
    p = dict(CONTENT_LENGTH=str(len(body)), **params)
    h = b"".join(k.encode() + b"\0" + v.encode() + b"\0"
                 for k, v in p.items())
    return b"%d:%s,%s" % (len(h), h, body)


def encode_uwsgi(params, body=b""):
    p = dict(CONTENT_LENGTH=str(len(body)), **params)
    v = b"".join(struct.pack("<H", len(k)) + k.encode()
                 + struct.pack("<H", len(x)) + x.encode()
                 for k, x in p.items())
    return struct.pack("<BHB", 0, len(v), 0) + v + body


def read_scgi(sock):
    """(params, body) of one SCGI request, or None at EOF (a short body
    included)"""
    rd = _Reader(sock)
    n = rd.until(b":")
    if n is None or not rd.need(int(n) + 1):
        return None
    f = rd.take(int(n)).split(b"\0")
    rd.take(1)                                  # the netstring's ","
    params = {f[i].decode("latin-1"): f[i + 1].decode("latin-1")
              for i in range(0, len(f) - 1, 2)}
    return _request(rd, params)


def read_uwsgi(sock):
    """(params, body) of one uwsgi request, or None at EOF (a short body
    included)"""
    rd = _Reader(sock)
    if not rd.need(4):
        return None
    _, size, _ = struct.unpack("<BHB", rd.take(4))
    if not rd.need(size):
        return None
    v = rd.take(size)
    params = {}
    i = 0
    while i < len(v):
        kl = struct.unpack("<H", v[i:i + 2])[0]
        k = v[i + 2:i + 2 + kl]
        i += 2 + kl
        vl = struct.unpack("<H", v[i:i + 2])[0]
        params[k.decode("latin-1")] = v[i + 2:i + 2 + vl].decode("latin-1")
        i += 2 + vl
    return _request(rd, params)


def _request(rd, params):
    """(params, body), or None when the body ends short of
    CONTENT_LENGTH"""
    n = int(params.get("CONTENT_LENGTH") or 0)
    if not rd.need(n):
        return None
    return params, rd.take(n)


class CgiResponder:
    """routes: {path: dict(status=200, headers={...}, body=b"...",
    cl=True, declared=None, chunk=65536)}.
    cl: send Content-Length (declared, if set, else the body length);
    without it the body ends at the close.  The head and the body go
    out in `chunk`-byte writes.
    requests lists the params per request, done the paths whose reply
    went out in full."""

    def __init__(self, routes, proto="scgi"):
        assert proto in ("scgi", "uwsgi"), proto
        self.routes = routes
        self.read = read_scgi if proto == "scgi" else read_uwsgi
        self.requests = []
        self.done = []

    def __call__(self, c, _req=None):
        try:
            req = self.read(c)
            if req is None:
                return
            params, _ = req
            self.requests.append(params)
            path = params.get("REQUEST_URI", "").split("?")[0]
            rt = self.routes.get(path, {"status": 404})
            body = rt.get("body", b"")
            head = [f"Status: {rt.get('status', 200)} X"]
            for k, v in rt.get("headers", {}).items():
                head.append(f"{k}: {v}")
            if rt.get("cl", True):
                n = rt.get("declared")
                head.append("Content-Length: %d"
                            % (len(body) if n is None else n))
            data = ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body
            step = rt.get("chunk", 65536)
            for i in range(0, len(data), step):
                c.sendall(data[i:i + step])
            self.done.append(path)
            c.shutdown(socket.SHUT_WR)
        except OSError:
            return
