"""A minimal FastCGI responder for tests.

FcgiResponder(routes) is a connection handler, handler(sock, _req): it
serves FastCGI requests on one accepted connection, as nginx sends them
(BEGIN_REQUEST, PARAMS, the empty PARAMS, STDIN up to the empty STDIN).
A request whose BEGIN_REQUEST carries FCGI_KEEP_CONN (fastcgi_keep_conn
on) leaves the connection open for the next one; without it the
handler returns after END_REQUEST and its caller closes the socket.

The reply is CGI-style: a Status line, the route's headers and the body
in STDOUT records, then the empty STDOUT and END_REQUEST.  The route is
looked up by the path of the REQUEST_URI param (fastcgi_param
REQUEST_URI $request_uri), unknown -> 404.
"""

import struct
import time

VERSION = 1
BEGIN_REQUEST, ABORT_REQUEST, END_REQUEST = 1, 2, 3
PARAMS, STDIN, STDOUT, STDERR = 4, 5, 6, 7
RESPONDER = 1
KEEP_CONN = 1

_HDR = struct.Struct(">BBHHBx")


def record(rtype, req_id, data=b"", pad=True):
    """one record; pad: to a multiple of 8 bytes, as most FastCGI
    servers do"""
    padding = (-len(data)) % 8 if pad else 0
    return (_HDR.pack(VERSION, rtype, req_id, len(data), padding) + data
            + b"\0" * padding)


def _nv_len(n):
    return bytes([n]) if n < 128 else struct.pack(">I", n | 0x80000000)


def encode_params(params):
    """name-value pairs of a PARAMS stream"""
    out = b""
    for k, v in params.items():
        k, v = k.encode("latin-1"), v.encode("latin-1")
        out += _nv_len(len(k)) + _nv_len(len(v)) + k + v
    return out


def decode_params(data):
    out = {}
    i = 0
    while i < len(data):
        lens = []
        for _ in range(2):
            if data[i] < 128:
                lens.append(data[i])
                i += 1
            else:
                lens.append(struct.unpack(">I", data[i:i + 4])[0]
                            & 0x7fffffff)
                i += 4
        k = data[i:i + lens[0]]
        v = data[i + lens[0]:i + lens[0] + lens[1]]
        i += lens[0] + lens[1]
        out[k.decode("latin-1")] = v.decode("latin-1")
    return out


def encode_request(params, req_id=1, keep_conn=False, stdin=b""):
    """a request as nginx sends it (for tests of the responder)"""
    out = record(BEGIN_REQUEST, req_id,
                 struct.pack(">HB5x", RESPONDER,
                             KEEP_CONN if keep_conn else 0), pad=False)
    if params:
        out += record(PARAMS, req_id, encode_params(params), pad=False)
    out += record(PARAMS, req_id, pad=False)
    if stdin:
        out += record(STDIN, req_id, stdin, pad=False)
    return out + record(STDIN, req_id, pad=False)


class RecordReader:
    """reads records off a socket"""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _need(self, n):
        while len(self.buf) < n:
            d = self.sock.recv(65536)
            if not d:
                return False
            self.buf += d
        return True

    def is_fastcgi(self):
        """the first record header opens a FastCGI request: version 1,
        BEGIN_REQUEST, its 8-byte body (False at EOF before a whole
        header, or on other bytes)"""
        if not self._need(_HDR.size):
            return False
        version, rtype, _, clen, _ = _HDR.unpack(self.buf[:_HDR.size])
        return version == VERSION and rtype == BEGIN_REQUEST and clen == 8

    def read(self):
        """(type, request id, content) or None at EOF"""
        if not self._need(_HDR.size):
            return None
        _, rtype, req_id, clen, plen = _HDR.unpack(self.buf[:_HDR.size])
        n = _HDR.size + clen + plen
        if not self._need(n):
            return None
        data = self.buf[_HDR.size:_HDR.size + clen]
        self.buf = self.buf[n:]
        return rtype, req_id, data


def read_reply(rd):
    """(STDOUT bytes, END_REQUEST seen, STDOUT record count) of one reply
    read with RecordReader rd (for tests of the responder)"""
    out, n = b"", 0
    while True:
        rec = rd.read()
        if rec is None:
            return out, False, n
        rtype, _, data = rec
        if rtype == STDOUT:
            out += data
            n += 1
        elif rtype == END_REQUEST:
            return out, True, n


def encode_stdout(rt, req_id=1):
    """a route's reply up to END_REQUEST, as FcgiResponder sends it: the
    STDOUT records, then the empty STDOUT, or for a short reply its
    tail"""
    body = rt.get("body", b"")
    head = [f"Status: {rt.get('status', 200)} X"]
    for k, v in rt.get("headers", {}).items():
        head.append(f"{k}: {v}")
    if rt.get("cl", True):
        n = rt.get("declared")
        head.append(f"Content-Length: {len(body) if n is None else n}")
    short = rt.get("short")
    if short is not None:
        body = body[:short]
    data = ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body
    size = rt.get("record", 8192)
    pad = rt.get("pad", True)
    out = b"".join(record(STDOUT, req_id, data[i:i + size], pad)
                   for i in range(0, len(data), size))
    if short is None:
        return out + record(STDOUT, req_id, pad=pad)
    return out + rt.get("tail", b"")


class FcgiResponder:
    """routes: {path: dict(status=200, headers={...}, body=b"...",
    cl=True, declared=None, record=8192, pad=True, chunk=65536,
    end_delay=0.0, end_gate=None, short=None, tail=b"")}.
    cl: send Content-Length (declared, if set, else the body length).
    record: STDOUT record payload size (at most 65535); pad: pad records
    to 8 bytes.  The records go out in `chunk`-byte writes.  end_delay:
    sleep between the empty STDOUT and END_REQUEST; end_gate (a
    threading.Event): wait on it instead, end_delay seconds at most.
    short: send only that many body bytes, then neither the empty
    STDOUT nor END_REQUEST (the caller closes the connection).  tail:
    raw bytes sent after the records of a short reply, before the close
    (a malformed record header, say).
    conns counts the connections served: those whose first record
    header is a BEGIN_REQUEST.  Any other connection (one that sends
    nothing, or another protocol from a process that dialed this port)
    is closed unserved and not counted.  requests lists (connection
    number, params) per request, held the paths whose END_REQUEST is
    being held back (end_delay), done the paths whose reply went out in
    full."""

    def __init__(self, routes):
        self.routes = routes
        self.conns = 0
        self.requests = []
        self.held = []
        self.done = []

    def __call__(self, c, _req=None):
        rd = RecordReader(c)
        try:
            if not rd.is_fastcgi():
                return
        except OSError:
            return
        self.conns += 1
        conn = self.conns
        try:
            while True:
                req = self._read_request(rd)
                if req is None:
                    return
                req_id, keep, params = req
                self.requests.append((conn, params))
                self._reply(c, req_id, params)
                if not keep:
                    return
        except OSError:
            return

    @staticmethod
    def _read_request(rd):
        req_id, keep, params, pdata = None, False, None, b""
        while True:
            rec = rd.read()
            if rec is None:
                return None
            rtype, rid, data = rec
            if rtype == BEGIN_REQUEST:
                req_id = rid
                keep = bool(data[2] & KEEP_CONN)
            elif rtype == PARAMS:
                if data:
                    pdata += data
                else:
                    params = decode_params(pdata)
            elif rtype == STDIN and not data and req_id is not None:
                return req_id, keep, params or {}

    def _reply(self, c, req_id, params):
        path = params.get("REQUEST_URI", "").split("?")[0]
        rt = self.routes.get(path)
        if rt is None:
            rt = {"status": 404, "body": b""}
        short = rt.get("short")
        pad = rt.get("pad", True)
        out = encode_stdout(rt, req_id)
        step = rt.get("chunk", 65536)
        for i in range(0, len(out), step):
            c.sendall(out[i:i + step])
        if short is not None:
            self.done.append(path)
            return
        if rt.get("end_delay"):
            self.held.append(path)
            gate = rt.get("end_gate")
            if gate is not None:
                gate.wait(rt["end_delay"])
            else:
                time.sleep(rt["end_delay"])
        c.sendall(record(END_REQUEST, req_id, struct.pack(">IB3x", 0, 0),
                         pad))
        self.done.append(path)

