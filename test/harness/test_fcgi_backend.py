"""FastCGI responder unit tests: request parsing, the STDOUT stream,
END_REQUEST, and keep_conn over a socket pair."""

import socket
import threading

import pytest

import fcgi_backend as fb

BODY = bytes(range(256)) * 300          # 76800 bytes, several records


def _serve(routes):
    """(test end, responder, thread) with the responder on the other end"""
    a, b = socket.socketpair()
    a.settimeout(10)
    b.settimeout(10)
    h = fb.FcgiResponder(routes)
    t = threading.Thread(target=h, args=(b,), daemon=True)
    t.start()
    return a, h, t, b


class _Drained:
    """a socket with nothing more to read"""

    @staticmethod
    def recv(_n):
        return b""


def _head_body(out):
    head, _, body = out.partition(b"\r\n\r\n")
    return head.decode().split("\r\n"), body


def test_params_roundtrip():
    """name-value pairs with 1- and 4-byte lengths"""
    p = {"REQUEST_URI": "/x?k=1", "LONG": "v" * 300, "E": ""}
    assert fb.decode_params(fb.encode_params(p)) == p


@pytest.mark.parametrize("pad", [True, False])
def test_reply_content_length(pad):
    """one request without keep_conn: Status, the route's headers,
    Content-Length, the body across several padded (or not) records,
    the empty STDOUT, END_REQUEST, then the responder is done"""
    a, h, t, b = _serve({"/x": {"headers": {"Content-Type": "text/html"},
                                "body": BODY, "record": 8000,
                                "pad": pad, "chunk": 1000}})
    try:
        a.sendall(fb.encode_request({"REQUEST_URI": "/x?k=1"}))
        out, end, n = fb.read_reply(fb.RecordReader(a))
        t.join(10)
        assert not t.is_alive()
    finally:
        a.close()
        b.close()
    head, body = _head_body(out)
    assert head == ["Status: 200 X", "Content-Type: text/html",
                    f"Content-Length: {len(BODY)}"]
    assert body == BODY and end
    assert n == -(-len(out) // 8000) + 1          # + the empty STDOUT
    assert h.done == ["/x"] and h.conns == 1


def test_reply_declared_and_no_length():
    """declared overrides Content-Length; cl=False sends none; an
    unknown path gets 404"""
    a, h, t, b = _serve({"/d": {"body": b"abc", "declared": 2},
                         "/n": {"body": b"abc", "cl": False}})
    try:
        rd = fb.RecordReader(a)
        got = []
        for i, path in enumerate(["/d", "/n", "/nope"], 1):
            a.sendall(fb.encode_request({"REQUEST_URI": path}, req_id=i,
                                        keep_conn=True))
            got.append(_head_body(fb.read_reply(rd)[0]))
    finally:
        a.close()
        b.close()
    assert got[0] == (["Status: 200 X", "Content-Length: 2"], b"abc")
    assert got[1] == (["Status: 200 X"], b"abc")
    assert got[2][0][0] == "Status: 404 X"


def test_keep_conn_serves_next_request():
    """keep_conn: the connection stays open after END_REQUEST and the
    next request on it is answered; the request body (STDIN) is read
    past; the connection without keep_conn ends after its reply"""
    a, h, t, b = _serve({"/1": {"body": b"one"}, "/2": {"body": b"two",
                                                        "end_delay": 0.05}})
    try:
        rd = fb.RecordReader(a)
        a.sendall(fb.encode_request({"REQUEST_URI": "/1"}, keep_conn=True,
                                    stdin=b"posted"))
        r1 = fb.read_reply(rd)
        assert t.is_alive()
        a.sendall(fb.encode_request({"REQUEST_URI": "/2"}, req_id=1))
        r2 = fb.read_reply(rd)
        t.join(10)
        assert not t.is_alive()
        b.close()                   # as the server does once it returns
        assert rd.read() is None                  # nothing after END
    finally:
        a.close()
        b.close()
    assert _head_body(r1[0])[1] == b"one" and r1[1]
    assert _head_body(r2[0])[1] == b"two" and r2[1]
    assert [c for c, _ in h.requests] == [1, 1]
    assert h.held == ["/2"] and h.done == ["/1", "/2"]
    assert h.requests[0][1]["REQUEST_URI"] == "/1"


def test_short_reply_tail():
    """short with a tail: the body prefix in STDOUT records, then the
    tail's raw bytes, then the responder is done (no empty STDOUT, no
    END_REQUEST)"""
    bad = fb.record(fb.STDOUT, 1)
    bad = bytes([2]) + bad[1:]                    # protocol version 2
    a, h, t, b = _serve({"/s": {"body": BODY, "cl": False, "short": 1000,
                                "tail": bad}})
    try:
        a.sendall(fb.encode_request({"REQUEST_URI": "/s"}))
        t.join(10)
        assert not t.is_alive()
        b.close()
        raw = b""
        while True:
            d = a.recv(65536)
            if not d:
                break
            raw += d
    finally:
        a.close()
        b.close()
    assert raw.endswith(bad)
    rd = fb.RecordReader(_Drained())
    rd.buf = raw[:-len(bad)]
    out = b""
    while rd.buf:
        rtype, _, data = rd.read()
        assert rtype == fb.STDOUT and data
        out += data
    assert _head_body(out) == (["Status: 200 X"], BODY[:1000])
    assert h.done == ["/s"] and h.held == []


def test_end_gate_releases_end_request():
    """end_gate: END_REQUEST waits for the event, not the whole
    end_delay"""
    gate = threading.Event()
    a, h, t, b = _serve({"/g": {"body": b"g", "end_delay": 30,
                                "end_gate": gate}})
    try:
        a.sendall(fb.encode_request({"REQUEST_URI": "/g"}))
        rd = fb.RecordReader(a)
        rec = rd.read()
        assert rec[0] == fb.STDOUT
        assert rd.read() == (fb.STDOUT, 1, b"")    # the empty STDOUT
        assert h.held == ["/g"] and h.done == []
        gate.set()
        assert rd.read()[0] == fb.END_REQUEST
        t.join(10)
        assert not t.is_alive()
    finally:
        gate.set()
        a.close()
        b.close()
    assert h.done == ["/g"]


# what an xngin engine sends first on a connect to a port it takes for
# an agent's (an XNAP HELLO): not a FastCGI record header
HELLO = b"c\x01\x00\x00\x00\x00\x00\x00\x07version" + bytes(85)


@pytest.mark.parametrize("data", [
    b"", HELLO, fb.record(fb.BEGIN_REQUEST, 1, pad=False),
    fb.record(fb.PARAMS, 1, pad=False)],
    ids=["silent", "hello", "empty-begin", "params-first"])
def test_stray_connection_not_served(data):
    """a connection that sends nothing, or anything but a BEGIN_REQUEST
    record first, is left unserved: not counted and nothing raised, and
    the next FastCGI connection is connection 1"""
    h = fb.FcgiResponder({"/x": {"body": b"ok"}})
    a, b = socket.socketpair()
    try:
        a.sendall(data)
        a.shutdown(socket.SHUT_WR)
        h(b)
    finally:
        a.close()
        b.close()
    assert h.conns == 0 and h.requests == []
    a, b = socket.socketpair()
    a.settimeout(10)
    t = threading.Thread(target=h, args=(b,), daemon=True)
    t.start()
    try:
        a.sendall(fb.encode_request({"REQUEST_URI": "/x"}))
        out, end, _ = fb.read_reply(fb.RecordReader(a))
        t.join(10)
    finally:
        a.close()
        b.close()
    assert end and out.endswith(b"ok")
    assert h.conns == 1 and [c for c, _ in h.requests] == [1]
