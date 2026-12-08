"""SCGI/uwsgi responder unit tests: request parsing and the CGI-style
reply over a socket pair."""

import socket
import threading

import pytest

import scgi_backend as sb

BODY = bytes(range(256)) * 300

ENC = {"scgi": sb.encode_scgi, "uwsgi": sb.encode_uwsgi}


def _exchange(proto, routes, params, body=b""):
    """(reply bytes up to the close, responder)"""
    a, b = socket.socketpair()
    a.settimeout(10)
    b.settimeout(10)
    h = sb.CgiResponder(routes, proto)
    t = threading.Thread(target=h, args=(b,), daemon=True)
    t.start()
    try:
        a.sendall(ENC[proto](params, body))
        out = b""
        while True:
            d = a.recv(65536)
            if not d:
                break
            out += d
        t.join(10)
        assert not t.is_alive()
    finally:
        a.close()
        b.close()
    return out, h


@pytest.mark.parametrize("proto", ["scgi", "uwsgi"])
def test_request_parsed(proto):
    """params (CONTENT_LENGTH first, as nginx sends it) and the request
    body are read; the route comes from REQUEST_URI's path"""
    out, h = _exchange(proto, {"/x": {"body": b"ok"}},
                       {"REQUEST_URI": "/x?k=1", "HTTP_HOST": "h"},
                       body=b"posted")
    assert out.endswith(b"\r\n\r\nok")
    p = h.requests[0]
    assert (p["REQUEST_URI"], p["HTTP_HOST"], p["CONTENT_LENGTH"]) == \
        ("/x?k=1", "h", "6")


@pytest.mark.parametrize("proto", ["scgi", "uwsgi"])
def test_reply_cgi_style(proto):
    """Status, headers, Content-Length (the body's, or declared), the
    body in several writes, then the close; cl=False sends none"""
    rts = {"/a": {"headers": {"Content-Type": "text/html"}, "body": BODY,
                  "chunk": 1000},
           "/d": {"body": BODY, "declared": 100},
           "/n": {"body": b"abc", "cl": False}}
    got = {}
    for path in rts:
        out, h = _exchange(proto, rts, {"REQUEST_URI": path})
        head, _, body = out.partition(b"\r\n\r\n")
        got[path] = (head.decode().split("\r\n"), body)
        assert h.done == [path]
    assert got["/a"] == (["Status: 200 X", "Content-Type: text/html",
                          f"Content-Length: {len(BODY)}"], BODY)
    assert got["/d"] == (["Status: 200 X", "Content-Length: 100"], BODY)
    assert got["/n"] == (["Status: 200 X"], b"abc")


def test_unknown_path_404():
    out, _ = _exchange("scgi", {}, {"REQUEST_URI": "/nope"})
    assert out.startswith(b"Status: 404 X\r\n")


@pytest.mark.parametrize("proto", ["scgi", "uwsgi"])
def test_short_body_is_no_request(proto):
    """a request whose body ends short of CONTENT_LENGTH (the peer
    closed) is not a request: no reply, nothing recorded"""
    a, b = socket.socketpair()
    try:
        a.sendall(ENC[proto]({"REQUEST_URI": "/x"}, b"posted")[:-2])
        a.shutdown(socket.SHUT_WR)
        b.settimeout(10)
        assert {"scgi": sb.read_scgi, "uwsgi": sb.read_uwsgi}[proto](b) \
            is None
    finally:
        a.close()
        b.close()


@pytest.mark.parametrize("proto", ["scgi", "uwsgi"])
def test_content_length_first(proto):
    """CONTENT_LENGTH is the first param, as nginx sends it"""
    a, b = socket.socketpair()
    try:
        a.sendall(ENC[proto]({"REQUEST_URI": "/x", "HTTP_HOST": "h"}))
        b.settimeout(10)
        params, _ = {"scgi": sb.read_scgi, "uwsgi": sb.read_uwsgi}[proto](b)
        assert list(params)[0] == "CONTENT_LENGTH", params
    finally:
        a.close()
        b.close()
