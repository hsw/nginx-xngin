"""h2fp.h2_handshake() returns once the server answers the request
(HEADERS, or RST_STREAM/GOAWAY), not at its timeout, whatever stream id
and SETTINGS the server uses."""

import socket
import threading
import time

import pytest

import h2fp as h2


def _serve(srv, chunks):
    srv.recv(65535)                 # the client's preface and request
    for c in chunks:
        srv.sendall(c)
        time.sleep(0.05)


def _settings():
    # SETTINGS without any 00 00 00 01 byte run, then its ACK
    return (h2.frame(h2.SETTINGS, 0, 0, b"\x00\x03\x00\x00\x00\x80")
            + h2.frame(h2.SETTINGS, 0x1, 0))


def _settings_like_a_headers_frame():
    # a SETTINGS payload (MAX_CONCURRENT_STREAMS = 1, then setting
    # 0x0104 = 1) holding 00 00 00 01 and, from its 4th byte on, a
    # HEADERS frame header on stream 1: only a frame walk tells
    return h2.frame(h2.SETTINGS, 0, 0,
                    b"\x00\x03\x00\x00\x00\x01\x01\x04\x00\x00\x00\x01")


@pytest.mark.parametrize("reply", ["headers", "headers-split", "goaway",
                                   "rst", "settings-payload"])
def test_handshake_returns_on_the_reply(reply):
    if reply == "goaway":
        # last stream 0, INTERNAL_ERROR
        tail = [h2.frame(h2.GOAWAY, 0, 0, bytes(7) + b"\x02")]
    elif reply == "rst":
        # REFUSED_STREAM on the request's stream
        tail = [h2.frame(h2.RST, 0, 3, b"\x00\x00\x00\x07")]
    elif reply == "settings-payload":
        hdrs = h2.frame(h2.HEADERS, 0x4, 3, b"\x88")
        tail = [_settings_like_a_headers_frame(), hdrs]
    else:
        hdrs = h2.frame(h2.HEADERS, 0x4, 3, b"\x88\x88")  # :status 200
        tail = ([hdrs] if reply == "headers" else [hdrs[:4], hdrs[4:]])
    cli, srv = socket.socketpair()
    t = threading.Thread(target=_serve, args=(srv, [_settings()] + tail))
    t.start()
    try:
        t0 = time.monotonic()
        out = h2.h2_handshake(cli, [(h2.S_STREAMS, 128)], 0, [],
                              timeout=5)
        took = time.monotonic() - t0
    finally:
        t.join()
        cli.close()
        srv.close()
    if reply != "settings-payload":
        assert b"\x00\x00\x00\x01" not in out    # no stream 1 anywhere
    assert took < 2, took
    assert out.endswith(b"".join(tail))


@pytest.mark.parametrize("data,answered", [
    (b"", False),
    (h2.frame(h2.SETTINGS, 0, 0, b"\x00\x03\x00\x00\x00\x80"), False),
    # a whole frame is needed: the header alone, or a cut payload, is not
    (h2.frame(h2.HEADERS, 0x4, 3, b"\x88")[:9], False),
    (h2.frame(h2.HEADERS, 0x4, 3, b"\x88\x88")[:10], False),
    (h2.frame(h2.HEADERS, 0x4, 3, b"\x88"), True),
    (h2.frame(h2.RST, 0, 3, bytes(4)), True),
    (h2.frame(h2.GOAWAY, 0, 0, bytes(8)), True),
    # HEADERS-like bytes inside SETTINGS and DATA payloads
    (_settings_like_a_headers_frame(), False),
    (h2.frame(h2.DATA, 0, 3, b"\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88"),
     False),
    (h2.frame(h2.DATA, 0, 3, b"\x00\x00\x00\x01")
     + h2.frame(h2.HEADERS, 0x4, 3, b"\x88"), True),
    # another stream's HEADERS or RST_STREAM answers nothing
    (h2.frame(h2.HEADERS, 0x4, 1, b"\x88"), False),
    (h2.frame(h2.RST, 0, 5, bytes(4)), False),
    # a GOAWAY that still lets stream 3 finish, then its HEADERS
    (h2.frame(h2.GOAWAY, 0, 0, b"\x00\x00\x00\x03" + bytes(4)), False),
    (h2.frame(h2.GOAWAY, 0, 0, b"\x00\x00\x00\x03" + bytes(4))
     + h2.frame(h2.HEADERS, 0x4, 3, b"\x88"), True),
], ids=["empty", "settings", "header-only", "cut-payload", "headers", "rst",
        "goaway", "settings-payload", "data-payload", "data-then-headers",
        "other-headers", "other-rst", "goaway-lets-it-finish",
        "goaway-then-headers"])
def test_answered_walks_whole_frames(data, answered):
    assert h2._answered(data) is answered


def test_handshake_returns_at_its_timeout_on_a_silent_server():
    """a server that sends its SETTINGS and then nothing: the read ends
    at the timeout with what came in"""
    cli, srv = socket.socketpair()
    t = threading.Thread(target=_serve, args=(srv, [_settings()]))
    t.start()
    try:
        t0 = time.monotonic()
        out = h2.h2_handshake(cli, [(h2.S_STREAMS, 128)], 0, [],
                              timeout=0.3)
        took = time.monotonic() - t0
    finally:
        t.join()
        cli.close()
        srv.close()
    assert out == _settings()
    assert 0.3 <= took < 2, took


def test_handshake_deadline_holds_against_a_chatty_server():
    """a server that keeps sending frames that answer nothing (PINGs,
    every 50 ms for 2 s): the read still ends at the timeout, not at
    the first quiet gap that never comes"""
    ping = h2.frame(h2.PING, 0, 0, bytes(8))
    cli, srv = socket.socketpair()
    t = threading.Thread(target=_serve,
                         args=(srv, [_settings()] + [ping] * 40))
    t.start()
    try:
        t0 = time.monotonic()
        out = h2.h2_handshake(cli, [(h2.S_STREAMS, 128)], 0, [],
                              timeout=0.3)
        took = time.monotonic() - t0
    finally:
        t.join()
        cli.close()
        srv.close()
    assert out.startswith(_settings() + ping), out[:40]
    assert not h2._answered(out)
    assert 0.3 <= took < 1.0, took


@pytest.mark.parametrize("value, prefix, flags, wire", [
    (10, 5, 0, b"\x0a"),                     # RFC 7541 C.1.1
    (1337, 5, 0, b"\x1f\x9a\x0a"),           # RFC 7541 C.1.2
    (42, 8, 0, b"\x2a"),                     # RFC 7541 C.1.3
    (126, 7, 0, b"\x7e"),
    (127, 7, 0, b"\x7f\x00"),                # the prefix filled exactly
    (200, 7, 0x80, b"\xff\x49"),
    (58, 6, 0x40, b"\x7a"),
])
def test_hpack_int(value, prefix, flags, wire):
    assert h2.hpack_int(value, prefix, flags) == wire


def test_literal_with_long_value():
    """a value of 127 bytes or more takes a multi-byte length"""
    v = "x" * 300
    assert h2.lit_name_ref(58, v) == b"\x7a\x7f\xad\x01" + v.encode()
    assert h2.lit_name("x-a", v) == (b"\x40\x03x-a\x7f\xad\x01"
                                     + v.encode())
    assert h2.lit_name_ref(4, "/") == b"\x44\x01/"     # short: unchanged
