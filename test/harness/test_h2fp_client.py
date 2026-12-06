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


@pytest.mark.parametrize("reply", ["headers", "headers-split", "goaway"])
def test_handshake_returns_on_the_reply(reply):
    if reply == "goaway":
        # last stream 0, INTERNAL_ERROR
        tail = [h2.frame(h2.GOAWAY, 0, 0, bytes(7) + b"\x02")]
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
    assert b"\x00\x00\x00\x01" not in out    # no stream 1 anywhere
    assert took < 2, took
    assert out.endswith(b"".join(tail))
