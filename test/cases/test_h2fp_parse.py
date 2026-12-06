"""h2 fingerprint of first flights that real clients send and the plain
one-write tests do not: long header values (multi-byte HPACK lengths),
HEADERS carrying the PRIORITY or PADDED flag, a flight that reaches
the server a few bytes at a time, and a header block over 4 KiB split
across CONTINUATION.

Each request must be served (HEADERS on its stream with :status 200)
and its $xngin_h2fp and NOTIFY h2-fp must equal the oracle
(harness/h2fp.py akamai_fp) for the frames sent.
"""

import socket
import struct
import time

import pytest

import h2fp as h2
import stacklib

requires_h2 = pytest.mark.skipif(
    not stacklib.HAVE_H2, reason="nginx built without http_v2")

pytestmark = requires_h2

ALLOW = {"default": {"action": "allow"}, "rules": []}

SETTINGS = [(h2.S_TABLE, 65536), (h2.S_PUSH, 0), (h2.S_WINDOW, 6291456),
            (h2.S_HDR_LIST, 262144)]
WINDOW = 15663105
ORDER = "m,a,s,p"

# HPACK static-table name indices
IDX_COOKIE, IDX_USER_AGENT = 32, 58


def _stack(stack, ssl=False):
    return stack(agents_rules=[ALLOW], ssl=ssl,
                 main_extra="log_format h2fp '$uri $status $xngin_h2fp';",
                 loc_extra="access_log logs/h2fp.log h2fp;",
                 srv_extra="xngin_h2_inspect on; http2 on;").start()


def _block(path, scheme="http", extra=b""):
    return h2.headers_block(ORDER, scheme=scheme, authority="127.0.0.1",
                            path=path) + extra


def _opening(headers_frames):
    """preface, SETTINGS, WINDOW_UPDATE, then the request's frames"""
    return (h2.PREFACE + h2.settings_frame(SETTINGS)
            + h2.window_update(0, WINDOW) + b"".join(headers_frames))


def _served(out, sid=3):
    """the server answered stream `sid` with HEADERS whose first field
    is :status 200 (static index 8), after an optional dynamic table
    size update (nginx sends one in its first response)"""
    off = 0
    while off + 9 <= len(out):
        ln = int.from_bytes(out[off:off + 3], "big")
        ftype = out[off + 3]
        fsid = int.from_bytes(out[off + 5:off + 9], "big") & 0x7FFFFFFF
        if ftype == h2.HEADERS and fsid == sid:
            block = out[off + 9:off + 9 + ln]
            if block[:1] and block[0] & 0xE0 == 0x20 and block[0] != 0x3F:
                block = block[1:]                # size update, < 31
            return block[:1] == b"\x88"
        off += 9 + ln
    return False


def _exchange(s, chunks, ssl=False, gap=0.0):
    """send `chunks` on a fresh conn, `gap` seconds apart; what the
    server answered"""
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=ssl)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i, c in enumerate(chunks):
            if i and gap:
                time.sleep(gap)
            sock.sendall(c)
        return h2.read_answer(sock)
    finally:
        sock.close()


def _check(s, out, path, priorities=()):
    """served, and the fingerprint in the access log and the NOTIFY is
    the oracle's"""
    assert _served(out), out[:200]
    want = h2.akamai_fp(SETTINGS, WINDOW, list(priorities), ORDER)
    log = s.wait_log(lambda t: stacklib.uri_lines(t, path), name="h2fp.log")
    assert stacklib.uri_lines(log, path) == [f"{path} 200 {want}"], log
    n = stacklib.poll(lambda: s.agents[0].stats().get("last_notify") or {},
                      lambda n: n.get("uri") == path, 3.0)
    assert n.get("uri") == path, n
    assert n.get("h2-fp") == want


def test_long_header_values(stack):
    """A browser-sized user-agent and cookie: their lengths take
    multi-byte HPACK integers, by static name index and by literal
    name, and must not shift the pseudo-header walk."""
    s = _stack(stack)
    extra = (h2.lit_name_ref(IDX_USER_AGENT, "Mozilla/5.0 " + "u" * 200)
             + h2.lit_name_ref(IDX_COOKIE, "sid=" + "c" * 1500)
             + h2.lit_name("x-long", "v" * 300))
    out = _exchange(s, [_opening([h2.frame(
        h2.HEADERS, 0x5, 3, _block("/long", extra=extra))])])
    _check(s, out, "/long")


@pytest.mark.parametrize("flags", ["priority", "padded",
                                   "padded+priority"])
def test_headers_priority_and_padding(stack, flags):
    """HEADERS with the PRIORITY flag (an exclusive dependency, as
    browsers send) and/or PADDED: the 5 priority bytes and the pad are
    skipped before the header block. PRIORITY frames still make the
    fingerprint's priority part; the HEADERS' own priority does not."""
    s = _stack(stack)
    path = "/" + flags.replace("+", "-")
    block = _block(path)
    payload, fl = block, 0x5                      # END_STREAM|END_HEADERS
    if "priority" in flags:
        payload = struct.pack(">IB", 0x80000000, 255) + payload
        fl |= 0x20
    if "padded" in flags:
        payload = bytes([6]) + payload + b"\0" * 6
        fl |= 0x8
    prio = [(5, True, 0, 200)]
    out = _exchange(s, [_opening([h2.priority_frame(*prio[0]),
                                  h2.frame(h2.HEADERS, fl, 3, payload)])])
    _check(s, out, path, prio)


@pytest.mark.parametrize("ssl", [False, True], ids=["cleartext", "tls"])
def test_first_flight_in_small_pieces(stack, ssl):
    """The opening flight sent 7 bytes at a time (TCP_NODELAY; over
    TLS each piece is a record of its own): frame headers and payloads
    reach the h2 tee split across reads and are put back together."""
    s = _stack(stack, ssl=ssl)
    scheme = "https" if ssl else "http"
    flight = _opening([h2.frame(h2.HEADERS, 0x5, 3,
                                _block("/drip", scheme=scheme))])
    # stimulus pacing, not a wait for the server: a 2 ms gap lets the
    # pieces arrive in separate reads
    out = _exchange(s, [flight[i:i + 7] for i in range(0, len(flight), 7)],
                    ssl=ssl, gap=0.002)
    _check(s, out, "/drip")


def test_header_block_over_4k_across_continuation(stack):
    """A ~5.5 KiB header block (a big cookie) in a HEADERS frame and a
    CONTINUATION, cut inside the cookie value: the tee's block buffer
    grows past its first 4 KiB, and the whole flight stays inside the
    8 KiB fingerprint window."""
    s = _stack(stack)
    block = _block("/big", extra=h2.lit_name_ref(IDX_COOKIE,
                                                 "sid=" + "c" * 5500))
    cut = 3000
    flight = _opening([h2.frame(h2.HEADERS, 0x1, 3, block[:cut]),
                       h2.frame(h2.CONTINUATION, 0x4, 3, block[cut:])])
    assert 4096 < len(block) and len(flight) < 8192
    out = _exchange(s, [flight])
    _check(s, out, "/big")
