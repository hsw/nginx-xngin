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


def _check(s, out, path, priorities=(), order=ORDER, args="",
           settings=SETTINGS):
    """served, and the fingerprint in the access log and the NOTIFY is
    the oracle's; `args`: the request's query string, which the NOTIFY
    uri carries and $uri does not"""
    assert _served(out), out[:200]
    want = h2.akamai_fp(settings, WINDOW, list(priorities), order)
    log = s.wait_log(lambda t: stacklib.uri_lines(t, path), name="h2fp.log")
    assert stacklib.uri_lines(log, path) == [f"{path} 200 {want}"], log
    n = stacklib.poll(lambda: s.agents[0].stats().get("last_notify") or {},
                      lambda n: n.get("uri") == path + args, 3.0)
    assert n.get("uri") == path + args, n
    assert n.get("h2-fp") == want


def test_long_header_values(stack):
    """Long values take multi-byte HPACK lengths: a long :path by static
    name index and a long :authority by literal name, both ahead of
    :scheme, then a browser-sized user-agent and cookie. A walk that
    lost its place at a long length would miss the later letters."""
    s = _stack(stack)
    order, args = "m,p,a,s", "?q=" + "q" * 300
    block = (h2.idx(h2.IDX_METHOD_GET)
             + h2.lit_name_ref(h2.IDX_PATH, "/long" + args)
             + h2.lit_name(":authority", "a" * 200 + ".test")
             + h2.idx(h2.IDX_SCHEME)
             + h2.lit_name_ref(IDX_USER_AGENT, "Mozilla/5.0 " + "u" * 200)
             + h2.lit_name_ref(IDX_COOKIE, "sid=" + "c" * 1500)
             + h2.lit_name("x-long", "v" * 300))
    out = _exchange(s, [_opening([h2.frame(h2.HEADERS, 0x5, 3, block)])])
    _check(s, out, "/long", order=order, args=args)


@pytest.mark.parametrize("flags", ["priority", "padded",
                                   "padded+priority"])
def test_headers_priority_and_padding(stack, flags):
    """HEADERS with the PRIORITY flag (an exclusive dependency, as
    browsers send) and/or PADDED: the 5 priority bytes and the pad are
    skipped before the header block. PRIORITY frames still make the
    fingerprint's priority part; the HEADERS' own priority does not.
    The pad bytes, which nginx does not check for zero, read as indexed
    pseudo-headers: parsed as HPACK they would change the order."""
    s = _stack(stack)
    path = "/" + flags.replace("+", "-")
    block = _block(path)
    payload, fl = block, 0x5                      # END_STREAM|END_HEADERS
    if "priority" in flags:
        payload = struct.pack(">IB", 0x80000000, 255) + payload
        fl |= 0x20
    if "padded" in flags:
        payload = bytes([6]) + payload + bytes([0x81, 0x82, 0x84,
                                                0x86, 0x81, 0x84])
        fl |= 0x8
    prio = [(5, True, 0, 200)]
    out = _exchange(s, [_opening([h2.priority_frame(*prio[0]),
                                  h2.frame(h2.HEADERS, fl, 3, payload)])])
    _check(s, out, path, prio)


@pytest.mark.parametrize("ssl", [False, True], ids=["cleartext", "tls"])
def test_first_flight_in_small_pieces(stack, ssl):
    """The opening flight sent 7 bytes at a time (TCP_NODELAY; over
    TLS each piece is a record of its own): frame headers and payloads
    reach the h2 tee split across reads and are put back together.
    Best effort: a descheduled worker can still read several pieces at
    once, so only the result is asserted, not how it was read."""
    s = _stack(stack, ssl=ssl)
    scheme = "https" if ssl else "http"
    flight = _opening([h2.frame(h2.HEADERS, 0x5, 3,
                                _block("/drip", scheme=scheme))])
    # stimulus pacing, not a wait for the server: a 25 ms gap makes
    # separate reads of the pieces likely
    out = _exchange(s, [flight[i:i + 7] for i in range(0, len(flight), 7)],
                    ssl=ssl, gap=0.025)
    _check(s, out, "/drip")


def test_grease_settings_normalized(stack):
    """GREASE setting ids (the 0x?a?a pattern Chromium sends, high
    nibbles independent: 0x1a2a counts) collapse to the bare GREASE
    token instead of a per-connection id:value pair; unknown non-GREASE
    ids, including 0x?a?a near-misses, stay numeric."""
    s = _stack(stack)
    settings = [(h2.S_TABLE, 65536), (0x4A4A, 3982149893),
                (h2.S_WINDOW, 6291456), (10, 5), (0x2A2A, 7),
                (0x1A2A, 7), (0xFA0A, 1), (0x1A2B, 9), (0x1B2A, 9)]
    flight = (h2.PREFACE + h2.settings_frame(settings)
              + h2.window_update(0, WINDOW)
              + h2.frame(h2.HEADERS, 0x5, 3, _block("/grease")))
    out = _exchange(s, [flight])
    _check(s, out, "/grease", settings=settings)


def test_header_block_over_4k_across_continuation(stack):
    """A ~4.5 KiB header block (a long :path) in a HEADERS frame and a
    CONTINUATION, cut inside the path value: the tee's block buffer
    grows past its first 4 KiB, :authority and :scheme lie past that
    mark, and the whole flight stays inside the 8 KiB fingerprint
    window."""
    s = _stack(stack)
    order, args = "m,p,a,s", "?q=" + "q" * 4400
    head = (h2.idx(h2.IDX_METHOD_GET)
            + h2.lit_name_ref(h2.IDX_PATH, "/big" + args))
    block = (head + h2.lit_name_ref(h2.IDX_AUTHORITY, "127.0.0.1")
             + h2.idx(h2.IDX_SCHEME)
             + h2.lit_name_ref(IDX_COOKIE, "sid=" + "c" * 200))
    cut = 3000
    flight = _opening([h2.frame(h2.HEADERS, 0x1, 3, block[:cut]),
                       h2.frame(h2.CONTINUATION, 0x4, 3, block[cut:])])
    assert cut < 4096 < len(head) and len(flight) < 8192
    out = _exchange(s, [flight])
    _check(s, out, "/big", order=order, args=args)


PPV1 = b"PROXY TCP4 127.0.0.1 127.0.0.1 12345 80\r\n"
PPV1_LONG = (b"PROXY UNKNOWN"
             + b"x" * (107 - len(b"PROXY UNKNOWN") - 2) + b"\r\n")


def _ppv2(pad=0):
    src = socket.inet_aton("127.0.0.1")
    dst = socket.inet_aton("127.0.0.1")
    addrs = src + dst + (12345).to_bytes(2, "big") + (80).to_bytes(2, "big")
    if pad:
        addrs += b"\xe0" + pad.to_bytes(2, "big") + b"\0" * pad
    return (b"\r\n\r\n\0\r\nQUIT\n" + b"\x21\x11"
            + len(addrs).to_bytes(2, "big") + addrs)


def _proxy_flight(path, pad=0):
    extra = h2.lit_name("x-pad", "p" * pad) if pad else b""
    block = _block(path, extra=extra)
    return _opening([h2.frame(h2.HEADERS, 0x5, 3, block)])


def _proxy_exchange(port, header, flight, split):
    """one h2c request behind a PROXY header; `split` separates the
    transport header and the h2 opening flight by a short delay"""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if split:
            sock.sendall(header)
            time.sleep(0.1)
            sock.sendall(flight)
        else:
            sock.sendall(header + flight)
        return h2.read_answer(sock)
    finally:
        sock.close()


def test_h2c_proxy_protocol(stack):
    """h2c prior-knowledge behind PROXY protocol v1/v2: the transport
    header is not part of the h2 fingerprint preface, whether nginx's
    first application read also carries h2 bytes or not"""
    port = stacklib.free_port()

    def blocks(s):
        return (f"\n    server {{\n"
                f"        listen 127.0.0.1:{port} proxy_protocol;\n"
                f"        http2 on;\n"
                f"        client_header_buffer_size 16k;\n"
                f"        xngin_h2_inspect on;\n"
                f"        access_log logs/h2proxy.log h2fp;\n"
                f"        location / {{ return 200; }}\n"
                f"    }}\n")

    s = stack(agents_rules=[ALLOW],
              main_extra="log_format h2fp '$uri $status $xngin_h2fp';",
              server_blocks=blocks).start()

    cases = [
        ("/v1-combined", PPV1, False, 0),
        ("/v1-split", PPV1, True, 0),
        ("/v1-long", PPV1_LONG, False, 0),
        ("/v2-combined", _ppv2(), False, 0),
        ("/v2-split", _ppv2(), True, 0),
        # 8.1k of h2 behind a padded PROXY v2 header: the h2 part fits
        # the fingerprint window, while one 16k client-header read holds
        # more than 8k of transport and h2 bytes together
        ("/v2-wide", _ppv2(180), False, 7992),
    ]
    for path, header, split, pad in cases:
        flight = _proxy_flight(path, pad)
        if pad:
            assert len(flight) < 8192
            assert len(header) + len(flight) > 8192
        out = _proxy_exchange(port, header, flight, split)
        assert _served(out), (path, out[:200])

    want = h2.akamai_fp(SETTINGS, WINDOW, [], ORDER)
    log = s.wait_log(
        lambda text: all(stacklib.uri_lines(text, path)
                         for path, _, _, _ in cases),
        name="h2proxy.log")
    for path, _, _, _ in cases:
        assert stacklib.uri_lines(log, path) == [f"{path} 200 {want}"], log
