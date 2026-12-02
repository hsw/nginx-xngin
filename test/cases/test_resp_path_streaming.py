"""Held responses that stream, stall or end early (issue items 4, 7, 11,
12 and the early-deny pinning from item 14).

The hold keeps the whole upstream body until LAST: a slow upstream keeps
an agent stream slot with no deadline, streaming responses arrive only
at EOF, an upstream error mid-body leaves the client with nothing, and a
streamed replacement can be undone by a timeout or the cap path.
"""

import socket
import time

from resp_path_util import (chunk, http_resp, raw_backend,  # noqa: F401
                            raw_exchange, repl_agent_cmd, rules,
                            slow_handler, split_responses, xloc)

SSE_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Cache-Control: no-cache\r\nConnection: close\r\n\r\n")


def _sse(n, gap, head=SSE_HEAD):
    return slow_handler(head, [b"data: event-%d\n\n" % i for i in range(n)],
                        gap)


def _get(path, close=True):
    return (f"GET {path} HTTP/1.1\r\nHost: example.test\r\n"
            + ("Connection: close\r\n" if close else "") + "\r\n").encode()


def _first_event_at(port, path, budget=2.0):
    buf, _, t = raw_exchange(port, _get(path), timeout=budget,
                             until=lambda b: b"data: event-0" in b)
    return (t if b"data: event-0" in buf else None), buf


# ---- item 4 / RP-6: streamed holds pin agent slots ----

def test_streamed_hold_does_not_pin_group_slots(stack, raw_backend):
    """Item 4 / RP-6: two slow streamed (proxy_buffering off) responses
    on a max_streams=2 group must not starve other locations on the
    group. After the fix: a request-inspected location still gets 200
    while the streams run (today 503 err=down, fail close)."""
    be = raw_backend({"/sse": _sse(40, 0.25)})
    # xngin_timeout 300ms on /sse: a hold-deadline fix frees the slots
    # well before the probe at 1 s
    blocks = xloc("/sse", f"proxy_buffering off; "
                          f"proxy_pass http://{be.addr};", timeout="300ms")
    s = stack(agents_rules=[rules()], loc_blocks=blocks, timeout="2s",
              group_extra="max_streams 2;").start()
    socks = []
    try:
        for _ in range(2):
            c = socket.create_connection(("127.0.0.1", s.listen_port), 5)
            c.sendall(_get("/sse"))
            socks.append(c)
        time.sleep(1.0)
        st, _, _ = s.request("/dyn")
    finally:
        for c in socks:
            c.close()
    assert st == 200, (st, s.access_log())


def test_streamed_hold_no_fail_open_bypass(stack, raw_backend):
    """Item 4 / RP-6: same saturation, fail open location: a request the
    agent denies is served uninspected (200) while two streamed holds
    pin the max_streams=2 group. After the fix: 403."""
    be = raw_backend({"/sse": _sse(40, 0.25)})
    blocks = (xloc("/sse", f"proxy_buffering off; "
                           f"proxy_pass http://{be.addr};",
                   timeout="300ms")
              + "location /open/ { xngin_enable on; xngin_group waf; "
                "xngin_timeout 2s; xngin_fail open; "
                "proxy_pass http://backend; }\n")
    r = rules(req_rules=[{"match": {"uri_contains": "/open/secret"},
                          "verdict": {"action": "deny", "status": 403}}])
    s = stack(agents_rules=[r], loc_blocks=blocks, timeout="2s",
              group_extra="max_streams 2;").start()
    st0, _, _ = s.request("/open/secret")
    assert st0 == 403                                # control
    socks = []
    try:
        for _ in range(2):
            c = socket.create_connection(("127.0.0.1", s.listen_port), 5)
            c.sendall(_get("/sse"))
            socks.append(c)
        time.sleep(1.0)
        st, _, _ = s.request("/open/secret")
    finally:
        for c in socks:
            c.close()
    assert st == 403, (st, s.access_log())


# ---- item 11 / RP-15, RP-21: streaming under the hold ----

def test_sse_buffering_off_streams(stack, raw_backend):
    """Item 11 / RP-15: an SSE response with proxy_buffering off must
    stream. After the fix: the first event reaches the client well before
    the upstream ends (3 s); today nothing arrives until EOF."""
    be = raw_backend({"/sse": _sse(7, 0.5)})
    blocks = xloc("/sse", f"proxy_buffering off; "
                          f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    t, buf = _first_event_at(s.listen_port, "/sse")
    assert t is not None and t < 1.5, (t, buf[:120])


def test_x_accel_buffering_no_streams(stack, raw_backend):
    """Item 11 / RP-15: `X-Accel-Buffering: no` from the upstream must
    stream like stock nginx. After the fix: first event before EOF."""
    head = SSE_HEAD.replace(b"Connection: close",
                            b"X-Accel-Buffering: no\r\nConnection: close")
    be = raw_backend({"/sse": _sse(7, 0.5, head)})
    blocks = xloc("/sse", f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    t, buf = _first_event_at(s.listen_port, "/sse")
    assert t is not None and t < 1.5, (t, buf[:120])


def test_early_allow_sse_flushes(stack, raw_backend):
    """Item 11 / RP-21: after an early (pre-body) allow verdict, small
    SSE events must not wait under postpone_output (flush bit dropped).
    After the fix: the first event arrives at once, not with the second
    one 2.5 s later."""
    be = raw_backend({"/sse": _sse(2, 2.5)})
    blocks = xloc("/sse", f"proxy_buffering off; "
                          f"proxy_pass http://{be.addr};")
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "allow"}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    t, buf = _first_event_at(s.listen_port, "/sse")
    assert t is not None and t < 1.5, (t, buf[:120])


# ---- item 7 / RP-10: upstream error mid-body ----

PARTIAL_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 3000\r\nConnection: close\r\n\r\n")


def test_upstream_premature_close_not_hung(stack, raw_backend):
    """Item 7 / RP-10: the upstream closes after 1000 of 3000 declared
    bytes. Stock nginx sends the partial response and closes. After the
    fix: the client gets a status line (partial 200 or the fail-policy
    503) and EOF promptly, not silence until send_timeout."""
    be = raw_backend({"/pc": slow_handler(PARTIAL_HEAD, [b"a" * 1000], 0)})
    blocks = xloc("/pc", f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/pc"), timeout=3.0)
    assert buf.startswith(b"HTTP/1.1 ") and eof, (buf[:80], eof, t)


def test_upstream_read_timeout_not_hung(stack, raw_backend):
    """Item 7 / RP-10: the upstream stalls mid-body and
    proxy_read_timeout (300ms) fires. After the fix: status line and EOF
    within a second or two (stock: partial body, close)."""
    be = raw_backend({"/rt": slow_handler(PARTIAL_HEAD, [b"a" * 1000,
                                                         b"b" * 2000], 5.0)})
    blocks = xloc("/rt", f"proxy_read_timeout 300ms; "
                         f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/rt"), timeout=3.0)
    assert buf.startswith(b"HTTP/1.1 ") and eof, (buf[:80], eof, t)


# ---- item 12 / RP-18: streamed replacement undone ----

ORIG = b'{"marker": "ORIGINAL-UPSTREAM-BODY"}\n'


def test_slow_replacement_stream_not_undone(stack, raw_backend, tmp_path):
    """Item 12 / RP-18a: body-stream replacement in 10 frames 150ms
    apart under xngin_timeout 800ms (every gap below the timeout, the
    ~1.5 s whole stream above it), fail open.  After the fix: the
    client gets the replacement, never the original (today: the
    original after a whole-replacement timeout)."""
    be = raw_backend({"/rp": http_resp(200, {"Content-Type": "text/plain"},
                                       ORIG)})
    blocks = xloc("/rp", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout="800ms")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "last", 10, 150)).start()
    st, _, body = s.request("/rp")
    assert b"ORIGINAL-UPSTREAM-BODY" not in body, (st, body)
    assert body.startswith(b"REDACTED-PART-0"), (st, body)


def test_replacement_not_undone_by_cap(stack, raw_backend, tmp_path):
    """Item 12 / RP-18b: early body-stream verdict, then the chunked
    upstream grows past xngin_res_body_max (default
    xngin_res_oversize pass) under fail close. After the fix: the
    original is never released once a replacement verdict exists."""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    pieces = [chunk(b"ORIGINAL-UPSTREAM-BODY " + b"x" * 9977)
              for _ in range(20)] + [b"0\r\n\r\n"]
    be = raw_backend({"/rc": slow_handler(head, pieces, 0.03)})
    blocks = xloc("/rc", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail close;")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "early", 3, 400)).start()
    st, _, body = s.request("/rc")
    assert b"ORIGINAL-UPSTREAM-BODY" not in body, (st, len(body))


# ---- item 14 / RP-26: early deny pins the keep-alive connection ----

def _slow_big(total=400000, pieces=10, gap=0.4):
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    return slow_handler(head, [b"z" * (total // pieces)] * pieces, gap)


def _pinned(s, path):
    """Pipeline <path> + a Connection: close request on one connection;
    returns (eof, elapsed): EOF means the conn was released (second
    answered, or closed after the first)."""
    data = _get(path, close=False) + _get("/next")
    buf, eof, t = raw_exchange(s.listen_port, data, timeout=2.0)
    return buf, eof, t


NEXT = "location = /next { return 200 \"SECOND\\n\"; }\n"


def test_early_deny_releases_keepalive_conn(stack, raw_backend):
    """Item 14 / RP-26: an early response deny on a slow 400 kB upstream
    (4 s) answers 403 at once but pins the connection until upstream EOF.
    After the fix: the next request on the connection is served (or the
    connection closed) within 2 s."""
    be = raw_backend({"/ed": _slow_big()})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;") + NEXT
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "deny", "status": 403,
                                      "body": "BLOCKED\n"}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf, eof, t = _pinned(s, "/ed")
    assert buf.startswith(b"HTTP/1.1 403"), buf[:80]
    assert eof, (t, buf[-120:])


def test_oversize_fail_releases_keepalive_conn(stack, raw_backend):
    """Item 14 / RP-26: `xngin_res_oversize fail` on a declared over-cap
    body answers 503 from the header filter, then downloads the whole
    upstream body before the connection is free. After the fix: the next
    request (or a close) within 2 s."""
    be = raw_backend({"/of": _slow_big()})
    blocks = xloc("/of", f"proxy_pass http://{be.addr};",
                  extra="xngin_res_oversize fail;") + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    buf, eof, t = _pinned(s, "/of")
    assert buf.startswith(b"HTTP/1.1 503"), buf[:80]
    assert eof, (t, buf[-120:])


# ---- unbounded-content-type bypass + mid-body over-cap pass ----

def test_sse_content_type_not_held(stack, raw_backend):
    """Issue #11: `text/event-stream` is an unbounded stream — the hold
    must not apply even though stock proxy buffering still batches the
    delivery.  After the fix: a res-default deny never sees it and the
    events pass through."""
    body = b"data: e0\n\n" * 3
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Content-Length: " + str(len(body)).encode() +
            b"\r\nConnection: close\r\n\r\n" + body)
    be = raw_backend({"/sse": resp})
    blocks = xloc("/sse", f"proxy_pass http://{be.addr};")
    r = rules(res_default={"action": "deny", "status": 403,
                           "body": "NOPE"})
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/sse"),
                             timeout=4.0)
    assert buf.startswith(b"HTTP/1.1 200"), buf[:80]
    assert body in buf, buf


def test_grpc_content_type_not_held(stack, raw_backend):
    """Issue #11: `application/grpc*` bodies are LPM frames whose
    semantics complete in trailers — uninspectable as a buffered
    entity.  After the fix: a res-default deny does not fire and the
    body passes through."""
    body = b"\x00\x00\x00\x00\x05hello" * 3
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc+proto\r\n"
            b"Content-Length: " + str(len(body)).encode() +
            b"\r\nConnection: close\r\n\r\n" + body)
    be = raw_backend({"/grpc": resp})
    blocks = xloc("/grpc", f"proxy_pass http://{be.addr};")
    r = rules(res_default={"action": "deny", "status": 403,
                           "body": "NOPE"})
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/grpc"),
                             timeout=4.0)
    assert buf.startswith(b"HTTP/1.1 200"), buf[:80]
    assert body in buf, buf


def test_decoded_oversize_pass_keeps_full_wire(stack, raw_backend):
    """A compressed response whose decoded size trips res_body_max while
    the current "in" chain still has unconsumed bufs must release the
    held prefix and forward the wire remainder — the old code dropped
    the rest of "in", truncating the stream for the client (and
    erroring a downstream inflater such as gunzip on)."""
    import gzip
    import os
    plain = os.urandom(20000)                 # ~1:1 compression
    wire = gzip.compress(plain)
    chunks = [wire[i:i + 2048] for i in range(0, len(wire), 2048)]
    resp = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + b"".join(chunk(c) for c in chunks) + b"0\r\n\r\n")
    be = raw_backend({"/gz": resp})
    # decoded cap trips at ~4 kB while ~16 kB of wire is still queued
    blocks = xloc("/gz", f"proxy_pass http://{be.addr};",
                  extra="xngin_res_oversize pass;").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 4k;")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/gz"),
                             timeout=5.0)
    assert buf.startswith(b"HTTP/1.1 200"), buf[:80]
    rs, _ = split_responses(buf)
    assert rs and gzip.decompress(rs[0][2]) == plain, \
        (len(rs[0][2]) if rs else None, len(wire))
