"""Held responses that stream, stall or end early (issue items 4, 7, 11,
12 and the early-deny pinning from item 14).

The hold keeps the whole upstream body until LAST: a slow upstream keeps
an agent stream slot with no deadline, streaming responses arrive only
at EOF, an upstream error mid-body leaves the client with nothing, and a
streamed replacement can be undone by a timeout or the cap path.
"""

import os
import socket
import struct
import subprocess
import threading
import time

import pytest

import stacklib
from resp_path_util import (assert_503_framed,  # noqa: F401
                            assert_fail_close_503, chunk, http_resp,
                            logged_503, raw_backend, raw_exchange,
                            repl_agent_aborts, repl_agent_cmd, rules,
                            slow_handler, split_responses, wait_path,
                            wait_stat, wait_until, xloc)
from resp_tap_util import type_map, worker_rchar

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


# /next logs to a file of its own: proof that nginx has logged the
# pipelined request before it (see logged_503)
NEXT = ("location = /next { access_log logs/next.log combined; "
        "return 200 \"SECOND\\n\"; }\n")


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


# ---- the fail-close 503 that stops a still-sending upstream ----

def _fail_close_stack(stack, raw_backend, cause, extra="", gone=False,
                      agent_rules=None):
    """/fc answers 503 under `xngin_fail close` while its upstream is
    still sending: a declared over-cap body under `xngin_res_oversize
    fail` (from the header filter), a chunked body that crosses the cap
    while held (`oversize-chunked`: mid-download, from the body filter,
    the hold's bytes dropped), or a dead response group.  gone: the
    upstream closes short of its length right after its headers (the
    over-cap piece for a chunked body)"""
    if cause == "oversize-chunked":
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream"
                b"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
                b"\r\n")
        pieces = [chunk(b"z" * 70000)] + ([] if gone else
                                          [chunk(b"z" * 1000)] * 2)
    else:
        # down: a declared length within the cap — over it, the body
        # passes uninspected under xngin_res_oversize pass with no agent
        n = b"400000" if cause == "oversize" else b"40000"
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream"
                b"\r\nContent-Length: " + n + b"\r\nConnection: close"
                b"\r\n\r\n")
        pieces = [] if gone else [b"z" * 1000] * 2
    h = slow_handler(head, pieces, gap=8)
    if gone:
        # the premature close must reach the conn while it still reads:
        # the fail-close abort (~1ms after the headers, or after the
        # over-cap bytes) closes it with an unread FIN, and "upstream
        # prematurely closed" is never logged.  A half-close right after
        # the last send can still come too late from a descheduled
        # backend thread, so the socket is corked: the kernel holds the
        # last partial segment (the headers alone; the over-cap
        # chunk's tail) until the half-close, which sends it with the
        # FIN. A cork holds data for at most 200 ms (tcp(7)), longer
        # than the thread lags. oversize-chunked relies on loopback's
        # MSS (about 65483 bytes): the full segment that goes out before
        # the tail stays under the 64k cap. No TCP_CORK (not Linux): no
        # cork, the race stays
        inner = h

        def h(c, req):
            cork = getattr(socket, "TCP_CORK", None)
            if cork is not None:
                c.setsockopt(socket.IPPROTO_TCP, cork, 1)
            inner(c, req)
            c.shutdown(socket.SHUT_WR)
    be = raw_backend({"/fc": h})
    kw = {}
    if cause.startswith("oversize"):
        extra += " xngin_res_oversize fail;"
    else:
        up = be.port
        kw["extra_groups"] = {
            "dead": [f"unix:/tmp/xngin-dead-{os.getpid()}-{up}.sock"]}
        extra += " xngin_response_group dead;"
    blocks = xloc("/fc", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail close;" + extra) + NEXT
    return stack(agents_rules=[agent_rules or rules()], loc_blocks=blocks,
                 **kw).start()


@pytest.mark.parametrize("cause", ["oversize", "oversize-chunked", "down"])
def test_fail_close_503_complete_under_limit_rate(stack, raw_backend,
                                                  cause):
    """the fail-close 503 is still queued for a rate-limited client when
    the module stops the upstream, which is still sending: the client
    gets the whole 503 without waiting for the upstream, instead of a
    connection closed under it.  oversize-chunked: the cap trips in the
    body filter on bytes already held, mid-download"""
    s = _fail_close_stack(stack, raw_backend, cause,
                          "limit_rate 64; sendfile off;")
    buf, eof, t = raw_exchange(s.listen_port, _get("/fc"), timeout=15)
    assert b"zzzz" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [503], (t, buf[:300])
    assert_503_framed(resps[0])
    assert tail == b"", (t, buf[-120:])
    assert eof and t < 6, (t, buf[-120:])
    assert len(logged_503(s, cause)) == 1, s.access_log()


@pytest.mark.parametrize("cause", ["oversize", "oversize-chunked", "down"])
@pytest.mark.parametrize("rate", ["", "limit_rate 64; sendfile off;",
                                  "chunked_transfer_encoding off;"],
                         ids=["plain", "limit_rate", "nochunk"])
@pytest.mark.parametrize("upstream", ["sending", "gone", "edited"])
def test_fail_close_503_keeps_conn(stack, raw_backend, cause, rate,
                                   upstream):
    """the fail-close 503 that stopped a still-sending upstream is
    framed in full by its own Content-Length, so the keep-alive
    connection serves the pipelined /next, also with chunked encoding
    off; under limit_rate the 503 takes a few seconds to drain, still
    well before the upstream's next piece.  gone: the upstream closes
    short of its declared length before the module stops it — its
    premature end must not cost the 503 its keep-alive (for
    oversize-chunked, the close follows the over-cap piece).  edited: the
    request verdict's res-hdr-set carries headers meant for the
    upstream's response (its Content-Length, a Transfer-Encoding, its
    Content-Encoding); the 503 keeps its own framing, drops the
    encoding, and only the unrelated edit reaches it"""
    edits = None
    if upstream == "edited":
        edits = rules(default={"action": "allow", "res_hdr_set": {
            "Content-Length": "400000", "Transfer-Encoding": "chunked",
            "Content-Encoding": "gzip", "X-Edit": "kept"}})
    s = _fail_close_stack(stack, raw_backend, cause, rate,
                          gone=upstream == "gone", agent_rules=edits)
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/fc", close=False) + _get("/next"),
                               timeout=15)
    assert b"zzzz" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [503, 200], buf[:300]
    assert_503_framed(resps[0])
    if upstream == "edited":
        hdrs = resps[0][1]
        assert "content-encoding" not in hdrs, hdrs
        assert hdrs.get("x-edit") == ["kept"], hdrs
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    assert eof and t < (6 if "limit_rate" in rate else 3), t
    assert len(logged_503(s, cause, next_served=True)) == 1, \
        s.access_log()
    if upstream == "gone":
        # the race this variant pins: upstream's end came first
        assert "upstream prematurely closed" in s.error_log()


@pytest.mark.parametrize("dies", ["agent", "upstream"])
def test_fail_close_503_after_mid_download_death_drains(stack, raw_backend,
                                                        dies):
    """the response agent (or the upstream) dies while a held body is
    still downloading; the fail-close 503 then goes out from upstream's
    own end, and a rate-limited client still has most of it queued.
    The 503 arrives in full and the request completes: the pipelined
    /next is served after an agent death (the upstream ended cleanly),
    the connection closes after an upstream death — never left open"""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: 3000\r\nConnection: close\r\n\r\n")
    killed = threading.Event()

    def agent_case(c, _req):
        # the body stays short of its length until the agent is gone:
        # its death lands mid-download, never after the response ended
        c.sendall(head + b"z" * 1000)
        killed.wait(10)
        for _ in range(2):
            time.sleep(1.0)
            c.sendall(b"z" * 1000)

    be = raw_backend({"/fc": agent_case if dies == "agent" else
                      slow_handler(head, [b"z" * 1000] * 2, gap=1.0)})
    blocks = xloc("/fc", f"limit_rate 64; sendfile off; "
                         f"proxy_pass http://{be.addr};",
                  extra="xngin_fail close;", timeout="10s") + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=15)
    try:
        c.sendall(_get("/fc", close=False) + _get("/next"))
        if dies == "agent":
            # the agent has the response NOTIFY: its death fails the
            # held response, not the request admission
            assert wait_stat(s.agents[0], "res_notifies",
                             lambda v: (v or 0) >= 1, timeout=5), \
                s.agents[0].stats()
            s.agents[0].kill()
            killed.set()
        buf, eof, t0 = b"", False, time.monotonic()
        while time.monotonic() - t0 < 15:
            try:
                d = c.recv(65536)
            except socket.timeout:
                break
            if not d:
                eof = True
                break
            buf += d
    finally:
        c.close()
    t = time.monotonic() - t0
    assert b"zzzz" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    assert resps and resps[0][0] == 503, (t, buf[:300])
    assert_503_framed(resps[0])
    if dies == "agent":
        assert [r[0] for r in resps] == [503, 200], (t, buf[:300])
        assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    else:
        assert len(resps) == 1 and tail == b"", buf[-300:]
        assert "upstream prematurely closed" in s.error_log()
    assert eof and t < 10, (t, buf[-120:])
    assert len(logged_503(s, "down", next_served=dies == "agent")) == 1, \
        s.access_log()


def test_module_body_drains_under_limit_rate(stack, raw_backend):
    """a response deny page (a body the module puts in place of the
    upstream's) bigger than the first limit_rate allowance: nginx's
    writer pushes the rest with flush calls, which the module's body
    filter must pass on after its own body is out"""
    page = "BLOCKED\n" * 16
    be = raw_backend({"/dn": http_resp(body=b"ORIGINAL\n")})
    blocks = xloc("/dn", f"limit_rate 64; sendfile off; "
                         f"proxy_pass http://{be.addr};")
    r = rules(res_rules=[{"match": {}, "verdict": {
        "action": "deny", "status": 403, "body": page}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/dn"), timeout=15)
    resps, tail = split_responses(buf)
    assert [x[0] for x in resps] == [403], (t, buf)
    assert resps[0][2] == page.encode() and tail == b"", (t, buf)
    assert eof and t < 10, t


@pytest.mark.parametrize("agent,held,fail", [
    ("replacement", "over_cap", "close"),
    ("replacement", "under_cap", "close"),
    ("stall", "over_cap", "close"),
    ("stall", "under_cap", "close"),
    ("too_big", "over_cap", "close"),
    ("stall", "over_cap", "open"),
])
def test_replacement_after_upstream_end_drains(stack, raw_backend,
                                               tmp_path, agent, held, fail):
    """an early streamed-replacement verdict, and the upstream's body
    ends before the replacement does.  Over the cap the hold drops the
    upstream's bytes and stops collecting them, so it never sees their
    end.  The replacement (or the fail-close 503 once the agent stalls
    past xngin_timeout or its replacement goes over xngin_res_body_max)
    still reaches a rate-limited client in full, and the keep-alive
    connection serves the pipelined /next.  Fail open answers the same
    503: the verdict voided the original, so its held bytes never go
    out"""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    n = 8 if held == "over_cap" else 4
    pieces = [chunk(b"ORIGINAL-UPSTREAM-BODY " + b"x" * 9977)
              for _ in range(n)] + [b"0\r\n\r\n"]
    # the body starts once nginx has taken the verdict (over the cap
    # first, the original would pass) and ends well before the agent's
    # next move
    sync = tmp_path / "verdict-taken"
    late = threading.Event()

    def h(c, _req):
        c.sendall(head)
        if not wait_path(sync):
            late.set()
        for p in pieces:
            time.sleep(0.01)
            c.sendall(p)

    be = raw_backend({"/rw": h})
    # padded past the client's first limit_rate allowance (64 B, or
    # 128 B across a second boundary)
    pad = {"X-Pad": "p" * 100}
    if agent == "stall":
        cmd, tmo = repl_agent_cmd(tmp_path, "early", 3, 1500, pad,
                                  sync=sync), "1s"
    else:
        cmd, tmo = repl_agent_cmd(tmp_path, "early", 2, 500, pad,
                                  sync=sync), "2s"
    blocks = xloc("/rw", f"limit_rate 64; sendfile off; "
                         f"proxy_pass http://{be.addr};",
                  extra=f"xngin_fail {fail};", timeout=tmo) + NEXT
    if agent == "too_big":
        # the second 16 B replacement frame goes over the cap
        blocks = blocks.replace("xngin_res_body_max 64k;",
                                "xngin_res_body_max 24;")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=cmd).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/rw", close=False) + _get("/next"),
                               timeout=15)
    err = {"stall": "timeout", "too_big": "repl"}.get(agent)
    assert not late.is_set(), "nginx never took the agent's verdict"
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    if agent == "replacement":
        assert [r[0] for r in resps] == [200, 200], (t, buf[:300])
        assert resps[0][1].get("content-length") == ["32"], resps[0][1]
        assert resps[0][2] == b"REDACTED-PART-0\nREDACTED-PART-1\n"
    else:
        assert b"REDACTED-PART-" not in buf, buf[:300]
        assert [r[0] for r in resps] == [503, 200], (t, buf[:300])
        assert_503_framed(resps[0])
        assert len(logged_503(s, err, next_served=True)) == 1, \
            s.access_log()
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    assert eof and t < 10, (t, buf[-120:])


# ---- a terminal answer released while the upstream is still sending ----

LIVE_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
             b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
# the upstream holds its last piece (and its end) back this long, unless
# nginx closes the connection first: an answer that drains before then
# drained while the upstream was live
LIVE_WAIT = 10


def _live_upstream(pieces, first_delay=0.0, wait=LIVE_WAIT, ready=None):
    """chunked upstream: LIVE_HEAD, then *pieces* 10 ms apart, then the
    rest held back for *wait* s.  ready: a path the pieces wait for (at
    most 5 s) instead of first_delay.  .stopped is set when nginx closed
    the connection before the rest went out; .late when *ready* never
    came"""
    stopped = threading.Event()
    late = threading.Event()

    def h(c, _req):
        try:
            c.sendall(LIVE_HEAD)
            if ready is not None and not wait_path(ready):
                late.set()
            elif first_delay:
                time.sleep(first_delay)
            for p in pieces:
                time.sleep(0.01)
                c.sendall(p)
            c.settimeout(wait)
            if c.recv(1) == b"":
                stopped.set()
                return
        except socket.timeout:
            pass
        except OSError:
            # a send or the wait failed: nginx closed (or reset) it
            stopped.set()
            return
        c.sendall(chunk(b"y" * 100) + b"0\r\n\r\n")

    h.stopped = stopped
    h.late = late
    return h


def _orig_pieces(n):
    return [chunk(b"ORIGINAL-UPSTREAM-BODY " + b"x" * 9977)
            for _ in range(n)]


def _assert_drained(buf, eof, t, h, statuses):
    """the module's answer arrived complete, the upstream's held-back
    rest never followed it, and the keep-alive connection served the
    pipelined /next well before the upstream would have ended"""
    assert not h.late.is_set(), "nginx never took the agent's verdict"
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf and b"yyyy" not in buf, \
        buf[:300]
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == statuses, (t, buf[:300])
    assert resps[-1][2] == b"SECOND\n" and tail == b"", (t, buf[-300:])
    assert eof and t < LIVE_WAIT - 2, (t, buf[-120:])
    # the upstream's handler sees the close on its own thread
    assert h.stopped.wait(2)
    return resps


@pytest.mark.parametrize("agent,held,fail", [
    ("replacement", "over_cap", "close"),
    ("replacement", "under_cap", "close"),
    ("stall", "over_cap", "close"),
    ("stall", "under_cap", "close"),
    ("too_big", "over_cap", "close"),
    ("die", "over_cap", "close"),
    ("die", "under_cap", "close"),
    ("too_big", "over_cap", "open"),
    ("die", "under_cap", "open"),
])
def test_replacement_while_upstream_sends_drains(stack, raw_backend,
                                                 tmp_path, agent, held,
                                                 fail):
    """an early streamed-replacement verdict, and the replacement (or
    the fail-close 503 once the agent stalls past xngin_timeout, sends a
    replacement over xngin_res_body_max, or dies mid-replacement) is
    complete while the upstream is still sending.  The module stops the
    upstream and its answer reaches a rate-limited client in full; the
    keep-alive connection serves the pipelined /next.  Over the cap the
    hold has dropped the upstream's bytes and stopped collecting them;
    under it the hold is still collecting.  Fail open answers the same
    503: the verdict voided the original, so neither its held bytes nor
    a part of the replacement go out.  An over-cap replacement also
    gets the agent an ABORT"""
    n = 7 if held == "over_cap" else 3
    # the body starts once nginx has taken the verdict (over the cap
    # first, the original would pass)
    sync = tmp_path / "verdict-taken"
    stats = tmp_path / "agent-stats.json"
    h = _live_upstream(_orig_pieces(n), ready=sync)
    be = raw_backend({"/rw": h})
    # padded past the client's first limit_rate allowance
    pad = {"X-Pad": "p" * 100}
    if agent == "stall":
        cmd, tmo = repl_agent_cmd(tmp_path, "early", 3, 1500, pad,
                                  sync=sync), "1s"
    elif agent == "die":
        cmd, tmo = repl_agent_cmd(tmp_path, "early", 3, 500, pad,
                                  die=True, sync=sync), "5s"
    else:
        cmd, tmo = repl_agent_cmd(tmp_path, "early", 2, 500, pad,
                                  sync=sync, stats=stats), "2s"
    blocks = xloc("/rw", f"limit_rate 64; sendfile off; "
                         f"proxy_pass http://{be.addr};",
                  extra=f"xngin_fail {fail};", timeout=tmo) + NEXT
    if agent == "too_big":
        # the second 16 B replacement frame goes over the cap
        blocks = blocks.replace("xngin_res_body_max 64k;",
                                "xngin_res_body_max 24;")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=cmd).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/rw", close=False) + _get("/next"),
                               timeout=LIVE_WAIT + 5)
    if agent == "too_big":
        # the engine dropped the stream: the agent is told so
        assert repl_agent_aborts(stats) == 1
    if agent == "replacement":
        resps = _assert_drained(buf, eof, t, h, [200, 200])
        assert resps[0][1].get("content-length") == ["32"], resps[0][1]
        assert resps[0][2] == b"REDACTED-PART-0\nREDACTED-PART-1\n"
        assert [ln for ln in s.access_log().splitlines()
                if ln.startswith("200 act=allow ") and "err=-" in ln], \
            s.access_log()
        return
    assert b"REDACTED-PART-" not in buf, buf[:300]
    resps = _assert_drained(buf, eof, t, h, [503, 200])
    assert_503_framed(resps[0])
    err = {"stall": "timeout", "too_big": "repl", "die": "down"}[agent]
    assert len(logged_503(s, err, next_served=True)) == 1, \
        s.access_log()


DIES_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
             b"Content-Length: 40000\r\n\r\n")
DIES_PIECE = b"ORIGINAL-UPSTREAM-BODY " + b"x" * 9977


# an undeclared length: chunked, the piece its one chunk, never the
# terminal chunk.  A declared length over xngin_res_body_max is not held
DIES_CHUNKED_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                     b"Transfer-Encoding: chunked\r\n\r\n")


def _dying_upstream(how, chunked=False):
    """DIES_HEAD, then one piece of its 40000 declared bytes (chunked:
    DIES_CHUNKED_HEAD and the piece as one chunk), then the upstream
    dies: a FIN short of the end, or a reset (how).  .ready(), set
    before the request, waits before the piece, .held() after it; each
    returns whether its event came (.late when one did not).  .wire is
    the piece as sent"""
    late = threading.Event()
    head = DIES_CHUNKED_HEAD if chunked else DIES_HEAD
    wire = chunk(DIES_PIECE) if chunked else DIES_PIECE

    def h(c, _req):
        c.sendall(head)
        if h.ready is not None and not h.ready():
            late.set()
        c.sendall(wire)
        # a reset discards a piece nginx has not read yet
        if h.held is not None and not h.held():
            late.set()
        if how == "reset":
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                         struct.pack("ii", 1, 0))
        # the backend closes the socket on return

    h.late = late
    h.ready = h.held = None
    h.wire = wire
    return h


def _assert_upstream_died(s, how):
    if how == "close":
        assert "upstream prematurely closed" in s.error_log()
    else:
        assert "reset by peer" in s.error_log()


@pytest.mark.parametrize("held", ["under_cap", "at_cap"])
@pytest.mark.parametrize("how", ["close", "reset"])
def test_replacement_due_upstream_dies_mid_hold(stack, raw_backend,
                                                tmp_path, how, held):
    """fail open, an early streamed-replacement verdict, then the
    upstream dies mid-body (closes short of its end, or resets) while
    the replacement is still due.  The verdict voided the original: the
    client gets the fail-close 503 at once (err=down, not a wait for
    xngin_timeout), no original and no part of the replacement, and the
    connection closes after it.  at_cap: the held body is exactly
    xngin_res_body_max (an undeclared length), which the hold still
    collects: only a body over the cap stops it"""
    sync = tmp_path / "verdict-taken"
    h = _dying_upstream(how, chunked=held == "at_cap")
    h.ready = lambda: wait_path(sync)
    be = raw_backend({"/rw": h})
    blocks = xloc("/rw", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout="10s") + NEXT
    if held == "at_cap":
        assert "xngin_res_body_max 64k;" in blocks
        blocks = blocks.replace("xngin_res_body_max 64k;",
                                f"xngin_res_body_max {len(DIES_PIECE)};")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "early", 3, 3000,
                                      sync=sync)).start()
    if how == "reset":
        # a reset discards a piece nginx has not read: wait until the
        # hold took it in (the event pipe's readv() counts in the
        # worker's rchar, the agent conn's recv() does not).  A FIN
        # comes after the piece, which nginx reads first
        base = worker_rchar(s)
        h.held = lambda: wait_until(
            lambda: worker_rchar(s) - base >= len(h.wire))
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/rw", close=False) + _get("/next"),
                               timeout=8)
    assert not h.late.is_set(), \
        "nginx never took the agent's verdict or read the piece"
    assert eof and t < 5, (t, buf[-120:])
    assert_fail_close_503(s, buf, "down")
    _assert_upstream_died(s, how)


@pytest.mark.parametrize("how", ["close", "reset"])
def test_no_verdict_upstream_dies_mid_hold_fail_open(stack, raw_backend,
                                                     how):
    """fail open, no verdict yet (the stub decides at the body's end,
    which never comes): the upstream dies mid-body once the agent has
    the first held bytes.  Nothing voided the original, so fail open
    releases what the hold had taken in — a 200 with a prefix of the
    upstream's body, then the close (err=down) — never the 503"""
    h = _dying_upstream(how)
    be = raw_backend({"/nv": h})
    blocks = xloc("/nv", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout="10s") + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    h.held = lambda: wait_stat(s.agents[0], "bodies", timeout=5)
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/nv", close=False) + _get("/next"),
                               timeout=8)
    assert not h.late.is_set(), "the agent never got a held byte"
    assert buf.startswith(b"HTTP/1.1 200 "), (t, buf[:300])
    assert b"503 Service" not in buf and b"SECOND" not in buf, buf[-300:]
    body = buf.partition(b"\r\n\r\n")[2]
    assert len(body) >= 1000 and DIES_PIECE.startswith(body), \
        (len(body), body[:80])
    assert eof and t < 5, (t, buf[-120:])

    def logged(log):
        return any(ln.startswith("200 ") and "err=down" in ln
                   for ln in log.splitlines())
    log = s.wait_log(logged)
    assert logged(log), log
    _assert_upstream_died(s, how)


@pytest.mark.parametrize("verdict", [
    {"action": "bogus"},
    {"action": "bogus", "res_body": "REPLACED\n"},
    {"action": "bogus", "body_stream": 1},
    {"action": "redirect", "res_body": "REPLACED\n"},
    {"action": None, "res_body": "REPLACED\n"},
], ids=["unknown", "unknown-res_body", "unknown-body_stream",
        "redirect-no-location", "omitted-res_body"])
def test_rejected_verdict_fail_open_releases_original(
        stack, raw_backend, tmp_path, verdict):
    """fail open, a response verdict the engine rejects (an unknown or
    omitted action, a redirect without a location; err=proto) does not
    void the original, whatever replacement it carries: the original
    body goes out, framed by its own Content-Length, not the 503, and
    with its representation headers (a carried res-body or body-stream
    once scrubbed them).  An omitted action is no deny 500 here, unlike
    on the request stream: the fail policy answers"""
    be = raw_backend({"/rj": http_resp(200, {"Content-Type": "text/plain",
                                             "ETag": '"orig-1"'}, ORIG)})
    blocks = xloc("= /rj", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;") + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "last", 0, 0,
                                      verdict=verdict)).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/rj", close=False) + _get("/next"),
                               timeout=6)
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [200, 200], (t, buf[:300])
    assert resps[0][1].get("content-length") == [str(len(ORIG))], resps[0]
    assert resps[0][1].get("content-type") == ["text/plain"], resps[0]
    assert resps[0][1].get("etag") == ['"orig-1"'], resps[0]
    assert resps[0][2] == ORIG and b"REPLACED" not in buf, buf[:300]
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    nxt = s.wait_log(lambda log: '"GET /next ' in log, name="next.log")
    assert '"GET /next ' in nxt, nxt
    assert [ln for ln in s.access_log().splitlines()
            if ln.startswith("200 ") and "err=proto" in ln], \
        s.access_log()


@pytest.mark.parametrize("fail", ["open", "close"])
def test_second_verdict_during_replacement_503(stack, raw_backend,
                                               tmp_path, fail):
    """a body-stream verdict, then a second VERDICT (a plain allow) on
    the same stream before the replacement's LAST: a protocol error
    (err=proto).  The first verdict voided the original, so under
    either fail mode the client gets the fail-close 503 — never the
    held original — and the keep-alive connection serves /next.  The
    agent gets an ABORT for the stream"""
    be = raw_backend({"/sv": http_resp(200, {"Content-Type": "text/plain"},
                                       ORIG)})
    blocks = xloc("= /sv", f"proxy_pass http://{be.addr};",
                  extra=f"xngin_fail {fail};") + NEXT
    stats = tmp_path / "agent-stats.json"
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "last", 2, 300,
                                      verdict2={"action": "allow"},
                                      stats=stats)
              ).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/sv", close=False) + _get("/next"),
                               timeout=6)
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf, buf[:300]
    assert b"REDACTED-PART-" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [503, 200], (t, buf[:300])
    assert_503_framed(resps[0])
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    assert len(logged_503(s, "proto", next_served=True)) == 1, \
        s.access_log()
    assert "during a streamed replacement" in s.error_log()
    assert repl_agent_aborts(stats) == 1


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="nginx built without http_v2")
@pytest.mark.skipif(not stacklib.HAVE_CURL_H2, reason="curl without HTTP/2")
@pytest.mark.parametrize("mode,err", [("last", "timeout"), ("early", "down")])
def test_h2_fail_open_after_replacement_verdict_503(stack, raw_backend,
                                                    tmp_path, mode, err):
    """h2, fail open: the agent's streamed replacement stalls past
    xngin_timeout (last: verdict at the body's end) or the agent dies
    before its LAST (early: verdict at the NOTIFY).  The verdict voided
    the original, so the stream gets the fail-close 503 (no original
    DATA, no part of the replacement), and a second stream on the same
    connection is still served"""
    be = raw_backend({"/rp": http_resp(200, {"Content-Type": "text/plain"},
                                       ORIG)})
    if mode == "last":
        cmd, tmo = repl_agent_cmd(tmp_path, "last", 4, 900), "500ms"
    else:
        cmd, tmo = repl_agent_cmd(tmp_path, "early", 3, 300,
                                  die=True), "5s"
    blocks = xloc("= /rp", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout=tmo) + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              srv_extra="http2 on;", go_agent=cmd).start()
    base = f"http://127.0.0.1:{s.listen_port}"
    # num_connects 0: the second stream reused the first one's conn
    p = subprocess.run(["curl", "-s", "--http2-prior-knowledge", "-m", "6",
                        "-w", "\n%{http_code} %{num_connects}\n",
                        f"{base}/rp", f"{base}/next"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p
    assert p.stdout == ("503 Service Unavailable\n\n503 1\n"
                        "SECOND\n\n200 0\n"), p.stdout
    assert len(logged_503(s, err)) == 1, s.access_log()


EARLY_PAD = {"X-Pad": "p" * 100}


@pytest.mark.parametrize("verdict", [
    "deny", "redirect", "res_body", "malformed", "deny_mirror"])
def test_early_terminal_verdict_while_upstream_sends_drains(
        stack, raw_backend, tmp_path, verdict):
    """an early response verdict whose answer replaces the upstream's
    (a deny page, a redirect, allow with a res-body, or the fail-close
    503 of a malformed verdict) lands while the upstream is still
    sending: the module stops the upstream, its answer reaches a
    rate-limited client in full and the pipelined /next is served.
    deny_mirror: the location also mirrors the request, a subrequest
    the stop must leave alone: it completes with its own response"""
    v = {"deny": {"action": "deny", "status": 403, "body": "DENIED\n"},
         "redirect": {"action": "redirect", "status": 302,
                      "location": "https://example.test/moved"},
         "res_body": {"action": "allow", "res_body": "REPLACED\n"},
         "malformed": {"action": "bogus"},
         }.get(verdict, {"action": "deny", "status": 403,
                         "body": "DENIED\n"})
    v = dict(v, res_hdr_set=EARLY_PAD)
    h = _live_upstream(_orig_pieces(3))
    routes = {"/ev": h}
    mirror = ""
    extra_loc = ""
    main = ""
    mlog = tmp_path / "mirror.log"
    if verdict == "deny_mirror":
        # still in flight when the verdict lands
        routes["/mirror"] = slow_handler(b"", [http_resp(body=b"m\n")],
                                         0, first_delay=2.0)
        mirror = "mirror /mirror; "
        # the subrequest logs itself once it is done
        main = "log_format mirror '$uri $status $upstream_status';"
        extra_loc = ("location = /mirror { internal; log_subrequest on; "
                     f"access_log {mlog} mirror; "
                     "proxy_pass http://{be}; }\n")
    be = raw_backend(routes)
    blocks = xloc("/ev", f"limit_rate 64; sendfile off; {mirror}"
                         f"proxy_pass http://{be.addr};",
                  extra="xngin_fail close;") + NEXT
    blocks += extra_loc.replace("{be}", be.addr)
    # the fail-close 503 drops the failed verdict's res-hdr-set: the
    # request verdict pads it instead
    dflt = {"action": "allow", "res_hdr_set": EARLY_PAD} \
        if verdict == "malformed" else None
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": v}], default=dflt)
    s = stack(agents_rules=[r], loc_blocks=blocks,
              main_extra=main).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/ev", close=False) + _get("/next"),
                               timeout=LIVE_WAIT + 5)
    status = {"redirect": 302, "res_body": 200, "malformed": 503
              }.get(verdict, 403)
    resps = _assert_drained(buf, eof, t, h, [status, 200])
    hdrs, body = resps[0][1], resps[0][2]
    assert "transfer-encoding" not in hdrs, hdrs
    assert hdrs.get("x-pad") == ["p" * 100], hdrs
    if verdict == "malformed":
        assert_503_framed(resps[0])
        assert len(logged_503(s, "proto", next_served=True)) == 1, \
            s.access_log()
        return
    want = {"redirect": b"", "res_body": b"REPLACED\n"}.get(verdict,
                                                           b"DENIED\n")
    assert hdrs.get("content-length") == [str(len(want))], hdrs
    assert body == want, body
    if verdict == "redirect":
        assert hdrs.get("location") == ["https://example.test/moved"]
    assert [ln for ln in s.access_log().splitlines()
            if ln.startswith(f"{status} ")], s.access_log()
    if verdict == "deny_mirror":
        assert [x for x in be.hits if x[1] == "/mirror"], be.hits
        # the request's keep-alive waits for the mirror, so its line is
        # in before the client's EOF; the poll only covers the write
        end = time.monotonic() + 2
        while not (mlog.exists() and mlog.read_text()) \
                and time.monotonic() < end:
            time.sleep(0.05)
        assert mlog.read_text().splitlines() == ["/mirror 200 200"], \
            mlog.read_text()


@pytest.mark.parametrize("status", [None, 204, 304])
def test_early_allow_before_first_body_byte(stack, raw_backend, tmp_path,
                                            status):
    """an early allow verdict (no res-body) that lands while no body
    byte is held yet: the upstream sends its body only once nginx has
    taken the verdict.  A plain allow passes the headers and then the
    body as it arrives; a 204 or 304 status ends the response at the
    headers.  The pipelined /next is served either way, and nothing is
    taken for a failure"""
    body = b"ORIGINAL-UPSTREAM-BODY " + b"x" * 977
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n"
            % len(body))
    sync = tmp_path / "verdict-taken"
    late = threading.Event()

    def h(c, _req):
        c.sendall(head)
        if not wait_path(sync):
            late.set()
        c.sendall(body)

    be = raw_backend({"/ea": h})
    v = {"action": "allow"}
    if status:
        v["status"] = status
    s = stack(agents_rules=[rules()],
              loc_blocks=xloc("= /ea", f"proxy_pass http://{be.addr};")
              + NEXT,
              go_agent=repl_agent_cmd(tmp_path, "early", 0, 0, sync=sync,
                                      verdict=v)).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/ea", close=False) + _get("/next"),
                               timeout=6)
    assert not late.is_set(), "nginx never took the agent's verdict"
    resps, tail = split_responses(buf, head_only_first=bool(status))
    assert [x[0] for x in resps] == [status or 200, 200], (t, buf[:300])
    assert resps[0][2] == (b"" if status else body), buf[:300]
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    assert eof and t < 4, t
    assert [ln for ln in s.access_log().splitlines()
            if ln.startswith(f"{status or 200} act=allow ")
            and " err=- " in ln], s.access_log()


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


@pytest.mark.parametrize("ct,types,status", [
    (b"text/event-stream; charset=utf-8", "", 200),
    (b"text/event-stream;charset=UTF-8", "", 200),
    (b"text/event-stream ;charset=utf-8", "", 200),
    (b"Text/Event-Stream\t; foo=bar", "text/event-stream", 200),
    (b"application/grpc ;x=y", "", 200),
    (b"application/grpc+proto; x=y", "application/grpc+proto", 200),
    (b"application/grpcx; x=y", "", 403),
], ids=["sse-charset", "sse-nospace", "sse-ows", "sse-listed",
        "grpc-ows", "grpc-listed", "grpcx-held"])
def test_streamed_types_with_parameters_not_held(stack, raw_backend, ct,
                                                 types, status):
    """Issue #11-9: SSE and gRPC are recognised on the media type, as
    $xngin_response_media_type gives it: a parameter or whitespace
    before `;` does not make them held, also when the line's condition
    is true for the type.
    `application/grpcx` is no gRPC type and is held (denied here)."""
    body = b"data: e0\n\n" * 3
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: " + ct + b"\r\n"
            b"Content-Length: " + str(len(body)).encode() +
            b"\r\nConnection: close\r\n\r\n" + body)
    be = raw_backend({"/st": resp})
    extra = "xngin_response_group waf if=$listed;" if types else ""
    r = rules(res_default={"action": "deny", "status": 403,
                           "body": "NOPE"})
    s = stack(agents_rules=[r], main_extra=type_map(types) if types else "",
              loc_blocks=xloc("/st", f"proxy_pass http://{be.addr};",
                              extra=extra)).start()
    buf, _, _ = raw_exchange(s.listen_port, _get("/st"), timeout=4.0)
    assert buf.startswith(b"HTTP/1.1 %d" % status), buf[:80]
    assert (body in buf) == (status == 200), buf[:300]


def test_wire_oversize_pass_keeps_full_wire(stack, raw_backend):
    """A wire body that trips res_body_max mid-download while the
    current "in" chain still has unconsumed bufs must release the held
    prefix and forward the remainder — the old code dropped the rest of
    "in", truncating the stream for the client."""
    import os
    plain = os.urandom(20000)
    chunks = [plain[i:i + 2048] for i in range(0, len(plain), 2048)]
    resp = (b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + b"".join(chunk(c) for c in chunks) + b"0\r\n\r\n")
    be = raw_backend({"/gz": resp})
    # wire cap trips at ~4 kB while ~16 kB is still queued
    blocks = xloc("/gz", f"proxy_pass http://{be.addr};",
                  extra="xngin_res_oversize pass;").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 4k;")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port, _get("/gz"),
                             timeout=5.0)
    assert buf.startswith(b"HTTP/1.1 200"), buf[:80]
    rs, _ = split_responses(buf)
    assert rs and rs[0][2] == plain, \
        (len(rs[0][2]) if rs else None, len(plain))


# ---- a local body over the cap, an empty streamed replacement ----

@pytest.mark.parametrize("oversize", ["pass", "fail"])
def test_autoindex_over_cap_in_ending_call(stack, tmp_path, oversize):
    """autoindex makes its whole listing in one buffer that ends the
    response: an undeclared local body crosses xngin_res_body_max in
    the body-filter call that ends it.  pass: the listing goes out
    whole (the twin's, without xngin), chunked and ended by the last
    chunk, and the keep-alive conn serves the pipelined /next.  fail:
    the fail policy (close) answers the 503, the conn kept as well"""
    d = tmp_path / "www"
    d.mkdir()
    for i in range(100):
        (d / f"file-{i:04d}-with-a-long-name.txt").write_bytes(b"x")
    ai = f"autoindex on; alias {d}/;"
    blocks = (f"location /ai/ {{ xngin_enable on; xngin_group waf; "
              f"xngin_response on; xngin_res_body_max 1k; "
              f"xngin_res_oversize {oversize}; xngin_fail close; {ai} }}\n"
              f"location /twin/ {{ {ai} }}\n" + NEXT)
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    want, _, _ = raw_exchange(s.listen_port, _get("/twin/"))
    want = split_responses(want)[0][0][2].replace(b"/twin/", b"/ai/")
    assert len(want) > 4096 and b"file-0099" in want, len(want)
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/ai/", close=False) + _get("/next"),
                               timeout=5)
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [200 if oversize == "pass" else 503,
                                     200], buf[:300]
    if oversize == "pass":
        assert resps[0][1].get("transfer-encoding") == ["chunked"], \
            resps[0][1]
        assert resps[0][2] == want, (len(resps[0][2]), len(want))
        assert b"\r\n0\r\n\r\nHTTP/1.1 200 " in buf, buf[-300:]
    else:
        assert_503_framed(resps[0])
        assert len(logged_503(s, "oversize", next_served=True)) == 1, \
            s.access_log()
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    assert eof, t


def test_empty_streamed_replacement(stack, raw_backend):
    """a body-stream verdict whose replacement is a single empty BODY
    LAST: a 200 with Content-Length: 0 and no body, never the
    original, and the keep-alive conn serves the pipelined /next"""
    be = raw_backend({"/es": http_resp(200, {"Content-Type": "text/plain"},
                                       ORIG)})
    blocks = xloc("/es", f"proxy_pass http://{be.addr};") + NEXT
    r = rules(res_rules=[{"match": {}, "behavior": {"stream_body": ""},
                          "verdict": {"action": "allow",
                                      "body_stream": 1}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf, eof, t = raw_exchange(s.listen_port,
                               _get("/es", close=False) + _get("/next"))
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [200, 200], buf[:300]
    hdrs = resps[0][1]
    assert hdrs.get("content-length") == ["0"], hdrs
    assert "transfer-encoding" not in hdrs, hdrs
    assert resps[0][2] == b"", resps[0][2][:80]
    assert resps[1][2] == b"SECOND\n" and tail == b"", buf[-300:]
    assert eof, t
