"""Known bugs at af9bf62: request lifecycle, agent connection and
protocol. Each test is xfail(strict): when the bug is fixed the test
XPASSes and CI fails until the marker is removed."""

import os
import re
import socket
import sys
import time

import pytest

import stacklib
import xnap
from resp_path_util import (raw_backend, rules,  # noqa: F401
                            slow_handler, split_responses, xloc)


def _read_until_eof(sock, timeout):
    """Read until EOF or *timeout*. Returns (bytes, eof)."""
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return bytes(buf), False
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except socket.timeout:
            return bytes(buf), False
        except ConnectionResetError:
            return bytes(buf), True
        if not d:
            return bytes(buf), True
        buf.extend(d)


# ---------------------------------------------------------------- N-1

GONE_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/slowdeny"}, "behavior": {"delay_ms": 300},
     "verdict": {"action": "deny", "status": 403}},
    {"match": {"uri_contains": "/hang"}, "behavior": {"drop": True}},
]}


@pytest.mark.parametrize("client", ["close", "shutwr"])
@pytest.mark.parametrize("path", ["/slowdeny", "/hang"],
                         ids=["deny", "failclose"])
def test_client_gone_before_terminal_verdict_finalizes(stack, path, client):
    """A client that closes (or half-closes) before a deny or fail-close
    verdict arrives: the request must still finalize, close the client
    conn and write its access-log line."""
    s = stack(agents_rules=[GONE_RULES], fail="close",
              main_extra=stacklib.URI_LOG_FORMAT,
              loc_extra=stacklib.URI_LOG).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    if client == "close":
        c.close()
    else:
        c.shutdown(socket.SHUT_WR)
        _, eof = _read_until_eof(c, 3.0)
        c.close()
        assert eof, "server never closed the half-closed connection"
    log = s.wait_log(lambda log: stacklib.uri_lines(log, path),
                     timeout=3.0, name="uri.log")
    assert stacklib.uri_lines(log, path), \
        "no access-log line for the request"


# -------------------------------------------------------- ffee870-ref

_NEXT_LOC = "location = /next { return 200 \"SECOND\\n\"; }\n"


def test_nobody_response_deny_releases_conn(stack, raw_backend):
    """Early status-only response deny (nginx 403 page) while the
    upstream is still sending: the conn must be released so the
    pipelined next request is answered."""
    total, pieces = 400000, 8
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    be = raw_backend({"/ed": slow_handler(
        head, [b"z" * (total // pieces)] * pieces, 0.2)})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;") + _NEXT_LOC
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "deny", "status": 403}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\n\r\n"
              b"GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    buf, eof = _read_until_eof(c, 5.0)
    c.close()
    assert buf.startswith(b"HTTP/1.1 403"), buf[:40]
    assert b"SECOND" in buf and eof, \
        f"pipelined request not answered (eof={eof})"


# ----------------------------------------------------------- tls-ping

# stub_agent wrapper: prints PING per keepalive PING, stops reading for
# PAUSE seconds at the first http-response NOTIFY (transport paused too,
# so nothing is drained in the background), and prints PROTO-ERROR when
# the frame stream desyncs.
_PAUSE_AGENT = r'''
import asyncio, sys
sys.path.insert(0, HARNESS)
import stub_agent as sa, xnap

PAUSE = float(sys.argv.pop(1))
_feed = xnap.feed


def feed(buf, max_frame=None):
    try:
        frames, rest = _feed(buf, max_frame=max_frame)
    except xnap.ProtoError as e:
        print("PROTO-ERROR", e, flush=True)
        raise
    for fr in frames:
        if fr.type not in range(1, 11):
            print("PROTO-ERROR bad frame type", fr.type, flush=True)
    return frames, rest


xnap.feed = feed
_run = sa.Conn.run
_handle = sa.Conn.handle


async def run(self, reader, writer):
    self.w = writer
    return await _run(self, reader, writer)


async def handle(self, fr):
    if fr.type == xnap.FT_PING:
        print("PING", flush=True)
    if (fr.type == xnap.FT_NOTIFY and not getattr(self, "_paused", False)
            and fr.notify_msg()[0] == "http-response"):
        self._paused = True
        self.stalled = True
        self.w.transport.pause_reading()

        def resume():
            self.stalled = False
            self.w.transport.resume_reading()
        asyncio.get_running_loop().call_later(PAUSE, resume)
    return await _handle(self, fr)

sa.Conn.run = run
sa.Conn.handle = handle
asyncio.run(sa.main())
'''


def test_ping_not_inside_materialized_body_frame(stack, tmp_path):
    """A held 512 KiB response whose agent stops reading; the request
    times out (queued borrowed BODY pkts are materialized) and a
    keepalive PING fires before the agent resumes: frames stay intact."""
    harness = os.path.dirname(stacklib.__file__)
    script = tmp_path / "pause_agent.py"
    script.write_text(f"HARNESS = {harness!r}\n" + _PAUSE_AGENT)
    r = rules(rcvbuf=4096)
    # a static file queues the whole body before the first write, so the
    # send queue always stalls mid-frame. The request goes out right
    # after a PING; from there it ends ~0.6s in (300ms timeout + one
    # retry) and materializes the queue, the next PING fires at ~1s, the
    # agent resumes at 1.6s and the PING after that is not due before 2s.
    (tmp_path / "big").write_bytes(b"z" * 524288)
    blocks = ("location = /big { xngin_enable on; xngin_group pg; "
              "xngin_timeout 300ms; xngin_fail close; xngin_response on; "
              f"xngin_res_body_max 1m; root {tmp_path}; }}\n")
    s = stack(agents_rules=[r], loc_blocks=blocks, timeout="2s",
              extra_groups={"pg": {"servers": [0],
                                   "extra": "ping_interval 1s;"}})
    a = s.agents[0]
    a.cmd = [sys.executable, str(script), "1.6", "--listen", "{listen}",
             "--rules", a.rules_file, "--stats", a.stats_file]
    s.start()
    log = os.path.join(s.root, "agent0.log")
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        with open(log) as f:
            if "PING" in f.read():
                break
        time.sleep(0.01)
    st, _, _ = s.request("/big")
    assert st == 503, st
    time.sleep(2.5)
    with open(log) as f:
        errs = [ln for ln in f if "PROTO-ERROR" in ln]
    assert not errs, errs


# -------------------------------------------------------- #10-6-mixed

_NOCAP = {"default": {"action": "allow"}, "res_default": {"action": "allow"},
          "no_resp_cap": True, "rules": [], "res_rules": []}
_DENY_RES = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 403},
             "rules": [], "res_rules": []}


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "#10-6-mixed: response group {no-RESP agent, RESP agent} with "
    "the RESP agent dead under xngin_fail close: expected 503, "
    "actual 200 (or the ranged 206) with the uninspected body"))
@pytest.mark.parametrize("ranged", [False, True], ids=["200", "range_206"])
def test_mixed_resp_group_resp_agent_dead_fails_closed(stack, tmp_path,
                                                       ranged):
    """Response group mixing an agent without RESP and one with RESP:
    once the RESP agent is gone no conn can inspect responses, so fail
    close must answer 503, not pass the body uninspected. The same for
    the upstream's 206 to a client Range under `xngin_res_range fail`
    (503, `down`), which the RESP agent's presence fails as `range`"""
    up = stacklib.free_port()
    www = tmp_path / "www"
    www.mkdir()
    (www / "small").write_bytes(b"small\n")
    upstream = (f"server {{ listen 127.0.0.1:{up}; "
                f"location /small {{ root {www}; }} }}\n")
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_fail close; xngin_response on; "
           f"xngin_res_body_max 64k; xngin_response_group resp; "
           f"xngin_res_range fail; proxy_pass http://127.0.0.1:{up}/; }}\n")
    s = stack(agents_rules=[_NOCAP, _DENY_RES], server_blocks=upstream,
              extra_groups={"resp": [0, 1]}, loc_blocks=loc).start()
    assert s.request("/u/small")[0] == 403      # RESP agent inspects
    hdrs = {"Range": "bytes=0-2"} if ranged else {}
    if ranged:
        assert s.request("/u/small", headers=hdrs)[0] == 503
    s.agents[1].kill()
    time.sleep(0.5)
    st, _, body = s.request("/u/small", headers=hdrs)
    leak = b"sma" if ranged else b"small"
    assert leak not in body, f"uninspected body passed ({st})"
    assert st == 503, st


# --------------------------------------------------------- res-hdr-cl

_HDR_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/u/cl"},
     "verdict": {"action": "allow",
                 "res_hdr_set": {"content-length": "3"}}},
    {"match": {"uri_contains": "/u/te"},
     "verdict": {"action": "allow",
                 "res_hdr_set": {"transfer-encoding": "chunked"}}},
], "res_default": {"action": "allow"}, "res_rules": []}


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "res-hdr-cl: agent res-hdr-set content-length/transfer-encoding:"
    " expected wire framing matching the body, actual agent CL/TE "
    "on the wire (response splitting / CL+TE)"))
@pytest.mark.parametrize("resp", ["off", "on"])
@pytest.mark.parametrize("hdr", ["cl", "te"])
def test_res_hdr_set_framing_headers_keep_wire_framing(stack, hdr, resp):
    """An agent res-hdr-set of Content-Length / Transfer-Encoding must
    not break client framing: two pipelined responses both parse with
    the real body, and CL and TE never appear together."""
    up = stacklib.free_port()
    upstream = (f"server {{ listen 127.0.0.1:{up}; location / {{ "
                f"return 200 \"upstream\\n\"; }} }}\n")
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_response {resp}; "
           f"proxy_pass http://127.0.0.1:{up}/; }}\n")
    s = stack(agents_rules=[_HDR_RULES], server_blocks=upstream,
              loc_blocks=loc).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(f"GET /u/{hdr} HTTP/1.1\r\nHost: x\r\n\r\n"
              f"GET /u/plain HTTP/1.1\r\nHost: x\r\n"
              f"Connection: close\r\n\r\n".encode())
    buf, _ = _read_until_eof(c, 3.0)
    c.close()
    resps, tail = split_responses(buf)
    assert resps, buf[:200]
    for st, hdrs, body in resps:
        assert not ("content-length" in hdrs and "transfer-encoding" in hdrs),\
            f"CL {hdrs['content-length']} + TE {hdrs['transfer-encoding']}"
        assert len(hdrs.get("transfer-encoding", [])) <= 1, hdrs
    assert [(st, body) for st, _, body in resps] == \
        [(200, b"upstream\n")] * 2 and not tail, (resps, tail[:60])


def test_nobody_response_deny_sends_no_upstream_bytes(stack, raw_backend):
    """Early status-only response deny while the upstream is still
    sending: the client gets the 403 page and nothing of the denied
    body; the pipelined next request is answered right after it."""
    total, pieces = 400000, 8
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    be = raw_backend({"/ed": slow_handler(
        head, [b"z" * (total // pieces)] * pieces, 0.2)})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;") + _NEXT_LOC
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "deny", "status": 403}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\n\r\n"
              b"GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    buf, eof = _read_until_eof(c, 5.0)
    c.close()
    assert b"zzzz" not in buf, \
        f"denied upstream body reached the client ({buf.count(b'z')} bytes)"
    resps, tail = split_responses(buf)
    assert [x[0] for x in resps] == [403, 200] and not tail, \
        (resps, tail[:60])


# --------------------------------------------------------- discon-log

_DISCON = xnap.enc_frame(
    xnap.FT_DISCON, 0, 0, 0,
    xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(2)))
    + xnap.enc_kv("reason", "overloaded-test")).hex()


def _discon_logged(line):
    """an error.log line of the engine with the DISCON's code (2) and
    its reason, in either order"""
    msg = line.partition("xngin: ")[2]
    return bool(re.search(r"\bcode\W{0,3}2\b", msg)) \
        and "overloaded-test" in msg


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "discon-log: DISCON from the agent: expected the DISCON code and "
    "reason in error.log, actual nothing logged"))
def test_discon_code_and_reason_logged(stack):
    """An agent sends DISCON (code 2 overloaded, a reason): the engine
    logs the disconnect with the agent's code and reason. SPEC 4.4
    gives DISCON its code and reason fields; logging them is the
    expected behaviour. A failed setup check fails the test outright
    (pytest.fail, not an AssertionError), so a broken setup cannot pass
    as the bug."""
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/discon"},
         "behavior": {"raw_hex": _DISCON}}]}
    try:
        s = stack(agents_rules=[r], timeout="2s", loglevel="info").start()
        a = s.agents[0]
        st = s.request("/discon")[0]
        # the engine has handled the DISCON once it connected again
        stats = stacklib.poll(a.fresh_stats, lambda st: st["conns"] >= 2,
                              3.0)
        assert st == 503, f"/discon got {st}, not the fail policy 503"
        assert (stats["conns"], stats["notifies"]) == (2, 1), \
            f"want the NOTIFY on the stub and a reconnect: {stats}"
    except AssertionError as e:
        pytest.fail(f"setup: {e}")
    log = [ln for ln in s.error_log().splitlines() if "xngin" in ln]
    assert any(_discon_logged(ln) for ln in log), log
