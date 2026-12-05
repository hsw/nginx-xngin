"""Known bugs at af9bf62, response path. Each test is xfail(strict): when
the bug is fixed the test XPASSes and CI fails until the marker is
removed."""

import os
import sys

import pytest

from resp_path_util import (chunk, http_resp, raw_backend,  # noqa: F401
                            raw_exchange, repl_agent_cmd, rules,
                            slow_handler, split_responses, xloc)


def _get(path):
    return (f"GET {path} HTTP/1.1\r\nHost: example.test\r\n"
            f"Connection: close\r\n\r\n").encode()


# ---- verdict status override / deny headers ----

@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "N-4: expected a 403 deny page without upstream headers; "
    "actual X-Upstream-Secret kept"))
def test_nobody_deny_drops_upstream_headers(stack, raw_backend):
    """A response deny without a body must not carry arbitrary upstream
    headers onto the error page."""
    be = raw_backend({"/rd": http_resp(
        200, {"Content-Type": "application/json",
              "X-Upstream-Secret": "s3cr3t"}, b'{"secret": 1}\n')})
    r = rules(res_default={"action": "deny", "status": 403})
    s = stack(agents_rules=[r],
              loc_blocks=xloc("= /rd", f"proxy_pass http://{be.addr};")
              ).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/rd"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 403, wire[:300]
    assert "x-upstream-secret" not in resps[0][1], wire[:300]


# ---- streaming ----

@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "#11-9: expected SSE with a CT parameter not held (200); "
    "actual held and denied (exact CT length match)"))
@pytest.mark.parametrize("ct", [b"text/event-stream; charset=utf-8",
                                b"text/event-stream;charset=UTF-8"])
def test_sse_with_parameters_not_held(stack, raw_backend, ct):
    """`text/event-stream` with a media-type parameter is the same
    unbounded stream as the bare type: it must not be held."""
    body = b"data: e0\n\n" * 3
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: " + ct + b"\r\n"
            b"Content-Length: " + str(len(body)).encode() +
            b"\r\nConnection: close\r\n\r\n" + body)
    be = raw_backend({"/sse": resp})
    r = rules(res_default={"action": "deny", "status": 403,
                           "body": "NOPE"})
    s = stack(agents_rules=[r],
              loc_blocks=xloc("/sse", f"proxy_pass http://{be.addr};")
              ).start()
    buf, _, _ = raw_exchange(s.listen_port, _get("/sse"), timeout=4.0)
    assert buf.startswith(b"HTTP/1.1 200"), buf[:80]
    assert body in buf, buf[:300]


ORIG = b'{"marker": "ORIGINAL-UPSTREAM-BODY"}\n'

# allow + body-stream verdict, two replacement BODY frames, then the
# agent process exits (no BODY LAST)
DIE_AGENT = r'''
import asyncio, os, sys
sys.path.insert(0, HARNESS)
import stub_agent as sa, xnap
_run = sa.Conn.run


async def run(self, reader, writer):
    self.w = writer
    return await _run(self, reader, writer)


async def repl(self, sid):
    self.w.write(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                 sa.build_verdict({"action": "allow", "body_stream": 1})))
    await self.w.drain()
    for i in range(2):
        await asyncio.sleep(0.05)
        self.w.write(xnap.enc_frame(xnap.FT_BODY, 0, sid, i + 1,
                                    f"REDACTED-PART-{i}\n".encode()))
        await self.w.drain()
    await asyncio.sleep(0.05)
    os._exit(0)


async def decide_res(self, sid, st):
    asyncio.get_running_loop().create_task(repl(self, sid))
    return None

sa.Conn.run = run
sa.Conn.decide_res = decide_res
asyncio.run(sa.main())
'''


def _die_agent_cmd(tmp_path):
    harness = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "harness")
    script = os.path.join(str(tmp_path), "die_agent.py")
    with open(script, "w") as f:
        f.write(f"HARNESS = {harness!r}\n" + DIE_AGENT)
    return [sys.executable, script, "--listen", "{listen}"]


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "#11-11: expected no original body after a replacement verdict; "
    "actual fail open releases the original on stall/disconnect"))
@pytest.mark.parametrize("how", ["stall", "disconnect"])
def test_abandoned_replacement_fail_open_no_original(stack, raw_backend,
                                                     tmp_path, how):
    """Fail open, agent stalls past xngin_timeout or disconnects in the
    middle of a streamed replacement: the original body must never be
    released once a replacement verdict exists."""
    be = raw_backend({"/rp": http_resp(200, {"Content-Type": "text/plain"},
                                       ORIG)})
    if how == "stall":
        cmd, tmo = repl_agent_cmd(tmp_path, "last", 4, 900), "500ms"
    else:
        cmd, tmo = _die_agent_cmd(tmp_path), "2s"
    blocks = xloc("= /rp", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout=tmo)
    s = stack(agents_rules=[rules()], loc_blocks=blocks, go_agent=cmd
              ).start()
    buf, _, _ = raw_exchange(s.listen_port, _get("/rp"), timeout=6.0)
    assert buf.startswith(b"HTTP/1.1 "), buf[:80]
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf, buf[:300]



@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "#11-11: expected no original after a capped early replacement stalls; "
    "actual truncated original, broken chunking"))
def test_capped_early_replacement_stall_fail_open_no_original(
        stack, raw_backend, tmp_path):
    """Fail open, early streamed replacement, upstream body over the cap,
    then the agent stalls past xngin_timeout: the original body must not
    be released (today: a truncated original, chunked framing broken)."""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    pieces = [chunk(b"ORIGINAL-UPSTREAM-BODY " + b"x" * 9977)
              for _ in range(20)] + [b"0\r\n\r\n"]
    be = raw_backend({"/rc": slow_handler(head, pieces, 0.03)})
    blocks = xloc("= /rc", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout="500ms")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "early", 3, 900)).start()
    buf, _, _ = raw_exchange(s.listen_port, _get("/rc"), timeout=6.0)
    assert buf.startswith(b"HTTP/1.1 "), buf[:80]
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf, buf[:300]


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "expected an early allow that lands before the first body byte to "
    "pass the upstream's response; actual 503 err=error (the empty hold "
    "is taken for an allocation failure)"))
def test_early_allow_before_first_body_byte_passes(stack, raw_backend):
    """An early allow verdict (no res-body) that arrives while nothing of
    the body is held yet: the response is allowed, so the upstream's
    headers and then its body reach the client."""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(ORIG))
    be = raw_backend({"/ea": slow_handler(head, [ORIG], 0,
                                          first_delay=0.5)})
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "allow"}}])
    s = stack(agents_rules=[r],
              loc_blocks=xloc("= /ea", f"proxy_pass http://{be.addr};")
              ).start()
    buf, _, _ = raw_exchange(s.listen_port, _get("/ea"), timeout=4.0)
    resps, _ = split_responses(buf)
    assert [x[0] for x in resps] == [200], buf[:300]
    assert resps[0][2] == ORIG, buf[:300]
