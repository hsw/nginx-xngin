"""Known bugs at af9bf62, response path. Each test is xfail(strict): when
the bug is fixed the test XPASSes and CI fails until the marker is
removed."""

import os
import sys

import pytest

from resp_path_util import (chunk, http_resp, raw_backend,  # noqa: F401
                            raw_exchange, repl_agent_cmd, rules,
                            slow_handler, split_responses, xloc)

# a body that parses as a complete HTTP response: any held bytes written
# past the first response's framing surface as an extra response
INJECT = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
          b"X-Injected: 1\r\n\r\nPWNED")
NEXT = 'location = /next { return 200 "SECOND\\n"; }\n'


def _pipe(first, hdrs="Host: example.test\r\n"):
    """GET *first* (headers exactly *hdrs*), then GET /next."""
    return (f"GET {first} HTTP/1.1\r\n{hdrs}\r\n"
            f"GET /next HTTP/1.1\r\nHost: example.test\r\n"
            f"Connection: close\r\n\r\n").encode()


def _get(path):
    return (f"GET {path} HTTP/1.1\r\nHost: example.test\r\n"
            f"Connection: close\r\n\r\n").encode()


def _inject_be(raw_backend, size=None):
    body = INJECT if size is None else INJECT + b"x" * (size - len(INJECT))
    return raw_backend({"/f": http_resp(
        200, {"Content-Type": "application/octet-stream"}, body)})


# ---- 416 on the filter-context release paths ----

@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "416-filter: expected 416 then /next; "
    "actual empty reply, conn closed (oversize-fail filter-context release)"))
def test_unsatisfiable_range_oversize_fail_open_416(stack, raw_backend):
    """Declared length over res_body_max with `xngin_res_oversize fail`
    under fail open: an unsatisfiable Range must still get the 416."""
    be = _inject_be(raw_backend, size=100000)
    blocks = xloc("= /f", f"proxy_force_ranges on; "
                          f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open; xngin_res_oversize fail;") + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/f", hdrs="Host: example.test\r\nRange: bytes=99999999-\r\n"))
    resps, _ = split_responses(wire)
    assert [r[0] for r in resps] == [416, 200], wire[:300]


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
