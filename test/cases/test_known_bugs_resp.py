"""Known bugs at af9bf62, response path. Each open bug's test is
xfail(strict): when the bug is fixed the test XPASSes and CI fails until
the marker is removed. Fixed bugs' tests stay here unmarked."""

import os
import sys
import threading
import time

import pytest

from resp_path_util import (assert_fail_close_503, chunk,  # noqa: F401
                            http_resp, raw_backend, raw_exchange,
                            repl_agent_cmd, rules, split_responses,
                            wait_path, wait_until, xloc)
from resp_tap_util import worker_rchar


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


@pytest.mark.parametrize("how", ["stall", "disconnect"])
def test_abandoned_replacement_fail_open_no_original(stack, raw_backend,
                                                     tmp_path, how):
    """#11-11: fail open, agent stalls past xngin_timeout or disconnects
    in the middle of a streamed replacement.  The replacement verdict
    voided the original, so it is never released: the client gets the
    fail-close 503."""
    be = raw_backend({"/rp": http_resp(200, {"Content-Type": "text/plain"},
                                       ORIG)})
    if how == "stall":
        cmd, tmo = repl_agent_cmd(tmp_path, "last", 4, 900), "500ms"
    else:
        cmd, tmo = _die_agent_cmd(tmp_path), "2s"
    blocks = xloc("= /rp", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout=tmo)
    s = stack(agents_rules=[rules()], loc_blocks=blocks, go_agent=cmd,
              loglevel="info").start()
    buf, eof, _ = raw_exchange(s.listen_port, _get("/rp"), timeout=6.0)
    assert eof, buf[-120:]
    assert_fail_close_503(s, buf, "timeout" if how == "stall" else "down")
    assert "fail open overridden" in s.error_log(), s.error_log()[-2000:]


def test_capped_early_replacement_stall_fail_open_no_original(
        stack, raw_backend, tmp_path):
    """#11-11: fail open, early streamed replacement, upstream body over
    the cap, then the agent stalls past xngin_timeout.  The original is
    never released (it was: a truncated original with broken chunked
    framing); the client gets the fail-close 503."""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    pieces = [chunk(b"ORIGINAL-UPSTREAM-BODY " + b"x" * 9977)
              for _ in range(20)] + [b"0\r\n\r\n"]
    # the body starts once nginx has taken the verdict: over the cap
    # without one, fail open passes the original uninspected.  The
    # agent keeps its replacement alive until nginx has read the first
    # 8 pieces (80 kB of body, over the 64k cap: the hold has stopped
    # collecting); only then does it stall (500 ms).  The rest trickles
    # for ~1.2 s more, so the upstream is still sending when the stall
    # times out: the 503 must stop it
    sync, gate = tmp_path / "verdict-taken", tmp_path / "over-cap"
    late, crossed, stopped = (threading.Event(), threading.Event(),
                              threading.Event())
    over = sum(len(p) for p in pieces[:8])

    def h(c, _req):
        c.sendall(head)
        if not wait_path(sync):
            late.set()
        try:
            for i, p in enumerate(pieces):
                time.sleep(0.01 if i < 8 else 0.1)
                c.sendall(p)
                if i == 7:
                    # the event pipe's readv() counts in the worker's
                    # rchar, the agent conn's recv() does not
                    if wait_until(lambda: worker_rchar(s) - base >= over):
                        crossed.set()
                    gate.touch()
        except OSError:
            # nginx closed (or reset) the upstream conn
            stopped.set()

    be = raw_backend({"/rc": h})
    blocks = xloc("= /rc", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail open;", timeout="500ms")
    assert "xngin_res_body_max 64k;" in blocks and over > 65536
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=repl_agent_cmd(tmp_path, "early", 3, 900,
                                      sync=sync, gate=gate)).start()
    base = worker_rchar(s)
    buf, eof, _ = raw_exchange(s.listen_port, _get("/rc"), timeout=8.0)
    assert not late.is_set(), "nginx never took the agent's verdict"
    assert crossed.is_set(), "nginx did not read past the cap"
    assert eof, buf[-120:]
    assert_fail_close_503(s, buf, "timeout")
    assert stopped.wait(3), "the upstream was not stopped"
