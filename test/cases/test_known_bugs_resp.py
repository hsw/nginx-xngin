"""Known bugs at af9bf62, response path. Each test is xfail(strict): when
the bug is fixed the test XPASSes and CI fails until the marker is
removed."""

import gzip
import os
import re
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


# ---- Range on a held response ----

@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "REG-range: expected 206 with only the 5-byte window; "
    "actual 206 CL 5 then the whole held body (response splitting)"))
@pytest.mark.parametrize("kind", ["proxy", "static"])
def test_range_last_header_held_response_framing(stack, raw_backend,
                                                 tmp_path, kind):
    """Satisfiable Range as the LAST request header on a held response:
    the 206 must carry only the window, then the pipelined /next."""
    if kind == "proxy":
        be = _inject_be(raw_backend)
        inner = f"proxy_force_ranges on; proxy_pass http://{be.addr};"
    else:
        www = tmp_path / "www"
        www.mkdir()
        (www / "f").write_bytes(INJECT)
        inner = f"root {www};"
    s = stack(agents_rules=[rules()],
              loc_blocks=xloc("= /f", inner) + NEXT).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/f", hdrs="Host: example.test\r\nRange: bytes=0-4\r\n"))
    resps, _ = split_responses(wire)
    assert b"X-Injected" not in wire, wire[:300]
    assert [r[0] for r in resps] == [206, 200], wire[:300]
    assert resps[0][2] == INJECT[:5], wire[:300]


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "#11-7: expected 206 when Range is not the last request header; "
    "actual 200 full body (stale headers_in.range after hdr_unset)"))
def test_range_not_last_header_honoured(stack, raw_backend):
    """Satisfiable Range followed by other request headers: the client
    must get the 206 window, as on a location without xngin."""
    be = _inject_be(raw_backend)
    blocks = xloc("= /f", f"proxy_force_ranges on; "
                          f"proxy_pass http://{be.addr};") + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/f", hdrs="Range: bytes=0-4\r\nHost: example.test\r\n"
                   "Accept: */*\r\n"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 206, wire[:300]
    assert resps[0][2] == INJECT[:5], wire[:300]


SECRET = b"TOP-SECRET-TOKEN-RP11"
DOC = b"a" * 1000 + SECRET + b"b" * (2000 - 1000 - len(SECRET))


def _ranged(c, req):
    """Range-honouring backend for one fixed 2000-byte body."""
    m = re.match(r"bytes=(\d+)-(\d+)$", req.headers.get("range", ""))
    if not m:
        c.sendall(http_resp(200, {"Content-Type": "text/plain",
                                  "Accept-Ranges": "bytes"}, DOC))
        return
    a, b = int(m.group(1)), int(m.group(2))
    c.sendall(http_resp(206, {
        "Content-Type": "text/plain",
        "Content-Range": f"bytes {a}-{b}/{len(DOC)}"},
        DOC[a:b + 1], reason="Partial Content"))


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "internal-off-range: expected no secret from 206 windows; "
    "actual the xngin_internal off hop forwards Range upstream"))
def test_internal_off_hop_range_windows_do_not_bypass(stack, raw_backend):
    """try_files hop into an `xngin_internal off` location that keeps
    response inspection: two 206 windows must not reassemble a body the
    full-response rule denies."""
    be = raw_backend({"/doc": _ranged})
    r = rules(res_rules=[{"match": {"body_contains": SECRET.decode()},
                          "verdict": {"action": "deny", "status": 403}}])
    blocks = ("location /doc { root /nonexistent; try_files $uri @px; }\n"
              "location @px { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; xngin_response on; xngin_internal off; "
              f"xngin_res_body_max 64k; proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, _ = s.request("/doc")
    assert st == 403                       # the full body is denied
    got = b""
    statuses = []
    for rng in ("bytes=0-1009", "bytes=1010-1999"):
        st, _, body = s.request("/doc", headers={"Range": rng})
        statuses.append(st)
        if 200 <= st < 300:
            got += body
    assert SECRET not in got, statuses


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


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "416-filter: expected 416 then /next; "
    "actual empty reply, conn closed (decoded over-cap filter release)"))
def test_unsatisfiable_range_decoded_overcap_416(stack, raw_backend):
    """gzip body whose decoded size trips res_body_max (oversize pass):
    an unsatisfiable Range must still get the 416."""
    body = gzip.compress(b"Z" * 20000)
    be = raw_backend({"/g": http_resp(
        200, {"Content-Type": "text/plain", "Content-Encoding": "gzip"},
        body)})
    blocks = (xloc("= /g", f"proxy_force_ranges on; "
                           f"proxy_pass http://{be.addr};",
                   extra="xngin_res_oversize pass;")
              .replace("xngin_res_body_max 64k;", "xngin_res_body_max 4k;")
              + NEXT)
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/g", hdrs="Host: example.test\r\nRange: bytes=999999-\r\n"))
    resps, _ = split_responses(wire)
    assert [r[0] for r in resps] == [416, 200], wire[:300]


# ---- verdict status override / deny headers ----

@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "#11-2: expected header-only 204/304 then /next; "
    "actual the held upstream body follows the header-only response"))
@pytest.mark.parametrize("status", [204, 304])
def test_allow_status_header_only_drops_held_body(stack, raw_backend,
                                                  status):
    """Agent allow with a 204/304 status on a held response: the held
    body must not follow the header-only response on keep-alive."""
    be = _inject_be(raw_backend)
    blocks = xloc("= /f", f"proxy_pass http://{be.addr};") + NEXT
    r = rules(res_default={"action": "allow", "status": status})
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe("/f"))
    resps, _ = split_responses(wire, head_only_first=True)
    assert b"X-Injected" not in wire and b"PWNED" not in wire, wire[:300]
    assert [r[0] for r in resps] == [status, 200], wire[:300]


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
