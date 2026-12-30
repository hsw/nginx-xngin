"""Helpers for the test_resp_path_* response-path tests.

RawBackend: a threaded TCP backend in the test process. Each route maps a
path prefix to a handler that writes raw bytes to the socket, so tests
can send exact upstream responses (injected bodies, slow streams,
premature closes, SCGI/memcached replies). The connection closes when
the handler returns.

raw_exchange / split_responses: client side for wire-level checks
(pipelined requests over one socket, framing parsed by hand).
"""

import json
import os
import socket
import struct
import threading
import time

import stacklib
from resp_tap_util import wait_stat  # noqa: F401 (the tests' import)


class Req:
    def __init__(self, method, path, headers, body, raw, lines=None):
        self.method = method
        self.path = path
        self.headers = headers      # lower-case name -> value
        self.body = body
        self.raw = raw
        # (lower-case name, value) of each header line, in wire order
        self.lines = lines if lines is not None else []


def _read_http_request(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, path = lines[0].split(" ")[:2]
    headers = {}
    hlines = []
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hlines.append((k.strip().lower(), v.strip()))
        headers[hlines[-1][0]] = hlines[-1][1]
    n = int(headers.get("content-length", "0") or 0)
    while len(rest) < n:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return Req(method, path, headers, rest[:n], data, hlines)


def http_resp(status=200, headers=None, body=b"", reason="OK",
              length=True):
    """Raw HTTP/1.1 response bytes (Connection: close)."""
    if isinstance(body, str):
        body = body.encode()
    h = [f"HTTP/1.1 {status} {reason}"]
    for k, v in (headers or {}).items():
        if isinstance(v, (list, tuple)):
            h += [f"{k}: {x}" for x in v]
        else:
            h.append(f"{k}: {v}")
    if length:
        h.append(f"Content-Length: {len(body)}")
    h.append("Connection: close")
    return ("\r\n".join(h) + "\r\n\r\n").encode() + body


# an interim response an upstream sends before its answer
EARLY_HINTS = (b"HTTP/1.1 103 Early Hints\r\n"
               b"Link: </s.css>; rel=preload\r\n\r\n")


class RawBackend:
    """routes: {prefix: handler(sock, req)} or {prefix: bytes} (sent as
    is). Longest prefix wins. proto="http" parses an HTTP request;
    proto="raw" passes req=None (the handler reads the socket itself,
    e.g. SCGI netstrings or memcached commands)."""

    def __init__(self, routes, proto="http"):
        self.routes = routes
        self.proto = proto
        self.hits = []
        self.lsock = socket.socket()
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(64)
        self.port = self.lsock.getsockname()[1]
        self.addr = f"127.0.0.1:{self.port}"
        self.stopped = False
        t = threading.Thread(target=self._accept, daemon=True)
        t.start()

    def _accept(self):
        while not self.stopped:
            try:
                c, _ = self.lsock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        try:
            if self.proto == "raw":
                h = self.routes.get("*")
                h(c, None)
                return
            req = _read_http_request(c)
            if req is None:
                return
            self.hits.append((req.method, req.path, req.headers))
            best = None
            for p in self.routes:
                if req.path.startswith(p) and (best is None
                                               or len(p) > len(best)):
                    best = p
            if best is None:
                c.sendall(http_resp(404, body=b"no route\n",
                                    reason="Not Found"))
                return
            h = self.routes[best]
            if isinstance(h, bytes):
                c.sendall(h)
            else:
                h(c, req)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def stop(self):
        self.stopped = True
        # close() alone does not wake the accept() thread on Linux
        try:
            self.lsock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.lsock.close()
        except OSError:
            pass


def raw_exchange(port, data, timeout=3.0, shut_wr=False, until=None,
                 shut_delay=0.0):
    """Send *data* on one connection, read until EOF, *timeout* or
    until(buf) is true. shut_wr half-closes after *shut_delay* seconds.
    Returns (bytes, eof, elapsed)."""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    t0 = time.monotonic()
    s.sendall(data)
    if shut_wr:
        if shut_delay:
            time.sleep(shut_delay)
        s.shutdown(socket.SHUT_WR)
    buf = b""
    eof = False
    deadline = t0 + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        s.settimeout(left)
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            break
        except ConnectionResetError:
            eof = True
            break
        if not chunk:
            eof = True
            break
        buf += chunk
        if until and until(buf):
            break
    s.close()
    return buf, eof, time.monotonic() - t0


def parse_head(buf):
    """(status, headers{lower: [values]}, rest) of the first response."""
    head, sep, rest = buf.partition(b"\r\n\r\n")
    if not sep:
        return None, {}, buf
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        status = None
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    return status, hdrs, rest


def split_responses(buf, head_only_first=False):
    """Frame pipelined HTTP/1.1 responses by their own headers.
    Returns a list of (status, headers, body) and the unparsed tail.
    head_only_first: the first response answers a HEAD (no body)."""
    out = []
    first = True
    while buf.startswith(b"HTTP/"):
        status, hdrs, rest = parse_head(buf)
        if status is None:
            break
        if head_only_first and first:
            body, buf = b"", rest
        elif "content-length" in hdrs:
            n = int(hdrs["content-length"][-1])
            body, buf = rest[:n], rest[n:]
        elif "chunked" in ",".join(hdrs.get("transfer-encoding", [])):
            body, buf = b"", rest
            while True:
                ln, sep, buf2 = buf.partition(b"\r\n")
                if not sep:
                    break
                try:
                    n = int(ln.split(b";")[0], 16)
                except ValueError:
                    break
                if n == 0:
                    # trailers until an empty line
                    _, _, buf = buf2.partition(b"\r\n") if \
                        buf2.startswith(b"\r\n") else \
                        buf2.partition(b"\r\n\r\n")
                    break
                body += buf2[:n]
                buf = buf2[n + 2:]
        else:
            body, buf = rest, b""
        out.append((status, hdrs, body))
        first = False
    return out, buf


def xloc(path, inner, extra="", group="waf", timeout="2s"):
    """location block with request + response inspection on."""
    return (f"location {path} {{ xngin_enable on; xngin_group {group}; "
            f"xngin_timeout {timeout}; xngin_response on; "
            f"xngin_res_body_max 64k; {extra} {inner} }}\n")


def rules(res_default=None, res_rules=None, default=None, req_rules=None,
          **kw):
    r = {"default": default or {"action": "allow"},
         "rules": req_rules or [],
         "res_default": res_default or {"action": "allow"},
         "res_rules": res_rules or []}
    r.update(kw)
    return r


def res_notifies(st):
    """http-response NOTIFYs in a stub stats snapshot"""
    return st.get("res_notifies", 0)


def req_notifies(st):
    """http-request NOTIFYs in a stub stats snapshot"""
    return st.get("notifies", 0) - res_notifies(st)


def hits(s):
    """the backend's request count, through a plain
    `location = /__hits__ { proxy_pass http://backend; }`"""
    st, _, body = s.request("/__hits__")
    assert st == 200
    return json.loads(body)["hits"]


def dead_sock(tag):
    """a unix socket no agent listens on (a dead group member); *tag*
    (a port, or an `addr:port` whose port is used) keeps the stacks of
    one process apart"""
    tag = str(tag).rsplit(":", 1)[-1]
    return f"unix:/tmp/xngin-dead-{os.getpid()}-{tag}.sock"


try:
    import pytest

    @pytest.fixture
    def raw_backend():
        made = []

        def make(routes, proto="http"):
            b = RawBackend(routes, proto)
            made.append(b)
            return b

        yield make
        for b in made:
            b.stop()
except ImportError:      # pragma: no cover
    pass


def slow_handler(head, pieces, gap, first_delay=0.0, close_early=False):
    """Handler that writes raw *head* bytes, then each of *pieces*
    *gap* seconds apart. Stops quietly once the peer is gone."""
    def h(c, _req):
        c.sendall(head)
        if first_delay:
            time.sleep(first_delay)
        for i, p in enumerate(pieces):
            if i:
                time.sleep(gap)
            c.sendall(p)
    return h


def chunk(b):
    return b"%x\r\n%s\r\n" % (len(b), b)


LIVE_TOTAL = 400000
LIVE_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream"
             b"\r\nContent-Length: %d\r\n\r\n" % LIVE_TOTAL)


def live_held(raw_backend, path, wait=10, routes=None):
    """a backend that sends LIVE_HEAD and 50 kB of the body for *path*,
    then holds the rest back for *wait* s unless nginx closes the
    connection first (.up_closed is set then); *routes* go on the same
    backend"""
    closed = threading.Event()

    def h(c, _req):
        try:
            c.sendall(LIVE_HEAD + b"z" * 50000)
            c.settimeout(wait)
            if c.recv(1) == b"":
                closed.set()
                return
        except socket.timeout:
            pass
        except OSError:
            closed.set()
            return
        c.sendall(b"z" * (LIVE_TOTAL - 50000))

    be = raw_backend({path: h, **(routes or {})})
    be.up_closed = closed
    return be


def reset_after(port, path, ready):
    """send GET *path*, wait until ready() is true (at most 5 s), then
    reset the connection (SO_LINGER 0 close: RST, not FIN)"""
    c = socket.create_connection(("127.0.0.1", port), timeout=3)
    c.sendall(b"GET %s HTTP/1.1\r\nHost: a\r\n\r\n" % path.encode())
    ok = wait_until(ready)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
    c.close()
    assert ok, "the request never reached the sync point"


def wait_until(pred, timeout=5):
    """until pred() is true, at most *timeout* s; whether it is"""
    return bool(stacklib.poll(pred, bool, timeout, interval=0.01))


def wait_path(path, timeout=5):
    """until *path* exists, at most *timeout* s; whether it does"""
    return wait_until(lambda: os.path.exists(path), timeout)


# ---- the fail-close 503 ----

FC_503_END = b"503 Service Unavailable\n"


def assert_503_framed(resp):
    """the 503 is delimited by its own Content-Length, never by a
    chunked encoding or the connection's close"""
    _, hdrs, body = resp
    assert hdrs.get("content-length") == [str(len(FC_503_END))], hdrs
    assert "transfer-encoding" not in hdrs, hdrs
    assert body == FC_503_END, body


def logged_503(s, cause, next_served=False):
    """the access log's fail-close 503 lines for `cause`, once the
    connection's last request is logged (fails after 5 s without it):
    the pipelined /next's own line in next.log when it was served, else
    the 503 itself. The client can see the end of the connection before
    the log phase, e.g. in a lingering close after a pipelined request.
    nginx logs a request before it starts the next one on the
    connection, so by then every 503 of it is in"""
    err = cause.split("-")[0]

    def is_503(ln):
        return ln.startswith("503 ") and f"err={err}" in ln
    if next_served:
        nxt = s.wait_log(lambda log: '"GET /next ' in log, name="next.log")
        assert '"GET /next ' in nxt, f"/next not logged within 5 s: {nxt}"
        log = s.access_log()
    else:
        log = s.wait_log(lambda log: any(
            is_503(ln) for ln in log.splitlines()))
    lines = [ln for ln in log.splitlines() if is_503(ln)]
    assert lines, f"no 503 err={err} line within 5 s: {log}"
    return lines


def assert_fail_close_503(s, buf, err):
    """the whole exchange is the fail-close 503, framed by its own
    Content-Length: neither original nor partial replacement bytes, and
    the access log carries err=<err>"""
    assert b"ORIGINAL-UPSTREAM-BODY" not in buf, buf[:300]
    assert b"REDACTED-PART-" not in buf, buf[:300]
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [503], buf[:300]
    assert_503_framed(resps[0])
    assert tail == b"", buf[-300:]
    assert len(logged_503(s, err)) == 1, s.access_log()


# Agent for streamed replacements: answers every http-response stream
# with allow + body-stream, then sends the replacement in N BODY frames
# GAP ms apart. MODE=last decides at BODY LAST, MODE=early at NOTIFY.
# DIE: the process exits where the LAST frame was due.
# VERDICT2: a second VERDICT sent right after the first.
# SYNC: a PING follows the verdict, and the PONG (nginx answers frames
# of one conn in order) creates this file: nginx has taken the verdict.
# GATE: until this file exists (at most 10 s) a BODY frame goes out
# every 100 ms, which keeps re-arming xngin_timeout; the N frames
# follow, so a stall (GAP over xngin_timeout) starts only then.
# Request streams go to the stock stub logic (rules file).
REPL_AGENT = r'''
import asyncio, os, sys
sys.path.insert(0, HARNESS)
import stub_agent as sa, xnap

MODE, N, GAP = sys.argv.pop(1), int(sys.argv.pop(1)), int(sys.argv.pop(1)) / 1000
_run = sa.Conn.run


async def run(self, reader, writer):
    self.w = writer
    return await _run(self, reader, writer)


async def repl(self, sid):
    self.w.write(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                 sa.build_verdict(VERDICT)))
    if VERDICT2:
        self.w.write(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                     sa.build_verdict(VERDICT2)))
    if SYNC:
        self.w.write(xnap.enc_frame(xnap.FT_PING, 0, 0, 0, b"sync"))
    await self.w.drain()
    fid = 0
    if GATE:
        for _ in range(100):
            if os.path.exists(GATE):
                break
            await asyncio.sleep(0.1)
            fid += 1
            self.w.write(xnap.enc_frame(xnap.FT_BODY, 0, sid, fid,
                                        b"REDACTED-PART-k\n"))
            await self.w.drain()
    for i in range(N):
        await asyncio.sleep(GAP)
        if DIE and i == N - 1:
            os._exit(0)
        fl = xnap.FL_BODY_LAST if i == N - 1 else 0
        fid += 1
        self.w.write(xnap.enc_frame(xnap.FT_BODY, fl, sid, fid,
                                    f"REDACTED-PART-{i}\n".encode()))
        await self.w.drain()


async def decide_res(self, sid, st):
    asyncio.get_running_loop().create_task(repl(self, sid))
    return None

_handle = sa.Conn.handle


async def handle(self, fr):
    if SYNC and fr.type == xnap.FT_PONG and fr.payload == b"sync":
        open(SYNC, "w").close()
        return None
    if MODE == "early" and fr.type == xnap.FT_NOTIFY:
        msg, kvs = fr.notify_msg()
        if msg == "http-response":
            self.streams[fr.sid] = {"msg": msg, "kvs": kvs, "headers": {},
                                    "bodies": [], "async": False}
            asyncio.get_running_loop().create_task(repl(self, fr.sid))
            return None
    if MODE == "early" and fr.type == xnap.FT_BODY \
            and fr.sid in self.streams \
            and self.streams[fr.sid]["msg"] == "http-response":
        return None
    return await _handle(self, fr)

sa.Conn.run = run
sa.Conn.decide_res = decide_res
sa.Conn.handle = handle
asyncio.run(sa.main())
'''


def repl_agent_cmd(tmp_path, mode, n, gap_ms, res_hdr_set=None, die=False,
                   sync=None, verdict=None, verdict2=None, stats=None,
                   gate=None):
    """go_agent= argv for Stack: the streamed-replacement agent.
    res_hdr_set: response headers its verdict sets for the replacement;
    die: the agent exits instead of sending the replacement's last frame;
    sync: a path the agent creates once nginx has taken its verdict;
    verdict: sent instead of allow + body-stream (n 0: no BODY frames);
    verdict2: a second VERDICT on the same stream right after it;
    stats: a path for the stub's stats file (repl_agent_aborts);
    gate: a path whose creation ends the frames that keep the
    replacement alive before the n frames"""
    import os
    import sys
    harness = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "harness")
    script = os.path.join(str(tmp_path), "repl_agent.py")
    with open(script, "w") as f:
        verdict = dict(verdict or {"action": "allow", "body_stream": 1})
        if res_hdr_set:
            verdict["res_hdr_set"] = res_hdr_set
        f.write(f"HARNESS = {harness!r}\nVERDICT = {verdict!r}\n"
                f"DIE = {bool(die)!r}\nSYNC = {sync and str(sync)!r}\n"
                f"VERDICT2 = {verdict2!r}\n"
                f"GATE = {gate and str(gate)!r}\n"
                + REPL_AGENT)
    return [sys.executable, script, mode, str(n), str(gap_ms),
            "--listen", "{listen}"] + (["--stats", str(stats)]
                                       if stats else [])


def repl_agent_aborts(stats, timeout=3):
    """the ABORT frames the replacement agent got, once there is one
    (its stats flush every 0.5 s), else after *timeout* s"""
    def aborts():
        try:
            with open(stats) as f:
                return json.load(f).get("aborts", 0)
        except (OSError, ValueError):
            return 0
    return stacklib.poll(aborts, bool, timeout)
