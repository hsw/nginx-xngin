"""The async tap (`xngin_response async`) of a buffered proxied body, at
the upstream input.

nginx hands a buffered proxied body to the body filters as file bufs
when it writes the body to a file first: a cacheable MISS goes to the
cache temp file, and an uncached body spills to proxy_temp_path while
the client reads slower than the upstream sends.  The tap copies such a
body where it arrives from the upstream, before nginx writes it
anywhere: the agent gets it up to the cap at upstream pace, whatever the
client does, and the module reads no file.

- a cacheable MISS (Content-Length and chunked upstream bodies) is
  tapped up to the cap and ends LAST, or LAST|TRUNCATED at the cap
- an uncached body that spills for a stalled client: the agent has the
  whole cap before the client has read a byte
- a Range answered by nginx (a cacheable MISS, proxy_force_ranges): the
  tap carries the upstream body from byte 0 and ends when the upstream
  body ends, not at the end of the client's window
- the client goes away during a cacheable fetch: nginx completes the
  fetch for the cache, and the tap ends LAST once it has
- image_filter rejects a cacheable body mid-response (a filter-finalized
  415): the original stream ends LAST with the filter's input once the
  fetch completes
- guards: the client gets the same bytes as through `xngin_response off`,
  and a tapped response reads no more file bytes than an untapped one

Clients are plain HTTP/1.1 with sendfile on, where nginx sends a file
body as file bufs.  A location with `xngin_response off` and the same
settings is the twin each client answer is compared with.  The cached
locations share the zone and the key ($arg_k) with an observer location
without xngin, which tells whether a response was stored.
"""

import socket
import threading
import time

import pytest

import stacklib
from resp_tap_util import (READ_SLACK, Backend, body_of, debug_reads,
                           group_stat, nginx_built_with, sha, wait_stats,
                           worker_rchar)

CAP = 1 << 20
SMALL = 256 * 1024          # under the cap: the tap ends LAST
BIG = 3 * CAP + 12345       # over it: LAST|TRUNCATED at the cap

TAP = ("xngin_group waf; xngin_response async; xngin_res_body_max 1m; "
       "xngin_timeout 8s; xngin_tap_timeout 30s; ")
OFF = "xngin_group waf; xngin_response off; "
CACHE = ("proxy_cache ic; proxy_cache_key $arg_k; "
         "add_header X-Cache $upstream_cache_status always; ")
# small buffers: an uncached body spills to proxy_temp_path as soon as
# the client stops reading
SPILL = ("proxy_buffers 4 4k; proxy_buffer_size 4k; "
         "proxy_temp_file_write_size 8k; ")
IMG = "image_filter test; "

CC = {"Content-Type": "text/html", "Cache-Control": "max-age=600"}
RANGES = dict(CC, **{"Accept-Ranges": "bytes"})
NOCC = {"Content-Type": "text/html"}
JPEG = {"Content-Type": "image/jpeg", "Cache-Control": "max-age=600"}

# what the base (a tap in the body filter, ending at the first file buf)
# gets wrong; strict: a pass means the input tap is in
XF = pytest.mark.xfail(strict=True, raises=AssertionError,
                       reason="the tap reads the body filter, not the "
                              "upstream input")

# the response headers a client answer is compared on
CMP_HEADERS = ("content-type", "content-length", "content-range",
               "transfer-encoding", "accept-ranges", "cache-control",
               "x-cache", "etag", "last-modified")


def _has_image_filter():
    return nginx_built_with("--with-http_image_filter_module")


@pytest.fixture
def itap(stack, tmp_path):
    """make(routes, srv_more, main_more) -> (backend, stack); every
    location proxies to the backend, sendfile on:
      /t/  async tap, cached (zone ic, key $arg_k)
      /to/ async tap, cached, sendfile off
      /f/  xngin_response off, cached
      /o/  observer without xngin, cached
      /u/  async tap, uncached, small proxy buffers (spills)
      /uf/ xngin_response off, uncached, small proxy buffers
      /r/  async tap, uncached, proxy_force_ranges on
      /rf/ xngin_response off, uncached, proxy_force_ranges on
      /i/  async tap, cached, image_filter test   (image_filter builds)
      /if/ xngin_response off, cached, image_filter test
    s.slow_port: a second listener with sndbuf=32k, so a client that
    does not read stalls nginx's writes early"""
    made = []

    def make(routes, srv_more="", main_more=""):
        be = Backend(routes)
        made.append(be)
        pp = f"proxy_pass http://127.0.0.1:{be.port};"
        locs = (f"location /t/ {{ {TAP}{CACHE} {pp} }}\n"
                f"        location /to/ {{ {TAP}{CACHE} sendfile off; "
                f"{pp} }}\n"
                f"        location /f/ {{ {OFF}{CACHE} {pp} }}\n"
                f"        location /o/ {{ {CACHE} {pp} }}\n"
                f"        location /u/ {{ {TAP}{SPILL} {pp} }}\n"
                f"        location /uf/ {{ {OFF}{SPILL} {pp} }}\n"
                f"        location /r/ {{ {TAP} proxy_force_ranges on; "
                f"{pp} }}\n"
                f"        location /rf/ {{ {OFF} proxy_force_ranges on; "
                f"{pp} }}\n"
                "        location = /status { xngin_status; }\n")
        if _has_image_filter():
            locs += (f"        location /i/ {{ {TAP}{CACHE}{IMG} {pp} }}\n"
                     f"        location /if/ {{ {OFF}{CACHE}{IMG} "
                     f"{pp} }}\n")
        slow = stacklib.free_port()
        main = (f"proxy_cache_path {tmp_path}/cache levels=1 "
                "keys_zone=ic:4m max_size=1g use_temp_path=off;\n"
                f"    proxy_temp_path {tmp_path}/ptemp;\n    {main_more}")
        s = stack(agents_rules=[{"default": {"action": "allow"}}],
                  srv_extra=(f"sendfile on; listen {slow} sndbuf=32k; "
                             + srv_more),
                  main_extra=main, group_extra="send_queue 16m;",
                  loc_blocks=locs).start()
        s.slow_port = slow
        return be, s

    yield make
    for be in made:
        be.close()


def _reply(body, headers=CC, **kw):
    """the backend's reply, sent in 64 KiB writes"""
    return {"headers": headers, "body": body, "chunk": 65536, **kw}


def _routes(key, spec, *locs):
    """the same reply for key under each location"""
    return {f"{loc}{key}": spec for loc in locs}


# ---- client -------------------------------------------------------------

def _connect(port, rcvbuf=None, timeout=10):
    c = socket.socket()
    if rcvbuf:
        # before connect, so the advertised window stays small
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    c.settimeout(timeout)
    c.connect(("127.0.0.1", port))
    return c


def _send(c, path, headers=None):
    h = {"Host": "localhost", "Connection": "close"}
    h.update(headers or {})
    c.sendall((f"GET {path} HTTP/1.1\r\n"
               + "".join(f"{k}: {v}\r\n" for k, v in h.items())
               + "\r\n").encode())


class _Reader:
    """reads one HTTP/1.1 response off a socket in steps"""

    def __init__(self, c):
        self.c = c
        self.buf = b""

    def _more(self):
        d = self.c.recv(1 << 18)
        if not d:
            raise EOFError
        self.buf += d

    def head(self):
        while b"\r\n\r\n" not in self.buf:
            self._more()
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        hdrs = {}
        for ln in lines[1:]:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        return int(lines[0].split()[1]), hdrs

    def body(self, hdrs):
        """the message body: Content-Length, chunked or to the close"""
        if "content-length" in hdrs:
            n = int(hdrs["content-length"])
            while len(self.buf) < n:
                self._more()
            out, self.buf = self.buf[:n], self.buf[n:]
            return out
        if hdrs.get("transfer-encoding") == "chunked":
            out = b""
            while True:
                while b"\r\n" not in self.buf:
                    self._more()
                ln, _, self.buf = self.buf.partition(b"\r\n")
                n = int(ln.split(b";")[0], 16)
                while len(self.buf) < n + 2:
                    self._more()
                out += self.buf[:n]
                self.buf = self.buf[n + 2:]
                if n == 0:
                    return out
        return self.rest()

    def rest(self):
        """what comes until nginx closes the connection"""
        try:
            while True:
                self._more()
        except EOFError:
            pass
        out, self.buf = self.buf, b""
        return out


def _get(port, path, headers=None):
    """one request on a fresh connection, read until nginx closes it:
    (status, headers, body, bytes after the message)"""
    c = _connect(port)
    try:
        _send(c, path, headers)
        rd = _Reader(c)
        st, hd = rd.head()
        return st, hd, rd.body(hd), rd.rest()
    finally:
        c.close()


def _stalled_get(port, path, wait):
    """a GET whose client reads nothing until wait() returns, then
    drains: (wait()'s result, status, headers, body, tail)"""
    c = _connect(port, rcvbuf=4096, timeout=20)
    try:
        _send(c, path)
        res = wait()
        rd = _Reader(c)
        st, hd = rd.head()
        return res, st, hd, rd.body(hd), rd.rest()
    finally:
        c.close()


def _cmp(hd):
    return {k: hd.get(k) for k in CMP_HEADERS}


# ---- agent side ---------------------------------------------------------

def _streams(s, uri):
    st = s.agents[0].stats()
    assert st, "stub stats unreadable"
    return [r for r in st["res_streams"] if uri in (r.get("uri") or "")]


def _ended(s, uri, n=1, timeout=10.0):
    """uri's streams once n of them have ended (LAST or ABORT)"""
    wait_stats(s.agents[0], lambda x: sum(
        uri in (r.get("uri") or "") and (r["last"] or r["aborted"])
        for r in x["res_streams"]) >= n, timeout)
    return _streams(s, uri)


def _wait_notify(s, uri):
    wait_stats(s.agents[0], lambda x: any(
        uri in (r.get("uri") or "") for r in x["res_streams"]))
    assert _streams(s, uri), f"no NOTIFY for {uri}"


def _brief(rs):
    """streams in one line for an assertion message (pytest shortens a
    long dict)"""
    return "; ".join(f"{r.get('uri')} {r.get('status')} len={r['len']}"
                     + "".join(f" {k}" for k in ("last", "trunc", "aborted")
                               if r[k])
                     for r in rs)


def _check_tap(rs, body, cap=CAP):
    """one stream that carries body up to the cap and ended LAST (with
    TRUNCATED only when the body is over the cap)"""
    assert len(rs) == 1, _brief(rs)
    r = rs[0]
    n = min(cap, len(body))
    assert r["last"] and not r["aborted"], _brief(rs)
    assert r["len"] == n, (n, _brief(rs))
    assert r["trunc"] == (len(body) > cap), _brief(rs)
    assert r["sha"] == sha(body[:n]), _brief(rs)


def _observed(s, key, body):
    """X-Cache of the observer for key: HIT when the entry was stored"""
    st, hd, got, _ = _get(s.listen_port, f"/o/{key}?k={key}")
    assert st == 200 and got == body, (st, hd)
    return hd.get("x-cache")


def _no_alerts(s):
    log = s.error_log()
    assert "[alert]" not in log and "[emerg]" not in log, log[-2000:]


# ---- cacheable MISS -----------------------------------------------------

@pytest.mark.parametrize("size", [SMALL, BIG], ids=["256k", "3m"])
@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("loc", [pytest.param("/t/", marks=XF,
                                              id="sendfile"),
                                 pytest.param("/to/", id="sendfile_off")])
def test_miss_tapped_from_upstream(itap, loc, mode, size):
    """a cacheable MISS: the agent has the upstream body up to the cap
    (hash), the tap ends LAST (LAST|TRUNCATED only at the cap), the
    client gets the whole body and the response is stored.  A chunked
    upstream body is decoded by a pipe filter the proxy module installs
    only once the body starts.  sendfile off: nginx reads the cache
    temp file into memory for the client, which the body filter could
    copy as well"""
    body = body_of(size)
    be, s = itap(_routes("m", _reply(body, mode=mode), loc, "/o/"))
    st, hd, got, tail = _get(s.listen_port, f"{loc}m?k=m")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    _check_tap(_ended(s, f"{loc}m"), body)
    assert group_stat(s)["tap_trunc"] == int(size > CAP)
    assert _observed(s, "m", body) == "HIT"
    _no_alerts(s)


# ---- spill for a stalled client -----------------------------------------

@XF
@pytest.mark.parametrize("mode", ["cl", "chunked"])
def test_spill_stalled_client_full_cap(itap, mode):
    """an uncached body larger than the cap, the client reads nothing:
    nginx spills the body to proxy_temp_path, and the agent has the
    whole cap (LAST|TRUNCATED) before the client has read a byte, long
    before xngin_tap_timeout.  The client then gets the whole body"""
    body = body_of(BIG)
    be, s = itap({"/u/p": _reply(body, headers=NOCC, mode=mode)})
    t0 = time.time()

    def wait():
        wait_stats(s.agents[0], lambda x: any(
            "/u/p" in (r.get("uri") or "")
            and (r["len"] >= CAP or r["last"] or r["aborted"])
            for r in x["res_streams"]), 10)
        return _streams(s, "/u/p"), time.time() - t0

    (rs, took), st, hd, got, tail = _stalled_get(s.slow_port, "/u/p", wait)
    assert len(rs) == 1, _brief(rs)
    r = rs[0]
    assert r["len"] == CAP and r["sha"] == sha(body[:CAP]), (_brief(rs),
                                                             took)
    assert r["last"] and r["trunc"] and not r["aborted"], _brief(rs)
    assert took < 10, took
    assert st == 200 and got == body and tail == b""
    assert group_stat(s)["tap_trunc"] == 1
    _no_alerts(s)


# ---- Range answered by nginx --------------------------------------------

@XF
@pytest.mark.parametrize("kind", ["cache", "force_ranges"])
def test_range_window_tapped_to_upstream_end(itap, kind):
    """bytes=0-9 on a 256 KiB body, answered by nginx (a cacheable MISS,
    or an uncached response under proxy_force_ranges): the client gets
    its 10-byte 206 while the upstream is held after 4 KiB; the tap is
    still open then, and once the upstream body ends it has the body
    from byte 0 and ends LAST.  The client keeps its connection: nginx
    ends an uncached fetch when the client goes.  The cacheable response
    is stored whole"""
    body = body_of(SMALL)
    gate = threading.Event()
    loc = "/t/" if kind == "cache" else "/r/"
    hdrs = RANGES if kind == "cache" else NOCC
    be, s = itap(_routes("w", _reply(body, headers=hdrs,
                                     gate=(4096, gate)), loc, "/o/"))
    c = _connect(s.listen_port)
    try:
        _send(c, f"{loc}w?k=w", {"Range": "bytes=0-9"})
        rd = _Reader(c)
        st, hd = rd.head()
        got = rd.body(hd)
        assert st == 206, (st, hd)
        assert hd.get("content-range") == f"bytes 0-9/{len(body)}", hd
        assert got == body[:10]

        # the tap would have ended by now if the window ended it
        _wait_notify(s, f"{loc}w")
        wait_stats(s.agents[0], lambda x: any(
            f"{loc}w" in (r.get("uri") or "") and (r["last"]
                                                   or r["aborted"])
            for r in x["res_streams"]), 1.0)
        rs = _streams(s, f"{loc}w")
        assert len(rs) == 1, _brief(rs)
        assert not rs[0]["last"] and not rs[0]["aborted"], _brief(rs)

        gate.set()
        assert rd.rest() == b""
    finally:
        gate.set()
        c.close()

    _check_tap(_ended(s, f"{loc}w"), body)
    if kind == "cache":
        assert _observed(s, "w", body) == "HIT"
    assert group_stat(s)["tap_trunc"] == 0
    _no_alerts(s)


# ---- client gone during a cacheable fetch -------------------------------

@XF
@pytest.mark.parametrize("loc", ["/t/", "/to/"], ids=["sendfile",
                                                      "sendfile_off"])
def test_client_abort_cacheable_fetch(itap, loc):
    """the client resets its connection after the response head of a
    cacheable MISS (the upstream held after 4 KiB): nginx completes the
    fetch for the cache, and the tap carries the whole body and ends
    LAST once it has; nothing crashes and the counters add up"""
    body = body_of(512 * 1024)
    gate = threading.Event()
    be, s = itap(_routes("a", _reply(body, gate=(4096, gate)), loc, "/o/"))
    c = _connect(s.listen_port)
    try:
        _send(c, f"{loc}a?k=a")
        st, hd = _Reader(c).head()
        assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
        _wait_notify(s, f"{loc}a")
        # RST, not FIN: the next write to the client fails
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                     b"\x01\x00\x00\x00\x00\x00\x00\x00")
    finally:
        c.close()
        gate.set()

    _check_tap(_ended(s, f"{loc}a"), body)
    assert _observed(s, "a", body) == "HIT"
    g = group_stat(s)
    assert (g["tap_sent"], g["tap_trunc"], g["tap_dropped"]) == (1, 0, 0), g
    _no_alerts(s)


# ---- filter-finalized response ------------------------------------------

@XF
def test_image_filter_finalized_original_stream_last(itap):
    """image_filter test on a cacheable non-image body sent as
    image/jpeg (the upstream held after 4 KiB): image_filter answers 415
    from its body filter, which resets every other module's request
    context; nginx completes the fetch for the cache.  The client gets
    the same 415 as through xngin_response off, and the original stream
    (status 200) ends LAST with the filter's input, the whole body, once
    the fetch completes.  Run under ASan for the context reset"""
    if not _has_image_filter():
        pytest.skip("nginx built without image_filter")
    body = body_of(SMALL)
    gate = threading.Event()
    be, s = itap({"/i/g": _reply(body, headers=JPEG, gate=(4096, gate)),
                  "/if/g": _reply(body, headers=JPEG), "/o/g": _reply(body)})
    want = _get(s.listen_port, "/if/g?k=gf")
    assert want[0] == 415, want[:2]

    c = _connect(s.listen_port)
    try:
        _send(c, "/i/g?k=g")
        rd = _Reader(c)
        st, hd = rd.head()
        got = rd.body(hd)
        gate.set()
        tail = rd.rest()
    finally:
        gate.set()
        c.close()
    assert (st, _cmp(hd), got, tail) == (want[0], _cmp(want[1]), want[2],
                                         want[3])

    rs = [r for r in _ended(s, "/i/g") if r["status"] == 200]
    _check_tap(rs, body)
    assert _observed(s, "g", body) == "HIT"
    _no_alerts(s)


# ---- guards (hold on the base too) --------------------------------------

SCEN = {
    # (tapped, twin, body size, reply headers, mode, Range, stalled)
    "miss_cl": ("/t/", "/f/", SMALL, CC, "cl", None, False),
    "miss_chunked": ("/t/", "/f/", BIG, CC, "chunked", None, False),
    "spill": ("/u/", "/uf/", BIG, NOCC, "cl", None, True),
    "range_cache": ("/t/", "/f/", SMALL, RANGES, "cl", "bytes=0-9", False),
    "range_force": ("/r/", "/rf/", SMALL, NOCC, "cl", "bytes=100-199",
                    False),
}


@pytest.mark.parametrize("scen", list(SCEN))
def test_client_identical_to_untapped(itap, scen):
    """the client's answer (status, the entity headers, body, nothing
    after it) through the tap equals the one through the same location
    with xngin_response off"""
    tapped, twin, size, hdrs, mode, rng, stalled = SCEN[scen]
    body = body_of(size)
    be, s = itap(_routes("c", _reply(body, headers=hdrs, mode=mode),
                         tapped, twin))

    def fetch(loc, key):
        path = f"{loc}c?k={key}"
        if stalled:
            _, st, hd, got, tail = _stalled_get(
                s.slow_port, path, lambda: time.sleep(0.5))
            return st, _cmp(hd), got, tail
        st, hd, got, tail = _get(s.listen_port, path,
                                 {"Range": rng} if rng else None)
        return st, _cmp(hd), got, tail

    want = fetch(twin, "x")
    assert want[0] in (200, 206) and want[3] == b"", want[:2]
    assert fetch(tapped, "y") == want
    _no_alerts(s)


@pytest.mark.parametrize("phase", ["miss", "spill"])
def test_tap_reads_no_file(itap, tmp_path, phase):
    """a tapped response reads no more file bytes than the same request
    through the twin with xngin_response off.  miss: a cacheable 3 MiB
    MISS, /proc rchar less the bytes sent (sendfile adds to rchar).
    spill: an uncached body for a stalled client, the reads into memory
    in the debug log (rchar would count the sendfile bytes, and so how
    much spilled)"""
    if phase == "spill" and not nginx_built_with("--with-debug"):
        pytest.skip("nginx built without debug log")
    body = body_of(BIG)
    dbg = tmp_path / "debug.log"
    sent = tmp_path / "sent.log"
    main = "log_format xsent '$arg_m $body_bytes_sent';\n"
    if phase == "spill":
        main += f"error_log {dbg} debug;\n"
    tapped, twin = ("/t/", "/f/") if phase == "miss" else ("/u/", "/uf/")
    rt = _reply(body) if phase == "miss" else _reply(body, headers=NOCC)
    be, s = itap(_routes("n", rt, tapped, twin),
                 srv_more=f"access_log {sent} xsent; ", main_more=main)

    def sent_bytes(tag):
        end = time.time() + 5
        while True:
            got = [ln.split()[1] for ln in (sent.read_text().splitlines()
                                            if sent.exists() else [])
                   if ln.split()[0] == tag]
            if got or time.time() > end:
                break
            time.sleep(0.05)
        assert len(got) == 1, (tag, got)
        return int(got[0])

    def reads(loc, tag):
        path = f"{loc}n?k={tag}&m={tag}"
        if phase == "spill":
            r0 = dbg.stat().st_size
            _, st, _, got, _ = _stalled_get(s.slow_port, path,
                                            lambda: time.sleep(0.5))
            assert st == 200 and got == body
            return debug_reads(dbg, r0)
        r0 = worker_rchar(s)
        st, hd, got, _ = _get(s.listen_port, path)
        assert st == 200 and hd.get("x-cache") == "MISS" and got == body
        return worker_rchar(s) - r0 - sent_bytes(tag)

    base = reads(twin, "base")
    tap = reads(tapped, "tapped")
    assert tap - base <= READ_SLACK, (tap, base)
    _no_alerts(s)
