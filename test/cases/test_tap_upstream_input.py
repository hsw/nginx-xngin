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
- the upstream resets the connection right after the whole body: nginx
  completes the fetch, and the tap ends LAST (a held response, too, is
  answered as inspected, not as an upstream that died mid-hold); a body
  short of its declared length never ends plain LAST
- image_filter rejects a cacheable body mid-response (a filter-finalized
  415): the original stream ends LAST with the filter's input once the
  fetch completes
- the other pipe-based upstream modules (fastcgi, keep_conn included,
  scgi, uwsgi), an HTTP/2 upstream (proxy_http_version 2) and, in
  Angie, an HTTP/3 one (proxy_http_version 3) are tapped at the
  upstream input the same way
- the tap ends LAST when the upstream body ends (Content-Length
  reached, the last chunk, the upstream's close of a body without
  either), also for a client that reads nothing behind TLS or with
  sendfile off
- the copy moves to the upstream input only while the response keeps
  the upstream's Content-Length and Content-Encoding
  (proxy_hide_header Content-Encoding keeps it in the body filter)
- guards: the client gets the same bytes as through `xngin_response off`,
  and a tapped response reads no more file bytes than an untapped one

Clients are plain HTTP/1.1 with sendfile on, where nginx sends a file
body as file bufs.  A location with `xngin_response off` and the same
settings is the twin each client answer is compared with.  The cached
locations share the zone and the key ($arg_k) with an observer location
without xngin, which tells whether a response was stored.
"""

import fcntl
import functools
import gzip
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import termios
import threading
import time

import pytest

import stacklib
from fcgi_backend import STDOUT as FCGI_STDOUT, FcgiResponder, encode_stdout
from fcgi_backend import record as fcgi_record
from resp_path_util import RawBackend
from scgi_backend import CgiResponder
from resp_tap_util import (READ_SLACK, Backend, body_of, brief, check_tap,
                           debug_reads, group_stat, nginx_built_with,
                           no_alerts, raw_get, res_streams, sha,
                           wait_notify, wait_stats, worker_rchar)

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

# the response headers a client answer is compared on
CMP_HEADERS = ("content-type", "content-length", "content-range",
               "transfer-encoding", "accept-ranges", "cache-control",
               "x-cache", "etag", "last-modified")


# the itap locations that need the http cache
CACHED_LOCS = ("/t/", "/to/", "/f/", "/o/", "/i/", "/if/")


def _has_image_filter():
    return nginx_built_with("--with-http_image_filter_module")


def _self_signed(d):
    """(cert, key) paths of a self-signed localhost cert in d"""
    crt, key = d / "up.pem", d / "up.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    return crt, key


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

    def make(routes, srv_more="", main_more="", locs_more="", rules=None,
             group_more="", h2=False, h3=False):
        """locs_more: more locations, "@PP@" in it stands for the
        proxy_pass to the backend.  h2: a server without xngin that
        proxies to the backend speaks HTTP/2 (h2c), and "@H2@" in
        locs_more stands for an HTTP/2 proxy_pass to it.  h3: the same
        over HTTP/3 (QUIC, self-signed cert), "@H3@" for the proxy_pass.
        Without the http cache (--without-http-cache) the cached
        locations are left out and a test that uses one skips"""
        if not stacklib.HAVE_CACHE and (
                any(k.startswith(CACHED_LOCS + ("/h/", "/q/"))
                    for k in routes)
                or "_cache" in locs_more):
            pytest.skip("nginx built without the http cache")
        be = Backend(routes)
        made.append(be)
        pp = f"proxy_pass http://127.0.0.1:{be.port};"
        if h2:
            h2port = stacklib.free_port()
            main_more += (f"server {{ listen 127.0.0.1:{h2port}; "
                          f"http2 on; location / {{ {pp} }} }}\n")
            locs_more = locs_more.replace(
                "@H2@", "proxy_http_version 2; "
                f"proxy_pass http://127.0.0.1:{h2port};")
        if h3:
            h3port = stacklib.free_port()
            crt, key = _self_signed(tmp_path)
            main_more += (f"server {{ listen 127.0.0.1:{h3port} quic; "
                          f"ssl_certificate {crt}; "
                          f"ssl_certificate_key {key}; "
                          f"location / {{ {pp} }} }}\n")
            locs_more = locs_more.replace(
                "@H3@", "proxy_http_version 3; "
                f"proxy_pass https://127.0.0.1:{h3port};")
        locs = ""
        if stacklib.HAVE_CACHE:
            locs = (f"location /t/ {{ {TAP}{CACHE} {pp} }}\n"
                    f"        location /to/ {{ {TAP}{CACHE} sendfile off; "
                    f"{pp} }}\n"
                    f"        location /f/ {{ {OFF}{CACHE} {pp} }}\n"
                    f"        location /o/ {{ {CACHE} {pp} }}\n        ")
        locs += (f"location /u/ {{ {TAP}{SPILL} {pp} }}\n"
                 f"        location /uf/ {{ {OFF}{SPILL} {pp} }}\n"
                 f"        location /r/ {{ {TAP} proxy_force_ranges on; "
                 f"{pp} }}\n"
                 f"        location /rf/ {{ {OFF} proxy_force_ranges on; "
                 f"{pp} }}\n"
                 "        location = /status { xngin_status; }\n")
        locs += locs_more.replace("@PP@", pp)
        if _has_image_filter() and stacklib.HAVE_CACHE:
            locs += (f"        location /i/ {{ {TAP}{CACHE}{IMG} {pp} }}\n"
                     f"        location /if/ {{ {OFF}{CACHE}{IMG} "
                     f"{pp} }}\n")
        slow = stacklib.free_port()
        main = (f"proxy_cache_path {tmp_path}/cache levels=1 "
                "keys_zone=ic:4m max_size=1g use_temp_path=off;\n"
                if stacklib.HAVE_CACHE else "")
        main += f"    proxy_temp_path {tmp_path}/ptemp;\n    {main_more}"
        s = stack(agents_rules=[rules or {"default": {"action": "allow"}}],
                  srv_extra=(f"sendfile on; listen {slow} sndbuf=32k; "
                             + srv_more),
                  main_extra=main,
                  group_extra=group_more or "send_queue 16m;",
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


def _head_rest(port, path):
    """(status, headers, everything after the head until nginx closes)"""
    c = _connect(port)
    try:
        _send(c, path)
        rd = _Reader(c)
        st, hd = rd.head()
        return st, hd, rd.rest()
    finally:
        c.close()


def _cut_reply(port, path):
    """(status, headers, body, ended) of a chunked response nginx may cut
    by closing the connection: the body of its whole chunks, ended once
    the last chunk came.  (None, {}, b"", False) when nginx closed
    without a byte"""
    c = _connect(port)
    raw = b""
    try:
        _send(c, path)
        while True:
            d = c.recv(1 << 18)
            if not d:
                break
            raw += d
    finally:
        c.close()
    if not raw:
        return None, {}, b"", False
    rd = _Reader(_Drained())
    rd.buf = raw
    st, hd = rd.head()
    assert hd.get("transfer-encoding") == "chunked", hd
    out = b""
    while b"\r\n" in rd.buf:
        ln, _, rest = rd.buf.partition(b"\r\n")
        n = int(ln.split(b";")[0], 16)
        if n == 0:
            return st, hd, out, True
        if len(rest) < n + 2:
            break
        out += rest[:n]
        rd.buf = rest[n + 2:]
    return st, hd, out, False


class _Drained:
    """a socket with nothing more to read"""

    @staticmethod
    def recv(_n):
        return b""


def _stalled_get(port, path, wait, tls=False):
    """a GET whose client reads nothing until wait() returns, then
    drains: (wait()'s result, status, headers, body, tail).  tls: over
    TLS (self-signed, not verified), the handshake done first"""
    c = _connect(port, rcvbuf=4096, timeout=20)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        c = ctx.wrap_socket(c, server_hostname="localhost")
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

def _ended(s, uri, n=1, timeout=10.0):
    """uri's streams once n of them have ended (LAST or ABORT)"""
    wait_stats(s.agents[0], lambda x: sum(
        uri in (r.get("uri") or "") and (r["last"] or r["aborted"])
        for r in x["res_streams"]) >= n, timeout)
    return res_streams(s.agents[0], uri)


def _check_tap(rs, body, cap=CAP):
    check_tap(rs, body, cap)


def _check_full_body(r, body):
    """the NOTIFY says the BODY frames carry the upstream body from byte
    0 (FULL_BODY) and gives its full length"""
    assert r["full_body"], brief([r])
    assert r["content_length"] == r["body_len"] == len(body), r


def _observed(s, key, body, loc="/o/"):
    """X-Cache of the observer for key: HIT when the entry was stored"""
    st, hd, got, _ = _get(s.listen_port, f"{loc}{key}?k={key}")
    assert st == 200 and got == body, (st, hd)
    return hd.get("x-cache")


# an access log of $xngin_tap per uri (main_more)
TAPLOG = ("log_format taplog '$uri tap=$xngin_tap';\n"
          "    access_log logs/tap.log taplog;\n    ")


def _tap_log(s, uri, timeout=10.0):
    """$xngin_tap logged for uri (TAPLOG), once the request is logged"""
    path = os.path.join(s.root, "logs", "tap.log")
    end = time.monotonic() + timeout
    while True:
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    u, _, val = line.rstrip("\n").partition(" tap=")
                    if u == uri:
                        return val
        if time.monotonic() > end:
            return None
        time.sleep(0.05)


# ---- cacheable MISS -----------------------------------------------------

@pytest.mark.parametrize("size", [SMALL, BIG], ids=["256k", "3m"])
@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("loc", ["/t/", "/to/"],
                         ids=["sendfile", "sendfile_off"])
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
    no_alerts(s)


# ---- spill for a stalled client -----------------------------------------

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
        return res_streams(s.agents[0], "/u/p"), time.time() - t0

    (rs, took), st, hd, got, tail = _stalled_get(s.slow_port, "/u/p", wait)
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["len"] == CAP and r["sha"] == sha(body[:CAP]), (brief(rs),
                                                             took)
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert took < 10, took
    assert st == 200 and got == body and tail == b""
    assert group_stat(s)["tap_trunc"] == 1
    no_alerts(s)


# ---- Range answered by nginx --------------------------------------------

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
    locs = (loc, "/o/") if kind == "cache" else (loc,)
    be, s = itap(_routes("w", _reply(body, headers=hdrs,
                                     gate=(4096, gate)), *locs))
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
        wait_notify(s, f"{loc}w")
        wait_stats(s.agents[0], lambda x: any(
            f"{loc}w" in (r.get("uri") or "") and (r["last"]
                                                   or r["aborted"])
            for r in x["res_streams"]), 1.0)
        rs = res_streams(s.agents[0], f"{loc}w")
        assert len(rs) == 1, brief(rs)
        assert not rs[0]["last"] and not rs[0]["aborted"], brief(rs)

        gate.set()
        assert rd.rest() == b""
    finally:
        gate.set()
        c.close()

    rs = _ended(s, f"{loc}w")
    _check_tap(rs, body)
    _check_full_body(rs[0], body)
    if kind == "cache":
        assert _observed(s, "w", body) == "HIT"
    assert group_stat(s)["tap_trunc"] == 0
    no_alerts(s)


# ---- client gone during a cacheable fetch -------------------------------

@pytest.mark.parametrize("loc", ["/t/", "/to/"], ids=["sendfile",
                                                      "sendfile_off"])
def test_client_abort_cacheable_fetch(itap, loc):
    """the client resets its connection after the response head of a
    cacheable MISS (the upstream held after 4 KiB): nginx completes the
    fetch for the cache, and the tap carries the whole body and ends
    LAST once it has; nothing crashes, the counters add up and
    $xngin_tap logs done"""
    body = body_of(512 * 1024)
    gate = threading.Event()
    be, s = itap(_routes("a", _reply(body, gate=(4096, gate)), loc, "/o/"),
                 main_more=TAPLOG)
    c = _connect(s.listen_port)
    try:
        _send(c, f"{loc}a?k=a")
        st, hd = _Reader(c).head()
        assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
        wait_notify(s, f"{loc}a")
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
    assert _tap_log(s, f"{loc}a") == "done"
    no_alerts(s)


# ---- filter-finalized response ------------------------------------------

def test_image_filter_finalized_original_stream_last(itap, tmp_path):
    """image_filter test on a cacheable non-image body sent as
    image/jpeg (the upstream held after 4 KiB): image_filter answers 415
    from its body filter, which resets every other module's request
    context; nginx completes the fetch for the cache.  The client gets
    the same 415 as through xngin_response off, and the original stream
    (status 200) ends LAST with the filter's input, the whole body, once
    the fetch completes.  The 415 page is tapped by the body filter as a
    stream of its own: the upstream keeps its one hook.  Run under ASan
    for the context reset"""
    if not _has_image_filter():
        pytest.skip("nginx built without image_filter")
    dbg, main = _dbg(tmp_path)
    body = body_of(SMALL)
    gate = threading.Event()
    be, s = itap({"/i/g": _reply(body, headers=JPEG, gate=(4096, gate)),
                  "/if/g": _reply(body, headers=JPEG), "/o/g": _reply(body)},
                 main_more=main)
    want = _get(s.listen_port, "/if/g?k=gf")
    p0 = dbg.stat().st_size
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

    rs = _ended(s, "/i/g", n=2)
    _check_tap([r for r in rs if r["status"] == 200], body)
    _check_tap([r for r in rs if r["status"] == 415], got)
    assert len(rs) == 2, brief(rs)
    assert _hooks(dbg, p0) == (1, 1)
    assert _observed(s, "g", body) == "HIT"
    no_alerts(s)


# ---- guards (hold on the base too) --------------------------------------

def _raw(port, path):
    """the bytes nginx sends for a GET until it closes, Date line out"""
    c = _connect(port)
    try:
        _send(c, path)
        out = _Reader(c).rest()
    finally:
        c.close()
    return re.sub(rb"\r\nDate: [^\r]*", b"", out)


@pytest.mark.parametrize("kind", ["uncached", "error_page"])
def test_image_filter_finalized_other_ends(itap, tmp_path, kind):
    """image_filter answers 415 from its body filter on a non-image body
    sent as image/jpeg (the upstream held after 4 KiB).  uncached: the
    fetch does not go on for a cache: the original stream (status 200)
    ends ABORT with no more than the bytes the upstream sent, and the
    415 page is tapped by the body filter.  error_page: `error_page 415
    = /ep/x` sends the filter-finalized request to another proxied
    location, a second upstream on the same request, which nginx cannot
    send any more (it closes the connection, as through xngin_response
    off); r->filter_finalize stays set, so that upstream gets no hook.
    Either way the client gets the bytes it gets through xngin_response
    off, every stream ends, the first upstream keeps its one hook and
    nothing alerts.  Run under ASan"""
    if not _has_image_filter():
        pytest.skip("nginx built without image_filter")
    dbg, main = _dbg(tmp_path)
    body = body_of(SMALL)
    page = b"<html>error page</html>"
    gate = threading.Event()
    if kind == "uncached":
        loc, twin = "/iu/", "/iuf/"
        locs = (f"location /iu/ {{ {TAP}{IMG} @PP@ }}\n"
                f"        location /iuf/ {{ {OFF}{IMG} @PP@ }}\n")
    else:
        loc, twin = "/ie/", "/ief/"
        locs = (f"location /ie/ {{ {TAP}{CACHE}{IMG} "
                "error_page 415 = /ep/x; @PP@ }\n"
                f"        location /ief/ {{ {OFF}{CACHE}{IMG} "
                "error_page 415 = /epf/x; @PP@ }\n"
                f"        location /ep/ {{ {TAP} @PP@ }}\n"
                f"        location /epf/ {{ {OFF} @PP@ }}\n")
    be, s = itap({f"{loc}g": _reply(body, headers=JPEG, gate=(4096, gate)),
                  f"{twin}g": _reply(body, headers=JPEG),
                  "/ep/x": _reply(page, headers=NOCC),
                  "/epf/x": _reply(page, headers=NOCC)},
                 main_more=main, locs_more=locs)
    want = _raw(s.listen_port, f"{twin}g?k=gf")
    if kind == "uncached":
        assert want.startswith(b"HTTP/1.1 415 "), want[:200]
    p0 = dbg.stat().st_size
    try:
        got = _raw(s.listen_port, f"{loc}g?k=g")
    finally:
        gate.set()
    assert got == want, (got[:300], want[:300])

    rs = _ended(s, "/", n=2 if kind == "uncached" else 1)
    time.sleep(0.5)
    rs = res_streams(s.agents[0], "/")
    assert all(r["last"] or r["aborted"] for r in rs), brief(rs)
    orig = [r for r in rs if r["content_type"] == "image/jpeg"]
    assert len(orig) == 1, brief(rs)
    o = orig[0]
    assert o["status"] == 200 and o["aborted"], brief(rs)
    assert o["len"] <= 4096, brief(rs)
    if o["len"]:
        assert o["sha"] == sha(body[:o["len"]]), brief(rs)
    if kind == "uncached":
        other = [r for r in rs if r is not o]
        _check_tap(other, want.partition(b"\r\n\r\n")[2])
    assert _hooks(dbg, p0) == (1, 1)
    no_alerts(s)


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
    no_alerts(s)


@pytest.mark.parametrize("aio", ["off", "threads_write", "on"])
@pytest.mark.parametrize("phase", ["miss", "spill"])
def test_tap_reads_no_file(itap, tmp_path, phase, aio):
    """a tapped response reads no more file bytes than the same request
    through the twin with xngin_response off, and the agent has the
    body up to the cap.  miss: a cacheable 3 MiB MISS, /proc rchar less
    the bytes sent (sendfile adds to rchar).  spill: an uncached body
    for a stalled client, the reads into memory in the debug log (rchar
    would count the sendfile bytes, and so how much spilled); the debug
    log for aio on too, whose native AIO reads rchar does not see.
    threads_write: aio threads with aio_write on (the cache and temp
    files are written in threads too)"""
    if aio == "threads_write" and not nginx_built_with("--with-threads"):
        pytest.skip("nginx built without threads")
    if aio == "on" and not nginx_built_with("--with-file-aio"):
        pytest.skip("nginx built without file AIO")
    debug = phase == "spill" or aio == "on"
    if debug and not nginx_built_with("--with-debug"):
        pytest.skip("nginx built without debug log")
    body = body_of(BIG)
    dbg = tmp_path / "debug.log"
    sent = tmp_path / "sent.log"
    main = "log_format xsent '$arg_m $body_bytes_sent';\n"
    if debug:
        main += f"error_log {dbg} debug;\n"
    srv = ("aio threads; aio_write on; " if aio == "threads_write"
           else f"aio {aio}; ")
    tapped, twin = ("/t/", "/f/") if phase == "miss" else ("/u/", "/uf/")
    rt = _reply(body) if phase == "miss" else _reply(body, headers=NOCC)
    be, s = itap(_routes("n", rt, tapped, twin),
                 srv_more=f"{srv}access_log {sent} xsent; ", main_more=main)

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
        if debug:
            r0 = dbg.stat().st_size
        else:
            r0 = worker_rchar(s)
        st, hd, got, _ = _get(s.listen_port, path)
        assert st == 200 and hd.get("x-cache") == "MISS" and got == body
        if debug:
            sent_bytes(tag)
            return debug_reads(dbg, r0)
        return worker_rchar(s) - r0 - sent_bytes(tag)

    base = reads(twin, "base")
    tap = reads(tapped, "tapped")
    assert tap - base <= READ_SLACK, (tap, base)
    _check_tap(_ended(s, f"{tapped}n"), body)
    no_alerts(s)


# ---- how a tap at the upstream input ends -------------------------------

HOOKED = b"xngin: tap hook installed"
PIPED = b"xngin: tap at the upstream input"
# a short tap deadline
TAP1 = TAP.replace("xngin_tap_timeout 30s", "xngin_tap_timeout 1s")
REVAL = "proxy_cache_revalidate on; proxy_cache_use_stale error http_500; "
LOCAL = "<html>local body</html>"


def _dbg(tmp_path):
    """(path, main_more) for a debug error_log; the test is skipped
    without a debug build"""
    if not nginx_built_with("--with-debug"):
        pytest.skip("nginx built without debug log")
    dbg = tmp_path / "debug.log"
    return dbg, f"error_log {dbg} debug;\n"


def _hooks(dbg, start=0):
    """(hooks installed on an upstream, taps moved to the upstream
    input) in the debug log past offset start"""
    with open(dbg, "rb") as f:
        f.seek(start)
        t = f.read()
    return t.count(HOOKED), t.count(PIPED)


def _bg(fn, *a, **kw):
    """fn(*a, **kw) in a thread; join() returns its result or re-raises"""
    res = {}

    def run():
        try:
            res["r"] = fn(*a, **kw)
        except BaseException as e:      # noqa: B902 -- re-raised in join
            res["e"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()

    def join(timeout=20):
        t.join(timeout)
        assert not t.is_alive(), "client still running"
        if "e" in res:
            raise res["e"]
        return res["r"]

    return join


def _conn_streams(s):
    return sum(c["streams"] for c in group_stat(s)["agents"][0]["conns"])


def _rst_after_head(port, path):
    """request path, read the response head, then reset the connection
    (RST, not FIN: nginx's next write to the client fails)"""
    c = _connect(port)
    try:
        _send(c, path)
        st, hd = _Reader(c).head()
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                     b"\x01\x00\x00\x00\x00\x00\x00\x00")
        return st, hd
    finally:
        c.close()


@pytest.mark.parametrize("loc", ["/t/", "/u/"], ids=["cached", "uncached"])
def test_eof_delimited_body_last(itap, loc):
    """a body delimited by the upstream closing the connection (no
    Content-Length, not chunked), not a multiple of the read buffer, so
    its tail reaches the pipe only at EOF: the tap carries the whole
    body and ends LAST.  The cacheable one is stored"""
    body = body_of(SMALL + 777)
    hdrs = CC if loc == "/t/" else NOCC
    be, s = itap(_routes("e", _reply(body, headers=hdrs, mode="close"),
                         loc, "/o/"))
    st, hd, got, tail = _get(s.listen_port, f"{loc}e?k=e")
    assert st == 200 and got == body and tail == b"", (st, hd)

    _check_tap(_ended(s, f"{loc}e"), body)
    if loc == "/t/":
        assert hd.get("x-cache") == "MISS", hd
        assert _observed(s, "e", body) == "HIT"
    assert group_stat(s)["tap_trunc"] == 0
    no_alerts(s)


@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("loc", ["/t/", "/u/"], ids=["cached", "uncached"])
def test_upstream_error_mid_body_abort(itap, loc, mode):
    """the upstream closes the connection 200 KB into a 512 KiB body,
    short of its Content-Length or inside a chunk: it did not finish, so
    the tap ends ABORT at request cleanup, as from the body filter,
    with no more than the bytes the upstream sent.  The client gets a
    prefix and a closed connection; nothing is stored"""
    body = body_of(512 * 1024)
    cut = 200_000
    hdrs = CC if loc == "/t/" else NOCC
    be, s = itap({f"{loc}x": _reply(body, headers=hdrs, mode=mode, cut=cut),
                  "/o/x": _reply(body)})
    c = _connect(s.listen_port)
    try:
        _send(c, f"{loc}x?k=x")
        rd = _Reader(c)
        st, hd = rd.head()
        got = rd.rest()
    finally:
        c.close()
    assert st == 200, (st, hd)
    if mode == "cl":
        assert len(got) <= cut and body.startswith(got), len(got)

    rs = _ended(s, f"{loc}x")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["aborted"] and not r["last"] and not r["trunc"], brief(rs)
    assert 0 < r["len"] <= cut, brief(rs)
    assert r["sha"] == sha(body[:r["len"]]), brief(rs)
    if loc == "/t/":
        assert _observed(s, "x", body) == "MISS"
    g = group_stat(s)
    assert (g["tap_sent"], g["tap_trunc"], g["tap_dropped"]) == (1, 0, 0), g
    no_alerts(s)


@pytest.mark.parametrize("loc", ["/t/", "/u/"], ids=["cached", "uncached"])
def test_upstream_over_content_length(itap, loc):
    """the upstream sends 1000 bytes more than its Content-Length:
    100000, the surplus in one small write with the end of the declared
    body (4096-byte writes): nginx warns, cuts the body at the declared
    length, the tap carries the declared bytes and ends LAST, and the
    client gets them.  The cacheable one is stored with the declared
    bytes"""
    n = 100_000
    body = body_of(n + 1000)
    hdrs = dict(CC if loc == "/t/" else NOCC, **{"Content-Length": str(n)})
    be, s = itap(_routes("l", _reply(body, headers=hdrs, mode="close",
                                     chunk=4096), loc, "/o/"))
    st, hd, got, tail = _get(s.listen_port, f"{loc}l?k=l")
    assert st == 200 and hd.get("content-length") == str(n), (st, hd)
    assert got == body[:n] and tail == b""

    rs = _ended(s, f"{loc}l")
    log = s.error_log()
    assert "upstream sent more data than specified" in log, log[-2000:]
    assert len(rs) == 1 and rs[0]["last"], (brief(rs), log[-2000:])
    _check_tap(rs, body[:n])
    if loc == "/t/":
        assert _observed(s, "l", body[:n]) == "HIT"
    assert group_stat(s)["tap_trunc"] == 0
    no_alerts(s)


def test_upstream_invalid_chunk_abort(itap):
    """a chunked upstream body with an invalid chunk size after 64 KiB
    of valid chunks: the proxy module's pipe filter fails (it may have
    appended links before), nginx ends the fetch, and the tap ends
    ABORT with a prefix of the valid payload.  The client gets the
    status and head it gets through xngin_response off and a prefix of
    the payload; nothing alerts"""
    good = body_of(65536)
    raw = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n"
           + b"".join(b"1000\r\n" + good[i:i + 4096] + b"\r\n"
                      for i in range(0, len(good), 4096))
           + b"zz\r\n" + body_of(8192) + b"\r\n0\r\n\r\n")
    rb = RawBackend({"/": raw})
    try:
        pr = f"proxy_pass http://{rb.addr};"
        be, s = itap({}, locs_more=(f"location /xc/ {{ {TAP} {pr} }}\n"
                                    f"        location /xcf/ {{ {OFF} "
                                    f"{pr} }}\n"))
        want = _head_rest(s.listen_port, "/xcf/b")
        got = _head_rest(s.listen_port, "/xc/b")
    finally:
        rb.stop()
    assert (got[0], _cmp(got[1])) == (want[0], _cmp(want[1])), (got[:2],
                                                                 want[:2])
    assert got[0] == 200
    for w in (got, want):
        assert len(w[2]) <= len(raw), len(w[2])

    rs = _ended(s, "/xc/b")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["aborted"] and not r["last"], brief(rs)
    assert r["len"] <= len(good) and r["sha"] == sha(good[:r["len"]]), \
        brief(rs)
    assert "upstream sent invalid chunked response" in s.error_log()
    no_alerts(s)


def _outq(c):
    """bytes the peer has not acked yet"""
    return struct.unpack("i", fcntl.ioctl(c.fileno(), termios.TIOCOUTQ,
                                          b"\0" * 4))[0]


class _ResetBackend:
    """an HTTP backend that sends its response in three writes, the head,
    the body but its last `tail` bytes, and those, `gap` seconds apart
    and each once nginx acked the one before; then it resets the
    connection (SO_LINGER 0 close: RST, not FIN).  nginx's next read
    after the body fails with ECONNRESET.  outq: the bytes still unacked
    at each reset (0: none of the response was lost)"""

    def __init__(self, head, body, tail, gap):
        self.parts = (head, body[:-tail], body[-tail:])
        self.gap = gap
        self.outq = []
        self.rb = RawBackend({"/": self._serve})
        self.addr = self.rb.addr

    @staticmethod
    def _acked(c):
        end = time.monotonic() + 5
        q = _outq(c)
        while q and time.monotonic() < end:
            time.sleep(0.001)
            q = _outq(c)
        return q

    def _serve(self, c, _req):
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                     struct.pack("ii", 1, 0))
        for i, part in enumerate(self.parts):
            if i:
                time.sleep(self.gap)
            c.sendall(part)
            q = self._acked(c)
        self.outq.append(q)
        c.close()

    def stop(self):
        self.rb.stop()


# nginx's log line for the reset on the upstream read
UP_RESET = re.compile(r"(?:readv|recv)\(\) failed \(104: Connection reset "
                      r"by peer\) while reading upstream")


def _raw_reply(body, mode, headers):
    """(head, body as sent) of a raw HTTP/1.1 200 reply"""
    head = "HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n"
                                           for k, v in headers.items())
    if mode == "cl":
        return (head + f"Content-Length: {len(body)}\r\n\r\n").encode(), body
    return ((head + "Transfer-Encoding: chunked\r\n\r\n").encode(),
            b"".join(b"%x\r\n" % len(body[i:i + 1024]) + body[i:i + 1024]
                     + b"\r\n" for i in range(0, len(body), 1024))
            + b"0\r\n\r\n")


# proxy_limit_rate: nginx reads the head alone, then the body but its
# tail in one read (a 16k buffer holds it) and pauses: nginx and Angie
# for that read's bytes at the rate (about 730 ms), freenginx for those
# past half a second's worth (about 230 ms).  The backend sends the
# tail and the reset in that pause, so nginx's next read takes the tail
# (too few bytes for a pause) and the read after it fails, in one read
# cycle.  Without the pause the reset may land after nginx read the
# tail (a clean end).  A larger body may reach nginx in more than one
# read and lose that order
RESET_PIPE = ("proxy_buffer_size 16k; proxy_buffers 4 16k; "
              "proxy_limit_rate 16k; ")
RESET_BODY, RESET_TAIL, RESET_GAP = 12_000, 4, 0.05


@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("cached", [True, False], ids=["cached", "uncached"])
def test_upstream_reset_after_whole_body_last(itap, mode, cached):
    """the upstream sends the whole body (Content-Length or chunked) and
    resets the connection; nginx reads the body's tail and the reset in
    one read cycle: the read after the tail fails (upstream_error)
    after the pipe filter took the body's end, and nginx still ends the
    fetch as done.  The client gets the whole body as through
    xngin_response off, the cacheable one is stored, and the tap has
    the whole body too and ends plain LAST.  The fetch is repeated
    until nginx logs the reset (the pause makes that the rule, load can
    still reorder it); every attempt must end LAST"""
    body = body_of(RESET_BODY)
    be = _ResetBackend(*_raw_reply(body, mode, CC if cached else NOCC),
                       tail=RESET_TAIL, gap=RESET_GAP)
    pr = f"{RESET_PIPE}proxy_pass http://{be.addr};"
    cache = CACHE if cached else ""
    try:
        locs = (f"location /xr/ {{ {TAP}{cache} {pr} }}\n"
                f"        location /xrf/ {{ {OFF}{cache} {pr} }}\n")
        if cached:
            locs += f"        location /xro/ {{ {CACHE} {pr} }}\n"
        _, s = itap({}, locs_more=locs)

        want = _get(s.listen_port, "/xrf/b?k=twin")
        assert want[0] == 200 and want[2] == body and want[3] == b"", \
            want[:2]

        reset = False
        for i in range(6):
            n0 = len(UP_RESET.findall(s.error_log()))
            got = _get(s.listen_port, f"/xr/b{i}?k=k{i}")
            _same(got, want)
            rs = _ended(s, f"/xr/b{i}")
            assert len(rs) == 1 and rs[0]["last"] and not rs[0]["aborted"], \
                (i, brief(rs))
            _check_tap(rs, body)
            if cached:
                st, hd, ob, _ = _get(s.listen_port, f"/xro/b?k=k{i}")
                assert (st, hd.get("x-cache"), ob) == (200, "HIT", body), \
                    (i, st, hd)
            reset = len(UP_RESET.findall(s.error_log())) > n0
            if reset:
                break
    finally:
        be.stop()
    assert be.outq and not any(be.outq), be.outq
    assert reset, "nginx never read the reset after the body"
    assert group_stat(s)["tap_trunc"] == 0
    no_alerts(s)


# a held response under fail close; the agent's allow marks the answer
HOLD = ("xngin_enable on; xngin_group waf; xngin_response on; "
        "xngin_res_body_max 1m; "
        "xngin_timeout 8s; xngin_fail close; ")
MARKED = {"default": {"action": "allow"},
          "res_default": {"action": "allow",
                          "res_hdr_set": {"X-Inspected": "yes"}}}


@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("cached", [True, False], ids=["cached", "uncached"])
def test_upstream_reset_after_whole_body_held(itap, mode, cached):
    """the same reset after the whole body, under a held response
    (xngin_response on, fail close): nginx ends the fetch as done, so
    the hold has the whole body, not an upstream that died mid-hold.
    The agent gets the whole body ended LAST, and every client answer
    is the inspected original (the agent's header on it, the body as
    through xngin_response off), never the fail-close 503; the
    cacheable one is stored.  Repeated until nginx logs the reset"""
    body = body_of(RESET_BODY)
    be = _ResetBackend(*_raw_reply(body, mode, CC if cached else NOCC),
                       tail=RESET_TAIL, gap=RESET_GAP)
    pr = f"{RESET_PIPE}proxy_pass http://{be.addr};"
    cache = CACHE if cached else ""
    try:
        locs = (f"location /xh/ {{ {HOLD}{cache} {pr} }}\n"
                f"        location /xrf/ {{ {OFF}{cache} {pr} }}\n")
        if cached:
            locs += f"        location /xro/ {{ {CACHE} {pr} }}\n"
        _, s = itap({}, locs_more=locs, rules=MARKED)

        want = _get(s.listen_port, "/xrf/b?k=twin")
        assert want[0] == 200 and want[2] == body and want[3] == b"", \
            want[:2]

        reset = False
        for i in range(6):
            n0 = len(UP_RESET.findall(s.error_log()))
            st, hd, got, tail = _get(s.listen_port, f"/xh/b{i}?k=k{i}")
            assert (st, hd.get("x-inspected"), got, tail) == \
                (200, "yes", body, b""), (i, st, hd)
            rs = _ended(s, f"/xh/b{i}")
            assert len(rs) == 1 and rs[0]["last"] and not rs[0]["aborted"], \
                (i, brief(rs))
            _check_tap(rs, body)
            if cached:
                st, hd, ob, _ = _get(s.listen_port, f"/xro/b?k=k{i}")
                assert (st, hd.get("x-cache"), ob) == (200, "HIT", body), \
                    (i, st, hd)
            reset = len(UP_RESET.findall(s.error_log())) > n0
            if reset:
                break
    finally:
        be.stop()
    assert be.outq and not any(be.outq), be.outq
    assert reset, "nginx never read the reset after the body"
    no_alerts(s)


@pytest.mark.parametrize("size", [SMALL, CAP], ids=["short", "cap"])
def test_fastcgi_keep_conn_premature_stdout_not_last(ptap, size):
    """fastcgi_keep_conn on: the responder declares 1000 bytes more than
    it sends, then the empty STDOUT (no padding) and END_REQUEST.
    nginx logs "upstream prematurely closed FastCGI stdout", sets
    upstream_error and leaves p->length 0, so the pipe also sets
    upstream_done.  The agent does not have the declared body: the tap
    never ends plain LAST, also when it holds exactly the cap of a
    body declared over the cap.  The client gets what it gets through
    xngin_response off"""
    body = body_of(size)
    rt = _reply(body, headers=NOCC, declared=size + 1000, chunk=1 << 20)
    h, s = ptap("fastcgi", _routes("k", rt, "/u/", "/uf/"), keep=True)
    want = _head_rest(s.listen_port, "/uf/k")
    got = _head_rest(s.listen_port, "/u/k")
    assert (got[0], _cmp(got[1]), got[2]) == (want[0], _cmp(want[1]),
                                              want[2]), (got[:2], want[:2])
    assert got[0] == 200 and body.startswith(got[2]), got[:2]
    assert "upstream prematurely closed FastCGI stdout" in s.error_log()

    rs = _ended(s, "/u/k")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["aborted"] or (r["last"] and r["trunc"]), brief(rs)
    assert r["len"] <= size and r["sha"] == sha(body[:r["len"]]), brief(rs)
    no_alerts(s)


# ---- answers where the pipe never starts --------------------------------

@pytest.mark.parametrize("how", ["revalidated", "stale"])
def test_cache_answer_after_upstream_no_hook(itap, tmp_path, how):
    """an expired entry the upstream revalidates (304: REVALIDATED) or
    fails (500 under proxy_cache_use_stale: STALE): nginx answers from
    the cache file while the upstream connection is live, and the pipe
    never starts.  No hook is installed; the body filter taps the cache
    body as before (sendfile off: in memory, all of it, LAST).  The MISS
    that filled the entry was tapped at the upstream input"""
    dbg, main = _dbg(tmp_path)
    body = body_of(SMALL)
    hdrs = dict(CC, **{"Cache-Control": "max-age=1", "ETag": '"v1"'})
    be, s = itap({"/tr/v": _reply(body, headers=hdrs)}, main_more=main,
                 locs_more=(f"location /tr/ {{ {TAP}{CACHE}{REVAL} "
                            "sendfile off; @PP@ }\n"))
    p0 = dbg.stat().st_size
    st, hd, got, _ = _get(s.listen_port, "/tr/v?k=v")
    assert st == 200 and hd.get("x-cache") == "MISS" and got == body
    _check_tap(_ended(s, "/tr/v"), body)
    assert _hooks(dbg, p0) == (1, 1)

    time.sleep(2.2)    # max-age=1, second resolution
    if how == "revalidated":
        be.routes["/tr/v"] = {"status": 304, "headers": {
            "ETag": '"v1"', "Cache-Control": "max-age=1"}}
    else:
        be.routes["/tr/v"] = {"status": 500, "headers": NOCC,
                              "body": b"<html>upstream error"}
    p1 = dbg.stat().st_size
    st, hd, got, _ = _get(s.listen_port, "/tr/v?k=v")
    want = "REVALIDATED" if how == "revalidated" else "STALE"
    assert st == 200 and hd.get("x-cache") == want, (st, hd)
    assert got == body
    rs = _ended(s, "/tr/v", n=2)
    _check_tap(rs[1:], body)
    assert _hooks(dbg, p1) == (0, 0)
    assert len(be.hits) == 2, be.hits
    no_alerts(s)


@pytest.mark.parametrize("how", ["x_accel", "error_page"])
def test_local_body_after_upstream_no_hook(itap, tmp_path, how):
    """the upstream answers X-Accel-Redirect, or a 404 nginx replaces by
    its error_page (proxy_intercept_errors): the upstream is done before
    any header goes out, and the local body that follows is tapped by
    the body filter as before.  No hook is installed"""
    dbg, main = _dbg(tmp_path)
    locs = (f"location /lr/ {{ {TAP} default_type text/html; "
            f"return 200 \"{LOCAL}\"; }}\n"
            f"        location /tx/ {{ {TAP} @PP@ }}\n"
            f"        location /te/ {{ {TAP} proxy_intercept_errors on; "
            "error_page 404 /lr/e; @PP@ }\n")
    be, s = itap({"/tx/r": {"headers": dict(NOCC, **{
                      "X-Accel-Redirect": "/lr/x"}), "body": b"ignored"},
                  "/te/r": {"status": 404, "headers": NOCC,
                            "body": b"<html>not found"}},
                 main_more=main, locs_more=locs)
    p0 = dbg.stat().st_size
    path = "/tx/r" if how == "x_accel" else "/te/r"
    st, hd, got, tail = _get(s.listen_port, path)
    assert st == (200 if how == "x_accel" else 404), (st, hd)
    assert got == LOCAL.encode() and tail == b""

    rs = _ended(s, "/")
    assert len(rs) == 1, brief(rs)
    _check_tap(rs, LOCAL.encode())
    assert _hooks(dbg, p0) == (0, 0)
    no_alerts(s)


@pytest.mark.parametrize("loc", ["/t/", "/u/"], ids=["cached", "uncached"])
def test_head_no_hook(itap, tmp_path, loc):
    """HEAD (on a cacheable location nginx fetches the GET body for the
    cache): nothing is tapped, as before, and no hook is installed"""
    dbg, main = _dbg(tmp_path)
    body = body_of(SMALL)
    hdrs = CC if loc == "/t/" else NOCC
    be, s = itap(dict(_routes("h", _reply(body, headers=hdrs), loc),
                      **{"/u/s": _reply(b"<html>sentinel", headers=NOCC)}),
                 main_more=main)
    p0 = dbg.stat().st_size
    st, hd, got, _ = raw_get(s.listen_port, f"{loc}h?k=h", method="HEAD")
    assert st == 200 and got == b"", (st, hd)
    assert _hooks(dbg, p0) == (0, 0)

    # a later tapped request ends: the HEAD would have ended first
    assert _get(s.listen_port, "/u/s")[0] == 200
    _ended(s, "/u/s")
    assert res_streams(s.agents[0], f"{loc}h") == []
    no_alerts(s)


@pytest.mark.parametrize("what", ["range_416", "if_match_412"])
def test_filter_finalized_page_no_hook(itap, tmp_path, what):
    """a filter below or above xngin replaces a cacheable MISS by its own
    page before the body starts: the range filter's 416 (the range starts
    past the end), the not_modified filter's 412 (If-Match fails).  The
    upstream is finalized without a body; the page is tapped by the body
    filter as before, and no hook is installed for it.  The client gets
    what it gets through xngin_response off"""
    dbg, main = _dbg(tmp_path)
    body = body_of(SMALL)
    hdrs = dict(RANGES, ETag='"v1"')
    if what == "range_416":
        req = {"Range": f"bytes={len(body) + 10}-"}
    else:
        req = {"If-Match": '"other"'}
    be, s = itap(_routes("n", _reply(body, headers=hdrs), "/t/", "/f/"),
                 main_more=main)
    want = _get(s.listen_port, "/f/n?k=nf", req)
    assert want[0] == (416 if what == "range_416" else 412), want[:2]

    p0 = dbg.stat().st_size
    st, hd, got, tail = _get(s.listen_port, "/t/n?k=n", req)
    assert (st, _cmp(hd), got, tail) == (want[0], _cmp(want[1]), want[2],
                                         want[3])
    rs = _ended(s, "/t/n")
    assert len(rs) == 1 and rs[0]["status"] == st, brief(rs)
    _check_tap(rs, got)
    assert _hooks(dbg, p0) == (0, 0)
    no_alerts(s)


# ---- the first body bytes, encodings, other upstream switches -----------

@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("loc", ["/t/", "/to/", "/u/"],
                         ids=["cached", "cached_sendfile_off", "uncached"])
def test_preread_body_tapped_once(itap, loc, mode):
    """a small body that arrives in the same read as the response
    headers (it waits in the upstream buffer until the pipe starts):
    tapped once, not lost and not twice"""
    body = body_of(2000)
    ev = threading.Event()
    ev.set()
    hdrs = NOCC if loc == "/u/" else CC
    be, s = itap({f"{loc}p": _reply(body, headers=hdrs, mode=mode,
                                    gate=(len(body), ev))})
    st, hd, got, tail = _get(s.listen_port, f"{loc}p?k=p")
    assert st == 200 and got == body and tail == b"", (st, hd)
    _check_tap(_ended(s, f"{loc}p"), body)
    no_alerts(s)


def test_ssi_includes_share_the_pool(itap, tmp_path):
    """a tapped proxied page under ssi on with eight proxied, buffered
    includes: the includes are subrequests in the main request's pool,
    where the hook lives, and get no hook of their own.  The upstream
    has one hook, the tap carries the page as the upstream sent it (the
    include commands, not their output) and ends LAST, the client gets
    what it gets through xngin_response off, and nothing alerts"""
    dbg, main = _dbg(tmp_path)
    parts = [body_of(40000 + i) for i in range(8)]
    page = (b"<html>" + body_of(30000) + b"".join(
        b'<!--# include virtual="/in/%d" -->' % i + body_of(2000 + i)
        for i in range(8)) + b"</html>")
    routes = {f"/in/{i}": _reply(p, headers=NOCC, chunk=4096)
              for i, p in enumerate(parts)}
    routes.update(_routes("p", _reply(page, headers=NOCC), "/ss/", "/ssf/"))
    be, s = itap(routes, main_more=main,
                 locs_more=(f"location /ss/ {{ {TAP} ssi on; @PP@ }}\n"
                            f"        location /ssf/ {{ {OFF} ssi on; "
                            "@PP@ }\n"
                            f"        location /in/ {{ {TAP} @PP@ }}\n"))
    want = _get(s.listen_port, "/ssf/p")
    assert want[0] == 200 and all(p in want[2] for p in parts), want[:2]
    p0 = dbg.stat().st_size
    got = _get(s.listen_port, "/ss/p")
    _same(got, want)
    _check_tap(_ended(s, "/ss/p"), page)
    assert _hooks(dbg, p0) == (1, 1)
    no_alerts(s)


@pytest.mark.parametrize("loc", ["/t/", "/u/"], ids=["cached", "uncached"])
def test_x_accel_buffering_no_body_source(itap, tmp_path, loc):
    """X-Accel-Buffering: no from the upstream turns buffering off for
    the response before its header goes out: no hook is installed, the
    body filter taps the memory bufs up to the cap as before, and the
    client gets the whole body"""
    dbg, main = _dbg(tmp_path)
    body = body_of(BIG)
    hdrs = dict(CC if loc == "/t/" else NOCC, **{"X-Accel-Buffering": "no"})
    be, s = itap(_routes("b", _reply(body, headers=hdrs), loc),
                 main_more=main)
    p0 = dbg.stat().st_size
    st, hd, got, tail = _get(s.listen_port, f"{loc}b?k=b")
    assert st == 200 and got == body and tail == b"", (st, hd)
    _check_tap(_ended(s, f"{loc}b"), body)
    assert _hooks(dbg, p0) == (0, 0)
    no_alerts(s)


def _gz():
    """(plain, gzip) of a body that stays large compressed"""
    plain = random.Random(7).randbytes(SMALL)
    return plain, gzip.compress(plain)


@pytest.mark.parametrize("case", ["upstream_gzip_cached",
                                  "upstream_gzip_uncached", "gzip_filter",
                                  "gunzip_filter"])
def test_content_encoding_upstream_bytes(itap, case):
    """the tap carries the body as the upstream sent it, with the
    upstream's content-encoding in the NOTIFY: a gzip body as is (to a
    client without Accept-Encoding through gunzip on, decoded for the
    client only); a plain body nginx gzips for the client (gzip on) as
    plain bytes without a coding.  The client gets what it gets through
    xngin_response off"""
    if case == "gunzip_filter" and not nginx_built_with(
            "--with-http_gunzip_module"):
        pytest.skip("nginx built without gunzip")
    plain, gz = _gz()
    up_gz = case != "gzip_filter"
    loc, twin = {"upstream_gzip_cached": ("/t/", "/f/"),
                 "upstream_gzip_uncached": ("/u/", "/uf/"),
                 "gzip_filter": ("/zg/", "/zgf/"),
                 "gunzip_filter": ("/gu/", "/guf/")}[case]
    hdrs = dict(NOCC if loc == "/u/" else CC)
    if up_gz:
        hdrs["Content-Encoding"] = "gzip"
    zg = "gzip on; gzip_types text/html; gzip_min_length 1; "
    locs = ""
    if case == "gzip_filter":
        locs = (f"location /zg/ {{ {TAP}{CACHE}{zg} @PP@ }}\n"
                f"        location /zgf/ {{ {OFF}{CACHE}{zg} @PP@ }}\n")
    if case == "gunzip_filter":
        locs = (f"location /gu/ {{ {TAP}{CACHE} gunzip on; @PP@ }}\n"
                f"        location /guf/ {{ {OFF}{CACHE} gunzip on; "
                "@PP@ }\n")
    be, s = itap(_routes("z", _reply(gz if up_gz else plain, headers=hdrs),
                         loc, twin), locs_more=locs)
    req = {"Accept-Encoding": "gzip"} if case == "gzip_filter" else None
    want = _get(s.listen_port, f"{twin}z?k=zf", req)
    got = _get(s.listen_port, f"{loc}z?k=z", req)
    assert (got[0], _cmp(got[1]), got[2], got[3]) == (
        want[0], _cmp(want[1]), want[2], want[3])
    if case == "gunzip_filter":
        assert got[2] == plain
    if case == "gzip_filter":
        assert got[1].get("content-encoding") == "gzip", got[1]

    rs = _ended(s, f"{loc}z")
    _check_tap(rs, gz if up_gz else plain)
    r = rs[0]
    assert r["async"] and r["has_body"], brief(rs)
    assert r["headers"].get("content-encoding") == (
        ["gzip"] if up_gz else None), r["headers"]
    no_alerts(s)


@pytest.mark.parametrize("hide", [False, True], ids=["passed", "hidden"])
def test_entity_changed_body_source(itap, tmp_path, hide):
    """the upstream input is the tap's source only while the response
    the xngin header filter sees is the upstream's entity: its
    Content-Length and Content-Encoding are what the upstream sent.
    proxy_hide_header Content-Encoding takes the upstream's coding off
    the response: no hook, the body filter taps the body (in memory,
    proxy_max_temp_file_size 0), and the NOTIFY has no content-encoding
    over the bytes the client gets.  With the header passed on, the tap
    moves to the upstream input.  The client gets what it gets through
    xngin_response off either way"""
    dbg, main = _dbg(tmp_path)
    plain, gz = _gz()
    hdrs = dict(NOCC, **{"Content-Encoding": "gzip"})
    hc = "proxy_max_temp_file_size 0; "
    if hide:
        hc += "proxy_hide_header Content-Encoding; "
    locs = (f"location /hc/ {{ {TAP}{hc} @PP@ }}\n"
            f"        location /hcf/ {{ {OFF}{hc} @PP@ }}\n")
    be, s = itap(_routes("c", _reply(gz, headers=hdrs), "/hc/", "/hcf/"),
                 main_more=main, locs_more=locs)
    p0 = dbg.stat().st_size
    want = _get(s.listen_port, "/hcf/c")
    got = _get(s.listen_port, "/hc/c")
    _same(got, want)
    assert got[0] == 200 and got[2] == gz, got[:2]
    assert got[1].get("content-encoding") == (None if hide else "gzip")

    rs = _ended(s, "/hc/c")
    _check_tap(rs, gz)
    assert rs[0]["headers"].get("content-encoding") == (
        None if hide else ["gzip"]), rs[0]["headers"]
    assert _hooks(dbg, p0) == ((0, 0) if hide else (1, 1))
    no_alerts(s)


@pytest.mark.parametrize("gone", [False, True], ids=["complete",
                                                     "client_gone"])
def test_proxy_store_tapped_full(itap, tmp_path, gone):
    """proxy_store on writes the body to a temp file as it arrives (file
    bufs, like a cacheable MISS): the tap carries the whole body from the
    upstream and ends LAST, also when the client resets its connection
    after the head (the upstream held after 4 KiB): nginx completes the
    fetch for the store, and the tap ends once it has.  The stored file
    is the body"""
    store = tmp_path / "store"
    store.mkdir()
    body = body_of(512 * 1024)
    gate = threading.Event()
    be, s = itap({"/s/a": _reply(body, headers=NOCC, gate=(4096, gate))},
                 locs_more=(f"location /s/ {{ {TAP} proxy_store on; "
                            f"root {store}; @PP@ }}\n"))
    try:
        if gone:
            st, hd = _rst_after_head(s.listen_port, "/s/a")
            assert st == 200, (st, hd)
            wait_notify(s, "/s/a")
            gate.set()
        else:
            gate.set()
            st, hd, got, tail = _get(s.listen_port, "/s/a")
            assert st == 200 and got == body and tail == b"", (st, hd)
    finally:
        gate.set()

    _check_tap(_ended(s, "/s/a"), body)
    f = store / "s" / "a"
    end = time.time() + 5
    while not f.exists() and time.time() < end:
        time.sleep(0.05)
    assert f.exists() and f.read_bytes() == body
    g = group_stat(s)
    assert (g["tap_sent"], g["tap_trunc"], g["tap_dropped"]) == (1, 0, 0), g
    no_alerts(s)


# ---- the agent side: backpressure, loss, verdict ------------------------

def test_agent_stalled_queue_cut(itap):
    """the agent stops reading (stall after an earlier response's LAST),
    the send queue reaches the tap share while a 3 MiB cacheable MISS
    arrives: the tap ends LAST|TRUNCATED with a prefix of the body, the
    rest of the body passes the pipe as without xngin.  The client gets
    the whole body while the agent is still stalled, the response is
    stored, no stream is left open, and the counters add up"""
    stall = 6.0
    rules = {"default": {"action": "allow"}, "rcvbuf": 1024,
             "res_rules": [{"match": {"uri_contains": "/u/stall"},
                            "behavior": {"stall_ms": int(stall * 1000)}}]}
    body = body_of(BIG)
    be, s = itap({"/u/stall": _reply(b"<html>stall", headers=NOCC),
                  "/t/q": _reply(body), "/o/q": _reply(body)},
                 rules=rules, group_more="send_queue 256k;")
    # the agent starts its stall once it has this response's LAST, after
    # t0: it reads nothing before t0 + stall
    t0 = time.time()
    assert _get(s.listen_port, "/u/stall")[0] == 200
    _ended(s, "/u/stall")          # the agent stops reading now

    st, hd, got, tail = _get(s.listen_port, "/t/q?k=q")
    took = time.time() - t0
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert took < stall, took      # the agent was still stalled
    assert _observed(s, "q", body) == "HIT"

    rs = _ended(s, "/t/q", timeout=15)
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert 0 < r["len"] < CAP and r["sha"] == sha(body[:r["len"]]), (
        brief(rs))
    g = group_stat(s)
    assert (g["tap_sent"], g["tap_trunc"], g["tap_dropped"]) == (2, 1, 0), g
    assert _conn_streams(s) == 0
    no_alerts(s)


def test_slow_agent_does_not_pace_client(itap):
    """an agent that reads at 250 KB/s: the tap queues the cap at upstream
    pace and the agent gets it in full (LAST|TRUNCATED at the cap) long
    after the client has the whole 3 MiB body"""
    bps = 250_000
    rules = {"default": {"action": "allow"}, "read_bps": bps}
    body = body_of(BIG)
    be, s = itap({"/t/w": _reply(body)}, rules=rules)
    t0 = time.time()
    st, hd, got, tail = _get(s.listen_port, "/t/w?k=w")
    t_client = time.time() - t0
    assert st == 200 and got == body and tail == b"", (st, hd)
    rs = _ended(s, "/t/w", timeout=30)
    t_agent = time.time() - t0
    _check_tap(rs, body)
    # the agent cannot have the cap before CAP / bps (4.2 s): a client
    # paced by it would take that long too
    floor = CAP / bps
    assert t_client < floor - 1 and t_agent >= floor, (t_client, t_agent)
    assert _conn_streams(s) == 0
    no_alerts(s)


def test_agent_lost_mid_body(itap):
    """the agent dies while a tapped cacheable MISS is held after 4 KiB:
    the tap ends with the conn, the rest of the body passes the pipe as
    without xngin, the client gets the whole body and the response is
    stored.  A later MISS while no agent is up is dropped at the start"""
    body = body_of(512 * 1024)
    gate = threading.Event()
    be, s = itap({"/t/k": _reply(body, gate=(4096, gate)),
                  "/t/k2": _reply(body), "/o/k": _reply(body)})
    try:
        join = _bg(_get, s.listen_port, "/t/k?k=k")
        wait_notify(s, "/t/k")
        s.agents[0].kill()
        end = time.time() + 5
        while any(c.get("ready") for c in
                  group_stat(s)["agents"][0]["conns"]):
            assert time.time() < end, "the agent conn is still ready"
            time.sleep(0.05)
        gate.set()
        st, hd, got, tail = join()
    finally:
        gate.set()
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert _observed(s, "k", body) == "HIT"

    st, hd, got, tail = _get(s.listen_port, "/t/k2?k=k2")
    assert st == 200 and got == body and tail == b""
    g = group_stat(s)
    assert (g["tap_sent"], g["tap_dropped"]) == (1, 1), g
    no_alerts(s)


def test_verdict_stops_tap(itap):
    """the agent answers the NOTIFY of a cacheable MISS (held after 4
    KiB) with an early verdict: the tap stops, nothing more is sent for
    it, the rest of the body passes the pipe as without xngin, the
    client gets the whole body and the response is stored"""
    rules = {"default": {"action": "allow"},
             "res_rules": [{"match": {"uri_contains": "/t/v"},
                            "behavior": {"early": True}}]}
    body = body_of(512 * 1024)
    gate = threading.Event()
    be, s = itap({"/t/v": _reply(body, gate=(4096, gate)),
                  "/o/v": _reply(body)}, rules=rules)
    try:
        join = _bg(_get, s.listen_port, "/t/v?k=v")
        wait_notify(s, "/t/v")
        end = time.time() + 5
        while _conn_streams(s):
            assert time.time() < end, "the tap did not stop"
            time.sleep(0.05)
        gate.set()
        st, hd, got, tail = join()
    finally:
        gate.set()
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert _observed(s, "v", body) == "HIT"

    rs = res_streams(s.agents[0], "/t/v")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert not r["last"] and not r["aborted"] and r["len"] <= 4096, (
        brief(rs))
    g = group_stat(s)
    assert (g["tap_sent"], g["tap_trunc"], g["tap_dropped"]) == (1, 0, 0), g
    assert _conn_streams(s) == 0
    no_alerts(s)


# ---- the tap deadline ---------------------------------------------------

def test_tap_timeout_upstream_unfinished_truncated(itap):
    """the upstream holds a cacheable MISS after 4 KiB past a 1 s
    xngin_tap_timeout: the tap ends LAST|TRUNCATED with what it has; the
    client then gets the whole body and the response is stored"""
    body = body_of(512 * 1024)
    gate = threading.Event()
    be, s = itap({"/tt/w": _reply(body, gate=(4096, gate)),
                  "/o/w": _reply(body)},
                 locs_more=f"location /tt/ {{ {TAP1}{CACHE} @PP@ }}\n")
    t0 = time.time()
    try:
        join = _bg(_get, s.listen_port, "/tt/w?k=w")
        rs = _ended(s, "/tt/w", timeout=5)
        cut = time.time() - t0
    finally:
        gate.set()
    st, hd, got, tail = join()
    assert st == 200 and got == body and tail == b"", (st, hd)
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert r["len"] <= 4096 and r["sha"] == sha(body[:r["len"]]), brief(rs)
    assert cut >= 0.9, cut
    g = group_stat(s)
    assert (g["tap_trunc"], g["tap_trunc_timeout"]) == (1, 1), g
    assert _observed(s, "w", body) == "HIT"
    no_alerts(s)


def test_tap_timeout_eof_delimited_last_first(itap):
    """a 512 KiB uncached body delimited by the upstream's close, for a
    client that reads nothing past a 1 s xngin_tap_timeout, sendfile
    off: the body's last buf waits above xngin for the copy filter to
    read the temp file into buffers the stalled client holds.  The tap
    at the upstream input ends LAST with the whole body at the
    upstream's close, before the deadline, which then never fires: no
    timeout truncation.  The client then gets the body, and $xngin_tap
    logs done"""
    body = body_of(512 * 1024)
    be, s = itap({"/ut/p": _reply(body, headers=NOCC, mode="close")},
                 main_more=TAPLOG,
                 locs_more=(f"location /ut/ {{ {TAP1}{SPILL} sendfile off; "
                            "@PP@ }\n"))

    def wait():
        rs = _ended(s, "/ut/p", timeout=5)
        time.sleep(1.5)
        return rs

    rs, st, hd, got, tail = _stalled_get(s.slow_port, "/ut/p", wait)
    _check_tap(rs, body)
    assert st == 200 and got == body and tail == b""
    g = group_stat(s)
    assert (g["tap_trunc"], g["tap_trunc_timeout"]) == (0, 0), g
    assert _tap_log(s, "/ut/p") == "done"
    no_alerts(s)


@pytest.mark.parametrize("mode", ["cl", "chunked", "close"])
@pytest.mark.parametrize("wire", ["sendfile_off", "tls"])
def test_last_at_upstream_end_slow_client(itap, tmp_path, wire, mode):
    """a 512 KiB uncached body for a client that reads nothing, where
    nginx reads the spilled temp file back into memory for the client
    (sendfile off, or TLS without kTLS): the body's last buf waits
    above xngin until the client drains.  The tap still ends LAST with
    the whole body as soon as the upstream body ends (Content-Length
    reached, the last chunk, the upstream's close of a body without
    either), before the client reads a byte, not at the client's pace
    or at the 30 s xngin_tap_timeout"""
    body = body_of(512 * 1024)
    srv = ""
    if wire == "tls":
        crt, key = _self_signed(tmp_path)
        port = stacklib.free_port()
        srv = (f"listen {port} ssl sndbuf=32k; ssl_certificate {crt}; "
               f"ssl_certificate_key {key}; ")
        loc = "/u/"
    else:
        loc = "/us/"
    be, s = itap({f"{loc}p": _reply(body, headers=NOCC, mode=mode)},
                 srv_more=srv,
                 locs_more=(f"location /us/ {{ {TAP}{SPILL} sendfile off; "
                            "@PP@ }\n"))
    if wire != "tls":
        port = s.slow_port
    t0 = time.time()

    def wait():
        wait_stats(s.agents[0], lambda x: any(
            f"{loc}p" in (r.get("uri") or "") and (r["last"]
                                                   or r["aborted"])
            for r in x["res_streams"]), 10)
        return res_streams(s.agents[0], f"{loc}p"), time.time() - t0

    (rs, took), st, hd, got, tail = _stalled_get(port, f"{loc}p", wait,
                                                 tls=wire == "tls")
    _check_tap(rs, body)
    assert took < 10, took
    assert st == 200 and got == body and tail == b""
    assert group_stat(s)["tap_trunc"] == 0
    no_alerts(s)


def test_upstream_head_method_short_tap_truncated(itap):
    """proxy_method HEAD on a client GET: the upstream answers the head
    with Content-Length and no body, and nginx passes that head and no
    body to the client.  The tap at the upstream input got no bytes of
    the declared length, so it ends LAST|TRUNCATED, never a plain LAST
    the agent would take for a complete empty body.  The client gets
    what it gets through xngin_response off"""
    body = body_of(SMALL)
    be, s = itap(_routes("h", _reply(body, headers=NOCC), "/hm/", "/hmf/"),
                 locs_more=(f"location /hm/ {{ {TAP} proxy_method HEAD; "
                            "@PP@ }\n"
                            f"        location /hmf/ {{ {OFF} "
                            "proxy_method HEAD; @PP@ }\n"))
    want = _head_rest(s.listen_port, "/hmf/h")
    got = _head_rest(s.listen_port, "/hm/h")
    assert (got[0], _cmp(got[1]), got[2]) == (want[0], _cmp(want[1]),
                                              want[2]), (got, want)
    assert got[0] == 200 and got[1].get("content-length") == str(SMALL)
    assert be.hits[-1][0] == "HEAD"

    rs = _ended(s, "/hm/h")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert r["len"] == 0, brief(rs)
    assert r["content_length"] == SMALL, r
    g = group_stat(s)
    assert (g["tap_trunc"], g["tap_trunc_file"]) == (1, 1), g
    no_alerts(s)


# ---- clients that read slowly -------------------------------------------

def _h2c_stalled_get(port, path, wait):
    """a GET over cleartext HTTP/2 (prior knowledge) whose client grants
    no flow-control window beyond the initial 64 KiB until wait()
    returns, then drains: (wait()'s result, status, body)"""
    h2c = pytest.importorskip("h2.connection")
    h2cfg = pytest.importorskip("h2.config")
    h2e = pytest.importorskip("h2.events")
    c = _connect(port, timeout=20)
    try:
        conn = h2c.H2Connection(config=h2cfg.H2Configuration(
            client_side=True))
        conn.initiate_connection()
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [(":method", "GET"), (":path", path),
                                (":scheme", "http"),
                                (":authority", "localhost")],
                          end_stream=True)
        c.sendall(conn.data_to_send())
        res = wait()
        status, body, done = 0, b"", False
        while not done:
            d = c.recv(1 << 18)
            if not d:
                break
            for ev in conn.receive_data(d):
                if isinstance(ev, h2e.ResponseReceived):
                    status = int(dict(ev.headers)[b":status"])
                elif isinstance(ev, h2e.DataReceived):
                    body += ev.data
                    conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2e.StreamEnded):
                    done = ev.stream_id == sid
                elif isinstance(ev, h2e.StreamReset):
                    raise AssertionError(f"stream reset {ev.error_code}")
            out = conn.data_to_send()
            if out:
                c.sendall(out)
        assert done, (status, len(body))
        return res, status, body
    finally:
        c.close()


def test_h2_stalled_client_spill(itap):
    """an HTTP/2 client that grants no window past the first 64 KiB: the
    uncached 3 MiB body spills, and the agent has the whole cap
    (LAST|TRUNCATED) before the client reads on; the client then gets
    the whole body"""
    if not stacklib.HAVE_H2:
        pytest.skip("nginx built without http_v2")
    body = body_of(BIG)
    be, s = itap({"/u/h": _reply(body, headers=NOCC)}, srv_more="http2 on; ")
    t0 = time.time()

    def wait():
        wait_stats(s.agents[0], lambda x: any(
            "/u/h" in (r.get("uri") or "")
            and (r["len"] >= CAP or r["last"] or r["aborted"])
            for r in x["res_streams"]), 10)
        return res_streams(s.agents[0], "/u/h"), time.time() - t0

    (rs, took), st, got = _h2c_stalled_get(s.listen_port, "/u/h", wait)
    _check_tap(rs, body)
    assert took < 10, took
    assert st == 200 and got == body
    assert group_stat(s)["tap_trunc"] == 1
    no_alerts(s)


def test_limit_rate_client_spill(itap):
    """a client paced by limit_rate 1m on a 2.5 MiB uncached body (it
    takes over 2 s): the body spills, and the agent has the whole cap
    (LAST|TRUNCATED) well before the client has the body"""
    body = body_of(2 * CAP + CAP // 2)
    be, s = itap({"/ul/r": _reply(body, headers=NOCC)},
                 locs_more=(f"location /ul/ {{ {TAP}{SPILL} limit_rate 1m; "
                            "@PP@ }\n"))
    t0 = time.time()
    join = _bg(_get, s.listen_port, "/ul/r")
    rs = _ended(s, "/ul/r", timeout=10)
    t_tap = time.time() - t0
    st, hd, got, tail = join()
    t_client = time.time() - t0
    assert st == 200 and got == body and tail == b"", (st, hd)
    _check_tap(rs, body)
    assert t_tap + 0.5 < t_client, (t_tap, t_client)
    no_alerts(s)


# ---- Range marker FULL_BODY ---------------------------------------------

ETAG = '"v1"'


@pytest.mark.parametrize("rng", ["bytes=100-199", "bytes=-50"],
                         ids=["mid", "suffix"])
@pytest.mark.parametrize("kind", ["cache", "force_ranges"])
def test_range_full_body_marker(itap, kind, rng):
    """a Range nginx answers from the upstream's 200 (a cacheable MISS,
    or an uncached response under proxy_force_ranges): the NOTIFY
    carries FULL_BODY and the full upstream length in content-length
    and body-len, the BODY frames carry the body from byte 0 and the tap
    ends LAST; the client gets the same 206 window as through
    xngin_response off, and the cacheable response is stored whole"""
    body = body_of(SMALL)
    loc, twin, hdrs = (("/t/", "/f/", RANGES) if kind == "cache"
                       else ("/r/", "/rf/", NOCC))
    locs = (loc, twin, "/o/") if kind == "cache" else (loc, twin)
    be, s = itap(_routes("m", _reply(body, headers=hdrs), *locs))
    want = _get(s.listen_port, f"{twin}m?k=x", {"Range": rng})
    assert want[0] == 206 and want[3] == b"", want[:2]
    st, hd, got, tail = _get(s.listen_port, f"{loc}m?k=m", {"Range": rng})
    assert (st, _cmp(hd), got, tail) == (want[0], _cmp(want[1]), want[2],
                                         want[3])

    rs = _ended(s, f"{loc}m")
    _check_tap(rs, body)
    _check_full_body(rs[0], body)
    assert rs[0]["status"] == 206, brief(rs)
    assert rs[0]["content_type"] == "text/html", rs[0]
    if kind == "cache":
        assert _observed(s, "m", body) == "HIT"
    no_alerts(s)


def test_range_full_body_over_cap(itap):
    """a window past the cap on a cacheable MISS: the agent gets the
    upstream body from byte 0 up to the cap (LAST|TRUNCATED), not the
    client's window, under FULL_BODY with the full length"""
    body = body_of(BIG)
    be, s = itap(_routes("m", _reply(body, headers=RANGES), "/t/", "/o/"))
    rng = f"bytes={2 * CAP}-{2 * CAP + 99}"
    st, hd, got, tail = _get(s.listen_port, "/t/m?k=m", {"Range": rng})
    assert st == 206 and got == body[2 * CAP:2 * CAP + 100], (st, hd)
    rs = _ended(s, "/t/m")
    _check_tap(rs, body)
    _check_full_body(rs[0], body)
    assert _observed(s, "m", body) == "HIT"
    no_alerts(s)


@pytest.mark.parametrize("kind", ["cache", "force_ranges"])
def test_range_multi_full_body(itap, kind):
    """a multi-range request on a live upstream's 200.  nginx ranges a
    cacheable MISS or a proxy_force_ranges response as a single range
    only (r->single_range), so it answers 200 with the whole body: the
    tap carries it with the full length and no marker, and the client
    gets what it gets through xngin_response off.  No tree tested
    (nginx, Angie, freenginx) answers a multipart 206 here"""
    body = body_of(SMALL)
    loc, twin, hdrs = (("/t/", "/f/", RANGES) if kind == "cache"
                       else ("/r/", "/rf/", NOCC))
    rng = "bytes=0-9,100-199"
    be, s = itap(_routes("m", _reply(body, headers=hdrs), loc, twin))
    want = _get(s.listen_port, f"{twin}m?k=x", {"Range": rng})
    assert want[0] == 200 and want[2] == body and want[3] == b"", want[:2]
    st, hd, got, tail = _get(s.listen_port, f"{loc}m?k=m", {"Range": rng})
    assert (st, _cmp(hd), got, tail) == (want[0], _cmp(want[1]), want[2],
                                         want[3])

    rs = _ended(s, f"{loc}m")
    _check_tap(rs, body)
    r = rs[0]
    assert r["status"] == 200 and r["content_type"] == "text/html", r
    assert not r["full_body"], brief(rs)
    assert r["content_length"] == r["body_len"] == len(body), r
    no_alerts(s)


def test_range_upstream_206_no_marker(itap):
    """the upstream answers the client's Range itself (uncached, Range
    forwarded): its 206 is the whole upstream body, tapped as before
    with the window's length and no marker"""
    body = body_of(SMALL)
    win = body[100:200]
    rh = dict(NOCC, **{"Content-Range": f"bytes 100-199/{len(body)}"})
    be, s = itap({"/u/p": _reply(win, headers=rh, status=206)})
    st, hd, got, tail = _get(s.listen_port, "/u/p",
                             {"Range": "bytes=100-199"})
    assert st == 206 and got == win and tail == b"", (st, hd)
    assert be.req_headers[-1].get("range") == "bytes=100-199"
    rs = _ended(s, "/u/p")
    _check_tap(rs, win)
    r = rs[0]
    assert not r["full_body"], brief(rs)
    assert r["content_length"] == r["body_len"] == len(win), r
    no_alerts(s)


@pytest.mark.parametrize("kind", ["cache", "force_ranges"])
def test_range_if_range_mismatch_no_marker(itap, kind):
    """If-Range names another entity tag: nginx ignores the Range and
    sends the whole 200.  No marker; the NOTIFY carries the full length
    (the tap sees the upstream body under the input tap)"""
    body = body_of(SMALL)
    loc, twin, hdrs = (("/t/", "/f/", RANGES) if kind == "cache"
                       else ("/r/", "/rf/", NOCC))
    hdrs = dict(hdrs, ETag=ETAG)
    req = {"Range": "bytes=100-199", "If-Range": '"v2"'}
    be, s = itap(_routes("m", _reply(body, headers=hdrs), loc, twin))
    want = _get(s.listen_port, f"{twin}m?k=x", req)
    assert want[0] == 200 and want[2] == body, want[:2]
    st, hd, got, tail = _get(s.listen_port, f"{loc}m?k=m", req)
    assert (st, _cmp(hd), got, tail) == (want[0], _cmp(want[1]), want[2],
                                         want[3])
    rs = _ended(s, f"{loc}m")
    _check_tap(rs, body)
    r = rs[0]
    assert not r["full_body"], brief(rs)
    assert r["content_length"] == r["body_len"] == len(body), r
    no_alerts(s)


@pytest.mark.parametrize("rng", ["bytes=100-199", "bytes=0-9,100-199"],
                         ids=["single", "multi"])
def test_range_unbuffered_force_ranges_window(itap, rng):
    """proxy_force_ranges under proxy_buffering off: no upstream input
    tap, so no marker.  A 206 is tapped as the client's window with no
    length, as before; a multi-range request gets a 200 (nginx ranges a
    single range only there), tapped whole, still without a length (the
    NOTIFY is built before the range filter decides)"""
    body = body_of(SMALL)
    unb = "proxy_force_ranges on; proxy_buffering off; "
    be, s = itap(_routes("m", _reply(body, headers=NOCC), "/rb/", "/rbf/"),
                 locs_more=(f"location /rb/ {{ {TAP}{unb} @PP@ }}\n"
                            f"        location /rbf/ {{ {OFF}{unb} "
                            "@PP@ }\n"))
    want = _get(s.listen_port, "/rbf/m", {"Range": rng})
    assert want[0] in (200, 206) and want[3] == b"", want[:2]
    st, hd, got, tail = _get(s.listen_port, "/rb/m", {"Range": rng})
    assert (st, _cmp(hd), got, tail) == (want[0], _cmp(want[1]), want[2],
                                         want[3])
    assert st == (206 if rng == "bytes=100-199" else 200), (st, hd)
    rs = _ended(s, "/rb/m")
    _check_tap(rs, got)
    r = rs[0]
    assert not r["full_body"], brief(rs)
    assert r["content_length"] is None and r["body_len"] is None, r
    no_alerts(s)


# ---- other pipe-based upstream modules ----------------------------------

PIPE_MODS = ["fastcgi", "scgi", "uwsgi"]


def _dbg_opt(tmp_path):
    """(path, main_more) for a debug error_log, (None, "") without a
    debug build: the hook counts are checked where the build has them"""
    if not nginx_built_with("--with-debug"):
        return None, ""
    dbg = tmp_path / "debug.log"
    return dbg, f"error_log {dbg} debug;\n"


def _check_hooks(dbg, want=(1, 1)):
    if dbg is not None:
        assert _hooks(dbg) == want


@pytest.fixture
def ptap(stack, tmp_path):
    """make(mod, routes, main_more, keep) -> (responder, stack): the
    itap locations for a fastcgi, scgi or uwsgi upstream (the harness
    FastCGI or SCGI/uwsgi responder), sendfile on:
      /t/  async tap, cached (zone pc, key $arg_k)
      /f/  xngin_response off, cached
      /o/  observer without xngin, cached
      /u/  async tap, uncached, small buffers (spills)
      /uf/ xngin_response off, uncached, small buffers
    keep: fastcgi_keep_conn on, through an upstream block with
    keepalive.  s.slow_port as in itap"""
    made = []

    def make(mod, routes, main_more="", keep=False):
        if not stacklib.HAVE_CACHE and any(
                k.startswith(("/t/", "/f/", "/o/")) for k in routes):
            pytest.skip("nginx built without the http cache")
        h = (FcgiResponder(routes) if mod == "fastcgi"
             else CgiResponder(routes, mod))
        be = RawBackend({"*": h}, proto="raw")
        made.append(be)
        addr = be.addr
        main = (f"{mod}_cache_path {tmp_path}/pc levels=1 keys_zone=pc:4m "
                "max_size=1g use_temp_path=off;\n"
                if stacklib.HAVE_CACHE else "")
        main += f"    {mod}_temp_path {tmp_path}/ptemp;\n    {main_more}"
        pp = f"{mod}_param REQUEST_URI $request_uri; "
        if keep:
            main += f"upstream pk {{ server {addr}; keepalive 4; }}\n"
            addr = "pk"
            pp += "fastcgi_keep_conn on; "
        pp += f"{mod}_pass {addr};"
        cache = (f"{mod}_cache pc; {mod}_cache_key $arg_k; "
                 "add_header X-Cache $upstream_cache_status always; ")
        spill = (f"{mod}_buffers 4 4k; {mod}_buffer_size 4k; "
                 f"{mod}_temp_file_write_size 8k; ")
        locs = ""
        if stacklib.HAVE_CACHE:
            locs = (f"location /t/ {{ {TAP}{cache} {pp} }}\n"
                    f"        location /f/ {{ {OFF}{cache} {pp} }}\n"
                    f"        location /o/ {{ {cache} {pp} }}\n        ")
        locs += (f"location /u/ {{ {TAP}{spill} {pp} }}\n"
                 f"        location /uf/ {{ {OFF}{spill} {pp} }}\n"
                 "        location = /status { xngin_status; }\n")
        slow = stacklib.free_port()
        s = stack(agents_rules=[{"default": {"action": "allow"}}],
                  srv_extra=f"sendfile on; listen {slow} sndbuf=32k; ",
                  main_extra=main, group_extra="send_queue 16m;",
                  loc_blocks=locs).start()
        s.slow_port = slow
        return h, s

    yield make
    for be in made:
        be.stop()


def _same(got, want):
    """two (status, headers, body, tail) client answers are the same"""
    assert (got[0], _cmp(got[1]), got[2], got[3]) == \
        (want[0], _cmp(want[1]), want[2], want[3]), (got[:2], want[:2])


@pytest.mark.parametrize("size", [SMALL, BIG], ids=["256k", "3m"])
@pytest.mark.parametrize("cl", [True, False], ids=["cl", "nocl"])
@pytest.mark.parametrize("mod", PIPE_MODS)
def test_pipe_module_miss_tapped(ptap, tmp_path, mod, cl, size):
    """a cacheable fastcgi/scgi/uwsgi MISS, with a Content-Length or
    without (fastcgi: the body ends at the empty STDOUT, scgi/uwsgi: at
    the close): the tap moves to the upstream input, the agent has the
    body up to the cap and the tap ends LAST (LAST|TRUNCATED only at
    the cap); the client gets what it gets through xngin_response off
    and the response is stored"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(size)
    h, s = ptap(mod, _routes("m", _reply(body, cl=cl), "/t/", "/f/", "/o/"),
                main_more=main)
    want = _get(s.listen_port, "/f/m?k=x")
    got = _get(s.listen_port, "/t/m?k=m")
    assert got[0] == 200 and got[1].get("x-cache") == "MISS", got[:2]
    assert got[2] == body and got[3] == b""
    _same(got, want)

    _check_tap(_ended(s, "/t/m"), body)
    assert group_stat(s)["tap_trunc"] == int(size > CAP)
    assert _observed(s, "m", body) == "HIT"
    _check_hooks(dbg)
    no_alerts(s)


@pytest.mark.parametrize("cl", [True, False], ids=["cl", "nocl"])
@pytest.mark.parametrize("mod", PIPE_MODS)
def test_pipe_module_spill_full_cap(ptap, tmp_path, mod, cl):
    """an uncached fastcgi/scgi/uwsgi body over the cap for a client
    that reads nothing: nginx spills it to the temp path, and the agent
    has the whole cap (LAST|TRUNCATED) before the client has read a
    byte.  The client then gets what it gets through xngin_response
    off"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(BIG)
    h, s = ptap(mod, _routes("p", _reply(body, headers=NOCC, cl=cl),
                             "/u/", "/uf/"), main_more=main)
    t0 = time.time()

    def wait():
        wait_stats(s.agents[0], lambda x: any(
            "/u/p" in (r.get("uri") or "")
            and (r["len"] >= CAP or r["last"] or r["aborted"])
            for r in x["res_streams"]), 10)
        return res_streams(s.agents[0], "/u/p"), time.time() - t0

    (rs, took), *got = _stalled_get(s.slow_port, "/u/p", wait)
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["len"] == CAP and r["sha"] == sha(body[:CAP]), (brief(rs),
                                                             took)
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert took < 10, took
    assert got[0] == 200 and got[2] == body and got[3] == b""
    _, *want = _stalled_get(s.slow_port, "/uf/p", lambda: time.sleep(0.5))
    _same(got, want)
    assert group_stat(s)["tap_trunc"] == 1
    _check_hooks(dbg)
    no_alerts(s)


@pytest.mark.parametrize("rec", [(8192, True), (1001, True), (1000, False)],
                         ids=["8k", "1001_padded", "1000_unpadded"])
@pytest.mark.parametrize("cl", [True, False], ids=["cl", "nocl"])
def test_fastcgi_keep_conn_ends_at_end_request(ptap, tmp_path, cl, rec):
    """fastcgi_keep_conn on, through an upstream keepalive block: the
    responder sends the body and the empty STDOUT, holds END_REQUEST
    back until the test has looked at the tap and keeps the connection
    open after it.  On a kept connection the response ends at
    END_REQUEST, not at the empty STDOUT or a close: the tap is still
    open while END_REQUEST is held back, then ends LAST with the body
    and nothing of the records after it.  The next request on the same
    connection is tapped the same way, and the connection is reused as
    through xngin_response off.
    rec: STDOUT record size and padding; nginx's fastcgi filter keeps
    p->length at the bytes it still wants across record, padding and
    read boundaries, never 0 before END_REQUEST"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(SMALL)
    # END_REQUEST waits on the gate (30 s at most); set, it goes out at
    # once, as for the reference fetch and the second request
    gate = threading.Event()
    gate.set()
    rt = _reply(body, headers=NOCC, cl=cl, end_delay=30, end_gate=gate,
                record=rec[0], pad=rec[1], chunk=3000)
    h, s = ptap("fastcgi", _routes("k", rt, "/u/", "/uf/"), main_more=main,
                keep=True)
    want = _get(s.listen_port, "/uf/k")
    assert want[0] == 200 and want[2] == body and want[3] == b"", want[:2]

    gate.clear()
    try:
        join = _bg(_get, s.listen_port, "/u/k?n=1")
        end = time.time() + 5
        while len(h.held) < 2 and time.time() < end:
            time.sleep(0.05)
        assert len(h.held) == 2, h.held
        # every full frame of the body reaches the agent; the tap's last
        # partial frame goes out only at its end.  Then give nginx time
        # to read the empty STDOUT (an absence check: nothing later to
        # wait on while END_REQUEST is held) and look at a fresh
        # snapshot
        wait_notify(s, "/u/k")
        full = len(body) - len(body) % FRAME_PAYLOAD
        wait_stats(s.agents[0], lambda x: any(
            "/u/k" in (r.get("uri") or "") and r["len"] >= full
            for r in x["res_streams"]))
        time.sleep(0.5)
        rs = [r for r in s.agents[0].fresh_stats()["res_streams"]
              if "/u/k" in (r.get("uri") or "")]
        assert h.done == ["/uf/k"], h.done      # END_REQUEST still held
        assert len(rs) == 1 and rs[0]["len"] >= full, brief(rs)
        assert not rs[0]["last"] and not rs[0]["aborted"], brief(rs)
    finally:
        gate.set()
    _same(join(), want)
    _check_tap(_ended(s, "/u/k"), body)

    _same(_get(s.listen_port, "/u/k?n=2"), want)
    rs = _ended(s, "/u/k", n=2)
    assert len(rs) == 2, brief(rs)
    for r in rs:
        _check_tap([r], body)
    assert h.conns == 1 and len(h.requests) == 3, (h.conns, h.requests)
    _check_hooks(dbg, (2, 2))
    no_alerts(s)


def test_fastcgi_close_short_of_declared_truncated(ptap, tmp_path):
    """fastcgi without keep_conn: the responder declares a Content-Length,
    sends part of the body and closes the connection, without the empty
    STDOUT or END_REQUEST.  nginx keeps the pipe length at -1 without
    keep_conn and takes the close as the end of the fetch; the tap has
    fewer bytes than declared, so it ends LAST|TRUNCATED (reason file)
    with them, never a plain LAST.  The client gets what it gets
    through xngin_response off"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(SMALL)
    short = 100000
    h, s = ptap("fastcgi", _routes("c", _reply(body, headers=NOCC,
                                               short=short),
                                   "/u/", "/uf/"), main_more=main)
    want = _head_rest(s.listen_port, "/uf/c")
    got = _head_rest(s.listen_port, "/u/c")
    assert (got[0], _cmp(got[1]), got[2]) == (want[0], _cmp(want[1]),
                                              want[2]), (got[:2], want[:2])
    assert got[0] == 200 and got[1].get("content-length") == str(SMALL)
    assert got[2] == body[:short], len(got[2])

    rs = _ended(s, "/u/c")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert r["len"] == short and r["sha"] == sha(body[:short]), brief(rs)
    g = group_stat(s)
    assert (g["tap_trunc"], g["tap_trunc_file"]) == (1, 1), g
    _check_hooks(dbg)
    no_alerts(s)


# an empty STDOUT record header with protocol version 2
FCGI_BAD = bytes([2]) + fcgi_record(FCGI_STDOUT, 1)[1:]


@pytest.mark.parametrize("size", [1000, 100000], ids=["preread", "pipe"])
def test_fastcgi_malformed_record_at_close_aborts(ptap, tmp_path, size):
    """fastcgi without keep_conn and without a Content-Length: the
    responder sends a body, then a record header with protocol version
    2, and closes the connection.  nginx keeps the pipe length at -1,
    so it passes the last, part-filled buffer to the FastCGI filter
    only after the close (upstream_eof); the filter rejects the header,
    and nginx fails the fetch (logs the version, cuts the client's
    response) without an upstream error.  The tap ends ABORT with a
    prefix of the body, never a plain LAST.  preread: the whole reply
    in nginx's header buffer; pipe: most of the body in full buffers
    the tap copies before it.  The client gets what it gets through
    xngin_response off"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(size)
    rt = _reply(body, headers=NOCC, cl=False, short=size, tail=FCGI_BAD)
    # the bad header lies inside the last 4k buffer (fastcgi_buffer_size
    # and fastcgi_buffers of /u/), which never fills: nginx passes it to
    # the filter only after the close
    assert len(encode_stdout(rt)) % 4096 >= len(FCGI_BAD)
    h, s = ptap("fastcgi", _routes("b", rt, "/u/", "/uf/"), main_more=main)
    # how much of the body nginx wrote before the failed read is up to
    # the upstream reads' timing, with or without the tap: each answer
    # is a cut chunked 200, or nothing when nginx wrote no body
    for path in ("/uf/b", "/u/b"):
        st, hd, got, done = _cut_reply(s.listen_port, path)
        assert st in (None, 200) and not done, (path, st, hd)
        assert st is None or "content-length" not in hd, (path, hd)
        assert body.startswith(got), (path, len(got))
        if size < 4096:             # the filter failed on its only buf
            assert got == b"", (path, len(got))
    log = s.error_log()
    if dbg is not None:         # the debug log takes the main error_log
        log += dbg.read_text(errors="replace")
    assert "upstream sent unsupported FastCGI protocol version: 2" in log

    rs = _ended(s, "/u/b")
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["aborted"] and not r["last"], brief(rs)
    assert r["len"] < size, brief(rs)
    if size > 2 * FRAME_PAYLOAD:       # full frames reach the agent
        assert r["len"] > 0 and r["sha"] == sha(body[:r["len"]]), brief(rs)
    assert group_stat(s)["tap_trunc"] == 0
    _check_hooks(dbg)
    no_alerts(s)


@pytest.mark.parametrize("loc", ["/t/", "/u/"], ids=["cached", "uncached"])
@pytest.mark.parametrize("mod", PIPE_MODS)
def test_pipe_module_over_declared_length(ptap, tmp_path, mod, loc):
    """the upstream sends 200 KB under Content-Length: 100000, in one
    write: nginx cuts the body at the declared length (scgi and uwsgi
    in the shared copy filter, fastcgi in its own), the tap carries
    the declared bytes and ends LAST, and the client gets what it gets
    through xngin_response off.  The cacheable one is stored with the
    declared bytes"""
    body = body_of(200_000)
    n = 100_000
    twin = "/f/" if loc == "/t/" else "/uf/"
    rt = _reply(body, headers=CC if loc == "/t/" else NOCC, declared=n,
                chunk=1 << 20)
    h, s = ptap(mod, _routes("l", rt, loc, twin, "/o/"))
    want = _get(s.listen_port, f"{twin}l?k=x")
    got = _get(s.listen_port, f"{loc}l?k=l")
    assert got[0] == 200 and got[1].get("content-length") == str(n), got[:2]
    assert got[2] == body[:n] and got[3] == b""
    _same(got, want)

    _check_tap(_ended(s, f"{loc}l"), body[:n])
    if loc == "/t/":
        assert _observed(s, "l", body[:n]) == "HIT"
    assert "upstream sent more data than specified" in s.error_log()
    assert group_stat(s)["tap_trunc"] == 0
    no_alerts(s)


# ---- HTTP/2 and HTTP/3 upstreams (proxy_http_version 2, 3) -------------

@functools.lru_cache(maxsize=None)
def _has_proxy_v(ver):
    """this nginx takes proxy_http_version `ver`: 2 in nginx 1.29.4+
    with HTTP/2, 3 in Angie with HTTP/3.  Angie parses "3" without
    HTTP/3 too, so 3 also needs the http_v3 module (listen quic)"""
    if ver == 3 and not stacklib.HAVE_H3:
        return False
    d = tempfile.mkdtemp(prefix="xngin-pv-")
    try:
        os.mkdir(os.path.join(d, "logs"))
        conf = os.path.join(d, "nginx.conf")
        scheme = "https" if ver == 3 else "http"
        with open(conf, "w") as f:
            # nginx -t binds the listen sockets
            f.write("events {}\nhttp { server { listen 127.0.0.1:%d; "
                    "location / { proxy_http_version %d; "
                    "proxy_pass %s://127.0.0.1:1; } } }\n"
                    % (stacklib.free_port(), ver, scheme))
        out = subprocess.run([stacklib.NGINX_BIN, "-t", "-p", d, "-c", conf],
                             capture_output=True, text=True, timeout=30)
        return out.returncode == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _vlocs(p, tok):
    """the tap, twin, observer and spill locations under /<p>*/ that
    proxy through `tok` (@H2@ or @H3@).  A cache entry keeps the
    upstream's response head as received, so an entry stored from an
    HTTP/2 or HTTP/3 upstream is read through such locations only: the
    observer speaks the same version to the upstream.  The cached ones
    only where the build has the http cache"""
    locs = (f"location /{p}u/ {{ {TAP}{SPILL} {tok} }}\n"
            f"        location /{p}uf/ {{ {OFF}{SPILL} {tok} }}\n")
    if stacklib.HAVE_CACHE:
        locs += (f"        location /{p}/ {{ {TAP}{CACHE} {tok} }}\n"
                 f"        location /{p}f/ {{ {OFF}{CACHE} {tok} }}\n"
                 f"        location /{p}o/ {{ {CACHE} {tok} }}\n")
    return locs


@pytest.fixture(params=["h2", "h3"])
def vtap(itap, request):
    """make(routes, main_more) -> (backend, stack) over an HTTP/2 (h2,
    locations /h*/) or HTTP/3 (h3, locations /q*/; Angie) upstream;
    make.p is the location prefix"""
    v = request.param
    if not _has_proxy_v(int(v[1])):
        pytest.skip(f"nginx without proxy_http_version {v[1]}")
    p = "h" if v == "h2" else "q"
    locs = _vlocs(p, f"@{v.upper()}@")

    def make(routes, main_more=""):
        return itap(routes, main_more=main_more, locs_more=locs,
                    **{v: True})

    make.p = p
    return make


@pytest.mark.parametrize("size", [SMALL, BIG], ids=["256k", "3m"])
@pytest.mark.parametrize("mode", ["cl", "chunked"])
def test_h2h3_upstream_miss_tapped(vtap, tmp_path, mode, size):
    """a cacheable MISS from an HTTP/2 or HTTP/3 upstream (DATA frames,
    with a content-length or without): the tap moves to the upstream
    input, the agent has the body up to the cap and the tap ends LAST at
    the stream's end (LAST|TRUNCATED only at the cap); the client gets
    what it gets through xngin_response off and the response is stored"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(size)
    p = vtap.p
    be, s = vtap(_routes("m", _reply(body, mode=mode), f"/{p}/",
                         f"/{p}f/", f"/{p}o/"), main_more=main)
    want = _get(s.listen_port, f"/{p}f/m?k=x")
    got = _get(s.listen_port, f"/{p}/m?k=m")
    assert got[0] == 200 and got[1].get("x-cache") == "MISS", got[:2]
    assert got[2] == body and got[3] == b""
    _same(got, want)

    _check_tap(_ended(s, f"/{p}/m"), body)
    assert group_stat(s)["tap_trunc"] == int(size > CAP)
    assert _observed(s, "m", body, f"/{p}o/") == "HIT"
    _check_hooks(dbg)
    no_alerts(s)


@pytest.mark.parametrize("mode", ["cl", "chunked"])
def test_h2h3_upstream_spill_full_cap(vtap, tmp_path, mode):
    """an uncached body over the cap from an HTTP/2 or HTTP/3 upstream,
    for a client that reads nothing: the agent has the whole cap
    (LAST|TRUNCATED) before the client has read a byte; the client then
    gets what it gets through xngin_response off"""
    dbg, main = _dbg_opt(tmp_path)
    body = body_of(BIG)
    p = vtap.p
    be, s = vtap(_routes("p", _reply(body, headers=NOCC, mode=mode),
                         f"/{p}u/", f"/{p}uf/"), main_more=main)
    t0 = time.time()

    def wait():
        wait_stats(s.agents[0], lambda x: any(
            f"/{p}u/p" in (r.get("uri") or "")
            and (r["len"] >= CAP or r["last"] or r["aborted"])
            for r in x["res_streams"]), 10)
        return res_streams(s.agents[0], f"/{p}u/p"), time.time() - t0

    (rs, took), *got = _stalled_get(s.slow_port, f"/{p}u/p", wait)
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    assert r["len"] == CAP and r["sha"] == sha(body[:CAP]), (brief(rs),
                                                             took)
    assert r["last"] and r["trunc"] and not r["aborted"], brief(rs)
    assert took < 10, took
    assert got[0] == 200 and got[2] == body and got[3] == b""
    _, *want = _stalled_get(s.slow_port, f"/{p}uf/p",
                            lambda: time.sleep(0.5))
    _same(got, want)
    _check_hooks(dbg)
    no_alerts(s)


# ---- tap staging pkts ---------------------------------------------------
#
# The BODY frame a tap fills across calls (here: one call per upstream
# read) sits in a pkt from the conn's freelist size classes, which
# double from 512 to 16384 bytes (the 32-byte headroom included).  With
# a declared length the first pkt of a frame takes the class for the
# declared remainder of the frame at once; without one it takes the
# class for the bytes at hand and moves to a larger class when the next
# bytes do not fit.  The debug log names each pkt: its class, the
# payload bytes it was taken for and the bytes moved from the old one.

STAGED = re.compile(rb"xngin: tap pkt (\d+) for (\d+) bytes, (\d+) moved")
PKT_CLASSES = (512, 1024, 2048, 4096, 8192, 16384)
HEADROOM = 32
FRAME_PAYLOAD = 16384 - HEADROOM    # the stub's max-frame-size less slack
# an uncached tap with the default proxy buffers: the body stays in
# memory, and the pipe hands the tap one upstream read per call
# /gn/: proxy_buffering off, the body filter's source, a flushed frame
# per upstream read
STAGE_LOCS = (f"location /g/ {{ {TAP} @PP@ }}\n"
              f"        location /gf/ {{ {OFF} @PP@ }}\n"
              f"        location /gn/ {{ {TAP} proxy_buffering off; @PP@ }}\n"
              f"        location /gnf/ {{ {OFF} proxy_buffering off; @PP@ }}\n")


def _class_of(n):
    """the smallest pkt class that holds n payload bytes"""
    return next(c for c in PKT_CLASSES if c >= n + HEADROOM)


def _staged(dbg, start):
    """[(pkt class, bytes it was taken for, bytes moved)] in the debug
    log past offset start"""
    with open(dbg, "rb") as f:
        f.seek(start)
        return [tuple(map(int, m)) for m in STAGED.findall(f.read())]


def _check_staged(pkts, frame=FRAME_PAYLOAD):
    """every pkt is the smallest class for its bytes: an idle tap holds
    under twice its bytes plus the headroom, or the smallest class"""
    assert pkts, "no tap pkt in the debug log"
    for cap, need, moved in pkts:
        assert 0 < need <= frame, pkts
        assert cap == _class_of(need), pkts
        assert cap == PKT_CLASSES[0] or cap < 2 * (need + HEADROOM), pkts
        assert moved < need, pkts


def _declared_pkts(n, frame=FRAME_PAYLOAD):
    """the pkts of an n-byte body with a declared length: one per frame,
    the class for the frame's bytes, nothing moved"""
    out = []
    while n:
        k = min(n, frame)
        out.append((_class_of(k), k, 0))
        n -= k
    return out


def _staging_run(itap, tmp_path, body, headers, mode, loc="/g/",
                 rules=None):
    """body from the backend in paced 4000-byte writes through the tap
    (loc) and its twin (/gf/, /gnf/): the client gets the same bytes,
    the agent the whole body (LAST); the tap's pkts"""
    dbg, main = _dbg(tmp_path)
    rt = _reply(body, headers=headers, mode=mode, chunk=4000, pace=0.02)
    twin = loc.rstrip("/") + "f/"
    be, s = itap(_routes("b", rt, loc, twin), main_more=main,
                 locs_more=STAGE_LOCS, rules=rules)
    want = _get(s.listen_port, f"{twin}b")
    r0 = dbg.stat().st_size
    got = _get(s.listen_port, f"{loc}b")
    assert got[0] == 200 and got[2] == body and got[3] == b""
    _same(got, want)
    _check_tap(_ended(s, f"{loc}b"), body)
    no_alerts(s)
    return _staged(dbg, r0)


@pytest.mark.parametrize("size", [300, 40000])
def test_staging_declared_length_takes_frame_class(itap, tmp_path, size):
    """a Content-Length body over several upstream reads: each frame's
    pkt is the class for the declared remainder of the frame, taken at
    once on the frame's first bytes; nothing is moved"""
    body = body_of(size)
    pkts = _staging_run(itap, tmp_path, body, NOCC, "cl")
    _check_staged(pkts)
    assert pkts == _declared_pkts(size), pkts


@pytest.mark.parametrize("size", [300, 16000, 40000])
def test_staging_chunked_grows_by_class(itap, tmp_path, size):
    """a chunked body over several upstream reads: a pkt holds the bytes
    at hand in the smallest class for them and moves to a larger class
    when the next read does not fit; the agent gets the same bytes"""
    body = body_of(size)
    pkts = _staging_run(itap, tmp_path, body, NOCC, "chunked")
    _check_staged(pkts)
    if size > 4000:
        assert any(moved for _, _, moved in pkts), pkts
    else:
        assert pkts == [(512, size, 0)], pkts


@pytest.mark.parametrize("mode", ["cl", "chunked"])
def test_staging_gzip_upstream_body(itap, tmp_path, mode):
    """an upstream gzip body (Content-Encoding: gzip, about 16 KiB
    compressed): the tap carries the compressed bytes as the upstream
    sent them, staged like any other body"""
    body = gzip.compress(random.Random(7).randbytes(16000), mtime=0)
    headers = dict(NOCC, **{"Content-Encoding": "gzip"})
    pkts = _staging_run(itap, tmp_path, body, headers, mode)
    _check_staged(pkts)
    if mode == "cl":
        assert pkts == _declared_pkts(len(body)), pkts
    else:
        assert any(moved for _, _, moved in pkts), pkts


@pytest.mark.parametrize("mode", ["cl", "chunked"])
def test_staging_flushed_frames_hold_bytes_at_hand(itap, tmp_path, mode):
    """proxy_buffering off: every upstream read is flushed and sends a
    frame of what came, declared length or not, so each pkt is the
    class for the bytes at hand (at most one 4 KiB proxy buffer here),
    not for the declared rest of a frame"""
    body = body_of(40000)
    pkts = _staging_run(itap, tmp_path, body, NOCC, mode, loc="/gn/")
    _check_staged(pkts)
    assert max(cap for cap, _, _ in pkts) <= 8192, pkts


@pytest.mark.parametrize("mode", ["cl", "chunked"])
def test_staging_small_agent_frame(itap, tmp_path, mode):
    """an agent that announces max-frame-size 4096: a frame carries at
    most 4096 bytes less the slack, and its pkt is the class for those
    (4096 at most), with or without a declared length; the agent gets
    the same bytes"""
    frame = 4096 - HEADROOM
    body = body_of(40000)
    rules = {"default": {"action": "allow"},
             "hello_seq": [{"max_frame": 4096}] * 16}
    pkts = _staging_run(itap, tmp_path, body, NOCC, mode, rules=rules)
    _check_staged(pkts, frame)
    assert max(cap for cap, _, _ in pkts) <= 4096, pkts
    if mode == "cl":
        assert pkts == _declared_pkts(len(body), frame), pkts
