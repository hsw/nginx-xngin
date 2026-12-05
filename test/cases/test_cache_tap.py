"""Response inspection on proxied responses served from proxy_cache, with
sendfile on.

Async mode (`xngin_response async`): a tapped upstream response is read
into memory, so the agent gets the whole body up to the cap even where
nginx would otherwise hand it on as file bufs (a cacheable MISS, a body
spilled to a temp file).  Plain HTTP/1.1, HTTP/2 over TLS and kTLS.
Static files keep sendfile: the tap does not read them.

An async location does not tap a response served from the cache file (a
HIT or a STALE answer): it was inspected when it was fetched.
`xngin_response_cached on` taps those too, read into memory like a MISS.
A local body reached by an internal redirect from a cached response is
not a cached body and is tapped as before.

Hold mode (`xngin_response on`): a cache HIT or a STALE answer of any
size is held, inspected in full and then released or denied as a whole.
A HIT is served from the cache file before the upstream module arms its
cleanup, so nothing about it may be read as "the upstream died".

What is stored: hold keeps a response out of the cache when it is not
inspected or denied before the cache commit (over the cap under
`xngin_res_oversize pass`, the fail policy, an early DENY, the agent lost
mid-download).  A body verdict arrives after the commit, so an allowed or
denied whole body is stored, and a HIT through hold is inspected again.
An async tap never changes caching: a MISS whose tap timed out, was cut,
dropped or saw only a Range window is stored and its HITs are skipped.
Fills that never reach the filters (HEAD converted to GET, a 304 to a
conditional GET) are stored untapped.

The cache is filled through an observer location without xngin that
shares the zone and the key (`$arg_k`), so the request on the hold
location is the only one the agent sees; the same observer tells whether
a response was stored (HIT) or not (MISS).
"""

import functools
import hashlib
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import pytest

import stacklib
from resp_tap_util import (Backend, group_stat, raw_get, res_streams,
                           wait_stats)

SIZES = {"4k": 4096, "64k": 65536, "1m": 1048576}

RULES = {"default": {"action": "allow"}, "rules": [],
         "res_rules": [{"match": {"body_contains": "DENYME"},
                        "verdict": {"action": "deny", "status": 403,
                                    "reason": "leak"}},
                       # denied on the NOTIFY, before any body byte
                       {"match": {"uri_contains": "/early"},
                        "verdict": {"action": "deny", "status": 403,
                                    "reason": "early"},
                        "behavior": {"early": True}}]}

CC = {"Content-Type": "text/html", "Cache-Control": "max-age=600"}


def hold(fail="close", cap="2m"):
    return ("xngin_enable on; xngin_group waf; xngin_response on; "
            f"xngin_res_body_max {cap}; xngin_timeout 8s; "
            f"xngin_fail {fail}; proxy_cache_use_stale updating; "
            "proxy_cache_background_update on; ")


HOLD = hold()
CACHE = ("proxy_cache cm; proxy_cache_key $arg_k; sendfile on; "
         "add_header X-Cache $upstream_cache_status always; ")
TAP = ("xngin_group waf; xngin_response async; xngin_res_body_max 64k; "
       "xngin_timeout 8s; ")
CAP = 65536
# a stale entry is answered from the cache file while a background
# subrequest refreshes it
STALE = ("proxy_cache_use_stale updating; "
         "proxy_cache_background_update on; ")
SENTINEL = {"headers": {"Content-Type": "text/html"}, "body": b"zz"}

PROTOS = ["h1", "h2tls"]
TAP_PROTOS = ["h1", "h2tls", "h1ktls", "h2ktls"]


def body_of(n, tag=b""):
    head = b"<html>" + tag
    pat = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
    out = head + pat * ((n - len(head)) // len(pat) + 1)
    return out[:n]


def sha(b):
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def cached(stack, tmp_path):
    """make(proto, routes, srv_more, main_more) -> (backend, stack), all
    locations proxy to the backend, the cached ones share zone cm and key
    $arg_k:
      /o/  observer without xngin (stores X-Accel-Redirect replies)
      /h/  hold, cached
      /hc/ hold, cached, xngin_response_cached on
      /t/  async tap, cached (xngin_response_cached inherited)
      /c/  async tap, cached, xngin_response_cached on
      /tf/ async tap, cached, xngin_response_cached off
      /u/  async tap, uncached (/u/z: a sentinel response)
      /s/  internal static files from s.www, async tap, sendfile on
      @st  static files under s.www by URI, async tap, sendfile on
      /n/  try_files to @nc: async tap, cached, directive inherited
      /ho/ hold, cached, xngin_fail open
      /hp/ hold, cached, xngin_res_body_max 64k (oversize pass)
      /tt/ async tap, cached, xngin_tap_timeout 300ms
      /tq/ async tap, cached, xngin_res_body_max 1m
    srv_more / main_more / group_more go to the server / http / group
    level; rules replaces the agent's rules"""
    made = []
    www = tmp_path / "www"
    www.mkdir()

    def make(proto, routes, srv_more="", main_more="", group_more="",
             rules=None):
        be = Backend({"/u/z": SENTINEL, **routes})
        made.append(be)
        port = be.port
        pp = f"proxy_pass http://127.0.0.1:{port};"
        tc = f"{TAP}{CACHE}{STALE}"
        locs = (f"location /o/ {{ {CACHE} "
                f"proxy_ignore_headers X-Accel-Redirect; {pp} }}\n"
                f"        location /h/ {{ {HOLD}{CACHE} {pp} }}\n"
                f"        location /hc/ {{ {HOLD}{CACHE} "
                f"xngin_response_cached on; {pp} }}\n"
                f"        location /t/ {{ {tc} {pp} }}\n"
                f"        location /c/ {{ {tc} xngin_response_cached on; "
                f"{pp} }}\n"
                f"        location /tf/ {{ {tc} xngin_response_cached off; "
                f"{pp} }}\n"
                f"        location /u/ {{ {TAP} sendfile on; {pp} }}\n"
                f"        location /s/ {{ internal; alias {www}/; "
                "types { text/html html; } "
                f"sendfile on; {TAP} }}\n"
                f"        location @st {{ root {www}; default_type "
                f"text/html; sendfile on; {TAP} }}\n"
                "        location /n/ { try_files /nonexistent @nc; }\n"
                f"        location @nc {{ {tc} {pp} }}\n"
                f"        location /ho/ {{ {hold('open')}{CACHE} {pp} }}\n"
                f"        location /hp/ {{ {hold(cap='64k')}{CACHE} "
                f"{pp} }}\n"
                f"        location /tt/ {{ {tc} xngin_tap_timeout 300ms; "
                f"{pp} }}\n"
                f"        location /tq/ {{ {tc.replace('64k', '1m')} "
                f"{pp} }}\n"
                "        location = /status { xngin_status; }\n")
        main = (f"proxy_cache_path {tmp_path}/cache levels=1 "
                "keys_zone=cm:4m max_size=1g use_temp_path=off;\n"
                f"    proxy_temp_path {tmp_path}/ptemp;\n    {main_more}")
        tls = proto != "h1"
        srv = "http2 on; " if proto.startswith("h2") else ""
        srv += srv_more
        if proto.endswith("ktls"):
            if not ssl_conf_command_ok():
                pytest.skip("ssl_conf_command not supported by the TLS "
                            "library (kTLS cannot be enabled)")
            srv += "ssl_conf_command Options KTLS;"
        s = stack(agents_rules=[rules or RULES], ssl=tls, srv_extra=srv,
                  main_extra=main, group_extra=group_more,
                  loc_blocks=locs).start()
        s.www = www
        return be, s

    yield make
    for be in made:
        be.close()


# ---- clients -----------------------------------------------------------

def _h1_frame(buf):
    """(status, headers, body, end offset) of the first message in buf,
    None while it is incomplete"""
    if b"\r\n\r\n" not in buf:
        return None
    head, _, rest = buf.partition(b"\r\n\r\n")
    hlen = len(head) + 4
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        k, v = ln.split(":", 1)
        hdrs[k.strip().lower()] = v.strip()
    if hdrs.get("transfer-encoding") == "chunked":
        body, pos = b"", 0
        while True:
            eol = rest.find(b"\r\n", pos)
            if eol < 0:
                return None
            n = int(rest[pos:eol].split(b";")[0], 16)
            if n == 0:
                if len(rest) < eol + 4:
                    return None
                return status, hdrs, body, hlen + eol + 4
            if len(rest) < eol + 2 + n + 2:
                return None
            body += rest[eol + 2:eol + 2 + n]
            pos = eol + 2 + n + 2
    n = int(hdrs.get("content-length", "0"))
    if len(rest) < n:
        return None
    return status, hdrs, rest[:n], hlen + n


def h1_get(port, path, on_done=None, timeout=10, tls=False):
    """one request with Connection: close, read until the server closes.
    Returns (status, headers, body, bytes after the message, seconds to
    close). on_done runs once the message is complete."""
    t0 = time.time()
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if tls:
        ctx = ssl._create_unverified_context()
        ctx.set_alpn_protocols(["http/1.1"])
        c = ctx.wrap_socket(c, server_hostname="localhost")
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
              "Connection: close\r\n\r\n".encode())
    buf, msg = b"", None
    try:
        while True:
            d = c.recv(1 << 18)
            if not d:
                break
            buf += d
            if msg is None:
                msg = _h1_frame(buf)
                if msg is not None and on_done:
                    on_done()
    except (socket.timeout, OSError):
        pass
    finally:
        c.close()
    elapsed = time.time() - t0
    msg = msg or _h1_frame(buf)
    assert msg is not None, buf[:300]
    status, hdrs, body, end = msg
    return status, hdrs, body, buf[end:], elapsed


def h2_get(port, path, on_done=None, timeout=10):
    """one request over HTTP/2 with TLS: (status, headers, body, b"",
    seconds to END_STREAM)"""
    h2c = pytest.importorskip("h2.connection")
    h2cfg = pytest.importorskip("h2.config")
    h2e = pytest.importorskip("h2.events")
    t0 = time.time()
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    ctx = ssl._create_unverified_context()
    ctx.set_alpn_protocols(["h2"])
    s = ctx.wrap_socket(raw, server_hostname="localhost")
    assert s.selected_alpn_protocol() == "h2"
    conn = h2c.H2Connection(config=h2cfg.H2Configuration(client_side=True))
    conn.initiate_connection()
    conn.increment_flow_control_window(1 << 24)
    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, [(":method", "GET"), (":path", path),
                            (":scheme", "https"),
                            (":authority", "localhost")], end_stream=True)
    s.sendall(conn.data_to_send())
    status, hdrs, body, done = 0, {}, b"", False
    try:
        while not done:
            d = s.recv(1 << 18)
            if not d:
                break
            for ev in conn.receive_data(d):
                if isinstance(ev, h2e.ResponseReceived):
                    for k, v in ev.headers:
                        k = k.decode() if isinstance(k, bytes) else k
                        v = v.decode() if isinstance(v, bytes) else v
                        if k == ":status":
                            status = int(v)
                        else:
                            hdrs[k] = v
                elif isinstance(ev, h2e.DataReceived):
                    body += ev.data
                    conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, (h2e.StreamEnded, h2e.StreamReset)):
                    done = ev.stream_id == sid
            out = conn.data_to_send()
            if out:
                s.sendall(out)
    except (socket.timeout, OSError):
        pass
    elapsed = time.time() - t0
    s.close()
    assert done, (status, len(body))
    if on_done:
        on_done()
    return status, hdrs, body, b"", elapsed


def get(s, proto, path, on_done=None):
    if proto.startswith("h2"):
        return h2_get(s.listen_port, path, on_done)
    return h1_get(s.listen_port, path, on_done, tls=proto != "h1")


@functools.lru_cache(maxsize=None)
def ssl_conf_command_ok():
    """nginx built against a TLS library with SSL_CONF_cmd (OpenSSL;
    not AWS-LC, BoringSSL or LibreSSL), so ssl_conf_command can turn kTLS
    on"""
    with tempfile.TemporaryDirectory() as d:
        conf = os.path.join(d, "nginx.conf")
        with open(conf, "w") as f:
            f.write("events {}\nhttp { ssl_conf_command Options KTLS; }\n")
        out = subprocess.run([stacklib.NGINX_BIN, "-t", "-p", d, "-c", conf,
                              "-e", "stderr"],
                             capture_output=True, text=True, timeout=30)
    return "not supported" not in out.stdout + out.stderr


def ktls_tx():
    """kernel TLS software TX sessions opened so far, None without kTLS"""
    try:
        with open("/proc/net/tls_stat") as f:
            for ln in f:
                k, v = ln.split()
                if k == "TlsTxSw":
                    return int(v)
    except (OSError, ValueError):
        return None
    return None


def get_checked(s, proto, path):
    """get(); a kTLS case is skipped unless the kernel took over TX for
    this connection (otherwise it would only repeat plain TLS)"""
    k0 = ktls_tx() if proto.endswith("ktls") else None
    res = get(s, proto, path)
    if proto.endswith("ktls"):
        k1 = ktls_tx()
        if k0 is None or k1 is None or k1 <= k0:
            pytest.skip("kTLS not available on this host")
    return res


def agent_stream(s, uri):
    """the agent's finished response streams for uri"""
    st = wait_stats(s.agents[0], lambda x: any(
        uri in (r.get("uri") or "") and (r["last"] or r["aborted"])
        for r in x["res_streams"]))
    return [r for r in st.get("res_streams", [])
            if uri in (r.get("uri") or "")]


def warm(s, be, proto, opath, key):
    """fill the cache for key through the observer location"""
    st, hd, _, _, _ = get(s, proto, f"{opath}?k={key}")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)


def streams_after_sentinel(s, proto, uri):
    """the agent's response streams for uri, read once a later tap (the
    sentinel /u/z) has finished: a NOTIFY for uri would have arrived
    before it"""
    st, _, got, _, _ = get(s, proto, "/u/z")
    assert st == 200 and got == SENTINEL["body"]
    rs = agent_stream(s, "/u/z")
    assert len(rs) == 1 and rs[0]["last"], rs
    return res_streams(s.agents[0], uri)


def taps(s):
    """(tap_sent, tap_dropped) of the group"""
    g = group_stat(s)
    return g["tap_sent"], g["tap_dropped"]


def no_alerts(s):
    log = s.error_log()
    assert "[alert]" not in log and "[emerg]" not in log, log[-2000:]


# ---- hold: HIT ---------------------------------------------------------

@pytest.mark.parametrize("size", list(SIZES))
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_hit_allowed_full_body(cached, proto, size):
    """an allowed HIT is answered 200 with the whole cached body; the
    agent inspected all of it"""
    body = body_of(SIZES[size])
    be, s = cached(proto, {"/o/a": {"headers": CC, "body": body,
                                    "chunk": 65536}})
    warm(s, be, proto, "/o/a", "a")

    st, hd, got, tail, el = get(s, proto, "/h/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert len(got) == len(body) and got == body
    assert tail == b""
    assert el < 5, el
    assert [h[1] for h in be.hits] == ["/o/a?k=a"]

    rs = agent_stream(s, "/h/a")
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["last"] and not r["aborted"], r
    assert r["len"] == len(body) and r["sha"] == sha(body), r
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_hit_denied_no_body_after(cached, proto):
    """a denied 64k HIT gets the deny answer and not one byte of the
    cached body, before or after it"""
    body = body_of(65536, b"DENYME")
    be, s = cached(proto, {"/o/d": {"headers": CC, "body": body,
                                    "chunk": 65536}})
    warm(s, be, proto, "/o/d", "d")

    st, hd, got, tail, el = get(s, proto, "/h/d?k=d")
    assert st == 403, (st, hd, got[:200])
    assert b"DENYME" not in got and b"0123456789" not in got
    assert tail == b"", tail[:200]
    assert el < 5, el
    assert [h[1] for h in be.hits] == ["/o/d?k=d"]

    rs = agent_stream(s, "/h/d")
    assert len(rs) == 1 and rs[0]["last"] and not rs[0]["aborted"], rs
    assert rs[0]["len"] == len(body)
    no_alerts(s)


# ---- hold: STALE served at request start -------------------------------

@pytest.mark.parametrize("verdict", ["allow", "deny"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_stale_64k(cached, proto, verdict):
    """with proxy_cache_use_stale updating and background update, an
    expired 64k entry is answered STALE from the cache file at request
    start while the refresh runs; it is held and inspected like a HIT.
    The refresh is gated so it cannot finish first."""
    v1 = body_of(65536, b"DENYME" if verdict == "deny" else b"ONE")
    gate = threading.Event()
    short = {"Content-Type": "text/html", "Cache-Control": "max-age=1"}
    be, s = cached(proto, {
        "/o/s": {"headers": short, "body": v1, "chunk": 65536},
        "/h/s": {"headers": short, "body": body_of(65536, b"TWO"),
                 "chunk": 65536, "gate": (0, gate)}})
    try:
        warm(s, be, proto, "/o/s", "s")
        time.sleep(2.2)    # max-age=1, second resolution

        st, hd, got, tail, el = get(s, proto, "/h/s?k=s", gate.set)
        assert hd.get("x-cache", "STALE") == "STALE", hd
        if verdict == "allow":
            assert st == 200 and hd.get("x-cache") == "STALE", (st, hd)
            assert got == v1
        else:
            assert st == 403, (st, hd, got[:200])
            assert b"DENYME" not in got and b"0123456789" not in got
        assert tail == b"", tail[:200]
        assert el < 5, el
    finally:
        gate.set()

    rs = agent_stream(s, "/h/s")
    assert len(rs) == 1 and rs[0]["last"] and not rs[0]["aborted"], rs
    assert rs[0]["len"] == len(v1) and rs[0]["sha"] == sha(v1), rs[0]
    # the refresh itself went upstream (a subrequest, not inspected)
    end = time.time() + 5
    while "/h/s?k=s" not in be.done and time.time() < end:
        time.sleep(0.05)
    assert [h[1] for h in be.hits] == ["/o/s?k=s", "/h/s?k=s"], be.hits
    no_alerts(s)


# ---- async tap: tapped upstream responses read into memory ------------

def check_tap(rs, body, cap=CAP):
    assert len(rs) == 1, rs
    r = rs[0]
    n = min(cap, len(body))
    assert r["last"] and not r["aborted"], r
    assert r["len"] == n, (r["len"], n)
    assert r["trunc"] == (len(body) > cap), r
    assert r["sha"] == sha(body[:n]), r


@pytest.mark.parametrize("size", list(SIZES))
@pytest.mark.parametrize("proto", TAP_PROTOS)
def test_tap_cache_miss_full_copy(cached, proto, size):
    """a cacheable MISS with sendfile on: the agent gets the body up to
    the cap, the client the whole body, and the response is stored as
    without xngin (the observer location gets a HIT)"""
    body = body_of(SIZES[size])
    be, s = cached(proto, {"/t/m": {"headers": CC, "body": body,
                                    "chunk": 65536}})
    st, hd, got, tail, _ = get_checked(s, proto, "/t/m?k=m")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    check_tap(agent_stream(s, "/t/m"), body)

    st, hd, got, _, _ = get(s, proto, "/o/m?k=m")
    assert st == 200 and hd.get("x-cache") == "HIT" and got == body
    assert [h[1] for h in be.hits] == ["/t/m?k=m"]
    no_alerts(s)


@pytest.mark.parametrize("proto", ["h1", "h1ktls"])
def test_tap_uncached_sendfile_full_copy(cached, proto):
    """an uncached proxied response with sendfile on is copied up to the
    cap as before"""
    body = body_of(SIZES["1m"])
    be, s = cached(proto, {"/u/p": {"headers": CC, "body": body,
                                    "chunk": 65536}})
    st, _, got, _, _ = get_checked(s, proto, "/u/p")
    assert st == 200 and got == body
    check_tap(agent_stream(s, "/u/p"), body)
    no_alerts(s)


def _xa(path):
    return {"Content-Type": "text/html", "Cache-Control": "max-age=600",
            "X-Accel-Redirect": path}


@pytest.mark.parametrize("src", ["uncached", "cached", "cached_on",
                                 "cached_named", "cached_named_on"])
def test_tap_x_accel_static_unchanged(cached, src):
    """X-Accel-Redirect from a proxied response (uncached, or a cached
    HIT, to a URI or a named location; with xngin_response_cached off or
    on) to a static file with sendfile on: the file is neither an
    upstream response nor a cached body.  It is tapped, but not read
    (headers and an empty LAST|TRUNCATED); the client gets the file"""
    body = body_of(SIZES["64k"])
    if src == "uncached":
        be, s = cached("h1", {"/u/x": {"headers": _xa("/s/f.html"),
                                       "body": b""}})
        path = uri = "/u/x"
        (s.www / "f.html").write_bytes(body)
    else:
        loc = "/c/" if src.endswith("_on") else "/t/"
        to = "@st" if "named" in src else "/s/f.html"
        be, s = cached("h1", {"/o/x": {"headers": _xa(to), "body": b""}})
        path, uri = f"{loc}x?k=x", f"{loc}x"
        (s.www / "f.html").write_bytes(body)
        (s.www / loc.strip("/")).mkdir()
        (s.www / loc.strip("/") / "x").write_bytes(body)
        st, hd, _, _, _ = get(s, "h1", "/o/x?k=x")
        assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)

    st, _, got, _, _ = get(s, "h1", path)
    assert st == 200 and got == body

    rs = agent_stream(s, uri)       # the agent sees the client's URI
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["len"] == 0 and r["trunc"] and r["last"], r
    assert not r["aborted"]
    assert len(be.hits) == 1, be.hits
    no_alerts(s)


# ---- async tap: responses served from the cache file -------------------

@pytest.mark.parametrize("warmed", ["observer", "self"])
@pytest.mark.parametrize("proto", PROTOS)
def test_tap_cache_hit_skipped_by_default(cached, proto, warmed):
    """an async HIT is not tapped by default: no NOTIFY, no tap counter
    moves; the client gets the cached body.  Filled by the observer
    (never inspected here) or by a tapped MISS on the same location"""
    body = body_of(SIZES["64k"])
    be, s = cached(proto, {"/o/a": {"headers": CC, "body": body},
                           "/t/a": {"headers": CC, "body": body}})
    if warmed == "observer":
        warm(s, be, proto, "/o/a", "a")
    else:
        st, hd, got, _, _ = get(s, proto, "/t/a?k=a")
        assert st == 200 and hd.get("x-cache") == "MISS" and got == body
        check_tap(agent_stream(s, "/t/a"), body)
    misses = 0 if warmed == "observer" else 1
    assert taps(s) == (misses, 0)

    st, hd, got, tail, _ = get(s, proto, "/t/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    assert len(be.hits) == 1, be.hits

    assert len(streams_after_sentinel(s, proto, "/t/a")) == misses
    assert taps(s) == (misses + 1, 0)       # + the sentinel
    no_alerts(s)


@pytest.mark.parametrize("size", list(SIZES))
@pytest.mark.parametrize("proto", TAP_PROTOS)
def test_tap_cache_hit_cached_on_full_copy(cached, proto, size):
    """xngin_response_cached on: a HIT with sendfile on is tapped like a
    MISS, the agent gets the body up to the cap"""
    body = body_of(SIZES[size])
    be, s = cached(proto, {"/o/a": {"headers": CC, "body": body,
                                    "chunk": 65536}})
    warm(s, be, proto, "/o/a", "a")

    st, hd, got, tail, _ = get_checked(s, proto, "/c/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    check_tap(agent_stream(s, "/c/a"), body)
    assert [h[1] for h in be.hits] == ["/o/a?k=a"]
    no_alerts(s)


@pytest.mark.parametrize("directive", ["default", "on"])
@pytest.mark.parametrize("proto", PROTOS)
def test_tap_cache_stale(cached, proto, directive):
    """an expired entry answered STALE from the cache file at request
    start (use_stale updating, background update gated so it cannot
    finish first): skipped by default, tapped in full with
    xngin_response_cached on.  The refresh subrequest is never tapped"""
    loc = "/c/" if directive == "on" else "/t/"
    v1 = body_of(65536, b"ONE")
    gate = threading.Event()
    short = {"Content-Type": "text/html", "Cache-Control": "max-age=1"}
    be, s = cached(proto, {
        "/o/s": {"headers": short, "body": v1, "chunk": 65536},
        f"{loc}s": {"headers": short, "body": body_of(65536, b"TWO"),
                    "chunk": 65536, "gate": (0, gate)}})
    try:
        warm(s, be, proto, "/o/s", "s")
        time.sleep(2.2)    # max-age=1, second resolution

        st, hd, got, tail, _ = get(s, proto, f"{loc}s?k=s", gate.set)
        assert st == 200 and hd.get("x-cache") == "STALE", (st, hd)
        assert got == v1 and tail == b""
    finally:
        gate.set()

    end = time.time() + 5
    while f"{loc}s?k=s" not in be.done and time.time() < end:
        time.sleep(0.05)
    assert [h[1] for h in be.hits] == ["/o/s?k=s", f"{loc}s?k=s"], be.hits

    rs = streams_after_sentinel(s, proto, f"{loc}s")
    if directive == "on":
        check_tap(rs, v1)
        assert taps(s) == (2, 0)
    else:
        assert rs == []
        assert taps(s) == (1, 0)            # the sentinel
    no_alerts(s)


@pytest.mark.parametrize("level", ["http", "server"])
def test_tap_cache_hit_directive_merge(cached, level):
    """xngin_response_cached on at the http or server level: an
    inheriting location taps its HIT, one with an explicit off skips it"""
    body = body_of(SIZES["4k"])
    more = "xngin_response_cached on; "
    kw = {"main_more": more} if level == "http" else {"srv_more": more}
    be, s = cached("h1", {"/o/a": {"headers": CC, "body": body}}, **kw)
    warm(s, be, "h1", "/o/a", "a")

    for loc in ("/t/", "/tf/"):
        st, hd, got, _, _ = get(s, "h1", f"{loc}a?k=a")
        assert st == 200 and hd.get("x-cache") == "HIT" and got == body

    check_tap(agent_stream(s, "/t/a"), body)
    assert streams_after_sentinel(s, "h1", "/tf/a") == []
    assert taps(s) == (2, 0)
    no_alerts(s)


@pytest.mark.parametrize("verdict", ["allow", "deny"])
@pytest.mark.parametrize("directive", ["default", "on"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_hit_ignores_directive(cached, proto, directive,
                                          verdict):
    """hold keeps holding and inspecting HITs whatever
    xngin_response_cached says"""
    loc = "/hc/" if directive == "on" else "/h/"
    body = body_of(65536, b"DENYME" if verdict == "deny" else b"ONE")
    be, s = cached(proto, {"/o/a": {"headers": CC, "body": body}})
    warm(s, be, proto, "/o/a", "a")

    st, hd, got, tail, _ = get(s, proto, f"{loc}a?k=a")
    if verdict == "allow":
        assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
        assert got == body
    else:
        assert st == 403, (st, hd, got[:200])
        assert b"DENYME" not in got
    assert tail == b""

    rs = agent_stream(s, f"{loc}a")
    assert len(rs) == 1 and rs[0]["last"] and not rs[0]["aborted"], rs
    assert rs[0]["len"] == len(body) and rs[0]["sha"] == sha(body), rs[0]
    no_alerts(s)


@pytest.mark.parametrize("directive", ["default", "on"])
def test_tap_cache_hit_in_named_location(cached, directive):
    """a HIT served by a cached named location (reached by try_files)
    is a cached body like one in a prefix location: skipped by default,
    tapped in full with xngin_response_cached on"""
    body = body_of(SIZES["64k"])
    kw = {"srv_more": "xngin_response_cached on; "} \
        if directive == "on" else {}
    be, s = cached("h1", {"/o/a": {"headers": CC, "body": body,
                                   "chunk": 65536}}, **kw)
    warm(s, be, "h1", "/o/a", "a")

    st, hd, got, tail, _ = get(s, "h1", "/n/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    assert len(be.hits) == 1, be.hits

    rs = streams_after_sentinel(s, "h1", "/n/a")
    if directive == "on":
        check_tap(rs, body)
        assert taps(s) == (2, 0)
    else:
        assert rs == []
        assert taps(s) == (1, 0)            # the sentinel
    no_alerts(s)


# ---- hold: what is stored ----------------------------------------------

def fetches(be):
    """the backend's requests, less the sentinel's"""
    return [h[1] for h in be.hits if h[1] != "/u/z"]


def routes(key, spec, *locs):
    """the same backend reply for key under each location and the
    observer /o/"""
    return {f"{loc}{key}": spec for loc in ("/o/",) + locs}


def observed(s, proto, key, body=None):
    """X-Cache of the observer location (no xngin, same zone and key)
    for key: HIT when the entry was stored, MISS when it was not (the
    observer then fetches and stores it itself)"""
    st, hd, got, _, _ = get(s, proto, f"/o/{key}?k={key}")
    assert st == 200, (st, hd)
    if body is not None:
        assert got == body
    return hd.get("x-cache")


def kill_agent(s):
    """kill the agent and wait until nginx has no ready conn to it"""
    s.agents[0].kill()
    end = time.time() + 5
    while time.time() < end:
        conns = group_stat(s)["agents"][0]["conns"]
        if not any(c.get("ready") for c in conns):
            return
        time.sleep(0.05)
    raise AssertionError("the agent conn is still ready")


def bg_get(s, proto, path):
    """get() in a thread: (thread, result dict with "r")"""
    res = {}

    def run():
        res["r"] = get(s, proto, path)

    t = threading.Thread(target=run)
    t.start()
    return t, res


def wait_notify(s, uri):
    """the agent has the response NOTIFY for uri"""
    st = wait_stats(s.agents[0], lambda x: any(
        uri in (r.get("uri") or "") for r in x["res_streams"]))
    assert any(uri in (r.get("uri") or "") for r in st["res_streams"]), st


def gated(body, gate, mode="cl"):
    """a reply that sends its head and the first 4 KiB, then waits for
    gate"""
    return {"headers": CC, "body": body, "chunk": 65536, "mode": mode,
            "gate": (4096, gate)}


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_allowed_miss_stored(cached, proto):
    """an allowed held MISS is stored as without xngin"""
    body = body_of(SIZES["64k"])
    be, s = cached(proto, routes("a", {"headers": CC, "body": body,
                                       "chunk": 65536}, "/h/"))
    st, hd, got, tail, _ = get(s, proto, "/h/a?k=a")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert observed(s, proto, "a", body) == "HIT"
    assert len(fetches(be)) == 1, be.hits
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_denied_after_body_stored_denied_again(cached, proto):
    """a body verdict arrives after the cache commit: a DENY on the whole
    body leaves the entry stored.  A later HIT on the hold location is
    inspected and denied again; a location without xngin serves it"""
    body = body_of(SIZES["64k"], b"DENYME")
    be, s = cached(proto, routes("d", {"headers": CC, "body": body,
                                       "chunk": 65536}, "/h/"))
    st, hd, got, tail, _ = get(s, proto, "/h/d?k=d")
    assert st == 403 and b"0123456789" not in got and tail == b"", st

    assert observed(s, proto, "d", body) == "HIT"

    st, hd, got, tail, _ = get(s, proto, "/h/d?k=d")
    assert st == 403 and b"0123456789" not in got and tail == b"", st
    assert len(fetches(be)) == 1, be.hits

    rs = agent_stream(s, "/h/d")
    assert len(rs) == 2, rs
    assert all(r["last"] and r["len"] == len(body) for r in rs), rs
    no_alerts(s)


@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_oversize_pass_not_stored(cached, proto, mode):
    """xngin_res_oversize pass (the default) passes a body over the cap
    through uninspected: declared over it (decided at header time) or
    found over it mid-body (chunked).  It is not stored"""
    body = body_of(SIZES["1m"])
    be, s = cached(proto, routes("p", {"headers": CC, "body": body,
                                       "chunk": 65536, "mode": mode},
                                 "/hp/"))
    st, hd, got, tail, _ = get(s, proto, "/hp/p?k=p")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert observed(s, proto, "p", body) == "MISS"
    assert fetches(be) == ["/hp/p?k=p", "/o/p?k=p"], be.hits

    rs = streams_after_sentinel(s, proto, "/hp/p")
    if mode == "cl":
        assert rs == []
    else:
        assert len(rs) == 1 and rs[0]["aborted"], rs
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_fail_open_agent_down_not_stored(cached, proto):
    """hold under xngin_fail open with the agent down: the response is
    released uninspected at header time and not stored"""
    body = body_of(SIZES["64k"])
    be, s = cached(proto, routes("a", {"headers": CC, "body": body,
                                       "chunk": 65536}, "/ho/"))
    kill_agent(s)

    st, hd, got, tail, _ = get(s, proto, "/ho/a?k=a")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert observed(s, proto, "a", body) == "MISS"
    assert len(fetches(be)) == 2, be.hits
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_early_deny_not_stored(cached, proto):
    """a DENY that arrives before the body ends (the upstream stalls
    after 4 KiB until the client has the answer): not stored"""
    body = body_of(SIZES["1m"])
    gate = threading.Event()
    be, s = cached(proto, {"/h/early": gated(body, gate),
                           "/o/early": {"headers": CC, "body": body,
                                        "chunk": 65536}})
    try:
        st, hd, got, tail, el = get(s, proto, "/h/early?k=early", gate.set)
        assert st == 403, (st, hd)
        assert b"0123456789" not in got and tail == b""
        assert el < 5, el
    finally:
        gate.set()

    assert observed(s, proto, "early", body) == "MISS"
    assert len(fetches(be)) == 2, be.hits
    no_alerts(s)


@pytest.mark.parametrize("fail", ["open", "close"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_agent_lost_mid_download_not_stored(cached, proto, fail):
    """the agent conn is lost while the held body downloads: the fail
    policy answers once the body is in (the whole body under fail open,
    503 under fail close), and the body is not stored"""
    loc = "/ho/" if fail == "open" else "/h/"
    body = body_of(262144)
    gate = threading.Event()
    be, s = cached(proto, {f"{loc}l": gated(body, gate),
                           "/o/l": {"headers": CC, "body": body,
                                    "chunk": 65536}})
    try:
        t, res = bg_get(s, proto, f"{loc}l?k=l")
        wait_notify(s, f"{loc}l")
        kill_agent(s)
        gate.set()
        t.join(15)
    finally:
        gate.set()

    st, hd, got, tail, _ = res["r"]
    if fail == "open":
        assert st == 200 and got == body, (st, hd, len(got))
    else:
        assert st == 503, (st, hd)
        assert b"0123456789" not in got
    assert tail == b""

    assert observed(s, proto, "l", body) == "MISS"
    assert len(fetches(be)) == 2, be.hits
    no_alerts(s)


def test_hold_not_stored_frees_cache_lock(cached, tmp_path):
    """proxy_cache_lock on: a waiter for the key of a held MISS that is
    not stored (agent lost mid-download) goes upstream and stores the
    entry once the held response ends; the held response's cache temp
    file is gone and no node stays locked"""
    body = body_of(262144)
    gate = threading.Event()
    lock = ("proxy_cache_lock on; proxy_cache_lock_timeout 20s; "
            "proxy_cache_lock_age 20s;")
    be, s = cached("h1", {"/ho/l": gated(body, gate),
                          "/o/l": {"headers": CC, "body": body,
                                   "chunk": 65536}}, main_more=lock)
    try:
        ta, ra = bg_get(s, "h1", "/ho/l?k=l")
        wait_notify(s, "/ho/l")
        tb, rb = bg_get(s, "h1", "/o/l?k=l")
        time.sleep(0.5)
        assert len(fetches(be)) == 1, be.hits      # the waiter waits
        kill_agent(s)
        t0 = time.time()
        gate.set()
        ta.join(15)
        tb.join(15)
        waited = time.time() - t0
    finally:
        gate.set()

    st, hd, got, _, _ = ra["r"]
    assert st == 200 and hd.get("x-cache") == "MISS" and got == body
    st, hd, got, _, _ = rb["r"]
    assert st == 200 and hd.get("x-cache") == "MISS" and got == body
    assert waited < 5, waited
    assert [h[1] for h in be.hits] == ["/ho/l?k=l", "/o/l?k=l"], be.hits

    assert observed(s, "h1", "l", body) == "HIT"
    files = [p.name for p in (tmp_path / "cache").rglob("*") if p.is_file()]
    assert len(files) == 1 and len(files[0]) == 32, files
    no_alerts(s)


# ---- async: a tap never changes what is stored ---------------------------

def hit_skipped(s, proto, loc, key, body, streams):
    """a later request on the tap location is a HIT, not tapped: the
    agent still has `streams` streams for it"""
    st, hd, got, tail, _ = get(s, proto, f"{loc}{key}?k={key}")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    assert len(streams_after_sentinel(s, proto, f"{loc}{key}")) == streams


@pytest.mark.parametrize("proto", PROTOS)
def test_tap_timeout_miss_stored(cached, proto):
    """a tap cut by xngin_tap_timeout (LAST|TRUNCATED with the prefix
    the agent has) leaves the response stored as without xngin; its HIT
    is not tapped"""
    body = body_of(SIZES["64k"])
    gate = threading.Event()
    be, s = cached(proto, {"/tt/w": gated(body, gate)})
    timer = threading.Timer(1.0, gate.set)
    timer.start()
    try:
        st, hd, got, tail, _ = get(s, proto, "/tt/w?k=w")
    finally:
        timer.cancel()
        gate.set()
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    rs = agent_stream(s, "/tt/w")
    assert len(rs) == 1 and rs[0]["trunc"] and rs[0]["last"], rs
    assert rs[0]["len"] < len(body), rs

    assert observed(s, proto, "w", body) == "HIT"
    hit_skipped(s, proto, "/tt/", "w", body, 1)
    assert len(fetches(be)) == 1, be.hits
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_tap_dropped_miss_stored(cached, proto):
    """a tap dropped at the start (no agent conn) leaves the response
    stored; its HIT is skipped, not counted as another drop"""
    body = body_of(SIZES["64k"])
    be, s = cached(proto, routes("d", {"headers": CC, "body": body,
                                       "chunk": 65536}, "/t/"))
    kill_agent(s)

    st, hd, got, tail, _ = get(s, proto, "/t/d?k=d")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert taps(s) == (0, 1)

    assert observed(s, proto, "d", body) == "HIT"
    st, hd, got, _, _ = get(s, proto, "/t/d?k=d")
    assert st == 200 and hd.get("x-cache") == "HIT" and got == body
    assert taps(s) == (0, 1)
    assert len(fetches(be)) == 1, be.hits
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_tap_agent_lost_miss_stored(cached, proto):
    """the agent conn is lost while a tapped MISS downloads: the client
    gets the whole body and the response is stored; its HIT is skipped"""
    body = body_of(262144)
    gate = threading.Event()
    be, s = cached(proto, {"/t/l": gated(body, gate)})
    try:
        t, res = bg_get(s, proto, "/t/l?k=l")
        wait_notify(s, "/t/l")
        kill_agent(s)
        gate.set()
        t.join(15)
    finally:
        gate.set()

    st, hd, got, tail, _ = res["r"]
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert taps(s) == (1, 0)

    assert observed(s, proto, "l", body) == "HIT"
    st, hd, got, _, _ = get(s, proto, "/t/l?k=l")
    assert st == 200 and hd.get("x-cache") == "HIT" and got == body
    assert taps(s) == (1, 0)
    assert len(fetches(be)) == 1, be.hits
    no_alerts(s)


def test_tap_queue_cut_miss_stored(cached):
    """a tap cut short because the agent stopped reading (the send queue
    reached the tap share: LAST|TRUNCATED) leaves the response stored;
    its HIT is skipped"""
    body = body_of(SIZES["1m"])
    rules = dict(RULES, rcvbuf=1024,
                 res_rules=RULES["res_rules"] + [{
                     "match": {"uri_contains": "/u/stall"},
                     "behavior": {"stall_ms": 2500}}])
    be, s = cached("h1", {"/u/stall": SENTINEL,
                          "/tq/q": {"headers": CC, "body": body,
                                    "chunk": 65536}},
                   group_more="send_queue 256k;", rules=rules)
    st, _, _, _, _ = get(s, "h1", "/u/stall")
    assert st == 200
    agent_stream(s, "/u/stall")              # the agent stops reading

    st, hd, got, tail, _ = get(s, "h1", "/tq/q?k=q")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert observed(s, "h1", "q", body) == "HIT"

    rs = wait_stats(s.agents[0], lambda x: any(
        "/tq/q" in r["uri"] and r["last"] for r in x["res_streams"]), 10)
    rs = [r for r in rs["res_streams"] if "/tq/q" in r["uri"]]
    assert len(rs) == 1 and rs[0]["trunc"], rs
    assert rs[0]["len"] < len(body), rs

    hit_skipped(s, "h1", "/tq/", "q", body, 1)
    assert len(fetches(be)) == 2, be.hits  # /u/stall, /tq/q
    no_alerts(s)


def test_tap_range_window_miss_stored(cached):
    """a Range request on a cacheable MISS (the upstream allows ranges):
    nginx fetches and stores the whole response and answers the window;
    the tap changes neither.  The
    HIT on the tap location is skipped"""
    body = body_of(SIZES["64k"])
    hdrs = dict(CC, **{"Accept-Ranges": "bytes"})
    be, s = cached("h1", routes("r", {"headers": hdrs, "body": body,
                                      "chunk": 65536}, "/t/"))
    rng = {"Range": "bytes=100-199"}
    st, hd, got, _ = raw_get(s.listen_port, "/t/r?k=r", headers=rng)
    assert st == 206 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body[100:200]
    assert len(agent_stream(s, "/t/r")) == 1

    # a location without xngin answers the same from the stored entry
    st, hd, got2, _ = raw_get(s.listen_port, "/o/r?k=r", headers=rng)
    assert st == 206 and hd.get("x-cache") == "HIT", (st, hd)
    assert got2 == got

    hit_skipped(s, "h1", "/t/", "r", body, 1)
    assert len(fetches(be)) == 1, be.hits
    no_alerts(s)


# ---- documented exceptions: fills that never reach the filters ----------

def _fill_then_hit(s, be, loc, key, body, directive):
    """the entry for key was filled without a tap: the observer gets a
    HIT; a GET on the tap location is a HIT, skipped by default and
    tapped in full with xngin_response_cached on"""
    end = time.time() + 5
    while f"{loc}{key}?k={key}" not in be.done and time.time() < end:
        time.sleep(0.05)
    assert streams_after_sentinel(s, "h1", f"{loc}{key}") == []
    assert observed(s, "h1", key, body) == "HIT"

    st, hd, got, tail, _ = get(s, "h1", f"{loc}{key}?k={key}")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    if directive == "on":
        check_tap(agent_stream(s, f"{loc}{key}"), body)
    else:
        assert streams_after_sentinel(s, "h1", f"{loc}{key}") == []
    assert len(fetches(be)) == 1, be.hits
    no_alerts(s)


@pytest.mark.parametrize("directive", ["default", "on"])
def test_head_converted_fill_not_tapped(cached, directive):
    """HEAD on a cold cache (proxy_cache_convert_head on): nginx fetches
    and stores the GET body, the client gets the headers; nothing is
    tapped"""
    loc = "/c/" if directive == "on" else "/t/"
    body = body_of(SIZES["64k"])
    be, s = cached("h1", routes("h", {"headers": CC, "body": body,
                                      "chunk": 65536}, loc))
    st, hd, got, _ = raw_get(s.listen_port, f"{loc}h?k=h", method="HEAD")
    assert st == 200 and hd.get("x-cache") == "MISS" and got == b""
    assert be.hits[0][0] == "GET", be.hits
    _fill_then_hit(s, be, loc, "h", body, directive)


@pytest.mark.parametrize("directive", ["default", "on"])
def test_conditional_304_fill_not_tapped(cached, directive):
    """a conditional GET on a cold cache: nginx fetches and stores the
    upstream 200 and answers 304; nothing is tapped"""
    loc = "/c/" if directive == "on" else "/t/"
    body = body_of(SIZES["64k"])
    hdrs = dict(CC, ETag='"v1"')
    be, s = cached("h1", routes("e", {"headers": hdrs, "body": body,
                                      "chunk": 65536}, loc))
    st, hd, got, _ = raw_get(s.listen_port, f"{loc}e?k=e",
                             headers={"If-None-Match": '"v1"'})
    assert st == 304 and hd.get("x-cache") == "MISS" and got == b"", \
        (st, hd)
    _fill_then_hit(s, be, loc, "e", body, directive)
