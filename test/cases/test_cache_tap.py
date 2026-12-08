"""Response inspection on proxied responses served from proxy_cache, with
sendfile on.

Async mode (`xngin_response async`): the tap copies only body bytes
nginx holds in memory and never reads a file.  With sendfile on a plain
or kTLS connection nginx hands a cacheable MISS (from byte 0), a cache
HIT or STALE answer and a body spilled to a temp file on as file bufs:
the tap ends LAST|TRUNCATED at the first one, tap_trunc counts it, and
the client gets the same bytes as without xngin.  A tapped response
reads no more file bytes than an untapped one.  Under TLS without kTLS
nginx reads those bodies into memory itself, and the tap copies them up
to the cap.  Static files are tapped the same way.

Hold mode (`xngin_response on`): a cache HIT or a STALE answer of any
size is held, inspected in full and then released or denied as a whole,
also where proxy_buffering is off.
A HIT is served from the cache file before the upstream module arms its
cleanup, so nothing about it may be read as "the upstream died"; nor may
a REVALIDATED or stale-on-error body, or a local body reached by
X-Accel-Redirect or error_page.

What is stored: hold keeps a response out of the cache when it is not
inspected or denied before the cache commit (over the cap under
`xngin_res_oversize pass`, the fail policy at header time, an early
verdict, a request verdict that replaces the body, the agent lost
mid-download); a proxy_cache_bypass fill leaves no temp file behind.
A body verdict arrives after the commit, so an allowed or denied whole
body is stored, and a HIT through hold is inspected again.
An async tap never changes caching: a MISS whose tap timed out, was cut,
dropped or saw only a Range window is stored, and its HITs are tapped
like any response.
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
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import pytest

import stacklib
from resp_tap_util import Backend, group_stat, raw_get, wait_stats

SIZES = {"4k": 4096, "64k": 65536, "1m": 1048576}

RULES = {"default": {"action": "allow"},
         # a request verdict that replaces the response body
         "rules": [{"match": {"uri_contains": "/rqbody"},
                    "verdict": {"action": "allow", "res_body": "REQREPL"}}],
         "res_rules": [{"match": {"body_contains": "DENYME"},
                        "verdict": {"action": "deny", "status": 403,
                                    "reason": "leak"}},
                       # denied on the NOTIFY, before any body byte
                       {"match": {"uri_contains": "/early"},
                        "verdict": {"action": "deny", "status": 403,
                                    "reason": "early"},
                        "behavior": {"early": True}},
                       {"match": {"uri_contains": "/eredir"},
                        "verdict": {"action": "redirect", "status": 302,
                                    "location": "/elsewhere"},
                        "behavior": {"early": True}},
                       {"match": {"uri_contains": "/ebody"},
                        "verdict": {"action": "allow",
                                    "res_body": "REPLACED"},
                        "behavior": {"early": True}},
                       {"match": {"uri_contains": "/e204"},
                        "verdict": {"action": "allow", "status": 204},
                        "behavior": {"early": True}},
                       {"match": {"uri_contains": "/estream"},
                        "verdict": {"action": "allow", "body_stream": 1},
                        "behavior": {"early": True,
                                     "stream_body": "STREAMED"}},
                       # no verdict: xngin_timeout runs out
                       {"match": {"uri_contains": "/hdrop"},
                        "behavior": {"drop": True}}]}

CC = {"Content-Type": "text/html", "Cache-Control": "max-age=600"}
# expires a second after it is stored
AGE1 = {"Content-Type": "text/html", "Cache-Control": "max-age=1"}
SHORT = dict(AGE1, ETag='"v1"')


def _hold(fail="close", cap="2m", timeout="8s", stale=True):
    return ("xngin_enable on; xngin_group waf; xngin_response on; "
            f"xngin_res_body_max {cap}; xngin_timeout {timeout}; "
            f"xngin_fail {fail}; "
            + (STALE if stale else ""))


CACHE = ("proxy_cache cm; proxy_cache_key $arg_k; sendfile on; "
         "proxy_cache_bypass $arg_b; "
         "add_header X-Cache $upstream_cache_status always; ")
TAP = ("xngin_group waf; xngin_response async; xngin_res_body_max 64k; "
       "xngin_timeout 8s; ")
CAP = 65536
# a stale entry is answered from the cache file while a background
# subrequest refreshes it
STALE = ("proxy_cache_use_stale updating; "
         "proxy_cache_background_update on; ")
HOLD = _hold()
# an expired entry is revalidated in line (304: REVALIDATED) or answered
# from the cache file when the upstream fails (STALE), no background
# update
REVAL = ("proxy_cache_revalidate on; "
         "proxy_cache_use_stale error http_500; ")
ERRP = "proxy_intercept_errors on; error_page 404 /hs/e.html; "
# zone cn keeps its cache temp files in proxy_temp_path
CN = CACHE.replace("proxy_cache cm;", "proxy_cache cn;")
SENTINEL = {"headers": {"Content-Type": "text/html"}, "body": b"zz"}
# the local body of @ret
RET = "local page"

PROTOS = ["h1", "h2tls"]
TAP_PROTOS = ["h1", "h2tls", "h1ktls", "h2ktls"]


def _body_of(n, tag=b""):
    head = b"<html>" + tag
    pat = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
    out = head + pat * ((n - len(head)) // len(pat) + 1)
    return out[:n]


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _reply(body, **kw):
    """the backend's cacheable reply with body, sent in 64 KiB chunks;
    kw adds or overrides keys"""
    return {"headers": CC, "body": body, "chunk": 65536, **kw}


def _expire():
    time.sleep(2.2)    # max-age=1, second resolution


@pytest.fixture
def cached(stack, tmp_path):
    """make(proto, routes, srv_more, main_more) -> (backend, stack), all
    locations proxy to the backend, the cached ones share zone cm and key
    $arg_k:
      /o/  observer without xngin (stores X-Accel-Redirect replies)
      /h/  hold, cached
      /t/  async tap, cached
      /u/  async tap, uncached (/u/z: a sentinel response)
      /uq/ async tap, uncached, xngin_res_body_max 1m
      /ou/ uncached observer without xngin, sendfile on
      /s/  internal static files from s.www, async tap, sendfile on
      @st  static files under s.www by URI, async tap, sendfile on
      /ho/ hold, cached, xngin_fail open
      /hp/ hold, cached, xngin_res_body_max 64k (oversize pass)
      /tt/ async tap, cached, xngin_tap_timeout 300ms
      /tq/ async tap, cached, xngin_res_body_max 1m
      /tn/ async tap, cached, proxy_no_cache 1
      /tm/ async tap, cached, proxy_max_temp_file_size 0
      /to/ async tap, cached, sendfile off
      /tb/ async tap, cached, proxy_buffering off
      /ty/ async tap, cached, proxy_buffering off,
           proxy_ignore_headers X-Accel-Buffering
      /hs/ internal static files from s.www, hold, sendfile on
      /hx/ hold, uncached, sendfile on; error_page 404 -> /hs/e.html
      /he/ hold, cached; error_page 404 -> /hs/e.html
      /hr/ /tr/  hold, async tap; cached, proxy_cache_revalidate on,
           use_stale error http_500, no background update
      /hf/ hold, cached, xngin_res_body_max 64k, xngin_res_oversize fail
      /ht/ hold, cached, xngin_timeout 500ms
      /hn/ hold and /on/ observer on zone cn (temp files in proxy_temp_path)
      /hb/ hold, cached, proxy_buffering off
      @gif empty_gif, async tap
      @ret return 200 with a local body, async tap
           (both max_ranges 0: the client's Range stays unanswered after
           `error_page 416 =`)
      /tg/ async tap, cached; error_page 412 416 -> @gif
      /tz/ /tw/  async tap, cached; error_page 416 = @gif, = @ret
      /te/ return 404; error_page 404 -> /t/e?k=e
      /tp/ async tap, cached, proxy_intercept_errors on; error_page 404
           -> /t/e?k=e
      /n/  try_files to @nc: async tap, cached
    every cached location takes proxy_cache_bypass $arg_b.
    srv_more / main_more / group_more go to the server / http / group
    level ({pp} in srv_more: the proxy_pass to the backend); rules
    replaces the agent's rules; nginx_env goes to Stack"""
    made = []
    www = tmp_path / "www"
    www.mkdir()

    def make(proto, routes, srv_more="", main_more="", group_more="",
             rules=None, nginx_env=None):
        be = Backend({"/u/z": SENTINEL, **routes})
        made.append(be)
        port = be.port
        pp = f"proxy_pass http://127.0.0.1:{port};"
        tc = f"{TAP}{CACHE}{STALE}"
        locs = (f"location /o/ {{ {CACHE} "
                f"proxy_ignore_headers X-Accel-Redirect; {pp} }}\n"
                f"        location /h/ {{ {HOLD}{CACHE} {pp} }}\n"
                f"        location /t/ {{ {tc} {pp} }}\n"
                f"        location /u/ {{ {TAP} sendfile on; {pp} }}\n"
                f"        location /uq/ {{ {TAP.replace('64k', '1m')} "
                f"sendfile on; {pp} }}\n"
                f"        location /ou/ {{ sendfile on; {pp} }}\n"
                f"        location /s/ {{ internal; alias {www}/; "
                "types { text/html html; } "
                f"sendfile on; {TAP} }}\n"
                f"        location @st {{ root {www}; default_type "
                f"text/html; sendfile on; {TAP} }}\n"
                f"        location /ho/ {{ {_hold('open')}{CACHE} {pp} }}\n"
                f"        location /hp/ {{ {_hold(cap='64k')}{CACHE} "
                f"{pp} }}\n"
                f"        location /tt/ {{ {tc} xngin_tap_timeout 300ms; "
                f"{pp} }}\n"
                f"        location /tq/ {{ {tc.replace('64k', '1m')} "
                f"{pp} }}\n"
                f"        location /tn/ {{ {tc} proxy_no_cache 1; {pp} }}\n"
                f"        location /tm/ {{ {tc} "
                f"proxy_max_temp_file_size 0; {pp} }}\n"
                f"        location /to/ {{ "
                f"{tc.replace('sendfile on', 'sendfile off')} {pp} }}\n"
                f"        location /tb/ {{ {tc} proxy_buffering off; "
                f"{pp} }}\n"
                f"        location /ty/ {{ {tc} proxy_buffering off; "
                f"proxy_ignore_headers X-Accel-Buffering; {pp} }}\n"
                f"        location /hs/ {{ internal; alias {www}/; "
                "types { text/html html; } "
                f"sendfile on; {HOLD} }}\n"
                f"        location /hx/ {{ {HOLD} sendfile on; {ERRP} "
                f"{pp} }}\n"
                f"        location /he/ {{ {HOLD}{CACHE} {ERRP} {pp} }}\n"
                f"        location /hr/ {{ {_hold(stale=False)}{CACHE}{REVAL} "
                f"{pp} }}\n"
                f"        location /tr/ {{ {TAP}{CACHE}{REVAL} {pp} }}\n"
                f"        location /hf/ {{ {_hold(cap='64k')}{CACHE} "
                f"xngin_res_oversize fail; {pp} }}\n"
                f"        location /ht/ {{ {_hold(timeout='500ms')}{CACHE} "
                f"{pp} }}\n"
                f"        location /hn/ {{ {HOLD}{CN} {pp} }}\n"
                f"        location /hb/ {{ {HOLD}{CACHE} proxy_buffering off; "
                f"{pp} }}\n"
                f"        location @gif {{ empty_gif; max_ranges 0; "
                f"{TAP} }}\n"
                f"        location /tg/ {{ {tc} error_page 412 416 @gif; "
                f"{pp} }}\n"
                f"        location @ret {{ {TAP} default_type text/html; "
                f"max_ranges 0; return 200 \"{RET}\"; }}\n"
                f"        location /tz/ {{ {tc} error_page 416 = @gif; "
                f"{pp} }}\n"
                f"        location /tw/ {{ {tc} error_page 416 = @ret; "
                f"{pp} }}\n"
                "        location /te/ { error_page 404 /t/e?k=e; "
                "return 404; }\n"
                f"        location /tp/ {{ {tc} proxy_intercept_errors on; "
                f"error_page 404 /t/e?k=e; {pp} }}\n"
                "        location /n/ { try_files /nonexistent @nc; }\n"
                f"        location @nc {{ {tc} {pp} }}\n"
                f"        location /on/ {{ {CN} {pp} }}\n"
                "        location = /status { xngin_status; }\n")
        main = (f"proxy_cache_path {tmp_path}/cache levels=1 "
                "keys_zone=cm:4m max_size=1g use_temp_path=off;\n"
                f"    proxy_cache_path {tmp_path}/cache2 levels=1 "
                "keys_zone=cn:1m max_size=1g;\n"
                f"    proxy_temp_path {tmp_path}/ptemp;\n    {main_more}")
        tls = proto != "h1"
        srv = "http2 on; " if proto.startswith("h2") else ""
        srv += srv_more.replace("{pp}", pp)
        if proto.endswith("ktls"):
            if not _ssl_conf_command_ok():
                pytest.skip("the TLS library does not take "
                            "ssl_conf_command Options KTLS")
            srv += "ssl_conf_command Options KTLS;"
        s = stack(agents_rules=[rules or RULES], ssl=tls, srv_extra=srv,
                  main_extra=main, group_extra=group_more,
                  loc_blocks=locs, nginx_env=nginx_env).start()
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


def _h1_get(port, path, on_done=None, timeout=10, tls=False):
    """one request with Connection: close, read until the server closes.
    Returns (status, headers, body, bytes after the message, seconds to
    close). on_done runs once the message is complete.  A timeout or a
    socket error instead of the close fails"""
    t0 = time.time()
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if tls:
        ctx = ssl._create_unverified_context()
        ctx.set_alpn_protocols(["http/1.1"])
        c = ctx.wrap_socket(c, server_hostname="localhost")
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
              "Connection: close\r\n\r\n".encode())
    buf, msg, err = b"", None, None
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
    except (socket.timeout, OSError) as e:
        err = e
    finally:
        c.close()
    elapsed = time.time() - t0
    msg = msg or _h1_frame(buf)
    assert msg is not None, (err, buf[:300])
    assert err is None, (err, msg[:2])
    status, hdrs, body, end = msg
    return status, hdrs, body, buf[end:], elapsed


def _h2_mods():
    """the h2 modules (connection, config, events); the test is skipped
    without the h2 package"""
    return (pytest.importorskip("h2.connection"),
            pytest.importorskip("h2.config"),
            pytest.importorskip("h2.events"))


def _h2_get(port, path, on_done=None, timeout=10, in_conn=None):
    """one request over HTTP/2 with TLS: (status, headers, body, b"",
    seconds to END_STREAM); a stream reset fails.  in_conn runs after
    END_STREAM with the connection still open"""
    h2c, h2cfg, h2e = _h2_mods()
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
    status, hdrs, body, done, reset = 0, {}, b"", False, None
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
                elif isinstance(ev, h2e.StreamEnded):
                    done = ev.stream_id == sid
                elif isinstance(ev, h2e.StreamReset) and ev.stream_id == sid:
                    done, reset = True, ev.error_code
            out = conn.data_to_send()
            if out:
                s.sendall(out)
    except (socket.timeout, OSError):
        pass
    elapsed = time.time() - t0
    try:
        if done and in_conn:
            in_conn()
    finally:
        s.close()
    assert done, (status, len(body))
    assert reset is None, (status, len(body), reset)
    if on_done:
        on_done()
    return status, hdrs, body, b"", elapsed


def _get(s, proto, path, on_done=None):
    if proto.startswith("h2"):
        return _h2_get(s.listen_port, path, on_done)
    return _h1_get(s.listen_port, path, on_done, tls=proto != "h1")


@functools.lru_cache(maxsize=None)
def _ssl_conf_command_ok():
    """a TLS server of this nginx takes `ssl_conf_command Options KTLS`:
    the TLS library has SSL_CONF_cmd (not AWS-LC, BoringSSL, LibreSSL)
    and knows the option (OpenSSL 3, not 1.1.1).  Any other nginx -t
    failure fails the test"""
    with tempfile.TemporaryDirectory() as d:
        key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", crt, "-days", "1",
                        "-subj", "/CN=localhost"],
                       check=True, capture_output=True, timeout=60)
        conf = os.path.join(d, "nginx.conf")
        with open(conf, "w") as f:
            f.write(f"pid nginx.pid;\nevents {{}}\n"
                    f"http {{ access_log off; server {{ "
                    f"listen unix:{d}/s.sock ssl; ssl_certificate {crt}; "
                    f"ssl_certificate_key {key}; "
                    "ssl_conf_command Options KTLS; } }\n")
        out = subprocess.run([stacklib.NGINX_BIN, "-t", "-p", d, "-c", conf,
                              "-e", "stderr"],
                             capture_output=True, text=True, timeout=30)
    if out.returncode == 0:
        return True
    assert "ssl_conf_command" in out.stderr \
        or "SSL_CONF_cmd" in out.stderr, out.stderr
    return False


def _ktls_tx():
    """kernel TLS TX sessions opened so far (software and device
    offload), None without kTLS"""
    n = None
    try:
        with open("/proc/net/tls_stat") as f:
            for ln in f:
                k, v = ln.split()
                if k in ("TlsTxSw", "TlsTxDevice"):
                    n = (n or 0) + int(v)
    except (OSError, ValueError):
        return None
    return n


def _get_checked(s, proto, path):
    """_get(); a kTLS case is skipped unless the kernel took over TX for
    this connection (otherwise it would only repeat plain TLS)"""
    k0 = _ktls_tx() if proto.endswith("ktls") else None
    res = _get(s, proto, path)
    if proto.endswith("ktls"):
        k1 = _ktls_tx()
        if k0 is None or k1 is None or k1 <= k0:
            pytest.skip("kTLS not available on this host")
    return res


def _agent_stream(s, uri, timeout=5.0, n=1):
    """the agent's response streams for uri, once n of them finished"""
    st = wait_stats(s.agents[0], lambda x: sum(
        uri in (r.get("uri") or "") and (r["last"] or r["aborted"])
        for r in x["res_streams"]) >= n, timeout)
    return [r for r in st.get("res_streams", [])
            if uri in (r.get("uri") or "")]


def _check_held(s, uri, body, n=1):
    """the agent inspected all of body in each of n held responses for
    uri"""
    rs = wait_stats(s.agents[0], lambda x: len(
        [r for r in x["res_streams"] if uri in (r.get("uri") or "")
         and r["last"]]) >= n)["res_streams"]
    rs = [r for r in rs if uri in (r.get("uri") or "")]
    assert len(rs) == n, rs
    for r in rs:
        assert r["last"] and not r["aborted"], r
        assert r["len"] == len(body) and r["sha"] == _sha(body), r


def _warm(s, proto, opath, key):
    """fill the cache for key through the observer location"""
    st, hd, _, _, _ = _get(s, proto, f"{opath}?k={key}")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)


def _streams_after_sentinel(s, proto, uri):
    """the agent's response streams for uri, read once a later tap (the
    sentinel /u/z) has finished: a NOTIFY for uri would have arrived
    before it.  Waits for this call's sentinel, not an earlier one, and
    reads uri's streams from the same stats"""
    def done(x):
        return [r for r in x["res_streams"]
                if "/u/z" in (r.get("uri") or "") and r["last"]]

    n = len(done(s.agents[0].stats()))
    st, _, got, _, _ = _get(s, proto, "/u/z")
    assert st == 200 and got == SENTINEL["body"]
    stats = wait_stats(s.agents[0], lambda x: len(done(x)) > n)
    assert len(done(stats)) == n + 1, stats["res_streams"]
    return [r for r in stats["res_streams"]
            if uri in (r.get("uri") or "")]


def _taps(s):
    """(tap_sent, tap_dropped) of the group"""
    g = group_stat(s)
    return g["tap_sent"], g["tap_dropped"]


def _no_alerts(s):
    log = s.error_log()
    assert "[alert]" not in log and "[emerg]" not in log, log[-2000:]


# ---- hold: HIT ---------------------------------------------------------

@pytest.mark.parametrize("size", list(SIZES))
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_hit_allowed_full_body(cached, proto, size):
    """an allowed HIT is answered 200 with the whole cached body; the
    agent inspected all of it"""
    body = _body_of(SIZES[size])
    be, s = cached(proto, {"/o/a": _reply(body)})
    _warm(s, proto, "/o/a", "a")

    st, hd, got, tail, el = _get(s, proto, "/h/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert len(got) == len(body) and got == body
    assert tail == b""
    assert el < 5, el
    assert [h[1] for h in be.hits] == ["/o/a?k=a"]

    _check_held(s, "/h/a", body)
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_hit_denied_no_body_after(cached, proto):
    """a denied 64k HIT gets the deny answer and not one byte of the
    cached body, before or after it"""
    body = _body_of(SIZES["64k"], b"DENYME")
    be, s = cached(proto, {"/o/d": _reply(body)})
    _warm(s, proto, "/o/d", "d")

    st, hd, got, tail, el = _get(s, proto, "/h/d?k=d")
    assert st == 403, (st, hd, got[:200])
    assert b"DENYME" not in got and b"0123456789" not in got
    assert tail == b"", tail[:200]
    assert el < 5, el
    assert [h[1] for h in be.hits] == ["/o/d?k=d"]

    rs = _agent_stream(s, "/h/d")
    assert len(rs) == 1 and rs[0]["last"] and not rs[0]["aborted"], rs
    assert rs[0]["len"] == len(body)
    _no_alerts(s)


# ---- hold: STALE served at request start -------------------------------

@pytest.mark.parametrize("verdict", ["allow", "deny"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_stale_64k(cached, proto, verdict):
    """with proxy_cache_use_stale updating and background update, an
    expired 64k entry is answered STALE from the cache file at request
    start while the refresh runs; it is held and inspected like a HIT.
    The refresh is gated so it cannot finish first."""
    v1 = _body_of(SIZES["64k"], b"DENYME" if verdict == "deny" else b"ONE")
    gate = threading.Event()
    be, s = cached(proto, {
        "/o/s": _reply(v1, headers=AGE1),
        "/h/s": _reply(_body_of(SIZES["64k"], b"TWO"), headers=AGE1,
                       gate=(0, gate))})
    try:
        _warm(s, proto, "/o/s", "s")
        _expire()

        st, hd, got, tail, el = _get(s, proto, "/h/s?k=s", gate.set)
        assert hd.get("x-cache") == "STALE", hd
        if verdict == "allow":
            assert st == 200 and got == v1, (st, hd)
        else:
            assert st == 403, (st, hd, got[:200])
            assert b"DENYME" not in got and b"0123456789" not in got
        assert tail == b"", tail[:200]
        assert el < 5, el
    finally:
        gate.set()

    _check_held(s, "/h/s", v1)
    # the refresh itself went upstream (a subrequest, not inspected)
    _wait_done(be, "/h/s?k=s")
    assert [h[1] for h in be.hits] == ["/o/s?k=s", "/h/s?k=s"], be.hits
    _no_alerts(s)


# ---- async tap: file-backed bodies end the copy -------------------------

# with sendfile on, nginx passes a body it sends from a file on as file
# bufs on these connections (plain HTTP and kTLS); under TLS without
# kTLS it reads the file into memory itself before the tap sees it
FILE_PROTOS = ("h1", "h1ktls", "h2ktls")


def _check_tap(rs, body, cap=CAP):
    assert len(rs) == 1, rs
    r = rs[0]
    n = min(cap, len(body))
    assert r["last"] and not r["aborted"], r
    assert r["len"] == n, (r["len"], n)
    assert r["trunc"] == (len(body) > cap), r
    assert r["sha"] == _sha(body[:n]), r


def _check_file_tap(rs, body, proto, cap=CAP):
    """the tap of a body nginx sends from a cache file: on a sendfile
    connection it ends LAST|TRUNCATED at the first file buf, before any
    body byte; otherwise nginx read the file into memory and the agent
    has the body up to the cap"""
    if proto not in FILE_PROTOS:
        _check_tap(rs, body, cap)
        return
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["last"] and r["trunc"] and not r["aborted"], r
    assert r["len"] == 0, r


def _file_trunc(proto, body, cap=CAP):
    """tap_trunc of one such tap"""
    return int(proto in FILE_PROTOS or len(body) > cap)


@pytest.mark.parametrize("size", list(SIZES))
@pytest.mark.parametrize("proto", TAP_PROTOS)
def test_tap_cache_miss_file_bufs_truncated(cached, proto, size):
    """a cacheable MISS with sendfile on: nginx writes the body to the
    cache temp file and sends it from there, so a plain or kTLS tap ends
    LAST|TRUNCATED before any body byte and tap_trunc counts it; the
    client gets the whole body, and the response is stored as without
    xngin (the observer location gets a HIT)"""
    body = _body_of(SIZES[size])
    be, s = cached(proto, {"/t/m": _reply(body)})
    st, hd, got, tail, _ = _get_checked(s, proto, "/t/m?k=m")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    _check_file_tap(_agent_stream(s, "/t/m"), body, proto)
    assert group_stat(s)["tap_trunc"] == _file_trunc(proto, body)

    st, hd, got, _, _ = _get(s, proto, "/o/m?k=m")
    assert st == 200 and hd.get("x-cache") == "HIT" and got == body
    assert [h[1] for h in be.hits] == ["/t/m?k=m"]
    _no_alerts(s)


@pytest.mark.parametrize("setting", ["no_cache", "unbuffered",
                                     "no_temp_file", "sendfile_off"])
def test_tap_cache_miss_settings(cached, setting):
    """settings on a cached location (h1): proxy_no_cache makes the
    response uncacheable, nginx keeps it in memory and the tap copies it
    up to the cap; it is not stored.  proxy_buffering off: the same,
    nginx does not cache an unbuffered response.  Both still look the
    key up: once another location has stored it, the HIT is sent from
    the cache file and not tapped; with proxy_buffering off,
    proxy_cache_bypass skips the lookup and the body is tapped again.
    proxy_max_temp_file_size 0 still has nginx write a cacheable response
    to the cache temp file: the tap ends LAST|TRUNCATED and the response
    is stored.  sendfile off: nginx
    reads the cache temp file into memory for the client, the tap copies
    the MISS and then the HIT up to the cap"""
    loc = {"no_cache": "/tn/", "unbuffered": "/tb/", "no_temp_file": "/tm/",
           "sendfile_off": "/to/"}[setting]
    body = _body_of(SIZES["1m"])
    be, s = cached("h1", _routes("m", _reply(body), loc))
    st, hd, got, tail, _ = _get(s, "h1", f"{loc}m?k=m")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    rs = _agent_stream(s, f"{loc}m")
    if setting in ("no_cache", "unbuffered"):
        _check_tap(rs, body)
        assert _observed(s, "h1", "m", body) == "MISS"
        _hit_tapped(s, "h1", loc, "m", body, 1)
        if setting == "unbuffered":
            st, hd, got, tail, _ = _get(s, "h1", f"{loc}m?k=m&b=1")
            assert st == 200 and hd.get("x-cache") == "BYPASS", (st, hd)
            assert got == body and tail == b""
            _check_tap(_agent_stream(s, f"{loc}m", n=3)[-1:], body)
    elif setting == "sendfile_off":
        _check_tap(rs, body)
        _hit_tapped(s, "h1", loc, "m", body, 1, memory=True)
    else:
        _check_file_tap(rs, body, "h1")
        assert _observed(s, "h1", "m", body) == "HIT"
    assert group_stat(s)["tap_trunc"] == {"no_temp_file": 1,
                                          "unbuffered": 3}.get(setting, 2)
    _no_alerts(s)


@pytest.mark.parametrize("ignored", [False, True])
def test_tap_cache_unbuffered_x_accel_buffering(cached, ignored):
    """proxy_buffering off and an upstream that answers
    X-Accel-Buffering: yes (h1): nginx buffers that response after all,
    so a cacheable MISS and a proxy_cache_bypass refill are stored and
    sent from the cache temp file, and the tap ends LAST|TRUNCATED
    before any body byte.  proxy_ignore_headers X-Accel-Buffering keeps
    buffering off: both are tapped up to the cap and the MISS is not
    stored"""
    loc = "/ty/" if ignored else "/tb/"
    body = _body_of(SIZES["1m"])
    hdrs = dict(CC, **{"X-Accel-Buffering": "yes"})
    be, s = cached("h1", _routes("m", _reply(body, headers=hdrs), loc))

    def check(rs):
        if ignored:
            _check_tap(rs, body)
        else:
            _check_file_tap(rs, body, "h1")

    st, hd, got, tail, _ = _get(s, "h1", f"{loc}m?k=m")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    check(_agent_stream(s, f"{loc}m"))
    assert _observed(s, "h1", "m", body) == ("MISS" if ignored else "HIT")

    # stored either way now (the observer stored it if the MISS did not):
    # a refill that skips the lookup
    st, hd, got, tail, _ = _get(s, "h1", f"{loc}m?k=m&b=1")
    assert st == 200 and hd.get("x-cache") == "BYPASS", (st, hd)
    assert got == body and tail == b""
    rs = _agent_stream(s, f"{loc}m", n=2)
    assert len(rs) == 2, rs
    check(rs[-1:])
    assert group_stat(s)["tap_trunc"] == 2
    assert len(_fetches(be)) == (3 if ignored else 2), be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", ["h1", "h1ktls"])
def test_tap_uncached_sendfile_full_copy(cached, proto):
    """an uncached proxied response with sendfile on (the client keeps
    up: nothing spills) is copied up to the cap"""
    body = _body_of(SIZES["1m"])
    be, s = cached(proto, {"/u/p": _reply(body)})
    st, _, got, _, _ = _get_checked(s, proto, "/u/p")
    assert st == 200 and got == body
    _check_tap(_agent_stream(s, "/u/p"), body)
    _no_alerts(s)


@functools.lru_cache(maxsize=None)
def _has_debug():
    """this nginx was built --with-debug (debug log lines)"""
    out = subprocess.run([stacklib.NGINX_BIN, "-V"], capture_output=True,
                         text=True, timeout=30)
    return "--with-debug" in out.stderr


# what a tapped request may read beyond the untapped one: the agent's
# replies on its conn, and run-to-run noise; below the smallest cap
READ_SLACK = 16384


def _worker_rchar(s):
    """bytes the nginx worker has read so far: /proc/<pid>/io rchar,
    which read(), pread() and sendfile() add to (native file AIO does
    not).  The test is skipped without a readable procfs"""
    if not os.path.exists("/proc/self/io"):
        pytest.skip("no /proc/<pid>/io")

    def worker(p):
        try:
            with open(f"/proc/{p}/cmdline", "rb") as f:
                return b"worker process" in f.read()
        except OSError:
            return False

    # the master's other children are the cache manager and loader
    pids = [p for p in s.worker_pids() if worker(p)]
    if len(pids) != 1:
        pytest.skip(f"no single readable worker: {pids}")
    try:
        with open(f"/proc/{pids[0]}/io") as f:
            for ln in f:
                k, v = ln.split(":")
                if k == "rchar":
                    return int(v)
    except (OSError, ValueError):
        pass
    pytest.skip("/proc/<pid>/io not readable")


_READ_RE = re.compile(r" (thread )?read: (\d+), (\w+), (\d+), (\d+)$")
_AIO_RE = re.compile(r" aio complete:\d @(\d+):(\d+) ")


def _debug_reads(path, start):
    """bytes nginx read from files into memory, from the debug log past
    offset `start`: ngx_read_file, thread and native AIO reads.  The
    last two log the same read when they start it and when they collect
    it, so such a read counts once"""
    seen, total = set(), 0
    with open(path, "rb") as f:
        f.seek(start)
        for n, ln in enumerate(f.read().decode(errors="replace")
                               .splitlines()):
            m = _READ_RE.search(ln)
            if m:
                thread, fd, buf, size, off = m.groups()
                # every sync read counts
                key = ("t", fd, buf, off) if thread else n
            else:
                m = _AIO_RE.search(ln)
                if not m:
                    continue
                off, size = m.groups()
                key = ("a", off)
            if key not in seen:
                seen.add(key)
                total += int(size)
    return total


def _h1_get_slow(port, path, slow, tls=False, timeout=10):
    """an HTTP/1.1 GET whose client reads the first `slow` bytes in
    small, paced reads with a small receive buffer, so nginx's writes
    stall (both copy buffers in use), then drains the rest at once;
    (status, headers, body), the body as far as it came before the
    close"""
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    c.settimeout(timeout)
    c.connect(("127.0.0.1", port))
    if tls:
        ctx = ssl._create_unverified_context()
        ctx.set_alpn_protocols(["http/1.1"])
        c = ctx.wrap_socket(c, server_hostname="localhost")
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
              "Connection: close\r\n\r\n".encode())
    buf = bytearray()
    while True:
        d = c.recv(4096 if len(buf) < slow else 1 << 18)
        if not d:
            break
        buf += d
        if len(buf) < slow:
            time.sleep(0.002)
    c.close()
    head, sep, rest = bytes(buf).partition(b"\r\n\r\n")
    assert sep, bytes(buf[:300])
    msg = _h1_frame(bytes(buf))
    if msg is not None:
        return msg[0], msg[1], msg[2]
    lines = head.decode("latin-1").split("\r\n")
    hdrs = dict((k.strip().lower(), v.strip()) for k, v in
                (ln.split(":", 1) for ln in lines[1:]))
    return int(lines[0].split()[1]), hdrs, rest


@functools.lru_cache(maxsize=None)
def _has_file_aio():
    """this nginx was built --with-file-aio (aio on)"""
    out = subprocess.run([stacklib.NGINX_BIN, "-V"], capture_output=True,
                         text=True, timeout=30)
    return "--with-file-aio" in out.stderr


@pytest.mark.parametrize("aio", ["off", "threads", "threads_write", "on"])
@pytest.mark.parametrize("phase", ["miss", "hit", "miss1m", "hit1m",
                                   "spill"])
@pytest.mark.parametrize("proto", ["h1", "h1slow", "h1ktls", "h1ktlsslow",
                                   "h2ktls"])
def test_tap_reads_no_file(cached, tmp_path, proto, phase, aio):
    """a tapped proxied response with sendfile on reads no more file
    bytes than the same request through a location without xngin: the
    tap never reads a file, the client gets the whole body by sendfile.
    A cacheable MISS and a HIT (64 KiB and 1 MiB caps) from the cache
    file, and an uncached body that spills to a temp file for a slow
    client before the 1 MiB cap is full.  Read volume: /proc rchar, or
    the reads into memory in the debug log for native AIO, which rchar
    does not see, and for the spill, where rchar also counts sendfile
    bytes and so how much spilled.  The slow cases back nginx up
    through a 512 KiB socket buffer and then drain at once.
    threads_write: the cache temp file is written in threads too
    (aio_write on)"""
    if aio.startswith("threads") and not _has_threads():
        pytest.skip("nginx built without threads")
    if aio == "on" and not _has_file_aio():
        pytest.skip("nginx built without file AIO")
    debug = aio == "on" or phase == "spill"
    if debug and not _has_debug():
        pytest.skip("nginx built without debug log")
    hit = phase.startswith("hit")
    cap = CAP if phase in ("miss", "hit") else 1 << 20
    body = _body_of((4 << 20) + 12345 + 2 * cap)
    loc = {"spill": "/uq/"}.get(phase, "/tq/" if cap > CAP else "/t/")
    wire = proto.replace("slow", "")
    tls = wire != "h1"
    srv = ("aio threads; aio_write on; " if aio == "threads_write"
           else f"aio {aio}; ")
    if phase == "spill":
        srv += ("proxy_buffers 4 4k; proxy_buffer_size 4k; "
                "proxy_temp_file_write_size 8k; ")
    port = None
    if proto.endswith("slow"):
        port = stacklib.free_port()
        srv += f"listen {port}{' ssl' if tls else ''} sndbuf=512k; "
    dbg = tmp_path / "debug.log"
    # the body bytes nginx sent for each measured request (tagged with
    # ?m=): rchar counts those sent with sendfile
    sent = tmp_path / "sent.log"
    srv += f"access_log {sent} xsent; "
    be, s = cached(wire, {"/o/r": _reply(body), "/t/r": _reply(body),
                          "/tq/r": _reply(body), "/uq/r": _reply(body),
                          "/ou/r": _reply(body)}, srv_more=srv,
                   main_more=("log_format xsent '$arg_m $body_bytes_sent';\n"
                              + (f"error_log {dbg} debug;\n"
                                 if debug else "")))

    def sent_bytes(tag):
        """the body bytes sent for the request tagged `tag`, once its
        log line is written (after the client may have the response)"""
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

    def fetch(path):
        if port is None:
            st, hd, got, tail, _ = _get_checked(s, wire, path)
            assert tail == b""
            return st, hd, got
        k0 = _ktls_tx()
        res = _h1_get_slow(port, path, 1 << 17, tls=tls)
        if wire.endswith("ktls") and (k0 is None or _ktls_tx() <= k0):
            pytest.skip("kTLS not available on this host")
        return res

    def reads(path, xcache, tag):
        if debug:
            r0 = dbg.stat().st_size
        else:
            r0 = _worker_rchar(s)
        st, hd, got = fetch(f"{path}{'&' if '?' in path else '?'}m={tag}")
        assert st == 200 and hd.get("x-cache") == xcache, (st, hd)
        if port is not None and wire.endswith("ktls") and got != body:
            # nginx, with or without xngin, now and then ends a kTLS
            # response a few KiB early under this backpressure (logs
            # nothing, status 200); not what this test is about: the
            # reads are done either way
            assert body.startswith(got) and len(got) > len(body) // 2
        else:
            assert got == body
        if debug:
            # reads into memory only: sendfile bytes are not in them
            return _debug_reads(dbg, r0)
        # less what this response sent, so a short response neither
        # hides reads nor counts as them
        return _worker_rchar(s) - r0 - sent_bytes(tag)

    if phase == "spill":
        base = reads("/ou/r", None, "base")
        tapped = reads("/uq/r", None, "tapped")
    elif hit:
        _warm(s, wire, "/o/r", "r")
        base = reads("/o/r?k=r", "HIT", "base")
        tapped = reads(f"{loc}r?k=r", "HIT", "tapped")
    else:
        base = reads("/o/r?k=b", "MISS", "base")
        tapped = reads(f"{loc}r?k=r", "MISS", "tapped")

    assert tapped - base <= READ_SLACK, (tapped, base)
    rs = _agent_stream(s, f"{loc}r")
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["last"] and r["trunc"] and not r["aborted"], r
    assert r["len"] <= cap and r["sha"] == _sha(body[:r["len"]]), r
    if phase != "spill":
        assert r["len"] == 0, r
    _no_alerts(s)


def _xa(path):
    return dict(CC, **{"X-Accel-Redirect": path})


@pytest.mark.parametrize("src", ["uncached", "cached", "cached_named"])
def test_tap_x_accel_static_unchanged(cached, src):
    """X-Accel-Redirect from a proxied response (uncached, or a cached
    HIT, to a URI or a named location) to a static file with sendfile
    on: the file is tapped but not read (headers and an empty
    LAST|TRUNCATED); the client gets the file"""
    body = _body_of(SIZES["64k"])
    if src == "uncached":
        be, s = cached("h1", {"/u/x": {"headers": _xa("/s/f.html"),
                                       "body": b""}})
        path = uri = "/u/x"
        (s.www / "f.html").write_bytes(body)
    else:
        to = "@st" if "named" in src else "/s/f.html"
        be, s = cached("h1", {"/o/x": {"headers": _xa(to), "body": b""}})
        path, uri = "/t/x?k=x", "/t/x"
        (s.www / "f.html").write_bytes(body)
        (s.www / "t").mkdir()
        (s.www / "t" / "x").write_bytes(body)
        st, hd, _, _, _ = _get(s, "h1", "/o/x?k=x")
        assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)

    st, _, got, _, _ = _get(s, "h1", path)
    assert st == 200 and got == body

    rs = _agent_stream(s, uri)       # the agent sees the client's URI
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["len"] == 0 and r["trunc"] and r["last"], r
    assert not r["aborted"]
    assert len(be.hits) == 1, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("route", ["x_accel", "error_page_412",
                                   "error_page_416", "error_page_416_bare",
                                   "error_page_416_return"])
def test_tap_cache_hit_to_named_local_handler(cached, route):
    """from a cached response (HIT) to a named location with a content
    handler of its own (empty_gif) or a `return`, by X-Accel-Redirect or
    by an error_page (also `=`, which keeps no error status) for the 412
    of a failed If-Unmodified-Since or the 416 of a Range past the end:
    the local body is in memory and is tapped in full"""
    want = b"GIF8"
    if route == "x_accel":
        loc, hdrs, req = "/t/", _xa("@gif"), {}
    elif route == "error_page_412":
        loc = "/tg/"
        hdrs = dict(CC, **{"Last-Modified": "Wed, 01 Jan 2025 00:00:00 GMT"})
        req = {"If-Unmodified-Since": "Mon, 01 Jan 2024 00:00:00 GMT"}
    else:
        loc = {"error_page_416": "/tg/", "error_page_416_bare": "/tz/",
               "error_page_416_return": "/tw/"}[route]
        req = {"Range": "bytes=999999-"}
        hdrs = dict(CC, **{"Accept-Ranges": "bytes"})
        if route == "error_page_416_return":
            want = RET.encode()
    body = _body_of(SIZES["4k"])
    be, s = cached("h1", {"/o/g": _reply(body, headers=hdrs)})
    _warm(s, "h1", "/o/g", "g")

    st, hd, got, _ = raw_get(s.listen_port, f"{loc}g?k=g", headers=req)
    assert st in (200, 412, 416) and got.startswith(want), \
        (st, hd, got[:50])
    assert [h[1] for h in be.hits] == ["/o/g?k=g"]

    rs = _agent_stream(s, f"{loc}g")
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["last"] and not r["aborted"] and not r["trunc"], r
    assert r["len"] == len(got) and r["sha"] == _sha(got), r
    _no_alerts(s)


# ---- async tap: responses served from the cache file -------------------

def test_tap_cache_hit_client_gone_after_last(cached, tmp_path):
    """a tapped HIT (h1, sendfile, aio threads) ends LAST|TRUNCATED at
    the cache file's first buf; the client then closes mid-body.  No
    ABORT and no other frame follows the LAST, tap_trunc counts once,
    and the stream slot is free for the next tap (keepalive 1,
    max_streams 2: one conn)"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["1m"])
    sent = tmp_path / "sent.log"
    # a small send buffer keeps most of the body in nginx
    port = stacklib.free_port()
    be, s = cached("h1", {"/o/g": {"headers": CC, "body": body}},
                   srv_more=(f"aio threads; access_log {sent} xsent; "
                             f"listen {port} sndbuf=32k; "),
                   main_more="log_format xsent '$arg_m $body_bytes_sent';",
                   group_more="keepalive 1; max_streams 2;")
    _warm(s, "h1", "/o/g", "g")

    def check(rs):
        """one stream: the NOTIFY and a single empty LAST|TRUNCATED"""
        assert len(rs) == 1, rs
        r = rs[0]
        assert r["last"] and r["lasts"] == 1 and r["trunc"], r
        assert r["len"] == 0 and r["frames"] == 1, r
        assert not r["aborted"], r

    c = socket.socket()
    c.settimeout(10)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.connect(("127.0.0.1", port))
    c.sendall(b"GET /t/g?k=g&m=gone HTTP/1.1\r\nHost: x\r\n\r\n")
    try:
        assert c.recv(1000).startswith(b"HTTP/1.1 200")
        check(_agent_stream(s, "/t/g"))
    finally:
        c.close()
    # the request has ended, short of the body, once nginx saw the
    # client go
    end = time.time() + 5
    while True:
        got = [ln.split()[1] for ln in (sent.read_text().splitlines()
                                        if sent.exists() else [])
               if ln.split()[0] == "gone"]
        if got or time.time() > end:
            break
        time.sleep(0.05)
    assert len(got) == 1 and int(got[0]) < len(body), got

    # the sentinel, a small uncached body tapped whole, goes over the
    # same agent conn: a frame nginx queued for /t/g during the client
    # cleanup has arrived once the sentinel's LAST has
    check(_streams_after_sentinel(s, "h1", "/t/g"))
    _check_tap(_agent_stream(s, "/u/z"), SENTINEL["body"])
    st = s.agents[0].stats()
    assert st["aborts"] == 0 and st["orphan_aborts"] == 0, st
    assert st["orphan_bodies"] == 0, st
    assert group_stat(s)["tap_trunc"] == 1
    assert [c["streams"] for c in group_stat(s)["agents"][0]["conns"]] \
        == [0]
    assert _taps(s) == (2, 0)
    _no_alerts(s)


def _check_hit_trunc(s, uri, body):
    """one tap for uri (the client's URI), read after the sentinel: on
    this sendfile connection a single empty LAST|TRUNCATED; tap_trunc
    counts it once, the sentinel is tapped whole"""
    rs = _streams_after_sentinel(s, "h1", uri)
    _check_file_tap(rs, body, "h1")
    assert rs[0]["lasts"] == 1, rs
    assert group_stat(s)["tap_trunc"] == 1
    assert _taps(s) == (2, 0)
    return rs[0]


@pytest.mark.parametrize("src", ["return", "proxied"])
def test_tap_cache_hit_as_error_page(cached, src):
    """an error_page target on a cached location: the client gets the
    cached body under the error status, from a local `return 404` or
    from an intercepted upstream 404.  The HIT is tapped like any
    other"""
    body = _body_of(SIZES["64k"])
    be, s = cached("h1", {"/o/e": _reply(body),
                          "/tp/x": {"status": 404, "body": b"nf",
                                    "headers": {"Content-Type":
                                                "text/html"}}})
    _warm(s, "h1", "/o/e", "e")
    loc = "/te/" if src == "return" else "/tp/"

    st, hd, got, tail, _ = _get(s, "h1", f"{loc}x?k=x")
    assert st == 404 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    assert _check_hit_trunc(s, f"{loc}x", body)["status"] == 404
    assert len(_fetches(be)) == (1 if src == "return" else 2), be.hits
    _no_alerts(s)


def test_tap_cache_hit_in_named_location(cached):
    """a HIT served by a cached named location (reached by try_files)
    is tapped like one in a prefix location"""
    body = _body_of(SIZES["64k"])
    be, s = cached("h1", {"/o/a": _reply(body)})
    _warm(s, "h1", "/o/a", "a")

    st, hd, got, tail, _ = _get(s, "h1", "/n/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    assert _check_hit_trunc(s, "/n/a", body)["status"] == 200
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("warmed", ["observer", "self"])
@pytest.mark.parametrize("proto", TAP_PROTOS)
def test_tap_cache_hit_tapped(cached, proto, warmed):
    """an async HIT is tapped like any response: a NOTIFY, then on a
    sendfile connection an empty LAST|TRUNCATED at the cache file's
    first buf (tap_trunc counts it), under TLS without kTLS the body up
    to the cap.  The client gets the cached body.  Filled by the
    observer or by a tapped MISS on the same location"""
    body = _body_of(SIZES["64k"])
    be, s = cached(proto, {"/o/a": {"headers": CC, "body": body},
                           "/t/a": {"headers": CC, "body": body}})
    if warmed == "observer":
        _warm(s, proto, "/o/a", "a")
    else:
        st, hd, got, _, _ = _get_checked(s, proto, "/t/a?k=a")
        assert st == 200 and hd.get("x-cache") == "MISS" and got == body
        _check_file_tap(_agent_stream(s, "/t/a"), body, proto)
    misses = 0 if warmed == "observer" else 1
    trunc = _file_trunc(proto, body)
    assert _taps(s) == (misses, 0)

    st, hd, got, tail, _ = _get_checked(s, proto, "/t/a?k=a")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    assert len(be.hits) == 1, be.hits

    rs = _agent_stream(s, "/t/a", n=misses + 1)
    assert len(rs) == misses + 1, rs
    _check_file_tap(rs[-1:], body, proto)
    assert _taps(s) == (misses + 1, 0)
    assert group_stat(s)["tap_trunc"] == trunc * (misses + 1)
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_tap_cache_stale(cached, proto):
    """an expired entry answered STALE from the cache file at request
    start (use_stale updating, background update gated so it cannot
    finish first) is tapped like a HIT.  The refresh subrequest is never
    tapped"""
    v1 = _body_of(SIZES["64k"], b"ONE")
    gate = threading.Event()
    be, s = cached(proto, {
        "/o/s": _reply(v1, headers=AGE1),
        "/t/s": _reply(_body_of(SIZES["64k"], b"TWO"), headers=AGE1,
                       gate=(0, gate))})
    try:
        _warm(s, proto, "/o/s", "s")
        _expire()

        st, hd, got, tail, _ = _get(s, proto, "/t/s?k=s", gate.set)
        assert st == 200 and hd.get("x-cache") == "STALE", (st, hd)
        assert got == v1 and tail == b""
    finally:
        gate.set()

    _wait_done(be, "/t/s?k=s")
    assert [h[1] for h in be.hits] == ["/o/s?k=s", "/t/s?k=s"], be.hits

    _check_file_tap(_streams_after_sentinel(s, proto, "/t/s"), v1, proto)
    assert _taps(s) == (2, 0)                # + the sentinel
    _no_alerts(s)


@pytest.mark.parametrize("verdict", ["allow", "deny"])
@pytest.mark.parametrize("buffering", ["on", "off"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_cache_hit_held(cached, proto, buffering, verdict):
    """hold holds and inspects HITs, also in a location with
    proxy_buffering off (a HIT filled by a buffered location on the zone
    is read from the cache file, not streamed from the upstream)"""
    loc = "/h/" if buffering == "on" else "/hb/"
    body = _body_of(SIZES["64k"], b"DENYME" if verdict == "deny" else b"ONE")
    be, s = cached(proto, {"/o/a": {"headers": CC, "body": body}})
    _warm(s, proto, "/o/a", "a")

    st, hd, got, tail, _ = _get(s, proto, f"{loc}a?k=a")
    if verdict == "allow":
        assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
        assert got == body
    else:
        assert st == 403, (st, hd, got[:200])
        assert b"DENYME" not in got
    assert tail == b""

    _check_held(s, f"{loc}a", body)
    _no_alerts(s)


# ---- hold: what is stored ----------------------------------------------

def _fetches(be):
    """the backend's requests, less the sentinel's"""
    return [h[1] for h in be.hits if h[1] != "/u/z"]


def _routes(key, spec, *locs):
    """the same backend reply for key under each location and the
    observer /o/"""
    return {f"{loc}{key}": spec for loc in ("/o/",) + locs}


def _observed(s, proto, key, body=None):
    """X-Cache of the observer location (no xngin, same zone and key)
    for key: HIT when the entry was stored, MISS when it was not (the
    observer then fetches and stores it itself)"""
    st, hd, got, _, _ = _get(s, proto, f"/o/{key}?k={key}")
    assert st == 200, (st, hd)
    if body is not None:
        assert got == body
    return hd.get("x-cache")


def _kill_agent(s):
    """kill the agent and wait until nginx has no ready conn to it"""
    s.agents[0].kill()
    end = time.time() + 5
    while time.time() < end:
        conns = group_stat(s)["agents"][0]["conns"]
        if not any(c.get("ready") for c in conns):
            return
        time.sleep(0.05)
    raise AssertionError("the agent conn is still ready")


def _bg_get(s, proto, path):
    """_get() in a thread: join() waits for the thread and returns what
    _get() returned or re-raises what it raised.  The h2 skip is taken
    here: raised in the thread it would only surface at join(), after
    the caller has waited for a request that was never sent"""
    if proto.startswith("h2"):
        _h2_mods()
    res = {}

    def run():
        try:
            res["r"] = _get(s, proto, path)
        except BaseException as e:      # noqa: B902 -- re-raised in join
            res["e"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()

    def join(timeout=15):
        t.join(timeout)
        assert not t.is_alive(), f"{path}: still running"
        if "e" in res:
            raise res["e"]
        return res["r"]

    return join


def _wait_done(be, path, timeout=5, must=True):
    """the backend has sent its whole reply to path (must=False: or the
    timeout ran out)"""
    end = time.time() + timeout
    while path not in be.done and time.time() < end:
        time.sleep(0.05)
    assert path in be.done or not must, (path, be.done)


def _lose_agent_mid_download(s, proto, path, gate, uri, open_tap=False):
    """request path (its reply gated after 4 KiB), kill the agent once it
    has the NOTIFY for uri, then let the body finish: the response.
    open_tap: first check that uri's tap has not ended"""
    try:
        join = _bg_get(s, proto, path)
        _wait_notify(s, uri)
        if open_tap:
            _check_tap_open(s, uri)
        _kill_agent(s)
        gate.set()
        return join()
    finally:
        gate.set()


def _check_tap_open(s, uri):
    """uri's one tap has not ended: nginx still has its stream on an
    agent conn and has counted no cut, and the agent has no LAST,
    TRUNCATED or ABORT for it"""
    conns = group_stat(s)["agents"][0]["conns"]
    assert sum(c["streams"] for c in conns) == 1, conns
    assert group_stat(s)["tap_trunc"] == 0
    rs = [r for r in s.agents[0].stats()["res_streams"]
          if uri in (r.get("uri") or "")]
    assert len(rs) == 1, rs
    r = rs[0]
    assert not r["last"] and not r["trunc"] and not r["aborted"], r


def _wait_notify(s, uri):
    """the agent has the response NOTIFY for uri"""
    st = wait_stats(s.agents[0], lambda x: any(
        uri in (r.get("uri") or "") for r in x["res_streams"]))
    assert any(uri in (r.get("uri") or "") for r in st["res_streams"]), st


def _gated(body, gate, mode="cl"):
    """a reply that sends its head and the first 4 KiB, then waits for
    gate"""
    return _reply(body, mode=mode, gate=(4096, gate))


@functools.lru_cache(maxsize=None)
def _has_threads():
    """this nginx was built --with-threads (aio threads)"""
    out = subprocess.run([stacklib.NGINX_BIN, "-V"], capture_output=True,
                         text=True, timeout=30)
    return "--with-threads" in out.stderr


@pytest.mark.parametrize("aio", ["off", "threads"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_allowed_miss_stored(cached, proto, aio):
    """an allowed held MISS is stored as without xngin.  With aio threads
    copy_filter reads the cache temp file in a thread: body bufs reach
    the hold after the upstream has finished, which is no failure; the
    agent inspected the whole body either way"""
    if aio == "threads" and not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["64k" if aio == "off" else "1m"])
    be, s = cached(proto, _routes("a", _reply(body), "/h/"),
                   srv_more=f"aio {aio}; ")
    st, hd, got, tail, _ = _get(s, proto, "/h/a?k=a")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    _check_held(s, "/h/a", body)
    assert _observed(s, proto, "a", body) == "HIT"
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_denied_after_body_stored_denied_again(cached, proto):
    """a body verdict arrives after the cache commit: a DENY on the whole
    body leaves the entry stored.  A later HIT on the hold location is
    inspected and denied again; a location without xngin serves it"""
    body = _body_of(SIZES["64k"], b"DENYME")
    be, s = cached(proto, _routes("d", _reply(body), "/h/"))
    st, hd, got, tail, _ = _get(s, proto, "/h/d?k=d")
    assert st == 403 and b"0123456789" not in got and tail == b"", st

    assert _observed(s, proto, "d", body) == "HIT"

    st, hd, got, tail, _ = _get(s, proto, "/h/d?k=d")
    assert st == 403 and b"0123456789" not in got and tail == b"", st
    assert len(_fetches(be)) == 1, be.hits

    rs = _agent_stream(s, "/h/d", n=2)
    assert len(rs) == 2, rs
    assert all(r["last"] and r["len"] == len(body) for r in rs), rs
    _no_alerts(s)


@pytest.mark.parametrize("mode", ["cl", "chunked"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_oversize_pass_not_stored(cached, proto, mode):
    """xngin_res_oversize pass (the default) passes a body over the cap
    through uninspected: declared over it (decided at header time) or
    found over it mid-body (chunked).  It is not stored"""
    body = _body_of(SIZES["1m"])
    be, s = cached(proto, _routes("p", _reply(body, mode=mode),
                                  "/hp/"))
    st, hd, got, tail, _ = _get(s, proto, "/hp/p?k=p")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert _observed(s, proto, "p", body) == "MISS"
    assert _fetches(be) == ["/hp/p?k=p", "/o/p?k=p"], be.hits

    rs = _streams_after_sentinel(s, proto, "/hp/p")
    if mode == "cl":
        assert rs == []
    else:
        assert len(rs) == 1 and rs[0]["aborted"], rs
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_oversize_pass_agent_lost_not_stored(cached, proto):
    """the agent is lost after the request verdict, before the response
    headers: a body declared over the cap still passes through under
    xngin_res_oversize pass (it would not be inspected with the agent
    up either), not the xngin_fail close answer.  It is not stored"""
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    be, s = cached(proto, _routes("q", _reply(body, head_gate=gate),
                                  "/hp/"))
    try:
        join = _bg_get(s, proto, "/hp/q?k=q")
        end = time.time() + 5
        while "/hp/q?k=q" not in _fetches(be) and time.time() < end:
            time.sleep(0.05)
        assert _fetches(be) == ["/hp/q?k=q"], be.hits
        _kill_agent(s)
        gate.set()
        st, hd, got, tail, _ = join()
    finally:
        gate.set()
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert _observed(s, proto, "q", body) == "MISS"
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_fail_open_agent_down_not_stored(cached, proto):
    """hold under xngin_fail open with the agent down: the response is
    released uninspected at header time and not stored"""
    body = _body_of(SIZES["64k"])
    be, s = cached(proto, _routes("a", _reply(body), "/ho/"))
    _kill_agent(s)

    st, hd, got, tail, _ = _get(s, proto, "/ho/a?k=a")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert _observed(s, proto, "a", body) == "MISS"
    assert len(_fetches(be)) == 2, be.hits
    _no_alerts(s)


EARLY = {"early": (403, None), "eredir": (302, None),
         "ebody": (200, b"REPLACED"), "estream": (200, b"STREAMED"),
         "e204": (204, b"")}


@pytest.mark.parametrize("verdict", list(EARLY))
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_early_verdict_not_stored(cached, proto, verdict):
    """a deny, redirect, replacement or streamed replacement verdict that
    arrives before the body ends (the upstream stalls after 4 KiB until
    the client has the answer): not stored"""
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    be, s = cached(proto, {f"/h/{verdict}": _gated(body, gate),
                           f"/o/{verdict}": _reply(body)})
    want, out = EARLY[verdict]
    try:
        st, hd, got, tail, el = _get(s, proto, f"/h/{verdict}?k={verdict}",
                                     gate.set)
        assert st == want, (st, hd)
        assert b"0123456789" not in got and tail == b""
        if out is not None:
            assert got == out, got[:200]
        assert el < 5, el
    finally:
        gate.set()
    # a stored body would be committed once the upstream reply ends
    _wait_done(be, f"/h/{verdict}?k={verdict}", 2, must=False)

    assert _observed(s, proto, verdict, body) == "MISS"
    assert len(_fetches(be)) == 2, be.hits
    _no_alerts(s)


# an LD_PRELOAD shim, built per test from this source: every positioned
# file write (pwrite, pwritev) of a thread other than the main one
# creates <gate>.entered, then blocks until <gate>.release exists (at
# most 10 s); with READ_GATE the same goes for positioned reads (pread)
# past offset 0 (a cache file's header read at the start passes).
# With aio threads and aio_write on, the upstream writes its cache temp
# file in a thread-pool thread; with aio threads, nginx's copy filter
# reads the in-file body into memory there: the test decides how long
# that write or read stays in flight.  The worker's own writes and reads
# (logs, cache headers) pass.  The gate paths are read in the master at
# load time: nginx clears the environment of its workers, which fork
# from it and keep the shim loaded.  nginx is built with 64-bit file
# offsets and calls the *64 variants
GATE_C = r"""
#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

/* empty: the shim does nothing for that kind of file op */
static char  wgate[PATH_MAX - 16], rgate[PATH_MAX - 16];

static void
gate_from_env(char *gate, size_t size, const char *name)
{
    const char *v = getenv(name);

    if (v != NULL && strlen(v) < size) {
        strcpy(gate, v);
    }
}

__attribute__((constructor)) static void
init(void)
{
    gate_from_env(wgate, sizeof(wgate), "WRITE_GATE");
    gate_from_env(rgate, sizeof(rgate), "READ_GATE");
}

static void
wait_gate(const char *gate)
{
    char  path[PATH_MAX];
    int   fd, i;

    if (gate[0] == '\0' || syscall(SYS_gettid) == getpid()) {
        return;
    }

    snprintf(path, sizeof(path), "%s.entered", gate);
    fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd != -1) {
        close(fd);
    }

    snprintf(path, sizeof(path), "%s.release", gate);
    for (i = 0; i < 1000 && access(path, F_OK) != 0; i++) {
        usleep(10000);
    }
}

/* name() waits for gate, then calls the libc function of that name */
#define WRAP(name, gate, args, call)                                 \
    ssize_t name args                                                \
    {                                                                \
        static ssize_t (*real) args;                                 \
        if (real == NULL) {                                          \
            real = (ssize_t (*) args) dlsym(RTLD_NEXT, #name);       \
        }                                                            \
        wait_gate(gate);                                             \
        return real call;                                            \
    }

WRAP(pwrite, wgate, (int fd, const void *b, size_t n, off_t o),
     (fd, b, n, o))
WRAP(pwrite64, wgate, (int fd, const void *b, size_t n, off64_t o),
     (fd, b, n, o))
WRAP(pwritev, wgate, (int fd, const struct iovec *v, int n, off_t o),
     (fd, v, n, o))
WRAP(pwritev64, wgate, (int fd, const struct iovec *v, int n, off64_t o),
     (fd, v, n, o))
WRAP(pread, o ? rgate : "", (int fd, void *b, size_t n, off_t o),
     (fd, b, n, o))
WRAP(pread64, o ? rgate : "", (int fd, void *b, size_t n, off64_t o),
     (fd, b, n, o))
"""


class _Gate:
    """the test side of the gate shim"""

    def __init__(self, base):
        self.base = str(base)

    def entered(self, timeout=0):
        """a thread file op has reached the gate (waits up to timeout)"""
        end = time.time() + timeout
        while not os.path.exists(self.base + ".entered"):
            if time.time() >= end:
                return False
            time.sleep(0.02)
        return True

    @property
    def released(self):
        return os.path.exists(self.base + ".release")

    def release(self):
        """let every gated file op through, now and later"""
        open(self.base + ".release", "w").close()

    def rearm(self):
        """hold the next gated file op again"""
        for ext in (".release", ".entered"):
            if os.path.exists(self.base + ext):
                os.unlink(self.base + ext)


def _gate_env(tmp_path, op="write"):
    """(nginx_env that loads the gate shim for thread file writes or
    reads, its _Gate); skips without a C compiler"""
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler for the gate shim")
    src, so = tmp_path / "gate.c", tmp_path / "gate.so"
    src.write_text(GATE_C)
    try:
        out = subprocess.run([cc, "-shared", "-fPIC", "-o", str(so),
                              str(src), "-ldl"], capture_output=True,
                             text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        pytest.skip(f"gate shim not built: {e}")
    if out.returncode != 0:
        pytest.skip("gate shim not built: " + out.stderr[-300:])
    asan = os.environ.get("ASAN_OPTIONS", "")
    g = _Gate(tmp_path / f"{op}gate")
    # a sanitizer build wants its runtime first in the library list
    return {"LD_PRELOAD": str(so), f"{op.upper()}_GATE": g.base,
            "ASAN_OPTIONS": (asan + ":" if asan else "")
            + "verify_asan_link_order=0"}, g


def _access_lines(s):
    return s.access_log().splitlines()


def _wait_access_lines(s, n, timeout=5):
    """the access log has at least n lines (waits up to timeout)"""
    end = time.time() + timeout
    while len(_access_lines(s)) < n and time.time() < end:
        time.sleep(0.05)
    return _access_lines(s)


def _h1_keepalive_get(port, path, on_done, timeout=10):
    """path on a keep-alive connection with a pipelined probe request
    behind it: (status, headers, body, the probe's status, seconds to
    close)"""
    t0 = time.time()
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
              "GET /__xngin_probe__ HTTP/1.1\r\nHost: localhost\r\n"
              "Connection: close\r\n\r\n".encode())
    buf, msg, err = b"", None, None
    try:
        while True:
            d = c.recv(1 << 18)
            if not d:
                break
            buf += d
            if msg is None:
                msg = _h1_frame(buf)
                if msg is not None:
                    on_done()
    except (socket.timeout, OSError) as e:
        err = e
    finally:
        c.close()
    msg = msg or _h1_frame(buf)
    assert msg is not None, (err, buf[:300])
    assert err is None, (err, msg[:2])
    status, hdrs, body, end = msg
    probe = _h1_frame(buf[end:])
    assert probe is not None, buf[end:end + 300]
    return status, hdrs, body, probe[0], time.time() - t0


def _get_parked(s, be, wg, proto, path, want, answered=True,
                stopped=True):
    """GET path while a thread file op of the request (the cache temp
    file write, or the copy filter's read of the in-file body) is held
    at the gate.  While it is held: the op has reached the gate, the
    module has stopped the upstream, the answer is complete (answered: a
    status-only deny's page waits for the op) and the request has not
    ended (no access-log line); stopped=False: a HIT, no upstream to
    stop.  Then the op is released and the request must
    end: h1 close: the connection closes; h1ka: the keep-alive
    connection answers the pipelined probe; h2: the request is logged
    while the connection stays open.  Returns (status, headers, body,
    seconds to the end)"""
    n0 = len(_access_lines(s))
    v0 = 0 if stopped else s.agents[0].stats()["verdicts"]
    complete, res = threading.Event(), {}

    def in_conn():
        complete.set()
        end = time.time() + 10
        while not wg.released and time.time() < end:
            time.sleep(0.02)
        assert len(_wait_access_lines(s, n0 + 1)) > n0, "not logged"

    def client():
        try:
            if proto == "h1ka":
                st, hd, got, probe, el = _h1_keepalive_get(
                    s.listen_port, path, complete.set, timeout=15)
                assert probe == 204, probe
            elif proto.startswith("h2"):
                st, hd, got, _, el = _h2_get(s.listen_port, path,
                                             timeout=15, in_conn=in_conn)
            else:
                st, hd, got, tail, el = _h1_get(s.listen_port, path,
                                                complete.set, timeout=15)
                assert tail == b""
            res["r"] = st, hd, got, el
        except BaseException as e:      # raised in the test's thread
            res["e"] = e

    t = threading.Thread(target=client, daemon=True)
    t.start()
    try:
        assert wg.entered(5), "no thread file op reached the gate"
        end = time.time() + 5
        while stopped and path not in be.closed and time.time() < end:
            time.sleep(0.02)
        assert path in be.closed or not stopped, \
            "the upstream was not stopped"
        if not stopped:
            # nothing to see stopped: the agent has sent the request's
            # and the response's verdicts, and nginx has had time to
            # take the second
            st = wait_stats(s.agents[0], lambda x: x["verdicts"] >= v0 + 2)
            assert st["verdicts"] >= v0 + 2, st["verdicts"]
            time.sleep(0.3)
        if answered:
            assert complete.wait(5), "no answer while the write is held"
        assert len(_access_lines(s)) == n0, _access_lines(s)[n0:]
    finally:
        wg.release()
    t.join(20)
    assert not t.is_alive()
    if "e" in res:
        raise res["e"]
    lines = _wait_access_lines(s, n0 + 1)
    assert lines[n0].split()[0] == str(want), lines[n0:]
    return res["r"]


@pytest.mark.parametrize("verdict", list(EARLY))
@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_stop_with_cache_write_in_flight(cached, tmp_path, proto,
                                              verdict):
    """aio threads with aio_write on: the cache temp file is written in a
    thread pool, and the write of the first body bytes is still in
    flight when an early verdict lands and the module stops the
    upstream for its own answer.  The thread task belongs to the
    request: the request must outlive it and still end once it
    completes (see _get_parked).  Not stored"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    env, wg = _gate_env(tmp_path)
    be, s = cached("h1" if proto == "h1ka" else proto,
                   {f"/h/{verdict}": _gated(body, gate),
                    f"/o/{verdict}": _reply(body)},
                   srv_more="aio threads; aio_write on; ", nginx_env=env)
    want, out = EARLY[verdict]
    path = f"/h/{verdict}?k={verdict}"
    try:
        st, hd, got, el = _get_parked(s, be, wg, proto, path, want,
                                      answered=verdict != "early")
        assert st == want, (st, hd)
        assert b"0123456789" not in got
        if out is not None:
            assert got == out, got[:200]
        assert el < 8, el
    finally:
        wg.release()
        gate.set()
    _wait_done(be, path, 2, must=False)

    assert _observed(s, "h1" if proto == "h1ka" else proto, verdict,
                     body) == "MISS"
    _no_alerts(s)


# the module's answers in place of a held response whose in-file body
# the copy filter has started to read: (status, body; None: nginx's page
# or the redirect's, as long as its Content-Length).  The early verdicts
# come once the first body bytes are in; emal: a malformed one, which
# the xngin_fail close 503 answers
COPY_ANSWERS = dict(EARLY, edpage=(403, b"DENIED PAGE"),
                    emal=(503, b"503 Service Unavailable\n"))
LATE_RULES = dict(RULES, res_rules=[
    dict(r, behavior=dict(r["behavior"], delay_ms=500))
    if r.get("behavior", {}).get("early") else r
    for r in [{"match": {"uri_contains": "/edpage"},
               "verdict": {"action": "deny", "status": 403,
                           "body": "DENIED PAGE"},
               "behavior": {"early": True}},
              {"match": {"uri_contains": "/emal"},
               "verdict": {"action": "bogus"},
               "behavior": {"early": True}}] + RULES["res_rules"]])


def _check_answer(name, st, hd, got):
    """the answer for COPY_ANSWERS[name], with no upstream byte in it"""
    want, out = COPY_ANSWERS[name]
    assert st == want, (st, hd)
    assert b"0123456789" not in got, (len(got), got[-200:])
    if out is not None:
        assert got == out, got[:200]
    else:
        assert len(got) == int(hd.get("content-length", -1)), hd


def _copy_rig(cached, tmp_path, proto, name, gated, warm=False):
    """(backend, stack, path, its upstream gate, the read gate or None)
    for COPY_ANSWERS[name] under aio threads; warm: the entry is stored
    first (a HIT)"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    env, rg = _gate_env(tmp_path, "read") if gated else (None, None)
    be, s = cached("h1" if proto == "h1ka" else proto,
                   {f"/h/{name}": _gated(body, gate),
                    f"/o/{name}": _reply(body)},
                   srv_more="aio threads; ", nginx_env=env,
                   rules=LATE_RULES)
    if warm:
        # an HTTP/2 fill reads the temp file in a thread too
        rg.release()
        _warm(s, "h1" if proto == "h1ka" else proto, f"/o/{name}", name)
        rg.rearm()
    return be, s, f"/h/{name}?k={name}", gate, rg


@pytest.mark.parametrize("name", list(COPY_ANSWERS))
@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_stop_with_copy_read_in_flight(cached, tmp_path, proto, name):
    """aio threads: the copy filter reads the held in-file body from the
    cache temp file in a thread pool, and that read is still in flight
    when the module answers and stops the upstream.  The read's bytes
    are the void upstream body: none of them follow the answer, also
    for a status-only deny, whose page waits for the read (see
    _get_parked).  Not stored"""
    be, s, path, gate, rg = _copy_rig(cached, tmp_path, proto, name, True)
    try:
        st, hd, got, el = _get_parked(s, be, rg, proto, path,
                                      COPY_ANSWERS[name][0],
                                      answered=name != "early")
        _check_answer(name, st, hd, got)
        assert el < 8, el
    finally:
        rg.release()
        gate.set()
    _wait_done(be, path, 2, must=False)

    assert _observed(s, "h1" if proto == "h1ka" else proto, name,
                     _body_of(SIZES["1m"])) == "MISS"
    _no_alerts(s)


@pytest.mark.parametrize("name", list(COPY_ANSWERS))
@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_stop_after_copy_read_done(cached, tmp_path, proto, name):
    """aio threads: the copy filter's thread read of the held in-file
    body has completed, but nothing has pulled its bytes on (the event
    pipe calls the filters again only for new upstream data, and the
    upstream waits) when the module answers: none of them follow the
    answer"""
    be, s, path, gate, _ = _copy_rig(cached, tmp_path, proto, name, False)
    try:
        if proto == "h1ka":
            st, hd, got, probe, el = _h1_keepalive_get(
                s.listen_port, path, gate.set)
            assert probe == 204, probe
        else:
            st, hd, got, tail, el = _get(s, proto, path, gate.set)
            assert tail == b"", tail[:200]
        _check_answer(name, st, hd, got)
        assert el < 5, el
    finally:
        gate.set()
    _no_alerts(s)


@pytest.mark.parametrize("name", list(COPY_ANSWERS))
@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_hit_answer_with_copy_read_in_flight(cached, tmp_path, proto,
                                                  name):
    """a HIT under aio threads: the copy filter reads the cache file in
    a thread pool, and a read is in flight when the module answers.  No
    upstream runs; the rest of the cached body is void and none of it
    follows the answer"""
    be, s, path, gate, rg = _copy_rig(cached, tmp_path, proto, name, True,
                                      warm=True)
    try:
        st, hd, got, el = _get_parked(s, be, rg, proto, path,
                                      COPY_ANSWERS[name][0],
                                      answered=name != "early",
                                      stopped=False)
        _check_answer(name, st, hd, got)
        assert hd.get("x-cache") == "HIT", hd
        assert el < 8, el
    finally:
        rg.release()
        gate.set()
    assert path not in [h[1] for h in be.hits]
    _no_alerts(s)


@pytest.mark.parametrize("sendfile", ["on", "off"])
@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_static_deny_with_copy_read(cached, tmp_path, proto, held,
                                         sendfile):
    """a held static file under aio threads: the copy filter reads it in
    a thread pool, and a status-only deny comes on the NOTIFY (reads
    run free) or lands while a read is held at the gate (see
    _get_parked).  Only the 403 and its page go out, none of the file;
    the request ends and is logged, and a keep-alive connection serves
    the next request"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    (tmp_path / "www" / "st").mkdir()
    (tmp_path / "www" / "st" / "early.html").write_bytes(
        _body_of(400 * 1024))
    env, rg = _gate_env(tmp_path, "read")
    if not held:
        rg.release()
    be, s = cached("h1" if proto == "h1ka" else proto, {},
                   srv_more=f"aio threads; location /st/ {{ "
                            f"root {tmp_path / 'www'}; types {{ "
                            "text/html html; } default_type text/html; "
                            f"sendfile {sendfile}; "
                            f"{_hold(stale=False)} }}\n",
                   nginx_env=env, rules=LATE_RULES if held else RULES)
    path = "/st/early.html"
    try:
        if held:
            st, hd, got, el = _get_parked(s, be, rg, proto, path, 403,
                                          answered=False, stopped=False)
        else:
            n0 = len(_access_lines(s))
            if proto == "h1ka":
                st, hd, got, probe, el = _h1_keepalive_get(
                    s.listen_port, path, lambda: None)
                assert probe == 204, probe
            else:
                st, hd, got, tail, el = _get(s, proto, path)
                assert tail == b"", (len(tail), tail[:200])
            lines = _wait_access_lines(s, n0 + 1)
            assert lines[n0].split()[0] == "403", lines[n0:]
        _check_answer("early", st, hd, got)
        assert el < 8, el
    finally:
        rg.release()
    assert rg.entered(), "no thread file read: aio threads not engaged"
    _no_alerts(s)


# an early allow whose replacement takes seconds under limit_rate 2k
SLOW_REPL = bytes(range(65, 91)) * 240


@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_stop_rate_limited_answer_after_write(cached, tmp_path,
                                                   proto):
    """the replacement of an early allow is still queued under limit_rate
    when the module stops the upstream with its cache temp file write in
    flight, and the rate delay runs out while the write is held.  Once
    the write completes, the rest of the answer goes out at the rate,
    not after send_timeout"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    env, wg = _gate_env(tmp_path)
    rules = dict(RULES, res_rules=[
        {"match": {"uri_contains": "/eslow"},
         "verdict": {"action": "allow", "res_body": SLOW_REPL.decode()},
         "behavior": {"early": True}}] + RULES["res_rules"])
    be, s = cached("h1" if proto == "h1ka" else proto,
                   {"/h/eslow": _gated(body, gate)},
                   srv_more="aio threads; aio_write on; limit_rate 2k; "
                            "send_timeout 4s; ",
                   nginx_env=env, rules=rules)
    path = "/h/eslow?k=eslow"
    res, done_at = {}, []

    def client():
        try:
            if proto == "h1ka":
                st, hd, got, probe, _ = _h1_keepalive_get(
                    s.listen_port, path, lambda: done_at.append(time.time()))
                assert probe == 204, probe
            elif proto.startswith("h2"):
                st, hd, got, _, _ = _h2_get(
                    s.listen_port, path,
                    in_conn=lambda: done_at.append(time.time()))
            else:
                st, hd, got, _, _ = _get(
                    s, proto, path, lambda: done_at.append(time.time()))
            res["r"] = st, hd, got
        except BaseException as e:      # reported by the main thread
            res["e"] = e

    t = threading.Thread(target=client, daemon=True)
    t.start()
    try:
        assert wg.entered(5), "no thread file op reached the gate"
        end = time.time() + 5
        while path not in be.closed and time.time() < end:
            time.sleep(0.02)
        assert path in be.closed, "the upstream was not stopped"
        # what went out at once (up to two seconds' worth: the rate
        # counts whole seconds) set a rate delay of up to 2 s
        time.sleep(2.5)
        assert not done_at
        released = time.time()
        wg.release()
        t.join(10)
        assert not t.is_alive()
        if "e" in res:
            raise res["e"]
        st, hd, got = res["r"]
        assert st == 200, (st, hd)
        assert got == SLOW_REPL, (len(got), got[-100:])
        assert done_at[0] - released < 3, done_at[0] - released
    finally:
        wg.release()
        gate.set()
    assert "client timed out" not in s.error_log()
    _no_alerts(s)


@pytest.mark.parametrize("phase", ["miss", "hit"])
@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_hold_rate_limited_answer_after_copy_read(cached, tmp_path, proto,
                                                  phase):
    """as test_hold_stop_rate_limited_answer_after_write, with the copy
    filter's thread read of the held in-file body (the cache temp file
    on a MISS, the cache file on a HIT) held at the gate when the
    module answers: the finalize parks until the read completes, while
    the replacement is still queued under limit_rate and its rate delay
    runs out.  Once the read completes, the rest of the answer goes out
    at the rate, not after send_timeout, and an HTTP/2 stream ends
    without a reset"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    env, rg = _gate_env(tmp_path, "read")
    rules = dict(RULES, res_rules=[
        {"match": {"uri_contains": "/eslow"},
         "verdict": {"action": "allow", "res_body": SLOW_REPL.decode()},
         "behavior": {"early": True, "delay_ms": 500}}]
        + RULES["res_rules"])
    wire = "h1" if proto == "h1ka" else proto
    # the rate only on the held location: the HIT's fill goes at once
    be, s = cached(wire, {"/h/eslow": _gated(body, gate),
                          "/o/eslow": _reply(body)},
                   srv_more="aio threads; limit_rate $xlr; "
                            "send_timeout 4s; ",
                   main_more="map $uri $xlr { ~^/h/ 2k; default 0; }\n",
                   nginx_env=env, rules=rules)
    if phase == "hit":
        rg.release()
        _warm(s, wire, "/o/eslow", "eslow")
        rg.rearm()
    path = "/h/eslow?k=eslow"
    v0 = s.agents[0].stats()["verdicts"]
    res, done_at = {}, []

    def client():
        try:
            if proto == "h1ka":
                st, hd, got, probe, _ = _h1_keepalive_get(
                    s.listen_port, path, lambda: done_at.append(time.time()))
                assert probe == 204, probe
            elif proto.startswith("h2"):
                st, hd, got, _, _ = _h2_get(
                    s.listen_port, path,
                    in_conn=lambda: done_at.append(time.time()))
            else:
                st, hd, got, _, _ = _get(
                    s, proto, path, lambda: done_at.append(time.time()))
            res["r"] = st, hd, got
        except BaseException as e:      # reported by the main thread
            res["e"] = e

    t = threading.Thread(target=client, daemon=True)
    t.start()
    try:
        assert rg.entered(5), "no thread file op reached the gate"
        if phase == "miss":
            end = time.time() + 5
            while path not in be.closed and time.time() < end:
                time.sleep(0.02)
            assert path in be.closed, "the upstream was not stopped"
        else:
            st = wait_stats(s.agents[0], lambda x: x["verdicts"] >= v0 + 2)
            assert st["verdicts"] >= v0 + 2, st["verdicts"]
        # see test_hold_stop_rate_limited_answer_after_write
        time.sleep(2.5)
        assert not done_at
        released = time.time()
        rg.release()
        t.join(10)
        assert not t.is_alive()
        if "e" in res:
            raise res["e"]
        st, hd, got = res["r"]
        assert st == 200, (st, hd)
        assert hd.get("x-cache") == phase.upper(), hd
        assert got == SLOW_REPL, (len(got), got[-100:])
        assert done_at[0] - released < 3, done_at[0] - released
    finally:
        rg.release()
        gate.set()
    if phase == "hit":
        assert path not in [h[1] for h in be.hits]
    assert "client timed out" not in s.error_log()
    _no_alerts(s)


# proxy_store, with a declared length over the cap under
# xngin_res_oversize fail: the fail-close 503 goes out at header time,
# and the abort that stops the upstream right after finds the store
# temp file's first write running
STORE_FAIL = ("location /hst/ { xngin_enable on; xngin_group waf; "
              "xngin_response on; xngin_res_body_max 64k; "
              "xngin_res_oversize fail; xngin_fail close; "
              "xngin_timeout 8s; proxy_store on; root {root}; {pp} }\n")


@pytest.mark.parametrize("proto", ["h1", "h1ka", "h2tls"])
def test_fail_close_abort_with_store_write_in_flight(cached, tmp_path,
                                                     proto):
    """the fail-close 503 of the filter-context fail policy stops the
    upstream while its aio temp file write (proxy_store) is in flight
    (see test_hold_stop_with_cache_write_in_flight): the request
    outlives the write and still ends once it completes; nothing is
    stored"""
    if not _has_threads():
        pytest.skip("nginx built without threads")
    body = _body_of(SIZES["1m"])
    gate = threading.Event()
    store = tmp_path / "store"
    store.mkdir()
    env, wg = _gate_env(tmp_path)
    be, s = cached("h1" if proto == "h1ka" else proto,
                   {"/hst/f": _gated(body, gate)},
                   srv_more="aio threads; aio_write on; "
                            + STORE_FAIL.replace("{root}", str(store)),
                   nginx_env=env)
    try:
        st, hd, got, el = _get_parked(s, be, wg, proto, "/hst/f", 503)
        assert st == 503, (st, hd)
        assert b"0123456789" not in got
        assert el < 8, el
    finally:
        wg.release()
        gate.set()
    assert not list(store.rglob("f")), list(store.rglob("*"))
    _no_alerts(s)


@pytest.mark.parametrize("fail", ["open", "close"])
@pytest.mark.parametrize("proto", PROTOS)
def test_hold_agent_lost_mid_download_not_stored(cached, proto, fail):
    """the agent conn is lost while the held body downloads: the fail
    policy answers once the body is in (the whole body under fail open,
    503 under fail close), and the body is not stored"""
    loc = "/ho/" if fail == "open" else "/h/"
    body = _body_of(262144)
    gate = threading.Event()
    be, s = cached(proto, {f"{loc}l": _gated(body, gate),
                           "/o/l": _reply(body)})
    st, hd, got, tail, _ = _lose_agent_mid_download(s, proto, f"{loc}l?k=l",
                                                    gate, f"{loc}l")
    if fail == "open":
        assert st == 200 and got == body, (st, hd, len(got))
    else:
        assert st == 503, (st, hd)
        assert b"0123456789" not in got
    assert tail == b""

    assert _observed(s, proto, "l", body) == "MISS"
    assert len(_fetches(be)) == 2, be.hits
    _no_alerts(s)


def test_hold_not_stored_frees_cache_lock(cached, tmp_path):
    """proxy_cache_lock on: a waiter for the key of a held MISS that is
    not stored (agent lost mid-download) goes upstream and stores the
    entry once the held response ends; the held response's cache temp
    file is gone and no node stays locked"""
    body = _body_of(262144)
    gate = threading.Event()
    lock = ("proxy_cache_lock on; proxy_cache_lock_timeout 20s; "
            "proxy_cache_lock_age 20s;")
    be, s = cached("h1", {"/ho/l": _gated(body, gate),
                          "/o/l": _reply(body)}, main_more=lock)
    try:
        ja = _bg_get(s, "h1", "/ho/l?k=l")
        _wait_notify(s, "/ho/l")
        jb = _bg_get(s, "h1", "/o/l?k=l")
        time.sleep(0.5)
        assert len(_fetches(be)) == 1, be.hits      # the waiter waits
        _kill_agent(s)
        t0 = time.time()
        gate.set()
        ra = ja()
        rb = jb()
        waited = time.time() - t0
    finally:
        gate.set()

    st, hd, got, _, _ = ra
    assert st == 200 and hd.get("x-cache") == "MISS" and got == body
    st, hd, got, _, _ = rb
    assert st == 200 and hd.get("x-cache") == "MISS" and got == body
    assert waited < 5, waited
    assert [h[1] for h in be.hits] == ["/ho/l?k=l", "/o/l?k=l"], be.hits

    assert _observed(s, "h1", "l", body) == "HIT"
    files = _cache_files(tmp_path / "cache")
    assert len(files) == 1 and len(files[0]) == 32, files
    _no_alerts(s)


# ---- async: a tap never changes what is stored ---------------------------

def _hit_tapped(s, proto, loc, key, body, streams, cap=CAP, memory=False):
    """a later request on the tap location is a HIT, tapped like any
    response: the agent then has `streams` + 1 streams for it.  memory:
    nginx reads the cache file into memory (sendfile off)"""
    st, hd, got, tail, _ = _get(s, proto, f"{loc}{key}?k={key}")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    rs = _agent_stream(s, f"{loc}{key}", n=streams + 1)
    assert len(rs) == streams + 1, rs
    if memory:
        _check_tap(rs[-1:], body, cap)
    else:
        _check_file_tap(rs[-1:], body, proto, cap)


@pytest.mark.parametrize("proto", ["h2tls"])
def test_tap_timeout_miss_stored(cached, proto):
    """a tap cut by xngin_tap_timeout (LAST|TRUNCATED with the prefix
    the agent has) leaves the response stored as without xngin; its HIT
    is tapped.  The upstream stays stalled until the agent has the
    LAST, so only the timer can have ended the tap"""
    body = _body_of(SIZES["64k"])
    gate = threading.Event()
    be, s = cached(proto, {"/tt/w": _gated(body, gate)})
    t0 = time.time()
    join = _bg_get(s, proto, "/tt/w?k=w")
    try:
        rs = _agent_stream(s, "/tt/w")
        cut = time.time() - t0
    finally:
        gate.set()
    st, hd, got, tail, _ = join()
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert len(rs) == 1 and rs[0]["trunc"] and rs[0]["last"], rs
    assert rs[0]["len"] < len(body), rs
    # not before the 300 ms timer
    assert cut >= 0.25, (cut, rs)

    assert _observed(s, proto, "w", body) == "HIT"
    _hit_tapped(s, proto, "/tt/", "w", body, 1)
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_tap_dropped_miss_stored(cached, proto):
    """a tap dropped at the start (no agent conn) leaves the response
    stored; its HIT is dropped too"""
    body = _body_of(SIZES["64k"])
    be, s = cached(proto, _routes("d", _reply(body), "/t/"))
    _kill_agent(s)

    st, hd, got, tail, _ = _get(s, proto, "/t/d?k=d")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert _taps(s) == (0, 1)

    assert _observed(s, proto, "d", body) == "HIT"
    st, hd, got, _, _ = _get(s, proto, "/t/d?k=d")
    assert st == 200 and hd.get("x-cache") == "HIT" and got == body
    assert _taps(s) == (0, 2)
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", ["h2tls"])
def test_tap_agent_lost_miss_stored(cached, proto):
    """the agent conn is lost while a tapped MISS downloads (its tap has
    not ended): the client gets the whole body and the response is
    stored; its HIT is tapped or, while no agent conn is up, dropped"""
    body = _body_of(262144)
    gate = threading.Event()
    be, s = cached(proto, {"/t/l": _gated(body, gate)})
    st, hd, got, tail, _ = _lose_agent_mid_download(s, proto, "/t/l?k=l",
                                                    gate, "/t/l",
                                                    open_tap=True)
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""
    assert _taps(s) == (1, 0)

    assert _observed(s, proto, "l", body) == "HIT"
    st, hd, got, _, _ = _get(s, proto, "/t/l?k=l")
    assert st == 200 and hd.get("x-cache") == "HIT" and got == body
    assert sum(_taps(s)) == 2, _taps(s)
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


def test_tap_queue_cut_miss_stored(cached):
    """a tap cut short because the agent stopped reading (the send queue
    reached the tap share: LAST|TRUNCATED) leaves the response stored.
    HTTP/2 over TLS: nginx reads the cache temp file into memory, so the
    tap copies until the cut (on a sendfile connection it would end at
    the first file buf)"""
    body = _body_of(SIZES["1m"])
    rules = dict(RULES, rcvbuf=1024,
                 res_rules=RULES["res_rules"] + [{
                     "match": {"uri_contains": "/u/stall"},
                     "behavior": {"stall_ms": 6000}}])
    be, s = cached("h2tls", {"/u/stall": SENTINEL,
                          "/tq/q": _reply(body)},
                   group_more="send_queue 256k;", rules=rules)
    st, _, _, _, _ = _get(s, "h2tls", "/u/stall")
    assert st == 200
    _agent_stream(s, "/u/stall")              # the agent stops reading

    st, hd, got, tail, _ = _get(s, "h2tls", "/tq/q?k=q")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body and tail == b""

    assert _observed(s, "h2tls", "q", body) == "HIT"

    rs = _agent_stream(s, "/tq/q", timeout=15)
    assert len(rs) == 1 and rs[0]["trunc"], rs
    assert rs[0]["len"] < len(body), rs

    assert len(_fetches(be)) == 2, be.hits  # /u/stall, /tq/q
    _no_alerts(s)


@pytest.mark.parametrize("sendfile", ["on", "off"])
def test_tap_range_window_miss_stored(cached, sendfile):
    """a Range request on a cacheable MISS (the upstream allows ranges):
    nginx fetches and stores the whole response and answers the window
    from the cache temp file, so the tap (h1, sendfile) ends with an
    empty LAST|TRUNCATED; with sendfile off nginx reads the window into
    memory and the tap has exactly it.  The tap changes neither the
    answer nor the stored entry.  The HIT on the tap location is
    tapped"""
    loc = "/t/" if sendfile == "on" else "/to/"
    body = _body_of(SIZES["64k"])
    hdrs = dict(CC, **{"Accept-Ranges": "bytes"})
    be, s = cached("h1", _routes("r", _reply(body, headers=hdrs), loc))
    rng = {"Range": "bytes=100-199"}
    st, hd, got, _ = raw_get(s.listen_port, f"{loc}r?k=r", headers=rng)
    assert st == 206 and hd.get("x-cache") == "MISS", (st, hd)
    assert got == body[100:200]
    rs = _agent_stream(s, f"{loc}r")
    if sendfile == "on":
        _check_file_tap(rs, got, "h1")
    else:
        _check_tap(rs, got)

    # a location without xngin answers the same from the stored entry
    st, hd, got2, _ = raw_get(s.listen_port, "/o/r?k=r", headers=rng)
    assert st == 206 and hd.get("x-cache") == "HIT", (st, hd)
    assert got2 == got

    _hit_tapped(s, "h1", loc, "r", body, 1, memory=sendfile == "off")
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


# ---- documented exceptions: fills that never reach the filters ----------

def _fill_then_hit(s, be, loc, key, body):
    """the entry for key was filled without a tap: the observer gets a
    HIT; a GET on the tap location is a HIT, tapped like any response
    (h1: an empty LAST|TRUNCATED at the cache file)"""
    _wait_done(be, f"{loc}{key}?k={key}")
    assert _streams_after_sentinel(s, "h1", f"{loc}{key}") == []
    assert _observed(s, "h1", key, body) == "HIT"

    st, hd, got, tail, _ = _get(s, "h1", f"{loc}{key}?k={key}")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    _check_file_tap(_agent_stream(s, f"{loc}{key}"), body, "h1")
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


def test_head_converted_fill_not_tapped(cached):
    """HEAD on a cold cache (proxy_cache_convert_head on): nginx fetches
    and stores the GET body, the client gets the headers; nothing is
    tapped"""
    body = _body_of(SIZES["64k"])
    be, s = cached("h1", _routes("h", _reply(body), "/t/"))
    st, hd, got, _ = raw_get(s.listen_port, "/t/h?k=h", method="HEAD")
    assert st == 200 and hd.get("x-cache") == "MISS" and got == b""
    assert be.hits[0][0] == "GET", be.hits
    _fill_then_hit(s, be, "/t/", "h", body)


def test_conditional_304_fill_not_tapped(cached):
    """a conditional GET on a cold cache: nginx fetches and stores the
    upstream 200 and answers 304; nothing is tapped"""
    body = _body_of(SIZES["64k"])
    hdrs = dict(CC, ETag='"v1"')
    be, s = cached("h1", _routes("e", _reply(body, headers=hdrs), "/t/"))
    st, hd, got, _ = raw_get(s.listen_port, "/t/e?k=e",
                             headers={"If-None-Match": '"v1"'})
    assert st == 304 and hd.get("x-cache") == "MISS" and got == b"", \
        (st, hd)
    _fill_then_hit(s, be, "/t/", "e", body)


def test_conditional_304_fill_not_held(cached):
    """hold: a conditional GET on a cold cache is answered 304 before the
    response reaches the xngin filters (not_modified runs first), so
    nothing is held while nginx stores the upstream 200; the first held
    HIT inspects the stored body"""
    body = _body_of(SIZES["64k"])
    hdrs = dict(CC, ETag='"v1"')
    be, s = cached("h1", _routes("e", _reply(body, headers=hdrs), "/h/"))
    st, hd, got, _ = raw_get(s.listen_port, "/h/e?k=e",
                             headers={"If-None-Match": '"v1"'})
    assert st == 304 and hd.get("x-cache") == "MISS" and got == b"", \
        (st, hd)
    _wait_done(be, "/h/e?k=e")
    assert _streams_after_sentinel(s, "h1", "/h/e") == []
    assert _observed(s, "h1", "e", body) == "HIT"

    st, hd, got, tail, _ = _get(s, "h1", "/h/e?k=e")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body and tail == b""
    _check_held(s, "/h/e", body)
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


# ---- bodies from the cache file after the upstream answered --------------

def _expired(cached, proto, loc, body, answer):
    """an expired entry for key v (body, filled by the observer); answer
    is the backend's reply for {loc}v"""
    be, s = cached(proto, {"/o/v": _reply(body, headers=SHORT),
                           f"{loc}v": answer})
    _warm(s, proto, "/o/v", "v")
    _expire()
    return be, s


def _check_cached_body(s, loc, mode, body, n=1):
    """the agent's view of n cached answers on loc (h1): hold inspected
    each in full; async tapped each, an empty LAST|TRUNCATED at the cache
    file"""
    if mode == "hold":
        _check_held(s, loc, body, n)
    else:
        rs = _streams_after_sentinel(s, "h1", loc)
        assert len(rs) == n, rs
        for r in rs:
            _check_file_tap([r], body, "h1")


# mode: (body size, kind)
MODES = {"hold-64k": (SIZES["64k"], "hold"),
         "hold-1m": (SIZES["1m"], "hold"),
         "tap": (SIZES["64k"], "tap")}


@pytest.mark.parametrize("how", ["revalidated", "stale-error"])
@pytest.mark.parametrize("mode", list(MODES))
def test_cache_body_after_upstream_answer(cached, mode, how):
    """an expired entry whose upstream answers 304 to the revalidation
    (REVALIDATED) or 500 under proxy_cache_use_stale http_500 (STALE): the
    body is sent from the cache file after the upstream module armed its
    cleanup.  Hold inspects all of it and releases it whole; async taps
    it like a HIT"""
    n, kind = MODES[mode]
    loc = {"hold": "/hr/", "tap": "/tr/"}[kind]
    body = _body_of(n, b"ONE")
    if how == "revalidated":
        reply = {"status": 304, "headers": {"ETag": '"v1"',
                                            "Cache-Control": "max-age=600"}}
    else:
        reply = {"status": 500, "headers": {"Content-Type": "text/html"},
                 "body": b"<html>upstream error"}
    be, s = _expired(cached, "h1", loc, body, reply)

    st, hd, got, tail, el = _get(s, "h1", f"{loc}v?k=v")
    want = "REVALIDATED" if how == "revalidated" else "STALE"
    assert st == 200 and hd.get("x-cache") == want, (st, hd)
    assert got == body and tail == b""
    assert el < 5, el
    assert _fetches(be) == ["/o/v?k=v", f"{loc}v?k=v"], be.hits
    if how == "revalidated":
        assert be.req_headers[-1].get("if-none-match") == '"v1"'

    _check_cached_body(s, loc, kind, body)
    _no_alerts(s)


@pytest.mark.parametrize("mode", list(MODES))
def test_cache_updating(cached, mode):
    """proxy_cache_use_stale updating with background update: the request
    that finds the entry expired gets STALE and starts the refresh (held
    back); a request while the refresh runs gets UPDATING.  Both bodies
    come from the cache file: hold inspects each, async taps each like a
    HIT"""
    n, kind = MODES[mode]
    loc = {"hold": "/h/", "tap": "/t/"}[kind]
    body = _body_of(n, b"ONE")
    gate = threading.Event()
    be, s = _expired(cached, "h1", loc, body,
                     _reply(_body_of(n, b"TWO"), headers=SHORT,
                            gate=(0, gate)))
    second = {}

    def during_refresh():
        second["r"] = _get(s, "h1", f"{loc}v?k=v")
        gate.set()

    try:
        st, hd, got, tail, _ = _get(s, "h1", f"{loc}v?k=v", during_refresh)
    finally:
        gate.set()
    assert st == 200 and hd.get("x-cache") == "STALE", (st, hd)
    assert got == body and tail == b""
    st, hd, got, tail, _ = second["r"]
    assert st == 200 and hd.get("x-cache") == "UPDATING", (st, hd)
    assert got == body and tail == b""
    _wait_done(be, f"{loc}v?k=v")
    assert _fetches(be) == ["/o/v?k=v", f"{loc}v?k=v"], be.hits

    _check_cached_body(s, loc, kind, body, 2)
    _no_alerts(s)


# ---- hold: a local body after an internal redirect ------------------------

@pytest.mark.parametrize("size", ["64k", "1m"])
@pytest.mark.parametrize("src", ["xaccel", "xaccel-cached", "error-page",
                                 "error-page-cached", "xaccel-unbuffered"])
def test_hold_local_body_after_redirect(cached, src, size):
    """a held static file reached from a proxied response by
    X-Accel-Redirect or error_page (proxy_intercept_errors), from the
    upstream or from the cache: the upstream is finalized before the
    file is sent, which is not an upstream that died mid-hold.  The file
    is inspected in full and released (xngin_fail close).  From a
    location with proxy_buffering off the file is held too: it is not a
    streamed upstream body"""
    body = _body_of(SIZES[size])
    xa = {"headers": _xa("/hs/f.html"), "body": b""}
    e404 = {"status": 404, "headers": CC, "body": b"<html>not here"}
    if src == "xaccel":
        be, s = cached("h1", {"/hx/a": xa})
        path, uri = "/hx/a", "/hx/a"
    elif src == "xaccel-cached":
        be, s = cached("h1", {"/o/a": xa})
        st, hd, _, _, _ = _get(s, "h1", "/o/a?k=a")
        assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
        path, uri = "/h/a?k=a", "/h/a"
    elif src == "xaccel-unbuffered":
        be, s = cached("h1", {"/hb/a": xa})
        path, uri = "/hb/a?k=a", "/hb/a"
    elif src == "error-page":
        be, s = cached("h1", {"/hx/a": e404})
        path, uri = "/hx/a", "/hx/a"
    else:
        be, s = cached("h1", {"/he/a": e404})
        path, uri = "/he/a?k=a", "/he/a"
    (s.www / "f.html").write_bytes(body)
    (s.www / "e.html").write_bytes(body)

    rounds = 2 if src == "error-page-cached" else 1
    for _ in range(rounds):
        st, hd, got, tail, el = _get(s, "h1", path)
        want = 404 if src.startswith("error-page") else 200
        assert st == want, (st, hd, got[:200])
        assert got == body and tail == b""
        assert el < 5, el
    assert len(be.hits) == 1, be.hits

    _check_held(s, uri, body, rounds)
    _no_alerts(s)


def test_hold_upstream_dies_mid_hold_no_bytes_after(cached):
    """an uncached held response whose upstream closes before the
    declared length: xngin_fail close answers 503, and no upstream byte
    follows it on the wire"""
    body = _body_of(262144)
    be, s = cached("h1", {"/hx/d": {"headers": {"Content-Type":
                                                "text/html"},
                                    "body": body, "chunk": 16384,
                                    "cut": 100000}})
    st, hd, got, tail, el = _get(s, "h1", "/hx/d")
    assert st == 503, (st, hd, got[:200])
    assert b"0123456789" not in got
    assert tail == b"", tail[:200]
    assert el < 5, el
    _no_alerts(s)


# ---- hold: more ways a response is not stored -----------------------------

@pytest.mark.parametrize("proto", PROTOS)
def test_hold_fail_close_agent_down_not_stored(cached, proto):
    """hold under xngin_fail close, the agent lost between the request
    verdict and the response headers: 503 at header time, the response
    is not stored"""
    body = _body_of(SIZES["64k"])
    gate = threading.Event()
    be, s = cached(proto, {"/h/a": _reply(body, head_gate=gate),
                           "/o/a": _reply(body)})
    try:
        join = _bg_get(s, proto, "/h/a?k=a")
        wait_stats(s.agents[0], lambda x: x["verdicts"] >= 1)
        _kill_agent(s)
        gate.set()
        st, hd, got, tail, _ = join()
    finally:
        gate.set()
    assert st == 503, (st, hd)
    assert b"0123456789" not in got and tail == b""

    assert _observed(s, proto, "a", body) == "MISS"
    assert len(_fetches(be)) == 2, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_oversize_fail_not_stored(cached, proto):
    """xngin_res_oversize fail: a body declared over the cap runs the
    fail policy at header time (503 under close); not stored"""
    body = _body_of(SIZES["1m"])
    be, s = cached(proto, _routes("f", _reply(body), "/hf/"))
    st, hd, got, tail, _ = _get(s, proto, "/hf/f?k=f")
    assert st == 503, (st, hd)
    assert b"0123456789" not in got and tail == b""

    assert _observed(s, proto, "f", body) == "MISS"
    assert len(_fetches(be)) == 2, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_timeout_after_body_stored(cached, proto):
    """xngin_timeout of a held body counts from its last BODY frame, so
    it runs out only once the body is in and nginx stored it: 503 under
    xngin_fail close, the body stays stored uninspected (a documented
    exception; a held HIT inspects it again)"""
    body = _body_of(SIZES["64k"])
    be, s = cached(proto, _routes("hdrop", _reply(body), "/ht/"))
    st, hd, got, tail, el = _get(s, proto, "/ht/hdrop?k=hdrop")
    assert st == 503, (st, hd)
    assert b"0123456789" not in got and tail == b""
    assert el >= 0.9, el                     # dispatch + one retry

    assert _observed(s, proto, "hdrop", body) == "HIT"
    assert len(_fetches(be)) == 1, be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_hold_request_res_body_not_stored(cached, proto):
    """a request verdict that replaces the response body: the upstream
    body is fetched but neither held nor sent; it is not stored"""
    body = _body_of(SIZES["64k"])
    be, s = cached(proto, _routes("rqbody", _reply(body), "/h/"))
    st, hd, got, tail, _ = _get(s, proto, "/h/rqbody?k=rqbody")
    assert st == 200 and got == b"REQREPL" and tail == b"", (st, hd, got)
    _wait_done(be, "/h/rqbody?k=rqbody")

    assert _observed(s, proto, "rqbody", body) == "MISS"
    assert len(_fetches(be)) == 2, be.hits
    _no_alerts(s)


def _cache_files(d):
    return sorted(p.name for p in d.rglob("*") if p.is_file()) \
        if d.exists() else []


def _wait_files(d, want, timeout=3):
    """the files under d settle to want (names)"""
    end = time.time() + timeout
    while _cache_files(d) != want and time.time() < end:
        time.sleep(0.05)
    assert _cache_files(d) == want, (d, _cache_files(d))


@pytest.mark.parametrize("how", ["early", "e204", "lost"])
@pytest.mark.parametrize("zone", ["cm", "cn"])
def test_hold_bypass_not_stored_no_temp_left(cached, tmp_path, zone, how):
    """proxy_cache_bypass over a stored entry: the held fill is not
    stored (early DENY or 204, agent lost mid-download), the stored entry
    stays, and the fill's cache temp file is deleted, in the cache
    directory (use_temp_path=off) and in proxy_temp_path alike"""
    loc, obs = ("/h/", "/o/") if zone == "cm" else ("/hn/", "/on/")
    cdir = tmp_path / ("cache" if zone == "cm" else "cache2")
    key = "l" if how == "lost" else how
    body = _body_of(262144)
    gate = threading.Event()
    be, s = cached("h1", {f"{loc}{key}": _gated(_body_of(262144, b"NEW"),
                                                gate),
                          f"{obs}{key}": _reply(body)})
    st, hd, _, _, _ = _get(s, "h1", f"{obs}{key}?k={key}")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)
    stored = _cache_files(cdir)
    assert len(stored) == 1 and len(stored[0]) == 32, stored

    path = f"{loc}{key}?k={key}&b=1"
    if how != "lost":
        try:
            st, hd, got, tail, _ = _get(s, "h1", path, gate.set)
        finally:
            gate.set()
        assert st == (403 if how == "early" else 204), (st, hd)
    else:
        st, hd, got, tail, _ = _lose_agent_mid_download(s, "h1", path, gate,
                                                        f"{loc}{key}")
        assert st == 503, (st, hd)
    assert hd.get("x-cache") == "BYPASS", hd
    assert b"0123456789" not in got and tail == b""

    _wait_files(cdir, stored)
    _wait_files(tmp_path / "ptemp", [])
    st, hd, got, _, _ = _get(s, "h1", f"{obs}{key}?k={key}")
    assert st == 200 and hd.get("x-cache") == "HIT", (st, hd)
    assert got == body
    _no_alerts(s)


# ---- async: fresh upstream responses on a cached location ----------------

def test_tap_cache_hit_x_accel_to_proxied(cached):
    """a cached X-Accel-Redirect reply (HIT) redirected to an uncached
    proxied location: that response is fresh from the upstream and is
    tapped in full (the agent sees the client's URI)"""
    body = _body_of(SIZES["1m"])
    be, s = cached("h1", {"/o/x": {"headers": _xa("/u/p"), "body": b""},
                          "/u/p": _reply(body)})
    st, hd, _, _, _ = _get(s, "h1", "/o/x?k=x")
    assert st == 200 and hd.get("x-cache") == "MISS", (st, hd)

    st, _, got, tail, _ = _get(s, "h1", "/t/x?k=x")
    assert st == 200 and got == body and tail == b""
    _check_tap(_agent_stream(s, "/t/x"), body)
    assert _fetches(be) == ["/o/x?k=x", "/u/p"], be.hits
    _no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_tap_cache_bypass_tapped(cached, proto):
    """proxy_cache_bypass over a stored entry: the response comes from
    the upstream (BYPASS) and nginx stores it again, so it is tapped like
    a MISS: h1 ends LAST|TRUNCATED at the cache temp file, h2 over TLS
    gets the body up to the cap"""
    body = _body_of(SIZES["1m"])
    be, s = cached(proto, _routes("a", _reply(body), "/t/"))
    _warm(s, proto, "/o/a", "a")

    st, hd, got, tail, _ = _get(s, proto, "/t/a?k=a&b=1")
    assert st == 200 and hd.get("x-cache") == "BYPASS", (st, hd)
    assert got == body and tail == b""
    _check_file_tap(_agent_stream(s, "/t/a"), body, proto)
    assert group_stat(s)["tap_trunc"] == 1
    assert _fetches(be) == ["/o/a?k=a", "/t/a?k=a&b=1"], be.hits
    _no_alerts(s)


@pytest.mark.parametrize("mode", ["hold", "tap"])
def test_ssi_many_cached_includes_after_redirect(cached, tmp_path, mode):
    """a page with many SSI includes of cached locations (with and
    without xngin), reached by X-Accel-Redirect from a held or tapped
    proxied response: every include is answered from the cache, the
    page is inspected once as the main request's body and the
    subrequests are not inspected"""
    n = 300
    inc = b"<i>cached include</i>\n"
    tpl = "".join(f'<!--# include virtual="/{"o" if i % 2 else "t"}/i'
                  f'?k=i" -->\n' for i in range(n))
    if mode == "hold":
        loc, to = "/hx/", "/hi/p.html"
        conf = HOLD
    else:
        loc, to = "/u/", "/ti/p.html"
        conf = TAP
    srv = (f"location {to.rsplit('/', 1)[0]}/ {{ internal; "
           f"alias {tmp_path}/www/; ssi on; "
           f"types {{ text/html html; }} {conf} }}\n")
    be, s = cached("h1", {"/o/i": _reply(inc),
                          f"{loc}a": {"headers": _xa(to), "body": b""}},
                   srv_more=srv)
    (s.www / "p.html").write_text(tpl)
    _warm(s, "h1", "/o/i", "i")

    st, _, got, tail, el = _get(s, "h1", f"{loc}a")
    assert st == 200 and tail == b"", (st, got[:200])
    assert got == (inc + b"\n") * n, got[:200]
    assert el < 5, el
    # the template is the main request's body; the includes are not
    # inspected, cached or not
    if mode == "hold":
        _check_held(s, f"{loc}a", tpl.encode())
    else:
        _check_tap(_agent_stream(s, f"{loc}a"), tpl.encode())
    assert _streams_after_sentinel(s, "h1", "/t/i") == []
    assert _fetches(be) == ["/o/i?k=i", f"{loc}a"], be.hits
    _no_alerts(s)
