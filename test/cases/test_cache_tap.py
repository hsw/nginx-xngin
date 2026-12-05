"""Response inspection on proxied responses served from proxy_cache, with
sendfile on.

Hold mode (`xngin_response on`): a cache HIT or a STALE answer of any
size is held, inspected in full and then released or denied as a whole.
A HIT is served from the cache file before the upstream module arms its
cleanup, so nothing about it may be read as "the upstream died".

The cache is filled through an observer location without xngin that
shares the zone and the key (`$arg_k`), so the request on the hold
location is the only one the agent sees.
"""

import hashlib
import socket
import ssl
import threading
import time

import pytest

from resp_tap_util import Backend, wait_stats

SIZES = {"4k": 4096, "64k": 65536, "1m": 1048576}

RULES = {"default": {"action": "allow"}, "rules": [],
         "res_rules": [{"match": {"body_contains": "DENYME"},
                        "verdict": {"action": "deny", "status": 403,
                                    "reason": "leak"}}]}

CC = {"Content-Type": "text/html", "Cache-Control": "max-age=600"}

HOLD = ("xngin_enable on; xngin_group waf; xngin_response on; "
        "xngin_res_body_max 2m; xngin_timeout 8s; xngin_fail close; "
        "proxy_cache_use_stale updating; "
        "proxy_cache_background_update on; ")
CACHE = ("proxy_cache cm; proxy_cache_key $arg_k; sendfile on; "
         "add_header X-Cache $upstream_cache_status always; ")

PROTOS = ["h1", "h2tls"]


def body_of(n, tag=b""):
    head = b"<html>" + tag
    pat = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
    out = head + pat * ((n - len(head)) // len(pat) + 1)
    return out[:n]


def sha(b):
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def cached(stack, tmp_path):
    """make(proto, routes) -> (backend, stack): /o/ is the observer, /h/
    the hold location; both proxy to the backend and share zone cm"""
    made = []

    def make(proto, routes):
        be = Backend(routes)
        made.append(be)
        port = be.port
        locs = (f"location /o/ {{ {CACHE} "
                f"proxy_pass http://127.0.0.1:{port}; }}\n"
                f"        location /h/ {{ {HOLD}{CACHE} "
                f"proxy_pass http://127.0.0.1:{port}; }}\n")
        main = (f"proxy_cache_path {tmp_path}/cache levels=1 "
                "keys_zone=cm:4m max_size=1g use_temp_path=off;\n"
                f"    proxy_temp_path {tmp_path}/ptemp;")
        tls = proto != "h1"
        s = stack(agents_rules=[RULES], ssl=tls,
                  srv_extra="http2 on;" if tls else "",
                  main_extra=main, loc_blocks=locs).start()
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


def h1_get(port, path, on_done=None, timeout=10):
    """one request with Connection: close, read until the server closes.
    Returns (status, headers, body, bytes after the message, seconds to
    close). on_done runs once the message is complete."""
    t0 = time.time()
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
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
    f = h2_get if proto == "h2tls" else h1_get
    return f(s.listen_port, path, on_done)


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
