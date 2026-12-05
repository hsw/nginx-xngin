"""Client Range under `xngin_response on` (#34).

nginx's range header filter runs below the xngin header filter (at
release), its range body filter above the xngin body filter (before
the hold). A held response therefore ignores the client's Range: the
client gets 200 and the full body, framed by its own Content-Length,
never a 206 header followed by the whole held body (response splitting
on keep-alive). The Range header's position in the request does not
matter (#11 item 7).

Responses an `on` location does not hold, and `off`/`async`, keep
nginx's 206 window.
"""

import re
import socket

import pytest

from resp_path_util import (http_resp, raw_backend,  # noqa: F401
                            raw_exchange, rules, split_responses, xloc)

ALLOW = {"default": {"action": "allow"},
         "res_default": {"action": "allow"},
         "rules": [], "res_rules": []}

BIG = 512 * 1024          # harness backend /big: 512 KiB of b"B"

# a body that parses as a complete HTTP response: held bytes written
# past the first response's framing surface as an extra response
INJECT = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
          b"X-Injected: 1\r\n\r\nPWNED")
OVER = INJECT + b"x" * (100000 - len(INJECT))    # over res_body_max 64k
NEXT = 'location = /next { return 200 "SECOND\\n"; }\n'

ORDERS = {
    "range_last": "Host: example.test\r\nRange: bytes=0-4\r\n",
    "range_first": ("Range: bytes=0-4\r\nHost: example.test\r\n"
                    "Accept: */*\r\n"),
}


def _raw(port, req, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(req)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    s.close()
    return out


def _split(resp):
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(b":")
        hdrs[k.strip().lower().decode()] = v.strip().decode()
    return status, hdrs, body


def _pipe(first, hdrs):
    """GET *first* (headers exactly *hdrs*), then GET /next."""
    return (f"GET {first} HTTP/1.1\r\n{hdrs}\r\n"
            f"GET /next HTTP/1.1\r\nHost: example.test\r\n"
            f"Connection: close\r\n\r\n").encode()


def _ranged_be(raw_backend, body, headers=None):
    """backend for /f: honours a single `bytes=a-b` Range itself, so a
    Range that reached it would come back as its own 206"""
    def h(c, req):
        m = re.match(r"bytes=(\d+)-(\d+)$", req.headers.get("range", ""))
        hd = {"Content-Type": "application/octet-stream",
              "Accept-Ranges": "bytes"}
        hd.update(headers or {})
        if not m:
            c.sendall(http_resp(200, hd, body))
            return
        a, b = int(m.group(1)), int(m.group(2))
        hd["Content-Range"] = f"bytes {a}-{b}/{len(body)}"
        c.sendall(http_resp(206, hd, body[a:b + 1],
                            reason="Partial Content"))
    return raw_backend({"/f": h})


def _loc(kind, be, www, mode_dirs):
    """location = /f for *kind*; *mode_dirs* are the xngin directives"""
    if kind == "static":
        inner = f"root {www};"
    elif kind == "proxy":
        inner = f"proxy_pass http://{be.addr};"
    elif kind == "force_ranges":
        inner = f"proxy_force_ranges on; proxy_pass http://{be.addr};"
    else:                                   # cache_miss / cache_hit
        inner = (f"proxy_cache rc; proxy_cache_valid 200 1m; "
                 f"add_header X-Cache $upstream_cache_status always; "
                 f"proxy_pass http://{be.addr};")
    return f"location = /f {{ {mode_dirs} {inner} }}\n"


def _setup(stack, raw_backend, tmp_path, kind, body, mode_dirs,
           be_headers=None):
    www = tmp_path / "www"
    www.mkdir(exist_ok=True)
    (www / "f").write_bytes(body)
    be = _ranged_be(raw_backend, body,
                    {"Cache-Control": "max-age=60", **(be_headers or {})})
    main = (f"proxy_cache_path {tmp_path}/cache keys_zone=rc:1m;"
            if kind.startswith("cache") else "")
    s = stack(agents_rules=[rules()], main_extra=main,
              loc_blocks=_loc(kind, be, www, mode_dirs) + NEXT).start()
    if kind == "cache_hit":
        wire, _, _ = raw_exchange(s.listen_port, _pipe(
            "/f", "Host: example.test\r\n"))
        resps, _ = split_responses(wire)
        assert resps and resps[0][0] == 200, wire[:300]
    return s, be


def _exchange(s, order):
    wire, _, _ = raw_exchange(s.listen_port, _pipe("/f", ORDERS[order]))
    resps, tail = split_responses(wire)
    return wire, resps, tail


def _assert_full_200(wire, resps, tail, body):
    assert [r[0] for r in resps] == [200, 200], wire[:300]
    assert resps[0][2] == body, wire[:300]
    assert "content-range" not in resps[0][1], wire[:300]
    assert resps[1][2] == b"SECOND\n" and tail == b"", wire[-300:]


def _assert_window_206(wire, resps, tail, body):
    assert [r[0] for r in resps] == [206, 200], wire[:300]
    assert resps[0][1]["content-range"] == [f"bytes 0-4/{len(body)}"], \
        wire[:300]
    assert resps[0][2] == body[:5], wire[:300]
    assert resps[1][2] == b"SECOND\n" and tail == b"", wire[-300:]


def _no_range_upstream(be):
    for _, path, h in be.hits:
        assert "range" not in h, (path, h)


HOLD = ("xngin_enable on; xngin_group waf; xngin_timeout 2s; "
        "xngin_response on; xngin_res_body_max 64k;")


# ---- held: 200 + full body, Range in any position ----

@pytest.mark.parametrize("order", list(ORDERS))
@pytest.mark.parametrize("kind", ["proxy", "force_ranges", "cache_miss",
                                  "cache_hit", "static"])
def test_held_range_gets_full_200(stack, raw_backend, tmp_path, kind,
                                  order):
    """a held 200 with a satisfiable client Range: 200 with the whole
    body and its own length, then the pipelined /next intact; the
    upstream never sees the Range. nginx no longer advertises
    Accept-Ranges for it; a plain proxy relays the upstream's own"""
    s, be = _setup(stack, raw_backend, tmp_path, kind, INJECT, HOLD)
    wire, resps, tail = _exchange(s, order)
    _assert_full_200(wire, resps, tail, INJECT)
    if kind == "cache_hit":
        assert resps[0][1].get("x-cache") == ["HIT"], wire[:300]
    want = ["bytes"] if kind == "proxy" else None
    assert resps[0][1].get("accept-ranges") == want, wire[:300]
    _no_range_upstream(be)
    assert "exited on signal" not in s.error_log()


def test_held_internal_off_hop_range_gets_full_200(stack, tmp_path):
    """a static file held on an `xngin_internal off` hop (the hop
    strips the client's Range like a main location): 200 and the full
    body, then /next"""
    www = tmp_path / "www"
    (www / "h").mkdir(parents=True)
    (www / "h" / "g").write_bytes(INJECT)
    blocks = ("location /hop/ { root /nonexistent; try_files $uri @st; }\n"
              "location @st { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; xngin_response on; xngin_internal off; "
              f"root {www}; rewrite ^ /h/g break; }}\n" + NEXT)
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/hop/x", ORDERS["range_last"]))
    resps, tail = split_responses(wire)
    _assert_full_200(wire, resps, tail, INJECT)


def _hop_blocks(be, mode_dirs=""):
    """/f hops (try_files) into an `xngin_internal off` hold location
    that proxies the original URI to *be*"""
    return ("location = /f { root /nonexistent; try_files $uri @px; }\n"
            "location @px { xngin_enable on; xngin_group waf; "
            "xngin_timeout 2s; xngin_response on; xngin_internal off; "
            f"xngin_res_body_max 64k; {mode_dirs} "
            f"proxy_pass http://{be.addr}; }}\n" + NEXT)


@pytest.mark.parametrize("order", list(ORDERS))
def test_held_internal_off_hop_proxy_range_stripped(stack, raw_backend,
                                                    order):
    """a proxied `xngin_internal off` hop strips Range under the
    default `strip`: the upstream never sees it, the client gets 200
    and the full body, then /next"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[rules()], loc_blocks=_hop_blocks(be)).start()
    wire, resps, tail = _exchange(s, order)
    _assert_full_200(wire, resps, tail, INJECT)
    assert be.hits, "backend never reached"
    _no_range_upstream(be)


# ---- whole-body rules vs Range windows ----

SECRET = b"TOP-SECRET-TOKEN-RP11"
DOC = b"a" * 1000 + SECRET + b"b" * (2000 - 1000 - len(SECRET))
SECRET_DENY = rules(res_rules=[{"match": {"body_contains": SECRET.decode()},
                                "verdict": {"action": "deny",
                                            "status": 403}}])
WINDOWS = ("bytes=0-1009", "bytes=1010-1999")   # SECRET straddles both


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


def _windows(s, path):
    got, statuses = b"", []
    for rng in WINDOWS:
        st, _, body = s.request(path, headers={"Range": rng})
        statuses.append(st)
        if 200 <= st < 300:
            got += body
    return got, statuses


def test_internal_off_hop_range_windows_do_not_bypass(stack, raw_backend):
    """try_files hop into an `xngin_internal off` location that keeps
    response inspection: under the default `strip` two 206 windows
    must not reassemble a body the full-response rule denies"""
    be = raw_backend({"/doc": _ranged})
    blocks = ("location /doc { root /nonexistent; try_files $uri @px; }\n"
              "location @px { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; xngin_response on; xngin_internal off; "
              f"xngin_res_body_max 64k; proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[SECRET_DENY], loc_blocks=blocks).start()
    st, _, _ = s.request("/doc")
    assert st == 403                       # the full body is denied
    got, statuses = _windows(s, "/doc")
    assert SECRET not in got, statuses
    _no_range_upstream(be)


def test_res_range_pass_internal_off_hop_forwards_range(stack,
                                                        raw_backend):
    """`xngin_res_range pass` on an `xngin_internal off` hop forwards
    Range: each window comes back as the upstream's 206, so `pass`
    gives up whole-body inspection of ranged responses"""
    be = raw_backend({"/doc": _ranged})
    blocks = ("location /doc { root /nonexistent; try_files $uri @px; }\n"
              "location @px { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; xngin_response on; xngin_internal off; "
              "xngin_res_body_max 64k; xngin_res_range pass; "
              f"proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[SECRET_DENY], loc_blocks=blocks).start()
    st, _, _ = s.request("/doc")
    assert st == 403
    got, statuses = _windows(s, "/doc")
    assert statuses == [206, 206] and got == DOC, statuses
    assert sum("range" in h for _, _, h in be.hits) == 2, be.hits


# ---- xngin_res_range pass|fail on a main request ----

RANGE_FWD = {"pass": "xngin_res_range pass;",
             "fail": "xngin_res_range fail; xngin_fail open;"}


@pytest.mark.parametrize("order", list(ORDERS))
@pytest.mark.parametrize("mode", list(RANGE_FWD))
def test_res_range_forward_main_gets_upstream_206(stack, raw_backend,
                                                  tmp_path, mode, order):
    """`pass`/`fail` (fail open) forward Range: the upstream's 206
    window reaches the client, /next intact. A whole-body rule still
    denies the full response without Range"""
    be = _ranged_be(raw_backend, DOC)
    blocks = xloc("= /f", f"{RANGE_FWD[mode]} "
                          f"proxy_pass http://{be.addr};") + NEXT
    s = stack(agents_rules=[SECRET_DENY], loc_blocks=blocks).start()
    wire, resps, tail = _exchange(s, order)
    _assert_window_206(wire, resps, tail, DOC)
    assert [("range" in h) for _, _, h in be.hits] == [True], be.hits
    st, _, _ = s.request("/f")
    assert st == 403


DENY_ALL = rules(res_default={"action": "deny", "status": 403})


def test_res_range_pass_main_no_range_held(stack, raw_backend):
    """`pass` keeps the hold for a 200: no Range, deny-all → 403"""
    be = _ranged_be(raw_backend, INJECT)
    blocks = xloc("= /f", "xngin_res_range pass; "
                          f"proxy_pass http://{be.addr};") + NEXT
    s = stack(agents_rules=[DENY_ALL], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/f", "Host: example.test\r\n"))
    resps, tail = split_responses(wire)
    assert [r[0] for r in resps] == [403, 200], wire[:300]


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="until the 206 rule in resp_eligible")
@pytest.mark.parametrize("order", list(ORDERS))
def test_res_range_pass_main_206_not_inspected(stack, raw_backend, order):
    """`pass`: the upstream's 206 passes uninspected — even a deny-all
    response policy lets the window through"""
    be = _ranged_be(raw_backend, INJECT)
    blocks = xloc("= /f", "xngin_res_range pass; "
                          f"proxy_pass http://{be.addr};") + NEXT
    s = stack(agents_rules=[DENY_ALL], loc_blocks=blocks).start()
    wire, resps, tail = _exchange(s, order)
    _assert_window_206(wire, resps, tail, INJECT)
    assert [("range" in h) for _, _, h in be.hits] == [True], be.hits


@pytest.mark.parametrize("order", list(ORDERS))
@pytest.mark.parametrize("kind", ["force_ranges", "static"])
def test_res_range_pass_held_200_ignores_range(stack, raw_backend,
                                               tmp_path, kind, order):
    """`pass` with a 200 that nginx itself would range (a static file,
    or proxy_force_ranges over an upstream that ignores Range): the
    response is held, so 200 and the full body as under `strip`; the
    proxied upstream did see the Range"""
    www = tmp_path / "www"
    www.mkdir()
    (www / "f").write_bytes(INJECT)
    be = raw_backend({"/f": http_resp(
        200, {"Content-Type": "application/octet-stream"}, INJECT)})
    s = stack(agents_rules=[rules()], loc_blocks=_loc(
        kind, be, www, HOLD + " xngin_res_range pass;") + NEXT).start()
    wire, resps, tail = _exchange(s, order)
    _assert_full_200(wire, resps, tail, INJECT)
    if kind == "force_ranges":
        assert [("range" in h) for _, _, h in be.hits] == [True], be.hits


@pytest.mark.parametrize("order", ["range_last", "range_first"])
def test_held_range_big_body_matches_content_length(stack, order):
    """512 KiB held body with proxy_force_ranges: 200 and exactly
    Content-Length bytes, never a 206 with the whole body after it"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_response on; xngin_res_body_max 1m; "
                        "proxy_force_ranges on;").start()
    rng = "Range: bytes=0-9\r\n"
    hdrs = ("Host: example.test\r\n" + rng if order == "range_last"
            else rng + "Host: example.test\r\n")
    resp = _raw(s.listen_port, (f"GET /big HTTP/1.1\r\n{hdrs}"
                                f"Connection: close\r\n\r\n").encode())
    status, hdrs, body = _split(resp)
    assert status == 200, resp[:300]
    assert int(hdrs["content-length"]) == len(body) == BIG
    assert body == b"B" * BIG
    assert "exited on signal" not in s.error_log()


@pytest.mark.parametrize("kind", ["force_ranges", "static"])
def test_held_multi_range_gets_full_200(stack, raw_backend, tmp_path,
                                        kind):
    """a multi-range request on a held response: 200 full, no
    multipart/byteranges body"""
    s, _ = _setup(stack, raw_backend, tmp_path, kind, INJECT, HOLD)
    wire, _, _ = raw_exchange(s.listen_port, _pipe(
        "/f", "Host: example.test\r\nRange: bytes=0-4,10-14\r\n"))
    resps, tail = split_responses(wire)
    _assert_full_200(wire, resps, tail, INJECT)


# ---- not held by an `on` location: nginx's 206, Range in any position ----

@pytest.mark.parametrize("order", list(ORDERS))
@pytest.mark.parametrize("why", ["oversize_pass", "types"])
@pytest.mark.parametrize("kind", ["force_ranges", "static"])
def test_not_held_range_gets_window(stack, raw_backend, tmp_path, kind,
                                    why, order):
    """a response an `on` location passes uninspected (declared length
    over xngin_res_body_max under the default `xngin_res_oversize pass`,
    or a Content-Type outside xngin_response_types) is ranged by nginx
    as without xngin, whatever the Range header's position"""
    if why == "oversize_pass":
        body, dirs = OVER, HOLD
    else:
        body, dirs = INJECT, HOLD + " xngin_response_types text/html;"
    s, be = _setup(stack, raw_backend, tmp_path, kind, body, dirs)
    wire, resps, tail = _exchange(s, order)
    _assert_window_206(wire, resps, tail, body)
    _no_range_upstream(be)


@pytest.mark.parametrize("order", list(ORDERS))
def test_oversize_fail_open_range_gets_window(stack, raw_backend, tmp_path,
                                              order):
    """declared length over res_body_max under `xngin_res_oversize fail`
    and fail open: the fail policy releases before any body byte, so
    nginx still ranges the response"""
    dirs = HOLD + " xngin_fail open; xngin_res_oversize fail;"
    s, _ = _setup(stack, raw_backend, tmp_path, "force_ranges", OVER, dirs)
    wire, resps, tail = _exchange(s, order)
    _assert_window_206(wire, resps, tail, OVER)


def test_held_undeclared_oversize_range_gets_full_200(stack, raw_backend):
    """a held chunked response that outgrows res_body_max is released
    and passed uninspected: no declared length, so nginx never ranges
    it, before or after the hold"""
    def h(c, _req):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                  b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        for _ in range(10):
            c.sendall(b"2710\r\n" + b"y" * 10000 + b"\r\n")
        c.sendall(b"0\r\n\r\n")
    be = raw_backend({"/f": h})
    s = stack(agents_rules=[rules()], loc_blocks=xloc(
        "= /f", f"proxy_force_ranges on; proxy_pass http://{be.addr};")
        + NEXT).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe("/f",
                                                  ORDERS["range_last"]))
    # framed by hand: split_responses does not stop at a chunked body's
    # end when a pipelined response follows it
    head, _, rest = wire.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200 "), wire[:300]
    assert b"transfer-encoding: chunked" in head.lower(), wire[:300]
    body = b""
    while True:
        ln, _, rest = rest.partition(b"\r\n")
        n = int(ln, 16)
        if n == 0:
            assert rest.startswith(b"\r\n"), rest[:100]
            rest = rest[2:]
            break
        body, rest = body + rest[:n], rest[n + 2:]
    assert body == b"y" * 100000
    resps, tail = split_responses(rest)
    assert [r[0] for r in resps] == [200], rest[:300]
    assert resps[0][2] == b"SECOND\n" and tail == b"", rest[:300]


# ---- off and async: unchanged, nginx's 206 ----

@pytest.mark.parametrize("order", list(ORDERS))
@pytest.mark.parametrize("mode", ["off", "async"])
@pytest.mark.parametrize("kind", ["force_ranges", "cache_hit", "static"])
def test_off_async_range_gets_window(stack, raw_backend, tmp_path, kind,
                                     mode, order):
    dirs = (f"xngin_enable on; xngin_group waf; xngin_timeout 2s; "
            f"xngin_response {mode};")
    s, _ = _setup(stack, raw_backend, tmp_path, kind, INJECT, dirs)
    wire, resps, tail = _exchange(s, order)
    _assert_window_206(wire, resps, tail, INJECT)
