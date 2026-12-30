"""Client Range under `xngin_response on` (#34).

nginx's range header filter runs below the xngin header filter (at
release), its range body filter above the xngin body filter (before
the hold). A held response therefore ignores the client's Range: the
client gets 200 and the full body, framed by its own Content-Length,
never a 206 header followed by the whole held body (response splitting
on keep-alive). The Range header's position in the request does not
matter (#11 item 7).

Responses an `on` location does not hold, and `off`/`async`, keep
nginx's 206 window. Under `xngin_res_range pass` (and `fail` with
`xngin_fail open`) the upstream's own 206 window reaches the client
uninspected.
"""

import re
import socket
import time

import pytest

from resp_path_util import (dead_sock, http_resp,  # noqa: F401
                            raw_backend, raw_exchange, rules,
                            slow_handler, split_responses, xloc)
from resp_tap_util import type_map
from stacklib import HAVE_SLICE

ALLOW = {"default": {"action": "allow"},
         "res_default": {"action": "allow"},
         "rules": [], "res_rules": []}
DENY_ALL = rules(res_default={"action": "deny", "status": 403})

BIG = 512 * 1024          # harness backend /big: 512 KiB of b"B"

# a body that parses as a complete HTTP response: held bytes written
# past the first response's framing surface as an extra response
INJECT = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
          b"X-Injected: 1\r\n\r\nPWNED")
OVER = INJECT + b"x" * (100000 - len(INJECT))    # over res_body_max 64k
NEXT = 'location = /next { return 200 "SECOND\\n"; }\n'

# the Range header's position in the request
ORDERS = ["range_last", "range_first"]
UNSAT = "bytes=99999999-"           # unsatisfiable: nginx answers 416
MULTI = "bytes=0-4,10-14"


def _hdrs(order, rng="bytes=0-4"):
    """request headers: Range last, Range first, or "none" (no Range)"""
    if order == "none":
        return "Host: example.test\r\n"
    if order == "range_last":
        return f"Host: example.test\r\nRange: {rng}\r\n"
    return f"Range: {rng}\r\nHost: example.test\r\nAccept: */*\r\n"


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


BOUNDARY = "00000000001"


def _ranged_be(raw_backend, body, headers=None, ranges=True):
    """backend for /f. *ranges*: honours `bytes=a-b` and `bytes=a-`
    itself (206; 416 past the end; two or more ranges as
    multipart/byteranges), so a Range that reached it comes back as its
    own answer. Otherwise it ignores Range and always answers 200"""
    def h(c, req):
        rng = req.headers.get("range", "") if ranges else ""
        hd = {"Content-Type": "application/octet-stream",
              "Accept-Ranges": "bytes"}
        hd.update(headers or {})
        specs = re.findall(r"(\d+)-(\d*)", rng)
        if not rng.startswith("bytes=") or not specs:
            c.sendall(http_resp(200, hd, body))
            return
        spans = [(int(a), int(b) if b else len(body) - 1)
                 for a, b in specs]
        if spans[0][0] >= len(body):
            hd["Content-Range"] = f"bytes */{len(body)}"
            c.sendall(http_resp(416, hd, b"", reason="Range Not "
                                                     "Satisfiable"))
            return
        if len(spans) == 1:
            a, b = spans[0]
            hd["Content-Range"] = f"bytes {a}-{b}/{len(body)}"
            out = body[a:b + 1]
        else:
            ct = hd["Content-Type"]
            hd["Content-Type"] = (f"multipart/byteranges; "
                                  f"boundary={BOUNDARY}")
            out = b"".join(
                (f"\r\n--{BOUNDARY}\r\nContent-Type: {ct}\r\n"
                 f"Content-Range: bytes {a}-{b}/{len(body)}\r\n\r\n"
                 ).encode() + body[a:b + 1] for a, b in spans)
            out += f"\r\n--{BOUNDARY}--\r\n".encode()
        c.sendall(http_resp(206, hd, out, reason="Partial Content"))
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
           ranges=True, main_extra=""):
    www = tmp_path / "www"
    www.mkdir(exist_ok=True)
    (www / "f").write_bytes(body)
    be = _ranged_be(raw_backend, body, {"Cache-Control": "max-age=60"},
                    ranges=ranges)
    main = (f"proxy_cache_path {tmp_path}/cache keys_zone=rc:1m;"
            if kind.startswith("cache") else "")
    s = stack(agents_rules=[rules()], main_extra=main + main_extra,
              loc_blocks=_loc(kind, be, www, mode_dirs) + NEXT).start()
    if kind == "cache_hit":
        wire, _, _ = raw_exchange(s.listen_port, _pipe("/f", _hdrs("none")))
        resps, _ = split_responses(wire)
        assert resps and resps[0][0] == 200, wire[:300]
    return s, be


def _exchange(s, order, rng="bytes=0-4", path="/f"):
    wire, _, _ = raw_exchange(s.listen_port, _pipe(path, _hdrs(order, rng)))
    resps, tail = split_responses(wire)
    return wire, resps, tail


def _assert_next(wire, resps, tail, first):
    """*first* status, then the pipelined /next intact"""
    assert [r[0] for r in resps] == [first, 200], wire[:300]
    assert resps[1][2] == b"SECOND\n" and tail == b"", wire[-300:]


def _assert_full_200(wire, resps, tail, body):
    _assert_next(wire, resps, tail, 200)
    assert resps[0][2] == body, wire[:300]
    assert "content-range" not in resps[0][1], wire[:300]


def _assert_window_206(wire, resps, tail, body):
    _assert_next(wire, resps, tail, 206)
    assert resps[0][1]["content-range"] == [f"bytes 0-4/{len(body)}"], \
        wire[:300]
    assert resps[0][2] == body[:5], wire[:300]


def _upstream_ranges(be):
    """per upstream request: did it carry Range"""
    return [("range" in h) for _, _, h in be.hits]


def _no_range_upstream(be):
    assert not any(_upstream_ranges(be)), be.hits


def _own(status, act, err):
    """a line of a request the test sent: not the readiness probe's
    204, and not a 400 that no xngin location saw (no request these
    tests send gets one): a stray connection from a concurrent test
    run that reached this port with a non-HTTP or broken request"""
    if status == "204":
        return False
    return not (status == "400" and act == "-" and err == "-")


def _errs(s, n, timeout=3.0):
    """sorted `err=` values of the test's own requests' access-log
    lines (see _own). A request's line is written after its response
    is sent, a fail-close 503's only on a timer: wait for *n* lines"""
    deadline = time.time() + timeout
    while True:
        errs = sorted(m.group(3) for m in re.finditer(
            r"^(\d+) act=(\S*) .* err=(\S*)", s.access_log(), re.M)
            if _own(*m.groups()))
        if len(errs) >= n or time.time() > deadline:
            return errs
        time.sleep(0.05)


def _no_alerts(s):
    log = s.error_log()
    for bad in ("[alert]", "open socket", "exited on signal"):
        assert bad not in log, log[-2000:]


def _px_loc(be, dirs, path="/f"):
    """an `xngin_response on` location = *path* proxying to *be*'s /f"""
    return xloc(f"= {path}", f"{dirs} proxy_pass http://{be.addr}/f;")


HOLD = ("xngin_enable on; xngin_group waf; xngin_timeout 2s; "
        "xngin_response on; xngin_res_body_max 64k;")


# ---- held: 200 + full body, Range in any position ----

@pytest.mark.parametrize("order", ORDERS)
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
    """a static file held on an `xngin_internal off` hop: 200 and the
    full body, then /next (a pin: with no upstream it cannot show the
    strip, the proxied hop tests below do)"""
    www = tmp_path / "www"
    (www / "h").mkdir(parents=True)
    (www / "h" / "g").write_bytes(INJECT)
    blocks = ("location /hop/ { root /nonexistent; try_files $uri @st; }\n"
              "location @st { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; xngin_response on; xngin_internal off; "
              f"root {www}; rewrite ^ /h/g break; }}\n" + NEXT)
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    _assert_full_200(*_exchange(s, "range_last", path="/hop/x"), INJECT)


def _hop_blocks(be, mode_dirs="", first=""):
    """/f hops (try_files) into an `xngin_internal off` hold location
    that proxies the original URI to *be*; *first* are xngin
    directives of /f itself"""
    return (f"location = /f {{ {first} root /nonexistent; "
            "try_files $uri @px; }\n"
            f"location @px {{ {HOLD} xngin_internal off; {mode_dirs} "
            f"proxy_pass http://{be.addr}; }}\n" + NEXT)


@pytest.mark.parametrize("order", ORDERS)
def test_held_internal_off_hop_proxy_range_stripped(stack, raw_backend,
                                                    order):
    """a proxied `xngin_internal off` hop strips Range under the
    default `strip`: the upstream never sees it, the client gets 200
    and the full body, then /next"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[rules()], loc_blocks=_hop_blocks(be)).start()
    _assert_full_200(*_exchange(s, order), INJECT)
    assert be.hits, "backend never reached"
    _no_range_upstream(be)


@pytest.mark.parametrize("second", ["strip", "pass"])
def test_hop_after_strip_has_no_range(stack, raw_backend, second):
    """a location that strips Range, then a try_files hop into an
    `xngin_internal off` hold location: the first strip wins, so a
    `pass` hop has no Range left to forward, and a second strip (the
    header already gone from the list) is a no-op, not an error"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[rules()], loc_blocks=_hop_blocks(
        be, f"xngin_res_range {second};", first=HOLD)).start()
    _assert_full_200(*_exchange(s, "range_last"), INJECT)
    assert be.hits, "backend never reached"
    _no_range_upstream(be)


@pytest.mark.parametrize("second", ["strip", "pass", "fail"])
def test_hop_after_strip_206_held(stack, raw_backend, second):
    """the same hop to an upstream that answers 206 whatever the
    request: the client's Range was stripped, not forwarded, so the
    206 is held and inspected (deny-all → 403) under every mode of the
    hop location, never passed (`pass`) or failed (`fail`) as a window
    the client asked for"""
    be = _unprompted_206_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL], loc_blocks=_hop_blocks(
        be, f"xngin_res_range {second}; xngin_fail close;",
        first=HOLD)).start()
    _assert_next(*_exchange(s, "range_last"), 403)
    _no_range_upstream(be)
    assert _errs(s, 2) == ["-", "-"]


def test_subrequest_does_not_strip_range(stack, raw_backend, tmp_path):
    """an SSI subrequest into an `xngin_internal off` hold location
    leaves the header list it shares with the main request alone: its
    upstream still sees the client's Range (subrequest output is never
    held)"""
    www = tmp_path / "www"
    www.mkdir()
    (www / "p.html").write_bytes(b'A<!--#include virtual="/sub" -->Z')
    be = _ranged_be(raw_backend, b"SUB", ranges=False)
    blocks = (f"location = /p.html {{ root {www}; ssi on; }}\n"
              f"location = /sub {{ {HOLD} xngin_internal off; "
              f"proxy_pass http://{be.addr}/f; }}\n")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    st, _, body = s.request("/p.html", headers={"Range": "bytes=0-1"})
    assert st == 200 and body == b"ASUBZ", (st, body)
    assert _upstream_ranges(be) == [True], be.hits


MIRROR_CASES = {
    # case -> (xngin_internal of the hop location, the mirror locations
    # inspected with an agent hdr-set, extra client headers)
    "internal_off": ("off", False, 0),
    "internal_on": ("on", False, 0),
    "mirror_hdr_set": ("off", True, 0),
    # a second mirror whose verdict comes late forwards after the first
    # mirror's verdict changed that mirror's headers; over 20 headers
    # put the list in two parts
    "two_mirrors_multipart": ("off", True, 24),
}


@pytest.mark.parametrize("case", list(MIRROR_CASES))
def test_hop_strip_keeps_pending_mirror_headers(stack, raw_backend,
                                                tmp_path, case):
    """a mirror started by the first location runs only after the main
    request's error_page hop into a hold location (`xngin_internal off`
    or inspecting the request again) has stripped Range. The mirror
    shares the main request's header list: it must still send every
    client header once, Range included, while the main request's
    upstream sees no Range. Headers an agent sets or unsets on the
    first mirror change that mirror's request only, not a second
    mirror's that shares the same list"""
    internal, hdr_set, extra = MIRROR_CASES[case]
    two = extra > 0
    www = tmp_path / "www"
    www.mkdir()
    seen = {"/mirror1": [], "/mirror2": []}

    def mirror(path):
        def h(c, req):
            seen[path].append(req.raw)
            c.sendall(http_resp(200, {}, b"M"))
        return h
    be = _ranged_be(raw_backend, INJECT)
    mbe = raw_backend({p: mirror(p) for p in seen})
    mdirs = ("xngin_enable on; xngin_group waf; xngin_timeout 2s;"
             if hdr_set else "")
    mlocs = [1, 2] if two else [1]
    blocks = (f"location = /f {{ "
              + "".join(f"mirror /m{i}; " for i in mlocs)
              + f"root {www}; error_page 404 = @px; }}\n"
              f"location @px {{ {HOLD} xngin_internal {internal}; "
              f"proxy_pass http://{be.addr}; }}\n"
              + "".join(f"location = /m{i} {{ internal; {mdirs} "
                        f"proxy_pass http://{mbe.addr}/mirror{i}; }}\n"
                        for i in mlocs) + NEXT)
    change = {"action": "allow", "hdr_set": {"x-added": "1"}}
    if two:
        change["hdr_unset"] = ["x-h00"]
    agent = rules(default=change) if hdr_set else rules()
    if two:
        agent = rules(req_rules=[
            {"match": {"uri_contains": "/m1"}, "verdict": change},
            {"match": {"uri_contains": "/m2"},
             "verdict": {"action": "allow"},
             "behavior": {"delay_ms": 300}}])
    s = stack(agents_rules=[agent], loc_blocks=blocks).start()
    names = [b"range", b"host", b"accept"]
    hdrs = _hdrs("range_first") + "".join(
        f"X-H{i:02d}: v{i}\r\n" for i in range(extra))
    names += [f"x-h{i:02d}".encode() for i in range(extra)]
    wire, _, _ = raw_exchange(s.listen_port, _pipe("/f", hdrs))
    resps, tail = split_responses(wire)
    _assert_full_200(wire, resps, tail, INJECT)
    _no_range_upstream(be)
    deadline = time.time() + 3
    while (not all(seen[f"/mirror{i}"] for i in mlocs)
           and time.time() < deadline):
        time.sleep(0.05)

    def lines(i):
        raw = seen[f"/mirror{i}"]
        assert raw, f"mirror {i} never reached"
        return raw[0], [ln.split(b":")[0].lower() for ln in
                        raw[0].split(b"\r\n\r\n")[0].split(b"\r\n")[1:]]
    raw, got = lines(1)
    gone = [b"x-h00"] if two else []
    for name in names:
        assert got.count(name) == (name not in gone), raw
    if hdr_set:
        assert got.count(b"x-added") == 1, raw
        assert not any("x-added" in h for _, _, h in be.hits), be.hits
    if two:
        raw, got = lines(2)
        for name in names:
            assert got.count(name) == 1, raw
        assert b"x-added" not in got, raw


@pytest.mark.parametrize("order", ORDERS)
def test_held_range_big_body_matches_content_length(stack, order):
    """512 KiB held body with proxy_force_ranges: 200 and exactly
    Content-Length bytes, never a 206 with the whole body after it"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_response on; xngin_res_body_max 1m; "
                        "proxy_force_ranges on;").start()
    resp = _raw(s.listen_port, (f"GET /big HTTP/1.1\r\n"
                                f"{_hdrs(order, 'bytes=0-9')}"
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
    _assert_full_200(*_exchange(s, "range_last", MULTI), INJECT)


# ---- whole-body rules vs Range windows ----

SECRET = b"TOP-SECRET-TOKEN-RP11"
DOC = b"a" * 1000 + SECRET + b"b" * (2000 - 1000 - len(SECRET))
SECRET_DENY = rules(res_rules=[{"match": {"body_contains": SECRET.decode()},
                                "verdict": {"action": "deny",
                                            "status": 403}}])
WINDOWS = ("bytes=0-1009", "bytes=1010-1999")   # SECRET straddles both


def _windows(s, path):
    got, statuses = b"", []
    for rng in WINDOWS:
        st, _, body = s.request(path, headers={"Range": rng})
        statuses.append(st)
        if 200 <= st < 300:
            got += body
    return got, statuses


HOP_MODES = {
    # mode -> (xngin_res_range directives, window status, err=)
    "strip": ("", 403, "-"),
    "pass": ("xngin_res_range pass;", 206, "-"),
    "fail_close": ("xngin_res_range fail; xngin_fail close;", 503,
                   "range"),
    "fail_open": ("xngin_res_range fail; xngin_fail open;", 206, "range"),
}


@pytest.mark.parametrize("mode", list(HOP_MODES))
def test_internal_off_hop_range_windows(stack, raw_backend, mode):
    """try_files hop into an `xngin_internal off` location that keeps
    response inspection, a full-body rule that denies the document.
    Under the default `strip` two 206 windows must not reassemble it:
    the upstream never sees Range and each window is the denied whole
    body. `pass` (and `fail` under fail open) forward Range and let
    the upstream's windows through uninspected; `fail` under fail
    close answers them 503"""
    dirs, want, err = HOP_MODES[mode]
    be = _ranged_be(raw_backend, DOC)
    s = stack(agents_rules=[SECRET_DENY],
              loc_blocks=_hop_blocks(be, dirs)).start()
    st, _, _ = s.request("/f")
    assert st == 403                       # the full body is denied
    got, statuses = _windows(s, "/f")
    assert statuses == [want, want], statuses
    if want == 206:
        assert got == DOC
    else:
        assert SECRET not in got and got == b"", got[:100]
    assert _upstream_ranges(be) == [False] + [mode != "strip"] * 2, \
        be.hits
    assert _errs(s, 3) == sorted(["-", err, err])


# ---- xngin_res_range pass|fail on a main request ----

RANGE_FWD = {"pass": "xngin_res_range pass;",
             "fail_open": "xngin_res_range fail; xngin_fail open;"}


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("mode", list(RANGE_FWD))
def test_res_range_forward_main_206_not_inspected(stack, raw_backend,
                                                  mode, order):
    """`pass`, and `fail` under fail open, forward Range: the upstream's
    206 window passes uninspected (deny-all lets it through), /next
    intact, `$xngin_error` = range under `fail`. Without Range the 200
    is held: 403"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL],
              loc_blocks=_px_loc(be, RANGE_FWD[mode]) + NEXT).start()
    _assert_window_206(*_exchange(s, order), INJECT)
    _assert_next(*_exchange(s, "none"), 403)
    assert _upstream_ranges(be) == [True, False], be.hits
    err = "range" if mode == "fail_open" else "-"
    assert _errs(s, 4) == sorted(["-", "-", "-", err])


def test_res_range_fail_close_206_gets_503(stack, raw_backend):
    """`fail` under `xngin_fail close`: the upstream's 206 runs the fail
    policy before any agent sees it: 503 without the window's
    Content-Range, `$xngin_error` = range; the backend saw Range. A 200
    (no Range) is still held: 403"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL], loc_blocks=_px_loc(
        be, "xngin_res_range fail; xngin_fail close;") + NEXT).start()
    st, hdrs, body = s.request("/f", headers={"Range": "bytes=0-4"})
    assert st == 503, (st, body)
    assert INJECT[:5] not in body, body
    assert "content-range" not in {k.lower() for k in hdrs}, hdrs
    _assert_next(*_exchange(s, "none"), 403)
    assert _upstream_ranges(be) == [True, False], be.hits
    assert _errs(s, 3) == ["-", "-", "range"]
    _no_alerts(s)


def test_res_range_fail_close_503_complete_under_limit_rate(stack,
                                                            raw_backend):
    """the fail-close 503 still queued for a rate-limited client when
    the module stops the upstream, which is still sending its 206: the
    client gets the whole 503, without waiting for the upstream"""
    head = (b"HTTP/1.1 206 Partial Content\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Range: bytes 0-4/58\r\nContent-Length: 5\r\n\r\n")
    be = raw_backend({"/f": slow_handler(head, [b"", INJECT[:5]], gap=8)})
    s = stack(agents_rules=[DENY_ALL], loc_blocks=_px_loc(
        be, "xngin_res_range fail; xngin_fail close; limit_rate 64; "
            "sendfile off;")).start()
    t0 = time.time()
    wire = _raw(s.listen_port, (f"GET /f HTTP/1.1\r\n{_hdrs('range_last')}"
                                f"Connection: close\r\n\r\n").encode(),
                timeout=15)
    took = time.time() - t0
    assert wire.startswith(b"HTTP/1.1 503 "), wire[:300]
    head, _, body = wire.partition(b"\r\n\r\n")
    hl = head.lower()
    # framed by its own length, whole, and nothing of the window after it
    assert b"\r\ncontent-length: 24\r\n" in hl, (took, wire)
    assert b"transfer-encoding" not in hl, (took, wire)
    assert b"content-range" not in hl, (took, wire)
    assert body == b"503 Service Unavailable\n", (took, wire)
    assert took < 6, took
    assert _errs(s, 1) == ["range"]
    _no_alerts(s)


def _unprompted_206_be(raw_backend, body):
    """backend for /f that answers 206 with the first 5 bytes whether
    or not the request carried Range"""
    def h(c, _req):
        c.sendall(http_resp(206, {
            "Content-Type": "application/octet-stream",
            "Content-Range": f"bytes 0-4/{len(body)}"},
            body[:5], reason="Partial Content"))
    return raw_backend({"/f": h})


@pytest.mark.parametrize("case", ["plain", "cache", "noheaders"])
@pytest.mark.parametrize("mode", ["strip", "pass", "fail"])
def test_res_range_unprompted_206_held(stack, raw_backend, tmp_path, mode,
                                       case):
    """an upstream that answers 206 to a request without Range: the 206
    rule needs the client's Range, so every mode holds and inspects it
    (deny-all → 403), as before `xngin_res_range` existed. Under
    proxy_cache the proxy drops the client's Range from a cacheable
    request itself, under `proxy_pass_request_headers off` it sends no
    client header: `pass` holds their 206 as unprompted as well, but
    the client did send Range, so `fail` runs the fail policy (503
    under fail close, `$xngin_error` = range): the module cannot tell
    such a 206 from one to an explicitly forwarded Range"""
    be = _unprompted_206_be(raw_backend, INJECT)
    dirs = f"xngin_res_range {mode}; xngin_fail close;"
    main = ""
    if case == "cache":
        main = f"proxy_cache_path {tmp_path}/cache keys_zone=rc:1m;"
        dirs += " proxy_cache rc; proxy_cache_valid 200 1m;"
    elif case == "noheaders":
        dirs += " proxy_pass_request_headers off;"
    s = stack(agents_rules=[DENY_ALL], main_extra=main,
              loc_blocks=_px_loc(be, dirs) + NEXT).start()
    if mode == "fail" and case != "plain":
        st, _, body = s.request("/f", headers={"Range": "bytes=0-4"})
        assert st == 503, (st, body)
        assert INJECT[:5] not in body, body
        _no_range_upstream(be)
        assert _errs(s, 1) == ["range"]
        return
    _assert_next(*_exchange(s, "none" if case == "plain" else "range_last"),
                 403)
    _no_range_upstream(be)
    assert _errs(s, 2) == ["-", "-"]


WINDOW_DENY = rules(res_rules=[{"match": {"body_contains":
                                          INJECT[:5].decode()},
                                "verdict": {"action": "deny",
                                            "status": 403}}])


@pytest.mark.parametrize("case", ["cache", "noheaders"])
@pytest.mark.parametrize("mode", ["pass", "fail"])
def test_res_range_explicit_forward_206(stack, raw_backend, tmp_path, mode,
                                        case):
    """`proxy_set_header Range $http_range` in a location the module
    cannot tie to the client's Range (proxy_cache with Range in the
    key, or `proxy_pass_request_headers off`): the client's Range
    reaches the upstream. `fail` under fail close answers its 206 with
    503 (`$xngin_error` = range), the window never reaches the client.
    `pass` holds the 206 and the agent inspects the window alone (a
    rule on the window's bytes denies it): pass promises no more"""
    be = _ranged_be(raw_backend, INJECT)
    dirs = (f"xngin_res_range {mode}; xngin_fail close; "
            f"proxy_set_header Range $http_range;")
    main = ""
    if case == "cache":
        main = f"proxy_cache_path {tmp_path}/cache keys_zone=rc:1m;"
        dirs += (" proxy_cache rc; proxy_cache_valid 200 1m; "
                 "proxy_cache_key $scheme$proxy_host$request_uri"
                 "$http_range;")
    else:
        dirs += " proxy_pass_request_headers off;"
    s = stack(agents_rules=[WINDOW_DENY], main_extra=main,
              loc_blocks=_px_loc(be, dirs) + NEXT).start()
    if mode == "fail":
        st, hdrs, body = s.request("/f", headers={"Range": "bytes=0-4"})
        assert st == 503, (st, body)
        assert INJECT[:5] not in body, body
        assert "content-range" not in {k.lower() for k in hdrs}, hdrs
        assert _errs(s, 1) == ["range"]
    else:
        _assert_next(*_exchange(s, "range_last"), 403)
        assert _errs(s, 2) == ["-", "-"]
    assert [h.get("range") for _, _, h in be.hits] == ["bytes=0-4"], \
        be.hits
    _no_alerts(s)


# proxy_cache that stores the upstream's 206 to the client's Range
CACHE_206 = ("proxy_cache rc; proxy_cache_valid 206 {valid}; "
             "proxy_cache_key f$http_range; "
             "proxy_set_header Range $http_range;")


def test_res_range_fail_close_206_not_cached(stack, raw_backend, tmp_path):
    """fail close answers a cacheable 206 to the client's Range with 503
    and keeps the window out of the cache: the same request again is a
    miss and gets 503 too, never the stored window"""
    be = _ranged_be(raw_backend, INJECT)
    dirs = ("xngin_res_range fail; xngin_fail close; "
            + CACHE_206.format(valid="1m"))
    s = stack(agents_rules=[ALLOW],
              main_extra=f"proxy_cache_path {tmp_path}/cache "
                         f"keys_zone=rc:1m;",
              loc_blocks=_px_loc(be, dirs) + NEXT).start()
    for _ in range(2):
        st, hdrs, body = s.request("/f", headers={"Range": "bytes=0-4"})
        assert st == 503, (st, hdrs, body)
        assert INJECT[:5] not in body, body
        assert "content-range" not in {k.lower() for k in hdrs}, hdrs
    assert _upstream_ranges(be) == [True, True], be.hits
    assert _errs(s, 2) == ["range", "range"]
    _no_alerts(s)


# the response line takes text/html only: every backend type here is
# another one
HTML_ONLY = "xngin_response_group waf if=$listed;"
HTML_MAP = type_map("text/html")

CACHED = {
    # case -> (Range, extra /f directives, proxy_cache_valid, wait)
    "hit": ("bytes=0-4", "", "1m", 0),
    "multipart": (MULTI, HTML_ONLY, "1m", 0),
    "stale": ("bytes=0-4", "proxy_cache_use_stale updating; "
              "proxy_cache_background_update on;", "1s", 2.2),
}


@pytest.mark.parametrize("mode,case", [("fail", "hit"),
                                       ("fail", "multipart"),
                                       ("fail", "stale"),
                                       ("pass", "hit")])
def test_res_range_cached_206(stack, raw_backend, tmp_path, mode, case):
    """a 206 to the client's Range served from the cache (stored by a
    location without xngin, same key): nginx sends it before the
    upstream goes live. `fail` under fail close answers it with 503
    as a live one (`$xngin_error` = range), also a multipart one of a
    type the line's condition leaves out and a stale entry served while
    a background update runs. `pass` holds it and the agent inspects the
    window alone (a rule on the window's bytes denies it)"""
    rng, extra, valid, wait = CACHED[case]
    be = _ranged_be(raw_backend, INJECT)
    cache = CACHE_206.format(valid=valid)
    seed = (f"location = /seed {{ {cache} "
            f"proxy_pass http://{be.addr}/f; }}\n")
    dirs = f"xngin_res_range {mode}; xngin_fail close; {cache} {extra}"
    s = stack(agents_rules=[WINDOW_DENY],
              main_extra=f"proxy_cache_path {tmp_path}/cache "
                         f"keys_zone=rc:1m; {HTML_MAP}",
              loc_blocks=seed + _px_loc(be, dirs) + NEXT).start()
    wire, resps, tail = _exchange(s, "range_last", rng, path="/seed")
    _assert_next(wire, resps, tail, 206)
    if wait:
        time.sleep(wait)                # past the entry's validity
    wire, resps, tail = _exchange(s, "range_last", rng)
    if mode == "fail":
        _assert_next(wire, resps, tail, 503)
        assert INJECT[:5] not in resps[0][2], wire[:300]
        assert "content-range" not in resps[0][1], wire[:300]
        assert _errs(s, 4) == ["-", "-", "-", "range"]
    else:
        _assert_next(wire, resps, tail, 403)
        assert _errs(s, 4) == ["-", "-", "-", "-"]
    # served from the cache: only the seed (and a background update)
    # reached the upstream
    if case == "stale":
        assert 1 <= len(be.hits) <= 2, be.hits
    else:
        assert len(be.hits) == 1, be.hits
    _no_alerts(s)


def test_res_range_cached_206_x_accel_hop_local_206_held(stack, raw_backend,
                                                         tmp_path):
    """a cached 206 carrying X-Accel-Redirect (stored by a location that
    ignores the header) hops on a hit into a local `return 206`: that
    206 is no upstream's, so `fail` holds and inspects it (deny-all →
    403) rather than answering 503"""
    be = _ranged_be(raw_backend, INJECT, {"X-Accel-Redirect": "/local"})
    cache = CACHE_206.format(valid="1m")
    seed = (f"location = /seed {{ {cache} proxy_ignore_headers "
            f"X-Accel-Redirect; proxy_pass http://{be.addr}/f; }}\n")
    fail = "xngin_res_range fail; xngin_fail close;"
    local = xloc("= /local", 'return 206 "local\\n";', fail)
    s = stack(agents_rules=[DENY_ALL],
              main_extra=f"proxy_cache_path {tmp_path}/cache "
                         f"keys_zone=rc:1m;",
              loc_blocks=seed + _px_loc(be, f"{fail} {cache}") + local
              + NEXT).start()
    wire, resps, tail = _exchange(s, "range_last", path="/seed")
    _assert_next(wire, resps, tail, 206)
    wire, resps, tail = _exchange(s, "range_last")
    _assert_next(wire, resps, tail, 403)
    assert len(be.hits) == 1, be.hits
    assert _errs(s, 4) == ["-", "-", "-", "-"]
    _no_alerts(s)


@pytest.mark.parametrize("rng,forwarded", [("bytes=0-4", False),
                                           ("bytes=20-24", True)])
def test_res_range_cache_max_range_offset(stack, raw_backend, tmp_path,
                                          rng, forwarded):
    """`proxy_cache_max_range_offset 10`: a Range starting below the
    offset keeps the request cacheable, nginx leaves Range out and the
    upstream's 200 is held (deny-all → 403); one at or past it takes
    the request out of caching, Range reaches the upstream and `fail`
    acts on its 206 (fail open: it passes, `$xngin_error` = range)"""
    be = _ranged_be(raw_backend, INJECT)
    main = f"proxy_cache_path {tmp_path}/cache keys_zone=rc:1m;"
    dirs = ("xngin_res_range fail; xngin_fail open; proxy_cache rc; "
            "proxy_cache_valid 200 1m; proxy_cache_max_range_offset 10;")
    s = stack(agents_rules=[DENY_ALL], main_extra=main,
              loc_blocks=_px_loc(be, dirs) + NEXT).start()
    wire, resps, tail = _exchange(s, "range_last", rng)
    assert _upstream_ranges(be) == [forwarded], be.hits
    if forwarded:
        _assert_next(wire, resps, tail, 206)
        assert _errs(s, 2) == ["-", "range"]
    else:
        _assert_next(wire, resps, tail, 403)
        assert _errs(s, 2) == ["-", "-"]


@pytest.mark.parametrize("mode", ["strip", "pass", "fail"])
def test_res_range_agent_added_range_held(stack, raw_backend, mode):
    """a request verdict's hdr-set adds Range to a request that arrived
    without one: the upstream's 206 to it answers the agent, not the
    client, so `pass` and `fail` hold and inspect it (deny-all → 403),
    and `fail` under fail close does not turn it into a 503. `strip`
    still keeps the added Range from the upstream (its 200 is held)"""
    be = _ranged_be(raw_backend, INJECT)
    agent = rules(default={"action": "allow",
                           "hdr_set": {"range": "bytes=0-4"}},
                  res_default={"action": "deny", "status": 403})
    s = stack(agents_rules=[agent], loc_blocks=_px_loc(
        be, f"xngin_res_range {mode}; xngin_fail close;") + NEXT).start()
    _assert_next(*_exchange(s, "none"), 403)
    want = None if mode == "strip" else "bytes=0-4"
    assert [h.get("range") for _, _, h in be.hits] == [want], be.hits
    assert _errs(s, 2) == ["-", "-"]


def test_res_range_fail_206_outside_types_passes(stack, raw_backend):
    """a 206 of a type the line's condition leaves out is not inspected:
    `fail`, even under fail close, does not run the fail policy for
    it"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL], main_extra=HTML_MAP,
              loc_blocks=_px_loc(be, "xngin_res_range fail; xngin_fail close; "
                                 + HTML_ONLY) + NEXT).start()
    _assert_window_206(*_exchange(s, "range_last"), INJECT)
    assert _errs(s, 2) == ["-", "-"]


def _assert_fail_range(s, be, fail, rng, leak):
    """`fail` on the upstream's 206 to *rng*: under fail close 503
    without *leak*; under fail open the 206, then /next. `$xngin_error`
    = range, the backend saw Range. Returns the 206 (None under
    close)"""
    if fail == "close":
        st, _, body = s.request("/f", headers={"Range": rng})
        assert st == 503 and leak not in body, (st, body[:200])
        assert _errs(s, 1) == ["range"]
        _no_alerts(s)
        resp = None
    else:
        wire, resps, tail = _exchange(s, "range_last", rng)
        _assert_next(wire, resps, tail, 206)
        assert _errs(s, 2) == ["-", "range"]
        resp = resps[0]
    assert _upstream_ranges(be) == [True], be.hits
    return resp


@pytest.mark.parametrize("fail", ["close", "open"])
def test_res_range_fail_multipart_206_outside_types(stack, raw_backend,
                                                    fail):
    """a multi-range Range: the upstream answers one
    multipart/byteranges 206 that carries parts of the entity whatever
    types the line's condition takes, so `fail` runs the fail policy for
    it (503 under close; the parts pass under open), `$xngin_error` =
    range"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL], main_extra=HTML_MAP,
              loc_blocks=_px_loc(
                  be, f"xngin_res_range fail; xngin_fail {fail}; "
                      + HTML_ONLY) + NEXT).start()
    resp = _assert_fail_range(s, be, fail, MULTI, BOUNDARY.encode())
    if resp:
        _, hdrs, body = resp
        assert hdrs["content-type"][0].startswith("multipart/byteranges"), \
            hdrs
        assert INJECT[0:5] in body and INJECT[10:15] in body, body[:300]


# a window over res_body_max 64k: its declared length is over the cap
BIGWIN = "bytes=0-69999"
UNHELD = {
    # case -> (extra directives, agent rules, status, err=)
    "streamed": ("proxy_buffering off;", DENY_ALL, 206, "-"),
    "no_resp_cap": ("", rules(res_default={"action": "deny"},
                              no_resp_cap=True), 206, "-"),
    "oversize_pass": ("", DENY_ALL, 503, "range"),
    "oversize_fail": ("xngin_res_oversize fail;", DENY_ALL, 503,
                      "oversize"),
}


@pytest.mark.parametrize("case", list(UNHELD))
def test_res_range_fail_close_unheld_206(stack, raw_backend, case):
    """`fail` under fail close: a 206 that passes unheld for reasons
    independent of its size passes uninspected as a 200 would (a
    streamed one, one no agent can inspect: no agent negotiated
    CAP_RESP). Its size does not exempt it: a window over
    `xngin_res_body_max` under `xngin_res_oversize pass` still fails
    with `range`; under `xngin_res_oversize fail` it fails with
    `oversize`"""
    dirs, agent, want, err = UNHELD[case]
    be = _ranged_be(raw_backend, OVER)
    s = stack(agents_rules=[agent], loc_blocks=_px_loc(
        be, f"xngin_res_range fail; xngin_fail close; {dirs}")).start()
    st, _, body = s.request("/f", headers={"Range": BIGWIN})
    assert st == want, (st, body[:200])
    if want == 206:
        assert body == OVER[:70000]
    else:
        assert b"PWNED" not in body, body[:200]
    assert _upstream_ranges(be) == [True], be.hits
    assert _errs(s, 1) == [err]


# an entity under res_body_max 64k whose multipart 206 to overlapping
# ranges is over it
ENT60 = INJECT + b"x" * (60000 - len(INJECT))
OVERLAP = "bytes=0-59999,0-59999"


@pytest.mark.parametrize("fail", ["close", "open"])
def test_res_range_fail_overlapping_multipart_over_cap(stack, raw_backend,
                                                       fail):
    """`fail`: a client can push a 206 over `xngin_res_body_max` (here
    overlapping ranges on an entity under the cap, whose 200 would be
    held). The window's length says nothing about the entity, so the
    `xngin_res_oversize pass` exemption does not apply: 503 under fail
    close, the parts pass under fail open; `$xngin_error` = range"""
    be = _ranged_be(raw_backend, ENT60)
    s = stack(agents_rules=[DENY_ALL], loc_blocks=_px_loc(
        be, f"xngin_res_range fail; xngin_fail {fail};") + NEXT).start()
    resp = _assert_fail_range(s, be, fail, OVERLAP, b"PWNED")
    if resp:
        body = resp[2]
        assert len(body) > 2 * 60000 and body.count(ENT60) == 2, body[:300]


def test_res_range_206_response_agents_down(stack, raw_backend):
    """response group down under `xngin_fail close`: with `pass` the
    206 still passes (like a sliced response) while a 200 gets 503;
    with `fail` the 206 would be held, so it fails as the 200 does,
    on agent health (`$xngin_error` = down)"""
    be = _ranged_be(raw_backend, INJECT)
    blocks = "".join(
        _px_loc(be, f"xngin_res_range {m}; xngin_fail close; "
                    "xngin_response_group dead;", path=f"/{m}")
        for m in ("pass", "fail")) + NEXT
    s = stack(agents_rules=[rules()],
              extra_groups={"dead": [dead_sock(be.addr)]},
              loc_blocks=blocks).start()
    _assert_window_206(*_exchange(s, "range_last", path="/pass"), INJECT)
    st, _, body = s.request("/pass")
    assert st == 503 and b"PWNED" not in body, (st, body)
    st, _, body = s.request("/fail", headers={"Range": "bytes=0-4"})
    assert st == 503 and b"PWNED" not in body, (st, body)
    assert _errs(s, 4) == ["-", "-", "down", "down"]


@pytest.mark.skipif(not HAVE_SLICE, reason="nginx without slice module")
@pytest.mark.parametrize("order", ["none", "range_last"])
def test_res_range_fail_close_sliced_passes(stack, raw_backend, order):
    """a sliced response is uninspectable and passes under every mode,
    `fail` + fail close included: the whole body without a client
    Range, slice's window with one. The slice header filter runs above
    the xngin one, so the upstream's 206 of the first slice arrives
    here as slice's 200 and the 206 rule never sees it"""
    data = bytes(range(256)) * 16
    be = _ranged_be(raw_backend, data)
    s = stack(agents_rules=[DENY_ALL], loc_blocks=_px_loc(
        be, "xngin_res_range fail; xngin_fail close; slice 1024; "
            "proxy_set_header Range $slice_range;") + NEXT).start()
    wire, resps, tail = _exchange(s, order)
    if order == "none":
        _assert_full_200(wire, resps, tail, data)
    else:
        _assert_window_206(wire, resps, tail, data)
    assert len(be.hits) == (4 if order == "none" else 1), be.hits
    assert _errs(s, 2) == ["-", "-"]


def test_res_range_server_level_inherited(stack, raw_backend):
    """`xngin_res_range` at server level reaches a location that does
    not set it; a location's own `strip` overrides it"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL], srv_extra="xngin_res_range pass;",
              loc_blocks=_px_loc(be, "", path="/inh")
              + _px_loc(be, "xngin_res_range strip;", path="/own")
              + NEXT).start()
    _assert_window_206(*_exchange(s, "range_last", path="/inh"), INJECT)
    _assert_next(*_exchange(s, "range_last", path="/own"), 403)
    assert _upstream_ranges(be) == [True, False], be.hits


@pytest.mark.parametrize("mode", ["pass", "fail"])
@pytest.mark.parametrize("verdict,want", [("allow", 416), ("deny", 403)])
def test_res_range_upstream_416_held(stack, raw_backend, mode, verdict,
                                     want):
    """`pass`/`fail` forward an unsatisfiable Range and the upstream
    answers its own 416: not a 206, so it is held and inspected (deny →
    403) and released with its framing intact (allow → the 416 with
    its Content-Range), then /next"""
    be = _ranged_be(raw_backend, INJECT)
    s = stack(agents_rules=[DENY_ALL if verdict == "deny" else rules()],
              loc_blocks=_px_loc(be, f"xngin_res_range {mode}; "
                                     "xngin_fail close;") + NEXT).start()
    wire, resps, tail = _exchange(s, "range_last", UNSAT)
    _assert_next(wire, resps, tail, want)
    if want == 416:
        assert resps[0][1]["content-range"] == [f"bytes */{len(INJECT)}"], \
            wire[:300]
    assert _upstream_ranges(be) == [True], be.hits
    assert _errs(s, 2) == ["-", "-"]


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("kind", ["force_ranges", "cache_miss",
                                  "cache_hit"])
def test_res_range_pass_held_200_ignores_range(stack, raw_backend,
                                               tmp_path, kind, order):
    """`pass` with a 200 that nginx itself would range
    (proxy_force_ranges over an upstream that ignores Range, or the
    cache): the response is held, so 200 and the full body as under
    `strip`. The force_ranges upstream did see the Range; proxy_cache
    clears it upstream under every mode"""
    s, be = _setup(stack, raw_backend, tmp_path, kind, INJECT,
                   HOLD + " xngin_res_range pass;", ranges=False)
    _assert_full_200(*_exchange(s, order), INJECT)
    assert _upstream_ranges(be) == [kind == "force_ranges"], be.hits


# ---- not held by an `on` location: nginx's 206, Range in any position ----

@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("why", ["oversize_pass", "types"])
@pytest.mark.parametrize("kind", ["force_ranges", "static"])
def test_not_held_range_gets_window(stack, raw_backend, tmp_path, kind,
                                    why, order):
    """a response an `on` location passes uninspected (declared length
    over xngin_res_body_max under the default `xngin_res_oversize pass`,
    or a Content-Type the line's condition leaves out) is ranged by
    nginx as without xngin, whatever the Range header's position"""
    if why == "oversize_pass":
        body, dirs = OVER, HOLD
    else:
        body, dirs = INJECT, f"{HOLD} {HTML_ONLY}"
    s, be = _setup(stack, raw_backend, tmp_path, kind, body, dirs,
                   main_extra=HTML_MAP)
    _assert_window_206(*_exchange(s, order), body)
    _no_range_upstream(be)


@pytest.mark.parametrize("order", ORDERS)
def test_oversize_fail_open_range_gets_window(stack, raw_backend, tmp_path,
                                              order):
    """declared length over res_body_max under `xngin_res_oversize fail`
    and fail open: the fail policy releases before any body byte, so
    nginx still ranges the response"""
    dirs = HOLD + " xngin_fail open; xngin_res_oversize fail;"
    s, _ = _setup(stack, raw_backend, tmp_path, "force_ranges", OVER, dirs)
    _assert_window_206(*_exchange(s, order), OVER)


def _assert_416(s, order, body):
    """416 with nginx's Content-Range, then the pipelined /next on the
    same conn"""
    wire, resps, tail = _exchange(s, order, UNSAT)
    _assert_next(wire, resps, tail, 416)
    assert resps[0][1]["content-range"] == [f"bytes */{len(body)}"], \
        wire[:300]


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("kind,mode", [("force_ranges", "strip"),
                                       ("force_ranges", "pass"),
                                       ("static", "strip")])
def test_unsatisfiable_range_oversize_fail_open_416(stack, raw_backend,
                                                    tmp_path, kind, mode,
                                                    order):
    """declared length over res_body_max under `xngin_res_oversize fail`
    and fail open: the fail policy releases at header time and nginx's
    range filter answers an unsatisfiable Range with 416 — the page
    reaches the client and /next follows, not an empty reply. Under
    `pass` the upstream saw the Range and (ignoring it) sent a 200"""
    dirs = (HOLD + f" xngin_fail open; xngin_res_oversize fail; "
                   f"xngin_res_range {mode};")
    s, be = _setup(stack, raw_backend, tmp_path, kind, OVER, dirs,
                   ranges=False)
    _assert_416(s, order, OVER)
    assert "oversize" in _errs(s, 2)
    if kind != "static":
        assert _upstream_ranges(be) == [mode != "strip"], be.hits


def test_unsatisfiable_range_oversize_fail_open_error_page(
        stack, raw_backend, tmp_path):
    """the same 416 with `error_page 416` into an `xngin_response on`
    location: the client gets the error page, held and released there,
    then /next on the same conn"""
    www = tmp_path / "www"
    www.mkdir()
    (www / "e416.html").write_bytes(b"CUSTOM416")
    be = _ranged_be(raw_backend, OVER, ranges=False)
    blocks = (_loc("force_ranges", be, www,
                   HOLD + " xngin_fail open; xngin_res_oversize fail; "
                          "error_page 416 /e416.html;")
              + f"location = /e416.html {{ {HOLD} root {www}; }}\n" + NEXT)
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    wire, resps, tail = _exchange(s, "range_last", UNSAT)
    _assert_next(wire, resps, tail, 416)
    assert resps[0][2] == b"CUSTOM416", wire[:300]
    # the error page location's own step sets no error: the logged err=
    # is the 416's, kept across the error_page hop
    assert _errs(s, 2) == ["-", "oversize"]
    _no_alerts(s)


@pytest.mark.parametrize("order", ORDERS)
def test_unsatisfiable_range_agents_down_fail_open_416(stack, raw_backend,
                                                       order):
    """response agents down under fail open (the fail policy's "down"
    release at header time): an unsatisfiable Range gets the 416"""
    be = raw_backend({"/f": http_resp(
        200, {"Content-Type": "application/octet-stream"}, INJECT)})
    blocks = _px_loc(be, "xngin_fail open; xngin_response_group dead; "
                         "proxy_force_ranges on;") + NEXT
    s = stack(agents_rules=[rules()],
              extra_groups={"dead": [dead_sock(be.addr)]},
              loc_blocks=blocks).start()
    _assert_416(s, order, INJECT)
    assert "down" in _errs(s, 2)


@pytest.mark.parametrize("order", ORDERS)
def test_unsatisfiable_range_notify_failed_fail_open_416(stack, raw_backend,
                                                         order):
    """the http-response NOTIFY cannot be sent (headers over the frame
    cap, as in test_resp_notify_over_frame_cap_fails_closed): the
    fail policy's "down" release at header time under fail open, and
    an unsatisfiable Range gets nginx's 416, then /next"""
    pad = {f"X-Pad-{i}": "a" * 3500 for i in range(6)}
    be = raw_backend({"/f": http_resp(
        200, dict(pad, **{"Content-Type": "application/octet-stream"}),
        INJECT)})
    blocks = _px_loc(be, "xngin_fail open; proxy_force_ranges on; "
                         "proxy_buffer_size 64k; proxy_buffers 8 64k;"
                     ) + NEXT
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    _assert_416(s, order, INJECT)
    assert _errs(s, 2) == ["-", "down"]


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
    s = stack(agents_rules=[rules()], loc_blocks=_px_loc(
        be, "proxy_force_ranges on;") + NEXT).start()
    wire, _, _ = raw_exchange(s.listen_port, _pipe("/f",
                                                  _hdrs("range_last")))
    # the chunked body framed by hand, chunk by chunk, then the
    # pipelined response by split_responses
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

@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("mode", ["off", "async"])
@pytest.mark.parametrize("kind", ["force_ranges", "cache_hit", "static"])
def test_off_async_range_gets_window(stack, raw_backend, tmp_path, kind,
                                     mode, order):
    dirs = (f"xngin_enable on; xngin_group waf; xngin_timeout 2s; "
            f"xngin_response {mode};")
    s, _ = _setup(stack, raw_backend, tmp_path, kind, INJECT, dirs)
    _assert_window_206(*_exchange(s, order), INJECT)
