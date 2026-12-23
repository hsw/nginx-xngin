"""Response NOTIFY fields and the async response tap
(`xngin_response async`, `xngin_response_types`)."""

import base64
import gzip
import hashlib
import http.client
import os
import socket
import threading
import time

import pytest

from resp_path_util import http_resp, raw_backend, raw_exchange  # noqa
from resp_tap_util import (FRAME, Backend, group_stat, raw_get,
                           res_streams, wait_stats)
import stacklib
from stacklib import HAVE_EARLY_HINTS, HAVE_SLICE, free_port

ALLOW = {"default": {"action": "allow"}, "rules": []}

HTML = b"<html><body>" + b"hello world " * 5 + b"</body></html>"


def _loc(port, extra, path="/t/", status=True):
    return (f"location {path} {{ xngin_group waf; {extra} "
            f"proxy_pass http://127.0.0.1:{port}; }}\n"
            + ("location = /status { xngin_status; }\n" if status else ""))


# ---- content-type / content-length in the response NOTIFY ----------

def test_hold_notify_has_content_type_and_length(stack):
    be = Backend({"/t/p": {"headers": {
        "Content-Type": "text/html; charset=utf-8"}, "body": HTML}})
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=_loc(
            be.port, "xngin_enable on; xngin_response on;")).start()
        st, _, body = s.request("/t/p")
        assert st == 200 and body == HTML
        rs = wait_stats(s.agents[0], lambda x: x["res_streams"])
        r = rs["res_streams"][-1]
        assert r["content_type"] == "text/html; charset=utf-8"
        assert r["content_length"] == len(HTML)
    finally:
        be.close()


def test_hold_notify_static_file_content_type(stack, tmp_path):
    d = tmp_path / "www"
    d.mkdir()
    (d / "a.txt").write_bytes(b"0123456789")
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        f"location /s/ {{ alias {d}/; default_type text/plain; "
        "xngin_enable on; xngin_group waf; xngin_response on; }\n")).start()
    st, _, body = s.request("/s/a.txt")
    assert st == 200 and body == b"0123456789"
    rs = wait_stats(s.agents[0], lambda x: x["res_streams"])
    r = rs["res_streams"][-1]
    assert r["content_type"] == "text/plain"
    assert r["content_length"] == 10


# ---- config ---------------------------------------------------------

def test_response_directive_values(stack):
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        "location /a/ { xngin_group waf; xngin_response async; "
        "xngin_response_types text/html application/json; return 200; }\n"
        "location /b/ { xngin_enable on; xngin_group waf; "
        "xngin_response_types *; xngin_response on; return 200; }\n"))
    rc, err = s.nginx_t()
    assert rc == 0, err
    s2 = stack(agents_rules=[ALLOW], sub="bad", loc_blocks=(
        "location /a/ { xngin_group waf; xngin_response maybe; }\n"))
    rc, err = s2.nginx_t()
    assert rc != 0 and "invalid value \"maybe\"" in err


NO_EFFECT = "has no effect in this location"
NO_GROUP = "no \"xngin_group\" or \"xngin_response_group\""


def test_response_needs_a_group(stack):
    """xngin_response written in a location that has neither
    xngin_group nor xngin_response_group (own or inherited) loads with a
    warning in both modes and neither taps nor holds; an unknown group
    is an error"""
    for mode in ("async", "on"):
        s = stack(agents_rules=[ALLOW], sub="nogrp-" + mode, loc_blocks=(
            "location /a/ { xngin_enable on; "
            f"xngin_response {mode}; return 200 ok; }}\n"))
        rc, err = s.nginx_t()
        assert rc == 0, (mode, err)
        assert "[warn]" in err and NO_GROUP in err, (mode, err)
        s.start()
        st, _, body, _ = raw_get(s.listen_port, "/a/x")
        assert st == 200 and body == b"ok", (mode, st, body)
        time.sleep(0.6)                   # room for a stray async tap
        stats = s.agents[0].fresh_stats()
        assert stats["notifies"] == 0, (mode, stats)
    s2 = stack(agents_rules=[ALLOW], sub="badrg", loc_blocks=(
        "location /a/ { xngin_response async; "
        "xngin_response_group nope; return 200; }\n"))
    rc, err = s2.nginx_t()
    assert rc != 0 and "unknown agent group \"nope\"" in err, err


def test_response_server_level_no_warning(stack):
    """xngin_response in server{} is completed by its locations: no
    no-effect warning for the server level itself"""
    s = stack(agents_rules=[ALLOW], srv_extra="xngin_response async;",
              loc_blocks="location /a/ { xngin_response_group waf; "
                         "return 200; }\n")
    rc, err = s.nginx_t()
    assert rc == 0 and NO_EFFECT not in err, err


@pytest.mark.skipif(not HAVE_EARLY_HINTS,
                    reason="no early hints in this server")
@pytest.mark.parametrize("step", ["", "xngin_enable on;"],
                         ids=["tap_only", "request_step"])
def test_tap_passes_early_hints(stack, raw_backend, step):
    """the tap holds nothing and its verdict changes nothing, so an
    upstream 103 reaches the client byte for byte as with
    xngin_response off (hold mode suppresses it)"""
    resp = (b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n"
            b"\r\n" + http_resp(200, {"Content-Type": "text/html"}, HTML))
    be = raw_backend({"/off/eh": resp, "/async/eh": resp})
    locs = "".join(
        f"location /{m}/ {{ xngin_group waf; {step} xngin_response {m}; "
        f"early_hints 1; proxy_pass http://{be.addr}; }}\n"
        for m in ("off", "async"))
    s = stack(agents_rules=[ALLOW], loc_blocks=locs).start()
    off = _wire_no_date(s.listen_port, "/off/eh")
    assert off.startswith(b"HTTP/1.1 103 Early Hints\r\n"), off[:300]
    assert b"Link: </s.css>; rel=preload" in off, off[:300]
    assert off.endswith(HTML), off[-100:]
    tap = _wire_no_date(s.listen_port, "/async/eh")
    assert tap == off, (off, tap)
    _, rs = _one(s, "/async/eh")
    assert len(rs) == 1 and rs[0]["len"] == len(HTML), rs


def test_hold_mode_needs_request_inspection(stack):
    """xngin_response on holds only where xngin_enable is on: written
    without it (a group named) it loads with a warning and does nothing
    in that location"""
    for sub, loc in (
            ("rgonly", "xngin_response on; xngin_response_group waf;"),
            ("rgenable", "xngin_enable on; xngin_response on; "
                         "xngin_response_group waf;"),
            ("noenable", "xngin_group waf; xngin_response on;"),
            ("enoff", "xngin_enable off; xngin_group waf; "
                      "xngin_response on;")):
        s = stack(agents_rules=[ALLOW], sub=sub, loc_blocks=(
            f"location /a/ {{ {loc} return 200; }}\n"))
        rc, err = s.nginx_t()
        assert rc == 0, (sub, err)
        assert ("[warn]" in err and "\"xngin_response on\" " + NO_EFFECT
                in err), (sub, err)
    # inherited hold mode may be switched off in a nested location
    s = stack(agents_rules=[ALLOW], sub="nested", loc_blocks=(
        "location /a/ { xngin_enable on; xngin_group waf; "
        "xngin_response on; xngin_response_group waf; "
        "location /a/health { xngin_enable off; return 204; } "
        "return 200; }\n"
        "location /b/ { xngin_response async; xngin_response_group waf; "
        "return 200; }\n"))
    rc, err = s.nginx_t()
    assert rc == 0 and NO_EFFECT not in err, err


def test_hold_mode_set_in_parent_location(stack):
    """`location / { xngin_response on; xngin_response_group g;
    location /api { xngin_enable on; xngin_group g; } }`: the parent
    has no request inspection, so it only warns; the nested location
    inherits hold mode and inspects (a response deny reaches the
    client), the parent's own responses pass untouched"""
    rules = dict(ALLOW, res_default={"action": "allow"}, res_rules=[{
        "match": {"uri_contains": "/n/api/deny"},
        "verdict": {"action": "deny", "status": 403}}])
    be = Backend({p: {"headers": {"Content-Type": "text/html"},
                      "body": HTML}
                  for p in ("/n/p", "/n/api/p", "/n/api/deny")})
    try:
        s = stack(agents_rules=[rules], loc_blocks=(
            "location /n/ { xngin_response on; xngin_response_group waf; "
            f"proxy_pass http://127.0.0.1:{be.port}; "
            "location /n/api/ { xngin_enable on; xngin_group waf; "
            "xngin_timeout 2s; "
            f"proxy_pass http://127.0.0.1:{be.port}; }} }}\n"
            "location = /status { xngin_status; }\n"))
        rc, err = s.nginx_t()
        assert rc == 0 and NO_EFFECT in err, err
        s.start()
        st, _, body, _ = raw_get(s.listen_port, "/n/p")
        assert st == 200 and body == HTML
        st, _, body, _ = raw_get(s.listen_port, "/n/api/p")
        assert st == 200 and body == HTML
        st, _, _, _ = raw_get(s.listen_port, "/n/api/deny")
        assert st == 403
        stats = wait_stats(s.agents[0], lambda x: x["res_notifies"] >= 2)
        uris = [r.get("uri") for r in stats["res_streams"]]
        assert uris == ["/n/api/p", "/n/api/deny"], uris
        assert not any(r["async"] for r in stats["res_streams"])
        assert stats["notifies"] == 4          # 2 request + 2 response
    finally:
        be.close()


def test_tap_response_group_without_xngin_group(stack):
    """xngin_response_group alone names the tap's group"""
    be = Backend({"/r/p": {"headers": {"Content-Type": "text/html"},
                           "body": HTML}})
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=(
            "location /r/ { xngin_response async; "
            "xngin_response_group waf; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n")).start()
        st, _, body, _ = raw_get(s.listen_port, "/r/p")
        assert st == 200 and body == HTML
        stats, rs = _one(s, "/r/p")
        assert len(rs) == 1 and rs[0]["last"] and rs[0]["len"] == len(HTML)
        assert stats["notifies"] == stats["res_notifies"] == 1
    finally:
        be.close()


def test_hold_mode_response_group_needs_xngin_group(stack):
    """hold mode needs xngin_group, as before: with only
    xngin_response_group it loads with a warning and neither holds nor
    inspects (no response deny, no NOTIFY; Range: test_resp_scope)"""
    rules = dict(ALLOW, res_default={"action": "allow"}, res_rules=[{
        "match": {"uri_contains": "/h/deny"},
        "verdict": {"action": "deny", "status": 403}}])
    be = Backend({p: {"headers": {"Content-Type": "text/html"},
                      "body": HTML} for p in ("/h/p", "/h/deny")})
    try:
        s = stack(agents_rules=[rules], loc_blocks=(
            "location /h/ { xngin_enable on; xngin_response on; "
            "xngin_response_group waf; xngin_timeout 2s; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"))
        rc, err = s.nginx_t()
        assert rc == 0, err
        assert ("[warn]" in err and "\"xngin_response on\" " + NO_EFFECT
                in err and "\"xngin_group\"" in err), err
        s.start()
        st, _, body, _ = raw_get(s.listen_port, "/h/p")
        assert st == 200 and body == HTML
        st, _, body, _ = raw_get(s.listen_port, "/h/deny")
        assert st == 200 and body == HTML
        time.sleep(0.6)                   # room for a stray NOTIFY
        assert s.agents[0].fresh_stats()["notifies"] == 0
    finally:
        be.close()


# ---- async changes nothing the client gets -------------------------

def _wire_no_date(port, path, method="GET", headers=None, timeout=10):
    """the whole response (read to EOF) without its Date header"""
    wire, eof, _ = raw_exchange(port, (
        f"{method} {path} HTTP/1.1\r\nHost: example.test\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
        + "Connection: close\r\n\r\n").encode(), timeout=timeout)
    assert eof, (path, wire[-200:])
    return b"\r\n".join(ln for ln in wire.split(b"\r\n")
                        if not ln.lower().startswith(b"date:"))


# shape: (location, method, path, request headers)
WIRE_CASES = {
    "static": ("s", "GET", "p.html", {}),
    "static_sendfile": ("sf", "GET", "p.html", {}),
    "static_head": ("s", "HEAD", "p.html", {}),
    "range_206": ("s", "GET", "p.html", {"Range": "bytes=0-9"}),
    "range_416": ("s", "GET", "p.html", {"Range": "bytes=900000-"}),
    "not_modified_304": ("s", "GET", "p.html", {"If-None-Match": "*"}),
    "precondition_412": ("s", "GET", "p.html", {"If-Match": '"nope"'}),
    "upstream_cl": ("u", "GET", "cl", {}),
    "upstream_gzip": ("u", "GET", "gz", {}),
    "upstream_chunked": ("u", "GET", "ch", {}),
    "upstream_close": ("u", "GET", "close", {}),
    "upstream_head": ("u", "HEAD", "cl", {}),
    "upstream_206": ("u", "GET", "cl", {"Range": "bytes=5-20"}),
    "temp_file": ("u", "GET", "big", {}),
}


@pytest.mark.parametrize("case", sorted(WIRE_CASES))
def test_tap_wire_same_as_off(stack, tmp_path, case):
    """the client gets the same bytes (status line, headers, body, EOF)
    from identical locations with xngin_response off and async"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(HTML * 20)
    ct = {"Content-Type": "text/html"}
    big = _b64(1024 * 1024)
    be = Backend({
        "/cl": {"headers": ct, "body": HTML * 20},
        "/gz": {"headers": dict(ct, **{"Content-Encoding": "gzip"}),
                "body": gzip.compress(HTML * 20)},
        # one upstream write: the client's chunk sizes follow how nginx
        # reads the upstream, which must not vary between the two runs
        "/ch": {"headers": ct, "body": HTML * 20, "mode": "chunked",
                "chunk": 1 << 20},
        "/close": {"headers": ct, "body": HTML * 20, "mode": "close"},
        "/big": {"headers": ct, "body": big, "chunk": 65536}})
    locs = "".join(
        f"location /{m}/s/ {{ alias {d}/; sendfile off; "
        f"types {{ text/html html; }} xngin_group waf; "
        f"xngin_response {m}; }}\n"
        f"location /{m}/sf/ {{ alias {d}/; sendfile on; "
        f"types {{ text/html html; }} xngin_group waf; "
        f"xngin_response {m}; }}\n"
        f"location /{m}/u/ {{ xngin_group waf; xngin_response {m}; "
        "proxy_buffer_size 4k; proxy_buffers 2 4k; "
        "proxy_busy_buffers_size 4k; "
        f"proxy_pass http://127.0.0.1:{be.port}/; }}\n"
        for m in ("off", "async"))
    loc, method, path, hdrs = WIRE_CASES[case]
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=locs
                  + "location = /status { xngin_status; }\n").start()
        off = _wire_no_date(s.listen_port, f"/off/{loc}/{path}", method,
                            hdrs)
        tap = _wire_no_date(s.listen_port, f"/async/{loc}/{path}", method,
                            hdrs)
        assert off.startswith(b"HTTP/1.1 "), off[:200]
        assert tap == off, (off[:600], tap[:600])
        g = group_stat(s)
        assert g["tap_dropped"] == 0, g
        # every shape with a body was tapped
        tapped = method == "GET" and case != "not_modified_304"
        assert g["tap_sent"] == int(tapped), g
    finally:
        be.close()


@pytest.mark.parametrize("target", [
    "xngin_response_group waf;",
    "xngin_enable on; xngin_group waf; xngin_internal off;"])
def test_tap_hop_same_response_as_off(stack, target):
    """after an internal redirect from an inspected location, the
    request verdict's response mutations land (or not) the same with
    xngin_response off and async in the target location"""
    rules = {"default": {"action": "allow"}, "rules": [{
        "match": {"uri_contains": "/x"},
        "verdict": {"action": "allow", "res_hdr_set": {"x-mark": "1"},
                    "res_body": "replaced"}}]}
    be = Backend({p: {"headers": {"Content-Type": "text/html"},
                      "body": HTML} for p in ("/off/x", "/async/x")})
    try:
        locs = "".join(
            f"location /{m}/ {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 2s; try_files /nonexistent @{m}; }}\n"
            f"location @{m} {{ xngin_response {m}; {target} "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            for m in ("off", "async"))
        s = stack(agents_rules=[rules], loc_blocks=locs).start()
        off = _wire_no_date(s.listen_port, "/off/x")
        tap = _wire_no_date(s.listen_port, "/async/x")
        assert off.startswith(b"HTTP/1.1 200"), off[:200]
        assert tap == off, (off, tap)
        _, rs = _one(s, "/async/x")
        assert len(rs) == 1 and rs[0]["len"] == len(HTML), rs
    finally:
        be.close()


def test_tap_backlog_leaves_request_inspection_room(stack):
    """taps queue at most half the group's send queue, so a tap backlog
    behind a slow agent never makes request inspection fail at pick
    (err=down, 503): the request waits for the agent as without taps"""
    src = _big_html()[:60000]
    rules = dict(ALLOW, rcvbuf=1024, res_rules=[{
        "match": {"uri_contains": "/t/stall"},
        "behavior": {"stall_ms": 2500}}])
    ct = {"Content-Type": "text/html"}
    be = Backend({"/t/stall": {"headers": ct, "body": HTML},
                  "/t/big": {"headers": ct, "body": src}})
    try:
        s = stack(agents_rules=[rules], timeout="8s",
                  group_extra="send_queue 512k;", loc_blocks=_loc(
                      be.port, "xngin_response async; "
                      "xngin_res_body_max 64k;")).start()
        assert raw_get(s.listen_port, "/t/stall")[0] == 200
        _one(s, "/t/stall")            # the agent stops reading now
        for _ in range(40):            # ~2.4 MB of taps
            st, _, body, _ = raw_get(s.listen_port, "/t/big")
            assert st == 200 and body == src
        g = group_stat(s)
        assert g["tap_dropped"] > 0, g
        st, _, _ = s.request("/")
        assert st == 200, s.access_log()[-400:]
        assert "err=down" not in s.access_log()
    finally:
        be.close()


def test_tap_notify_counts_against_send_queue(stack):
    """the NOTIFY takes the tap share of the send queue like the BODY
    frames: with send_queue 4k its pkt (a 4 KiB class) never fits under
    half the mark of a group that also inspects requests, so the tap is
    dropped; the client and request inspection see xngin_response off"""
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}},
                 extra="xngin_enable on;", group_extra="send_queue 4k;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/p")
        assert st == 200 and body == HTML
        assert s.request("/")[0] == 200
        stats = wait_stats(s.agents[0], lambda x: x["notifies"] >= 2)
        assert stats["res_notifies"] == 0, stats
        g = group_stat(s)
        assert g["tap_sent"] == 0 and g["tap_dropped"] == 1, g
    finally:
        be.close()


def test_tap_near_cap_notify_charged_its_length(stack):
    """a NOTIFY within the 16 KiB frame cap but past the 16 KiB pkt
    class (its payload and the pkt headroom) waits in an exact pkt of
    its length, not in the larger one its bound reserved: half of
    send_queue 33200 (the group also inspects requests at /) holds it,
    so the tap is sent.  The request headers it carries fit nginx's
    default buffers"""
    be, s = _tap(stack, {"/t/n": {"headers": {"Content-Type": "text/html"},
                                  "body": b""}},
                 group_extra="send_queue 33200;")
    a = s.agents[0]

    def tap(n, b):
        st, _, _, _ = raw_get(s.listen_port, "/t/n", headers={
            "X-A": "a" * 8000, "X-B": "b" * b})
        assert st == 200
        g = stacklib.poll(lambda: group_stat(s),
                          lambda g: g["tap_sent"] + g["tap_dropped"] >= n,
                          2.0)
        assert g["tap_sent"] == n and g["tap_dropped"] == 0, g
        # tap_sent counts a queued NOTIFY: wait until the stub has it
        st = stacklib.poll(a.stats,
                           lambda st: st.get("res_notifies", 0) >= n, 2.0)
        assert st["res_notifies"] == n, st
        return st["last_notify_len"]

    try:
        want = 16365      # 32 + payload > 16384; header + payload <= it
        n = tap(1, 200)
        assert 16384 - 32 < tap(2, 200 + want - n) == want
    finally:
        be.close()


def test_tap_open_taps_stop_at_half_the_send_queue(stack):
    """taps already open when the agent stalls end LAST|TRUNCATED where
    a frame would take the send queue to half its mark: many concurrent
    taps behind a stalled agent never make request inspection on the
    same group fail at pick (err=down, 503); the request waits for the
    agent as without taps"""
    src = _b64(256 * 1024)
    rules = dict(ALLOW, rcvbuf=1024, res_rules=[{
        "match": {"uri_contains": "/t/stall"},
        "behavior": {"stall_ms": 4000}}])
    ct = {"Content-Type": "text/html"}
    # the body delay opens every tap before any of them copies
    be = Backend({"/t/stall": {"headers": ct, "body": HTML},
                  "/t/big": {"headers": ct, "body": src, "delay": 1.0,
                             "chunk": 65536}})
    try:
        s = stack(agents_rules=[rules], timeout="15s",
                  group_extra="send_queue 512k;", loc_blocks=_loc(
                      be.port, "xngin_response async; "
                      "xngin_res_body_max 256k;")).start()
        assert raw_get(s.listen_port, "/t/stall")[0] == 200
        _one(s, "/t/stall")            # the agent stops reading now
        n = 16
        res = []
        th = [threading.Thread(target=lambda: res.append(
            raw_get(s.listen_port, "/t/big", timeout=10)))
            for _ in range(n)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        assert [(r[0], r[2] == src) for r in res] == [(200, True)] * n
        g = group_stat(s)
        assert raw_get(s.listen_port, "/x", timeout=20)[0] == 200, (
            s.access_log()[-600:])
        assert "err=down" not in s.access_log()
        assert g["tap_sent"] == n + 1 and g["tap_dropped"] == 0, g
        assert g["tap_trunc"] > 0, g
        # every cut is at the send queue (the body fits the cap)
        assert g["tap_trunc_queue"] == g["tap_trunc"], g
        q = g["agents"][0]["conns"][0]["out_bytes"]
        assert q < 512 * 1024 // 2, q
        _, rs = _one(s, "/t/big", timeout=30, n=n)
        assert len(rs) == n and not any(r["aborted"] for r in rs), rs
        assert sum(r["trunc"] for r in rs) == g["tap_trunc"], rs
        for r in rs:
            assert r["sha"] == hashlib.sha256(src[:r["len"]]).hexdigest()
            assert r["last"] and (r["trunc"] or r["len"] == len(src)), r
        assert s.agents[0].fresh_stats()["conns"] == 1
    finally:
        be.close()


# ---- async tap ------------------------------------------------------

def _tap(stack, routes, extra="", agents_rules=None, path="/t/",
         main_extra="", **kw):
    be = Backend(routes)
    try:
        s = stack(agents_rules=agents_rules or [ALLOW],
                  main_extra=main_extra, **kw,
                  loc_blocks=_loc(be.port, "xngin_response async; " + extra,
                                  path)).start()
    except BaseException:
        be.close()
        raise
    return be, s


def _one(s, uri, timeout=5.0, n=1):
    """stats once n tapped streams for uri have finished (LAST or ABORT):
    the client's response completes before the agent drains its copy.
    Callers also bound absence checks by it (a tap of an earlier request
    came in first), which holds on one agent conn only"""
    assert s.keepalive == 1, "one agent conn needed, see the docstring"
    st = wait_stats(s.agents[0], lambda x: sum(
        uri in (r.get("uri") or "") and (r["last"] or r["aborted"])
        for r in x["res_streams"]) >= n, timeout)
    rs = [r for r in st.get("res_streams", []) if uri in (r.get("uri") or "")]
    return st, rs


def _wait_lines(s, name, n):
    """lines of log file *name* once it has *n*"""
    return s.wait_log(lambda log: len(log.splitlines()) >= n,
                      name=name).splitlines()


def _slow_client(port, path):
    """a client that sends the request and then reads nothing"""
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.connect(("127.0.0.1", port))
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n"
              "Connection: close\r\n\r\n".encode())
    return c


def _drain(c):
    buf = b""
    c.settimeout(30)
    while True:
        d = c.recv(1 << 20)
        if not d:
            break
        buf += d
    c.close()
    return buf.split(b"\r\n\r\n", 1)[1]


def test_tap_response_only_config(stack):
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}})
    try:
        st, _, body = s.request("/t/p")
        assert st == 200 and body == HTML
        stats, rs = _one(s, "/t/p")
        assert len(rs) == 1
        r = rs[0]
        assert r["async"] and r["last"] and not r["trunc"]
        assert r["len"] == len(HTML)
        assert r["sha"] == hashlib.sha256(HTML).hexdigest()
        assert "decompressed" not in r["keys"]
        # no request step configured -> no request NOTIFY
        assert stats["notifies"] == stats["res_notifies"] == 1
    finally:
        be.close()


def test_tap_never_waits_for_agent(stack):
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/slow"},
                                    "behavior": {"delay_ms": 2000}}])
    be, s = _tap(stack, {"/t/slow": {"headers": {
        "Content-Type": "text/html"}, "body": HTML * 100}},
        agents_rules=[rules])
    try:
        st, _, body, el = raw_get(s.listen_port, "/t/slow")
        assert st == 200 and body == HTML * 100
        assert el < 1.5, el             # the agent answers after 2 s
        _, rs = _one(s, "/t/slow")
        assert rs and rs[0]["last"] and rs[0]["len"] == len(HTML) * 100
        time.sleep(2.2)
        assert s.agents[0].fresh_stats()["aborts"] == 0
        assert "alert" not in s.error_log()
    finally:
        be.close()


BIG = bytes((i * 7 + 13) % 251 for i in range(200 * 1024))


def _big_html():
    return b"<html>" + BIG.replace(b"<", b"x") + b"</html>"


def _check_prefix(s, uri, src, cap=64 * 1024):
    _, rs = _one(s, uri)
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["len"] == min(cap, len(src))
    assert r["last"]
    assert r["trunc"] == (len(src) > cap)
    assert r["sha"] == hashlib.sha256(src[:cap]).hexdigest()
    assert not r["aborted"] and s.agents[0].fresh_stats()["aborts"] == 0
    return r


def test_tap_prefix_truncated_cl_chunked_close(stack):
    src = _big_html()
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {
        "/t/cl": {"headers": ct, "body": src},
        "/t/ch": {"headers": ct, "body": src, "mode": "chunked",
                  "chunk": 3000},
        "/t/cz": {"headers": ct, "body": src, "mode": "close"},
    }, extra="xngin_res_body_max 64k;")
    try:
        for u in ("/t/cl", "/t/ch", "/t/cz"):
            st, _, body, _ = raw_get(s.listen_port, u)
            assert st == 200 and body == src, u
            _check_prefix(s, u, src)
        g = group_stat(s)
        assert g["tap_sent"] == 3 and g["tap_trunc"] == 3, g
    finally:
        be.close()


@pytest.mark.parametrize("mode", ["sendfile_off", "sendfile_off_timeout",
                                  "sendfile_on", "no_temp_file",
                                  "no_temp_file_timeout"])
def test_tap_body_over_proxy_buffers_temp_file(stack, mode):
    """upstream faster than the client: the proxied body spills to a
    temp file.  The tap copies it as it arrives from the upstream, before
    nginx writes it to the file, so the agent has all of it whatever the
    client does and wherever nginx sends it from (sendfile off: read
    back into memory; sendfile on: file bufs); the tap never reads the
    file.  It ends LAST at the upstream body's end, while the client
    may still be reading.
    proxy_max_temp_file_size 0: nothing spills, nginx reads the upstream
    at the client's pace and the tap copies it all, unless the client
    holds it past xngin_tap_timeout, which ends it LAST|TRUNCATED.  The
    client gets the same bytes in each case"""
    src = _big_html() * 40          # ~8 MiB: beyond loopback buffering
    no_temp = mode.startswith("no_temp_file")
    temp = "0" if no_temp else "10m"
    tmo = " xngin_tap_timeout 300ms;" if mode.endswith("_timeout") else ""
    sendfile = "off" if mode.startswith("sendfile_off") else "on"
    be, s = _tap(stack, {"/t/tf": {"headers": {"Content-Type": "text/html"},
                                   "body": src}},
                 extra="proxy_buffers 4 4k; proxy_buffer_size 4k; "
                       f"proxy_max_temp_file_size {temp}; "
                       f"proxy_temp_file_write_size 8k; sendfile {sendfile};"
                       " xngin_res_body_max 16m;" + tmo)
    try:
        c = _slow_client(s.listen_port, "/t/tf")
        time.sleep(1.0)            # let nginx spill to the temp file
        assert _drain(c) == src
        # the proxied body went through a temp file (warn level)
        spilled = "buffered to a temporary file" in s.error_log()
        assert spilled == (not no_temp)
        if mode != "no_temp_file_timeout":
            _check_prefix(s, "/t/tf", src, cap=16 << 20)
            assert group_stat(s)["tap_trunc"] == 0
            return
        _, rs = _one(s, "/t/tf")
        assert len(rs) == 1, rs
        r = rs[0]
        assert r["last"] and r["trunc"] and not r["aborted"], r
        assert r["len"] < len(src), r["len"]
        assert r["sha"] == hashlib.sha256(src[:r["len"]]).hexdigest()
        assert group_stat(s)["tap_trunc"] == 1
    finally:
        be.close()


@pytest.mark.parametrize("sendfile", ["off", "on"])
def test_tap_static_file_sendfile(stack, tmp_path, sendfile):
    """sendfile off: nginx reads the file into memory, the tap copies the
    prefix; sendfile on: the body stays in the file and the tap sends
    headers and an empty LAST|TRUNCATED, reading nothing"""
    d = tmp_path / "www"
    d.mkdir()
    src = _big_html()
    (d / "p.html").write_bytes(src)
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        f"location /s/ {{ alias {d}/; sendfile {sendfile}; "
        "types { text/html html; } "
        "xngin_group waf; xngin_response async; }\n"
        "location = /status { xngin_status; }\n")).start()
    for _ in range(8):          # ETag/Last-Modified: RP-1 regression too
        st, _, body, _ = raw_get(s.listen_port, "/s/p.html")
        assert st == 200 and body == src
    _, rs = _one(s, "/s/p.html", n=8)
    assert len(rs) == 8
    n = 64 * 1024 if sendfile == "off" else 0
    for r in rs:
        assert r["len"] == n and r["trunc"] and r["last"], r
        assert not r["aborted"]
        assert r["sha"] == hashlib.sha256(src[:n]).hexdigest()
        assert r["headers"].get("etag")
    g = group_stat(s)
    assert g["tap_sent"] == 8 and g["tap_trunc"] == 8, g
    assert "signal" not in s.error_log()


def test_tap_compressed_upstream_raw(stack):
    gz = gzip.compress(HTML * 50)
    be, s = _tap(stack, {"/t/gz": {"headers": {
        "Content-Type": "text/html", "Content-Encoding": "gzip"},
        "body": gz}})
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/gz")
        assert st == 200 and body == gz
        _, rs = _one(s, "/t/gz")
        r = rs[0]
        assert r["sha"] == hashlib.sha256(gz).hexdigest()
        assert r["headers"].get("content-encoding") == ["gzip"]
        assert "decompressed" not in r["keys"]
    finally:
        be.close()


def test_tap_mime_filter(stack):
    routes = {
        "/t/png": {"headers": {"Content-Type": "image/png"}, "body": BIG},
        "/t/bin": {"headers": {"Content-Type": "application/octet-stream"},
                   "body": BIG},
        "/t/noct": {"body": HTML},
        "/t/html": {"headers": {"Content-Type": "text/html; charset=utf-8"},
                    "body": HTML},
        "/t/json": {"headers": {"Content-Type": "application/json"},
                    "body": b"{}"},
    }
    be, s = _tap(stack, routes, "xngin_response_types text/html "
                 "text/plain application/json;")
    try:
        for u in routes:
            assert raw_get(s.listen_port, u)[0] == 200
        # one agent conn: a tap of an earlier response would have come
        # in before the last one's stream
        st, (js,) = _one(s, "/t/json")
        assert js["last"] and not js["aborted"], js
        uris = [r["uri"] for r in st["res_streams"]]
        assert sorted(uris) == ["/t/html", "/t/json"], uris
    finally:
        be.close()


def test_tap_types_default_all(stack):
    """without xngin_response_types the tap takes every type, a
    response without Content-Type too (same default as hold mode)"""
    routes = {"/t/png": {"headers": {"Content-Type": "image/png"},
                         "body": BIG[:1000]},
              "/t/noct": {"body": b"no type"}}
    be, s = _tap(stack, routes)
    try:
        for u in routes:
            assert raw_get(s.listen_port, u)[0] == 200
        _one(s, "/t/", n=2)
        uris = sorted(r["uri"] for r in res_streams(s.agents[0]))
        assert uris == ["/t/noct", "/t/png"]
    finally:
        be.close()


def test_tap_types_star_and_list(stack):
    routes = {"/t/png": {"headers": {"Content-Type": "image/png"},
                         "body": BIG[:1000]},
              "/t/js": {"headers": {"Content-Type": "text/javascript"},
                        "body": b"x=1"},
              "/t/noct": {"body": b"no type"}}
    be = Backend(routes)
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=(
            _loc(be.port, "xngin_response async; xngin_response_types *;",
                 "/t/")
            + _loc(be.port, "xngin_response async; "
                   "xngin_response_types text/javascript;", "/u/",
                   status=False)
            .replace(f"http://127.0.0.1:{be.port}",
                     f"http://127.0.0.1:{be.port}/t/"))).start()
        for u in ("/t/png", "/t/js", "/t/noct", "/u/png", "/u/js",
                  "/u/noct"):
            assert raw_get(s.listen_port, u)[0] == 200
        _one(s, "/u/js")
        time.sleep(0.7)
        uris = sorted(r["uri"]
                      for r in s.agents[0].fresh_stats()["res_streams"])
        # `*` taps a response without Content-Type; a list never does
        assert uris == ["/t/js", "/t/noct", "/t/png", "/u/js"]
    finally:
        be.close()


def test_hold_mode_types_filter(stack):
    routes = {"/t/png": {"headers": {"Content-Type": "image/png"},
                         "body": BIG[:1000]},
              "/t/html": {"headers": {"Content-Type": "text/html"},
                          "body": HTML}}
    be = Backend(routes)
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=_loc(
            be.port, "xngin_enable on; xngin_response on; "
            "xngin_response_types text/html;")).start()
        for u in routes:
            assert s.request(u)[0] == 200
        # hold mode: /t/html's stream was in before its response; one
        # agent conn: a /t/png stream would have come in before it
        uris = sorted(r["uri"]
                      for r in s.agents[0].fresh_stats()["res_streams"])
        assert uris == ["/t/html"]
    finally:
        be.close()


def test_hold_mode_types_http_level(stack):
    """xngin_response_types in http{} reaches hold-mode locations; a
    parameterized entry is inherited as its media type"""
    routes = {"/t/png": {"headers": {"Content-Type": "image/png"},
                         "body": BIG[:1000]},
              "/t/html": {"headers": {"Content-Type": "text/html"},
                          "body": HTML},
              "/t/htmlp": {"headers": {
                  "Content-Type": "Text/HTML; charset=utf-8"},
                  "body": HTML}}
    be = Backend(routes)
    try:
        s = stack(agents_rules=[ALLOW],
                  main_extra='xngin_response_types "text/html; a=b";',
                  loc_blocks=_loc(be.port, "xngin_enable on; "
                                  "xngin_response on;")).start()
        for u in routes:
            assert s.request(u)[0] == 200
        uris = sorted(r["uri"]
                      for r in s.agents[0].fresh_stats()["res_streams"])
        assert uris == ["/t/html", "/t/htmlp"]
    finally:
        be.close()


# ---- xngin_response_types matches the media type -------------------

TYPE_LIST = "text/html application/json"

# (Content-Type the upstream sends verbatim, covered by TYPE_LIST).
# nginx's own type test hashes the value up to `; charset=` only (a
# local or third-party type: the whole value), so every listed one but
# `TEXT/HTML; Charset=UTF-8` (a guard for the charset cut) missed the
# list before the match moved to the media type.  Not covered: an
# unlisted type with a parameter, near misses, a media type longer than
# any list entry can be, an empty media type, no Content-Type at all
TYPED = [
    ("image/png; q=1", False),
    ("application/vnd." + "x" * 150 + "; v=1", False),
    ("text/htm; a=b", False),
    ("text/htmlx; a=b", False),
    (";x=y", False),
    (None, False),
    ("application/json; profile=x", True),
    ("Application/JSON; Profile=X", True),
    ("text/html; foo=bar; charset=utf-8", True),
    ("text/html ;charset=utf-8", True),
    ("text/html\t;foo=bar", True),
    ("application/json;odata.metadata=minimal", True),
    ("TEXT/HTML; Charset=UTF-8", True),
]


def _mode_extra(mode, rest):
    return ("xngin_enable on; " if mode == "on" else "") + (
        f"xngin_response {mode}; {rest}")


def _inspected(s, want):
    """the response streams once `want` (URIs) all ended: exactly one
    complete stream per URI.  Callers request uninspected URIs first and
    rely on one agent conn to have seen any stream of theirs by then"""
    assert s.keepalive == 1, "one agent conn needed, see the docstring"
    st = wait_stats(s.agents[0], lambda x: len(
        [r for r in x["res_streams"] if r["last"]]) >= len(want))
    rs = st["res_streams"]
    assert sorted(r["uri"] for r in rs) == sorted(want), rs
    for r in rs:
        assert r["last"] and not r["aborted"], r
    return {r["uri"]: r for r in rs}


@pytest.mark.parametrize("mode", ["async", "on"])
@pytest.mark.parametrize("types", [TYPE_LIST, "*"], ids=["list", "star"])
def test_types_match_media_type(stack, mode, types):
    """a listed type is inspected whatever its parameters, case and
    whitespace before `;`; the response NOTIFY keeps the full value.
    Unlisted, near-miss, empty and missing types stay uninspected under
    a list; `*` inspects everything"""
    routes = {f"/t/{i}": ({"headers": {"Content-Type": ct}} if ct else {})
              | {"body": HTML} for i, (ct, _) in enumerate(TYPED)}
    be = Backend(routes)
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=_loc(be.port, _mode_extra(
            mode, f"xngin_response_types {types};"))).start()
        # uninspected ones first: one agent conn, so their streams would
        # have come in before the last listed one's
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, u)
            assert st == 200 and body == HTML, (u, st)
        want = {f"/t/{i}": ct for i, (ct, listed) in enumerate(TYPED)
                if listed or types == "*"}
        got = _inspected(s, want)
        for u, ct in want.items():
            assert got[u]["content_type"] == ct, (u, got[u])
    finally:
        be.close()


@pytest.mark.parametrize("mode", ["async", "on"])
def test_types_match_local_response(stack, mode):
    """a local response keeps its whole `default_type` as the type
    nginx tests (no charset cut): a parameterized one is still
    matched on its media type"""
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        "location /l/ { xngin_group waf; "
        + _mode_extra(mode, "xngin_response_types application/json; ")
        + 'default_type "application/json; profile=x"; '
        'return 200 "{}"; }\n')).start()
    st, _, body, _ = raw_get(s.listen_port, "/l/a")
    assert st == 200 and body == b"{}", (st, body)
    got = _inspected(s, ["/l/a"])
    assert got["/l/a"]["content_type"] == "application/json; profile=x"


@pytest.mark.parametrize("mode", ["async", "on"])
def test_types_param_entry_normalized(stack, mode):
    """a list entry with a parameter or trailing whitespace loads with
    a warning (startup error log and `nginx -t`) and lists its media
    type: it matches that type with any parameters or none, also a
    local `default_type "image/png "`.  Entries equal after the cut are
    duplicates nginx skips with its own warning; `"*;x"` is `*`.  An
    entry with an inner space is its own media type: no warning"""
    routes = {"/t/semi": {"headers": {"Content-Type": "text/html;foo=bar"},
                          "body": HTML},
              "/t/bare": {"headers": {"Content-Type": "text/html"},
                          "body": HTML},
              "/t/other": {"headers": {"Content-Type": "TEXT/HTML; b=c"},
                           "body": HTML},
              "/t/sp": {"headers": {"Content-Type": "text/plain; a=b"},
                        "body": HTML},
              "/t/json": {"headers": {"Content-Type": "application/json"},
                          "body": HTML},
              "/t/jsonp": {"headers": {
                  "Content-Type": "application/json; profile=y"},
                  "body": HTML},
              "/t/css": {"headers": {"Content-Type": "text/css"},
                         "body": HTML},
              "/t/isp": {"headers": {"Content-Type": "text/ x"},
                         "body": HTML},
              "/t/xml": {"headers": {"Content-Type": "application/xml"},
                         "body": HTML}}
    be = Backend(routes)
    loc = ("location = /l/{} {{ xngin_group waf; {} "
           'default_type "{}"; return 200 "png"; }}\n')
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=_loc(be.port, _mode_extra(
            mode, 'xngin_response_types "text/html;foo=bar" '
                  '"text/plain; a=b" "image/png " application/json '
                  '"application/json; profile=x" "TEXT/CSS ;q=1" '
                  'text/css "text/ x";'))
                  + loc.format("q", _mode_extra(
                      mode, 'xngin_response_types "image/png ";'),
                      "image/png ")
                  + loc.format("b", _mode_extra(
                      mode, "xngin_response_types image/png;"),
                      "image/png; a=b")
                  + loc.format("s", _mode_extra(
                      mode, 'xngin_response_types "*;x";'), "image/gif")
                  ).start()
        rc, err = s.nginx_t()
        assert rc == 0, err
        for log in (s.error_log(), err):
            for e, mt in (("text/html;foo=bar", "text/html"),
                          ("text/plain; a=b", "text/plain"),
                          ("image/png ", "image/png"),
                          ("application/json; profile=x",
                           "application/json"),
                          ("TEXT/CSS ;q=1", "TEXT/CSS"),
                          ("*;x", "*")):
                msg = (f'xngin: "xngin_response_types" entry is read '
                       f'as "{mt}", parameters and trailing whitespace '
                       f'ignored: "{e}"')
                assert [ln for ln in log.splitlines()
                        if msg in ln and "[warn]" in ln], (e, log)
            for d in ("application/json", "text/css"):
                assert f'duplicate MIME type "{d}"' in log, (d, log)
            for e in ("application/json", "text/css", "text/ x",
                      "image/png"):
                assert f'ignored: "{e}"' not in log, (e, log)
        # the uninspected one first: one agent conn, see _inspected
        uris = ["/t/xml"] + [u for u in routes if u != "/t/xml"]
        for u in uris + ["/l/q", "/l/b", "/l/s"]:
            st, _, body, _ = raw_get(s.listen_port, u)
            want = b"png" if u.startswith("/l/") else HTML
            assert st == 200 and body == want, (u, st)
        got = _inspected(s, uris[1:] + ["/l/q", "/l/b", "/l/s"])
        for u in uris[1:]:
            assert got[u]["content_type"] == routes[u]["headers"][
                "Content-Type"], (u, got[u])
        assert got["/l/q"]["content_type"] == "image/png ", got
        assert got["/l/b"]["content_type"] == "image/png; a=b", got
    finally:
        be.close()


@pytest.mark.parametrize("entry", [";x=y", " ", ""],
                         ids=["param", "space", "empty"])
def test_types_entry_without_media_type_fails(stack, entry):
    """an entry with no media type before its parameters lists nothing:
    the config fails instead of loading a list that never matches it"""
    s = stack(agents_rules=[ALLOW], loc_blocks=_loc(1, _mode_extra(
        "async", f'xngin_response_types text/html "{entry}";')))
    rc, err = s.nginx_t()
    assert rc != 0, err
    assert ('xngin: "xngin_response_types" entry has no media type: '
            f'"{entry}"') in err, err


@pytest.mark.parametrize("types,ok,msg", [
    ('"text/html\0x"', False,
     'has a NUL byte in its media type: "text/html..."'),
    ('"text/html\0x" "text/html; profile=x"', False,
     'has a NUL byte in its media type: "text/html..."'),
    ('"text/html; a=\0"', True,
     'is read as "text/html", parameters and trailing whitespace '
     'ignored: "text/html; a=..."'),
], ids=["bare", "dup", "param"])
def test_types_entry_nul(stack, types, ok, msg):
    """a NUL byte in an entry's media type fails the config (nginx's
    duplicate check stops at a NUL, so `text/html<NUL>x` would hide a
    later `text/html`); one in a parameter is cut off with it.  The log
    excerpt stops before the NUL"""
    s = stack(agents_rules=[ALLOW], loc_blocks=_loc(1, _mode_extra(
        "async", f"xngin_response_types {types};")))
    with open(s.conf, "rb") as f:
        assert b"\0" in f.read()
    rc, err = s.nginx_t()
    assert (rc == 0) == ok, err
    assert f'xngin: "xngin_response_types" entry {msg}' in err, err
    assert "\0" not in err, err


def test_types_entry_log_bounded(stack):
    """the log names the media type first and quotes at most 64 bytes
    of the entry, so a long parameter cannot push the media type out of
    the message"""
    pv = "x" * 2500
    s = stack(agents_rules=[ALLOW], loc_blocks=_loc(1, _mode_extra(
        "async", f'xngin_response_types "text/html; p={pv}";')))
    rc, err = s.nginx_t()
    assert rc == 0, err
    ex = ("text/html; p=" + pv)[:64]
    assert ('xngin: "xngin_response_types" entry is read as "text/html", '
            f'parameters and trailing whitespace ignored: "{ex}..."'
            ) in err, err
    s = stack(agents_rules=[ALLOW], loc_blocks=_loc(1, _mode_extra(
        "async", f'xngin_response_types "; p={pv}";')))
    rc, err = s.nginx_t()
    assert rc != 0, err
    ex = ("; p=" + pv)[:64]
    assert ('xngin: "xngin_response_types" entry has no media type: '
            f'"{ex}..."') in err, err


@pytest.mark.parametrize("mode", ["async", "on"])
def test_types_match_keeps_gzip_type_cache(stack, mode):
    """the media-type match leaves nginx's Content-Type cache alone:
    gzip still decides on the value up to `; charset=` (the whole
    value without one).  `application/json;profile=x` is gzipped only
    through a full-length cache entry, `application/json; profile=x`
    is not gzipped (stock), `text/html; charset=utf-8` is; all three
    are inspected before gzip"""
    body = b'{"k": "' + b"v" * 4000 + b'"}'
    page = HTML * 20
    routes = {"/t/json": {"headers": {
                  "Content-Type": "application/json; profile=x"},
                  "body": body},
              "/t/jsonp": {"headers": {
                  "Content-Type": "application/json;profile=x"},
                  "body": body},
              "/t/html": {"headers": {
                  "Content-Type": "text/html; charset=utf-8"},
                  "body": page}}
    be = Backend(routes)
    # text/html is in every gzip_types list; naming it again warns
    extra = _mode_extra(mode, "xngin_response_types text/html "
                        "application/json; gzip on; gzip_min_length 1; "
                        'gzip_types "application/json;profile=x";')
    try:
        s = stack(agents_rules=[ALLOW],
                  loc_blocks=_loc(be.port, extra)).start()
        ae = {"Accept-Encoding": "gzip"}
        st, h, b, _ = raw_get(s.listen_port, "/t/json", headers=ae)
        assert st == 200 and "content-encoding" not in h, h
        assert b == body
        st, h, b, _ = raw_get(s.listen_port, "/t/jsonp", headers=ae)
        assert st == 200 and h.get("content-encoding") == "gzip", h
        assert gzip.decompress(b) == body
        st, h, b, _ = raw_get(s.listen_port, "/t/html", headers=ae)
        assert st == 200 and h.get("content-encoding") == "gzip", h
        assert gzip.decompress(b) == page
        got = _inspected(s, routes)
        # the agent sees the body before gzip
        for u, rt in routes.items():
            assert got[u]["sha"] == hashlib.sha256(
                rt["body"]).hexdigest(), u
    finally:
        be.close()


def test_tap_header_include_keeps_classification_headers(stack):
    """xngin_header_include filters response headers too, but never
    content-type / content-encoding / content-length: the agent needs
    them to classify and decode the tapped body"""
    gz = gzip.compress(HTML * 50)
    be, s = _tap(stack, {"/t/gz": {"headers": {
        "Content-Type": "text/html", "Content-Encoding": "gzip",
        "X-Other": "1"}, "body": gz}},
        extra="xngin_header_include content-type; "
        "xngin_header_include host;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/gz")
        assert st == 200 and body == gz
        _, rs = _one(s, "/t/gz")
        h = rs[0]["headers"]
        assert h.get("content-encoding") == ["gzip"], h
        assert rs[0]["content_type"] == "text/html", rs[0]
        assert rs[0]["content_length"] == len(gz), rs[0]
        assert "x-other" not in h, h
    finally:
        be.close()


def test_tap_skips_head_204_304(stack):
    """no body, no tap; an upstream 206 is tapped as the window the
    client gets (status 206, the window's own length)"""
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {
        "/t/p": {"headers": ct, "body": HTML},
        "/t/nc": {"status": 204, "headers": ct},
        "/t/nm": {"status": 304, "headers": ct},
        "/t/pr": {"status": 206, "headers": dict(
            ct, **{"Content-Range": "bytes 0-9/100"}), "body": HTML[:10]},
    })
    try:
        assert raw_get(s.listen_port, "/t/p", method="HEAD")[0] == 200
        assert raw_get(s.listen_port, "/t/nc")[0] == 204
        assert raw_get(s.listen_port, "/t/nm")[0] == 304
        assert raw_get(s.listen_port, "/t/pr")[0] == 206
        assert raw_get(s.listen_port, "/t/p")[0] == 200
        # one agent conn: a tap of the HEAD, 204 or 304 would have come
        # in before the final GET's stream ends
        st = wait_stats(s.agents[0], lambda x: any(
            r["uri"] == "/t/p" and r["last"] for r in x["res_streams"]))
        rs = st["res_streams"]
        assert [(r["uri"]) for r in rs] == ["/t/pr", "/t/p"], rs
        pr, p = rs
        assert pr["status"] == 206 and pr["last"], pr
        assert pr["len"] == pr["body_len"] == pr["content_length"] == 10
        assert p["last"] and not p["aborted"], p
        assert p["len"] == len(HTML)
    finally:
        be.close()


def test_tap_range_forwarded_upstream(stack):
    """async leaves the upstream request alone: the client's Range
    reaches the upstream server, its 206 reaches the client and the tap
    carries that window"""
    src = HTML * 50
    be, s = _tap(stack, {"/t/p": {"status": 206, "headers": {
        "Content-Type": "text/html",
        "Content-Range": f"bytes 0-9/{len(src)}"}, "body": src[:10]}})
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/p",
                                 headers={"Range": "bytes=0-9"})
        assert st == 206 and body == src[:10], (st, body)
        assert be.req_headers[-1].get("range") == "bytes=0-9", \
            be.req_headers[-1]
        _, rs = _one(s, "/t/p")
        assert len(rs) == 1 and rs[0]["status"] == 206, rs
        assert rs[0]["len"] == rs[0]["content_length"] == 10, rs
        assert rs[0]["sha"] == hashlib.sha256(body).hexdigest()
    finally:
        be.close()


def test_tap_client_abort_sends_abort(stack):
    src = _big_html() * 10
    be, s = _tap(stack, {"/t/ab": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "chunk": 8192,
                                   "pace": 0.02}},
                 extra="xngin_res_body_max 4m;")
    try:
        c = socket.create_connection(("127.0.0.1", s.listen_port))
        c.sendall(b"GET /t/ab HTTP/1.1\r\nHost: x\r\n\r\n")
        c.recv(1000)
        time.sleep(0.3)
        c.close()
        _, rs = _one(s, "/t/ab", timeout=8)
        assert rs and rs[0]["aborted"] and not rs[0]["last"]
    finally:
        be.close()


def test_tap_upstream_premature_close_sends_abort(stack):
    src = _big_html()
    be, s = _tap(stack, {"/t/pc": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "cut": 30000}},
                 extra="xngin_res_body_max 4m;")
    try:
        raw_get(s.listen_port, "/t/pc")
        _, rs = _one(s, "/t/pc")
        assert rs and rs[0]["aborted"] and not rs[0]["last"]
        assert "alert" not in s.error_log()
    finally:
        be.close()


def test_tap_agent_down_responses_intact(stack):
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}},
                 extra="")
    try:
        assert raw_get(s.listen_port, "/t/p")[2] == HTML
        _one(s, "/t/p")
        s.agents[0].proc.kill()
        s.agents[0].proc.wait()
        for _ in range(5):
            st, _, body, _ = raw_get(s.listen_port, "/t/p")
            assert st == 200 and body == HTML
        g = group_stat(s)
        # the first request after the kill may still find the conn up
        # (EOF not yet read): it is tapped into the dead conn
        assert g["tap_sent"] <= 2 and g["tap_dropped"] >= 4, g
        assert g["tap_sent"] + g["tap_dropped"] == 6, g
        assert "signal" not in s.error_log()
    finally:
        be.close()


def _ready_conns(s):
    return [c["ready"] for g in s.status()["groups"]
            for a in g["agents"] for c in a["conns"]]


@pytest.mark.parametrize("step", ["", "xngin_enable on;"],
                         ids=["tap_only", "request_step"])
def test_tap_during_agent_connect(stack, step):
    """a response ready while the group's only conn still waits for
    AGENT_HELLO (worker start, reload) is not held for it: a tap-only
    location answers at once and skips the tap (`tap_dropped`, not
    `held`); a request step is held, and its response, ready only
    after the verdict, is tapped"""
    hello = 1.0
    be = Backend({"/t/p": {"headers": {"Content-Type": "text/html"},
                           "body": HTML}})
    try:
        s = stack(agents_rules=[dict(ALLOW, hello_delay=hello)],
                  agent_ready=False, loc_blocks=_loc(
                      be.port, "xngin_response async; xngin_timeout 3s; "
                      + step, status=False)).start()
        assert not any(_ready_conns(s)), "conn ready before the request"
        st, _, body, el = raw_get(s.listen_port, "/t/p")
        assert st == 200 and body == HTML
        g = next(g for g in s.status()["groups"] if g["name"] == "waf")
        if step:
            assert g["held"] == 1, g
            assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g
            _, rs = _one(s, "/t/p")
            assert rs and rs[0]["last"] and rs[0]["len"] == len(HTML)
        else:
            assert el < hello * 0.8, el
            assert g["held"] == 0 and g["held_timeout"] == 0, g
            assert g["tap_sent"] == 0 and g["tap_dropped"] == 1, g
            # once the conn is ready the next response is tapped; the
            # skipped one never reaches the agent
            end = time.monotonic() + 10
            while not all(_ready_conns(s)):
                assert time.monotonic() < end, "agent conn never ready"
                time.sleep(0.05)
            assert raw_get(s.listen_port, "/t/p")[2] == HTML
            stats, rs = _one(s, "/t/p")
            assert len(rs) == 1 and rs[0]["last"], rs
            assert stats["res_notifies"] == 1, stats
        assert "alert" not in s.error_log()
    finally:
        be.close()


def test_tap_keepalive_two_requests(stack):
    be, s = _tap(stack, {"/t/a": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML},
                         "/t/b": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML * 3}})
    try:
        h = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
        for u, b in (("/t/a", HTML), ("/t/b", HTML * 3), ("/t/a", HTML)):
            h.request("GET", u)
            r = h.getresponse()
            assert r.status == 200 and r.read() == b
        h.close()
        st = wait_stats(s.agents[0], lambda x: sum(
            1 for r in x["res_streams"] if r["last"]) == 3)
        assert [r["len"] for r in st["res_streams"]] == [
            len(HTML), len(HTML) * 3, len(HTML)]
    finally:
        be.close()


def test_tap_sheds_when_agent_stalls(stack):
    """a stalled agent must not build an unbounded backlog in the
    worker: once the conn queue passes the tap limit (4 MiB) new taps
    are dropped and counted, client responses are unaffected"""
    src = _big_html()[:60000]
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/"},
                                    "behavior": {"stall": True}}],
                 rcvbuf=4096)
    be, s = _tap(stack, {"/t/s": {"headers": {"Content-Type": "text/html"},
                                  "body": src}},
                 extra="xngin_res_body_max 64k;", agents_rules=[rules])
    try:
        t0 = time.time()
        for _ in range(150):                  # ~9 MB of taps
            st, _, body, _ = raw_get(s.listen_port, "/t/s")
            assert st == 200 and body == src
        assert time.time() - t0 < 15
        g = group_stat(s)
        assert g["tap_dropped"] > 0, g
        assert g["tap_sent"] + g["tap_dropped"] == 150
        q = g["agents"][0]["conns"][0]["out_bytes"]
        assert q < 4 * 1024 * 1024 + 2 * 65536, q
    finally:
        be.close()


def test_tap_spreads_backlog_across_agent_conns(stack):
    """a tap stream leaves the engine's table when its request ends,
    usually long before the agent read it, so per-conn stream counts sit
    at 0 and cannot balance taps; the queued bytes must: with the agent
    stalled, a backlog on one conn sends new taps to the others instead
    of shedding them at the per-conn tap limit"""
    src = _big_html()[:60000]
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/"},
                                    "behavior": {"stall": True}}],
                 rcvbuf=4096)
    be, s = _tap(stack, {"/t/s": {"headers": {"Content-Type": "text/html"},
                                  "body": src}},
                 extra="xngin_res_body_max 64k;", agents_rules=[rules],
                 keepalive=3)
    try:
        for _ in range(120):                  # ~7 MB of taps
            st, _, body, _ = raw_get(s.listen_port, "/t/s")
            assert st == 200 and body == src
        g = group_stat(s)
        q = [c["out_bytes"] for c in g["agents"][0]["conns"]]
        assert len(q) == 3, g
        assert sum(1 for b in q if b > 0) >= 2, q
        assert g["tap_dropped"] == 0, g
        assert g["tap_sent"] == 120, g
    finally:
        be.close()


def test_tap_stream_released_at_last_without_verdict(stack):
    """the engine needs no verdict for a tap: once LAST (here
    LAST|TRUNCATED at the cap) is queued the stream leaves the conn's
    table, so a long response doesn't hold a max-streams slot until the
    client finishes and an agent may answer taps with nothing"""
    src = _big_html()[:160000]
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/"},
                                    "behavior": {"stall": True}}])
    be, s = _tap(stack, {"/t/slow": {"headers": {"Content-Type":
                                                 "text/html"},
                                     "body": src, "chunk": 16384,
                                     "pace": 0.3}},
                 extra="xngin_res_body_max 64k;", agents_rules=[rules])
    res = {}

    def get():
        res["r"] = raw_get(s.listen_port, "/t/slow", timeout=10)

    t = threading.Thread(target=get)
    t.start()
    try:
        # past the 64k cap (~1.2 s), the body still going (~3 s)
        end = time.monotonic() + 2.5
        while group_stat(s)["tap_trunc"] == 0 and time.monotonic() < end:
            time.sleep(0.05)
        assert t.is_alive()
        g = group_stat(s)
        assert g["tap_trunc"] == 1, g
        assert g["agents"][0]["conns"][0]["streams"] == 0, g
        t.join(10)
        st, _, body, _ = res["r"]
        assert st == 200 and body == src
        assert "signal" not in s.error_log()
    finally:
        t.join(10)
        be.close()


# ---- response NOTIFY never carries JA4H ------------------------------

def test_tap_with_request_step_no_ja4h_on_response(stack):
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}},
                 extra="xngin_enable on; xngin_ja4h_inspect on;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/p",
                                 headers={"Accept-Language": "en-US",
                                          "Cookie": "a=1; b=2"})
        assert st == 200 and body == HTML
        stats, rs = _one(s, "/t/p")
        assert stats["hello"]["ja4h"]          # the request NOTIFY has it
        r = rs[0]
        assert r["len"] == len(HTML) and r["last"]
        assert "ja4h" not in r["keys"] and "ja4h-raw" not in r["keys"]
        assert "signal" not in s.error_log()
    finally:
        be.close()


# ---- BODY frame coalescing -------------------------------------------

def test_tap_coalesces_small_upstream_buffers(stack):
    src = _big_html()[:32 * 1024]
    be, s = _tap(stack, {"/t/co": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "chunk": 32 * 1024}},
                 extra="proxy_buffer_size 4k; proxy_buffers 8 4k; "
                       "xngin_res_body_max 64k;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/co")
        assert st == 200 and body == src
        _, rs = _one(s, "/t/co")
        r = rs[0]
        assert r["len"] == len(src) and r["last"] and not r["trunc"]
        assert r["sha"] == hashlib.sha256(src).hexdigest()
        assert r["frames"] <= 3, r["frames"]
    finally:
        be.close()


def test_tap_compressed_truncated_at_cap(stack):
    """gzip / br bodies are tapped as raw wire bytes up to the cap and
    flagged TRUNCATED there, whatever the upstream buffering"""
    gz = gzip.compress(os.urandom(150 * 1024))     # incompressible
    br = os.urandom(120 * 1024)                     # opaque to the engine
    be, s = _tap(stack, {
        "/t/gz": {"headers": {"Content-Type": "text/html",
                              "Content-Encoding": "gzip"}, "body": gz},
        "/t/br": {"headers": {"Content-Type": "text/html",
                              "Content-Encoding": "br"}, "body": br,
                  "mode": "chunked", "chunk": 5000},
    }, extra="proxy_buffer_size 4k; proxy_buffers 8 4k; "
             "xngin_res_body_max 64k;")
    try:
        for u, src in (("/t/gz", gz), ("/t/br", br)):
            st, _, body, _ = raw_get(s.listen_port, u)
            assert st == 200 and body == src, u
            _check_prefix(s, u, src)
            r = res_streams(s.agents[0], u)[0]
            assert "decompressed" not in r["keys"]
            assert r["frames"] <= 6, r["frames"]
    finally:
        be.close()


def test_tap_unbuffered_stream_not_held(stack):
    """proxy_buffering off: each flushed chunk reaches the agent while
    the response is still streaming — coalescing never sits on bytes
    across a flush"""
    src = b"a" * 1000 + b"b" * 1000
    be, s = _tap(stack, {"/t/st": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "mode": "chunked",
                                   "chunk": 1000, "pace": 3.0}},
                 extra="proxy_buffering off;")
    try:
        out = {}

        def get():
            # the client too gets the first chunk before the second
            c = socket.create_connection(("127.0.0.1", s.listen_port), 10)
            c.sendall(b"GET /t/st HTTP/1.1\r\nHost: x\r\n"
                      b"Connection: close\r\n\r\n")
            t0, buf = time.monotonic(), b""
            while b"a" * 1000 not in buf:
                d = c.recv(65536)
                assert d, buf
                buf += d
            out["first"] = time.monotonic() - t0
            while d:
                d = c.recv(65536)
                buf += d
            c.close()
            out["r"] = buf
        t = threading.Thread(target=get)
        t.start()
        st = wait_stats(s.agents[0], lambda x: any(
            r["len"] >= 1000 for r in x["res_streams"]), timeout=2.5)
        mid = [r for r in st["res_streams"] if r["uri"] == "/t/st"]
        assert mid and mid[0]["len"] == 1000 and not mid[0]["last"], mid
        t.join()
        assert out["first"] < 2.0, out["first"]
        assert b"b" * 1000 in out["r"] and out["r"].endswith(b"0\r\n\r\n")
        _, rs = _one(s, "/t/st")
        assert rs[0]["len"] == len(src) and rs[0]["last"]
    finally:
        be.close()


# ---- tap boundaries and endings --------------------------------------

@pytest.mark.parametrize("mode", ["cl", "chunked", "close"])
@pytest.mark.parametrize("n", [65535, 65536, 65537, 4 * FRAME])
def test_tap_cap_boundaries(stack, n, mode):
    """the cap holds at and around 64k and on frame boundaries, whether
    the length is declared or not (an undeclared one sizes every frame
    to the frame cap)"""
    src = (_big_html() * 2)[:n]
    be, s = _tap(stack, {"/t/b": {"headers": {"Content-Type": "text/html"},
                                  "body": src, "mode": mode}},
                 extra="xngin_res_body_max 64k;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/b")
        assert st == 200 and body == src
        r = _check_prefix(s, "/t/b", src)
        tapped = min(n, 65536)
        assert r["frames"] == -(-tapped // FRAME), r["frames"]
    finally:
        be.close()


def test_tap_notify_over_frame_cap(stack):
    """a tap NOTIFY over the frame cap drops req-headers (the big
    Cookie) and is sent; one that still does not fit (response headers
    alone past the cap) is skipped and counted, and the client gets its
    response either way"""
    ct = {"Content-Type": "text/html"}
    many = {f"X-H{i}": "v" * 200 for i in range(100)}     # ~21 KB
    be, s = _tap(stack, {"/t/ck": {"headers": ct, "body": HTML},
                         "/t/hd": {"headers": dict(ct, **many),
                                   "body": HTML}},
                 extra="proxy_buffer_size 64k; proxy_buffers 4 64k; "
                       "proxy_busy_buffers_size 64k;",
                 srv_extra="large_client_header_buffers 4 64k;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/ck",
                                 headers={"Cookie": "c=" + "x" * 20000})
        assert st == 200 and body == HTML
        _, (r,) = _one(s, "/t/ck")
        assert r["last"] and r["len"] == len(HTML), r
        assert "req-headers" not in r["keys"] and "uri" in r["keys"], r
        st, h, body, _ = raw_get(s.listen_port, "/t/hd")
        assert st == 200 and body == HTML and h["x-h99"] == "v" * 200
        time.sleep(0.6)
        assert not [r for r in s.agents[0].fresh_stats()["res_streams"]
                    if "/t/hd" in (r.get("uri") or "")]
        g = group_stat(s)
        assert g["tap_sent"] == 1 and g["tap_dropped"] == 1, g
    finally:
        be.close()


def test_tap_slim_notify_under_reduced_frame_cap(stack):
    """under an agent's 8 KiB frame cap a NOTIFY with 10 KB of request
    headers goes slim (no req-headers) and waits in a 4 KiB pkt: not in
    the 16 KiB one the full NOTIFY was encoded into and gave back, which
    half of send_queue 16k would not hold.  First NOTIFY on the conn,
    so no 4 KiB pkt is on its freelist yet"""
    rules = dict(ALLOW, hello_seq=[{"max_frame": 8192}])
    ct = {"Content-Type": "text/html", "X-R": "r" * 600}
    be, s = _tap(stack, {"/t/s": {"headers": ct, "body": HTML}},
                 agents_rules=[rules], group_extra="send_queue 16k;")
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/s", headers={
            "X-A": "a" * 5000, "X-B": "b" * 5000})
        assert st == 200 and body == HTML
        g = stacklib.poll(lambda: group_stat(s),
                          lambda g: g["tap_sent"] + g["tap_dropped"], 2.0)
        assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g
        _, (r,) = _one(s, "/t/s")
        assert r["last"] and r["len"] == len(HTML), r
        assert "req-headers" not in r["keys"] and "uri" in r["keys"], r
    finally:
        be.close()


def test_tap_empty_bodies(stack):
    """Content-Length: 0 is a lone NOTIFY without HAS_BODY; an empty
    chunked body is a NOTIFY + an empty BODY LAST"""
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {"/t/e0": {"headers": ct, "body": b""},
                         "/t/ec": {"headers": ct, "body": b"",
                                   "mode": "chunked"}})
    try:
        for u in ("/t/e0", "/t/ec"):
            st, _, body, _ = raw_get(s.listen_port, u)
            assert st == 200 and body == b"", u
        st = wait_stats(s.agents[0], lambda x: len(x["res_streams"]) == 2
                        and x["res_streams"][-1]["last"])
        time.sleep(0.7)
        rs = {r["uri"]: r for r in s.agents[0].fresh_stats()["res_streams"]}
        e0, ec = rs["/t/e0"], rs["/t/ec"]
        assert not e0["has_body"] and e0["len"] == 0 and not e0["last"]
        assert ec["has_body"] and ec["len"] == 0 and ec["last"]
        assert not ec["trunc"]
        assert s.agents[0].fresh_stats()["aborts"] == 0
        assert group_stat(s)["agents"][0]["conns"][0]["streams"] == 0
    finally:
        be.close()


def test_tap_window_zero(stack):
    """xngin_res_body_max 0 taps headers only: the NOTIFY announces the
    body, which ends at once LAST|TRUNCATED with no bytes"""
    be, s = _tap(stack, {"/t/z": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}},
                 extra="xngin_res_body_max 0;")
    try:
        assert raw_get(s.listen_port, "/t/z")[2] == HTML
        _, (r,) = _one(s, "/t/z")
        assert r["has_body"] and r["last"] and r["trunc"], r
        assert r["len"] == 0 and r["body_len"] == len(HTML), r
        assert group_stat(s)["tap_trunc"] == 1
    finally:
        be.close()


def test_tap_skips_local_multipart_range(stack, tmp_path):
    """a multi-range request nginx answers itself becomes
    multipart/byteranges below the tap, after its NOTIFY carried the
    file's own Content-Type: not tapped (tap_dropped), the client gets
    the multipart 206.  An upstream's own multipart 206 is tapped"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(HTML)
    mp = (b"--B\r\nContent-Type: text/html\r\n"
          b"Content-Range: bytes 0-4/100\r\n\r\n<html\r\n--B--\r\n")
    be = Backend({"/u/mp": {"status": 206, "body": mp, "headers": {
        "Content-Type": "multipart/byteranges; boundary=B"}}})
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=(
            f"location /s/ {{ alias {d}/; types {{ text/html html; }} "
            "xngin_group waf; xngin_response async; }\n"
            "location /u/ { xngin_group waf; xngin_response async; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            "location = /status { xngin_status; }\n")).start()
        st, h, body, _ = raw_get(s.listen_port, "/s/p.html",
                                 headers={"Range": "bytes=0-4,10-14"})
        assert st == 206, st
        assert h["content-type"].startswith("multipart/byteranges"), h
        assert HTML[:5] in body and HTML[10:15] in body, body
        st, _, body, _ = raw_get(s.listen_port, "/u/mp",
                                 headers={"Range": "bytes=0-4,10-14"})
        assert st == 206 and body == mp
        _, (r,) = _one(s, "/u/mp")
        assert r["status"] == 206 and r["len"] == len(mp), r
        assert r["content_type"] == "multipart/byteranges; boundary=B", r
        assert res_streams(s.agents[0], "/s/") == []
        g = group_stat(s)
        assert g["tap_sent"] == 1 and g["tap_dropped"] == 1, g
    finally:
        be.close()


def test_tap_local_range_response_claims_no_length(stack, tmp_path):
    """a Range request nginx answers itself is tapped — one client
    header must not hide the body — but the range filters cut it after
    the tap's header filter (still 200 + full length there), so the
    NOTIFY claims no length: no body-len, no content-length; the
    frames carry the window actually sent"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(HTML)
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        f"location /s/ {{ alias {d}/; types {{ text/html html; }} "
        "xngin_group waf; xngin_response async; }\n"
        "location = /status { xngin_status; }\n")).start()
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html",
                             headers={"Range": "bytes=0-9"})
    assert st == 206 and body == HTML[:10]
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html",
                             headers={"Range": "bytes=0-"})
    assert st == 206 and body == HTML
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html")
    assert st == 200 and body == HTML
    _one(s, "/s/p.html", n=3)
    rs = res_streams(s.agents[0])
    assert len(rs) == 3, rs
    win, whole, plain = rs
    for r, src in ((win, HTML[:10]), (whole, HTML)):
        assert r["status"] == 206, r
        assert r["last"] and not r["trunc"] and not r["aborted"], r
        assert r["len"] == len(src), r
        assert r["sha"] == hashlib.sha256(src).hexdigest()
        assert r["body_len"] is None, r
        assert r["content_length"] is None, r
        assert "content-length" not in r["headers"], r
    assert plain["status"] == 200, plain
    assert plain["len"] == plain["body_len"] == len(HTML), plain
    assert plain["content_length"] == len(HTML), plain
    g = group_stat(s)
    assert g["tap_sent"] == 3 and g["tap_dropped"] == 0, g
    assert s.agents[0].fresh_stats()["aborts"] == 0


def _static_tap(stack, tmp_path):
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(HTML)
    return stack(agents_rules=[ALLOW], loc_blocks=(
        f"location /s/ {{ alias {d}/; types {{ text/html html; }} "
        "xngin_group waf; xngin_response async; }\n"
        "location = /status { xngin_status; }\n")).start()


def test_tap_skips_local_not_modified(stack, tmp_path):
    """nginx's not-modified filter runs before the tap's header filter:
    a matching conditional request reaches it as 304 — no NOTIFY, no
    ABORT, counters unchanged; a validator that does not match is
    still a tapped 200"""
    s = _static_tap(stack, tmp_path)
    st, h, body, _ = raw_get(s.listen_port, "/s/p.html")
    assert st == 200 and body == HTML
    etag, lm = h["etag"], h["last-modified"]
    _one(s, "/s/p.html")
    for hdrs in ({"If-None-Match": etag}, {"If-Modified-Since": lm},
                 {"If-None-Match": f"\"x\", W/{etag}"},
                 {"If-None-Match": etag, "If-Modified-Since": lm}):
        assert raw_get(s.listen_port, "/s/p.html", headers=hdrs)[0] == 304
    time.sleep(0.7)
    assert len(s.agents[0].fresh_stats()["res_streams"]) == 1
    g = group_stat(s)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g
    # a bogus validator can't opt a 200 out of the tap
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html",
                             headers={"If-None-Match": "\"bogus\""})
    assert st == 200 and body == HTML
    _one(s, "/s/p.html", n=2)
    st = s.agents[0].fresh_stats()
    assert st["aborts"] == 0 and st["res_notifies"] == 2
    assert group_stat(s)["agents"][0]["conns"][0]["streams"] == 0


def test_tap_local_precondition_failed(stack, tmp_path):
    """If-Match / If-Unmodified-Since failures: the not-modified filter
    runs before the tap and filter-finalizes a 412 page, so the 200
    never reaches the tap; the 412 page is one ordinary local response
    tap ending in LAST — no second stream, no ABORT"""
    s = _static_tap(stack, tmp_path)
    st, h, _, _ = raw_get(s.listen_port, "/s/p.html")
    assert st == 200
    _one(s, "/s/p.html")
    for hdrs in ({"If-Match": "\"nope\""},
                 {"If-Unmodified-Since": "Thu, 01 Jan 1970 00:00:01 GMT"}):
        assert raw_get(s.listen_port, "/s/p.html", headers=hdrs)[0] == 412
    _one(s, "/s/p.html", n=3)
    time.sleep(0.7)
    rs = s.agents[0].fresh_stats()["res_streams"]
    assert [r["status"] for r in rs] == [200, 412, 412], rs
    assert all(r["last"] and not r["aborted"] for r in rs), rs
    g = group_stat(s)
    assert g["tap_sent"] == 3 and g["tap_dropped"] == 0, g
    assert s.agents[0].fresh_stats()["aborts"] == 0
    # a matching If-Match is a normal, tapped 200
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html",
                             headers={"If-Match": h["etag"]})
    assert st == 200 and body == HTML
    _one(s, "/s/p.html", n=4)
    assert s.agents[0].fresh_stats()["aborts"] == 0
    assert group_stat(s)["agents"][0]["conns"][0]["streams"] == 0
    assert "signal" not in s.error_log()


def test_tap_proxied_precondition_failed_static_page(stack, tmp_path):
    """the 412 of a proxied response (cacheable: nginx checks the
    validators of those only) goes to an error_page static file while
    the upstream that answered is still live: the file is a local body,
    tapped like any static file with sendfile on (headers and an empty
    LAST|TRUNCATED)"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(HTML)
    be = Backend({"/t/p": {"headers": {
        "Content-Type": "text/html", "Cache-Control": "max-age=60",
        "Last-Modified": "Wed, 01 Jan 2025 00:00:00 GMT"},
        "body": HTML + b"upstream"}})
    try:
        s = stack(agents_rules=[ALLOW], main_extra=(
            f"proxy_cache_path {tmp_path}/cache keys_zone=c:1m;"),
            loc_blocks=(
            "location /t/ { xngin_group waf; xngin_response async; "
            "proxy_cache c; error_page 412 /s/p.html; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            f"location /s/ {{ internal; alias {d}/; "
            "types { text/html html; } sendfile on; "
            "xngin_group waf; xngin_response async; }\n"
            "location = /status { xngin_status; }\n")).start()
        st, _, body, _ = raw_get(s.listen_port, "/t/p", headers={
            "If-Unmodified-Since": "Mon, 01 Jan 2024 00:00:00 GMT"})
        assert st == 412 and body == HTML, (st, body[:80])
        _, rs = _one(s, "/t/p")
        assert len(rs) == 1, rs
        r = rs[0]
        assert r["status"] == 412, r
        assert r["len"] == 0 and r["trunc"] and r["last"], r
        assert not r["aborted"], r
        assert s.agents[0].stats()["aborts"] == 0
        assert "signal" not in s.error_log()
    finally:
        be.close()


def test_tap_skips_own_deny_page(stack):
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}},
                 extra="xngin_enable on;",
                 agents_rules=[{"default": {"action": "deny",
                                            "status": 403}, "rules": []}])
    try:
        assert raw_get(s.listen_port, "/t/p")[0] == 403
        time.sleep(0.7)
        st = s.agents[0].fresh_stats()
        assert st["notifies"] == 1 and st["res_notifies"] == 0
    finally:
        be.close()


@pytest.mark.parametrize("target", ["/err.html", "@err"])
def test_tap_skips_own_deny_error_page(stack, target):
    """a deny rendered through error_page runs in a redirected request
    whose module ctx is gone: the tap still knows it is the module's
    own answer and leaves it alone"""
    be = Backend({"/t/p": {"headers": {"Content-Type": "text/html"},
                           "body": HTML}})
    try:
        # xngin_timeout 2s: the module default (50ms) can be outwaited by
        # a healthy verdict on a loaded -n runner, surfacing a spurious
        # 503 in place of the deny
        s = stack(agents_rules=[{"default": {"action": "deny",
                                             "status": 403},
                                 "rules": []}], loc_blocks=(
            f"location /t/ {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 2s; xngin_response async; "
            f"error_page 403 {target}; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            "location = /err.html { xngin_group waf; xngin_timeout 2s; "
            "xngin_response async; default_type text/html; "
            "return 200 \"<html>denied</html>\"; }\n"
            "location @err { xngin_group waf; xngin_timeout 2s; "
            "xngin_response async; "
            "default_type text/html; "
            "return 403 \"<html>denied</html>\"; }\n"
            "location = /status { xngin_status; }\n")).start()
        st, _, body, _ = raw_get(s.listen_port, "/t/p")
        assert st == 403 and body == b"<html>denied</html>"
        # the same page reached directly is an ordinary tapped response
        assert raw_get(s.listen_port, "/err.html")[0] == 200
        # one agent conn: a tap of the denied request's error page
        # would have come in before the direct page's stream
        st, (ep,) = _one(s, "/err.html")
        assert ep["last"] and not ep["aborted"], ep
        # the denied request's NOTIFY + the direct page's tap
        assert st["notifies"] == 2 and st["res_notifies"] == 1, st
        assert [r["uri"] for r in st["res_streams"]] == ["/err.html"]
    finally:
        be.close()


# an error_page target that holds (`on`) or taps (`async`): direct hits
# are inspected, so a page served after a module answer would be too
_EP_TARGET = {
    "on": "xngin_enable on; xngin_group waf; xngin_internal off; "
          "xngin_response on;",
    "async": "xngin_group waf; xngin_response async;",
}


def _ep_target(mode):
    return ("location = /err.html { " + _EP_TARGET[mode]
            + " default_type text/html; "
              "return 200 \"<html>denied</html>\"; }\n")


@pytest.mark.parametrize("target", ["on", "async"])
@pytest.mark.parametrize("mode", ["off", "on", "async"])
def test_ban_error_page_never_inspected(stack, mode, target):
    """the IP-ban 403 is the module's own answer in every
    xngin_response mode of the banned location: the page an error_page
    hop serves for it is neither held nor tapped"""
    rules = dict(ALLOW, res_default={"action": "allow"}, rules=[
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}])
    be = Backend({"/b/p": {"headers": {"Content-Type": "text/html"},
                           "body": HTML}})
    try:
        s = stack(agents_rules=[rules], loc_blocks=(
            f"location /b/ {{ xngin_enable on; xngin_group waf; "
            f"xngin_response {mode}; error_page 403 /err.html; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            + _ep_target(target))).start()
        # control: the page reached directly is inspected
        assert raw_get(s.listen_port, "/err.html")[0] == 200
        wait_stats(s.agents[0], lambda x: x["res_notifies"] >= 1)
        assert s.request("/ban")[0] == 200
        time.sleep(0.3)
        st, _, body, _ = raw_get(s.listen_port, "/b/p")
        assert st == 403 and body == b"<html>denied</html>"
        time.sleep(0.7)
        assert s.agents[0].fresh_stats()["res_notifies"] == 1
        assert [r["uri"] for r in res_streams(s.agents[0])] == \
            ["/err.html"]
    finally:
        be.close()


@pytest.mark.parametrize("target", ["on", "async"])
def test_hold_deny_error_page_never_inspected(stack, target):
    """a response deny without a body hands its status to error_page:
    that page is the module's answer, neither held nor tapped again"""
    rules = dict(ALLOW, res_default={"action": "allow"}, res_rules=[{
        "match": {"uri_contains": "/d/"},
        "verdict": {"action": "deny", "status": 403}}])
    be = Backend({"/d/p": {"headers": {"Content-Type": "text/html"},
                           "body": HTML}})
    try:
        s = stack(agents_rules=[rules], loc_blocks=(
            "location /d/ { xngin_enable on; xngin_group waf; "
            "xngin_response on; xngin_timeout 2s; "
            "error_page 403 /err.html; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            + _ep_target(target))).start()
        st, _, body, _ = raw_get(s.listen_port, "/d/p")
        assert st == 403 and body == b"<html>denied</html>"
        time.sleep(0.7)
        assert s.agents[0].fresh_stats()["res_notifies"] == 1
        assert [r["uri"] for r in res_streams(s.agents[0])] == ["/d/p"]
    finally:
        be.close()


def test_tap_max_streams_one(stack):
    """on a group that also serves request inspection, a conn that
    negotiated max-streams 1 admits no tap (half of 1 rounds down to
    0): the one slot stays with request inspection, which keeps working
    while the untapped response streams"""
    src = HTML * 20
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": src, "chunk": 256,
                                  "pace": 0.3}},
                 group_extra="max_streams 1;",
                 # a late verdict would be retried: a second NOTIFY
                 timeout="5s")
    out = {}
    t = threading.Thread(target=lambda: out.update(
        r=raw_get(s.listen_port, "/t/p", timeout=10)))
    t.start()
    try:
        time.sleep(0.5)                 # /t/p is mid-body now (~1.8 s)
        assert s.request("/")[0] == 200     # inspected (fail close)
        t.join()
        assert out["r"][0] == 200 and out["r"][2] == src
        st = wait_stats(s.agents[0], lambda x: x["notifies"] >= 1)
        assert st["notifies"] == 1 and st["res_notifies"] == 0, st
        assert res_streams(s.agents[0], "/t/p") == []
        g = group_stat(s)
        assert g["tap_sent"] == 0 and g["tap_dropped"] == 1, g
    finally:
        t.join()
        be.close()


def test_tap_early_verdict_stops_copy(stack):
    """an agent may answer a tap before LAST to stop the copy: the
    engine frees the stream, sends no more BODY, no LAST and no ABORT,
    and the client still gets the whole response"""
    src = _big_html()
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/ev"},
                                    "behavior": {"early": True}}])
    be, s = _tap(stack, {"/t/ev": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "chunk": 8192,
                                   "pace": 0.03}},
                 extra="xngin_res_body_max 1m;", agents_rules=[rules])
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/ev", timeout=10)
        assert st == 200 and body == src
        time.sleep(0.7)
        stats = s.agents[0].fresh_stats()
        rs = res_streams(s.agents[0], "/t/ev")
        assert len(rs) == 1 and not rs[0]["last"] and not rs[0]["aborted"]
        assert stats["verdicts"] == 1 and stats["aborts"] == 0
        # the copy stopped at the verdict, long before the body ended
        assert stats["body_bytes"] < 64 * 1024, stats["body_bytes"]
        g = group_stat(s)
        assert g["tap_trunc"] == 0
        assert g["agents"][0]["conns"][0]["streams"] == 0, g
        log = s.error_log()
        assert "alert" not in log and "signal" not in log
    finally:
        be.close()


@pytest.mark.parametrize("verdict", ["deny", "stream_body"])
def test_tap_early_mutating_verdict_changes_nothing(stack, verdict):
    """a tap verdict before LAST that would deny or rewrite a held
    response only stops the copy: the client gets the bytes it gets with
    xngin_response off, the $xngin_* log variables read the same, and
    no further BODY reaches the agent"""
    src = _big_html()
    v = {"deny": {"action": "deny", "status": 403, "body": "denied",
                  "res_hdr_set": {"x-mark": "1"}, "res_body": "replaced",
                  "reason": "early", "score": 9},
         "stream_body": {"action": "allow", "body_stream": "true",
                         "res_hdr_unset": ["content-type"],
                         "reason": "early", "score": 9}}[verdict]
    rules = dict(ALLOW, res_rules=[{
        "match": {"uri_contains": "/async/ev"}, "verdict": v,
        "behavior": {"early": True, "stream_body": "streamed"}}])
    vs = "action score reason error cache agent".split()
    fmt = " ".join(f"{x}=$xngin_{x}" for x in vs)
    be = Backend({f"/{m}/ev": {"headers": {"Content-Type": "text/html"},
                               "body": src, "chunk": 8192, "pace": 0.03}
                  for m in ("off", "async")})
    # the rest of the tapped body waits for the verdict: a stub that is
    # late with it would have taken more of the body by then
    sent = threading.Event()
    be.routes["/async/ev"]["gate"] = (8192, sent)
    locs = "".join(
        f"location /{m}/ {{ xngin_group waf; xngin_response {m}; "
        "xngin_res_body_max 1m; access_log logs/ev.log ev; "
        f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
        for m in ("off", "async"))
    try:
        s = stack(agents_rules=[rules], main_extra=f"log_format ev "
                  f"'$uri $status $body_bytes_sent {fmt}';",
                  loc_blocks=locs
                  + "location = /status { xngin_status; }\n").start()
        off = _wire_no_date(s.listen_port, "/off/ev")

        got = []

        def release():
            # shorter in all than the gate
            got.append(wait_stats(s.agents[0],
                                  lambda x: x["verdicts"] >= 1, 6))
            # and nginx has read the verdict
            got.append(stacklib.poll(
                lambda: group_stat(s)["agents"][0]["conns"][0]["streams"],
                lambda n: n == 0, 3))
            sent.set()
        th = threading.Thread(target=release)
        th.start()
        tap = _wire_no_date(s.listen_port, "/async/ev", timeout=20)
        th.join()
        assert len(got) == 2, got
        assert got[0].get("verdicts") == 1 and got[1] == 0, got
        assert off.startswith(b"HTTP/1.1 200") and off.endswith(src)
        assert tap == off, (off[:400], tap[:400])
        time.sleep(0.7)
        st = s.agents[0].fresh_stats()
        (r,) = res_streams(s.agents[0], "/async/ev")
        assert not r["last"] and not r["aborted"], r
        assert st["verdicts"] == 1 and st["aborts"] == 0, st
        assert st["body_bytes"] < 64 * 1024, st["body_bytes"]
        lines = dict(l.split(" ", 1) for l in _wait_lines(s, "ev.log", 2))
        assert lines["/async/ev"] == lines["/off/ev"], lines
        g = group_stat(s)
        assert g["tap_sent"] == 1 and g["tap_trunc"] == 0, g
        assert g["agents"][0]["conns"][0]["streams"] == 0, g
        assert "signal" not in s.error_log()
    finally:
        be.close()


def test_tap_agent_abort_stops_copy(stack):
    """an agent ABORT on an open tap ends it like a verdict: no more
    BODY, no LAST, no ABORT back, the slot is freed, the conn stays and
    the client gets the whole response"""
    src = _big_html()
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/ab"},
                                    "behavior": {"early": True,
                                                 "abort": True}}])
    be, s = _tap(stack, {"/t/ab": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "chunk": 8192,
                                   "pace": 0.03}},
                 extra="xngin_res_body_max 1m;", agents_rules=[rules])
    try:
        st, _, body, _ = raw_get(s.listen_port, "/t/ab", timeout=10)
        assert st == 200 and body == src
        time.sleep(0.7)
        stats = s.agents[0].fresh_stats()
        (r,) = res_streams(s.agents[0], "/t/ab")
        assert not r["last"] and not r["aborted"], r
        assert stats["aborts"] == 0 and stats["conns"] == 1, stats
        assert stats["body_bytes"] < 64 * 1024, stats["body_bytes"]
        g = group_stat(s)
        assert g["tap_sent"] == 1 and g["tap_trunc"] == 0, g
        assert g["agents"][0]["conns"][0]["streams"] == 0, g
        assert s.request("/")[0] == 200
        assert "signal" not in s.error_log()
    finally:
        be.close()


def test_tap_agent_killed_mid_tap(stack):
    """the agent dies while a tap is mid-body (a half-filled frame may
    be pending): the response completes, later taps are dropped"""
    src = _big_html() * 2
    be, s = _tap(stack, {"/t/k": {"headers": {"Content-Type": "text/html"},
                                  "body": src, "chunk": 8192,
                                  "pace": 0.04}},
                 extra="xngin_res_body_max 4m;")
    out = {}
    t = threading.Thread(target=lambda: out.update(
        r=raw_get(s.listen_port, "/t/k", timeout=15)))
    t.start()
    try:
        st = wait_stats(s.agents[0], lambda x: any(
            r["len"] > 0 for r in x["res_streams"]))
        assert st["res_streams"] and not st["res_streams"][0]["last"]
        s.agents[0].proc.kill()
        s.agents[0].proc.wait()
        t.join(15)
        assert out["r"][0] == 200 and out["r"][2] == src
        for _ in range(3):
            assert raw_get(s.listen_port, "/t/k", timeout=15)[2] == src
        g = group_stat(s)
        assert g["tap_sent"] + g["tap_dropped"] == 4, g
        assert g["tap_dropped"] >= 2, g
        log = s.error_log()
        assert "alert" not in log and "signal" not in log
    finally:
        t.join(15)
        be.close()


def test_tap_never_reads_file_backed_body(stack, tmp_path):
    """the tap does not read a file-backed body: truncated under a cached
    descriptor, the file fails nginx's sendfile, while the tap has
    already ended with an empty LAST|TRUNCATED (no read, no ABORT)"""
    d = tmp_path / "www"
    d.mkdir()
    f = d / "p.html"
    f.write_bytes(HTML * 20)
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        f"location /s/ {{ alias {d}/; sendfile on; "
        "open_file_cache max=10 inactive=60s; "
        "open_file_cache_valid 60s; open_file_cache_min_uses 1; "
        "types { text/html html; } "
        "xngin_group waf; xngin_response async; }\n"
        "location = /status { xngin_status; }\n")).start()
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html")
    assert st == 200 and body == HTML * 20
    _one(s, "/s/p.html")
    os.truncate(f, 0)              # same inode: the cached fd sees EOF
    raw_get(s.listen_port, "/s/p.html")
    _, rs = _one(s, "/s/p.html", n=2)
    assert len(rs) == 2, rs
    for r in rs:
        assert r["last"] and r["trunc"] and r["len"] == 0, r
        assert not r["aborted"]
    assert s.agents[0].fresh_stats()["aborts"] == 0
    assert group_stat(s)["agents"][0]["conns"][0]["streams"] == 0
    assert "was truncated" in s.error_log()   # nginx's own sendfile
    assert "signal" not in s.error_log()


@pytest.mark.parametrize("pace", ["upstream", "client"])
def test_tap_slow_taps_never_starve_requests(stack, pace):
    """slow taps hold their stream slots: they may take at most half a
    conn's max-streams, so request inspection keeps working, and a
    deadline ends them with what the agent already has
    (LAST|TRUNCATED).  The send queue is large enough that its half
    mark does not cut them first.  upstream: a buffered body is tapped
    as it arrives from the upstream, whatever the client does, so a
    slow upstream paces these taps (~8 MiB in ~13 s).  client:
    proxy_buffering off, the body filter's source, so clients that do
    not read pace them.  At the deadline each tap holds less than its
    7 MiB cap"""
    src = _big_html() * 40          # ~8 MiB: beyond loopback buffering
    rt = {"headers": {"Content-Type": "text/html"}, "body": src,
          "chunk": 65536}
    extra = "xngin_res_body_max 7m;"
    if pace == "upstream":
        rt["pace"] = 0.1
    else:
        extra += " proxy_buffering off;"
    # the module queues the request's NOTIFY ahead of its queued tap
    # frames, but a stub that stalls longer than xngin_timeout on a busy
    # host (300 ms by default) still times the request out, which ABORTs
    # its stream and retries (aborts 1). Slots are what this test is
    # about, so the stack waits up to 10 s for a verdict (the client
    # gives up after 5 s); test_tap_load_leaves_request_inspection_alone
    # covers the request's latency under taps
    be, s = _tap(stack, {"/t/slow": rt}, extra=extra, timeout="10s",
                 group_extra="max_streams 4; send_queue 64m;")
    cs = []
    try:
        for _ in range(4):
            cs.append(_slow_client(s.listen_port, "/t/slow"))
            time.sleep(0.3)
        g = group_stat(s)
        assert g["tap_sent"] == 2 and g["tap_dropped"] == 2, g
        assert g["agents"][0]["conns"][0]["streams"] == 2, g
        # request inspection still has its slots (fail close otherwise)
        assert s.request("/")[0] == 200
        st = wait_stats(s.agents[0], lambda x: sum(
            r["last"] for r in x["res_streams"]) == 2, timeout=14)
        rs = res_streams(s.agents[0], "/t/slow")
        assert len(rs) == 2, rs
        for r in rs:
            assert r["last"] and r["trunc"] and not r["aborted"], r
            assert 0 < r["len"] < 7 * 1024 * 1024, r
        # the stats tell an ABORT for a closed stream (orphan_aborts)
        # from one for a request
        assert st["aborts"] == 0, st
        g = group_stat(s)
        assert g["tap_trunc"] == 2, g
        assert g["agents"][0]["conns"][0]["streams"] == 0, g
        for c in cs:
            got = _drain(c)
            if pace == "upstream":
                assert got == src
            else:
                # unbuffered: the backend gives up on the stalled send
                # after its 10 s socket timeout
                assert got and src.startswith(got), len(got)
        assert "signal" not in s.error_log()
    finally:
        for c in cs:
            c.close()
        be.close()


def test_tap_redirect_after_mirror_subrequest(stack):
    """a mirror subrequest to an xngin_enable location shares the main
    request's cleanup list but never answers the main request: the
    subrequest is inspected (preaccess hook) and denied, yet only a ctx
    of the main request itself marks the page its own — the main
    response, served through an internal redirect (error_page), is
    tapped"""
    be = Backend({"/t/p": {"status": 404, "head_delay": 0.5},
                  "/mirror": {"body": b"m"}})
    try:
        s = stack(agents_rules=[{"default": {"action": "deny",
                                             "status": 403},
                                 "rules": []}], loc_blocks=(
            "location /t/ { mirror /m; xngin_response async; "
            "xngin_response_group waf; proxy_intercept_errors on; "
            "error_page 404 =200 /page.html; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            "location = /m { internal; xngin_enable on; xngin_group waf; "
            f"log_subrequest on; {stacklib.URI_LOG} "
            f"proxy_pass http://127.0.0.1:{be.port}/mirror; }}\n"
            "location = /page.html { xngin_response async; "
            "xngin_response_group waf; default_type text/html; "
            "return 200 \"<html>page</html>\"; }\n"),
            main_extra=stacklib.URI_LOG_FORMAT).start()
        st, _, body, _ = raw_get(s.listen_port, "/t/p")
        assert st == 200 and body == b"<html>page</html>"
        stats, rs = _one(s, "/")         # NOTIFY uri: the original
        assert len(rs) == 1 and rs[0]["async"], rs
        assert rs[0]["len"] == len(b"<html>page</html>"), rs
        # the mirror's request NOTIFY (denied) and the tap; one agent
        # conn: the mirror's NOTIFY came in before the tap's stream
        assert stats["notifies"] == 2 and stats["res_notifies"] == 1, stats
        # the mirror is done, denied: it would have hit the backend
        # before its log line
        log = s.wait_log(lambda log: stacklib.uri_lines(log, "/m"),
                         name="uri.log")
        assert stacklib.uri_lines(log, "/m") == ["/m 403"], log
        assert not any(h[1] == "/mirror" for h in be.hits), be.hits
    finally:
        be.close()


def test_tap_response_group_gets_resolver(dns_stub, stack):
    """a group referenced only by xngin_response_group still gets the
    resolver for `server ... resolve`: its agent comes up once DNS
    answers and taps reach it"""
    dns = dns_stub(lambda: "127.0.0.1")
    be = Backend({"/r/p": {"headers": {"Content-Type": "text/html"},
                           "body": HTML}})
    try:
        s = stack(agents_rules=[ALLOW], tcp_agents=True,
                  server_hosts=["agent.test"], server_suffix=[" resolve"],
                  group_extra="resolve_interval 5s;",
                  main_extra=f"resolver 127.0.0.1:{dns.port} valid=1s;",
                  loc_group="", loc_blocks=(
                      "location /r/ { xngin_response async; "
                      "xngin_response_group waf; "
                      f"proxy_pass http://127.0.0.1:{be.port}; }}\n")
                  ).start()
        assert "no resolver is configured" not in s.error_log()
        for _ in range(40):
            assert raw_get(s.listen_port, "/r/p")[0] == 200
            if s.agents[0].stats().get("res_notifies"):
                break
            time.sleep(0.25)
        assert s.agents[0].stats().get("res_notifies"), \
            "tap never reached the agent after DNS resolved"
        assert dns.queries >= 1
    finally:
        be.close()


def test_tap_skips_conn_without_room(stack):
    """tap admission is part of the pick: an idle max-streams 1 agent
    (no room for a tap) that wins every zero-load tie must not shed
    taps another agent has room for"""
    be, s = _tap(stack, {"/t/p": {"headers": {"Content-Type": "text/html"},
                                  "body": HTML}},
                 agents_rules=[dict(ALLOW, max_streams=1), ALLOW])
    try:
        for _ in range(4):
            assert raw_get(s.listen_port, "/t/p")[0] == 200
        wait_stats(s.agents[1], lambda x: sum(
            r["last"] for r in x["res_streams"]) == 4)
        assert len(res_streams(s.agents[1], "/t/p")) == 4
        time.sleep(0.7)
        assert s.agents[0].fresh_stats()["res_notifies"] == 0
        g = group_stat(s)
        assert g["tap_sent"] == 4 and g["tap_dropped"] == 0, g
        # request inspection still uses the max-streams 1 agent
        assert s.request("/")[0] == 200
    finally:
        be.close()


def test_tap_needs_async_and_body_caps(stack):
    """a tap goes only to conns that negotiated what it sends: RESP
    without ASYNC or BODY gets no tap (taps go to the agent that has
    them; with none, they are dropped).  An empty body needs no BODY"""
    import xnap
    ct = {"Content-Type": "text/html"}
    routes = {"/t/p": {"headers": ct, "body": HTML},
              "/t/e": {"headers": ct, "body": b""}}
    be, s = _tap(stack, routes, agents_rules=[
        dict(ALLOW, drop_caps=xnap.CAP_ASYNC),
        dict(ALLOW, drop_caps=xnap.CAP_BODY),
        ALLOW])
    try:
        for _ in range(3):
            assert raw_get(s.listen_port, "/t/p")[0] == 200
        wait_stats(s.agents[2], lambda x: sum(
            r["last"] for r in x["res_streams"]) == 3)
        time.sleep(0.7)
        assert s.agents[0].fresh_stats()["res_notifies"] == 0
        assert s.agents[1].fresh_stats()["res_notifies"] == 0
        assert len(res_streams(s.agents[2], "/t/p")) == 3
        assert group_stat(s)["tap_dropped"] == 0
    finally:
        be.close()
    # the empty-body tap needs RESP + ASYNC only; without ASYNC: dropped
    be, s = _tap(stack, routes, sub="one", agents_rules=[
        dict(ALLOW, drop_caps=xnap.CAP_BODY)])
    try:
        assert raw_get(s.listen_port, "/t/e")[0] == 200
        assert raw_get(s.listen_port, "/t/p")[0] == 200
        # no BODY frames, so no LAST to wait for: the NOTIFY is the tap
        wait_stats(s.agents[0], lambda x: x["res_notifies"] >= 1)
        time.sleep(0.7)
        assert [r["uri"] for r in s.agents[0].fresh_stats()["res_streams"]] \
            == ["/t/e"]
        g = group_stat(s)
        assert g["tap_sent"] == 1 and g["tap_dropped"] == 1, g
    finally:
        be.close()
    be, s = _tap(stack, routes, sub="two", agents_rules=[
        dict(ALLOW, drop_caps=xnap.CAP_ASYNC)])
    try:
        assert raw_get(s.listen_port, "/t/p")[0] == 200
        time.sleep(0.7)
        assert s.agents[0].fresh_stats()["res_notifies"] == 0
        g = group_stat(s)
        assert g["tap_sent"] == 0 and g["tap_dropped"] == 1, g
    finally:
        be.close()


# ---- configurable window (xngin_res_body_max 1m) ----------------------

MIB = 1 << 20


def _b64(n):
    """n incompressible-ish printable bytes (keeps stub stats JSON small)"""
    return base64.b64encode(os.urandom(n * 3 // 4))[:n]


def test_tap_window_1m(stack):
    """the raw tap window follows xngin_res_body_max: a 3 MiB response
    (identity CL, chunked, gzip wire bytes) is tapped as exactly its
    first 1 MiB + LAST|TRUNCATED"""
    src = _b64(3 * MIB)
    gz = gzip.compress(os.urandom(3 * MIB), compresslevel=1)
    assert len(gz) > 3 * MIB
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {
        "/t/cl": {"headers": ct, "body": src},
        "/t/ch": {"headers": ct, "body": src, "mode": "chunked",
                  "chunk": 64 * 1024},
        "/t/gz": {"headers": dict(ct, **{"Content-Encoding": "gzip"}),
                  "body": gz},
    }, extra="xngin_res_body_max 1m;")
    try:
        for u, b in (("/t/cl", src), ("/t/ch", src), ("/t/gz", gz)):
            st, _, body, _ = raw_get(s.listen_port, u, timeout=15)
            assert st == 200 and body == b, u
            r = _check_prefix(s, u, b, cap=MIB)
            assert r["trunc"] and r["len"] == MIB, (u, r)
        g = group_stat(s)
        assert g["tap_sent"] == 3 and g["tap_trunc"] == 3, g
        assert g["tap_dropped"] == 0, g
    finally:
        be.close()


def test_tap_queue_limit_scales_with_window(stack):
    """a conn admits new taps while its send queue is within
    max(4 MiB, 8 * res_body_max): with a 1m window and the agent stalled,
    ~8 taps' worth of backlog queue up (the fixed 4 MiB limit admitted
    ~4), later taps are shed, and once the agent reads again every
    admitted tap arrives whole and in order.  The send queue is large
    enough that its half mark does not cut them first"""
    src = _b64(3 * MIB)
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/t/stall"},
                                    "behavior": {"stall_ms": 9000}}],
                 rcvbuf=4096)
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {"/t/stall": {"headers": ct, "body": HTML},
                         "/t/big": {"headers": ct, "body": src}},
                 extra="xngin_res_body_max 1m;", agents_rules=[rules],
                 group_extra="send_queue 32m;")
    try:
        st, _, _, _ = raw_get(s.listen_port, "/t/stall")
        assert st == 200
        _one(s, "/t/stall")            # the agent stops reading now
        t0 = time.time()
        n = 12
        for _ in range(n):
            st, _, body, _ = raw_get(s.listen_port, "/t/big", timeout=15)
            assert st == 200 and body == src
        assert time.time() - t0 < 7.0   # all queued inside the stall
        g = group_stat(s)
        sent = g["tap_sent"] - 1
        assert sent >= 8, g
        assert g["tap_dropped"] == n - sent > 0, g
        q = g["agents"][0]["conns"][0]["out_bytes"]
        assert q <= 8 * MIB + MIB + 65536, q
        _, rs = _one(s, "/t/big", timeout=30, n=sent)
        assert len(rs) == sent, rs
        want = hashlib.sha256(src[:MIB]).hexdigest()
        for r in rs:
            assert r["len"] == MIB and r["last"] and r["trunc"], r
            assert r["sha"] == want and not r["aborted"], r
        assert s.agents[0].fresh_stats()["aborts"] == 0
        assert "signal" not in s.error_log()
    finally:
        be.close()


def _inspected_under_load(s, path, secs, size):
    """24 clients pull `path` (`size` bytes) while one client sends
    request-inspected requests in a row: (statuses, inspected count,
    median latency s, failed pulls)"""
    stop = time.time() + secs
    bad = []

    def pull():
        while time.time() < stop:
            try:
                st, _, body, _ = raw_get(s.listen_port, path, timeout=10)
                if st != 200 or len(body) != size:
                    bad.append((st, len(body)))
            except OSError as e:
                bad.append(repr(e))
    th = [threading.Thread(target=pull) for _ in range(24)]
    for t in th:
        t.start()
    time.sleep(1.0)
    sts, lat = {}, []
    while time.time() < stop - 0.5:
        st, _, _, el = raw_get(s.listen_port, "/x", timeout=5)
        sts[st] = sts.get(st, 0) + 1
        lat.append(el)
    for t in th:
        t.join()
    lat.sort()
    return sts, len(lat), lat[len(lat) // 2], bad


# serial: the off and tap phases run one after the other, so other xdist
# workers' load landing on one phase skews the latency compare
@pytest.mark.serial
@pytest.mark.parametrize("groups", ["shared", "separate"])
def test_tap_load_leaves_request_inspection_alone(stack, groups):
    """taps on the group that also inspects requests (default 50ms
    timeout, fail close) add no 503 and no latency to request
    inspection: tap frames queue behind request frames.  Baseline: the
    same load from an `xngin_response off` location"""
    big = bytes(range(256)) * 4096         # 1 MiB
    be = Backend({"/big": {"headers": {"Content-Type": "text/html"},
                           "body": big, "chunk": 65536}})
    rg = ("xngin_group req;" if groups == "shared"
          else "xngin_response_group resp;")
    loc = ("location /%s/ { xngin_enable off; %s xngin_response %s; "
           "xngin_res_body_max 1m; proxy_pass http://127.0.0.1:%d/big; }\n")
    try:
        s = stack(agents_rules=[ALLOW, ALLOW], timeout="50ms", fail="close",
                  extra_groups={"req": [0], "resp": [1]},
                  loc_group="xngin_group req;",
                  loc_blocks=(loc % ("off", rg, "off", be.port)
                              + loc % ("tap", rg, "async", be.port)
                              + "location = /status { xngin_status; }\n")
                  ).start()
        off, n_off, lat_off, bad = _inspected_under_load(s, "/off/", 5,
                                                         len(big))
        assert bad == [], bad[:5]
        tap, n_tap, lat_tap, bad = _inspected_under_load(s, "/tap/", 5,
                                                         len(big))
        assert bad == [], bad[:5]
        g = group_stat(s, "req" if groups == "shared" else "resp")
        assert g["tap_sent"] > 0, g
        bad_off = n_off - off.get(200, 0)
        bad_tap = n_tap - tap.get(200, 0)
        # the baseline itself must inspect, or the compare proves nothing
        assert n_off >= 20 and bad_off <= max(2, n_off // 20), (off, g)
        assert n_tap >= 20 and bad_tap <= bad_off + max(2, n_tap // 20), (
            off, tap, g)
        # under ASan the worker's CPU, not the queue, sets the latency
        # (both group layouts slow down alike); the 503 counts above
        # still catch request frames stuck behind tap frames
        if "ASAN_OPTIONS" not in os.environ:
            assert lat_tap <= 2 * lat_off + 0.02, (lat_off, lat_tap, off,
                                                   tap)
    finally:
        be.close()


@pytest.mark.parametrize("agent", ["unix", "tcp", "tls", "tls-tcp"])
def test_tap_backlog_request_frames_keep_framing(stack, agent):
    """request frames queued while a tap backlog waits on a stalled
    agent go ahead of it at frame boundaries (behind a half-written tap
    frame or a pending TLS record): every request gets its verdict within
    the step timeout, and every tap arrives whole on the same conn.  TCP:
    the agent's small window drains slowly, so tap bytes the socket took
    ahead of the requests would hold them past the step timeout"""
    tcp = agent in ("tcp", "tls-tcp")
    src = _b64((128 if tcp else 400) * 1024)
    rules = dict(ALLOW, rcvbuf=4096, res_rules=[{
        "match": {"uri_contains": "/t/stall"},
        "behavior": {"stall_ms": 2500}}])
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {"/t/stall": {"headers": ct, "body": HTML},
                         "/t/big": {"headers": ct, "body": src}},
                 extra="xngin_res_body_max 1m;", agents_rules=[rules],
                 timeout="8s", tcp_agents=tcp,
                 mtls=agent.startswith("tls"))
    try:
        assert raw_get(s.listen_port, "/t/stall")[0] == 200
        _one(s, "/t/stall")            # the agent stops reading now
        n = 6
        for _ in range(n):
            st, _, body, _ = raw_get(s.listen_port, "/t/big")
            assert st == 200 and body == src
        res = []

        def inspected():
            res.append(raw_get(s.listen_port, "/x", timeout=30)[0])
        th = [threading.Thread(target=inspected) for _ in range(8)]
        for t in th:
            t.start()
            time.sleep(0.05)
        for t in th:
            t.join()
        assert res == [200] * 8, (res, s.access_log()[-600:])
        assert "err=timeout" not in s.access_log(), s.access_log()[-600:]
        _, rs = _one(s, "/t/big", timeout=30, n=n)
        want = hashlib.sha256(src).hexdigest()
        assert len(rs) == n, rs
        for r in rs:
            assert r["len"] == len(src) and r["last"], r
            assert r["sha"] == want and not r["aborted"], r
        # one engine conn, never recycled: the stub's accept count would
        # also count a stray connect to its port
        a = s.agents[0].fresh_stats()
        assert a["hellos"] == 1 and a["aborts"] == 0, a
        assert "closing" not in s.error_log(), s.error_log()[-600:]
        assert group_stat(s)["tap_dropped"] == 0
    finally:
        be.close()


def test_tap_tls_agent_queue_drains(stack):
    """over TLS (TCP) a write that carries a whole batch ending mid-frame
    leaves the socket writable: the engine keeps writing instead of
    waiting for a write event that never comes, so a tap far larger
    than one TLS record reaches an agent that reads freely at once"""
    src = _b64(2 * MIB)
    be, s = _tap(stack, {"/t/big": {"headers": {"Content-Type":
                                                "text/html"},
                                    "body": src, "chunk": 65536}},
                 extra="xngin_res_body_max 2m;", mtls=True,
                 tcp_agents=True)
    try:
        t0 = time.monotonic()
        assert raw_get(s.listen_port, "/t/big")[2] == src
        _, rs = _one(s, "/t/big", timeout=20)
        assert time.monotonic() - t0 < 6, rs
        assert len(rs) == 1 and rs[0]["last"], rs
        assert rs[0]["len"] == len(src) and not rs[0]["trunc"], rs
        assert rs[0]["sha"] == hashlib.sha256(src).hexdigest()
    finally:
        be.close()


@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_tap_backlog_request_bodies_keep_framing(stack, mode):
    """request bodies of two frames each (borrowed from the request
    pool) queued while a tap backlog waits on a stalled agent go ahead
    of it at frame boundaries; with xngin_mode async the requests
    finish first and their queued frames are copied out of the request
    pool in place.  Every body and every tap still arrives whole on the
    one conn"""
    src = _b64(400 * 1024)
    body = _b64(2 * FRAME + 1000)
    # the tail of the second BODY frame decides: a desynced or reordered
    # body would miss it
    rules = dict(ALLOW, rcvbuf=4096, rules=[{
        "match": {"body_contains": body[-40:].decode()},
        "verdict": {"action": "deny", "status": 403}}], res_rules=[{
        "match": {"uri_contains": "/t/stall"},
        "behavior": {"stall_ms": 2500}}])
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {"/t/stall": {"headers": ct, "body": HTML},
                         "/t/big": {"headers": ct, "body": src}},
                 extra="xngin_res_body_max 1m;", agents_rules=[rules],
                 timeout="8s", loc_extra=f"xngin_mode {mode}; "
                 "xngin_body_inspect on;")
    req = (b"POST /x HTTP/1.1\r\nHost: example.test\r\n"
           b"Content-Type: text/plain\r\nConnection: close\r\n"
           b"Content-Length: %d\r\n\r\n" % len(body) + body)
    try:
        assert raw_get(s.listen_port, "/t/stall")[0] == 200
        _one(s, "/t/stall")            # the agent stops reading now
        n = 6
        for _ in range(n):
            st, _, got, _ = raw_get(s.listen_port, "/t/big")
            assert st == 200 and got == src
        res = []

        def post():
            w, eof, _ = raw_exchange(s.listen_port, req, timeout=30)
            res.append(w.split(b" ", 2)[1] if eof else w[:100])
        th = [threading.Thread(target=post) for _ in range(8)]
        for t in th:
            t.start()
            time.sleep(0.05)
        for t in th:
            t.join()
        # blocking: every body reached the agent whole (deny); async:
        # the requests never waited
        want_st = b"403" if mode == "blocking" else b"200"
        assert res == [want_st] * 8, (res, s.access_log()[-600:])
        _, rs = _one(s, "/t/big", timeout=30, n=n)
        want = hashlib.sha256(src).hexdigest()
        assert len(rs) == n, rs
        for r in rs:
            assert r["len"] == len(src) and r["last"], r
            assert r["sha"] == want and not r["aborted"], r
        # async: the agent still matched every body (its verdicts go
        # unused)
        # (the stalling /t/stall tap gets none)
        st = wait_stats(s.agents[0], lambda x: x["verdicts"] >= 8 + n)
        assert st["notifies"] == 9 + n and st["verdicts"] == 8 + n, st
        assert st["conns"] == 1 and st["aborts"] == 0, st
        assert "closing" not in s.error_log(), s.error_log()[-600:]
    finally:
        be.close()


def test_tap_size_fields_uint64(stack):
    """content-length and body-len are always UINT64: a declared length
    over 4 GiB does not overflow and a small one gets the same tag"""
    big = 5 * 1024 ** 3
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {
        "/t/h": {"headers": dict(ct, **{"Content-Length": str(big)}),
                 "mode": "close", "body": HTML, "cut": len(HTML)},
        "/t/p": {"headers": ct, "body": HTML}})
    try:
        raw_get(s.listen_port, "/t/h", timeout=2)
        assert raw_get(s.listen_port, "/t/p")[0] == 200
        _one(s, "/t/h")
        _, (p,) = _one(s, "/t/p")
        (h,) = res_streams(s.agents[0], "/t/h")
        assert h["content_length"] == big and h["body_len"] == big, h
        assert h["size_types"] == {"content-length": 6, "body-len": 6}, h
        assert p["content_length"] == p["body_len"] == len(HTML), p
        assert p["size_types"] == {"content-length": 6, "body-len": 6}, p
        assert s.agents[0].fresh_stats()["size_not_u64"] == 0
    finally:
        be.close()


def test_tap_log_vars_same_as_off(stack):
    """a tap alone decides nothing: every $xngin_* log variable reads
    as with xngin_response off; a tapped request that ran its request
    step keeps that step's values"""
    vs = ("action score reason error agent_rtt_us encode_us syscall_us "
          "agent_us cache agent").split()
    fmt = " ".join(f"{v}=$xngin_{v}" for v in vs)
    be = Backend({f"/{p}/a": {"headers": {"Content-Type": "text/html"},
                              "body": HTML} for p in ("o", "a", "r")})
    loc = ("location /{p}/ {{ xngin_enable {e}; xngin_group waf; "
           "xngin_response {m}; access_log logs/xv.log xv; "
           "proxy_pass http://127.0.0.1:%d; }}\n" % be.port)
    try:
        s = stack(agents_rules=[ALLOW],
                  main_extra=f"log_format xv '$uri {fmt}';",
                  loc_blocks=loc.format(p="o", e="off", m="off")
                  + loc.format(p="a", e="off", m="async")
                  + loc.format(p="r", e="on", m="async")).start()
        for p in ("o", "a", "r"):
            assert raw_get(s.listen_port, f"/{p}/a")[2] == HTML
        _one(s, "/a/a")
        _one(s, "/r/a")
        lines = dict(l.split(" ", 1) for l in _wait_lines(s, "xv.log", 3))
        assert lines["/a/a"] == lines["/o/a"], lines
        assert "score=- " in lines["/a/a"] and "cache=- " in lines["/a/a"]
        r = dict(kv.split("=", 1) for kv in lines["/r/a"].split())
        assert r["action"] == "allow" and r["score"] != "-", r
        assert r["cache"] != "-" and r["agent"] != "-", r
    finally:
        be.close()


def test_tap_vars_and_key_leave_log_as_off(stack):
    """a tap evaluates xngin_var values and the group's balance key in
    the header filter; variables nginx caches then must not reach the
    access log with header-time values: a map over a header add_header
    sets later logs the same with xngin_response off and async"""
    be = Backend({f"/{p}/a": {"headers": {"Content-Type": "text/html"},
                              "body": HTML} for p in ("o", "a")})
    loc = ("location /{p}/ {{ xngin_group waf; xngin_response {m}; "
           "xngin_var late $late; add_header X-Late yes; "
           "access_log logs/lv.log lv; "
           "proxy_pass http://127.0.0.1:%d; }}\n" % be.port)
    try:
        s = stack(agents_rules=[ALLOW], group_extra="balance hash $lk;",
                  main_extra=(
                      "map $sent_http_x_late $late { '' none; "
                      "default $sent_http_x_late; }\n"
                      "map $sent_http_x_late $lk { '' none; "
                      "default $sent_http_x_late; }\n"
                      "log_format lv '$uri $late $lk';"),
                  loc_blocks=loc.format(p="o", m="off")
                  + loc.format(p="a", m="async")).start()
        for p in ("o", "a"):
            assert raw_get(s.listen_port, f"/{p}/a")[2] == HTML
        _, (r,) = _one(s, "/a/a")
        assert r["last"] and "vars" in r["keys"], r
        lines = dict(l.split(" ", 1) for l in _wait_lines(s, "lv.log", 2))
        assert lines["/o/a"] == "yes yes", lines
        assert lines["/a/a"] == lines["/o/a"], lines
    finally:
        be.close()


def test_tap_keeps_request_id(stack):
    """$request_id is generated once per request: in a location without
    a request step, the tap's NOTIFY var, the add_header value and the
    access log carry the same id"""
    be = Backend({"/rid/a": {"headers": {"Content-Type": "text/html"},
                             "body": HTML}})
    try:
        s = stack(agents_rules=[ALLOW],
                  main_extra="log_format rid '$uri $request_id';",
                  loc_blocks=(
                      "location /rid/ { xngin_response async; "
                      "xngin_response_group waf; xngin_var rid $request_id; "
                      "add_header X-Rid $request_id; "
                      "access_log logs/rid.log rid; "
                      f"proxy_pass http://127.0.0.1:{be.port}; }}\n")).start()
        st, hdrs, body, _ = raw_get(s.listen_port, "/rid/a")
        assert st == 200 and body == HTML
        rid = hdrs.get("x-rid", "")
        assert len(rid) == 32 and int(rid, 16) >= 0, hdrs
        stats, (r,) = _one(s, "/rid/a")
        assert r["last"] and "vars" in r["keys"], r
        assert stats["notifies"] == stats["res_notifies"] == 1, stats
        lr = stats["last_response"]
        assert lr["uri"] == "/rid/a", lr
        assert dict(lr["kvs"]["vars"]).get("rid") == rid, (lr, rid)
        assert _wait_lines(s, "rid.log", 1) == [f"/rid/a {rid}"]
    finally:
        be.close()


def test_tap_var_map_leaves_location_captures(stack):
    """a regex map the tap evaluates (xngin_var) runs a match of its
    own: the regex location's $1, read later by add_header and logged
    through that header, stays what xngin_response off gives"""
    be = Backend({f"/{p}/rx/part": {"headers": {"Content-Type":
                                                "text/html"},
                                    "body": HTML} for p in ("o", "a")})
    loc = ("location ~ ^/{p}/rx/(.+)$ {{ xngin_group waf; "
           "xngin_response {m}; xngin_var m $rxm; add_header X-Part $1; "
           "access_log logs/rx.log rx; "
           "proxy_pass http://127.0.0.1:%d; }}\n" % be.port)
    try:
        s = stack(agents_rules=[ALLOW], main_extra=(
                      "map $uri $rxm { ~^/(.)/(rx)/ $2; default no; }\n"
                      "log_format rx '$uri $sent_http_x_part';"),
                  loc_blocks=loc.format(p="o", m="off")
                  + loc.format(p="a", m="async")
                  + "location = /status { xngin_status; }\n").start()
        got = {}
        for p in ("o", "a"):
            st, hdrs, body, _ = raw_get(s.listen_port, f"/{p}/rx/part")
            assert st == 200 and body == HTML
            got[p] = hdrs.get("x-part")
        assert got == {"o": "part", "a": "part"}, got
        stats, (r,) = _one(s, "/a/rx/part")
        assert r["last"], r
        assert dict(stats["last_response"]["kvs"]["vars"]).get("m") == "rx"
        lines = _wait_lines(s, "rx.log", 2)
        assert lines == ["/o/rx/part part", "/a/rx/part part"], lines
    finally:
        be.close()


@pytest.mark.skipif(not HAVE_SLICE, reason="nginx without slice module")
def test_tap_skips_sliced_responses(stack, tmp_path):
    """slices after the first arrive as subrequests the tap never sees,
    so a sliced response is not tapped (as hold bypasses it), with one
    warning; the same file unsliced is tapped whole"""
    d = tmp_path / "www"
    d.mkdir()
    data = bytes(range(256)) * 16
    (d / "f.html").write_bytes(data)
    p = free_port()
    s = stack(agents_rules=[ALLOW], server_blocks=(
        f"server {{ listen 127.0.0.1:{p}; access_log off; "
        f"location / {{ root {d}; }} }}"), loc_blocks=(
        "location /sl/ { xngin_group waf; xngin_response async; "
        "xngin_res_body_max 3000; slice 1024; "
        "proxy_set_header Range $slice_range; "
        f"proxy_pass http://127.0.0.1:{p}/; }}\n"
        "location /un/ { xngin_group waf; xngin_response async; "
        f"proxy_pass http://127.0.0.1:{p}/; }}\n"
        "location = /status { xngin_status; }\n")).start()
    for _ in range(2):
        st, _, body, _ = raw_get(s.listen_port, "/sl/f.html")
        assert st == 200 and body == data
    assert raw_get(s.listen_port, "/un/f.html")[2] == data
    # one agent conn: a tap of a sliced response would have come in
    # before the /un/ stream
    _, (r,) = _one(s, "/un/f.html")
    assert r["len"] == len(data) and r["last"] and not r["trunc"], r
    assert res_streams(s.agents[0], "/sl/") == []
    g = group_stat(s)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g
    assert s.error_log().count("sliced responses bypass") == 1


@pytest.mark.parametrize("ep", ["", "error_page 416 /e416.html;"])
def test_tap_status_set_below_the_tap(stack, tmp_path, ep):
    """an unsatisfiable Range on a static file: nginx's range filter,
    which runs after the tap's header filter, turns the 200 into a 416
    answer — the agent sees one stream with status 416 and the page the
    client gets (nginx's or the error_page one), no stream for the 200
    and no ABORT"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "f.html").write_bytes(b"F" * 100)
    (d / "e416.html").write_bytes(b"CUSTOM416")
    s = stack(agents_rules=[ALLOW], loc_blocks=(
        f"location = /e416.html {{ root {d}; xngin_group waf; "
        "xngin_response async; }\n"
        f"location /f {{ root {d}; xngin_group waf; "
        f"xngin_response async; {ep} }}\n"
        "location = /status { xngin_status; }\n")).start()
    st, _, body, _ = raw_get(s.listen_port, "/f.html",
                             headers={"Range": "bytes=500-600"})
    assert st == 416
    assert (body == b"CUSTOM416") if ep else (b"416" in body)
    _one(s, "/f.html")
    (r,) = res_streams(s.agents[0])
    assert r["status"] == 416 and r["last"] and not r["aborted"], r
    assert r["len"] == len(body), r
    assert r["sha"] == hashlib.sha256(body).hexdigest(), r
    assert s.agents[0].fresh_stats()["aborts"] == 0
    g = group_stat(s)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g


def test_tap_backlog_keeps_the_conn(stack):
    """a tap backlog the agent reads slowly but steadily keeps the send
    queue non-empty for longer than the 30 s drain timeout; requests
    still get through ahead of it, so the conn is not recycled and the
    inspected requests on it keep getting verdicts"""
    src = _b64(256 * 1024)
    rules = dict(ALLOW, rcvbuf=4096, read_bps=300_000)
    # two missed pongs recycle the conn: the agent must read through the
    # buffered tap bytes (a few 100 KiB) to each PING within 2 x
    # ping_interval, which a loaded runner's throttled reader may not
    # do in 3 s
    be, s = _tap(stack, {"/t/big": {"headers": {"Content-Type": "text/html"},
                                    "body": src}},
                 extra="xngin_res_body_max 256k;", agents_rules=[rules],
                 timeout="10s", group_extra="ping_interval 5s;")
    # the drain check runs on the ping tick: keep the backlog until a
    # tick has come after it turned 30 s old
    need = 30 + 5 + 0.5
    stop = time.monotonic() + 50
    pulled = []

    def puller():
        while time.monotonic() < stop:
            pulled.append(raw_get(s.listen_port, "/t/big",
                                  timeout=15)[0])
    th = [threading.Thread(target=puller) for _ in range(2)]
    try:
        for t in th:
            t.start()
        res, run, longest = [], None, 0.0
        while time.monotonic() < stop and longest <= need:
            res.append(raw_get(s.listen_port, "/x", timeout=15)[0])
            now = time.monotonic()
            q = group_stat(s)["agents"][0]["conns"][0]["out_bytes"]
            run = (run or now) if q else None
            longest = max(longest, now - run) if run else longest
            time.sleep(0.5)
        stop = 0
        for t in th:
            t.join()
        g = group_stat(s)
        assert g["tap_dropped"] > 0, g      # the backlog stayed full
        assert "closing" not in s.error_log(), s.error_log()[-600:]
        # the queue was never seen empty for longer than the 30 s drain
        # timeout plus a tick
        assert longest > need, longest
        assert set(pulled) == {200}
        assert res and set(res) == {200}, (res, s.access_log()[-600:])
        assert "send queue stalled" not in s.error_log()
        assert s.agents[0].fresh_stats()["conns"] == 1
    finally:
        stop = 0
        for t in th:
            t.join()
        be.close()


def test_tap_backlog_on_stalled_agent_recycled(stack):
    """an agent that stops reading with only tap frames queued still
    has its conn recycled: by missed pongs, not the drain timeout"""
    rules = dict(ALLOW, rcvbuf=4096, res_rules=[{
        "match": {"uri_contains": "/t/stall"}, "behavior": {"stall": True}}])
    ct = {"Content-Type": "text/html"}
    src = _b64(256 * 1024)
    be, s = _tap(stack, {"/t/stall": {"headers": ct, "body": HTML},
                         "/t/big": {"headers": ct, "body": src}},
                 extra="xngin_res_body_max 256k;", agents_rules=[rules],
                 group_extra="ping_interval 1s;")
    try:
        assert raw_get(s.listen_port, "/t/stall")[0] == 200
        _one(s, "/t/stall")            # the agent stops reading now
        for _ in range(4):
            assert raw_get(s.listen_port, "/t/big")[2] == src
        t0 = time.monotonic()
        while "missed pongs" not in s.error_log():
            assert time.monotonic() - t0 < 10, s.error_log()[-600:]
            time.sleep(0.2)
        assert "send queue stalled" not in s.error_log()
        st = wait_stats(s.agents[0], lambda x: x["conns"] >= 2)
        assert st["conns"] >= 2, st
        # the new conn carries taps again
        n = sum(r["last"] or r["aborted"]
                for r in res_streams(s.agents[0], "/t/big"))
        assert raw_get(s.listen_port, "/t/big")[2] == src
        _, rs = _one(s, "/t/big", n=n + 1)
        r = rs[-1]
        assert r["last"] and r["len"] == len(src), r
        assert r["sha"] == hashlib.sha256(src).hexdigest(), r
    finally:
        be.close()


@pytest.mark.parametrize("agent", ["tls", "tcp"])
def test_tap_backlog_ping_keeps_framing(stack, agent):
    """keepalive PINGs queued while the agent is stalled behind a tap
    backlog go in at a frame boundary — after a half-written frame and
    after the bytes of a TLS record awaiting its retry — so the conn
    survives the stall and every tap arrives whole"""
    src = _b64((128 if agent == "tcp" else 400) * 1024)
    # the stall spans a PING tick; two missed pongs close the conn, so
    # the PONG must come back within 2 x ping_interval of that tick:
    # 1.8 s left after the stall for the agent to read up to the PING
    rules = dict(ALLOW, rcvbuf=4096, res_rules=[{
        "match": {"uri_contains": "/t/stall"},
        "behavior": {"stall_ms": 2200}}])
    ct = {"Content-Type": "text/html"}
    be, s = _tap(stack, {"/t/stall": {"headers": ct, "body": HTML},
                         "/t/big": {"headers": ct, "body": src}},
                 extra="xngin_res_body_max 1m;", agents_rules=[rules],
                 group_extra="ping_interval 2s;", mtls=agent == "tls",
                 tcp_agents=agent == "tcp")
    try:
        for n in (4, 8, 12):
            pings = s.agents[0].fresh_stats()["pings"]
            assert raw_get(s.listen_port, "/t/stall")[0] == 200
            _one(s, "/t/stall", n=n // 4)   # the agent stops reading now
            for _ in range(4):
                assert raw_get(s.listen_port, "/t/big")[2] == src
            _, rs = _one(s, "/t/big", timeout=30, n=n)
            st = wait_stats(s.agents[0], lambda x: x["pings"] > pings)
            assert st["pings"] > pings, (pings, st)
        want = hashlib.sha256(src).hexdigest()
        assert len(rs) == 12, rs
        for r in rs:
            assert r["len"] == len(src) and r["last"], r
            assert r["sha"] == want and not r["aborted"], r
        assert st["conns"] == 1 and st["aborts"] == 0, st
        assert "closing" not in s.error_log(), s.error_log()[-600:]
    finally:
        be.close()


@pytest.mark.parametrize("ms,hold", [(1, False), (2, False), (3, False),
                                     (2, True)])
def test_tap_only_group_uses_every_stream(stack, ms, hold):
    """a group no location uses for request inspection or hold leaves
    no streams to reserve: taps take every stream, so max-streams 1
    still taps (one at a time) and 2 or 3 take two concurrent taps.  A
    location holding responses for that group keeps half the streams
    for the hold again"""
    ct = {"Content-Type": "text/html"}
    src = HTML * 20
    be = Backend({"/r/p": {"headers": ct, "body": HTML},
                  "/r/slow": {"headers": ct, "body": src, "chunk": 256,
                              "pace": 0.25}})
    try:
        s = stack(agents_rules=[ALLOW, dict(ALLOW, max_streams=ms)],
                  extra_groups={"taps": [1]}, loc_blocks=(
                      "location /r/ { xngin_response async; "
                      "xngin_response_group taps; "
                      f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
                      + ("location /h/ { xngin_enable on; xngin_group waf; "
                         "xngin_response on; xngin_response_group taps; "
                         f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
                         if hold else "")
                      + "location = /status { xngin_status; }\n")).start()
        for _ in range(3):
            assert raw_get(s.listen_port, "/r/p")[2] == HTML
        assert group_stat(s, "taps")["tap_sent"] == 3
        out = {}
        t = threading.Thread(target=lambda: out.update(
            r=raw_get(s.listen_port, "/r/slow", timeout=10)))
        t.start()
        time.sleep(0.5)                 # /r/slow is mid-body now (~1.5 s)
        assert raw_get(s.listen_port, "/r/p")[2] == HTML
        t.join()
        assert out["r"][2] == src
        g = group_stat(s, "taps")
        half = ms == 1 or hold
        assert g["tap_sent"] == (4 if half else 5), g
        assert g["tap_dropped"] == (1 if half else 0), g
        assert s.request("/")[0] == 200     # request inspection: waf
    finally:
        be.close()


@pytest.mark.parametrize("group", ["taps", "shared"])
def test_tap_only_group_uses_the_whole_send_queue(stack, group):
    """a group no location uses for request inspection or hold leaves
    its taps the whole send queue: behind a stalled agent a 1.5 MiB tap
    fits a 2m send_queue whole.  On a group that also inspects requests
    the same tap stops LAST|TRUNCATED at half the mark.  There the
    body is 3 MiB: the kernel takes part of the queue into the socket
    buffers, so a body just over the mark could still fit whole"""
    src = _b64(3 * MIB // 2 if group == "taps" else 3 * MIB)
    rules = dict(ALLOW, rcvbuf=1024, res_rules=[{
        "match": {"uri_contains": "/r/stall"},
        # the whole /r/big tap must be queued while the agent still
        # stalls, or it drains and fits whole; 3 s was too short on a
        # loaded CI runner
        "behavior": {"stall_ms": 10000}}])
    ct = {"Content-Type": "text/html"}
    be = Backend({"/r/stall": {"headers": ct, "body": HTML},
                  "/r/big": {"headers": ct, "body": src}})
    sq = "send_queue 2m;"
    if group == "taps":
        kw = dict(agents_rules=[ALLOW, rules],
                  extra_groups={"taps": {"servers": [1], "extra": sq}})
        g, a = "taps", 1
    else:
        kw = dict(agents_rules=[rules], group_extra=sq)
        g, a = "waf", 0
    try:
        s = stack(**kw, loc_blocks=(
            f"location /r/ {{ xngin_response async; "
            f"xngin_response_group {g}; xngin_res_body_max 4m; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            "location = /status { xngin_status; }\n")).start()
        assert raw_get(s.listen_port, "/r/stall")[0] == 200
        wait_stats(s.agents[a], lambda x: any(
            "/r/stall" in (r.get("uri") or "") and r["last"]
            for r in x["res_streams"]))     # the agent stops reading now
        st, _, body, _ = raw_get(s.listen_port, "/r/big", timeout=10)
        assert st == 200 and body == src
        st = wait_stats(s.agents[a], lambda x: any(
            "/r/big" in (r.get("uri") or "") and (r["last"] or r["aborted"])
            for r in x["res_streams"]), 30)
        (r,) = [r for r in st["res_streams"]
                if "/r/big" in (r.get("uri") or "")]
        assert r["last"] and not r["aborted"], r
        assert r["sha"] == hashlib.sha256(src[:r["len"]]).hexdigest(), r
        gs = group_stat(s, g)
        assert gs["tap_sent"] == 2 and gs["tap_dropped"] == 0, gs
        if group == "taps":
            assert r["len"] == len(src) and not r["trunc"], r
            assert gs["tap_trunc"] == 0, gs
        else:
            assert r["trunc"] and 0 < r["len"] < len(src), r
            assert gs["tap_trunc"] == 1, gs
    finally:
        be.close()


# ---- a tap that ends without LAST, a flush without queue room, a
# ---- declared length over many body-filter calls

def _tap_counts(s):
    g = group_stat(s)
    return {k: g[k] for k in ("tap_sent", "tap_trunc", "tap_dropped")}


def _conn_streams(s):
    return [c["streams"] for c in group_stat(s)["agents"][0]["conns"]]


def _no_stray_frames(st):
    """no BODY or ABORT reached the agent after its stream ended (LAST
    or ABORT): the stub pops a stream at either"""
    assert st["orphan_bodies"] == 0 and st["orphan_aborts"] == 0, st


def _next_tap_works(s, uri, body, frame=FRAME):
    """a later tap on the same (only) conn completes"""
    st, _, got, _ = raw_get(s.listen_port, uri)
    assert st == 200 and got == body
    _, rs = _one(s, uri)
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["last"] and r["lasts"] == 1 and not r["trunc"], r
    assert r["len"] == len(body), r
    assert r["sha"] == hashlib.sha256(body).hexdigest(), r
    assert r["max_payload"] <= frame, r


def _prefix_ok(r, src):
    """the agent's bytes are the body's first r["len"] bytes, in order
    (the stub logs no digest for a stream without BODY frames)"""
    want = hashlib.sha256(src[:r["len"]]).hexdigest() if r["frames"] else ""
    assert r["sha"] == want, r


def _aborted(r, src):
    assert r["aborted"] and not r["last"] and r["lasts"] == 0, r
    assert not r["trunc"] and r["len"] < len(src), r
    _prefix_ok(r, src)


@pytest.mark.parametrize("how", ["client_gone", "client_gone_cached",
                                 "upstream_cut"])
def test_tap_abort_frees_the_stream(stack, tmp_path, how):
    """the request ends before the copy does: the agent gets ABORT, no
    LAST and no BODY after it, the engine waits for no verdict and the
    stream slot is freed, so the next tap on the one conn completes; the
    tap counts in tap_sent only.
    client_gone: the client closes mid-body.  upstream_cut: the upstream
    closes early.  client_gone_cached: the client closes mid-body with
    proxy_ignore_client_abort and proxy_cache, so nginx reads the
    upstream body to the end for the cache; the tap copies it from the
    upstream and ends LAST with the whole body at the request's end
    (once the client write fails nginx passes no more body down the
    filter chain, so no last buf comes)"""
    src = _big_html() * 4
    ct = {"Content-Type": "text/html"}
    extra, main = "xngin_res_body_max 4m;", ""
    route = {"headers": ct, "body": src, "chunk": 16384, "pace": 0.05}
    if how == "client_gone_cached":
        main = f"proxy_cache_path {tmp_path}/cache keys_zone=tc:1m;"
        extra += (" proxy_ignore_client_abort on; proxy_cache tc;"
                  " proxy_cache_valid 200 1m;")
    if how == "upstream_cut":
        route = {"headers": ct, "body": src, "cut": 30000}
    be, s = _tap(stack, {"/t/ab": route,
                         "/t/ok": {"headers": ct, "body": HTML}},
                 extra=extra, main_extra=main)
    try:
        if how == "upstream_cut":
            st, _, body, _ = raw_get(s.listen_port, "/t/ab")
            assert st == 200 and body == src[:len(body)]
        else:
            c = socket.socket()
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            c.connect(("127.0.0.1", s.listen_port))
            c.sendall(b"GET /t/ab HTTP/1.1\r\nHost: x\r\n\r\n")
            assert c.recv(1000).startswith(b"HTTP/1.1 200")
            time.sleep(0.3)
            c.close()
        stats, rs = _one(s, "/t/ab", timeout=15)
        assert len(rs) == 1, rs
        if how == "client_gone_cached":
            r = rs[0]
            assert r["last"] and r["lasts"] == 1 and not r["trunc"], r
            assert not r["aborted"] and r["len"] == len(src), r
            assert r["sha"] == hashlib.sha256(src).hexdigest(), r
            assert stats["aborts"] == 0 and stats["verdicts"] == 1, stats
        else:
            _aborted(rs[0], src)
            assert stats["aborts"] == 1 and stats["verdicts"] == 0, stats
        if how == "client_gone_cached":
            # read to the end for the cache (the backend logs the reply
            # after its last pace sleep, which may trail the ABORT)
            end = time.monotonic() + 5
            while "/t/ab" not in be.done and time.monotonic() < end:
                time.sleep(0.05)
            assert "/t/ab" in be.done
        assert _conn_streams(s) == [0]
        _next_tap_works(s, "/t/ok", HTML)
        # /t/ok's, at its LAST (and /t/ab's when it ended LAST); counted
        # when the stub answers /t/ok's LAST, maybe after the snapshot
        # _one() saw it in
        want = 1 + (how == "client_gone_cached")
        stats = wait_stats(s.agents[0], lambda x: x["verdicts"] >= want)
        assert stats["verdicts"] == want, stats
        _no_stray_frames(stats)
        assert _tap_counts(s) == {"tap_sent": 2, "tap_trunc": 0,
                                  "tap_dropped": 0}
        log = s.error_log()
        assert "alert" not in log and "signal" not in log, log[-600:]
    finally:
        be.close()


def test_tap_flush_without_queue_room_truncates(stack):
    """a flushed buf (proxy_buffering off) whose pending frame would take
    the send queue past the tap share ends the copy LAST|TRUNCATED and
    drops that frame.  send_queue 16k on a group that also inspects
    requests leaves taps 8k.  A tap stages only the bytes at hand, so
    each flush queues a frame of what came; with the agent not reading
    (a small rcvbuf, so the kernel cannot absorb the body) the queue
    soon passes the tap share.  The
    agent stops reading for a while after a primer request, and the
    LAST|TRUNCATED is still there when it reads again; the client gets
    every byte"""
    src = _big_html()
    ct = {"Content-Type": "text/html"}
    rules = dict(ALLOW, rcvbuf=1024, res_rules=[{"match": {"uri_contains": "/t/prime"},
                                    "behavior": {"stall_ms": 1500}}])
    be, s = _tap(stack, {"/t/prime": {"headers": ct, "body": HTML},
                         "/t/fl": {"headers": ct, "body": src,
                                   "mode": "chunked", "chunk": 8000,
                                   "pace": 0.02}},
                 extra="xngin_res_body_max 1m; proxy_buffering off;",
                 agents_rules=[rules], group_extra="send_queue 16k;")
    try:
        assert raw_get(s.listen_port, "/t/prime")[2] == HTML
        _one(s, "/t/prime")             # the agent stops reading now
        st, _, body, _ = raw_get(s.listen_port, "/t/fl")
        assert st == 200 and body == src
        stats, rs = _one(s, "/t/fl", timeout=8)
        assert len(rs) == 1, rs
        r = rs[0]
        assert r["last"] and r["trunc"] and r["lasts"] == 1, r
        assert not r["aborted"] and r["len"] < len(src), r
        _prefix_ok(r, src)
        assert stats["aborts"] == 0, stats
        _no_stray_frames(stats)
        assert _conn_streams(s) == [0]
        assert _tap_counts(s) == {"tap_sent": 2, "tap_trunc": 1,
                                  "tap_dropped": 0}
    finally:
        be.close()


@pytest.mark.parametrize("buffering", ["on", "off"])
def test_tap_declared_length_over_many_calls(stack, buffering):
    """a 400k Content-Length body from a slow upstream reaches the body
    filter over many calls, and the tap sizes each new frame from the
    declared remainder.  The agent gets every byte in order, in frames
    within max-frame-size (packed full when buffered: no flush bufs),
    and one LAST; the client gets the body byte-exact"""
    src = _big_html() * 2
    be, s = _tap(stack, {"/t/cl": {"headers": {"Content-Type": "text/html"},
                                   "body": src, "chunk": 5000,
                                   "pace": 0.01}},
                 extra=f"xngin_res_body_max 1m; proxy_buffering {buffering};"
                       " proxy_max_temp_file_size 0;")
    try:
        st, hdrs, body, _ = raw_get(s.listen_port, "/t/cl", timeout=10)
        assert st == 200 and body == src
        assert hdrs["content-length"] == str(len(src))
        stats, rs = _one(s, "/t/cl", timeout=8)
        assert len(rs) == 1, rs
        r = rs[0]
        assert r["body_len"] == r["content_length"] == len(src), r
        assert r["last"] and r["lasts"] == 1, r
        assert not r["trunc"] and not r["aborted"], r
        assert r["len"] == len(src), r
        assert r["sha"] == hashlib.sha256(src).hexdigest(), r
        assert r["max_payload"] <= FRAME, r
        full = -(-len(src) // FRAME)
        if buffering == "on":
            assert r["frames"] == full, r
        else:
            assert r["frames"] >= full, r
        assert stats["aborts"] == 0, stats
        _no_stray_frames(stats)
        assert _tap_counts(s) == {"tap_sent": 1, "tap_trunc": 0,
                                  "tap_dropped": 0}
    finally:
        be.close()
