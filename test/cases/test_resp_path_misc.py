"""Smaller response-path items (issue item 14): local responses, 103
Early Hints, internal hops, error_page, half-closed clients, response
outcome logging, HEAD round-trips and directive contexts."""

import subprocess

import pytest

import stacklib
from resp_path_util import (http_resp, raw_backend, raw_exchange,  # noqa
                            rules, wait_stat, xloc)
from resp_tap_util import wait_stats


def _get(path, method="GET", extra=""):
    return (f"{method} {path} HTTP/1.1\r\nHost: example.test\r\n{extra}"
            f"Connection: close\r\n\r\n").encode()


LOCAL_CASES = {
    # case -> (status, xngin_res_range mode or "", hop: "" none,
    # "error_page" from a proxied 404, "xaccel" from a proxied 206 to
    # the client's Range that carries X-Accel-Redirect)
    "200": (200, "", ""),
    "206_pass": (206, "pass", ""),
    "206_fail": (206, "fail", ""),
    "206_pass_after_upstream": (206, "pass", "error_page"),
    "206_pass_after_xaccel": (206, "pass", "xaccel"),
    "206_fail_after_xaccel": (206, "fail", "xaccel"),
}


@pytest.mark.parametrize("case", list(LOCAL_CASES))
def test_local_return_response_inspected(stack, raw_backend, case):
    """Item 14 / RP-24: SPEC 4.5 says nginx-generated (local) responses
    are inspected, but `return 200 "..."` (rewrite phase, before the
    access handler creates the ctx) gets no NOTIFY. After the fix: the
    response deny applies (403). A local `return 206` to a client
    Range is no upstream window: `xngin_res_range pass` or `fail` (with
    fail close) holds and inspects it too, also after an upstream's
    404 hopped to it, or an upstream's 206 to the client's Range whose
    X-Accel-Redirect hopped to it (nginx keeps r->upstream, finished,
    with its 206)"""
    status, mode, hop = LOCAL_CASES[case]
    r = rules(res_rules=[{"match": {"body_contains": "LEAK-MARKER-RP24"},
                          "verdict": {"action": "deny", "status": 403}}])
    extra = f"xngin_res_range {mode}; xngin_fail close;" if mode else ""
    ret = f'return {status} "LEAK-MARKER-RP24\\n";'
    if hop == "error_page":
        be = raw_backend({"/ret": http_resp(404, {}, b"gone")})
        blocks = (xloc("= /ret", f"proxy_intercept_errors on; "
                                 f"error_page 404 = @ret; "
                                 f"proxy_pass http://{be.addr};", extra)
                  + xloc("@ret", ret, extra))
    elif hop == "xaccel":
        be = raw_backend({"/ret": http_resp(206, {
            "Content-Type": "application/octet-stream",
            "Content-Range": "bytes 0-4/50",
            "X-Accel-Redirect": "@ret"}, b"UPSTR",
            reason="Partial Content")})
        blocks = (xloc("= /ret", f"proxy_pass http://{be.addr};", extra)
                  + xloc("@ret", ret, extra))
    else:
        blocks = xloc("= /ret", ret, extra)
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, body = s.request("/ret", headers={"Range": "bytes=0-4"})
    assert st == 403, (st, body)
    if hop == "xaccel":
        assert [("range" in h) for _, _, h in be.hits] == [True], be.hits


@pytest.mark.skipif(not stacklib.HAVE_EARLY_HINTS,
                    reason="no early hints in this server")
def test_early_hints_respect_res_hdr_unset(stack, raw_backend):
    """Item 14 / RP-25: upstream 103 Early Hints headers reach the client
    before the verdict and skip res-hdr-unset. After the fix: a header
    the response verdict unsets (x-leak) is not on the wire in the 103
    either (or the 103 is suppressed)."""
    resp = (b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n"
            b"X-Leak: s3cr3t-103\r\n\r\n"
            + http_resp(200, {"Content-Type": "text/plain",
                              "X-Leak": "s3cr3t-200"}, b"body\n"))
    be = raw_backend({"/eh": resp})
    r = rules(res_default={"action": "allow", "res_hdr_unset": ["x-leak"]})
    blocks = xloc("/eh", f"early_hints 1; proxy_pass http://{be.addr};")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/eh"))
    assert b"s3cr3t-200" not in wire          # the 200 is handled
    assert b"s3cr3t-103" not in wire, wire[:300]


def test_internal_off_keeps_response_inspection(stack):
    """Item 14 / RP-27: under `xngin_internal off` a try_files target
    silently loses response inspection. After the fix: the response
    deny still applies on the hop target (403); `off` only skips the
    request NOTIFY."""
    r = rules(res_default={"action": "deny", "status": 403})
    blocks = (xloc("/tf/", "try_files /__none /app;",
                   extra="xngin_internal off;")
              + xloc("= /app", "internal; proxy_pass http://backend;",
                     extra="xngin_internal off;"))
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, body = s.request("/tf/x")
    assert st == 403, (st, body[:60])


def test_try_files_hop_keeps_request_verdict_res_hdr_set(stack):
    """Item 14 / RP-29: the hop-1 request verdict's res-hdr-set is lost
    after a try_files hop (the ctx is wiped), while its hdr-set
    survives. After the fix: the response carries x-csp."""
    r = rules(req_rules=[{"match": {"header": {"x-hop1": "1"}},
                          "verdict": {"action": "allow",
                                      "res_hdr_set": {"x-csp": "none"}}}])
    blocks = ("location /tf/ { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; try_files /__none /app; }\n"
              "location = /app { internal; xngin_enable on; "
              "xngin_group waf; xngin_timeout 2s; "
              "xngin_header_exclude x-hop1; proxy_pass http://backend; }\n"
              "location /direct/ { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; proxy_pass http://backend; }\n")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, h, _ = s.request("/direct/x", headers={"x-hop1": "1"})
    assert st == 200 and h.get("x-csp") == "none"     # control
    st, h, _ = s.request("/tf/x", headers={"x-hop1": "1"})
    assert st == 200
    assert h.get("x-csp") == "none", h


def test_custom_error_page_under_xngin_location(stack, raw_backend):
    """Item 14 / RP-28: `error_page 403 /err/403` whose target is under
    an xngin location never renders for xngin's own deny: the hop
    NOTIFY repeats the original uri and is denied again. After the fix:
    403 with the custom page."""
    be = raw_backend({"/": http_resp(200, {"Content-Type": "text/plain"},
                                     b"CUSTOM-ERROR-PAGE\n")})
    r = rules(req_rules=[{"match": {"uri_contains": "/e/evil"},
                          "verdict": {"action": "deny", "status": 403}}])
    blocks = ("location /e/ { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; error_page 403 /err/403; "
              "proxy_pass http://backend; }\n"
              "location /err/ { xngin_enable on; xngin_group waf; "
              f"xngin_timeout 2s; proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, body = s.request("/e/evil")
    assert st == 403
    assert body == b"CUSTOM-ERROR-PAGE\n", body[:80]


def test_response_deny_honours_error_page(stack):
    """Item 14 / RP-23: a response-side deny without a body ignores
    error_page (empty 403 with the upstream Content-Type), unlike the
    request side. After the fix: 403 with the error_page content."""
    r = rules(res_default={"action": "deny", "status": 403})
    blocks = (xloc("/rd/", "error_page 403 /err403; "
                           "proxy_pass http://backend;")
              + 'location = /err403 { internal; '
                'return 200 "CUSTOM-ERROR-PAGE\\n"; }\n')
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, body = s.request("/rd/x")
    assert st == 403
    assert body == b"CUSTOM-ERROR-PAGE\n", body[:80]


def _half_closed(s, path, delay=0.0):
    buf, eof, t = raw_exchange(s.listen_port, _get(path), timeout=3.0,
                               shut_wr=True, shut_delay=delay)
    return buf


def test_half_closed_client_request_wait(stack):
    """Item 14 / RP-31: a client that half-closes after sending the
    request gets 499 during the request verdict wait even with
    proxy_ignore_client_abort on (stock: 200). After the fix: 200."""
    r = rules(req_rules=[{"match": {"uri_contains": "/pi/"},
                          "behavior": {"delay_ms": 300},
                          "verdict": {"action": "allow"}}])
    blocks = ("location /pi/ { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; proxy_ignore_client_abort on; "
              "proxy_pass http://backend; }\n")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf = _half_closed(s, "/pi/x")
    assert buf.startswith(b"HTTP/1.1 200"), (buf[:60], s.access_log())


def test_half_closed_client_response_hold(stack):
    """Item 14 / RP-31: same during the response hold: the request
    verdict is immediate, the client half-closes 300 ms later while the
    response verdict (delayed 800 ms) is pending. After the fix: 200."""
    r = rules(res_rules=[{"match": {}, "behavior": {"delay_ms": 800},
                          "verdict": {"action": "allow"}}])
    blocks = xloc("/pi/", "proxy_ignore_client_abort on; "
                          "proxy_pass http://backend;")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    buf = _half_closed(s, "/pi/x", delay=0.3)
    assert buf.startswith(b"HTTP/1.1 200"), (buf[:60], s.access_log())


def test_response_deny_logged_as_deny(stack):
    """Item 14 / RP-33: a response deny is logged `act=allow`
    ($xngin_action is set only on the request side). After the fix:
    the access log shows the deny (`act=deny`)."""
    r = rules(res_default={"action": "deny", "status": 403})
    s = stack(agents_rules=[r],
              loc_blocks=xloc("/ld/", "proxy_pass http://backend;")).start()
    st, _, _ = s.request("/ld/x")
    assert st == 403
    log = s.wait_log(lambda log: any(ln.startswith("403 ")
                                     for ln in log.splitlines()))
    line = [ln for ln in log.splitlines() if ln.startswith("403 ")][-1]
    assert "act=deny" in line, line


def test_head_no_response_round_trip(stack):
    """Item 14 / RP-33 (and item 3 fix): every HEAD costs a response
    NOTIFY although there is no body to inspect. After the fix: HEAD
    requests open no http-response stream."""
    s = stack(agents_rules=[rules()],
              loc_blocks=xloc("/hd/", "proxy_pass http://backend;")).start()
    for _ in range(2):
        buf, _, _ = raw_exchange(s.listen_port, _get("/hd/x", "HEAD"))
        assert buf.startswith(b"HTTP/1.1 200")
    # the request NOTIFYs prove the stats are flushed
    wait_stat(s.agents[0], "notifies", lambda v: (v or 0) >= 2)
    assert (s.agents[0].fresh_stats().get("res_notifies") or 0) == 0


def test_directives_allowed_in_server_context(stack):
    """Item 14 / RP-34: docs/multi-vhost.md shows xngin_enable /
    xngin_response in server{}, but they are location-only and fail
    `nginx -t`. After the fix (directives accept server/http context):
    the config tests OK. A docs-only fix will not turn this green."""
    s = stack(agents_rules=[rules()],
              srv_extra="xngin_enable on; xngin_group waf; "
                        "xngin_response on;")
    out = subprocess.run([stacklib.NGINX_BIN, "-t", "-c", s.conf,
                          "-p", s.root], capture_output=True, text=True,
                         timeout=10)
    assert out.returncode == 0, out.stderr


def test_held_notify_slim_under_reduced_frame_cap(stack, raw_backend):
    """a held (not tapped) response whose request carried 10 KB of
    headers, inspected by a response agent with an 8 KiB frame cap: the
    full response NOTIFY is over the cap, so the fast path gives its pkt
    back and the pool path queues the slim NOTIFY (no req-headers) for
    the hold. The agent decodes it and inspects the held body: an allow
    delivers the response, a body match denies it. A request with small
    headers keeps req-headers. The request step goes to an agent with
    the default 16 KiB cap: its NOTIFY carries the same headers and has
    no bulk field to drop"""
    resp = rules(res_rules=[{"match": {"body_contains": "SLIM-LEAK"},
                             "verdict": {"action": "deny", "status": 403}}],
                 hello_seq=[{"max_frame": 8192}] * 16)
    ok, leak = b"<html>slim ok</html>\n", b"<html>SLIM-LEAK</html>\n"
    rh = {"Content-Type": "text/html", "X-R": "r" * 600}
    be = raw_backend({"/h/ok": http_resp(200, rh, ok),
                      "/h/leak": http_resp(200, rh, leak)})
    loc = ("location /h/ { xngin_enable on; xngin_group areq; "
           "xngin_response on; xngin_response_group resp; "
           f"xngin_timeout 2s; proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[rules(), resp],
              extra_groups={"areq": [0], "resp": [1]},
              loc_blocks=loc).start()
    a = s.agents[1]
    big = {"X-A": "a" * 5000, "X-B": "b" * 5000}

    def streams(n):
        st = wait_stats(a, lambda x: sum(
            r["last"] for r in x["res_streams"]) >= n)
        return st, st["res_streams"]

    st, _, body = s.request("/h/ok", headers=big)
    assert (st, body) == (200, ok)
    _, (res,) = streams(1)
    conns = a.fresh_stats()["conns"]
    assert res["uri"] == "/h/ok" and res["status"] == 200, res
    assert not res["full_body"] and res["has_body"], res
    assert res["last"] and res["len"] == len(ok), res
    assert res["headers"]["x-r"] == ["r" * 600], res
    assert "req-headers" not in res["keys"], res

    st, _, _ = s.request("/h/leak", headers=big)
    assert st == 403
    _, rs = streams(2)
    assert rs[1]["uri"] == "/h/leak" and rs[1]["len"] == len(leak)
    assert "req-headers" not in rs[1]["keys"], rs[1]

    st, _, body = s.request("/h/ok", headers={"X-A": "a" * 100})
    assert (st, body) == (200, ok)
    stats, rs = streams(3)
    assert "req-headers" in rs[2]["keys"], rs[2]
    assert stats["notifies"] == stats["res_notifies"] == 3, stats
    assert stats["conns"] == conns, stats
    req = s.agents[0].fresh_stats()
    assert req["notifies"] == 3 and req.get("res_notifies", 0) == 0, req
