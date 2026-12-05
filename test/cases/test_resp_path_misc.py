"""Smaller response-path items (issue item 14): local responses, 103
Early Hints, internal hops, error_page, half-closed clients, response
outcome logging, HEAD round-trips and directive contexts."""

import subprocess

import pytest

import stacklib
from resp_path_util import (http_resp, raw_backend, raw_exchange,  # noqa
                            rules, wait_stat, xloc)


def _get(path, method="GET", extra=""):
    return (f"{method} {path} HTTP/1.1\r\nHost: example.test\r\n{extra}"
            f"Connection: close\r\n\r\n").encode()


def test_local_return_response_inspected(stack):
    """Item 14 / RP-24: SPEC 4.5 says nginx-generated (local) responses
    are inspected, but `return 200 "..."` (rewrite phase, before the
    access handler creates the ctx) gets no NOTIFY. After the fix: the
    response deny applies (403)."""
    r = rules(res_rules=[{"match": {"body_contains": "LEAK-MARKER-RP24"},
                          "verdict": {"action": "deny", "status": 403}}])
    blocks = xloc("= /ret", 'return 200 "LEAK-MARKER-RP24\\n";')
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, body = s.request("/ret")
    assert st == 403, (st, body)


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
    line = [ln for ln in s.access_log().splitlines()
            if ln.startswith("403 ")][-1]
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
    assert (s.agents[0].stats().get("res_notifies") or 0) == 0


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
