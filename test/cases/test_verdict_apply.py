"""Applying a verdict (issue 192): a header set replaces every copy of
the header, a verdict that is no deny leaves no page behind, a deny or
redirect decided during a chunked upload stands whatever the rest of
the upload adds, a response redirect sends one Location, and a step's
own timeout= bounds a streamed body to its end.

The memory failures of hdr-set and hdr-unset are in test_fault_req.py.
"""

import json
import socket
import time

import pytest

import stacklib
from resp_path_util import (chunk, http_resp, parse_head,  # noqa: F401
                            raw_backend, raw_exchange, rules,
                            split_responses, xloc)

CHAIN = {"extra_groups": {"s1": [0], "s2": [1]},
         "loc_group": "xngin_group s1; xngin_group s2;"}


def _capture(raw_backend):
    """a backend answering 200 that keeps every request it got"""
    got = []

    def h(c, req):
        got.append(req)
        c.sendall(http_resp(200, {"Content-Type": "text/plain"}, b"ok\n"))

    return raw_backend({"/": h}), got


def _values(req, name):
    return [v for k, v in req.lines if k == name]


def _get(port, path="/", headers=()):
    """(status, {lower name: [values]}, body) of a raw GET"""
    head = "".join(f"{k}: {v}\r\n" for k, v in headers)
    buf, _, _ = raw_exchange(port, (
        f"GET {path} HTTP/1.1\r\nHost: x\r\n{head}"
        f"Connection: close\r\n\r\n").encode())
    resps, tail = split_responses(buf)
    assert len(resps) == 1 and not tail, buf[:300]
    return resps[0]


def _healthy(s):
    log = s.error_log()
    assert "exited on signal" not in log
    assert "[alert]" not in log


# ---- hdr-set: every copy of a request header ----

# client copies of the name, spread over a list of this many headers: 3
# fits the first list part, 70 fills several (and the relocation map no
# longer fits the stack)
@pytest.mark.parametrize("pad", [0, 70])
@pytest.mark.parametrize("copies", [1, 2, 3])
def test_hdr_set_replaces_every_copy(stack, raw_backend, copies, pad):
    be, got = _capture(raw_backend)
    r = {"default": {"action": "allow", "hdr_set": {"X-Tenant": "acme"}},
         "rules": []}
    s = stack(agents_rules=[r], loc_blocks=(
        f"location /t/ {{ xngin_enable on; xngin_group waf; "
        f"proxy_set_header X-Seen $http_x_tenant; "
        f"proxy_pass http://{be.addr}; }}\n")).start()
    sent = [(f"X-Pad-{i}", str(i)) for i in range(pad)]
    for i in range(copies):
        # different spellings, first, last and in between
        sent.insert(i * len(sent) // max(copies - 1, 1),
                    (("X-Tenant", "x-tenant", "X-TENANT")[i], f"evil{i}"))
    st, _, _ = _get(s.listen_port, "/t/", sent)
    assert st == 200
    assert _values(got[0], "x-tenant") == ["acme"], got[0].lines
    assert _values(got[0], "x-seen") == ["acme"]
    # the others are all there, in the client's order
    assert [(k, v) for k, v in got[0].lines if k.startswith("x-pad-")] == \
        [(f"x-pad-{i}", str(i)) for i in range(pad)]
    _healthy(s)


def test_hdr_set_replaces_chained_header(stack, raw_backend):
    """X-Forwarded-For copies are chained from a headers_in slot, which
    $proxy_add_x_forwarded_for and $http_x_forwarded_for read: neither
    may still find a copy the client sent. Cookie the same way; a
    header next to them keeps its copies"""
    be, got = _capture(raw_backend)
    r = {"default": {"action": "allow",
                     "hdr_set": {"X-Forwarded-For": "192.0.2.7",
                                 "Cookie": "a=agent"}},
         "rules": []}
    s = stack(agents_rules=[r], loc_blocks=(
        f"location /t/ {{ xngin_enable on; xngin_group waf; "
        f"proxy_set_header X-Add $proxy_add_x_forwarded_for; "
        f"proxy_set_header X-Var $http_x_forwarded_for; "
        f"proxy_set_header X-Cookie $http_cookie; "
        f"proxy_pass http://{be.addr}; }}\n")).start()
    st, _, _ = _get(s.listen_port, "/t/", [
        ("X-Forwarded-For", "198.51.100.1"), ("X-Multi", "1"),
        ("Cookie", "a=1"), ("X-Forwarded-For", "198.51.100.2"),
        ("X-Multi", "2"), ("Cookie", "b=2"),
        ("X-Forwarded-For", "198.51.100.3")])
    assert st == 200
    assert _values(got[0], "x-forwarded-for") == ["192.0.2.7"]
    assert _values(got[0], "x-add") == ["192.0.2.7, 127.0.0.1"]
    assert _values(got[0], "x-var") == ["192.0.2.7"]
    assert _values(got[0], "cookie") == ["a=agent"]
    assert _values(got[0], "x-cookie") == ["a=agent"]
    assert _values(got[0], "x-multi") == ["1", "2"]
    _healthy(s)


# ---- res-hdr-set: every copy of a response header ----

def _res_stack(stack, raw_backend, side, up_hdrs, verdict):
    """`/u/` proxies an upstream sending up_hdrs; the request verdict
    (side "request", nothing held) or the held response's carries
    *verdict*"""
    be = raw_backend({"/": http_resp(200, up_hdrs, b"payload\n")})
    v = dict({"action": "allow"}, **verdict)
    r = rules(default=v) if side == "request" else rules(res_default=v)
    resp = "off" if side == "request" else "on"
    return stack(agents_rules=[r], loc_blocks=(
        f"location /u/ {{ xngin_enable on; xngin_group waf; "
        f"xngin_response {resp}; add_header X-Cc $sent_http_cache_control; "
        f"proxy_pass http://{be.addr}/; }}\n")).start()


@pytest.mark.parametrize("side", ["request", "response"])
def test_res_hdr_set_replaces_every_copy(stack, raw_backend, side):
    """a header nginx has no slot for (X-Frame-Options) and one whose
    copies it chains from a slot (Cache-Control, read back through
    $sent_http_cache_control); an unrelated repeated header stays"""
    s = _res_stack(stack, raw_backend, side,
                   {"X-Frame-Options": ["SAMEORIGIN", "ALLOW", "X"],
                    "Cache-Control": ["max-age=60", "public"],
                    "X-Multi": ["1", "2"]},
                   {"res_hdr_set": {"x-frame-options": "DENY",
                                    "cache-control": "no-store"}})
    st, h, body = _get(s.listen_port, "/u/")
    assert (st, body) == (200, b"payload\n")
    assert h.get("x-frame-options") == ["DENY"], h
    assert h.get("cache-control") == ["no-store"], h
    assert h.get("x-cc") == ["no-store"], h
    assert h.get("x-multi") == ["1", "2"], h
    _healthy(s)


# the upstream's cookies, the agent's, what the client gets
COOKIES = {
    "new-name": (["a=1", "b=2"], "w=9; Path=/", ["a=1", "b=2",
                                                 "w=9; Path=/"]),
    "first": (["a=1; HttpOnly", "b=2"], "a=9", ["a=9", "b=2"]),
    "not-first": (["a=1", "b=2; Path=/", "c=3"], "b=9",
                  ["a=1", "b=9", "c=3"]),
    # every copy of the name, one value left
    "repeated": (["a=1; Path=/x", "b=2", "a=3; Path=/"], "a=9",
                 ["a=9", "b=2"]),
    # names are case-sensitive, and a longer or shorter one is another
    "near-names": (["A=1", "ab=2", "=3"], "a=9",
                   ["A=1", "ab=2", "=3", "a=9"]),
    "spaces": (["a =1", "b=2"], "a=9", ["a=9", "b=2"]),
    # the '=' of an attribute is no name's: a nameless cookie
    "nameless": (["a; Path=/", "a=1"], "a=9", ["a; Path=/", "a=9"]),
    "none": ([], "a=9", ["a=9"]),
}


@pytest.mark.parametrize("side", ["request", "response"])
@pytest.mark.parametrize("how", list(COOKIES))
def test_res_hdr_set_cookie_replaces_by_name(stack, raw_backend, side, how):
    """a Set-Cookie replaces the cookies of its own name and leaves the
    application's others (SPEC 6)"""
    up, agent, want = COOKIES[how]
    s = _res_stack(stack, raw_backend, side, {"Set-Cookie": up},
                   {"res_hdr_set": {"Set-Cookie": agent}})
    st, h, _ = _get(s.listen_port, "/u/")
    assert st == 200
    assert h.get("set-cookie") == want, h
    _healthy(s)


def test_res_hdr_set_two_cookies_in_one_verdict(stack, raw_backend):
    """two set-cookie entries of different names are two cookies"""
    s = _res_stack(stack, raw_backend, "request",
                   {"Set-Cookie": ["a=1", "b=2"]},
                   {"res_hdr_set": {"Set-Cookie": "a=8",
                                    "set-cookie": "c=9"}})
    _, h, _ = _get(s.listen_port, "/u/")
    assert h.get("set-cookie") == ["a=8", "b=2", "c=9"], h


# ---- body on a verdict that is no deny ----

BODY = {"body": "NOT-A-PAGE", "content_type": "text/x-not-a-page"}
NO_DENY = {
    "redirect": (dict(BODY, action="redirect", status=302,
                      location="http://example.test/x"), 302),
    "unknown-action": (dict(BODY, action="bogus"), 500),
    "redirect-no-location": (dict(BODY, action="redirect"), 500),
    "allow": (dict(BODY, action="allow"), 200),
}


@pytest.mark.parametrize("how", list(NO_DENY))
def test_body_of_no_deny_is_no_page(stack, how):
    verdict, want = NO_DENY[how]
    s = stack(agents_rules=[{"default": verdict, "rules": []}]).start()
    st, h, body = _get(s.listen_port)
    assert st == want, (st, body[:200])
    assert b"NOT-A-PAGE" not in body
    assert h.get("content-type") != ["text/x-not-a-page"], h
    if how == "redirect":
        assert h.get("location") == ["http://example.test/x"], h
    _healthy(s)


# step 2 of a chain whose step 1 allowed with a body
STEP2 = {
    "timeout": ({"action": "allow"}, {"drop": True}, 503),
    "bare-deny": ({"action": "deny", "status": 403}, {}, 403),
    "own-page": ({"action": "deny", "status": 403, "body": "PAGE"}, {},
                 403),
}


@pytest.mark.parametrize("how", list(STEP2))
def test_allow_body_does_not_reach_a_later_step(stack, how):
    verdict, behavior, want = STEP2[how]
    step1 = {"default": dict(BODY, action="allow"), "rules": []}
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {}, "verdict": verdict, "behavior": behavior}]}
    s = stack(agents_rules=[step1, step2], timeout="300ms",
              **CHAIN).start()
    st, h, body = _get(s.listen_port)
    assert st == want, (st, body[:200])
    assert b"NOT-A-PAGE" not in body
    assert h.get("content-type") != ["text/x-not-a-page"], h
    if how == "own-page":
        assert body == b"PAGE"
    _healthy(s)


# ---- a terminal verdict during a chunked upload ----

def _read_resp(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = sock.recv(65536)
        assert d, buf
        buf += d
    st, h, body = parse_head(buf)
    want = int(h.get("content-length", ["0"])[0])
    while len(body) < want:
        d = sock.recv(65536)
        assert d, buf
        body += d
    return st, h, body


TERMINAL = {
    "deny": ({"action": "deny", "status": 403}, 403),
    "deny-body": ({"action": "deny", "status": 403, "body": "PAGE"}, 403),
    "redirect": ({"action": "redirect", "status": 302,
                  "location": "http://example.test/x"}, 302),
}


def _mid_upload(s, rest):
    """POST /p chunked: 500 bytes, the verdict, then *rest*; the
    connection and the response"""
    c = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    c.settimeout(5)
    c.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\n"
              b"Content-Type: text/plain\r\n"
              b"Transfer-Encoding: chunked\r\n\r\n" + chunk(b"a" * 500))
    st = stacklib.poll(s.agents[0].fresh_stats,
                       lambda x: x.get("verdicts", 0) >= 1, 3.0)
    assert st.get("verdicts") == 1, st
    c.sendall(rest)
    return c, _read_resp(c)


def _early(verdict):
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"}, "verdict": verdict,
         "behavior": {"early": True}}]}


@pytest.mark.parametrize("how", list(TERMINAL))
def test_terminal_verdict_mid_upload_stands(stack, how):
    """the upload passes xngin_body_max only after the verdict: the
    agent's answer goes out once it is in, and the conn is kept"""
    verdict, want = TERMINAL[how]
    s = stack(agents_rules=[_early(verdict)],
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_max 1k;").start()
    c, (st, h, body) = _mid_upload(
        s, chunk(b"b" * 2000) + chunk(b"c" * 2000) + b"0\r\n\r\n")
    try:
        assert st == want, (st, body[:200])
        if how == "redirect":
            assert h.get("location") == ["http://example.test/x"], h
        if how == "deny-body":
            assert body == b"PAGE"
        c.sendall(b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")
        assert _read_resp(c)[0] == 200
    finally:
        c.close()
    # nothing of the rest went to the agent, whose stream ended with the
    # verdict: only the first 500 bytes may have crossed with it
    ast = s.agents[0].fresh_stats()
    assert ast.get("orphan_bodies") <= 1 and ast.get("aborts") == 0, ast
    _healthy(s)


def test_allow_mid_upload_still_gets_the_413(stack):
    """an allow is no answer: the cap keeps counting after it"""
    s = stack(agents_rules=[_early({"action": "allow"})],
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_max 1k;").start()
    c, (st, _, _) = _mid_upload(s, chunk(b"b" * 2000) + b"0\r\n\r\n")
    c.close()
    assert st == 413


def test_terminal_verdict_mid_upload_keeps_nginx_limit(stack):
    """client_max_body_size is nginx's own and still applies"""
    s = stack(agents_rules=[_early({"action": "deny", "status": 403})],
              loc_extra="xngin_body_inspect on; xngin_body_max 1k; "
                        "client_max_body_size 2k;").start()
    c, (st, _, _) = _mid_upload(s, chunk(b"b" * 4000) + b"0\r\n\r\n")
    c.close()
    assert st == 413


# ---- redirect with a res-hdr-set Location ----

@pytest.mark.parametrize("side", ["request", "response"])
@pytest.mark.parametrize("own", [False, True], ids=["location", "both"])
def test_redirect_sends_one_location(stack, raw_backend, side, own):
    """on either stream one Location goes out, never the upstream's:
    the verdict's res-hdr-set of it when there is one (SPEC 6)"""
    be = raw_backend({"/": http_resp(200, {"Location": "/upstream"},
                                     b"x")})
    v = {"action": "redirect", "status": 302,
         "location": "http://example.test/field"}
    if own:
        v["res_hdr_set"] = {"Location": "http://example.test/set"}
    r = rules(default=v) if side == "request" else rules(res_default=v)
    s = stack(agents_rules=[r],
              loc_blocks=xloc("/u/",
                              f"proxy_pass http://{be.addr};")).start()
    st, h, _ = _get(s.listen_port, "/u/")
    assert st == 302
    assert h.get("location") == [
        "http://example.test/set" if own
        else "http://example.test/field"], h
    _healthy(s)


# ---- a step's timeout= during a streamed body ----

# (xngin_timeout, the step's timeout=) and whether a body whose frames
# are 500 ms apart completes: the step's decides, on either side
STEP_TIMEOUT = {"step-longer": ("100ms", "3s", True),
                "step-shorter": ("3s", "150ms", False)}


@pytest.mark.parametrize("which", list(STEP_TIMEOUT))
@pytest.mark.parametrize("page", [False, True],
                         ids=["replacement", "deny-page"])
def test_step_timeout_bounds_every_frame_gap(stack, which, page):
    loc, step, completes = STEP_TIMEOUT[which]
    # 40000 bytes: three frames, so the timer is re-armed twice
    verdict = ({"action": "deny", "status": 403} if page
               else {"action": "allow"})
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": dict(verdict, body_stream=True),
         "behavior": {"stream_body": "R" * 40000, "stream_gap_ms": 500}}]}
    s = stack(agents_rules=[r], timeout=loc,
              loc_group=f"xngin_group waf timeout={step};",
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    t0 = time.monotonic()
    st, _, body = s.request("/p", method="POST", data=b"original",
                            headers={"content-type": "text/plain"})
    took = time.monotonic() - t0
    if completes:
        assert took >= 0.9, "the frames were not spread out"
        if page:
            assert (st, body) == (403, b"R" * 40000), body[:200]
        else:
            assert st == 200, body[:200]
            assert json.loads(body)["body"] == "R" * 40000
    else:
        # the first gap ends it: the bare deny status or the 503
        assert st == (403 if page else 503), body[:200]
        assert b"RRRR" not in body
        assert took < 0.9, took
    _healthy(s)
