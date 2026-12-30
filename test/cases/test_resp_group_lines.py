"""Which responses are inspected, by which agent group, and under which
timeout and fail policy.

First the short form of the configuration: xngin_enable, xngin_group,
xngin_response, xngin_timeout and xngin_fail on the server, no
xngin_response_group, and locations that switch a part of it off. Then
internal redirects into a location that inherits `xngin_response on`,
multipart/byteranges responses, and the empty `xngin_response_group "";`.

See also test_resp_scope.py (Range strip per location) and
test_resp_async_tap.py (the "has no effect" warnings).
"""

import threading

import pytest

from resp_path_util import (http_resp, parse_head,  # noqa: F401
                            raw_backend, raw_exchange, req_notifies,
                            res_notifies, rules, split_responses,
                            wait_until)
from resp_tap_util import no_alerts, res_streams, wait_stats

DENY = {"action": "deny", "status": 403}
UP = b"UPSTREAM\n"
PLAIN = http_resp(200, {"Content-Type": "text/plain"}, UP)


def _server(mode="on", fail="close", group="xngin_group waf;"):
    """server-level response inspection without xngin_response_group"""
    return (f"xngin_enable on; {group} xngin_response {mode}; "
            f"xngin_fail {fail};")


def _nested(be):
    """/i/ inherits everything, /i/off/ ends response inspection,
    /i/free/ request inspection"""
    pp = f"proxy_pass http://{be.addr};"
    return (f"location /i/ {{ {pp} "
            f"location /i/off/ {{ xngin_response off; {pp} }} "
            f"location /i/free/ {{ xngin_enable off; {pp} }} }}\n")


def _res_uris(agent):
    return [r["uri"] for r in res_streams(agent)]


def _agents_down(s, group=None):
    """no agent conn of the stack, or of *group*, is ready"""
    return not any(c["ready"] for g in s.status()["groups"]
                   if group in (None, g["name"])
                   for a in g["agents"] for c in a["conns"])


def _logged(s, status, err):
    """the access log has a line with *status* and err=*err*"""
    def found(log):
        return [ln for ln in log.splitlines()
                if ln.startswith(f"{status} ") and f" err={err} " in ln]
    log = s.wait_log(found)
    assert found(log), log


def _raw_get(s, path="/i/a", timeout=30):
    """(bytes, seconds) of a GET on a connection of its own"""
    buf, eof, took = raw_exchange(
        s.listen_port, f"GET {path} HTTP/1.1\r\nHost: a\r\n"
                       "Connection: close\r\n\r\n".encode(),
        timeout=timeout)
    assert eof, buf[:300]
    return buf, took


def _get(s, path="/i/a", timeout=30):
    """(status, body, seconds) of a GET on a connection of its own"""
    buf, took = _raw_get(s, path, timeout)
    st, hdrs, body = parse_head(buf)
    if "transfer-encoding" in hdrs:
        body = split_responses(buf)[0][0][2]
    return st, body, took


def _get_with_agent_lost(s, until, *release):
    """_get() during which the agent is killed, once *until* returned;
    then the events *release* let the upstream finish"""
    got = []
    t = threading.Thread(target=lambda: got.append(_get(s, timeout=40)))
    t.start()
    try:
        until()
        s.agents[0].kill()
        assert wait_until(lambda: _agents_down(s))
    finally:
        for ev in release:
            ev.set()
        t.join(40)
    assert got, "no answer"
    return got[0]


# ---- the server-level form ----

def test_server_hold_and_nested_off(stack, raw_backend):
    """`xngin_response on` on the server: a location that inherits it
    holds the response (the agent's deny reaches the client).
    `xngin_response off` leaves the request inspected and the response
    not. `xngin_enable off` ends both, also with the agent gone under
    fail close"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)], srv_extra=_server(),
              loc_blocks=_nested(be)).start()
    st, _, body = s.request("/i/a")
    assert st == 403 and UP not in body, (st, body)
    for path in ("/i/off/a", "/i/free/a"):
        st, _, body = s.request(path)
        assert (st, body) == (200, UP), path
    stats = s.agents[0].fresh_stats()
    assert _res_uris(s.agents[0]) == ["/i/a"]
    assert req_notifies(stats) == 2, stats["notifies"]   # /i/a, /i/off/a

    s.agents[0].kill()
    assert wait_until(lambda: _agents_down(s))
    assert s.request("/i/a")[0] == 503
    st, _, body = s.request("/i/free/a")
    assert (st, body) == (200, UP)


def test_server_async_and_nested_off(stack, raw_backend):
    """`xngin_response async` on the server: the agent gets a copy and
    its deny changes nothing. `xngin_response off` ends the copies,
    `xngin_enable off` only the request inspection"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)],
              srv_extra=_server("async"), loc_blocks=_nested(be)).start()
    for path in ("/i/a", "/i/off/a", "/i/free/a"):
        st, _, body = s.request(path)
        assert (st, body) == (200, UP), path
    wait_stats(s.agents[0], lambda x: x["res_last"] >= 2)
    stats = s.agents[0].fresh_stats()
    rs = res_streams(s.agents[0])
    assert [(r["uri"], r["async"], r["len"]) for r in rs] == [
        ("/i/a", True, len(UP)), ("/i/free/a", True, len(UP))], rs
    assert req_notifies(stats) == 2, stats["notifies"]   # /i/a, /i/off/a


@pytest.mark.parametrize("mode", ["on", "async"])
def test_first_of_two_groups_gets_the_response(stack, raw_backend, mode):
    """two xngin_group lines: both groups see the request, the first
    one alone sees the response"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[
                  rules(res_default={"action": "allow",
                                     "res_hdr_set": {"X-By": "first"}}),
                  rules(res_default=DENY)],
              extra_groups={"first": [0], "second": [1]},
              srv_extra=_server(mode, group="xngin_group first; "
                                            "xngin_group second;"),
              loc_blocks=f"location /i/ {{ proxy_pass http://{be.addr}; "
                         "}\n").start()
    st, hdrs, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    # a copy's verdict is not applied
    assert hdrs.get("X-By") == ("first" if mode == "on" else None), hdrs
    first = wait_stats(s.agents[0], lambda x: x["res_last"] >= 1)
    second = s.agents[1].fresh_stats()
    assert (req_notifies(first), res_notifies(first)) == (1, 1)
    assert (req_notifies(second), res_notifies(second)) == (1, 0)


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_server_timeout_and_fail_slow_agent(stack, raw_backend, fail, want):
    """an agent that never answers the response NOTIFY: the server's
    xngin_timeout ends the hold and the server's xngin_fail decides"""
    be = raw_backend({"/": PLAIN})
    r = rules(res_rules=[{"match": {}, "behavior": {"drop": True}}])
    s = stack(agents_rules=[r], timeout="1s", srv_extra=_server(fail=fail),
              loc_blocks=f"location /i/ {{ proxy_pass http://{be.addr}; "
                         "}\n").start()
    st, body, took = _get(s, timeout=15)
    assert st == want, (st, body)
    assert (body == UP) == (fail == "open"), body
    assert took >= 0.9, took
    _logged(s, want, "timeout")
    # the timeout was the response's: its NOTIFY had gone out
    assert set(_res_uris(s.agents[0])) == {"/i/a"}


def test_location_timeout_over_server_timeout(stack, raw_backend):
    """a location's own xngin_timeout holds the response for a verdict
    that comes later than the server's value allows"""
    be = raw_backend({"/": PLAIN})
    r = rules(res_rules=[{"match": {}, "behavior": {"delay_ms": 1300},
                          "verdict": DENY}])
    # a hold may take two timeouts (the NOTIFY is sent once more)
    s = stack(agents_rules=[r], timeout="500ms", srv_extra=_server(),
              loc_blocks="location /i/ { xngin_timeout 10s; "
                         f"proxy_pass http://{be.addr}; }}\n").start()
    st, _, body = s.request("/i/a", timeout=15)
    assert st == 403 and UP not in body, (st, body)


@pytest.mark.parametrize("mode,fail,when,want", [
    ("on", "close", "before", 503),
    ("on", "open", "before", 200),
    ("on", "close", "during", 503),
    ("on", "open", "during", 200),
    ("async", "close", "before", 200),
])
def test_server_fail_dead_agent(stack, raw_backend, mode, fail, when, want):
    """the agent allows the request and is gone before the upstream
    answers, or while the response is held: the server's xngin_fail
    decides. Under `async` the response passes whatever xngin_fail
    says"""
    asked, answer = threading.Event(), threading.Event()

    def h(c, _req):
        asked.set()
        answer.wait(20)
        c.sendall(PLAIN)
    be = raw_backend({"/": h})
    r = rules(res_rules=[{"match": {}, "behavior": {"drop": True}}])
    s = stack(agents_rules=[r], timeout="20s",
              srv_extra=_server(mode, fail),
              loc_blocks=f"location /i/ {{ proxy_pass http://{be.addr}; "
                         "}\n").start()

    def reached():
        assert asked.wait(15), "the request never reached the upstream"
        if when == "during":
            answer.set()
            st = wait_stats(s.agents[0], lambda x: x["res_notifies"])
            assert st["res_notifies"] == 1
    st, body, _ = _get_with_agent_lost(s, reached, answer)
    assert st == want, (st, body)
    assert (body == UP) == (want == 200), body
    if mode == "on":
        _logged(s, want, "down")
    no_alerts(s)


def test_no_warning_for_inherited_hold_ended_by_enable_off(stack):
    """`xngin_enable off` in a location or a nested one (with an `if`
    block that inherits it) under an inherited `xngin_response on` is a
    normal way to end the hold: the configuration loads without a
    warning"""
    s = stack(agents_rules=[rules()], srv_extra=_server(), loc_blocks=(
        "location /i/ { xngin_enable off; "
        "if ($arg_x) { return 204; } return 200; }\n"
        "location /j/ { proxy_pass http://backend; "
        "location /j/free/ { xngin_enable off; "
        "if ($arg_x) { return 204; } return 200; } }\n"))
    rc, err = s.nginx_t()
    assert rc == 0, err
    assert "[warn]" not in err and "no effect" not in err, err


# ---- a hop into a nested location ----

ETAG = '"v1"'
TARGET = b"TARGET\n"
RES_BODY = b"AGENT-BODY\n"

# the target's own directives; the rest is the server's
TARGETS = {
    "enable_off": "xngin_enable off;",
    "hold": "",
    "all_off": "xngin_enable off; xngin_response off;",
}


def _target(c, req):
    """the hop target's upstream: a 304 to If-None-Match, no body to
    HEAD"""
    hd = {"Content-Type": "text/plain", "ETag": ETAG}
    if "if-none-match" in req.headers:
        c.sendall(http_resp(304, {"ETag": ETAG}, reason="Not Modified",
                            length=False))
    elif req.method == "HEAD":
        c.sendall(http_resp(200, dict(hd, **{"Content-Length":
                                             len(TARGET)}), length=False))
    else:
        c.sendall(http_resp(200, hd, TARGET))


def _hop(stack, raw_backend, hop, target, what, res_body=False):
    """GET (or HEAD, or a conditional GET answered 304: *what*) of a
    location whose request verdict sets a response header (and with
    *res_body* replaces the response body), then an internal redirect
    into the *target* location. Returns (stack, status, headers, bytes
    after the head)"""
    verdict = {"action": "allow", "res_hdr_set": {"X-Hop": "1"}}
    if res_body:
        verdict["res_body"] = RES_BODY.decode()
    # the target's own NOTIFY has no X-First: the default verdict
    r = rules(req_rules=[{"match": {"header": {"x-first": "1"}},
                          "verdict": verdict}],
              res_default={"action": "allow", "res_hdr_set": {"X-Res": "1"}})
    be = raw_backend({
        "/": _target,
        "/accel": http_resp(200, {"X-Accel-Redirect": "/i/target/a"})})
    first = {"try_files": "try_files /none /i/target/a;",
             "accel": f"proxy_pass http://{be.addr}/accel;"}[hop]
    s = stack(agents_rules=[r], srv_extra=_server(), loc_blocks=(
        f"location /i/ {{ {first} "
        f"location /i/target/ {{ {TARGETS[target]} "
        "xngin_header_exclude x-first; "
        f"proxy_pass http://{be.addr}; }} }}\n")).start()
    cond = f"If-None-Match: {ETAG}\r\n" if what == "304" else ""
    method = "HEAD" if what == "HEAD" else "GET"
    buf, eof, _ = raw_exchange(
        s.listen_port, (f"{method} /i/a HTTP/1.1\r\nHost: a\r\n"
                        f"X-First: 1\r\n{cond}"
                        "Connection: close\r\n\r\n").encode(), timeout=10)
    assert eof, buf[:300]
    st, hdrs, rest = parse_head(buf)
    assert st == (304 if what == "304" else 200), buf[:300]
    if "transfer-encoding" in hdrs and method == "GET":
        resps, tail = split_responses(buf)
        assert len(resps) == 1 and tail == b"", buf
        rest = resps[0][2]
    no_alerts(s)
    return s, st, hdrs, rest


def _hop_notifies(s, target, held):
    """the first location's request NOTIFY; under a holding target also
    the target's, and the response's when it was *held*"""
    stats = s.agents[0].fresh_stats()
    assert req_notifies(stats) == (2 if target == "hold" else 1), stats
    assert res_notifies(stats) == (1 if held else 0), stats


@pytest.mark.parametrize("what", ["GET", "HEAD", "304"])
@pytest.mark.parametrize("target", ["enable_off", "hold"])
@pytest.mark.parametrize("hop", ["try_files", "accel"])
def test_hop_keeps_verdict_headers(stack, raw_backend, hop, target, what):
    """the response header a request verdict set in the first location
    is on the target's response, both where the target holds and where
    `xngin_enable off` ends the hold under an inherited
    `xngin_response on`; for HEAD and 304 too, which are never held"""
    s, _, hdrs, rest = _hop(stack, raw_backend, hop, target, what)
    held = target == "hold" and what == "GET"
    assert hdrs.get("x-hop") == ["1"], hdrs
    assert hdrs.get("x-res") == (["1"] if held else None), hdrs
    assert hdrs.get("etag") == [ETAG], hdrs
    assert rest == (TARGET if what == "GET" else b""), rest
    _hop_notifies(s, target, held)


@pytest.mark.parametrize("what", ["GET", "HEAD"])
@pytest.mark.parametrize("target", ["enable_off", "hold"])
@pytest.mark.parametrize("hop", ["try_files", "accel"])
def test_hop_keeps_verdict_res_body(stack, raw_backend, hop, target, what):
    """the same with a res-body in the first location's verdict: it
    replaces the target's body, whose length, type and ETag go. A
    replaced response is not held"""
    s, _, hdrs, rest = _hop(stack, raw_backend, hop, target, what,
                            res_body=True)
    assert hdrs.get("x-hop") == ["1"], hdrs
    for name in ("x-res", "etag", "content-length", "content-type"):
        assert name not in hdrs, hdrs
    assert rest == (RES_BODY if what == "GET" else b""), rest
    _hop_notifies(s, target, held=False)


@pytest.mark.parametrize("res_body", [False, True],
                         ids=["headers", "res_body"])
def test_hop_into_all_off_drops_verdict_ops(stack, raw_backend, res_body):
    """with `xngin_response off` next to `xngin_enable off` the module
    does nothing in the target: the first location's header operations
    and res-body are not applied"""
    s, _, hdrs, rest = _hop(stack, raw_backend, "try_files", "all_off",
                            "GET", res_body=res_body)
    assert "x-hop" not in hdrs and hdrs.get("etag") == [ETAG], hdrs
    assert rest == TARGET, rest
    _hop_notifies(s, "all_off", held=False)


# ---- multipart/byteranges ----

PARTS = (b"--B\r\nContent-Type: text/plain\r\n"
         b"Content-Range: bytes 0-1/9\r\n\r\nab\r\n"
         b"--B\r\nContent-Type: text/plain\r\n"
         b"Content-Range: bytes 4-5/9\r\n\r\nef\r\n--B--\r\n")
MULTIPART = http_resp(206, {"Content-Type":
                            "multipart/byteranges; boundary=B"}, PARTS,
                      reason="Partial Content")


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 206)])
def test_multi_range_under_enable_off(stack, raw_backend, fail, want):
    """`xngin_res_range fail` and a multi-range request: where the
    response would be held the fail policy decides ($xngin_error =
    range); under `xngin_enable off` the 206 passes for both policies,
    the Range reaches the upstream in both locations"""
    be = raw_backend({"/": MULTIPART})
    s = stack(agents_rules=[rules(res_default=DENY)],
              srv_extra=_server(fail=fail) + " xngin_res_range fail;",
              loc_blocks=_nested(be)).start()
    rng = {"Range": "bytes=0-1,4-5"}
    st, hdrs, body = s.request("/i/free/a", headers=rng)
    assert (st, body) == (206, PARTS), hdrs
    assert s.agents[0].fresh_stats()["notifies"] == 0
    st, _, body = s.request("/i/a", headers=rng)
    assert st == want and (body == PARTS) == (fail == "open"), (st, body)
    _logged(s, want, "range")
    assert res_notifies(s.agents[0].fresh_stats()) == 0
    assert [h.get("range") for _, _, h in be.hits] == [rng["Range"]] * 2


def test_unprompted_multipart_206_is_held(stack, raw_backend):
    """a multipart/byteranges 206 to a request without Range is no
    window the client asked for: under `xngin_res_range fail` it is
    held and gets the agent's verdict like any other response"""
    be = raw_backend({"/": MULTIPART})
    r = rules(res_rules=[{"match": {"uri_contains": "/deny"},
                          "verdict": DENY}])
    s = stack(agents_rules=[r],
              srv_extra=_server() + " xngin_res_range fail;",
              loc_blocks=f"location /i/ {{ proxy_pass http://{be.addr}; "
                         "}\n").start()
    st, _, body = s.request("/i/a")
    assert (st, body) == (206, PARTS)
    st, _, body = s.request("/i/deny")
    assert st == 403 and b"--B" not in body, (st, body)
    s.agents[0].fresh_stats()
    assert [(r["uri"], r["status"]) for r in res_streams(s.agents[0])] == [
        ("/i/a", 206), ("/i/deny", 206)]


# ---- xngin_response_group "" ----

@pytest.mark.parametrize("mode", ["on", "async"])
def test_empty_response_group_resets_to_first_group(stack, raw_backend,
                                                    mode):
    """`xngin_response_group "";` in a nested location drops the
    inherited group: the response goes to the first xngin_group again"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]},
              srv_extra=_server(mode, group="xngin_group first;")
              + " xngin_response_group second;",
              loc_blocks=(
                  f"location /i/ {{ proxy_pass http://{be.addr}; "
                  'location /i/reset/ { xngin_response_group ""; '
                  f"proxy_pass http://{be.addr}; }} }}\n"))
    rc, err = s.nginx_t()
    assert rc == 0 and "[warn]" not in err, err
    s.start()
    for path in ("/i/a", "/i/reset/a"):
        st, _, body = s.request(path)
        assert (st, body) == (200, UP), path
    for i, uri in ((0, "/i/reset/a"), (1, "/i/a")):
        wait_stats(s.agents[i], lambda x: x["res_last"] >= 1)
        s.agents[i].fresh_stats()
        assert _res_uris(s.agents[i]) == [uri], i
