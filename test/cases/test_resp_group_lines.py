"""Which responses are inspected, by which agent group, and under which
timeout and fail policy.

The first part is the short form of the configuration: xngin_enable,
xngin_group, xngin_response, xngin_timeout and xngin_fail on the server,
no xngin_response_group, and locations that switch a part of it off.
Then internal redirects into a location that inherits
`xngin_response on`, multipart/byteranges responses, and the empty
`xngin_response_group "";`.

Then `mode=`, `timeout=` and `fail=` of an xngin_response_group line, and
the location's values where the line has none.

Then what the levels around a location make of its lines.

The last part is `if=` and `break`: which line takes a response, which
responses the conditions are not checked for, what a condition sees and
leaves behind, what happens when it cannot be evaluated or there is no
memory for the module's state of the response, and a reload under a held
response.

See also test_resp_group_conf.py (which lines are in effect),
test_resp_scope.py (Range strip per location) and
test_resp_async_tap.py (the "has no effect" warnings).
"""

import gzip
import http.client
import os
import re
import signal
import subprocess
import threading
import time

import pytest

import xnap
from resp_path_util import (EARLY_HINTS, http_resp,  # noqa: F401
                            parse_head, raw_backend, raw_exchange,
                            req_notifies, res_notifies, rules,
                            split_responses, wait_until)
from resp_tap_util import (group_stat, has_asan, no_alerts, res_streams,
                           rss_kib, wait_stats, worker_pid)
from stacklib import (HAVE_CACHE, HAVE_DEBUG, HAVE_EARLY_HINTS, HAVE_FAULT,
                      HAVE_SLICE, assert_injected, wait_gone)
from stub_agent import stream_pattern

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


# ---- mode=, timeout= and fail= of a line ----

# where a response's timeout and fail policy are written: on the line,
# with other values in the location, or in the location alone
SRC = ["line", "location"]
FAILS = [("close", 503), ("open", 200)]
OTHER = {"close": "open", "open": "close"}
# the request step has its own values: only the response is measured
STEP = "xngin_enable on; xngin_group waf timeout=15s fail=close;"
DROP = rules(res_rules=[{"match": {}, "behavior": {"drop": True}}])
# a value the test never reaches: each measured exchange is over in FAST
LONG, FAST = "60s", 20


def _held(src, timeout, fail, other="60s"):
    """a holding location's directives: *timeout* and *fail* from *src*,
    *other* and the other policy where they must not be read"""
    if src == "line":
        return (f"{STEP} xngin_timeout {other}; xngin_fail {OTHER[fail]}; "
                f"xngin_tap_timeout {other}; xngin_response_group waf "
                f"mode=blocking timeout={timeout} fail={fail};")
    return (f"{STEP} xngin_timeout {timeout}; xngin_fail {fail}; "
            f"xngin_tap_timeout {other}; "
            "xngin_response_group waf mode=blocking;")


def _at(be, conf):
    return f"location /i/ {{ {conf} proxy_pass http://{be.addr}; }}\n"


@pytest.mark.parametrize("fail,want", FAILS)
@pytest.mark.parametrize("src", SRC)
def test_line_slow_agent(stack, raw_backend, src, fail, want):
    """an agent that never answers the held response: the timeout and
    the fail policy of the line, else those of the location. The
    response is offered twice, each time for one timeout"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[DROP],
              loc_blocks=_at(be, _held(src, "1s", fail))).start()
    st, body, took = _get(s)
    assert st == want and (body == UP) == (fail == "open"), (st, body)
    assert 1.8 <= took < FAST, took
    _logged(s, want, "timeout")
    assert res_notifies(s.agents[0].fresh_stats()) == 2


@pytest.mark.parametrize("src", SRC)
def test_line_timeout_longer_than_the_other(stack, raw_backend, src):
    """the verdict comes later than the values not in use would allow
    (300 ms, twice): it decides"""
    be = raw_backend({"/": PLAIN})
    r = rules(res_rules=[{"match": {}, "behavior": {"delay_ms": 1500},
                          "verdict": DENY}])
    s = stack(agents_rules=[r], loc_blocks=_at(
        be, _held(src, "20s", "open", other="300ms"))).start()
    st, body, _ = _get(s)
    assert st == 403 and UP not in body, (st, body)
    assert res_notifies(s.agents[0].fresh_stats()) == 1


@pytest.mark.parametrize("fail,want", FAILS)
@pytest.mark.parametrize("when", ["before", "held", "mid_body"])
@pytest.mark.parametrize("src", SRC)
def test_line_dead_agent(stack, raw_backend, src, when, fail, want):
    """the agent is gone before the upstream answers, while the whole
    response is held, or in the middle of its body: the fail policy of
    the line, else that of the location"""
    asked, head, tail = (threading.Event() for _ in range(3))

    def h(c, _req):
        asked.set()
        head.wait(30)
        c.sendall(PLAIN[:-4])
        if when == "mid_body":
            tail.wait(30)
        c.sendall(PLAIN[-4:])
    be = raw_backend({"/": h})
    s = stack(agents_rules=[DROP],
              loc_blocks=_at(be, _held(src, LONG, fail))).start()

    def reached():
        assert asked.wait(15), "the request never reached the upstream"
        if when != "before":
            head.set()
            # the NOTIFY goes out with the header, LAST with the body
            key = "res_last" if when == "held" else "res_notifies"
            assert wait_stats(s.agents[0], lambda x: x[key])[key] == 1
    st, body, _ = _get_with_agent_lost(s, reached, head, tail)
    assert st == want and (body == UP) == (fail == "open"), (st, body)
    _logged(s, want, "down")
    no_alerts(s)


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("sent", ["nothing", "part"])
@pytest.mark.parametrize("src", SRC)
def test_line_replacement_not_finished(stack, raw_backend, src, sent, fail):
    """an allow with body-stream whose replacement never comes, or stops
    before its LAST: the timeout of the line, else that of the location,
    ends the wait, once. The verdict voided the original, so `fail=open`
    does not release it either"""
    be = raw_backend({"/": PLAIN})
    behavior = {} if sent == "nothing" else {
        "stream_body": "PART\n", "stream_stop_before_last": True}
    r = rules(res_rules=[{"match": {}, "behavior": behavior, "verdict": {
        "action": "allow", "body_stream": 1}}])
    s = stack(agents_rules=[r], loglevel="info",
              loc_blocks=_at(be, _held(src, "1s", fail))).start()
    st, body, took = _get(s)
    assert st == 503 and UP not in body and b"PART" not in body, (st, body)
    assert 0.9 <= took < FAST, took
    _logged(s, 503, "timeout")
    over = "fail open overridden" in s.error_log()
    assert over == (fail == "open")
    assert res_notifies(s.agents[0].fresh_stats()) == 1


@pytest.mark.parametrize("src", SRC)
def test_line_replacement_slower_than_the_other(stack, raw_backend, src):
    """replacement frames further apart than the timeout not in use
    (300 ms) all arrive"""
    be = raw_backend({"/": PLAIN})
    size = 40000                    # three frames of 16k at most
    r = rules(res_rules=[{
        "match": {}, "verdict": {"action": "allow", "body_stream": 1},
        "behavior": {"stream_body_size": size, "stream_gap_ms": 900}}])
    s = stack(agents_rules=[r], loc_blocks=_at(
        be, _held(src, "20s", "close", other="300ms")
        + " xngin_res_body_max 64k;")).start()
    st, body, took = _get(s)
    assert st == 200 and body == stream_pattern(size), (st, len(body))
    assert took >= 1.7, took


@pytest.mark.parametrize("fail,want", FAILS)
def test_request_step_keeps_its_own_values(stack, raw_backend, fail, want):
    """the line's timeout and fail policy are the response's alone: a
    request without a verdict ends by xngin_timeout and xngin_fail of
    the location"""
    be = raw_backend({"/": PLAIN})
    r = rules(req_rules=[{"match": {}, "behavior": {"drop": True}}])
    s = stack(agents_rules=[r], loc_blocks=_at(
        be, "xngin_enable on; xngin_group waf; xngin_timeout 1s; "
            f"xngin_fail {fail}; xngin_response_group waf mode=blocking "
            f"timeout={LONG} fail={OTHER[fail]};")).start()
    st, body, took = _get(s)
    assert st == want and (body == UP) == (fail == "open"), (st, body)
    assert 0.9 <= took < FAST, took
    # passed on, the response is held and allowed
    held = 1 if fail == "open" else 0
    assert res_notifies(s.agents[0].fresh_stats()) == held


@pytest.mark.parametrize("src", SRC)
def test_async_line_timeout_ends_the_copy(stack, raw_backend, src):
    """the upstream stops in the middle of the body: the copy ends with
    what the agent has after the line's timeout, else after
    xngin_tap_timeout. xngin_timeout is not a tap's"""
    go = threading.Event()

    def h(c, _req):
        c.sendall(PLAIN[:-4])
        go.wait(40)
        c.sendall(PLAIN[-4:])
    be = raw_backend({"/": h})
    tap, line = (LONG, "timeout=1s") if src == "line" else ("1s", "")
    s = stack(agents_rules=[rules()], loc_blocks=_at(
        be, f"{STEP} xngin_timeout {LONG}; xngin_tap_timeout {tap}; "
            f"xngin_response_group waf mode=async {line};")
        + "location = /status { xngin_status; }\n").start()
    got = []
    t = threading.Thread(target=lambda: got.append(_get(s, timeout=50)))
    t.start()
    try:
        ended = wait_stats(s.agents[0], lambda x: x["res_last"], FAST)
        assert ended["res_last"] == 1, "the copy did not end"
        assert not got, got
    finally:
        go.set()
        t.join(50)
    assert got and got[0][:2] == (200, UP), got
    r, = res_streams(s.agents[0])
    assert (r["async"], r["last"], r["trunc"]) == (True, True, True), r
    assert r["len"] < len(UP), r
    assert group_stat(s)["tap_trunc_timeout"] == 1


@pytest.mark.parametrize("src", SRC)
def test_async_line_timeout_longer_than_the_other(stack, raw_backend, src):
    """a body slower than the value not in use (300 ms) is copied to its
    end"""
    def h(c, _req):
        c.sendall(PLAIN[:-4])
        time.sleep(1.5)
        c.sendall(PLAIN[-4:])
    be = raw_backend({"/": h})
    if src == "line":
        conf = ("xngin_tap_timeout 300ms; "
                "xngin_response_group waf mode=async timeout=30s;")
    else:
        conf = "xngin_tap_timeout 30s; xngin_response_group waf mode=async;"
    s = stack(agents_rules=[rules()], loc_blocks=_at(
        be, f"{STEP} xngin_timeout 300ms; {conf}")).start()
    assert _get(s)[:2] == (200, UP)
    wait_stats(s.agents[0], lambda x: x["res_last"])
    r, = res_streams(s.agents[0])
    assert (r["async"], r["last"], r["trunc"]) == (True, True, False), r
    assert r["len"] == len(UP), r


@pytest.mark.parametrize("hop", [False, True], ids=["direct", "internal"])
@pytest.mark.parametrize("resp,mode,held", [
    ("", "blocking", True),
    ("", "async", False),
    ("xngin_response async;", "blocking", True),
    ("xngin_response on;", "async", False),
])
def test_line_mode_over_xngin_response(stack, raw_backend, resp, mode, held,
                                       hop):
    """`mode=` decides, whatever xngin_response says: a hold applies the
    agent's deny and strips the client's Range from the upstream
    request, a copy does neither. The same after an internal redirect
    into a location with `xngin_internal off`, where the request is not
    inspected"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)], loc_blocks=_at(
        be, f"{STEP} {resp} xngin_internal off; "
            f"xngin_response_group waf mode={mode};")
        + "location /h/ { try_files /none /i/a; }\n").start()
    st, _, body = s.request("/h/a" if hop else "/i/a",
                            headers={"Range": "bytes=0-3"})
    assert st == (403 if held else 200) and (body == UP) != held, (st, body)
    assert [h.get("range") for _, _, h in be.hits] == [
        None if held else "bytes=0-3"]
    wait_stats(s.agents[0], lambda x: x["res_last"])
    assert [r["async"] for r in res_streams(s.agents[0])] == [not held]
    assert req_notifies(s.agents[0].fresh_stats()) == (0 if hop else 1)


@pytest.mark.parametrize("resp,may_hold", [
    ("xngin_response on;", True),
    ("xngin_response async;", False),
    ("xngin_response async; xngin_response_group waf mode=blocking;", True),
    ("xngin_response on; xngin_response_group waf mode=async;", False),
])
def test_line_mode_and_banned_address(stack, resp, may_hold):
    """the 403 of a ban: the variables of a request step have values in
    the access log where a line may hold, and none where every line
    copies"""
    r = rules(req_rules=[{"match": {"uri_contains": "/ban"}, "behavior": {
        "control": {"op": "ban-ip", "ip": "127.0.0.1", "ttl": 60}}}])
    s = stack(agents_rules=[r],
              loc_blocks=f"location /i/ {{ {STEP} {resp} "
                         "proxy_pass http://backend; }\n").start()
    assert s.request("/i/ban")[0] == 200
    assert wait_until(lambda: s.request("/i/a")[0] == 403)
    log = s.wait_log(lambda t: "\n403 " in "\n" + t)
    ln = next(x for x in log.splitlines() if x.startswith("403 "))
    assert (" score=- " in ln) == (not may_hold), ln


@pytest.mark.skipif(not HAVE_EARLY_HINTS,
                    reason="no early hints in this server")
@pytest.mark.parametrize("resp,mode,held", [
    ("xngin_response async;", "blocking", True),
    ("xngin_response on;", "async", False),
])
def test_line_mode_and_early_hints(stack, raw_backend, resp, mode, held):
    """an upstream's 103 is suppressed where a line may hold and passes
    where every line copies"""
    be = raw_backend({"/": EARLY_HINTS + PLAIN})
    s = stack(agents_rules=[rules()], loc_blocks=_at(
        be, f"{STEP} {resp} early_hints 1; "
            f"xngin_response_group waf mode={mode};")).start()
    buf, _ = _raw_get(s, timeout=10)
    assert buf.startswith(b"HTTP/1.1 103 ") != held, buf
    assert b"HTTP/1.1 200 " in buf and buf.endswith(UP), buf


@pytest.mark.parametrize("lines,ops,tapped", [
    (("mode=async", "mode=blocking"), True, True),
    (("mode=blocking",), True, False),
    (("mode=async",), False, True),
], ids=["copy_may_hold", "idle_blocking", "async_only"])
def test_hop_verdict_headers_and_lines(stack, raw_backend, lines, ops,
                                       tapped):
    """a hop into a location without request inspection: the header a
    verdict set before it goes on where a blocking line is written, also
    when that line is not in effect or an async line before it takes the
    response, and not where every line is async"""
    be = raw_backend({"/": PLAIN})
    r = rules(req_rules=[{"match": {}, "verdict": {
        "action": "allow", "res_hdr_set": {"X-Hop": "1"}}}],
        res_default=DENY)
    lns = " ".join(f"xngin_response_group waf {ln};" for ln in lines)
    s = stack(agents_rules=[r], loc_blocks=(
        f"location /i/ {{ {STEP} try_files /none /t/a; }}\n"
        f"location /t/ {{ {lns} proxy_pass http://{be.addr}; }}\n")).start()
    st, hdrs, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    assert hdrs.get("X-Hop") == ("1" if ops else None), hdrs
    if tapped:
        wait_stats(s.agents[0], lambda x: x["res_last"])
    s.agents[0].fresh_stats()
    assert [r["async"] for r in res_streams(s.agents[0])] == (
        [True] if tapped else [])
    no_alerts(s)


@pytest.mark.parametrize("fail,want", FAILS)
def test_hop_takes_the_line_of_the_target(stack, raw_backend, fail, want):
    """X-Accel-Redirect between two holding locations: the response is
    the target's, and so are the group, the timeout and the fail
    policy"""
    be = raw_backend({"/i/": http_resp(200, {"X-Accel-Redirect": "/t/a"}),
                      "/t/": PLAIN})
    pp = f"proxy_pass http://{be.addr};"
    s = stack(agents_rules=[rules(), DROP],
              extra_groups={"first": [0], "second": [1]}, loc_blocks=(
        f"location /i/ {{ {STEP} xngin_response_group first mode=blocking "
        f"timeout={LONG} fail={OTHER[fail]}; {pp} }}\n"
        f"location /t/ {{ {STEP} xngin_response_group second mode=blocking "
        f"timeout=1s fail={fail}; {pp} }}\n")).start()
    st, body, took = _get(s)
    assert st == want and (body == UP) == (fail == "open"), (st, body)
    assert 1.8 <= took < FAST, took
    assert res_notifies(s.agents[0].fresh_stats()) == 0
    assert res_notifies(s.agents[1].fresh_stats()) == 2


@pytest.mark.parametrize("capable,want", [("first", 200), ("other", 403)])
def test_hold_asks_the_line_group_for_the_capability(stack, raw_backend,
                                                     capable, want):
    """a group whose agent cannot take responses passes them, also under
    `fail=close`: it is the line's group that counts, not the one that
    inspects the request"""
    be = raw_backend({"/": PLAIN})
    can = rules(res_default=DENY)
    cannot = dict(can, drop_caps=xnap.CAP_RESP)
    s = stack(agents_rules=[can if capable == g else cannot
                            for g in ("first", "other")],
              extra_groups={"first": [0], "other": [1]}, loc_blocks=_at(
        be, "xngin_enable on; xngin_group first timeout=15s; "
            "xngin_response_group other mode=blocking fail=close;")).start()
    st, _, body = s.request("/i/a")
    assert st == want and (body == UP) == (want == 200), (st, body)
    stats = [a.fresh_stats() for a in s.agents]
    assert [req_notifies(x) for x in stats] == [1, 0]
    assert [res_notifies(x) for x in stats] == [0, 1 if want == 403 else 0]


# ---- lines and xngin_response on different levels ----

ON, OFF, ASYNC = (f"xngin_response {m};" for m in ("on", "off", "async"))
HELD, COPIED = False, True          # the `async` of a response stream


def _lns(*lines):
    return " ".join(f"xngin_response_group {ln};" for ln in lines)


# {name: (what each level writes, outermost first; the group that gets
# the response; how)}. The outermost has `xngin_group first`
NESTED = {
    "off_over_on": ((ON + _lns("b"), OFF), None, None),
    "off_over_blocking": ((_lns("b mode=blocking"), OFF), None, None),
    "off_over_async": ((_lns("b mode=async"), OFF), None, None),
    "off_two_levels_out": ((_lns("b mode=async"), OFF, ""), None, None),
    "on_over_line": ((_lns("b"), ON), "b", HELD),
    "async_over_line": ((_lns("b"), ASYNC), "b", COPIED),
    "async_over_on": ((ON + _lns("b"), ASYNC), "b", COPIED),
    "on_over_off": ((OFF + _lns("b"), ON), "b", HELD),
    "on_after_off": ((_lns("b"), OFF, ON), "b", HELD),
    "on_after_off_keeps_mode": ((_lns("b mode=async"), OFF, ON), "b",
                                COPIED),
    "async_after_off_keeps_mode": ((_lns("b mode=blocking"), OFF, ASYNC),
                                   "b", HELD),
    "on_without_lines": (("", ON), "first", HELD),
    "line_under_on": ((ON, _lns("b")), "b", HELD),
    "line_under_async": ((ASYNC, _lns("b")), "b", COPIED),
    "line_under_off": ((OFF, _lns("b")), None, None),
    "line_under_nothing": (("", _lns("b")), None, None),
    "blocking_under_off": ((OFF, _lns("b mode=blocking")), "b", HELD),
    "async_under_off": ((OFF, _lns("b mode=async")), "b", COPIED),
    "async_under_on": ((ON, _lns("b mode=async")), "b", COPIED),
    "line_replaces_blocking": ((_lns("c mode=blocking"), _lns("b")), None,
                               None),
    "line_replaces_lines": ((_lns("c mode=blocking break",
                                  "b mode=async"),
                             _lns("b mode=blocking")), "b", HELD),
    "reset_under_nothing": ((_lns("b mode=blocking"), _lns('""')), None,
                            None),
    "reset_under_on": ((ON + _lns("b mode=async"), _lns('""')), "first",
                       HELD),
}


@pytest.mark.parametrize("case", sorted(NESTED))
def test_nested_levels_take_effect(stack, raw_backend, case):
    """which group gets the response of the innermost location, and
    whether it is held or copied: the nearest level that writes lines
    has them all, the nearest `xngin_response` gives the mode of those
    without `mode=`, and its `off` ends every inherited line"""
    levels, group, how = NESTED[case]
    be = raw_backend({"/": PLAIN})
    path = "/i/" + "in/" * (len(levels) - 1)
    locs = ""
    for i in reversed(range(len(levels))):
        locs = (f"location /i/{'in/' * i} {{ {levels[i]} "
                f"proxy_pass http://{be.addr}; {locs} }}\n")
    s = stack(agents_rules=[rules(res_default=DENY) for _ in range(3)],
              extra_groups={"first": [0], "b": [1], "c": [2]},
              srv_extra="xngin_enable on; xngin_group first;",
              loc_blocks=locs).start()
    st, _, body = s.request(path + "a")
    assert st == (403 if how is HELD else 200), (st, body)
    if group:
        wait_stats(s.agents["first b c".split().index(group)],
                   lambda x: x["res_last"])
    for a, name in zip(s.agents, ("first", "b", "c")):
        a.fresh_stats()
        assert [r["async"] for r in res_streams(a)] == (
            [how] if name == group else []), name


@pytest.mark.parametrize("inspect", ["", "xngin_enable on;",
                                     "xngin_enable off; xngin_group first;"],
                         ids=["nothing", "no_group", "enable_off"])
def test_break_of_a_line_not_in_effect(stack, raw_backend, inspect):
    """a blocking line in a location without request inspection does not
    end the check: the async line below its `break` gets the copy"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)] * 2,
              extra_groups={"first": [0], "second": [1]}, loc_blocks=_at(
        be, inspect + _lns("first mode=blocking break",
                       "second mode=async"))).start()
    st, _, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    wait_stats(s.agents[1], lambda x: x["res_last"])
    s.agents[0].fresh_stats()
    assert _res_uris(s.agents[0]) == []
    assert _res_uris(s.agents[1]) == ["/i/a"]


# ---- if= and break ----

# `volatile`: a map result is cached for the whole request otherwise,
# with the value it had before the response
MAPS = """
    map $xngin_response_media_type $is_html {
        volatile; default 0; ~^text/html$ 1; }
    map $xngin_response_media_type $is_plain {
        volatile; default 0; ~^text/plain$ 1; }
    map $status $is_ok { volatile; default 0; ~^2 1; }
    map $status $is_partial { volatile; default 0; 206 1; }
    map $status $is_416 { volatile; default 0; 416 1; }
    geo $arg_ip $listed { default 0; 10.0.0.0/8 1; }
    # each runs a regex of its own, which replaces the location's $1
    map $uri $rx_false { volatile; ~^/(.) 0; default 1; }
    map $1 $rx_part { volatile; ~^p(.)rt$ 1; default 0; }
    map $1 $part { volatile; default $1; }
"""
HTML = http_resp(200, {"Content-Type": "text/html"}, UP)
THREE = {"extra_groups": {"first": [0], "second": [1], "third": [2]},
         "main_extra": MAPS}
STEP1 = "xngin_enable on; xngin_group first timeout=15s fail=close;"


def _taken(s):
    """the paths of the responses each agent of the stack got"""
    for a in s.agents:
        a.fresh_stats()
    return [[u.split("?")[0] for u in _res_uris(a)] for a in s.agents]


def _checked(s):
    """(line, group, result) of each line checked for a response, from
    the debug log"""
    return [(int(n), g, res) for n, g, res in re.findall(
        r'xngin: response line (\d+) "(\w+)": (\w+)', s.error_log())]


@pytest.mark.parametrize("query,want", [
    ("a=1&b=1", 0),
    ("a=0&b=1", 1),
    ("a=&b=x", 1),
    ("b=00", 1),
    ("a=0&b=0", 2),
    ("", 2),
])
@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_first_true_line_takes_the_response(stack, raw_backend, mode,
                                            query, want):
    """the lines are checked from the top: the first one with a true
    condition, or without one, takes the response and `break` ends the
    check. An empty value and `0` are false, anything else is true"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default={
                  "action": "allow", "res_hdr_set": {"X-By": str(i)}})
                  for i in range(3)], **THREE, loc_blocks=_at(
        be, STEP1 + _lns(f"first mode={mode} if=$arg_a break",
                         f"second mode={mode} if=$arg_b break",
                         f"third mode={mode}"))).start()
    st, hdrs, body = s.request(f"/i/a?{query}")
    assert (st, body) == (200, UP)
    assert hdrs.get("X-By") == (str(want) if mode == "blocking" else None)
    wait_stats(s.agents[want], lambda x: x["res_last"])
    assert _taken(s) == [["/i/a"] if i == want else [] for i in range(3)]


@pytest.mark.skipif(not HAVE_DEBUG, reason="no --with-debug")
def test_checked_lines_in_the_debug_log(stack, raw_backend):
    """one debug line per line checked: its place among the lines in
    effect, its group, the result; not the value of the condition. The
    lines after the one that takes the response are not checked, and
    none is for a response without a body"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules() for _ in range(3)], **THREE,
              loglevel="debug", loc_blocks=_at(
        be, STEP1 + _lns("first mode=blocking if=$arg_a break",
                         "second mode=async if=$arg_b break",
                         "third mode=async"))).start()
    assert s.request("/i/a?a=1", method="HEAD")[0] == 200
    assert _checked(s) == []
    assert s.request("/i/a?a=0&b=SeCrEt")[0] == 200
    want = [(0, "first", "false"), (1, "second", "true")]
    assert _checked(s) == want
    assert s.request("/i/a")[0] == 200
    want += [(0, "first", "false"), (1, "second", "false"),
             (2, "third", "true")]
    assert _checked(s) == want
    assert not [ln for ln in s.error_log().splitlines()
                if "xngin: response line" in ln and "SeCrEt" in ln]


@pytest.mark.skipif(not HAVE_DEBUG, reason="no --with-debug")
def test_later_lines_of_the_group_are_not_checked(stack, raw_backend):
    """once a line matches, the other lines of its group are skipped
    without evaluating their conditions, though it has no `break`"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules()], main_extra=MAPS, loglevel="debug",
              loc_blocks=_at(be, STEP + _lns(
                  "waf mode=async if=$arg_a", "waf mode=async if=$arg_b",
                  "waf mode=blocking"))).start()
    assert s.request("/i/a?a=1&b=1")[0] == 200
    want = [(0, "waf", "true")]
    assert _checked(s) == want
    assert s.request("/i/a?b=1")[0] == 200
    want += [(0, "waf", "false"), (1, "waf", "true")]
    assert _checked(s) == want


@pytest.mark.skipif(not HAVE_DEBUG, reason="no --with-debug")
def test_held_response_is_checked_once(stack, raw_backend):
    """the conditions are evaluated once, before the NOTIFY: not again
    for a body in many parts, for the second NOTIFY after a timeout or
    for the release"""
    big = b"x" * 200000
    be = raw_backend({"/": http_resp(200, {"Content-Type": "text/plain"},
                                     big)})
    s = stack(agents_rules=[DROP, rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loglevel="debug", loc_blocks=_at(be, STEP1 + (
                  "xngin_res_body_max 1m; ") + _lns(
                  "second mode=async if=$is_html break",
                  "first mode=blocking timeout=1s fail=open if=$is_plain"
              ))).start()
    st, body, _ = _get(s)
    assert (st, body) == (200, big)
    assert res_notifies(s.agents[0].fresh_stats()) == 2
    assert _checked(s) == [(0, "second", "false"), (1, "first", "true")]


@pytest.mark.skipif(not HAVE_DEBUG, reason="no --with-debug")
@pytest.mark.parametrize("case", [
    "head", "204", "304", "own",
    pytest.param("slice", marks=pytest.mark.skipif(
        not HAVE_SLICE, reason="nginx without slice module"))])
def test_no_check_for_an_excluded_response(stack, raw_backend, case):
    """a response without a body, the module's own answer and a sliced
    one are excluded before the conditions: no line is checked, and no
    fail policy applies with the response's agent gone"""
    be = raw_backend({"/": {
        "204": http_resp(204, reason="No Content", length=False),
        "304": http_resp(304, reason="Not Modified", length=False),
        "slice": http_resp(206, {"Content-Type": "text/plain",
                                 "Content-Range": "bytes 0-8/9"}, UP,
                           reason="Partial Content"),
    }.get(case, PLAIN)})
    s = stack(agents_rules=[rules(default=DENY if case == "own" else
                                  {"action": "allow"}), rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loglevel="debug", loc_blocks=_at(be, STEP1 + (
                  "slice 1k; proxy_set_header Range $slice_range; "
                  if case == "slice" else "") + _lns(
                  "second mode=blocking fail=close if=$host"))).start()
    s.agents[1].kill()
    assert wait_until(lambda: _agents_down(s, "second"))
    st, _, _ = s.request("/i/a", method="HEAD" if case == "head" else "GET")
    assert st == {"204": 204, "304": 304, "own": 403}.get(case, 200)
    assert _checked(s) == []


@pytest.mark.parametrize("line,want", [
    ("mode=blocking fail=close", 503),
    ("mode=blocking fail=open", 200),
    ("mode=async", 200),
])
def test_no_other_line_when_the_notify_does_not_fit(stack, raw_backend,
                                                    line, want):
    """the choice is final also when the response NOTIFY cannot be sent
    (response headers over the frame cap of the line's agent): the
    line's fail policy decides (an async line makes no copy), the next
    line is not tried, though its agent could take the response"""
    be = raw_backend({"/": http_resp(200, {
        "Content-Type": "text/plain", "X-Big": "b" * 3000}, UP)})
    # one entry for each conn the agent may get
    s = stack(agents_rules=[rules(hello_seq=[{"max_frame": 2048}] * 16),
                            rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(be, STEP1 + _lns(
                  f"first {line} if=$is_plain break",
                  "second mode=async"))).start()
    st, _, body = s.request("/i/a")
    assert st == want and (body == UP) == (want == 200), (st, body)
    assert _taken(s) == [[], []]


@pytest.mark.parametrize("line,want", [
    ("mode=blocking fail=close", 503),
    ("mode=blocking fail=open", 200),
    ("mode=async", 200),
])
def test_no_other_line_for_a_dead_agent(stack, raw_backend, line, want):
    """the choice is final: when the agent of the line that takes the
    response is gone, its fail policy decides (an async line makes no
    copy) and the next line is not tried"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(be, (
                  "xngin_enable on; xngin_group second timeout=15s; "
                  + _lns(f"first {line} if=$is_plain break",
                         "second mode=blocking")))).start()
    s.agents[0].kill()
    assert wait_until(lambda: _agents_down(s, "first"))
    st, _, body = s.request("/i/a")
    assert st == want and (body == UP) == (want == 200), (st, body)
    assert res_notifies(s.agents[1].fresh_stats()) == 0


def test_false_condition_with_a_dead_agent(stack, raw_backend):
    """a response no condition holds for passes under `fail=close` with
    the agent gone; one it holds for does not"""
    be = raw_backend({"/i/html": HTML, "/i/plain": PLAIN})
    s = stack(agents_rules=[rules()], main_extra=MAPS, loc_blocks=_at(
        be, "xngin_enable on; xngin_group waf fail=open; "
            + _lns("waf mode=blocking fail=close if=$is_html"))).start()
    s.agents[0].kill()
    assert wait_until(lambda: _agents_down(s))
    st, _, body = s.request("/i/plain")
    assert (st, body) == (200, UP)
    assert s.request("/i/html")[0] == 503


@pytest.mark.parametrize("cond,want", [("$is_plain", 503), ("$is_html", 200)],
                         ids=["true", "false"])
def test_condition_before_the_size(stack, raw_backend, cond, want):
    """a declared length over the cap under `xngin_res_oversize fail`
    fails only a response the condition holds for"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules()], main_extra=MAPS, loc_blocks=_at(
        be, STEP + " xngin_res_body_max 4; xngin_res_oversize fail; "
        + _lns(f"waf mode=blocking fail=close if={cond}"))).start()
    st, _, body = s.request("/i/a")
    assert st == want and (body == UP) == (want == 200), (st, body)
    if want == 503:
        _logged(s, 503, "oversize")
    assert _taken(s) == [[]]


def test_one_group_on_several_lines(stack, raw_backend):
    """lines of one group need no `break`: the group gets a response
    once, with the parameters of its first line that matches"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)], main_extra=MAPS,
              loc_blocks=_at(be, STEP + _lns(
                  "waf mode=async if=$arg_copy",
                  "waf mode=blocking if=$arg_hold",
                  "waf mode=async if=$arg_late"))).start()
    for query, want, mode in (("copy=1&hold=1&late=1", 200, True),
                              ("hold=1&late=1", 403, False),
                              ("late=1", 200, True), ("", 200, None)):
        n = len(res_streams(s.agents[0]))
        assert s.request(f"/i/a?{query}")[0] == want, query
        if mode is not None:
            wait_stats(s.agents[0], lambda x: x["res_last"] == n + 1)
        s.agents[0].fresh_stats()
        got = [r["async"] for r in res_streams(s.agents[0])][n:]
        assert got == ([] if mode is None else [mode]), query


@pytest.mark.parametrize("fail,want", FAILS)
def test_one_group_takes_the_first_matching_parameters(stack, raw_backend,
                                                       fail, want):
    """timeout and fail policy are those of the matching line, not of
    another line of the group"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[DROP], main_extra=MAPS, loc_blocks=_at(
        be, STEP + _lns(
            f"waf mode=blocking timeout={LONG} fail={OTHER[fail]} "
            "if=$is_html",
            f"waf mode=blocking timeout=1s fail={fail} if=$is_plain",
            f"waf mode=blocking timeout={LONG} fail={OTHER[fail]}"
        ))).start()
    st, body, took = _get(s)
    assert st == want and (body == UP) == (fail == "open"), (st, body)
    assert 1.8 <= took < FAST, took


@pytest.mark.parametrize("path,want,taken", [
    ("/i/html", 403, [["/i/html"], []]),
    ("/i/plain", 200, [[], ["/i/plain"]]),
])
def test_hold_and_copy_in_one_location(stack, raw_backend, path, want,
                                       taken):
    """a blocking line for one media type and an async one for the
    rest: a response is held or copied, never both"""
    be = raw_backend({"/i/html": HTML, "/i/plain": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)] * 2,
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(be, STEP1 + _lns(
                  "first mode=blocking if=$is_html break",
                  "second mode=async"))).start()
    assert s.request(path)[0] == want
    wait_stats(s.agents[0 if taken[0] else 1], lambda x: x["res_last"])
    assert _taken(s) == taken


def test_streamed_response_ends_the_check(stack, raw_backend):
    """an SSE response a blocking line matches passes without a hold, as
    it does without a condition; the async line below does not get it"""
    be = raw_backend({"/": http_resp(
        200, {"Content-Type": "text/event-stream"}, UP)})
    s = stack(agents_rules=[rules(res_default=DENY)] * 2,
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(be, STEP1 + _lns(
                  "first mode=blocking if=$is_ok break",
                  "second mode=async"))).start()
    st, _, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    assert _taken(s) == [[], []]


@pytest.mark.parametrize("extra,ctype", [
    ("proxy_buffering off;", "text/plain"),
    ("", "application/grpc"),
], ids=["unbuffered", "grpc"])
def test_other_streamed_responses_end_the_check(stack, raw_backend, extra,
                                                ctype):
    """the same for an unbuffered upstream and for gRPC, also with the
    agent of the blocking line gone under `fail=close`"""
    be = raw_backend({"/": http_resp(200, {"Content-Type": ctype}, UP)})
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(be, (
                  f"xngin_enable on; xngin_group second; {extra} " + _lns(
                      "first mode=blocking fail=close if=$is_ok break",
                      "second mode=async")))).start()
    s.agents[0].kill()
    assert wait_until(lambda: _agents_down(s, "first"))
    st, _, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    s.agents[1].fresh_stats()
    assert _res_uris(s.agents[1]) == []


# ---- what a condition sees ----

@pytest.mark.parametrize("ctype,media,html", [
    ("text/html", "text/html", True),
    ("Text/HTML; Charset=UTF-8", "text/html", True),
    ("TEXT/html \t;a=b", "text/html", True),
    ("text/html; q=text/plain", "text/html", True),
    ("Text/Plain", "text/plain", False),
    ("text/htmlx", "text/htmlx", False),
    (None, "-", False),
])
@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_condition_on_the_media_type(stack, raw_backend, mode, ctype, media,
                                     html):
    """$xngin_response_media_type: the Content-Type without parameters,
    in lower case, not found without the header. The client gets the
    header as the upstream wrote it"""
    be = raw_backend({"/": http_resp(
        200, {"Content-Type": ctype} if ctype else {}, UP)})
    s = stack(agents_rules=[rules()], main_extra=MAPS
              + "log_format mt '$xngin_response_media_type';",
              loc_blocks=_at(be, f"{STEP} access_log logs/mt.log mt; "
                             + _lns(f"waf mode={mode} if=$is_html"))
              ).start()
    st, hdrs, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    assert hdrs.get("Content-Type") == ctype, hdrs
    assert s.wait_log(bool, name="mt.log") == media + "\n"
    if html:
        wait_stats(s.agents[0], lambda x: x["res_last"])
    assert _taken(s) == [["/i/a"] if html else []]


def test_condition_on_the_status(stack, raw_backend):
    """$status is the response's: only the 200 is held"""
    be = raw_backend({"/i/ok": PLAIN, "/i/err": http_resp(
        500, {"Content-Type": "text/plain"}, UP, reason="Error")})
    s = stack(agents_rules=[rules(res_default=DENY)], main_extra=MAPS,
              loc_blocks=_at(be, STEP + _lns(
                  "waf mode=blocking if=$is_ok"))).start()
    st, _, body = s.request("/i/err")
    assert (st, body) == (500, UP)
    assert s.request("/i/ok")[0] == 403
    assert _taken(s) == [["/i/ok"]]


@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_condition_for_each_body_source(stack, raw_backend, tmp_path, mode):
    """the condition sees the media type, and the agent gets the whole
    body, wherever the response comes from: a buffered and an unbuffered
    upstream, a cache MISS and HIT, a file, a gzipped upstream body, a
    range of the upstream's. An unbuffered response is copied, not
    held; a hold takes the client's Range away"""
    html = b"<html>" + b"0123456789" * 3000 + b"</html>"
    files = {"a.html": html, "a.txt": html}
    d = tmp_path / "www" / "st"
    d.mkdir(parents=True)
    for name, data in files.items():
        (d / name).write_bytes(data)

    def h(c, req):
        hd = {"Content-Type": "text/html; charset=utf-8" if
              req.path.endswith(".html") else "text/plain"}
        if req.path.startswith("/gz/"):
            c.sendall(http_resp(200, dict(hd, **{
                "Content-Encoding": "gzip"}), gzip.compress(html, mtime=0)))
        elif "range" in req.headers:
            c.sendall(http_resp(206, dict(hd, **{
                "Content-Range": f"bytes 0-9/{len(html)}"}), html[:10],
                reason="Partial Content"))
        else:
            c.sendall(http_resp(200, hd, html))
    be = raw_backend({"/": h})
    pp = f"proxy_pass http://{be.addr};"
    line = _lns(f"waf mode={mode} if=$is_html")
    locs = {"buf": pp, "unb": f"proxy_buffering off; {pp}", "gz": pp,
            "rng": pp, "st": f"root {tmp_path}/www; sendfile off; "
                             "types { text/html html; text/plain txt; }"}
    main = MAPS
    if HAVE_CACHE:
        locs["ca"] = f"proxy_cache rc; proxy_cache_valid 1m; {pp}"
        main += f"proxy_cache_path {tmp_path}/cache keys_zone=rc:1m;"
    s = stack(agents_rules=[rules()], main_extra=main, loc_blocks="".join(
        f"location /{k}/ {{ {STEP} xngin_res_body_max 256k; {line} {v} }}\n"
        for k, v in locs.items())).start()
    want = []
    for k in sorted(locs):
        for name in ("a.txt", "a.html") * (2 if k == "ca" else 1):
            hd = {"Range": "bytes=0-9"} if k == "rng" else None
            st, _, body = s.request(f"/{k}/{name}", headers=hd)
            part = k == "rng" and mode == "async"
            data = (html[:10] if part else
                    gzip.compress(html, mtime=0) if k == "gz" else html)
            assert (st, body) == (206 if part else 200, data), (k, name)
            if name == "a.html" and (mode, k) != ("blocking", "unb"):
                want.append((f"/{k}/{name}", len(data)))
                wait_stats(s.agents[0], lambda x: x["res_last"] == len(want))
    s.agents[0].fresh_stats()
    rs = res_streams(s.agents[0])
    assert [(r["uri"], r["len"]) for r in rs] == want
    assert not any(r["trunc"] or r["aborted"] for r in rs), rs
    # the cache answered its second pair
    hits = [p for _, p, _ in be.hits if p.startswith("/ca/")]
    assert len(hits) == (2 if HAVE_CACHE else 0), hits


def test_condition_on_an_address_list(stack, raw_backend):
    """a `geo` variable as the condition"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)], main_extra=MAPS,
              loc_blocks=_at(be, STEP + _lns(
                  "waf mode=blocking if=$listed"))).start()
    assert s.request("/i/a?ip=192.0.2.1")[0] == 200
    assert s.request("/i/a?ip=10.1.2.3")[0] == 403


@pytest.mark.parametrize("volatile,held", [("volatile;", True), ("", False)],
                         ids=["volatile", "cached"])
def test_condition_read_before_the_response(stack, raw_backend, volatile,
                                            held):
    """the rewrite phase reads the variable and the map over it before
    there is a response. The condition sees the response all the same
    when the map is `volatile`; without it nginx keeps the early value
    of the map"""
    be = raw_backend({"/": HTML})
    s = stack(agents_rules=[rules(res_default=DENY)], main_extra=(
                  "map $xngin_response_media_type $m { "
                  f"{volatile} default 0; ~^text/html$ 1; }}\n"
                  "log_format early '[$t1] [$t2]';"),
              loc_blocks=_at(be, STEP + " set $t1 $xngin_response_media_type;"
                             " set $t2 $m; access_log logs/early.log early; "
                             + _lns("waf mode=blocking if=$m"))).start()
    st, _, body = s.request("/i/a")
    assert st == (403 if held else 200) and (body == UP) != held, (st, body)
    assert s.wait_log(bool, name="early.log") == "[] [0]\n"


# ---- what a condition leaves behind ----

@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_condition_captures_and_the_next_reader(stack, raw_backend, mode):
    """each condition runs a regex that replaces $1. The next line, the
    agent's xngin_var, a response header and the access log read the
    location's own $1"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]},
              main_extra=MAPS + "log_format part '$uri [$part]';",
              loc_blocks="location ~ ^/i/(.+)$ { " + STEP1 + _lns(
                  f"first mode={mode} if=$rx_false break",
                  f"second mode={mode} if=$rx_part break")
              + " xngin_var part $part; add_header X-Part $1; "
                "access_log logs/part.log part; "
                f"proxy_pass http://{be.addr}; }}\n").start()
    st, hdrs, body = s.request("/i/part")
    assert (st, body) == (200, UP)
    got = wait_stats(s.agents[1], lambda x: x["res_last"])
    assert _taken(s) == [[], ["/i/part"]]
    assert dict(got["last_response"]["kvs"]["vars"]) == {"part": "part"}
    assert hdrs.get("X-Part") == "part", hdrs
    assert s.wait_log(bool, name="part.log") == "/i/part [part]\n"


@pytest.mark.parametrize("loc", ["regex", "prefix"])
@pytest.mark.parametrize("mode", ["blocking", "async"])
@pytest.mark.parametrize("last", ["true", "false"])
def test_access_log_same_as_without_conditions(stack, raw_backend, mode, loc,
                                               last):
    """the access log has the same values with and without `if=`: of a
    cached map over a header that a later filter adds, of captures (also
    where the location has none), and of the module's variables;
    whether the last condition checked was true or false"""
    be = raw_backend({"/": PLAIN})
    line = f"waf mode={mode}"
    conds = {"o": _lns(line) if last == "true" else "",
             "c": _lns(f"{line} if=$rx_false", f"{line} if=" + (
                 "$late" if last == "true" else "$late_false"))}
    locs = "".join(
        ("location ~ ^/%s/(.+)$" % p if loc == "regex" else f"location /{p}/")
        + f" {{ {STEP} {ln} add_header X-Late yes; "
          "access_log logs/same.log same; "
          f"proxy_pass http://{be.addr}; }}\n" for p, ln in conds.items())
    s = stack(agents_rules=[rules()], loc_blocks=locs, main_extra=MAPS + (
        "map $sent_http_x_late $late { '' none; "
        "default $sent_http_x_late; }\n"
        "map $sent_http_x_late $late_false { '' 0; "
        "default $sent_http_x_late; }\n"
        "log_format same '$status $late $late_false [$part] [$is_plain] "
        "$xngin_action $xngin_error $xngin_tap $xngin_response_media_type "
        "$body_bytes_sent';")).start()
    for p in conds:
        st, _, body = s.request(f"/{p}/part")
        assert (st, body) == (200, UP), p
    log = s.wait_log(lambda t: t.count("\n") == 2, name="same.log")
    without, with_if = log.splitlines()
    part = "part" if loc == "regex" else ""
    assert without.startswith(f"200 yes yes [{part}] [1] allow "), log
    assert with_if == without, log
    assert len(_taken(s)[0]) == (2 if last == "true" else 0)


def test_condition_keeps_request_id(stack, raw_backend):
    """a condition is the first reader of $request_id: the next one, the
    agent, a response header and the access log get the same id"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules()], main_extra=(
                  "map $request_id $id_false { volatile; default 0; }\n"
                  "log_format rid '$request_id';"),
              loc_blocks=_at(be, _lns(
                  "waf mode=async if=$id_false", "waf mode=async "
                  "if=$request_id") + " xngin_var rid $request_id; "
                  "add_header X-Rid $request_id; "
                  "access_log logs/rid.log rid;")).start()
    st, hdrs, _ = s.request("/i/a")
    rid = hdrs.get("X-Rid", "")
    assert st == 200 and re.fullmatch("[0-9a-f]{32}", rid), hdrs
    got = wait_stats(s.agents[0], lambda x: x["res_last"])
    assert dict(got["last_response"]["kvs"]["vars"]) == {"rid": rid}
    assert s.wait_log(bool, name="rid.log") == rid + "\n"


# ---- a condition that cannot be evaluated ----

@pytest.mark.skipif(not HAVE_FAULT, reason="no -DXNGIN_FAULT")
@pytest.mark.parametrize("hit", [1, 2], ids=["snapshot", "evaluation"])
@pytest.mark.parametrize("mode,first,want", [
    ("blocking", "$arg_no", 0),
    ("async", "$is_plain", 1),
])
def test_failed_condition(stack, raw_backend, mode, first, want, hit):
    """no memory to evaluate a condition: a blocking line takes the
    response though its condition is false, an async one does not though
    it is true. The next request is checked as usual"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loglevel="debug" if HAVE_DEBUG else "warn",
              nginx_env={"XNGIN_FAULT": f"resp_cond:{hit}"},
              loc_blocks=_at(be, STEP1 + _lns(
                  f"first mode={mode} if={first} break",
                  f"second mode={mode}"))).start()
    st, _, body = s.request("/i/a")
    assert (st, body) == (200, UP)
    wait_stats(s.agents[want], lambda x: x["res_last"])
    assert _taken(s) == [["/i/a"] if i == want else [] for i in (0, 1)]
    st, _, body = s.request("/i/b")
    assert (st, body) == (200, UP)
    wait_stats(s.agents[1 - want], lambda x: x["res_last"])
    assert _taken(s) == [["/i/a"] if i == want else ["/i/b"] for i in (0, 1)]
    if HAVE_DEBUG:
        assert _checked(s)[0] == (0, "first", "failed")
    assert_injected(s.error_log(), [("resp_cond", hit)])


@pytest.mark.skipif(not HAVE_FAULT, reason="no -DXNGIN_FAULT")
def test_failed_snapshot_fails_every_condition(stack, raw_backend):
    """without the copy of the variables no condition is evaluated: the
    site's second hit is the next request's copy. Lines without a
    condition need neither"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)] * 2,
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              nginx_env={"XNGIN_FAULT": "resp_cond:1,resp_cond:2"},
              loc_blocks=_at(be, STEP1 + _lns(
                  "first mode=async if=$is_plain break",
                  "first mode=async if=$is_ok break",
                  "second mode=blocking if=$arg_no break"))
              + f"location /u/ {{ {STEP1} "
              + _lns("first mode=async break")
              + f" proxy_pass http://{be.addr}; }}\n").start()
    assert s.request("/u/a")[0] == 200
    assert_injected(s.error_log(), [])
    assert s.request("/i/a")[0] == 403
    assert_injected(s.error_log(), [("resp_cond", 1)])
    assert s.request("/i/b")[0] == 403
    assert_injected(s.error_log(), [("resp_cond", 1), ("resp_cond", 2)])
    assert s.request("/i/c")[0] == 200
    wait_stats(s.agents[0], lambda x: x["res_last"] == 2)
    assert _taken(s) == [["/u/a", "/i/c"], ["/i/a", "/i/b"]]


# ---- no memory for the module's state of a response ----

@pytest.mark.skipif(not HAVE_FAULT, reason="no -DXNGIN_FAULT")
@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("case", ["hold", "policy", "no_ctx",
                                  "no_line_in_effect"])
def test_no_memory_for_the_response_state(stack, raw_backend, case, fail):
    """a response that would be held, or answered by the fail policy, and
    no memory for the module's state of it: `fail=` of its line decides,
    whatever the location's xngin_fail says. `close` ends the request
    without an answer, `open` passes the response. When the request has
    no state yet either (an answer from the rewrite phase), no line is
    chosen: `close` when one of the blocking lines says so, and the
    location's xngin_fail when none of them is in effect. The next
    request is inspected as usual"""
    be = raw_backend({"/": PLAIN})
    other = OTHER[fail]
    ret = f"default_type text/plain; return 200 '{UP.decode().strip()}';"
    line = f"first mode=blocking timeout=15s fail={fail}"
    conf = {
        "hold": f"{STEP1} xngin_fail {other}; {_lns(line)} "
                f"proxy_pass http://{be.addr};",
        # never held: the state is for the fail policy's own answer
        "policy": f"{STEP1} xngin_fail {other}; {_lns(line)} "
                  "xngin_res_body_max 4; xngin_res_oversize fail; "
                  f"proxy_pass http://{be.addr};",
        "no_ctx": f"{STEP1} xngin_fail {other}; "
                  + _lns("first mode=blocking fail=open if=$arg_no break",
                         f"second mode=blocking fail={fail} if=$arg_no")
                  + ret,
        "no_line_in_effect": f"xngin_fail {fail}; "
                  + _lns(f"first mode=blocking fail={other}") + ret,
    }[case]
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]},
              nginx_env={"XNGIN_FAULT": "resp_state:1"},
              loc_blocks=f"location /i/ {{ {conf} }}\n").start()
    buf, _ = _raw_get(s, timeout=15)
    assert_injected(s.error_log(), [("resp_state", 1)])
    if fail == "close":
        assert buf == b"", buf[:300]
    else:
        assert parse_head(buf)[0] == 200, buf[:300]
        assert buf.rstrip().endswith(UP.strip()), buf[-300:]
    assert _taken(s) == [[], []]

    st, body, _ = _get(s, "/i/b")
    want = 503 if (case, fail) == ("policy", "close") else 200
    assert st == want and (UP.strip() in body) == (want == 200), (st, body)
    assert _taken(s) == [["/i/b"] if case == "hold" else [], []]
    assert_injected(s.error_log(), [("resp_state", 1)])


# ---- the memory of the conditions ----

def test_conditions_leave_no_memory_behind(stack, raw_backend):
    """the copy of the variables that is made for the conditions of a
    response is freed, whether the condition is false or true: the worker
    does not grow with the responses checked"""
    be = raw_backend({"/": PLAIN})
    # a copy has every variable the configuration names: 16 bytes each
    names = " ".join(f"'$arg_v{i}'" for i in range(1500))
    s = stack(agents_rules=[rules()],
              main_extra=MAPS + f"log_format many {names};\n",
              loc_blocks=_at(be, STEP + _lns(
                  "waf mode=blocking if=$is_html",
                  "waf mode=blocking if=$is_plain"))).start()
    pid = worker_pid(s)
    if has_asan(pid):
        pytest.skip("ASan keeps freed memory in quarantine: RSS shows "
                    "no free")
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=60)

    def ask(n):
        for _ in range(n):
            conn.request("GET", "/i/a")
            r = conn.getresponse()
            assert (r.status, r.read()) == (200, UP)
        return rss_kib(pid)
    first = ask(300)                    # the pools and buffers are there
    grown = ask(2000) - first
    print("worker RSS, KiB:", first, "+", grown)
    conn.close()
    assert res_notifies(s.agents[0].fresh_stats()) == 2300
    # never freed, the copies are 2000 x 24000 bytes: 46 MiB
    assert grown < 12 * 1024, (first, grown)


# ---- Range, 103 and hops with conditions ----

MULTI = {"Range": "bytes=0-1,4-5"}


@pytest.mark.parametrize("tail", [(), ("third mode=async",)],
                         ids=["no_line", "async_line"])
@pytest.mark.parametrize("fails,want", [
    (("close", "close"), 503),
    (("open", "close"), 503),
    (("close", "open"), 503),
    (("open", "open"), 206),
])
def test_multi_range_with_false_conditions(stack, raw_backend, fails, want,
                                           tail):
    """`xngin_res_range fail`: a multipart/byteranges answer to the
    client's Range gets the fail policy though no blocking line matches,
    `close` when one of them says so. An async line that matches gets no
    copy of it"""
    be = raw_backend({"/": MULTIPART})
    s = stack(agents_rules=[rules() for _ in range(3)], **THREE,
              loc_blocks=_at(be, STEP1 + " xngin_res_range fail; " + _lns(
                  f"first mode=blocking fail={fails[0]} if=$is_html break",
                  f"second mode=blocking fail={fails[1]} if=$arg_no break",
                  *tail))).start()
    st, _, body = s.request("/i/a", headers=MULTI)
    assert st == want and (body == PARTS) == (want == 206), (st, body)
    _logged(s, want, "range")
    assert [h.get("range") for _, _, h in be.hits] == [MULTI["Range"]]
    assert _taken(s) == [[], [], []]


@pytest.mark.parametrize("case", ["streamed", "first_cannot",
                                  "second_cannot"])
def test_multi_range_with_false_conditions_released(stack, raw_backend,
                                                    case):
    """the exceptions of a hold apply to it as well: an unbuffered
    response passes, and one whose agents cannot take responses, asked
    of the first blocking line's group. The async line gets no copy"""
    be = raw_backend({"/": MULTIPART})
    can, cannot = rules(), dict(rules(), drop_caps=xnap.CAP_RESP)
    s = stack(agents_rules=[cannot if case == "first_cannot" else can,
                            cannot if case == "second_cannot" else can,
                            can], **THREE, loc_blocks=_at(
        be, STEP1 + " xngin_res_range fail; "
        + ("proxy_buffering off; " if case == "streamed" else "") + _lns(
            "first mode=blocking fail=close if=$is_html break",
            "second mode=blocking fail=close if=$is_html break",
            "third mode=async"))).start()
    st, _, body = s.request("/i/a", headers=MULTI)
    want = 503 if case == "second_cannot" else 206
    assert st == want and (body == PARTS) == (want == 206), (st, body)
    assert _taken(s) == [[], [], []]


@pytest.mark.parametrize("fails,cannot,want", [
    (("close", "open"), None, 206),
    (("open", "close"), None, 503),
    (("close", "close"), 0, 503),
    (("close", "close"), 1, 206),
], ids=["open", "close", "first_cannot", "second_cannot"])
def test_multi_range_with_a_true_condition(stack, raw_backend, fails,
                                           cannot, want):
    """a blocking line whose condition holds takes the multi-range answer
    like any other response: its own fail policy decides, and its own
    group is asked whether it can take responses, not the policy and the
    group that stand for the lines when none of them matches"""
    be = raw_backend({"/": MULTIPART})
    can, no = rules(), dict(rules(), drop_caps=xnap.CAP_RESP)
    s = stack(agents_rules=[rules()]
              + [no if cannot == i else can for i in (0, 1)],
              extra_groups={"first": [0], "second": [1], "third": [2]},
              main_extra=MAPS, loc_blocks=_at(
        be, STEP1 + " xngin_res_range fail; " + _lns(
            f"second mode=blocking fail={fails[0]} if=$arg_no break",
            f"third mode=blocking fail={fails[1]} if=$is_partial"))).start()
    st, _, body = s.request("/i/a", headers=MULTI)
    assert st == want and (body == PARTS) == (want == 206), (st, body)
    if cannot != 1:
        _logged(s, want, "range")
    assert _taken(s) == [[], [], []]


@pytest.mark.parametrize("case", ["unprompted", "single", "pass",
                                  "async_only"])
def test_partial_response_with_a_false_condition(stack, raw_backend, case):
    """a 206 that is no multi-range answer under `xngin_res_range fail`
    follows the conditions: a multipart/byteranges one without a client
    Range, a single range, any under `pass`, and any where no blocking
    line is in effect. The async line gets its copy"""
    one = http_resp(206, {"Content-Type": "text/plain",
                          "Content-Range": "bytes 0-1/9"}, b"ab",
                    reason="Partial Content")
    be = raw_backend({"/": one if case == "single" else MULTIPART})
    lines = () if case == "async_only" else (
        "first mode=blocking fail=close if=$is_html break",)
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(
        be, STEP1 + " xngin_res_range "
        + ("pass; " if case == "pass" else "fail; ")
        + _lns(*lines, "second mode=async"))).start()
    st, _, body = s.request("/i/a", headers={
        "unprompted": None, "single": {"Range": "bytes=0-1"}}.get(case,
                                                                  MULTI))
    assert (st, body) == (206, b"ab" if case == "single" else PARTS)
    wait_stats(s.agents[1], lambda x: x["res_last"])
    assert _taken(s) == [[], ["/i/a"]]


def test_multipart_with_a_false_condition_under_strip(stack, raw_backend):
    """under the default `xngin_res_range strip` the upstream never sees
    the client's Range: a multipart/byteranges 206 it sends all the same
    follows the conditions, `fail=close` or not"""
    be = raw_backend({"/": MULTIPART})
    s = stack(agents_rules=[rules(), rules()],
              extra_groups={"first": [0], "second": [1]}, main_extra=MAPS,
              loc_blocks=_at(be, STEP1 + _lns(
                  "first mode=blocking fail=close if=$is_html break",
                  "second mode=async"))).start()
    st, _, body = s.request("/i/a", headers=MULTI)
    assert (st, body) == (206, PARTS)
    assert [h.get("range") for _, _, h in be.hits] == [None]
    wait_stats(s.agents[1], lambda x: x["res_last"])
    assert _taken(s) == [[], ["/i/a"]]


def test_range_strip_with_a_false_condition(stack, raw_backend):
    """the client's Range is removed from the upstream request wherever a
    line may hold: the condition is not known yet"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)], main_extra=MAPS,
              loc_blocks=_at(be, STEP + _lns(
                  "waf mode=blocking if=$is_html"))).start()
    st, _, body = s.request("/i/a", headers={"Range": "bytes=0-3"})
    assert (st, body) == (200, UP)
    assert [h.get("range") for _, _, h in be.hits] == [None]
    assert _taken(s) == [[]]


@pytest.mark.skipif(not HAVE_EARLY_HINTS,
                    reason="no early hints in this server")
def test_early_hints_with_a_false_condition(stack, raw_backend):
    """an upstream's 103 is suppressed wherever a line may hold"""
    be = raw_backend({"/": EARLY_HINTS + PLAIN})
    s = stack(agents_rules=[rules(res_default=DENY)], main_extra=MAPS,
              loc_blocks=_at(be, STEP + " early_hints 1; " + _lns(
                  "waf mode=blocking if=$is_html"))).start()
    buf, _ = _raw_get(s, timeout=10)
    assert buf.startswith(b"HTTP/1.1 200 ") and buf.endswith(UP), buf


@pytest.mark.parametrize("cond", [True, False], ids=["true", "false"])
@pytest.mark.parametrize("target", ["may_hold", "async_only"])
@pytest.mark.parametrize("hop", ["error_page", "accel"])
def test_hop_between_hold_and_copy(stack, raw_backend, hop, target, cond):
    """error_page and X-Accel-Redirect between a location that may hold
    and one that only copies: the target's lines and conditions decide
    on the target's response. The header a request verdict set before
    the hop is applied where a line may hold, whatever its condition,
    and not where every line is async"""
    be = raw_backend({
        "/i/": (http_resp(500, {"Content-Type": "text/html"}, b"ERR\n",
                          reason="Error") if hop == "error_page" else
                http_resp(200, {"Content-Type": "text/html",
                                "X-Accel-Redirect": "/t/a"})),
        "/t/": PLAIN})
    r = rules(req_rules=[{"match": {}, "verdict": {
        "action": "allow", "res_hdr_set": {"X-Hop": "1"}}}],
        res_default=DENY)
    hold, copy = (_lns(f"waf mode={m} if={{}}") for m in ("blocking",
                                                          "async"))
    src, dst = (copy, hold) if target == "may_hold" else (hold, copy)
    pp = f"proxy_pass http://{be.addr};"
    s = stack(agents_rules=[r], main_extra=MAPS, loc_blocks=(
        f"location /i/ {{ {STEP} {src.format('$is_ok')} "
        "proxy_intercept_errors on; error_page 500 =200 /t/a; "
        f"{pp} }}\n"
        "location /t/ { xngin_enable on; xngin_group waf timeout=15s; "
        "xngin_internal off; "
        f"{dst.format('$is_plain' if cond else '$is_html')} {pp} }}\n")
        ).start()
    st, hdrs, body = s.request("/i/a")
    held = cond and target == "may_hold"
    assert st == (403 if held else 200) and (body == UP) != held, (st, body)
    assert hdrs.get("X-Hop") == ("1" if target == "may_hold" else None), hdrs
    if cond:
        wait_stats(s.agents[0], lambda x: x["res_last"])
    s.agents[0].fresh_stats()
    assert [(r["async"], r["status"]) for r in res_streams(s.agents[0])] == (
        [(not held, 200)] if cond else [])
    no_alerts(s)


@pytest.mark.parametrize("cond,want", [("$is_416", [416]), ("$is_ok", [])])
def test_conditions_run_again_for_the_replacing_response(stack, tmp_path,
                                                         cond, want):
    """an unsatisfiable Range on a file: nginx replaces the 200 with a
    416 below the module. The 416 passes the conditions as a response of
    its own; no copy of the 200 was sent"""
    d = tmp_path / "www" / "i"
    d.mkdir(parents=True)
    (d / "f").write_bytes(UP)
    s = stack(agents_rules=[rules()], main_extra=MAPS, loc_blocks=(
        f"location /i/ {{ {_lns(f'waf mode=async if={cond}')} "
        f"root {tmp_path}/www; }}\n")).start()
    assert s.request("/i/f", headers={"Range": "bytes=100-"})[0] == 416
    if want:
        wait_stats(s.agents[0], lambda x: x["res_last"])
    s.agents[0].fresh_stats()
    assert [r["status"] for r in res_streams(s.agents[0])] == want
    no_alerts(s)


# ---- a reload under a held response ----

@pytest.mark.parametrize("process", ["workers", "single"])
def test_reload_keeps_the_line_of_a_held_response(stack, raw_backend,
                                                  process):
    """a response held while nginx reloads ends by the timeout and the
    fail policy its line had, not by those of the new configuration: in
    the old worker, and with `master_process off`, where the one process
    goes on with both configurations. The old worker then exits without
    an alert"""
    be = raw_backend({"/": PLAIN})
    old, new = "timeout=3s fail=open", f"timeout={LONG} fail=close"
    s = stack(agents_rules=[DROP], loglevel="notice", loc_blocks=_at(
        be, f"{STEP} xngin_timeout {LONG}; "
            f"xngin_response_group waf mode=blocking {old};"))

    def edit(*pairs):
        with open(s.conf) as f:
            conf = f.read()
        for a, b in pairs:
            assert conf.count(a) == 1, a
            conf = conf.replace(a, b)
        with open(s.conf, "w") as f:
            f.write(conf)
    if process == "single":
        edit(("master_process on;", "master_process off;"),
             ("daemon on;", "daemon off;"))
    s.start()
    got = []
    t = threading.Thread(target=lambda: got.append(_get(s, timeout=50)))
    t.start()
    try:
        assert wait_stats(s.agents[0],
                          lambda x: x["res_last"])["res_last"] == 1
        edit((old, new))
        if process == "single":
            proc = s.procs[-1]
            proc.send_signal(signal.SIGHUP)
            assert wait_until(lambda: "reconfiguring" in s.error_log())
        else:
            before = s.worker_pids()
            os.kill(s.master_pid(), signal.SIGHUP)
            assert wait_until(lambda: s.worker_pids() - before, 15)
        assert not got, got             # the reload came in time
    finally:
        t.join(50)
    assert got and got[0][:2] == (200, UP) and got[0][2] < FAST, got
    assert "[emerg]" not in s.error_log(), s.error_log()[-2000:]
    if process == "workers":
        assert wait_gone(before, 15), "the old worker did not exit"
        no_alerts(s)
    else:
        assert proc.poll() is None
        proc.send_signal(signal.SIGQUIT)
        try:
            assert proc.wait(timeout=15) == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
