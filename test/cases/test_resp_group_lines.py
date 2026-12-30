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

The last part is what the levels around a location make of its lines, and
a reload under a held response.

See also test_resp_group_conf.py (which lines are in effect),
test_resp_scope.py (Range strip per location) and
test_resp_async_tap.py (the "has no effect" warnings).
"""

import os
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
from resp_tap_util import group_stat, no_alerts, res_streams, wait_stats
from stacklib import HAVE_EARLY_HINTS, wait_gone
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
