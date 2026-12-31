"""The chain of a location's xngin_group lines: the steps run in the
order of the lines, each with its own group, timeout and fail policy,
and what one step did to the request is what the next one gets.

Then `if=` and `break`: which lines a request gets, what happens when
none matches, when one of several does, when a condition cannot be
evaluated, what a condition leaves behind, and internal redirects and
subrequests into a location with conditions.

Then request bodies: what the agents get and when the upstream does,
with one line that matches, with several and with none.

Last, conditional lines in a location whose responses go to several
agents (test_resp_multi_tap.py has those copies alone)."""

import asyncio
import gzip
import http.client
import json
import re
import socket
import threading
import time
import urllib.error

import pytest

import h3client
import stacklib
import xnap
from frame_agent import FrameAgent, conn_status, group_status, verdict
from resp_path_util import (RawBackend, chunk, dead_sock, hits,  # noqa: F401
                            http_resp, parse_head, raw_backend,
                            raw_exchange, req_notifies, res_notifies,
                            rules, wait_until)
from resp_tap_util import (body_of, check_tap, has_asan, no_alerts,
                           res_streams, rss_kib, wait_stats, worker_pid)
from stacklib import HAVE_AUTH, HAVE_DEBUG, HAVE_FAULT, assert_injected
from test_deny_body_stream import _H2c
from test_h3_deny import REQUEST_CANCELLED

ALLOW = {"default": {"action": "allow"}, "rules": []}
DENY451 = {"default": {"action": "deny", "status": 451}, "rules": []}
DENY403 = {"default": {"action": "deny", "status": 403}, "rules": []}

# sent by the stub in place of a verdict: its conn drains, no new stream
# goes to it, and the open one waits until the step's timeout
DISCON = xnap.enc_frame(
    xnap.FT_DISCON, 0, 0, 0,
    xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(2)))
    + xnap.enc_kv("reason", "chain-test"))


def _behavior(**behavior):
    return {"default": {"action": "allow"},
            "rules": [{"match": {}, "behavior": behavior}]}


def _chain(*lines):
    return "\n            ".join(f"xngin_group {ln};" for ln in lines)


def _post(s, data=b"original"):
    return s.request("/p", method="POST", data=data,
                     headers={"content-type": "text/plain"}, timeout=30)


@pytest.mark.parametrize("how", ["dead", "timeout", "conn-lost"])
def test_middle_step_fails_open(stack, how):
    """the second of three steps fails under its own fail=open: the
    third still decides.  Its own timeout too: the location's is far
    longer"""
    step2 = _behavior(garbage=True) if how == "conn-lost" \
        else _behavior(drop=True)
    s = stack(agents_rules=[ALLOW, step2, DENY451], timeout="20s",
              fail="close",
              extra_groups={"s1": [0], "s3": [2],
                            "s2": [dead_sock("mid")] if how == "dead"
                            else [1]},
              loc_group=_chain("s1", "s2 fail=open timeout=300ms",
                               "s3")).start()
    t0 = time.monotonic()
    st, _, body = s.request("/p", timeout=30)
    took = time.monotonic() - t0
    assert st == 451, body[:200]
    assert took < 10, took
    if how == "timeout":
        assert took >= 0.3, took
    asked = [req_notifies(a.fresh_stats()) for a in s.agents]
    assert (asked[0], asked[2]) == (1, 1), asked
    assert (asked[1] == 0) == (how == "dead"), asked


@pytest.mark.parametrize("how", ["inline", "streamed"])
def test_later_steps_get_the_replaced_body(stack, how):
    """the first of three steps replaces the request body, with
    `req-body` in the verdict or with BODY frames after it: both later
    steps and the upstream get the replacement"""
    step1 = {"default": {"action": "allow", "req_body": "REPLACED"},
             "rules": []}
    if how == "streamed":
        step1 = {"default": {"action": "allow"}, "rules": [
            {"match": {}, "verdict": {"action": "allow",
                                      "body_stream": True},
             "behavior": {"stream_body": "REPLACED"}}]}
    s = stack(agents_rules=[step1, ALLOW, ALLOW], timeout="5s",
              extra_groups={"s1": [0], "s2": [1], "s3": [2]},
              loc_group=_chain("s1", "s2", "s3"),
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    st, _, body = _post(s)
    assert st == 200, body[:200]
    assert json.loads(body)["body"] == "REPLACED"
    stats = [a.fresh_stats() for a in s.agents]
    assert [x["last_body"] for x in stats] == ["original", "REPLACED",
                                               "REPLACED"]
    assert [x["notifies"] for x in stats] == [1, 1, 1]


@pytest.mark.parametrize("how", ["timeout", "conn-lost"])
def test_retry_in_the_second_step(stack, how):
    """the second step's first agent fails the stream: the retry goes to
    the other agent of the same group, with the whole body, and its
    verdict counts.  The first step is not asked again"""
    first = _behavior(garbage=True) if how == "conn-lost" \
        else _behavior(raw_hex=DISCON.hex())
    # a lost conn retries at once, well before the step's timeout
    limit = 10 if how == "conn-lost" else 1
    s = stack(agents_rules=[ALLOW, first, DENY451], timeout="20s",
              fail="open",
              extra_groups={"s1": [0], "s2": [1, 2]},
              loc_group=_chain("s1", f"s2 fail=close timeout={limit}s"),
              loc_extra="xngin_body_inspect on;").start()
    t0 = time.monotonic()
    st, _, body = _post(s)
    took = time.monotonic() - t0
    assert st == 451, body[:200]
    assert took < 10, took
    if how == "timeout":
        assert took >= 1.0, took
    stats = [a.fresh_stats() for a in s.agents]
    assert [x["notifies"] for x in stats] == [1, 1, 1]
    assert [x["last_body"] for x in stats] == ["original"] * 3


# ---- which lines a request gets ----

S123 = {"s1": [0], "s2": [1], "s3": [2]}
S12 = {"s1": [0], "s2": [1]}
HITS = "location = /__hits__ { proxy_pass http://backend; }\n"
MAPS = """
    geo $arg_ip $listed { default 0; 10.0.0.0/8 1; }
    map $request_method $is_post { default 0; POST 1; }
    # each runs a regex of its own, which replaces the location's $1
    map $uri $rx_true { ~^/(.) 1; default 0; }
    map $uri $rx_false { ~^/(.) 0; default 1; }
"""


def _asked(s):
    """the http-request NOTIFYs each agent of the stack got"""
    return [req_notifies(a.fresh_stats()) for a in s.agents]


def _asks(s, n, more, what):
    """the request just made asked each agent `more` times; n: the
    counts so far, updated"""
    n[:] = [a + b for a, b in zip(n, more, strict=True)]
    for a, k in zip(s.agents, n):
        wait_stats(a, lambda x: req_notifies(x) >= k)
    assert _asked(s) == n, what


def _checked(s):
    """(line, group, result) of each line checked for a request, from
    the debug log"""
    return [(int(n), g, res) for n, g, res in re.findall(
        r'xngin: request line (\d+) "(\w+)": (\w+)', s.error_log())]


THREE = ("s1 if=$arg_a", "s2 if=$arg_b", "s3 if=$arg_c")


@pytest.mark.parametrize("lines,wants", [
    # false: an empty value or "0", and nothing else
    (THREE, {"": "", "a=0&b=&c=0": "", "a=1": "1", "b=00": "2",
             "c=no": "3", "a=1&c=1": "13", "a=1&b=1&c=1": "123"}),
    # a line without a condition is there for every request
    (("s1", "s2 if=$arg_b", "s3"), {"": "13", "b=1": "123"}),
    # `break` ends the check after a line that matches, only then
    (("s1 if=$arg_a break", "s2", "s3"), {"a=1": "1", "a=0": "23"}),
    (("s1", "s2 if=$arg_b break", "s3"), {"b=1": "12", "": "13"}),
    (("s1 if=$arg_a", "s2 if=$arg_b break", "s3 if=$arg_c"),
     {"a=1&c=1": "13"}),
    (("s1", "s2 break", "s3"), {"": "12"}),
], ids=["conditions", "plain-lines", "break-first", "break-middle",
        "break-not-reached", "break-plain"])
@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_lines_that_match(stack, mode, lines, wants):
    s = stack(agents_rules=[ALLOW] * 3, extra_groups=S123,
              loc_group=_chain(*lines),
              loc_extra=f"xngin_mode {mode};").start()
    n = [0, 0, 0]
    for query, want in wants.items():
        assert s.request(f"/p?{query}")[0] == 200, query
        _asks(s, n, [int(c in want) for c in "123"], query)


def test_chain_of_the_lines_that_match(stack):
    """the lines that match are the chain: an allow goes on to the next
    one, a deny ends it, and the last one that matches decides"""
    s = stack(agents_rules=[ALLOW, DENY451, DENY403], extra_groups=S123,
              loc_group=_chain(*THREE), loc_blocks=HITS).start()
    n = [0, 0, 0]
    for query, want, asked in (
            ("", 200, [0, 0, 0]),
            ("a=1", 200, [1, 0, 0]),        # the last one is left out
            ("b=1", 451, [0, 1, 0]),        # the first one is left out
            ("a=1&b=1", 451, [1, 1, 0]),
            ("b=1&c=1", 451, [0, 1, 0])):   # a deny hides it from the third
        h0 = hits(s)
        assert s.request(f"/p?{query}")[0] == want, query
        _asks(s, n, asked, query)
        assert hits(s) - h0 == (want == 200), query


def test_redirect_ends_the_chain(stack):
    """as a deny does: the lines after it are not asked, whether they
    match or not"""
    redirect = {"default": {"action": "redirect", "status": 302,
                            "location": "https://example.com/x"},
                "rules": []}
    s = stack(agents_rules=[ALLOW, redirect, DENY403], extra_groups=S123,
              loc_group=_chain("s1 if=$arg_a", "s2 if=$uri",
                               "s3 if=$arg_c")).start()
    n = [0, 0, 0]
    for query, asked in (("", [0, 1, 0]), ("a=1", [1, 1, 0]),
                         ("c=1", [0, 1, 0])):
        st, hdrs, _ = s.request(f"/p?{query}")
        assert (st, hdrs.get("Location")) == (
            302, "https://example.com/x"), query
        _asks(s, n, asked, query)


def test_one_group_on_two_lines_is_asked_twice(stack):
    s = stack(agents_rules=[ALLOW], loc_group=_chain(
        "waf if=$arg_a", "waf if=$arg_b")).start()
    for query, n in (("a=1&b=1", 2), ("a=1", 3), ("b=1", 4), ("", 4)):
        assert s.request(f"/p?{query}")[0] == 200
        assert _asked(s) == [n], query


@pytest.mark.parametrize("first,second", [
    ("timeout=20s", "timeout=300ms"), ("timeout=300ms", "timeout=20s")])
def test_parameters_are_those_of_the_matching_line(stack, first, second):
    """timeout and fail policy of a step come from its own line, not
    from the one at its place in the configuration"""
    a, b = "fail=close", "fail=open"
    if first == "timeout=300ms":
        a, b = b, a
    s = stack(agents_rules=[_behavior(drop=True)], timeout="20s",
              loc_group=_chain(f"waf {first} {a} if=$arg_a break",
                               f"waf {second} {b}")).start()
    t0 = time.monotonic()
    st, _, _ = s.request("/p" + ("?a=1" if first == "timeout=300ms"
                                 else ""), timeout=30)
    took = time.monotonic() - t0
    assert st == 200 and 0.3 <= took < 10, (st, took)


@pytest.mark.parametrize("cond,yes,no", [
    ("$listed", ("GET", "/p?ip=10.1.2.3", {}), ("GET", "/p?ip=192.0.2.1", {})),
    ("$is_post", ("POST", "/p", {}), ("GET", "/p", {})),
    ("$http_x_scan", ("GET", "/p", {"X-Scan": "1"}), ("GET", "/p", {})),
    ("$cookie_s$arg_s", ("GET", "/p", {"Cookie": "s=1"}), ("GET", "/p", {})),
], ids=["geo", "map-method", "header", "two-variables"])
def test_condition_sources(stack, cond, yes, no):
    s = stack(agents_rules=[DENY451], main_extra=MAPS,
              loc_group=_chain(f"waf if={cond}")).start()
    for (method, path, hdrs), want in ((no, 200), (yes, 451), (no, 200)):
        data = b"x" if method == "POST" else None
        assert s.request(path, method=method, headers=hdrs,
                         data=data)[0] == want
    assert _asked(s) == [1]


@pytest.mark.parametrize("cond,want", [("$http_x_a", [1, 0]),
                                       ("$http_x_b", [1, 1])])
def test_verdict_changes_no_condition(stack, cond, want):
    """every condition is evaluated before the first step: a header its
    verdict adds or removes does not count"""
    step1 = {"default": {"action": "allow", "hdr_set": {"X-A": "1"},
                         "hdr_unset": ["X-B"]}, "rules": []}
    s = stack(agents_rules=[step1, ALLOW], extra_groups=S12,
              loc_group=_chain("s1", f"s2 if={cond}")).start()
    st, _, body = s.request("/p", headers={"X-B": "1"})
    assert st == 200
    got = json.loads(body)["headers"]
    assert got.get("x-a") == "1" and "x-b" not in got, got
    assert _asked(s) == want


def test_lines_of_an_outer_level(stack):
    """the lines of the server with their conditions hold in a location
    without lines of its own, in an `if` block, and for a request that
    comes to no location.  A location's own lines replace them all, for
    the locations inside it too"""
    s = stack(agents_rules=[ALLOW, DENY451, DENY403], extra_groups=S123,
              srv_extra="xngin_enable on; "
                        + _chain("s1 if=$arg_a break", "s2 if=$arg_b"),
              loc_group="", loc_blocks=(
                  "location /if/ { if ($arg_q) { proxy_pass "
                  "http://backend; } proxy_pass http://backend; }\n"
                  f"location /own/ {{ {_chain('s3 if=$arg_b')} "
                  "proxy_pass http://backend; "
                  "location /own/in/ { proxy_pass http://backend; } }\n"),
              server_blocks=lambda s: (
                  f"server {{ listen {s.listen_port}; server_name none; "
                  "xngin_enable on; xngin_timeout 5s; root /nonexistent; "
                  + _chain("s1 if=$arg_a break", "s2 if=$arg_b")
                  + " }\n")).start()
    n = [0, 0, 0]
    for path, host, ok, deny in (
            ("/p", "a", 200, 451), ("/if/p", "a", 200, 451),
            ("/if/p?q=1", "a", 200, 451), ("/p", "none", 404, 451),
            ("/own/p", "a", 200, 403), ("/own/in/p", "a", 200, 403)):
        own = path.startswith("/own/")
        for query, want, asked in (
                ("", ok, ()), ("b=1", deny, (2,) if own else (1,)),
                ("a=1&b=1", deny if own else ok, (2,) if own else (0,))):
            url = path + ("&" if "?" in path else "?") + query
            got = s.request(url, headers={"Host": host})[0]
            for i in asked:
                n[i] += 1
            assert (got, _asked(s)) == (want, n), (url, host)


@pytest.mark.parametrize("volatile,want", [("", [1, 0]),
                                           ("volatile;", [0, 1])],
                         ids=["cached", "volatile"])
def test_map_read_before_the_conditions(stack, volatile, want):
    """nginx keeps the value of a map for the whole request: a condition
    sees the one an earlier `set` got, from before a rewrite, unless the
    map is `volatile`"""
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12, main_extra=(
        f"map $uri $old {{ {volatile} default 0; ~^/old/ 1; }}\n"
        f"map $uri $new {{ {volatile} default 0; ~^/new/ 1; }}\n"),
        srv_extra="set $seen $old$new;", loc_blocks=(
            "location /old/ { rewrite ^/old/(.*)$ /new/$1 last; }\n"
            f"location /new/ {{ xngin_enable on; "
            f"{_chain('s1 if=$old', 's2 if=$new')} "
            "proxy_pass http://backend; }\n")).start()
    st, _, body = s.request("/old/p")
    assert (st, json.loads(body)["path"]) == (200, "/new/p")
    assert _asked(s) == want


@pytest.mark.skipif(not HAVE_DEBUG, reason="needs the debug log")
@pytest.mark.parametrize("query,want", [
    ("a=1&b=1", [(0, "s1", "true"), (1, "s2", "true"), (2, "s3", "true")]),
    ("b=1", [(0, "s1", "false"), (1, "s2", "true"), (2, "s3", "true")]),
    ("c=1", [(0, "s1", "false"), (1, "s2", "false"), (2, "s3", "true")]),
])
def test_lines_are_checked_once(stack, upload, query, want):
    """one check per request, though the handler runs again: for the
    rest of the body and after the verdicts.  A location without `if=`
    and `break` checks nothing"""
    s = stack(agents_rules=[ALLOW] * 3, extra_groups=S123, timeout="5s",
              loglevel="debug",
              loc_group=_chain("s1 if=$arg_a", "s2 if=$arg_b", "s3"),
              loc_extra="xngin_body_inspect on;",
              loc_blocks="location /plain { xngin_enable on; "
                         + _chain("s1", "s2")
                         + " proxy_pass http://backend; }\n").start()
    assert s.request("/plain")[0] == 200
    assert _checked(s) == []
    up = upload(s, "h1-length", f"/p?{query}", 6)
    up.send(b"abc")
    assert wait_until(lambda: len(_checked(s)) >= 3)
    time.sleep(0.2)
    up.send(b"def")
    assert up.status() == 200
    assert _checked(s) == want


# ---- no line matches ----

NONE = "s1 if=$arg_on"
VLOG = ("log_format v '$uri $status action=$xngin_action score=$xngin_score "
        "reason=$xngin_reason error=$xngin_error cache=$xngin_cache "
        "agent=$xngin_agent rtt=$xngin_agent_rtt_us enc=$xngin_encode_us "
        "sys=$xngin_syscall_us ag=$xngin_agent_us';")


def _vline(s, uri):
    """the v.log line of *uri*, without the uri"""
    log = s.wait_log(lambda t: stacklib.uri_lines(t, uri), name="v.log")
    (line,) = stacklib.uri_lines(log, uri)
    return line.split(" ", 1)[1]


def test_nothing_matches_with_a_dead_agent(stack):
    """the fail policy is a line's: without one the request passes, and
    the variables show that no step ran"""
    s = stack(agents_rules=[ALLOW], main_extra=VLOG, fail="close",
              extra_groups={"s1": [dead_sock("none")]},
              loc_group=_chain(NONE),
              loc_extra="access_log logs/v.log v;").start()
    assert s.request("/no")[0] == 200
    assert s.request("/yes?on=1")[0] == 503
    assert _vline(s, "/no") == (
        "200 action=- score=0 reason=- error=- cache=bypass agent=- rtt=- "
        "enc=- sys=- ag=-")
    assert _vline(s, "/yes").startswith("503 action=- score=0 reason=- "
                                        "error=down cache=bypass")


BIG = b"0123456789abcdef" * 1024        # 16 KiB


def _post_raw(s, path, body, chunked=False):
    """one POST on a socket of its own: (status, response body)"""
    head = f"POST {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"
    if chunked:
        half = len(body) // 2
        data = (head + "Transfer-Encoding: chunked\r\n\r\n").encode() \
            + chunk(body[:half]) + chunk(body[half:]) + b"0\r\n\r\n"
    else:
        data = (head + f"Content-Length: {len(body)}\r\n\r\n").encode() \
            + body
    buf, eof, _ = raw_exchange(s.listen_port, data, timeout=10)
    assert eof, buf[:200]
    st, _, rest = parse_head(buf)
    return st, rest


@pytest.mark.parametrize("chunked", [False, True],
                         ids=["declared", "chunked"])
def test_nothing_matches_no_body_limit(stack, chunked):
    """a body over xngin_body_max under `xngin_body_uninspectable deny`
    is refused where a line matches and goes to the upstream whole where
    none does"""
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]},
              loc_group=_chain(NONE), loc_blocks=HITS,
              loc_extra="xngin_body_inspect on; xngin_body_max 4k;").start()
    st, body = _post_raw(s, "/p", BIG, chunked)
    assert st == 200, (st, body[:200])
    assert BIG in body
    assert _asked(s) == [0]
    h0 = hits(s)
    assert _post_raw(s, "/p?on=1", BIG, chunked)[0] == 413
    assert hits(s) == h0
    no_alerts(s)


def test_nothing_matches_no_head_limit(stack):
    """a request head the agent's frame cap cannot take: refused where a
    line matches, passed where none does"""
    pad = {f"X-Pad{i}": "p" * 3000 for i in range(6)}
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]},
              loc_group=_chain(NONE)).start()
    st, _, body = s.request("/p", headers=pad)
    assert st == 200, body[:200]
    assert json.loads(body)["headers"]["x-pad5"] == pad["X-Pad5"]
    assert s.request("/p?on=1", headers=pad)[0] == 400
    assert _asked(s) == [0]


@pytest.mark.parametrize("satisfy,access,want", [
    ("any", "allow 127.0.0.1; deny all;", 200),
    ("any", "deny all;", 403),
    ("all", "deny all;", 403),
    ("all", "allow 127.0.0.1; deny all;", 200),
])
def test_nothing_matches_leaves_access_to_the_others(stack, satisfy, access,
                                                     want):
    """a request without a line has no say in `satisfy`: it neither
    grants the access another module denies nor denies it"""
    s = stack(agents_rules=[DENY451], extra_groups={"s1": [0]},
              loc_group=_chain(NONE),
              loc_extra=f"satisfy {satisfy}; {access}").start()
    assert s.request("/p")[0] == want
    assert _asked(s) == [0]


def test_nothing_matches_but_the_client_is_banned(stack):
    """an IP ban binds the groups of the location, not the lines of the
    request"""
    s = stack(agents_rules=[_behavior(control={
        "op": "ban-ip", "ip": "127.0.0.1", "ttl": 60})],
        extra_groups={"s1": [0]}, loc_group=_chain(NONE)).start()
    assert s.request("/p")[0] == 200
    assert s.request("/p?on=1")[0] == 200
    assert wait_until(lambda: s.request("/p")[0] == 403)
    assert _asked(s) == [1]


def test_nothing_matches_but_the_ja4_is_banned(stack):
    """nor does a JA4 ban ask for a line: nginx answers the handshake
    with a TLS alert"""
    s = stack(agents_rules=[_behavior(control={
        "op": "ban-ja4", "ja4": "$hello", "ttl": 60})], ssl=True,
        srv_extra="xngin_tls_inspect on;", extra_groups={"s1": [0]},
        loc_group=_chain(NONE)).start()
    assert s.request("/p")[0] == 200
    assert s.request("/p?on=1")[0] == 200

    def refused():
        try:
            s.request("/p")
        except urllib.error.URLError as e:
            assert "alert" in str(e).lower(), e
            return True
        return False
    assert wait_until(refused)
    assert _asked(s) == [1]
    no_alerts(s)


@pytest.mark.parametrize("on", [False, True], ids=["none", "one"])
@pytest.mark.parametrize("mode", ["on", "async"])
def test_nothing_matches_and_the_response(stack, raw_backend, mode, on):
    """response inspection and the Range strip of a hold do not depend
    on the lines of the request.  Only a request NOTIFY makes the
    request-id a response NOTIFY repeats.  The verdict on a held
    response sets action, reason and score of a request no line matched
    too"""
    be = raw_backend({"/": http_resp(200, {"Content-Type": "text/plain"},
                                     b"UPSTREAM\n")})
    s = stack(agents_rules=[ALLOW, rules(res_default={
        "action": "deny", "status": 403, "score": 7, "reason": "res"})],
        extra_groups=S12, main_extra=VLOG, loc_blocks=(
        f"location /i/ {{ xngin_enable on; {_chain(NONE)} "
        "access_log logs/v.log v; "
        f"xngin_response {mode}; xngin_response_group s2; "
        f"proxy_pass http://{be.addr}; }}\n")).start()
    st, _, body = s.request("/i/a" + ("?on=1" if on else ""),
                            headers={"Range": "bytes=0-3"})
    assert st == (403 if mode == "on" else 200), body
    st2 = wait_stats(s.agents[1], lambda x: x["res_last"])
    assert res_notifies(st2) == 1
    assert _asked(s) == [int(on), 0]
    got = st2["last_response"]["request-id"]
    assert (got is not None) == on, got
    assert [h.get("range") for _, _, h in be.hits] == [
        None if mode == "on" else "bytes=0-3"]
    if mode == "on" and not on:
        assert _vline(s, "/i/a") == (
            "403 action=deny score=7 reason=res error=- cache=bypass "
            "agent=- rtt=- enc=- sys=- ag=-")
    no_alerts(s)


@pytest.mark.parametrize("mode", ["on", "async"])
def test_group_of_the_responses_is_the_first_line_s(stack, mode):
    """without an xngin_response_group the responses go to the group of
    the first line, whichever other lines match the request"""
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12,
              loc_group=_chain("s1 break", "s2 if=$arg_b"),
              loc_blocks="location /two/ { xngin_enable on; "
                         + _chain("s1", "s2 if=$arg_b")
                         + f" xngin_response {mode}; "
                           "proxy_pass http://backend; }\n",
              loc_extra=f"xngin_response {mode};").start()
    for n, (path, asked) in enumerate((
            ("/p?b=1", [1, 0]), ("/two/p", [2, 0]),
            ("/two/p?b=1", [3, 1])), 1):
        assert s.request(path)[0] == 200
        wait_stats(s.agents[0], lambda x: x["res_last"] == n)
        assert _asked(s) == asked, path
    assert [res_notifies(a.fresh_stats()) for a in s.agents] == [3, 0]


def test_nothing_matches_on_a_kept_connection(stack):
    """requests with and without a line, with bodies, take turns on one
    connection"""
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]},
              loc_group=_chain(NONE),
              loc_extra="xngin_body_inspect on;").start()
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=10)
    for i in range(6):
        data = b"body-%d" % i
        c.request("POST", "/p" + ("?on=1" if i % 2 else ""), body=data)
        r = c.getresponse()
        assert r.status == 200
        assert json.loads(r.read())["body"] == data.decode()
    c.close()
    st = s.agents[0].fresh_stats()
    assert (st["notifies"], st["last_body"]) == (3, "body-5")


# ---- the verdict cache ----

CACHE = {"main_extra": "xngin_cache_zone vc:1m; "
                       "log_format c '$uri $xngin_cache';"}
CACHE_LOC = ("xngin_cache_key $uri; access_log logs/c.log c;")


def _caches(s, uri, n):
    log = s.wait_log(lambda t: len(stacklib.uri_lines(t, uri)) >= n,
                     name="c.log")
    return [ln.split(" ", 1)[1] for ln in stacklib.uri_lines(log, uri)]


@pytest.mark.parametrize("action,st", [("allow", 200), ("deny", 403)])
def test_cache_needs_a_true_condition(stack, action, st):
    """the location's one line: a request it does not match gets no
    cached verdict, not even its own URI's deny, and stores none"""
    v = {"action": action, "cache_ttl": 60, "res_hdr_set": {"X-V": "1"}}
    if action == "deny":
        v["status"] = 403
    s = stack(agents_rules=[{"default": v, "rules": []}],
              extra_groups={"s1": [0]}, loc_group=_chain(NONE),
              loc_extra=CACHE_LOC, **CACHE).start()
    for query, want, asked in (("", 200, 0), ("?on=1", st, 1),
                               ("", 200, 1), ("?on=1", st, 1)):
        got, hdrs, _ = s.request("/k" + query)
        assert got == want, query
        assert (hdrs.get("X-V") == "1") == bool(query), hdrs
        assert _asked(s) == [asked]
    assert _caches(s, "/k", 4) == ["bypass", "miss", "bypass", "hit"]


def test_no_cache_with_two_lines_and_one_match(stack):
    """the cache is for a location with one line: the only line that
    matches neither looks up nor stores"""
    v = {"action": "deny", "status": 403, "cache_ttl": 60}
    s = stack(agents_rules=[{"default": v, "rules": []}, ALLOW],
              extra_groups=S12, loc_group=_chain("s1 if=$arg_a",
                                                 "s2 if=$arg_b"),
              loc_blocks=f"location /one/ {{ xngin_enable on; "
                         f"{_chain('s1')} {CACHE_LOC} "
                         "proxy_pass http://backend; }\n",
              loc_extra=CACHE_LOC, **CACHE).start()
    for n in (1, 2):
        assert s.request("/k?a=1")[0] == 403
        assert _asked(s) == [n, 0]
    assert s.request("/k?b=1")[0] == 200
    assert _asked(s) == [2, 1]
    assert _caches(s, "/k", 3) == ["bypass"] * 3
    # what a one-line location stored is not for this one either
    assert s.request("/one/k")[0] == 403
    assert s.request("/one/k")[0] == 403
    assert _asked(s) == [3, 1]
    assert _caches(s, "/one/k", 2) == ["miss", "hit"]


# ---- one line of several matches ----

EVIL = {"default": {"action": "allow"}, "rules": [
    {"match": {"body_contains": "evil"},
     "verdict": {"action": "deny", "status": 403}}]}
ONE = ("s1 if=$arg_no", "s2")


@pytest.mark.parametrize("lines", [ONE, ONE[::-1]],
                         ids=["first-out", "last-out"])
def test_only_match_gets_the_body_as_it_arrives(stack, agent, upload,
                                                lines):
    """as in a location with one line: the NOTIFY and the first part of
    the body reach the agent before the second part is sent"""
    agent.allow = True
    s = stack(agents_rules=[ALLOW], timeout="15s",
              extra_groups={"s1": [0], "s2": [agent.addr]},
              loc_group=_chain(*lines),
              loc_extra="xngin_body_inspect on;").start()
    assert wait_until(lambda: conn_status(s, "s2", agent)["ready"])

    def got():
        return [st["body"] for st in _streams(agent, "/p")]
    up = upload(s, "h1-length", "/p", 8)
    up.send(b"PART")
    assert wait_until(lambda: got() == [b"PART"]), got()
    up.send(b"-TWO")
    assert up.status() == 200
    assert got() == [b"PART-TWO"]


def test_only_match_gets_the_capped_prefix(stack):
    """under `xngin_body_uninspectable pass` the only line that matches
    gets the first xngin_body_max bytes of a body declared longer, and
    can deny it"""
    s = stack(agents_rules=[ALLOW, EVIL], extra_groups=S12,
              loc_group=_chain(*ONE),
              loc_extra="xngin_body_inspect on; xngin_body_max 4k; "
                        "xngin_body_uninspectable pass;").start()
    assert _post_raw(s, "/p", BIG)[0] == 200
    st = s.agents[1].fresh_stats()
    assert (st["body_bytes"], st["body_trunc"], st["req_last"]) == (
        4096, 1, 1)
    assert _post_raw(s, "/p", b"evil" + BIG)[0] == 403
    assert _asked(s) == [0, 2]


class _ByBody(FrameAgent):
    """denies a body with `evil` in it, allows any other"""

    def on_frame(self, conn, fr):
        if fr.type == xnap.FT_BODY and fr.flags & xnap.FL_BODY_LAST:
            evil = b"evil" in conn.streams()[-1]["body"]
            conn.send(verdict(fr.sid, "deny", 403) if evil
                      else verdict(fr.sid, "allow"))


@pytest.mark.parametrize("data,want", [(b"an evil body", 403),
                                       (b"a good body", 200)])
def test_only_match_waits_for_its_conn(stack, data, want):
    """no conn of the group is ready yet: the dispatch ahead of the body
    is undone, the body is read, and the request waits for the conn"""
    fa = _ByBody()
    fa.hello.clear()
    try:
        s = stack(agents_rules=[ALLOW], timeout="15s", fail="open",
                  extra_groups={"s1": [0], "s2": [fa.addr]},
                  loc_group=_chain(*ONE),
                  loc_extra="xngin_body_inspect on;").start()
        got = []
        t = threading.Thread(target=lambda: got.append(_post(s, data)[0]))
        t.start()
        # the agent says hello only once the request waits
        assert wait_until(lambda: group_status(s, "s2")["held"] == 1), got
        fa.hello.set()
        t.join(20)
        assert got == [want]
        assert [st["body"] for st in _streams(fa, "/p")] == [data]
        assert [group_status(s, g)["held"] for g in ("s1", "s2")] == [0, 1]
    finally:
        fa.stop()


@pytest.mark.parametrize("how", ["timeout", "conn-lost"])
@pytest.mark.parametrize("lines", [("s1 if=$arg_no", "s2 {}"),
                                   ("s2 {}", "s1 if=$arg_no")],
                         ids=["first-out", "last-out"])
def test_only_match_is_retried(stack, lines, how):
    """a failed stream of the only step goes to the other agent of its
    group, with the whole body"""
    first = _behavior(garbage=True) if how == "conn-lost" \
        else _behavior(raw_hex=DISCON.hex())
    limit = "fail=close timeout=" + ("10s" if how == "conn-lost" else "1s")
    s = stack(agents_rules=[ALLOW, first, DENY451], timeout="20s",
              fail="open", extra_groups={"s1": [0], "s2": [1, 2]},
              loc_group=_chain(*(ln.format(limit) for ln in lines)),
              loc_extra="xngin_body_inspect on;").start()
    st, _, body = _post(s)
    assert st == 451, body[:200]
    stats = [a.fresh_stats() for a in s.agents]
    assert [x["notifies"] for x in stats] == [0, 1, 1]
    assert [x["last_body"] for x in stats] == [None, "original", "original"]


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_only_match_fails_by_its_own_policy(stack, fail, want):
    other = {"close": "open", "open": "close"}[fail]
    s = stack(agents_rules=[ALLOW, _behavior(drop=True)], timeout="20s",
              fail=other, extra_groups=S12, loc_group=_chain(
                  f"s1 if=$arg_no fail={other}",
                  f"s2 fail={fail} timeout=300ms",
                  f"s1 if=$arg_no fail={other}")).start()
    t0 = time.monotonic()
    assert s.request("/p", timeout=30)[0] == want
    took = time.monotonic() - t0
    assert 0.3 <= took < 10, took
    asked = _asked(s)
    assert asked[0] == 0 and asked[1] >= 1, asked


def test_shed_copy_counts_on_the_group_of_its_line(stack):
    """no conn for the only line that matches, an async one: its own
    group counts the copy that was not sent, not that of the line left
    out"""
    s = stack(agents_rules=[ALLOW], extra_groups={
        "s1": [0], "s2": [dead_sock("shed")]},
        loc_group=_chain("s1 if=$arg_no", "s2 mode=async")).start()
    assert s.request("/p")[0] == 200
    assert [group_status(s, g)["shed"] for g in ("s1", "s2")] == [0, 1]


@pytest.mark.parametrize("early", [False, True], ids=["late", "early"])
@pytest.mark.parametrize("what", ["replacement", "page"])
def test_streamed_answer_with_the_last_line_left_out(stack, what, early):
    """the step before a line that does not match is the last one: its
    streamed body goes to the upstream, its streamed deny page to the
    client, also when the verdict comes ahead of the request body"""
    v = {"action": "allow", "body_stream": True}
    if what == "page":
        v = {"action": "deny", "status": 403, "body_stream": True,
             "content_type": "text/plain"}
    step = {"default": {"action": "allow"}, "rules": [
        {"match": {}, "verdict": v,
         "behavior": {"stream_body": "STREAMED", "early": early}}]}
    s = stack(agents_rules=[step, DENY451], extra_groups=S12, timeout="5s",
              loc_group=_chain("s1", "s2 if=$arg_no"), loc_blocks=HITS,
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    h0 = hits(s)
    st, _, body = _post(s)
    if what == "page":
        assert (st, body) == (403, b"STREAMED")
        assert hits(s) == h0
    else:
        assert st == 200, body[:200]
        assert json.loads(body)["body"] == "STREAMED"
    assert _asked(s) == [1, 0]
    no_alerts(s)


@pytest.mark.parametrize("late", [False, True], ids=["in-time", "too-late"])
def test_only_match_is_async(stack, upload, late):
    """the verdict of the only step that matches, an async one, is
    logged when it comes within the line's own timeout; after it the
    stream is gone.  The request waits for neither"""
    v = {"action": "deny", "status": 403, "score": 7}
    slow = {"default": {"action": "allow"}, "rules": [
        {"match": {}, "verdict": v, "behavior": {
            "delay_ms": 1500 if late else 0}}]}
    s = stack(agents_rules=[ALLOW, slow], timeout="20s", extra_groups=S12,
              loc_group=_chain("s1 if=$arg_no", "s2 mode=async timeout="
                               + ("300ms" if late else "15s"))).start()
    up = upload(s, "h1-length", "/p", 4)
    assert wait_until(lambda: s.agents[1].stats().get("notifies") == 1)
    assert wait_until(
        lambda: conn_status(s, "s2", s.agents[1])["streams"] == 0)
    if late:
        assert wait_until(
            lambda: s.agents[1].stats().get("verdicts") == 1)
        time.sleep(0.2)
    up.send(b"body")
    assert up.status() == 200
    up.close()              # nginx lingers and logs only after that
    log = s.wait_log("200 act=")
    assert ("act=- score=0 err=timeout" if late
            else "act=deny score=7 err=-") in log, log
    assert _asked(s) == [0, 1]
    no_alerts(s)


# ---- what a condition leaves behind ----

@pytest.mark.parametrize("rx", ["$rx_true", "$rx_false"])
def test_condition_keeps_the_captures(stack, raw_backend, rx):
    """a condition runs a regex that replaces $1: the next condition,
    the agent's xngin_var, the cache key, proxy_pass and the access log
    read the location's own $1"""
    be = raw_backend({"/": http_resp(200, {}, b"UP\n")})
    v = {"action": "allow", "cache_ttl": 60}
    s = stack(agents_rules=[{"default": v, "rules": []}, ALLOW],
              extra_groups=S12,
              main_extra=MAPS + "map $1 $is_part { ~^p(.)rt$ 1; default 0; }"
              " log_format p '$uri [$part] $xngin_cache';"
              " map $1 $part { volatile; default $1; }"
              " xngin_cache_zone vc:1m;",
              loc_blocks=(
                  "location ~ ^/i/(.+)$ { xngin_enable on; "
                  + _chain(f"s1 if={rx}", "s2 if=$is_part")
                  + " xngin_var part $1; access_log logs/p.log p; "
                    f"proxy_pass http://{be.addr}/up/$1; }}\n"
                  "location ~ ^/c/(.+)/. { xngin_enable on; "
                  + _chain("s1 if=$rx_true")
                  + " xngin_cache_key $1; access_log logs/p.log p; "
                    f"proxy_pass http://{be.addr}/c/$1; }}\n")).start()
    assert s.request("/i/part")[0] == 200
    assert [p for _, p, _ in be.hits] == ["/up/part"]
    asked = [int(rx == "$rx_true"), 1]
    assert _asked(s) == asked
    for a in s.agents[1 - asked[0]:]:
        got = a.fresh_stats()["last_request"]
        assert dict(got["vars"]) == {"part": "part"}
    assert s.wait_log(bool, name="p.log") == "/i/part [part] bypass\n"

    # one key for two paths, another for a third: the captures' own
    n = asked[0]
    for path, more in (("/c/k1/a", 1), ("/c/k1/b", 0), ("/c/k2/a", 1)):
        assert s.request(path)[0] == 200
        n += more
        assert _asked(s)[0] == n, path
    log = s.wait_log(lambda t: t.count("\n") == 4, name="p.log")
    assert log.splitlines()[1:] == ["/c/k1/a [k1] miss", "/c/k1/b [k1] hit",
                                    "/c/k2/a [k2] miss"]


@pytest.mark.parametrize("loc", ["regex", "prefix"])
@pytest.mark.parametrize("last", ["true", "false"])
def test_access_log_same_as_without_conditions(stack, loc, last):
    """the access log has the same values with and without `if=`: of a
    cached map over a header that is there only later, of captures (also
    where the location has none) and of the module's variables"""
    line = "s1" if last == "true" else "s1 mode=async"
    conds = {"o": _chain(line),
             "c": _chain("s2 if=$rx_false", "s2 if=$late_false", f"{line} "
                         "if=$request_method$late")}
    locs = "".join(
        ("location ~ ^/%s/(.+)$" % p if loc == "regex" else f"location /{p}/")
        + f" {{ xngin_enable on; {ln} add_header X-Late yes; "
          "access_log logs/same.log same; proxy_pass http://backend; }\n"
        for p, ln in conds.items())
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12,
              loc_blocks=locs, main_extra=MAPS + (
        "map $1 $part { volatile; default $1; }\n"
        "map $sent_http_x_late $late { '' none; "
        "default $sent_http_x_late; }\n"
        "map $sent_http_x_late $late_false { '' 0; "
        "default $sent_http_x_late; }\n"
        "log_format same '$status $late $late_false [$part] $upstream_status "
        "$xngin_error $xngin_cache $rx_false';")).start()
    for p in conds:
        assert s.request(f"/{p}/part")[0] == 200, p
    log = s.wait_log(lambda t: t.count("\n") == 2, name="same.log")
    without, with_if = log.splitlines()
    part = "part" if loc == "regex" else ""
    assert without == f"200 yes yes [{part}] 200 - bypass 0", log
    assert with_if == without, log
    assert _asked(s) == [2, 0]


def test_condition_keeps_request_id(stack):
    """a condition is the first reader of $request_id: the next
    condition, the agent, the upstream and the access log get one id, so
    two conditions that split the ids send each request to one agent"""
    s = stack(agents_rules=[
        {"default": {"action": "allow", "res_hdr_set": {f"X-S{i}": "1"}},
         "rules": []} for i in (1, 2)], extra_groups=S12, main_extra=(
        "map $request_id $low { default 0; ~^[0-7] 1; }\n"
        "map $request_id $high { default 1; ~^[0-7] 0; }\n"
        "log_format rid '$request_id';"),
        loc_group=_chain("s1 if=$low", "s2 if=$high"),
        loc_extra="xngin_var rid $request_id; "
                  "proxy_set_header X-Rid $request_id; "
                  "access_log logs/rid.log rid;").start()
    rids = []
    for _ in range(20):
        st, hdrs, body = s.request("/p")
        assert st == 200
        rid = json.loads(body)["headers"]["x-rid"]
        assert re.fullmatch("[0-9a-f]{32}", rid), rid
        rids.append(rid)
        k = int(rid[0] > "7")
        assert [f"X-S{i}" in hdrs for i in (1, 2)] == [k == 0, k == 1], rid
    got = s.agents[k].fresh_stats()["last_request"]
    assert dict(got["vars"]) == {"rid": rid}
    log = s.wait_log(lambda t: t.count("\n") == 20, name="rid.log")
    assert log.split() == rids


def test_conditions_leave_no_memory_behind(stack):
    """the copy of the variables is freed when a line matches, when a
    `break` ends the check and when no line matches"""
    # a copy has every variable the configuration names: 16 bytes each
    names = " ".join(f"'$arg_v{i}'" for i in range(1500))
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]},
              main_extra=f"log_format many {names};\n",
              loc_group=_chain("s1 if=$arg_a break", "s1 if=$arg_b")).start()
    pid = worker_pid(s)
    if has_asan(pid):
        pytest.skip("ASan keeps freed memory in quarantine: RSS shows "
                    "no free")
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=60)

    def ask(n):
        for i in range(n):
            conn.request("GET", "/p?" + ("a=1", "b=1", "")[i % 3])
            r = conn.getresponse()
            r.read()
            assert r.status == 200
        return rss_kib(pid)
    first = ask(300)                    # the pools and buffers are there
    grown = ask(2100) - first
    print("worker RSS, KiB:", first, "+", grown)
    conn.close()
    assert _asked(s) == [1600]
    # one of the three never freed is 700 x 24000 bytes: 16 MiB
    assert grown < 8 * 1024, (first, grown)


# ---- a condition that cannot be evaluated ----

needs_fault = pytest.mark.skipif(not HAVE_FAULT, reason="no -DXNGIN_FAULT")


@needs_fault
@pytest.mark.parametrize("hit", [1, 2], ids=["snapshot", "evaluation"])
@pytest.mark.parametrize("src", ["line", "location"])
@pytest.mark.parametrize("mode,query,failed", [
    ("blocking", "", 1),        # false, but the step runs
    ("async", "?a=1", 0),       # true, but the step does not
])
def test_failed_condition(stack, src, mode, query, failed, hit):
    """no memory to evaluate a condition: a blocking line runs, an async
    one does not, by `mode=` or else xngin_mode.  The next request is
    checked as usual"""
    other = {"blocking": "async", "async": "blocking"}[mode]
    line = f"s1 mode={mode}" if src == "line" else "s1"
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]},
              loc_group=_chain(f"{line} if=$arg_a"),
              loc_extra=f"xngin_mode {other if src == 'line' else mode};",
              loglevel="debug" if HAVE_DEBUG else "warn",
              nginx_env={"XNGIN_FAULT": f"resp_cond:{hit}"}).start()
    assert s.request("/p" + query)[0] == 200
    if failed:
        wait_stats(s.agents[0], lambda x: x["notifies"] == 1)
    else:
        time.sleep(0.3)
    assert _asked(s) == [failed]
    assert s.request("/p" + query)[0] == 200
    wait_stats(s.agents[0], lambda x: x["notifies"] == 1)
    assert _asked(s) == [1]
    if HAVE_DEBUG:
        assert _checked(s) == [(0, "s1", "failed"),
                               (0, "s1", "true" if query else "false")]
    assert_injected(s.error_log(), [("resp_cond", hit)])


@needs_fault
def test_failed_condition_denies(stack):
    """the request a failed condition sends to a blocking line gets that
    line's verdict and fail policy"""
    s = stack(agents_rules=[DENY451], extra_groups={"s1": [0]},
              loc_group=_chain("s1 if=$arg_a"),
              nginx_env={"XNGIN_FAULT": "resp_cond:1,resp_cond:2"}).start()
    assert s.request("/p")[0] == 451
    s.agents[0].kill()
    assert wait_until(lambda: not any(
        c["ready"] for a in group_status(s, "s1")["agents"]
        for c in a["conns"]))
    assert s.request("/p")[0] == 503
    assert s.request("/p")[0] == 200
    assert_injected(s.error_log(), [("resp_cond", 1), ("resp_cond", 2)])


@needs_fault
@pytest.mark.parametrize("hit", [1, 2], ids=["snapshot", "evaluation"])
@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_break_of_a_failed_condition(stack, mode, hit):
    """`break` counts only on a condition that is known to be true: a
    failed one does not take the lines below away, whatever its value
    would have been"""
    s = stack(agents_rules=[ALLOW, DENY451, ALLOW], extra_groups=S123,
              loc_group=_chain(f"s1 mode={mode} if=$arg_a break", "s2",
                               "s3"),
              nginx_env={"XNGIN_FAULT": f"resp_cond:{hit}"}).start()
    assert s.request("/p?a=1")[0] == 451
    first = int(mode == "blocking")
    assert _asked(s) == [first, 1, 0]
    # evaluated again: the `break` ends the check
    assert s.request("/p?a=1")[0] == 200
    wait_stats(s.agents[0], lambda x: x["notifies"] == first + 1)
    assert _asked(s) == [first + 1, 1, 0]
    assert_injected(s.error_log(), [("resp_cond", hit)])


@needs_fault
def test_failed_snapshot_fails_every_condition(stack):
    """without the copy of the variables no condition is evaluated, and
    the site's second hit is the next request's copy.  A location whose
    lines have only `break` needs no copy"""
    s = stack(agents_rules=[ALLOW] * 3, extra_groups=S123,
              loc_group=_chain("s1 if=$arg_no", "s2 mode=async if=$uri",
                               "s3 if=$arg_no break"),
              loc_blocks="location /b/ { xngin_enable on; "
                         + _chain("s1", "s2 break", "s3")
                         + " proxy_pass http://backend; }\n",
              nginx_env={"XNGIN_FAULT": "resp_cond:1,resp_cond:2"}).start()
    assert s.request("/b/")[0] == 200
    assert _asked(s) == [1, 1, 0]
    assert_injected(s.error_log(), [])
    assert s.request("/p")[0] == 200
    assert_injected(s.error_log(), [("resp_cond", 1)])
    assert _asked(s) == [2, 1, 1]
    assert s.request("/p")[0] == 200
    assert _asked(s) == [3, 1, 2]
    assert_injected(s.error_log(), [("resp_cond", 1), ("resp_cond", 2)])
    assert s.request("/p")[0] == 200
    wait_stats(s.agents[1], lambda x: x["notifies"] == 2)
    assert _asked(s) == [3, 2, 2]


@needs_fault
@pytest.mark.parametrize("satisfy", ["all", "any"])
def test_no_memory_for_the_matching_lines(stack, satisfy):
    """which lines match is lost: 500, not a pass, and no other access
    module grants it.  Not for a request without a match, nor in a
    location without `if=` and `break`"""
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]},
              main_extra=VLOG, loc_group=_chain("s1 if=$arg_a"),
              loc_extra=f"satisfy {satisfy}; allow all; "
                        "access_log logs/v.log v; xngin_response on; "
                        "xngin_response_group waf;",
              loc_blocks=HITS + "location /b/ { xngin_enable on; "
                         + _chain("s1") + " proxy_pass http://backend; }\n",
              nginx_env={"XNGIN_FAULT": "req_steps:1"}).start()
    assert s.request("/b/")[0] == 200
    assert s.request("/no")[0] == 200
    assert_injected(s.error_log(), [])
    n, h0 = res_notifies(s.agents[0].fresh_stats()), hits(s)
    st, _, body = s.request("/f?a=1", method="POST", data=b"x" * 1000)
    assert st == 500, body[:200]
    assert hits(s) == h0
    assert_injected(s.error_log(), [("req_steps", 1)])
    assert _vline(s, "/f").startswith("500 action=- score=0 reason=- "
                                      "error=nomem cache=bypass")
    # the module's own answer is not offered to a hold
    assert _asked(s) == [1]
    assert res_notifies(s.agents[0].fresh_stats()) == n
    assert s.request("/g?a=1")[0] == 200
    assert _asked(s) == [2]
    no_alerts(s)


# ---- internal redirects and subrequests ----

@pytest.mark.parametrize("hop", ["error_page", "accel", "rewrite"])
def test_hop_checks_the_lines_of_the_target(stack, raw_backend, hop):
    """each location a request comes to checks its own lines, once.  A
    `rewrite ... last` leaves the first location before its lines are
    checked"""
    def src(c, req):
        if hop == "error_page":
            c.sendall(http_resp(500, {}, b"ERR", reason="Error"))
        else:
            c.sendall(http_resp(200, {"X-Accel-Redirect": "/t/a?"
                                      + req.path.partition("?")[2]}))
    be = raw_backend({"/i/": src, "/t/": http_resp(200, {}, b"TARGET")})
    pp = f"proxy_pass http://{be.addr};"
    s = stack(agents_rules=[ALLOW] * 2, extra_groups=S12, loc_blocks=(
        f"location /i/ {{ xngin_enable on; {_chain('s1 if=$arg_a')} "
        "proxy_intercept_errors on; error_page 500 =200 /t/a?$args; "
        + ("rewrite ^ /t/a last; " if hop == "rewrite" else "") + pp + " }\n"
        f"location /t/ {{ xngin_enable on; {_chain('s2 if=$arg_b')} "
        + pp + " }\n")).start()
    n = [0, 0]
    for query, a, b in (("", 0, 0), ("a=1", 1, 0), ("b=1", 0, 1),
                        ("a=1&b=1", 1, 1)):
        st, _, body = s.request(f"/i/a?{query}")
        assert (st, body) == (200, b"TARGET"), query
        _asks(s, n, [0 if hop == "rewrite" else a, b], query)
    no_alerts(s)


@pytest.mark.parametrize("body", [False, True], ids=["headers", "body"])
def test_hop_into_a_location_without_a_match(stack, raw_backend, body):
    """what the verdict before a redirect did to the response holds in a
    location where no line matches"""
    v = {"action": "allow", "res_hdr_set": {"X-V": "1"}}
    if body:
        v["res_body"] = "REPLACED"
    be = raw_backend({"/i/": http_resp(200, {"X-Accel-Redirect": "/t/a"}),
                      "/t/": http_resp(200, {}, b"TARGET")})
    pp = f"proxy_pass http://{be.addr};"
    s = stack(agents_rules=[{"default": v, "rules": []}, DENY451],
              extra_groups=S12, loc_blocks=(
        f"location /i/ {{ xngin_enable on; {_chain('s1')} {pp} }}\n"
        f"location /t/ {{ xngin_enable on; {_chain('s2 if=$arg_no')} {pp} "
        "}\n")).start()
    st, hdrs, got = s.request("/i/a")
    assert (st, got) == (200, b"REPLACED" if body else b"TARGET")
    assert hdrs.get("X-V") == "1", hdrs
    assert _asked(s) == [1, 0]


def test_hop_out_of_a_location_without_a_match(stack, raw_backend):
    """a request no line matched, with its body, comes to a location
    where one does: it is inspected there, body included"""
    be = raw_backend({"/i/": http_resp(500, {}, b"ERR", reason="Error"),
                      "/t/": http_resp(200, {}, b"TARGET")})
    pp = f"proxy_pass http://{be.addr};"
    s = stack(agents_rules=[ALLOW, EVIL], extra_groups=S12, loc_blocks=(
        f"location /i/ {{ xngin_enable on; {_chain('s1 if=$arg_no')} "
        "proxy_intercept_errors on; error_page 500 =200 @t; "
        f"xngin_body_inspect on; {pp} }}\n"
        f"location @t {{ xngin_enable on; {_chain('s2 if=$is_post')} "
        f"xngin_body_inspect on; rewrite ^ /t/a break; {pp} }}\n"),
        main_extra=MAPS).start()
    for data, want in ((b"an evil body", 403), (b"a good one", 200)):
        st, _, body = s.request("/i/a", method="POST", data=data)
        assert st == want, body[:200]
        assert s.agents[1].fresh_stats()["last_body"] == data.decode()
    assert _asked(s) == [0, 2]


def test_internal_off_with_a_true_condition(stack):
    """under `xngin_internal off` a redirected request has no lines,
    true or not; a rewritten one has"""
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]}, loc_blocks=(
        "location /rewrite/ { rewrite ^ /t/a last; }\n"
        "location /error_page/ { root /nonexistent; error_page 404 = /t/a; "
        "}\n"
        f"location /t/ {{ xngin_enable on; {_chain('s1 if=$uri')} "
        "xngin_internal off; proxy_pass http://backend; }\n")).start()
    n = [0]
    for path, asked in (("/t/a", 1), ("/rewrite/a", 1),
                        ("/error_page/a", 0)):
        assert s.request(path)[0] == 200, path
        _asks(s, n, [asked], path)


@pytest.mark.parametrize("internal,want", [("off", 200), ("on", 451)])
def test_hop_from_a_location_without_a_match(stack, internal, want):
    """`xngin_internal off` skips a redirected request also when no line
    of the location before inspected it: a blocking line without a
    condition does not see it"""
    s = stack(agents_rules=[DENY451], extra_groups={"s1": [0]}, loc_blocks=(
        f"location /i/ {{ xngin_enable on; {_chain('s1 if=$arg_a')} "
        "root /nonexistent; error_page 404 = /t/a; }\n"
        f"location /t/ {{ xngin_enable on; {_chain('s1')} "
        f"xngin_internal {internal}; proxy_pass http://backend; }}\n"
        )).start()
    assert s.request("/i/a")[0] == want
    assert _asked(s) == [int(want == 451)]
    # the hop's location does inspect a request that comes to it itself
    assert s.request("/t/a")[0] == 451


@pytest.mark.parametrize("kind", [
    pytest.param("auth", marks=pytest.mark.skipif(
        not HAVE_AUTH, reason="no auth_request")), "mirror"])
@pytest.mark.parametrize("on,asked", [((), [0, 0]), (("X-Sub",), [0, 1]),
                                      (("X-Main", "X-Sub"), [1, 1])],
                         ids=["none", "sub", "both"])
def test_subrequest_checks_its_own_lines(stack, kind, on, asked):
    """an auth_request or a mirror is checked against the lines of its
    own location.  It shares the variables with the main request: a map
    its condition read is not cached for the main request's log"""
    use = {"auth": "auth_request /sub;", "mirror": "mirror /sub;"}[kind]
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12,
              main_extra=MAPS + "map $uri $in_main { default 1; /sub 0; }\n"
              "log_format m '$in_main';", loc_blocks=HITS + (
        "location ~ ^/m/(.+)$ { xngin_enable on; "
        f"{_chain('s1 if=$http_x_main')} {use} access_log logs/m.log m; "
        "proxy_set_header X-Cap $1; proxy_pass http://backend; }\n"
        "location = /sub { internal; xngin_enable on; "
        + _chain("s2 if=$rx_false", "s2 if=$in_main", "s2 if=$http_x_sub")
        + " proxy_pass_request_body off; proxy_set_header Content-Length ''; "
        "proxy_pass http://backend; }\n")).start()
    h0 = hits(s)
    st, _, body = s.request("/m/part", headers={h: "1" for h in on})
    assert st == 200, body[:200]
    assert json.loads(body)["headers"]["x-cap"] == "part"
    assert wait_until(lambda: hits(s) - h0 == 2)
    assert _asked(s) == asked
    assert s.wait_log(bool, name="m.log") == "1\n"
    no_alerts(s)


# ---- the values the conditions see ----

def test_values_before_the_answer(stack):
    """what nginx learns after the access phase is empty or 0 when the
    conditions are evaluated.  $status and $sent_http_connection have a
    value then, $http_range where no hold strips the header"""
    hold = "xngin_response on; xngin_response_group s2;"
    rows = [
        ("$upstream_status", "", 0),
        ("$sent_http_content_type", "", 0),
        ("$sent_http_connection", "", 1),
        ("$sent_http_keep_alive", "keepalive_timeout 60s;", 0),
        ("$sent_http_keep_alive", "keepalive_timeout 60s 20s;", 1),
        ("$xngin_response_media_type", "", 0),
        ("$xngin_action", "", 0),
        ("$xngin_score", "", 0),
        ("$status", "", 1),
        ("$http_range", "", 1),
        ("$http_range", hold.replace(" on;", " async;"), 1),
        ("$http_range", hold, 0),
        ("$http_range", hold + " xngin_res_range pass;", 1),
    ]
    if HAVE_AUTH:
        rows.append(("$who", "auth_request /ok; "
                     "auth_request_set $who $upstream_status;", 0))
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12, loc_blocks=(
        "location = /ok { proxy_pass http://backend; }\n" + "".join(
            f"location /{i}/ {{ xngin_enable on; {_chain('s1 if=' + cond)} "
            f"{extra} proxy_pass http://backend; }}\n"
            for i, (cond, extra, _) in enumerate(rows)))).start()
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=10)
    n = [0, 0]
    for i, row in enumerate(rows):
        conn.request("GET", f"/{i}/p", headers={"Range": "bytes=0-3"})
        r = conn.getresponse()
        r.read()
        assert r.status in (200, 206), row
        _asks(s, n, [row[2], 0], row)
    conn.close()


def test_values_of_an_earlier_answer(stack, raw_backend):
    """in a location `error_page` leads to $upstream_status is the
    failed upstream's and $request_body the body it got; a mirror has
    the body of its main request"""
    be = raw_backend({"/": http_resp(500, {}, b"ERR", reason="Error")})
    lines = _chain("s1 if=$upstream_status", "s2 if=$request_body")
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12, loc_blocks=(
        f"location /i/ {{ proxy_pass http://{be.addr}; "
        "proxy_intercept_errors on; error_page 500 =200 /t/a; }\n"
        "location /m/ { mirror /t/m; proxy_pass http://backend; }\n"
        f"location /t/ {{ xngin_enable on; {lines} "
        "proxy_pass http://backend; }\n")).start()
    n = [0, 0]
    for path, asked in (("/t/a", [0, 0]), ("/i/a", [1, 1]),
                        ("/m/a", [0, 1])):
        assert s.request(path, method="POST", data=b"abc")[0] == 200, path
        _asks(s, n, asked, path)


def test_no_line_is_checked_under_enable_off(stack):
    """a location with `xngin_enable off` below lines whose condition is
    true: no agent is asked and no condition evaluated, while an async
    response line still copies the response"""
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12, loc_group="",
              srv_extra="xngin_enable on; " + _chain("s1 if=$uri"),
              loglevel="debug" if HAVE_DEBUG else "warn",
              loc_blocks="location /off/ { xngin_enable off; "
                         "xngin_response_group s2 mode=async; "
                         "proxy_pass http://backend; }\n").start()
    assert s.request("/off/p")[0] == 200
    st = wait_stats(s.agents[1], lambda x: x["res_last"])
    assert res_notifies(st) == 1
    assert st["last_response"]["request-id"] is None
    assert _asked(s) == [0, 0]
    assert _checked(s) == []
    # the same line where it is enabled
    assert s.request("/p")[0] == 200
    assert _asked(s) == [1, 0]
    if HAVE_DEBUG:
        assert _checked(s) == [(0, "s1", "true")]


# ---- request bodies ----

class _H1Upload:
    """a POST sent in parts; size: its Content-Length, None: chunked"""

    def __init__(self, s, path, size=None, headers=""):
        self.chunked = size is None
        self.c = socket.create_connection(("127.0.0.1", s.listen_port),
                                          timeout=15)
        self.c.sendall((
            f"POST {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"
            + headers + ("Transfer-Encoding: chunked" if self.chunked
                         else f"Content-Length: {size}")
            + "\r\n\r\n").encode())

    def send(self, data, last=False):
        if self.chunked:
            data = chunk(data) + (b"0\r\n\r\n" if last else b"")
        self.c.sendall(data)

    def status(self):
        buf = b""
        while d := self.c.recv(65536):
            buf += d
        return parse_head(buf)[0]

    def leave(self):
        self.c.close()

    close = leave


class _H2Upload(_H2c):
    """the same as a stream of an h2c connection, without a length"""

    def __init__(self, s, path):
        super().__init__(s.listen_port)
        self.sock.settimeout(15)
        self.send_headers(1, "POST", path, end_stream=False)
        self.flush()

    def send(self, data, last=False):
        self.conn.send_data(1, data, end_stream=last)
        self.flush()

    def status(self):
        self.pump(lambda: self.resp.get(1, {}).get("done"))
        return int(self.resp[1]["headers"][":status"])

    def leave(self):
        """the stream is reset, the connection stays"""
        self.conn.reset_stream(1)
        self.flush()


class _H3Upload:
    """the same as a stream of an HTTP/3 connection, whose client runs
    in a thread"""

    def __init__(self, s, path):
        self.path, self.sid = path, None
        self.loop = asyncio.new_event_loop()
        self.t = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.t.start()
        self.ctx = h3client.connect(s.listen_port)
        self.proto = self._run(self.ctx.__aenter__())

    def _run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(15)

    def send(self, data, last=False):
        async def go():
            if self.sid is None:
                self.sid = self.proto.send(self.path, last, data)
            else:
                self.proto.h3.send_data(self.sid, data, end_stream=last)
                self.proto.transmit()
        self._run(go())

    def status(self):
        return self._run(self.proto._response(self.sid))[0]

    def leave(self):
        async def go():
            self.proto._quic.reset_stream(self.sid, REQUEST_CANCELLED)
            self.proto.transmit()
        self._run(go())

    def close(self):
        try:
            self._run(self.ctx.__aexit__(None, None, None))
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.t.join(5)
            self.loop.close()


class _Upstream(RawBackend):
    """answers a POST once its body is whole, and keeps what arrived of
    each one from the moment its connection is accepted"""

    def __init__(self):
        self.reqs = []
        super().__init__({"*": self._answer}, proto="raw")

    def _answer(self, c, _):
        rq = {"raw": b"", "eof": False}
        self.reqs.append(rq)
        try:
            while not self._parse(rq)[2]:
                d = c.recv(65536)
                if not d:
                    rq["eof"] = True
                    return
                rq["raw"] += d
            c.sendall(http_resp(200, {"Content-Type": "text/plain"},
                                b"UPSTREAM"))
        except OSError:
            rq["eof"] = True

    @staticmethod
    def _parse(rq):
        """(path, the body so far, whether it is whole)"""
        head, sep, rest = rq["raw"].partition(b"\r\n\r\n")
        if not sep:
            return None, b"", False
        path = head.split(b" ", 2)[1].decode()
        m = re.search(rb"(?i)\r\ncontent-length: (\d+)", head)
        if m:
            return path, rest, len(rest) == int(m[1])
        if b"chunked" not in head.lower():
            return path, rest, True
        body, pos = [], 0
        while (end := rest.find(b"\r\n", pos)) >= 0:
            n = int(rest[pos:end], 16)
            if n == 0:
                return path, b"".join(body), True
            body.append(rest[end + 2:end + 2 + n])
            pos = end + 4 + n
        return path, b"".join(body), False

    def got(self, path):
        """[(the body so far, whether it is whole)] of the path"""
        return [r[1:] for r in map(self._parse, list(self.reqs))
                if r[0] == path]


@pytest.fixture
def upstream():
    u = _Upstream()
    yield u
    u.stop()


@pytest.fixture
def agent():
    """an agent that never answers a request"""
    a = FrameAgent()
    yield a
    a.stop()


@pytest.fixture
def upload():
    """opens an upload over a protocol of PROTOS"""
    made = []

    def make(s, proto, path, size=None, **kw):
        if proto == "h1-length":
            up = _H1Upload(s, path, size, **kw)
        else:
            up = {"h1-chunked": _H1Upload, "h2": _H2Upload,
                  "h3": _H3Upload}[proto](s, path, **kw)
        made.append(up)
        return up
    yield make
    for up in made:
        up.close()


PROTOS = ["h1-length", "h1-chunked",
          pytest.param("h2", marks=pytest.mark.skipif(
              not stacklib.HAVE_H2, reason="nginx built without http_v2")),
          pytest.param("h3", marks=h3client.NEEDS_H3)]
ONE_ASYNC = ("s1 if=$arg_no", "s2 if=$uri mode=async")
P1, P2 = b"first." * 500, b"second" * 500       # 3000 bytes each


def _bloc(path, lines, up, extra=""):
    """an inspected location that passes an upload on unbuffered; no
    lines: one without the module"""
    return (f"location {path} {{ "
            + (f"xngin_enable on; {_chain(*lines)} xngin_body_inspect on; "
               if lines else "")
            + "proxy_http_version 1.1; proxy_request_buffering off; "
              "client_max_body_size 64m; "
              f"{extra} proxy_pass http://{up.addr}; }}\n")


def _proto_kw(proto):
    """what a stack needs to take uploads over a protocol of PROTOS"""
    return {"h3": {"ssl": True, "quic": True},
            "h2": {"srv_extra": "http2 on;"}}.get(proto, {})


def _bstack(stack, agent, blocks, proto="h1-length", s1_rules=ALLOW, **kw):
    """s1 is a stub with `s1_rules`, s2 the FrameAgent"""
    kw.update(_proto_kw(proto))
    s = stack(agents_rules=[s1_rules], timeout="20s", loc_blocks=blocks,
              extra_groups={"s1": [0], "s2": [agent.addr]}, **kw).start()
    assert wait_until(lambda: conn_status(s, "s2", agent)["ready"])
    return s


def _streams(agent, path, msg="http-request"):
    """the agent's streams of a path as FrameConn.streams gives them,
    with the NOTIFY's fields (kv) and whether the body was cut (trunc)"""
    out = []
    for c in agent.conns:
        got = c.streams()
        frames = list(c.frames)
        cut = {fr.sid for fr in frames if fr.type == xnap.FT_BODY
               and fr.flags & xnap.FL_BODY_TRUNCATED}
        heads = [fr for fr in frames if fr.type == xnap.FT_NOTIFY]
        out += [dict(st, kv=dict(fr.notify_msg()[1]), trunc=fr.sid in cut)
                for fr, st in zip(heads, got)
                if (st["uri"], st["msg"]) == (path, msg)]
    return out


def _whole(agent, path, msg="http-request"):
    """the one stream of a path, once its body has ended"""
    assert wait_until(lambda: any(
        st["last"] or st["aborted"] for st in _streams(agent, path, msg)))
    (st,) = _streams(agent, path, msg)
    return st


def _post_small(s, upload, proto, path):
    """the status of a whole small POST over the same protocol"""
    up = upload(s, proto, path, 2)
    up.send(b"ok", last=True)
    return up.status()


@pytest.mark.parametrize("proto", PROTOS)
def test_async_line_does_not_delay_an_upload(stack, upstream, agent, upload,
                                             proto):
    """`proxy_request_buffering off`, an upload in two parts: where only
    an async line matches the upstream has the first part before the
    second is sent, as where no line matches and as without the module.
    So has the agent, which never answers"""
    s = _bstack(stack, agent, proto=proto, blocks=(
        _bloc("/plain/", (), upstream)
        + _bloc("/none/", ("s1 if=$arg_no", "s2 if=$arg_no mode=async"),
                upstream)
        + _bloc("/first-out/", ONE_ASYNC, upstream)
        + _bloc("/last-out/", ONE_ASYNC[::-1], upstream)
        + _bloc("/break/", ("s2 if=$uri mode=async break", "s1"),
                upstream)))
    for loc in ("plain", "none", "first-out", "last-out", "break"):
        path = f"/{loc}/a"
        up = upload(s, proto, path, len(P1 + P2))
        up.send(P1)
        assert wait_until(lambda: upstream.got(path) == [(P1, False)]), \
            (path, upstream.got(path))
        if loc in ("plain", "none"):
            assert _streams(agent, path) == []
        else:
            assert wait_until(lambda: [
                (st["body"], st["last"]) for st in _streams(agent, path)]
                == [(P1, False)]), path
        up.send(P2, last=True)
        assert up.status() == 200, path
        assert upstream.got(path) == [(P1 + P2, True)]
        if loc not in ("plain", "none"):
            st = _whole(agent, path)
            assert (st["body"], st["last"], st["trunc"]) == (
                P1 + P2, True, False)
    # nothing of the two others came later either
    assert _streams(agent, "/plain/a") + _streams(agent, "/none/a") == []
    assert _asked(s) == [0]
    no_alerts(s)


@pytest.mark.parametrize("proto", PROTOS)
def test_several_lines_read_the_body_first(stack, upstream, agent, upload,
                                           proto):
    """two lines that match, in any mix of blocking and async: the
    module reads the whole body before the first step, so neither the
    upstream nor an agent has anything of an upload half sent.  Then
    each agent gets all of it"""
    lines = {"/two-block/": ("s1 if=$uri", "s1"),
             "/block-async/": ("s1 if=$uri", "s2 mode=async"),
             "/async-block/": ("s2 if=$uri mode=async", "s1"),
             "/two-async/": ("s1 if=$uri mode=async", "s2 mode=async")}
    s = _bstack(stack, agent, proto=proto, blocks="".join(
        _bloc(loc, ln, upstream) for loc, ln in lines.items())
        + _bloc("/plain/", (), upstream))
    asked = 0
    for n, loc in enumerate(lines):
        path = loc + "a"
        up = upload(s, proto, path, len(P1 + P2))
        up.send(P1)
        # a request that comes later on another connection is through:
        # the worker has seen the first part by then
        seen = len(upstream.reqs)
        assert _post_small(s, upload, proto, f"/plain/{n}") == 200
        assert len(upstream.reqs) == seen + 1, path
        assert _streams(agent, path) == []
        assert _asked(s) == [asked]
        up.send(P2, last=True)
        assert up.status() == 200, path
        assert upstream.got(path) == [(P1 + P2, True)]
        if loc != "/two-block/":
            st = _whole(agent, path)
            assert (st["body"], st["last"], st["trunc"], st["aborted"]) == (
                P1 + P2, True, False, False)
            assert "body-truncated" not in st["kv"]
        asked += 2 if loc == "/two-block/" else 1
        assert wait_until(lambda: _asked(s) == [asked])
        assert s.agents[0].fresh_stats()["last_body"] == (P1 + P2).decode()
    no_alerts(s)


@pytest.mark.parametrize("cap", ["whole", "capped"])
@pytest.mark.parametrize("proto", PROTOS)
def test_async_line_gets_what_a_lone_line_gets(stack, upstream, agent,
                                               upload, proto, cap):
    """the only line that matches, an async one, gets the body whole or,
    under `xngin_body_uninspectable pass`, its first xngin_body_max
    bytes, as the line of a location with one.  The response NOTIFY has
    the request's id"""
    limit = 4096 if cap == "capped" else 65536
    extra = (f"xngin_body_max {limit}; xngin_body_uninspectable pass; "
             "xngin_response async; xngin_response_group s2;")
    s = _bstack(stack, agent, proto=proto, blocks=(
        _bloc("/lone/", ("s2 mode=async",), upstream, extra)
        + _bloc("/two/", ONE_ASYNC, upstream, extra)))
    ids = set()
    for path in ("/lone/a", "/two/a"):
        up = upload(s, proto, path, len(P1 + P2))
        up.send(P1)
        assert wait_until(lambda: upstream.got(path) == [(P1, False)])
        up.send(P2, last=True)
        assert up.status() == 200, path
        assert upstream.got(path) == [(P1 + P2, True)]
        st = _whole(agent, path)
        assert st["body"] == (P1 + P2)[:limit], path
        assert (st["last"], st["trunc"], st["aborted"]) == (
            True, cap == "capped", False), path
        # only a declared length tells at the NOTIFY
        assert st["kv"].get("body-truncated") == (
            True if cap == "capped" and proto == "h1-length" else None)
        res = _whole(agent, path, "http-response")
        assert res["body"] == b"UPSTREAM"
        rid = st["kv"]["request-id"]
        assert rid and res["kv"]["request-id"] == rid, path
        ids.add(rid)
    assert len(ids) == 2
    assert _asked(s) == [0]
    no_alerts(s)


@pytest.mark.parametrize("proto", ["h1-length", "h1-chunked"])
def test_async_line_brings_the_body_limit(stack, upstream, agent, upload,
                                          proto):
    """`xngin_body_uninspectable deny` holds for a request that only an
    async line matches, as in a location with one line: 413 at once for
    a declared length, else when the body passes the limit"""
    extra = "xngin_body_max 4k;"
    s = _bstack(stack, agent, blocks=(
        _bloc("/lone/", ("s2 mode=async",), upstream, extra)
        + _bloc("/two/", ONE_ASYNC, upstream, extra)
        + _bloc("/none/", ("s1 if=$arg_no", "s2 if=$arg_no mode=async"),
                upstream, extra)))
    for path in ("/lone/a", "/two/a"):
        up = upload(s, proto, path, len(P1 + P2))
        if proto == "h1-length":
            assert up.status() == 413, path
            assert _streams(agent, path) == [] == upstream.got(path)
            continue
        up.send(P1)
        assert wait_until(lambda: upstream.got(path) == [(P1, False)])
        up.send(P2, last=True)
        assert up.status() == 413, path
        st = _whole(agent, path)
        assert (st["body"], st["last"], st["aborted"]) == (P1, False, True)
        assert upstream.got(path) == [(P1, False)]
    up = upload(s, proto, "/none/a", len(P1 + P2))
    up.send(P1 + P2, last=True)
    assert up.status() == 200
    assert upstream.got("/none/a") == [(P1 + P2, True)]
    no_alerts(s)


@pytest.mark.parametrize("proto", ["h1-length", "h1-chunked"])
def test_line_next_to_a_blocking_one_and_the_capped_body(
        stack, upstream, agent, upload, proto):
    """`xngin_body_uninspectable pass` and a body over the limit.  Alone
    the blocking line gets the first xngin_body_max bytes and denies.
    With an async line next to it a declared body is not read at all:
    both get a NOTIFY without a body, flagged body-truncated, so what
    was denied passes.  A chunked one is read first, and both get its
    start"""
    body = b"evil" + P1 + P2
    s = _bstack(stack, agent, s1_rules=EVIL, blocks=_bloc(
        "/p/", ("s1", "s2 if=$http_x_copy mode=async"), upstream,
        "xngin_body_max 4k; xngin_body_uninspectable pass;"))

    def post(path, headers=""):
        up = upload(s, proto, path, len(body), headers=headers)
        up.send(body[:3000])
        if headers and proto == "h1-length":
            # not read by the module: once the blocking line allowed,
            # the upload is passed on as it comes
            assert wait_until(lambda: upstream.got(path) == [
                (body[:3000], False)]), upstream.got(path)
        up.send(body[3000:], last=True)
        return up.status()

    assert post("/p/alone") == 403
    st = s.agents[0].fresh_stats()
    assert (st["body_bytes"], st["body_trunc"]) == (4096, 1)
    assert upstream.reqs == [] and _streams(agent, "/p/alone") == []

    if proto == "h1-chunked":
        assert post("/p/copy", "X-Copy: 1\r\n") == 403
        st = s.agents[0].fresh_stats()
        assert (st["body_bytes"], st["body_trunc"]) == (8192, 2)
        # denied by the first line: the second is not asked
        assert upstream.reqs == [] and _streams(agent, "/p/copy") == []
        return
    assert post("/p/copy", "X-Copy: 1\r\n") == 200
    assert upstream.got("/p/copy") == [(body, True)]
    st = s.agents[0].fresh_stats()
    assert (st["notifies"], st["body_bytes"]) == (2, 4096)
    assert st["last_notify"]["body-truncated"] is True
    assert wait_until(lambda: _streams(agent, "/p/copy"))
    (st,) = _streams(agent, "/p/copy")
    assert st["kv"]["body-truncated"] is True
    assert (st["body"], st["last"], st["aborted"]) == (b"", False, False)
    no_alerts(s)


@pytest.mark.parametrize("proto", ["h1-length", "h1-chunked"])
def test_two_async_lines_and_the_capped_body(stack, upstream, agent, upload,
                                             proto):
    """the same without a blocking line: neither agent gets a byte of a
    declared body over the limit, each the start of a chunked one"""
    s = _bstack(stack, agent, blocks=_bloc(
        "/p/", ("s1 if=$uri mode=async", "s2 mode=async"), upstream,
        "xngin_body_max 4k; xngin_body_uninspectable pass;"))
    up = upload(s, proto, "/p/a", len(P1 + P2))
    up.send(P1 + P2, last=True)
    assert up.status() == 200
    assert upstream.got("/p/a") == [(P1 + P2, True)]
    n = 0 if proto == "h1-length" else 4096
    assert wait_until(lambda: _asked(s) == [1])
    st = s.agents[0].fresh_stats()
    assert (st["body_bytes"], st["body_trunc"]) == (n, int(n > 0))
    assert st["last_notify"]["body-truncated"] is True
    assert wait_until(lambda: [
        (st["body"], st["last"], st["trunc"])
        for st in _streams(agent, "/p/a")] == [
        ((P1 + P2)[:n], n > 0, n > 0)]), _streams(agent, "/p/a")
    assert _streams(agent, "/p/a")[0]["kv"]["body-truncated"] is True
    no_alerts(s)


@pytest.mark.parametrize("proto", ["h1-length", "h1-chunked"])
def test_gzip_upload_with_one_match(stack, upstream, agent, upload, proto):
    """the agent of the only line that matches and the upstream get a
    compressed body as it was sent"""
    body = gzip.compress(P1 + P2)
    s = _bstack(stack, agent, blocks=_bloc("/p/", ONE_ASYNC, upstream))
    up = upload(s, proto, "/p/a", len(body),
                headers="Content-Encoding: gzip\r\n")
    up.send(body[:20])
    assert wait_until(lambda: upstream.got("/p/a") == [(body[:20], False)])
    up.send(body[20:], last=True)
    assert up.status() == 200
    assert upstream.got("/p/a") == [(body, True)]
    st = _whole(agent, "/p/a")
    assert (st["body"], st["last"], st["trunc"]) == (body, True, False)
    assert ["content-encoding", "gzip"] in [
        list(h) for h in st["kv"]["headers"]]
    no_alerts(s)


@pytest.mark.parametrize("mode", ["async", "blocking"])
@pytest.mark.parametrize("proto", PROTOS)
def test_client_leaves_an_upload_with_one_match(stack, upstream, agent,
                                                upload, proto, mode):
    """the client leaves after the first part: the agent of the only
    line that matches gets an ABORT and its stream slot is free.  The
    upstream sees the connection end under an async line, and has never
    heard of the request under a blocking one"""
    s = _bstack(stack, agent, proto=proto, blocks=_bloc(
        "/p/", ("s1 if=$arg_no", f"s2 mode={mode}"), upstream))
    up = upload(s, proto, "/p/a", len(P1 + P2))
    up.send(P1)
    assert wait_until(lambda: [
        st["body"] for st in _streams(agent, "/p/a")] == [P1])
    if mode == "async":
        assert wait_until(lambda: upstream.got("/p/a") == [(P1, False)])
    up.leave()
    st = _whole(agent, "/p/a")
    assert (st["body"], st["last"], st["aborted"]) == (P1, False, True)
    assert wait_until(lambda: conn_status(s, "s2", agent)["streams"] == 0)
    if mode == "async":
        assert wait_until(lambda: upstream.reqs[0]["eof"])
        assert upstream.got("/p/a") == [(P1, False)]
    else:
        assert upstream.reqs == []
    no_alerts(s)


@pytest.mark.parametrize("proto,cap,replace", [
    ("h1-length", 4, "off"), ("h1-length", 4, "on"), ("h1-length", 1, "off"),
    ("h1-chunked", 4, "on"), ("h1-chunked", 1, "off")])
def test_agent_that_does_not_read_delays_no_upload(
        stack, upstream, agent, upload, proto, cap, replace):
    """the agent of the only line that matches, an async one, does not
    read: the upstream still gets the first part before the second is
    sent, and the client its answer.  When the agent reads on it gets
    the whole body or its first `cap` MiB, though the request is long
    over.  With `xngin_body_replace on` the queued frames of a declared
    body point into the request's memory; those of a chunked body over
    the cap must not, nginx uses its read buffer a second time"""
    part1 = b"".join(b"%07d;" % i for i in range(1 << 17))      # 1 MiB
    part2 = part1[::-1]
    want = (part1 + part2)[:cap << 20]

    def send(up, data, last=False):
        # small chunks: with their framing the first `cap` MiB do not
        # fit the read buffer
        n = 1024 if proto == "h1-chunked" else len(data)
        for i in range(0, len(data), n):
            up.send(data[i:i + n], last and i + n >= len(data))

    s = _bstack(stack, agent, nginx_env=h3client.FILL_FREED, blocks=(
        _bloc("/p/", ONE_ASYNC, upstream, f"xngin_body_max {cap}m; "
              "xngin_body_uninspectable pass; "
              f"xngin_body_replace {replace};")
        + _bloc("/plain/", (), upstream)))
    agent.pause()
    up = upload(s, proto, "/p/a", len(part1 + part2))
    send(up, part1)
    assert wait_until(lambda: upstream.got("/p/a") == [(part1, False)])
    send(up, part2, last=True)
    assert up.status() == 200
    assert upstream.got("/p/a") == [(part1 + part2, True)]
    # nginx lingers until the client closes, and only then the request
    # ends: it gives up the stream of an agent that has not answered
    up.leave()
    assert wait_until(lambda: conn_status(s, "s2", agent)["streams"] == 0)
    # most of it is still queued: the socket takes the first bytes only
    assert conn_status(s, "s2", agent)["out_bytes"] > len(want) // 2
    # requests that take over the memory just freed
    for i in range(3):
        up = upload(s, proto, f"/plain/{i}", len(part1))
        up.send(b"#" * len(part1), last=True)
        assert up.status() == 200
    agent.resume()
    assert wait_until(
        lambda: conn_status(s, "s2", agent)["out_bytes"] == 0)
    agent.conns[0].settle()
    (st,) = _streams(agent, "/p/a")
    assert st["body"] == want
    assert (st["last"], st["trunc"]) == (True, cap == 1)
    no_alerts(s)


# what the target of a redirect does while the upload goes on:
# (its directives, responses the agent gets with nginx's own 413)
WAITS = {
    "abort-ignored": ("proxy_ignore_client_abort on;", 0),
    "store": ("proxy_store {root}/stored;", 0),
    "cache-lock": ("proxy_cache c; proxy_cache_key $uri; "
                   "proxy_cache_valid 200 1m; proxy_cache_lock on; "
                   "proxy_cache_lock_timeout 30s;", 0),
    "held": ("proxy_ignore_client_abort on; xngin_response on; "
             "xngin_response_group s1;", 1),
}


def _upload_ends_in_target(stack, root, upload, raw_backend, proto, wait,
                           lines, asked):
    """an upload over a limit goes by `error_page 413` to a location with
    the xngin_group lines `lines`, and ends while that one waits for its
    upstream.  Once with nginx's own 413, once with the module's.  asked:
    how often the agent is asked about the request there"""
    extra, copies = WAITS[wait]
    seen, go = threading.Event(), threading.Event()
    paths = []

    def slow(c, req):
        """half an answer, the rest once the upload has ended"""
        paths.append(req.path)
        got = http_resp(200, {}, b"TARGET")
        c.sendall(got[:-3])
        seen.set()
        go.wait(10)
        c.sendall(got[-3:])

    be = raw_backend({"/t/": slow})
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]}, loc_blocks=(
        "".join(f"location /{name}/ {{ xngin_enable on; xngin_group s1; "
                f"xngin_body_inspect on; {limit} 1k; "
                f"error_page 413 =200 /t/{name}; "
                "proxy_pass http://backend; }\n"
                for name, limit in (("nginx", "client_max_body_size"),
                                    ("module", "xngin_body_max")))
        + f"location /t/ {{ xngin_enable on; {_chain(*lines)} "
          f"xngin_body_inspect on; {extra.format(root=root)} "
          "proxy_pass_request_body off; "
          "proxy_set_header Content-Length ''; "
          f"proxy_pass http://{be.addr}; }}\n"),
        main_extra=MAPS + ("proxy_cache_path cache keys_zone=c:1m;\n"
                           if wait == "cache-lock" else ""),
        **_proto_kw(proto)).start()
    pids = s.worker_pids()

    def settle():
        """a request on a new connection is through, so the worker has
        seen what was sent before it"""
        assert s.request("/__xngin_probe__")[0] == 204

    for name in ("nginx", "module"):
        path = f"/t/{name}"
        seen.clear()
        go.clear()
        if wait == "cache-lock":
            # this request holds the lock
            first = threading.Thread(target=s.request, args=(path,),
                                     daemon=True)
            first.start()
            assert seen.wait(10)
        up = upload(s, proto, f"/{name}/a")
        up.send(b"a" * 600)
        settle()
        up.send(b"b" * 600)
        settle()
        assert seen.wait(10)
        settle()
        up.send(b"c", last=True)
        settle()
        assert s.worker_pids() == pids, name
        go.set()
        assert up.status() == 200, name
        assert paths.count(path) == 1, paths
    # each upload, and what is asked in the target
    assert _asked(s) == [2 + 2 * asked]
    assert wait_until(lambda: res_notifies(s.agents[0].stats()) == copies)
    assert s.worker_pids() == pids
    no_alerts(s)


@pytest.mark.parametrize("wait", [
    pytest.param(w, marks=pytest.mark.skipif(
        w == "cache-lock" and not stacklib.HAVE_CACHE,
        reason="nginx built without the http cache")) for w in WAITS])
@pytest.mark.parametrize("proto", PROTOS[1:])
def test_upload_ends_after_a_hop_without_a_match(stack, tmp_path, upload,
                                                 raw_backend, proto, wait):
    """no line of the target matches, and its upstream has the request
    when the upload ends: nothing is inspected or sent upstream again,
    and the client gets the answer"""
    _upload_ends_in_target(stack, tmp_path, upload, raw_backend, proto,
                           wait, ["s1 if=$is_post"], 0)


@pytest.mark.parametrize("proto", PROTOS[1:])
def test_upload_ends_after_a_hop_with_an_async_match(stack, tmp_path, upload,
                                                     raw_backend, proto):
    """the only line of the target that matches is async: its agent is
    asked once and the upstream gets one request, whenever the upload
    ends"""
    _upload_ends_in_target(stack, tmp_path, upload, raw_backend, proto,
                           "abort-ignored",
                           ["s1 if=$is_post", "s1 if=$uri mode=async"], 1)


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_only_match_loses_its_agent_mid_upload(stack, upstream, agent,
                                               upload, fail, want):
    """the only line that matches is blocking and loses its conn after
    the first part of the body: its own fail policy decides once the
    upload is in, not that of a line left out or of the location"""
    other = {"close": "open", "open": "close"}[fail]
    s = _bstack(stack, agent, fail=other, blocks=_bloc(
        "/p/", (f"s1 if=$arg_no fail={other}", f"s2 fail={fail}",
                f"s1 if=$arg_no fail={other}"), upstream,
        f"xngin_fail {other};"))
    up = upload(s, "h1-length", "/p/a", len(P1 + P2))
    up.send(P1)
    assert wait_until(lambda: [
        st["body"] for st in _streams(agent, "/p/a")] == [P1])
    agent.conns[0].close()
    assert wait_until(lambda: conn_status(s, "s2", agent)["streams"] == 0)
    assert upstream.reqs == []
    up.send(P2, last=True)
    assert up.status() == want
    assert upstream.got("/p/a") == ([(P1 + P2, True)] if fail == "open"
                                    else [])
    assert _asked(s) == [0]
    no_alerts(s)


def test_body_buffer_is_the_location_s(stack):
    """client_body_buffer_size is raised to xngin_body_max for every
    request of the location, one that no line matches too: a body that
    fits is not written to a file"""
    conf = "client_body_buffer_size 1k; proxy_pass http://backend; }\n"
    s = stack(agents_rules=[ALLOW], extra_groups={"s1": [0]}, loc_blocks=(
        f"location /in/ {{ xngin_enable on; {_chain(NONE)} "
        f"xngin_body_inspect on; xngin_body_max 64k; {conf}"
        f"location /plain/ {{ {conf}")).start()

    def files():
        return [m for m in re.findall(
            r"buffered to a temporary file .*?POST (\S+)", s.error_log())]
    for path in ("/in/none", "/in/one?on=1"):
        assert _post_raw(s, path, BIG)[0] == 200
    assert _post_raw(s, "/plain/p", BIG)[0] == 200
    assert wait_until(files)
    assert files() == ["/plain/p"]
    assert _asked(s) == [1]


def test_conditions_on_the_body(stack):
    """the body is not read when the conditions are: $request_body is
    empty then, and has its value again for the log.  $content_length
    works, but is empty for a chunked body"""
    s = stack(agents_rules=[ALLOW, ALLOW], extra_groups=S12,
              main_extra="log_format b '$uri $request_body';",
              loc_group=_chain("s1 if=$request_body",
                               "s2 if=$content_length"),
              loc_extra="xngin_body_inspect on; "
                        "access_log logs/b.log b;").start()
    assert _post(s, b"a-body")[0] == 200
    assert s.request("/q")[0] == 200
    assert _asked(s) == [0, 1]
    assert s.agents[1].fresh_stats()["last_body"] == "a-body"
    assert _post_raw(s, "/c", b"a-body", chunked=True)[0] == 200
    assert _asked(s) == [0, 1]
    log = s.wait_log(lambda t: "/c" in t, name="b.log")
    assert log.splitlines() == ["/p a-body", "/q -", "/c a-body"]


# ---- next to copies of the response for several agents ----

TAPLOG = "log_format t '$request_uri $xngin_tap';"


def _copies(*lines):
    return " ".join(f"xngin_response_group {ln};" for ln in lines)


def _taps(s, uri):
    """$xngin_tap in the access log's line of the request"""
    log = s.wait_log(lambda t: f"{uri} " in t, name="t.log")
    (line,) = [ln for ln in log.splitlines() if ln.startswith(uri + " ")]
    return line[len(uri) + 1:]


def _took(s, uri, want):
    """each agent has the response to the request once or not at all,
    whole where it has it; want: a flag for each agent.  Returns the
    streams of those that have it"""
    for a, n in zip(s.agents, want, strict=True):
        if n:
            wait_stats(a, lambda x: any(
                r["uri"] == uri and r["last"] for r in x["res_streams"]))
    got = [[r for r in res_streams(a) if r["uri"] == uri]
           for a in s.agents]
    assert [len(x) for x in got] == list(want), (uri, got)
    return [x[0] for x in got if x]


def test_request_lines_and_copies_are_chosen_apart(stack):
    """the lines of the request say who is asked, those of the response
    who gets it, a hold next to the copies included: a `break` ends the
    check of its own kind only.  Every copy has the id the request was
    asked with, and none where no line matched"""
    s = stack(agents_rules=[ALLOW] * 3, extra_groups=S123,
              main_extra=TAPLOG,
              loc_group=_chain("s1 if=$arg_a break",
                               "s2 if=$arg_b mode=async",
                               "s3 if=$arg_c mode=async"),
              loc_extra="access_log logs/t.log t; " + _copies(
                  "s3 mode=blocking if=$arg_h break",
                  "s1 mode=async if=$arg_x",
                  "s2 mode=async if=$arg_y break", "s3 mode=async")).start()
    n = [0, 0, 0]
    for query, asked, took, held in (
            ("n=1", [0, 0, 0], [0, 0, 1], False),
            ("x=1", [0, 0, 0], [1, 0, 1], False),
            ("a=1&b=1&x=1", [1, 0, 0], [1, 0, 1], False),
            ("b=1&y=1", [0, 1, 0], [0, 1, 0], False),
            ("b=1&c=1&x=1&y=1", [0, 1, 1], [1, 1, 0], False),
            ("h=1&x=1&y=1", [0, 0, 0], [0, 0, 1], True),
            ("a=1&h=1&x=1", [1, 0, 0], [0, 0, 1], True)):
        uri = f"/p?{query}"
        assert s.request(uri)[0] == 200, query
        got = _took(s, uri, took)
        assert [r["async"] for r in got] == [not held] * len(got), query
        assert _taps(s, uri) == ("-" if held else ", ".join(
            f"{g}:done" for g, t in zip(S123, took) if t)), query
        _asks(s, n, asked, query)
        stats = [a.fresh_stats() for a in s.agents]
        ids = {x["last_request"]["request-id"]
               for x, k in zip(stats, asked) if k} or {None}
        assert len(ids) == 1, (query, ids)
        assert {x["last_response"]["request-id"]
                for x, t in zip(stats, took) if t} == ids, query
    no_alerts(s)


def test_copies_outlive_the_request_s_own_stream(stack, raw_backend):
    """the only line that matches is async, and its agent never answers:
    its stream is given up in the middle of the response.  The copy on
    the same connection goes on, and so do those of the other groups"""
    data, go = body_of(60000), threading.Event()

    def half(c, req):
        c.sendall(http_resp(200, {}, data)[:-30000])
        go.wait(20)
        c.sendall(data[-30000:])

    be = raw_backend({"/c/": half})
    s = stack(agents_rules=[ALLOW, _behavior(drop=True), ALLOW],
              extra_groups=S123, main_extra=TAPLOG, loc_blocks=(
        "location /c/ { xngin_enable on; xngin_body_inspect on; "
        + _chain("s1 if=$arg_no", "s2 if=$uri mode=async timeout=500ms")
        + _copies("s1 mode=async", "s2 mode=async", "s3 mode=async")
        + " xngin_res_body_max 1m; access_log logs/t.log t; "
          f"proxy_pass http://{be.addr}; }}\n")).start()
    assert wait_until(lambda: all(
        group_status(s, g)["agents"][0]["conns"][0]["ready"] for g in S123))
    conns = [a.fresh_stats()["conns"] for a in s.agents]
    got = []
    t = threading.Thread(target=lambda: got.append(s.request(
        "/c/a", method="POST", data=b"original", timeout=30)))
    t.start()
    try:
        for a in s.agents:
            st = wait_stats(a, lambda x: x["res_streams"][0]["len"] > 0)
            assert st["res_streams"][0]["len"] < len(data)
        st = wait_stats(s.agents[1], lambda x: x["aborts"] == 1)
        assert (st["aborts"], st["last_body"]) == (1, "original")
        assert not st["res_streams"][0]["aborted"]
    finally:
        go.set()
        t.join(30)
    (st, _, body), = got
    assert st == 200 and len(body) == len(data)
    for r in _took(s, "/c/a", [1, 1, 1]):
        check_tap([r], data, 1 << 20)
    assert [a.fresh_stats()["conns"] for a in s.agents] == conns
    assert _taps(s, "/c/a") == "s1:done, s2:done, s3:done"
    assert _asked(s) == [0, 1, 0]
    assert [a.fresh_stats()["aborts"] for a in s.agents] == [0, 1, 0]
    no_alerts(s)


@pytest.mark.parametrize("on", [False, True], ids=["none", "one"])
def test_copies_of_a_page_by_the_lines_of_its_location(stack, raw_backend,
                                                       on):
    """a 503 is replaced by a page of another location: that one's lines
    choose who is asked and who gets the copies, and a copy has an id
    only if somebody was asked there"""
    be = raw_backend({"/a/": http_resp(503, {}, b"broken"),
                      "/t/": http_resp(200, {}, b"PAGE")})
    s = stack(agents_rules=[ALLOW] * 3, extra_groups=S123,
              main_extra=TAPLOG, loc_blocks=(
        f"location /a/ {{ xngin_enable on; {_chain('s1')} "
        + _copies("s1 mode=async", "s2 mode=async")
        + " proxy_intercept_errors on; error_page 503 /t/page; "
          f"proxy_pass http://{be.addr}; }}\n"
          f"location /t/ {{ xngin_enable on; {_chain('s3 if=$http_x_on')} "
        + _copies("s2 mode=async", "s3 mode=async")
        + " access_log logs/t.log t; "
          f"proxy_pass http://{be.addr}; }}\n")).start()
    st, _, body = s.request("/a/p", headers={"X-On": "1"} if on else {})
    assert (st, body) == (503, b"PAGE")
    for a in s.agents[1:]:
        wait_stats(a, lambda x: x["res_last"] == 1)
    assert _taps(s, "/a/p") == "s2:done, s3:done"
    assert _asked(s) == [1, 0, int(on)]
    stats = [a.fresh_stats() for a in s.agents]
    assert [res_notifies(x) for x in stats] == [0, 1, 1]
    want = stats[2]["last_request"]["request-id"] if on else None
    assert (want is not None) == on
    assert [x["last_response"]["request-id"] for x in stats[1:]] == [want] * 2
    no_alerts(s)


@needs_fault
@pytest.mark.parametrize("site,hit,want,asked,took", [
    # the request: its variables, its two conditions
    ("resp_cond", 1, 200, [0, 0, 0], [1, 1, 1]),
    ("resp_cond", 3, 200, [1, 0, 0], [1, 1, 1]),
    # then the response: its variables, its three conditions
    ("resp_cond", 4, 200, [1, 1, 0], [0, 0, 0]),
    ("resp_cond", 6, 200, [1, 1, 0], [1, 0, 1]),
    # the 500 is the module's own answer: nobody gets a copy
    ("req_steps", 1, 500, [0, 0, 0], [0, 0, 0]),
])
def test_no_memory_on_one_side_leaves_the_other(stack, site, hit, want,
                                                asked, took):
    """conditions of the request that fail leave the copies alone, and
    the other way round"""
    s = stack(agents_rules=[ALLOW] * 3, extra_groups=S123,
              main_extra=TAPLOG, loc_group=_chain(
                  "s1 if=$uri mode=async", "s2 if=$uri mode=async"),
              loc_extra="access_log logs/t.log t; " + _copies(
                  *(f"{g} mode=async if=$uri" for g in S123)),
              nginx_env={"XNGIN_FAULT": f"{site}:{hit}"}).start()
    assert s.request("/p?1")[0] == want
    assert_injected(s.error_log(), [(site, hit)])
    _took(s, "/p?1", took)
    assert _taps(s, "/p?1") == (", ".join(
        f"{g}:done" for g, t in zip(S123, took) if t) or "-")
    n = [0, 0, 0]
    _asks(s, n, asked, "failed")
    # the next one is as if nothing had been
    assert s.request("/p?2")[0] == 200
    _took(s, "/p?2", [1, 1, 1])
    _asks(s, n, [1, 1, 0], "next")
    no_alerts(s)
