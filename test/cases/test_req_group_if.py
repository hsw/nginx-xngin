"""The chain of a location's xngin_group lines: the steps run in the
order of the lines, each with its own group, timeout and fail policy,
and what one step did to the request is what the next one gets.

Then `if=` and `break`: which lines a request gets, what happens when
none matches, when one of several does, when a condition cannot be
evaluated, what a condition leaves behind, and internal redirects and
subrequests into a location with conditions."""

import http.client
import json
import re
import time
import urllib.error

import pytest

import stacklib
import xnap
from frame_agent import group_status
from resp_path_util import (chunk, dead_sock, hits, http_resp,  # noqa: F401
                            parse_head, raw_backend, raw_exchange,
                            req_notifies, res_notifies, rules, wait_until)
from resp_tap_util import (has_asan, no_alerts, rss_kib, wait_stats,
                           worker_pid)
from stacklib import HAVE_AUTH, HAVE_DEBUG, HAVE_FAULT, assert_injected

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
