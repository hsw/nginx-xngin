"""Known bugs at 6d155d1: request verdicts, the verdict cache and the
ban store. Each test is xfail(strict): when the bug is fixed the test
XPASSes and CI fails until the marker is removed. A broken setup fails
the test (pytest.fail) instead of passing as an expected failure."""

import json

import pytest

import xnap
from resp_path_util import http_resp, raw_backend  # noqa: F401


def _notifies(s):
    return s.agents[0].fresh_stats()["notifies"]


# a log of its own with the URI: the harness probe requests share
# access.log
KB_LOG_FORMAT = ("log_format kb '$uri $status score=$xngin_score "
                 "err=$xngin_error cache=$xngin_cache';")
KB_LOG = "access_log logs/kb.log kb;"


def _uri_lines(s, uri, n=1):
    """the kb.log lines of *uri* once there are *n* of them"""
    def lines(log):
        return [ln for ln in log.splitlines() if ln.split(" ", 1)[0] == uri]
    found = lines(s.wait_log(lambda log: len(lines(log)) >= n,
                             name="kb.log"))
    if len(found) < n:
        pytest.fail(f"kb.log has {len(found)} lines for {uri}, want {n}")
    return found


# ---------------------------------------------- verdict KV list decoding

def _as(tag, inner):
    """a typed field whose payload is length-prefixed *inner*"""
    return [tag, (xnap.enc_varint(len(inner)) + inner).hex()]


# fields after the entry under test: each one shows up somewhere
LATER = [["hdr-set", *_as(xnap.VT_KVL, xnap.enc_kv("x-injected", "1"))],
         ["vars", *_as(xnap.VT_KVL, xnap.enc_kv("xinj", "1"))]]


def _kv_rules(bad):
    later = {"action": "allow", "raw_kv": LATER, "score": 42}
    with_bad = dict(later, raw_kv=[bad] + LATER)
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ok"}, "verdict": later},
        {"match": {"uri_contains": "/bad"}, "verdict": with_bad}]}


def _kv_stack(stack, bad):
    return stack(agents_rules=[_kv_rules(bad)], main_extra=KB_LOG_FORMAT,
                 loc_extra="add_header x-var $xngin_xinj; " + KB_LOG
                 ).start()


def _applied(s, path):
    """(status, upstream got x-injected, x-var, log line) of a request
    for *path*"""
    st, hdrs, body = s.request(path)
    try:
        echoed = {k.lower() for k in json.loads(body)["headers"]}
    except (ValueError, KeyError, TypeError):
        echoed = set()
    line = _uri_lines(s, path)[-1]
    return st, "x-injected" in echoed, hdrs.get("x-var"), line


def _require_later_fields(s):
    """the same verdict without the entry under test applies them all"""
    st, inj, var, line = _applied(s, "/ok")
    if not (st == 200 and inj and var == "1" and "score=42" in line):
        pytest.fail(f"setup: the control verdict did not apply: "
                    f"{st} x-injected={inj} x-var={var} {line}")


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "verdict-unknown-type: expected an entry of an unknown value type "
    "skipped and the later fields applied; actual every later field "
    "dropped"))
def test_unknown_value_type_skipped(stack):
    """A well-formed verdict entry of a value type the engine does not
    know is skipped: the hdr-set, vars and score after it still apply.
    The test assumes a future type is framed like STR (a varint length,
    then the bytes); the spec does not fix that framing yet."""
    tag = 0x0d
    if tag in {v for k, v in vars(xnap).items() if k.startswith("VT_")}:
        pytest.fail(f"setup: type {tag:#x} is assigned")
    s = _kv_stack(stack, ["x-future", tag, "00"])
    _require_later_fields(s)
    st, inj, var, line = _applied(s, "/bad")
    assert st == 200, line
    assert inj, "hdr-set after the unknown entry not applied"
    assert var == "1", "vars after the unknown entry not applied"
    assert "score=42" in line, line


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "verdict-decode-partial: expected a malformed verdict entry to fail "
    "the verdict as a protocol error (fail policy, err=proto, logged); "
    "actual the fields before it apply, the rest are dropped silently"))
@pytest.mark.parametrize("bad", [
    ["x", xnap.VT_UINT32, "80" * 10 + "00"],     # 11-byte varint
    ["x", xnap.VT_STR, "c801" + "61"],           # length past the end
], ids=["overlong-varint", "str-past-end"])
def test_malformed_verdict_entry_is_protocol_error(stack, bad):
    """A verdict whose KV list holds an entry that does not decode is a
    protocol error: under fail close the request gets 503, the access
    log has err=proto and error.log says why."""
    s = _kv_stack(stack, bad)
    _require_later_fields(s)
    err0 = len(s.error_log())
    st, _, _, line = _applied(s, "/bad")
    assert st == 503, line
    assert "err=proto" in line, line
    new = [ln for ln in s.error_log()[err0:].splitlines()
           if "xngin" in ln and "ready" not in ln]
    assert new, "nothing logged for the malformed verdict"


# ------------------------------------------------------- verdict cache

CACHE_RULES = {"default": {"action": "allow", "cache_ttl": 60}, "rules": [
    {"match": {"uri_contains": "/drop"}, "verdict": {"action": "allow"},
     "behavior": {"control": {"op": "cache-drop", "key": "/c"}}}]}


@pytest.mark.parametrize("glen", [
    200,
    pytest.param(300, marks=pytest.mark.xfail(
        strict=True, raises=AssertionError, reason=(
            "long-group-cache: expected a group name over 256 bytes to "
            "hit the verdict cache; actual every request goes to the "
            "agent"))),
])
def test_long_group_name_cache_hit_and_drop(stack, glen):
    """A verdict cached under a group with a long name is served from
    the cache, and a cache-drop from that group's agent evicts it."""
    group = "g" * glen
    s = stack(agents_rules=[CACHE_RULES], extra_groups={group: [0]},
              loc_group=f"xngin_group {group};",
              loc_extra="xngin_cache_key $uri; " + KB_LOG,
              main_extra="xngin_cache_zone vc:1m;\n" + KB_LOG_FORMAT
              ).start()
    if s.request("/c")[0] != 200 or _notifies(s) < 1:
        pytest.fail("setup: the first request did not reach the agent")
    n0 = _notifies(s)
    if "cache=miss" not in _uri_lines(s, "/c")[0]:
        pytest.fail(f"setup: no cache miss: {_uri_lines(s, '/c')}")
    assert s.request("/c")[0] == 200
    assert "cache=hit" in _uri_lines(s, "/c", 2)[1], _uri_lines(s, "/c")
    assert _notifies(s) == n0, "second request went to the agent"
    # the CONTROL follows /drop's verdict on the one agent conn: /sync's
    # verdict comes after it, so the drop is applied by then
    assert s.request("/drop")[0] == 200
    assert s.request("/sync")[0] == 200
    assert s.request("/c")[0] == 200
    assert "cache=miss" in _uri_lines(s, "/c", 3)[2], _uri_lines(s, "/c")


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "cached-deny-trunc: expected a cached deny to replay the full "
    "content-type and reason; actual cut to 256 and 1024 bytes"))
def test_cached_deny_replays_full_content_type_and_reason(stack):
    """A cached deny answers with the same status, body, Content-Type
    and $xngin_reason as the live deny it was stored from."""
    ct = "text/plain; x=" + "c" * 300
    reason = "r" * 1100
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403, "body": "nope",
                     "content_type": ct, "reason": reason,
                     "cache_ttl": 60}}]}
    s = stack(agents_rules=[r],
              main_extra="xngin_cache_zone vc:1m;\n" + KB_LOG_FORMAT,
              loc_extra="xngin_cache_key $uri; "
                        "add_header x-reason $xngin_reason always; "
                        + KB_LOG).start()
    miss = s.request("/evil")
    if (miss[0], miss[1].get("Content-Type"), miss[1].get("x-reason")) \
            != (403, ct, reason):
        pytest.fail(f"setup: live deny {miss[0]}, content-type "
                    f"{len(miss[1].get('Content-Type') or '')} bytes, "
                    f"reason {len(miss[1].get('x-reason') or '')} bytes")
    n0 = _notifies(s)
    hit = s.request("/evil")
    if _notifies(s) != n0 or "cache=hit" not in _uri_lines(s, "/evil", 2)[1]:
        pytest.fail(f"setup: not a cache hit: {_uri_lines(s, '/evil')}")
    assert (hit[0], hit[2]) == (miss[0], miss[2])
    assert len(hit[1].get("Content-Type") or "") == len(ct)
    assert hit[1].get("Content-Type") == ct
    assert len(hit[1].get("x-reason") or "") == len(reason)
    assert hit[1].get("x-reason") == reason


# ------------------------------------------------------------ ban store

@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "ban-key-256: expected a ban-ip whose key is over 256 bytes to be "
    "counted in control_dropped or logged; actual dropped silently"))
def test_ban_key_over_256_drop_reported(stack):
    """A ban-ip CONTROL the engine cannot store (key over 256 bytes)
    shows up somewhere: groups[].control_dropped or error.log."""
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"}, "verdict": {"action": "allow"},
         "behavior": {"control": [
             {"op": "ban-ip", "ip": "1" * 300, "ttl": 60},
             # an unknown op is logged: once its line is there, the ban
             # before it on the same conn has been handled
             {"op": "x-sync-probe"}]}}]}
    s = stack(agents_rules=[r]).start()
    if s.request("/ban")[0] != 200:
        pytest.fail("setup: /ban not allowed")
    probe = 'unknown CONTROL op "x-sync-probe"'
    err = s.wait_log(probe, name="error.log")
    if probe not in err:
        pytest.fail("setup: the CONTROL frames were not handled")
    if s.agents[0].fresh_stats().get("controls", 0) < 2:
        pytest.fail("setup: the stub did not send both CONTROL frames")
    dropped = sum(g.get("control_dropped", 0)
                  for g in s.status().get("groups", []))
    logged = [ln for ln in err.splitlines()
              if "xngin" in ln and "ready" not in ln and probe not in ln]
    assert dropped >= 1 or logged, \
        "oversized ban key dropped with no counter and no log line"


# ---------------------------------------------------- hdr-set of Host

HOST_LOG_FORMAT = "log_format hostlog '$uri|$host|$http_host';"


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "host-ipv6-derive: expected $host [::1] after an agent hdr-set of "
    "Host [::1]:8080; actual $host is cut at the first ':' ([)"))
def test_hdr_set_host_ipv6_literal(stack, raw_backend):
    """$host after an agent hdr-set of Host to an IPv6 literal with a
    port is the bracketed address, as nginx derives it from a client's
    Host header."""
    be = raw_backend({"/": http_resp(200, body=b"ok\n")})
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/h/agent"},
         "verdict": {"action": "allow",
                     "hdr_set": {"Host": "[::1]:8080"}}}]}
    s = stack(agents_rules=[r], main_extra=HOST_LOG_FORMAT,
              loc_blocks=(f"location /h/ {{ xngin_enable on; "
                          f"xngin_group waf; xngin_timeout 2s; "
                          f"access_log logs/host.log hostlog; "
                          f"proxy_pass http://{be.addr}; }}\n")).start()
    # control: nginx's own derivation from the client's header
    for path, host in [("/h/client", "[::1]:8080"), ("/h/agent", "x.test")]:
        if s.request(path, headers={"Host": host})[0] != 200:
            pytest.fail(f"setup: {path} not allowed")
    log = s.wait_log(lambda log: len(log.splitlines()) >= 2,
                     name="host.log")
    rows = {ln.split("|")[0]: ln.split("|") for ln in log.splitlines()}
    if rows.get("/h/client", [None, None])[1] != "[::1]":
        pytest.fail(f"setup: nginx's own $host: {rows.get('/h/client')}")
    got = rows.get("/h/agent")
    if got is None or got[2] != "[::1]:8080":
        pytest.fail(f"setup: Host not rewritten: {got}")
    assert got[1] == "[::1]", got


# ----------------------------------------- NOTIFY uri after a redirect

HOP_BLOCKS = (
    "location /rw/ { rewrite ^/rw/(.*)$ /hop/$1 last; }\n"
    "location /tf/ { root html; try_files /none /hop/tf?$args; }\n"
    "location /tn/ { root html; try_files /none @hop; }\n"
    "location @hop { xngin_enable on; xngin_group waf; "
    "xngin_timeout 2s; proxy_pass http://backend; }\n"
    "location /hop/ { xngin_enable on; xngin_group waf; "
    "xngin_timeout 2s; proxy_pass http://backend; }\n")


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "notify-uri-hop: expected the http-request NOTIFY uri to be the "
    "client's request target incl. args (SPEC 4.1, as the http-response "
    "NOTIFY sends it) after rewrite or try_files; actual the redirect's "
    "target, path percent-decoded (/rw/a -> /hop/a, /tn/a%20b -> "
    "'/tn/a b')"))
def test_notify_uri_after_internal_redirect(stack):
    """The http-request NOTIFY uri of a request that reached its xngin
    location by rewrite...last or try_files is the request target the
    client sent, as it is for a request that went there directly."""
    s = stack(agents_rules=[{"default": {"action": "allow"},
                             "rules": []}],
              loc_blocks=HOP_BLOCKS).start()
    wrong = []
    for target in ["/hop/direct?x=1", "/rw/a?x=1", "/tf/a?x=1",
                   "/tn/a%20b?x=1"]:
        if s.request(target)[0] != 200:
            pytest.fail(f"setup: {target} not allowed")
        uri = (s.agents[0].fresh_stats().get("last_notify") or {}).get("uri")
        if uri is None:
            pytest.fail(f"setup: no NOTIFY for {target}")
        if target == "/hop/direct?x=1" and uri != target:
            pytest.fail(f"setup: direct request's uri {uri!r}")
        if uri != target:
            wrong.append((target, uri))
    assert wrong == [], wrong
