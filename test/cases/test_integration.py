"""End-to-end scenario tests: nginx + xngin module + stub agent + backend."""

import http.client
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import time

import pytest

import h2fp as h2
import stacklib
import xnap
from resp_path_util import hits
from resp_tap_util import wait_stats

requires_h2 = pytest.mark.skipif(
    not stacklib.HAVE_H2, reason="nginx built without http_v2")
requires_h3 = pytest.mark.skipif(
    not (stacklib.HAVE_H3 and stacklib.HAVE_CURL_H3),
    reason="needs nginx http_v3/QUIC + curl --http3")


ALLOW = {"default": {"action": "allow", "score": 0, "reason": "clean",
                     "vars": {"rule": "default-allow"}},
         "rules": []}


def test_allow(stack):
    s = stack(agents_rules=[ALLOW]).start()
    st, _, body = s.request("/")
    assert st == 200
    assert json.loads(body)["path"] == "/"


def test_deny(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/admin"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "admin blocked", "score": 90}}]}
    s = stack(agents_rules=[rules]).start()
    st, _, _ = s.request("/")
    assert st == 200
    st, _, body = s.request("/admin/panel")
    assert st == 403
    assert "act=deny" in s.wait_log("act=deny")


def test_deny_custom_body(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/no"},
         "verdict": {"action": "deny", "status": 451,
                     "body": "legal block", "content_type": "text/plain"}}]}
    s = stack(agents_rules=[rules]).start()
    st, hdrs, body = s.request("/no")
    assert st == 451
    assert body == b"legal block"


def test_deny_body_no_try_files_fallback(stack):
    """H-6 regression: a deny carrying a body must not fall through
    try_files to a named fallback — resuming NGX_DECLINED through the
    phases used to let the fallback serve the denied request."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "blocked", "body": "denied by xngin",
                     "content_type": "text/plain"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="try_files /definitely-not-there @fb;",
              loc_blocks="location @fb { return 200 'fb-served'; }"
              ).start()
    st, _, body = s.request("/evil")
    assert st == 403 and body == b"denied by xngin"
    st, _, _ = s.request("/innocent")
    assert st == 200


def test_deny_no_satisfy_any_soften(stack):
    """M-12 regression: a plain deny is a hard answer — `satisfy any`
    plus another access module granting access must not soften it."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "blocked"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="satisfy any; allow 127.0.0.1; deny all;"
              ).start()
    st, _, _ = s.request("/evil")
    assert st == 403
    st, _, _ = s.request("/innocent")
    assert st == 200


def test_ban_no_satisfy_any_soften(stack):
    """M-12 regression: an agent-pushed IP ban is a hard deny too."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    s = stack(agents_rules=[rules],
              loc_extra="satisfy any; allow 127.0.0.1; deny all;"
              ).start()
    assert s.request("/ban")[0] == 200
    time.sleep(0.3)
    assert s.request("/innocent")[0] == 403


def test_cached_deny_no_fallback(stack):
    """H-6 regression on the cached-deny path: a cached deny with a body
    must also finalize directly, not DECLINED into phases."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "blocked", "body": "cached deny body",
                     "content_type": "text/plain", "cache_ttl": 60}}]}
    s = stack(agents_rules=[rules],
              main_extra="xngin_cache_zone vc:1m;",
              loc_extra="xngin_cache_key $remote_addr; "
                        "try_files /definitely-not-there @fb;",
              loc_blocks="location @fb { return 200 'fb-served'; }"
              ).start()
    st, _, body = s.request("/evil")
    assert st == 403 and body == b"cached deny body"
    # second hit is served from the verdict cache
    notifies = s.agents[0].fresh_stats().get("notifies", 0)
    assert notifies >= 1
    st, _, body = s.request("/evil")
    assert st == 403 and body == b"cached deny body"
    assert s.agents[0].fresh_stats().get("notifies", 0) == notifies


def test_redirect(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/redir"},
         "verdict": {"action": "redirect",
                     "location": "https://example.com/landing",
                     "status": 302}}]}
    s = stack(agents_rules=[rules]).start()
    st, hdrs, _ = s.request("/redir")
    assert st == 302
    assert hdrs.get("Location") == "https://example.com/landing"


def test_header_mutation(stack):
    rules = {"default": {"action": "allow",
                         "hdr_set": {"x-xngin": "seen"},
                         "hdr_unset": ["x-secret"]},
             "rules": []}
    s = stack(agents_rules=[rules]).start()
    st, _, body = s.request("/", headers={"x-secret": "s3cr3t"})
    assert st == 200
    bh = json.loads(body)["headers"]
    assert bh.get("x-xngin") == "seen"
    assert "x-secret" not in bh


def test_header_unset_dedicated_slots(stack):
    """hdr_unset on dedicated-slot headers clears headers_in.<slot> —
    a $http_-var-driven proxy header must not leak the old value."""
    rules = {"default": {"action": "allow",
                         "hdr_unset": ["user-agent", "cookie"]},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="proxy_set_header x-echo-ua $http_user_agent;"
                        " proxy_set_header x-echo-ck $http_cookie;",
              sub="hdr-unset-slot").start()
    st, _, body = s.request("/", headers={
        "user-agent": "xngin-test-ua", "cookie": "a=b"})
    assert st == 200
    bh = json.loads(body)["headers"]
    assert "user-agent" not in bh
    assert "cookie" not in bh
    # dedicated slots cleared → the var-derived copies resolve empty
    # (empty proxy_set_header values are omitted entirely)
    assert "x-echo-ua" not in bh
    assert "x-echo-ck" not in bh


def test_header_set_dedicated_slots(stack):
    """hdr_set on a dedicated-slot header updates headers_in.<slot> —
    $http_ vars (and upstream proxy_set_header) see the new value."""
    rules = {"default": {"action": "allow",
                         "hdr_set": {"user-agent": "rewritten-ua"}},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="proxy_set_header x-echo-ua $http_user_agent;",
              sub="hdr-set-slot").start()
    st, _, body = s.request("/", headers={"user-agent": "orig-ua"})
    assert st == 200
    bh = json.loads(body)["headers"]
    assert bh.get("user-agent") == "rewritten-ua"
    assert bh.get("x-echo-ua") == "rewritten-ua"


# hdr_set Host: $host comes from the agent's value as nginx derives it
# from a client Host (port stripped past an IPv6 literal's brackets,
# trailing dot dropped, lowercased); $http_host stays the raw value
HOST_VALID = {          # case: (agent Host, expected $host)
    "ipv6-port": ("[::1]:8080", "[::1]"),
    "ipv6": ("[::1]", "[::1]"),
    "dot-port": ("Example.COM.:80", "example.com"),
    "dot": ("example.com.", "example.com"),
    "upper": ("WWW.Example.TEST", "www.example.test"),
    "port": ("example.test:8080", "example.test"),
    "lead-dot": (".Example.TEST", ".example.test"),
    "unreserved": ("a-b_c~d.test", "a-b_c~d.test"),
    "sub-delims": ("a!$&'()*+,;=b.test", "a!$&'()*+,;=b.test"),
    "pct": ("a%41b.test", "a%41b.test"),
    "ipv4-literal": ("[1.2.3.4]:80", "[1.2.3.4]"),
    "literal-chars": ("[v1.A-b_~!$&'()*+,;=]", "[v1.a-b_~!$&'()*+,;=]"),
    "max-port": ("example.test:65535", "example.test"),
}
# values nginx answers 400 for as a client Host
HOST_INVALID = {
    "slash": "a/b",
    "dotdot": "a..b",
    "dot-only": ".",
    "open-bracket": "[::1",
    "after-bracket": "[::1]x",
    "bad-port": "example.test:65536",
    "big-port": "example.test:70000",
    "empty": "",
    "space": "a b",               # a byte hdr_sane lets through
    "literal-dotdot": "[1..2]",
    "literal-pct": "[::1%25]",    # '%' only outside a literal
    "port-letter": "example.test:8a",
    "port-sign": "example.test:+80",
}
# freenginx takes any port number, and a '%' inside an IP literal,
# from a client; the module keeps nginx's rules everywhere
HOST_PORT_RANGE = {"bad-port", "big-port"}
HOST_FORK_ACCEPTS = HOST_PORT_RANGE | (
    {"literal-pct"} if stacklib.IS_FREENGINX else set())
HOST_FALLBACK = "fallback.test"   # the server_name $host falls back to


def _host_stack(stack, cases):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": f"/a/{k}/"},
         "verdict": {"action": "allow", "hdr_set": {"Host": v}}}
        for k, v in cases.items()]}
    return stack(agents_rules=[rules],
                 srv_extra=f"server_name {HOST_FALLBACK};",
                 loc_extra="proxy_set_header x-echo-host $host;"
                           " proxy_set_header x-echo-http-host $http_host;",
                 sub="hdr-set-host").start()


def _echo_hosts(s, path, host=None):
    """($host, $http_host) as the upstream got them; None when empty
    (proxy_set_header omits an empty value)"""
    st, _, body = s.request(path,
                            headers={"Host": host} if host is not None
                            else None)
    assert st == 200, (path, st)
    bh = json.loads(body)["headers"]
    return bh.get("x-echo-host"), bh.get("x-echo-http-host")


def test_hdr_set_host_derives_like_nginx(stack):
    """$host after an agent hdr_set of Host is what nginx derives from
    the same value sent as the client's Host header."""
    s = _host_stack(stack, {k: v for k, (v, _) in HOST_VALID.items()})
    client = {k: _echo_hosts(s, f"/c/{k}/", host=v)[0]
              for k, (v, _) in HOST_VALID.items()}
    want = {k: h for k, (_, h) in HOST_VALID.items()}
    assert client == want, "setup: nginx's own $host differs"
    got = {k: _echo_hosts(s, f"/a/{k}/") for k in HOST_VALID}
    assert got == {k: (h, v) for k, (v, h) in HOST_VALID.items()}


def test_hdr_set_host_invalid_falls_back(stack):
    """An agent Host that nginx would reject from a client still goes
    upstream as set, but gives no $host of its own: $host falls back to
    server_name, as for an empty Host."""
    s = _host_stack(stack, HOST_INVALID)
    bad = [k for k, v in HOST_INVALID.items() if k not in HOST_FORK_ACCEPTS
           and s.request(f"/c/{k}/", headers={"Host": v})[0] != 400]
    assert not bad, f"setup: nginx accepts these client Hosts: {bad}"
    got = {k: _echo_hosts(s, f"/a/{k}/") for k in HOST_INVALID}
    assert got == {k: (HOST_FALLBACK, v or None)
                   for k, v in HOST_INVALID.items()}


# variables over the headers an agent edits, read once before the
# verdict and again upstream after it; nginx caches a variable's first
# read for the rest of the request
EDIT_VARS = {"x-echo-host": "$host", "x-echo-http-host": "$http_host",
             "x-echo-foo": "$http_x_foo", "x-echo-new": "$http_x_new",
             "x-echo-a": "$cookie_a", "x-echo-cookie": "$http_cookie"}
EDIT_CLIENT = {"Host": "client.test", "X-Foo": "client-foo",
               "Cookie": "a=client"}
EDIT_EARLY = "|".join(EDIT_VARS.values())


def _edit_stack(stack, reader, verdict):
    """reader: what reads the variables before the verdict — a
    server-level rewrite `set`, or the NOTIFY's own xngin_var"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/a/"},
         "verdict": dict(action="allow", **verdict)}]}
    echo = " ".join(f"proxy_set_header {h} {v};"
                    for h, v in EDIT_VARS.items())
    srv = f"server_name {HOST_FALLBACK};"
    loc = echo
    if reader == "set":
        srv += f' set $early "{EDIT_EARLY}";'
        loc += " proxy_set_header x-early $early;"
    else:
        loc += f' xngin_var early "{EDIT_EARLY}";'
    return stack(agents_rules=[rules], srv_extra=srv, loc_extra=loc,
                 sub="hdr-edit-vars").start()


def _edit_echo(s, path):
    st, _, body = s.request(path, headers=EDIT_CLIENT)
    assert st == 200, (path, st)
    bh = json.loads(body)["headers"]
    return {h: bh.get(h) for h in ["x-early", *EDIT_VARS]}


EDIT_SEEN = {"x-echo-host": "client.test", "x-echo-http-host": "client.test",
             "x-echo-foo": "client-foo", "x-echo-new": None,
             "x-echo-a": "client", "x-echo-cookie": "a=client"}


def _edit_check(s, reader, want):
    early = ("client.test|client.test|client-foo||client|a=client"
             if reader == "set" else None)
    assert _edit_echo(s, "/c/") == {"x-early": early, **EDIT_SEEN}, \
        "setup: unedited request"
    assert _edit_echo(s, "/a/") == {"x-early": early, **want}


@pytest.mark.parametrize("reader", ["set", "xngin_var"])
def test_hdr_set_refreshes_vars_read_early(stack, reader):
    """A variable read before the verdict (rewrite `set`, xngin_var)
    gives the agent-set header afterwards, not its cached client value:
    $host, $http_host, $http_<name> of a sent and of a new header,
    $cookie_<name>, $http_cookie."""
    s = _edit_stack(stack, reader, {"hdr_set": {
        "Host": "agent.test", "X-Foo": "agent-foo", "X-New": "agent-new",
        "Cookie": "a=agent"}})
    _edit_check(s, reader, {
        "x-echo-host": "agent.test", "x-echo-http-host": "agent.test",
        "x-echo-foo": "agent-foo", "x-echo-new": "agent-new",
        "x-echo-a": "agent", "x-echo-cookie": "a=agent"})


def test_hdr_set_keeps_set_http_var(stack):
    """An operator's `set $http_x_foo` is no header read: an agent
    hdr_set of X-Foo leaves its value alone."""
    rules = {"default": {"action": "allow",
                         "hdr_set": {"X-Foo": "agent-foo"}}, "rules": []}
    s = stack(agents_rules=[rules], srv_extra="set $http_x_foo op;",
              loc_extra="proxy_set_header x-echo-foo $http_x_foo;",
              sub="hdr-edit-vars").start()
    st, _, body = s.request("/", headers={"X-Foo": "client-foo"})
    assert st == 200
    bh = json.loads(body)["headers"]
    assert (bh.get("x-foo"), bh.get("x-echo-foo")) == ("agent-foo", "op")


def test_subrequest_hdr_set_keeps_parent_vars(stack, tmp_path):
    """An inspected subrequest edits headers of its own but shares its
    parent's variable cache: the parent's $http_host after the include
    is still the client's, not the subrequest's agent-set Host."""
    www = tmp_path / "www"
    (www / "page").mkdir(parents=True)
    # SSI reads a variable through the cache only once it is indexed:
    # the subrequest's proxy_set_header indexes $http_host
    (www / "page" / "p.html").write_text(
        '<!--# echo var="http_host" -->|'
        '<!--# include virtual="/sub/x" wait="yes" -->|'
        '<!--# echo var="http_host" -->')
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/sub/"},
         "verdict": {"action": "allow", "hdr_set": {
             "Host": "agent.test", "X-Foo": "agent-foo"}}}]}
    loc = (f"location /page/ {{ ssi on; root {www}; }}\n"
           f"location /sub/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; proxy_set_header x-echo-host $http_host; "
           f"proxy_pass http://backend; }}\n")
    s = stack(agents_rules=[rules], loc_blocks=loc,
              sub="hdr-edit-vars").start()
    st, _, body = s.request("/page/p.html",
                            headers={"Host": "client.test"})
    assert st == 200
    before, inc, after = body.decode().split("|")
    # the edit took in the subrequest (proxy sends its own Host)
    assert json.loads(inc)["headers"].get("x-foo") == "agent-foo"
    assert (before, after) == ("client.test", "client.test")


@pytest.mark.parametrize("reader", ["set", "xngin_var"])
def test_hdr_unset_refreshes_vars_read_early(stack, reader):
    """A variable read before the verdict is empty after an agent
    hdr_unset of its header; $host falls back to server_name."""
    s = _edit_stack(stack, reader,
                    {"hdr_unset": ["host", "x-foo", "cookie"]})
    _edit_check(s, reader, {
        "x-echo-host": HOST_FALLBACK, "x-echo-http-host": None,
        "x-echo-foo": None, "x-echo-new": None,
        "x-echo-a": None, "x-echo-cookie": None})


def test_vars_exposed(stack):
    s = stack(agents_rules=[ALLOW]).start()
    s.request("/")
    assert "rule=default-allow" in s.wait_log("rule=default-allow")


def test_async_mode(stack):
    """async: deny verdict must NOT block the request."""
    rules = {"default": {"action": "deny", "status": 403,
                         "reason": "would-block"}, "rules": []}
    s = stack(agents_rules=[rules], loc_extra="xngin_mode async;").start()
    st, _, _ = s.request("/")
    assert st == 200  # request proceeded despite deny verdict


def test_async_body_inspect_streams(stack):
    """M-4 regression: async + body inspect declared HAS_BODY on the
    NOTIFY but the body was never read — no BODY frames, no ABORT, one
    dangling agent stream per request.  The content-phase body read now
    streams them through the same filter."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_mode async; xngin_body_inspect on; "
                        "xngin_body_max 16k;").start()
    st, _, _ = s.request("/post", method="POST",
                         data=b"async inspected body",
                         headers={"content-type": "text/plain"})
    assert st == 200
    assert _chunked_post(s.listen_port, "/post",
                         b"async chunked body") == 200
    st = wait_stats(s.agents[0],
                    lambda st: st["bodies"] >= 2 and st["body_bytes"] > 0)
    assert st["bodies"] >= 2 and st["body_bytes"] > 0


def test_timeout_fail_close(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/"},
         "behavior": {"drop": True},
         "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], timeout="150ms", fail="close").start()
    st, _, _ = s.request("/")
    assert st == 503
    assert "err=timeout" in s.wait_log("err=timeout")


def test_timeout_fail_open(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/"},
         "behavior": {"drop": True},
         "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], timeout="150ms", fail="open").start()
    st, _, _ = s.request("/")
    assert st == 200


def test_agent_failover(stack):
    """kill agent0 mid-flight: streams replay on agent1."""
    drop = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/"},
         "behavior": {"drop": True},
         "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[drop, ALLOW], timeout="1s").start()
    s.agents[0].kill()
    time.sleep(0.3)
    st, _, _ = s.request("/")
    assert st == 200


def test_agent_down_fail_close(stack):
    """all agents dead + fail close -> 503."""
    s = stack(agents_rules=[ALLOW], timeout="200ms", fail="close").start()
    s.agents[0].kill()
    time.sleep(0.3)
    st, _, _ = s.request("/")
    assert st == 503


@pytest.mark.skipif(not stacklib.HAVE_AUTH,
                    reason="nginx built without auth_request_module")
def test_auth_request_after_verdict(stack):
    """H-9 regression: resumption is posted through the request conn,
    so auth_request's posted subrequest runs — inline run_phases from
    the agent conn event left it parked forever (request hung until
    client timeout)."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="auth_request /authz;",
              loc_blocks="location = /authz { return 204; }").start()
    st, _, _ = s.request("/")
    assert st == 200


@pytest.mark.skipif(not stacklib.HAVE_AUTH,
                    reason="nginx built without auth_request_module")
def test_auth_request_subrequest_inspected(stack):
    """The auth subrequest's own location is inspected: its verdict
    resumes it into the proxied answer auth_request reads, and a deny
    there is the request's answer"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/authz", "header": {"x-deny": "1"}},
         "verdict": {"action": "deny", "status": 403}}]}
    s = stack(agents_rules=[rules],
              loc_extra="auth_request /authz;",
              loc_blocks=("location = /authz { xngin_enable on; "
                          "xngin_group waf; xngin_timeout 2s; "
                          "proxy_pass http://backend; }")).start()
    st, _, _ = s.request("/")
    assert st == 200
    deadline = time.monotonic() + 3
    while s.agents[0].stats().get("notifies", 0) < 2:
        assert time.monotonic() < deadline, "the auth subrequest was " \
            "not inspected"
        time.sleep(0.05)
    st, _, _ = s.request("/", headers={"X-Deny": "1"})
    assert st == 403
    deadline = time.monotonic() + 3
    while s.agents[0].stats().get("notifies", 0) < 4:
        assert time.monotonic() < deadline, s.agents[0].stats()
        time.sleep(0.05)
    log = s.error_log()
    assert "[alert]" not in log and "header already sent" not in log, log


def test_client_abort_pending_stream_clean(stack):
    """M-2 regression: a client abort while a stream is pending tears
    the request down through ctx_abort — the best-effort ABORT and any
       fail_streams re-entry must not resume or corrupt the request."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post"},
         "verdict": {"action": "allow"},
         "behavior": {"delay_ms": 800}}]}
    # the verdict timer, if the abort left it armed, fires at 500 ms:
    # after the close, before the checks
    s = stack(agents_rules=[rules], timeout="500ms").start()
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.sendall(b"POST /post HTTP/1.1\r\nHost: x\r\n"
                 b"Content-Length: 3\r\n\r\nabc")
    time.sleep(0.3)   # verdict wait in flight
    sock.close()
    s.agents[0].kill()  # make the pending ABORT send fail too
    time.sleep(0.7)
    el = s.error_log()
    assert "request count is zero" not in el
    assert "exited on signal" not in el
    st, _, _ = s.request("/")
    assert st == 503   # agent dead + fail close — request still works


def test_conn_fail_no_duplicate_upstream(stack):
    """H-8 regression: an agent conn dying mid-verdict resolves the
    request once — the still-armed verdict timer used to fire later and
    re-enter phases on the live request, replaying the upstream POST."""
    import threading
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post"},
         "verdict": {"action": "allow"},
         "behavior": {"delay_ms": 600}}]}
    s = stack(agents_rules=[rules], timeout="200ms", fail="open").start()
    base = hits(s)

    def kill():
        time.sleep(0.2)   # mid-verdict
        s.agents[0].kill()

    t = threading.Thread(target=kill)
    t.start()
    st, _, _ = s.request("/post", method="POST",
                         data=b"amount=100&to=attacker",
                         headers={"content-type": "text/plain"})
    assert st == 200
    t.join()
    time.sleep(0.7)   # past xngin_timeout — the stale timer fired if left
    assert hits(s) == base + 1


def test_nested_location_inherits_xngin(stack):
    """H-5 regression: steps/vars/hdr lists are NGX_CONF_UNSET_PTR
    inherited — a nested location with no xngin directives used to end
    up with steps=NULL and bypass inspection entirely."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403, "reason": "nest"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="location /inner/ { proxy_pass http://backend; }"
              ).start()
    st, _, _ = s.request("/inner/evil")
    assert st == 403
    st, _, _ = s.request("/inner/ok")
    assert st == 200


def test_if_block_inherits_xngin(stack):
    """H-5 regression: an 'if' block inside an xngin location creates an
    implicit child loc conf — when the condition matches, the request
    ran under steps=NULL (uninspected)."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403, "reason": "if"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="if ($http_mark) { proxy_pass http://backend; }"
              ).start()
    st, _, _ = s.request("/evil", headers={"mark": "1"})
    assert st == 403
    st, _, _ = s.request("/evil")          # if not taken: outer conf
    assert st == 403


def test_limit_except_inherits_xngin(stack):
    """H-5 regression: limit_except's child loc conf must inherit steps
    too — non-GET requests under it ran uninspected."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403, "reason": "le"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="limit_except GET { }").start()
    st, _, _ = s.request("/evil", method="POST", data=b"x=1",
                         headers={"content-type": "text/plain"})
    assert st == 403
    st, _, _ = s.request("/evil")          # GET: outer conf
    assert st == 403


def test_oversize_notify_denied_locally(stack):
    """H-2 regression: a NOTIFY that can't fit the negotiated
    max-frame-size even after dropping optional fields must be resolved
    locally — emitting it would make the agent kill the conn and every
    co-tenant stream on it.  xngin_head_uninspectable deny (the
    default) answers nginx's own 400 for an oversized head."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="large_client_header_buffers 4 32k;").start()
    st, _, body = s.request("/", headers={"x-pad": "x" * 20000})
    assert st == 400             # agent saw nothing
    assert b"Request Header Or Cookie Too Large" in body
    st, _, _ = s.request("/")    # the agent conn survived
    assert st == 200
    # notifies: only the healthy second request — the 20KB one was
    # never emitted to the agent (the start() probe hits the
    # xngin-less /__xngin_probe__ location and dispatches nothing).
    # The second request's verdict came after its NOTIFY on the same
    # conn, so a snapshot taken now holds both if both were sent.
    assert s.agents[0].fresh_stats()["notifies"] == 1


def test_oversize_notify_slims_and_passes(stack):
    """H-2 regression: when the payload only barely exceeds
    max-frame-size, dispatch drops the optional bulk fields
    (ja4h-raw/ch-raw/quic-tp) and re-encodes — the request is still
    inspected.  A big cookie doubles as NOTIFY bulk: it ships once in
    the headers KVL and again in ja4h-raw."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="large_client_header_buffers 4 32k; "
                        "xngin_ja4h_inspect on;").start()
    cookie = "sess=" + "y" * 8100
    st, _, _ = s.request("/", headers={"cookie": cookie})
    assert st == 200
    ntf = s.agents[0].fresh_stats()["last_notify"]
    assert ntf["ja4h"]
    assert "ja4h-raw" not in ntf      # slim path re-encoded it away
    assert any(h[0] == "cookie" and h[1].startswith("sess=yyyy")
               for h in ntf["headers"])


def test_cookie_notify_bound_not_truncated(stack):
    """H-3 regression: ja4h-raw re-emits every cookie name=value pair
    but the fast-path bound didn't count them — a ~2KB cookie produced
    a silently truncated NOTIFY frame that killed the agent conn."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_ja4h_inspect on;").start()
    cookie = "sess=" + "y" * 2000
    st, _, _ = s.request("/", headers={"cookie": cookie})
    assert st == 200
    # the cookie request's own NOTIFY, whole: the cookie and both
    # fingerprint fields
    ntf = s.agents[0].fresh_stats()["last_notify"]
    assert any(h[0] == "cookie" and h[1] == cookie
               for h in ntf["headers"]), ntf["headers"]
    assert cookie in ntf["ja4h-raw"], ntf["ja4h-raw"][:200]
    assert ntf["ja4h"]
    st, _, _ = s.request("/")         # conn survived -> co-tenant ok
    assert st == 200


def test_body_inspect(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post", "body_contains": "evil"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "evil body"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;").start()
    st, _, _ = s.request("/post", method="POST",
                         data=b"this body is evil", headers={
                             "content-type": "text/plain"})
    assert st == 403
    st, _, _ = s.request("/post", method="POST", data=b"harmless",
                         headers={"content-type": "text/plain"})
    assert st == 200


def test_request_body_len_uint64(stack):
    """request body-len is UINT64 whatever its value"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on;").start()
    st, _, _ = s.request("/post", method="POST", data=b"x" * 10,
                         headers={"content-type": "text/plain"})
    assert st == 200
    stats = stacklib.poll(s.agents[0].stats,
                          lambda st: st["last_size_types"], 3)
    assert stats["last_notify"]["body-len"] == 10
    assert stats["last_size_types"] == {"body-len": 6}
    assert stats["size_not_u64"] == 0


def _chunked_post(port, path, body):
    """h1 POST over Transfer-Encoding: chunked (no Content-Length)."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("POST", path, body=body, encode_chunked=True,
                  headers={"content-type": "text/plain"})
        r = c.getresponse()
        status = r.status
        r.read()
        return status
    finally:
        c.close()


def test_chunked_body_inspect(stack):
    """chunked h1 bodies reach the agent — undeclared lengths used to
    skip capture entirely (headers-only notify, body never inspected)."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post", "body_contains": "union select"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "body sqli"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;").start()
    assert _chunked_post(s.listen_port, "/post",
                         b"x=1 union select password") == 403
    assert _chunked_post(s.listen_port, "/post", b"harmless") == 200
    st = s.agents[0].fresh_stats()
    assert st["bodies"] >= 1 and st["body_bytes"] > 0


def test_body_over_cap_declared_deny(stack):
    """default policy: declared Content-Length over the cap -> 413."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on; xngin_body_max 16;").start()
    st, _, _ = s.request("/post", method="POST",
                         data=b"0123456789abcdefTAIL",
                         headers={"content-type": "text/plain"})
    assert st == 413


def test_chunked_body_over_cap_deny(stack):
    """default policy: a chunked body that grows past the cap mid-read
    is refused with 413 — it can't be checked up front."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on; xngin_body_max 16;").start()
    assert _chunked_post(s.listen_port, "/post",
                         b"0123456789abcdefTAIL") == 413


def test_chunked_body_tempfile_spill_deny(stack):
    """H-1 regression: a chunked body that spills the read buffer to a
    temp file still trips the cap — the save filter used to consume the
    bufs before xngin counted them, so neither inspection nor the 413
    fired (the audit's 80,029-byte bypass)."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;"
              ).start()
    assert _chunked_post(s.listen_port, "/post", b"u" * 80029) == 413


def test_chunked_body_tempfile_spill_pass(stack):
    """H-1 regression: under pass the agent receives the real prefix
    (not the drained bufs) plus the TRUNCATED signal."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post", "body_contains": "union select"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "body sqli"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 16k; "
                        "xngin_body_uninspectable pass;").start()
    marker = b"x=1 union select inside the prefix "
    body = marker + b"u" * 80000
    assert _chunked_post(s.listen_port, "/post", body) == 403
    st = s.agents[0].fresh_stats()
    assert st["body_trunc"] == 1
    assert st["last_body"].startswith(marker.decode())
    assert st["body_bytes"] == 16 * 1024    # exactly the capped prefix


def _bad_chunked_post(port, path, delay_first=False):
    """Raw POST whose chunked body carries a malformed chunk-size line —
    nginx's own chunked filter raises 400 while the streamed upload is
    in flight (before xngin's filter even sees the bytes)."""
    sock = socket.create_connection(("127.0.0.1", port), 5)
    try:
        sock.sendall(
            b"POST " + path.encode() + b" HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Type: text/plain\r\n\r\n")
        if delay_first:
            time.sleep(0.3)   # let the stream dispatch happen first
        sock.sendall(b"ZZZZ not-a-chunk-size\r\n")
        return sock.recv(65535)
    finally:
        sock.close()


def test_streamed_upload_nginx_abort_no_leak(stack):
    """H-4 regression: an nginx-raised 400 mid-upload must free the
    request and release its agent stream — the counted suspend ref used
    to pin count>1 so request cleanups never ran and the stream leaked
    (status streams counter never decreased; leaked slots eventually
    starve max_streams)."""
    blocks = "location = /status { xngin_status; }"
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks,
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;"
              ).start()
    # event path: bad chunk arrives after the dispatch is in flight
    r1 = _bad_chunked_post(s.listen_port, "/post", delay_first=True)
    assert b"400" in r1.split(b"\r\n", 1)[0]
    # inline path: bad chunk arrives together with the headers
    r2 = _bad_chunked_post(s.listen_port, "/post")
    assert b"400" in r2.split(b"\r\n", 1)[0]
    time.sleep(0.7)
    st, _, body = s.request("/status")
    assert st == 200
    conns = json.loads(body)["groups"][0]["agents"][0]["conns"]
    assert all(c["streams"] == 0 for c in conns)
    st, _, _ = s.request("/")
    assert st == 200


def test_inline_body_verdict_drop_times_out(stack):
    """M-3 regression: a body small enough to complete inline inside the
    handler must still arm the verdict timer — a dropped verdict used to
    leave the request suspended forever (timer was only armed on the
    event-driven body_post path)."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post"},
         "behavior": {"drop": True}}]}
    s = stack(agents_rules=[rules], timeout="300ms",
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;"
              ).start()
    st, _, _ = s.request("/post", method="POST", data=b"hi",
                         headers={"content-type": "text/plain"})
    assert st == 503   # fail close after xngin_timeout


def test_body_over_cap_pass(stack):
    """xngin_body_uninspectable pass: the agent gets the capped prefix
    plus a truncated signal to decide on."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on; xngin_body_max 16; "
                        "xngin_body_uninspectable pass;").start()
    # chunked first: truncation is discovered mid-stream (TRUNCATED on
    # the last BODY frame); the declare-over-cap request carries the
    # body-truncated field in the notify itself
    assert _chunked_post(s.listen_port, "/post",
                         b"0123456789abcdefTAIL") == 200
    st, _, _ = s.request("/post", method="POST",
                         data=b"0123456789abcdefTAIL",
                         headers={"content-type": "text/plain"})
    assert st == 200
    stats = s.agents[0].fresh_stats()
    assert stats["body_bytes"] == 32          # two 16-byte prefixes
    assert stats["body_trunc"] == 2
    assert stats["last_notify"].get("body-truncated") is True


@requires_h2
def test_h2_body_inspect_no_content_length(stack):
    """h2 DATA frames with no content-length: the body streams to the
    agent — same undeclared-length hole, over h2."""
    h2_conn = pytest.importorskip("h2.connection")
    h2_conf = pytest.importorskip("h2.config")
    h2_ev = pytest.importorskip("h2.events")

    def post(path, body):
        conn = h2_conn.H2Connection(
            config=h2_conf.H2Configuration(client_side=True,
                                           header_encoding="utf-8"))
        conn.initiate_connection()
        conn.send_headers(
            1, [(":method", "POST"), (":scheme", "http"),
                (":authority", "127.0.0.1"), (":path", path)],
            end_stream=False)
        conn.send_data(1, body, end_stream=True)
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        status = None
        try:
            sock.sendall(conn.data_to_send())
            done = False
            while not done:
                data = sock.recv(65535)
                if not data:
                    break
                for ev in conn.receive_data(data):
                    if isinstance(ev, h2_ev.ResponseReceived):
                        for k, v in ev.headers:
                            if k == ":status":
                                status = int(v)
                    if isinstance(ev, (h2_ev.StreamEnded,
                                       h2_ev.StreamReset)):
                        done = True
                out = conn.data_to_send()
                if out:
                    sock.sendall(out)
        finally:
            sock.close()
        return status

    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/post", "body_contains": "union select"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "body sqli"}}]}
    s = stack(agents_rules=[rules], srv_extra="http2 on;",
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;").start()
    assert post("/post", b"x=1 union select password") == 403
    assert post("/post", b"harmless") == 200
    st = s.agents[0].fresh_stats()
    assert st["bodies"] >= 1 and st["body_bytes"] > 0


@requires_h2
def test_h2_http_version_notify(stack):
    """M-18 regression: the notify's http-version must come from
    r->http_version — http_major/minor are 0/0 on h2 (it sent '0.0')."""
    h2_conn = pytest.importorskip("h2.connection")
    h2_conf = pytest.importorskip("h2.config")
    h2_ev = pytest.importorskip("h2.events")

    def h2_get(path):
        conn = h2_conn.H2Connection(
            config=h2_conf.H2Configuration(client_side=True,
                                           header_encoding="utf-8"))
        conn.initiate_connection()
        conn.send_headers(
            1, [(":method", "GET"), (":scheme", "http"),
                (":authority", "127.0.0.1"), (":path", path)],
            end_stream=True)
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.sendall(conn.data_to_send())
            done = False
            while not done:
                data = sock.recv(65535)
                if not data:
                    break
                for ev in conn.receive_data(data):
                    if isinstance(ev, (h2_ev.StreamEnded,
                                       h2_ev.StreamReset)):
                        done = True
                out = conn.data_to_send()
                if out:
                    sock.sendall(out)
        finally:
            sock.close()

    s = stack(agents_rules=[ALLOW], srv_extra="http2 on;").start()
    h2_get("/")
    assert s.agents[0].fresh_stats()["last_notify"]["http-version"] \
        == "2.0"
    st, _, _ = s.request("/")   # h1 comparison
    assert st == 200
    assert s.agents[0].fresh_stats()["last_notify"]["http-version"] \
        == "1.1"


def _no_agent(msg):
    """an example agent that cannot be built skips its tests; with
    XNGIN_REQUIRE_CARGO=1 (the CI jobs, which build the agents before
    the tests) it fails them instead"""
    if os.environ.get("XNGIN_REQUIRE_CARGO") == "1":
        pytest.fail(f"{msg} (XNGIN_REQUIRE_CARGO=1)")
    pytest.skip(msg)


@pytest.fixture(scope="module")
def miniwaf_bin():
    """release-build the mini_waf example agent; skip when cargo or
    the toolchain is missing (see _no_agent)."""
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                        "..", ".."))
    bindir = os.path.join(repo, "agents", "rust")
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--example", "mini_waf"],
            cwd=bindir, capture_output=True, text=True, timeout=600)
    except OSError:
        _no_agent("cargo unavailable")
    b = os.path.join(bindir, "target", "release", "examples", "mini_waf")
    if r.returncode != 0 or not os.path.exists(b):
        _no_agent(f"mini_waf build failed: {r.stderr[-3000:]}")
    return b


def test_chunked_body_miniwaf(stack, miniwaf_bin):
    """the reported PoC end to end: a chunked POST carrying a body-sqli
    payload is denied by the shipped regex WAF."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;",
              go_agent=[miniwaf_bin, "--listen", "{listen}",
                        "--threshold", "80"]).start()
    assert _chunked_post(s.listen_port, "/post",
                         b"x=1 union select password") == 403
    assert _chunked_post(s.listen_port, "/post", b"harmless") == 200


def test_verdict_cache(stack):
    rules = {"default": {"action": "deny", "status": 403,
                         "reason": "cached-deny", "cache_ttl": 60},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_cache_key $binary_remote_addr;",
              main_extra="xngin_cache_zone vcache:1m;").start()
    st, _, _ = s.request("/")
    assert st == 403
    st, _, _ = s.request("/")
    assert st == 403
    time.sleep(0.3)
    st_, _, _ = s.request("/")
    assert "cache=hit" in s.wait_log("cache=hit")
    # only the first request reached the agent: a sync NOTIFY is in
    # before its response, so a snapshot taken now holds every one
    assert s.agents[0].fresh_stats()["notifies"] == 1


def test_cache_deny_replaces_allow(stack):
    """a later verdict for the same key replaces the cached entry —
    the deny must not sit behind a dead allow duplicate."""
    import threading

    # the stub resolves streams in notify order on one conn: the allow
    # lands first (~400ms), the deny — dispatched meanwhile — lands
    # last (~1.2s) and must replace it
    rules = {"default": {"action": "allow"},
             "rules": [
                 {"match": {"header": {"x-med": "1"}},
                  "behavior": {"delay_ms": 400},
                  "verdict": {"action": "allow", "reason": "med-allow",
                              "cache_ttl": 60}},
                 {"match": {"header": {"x-slow": "1"}},
                  "behavior": {"delay_ms": 800},
                  "verdict": {"action": "deny", "status": 403,
                              "reason": "late-deny", "cache_ttl": 60}}]}
    s = stack(agents_rules=[rules], timeout="2s",
              loc_extra="xngin_cache_key $arg_k;",
              main_extra="xngin_cache_zone vcache:1m;").start()

    res = {}
    t1 = threading.Thread(target=lambda: res.__setitem__(
        "a", s.request("/?k=x", headers={"x-med": "1"})))
    t1.start()
    time.sleep(0.15)   # req1's notify precedes req2's on the conn;
                     # req2's lookup runs while req1 is still in flight
    t2 = threading.Thread(target=lambda: res.__setitem__(
        "b", s.request("/?k=x", headers={"x-slow": "1"})))
    t2.start()

    t1.join(timeout=5)
    t2.join(timeout=5)
    assert res["a"][0] == 200   # allow landed first and was cached
    assert res["b"][0] == 403   # deny landed second: replaced the allow

    # the replace was in place — a cache hit now denies, not a dead
    # allow duplicate
    st, _, _ = s.request("/?k=x")
    assert st == 403

    assert "cache=hit" in s.wait_log("cache=hit")


def test_cache_crc32_collision(stack):
    """different keys sharing a crc32 must coexist: lookup walks every
    equal-hash node, not just the first on the descent path."""
    import zlib

    # verified: zlib.crc32 == ngx_crc32_long for both
    k1, k2 = "k29685295", "k32060020"
    assert zlib.crc32(k1.encode()) == zlib.crc32(k2.encode()) \
        == 0x3973d855

    rules = {"default": {"action": "allow", "cache_ttl": 60},
             "rules": [
                 {"match": {"uri_contains": k2},
                  "verdict": {"action": "deny", "status": 403,
                              "reason": "k2-blocked", "cache_ttl": 60}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_cache_key $arg_k;",
              main_extra="xngin_cache_zone vcache:1m;").start()

    st, _, _ = s.request(f"/?k={k1}")
    assert st == 200                      # miss -> allow stored
    st, _, _ = s.request(f"/?k={k2}")
    assert st == 403                      # miss -> deny stored beside k1

    # repeats resolve to their own cached verdicts, not each other's
    st, _, _ = s.request(f"/?k={k2}")
    assert st == 403
    st, _, _ = s.request(f"/?k={k1}")
    assert st == 200

    # both repeats were hits — a key hidden behind its crc32 sibling
    # would have fallen through to the agent again. Wait for the lines
    # of all four requests (the probe's has act=-), then count
    log = s.wait_log(lambda log: log.count(" act=allow ")
                     + log.count(" act=deny ") >= 4)
    assert log.count("cache=hit") == 2, log


def test_stream_table_churn(stack):
    """600 requests over one keepalive conn: every stream-table slot
    on the single agent conn cycles (> XNAP_STREAM_TABLE_CAP)."""
    import http.client

    s = stack(agents_rules=[ALLOW]).start()
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=10)
    try:
        for i in range(600):
            conn.request("GET", f"/r{i}")
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200
            assert json.loads(body)["path"] == f"/r{i}"
    finally:
        conn.close()


def test_garbage_agent(stack):
    """agent sends garbage: conn reset, fail close -> 503."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/"},
         "behavior": {"garbage": True},
         "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], timeout="500ms", fail="close").start()
    st, _, _ = s.request("/")
    assert st == 503


def _raw_frame_agent(stack, raw_hex):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/"},
         "behavior": {"raw_hex": raw_hex},
         "verdict": {"action": "allow"}}]}
    return stack(agents_rules=[rules], timeout="500ms", fail="close").start()


def _assert_frame_rejected(s):
    st, _, _ = s.request("/")
    assert st == 503
    # the worker survived: it still answers (fail close) on a new conn
    st, _, _ = s.request("/")
    assert st == 503
    log = s.error_log()
    assert "exited on signal" not in log
    assert "exited with code" not in log


def test_short_frame_missing_fid(stack):
    """frame-len 6, PING, sid 1, no fid: rejected, no OOB read/overflow."""
    s = _raw_frame_agent(stack, "06080000000001" + "00" * 16)
    _assert_frame_rejected(s)
    assert "bad frame header" in s.error_log()


def test_overlong_sid_varint(stack):
    """sid of 20 continuation bytes: rejected, no unbounded shift."""
    s = _raw_frame_agent(stack, "1a0800000000" + "80" * 20)
    _assert_frame_rejected(s)
    assert "bad frame header" in s.error_log()


def test_tcp_agent(stack):
    """agent over TCP works as well as UDS."""
    s = stack(agents_rules=[ALLOW], tcp_agents=True).start()
    st, _, _ = s.request("/")
    assert st == 200


def test_tls_inspect(stack):
    """xngin_tls_inspect captures ClientHello: ja4 + ch-raw reach the agent."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;").start()
    st, _, _ = s.request("/")
    assert st == 200

    hello = stacklib.wait_hello(s.agents[0])
    assert hello, "agent did not see TLS fields"

    assert re.match(r"^[tq][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}"
                    r"_[0-9a-f]{12}_[0-9a-f]{12}$", hello["ja4"])
    assert hello["tls-version"].startswith("TLSv1.")

    assert hello["ch_raw_len"] > 100
    raw = bytes.fromhex(hello["ch_raw_hex"])
    assert raw[0] == 0x01                            # client_hello msg type
    assert int.from_bytes(raw[1:4], "big") == len(raw) - 4
    # legacy_version major is 3
    assert raw[4] == 0x03

    # independent oracle: recompute JA4 from ch-raw, must match engine
    import ja4 as ja4_oracle
    oracle_ja4, oracle_ja4r = ja4_oracle.compute_ja4(raw)
    assert oracle_ja4 == hello["ja4"], \
        f"engine ja4 {hello['ja4']} != oracle {oracle_ja4}"
    assert oracle_ja4r[:10] == hello["ja4"][:10]

    # JA4one too — dynamic exts dropped from count and hash
    oracle_one, oracle_oner = ja4_oracle.compute_ja4one(raw)
    assert oracle_one == hello["ja4one"], \
        f"engine ja4one {hello['ja4one']} != oracle {oracle_one}"
    assert oracle_oner[:10] == hello["ja4one"][:10]


def test_tls_deny(stack):
    """xngin_tls_deny aborts the handshake for a matching JA4."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;").start()
    s.request("/")
    hello = stacklib.wait_hello(s.agents[0])
    assert hello and hello["ja4"]
    ja4 = hello["ja4"]

    s2 = stack(agents_rules=[ALLOW], ssl=True, http_ready=False, sub="deny",
               srv_extra="xngin_tls_inspect on; "
                         f"xngin_tls_deny {ja4};").start()

    with pytest.raises(OSError):
        s2.request("/")

    # handshake died before any HTTP request reached the agent
    assert s2.agents[0].fresh_stats().get("notifies", 0) == 0


def test_tls_deny_nonmatch(stack):
    """a JA4 denylist that doesn't match still lets the handshake through."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on; "
                        "xngin_tls_deny "
                        "t13i0000h0_aaaaaaaaaaaa_bbbbbbbbbbbb;").start()
    st, _, _ = s.request("/")
    assert st == 200


# ---- Phase 1: verdict-time request/response mutation ----

def test_req_body_mutation(stack):
    """req-body replaces the body forwarded upstream."""
    rules = {"default": {"action": "allow",
                         "req_body": "REWRITTEN-BY-AGENT"},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;").start()
    st, _, body = s.request("/post", method="POST", data=b"original body",
                            headers={"content-type": "text/plain"})
    assert st == 200
    echo = json.loads(body)
    assert echo["body"] == "REWRITTEN-BY-AGENT"
    # Content-Length must match the replacement, not the original
    assert int(echo["headers"]["content-length"]) == len("REWRITTEN-BY-AGENT")


def test_req_body_refreshes_length_vars_read_early(stack):
    """$content_length and $http_content_length read before the verdict
    give the replacement body's length afterwards."""
    rules = {"default": {"action": "allow",
                         "req_body": "REWRITTEN-BY-AGENT"},
             "rules": []}
    s = stack(agents_rules=[rules],
              srv_extra='set $early "$content_length|$http_content_length";',
              loc_extra="xngin_body_inspect on; xngin_body_max 16k; "
                        "proxy_set_header x-early $early; "
                        "proxy_set_header x-echo-cl $content_length; "
                        "proxy_set_header x-echo-http-cl "
                        "$http_content_length;").start()
    st, _, body = s.request("/post", method="POST", data=b"original body",
                            headers={"content-type": "text/plain"})
    assert st == 200
    bh = json.loads(body)["headers"]
    n = str(len("REWRITTEN-BY-AGENT"))
    assert (bh.get("x-early"), bh.get("x-echo-cl"),
            bh.get("x-echo-http-cl")) == ("13|13", n, n)


def _req_body_stack(stack, body, srv_extra="", loc_extra=""):
    rules = {"default": {"action": "allow", "req_body": body}, "rules": []}
    return stack(agents_rules=[rules], srv_extra=srv_extra,
                 loc_extra="xngin_body_inspect on; xngin_body_max 16k; "
                           + loc_extra).start()


def test_req_body_refreshes_body_var_read_early(stack):
    """$request_body read before the body (not found then) gives the
    replacement body afterwards."""
    s = _req_body_stack(stack, "REWRITTEN-BY-AGENT",
                        srv_extra='set $early "$request_body";',
                        loc_extra="proxy_set_header x-echo-body "
                                  "$request_body;")
    st, _, body = s.request("/post", method="POST", data=b"original body",
                            headers={"content-type": "text/plain"})
    assert st == 200
    echo = json.loads(body)
    assert (echo["body"], echo["headers"].get("x-echo-body")) == (
        "REWRITTEN-BY-AGENT", "REWRITTEN-BY-AGENT")


def test_req_body_drops_original_body_file(stack):
    """With client_body_in_file_only the original upload sits in a file;
    a replacement body is in memory, so $request_body_file no longer
    names the original's file."""
    s = _req_body_stack(stack, "REWRITTEN-BY-AGENT",
                        loc_extra="client_body_in_file_only clean; "
                                  "proxy_set_header x-echo-file "
                                  "$request_body_file;")
    st, _, body = s.request("/post", method="POST", data=b"original body",
                            headers={"content-type": "text/plain"})
    assert st == 200
    echo = json.loads(body)
    assert (echo["body"], echo["headers"].get("x-echo-file")) == (
        "REWRITTEN-BY-AGENT", None)


def test_req_body_empty_chunked_refreshes_length_var(stack):
    """An empty replacement of a chunked body leaves no Content-Length:
    $content_length read before the verdict is empty afterwards."""
    s = _req_body_stack(stack, "",
                        srv_extra='set $early "$content_length";',
                        loc_extra="proxy_set_header x-echo-cl "
                                  "$content_length;")
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    try:
        c.request("POST", "/post", body=b"original body",
                  encode_chunked=True,
                  headers={"content-type": "text/plain"})
        r = c.getresponse()
        st, body = r.status, r.read()
    finally:
        c.close()
    assert st == 200
    echo = json.loads(body)
    assert (echo["body"], echo["headers"].get("x-echo-cl")) == ("", None)


def test_res_hdr_mutation(stack):
    """res-hdr-set / res-hdr-unset apply to the downstream response."""
    rules = {"default": {"action": "allow",
                         "res_hdr_set": {"x-agent-tag": "waf"},
                         "res_hdr_unset": ["x-backend-tag"]},
             "rules": []}
    s = stack(agents_rules=[rules]).start()
    st, hdrs, _ = s.request("/")
    assert st == 200
    assert hdrs.get("x-agent-tag") == "waf"
    assert "x-backend-tag" not in hdrs


def test_agent_header_injection_rejected(stack):
    """audit low: agent-supplied header names/values carrying CR/LF/NUL
    (or ':' in a name) are dropped, not emitted — a compromised agent
    could otherwise split upstream requests or downstream responses."""
    rules = {"default": {"action": "allow",
                         "hdr_set": {"x-good": "yes",
                                     "x-evil": "a\r\nX-Injected: 1",
                                     "x:bad": "v"},
                         "res_hdr_set": {"x-good-res": "yes",
                                         "x-evil-res": "a\r\nX-Split: 1"}},
             "rules": []}
    s = stack(agents_rules=[rules]).start()
    st, hdrs, body = s.request("/")
    assert st == 200
    bh = json.loads(body)["headers"]
    assert bh.get("x-good") == "yes"
    assert "x-evil" not in bh
    assert "x-injected" not in bh
    assert "x:bad" not in bh
    assert hdrs.get("x-good-res") == "yes"
    assert hdrs.get("x-evil-res") is None
    assert hdrs.get("x-split") is None

    # deny content-type gets the same check (value dropped → default)
    # (sub= gives each stack a private root — shared roots race the
    # agent-start probe on stale stats files)
    rules = {"default": {"action": "deny", "status": 403,
                         "content_type": "text/plain\r\nX-Bad: v"},
             "rules": []}
    s2 = stack(agents_rules=[rules], sub="d1").start()
    st, hdrs, _ = s2.request("/")
    assert st == 403
    assert hdrs.get("x-bad") is None

    # an unsafe redirect location drops the header → the verdict is
    # malformed and fails closed (500), never an empty/injected Location
    rules = {"default": {"action": "redirect",
                         "location": "https://ok/\r\nX-Bad: v"},
             "rules": []}
    s3 = stack(agents_rules=[rules], sub="d2").start()
    st, hdrs, _ = s3.request("/")
    assert st == 500
    assert hdrs.get("x-bad") is None
    assert hdrs.get("location") is None


def test_res_body_blind(stack):
    """res-body replaces the upstream response body (no inspection)."""
    rules = {"default": {"action": "allow",
                         "res_body": "REPLACED-RESPONSE"},
             "rules": []}
    s = stack(agents_rules=[rules]).start()
    st, _, body = s.request("/")
    assert st == 200
    assert body == b"REPLACED-RESPONSE"


# ---- Phase 2: http-response round-trip ----

RESPOND = "xngin_response on; xngin_res_body_max 64k;"


def _wait_stats(agent, key, timeout=2.0):
    """poll agent stats until *key* is truthy; its last value."""
    return stacklib.poll(lambda: agent.stats().get(key), bool,
                         timeout)


def test_http_response_inspect(stack):
    """agent sees status/headers/body of the upstream response."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {"body_contains": '"path": "/tag"'},
                  "verdict": {"action": "allow",
                              "res_hdr_set": {"x-filtered": "yes"},
                              "res_body": "masked",
                              "vars": {"res_rule": "pii-redact"}}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, hdrs, body = s.request("/tag")
    assert st == 200
    assert hdrs.get("x-filtered") == "yes"
    assert body == b"masked"
    lr = _wait_stats(s.agents[0], "last_response")
    assert lr and lr["status"] == 200 and lr["uri"] == "/tag"
    assert "res=pii-redact" in s.wait_log("res=pii-redact")


def test_response_allow_passthrough(stack):
    """no matching res_rule: buffered response passes through unmodified."""
    s = stack(agents_rules=[ALLOW], loc_extra=RESPOND).start()
    st, _, body = s.request("/")
    assert st == 200
    assert json.loads(body)["path"] == "/"
    assert _wait_stats(s.agents[0], "res_notifies") > 0


def test_response_deny(stack):
    """deny on a response stream discards the held response."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 418,
                             "body": "no tea", "content_type": "text/plain"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, body = s.request("/")
    assert st == 418
    assert body == b"no tea"


def test_response_cap_bypass(stack):
    """body over xngin_res_body_max: no round-trip, response untouched."""
    # echo backend returns the request body: a 30KB POST produces a
    # ~30KB response, blowing past res_body_max (1k)
    big = b"x" * 30000
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_response on; xngin_res_body_max 1k;"
                        " xngin_body_inspect on; xngin_body_max 128k;"
              ).start()
    before = _wait_stats(s.agents[0], "res_notifies")
    st, _, body = s.request("/", method="POST", data=big,
                            headers={"content-type": "text/plain"})
    assert st == 200                      # not the res deny
    echo = json.loads(body)
    assert echo["body"] == big.decode()   # full body came back uninspected
    time.sleep(0.7)                       # room for a stray NOTIFY
    # the oversized response bypassed inspection entirely
    assert s.agents[0].fresh_stats().get("res_notifies", 0) == before


def test_response_timeout_fail_close(stack):
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {},
                  "behavior": {"drop": True},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], timeout="150ms", fail="close",
              loc_extra=RESPOND).start()
    st, _, _ = s.request("/")
    assert st == 503


def test_response_timeout_fail_open(stack):
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {},
                  "behavior": {"drop": True},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], timeout="150ms", fail="open",
              loc_extra=RESPOND).start()
    st, _, body = s.request("/")
    assert st == 200
    assert json.loads(body)["path"] == "/"


def test_resp_conn_saturated_runs_fail_policy(stack):
    """RESP-negotiated conns exist but none usable → step fail policy
    (fail=close 503), not silent pass-through.  The resp group is
    capped at one stream; a stalled agent holds it across req2."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {},
                  "behavior": {"stall": True},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[ALLOW, rules],
              loc_extra="xngin_response on; xngin_res_body_max 64k;"
                        " xngin_response_group resp;",
              extra_groups={"resp": {"servers": [1],
                                     "extra": "max_streams 1"}},
              timeout="2s", fail="close",
              sub="resp-sat").start()

    # req1's response holds the resp group's single stream while the
    # agent stalls; it eventually 503s on the verdict timeout
    import threading
    r1 = {}
    t = threading.Thread(
        target=lambda: r1.setdefault("rc", s.request("/")))
    t.start()
    time.sleep(0.5)               # let req1's resp stream register

    st2, _, _ = s.request("/")    # resp group saturated → instant 503
    assert st2 == 503

    t.join(timeout=6)
    assert r1["rc"][0] == 503


def test_resp_conn_saturated_fail_open(stack):
    """same saturation under fail=open → response passes through."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {},
                  "behavior": {"stall": True},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[ALLOW, rules],
              loc_extra="xngin_response on; xngin_res_body_max 64k;"
                        " xngin_response_group resp;",
              extra_groups={"resp": {"servers": [1],
                                     "extra": "max_streams 1"}},
              timeout="2s", fail="open",
              sub="resp-sat-open").start()

    import threading
    r1 = {}
    t = threading.Thread(
        target=lambda: r1.setdefault("rc", s.request("/")))
    t.start()
    time.sleep(0.5)

    st2, _, body2 = s.request("/")
    assert st2 == 200
    assert json.loads(body2)["path"] == "/"

    t.join(timeout=6)
    assert r1["rc"][0] == 200     # open: req1's held resp releases too


def test_resp_no_resp_cap_passthrough(stack):
    """agent never negotiated RESP → response passes through untouched
    (not a saturated conn — the feature is simply not offered)."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "no_resp_cap": True,
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND,
              sub="resp-nocap").start()
    st, _, body = s.request("/")
    assert st == 200
    assert json.loads(body)["path"] == "/"
    time.sleep(0.7)                       # room for a stray NOTIFY
    assert s.agents[0].fresh_stats().get("res_notifies", 0) == 0


def test_res_deny_content_type_no_dup(stack):
    """deny content-type goes through res_hdr_set_one — dedicated slot
    only, not slot + headers-list copy (two CT lines on the wire)."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 418,
                             "body": "no tea",
                             "content_type": "text/plain"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND,
              sub="resp-ct").start()
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=5)
    conn.request("GET", "/")
    r = conn.getresponse()
    cts = r.headers.get_all("content-type")
    body = r.read()
    conn.close()
    assert r.status == 418 and body == b"no tea"
    assert cts == ["text/plain"]


# ---- Phase 3: ja4-fp example agent ----

GO = os.environ.get("XNGIN_GO", "go")


@pytest.fixture(scope="module")
def ja4_bin(tmp_path_factory):
    """the ja4-fp agent: XNGIN_JA4_BIN, built before the tests (CI),
    must be there; without it, a local go build (see _no_agent)"""
    pre = os.environ.get("XNGIN_JA4_BIN")
    if pre:
        if not os.access(pre, os.X_OK):
            pytest.fail(f"XNGIN_JA4_BIN={pre} is not an executable")
        return pre
    out = tmp_path_factory.mktemp("bin") / "ja4-fp"
    try:
        r = subprocess.run(
            [GO, "build", "-o", str(out), "./cmd/ja4-fp"],
            cwd=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "..", "agents", "go"),
            capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        _no_agent(f"ja4-fp build failed: {e}")
    if r.returncode != 0:
        _no_agent(f"ja4-fp build failed: {r.stderr}")
    return str(out)


def test_ja4_agent(stack, ja4_bin):
    """ja4-fp recomputes JA4 from ch-raw; headers + vars reach nginx."""
    s = stack(agents_rules=[ALLOW],
              go_agent=[ja4_bin, "-listen", "{listen}"],
              ssl=True, srv_extra="xngin_tls_inspect on;",
              loc_extra="add_header x-echo-ja4 $xngin_agent_ja4 always;"
              ).start()
    st, hdrs, _ = s.request("/")
    assert st == 200
    ja4 = hdrs.get("x-ja4")
    assert ja4 and ja4 == hdrs.get("x-echo-ja4")
    assert re.match(r"^t[0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}"
                    r"_[0-9a-f]{12}_[0-9a-f]{12}$", ja4)
    assert hdrs.get("x-ja4-raw", "").startswith(ja4[:10])
    log = s.wait_log(f" aja4={ja4} ")
    line = next((ln for ln in log.splitlines() if f" aja4={ja4} " in ln),
                None)
    assert line, log
    f = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
    assert f["aja4"] == ja4, line
    assert f["ja4"] == ja4, line   # $xngin_ja4 is the same value
    assert f["jm"] == "1", line    # agent JA4 == engine JA4

    # oracle: capture ch-raw on a stub-backed stack (same python TLS
    # client → same JA4), recompute, must match the agent headers exactly
    s2 = stack(agents_rules=[ALLOW], ssl=True,
               srv_extra="xngin_tls_inspect on;", sub="oracle").start()
    st2, _, _ = s2.request("/")
    assert st2 == 200
    hello = stacklib.wait_hello(s2.agents[0])
    assert hello and hello.get("ch_raw_hex")

    import ja4 as ja4_oracle
    o_ja4, o_ja4r = ja4_oracle.compute_ja4(
        bytes.fromhex(hello["ch_raw_hex"]))
    assert o_ja4 == ja4                      # engine == agent == oracle
    assert o_ja4r == hdrs.get("x-ja4-raw")   # raw JA4 fully verified



def test_mtls(stack):
    """engine<->agent over mutual TLS: normal verdict flow."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/admin"},
         "verdict": {"action": "deny", "status": 403,
                     "reason": "admin blocked", "score": 90}}]}
    s = stack(agents_rules=[rules], mtls=True, timeout="1s").start()
    st, _, _ = s.request("/")
    assert st == 200
    st, _, _ = s.request("/admin/x")
    assert st == 403
    # second request proves the TLS conn carries multiple requests
    st, _, _ = s.request("/admin/y")
    assert st == 403


def test_mtls_tcp(stack):
    """mTLS over a TCP listener too."""
    s = stack(agents_rules=[ALLOW], mtls=True, timeout="1s",
              tcp_agents=True).start()
    st, _, _ = s.request("/")
    assert st == 200


def test_mtls_wrong_ca(stack):
    """engine trusts an unrelated CA: agent cert rejected, conn drops,
    fail-close -> 503."""
    s = stack(agents_rules=[ALLOW], mtls=True, wrong_ca=True,
              timeout="500ms", fail="close", agent_ready=False).start()
    st, _, _ = s.request("/")
    assert st == 503


def test_mtls_no_client_cert(stack):
    """engine presents no client cert but agent requires one:
    handshake fails -> fail-close 503."""
    s = stack(agents_rules=[ALLOW], mtls=True, client_cert=False,
              timeout="500ms", fail="close", agent_ready=False).start()
    st, _, _ = s.request("/")
    assert st == 503


def test_mtls_plaintext_agent(stack):
    """engine TLS on, agent TLS off: ClientHello is garbage to the
    agent -> conn drops -> fail-close 503."""
    s = stack(agents_rules=[ALLOW], mtls=True, agent_tls=False,
              timeout="500ms", fail="close", agent_ready=False).start()
    st, _, _ = s.request("/")
    assert st == 503


def test_mtls_ip_server_name_matches_ip_san(stack):
    """ssl_server_name an IP address: the agent cert names it only in an
    iPAddress SAN (CN is not the address), and the name check matches
    it there, on servers whose own host check knows DNS names only
    (Angie) too"""
    s = stack(agents_rules=[ALLOW], mtls=True, timeout="1s",
              agent_san="IP:127.0.0.1",
              group_extra="ssl_server_name 127.0.0.1;").start()
    assert s.request("/")[0] == 200
    assert "certificate name mismatch" not in s.error_log()


def test_mtls_ip_server_name_in_dns_san(stack):
    """ssl_server_name an IP address the agent cert names only in a DNS
    SAN: the server's own host check decides, as without the iPAddress
    match. Angie and nginx before 1.31.7 take it; nginx 1.31.7+ and
    freenginx 1.29.1+ match addresses against iPAddress SANs only"""
    s = stack(agents_rules=[ALLOW], mtls=True, timeout="500ms",
              agent_san="DNS:127.0.0.1", agent_ready=False,
              group_extra="ssl_server_name 127.0.0.1;").start()
    if stacklib.SSL_IP_NAME_IP_SAN_ONLY:
        assert s.request("/")[0] == 503
        deadline = time.monotonic() + 5
        while "certificate name mismatch" not in s.error_log():
            assert time.monotonic() < deadline, s.error_log()
            time.sleep(0.05)
        return
    deadline = time.monotonic() + 5
    while s.request("/")[0] != 200:
        assert time.monotonic() < deadline, s.error_log()
        time.sleep(0.1)
    assert "certificate name mismatch" not in s.error_log()


def test_mtls_ip_server_name_mismatch(stack):
    """ssl_server_name an IP address the agent cert does not name: the
    name check fails, the conn drops, fail-close -> 503"""
    s = stack(agents_rules=[ALLOW], mtls=True, timeout="500ms",
              agent_san="IP:127.0.0.1", agent_ready=False,
              group_extra="ssl_server_name 127.0.0.2;").start()
    assert s.request("/")[0] == 503
    deadline = time.monotonic() + 5
    while "certificate name mismatch" not in s.error_log():
        assert time.monotonic() < deadline, s.error_log()
        time.sleep(0.05)


def _mtls_break_file(s, which):
    """Point the waf group's CA (which="ca") or engine cert ("cert") at
    a file that does not exist; return that path."""
    good = os.path.join(s.root, "ca.pem" if which == "ca" else "engine.pem")
    bad = os.path.join(s.root, f"nosuch-{which}.pem")
    with open(s.conf) as f:
        conf = f.read()
    assert conf.count(f" {good};") == 1, conf
    with open(s.conf, "w") as f:
        f.write(conf.replace(f" {good};", f" {bad};"))
    return bad


def _master_running(pid):
    if not stacklib._alive(pid):
        return False
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


@pytest.mark.parametrize("which", ["ca", "cert"])
def test_mtls_unloadable_file_is_emerg(stack, which):
    """an agent group's CA or client cert file that cannot be loaded
    fails nginx -t with an [emerg] naming it: the group's TLS context
    has a log for the SSL error report (it crashed with SIGSEGV)"""
    s = stack(agents_rules=[ALLOW], mtls=True)
    bad = _mtls_break_file(s, which)
    rc, err = s.nginx_t()
    assert rc == 1, (rc, err)
    assert any("[emerg]" in l and bad in l for l in err.splitlines()), err


@pytest.mark.parametrize("which", ["ca", "cert"])
def test_mtls_unloadable_file_reload_keeps_old_config(stack, which):
    """a reload to a config whose group CA or client cert cannot be
    loaded logs the [emerg] and keeps the running master and worker on
    the old config, agent verdicts included"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/admin"},
         "verdict": {"action": "deny", "status": 403}}]}
    s = stack(agents_rules=[rules], mtls=True, timeout="1s").start()
    assert s.request("/admin")[0] == 403
    master, workers = s.master_pid(), s.worker_pids()
    assert workers
    bad = _mtls_break_file(s, which)
    try:
        os.kill(master, signal.SIGHUP)
        deadline = time.monotonic() + 5
        while not any("[emerg]" in l and bad in l
                      for l in s.error_log().splitlines()):
            assert _master_running(master), \
                "master died on reload; error log:\n" + s.error_log()
            assert time.monotonic() < deadline, s.error_log()
            time.sleep(0.05)
        assert _master_running(master), s.error_log()
        assert s.master_pid() == master
        assert s.worker_pids() == workers
        assert s.request("/admin")[0] == 403
        assert s.request("/")[0] == 200
        # the master outlived the rejected config's teardown: a reload
        # back to the good file starts new workers on it
        with open(s.conf) as f:
            conf = f.read()
        with open(s.conf, "w") as f:
            f.write(conf.replace(f" {bad};", " " + os.path.join(
                s.root, "ca.pem" if which == "ca" else "engine.pem")
                + ";"))
        os.kill(master, signal.SIGHUP)
        deadline = time.monotonic() + 5
        while not (s.worker_pids() and
                   not set(s.worker_pids()) & set(workers)):
            assert _master_running(master), s.error_log()
            assert time.monotonic() < deadline, s.error_log()
            time.sleep(0.05)
        assert s.master_pid() == master
        assert s.request("/admin")[0] == 403
        assert "exited on signal" not in s.error_log()
    finally:
        if not _master_running(master):
            # the old master crashed: its worker would outlive the stack
            for pid in workers:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            stacklib.wait_gone(workers)


# ------------------------------------------------------------------ #
# borrowed BODY payloads (zero-copy) + request cleanup                 #
# ------------------------------------------------------------------ #

def test_body_borrow_conn_close(stack):
    """A stalled agent leaves borrowed BODY pkts queued on the conn;
    the client then closes mid-flight.  Request cleanup must
    materialize them into owned copies so every streamed byte still
    reaches the agent."""
    body = b"A" * (512 * 1024)
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/up"},
         "behavior": {"early": True, "delay_ms": 900},
         "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], tcp_agents=True, timeout="3s",
              loc_extra="xngin_body_inspect on; xngin_body_max 1m;").start()

    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.sendall(b"POST /up HTTP/1.1\r\nHost: x\r\n"
                 b"Content-Type: application/octet-stream\r\n"
                 b"Content-Length: " + str(len(body)).encode()
                 + b"\r\n\r\n" + body)
    sock.close()   # close while the agent conn queue is backlogged

    st = wait_stats(s.agents[0], lambda d: d["body_bytes"] >= len(body))
    assert st.get("body_bytes") == len(body), st
    assert "exited on signal" not in s.error_log()


def test_resp_borrow_conn_close(stack):
    """Held response bytes are pool memory borrowed into BODY frames;
    closing the client while the agent is stalled must not corrupt or
    lose the still-queued response payload."""
    rules = {"res_default": {"action": "allow"}, "res_rules": [
        {"match": {"uri_contains": "/big"},
         "behavior": {"early": True, "delay_ms": 1500},
         "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], tcp_agents=True, timeout="4s",
              loc_extra="xngin_response on; xngin_res_body_max 1m;").start()

    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.5)   # let the backend deliver + frames queue up
    sock.close()

    st = wait_stats(s.agents[0], lambda d: d["body_bytes"] >= 512 * 1024,
                    timeout=8)
    # other requests (e.g. fixture warmup) may contribute bytes too
    assert st.get("body_bytes", 0) >= 512 * 1024, st
    assert "exited on signal" not in s.error_log()


# ------------------------------------------------------------------ #
# xngin_body_replace off (opt-in: no single-buf capture)               #
# ------------------------------------------------------------------ #

def test_body_replace_off(stack):
    """Without request_body_in_single_buf the filter still streams the
    whole body to the agent (as copies) — body matching keeps working
    and the upstream receives the original body."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"body_contains": "evil"},
         "verdict": {"action": "deny", "status": 403,
                     "body": "denied-body"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 1m; "
                        "xngin_body_replace off;").start()

    body = b"Z" * 70000   # > client_body_buffer_size: multi-buf chain
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    conn.request("POST", "/", body)
    resp = conn.getresponse()
    data = json.loads(resp.read())
    conn.close()
    assert resp.status == 200
    assert data["body"] == body.decode()

    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    conn.request("POST", "/", b"prefix-evil-suffix")
    resp = conn.getresponse()
    text = resp.read()
    conn.close()
    assert resp.status == 403
    assert b"denied-body" in text


def test_body_replace_off_contract_violation(stack):
    """xngin_body_replace off is a contract; an agent that breaks it
    gets its replacement ignored (with a logged warning) and the
    upstream receives the original body — req-body and body-stream
    forms alike."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/repl"},
         "verdict": {"action": "allow", "req_body": "FORGED"}},
        {"match": {"uri_contains": "/stream"},
         "verdict": {"action": "allow", "body_stream": True},
         "behavior": {"stream_body": "FORGED-STREAM"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 1m; "
                        "xngin_body_replace off;").start()

    for uri in ("/repl", "/stream"):
        conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                          timeout=5)
        conn.request("POST", uri, b"original")
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        assert resp.status == 200
        assert data["body"] == "original"

    assert "xngin_body_replace off" in s.error_log()


# ------------------------------------------------------------------ #
# xngin_upload_drain off (opt-in: answer-and-close on early verdicts)  #
# ------------------------------------------------------------------ #

def test_early_deny_close(stack):
    """upload_drain off: a deny verdict while the upload is still in
    flight is sent immediately and the connection is closed instead of
    draining the rest of the body."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/deny"},
         "behavior": {"early": True},
         "verdict": {"action": "deny", "status": 403,
                     "body": "denied-early"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 1m; "
                        "xngin_upload_drain off;").start()

    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    # CL under client_max_body_size but far from sent: upload in flight
    sock.sendall(b"POST /deny HTTP/1.1\r\nHost: x\r\n"
                 b"Content-Length: 999999\r\n\r\n" + b"x" * 1000)

    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(65536)
        if not chunk:
            break
        resp += chunk
    assert b" 403 " in resp.split(b"\r\n", 1)[0]

    # server must close: recv drains the deny body then hits EOF
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            pytest.fail("connection not closed after early deny")
        if not chunk:
            break
    sock.close()
    assert "exited on signal" not in s.error_log()


def test_upload_drain_default(stack):
    """Default upload_drain on: an early deny verdict is stashed until
    the upload completes, and the keep-alive connection survives."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/deny"},
         "behavior": {"early": True},
         "verdict": {"action": "deny", "status": 403,
                     "body": "denied-drain"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 1m;").start()

    body = b"d" * 4096
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.sendall(b"POST /deny HTTP/1.1\r\nHost: x\r\n"
                 b"Content-Length: " + str(len(body)).encode()
                 + b"\r\n\r\n" + body[:1024])

    # verdict already reached nginx, but the drain must finish first —
    # nothing on the wire yet
    sock.settimeout(0.5)
    try:
        got = sock.recv(65536)
        assert got == b"", "early response despite pending upload"
    except socket.timeout:
        pass

    sock.sendall(body[1024:])
    sock.settimeout(5)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(65536)
        assert chunk != b"", "connection closed before drain verdict"
        resp += chunk
    assert b" 403 " in resp.split(b"\r\n", 1)[0]

    # keep-alive still usable on the same connection
    hdr_end = resp.index(b"\r\n\r\n") + 4
    body_len = int(re.search(
        br"content-length: *(\d+)", resp[:hdr_end], re.I).group(1))
    have = len(resp) - hdr_end
    while have < body_len:
        have += len(sock.recv(65536))

    sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    resp2 = sock.recv(65536)
    assert b" 200 " in resp2.split(b"\r\n", 1)[0]
    sock.close()


# ---- xngin_var / header filtering (NOTIFY enrichment) ----

def test_xngin_var_forward(stack):
    """xngin_var values land in the NOTIFY 'vars' KVL."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_var tenant $http_x_tenant;"
                        " xngin_var remote $remote_addr;").start()
    st, _, _ = s.request("/", headers={"x-tenant": "acme"})
    assert st == 200
    ln = _wait_stats(s.agents[0], "last_notify")
    assert ln, "no last_notify in stub stats"
    v = dict(ln["vars"])
    assert v.get("tenant") == "acme"
    assert v.get("remote") == "127.0.0.1"


def test_header_exclude(stack):
    """xngin_header_exclude drops named headers from the NOTIFY."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_header_exclude cookie;"
                        " xngin_header_exclude authorization;").start()
    s.request("/", headers={"cookie": "session=abc",
                            "authorization": "Bearer tok",
                            "x-ok": "1"})
    ln = _wait_stats(s.agents[0], "last_notify")
    hdrs = dict(ln["headers"])
    names = [h[0] for h in ln["headers"]]
    assert "x-ok" in names
    assert "cookie" not in names
    assert "authorization" not in names


def test_header_include(stack):
    """xngin_header_include allowlists the NOTIFY headers."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_header_include host;"
                        " xngin_header_include x-ok;").start()
    s.request("/", headers={"cookie": "session=abc",
                            "x-ok": "1",
                            "user-agent": "pytest"})
    ln = _wait_stats(s.agents[0], "last_notify")
    names = sorted(h[0] for h in ln["headers"])
    assert names == ["host", "x-ok"]


def test_response_notify_context(stack):
    """http-response NOTIFY carries req-headers + vars (filtered)."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra=RESPOND +
                        " xngin_var tenant $http_x_tenant;"
                        " xngin_header_exclude cookie;").start()
    st, _, _ = s.request("/", headers={"x-tenant": "acme",
                                       "cookie": "session=abc"})
    assert st == 200
    lr = _wait_stats(s.agents[0], "last_response")
    assert lr, "no http-response notify"
    kvs = lr["kvs"]
    req_hdrs = [h[0] for h in kvs["req-headers"]]
    assert "x-tenant" in req_hdrs
    assert "cookie" not in req_hdrs        # exclude applies here too
    assert "set-cookie" not in [h[0] for h in kvs["headers"]]
    assert dict(kvs["vars"]).get("tenant") == "acme"


# ---- NOTIFY for a client on a `listen unix:` server ----

UNIX_DENY = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/deny"},
                        "verdict": {"action": "deny", "status": 403}}]}


def _unix_get(path, uri):
    """HTTP/1.1 GET over a unix socket: the response status"""
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(5)
    try:
        c.connect(path)
        c.sendall(f"GET {uri} HTTP/1.1\r\nHost: u.test\r\n"
                  "Connection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n" not in data:
            d = c.recv(65536)
            if not d:
                break
            data += d
    finally:
        c.close()
    return int(data.split(None, 2)[1]) if data else None


def _stats_for(agent, key, uri, timeout=3.0):
    """stub stats[key] (last_notify or last_response) once it is the
    NOTIFY for *uri*"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = (agent.stats() or {}).get(key) or {}
        if v.get("uri") == uri:
            return v
        time.sleep(0.05)
    raise AssertionError(f"no {key} for {uri}")


NO_ADDR = ("src-ip", "src-port", "dst-ip", "dst-port")


@pytest.mark.parametrize("fail", ["open", "close"])
def test_unix_listen_notify(stack, tmp_path, fail):
    """A request on a `listen unix:` server has no IP addresses: its
    NOTIFY leaves out src-ip/src-port and dst-ip/dst-port and keeps
    every other field. The engine wrote the "src-ip" name with no value,
    the agent could not decode the frame and closed the conn: the
    request got the fail policy and the conn was lost for the requests
    after it."""
    usock = stacklib.unix_listen_path(tmp_path)
    s = stack(agents_rules=[UNIX_DENY], fail=fail,
              srv_extra=f"listen unix:{usock};").start()
    a = s.agents[0]
    st, _, _ = s.request("/tcp-before")
    assert st == 200
    _stats_for(a, "last_notify", "/tcp-before")
    conns = a.stats()["conns"]

    assert _unix_get(usock, "/deny/u") == 403
    n = _stats_for(a, "last_notify", "/deny/u")
    assert not [k for k in NO_ADDR if k in n], n
    assert n["method"] == "GET" and n["http-version"] == "1.1"
    assert n["host"] == "u.test"
    assert ["host", "u.test"] in n["headers"], n["headers"]
    assert n.get("tls") is not True

    assert _unix_get(usock, "/ok/u") == 200
    _stats_for(a, "last_notify", "/ok/u")

    # the TCP listener still sends the whole address pair
    st, _, _ = s.request("/deny/tcp")
    assert st == 403
    n = _stats_for(a, "last_notify", "/deny/tcp")
    assert n["src-ip"] == "127.0.0.1" and n["src-port"] > 0
    # dst-ip is best effort: the wildcard listen address here
    assert "dst-ip" in n and n["dst-port"] == s.listen_port
    assert a.stats()["conns"] == conns, "agent conn dropped"


@pytest.mark.parametrize("mode", ["on", "async"])
def test_unix_listen_response_notify(stack, tmp_path, mode):
    """the http-response NOTIFY for a unix-socket client has no src-ip,
    held or tapped, and the request NOTIFY before it decodes"""
    usock = stacklib.unix_listen_path(tmp_path)
    s = stack(agents_rules=[UNIX_DENY], loc_extra=f"xngin_response {mode};",
              srv_extra=f"listen unix:{usock};").start()
    a = s.agents[0]
    st, _, _ = s.request("/tcp-before")
    assert st == 200
    lr = _stats_for(a, "last_response", "/tcp-before")
    assert lr["kvs"]["src-ip"] == "127.0.0.1"
    conns = a.stats()["conns"]

    assert _unix_get(usock, "/r/u") == 200
    lr = _stats_for(a, "last_response", "/r/u")
    assert "src-ip" not in lr["kvs"], lr["kvs"]
    assert lr["status"] == 200 and lr["kvs"]["method"] == "GET"
    assert a.stats()["conns"] == conns, "agent conn dropped"


# ---- operational edges: rich cache, $xngin_agent, status, internal ----

def test_cache_deny_body_replay(stack):
    """cached deny carries its body + extra headers — no round trip."""
    rules = {"default": {"action": "deny", "status": 451,
                         "reason": "branded",
                         "body": "BRANDED-BLOCK",
                         "content_type": "text/plain",
                         "res_hdr_set": {"x-block-ref": "r-1"},
                         "cache_ttl": 60},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_cache_key $binary_remote_addr;",
              main_extra="xngin_cache_zone vcache:1m;").start()
    st, hdrs, body = s.request("/")
    assert st == 451 and body == b"BRANDED-BLOCK"
    assert hdrs.get("x-block-ref") == "r-1"
    n1 = s.agents[0].fresh_stats().get("notifies", 0)
    assert n1 >= 1
    st, hdrs, body = s.request("/")
    assert st == 451 and body == b"BRANDED-BLOCK"
    assert hdrs.get("x-block-ref") == "r-1"
    assert "cache=hit" in s.wait_log("cache=hit")
    assert s.agents[0].fresh_stats().get("notifies", 0) == n1


def test_xngin_agent_var(stack):
    """$xngin_agent names the conn that served the decision."""
    s = stack(agents_rules=[ALLOW]).start()
    s.request("/")
    assert "agent=unix:" in s.wait_log("agent=unix:")


def test_xngin_status_endpoint(stack):
    """xngin_status location emits pool health + cache counters."""
    blocks = "location = /status { xngin_status; }"
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks,
              main_extra="xngin_cache_zone vcache:1m;").start()
    st, _, body = s.request("/status")
    assert st == 200
    j = json.loads(body)
    g = j["groups"][0]
    assert g["name"] == "waf"
    conns = g["agents"][0]["conns"]
    assert conns and conns[0]["ready"] is True
    assert j["cache"]["enabled"] is True


def test_status_discards_body(stack):
    """M-11 regression: xngin_status must drain the request body — an
    undrained body used to be parsed as a smuggled next request on the
    keep-alive conn (two responses for one status request)."""
    blocks = "location = /status { xngin_status; }"
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(2)
    try:
        sock.sendall(
            b"GET /status HTTP/1.1\r\nHost: x\r\n"
            b"Content-Length: 40\r\nConnection: keep-alive\r\n\r\n"
            b"GET /smuggled HTTP/1.1\r\nHost: y\r\n\r\n")
        data = b""
        try:
            while len(data) < 65536:
                chunk = sock.recv(65535)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
    finally:
        sock.close()
    # exactly one response: /status's JSON, nothing smuggled through
    assert data.count(b"HTTP/1.1 ") == 1
    assert b"\"groups\"" in data


def test_send_queue_high_water_fails_pick(stack):
    """H-12 regression: a conn the agent stopped reading must not grow
    the engine send queue without bound.  Once out_bytes crosses the
    group send_queue high-water, pick treats the conn as busy and later
    requests fail fast (err=down) instead of queueing until the verdict
    timeout — before this, a stalled reader pinned requests and memory
    for the full drain of every queued frame."""
    rules = {"rcvbuf": 1024,           # engine queue fills after ~2 frames
             "default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/stall"},
         "behavior": {"stall": True}}]}
    blocks = "location = /status { xngin_status; }"
    s = stack(agents_rules=[rules], timeout="100ms", loc_blocks=blocks,
              group_extra="send_queue 2k;").start()

    s.request("/stall")   # agent stops reading; request itself times out

    # ~15KB of headers per request → ~17KB NOTIFYs.  A stalled reader
    # still absorbs a lot before the engine sees EAGAIN: asyncio drains
    # ~64KB into userspace, plus peer rcvbuf, plus (linux) the sender's
    # unix-socket sndbuf ~220KB — ~290KB slack total vs ~70KB on macOS.
    # Loop well past the slack; 60 × 17KB ≈ 1MB.
    pad = {"x-pad-%d" % i: "y" * 3000 for i in range(5)}
    out = 0
    for _ in range(60):
        s.request("/", headers=pad)
        st, _, body = s.request("/status")
        conns = json.loads(body)["groups"][0]["agents"][0]["conns"]
        out = conns[0]["out_bytes"] if conns else 0
        if out >= 2048:
            break
    assert out >= 2048

    # once over high-water, dispatches fail at pick (err=down), not on
    # the 100ms verdict timer (err=timeout)
    s.request("/")
    assert "err=down" in s.wait_log("err=down")


def test_group_max_streams_caps_pick(stack):
    """group-level max_streams was parsed but never applied to conns
    (per-server only).  With `max_streams 1` the second concurrent
    request can't pick the conn and fails fast (err=down)."""
    import threading
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/slow"},
         "verdict": {"action": "allow"},
         "behavior": {"delay_ms": 800}}]}
    s = stack(agents_rules=[rules], timeout="2s",
              group_extra="max_streams 1;").start()
    got = {}

    def hit(path):
        st, _, _ = s.request(path)
        got[path] = st

    a = threading.Thread(target=hit, args=("/slow",))
    b = threading.Thread(target=hit, args=("/fast",))
    a.start()
    time.sleep(0.3)   # /slow holds the only stream slot
    b.start()
    a.join()
    b.join()
    assert got["/slow"] == 200
    assert got["/fast"] == 503
    assert "err=down" in s.wait_log("err=down")


def test_async_shed_counter(stack):
    """async steps that can't dispatch (agent down) count into the
    group's shed counter; status exposes it plus per-conn out_bytes."""
    blocks = "location = /status { xngin_status; }"
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks,
              loc_extra="xngin_mode async;").start()
    s.agents[0].kill()
    time.sleep(0.6)   # conn noticed down (FIN read) before the request
    st, _, _ = s.request("/")
    assert st == 200   # async sheds the notify, never blocks
    st, _, body = s.request("/status")
    j = json.loads(body)
    assert j["groups"][0]["shed"] >= 1
    assert "out_bytes" in j["groups"][0]["agents"][0]["conns"][0]


def test_xngin_internal_off(stack):
    """xngin_internal off: internal redirects skip the agent."""
    blocks = ("error_page 404 = @nf;\n"
              "location = /gone { try_files /none =404; }\n"
              "location @nf { xngin_enable on; xngin_group waf;"
              " xngin_internal off; empty_gif; }")
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
    n1 = s.agents[0].fresh_stats().get("notifies", 0)
    st, _, _ = s.request("/gone")
    assert st == 200
    time.sleep(0.7)                       # room for a stray NOTIFY
    # /gone has no xngin; @nf declined internally -> agent untouched
    assert s.agents[0].fresh_stats().get("notifies", 0) == n1


def test_xngin_internal_default(stack):
    """default (on): the internal-redirected location is consulted."""
    blocks = ("error_page 404 = @nf;\n"
              "location = /gone { try_files /none =404; }\n"
              "location @nf { xngin_enable on; xngin_group waf;"
              " xngin_timeout 300ms; empty_gif; }")
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
    n1 = s.agents[0].fresh_stats().get("notifies", 0)
    st, _, _ = s.request("/gone")
    assert st == 200
    st = wait_stats(s.agents[0], lambda st: st["notifies"] > n1)
    assert st.get("notifies", 0) > n1


# ---- group balancing: backup, hash pick, DNS re-resolution ----

def test_backup_failover(stack):
    """backup servers take traffic only once all primaries are out."""
    rules_b = {"default": {"action": "deny", "status": 403,
                           "reason": "backup"}, "rules": []}
    s = stack(agents_rules=[ALLOW, rules_b],
              server_suffix=["", " backup"]).start()
    st, _, _ = s.request("/")
    assert st == 200
    time.sleep(0.7)                       # room for a stray NOTIFY
    assert s.agents[0].fresh_stats().get("notifies", 0) >= 1
    assert s.agents[1].fresh_stats().get("notifies", 0) == 0

    s.agents[0].kill()

    denied = False
    for _ in range(40):
        st, _, _ = s.request("/")
        if st == 403:
            denied = True
            break
        time.sleep(0.25)
    assert denied, "backup agent never picked up traffic"
    st = wait_stats(s.agents[1], lambda st: st["notifies"] >= 1)
    assert st.get("notifies", 0) >= 1


def test_balance_hash(stack):
    """balance hash $arg_k: same key -> same agent conn."""
    ra = {"default": {"action": "deny", "status": 418, "reason": "A"},
          "rules": []}
    rb = {"default": {"action": "deny", "status": 419, "reason": "B"},
          "rules": []}
    s = stack(agents_rules=[ra, rb],
              group_extra="balance hash $arg_k;").start()
    st1, _, _ = s.request("/?k=x")
    for _ in range(5):
        st, _, _ = s.request("/?k=x")
        assert st == st1
    assert st1 in (418, 419)


def test_resolve_rediscovery(dns_stub, stack):
    """server ... resolve: unresolvable at config load, then DNS brings
    up the right address after a refresh."""
    state = {"n": 0}

    def answer():
        state["n"] += 1
        # unroutable for the first answers, then the real address —
        # the conn bound to the stale IP must be recycled
        return "10.255.255.1" if state["n"] <= 2 else "127.0.0.1"

    dns = dns_stub(answer)
    s = stack(agents_rules=[ALLOW], tcp_agents=True,
              server_hosts=["agent.test"],
              server_suffix=[" resolve"],
              group_extra="resolve_interval 5s;",
              main_extra=f"resolver 127.0.0.1:{dns.port} valid=1s;"
              ).start()

    # before the good answer lands the agent is unreachable -> 503
    st, _, _ = s.request("/")
    assert st == 503

    for _ in range(60):
        st, _, _ = s.request("/")
        if st == 200:
            break
        time.sleep(0.5)
    assert st == 200, "agent never came up after DNS change"


def test_resolve_uses_resolver_of_a_later_server(dns_stub, stack):
    """a group referenced from a server{} without `resolver` and from a
    later one with it re-resolves through the configured one: a server
    with no resolver has none, even where the server (Angie) gives
    every location one built from /etc/resolv.conf"""
    dns = dns_stub(lambda: "127.0.0.1")
    port = stacklib.free_port()
    s = stack(agents_rules=[ALLOW], tcp_agents=True,
              server_hosts=["agent.test"], server_suffix=[" resolve"],
              group_extra="resolve_interval 5s;",
              server_blocks=(
                  f"server {{ listen 127.0.0.1:{port}; "
                  f"resolver 127.0.0.1:{dns.port} valid=1s; "
                  "location / { xngin_enable on; xngin_group waf; "
                  "proxy_pass http://backend; } }\n")).start()
    assert "no resolver is configured" not in s.error_log()
    for _ in range(40):
        st, _, _ = s.request("/")
        if st == 200:
            break
        time.sleep(0.25)
    assert st == 200, "agent never came up through the server's resolver"
    assert dns.queries >= 1


@pytest.mark.skipif(not stacklib.IS_ANGIE,
                    reason="resolver conf= is an Angie parameter")
def test_resolve_uses_resolver_conf_file_of_server(stack, tmp_path):
    """`resolver conf=<file>` with no inline name server, in a server{}
    whose location references the group: the group re-resolves through
    the file's name servers, unlike the implicit resolver Angie builds
    from /etc/resolv.conf"""
    rc = tmp_path / "resolv.test"
    rc.write_text("nameserver 127.0.0.2\n")
    port = stacklib.free_port()
    s = stack(agents_rules=[ALLOW], tcp_agents=True,
              server_hosts=["localhost"], server_suffix=[" resolve"],
              group_extra="resolve_interval 5s;",
              server_blocks=(
                  f"server {{ listen 127.0.0.1:{port}; "
                  f"resolver conf={rc}; "
                  "location / { xngin_enable on; xngin_group waf; "
                  "proxy_pass http://backend; } }\n")).start()
    assert "no resolver is configured" not in s.error_log()
    # nothing answers there: the query itself shows the resolver in use
    deadline = time.monotonic() + 10
    while "127.0.0.2:53" not in s.error_log():
        assert time.monotonic() < deadline, s.error_log()
        time.sleep(0.2)


def test_resolve_without_resolver_warns(stack):
    """no `resolver` anywhere: the group keeps its config-time addresses
    and says so, on servers whose locations get an implicit resolver
    from /etc/resolv.conf (Angie) too"""
    s = stack(agents_rules=[ALLOW], tcp_agents=True,
              server_hosts=["localhost"], server_suffix=[" resolve"],
              group_extra="resolve_interval 5s;")
    s.start()
    assert 'group "waf" has resolve servers but no resolver is ' \
        'configured' in s.error_log()


def test_reresolve_of_connecting_conn_still_holds(dns_stub, stack):
    """A conn to an address DNS drops (connected, no AGENT_HELLO yet) is
    closed by the re-resolve: that is not a failed attempt, so its
    attempt at the new address holds requests again during the
    agent's slow HELLO instead of failing them at once."""
    state = {"n": 0}

    def answer():
        state["n"] += 1
        # the first resolution (A + AAAA query) answers 127.0.0.2
        return "127.0.0.2" if state["n"] <= 2 else "127.0.0.1"

    dns = dns_stub(answer)
    s = stack(agents_rules=[dict(ALLOW, hello_delay=1.0)], tcp_agents=True,
              server_hosts=["agent.test"], server_suffix=[" resolve"],
              group_extra="resolve_interval 5s;",
              main_extra=f"resolver 127.0.0.1:{dns.port} valid=1s;",
              timeout="3s", loglevel="notice", agent_ready=False)
    # listens but never accepts: the connect completes, HELLO never comes.
    # SO_REUSEADDR, as the stub sets it: the harness holds the port
    silent = socket.socket()
    try:
        silent.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        silent.bind(("127.0.0.2", s.agents[0].port))
        silent.listen(8)
        s.start()

        # second notice: the move off the silent address
        deadline = time.monotonic() + 20
        while s.error_log().count("re-resolved to") < 2:
            assert time.monotonic() < deadline, "no second re-resolve"
            time.sleep(0.05)
        held0 = s.status()["groups"][0]["held"]

        st = None
        deadline = time.monotonic() + 8
        while st != 200:
            assert time.monotonic() < deadline, f"never 200 (last {st})"
            st, _, _ = s.request("/")
            time.sleep(0.05)
        assert s.status()["groups"][0]["held"] > held0, \
            "the attempt at the new address held nothing"
    finally:
        silent.close()


# ---- sequential groups ----

DENY403 = {"default": {"action": "deny", "status": 403,
                       "reason": "step1-deny"}, "rules": []}
DENY451 = {"default": {"action": "deny", "status": 451,
                       "reason": "step2-deny"}, "rules": []}
CHAIN2 = "xngin_group auth;\n            xngin_group waf2;"


def test_chain_two_groups(stack):
    """allow at step 1 advances to step 2; step 2's verdict wins."""
    s = stack(agents_rules=[ALLOW, DENY451],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group=CHAIN2).start()
    st, _, _ = s.request("/")
    assert st == 451
    for a in s.agents:
        st = wait_stats(a, lambda st: st["notifies"] >= 1)
        assert st.get("notifies", 0) >= 1


def test_chain_first_denies(stack):
    """a deny at step 1 short-circuits: step 2 never sees the request."""
    s = stack(agents_rules=[DENY403, ALLOW],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group=CHAIN2).start()
    st, _, _ = s.request("/")
    assert st == 403
    time.sleep(0.7)                       # room for a stray NOTIFY
    assert s.agents[0].fresh_stats().get("notifies", 0) >= 1
    assert s.agents[1].fresh_stats().get("notifies", 0) == 0


def test_chain_all_allow(stack):
    """all steps allow -> request proceeds."""
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group=CHAIN2).start()
    st, _, _ = s.request("/")
    assert st == 200
    st = wait_stats(s.agents[1], lambda st: st["notifies"] >= 1)
    assert st.get("notifies", 0) >= 1


def test_request_id_stable_across_steps(stack):
    """request-id lows: the NOTIFY request-id is minted once per request
    — sequential chain steps re-emit the same id (SPEC: it identifies
    the request, not the stream).  Also covers the '%uAi' format bug
    that emitted a literal 'i' in the id."""
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group=CHAIN2).start()
    st, _, _ = s.request("/")
    assert st == 200
    rid1 = s.agents[0].fresh_stats()["last_notify"]["request-id"]
    rid2 = s.agents[1].fresh_stats()["last_notify"]["request-id"]
    assert rid1 == rid2
    assert all(c.isdigit() or c == "-" for c in rid1)


def test_chain_step_fail_open(stack):
    """fail=open on a dead step skips to the next step."""
    s = stack(agents_rules=[ALLOW],
              extra_groups={"dead": ["unix:/tmp/xngin-dead-ng.sock"],
                            "waf2": [0]},
              loc_group="xngin_group dead fail=open timeout=100ms;\n"
                        "            xngin_group waf2;").start()
    st, _, _ = s.request("/")
    assert st == 200
    st = wait_stats(s.agents[0], lambda st: st["notifies"] >= 1)
    assert st.get("notifies", 0) >= 1


def test_chain_step_fail_close(stack):
    """fail=close on a dead step 503s before reaching step 2."""
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"dead": ["unix:/tmp/xngin-dead-ng.sock"],
                            "waf2": [1]},
              loc_group="xngin_group dead fail=close timeout=100ms;\n"
                        "            xngin_group waf2;").start()
    st, _, _ = s.request("/")
    assert st == 503
    time.sleep(0.7)                       # room for a stray NOTIFY
    assert s.agents[1].fresh_stats().get("notifies", 0) == 0


def test_chain_step_timeout(stack):
    """per-step timeout: slow step 1 fails open, step 2 still serves —
    and the late step-1 verdict is ignored (stale stream)."""
    slow = {"default": {"action": "deny", "status": 403},
            "rules": [{"match": {"header": {"x-any": "1"}},
                       "behavior": {"delay_ms": 900},
                       "verdict": {"action": "deny", "status": 403}}]}
    s = stack(agents_rules=[slow, ALLOW],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group="xngin_group auth fail=open timeout=50ms;\n"
                        "            xngin_group waf2 timeout=500ms;"
              ).start()
    st, _, _ = s.request("/", headers={"x-any": "1"})
    # step 1 times out at 50ms -> fail open -> step 2 allows (200);
    # the deny verdict landing ~900ms later must not corrupt state
    assert st == 200
    time.sleep(1.0)
    st, _, _ = s.request("/", headers={"x-any": "1"})
    assert st == 200


# ---- Phase 5: CONTROL push ops (ban-ip / ban-ja4 / cache-drop) ----

def test_control_caps(stack):
    """ENGINE_HELLO advertises CAP_PUSH by default (ban kinds default
    to local), so agents may send CONTROL."""
    s = stack(agents_rules=[ALLOW]).start()
    s.request("/")
    eh = wait_stats(s.agents[0],
                    lambda st: st["engine_hello"]).get("engine_hello") or {}
    assert eh.get("capabilities", 0) & 0x10


def test_control_ban_ip(stack):
    """ban-ip pushed by the agent denies the client in POST_READ."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    s = stack(agents_rules=[rules]).start()
    assert s.request("/")[0] == 200
    assert s.request("/ban")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 403


def test_control_ban_ip_zone(stack):
    """bans survive in the shared xngin_ban_zone."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    s = stack(agents_rules=[rules],
              main_extra="xngin_ban_zone bans:1m;").start()
    assert s.request("/ban")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 403


def test_control_ban_ip_ttl(stack):
    """ban entries expire after their ttl."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 2}}}]}
    s = stack(agents_rules=[rules]).start()
    assert s.request("/ban")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 403
    time.sleep(2.6)
    assert s.request("/")[0] == 200


def test_control_ban_ip_ttl_widen(stack):
    """a ttl wider than 2^32 must saturate at the cap, not wrap —
    2^32+1 would have truncated to ~1s in uint32."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 4294967297}}}]}
    s = stack(agents_rules=[rules]).start()
    assert s.request("/ban")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 403
    time.sleep(1.6)                     # > truncated 1s, < clamped day
    assert s.request("/")[0] == 403


def test_control_ban_local_cap(stack):
    """the default local store enforces its cap (1024) BEFORE alloc:
    more pushes evict the soonest-expiring entries and the store stays
    functional."""
    flood = [{"op": "ban-ip",
              "ip": "10.%d.%d.%d" % (i >> 16, (i >> 8) & 0xff, i & 0xff),
              "ttl": 60}
             for i in range(1200)]
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/flood"},
         "verdict": {"action": "allow"},
         "behavior": {"control": flood}},
        {"match": {"uri_contains": "/banme"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    s = stack(agents_rules=[rules]).start()
    assert s.request("/flood")[0] == 200
    assert s.request("/banme")[0] == 200
    time.sleep(0.7)
    assert s.request("/")[0] == 403     # cap eviction kept the store live


def test_control_ban_ja4(stack):
    """ban-ja4 aborts the next ClientHello carrying that JA4."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/banja4"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ja4", "ja4": "$hello",
                                  "ttl": 60}}}]}
    s = stack(agents_rules=[rules], ssl=True,
              srv_extra="xngin_tls_inspect on;").start()
    assert s.request("/")[0] == 200
    hello = stacklib.wait_hello(s.agents[0])
    assert hello and hello["ja4"]
    assert s.request("/banja4")[0] == 200
    time.sleep(0.3)
    with pytest.raises(OSError):
        s.request("/")


def _tls_request(s, sni, path="/", host=None):
    """HTTPS GET with an explicit SNI name (None sends none at all);
    Host defaults to the SNI so request routing matches."""
    ctx = ssl._create_unverified_context()
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    conn = ctx.wrap_socket(sock, server_hostname=sni)
    try:
        conn.sendall(f"GET {path} HTTP/1.1\r\n"
                     f"Host: {host or sni or '127.0.0.1'}\r\n"
                     "Connection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        conn.close()
    return int(data.split(b" ", 2)[1]), data


def _vhost_b(default_inspect):
    """second server{} on the same listen: b.example, group gB; takes
    default_server + tls_inspect when *default_inspect*."""
    def blocks(s):
        return f"""
    server {{
        listen {s.listen_port} ssl{" default_server" if default_inspect else ""};
        server_name b.example;
        ssl_certificate {s.cert};
        ssl_certificate_key {s.key};
        {"xngin_tls_inspect on;" if default_inspect else ""}
        xngin_timeout {s.timeout};
        location / {{
            xngin_enable on;
            xngin_group gB;
            proxy_pass http://backend;
        }}
    }}"""
    return blocks


def test_control_ban_ja4_sni_scoped(stack):
    """a ban-ja4 binds only the server whose locations use the pushing
    group — other vhosts on the same listen keep completing their
    handshakes; no SNI follows the default server."""
    # JA4's d/i flag differs between SNI and no-SNI hellos, so both
    # variants are pushed separately: /banja4-sni over an SNI conn,
    # /banja4-nosni over a no-SNI conn whose Host header still routes
    # to a.example (and therefore to group gA)
    rules_a = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/banja4"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ja4", "ja4": "$hello",
                                  "ttl": 60}}}]}
    extra = {"gA": [0], "gB": [1]}

    # default server a.example uses gA; vhost b.example uses gB
    # (timeout past the default: under a loaded -n run a healthy gB
    # connect/verdict can outwait 300ms and surface a spurious 503)
    sa = stack(agents_rules=[rules_a, ALLOW], ssl=True, sub="sni-a",
               extra_groups=extra, loc_group="xngin_group gA;",
               srv_extra="server_name a.example;\n"
                         "        xngin_tls_inspect on;",
               timeout="1s",
               server_blocks=_vhost_b(False)).start()

    assert _tls_request(sa, "a.example", "/banja4-sni")[0] == 200
    assert _tls_request(sa, None, "/banja4-nosni",
                        host="a.example")[0] == 200
    time.sleep(0.3)

    with pytest.raises(OSError):                 # SNI=a -> gA ban
        _tls_request(sa, "a.example")
    with pytest.raises(OSError):                 # no SNI -> default a
        _tls_request(sa, None)
    assert _tls_request(sa, "b.example")[0] == 200   # gB untouched

    # default server b.example uses gB; vhost a.example uses gA
    sb = stack(agents_rules=[rules_a, ALLOW], ssl=True, sub="sni-b",
               extra_groups=extra, loc_group="xngin_group gA;",
               srv_extra="server_name a.example;",
               timeout="1s",
               server_blocks=_vhost_b(True)).start()

    assert _tls_request(sb, "a.example", "/banja4-sni")[0] == 200
    assert _tls_request(sb, None, "/banja4-nosni",
                        host="a.example")[0] == 200
    time.sleep(0.3)

    with pytest.raises(OSError):                 # SNI=a -> gA ban
        _tls_request(sb, "a.example")
    assert _tls_request(sb, "b.example")[0] == 200   # gB untouched
    # default b is out of the ban's group scope — even though a ban
    # for this client's no-SNI JA4 exists (bound to gA)
    assert _tls_request(sb, None)[0] == 200


def test_control_cache_drop(stack):
    """cache-drop evicts a cached verdict so the next request re-decides."""
    rules = {"default": {"action": "allow", "cache_ttl": 60}, "rules": [
        {"match": {"uri_contains": "/drop"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "cache-drop",
                                  "key": "/cache-me"}}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_cache_key $uri;",
              main_extra="xngin_cache_zone vcache:1m;").start()
    s.request("/cache-me")
    s.request("/cache-me")            # replayed from cache
    n0 = s.agents[0].fresh_stats().get("notifies", 0)
    s.request("/drop")                # pushes cache-drop "/cache-me"
    time.sleep(0.3)
    s.request("/cache-me")            # back to the agent
    s.request("/cache-me")            # cached again
    # sync verdicts: every NOTIFY was in before its response came back
    n1 = s.agents[0].fresh_stats().get("notifies", 0)
    assert n1 - n0 == 2               # drop + re-decide, then hit


def test_control_unknown_op(stack):
    """an unknown CONTROL op is logged and ignored, not fatal."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/x"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "bogus-op", "ttl": 1}}}]}
    s = stack(agents_rules=[rules]).start()
    assert s.request("/x")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 200


# ---- Phase 4: agent-side decode, local responses, streamed replacement ----

def test_resp_gzip_inspect(stack):
    """gzip wire body: BODY frames carry wire bytes; the agent decodes
    and inspects the plaintext."""
    import gzip as _gz
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": [], "res_rules": [
                 {"match": {"body_contains": '"path": "/gzip"'},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, hdrs, body = s.request("/gzip")
    assert st == 200                       # agent matched on plaintext
    hdrs = {k.lower(): v for k, v in hdrs.items()}
    assert hdrs.get("content-encoding") == "gzip"
    assert json.loads(_gz.decompress(body))["path"] == "/gzip"
    stt = s.agents[0].fresh_stats()
    ln = stt.get("last_body") or ""
    assert '"path": "/gzip"' in ln         # agent decoded the wire body
    wire = stt.get("last_body_wire") or ""
    assert bytes.fromhex(wire) == body     # byte-identical to client's


def test_resp_brotli_inspect(stack):
    """brotli wire body: the agent decodes and inspects the plaintext."""
    import brotli as _br
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": [], "res_rules": [
                 {"match": {"body_contains": '"path": "/br"'},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, hdrs, body = s.request("/br")
    assert st == 200
    hdrs = {k.lower(): v for k, v in hdrs.items()}
    assert hdrs.get("content-encoding") == "br"
    assert json.loads(_br.decompress(body))["path"] == "/br"


def test_resp_gzip_multimember_allow(stack):
    """multi-member gzip: the agent decodes EVERY member's plaintext."""
    import gzip as _gz
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {"body_contains": "benign member one"},
                  "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, hdrs, body = s.request("/gzip2")
    assert st == 200
    hdrs = {k.lower(): v for k, v in hdrs.items()}
    assert hdrs.get("content-encoding") == "gzip"
    # the client decodes the whole member series
    assert _gz.decompress(body) == b"benign member one HIDDEN-SECOND-MEMBER"
    ln = s.agents[0].fresh_stats().get("last_body") or ""
    assert "benign member one" in ln and "HIDDEN-SECOND-MEMBER" in ln


def test_resp_gzip_multimember_deny(stack):
    """a rule matching only the SECOND decoded gzip member denies."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [], "res_rules": [
                 {"match": {"body_contains": "HIDDEN-SECOND-MEMBER"},
                  "verdict": {"action": "deny", "status": 403,
                              "body": "blocked",
                              "content_type": "text/plain"}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, body = s.request("/gzip2")
    assert st == 403
    assert body == b"blocked"


def test_resp_gzip_trailing_junk(stack):
    """garbage after the last gzip member: the agent can't decode the
    wire body — the res_undecodable verdict denies (default 403)."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, _ = s.request("/gzip-tail")
    assert st == 403
    assert s.agents[0].fresh_stats().get("body_undecodable") == 1


def test_resp_br_trailing(stack):
    """bytes after the brotli stream end: undecodable to the agent —
    the res_undecodable verdict denies."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, _ = s.request("/br-tail")
    assert st == 403


def test_resp_ce_stacked_undecodable_deny(stack):
    """'gzip, gzip' and a second Content-Encoding header are
    undecodable: the agent's res_undecodable policy denies."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    assert s.request("/ce-list")[0] == 403
    assert s.request("/ce-dup")[0] == 403


def test_resp_ce_stacked_undecodable_allow(stack):
    """res_undecodable allow releases the raw wire body untouched."""
    import gzip as _gz
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "res_undecodable": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, body = s.request("/ce-list")
    assert st == 200
    assert _gz.decompress(body) == b"stacked encodings"


def test_resp_local_inspect(stack):
    """nginx-generated (local) responses reach the agent too."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 451,
                             "body": "local blocked",
                             "content_type": "text/plain"},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra=RESPOND, loc_blocks='''
        location /gif {
            empty_gif;
            xngin_enable on;
            xngin_group waf;
            xngin_response on;
            xngin_res_body_max 64k;
        }
''').start()
    st, _, body = s.request("/gif")        # local empty_gif response
    assert st == 451                       # denied by res_default
    assert body == b"local blocked"


def test_resp_own_deny_not_inspected(stack):
    """the module's own deny page must not trigger response inspection."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": [
                 {"match": {"uri_contains": "/no"},
                  "verdict": {"action": "deny", "status": 403}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    s.request("/")                         # upstream resp → inspected
    n0 = s.agents[0].fresh_stats().get("res_notifies", 0)
    assert n0 >= 1
    st, _, _ = s.request("/no")
    assert st == 403
    time.sleep(0.6)                       # room for a stray NOTIFY
    n1 = s.agents[0].fresh_stats().get("res_notifies", 0)
    assert n1 == n0                        # deny page not re-inspected


# a later `body-stream` entry of another type than TRUE/FALSE/UINT
# (appended after the valid UINT one) is skipped: the opt-in stands
STREAM_DUP = {
    "single": "",
    "dup-str": xnap.enc_kv("body-stream", "0").hex(),
    "dup-int32": xnap.enc_kv("body-stream", xnap.Raw(
        xnap.VT_INT32, xnap.enc_svarint(0))).hex(),
    "dup-strlist-empty": xnap.enc_kv("body-stream",
                                     xnap.StrList([])).hex(),
}


@pytest.mark.parametrize("dup", list(STREAM_DUP))
def test_streamed_res_replace(stack, dup):
    """body-stream verdict + BODY frames replace the response body."""
    verdict = {"action": "allow", "body_stream": True}
    if STREAM_DUP[dup]:
        verdict["raw_kv_hex"] = STREAM_DUP[dup]
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow", "body_stream": True},
             "rules": [], "res_rules": [
                 {"match": {"body_contains": '"path": "/"'},
                  "verdict": verdict,
                  "behavior": {"stream_body": "STREAMED-REPLACEMENT"}}]}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, body = s.request("/")
    assert st == 200
    assert body == b"STREAMED-REPLACEMENT"


def test_streamed_req_replace(stack):
    """body-stream verdict + BODY frames replace the request body."""
    rules = {"default": {"action": "allow", "body_stream": True},
             "rules": [
                 {"match": {"uri_contains": "/p"},
                  "verdict": {"action": "allow", "body_stream": True},
                  "behavior": {"stream_body": "REPLACED-REQ-BODY"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    st, _, body = s.request("/p", method="POST", data=b"original",
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == "REPLACED-REQ-BODY"


def test_streamed_req_replace_over_cap_aborts(stack):
    """a streamed request-body replacement over xngin_body_max: the
    engine drops the stream, the agent gets an ABORT for it, and the
    fail policy answers (fail close: 503)"""
    rules = {"default": {"action": "allow", "body_stream": True},
             "rules": [
                 {"match": {"uri_contains": "/p"},
                  "verdict": {"action": "allow", "body_stream": True},
                  "behavior": {"stream_body": "R" * 40}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on; xngin_body_max 16; "
                        "xngin_body_replace on;").start()
    st, _, _ = s.request("/p", method="POST", data=b"original",
                         headers={"content-type": "text/plain"})
    assert st == 503
    # the ABORT is posted: the client can have its 503 first
    st = wait_stats(s.agents[0], lambda d: d["aborts"] >= 1)
    assert st.get("aborts", 0) == 1, st
    def logged(log):
        return any(ln.startswith("503 ") and "err=repl" in ln
                   for ln in log.splitlines())
    log = s.wait_log(logged)
    assert logged(log), log


# ---- review-fix regressions ----

def test_control_ban_ip_scoped(stack):
    """a ban pushed by group A does not deny locations using group B."""
    rules_a = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    # a verdict later than the timeout is a fail-close 503, which a
    # loaded runner can cause (/other would have the module's 50 ms);
    # nothing here depends on the timeout
    s = stack(agents_rules=[rules_a, ALLOW], timeout="5s",
              extra_groups={"gA": [0], "gB": [1]},
              loc_group="xngin_group gA;",
              loc_blocks='''
        location /other {
            xngin_enable on;
            xngin_group gB;
            xngin_timeout 5s;
            proxy_pass http://backend;
        }''').start()
    assert s.request("/other")[0] == 200
    assert s.request("/ban")[0] == 200    # gA pushes the ban
    time.sleep(0.3)
    assert s.request("/")[0] == 403       # / uses gA -> banned
    assert s.request("/other")[0] == 200  # /other uses gB -> not banned


def test_control_cache_drop_scoped(stack):
    """cache-drop only evicts entries the pushing group itself stored."""
    rules_a = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/drop"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "cache-drop",
                                  "key": "/cb"}}}]}
    rules_b = {"default": {"action": "allow", "cache_ttl": 60},
               "rules": []}
    s = stack(agents_rules=[rules_a, rules_b],
              extra_groups={"gA": [0], "gB": [1]},
              loc_group="xngin_group gA;",
              main_extra="xngin_cache_zone vcache:1m;",
              loc_blocks='''
        location /cb {
            xngin_enable on;
            xngin_group gB;
            xngin_cache_key $uri;
            proxy_pass http://backend;
        }''').start()
    s.request("/cb")                     # stored under group gB
    s.request("/cb")                     # replayed from cache
    n0 = s.agents[1].fresh_stats().get("notifies", 0)
    assert n0 >= 1
    s.request("/drop")                   # gA pushes cache-drop "/cb"
    time.sleep(0.3)
    # entry survives: no re-decide (a re-decide past the timeout is a
    # 503 the count alone would miss)
    assert s.request("/cb")[0] == 200
    assert s.agents[1].fresh_stats().get("notifies", 0) == n0


def test_cache_group_scoped(stack):
    """the verdict-cache node identity is (group, key): two groups with
    equal-length names and the same xngin_cache_key neither see nor
    overwrite each other's entries, and cache-drop removes only the
    pushing group's node."""
    rules_a = {"default": {"action": "deny", "status": 403,
                           "reason": "ga-deny", "cache_ttl": 60},
               "rules": [
                   {"match": {"uri_contains": "/drop"},
                    "verdict": {"action": "allow"},
                    "behavior": {"control": {"op": "cache-drop",
                                             "key": "x"}}}]}
    rules_b = {"default": {"action": "allow", "cache_ttl": 60},
               "rules": []}
    s = stack(agents_rules=[rules_a, rules_b],
              extra_groups={"gA": [0], "gB": [1]},
              loc_group="xngin_group gA;",
              loc_extra="xngin_cache_key $arg_k;",
              main_extra="xngin_cache_zone vcache:1m;",
              loc_blocks='''
        location /b {
            xngin_enable on;
            xngin_group gB;
            xngin_cache_key $arg_k;
            proxy_pass http://backend;
        }
        location /drop {
            xngin_enable on;
            xngin_group gA;
            proxy_pass http://backend;
        }''').start()

    assert s.request("/?k=x")[0] == 403       # gA stores a deny
    assert s.request("/b?k=x")[0] == 200      # gB: gA's deny is invisible
    assert s.request("/?k=x")[0] == 403       # gB's allow did not replace it
    n_a = s.agents[0].fresh_stats().get("notifies", 0)
    n_b = s.agents[1].fresh_stats().get("notifies", 0)
    assert (n_a, n_b) == (1, 1)               # the third request was a hit
    assert s.status()["cache"]["entries"] == 2

    assert s.request("/?k=x")[0] == 403       # replayed from gA's entry
    assert s.request("/b?k=x")[0] == 200      # replayed from gB's entry
    time.sleep(0.7)
    assert s.agents[0].fresh_stats().get("notifies", 0) == n_a
    assert s.agents[1].fresh_stats().get("notifies", 0) == n_b

    assert s.request("/drop")[0] == 200       # gA pushes cache-drop "x"
    deadline = time.monotonic() + 5
    while s.status()["cache"]["entries"] != 1 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert s.status()["cache"]["entries"] == 1
    n_a2 = s.agents[0].fresh_stats().get("notifies", 0)  # /drop counted too

    assert s.request("/b?k=x")[0] == 200      # gB's entry survives
    time.sleep(0.7)
    assert s.agents[1].fresh_stats().get("notifies", 0) == n_b

    assert s.request("/?k=x")[0] == 403       # gA's node gone: re-decide
    # sync verdict: its NOTIFY was in before the 403 came back
    assert s.agents[0].fresh_stats().get("notifies", 0) == n_a2 + 1


def test_control_before_hello_ignored(stack):
    """CONTROL frames sent before AGENT_HELLO are ignored."""
    rules = {"default": {"action": "allow"}, "rules": [],
             "control_before_hello": [
                 {"op": "ban-ip", "ip": "127.0.0.1", "ttl": 60}]}
    s = stack(agents_rules=[rules]).start()
    assert s.request("/")[0] == 200      # ban never installed


def test_chain_cache_ttl_does_not_skip_step(stack):
    """a later step's cache-ttl must not replay over the chain:
    multi-step locations bypass the location verdict cache."""
    rules2 = {"default": {"action": "allow", "cache_ttl": 60},
              "rules": []}
    s = stack(agents_rules=[ALLOW, rules2],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group=CHAIN2,
              loc_extra="xngin_cache_key $uri;",
              main_extra="xngin_cache_zone vcache:1m;").start()
    assert s.request("/c")[0] == 200
    n0 = s.agents[0].fresh_stats().get("notifies", 0)
    assert s.request("/c")[0] == 200
    # step 1 was consulted again — no location-wide allow replay; sync
    # verdicts: its NOTIFY was in before the response came back
    assert s.agents[0].fresh_stats().get("notifies", 0) == n0 + 1


def test_cache_deny_keepalive(stack):
    """cached deny on a keep-alive POST drains the body so the next
    request on the connection still parses."""
    rules = {"default": {"action": "deny", "status": 403, "body": "no",
                        "content_type": "text/plain", "cache_ttl": 60},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_cache_key $binary_remote_addr;",
              main_extra="xngin_cache_zone vcache:1m;").start()
    assert s.request("/")[0] == 403      # caches the deny
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=5)
    for body in (b"x=1", b"x=2", b"x=3"):
        conn.request("POST", "/", body=body,
                     headers={"content-type":
                              "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        data = r.read()
        assert r.status == 403
        assert data == b"no"
    conn.close()


def test_streamed_req_replace_true(stack):
    """body-stream encoded as VT_TRUE (not UINT) opens the stream."""
    rules = {"default": {"action": "allow"},
             "rules": [
                 {"match": {"uri_contains": "/p"},
                  "verdict": {"action": "allow", "body_stream": "true"},
                  "behavior": {"stream_body": "TRUE-REPL"}}]}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_body_inspect on;").start()
    st, _, body = s.request("/p", method="POST", data=b"orig",
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == "TRUE-REPL"


def test_resp_gzip_wire_cap_counts_wire_bytes(stack):
    """v2: res_body_max bounds WIRE bytes. /gzip-big decodes to 200KB
    but ships ~200B on the wire — under the 64k cap, so the response is
    inspected and the agent's res_default deny applies."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, _ = s.request("/gzip-big")
    assert st == 500                     # inspected: agent's deny
    stt = s.agents[0].fresh_stats()
    wire = stt.get("last_body_wire") or ""
    assert 0 < len(wire) // 2 < 4096     # the small wire body reached it
    assert (stt.get("last_body") or "") == "P" * (200 * 1024)


def test_resp_wire_over_cap_bypasses(stack):
    """a wire body over res_body_max bypasses inspection untouched."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    st, _, body = s.request("/big")
    assert st == 200                     # bypass, not inspected
    assert body == b"B" * (512 * 1024)
    time.sleep(0.6)                       # room for a stray NOTIFY
    assert s.agents[0].fresh_stats().get("res_notifies", 0) == 0


def _keepalive_gets(conn, path, n):
    out = []
    for _ in range(n):
        conn.request("GET", path,
                     headers={"Accept-Encoding": "gzip"})
        r = conn.getresponse()
        out.append((r.status, r.read()))
    return out


def test_resp_over_cap_release_no_inline_finalize(stack):
    """C-1 regression: releasing an over-cap held response from inside
    the body filter must not call ngx_http_finalize_request — upstream
    is still on the stack and would reuse the freed request."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=5)
    for st, body in _keepalive_gets(conn, "/big", 5):
        assert st == 200
        assert body == b"B" * (512 * 1024)
    # the connection and worker are still healthy afterwards — a normal
    # inspected request gets the agent's verdict (deny 500)
    conn.request("GET", "/")
    r = conn.getresponse()
    assert r.status == 500
    r.read()
    conn.close()
    assert "http finalize non-active request" not in s.error_log()


def test_resp_gzip_corrupt_agent_deny(stack):
    """corrupt gzip: the agent's res_undecodable verdict denies (403);
    the connection and worker stay healthy on keep-alive."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=5)
    for st, _ in _keepalive_gets(conn, "/gzip-corrupt", 5):
        assert st == 403
    conn.request("GET", "/big")
    r = conn.getresponse()
    assert r.status == 200       # wire over-cap bypass still works
    r.read()
    conn.close()
    assert "http finalize non-active request" not in s.error_log()


def test_resp_gzip_corrupt_undecodable_allow(stack):
    """res_undecodable allow: the corrupt compressed bytes pass through
    untouched — the client sees the upstream's broken gzip verbatim."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "res_undecodable": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=RESPOND).start()
    conn = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                      timeout=5)
    st, body = _keepalive_gets(conn, "/gzip-corrupt", 1)[0]
    assert st == 200
    assert body == b"GARBAGE-NOT-GZIP" * 32
    conn.close()
    assert "http finalize non-active request" not in s.error_log()


def test_response_oversize_fail_declared(stack):
    """xngin_res_oversize fail: a declared over-cap Content-Length runs
    the fail policy instead of bypassing inspection."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_response on; xngin_res_body_max 1k;"
                        " xngin_res_oversize fail;").start()
    st, _, _ = s.request("/big")         # 512KB declared body
    assert st == 503
    assert "err=oversize" in s.wait_log("err=oversize")


def test_response_oversize_fail_undeclared(stack):
    """a body with no declared length that grows past the cap
    mid-download fails closed too."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_response on; xngin_res_body_max 1k;"
                        " xngin_res_oversize fail;").start()
    st, _, _ = s.request("/nolength")    # 8KB close-delimited body
    assert st == 503


def test_response_oversize_fail_gzip(stack):
    """the wire cap bounds wire bytes: the 200KB-inflating /gzip-big is
    ~200B on the wire — under cap, so it reaches the agent. The bomb
    bound is the agent's decoded cap (rules.decode_max): over it the
    res_undecodable policy answers (default deny 403)."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "decode_max": 1024,
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_response on; xngin_res_body_max 64k;"
                        " xngin_res_oversize fail;").start()
    st, _, _ = s.request("/gzip-big")
    assert st == 403                     # agent's undecodable deny
    assert s.agents[0].fresh_stats().get("last_undecodable") \
        == "over-decoded-cap"


def test_response_oversize_fail_open(stack):
    """xngin_fail open + res_oversize fail: the fail policy releases
    the response — 'fail' composes with, not overrides, xngin_fail."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 500},
             "rules": []}
    s = stack(agents_rules=[rules], fail="open",
              loc_extra="xngin_response on; xngin_res_body_max 1k;"
                        " xngin_res_oversize fail;").start()
    st, _, body = s.request("/big")
    assert st == 200
    assert body == b"B" * (512 * 1024)


def test_v1_agent_hello_rejected(stack):
    """XNAP v2 handshake: an agent answering AGENT_HELLO with version 1
    is rejected — the conn drops and requests run the fail policy
    (fail close → 503 on both the request and response side)."""
    rules = {"default": {"action": "allow"},
             "res_default": {"action": "allow"},
             "hello_version": 1,
             "rules": []}
    s = stack(agents_rules=[rules], fail="close", agent_ready=False,
              loc_extra="xngin_response on;").start()
    assert s.request("/x")[0] == 503       # request-side inspection
    assert s.request("/gzip")[0] == 503    # response-side inspection


# ---- HTTP/2 connection fingerprint (Akamai format) ----

H2_SETTINGS = [(h2.S_TABLE, 8192), (h2.S_STREAMS, 100),
               (h2.S_WINDOW, 6291456), (h2.S_FRAME, 16384),
               (h2.S_PUSH, 0)]
H2_WINDOW = 15663105
H2_PRIOS = [(5, True, 0, 200), (3, False, 0, 150)]
H2_ORDER = "p,s,a,m"                     # exercise order tracking


def _h2_request(s, use_ssl, settings=H2_SETTINGS, window=H2_WINDOW,
                prios=H2_PRIOS, order=H2_ORDER, timeout=5):
    scheme = "https" if use_ssl else "http"
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=use_ssl,
                      timeout=timeout)
    try:
        h2.h2_handshake(sock, settings, window, prios,
                        order=order, scheme=scheme,
                        authority="127.0.0.1", timeout=timeout)
    finally:
        sock.close()


def _last_notify(agent, timeout=2.0):
    """poll agent stats until a notify has landed."""
    return stacklib.poll(lambda: agent.stats().get("last_notify"),
                         bool, timeout) or {}


@requires_h2
def test_h2fp_tls(stack):
    """Akamai h2 fingerprint over TLS matches the frames we sent."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    _h2_request(s, use_ssl=True)
    n = _last_notify(s.agents[0])
    want = h2.akamai_fp(H2_SETTINGS, H2_WINDOW, H2_PRIOS, H2_ORDER)
    assert n.get("h2-fp") == want


@requires_h2
def test_h2fp_cleartext(stack):
    """h2c prior-knowledge conns get fingerprinted via the listen tee."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    _h2_request(s, use_ssl=False)
    n = _last_notify(s.agents[0])
    want = h2.akamai_fp(H2_SETTINGS, H2_WINDOW, H2_PRIOS, H2_ORDER)
    assert n.get("h2-fp") == want


@requires_h2
def test_h2fp_priority_cap(stack):
    """PRIORITY text is bound-checked per entry: 22 short + 1 longer
    entry fill pri[] to exactly 232 bytes; a following max-size entry
    (sid=2147483645 dep=2147483647 -> 27 chars + comma) must be dropped,
    not written 4 bytes past pri[256] into pri_len.  (sid != dep on
    purpose: self-dependency is an h2 protocol error — nginx <=1.30.x
    kills the conn before HEADERS; >=1.31 ignores PRIORITY entirely)"""
    prios = [(5, True, 0, 200)] * 22 + [(5555, True, 0, 200)]
    big = (2147483645, True, 2147483647, 256)
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=False)
    try:
        h2.h2_handshake(sock, H2_SETTINGS, H2_WINDOW, prios + [big],
                        order=H2_ORDER, scheme="http",
                        authority="127.0.0.1")
    finally:
        sock.close()
    n = _last_notify(s.agents[0])
    want = h2.akamai_fp(H2_SETTINGS, H2_WINDOW, prios, H2_ORDER)
    assert len(want.split("|")[2]) == 232
    assert n.get("h2-fp") == want
    st, _, _ = s.request("/")          # worker survived
    assert st == 200


@requires_h2
@pytest.mark.parametrize("split", ["half", "empty_fragments"])
def test_h2fp_header_block_across_continuation(stack, split):
    """A header block split over HEADERS + CONTINUATION frames is
    gathered by the h2 tee (hblk_add) and still fingerprinted. "half":
    HEADERS without END_HEADERS carrying half the block, then a
    CONTINUATION with the rest. "empty_fragments": an empty HEADERS and
    an empty CONTINUATION before the one with the block. Under UBSan
    (nonnull-attribute) the first fragment must not memcpy from or into
    a NULL buffer with length 0."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    block = h2.headers_block(H2_ORDER, scheme="http",
                             authority="127.0.0.1")
    if split == "half":
        cut = len(block) // 2
        frames = [h2.frame(h2.HEADERS, 0x1, 3, block[:cut]),
                  h2.frame(h2.CONTINUATION, 0x4, 3, block[cut:])]
    else:
        frames = [h2.frame(h2.HEADERS, 0x1, 3, b""),
                  h2.frame(h2.CONTINUATION, 0x0, 3, b""),
                  h2.frame(h2.CONTINUATION, 0x4, 3, block)]
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=False)
    try:
        sock.sendall(h2.PREFACE + h2.settings_frame(H2_SETTINGS)
                     + h2.window_update(0, H2_WINDOW) + b"".join(frames))
        sock.settimeout(5)
        out = b""
        while b"\x00\x00\x00\x03" not in out:     # response on stream 3
            chunk = sock.recv(65535)
            if not chunk:
                break
            out += chunk
    finally:
        sock.close()
    if split == "half":
        n = _last_notify(s.agents[0])
        assert n.get("h2-fp") == h2.akamai_fp(H2_SETTINGS, H2_WINDOW, [],
                                              H2_ORDER)
    else:
        # nginx refuses the empty-fragment stream itself; the worker
        # survives and the next h2 connection is fingerprinted
        _h2_request(s, use_ssl=False)
        n = _last_notify(s.agents[0])
        assert n.get("h2-fp") == h2.akamai_fp(H2_SETTINGS, H2_WINDOW,
                                              H2_PRIOS, H2_ORDER)
    log = s.error_log()
    assert "exited on signal" not in log
    assert "runtime error" not in log          # UBSan (sanitizer builds)


@requires_h2
def test_h2fp_skip_marks_notify(stack):
    """an h2 conn that overflows the 8KB fp window pre-HEADERS gets
    fp-skipped=h2-fp on the notify instead of a fingerprint."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=False)
    try:
        # an unknown frame type (RFC 9113 5.5: ignored) past the window;
        # a PRIORITY flood would do too, but Angie still caps PRIORITY
        # frames per conn and closes it before HEADERS
        pad = h2.frame(0xFA, 0, 0, b"\0" * 9000)
        h2.h2_handshake(sock, H2_SETTINGS, H2_WINDOW, [],
                        order=H2_ORDER, scheme="http",
                        authority="127.0.0.1", raw=pad)
    finally:
        sock.close()
    n = _last_notify(s.agents[0])
    assert "h2-fp" not in n
    assert "h2-fp" in (n.get("fp-skipped") or "").split(",")


@requires_h2
def test_h2fp_http1_none(stack):
    """an http/1.1 request on an h2-enabled server carries no h2-fp."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    st, _, _ = s.request("/")            # http.client -> h1
    assert st == 200
    n = _last_notify(s.agents[0])
    assert n and "h2-fp" not in n


@requires_h2
def test_h2fp_without_tls_inspect(stack):
    """xngin_h2_inspect alone emits h2-fp but no ja4/ch-raw."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_h2_inspect on; http2 on;").start()
    _h2_request(s, use_ssl=True)
    n = _last_notify(s.agents[0])
    assert n.get("h2-fp")
    assert "ja4" not in n and "ch-raw" not in n


@requires_h2
def test_tls_inspect_without_h2(stack):
    """xngin_tls_inspect alone emits ja4 but no h2-fp on an h2 conn."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on; http2 on;").start()
    _h2_request(s, use_ssl=True)
    n = _last_notify(s.agents[0])
    assert n.get("ja4")
    assert "h2-fp" not in n


def _nginx_worker_pid(s):
    with open(os.path.join(s.root, "nginx.pid")) as f:
        master = f.read().strip()
    if not os.path.isfile(f"/proc/{master}/stat"):
        pytest.skip("needs /proc/<pid>/stat to find the nginx worker")
    pids = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/stat") as f:
                stat = f.read()
        except OSError:
            continue
        if stat.rsplit(")", 1)[1].split()[1] == master:
            pids.append(int(pid))
    assert len(pids) == 1, f"workers of {master}: {pids}"
    return pids[0]


def _pin_worker_idle(s):
    """Pin the nginx worker to one CPU at SCHED_IDLE; return that CPU.
    A client pinned to the same CPU then preempts the worker on every
    wakeup and runs before the worker's next read."""
    if not hasattr(os, "sched_setaffinity") or \
            not hasattr(os, "SCHED_IDLE"):
        pytest.skip("needs sched_setaffinity and SCHED_IDLE")
    worker = _nginx_worker_pid(s)
    cpu = max(os.sched_getaffinity(0))
    try:
        os.sched_setaffinity(worker, {cpu})
        os.sched_setscheduler(worker, os.SCHED_IDLE, os.sched_param(0))
        ok = (os.sched_getaffinity(worker) == {cpu} and
              os.sched_getscheduler(worker) == os.SCHED_IDLE)
    except OSError as e:
        pytest.skip(f"cannot pin the nginx worker: {e}")
    if not ok:
        pytest.skip("nginx worker affinity/policy did not stick")
    return cpu


# serial: pinned to the highest allowed CPU, where other xdist
# workers' load would starve the SCHED_IDLE worker
@pytest.mark.serial
@requires_h2
def test_h2fp_tls_handshake_done_in_first_call(stack):
    """Every inspected TLS h2 connection (no 0-RTT) gets an h2
    fingerprint, also when the client's Finished is already in the
    socket when the server's first SSL_do_handshake() call reads again.
    The handshake then completes in that first call, nginx never sets
    c->ssl->handler, and the h2 capture, which is installed through
    that handler, is skipped. On loopback this happens when the client
    is woken on the worker's CPU after the server flight is written and
    runs before the worker's next read. Forced here: the worker is
    SCHED_IDLE, so the client's wakeup preempts it, and the client is
    pinned to the worker's CPU."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              main_extra="log_format h2fp '$connection $xngin_h2fp';",
              loc_extra="access_log logs/h2fp.log h2fp;",
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on; "
                        "http2 on;").start()
    cpu = _pin_worker_idle(s)

    # a SCHED_IDLE worker on a loaded CPU can take seconds per conn:
    # generous timeouts keep the outcome a pass/fail, not a timeout
    n = 20
    mask = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {cpu})
    try:
        for _ in range(n):
            _h2_request(s, use_ssl=True, timeout=30)
    finally:
        os.sched_setaffinity(0, mask)

    path = os.path.join(s.root, "logs", "h2fp.log")
    deadline = time.time() + 30
    lines = []
    while time.time() < deadline:
        with open(path) as f:
            lines = f.read().splitlines()
        if len(lines) >= n:
            break
        time.sleep(0.05)
    assert len(lines) == n
    want = h2.akamai_fp(H2_SETTINGS, H2_WINDOW, H2_PRIOS, H2_ORDER)
    miss = [ln for ln in lines if ln.split(" ", 1)[1] != want]
    assert not miss, f"{len(miss)}/{n} conns without h2 fp: {miss[:5]}"


# serial: pinned to the highest allowed CPU, where other xdist
# workers' load would starve the SCHED_IDLE worker
@pytest.mark.serial
@requires_h2
def test_h2fp_tls_fin_after_client_hello(stack):
    """A client that sends a ClientHello offering h2 and then shuts down
    its write side is closed at once, not after client_header_timeout:
    holding back the first handshake read for the h2 fingerprint must
    not hide a FIN that was already in the socket before that read.
    Pinned like the test above, so the FIN is queued before the worker
    reads the ClientHello."""
    s = stack(agents_rules=[ALLOW], ssl=True, loglevel="info",
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on; "
                        "http2 on; client_header_timeout 10s;").start()
    cpu = _pin_worker_idle(s)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])

    n = 5
    took = []
    mask = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {cpu})
    try:
        for _ in range(n):
            out = ssl.MemoryBIO()
            tls = ctx.wrap_bio(ssl.MemoryBIO(), out,
                               server_hostname="localhost")
            with pytest.raises(ssl.SSLWantReadError):
                tls.do_handshake()
            hello = out.read()
            sock = socket.create_connection(("127.0.0.1", s.listen_port),
                                            timeout=30)
            try:
                sock.sendall(hello)
                sock.shutdown(socket.SHUT_WR)
                t0 = time.time()
                try:
                    while sock.recv(65536):
                        pass
                except ConnectionResetError:
                    pass
                took.append(round(time.time() - t0, 2))
            finally:
                sock.close()
            # one held conn is enough: stop before paying for the rest
            if took[-1] >= 5:
                break
    finally:
        os.sched_setaffinity(0, mask)

    assert all(t < 5 for t in took), f"close after FIN took {took} s"
    with open(os.path.join(s.root, "logs", "error.log")) as f:
        assert "timed out" not in f.read()


# ---- JA4H (per-request HTTP fingerprint) ----

import ja4h

JA4_HVER = {"1.0": 1000, "1.1": 1001, "2.0": 2000, "3.0": 3000}


def _ja4h_want(n):
    """oracle ja4h over exactly the headers the notify carried — the
    'headers' KVL is headers_in order, which is what ja4h digests."""
    hv = n["http-version"]
    if hv == "0.0":
        # nginx leaves http_major/minor unset on h2/h3 requests
        hv = "3.0" if n.get("h3-fp") else "2.0"
    j, jr = ja4h.compute_ja4h(
        n["method"], JA4_HVER[hv],
        [tuple(h) for h in n.get("headers") or []])
    return j, jr


def test_ja4h_http1(stack):
    """ja4h over an h1 request with cookie/referer/lang matches oracle;
    ja4h-raw carries the unhashed input sections."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_ja4h_inspect on;").start()
    st, _, _ = s.request("/p", headers={
        "Cookie": "a-b=1; a=2",
        "Referer": "https://ref/",
        "Accept-Language": "en-US,en;q=0.9",
        "X-Trace": "t1",
    })
    assert st == 200
    n = _last_notify(s.agents[0])
    want, want_raw = _ja4h_want(n)
    assert n.get("ja4h") == want
    assert n.get("ja4h-raw") == want_raw
    assert want[4] == "c" and want[5] == "r"   # cookie + referer seen


def test_ja4h_cookieless(stack):
    """no cookie/referer -> 'nn' flags and zero-hashed tail sections."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_ja4h_inspect on;").start()
    st, _, _ = s.request("/", headers={"X-T": "1"})
    assert st == 200
    n = _last_notify(s.agents[0])
    want, _ = _ja4h_want(n)
    assert n.get("ja4h") == want
    assert want[4:6] == "nn"
    assert want.endswith("_000000000000_000000000000")


@requires_h2
def test_ja4h_h2(stack):
    """ja4h over h2: pseudo headers are not in headers_in, regular
    headers fingerprint in wire order; version digits are '20'."""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_h2_inspect on; http2 on; "
                        "xngin_ja4h_inspect on;").start()
    extra = [("cookie", "sid=9; theme=dark"),
             ("accept-language", "fr-CA"),
             ("x-trace", "t1")]
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=True)
    try:
        h2.h2_handshake(sock, H2_SETTINGS, H2_WINDOW, H2_PRIOS,
                        order=H2_ORDER, scheme="https",
                        authority="127.0.0.1", extra=extra)
    finally:
        sock.close()
    n = _last_notify(s.agents[0])
    want, want_raw = _ja4h_want(n)
    assert n.get("ja4h") == want
    assert n.get("ja4h-raw") == want_raw
    assert want[2:4] == "20"           # http/2 version digits
    assert want[4] == "c" and want[5] == "n"   # cookie yes, referer no


def test_ja4h_raw_cookie_excluded(stack):
    """M-9: a location that can't send cookie to the agent gets no
    ja4h-raw at all — _c/_d are the cookie name=value pairs verbatim.
    ja4h (the digest) still emits, spec-conformant over all inputs."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_header_exclude cookie; "
                        "xngin_ja4h_inspect on;").start()
    st, _, _ = s.request("/", headers={
        "Cookie": "session=sekrit; theme=dark",
        "X-Trace": "t1",
    })
    assert st == 200
    n = _last_notify(s.agents[0])
    assert n.get("ja4h")                 # digest still emitted
    assert "ja4h-raw" not in n           # raw would leak cookie pairs
    assert "cookie" not in [h[0] for h in n["headers"]]


def test_ja4h_raw_redacts_names(stack):
    """M-9: excluded non-cookie header names redact out of the raw _b
    section while _c/_d still carry the cookie data."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_header_exclude x-secret; "
                        "xngin_ja4h_inspect on;").start()
    st, _, _ = s.request("/", headers={
        "Cookie": "session=sekrit",
        "X-Secret": "s3cr3t",
        "X-Trace": "t1",
    })
    assert st == 200
    n = _last_notify(s.agents[0])
    raw = n.get("ja4h-raw")
    assert raw
    a, b, c, d = raw.split("_")
    assert len(a) == 12                  # a section intact
    assert "x-secret" not in b.split(",")
    assert "x-trace" in b.split(",")
    assert "session" in c.split(",")     # cookie name still fingerprinted
    assert "session=sekrit" in d.split(",")


# ---- JA4T (client TCP-stack fingerprint; Linux TCP_SAVE_SYN) ----

requires_ja4t = pytest.mark.skipif(
    not stacklib.HAVE_JA4T, reason="TCP_SAVE_SYN is Linux-only")


@requires_ja4t
def test_ja4t(stack):
    """xngin_tcp_inspect captures the client's SYN -> ja4t in notify."""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_tcp_inspect on;").start()
    st, _, _ = s.request("/")
    assert st == 200
    n = _last_notify(s.agents[0])
    jt = n.get("ja4t")
    assert jt and re.match(r"^\d+_[0-9-]+_\d+_\d+$", jt)
    kinds = jt.split("_")[1].split("-")
    assert "2" in kinds                # MSS option is always sent
    h = s.agents[0].stats().get("hello") or {}
    assert h.get("ja4t") == jt


def _have_mptcp():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262).close()
        return True
    except OSError:
        return False


@requires_ja4t
@pytest.mark.skipif(not _have_mptcp(), reason="no MPTCP in this kernel")
def test_ja4t_skips_multipath_listener(stack):
    """an MPTCP listener ("listen ... multipath") takes no TCP_SAVE_SYN:
    the module leaves it out instead of failing the setsockopt, and the
    plain listener of the same server still captures SYNs"""
    port = stacklib.free_port()
    s = stack(agents_rules=[ALLOW],
              srv_extra=(f"listen 127.0.0.1:{port} multipath;\n"
                         "        xngin_tcp_inspect on;")).start()
    assert "TCP_SAVE_SYN" not in s.error_log(), s.error_log()
    assert s.request("/")[0] == 200
    assert _last_notify(s.agents[0]).get("ja4t")


@requires_ja4t
def test_ja4t_off(stack):
    """without xngin_tcp_inspect there is no ja4t field."""
    s = stack(agents_rules=[ALLOW]).start()
    st, _, _ = s.request("/")
    assert st == 200
    n = _last_notify(s.agents[0])
    assert "ja4t" not in n


@requires_h3
def test_h3fp_quic(stack):
    """QUIC listener: h3 stream tee yields h3-fp; the hello carries a
    q-prefixed JA4 plus the raw transport params."""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on;"
              ).start()

    rc = subprocess.run(
        ["curl", "--http3-only", "-k", "-s", "-o", "/dev/null",
         "-w", "%{http_code}", "-H", "X-Huff-Raw: /~~",
         f"https://127.0.0.1:{s.listen_port}/"],
        capture_output=True, text=True, timeout=15)
    assert rc.stdout == "200", f"curl h3 failed: {rc.stderr}"

    hello = stacklib.wait_hello(s.agents[0])
    assert hello, "agent saw no hello fields"

    # JA4 transport char is 'q' on QUIC
    assert hello["ja4"].startswith("q"), hello["ja4"]

    # transport params: raw ext + ordered id list (GREASE ids
    # normalize to the literal token)
    assert hello["quic-tp"]
    assert re.match(r"^([0-9]+|GREASE)(,([0-9]+|GREASE))*$",
                    hello["quic-tps"]), hello["quic-tps"]

    # h3-fp: settings|ctrl_frames|uni_types|qpack|order|huff — nghttp3
    # sends >=1 setting and pseudo headers for a GET; GREASE values
    # normalize to the bare token
    fp = hello["h3-fp"]
    assert fp, "no h3-fp captured"
    parts = fp.split("|")
    assert len(parts) == 6, fp
    settings, ctrl_frames, uni_types, qpack, order, huff = parts
    assert re.match(r"^([0-9]+:[0-9]+|GREASE)(;([0-9]+:[0-9]+|GREASE))*$",
                    settings), fp
    assert re.match(r"^$|^([0-9]+|GREASE)(,([0-9]+|GREASE))*$",
                    ctrl_frames), fp
    assert re.match(r"^$|^([0-9]+|GREASE)(,([0-9]+|GREASE))*$",
                    uni_types), fp
    assert qpack == "u" or re.match(
        r"^[0-9]+:-?[0-9]+:[01]:[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$",
        qpack), fp
    assert re.match(r"^[msap](,[msap])*$", order), fp
    assert huff == "if_shorter", fp
    assert not hello["h2-fp"]


@requires_h3
def test_h3fp_big_headers_and_reuse(stack):
    """A first HEADERS frame larger than the per-stream fp buffer still
    yields the pseudo-header order (buffered prefix), and later
    requests on the same QUIC conn — whose streams skip the tee —
    still carry the session's h3-fp."""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_h2_inspect on;"
                        " large_client_header_buffers 4 16k;").start()

    url = f"https://127.0.0.1:{s.listen_port}/"
    rc = subprocess.run(
        ["curl", "--http3-only", "-k", "-s", "-o", "/dev/null",
         "-o", "/dev/null", "-w", "%{http_code}\n",
         "-H", "X-Big: " + "z" * 6000, url, url],
        capture_output=True, text=True, timeout=15)
    assert rc.stdout.split() == ["200", "200"], \
        f"curl h3 failed: {rc.stdout!r} {rc.stderr}"

    st = stacklib.poll(s.agents[0].stats,
                       lambda st: st.get("notifies", 0) >= 2, 5)
    assert st.get("notifies", 0) >= 2

    # stats.hello tracks the latest notify: request 2's stream
    fp = (st.get("hello") or {}).get("h3-fp")
    assert fp, "second request lost h3-fp"
    parts = fp.split("|")
    assert len(parts) == 6, fp
    settings, _, _, qpack, order, huff = parts
    assert settings, fp
    assert qpack == "u" or re.match(
        r"^[0-9]+:-?[0-9]+:[01]:[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$",
        qpack), fp
    assert sorted(order.split(",")) == ["a", "m", "p", "s"], fp
    assert huff == "u", fp
