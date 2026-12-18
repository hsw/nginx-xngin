"""The request NOTIFY's `host` is the host nginx routed the request by,
the value of `$host`: the absolute-form request-line authority over the
Host header, lower-cased, without the port and the trailing dot, and
the server's `server_name` when the request had no host. The raw Host
header stays in `headers`."""

import pytest

import h2fp
import stacklib
from resp_path_util import raw_exchange

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _notify_for(agent, uri, timeout=3.0):
    n = stacklib.poll(lambda: agent.stats().get("last_notify") or {},
                      lambda v: v.get("uri") == uri, timeout)
    assert n.get("uri") == uri, f"no NOTIFY for {uri}: {agent.stats()}"
    return n


def _raw(s, head):
    """send one request head, return the status code"""
    got, _, _ = raw_exchange(s.listen_port, head, timeout=5,
                             until=lambda b: b"\r\n" in b)
    return int(got.split(b" ", 2)[1])


def _hosts(n):
    return [h[1] for h in n.get("headers", []) if h[0] == "host"]


def test_absolute_form_authority_wins(stack):
    """`GET http://a.test/x` with `Host: b.test` is routed by a.test:
    the agent must see a.test, the raw Host stays in headers"""
    s = stack(agents_rules=[ALLOW]).start()
    a = s.agents[0]
    st = _raw(s, b"GET http://a.test/abs HTTP/1.1\r\nHost: b.test\r\n"
                 b"Connection: close\r\n\r\n")
    assert st == 200
    n = _notify_for(a, "/abs")
    assert n["host"] == "a.test", n
    assert _hosts(n) == ["b.test"], n["headers"]


@pytest.mark.parametrize("target", ["http://A.TEST:8080/abs2",
                                    "http://a.test./abs2"])
def test_absolute_form_authority_normalized(stack, target):
    """the request-line authority is normalized as a Host header is"""
    s = stack(agents_rules=[ALLOW]).start()
    st = _raw(s, f"GET {target} HTTP/1.1\r\nHost: b.test\r\n"
                 "Connection: close\r\n\r\n".encode())
    assert st == 200
    assert _notify_for(s.agents[0], "/abs2")["host"] == "a.test"


@pytest.mark.parametrize("raw,want", [
    ("A.TEST:80", "a.test"),
    ("a.test.", "a.test"),
    ("Mixed.Case.Test:8080", "mixed.case.test"),
    ("[::1]:8080", "[::1]"),
])
def test_host_header_normalized(stack, raw, want):
    s = stack(agents_rules=[ALLOW]).start()
    a = s.agents[0]
    st = _raw(s, b"GET /norm HTTP/1.1\r\nHost: " + raw.encode()
                 + b"\r\nConnection: close\r\n\r\n")
    assert st == 200
    n = _notify_for(a, "/norm")
    assert n["host"] == want, n
    assert _hosts(n) == [raw], n["headers"]


def test_no_host_falls_back_to_server_name(stack):
    """HTTP/1.0 without Host: `$host` is the server's first name"""
    s = stack(agents_rules=[ALLOW],
              srv_extra="server_name main.test alt.test;").start()
    a = s.agents[0]
    st = _raw(s, b"GET /nohost HTTP/1.0\r\n\r\n")
    assert st == 200
    n = _notify_for(a, "/nohost")
    assert n["host"] == "main.test", n
    assert _hosts(n) == [], n["headers"]


@pytest.mark.parametrize("names,want", [
    (".Dot.Test", "dot.test"),
    ("*.Wild.Test", "*.wild.test"),
    ("~^Re\\.test$", "~^Re\\.test$"),
])
def test_no_host_server_name_as_nginx_stores_it(stack, names, want):
    """the fallback is the first server_name as nginx stores it:
    lower-cased, a leading dot dropped, a regex kept as written"""
    s = stack(agents_rules=[ALLOW],
              srv_extra=f"server_name {names} other.test;").start()
    assert _raw(s, b"GET /sn HTTP/1.0\r\n\r\n") == 200
    assert _notify_for(s.agents[0], "/sn")["host"] == want


def test_no_host_no_server_name_omits_field(stack):
    """the default server_name is "": no host to report"""
    s = stack(agents_rules=[ALLOW]).start()
    a = s.agents[0]
    st = _raw(s, b"GET /nohost0 HTTP/1.0\r\n\r\n")
    assert st == 200
    n = _notify_for(a, "/nohost0")
    assert "host" not in n, n


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="needs http_v2_module")
def test_h2_authority(stack):
    s = stack(agents_rules=[ALLOW], srv_extra="http2 on;").start()
    a = s.agents[0]
    sock = h2fp.connect("127.0.0.1", s.listen_port, use_ssl=False)
    try:
        out = h2fp.h2_handshake(sock, [], 0, [], order="m,a,s,p",
                                scheme="http", authority="H2.Test:8443",
                                sid=1)
    finally:
        sock.close()
    assert out
    n = _notify_for(a, "/")
    assert n["host"] == "h2.test", n
    assert _hosts(n) == ["H2.Test:8443"], n.get("headers")


@pytest.mark.skipif(not stacklib.HAVE_AUTH,
                    reason="nginx built without auth_request_module")
def test_auth_request_subrequest_reports_routed_host(stack):
    """subrequests share headers_in: the auth subrequest's NOTIFY carries
    the main request's routed host (only the subrequest is inspected
    here, so its NOTIFY is the only one)"""
    s = stack(agents_rules=[ALLOW],
              loc_blocks=("location /sub/ { xngin_enable off; "
                          "auth_request /authz; "
                          "proxy_pass http://backend; }\n"
                          "        location = /authz { xngin_enable on; "
                          "xngin_group waf; xngin_timeout 2s; "
                          "proxy_pass http://backend; }")).start()
    a = s.agents[0]
    st = _raw(s, b"GET http://a.test/sub/x HTTP/1.1\r\nHost: B.Test\r\n"
                 b"Connection: close\r\n\r\n")
    assert st == 200
    n = _notify_for(a, "/authz")
    assert n["host"] == "a.test", n
    assert _hosts(n) == ["B.Test"], n["headers"]
    assert a.stats()["notifies"] == 1
