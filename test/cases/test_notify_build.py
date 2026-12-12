"""The http-request NOTIFY as the agent decodes it: xngin_var values
too big for the precomputed NOTIFY size, the uri of a request that
reached its xngin location by an internal redirect, and the address
fields of an IPv6 client (in the http-response NOTIFY too).

The stub keeps only the last NOTIFY it decoded (last_notify), the
last http-request one (last_request) and the last http-response one
(last_response): a request with response inspection sends its
http-response NOTIFY after the http-request one.
"""

import socket

import pytest

import stacklib
import xnap

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _xloc(prefix, extra=""):
    return (f"location {prefix} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 2s; xngin_fail close; {extra} "
            f"proxy_pass http://backend; }}\n")


def _notify(s, key="last_notify"):
    """the stub's last decoded NOTIFY (or http-response record) after
    the request the caller has just had answered"""
    got = s.agents[0].fresh_stats().get(key)
    assert got, f"no {key} at the stub"
    return got


# ---- xngin_var values past the precomputed NOTIFY size ----

def _big(tag, n=3000):
    """a value of n bytes that names its var and its own offsets, so a
    cut, a shift or a swap with another var shows"""
    out = tag + ":"
    i = 0
    while len(out) < n:
        out += f"{i:05d}."
        i += 1
    return out[:n]


BIG_VARS = [("head", "$request_method", "GET"),
            ("big1", _big("big1"), _big("big1")),
            ("empty", "", ""),
            ("big2", "$request_method-" + _big("big2"),
             "GET-" + _big("big2")),
            ("mid", "m", "m"),
            ("big3", _big("big3", 3500), _big("big3", 3500)),
            ("tail", "$arg_t", "end")]


def test_big_vars_reach_the_agent_intact(stack):
    """xngin_var values far over the per-var allowance of the
    precomputed NOTIFY size (about 10 KB in all, under the agent's
    frame cap) make the engine encode the NOTIFY a second way. The
    agent gets every var, in order, byte for byte, an empty one
    included, and the agent conn stays up for the next request."""
    loc = " ".join(f'xngin_var {n} "{v}";' for n, v, _ in BIG_VARS)
    s = stack(agents_rules=[ALLOW],
              loc_blocks=_xloc("/nv/", loc)).start()
    want = [[n, v] for n, _, v in BIG_VARS]
    for _ in range(2):
        st, _, _ = s.request("/nv/x?t=end")
        assert st == 200
        stats = s.agents[0].fresh_stats()
        got = stats["last_notify"].get("vars")
        assert got == want, [(k, len(v)) for k, v in got or []]
        assert stats["conns"] == 1, stats["conns"]
    assert stats["notifies"] == 2


# ---- uri after an internal redirect ----

HOP_BLOCKS = (
    "location /rw/ { rewrite ^/rw/(.*)$ /hop/$1 last; }\n"
    "location /tf/ { root html; try_files /none /hop/tf?$args; }\n"
    "location /tn/ { root html; try_files /none @hop; }\n"
    "location @hop { xngin_enable on; xngin_group waf; "
    "xngin_timeout 2s; xngin_fail close; xngin_response on; "
    "proxy_pass http://backend; }\n"
    + _xloc("/hop/", "xngin_response on;"))


# client's target -> the URI the request has in its xngin location
HOPS = [
    ("/hop/direct", "/hop/direct"),
    # rewrite...last: the rewritten URI
    ("/rw/a", "/hop/a"),
    # try_files into a location: its fallback URI
    ("/tf/a", "/hop/tf"),
    # try_files into a named location: the URI stays the client's,
    # re-escaped as proxy_pass sends it (so a decoded '?'/'%' stays in
    # the path instead of splitting the NOTIFY target)
    ("/tn/a%20b", "/tn/a%20b"),
]


def test_notify_uri_after_internal_redirect(stack):
    """A request that reaches its xngin location by rewrite...last,
    by try_files into a location or into a named location: the
    http-request NOTIFY uri is the URI the request has there (the
    effective URI) with the client's ?args, while the http-response
    NOTIFY of the same request names the target as the client sent
    it."""
    s = stack(agents_rules=[ALLOW], loc_blocks=HOP_BLOCKS).start()
    for i, (path, hop) in enumerate(HOPS):
        # args of its own per request: a NOTIFY of an earlier one
        # cannot stand in for it
        args = f"x={i}&y=a%20b"
        st, _, _ = s.request(f"{path}?{args}")
        assert st == 200, path
        req = _notify(s, "last_request")
        res = _notify(s, "last_response")
        assert req["request-id"] == res["request-id"], (path, req, res)
        assert req["uri"] == f"{hop}?{args}", path
        assert res["uri"] == f"{path}?{args}", path


# ---- an IPv6 client ----

def _have_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as t:
            t.bind(("::1", 0))
        return True
    except OSError:
        return False


def _get6(port, path):
    """GET path over [::1]:port; (status line, the client's own port)"""
    with socket.create_connection(("::1", port), timeout=5) as c:
        cport = c.getsockname()[1]
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: v6.test\r\n"
                  "Connection: close\r\n\r\n".encode())
        buf = b""
        while True:
            d = c.recv(65536)
            if not d:
                break
            buf += d
    return buf.split(b"\r\n", 1)[0], cport


V6_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"src_ip": "::1", "uri_contains": "/v6/deny"},
     "verdict": {"action": "deny", "status": 403}},
]}


@pytest.mark.skipif(not _have_ipv6_loopback(), reason="no ::1 on this host")
def test_ipv6_client_addresses(stack):
    """A client on an IPv6 listener: the http-request NOTIFY carries
    src-ip and dst-ip as IPV6 ::1 with the right UINT64 ports, the
    agent can match on the address, and the http-response NOTIFY
    carries src-ip IPV6 ::1 (it has no dst-ip, SPEC 4.5)."""
    p6 = stacklib.free_port()
    s = stack(agents_rules=[V6_RULES], srv_extra=f"listen [::1]:{p6};",
              loc_blocks=_xloc("/v6/r/", "xngin_response on;")).start()
    line, cport = _get6(p6, "/v6/q")
    assert line.startswith(b"HTTP/1.1 200"), line
    st = s.agents[0].fresh_stats()
    n = st["last_notify"]
    assert (n["src-ip"], n["src-port"]) == ("::1", cport), n
    assert (n["dst-ip"], n["dst-port"]) == ("::1", p6), n
    # the wire types, which the decoded values do not show
    assert st["last_addr_types"] == {
        "src-ip": xnap.VT_IPV6, "dst-ip": xnap.VT_IPV6,
        "src-port": xnap.VT_UINT64, "dst-port": xnap.VT_UINT64}, st
    line, _ = _get6(p6, "/v6/deny")
    assert line.startswith(b"HTTP/1.1 403"), line
    # the IPv4 listener of the same server still reports IPv4
    assert s.request("/v6/deny")[0] == 200
    st = s.agents[0].fresh_stats()
    assert st["last_notify"]["src-ip"] == "127.0.0.1"
    assert st["last_addr_types"]["src-ip"] == xnap.VT_IPV4, st
    assert st["last_addr_types"]["dst-ip"] == xnap.VT_IPV4, st
    line, _ = _get6(p6, "/v6/r/x")
    assert line.startswith(b"HTTP/1.1 200"), line
    st = s.agents[0].fresh_stats()
    r = st["last_response"]
    assert r["uri"] == "/v6/r/x"
    assert r["kvs"]["src-ip"] == "::1"
    assert "dst-ip" not in r["kvs"]
    # the http-response NOTIFY is the last one the stub decoded
    assert st["last_addr_types"]["src-ip"] == xnap.VT_IPV6, st
    assert "dst-ip" not in st["last_addr_types"], st
