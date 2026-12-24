"""The http-request NOTIFY as the agent decodes it: xngin_var values
too big for the precomputed NOTIFY size, the uri of a request that
reached its xngin location by an internal redirect, the address
fields of an IPv6 client (in the http-response NOTIFY too), the
encoding of the "headers" and "vars" KVLs around the sizes where their
length takes a byte more, and the http-version.

The stub keeps only the last NOTIFY it decoded (last_notify), the
last http-request one (last_request) and the last http-response one
(last_response): a request with response inspection sends its
http-response NOTIFY after the http-request one.
"""

import http.client
import re
import socket

import pytest

import stacklib
import xnap
from frame_agent import FrameAgent, conn_status, verdict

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


# ---- the length of a KVL ----

class AllowAgent(FrameAgent):
    """allows every request; its NOTIFY frames are in conns[0].frames"""

    def on_frame(self, conn, fr):
        if fr.type == xnap.FT_NOTIFY:
            conn.send(verdict(fr.sid, "allow"))

    def notify(self, uri):
        """the NOTIFY frame of the one request for uri"""
        (fr,) = [fr for fr in self.conns[0].frames
                 if fr.type == xnap.FT_NOTIFY
                 and dict(fr.notify_msg()[1])["uri"] == uri]
        return fr


@pytest.fixture
def allow_agent():
    a = AllowAgent()
    yield a
    a.stop()


def _kvl_stack(stack, agent, extra="", **kw):
    s = stack(agents_rules=[ALLOW],
              loc_blocks="location /kv/ { xngin_enable on; "
                         "xngin_group kv; xngin_timeout 5s; "
                         f"xngin_fail close; {extra} "
                         "proxy_pass http://backend; }\n",
              extra_groups={"kv": [agent.addr]}, **kw).start()
    c = stacklib.poll(lambda: conn_status(s, "kv", agent),
                      lambda c: c["ready"], 5)
    assert c["ready"], c
    return s


def _get(c, target, headers):
    """GET on the keep-alive connection c with these headers only"""
    c.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
    for k, v in headers:
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    r.read()
    return r.status


def _size(entries):
    """the KVL payload length of these entries"""
    return sum(len(xnap.enc_kv(k, v)) for k, v in entries)


def _headers(size):
    """request headers whose KVL payload is `size` bytes long"""
    out = [("Host", "x")]
    while size - _size(out) > 8000:
        out.append((f"X-Pad{len(out)}", "p" * 5000))
    k = f"X-Pad{len(out)}"
    rest = size - _size(out)
    n = next(n for n in range(rest) if _size([(k, "p" * n)]) == rest)
    return out + [(k, "p" * n)]


def _lower(headers):
    return [(k.lower(), v) for k, v in headers]


def _check_kvl(fr, name, want):
    """the NOTIFY's KVL `name` has these entries, in the bytes the
    reference codec writes: the shortest length, no gap, no cut"""
    assert dict(fr.notify_msg()[1])[name] == want
    assert xnap.enc_kv(name, want) in fr.payload


@pytest.mark.parametrize("size", [126, 127, 128, 129, 1000])
def test_headers_kvl_length(stack, allow_agent, size):
    """the engine writes the entries first and their length after them,
    into two bytes it left free; a payload under 128 bytes has a length
    of one"""
    s = _kvl_stack(stack, allow_agent)
    headers = _headers(size)
    assert _size(headers) == size
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    # twice: the second one overwrites a recycled send buffer
    for uri in ("/kv/a", "/kv/b"):
        assert _get(c, uri, headers) == 200
        _check_kvl(allow_agent.notify(uri), "headers", _lower(headers))
    c.close()


@pytest.mark.parametrize("size", [126, 127, 128, 129])
def test_vars_kvl_length(stack, allow_agent, size):
    """the same for "vars", with an entry after the one that grows"""
    s = _kvl_stack(stack, allow_agent,
                   'xngin_var v "$arg_v"; xngin_var end "e";')
    rest = size - _size([("v", ""), ("end", "e")])
    want = [("v", "p" * rest), ("end", "e")]
    assert _size(want) == size
    uri = "/kv/x?v=" + "p" * rest
    assert s.request(uri)[0] == 200
    _check_kvl(allow_agent.notify(uri), "vars", want)


@pytest.mark.parametrize("size", [16383, 16384])
def test_headers_kvl_length_over_the_frame_cap(stack, allow_agent, size):
    """a length of three bytes (a payload from 16 KiB on) never fits a
    frame, but the frame's size is in the log: what the reference codec
    makes of the last request's NOTIFY with these headers in it"""
    s = _kvl_stack(stack, allow_agent, "xngin_head_uninspectable pass;",
                   loglevel="info")
    small, big = _headers(200), _headers(size)
    assert _size(big) == size
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    assert _get(c, "/kv/a", small) == 200
    assert _get(c, "/kv/b", big) == 200
    c.close()

    fr = allow_agent.notify("/kv/a")
    _check_kvl(fr, "headers", _lower(small))
    want = (xnap.frame_len(fr.sid, 0, len(fr.payload))
            - len(xnap.enc_kv("headers", _lower(small)))
            + len(xnap.enc_kv("headers", _lower(big))))
    got = re.findall(r"request NOTIFY frame of (\d+) bytes is over",
                     s.error_log())
    assert got == [str(want)], (got, want)


@pytest.mark.parametrize("line,want", [
    ("GET /kv/v", "0.9"), ("GET /kv/v HTTP/1.0", "1.0"),
    ("GET /kv/v HTTP/1.1", "1.1"), ("GET /kv/v HTTP/1.2", "1.2")],
    ids=["0.9", "1.0", "1.1", "1.2"])
def test_http_version(stack, allow_agent, line, want):
    """each version nginx takes on an HTTP/1 connection; HTTP/2's is in
    test_integration.py. A request without headers has an empty KVL"""
    s = _kvl_stack(stack, allow_agent)
    headers = ([("Host", "x"), ("Connection", "close")]
               if want > "1.0" else [])
    with socket.create_connection(("127.0.0.1", s.listen_port), 5) as c:
        c.sendall((line + "\r\n" + "".join(f"{k}: {v}\r\n"
                                         for k, v in headers)
                   + ("\r\n" if want != "0.9" else "")).encode())
        while c.recv(65536):
            pass
    fr = allow_agent.notify("/kv/v")
    assert dict(fr.notify_msg()[1])["http-version"] == want
    _check_kvl(fr, "headers", _lower(headers))
