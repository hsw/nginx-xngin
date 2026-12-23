"""Request verdicts applied to the request: the header guards of
hdr-set / hdr-unset, the headers_in fields derived from a rewritten
header, a denied HEAD and an empty req-body replacement.

The upstream side is a raw capture backend: the harness echo backend
drops a header line with an empty name, so a test that checks for an
unsafe entry there would pass whatever nginx sends.
"""

import socket

import xnap
from resp_path_util import (http_resp, raw_backend,  # noqa: F401
                            raw_exchange, split_responses)


def _capture(raw_backend):
    """a backend answering 200 that keeps every request it got"""
    got = []

    def h(c, req):
        got.append(req)
        c.sendall(http_resp(200, {"Content-Type": "text/plain"}, b"ok\n"))

    return raw_backend({"/": h}), got


def _loc(prefix, be, extra=""):
    return (f"location {prefix} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 10s; xngin_fail close; {extra} "
            f"proxy_pass http://{be.addr}; }}\n")


def _head_lines(req):
    """(name, value) of each header line of the request as sent, with
    the name as written (an empty name stays empty)"""
    head = req.raw.partition(b"\r\n\r\n")[0].decode("latin-1")
    out = []
    for ln in head.split("\r\n")[1:]:
        k, _, v = ln.partition(":")
        out.append((k.strip(), v.strip()))
    return out


def _values(req, name):
    return [v for k, v in _head_lines(req) if k.lower() == name]


def _post(port, path, body, chunked=False):
    if chunked:
        framing = b"Transfer-Encoding: chunked\r\n"
        payload = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    else:
        framing = b"Content-Length: %d\r\n" % len(body)
        payload = body
    req = (b"POST " + path.encode() + b" HTTP/1.1\r\nHost: example.test\r\n"
           b"Content-Type: text/plain\r\n" + framing
           + b"Connection: close\r\n\r\n" + payload)
    buf, _, _ = raw_exchange(port, req, timeout=15)
    return buf


# ---- framing headers ----

FRAMING_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/fr/set"},
     "verdict": {"action": "allow",
                 "hdr_set": {"Transfer-Encoding": "chunked",
                             "CONTENT-LENGTH": "999",
                             # names of the same lengths pass through
                             "x-fourteen-chr": "14",
                             "x-seventeen-chars": "17"}}},
    {"match": {"uri_contains": "/fr/unset"},
     "verdict": {"action": "allow",
                 "hdr_unset": ["Content-Length", "transfer-encoding"]}},
]}


def test_agent_framing_header_rewrites_refused(stack, raw_backend):
    """An agent hdr-set or hdr-unset of Content-Length or
    Transfer-Encoding, in any case, is refused and logged: the upstream
    gets the client's body with one Content-Length that matches it.
    Other headers of the same name lengths still apply."""
    be, got = _capture(raw_backend)
    s = stack(agents_rules=[FRAMING_RULES],
              loc_blocks=_loc("/fr/", be)).start()
    body = b"0123456789"
    cases = [("/fr/set", False), ("/fr/unset", False),
             ("/fr/unset", True)]
    for path, chunked in cases:
        buf = _post(s.listen_port, path, body, chunked)
        assert buf.startswith(b"HTTP/1.1 200"), (path, chunked, buf[:80])
    assert len(got) == len(cases), [r.path for r in got]
    for req, (path, chunked) in zip(got, cases):
        assert req.body == body, (path, chunked, req.body)
        assert _values(req, "content-length") == [str(len(body))], \
            (path, chunked, _head_lines(req))
        assert _values(req, "transfer-encoding") == [], \
            (path, chunked, _head_lines(req))
    assert _values(got[0], "x-fourteen-chr") == ["14"]
    assert _values(got[0], "x-seventeen-chars") == ["17"]
    err = s.error_log()
    for what, name in [("set", "Transfer-Encoding"),
                       ("set", "CONTENT-LENGTH"),
                       ("unset", "Content-Length"),
                       ("unset", "transfer-encoding")]:
        line = f"ignoring agent hdr-{what} of framing header {name}"
        assert line in err, line


# ---- unsafe names and values ----

UNSAFE_SET = {"": "empty-name",
              "x-cr\rname": "1", "x-lf\nname": "1", "x-nul\0name": "1",
              "x-colon:name": "1",
              "x-val-cr": "a\rb", "x-val-lf": "a\nb", "x-val-nul": "a\0b",
              # after the unsafe entries: the loop goes on past them
              "x-good": "yes"}
UNSAFE_UNSET = ["x-drop\r\nx-keep", "x-keep\0", "x-drop"]
# a second hdr-set KVL: an entry that is no STR, then a good one
NON_STR = (xnap.enc_kv("x-num", xnap.Raw(xnap.VT_UINT32,
                                         xnap.enc_varint(5)))
           + xnap.enc_kv("x-after-num", "1"))

UNSAFE_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/us/"},
     "verdict": {"action": "allow", "hdr_set": UNSAFE_SET,
                 "hdr_unset": UNSAFE_UNSET,
                 "raw_kv": [["hdr-set", xnap.VT_KVL,
                             (xnap.enc_varint(len(NON_STR))
                              + NON_STR).hex()]]}},
]}


def test_unsafe_header_entries_dropped(stack, raw_backend):
    """hdr-set entries with an empty name, CR/LF/NUL or ':' in the
    name (not a token), or CR/LF/NUL in the value are dropped with a
    WARN each, and so are hdr-unset names with CR/LF/NUL. A hdr-set
    value that is no string is skipped. The safe entries after them
    still apply."""
    be, got = _capture(raw_backend)
    s = stack(agents_rules=[UNSAFE_RULES],
              loc_blocks=_loc("/us/", be)).start()
    st, _, _ = s.request("/us/x", headers={"X-Drop": "d", "X-Keep": "k"})
    assert st == 200
    assert len(got) == 1
    lines = _head_lines(got[0])
    names = [k.lower() for k, _ in lines]
    assert "" not in names, lines
    assert not [k for k in names if k.startswith(("x-cr", "x-lf", "x-nul",
                                                  "x-colon", "x-val"))], \
        lines
    assert not [v for _, v in lines if v in ("empty-name", "a", "b")], \
        lines
    assert _values(got[0], "x-good") == ["yes"]
    assert _values(got[0], "x-num") == []
    assert _values(got[0], "x-after-num") == ["1"]
    assert _values(got[0], "x-keep") == ["k"]
    assert _values(got[0], "x-drop") == []
    err = s.error_log()
    # the five bad names fail the token check, the three bad values
    # the CR/LF/NUL check
    assert err.count("ignoring agent hdr-set with an invalid name") == 5, \
        err[-2000:]
    assert err.count("dropping unsafe agent hdr-set") == 3, err[-2000:]
    assert err.count("dropping unsafe agent hdr-unset") == 2, err[-2000:]
    # a CR/LF in a refused name is logged as '?', never as a line break
    assert not [ln for ln in err.splitlines()
                if ln.startswith(("x-keep", "name", "x-lf"))], err[-2000:]


# ---- headers_in fields derived from a rewritten header ----

DERIVED_LOG_FORMAT = ("log_format derived "
                      "'$uri|$host|$http_host|$cookie_sid|$content_length';")
DERIVED_LOG = "access_log logs/derived.log derived;"

DERIVED_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/dv/host-port"},
     "verdict": {"action": "allow",
                 "hdr_set": {"Host": "Evil.Example:8080"}}},
    {"match": {"uri_contains": "/dv/host-plain"},
     "verdict": {"action": "allow", "hdr_set": {"host": "Other.Test"}}},
    {"match": {"uri_contains": "/dv/host-empty"},
     "verdict": {"action": "allow", "hdr_set": {"Host": ""}}},
    {"match": {"uri_contains": "/dv/host-unset"},
     "verdict": {"action": "allow", "hdr_unset": ["host"]}},
    {"match": {"uri_contains": "/dv/absent"},
     "verdict": {"action": "allow", "hdr_unset": ["x-absent"]}},
    {"match": {"uri_contains": "/dv/cookie-set"},
     "verdict": {"action": "allow", "hdr_set": {"Cookie": "sid=agent"}}},
    {"match": {"uri_contains": "/dv/cookie-unset"},
     "verdict": {"action": "allow", "hdr_unset": ["cookie"]}},
]}


def _derived(s, uri):
    """the derived.log fields of the request for *uri*"""
    def lines(log):
        return [ln.split("|") for ln in log.splitlines()
                if ln.split("|", 1)[0] == uri]
    found = lines(s.wait_log(lines, name="derived.log"))
    assert found, f"no derived.log line for {uri}"
    return dict(zip(["uri", "host", "http_host", "cookie", "cl"],
                    found[-1]))


def test_rewritten_headers_update_derived_fields(stack, raw_backend):
    """$host follows an agent hdr-set or hdr-unset of Host: lowercase,
    the port stripped, the server_name once the value is empty or gone.
    $cookie_* follows Cookie. Unsetting a header the request does not
    have changes nothing."""
    be, got = _capture(raw_backend)
    s = stack(agents_rules=[DERIVED_RULES],
              main_extra=DERIVED_LOG_FORMAT,
              srv_extra="server_name fallback.test;",
              loc_blocks=_loc("/dv/", be, DERIVED_LOG)).start()
    hdrs = {"Host": "client.test", "Cookie": "sid=client",
            "X-Keep": "k"}
    want = {
        "/dv/host-port": ("evil.example", "Evil.Example:8080", "client"),
        "/dv/host-plain": ("other.test", "Other.Test", "client"),
        "/dv/host-empty": ("fallback.test", "", "client"),
        "/dv/host-unset": ("fallback.test", "-", "client"),
        "/dv/absent": ("client.test", "client.test", "client"),
        "/dv/cookie-set": ("client.test", "client.test", "agent"),
        "/dv/cookie-unset": ("client.test", "client.test", "-"),
    }
    for uri in want:
        st, _, _ = s.request(uri, headers=hdrs)
        assert st == 200, uri
    for uri, (host, http_host, cookie) in want.items():
        d = _derived(s, uri)
        assert (d["host"], d["http_host"], d["cookie"]) == \
            (host, http_host, cookie), (uri, d)
    # the no-op unset left the request head as the client sent it
    absent = [r for r in got if r.path == "/dv/absent"]
    assert len(absent) == 1
    assert _values(absent[0], "x-keep") == ["k"]
    assert _values(absent[0], "cookie") == ["sid=client"]
    assert "hdr-unset" not in s.error_log()


# ---- empty req-body replacement ----

EMPTY_BODY_RULES = {"default": {"action": "allow", "req_body": ""},
                    "rules": []}


def _capture_trailing(raw_backend, idle=0.3):
    """a backend answering 200 that keeps every request it got and,
    per path, the bytes that came after the request's own (its header
    block and Content-Length body) until the conn idled *idle* s"""
    got, extra = [], {}

    def h(c, req):
        got.append(req)
        more = req.raw.partition(b"\r\n\r\n")[2][len(req.body):]
        c.settimeout(idle)
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                more += d
        except socket.timeout:
            pass
        extra[req.path] = more
        c.sendall(http_resp(200, {"Content-Type": "text/plain"}, b"ok\n"))

    return raw_backend({"/": h}), got, extra


def test_empty_req_body_replacement(stack, raw_backend):
    """req-body with an empty value replaces the body with nothing: the
    upstream gets no body and no framing header from the client, not a
    byte after the request head, and $content_length is empty, for a
    Content-Length and a chunked request alike."""
    be, got, extra = _capture_trailing(raw_backend)
    s = stack(agents_rules=[EMPTY_BODY_RULES],
              main_extra=DERIVED_LOG_FORMAT,
              loc_blocks=_loc("/eb/", be,
                              "xngin_body_inspect on; xngin_body_max 16k; "
                              "xngin_body_replace on; " + DERIVED_LOG)
              ).start()
    for path, chunked in [("/eb/cl", False), ("/eb/chunked", True)]:
        buf = _post(s.listen_port, path, b"original body", chunked)
        assert buf.startswith(b"HTTP/1.1 200"), (path, buf[:80])
        req = [r for r in got if r.path == path]
        assert len(req) == 1, [r.path for r in got]
        assert req[0].body == b"", (path, req[0].body)
        assert extra[path] == b"", (path, extra[path][:200])
        assert _values(req[0], "transfer-encoding") == [], \
            (path, _head_lines(req[0]))
        assert _values(req[0], "content-length") in ([], ["0"]), \
            (path, _head_lines(req[0]))
        assert _derived(s, path)["cl"] == "-", path


# ---- a denied HEAD ----

DENY_BODY = "denied by the agent\n"
HEAD_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/dh"},
     "verdict": {"action": "deny", "status": 403, "body": DENY_BODY,
                 "content_type": "text/plain"}},
]}


def test_denied_head_has_no_body(stack):
    """A HEAD denied with a custom body gets the deny's status and
    headers and no body: the pipelined GET after it parses, and gets
    the body."""
    s = stack(agents_rules=[HEAD_RULES]).start()
    req = (b"HEAD /dh HTTP/1.1\r\nHost: x\r\n\r\n"
           b"GET /dh HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    wire, _, _ = raw_exchange(s.listen_port, req)
    resps, tail = split_responses(wire, head_only_first=True)
    assert len(resps) == 2 and tail == b"", wire[:600]
    (st_h, h_h, b_h), (st_g, h_g, b_g) = resps
    assert (st_h, st_g) == (403, 403), wire[:600]
    assert b_h == b""
    assert b_g == DENY_BODY.encode()
    assert h_h.get("content-length") == [str(len(DENY_BODY))]
    assert h_h.get("content-type") == h_g.get("content-type") \
        == ["text/plain"]
