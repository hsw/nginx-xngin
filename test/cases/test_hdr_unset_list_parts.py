"""hdr-unset across nginx's 20-entry header list parts.

Request headers live in an ngx_list_t of 20-element parts.  hdr-unset
removes elts and slides the survivors forward in list order, trimming
emptied parts off the tail.  Covered here: removals that empty a part
(the old tail swap left the list's tail on an empty part and the next
removal crashed the worker), the order of surviving repeated headers
upstream and in $cookie_* lookups, and subrequests, which share the
parent's header storage and must not rewrite the parent's headers.
"""

import json
import socket
import time

import pytest

from resp_path_util import http_resp, raw_backend  # noqa: F401


def _raw(port, extra):
    """an HTTP/1.1 request with Host + *extra* headers; returns (status
    line, body)"""
    hdrs = "".join(f"{k}: {v}\r\n" for k, v in extra)
    req = f"GET /t HTTP/1.1\r\nHost: x\r\n{hdrs}Connection: close\r\n\r\n"
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req.encode())
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n", 1)[0], body


@pytest.mark.parametrize("nhdr,unset", [(18, 3), (19, 1), (19, 2), (19, 3),
                                        (20, 3), (39, 4), (40, 22),
                                        (70, 5), (150, 60)])
def test_unset_across_parts(stack, nhdr, unset):
    names = [f"x-h{i:02d}" for i in range(1, unset + 1)]
    rules = {"default": {"action": "allow", "hdr_unset": names,
                         "hdr_set": {"x-added": "1"}},
             "rules": []}
    s = stack(agents_rules=[rules]).start()
    extra = [(f"x-h{i:02d}", f"v{i}") for i in range(1, nhdr + 1)]
    for _ in range(3):
        status, body = _raw(s.listen_port, extra)
        assert b" 200 " in status, status
        seen = {k.lower(): v for k, v in json.loads(body)["headers"].items()}
        for n in names:
            assert n not in seen
        for i in range(unset + 1, nhdr + 1):
            assert seen.get(f"x-h{i:02d}") == f"v{i}"
        assert seen.get("x-added") == "1"
    assert "exited on signal" not in s.error_log()


def _send(port, path, hdrs):
    """GET *path* with Host, Connection and then *hdrs* in this order (so
    the last of *hdrs* is the list tail); returns (status line, lower-case
    response headers, body)"""
    lines = "".join(f"{k}: {v}\r\n" for k, v in hdrs)
    req = (f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
           f"{lines}\r\n")
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req.encode())
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    hl = head.decode("latin-1").split("\r\n")
    rh = {}
    for ln in hl[1:]:
        k, _, v = ln.partition(":")
        rh[k.strip().lower()] = v.strip()
    if rh.get("transfer-encoding") == "chunked":
        out = b""
        while True:
            size, _, body = body.partition(b"\r\n")
            n = int(size, 16)
            if n == 0:
                break
            out += body[:n]
            body = body[n + 2:]
        body = out
    return hl[0], rh, body


def _hlist(raw):
    """request header lines of a raw HTTP request, in wire order"""
    head = raw.partition(b"\r\n\r\n")[0].decode("latin-1")
    out = []
    for ln in head.split("\r\n")[1:]:
        k, _, v = ln.partition(":")
        out.append([k.strip().lower(), v.strip()])
    return out


def _echo_list(c, req):
    """raw backend route: the request's header lines as a JSON list"""
    c.sendall(http_resp(200, {"Content-Type": "application/json"},
                        json.dumps(_hlist(req.raw))))


def _client_view(hlist):
    """the client's own headers as proxied upstream (proxy_pass sets its
    own Host and Connection)"""
    return [h for h in hlist if h[0] not in ("host", "connection")]


def _loc(prefix, inner, xngin=True):
    x = ("xngin_enable on; xngin_group waf; xngin_timeout 2s; "
         "xngin_internal on; " if xngin else "")
    return f"location {prefix} {{ {x}{inner} }}\n"


def _pad(n, start=1):
    return [(f"x-p{i:02d}", f"p{i}") for i in range(start, start + n)]


# pad sizes put the repeated headers in the first part only, or spread
# them over the first and second part with the tail in the second
@pytest.mark.parametrize("pad", [0, 14, 30])
def test_unset_keeps_repeated_header_order(stack, raw_backend, pad):
    """Removing a header ahead of repeated ones leaves the survivors in
    client order upstream: the removed slot is not refilled from the
    list's tail."""
    be = raw_backend({"/": _echo_list})
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/o/"},
                        "verdict": {"action": "allow",
                                    "hdr_unset": ["x-gone"]}}]}
    s = stack(agents_rules=[rules],
              loc_blocks=_loc("/o/", f"proxy_pass http://{be.addr};")
              ).start()
    hdrs = ([("X-Gone", "secret"), ("x-dup", "1"), ("Cookie", "a=1")]
            + _pad(pad)
            + [("x-dup", "2"), ("x-gone", "again"), ("Cookie", "b=2"),
               ("x-mid", "m"), ("Cookie", "c=3"), ("x-dup", "3")])
    want = [[k.lower(), v] for k, v in hdrs if k.lower() != "x-gone"]
    for _ in range(3):
        status, _, body = _send(s.listen_port, "/o/t", hdrs)
        assert b" 200 " in status.encode(), status
        assert _client_view(json.loads(body)) == want
    assert "exited on signal" not in s.error_log()


def _scgi_echo(c, _req):
    """SCGI backend: replies with the request's SCGI params as JSON"""
    buf = b""
    while b":" not in buf:
        buf += c.recv(4096)
    n, _, rest = buf.partition(b":")
    need = int(n) + 1
    while len(rest) < need:
        rest += c.recv(4096)
    f = rest[:int(n)].split(b"\0")
    env = {f[i].decode("latin-1"): f[i + 1].decode("latin-1")
           for i in range(0, len(f) - 1, 2)}
    c.sendall(b"Status: 200 OK\r\nContent-Type: application/json\r\n\r\n"
              + json.dumps(env).encode())
    c.shutdown(socket.SHUT_WR)


@pytest.mark.parametrize("pad", [0, 20])
def test_unset_keeps_cookie_lookup(stack, raw_backend, pad):
    """SCGI (like FastCGI and uwsgi) relinks repeated headers in list
    order while headers_in.cookie keeps pointing at the first Cookie.
    After an unset the last Cookie must still be reachable from there,
    so $cookie_c resolves, and the joined Cookie keeps client order."""
    be = raw_backend({"*": _scgi_echo}, proto="raw")
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/c/"},
                        "verdict": {"action": "allow",
                                    "hdr_unset": ["x-gone"]}}]}
    inner = (f"scgi_pass {be.addr}; "
             "add_header X-Cookie-A $cookie_a always; "
             "add_header X-Cookie-C $cookie_c always;")
    s = stack(agents_rules=[rules], loc_blocks=_loc("/c/", inner)).start()
    hdrs = ([("x-gone", "1"), ("Cookie", "a=1")] + _pad(pad)
            + [("Cookie", "b=2"), ("x-mid", "m"), ("Cookie", "c=3")])
    for _ in range(3):
        status, rh, body = _send(s.listen_port, "/c/t", hdrs)
        assert b" 200 " in status.encode(), status
        assert rh.get("x-cookie-a") == "1"
        assert rh.get("x-cookie-c") == "3"
        env = json.loads(body)
        assert "HTTP_X_GONE" not in env
        assert env.get("HTTP_COOKIE") == "a=1; b=2; c=3"
    assert "exited on signal" not in s.error_log()


@pytest.mark.parametrize("pad", [0, 20])
def test_unset_keeps_cookie_lookup_proxied(stack, raw_backend, pad):
    """proxy_pass, unlike SCGI, never relinks the header list, so after
    the unset $cookie_c is read through the chain the module rebuilt
    from headers_in.cookie alone: the last Cookie must still be
    reachable from the first."""
    be = raw_backend({"/": _echo_list})
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/c/"},
                        "verdict": {"action": "allow",
                                    "hdr_unset": ["x-gone"]}}]}
    inner = (f"proxy_pass http://{be.addr}; "
             "add_header X-Cookie-A $cookie_a always; "
             "add_header X-Cookie-C $cookie_c always;")
    s = stack(agents_rules=[rules], loc_blocks=_loc("/c/", inner)).start()
    hdrs = ([("x-gone", "1"), ("Cookie", "a=1")] + _pad(pad)
            + [("Cookie", "b=2"), ("x-mid", "m"), ("Cookie", "c=3")])
    want = [[k.lower(), v] for k, v in hdrs if k != "x-gone"]
    for _ in range(3):
        status, rh, body = _send(s.listen_port, "/c/t", hdrs)
        assert b" 200 " in status.encode(), status
        assert rh.get("x-cookie-a") == "1"
        assert rh.get("x-cookie-c") == "3"
        assert _client_view(json.loads(body)) == want
    assert "exited on signal" not in s.error_log()


def _between(body, a, b):
    return body.split(a, 1)[1].split(b, 1)[0]


# (client headers, unset count or "all", hdr-set too): single part, a
# part boundary, and a list emptied entirely
@pytest.mark.parametrize("nhdr,unset,add", [
    (5, 0, True), (5, 2, True), (5, "all", False), (17, 3, True),
    (18, "all", False), (25, 4, True), (25, "all", False),
    (40, 22, True), (70, 3, True), (150, "all", False)])
def test_subrequest_unset_leaves_parent_headers(stack, raw_backend,
                                                tmp_path, nhdr, unset, add):
    """An inspected SSI subrequest whose verdict unsets and sets headers
    changes its own upstream request only. A second include, created
    from the parent after the first finished, still sees the parent's
    headers as the client sent them; the worker does not crash when the
    subrequest's list empties."""
    be = raw_backend({"/": _echo_list})
    hdrs = [(f"x-h{i:02d}", f"v{i}") for i in range(1, nhdr + 1)]
    if unset == "all":
        names = ["host", "connection"] + [k for k, _ in hdrs]
    else:
        names = [k for k, _ in hdrs[:unset]]
    verdict = {"action": "allow", "hdr_unset": names}
    if add:
        verdict["hdr_set"] = {"x-added": "1"}
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/sec/"},
                        "verdict": verdict}]}
    www = tmp_path / "www" / "page"
    www.mkdir(parents=True)
    (www / "p.html").write_text(
        '<A><!--# include virtual="/sec/a" wait="yes" --></A>'
        '<B><!--# include virtual="/plain/b" --></B>\n')
    loc = (f"location /page/ {{ ssi on; root {tmp_path}/www; }}\n"
           + _loc("/sec/", f"proxy_pass http://{be.addr};")
           + _loc("/plain/", f"proxy_pass http://{be.addr};", xngin=False))
    s = stack(agents_rules=[rules], loc_blocks=loc).start()
    sent = [[k, v] for k, v in hdrs]
    for _ in range(3):
        status, _, body = _send(s.listen_port, "/page/p.html", hdrs)
        assert b" 200 " in status.encode(), status
        body = body.decode()
        sub = _client_view(json.loads(_between(body, "<A>", "</A>")))
        parent = _client_view(json.loads(_between(body, "<B>", "</B>")))
        assert parent == sent, "the subrequest's verdict changed the parent"
        want = [h for h in sent if h[0] not in names]
        if add:
            want.append(["x-added", "1"])
        assert sub == want
    assert "exited on signal" not in s.error_log()


def _echo_list_body(c, req):
    """raw backend route: header lines and body as JSON"""
    c.sendall(http_resp(200, {"Content-Type": "application/json"},
                        json.dumps({"h": _hlist(req.raw),
                                    "body": req.body.decode()})))


# Host and Connection come first, so 18 pads fill the first part; the
# Transfer-Encoding position decides whether its removal empties the
# second part (last) or slides it into the first (first)
@pytest.mark.parametrize("pads,te_at", [(3, "last"), (18, "last"),
                                        (18, "first"), (30, "first"),
                                        (70, "first"), (150, "last")])
def test_push_after_unset_trims_parts(stack, raw_backend, pads, te_at):
    """A req-body rewrite adds Content-Length before it unsets
    Transfer-Encoding, so the removal also slides the header just pushed
    onto the tail and trims the parts it empties: upstream gets the new
    Content-Length, the pads in order and no Transfer-Encoding."""
    be = raw_backend({"/": _echo_list_body})
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/rb/"},
                        "verdict": {"action": "allow",
                                    "req_body": "REPLACED"}}]}
    inner = ("xngin_body_inspect on; xngin_body_max 16k; "
             "xngin_body_replace on; "
             "add_header X-CL $http_content_length always; "
             f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules], loc_blocks=_loc("/rb/", inner)).start()
    pad = _pad(pads)
    te = [("Transfer-Encoding", "chunked")]
    hdrs = te + pad if te_at == "first" else pad + te
    lines = "".join(f"{k}: {v}\r\n" for k, v in hdrs)
    req = (f"POST /rb/t HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
           f"{lines}\r\n5\r\nhello\r\n0\r\n\r\n").encode()
    for _ in range(3):
        c = socket.create_connection(("127.0.0.1", s.listen_port),
                                     timeout=5)
        c.sendall(req)
        data = b""
        while True:
            d = c.recv(65536)
            if not d:
                break
            data += d
        c.close()
        head, _, body = data.partition(b"\r\n\r\n")
        assert b" 200 " in head.split(b"\r\n", 1)[0], head
        assert b"\r\nX-CL: 8\r\n" in head + b"\r\n", head
        got = json.loads(body)
        assert got["body"] == "REPLACED"
        assert [h for h in got["h"] if h[0].startswith("x-p")] == \
            [[k, v] for k, v in pad]
        assert not [h for h in got["h"] if h[0] == "transfer-encoding"]
    assert "exited on signal" not in s.error_log()


# Host and Connection come first: with 18 or 38 pads x-gone is alone
# in the last part, so its removal empties that part; with 17 or 19 it
# shares its part with other headers
@pytest.mark.parametrize("pads", [17, 18, 19, 38])
def test_chain_push_after_unset_emptied_tail(stack, raw_backend, pads):
    """Step 1 unsets the only header of the list's last part, step 2
    adds a header. The removal leaves the list ending at its new tail:
    step 2's NOTIFY no longer carries the removed header, and the added
    header reaches upstream after the pads."""
    be = raw_backend({"/": _echo_list})
    unset = {"default": {"action": "allow", "hdr_unset": ["x-gone"]},
             "rules": []}
    add = {"default": {"action": "allow", "hdr_set": {"x-added": "1"}},
           "rules": []}
    loc = ("location /ch/ { xngin_enable on; xngin_group s1; "
           "xngin_group s2; xngin_timeout 2s; "
           f"proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[unset, add],
              extra_groups={"s1": [0], "s2": [1]}, loc_blocks=loc).start()
    pad = _pad(pads)
    want = [[k, v] for k, v in pad] + [["x-added", "1"]]
    for _ in range(3):
        status, _, body = _send(s.listen_port, "/ch/t",
                                pad + [("x-gone", "1")])
        assert b" 200 " in status.encode(), status
        assert _client_view(json.loads(body)) == want
    # sync chain: step 2's NOTIFY was in before the response came back
    seen = [h[0] for h in
            s.agents[1].fresh_stats()["last_notify"]["headers"]]
    assert "x-gone" not in seen
    assert [h for h in seen if h.startswith("x-p")] == [k for k, _ in pad]
    assert "exited on signal" not in s.error_log()


def _ssi_page(seen):
    """raw backend route: an SSI page with an inspected include that
    rewrites its body and a plain include after it; the request body it
    received goes to *seen*"""
    def h(c, req):
        seen.append(req.body)
        c.sendall(http_resp(
            200, {"Content-Type": "text/html"},
            b'<A><!--# include virtual="/sec/a" wait="yes" -->'
            b'</A><B><!--# include virtual="/plain/b" --></B>\n'))
    return h


def _dechunk(head, body):
    if b"transfer-encoding: chunked" not in head.lower():
        return body
    out = b""
    while True:
        size, _, body = body.partition(b"\r\n")
        n = int(size, 16)
        if n == 0:
            return out
        out += body[:n]
        body = body[n + 2:]


# pads past 64 headers take the relocation scratch off the stack
@pytest.mark.parametrize("chunked,pads", [(False, 0), (True, 0),
                                          (True, 70)])
def test_subrequest_body_rewrite_leaves_parent_body(stack, raw_backend,
                                                    chunked, pads):
    """A subrequest starts with its parent's request body object. A
    req-body rewrite on an inspected SSI include replaces the include's
    body only: the parent's upstream got the client's body, and the
    include created after the rewrite still sends the client's body,
    framed for the client's length."""
    seen = []
    be = raw_backend({"/": _echo_list_body, "/page/": _ssi_page(seen)})
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/sec/"},
                        "verdict": {"action": "allow",
                                    "req_body": "REPLACED"}}]}
    loc = (f"location /page/ {{ ssi on; proxy_pass http://{be.addr}; }}\n"
           + _loc("/sec/", "xngin_body_replace on; "
                  f"proxy_pass http://{be.addr};")
           + _loc("/plain/", f"proxy_pass http://{be.addr};", xngin=False))
    s = stack(agents_rules=[rules], loc_blocks=loc).start()
    if chunked:
        framing, payload = "Transfer-Encoding: chunked", \
            "5\r\nhello\r\n0\r\n\r\n"
    else:
        framing, payload = "Content-Length: 5", "hello"
    pad = "".join(f"{k}: {v}\r\n" for k, v in _pad(pads))
    req = (f"POST /page/p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
           f"{pad}{framing}\r\n\r\n{payload}").encode()
    for _ in range(3):
        c = socket.create_connection(("127.0.0.1", s.listen_port),
                                     timeout=5)
        c.sendall(req)
        data = b""
        while True:
            d = c.recv(65536)
            if not d:
                break
            data += d
        c.close()
        head, _, body = data.partition(b"\r\n\r\n")
        assert b" 200 " in head.split(b"\r\n", 1)[0], head
        body = _dechunk(head, body).decode()
        sub = json.loads(_between(body, "<A>", "</A>"))
        sib = json.loads(_between(body, "<B>", "</B>"))
        assert seen.pop() == b"hello"
        assert sub["body"] == "REPLACED"
        assert ["content-length", "8"] in sub["h"]
        assert not [h for h in sub["h"] if h[0] == "transfer-encoding"]
        assert sib["body"] == "hello", "the include rewrote the parent's body"
        assert ["content-length", "5"] in sib["h"]
        assert not [h for h in sib["h"] if h[0] == "transfer-encoding"]
    assert "exited on signal" not in s.error_log()


def _scgi_env(c):
    buf = b""
    while b":" not in buf:
        buf += c.recv(4096)
    n, _, rest = buf.partition(b":")
    need = int(n) + 1
    while len(rest) < need:
        rest += c.recv(4096)
    f = rest[:int(n)].split(b"\0")
    return {f[i].decode("latin-1"): f[i + 1].decode("latin-1")
            for i in range(0, len(f) - 1, 2)}


def _scgi_ssi(c, _req):
    """SCGI backend: /page/ answers an SSI page with an inspected and a
    plain include, anything else its SCGI params as JSON"""
    env = _scgi_env(c)
    if env.get("DOCUMENT_URI", "").startswith("/page/"):
        out = (b'<A><!--# include virtual="/sec/a" wait="yes" --></A>'
               b'<B><!--# include virtual="/plain/b" --></B>\n')
        ctype = b"text/html"
    else:
        out = json.dumps(env).encode()
        ctype = b"application/json"
    c.sendall(b"Status: 200 OK\r\nContent-Type: " + ctype + b"\r\n\r\n"
              + out)
    c.shutdown(socket.SHUT_WR)


@pytest.mark.parametrize("pad", [0, 20, 70])
def test_subrequest_unset_after_parent_linked(stack, raw_backend, pad):
    """The parent's scgi_pass links its repeated headers before the SSI
    includes exist, so the includes start with every ->next set. The
    inspected include's unset keeps those chains on its own copy: its
    SCGI request joins every remaining Cookie in client order, and the
    plain include still sees the parent's headers."""
    be = raw_backend({"*": _scgi_ssi}, proto="raw")
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/sec/"},
                        "verdict": {"action": "allow",
                                    "hdr_unset": ["x-gone"]}}]}
    sp = f"scgi_param DOCUMENT_URI $uri; scgi_pass {be.addr};"
    loc = (f"location /page/ {{ ssi on; {sp} }}\n"
           + _loc("/sec/", sp) + _loc("/plain/", sp, xngin=False))
    s = stack(agents_rules=[rules], loc_blocks=loc).start()
    hdrs = ([("x-gone", "1"), ("Cookie", "a=1"), ("x-dup", "1")]
            + _pad(pad)
            + [("Cookie", "b=2"), ("x-gone", "2"), ("x-dup", "2"),
               ("Cookie", "c=3")])
    for _ in range(3):
        status, _, body = _send(s.listen_port, "/page/p", hdrs)
        assert b" 200 " in status.encode(), status
        body = body.decode()
        assert "<A>" in body, (status, body)
        sub = json.loads(_between(body, "<A>", "</A>"))
        sib = json.loads(_between(body, "<B>", "</B>"))
        assert "HTTP_X_GONE" not in sub
        assert sub.get("HTTP_COOKIE") == "a=1; b=2; c=3"
        assert sub.get("HTTP_X_DUP") == "1, 2"
        assert sib.get("HTTP_X_GONE") == "1, 2"
        assert sib.get("HTTP_COOKIE") == "a=1; b=2; c=3"
    assert "exited on signal" not in s.error_log()
