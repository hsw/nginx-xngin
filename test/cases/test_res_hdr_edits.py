"""Agent response-header edits against the response the client gets:
framing headers stay the engine's, an unset removes only the header it
names, and a status-only response deny carries none of the upstream's
headers.
"""

import socket
import time

import pytest

import stacklib
from resp_path_util import (http_resp, raw_backend, raw_exchange,  # noqa: F401
                            repl_agent_cmd, req_notifies, res_notifies,
                            rules, slow_handler, split_responses, xloc)


def _read_until_eof(sock, timeout):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return bytes(buf)
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except socket.timeout:
            return bytes(buf)
        except ConnectionResetError:
            return bytes(buf)
        if not d:
            return bytes(buf)
        buf.extend(d)


def _pipelined(port, path):
    """GET `path` then GET /u/plain on one keep-alive connection"""
    c = socket.create_connection(("127.0.0.1", port), timeout=3)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"
              f"GET /u/plain HTTP/1.1\r\nHost: x\r\n"
              f"Connection: close\r\n\r\n".encode())
    buf = _read_until_eof(c, 3.0)
    c.close()
    return split_responses(buf)


def _assert_framing(resps, tail):
    assert resps, tail[:200]
    for _, hdrs, _ in resps:
        assert not ("content-length" in hdrs
                    and "transfer-encoding" in hdrs), hdrs
        assert len(hdrs.get("transfer-encoding", [])) <= 1, hdrs
        assert hdrs.get("content-length") in (None, ["9"]), hdrs
    assert [(st, body) for st, _, body in resps] == \
        [(200, b"upstream\n")] * 2 and not tail, (resps, tail[:60])


# ------------------------------------------------ framing headers

_FRAMING = {"cl": {"content-length": "3"},
            "te": {"transfer-encoding": "chunked"},
            "mixed": {"Content-Length": "3",
                      "Transfer-Encoding": "chunked",
                      "x-kept": "yes"}}


def _framing_stack(stack, resp, verdict_side, cache=False):
    """`/u/<hdr>` answers with res-hdr-set `_FRAMING[hdr]`, from the
    request verdict or from the response verdict"""
    up = stacklib.free_port()
    upstream = (f"server {{ listen 127.0.0.1:{up}; location / {{ "
                f"return 200 \"upstream\\n\"; }} }}\n")
    req, res = [], []
    for k, v in _FRAMING.items():
        rule = {"match": {"uri_contains": f"/u/{k}"},
                "verdict": {"action": "allow", "res_hdr_set": v}}
        if cache:
            rule["verdict"]["cache_ttl"] = 60
        (req if verdict_side == "request" else res).append(rule)
    dflt = {"action": "allow"}
    if cache:
        dflt["cache_ttl"] = 60
    r = rules(req_rules=req, res_rules=res, default=dflt)
    extra = "xngin_cache_key $uri; " if cache else ""
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_response {resp}; {extra}"
           f"proxy_pass http://127.0.0.1:{up}/; }}\n")
    main = "xngin_cache_zone vc:1m;\n" if cache else ""
    return stack(agents_rules=[r], server_blocks=upstream,
                 loc_blocks=loc, main_extra=main).start()


@pytest.mark.parametrize("resp", ["off", "on"])
@pytest.mark.parametrize("hdr", ["cl", "te", "mixed"])
def test_res_hdr_set_framing_from_request_verdict(stack, hdr, resp):
    """A request verdict's res-hdr-set of Content-Length or
    Transfer-Encoding is ignored on a held (`on`) and a non-held (`off`)
    response: two pipelined responses both parse with the real body,
    and CL and TE never appear together. Other names still apply."""
    s = _framing_stack(stack, resp, "request")
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    if hdr == "mixed":
        assert resps[0][1].get("x-kept") == ["yes"], resps[0][1]
    assert "ignoring agent res-hdr-set of framing header" in s.error_log()


@pytest.mark.parametrize("hdr", ["cl", "te", "mixed"])
def test_res_hdr_set_framing_from_response_verdict(stack, hdr):
    """The same names from a response verdict on a held response"""
    s = _framing_stack(stack, "on", "response")
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    if hdr == "mixed":
        assert resps[0][1].get("x-kept") == ["yes"], resps[0][1]


@pytest.mark.parametrize("resp", ["off", "on"])
@pytest.mark.parametrize("hdr", ["cl", "te"])
def test_res_hdr_set_framing_cached_replay(stack, hdr, resp):
    """A cached request verdict replays its res-hdr-set without an
    agent round-trip: the framing names stay ignored on the hit"""
    s = _framing_stack(stack, resp, "request", cache=True)
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    n0 = req_notifies(s.agents[0].fresh_stats())
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    # both requests were cache hits: no request NOTIFY (a held
    # response still sends its http-response NOTIFY)
    assert req_notifies(s.agents[0].fresh_stats()) == n0


# ------------------------------------------ unset of a slot header

_VALIDATORS = {"ETag": '"v1"',
               "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
               "Cache-Control": "max-age=60",
               "Link": "</style.css>; rel=preload",
               "Accept-Ranges": "bytes",
               "Content-Type": "text/plain"}


def _unset_stack(stack, raw_backend):
    be = raw_backend({"/": http_resp(200, _VALIDATORS, b"payload\n")})
    names = ["date", "link", "cache-control", "content-range",
             "accept-ranges", "ETag", "last-modified"]
    r = rules(req_rules=[
        {"match": {"uri_contains": f"/u/{n.lower()}"},
         "verdict": {"action": "allow", "res_hdr_unset": [n]}}
        for n in names])
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; proxy_pass http://{be.addr}/; }}\n")
    return stack(agents_rules=[r], loc_blocks=loc).start()


def _wire(port, path):
    wire, _, _ = raw_exchange(port, (
        f"GET {path} HTTP/1.1\r\nHost: x\r\n"
        f"Connection: close\r\n\r\n").encode())
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 200, wire[:300]
    return resps[0][1]


@pytest.mark.parametrize("name", ["date", "link", "cache-control",
                                  "content-range", "accept-ranges"])
def test_res_hdr_unset_keeps_validators(stack, raw_backend, name):
    """Unsetting a header whose name is as long as ETag (date, link) or
    Last-Modified (cache-control, content-range, accept-ranges) removes
    that header only: both validators stay"""
    s = _unset_stack(stack, raw_backend)
    h = _wire(s.listen_port, f"/u/{name}")
    assert name not in h, h
    assert h.get("etag") == ['"v1"'], h
    assert h.get("last-modified") == [_VALIDATORS["Last-Modified"]], h


def test_res_hdr_unset_etag(stack, raw_backend):
    """control: unset ETag (any case) drops ETag, keeps Last-Modified"""
    s = _unset_stack(stack, raw_backend)
    h = _wire(s.listen_port, "/u/etag")
    assert "etag" not in h, h
    assert h.get("last-modified") == [_VALIDATORS["Last-Modified"]], h


def test_res_hdr_unset_last_modified(stack, raw_backend):
    """control: unset last-modified drops Last-Modified, keeps ETag"""
    s = _unset_stack(stack, raw_backend)
    h = _wire(s.listen_port, "/u/last-modified")
    assert "last-modified" not in h, h
    assert h.get("etag") == ['"v1"'], h


# --------------------------------- set of an upstream-passed header

# 25 upstream headers: the list nginx copies them to holds 20 per part,
# so the last five sit in its second part: entity headers a replacement
# scrubs, a 12-byte name (the length of Content-Type) and, last, the
# one the two-part test's res-hdr-unset removes
LONG_LIST = ([(f"X-H-{i:02d}", f"v{i}") for i in range(21)]
             + [("ETag", '"e1"'), ("Set-Cookie", "a=1"),
                ("X-Twelve-Hdr", "t"), ("X-H-Last", "gone")])


def _set_stack(stack, raw_backend, side, up_hdrs, res_hdr_set):
    """`/u/x` proxies a raw upstream sending `up_hdrs`; the request
    verdict (side "request", response not held) or the verdict on the
    held response (side "response") carries `res_hdr_set`"""
    be = raw_backend({"/": http_resp(200, up_hdrs, b"payload\n")})
    rule = [{"match": {"uri_contains": "/u/x"},
             "verdict": {"action": "allow", "res_hdr_set": res_hdr_set}}]
    r = (rules(req_rules=rule) if side == "request"
         else rules(res_rules=rule))
    resp = "off" if side == "request" else "on"
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_response {resp}; "
           f"proxy_pass http://{be.addr}/; }}\n")
    return stack(agents_rules=[r], loc_blocks=loc).start()


def _wire_head(port, path):
    wire, _, _ = raw_exchange(port, (
        f"GET {path} HTTP/1.1\r\nHost: x\r\n"
        f"Connection: close\r\n\r\n").encode())
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 200, wire[:300]
    assert resps[0][2] == b"payload\n", resps[0]
    return wire.partition(b"\r\n\r\n")[0], resps[0][1]


@pytest.mark.parametrize("side", ["request", "response"])
def test_res_hdr_set_replaces_upstream_header(stack, raw_backend, side):
    """A res-hdr-set of a header the upstream passed (one copy) replaces
    its value in place: one header on the wire, under the upstream's
    spelling of the name, with the verdict's value"""
    s = _set_stack(stack, raw_backend, side,
                   {"X-A": "old", "X-B": "kept"}, {"x-a": "new"})
    head, h = _wire_head(s.listen_port, "/u/x")
    assert h.get("x-a") == ["new"], h
    assert h.get("x-b") == ["kept"], h
    # replaced in place, not a pushed entry under the agent's name
    assert b"\r\nX-A: new\r\n" in head + b"\r\n", head


@pytest.mark.parametrize("side", ["request", "response"])
def test_res_hdr_set_replaces_header_in_second_list_part(stack, raw_backend,
                                                         side):
    """Over 20 upstream headers the list walk crosses into the second
    part: the set replaces the 24th header there, every other header
    keeps its upstream value"""
    s = _set_stack(stack, raw_backend, side, dict(LONG_LIST),
                   {"x-twelve-hdr": "new"})
    head, h = _wire_head(s.listen_port, "/u/x")
    assert h.get("x-twelve-hdr") == ["new"], h
    assert b"\r\nX-Twelve-Hdr: new\r\n" in head + b"\r\n", head
    for k, v in LONG_LIST:
        if k != "X-Twelve-Hdr":
            assert h.get(k.lower()) == [v], (k, h)


def _wire_headers(buf):
    """(status line, [(name, value)] in wire order less Server/Date)"""
    head = buf.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    hs = [tuple(x.strip() for x in ln.split(":", 1)) for ln in head[1:]]
    return head[0], [h for h in hs if h[0].lower() not in ("server",
                                                           "date")]


def test_res_hdr_ops_over_two_part_header_list(stack, raw_backend):
    """res-hdr-set Content-Type (which blanks list entries of that name)
    and res-hdr-unset of the upstream's last header walk the whole
    two-part list; a res-body replacement's entity scrub does too.
    Exact client headers, in order: /set has the new type and every
    upstream header but the unset one; /repl has none of the
    representation headers (type, ETag, Set-Cookie) and the rest"""
    hdrs = dict(LONG_LIST, **{"Content-Type": "text/plain"})
    be = raw_backend({"/set": http_resp(200, hdrs, b"hello"),
                      "/repl": http_resp(200, hdrs, b"hello")})
    blocks = (xloc("/set", f"proxy_pass http://{be.addr};")
              + xloc("/repl", f"proxy_pass http://{be.addr};"))
    r = {"default": {"action": "allow"},
         "res_default": {"action": "allow"},
         "res_rules": [
             {"match": {"uri_contains": "/set"},
              "verdict": {"action": "allow",
                          "res_hdr_set": {"Content-Type": "text/x-edited"},
                          "res_hdr_unset": ["X-H-Last"]}},
             {"match": {"uri_contains": "/repl"},
              "verdict": {"action": "allow", "res_body": "REPL"}}]}
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    req = b"GET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"

    buf, _, _ = raw_exchange(s.listen_port, req % b"/set")
    assert _wire_headers(buf) == ("HTTP/1.1 200 OK", [
        ("Content-Type", "text/x-edited"), ("Content-Length", "5"),
        ("Connection", "close")] + LONG_LIST[:-1]), buf[:1200]
    assert buf.endswith(b"\r\n\r\nhello"), buf[-80:]

    scrubbed = ("etag", "set-cookie")
    buf, _, _ = raw_exchange(s.listen_port, req % b"/repl")
    assert _wire_headers(buf) == ("HTTP/1.1 200 OK", [
        ("Content-Length", "4"), ("Connection", "close")]
        + [h for h in LONG_LIST if h[0].lower() not in scrubbed]), \
        buf[:1200]
    assert buf.endswith(b"\r\n\r\nREPL"), buf[-80:]


def test_res_hdr_unset_cached_replay(stack, raw_backend):
    """A cached allow verdict replays its res-hdr-unset names (and its
    set) on the hit: both requests lack the unset headers, and only the
    first one reached the agent"""
    be = raw_backend({"/": http_resp(200, {"X-Backend-Tag": "b1",
                                           "X-Internal": "i1",
                                           "X-Kept": "k1"},
                                     b"payload\n")})
    r = rules(default={"action": "allow", "cache_ttl": 60,
                       "res_hdr_set": {"x-agent": "a1"},
                       "res_hdr_unset": ["x-backend-tag", "X-Internal"]})
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_cache_key $uri; "
           f"proxy_pass http://{be.addr}/; }}\n")
    s = stack(agents_rules=[r], loc_blocks=loc,
              main_extra="xngin_cache_zone vc:1m;\n").start()
    for _ in range(2):
        _, h = _wire_head(s.listen_port, "/u/x")
        assert "x-backend-tag" not in h and "x-internal" not in h, h
        assert h.get("x-kept") == ["k1"], h
        assert h.get("x-agent") == ["a1"], h
    assert "cache=hit" in s.wait_log("cache=hit")
    assert s.agents[0].fresh_stats()["notifies"] == 1


# ------------------------------------- status-only response deny

_UP_HDRS = {"Content-Type": "application/json",
            "X-Upstream-Secret": "s3cr3t",
            "Set-Cookie": "sid=LEAK; Path=/",
            "ETag": '"v1"',
            "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
            "Server": "upstream-server"}


def _get(path):
    return (f"GET {path} HTTP/1.1\r\nHost: example.test\r\n"
            f"Connection: close\r\n\r\n").encode()


def _deny_rules(body=None):
    d = {"action": "deny", "status": 403,
         "res_hdr_set": {"X-Verdict": "res"}}
    if body is not None:
        d["body"] = body
    return rules(res_default=d,
                 default={"action": "allow",
                          "res_hdr_set": {"X-Req-Verdict": "req"}})


@pytest.mark.parametrize("body", [None, "BLOCKED\n"])
def test_response_deny_verdict_headers(stack, raw_backend, body):
    """A response deny, with or without a body (the status goes to
    nginx's error page), carries none of the upstream's headers, only
    the res-hdr-set of its own verdict and of the request verdict."""
    be = raw_backend({"/rd": http_resp(200, _UP_HDRS, b'{"secret": 1}\n')})
    s = stack(agents_rules=[_deny_rules(body)],
              loc_blocks=xloc("= /rd", f"proxy_pass http://{be.addr};")
              ).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/rd"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 403, wire[:300]
    h = resps[0][1]
    assert h.get("x-verdict") == ["res"], wire[:400]
    assert h.get("x-req-verdict") == ["req"], wire[:400]
    for n in ("x-upstream-secret", "set-cookie", "etag", "last-modified"):
        assert n not in h, wire[:400]
    assert h.get("server") != ["upstream-server"], wire[:400]
    if body is None:
        assert h.get("content-type") == ["text/html"], wire[:400]
        assert b"403 Forbidden" in resps[0][2]
    else:
        assert resps[0][2] == body.encode()


def test_response_deny_nobody_error_page(stack, raw_backend):
    """A status-only response deny handed to an error_page location:
    the page carries none of the upstream's headers, only the deny's
    own res-hdr-set"""
    be = raw_backend({"/rd": http_resp(200, _UP_HDRS, b'{"secret": 1}\n')})
    loc = xloc("= /rd", f"proxy_pass http://{be.addr};",
               extra="error_page 403 /denied.html;")
    loc += "location = /denied.html { internal; return 200 \"denied\\n\"; }\n"
    s = stack(agents_rules=[_deny_rules()], loc_blocks=loc).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/rd"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 403, wire[:300]
    h = resps[0][1]
    assert resps[0][2] == b"denied\n", wire[:400]
    for n in ("x-upstream-secret", "set-cookie", "etag", "last-modified"):
        assert n not in h, wire[:400]
    # the deny's own res-hdr-set follows the hop
    assert h.get("x-verdict") == ["res"], wire[:400]


def test_response_deny_nobody_early_live_upstream(stack, raw_backend):
    """An early status-only deny while the upstream is still sending:
    the page carries none of the upstream's headers, and the pipelined
    next request is answered after it"""
    total, pieces = 400000, 8
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"X-Upstream-Secret: s3cr3t\r\nSet-Cookie: sid=LEAK\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    be = raw_backend({"/ed": slow_handler(
        head, [b"z" * (total // pieces)] * pieces, 0.2)})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    blocks += "location = /next { return 200 \"next\\n\"; }\n"
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "deny", "status": 403,
                                      "res_hdr_set": {"X-Verdict": "res"}}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\n\r\n"
              b"GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    buf = _read_until_eof(c, 5.0)
    c.close()
    assert b"zzzz" not in buf
    resps, tail = split_responses(buf)
    assert [x[0] for x in resps] == [403, 200] and not tail, \
        (resps, tail[:60])
    h = resps[0][1]
    assert "x-upstream-secret" not in h and "set-cookie" not in h, h
    assert h.get("x-verdict") == ["res"], h


def test_response_redirect_drops_upstream_headers(stack, raw_backend):
    """A response redirect answers with its own 3xx and Location: none
    of the upstream's headers, only the res-hdr-set of the redirect
    verdict and of the request verdict"""
    be = raw_backend({"/rd": http_resp(200, _UP_HDRS, b'{"secret": 1}\n')})
    r = rules(res_default={"action": "redirect", "status": 302,
                           "location": "/elsewhere",
                           "res_hdr_set": {"X-Verdict": "res"}},
              default={"action": "allow",
                       "res_hdr_set": {"X-Req-Verdict": "req"}})
    s = stack(agents_rules=[r],
              loc_blocks=xloc("= /rd", f"proxy_pass http://{be.addr};")
              ).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/rd"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 302, wire[:300]
    h = resps[0][1]
    loc = h.get("location", [])
    assert len(loc) == 1 and loc[0].endswith("/elsewhere"), wire[:400]
    assert h.get("x-verdict") == ["res"], wire[:400]
    assert h.get("x-req-verdict") == ["req"], wire[:400]
    for n in ("x-upstream-secret", "set-cookie", "etag", "last-modified"):
        assert n not in h, wire[:400]
    assert h.get("server") != ["upstream-server"], wire[:400]


def _fail_close_loc(be, how):
    """a held location whose response gets the fail-close 503: the
    agent never answers (timer), or the declared length is over
    xngin_res_body_max under xngin_res_oversize fail (header filter)"""
    loc = xloc("= /rd", f"proxy_pass http://{be.addr};",
               extra="xngin_fail close;",
               timeout="300ms" if how == "timeout" else "2s")
    if how == "oversize":
        loc = loc.replace("xngin_res_body_max 64k;",
                          "xngin_res_body_max 4; xngin_res_oversize fail;")
    return loc


@pytest.mark.parametrize("how", ["timeout", "oversize"])
def test_fail_close_503_drops_upstream_headers(stack, raw_backend, how):
    """The fail-close 503 is nginx's own answer: none of the upstream's
    headers, Set-Cookie and internal ones included; the request
    verdict's res-hdr-set still applies"""
    be = raw_backend({"/rd": http_resp(200, _UP_HDRS, b'{"secret": 1}\n')})
    r = rules(res_rules=[{"match": {}, "behavior": {"drop": True},
                          "verdict": {"action": "allow"}}],
              default={"action": "allow",
                       "res_hdr_set": {"X-Req-Verdict": "req"}})
    s = stack(agents_rules=[r], loc_blocks=_fail_close_loc(be, how)).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/rd"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 503, wire[:300]
    h = resps[0][1]
    assert resps[0][2] == b"503 Service Unavailable\n", wire[:400]
    assert h.get("x-req-verdict") == ["req"], wire[:400]
    for n in ("x-upstream-secret", "set-cookie", "etag", "last-modified"):
        assert n not in h, wire[:400]
    assert h.get("server") != ["upstream-server"], wire[:400]
    # the oversize 503 comes from the header filter, before any
    # http-response NOTIFY; the timeout one after it
    res = res_notifies(s.agents[0].fresh_stats())
    assert (res == 0) == (how == "oversize"), res


def test_fail_close_503_after_failed_replacement(stack, raw_backend,
                                                 tmp_path):
    """A streamed replacement runs over xngin_res_body_max: the 503 in
    its place carries neither the upstream's headers nor the
    replacement verdict's res-hdr-set"""
    be = raw_backend({"/rp": http_resp(200, _UP_HDRS, b"original\n")})
    blocks = xloc("/rp", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail close;").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 64;")
    agent = repl_agent_cmd(tmp_path, "last", 10, 20,
                           res_hdr_set={"X-Verdict": "res"})
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=agent).start()
    wire, _, _ = raw_exchange(s.listen_port, _get("/rp"))
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 503, wire[:300]
    h = resps[0][1]
    assert resps[0][2] == b"503 Service Unavailable\n", wire[:400]
    for n in ("x-upstream-secret", "x-verdict", "set-cookie", "etag"):
        assert n not in h, wire[:400]


# ------------------------------------------- malformed header names

@pytest.mark.parametrize("name", ["Content-Length ", "Transfer-Encoding\t",
                                  " content-length", "X-Bad Name",
                                  "X-Bad\x01", "X-Bad(paren)",
                                  "X-Bad\x7f", "X-Bad\xc3\xa9"])
@pytest.mark.parametrize("resp", ["off", "on"])
def test_res_hdr_set_drops_non_token_names(stack, name, resp):
    """A res-hdr-set name that is not an RFC 9110 token (whitespace,
    controls, separators, non-ASCII) never reaches the wire, so a
    lookalike of a framing name can't slip past the framing check;
    valid names of the same verdict still apply"""
    up = stacklib.free_port()
    upstream = (f"server {{ listen 127.0.0.1:{up}; location / {{ "
                f"return 200 \"upstream\\n\"; }} }}\n")
    r = rules(req_rules=[{"match": {"uri_contains": "/u/x"}, "verdict": {
        "action": "allow", "res_hdr_set": {name: "3", "x-kept": "yes"}}}])
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_response {resp}; "
           f"proxy_pass http://127.0.0.1:{up}/; }}\n")
    s = stack(agents_rules=[r], server_blocks=upstream,
              loc_blocks=loc).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /u/x HTTP/1.1\r\nHost: x\r\n\r\n"
              b"GET /u/plain HTTP/1.1\r\nHost: x\r\n"
              b"Connection: close\r\n\r\n")
    buf = _read_until_eof(c, 3.0)
    c.close()
    head = buf.partition(b"\r\n\r\n")[0]
    assert name.encode("utf-8") not in head, head
    resps, tail = split_responses(buf)
    _assert_framing(resps, tail)
    assert resps[0][1].get("x-kept") == ["yes"], resps[0][1]
    log = s.error_log()
    assert "invalid name" in log
    # the warning shows the name with controls replaced
    assert "\x01" not in log and "\x7f" not in log and "\t" not in log
