"""Replacement responses keep upstream headers (issue item 5: RP-7,
RP-8, RP-16, RP-20 charset residual).

A response deny, a fail-close 503 and a res-body replace the body but
leave headers_out as the upstream set it: Content-Encoding on a
plaintext body, Set-Cookie / Cache-Control: public / Content-Disposition
on a block page, upstream trailers appended to it.
"""

import http.client

import pytest

import stacklib
from resp_path_util import (chunk, http_resp, raw_backend,  # noqa: F401
                            raw_exchange, repl_agent_cmd, rules,
                            slow_handler, xloc)

DENY = {"action": "deny", "status": 403, "body": "BLOCKED\n"}
DROP = [{"match": {}, "behavior": {"drop": True},
         "verdict": {"action": "allow"}}]


def _get(s, path, headers=None):
    """GET without any content decoding: (status, headers, body)."""
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    hdrs = {}
    for k, v in r.getheaders():
        hdrs.setdefault(k.lower(), []).append(v)
    c.close()
    return r.status, hdrs, body


def _gzip_stack(stack, rules_, timeout="2s"):
    # echo backend: /gzip and /ce-list answer Content-Encoding: gzip
    blocks = (xloc("= /gzip", "proxy_pass http://backend;",
                   timeout=timeout)
              + xloc("= /ce-list", "proxy_pass http://backend;",
                     timeout=timeout))
    return stack(agents_rules=[rules_], loc_blocks=blocks).start()


def test_deny_drops_content_encoding(stack):
    """Item 5 / RP-7: a response deny on a gzip upstream. After the fix:
    the plaintext block page carries no Content-Encoding."""
    s = _gzip_stack(stack, rules(res_default=DENY))
    st, h, body = _get(s, "/gzip")
    assert st == 403 and body == b"BLOCKED\n"
    assert "content-encoding" not in h, h


def test_fail_close_503_drops_content_encoding(stack):
    """Item 5 / RP-7: verdict timeout under fail close on a gzip
    upstream. After the fix: the plaintext 503 has no Content-Encoding."""
    s = _gzip_stack(stack, rules(res_rules=DROP), timeout="300ms")
    st, h, body = _get(s, "/gzip")
    assert st == 503
    assert "content-encoding" not in h, (h, body)


def test_fail_close_503_drops_replacement_content_encoding(
        stack, raw_backend, tmp_path):
    """the verdict streams a replacement it declares gzip, which then
    runs over xngin_res_body_max: the plaintext fail-close 503 in its
    place carries none of the replacement's representation headers"""
    be = raw_backend({"/rp": http_resp(
        200, {"Content-Type": "text/plain"}, b"original\n")})
    blocks = xloc("/rp", f"proxy_pass http://{be.addr};",
                  extra="xngin_fail close;").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 64;")
    agent = repl_agent_cmd(tmp_path, "last", 10, 20,
                           res_hdr_set={"Content-Encoding": "gzip"})
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              go_agent=agent).start()
    st, h, body = _get(s, "/rp")
    assert st == 503 and body == b"503 Service Unavailable\n", (st, body)
    assert "content-encoding" not in h, h


def test_res_body_drops_content_encoding(stack):
    """Item 5 / RP-7: allow + res-body on a gzip upstream. After the fix:
    the plaintext replacement has no Content-Encoding."""
    s = _gzip_stack(stack, rules(res_default={"action": "allow",
                                              "res_body": "REPLACED\n"}))
    st, h, body = _get(s, "/gzip")
    assert st == 200 and body == b"REPLACED\n"
    assert "content-encoding" not in h, h


def test_undecodable_deny_drops_content_encoding(stack):
    """Item 5 / RP-7 (XNAP v2): an undecodable stacked
    `Content-Encoding: gzip, gzip` trips the agent's res_undecodable
    policy — the plaintext deny page does not carry the rejected
    encoding."""
    s = _gzip_stack(stack, rules(
        res_undecodable={"action": "deny", "status": 403,
                         "body": "BLOCKED\n"}))
    st, h, body = _get(s, "/ce-list")
    assert st == 403 and body == b"BLOCKED\n"
    assert "content-encoding" not in h, (h, body)


def test_deny_drops_upstream_entity_headers(stack, raw_backend):
    """Item 5 / RP-8: a response deny keeps the upstream Set-Cookie,
    `Cache-Control: public`, Content-Disposition and Content-Type. After
    the fix: the block page has none of them."""
    be = raw_backend({"/doc": http_resp(200, {
        "Content-Type": "application/pdf",
        "Set-Cookie": "sid=LEAK; Path=/",
        "Cache-Control": "public, max-age=86400",
        "Content-Disposition": 'attachment; filename="secret.pdf"',
    }, b"%PDF-1.4 secret\n")})
    blocks = xloc("/doc", f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules(res_default=DENY)],
              loc_blocks=blocks).start()
    st, h, body = _get(s, "/doc")
    assert st == 403 and body == b"BLOCKED\n"
    assert "set-cookie" not in h, h
    assert "content-disposition" not in h, h
    assert "public" not in ",".join(h.get("cache-control", [])), h
    assert h.get("content-type") != ["application/pdf"], h


@pytest.mark.skipif(not stacklib.HAVE_PROXY_TRAILERS,
                    reason="no proxy_pass_trailers in this server")
def test_deny_drops_upstream_trailers(stack, raw_backend):
    """Item 5 / RP-16: with proxy_pass_trailers on, a response deny ends
    with the upstream trailers (X-Secret). After the fix: no upstream
    trailers on the block page."""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\nTrailer: X-Secret\r\n"
            b"Connection: close\r\n\r\n")
    be = raw_backend({"/tr": slow_handler(head, [
        chunk(b"payload\n") + b"0\r\nX-Secret: s3cr3t-token\r\n\r\n"], 0)})
    blocks = xloc("/tr", f"proxy_pass_trailers on; proxy_http_version 1.1; "
                         f"proxy_set_header TE trailers; "
                         f"proxy_pass http://{be.addr};")
    s = stack(agents_rules=[rules(res_default=DENY)],
              loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(
        s.listen_port, b"GET /tr HTTP/1.1\r\nHost: example.test\r\n"
                       b"TE: trailers\r\nConnection: close\r\n\r\n")
    assert wire.startswith(b"HTTP/1.1 403"), wire[:80]
    assert b"BLOCKED" in wire
    assert b"s3cr3t-token" not in wire, wire


def test_deny_content_type_drops_upstream_charset(stack, raw_backend):
    """Item 5 / RP-20 residual: a deny content-type set through the
    dedicated slot keeps the upstream charset. After the fix: exactly
    the agent's `text/plain; charset=utf-8`."""
    be = raw_backend({"/cs": http_resp(200, {
        "Content-Type": "application/json; charset=iso-8859-1"},
        b'{"a": 1}\n')})
    blocks = xloc("/cs", f"proxy_pass http://{be.addr};")
    deny = dict(DENY, content_type="text/plain; charset=utf-8")
    s = stack(agents_rules=[rules(res_default=deny)],
              loc_blocks=blocks).start()
    st, h, body = _get(s, "/cs")
    assert st == 403 and body == b"BLOCKED\n"
    assert h.get("content-type") == ["text/plain; charset=utf-8"], h
