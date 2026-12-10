"""content-encoding in the request and response NOTIFY under header filters.

XNAP v2: BODY frames carry the wire bytes and the agent decodes them per
the `content-encoding` entries of the NOTIFY `headers` KVL (SPEC 4.5).
`xngin_header_include` / `xngin_header_exclude` must not hide the coding:
without it the agent takes compressed bytes for plaintext and its body
rules never match. The same holds for a coded request body in a location
with `xngin_body_inspect on`; without body inspection the request NOTIFY
follows the filters as configured. The `req-headers` copy inside the
response NOTIFY always keeps the plain filter.

The request-side tests check what reaches the agent (the header and the
coded bytes), not a body-rule verdict: no shipped agent decodes request
bodies yet.
"""

import gzip
import http.client

from resp_path_util import (http_resp, raw_backend, raw_exchange,  # noqa
                            rules, wait_stat, xloc)

PHRASE = b"CE-FILTER-SECRET-PHRASE"
GZ = gzip.compress(b"<html>" + PHRASE + b"</html>\n")


def _req(s, path, headers=None, method="GET", body=None, chunked=False):
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    if chunked:
        # a bytes body goes out with Content-Length; an iterable has no
        # length, so it goes out chunked
        body = iter([body])
    c.request(method, path, body=body, headers=headers or {},
              encode_chunked=chunked)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data


def _gz_backend(raw_backend, extra=None):
    h = {"Content-Type": "text/html", "Content-Encoding": "gzip"}
    h.update(extra or {})
    return raw_backend({"/": http_resp(200, h, GZ)})


def _last_response(s, path):
    lr = wait_stat(s.agents[0], "last_response",
                   lambda v: v and v.get("uri") == path)
    assert lr, "no http-response NOTIFY"
    return lr


def _run(stack, be, path, extra, r=None):
    blocks = xloc(f"= {path}", f"proxy_pass http://{be.addr};",
                  extra=extra)
    s = stack(agents_rules=[r or rules()], loc_blocks=blocks).start()
    st, body = _req(s, path)
    return s, st, body


def test_exclude_keeps_content_encoding(stack, raw_backend):
    """`xngin_header_exclude content-encoding`: the response NOTIFY
    still carries `content-encoding: gzip`."""
    be = _gz_backend(raw_backend)
    s, st, body = _run(stack, be, "/ce-x",
                       "xngin_header_exclude content-encoding;")
    assert st == 200 and body == GZ
    lr = _last_response(s, "/ce-x")
    assert lr["headers"].get("content-encoding") == ["gzip"], lr


def test_include_without_ce_keeps_content_encoding(stack, raw_backend):
    """`xngin_header_include x-foo` (a list without content-encoding):
    the coding is still sent; other unlisted headers are not."""
    be = _gz_backend(raw_backend, {"X-Foo": "1", "X-Bar": "2"})
    s, st, _ = _run(stack, be, "/ce-i", "xngin_header_include x-foo;")
    assert st == 200
    lr = _last_response(s, "/ce-i")
    hd = lr["headers"]
    assert hd.get("content-encoding") == ["gzip"], lr
    assert hd.get("x-foo") == ["1"], lr
    assert "x-bar" not in hd, lr


def test_two_content_encoding_lines_in_order(stack, raw_backend):
    """Two Content-Encoding header lines under an exclude filter: both
    values reach the agent, in wire order."""
    be = raw_backend({"/": http_resp(
        200, {"Content-Type": "text/plain",
              "Content-Encoding": ["gzip", "identity"]}, GZ)})
    r = rules(res_undecodable={"action": "allow"})
    s, st, _ = _run(stack, be, "/ce-2",
                    "xngin_header_exclude content-encoding;", r)
    assert st == 200
    lr = _last_response(s, "/ce-2")
    assert lr["headers"].get("content-encoding") == ["gzip", "identity"], lr


def test_no_coding_no_key_added(stack, raw_backend):
    """A response without Content-Encoding gets no `content-encoding`
    entry, filter or not."""
    be = raw_backend({"/": http_resp(200, {"Content-Type": "text/plain"},
                                     b"plain body\n")})
    s, st, body = _run(stack, be, "/ce-n",
                       "xngin_header_exclude content-encoding;")
    assert st == 200 and body == b"plain body\n"
    lr = _last_response(s, "/ce-n")
    assert "content-encoding" not in lr["headers"], lr


def test_other_excluded_headers_stay_excluded(stack, raw_backend):
    """Excluding content-encoding together with other names: only the
    coding is forced through, the rest stays filtered."""
    be = _gz_backend(raw_backend, {"X-Secret": "s3cr3t", "X-Ok": "1"})
    s, st, _ = _run(stack, be, "/ce-o",
                    "xngin_header_exclude content-encoding; "
                    "xngin_header_exclude x-secret;")
    assert st == 200
    lr = _last_response(s, "/ce-o")
    hd = lr["headers"]
    assert hd.get("content-encoding") == ["gzip"], lr
    assert "x-secret" not in hd, lr
    assert hd.get("x-ok") == ["1"], lr


def _reqloc(path, be, extra, body=True):
    """request-only inspection, with the body streamed to the agent
    unless body=False"""
    bi = "xngin_body_inspect on; xngin_body_max 16k; " if body else ""
    return (f"location = {path} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 2s; {bi}{extra} proxy_pass http://{be.addr}; }}\n")


def _last_notify(s, path):
    ln = wait_stat(s.agents[0], "last_notify",
                   lambda v: v and v.get("uri") == path)
    assert ln, f"no http-request NOTIFY for {path}"
    return ln


def _pairs(ln):
    hd = {}
    for k, v in ln["headers"]:
        hd.setdefault(k, []).append(v)
    return hd


def _ok_backend(raw_backend):
    return raw_backend({"/": http_resp(200, {"Content-Type": "text/plain"},
                                       b"ok\n")})


def test_request_notify_content_encoding_follows_body_inspect(
        stack, raw_backend):
    """Under `xngin_header_exclude content-encoding` a client
    Content-Encoding reaches the request NOTIFY `headers` only where the
    body is inspected; a plain request-only location and the response
    NOTIFY `req-headers` keep the filter and leave it out."""
    be = _ok_backend(raw_backend)
    ex = "xngin_header_exclude content-encoding;"
    blocks = (xloc("= /ce-r", f"proxy_pass http://{be.addr};", extra=ex)
              + _reqloc("/ce-q", be, ex, body=False)
              + _reqloc("/ce-b", be, ex))
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    hdr = {"Content-Encoding": "gzip", "X-Ok": "1"}

    assert _req(s, "/ce-r", hdr)[0] == 200
    lr = _last_response(s, "/ce-r")
    req = [h[0] for h in lr["kvs"]["req-headers"]]
    assert "x-ok" in req and "content-encoding" not in req, req

    assert _req(s, "/ce-q", hdr)[0] == 200
    hd = _pairs(_last_notify(s, "/ce-q"))
    assert hd.get("x-ok") == ["1"], hd
    assert "content-encoding" not in hd, hd

    assert _req(s, "/ce-b", hdr)[0] == 200
    hd = _pairs(_last_notify(s, "/ce-b"))
    assert hd.get("x-ok") == ["1"], hd
    assert hd.get("content-encoding") == ["gzip"], hd


def test_request_two_content_encoding_lines_in_order(stack, raw_backend):
    """Two Content-Encoding lines in mixed case under an exclude filter
    with body inspection: both values reach the agent, in wire order."""
    be = _ok_backend(raw_backend)
    s = stack(agents_rules=[rules()],
              loc_blocks=_reqloc("/ce-q2", be,
                                 "xngin_header_exclude content-encoding;")
              ).start()
    resp, _, _ = raw_exchange(
        s.listen_port,
        b"GET /ce-q2 HTTP/1.1\r\nHost: x\r\n"
        b"CONTENT-ENCODING: gzip\r\ncontent-Encoding: br\r\n"
        b"Connection: close\r\n\r\n")
    assert resp.startswith(b"HTTP/1.1 200"), resp[:60]
    hd = _pairs(_last_notify(s, "/ce-q2"))
    assert hd.get("content-encoding") == ["gzip", "br"], hd


def test_request_no_coding_no_key_added(stack, raw_backend):
    """A request body without Content-Encoding gets no
    `content-encoding` entry under an exclude filter."""
    be = _ok_backend(raw_backend)
    s = stack(agents_rules=[rules()],
              loc_blocks=_reqloc("/ce-qn", be,
                                 "xngin_header_exclude content-encoding;")
              ).start()
    st, _ = _req(s, "/ce-qn", {"Content-Type": "text/plain"}, "POST",
                 b"plain body\n")
    assert st == 200
    ln = _last_notify(s, "/ce-qn")
    assert "content-encoding" not in _pairs(ln), ln
    want = b"plain body\n".hex()
    assert wait_stat(s.agents[0], "last_req_body_wire",
                     lambda v: v == want) == want


def _gz_upload(stack, raw_backend, path, extra, chunked=False):
    got = []

    def h(c, req):
        got.append(req)
        c.sendall(http_resp(200, {"Content-Type": "text/plain"}, b"ok\n"))

    be = raw_backend({"/": h})
    s = stack(agents_rules=[rules()],
              loc_blocks=_reqloc(path, be, extra)).start()
    hdr = {"Content-Type": "text/html", "Content-Encoding": "gzip",
           "X-Secret": "s3cr3t", "X-Ok": "1"}
    st, _ = _req(s, path, hdr, "POST", GZ, chunked)
    assert st == 200
    assert [r.body for r in got] == [GZ]
    assert got[0].headers.get("content-encoding") == "gzip"
    ln = _last_notify(s, path)
    # chunked: no declared length; else the Content-Length
    assert ln.get("body-len") == (None if chunked else len(GZ)), ln
    # the BODY frames carry the coded bytes as received: decoding is
    # the agent's
    assert wait_stat(s.agents[0], "last_req_body_wire",
                     lambda v: v == GZ.hex()) == GZ.hex()
    return _pairs(ln), ln


def test_gzip_upload_exclude_keeps_content_encoding(stack, raw_backend):
    """A gzip request body under `xngin_header_exclude content-encoding`
    (with another excluded name): the request NOTIFY carries
    `content-encoding: gzip`, the other excluded header stays out."""
    hd, ln = _gz_upload(stack, raw_backend, "/ce-ux",
                        "xngin_header_exclude content-encoding; "
                        "xngin_header_exclude x-secret;")
    assert hd.get("content-encoding") == ["gzip"], ln
    assert "x-secret" not in hd, ln
    assert hd.get("x-ok") == ["1"], ln


def test_gzip_chunked_upload_exclude_keeps_content_encoding(
        stack, raw_backend):
    """The same over HTTP/1.1 chunked: the BODY frames carry the gzip
    bytes with the chunked framing removed, and the coding is sent."""
    hd, ln = _gz_upload(stack, raw_backend, "/ce-uc",
                        "xngin_header_exclude content-encoding;",
                        chunked=True)
    assert hd.get("content-encoding") == ["gzip"], ln
    assert hd.get("transfer-encoding") == ["chunked"], ln


def test_gzip_upload_include_without_ce_keeps_coding(stack, raw_backend):
    """A gzip request body under `xngin_header_include x-ok` (a list
    without content-encoding): the coding is still sent, other unlisted
    headers are not."""
    hd, ln = _gz_upload(stack, raw_backend, "/ce-ui",
                        "xngin_header_include x-ok;")
    assert hd.get("content-encoding") == ["gzip"], ln
    assert hd.get("x-ok") == ["1"], ln
    assert "x-secret" not in hd and "content-type" not in hd, ln


def test_gzip_body_rule_denies_under_exclude(stack, raw_backend):
    """End to end: a body rule on a phrase inside a gzip response denies
    under `xngin_header_exclude content-encoding` — the agent decodes
    instead of scanning the compressed bytes and allowing."""
    assert PHRASE not in GZ
    be = _gz_backend(raw_backend)
    r = rules(res_rules=[{"match": {"body_contains": PHRASE.decode()},
                          "verdict": {"action": "deny", "status": 451}}])
    s, st, body = _run(stack, be, "/ce-e",
                       "xngin_header_exclude content-encoding;", r)
    # 451, not the stub's res_undecodable 403: the body rule matched.
    assert st == 451, (st, body[:60])
    lb = wait_stat(s.agents[0], "last_body",
                   lambda v: v and PHRASE.decode() in v)
    assert lb, "agent did not decode the gzip body"
