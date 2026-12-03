"""content-encoding in the response NOTIFY under header filters.

XNAP v2: BODY frames carry the wire bytes and the agent decodes them per
the `content-encoding` entries of the response `headers` KVL (SPEC 4.5).
`xngin_header_include` / `xngin_header_exclude` must not hide the coding:
without it the agent takes compressed bytes for plaintext and its body
rules never match. Request-side filtering is unchanged.
"""

import gzip
import http.client

from resp_path_util import (http_resp, raw_backend, rules,  # noqa
                            wait_stat, xloc)

PHRASE = b"CE-FILTER-SECRET-PHRASE"
GZ = gzip.compress(b"<html>" + PHRASE + b"</html>\n")


def _get(s, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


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
    st, body = _get(s, path)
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


def test_request_side_filter_unchanged(stack, raw_backend):
    """Request headers keep the filter: a client Content-Encoding under
    `xngin_header_exclude content-encoding` is not in the request
    NOTIFY `headers` nor in the response NOTIFY `req-headers`."""
    be = raw_backend({"/": http_resp(200, {"Content-Type": "text/plain"},
                                     b"ok\n")})
    ex = "xngin_header_exclude content-encoding;"
    blocks = (xloc("= /ce-r", f"proxy_pass http://{be.addr};", extra=ex)
              + f"location = /ce-q {{ xngin_enable on; xngin_group waf; "
                f"xngin_timeout 2s; {ex} proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    hdr = {"Content-Encoding": "gzip", "X-Ok": "1"}

    assert _get(s, "/ce-r", hdr)[0] == 200
    lr = _last_response(s, "/ce-r")
    req = [h[0] for h in lr["kvs"]["req-headers"]]
    assert "x-ok" in req and "content-encoding" not in req, req

    assert _get(s, "/ce-q", hdr)[0] == 200
    ln = wait_stat(s.agents[0], "last_notify",
                   lambda v: v and v.get("uri") == "/ce-q")
    assert ln, "no http-request NOTIFY for /ce-q"
    names = [h[0] for h in ln["headers"]]
    assert "x-ok" in names and "content-encoding" not in names, names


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
