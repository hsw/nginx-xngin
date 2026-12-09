"""`xngin_internal off` skips only real hops: internal redirects
(error_page, try_files, index, X-Accel-Redirect), named locations and
subrequests. A rewrite keeps the main request: nginx marks it internal,
but it was never inspected before, so the location it ends up in must
still send its NOTIFY and honour the verdict."""

import json

import pytest

import stacklib
from resp_path_util import http_resp, raw_backend, rules  # noqa: F401

EVIL = rules(req_rules=[{"match": {"uri_contains": "evil"},
                         "verdict": {"action": "deny", "status": 403,
                                     "reason": "evil"}}])

XNG = "xngin_enable on; xngin_group waf;"
OFF = XNG + " xngin_internal off;"

# a main request to an `off` location with no hop: the positive control
# of every "no NOTIFY" test (a dead agent would pass those)
CONTROL = f"location /ctl/ {{ {OFF} proxy_pass http://backend; }}\n"
HITS = "location = /__hits__ { proxy_pass http://backend; }\n"


def _req_notifies(st):
    return st.get("notifies", 0) - st.get("res_notifies", 0)


def _probe(s, path, **kw):
    """request *path*; returns (status, body, request NOTIFYs it added,
    the stub's last http-request NOTIFY). Blocking mode: a NOTIFY the
    request sends is handled before the response comes back"""
    a = s.agents[0]
    n0 = _req_notifies(a.fresh_stats())
    st, _, body = s.request(path, **kw)
    fs = a.fresh_stats()
    return st, body, _req_notifies(fs) - n0, fs.get("last_request")


def _control(s):
    st, _, n, last = _probe(s, "/ctl/evil")
    assert (st, n) == (403, 1), (st, n, last)


# case -> (srv_extra, loc_blocks, path). The deny token stays in the
# part of the URI each rewrite keeps.
TARGET = f"location /t/ {{ {OFF} proxy_pass http://backend; }}\n"
REWRITE_CASES = {
    "last": ("", f"location /rl/ {{ {OFF} "
                 "rewrite ^/rl/(.*)$ /t/$1 last; }\n" + TARGET, "/rl/"),
    "break": ("", f"location /rb/ {{ {OFF} "
                  "rewrite ^/rb/(.*)$ /b/$1 break; "
                  "proxy_pass http://backend; }\n", "/rb/"),
    "no_flag": ("", f"location /rn/ {{ {OFF} "
                    "rewrite ^/rn/(.*)$ /t/$1; }\n" + TARGET, "/rn/"),
    "identity": ("", f"location /ri/ {{ {OFF} "
                     "rewrite ^(.*)$ $1 break; "
                     "proxy_pass http://backend; }\n", "/ri/"),
    # a location without xngin rewrites into an `off` one
    "last_from_plain": ("", "location /rp/ { "
                            "rewrite ^/rp/(.*)$ /t/$1 last; }\n" + TARGET,
                        "/rp/"),
    # server-level rewrite (before any location) and server-level
    # `off` inherited by the target location
    "server": ("xngin_internal off; rewrite ^/rs/(.*)$ /t/$1;",
               f"location /t/ {{ {XNG} proxy_pass http://backend; }}\n",
               "/rs/"),
}


@pytest.mark.parametrize("internal", ["off", "on"])
@pytest.mark.parametrize("case", list(REWRITE_CASES))
def test_rewritten_request_inspected(stack, case, internal):
    """a rewritten main request is inspected once in the location it
    ends up in, under `off` as under `on`: the agent's deny applies and
    a clean request still reaches the backend"""
    srv, blocks, prefix = REWRITE_CASES[case]
    if internal == "on":
        srv = srv.replace("xngin_internal off;", "xngin_internal on;")
        blocks = blocks.replace("xngin_internal off;", "xngin_internal on;")
    s = stack(agents_rules=[EVIL], timeout="5s", srv_extra=srv,
              loc_blocks=blocks).start()
    st, body, n, last = _probe(s, prefix + "evil")
    assert (st, n) == (403, 1), (st, body[:80], n, last)
    assert "evil" in (last or {}).get("uri", ""), last
    st, body, n, _ = _probe(s, prefix + "ok")
    assert (st, n) == (200, 1), (st, body[:80], n)
    assert json.loads(body)["path"].endswith("/ok"), body[:120]


@pytest.mark.parametrize("hop", ["try_files_named", "error_page_uri"])
@pytest.mark.parametrize("first", ["plain", "off"])
def test_rewrite_then_hop_skipped(stack, hop, first):
    """a request rewritten in location A, then hopped (try_files into a
    named location, error_page into a URI) into an `off` location: the
    hop sends no NOTIFY. A without xngin: none at all; A itself `off`:
    exactly A's own (try_files and error_page run after the access
    phase)"""
    a_dirs = OFF if first == "off" else ""
    if hop == "try_files_named":
        a_tail = "root /nonexistent; try_files $uri @hop;"
        target = f"location @hop {{ {OFF} proxy_pass http://backend; }}\n"
    else:
        a_tail = "root /nonexistent; error_page 404 = /hop/x;"
        target = f"location /hop/ {{ {OFF} proxy_pass http://backend; }}\n"
    blocks = (f"location /ra/ {{ {a_dirs} rewrite ^/ra/(.*)$ /ra2/$1 break; "
              f"{a_tail} }}\n" + target + CONTROL)
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks).start()
    st, body, n, last = _probe(s, "/ra/x")
    want = 1 if first == "off" else 0
    assert (st, n) == (200, want), (st, body[:80], n, last)
    _control(s)


HOP_CASES = ["error_page_named", "error_page_uri", "try_files_named",
             "try_files_uri", "index", "x_accel", "auth_request", "mirror",
             "ssi"]


def _hop_blocks(hop, tmp_path, raw_backend):
    """(loc_blocks, path, backend hits the request makes) for *hop*
    into an `off` location whose URI carries the deny token"""
    www = tmp_path / "www"
    www.mkdir()
    named = f"location @evil {{ {OFF} proxy_pass http://backend; }}\n"
    uri = f"location /evil/ {{ {OFF} proxy_pass http://backend; }}\n"
    if hop == "error_page_named":
        return ("location /h/ { root /nonexistent; "
                "error_page 404 = @evil; }\n" + named, "/h/x", 1)
    if hop == "error_page_uri":
        return ("location /h/ { root /nonexistent; "
                "error_page 404 = /evil/x; }\n" + uri, "/h/x", 1)
    if hop == "try_files_named":
        return ("location /h/ { root /nonexistent; "
                "try_files $uri @evil; }\n" + named, "/h/x", 1)
    if hop == "try_files_uri":
        return ("location /h/ { root /nonexistent; "
                "try_files $uri /evil$uri; }\n" + uri, "/h/x", 1)
    if hop == "index":
        (www / "h").mkdir()
        (www / "h" / "evil.html").write_bytes(b"IDX\n")
        return (f"location /h/ {{ root {www}; index evil.html; }}\n"
                f"location = /h/evil.html {{ {OFF} root {www}; }}\n",
                "/h/", 0)
    if hop == "x_accel":
        be = raw_backend({"/": http_resp(200, {
            "X-Accel-Redirect": "/evil/x"}, b"")})
        return (f"location /h/ {{ proxy_pass http://{be.addr}; }}\n" + uri,
                "/h/x", 1)
    if hop == "auth_request":
        return ("location /h/ { auth_request /evil/auth; "
                "proxy_pass http://backend; }\n" + uri, "/h/x", 2)
    if hop == "mirror":
        return ("location /h/ { mirror /evil/m; "
                "proxy_pass http://backend; }\n" + uri, "/h/x", 2)
    (www / "h").mkdir()
    (www / "h" / "p.html").write_bytes(
        b'A<!--#include virtual="/evil/s" -->Z')
    return f"location /h/ {{ root {www}; ssi on; }}\n" + uri, "/h/p.html", 1


def _hits(s):
    return json.loads(s.request("/__hits__")[2])["hits"]


@pytest.mark.parametrize("hop", HOP_CASES)
def test_hop_into_off_location_skipped(stack, raw_backend, tmp_path, hop):
    """internal redirects, named locations and subrequests into an
    `off` location send no NOTIFY: the agent would deny the target URI,
    yet the request is served"""
    if hop == "auth_request" and not stacklib.HAVE_AUTH:
        pytest.skip("no auth_request in this nginx")
    blocks, path, hits = _hop_blocks(hop, tmp_path, raw_backend)
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL + HITS).start()
    h0 = _hits(s)
    a = s.agents[0]
    n0 = _req_notifies(a.fresh_stats())
    st, _, body = s.request(path)
    assert st == 200, (st, body[:120])
    # a mirror subrequest may still run after the response: wait until
    # the backend saw it (an inspected one would wait for its verdict)
    assert stacklib.poll(lambda: _hits(s) - h0, lambda d: d >= hits,
                         5) >= hits
    assert _req_notifies(a.fresh_stats()) - n0 == 0
    if hop == "index":
        assert body == b"IDX\n"
    if hop == "ssi":
        assert body.startswith(b"A{") and body.endswith(b"}Z"), body
    _control(s)


@pytest.mark.parametrize("hop", ["error_page_named", "try_files_named",
                                 "try_files_uri"])
def test_hold_hop_strips_range(stack, raw_backend, tmp_path, hop):
    """a hop into an `off` hold location (`xngin_response on`) sends no
    request NOTIFY but still strips the client's Range before the
    upstream (default `xngin_res_range strip`)"""
    blocks, path, _ = _hop_blocks(hop, tmp_path, raw_backend)
    blocks = blocks.replace(OFF, OFF + " xngin_response on;")
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL).start()
    a = s.agents[0]
    n0 = _req_notifies(a.fresh_stats())
    st, _, body = s.request(path, headers={"Range": "bytes=0-1"})
    assert st == 200, (st, body[:120])
    seen = {k.lower() for k in json.loads(body)["headers"]}
    assert "range" not in seen, seen
    assert _req_notifies(a.fresh_stats()) - n0 == 0
    _control(s)
