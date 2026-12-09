"""`xngin_internal off` skips only real hops: internal redirects
(error_page, try_files, index, X-Accel-Redirect), named locations and
subrequests. A rewrite keeps the main request: nginx marks it internal,
but it was never inspected before, so the location it ends up in must
still send its NOTIFY and honour the verdict."""

import json

import pytest

import stacklib
from resp_path_util import (http_resp, hits, raw_backend,  # noqa: F401
                            req_notifies, rules)

DENY = {"action": "deny", "status": 403, "reason": "evil"}
# the deny token in the URI, or the x-hop header the hop tests send: a
# named location keeps the URI, so only the header can deny it there
EVIL = rules(req_rules=[{"match": {"uri_contains": "evil"},
                         "verdict": DENY},
                        {"match": {"header": {"x-hop": "evil"}},
                         "verdict": DENY}])
EVIL_BODY = rules(req_rules=[{"match": {"body_contains": "evilbody"},
                              "verdict": DENY}])
HOP_HDR = {"X-Hop": "evil"}

XNG = "xngin_enable on; xngin_group waf;"
OFF = XNG + " xngin_internal off;"

# a main request to an `off` location with no hop: the positive control
# of every "no NOTIFY" test (a dead agent would pass those)
CONTROL = f"location /ctl/ {{ {OFF} proxy_pass http://backend; }}\n"
HITS = "location = /__hits__ { proxy_pass http://backend; }\n"


def _probe(s, path, **kw):
    """request *path*; returns (status, body, request NOTIFYs it added,
    the stub's last http-request NOTIFY). Blocking mode: a NOTIFY the
    request sends is handled before the response comes back"""
    a = s.agents[0]
    n0 = req_notifies(a.fresh_stats())
    st, _, body = s.request(path, **kw)
    fs = a.fresh_stats()
    return st, body, req_notifies(fs) - n0, fs.get("last_request")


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


BODY_CASES = {
    "last": (f"location /pl/ {{ {OFF} xngin_body_inspect on; "
             "rewrite ^/pl/(.*)$ /tb/$1 last; }\n"
             f"location /tb/ {{ {OFF} xngin_body_inspect on; "
             "proxy_pass http://backend; }\n", "/pl/x"),
    "break": (f"location /pb/ {{ {OFF} xngin_body_inspect on; "
              "rewrite ^/pb/(.*)$ /b/$1 break; "
              "proxy_pass http://backend; }\n", "/pb/x"),
}


@pytest.mark.parametrize("case", list(BODY_CASES))
def test_rewritten_post_body_inspected(stack, case):
    """the body of a rewritten POST reaches the agent under `off`: a
    body the agent denies is refused, a clean one is passed upstream"""
    blocks, path = BODY_CASES[case]
    s = stack(agents_rules=[EVIL_BODY], timeout="5s",
              loc_blocks=blocks).start()
    st, body, n, _ = _probe(s, path, method="POST",
                            data=b"xx evilbody xx")
    assert (st, n) == (403, 1), (st, body[:80], n)
    st, body, n, _ = _probe(s, path, method="POST", data=b"clean")
    assert (st, n) == (200, 1), (st, body[:80], n)
    assert json.loads(body)["body"] == "clean", body[:120]


HOLD_REWRITE_CASES = {
    "last": (f"location /rh/ {{ {OFF} rewrite ^/rh/(.*)$ /th/$1 last; }}\n"
             f"location /th/ {{ {OFF} xngin_response on; "
             "proxy_pass http://backend; }\n"),
    "break": (f"location /rh/ {{ {OFF} xngin_response on; "
              "rewrite ^/rh/(.*)$ /t/$1 break; "
              "proxy_pass http://backend; }\n"),
}


@pytest.mark.parametrize("case", list(HOLD_REWRITE_CASES))
def test_rewritten_request_held(stack, case):
    """a rewrite into an `off` hold location (`xngin_response on`) gets
    the whole path: one request NOTIFY whose deny applies, then the
    held response with its own NOTIFY, Range stripped upstream"""
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=HOLD_REWRITE_CASES[case]).start()
    a = s.agents[0]
    r0 = a.fresh_stats().get("res_notifies", 0)
    st, body, n, _ = _probe(s, "/rh/ok", headers={"Range": "bytes=0-1"})
    assert (st, n) == (200, 1), (st, body[:80], n)
    seen = {k.lower() for k in json.loads(body)["headers"]}
    assert "range" not in seen, seen
    assert a.fresh_stats().get("res_notifies", 0) - r0 == 1
    st, body, n, _ = _probe(s, "/rh/evil")
    assert (st, n) == (403, 1), (st, body[:80], n)


@pytest.mark.parametrize("hop", ["try_files_named", "error_page_uri"])
@pytest.mark.parametrize("first", ["plain", "off"])
def test_rewrite_then_hop_skipped(stack, hop, first):
    """a request rewritten in location A (to /ra2/x, no deny token),
    then hopped (try_files into a named location, error_page into a
    URI) into an `off` location the agent would deny (its URI carries
    the token; the named one rewrites to it): the hop sends no NOTIFY
    and is served. A without xngin: no NOTIFY at all; A itself `off`:
    exactly A's own (try_files and error_page run after the access
    phase)"""
    a_dirs = OFF if first == "off" else ""
    if hop == "try_files_named":
        a_tail = "root /nonexistent; try_files $uri @hop;"
        target = (f"location @hop {{ {OFF} rewrite ^ /hop/evil break; "
                  "proxy_pass http://backend; }\n")
    else:
        a_tail = "root /nonexistent; error_page 404 = /hop/evil;"
        target = f"location /hop/ {{ {OFF} proxy_pass http://backend; }}\n"
    blocks = (f"location /ra/ {{ {a_dirs} rewrite ^/ra/(.*)$ /ra2/$1 break; "
              f"{a_tail} }}\n" + target + CONTROL)
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks).start()
    st, body, n, last = _probe(s, "/ra/x")
    want = 1 if first == "off" else 0
    assert (st, n) == (200, want), (st, body[:80], n, last)
    assert json.loads(body)["path"] == "/hop/evil", body[:120]
    if first == "off":
        assert last["uri"] == "/ra2/x", last
    _control(s)


HOP_CASES = ["error_page_named", "error_page_uri", "try_files_named",
             "try_files_uri", "index", "x_accel", "auth_request", "mirror",
             "ssi", "error_page_rewrite", "try_files_rewrite"]
# a denied SSI include leaves the main response's status alone
HOP_STATUS_ON = {"ssi": 200}
# the `on` side of the mirror case (a denied background subrequest) is
# not part of this matrix
HOP_PARAMS = [(h, i) for h in HOP_CASES for i in ("off", "on")
              if (h, i) != ("mirror", "on")]


def _hop_blocks(hop, tmp_path, raw_backend):
    """(loc_blocks, path, backend hits the request makes) for *hop*
    into an `off` location the agent would deny: its URI carries the
    deny token, a named location gets the client's x-hop header"""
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
    # a hop whose `off` target rewrites again stays skipped
    if hop == "error_page_rewrite":
        return ("location /h/ { root /nonexistent; "
                "error_page 404 = /x/a; }\n"
                f"location /x/ {{ {OFF} rewrite ^/x/(.*)$ /evil/$1 break; "
                "proxy_pass http://backend; }\n", "/h/q", 1)
    if hop == "try_files_rewrite":
        return ("location /h/ { root /nonexistent; "
                "try_files $uri @rw; }\n"
                f"location @rw {{ {OFF} rewrite ^/h/(.*)$ /evil/$1 break; "
                "proxy_pass http://backend; }\n", "/h/x", 1)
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


@pytest.mark.parametrize("hop,internal", HOP_PARAMS)
def test_hop_into_off_location_skipped(stack, raw_backend, tmp_path, hop,
                                       internal):
    """internal redirects, named locations and subrequests into an
    `off` location send no NOTIFY: the agent would deny every one of
    them (as it does under `on`, where each sends exactly one), yet
    the request is served"""
    if hop == "auth_request" and not stacklib.HAVE_AUTH:
        pytest.skip("no auth_request in this nginx")
    blocks, path, nhits = _hop_blocks(hop, tmp_path, raw_backend)
    if internal == "on":
        blocks = blocks.replace("xngin_internal off;", "xngin_internal on;")
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL + HITS).start()
    h0 = hits(s)
    a = s.agents[0]
    n0 = req_notifies(a.fresh_stats())
    st, _, body = s.request(path, headers=HOP_HDR)
    if internal == "on":
        assert st == HOP_STATUS_ON.get(hop, 403), (st, body[:120])
        assert req_notifies(a.fresh_stats()) - n0 == 1
        _control(s)
        return
    assert st == 200, (st, body[:120])
    # a mirror subrequest may still run after the response: wait until
    # the backend saw it (an inspected one would wait for its verdict)
    assert stacklib.poll(lambda: hits(s) - h0, lambda d: d >= nhits,
                         5) >= nhits
    assert req_notifies(a.fresh_stats()) - n0 == 0
    if hop == "index":
        assert body == b"IDX\n"
    if hop == "ssi":
        assert body.startswith(b"A{") and body.endswith(b"}Z"), body
    if hop.endswith("_rewrite"):
        assert json.loads(body)["path"].startswith("/evil/"), body[:120]
    _control(s)


@pytest.mark.parametrize("hop", ["error_page_named", "try_files_named",
                                 "try_files_uri"])
def test_hold_hop_strips_range(stack, raw_backend, tmp_path, hop):
    """a hop into an `off` hold location (`xngin_response on`) sends no
    request NOTIFY, yet its response is held (one response NOTIFY) and
    the client's Range is stripped before the upstream (default
    `xngin_res_range strip`)"""
    blocks, path, _ = _hop_blocks(hop, tmp_path, raw_backend)
    blocks = blocks.replace(OFF, OFF + " xngin_response on;")
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL).start()
    a = s.agents[0]
    r0 = a.fresh_stats().get("res_notifies", 0)
    st, body, n, _ = _probe(s, path, headers={"Range": "bytes=0-1",
                                              **HOP_HDR})
    assert (st, n) == (200, 0), (st, body[:120], n)
    seen = {k.lower() for k in json.loads(body)["headers"]}
    assert "range" not in seen, seen
    assert a.fresh_stats().get("res_notifies", 0) - r0 == 1
    _control(s)
