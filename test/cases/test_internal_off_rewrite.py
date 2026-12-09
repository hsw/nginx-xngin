"""`xngin_internal off` skips only real hops: internal redirects
(error_page, try_files, index, X-Accel-Redirect), named locations and
subrequests. A rewrite keeps the main request: nginx marks it internal,
but it was never inspected before, so the location it ends up in must
still send its NOTIFY and honour the verdict."""

import json

import pytest

import stacklib
from resp_path_util import (http_resp, hits, raw_backend,  # noqa: F401
                            req_notifies, res_notifies, rules)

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


def _xng(internal="off", extra=""):
    """xngin directives of a location under `xngin_internal <internal>`,
    *extra* appended"""
    return f"{XNG} xngin_internal {internal};" + (f" {extra}" if extra else "")


OFF = _xng()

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


def _target(i):
    return f"location /t/ {{ {_xng(i)} proxy_pass http://backend; }}\n"


# case -> builder(internal) -> (srv_extra, loc_blocks, client prefix,
# the URI prefix the rewrite leaves). The test sends the names
# percent-encoded: only a rewrite that ran puts the decoded form into
# the agent's `uri` and the backend path, also for the identity one.
REWRITE_CASES = {
    "last": lambda i: (
        "", f"location /rl/ {{ {_xng(i)} "
            "rewrite ^/rl/(.*)$ /t/$1 last; }\n" + _target(i),
        "/rl/", "/t/"),
    "break": lambda i: (
        "", f"location /rb/ {{ {_xng(i)} "
            "rewrite ^/rb/(.*)$ /b/$1 break; "
            "proxy_pass http://backend; }\n", "/rb/", "/b/"),
    "no_flag": lambda i: (
        "", f"location /rn/ {{ {_xng(i)} "
            "rewrite ^/rn/(.*)$ /t/$1; }\n" + _target(i), "/rn/", "/t/"),
    "identity": lambda i: (
        "", f"location /ri/ {{ {_xng(i)} "
            "rewrite ^(.*)$ $1 break; "
            "proxy_pass http://backend; }\n", "/ri/", "/ri/"),
    # a location without xngin rewrites into an `off` one
    "last_from_plain": lambda i: (
        "", "location /rp/ { rewrite ^/rp/(.*)$ /t/$1 last; }\n"
            + _target(i), "/rp/", "/t/"),
    # server-level rewrite (before any location) and server-level
    # `off` inherited by the target location
    "server": lambda i: (
        f"xngin_internal {i}; rewrite ^/rs/(.*)$ /t/$1;",
        f"location /t/ {{ {XNG} proxy_pass http://backend; }}\n",
        "/rs/", "/t/"),
}


@pytest.mark.parametrize("internal", ["off", "on"])
@pytest.mark.parametrize("case", list(REWRITE_CASES))
def test_rewritten_request_inspected(stack, case, internal):
    """a rewritten main request is inspected once in the location it
    ends up in, under `off` as under `on`: the agent sees the rewritten
    URI and its deny applies, and a clean request reaches the backend
    under the rewritten path"""
    srv, blocks, prefix, to = REWRITE_CASES[case](internal)
    s = stack(agents_rules=[EVIL], timeout="5s", srv_extra=srv,
              loc_blocks=blocks).start()
    st, body, n, last = _probe(s, prefix + "%65vil")
    assert (st, n) == (403, 1), (st, body[:80], n, last)
    assert (last or {}).get("uri") == to + "evil", last
    st, body, n, last = _probe(s, prefix + "%6Fk")
    assert (st, n) == (200, 1), (st, body[:80], n)
    assert (last or {}).get("uri") == to + "ok", last
    assert json.loads(body)["path"] == to + "ok", body[:120]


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


# EVIL plus a response rule: the backend echoes the path, so a request
# for .../resdeny gets a response body the agent denies with a 409
EVIL_RES = dict(EVIL, res_rules=[{"match": {"body_contains": "resdeny"},
                                  "verdict": {"action": "deny",
                                              "status": 409}}])


@pytest.mark.parametrize("case", list(HOLD_REWRITE_CASES))
def test_rewritten_request_held(stack, case):
    """a rewrite into an `off` hold location (`xngin_response on`) gets
    the whole path: one request NOTIFY whose deny applies, then the
    held response with its own NOTIFY, Range stripped upstream, and
    the agent's response deny replaces the body"""
    s = stack(agents_rules=[EVIL_RES], timeout="5s",
              loc_blocks=HOLD_REWRITE_CASES[case]).start()
    a = s.agents[0]
    r0 = res_notifies(a.fresh_stats())
    st, body, n, _ = _probe(s, "/rh/ok", headers={"Range": "bytes=0-1"})
    assert (st, n) == (200, 1), (st, body[:80], n)
    seen = {k.lower() for k in json.loads(body)["headers"]}
    assert "range" not in seen, seen
    assert res_notifies(a.fresh_stats()) - r0 == 1
    st, body, n, _ = _probe(s, "/rh/evil")
    assert (st, n) == (403, 1), (st, body[:80], n)
    r0 = res_notifies(a.fresh_stats())
    st, body, n, _ = _probe(s, "/rh/resdeny")
    assert (st, n) == (409, 1), (st, body[:120], n)
    assert b"resdeny" not in body, body[:120]
    assert res_notifies(a.fresh_stats()) - r0 == 1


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


def _named(x):
    return f"location @evil {{ {x} proxy_pass http://backend; }}\n"


def _uri(x):
    return f"location /evil/ {{ {x} proxy_pass http://backend; }}\n"


def _hop_index(x, www, raw_backend):
    (www / "h").mkdir()
    (www / "h" / "evil.html").write_bytes(b"IDX\n")
    return (f"location /h/ {{ root {www}; index evil.html; }}\n"
            f"location = /h/evil.html {{ {x} root {www}; }}\n", "/h/", 0)


def _hop_x_accel(x, www, raw_backend):
    be = raw_backend({"/": http_resp(200, {"X-Accel-Redirect": "/evil/x"},
                                     b"")})
    return (f"location /h/ {{ proxy_pass http://{be.addr}; }}\n" + _uri(x),
            "/h/x", 1)


def _hop_ssi(x, www, raw_backend):
    (www / "h").mkdir()
    (www / "h" / "p.html").write_bytes(
        b'A<!--#include virtual="/evil/s" -->Z')
    return (f"location /h/ {{ root {www}; ssi on; }}\n" + _uri(x),
            "/h/p.html", 1)


# hop -> builder(x, www, raw_backend) -> (loc_blocks, path, backend hits
# the request makes); x: the xngin directives of the hop's target
HOPS = {
    "error_page_named": lambda x, www, rb: (
        "location /h/ { root /nonexistent; error_page 404 = @evil; }\n"
        + _named(x), "/h/x", 1),
    "error_page_uri": lambda x, www, rb: (
        "location /h/ { root /nonexistent; error_page 404 = /evil/x; }\n"
        + _uri(x), "/h/x", 1),
    "try_files_named": lambda x, www, rb: (
        "location /h/ { root /nonexistent; try_files $uri @evil; }\n"
        + _named(x), "/h/x", 1),
    "try_files_uri": lambda x, www, rb: (
        "location /h/ { root /nonexistent; try_files $uri /evil$uri; }\n"
        + _uri(x), "/h/x", 1),
    "index": _hop_index,
    "x_accel": _hop_x_accel,
    "auth_request": lambda x, www, rb: (
        "location /h/ { auth_request /evil/auth; "
        "proxy_pass http://backend; }\n" + _uri(x), "/h/x", 2),
    "mirror": lambda x, www, rb: (
        "location /h/ { mirror /evil/m; proxy_pass http://backend; }\n"
        + _uri(x), "/h/x", 2),
    "ssi": _hop_ssi,
    # after the main response, as a header-only internal redirect
    "post_action": lambda x, www, rb: (
        "location /h/ { post_action /evil/pa; "
        "proxy_pass http://backend; }\n" + _uri(x), "/h/x", 2),
    # a hop whose target rewrites again stays a hop
    "error_page_rewrite": lambda x, www, rb: (
        "location /h/ { root /nonexistent; error_page 404 = /x/a; }\n"
        f"location /x/ {{ {x} rewrite ^/x/(.*)$ /evil/$1 break; "
        "proxy_pass http://backend; }\n", "/h/q", 1),
    "try_files_rewrite": lambda x, www, rb: (
        "location /h/ { root /nonexistent; try_files $uri @rw; }\n"
        f"location @rw {{ {x} rewrite ^/h/(.*)$ /evil/$1 break; "
        "proxy_pass http://backend; }\n", "/h/x", 1),
}
HOP_CASES = list(HOPS)
# a denied SSI include or post_action leaves the main response's
# status alone
HOP_STATUS_ON = {"ssi": 200, "post_action": 200}


def _hop_blocks(hop, x, tmp_path, raw_backend):
    """(loc_blocks, path, backend hits) for *hop* into a location with
    the xngin directives *x* that the agent would deny: its URI carries
    the deny token, a named location gets the client's x-hop header"""
    if hop not in HOPS:
        raise ValueError(hop)
    www = tmp_path / "www"
    www.mkdir()
    return HOPS[hop](x, www, raw_backend)


def _skip_unsupported(hop):
    if hop == "auth_request" and not stacklib.HAVE_AUTH:
        pytest.skip("no auth_request in this nginx")


@pytest.mark.parametrize("hop", HOP_CASES)
def test_hop_into_off_location_skipped(stack, raw_backend, tmp_path, hop):
    """internal redirects, named locations and subrequests into an
    `off` location send no NOTIFY, though the agent would deny every
    one of them (see the `on` twin), and the request is served"""
    _skip_unsupported(hop)
    blocks, path, nhits = _hop_blocks(hop, OFF, tmp_path, raw_backend)
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL + HITS).start()
    h0 = hits(s)
    a = s.agents[0]
    n0 = req_notifies(a.fresh_stats())
    st, _, body = s.request(path, headers=HOP_HDR)
    assert st == 200, (st, body[:120])
    # a mirror subrequest or a post_action may still run after the
    # response: wait until the backend saw it (an inspected one would
    # wait for its verdict)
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


# mirror is left out: a denied background subrequest is a separate case
@pytest.mark.parametrize("hop", [h for h in HOP_CASES if h != "mirror"])
def test_hop_into_on_location_inspected(stack, raw_backend, tmp_path, hop):
    """the same hops into an `on` location send exactly one NOTIFY each
    and the agent's deny applies"""
    _skip_unsupported(hop)
    blocks, path, _ = _hop_blocks(hop, _xng("on"), tmp_path, raw_backend)
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL).start()
    a = s.agents[0]
    n0 = req_notifies(a.fresh_stats())
    st, body, n, last = _probe(s, path, headers=HOP_HDR)
    if hop == "post_action":
        # its NOTIFY follows the response
        n = stacklib.poll(lambda: req_notifies(a.fresh_stats()) - n0,
                          lambda d: d >= 1, 5)
        last = a.fresh_stats().get("last_request")
        assert (last or {}).get("uri") == "/evil/pa", last
    assert (st, n) == (HOP_STATUS_ON.get(hop, 403), 1), (st, body[:120],
                                                         n, last)
    _control(s)


@pytest.mark.parametrize("hop", ["error_page_named", "try_files_named",
                                 "try_files_uri"])
def test_hold_hop_strips_range(stack, raw_backend, tmp_path, hop):
    """a hop into an `off` hold location (`xngin_response on`) sends no
    request NOTIFY, yet its response is held (one response NOTIFY) and
    the client's Range is stripped before the upstream (default
    `xngin_res_range strip`)"""
    blocks, path, _ = _hop_blocks(hop, _xng("off", "xngin_response on;"),
                                  tmp_path, raw_backend)
    s = stack(agents_rules=[EVIL], timeout="5s",
              loc_blocks=blocks + CONTROL).start()
    a = s.agents[0]
    r0 = res_notifies(a.fresh_stats())
    st, body, n, _ = _probe(s, path, headers={"Range": "bytes=0-1",
                                              **HOP_HDR})
    assert (st, n) == (200, 0), (st, body[:120], n)
    seen = {k.lower() for k in json.loads(body)["headers"]}
    assert "range" not in seen, seen
    assert res_notifies(a.fresh_stats()) - r0 == 1
    _control(s)
