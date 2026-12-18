"""What an answer of the module's own carries of a verdict's response
ops (SPEC §4.5, §6).  nginx's page for a deny or redirect status takes
none of the res-hdr-set entries that describe a body, only the
status-level ones; a fail-close 503 / 500 or a refusal takes none of
the representation; no such answer is replaced by a verdict's
res-body.  Also: a subrequest's verdict ops reach no response, and
late upstream trailers stay off a deny page or a streamed replacement
(h2).  Failed and empty deny pages: test_deny_body_stream.py.
"""

import socket
import time

import pytest

import stacklib
from resp_path_util import (chunk, dead_sock, hits,  # noqa: F401
                            http_resp, logged_503, parse_head, raw_backend,
                            raw_exchange, repl_agent_cmd, rules,
                            slow_handler, xloc)
from resp_tap_util import wait_stats
from test_deny_body_stream import (CACHE_KEY, CACHE_ZONE, CTYPE, MIXED_HDRS,
                                   PAGE, PAGE_LEN, PLAIN, _H2c,
                                   _bare_deny, _cache_stack, _caches, _deny,
                                   _chunked_head, _entity_stripped, _logged,
                                   _lower, _no_alerts, _quiet, _read_all,
                                   _res_bare, _res_stack, _stack)

# MIXED_HDRS plus more a bare deny drops: digests and a Trailer
# announcing fields nginx's page never sends
DENY_RH = dict(MIXED_HDRS, **{"Content-Digest": "sha-256=:AAAA:",
                              "Repr-Digest": "sha-256=:BBBB:",
                              "Digest": "SHA-256=CCCC",
                              "Trailer": "X-Late"})
RES_BODY = "AGENT-RES-BODY\n"


def _body_stripped(hdrs):
    """a deny's or redirect's bare answer: no body headers, the
    status-level ones kept"""
    _entity_stripped(hdrs)
    hl = _lower(hdrs)
    for n in ("content-digest", "repr-digest", "digest", "trailer"):
        assert n not in hl, hdrs


def _fail_stripped(hdrs):
    """a fail-close or refusal answer: none of the representation
    (cookies, cache policy, challenges included); a custom header,
    in neither list, stays"""
    hl = _lower(hdrs)
    for n in ("content-encoding", "etag", "cache-control",
              "www-authenticate", "set-cookie"):
        assert n not in hl, hdrs
    assert hl.get("content-type") != "application/x-block-page", hdrs
    assert hl.get("x-block-reason") == "waf-rules", hdrs


def _page(st, body, status):
    """nginx's own page for *status*, not a verdict's res-body"""
    assert st == status, (st, body[:300])
    assert f"<h1>{status} ".encode() in body, body[:300]
    assert RES_BODY.encode() not in body, body[:300]


def _one(h):
    """parse_head's {name: [values]} as s.request's {name: value}"""
    return {k: v[0] for k, v in h.items()}


def _per_user(u, unset=None):
    """an allow for the X-User: *u* client setting its own cookie"""
    v = {"action": "allow", "res_hdr_set": {"Set-Cookie": f"sid={u}"}}
    if unset:
        v["res_hdr_unset"] = list(unset)
    return {"match": {"header": {"x-user": u}}, "verdict": v}


# ---- a deny without a page, either stream ----

@pytest.mark.parametrize("status", [403, 503])
def test_req_plain_deny_drops_body_headers(stack, status):
    """a deny 503 is a deny, not the fail-close 503: it keeps the
    status-level entries.  The verdict's res-body is no page"""
    s = _stack(stack, {}, verdict={"action": "deny", "status": status,
                                   "res_hdr_set": dict(DENY_RH),
                                   "res_body": RES_BODY})
    h0 = hits(s)
    st, hdrs, body = s.request("/p")
    _page(st, body, status)
    _body_stripped(hdrs)
    _logged(s, status, "")
    assert hits(s) == h0
    _no_alerts(s)


def test_req_cached_plain_deny_drops_body_headers(stack):
    s = _cache_stack(stack, {}, {"action": "deny", "status": 403,
                                 "res_hdr_set": dict(DENY_RH),
                                 "cache_ttl": 60})
    for _ in ("miss", "hit"):
        h0 = hits(s)
        st, hdrs, body = s.request("/p")
        _bare_deny(s, st, body, "", h0)
        _body_stripped(hdrs)
    assert _caches(s, 403, 2) == ["miss", "hit"]


# the request side's ops reach an error_page target that plants a ctx
DENIED_HELD = ('location = /denied.html { internal; xngin_group waf; '
               'xngin_response on; return 200 "denied\\n"; }\n')


@pytest.mark.parametrize("side", ["req", "res"])
def test_plain_deny_error_page_drops_body_headers(stack, side):
    """the error_page hop for a plain deny's status gets the same
    stripped entries"""
    v = {"action": "deny", "status": 403, "res_hdr_set": dict(DENY_RH)}
    if side == "req":
        s = _stack(stack, {}, verdict=v, loc_blocks=PLAIN + DENIED_HELD,
                   extra="error_page 403 /denied.html;")
        st, hdrs, body = s.request("/p")
    else:
        s = _res_stack(stack, {}, verdict=v,
                       extra="error_page 403 /denied.html;")
        st, hdrs, body = s.request("/r")
    assert (st, body) == (403, b"denied\n"), (st, body[:300])
    _body_stripped(hdrs)


def test_cached_plain_deny_error_page_keeps_status_level(stack):
    """a cached deny's replayed ops reach the error_page hop as the
    live verdict's do: stripped, the status-level entries kept"""
    s = _cache_stack(stack, {}, {"action": "deny", "status": 403,
                                 "res_hdr_set": dict(DENY_RH),
                                 "cache_ttl": 60},
                     loc_blocks=PLAIN + DENIED_HELD,
                     extra="error_page 403 /denied.html;")
    for _ in ("miss", "hit"):
        st, hdrs, body = s.request("/p")
        assert (st, body) == (403, b"denied\n"), (st, body[:300])
        _body_stripped(hdrs)
    # one request NOTIFY: the second deny was a cache hit (the access
    # log reads the error_page location, not the cache)
    st_ = wait_stats(s.agents[0], lambda d: d.get("res_notifies", 0) >= 2)
    assert st_.get("notifies") - st_.get("res_notifies") == 1, st_

def test_res_plain_deny_drops_body_headers(stack):
    """the request verdict (allow) set headers for the upstream's
    response, the response verdict is a plain deny with sets of its
    own: neither side's body headers go on nginx's 403 page, the
    status-level entries of both do"""
    s = _res_stack(stack, {}, verdict={"action": "deny", "status": 403,
                                       "res_hdr_set": dict(DENY_RH)},
                   default={"action": "allow",
                            "res_hdr_set": {"Content-Encoding": "br",
                                            "Content-Language": "fr",
                                            "X-Req": "kept"}})
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, "")
    _body_stripped(hdrs)
    hl = _lower(hdrs)
    assert "content-language" not in hl, hdrs
    assert hl.get("x-req") == "kept", hdrs


def test_res_failed_page_drops_request_verdict_body_headers(stack):
    """the request verdict (allow) set Content-Encoding for the
    upstream's response; the response verdict's streamed page fails:
    nginx's 403 page must not carry the request verdict's encoding"""
    s = _res_stack(stack, {"stream_body_size": PAGE_LEN,
                           "stream_stop_before_last": True},
                   timeout="500ms",
                   default={"action": "allow",
                            "res_hdr_set": {"Content-Encoding": "gzip",
                                            "X-Req": "kept"}})
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, "timeout")
    hl = _lower(hdrs)
    assert "content-encoding" not in hl, hdrs
    assert hl.get("x-req") == "kept", hdrs


def test_req_redirect_drops_body_headers(stack):
    """nginx's page for a redirect describes none of the verdict's body
    headers either; the status-level ones and Location stay"""
    s = _stack(stack, {}, verdict={"action": "redirect", "status": 302,
                                   "location": "/else",
                                   "res_hdr_set": dict(DENY_RH),
                                   "res_body": RES_BODY})
    st, hdrs, body = s.request("/p")
    _page(st, body, 302)
    assert _lower(hdrs).get("location", "").endswith("/else"), hdrs
    _body_stripped(hdrs)


# ---- the fail-close 503 and 500 on the request stream ----

REPL_FAILS = {
    # the replacement never completes: xngin_timeout
    "no-last": ({"stream_body_size": PAGE_LEN,
                 "stream_stop_before_last": True}, "timeout", True),
    # the body was never captured: the replacement cannot be put in
    "uncaptured": ({"stream_body": "REPLACED"}, "repl", False),
}
REPL = {"action": "allow", "body_stream": True,
        "res_hdr_set": dict(MIXED_HDRS), "res_body": RES_BODY}


@pytest.mark.parametrize("how", list(REPL_FAILS))
def test_req_failed_replacement_503_drops_representation(stack, how):
    behavior, err, inspect = REPL_FAILS[how]
    s = _stack(stack, behavior, REPL, extra="xngin_body_replace on;",
               body_inspect=inspect, timeout="600ms")
    h0 = hits(s)
    st, hdrs, body = s.request("/p", method="POST", data=b"original",
                               headers={"content-type": "text/plain"})
    _page(st, body, 503)
    _fail_stripped(hdrs)
    assert all(" act=allow " in ln for ln in logged_503(s, err))
    assert hits(s) == h0
    _no_alerts(s)


def test_req_replacement_lost_mid_upload_503_drops_representation(stack):
    """the replacement verdict lands while the upload is in flight, then
    the agent conn is lost: the fail policy answers (body_post's lost
    stream) once the upload is in"""
    s = _stack(stack, {}, REPL, early=True, timeout="5s",
               extra="xngin_body_replace on;")
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    try:
        sock.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                     b"Content-Type: text/plain\r\nContent-Length: 8\r\n\r\n"
                     b"orig")
        a = s.agents[0]
        st_ = wait_stats(a, lambda d: d.get("verdicts", 0) >= 1)
        assert st_.get("verdicts", 0) >= 1, st_
        a.kill()
        stacklib.poll(
            lambda: s.status()["groups"][0]["agents"][0]["conns"],
            lambda cs: not any(x["ready"] for x in cs), 5)
        _quiet(sock, 0.3)
        sock.sendall(b"inal")
        buf = _read_all(sock, 6)
    finally:
        sock.close()
    st, h, body = parse_head(buf)
    _page(st, body, 503)
    _fail_stripped(_one(h))
    assert all(" act=allow " in ln for ln in logged_503(s, "down"))


DOWN = ("location /h/ { xngin_enable on; xngin_group waf; "
        "try_files /no-such-file @down; }\n"
        "location @down { xngin_enable on; xngin_group down; "
        "proxy_pass http://backend; }\n")


@pytest.mark.parametrize("how", ["hop", "chain"])
def test_dispatch_failure_503_drops_earlier_ops(stack, how):
    """an earlier verdict's ops meet a group with no agent under fail
    close: after a try_files hop (the 503 returns inline through the
    phase handler), or as step 2 of a chain (through terminal)"""
    allow = {"action": "allow", "res_hdr_set": dict(MIXED_HDRS),
             "res_body": RES_BODY}
    kw = {"extra_groups": {"down": [dead_sock(f"fbh-{how}")]},
          "agents_rules": [rules(default=allow)], "loglevel": "info"}
    if how == "hop":
        s = stack(loc_blocks=PLAIN + DOWN, **kw).start()
        path = "/h/x"
    else:
        s = stack(loc_blocks=PLAIN,
                  loc_group="xngin_group waf; xngin_group down;",
                  **kw).start()
        path = "/p"
    h0 = hits(s)
    st, hdrs, body = s.request(path)
    _page(st, body, 503)
    _fail_stripped(hdrs)
    assert logged_503(s, "down")
    assert hits(s) == h0


def test_req_malformed_verdict_500_drops_representation(stack):
    s = _stack(stack, {}, {"action": "bogus",
                           "res_hdr_set": dict(MIXED_HDRS),
                           "res_body": RES_BODY}, body_inspect=False)
    st, hdrs, body = s.request("/p")
    _page(st, body, 500)
    _fail_stripped(hdrs)


@pytest.mark.parametrize("behavior, verdict, page", [
    ({}, {"action": "deny", "status": 403, "body": "DENYPAGE\n",
          "content_type": CTYPE, "res_body": RES_BODY}, b"DENYPAGE\n"),
    ({"stream_body_size": PAGE_LEN}, _deny({"res_body": RES_BODY}), PAGE),
], ids=["inline", "streamed"])
def test_deny_page_not_replaced_by_res_body(stack, behavior, verdict, page):
    """a deny's own page goes out intact, not the verdict's res-body"""
    s = _stack(stack, behavior, verdict, body_inspect=False)
    st, _, body = s.request("/p")
    assert (st, body) == (403, page), (st, body[:300])


# ---- the module's refusals ----

def test_deny_page_bad_body_400_drops_representation(stack):
    """a deny with a page, and a body nginx cannot parse: the discard's
    400 answers, nginx's page, which the page's headers do not
    describe"""
    s = _stack(stack, {}, {"action": "deny", "status": 403,
                           "body": "denied body", "content_type": CTYPE,
                           "res_hdr_set": dict(MIXED_HDRS)},
               body_inspect=False)
    buf, _, _ = raw_exchange(
        s.listen_port, b"POST /p HTTP/1.1\r\nHost: x\r\n"
        b"Transfer-Encoding: chunked\r\n\r\nzz\r\n", timeout=4)
    st, h, body = parse_head(buf)
    _page(st, body, 400)
    _fail_stripped(_one(h))


def test_upfront_413_after_hop_drops_earlier_ops(stack):
    """a verdict allows with ops, try_files hops to a location whose
    body cap the declared length is over: its 413 is not the allowed
    response"""
    blocks = PLAIN + ("location /u/ { xngin_enable on; xngin_group waf; "
                      "try_files /no-such-file @big; }\n"
                      "location @big { xngin_enable on; xngin_group waf; "
                      "xngin_body_inspect on; xngin_body_max 1k; "
                      "proxy_pass http://backend; }\n")
    s = stack(agents_rules=[rules(default={
        "action": "allow", "res_hdr_set": dict(MIXED_HDRS),
        "res_body": RES_BODY})], loglevel="info", loc_blocks=blocks).start()
    st, hdrs, body = s.request("/u/x", method="POST", data=b"x" * 4096,
                               headers={"content-type": "text/plain"})
    _page(st, body, 413)
    _fail_stripped(hdrs)


def test_chunked_413_after_early_allow_drops_its_ops(stack):
    """an early allow with ops, then a chunked upload past
    xngin_body_max: the 413 is not the allowed response"""
    s = _stack(stack, {}, {"action": "allow",
                           "res_hdr_set": dict(MIXED_HDRS),
                           "res_body": RES_BODY}, early=True,
               timeout="5s", extra="xngin_body_max 64;")
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    try:
        sock.sendall(_chunked_head() + chunk(b"orig"))
        st_ = wait_stats(s.agents[0], lambda d: d.get("verdicts", 0) >= 1)
        assert st_.get("verdicts", 0) >= 1, st_
        sock.sendall(chunk(b"x" * 128) + b"0\r\n\r\n")
        buf = _read_all(sock, 6)
    finally:
        sock.close()
    st, h, body = parse_head(buf)
    _page(st, body, 413)
    _fail_stripped(_one(h))


# /setban makes group g2 ban the client; /b/ allows through group waf,
# then try_files hops to @banned in g2
BAN_RULE = {"match": {"uri_contains": "/setban"},
            "verdict": {"action": "allow"},
            "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                     "ttl": 60}}}


def _ban_blocks(banned_extra, more=""):
    return PLAIN + ("location /setban { xngin_enable on; xngin_group g2; "
                    "proxy_pass http://backend; }\n"
                    "location /b/ { xngin_enable on; xngin_group waf; "
                    "try_files /no-such-file @banned; }\n"
                    "location @banned { xngin_enable on; xngin_group g2; "
                    f"{banned_extra} proxy_pass http://backend; }}\n"
                    + more)


def test_ban_after_hop_drops_earlier_ops(stack):
    """a verdict allows with ops, try_files hops to a location of a
    group that banned the client: its 403 is not the allowed response"""
    r = rules(default={"action": "allow", "res_hdr_set": dict(MIXED_HDRS),
                       "res_body": RES_BODY}, req_rules=[BAN_RULE])
    s = stack(agents_rules=[r], extra_groups={"g2": [0]}, loglevel="info",
              loc_blocks=_ban_blocks("xngin_response on;")).start()
    a = s.agents[0]
    assert s.request("/setban")[0] == 200
    stacklib.poll(lambda: s.request("/b/x")[0], lambda x: x == 403, 3)
    n0 = a.fresh_stats()["notifies"]
    st, hdrs, body = s.request("/b/x")
    _page(st, body, 403)
    _fail_stripped(hdrs)
    # the waf group's verdict allowed /b/x: the ban answered after the hop
    st_ = wait_stats(a, lambda d: d.get("notifies", 0) > n0)
    assert st_.get("notifies") == n0 + 1, st_


def test_ban_unheld_error_page_drops_earlier_ops(stack):
    """as above, the banned location holds no response, and its 403
    hops on through error_page to a location that does: that location
    restores the earlier verdict's ops stripped as for the 403"""
    r = rules(default={"action": "allow", "res_hdr_set": dict(MIXED_HDRS)},
              req_rules=[BAN_RULE])
    blocks = _ban_blocks("error_page 403 = @after;",
                         "location @after { xngin_group waf; "
                         "xngin_response on; proxy_set_header X-Via after; "
                         "proxy_pass http://backend; }\n")
    s = stack(agents_rules=[r], extra_groups={"g2": [0]}, loglevel="info",
              loc_blocks=blocks).start()
    assert s.request("/setban")[0] == 200
    # the backend echoes the request headers: X-Via marks @after
    stacklib.poll(lambda: s.request("/b/x")[2], lambda b: b"x-via" in b, 3)
    st, hdrs, body = s.request("/b/x")
    assert st == 200 and b'"x-via": "after"' in body, (st, body[:300])
    _fail_stripped(hdrs)


def test_hop_cache_entry_keeps_no_earlier_ops(stack, raw_backend):
    """location A's verdict sets a per-client cookie and unsets an
    upstream header, try_files hops to @B whose allow is cached: the
    entry holds B's verdict only, so neither a second client through A
    nor one reaching B's key directly gets the first client's ops"""
    be = raw_backend({"/": http_resp(200, {"X-Backend-Tag": "b1"},
                                     b"ok\n")})

    blocks = ("location /hc/ { xngin_enable on; xngin_group ga; "
              "try_files /no-such-file @hcb; }\n"
              "location @hcb { xngin_enable on; xngin_group gb; "
              f"{CACHE_KEY} proxy_pass http://{be.addr}; }}\n"
              "location /hd/ { xngin_enable on; xngin_group gb; "
              f"xngin_cache_key /hc/x; proxy_pass http://{be.addr}; }}\n")
    unset = ["X-Backend-Tag"]
    s = stack(agents_rules=[rules(req_rules=[_per_user("a", unset),
                                             _per_user("b", unset)]),
                            rules(default={"action": "allow",
                                           "res_hdr_set": {"X-B": "b"},
                                           "cache_ttl": 60})],
              extra_groups={"ga": [0], "gb": [1]}, loglevel="info",
              main_extra=CACHE_ZONE, loc_blocks=blocks).start()

    def get(path, user=None):
        u = f"X-User: {user}\r\n" if user else ""
        buf, _, _ = raw_exchange(s.listen_port, (
            f"GET {path} HTTP/1.1\r\nHost: x\r\n{u}"
            "Connection: close\r\n\r\n").encode())
        st, h, _ = parse_head(buf)
        assert st == 200, buf[:300]
        return h

    ha = get("/hc/x", "a")
    hb = get("/hc/x", "b")
    hd = get("/hd/x")
    # B saw only the first request: the other two were cache hits
    st_ = wait_stats(s.agents[1], lambda d: d.get("notifies", 0) >= 1)
    assert st_.get("notifies") == 1, st_
    assert ha.get("set-cookie") == ["sid=a"], ha
    assert hb.get("set-cookie") == ["sid=b"], hb
    assert "set-cookie" not in hd, hd
    assert "x-backend-tag" not in ha and "x-backend-tag" not in hb, (ha, hb)
    assert hd.get("x-backend-tag") == ["b1"], hd
    for h in (ha, hb, hd):
        assert h.get("x-b") == ["b"], h


@pytest.mark.parametrize("how", ["try_files", "error_page"])
def test_cached_allow_ops_survive_hop(stack, raw_backend, how):
    """a cached allow's replayed res-hdr ops survive a later hop as
    the live verdict's do: the hit's response carries them like the
    miss's"""
    be = raw_backend({"/": http_resp(200, {"X-Backend-Tag": "b1"},
                                     b"ok\n"),
                      "/ca/": http_resp(404, {}, b"nope\n")})
    if how == "try_files":
        hop = "try_files /no-such-file @cab;"
    else:
        hop = (f"proxy_pass http://{be.addr}; proxy_intercept_errors on; "
               "error_page 404 = @cab;")
    # @cab proxies to the backend root: /ca/ itself answers 404
    blocks = ("location /ca/ { xngin_enable on; xngin_group ga; "
              f"{CACHE_KEY} {hop} }}\n"
              "location @cab { xngin_enable on; xngin_group gb; "
              f"rewrite ^ /ok break; proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[rules(default={
                                "action": "allow",
                                "res_hdr_set": {"X-Cached": "1",
                                                "Set-Cookie": "sid=c"},
                                "res_hdr_unset": ["X-Backend-Tag"],
                                "cache_ttl": 60}),
                            rules(default={"action": "allow"})],
              extra_groups={"ga": [0], "gb": [1]}, loglevel="info",
              main_extra=CACHE_ZONE, loc_blocks=blocks).start()

    for phase in ("miss", "hit"):
        buf, _, _ = raw_exchange(s.listen_port, (
            "GET /ca/x HTTP/1.1\r\nHost: x\r\n"
            "Connection: close\r\n\r\n").encode())
        st, h, body = parse_head(buf)
        assert (st, body) == (200, b"ok\n"), (phase, buf[:300])
        assert h.get("x-cached") == ["1"], (phase, h)
        assert h.get("set-cookie") == ["sid=c"], h
        assert "x-backend-tag" not in h, h
    # A's agent saw only the first request: the second was a cache hit
    st_ = wait_stats(s.agents[0], lambda d: d.get("notifies", 0) >= 1)
    assert st_.get("notifies") == 1, st_

@pytest.mark.skipif(not stacklib.HAVE_FAULT,
                    reason="needs a build with -DXNGIN_FAULT (the fault hook)")
def test_cached_deny_read_failure_500_drops_earlier_ops(stack):
    """location A allows with ops, try_files hops to @B whose deny is
    cached with a page over the lookup's 512-byte staging buffer; on
    the hit the grown buffer fails (cache_tail): the 500 is a failure,
    not the cached deny, and keeps none of A's representation"""
    blocks = PLAIN + ("location /cf/ { xngin_enable on; xngin_group ga; "
                      "try_files /no-such-file @cfb; }\n"
                      "location @cfb { xngin_enable on; xngin_group gb; "
                      f"{CACHE_KEY} proxy_pass http://backend; }}\n")
    s = stack(agents_rules=[rules(default={"action": "allow",
                                           "res_hdr_set": dict(MIXED_HDRS)}),
                            rules(default={"action": "deny", "status": 403,
                                           "body": "d" * 1024,
                                           "cache_ttl": 60})],
              extra_groups={"ga": [0], "gb": [1]}, loglevel="info",
              main_extra=CACHE_ZONE, loc_blocks=blocks,
              nginx_env={"XNGIN_FAULT": "cache_tail:1"}).start()
    st, _, body = s.request("/cf/x")
    assert (st, body) == (403, b"d" * 1024), (st, body[:300])
    h0 = hits(s)
    st, hdrs, body = s.request("/cf/x")
    _page(st, body, 500)
    _fail_stripped(hdrs)
    assert hits(s) == h0
    # B's agent saw only the first request: the second was a hit
    st_ = wait_stats(s.agents[1], lambda d: d.get("notifies", 0) >= 1)
    assert st_.get("notifies") == 1, st_
    log = s.wait_log(lambda log: any(
        ln.startswith("500 ") and " err=nomem " in ln
        for ln in log.splitlines()))
    assert " err=nomem " in log, log
    stacklib.assert_injected(s.error_log(), [("cache_tail", 1)])


# ---- digests: never on a body they were not computed over ----

def test_replaced_body_drops_upstream_digest(stack, raw_backend):
    """res-body replaces the upstream's body: the upstream's digests
    describe bytes the client never gets"""
    digests = {k: DENY_RH[k] for k in ("Content-Digest", "Repr-Digest",
                                       "Digest")}
    be = raw_backend({"/d/": http_resp(
        200, dict(digests, **{"Content-Type": "text/plain"}),
        b"upstream body\n")})
    s = stack(agents_rules=[rules(res_rules=[
        {"match": {"uri_contains": "/d/"},
         "verdict": {"action": "allow", "res_body": "REPLACED\n"}}])],
        loglevel="info",
        loc_blocks=xloc("/d/", f"proxy_pass http://{be.addr};")).start()
    st, hdrs, body = s.request("/d/x")
    assert (st, body) == (200, b"REPLACED\n"), (st, body[:200])
    hl = _lower(hdrs)
    for n in digests:
        assert n.lower() not in hl, hdrs


# ---- subrequests: their verdict ops reach no response ----

SUB_RH = {"X-Sub": "s", "WWW-Authenticate": 'Basic realm="sub"'}


def _auth_blocks(cache=False):
    key = CACHE_KEY if cache else ""
    return ("location /am/ { xngin_enable on; xngin_group waf; "
            "auth_request /xauth; proxy_pass http://backend; }\n"
            "location = /xauth { internal; xngin_enable on; "
            f"xngin_group waf; {key} proxy_pass http://backend; }}\n")


@pytest.mark.skipif(not stacklib.HAVE_AUTH, reason="no auth_request")
@pytest.mark.parametrize("sub", ["allow", "deny"])
@pytest.mark.parametrize("main_rh", [True, False],
                         ids=["main-has-res-hdr", "main-no-res-hdr"])
def test_auth_subrequest_res_hdr_set_stays_off_main(stack, main_rh, sub):
    """the main request's verdict runs before auth_request (a dynamic
    module's access handler runs first); the /xauth subrequest's
    verdict carries res-hdr-set.  Nothing of it reaches the main
    response: an allowed subrequest lets main answer 200, a plain deny
    401 makes auth_request answer 401"""
    main_v = {"action": "allow"}
    if main_rh:
        main_v["res_hdr_set"] = {"X-Main": "m"}
    sub_v = {"action": sub, "res_hdr_set": dict(SUB_RH)}
    if sub == "deny":
        sub_v["status"] = 401
    s = stack(agents_rules=[rules(default=main_v, req_rules=[
        {"match": {"uri_contains": "/xauth"}, "verdict": sub_v}])],
        loglevel="info", loc_blocks=_auth_blocks()).start()
    st, hdrs, _ = s.request("/am/x")
    assert st == (200 if sub == "allow" else 401), hdrs
    hl = _lower(hdrs)
    if main_rh:
        assert hl.get("x-main") == "m", hdrs
    assert "x-sub" not in hl, hdrs
    assert "www-authenticate" not in hl, hdrs


@pytest.mark.skipif(not stacklib.HAVE_AUTH, reason="no auth_request")
def test_auth_subrequest_ops_not_restored_after_redirect(stack):
    """main's verdict sets X-Main and passes auth_request (whose
    subrequest verdict carries res-hdr-set), then try_files hops to a
    named location that only holds the response: the ops main restores
    there are its own, not the subrequest's"""
    blocks = ("location /rd/ { xngin_enable on; xngin_group waf; "
              "auth_request /xauth; try_files /no-such-file @rdback; }\n"
              "location @rdback { xngin_group waf; xngin_response on; "
              "proxy_pass http://backend; }\n"
              "location = /xauth { internal; xngin_enable on; "
              "xngin_group waf; proxy_pass http://backend; }\n")
    s = stack(agents_rules=[rules(
        default={"action": "allow", "res_hdr_set": {"X-Main": "m"}},
        req_rules=[{"match": {"uri_contains": "/xauth"},
                    "verdict": {"action": "allow",
                                "res_hdr_set": dict(SUB_RH)}}])],
        loglevel="info", loc_blocks=blocks).start()
    st, hdrs, _ = s.request("/rd/x")
    assert st == 200, hdrs
    hl = _lower(hdrs)
    assert hl.get("x-main") == "m", hdrs
    assert "x-sub" not in hl, hdrs
    assert "www-authenticate" not in hl, hdrs


@pytest.mark.skipif(not stacklib.HAVE_AUTH, reason="no auth_request")
def test_auth_subrequest_cache_entry_keeps_no_main_headers(stack):
    """the main verdict sets a per-client cookie, the /xauth subrequest's
    allow is cached: the cache entry must not carry the first client's
    cookie to the second one"""
    s = stack(agents_rules=[rules(req_rules=[
        {"match": {"uri_contains": "/xauth"},
         "verdict": {"action": "allow", "cache_ttl": 60}},
        _per_user("a"), _per_user("b")])],
        loglevel="info", main_extra=CACHE_ZONE,
        loc_blocks=_auth_blocks(cache=True)).start()
    st, ha, _ = s.request("/am/x", headers={"X-User": "a"})
    assert st == 200, ha
    st, hb, _ = s.request("/am/x", headers={"X-User": "b"})
    assert st == 200, hb
    # main a, /xauth (stored), main b: the second /xauth was a hit
    st_ = wait_stats(s.agents[0], lambda d: d.get("notifies", 0) >= 3)
    assert st_.get("notifies") == 3, st_
    assert _lower(ha).get("set-cookie") == "sid=a", ha
    assert _lower(hb).get("set-cookie") == "sid=b", hb


# ---- h2: upstream trailers arriving while the page / replacement is
#      due (h1 frames those answers by Content-Length, no trailers) ----

TR_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
           b"Transfer-Encoding: chunked\r\nTrailer: X-Secret\r\n"
           b"Connection: close\r\n\r\n")
TR_BODY = chunk(b"payload\n") + b"0\r\nX-Secret: s3cr3t-token\r\n\r\n"
TR_PROXY = ("proxy_pass_trailers on; proxy_http_version 1.1; "
            "proxy_set_header TE trailers; ")


def _trailer_stack(stack, raw_backend, tmp_path, kind):
    # the upstream's head goes out at once (the early verdict is taken
    # on it), the body and its trailers 0.3 s later: well before the
    # page's or replacement's LAST (>= 1.2 s), or the page's timeout
    be = raw_backend({"/t/": slow_handler(TR_HEAD, [TR_BODY], 0,
                                          first_delay=0.3)})
    if kind == "replacement":
        blocks = xloc("/t/", TR_PROXY + f"proxy_pass http://{be.addr};",
                      timeout="2s")
        return stack(agents_rules=[rules()], loc_blocks=blocks,
                     go_agent=repl_agent_cmd(tmp_path, "early", 3, 600),
                     loglevel="info", srv_extra="http2 on;").start()
    behavior = {"early": True, "stream_body_size": PAGE_LEN}
    if kind == "page":
        behavior["stream_gap_ms"] = 600
        tmo = "2s"
    else:   # failed-page
        behavior["stream_stop_before_last"] = True
        tmo = "1200ms"
    blocks = xloc("/t/", TR_PROXY + f"proxy_pass http://{be.addr};",
                  timeout=tmo)
    v = {"action": "deny", "status": 403, "content_type": CTYPE,
         "body_stream": True}
    return stack(agents_rules=[rules(res_rules=[
        {"match": {"uri_contains": "/t/"}, "verdict": v,
         "behavior": behavior}])],
        loc_blocks=blocks, loglevel="info", srv_extra="http2 on;").start()


@pytest.mark.skipif(not stacklib.HAVE_PROXY_TRAILERS,
                    reason="no proxy_pass_trailers")
@pytest.mark.skipif(not stacklib.HAVE_H2, reason="no http_v2_module")
@pytest.mark.parametrize("kind", ["page", "failed-page", "replacement"])
def test_h2_late_upstream_trailers_not_leaked(stack, raw_backend, tmp_path,
                                              kind):
    """h2 sends trailers as a HEADERS frame after the body: none of the
    upstream's may follow an answer that replaced its body"""
    s = _trailer_stack(stack, raw_backend, tmp_path, kind)
    t0 = time.monotonic()
    c = _H2c(s.listen_port)
    c.sock.settimeout(8)
    try:
        c.send_headers(1, "GET", "/t/x", end_stream=True)
        c.flush()
        c.pump(lambda: c.resp.get(1, {}).get("done"))
    finally:
        c.close()
    took = time.monotonic() - t0
    r = c.resp[1]
    st, body = int(r["headers"][":status"]), r["body"]
    assert took > 0.5, "the answer came before the upstream finished"
    if kind == "replacement":
        assert st == 200 and b"REDACTED-PART-2" in body, (st, body[:200])
    elif kind == "page":
        assert st == 403 and body == PAGE, (st, body[:200])
    else:
        assert st == 403 and b"403 Forbidden" in body, (st, body[:200])
    assert b"payload" not in body and b"s3cr3t-token" not in body
    assert "x-secret" not in (r.get("trailers") or {}), r.get("trailers")
