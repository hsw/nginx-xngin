"""`xngin_head_uninspectable deny|pass|trim`: a request NOTIFY still over the
agent conn's negotiated max-frame-size after the slim drops is never
sent (the agent would kill the conn); the directive, not `xngin_fail`,
decides what happens to the request.

deny (the default) answers 494, which nginx renders as its own "400
Request Header Or Cookie Too Large", the answer to its native header
limit; pass skips the step and the request goes on uninspected; an
async step is shed; trim drops whole `headers` entries, largest
first, until the NOTIFY fits, flags it `headers-truncated` and names
them in `headers-dropped` (deny when nothing droppable is left). Each
case logs one info line naming the conn's cap, counts once in the
group's `head_oversize` and sets `$xngin_error` to `head-oversize`.
Covered in every dispatch caller: the access phase, a chain's next
step (after a verdict), a request held for a connecting conn, and the
retries after a timeout and after a lost conn."""

import json
import socket
import time

import pytest

import stacklib
import xnap
from resp_path_util import hits, raw_exchange, req_notifies
from test_deny_body_stream import MIXED_HDRS, _H2c
from test_deny_fallback_headers import _fail_stripped
from test_integration import miniwaf_bin
from test_sdk_sink import sink_gate_bin

assert miniwaf_bin and sink_gate_bin   # fixtures: imported for pytest

ALLOW = {"default": {"action": "allow"}, "rules": []}

# ~21 KB of headers: over the default 16 KiB frame cap, within nginx's
# default large_client_header_buffers (4 8k)
PAD = {f"x-pad{i}": "p" * 7000 for i in range(3)}
# over a 4 KiB cap (LOW_CAP), under the default one
SMALL_PAD = {"x-pad": "p" * 6000}
LOW_CAP = {"hello_seq": [{"max_frame": 4096}] * 16}

TRIM = "xngin_head_uninspectable trim;"
TRIMMED = "headers dropped to fit"
EXHAUSTED = "every droppable header dropped"
BIG_HDRS = "large_client_header_buffers 4 32k;"
# two xngin_var values (one config token is at most 4 KiB) over a 4 KiB
# cap on their own
BIG_VARS = 'xngin_var big1 "{0}"; xngin_var big2 "{0}";'.format("b" * 3000)
# distinct sizes: x-pad1 is the largest; dropping it alone fits 16 KiB
PAD3 = {"x-pad0": "p" * 6000, "x-pad1": "p" * 8000, "x-pad2": "p" * 7000,
        "x-keep": "k"}

HITS = "location = /__hits__ { proxy_pass http://backend; }\n"
LOG_FORMAT = ("log_format hlog '$request_uri $status err=$xngin_error';"
              " log_format rlog '$request_uri $xngin_reason';"
              " log_format clog '$request_uri cache=$xngin_cache';")
LOG = "access_log logs/head.log hlog;"
OVER = "over the max-frame-size"
TOO_LARGE = b"Request Header Or Cookie Too Large"

# DISCON code 2 (overloaded), sent by the stub in place of a verdict:
# the conn drains, no new stream goes to it
DISCON = xnap.enc_frame(
    xnap.FT_DISCON, 0, 0, 0,
    xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(2)))
    + xnap.enc_kv("reason", "head-test"))


def _stack(stack, agents_rules, srv_extra="", loc_blocks="", main_extra="",
           **kw):
    return stack(agents_rules=agents_rules,
                 main_extra=LOG_FORMAT + " " + main_extra,
                 srv_extra=LOG + " " + srv_extra, loglevel="info",
                 loc_blocks=HITS + loc_blocks, **kw).start()


def _line(s, uri):
    """the head.log line of `uri` (waits for it), without the uri"""
    log = s.wait_log(lambda t: stacklib.uri_lines(t, uri), name="head.log")
    lines = stacklib.uri_lines(log, uri)
    assert len(lines) == 1, lines
    return lines[0].split(" ", 1)[1]


def _over_lines(s):
    return [ln for ln in s.error_log().splitlines() if OVER in ln]


def _head_over(s):
    """{group: its head_oversize counter}"""
    return {g["name"]: g["head_oversize"] for g in s.status()["groups"]}


def _one_over_line(s, cap, what, group="waf"):
    """one info line, and the group's head_oversize counter at one (no
    other group counts)"""
    lines = _over_lines(s)
    assert len(lines) == 1, lines
    assert "[info]" in lines[0], lines[0]
    assert f"{OVER} {cap}" in lines[0], lines[0]
    assert what in lines[0], lines[0]
    ho = _head_over(s)
    assert ho[group] == 1 and sum(ho.values()) == 1, ho


def _too_large(st, body):
    assert st == 400, (st, body[:200])
    assert TOO_LARGE in body, body[:200]


def _req_notifies(agent):
    return req_notifies(agent.fresh_stats())


def _last_req(agent, uri, timeout=3.0):
    n = stacklib.poll(lambda: agent.fresh_stats().get("last_request") or {},
                      lambda v: v.get("uri") == uri, timeout)
    assert n.get("uri") == uri, n
    return n


def _hdr_names(n):
    return [h[0] for h in n.get("headers", [])]


def _conn_survived(s, a, n):
    """a small request still reaches agent `a`, its `n`th NOTIFY"""
    assert s.request("/after")[0] == 200
    assert stacklib.poll(lambda: _req_notifies(a), lambda v: v >= n,
                         3.0) == n


@pytest.mark.parametrize("fail", ["close", "open"])
def test_default_denies_under_either_fail_mode(stack, fail):
    s = _stack(stack, [ALLOW], fail=fail)
    a = s.agents[0]
    h0 = hits(s)
    st, _, body = s.request("/big", headers=PAD)
    _too_large(st, body)
    assert _line(s, "/big") == "400 err=head-oversize"
    assert hits(s) == h0
    _one_over_line(s, 16384, "deny")
    assert _req_notifies(a) == 0
    _conn_survived(s, a, 1)


def test_pass_sends_request_and_body_uninspected(stack):
    s = _stack(stack, [ALLOW], fail="close",
               loc_extra="xngin_head_uninspectable pass; "
                         "xngin_body_inspect on;")
    a = s.agents[0]
    st, _, body = s.request("/p", method="POST", data=b"hello=1",
                            headers=PAD)
    assert st == 200, body[:200]
    got = json.loads(body)
    assert got["body"] == "hello=1"
    assert got["headers"]["x-pad0"] == PAD["x-pad0"]
    assert _line(s, "/p") == "200 err=head-oversize"
    _one_over_line(s, 16384, "pass")
    assert _req_notifies(a) == 0
    assert a.fresh_stats()["bodies"] == 0


def test_async_step_is_shed(stack):
    s = _stack(stack, [ALLOW], loc_extra="xngin_mode async;")
    a = s.agents[0]
    st, _, _ = s.request("/as", headers=PAD)
    assert st == 200
    assert _line(s, "/as") == "200 err=head-oversize"
    _one_over_line(s, 16384, "shed")
    # counted as a head oversize (its own counter), not as a shed of a
    # full or lost conn
    assert s.status()["groups"][0]["shed"] == 0
    assert _req_notifies(a) == 0


@pytest.mark.parametrize("policy,want", [("deny", 400), ("pass", 200)])
def test_chain_next_step_over_its_cap(stack, policy, want):
    """the second step's agent negotiated a 4 KiB cap: its dispatch runs
    after the first step's verdict, in event context"""
    s = _stack(stack, [ALLOW, dict(ALLOW, **LOW_CAP)],
               extra_groups={"g1": [0], "g2": [1]},
               loc_group="xngin_group g1;\n            xngin_group g2;",
               loc_extra=f"xngin_head_uninspectable {policy};")
    a, b = s.agents
    h0 = hits(s)
    st, _, body = s.request("/chain", headers=SMALL_PAD)
    assert st == want, body[:200]
    if want == 400:
        assert TOO_LARGE in body
    assert hits(s) == h0 + (want == 200)
    assert _line(s, "/chain") == f"{want} err=head-oversize"
    _one_over_line(s, 4096, policy, group="g2")
    assert _req_notifies(a) == 1
    assert _req_notifies(b) == 0


@pytest.mark.parametrize("policy,want", [("deny", 400), ("pass", 200)])
def test_held_request_over_cap_on_wake(stack, policy, want):
    """held at worker start for the connecting conn, which then
    negotiates a 4 KiB cap: the first dispatch runs from the wake"""
    s = _stack(stack, [dict(ALLOW, hello_delay=0.5, **LOW_CAP)],
               timeout="3s", agent_ready=False, fail="open",
               loc_extra=f"xngin_head_uninspectable {policy};")
    st, _, body = s.request("/held", headers=SMALL_PAD)
    assert st == want, body[:200]
    if want == 400:
        assert TOO_LARGE in body
    assert _line(s, "/held") == f"{want} err=head-oversize"
    assert s.status()["groups"][0]["held"] == 1
    _one_over_line(s, 4096, policy)
    assert _req_notifies(s.agents[0]) == 0


RETRY_RULES = {"default": {"action": "allow"}, "rules": [
    # the conn drains: the stream times out, the retry picks another
    {"match": {"uri_contains": "/discon"},
     "behavior": {"raw_hex": DISCON.hex()}},
    # malformed bytes: the engine drops the conn, the retry picks another
    {"match": {"uri_contains": "/garbage"}, "behavior": {"garbage": True}}]}


@pytest.mark.parametrize("policy", ["deny", "pass", "trim"])
@pytest.mark.parametrize("path", ["/discon", "/garbage"],
                         ids=["timeout", "conn-lost"])
def test_retry_onto_lower_cap_conn(stack, path, policy):
    """the first agent (16 KiB) takes the NOTIFY and fails the stream;
    the retry lands on the second agent's 4 KiB conn, where it is over
    the cap.  The DISCON'd stream retries only once the 1 s timeout
    ran out; the lost conn retries at once"""
    s = _stack(stack, [RETRY_RULES, dict(ALLOW, **LOW_CAP)], fail="open",
               timeout="1s", loc_extra=f"xngin_head_uninspectable {policy};")
    a, b = s.agents
    t0 = time.monotonic()
    st, _, body = s.request(path, headers=SMALL_PAD)
    took = time.monotonic() - t0
    assert took >= 1.0 if path == "/discon" else took < 1.0, took
    if policy == "deny":
        _too_large(st, body)
    else:
        assert st == 200, body[:200]
    assert _line(s, path) == f"{st} err=head-oversize"
    assert _req_notifies(a) == 1
    if policy == "trim":
        n = _last_req(b, path)
        assert n["headers-truncated"] is True
        assert n["headers-dropped"] == "x-pad"
        _one_over_line(s, 4096, "1 " + TRIMMED)
    else:
        _one_over_line(s, 4096, policy)
        assert _req_notifies(b) == 0


def test_retry_pass_mid_chain_runs_next_step(stack):
    """pass on a retry in the chain's first step: the next step still
    inspects the request"""
    s = _stack(stack, [RETRY_RULES, dict(ALLOW, **LOW_CAP), ALLOW],
               fail="close", timeout="1s",
               extra_groups={"g1": [0, 1], "g2": [2]},
               loc_group="xngin_group g1;\n            xngin_group g2;",
               loc_extra="xngin_head_uninspectable pass;")
    a, b, c = s.agents
    st, _, body = s.request("/garbage", headers=SMALL_PAD)
    assert st == 200, body[:200]
    _one_over_line(s, 4096, "pass", group="g1")
    assert [_req_notifies(x) for x in (a, b)] == [1, 0]
    assert _last_req(c, "/garbage")["uri"] == "/garbage"


@pytest.mark.parametrize("how", ["hop", "chain"])
def test_deny_drops_earlier_verdict_ops(stack, how):
    """an earlier verdict allows with response ops, then the next
    NOTIFY is over its conn's 4 KiB cap: the 494 is a refusal of the
    module's own and takes none of the representation.  After a
    try_files hop (returned inline through the phase handler), or as
    step 2 of a chain (through terminal)"""
    allow = {"default": {"action": "allow", "res_hdr_set": dict(MIXED_HDRS)},
             "rules": []}
    kw = dict(extra_groups={"g1": [0], "g2": [1]})
    if how == "hop":
        s = _stack(stack, [allow, dict(ALLOW, **LOW_CAP)],
                   loc_blocks=("location /h/ { xngin_enable on; "
                               "xngin_group g1; "
                               "try_files /no-such-file @low; }\n"
                               "location @low { xngin_enable on; "
                               "xngin_group g2; "
                               "proxy_pass http://backend; }\n"), **kw)
        path = "/h/x"
    else:
        s = _stack(stack, [allow, dict(ALLOW, **LOW_CAP)],
                   loc_group="xngin_group g1;\n            xngin_group g2;",
                   **kw)
        path = "/chain"
    a, b = s.agents
    h0 = hits(s)
    st, hdrs, body = s.request(path, headers=SMALL_PAD)
    _too_large(st, body)
    _fail_stripped(hdrs)
    assert hits(s) == h0
    _one_over_line(s, 4096, "deny", group="g2")
    assert _req_notifies(a) == 1
    assert _req_notifies(b) == 0


def _read_for(sock, secs):
    """whatever the server sends within `secs`"""
    buf = b""
    deadline = time.monotonic() + secs
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return buf
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except (socket.timeout, ConnectionResetError):
            return buf
        if not d:
            return buf
        buf += d


def _pad_lines(pad=PAD):
    return "".join(f"{k}: {v}\r\n" for k, v in pad.items()).encode()


@pytest.mark.parametrize("inspect", [True, False], ids=["body", "nobody"])
def test_expect_continue_not_sent(stack, inspect):
    s = _stack(stack, [ALLOW],
               loc_extra="xngin_body_inspect on;" if inspect else "")
    got, _, _ = raw_exchange(
        s.listen_port,
        b"POST /exp HTTP/1.1\r\nHost: x\r\n" + _pad_lines()
        + b"Content-Length: 1000\r\nExpect: 100-continue\r\n\r\n",
        timeout=1.0)
    assert b"100 Continue" not in got, got[:120]
    assert got.startswith(b"HTTP/1.1 400 "), got[:80]


@pytest.mark.parametrize("inspect", [True, False], ids=["body", "nobody"])
def test_keepalive_after_denied_post(stack, inspect):
    """the denied POST's body is drained: the next request on the conn
    is read and served"""
    s = _stack(stack, [ALLOW],
               loc_extra="xngin_body_inspect on;" if inspect else "")
    req = (b"POST /ka HTTP/1.1\r\nHost: x\r\n" + _pad_lines()
           + b"Content-Length: 11\r\n\r\nhello=world"
           + b"GET /next HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    buf, eof, _ = raw_exchange(s.listen_port, req, timeout=5)
    assert buf.startswith(b"HTTP/1.1 400 "), buf[:80]
    assert buf.count(b"HTTP/1.1 ") == 2, buf[:400]
    second = buf[buf.index(b"HTTP/1.1 ", 1):]
    assert second.startswith(b"HTTP/1.1 200 "), second[:80]
    assert b'"path": "/next"' in second


def test_error_page_hop_sees_head_oversize(stack):
    """nginx matches error_page on the internal 494 (as for its own
    header limit): the hop's location sees $xngin_error"""
    s = _stack(stack, [ALLOW],
               loc_extra="error_page 494 = /errpage;",
               loc_blocks="location = /errpage { xngin_enable off; "
                          "return 200 \"err=$xngin_error\\n\"; }\n")
    st, _, body = s.request("/ep", headers=PAD)
    assert st == 200
    assert body == b"err=head-oversize\n"


# the fallback proxies with the client's body unread: x-got-body is
# what a body read there (and a 100 Continue to invite it) would carry
FB_HOP = "error_page 494 = @fb;"
FB_LOC = ("location @fb { proxy_pass http://backend; "
          "proxy_pass_request_body off; "
          "proxy_set_header Content-Length \"\"; "
          "proxy_set_header X-Got-Body $request_body; }\n")


def _response_or_continue(sock, secs):
    """the bytes up to a complete response, or up to an interim 100
    Continue (nginx then waits for the body), within `secs`"""
    buf = b""
    deadline = time.monotonic() + secs
    while b"100 Continue" not in buf:
        head, sep, rest = buf.partition(b"\r\n\r\n")
        if sep:
            n = [int(ln.split(b":", 1)[1]) for ln in head.split(b"\r\n")
                 if ln.lower().startswith(b"content-length:")]
            if n and len(rest) >= n[0]:
                break
        left = deadline - time.monotonic()
        if left <= 0:
            break
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
    return buf


@pytest.mark.parametrize("where", ["access", "held", "timeout", "conn-lost"])
def test_denied_post_body_not_read_by_error_page_hop(stack, where):
    """a deny from an event (a held request's wake, the retries after a
    timeout and after a lost conn) answers as the access phase's: the
    body is not invited (no 100 Continue) and is drained before an
    `error_page 494 = @fb` hop, whose proxy_pass reads no body; the
    next request on the conn is served"""
    kw = dict(loc_extra=FB_HOP, loc_blocks=FB_LOC)
    if where == "access":
        s, path, pad = _stack(stack, [ALLOW], **kw), "/dp", PAD
    elif where == "held":
        s = _stack(stack, [dict(ALLOW, hello_delay=0.5, **LOW_CAP)],
                   timeout="3s", agent_ready=False, fail="open", **kw)
        path, pad = "/dp", SMALL_PAD
    else:
        s = _stack(stack, [RETRY_RULES, dict(ALLOW, **LOW_CAP)],
                   fail="open", timeout="1s", **kw)
        path = "/discon" if where == "timeout" else "/garbage"
        pad = SMALL_PAD
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=5)
    try:
        c.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\n".encode()
                  + _pad_lines(pad)
                  + b"Content-Length: 11\r\nExpect: 100-continue\r\n\r\n")
        first = _response_or_continue(c, 4.0)
        assert b"100 Continue" not in first, first[:200]
        assert first.startswith(b"HTTP/1.1 200 "), first[:200]
        got = json.loads(first.partition(b"\r\n\r\n")[2])
        assert "x-got-body" not in got["headers"], got["headers"]
        assert got["body"] == ""
        c.sendall(b"hello=world" b"GET /next HTTP/1.1\r\nHost: x\r\n"
                  b"Connection: close\r\n\r\n")
        second = _read_for(c, 3.0)
    finally:
        c.close()
    assert second.startswith(b"HTTP/1.1 200 "), second[:200]
    assert b'"path": "/next"' in second
    assert _line(s, path) == "200 err=head-oversize"
    _one_over_line(s, 4096 if pad is SMALL_PAD else 16384, "deny")


def _h2_req(port, path, headers, body=None):
    """(status, body) of one h2c request carrying `headers` (a POST
    when `body` is given)"""
    c = _H2c(port)
    try:
        c.send_headers(1, "POST" if body is not None else "GET", path,
                       end_stream=body is None, extra=headers.items())
        if body is not None:
            c.conn.send_data(1, body, end_stream=True)
        c.flush()
        c.pump(lambda: c.resp.get(1, {}).get("done"))
    finally:
        c.close()
    r = c.resp[1]
    return int(r["headers"][":status"]), r["body"]


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="needs http_v2_module")
@pytest.mark.parametrize("post", [False, True], ids=["get", "post"])
def test_h2_request_over_cap(stack, post):
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)], srv_extra="http2 on;")
    h0 = hits(s)
    st, body = _h2_req(s.listen_port, "/h2", SMALL_PAD,
                       body=b"hello=1" if post else None)
    _too_large(st, body)
    assert _line(s, "/h2") == "400 err=head-oversize"
    assert hits(s) == h0
    assert _req_notifies(s.agents[0]) == 0
    # the conn's other streams go on: a small request on a fresh conn
    assert _h2_req(s.listen_port, "/h2b", {})[0] == 200


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="needs http_v2_module")
def test_h2_trim(stack):
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)], srv_extra="http2 on;",
               loc_extra=TRIM)
    st, body = _h2_req(s.listen_port, "/h2t", SMALL_PAD)
    assert st == 200, body[:200]
    n = _last_req(s.agents[0], "/h2t")
    assert n["headers-dropped"] == "x-pad"
    assert n["http-version"] == "2.0"


def test_response_inspection_skips_own_answer(stack):
    s = _stack(stack, [ALLOW], loc_extra="xngin_response on;")
    a = s.agents[0]
    st, _, body = s.request("/resp", headers=PAD)
    _too_large(st, body)
    assert _line(s, "/resp") == "400 err=head-oversize"
    st = a.fresh_stats()
    assert st.get("notifies", 0) == 0, st


@pytest.mark.parametrize("cap,base", [(4096, 3000), (16384, 15500)])
def test_just_under_cap_is_unaffected(stack, cap, base):
    """a NOTIFY whose frame is exactly the cap goes out; one byte more
    is over it.  At 4 KiB and at the 16 KiB default"""
    if cap == 4096:
        s = _stack(stack, [dict(ALLOW, **LOW_CAP)])
    else:   # one header line over nginx's default 8 KiB buffers
        s = _stack(stack, [ALLOW], srv_extra=BIG_HDRS)
    a = s.agents[0]
    assert s.request("/u1", headers={"x-pad": "p" * base})[0] == 200
    stacklib.poll(lambda: _req_notifies(a), lambda v: v >= 1, 3.0)
    p1 = a.fresh_stats()["last_notify_len"]
    # frame header: a 1-byte type, a 4-byte length, then the sid and
    # fid varints (one byte each here)
    room = cap - 7 - p1
    assert 0 < room < 1000, p1
    st, _, _ = s.request("/u2", headers={"x-pad": "p" * (base + room)})
    assert st == 200
    stacklib.poll(lambda: _req_notifies(a), lambda v: v >= 2, 3.0)
    assert a.fresh_stats()["last_notify_len"] == cap - 7
    assert _line(s, "/u2") == "200 err=-"
    assert _head_over(s) == {"waf": 0}
    st, _, body = s.request("/u3",
                            headers={"x-pad": "p" * (base + room + 1)})
    _too_large(st, body)
    assert _req_notifies(a) == 2
    assert _head_over(s) == {"waf": 1}


def test_server_level_inherited(stack):
    s = _stack(stack, [ALLOW], fail="close",
               srv_extra="xngin_head_uninspectable pass;",
               loc_blocks="location /deny/ { xngin_enable on; "
                          "xngin_group waf; xngin_head_uninspectable deny; "
                          "proxy_pass http://backend; }\n")
    assert s.request("/inh", headers=PAD)[0] == 200
    st, _, body = s.request("/deny/x", headers=PAD)
    _too_large(st, body)


@pytest.mark.parametrize("policy,want", [
    ("deny", 400), ("pass", 200), ("trim", 200), ("async", 200)])
def test_counter_once_per_over_cap_notify(stack, policy, want):
    """head_oversize rises once per over-cap NOTIFY whatever the policy
    (a trim that fits counts too); an async step is not also counted in
    shed. In the status JSON, Prometheus and (on Angie) the API tree"""
    extra = ("xngin_mode async;" if policy == "async"
             else f"xngin_head_uninspectable {policy};")
    s = _stack(stack, [ALLOW], loc_extra=extra, loc_blocks=(
        "location = /metrics { xngin_status prometheus; }\n"
        + ("location /api/ { api /status/http/xngin/; }\n"
           if stacklib.HAVE_API else "")))
    for i in range(3):
        st, _, body = s.request(f"/c{i}", headers=PAD3)
        assert st == want, body[:200]
    g = s.status()["groups"][0]
    assert (g["head_oversize"], g["shed"]) == (3, 0), g
    st, _, body = s.request("/metrics")
    assert st == 200
    assert 'xngin_head_oversize_total{group="waf"} 3' in body.decode(), body
    if stacklib.HAVE_API:
        st, _, body = s.request("/api/groups/waf/head_oversize")
        assert (st, json.loads(body)) == (200, 3), body


@pytest.mark.parametrize("where,extra,msg", [
    ("loc", "xngin_head_uninspectable bogus;", "expected deny|pass|trim"),
    ("loc", "xngin_head_uninspectable deny; xngin_head_uninspectable pass;",
     '"xngin_head_uninspectable" directive is duplicate'),
    # server and location only
    ("http", "xngin_head_uninspectable pass;",
     '"xngin_head_uninspectable" directive is not allowed here'),
])
def test_config_rejects(stack, where, extra, msg):
    s = stack(agents_rules=[ALLOW],
              **({"loc_extra": extra} if where == "loc"
                 else {"main_extra": extra}))
    rc, err = s.nginx_t()
    assert rc == 1, err
    assert any(msg in ln for ln in err.splitlines() if "[emerg]" in ln), err


# ---------- trim ----------

def test_trim_drops_largest_header(stack):
    s = _stack(stack, [ALLOW], loc_extra=TRIM)
    a = s.agents[0]
    st, _, body = s.request("/t?q=1", headers=PAD3)
    assert st == 200, body[:200]
    # trimming shapes the NOTIFY only: upstream gets every header
    got = json.loads(body)
    assert got["headers"]["x-pad1"] == PAD3["x-pad1"]
    n = _last_req(a, "/t?q=1")
    assert n["headers-truncated"] is True
    assert n["headers-dropped"] == "x-pad1"
    names = _hdr_names(n)
    assert "x-pad1" not in names
    for k in ("x-pad0", "x-pad2", "x-keep", "host"):
        assert k in names, names
    assert n["method"] == "GET"
    assert n["host"] == "127.0.0.1"
    assert a.fresh_stats()["last_notify_len"] <= 16384 - 7
    assert _line(s, "/t?q=1") == "200 err=head-oversize"
    _one_over_line(s, 16384, "1 " + TRIMMED)
    assert _req_notifies(a) == 1


def test_trim_agent_deny_honoured(stack):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"header": {"x-keep": "bad"}},
         "verdict": {"action": "deny", "status": 403}}]}
    s = _stack(stack, [rules], loc_extra=TRIM)
    h0 = hits(s)
    st, _, _ = s.request("/td", headers=dict(PAD3, **{"x-keep": "bad"}))
    assert st == 403
    assert hits(s) == h0
    n = _last_req(s.agents[0], "/td")
    assert n["headers-dropped"] == "x-pad1"


def test_trim_keeps_content_encoding_under_body_inspect(stack):
    """content-encoding is the largest entry but body inspection needs
    it: the next largest goes, and the BODY stream follows"""
    s = _stack(stack, [ALLOW],
               loc_extra=TRIM + " xngin_body_inspect on;")
    a = s.agents[0]
    hdrs = {"Content-Encoding": "g" * 8000, "x-pad1": "p" * 6000,
            "x-pad2": "p" * 5000}
    st, _, body = s.request("/tb", method="POST", data=b"hello=1",
                            headers=hdrs)
    assert st == 200, body[:200]
    assert json.loads(body)["body"] == "hello=1"
    n = _last_req(a, "/tb")
    assert n["headers-dropped"] == "x-pad1"
    assert [h[1] for h in n["headers"]
            if h[0] == "content-encoding"] == ["g" * 8000]
    st = stacklib.poll(a.fresh_stats, lambda v: v["req_last"] >= 1, 3.0)
    assert st["req_last"] == 1 and st["bodies"] >= 1, st


def test_trim_huge_content_encoding_denied(stack):
    """under body inspection a content-encoding alone over the cap is
    never dropped: everything else goes, still over, deny"""
    s = _stack(stack, [ALLOW], srv_extra=BIG_HDRS,
               loc_extra=TRIM + " xngin_body_inspect on;")
    h0 = hits(s)
    st, _, body = s.request("/thc", headers={
        "Content-Encoding": "g" * 20000, "x-keep": "k"})
    _too_large(st, body)
    assert hits(s) == h0
    assert _line(s, "/thc") == "400 err=head-oversize"
    _one_over_line(s, 16384, EXHAUSTED)
    assert _req_notifies(s.agents[0]) == 0


@pytest.mark.skipif(not stacklib.HAVE_FAULT,
                    reason="needs a build with -DXNGIN_FAULT (the fault hook)")
@pytest.mark.parametrize("fail,mode", [("close", "sync"), ("open", "sync"),
                                       ("open", "async")])
def test_trim_no_memory_denied(stack, fail, mode):
    """the trim allocations fail: denied (an async step shed) whatever
    xngin_fail says, and the info line names the allocation failure,
    not an exhausted trim; the next request trims"""
    extra = TRIM + (" xngin_mode async;" if mode == "async" else "")
    s = _stack(stack, [ALLOW], fail=fail, loc_extra=extra,
               nginx_env={"XNGIN_FAULT": "head_trim:1"})
    a = s.agents[0]
    h0 = hits(s)
    st, _, body = s.request("/tnm", headers=PAD3)
    if mode == "async":
        assert st == 200, body[:200]
        assert hits(s) == h0 + 1
        want = "async step shed, no memory to trim"
    else:
        _too_large(st, body)
        assert hits(s) == h0
        want = "request denied, no memory to trim"
    assert _line(s, "/tnm") == f"{st} err=head-oversize"
    _one_over_line(s, 16384, want)
    assert EXHAUSTED not in _over_lines(s)[0]
    assert _req_notifies(a) == 0
    stacklib.assert_injected(s.error_log(), [("head_trim", 1)])

    assert s.request("/tnm2", headers=PAD3)[0] == 200
    n = _last_req(a, "/tnm2")
    assert n["headers-dropped"] == "x-pad1"
    lines = _over_lines(s)
    assert len(lines) == 2 and "1 " + TRIMMED in lines[1], lines


def test_trim_skips_excluded_header(stack):
    """an excluded header is never encoded: not a candidate, not
    listed, even when it is the largest"""
    s = _stack(stack, [ALLOW], srv_extra=BIG_HDRS,
               loc_extra=TRIM + " xngin_header_exclude x-ex;")
    hdrs = {"x-ex": "e" * 9000, "x-pad1": "p" * 7000,
            "x-pad2": "p" * 6000, "x-pad3": "p" * 5000}
    assert s.request("/tx", headers=hdrs)[0] == 200
    n = _last_req(s.agents[0], "/tx")
    assert n["headers-dropped"] == "x-pad1"
    names = _hdr_names(n)
    assert "x-ex" not in names
    assert "x-pad2" in names and "x-pad3" in names


def _raw_get(port, uri, lines):
    req = (f"GET {uri} HTTP/1.1\r\nHost: x\r\n" + "".join(lines)
           + "Connection: close\r\n\r\n").encode()
    buf, _, _ = raw_exchange(port, req, timeout=5)
    return buf


def test_trim_same_name_listed_once(stack):
    """many entries of one long name: each drop saves the whole entry
    (the name is listed once), so it converges.  The test backend
    refuses over 100 headers: none go upstream"""
    s = _stack(stack, [ALLOW], srv_extra=BIG_HDRS,
               loc_extra=TRIM + " proxy_pass_request_headers off;")
    name = "x-" + "n" * 60
    buf = _raw_get(s.listen_port, "/ts",
                   [f"{name}: {i:04d}\r\n" for i in range(300)])
    assert buf.startswith(b"HTTP/1.1 200 "), buf[:80]
    n = _last_req(s.agents[0], "/ts")
    assert n["headers-dropped"] == name
    kept = _hdr_names(n).count(name)
    assert 0 < kept < 300
    sent = s.agents[0].fresh_stats()["last_notify_len"]
    assert sent <= 16384 - 7
    # no more dropped than needed: one entry back (name length varint,
    # name, type byte, value length varint, 4-byte value; the name
    # stays listed) would be over the cap
    assert sent + 1 + len(name) + 1 + 1 + 4 > 16384 - 7, sent


def test_trim_drop_overhead_converges(stack):
    """long unique names, short values: each drop saves only part of
    its entry (the name joins headers-dropped); the drops still
    converge under a 4 KiB cap"""
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)], loc_extra=TRIM)
    a = s.agents[0]
    hdrs = [f"x-h{i:02d}-{'n' * 45}: {'v' * 30}\r\n" for i in range(50)]
    buf = _raw_get(s.listen_port, "/to", hdrs)
    assert buf.startswith(b"HTTP/1.1 200 "), buf[:80]
    n = _last_req(a, "/to")
    dropped = n["headers-dropped"].split(",")
    assert len(dropped) == len(set(dropped)) and 0 < len(dropped) < 50
    names = _hdr_names(n)
    for d in dropped:
        assert d not in names
    assert sum(1 for x in names if x.startswith("x-h")) == 50 - len(dropped)
    assert a.fresh_stats()["last_notify_len"] <= 4096 - 7


def test_trim_drop_overhead_denied(stack):
    """long unique names with one-byte values: dropping every entry
    still leaves a headers-dropped list over the 4 KiB cap — deny"""
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)], loc_extra=TRIM)
    hdrs = [f"x-h{i:03d}-{'n' * 60}: v\r\n" for i in range(80)]
    buf = _raw_get(s.listen_port, "/tod", hdrs)
    assert buf.startswith(b"HTTP/1.1 400 "), buf[:80]
    _one_over_line(s, 4096, EXHAUSTED)
    assert _req_notifies(s.agents[0]) == 0


@pytest.mark.parametrize("raw", [False, True], ids=["headers", "none"])
def test_trim_nothing_droppable_denied(stack, raw):
    """an xngin_var alone over the cap: no header drop can help (the
    HTTP/1.0 request without headers has no candidate at all)"""
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)],
               loc_extra=TRIM + " " + BIG_VARS)
    if raw:
        buf, _, _ = raw_exchange(s.listen_port, b"GET /tn HTTP/1.0\r\n\r\n",
                                 timeout=5)
        head, _, body = buf.partition(b"\r\n\r\n")
        st = int(head.split(b" ", 2)[1])
    else:
        st, _, body = s.request("/tn")
    _too_large(st, body)
    assert _line(s, "/tn") == "400 err=head-oversize"
    _one_over_line(s, 4096, EXHAUSTED)
    assert _req_notifies(s.agents[0]) == 0


def test_trim_async_exhausted_is_shed(stack):
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)],
               loc_extra=TRIM + " xngin_mode async; " + BIG_VARS)
    assert s.request("/tas")[0] == 200
    assert _line(s, "/tas") == "200 err=head-oversize"
    _one_over_line(s, 4096, "shed")
    assert _req_notifies(s.agents[0]) == 0


@pytest.mark.parametrize("where", ["chain", "held"])
def test_trim_in_event_context(stack, where):
    """the chain's second step and a held request's first dispatch run
    from events: trim fits the NOTIFY there too"""
    if where == "chain":
        s = _stack(stack, [ALLOW, dict(ALLOW, **LOW_CAP)],
                   extra_groups={"g1": [0], "g2": [1]},
                   loc_group="xngin_group g1;\n            xngin_group g2;",
                   loc_extra=TRIM)
        a = s.agents[1]
    else:
        s = _stack(stack, [dict(ALLOW, hello_delay=0.5, **LOW_CAP)],
                   timeout="3s", agent_ready=False, fail="open",
                   loc_extra=TRIM)
        a = s.agents[0]
    st, _, body = s.request("/te", headers=SMALL_PAD)
    assert st == 200, body[:200]
    n = _last_req(a, "/te")
    assert n["headers-dropped"] == "x-pad"
    assert _line(s, "/te") == "200 err=head-oversize"
    _one_over_line(s, 4096, "1 " + TRIMMED,
                   group="g2" if where == "chain" else "waf")


@pytest.mark.parametrize("pad", [False, True], ids=["small", "trimmed"])
def test_trim_leaves_response_notify_alone(stack, pad):
    """the http-response NOTIFY shares emit_headers with no mask: no
    trim fields and every response header, also for a request whose
    NOTIFY was trimmed (its req-headers, over the cap as a whole, are
    the slim drop's, never a trim's); a small head keeps every request
    header in req-headers"""
    s = _stack(stack, [ALLOW], loc_extra=TRIM + " xngin_response on;")
    a = s.agents[0]
    hdrs = dict(PAD3) if pad else {"x-one": "1", "x-two": "2"}
    assert s.request("/tr", headers=hdrs)[0] == 200
    if pad:
        assert _last_req(a, "/tr")["headers-dropped"] == "x-pad1"
    r = stacklib.poll(lambda: a.fresh_stats().get("last_response") or {},
                      lambda v: v.get("uri") == "/tr", 3.0)
    kvs = r["kvs"]
    assert "headers-truncated" not in kvs and "headers-dropped" not in kvs
    assert "x-backend-tag" in r["headers"], r["headers"]
    if pad:
        assert "req-headers" not in kvs
    else:
        req = [h[0] for h in kvs["req-headers"]]
        for k in ("host", "x-one", "x-two"):
            assert k in req, req


# ---------- the shipped Rust example agents deny a trimmed head ----------

GATE_STATUS = 451     # sink_gate's deny status here: no other path uses it


@pytest.mark.parametrize("agent", ["mini_waf", "sink_gate"])
def test_example_agents_deny_trimmed_head(stack, agent, request):
    """mini_waf and sink_gate deny a NOTIFY flagged `headers-truncated`
    as they deny a truncated body, with or without a body (sink_gate:
    the body sink and `handle`); the same request untrimmed passes"""
    binary = request.getfixturevalue(
        {"mini_waf": "miniwaf_bin", "sink_gate": "sink_gate_bin"}[agent])
    if agent == "mini_waf":
        argv, want = [binary, "--listen", "{listen}"], 403
    else:
        argv = [binary, "--listen", "{listen}", "--deny-marker", "EVIL",
                "--status", str(GATE_STATUS)]
        want = GATE_STATUS
    s = _stack(stack, [ALLOW], go_agent=argv, fail="close",
               srv_extra="access_log logs/reason.log rlog;",
               loc_extra=TRIM + " xngin_body_inspect on; "
                         "xngin_upload_drain off;")
    h0 = hits(s)
    assert s.request("/eg", headers=PAD3)[0] == want
    st, _, _ = s.request("/ep", method="POST", data=b"a=1", headers=PAD3)
    assert st == want
    assert hits(s) == h0
    log = s.wait_log(lambda t: stacklib.uri_lines(t, "/ep"), name="reason.log")
    for uri in ("/eg", "/ep"):
        line = stacklib.uri_lines(log, uri)
        assert len(line) == 1 and line[0].endswith("headers truncated"), line
    small = {"x-keep": "k"}
    assert s.request("/eg2", headers=small)[0] == 200
    assert s.request("/ep2", method="POST", data=b"a=1",
                     headers=small)[0] == 200


def _raw_head(port, uri, lines):
    """the status of a raw request carrying `lines` as written (case
    and duplicates kept)"""
    return int(_raw_get(port, uri, lines).split(b" ", 2)[1])


def test_trim_drop_order_case_and_names(stack):
    """drops go largest first, equal sizes in list order; a name sent in
    mixed case and twice is listed once, lower-cased"""
    s = _stack(stack, [ALLOW], srv_extra=BIG_HDRS, loc_extra=TRIM)
    a = s.agents[0]
    lines = ["X-Big: " + "b" * 6500 + "\r\n",
             "X-Mi2: " + "m" * 5800 + "\r\n",
             "x-BIG: " + "b" * 6000 + "\r\n",
             "X-Mid: " + "m" * 5800 + "\r\n",
             "X-Low: " + "l" * 5000 + "\r\n"]
    assert _raw_head(s.listen_port, "/tc", lines) == 200
    n = _last_req(a, "/tc")
    # 6500 and 6000 out still leave ~16.6 KB: the first 5800 (X-Mi2,
    # listed first) goes too, X-Mid stays
    assert n["headers-dropped"] == "x-big,x-mi2"
    names = _hdr_names(n)
    assert "x-big" not in names and "x-mi2" not in names
    assert "x-mid" in names and "x-low" in names


def test_trim_content_encoding_is_a_candidate_without_body_inspect(stack):
    """without body inspection content-encoding is an ordinary header"""
    s = _stack(stack, [ALLOW], loc_extra=TRIM)
    hdrs = {"Content-Encoding": "g" * 8000, "x-pad1": "p" * 6000,
            "x-pad2": "p" * 5000}
    assert s.request("/tce", headers=hdrs)[0] == 200
    assert _last_req(s.agents[0], "/tce")["headers-dropped"] \
        == "content-encoding"


def test_trim_keeps_body_parsing_headers_under_body_inspect(stack):
    """under body inspection a padded Content-Type is the largest entry
    but the agent picks the body parser by it: the next largest goes"""
    s = _stack(stack, [ALLOW], loc_extra=TRIM + " xngin_body_inspect on;")
    a = s.agents[0]
    ctype = "application/x-www-form-urlencoded; x=" + "c" * 8000
    hdrs = {"Content-Type": ctype, "x-pad1": "p" * 6000,
            "x-pad2": "p" * 5000}
    st, _, body = s.request("/tct", method="POST", data=b"hello=1",
                            headers=hdrs)
    assert st == 200, body[:200]
    n = _last_req(a, "/tct")
    assert n["headers-dropped"] == "x-pad1"
    hv = dict(n["headers"])
    assert hv["content-type"] == ctype and hv["content-length"] == "7"


def test_trim_candidates_follow_header_include(stack):
    """an allow-list leaves the unlisted header out: not a candidate,
    not listed, even when it is the largest"""
    s = _stack(stack, [ALLOW], srv_extra=BIG_HDRS,
               loc_extra=TRIM + " xngin_header_include x-b x-c x-d;")
    hdrs = {"x-a": "a" * 9000, "x-b": "b" * 7000, "x-c": "c" * 6000,
            "x-d": "d" * 5000}
    assert s.request("/ti", headers=hdrs)[0] == 200
    n = _last_req(s.agents[0], "/ti")
    assert n["headers-dropped"] == "x-b"
    assert sorted(_hdr_names(n)) == ["x-c", "x-d"]


def test_trim_async_step_fits(stack):
    """an async step trims too: the NOTIFY goes out flagged, nothing
    shed"""
    s = _stack(stack, [ALLOW], loc_extra=TRIM + " xngin_mode async;")
    a = s.agents[0]
    assert s.request("/tay", headers=PAD3)[0] == 200
    n = _last_req(a, "/tay")
    assert n["headers-dropped"] == "x-pad1"
    _one_over_line(s, 16384, "1 " + TRIMMED)
    assert s.status()["groups"][0]["shed"] == 0


@pytest.mark.parametrize("policy,want", [
    ("deny", 400), ("pass", 200), ("trim", 200)])
def test_chunked_body_over_cap(stack, policy, want):
    """a chunked upload under body inspection: the NOTIFY goes out
    before the body is read; deny drains it (keep-alive survives: the
    next request, to a location without xngin, is served), pass sends
    it upstream, trim streams it to the agent"""
    s = _stack(stack, [ALLOW], loc_extra=(
        f"xngin_head_uninspectable {policy}; xngin_body_inspect on;"))
    a = s.agents[0]
    h0 = hits(s)
    req = (b"POST /ck HTTP/1.1\r\nHost: x\r\n" + _pad_lines()
           + b"Transfer-Encoding: chunked\r\n\r\n"
             b"7\r\nhello=1\r\n0\r\n\r\n"
           + b"GET /__xngin_probe__ HTTP/1.1\r\nHost: x\r\n"
             b"Connection: close\r\n\r\n")
    buf, _, _ = raw_exchange(s.listen_port, req, timeout=5)
    assert buf.startswith(f"HTTP/1.1 {want} ".encode()), buf[:120]
    assert buf.count(b"HTTP/1.1 ") == 2, buf[:400]
    assert b"HTTP/1.1 204 " in buf
    assert _line(s, "/ck") == f"{want} err=head-oversize"
    if policy == "deny":
        assert hits(s) == h0
    else:
        assert b'"body": "hello=1"' in buf
    if policy == "trim":
        st = stacklib.poll(a.fresh_stats, lambda v: v["req_last"] >= 1, 3.0)
        assert st["bodies"] >= 1, st
        assert _last_req(a, "/ck")["headers-dropped"] == "x-pad0"
    else:
        assert _req_notifies(a) == 0


def test_cache_bypassed_over_cap(stack):
    """an over-cap request (pass) neither stores a verdict nor counts as
    a miss: the next small request with its key misses, the one after
    hits"""
    rules = {"default": {"action": "allow", "cache_ttl": 60}, "rules": []}
    s = _stack(stack, [rules], main_extra="xngin_cache_zone vc:1m;",
               srv_extra="access_log logs/cache.log clog;",
               loc_extra="xngin_head_uninspectable pass; "
                         "xngin_cache_key $uri;")
    assert s.request("/cb", headers=PAD)[0] == 200
    assert s.request("/cb")[0] == 200
    assert s.request("/cb")[0] == 200
    log = s.wait_log(lambda t: len(stacklib.uri_lines(t, "/cb")) >= 3,
                     name="cache.log")
    assert [ln.split(" ", 1)[1] for ln in stacklib.uri_lines(log, "/cb")] \
        == ["cache=bypass", "cache=miss", "cache=hit"]


@pytest.mark.skipif(not stacklib.HAVE_AUTH,
                    reason="nginx built without auth_request_module")
def test_auth_request_subrequest_over_cap(stack):
    """deny in an auth_request subrequest: auth_request takes only 2xx,
    401 and 403, so the client gets its 500 (as for the fail-close
    503); pass lets the subrequest allow"""
    s = _stack(stack, [dict(ALLOW, **LOW_CAP)], loc_blocks=(
        "location /sub/ { xngin_enable off; auth_request /authz; "
        "proxy_pass http://backend; }\n"
        "location = /authz { xngin_enable on; xngin_group waf; "
        "proxy_pass http://backend; }\n"
        "location /subp/ { xngin_enable off; auth_request /authp; "
        "proxy_pass http://backend; }\n"
        "location = /authp { xngin_enable on; xngin_group waf; "
        "xngin_head_uninspectable pass; proxy_pass http://backend; }\n"))
    assert s.request("/sub/x", headers=SMALL_PAD)[0] == 500
    assert s.request("/subp/x", headers=SMALL_PAD)[0] == 200
    ho = _head_over(s)
    assert ho == {"waf": 2}, ho
    assert _req_notifies(s.agents[0]) == 0
