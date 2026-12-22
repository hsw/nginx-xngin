"""Request-side failure paths through the module's fault hook
(module.h, built with -DXNGIN_FAULT).

A BODY frame of a streamed request body that cannot be queued while
the agent conn stays up (`XNGIN_FAULT=conn_queue@body:<n>`; the
zero-copy frames of a body read into one buffer:
`conn_queue_ref@body:<n>`) ends the stream at once: the engine ABORTs
it with the stream's next frame id (SPEC 3.4) and the fail policy
answers once the body is read, as for a conn lost mid-upload; no later
chunk goes out on the stream. The request body filter once skipped the
frame and sent the next chunk in its place (the agent judged a body
with a hole in it and got its LAST), and before that also advanced
`ctx->frame_id` for the lost frame.

The streamed bodies here are chunked, except the one-buffer case: a
declared body that fits one buffer (`request_body_in_single_buf`)
queues its data frames through conn_queue_ref.

Dispatch failures: a NOTIFY encoded in the request pool (its
encode-in-place pkt failed, `pkt_reserve`) that cannot be queued
fails the step before the agent hears of the stream; a buffered body's
BODY frame that cannot be queued after the NOTIFY was ABORTs the
stream, and when that ABORT cannot be queued either the engine resets
the agent conn.

A verdict's hdr-set or hdr-unset without memory (`hdr_edit`) fails the
step and leaves the client's headers as they came."""

import re
import socket
import time

import pytest

from resp_path_util import http_resp, raw_backend  # noqa: F401
from resp_tap_util import (CONN_RESET, conn_streams, down_logged,
                           group_stat, wait_stats)
import stacklib

pytestmark = pytest.mark.skipif(
    not stacklib.HAVE_FAULT,
    reason="needs a build with -DXNGIN_FAULT (the fault hook)")

ALLOW = {"default": {"action": "allow"}, "rules": []}
BODY = "xngin_body_inspect on; xngin_body_max 64k;"
HEAD = (b"POST /up HTTP/1.1\r\nHost: example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n")
CHUNK = b"200\r\n" + b"a" * 0x200 + b"\r\n"
CHUNK2 = b"200\r\n" + b"b" * 0x200 + b"\r\n"
END = b"0\r\n\r\n"
STATUS = "location = /status { xngin_status; }\n"


def _status(c):
    resp = b""
    while b"\r\n" not in resp:
        d = c.recv(4096)
        if not d:
            break
        resp += d
    m = re.match(rb"HTTP/1\.1 (\d{3}) ", resp)
    assert m, resp[:80]
    return int(m.group(1))


def _aborted(agent, n, orphans=0):
    """n streams ended with ABORT, each frame id the stream's next.
    orphans: ABORTs of streams the stub had already decided (it drops
    a stream at its LAST), whose frame ids it no longer checks"""
    st = stacklib.poll(agent.stats, lambda x: x.get("aborts", 0) >= n, 3.0)
    assert st["aborts"] == n
    assert st["orphan_aborts"] == orphans and st["orphan_bodies"] == 0
    assert st["fid_gaps"] == [], "frame id skipped on the stream"
    assert st["fid_checked"] >= n - orphans, st
    return st


def _lost(s, want):
    """the stream that lost a frame: one NOTIFY and its ABORT, no
    BODY LAST and no verdict (the fail policy answered as down); the
    conn kept, with its slot free"""
    down_logged(s, want)
    _aborted(s.agents[0], 1)
    st = s.agents[0].fresh_stats()
    assert st["notifies"] == 1 and st["aborts"] == 1, st
    assert st["req_last"] == 0 and st["verdicts"] == 0, st
    assert st["conns"] == 1, st
    assert conn_streams(s) == [0]
    log = s.error_log()
    assert "conn reset" not in log
    return st, log


def _send(port, *parts, wait=None):
    """send the parts on one conn, calling wait() between them; the
    response status"""
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        for i, part in enumerate(parts):
            if i and wait:
                wait()
            c.sendall(part)
        return _status(c)
    finally:
        c.close()


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_body_last_fault_ends_stream(stack, fail, want):
    """the empty final buf's BODY LAST cannot be queued: the agent got
    the NOTIFY and one BODY frame, then the ABORT with the id right
    after the BODY's. The body is in, so the fail policy answers at
    once, long before the step timeout, and nothing is retried"""
    s = stack(agents_rules=[ALLOW], loc_extra=BODY, fail=fail,
              timeout="5s", loc_blocks=STATUS,
              nginx_env={"XNGIN_FAULT": "conn_queue@body:2"}).start()
    a = s.agents[0]
    t0 = time.monotonic()
    assert _send(s.listen_port, HEAD + CHUNK, END,
                 wait=lambda: stacklib.poll(
                     a.stats, lambda x: x.get("bodies", 0) >= 1, 3.0)) == want
    assert time.monotonic() - t0 < 3

    st, log = _lost(s, want)
    assert st["bodies"] == 1
    stacklib.assert_injected(log, [("conn_queue", 2)])


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_body_data_fault_ends_stream(stack, fail, want):
    """the first data frame cannot be queued, and the LAST in the same
    filter call is not sent after it: no BODY frame reaches the agent,
    the ABORT is the stream's frame 1"""
    s = stack(agents_rules=[ALLOW], loc_extra=BODY, fail=fail,
              timeout="5s", loc_blocks=STATUS,
              nginx_env={"XNGIN_FAULT": "conn_queue@body:1"}).start()
    assert _send(s.listen_port, HEAD + CHUNK + END) == want

    st, log = _lost(s, want)
    assert st["bodies"] == 0
    stacklib.assert_injected(log, [("conn_queue", 1)])


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_body_fault_mid_upload_ends_stream(stack, fail, want):
    """the first chunk's BODY frame cannot be queued while the upload
    goes on: the stream is ABORTed at once, and the next chunk and the
    LAST never go out on it (the agent would judge the second chunk
    alone and answer it). The step timeout passes during the upload
    and retries nothing: the fail policy answers when the body is in"""
    s = stack(agents_rules=[ALLOW], loc_extra=BODY, fail=fail,
              timeout="300ms", loc_blocks=STATUS,
              nginx_env={"XNGIN_FAULT": "conn_queue@body:1"}).start()
    a = s.agents[0]

    def aborted_then_timeout():
        st = stacklib.poll(a.stats, lambda x: x.get("aborts", 0) >= 1, 3.0)
        assert st.get("aborts") == 1, "the stream was not ABORTed"
        time.sleep(0.5)             # past the step timeout

    assert _send(s.listen_port, HEAD + CHUNK, CHUNK2 + END,
                 wait=aborted_then_timeout) == want

    st, log = _lost(s, want)
    assert st["bodies"] == 0
    stacklib.assert_injected(log, [("conn_queue", 1)])


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_single_buf_body_fault_ends_stream(stack, fail, want):
    """a declared body that fits one buffer streams zero-copy
    (conn_queue_ref): its first data frame cannot be queued, the
    stream is ABORTed at once and the rest of the upload never goes
    out on it"""
    s = stack(agents_rules=[ALLOW], loc_extra=BODY, fail=fail,
              timeout="5s", loc_blocks=STATUS,
              nginx_env={"XNGIN_FAULT": "conn_queue_ref@body:1"}).start()
    a = s.agents[0]
    head = (b"POST /up HTTP/1.1\r\nHost: example.test\r\n"
            b"Content-Type: text/plain\r\nContent-Length: 1024\r\n\r\n")
    assert _send(s.listen_port, head + b"a" * 512, b"b" * 512,
                 wait=lambda: stacklib.poll(
                     a.stats, lambda x: x.get("aborts", 0) >= 1, 3.0)) == want

    st, log = _lost(s, want)
    assert st["bodies"] == 0
    stacklib.assert_injected(log, [("conn_queue_ref", 1)])


def test_async_body_fault_ends_stream(stack):
    """async step: the stream that lost its BODY frame is ABORTed at
    once with the next frame id, not at its step timer. The upstream
    never answers, so the request outlives the ABORT"""
    up = socket.socket()
    up.bind(("127.0.0.1", 0))
    up.listen(8)            # never accepted: the proxy waits
    port = up.getsockname()[1]
    blocks = (f"location /up {{ xngin_enable on; xngin_group waf; "
              f"xngin_mode async; {BODY} proxy_read_timeout 2s; "
              f"proxy_pass http://127.0.0.1:{port}; }}\n")
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=blocks,
                  timeout="5s",
                  nginx_env={"XNGIN_FAULT": "conn_queue@body:1"}).start()
        a = s.agents[0]
        c = socket.create_connection(("127.0.0.1", s.listen_port),
                                     timeout=5)
        try:
            c.sendall(HEAD + CHUNK + END)
            st = _aborted(a, 1)
            assert _status(c) == 504
        finally:
            c.close()
    finally:
        up.close()

    assert st["notifies"] == 1
    assert st["bodies"] == 0 and st["verdicts"] == 0
    stacklib.assert_injected(s.error_log(), [("conn_queue", 1)])


# ---- dispatch failures ----

# two sequential steps: the body is read in full before step 1
# dispatches, and send_body queues it after the NOTIFY. An empty
# chunked body is the one empty BODY LAST, queued through conn_queue
CHAIN = dict(extra_groups={"s1": [0], "s2": [1]},
             loc_group="xngin_group s1;\n            xngin_group s2;",
             loc_extra="xngin_body_inspect on;", loc_blocks=STATUS)


def _post_empty(port):
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        c.sendall(b"POST /p HTTP/1.1\r\nHost: example.test\r\n"
                  b"Transfer-Encoding: chunked\r\n"
                  b"Connection: close\r\n\r\n" + END)
        return _status(c)
    finally:
        c.close()


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_pool_notify_queue_fault_fails_step(stack, fail, want):
    """the NOTIFY's encode-in-place pkt fails and the pool-encoded
    NOTIFY cannot be queued either: no stream reaches the agent, the
    step fails as down and the fail policy answers; the conn stays up
    and the next request is inspected"""
    s = stack(agents_rules=[ALLOW], fail=fail, loc_blocks=STATUS,
              nginx_env={"XNGIN_FAULT": "pkt_reserve:1,"
                                        "conn_queue@notify:1"}).start()
    a = s.agents[0]
    st, _, _ = s.request("/x")
    assert st == want
    down_logged(s, want)
    assert conn_streams(s) == [0]

    st, _, _ = s.request("/y")
    assert st == 200
    stt = wait_stats(a, lambda x: x["verdicts"] >= 1)
    assert stt["notifies"] == 1 and stt["verdicts"] == 1, stt
    assert stt["last_request"]["uri"] == "/y"
    assert stt["conns"] == 1, stt
    log = s.error_log()
    assert CONN_RESET not in log
    stacklib.assert_injected(log, [("pkt_reserve", 1), ("conn_queue", 1)])


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_dispatch_abort_fault_resets_conn(stack, fail, want):
    """step 1's NOTIFY is queued, its empty BODY LAST cannot be, and
    neither can the ABORT that replaces it: the engine resets the conn
    (the agent sees EOF, and the NOTIFY at most) and the step fails as
    down. Close answers 503; open moves on to step 2, whose agent
    decides. The next request is inspected by both steps, step 1 on
    the new conn"""
    s = stack(agents_rules=[ALLOW, ALLOW], fail=fail,
              nginx_env={"XNGIN_FAULT": "conn_queue@body:1,"
                                        "conn_queue@abort:1"},
              **CHAIN).start()
    a0, a1 = s.agents
    st0 = a0.fresh_stats()
    assert _post_empty(s.listen_port) == want
    down_logged(s, want)

    log = s.wait_log(CONN_RESET, name="error.log")
    assert log.count(CONN_RESET) == 1, log[-600:]
    # a0 has a conn per group (waf, s1): the s1 one ended, a new one
    # took its place
    st = wait_stats(a0, lambda x: x["conns"] == st0["conns"] + 1
                    and len(x["live"]) == len(st0["live"]))
    assert st["conns"] == st0["conns"] + 1, st
    assert len(set(st0["live"]) - set(st["live"])) == 1, (st0, st)
    # the posted close runs before the posted flush today, so the
    # NOTIFY does not go out; either way the stream ends with the conn
    n0 = st["notifies"]
    assert n0 <= 1 and st["verdicts"] == 0 and st["aborts"] == 0, st
    ready = stacklib.poll(
        lambda: [c["ready"] for c in group_stat(s, "s1")["agents"][0]
                 ["conns"]], lambda v: v == [True], 5.0)
    assert ready == [True]
    want1 = int(fail == "open")
    wait_stats(a1, lambda x: x["notifies"] >= want1)
    st1 = a1.fresh_stats()
    assert st1["notifies"] == st1["req_last"] == want1, st1

    assert _post_empty(s.listen_port) == 200
    for a, n, n_seen in ((a0, 1, n0 + 1), (a1, 1 + want1, 1 + want1)):
        wait_stats(a, lambda x: x["verdicts"] >= n)
        st = a.fresh_stats()
        assert st["notifies"] == n_seen, st
        assert st["req_last"] == st["verdicts"] == n, st
        assert st["aborts"] == 0 and st["fid_gaps"] == [], st
    stacklib.assert_injected(s.error_log(), [("conn_queue", 1)] * 2)


# ---- a request header edit without memory (hdr_edit) ----

def _edit_stack(stack, raw_backend, verdict, fault, fail="close"):
    got = []

    def h(c, req):
        got.append(req)
        c.sendall(http_resp(200, {"Content-Type": "text/plain"}, b"ok\n"))

    be = raw_backend({"/": h})
    s = stack(agents_rules=[{"default": verdict, "rules": []}], fail=fail,
              loc_blocks=(f"location /t/ {{ xngin_enable on; "
                          f"xngin_group waf; xngin_fail {fail}; "
                          f"proxy_pass http://{be.addr}; }}\n"),
              nginx_env={"XNGIN_FAULT": fault}).start()
    return s, got


def _edit_get(s, *hdrs):
    return _send(s.listen_port, (
        "GET /t/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n").encode())


def _seen(req):
    return [(k, v) for k, v in req.lines if k not in ("host", "connection")]


# the verdict's edit, the client's headers
EDITS = {
    "replace": ({"hdr_set": {"X-Tenant": "acme"}},
                [("X-Tenant", "evil"), ("X-B", "b")]),
    "replace-two": ({"hdr_set": {"X-Tenant": "acme"}},
                    [("X-Tenant", "evil1"), ("X-B", "b"),
                     ("X-Tenant", "evil2")]),
    "add": ({"hdr_set": {"X-Tenant": "acme"}}, [("X-B", "b")]),
    "unset": ({"hdr_unset": ["X-Tenant"]},
              [("X-Tenant", "evil"), ("X-B", "b")]),
}


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
@pytest.mark.parametrize("edit", list(EDITS))
def test_hdr_edit_fault_fails_step(stack, raw_backend, edit, fail, want):
    """no memory for a verdict's hdr-set or hdr-unset: the step fails by
    policy, with the client's header list as it came (it once kept a
    NULL value with a length, which proxy copied from, or an entry with
    an empty name, sent as the line ": "). The next request gets the
    edit"""
    op, hdrs = EDITS[edit]
    s, got = _edit_stack(stack, raw_backend, dict({"action": "allow"}, **op),
                         "hdr_edit:1", fail)
    lower = [(k.lower(), v) for k, v in hdrs]
    assert _edit_get(s, *hdrs) == want
    assert [_seen(r) for r in got] == ([lower] if want == 200 else [])
    s.wait_log(lambda log: any(ln.startswith(f"{want} ")
                               and " err=nomem " in ln
                               for ln in log.splitlines()))

    assert _edit_get(s, *hdrs) == 200
    tenant = [v for k, v in _seen(got[-1]) if k == "x-tenant"]
    assert tenant == ([] if edit == "unset" else ["acme"]), got[-1].lines
    log = s.error_log()
    assert "xngin: no memory for agent hdr-" in log
    assert "exited on signal" not in log
    stacklib.assert_injected(log, [("hdr_edit", 1)])


def test_hdr_edit_fault_leaves_a_deny_alone(stack, raw_backend):
    """a deny sends nothing upstream: a lost edit does not turn it into
    the fail policy's pass"""
    s, got = _edit_stack(stack, raw_backend,
                         {"action": "deny", "status": 403,
                          "hdr_set": {"X-Tenant": "acme"}},
                         "hdr_edit:1", "open")
    assert _edit_get(s, ("X-Tenant", "evil")) == 403
    assert got == []
    stacklib.assert_injected(s.error_log(), [("hdr_edit", 1)])
