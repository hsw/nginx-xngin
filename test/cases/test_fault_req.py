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
queues its data frames through conn_queue_ref."""

import re
import socket
import time

import pytest

from resp_tap_util import conn_streams, down_logged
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
