"""Async body stream left open on the agent.

Single-step `xngin_mode async` + `xngin_body_inspect on` sends the
NOTIFY with HAS_BODY and leaves the body to the content phase, which
streams BODY frames through the request body filter and ends them with
LAST. When the content phase never reads the body that way (a static
file discards it with ngx_http_discard_request_body), the client
leaves mid-upload, or a chunked body grows past xngin_body_max under
xngin_body_uninspectable deny (413), no LAST goes out. ctx_abort and
the 413 path sent ABORT only for state SENT, and an async step is DONE
right after dispatch, so the agent kept a half-open stream for every
such request. Fixed: the agent gets ABORT.
"""

import http.client
import socket
import time

ALLOW = {"default": {"action": "allow"}, "rules": []}
ASYNC_BODY = ("xngin_mode async; xngin_body_inspect on; "
              "xngin_body_max 128k; ")


def _wait(agent, pred, timeout=3.0):
    """Poll the stub's stats file (rewritten every 0.5 s)."""
    end = time.time() + timeout
    st = agent.stats()
    while not pred(st) and time.time() < end:
        time.sleep(0.1)
        st = agent.stats()
    return st


def _req_notifies(st):
    return st.get("notifies", 0) - st.get("res_notifies", 0)


def test_async_body_discarded_by_static_location_aborts(stack, tmp_path):
    """the static module answers POST with 405 and discards the body:
    no BODY frame is ever sent, so the stream must end with ABORT"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "x").write_bytes(b"static")
    blocks = (f"location /static/ {{ xngin_enable on; xngin_group waf; "
              f"{ASYNC_BODY} alias {d}/; }}\n")
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
    st, _, _ = s.request("/static/x", method="POST", data=b"a=1&b=2",
                         headers={"content-type":
                                  "application/x-www-form-urlencoded"})
    assert st == 405
    st = _wait(s.agents[0], lambda x: x.get("aborts", 0) >= 1)
    assert _req_notifies(st) == 1
    assert st["aborts"] == 1, "async body stream left open on the agent"
    assert st["bodies"] == 0 and st["verdicts"] == 0


def test_async_body_client_gone_mid_upload_aborts(stack):
    """the client closes mid-upload: the BODY stream ends without LAST,
    so the agent must get ABORT"""
    s = stack(agents_rules=[ALLOW], loc_extra=ASYNC_BODY).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=5)
    try:
        c.sendall(b"POST /up HTTP/1.1\r\nHost: example.test\r\n"
                  b"Content-Type: application/x-www-form-urlencoded\r\n"
                  b"Content-Length: 100000\r\n\r\n" + b"a=" + b"1" * 4000)
        st = _wait(s.agents[0], lambda x: x.get("bodies", 0) >= 1)
        assert _req_notifies(st) == 1 and st["bodies"] >= 1
    finally:
        c.close()
    st = _wait(s.agents[0], lambda x: x.get("aborts", 0) >= 1)
    assert st["aborts"] == 1, "async body stream left open on the agent"
    assert st["verdicts"] == 0          # LAST never went out


def test_async_body_over_cap_413_aborts(stack):
    """a chunked body grows past xngin_body_max under
    body_uninspectable deny: the read fails with 413 after BODY frames
    went out without LAST, so the agent must get ABORT"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_mode async; xngin_body_inspect on; "
                        "xngin_body_max 1k; "
                        "xngin_body_uninspectable deny;").start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=5)
    try:
        c.sendall(b"POST /up HTTP/1.1\r\nHost: example.test\r\n"
                  b"Transfer-Encoding: chunked\r\n\r\n"
                  b"200\r\n" + b"a" * 0x200 + b"\r\n")
        st = _wait(s.agents[0], lambda x: x.get("bodies", 0) >= 1)
        assert _req_notifies(st) == 1 and st["bodies"] >= 1
        c.sendall(b"800\r\n" + b"b" * 0x800 + b"\r\n0\r\n\r\n")
        resp = b""
        while b"\r\n" not in resp:
            d = c.recv(4096)
            if not d:
                break
            resp += d
        assert resp.startswith(b"HTTP/1.1 413")
    finally:
        c.close()
    st = _wait(s.agents[0], lambda x: x.get("aborts", 0) >= 1)
    assert st["aborts"] == 1, "async body stream left open on the agent"
    assert st["verdicts"] == 0          # LAST never went out


def test_async_body_completed_stream_not_aborted(stack):
    """guard: a body the content phase reads to the end closes the
    stream with LAST; teardown must not ABORT it as well"""
    s = stack(agents_rules=[ALLOW], loc_extra=ASYNC_BODY).start()
    st, _, _ = s.request("/post", method="POST", data=b"a=1&b=2",
                         headers={"content-type":
                                  "application/x-www-form-urlencoded"})
    assert st == 200
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    try:
        c.request("POST", "/post", body=b"chunked=1", encode_chunked=True,
                  headers={"content-type": "text/plain"})
        r = c.getresponse()
        r.read()
        assert r.status == 200
    finally:
        c.close()
    st = _wait(s.agents[0], lambda x: x.get("verdicts", 0) >= 2)
    assert _req_notifies(st) == 2 and st["verdicts"] == 2
    time.sleep(0.6)
    assert s.agents[0].stats()["aborts"] == 0
