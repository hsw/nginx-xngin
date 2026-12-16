"""A held response finalized from an agent event with a terminate-bound
status (408/444/499, or a page write that failed) must close the client
conn and log the request without waiting for another client event:
nginx only queues its terminate handler on the posted requests."""

import socket
import subprocess
import time

import pytest

import h2fp as h2
import stacklib
from resp_path_util import (live_held, raw_backend,  # noqa: F401
                            res_notifies, reset_after, rules, slow_handler,
                            xloc)
from resp_tap_util import no_alerts, wait_stats


def _read_until_eof(sock, timeout):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return bytes(buf), False
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except socket.timeout:
            return bytes(buf), False
        except ConnectionResetError:
            return bytes(buf), True
        if not d:
            return bytes(buf), True
        buf.extend(d)


@pytest.mark.parametrize("status", [444, 408, 499, 403])
@pytest.mark.parametrize("upstream", ["live", "done"])
def test_status_only_terminate_closes_idle_client(stack, raw_backend,
                                                  status, upstream):
    """Status-only deny with a terminate-bound status: an idle client must
    see the conn closed (and the request logged) without sending
    anything more."""
    if upstream == "live":
        total, pieces = 400000, 8
        head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream"
                b"\r\nContent-Length: %d\r\n\r\n" % total)
        be = raw_backend({"/ed": slow_handler(
            head, [b"z" * (total // pieces)] * pieces, 0.2)})
        beh = {"early": True}
    else:
        body = b"z" * 1000
        be = raw_backend({"/ed": (b"HTTP/1.1 200 OK\r\nContent-Length: "
                                  b"%d\r\n\r\n" % len(body)) + body})
        beh = {"delay_ms": 300}
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};",
                  extra=stacklib.URI_LOG).replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    r = rules(res_rules=[{"match": {}, "behavior": beh,
                          "verdict": {"action": "deny", "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks,
              main_extra=stacklib.URI_LOG_FORMAT).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    t0 = time.monotonic()
    buf, eof = _read_until_eof(c, 4.0)
    dt = time.monotonic() - t0
    # a lingering close sends the FIN before the log phase
    logged = stacklib.uri_lines(s.wait_log(
        lambda log: stacklib.uri_lines(log, "/ed"),
        timeout=3.0 if eof else 0, name="uri.log"), "/ed")
    c.close()
    assert eof, f"conn still open after {dt:.1f}s (logged={logged})"
    # the verdict's status, not the upstream's 200 (a bypassed
    # inspection would log and send that one, then close as asked)
    assert logged == [f"/ed {status}"], logged
    if status == 403:
        assert buf.startswith(b"HTTP/1.1 403 "), buf[:80]
    else:
        assert buf == b"", buf[:80]     # terminated: nothing sent


# $bytes_sent: a write the client's reset failed sent nothing
RST_LOG_FORMAT = "log_format rstlog '$uri $status $bytes_sent';"
RST_LOG = "access_log logs/rst.log rstlog;"
def _rst_logged(s, path, timeout):
    log = s.wait_log(lambda log: stacklib.uri_lines(log, path),
                     timeout=timeout, name="rst.log")
    return [ln.split(" ")[1:] for ln in stacklib.uri_lines(log, path)]


# early verdicts, delayed past the client's reset: the answer's header
# write fails (c->error) and the finalize turns into terminate.
# kind: (verdict, stub behavior, the status logged)
RST_VERDICTS = {
    "deny": ({"action": "deny", "status": 403}, {}, "403"),
    "deny_body": ({"action": "deny", "status": 403, "body": "DENIED\n"},
                  {}, "403"),
    "redirect": ({"action": "redirect", "status": 302,
                  "location": "/elsewhere"}, {}, "302"),
    "body_stream": ({"action": "allow", "body_stream": 1},
                    {"stream_body": "REPLACED\n"}, "200"),
}


@pytest.mark.parametrize("kind", list(RST_VERDICTS))
def test_reset_client_page_write_fails_still_logged(stack, raw_backend,
                                                    kind):
    """proxy_ignore_client_abort on, the client resets before a
    delayed early verdict while the upstream is still sending; the
    answer's write fails (c->error) and the finalize turns into
    terminate (status-only deny: the special response; a deny page, a
    redirect and a streamed replacement: the release).  The request
    must still be logged, nothing sent, and the upstream conn closed"""
    be = live_held(raw_backend, "/ed")
    blocks = xloc("/ed", f"proxy_pass http://{be.addr}; "
                         "proxy_ignore_client_abort on;",
                  extra=RST_LOG).replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    v, beh, status = RST_VERDICTS[kind]
    r = rules(res_rules=[{"match": {}, "behavior": dict(
        {"early": True, "delay_ms": 400}, **beh), "verdict": v}])
    s = stack(agents_rules=[r], loc_blocks=blocks,
              main_extra=RST_LOG_FORMAT).start()
    # the reset lands well inside the agent's 400 ms delay
    reset_after(s.listen_port, "/ed", lambda: be.hits)
    # the verdict at 0.4 s; the upstream would end only after 10 s
    logged = _rst_logged(s, "/ed", timeout=3.0)
    assert logged == [[status, "0"]], logged
    assert be.up_closed.wait(2), "the upstream conn stayed open"
    no_alerts(s)


def test_reset_client_fail_close_write_fails_still_logged(stack,
                                                          raw_backend):
    """fail close, the agent never answers a held, finished response;
    the client resets before xngin_timeout: the 503's write fails and
    the fail path terminates.  The request must still be logged with
    nothing sent"""
    body = b"z" * 1000
    be = raw_backend({"/ft": (b"HTTP/1.1 200 OK\r\nContent-Length: %d"
                              b"\r\n\r\n" % len(body)) + body})
    blocks = xloc("/ft", f"proxy_pass http://{be.addr}; "
                         "proxy_ignore_client_abort on; xngin_fail close;",
                  extra=RST_LOG, timeout="1s")
    r = rules(res_rules=[{"match": {}, "behavior": {"drop": True}}])
    s = stack(agents_rules=[r], loc_blocks=blocks,
              main_extra=RST_LOG_FORMAT).start()
    # the reset lands well before the 1 s timeout; nginx ignores it
    # until it writes the 503
    reset_after(s.listen_port, "/ft", lambda: be.hits)
    logged = _rst_logged(s, "/ft", timeout=3.0)
    assert logged == [["503", "0"]], logged
    no_alerts(s)


def test_client_abort_mid_hold_logged_499(stack, raw_backend):
    """proxy_ignore_client_abort off, the client resets while the hold
    collects a still-sending upstream: nginx's broken-connection check
    finalizes 499 with the hold's ref counted, which the teardown
    drops.  The 499 is logged at once, the upstream conn closed, and
    the next request (a new conn) is held and served"""
    be = live_held(raw_backend, "/ca")
    small = b"small body\n"
    be.routes["/cs"] = (b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                        b"\r\n" % len(small)) + small
    blocks = (xloc("/ca", f"proxy_pass http://{be.addr};",
                   extra=RST_LOG).replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
        + xloc("/cs", f"proxy_pass http://{be.addr};", extra=RST_LOG))
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              main_extra=RST_LOG_FORMAT).start()
    # the response NOTIFY went out: the hold is on
    reset_after(s.listen_port, "/ca",
                 lambda: res_notifies(s.agents[0].stats()) >= 1)
    t0 = time.monotonic()
    logged = _rst_logged(s, "/ca", timeout=3.0)
    assert logged == [["499", "0"]], (logged, time.monotonic() - t0)
    assert be.up_closed.wait(2), "the upstream conn stayed open"
    st, _, got = s.request("/cs")
    assert (st, got) == (200, small)
    assert res_notifies(wait_stats(
        s.agents[0], lambda x: res_notifies(x) >= 2)) == 2
    no_alerts(s)


@pytest.mark.parametrize("status", [444, 403])
def test_h2_status_only_terminate_resets_stream(stack, raw_backend, status):
    """h2: the stream must not stay open until the client times out."""
    total, pieces = 400000, 8
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream"
            b"\r\nContent-Length: %d\r\n\r\n" % total)
    be = raw_backend({"/ed": slow_handler(
        head, [b"z" * (total // pieces)] * pieces, 0.5)})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "deny", "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks,
              srv_extra="http2 on;").start()
    p = subprocess.run(["curl", "-s", "--http2-prior-knowledge", "-m", "3",
                        "-o", "/dev/null", "-w", "%{http_code}",
                        f"http://127.0.0.1:{s.listen_port}/ed"],
                       capture_output=True, text=True)
    assert p.returncode != 28, "stream stayed open (curl timed out)"


# ---- the request-side deny: same terminate, from the verdict event ----

def _req_deny(stack, status, body=None, **kw):
    v = {"action": "deny", "status": status}
    if body is not None:
        v.update(body=body, content_type="text/plain")
    r = {"default": {"action": "allow"},
         "rules": [{"match": {"uri_contains": "/evil"}, "verdict": v}]}
    return stack(agents_rules=[r], **kw).start()


def _logged_status(s, status, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(ln.startswith("%d " % status) for ln in s.access_log().splitlines()):
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("status", [444, 408, 499, 403])
def test_request_deny_terminate_closes_idle_client(stack, status):
    """A live request deny with a terminate-bound status and no body:
    the verdict event's finalize only queues the terminate handler.
    The idle client must see the conn closed, with no response for a
    terminate-bound status, and the request logged."""
    s = _req_deny(stack, status)
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /evil HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    t0 = time.monotonic()
    buf, eof = _read_until_eof(c, 4.0)
    dt = time.monotonic() - t0
    c.close()
    assert eof, f"conn still open after {dt:.1f}s"
    if status == 403:
        assert buf.startswith(b"HTTP/1.1 403"), buf[:60]
    else:
        assert buf == b"", buf[:60]
    assert _logged_status(s, status), s.access_log().splitlines()[-3:]


def test_request_deny_444_with_body_is_sent(stack):
    """A custom body makes the module answer 444 like any other status
    — as nginx's own `return 444 "text"` does — not close: the page
    goes out at once, and the request is logged."""
    s = _req_deny(stack, 444, body="denied body")
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /evil HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    t0 = time.monotonic()
    buf, eof = _read_until_eof(c, 4.0)
    dt = time.monotonic() - t0
    c.close()
    assert eof, f"conn still open after {dt:.1f}s"
    assert buf.startswith(b"HTTP/1.1 444"), buf[:60]
    assert buf.endswith(b"denied body"), buf[-60:]
    assert _logged_status(s, 444), s.access_log().splitlines()[-3:]


@pytest.mark.parametrize("status", [444, 403])
def test_h2_request_deny_terminate_resets_stream(stack, status):
    """h2: a live request deny with 444 must end the stream at once,
    not when the client times out."""
    s = _req_deny(stack, status, srv_extra="http2 on;")
    p = subprocess.run(["curl", "-s", "--http2-prior-knowledge", "-m", "3",
                        "-o", "/dev/null", "-w", "%{http_code}",
                        f"http://127.0.0.1:{s.listen_port}/evil"],
                       capture_output=True, text=True)
    assert p.returncode != 28, "stream stayed open (curl timed out)"
    assert p.stdout == ("403" if status == 403 else "000"), p
    assert _logged_status(s, status), s.access_log().splitlines()[-3:]





# ---- h2: a reset from the module's own event, with a sibling open ----

requires_h2 = pytest.mark.skipif(not stacklib.HAVE_H2,
                                 reason="nginx built without http_v2")


def _h2_frames(data):
    """[(type, flags, sid)] of the whole frames in data"""
    out, off = [], 0
    while off + 9 <= len(data):
        ln = int.from_bytes(data[off:off + 3], "big")
        if off + 9 + ln > len(data):
            break
        out.append((data[off + 3], data[off + 4],
                    int.from_bytes(data[off + 5:off + 9], "big")
                    & 0x7FFFFFFF))
        off += 9 + ln
    return out


def _h2_get(sid, path):
    return h2.frame(h2.HEADERS, 0x1 | 0x4, sid,
                    h2.headers_block("m,s,a,p", scheme="http", path=path))


def _h2_reset_beside_hang(s, path):
    """one h2 connection: /hang (its verdict never comes) on stream 1,
    then `path` on stream 3 once the agent has /hang's NOTIFY.  The
    client sends nothing more, so only nginx can flush stream 3's
    reset.  Returns (seconds to stream 3's RST_STREAM or None, frames
    seen)"""
    a = s.agents[0]
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=False)
    try:
        sock.sendall(h2.PREFACE + h2.settings_frame([]))
        sock.settimeout(2)
        got = b""
        while (h2.SETTINGS, 0, 0) not in _h2_frames(got):
            chunk = sock.recv(65535)
            assert chunk, "closed before SETTINGS"
            got += chunk
        n0 = a.fresh_stats()["notifies"]
        sock.sendall(h2.settings_frame([], ack=True) + _h2_get(1, "/hang"))
        st = stacklib.poll(lambda: a.fresh_stats(),
                           lambda x: x["notifies"] > n0, 3.0)
        assert st["notifies"] > n0, "the agent never saw /hang"
        t0 = time.monotonic()
        sock.sendall(_h2_get(3, path))
        sock.settimeout(0.1)
        while time.monotonic() - t0 < 1.5:
            try:
                chunk = sock.recv(65535)
            except socket.timeout:
                continue
            if not chunk:
                break
            got += chunk
            if any(t == h2.RST and sid == 3 for t, _, sid in
                   _h2_frames(got)):
                return time.monotonic() - t0, _h2_frames(got)
        return None, _h2_frames(got)
    finally:
        sock.close()


HANG = {"match": {"uri_contains": "/hang"}, "behavior": {"drop": True}}


@requires_h2
def test_h2_request_deny_444_with_sibling_stream_open(stack):
    """h2: one stream gets a live 444 deny while another stream on the
    same connection waits for its verdict.  The 444 stream is reset at
    once, with no response, not when the sibling is answered"""
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 444}}, HANG]}
    s = stack(agents_rules=[r], srv_extra="http2 on;", timeout="5s",
              fail="close").start()
    took, frames = _h2_reset_beside_hang(s, "/evil")
    assert took is not None, frames
    assert not any(sid == 1 for _, _, sid in frames), frames
    assert not any(t == h2.HEADERS for t, _, _ in frames), frames
    assert _logged_status(s, 444), s.access_log().splitlines()[-3:]


@requires_h2
def test_h2_response_deny_444_with_sibling_stream_open(stack, raw_backend):
    """h2: a held response gets a status-only 444 from the agent while
    another stream on the same connection waits for its request
    verdict.  The 444 stream is reset at once"""
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\n\r\n")
    be = raw_backend({"/ed": slow_handler(head, [b"hello"], 0)})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};", timeout="5s")
    r = rules(res_rules=[{"match": {},
                          "verdict": {"action": "deny", "status": 444}}],
              req_rules=[HANG])
    s = stack(agents_rules=[r], loc_blocks=blocks, srv_extra="http2 on;",
              timeout="5s", fail="close").start()
    took, frames = _h2_reset_beside_hang(s, "/ed")
    assert took is not None, frames
    assert not any(sid == 1 for _, _, sid in frames), frames
    assert _logged_status(s, 444), s.access_log().splitlines()[-3:]


@requires_h2
def test_h2_subrequest_deny_444_with_sibling_stream_open(stack,
                                                         raw_backend):
    """h2: an auth_request subrequest gets a live 444 deny, which ends
    the main request, while another stream on the same connection waits
    for its verdict.  The main stream is reset at once"""
    if not stacklib.HAVE_AUTH:
        pytest.skip("nginx built without auth_request")
    be = raw_backend({"/auth": slow_handler(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", [], 0)})
    blocks = (f"location /sub {{ auth_request /auth; "
              f"proxy_pass http://{be.addr}; }}\n"
              f"location = /auth {{ xngin_enable on; xngin_group waf; "
              f"xngin_timeout 5s; proxy_pass http://{be.addr}; }}\n")
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/auth"},
         "verdict": {"action": "deny", "status": 444}}, HANG]}
    s = stack(agents_rules=[r], loc_blocks=blocks, srv_extra="http2 on;",
              timeout="5s", fail="close").start()
    took, frames = _h2_reset_beside_hang(s, "/sub")
    assert took is not None, frames
    assert not any(sid == 1 for _, _, sid in frames), frames
