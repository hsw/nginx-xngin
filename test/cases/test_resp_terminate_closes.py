"""A held response finalized from an agent event with a terminate-bound
status (408/444/499, or a page write that failed) must close the client
conn and log the request without waiting for another client event:
nginx only queues its terminate handler on the posted requests."""

import socket
import struct
import subprocess
import time

import pytest

import h2fp as h2
import stacklib
from resp_path_util import (raw_backend, repl_agent_cmd,  # noqa: F401
                            rules, slow_handler, xloc)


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


@pytest.mark.parametrize("status", [403])
def test_reset_client_page_write_fails_still_logged(stack, raw_backend,
                                                    status):
    """proxy_ignore_client_abort on, the client resets before a
    delayed status-only deny; the page write fails (c->error) and the
    finalize turns into terminate. The request must still be logged."""
    total, pieces = 400000, 8
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream"
            b"\r\nContent-Length: %d\r\n\r\n" % total)
    be = raw_backend({"/ed": slow_handler(
        head, [b"z" * (total // pieces)] * pieces, 0.5)})
    blocks = xloc("/ed", f"proxy_pass http://{be.addr}; "
                         "proxy_ignore_client_abort on;",
                  extra=stacklib.URI_LOG).replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True,
                                                    "delay_ms": 400},
                          "verdict": {"action": "deny", "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks,
              main_extra=stacklib.URI_LOG_FORMAT).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\n\r\n")
    time.sleep(0.1)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
    c.close()
    # deny at 0.4 s, upstream ends ~3.5 s
    log = s.wait_log(lambda log: stacklib.uri_lines(log, "/ed"),
                     timeout=2.0, name="uri.log")
    assert stacklib.uri_lines(log, "/ed"), "request not logged"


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


# ---- h2: fail open after a replacement verdict ----

def _h2c_streams(port, paths, timeout=6):
    """the paths one after another on one plaintext h2 connection, each
    once the previous stream ended: [(status, body, reset error code or
    None)], one per stream answered before the timeout or the close"""
    h2c = pytest.importorskip("h2.connection")
    h2cfg = pytest.importorskip("h2.config")
    h2e = pytest.importorskip("h2.events")
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    conn = h2c.H2Connection(config=h2cfg.H2Configuration(client_side=True))
    conn.initiate_connection()
    out = []
    deadline = time.monotonic() + timeout
    try:
        for path in paths:
            sid = conn.get_next_available_stream_id()
            conn.send_headers(sid, [(":method", "GET"), (":path", path),
                                    (":scheme", "http"),
                                    (":authority", "localhost")],
                              end_stream=True)
            sock.sendall(conn.data_to_send())
            status, body, done, reset = 0, b"", False, None
            while not done:
                left = deadline - time.monotonic()
                if left <= 0:
                    return out
                sock.settimeout(left)
                try:
                    d = sock.recv(65536)
                except (socket.timeout, OSError):
                    return out
                if not d:
                    return out
                for ev in conn.receive_data(d):
                    if getattr(ev, "stream_id", None) != sid:
                        continue
                    if isinstance(ev, h2e.ResponseReceived):
                        status = int(dict(ev.headers)[b":status"])
                    elif isinstance(ev, h2e.DataReceived):
                        body += ev.data
                        conn.acknowledge_received_data(
                            ev.flow_controlled_length, sid)
                    elif isinstance(ev, h2e.StreamEnded):
                        done = True
                    elif isinstance(ev, h2e.StreamReset):
                        done, reset = True, ev.error_code
                pending = conn.data_to_send()
                if pending:
                    sock.sendall(pending)
            out.append((status, body, reset))
        return out
    finally:
        sock.close()


@requires_h2
def test_h2_fail_open_after_replacement_verdict_503(stack, raw_backend,
                                                    tmp_path):
    """h2, fail open: the agent's streamed replacement stalls past
    xngin_timeout.  The verdict voided the original, so the stream gets
    the fail-close 503 (no original DATA, no part of the replacement),
    and a second stream on the same connection is still served"""
    orig = b'{"marker": "ORIGINAL-UPSTREAM-BODY"}\n'
    be = raw_backend({"/rp": (b"HTTP/1.1 200 OK\r\nContent-Type: "
                              b"text/plain\r\nContent-Length: %d\r\n\r\n"
                              % len(orig)) + orig})
    blocks = (xloc("= /rp", f"proxy_pass http://{be.addr};",
                   extra="xngin_fail open;", timeout="500ms")
              + "location = /next { return 200 \"SECOND\\n\"; }\n")
    s = stack(agents_rules=[rules()], loc_blocks=blocks,
              srv_extra="http2 on;",
              go_agent=repl_agent_cmd(tmp_path, "last", 4, 900)).start()
    got = _h2c_streams(s.listen_port, ["/rp", "/next"])
    assert len(got) == 2, got
    assert got[0] == (503, b"503 Service Unavailable\n", None), got
    assert got[1] == (200, b"SECOND\n", None), got
    assert [ln for ln in s.access_log().splitlines()
            if ln.startswith("503 ") and "err=timeout" in ln], \
        s.access_log()
