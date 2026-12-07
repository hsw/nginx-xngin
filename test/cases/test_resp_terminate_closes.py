"""A held response finalized from an agent event with a terminate-bound
status (408/444/499, or a page write that failed) must close the client
conn and log the request without waiting for another client event:
nginx only queues its terminate handler on the posted requests."""

import socket
import struct
import subprocess
import time

import pytest

from resp_path_util import (raw_backend, rules,  # noqa: F401
                            slow_handler, xloc)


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


def _log_lines(s):
    return s.access_log().splitlines()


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
    blocks = xloc("/ed", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    r = rules(res_rules=[{"match": {}, "behavior": beh,
                          "verdict": {"action": "deny", "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    n0 = len(_log_lines(s))
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    t0 = time.monotonic()
    buf, eof = _read_until_eof(c, 4.0)
    dt = time.monotonic() - t0
    logged = len(_log_lines(s)) > n0
    c.close()
    assert eof, f"conn still open after {dt:.1f}s (logged={logged})"
    assert logged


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
                         "proxy_ignore_client_abort on;").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;")
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True,
                                                    "delay_ms": 400},
                          "verdict": {"action": "deny", "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    n0 = len(_log_lines(s))
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET /ed HTTP/1.1\r\nHost: a\r\n\r\n")
    time.sleep(0.1)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
    c.close()
    deadline = time.monotonic() + 2.0   # deny at 0.4 s, upstream ends ~3.5 s
    while len(_log_lines(s)) == n0 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert len(_log_lines(s)) > n0, "request not logged"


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
        if any(ln.startswith("%d " % status) for ln in _log_lines(s)):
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
    assert _logged_status(s, status), _log_lines(s)[-3:]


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
    assert _logged_status(s, 444), _log_lines(s)[-3:]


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
    assert _logged_status(s, status), _log_lines(s)[-3:]


def test_h2_request_deny_444_with_sibling_stream_open(stack):
    """h2: one stream gets a live 444 deny while another stream on the
    same connection waits for its verdict.  The 444 stream gets no
    response and ends no later than the sibling's answer (its
    xngin_timeout, fail close: 503); the reset goes out with the
    connection's next write, as for any stream nginx closes outside
    the connection's own handlers."""
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 444}},
        {"match": {"uri_contains": "/hang"}, "behavior": {"drop": True}}]}
    s = stack(agents_rules=[r], srv_extra="http2 on;", timeout="3s",
              fail="close").start()
    base = f"http://127.0.0.1:{s.listen_port}"
    p = subprocess.run(
        ["curl", "-s", "--http2-prior-knowledge", "--parallel",
         "-m", "8", "-o", "/dev/null", "-o", "/dev/null",
         "-w", "%{url_effective} %{http_code} %{time_total} "
               "%{num_connects}\n",
         f"{base}/hang", f"{base}/evil"],
        capture_output=True, text=True, timeout=15)
    got = {ln.split()[0].rsplit("/", 1)[1]: ln.split()[1:]
           for ln in p.stdout.splitlines()}
    assert set(got) == {"hang", "evil"}, p
    # one connection, both streams on it
    assert sum(int(v[2]) for v in got.values()) == 1, got
    assert got["evil"][0] == "000", got
    assert got["hang"][0] == "503", got
    assert float(got["hang"][1]) >= 2.5, got
    assert float(got["evil"][1]) <= float(got["hang"][1]) + 0.5, got
    assert _logged_status(s, 444), _log_lines(s)[-3:]
