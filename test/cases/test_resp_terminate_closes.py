"""A held response finalized from an agent event with a terminate-bound
status (408/444/499, or a page write that failed) must close the client
conn and log the request without waiting for another client event:
nginx only queues its terminate handler on the posted requests."""

import socket
import struct
import subprocess
import time

import pytest

import stacklib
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
    """access-log lines without the readiness probe's 204: its line
    can land after the test reads its baseline"""
    return [ln for ln in s.access_log().splitlines()
            if not ln.startswith("204 ")]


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
    # a lingering close sends the FIN before the log phase
    logged = stacklib.poll(lambda: len(_log_lines(s)), lambda n: n > n0,
                           3.0 if eof else 0) > n0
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
