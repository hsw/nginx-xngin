"""H-1 fix regression: the verdict timer runs during the body upload.

Since 1d332c1 the verdict timer is armed at dispatch, while the client
is still uploading the body (module.c:1903-1910). An upload slower than
xngin_timeout expires it and is handled as an agent failure
(req.c:1174-1179 -> module.c:1964-1973): fail open passes the body
uninspected, fail close answers 503 to harmless slow uploads.
xngin_timeout should bound the wait for the verdict, not the upload.
Fixed: the body is inspected whatever the upload speed.
"""

import socket
import time

import pytest

RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/post", "body_contains": "union select"},
     "verdict": {"action": "deny", "status": 403}}]}

GAP_S = 0.8          # pause mid-upload, > xngin_timeout (300ms)


def _slow_post(port, body):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(b"POST /post HTTP/1.1\r\nHost: example.test\r\n"
                  b"Content-Length: %d\r\nConnection: close\r\n\r\n"
                  % len(body) + body[:1000])
        time.sleep(GAP_S)
        s.sendall(body[1000:])
        buf = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
        return int(buf.split(b" ", 2)[1])
    finally:
        s.close()


@pytest.mark.parametrize("fail", ["open", "close"])
def test_slow_upload_body_still_inspected(stack, fail):
    s = stack(agents_rules=[RULES], fail=fail, timeout="300ms",
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;").start()
    body = b"a=" + b"x" * 2000 + b"&q=1 union select password"
    assert _slow_post(s.listen_port, body) == 403


def test_slow_harmless_upload_not_failed(stack):
    s = stack(agents_rules=[RULES], fail="close", timeout="300ms",
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;").start()
    assert _slow_post(s.listen_port, b"a=" + b"x" * 3000) == 200
