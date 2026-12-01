"""REG-range: a satisfiable Range request on a response that
xngin_response holds.

The range header filter runs below the hold (at release), so it sets
206 and a window Content-Length, but the whole held body is pushed out
after it. The bytes past Content-Length are parsed by the client as
the next response (response splitting on keep-alive; PROTOCOL_ERROR
on h2).
"""

import socket

ALLOW = {"default": {"action": "allow"},
         "res_default": {"action": "allow"},
         "rules": [], "res_rules": []}

BIG = 512 * 1024          # backend /big: 512 KiB of b"B"


def _raw(port, req, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(req)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    s.close()
    return out


def _split(resp):
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(b":")
        hdrs[k.strip().lower().decode()] = v.strip().decode()
    return status, hdrs, body


def test_range_on_held_response_body_matches_content_length(stack):
    """REG-range. After the fix the client gets either a 206 carrying
    exactly the requested 10 bytes or a full 200; never a 206 with
    Content-Length 10 followed by the whole body."""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_response on; xngin_res_body_max 1m; "
                        "proxy_force_ranges on;").start()
    resp = _raw(s.listen_port,
                b"GET /big HTTP/1.1\r\nHost: example.test\r\n"
                b"Range: bytes=0-9\r\nConnection: close\r\n\r\n")
    status, hdrs, body = _split(resp)
    assert status in (200, 206)
    cl, n = int(hdrs["content-length"]), len(body)
    assert n == cl, (f"{status} with Content-Length {cl} but {n} body "
                     f"bytes on the wire")
    want = b"B" * (10 if status == 206 else BIG)
    assert body == want, "body bytes differ from the requested range"
    assert "exited on signal" not in s.error_log()
