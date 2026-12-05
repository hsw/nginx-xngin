"""An allow verdict that sets a bodyless status (204, 304) on a held
response: the response ends at the headers. No held, replacement or
still-arriving upstream body byte may follow them, or the next response
on the keep-alive connection starts with those bytes."""

import time

import pytest

from resp_path_util import (http_resp, raw_backend,  # noqa: F401
                            raw_exchange, rules, slow_handler,
                            split_responses, xloc)

# a body that parses as a complete HTTP response: any held bytes written
# past the first response's framing surface as an extra response
INJECT = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
          b"X-Injected: 1\r\n\r\nPWNED")
NEXT = 'location = /next { return 200 "SECOND\\n"; }\n'

PIPE = (b"GET /f HTTP/1.1\r\nHost: example.test\r\n\r\n"
        b"GET /next HTTP/1.1\r\nHost: example.test\r\n"
        b"Connection: close\r\n\r\n")


def _check(wire, status):
    resps, tail = split_responses(wire, head_only_first=True)
    assert b"X-Injected" not in wire and b"PWNED" not in wire, wire[:300]
    assert [r[0] for r in resps] == [status, 200], wire[:300]
    assert resps[1][2] == b"SECOND\n" and tail == b"", wire[:300]


@pytest.mark.parametrize("status", [204, 304])
def test_allow_status_header_only_drops_held_body(stack, raw_backend,
                                                  status):
    """Agent allow with a 204/304 status on a held response: the held
    body must not follow the header-only response on keep-alive."""
    be = raw_backend({"/f": http_resp(
        200, {"Content-Type": "application/octet-stream"}, INJECT)})
    blocks = xloc("= /f", f"proxy_pass http://{be.addr};") + NEXT
    r = rules(res_default={"action": "allow", "status": status})
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, PIPE)
    _check(wire, status)


@pytest.mark.parametrize("status", [204, 304])
def test_allow_status_header_only_drops_res_body(stack, raw_backend,
                                                 status):
    """allow + res-body + a 204/304 status: the replacement body must
    not be written after the header-only response either."""
    be = raw_backend({"/f": http_resp(
        200, {"Content-Type": "text/plain"}, b"original")})
    blocks = xloc("= /f", f"proxy_pass http://{be.addr};") + NEXT
    r = rules(res_default={"action": "allow", "status": status,
                           "res_body": INJECT.decode()})
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, PIPE)
    _check(wire, status)


@pytest.mark.parametrize("status", [204, 304])
def test_allow_status_header_only_drains_under_limit_rate(
        stack, raw_backend, status):
    """allow + res-body + a 204/304 status under limit_rate, with headers
    a few times the first second's allowance: nginx's writer pushes the
    rest of them with flush calls, which must reach the write filter
    while the bodies are still dropped, or the client waits on half a
    header block and the pipelined /next is never served."""
    be = raw_backend({"/f": http_resp(
        200, {"Content-Type": "text/plain"}, b"original")})
    blocks = xloc("= /f", f"limit_rate 256; sendfile off; "
                          f"proxy_pass http://{be.addr};") + NEXT
    r = rules(res_default={"action": "allow", "status": status,
                           "res_body": INJECT.decode(),
                           "res_hdr_set": {"X-Pad": "p" * 600}})
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, eof, t = raw_exchange(s.listen_port, PIPE, timeout=15)
    assert b"X-Pad: " + b"p" * 600 + b"\r\n" in wire, (t, wire[:300])
    _check(wire, status)
    assert eof and t < 8, t


@pytest.mark.parametrize("status", [204, 304])
def test_early_allow_status_header_only_drops_upstream_tail(
        stack, raw_backend, status):
    """An early allow with a 204/304 status lands while the upstream is
    still sending: the bytes that arrive after the verdict must not
    follow the header-only response either."""
    total, pieces = 200000, 5
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    body = INJECT + b"z" * (total - len(INJECT))
    step = total // pieces
    be = raw_backend({"/f": slow_handler(
        head, [body[i:i + step] for i in range(0, total, step)], 0.2)})
    blocks = xloc("= /f", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;") + NEXT
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": {"action": "allow",
                                      "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, PIPE, timeout=5.0)
    assert b"zzzz" not in wire, wire[:300]
    _check(wire, status)


@pytest.mark.parametrize("upstream", ["sending", "ends", "cut"])
@pytest.mark.parametrize("shape", ["status", "res_body"])
@pytest.mark.parametrize("status", [204, 304])
def test_early_allow_status_header_only_drains_under_limit_rate(
        stack, raw_backend, upstream, shape, status):
    """An early allow with a 204/304 status (alone, or with a res-body
    the status drops) ends the response at headers a few times the
    first second's allowance of limit_rate, while the upstream is still
    sending: the headers reach the client in full and the pipelined
    /next is served, whether the upstream would have kept sending for
    seconds, or ended cleanly or closed short of its length while the
    client still waits for the rest of the headers."""
    total = 200000
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    first = INJECT + b"z" * (20000 - len(INJECT))

    def h(c, _req):
        c.sendall(head + first)
        if upstream == "sending":
            c.settimeout(10)
            try:
                c.recv(1)       # until nginx closes the connection
            except OSError:
                pass
            return
        time.sleep(1.5)
        if upstream == "ends":
            c.sendall(b"z" * (total - len(first)))
        # cut: the close leaves the body short of its length

    be = raw_backend({"/f": h})
    blocks = xloc("= /f", f"limit_rate 256; sendfile off; "
                          f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;") + NEXT
    v = {"action": "allow", "status": status,
         "res_hdr_set": {"X-Pad": "p" * 600}}
    if shape == "res_body":
        v["res_body"] = INJECT.decode()
    r = rules(res_rules=[{"match": {}, "behavior": {"early": True},
                          "verdict": v}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, eof, t = raw_exchange(s.listen_port, PIPE, timeout=15)
    assert b"zzzz" not in wire, wire[:300]
    assert b"X-Pad: " + b"p" * 600 + b"\r\n" in wire, (t, wire[:300])
    _check(wire, status)
    assert eof and t < 8, t
    assert [ln for ln in s.access_log().splitlines()
            if ln.startswith(f"{status} act=allow ")], s.access_log()
