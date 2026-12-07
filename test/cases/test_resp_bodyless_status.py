"""An allow verdict that sets a bodyless status (204, 304) on a held
response: the response ends at the headers. No held, replacement or
still-arriving upstream body byte may follow them, or the next response
on the keep-alive connection starts with those bytes."""

import threading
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


def _early_allow_503(s):
    """the known early-allow race: an allow that lands before the first
    held body byte reaches the agent is answered with a fail-close 503
    (act=allow err=error) under xngin_fail close. Its marks: that access
    log line, and no BODY byte at the agent (the GETs send none)"""
    def race(log):
        return any(ln.startswith("503 act=allow ") and " err=error " in ln
                   for ln in log.splitlines())
    return (race(s.wait_log(race))
            and s.agents[0].fresh_stats().get("body_bytes", 0) == 0)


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
    # strict whatever the status: no upstream tail, no injected response
    assert b"zzzz" not in wire, wire[:300]
    assert b"X-Injected" not in wire and b"PWNED" not in wire, wire[:300]
    if wire.startswith(b"HTTP/1.1 503 ") and _early_allow_503(s):
        # only under load (the verdict must beat the first body byte);
        # remove with the module fix
        pytest.xfail("known race: an early allow before the first held "
                     "body byte is answered 503 err=error")
    _check(wire, status)


@pytest.mark.parametrize("status", [204, 304])
def test_early_allow_after_first_body_chunk_drops_upstream_tail(
        stack, raw_backend, status):
    """The same early allow, sent by the agent once the first held body
    chunk reaches it. The upstream holds the rest back until the client
    has the header-only response, so nginx has handled the verdict
    while the tail was still to come: strict, no race. A 503 or a
    missing header-only response fails."""
    total, pieces = 200000, 5
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % total)
    body = INJECT + b"z" * (total - len(INJECT))
    step = total // pieces
    parts = [body[i:i + step] for i in range(0, total, step)]
    gate, done = threading.Event(), threading.Event()
    tail = {}

    def gated(c, _req):
        try:
            c.sendall(head + parts[0])
            tail["gated"] = gate.wait(5.0)
            for p in parts[1:]:
                time.sleep(0.05)
                c.sendall(p)    # nginx may have closed the conn: ends here
            tail["sent"] = True
        finally:
            done.set()

    def head_seen(buf):
        if b"\r\n\r\n" in buf:
            gate.set()
        return False

    be = raw_backend({"/f": gated})
    blocks = xloc("= /f", f"proxy_pass http://{be.addr};").replace(
        "xngin_res_body_max 64k;", "xngin_res_body_max 1m;") + NEXT
    r = rules(res_rules=[{"match": {}, "behavior": {"early": "body"},
                          "verdict": {"action": "allow",
                                      "status": status}}])
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port, PIPE, timeout=5.0,
                              until=head_seen)
    assert done.wait(5.0), "backend still sending"
    assert tail.get("gated"), "no response head before the upstream tail"
    # nginx read the tail it had to drop
    assert tail.get("sent"), "upstream tail not sent"
    assert b"zzzz" not in wire, wire[:300]
    _check(wire, status)
    st = s.agents[0].fresh_stats()
    # the agent had the first chunk, not the whole body: its verdict
    # answered a BODY frame without LAST (a first chunk marked LAST
    # would get the same verdict from the stub's end-of-body path)
    assert 0 < st["body_bytes"] < total, st["body_bytes"]
    (f,) = [r for r in st["res_streams"] if r["uri"] == "/f"]
    assert f["frames"] >= 1 and not f["last"] and not f["aborted"], f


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
