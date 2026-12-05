"""Response-path wire framing under xngin_response (issue items 2, 3).

The held response is released below the range header filter and before
the bottom header filter sets r->header_only, and resp_release ignores
the rc of the next header filter. Wire-level checks use raw sockets with
pipelined requests: a body the client did not expect shows up as the
start of the next "response".
"""

import socket

from resp_path_util import (http_resp, raw_backend, raw_exchange,  # noqa
                            rules, split_responses, xloc)

INJECT = (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
          b"X-Injected: 1\r\n\r\nPWNED")
NEXT = "location = /next { return 200 \"SECOND\\n\"; }\n"


def _pipe(port, first, method="GET", extra=""):
    return (f"{method} {first} HTTP/1.1\r\nHost: example.test\r\n{extra}"
            f"\r\nGET /next HTTP/1.1\r\nHost: example.test\r\n"
            f"Connection: close\r\n\r\n").encode()


def test_unsatisfiable_range_held_not_raw_body(stack, raw_backend):
    """Item 2: an unsatisfiable Range on a held response must not give
    the raw upstream body without a status line (response splitting).
    A held response ignores Range (#34): 200 with the full body, then
    the /next response."""
    be = raw_backend({"/f": lambda c, r: c.sendall(http_resp(
        200, {"Content-Type": "application/octet-stream"}, INJECT))})
    blocks = (xloc("/f", f"proxy_force_ranges on; "
                         f"proxy_pass http://{be.addr};") + NEXT)
    s = stack(agents_rules=[rules()], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(
        s.listen_port, _pipe(s.listen_port, "/f",
                             extra="Range: bytes=999999-\r\n"))
    resps, tail = split_responses(wire)
    assert [r[0] for r in resps] == [200, 200], wire[:200]
    assert resps[0][2] == INJECT and tail == b"", wire[:200]
    assert resps[1][2] == b"SECOND\n"


def _head_case(stack, rules_, fail="close", timeout="2s", inner=None):
    inner = inner or "proxy_pass http://backend;"
    blocks = xloc("/h/", inner, extra=f"xngin_fail {fail};",
                  timeout=timeout) + NEXT
    s = stack(agents_rules=[rules_], loc_blocks=blocks).start()
    wire, _, _ = raw_exchange(s.listen_port,
                              _pipe(s.listen_port, "/h/x", method="HEAD"))
    resps, tail = split_responses(wire, head_only_first=True)
    return wire, resps, tail


def _assert_head_framing(wire, resps, tail, first_ok):
    """HEAD response (no body) + the pipelined GET, nothing else."""
    assert len(resps) == 2 and tail == b"", \
        f"bytes after the HEAD response: {tail[:40]!r}"
    assert resps[0][0] in first_ok, wire
    assert resps[1][0] == 200 and resps[1][2] == b"SECOND\n", wire


def test_head_deny_body_not_written(stack):
    """Item 3 / RP-4: HEAD + response deny with a body. After the fix:
    headers only (403, or 200 if HEAD is no longer held), then the
    pipelined GET's response directly."""
    wire, resps, tail = _head_case(stack, rules(
        res_default={"action": "deny", "status": 403, "body": "BLOCKED\n"}))
    _assert_head_framing(wire, resps, tail, (403, 200))
    assert b"BLOCKED" not in wire, wire


def test_head_fail_close_503_body_not_written(stack):
    """Item 3 / RP-4: HEAD + response verdict timeout under fail close.
    After the fix: headers only (503, or 200 if HEAD is no longer
    held), then the pipelined GET."""
    wire, resps, tail = _head_case(stack, rules(res_rules=[
        {"match": {}, "behavior": {"drop": True},
         "verdict": {"action": "allow"}}]), timeout="300ms")
    _assert_head_framing(wire, resps, tail, (503, 200))


def test_head_res_body_not_written(stack):
    """Item 3 / RP-4: HEAD + allow with res-body. After the fix: headers
    only, the replacement body is not written after them."""
    wire, resps, tail = _head_case(stack, rules(
        res_default={"action": "allow", "res_body": "REPLACED-BODY\n"}))
    _assert_head_framing(wire, resps, tail, (200,))
    assert b"REPLACED-BODY" not in wire, wire


def _scgi_server(c, _req):
    # SCGI request: "<len>:<headers>," + body; reply with a body even
    # for HEAD (a backend that ignores the method)
    buf = b""
    while b":" not in buf:
        buf += c.recv(4096)
    n, _, rest = buf.partition(b":")
    need = int(n) + 1
    while len(rest) < need:
        rest += c.recv(4096)
    c.sendall(b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
              b"SECRET-BODY-FROM-SCGI\n")
    c.shutdown(socket.SHUT_WR)


def test_head_scgi_backend_body_not_written(stack, raw_backend):
    """Item 3 / RP-4: HEAD, allow verdict, an SCGI backend that writes a
    body for HEAD. Stock nginx drops it (header_only); after the fix the
    held response does the same: headers, then the pipelined GET."""
    be = raw_backend({"*": _scgi_server}, proto="raw")
    inner = (f"scgi_param REQUEST_METHOD $request_method; "
             f"scgi_param REQUEST_URI $request_uri; scgi_pass {be.addr};")
    wire, resps, tail = _head_case(stack, rules(), inner=inner)
    _assert_head_framing(wire, resps, tail, (200,))
    assert b"SECRET-BODY-FROM-SCGI" not in wire, wire
