"""hdr-unset across nginx's 20-entry header list parts.

Request headers live in an ngx_list_t of 20-element parts.  Removing an
elt swaps the list's last elt into its place and shrinks the last part;
once that part is empty the list's tail must move back to the previous
part, or the next removal reads before the empty part's array and wraps
its count (the worker crashed).
"""

import json
import socket

import pytest


def _raw(port, extra):
    """an HTTP/1.1 request with Host + *extra* headers; returns (status
    line, body)"""
    hdrs = "".join(f"{k}: {v}\r\n" for k, v in extra)
    req = f"GET /t HTTP/1.1\r\nHost: x\r\n{hdrs}Connection: close\r\n\r\n"
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req.encode())
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n", 1)[0], body


@pytest.mark.parametrize("nhdr,unset", [(18, 3), (19, 1), (19, 2), (19, 3),
                                        (20, 3), (39, 4), (40, 22)])
def test_unset_across_parts(stack, nhdr, unset):
    names = [f"x-h{i:02d}" for i in range(1, unset + 1)]
    rules = {"default": {"action": "allow", "hdr_unset": names,
                         "hdr_set": {"x-added": "1"}},
             "rules": []}
    s = stack(agents_rules=[rules]).start()
    extra = [(f"x-h{i:02d}", f"v{i}") for i in range(1, nhdr + 1)]
    for _ in range(3):
        status, body = _raw(s.listen_port, extra)
        assert b" 200 " in status, status
        seen = {k.lower(): v for k, v in json.loads(body)["headers"].items()}
        for n in names:
            assert n not in seen
        for i in range(unset + 1, nhdr + 1):
            assert seen.get(f"x-h{i:02d}") == f"v{i}"
        assert seen.get("x-added") == "1"
    assert "exited on signal" not in s.error_log()
