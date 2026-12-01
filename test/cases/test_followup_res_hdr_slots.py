"""M-10 residual: agent res-hdr-set / res-hdr-unset against the
dedicated r->headers_out pointers.

nginx's header filter emits Content-Type, Server, Date and Location
from dedicated headers_out fields, not from the headers list. The
res-hdr ops only edit the list (plus the content-type/content-length
slots on set), so the wire shows the old value, a duplicate, or a
stale charset.
"""

import socket

import stacklib


def _rules(**verdicts):
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": f"/u/{k}"},
                       "verdict": dict(v, action="allow")}
                      for k, v in verdicts.items()]}


RULES = _rules(
    ctunset={"res_hdr_unset": ["content-type"]},
    server={"res_hdr_set": {"server": "agent-server"}},
    ctset={"res_hdr_set": {"content-type": "text/plain; charset=iso-8859-1"}},
    loc={"res_hdr_unset": ["location"]},
)


def _upstream(port):
    return f"""
    server {{
        listen 127.0.0.1:{port};
        location / {{
            charset utf-8; default_type text/html;
            return 200 "upstream\\n";
        }}
        location /loc {{ return 302 /elsewhere; }}
    }}
"""


def _wire_headers(port, path):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: example.test\r\n"
              f"Connection: close\r\n\r\n".encode())
    out = b""
    try:
        while b"\r\n\r\n" not in out:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    s.close()
    head = out.partition(b"\r\n\r\n")[0].decode(errors="replace")
    lines = head.split("\r\n")
    hdrs = []
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs.append((k.strip().lower(), v.strip()))
    return int(lines[0].split()[1]), hdrs


def _start(stack):
    up = stacklib.free_port()
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; proxy_pass http://127.0.0.1:{up}/; }}\n")
    return stack(agents_rules=[RULES], server_blocks=_upstream(up),
                 loc_blocks=loc).start()


def _get(hdrs, name):
    return [v for k, v in hdrs if k == name]


def test_res_hdr_unset_content_type(stack):
    """M-10. After the fix res-hdr-unset content-type removes the
    Content-Type header from the response."""
    s = _start(stack)
    st, hdrs = _wire_headers(s.listen_port, "/u/ctunset")
    assert st == 200
    assert _get(hdrs, "content-type") == []


def test_res_hdr_set_server_single(stack):
    """M-10. After the fix res-hdr-set server replaces nginx's Server
    header: exactly one Server line, with the agent's value."""
    s = _start(stack)
    st, hdrs = _wire_headers(s.listen_port, "/u/server")
    assert st == 200
    assert _get(hdrs, "server") == ["agent-server"]


def test_res_hdr_set_content_type_drops_upstream_charset(stack):
    """M-10 (charset residual). After the fix the agent's Content-Type
    goes out verbatim, without the upstream charset appended."""
    s = _start(stack)
    st, hdrs = _wire_headers(s.listen_port, "/u/ctset")
    assert st == 200
    assert _get(hdrs, "content-type") == ["text/plain; charset=iso-8859-1"]


def test_res_hdr_unset_location(stack):
    """M-10 (Location). After the fix res-hdr-unset location removes
    the Location header, also when proxy_redirect rewrote it to a
    relative URI."""
    s = _start(stack)
    st, hdrs = _wire_headers(s.listen_port, "/u/loc")
    assert st == 302
    assert _get(hdrs, "location") == []
