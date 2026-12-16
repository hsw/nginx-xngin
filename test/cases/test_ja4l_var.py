"""$xngin_ja4l: `<rtt_us/2>_<ttl>`, set at the client Finished, read in
a log_format.

The value exists only under `xngin_tls_inspect` (the hello is captured
there). The RTT half is TCP_INFO's `tcpi_rtt` on a Linux TCP conn, else
the ClientHello to client Finished span. The TTL half comes only from
the SYN `xngin_tcp_inspect` saved, so without it the TTL renders `00`;
`xngin_tcp_inspect` alone gives no JA4L at all. The client sends with
a TTL no host uses by default, so a TTL read from the server's own
socket (64 on loopback) cannot pass for the SYN's.
"""

import re
import socket
import ssl

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}
CLIENT_TTL = 37

LOG_FORMAT = "log_format ja4l '$uri $status $xngin_ja4l';"
ACCESS_LOG = "access_log logs/ja4l.log ja4l;"


def _get(port, path):
    """GET over TLS from a socket whose packets carry CLIENT_TTL"""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, CLIENT_TTL)
    raw.settimeout(5)
    raw.connect(("127.0.0.1", port))
    with ssl._create_unverified_context().wrap_socket(
            raw, server_hostname="localhost") as c:
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
                  "Connection: close\r\n\r\n".encode())
        resp = b""
        while True:
            d = c.recv(4096)
            if not d:
                break
            resp += d
    m = re.match(rb"HTTP/1\.1 (\d{3}) ", resp)
    assert m, resp[:80]
    return int(m.group(1))


# variant -> (server directives, needs TCP_SAVE_SYN, the value's
# pattern: None when the variable is not found, "-" in the log)
VARIANTS = {
    "tls": ("xngin_tls_inspect on;", False, r"\d+_00"),
    "tls_tcp": ("xngin_tls_inspect on; xngin_tcp_inspect on;", True,
                rf"\d+_{CLIENT_TTL}"),
    "tcp": ("xngin_tcp_inspect on;", True, None),
}


@pytest.mark.parametrize("variant", list(VARIANTS))
def test_ja4l_var(stack, variant):
    srv_extra, needs_syn, pat = VARIANTS[variant]
    if needs_syn and not stacklib.HAVE_JA4T:
        pytest.skip("TCP_SAVE_SYN is Linux-only")
    want = re.compile(pat) if pat else None

    s = stack(agents_rules=[ALLOW], ssl=True, srv_extra=srv_extra,
              main_extra=LOG_FORMAT, loc_extra=ACCESS_LOG).start()
    path = f"/{variant}"
    assert _get(s.listen_port, path) == 200

    log = s.wait_log(lambda t: stacklib.uri_lines(t, path), name="ja4l.log")
    lines = stacklib.uri_lines(log, path)
    assert len(lines) == 1, lines
    uri, status, val = lines[0].split(" ")
    assert (uri, status) == (path, "200"), lines
    if want is None:
        assert val == "-", lines
    else:
        assert want.fullmatch(val), lines

    # the NOTIFY carries the same value (absent when the var is)
    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          lambda h: bool(h), 3.0)
    assert hello, "agent saw no hello fields"
    assert hello.get("ja4l") == (None if want is None else val), hello
