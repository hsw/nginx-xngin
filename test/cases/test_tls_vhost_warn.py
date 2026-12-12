"""xngin TLS directives on a vhost act only through the listen's
default server.

OpenSSL runs the ClientHello callbacks on the connection's initial
SSL_CTX, the one of the listen address's default server, before SNI
picks a vhost. A vhost's xngin_tls_deny (and xngin_tls_inspect /
xngin_h2_inspect) is applied only when that default server set an xngin
TLS directive itself; otherwise the module logs a warning per (server,
listen address) at config load. These tests pin both the warning and
the enforcement it describes.
"""

import socket
import ssl
import sys

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}
VHOST = "api.test"


def _tls_get(port, sni, ip="127.0.0.1"):
    """HTTPS GET / with SNI *sni*; raises OSError when the handshake is
    refused"""
    ctx = ssl._create_unverified_context()
    sock = socket.create_connection((ip, port), 5)
    conn = ctx.wrap_socket(sock, server_hostname=sni)
    try:
        conn.sendall(f"GET / HTTP/1.1\r\nHost: {sni}\r\n"
                     "Connection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        conn.close()
    return int(data.split(b" ", 2)[1])


def _sni_ja4(stack):
    """JA4 of this client's hello with SNI api.test (the d/i flag makes
    it differ from a no-SNI hello)"""
    s = stack(agents_rules=[ALLOW], ssl=True, sub="cap",
              srv_extra=f"server_name {VHOST};\n"
                        "        xngin_tls_inspect on;").start()
    assert _tls_get(s.listen_port, VHOST) == 200
    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          bool, 3.0)
    assert hello and hello["ja4"]
    s.stop()
    return hello["ja4"]


def _vhost(listens, extra):
    """server api.test on *listens* (format strings over the stack, e.g.
    "{port} ssl") with *extra* directives; answers 200 by itself"""
    def blocks(s):
        ls = "\n        ".join(
            "listen " + x.format(port=s.listen_port) + ";" for x in listens)
        return f"""
    server {{
        {ls}
        server_name {VHOST};
        ssl_certificate {s.cert};
        ssl_certificate_key {s.key};
        {extra}
        location / {{ return 200 "vhost\\n"; }}
    }}"""
    return blocks


def _warnings(s):
    """the module's no-effect warnings from `nginx -t` on this stack"""
    rc, err = s.nginx_t()
    assert rc == 0, err
    return [ln for ln in err.splitlines()
            if "[warn]" in ln and "xngin:" in ln and "no effect" in ln]


def test_vhost_deny_without_default_hook_warns(stack):
    """deny on a vhost whose listen's default server sets no xngin TLS
    directive: one warning naming server, directive and address, and the
    deny is not enforced (current behaviour). The vhost's cleartext
    listen draws no warning."""
    ja4 = _sni_ja4(stack)
    s = stack(agents_rules=[ALLOW], ssl=True,
              server_blocks=_vhost(
                  ["{port} ssl", "127.0.0.1:%d" % stacklib.free_port()],
                  f"xngin_tls_deny {ja4};"))

    warns = _warnings(s)
    assert len(warns) == 1, warns
    w = warns[0]
    assert f'xngin_tls_deny of server "{VHOST}" in ' in w, w
    assert "has no effect on " \
        f'"listen 0.0.0.0:{s.listen_port} ssl"' in w, w
    assert "until the default server of that listen (in " in w, w
    assert "capture then follows" not in w, w

    # `nginx -t` appends to the same error log: count what start adds
    n0 = s.error_log().count("no effect")
    s.start()
    assert s.error_log().count("no effect") > n0
    assert _tls_get(s.listen_port, VHOST) == 200     # deny not applied


def test_vhost_deny_with_default_hook(stack):
    """the default server sets xngin_tls_inspect: no warning, the
    vhost's deny is enforced for SNI api.test only"""
    ja4 = _sni_ja4(stack)
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;",
              server_blocks=_vhost(["{port} ssl"],
                                   f"xngin_tls_deny {ja4};"))
    assert _warnings(s) == []

    s.start()
    with pytest.raises(OSError):
        _tls_get(s.listen_port, VHOST)
    assert _tls_get(s.listen_port, "other.test") == 200


def test_vhost_deny_explicit_default_server(stack):
    """the vhost carrying the deny is `listen ... default_server`: no
    warning (its own SSL_CTX gets the hook), deny enforced"""
    ja4 = _sni_ja4(stack)
    s = stack(agents_rules=[ALLOW], ssl=True,
              server_blocks=_vhost(["{port} ssl default_server"],
                                   f"xngin_tls_deny {ja4};"))
    assert _warnings(s) == []

    s.start()
    with pytest.raises(OSError):
        _tls_get(s.listen_port, VHOST)


def test_vhost_inspect_and_deny_warn_once(stack):
    """several directives on one vhost: one line listing all of them,
    plus the note that capture follows the default server's flags"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              server_blocks=_vhost(
                  ["{port} ssl"],
                  "xngin_tls_inspect on; xngin_h2_inspect on; "
                  "xngin_tls_deny t13d0000h2_000000000000_000000000000;"))
    warns = _warnings(s)
    assert len(warns) == 1, warns
    assert ("xngin_tls_inspect, xngin_h2_inspect, xngin_tls_deny of "
            f'server "{VHOST}"') in warns[0]
    assert " have no effect on " in warns[0]
    assert "capture then follows the default server's own" in warns[0]


def test_default_deny_only_hooks_vhost(stack):
    """any xngin TLS directive on the default server installs the hook,
    here a non-matching xngin_tls_deny: no warning, and the vhost's own
    deny list applies to SNI api.test"""
    ja4 = _sni_ja4(stack)
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_deny "
                        "t13d0000h2_000000000000_000000000000;",
              server_blocks=_vhost(["{port} ssl"],
                                   f"xngin_tls_deny {ja4};"))
    assert _warnings(s) == []

    s.start()
    with pytest.raises(OSError):
        _tls_get(s.listen_port, VHOST)
    assert _tls_get(s.listen_port, "other.test") == 200


@pytest.mark.skipif(sys.platform != "linux",
                    reason="needs all of 127.0.0.0/8 on loopback")
def test_vhost_deny_specific_vs_wildcard_addr(stack):
    """`listen 127.0.0.1:P` and `listen P` are different addresses with
    their own default servers. The vhost is the only (so default)
    server on 127.0.0.1:P — hooked, enforced, no warning — but not the
    default of *:P, which warns, and where a connection to another
    loopback address (127.0.0.2) completes its handshake."""
    ja4 = _sni_ja4(stack)
    s = stack(agents_rules=[ALLOW], ssl=True,
              server_blocks=_vhost(["{port} ssl", "127.0.0.1:{port} ssl"],
                                   f"xngin_tls_deny {ja4};"))
    warns = _warnings(s)
    assert len(warns) == 1, warns
    assert f'"listen 0.0.0.0:{s.listen_port} ssl"' in warns[0], warns
    assert "127.0.0.1:" not in warns[0], warns

    s.start()
    with pytest.raises(OSError):
        _tls_get(s.listen_port, VHOST, ip="127.0.0.1")
    assert _tls_get(s.listen_port, VHOST, ip="127.0.0.2") == 200


@pytest.mark.skipif(not stacklib.HAVE_H3, reason="needs http_v3_module")
def test_quic_listen_warns_deny_not_h2_inspect(stack):
    """on a quic listen the deny and JA4 capture need the hello hook and
    warn; h3-fp comes from the listener tee that any server turns on, so
    xngin_h2_inspect is not reported there"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              server_blocks=_vhost(
                  ["{port} ssl", "{port} quic"],
                  "xngin_tls_inspect on; xngin_h2_inspect on; "
                  "xngin_tls_deny t13d0000h2_000000000000_000000000000;"))
    warns = _warnings(s)
    ssl_w = [w for w in warns if f'{s.listen_port} ssl"' in w]
    quic_w = [w for w in warns if f'{s.listen_port} quic"' in w]
    assert len(warns) == 2, warns
    assert len(ssl_w) == 1 and len(quic_w) == 1, warns
    assert ("xngin_tls_inspect, xngin_h2_inspect, xngin_tls_deny of"
            in ssl_w[0])
    assert ssl_w[0].endswith(
        "own xngin_tls_inspect and xngin_h2_inspect"), ssl_w[0]
    assert "xngin_tls_inspect, xngin_tls_deny of" in quic_w[0]
    assert quic_w[0].endswith("own xngin_tls_inspect"), quic_w[0]


@pytest.mark.skipif(not stacklib.HAVE_H3, reason="needs http_v3_module")
def test_quic_listen_h2_inspect_alone_no_warning(stack):
    """xngin_h2_inspect alone on a quic vhost: the ssl listen warns, the
    quic one does not"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              server_blocks=_vhost(["{port} ssl", "{port} quic"],
                                   "xngin_h2_inspect on;"))
    warns = _warnings(s)
    assert len(warns) == 1, warns
    assert f'{s.listen_port} ssl"' in warns[0], warns


def _vhost_inspect(s):
    """api.test with xngin_tls_inspect and an xngin location, so its
    requests reach the agent"""
    return f"""
    server {{
        listen {s.listen_port} ssl;
        server_name {VHOST};
        ssl_certificate {s.cert};
        ssl_certificate_key {s.key};
        xngin_tls_inspect on;
        location / {{
            xngin_enable on;
            xngin_group waf;
            xngin_timeout 1s;
            proxy_pass http://backend;
        }}
    }}"""


def test_vhost_inspect_default_hooked_without_inspect(stack):
    """the default server is hooked by a non-matching deny only: the
    vhost's xngin_tls_inspect draws its own warning, and its requests
    indeed carry no ja4 (capture follows the default server)"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_deny "
                        "t13d0000h2_000000000000_000000000000;",
              server_blocks=_vhost_inspect)
    warns = _warnings(s)
    assert len(warns) == 1, warns
    w = warns[0]
    assert f'xngin_tls_inspect of server "{VHOST}" in ' in w, w
    assert f'has no effect on "listen 0.0.0.0:{s.listen_port} ssl": ' \
        "capture there follows the default server of that listen " in w, w
    assert w.endswith("which does not set xngin_tls_inspect"), w

    s.start()
    assert _tls_get(s.listen_port, VHOST) == 200
    st = s.agents[0].fresh_stats()
    assert st.get("notifies", 0) >= 1
    n = st.get("last_notify") or {}           # no fp field: no "hello"
    assert n.get("sni") == VHOST, n
    assert not n.get("ja4"), n


def test_vhost_inspect_default_inspects(stack):
    """the default server sets xngin_tls_inspect too: no warning, and
    the vhost's requests carry ja4"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;",
              server_blocks=_vhost_inspect)
    assert _warnings(s) == []

    s.start()
    assert _tls_get(s.listen_port, VHOST) == 200
    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          lambda h: bool(h and h.get("ja4")), 3.0)
    assert hello and hello.get("sni") == VHOST, hello
