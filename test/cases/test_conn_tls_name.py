"""TLS to the agent with `ssl_server_name`: a DNS name goes out as the
SNI and is checked against the agent cert; an IP literal (IPv4 or
bracketed IPv6) is checked but never sent as the SNI. A cert that does
not name it, or a name OpenSSL refuses as an SNI, closes the conn, and
requests follow the fail policy."""

import pytest

from test_conn_lifecycle import _OPEN_LOC, _line, _stack

# the agent's own verdict, so a 403 proves the agent answered
DENY = {"default": {"action": "deny", "status": 403}, "rules": []}

# 4 labels of 63 + 3 dots = 255 bytes: the longest name OpenSSL takes
# as an SNI; one more label makes it 319
LONG_NAME = ".".join(["a" * 63] * 5)


def _sni(a):
    return a.fresh_stats()["tls_sni"]


@pytest.mark.parametrize("san,name", [
    ("DNS:agent.test", "agent.test"),
    ("DNS:other.test,DNS:agent.test", "agent.test"),
])
def test_dns_name_sent_as_sni_and_verified(stack, san, name):
    """A DNS name: every ClientHello carries it as the SNI, the agent
    cert names it in a DNS SAN (the CN is another name), the conn
    comes up and requests get the agent's verdict."""
    s = _stack(stack, [DENY], mtls=True, timeout="1s", agent_san=san,
               group_extra=f"ssl_server_name {name};").start()
    a = s.agents[0]
    assert s.request("/")[0] == 403
    assert _line(s, "/") == f"403 err=- agent={a.addr}"
    sni = _sni(a)
    assert sni and all(n == name for n in sni), sni
    assert "certificate name mismatch" not in s.error_log()


@pytest.mark.parametrize("group_extra", [
    "",
    "ssl_server_name 127.0.0.1;",
    "ssl_server_name [::1];",
], ids=["unset", "ipv4", "ipv6"])
def test_no_sni_without_dns_name(stack, group_extra):
    """No ssl_server_name, or an IP literal: the ClientHello has no
    SNI (RFC 6066 allows host names only). An IP literal is still
    checked against the iPAddress SANs and matches."""
    s = _stack(stack, [DENY], mtls=True, timeout="1s",
               agent_san="IP:127.0.0.1,IP:::1",
               group_extra=group_extra).start()
    a = s.agents[0]
    assert s.request("/")[0] == 403
    sni = _sni(a)
    assert sni and all(n is None for n in sni), sni
    assert "certificate name mismatch" not in s.error_log()


@pytest.mark.parametrize("san,name,log,want_sni", [
    ("DNS:other.test", "agent.test",
     "agent {addr} certificate name mismatch", "agent.test"),
    ("IP:::1", "[::2]", "agent {addr} certificate name mismatch", None),
    ("DNS:agent.test", LONG_NAME,
     f'SSL_set_tlsext_host_name("{LONG_NAME}") failed', "none-sent"),
], ids=["dns-mismatch", "ipv6-mismatch", "sni-too-long"])
def test_name_failure_follows_fail_policy(stack, san, name, log, want_sni):
    """The agent cert does not name ssl_server_name, or the name is too
    long for an SNI: the engine logs why, closes the conn before HELLO
    and keeps trying. Requests never reach the agent and get the fail
    policy at once: 503 with xngin_fail close, the upstream with open."""
    s = _stack(stack, [DENY], mtls=True, timeout="300ms", fail="close",
               agent_san=san, agent_ready=False, loc_blocks=_OPEN_LOC,
               group_extra=f"ssl_server_name {name};").start()
    a = s.agents[0]
    s.wait_log(log.format(addr=a.addr), name="error.log")
    assert log.format(addr=a.addr) in s.error_log()

    # err=down, not err=timeout: the close marked the attempt failed
    # (it never reached AGENT_HELLO), and the reconnects of a conn
    # whose last attempt failed hold no requests
    assert s.request("/")[0] == 503
    assert s.request("/open/x")[0] == 200
    assert _line(s, "/") == "503 err=down agent=-"
    assert _line(s, "/open/x") == "200 err=down agent=-"

    st = a.fresh_stats()
    # closed before the engine's HELLO, not after it
    assert (st["notifies"], st["engine_hello"]) == (0, None), st
    if want_sni == "none-sent":
        # the conn closes before its ClientHello
        assert st["tls_sni"] == [], st["tls_sni"]
    else:
        assert st["tls_sni"] and all(
            n == want_sni for n in st["tls_sni"]), st["tls_sni"]
