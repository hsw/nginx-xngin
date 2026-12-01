"""xngin_tls_deny without xngin_tls_inspect is silently not enforced.

config-reference.md documents xngin_tls_deny as a standalone directive
(and lists it as a JA4 consumer), but the ClientHello callbacks are only
installed when tls_inspect or h2_inspect is on (tls.c:1510), so a
deny-only server completes every handshake. Fixed: a matching JA4 is
refused with or without tls_inspect (or the config is rejected).
"""

import time

import pytest

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _wait_hello(agent):
    for _ in range(30):
        hello = (agent.stats() or {}).get("hello")
        if hello:
            return hello
        time.sleep(0.1)
    return None


def test_tls_deny_without_tls_inspect(stack):
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;").start()
    s.request("/")
    hello = _wait_hello(s.agents[0])
    assert hello and hello["ja4"]
    ja4 = hello["ja4"]

    s2 = stack(agents_rules=[ALLOW], ssl=True, http_ready=False, sub="deny",
               srv_extra=f"xngin_tls_deny {ja4};").start()
    with pytest.raises(OSError):
        s2.request("/")
