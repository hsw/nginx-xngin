"""SAN-1b: the http-request NOTIFY `scheme` field (SPEC 4.4: `http` or
`https`) is built from r->schema, which nginx sets only for
absolute-form request lines (and h2/h3). Every ordinary HTTP/1.x
request, TLS included, sends an empty scheme.
"""

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _last_notify(agent, timeout=3.0):
    return stacklib.poll(lambda: agent.stats().get("last_notify"),
                         bool, timeout) or None


@pytest.mark.parametrize("use_ssl", [False, True], ids=["http", "https"])
def test_notify_scheme_http1(stack, use_ssl):
    """SAN-1b. After the fix an origin-form HTTP/1.1 request reports
    scheme `http` over plain TCP and `https` over TLS."""
    s = stack(agents_rules=[ALLOW], ssl=use_ssl).start()
    st, _, _ = s.request("/scheme")
    assert st == 200
    n = _last_notify(s.agents[0])
    assert n is not None
    want = "https" if use_ssl else "http"
    assert n.get("scheme") == want, f"scheme={n.get('scheme')!r}"
