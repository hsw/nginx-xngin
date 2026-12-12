"""`server ... resolve` refreshes after the first good answer: a failed
refresh keeps the addresses, a refresh with the same set leaves the
conns alone, and a changed set moves only the conns whose address left
it. The first refresh runs about 1 s after the start, the next one
resolve_interval (5 s) later."""

import pytest

import stacklib
from dnsstub import NXDOMAIN
from test_conn_lifecycle import (CONN_LOG, CONN_LOG_FORMAT, DISCON, _conns,
                                 _line)

NAME = "agent.test"


def _stack(stack, dns, rules, **kw):
    """one agent known by NAME only; DNS answers one A query per
    refresh (ipv6=off)"""
    return stack(agents_rules=[rules], tcp_agents=True,
                 server_hosts=[NAME], server_suffix=[" resolve"],
                 group_extra="resolve_interval 5s;",
                 main_extra=(f"resolver 127.0.0.1:{dns.port} valid=1s "
                             f"ipv6=off;\n{CONN_LOG_FORMAT}"),
                 srv_extra=CONN_LOG, **kw)


def _add_stub(s, ip, port, rules):
    """a stub agent on ip:port that the config does not name: DNS sends
    the engine there. The stack starts and stops it with its own."""
    a = stacklib.Agent(s.root, len(s.agents), rules, tcp=True)
    a.port, a.listen, a.addr = port, f"tcp:{ip}:{port}", f"{ip}:{port}"
    s.agents.append(a)
    return a


def _wait_ready(s, addr, n=1):
    cs = stacklib.poll(lambda: _conns(s, addr),
                       lambda cs: len(cs) == n and all(c["ready"]
                                                       for c in cs), 5.0)
    assert len(cs) == n and all(c["ready"] for c in cs), cs


def _replied(dns, ans, timeout=10.0):
    """the index in dns.sent of the first reply that carried `ans`"""
    i = stacklib.poll(lambda: next((i for i, a in enumerate(dns.sent)
                                    if a == ans), None),
                      lambda i: i is not None, timeout)
    assert i is not None, f"no reply with {ans}: {dns.sent}"
    return i


def _handled(dns, i, timeout=10.0):
    """wait for the query after reply `i`: the engine resolves an agent
    one query at a time and handles a reply as it reads it, so the next
    refresh query of the agent means reply `i` was handled"""
    n = stacklib.poll(lambda: dns.queries, lambda n: n > i + 1, timeout)
    assert n > i + 1, f"no refresh after reply {i}: {dns.sent}"


def _deny(status):
    return {"default": {"action": "deny", "status": status}, "rules": []}


def test_dns_failure_keeps_addresses(dns_stub, stack):
    """The first refresh resolves the agent, a later one gets NXDOMAIN:
    the failure is logged and the engine keeps the addresses it has.
    The conn keeps serving, and when the agent drops it the engine
    connects to the same address again."""
    state = {"ans": "127.0.0.1"}
    dns = dns_stub(lambda: state["ans"])
    rules = {"default": {"action": "deny", "status": 403}, "rules": [
        {"match": {"uri_contains": "/discon"},
         "behavior": {"raw_hex": DISCON}}]}
    s = _stack(stack, dns, rules, timeout="300ms").start()
    a = s.agents[0]
    name = f"{NAME}:{a.port}"
    _wait_ready(s, name)
    state["ans"] = NXDOMAIN

    log = s.wait_log(f"resolve of agent {name} failed", timeout=10.0,
                     name="error.log")
    assert f"xngin: resolve of agent {name} failed: Host not found" \
        in log, log
    assert s.request("/kept")[0] == 403
    assert _line(s, "/kept") == f"403 err=- agent={name}"

    # the agent drops the conn with a DISCON, which drains it: the
    # request it answers waits for its timeout, then the conn closes
    # and the reconnect goes to the kept address
    assert s.request("/discon")[0] == 503
    assert _line(s, "/discon") == f"503 err=timeout agent={name}"
    st = stacklib.poll(a.fresh_stats, lambda st: st["conns"] >= 2, 3.0)
    assert st["conns"] == 2, st
    _wait_ready(s, name)
    assert s.request("/again")[0] == 403
    assert _line(s, "/again") == f"403 err=- agent={name}"


@pytest.mark.parametrize("change", [False, True])
def test_refresh_follows_address_set(dns_stub, stack, change):
    """Two addresses, one conn on each. A refresh that answers the same
    set (in another order) changes nothing: no notice, no reconnect. A
    refresh that drops 127.0.0.2 closes only the conn bound there; it
    reconnects to 127.0.0.1, and the conn already there stays."""
    both = ["127.0.0.1", "127.0.0.2"]
    state = {"ans": both}
    dns = dns_stub(lambda: state["ans"])
    s = _stack(stack, dns, _deny(418), keepalive=2, loglevel="notice")
    a1 = s.agents[0]
    a2 = _add_stub(s, "127.0.0.2", a1.port, _deny(419))
    s.start()
    name = f"{NAME}:{a1.port}"
    notice = f"xngin: agent {name} re-resolved to"
    _wait_ready(s, name, 2)
    assert (a1.fresh_stats()["conns"], a2.fresh_stats()["conns"]) == (1, 1)
    assert s.error_log().count(notice) == 1

    # switch first, then wait for a reply that carried the new set
    new = ["127.0.0.1"] if change else both[::-1]
    state["ans"] = new
    i = _replied(dns, new)

    if not change:
        # the next refresh query: the engine has handled the reply by
        # then, so a notice or a closed conn would show now
        _handled(dns, i)
        assert s.error_log().count(notice) == 1, s.error_log()
        # a closed conn would have reconnected: the stubs count it
        assert (a1.fresh_stats()["conns"],
                a2.fresh_stats()["conns"]) == (1, 1)
        cs = _conns(s, name)
        assert len(cs) == 2 and all(c["ready"] for c in cs), cs
        return

    log = s.wait_log(f"{notice} 1 address(es)", name="error.log")
    assert f"{notice} 1 address(es)" in log, log
    st = stacklib.poll(a1.fresh_stats, lambda st: st["conns"] >= 2, 3.0)
    assert st["conns"] == 2, st
    assert a2.fresh_stats()["conns"] == 1
    _wait_ready(s, name, 2)
    for i in range(3):
        assert s.request(f"/moved{i}")[0] == 418
        assert _line(s, f"/moved{i}") == f"418 err=- agent={name}"
    assert a1.fresh_stats()["conns"] == 2
