"""Stack.start() readiness: the first request right after start() must
not race the backend or the agent handshake. Each test makes one side
deliberately late and expects that first request to succeed. stop()
must leave no unix socket files behind."""

import os
import sys
import time

import pytest

ALLOW = {"default": {"action": "allow"}, "rules": []}


def test_ready_waits_for_backend(stack):
    """backend.py binds late: without a wait the first request is 502."""
    s = stack(agents_rules=[ALLOW], backend_delay=1.0).start()
    st, _, _ = s.request("/")
    assert st == 200


def test_ready_waits_for_agent_hello(stack):
    """The agent answers ENGINE_HELLO late: without a wait the worker has
    no ready conn and the first request fails closed with 503."""
    s = stack(agents_rules=[dict(ALLOW, hello_delay=1.0)]).start()
    st, _, _ = s.request("/")
    assert st == 200


def test_stop_removes_unix_sockets(stack):
    """stop() leaves no agent or readiness socket files in /tmp."""
    s = stack(agents_rules=[ALLOW, ALLOW]).start()
    socks = [a.sock for a in s.agents] + [s.ready_sock]
    assert all(os.path.exists(p) for p in socks)
    s.stop()
    deadline = time.monotonic() + 5   # nginx's master exits gracefully
    while any(os.path.exists(p) for p in socks):
        assert time.monotonic() < deadline, [
            p for p in socks if os.path.exists(p)]
        time.sleep(0.05)


@pytest.mark.skipif(sys.platform != "linux",
                    reason="workers > 1 needs reuseport")
def test_multi_worker_stack_starts_and_serves(stack):
    """workers=4: start() waits until every worker has a ready agent
    conn, requests succeed, and statuses() reads each worker once."""
    s = stack(agents_rules=[ALLOW], workers=4).start()
    for _ in range(20):
        assert s.request("/")[0] == 200
    st = s.statuses()
    assert len(st) == 4
    assert set(st) <= s.worker_pids()
    for doc in st.values():
        agents = [a for g in doc["groups"] for a in g["agents"]]
        assert agents and all(
            any(c["ready"] for c in a["conns"]) for a in agents)
