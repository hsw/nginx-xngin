"""Requests while the worker's agent conns are still connecting.

A worker (at start and after every reload) connects to its agents and
waits for AGENT_HELLO. A request arriving in that window must wait for
the conn (up to xngin_timeout) and get the agent's verdict, not the fail
policy. An agent that refuses the connection is down: requests must
still fail by policy at once, not after xngin_timeout. The group's
`held`/`held_timeout` counters in xngin_status show that a hold
happened."""

import os
import re
import signal
import socket
import threading
import time

import pytest

import stacklib

DENY = {"default": {"action": "deny", "status": 403, "reason": "seen"},
        "rules": []}
ALLOW = {"default": {"action": "allow"}, "rules": []}
HELLO_DELAY = 0.5


def _conns(s, group=None, addr=None):
    return [c for g in s.status()["groups"]
            if group is None or g["name"] == group
            for a in g["agents"] if addr is None or a["addr"] == addr
            for c in a["conns"]]


def _group(s, name="waf"):
    return next(g for g in s.status()["groups"] if g["name"] == name)


def _no_ready_conn(s, group=None, addr=None):
    """No agent conn is ready yet (the window is open)."""
    return not any(c["ready"] for c in _conns(s, group, addr))


def _wait_ready(s, addr, timeout=10.0):
    """Wait until addr has a ready conn in every group listing it."""
    deadline = time.monotonic() + timeout
    while not all(c["ready"] for c in _conns(s, addr=addr)):
        assert time.monotonic() < deadline, f"{addr} not ready"
        time.sleep(0.02)


def _start_in_window(stack, rules, **kw):
    s = stack(agents_rules=[dict(rules, hello_delay=HELLO_DELAY)],
              timeout="3s", agent_ready=False, **kw).start()
    assert _no_ready_conn(s), "agent conn ready before the first request"
    return s


def _notifies(agent, want=1, timeout=3.0):
    return stacklib.poll(lambda: agent.stats().get("notifies", 0),
                         lambda n: n >= want, timeout)


def _timed(s, path="/"):
    t0 = time.monotonic()
    st, _, _ = s.request(path)
    return st, time.monotonic() - t0


def _concurrent(s, n, gap=0.0):
    """n requests from n threads, started gap seconds apart, in order;
    returns [(status, seconds)] in start order."""
    out = [None] * n

    def one(i):
        out[i] = _timed(s, f"/r{i}")

    ts = []
    for i in range(n):
        t = threading.Thread(target=one, args=(i,))
        t.start()
        ts.append(t)
        time.sleep(gap)
    for t in ts:
        t.join(15)
    return out


def test_fail_close_request_during_hello_gets_verdict(stack):
    """fail close: the first request waits for AGENT_HELLO and gets the
    agent's 403, not 503."""
    s = _start_in_window(stack, DENY, fail="close")
    st, _, _ = s.request("/")
    assert st == 403, f"{st}: not held for the connecting agent conn"
    assert _notifies(s.agents[0]) >= 1
    assert _group(s)["held"] == 1


def test_fail_open_request_during_hello_is_inspected(stack):
    """fail open: the first request waits for AGENT_HELLO and reaches
    the agent instead of passing uninspected."""
    s = _start_in_window(stack, DENY, fail="open")
    st, _, _ = s.request("/")
    assert _notifies(s.agents[0]) >= 1, f"{st}: passed uninspected"
    assert st == 403
    assert _group(s)["held"] == 1


def test_body_request_during_hello_is_inspected(stack):
    """A request body sent while the conn is connecting still reaches
    the agent once it is ready."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"body_contains": "evil"},
         "verdict": {"action": "deny", "status": 403}}]}
    s = _start_in_window(stack, rules, fail="close",
                         loc_extra="xngin_body_inspect on;")
    st, _, _ = s.request("/post", method="POST", data=b"an evil body")
    assert st == 403, f"{st}: body not inspected"
    assert _group(s)["held"] == 1


def test_held_verdict_gets_full_timeout(stack):
    """The hold and the verdict wait don't share one xngin_timeout: a
    request held ~1 s whose verdict then takes 1 s gets it under a
    1.5 s timeout, on its first NOTIFY (no timeout retry)."""
    rules = dict(DENY, hello_delay=1.0, rules=[
        {"match": {}, "verdict": DENY["default"],
         "behavior": {"delay_ms": 1000}}])
    s = stack(agents_rules=[rules], timeout="1500ms", fail="close",
              agent_ready=False).start()
    assert _no_ready_conn(s)
    st, took = _timed(s)
    assert st == 403, f"{st} after {took:.2f}s"
    assert s.agents[0].fresh_stats().get("notifies", 0) == 1
    assert _group(s)["held"] == 1
    log = s.wait_log(lambda l: "\n403 " in "\n" + l)
    assert "\n403 " in "\n" + log, log
    assert "err=timeout" not in log, log


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_connect_refused_fails_fast(stack, fail, want):
    """An agent with nothing listening is down: each request runs the
    fail policy at once, across several reconnect attempts, instead of
    waiting xngin_timeout for a conn that never becomes ready."""
    port = stacklib.free_port()
    s = stack(agents_rules=[ALLOW], timeout="3s", fail=fail,
              extra_groups={"dead": [f"127.0.0.1:{port}"]},
              loc_group="xngin_group dead;").start()
    end = time.monotonic() + 2.5        # > two reconnect delays (1s)
    n = 0
    while time.monotonic() < end:
        st, took = _timed(s)
        assert st == want
        assert took < 1.0, f"request {n} took {took:.2f}s"
        n += 1
        time.sleep(0.1)
    assert n >= 10


def test_hello_rejected_fails_without_timeout(stack):
    """The only conn fails its handshake (wrong protocol version) after
    a delay: requests waiting for it run the fail policy then, not at
    xngin_timeout."""
    rules = dict(DENY, hello_version=1, hello_delay=HELLO_DELAY)
    s = stack(agents_rules=[rules], timeout="3s", fail="close",
              agent_ready=False).start()
    assert _no_ready_conn(s)
    st, took = _timed(s)
    assert st == 503
    assert took < 2.0, f"took {took:.2f}s"
    assert _group(s)["held"] == 1


def test_failed_attempt_holds_nothing(stack):
    """After an attempt failed before AGENT_HELLO, the conn's next
    attempts hold no requests: every request after the first 503 fails
    by policy at once, though each reconnect waits 0.5 s for its
    (rejected) HELLO. The group's held counter tells: every hold counts
    there, however short, while a request's wall time on a busy host
    can pass any bound a hold would."""
    rules = dict(DENY, hello_version=1, hello_delay=HELLO_DELAY)
    s = stack(agents_rules=[rules], timeout="3s", fail="close",
              agent_ready=False).start()
    # held, then the version reject; or failed at once when the start
    # took longer than the first attempt's HELLO wait
    assert s.request("/")[0] == 503
    held = _group(s)["held"]
    assert held <= 1
    conns = s.agents[0].stats().get("conns", 0)
    # requests all through two more attempts, HELLO waits included:
    # until the stub accepts the conn of a third one
    deadline = time.monotonic() + 20
    took = []
    while (len(took) < 20
           or s.agents[0].stats().get("conns", 0) < conns + 3):
        assert time.monotonic() < deadline, \
            f"{len(took)} requests, {s.agents[0].stats().get('conns')} " \
            f"conns (from {conns}) after 20 s"
        st, t = _timed(s)
        assert st == 503
        took.append(round(t, 2))
        time.sleep(0.05)
    g = _group(s)
    assert (g["held"], g["held_timeout"]) == (held, 0), \
        f"held after a failed attempt: {g}; request times: {took}"
    # at once: a loose bound for a busy host, well below the 3 s a
    # request waits for a verdict
    assert max(took) < 2.0, f"request times: {took}"


def test_saturated_ready_conn_not_held(stack):
    """A ready conn at max_streams while another conn is still
    connecting: the excess request fails by policy at once, as for any
    saturated group, it is not held."""
    slow = dict(ALLOW, rules=[{"match": {}, "verdict": {"action": "allow"},
                               "behavior": {"delay_ms": 1500}}])
    s = stack(agents_rules=[slow, dict(DENY, hello_delay=5.0)],
              timeout="3s", fail="close", agent_ready=False,
              server_suffix=[" max_streams=1", ""]).start()
    a0, a1 = (a.addr for a in s.agents)
    _wait_ready(s, a0)
    assert _no_ready_conn(s, addr=a1)
    busy = threading.Thread(target=s.request, args=("/busy",))
    busy.start()
    try:
        deadline = time.monotonic() + 3
        while not any(c["streams"] for c in _conns(s, addr=a0)):
            assert time.monotonic() < deadline, "slot never taken"
            time.sleep(0.02)
        st, took = _timed(s, "/excess")
    finally:
        busy.join(10)
    assert st == 503
    assert took < 0.5, f"excess request held {took:.2f}s"
    assert _group(s)["held"] == 0


def test_hold_capped_by_pending_slots(stack):
    """At most max_streams requests wait for a connecting conn: with
    max_streams 2, two of six concurrent requests are held and get the
    verdict, the other four fail by policy at once."""
    s = stack(agents_rules=[dict(DENY, hello_delay=1.0)], timeout="3s",
              fail="close", agent_ready=False,
              group_extra="max_streams 2;").start()
    assert _no_ready_conn(s)
    res = _concurrent(s, 6, gap=0.03)
    sts = sorted(st for st, _ in res)
    assert sts == [403, 403, 503, 503, 503, 503], res
    assert all(took < 0.5 for st, took in res if st == 503), res
    assert _group(s)["held"] == 2


def test_shrinking_pending_keeps_oldest(stack):
    """Two connecting conns (2 slots each) hold four requests; one conn
    fails its handshake: the two newest held requests fail by policy,
    the two oldest stay held and get the other conn's verdict."""
    s = stack(agents_rules=[dict(DENY, hello_version=1, hello_delay=1.0),
                            dict(DENY, hello_delay=2.0)],
              timeout="4s", fail="close", agent_ready=False,
              group_extra="max_streams 2;").start()
    assert _no_ready_conn(s)
    res = _concurrent(s, 4, gap=0.05)
    assert [st for st, _ in res] == [403, 403, 503, 503], res
    assert _group(s)["held"] == 4


def test_chain_step2_in_its_window(stack):
    """A chain whose second step's group is still connecting while the
    first step's is ready: step 1 allows, step 2 is held and its
    verdict wins."""
    deny451 = {"default": {"action": "deny", "status": 451}, "rules": []}
    s = stack(agents_rules=[ALLOW, dict(deny451, hello_delay=1.5)],
              timeout="3s", fail="close", agent_ready=False,
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group="xngin_group auth;\n"
                        "            xngin_group waf2;").start()
    _wait_ready(s, s.agents[0].addr)
    assert _no_ready_conn(s, group="waf2")
    st, _, _ = s.request("/")
    assert st == 451
    assert _group(s, "auth")["held"] == 0
    assert _group(s, "waf2")["held"] == 1


def test_reload_slow_hello_no_503_window(stack):
    """After a reload the new worker's conns wait 1s for AGENT_HELLO:
    requests in that window are held, none fails closed with 503."""
    s = stack(agents_rules=[dict(ALLOW, hello_delay=1.0)], timeout="3s",
              fail="close").start()
    assert s.request("/")[0] == 200
    old = s.worker_pids()
    assert old
    os.kill(s.master_pid(), signal.SIGHUP)
    statuses = []
    end = time.monotonic() + 2.0
    while time.monotonic() < end:
        try:
            statuses.append(s.request("/")[0])
        except (OSError, socket.timeout) as e:
            statuses.append(repr(e))
        time.sleep(0.05)
    assert stacklib.wait_gone(old), "old worker did not exit"
    assert all(st == 200 for st in statuses), statuses
    assert _group(s)["held"] >= 1, "no request landed in the window"


def test_hold_bounded_by_timeout(stack):
    """A conn that is still connecting when xngin_timeout runs out:
    the held request fails by policy at the timeout (err=timeout), it
    does not wait for the slow HELLO."""
    s = stack(agents_rules=[dict(DENY, hello_delay=1.5)], timeout="300ms",
              fail="close", agent_ready=False).start()
    assert _no_ready_conn(s)
    st, took = _timed(s)
    assert st == 503
    assert took < 1.2, f"took {took:.2f}s"
    log = s.wait_log(lambda l: "\n503 " in "\n" + l)
    assert "err=timeout" in log, log
    g = _group(s)
    assert (g["held"], g["held_timeout"]) == (1, 1)


def test_client_close_while_held(stack):
    """The client goes away while its request waits for AGENT_HELLO;
    the conn then gets ready: the held request is dispatched, allowed
    and then logged 499 by the upstream's closed-client check, no
    crash, and the worker keeps serving."""
    s = _start_in_window(stack, ALLOW, fail="close")
    c = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    c.sendall(b"GET /held HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.1)
    c.close()
    time.sleep(HELLO_DELAY + 0.5)       # HELLO arrives, the wake runs
    assert s.request("/")[0] == 200
    assert "exited on signal" not in s.error_log()
    log = s.wait_log(lambda l: any(x.startswith("499 ")
                                   for x in l.splitlines()))
    assert any(x.startswith("499 ") for x in log.splitlines()), log
    assert _group(s)["held"] == 1


def test_request_terminated_while_held(stack):
    """A held request torn down before AGENT_HELLO (worker shutdown
    timeout after a reload) leaves the group's wait list: the exiting
    worker must not touch the freed request (a use-after-free that
    only an ASan build reports)."""
    s = stack(agents_rules=[dict(DENY, hello_delay=2.0)], timeout="5s",
              fail="close", agent_ready=False, loglevel="notice")
    with open(s.conf) as f:
        conf = f.read()
    assert conf.count("worker_processes 1;") == 1
    conf = conf.replace("worker_processes 1;",
                        "worker_processes 1;\nworker_shutdown_timeout 300ms;")
    with open(s.conf, "w") as f:
        f.write(conf)
    s.start()
    assert _no_ready_conn(s)
    old = s.worker_pids()
    assert old
    c = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    try:
        c.sendall(b"GET /held HTTP/1.1\r\nHost: x\r\n\r\n")
        deadline = time.monotonic() + 1.0
        while _group(s)["held"] < 1:
            assert time.monotonic() < deadline, "request not held"
            time.sleep(0.02)
        os.kill(s.master_pid(), signal.SIGHUP)
        # well before the old worker's HELLO (2 s)
        assert stacklib.wait_gone(old, 1.5), "old worker did not exit"
    finally:
        c.close()
    el = s.error_log()
    assert "exited on signal" not in el
    assert not re.search(r"exited with code [1-9]", el), el
