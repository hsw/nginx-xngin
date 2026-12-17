"""The module's fault hook (module.h, built with -DXNGIN_FAULT):
XNGIN_FAULT=<site>[@<frame>]:<n> fails the n-th hit of a site in a
worker and logs "xngin: fault <site> injected" at WARN.

Smoke tests of the hook itself; the failure-path tests that use it live
next to the code they cover."""

import time

import pytest

import stacklib

pytestmark = pytest.mark.skipif(
    not stacklib.HAVE_FAULT,
    reason="needs a build with -DXNGIN_FAULT (the fault hook)")

RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/admin"},
     "verdict": {"action": "deny", "status": 403}}]}


def _fault_stack(stack, spec):
    return stack(agents_rules=[RULES],
                 nginx_env={"XNGIN_FAULT": spec}).start()


def _notifies(agent, n, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if (agent.fresh_stats().get("notifies") or 0) >= n:
            return
        time.sleep(0.1)
    raise AssertionError(f"agent saw fewer than {n} NOTIFYs")


def _last_request(agent, n):
    """the stub's view of the n-th request NOTIFY: its fields, less the
    ones that differ per request, and its payload size less the
    request-id's (its connection number can gain a digit)"""
    st = stacklib.poll(agent.stats, lambda x: (x.get("notifies") or 0) >= n,
                       3.0)
    assert st["notifies"] == n, st
    kvs = {k: v for k, v in st["last_request"].items()
           if k not in ("request-id", "src-port")}
    return kvs, st["last_notify_len"] - len(st["last_request"]["request-id"])


def test_pkt_reserve_fault_takes_pool_path(stack):
    """the first request NOTIFY's encode-in-place pkt fails: the NOTIFY
    is encoded in the request pool and queued from there, so the agent
    still decides (403 from its rule), one WARN line names the
    injection, and the next request takes the fast path again. The
    pool-path NOTIFY is the one the fast path sends for the same
    request: same fields and values, same payload size"""
    s = _fault_stack(stack, "pkt_reserve:1")
    a = s.agents[0]
    hdrs = {"X-Probe": "pool-path"}

    st, _, _ = s.request("/admin/x?q=1", headers=hdrs)
    assert st == 403
    pool = _last_request(a, 1)
    st, _, _ = s.request("/admin/x?q=1", headers=hdrs)
    assert st == 403
    fast = _last_request(a, 2)
    assert pool == fast
    assert pool[0]["uri"] == "/admin/x?q=1" and pool[0]["method"] == "GET"
    assert ["x-probe", "pool-path"] in pool[0]["headers"]
    st, _, _ = s.request("/ok")
    assert st == 200
    _notifies(a, 3)

    assert stacklib.fault_injections(s.error_log()) == [
        ("warn", "pkt_reserve", 1)]


def test_invalid_entries_are_ignored(stack):
    """an unknown site, a frame filter on a site that takes none, an
    unknown frame, n 0, n with trailing bytes, an entry without n and
    the empty entry of a trailing comma each log an alert and inject
    nothing; the valid entry among them still fires (the second
    request's NOTIFY takes the pool path). 8 entries: all under the
    cap"""
    bad = ["bogus:1", "pkt_reserve@body:1", "conn_queue@ping:1",
           "pkt_reserve:0", "pkt_reserve:1x", "conn_queue"]
    s = _fault_stack(stack, ",".join(bad + ["pkt_reserve:2", ""]))

    st, _, _ = s.request("/admin/x")
    assert st == 403
    st, _, _ = s.request("/ok")
    assert st == 200
    _notifies(s.agents[0], 2)

    log = s.error_log()
    for e in bad + [""]:
        assert f'invalid XNGIN_FAULT entry "{e}"' in log, e
    assert stacklib.fault_injections(log) == [("warn", "pkt_reserve", 2)]


def test_entries_past_the_cap_are_ignored(stack):
    """the hook reads the first 8 entries of the list, an invalid one
    among them too: a valid 9th behind an invalid entry, and an invalid
    10th, are logged as over the cap, not as invalid, and never fire;
    the valid ones of the first 8 still count"""
    first = ["bogus:1"] + [f"pkt_reserve:{n}" for n in (2, 101, 102, 103,
                                                         104, 105, 106)]
    s = _fault_stack(stack, ",".join(first + ["pkt_reserve:1", "bogus:2"]))

    st, _, _ = s.request("/admin/x")
    assert st == 403
    st, _, _ = s.request("/ok")
    assert st == 200
    _notifies(s.agents[0], 2)

    log = s.error_log()
    for e in ("pkt_reserve:1", "bogus:2"):
        assert (f'XNGIN_FAULT entry "{e}" ignored: more than 8 '
                'entries') in log, e
    assert log.count("invalid XNGIN_FAULT entry") == 1
    assert 'invalid XNGIN_FAULT entry "bogus:1"' in log
    assert stacklib.fault_injections(log) == [("warn", "pkt_reserve", 2)]


def test_entries_matching_one_hit_both_fire(stack):
    """two entries for the same hit count it each and both log it; the
    hit fails once (the NOTIFY takes the pool path, the agent still
    decides)"""
    s = _fault_stack(stack, "pkt_reserve:1,pkt_reserve:1")

    st, _, _ = s.request("/admin/x")
    assert st == 403
    _notifies(s.agents[0], 1)

    assert stacklib.fault_injections(s.error_log()) == [
        ("warn", "pkt_reserve", 1)] * 2
