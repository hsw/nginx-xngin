"""`balance hash` spreads keys over the agents of a tier: an even share
per agent, a share in proportion to `weight=`, and each key on one
agent while the set of agents does not change.

Each agent denies with a status of its own, so a response names the
agent that judged it. The agents' unix socket paths change from run to
run and the pick hashes them, so the shares are checked within a
tolerance: about 5 standard deviations at these key counts."""

import http.client
import random
import threading
from concurrent.futures import ThreadPoolExecutor

import stacklib

STATUSES = (418, 419, 420)
TOL = 0.045


def _rules(n):
    return [{"default": {"action": "deny", "status": STATUSES[i]},
             "rules": []} for i in range(n)]


def _pass(s, keys, threads=4):
    """{key: status} of one request per key, sent over `threads`
    keep-alive connections"""
    local = threading.local()

    def one(k):
        for _ in range(2):
            c = getattr(local, "c", None)
            if c is None:
                c = local.c = http.client.HTTPConnection(
                    "127.0.0.1", s.listen_port, timeout=5)
            try:
                c.request("GET", f"/?k={k}")
                r = c.getresponse()
                r.read()
                if r.will_close:
                    c.close()
                    local.c = None
                return k, r.status
            except (http.client.HTTPException, OSError):
                c.close()
                local.c = None
        raise AssertionError(f"request for key {k} failed twice")

    with ThreadPoolExecutor(threads) as ex:
        return dict(ex.map(one, keys))


def _shares(picks, n):
    got = [sum(1 for st in picks.values() if st == STATUSES[i])
           for i in range(n)]
    assert sum(got) == len(picks), picks
    return [x / len(picks) for x in got]


def _wait_notifies(s, want):
    """every agent's NOTIFY count reached want[i] (stats flush late)"""
    for a, n in zip(s.agents, want):
        st = stacklib.poll(a.stats, lambda st: st.get("notifies", 0) >= n,
                           5.0)
        assert st.get("notifies", 0) == n, (a.addr, st, n)


def test_balance_hash_even_split(stack):
    """three agents of weight 1 each get a third of the keys (the
    picks once split 50/25/25), and a second pass over the keys in
    another order sends each key to the agent it went to before"""
    s = stack(agents_rules=_rules(3),
              group_extra="balance hash $arg_k;").start()
    keys = [f"key-{i}" for i in range(2400)]
    first = _pass(s, keys)
    shares = _shares(first, 3)
    assert all(abs(x - 1 / 3) < TOL for x in shares), shares

    again = list(keys[:800])
    random.Random(7).shuffle(again)
    second = _pass(s, again)
    assert second == {k: first[k] for k in again}

    want = [sum(1 for st in first.values() if st == STATUSES[i])
            + sum(1 for st in second.values() if st == STATUSES[i])
            for i in range(3)]
    _wait_notifies(s, want)


def test_balance_hash_weighted_split(stack):
    """weight=1 and weight=3 split the keys 1:3 (the picks once
    ignored weight= and split them evenly)"""
    s = stack(agents_rules=_rules(2), server_suffix=["", " weight=3"],
              group_extra="balance hash $arg_k;").start()
    keys = [f"key-{i}" for i in range(2000)]
    first = _pass(s, keys)
    shares = _shares(first, 2)
    assert abs(shares[0] - 0.25) < TOL, shares

    again = list(keys[:500])
    random.Random(7).shuffle(again)
    assert _pass(s, again) == {k: first[k] for k in again}


def test_balance_hash_weighted_three(stack):
    """weights 1:2:5 split the keys 1:2:5"""
    s = stack(agents_rules=_rules(3),
              server_suffix=["", " weight=2", " weight=5"],
              group_extra="balance hash $arg_k;").start()
    keys = [f"key-{i}" for i in range(2400)]
    shares = _shares(_pass(s, keys), 3)
    assert all(abs(x - w / 8) < TOL
               for x, w in zip(shares, (1, 2, 5))), shares
