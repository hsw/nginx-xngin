"""Agent conn lifecycle: an agent that never sends AGENT_HELLO, a
DISCON from the agent, and an agent that dies. Requests on the conn
follow the fail policy (or a retry on another agent), the conn
reconnects, and `balance hash` keys move only off the agent that is
down."""

import random
import threading
import time

import pytest

import stacklib
import xnap

# per-request lines: $uri first, so a test finds its own request
CONN_LOG_FORMAT = ("log_format connlog "
                   "'$uri $status err=$xngin_error agent=$xngin_agent';")
CONN_LOG = "access_log logs/conn.log connlog;"

# DISCON code 2 (overloaded), sent by the stub in place of a verdict
DISCON = xnap.enc_frame(
    xnap.FT_DISCON, 0, 0, 0,
    xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(2)))
    + xnap.enc_kv("reason", "overloaded-test")).hex()


def _stack(stack, agents_rules, **kw):
    return stack(agents_rules=agents_rules, main_extra=CONN_LOG_FORMAT,
                 srv_extra=CONN_LOG, **kw)


def _timed(s, path):
    t0 = time.monotonic()
    st, _, _ = s.request(path)
    return st, time.monotonic() - t0


def _line(s, uri):
    """the conn.log line of `uri` (waits for it), without the uri"""
    log = s.wait_log(lambda log: stacklib.uri_lines(log, uri),
                     name="conn.log")
    lines = stacklib.uri_lines(log, uri)
    assert len(lines) == 1, (uri, log)
    return lines[0].split(" ", 1)[1]


def _conns(s, addr):
    return [c for g in s.status()["groups"] for a in g["agents"]
            if a["addr"] == addr for c in a["conns"]]


def _group(s):
    return next(g for g in s.status()["groups"] if g["name"] == "waf")


def _wait_reconnected(s, agent, conns=2):
    """the stub accepted a new conn and the engine's conn is ready
    again with nothing on it"""
    st = stacklib.poll(agent.fresh_stats, lambda st: st["conns"] >= conns,
                       3.0)
    assert st["conns"] >= conns, f"no reconnect: {st['conns']} conns"
    cs = stacklib.poll(lambda: _conns(s, agent.addr),
                       lambda cs: cs and all(c["ready"] for c in cs), 3.0)
    assert cs and all(c["ready"] for c in cs), cs
    for c in cs:
        assert (c["down"], c["streams"], c["out_bytes"],
                c["missed_pongs"]) == (False, 0, 0, 0), c


# ------------------------------------------------------ hello deadline

_OPEN_LOC = ("location /open/ { xngin_enable on; xngin_group waf; "
             "xngin_timeout 300ms; xngin_fail open; "
             "proxy_pass http://backend; }\n")


def test_hello_deadline_closes_conn(stack):
    """An agent that accepts the conn but never sends AGENT_HELLO: the
    engine closes the conn at its handshake deadline (10 s) with a
    WARN line and connects again. Requests before the deadline wait
    for the conn up to xngin_timeout and then follow the fail policy;
    after it they fail by policy at once, they are not held for a conn
    whose last attempt failed."""
    rules = {"default": {"action": "deny", "status": 403}, "rules": [],
             "hello_delay": 60}
    s = _stack(stack, [rules], timeout="300ms", fail="close",
               agent_ready=False, loc_blocks=_OPEN_LOC)
    # nginx connects after this: its deadline cannot pass before t0+10
    t0 = time.monotonic()
    s.start()
    a = s.agents[0]
    assert not any(c["ready"] for c in _conns(s, a.addr))

    assert s.request("/before")[0] == 503
    assert s.request("/open/before")[0] == 200
    assert _line(s, "/before") == "503 err=timeout agent=-"
    assert _line(s, "/open/before") == "200 err=timeout agent=-"
    g = _group(s)
    assert (g["held"], g["held_timeout"]) == (2, 2), g

    log = s.wait_log("handshake deadline", timeout=15.0, name="error.log")
    seen = time.monotonic() - t0
    assert f"agent {a.addr} handshake deadline, closing" in log, log
    # the polls see the line within 20 ms of its write
    assert seen >= 9.5, f"deadline after {seen:.2f}s, not 10s"
    st = stacklib.poll(a.fresh_stats, lambda st: st["conns"] >= 2, 3.0)
    assert st["conns"] >= 2, f"no reconnect: {st['conns']} conns"
    assert st["notifies"] == 0, st

    # err=down, not err=timeout, and held unchanged: not held
    for path, want in (("/after", 503), ("/open/after", 200)):
        assert s.request(path)[0] == want, path
        assert _line(s, path) == f"{want} err=down agent=-"
    g = _group(s)
    assert (g["held"], g["held_timeout"]) == (2, 2), g
    assert not any(c["ready"] for c in _conns(s, a.addr))


# -------------------------------------------------------------- DISCON

_DISCON_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/discon"}, "behavior": {"raw_hex": DISCON}},
    {"match": {"uri_contains": "/hang"}, "behavior": {"drop": True}},
    {"match": {"uri_contains": "/after"},
     "verdict": {"action": "deny", "status": 403}},
]}


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_discon_drains_in_flight_requests(stack, fail, want):
    """DISCON from the only agent drains its conn: the request it
    answers and another request in flight on the same conn, which the
    agent never answers, keep their streams until xngin_timeout and
    then follow the fail policy (err=timeout). Once both have ended the
    conn closes, the engine connects again and the next request gets
    the agent's verdict."""
    s = _stack(stack, [_DISCON_RULES], timeout="2s", fail=fail).start()
    a = s.agents[0]
    res = {}

    def hang():
        st = s.request("/hang")[0]
        res["/hang"] = (st, time.monotonic())

    th = threading.Thread(target=hang)
    th.start()
    try:
        cs = stacklib.poll(lambda: _conns(s, a.addr),
                           lambda cs: sum(c["streams"] for c in cs) == 1,
                           1.0)
        assert sum(c["streams"] for c in cs) == 1, cs
        # the DISCON comes about 1 s into /hang's 2 s timeout (its
        # stream was seen just now): /hang can't have timed out and been
        # retried on the conn before it
        time.sleep(1.0)
        t0 = time.monotonic()
        st = s.request("/discon")[0]
        res["/discon"] = (st, time.monotonic())
    finally:
        th.join(10)
    for uri in ("/hang", "/discon"):
        status, _ = res[uri]
        assert status == want, (uri, status)
        assert _line(s, uri) == f"{want} err=timeout agent={a.addr}"
    # /hang keeps its own deadline (about t0 + 1 s), the DISCON does not
    # restart it; /discon waits out its full timeout from t0
    hang_end = res["/hang"][1] - t0
    discon_end = res["/discon"][1] - t0
    assert 0.5 < hang_end < 1.6, f"/hang ended {hang_end:.2f}s after t0"
    assert 1.9 <= discon_end < 3.5, \
        f"/discon ended {discon_end:.2f}s after it was sent"

    _wait_reconnected(s, a)
    assert s.request("/after")[0] == 403
    assert _line(s, "/after") == f"403 err=- agent={a.addr}"
    assert a.fresh_stats()["notifies"] == 3


def test_discon_retries_on_backup_agent(stack):
    """DISCON from the primary agent drains its conn: the request it
    answers keeps its stream until xngin_timeout, then is sent again to
    the backup agent and gets its verdict. The drained primary conn
    closes, connects again and serves the next request."""
    backup = {"default": {"action": "deny", "status": 409}, "rules": []}
    s = _stack(stack, [_DISCON_RULES, backup], timeout="1s", fail="close",
               server_suffix=["", " backup"]).start()
    a0, a1 = s.agents
    status, took = _timed(s, "/discon")
    assert status == 409, status
    assert 0.9 <= took < 3.0, f"/discon took {took:.2f}s after it was sent"
    # the retry keeps the timeout that sent it to the backup
    assert _line(s, "/discon") == f"409 err=timeout agent={a1.addr}"
    assert a0.fresh_stats()["notifies"] == 1
    assert a1.fresh_stats()["notifies"] == 1

    _wait_reconnected(s, a0)
    assert s.request("/ok")[0] == 200
    assert _line(s, "/ok") == f"200 err=- agent={a0.addr}"
    assert a1.fresh_stats()["notifies"] == 1


# ------------------------------------------------------- agent death


def test_verdict_retried_when_agent_dies(stack):
    """Two agents, no backup: the first takes the request and holds it
    without a verdict, then its process dies. The request is sent again
    to the other agent and gets its verdict at once, not at
    xngin_timeout."""
    hold = {"default": {"action": "deny", "status": 418}, "rules": [
        {"match": {"uri_contains": "/hold"}, "behavior": {"drop": True}}]}
    other = {"default": {"action": "deny", "status": 409}, "rules": []}
    s = _stack(stack, [hold, other], timeout="5s", fail="close").start()
    a0, a1 = s.agents
    res = {}

    def hold_req():
        res["status"] = s.request("/hold")[0]
        res["end"] = time.monotonic()

    th = threading.Thread(target=hold_req)
    th.start()
    try:
        cs = stacklib.poll(lambda: _conns(s, a0.addr),
                           lambda cs: sum(c["streams"] for c in cs) == 1,
                           3.0)
        assert sum(c["streams"] for c in cs) == 1, cs
        st = stacklib.poll(a0.stats, lambda st: st.get("notifies") == 1,
                           3.0)
        assert st.get("notifies") == 1, st
        killed = time.monotonic()
        a0.kill()
    finally:
        th.join(10)
    assert res["status"] == 409, res
    assert res["end"] - killed < 2.0, f"took {res['end'] - killed:.2f}s"
    assert _line(s, "/hold") == f"409 err=- agent={a1.addr}"
    assert a1.fresh_stats()["notifies"] == 1


def _hash_pass(s, n, keys):
    """{key: (status, agent)} of one request per key, in the order of
    `keys`"""
    out = {}
    for k in keys:
        uri = f"/{n}/{k}"
        st = s.request(f"{uri}?k={k}")[0]
        status, err, agent = _line(s, uri).split(" ")
        assert (str(st), err) == (status, "err=-"), (uri, st, err)
        out[k] = (st, agent.split("=", 1)[1])
    return out


def _rr_split(keys):
    """the two ways round-robin over two agents could split `keys` sent
    in this order"""
    return ({k for i, k in enumerate(keys) if i % 2 == p} for p in (0, 1))


def test_balance_hash_with_agent_down(stack):
    """balance hash under fail open: each key goes to the same agent
    whatever order the keys come in, and the keys split over both
    agents. While one agent is down its keys land on the other agent
    and get its verdict, none fails by policy, and the other agent's
    keys stay where they were. Back up, the agent gets its own keys
    again."""
    s = _stack(stack, [{"default": {"action": "deny", "status": 418},
                        "rules": []},
                       {"default": {"action": "deny", "status": 419},
                        "rules": []}],
               fail="open", group_extra="balance hash $arg_k;").start()
    a0, a1 = s.agents
    keys = [f"k{i}" for i in range(16)]
    # each pass in another order: round-robin would split them by
    # position, and no two of these orders split them alike (the
    # reverse would: odd and even positions swap)
    orders = [keys]
    for seed in (1, 2, 3):
        o = list(keys)
        random.Random(seed).shuffle(o)
        orders.append(o)
    splits = [set(map(frozenset, _rr_split(o))) for o in orders]
    assert all(splits[i] != splits[j] for i in range(4)
               for j in range(i)), "key orders split alike"
    want = {a0.addr: 418, a1.addr: 419}

    first = _hash_pass(s, 1, orders[0])
    for k, (st, agent) in first.items():
        assert want[agent] == st, (k, st, agent)
    on = {ag: {k for k, (_, a) in first.items() if a == ag} for ag in want}
    assert on[a0.addr] and on[a1.addr], first
    assert _hash_pass(s, 2, orders[1]) == first

    a0.kill()
    cs = stacklib.poll(lambda: _conns(s, a0.addr),
                       lambda cs: not any(c["ready"] for c in cs), 3.0)
    assert not any(c["ready"] for c in cs), cs
    down = _hash_pass(s, 3, orders[2])
    assert down == {k: (419, a1.addr) for k in keys}, down

    a0.start(s.root)
    _wait_reconnected(s, a0, conns=1)    # a new stub counts from 0
    assert _hash_pass(s, 4, orders[3]) == first
