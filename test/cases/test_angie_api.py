"""Angie's API tree: the module's instance-wide stats under
/status/http/xngin/, compared with xngin_status of the same instance.
Group counters (every one apart from the others; a group without a
zone node has none), the group key for names with UTF-8 bytes, a
config without groups and reloads to and from one; agent gauges
against xngin_status and its Prometheus series (unix and TCP addresses
as keys, an address listed twice as one key, the agents of a group
without a zone node); the verdict-cache counters against xngin_status
and its Prometheus series, no cache key without a cache zone. The
module's prometheus_template against xngin_status prometheus: the same
samples, families, types, HELP texts and label names, the names it
and the API leave out, and scrapes that find keys absent. Reloads: counts kept,
groups renamed, added and removed; the API and the template read back
to back while traffic flows and the config is reloaded; with
master_process off the API reads the new config."""

import collections
import http.client
import json
import os
import re
import sys
import threading
import types
import urllib.parse

import pytest

import stacklib
from resp_tap_util import (Backend, no_alerts, prom_parse, prom_samples,
                           raw_get, wait_stats)
from stacklib import free_port
from test_status_metrics import (ALLOW, CT, DEAD, GROUP_KEYS, HOLD, NOROOM,
                                 STALL_MS, _assert_tells_apart, _bare_conf,
                                 _bare_nginx, _big, _busy_stack,
                                 _dead_sock, _get, _group, _groups, _hold,
                                 _hold_conn, _kget, _queue_trunc_stack,
                                 _quit, _reload, _reload_draining,
                                 _rename_or_rotate, _reorder,
                                 _single_reload, _single_stack, _status_of,
                                 _tap_loc, _trunc_after, _until)

pytestmark = [
    pytest.mark.skipif(not (stacklib.HAVE_API and stacklib.HAVE_PROMETHEUS),
                       reason="needs Angie with the api and prometheus "
                              "modules and PCRE"),
    pytest.mark.skipif(sys.platform != "linux",
                       reason="workers > 1 needs reuseport"),
]

API = "/status/http/xngin"

# the API location; X-Pid names the worker that answered
API_LOC = ("location /status/ { api /status/; "
           "add_header X-Pid $pid always; }\n")

METRICS_LOC = "location = /metrics { xngin_status prometheus; }\n"

# the module's Prometheus template, its include and a location serving
# it (X-Pid as in the API location)
TEMPLATE = os.path.normpath(os.path.join(
    stacklib.HARNESS, os.pardir, os.pardir, "module",
    "prometheus_xngin.conf"))
P8S_INC = f"include {TEMPLATE};"
P8S = "/p8s"
P8S_LOC = (f"location = {P8S} {{ prometheus xngin; "
           "add_header X-Pid $pid always; }\n")

# how long the outputs a test compares may take to agree
WAIT = 15.0

# the counters of a group in the API, with the xngin_status keys they
# show
COUNTERS = {
    "shed": "shed",
    "held": "held",
    "held_timeout": "held_timeout",
    "head_oversize": "head_oversize",
    "control_dropped": "control_dropped",
    "taps": {"sent": "tap_sent", "dropped": "tap_dropped"},
    "taps_truncated": {r: f"tap_trunc_{r}"
                       for r in ("cap", "file", "queue", "timeout")},
}


def _want(g):
    """an xngin_status group's counters in the API's shape"""
    return {k: ({a: g[b] for a, b in v.items()} if isinstance(v, dict)
                else g[v])
            for k, v in COUNTERS.items()}


# every counter of a group at zero, in the API's shape
ZERO = _want(collections.defaultdict(int))


def _counters(g):
    """an API group without its agents subtree"""
    assert set(g) <= set(COUNTERS) | {"agents"}, g
    return {k: g[k] for k in COUNTERS if k in g}


def _api(s, path=""):
    """(status, parsed body, the pid of the worker that answered) of
    one API GET on a fresh connection"""
    st, hdrs, body, _ = raw_get(s.listen_port, API + path)
    return st, (json.loads(body) if body else None), int(hdrs["x-pid"])


def _api_ok(s, path=""):
    st, doc, pid = _api(s, path)
    assert st == 200, (path, st, doc)
    return doc, pid


def _api_of(s, pid, path=""):
    """the API answer of worker pid (after a reload the new one)"""
    return _until(lambda: _api_ok(s, path), lambda r: r[1] == pid)[0]


# a GET on a fresh connection lands on a hashed worker: the GETs it may
# take until each worker has answered one
SWEEP = 200


def _api_from_workers(s, workers, min_docs=1):
    """the API answers (parsed) on fresh connections until each of the
    workers has answered one, at least min_docs of them"""
    seen, docs = set(), []
    for _ in range(SWEEP):
        doc, pid = _api_ok(s)
        docs.append(doc)
        seen.add(pid)
        if len(seen) == workers and len(docs) >= min_docs:
            break
    assert len(seen) == workers, seen
    return docs


def _metrics_text(s):
    """xngin_status prometheus (at /metrics)"""
    st, _, body, _ = raw_get(s.listen_port, "/metrics")
    assert st == 200, body[:300]
    return body.decode()


def _groups_of(fams, prefix="xngin_"):
    """the group labels of the series of the families named prefix*"""
    return {dict(k)["group"] for f, v in fams.items()
            if f.startswith(prefix) for k in v["samples"]
            if "group" in dict(k)}


def _agent(ready, down=0, streams=0, queued=0):
    """an agent of the API"""
    return {"conns": {"ready": ready, "down": down}, "streams": streams,
            "queued_bytes": queued}


def _agents_want(g):
    """an xngin_status group's agents in the API's shape: those with a
    zone node, keyed by address, an address listed twice summed"""
    out = {}
    for a in g["agents"]:
        if a.get("stats") is False:
            continue
        w = out.setdefault(a["addr"], _agent(0))
        w["conns"]["ready"] += a["conns_ready"]
        w["conns"]["down"] += a["conns_down"]
        w["streams"] += a["streams"]
        w["queued_bytes"] += a["queued_bytes"]
    return out


def _status_agents(doc):
    """{group: its agents in the API's shape} of an xngin_status"""
    return {g["name"]: _agents_want(g) for g in doc["groups"]}


def _prom_agents(text):
    """{group: its agents in the API's shape} from the xngin_agent_*
    series of xngin_status prometheus (a group without any: absent)"""
    fams = prom_parse(text)
    out = {}

    def at(key):
        k = dict(key)
        return k, out.setdefault(k["group"], {}).setdefault(
            k["agent"], {"conns": {}})

    for key, v in fams["xngin_agent_conns"]["samples"].items():
        k, a = at(key)
        a["conns"][k["state"]] = v
    for fam, name in (("xngin_agent_streams", "streams"),
                      ("xngin_agent_queued_bytes", "queued_bytes")):
        for key, v in fams[fam]["samples"].items():
            at(key)[1][name] = v
    return out


def _gauges_until(s, ok, pid=None):
    """the API's agents of every group {group: {address: agent}} once
    xngin_status, the API, xngin_status prometheus and xngin_status
    again all show the same gauges and ok(them) holds. Agents' conns
    change on their own (a dead one's flip between down and
    connecting): polled until all four agree. pid: only answers of
    that worker (after a reload the new one)"""
    def read():
        d1 = s.status()
        st, api, apid = _api(s)
        text = _metrics_text(s)
        d2 = s.status()
        assert st == 200, (st, api)
        return (_status_agents(d1),
                {n: g["agents"] for n, g in api["groups"].items()},
                text, _status_agents(d2), {apid, d1["worker"], d2["worker"]})

    def agree(r):
        want, got, text, again, pids = r
        return (want == again == got
                and _prom_agents(text) == {n: a for n, a in got.items() if a}
                and (pid is None or pids == {pid})
                and ok(got))

    return _until(read, agree, WAIT)[1]


# taps (sent), taps over a 16-byte cap (sent, truncated: cap), async
# steps (shed) and taps (dropped) in the group whose agent never answers
TRAFFIC_LOCS = f"""
        location /tap/ {{
            xngin_group waf; xngin_response async;
            proxy_pass http://backend;
        }}
        location /cap/ {{
            xngin_group waf; xngin_response async;
            xngin_res_body_max 16;
            proxy_pass http://backend;
        }}
        location /shed/ {{
            xngin_enable on; xngin_group {DEAD}; xngin_mode async;
            proxy_pass http://backend;
        }}
        location /drop/ {{
            xngin_group {DEAD}; xngin_response async;
            proxy_pass http://backend;
        }}
"""

# requests per location: every counter they move ends at its own value
HITS = {"/tap/": 5, "/cap/": 3, "/shed/": 4, "/drop/": 6}


def _hit(s, hits):
    for p, n in hits.items():
        for i in range(n):
            assert _get(s, f"{p}{i}") == 200, p


def _settled(s, want):
    """every worker's xngin_status shows want {group: {key: n}}"""
    def got():
        return [{g: {k: _groups(d)[g][k] for k in kv}
                 for g, kv in want.items()}
                for d in s.statuses().values()]

    _until(got, lambda v: all(x == want for x in v), why=lambda: (want, got()))


# the API answers a quiet compare reads at least between its two
# xngin_status reads: more chances for a counter still moving to show
QUIET_READS = 4


def _quiet_compare(s, workers, keys=("groups",)):
    """with no traffic: xngin_status, then the API from every worker,
    then xngin_status again; all the same, the API's top-level keys
    those of keys. Returns the API groups"""
    before = _groups(s.status())
    docs = _api_from_workers(s, workers, QUIET_READS)
    after = _groups(s.status())
    want = {n: _want(g) for n, g in before.items()}
    assert want == {n: _want(g) for n, g in after.items()}, "not quiet"
    for doc in docs:
        assert set(doc) == set(keys), doc
        assert {n: _counters(g) for n, g in doc["groups"].items()} == want
    return docs[-1]["groups"]


def test_group_counters_match_status(stack):
    """2 workers; taps sent, dropped and truncated at the cap, async
    steps shed: each counter of each group in the API equals
    xngin_status, from both workers; a single group and a single
    counter read alike; an unknown group is a 404"""
    s = stack(agents_rules=[ALLOW], workers=2,
              extra_groups={DEAD: [_dead_sock()]},
              loc_blocks=TRAFFIC_LOCS + API_LOC).start()
    _hit(s, HITS)
    _settled(s, {"waf": {"tap_sent": 8, "tap_trunc_cap": 3,
                         "tap_dropped": 0, "shed": 0},
                 DEAD: {"shed": 4, "tap_dropped": 6, "tap_sent": 0,
                        "tap_trunc_cap": 0}})

    groups = _quiet_compare(s, 2)
    assert set(groups) == {"waf", DEAD}, groups
    assert groups["waf"]["taps"] == {"sent": 8, "dropped": 0}, groups
    assert groups["waf"]["taps_truncated"] == {
        "cap": 3, "file": 0, "queue": 0, "timeout": 0}, groups
    assert (groups[DEAD]["shed"], groups[DEAD]["taps"]) == (
        4, {"sent": 0, "dropped": 6}), groups

    # counters only: the dead agent's gauges flip between reads
    assert _counters(_api_ok(s, "/groups/waf")[0]) == _counters(
        groups["waf"])
    assert _counters(_api_ok(s, f"/groups/{DEAD}/")[0]) == _counters(
        groups[DEAD])
    assert _api_ok(s, "/groups/waf/taps/sent")[0] == 8
    assert _api_ok(s, "/groups/waf/taps_truncated/cap")[0] == 3
    assert _api_ok(s, f"/groups/{DEAD}/shed")[0] == 4
    assert _api(s, "/groups/nosuch")[0] == 404
    assert _api(s, "/groups/waf/nosuch")[0] == 404

    no_alerts(s)


def test_every_counter_apart(stack, tmp_path):
    """the traffic of test_prometheus_matches_json: every two counters
    of a group differ in some group, so a counter that reads another's
    field shows. Then the API equals xngin_status, counters and cache,
    and Angie's prometheus xngin equals xngin_status prometheus"""
    with _busy_stack(stack, tmp_path, main_extra=P8S_INC,
                     locs=P8S_LOC + API_LOC) as (s, _):
        def counts():
            return {n: _want(g) for n, g in _groups(s.status()).items()}

        # CONTROL ops count as they come in: wait until two reads agree
        last = [None]

        def same():
            was, last[0] = last[0], counts()
            return last[0] == was

        _until(same, step=0.3)
        gs = _groups(s.status())
        _assert_tells_apart(list(gs.values()), GROUP_KEYS)
        assert set(gs) == {"waf", DEAD, "dup", "slow"}, gs

        groups = _quiet_compare(s, 1, keys=("groups", "cache"))
        assert _counters(groups["slow"])["held_timeout"] == 2, groups
        assert _counters(groups["waf"])["taps_truncated"] == {
            "cap": 2, "file": 3, "queue": 0, "timeout": 1}, groups
        _cache_compare(s, 1)
        _p8s_compare(s)


def test_trunc_queue_matches_status(stack):
    """a tap truncated at the send queue (the setup of
    test_trunc_reason_queue; the traffic above leaves the reason at 0):
    taps_truncated/queue is 1 in the API and in Angie's prometheus
    xngin, as in xngin_status"""
    with _queue_trunc_stack(stack, main_extra="\n" + P8S_INC,
                            locs=METRICS_LOC + P8S_LOC + API_LOC) as s:
        assert _trunc_after(s, "/t/fl")[0] == (0, 0, 1, 0)
        groups = _quiet_compare(s, 1)
        assert groups["waf"]["taps_truncated"] == {
            "cap": 0, "file": 0, "queue": 1, "timeout": 0}, groups
        ang = _p8s_compare(s).ang
        assert _sample(ang, "xngin_tap_truncated_total", group="waf",
                       reason="queue") == 1, ang


# a name with 2-, 3- and 4-byte UTF-8 sequences
UTF8 = "gé€\U0001f600"


def test_utf8_group_name(stack):
    """two groups, one named with UTF-8 bytes: the name is the key as
    it is, a percent-encoded GET finds the group, and each group has
    its own counts"""
    s = stack(agents_rules=[ALLOW],
              extra_groups={UTF8: [_dead_sock()]},
              loc_blocks=(f"location /u/ {{ xngin_enable on; "
                          f"xngin_group {UTF8}; xngin_mode async; "
                          f"proxy_pass http://backend; }}\n"
                          "location /tap/ { xngin_group waf; "
                          "xngin_response async; "
                          "proxy_pass http://backend; }\n" + API_LOC))
    s.start()
    _hit(s, {"/u/": 3, "/tap/": 2})
    _until(lambda: (_group(s.status(), UTF8)["shed"],
                    _group(s.status(), "waf")["tap_sent"]),
           lambda v: v == (3, 2))

    groups = _quiet_compare(s, 1)
    assert set(groups) == {"waf", UTF8}, groups
    assert groups[UTF8]["shed"] == 3 and groups["waf"]["shed"] == 0
    assert groups[UTF8]["taps"]["sent"] == 0
    assert groups["waf"]["taps"]["sent"] == 2

    path = "/groups/" + urllib.parse.quote(UTF8.encode())
    assert _counters(_api_ok(s, path)[0]) == _counters(groups[UTF8])
    assert _api_ok(s, path + "/shed")[0] == 3


# a template of one of Angie's own metrics, as its prometheus_all.conf
# has it: Angie renders the whole /status tree for any template, so an
# error in a handler of the module would fail this scrape too
SLABS_TEMPLATE = """prometheus_template slabs {
    'angie_slabs_pages_used{zone="$1"}' $p8s_value
        'path=~^/slabs/([^/]+)/pages/used$' type=gauge;
}"""


def test_group_without_node(stack):
    """renames while old workers hold the nodes (as in
    test_reload_without_room_degrades) until the zone has no room for a
    group: its key stays in the API with no counters, xngin_status
    prometheus has no counter series of it, and the other group's
    counters still match. Without a cache zone and with that group,
    Angie's prometheus xngin and a template of Angie's own metrics both
    render (nothing absent fails the scrape)"""
    ds = (_dead_sock(), _dead_sock(), _dead_sock())
    s = stack(agents_rules=[ALLOW],
              extra_groups={"g00": list(ds)},
              main_extra=("client_header_timeout 60s;\n"
                          f"{P8S_INC}\n{SLABS_TEMPLATE}"),
              loc_blocks=(
                  "location /tap/ { xngin_group waf; xngin_response "
                  "async; proxy_pass http://backend; }\n"
                  "location /shed/ { xngin_enable on; xngin_group g00; "
                  "xngin_mode async; proxy_pass http://backend; }\n"
                  "location = /p8s-slabs { prometheus slabs; }\n"
                  + METRICS_LOC + P8S_LOC + API_LOC))
    s.start()
    assert s.request("/tap/x")[0] == 200
    _until(lambda: _group(s.status(), "waf")["tap_sent"], lambda n: n == 1)
    with open(s.conf) as f:
        base = f.read()
    assert base.count("g00") == 2 and all(base.count(d) == 1 for d in ds)

    holds, name, order = [], "g00", ds
    try:
        for i in range(1, 9):
            holds.append(_hold_conn(s))
            name, order, conf = _rename_or_rotate(base, ds, i, name, order)
            pid = _reload_draining(s, conf)
            if _group(_status_of(s, pid), name).get("stats") is False:
                break
        else:
            pytest.fail("the group never went without its node")
        assert NOROOM in s.error_log()

        # the group serves (and counts somewhere) without a zone node
        for k in range(3):
            assert s.request(f"/shed/{k}")[0] == 200
        doc = _status_of(s, pid)
        api = _api_of(s, pid)
        assert set(api) == {"groups"}, api
        assert set(api["groups"]) == {"waf", name}, api
        assert _counters(api["groups"][name]) == {}, api
        # its agents have no node either: an empty agents object
        assert api["groups"][name] == {
            "agents": _agents_want(_group(doc, name))} == {
            "agents": {}}, (api, doc)
        assert _counters(api["groups"]["waf"]) == _want(
            _group(doc, "waf")), (api, doc)
        assert _api_of(s, pid, f"/groups/{name}") == api["groups"][name]
        assert _api(s, f"/groups/{name}/shed")[0] == 404

        text = _metrics_text(s)
        assert _groups_of(prom_parse(text), "xngin_shed_") == {"waf"}, text

        ang = _p8s_compare(s).ang
        assert _groups_of(ang) == {"waf"}, ang
        st, _, body, _ = raw_get(s.listen_port, "/p8s-slabs")
        assert st == 200, body[:300]
        assert b'angie_slabs_pages_used{zone="xngin_stats"}' in body, \
            body.decode()
        assert pid in s.worker_pids()
    finally:
        for c in holds:
            c.close()

    no_alerts(s)


# ---- agent gauges ----------------------------------------------------

KEEPALIVE = 2   # the waf group's: 2 workers -> 2 * KEEPALIVE agent conns

HOLD_S = 3      # /hold/ requests keep a stream open twice this long

# /hold/ requests get no verdict: each keeps a stream open until
# xngin_timeout, twice (a retry on another conn), then fails open
HOLD_LOC = (f"location /hold/ {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout {HOLD_S}s; xngin_fail open; "
            "proxy_pass http://backend; }\n")

HOLD_JOIN = 4 * HOLD_S + 10     # how long a /hold/ client may take


def test_agent_conns_match_status(stack):
    """2 workers, keepalive 2: the agent has 4 conns ready in the API,
    as in xngin_status and its Prometheus series; requests waiting for
    a verdict show as streams; the agent stopped: none ready, some
    down, and 4 ready again once it is back. The unix: address is the
    key as it is, slashes and all: a GET naming it is a 404 (Angie
    splits the path at each '/'), its group and the agents object show
    it"""
    s = stack(agents_rules=[HOLD], workers=2, keepalive=KEEPALIVE,
              loc_blocks=HOLD_LOC + METRICS_LOC + API_LOC).start()
    addr = s.agents[0].addr
    assert addr.startswith("unix:/") and addr.count("/") > 1, addr
    idle = {"waf": {addr: _agent(2 * KEEPALIVE)}}
    assert _gauges_until(s, lambda v: v == idle) == idle

    assert _api_ok(s, "/groups/waf/agents")[0] == idle["waf"]
    assert _api_ok(s, "/groups/waf")[0]["agents"] == idle["waf"]
    assert _api(s, "/groups/waf/agents/" + addr)[0] == 404
    assert _api(s, "/groups/waf/agents/nosuch")[0] == 404

    n = 3
    ts, out = _hold(s, n)
    _gauges_until(s, lambda v: v["waf"][addr]["streams"] == n)
    for t in ts:
        t.join(HOLD_JOIN)
    assert out == [200] * n
    _gauges_until(s, lambda v: v == idle)

    s.agents[0].kill()
    _gauges_until(s, lambda v: v["waf"][addr]["conns"]["ready"] == 0
                  and v["waf"][addr]["conns"]["down"] > 0)
    s.agents[0].start(s.root)
    _gauges_until(s, lambda v: v == idle)

    no_alerts(s)


def test_agent_queued_bytes_match_status(stack):
    """an agent conn that stops reading keeps frames queued (as in
    test_gauges_queued_bytes): the API's queued_bytes and streams equal
    xngin_status and its Prometheus series while it lasts, and so do
    the samples of Angie's prometheus xngin"""
    rules = dict(ALLOW, res_rules=[{
        "match": {"uri_contains": "/t/prime"},
        "behavior": {"stall_ms": STALL_MS}}])
    # more than the agent socket's buffer: the rest stays queued
    be = Backend({"/t/prime": {"headers": CT, "body": b"<html>x</html>"},
                  "/t/fl": {"headers": CT, "body": _big(1536 * 1024),
                            "mode": "chunked", "chunk": 65536}})
    try:
        s = stack(agents_rules=[rules], workers=2, main_extra=P8S_INC,
                  loc_blocks=_tap_loc(be.port, "xngin_res_body_max 2m; "
                                      "proxy_buffering off;")
                  + METRICS_LOC + P8S_LOC + API_LOC).start()
        addr = s.agents[0].addr
        # one client conn: one worker, so one agent conn, stalls and
        # then gets the big tap
        c = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                       timeout=10)
        try:
            c.request("GET", "/t/prime")
            r = c.getresponse()
            r.read()
            assert r.status == 200
            wait_stats(s.agents[0], lambda x: any(
                "/t/prime" in (t.get("uri") or "") and t["last"]
                for t in x["res_streams"]))       # the agent stalls now
            c.request("GET", "/t/fl")
            r = c.getresponse()
            assert r.read() == be.routes["/t/fl"]["body"]
        finally:
            c.close()

        got = _gauges_until(s, lambda v: v["waf"][addr]["queued_bytes"] > 0)
        assert got["waf"][addr]["conns"]["ready"] == 2, got
        _p8s_compare(s, ok=lambda a: _sample(
            a, "xngin_agent_queued_bytes", group="waf", agent=addr) > 0)
        assert _api_ok(s, "/groups/waf/agents")[0][addr][
            "queued_bytes"] > 0, "the stall ended too early"
    finally:
        be.close()


def test_agent_keys_tcp_and_duplicate(stack):
    """TCP agents: a 127.0.0.1:port key reads by a GET naming it; an
    address listed twice in a group, then another one: one key with
    the sum of both, then the other's own (xngin_status lists three,
    its Prometheus output has two series); Angie's prometheus xngin
    shows the same series, host:port labels and the sum"""
    s = stack(agents_rules=[ALLOW, ALLOW], tcp_agents=True, workers=2,
              extra_groups={"dup": [0, 0, 1]}, main_extra=P8S_INC,
              loc_blocks=METRICS_LOC + P8S_LOC + API_LOC).start()
    a0, a1 = (a.addr for a in s.agents)
    assert a0 == f"127.0.0.1:{s.agents[0].port}", a0
    want = {"waf": {a0: _agent(2), a1: _agent(2)},
            "dup": {a0: _agent(4), a1: _agent(2)}}
    assert _gauges_until(s, lambda v: v == want) == want

    doc = s.status()
    assert [(a["addr"], a["conns_ready"])
            for a in _group(doc, "dup")["agents"]] == [
                (a0, 2), (a0, 2), (a1, 2)], doc
    assert _api_ok(s, f"/groups/dup/agents/{a0}")[0] == _agent(4)
    assert _api_ok(s, f"/groups/dup/agents/{a1}")[0] == _agent(2)
    assert _api_ok(s, f"/groups/waf/agents/{a0}/conns/ready")[0] == 2
    assert _api_ok(s, f"/groups/dup/agents/{a0}/streams")[0] == 0

    ang = _p8s_compare(s).ang
    assert {k: v for k, v in ang["xngin_agent_conns"]["samples"].items()
            if dict(k)["group"] == "dup"} == {
        (("agent", a), ("group", "dup"), ("state", st)): v
        for a, n in ((a0, 4), (a1, 2))
        for st, v in (("down", 0), ("ready", n))}, ang


def _slab_room(s):
    """(free pages, free 2048-byte slots: those group nodes take) of the
    xngin_stats zone, from Angie's API"""
    st, _, body, _ = raw_get(s.listen_port, "/status/slabs/xngin_stats")
    assert st == 200, body[:300]
    d = json.loads(body)
    return d["pages"]["free"], d["slots"].get("2048", {}).get("free", 0)


# one-agent groups renamed at once at the end; agents of the group
# whose reorders fill the zone, sized with FILL so that whole reorders
# leave room for exactly FILL agent nodes. Both fit 4 KiB pages: an
# agent node takes whole pages and a page two group nodes; with larger
# pages nodes share pages and the test does not apply
FILL = 9
BURN = 6


@pytest.mark.skipif(os.sysconf("SC_PAGESIZE") != 4096,
                    reason="FILL and BURN fit the zone of 4 KiB pages")
def test_void_group_agents_with_gauges(stack):
    """groups whose agents got zone nodes while the groups did not:
    every generation stays (held conns) while reorders of one group
    fill the zone until the free pages hold exactly one agent node per
    one-agent group renamed next (BURN and FILL sized so whole reorders
    get there). The rename gives each of them its agent node first,
    then the first ones (as many as the leftover pages and slots hold)
    their group node; the others keep their key in the API with only
    their agents, as xngin_status prometheus prints their agents but
    no counters, and so does Angie's prometheus xngin"""
    burn = [_dead_sock() for _ in range(BURN)]
    fills = {f"zf{i:02d}": [0] for i in range(FILL)}
    s = stack(agents_rules=[ALLOW], extra_groups={"burn": burn, **fills},
              main_extra="client_header_timeout 60s;\n" + P8S_INC,
              loc_blocks=METRICS_LOC + P8S_LOC + API_LOC)
    s.start()
    addr = s.agents[0].addr
    with open(s.conf) as f:
        base = f.read()
    assert all(base.count(d) == 1 for d in burn)
    assert base.count("xngin_agent_group zf") == FILL

    def conf(order, prefix="zf"):
        return _reorder(base, burn, order).replace(
            "xngin_agent_group zf", f"xngin_agent_group {prefix}")

    holds, order, node = [], list(burn), None
    try:
        # the pages of an agent node from the first reorder; then
        # reorders (BURN new nodes each) until FILL nodes fit
        while True:
            free, slots = _slab_room(s)
            if node and free // node == FILL:
                break
            assert node is None or (
                free // node > FILL and (free // node - FILL) % BURN == 0), \
                ("the zone layout changed: adjust BURN or FILL", free, node)
            holds.append(_hold_conn(s))
            order = order[1:] + order[:1]
            _reload_draining(s, conf(order))
            left, _ = _slab_room(s)
            if node is None:
                node = (free - left) // BURN
                assert node > 1 and free - left == BURN * node, (free, left)
            assert free - left == BURN * node, (free, left, node)
        assert NOROOM not in s.error_log()

        # leftover pages make two 2048-byte slots each
        nodes = slots + 2 * (free % node)
        assert nodes < FILL, ("the zone layout changed: FILL too small",
                              free, slots, node)
        holds.append(_hold_conn(s))
        pid = _reload_draining(s, conf(order, "zr"))
        assert NOROOM in s.error_log()

        doc = _status_of(s, pid)
        names = [f"zr{i:02d}" for i in range(FILL)]
        gs = [_group(doc, n) for n in names]
        assert [g.get("stats") for g in gs] == (
            [None] * nodes + [False] * (FILL - nodes)), doc
        assert all(g["agents"][0]["addr"] == addr
                   and "stats" not in g["agents"][0] for g in gs), doc
        void = names[nodes:]

        got = _gauges_until(s, lambda v: all(
            v[n] == {addr: _agent(1)} for n in names), pid=pid)
        assert all(got[n] == {addr: _agent(1)} for n in void), got
        api = _api_of(s, pid)
        for n in names:
            want = _want(_group(doc, n)) if n not in void else {}
            assert _counters(api["groups"][n]) == want, (n, api)
        assert _api_of(s, pid, f"/groups/{void[0]}/agents") \
            == {addr: _agent(1)}

        text = _metrics_text(s)
        counted = _groups_of(prom_parse(text), "xngin_shed_")
        assert counted == {"waf", "burn", *names[:nodes]}, text
        ang = _p8s_compare(s).ang
        assert _groups_of(ang, "xngin_agent_") >= set(void), ang
        assert _groups_of(ang, "xngin_shed_") == counted, ang
        assert pid in s.worker_pids()
    finally:
        for c in holds:
            c.close()

    no_alerts(s)


# ---- verdict cache ---------------------------------------------------

# /c/k* verdicts are cached for 60 s under the URI, /c/n ones are not
CACHE_RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/c/k"},
     "verdict": {"action": "allow", "cache_ttl": 60}}]}

CACHE_LOC = ("location /c/ { xngin_enable on; xngin_group waf; "
             "xngin_cache_key $uri; proxy_pass http://backend; }\n")

CACHE_LOCS = CACHE_LOC + METRICS_LOC + API_LOC

CACHE_ZONE = "xngin_cache_zone vc:1m;"

# misses 4 (k1, k2, n twice), hits 3 (k1 again), entries 2 (k1, k2):
# each counter its own value
CACHE_REQS = ["/c/k1"] * 4 + ["/c/k2"] + ["/c/n"] * 2

CACHE_FAMS = {"hits": "xngin_cache_hits_total",
              "misses": "xngin_cache_misses_total",
              "entries": "xngin_cache_entries"}


def _cache_status(doc):
    """an xngin_status cache object in the API's shape (None: no cache
    zone)"""
    c = doc["cache"]
    return {k: c[k] for k in CACHE_FAMS} if c["enabled"] else None


def _cache_prom(text):
    """the xngin_cache_* series of xngin_status prometheus in the API's
    shape (None: none of them)"""
    fams = prom_parse(text)
    if not any(f in fams for f in CACHE_FAMS.values()):
        return None
    return {k: fams[f]["samples"][()] for k, f in CACHE_FAMS.items()}


def _cache_compare(s, workers):
    """with no traffic: xngin_status, the API's cache object from every
    worker (None: no key), xngin_status prometheus, xngin_status again;
    all the same. Returns it"""
    want = _cache_status(s.status())
    for doc in _api_from_workers(s, workers):
        assert doc.get("cache") == want, (doc, want)
    text = _metrics_text(s)
    assert _cache_prom(text) == want, text
    assert _cache_status(s.status()) == want, "not quiet"
    return want


def test_cache_counters_match_status(stack):
    """2 workers, a cache zone: zero before any request; verdicts that
    miss, then hit; the API's cache object equals xngin_status and its
    xngin_cache_* series, from both workers; its leaves read alike"""
    s = stack(agents_rules=[CACHE_RULES], workers=2, main_extra=CACHE_ZONE,
              loc_blocks=CACHE_LOCS).start()
    assert _cache_compare(s, 2) == {"hits": 0, "misses": 0, "entries": 0}

    for p in CACHE_REQS:
        assert _get(s, p) == 200, p
    want = {"hits": 3, "misses": 4, "entries": 2}
    _until(lambda: _cache_status(s.status()), lambda c: c == want)
    assert _cache_compare(s, 2) == want

    assert _api_ok(s, "/cache")[0] == want
    for k, v in want.items():
        assert _api_ok(s, f"/cache/{k}")[0] == v, k
    assert _api(s, "/cache/nosuch")[0] == 404

    no_alerts(s)


def test_no_cache_zone(stack):
    """without xngin_cache_zone: no cache key in the tree, a GET of it
    or of a leaf under it is a 404, and xngin_status has the cache off
    and no xngin_cache_* series"""
    s = stack(agents_rules=[CACHE_RULES], workers=2,
              loc_blocks=CACHE_LOCS).start()
    for p in CACHE_REQS:
        assert _get(s, p) == 200, p
    assert _cache_compare(s, 2) is None
    assert set(_api_ok(s)[0]) == {"groups"}
    assert _api(s, "/cache")[0] == 404
    assert _api(s, "/cache/hits")[0] == 404


@pytest.mark.parametrize("cache", [False, True], ids=["bare", "cache"])
def test_no_groups_reloads(tmp_path, cache):
    """the module loaded without an agent group (with a cache zone or
    not), then reloaded with a group, without, with the other cache
    setting, without groups again: at each step xngin's tree has
    exactly the groups and the cache of the running config, as
    xngin_status has (without either only an empty groups object; the
    cache counters zero); Angie's prometheus xngin equals xngin_status
    prometheus, empty without either"""
    root = str(tmp_path)
    port = free_port()
    # no stack: a stand-in with the one attribute _api and _p8s_compare
    # read
    srv = types.SimpleNamespace(listen_port=port)
    dead = _dead_sock()
    group = f"xngin_agent_group g1 {{ server {dead}; }}"
    zero = {"hits": 0, "misses": 0, "entries": 0}

    def conf(groups, cache):
        http = (group if groups else "") + (CACHE_ZONE if cache else "")
        return _bare_conf(root, port, http + "\n" + P8S_INC,
                          METRICS_LOC + P8S_LOC + API_LOC)

    def check(groups, cache):
        st, doc, _ = _api(srv)
        assert st == 200, doc
        assert set(doc) == ({"groups", "cache"} if cache else {"groups"}), doc
        assert doc.get("cache") == (zero if cache else None), doc
        if groups:
            assert set(doc["groups"]) == {"g1"}, doc
            assert _counters(doc["groups"]["g1"]) == ZERO, doc
            assert set(doc["groups"]["g1"]["agents"]) == {dead}, doc
        else:
            assert doc["groups"] == {}, doc
            assert _api(srv, "/groups/")[:2] == (200, {})
        assert _api(srv, "/groups/waf")[0] == 404
        st, val, _ = _api(srv, "/cache/misses")
        assert st == (200 if cache else 404) and (val == 0 or not cache), \
            (st, val)

        st, _, body, _ = raw_get(port, "/s")
        sdoc = json.loads(body)
        assert st == 200 and [g["name"] for g in sdoc["groups"]] == (
            ["g1"] if groups else []), sdoc
        assert _cache_status(sdoc) == (zero if cache else None), sdoc
        ang = _p8s_compare(srv).ang
        if not groups:
            assert prom_samples(ang) == (
                {f: {(): 0} for f in CACHE_FAMS.values()} if cache
                else {}), ang

    steps = [(False, cache), (True, cache), (False, cache),
             (False, not cache), (False, cache)]
    with _bare_nginx(root, port, conf(*steps[0])) as (_, reload):
        check(*steps[0])
        for st in steps[1:]:
            reload(conf(*st))
            check(*st)

    with open(os.path.join(root, "error.log")) as f:
        el = f.read()
    assert "[alert]" not in el and "[emerg]" not in el, el


def test_single_process_reload(stack):
    """master_process off: a reload leaves the running config serving
    (its keepalive connections; nginx accepts no new one), and
    xngin_status answers for it, while the API reads the new config:
    its groups (one added), the counts they had at the reload, which
    nothing adds to, and zero gauges (no agent conn of its own)"""
    s, proc = _single_stack(stack, API_LOC)
    kc = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    kc.connect()
    kc.auto_open = 0

    def api():
        st, body = _kget(kc, API)
        assert st == 200, body
        return json.loads(body)["groups"]

    assert _kget(kc, "/kshed/1")[0] == 200
    groups = api()
    assert set(groups) == {"waf", DEAD} and groups[DEAD]["shed"] == 1, groups

    with open(s.conf) as f:
        conf = f.read()
    _single_reload(s, proc, _with_group(conf, "extra", _dead_sock()))
    assert _kget(kc, "/kshed/2")[0] == 200
    st, body = _kget(kc, "/st")
    assert st == 200 and {g["name"] for g in json.loads(body)["groups"]} \
        == {"waf", DEAD}, body
    groups = api()
    assert set(groups) == {"waf", DEAD, "extra"}, groups
    assert _counters(groups[DEAD]) == dict(ZERO, shed=1), groups
    assert _counters(groups["extra"]) == ZERO, groups
    assert all(a == _agent(0) for g in groups.values()
               for a in g["agents"].values()), groups
    kc.close()
    _quit(proc, lambda: s.error_log()[-2000:])


# ---- Prometheus template ---------------------------------------------

# what _p8s_compare returns: xngin_status prometheus (text, parsed)
# and Angie's prometheus xngin (text, parsed)
P8sRead = collections.namedtuple("P8sRead", "ref_text ref text ang")


def _p8s_compare(s, view=None, ok=None):
    """xngin_status prometheus, Angie's prometheus xngin, xngin_status
    prometheus again: polled (gauges move on their own) until both
    xngin_status reads are the same, Angie's samples equal theirs
    (through view(samples) when given; families without samples left
    out, Angie prints none) and ok(Angie's, parsed) holds. Returns a
    P8sRead"""
    def read():
        before = _metrics_text(s)
        st, hdrs, body, _ = raw_get(s.listen_port, P8S)
        after = _metrics_text(s)
        assert st == 200, body[:300]
        assert hdrs["content-type"] == "text/plain", hdrs
        text = body.decode()
        ang = prom_parse(text, angie=True)
        assert text.startswith('# Angie Prometheus template "xngin"\n')
        # without groups and a cache zone: an empty exposition
        ref = prom_parse(before) if before else {}
        want = prom_samples(ref)
        if view:
            want = view(want)
        want = {f: v for f, v in want.items() if v}
        return (want, prom_samples(ang), before == after,
                P8sRead(before, ref, text, ang))

    def agree(r):
        want, got, quiet, res = r
        return quiet and got == want and (ok is None or ok(res.ang))

    return _until(read, agree, WAIT)[3]


def _sample(fams, fam, **labels):
    return fams[fam]["samples"][tuple(sorted(labels.items()))]


# the traffic of the tests above: taps sent, truncated at the cap and
# dropped, async steps shed, verdicts held open, cached and not
P8S_RULES = {"default": {"action": "allow"},
             "rules": CACHE_RULES["rules"] + HOLD["rules"]}
P8S_LOCS = (TRAFFIC_LOCS + CACHE_LOC + HOLD_LOC + METRICS_LOC + P8S_LOC
            + API_LOC)


def test_template_samples_match_status(stack):
    """2 workers, the traffic of the tests above: every sample of
    xngin_status prometheus is in Angie's prometheus xngin output with
    the same labels and value, and nothing else is; while verdicts are
    held open (streams) and once the traffic is over"""
    s = stack(agents_rules=[P8S_RULES], workers=2,
              extra_groups={DEAD: [_dead_sock()]},
              main_extra=CACHE_ZONE + "\n" + P8S_INC,
              loc_blocks=P8S_LOCS).start()
    addr = s.agents[0].addr
    _hit(s, HITS)
    for p in CACHE_REQS:
        assert _get(s, p) == 200, p
    _settled(s, {"waf": {"tap_sent": 8, "tap_trunc_cap": 3},
                 DEAD: {"shed": 4, "tap_dropped": 6}})
    _until(lambda: _cache_status(s.status()),
           lambda c: c == {"hits": 3, "misses": 4, "entries": 2})

    n = 3
    ts, out = _hold(s, n)
    try:
        _p8s_compare(s, ok=lambda a: _sample(
            a, "xngin_agent_streams", group="waf", agent=addr) == n)
    finally:
        for t in ts:
            t.join(HOLD_JOIN)
    assert out == [200] * n

    _, ref, text, ang = _p8s_compare(s, ok=lambda a: _sample(
        a, "xngin_agent_streams", group="waf", agent=addr) == 0)
    # every family has samples here
    assert set(ang) == set(ref) and len(ref) == 13, text
    assert _sample(ang, "xngin_tap_total", group="waf", result="sent") == 8
    assert _sample(ang, "xngin_tap_truncated_total", group="waf",
                   reason="cap") == 3
    assert _sample(ang, "xngin_shed_total", group=DEAD) == 4
    assert _sample(ang, "xngin_tap_total", group=DEAD,
                   result="dropped") == 6
    assert [_sample(ang, f) for f in CACHE_FAMS.values()] == [3, 4, 2]

    no_alerts(s)


def test_template_families_match_status(stack):
    """the drift guard, on a stack where every family has samples
    (groups with zone nodes, an agent with gauges, a cache zone):
    Angie's prometheus xngin has the families of xngin_status
    prometheus and no other, each with the same type, HELP text and
    label names (the strict parser allows one HELP and one TYPE line
    each); the unix: agent's address is its agent label in full; the
    template file has one entry per family and lowercase patterns. No
    api location: the template needs none"""
    s = stack(agents_rules=[ALLOW], main_extra=CACHE_ZONE + "\n" + P8S_INC,
              loc_blocks=METRICS_LOC + P8S_LOC).start()
    addr = s.agents[0].addr
    assert addr.startswith("unix:/") and addr.count("/") > 1, addr
    before, ref, text, ang = _p8s_compare(s)

    def meta(fams):
        out = {}
        for f, v in fams.items():
            labels = {tuple(sorted(dict(k))) for k in v["samples"]}
            assert len(labels) == 1, (f, v)
            out[f] = (v["type"], v["help"], labels.pop())
        return out

    want = meta(ref)
    assert len(want) == 13, before
    assert meta(ang) == want, text
    agents = {dict(k)["agent"] for f, v in ang.items()
              if f.startswith("xngin_agent_") for k in v["samples"]}
    assert agents == {addr}, text

    with open(TEMPLATE) as f:
        conf = f.read()
    names = re.findall(r"^'?(xngin_\w+)", conf, re.M)
    assert sorted(names) == sorted(want), names
    paths = re.findall(r"path=~(.*?)'?$", conf, re.M)
    assert len(paths) == 10, paths
    assert all(p == p.lower() for p in paths), paths


def _conf_token(name):
    """a group name or an address as a quoted config token"""
    return "'" + (name.replace("\\", "\\\\").replace("'", "\\'")
                  .replace("\n", "\\n")) + "'"


def _long_sock():
    """a unix: address of the longest path a unix socket takes"""
    p = f"/tmp/xngin-{os.getpid()}-{free_port()}-"
    return "unix:" + p + "l" * (107 - len(p) - len(".sock")) + ".sock"


# group names whose series the template leaves out: a label value
# Angie would print as it is ('"', '\', newline); the API shows them
QUOTE, BSLASH, NL = 'q"x', "a\\b", "n\nl"
# group names with '/': not in the API tree (Angie would join them into
# the paths of other groups' keys), so no series either
SLASH, NESTED, TAIL = "a/b", "x/agents/y", "z/agents"
# group ALIAS and group ALIAS/shed, whose async steps are shed: a GET
# of /groups/a/shed reads ALIAS's shed
ALIAS = "a"
ALIAS_SHED = ALIAS + "/shed"
SHEDS = 3
ALIAS_LOC = (f"location /ashed/ {{ xngin_enable on; xngin_group "
             f"{ALIAS_SHED}; xngin_mode async; proxy_pass http://backend; "
             "}\n")
# a group whose agents' paths would be those of the agents of group
# "c/agents/unix:<dir>" if that group were in the tree
COLL = "c"
# a group named as a counter: Angie skips empty path segments, so a GET
# of /groups//shed reads it, not the empty name's shed
SHED = "shed"
# the longest group name, 2-, 3- and 4-byte UTF-8 sequences and all
LONG = UTF8 * 25 + "abcdef"
# a group whose agents' addresses hold '"' and '\' (left out) or end
# in the name of an agent leaf (shown as they are)
ADDRS = "addrs"
AGENT_FAMS = ("xngin_agent_conns", "xngin_agent_streams",
              "xngin_agent_queued_bytes")


def test_template_name_limits(stack):
    """group names with '"', '\\' or a newline: their series are left
    out of Angie's prometheus xngin and the rest parses; the API shows
    them. Group names with '/' ("a/b", "x/agents/y", "z/agents",
    "a/shed" and "c/agents/unix:<dir>" with a TCP, an upper-case UNIX:
    and a port-less agent): not in the API tree, so no series, while
    xngin_status shows them; group COLL, with agents at
    "unix:<dir>/agents/" + each of those, shows each once under its own
    group, and so does an address with "/agents/" and a host:port-like
    part. A GET of /groups/a/shed reads group "a"'s shed, not that of
    "a/shed" (which has some); /groups/a/b is a 404. A GET of
    /groups//shed reads group "shed", not the empty name's shed (which
    the groups object shows). A 256-byte name with an agent at the
    longest unix: address: every series, the labels in full; the empty
    name: every series, group "". Agent addresses with '"' or '\\':
    their series left out, their group's others shown; addresses that
    end in "/conns" or "/streams": their own series, as they are"""
    assert len(LONG.encode()) == 256
    quoted = (QUOTE, BSLASH, NL)
    long_addr = _long_sock()
    base = f"unix:/tmp/xngin-{os.getpid()}-{free_port()}"
    bad = (base + '-q"x.sock', base + "-b\\x.sock")
    leafy = (base + "/conns", base + "/streams")
    shadow = f"{COLL}/agents/{base}"
    # the port-less one never connects
    shadow_addrs = (f"127.0.0.1:{free_port()}",
                    "UNIX:" + _dead_sock()[len("unix:"):], "localhost")
    twins = tuple(f"{base}/agents/{a}" for a in shadow_addrs)
    # an "agents" directory, and one with a host:port-like name in it
    in_dir = (base + "/agents/waf.sock", base + "/agents/team:1234/w.sock")
    slashed = (SLASH, NESTED, TAIL, ALIAS_SHED, shadow)
    s = stack(agents_rules=[ALLOW],
              extra_groups={**{_conf_token(n): [0]
                               for n in quoted + slashed[:3] + ("",)},
                            ALIAS: [0], SHED: [_dead_sock()],
                            ALIAS_SHED: [_dead_sock()],
                            LONG: [long_addr],
                            ADDRS: [0, *map(_conf_token, bad + leafy)],
                            COLL: [*map(_conf_token, twins + in_dir)],
                            _conf_token(shadow): [*map(_conf_token,
                                                       shadow_addrs)]},
              main_extra=P8S_INC,
              loc_blocks=ALIAS_LOC + METRICS_LOC + P8S_LOC
              + API_LOC).start()
    addr = s.agents[0].addr
    for i in range(SHEDS):
        assert _get(s, f"/ashed/{i}") == 200
    _until(lambda: _groups(s.status())[ALIAS_SHED]["shed"],
           lambda n: n == SHEDS)

    def view(samples):
        """the samples as the template renders them"""
        out = {}
        for f, ss in samples.items():
            out[f] = {}
            for key, v in ss.items():
                lab = dict(key)
                if ("/" in lab.get("group", "")
                        or any(c in x for x in lab.values()
                               for c in '"\\\n')):
                    continue
                out[f][tuple(sorted(lab.items()))] = v
        return out

    _, ref, text, ang = _p8s_compare(s, view=view)
    shown = {"waf", LONG, "", ADDRS, COLL, ALIAS, SHED}
    assert _groups_of(ref) == shown | {*quoted, *slashed}, ref
    assert _groups_of(ang) == shown, text
    assert _groups_of(ang, "xngin_agent_") == shown, text
    for g, n in ((LONG, 10), ("", 10)):
        fams = {f for f, v in ang.items()
                for k in v["samples"] if dict(k)["group"] == g}
        assert len(fams) == n, (g, text)
    # the strict parser lets no series show twice
    for g, want in ((COLL, {*twins, *in_dir}), (LONG, {long_addr}),
                    (ADDRS, {addr, *leafy})):
        for f in AGENT_FAMS:
            assert {dict(k)["agent"] for k in ang[f]["samples"]
                    if dict(k)["group"] == g} == want, (g, f, text)
    assert {dict(k)["state"] for k in ang["xngin_agent_conns"]["samples"]} \
        == {"ready", "down"}, text
    assert _sample(ang, "xngin_shed_total", group=ALIAS) == 0, text

    doc = s.status()
    assert set(_groups(doc)) == shown | {*quoted, *slashed}, doc
    assert _groups(doc)[ALIAS_SHED]["shed"] == SHEDS, doc
    assert [a["addr"] for a in _groups(doc)[shadow]["agents"]] == list(
        shadow_addrs), doc
    groups = _api_ok(s)[0]["groups"]
    assert set(groups) == shown | {*quoted}, groups
    assert set(groups[ADDRS]["agents"]) == {addr, *bad, *leafy}, groups
    assert set(groups[COLL]["agents"]) == {*twins, *in_dir}, groups
    assert _api_ok(s, f"/groups/{ALIAS}/shed")[0] == 0
    assert _api_ok(s, f"/groups/{ALIAS}")[0]["shed"] == 0
    assert _api(s, "/groups/a/b")[0] == 404
    assert groups[""]["shed"] == 0, groups
    named = _api_ok(s, f"/groups//{SHED}")[0]
    assert isinstance(named, dict), named
    assert set(named["agents"]) == set(groups[SHED]["agents"]) \
        != set(groups[""]["agents"]), (named, groups)


# ---- reloads ---------------------------------------------------------

def _rename(conf, old, new):
    """conf with group old named new, where it is defined and where
    locations use it"""
    assert conf.count(f"xngin_agent_group {old} ") == 1, conf
    return (conf.replace(f"xngin_agent_group {old} ",
                         f"xngin_agent_group {new} ")
            .replace(f"xngin_group {old};", f"xngin_group {new};"))


def _with_group(conf, name, addr):
    """conf with one more group, name, its agent at addr; no location
    uses it, so a reload can drop it again"""
    assert conf.count("xngin_agent_group waf ") == 1, conf
    return conf.replace("xngin_agent_group waf ",
                        f"xngin_agent_group {name} {{ server {addr}; "
                        "keepalive 1; }\n    xngin_agent_group waf ")


def test_reloads(stack):
    """2 workers, each reload done once the old workers are gone. The
    same groups: the API keeps every count, new traffic adds to it. A
    renamed group: its new name from zero, the old name gone (a GET of
    it a 404). An added group: from zero, the others keep their counts.
    A removed one: gone. At each step the API from both new workers
    equals xngin_status, and Angie's prometheus xngin equals
    xngin_status prometheus"""
    s = stack(agents_rules=[ALLOW], workers=2,
              extra_groups={DEAD: [_dead_sock()]}, main_extra=P8S_INC,
              loc_blocks=TRAFFIC_LOCS + METRICS_LOC + P8S_LOC
              + API_LOC).start()
    with open(s.conf) as f:
        conf = f.read()

    def check(names):
        """the API groups' counters; the groups are names"""
        groups = _quiet_compare(s, 2)
        assert set(groups) == names, groups
        ang = _p8s_compare(s).ang
        assert _groups_of(ang) == names, ang
        return {n: _counters(g) for n, g in groups.items()}

    _hit(s, HITS)
    _settled(s, {"waf": {"tap_sent": 8, "tap_trunc_cap": 3},
                 DEAD: {"shed": 4, "tap_dropped": 6}})
    before = check({"waf", DEAD})
    assert before["waf"]["taps"]["sent"] == 8 and before[DEAD]["shed"] == 4

    old = _reload(s)
    assert _api_ok(s)[1] not in old
    assert check({"waf", DEAD}) == before
    _hit(s, {"/tap/": 2, "/shed/": 1})
    _settled(s, {"waf": {"tap_sent": 10}, DEAD: {"shed": 5}})
    now = check({"waf", DEAD})
    assert now["waf"]["taps"]["sent"] == 10 and now[DEAD]["shed"] == 5
    assert now[DEAD]["taps"] == before[DEAD]["taps"], now

    renamed = _rename(conf, DEAD, "lost")
    _reload(s, renamed)
    assert check({"waf", "lost"}) == {"waf": now["waf"], "lost": ZERO}
    assert _api(s, f"/groups/{DEAD}")[0] == 404
    _hit(s, {"/shed/": 1})
    _settled(s, {"lost": {"shed": 1}})
    lost = dict(ZERO, shed=1)

    _reload(s, _with_group(renamed, "spare", _dead_sock()))
    assert check({"waf", "lost", "spare"}) == {
        "waf": now["waf"], "lost": lost, "spare": ZERO}
    assert _api_ok(s, "/groups/spare/shed")[0] == 0

    _reload(s, renamed)
    assert check({"waf", "lost"}) == {"waf": now["waf"], "lost": lost}
    assert _api(s, "/groups/spare")[0] == 404

    no_alerts(s)


# taps of two groups and verdicts cached and not; the second group,
# side, has the stack's agent too
HAMMER_LOCS = ("location /tap/ { xngin_group waf; xngin_response async; "
               "proxy_pass http://backend; }\n"
               "location /side/ { xngin_group side; xngin_response async; "
               "proxy_pass http://backend; }\n"
               + CACHE_LOC + METRICS_LOC + P8S_LOC + API_LOC)
HAMMER_PATHS = ["/tap/", "/side/", "/c/k1", "/c/k2", "/c/n"]
READS = 50      # answers of each kind after each reload


def test_hammered_across_reloads(stack):
    """readers fetch the API tree and Angie's prometheus xngin back to
    back while clients send taps and cached verdicts, and the config
    is reloaded: the same, a group renamed, one added, one removed.
    Every answer is a 200 that parses and shows the groups of one of
    those configs, each of them seen, and every generation's workers
    answered. waf's taps/sent never goes down in a worker's answers,
    and a new generation's answers are never below what the one it
    replaces showed before the reload (a resized zone takes the counts
    over); afterwards the API and prometheus xngin match xngin_status;
    no error in the log"""
    s = stack(agents_rules=[CACHE_RULES], workers=2,
              extra_groups={"side": [0]},
              main_extra=CACHE_ZONE + "\n" + P8S_INC,
              loc_blocks=HAMMER_LOCS).start()
    addr = s.agents[0].addr
    with open(s.conf) as f:
        conf = f.read()
    renamed = _rename(conf, "side", "side2")
    confs = [conf, renamed, _with_group(renamed, "extra", addr), renamed]
    want = {frozenset({"waf", "side"}), frozenset({"waf", "side2"}),
            frozenset({"waf", "side2", "extra"})}

    def api(text):
        """(groups, waf's taps/sent) of an answer"""
        g = json.loads(text)["groups"]
        return g, g["waf"]["taps"]["sent"]

    def p8s(text):
        fams = prom_parse(text, angie=True)
        return _groups_of(fams), _sample(fams, "xngin_tap_total",
                                         group="waf", result="sent")

    kinds = {API: api, P8S: p8s}

    stop = threading.Event()
    bad, reads = [], collections.Counter({p: 0 for p in kinds})
    seen, pids = collections.defaultdict(set), set()
    answers = []    # per reader: (pid, waf's taps/sent) of each answer

    def reader(path):
        mine = []
        answers.append(mine)
        while not stop.is_set():
            try:
                st, hdrs, body, _ = raw_get(s.listen_port, path,
                                            timeout=30)
                if st != 200:
                    bad.append((path, st, body[:300]))
                    continue
                groups, sent = kinds[path](body.decode())
                seen[path].add(frozenset(groups))
                pid = int(hdrs["x-pid"])
                pids.add(pid)
                mine.append((pid, sent))
                reads[path] += 1
            except Exception as e:
                bad.append((path, repr(e)))

    def client(k):
        i = k
        while not stop.is_set():
            p = HAMMER_PATHS[i % len(HAMMER_PATHS)]
            if p.endswith("/"):
                p += str(i)
            try:
                st = _get(s, p, timeout=30)
                if st != 200:
                    bad.append((p, st))
            except Exception as e:
                bad.append((p, repr(e)))
            i += 1

    ts = [threading.Thread(target=reader, args=(p,))
          for p in kinds for _ in range(2)]
    ts += [threading.Thread(target=client, args=(k,)) for k in range(3)]
    for t in ts:
        t.start()
    try:
        def more():
            """READS more answers of each kind"""
            mark = dict(reads)
            _until(lambda: all(reads[p] >= mark.get(p, 0) + READS
                               for p in kinds) or bad, timeout=60,
                   why=lambda: (dict(reads), bad[:5]))

        gens, floors = [s.worker_pids()], []
        more()
        for c in confs:
            # the generation reloaded only: an older one's workers
            # drained after a resized zone was copied, and counted past
            # the copy into their own zone
            floors.append(max((v for a in answers for pid, v in list(a)
                               if pid in gens[-1]), default=0))
            _reload(s, c)
            gens.append(s.worker_pids())
            more()
    finally:
        stop.set()
        for t in ts:
            t.join(60)
    assert not any(t.is_alive() for t in ts)
    assert not bad, bad[:10]
    assert all(seen[p] == want for p in kinds), dict(seen)
    assert len(gens) == 5 and all(len(g) == 2 for g in gens), gens
    assert set().union(*gens) <= pids, (gens, pids)
    for a in answers:
        last = {}
        for pid, v in a:
            assert v >= last.get(pid, 0), (pid, v, last)
            last[pid] = v
    for floor, gen in zip(floors, gens[1:]):
        new = [v for a in answers for pid, v in a if pid in gen]
        assert new and min(new) >= floor, (floor, gen, min(new))
    assert floors[-1] > 0, floors

    _quiet_compare(s, 2, keys=("groups", "cache"))
    _cache_compare(s, 2)
    _p8s_compare(s)

    errs = [x for x in s.error_log().splitlines()
            if re.search(r"\[(error|crit|alert|emerg)\]", x)]
    assert not errs, errs[:10]
