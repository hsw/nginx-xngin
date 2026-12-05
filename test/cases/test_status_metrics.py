"""Instance-wide xngin_status counters (the xngin_stats shm zone): every
worker reports the same group counters, and a reload keeps them by
group name."""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

import stacklib
from resp_tap_util import Backend, group_stat, raw_get, wait_stats
from stacklib import free_port

ALLOW = {"default": {"action": "allow"}, "rules": []}

# a group whose only server never answers: async steps there are shed,
# taps there are dropped
DEAD = "dead"

pytestmark = pytest.mark.skipif(sys.platform != "linux",
                                reason="workers > 1 needs reuseport")


def _dead_sock():
    return f"unix:/tmp/xngin-{os.getpid()}-nosuch-{free_port()}.sock"


def _server(s):
    """a reuseport server: each new connection lands on a hashed
    worker, so requests spread over all workers"""
    s.mport = free_port()
    be = f"proxy_pass http://127.0.0.1:{s.backend_port};"
    return f"""
    server {{
        listen 127.0.0.1:{s.mport} reuseport;
        access_log {s.root}/logs/pid.log pidlog;
        location /tap/ {{ xngin_group waf; xngin_response async; {be} }}
        location /shed/ {{
            xngin_enable on; xngin_group {DEAD}; xngin_mode async; {be}
        }}
        location /drop/ {{
            xngin_group {DEAD}; xngin_response async; {be}
        }}
    }}
"""


def _stack(stack, workers=4):
    return stack(agents_rules=[ALLOW], workers=workers,
                 extra_groups={DEAD: [_dead_sock()]},
                 main_extra="log_format pidlog '$pid $uri $status';",
                 server_blocks=_server).start()


def _get(s, path, timeout=5):
    # urllib: a new connection (new source port) per request
    with urllib.request.urlopen(
            f"http://127.0.0.1:{s.mport}{path}", timeout=timeout) as r:
        r.read()
        return r.status


def _hit(s, n):
    for i in range(n):
        for p in ("/tap/", "/shed/", "/drop/"):
            assert _get(s, f"{p}{i}") == 200


def _counts(doc):
    g = {x["name"]: x for x in doc["groups"]}
    return (g["waf"]["tap_sent"], g[DEAD]["shed"], g[DEAD]["tap_dropped"])


def _wait_counts(s, want, timeout=10.0):
    """every worker's status shows `want`; taps count after the client
    got its response, so poll; then make sure nothing overshoots"""
    deadline = time.monotonic() + timeout
    while True:
        docs = s.statuses()
        got = {pid: _counts(d) for pid, d in docs.items()}
        if all(v == want for v in got.values()):
            break
        assert time.monotonic() < deadline, (want, got)
        time.sleep(0.05)
    time.sleep(0.2)
    got = {pid: _counts(d) for pid, d in s.statuses().items()}
    assert all(v == want for v in got.values()), (want, got)
    return docs


def _served_pids(s):
    with open(os.path.join(s.root, "logs", "pid.log")) as f:
        return {int(l.split()[0]) for l in f if l.strip()}


def _reload(s, conf=None):
    old = s.worker_pids()
    if conf is not None:
        with open(s.conf, "w") as f:
            f.write(conf)
    os.kill(s.master_pid(), signal.SIGHUP)
    deadline = time.monotonic() + 10
    while not (s.worker_pids() and s.worker_pids().isdisjoint(old)):
        assert time.monotonic() < deadline, "reload did not take"
        time.sleep(0.05)
    assert stacklib.wait_gone(old, 10), "old workers did not exit"
    s.wait_agents()
    assert "[emerg]" not in s.error_log()
    return old


def test_counters_instance_wide(stack):
    """N requests spread over 4 workers: every worker reports N"""
    s = _stack(stack)
    n = 40
    _hit(s, n)
    assert len(_served_pids(s)) >= 2, "requests did not spread"
    docs = _wait_counts(s, (n, n, n))
    assert len(docs) == 4


def test_counters_survive_reload(stack):
    """an unchanged config reuses the zone: old counts stay, the new
    workers keep counting into them"""
    s = _stack(stack)
    _hit(s, 10)
    _wait_counts(s, (10, 10, 10))
    old = _reload(s)
    _wait_counts(s, (10, 10, 10))
    assert set(s.statuses()).isdisjoint(old)
    _hit(s, 5)
    _wait_counts(s, (15, 15, 15))


def test_renamed_group_resets_alone(stack):
    """a renamed group starts from zero, the others keep their counts;
    adding a group (a new zone size) keeps every existing count"""
    s = _stack(stack)
    _hit(s, 6)
    _wait_counts(s, (6, 6, 6))
    with open(s.conf) as f:
        conf = f.read()
    assert conf.count(f"xngin_agent_group {DEAD} ") == 1
    renamed = (conf.replace(f"xngin_agent_group {DEAD} ",
                            "xngin_agent_group lost ")
               .replace(f"xngin_group {DEAD};", "xngin_group lost;"))
    _reload(s, renamed)
    for doc in s.statuses().values():
        g = {x["name"]: x for x in doc["groups"]}
        assert DEAD not in g
        assert g["waf"]["tap_sent"] == 6, g
        assert (g["lost"]["shed"], g["lost"]["tap_dropped"]) == (0, 0), g

    # one more group: a bigger zone, counts copied over by name
    grown = renamed.replace(
        "xngin_agent_group lost ",
        f"xngin_agent_group spare {{ server {_dead_sock()}; }}\n"
        "    xngin_agent_group lost ")
    _reload(s, grown)
    _hit(s, 1)
    deadline = time.monotonic() + 10
    while True:
        docs = s.statuses()
        gs = [{x["name"]: x for x in d["groups"]} for d in docs.values()]
        got = [(g["waf"]["tap_sent"], g["lost"]["shed"],
                g["lost"]["tap_dropped"], g["spare"]["shed"]) for g in gs]
        if all(v == (7, 1, 1, 0) for v in got):
            break
        assert time.monotonic() < deadline, got
        time.sleep(0.05)


# ---- no agent group: no zone ----------------------------------------

def _shm_maps(pid):
    """shared anonymous mappings (nginx shm zones) of a process"""
    with open(f"/proc/{pid}/maps") as f:
        return sum(1 for l in f if l.rstrip().endswith("/dev/zero (deleted)"))


def _bare_conf(root, port, group):
    so = stacklib.MODULE_SO
    return f"""
{"load_module " + so + ";" if so else ""}
error_log {root}/error.log warn;
pid {root}/nginx.pid;
worker_processes 1;
events {{ worker_connections 64; }}
http {{
    access_log off;
    {group}
    server {{
        listen 127.0.0.1:{port};
        location = /s {{ xngin_status; }}
    }}
}}
"""


def test_no_groups_no_zone(tmp_path):
    """without an agent group the status still answers, with no group,
    and no xngin_stats zone exists; a reload adding a group adds one
    zone, removing it again drops it"""
    root = str(tmp_path)
    port = free_port()
    conf = os.path.join(root, "nginx.conf")
    group = (f"xngin_agent_group g1 {{ server {_dead_sock()}; }}")
    with open(conf, "w") as f:
        f.write(_bare_conf(root, port, ""))
    subprocess.run([stacklib.NGINX_BIN, "-c", conf, "-p", root],
                   check=True, capture_output=True)
    pidfile = os.path.join(root, "nginx.pid")
    try:
        deadline = time.monotonic() + 10
        while not os.path.exists(pidfile):
            assert time.monotonic() < deadline
            time.sleep(0.05)
        with open(pidfile) as f:
            master = int(f.read())

        def status():
            end = time.monotonic() + 10
            while True:
                try:
                    with urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/s", timeout=5) as r:
                        return r.status, json.loads(r.read())
                except OSError:
                    assert time.monotonic() < end
                    time.sleep(0.05)

        def workers():
            out = subprocess.run(["pgrep", "-P", str(master)],
                                 capture_output=True, text=True).stdout
            return {int(p) for p in out.split()}

        def reload(text):
            old = workers()
            with open(conf, "w") as f:
                f.write(text)
            os.kill(master, signal.SIGHUP)
            end = time.monotonic() + 10
            while not (workers() and workers().isdisjoint(old)):
                assert time.monotonic() < end, "reload did not take"
                time.sleep(0.05)
            assert stacklib.wait_gone(old, 10)

        st, doc = status()
        assert st == 200 and doc["groups"] == [], doc
        base = _shm_maps(master)

        reload(_bare_conf(root, port, group))
        st, doc = status()
        assert [g["name"] for g in doc["groups"]] == ["g1"], doc
        assert _shm_maps(master) == base + 1

        reload(_bare_conf(root, port, ""))
        st, doc = status()
        assert doc["groups"] == [], doc
        assert _shm_maps(master) == base
        with open(os.path.join(root, "error.log")) as f:
            el = f.read()
        # connect() to the missing socket logs [crit] itself
        assert not re.search(r"\[(emerg|alert)\]", el), el
    finally:
        if os.path.exists(pidfile):
            with open(pidfile) as f:
                m = int(f.read())
            os.kill(m, signal.SIGQUIT)
            stacklib.wait_gone([m], 10)


def test_rename_reloads_reuse_room(stack):
    """renames on every reload fill the zone with nodes of names no
    longer configured; once full, a reload frees those for room
    instead of failing, and the kept group's count never changes"""
    s = stack(agents_rules=[ALLOW],
              extra_groups={"g000": [_dead_sock()]},
              loc_blocks=("location /tap/ { xngin_group waf; "
                          "xngin_response async; proxy_pass "
                          "http://backend; }\n"))
    s.start()
    assert s.request("/tap/x")[0] == 200
    deadline = time.monotonic() + 10
    while _group(s.status(), "waf")["tap_sent"] != 1:
        assert time.monotonic() < deadline
        time.sleep(0.05)
    with open(s.conf) as f:
        conf = f.read()
    # more renames than the zone has room for nodes (a few dozen)
    for i in range(1, 81):
        _reload(s, conf.replace("xngin_agent_group g000 ",
                                f"xngin_agent_group g{i:03d} "))
        g = {x["name"]: x for x in s.status()["groups"]}
        assert set(g) == {"waf", f"g{i:03d}"}, g
        assert g["waf"]["tap_sent"] == 1, (i, g)
    assert not re.search(r"\[(emerg|alert)\]", s.error_log())


def _group(doc, name):
    return next(g for g in doc["groups"] if g["name"] == name)


# ---- tap truncation reasons ------------------------------------------

TRUNC = ("tap_trunc_cap", "tap_trunc_file", "tap_trunc_queue",
         "tap_trunc_timeout")
CT = {"Content-Type": "text/html"}


def _big(n=200 * 1024):
    return b"<html>" + bytes(
        (i * 7 + 13) % 251 for i in range(n)).replace(b"<", b"x") + b"</html>"


def _tap_loc(port, extra):
    return (f"location /t/ {{ xngin_group waf; xngin_response async; "
            f"{extra} proxy_pass http://127.0.0.1:{port}; }}\n"
            "location = /status { xngin_status; }\n")


# $xngin_tap per request, in its own log (relative: the stack's prefix)
TAPLOG = ("log_format taplog '$uri tap=$xngin_tap';\n"
          "    access_log logs/tap.log taplog;")


def _tap_log(s, want, timeout=10.0):
    """{uri: $xngin_tap} from logs/tap.log once every uri in `want` is
    logged (a request is logged after its response went out)"""
    path = os.path.join(s.root, "logs", "tap.log")
    deadline = time.monotonic() + timeout
    while True:
        got = {}
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    uri, _, val = line.rstrip("\n").partition(" tap=")
                    got[uri] = val
        if all(u in got for u in want) or time.monotonic() > deadline:
            return got
        time.sleep(0.05)


def _trunc_after(s, uri, n=1):
    """the group's reason counters once n taps for uri have ended LAST
    at the agent (each is counted when its LAST is queued)"""
    st = wait_stats(s.agents[0], lambda x: sum(
        uri in (r.get("uri") or "") and r["last"]
        for r in x["res_streams"]) >= n, 10)
    rs = [r for r in st["res_streams"] if uri in (r.get("uri") or "")]
    assert len(rs) == n and all(r["last"] and r["trunc"] for r in rs), rs
    g = group_stat(s)
    assert g["tap_trunc"] == sum(g[k] for k in TRUNC), g
    return tuple(g[k] for k in TRUNC), g


def test_trunc_reason_cap(stack):
    """a body over xngin_res_body_max counts as cap only"""
    src = _big()
    be = Backend({"/t/cl": {"headers": CT, "body": src},
                  "/t/ch": {"headers": CT, "body": src,
                            "mode": "chunked", "chunk": 3000}})
    try:
        s = stack(agents_rules=[ALLOW], main_extra=TAPLOG,
                  loc_blocks=_tap_loc(be.port,
                                      "xngin_res_body_max 64k;")).start()
        for u in ("/t/cl", "/t/ch"):
            assert raw_get(s.listen_port, u)[2] == src
        got, g = _trunc_after(s, "/t/c", n=2)
        assert got == (2, 0, 0, 0), g
        assert g["tap_trunc"] == 2 and g["tap_sent"] == 2, g
        log = _tap_log(s, ("/t/cl", "/t/ch"))
        assert log["/t/cl"] == log["/t/ch"] == "trunc_cap", log
    finally:
        be.close()


def test_trunc_reason_file(stack, tmp_path):
    """sendfile on: the copy ends at the file-backed buf, counted as
    file only"""
    d = tmp_path / "www"
    d.mkdir()
    src = _big(16 * 1024)
    (d / "p.html").write_bytes(src)
    s = stack(agents_rules=[ALLOW], main_extra=TAPLOG, loc_blocks=(
        f"location /t/ {{ alias {d}/; sendfile on; "
        "types { text/html html; } "
        "xngin_group waf; xngin_response async; }\n"
        "location = /status { xngin_status; }\n")).start()
    assert raw_get(s.listen_port, "/t/p.html")[2] == src
    got, g = _trunc_after(s, "/t/p.html")
    assert got == (0, 1, 0, 0), g
    assert _tap_log(s, ("/t/p.html",))["/t/p.html"] == "trunc_file"


def test_trunc_reason_queue(stack):
    """a flushed frame past the tap share of the send queue (the agent
    not reading) is dropped: counted as queue only"""
    src = _big()
    rules = dict(ALLOW, rcvbuf=1024, res_rules=[{
        "match": {"uri_contains": "/t/prime"},
        "behavior": {"stall_ms": 1500}}])
    be = Backend({"/t/prime": {"headers": CT, "body": b"<html>x</html>"},
                  "/t/fl": {"headers": CT, "body": src, "mode": "chunked",
                            "chunk": 8000, "pace": 0.02}})
    try:
        s = stack(agents_rules=[rules], group_extra="send_queue 16k;",
                  main_extra=TAPLOG, loc_blocks=_tap_loc(be.port, "xngin_res_body_max 1m; "
                                      "proxy_buffering off;")).start()
        assert raw_get(s.listen_port, "/t/prime")[0] == 200
        wait_stats(s.agents[0], lambda x: any(
            "/t/prime" in (r.get("uri") or "") and r["last"]
            for r in x["res_streams"]))       # the agent stalls now
        assert raw_get(s.listen_port, "/t/fl")[2] == src
        got, g = _trunc_after(s, "/t/fl")
        assert got == (0, 0, 1, 0), g
        log = _tap_log(s, ("/t/prime", "/t/fl"))
        assert log["/t/prime"] == "done", log
        assert log["/t/fl"] == "trunc_queue", log
    finally:
        be.close()


def test_trunc_reason_timeout(stack):
    """a tap still open at xngin_tap_timeout counts as timeout only"""
    src = b"<html>" + b"y" * 3988 + b"</html>"
    be = Backend({"/t/slow": {"headers": CT, "body": src,
                              "mode": "chunked", "chunk": 200,
                              "pace": 0.1}})
    try:
        s = stack(agents_rules=[ALLOW], main_extra=TAPLOG,
                  loc_blocks=_tap_loc(be.port, "xngin_tap_timeout 300ms; "
                                      "proxy_buffering off;")).start()
        assert raw_get(s.listen_port, "/t/slow")[2] == src
        got, g = _trunc_after(s, "/t/slow")
        assert got == (0, 0, 0, 1), g
        assert _tap_log(s, ("/t/slow",))["/t/slow"] == "trunc_timeout"
    finally:
        be.close()


# ---- $xngin_tap --------------------------------------------------------

def test_tap_var_outcomes(stack):
    """$xngin_tap holds the tap's outcome at log time; a request without
    a tap (no xngin_response, or a type the location does not tap)
    logs it not found ("-")"""
    small = b"<html>ok</html>"
    src = _big()
    paced = {"headers": CT, "body": src, "chunk": 8192, "pace": 0.03}
    rules = dict(ALLOW, res_rules=[
        {"match": {"uri_contains": "/t/ev"}, "behavior": {"early": True}},
        {"match": {"uri_contains": "/t/ag"},
         "behavior": {"early": True, "abort": True}}])
    be = Backend({
        "/t/ok": {"headers": CT, "body": small},
        "/t/empty": {"headers": CT, "body": b""},
        "/t/png": {"headers": {"Content-Type": "image/png"},
                   "body": small},
        "/t/ev": paced,
        "/t/ag": paced,
        "/t/ab": {"headers": CT, "body": src * 10, "chunk": 8192,
                  "pace": 0.02},
        "/drop/x": {"headers": CT, "body": small},
        "/plain/x": {"headers": CT, "body": small}})
    pp = f"proxy_pass http://127.0.0.1:{be.port};"
    try:
        s = stack(agents_rules=[rules], main_extra=TAPLOG,
                  extra_groups={DEAD: [_dead_sock()]}, loc_blocks=(
                      "location /t/ { xngin_group waf; "
                      "xngin_response async; xngin_response_types "
                      f"text/html; xngin_res_body_max 1m; {pp} }}\n"
                      f"location /drop/ {{ xngin_group {DEAD}; "
                      f"xngin_response async; {pp} }}\n"
                      f"location /plain/ {{ {pp} }}\n"
                      "location = /status { xngin_status; }\n")).start()

        for u in ("/t/ok", "/t/empty", "/t/png", "/t/ev", "/t/ag",
                  "/drop/x", "/plain/x"):
            assert raw_get(s.listen_port, u, timeout=10)[0] == 200, u

        # the client goes away mid-body: the open tap is ABORTed when
        # the request is torn down, before it is logged
        c = socket.create_connection(("127.0.0.1", s.listen_port))
        c.sendall(b"GET /t/ab HTTP/1.1\r\nHost: x\r\n\r\n")
        c.recv(1000)
        time.sleep(0.3)
        c.close()

        want = {"/t/ok": "done", "/t/empty": "done", "/t/png": "-",
                "/t/ev": "done", "/t/ag": "aborted", "/t/ab": "aborted",
                "/drop/x": "dropped", "/plain/x": "-"}
        log = _tap_log(s, want)
        assert {u: log.get(u) for u in want} == want, log

        g = _group(s.status(), "waf")
        assert g["tap_sent"] == 5 and g["tap_trunc"] == 0, g
        assert _group(s.status(), DEAD)["tap_dropped"] == 1
    finally:
        be.close()


# ---- agent conn gauges ----------------------------------------------

K = 2   # keepalive of the waf group: 4 workers -> 4K conns to its agent

# /hold/ requests get no verdict: each keeps a stream open until
# xngin_timeout, twice (a retry on another conn), then fails open -> 200
HOLD = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/hold/"}, "behavior": {"drop": True},
     "verdict": {"action": "allow"}}]}


def _gauge_server(s):
    s.mport = free_port()
    be = f"proxy_pass http://127.0.0.1:{s.backend_port};"
    return f"""
    server {{
        listen 127.0.0.1:{s.mport} reuseport;
        location /hold/ {{
            xngin_enable on; xngin_group waf; xngin_timeout 3s;
            xngin_fail open; {be}
        }}
        location /tap/ {{ xngin_group waf; xngin_response async; {be} }}
    }}
"""


def _gstack(stack):
    return stack(agents_rules=[HOLD], workers=4, keepalive=K,
                 extra_groups={DEAD: [_dead_sock()]},
                 server_blocks=_gauge_server).start()


def _gauges(doc, group="waf"):
    a = _group(doc, group)["agents"][0]
    return (a["conns_ready"], a["conns_down"], a["streams"],
            a["queued_bytes"])


def _per_conn_sum(docs, group="waf"):
    """the instance-wide gauges rebuilt from every worker's own conns"""
    t = [0, 0, 0, 0]
    for d in docs.values():
        for c in _group(d, group)["agents"][0]["conns"]:
            t[0] += c["ready"]
            t[1] += c["down"]
            t[2] += c["streams"]
            t[3] += c["out_bytes"]
    return tuple(t)


def _wait_gauges(s, pred, timeout=15.0):
    """poll until every worker's status satisfies pred"""
    deadline = time.monotonic() + timeout
    while True:
        docs = s.statuses()
        if all(pred(d) for d in docs.values()):
            return docs
        assert time.monotonic() < deadline, {
            p: (_gauges(d), _gauges(d, DEAD)) for p, d in docs.items()}
        time.sleep(0.1)


def _idle(d):
    return _gauges(d) == (4 * K, 0, 0, 0)


def _hold(s, n):
    """n requests on new connections that wait for a verdict until
    xngin_timeout; returns the threads (join for their 200s)"""
    out = []

    def one(i):
        out.append(_get(s, f"/hold/{i}", timeout=30))

    ts = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    return ts, out


def test_gauges_instance_wide(stack):
    """every worker reports all workers' agent conns; streams and queued
    bytes go back to zero once the traffic is over"""
    s = _gstack(stack)
    docs = _wait_gauges(s, _idle)
    assert len(docs) == 4
    assert _per_conn_sum(docs) == (4 * K, 0, 0, 0)

    # a dead agent: never ready, its conns down between retries
    _wait_gauges(s, lambda d: _gauges(d, DEAD)[0] == 0
                 and 0 < _gauges(d, DEAD)[1] <= 4)

    # open streams over several workers
    n = 8
    ts, out = _hold(s, n)
    docs = _wait_gauges(s, lambda d: _gauges(d)[2] == n)
    assert _per_conn_sum(docs)[2] == n
    for t in ts:
        t.join(15)
    assert out == [200] * n

    for i in range(20):
        assert _get(s, f"/tap/{i}") == 200
    docs = _wait_gauges(s, _idle)
    assert _per_conn_sum(docs) == (4 * K, 0, 0, 0)


def test_gauges_agent_down_and_back(stack):
    """a killed agent: no conn ready anywhere, some down; back to 4K
    once it listens again"""
    s = _gstack(stack)
    _wait_gauges(s, _idle)
    s.agents[0].kill()
    _wait_gauges(s, lambda d: _gauges(d)[0] == 0 and _gauges(d)[1] > 0
                 and _gauges(d)[2:] == (0, 0))
    s.agents[0].start(s.root)
    docs = _wait_gauges(s, _idle)
    assert _per_conn_sum(docs) == (4 * K, 0, 0, 0)


def test_gauges_reload_drain(stack):
    """a graceful reload: an old worker still draining a request keeps
    counting its conns and stream; once it exits only the new workers'
    conns are left"""
    s = _gstack(stack)
    _wait_gauges(s, _idle)
    ts, out = _hold(s, 1)
    _wait_gauges(s, lambda d: _gauges(d)[2] == 1)

    old = s.worker_pids()
    os.kill(s.master_pid(), signal.SIGHUP)
    deadline = time.monotonic() + 10
    while not (s.worker_pids() - old):
        assert time.monotonic() < deadline, "reload did not take"
        time.sleep(0.05)
    s.wait_agents()
    # the new workers' conns plus the draining one's, its stream too
    docs = _wait_gauges(s, lambda d: _gauges(d)[0] == 5 * K
                        and _gauges(d)[2] == 1)
    assert set(docs).isdisjoint(old)

    for t in ts:
        t.join(15)
    assert out == [200]
    assert stacklib.wait_gone(old, 10), "old workers did not exit"
    docs = _wait_gauges(s, _idle)
    assert _per_conn_sum(docs) == (4 * K, 0, 0, 0)


def test_gauges_killed_worker(stack):
    """a worker killed outright never frees its slot: readers skip and
    free it, the respawned worker's conns count instead"""
    s = _gstack(stack)
    _wait_gauges(s, _idle)
    victim = min(s.worker_pids())
    os.kill(victim, signal.SIGKILL)
    deadline = time.monotonic() + 10
    while True:
        pids = s.worker_pids()
        if victim not in pids and len(pids) == 4:
            break
        assert time.monotonic() < deadline, pids
        time.sleep(0.05)
    s.wait_agents()
    docs = _wait_gauges(s, _idle)
    assert victim not in docs
    assert _per_conn_sum(docs) == (4 * K, 0, 0, 0)
