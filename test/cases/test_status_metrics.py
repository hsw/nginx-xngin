"""xngin_status on the xngin_stats shm zone: every worker reports the
same instance-wide group counters and agent conn gauges.  Covers the
counters across reloads, renames and a zone without room, the tap
truncation reasons and $xngin_tap, the per-worker gauge slots (drain,
killed worker, queued bytes), and the Prometheus output against the
JSON."""

import http.client
import json
import os
import re
import shutil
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


def _until(get, ok=bool, timeout=10.0, step=0.05, why=None):
    """poll get() until ok(value); returns the value.  On timeout the
    assertion shows why() or the last value"""
    deadline = time.monotonic() + timeout
    while True:
        v = get()
        if ok(v):
            return v
        assert time.monotonic() < deadline, why() if why else v
        time.sleep(step)


def _groups(doc):
    return {x["name"]: x for x in doc["groups"]}


# with workers > 1 the stack's listen is reuseport: each new
# connection lands on a hashed worker, so requests spread over all
# workers
LOCS = f"""
        location /tap/ {{
            access_log logs/pid.log pidlog;
            xngin_group waf; xngin_response async; proxy_pass http://backend;
        }}
        location /shed/ {{
            access_log logs/pid.log pidlog;
            xngin_enable on; xngin_group {DEAD}; xngin_mode async;
            proxy_pass http://backend;
        }}
        location /drop/ {{
            access_log logs/pid.log pidlog;
            xngin_group {DEAD}; xngin_response async;
            proxy_pass http://backend;
        }}
"""


def _stack(stack, workers=4):
    return stack(agents_rules=[ALLOW], workers=workers,
                 extra_groups={DEAD: [_dead_sock()]},
                 main_extra="log_format pidlog '$pid $uri $status';",
                 loc_blocks=LOCS).start()


def _get(s, path, timeout=5):
    # urllib: a new connection (new source port) per request
    with urllib.request.urlopen(
            f"http://127.0.0.1:{s.listen_port}{path}", timeout=timeout) as r:
        r.read()
        return r.status


def _hit(s, n):
    for i in range(n):
        for p in ("/tap/", "/shed/", "/drop/"):
            assert _get(s, f"{p}{i}") == 200


def _counts(doc):
    g = _groups(doc)
    return (g["waf"]["tap_sent"], g[DEAD]["shed"], g[DEAD]["tap_dropped"])


def _wait_counts(s, want, timeout=10.0):
    """every worker's status shows `want`; taps count after the client
    got its response, so poll; then make sure nothing overshoots"""
    def got():
        return {pid: _counts(d) for pid, d in s.statuses().items()}

    docs = _until(s.statuses,
                  lambda ds: all(_counts(d) == want for d in ds.values()),
                  timeout, why=lambda: (want, got()))
    time.sleep(0.2)
    g = got()
    assert all(v == want for v in g.values()), (want, g)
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
    _until(s.worker_pids, lambda p: p and p.isdisjoint(old),
           why=lambda: "reload did not take")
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
    the old name back resumes its counts (its node is still in the
    zone); adding a group (a new zone size) keeps every existing count
    and the gauges count the new workers' conns; so does a rename to a
    name long enough for a bigger node (a new zone size too)"""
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
        g = _groups(doc)
        assert DEAD not in g
        assert g["waf"]["tap_sent"] == 6, g
        assert (g["lost"]["shed"], g["lost"]["tap_dropped"]) == (0, 0), g

    # a -> b -> a: the old name resumes, then "lost" again
    _reload(s, conf)
    _wait_counts(s, (6, 6, 6))
    _reload(s, renamed)

    # one more group: a bigger zone, counts copied over by name
    grown = renamed.replace(
        "xngin_agent_group lost ",
        f"xngin_agent_group spare {{ server {_dead_sock()}; }}\n"
        "    xngin_agent_group lost ")
    _reload(s, grown)
    _hit(s, 1)
    _until(lambda: [(g["waf"]["tap_sent"], g["lost"]["shed"],
                     g["lost"]["tap_dropped"], g["spare"]["shed"])
                    for g in map(_groups, s.statuses().values())],
           lambda got: all(v == (7, 1, 1, 0) for v in got))
    # the new segment's gauge slots: one conn per worker to the agent
    _wait_gauges(s, lambda d: _gauges(d)[:3] == (4, 0, 0))

    # the longest name allowed: the zone size changes with the name
    long = "L" * 256
    _reload(s, grown.replace("xngin_agent_group lost ",
                             f"xngin_agent_group {long} ")
                    .replace("xngin_group lost;", f"xngin_group {long};"))
    _hit(s, 1)
    _until(lambda: [(g["waf"]["tap_sent"], g[long]["shed"],
                     g[long]["tap_dropped"], g["spare"]["shed"])
                    for g in map(_groups, s.statuses().values())],
           lambda got: all(v == (8, 1, 1, 0) for v in got))
    _wait_gauges(s, lambda d: _gauges(d)[:3] == (4, 0, 0))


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
        location = /p {{ xngin_status prometheus; }}
    }}
}}
"""


def test_no_groups_no_zone(tmp_path):
    """without an agent group the status still answers, with no group,
    and no xngin_stats zone exists; a reload adding a group adds one
    zone, removing it again drops it; with a cache zone and no group
    the Prometheus output has the cache families only"""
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
        _until(lambda: os.path.exists(pidfile))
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
            _until(workers, lambda w: w and w.isdisjoint(old),
                   why=lambda: "reload did not take")
            assert stacklib.wait_gone(old, 10)

        def metrics():
            st, hdrs, body, _ = raw_get(port, "/p")
            assert st == 200 and hdrs["content-type"] == PROM_CT
            return body.decode()

        st, doc = status()
        assert st == 200 and doc["groups"] == [], doc
        base = _shm_maps(master)
        # neither groups nor a cache: an empty exposition
        assert metrics() == ""

        reload(_bare_conf(root, port, group))
        st, doc = status()
        assert [g["name"] for g in doc["groups"]] == ["g1"], doc
        assert _shm_maps(master) == base + 1
        fams = _prom_parse(metrics())
        assert fams["xngin_shed_total"]["samples"] == {
            (("group", "g1"),): 0}

        reload(_bare_conf(root, port, ""))
        st, doc = status()
        assert doc["groups"] == [], doc
        assert _shm_maps(master) == base

        # a cache zone without groups: only the cache families
        reload(_bare_conf(root, port, "xngin_cache_zone vc:1m;"))
        fams = _prom_parse(metrics())
        assert _prom_samples(fams) == {
            "xngin_cache_hits_total": {(): 0},
            "xngin_cache_misses_total": {(): 0},
            "xngin_cache_entries": {(): 0}}, fams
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
    _until(lambda: _group(s.status(), "waf")["tap_sent"], lambda n: n == 1)
    with open(s.conf) as f:
        conf = f.read()
    # more renames than the zone has room for nodes (a few dozen)
    for i in range(1, 81):
        _reload(s, conf.replace("xngin_agent_group g000 ",
                                f"xngin_agent_group g{i:03d} "))
        g = _groups(s.status())
        assert set(g) == {"waf", f"g{i:03d}"}, g
        assert g["waf"]["tap_sent"] == 1, (i, g)
        # nothing left out: the reload got the room of freed nodes
        assert all("stats" not in x for x in g.values()), (i, g)
        assert all("stats" not in a for x in g.values()
                   for a in x["agents"]), (i, g)
    log = s.error_log()
    assert not re.search(r"\[(emerg|alert)\]", log)
    assert NOROOM not in log, log[-2000:]


def test_rapid_reloads_under_room_pressure(stack):
    """smoke test: renaming reloads back to back, each sent as soon as
    the previous one's workers exist, and now and then the newest
    workers killed right before a reload (the master respawns them with
    the config the reload replaces): the zone keeps running out of room
    and freeing nodes, and the instance stays sound. It rarely reaches
    the window where a starting worker has not claimed its slots yet
    (the master waits for new workers before it handles the next
    reload), so it does not prove that window safe"""
    s = stack(agents_rules=[ALLOW], workers=2,
              extra_groups={"g000": [_dead_sock(), _dead_sock()]},
              loc_blocks=("location /tap/ { xngin_group waf; "
                          "xngin_response async; proxy_pass "
                          "http://backend; }\n"))
    s.start()
    assert s.request("/tap/x")[0] == 200
    _until(lambda: _group(s.status(), "waf")["tap_sent"], lambda n: n == 1)
    with open(s.conf) as f:
        conf = f.read()
    master, gens, killed = s.master_pid(), set(), set()
    cur = s.worker_pids()
    for i in range(1, 31):
        old = s.worker_pids()
        gens |= old
        if i % 6 == 0:
            # every newest worker: the respawned ones are then the only
            # users of the running config's nodes, maybe not claimed yet
            for victim in cur:
                try:
                    os.kill(victim, signal.SIGKILL)
                    killed.add(victim)
                except ProcessLookupError:
                    pass
        with open(s.conf, "w") as f:
            f.write(conf.replace("xngin_agent_group g000 ",
                                 f"xngin_agent_group g{i:03d} "))
        os.kill(master, signal.SIGHUP)
        _until(lambda: s.worker_pids() - old, step=0.01,
               why=lambda: s.error_log()[-2000:])
        cur = s.worker_pids() - old
    assert stacklib.wait_gone(gens, 30), "old workers did not exit"
    # one more reload once they are gone: room for all
    _reload(s)

    bad = [l for l in s.error_log().splitlines()
           if re.search(r"\[(emerg|alert)\]", l)
           and not re.search(r"exited on signal 9\b", l)]
    assert not bad, bad
    assert sum("exited on signal 9" in l
               for l in s.error_log().splitlines()) == len(killed)
    for doc in s.statuses().values():
        g = _groups(doc)
        assert set(g) == {"waf", "g030"}, g
        assert g["waf"]["tap_sent"] == 1, g
        assert all("stats" not in x for x in g.values()), g
        # two workers, one conn each per agent: a slot reused under a
        # live writer would show other values
        assert g["waf"]["agents"][0]["conns_ready"] == 2, g
        assert all("stats" not in a and a["conns_down"] <= 2
                   and a["streams"] == a["queued_bytes"] == 0
                   for x in g.values() for a in x["agents"]), g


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
    file only; a multipart range response is not tapped: dropped"""
    d = tmp_path / "www"
    d.mkdir()
    src = _big(16 * 1024)
    (d / "p.html").write_bytes(src)
    (d / "q.html").write_bytes(src)
    s = stack(agents_rules=[ALLOW], main_extra=TAPLOG, loc_blocks=(
        f"location /t/ {{ alias {d}/; sendfile on; "
        "types { text/html html; } "
        "xngin_group waf; xngin_response async; }\n"
        "location = /status { xngin_status; }\n")).start()
    assert raw_get(s.listen_port, "/t/p.html")[2] == src
    st, hdrs, _, _ = raw_get(s.listen_port, "/t/q.html",
                             headers={"Range": "bytes=0-1,3-4"})
    assert st == 206 and "multipart/byteranges" in hdrs["content-type"]
    got, g = _trunc_after(s, "/t/p.html")
    assert got == (0, 1, 0, 0), g
    assert (g["tap_sent"], g["tap_dropped"]) == (1, 1), g
    log = _tap_log(s, ("/t/p.html", "/t/q.html"))
    assert log["/t/p.html"] == "trunc_file", log
    assert log["/t/q.html"] == "dropped", log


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
                  main_extra=TAPLOG,
                  loc_blocks=_tap_loc(be.port, "xngin_res_body_max 1m; "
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
    logs it not found ("-"); after an internal redirect it is the
    outcome of the tap made where the request landed"""
    small = b"<html>ok</html>"
    src = _big()
    paced = {"headers": CT, "body": src, "chunk": 8192, "pace": 0.03}
    rules = dict(ALLOW, res_rules=[
        {"match": {"uri_contains": "/t/ev"}, "behavior": {"early": True}},
        {"match": {"uri_contains": "/t/ag"},
         "behavior": {"early": True, "abort": True}}])
    be = Backend({
        "/t/ok": {"headers": CT, "body": small},
        "/t/rd": {"headers": CT, "body": small},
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
                      "location /redir/ { root /nonexistent; "
                      "try_files $uri /t/rd; }\n"
                      "location = /status { xngin_status; }\n")).start()

        for u in ("/t/ok", "/t/empty", "/t/png", "/t/ev", "/t/ag",
                  "/drop/x", "/plain/x", "/redir/x"):
            assert raw_get(s.listen_port, u, timeout=10)[0] == 200, u

        # the client goes away mid-body: the open tap is ABORTed when
        # the request is torn down, before it is logged
        c = socket.create_connection(("127.0.0.1", s.listen_port))
        c.sendall(b"GET /t/ab HTTP/1.1\r\nHost: x\r\n\r\n")
        c.recv(1000)
        time.sleep(0.3)
        c.close()

        want = {"/t/ok": "done", "/t/rd": "done", "/t/empty": "done",
                "/t/png": "-",
                "/t/ev": "done", "/t/ag": "aborted", "/t/ab": "aborted",
                "/drop/x": "dropped", "/plain/x": "-"}
        log = _tap_log(s, want)
        assert {u: log.get(u) for u in want} == want, log

        g = _group(s.status(), "waf")
        assert g["tap_sent"] == 6 and g["tap_trunc"] == 0, g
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


# xngin_timeout: a held stream stays open twice this long, the window
# test_gauges_reload_drain has for its reload
GAUGE_LOCS = """
        location /hold/ {
            xngin_enable on; xngin_group waf; xngin_timeout 5s;
            xngin_fail open; proxy_pass http://backend;
        }
        location /tap/ {
            xngin_group waf; xngin_response async; proxy_pass http://backend;
        }
"""


def _gstack(stack):
    return stack(agents_rules=[HOLD], workers=4, keepalive=K,
                 extra_groups={DEAD: [_dead_sock()]},
                 loc_blocks=GAUGE_LOCS).start()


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
    return _until(s.statuses, lambda ds: all(map(pred, ds.values())),
                  timeout, 0.1, why=lambda: {
                      p: (_gauges(d), _gauges(d, DEAD))
                      for p, d in s.statuses().items()})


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
        t.join(25)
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
    _until(lambda: s.worker_pids() - old, why=lambda: "reload did not take")
    s.wait_agents()
    # the new workers' conns plus the draining one's, its stream too
    docs = _wait_gauges(s, lambda d: _gauges(d)[0] == 5 * K
                        and _gauges(d)[2] == 1)
    assert set(docs).isdisjoint(old)

    for t in ts:
        t.join(25)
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
    _until(s.worker_pids, lambda p: victim not in p and len(p) == 4)
    s.wait_agents()
    docs = _wait_gauges(s, _idle)
    assert victim not in docs
    assert _per_conn_sum(docs) == (4 * K, 0, 0, 0)


STALL_MS = 12000


def test_gauges_queued_bytes(stack):
    """an agent conn that stops reading keeps frames queued: every
    worker reports that conn's out_bytes as queued_bytes, Prometheus
    the same; back to 0 once the agent reads again"""
    rules = dict(ALLOW, res_rules=[{
        "match": {"uri_contains": "/t/prime"},
        "behavior": {"stall_ms": STALL_MS}}])
    # more than the agent socket's buffer: the rest stays queued
    be = Backend({"/t/prime": {"headers": CT, "body": b"<html>x</html>"},
                  "/t/fl": {"headers": CT, "body": _big(1536 * 1024),
                            "mode": "chunked", "chunk": 65536}})
    try:
        s = stack(agents_rules=[rules], workers=4,
                  extra_groups={DEAD: [_dead_sock()]},
                  loc_blocks=_tap_loc(be.port, "xngin_res_body_max 2m; "
                                      "proxy_buffering off;")
                  + "location = /metrics { xngin_status prometheus; }\n"
                  ).start()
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

        docs = _wait_gauges(s, lambda d: _gauges(d)[3] > 0)
        queued = {_gauges(d)[3] for d in docs.values()}
        assert len(queued) == 1, docs
        assert _per_conn_sum(docs)[3] == queued.pop() > 0

        _, text, doc = _metrics_and_json(s)
        assert _gauges(doc)[3] > 0, "the stall ended too early"
        assert _prom_samples(_prom_parse(text)) == _prom_expect(doc), text
        # ready, down, streams and queued apart: no agent family can be
        # printed from another's field unnoticed
        _assert_tells_apart([a for g in doc["groups"] for a in g["agents"]],
                            AGENT_KEYS)

        docs = _wait_gauges(s, lambda d: _gauges(d)[3] == 0,
                            timeout=STALL_MS / 1000 + 15)
        assert _per_conn_sum(docs)[3] == 0
    finally:
        be.close()


# ---- a reload never fails for room in the zone -----------------------

def _hold_conn(s):
    """a client stuck in its request header: the worker that accepted
    it keeps running after a reload until the socket is closed"""
    c = socket.create_connection(("127.0.0.1", s.listen_port))
    c.sendall(b"GET /held HTTP/1.1\r\n")
    # FIFO accept queue: once a later request is answered, the worker
    # serving now has accepted the held one
    assert s.request("/__xngin_probe__")[0] == 204
    return c


def _reload_draining(s, conf):
    """reload while old workers stay (held conns); returns the new pid"""
    old = s.worker_pids()
    with open(s.conf, "w") as f:
        f.write(conf)
    os.kill(s.master_pid(), signal.SIGHUP)
    new = _until(lambda: s.worker_pids() - old,
                 why=lambda: ("reload did not take", s.error_log()[-2000:]))
    assert len(new) == 1
    _until(lambda: all(_shutting_down(p) for p in old),
           why=lambda: ("old workers not told to quit",
                        {p: _proctitle(p) for p in old}))
    s.wait_agents()
    return new.pop()


def _proctitle(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read()
    except (FileNotFoundError, ProcessLookupError):
        return b""


def _shutting_down(pid):
    """the master tells the old workers to quit only 100 ms after it
    starts the new ones; until then a new connection may reach either
    generation. A worker retitles itself right before it closes its
    listening sockets (an exited one has no title)"""
    t = _proctitle(pid)
    return not t or b"shutting down" in t


def _status_of(s, pid):
    return _until(s.status, lambda d: d["worker"] == pid)


NOROOM = "no room in the \"xngin_stats\" zone"


def test_reload_without_room_degrades(stack):
    """renames and agent reorders while every generation keeps a worker
    busy: the zone runs out of room, yet each reload takes. First only
    some agents of the changed group fit (the others are reported as
    "stats": false), then none and the group is reported so too; it
    still serves. Once the old workers exit, a reload brings its stats
    back.

    The zone has room for three times the config's nodes (an agent node
    is 33 pages here, a group node shares a page); each reload makes
    three new agent nodes for g00 (a rename, or a rotation: every agent
    at a new place) and every held generation keeps its own: the third
    reload (a rename) finds room for two, the fourth (a rotation) for
    none. The group then has the name the generation before has a node
    for: a request that reached that worker would count there"""
    ds = (_dead_sock(), _dead_sock(), _dead_sock())
    s = stack(agents_rules=[ALLOW],
              extra_groups={"g00": list(ds)},
              main_extra="client_header_timeout 60s;",
              loc_blocks=(
                  "location /tap/ { xngin_group waf; xngin_response "
                  "async; proxy_pass http://backend; }\n"
                  "location /shed/ { xngin_enable on; xngin_group g00; "
                  "xngin_mode async; proxy_pass http://backend; }\n"
                  "location /drop/ { xngin_group g00; xngin_response "
                  "async; proxy_pass http://backend; }\n"
                  "location = /metrics { xngin_status prometheus; }\n"))
    s.start()
    assert s.request("/tap/x")[0] == 200
    _until(lambda: _group(s.status(), "waf")["tap_sent"], lambda n: n == 1)
    with open(s.conf) as f:
        base = f.read()
    assert base.count("g00") == 3 and all(base.count(d) == 1 for d in ds)

    holds, gens, seen = [], set(s.worker_pids()), []
    name, order = "g00", ds
    try:
        for i in range(1, 9):
            holds.append(_hold_conn(s))
            if i % 2:
                name = f"g{i:02d}"
            else:
                order = order[1:] + order[:1]
            conf = base.replace("g00", name)
            for k, d in enumerate(ds):
                conf = conf.replace(d, f"@{k}@")
            for k, d in enumerate(order):
                conf = conf.replace(f"@{k}@", d)
            pid = _reload_draining(s, conf)
            gens.add(pid)
            left = _group(_status_of(s, pid), name)
            seen.append((left.get("stats"),
                         [a.get("stats") for a in left["agents"]]))
            if seen[-1][0] is False:
                break
        else:
            pytest.fail(f"the group never went without its node: {seen}")
        # first some agents left out while the group keeps its node and
        # counters, then the whole group
        clean = (None, [None] * 3)
        while seen[0] == clean:
            seen.pop(0)
        assert seen[0][0] is None and seen[0][1].count(False) in (1, 2), seen
        assert seen[-1] == (False, [False] * 3), seen

        log = s.error_log()
        assert "[emerg]" not in log and "[alert]" not in log, log[-2000:]
        assert NOROOM in log and "group \"%s\"" % name in log
        assert len(s.worker_pids()) > 2, "old workers did not stay"

        doc = _status_of(s, pid)
        g = _groups(doc)
        assert set(g) == {"waf", name}, g
        assert g["waf"]["tap_sent"] == 1, g
        left = g[name]
        assert [a["addr"] for a in left["agents"]] == list(order)
        for a in left["agents"]:
            assert "conns_ready" not in a and "conns" in a, a
        assert "shed" not in left and "tap_sent" not in left, left

        # the group serves (and counts somewhere) without a zone node
        for p in ("/shed/", "/drop/", "/tap/"):
            for k in range(3):
                assert s.request(f"{p}{k}")[0] == 200, p
        assert pid in s.worker_pids()
        assert "exited on signal" not in s.error_log()

        st, hdrs, body, _ = raw_get(s.listen_port, "/metrics")
        assert st == 200
        fams = _prom_parse(body.decode())
        assert _prom_samples(fams) == _prom_expect(_status_of(s, pid)), \
            body.decode()
        groups = {dict(k)["group"] for f in fams.values()
                  for k in f["samples"]}
        assert groups == {"waf"}, groups
    finally:
        for c in holds:
            c.close()

    assert stacklib.wait_gone(gens - {pid}, 15), "old workers did not exit"
    pid = _reload_draining(s, conf)
    doc = _status_of(s, pid)
    g = _group(doc, name)
    assert "stats" not in g and g["shed"] == 0, g
    assert all("stats" not in a and "conns_ready" in a
               for a in g["agents"]), g
    _until(lambda: _group(s.status(), "waf")["tap_sent"], lambda n: n == 4,
           why=s.status)
    log = s.error_log()
    assert "[emerg]" not in log and "[alert]" not in log


# ---- Prometheus text format ------------------------------------------

_LABEL = r'[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*"'
_SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)'
                     rf'(?:\{{({_LABEL}(?:,{_LABEL})*)\}})? (0|[1-9]\d*)$')
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|'
                       r'\\[\\"n])*)"')


def _unescape(v):
    return re.sub(r'\\(.)', lambda m: {"\\": "\\", '"': '"',
                                       "n": "\n"}[m[1]], v)


def _prom_parse(text):
    """strict 0.0.4 parser: {family: {"type", "help", "samples":
    {sorted label tuple: int}}}. Every family starts with HELP then
    TYPE, its samples follow contiguously, counters end in _total"""
    assert text.endswith("\n"), text[-200:]
    fams, cur, want_type = {}, None, False
    for line in text[:-1].split("\n"):
        if line.startswith("# HELP "):
            assert not want_type, line
            name, help_ = line[7:].split(" ", 1)
            assert name not in fams, f"family {name} twice"
            assert help_.strip(), line
            fams[name] = {"help": help_, "type": None, "samples": {}}
            cur, want_type = name, True
            continue
        if line.startswith("# TYPE "):
            name, typ = line[7:].split(" ")
            assert want_type and name == cur, line
            assert typ in ("counter", "gauge"), line
            assert name.endswith("_total") == (typ == "counter"), line
            fams[name]["type"] = typ
            want_type = False
            continue
        assert not want_type and not line.startswith("#"), line
        m = _SAMPLE.match(line)
        assert m, f"bad sample line {line!r}"
        assert m[1] == cur, f"{m[1]} outside its family ({cur})"
        labels = {}
        for k, v in _LABEL_RE.findall(m[2] or ""):
            assert k not in labels, line
            labels[k] = _unescape(v)
        key = tuple(sorted(labels.items()))
        assert key not in fams[cur]["samples"], f"duplicate {line!r}"
        fams[cur]["samples"][key] = int(m[3])
    assert not want_type
    return fams


GROUP_FAMS = {
    "xngin_shed_total": {None: "shed"},
    "xngin_held_total": {None: "held"},
    "xngin_held_timeout_total": {None: "held_timeout"},
    "xngin_control_dropped_total": {None: "control_dropped"},
    "xngin_tap_total": {("result", "sent"): "tap_sent",
                        ("result", "dropped"): "tap_dropped"},
    "xngin_tap_truncated_total": {
        ("reason", "cap"): "tap_trunc_cap",
        ("reason", "file"): "tap_trunc_file",
        ("reason", "queue"): "tap_trunc_queue",
        ("reason", "timeout"): "tap_trunc_timeout"},
}
AGENT_FAMS = {
    "xngin_agent_conns": {("state", "ready"): "conns_ready",
                          ("state", "down"): "conns_down"},
    "xngin_agent_streams": {None: "streams"},
    "xngin_agent_queued_bytes": {None: "queued_bytes"},
}


def _prom_expect(doc):
    """the samples the Prometheus output must hold for a JSON status:
    {family: {label tuple: value}}; an agent address listed twice in a
    group is one series, the sum"""
    out = {}
    if doc["groups"]:
        for fam, spec in GROUP_FAMS.items():
            out[fam] = {}
            for g in doc["groups"]:
                if g.get("stats") is False:
                    continue
                for extra, key in spec.items():
                    lab = {"group": g["name"]}
                    if extra:
                        lab[extra[0]] = extra[1]
                    out[fam][tuple(sorted(lab.items()))] = g[key]
        for fam, spec in AGENT_FAMS.items():
            out[fam] = {}
            for g in doc["groups"]:
                for a in g["agents"]:
                    if a.get("stats") is False:
                        continue
                    for extra, key in spec.items():
                        lab = {"group": g["name"], "agent": a["addr"]}
                        if extra:
                            lab[extra[0]] = extra[1]
                        k = tuple(sorted(lab.items()))
                        out[fam][k] = out[fam].get(k, 0) + a[key]
    if doc["cache"]["enabled"]:
        out["xngin_cache_hits_total"] = {(): doc["cache"]["hits"]}
        out["xngin_cache_misses_total"] = {(): doc["cache"]["misses"]}
        out["xngin_cache_entries"] = {(): doc["cache"]["entries"]}
    return out


def _prom_samples(fams):
    return {n: f["samples"] for n, f in fams.items()}


PROM_CT = "text/plain; version=0.0.4; charset=utf-8"


def _metrics_and_json(s, path="/metrics", tries=100):
    """the Prometheus output and a JSON status taken around it with
    nothing changing in between (a dead agent's conns flip between
    down and connecting: retry until two JSON reads agree)"""
    for _ in range(tries):
        st, _, j1 = s.request("/status")
        st2, hdrs, body, _ = raw_get(s.listen_port, path)
        _, _, j2 = s.request("/status")
        assert st == 200 and st2 == 200
        if j1 == j2:
            return hdrs, body.decode(), json.loads(j1)
        time.sleep(0.05)
    pytest.fail("status never stable")


GROUP_KEYS = ("shed", "held", "held_timeout", "tap_sent", "tap_dropped",
              "tap_trunc_cap", "tap_trunc_file", "tap_trunc_queue",
              "tap_trunc_timeout", "control_dropped")
AGENT_KEYS = ("conns_ready", "conns_down", "streams", "queued_bytes")


def _assert_tells_apart(rows, keys):
    """every two keys differ in at least one row: an output table that
    maps one family to the other's field cannot match the JSON"""
    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            assert any(r[a] != r[b] for r in rows), (a, b, rows)


SLOW_HELLO = 7


def test_prometheus_matches_json(stack, tmp_path):
    """every family has HELP and TYPE, counters end in _total, each
    value equals the JSON one, with every two counters of a group (and
    the cache counters) apart in value, so a family printed from the
    wrong field shows; an address listed twice in a group is one
    series; HEAD answers the headers only, POST 405"""
    dead, dup = _dead_sock(), _dead_sock()
    flood = [{"op": "ban-ip", "ip": "10.9.%d.%d" % (i >> 8, i & 0xff),
              "ttl": 60} for i in range(40)]
    waf = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/flood"}, "verdict": {"action": "allow"},
         "behavior": {"control": flood}},
        {"match": {"uri_contains": "/c/k"},
         "verdict": {"action": "allow", "cache_ttl": 60}}]}
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(_big(16 * 1024))
    be = Backend({
        "/cap": {"headers": CT, "body": _big()},
        "/tmo": {"headers": CT, "body": b"<html>" + b"y" * 3988 + b"</html>",
                 "mode": "chunked", "chunk": 200, "pace": 0.1}})
    tap = "xngin_group waf; xngin_response async;"
    pp = f"proxy_pass http://127.0.0.1:{be.port};"
    held = ("xngin_enable on; xngin_group slow; xngin_fail open; "
            "proxy_pass http://backend;")
    try:
        s = stack(agents_rules=[waf, dict(ALLOW, hello_delay=SLOW_HELLO)],
                  extra_groups={DEAD: [dead], "dup": [dup, dup],
                                "slow": [1]},
                  group_extra="control_rate 1;",
                  main_extra="xngin_cache_zone vc:1m;",
                  loc_blocks=(
                      f"location /tap/ {{ {tap} "
                      "proxy_pass http://backend; }\n"
                      f"location = /cap {{ {tap} xngin_res_body_max 4k; "
                      f"{pp} }}\n"
                      f"location = /tmo {{ {tap} xngin_tap_timeout 300ms; "
                      f"proxy_buffering off; {pp} }}\n"
                      f"location /f/ {{ alias {d}/; sendfile on; "
                      f"types {{ text/html html; }} {tap} }}\n"
                      f"location /ha/ {{ xngin_timeout 300ms; {held} }}\n"
                      f"location /hb/ {{ xngin_timeout 20s; {held} }}\n"
                      "location /c/ { xngin_enable on; xngin_group waf; "
                      "xngin_cache_key $uri; proxy_pass http://backend; }\n"
                      f"location /shed/ {{ xngin_enable on; "
                      f"xngin_group {DEAD}; xngin_mode async; "
                      "proxy_pass http://backend; }\n"
                      f"location /drop/ {{ xngin_group {DEAD}; "
                      "xngin_response async; proxy_pass http://backend; }\n"
                      "location = /status { xngin_status json; }\n"
                      "location = /metrics { xngin_status prometheus; }\n"))
        # the slow agent says AGENT_HELLO SLOW_HELLO s after each accept:
        # start() must not wait for it
        s.wait_addrs.discard(s.agents[1].addr)
        s.start()

        # held while the slow agent's conn is still connecting: two
        # time out held, one gets the conn once it is ready
        assert not any(c["ready"] for c in
                       _group(s.status(), "slow")["agents"][0]["conns"])
        for p in ("/ha/1", "/ha/2", "/hb/1"):
            assert _get(s, p, timeout=30) == 200, p

        reqs = (["/tap/%d" % i for i in range(5)] + ["/cap"] * 2
                + ["/f/p.html"] * 3 + ["/tmo"]
                + ["/shed/%d" % i for i in range(3)]
                + ["/drop/%d" % i for i in range(4)]
                + ["/flood"] + ["/c/k1"] * 4 + ["/c/k2"] + ["/c/n"] * 2)
        for p in reqs:
            assert raw_get(s.listen_port, p, timeout=10)[0] == 200, p
        _until(lambda: group_stat(s),
               lambda g: g["tap_sent"] == 11 and g["tap_trunc"] == 6
               and g["control_dropped"] >= 30)

        hdrs, text, doc = _metrics_and_json(s)
        assert hdrs["content-type"] == PROM_CT, hdrs
        assert int(hdrs["content-length"]) == len(text.encode())
        fams = _prom_parse(text)
        assert _prom_samples(fams) == _prom_expect(doc), text
        for f in fams.values():
            assert f["help"] and f["type"]

        gs = _groups(doc)
        assert [gs["waf"][k] for k in GROUP_KEYS[:-1]] == [
            0, 0, 0, 11, 0, 2, 3, 0, 1], gs["waf"]
        assert (gs[DEAD]["shed"], gs[DEAD]["tap_dropped"]) == (3, 4)
        assert (gs["slow"]["held"], gs["slow"]["held_timeout"]) == (3, 2)
        _assert_tells_apart(list(gs.values()), GROUP_KEYS)
        c = doc["cache"]
        assert c["enabled"] and (c["hits"], c["misses"], c["entries"]) \
            == (3, 4, 2), c
        assert fams["xngin_tap_total"]["samples"][
            (("group", "waf"), ("result", "sent"))] == 11
        assert fams["xngin_shed_total"]["samples"][(("group", DEAD),)] == 3
        # the duplicate address: two JSON entries, one series
        assert [a["addr"] for a in _group(doc, "dup")["agents"]] \
            == [dup, dup]
        assert sum(dict(k)["group"] == "dup" for k in
                   fams["xngin_agent_streams"]["samples"]) == 1

        st, hdrs, body, _ = raw_get(s.listen_port, "/metrics",
                                    method="HEAD")
        assert st == 200 and body == b"" and hdrs["content-type"] == PROM_CT
        st, _, _, _ = raw_get(s.listen_port, "/metrics", method="POST",
                              headers={"Content-Length": "3"})
        assert st == 405
        assert s.request("/metrics", method="POST", data=b"abc")[0] == 405
    finally:
        be.close()


def test_prometheus_label_escaping(stack):
    """a group name and an agent address holding a quote, a backslash
    and a newline: escaped in the labels (and in the JSON); multibyte
    UTF-8 passes as it is. The name, 256 bytes (the limit) and almost
    all of it escaped, fills the output buffer's bound for label values
    (twice their length)"""
    pid, port = os.getpid(), free_port()
    gname = 'q"b\\s\nn\u00e9\u20ac\U0001f600' + '"\\' * 120
    assert len(gname.encode()) == 256
    addr = f'unix:/tmp/xngin-{pid}-q"b\\s-{port}.sock'

    def tok(v):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') \
            .replace("\n", "\\n") + '"'

    s = stack(agents_rules=[ALLOW],
              extra_groups={tok(gname): [tok(addr)]},
              loc_blocks="location = /metrics { xngin_status prometheus; }\n"
                         "location = /status { xngin_status; }\n")
    s.start()
    hdrs, text, doc = _metrics_and_json(s)
    assert [g["name"] for g in doc["groups"]] == ["waf", gname]
    assert _group(doc, gname)["agents"][0]["addr"] == addr
    fams = _prom_parse(text)
    assert _prom_samples(fams) == _prom_expect(doc), text
    assert 'group="q\\"b\\\\s\\nn\u00e9\u20ac\U0001f600' \
        + '\\"\\\\' * 120 + '"' in text, text
    assert 'agent="unix:/tmp/xngin-%d-q\\"b\\\\s-%d.sock"' % (pid, port) \
        in text, text


def test_names_must_be_utf8(tmp_path):
    """a group name or a server address that is not valid UTF-8 (a stray
    byte, an overlong form, a surrogate) fails the config: xngin_status
    prints them as they are into UTF-8 JSON and Prometheus text"""
    root = str(tmp_path)
    conf = os.path.join(root, "nginx.conf")
    sock = _dead_sock().encode()

    def check(name, addr=sock):
        group = b"xngin_agent_group " + name + b" { server " + addr + b"; }"
        text = _bare_conf(root, free_port(), "@G@").encode()
        with open(conf, "wb") as f:
            f.write(text.replace(b"@G@", group))
        return subprocess.run([stacklib.NGINX_BIN, "-t", "-c", conf,
                               "-p", root], capture_output=True)

    r = check("g\u00e9\U0001f600".encode())
    assert r.returncode == 0, r.stderr
    for bad in (b"g\xff", b"g\xc0\xaf", b"g\xed\xa0\x80", b"g\xc3",
                b"g\xf4\x90\x80\x80"):
        r = check(bad)
        assert r.returncode != 0 and b"name is not valid UTF-8" in r.stderr, \
            (bad, r.stderr)
    r = check(b"g", sock[:-5] + b"\xfe.sock")
    assert r.returncode != 0 \
        and b"server address is not valid UTF-8" in r.stderr, r.stderr


def test_status_format_argument(tmp_path):
    """xngin_status takes json or prometheus, nothing else"""
    root = str(tmp_path)
    conf = os.path.join(root, "nginx.conf")

    def check(arg):
        text = _bare_conf(root, free_port(), "").replace(
            "xngin_status;", f"xngin_status {arg};")
        with open(conf, "w") as f:
            f.write(text)
        return subprocess.run([stacklib.NGINX_BIN, "-t", "-c", conf,
                               "-p", root], capture_output=True, text=True)

    assert check("json").returncode == 0
    assert check("prometheus").returncode == 0
    r = check("yaml")
    assert r.returncode != 0 and 'invalid parameter "yaml"' in r.stderr, \
        r.stderr
    r = check("json prometheus")
    assert r.returncode != 0 and "invalid number of arguments" in r.stderr


# ---- master_process off: a reload keeps the old cycle running --------

def _single_stack(stack):
    """master_process off, daemon off (the stack's nginx Popen is nginx
    itself, so its exit status is seen), a short ping interval: the
    running config's agent conn pings every second, the dead group's
    conn retries its connect; /kshed/ counts on a keepalive client
    connection and answers from nginx itself, so the connection stays"""
    s = stack(agents_rules=[ALLOW], group_extra="ping_interval 1s;",
              loglevel="notice", extra_groups={DEAD: [_dead_sock()]},
              loc_blocks=f"""
        location /kshed/ {{
            xngin_enable on; xngin_group {DEAD}; xngin_mode async;
            empty_gif;
        }}
        location = /st {{ xngin_status; }}
""")
    with open(s.conf) as f:
        conf = f.read()
    with open(s.conf, "w") as f:
        f.write(conf.replace("master_process on;", "master_process off;")
                    .replace("daemon on;", "daemon off;"))
    s.start()
    proc = s.procs[-1]
    assert proc.poll() is None and proc.pid == s.master_pid()
    return s, proc


def _kget(kc, path):
    kc.request("GET", path)
    r = kc.getresponse()
    return r.status, r.read()


def _stays_up(proc, sec, log):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        assert proc.poll() is None, f"exit status {proc.returncode}\n" + log()
        time.sleep(0.1)


def _quit(proc, log):
    """graceful stop: exit_process runs, then nginx exits 0"""
    proc.send_signal(signal.SIGQUIT)
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise AssertionError("no exit on SIGQUIT\n" + log())
    assert rc == 0, f"exit status {rc}\n" + log()


def _single_reload(s, proc, conf):
    with open(s.conf, "w") as f:
        f.write(conf)
    proc.send_signal(signal.SIGHUP)
    _until(lambda: "reconfiguring" in s.error_log(),
           why=lambda: s.error_log()[-2000:])


@pytest.mark.parametrize("to", ["grown", "no_groups"])
def test_single_process_reload_new_zone(stack, to):
    """with master_process off nginx keeps the replaced cycle running
    after a reload: its agent conns with their timers, its keepalive
    client connections.  A reload that resizes the xngin_stats zone (an
    agent added) or drops it (no group left) unmaps the old segment, so
    the running config is taken off the zone: its counters and gauges
    are left out from then on.  A graceful stop afterwards tears down
    the running config's conns, not the new config's"""
    s, proc = _single_stack(stack)
    assert not s.worker_pids()

    def log():
        out = s.error_log()
        if to == "no_groups":
            with open(os.path.join(s.root, "error.log")) as f:
                out += f.read()
        return out

    # a keepalive client connection of the old cycle; no silent
    # reconnect: a request on a closed connection raises
    kc = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    kc.connect()
    kc.auto_open = 0
    sock = kc.sock
    assert _kget(kc, "/kshed/1")[0] == 200
    st, body = _kget(kc, "/st")
    assert st == 200 and _group(json.loads(body), DEAD)["shed"] == 1, body

    with open(s.conf) as f:
        conf = f.read()
    if to == "grown":
        line = f"server {s.agents[0].addr};"
        assert line in conf
        conf = conf.replace(line, f"{line} server {_dead_sock()};", 1)
    else:
        conf = (_bare_conf(s.root, s.listen_port, "")
                .replace(f"listen 127.0.0.1:{s.listen_port};",
                         f"listen {s.listen_port};")
                .replace("worker_processes 1;",
                         "worker_processes 1;\nmaster_process off;"
                         "\ndaemon off;"))
    _single_reload(s, proc, conf)

    # the old cycle's pings (one a second) and connect retries, then
    # requests of its own on the same connection: a counted step and a
    # status read
    _stays_up(proc, 3.5, lambda: log()[-2000:])
    assert _kget(kc, "/kshed/2")[0] == 200
    st, body = _kget(kc, "/st")
    assert kc.sock is sock
    kc.close()
    doc = json.loads(body)
    assert st == 200 and all(g["stats"] is False for g in doc["groups"]) \
        and all(a["stats"] is False
                for g in doc["groups"] for a in g["agents"]), body
    _stays_up(proc, 1, lambda: log()[-2000:])
    _quit(proc, lambda: log()[-2000:])
    bad = [l for l in log().splitlines()
           if re.search(r"\[(emerg|alert)\]", l)
           and "worker_connections are not enough" not in l]
    assert not bad, log()


def test_single_process_reload_old_cycle_freed(tmp_path):
    """master_process off, no listening socket, a group whose agent is
    down: after a reload nothing holds the old cycle open, so nginx
    frees its pool 30s later (ngx_clean_old_cycles).  The running
    config lives there: its conns' connect retry timers are cancelled
    and it is forgotten first, so neither a timer nor the graceful stop
    reaches the freed config"""
    root = str(tmp_path)
    conf = os.path.join(root, "nginx.conf")
    so = stacklib.MODULE_SO
    text = f"""
{"load_module " + so + ";" if so else ""}
error_log {root}/error.log notice;
pid {root}/nginx.pid;
worker_processes 1;
master_process off;
daemon off;
events {{ worker_connections 64; }}
http {{
    xngin_agent_group g1 {{ server {_dead_sock()}; }}
}}
"""
    with open(conf, "w") as f:
        f.write(text)

    def log():
        with open(os.path.join(root, "error.log"), errors="replace") as f:
            return f.read()[-3000:]

    proc = subprocess.Popen([stacklib.NGINX_BIN, "-c", conf, "-p", root],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        _until(lambda: os.path.exists(os.path.join(root, "nginx.pid")))
        _stays_up(proc, 1.5, log)
        proc.send_signal(signal.SIGHUP)
        _until(lambda: "reconfiguring" in log(), why=log)
        # the cleaner runs 30s after the reload; then a retry or two
        _stays_up(proc, 33, log)
        _quit(proc, log)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


@pytest.mark.skipif("ASAN_OPTIONS" in os.environ,
                    reason="the crash writes a sanitizer report")
@pytest.mark.skipif(not stacklib.MODULE_SO,
                    reason="a static module cannot be dropped")
@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "known limitation: with master_process off a reload that drops "
    "load_module of xngin runs no xngin code, yet nginx unmaps the "
    "xngin_stats zone the running config still counts into"))
def test_single_process_reload_module_dropped(stack):
    """master_process off: a reload to a config without the module.
    The running config's connect retries write gauges into the unmapped
    zone; documented in config-reference.md"""
    s, proc = _single_stack(stack)
    conf = f"""
error_log {s.root}/logs/error.log notice;
pid {s.root}/nginx.pid;
worker_processes 1;
master_process off;
daemon off;
events {{ worker_connections 64; }}
http {{
    access_log off;
    server {{ listen {s.listen_port}; location / {{ return 204; }} }}
}}
"""
    _single_reload(s, proc, conf)
    _stays_up(proc, 3.5, lambda: s.error_log()[-2000:])
    _quit(proc, lambda: s.error_log()[-2000:])


@pytest.mark.skipif("ASAN_OPTIONS" in os.environ,
                    reason="the unfixed crash writes a sanitizer report")
@pytest.mark.skipif(not stacklib.MODULE_SO,
                    reason="a static module cannot be replaced")
def test_single_process_reload_module_replaced(stack, tmp_path):
    """master_process off: a reload whose load_module points at a copy
    of the module under another filename.  What a second image means
    depends on the loader:

    - Mach-O binds symbols per-image (no data interposition): the new
      cycle really gets a second image — its ngx_http_xngin_running is
      empty and the zone tag differs, so the old zone would be unmapped
      under the live agent conns.  The reload is refused at parse time;
      the running config stays on the zone and keeps counting.

    - ELF resolves a second image's exported module object to the
      first definition (dlsym global-scope interposition): the new
      cycle's module array holds the RUNNING image's structs, its
      hooks are the running image's code and statics — so
      ngx_http_xngin_running is seen set, the detach fires as on any
      single-process reload, and the zone tag aliases to the same
      address.  A replacement is indistinguishable from a same-file
      reload — it commits and nothing crashes, even across a resize.
    """
    other = os.path.join(str(tmp_path), "ngx_http_xngin_module_next.so")
    shutil.copy(stacklib.MODULE_SO, other)

    s, proc = _single_stack(stack)
    assert not s.worker_pids()

    # a keepalive client connection of the old cycle
    kc = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    kc.connect()
    kc.auto_open = 0
    assert _kget(kc, "/kshed/1")[0] == 200
    st, body = _kget(kc, "/st")
    assert st == 200 and "stats" not in _group(json.loads(body), DEAD), body

    with open(s.conf) as f:
        conf = f.read()
    line = f"load_module {stacklib.MODULE_SO};"
    assert line in conf
    conf = conf.replace(line, f"load_module {other};", 1)
    _single_reload(s, proc, conf)

    if sys.platform == "darwin":
        _until(lambda: "cannot replace" in s.error_log(),
               why=lambda: s.error_log()[-2000:])
        expected_stats = None
    else:
        expected_stats = False

    # the old cycle's pings (one a second) and connect retries
    _stays_up(proc, 3.5, lambda: s.error_log()[-2000:])
    assert _kget(kc, "/kshed/2")[0] == 200
    st, body = _kget(kc, "/st")
    kc.close()
    doc = json.loads(body)
    if expected_stats is None:
        assert st == 200 \
            and all("stats" not in g for g in doc["groups"]), body
    else:
        assert st == 200 \
            and all(g["stats"] is False for g in doc["groups"]) \
            and all(a["stats"] is False
                    for g in doc["groups"] for a in g["agents"]), body
    _quit(proc, lambda: s.error_log()[-2000:])
    bad = [l for l in s.error_log().splitlines()
           if re.search(r"\[(emerg|alert)\]", l)
           and "cannot replace" not in l
           and "worker_connections are not enough" not in l]
    assert not bad, s.error_log()
