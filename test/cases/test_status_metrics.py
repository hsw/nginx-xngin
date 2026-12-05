"""Instance-wide xngin_status counters (the xngin_stats shm zone): every
worker reports the same group counters, and a reload keeps them by
group name."""

import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.request

import pytest

import stacklib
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


def _get(s, path):
    # urllib: a new connection (new source port) per request
    with urllib.request.urlopen(
            f"http://127.0.0.1:{s.mport}{path}", timeout=5) as r:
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
