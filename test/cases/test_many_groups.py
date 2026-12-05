"""More than four xngin_agent_group blocks.

The group table grows as blocks are parsed; anything that kept the
address of a group parsed earlier (an agent's group) must still see the
live group once the table has grown. Eight groups (waf, g1..g7), one
server{} parsed between group blocks that names groups on both sides of
it, request steps on the 3rd, 6th and 7th group and a response group on
the 8th. Each step group has an agent of its own with its own verdict,
so a step that ran on the wrong group shows in the status code.
"""

import os
import signal
import time
import urllib.error
import urllib.request

import stacklib
from stacklib import free_port

HELLO_DELAY = 2.0


def _deny(uri, status):
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": uri},
                       "verdict": {"action": "deny", "status": status,
                                   "reason": f"deny-{status}"}}]}


ALLOW = {"default": {"action": "allow"}, "rules": []}
G2 = _deny("/g2", 410)
G5 = dict(_deny("/blocked", 403), hello_delay=HELLO_DELAY)
G6 = _deny("/blocked", 409)
G7 = {"default": {"action": "allow"}, "rules": [],
      "res_rules": [{"match": {"uri_contains": "/resp-deny"},
                     "verdict": {"action": "deny", "status": 451,
                                 "reason": "resp"}}]}


def _wait(pred, deadline=3.0):
    end = time.time() + deadline
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


def _group(name, addr):
    return (f"\n    xngin_agent_group {name} {{\n"
            f"        server {addr};\n        keepalive 1;\n    }}\n")


def _mid(port, path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}",
                                    timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def _held(s, name):
    return next(g for g in s.status()["groups"] if g["name"] == name)["held"]


def test_seven_groups(stack):
    mid_port = free_port()
    # agents: 0 allow (g1, g3, g4: an allow there would pass /blocked),
    # 1 -> g2, 2 -> g5, 3 -> g6, 4 -> g7 (response)
    s = stack(agents_rules=[ALLOW, G2, G5, G6, G7],
              main_extra="#MANY_GROUPS#",
              loc_group="xngin_group g5;",
              loc_extra="xngin_response on; xngin_response_group g7;",
              timeout="5s")
    a = [x.addr for x in s.agents]
    mid = f"""
    server {{
        listen {mid_port};
        location / {{
            xngin_enable on;
            xngin_group g2;
            xngin_group g6;
            xngin_timeout 5s;
            xngin_fail close;
            proxy_pass http://backend;
        }}
    }}
"""
    groups = (_group("g1", a[0]) + _group("g2", a[1]) + _group("g3", a[0])
              + mid
              + _group("g4", a[0]) + _group("g5", a[2])
              + _group("g6", a[3]) + _group("g7", a[4]))
    # the agents' addresses are only known once the Stack exists
    with open(s.conf) as f:
        conf = f.read()
    with open(s.conf, "w") as f:
        f.write(conf.replace("#MANY_GROUPS#", groups))
    s.start()

    names = [g["name"] for g in s.status()["groups"]]
    assert names == ["waf", "g1", "g2", "g3", "g4", "g5", "g6", "g7"], names

    # request step on the 6th group, response group on the 8th
    assert s.request("/ok")[0] == 200
    assert s.request("/blocked")[0] == 403
    assert s.request("/resp-deny")[0] == 451
    assert _wait(lambda: s.agents[2].stats().get("notifies", 0) >= 3)
    assert _wait(lambda: s.agents[4].stats().get("res_notifies", 0) >= 1)

    # the server parsed between group blocks: steps on the 3rd (parsed
    # before it) and the 7th group (parsed after it)
    assert _mid(mid_port, "/ok") == 200
    assert _mid(mid_port, "/g2") == 410
    assert _mid(mid_port, "/blocked") == 409

    # reload: the new worker's g5 conn answers HELLO late; a request
    # held on the 6th group is woken by that HELLO
    old = s.worker_pids()
    os.kill(s.master_pid(), signal.SIGHUP)
    assert stacklib.wait_gone(old, HELLO_DELAY - 0.5), "old worker lives"
    t0 = time.monotonic()
    assert s.request("/blocked")[0] == 403
    assert time.monotonic() - t0 > 0.2, "request was not held"
    assert _held(s, "g5") == 1
    assert s.request("/resp-deny")[0] == 451
    assert _mid(mid_port, "/blocked") == 409

    assert "exited on signal" not in s.error_log()
