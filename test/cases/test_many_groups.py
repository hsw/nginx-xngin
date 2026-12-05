"""More than four xngin_agent_group blocks.

The group table grows as blocks are parsed; anything that kept the
address of a group parsed earlier (an agent's group, a location step,
the response group) must still see the live group once the table has
grown. Seven groups, one server{} parsed between group blocks, a
request step on the 5th and 6th group and a response group on the 7th.
"""

import time
import urllib.error
import urllib.request

from stacklib import free_port

ALLOW = {"default": {"action": "allow"}, "rules": []}
DENY_BLOCKED = {"default": {"action": "allow"},
                "rules": [{"match": {"uri_contains": "/blocked"},
                           "verdict": {"action": "deny", "status": 403,
                                       "reason": "step"}}]}
RESP = {"default": {"action": "allow"}, "rules": [],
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


def test_seven_groups(stack):
    mid_port = free_port()
    holder = {}

    def main_extra():
        a = holder["agents"]
        mid = f"""
    server {{
        listen {mid_port};
        location / {{
            xngin_enable on;
            xngin_group g2;
            xngin_group g6;
            xngin_timeout 2s;
            xngin_fail close;
            proxy_pass http://backend;
        }}
    }}
"""
        return (_group("g1", a[0]) + _group("g2", a[0]) + _group("g3", a[0])
                + mid
                + _group("g4", a[1]) + _group("g5", a[1])
                + _group("g6", a[1]) + _group("g7", a[2]))

    # the agents' addresses are only known once the Stack exists: build
    # it with a placeholder, then rewrite the config before start()
    s = stack(agents_rules=[ALLOW, DENY_BLOCKED, RESP],
              main_extra="#MANY_GROUPS#",
              loc_group="xngin_group g5;",
              loc_extra="xngin_response on; xngin_response_group g7;",
              timeout="2s")
    holder["agents"] = [x.addr for x in s.agents]
    with open(s.conf) as f:
        conf = f.read()
    with open(s.conf, "w") as f:
        f.write(conf.replace("#MANY_GROUPS#", main_extra()))
    s.wait_addrs.update(holder["agents"])
    s.start()

    names = [g["name"] for g in s.status()["groups"]]
    assert names == ["waf", "g1", "g2", "g3", "g4", "g5", "g6", "g7"], names

    # request step on the 5th group, response group on the 7th
    st, _, _ = s.request("/ok")
    assert st == 200
    st, _, _ = s.request("/blocked")
    assert st == 403
    st, _, _ = s.request("/resp-deny")
    assert st == 451
    # the stub refreshes its stats file every 0.5s
    assert _wait(lambda: s.agents[1].stats().get("notifies", 0) >= 3)
    assert _wait(lambda: s.agents[2].stats().get("res_notifies", 0) >= 1)

    # a location parsed between group blocks: steps on the 2nd and 6th
    url = f"http://127.0.0.1:{mid_port}"
    with urllib.request.urlopen(url + "/ok", timeout=5) as r:
        assert r.status == 200
    try:
        urllib.request.urlopen(url + "/blocked", timeout=5)
        raise AssertionError("/blocked passed the 6th group")
    except urllib.error.HTTPError as e:
        assert e.code == 403

    assert "exited on signal" not in s.error_log()
