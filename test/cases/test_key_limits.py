"""The 256-byte limits on names the shared stores keep: an
xngin_agent_group name over 256 bytes fails `nginx -t`; a ban-ja4
CONTROL whose key is over 256 bytes is dropped, counted in
control_dropped and logged at info, and so is a ban-ip whose ip (over
256 bytes or not) is not an address."""

import pytest

import stacklib

KB_LOG_FORMAT = "log_format kb '$uri $status cache=$xngin_cache';"
KB_LOG = "access_log logs/kb.log kb;"
ALLOW = {"default": {"action": "allow"}, "rules": []}


@pytest.mark.parametrize("glen,ok", [(256, True), (257, False)])
def test_group_name_limit_at_config(stack, glen, ok):
    s = stack(agents_rules=[ALLOW], extra_groups={"g" * glen: [0]},
              loc_group=f"xngin_group {'g' * glen};")
    rc, err = s.nginx_t()
    if ok:
        assert rc == 0, err
        return
    assert rc != 0, err
    assert "[emerg]" in err, err
    assert ("xngin_agent_group name is 257 bytes long, over the limit "
            "of 256" in err), err


CACHE_RULES = {"default": {"action": "allow", "cache_ttl": 60}, "rules": [
    {"match": {"uri_contains": "/drop"}, "verdict": {"action": "allow"},
     "behavior": {"control": {"op": "cache-drop", "key": "/c"}}}]}


def _caches(s, n):
    log = s.wait_log(lambda t: len(stacklib.uri_lines(t, "/c")) >= n,
                     name="kb.log")
    return [ln.split("cache=")[1] for ln in stacklib.uri_lines(log, "/c")]


def test_group_name_at_limit_caches_and_drops(stack):
    """a 256-byte group name: its verdicts are served from the cache,
    and a cache-drop from its agent evicts them"""
    group = "g" * 256
    s = stack(agents_rules=[CACHE_RULES], extra_groups={group: [0]},
              loc_group=f"xngin_group {group};",
              loc_extra="xngin_cache_key $uri; " + KB_LOG,
              main_extra="xngin_cache_zone vc:1m;\n" + KB_LOG_FORMAT
              ).start()
    assert s.request("/c")[0] == 200
    n0 = s.agents[0].fresh_stats()["notifies"]
    assert s.request("/c")[0] == 200
    assert s.agents[0].fresh_stats()["notifies"] == n0
    assert _caches(s, 2) == ["miss", "hit"]
    # the CONTROL follows /drop's verdict on the one agent conn: /sync's
    # verdict comes after it, so the drop is applied by then
    for path in ("/drop", "/sync", "/c"):
        assert s.request(path)[0] == 200
    assert _caches(s, 3) == ["miss", "hit", "miss"]


def _control_dropped(s):
    return sum(g.get("control_dropped", 0)
               for g in s.status().get("groups", []))


# (op, key field, a key that is stored, how its "ban added" line shows
# it, why the 257-byte key is dropped)
KEY_CASES = [
    ("ban-ip", "ip", "0:0:0:0:0:0:0:1", "::1", "ip is not an address"),
    ("ban-ja4", "ja4", "1" * 256, "1" * 256, "ja4 over 256 bytes"),
]


@pytest.mark.parametrize("op,field,ok,shown,why", KEY_CASES,
                         ids=["ip", "ja4"])
def test_ban_key_over_limit_dropped_and_logged(stack, op, field, ok, shown,
                                               why):
    """a 257-byte key is dropped: control_dropped goes up by one and
    error.log has an info line naming why; a 256-byte ja4 is stored,
    and an ip is logged in its canonical form"""
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ctl"}, "verdict": {"action": "allow"},
         "behavior": {"control": [
             {"op": op, field: ok, "ttl": 60},
             {"op": op, field: "2" * 257, "ttl": 60},
             # an unknown op is logged: once its line is there, the
             # bans before it on the same conn have been handled
             {"op": "x-sync-probe"}]}}]}
    s = stack(agents_rules=[r], loglevel="info").start()
    dropped0 = _control_dropped(s)
    assert s.request("/ctl")[0] == 200
    probe = 'unknown CONTROL op "x-sync-probe"'
    err = s.wait_log(probe, name="error.log")
    assert probe in err, "the CONTROL frames were not handled"
    assert _control_dropped(s) - dropped0 == 1
    lines = [ln for ln in err.splitlines() if "not stored" in ln]
    assert len(lines) == 1, lines
    assert "[info]" in lines[0], lines[0]
    assert f"not stored: {why}" in lines[0], lines[0]
    assert f'{field} ban added for "{shown}"' in err
    assert "2" * 257 not in err.replace(lines[0], "")


def test_info_drop_leaves_warn_drop_logged(stack):
    """error_log at warn: a dropped oversized key (an info line, not
    written) does not use up the second's log slot, so a drop over
    control_rate right after it is still logged"""
    r = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ctl"}, "verdict": {"action": "allow"},
         "behavior": {"control": [
             {"op": "ban-ip", "ip": "2" * 257, "ttl": 60},
             {"op": "x-sync-probe"},
             {"op": "x-sync-probe"}]}}]}
    s = stack(agents_rules=[r], group_extra="control_rate 2;").start()
    dropped0 = _control_dropped(s)
    assert s.request("/ctl")[0] == 200
    want = _wait_dropped(s, dropped0 + 2)
    assert want == dropped0 + 2
    err = s.wait_log("over control_rate", name="error.log")
    assert "over control_rate" in err, err
    assert "not stored" not in err, err


def _wait_dropped(s, n):
    return stacklib.poll(lambda: _control_dropped(s), lambda v: v >= n, 3.0)
