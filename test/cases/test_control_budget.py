"""CONTROL ops from an agent: a per-conn budget bounds how many are
applied per second, and bans that are not stored (over the budget, or
no room in the ban store) are counted and logged."""

import json
import subprocess
import time

import pytest

import stacklib

STATUS = "location = /status { xngin_status; }"
BUDGET = 4096      # control_rate in the budget test


def _group(s):
    st, _, body = s.request("/status")
    assert st == 200, st
    return json.loads(body)["groups"][0]


def _drop_lines(s):
    return [ln for ln in s.error_log().splitlines()
            if "CONTROL ops dropped" in ln]


def _wait(pred, timeout, what):
    deadline = time.monotonic() + timeout
    while True:
        v = pred()
        if v:
            return v
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.05)


def test_control_flood_over_budget_dropped_and_counted(stack):
    """An agent pushing three seconds' worth of bans at once: the ops
    over the per-second budget are dropped, counted in xngin_status and
    logged at most once a second; a ban pushed in a later second still
    applies."""
    flood = [{"op": "ban-ip",
              "ip": "10.%d.%d.%d" % (i >> 16, (i >> 8) & 0xff, i & 0xff),
              "ttl": 60}
             for i in range(3 * BUDGET)]
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/flood"},
         "verdict": {"action": "allow"},
         # once: encoding the flood can outlast a verdict timeout,
         # and the NOTIFY the engine then sends again must not bring
         # a second burst
         "behavior": {"control": flood, "control_once": True}},
        {"match": {"uri_contains": "/banme"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    # the stub encodes 3 * BUDGET ops before it sends the verdict: a
    # timeout of its own, well past that under a loaded host
    s = stack(agents_rules=[rules], loc_blocks=STATUS, timeout="5s",
              group_extra=f"control_rate {BUDGET};").start()
    assert s.request("/flood")[0] == 200
    # the burst follows /flood's verdict on the one agent conn: a later
    # request's verdict comes after all of it, and nginx applies CONTROL
    # frames in order as it reads them, so the count is final then
    assert s.request("/after")[0] == 200
    st = s.agents[0].fresh_stats()
    assert st["conns"] == 1 and st["controls"] == 3 * BUDGET, st
    g = _group(s)
    assert BUDGET <= g.get("control_dropped", 0) <= 2 * BUDGET, g
    lines = _drop_lines(s)
    assert 1 <= len(lines) <= 3, lines
    time.sleep(1.1)        # a new budget second
    assert s.request("/banme")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 403


def test_control_ban_store_full_drop_counted(stack):
    """A ban zone filled by long ban-ja4 keys has no slab page left for
    a short ban-ip entry, and there is no ip ban to evict for it: that
    ban is dropped. It must be counted and logged, not lost
    silently."""
    fill = [{"op": "ban-ja4", "ja4": "t13d%04d" % i + "x" * 240,
             "ttl": 600}
            for i in range(400)]
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/fill"},
         "verdict": {"action": "allow"},
         "behavior": {"control": fill}},
        {"match": {"uri_contains": "/banme"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    s = stack(agents_rules=[rules], loc_blocks=STATUS,
              main_extra="xngin_ban_zone bans:80k;").start()
    assert s.request("/fill")[0] == 200
    time.sleep(0.5)
    assert s.request("/banme")[0] == 200
    time.sleep(0.3)
    assert s.request("/")[0] == 200, "the ban was stored"
    g = _wait(lambda: (lambda g: g if g.get("control_dropped", 0) >= 1
                       else None)(_group(s)), 5, "control_dropped >= 1")
    assert g["control_dropped"] == 1, g
    assert _drop_lines(s), "no log line for the dropped ban"


def test_control_flood_unlimited_by_default(stack):
    """Without control_rate every CONTROL op of a burst is applied:
    nothing is dropped and nothing logged."""
    n = 3 * BUDGET
    flood = [{"op": "ban-ip",
              "ip": "10.%d.%d.%d" % (i >> 16, (i >> 8) & 0xff, i & 0xff),
              "ttl": 60}
             for i in range(n - 1)]
    flood.append({"op": "ban-ip", "ip": "127.0.0.1", "ttl": 60})
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/flood"},
         "verdict": {"action": "allow"},
         "behavior": {"control": flood, "control_once": True}}]}
    # a timeout past the flood's encoding, see the budget test
    s = stack(agents_rules=[rules], loc_blocks=STATUS,
              timeout="5s").start()
    assert s.request("/flood")[0] == 200
    # the last op of the burst bans this client
    _wait(lambda: s.request("/")[0] == 403, 5, "the burst's last ban")
    assert _group(s).get("control_dropped", 0) == 0
    assert _drop_lines(s) == []


@pytest.mark.parametrize("value,ok", [("off", True), ("1", True),
                                      ("0", False), ("x", False)])
def test_control_rate_values(stack, value, ok):
    s = stack(agents_rules=[{"default": {"action": "allow"}}],
              group_extra=f"control_rate {value};")
    out = subprocess.run([stacklib.NGINX_BIN, "-t", "-c", s.conf,
                          "-p", s.root], capture_output=True, text=True,
                         timeout=10)
    assert (out.returncode == 0) == ok, out.stderr
    if not ok:
        assert "invalid control_rate" in out.stderr, out.stderr


def _entry(name, tag, value):
    """one KV entry with its value bytes as given"""
    return (bytes([len(name)]) + name.encode() + bytes([tag]) + value)


def _ban_rules(raw):
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/banme"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "raw_kv_hex": raw.hex()}}}]}


def test_control_reserved_type_entry_skipped(stack):
    """A CONTROL entry of a reserved value type (SPEC §2.2) is skipped,
    even under a known name: a reserved-type `ttl` leaves the ban its
    default TTL instead of 0 (a ban that expires at once)."""
    s = stack(agents_rules=[_ban_rules(_entry("ttl", 0x0d, b"\x00"))],
              loc_blocks=STATUS).start()
    assert s.request("/banme")[0] == 200
    _wait(lambda: s.request("/")[0] == 403, 3, "the ban applied")
    g = _group(s)
    assert g.get("control_dropped", 0) == 0, g


def test_control_malformed_dropped_whole(stack):
    """A CONTROL with an entry that does not decode is dropped as a
    whole: the ban before the bad entry is not applied, the drop is
    counted in control_dropped and logged."""
    # a STR whose length runs past the frame end
    bad = _entry("x", 0x09, b"\x32ab")
    s = stack(agents_rules=[_ban_rules(bad)],
              loc_blocks=STATUS).start()
    assert s.request("/banme")[0] == 200
    g = _wait(lambda: (lambda g: g if g.get("control_dropped", 0) >= 1
                       else None)(_group(s)), 5, "control_dropped >= 1")
    assert g["control_dropped"] == 1, g
    assert s.request("/")[0] == 200, "the malformed CONTROL's ban applied"
    assert any("does not decode" in ln for ln in _drop_lines(s)), \
        s.error_log()
