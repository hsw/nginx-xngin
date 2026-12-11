"""Ban stores per kind: xngin_ip_bans / xngin_ja4_bans take off,
local[:N] (per worker, a count) or shared:name:size (a shm zone);
xngin_ban_zone name:size is shared:name:size on both kinds. Config
errors are in test_config_errors.py."""

import os
import signal
import time

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _ban(ip, ttl=60):
    return {"op": "ban-ip", "ip": ip, "ttl": ttl}


def _rules(*pairs):
    """allow everything; a request whose uri contains `match` pushes
    the CONTROL ops `ops` with its verdict"""
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": m}, "verdict": {"action": "allow"},
         "behavior": {"control": ops}} for m, ops in pairs]}


# ja4 keys long enough that 400 of them fill an 80k zone
JA4_FILL = [{"op": "ban-ja4", "ja4": "t13d%04d" % i + "x" * 240,
             "ttl": 600} for i in range(400)]


def _dropped(s):
    return s.status()["groups"][0].get("control_dropped", 0)


def _wait_dropped(s, n):
    got = stacklib.poll(lambda: _dropped(s), lambda v: v >= n, 5)
    assert got == n, got


def _applied(s):
    """a request whose verdict follows every CONTROL frame the agent
    sent before it: the engine applies them in order as it reads them,
    so the store is final once this returns"""
    s.request("/sync")


def _reload(s, old_main, new_main):
    """rewrite the stack's main_extra and SIGHUP the master; returns
    once the new workers serve and the old ones exited"""
    with open(s.conf) as f:
        conf = f.read()
    assert old_main in conf
    old = s.worker_pids()
    with open(s.conf, "w") as f:
        f.write(conf.replace(old_main, new_main))
    os.kill(s.master_pid(), signal.SIGHUP)
    pids = stacklib.poll(s.worker_pids, lambda p: p and p.isdisjoint(old),
                         10)
    assert pids and pids.isdisjoint(old), "reload did not take"
    assert stacklib.wait_gone(old, 10), "old workers did not exit"
    s.wait_agents()
    assert "[emerg]" not in s.error_log()


def test_ip_bans_off(stack):
    """xngin_ip_bans off: a ban-ip is not applied, it is counted and
    logged at warn"""
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              main_extra="xngin_ip_bans off;").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    _wait_dropped(s, 1)
    log = s.error_log()
    assert any("[warn]" in ln and "ip bans are off" in ln
               for ln in log.splitlines()), log


def test_ja4_bans_off(stack):
    """xngin_ja4_bans off: a ban-ja4 is not applied, the handshake
    still completes; ip bans keep working"""
    ja4_ban = {"op": "ban-ja4", "ja4": "$hello", "ttl": 60}
    s = stack(agents_rules=[_rules(("/banja4", ja4_ban),
                                   ("/banip", _ban("127.0.0.1")))],
              ssl=True, srv_extra="xngin_tls_inspect on;",
              main_extra="xngin_ja4_bans off;").start()
    assert s.request("/")[0] == 200
    assert s.request("/banja4")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    _wait_dropped(s, 1)
    log = s.error_log()
    assert any("[warn]" in ln and "ja4 bans are off" in ln
               for ln in log.splitlines()), log
    assert s.request("/banip")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403


def test_local_cap(stack):
    """local:5 keeps five bans per worker: a sixth evicts the soonest
    to expire, and the newest ban still applies"""
    flood = [_ban("127.0.0.1", 30)] + [_ban("10.0.0.%d" % i)
                                       for i in range(1, 6)]
    s = stack(agents_rules=[_rules(("/flood", flood),
                                   ("/banme", _ban("127.0.0.1")))],
              main_extra="xngin_ip_bans local:5;").start()
    assert s.request("/flood")[0] == 200
    # 127.0.0.1 had the shortest ttl: the fifth 10.x ban evicts it.
    # Polled: a request read between the burst's frames may still meet
    # the ban, and a banned request sends no NOTIFY to wait behind
    st = stacklib.poll(lambda: s.request("/")[0], lambda v: v == 200, 5)
    assert st == 200
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


def test_local_default_cap_keeps_more(stack):
    """the same pushes under the default local store (1024): nothing
    is evicted, the short ban still applies"""
    flood = [_ban("127.0.0.1", 30)] + [_ban("10.0.0.%d" % i)
                                       for i in range(1, 6)]
    s = stack(agents_rules=[_rules(("/flood", flood))]).start()
    assert s.request("/flood")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403


def test_separate_zones_isolate_kinds(stack):
    """an 80k ja4 zone full of long keys does not keep an ip ban out
    of its own zone: nothing is dropped"""
    s = stack(agents_rules=[_rules(("/fill", JA4_FILL),
                                   ("/banme", _ban("127.0.0.1")))],
              main_extra="xngin_ip_bans shared:ipb:80k; "
                         "xngin_ja4_bans shared:j4b:80k;").start()
    assert s.request("/fill")[0] == 200
    _applied(s)
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


def test_same_zone_shares_pool(stack):
    """both kinds naming one zone share its pool (as xngin_ban_zone
    does): long ja4 keys leave no page for the ip ban, which is
    dropped and counted"""
    s = stack(agents_rules=[_rules(("/fill", JA4_FILL),
                                   ("/banme", _ban("127.0.0.1")))],
              main_extra="xngin_ip_bans shared:b:80k; "
                         "xngin_ja4_bans shared:b:80k;").start()
    assert s.request("/fill")[0] == 200
    _applied(s)
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    _wait_dropped(s, 1)


def test_alias_ban_zone_shared(stack):
    """xngin_ban_zone still declares one shared store for both kinds"""
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              main_extra="xngin_ban_zone bans:1m;").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403


def test_shared_ban_survives_reload(stack):
    """a shared ban outlives a reload with the zone's name and size
    unchanged, also one from the alias to xngin_ip_bans"""
    alias = "xngin_ban_zone bans:1m;"
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              main_extra=alias).start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403

    _reload(s, alias, alias + " ")
    assert s.request("/")[0] == 403

    _reload(s, alias + " ", "xngin_ip_bans shared:bans:1m;")
    assert s.request("/")[0] == 403


def test_local_ban_lost_on_reload(stack):
    """a local ban lives in the worker: the workers a reload starts
    have none"""
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              main_extra="xngin_ip_bans local;").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403

    _reload(s, "xngin_ip_bans local;", "xngin_ip_bans local:1024;")
    assert s.request("/")[0] == 200


@pytest.mark.parametrize("ja4", ["off", "shared:j4b:80k"])
def test_reload_reclaims_moved_kind(stack, ja4):
    """ip and ja4 share zone b and ja4 bans fill it; a reload moves ja4
    out of b (off or its own zone): b's live ja4 entries are freed, so
    an ip ban fits again"""
    both = "xngin_ip_bans shared:b:80k; xngin_ja4_bans shared:b:80k;"
    s = stack(agents_rules=[_rules(("/fill", JA4_FILL),
                                   ("/banme", _ban("127.0.0.1")))],
              main_extra=both).start()
    assert s.request("/fill")[0] == 200
    _applied(s)
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200, "the ip ban fit before the reload"
    _wait_dropped(s, 1)

    _reload(s, both, f"xngin_ip_bans shared:b:80k; xngin_ja4_bans {ja4};")
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
