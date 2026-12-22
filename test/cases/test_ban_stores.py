"""Ban stores per kind: xngin_ip_bans / xngin_ja4_bans take off,
local[:N] (per worker, a count) or shared:name:size (a shm zone);
xngin_ban_zone name:size is shared:name:size on both kinds. An ip ban
keys on the binary address: any spelling of one address, IPv4-mapped
IPv6 included, matches the client. ttl 0 stores nothing; ENGINE_HELLO
offers PUSH only when a CONTROL op can take effect. Config errors are
in test_config_errors.py."""

import http.client
import os
import signal
import socket
import time
import zlib

import pytest

import stacklib
import xnap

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

# a ja4 key in a larger slab size than a short ja4 key or an ip key
JA4_LONG = "L" * 250


def _str(b):
    """the bytes of a STR/BIN value after its type tag"""
    return xnap.enc_varint(len(b)) + b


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


def test_local_cap_exact(stack):
    """local:5 keeps exactly five: five bans evict none, the one with
    the shortest ttl included"""
    flood = [_ban("127.0.0.1", 30)] + [_ban("10.0.0.%d" % i)
                                       for i in range(1, 5)]
    s = stack(agents_rules=[_rules(("/flood", flood))],
              main_extra="xngin_ip_bans local:5;", loglevel="info").start()
    assert s.request("/flood")[0] == 200
    s.wait_log('ban added for "10.0.0.4"', name="error.log")
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


def test_local_cap_per_kind(stack):
    """each kind counts against its own cap: ja4 local:1 does not cap
    the ip store"""
    flood = [_ban("127.0.0.1", 30)] + [_ban("10.0.0.%d" % i)
                                       for i in range(1, 6)]
    s = stack(agents_rules=[_rules(("/flood", flood))],
              main_extra="xngin_ip_bans local:1024; "
                         "xngin_ja4_bans local:1;",
              loglevel="info").start()
    assert s.request("/flood")[0] == 200
    s.wait_log('ban added for "10.0.0.5"', name="error.log")
    assert s.request("/")[0] == 403


def _refused(s):
    """the TLS handshake of a request is aborted"""
    try:
        s.request("/")
    except OSError:
        return True
    return False


@pytest.mark.parametrize("cap,banned", [(2, False), (3, True)])
def test_ja4_local_cap(stack, cap, banned):
    """ja4 local:N caps the ja4 store on its own (ip local:1 beside
    it): under local:2 two later ja4 bans evict the client's
    sooner-expiring one, under local:3 it stays and the handshake is
    aborted"""
    push = [{"op": "ban-ja4", "ja4": "$hello", "ttl": 30},
            {"op": "ban-ja4", "ja4": "t13d_other_1", "ttl": 60},
            {"op": "ban-ja4", "ja4": "t13d_other_2", "ttl": 60}, SENTINEL]
    s = stack(agents_rules=[_rules(("/banja4", push))], ssl=True,
              srv_extra="xngin_tls_inspect on;",
              main_extra=f"xngin_ja4_bans local:{cap}; "
                         "xngin_ip_bans local:1;",
              loglevel="info").start()
    assert s.request("/")[0] == 200
    hello = stacklib.wait_hello(s.agents[0])
    assert hello and hello.get("ja4"), hello
    assert s.request("/banja4")[0] == 200
    _wait_sentinel(s)
    assert _refused(s) == banned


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


def test_shared_zone_expires_other_kind(stack):
    """an ip ban added to a zone both kinds share reaps the expired ja4
    bans that fill it: it fits, nothing is dropped"""
    fill = [dict(op, ttl=1) for op in JA4_FILL]
    s = stack(agents_rules=[_rules(("/fill", fill),
                                   ("/banme", _ban("127.0.0.1")))],
              main_extra="xngin_ip_bans shared:b:80k; "
                         "xngin_ja4_bans shared:b:80k;").start()
    assert s.request("/fill")[0] == 200
    _applied(s)
    time.sleep(2.5)
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


def test_shared_store_full_evicts_until_fit(stack):
    """a full zone evicts more than one ban to fit a new one, within the
    bound: three long ja4 keys (the soonest to expire) share one page of
    their larger slab size, so the first short key with no room evicts
    all three before that page is free for it.  With one eviction per
    ban, two short keys would be dropped"""
    longs = [{"op": "ban-ja4", "ja4": "%d" % i + JA4_LONG[1:], "ttl": 60}
             for i in range(3)]
    fill = [{"op": "ban-ja4", "ja4": "s%05d" % i, "ttl": 600}
            for i in range(1000)]
    s = stack(agents_rules=[_rules(("/fill", longs + fill))],
              main_extra="xngin_ja4_bans shared:j:80k;",
              loglevel="info").start()
    assert s.request("/fill")[0] == 200
    s.wait_log('ban added for "s00999"', name="error.log")
    assert _dropped(s) == 0


EVICT_MAX = 4   # XNAP_BAN_EVICT_MAX


@pytest.mark.parametrize("ahead,banned", [(EVICT_MAX - 1, False),
                                          (EVICT_MAX, True)])
def test_shared_store_full_eviction_bound(stack, ahead, banned):
    """one ban of a size the zone has no room for evicts at most
    EVICT_MAX bans of its kind, then is dropped.  In a zone both kinds
    share, the ip bans hold every page, so no ja4 eviction frees room
    for a long ja4 key: with `ahead` short ja4 bans expiring before the
    client's, the client's ban is evicted only when ahead < EVICT_MAX"""
    push = ([{"op": "ban-ja4", "ja4": "s%05d" % i, "ttl": 30}
             for i in range(ahead)]
            + [{"op": "ban-ja4", "ja4": "$hello", "ttl": 60}]
            + [_ban("10.%d.%d.1" % (i // 250, i % 250), 600)
               for i in range(1000)]
            + [{"op": "ban-ja4", "ja4": JA4_LONG, "ttl": 600}])
    s = stack(agents_rules=[_rules(("/fill", push))], ssl=True,
              srv_extra="xngin_tls_inspect on;",
              main_extra="xngin_ban_zone b:80k;", loglevel="info").start()
    assert s.request("/")[0] == 200
    hello = stacklib.wait_hello(s.agents[0])
    assert hello and hello.get("ja4"), hello
    assert s.request("/fill")[0] == 200
    err = s.wait_log("ban store full", name="error.log")
    assert "ban store full" in err, err
    assert f'ban added for "{JA4_LONG}"' not in err
    assert _refused(s) == banned
    if not banned:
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


def test_shared_ban_size_change_clears(stack):
    """a reload that gives the zone another size starts it empty"""
    old = "xngin_ip_bans shared:bans:1m;"
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              main_extra=old).start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403

    _reload(s, old, "xngin_ip_bans shared:bans:2m;")
    assert s.request("/")[0] == 200


@pytest.mark.parametrize("main", [
    "xngin_ja4_bans shared:j:1m;",
    "xngin_ban_zone j:1m;",
], ids=["ja4-shared", "alias"])
def test_ja4_ban_shared_store(stack, main):
    """a ja4 ban in a shared store aborts the handshake (next to local
    ip bans, or in the alias zone) and still does after a reload"""
    s = stack(agents_rules=[_rules(("/banja4", {"op": "ban-ja4",
                                                "ja4": "$hello",
                                                "ttl": 60}))],
              ssl=True, srv_extra="xngin_tls_inspect on;",
              main_extra=main).start()
    assert s.request("/")[0] == 200
    hello = stacklib.wait_hello(s.agents[0])
    assert hello and hello.get("ja4"), hello
    assert s.request("/banja4")[0] == 200
    assert stacklib.poll(lambda: _refused(s), bool, 3)

    _reload(s, main, main + " ")
    assert _refused(s)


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


IP_FILL = [_ban("10.%d.%d.1" % (i // 250, i % 250), 600)
           for i in range(1000)]


@pytest.mark.parametrize("ip", ["off", "local", "shared:ipb:80k"])
def test_reload_reclaims_moved_ip(stack, ip):
    """ip and ja4 share zone b and ip bans fill it (a ja4 ban finds no
    room); a reload moves ip out of b: b's ip entries are freed, so the
    ja4 ban fits"""
    both = "xngin_ip_bans shared:b:80k; xngin_ja4_bans shared:b:80k;"
    s = stack(agents_rules=[_rules(("/fill", IP_FILL),
                                   ("/long", {"op": "ban-ja4",
                                              "ja4": JA4_LONG,
                                              "ttl": 600}))],
              main_extra=both, loglevel="info").start()
    assert s.request("/fill")[0] == 200
    s.wait_log('ban added for "10.3.249.1"', name="error.log")
    assert s.request("/long")[0] == 200
    _applied(s)
    _wait_dropped(s, 1)

    _reload(s, both, f"xngin_ip_bans {ip}; xngin_ja4_bans shared:b:80k;")
    assert s.request("/long")[0] == 200
    err = s.wait_log(f'ban added for "{JA4_LONG}"', name="error.log")
    assert f'ja4 ban added for "{JA4_LONG}"' in err


# ---- ip keys: the binary address ----

def _have_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as t:
            t.bind(("::1", 0))
        return True
    except OSError:
        return False


def _free_port_v6(addr, dual=False, tries=20):
    """stacklib.free_port_v6, skipping when IPv6 is off at run time"""
    try:
        p = stacklib.free_port_v6(addr, dual, tries)
    except OSError as e:
        pytest.skip(f"no IPv6 bind on {addr}: {e}")
    if p is None:
        pytest.skip(f"no port free on {addr} in {tries} tries")
    return p


def _status(data):
    return int(data.split(None, 2)[1]) if data else None


def _get(family, addr, path):
    """HTTP/1.1 GET over a socket of `family` to `addr`: the status"""
    with socket.socket(family, socket.SOCK_STREAM) as c:
        c.settimeout(5)
        c.connect(addr)
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: b.test\r\n"
                  "Connection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n" not in data:
            d = c.recv(65536)
            if not d:
                break
            data += d
    return _status(data)


def test_ip_ban_v4_mapped_spelling(stack):
    """a ban for ::ffff:127.0.0.1 is the ban of 127.0.0.1, and its
    "ban added" line shows that address"""
    s = stack(agents_rules=[_rules(("/ban", _ban("::ffff:127.0.0.1")))],
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0
    err = s.wait_log("ban added", name="error.log")
    added = [ln for ln in err.splitlines() if "ban added" in ln]
    assert len(added) == 1 and 'ip ban added for "127.0.0.1"' in added[0], \
        added


@pytest.mark.parametrize("ip,shown", [
    ("0.0.0.0", "0.0.0.0"),
    ("255.255.255.254", "255.255.255.254"),
    # 45 bytes, the longest text form
    ("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.254",
     "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"),
], ids=["zero", "high", "longest"])
def test_ip_ban_edge_addresses_stored(stack, ip, shown):
    """the edge addresses are addresses: stored, not dropped"""
    s = stack(agents_rules=[_rules(("/ban", _ban(ip)))],
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    err = s.wait_log(f'ip ban added for "{shown}"', name="error.log")
    assert f'ip ban added for "{shown}"' in err, err
    assert _dropped(s) == 0


# IPv6 addresses whose crc32 (the rbtree key of a 16-byte ip key) is
# 0x7f000001, the rbtree key of 127.0.0.1: one sorts below 127.0.0.1's
# bytes and one above, so a lookup takes each side of the tiebreak
CRC_TWINS = ["2001:db8::abcd:a1a0:9b2f", "fd00::abcd:56a2:442a"]


@pytest.mark.parametrize("twin", CRC_TWINS, ids=["below", "above"])
def test_ip_ban_crc_twin(stack, twin):
    """an IPv6 ban whose rbtree key equals 127.0.0.1's does not ban
    127.0.0.1; banning 127.0.0.1 next to it does"""
    b = socket.inet_pton(socket.AF_INET6, twin)
    assert zlib.crc32(b) == 0x7f000001 and b[:12] != bytes(10) + b"\xff" * 2
    s = stack(agents_rules=[_rules(("/twin", _ban(twin)),
                                   ("/banme", _ban("127.0.0.1")))]).start()
    assert s.request("/twin")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    assert s.request("/banme")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


def _typed_ip(tag, value, ttl=60):
    """a ban-ip whose ip entry has the value type `tag`"""
    return {"op": "ban-ip", "ttl": ttl,
            "raw_kv_hex": xnap.enc_kv("ip", xnap.Raw(tag, value)).hex()}


@pytest.mark.parametrize("op,shown", [
    (_typed_ip(xnap.VT_IPV4, bytes([127, 0, 0, 1])), "127.0.0.1"),
    (_typed_ip(xnap.VT_IPV6, bytes(10) + b"\xff\xff" + bytes([127, 0, 0, 1])),
     "127.0.0.1"),
], ids=["ipv4", "ipv6-mapped"])
def test_ip_ban_typed_address(stack, op, shown):
    """an ip sent as an IPV4 or IPV6 value is the address itself"""
    s = stack(agents_rules=[_rules(("/ban", op))], loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    err = s.wait_log("ban added", name="error.log")
    assert f'ip ban added for "{shown}"' in err, err
    assert _dropped(s) == 0


def test_ip_ban_ipv4_value_is_not_text(stack):
    """an IPV4 value whose bytes spell an address ("::12") bans the
    IPV4 address, not the text"""
    op = _typed_ip(xnap.VT_IPV4, b"::12")
    s = stack(agents_rules=[_rules(("/ban", op))], loglevel="info").start()
    assert s.request("/ban")[0] == 200
    err = s.wait_log("ban added", name="error.log")
    assert 'ip ban added for "58.58.49.50"' in err, err


@pytest.mark.parametrize("op", [
    _typed_ip(xnap.VT_BIN, _str(b"127.0.0.1")),
    _typed_ip(xnap.VT_INT64, b"\x02"),
], ids=["bin", "int"])
def test_ip_other_type_dropped(stack, op):
    """an ip of another type than STR, IPV4 or IPV6 is not an
    address, even when its bytes spell one"""
    s = stack(agents_rules=[_rules(("/ban", op))], loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    _wait_dropped(s, 1)
    err = s.wait_log("not stored: ip is not an address", name="error.log")
    assert "not stored: ip is not an address" in err, err


RA_LOG_FORMAT = "log_format ra '$uri $remote_addr';"
RA_LOG = "access_log logs/ra.log ra;"


def test_ip_ban_dual_stack_listener(stack):
    """a client at 127.0.0.1 on a dual-stack listener has the address
    ::ffff:127.0.0.1; a ban for 127.0.0.1 denies it there too"""
    if not socket.has_ipv6:
        pytest.skip("no IPv6 sockets on this host")
    p = _free_port_v6("::", dual=True)
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              srv_extra=f"listen [::]:{p} ipv6only=off;",
              main_extra=RA_LOG_FORMAT, loc_extra=RA_LOG).start()
    assert _get(socket.AF_INET, ("127.0.0.1", p), "/before") == 200
    log = s.wait_log("/before ", name="ra.log")
    assert "/before ::ffff:127.0.0.1" in log, \
        "setup: the listener does not see a v4-mapped address: " + log

    assert s.request("/ban")[0] == 200
    _applied(s)
    assert _get(socket.AF_INET, ("127.0.0.1", p), "/after") == 403
    assert s.request("/")[0] == 403


@pytest.mark.skipif(not _have_ipv6_loopback(), reason="no ::1 on this host")
def test_ip_ban_ipv6_long_spelling(stack):
    """a ban for 0:0:0:0:0:0:0:1 denies a client at ::1; a client at
    127.0.0.1 is not banned by it"""
    p6 = _free_port_v6("::1")
    s = stack(agents_rules=[_rules(("/ban", _ban("0:0:0:0:0:0:0:1")))],
              srv_extra=f"listen [::1]:{p6};").start()
    assert _get(socket.AF_INET6, ("::1", p6), "/before") == 200
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert _get(socket.AF_INET6, ("::1", p6), "/after") == 403
    assert s.request("/")[0] == 200
    assert _dropped(s) == 0


# each a spelling an agent might mean as 127.0.0.1 (or near it): none is
# an address, and storing any of them must not ban the test client
BAD_IPS = [
    ("127.0.0.1:80", "ip is not an address"),
    ("[::1]", "ip is not an address"),
    ("[::ffff:127.0.0.1]", "ip is not an address"),
    ("10.0.0.0/8", "ip is not an address"),
    ("127.0.0.1/32", "ip is not an address"),
    ("::1%lo", "ip is not an address"),
    ("localhost", "ip is not an address"),
    ("1.2.3", "ip is not an address"),
    ("127.1", "ip is not an address"),
    ("1.2.3.4.", "ip is not an address"),
    ("1.2.3.256", "ip is not an address"),
    ("1::2::3", "ip is not an address"),
    ("127.0.0.1 ", "ip is not an address"),
    # the parsers take a length: a NUL inside the value is no end of it
    ("127.0.0.1\x00x", "ip is not an address"),
    # nginx's parsers return 255.255.255.255 as their error value
    ("255.255.255.255", "ip is not an address"),
    ("::ffff:255.255.255.255", "ip is not an address"),
    ("1" * 300, "ip is not an address"),
    ("", "no ip"),
]


@pytest.mark.parametrize("ip,why", BAD_IPS,
                         ids=[f"bad{i}" for i in range(len(BAD_IPS))])
def test_ip_not_an_address_dropped(stack, ip, why):
    """an ip that is not a bare IPv4 or IPv6 address is not stored: it
    is counted in control_dropped and logged at info"""
    s = stack(agents_rules=[_rules(("/ban", _ban(ip)))],
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    _wait_dropped(s, 1)
    err = s.wait_log(f"not stored: {why}", name="error.log")
    lines = [ln for ln in err.splitlines() if "not stored" in ln]
    assert len(lines) == 1 and "[info]" in lines[0], lines
    assert f"not stored: {why}" in lines[0], lines[0]
    assert "ban added" not in err


@pytest.mark.parametrize("op,why", [
    ({"op": "ban-ip", "ttl": 60}, "no ip"),
    ({"op": "ban-ja4", "ttl": 60}, "no ja4"),
    ({"op": "ban-ja4", "ja4": "", "ttl": 60}, "no ja4"),
], ids=["ip-absent", "ja4-absent", "ja4-empty"])
def test_ban_without_key_dropped(stack, op, why):
    """a ban with no key is counted and logged at info"""
    s = stack(agents_rules=[_rules(("/ban", op))], loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    _wait_dropped(s, 1)
    err = s.wait_log(f"not stored: {why}", name="error.log")
    assert any("[info]" in ln and f"not stored: {why}" in ln
               for ln in err.splitlines()), err


def test_unix_listener_never_ip_banned(stack, tmp_path):
    """a client on a `listen unix:` server has no IP address: an ip
    ban never applies to it"""
    usock = stacklib.unix_listen_path(tmp_path)
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              srv_extra=f"listen unix:{usock};").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _get(socket.AF_UNIX, usock, "/u") == 200


# ---- ttl 0, PUSH advertisement, the JA4 hello gate ----

# the last op of a push: its "ban added" line shows the engine read
# every op before it
SENTINEL = _ban("10.9.9.9")


def _wait_sentinel(s):
    err = s.wait_log('ban added for "10.9.9.9"', name="error.log")
    assert 'ban added for "10.9.9.9"' in err, err
    return err


def test_ttl0_fresh_key_stores_nothing(stack):
    """ttl 0 on a key with no ban stores nothing: the client is not
    banned, nothing logs it as added and it is not a drop"""
    s = stack(agents_rules=[_rules(("/ban", [_ban("127.0.0.1", 0),
                                             SENTINEL]))],
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    err = _wait_sentinel(s)
    assert s.request("/")[0] == 200
    added = [ln for ln in err.splitlines() if "ban added" in ln]
    assert len(added) == 1, added
    assert _dropped(s) == 0


def test_ttl0_keeps_existing_ban(stack):
    """ttl 0 is not an unban: a live ban keeps its expiry"""
    s = stack(agents_rules=[_rules(("/ban", [_ban("127.0.0.1", 60),
                                             _ban("127.0.0.1", 0),
                                             SENTINEL]))],
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _wait_sentinel(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


def _typed_ttl(tag, value, ip="127.0.0.1"):
    """a ban-ip whose ttl entry has the value type `tag`"""
    return {"op": "ban-ip", "ip": ip,
            "raw_kv_hex": xnap.enc_kv("ttl", xnap.Raw(tag, value)).hex()}


@pytest.mark.parametrize("op", [
    _typed_ttl(xnap.VT_INT64, b"\x78"),          # 60, the zigzag 120
    _typed_ttl(xnap.VT_STR, _str(b"60")),
    _typed_ttl(xnap.VT_STRLIST, b"\x01\x01a"),
], ids=["int64", "str", "strlist"])
def test_ttl_not_unsigned_dropped(stack, op):
    """a ttl of a type other than UINT32/UINT64 is not read as some
    number: the ban is not stored, it is counted and logged at info"""
    s = stack(agents_rules=[_rules(("/ban", op))], loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 200
    _wait_dropped(s, 1)
    err = s.wait_log("not stored: ttl is not an unsigned integer",
                     name="error.log")
    assert any("[info]" in ln and "ttl is not an unsigned integer" in ln
               for ln in err.splitlines()), err
    assert "ban added" not in err


def test_ttl_uint64_stored(stack):
    """a UINT64 ttl is read like a UINT32 one"""
    op = _typed_ttl(xnap.VT_UINT64, b"\x3c")
    s = stack(agents_rules=[_rules(("/ban", op))]).start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


@pytest.mark.parametrize("main,op,why", [
    ("xngin_ip_bans off;", _ban("127.0.0.1", 0), "ip bans are off"),
    ("", _ban("localhost", 0), "ip is not an address"),
    ("xngin_ip_bans off;", _typed_ttl(xnap.VT_STR, _str(b"x"), "localhost"),
     "ip bans are off"),
    ("", _typed_ttl(xnap.VT_STR, _str(b"x"), "localhost"),
     "ip is not an address"),
], ids=["off-ttl0", "bad-ip-ttl0", "off-bad-ttl", "bad-ip-bad-ttl"])
def test_drop_order(stack, main, op, why):
    """the drop cases apply in the order SPEC §4.6 gives: a ban of an
    off kind or with a bad ip is a drop even with ttl 0 or a bad ttl,
    and is reported for the first case that applies"""
    s = stack(agents_rules=[_rules(("/ban", op))], main_extra=main,
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    _wait_dropped(s, 1)
    err = s.wait_log(why, name="error.log")
    lines = [ln for ln in err.splitlines() if "CONTROL op" in ln]
    assert len(lines) == 1 and why in lines[0], lines


def test_shorter_reban_does_not_shorten(stack):
    """a re-ban with a shorter ttl keeps the longer expiry"""
    s = stack(agents_rules=[_rules(("/ban", [_ban("127.0.0.1", 60),
                                             _ban("127.0.0.1", 1),
                                             SENTINEL]))],
              loglevel="info").start()
    assert s.request("/ban")[0] == 200
    _wait_sentinel(s)
    time.sleep(2.5)
    assert s.request("/")[0] == 403



@pytest.mark.parametrize("ttls", [
    (900, 300, 800, 400, 700, 500, 600),
    (300, 900, 400, 800, 500, 600, 700),
    (900, 800, 700, 600, 500, 400, 300),
    (300, 400, 500, 600, 700, 800, 900),
], ids=["near-tail", "near-head", "falling", "rising"])
@pytest.mark.parametrize("extra,banned", [(2, True), (3, False)])
def test_eviction_order_any_insert_order(stack, ttls, extra, banned):
    """bans pushed in any order of expiry are evicted soonest first: the
    client's (ttl 500) is third of the seven, so a full store keeps it
    over two more bans and loses it to the third"""
    push = [_ban("127.0.0.1" if t == 500 else "10.0.0.%d" % (t // 100), t)
            for t in ttls]
    push += [_ban("10.0.1.%d" % i, 2000) for i in range(1, extra + 1)]
    s = stack(agents_rules=[_rules(("/ban", push))],
              main_extra="xngin_ip_bans local:7;", loglevel="info").start()
    assert s.request("/ban")[0] == 200
    last = f'ban added for "10.0.1.{extra}"'
    assert last in s.wait_log(last, name="error.log")
    assert s.request("/")[0] == (403 if banned else 200)


def test_reban_without_later_expiry_keeps_place(stack):
    """a re-ban that does not extend the ban leaves its place among the
    bans of the same expiry: the client's, pushed first, is still the
    first one evicted"""
    s = stack(agents_rules=[_rules(("/ban", [_ban("127.0.0.1", 600),
                                             _ban("10.0.0.1", 600),
                                             _ban("127.0.0.1", 599),
                                             _ban("10.0.0.2", 900)]))],
              main_extra="xngin_ip_bans local:2;", loglevel="info").start()
    assert s.request("/ban")[0] == 200
    last = 'ban added for "10.0.0.2"'
    assert last in s.wait_log(last, name="error.log")
    assert s.request("/")[0] == 200


def test_longer_reban_moves_back(stack):
    """a re-ban that extends the ban moves it behind the bans that now
    expire sooner: the other one is evicted"""
    s = stack(agents_rules=[_rules(("/ban", [_ban("127.0.0.1", 300),
                                             _ban("10.0.0.1", 600),
                                             _ban("127.0.0.1", 900),
                                             _ban("10.0.0.2", 900)]))],
              main_extra="xngin_ip_bans local:2;", loglevel="info").start()
    assert s.request("/ban")[0] == 200
    last = 'ban added for "10.0.0.2"'
    assert last in s.wait_log(last, name="error.log")
    assert s.request("/")[0] == 403


def _caps(s):
    s.request("/")
    st = stacklib.poll(s.agents[0].stats, lambda x: x["engine_hello"], 5)
    assert st["engine_hello"], st
    return st["engine_hello"].get("capabilities", 0)


BOTH_OFF = "xngin_ip_bans off; xngin_ja4_bans off;"


@pytest.mark.parametrize("main,push", [
    (BOTH_OFF, False),
    ("xngin_ip_bans off;", True),
    ("xngin_ja4_bans off;", True),
    (BOTH_OFF + " xngin_cache_zone vc:1m;", True),
    ("", True),
], ids=["both-off", "ip-off", "ja4-off", "both-off-cache", "default"])
def test_push_advertised(stack, main, push):
    """ENGINE_HELLO advertises PUSH unless no CONTROL op could take
    effect: both ban kinds off and no verdict cache for cache-drop"""
    s = stack(agents_rules=[ALLOW], main_extra=main).start()
    caps = _caps(s)
    assert bool(caps & 0x10) == push, hex(caps)
    assert caps & 0x0f == 0x0f, hex(caps)


def test_control_without_push_still_read(stack):
    """a CONTROL frame sent although PUSH is not advertised is read and
    its op dropped; the conn keeps serving"""
    s = stack(agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
              main_extra=BOTH_OFF).start()
    assert not _caps(s) & 0x10
    time.sleep(0.7)             # every conn's hello in the stats flush
    hellos = s.agents[0].stats()["hellos"]
    assert s.request("/ban")[0] == 200
    _wait_dropped(s, 1)
    # a request through the agent after the drop: its verdict comes
    # back, and over a window past a stats flush (0.5 s) no conn of
    # the engine has said hello again
    assert s.request("/")[0] == 200
    stats = s.agents[0].stats
    got = stacklib.poll(lambda: stats()["hellos"], lambda h: h != hellos,
                        1.5)
    assert got == hellos, "conn was dropped"
    assert stats()["notifies"] >= 2


JA4_HDR = "add_header x-ja4 $xngin_ja4 always;"


def test_ja4_bans_off_ja4_still_emitted(stack):
    """with ja4 bans off and no tls_deny, TLS requests succeed and JA4
    still reaches the agent and $xngin_ja4"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;",
              loc_extra=JA4_HDR, main_extra="xngin_ja4_bans off;").start()
    st, hdrs, _ = s.request("/")
    assert st == 200
    hello = stacklib.wait_hello(s.agents[0])
    assert hello and hello.get("ja4"), hello
    assert hdrs.get("x-ja4") == hello["ja4"], (hdrs, hello)


EAGER = "xngin: ja4 computed at hello time"


@pytest.mark.skipif(not stacklib.HAVE_DEBUG,
                    reason="needs a --with-debug build")
@pytest.mark.parametrize("main,srv,eager", [
    ("", "", True),
    ("xngin_ja4_bans off;", "", False),
    ("xngin_ja4_bans off;",
     "xngin_tls_deny t13d0000h2_000000000000_000000000000;", True),
], ids=["bans-on", "bans-off", "bans-off-deny"])
def test_ja4_hello_gate(stack, main, srv, eager):
    """the hello callback computes JA4 only when a hello-time check
    needs it: a reachable group while ja4 bans are on, or a tls_deny
    list. Otherwise JA4 waits for its first read"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on; " + srv,
              loc_extra=JA4_HDR, main_extra=main,
              loglevel="debug").start()
    st, hdrs, _ = s.request("/")
    assert st == 200
    assert hdrs.get("x-ja4"), hdrs
    # the callback ran before the response: its line is in the log
    assert (EAGER in s.error_log()) == eager, eager


# ---- master_process off: ban stores across a reload ----
#
# After a single-process reload the process keeps serving the old
# cycle's connections (with its agent conns), and cannot open new
# ones: every request after the reload goes over a connection opened
# before it, to a location that answers without an upstream. Such a
# request runs on the old config, but a CONTROL and the request's ip
# ban check both use the store of the current cycle's (new) config.

NO_UPSTREAM = """
        location /e/ {
            xngin_enable on; xngin_group waf; xngin_fail close;
            empty_gif;
        }
"""

class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.upath = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(self.upath)


def _kget(conn, path):
    conn.request("GET", path)
    r = conn.getresponse()
    r.read()
    return r.status


def _single(stack, **kw):
    """the stack with master_process off and daemon off: its nginx
    Popen is the serving process"""
    s = stack(loc_blocks=NO_UPSTREAM, **kw)
    with open(s.conf) as f:
        conf = f.read()
    with open(s.conf, "w") as f:
        f.write(conf.replace("master_process on;", "master_process off;")
                    .replace("daemon on;", "daemon off;"))
    s.start()
    proc = s.procs[-1]
    assert proc.poll() is None and proc.pid == s.master_pid()
    return s, proc


def _single_reload(s, proc, old_main, new_main):
    with open(s.conf) as f:
        conf = f.read()
    assert old_main in conf
    with open(s.conf, "w") as f:
        f.write(conf.replace(old_main, new_main))
    proc.send_signal(signal.SIGHUP)
    got = stacklib.poll(s.error_log, lambda e: "reconfiguring" in e, 10)
    assert "reconfiguring" in got, got[-2000:]


def _accepted(listen_port, peer_port):
    """the server side of 127.0.0.1:peer_port -> listen_port has left
    the accept queue: /proc/net/tcp shows inode 0 until accept()"""
    want = (f":{listen_port:04X}", f":{peer_port:04X}")
    with open("/proc/net/tcp") as f:
        for ln in f.read().splitlines()[1:]:
            col = ln.split()
            if col[1].endswith(want[0]) and col[2].endswith(want[1]):
                return col[9] != "0"
    return False


def _keepalive(s):
    """a client conn nginx has accepted: connect() returns once the
    kernel completes the handshake, and a conn still in the accept
    queue at a master_process off reload is accepted by the new cycle,
    which has no connections to give it (stock nginx logs "worker_connections
    are not enough" into the fd its old error log left free).  Linux
    only: elsewhere the wait is skipped"""
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    c.connect()
    c.auto_open = 0
    port = c.sock.getsockname()[1]
    assert not os.path.exists("/proc/net/tcp") or stacklib.poll(lambda: _accepted(s.listen_port, port),
                         lambda v: v, 5), "nginx never accepted the conn"
    return c


def test_single_process_reload_lowers_local_cap(stack, tmp_path):
    """master_process off: a reload from local:5 to local:2 keeps the
    store, and the next ban evicts down to the new cap, not just one
    entry: 127.0.0.1, the second soonest to expire, goes too"""
    usock = stacklib.unix_listen_path(tmp_path)
    flood = [_ban("10.0.0.1", 20), _ban("127.0.0.1", 30)] + \
        [_ban("10.0.0.%d" % i) for i in range(2, 5)]
    s, proc = _single(stack,
                      agents_rules=[_rules(("/flood", flood),
                                           ("/e/more", _ban("10.0.0.9")))],
                      main_extra="xngin_ip_bans local:5;",
                      srv_extra=f"listen unix:{usock};", loglevel="info")
    assert s.request("/flood")[0] == 200
    s.wait_log('ban added for "10.0.0.4"', name="error.log")
    assert s.request("/")[0] == 403

    # the pusher on the unix listener is never ip-banned
    pusher = _UnixHTTP(usock)
    pusher.connect()
    pusher.auto_open = 0
    assert _kget(pusher, "/e/u") == 200
    client = _keepalive(s)

    _single_reload(s, proc, "xngin_ip_bans local:5;",
                   "xngin_ip_bans local:2;")
    assert _kget(pusher, "/e/more") == 200
    s.wait_log('ban added for "10.0.0.9"', name="error.log")
    assert _kget(client, "/e/x") == 200
    assert proc.poll() is None, s.error_log()[-2000:]


def test_single_process_reload_frees_local_store(stack):
    """master_process off: a reload that turns ip bans off frees the
    local ip store, so a later reload back to local cannot bring its
    bans back; a request of the old config is not banned"""
    s, proc = _single(stack,
                      agents_rules=[_rules(("/ban", _ban("127.0.0.1")))],
                      main_extra="xngin_ip_bans local;", loglevel="notice")
    assert s.request("/ban")[0] == 200
    assert stacklib.poll(lambda: s.request("/")[0], lambda v: v == 403,
                         5) == 403
    client = _keepalive(s)

    _single_reload(s, proc, "xngin_ip_bans local;", "xngin_ip_bans off;")
    assert _kget(client, "/e/x") == 200
    assert proc.poll() is None, s.error_log()[-2000:]


@pytest.mark.parametrize("old_main,new_main", [
    ("xngin_ip_bans shared:b:80k;", "xngin_ip_bans local;"),
    ("xngin_ip_bans shared:b:80k;", "xngin_ip_bans off;"),
    ("xngin_ip_bans shared:b:80k;", "xngin_ip_bans shared:b:160k;"),
    ("xngin_ban_zone b:80k;", "xngin_ban_zone b:160k;"),
])
def test_single_process_reload_leaves_shared_zone(stack, tmp_path,
                                                  old_main, new_main):
    """master_process off: a reload that moves ip bans out of a shared
    zone (to local, off, or a resized zone) unmaps the old zone. A
    request on a conn of the old config checks the current config's
    store, which is empty, instead of reading the unmapped zone; a ban
    pushed after the reload binds that request too"""
    usock = stacklib.unix_listen_path(tmp_path)
    s, proc = _single(stack,
                      agents_rules=[_rules(("/ban", _ban("127.0.0.1")),
                                           ("/e/more",
                                            _ban("127.0.0.1")))],
                      main_extra=old_main,
                      srv_extra=f"listen unix:{usock};", loglevel="info")
    assert s.request("/ban")[0] == 200
    assert stacklib.poll(lambda: s.request("/")[0], lambda v: v == 403,
                         5) == 403

    # the pusher on the unix listener is never ip-banned
    pusher = _UnixHTTP(usock)
    pusher.connect()
    pusher.auto_open = 0
    assert _kget(pusher, "/e/u") == 200
    client = _keepalive(s)

    _single_reload(s, proc, old_main, new_main)
    assert _kget(client, "/e/x") == 200
    assert proc.poll() is None, s.error_log()[-2000:]

    assert _kget(pusher, "/e/more") == 200
    off = new_main.endswith("off;")
    if off:
        assert "ip bans are off" in s.wait_log("ip bans are off",
                                               name="error.log")
    want = 200 if off else 403
    assert stacklib.poll(lambda: _kget(client, "/e/y"),
                         lambda v: v == want, 5) == want
    assert proc.poll() is None, s.error_log()[-2000:]
