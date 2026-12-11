"""Ban stores per kind: xngin_ip_bans / xngin_ja4_bans take off,
local[:N] (per worker, a count) or shared:name:size (a shm zone);
xngin_ban_zone name:size is shared:name:size on both kinds. An ip ban
keys on the binary address: any spelling of one address, IPv4-mapped
IPv6 included, matches the client. ttl 0 stores nothing; ENGINE_HELLO
offers PUSH only when a CONTROL op can take effect. Config errors are
in test_config_errors.py."""

import errno
import hashlib
import os
import signal
import socket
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


# ---- ip keys: the binary address ----

def _have_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as t:
            t.bind(("::1", 0))
        return True
    except OSError:
        return False


def _free_port_dual(tries=20):
    """a port from the run's pool that a dual-stack [::] socket can
    bind too: the pool probes IPv4 only (and holds its port, so the
    probe needs SO_REUSEADDR, as nginx sets it)"""
    for _ in range(tries):
        p = stacklib.free_port()
        try:
            with socket.socket(socket.AF_INET6) as t:
                t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                t.bind(("::", p))
            return p
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    pytest.skip(f"no dual-stack port free in {tries} tries")


def _free_port_v6(tries=20):
    """a port from the run's pool that is also free on ::1"""
    for _ in range(tries):
        p = stacklib.free_port()
        try:
            with socket.socket(socket.AF_INET6) as t:
                t.bind(("::1", p))
            return p
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    pytest.skip(f"no port free on ::1 in {tries} tries")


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


def _unix_listen_path(tmp_path):
    """a `listen unix:` path under tmp_path while it fits sun_path,
    else in /tmp like the harness's own sockets"""
    p = os.path.join(str(tmp_path), "u.sock")
    if len(p) >= 100:
        tag = hashlib.sha1(str(tmp_path).encode()).hexdigest()[:12]
        p = f"/tmp/xngin-{os.getpid()}-{tag}-u.sock"
    try:
        os.unlink(p)
    except OSError:
        pass
    return p


def test_ip_ban_v4_mapped_spelling(stack):
    """a ban for ::ffff:127.0.0.1 is the ban of 127.0.0.1"""
    s = stack(agents_rules=[_rules(("/ban", _ban("::ffff:127.0.0.1")))]
              ).start()
    assert s.request("/ban")[0] == 200
    _applied(s)
    assert s.request("/")[0] == 403
    assert _dropped(s) == 0


RA_LOG_FORMAT = "log_format ra '$uri $remote_addr';"
RA_LOG = "access_log logs/ra.log ra;"


def test_ip_ban_dual_stack_listener(stack):
    """a client at 127.0.0.1 on a dual-stack listener has the address
    ::ffff:127.0.0.1; a ban for 127.0.0.1 denies it there too"""
    if not socket.has_ipv6:
        pytest.skip("no IPv6 sockets on this host")
    p = _free_port_dual()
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
    p6 = _free_port_v6()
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
    ("0127.0.0.1", "ip is not an address"),
    ("127.0.0.1 ", "ip is not an address"),
    # inet_pton reads a C string: the NUL must not end the text early
    ("127.0.0.1\x00x", "ip is not an address"),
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
    usock = _unix_listen_path(tmp_path)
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
    time.sleep(0.7)             # the stub's stats flush every 0.5 s
    hellos = s.agents[0].stats()["hellos"]
    assert s.request("/ban")[0] == 200
    _applied(s)
    _wait_dropped(s, 1)
    assert s.request("/")[0] == 200
    time.sleep(0.7)             # the stub's stats flush every 0.5 s
    assert s.agents[0].stats()["hellos"] == hellos, "conn was dropped"


JA4_HDR = "add_header x-ja4 $xngin_ja4 always;"


def _wait_hello(agent):
    return stacklib.poll(lambda: agent.stats().get("hello"), bool, 3.0)


def test_ja4_bans_off_ja4_still_emitted(stack):
    """with ja4 bans off and no tls_deny, TLS requests succeed and JA4
    still reaches the agent and $xngin_ja4"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;",
              loc_extra=JA4_HDR, main_extra="xngin_ja4_bans off;").start()
    st, hdrs, _ = s.request("/")
    assert st == 200
    hello = _wait_hello(s.agents[0])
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
