"""CONTROL peer-down / peer-up: an agent group that lists an upstream in
`upstream_control` takes one of its servers out of rotation for a ttl
(default 30 s, max 86400) and lifts it again. The upstream needs a
`zone`, so the mark reaches every worker. Only the module's own marks
are ever lifted: a server that is `down` in the configuration is not
marked and stays down. A reload starts with no marks. Config errors
are checked here too: they depend on the zone module."""

import collections
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import stacklib
import xnap

pytestmark = pytest.mark.skipif(
    not stacklib.HAVE_UPSTREAM_ZONE,
    reason="nginx built without the upstream zone module")

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _rules(*pairs):
    """allow everything; a request whose uri contains `match` pushes
    the CONTROL ops `ops` with its verdict"""
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": m}, "verdict": {"action": "allow"},
         "behavior": {"control": ops}} for m, ops in pairs]}


class _Backend:
    """an HTTP server answering every request with its tag"""

    def __init__(self, tag):
        self.tag = tag.encode()
        tag_ = self.tag

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("content-length", str(len(tag_)))
                self.end_headers()
                self.wfile.write(tag_)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()

    def addr(self):
        return f"127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def backends():
    made = []

    def make(*tags):
        for t in tags:
            made.append(_Backend(t))
        return made[-len(tags):]

    yield make
    for b in made:
        b.close()


def _down(srv, **kw):
    return dict({"op": "peer-down", "upstream": "pool", "server": srv}, **kw)


def _up(srv):
    return {"op": "peer-up", "upstream": "pool", "server": srv}


def _pool(stack, backends, rules, up_extra=("", ""), workers=1,
          upstream_control="upstream_control pool;", b1_text=None, **kw):
    """a stack with `upstream pool` (zone, two backends) behind
    `location /peer/` (no xngin), the group allowed to control it;
    `b1_text(b1)` is b1's server text, its address by default.
    Returns (stack, [backend 1, backend 2])"""
    b1, b2 = backends("b1", "b2")
    t1 = b1_text(b1) if b1_text else b1.addr()
    main_extra = (f"upstream pool {{ zone pool 128k; "
                  f"server {t1}{up_extra[0]}; "
                  f"server {b2.addr()}{up_extra[1]}; }}")
    s = stack(agents_rules=[rules(b1, b2) if callable(rules) else rules],
              main_extra=main_extra, workers=workers,
              loc_blocks="location /peer/ { xngin_enable off; "
                         "proxy_pass http://pool; }",
              group_extra=upstream_control, **kw)
    return s, [b1, b2]


def _tags(s, n=24):
    got = collections.Counter()
    for _ in range(n):
        st, _, body = s.request("/peer/x")
        got[body.decode() if st == 200 else st] += 1
    return got


def _only(s, tag, timeout=8):
    """polled until n requests all reach `tag`: a push reaches the
    other workers once its frame is applied"""
    got = stacklib.poll(lambda: _tags(s), lambda c: set(c) == {tag}, timeout)
    assert set(got) == {tag}, got


def _both(s, timeout=8):
    got = stacklib.poll(lambda: _tags(s), lambda c: set(c) == {"b1", "b2"},
                        timeout)
    assert set(got) == {"b1", "b2"}, got


def _dropped(s):
    return s.status()["groups"][0].get("control_dropped", 0)


@pytest.mark.skipif(sys.platform != "linux",
                    reason="worker_processes > 1 needs reuseport (Linux)")
def test_peer_down_routes_away_in_every_worker(stack, backends):
    """peer-down reaches all workers through the upstream's zone: every
    request, on any worker, goes to the other server"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr(), ttl=600)])),
        workers=2)
    s.start()
    assert set(_tags(s)) == {"b1", "b2"}
    assert s.request("/down")[0] == 200
    _only(s, "b2")
    # the whole burst, not a lucky one: both workers keep it
    assert _tags(s, 60) == {"b2": 60}


def test_peer_down_expires(stack, backends):
    """a mark lasts its ttl: the server is back within a second after"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr(), ttl=2)])),
        loglevel="info")
    s.start()
    assert s.request("/down")[0] == 200
    _only(s, "b2", 2)
    t0 = time.monotonic()
    _both(s, 8)
    assert time.monotonic() - t0 < 5
    log = s.error_log()
    assert "back up (mark expired)" in log, log


def test_peer_up_lifts_early(stack, backends):
    """peer-up lifts a mark before its ttl; a peer-up for a server with
    no mark is no error and no drop"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr(), ttl=600)]),
                              ("/up", [_up(b1.addr())]),
                              ("/noop", [_up(b2.addr())])))
    s.start()
    assert s.request("/noop")[0] == 200
    assert s.request("/down")[0] == 200
    _only(s, "b2")
    assert s.request("/up")[0] == 200
    _both(s)
    assert s.request("/up")[0] == 200       # nothing marked any more
    assert _dropped(s) == 0


def _localhost(b):
    return f"localhost:{b.port}"


@pytest.mark.parametrize("down_name,up_name", [
    (_localhost, lambda b: b.addr()),
    (lambda b: b.addr(), _localhost)])
def test_peer_up_lifts_other_spelling(stack, backends, down_name, up_name):
    """b1 is `server localhost:<port>`: its text and the address it
    resolved to both name it, and a peer-up under either spelling lifts
    a mark taken under the other. (localhost may resolve to ::1 too:
    that peer refuses connections and nginx moves on, b1 or not.)"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(down_name(b1), ttl=600)]),
                              ("/up", [_up(up_name(b1))])),
        b1_text=_localhost)
    s.start()
    assert s.request("/down")[0] == 200
    _only(s, "b2")
    assert s.request("/up")[0] == 200
    _both(s)
    assert _dropped(s) == 0


def test_alias_marks_hold_each_other(stack, backends):
    """a server held down by a mark under one spelling takes a second
    mark under the other (no drop): the shorter one's expiry leaves the
    server down while the longer holds, and a peer-up lifts both"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(
            ("/long", [_down(_localhost(b1), ttl=600)]),
            ("/short", [_down(b1.addr(), ttl=1)]),
            ("/up", [_up(_localhost(b1))])),
        b1_text=_localhost, loglevel="info")
    s.start()
    assert s.request("/long")[0] == 200
    _only(s, "b2")
    assert s.request("/short")[0] == 200
    stacklib.poll(s.error_log, lambda t: "back up (mark expired)" in t, 6)
    assert _tags(s) == {"b2": 24}
    assert s.request("/up")[0] == 200
    _both(s)
    assert _dropped(s) == 0


def test_remark_never_shortens(stack, backends):
    """a second peer-down with a shorter ttl keeps the longer expiry"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/long", [_down(b1.addr(), ttl=600)]),
                              ("/short", [_down(b1.addr(), ttl=1)])))
    s.start()
    assert s.request("/long")[0] == 200
    _only(s, "b2")
    assert s.request("/short")[0] == 200
    time.sleep(3)
    assert _tags(s) == {"b2": 24}
    assert _dropped(s) == 0


def test_ttl_zero_stores_nothing(stack, backends):
    """ttl 0: no mark, both servers keep serving, and no drop; an op
    that fails the checks is still dropped with ttl 0"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr(), ttl=0)]),
                              ("/bad", [_down("127.0.0.1:1", ttl=0)])))
    s.start()
    assert s.request("/down")[0] == 200
    s.request("/sync")
    assert set(_tags(s)) == {"b1", "b2"}
    assert _dropped(s) == 0
    assert s.request("/bad")[0] == 200
    stacklib.poll(lambda: _dropped(s), lambda n: n >= 1, 5)
    assert _dropped(s) == 1


def test_default_ttl_is_30s(stack, backends):
    """no ttl: the mark lasts 30 s"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr())])),
        loglevel="info")
    s.start()
    assert s.request("/down")[0] == 200
    log = stacklib.poll(s.error_log, lambda t: "marked down" in t, 5)
    assert "(ttl 30)" in log, log


def test_config_down_server_is_never_touched(stack, backends):
    """a server that is down in the configuration is not marked (the op
    is dropped), and a peer-up does not bring it up"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down2", [_down(b2.addr(), ttl=600)]),
                              ("/zero2", [_down(b2.addr(), ttl=0)]),
                              ("/up2", [_up(b2.addr())])),
        up_extra=("", " down"), loglevel="info")
    s.start()
    assert _tags(s) == {"b1": 24}
    assert s.request("/down2")[0] == 200
    stacklib.poll(lambda: _dropped(s), lambda n: n >= 1, 5)
    assert _dropped(s) == 1
    log = s.error_log()
    assert "already down" in log, log
    assert s.request("/zero2")[0] == 200     # ttl 0 is checked too
    stacklib.poll(lambda: _dropped(s), lambda n: n >= 2, 5)
    assert _dropped(s) == 2
    assert s.request("/up2")[0] == 200
    s.request("/sync")
    assert _tags(s) == {"b1": 24}
    assert _dropped(s) == 2


def test_upstream_not_in_upstream_control(stack, backends):
    """an upstream the group does not list is refused (warn) and
    counted; the listed one is untouched"""
    other = {"op": "peer-down", "upstream": "other", "server": "x:1",
             "ttl": 60}
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/other", [other])),
        loglevel="info")
    s.start()
    assert s.request("/other")[0] == 200
    stacklib.poll(lambda: _dropped(s), lambda n: n >= 1, 5)
    assert _dropped(s) == 1
    assert "upstream_control" in s.error_log()
    assert set(_tags(s)) == {"b1", "b2"}


def test_unknown_server_and_bad_fields(stack, backends):
    """a server the upstream does not have, a missing upstream or
    server, and a ttl that is not UINT32/UINT64 are each dropped and
    counted; nothing is marked"""
    ops = [_down("127.0.0.1:1", ttl=60),
           {"op": "peer-down", "server": "127.0.0.1:1"},
           {"op": "peer-down", "upstream": "pool"},
           {"op": "peer-down", "upstream": "pool", "server": "",
            "ttl": 60}]
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(
            ("/bad", ops),
            ("/signed", [{"op": "peer-down", "upstream": "pool",
                          "server": b1.addr(),
                          # INT32 5: a signed ttl drops the op
                          "raw_kv_hex": "0374746c030a"}])),
        loglevel="info")
    s.start()
    assert s.request("/bad")[0] == 200
    stacklib.poll(lambda: _dropped(s), lambda n: n >= 4, 5)
    assert _dropped(s) == 4
    assert s.request("/signed")[0] == 200
    stacklib.poll(lambda: _dropped(s), lambda n: n >= 5, 5)
    assert _dropped(s) == 5
    assert set(_tags(s)) == {"b1", "b2"}


def test_backup_server_can_be_marked(stack, backends):
    """a `backup` server is a peer of its own list: a mark takes it out
    of the failover too"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/markp", [_down(b1.addr(), ttl=600)]),
                              ("/markb", [_down(b2.addr(), ttl=600)])),
        up_extra=("", " backup"))
    s.start()
    assert _tags(s) == {"b1": 24}
    assert s.request("/markb")[0] == 200
    s.request("/sync")
    # primary alive, backup marked: the primary serves as before
    assert _tags(s) == {"b1": 24}
    assert s.request("/markp")[0] == 200
    got = stacklib.poll(lambda: _tags(s), lambda c: set(c) == {502}, 5)
    assert set(got) == {502}, got


def test_all_servers_down_is_502(stack, backends):
    """with every server marked nginx answers its usual 502"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr(), ttl=600),
                                         _down(b2.addr(), ttl=600)])))
    s.start()
    assert s.request("/down")[0] == 200
    got = stacklib.poll(lambda: _tags(s, 4), lambda c: set(c) == {502}, 5)
    assert set(got) == {502}, got


def test_reload_clears_marks(stack, backends):
    """nginx rebuilds the peers from the config on a reload, and the
    module's marks go with them"""
    s, (b1, b2) = _pool(
        stack, backends,
        lambda b1, b2: _rules(("/down", [_down(b1.addr(), ttl=600)])))
    s.start()
    assert s.request("/down")[0] == 200
    _only(s, "b2")
    old = s.worker_pids()
    os.kill(s.master_pid(), signal.SIGHUP)
    pids = stacklib.poll(s.worker_pids, lambda p: p and p.isdisjoint(old),
                         10)
    assert pids and pids.isdisjoint(old), "reload did not take"
    assert stacklib.wait_gone(old, 10), "old workers did not exit"
    s.wait_agents()
    _both(s)
    assert "[emerg]" not in s.error_log()


def test_mark_store_full(stack, backends):
    """1024 live marks fill the store: a further one is dropped (warn)
    and counted, the marks held stay"""
    n = 1030
    srvs = [f"10.1.{i // 250}.{i % 250 + 1}:80" for i in range(n)]
    ops = [{"op": "peer-down", "upstream": "big", "server": a, "ttl": 600}
           for a in srvs]
    s = stack(agents_rules=[_rules(("/fill", ops))],
              main_extra="upstream big { zone big 8m; "
                         + " ".join(f"server {a};" for a in srvs) + " }",
              group_extra="upstream_control big;", loglevel="info")
    s.start()
    assert s.request("/fill")[0] == 200
    stacklib.poll(lambda: _dropped(s), lambda v: v >= n - 1024, 15)
    assert _dropped(s) == n - 1024
    log = s.error_log()
    assert "no room for the mark" in log, log


# ---- configuration

def _fails(s, msg):
    rc, err = s.nginx_t()
    assert rc == 1, err
    assert any(msg in ln for ln in err.splitlines() if "[emerg]" in ln), err


def test_conf_unknown_upstream(stack):
    s = stack(agents_rules=[ALLOW], group_extra="upstream_control nosuch;")
    _fails(s, 'upstream "nosuch", which is not defined')


def test_conf_upstream_without_zone(stack):
    s = stack(agents_rules=[ALLOW],
              main_extra="upstream nz { server 127.0.0.1:1; }",
              group_extra="upstream_control nz;")
    _fails(s, 'upstream "nz", which has no "zone"')


def test_conf_upstream_twice(stack):
    s = stack(agents_rules=[ALLOW],
              main_extra="upstream z { zone z 128k; server 127.0.0.1:1; }",
              group_extra="upstream_control z z;")
    _fails(s, "names an upstream twice")


@pytest.mark.skipif(stacklib.IS_FREENGINX,
                    reason="freenginx has no service= servers")
def test_conf_upstream_with_service(stack):
    """a service= server's peers are named by their SRV targets, which
    no agent can know: such an upstream is refused"""
    s = stack(agents_rules=[ALLOW],
              main_extra="resolver 127.0.0.1; upstream sv { zone sv 128k; "
                         "server backends.example.com service=_http._tcp "
                         "resolve; }",
              group_extra="upstream_control sv;")
    _fails(s, 'server "backends.example.com" uses "service="')


def test_conf_accepted_and_push_offered(stack):
    """a valid list passes nginx -t, and the engine offers PUSH to the
    agent although both ban kinds are off and there is no cache zone"""
    s = stack(agents_rules=[ALLOW],
              main_extra="upstream z { zone z 128k; server 127.0.0.1:1; } "
                         "xngin_ip_bans off; xngin_ja4_bans off;",
              group_extra="upstream_control z;")
    rc, err = s.nginx_t()
    assert rc == 0, err
    s.start()
    s.request("/")
    st = stacklib.poll(s.agents[0].stats, lambda x: x["engine_hello"], 5)
    assert st["engine_hello"], st
    assert st["engine_hello"].get("capabilities", 0) & xnap.CAP_PUSH, st
