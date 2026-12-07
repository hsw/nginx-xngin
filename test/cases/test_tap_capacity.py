"""How many async response taps a worker keeps open at once, and what an
open tap costs.

A tap holds a stream slot from the response header to LAST. Each conn's
stream table is sized from its max_streams (no fixed cap); ENGINE_HELLO
advertises that max_streams; an idle tap holds the pkt class for the
body bytes it has staged, or with a declared length for the declared
rest of the frame; xngin_tap_timeout ends a slow tap.

GateRig keeps many responses open at once: an asyncio backend sends the
head and the first body bytes, then waits for release(); asyncio clients
read whole responses. One event loop in a thread serves both."""

import asyncio
import os
import sys
import threading
import time

import pytest

try:
    import resource
except ImportError:         # not POSIX
    resource = None

from resp_tap_util import Backend, group_stat, wait_stats

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _loc(port, extra, path="/t/"):
    return (f"location {path} {{ xngin_group waf; {extra} "
            f"proxy_pass http://127.0.0.1:{port}; }}\n"
            "location = /status { xngin_status; }\n")


def _wait(pred, timeout, what):
    end = time.monotonic() + timeout
    while True:
        v = pred()
        if v:
            return v
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.1)


def _streams(g):
    return sum(c["streams"] for a in g["agents"] for c in a["conns"])


class GateRig:
    """backend + clients on one asyncio loop.  A request whose path holds
    "/hold" or "/early" gets its head and the first `first` body bytes,
    then waits for release(); any other path gets its whole body.  A
    client counts in `got_first` once it has read `seen` body bytes."""

    def __init__(self, body, first=100, seen=None, chunked=False):
        self.body = body
        self.first = first
        self.chunked = chunked
        self.seen = first if seen is None else seen
        self.waiting = 0            # responses parked at the gate
        self.got_first = 0          # clients that read `seen` bytes
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.port = self._run(self._start())

    def _run(self, coro, timeout=10):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(
            timeout)

    async def _start(self):
        self.gate = asyncio.Event()
        self.srv = await asyncio.start_server(self._serve, "127.0.0.1", 0,
                                              backlog=4096)
        return self.srv.sockets[0].getsockname()[1]

    async def _serve(self, r, w):
        try:
            line = await r.readuntil(b"\r\n")
            await r.readuntil(b"\r\n\r\n")
            gated = b"/hold" in line or b"/early" in line
            if self.chunked:
                head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n")

                def part(b, end):
                    return (b"%x\r\n%s\r\n" % (len(b), b)
                            + (b"0\r\n\r\n" if end else b""))
            else:
                head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                        b"Content-Length: %d\r\nConnection: close\r\n\r\n"
                        % len(self.body))

                def part(b, end):
                    return b
            if gated:
                # one write: nginx reads the first bytes with the header
                w.write(head + part(self.body[:self.first], False))
                await w.drain()
                self.waiting += 1
                await self.gate.wait()
                w.write(part(self.body[self.first:], True))
            else:
                w.write(head + part(self.body, True))
            await w.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()

    def release(self):
        self.loop.call_soon_threadsafe(self.gate.set)

    def rearm(self):
        async def new():
            self.gate = asyncio.Event()
            self.waiting = 0
        self._run(new())

    def clients(self, port, path, n, conc=256):
        """n concurrent GETs; a future of [(status, body)]"""
        return asyncio.run_coroutine_threadsafe(
            self._clients(port, path, n, conc), self.loop)

    async def _clients(self, port, path, n, conc):
        sem = asyncio.Semaphore(conc)
        head_len = []

        async def one():
            async with sem:
                r, w = await asyncio.open_connection("127.0.0.1", port)
            try:
                # HTTP/1.0 for a chunked upstream body: nginx sends it
                # to the client unframed, up to the close
                ver = "1.0" if self.chunked else "1.1"
                w.write(f"GET {path} HTTP/{ver}\r\nHost: x\r\n"
                        "Connection: close\r\n\r\n".encode())
                head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 60)
                head_len.append(len(head))
                part = await asyncio.wait_for(r.readexactly(self.seen), 60)
                self.got_first += 1
                rest = await asyncio.wait_for(r.read(), 120)
                return int(head.split(b" ", 2)[1]), part + rest
            finally:
                w.close()

        return await asyncio.gather(*(one() for _ in range(n)),
                                    return_exceptions=True)

    def close(self):
        self.release()

        async def stop():
            self.srv.close()
            # unfinished clients and handlers (a failed test) end here,
            # on a running loop
            tasks = [t for t in asyncio.all_tasks()
                     if t is not asyncio.current_task()]
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        try:
            self._run(stop())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)


BODY = b"<html>" + b"x" * 1988 + b"</html>"      # 2001 bytes


@pytest.fixture
def fds():
    """1500 open taps take about 3000 descriptors in this process
    (clients + backend) and as many in the nginx worker, which inherits
    the limit: raise the soft limit, skip when the hard one is too low"""
    if resource is None:
        pytest.skip("no RLIMIT_NOFILE")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 8192 if hard == resource.RLIM_INFINITY else min(8192, hard)
    if want < 4096:
        pytest.skip(f"open file hard limit {hard} < 4096")
    if soft != resource.RLIM_INFINITY and soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


# ---- many open taps --------------------------------------------------

def test_tap_many_open_taps_default_max_streams(stack, fds):
    """1500 taps open at once on one worker and one agent conn, with
    the default max_streams: none is dropped, every one is in the
    conn's stream table while open, and every one ends with LAST.  The
    group also serves request inspection (location /), so taps get half
    of max_streams; with the old 256 that was 128 taps"""
    n = 1500
    rig = GateRig(BODY)
    try:
        s = stack(agents_rules=[ALLOW], worker_connections=4096,
                  loc_blocks=_loc(rig.port, "xngin_response async; "
                                  "proxy_buffering off;")).start()
        fut = rig.clients(s.listen_port, "/t/hold", n)
        _wait(lambda: rig.waiting >= n, 60, "responses at the gate")
        g = _wait(lambda: (lambda g: g if g["tap_sent"] + g["tap_dropped"]
                           >= n else None)(group_stat(s)),
                  30, "every tap opened or dropped")
        assert g["tap_dropped"] == 0 and g["tap_sent"] == n, g
        assert _streams(g) == n, g
        st = wait_stats(s.agents[0], lambda x: x["res_open"] >= n, 30)
        assert st["res_open"] == n, st["res_open"]
        rig.release()
        res = fut.result(180)
        bad = [r for r in res if not isinstance(r, tuple)
               or r != (200, BODY)]
        assert not bad, bad[:3]
        st = wait_stats(s.agents[0], lambda x: x["res_last"] >= n, 60)
        assert (st["res_last"], st["res_trunc"], st["res_aborted"]) \
            == (n, 0, 0), st
        assert st["res_open_max"] == n
        g = _wait(lambda: (lambda g: g if _streams(g) == 0 else None)(
            group_stat(s)), 10, "streams freed")
        assert g["tap_dropped"] == 0 and g["tap_trunc"] == 0, g
        assert "signal" not in s.error_log()
    finally:
        rig.close()


def test_tap_stream_table_high_occupancy(stack, fds):
    """max_streams 1024 on a tap-only group (taps get every stream):
    900 taps stay open while 1500 short taps run past them, so stream
    ids wrap around the table onto the open ones; then 100 more open at
    once and the agent stops each with an early VERDICT, which the
    engine must find in the crowded table (no LAST follows).  The
    table never loses or misplaces an entry: the conn's streams gauge
    is exact throughout and ends at 0"""
    rules = dict(ALLOW, res_rules=[{"match": {"uri_contains": "/early"},
                                    "behavior": {"early": True}}])
    rig = GateRig(BODY)
    try:
        s = stack(agents_rules=[rules], worker_connections=4096,
                  extra_groups={"tap": {"servers": [0],
                                        "extra": "max_streams 1024;"}},
                  loc_blocks=_loc(rig.port, "xngin_response async; "
                                  "xngin_response_group tap; "
                                  "proxy_buffering off;")).start()

        def tap():
            return group_stat(s, "tap")

        held = rig.clients(s.listen_port, "/t/hold", 900)
        _wait(lambda: rig.waiting >= 900, 60, "held responses")
        _wait(lambda: _streams(tap()) == 900 or None, 30, "900 streams")

        quick = rig.clients(s.listen_port, "/t/quick", 1500, conc=64)
        res = quick.result(120)
        assert all(r == (200, BODY) for r in res), [
            r for r in res if r != (200, BODY)][:3]
        st = wait_stats(s.agents[0], lambda x: x["res_last"] >= 1500, 30)
        assert st["res_last"] == 1500, st["res_last"]
        g = tap()
        assert _streams(g) == 900, g

        early = rig.clients(s.listen_port, "/t/early", 100)
        _wait(lambda: rig.waiting >= 1000, 60, "early responses")
        wait_stats(s.agents[0], lambda x: x["res_notifies"] >= 2500, 30)
        g = _wait(lambda: (lambda g: g if _streams(g) == 900 else None)(
            tap()), 30, "early taps stopped")
        assert g["tap_dropped"] == 0 and g["tap_sent"] == 2500, g

        rig.release()
        for r in held.result(120) + early.result(120):
            assert r == (200, BODY), r
        st = wait_stats(s.agents[0], lambda x: x["res_last"] >= 2400, 60)
        _wait(lambda: _streams(tap()) == 0 or None, 10, "streams freed")
        st = wait_stats(s.agents[0], lambda x: "res_last" in x)
        # the stopped ones never got a LAST (or an ABORT)
        assert (st["res_last"], st["res_aborted"]) == (2400, 0), st
        assert st["res_open"] == 0, st["res_open"]
        assert "signal" not in s.error_log()
    finally:
        rig.close()


# ---- ENGINE_HELLO max-streams ----------------------------------------

def _conn(s, gname="waf"):
    return group_stat(s, gname)["agents"][0]["conns"][0]


def test_engine_hello_advertises_default_max_streams(stack):
    s = stack(agents_rules=[ALLOW],
              loc_blocks="location = /status { xngin_status; }").start()
    st = wait_stats(s.agents[0], lambda x: x["engine_hello"])
    assert st["engine_hello"]["max-streams"] == 4096, st["engine_hello"]
    # the stub agent's default is the SDKs' default
    assert _conn(s)["max_streams"] == 4096


@pytest.mark.parametrize("cfg,want", [
    ({"group_extra": "max_streams 1000;"}, 1000),
    ({"server_suffix": [" max_streams=77"]}, 77),
    ({"group_extra": "max_streams 9;",
      "server_suffix": [" max_streams=20000"]}, 20000),
])
def test_engine_hello_advertises_configured_max_streams(stack, cfg, want):
    s = stack(agents_rules=[ALLOW],
              loc_blocks="location = /status { xngin_status; }",
              **cfg).start()
    st = wait_stats(s.agents[0], lambda x: x["engine_hello"])
    assert st["engine_hello"]["max-streams"] == want, st["engine_hello"]
    # the conn uses the smaller of that and the agent's (4096)
    assert _conn(s)["max_streams"] == min(want, 4096)


def test_negotiated_max_streams_reset_on_reconnect(stack):
    """the conn uses the smaller of its own and the agent's max-streams;
    after a reconnect it starts from its own again, so an agent that
    comes back with a higher limit gets it (and ENGINE_HELLO always
    advertises the configured value)"""
    s = stack(agents_rules=[dict(ALLOW, max_streams=3)],
              group_extra="max_streams 50;",
              loc_blocks="location = /status { xngin_status; }").start()
    a = s.agents[0]
    assert _conn(s)["max_streams"] == 3
    st = wait_stats(a, lambda x: x["engine_hello"])
    assert st["engine_hello"]["max-streams"] == 50, st["engine_hello"]
    a.kill()
    with open(a.rules_file, "w") as f:
        f.write('{"default": {"action": "allow"}, "rules": [], '
                '"max_streams": 100000}')
    os.unlink(a.stats_file)
    a.start(s.root)
    st = wait_stats(a, lambda x: x["engine_hello"], 15)
    assert st["engine_hello"]["max-streams"] == 50, st["engine_hello"]
    c = _wait(lambda: (lambda c: c if c["ready"] else None)(_conn(s)), 15,
              "the conn back")
    assert c["max_streams"] == 50, c


# ---- xngin_tap_timeout -----------------------------------------------

def test_tap_timeout_truncates_slow_body(stack):
    """a tap still open at xngin_tap_timeout ends LAST|TRUNCATED with
    the bytes the agent already has; the client gets the whole body,
    paced by the upstream as without the tap"""
    src = b"<html>" + b"y" * 3988 + b"</html>"
    be = Backend({"/t/slow": {"headers": {"Content-Type": "text/html"},
                              "body": src, "mode": "chunked",
                              "chunk": 200, "pace": 0.1}})
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=_loc(
            be.port, "xngin_response async; xngin_tap_timeout 300ms; "
                     "proxy_buffering off;")).start()
        t0 = time.monotonic()
        st, _, body = s.request("/t/slow")
        took = time.monotonic() - t0
        assert st == 200 and body == src
        assert took >= 1.5, took       # 20 chunks, 0.1 s apart
        stats = wait_stats(s.agents[0], lambda x: x["res_last"] >= 1)
        assert (stats["res_last"], stats["res_trunc"]) == (1, 1), stats
        r = [x for x in stats["res_streams"] if x["uri"] == "/t/slow"][0]
        assert r["last"] and r["trunc"] and not r["aborted"], r
        assert 0 < r["len"] < len(src), r
        g = group_stat(s)
        assert (g["tap_sent"], g["tap_trunc"]) == (1, 1), g
    finally:
        be.close()


def test_tap_timeout_default_keeps_slow_body(stack):
    """the same body under the default timeout (10s) is copied whole"""
    src = b"<html>" + b"y" * 3988 + b"</html>"
    be = Backend({"/t/slow": {"headers": {"Content-Type": "text/html"},
                              "body": src, "mode": "chunked",
                              "chunk": 200, "pace": 0.1}})
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=_loc(
            be.port, "xngin_response async; proxy_buffering off;")).start()
        st, _, body = s.request("/t/slow")
        assert st == 200 and body == src
        stats = wait_stats(s.agents[0], lambda x: x["res_last"] >= 1)
        assert (stats["res_last"], stats["res_trunc"]) == (1, 0), stats
        assert group_stat(s)["tap_trunc"] == 0
    finally:
        be.close()


# ---- memory of idle taps ---------------------------------------------

def _vm_data_kib(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmData:"):
                return int(line.split()[1])
    raise AssertionError("no VmData")


def _idle_cost_kib(stack, sub, response, n, chunked):
    """worker VmData growth (KiB) while n buffered responses sit idle
    after their first 1000 body bytes (a 60000-byte body, declared or
    chunked).  Buffered proxying passes body bytes on in whole proxy
    buffers (1k here, the header's included), so the tap has about 900
    bytes of each, short of a frame; the client has the same bytes
    (postpone_output 0)"""
    body = b"z" * 60000
    rig = GateRig(body, first=1000, seen=512, chunked=chunked)
    try:
        s = stack(sub=sub, agents_rules=[ALLOW], worker_connections=4096,
                  extra_groups={"tap": {"servers": [0],
                                        "extra": "max_streams 512;"}},
                  loc_blocks=_loc(rig.port, f"xngin_response {response}; "
                                  "xngin_response_group tap; "
                                  "proxy_buffer_size 1k; "
                                  "proxy_buffers 4 1k; "
                                  "postpone_output 0;")).start()
        (pid,) = s.worker_pids()
        before = _vm_data_kib(pid)
        fut = rig.clients(s.listen_port, "/t/hold", n)
        _wait(lambda: rig.got_first >= n, 60, "first bytes at every client")
        if response == "async":
            g = group_stat(s, "tap")
            assert g["tap_sent"] == n and g["tap_dropped"] == 0, g
        grown = _vm_data_kib(pid) - before
        rig.release()
        res = fut.result(120)
        assert all(r == (200, body) for r in res)
        return grown
    finally:
        rig.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="reads /proc/<pid>/status")
@pytest.mark.skipif("ASAN_OPTIONS" in os.environ,
                    reason="ASan redzones and quarantine set the numbers")
@pytest.mark.parametrize("chunked", [True, False],
                         ids=["chunked", "declared"])
def test_idle_taps_do_not_hold_a_frame_each(stack, fds, chunked):
    """an open tap waiting for more body bytes of a body of unknown
    length holds the smallest pkt class for what it has (1 or 2 KiB for
    about 1000 bytes here), not a whole 16 KiB frame: over the same
    responses untapped a tap costs about 2 KiB with its ctxs.  With a
    declared length the pkt is the class for the declared rest of the
    frame (16 KiB here), taken at once: about 17 KiB, a frame more"""
    n = 500
    off = _idle_cost_kib(stack, "off", "off", n, chunked)
    on = _idle_cost_kib(stack, "on", "async", n, chunked)
    per_tap = (on - off) / n
    assert per_tap < (6 if chunked else 24), (on, off, per_tap)
