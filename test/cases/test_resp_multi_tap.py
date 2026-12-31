"""Copies of a response for async lines (taps) next to a held response:
what becomes of either when the request, the worker or the configuration
goes away before the body is over, and of the copies taken where the body
arrives from the upstream when they, the client and the upstream's body
end in different orders.

The tests of that part but the last run with a copy taken where the body
arrives from the upstream (input) and with one taken in the body filter
(filter: proxy_buffering off); all of them but the one of a copy that
ended before the body run with a held response (hold) too. The upstream
sends the first half of the body and waits for the test, so whatever
happens falls into the middle of the body.

The second part is about responses that go to several groups: which
lines take one, next to a blocking line too, what each group is sent, and
that a copy which ends early, or cannot be started, changes nothing for
the others. Then the sources a body can come from, a frame, an ABORT or
the hook at the upstream input there is no memory for, and the ends of a
response whose copies are at different points, or that nginx replaces
once they were started, and what $xngin_tap says of them. The agents of
these groups run in the test process, which compares the frames of a copy
with those the group gets where it is alone. The checks `nginx -t` makes
of such lines are in test_resp_group_conf.py.
"""

import gzip
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import threading
from typing import NamedTuple

import pytest

import stacklib
import xnap
from fcgi_backend import (STDOUT, FcgiResponder, encode_stdout,
                          record)
from frame_agent import FrameAgent, verdict
from resp_path_util import (http_resp, raw_backend,  # noqa: F401
                            wait_until)
from resp_tap_util import (CONN_RESET, Backend, body_of, brief, check_tap,
                           conn_streams, group_stat, nginx_built_with,
                           no_alerts, raw_get, res_streams, sha,
                           wait_stats)
from stacklib import assert_injected, wait_gone

ALLOW = {"default": {"action": "allow"}, "rules": []}
BODY = body_of(120000)
HALF = len(BODY) // 2

COPY = "xngin_response_group waf mode=async; "
KINDS = {
    "input": COPY,
    "filter": COPY + "proxy_buffering off; ",
    "hold": ("xngin_enable on; xngin_group waf; "
             "xngin_response_group waf mode=blocking timeout=20s; "),
}
kinds = pytest.mark.parametrize("kind", KINDS)
fault = pytest.mark.skipif(not stacklib.HAVE_FAULT,
                           reason="no -DXNGIN_FAULT")

TAPS = ("log_format taps '$request_uri $status $xngin_tap';\n"
        "    access_log logs/tap.log taps;\n")


def _edit(s, *pairs):
    """replace text of the configuration, each found once"""
    with open(s.conf) as f:
        conf = f.read()
    for a, b in pairs:
        assert conf.count(a) == 1, a
        conf = conf.replace(a, b)
    with open(s.conf, "w") as f:
        f.write(conf)


def _ask(port, uri, *head, http="1.0"):
    """a connection with a GET on it; head: more header lines. HTTP/1.0:
    the body comes as is, up to the close"""
    c = socket.create_connection(("127.0.0.1", port), timeout=20)
    c.sendall("\r\n".join([f"GET {uri} HTTP/{http}", "Host: x", *head,
                           "", ""]).encode())
    return c


def _rest(c):
    """what comes up to the close"""
    return b"".join(iter(lambda: c.recv(65536), b""))


def _reset(c):
    """close with a reset"""
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                 struct.pack("ii", 1, 0))
    c.close()


def _log_line(s, uri):
    """`status outcome` of the one line logs/tap.log (TAPS) has for the
    request"""
    log = s.wait_log(lambda t: f"{uri} " in t, name="tap.log")
    (line,) = [x[len(uri) + 1:] for x in log.splitlines()
               if x.startswith(uri + " ")]
    return line


def _exits_clean(s):
    codes = re.findall(r"worker process \d+ exited with code (\d+)",
                       s.error_log())
    assert codes and set(codes) == {"0"}, codes
    no_alerts(s)


def _stops(s, sig):
    """nginx stops on the signal, without a worker that crashed"""
    master, workers = s.master_pid(), s.worker_pids()
    os.kill(master, sig)
    assert wait_gone([master, *workers], 15), "nginx did not stop"
    _exits_clean(s)


SHUTDOWN = ("daemon on;", "daemon on;\nworker_shutdown_timeout 1s;")


class Half:
    """a stack with one agent, and a client that asked for /t/a and whose
    response stopped after the first half of the body"""

    def __init__(self, stack, kind, cap=1 << 20, edits=()):
        self.kind = kind
        self.go = threading.Event()
        self.be = Backend({
            "/t/a": {"headers": {"Content-Type": "text/html"}, "body": BODY,
                     "gate": (HALF, self.go), "gate_max": 30},
            "/t/b": {"headers": {"Content-Type": "text/html"},
                     "body": BODY}})
        try:
            debug = nginx_built_with("--with-debug")
            s = self.s = stack(
                agents_rules=[ALLOW], main_extra=TAPS,
                loglevel="debug" if debug else "notice", loc_blocks=(
                    f"location /t/ {{ {KINDS[kind]} xngin_res_body_max {cap}; "
                    f"proxy_pass http://127.0.0.1:{self.be.port}; }}\n"
                    "location = /status { xngin_status; }\n"))
            self.edit(*edits)
            s.start()
            self.c = _ask(s.listen_port, "/t/a", "Connection: close",
                          http="1.1")
            wait_stats(s.agents[0],
                       lambda x: any(r["len"] for r in x["res_streams"]))
            (r,) = res_streams(s.agents[0])
            assert 0 < r["len"] <= HALF and r["last"] == r["trunc"], \
                brief([r])
            if debug:
                # the case copies where its name says
                assert ("tap at the upstream input" in s.error_log()) == (
                    kind == "input")
        except BaseException:
            self.close()
            raise

    def edit(self, *pairs):
        _edit(self.s, *pairs)

    def close(self):
        self.go.set()
        if hasattr(self, "c"):
            self.c.close()
        self.be.close()

    def finish(self):
        """let the upstream send the rest; the client has the whole body
        and so has the agent"""
        self.go.set()
        head, _, body = _rest(self.c).partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200 "), head
        assert sha(body) == sha(BODY), len(body)
        wait_stats(self.s.agents[0], lambda x: x["res_streams"][0]["last"])
        check_tap(res_streams(self.s.agents[0], "/t/a"), BODY, 1 << 20)

    def aborted(self):
        """the agent got one ABORT for the stream, after a prefix of the
        body"""
        a = self.s.agents[0]
        wait_stats(a, lambda x: x["res_streams"][0]["aborted"])
        st = a.fresh_stats()
        (r,) = res_streams(a, "/t/a")
        assert r["aborted"] and not r["last"], brief([r])
        assert r["sha"] == sha(BODY[:r["len"]]), brief([r])
        assert st["aborts"] == 1 and st["orphan_aborts"] == 0, st["aborts"]

    def logged(self, status, tap):
        """the access log's line of the request; `tap` for a copy, a held
        response has none"""
        assert _log_line(self.s, "/t/a") == (
            f"{status} {'-' if self.kind == 'hold' else tap}")

    def next_works(self):
        """no stream is left on the agent conn, and the next response is
        inspected on it"""
        s = self.s
        assert wait_until(lambda: conn_streams(s) == [0]), conn_streams(s)
        st, _, body, _ = raw_get(s.listen_port, "/t/b")
        assert st == 200 and sha(body) == sha(BODY), (st, len(body))
        wait_stats(s.agents[0], lambda x: any(
            r["last"] for r in x["res_streams"] if "/t/b" in r["uri"]))
        check_tap(res_streams(s.agents[0], "/t/b"), BODY, 1 << 20)
        assert s.agents[0].fresh_stats()["conns"] == 1

    def quits(self):
        """a graceful stop: a request that never ended would keep its
        worker"""
        _stops(self.s, signal.SIGQUIT)

    def exits_clean(self):
        _exits_clean(self.s)


@pytest.fixture
def half(stack):
    made = []

    def make(kind, **kw):
        made.append(Half(stack, kind, **kw))
        return made[-1]
    yield make
    for h in made:
        h.close()


# ---- the client goes away ----

@kinds
def test_client_gone_in_mid_body(half, kind):
    """the stream ends with one ABORT, its slot is free, and nothing of
    the request is left to keep the worker from exiting"""
    h = half(kind)
    h.c.close()
    h.aborted()
    h.logged(499 if kind == "hold" else 200, "aborted")
    if kind != "hold":
        g = group_stat(h.s)
        assert (g["tap_sent"], g["tap_trunc"], g["tap_dropped"]) == (
            1, 0, 0), g
    h.next_works()
    h.quits()


@pytest.mark.parametrize("kind", ["input", "filter"])
@pytest.mark.parametrize("then", ["gone", "rest"])
def test_copy_ended_before_the_body(half, kind, then):
    """a copy that ended at the cap: the agent gets no more of the body
    and no ABORT, whether the client goes away or takes the rest, and
    $xngin_tap keeps the outcome"""
    h = half(kind, cap=10000)
    a = h.s.agents[0]
    wait_stats(a, lambda x: x["res_streams"][0]["trunc"])
    if then == "gone":
        h.c.close()
    else:
        h.go.set()
        got = _rest(h.c)
        assert got.endswith(BODY), len(got)
    h.logged(200, "trunc_cap")
    assert a.fresh_stats()["aborts"] == 0
    check_tap(res_streams(a, "/t/a"), BODY, 10000)
    assert wait_until(lambda: conn_streams(h.s) == [0])
    g = group_stat(h.s)
    assert (g["tap_sent"], g["tap_trunc_cap"], g["tap_trunc"]) == (1, 1, 1), g
    h.quits()


# ---- the worker goes away ----

@kinds
def test_graceful_stop_in_mid_body(half, kind):
    """the worker stays until the response is out; the agent has the
    whole body"""
    h = half(kind)
    s = h.s
    master, workers = s.master_pid(), s.worker_pids()
    os.kill(master, signal.SIGQUIT)
    assert wait_until(lambda: "gracefully shutting down" in s.error_log())
    h.finish()
    assert wait_gone([master, *workers], 15), "nginx did not stop"
    h.logged(200, "done")
    h.exits_clean()


@kinds
def test_shutdown_timeout_in_mid_body(half, kind):
    """worker_shutdown_timeout closes the client's connection in the
    middle of the body: the request ends as with a client that went away,
    and the worker exits"""
    h = half(kind, edits=[SHUTDOWN])
    master, workers = h.s.master_pid(), h.s.worker_pids()
    os.kill(master, signal.SIGQUIT)
    h.aborted()
    assert wait_gone([master, *workers], 15), "nginx did not stop"
    h.exits_clean()


@kinds
def test_fast_stop_in_mid_body(half, kind):
    """SIGTERM: the worker exits at once with the stream open, and the
    agent sees its conn close"""
    h = half(kind)
    s = h.s
    master, workers = s.master_pid(), s.worker_pids()
    os.kill(master, signal.SIGTERM)
    assert wait_gone([master, *workers], 15), "nginx did not stop"
    st = s.agents[0].fresh_stats()
    (r,) = res_streams(s.agents[0], "/t/a")
    assert not r["last"] and st["aborts"] == 0, brief([r])
    h.exits_clean()


# ---- a reload ----

SINGLE = [("master_process on;", "master_process off;"),
          ("daemon on;", "daemon off;")]


def _reload(s, process, lines):
    """reload to `xngin_response off` in place of *lines*, and wait until
    the new configuration is there, and the old workers know that they
    are to exit; returns them"""
    old = s.worker_pids()
    _edit(s, (lines, "xngin_response off;"))
    if process == "single":
        s.procs[-1].send_signal(signal.SIGHUP)
        # it runs to its end before the next event is handled
        assert wait_until(lambda: "reconfiguring" in s.error_log())
    else:
        os.kill(s.master_pid(), signal.SIGHUP)
        assert wait_until(lambda: s.worker_pids() - old, 15)
        assert wait_until(lambda: s.error_log().count(
            "gracefully shutting down") == len(old))
    return old


def _quits_single(s):
    """the one process of `master_process off` runs, and stops on
    SIGQUIT"""
    proc = s.procs[-1]
    assert proc.poll() is None, s.error_log()[-2000:]
    proc.send_signal(signal.SIGQUIT)
    try:
        assert proc.wait(timeout=15) == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        raise


@kinds
@pytest.mark.parametrize("process", ["workers", "single"])
@pytest.mark.parametrize("then", ["rest", "gone"])
def test_reload_in_mid_body(half, kind, process, then):
    """a reload to a configuration without response inspection: the
    response goes on under the one it started with, in the old worker and
    with `master_process off`, where the one process goes on with both
    configurations; the agent gets the whole body, or the ABORT once the
    client goes away"""
    h = half(kind, edits=SINGLE if process == "single" else ())
    s = h.s
    old = _reload(s, process, KINDS[kind].strip())

    if then == "rest":
        h.finish()
    else:
        h.c.close()
        h.aborted()
    # a configuration that fails keeps the old one
    assert "[emerg]" not in s.error_log(), s.error_log()[-2000:]

    if process == "workers":
        # with one process nginx closed the old configuration's logs
        h.logged(499 if (kind, then) == ("hold", "gone") else 200,
                 "done" if then == "rest" else "aborted")
        assert wait_gone(old, 15), "the old worker did not exit"
        h.quits()
    else:
        _quits_single(s)


# ---- a copy at the upstream input, the client and the upstream ----

CACHE = ("proxy_cache mc; proxy_cache_key $arg_k; "
         "add_header X-Cache $upstream_cache_status always; ")
MORE = 20000        # what a failing upstream still sends after the pause


def _cache_path(tmp_path):
    """the zone of CACHE"""
    return f"proxy_cache_path {tmp_path}/cache keys_zone=mc:1m;\n"


def _framed(mode, data):
    return (b"%x\r\n%s\r\n" % (len(data), data) if mode == "chunked"
            else data)


def _upstream(mode, fails, go, head="", body=BODY, ctype="text/html"):
    """a handler that sends the body declared by Content-Length (cl), chunked
    or up to its close: the first half, then what follows once `go` is
    set. fails: only MORE bytes of the rest, and then the end nginx takes
    for an error: a close short of the declared length, an invalid chunk
    (the pipe filter fails), a reset. head: more header lines"""
    half = len(body) // 2

    def serve(c, _req):
        c.sendall(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\n"
                  + f"Content-Type: {ctype}\r\n{head}".encode()
                  + {"cl": b"Content-Length: %d\r\n" % len(body),
                     "chunked": b"Transfer-Encoding: chunked\r\n",
                     "close": b"Connection: close\r\n"}[mode]
                  + b"\r\n" + _framed(mode, body[:half]))
        go.wait(30)
        end = half + MORE if fails else len(body)
        c.sendall(_framed(mode, body[half:end]))
        if mode == "chunked":
            c.sendall(b"zz\r\n" + b"x" * 8192 if fails else b"0\r\n\r\n")
        elif mode == "close" and fails:
            _reset(c)
    return serve


@pytest.mark.skipif(not stacklib.HAVE_CACHE,
                    reason="nginx built without the http cache")
@pytest.mark.parametrize("mode", ["cl", "chunked", "close"])
@pytest.mark.parametrize("upstream", ["ends", "fails"])
@pytest.mark.parametrize("client", ["stays", "gone"])
@pytest.mark.parametrize("copy", ["open", "cap", "verdict"])
def test_upstream_input_ends(stack, raw_backend, tmp_path, copy, client,
                             upstream, mode):
    """a cacheable MISS copied where it arrives, stopped in mid-body. By
    then the copy is still open, ended inside the pipe filter (cap) or
    between two of its calls (verdict), and the client is there or gone:
    nginx reads the body to its end for the cache either way. An open copy
    gets what the upstream sends and ends with it, LAST or ABORT; one that
    ended gets nothing more, no ABORT either, and the rest of the body
    passes through nginx's own pipe filter. The response is stored when
    the upstream sent all of it"""
    fails = upstream == "fails"
    go = threading.Event()
    be = raw_backend({"/t/": _upstream(mode, fails, go),
                      "/o/": _upstream("cl", False, go)})
    rules = dict(ALLOW)
    if copy == "verdict":
        rules["res_rules"] = [{"match": {"uri_contains": "/t/"},
                               "behavior": {"early": "body"}}]
    loc = f"{CACHE} proxy_pass http://{be.addr};"
    try:
        s = stack(
            agents_rules=[rules], main_extra=_cache_path(tmp_path) + TAPS,
            loc_blocks=(
                f"location /t/ {{ {COPY} xngin_res_body_max "
                f"{10000 if copy == 'cap' else 1 << 20}; {loc} }}\n"
                f"location /o/ {{ {loc} }}\n"
                "location = /status { xngin_status; }\n")).start()
        a = s.agents[0]
        c = _ask(s.listen_port, "/t/a?k=a")
        wait_stats(a, lambda x: x["res_streams"][0]["len"])
        want = [1] if copy == "open" else [0]
        assert wait_until(lambda: conn_streams(s) == want), conn_streams(s)

        got = b""
        if client == "gone":
            _reset(c)
        go.set()
        if client == "stays":
            head, _, got = _rest(c).partition(b"\r\n\r\n")
            c.close()
            assert head.startswith(b"HTTP/1.1 200 "), head
            assert BODY.startswith(got), len(got)
            assert fails or got == BODY, len(got)

        # logged once the fetch is over
        outcome = {"open": "aborted" if fails else "done",
                   "cap": "trunc_cap", "verdict": "done"}[copy]
        assert _log_line(s, "/t/a?k=a") == f"200 {outcome}"
        assert wait_until(lambda: conn_streams(s) == [0]), conn_streams(s)

        if copy == "open":
            wait_stats(a, lambda x: x["res_streams"][0]["last"]
                       or x["res_streams"][0]["aborted"])
        st = a.fresh_stats()
        (r,) = res_streams(a)
        assert st["aborts"] == int(copy == "open" and fails), brief([r])
        assert st["conns"] == 1
        if copy == "verdict":
            # the frames on their way when the agent answered at most
            assert not r["last"], brief([r])
            assert st["body_bytes"] <= HALF, st["body_bytes"]
        elif copy == "open" and fails:
            assert r["aborted"] and not r["last"], brief([r])
            assert 0 < r["len"] <= HALF + MORE, brief([r])
            assert r["sha"] == sha(BODY[:r["len"]]), brief([r])
        else:
            check_tap([r], BODY, 10000 if copy == "cap" else 1 << 20)
            assert st["body_bytes"] == r["len"]
        g = group_stat(s)
        assert (g["tap_sent"], g["tap_trunc_cap"], g["tap_trunc"],
                g["tap_dropped"]) == (1, *[int(copy == "cap")] * 2, 0), g

        status, hdrs, body, _ = raw_get(s.listen_port, "/o/a?k=a")
        assert status == 200 and body == BODY, (status, len(body))
        assert hdrs["x-cache"] == ("MISS" if fails else "HIT"), hdrs
        no_alerts(s)
    finally:
        go.set()


# ---- several groups per response ----

GROUPS = ["g1", "g2", "g3"]
ALL_ASYNC = [f"{g} mode=async" for g in GROUPS]
# the biggest frame each agent takes: every copy is cut into frames of
# its own
FRAMES = {"g1": 16384, "g2": 5000, "g3": 9000}
PLAIN = {"Content-Type": "text/plain"}
SMALL = b"UPSTREAM\n"
# each runs a regex of its own, which replaces the location's $1; the
# plain map is kept for the request, the volatile ones are not
CAPTURES = """
    map $uri $rx { ~^/(.) seen-$1; default none; }
    map $uri $rx_true { volatile; ~^/(.) 1; default 0; }
    map $1 $part { volatile; default $1; }
"""


def _status_maps(code):
    """$is_ok: 1 for a response with a 2xx status, $is_<code> for one
    with that status"""
    return "".join(
        f"map $status $is_{name} {{ volatile; default 0; {pat} 1; }}\n"
        for name, pat in (("ok", "~^2"), (code, code)))


def _lines(*lines):
    return " ".join(f"xngin_response_group {ln};" for ln in lines)


class Agent(FrameAgent):
    """act: what it does once it has the first BODY frame of a copy:
    `verdict`, `abort`, `close` (its conn)"""
    act = None

    def on_frame(self, conn, fr):
        if self.act is None or fr.type != xnap.FT_BODY or fr.fid != 1:
            return
        if self.act == "verdict":
            conn.send(verdict(fr.sid, "allow"))
        elif self.act == "abort":
            conn.send(xnap.enc_frame(xnap.FT_ABORT, 0, fr.sid, 0, b""))
        else:
            conn.close()

    def copies(self, part=""):
        """the copies whose URI has *part*, in order: {kvs: the
        NOTIFY's fields, frames: [(type, flags, payload)] with the
        NOTIFY's payload left out}. Each conn is checked for errors"""
        out = []
        for c in list(self.conns):
            assert c.error is None, c.error
            mine = {}
            for fr in list(c.frames):
                if fr.type == xnap.FT_NOTIFY:
                    msg, kvs = fr.notify_msg()
                    kvs = dict(kvs)
                    if msg == "http-response" and part in kvs["uri"]:
                        mine[fr.sid] = {"kvs": kvs, "frames": [
                            (fr.type, fr.flags, b"")]}
                        out.append(mine[fr.sid])
                elif fr.sid in mine:
                    mine[fr.sid]["frames"].append(
                        (fr.type, fr.flags, fr.payload))
        return out


def _data(copy):
    return b"".join(p for _, _, p in copy["frames"])


def _ended(copy):
    """LAST or ABORT; a copy of a response without a body has neither"""
    typ, flags, _ = copy["frames"][-1]
    return typ == xnap.FT_ABORT or (typ == xnap.FT_BODY
                                    and bool(flags & xnap.FL_BODY_LAST))


def _whole(copy, body=BODY, cap=1 << 20, cut=False):
    """the copy carries body up to the cap, and ended LAST, TRUNCATED
    only when the body is over it, or when *cut*"""
    typ, flags, _ = copy["frames"][-1]
    assert typ == xnap.FT_BODY and flags & xnap.FL_BODY_LAST, (typ, flags)
    assert bool(flags & xnap.FL_BODY_TRUNCATED) == (cut or len(body) > cap), (
        flags)
    assert sha(_data(copy)) == sha(body[:cap]), len(_data(copy))


class Rig:
    """a stack with an agent of the test process for each group of
    GROUPS, next to the stub agent of `waf`"""

    def __init__(self, stack, locs, dead=(), extra=None, rules=ALLOW,
                 edits=(), **kw):
        self.agents = {g: Agent(max_frame=n) for g, n in FRAMES.items()}
        for g in dead:
            self.agents[g].stop()
        # not above notice: _exits_clean reads the workers' exit codes
        kw.setdefault("loglevel",
                      "debug" if stacklib.HAVE_DEBUG else "notice")
        try:
            self.s = stack(
                agents_rules=[rules], extra_groups={
                    g: {"servers": [a.addr], "extra": (extra or {}).get(
                        g, "")} for g, a in self.agents.items()},
                loc_blocks=locs + "location = /status { xngin_status; }\n",
                **kw)
            _edit(self.s, *edits)
            self.s.start()
            self.ready([g for g in GROUPS if g not in dead])
        except BaseException:
            self.stop()
            raise

    def ready(self, groups=GROUPS):
        assert wait_until(lambda: all(
            c["ready"] for g in groups
            for c in group_stat(self.s, g)["agents"][0]["conns"])), \
            "an agent is not ready"

    def ended(self, groups, path):
        """wait until each of the groups has copies of the response, all
        of them ended"""
        def got():
            return [self[g].copies(path) for g in groups]
        assert wait_until(lambda: all(
            cs and all(map(_ended, cs)) for cs in got())), [
                [c["frames"][-1][:2] for c in cs] for cs in got()]

    def next_works(self, path, body, reset=()):
        """the next response goes to every group whole, on the conn the
        group has had from the start, or on its second one if it is in
        *reset*"""
        self.ready()
        st, _, got, _ = raw_get(self.s.listen_port, path)
        assert st == 200 and got == body, (st, len(got))
        self.ended(GROUPS, path)
        assert wait_until(lambda: self.open() == [0, 0, 0]), self.open()
        for g in GROUPS:
            (c,) = self[g].copies(path)
            _whole(c, body)
            assert len(self[g].conns) == 1 + (g in reset), g

    def stop(self):
        for a in self.agents.values():
            a.stop()

    def __getitem__(self, g):
        return self.agents[g]

    def took(self, want, part="", dropped=()):
        """wait until the groups have the copies *want*, {group:
        number} (a missing one: none), each of them ended; no group has
        any other, and none was dropped but for *dropped*, {group:
        number} since the start. Returns them by group"""
        def got():
            return {g: self[g].copies(part) for g in GROUPS}
        assert wait_until(lambda: all(
            len(cs) >= want.get(g, 0) and all(map(_ended, cs))
            for g, cs in got().items())), {
                g: len(cs) for g, cs in got().items()}
        assert wait_until(lambda: self.open() == [0, 0, 0]), self.open()
        # and the agents have read every NOTIFY the engine sent
        assert wait_until(lambda: all(
            self.stats(g, "sent") == (len(self[g].copies()),)
            for g in GROUPS))
        cs = got()
        assert {g: len(c) for g, c in cs.items() if c} == want
        lost = {g: self.stats(g, "dropped")[0] for g in GROUPS}
        assert {g: n for g, n in lost.items() if n} == dict(dropped)
        return cs

    def open(self):
        """the open streams of each group, all at one moment"""
        by = {g["name"]: g for g in self.s.status()["groups"]}
        return [sum(c["streams"] for c in by[g]["agents"][0]["conns"])
                for g in GROUPS]

    def stats(self, g, *names):
        st = group_stat(self.s, g)
        return tuple(st[f"tap_{n}"] for n in names)

    def checked(self):
        """(line, group, result) of each line checked, from the debug
        log"""
        return [(int(n), g, res) for n, g, res in re.findall(
            r'xngin: response line (\d+) "(\w+)": (\w+)',
            self.s.error_log())]


@pytest.fixture
def rig(stack):
    made = []

    def make(*a, **kw):
        made.append(Rig(stack, *a, **kw))
        return made[-1]
    yield make
    for r in made:
        r.stop()


def _logged(r, uri):
    """$xngin_tap in the access log's line of the request"""
    return _log_line(r.s, uri).partition(" ")[2]


OUTCOMES = ["dropped", "trunc_cap", "trunc_file", "trunc_queue",
            "trunc_timeout"]


def _counted(r, *taps, more=()):
    """the counters of each group are the sums of its outcomes in *taps*,
    the lists of all requests so far, and in *more*, those of copies no
    list names"""
    got = [x for t in (*taps, *more) if t != "-" for x in t.split(", ")]
    for g in GROUPS:
        words = [x.partition(":")[2] for x in got if x.startswith(g + ":")]
        want = [words.count(w) for w in OUTCOMES]
        assert r.stats(g, "sent", *OUTCOMES) == (
            len(words) - want[0], *want), (g, words)


def _loc(be, *lines, path="/t/", extra=""):
    return (f"location {path} {{ {_lines(*lines)} {extra} "
            f"proxy_pass http://{be.addr}; }}\n")


@pytest.mark.parametrize("query,want", [
    ("a=1&b=1&c=1", ["g1", "g2", "g3"]),
    ("a=1&b=1", ["g1", "g2"]),
    ("a=1&c=1", ["g1", "g3"]),
    ("b=1&c=1", ["g2", "g3"]),
    ("b=1", ["g2"]),
    ("a=0", []),
])
def test_every_true_line_gets_a_copy(rig, raw_backend, query, want):
    """each group whose condition holds gets a copy of its own of the
    whole response; the others get nothing"""
    be = raw_backend({"/": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, "g1 mode=async if=$arg_a", "g2 mode=async if=$arg_b",
                 "g3 mode=async if=$arg_c",
                 extra="xngin_res_body_max 1m;"))
    st, _, body, _ = raw_get(r.s.listen_port, f"/t/a?{query}")
    assert st == 200 and sha(body) == sha(BODY), (st, len(body))
    cs = r.took({g: 1 for g in want})
    for g in want:
        _whole(cs[g][0])
        assert cs[g][0]["kvs"]["status"] == 200
    for g in GROUPS:
        assert r.stats(g, "sent", "dropped", "trunc") == (g in want, 0, 0)
    no_alerts(r.s)


@pytest.mark.parametrize("query,want,checked", [
    ("a=1&b=1", ["g1", "g2", "g3"], "0+ 2+ 4- 5+"),
    ("b=1", ["g1", "g2", "g3"], "0- 1+ 2+ 4- 5+"),
    # line 4 ends the check, whichever line gave g1 the response
    ("a=1&b=1&c=1", ["g1", "g2"], "0+ 2+ 4+"),
    ("c=1", ["g1", "g2"], "0- 1- 2+ 4+"),
])
def test_group_on_several_lines_gets_one_copy(rig, raw_backend, query, want,
                                              checked):
    """a group takes the response by the first of its lines that
    matches. Its later ones are passed over, their conditions not
    evaluated (the debug log has no entry for them), but for one with
    `break`: where that matches, the check ends"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "g1 mode=async if=$arg_a", "g1 mode=async if=$arg_b",
                 "g2 mode=async", "g2 mode=async if=$arg_b",
                 "g1 mode=async if=$arg_c break", "g3 mode=async"))
    assert r.s.request(f"/t/a?{query}")[0] == 200
    cs = r.took({g: 1 for g in want})
    for g in want:
        _whole(cs[g][0], SMALL)
    if stacklib.HAVE_DEBUG:
        res = {"true": "+", "false": "-"}
        assert " ".join(f"{n}{res[x]}" for n, _, x in r.checked()) == checked


@pytest.mark.parametrize("query,want,checked", [
    ("a=1&b=1", ["g1", "g2"], 2),
    ("a=1", ["g1", "g3"], 3),
    ("b=1", ["g2"], 2),
    ("", ["g3"], 3),
])
def test_break_ends_the_check(rig, raw_backend, query, want, checked):
    """`break` of a line that matches: the groups above it keep their
    copies, the lines below it are not checked"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "g1 mode=async if=$arg_a",
                 "g2 mode=async if=$arg_b break", "g3 mode=async"))
    assert r.s.request(f"/t/a?{query}")[0] == 200
    r.took({g: 1 for g in want})
    if stacklib.HAVE_DEBUG:
        assert len(r.checked()) == checked, r.checked()


def test_break_after_the_group_has_the_response(rig, raw_backend):
    """`g1 if=$arg_x; g1 break; g2`: the first line only changes the
    parameters of g1's copy, here its deadline. g2 gets nothing either
    way"""
    gate = {"/t/x": threading.Event(), "/t/y": threading.Event()}

    def serve(c, req):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"
                  % len(BODY) + BODY[:HALF])
        gate[req.path.partition("?")[0]].wait(30)
        c.sendall(BODY[HALF:])
    be = raw_backend({"/": serve})
    r = rig(_loc(be, "g1 mode=async timeout=300ms if=$arg_x",
                 "g1 mode=async timeout=60s break", "g2 mode=async",
                 extra="xngin_res_body_max 1m;"))
    for path, query, cut in (("/t/x", "?x=1", 1), ("/t/y", "", 0)):
        got = []
        t = threading.Thread(target=lambda: got.append(raw_get(
            r.s.listen_port, path + query, timeout=30)))
        t.start()
        try:
            assert wait_until(lambda: r["g1"].copies(path))
            # the 60 s copy is still open a good while after 300 ms
            ended = wait_until(lambda: r.open()[0] == 0, 10 if cut else 1.5)
            assert ended == bool(cut)
        finally:
            gate[path].set()
            t.join(30)
        assert got[0][2] == BODY
        (c,) = r.took({"g1": 1}, path)["g1"]
        assert bool(c["frames"][-1][1] & xnap.FL_BODY_TRUNCATED) == cut
        assert cut or _data(c) == BODY
    assert r.stats("g1", "sent", "trunc_timeout", "trunc") == (2, 1, 1)
    assert r.stats("g2", "sent", "dropped") == (0, 0)


@pytest.mark.parametrize("mode", ["line", "level"])
@pytest.mark.parametrize("level", ["main_extra", "srv_extra"])
def test_inherited_lines_of_several_groups(rig, raw_backend, level, mode):
    """lines written at http or server level, with `mode=async` or under
    an `xngin_response async` there: every group gets its copy in the
    locations that inherit them, a nested one too; lines of a location
    replace them all, and $xngin_tap has the form and the groups of the
    lines in effect"""
    def lines(*groups):
        return _lines(*(g + " mode=async" * (mode == "line")
                        for g in groups))
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    to = f"proxy_pass http://{be.addr};"
    kw = {"main_extra": TAPS}
    kw[level] = (kw.get(level, "") + (
        "xngin_response async; " if mode == "level" else "")
        + lines("g1 if=$arg_a", "g2", "g3"))
    r = rig(f"location /in/ {{ {to} location /in/deep/ {{ {to} }} }}\n"
            f"location /own/ {{ {lines('g3', 'g1')} {to} }}\n"
            f"location /one/ {{ {lines('g2')} {to} }}\n",
            # not the responses of the status pages
            edits=[(x, x + " xngin_response off;") for x in (
                "location = /status {", "location = /__xngin_ready__ {")],
            **kw)
    taps = []
    for uri, groups in {"/in/a?a=1": ["g1", "g2", "g3"],
                        "/in/b": ["g2", "g3"],
                        "/in/deep/a?a=1": ["g1", "g2", "g3"],
                        "/own/a": ["g3", "g1"],
                        "/one/a": ["g2"]}.items():
        assert r.s.request(uri)[0] == 200, uri
        for cs in r.took(dict.fromkeys(groups, 1), uri).values():
            for c in cs:
                _whole(c, SMALL)
        named = ", ".join(f"{g}:done" for g in groups)
        assert _logged(r, uri) == (named if len(groups) > 1 else "done"), uri
        taps.append(named)
    _counted(r, *taps)
    no_alerts(r.s)


@pytest.mark.parametrize("query,want", [("y=1", ["g1"]),
                                        ("", ["g1", "g2"])])
def test_conditional_break_of_a_group_with_the_response(rig, raw_backend,
                                                        query, want):
    """`g1; g1 if=$arg_y break; g2`: one copy for g1, and g2 gets its
    own unless the second line matches"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "g1 mode=async", "g1 mode=async if=$arg_y break",
                 "g2 mode=async"))
    assert r.s.request(f"/t/a?{query}")[0] == 200
    for cs in r.took({g: 1 for g in want}).values():
        for c in cs:
            _whole(c, SMALL)


# ---- next to a line that may hold ----

HOLD = ("g1 mode=async if=$arg_a break", "waf mode=blocking timeout=15s "
        "if=$arg_hold break", "g2 mode=async", "g3 mode=async")
INSPECT = "xngin_enable on; xngin_group waf timeout=15s; "


@pytest.mark.parametrize("query,want", [
    ("a=1&hold=1", ["g1"]),
    ("hold=1", []),
    ("", ["g2", "g3"]),
])
def test_blocking_line_holds_alone(rig, raw_backend, query, want):
    """a blocking line that matches holds the response, and no group
    gets a copy; where it does not match, every async line that does
    gets one"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, *HOLD, extra=INSPECT))
    st, _, body = r.s.request(f"/t/a?{query}")
    assert (st, body) == (200, SMALL)
    r.took({g: 1 for g in want})
    r.s.agents[0].fresh_stats()
    held = [(x["async"], x["last"]) for x in res_streams(r.s.agents[0])]
    assert held == ([] if want else [(False, True)])


@pytest.mark.parametrize("query,status,want", [
    # copied by the first line: the second holds nothing
    ("x=1&y=1", 200, []),
    ("x=1", 200, ["g2"]),
    ("y=1", 403, []),
    ("", 200, ["g2"]),
])
def test_break_of_a_blocking_line_of_the_same_group(rig, raw_backend, query,
                                                    status, want):
    """`waf mode=async if=$arg_x; waf mode=blocking if=$arg_y break; g2`:
    the first line that matches says whether waf gets a copy or holds
    the response (it denies then). After a copy the blocking line only
    ends the check"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "waf mode=async if=$arg_x",
                 "waf mode=blocking timeout=15s if=$arg_y break",
                 "g2 mode=async", extra=INSPECT),
            rules={"default": {"action": "allow"}, "res_default": {
                "action": "deny", "status": 403}, "rules": []})
    assert r.s.request(f"/t/a?{query}")[0] == status
    r.took({g: 1 for g in want})
    n = int(query != "")
    wait_stats(r.s.agents[0], lambda x: x["res_last"] == n)
    r.s.agents[0].fresh_stats()
    assert [x["async"] for x in res_streams(r.s.agents[0])] == [
        "x=1" in query] * n


def test_copies_where_a_line_may_hold(rig, raw_backend):
    """a location that may hold, and two async lines take the response:
    the client's Range does not reach the upstream, both copies carry
    the whole body and say so (FULL_BODY), the client gets its window,
    with the header the request verdict sets"""
    be = raw_backend({"/": http_resp(200, {"Content-Type": "text/plain",
                                           "Accept-Ranges": "bytes"}, BODY)})
    r = rig(_loc(be, *HOLD, extra=INSPECT + "xngin_res_body_max 1m; "
                 "proxy_force_ranges on;"), rules={"default": {
                     "action": "allow", "res_hdr_set": {"X-By": "waf"}},
                     "rules": []})
    st, hdrs, body, _ = raw_get(r.s.listen_port, "/t/a",
                                headers={"Range": "bytes=70000-70009"})
    assert st == 206 and body == BODY[70000:70010], (st, len(body))
    assert hdrs.get("x-by") == "waf", hdrs
    assert [h.get("range") for _, _, h in be.hits] == [None]
    cs = r.took({"g2": 1, "g3": 1})
    for g in ("g2", "g3"):
        _whole(cs[g][0])
        assert cs[g][0]["frames"][0][1] & xnap.FL_NOTIFY_FULL_BODY
        assert cs[g][0]["kvs"]["status"] == 206


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 206)])
def test_multi_range_answer_gets_no_copy(rig, raw_backend, fail, want):
    """`xngin_res_range fail`: a multipart/byteranges answer to the
    client's Range gets the fail policy of the blocking line, though it
    does not match and two async ones do"""
    parts = b"--B\r\nContent-Range: bytes 0-1/9\r\n\r\nab\r\n--B--\r\n"
    be = raw_backend({"/": http_resp(
        206, {"Content-Type": "multipart/byteranges; boundary=B"}, parts,
        reason="Partial Content")})
    r = rig(_loc(be, "waf mode=blocking if=$arg_no break "
                 f"fail={fail}", "g1 mode=async", "g2 mode=async",
                 extra=INSPECT + "xngin_res_range fail;"))
    st, _, body, _ = raw_get(r.s.listen_port, "/t/a",
                             headers={"Range": "bytes=0-1,4-5"})
    assert st == want and (body == parts) == (want == 206), (st, body)
    r.took({})


# ---- what one group's NOTIFY leaves to the next ----

def test_groups_see_the_same_variables(rig, raw_backend):
    """the conditions and the xngin_var maps run regexes that replace $1,
    and one map is kept once read. Every group's NOTIFY, a response
    header and the access log have the location's own $1 and the same
    $request_id, though the first NOTIFY is what generates it"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig("location ~ ^/t/(.+)$ { " + _lines(
        "g1 mode=async if=$rx_true", "g2 mode=async",
        "g3 mode=async if=$rx_true")
        + " xngin_var part $part; xngin_var rx $rx; xngin_var one $1; "
          "xngin_var rid $request_id; add_header X-Part $1; "
          "add_header X-Rid $request_id; access_log logs/v.log v; "
          f"proxy_pass http://{be.addr}; }}\n",
        main_extra=CAPTURES + "log_format v '[$part] $request_id';")
    st, hdrs, body, _ = raw_get(r.s.listen_port, "/t/part")
    assert (st, body) == (200, SMALL)
    rid = hdrs["x-rid"]
    assert re.fullmatch("[0-9a-f]{32}", rid), hdrs
    cs = r.took(dict.fromkeys(GROUPS, 1))
    # $1 of $rx is the regex's own; the one after it is what is left
    want = {"part": "part", "rx": "seen-t", "one": "t", "rid": rid}
    for g in GROUPS:
        kvs = cs[g][0]["kvs"]
        assert dict(kvs["vars"]) == want, g
    assert hdrs["x-part"] == "part", hdrs
    log = r.s.wait_log(bool, name="v.log")
    assert log == f"[part] {rid}\n"


@pytest.mark.parametrize("inspect", [True, False], ids=["asked", "not_asked"])
def test_groups_get_the_request_id_of_the_request(rig, raw_backend, inspect):
    """every copy carries the request-id the request's own NOTIFY had,
    and none where no agent was asked about the request"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, *ALL_ASYNC, extra=INSPECT if inspect else ""))
    assert r.s.request("/t/a")[0] == 200
    cs = r.took(dict.fromkeys(GROUPS, 1))
    want = None
    if inspect:
        st = wait_stats(r.s.agents[0], lambda x: x["last_notify"])
        want = st["last_notify"]["request-id"]
        assert want
    assert [cs[g][0]["kvs"].get("request-id") for g in GROUPS] == [want] * 3


def test_dropped_copies_leave_the_variables(rig, raw_backend, tmp_path):
    """an unsatisfiable Range on a file: the NOTIFYs of the 200 were
    encoded and are dropped, as nginx answers 416, which error_page
    sends to an upstream. The proxy_pass there has the location's own
    $1"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    d = tmp_path / "www" / "t"
    d.mkdir(parents=True)
    (d / "part").write_bytes(SMALL)
    r = rig("location ~ ^/t/(.+)$ { " + _lines("g1 mode=async",
                                              "g2 mode=async")
            + f" xngin_var rx $rx; root {tmp_path}/www; "
              "error_page 416 =200 @up; }\n"
              "location @up { xngin_response off; max_ranges 0; "
              f"proxy_pass http://{be.addr}/up/$1; }}\n",
            main_extra=CAPTURES)
    st, _, body, _ = raw_get(r.s.listen_port, "/t/part",
                             headers={"Range": "bytes=100-"})
    assert (st, body) == (200, SMALL)
    assert [p for _, p, _ in be.hits] == ["/up/part"]
    r.took({})
    no_alerts(r.s)


# ---- a response that replaces another one ----

@pytest.mark.parametrize("hop", ["error_page", "accel", "filter",
                                 "filter_input"])
def test_replacing_response_is_copied_by_its_own_lines(rig, raw_backend, hop,
                                                       tmp_path):
    """error_page, X-Accel-Redirect, and a 416 that takes the place of a
    200 below the module, of a file or of an upstream whose body would
    be copied where it arrives: the response the client gets goes once
    to each group whose line in its location matches it, and the one it
    replaces to none"""
    be = raw_backend({"/s/": http_resp(500, PLAIN, b"ERR\n", reason="Error")
                      if hop == "error_page" else http_resp(200, {
                          **PLAIN, "X-Accel-Redirect": "/t/a"}),
                      "/t/": http_resp(200, PLAIN, SMALL)})
    ranged = hop.startswith("filter")
    if ranged:
        d = tmp_path / "www" / "t"
        d.mkdir(parents=True)
        (d / "a").write_bytes(SMALL)
        locs = (f"location /s/ {{ alias {d}/; " if hop == "filter" else
                "location /s/ { proxy_force_ranges on; "
                f"proxy_pass http://{be.addr}/t/; ") + _lines(
            "g1 mode=async if=$is_ok", "g2 mode=async if=$is_416",
            "g3 mode=async") + " }\n"
    else:
        locs = _loc(be, "g1 mode=async", "g2 mode=async", path="/s/", extra=(
            "proxy_intercept_errors on; error_page 500 =200 /t/a;")) + _loc(
            be, "g1 mode=async if=$is_416", "g2 mode=async if=$is_ok",
            "g3 mode=async")
    r = rig(locs, main_extra=_status_maps(416))
    st, _, body, _ = raw_get(r.s.listen_port, "/s/a", headers={
        "Range": "bytes=100-"} if ranged else {})
    assert st == (416 if ranged else 200), st
    assert ranged or body == SMALL, body
    cs = r.took({"g2": 1, "g3": 1})
    for g in ("g2", "g3"):
        _whole(cs[g][0], body)
        assert cs[g][0]["kvs"]["status"] == st
    assert [r.stats(g, "sent", "dropped") for g in GROUPS] == [
        (0, 0), (1, 0), (1, 0)]
    if stacklib.HAVE_DEBUG:
        # dropped before the hook, which the page has no use for
        assert ("tap hook installed" in r.s.error_log()) == (not ranged)
    no_alerts(r.s)


# ---- one copy does not change another ----

# where a copy is taken, by directives. For the body filter under
# proxy_buffering a Content-Encoding the client does not get is enough;
# without buffering nginx passes on what each read returned, so the
# frames differ from one response to the next
UNBUF = "proxy_buffering off; "
SOURCE_CONF = {"input": "", "filter": "proxy_hide_header Content-Encoding; ",
               "unbuffered": UNBUF}
SOURCES = pytest.mark.parametrize("source", SOURCE_CONF)
NO_FILE = "proxy_max_temp_file_size 0;"
BIG = body_of(900000)


def _alone_and_all(be, source, extra, **lines):
    """/all/ with every group, /g1/ .. with one; lines: a group's, if
    not the plain one"""
    extra = f"{extra} {SOURCE_CONF[source]}{NO_FILE}"
    return "".join(
        _loc(be, *(ln for g in GROUPS if p in ("all", g)
                   for ln in lines.get(g, [f"{g} mode=async"])),
             path=f"/{p}/", extra=extra)
        for p in ["all", *GROUPS])


@SOURCES
@pytest.mark.parametrize("mode", ["cl", "chunked", "close"])
@pytest.mark.parametrize("cap", [1 << 20, 50000, len(BODY)])
def test_every_copy_is_the_one_it_gets_alone(rig, raw_backend, source, mode,
                                             cap):
    """agents with frames of different sizes: each copy has, frame for
    frame, what its group gets where it is alone, up to the cap"""
    go = threading.Event()
    go.set()
    be = raw_backend({"/": _upstream(mode, False, go,
                                     "Content-Encoding: x\r\n")})
    r = rig(_alone_and_all(be, source, f"xngin_res_body_max {cap};"))
    for p in ["all", *GROUPS]:
        st, _, body, _ = raw_get(r.s.listen_port, f"/{p}/a")
        assert st == 200 and sha(body) == sha(BODY), (p, len(body))
    cs = r.took(dict.fromkeys(GROUPS, 2))
    for g in GROUPS:
        both, alone = cs[g]
        assert [c["kvs"]["uri"] for c in (both, alone)] == [
            "/all/a", f"/{g}/a"]
        _whole(both, BODY, cap)
        assert max(len(p) for _, _, p in both["frames"]) <= FRAMES[g]
        if source != "unbuffered":
            assert both["frames"] == alone["frames"]
        assert r.stats(g, "sent", "trunc_cap", "trunc", "dropped") == (
            2, *[2 * (len(BODY) > cap)] * 2, 0)
    if stacklib.HAVE_DEBUG:
        # one hook for a response, however many copies
        log = r.s.error_log()
        assert log.count("xngin: tap hook installed") == (
            4 if source == "input" else 0)
    no_alerts(r.s)


@pytest.mark.parametrize("source", [
    "input", "filter", "unbuffered",
    # no memory for the hook at the upstream input, so the body filter
    pytest.param("no_hook", marks=fault)])
@pytest.mark.parametrize("who", ["g1", "g3"])
@pytest.mark.parametrize("how", ["absent", "no_room", "queue", "abort",
                                 "verdict", "close", "timeout"])
def test_one_copy_ends_and_the_others_go_on(rig, raw_backend, how, who,
                                            source):
    """the first or the last copy ends in the middle of the body, or
    never starts: no agent, a send queue that the NOTIFY does not fit
    (seen when the copies are opened, not when an agent is picked), an
    agent that reads nothing, its ABORT, an early verdict, its conn
    closed, the line's own timeout=. The client and the other two groups
    get the whole body, those in the frames they get alone"""
    go = threading.Event()
    half = len(BIG) // 2

    def serve(c, req):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                  b"Content-Encoding: x\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(BIG) + BIG[:half])
        if req.path.startswith("/all/"):
            go.wait(30)
        c.sendall(BIG[half:])
    be = raw_backend({"/": serve})
    conf = "input" if source == "no_hook" else source
    # the timeout of the first line that matches
    lines = {who: [f"{who} mode=async timeout=60s if=$arg_no",
                   f"{who} mode=async timeout=300ms if=$uri",
                   f"{who} mode=async"]} if how == "timeout" else {}
    r = rig(_alone_and_all(be, conf, "xngin_res_body_max 1m; "
                           "xngin_tap_timeout 60s;", **lines),
            dead=[who] if how == "absent" else (),
            extra={who: {"queue": "send_queue 64k;",
                         "no_room": "send_queue 4k;"}.get(how, "")},
            nginx_env={"XNGIN_FAULT": "tap_hook:1"}
            if source == "no_hook" else None)
    others = [g for g in GROUPS if g != who]
    a = r[who]
    if how == "queue":
        a.pause()
    elif how in ("abort", "verdict", "close"):
        a.act = how

    got = []
    t = threading.Thread(target=lambda: got.append(
        raw_get(r.s.listen_port, "/all/a", timeout=60)))
    t.start()
    try:
        # the others are in the middle, the one is over
        assert wait_until(lambda: r.open() == [
            int(g != who) for g in GROUPS]), r.open()
        assert wait_until(lambda: all(
            _data(x) for g in others for x in r[g].copies("/all/")))
        assert not any(_ended(x) for g in others for x in r[g].copies())
    finally:
        go.set()
        t.join(60)
    assert got[0][0] == 200 and sha(got[0][2]) == sha(BIG), len(got[0][2])
    if source == "no_hook":
        assert_injected(r.s.error_log(), [("tap_hook", 1)])
    if stacklib.HAVE_DEBUG:
        # by the first copy that opened, if that of g1 did not
        assert r.s.error_log().count("xngin: tap hook installed") == (
            source == "input")

    for g in others:
        assert raw_get(r.s.listen_port, f"/{g}/a", timeout=60)[2] == BIG
    a.resume()
    assert wait_until(lambda: r.open() == [0, 0, 0])
    assert wait_until(lambda: all(
        len(r[g].copies()) == 2 and all(map(_ended, r[g].copies()))
        for g in others))
    for g in others:
        both, alone = r[g].copies()
        _whole(both, BIG)
        if source != "unbuffered":
            assert both["frames"] == alone["frames"], g
        assert r.stats(g, "sent", "trunc", "dropped") == (2, 0, 0), g

    want = {"absent": (0, 0, 0, 1), "no_room": (0, 0, 0, 1),
            "queue": (1, 1, 0, 0),
            "timeout": (1, 0, 1, 0)}.get(how, (1, 0, 0, 0))
    assert r.stats(who, "sent", "trunc_queue", "trunc_timeout",
                   "dropped") == want
    if how in ("absent", "no_room"):
        assert a.copies() == []
    else:
        def ended():
            return how in ("abort", "verdict", "close") or _ended(
                a.copies()[0])
        assert wait_until(ended)
        (x,) = a.copies()
        assert BIG.startswith(_data(x)) and len(_data(x)) <= half
        # it got no ABORT, and TRUNCATED where the module ended it
        types = [t for t, _, _ in x["frames"]]
        assert xnap.FT_ABORT not in types
        flags = x["frames"][-1][1]
        assert bool(flags & xnap.FL_BODY_TRUNCATED) == (
            how in ("queue", "timeout")), flags
    no_alerts(r.s)


@SOURCES
@pytest.mark.parametrize("who", GROUPS)
def test_conn_lost_with_copies_of_several_responses(rig, raw_backend, source,
                                                    who):
    """three responses in the middle of their bodies, each copied to
    every group, and the agent of one group closes the conn that carries
    its copies of all three: those are logged `aborted`. The other
    groups, whose conns carry three copies too, get each body whole, and
    so do the clients"""
    paths = ["/t/a", "/t/b", "/t/c"]
    bodies = {p: random.Random(p).randbytes(120000) for p in paths}
    go = threading.Event()
    be = raw_backend({"/t/next": http_resp(200, PLAIN, BODY), **{
        p: _upstream("cl", False, go, "Content-Encoding: x\r\n", bodies[p])
        for p in paths}})
    r = rig(_loc(be, *ALL_ASYNC,
                 extra="xngin_res_body_max 1m; " + SOURCE_CONF[source]),
            main_extra=TAPS)
    clients = {}
    try:
        for p in paths:
            clients[p] = _ask(r.s.listen_port, p)
        assert wait_until(lambda: r.open() == [3, 3, 3] and all(
            len(cs) == 3 and all(map(_data, cs))
            for cs in (r[g].copies() for g in GROUPS))), r.open()
        r[who].conns[0].close()
        assert wait_until(lambda: r.open() == [
            3 * (g != who) for g in GROUPS]), r.open()
        go.set()
        for p, c in clients.items():
            got = _rest(c)
            assert got.partition(b"\r\n\r\n")[2] == bodies[p], (p, len(got))
    finally:
        go.set()
        for c in clients.values():
            c.close()
    taps = [_logged(r, p) for p in paths]
    assert taps == [", ".join(
        f"{g}:{'aborted' if g == who else 'done'}" for g in GROUPS)] * 3
    _counted(r, *taps)
    for p in paths:
        r.ended([g for g in GROUPS if g != who], p)
        for g in GROUPS:
            (x,) = r[g].copies(p)
            if g == who:
                assert not _ended(x) and bodies[p].startswith(_data(x)), p
            else:
                _whole(x, bodies[p])
    r.next_works("/t/next", BODY, reset=[who])
    no_alerts(r.s)


# ---- where the body comes from ----

GZIPPED = gzip.compress(random.Random(4).randbytes(90000))
WINDOW = {"Range": "bytes=30000-79999"}
CUT = BODY[30000:80000]
WINDOWS = {"Range": "bytes=0-9,30000-30009"}
FORCE = "proxy_force_ranges on; "
have_cache = pytest.mark.skipif(not stacklib.HAVE_CACHE,
                                reason="nginx built without the http cache")


class From(NamedTuple):
    where: str              # the upstream's path, or miss, hit, static
    copy: bytes             # what each copy carries; None: no copy
    extra: str = ""         # directives
    hdrs: dict = {}         # the client's Range
    status: int = 200
    at_input: bool = False  # copied where the body arrives
    full: bool = False      # ... whatever the client gets: FULL_BODY
    file: bool = False      # sent from a file the module does not read


FROM = {
    "miss": From("miss", BODY, at_input=True),
    "hit": From("hit", BODY),
    "hit_file": From("hit", b"", "sendfile on; ", file=True),
    "static": From("static", BODY),
    "static_file": From("static", b"", "sendfile on; ", file=True),
    "gzip": From("gzip", GZIPPED, at_input=True),
    "gzip_unbuffered": From("gzip", GZIPPED, UNBUF),
    "range_buffered": From("proxy", BODY, FORCE, WINDOW, 206,
                           at_input=True, full=True),
    "range_unbuffered": From("proxy", CUT, FORCE + UNBUF, WINDOW, 206),
    "range_miss": From("miss", BODY, "", WINDOW, 206, at_input=True,
                       full=True),
    "range_hit": From("hit", CUT, "", WINDOW, 206),
    "range_static": From("static", CUT, "", WINDOW, 206),
    "range_upstream": From("upstream", CUT, "", WINDOW, 206, at_input=True),
    # nginx takes one range at most of a body it is still fetching
    "ranges_miss": From("miss", BODY, "", WINDOWS, at_input=True),
    "ranges_hit": From("hit", None, "", WINDOWS, 206),
    "ranges_static": From("static", None, "", WINDOWS, 206),
}


@pytest.mark.parametrize("case", [
    pytest.param(c, marks=have_cache if v.where in ("miss", "hit") else ())
    for c, v in FROM.items()])
def test_every_copy_from_other_sources(rig, raw_backend, tmp_path, case):
    """an upstream, the cache and a file: each group's copy has the
    fields and the frames its group gets where it is alone. Where nginx
    answers a Range itself the copies follow the rules for one copy: the
    whole body where it is copied as it arrives, the client's window
    from the body filter, and none of a multipart answer"""
    where, copy, extra, hdrs, status, at_input, full, file = FROM[case]
    plain = http_resp(200, {**PLAIN, "Accept-Ranges": "bytes",
                            "Cache-Control": "max-age=600"}, BODY)
    be = raw_backend({
        "/": plain,
        "/gzip/": http_resp(200, {**PLAIN, "Content-Encoding": "gzip"},
                                GZIPPED),
        "/upstream/": http_resp(206, {
            **PLAIN, "Content-Range": f"bytes 30000-79999/{len(BODY)}"},
            CUT, reason="Partial Content")})
    (tmp_path / "a").write_bytes(BODY)
    src = {"static": f"alias {tmp_path}/;",
           "miss": f"{CACHE} proxy_pass http://{be.addr};",
           "hit": f"{CACHE} proxy_pass http://{be.addr};",
           }.get(where, f"proxy_pass http://{be.addr}/{where}/;")
    if "sendfile" not in extra:
        extra += "sendfile off; "
    r = rig("".join(
        f"location /{p}/ {{ xngin_res_body_max 1m; {extra} " + _lines(
            *(f"{g} mode=async" for g in GROUPS if p in ("all", g)))
        + f" {src} }}\n" for p in ["all", *GROUPS])
        + f"location /o/ {{ {src} }}\n",
        main_extra=_cache_path(tmp_path) if stacklib.HAVE_CACHE else "")
    if where == "hit":
        assert raw_get(r.s.listen_port, "/o/a?k=w")[1]["x-cache"] == "MISS"

    for p in ["all", *GROUPS]:
        st, hd, body, _ = raw_get(
            r.s.listen_port, f"/{p}/a?k={'w' if where == 'hit' else p}",
            headers=hdrs)
        assert st == status, (p, st)
        assert hd.get("x-cache") == {"miss": "MISS", "hit": "HIT"}.get(where)
        if copy is None:
            assert hd["content-type"].startswith("multipart/byteranges")
            assert body.count(BODY[30000:30010]) == 1, body
        else:
            assert body == (CUT if status == 206 else copy or BODY), p

    n = 2 * (copy is not None)
    cs = r.took(dict.fromkeys(GROUPS, n) if n else {},
                dropped=() if n else dict.fromkeys(GROUPS, 2))
    for g in GROUPS:
        assert r.stats(g, "sent", "trunc_file", "trunc", "dropped") == (
            n, *[2 * file] * 2, 2 - n)
        if not n:
            continue
        both, alone = cs[g]
        for c in (both, alone):
            c["kvs"].pop("uri")
            assert c["kvs"]["status"] == status
            flags = c["frames"][0][1]
            assert bool(flags & xnap.FL_NOTIFY_FULL_BODY) == full
            _whole(c, copy, cut=file)
        assert both["kvs"] == alone["kvs"]
        if UNBUF not in extra:
            assert both["frames"] == alone["frames"]
    if stacklib.HAVE_DEBUG:
        assert r.s.error_log().count("xngin: tap at the upstream input") == (
            4 * at_input)
    no_alerts(r.s)


# ---- copies at different points when the response ends ----

ROLES = {
    # what became of the copies of g1, g2, g3 by the middle of the body:
    # one ended by its agent's verdict, one whose agent does not read
    # and one that is open
    "ended_first": ("ended", "stalled", "open"),
    "ended_middle": ("open", "ended", "stalled"),
    "ended_last": ("stalled", "open", "ended"),
}
roles_of = pytest.mark.parametrize("roles", ROLES.values(), ids=ROLES)


class Middle:
    """a client that asked for /t/a, and its response in the middle of
    BIG, with the copies in *roles*. r: the Rig, head: more header lines
    of the request"""

    def __init__(self, r, roles, *head):
        self.r = r
        self.role = dict(zip(GROUPS, roles))
        for g, role in self.role.items():
            if role == "ended":
                r[g].act = "verdict"
            elif role == "stalled":
                r[g].pause()
        self.c = _ask(r.s.listen_port, "/t/a?k=a", *head,
                      "Connection: close", http="1.1")
        want = [int(x != "ended") for x in roles]
        (o,) = [g for g, x in self.role.items() if x == "open"]
        assert wait_until(lambda: r.open() == want and all(
            r.stats(g, "sent") == (1,) for g in GROUPS)), r.open()
        # all but the frame that is being filled
        assert wait_until(lambda: any(
            len(_data(x)) > len(BIG) // 2 - 2 * FRAMES[o]
            for x in r[o].copies("/t/a")))

    def ends(self, whole):
        """each copy ended once: the open ones with LAST when they have
        the whole body, else with ABORT; the one that ended before got
        no more, no ABORT either"""
        r = self.r
        assert wait_until(lambda: r.open() == [0, 0, 0]), r.open()
        for g in GROUPS:
            r[g].resume()
        self.check(whole)
        for g in GROUPS:
            assert r.stats(g, "sent", "trunc", "dropped") == (1, 0, 0), g
            r[g].act = None

    def check(self, whole):
        """the agents' side of ends()"""
        r = self.r
        r.ended([g for g, x in self.role.items() if x != "ended"], "/t/a")
        for g, x in self.role.items():
            (c,) = r[g].copies("/t/a")
            # frame ids in sequence, nothing after the end
            (st,) = [y for y in r[g].conns[0].streams() if y["uri"] == (
                c["kvs"]["uri"])]
            data = _data(c)
            assert BIG.startswith(data) and data, (g, len(data))
            if x == "ended":
                assert not st["last"] and not st["aborted"], g
                assert len(data) <= len(BIG) // 2, (g, len(data))
            elif whole:
                _whole(c, BIG)
            else:
                assert st["aborted"] and not st["last"], g
                assert len(data) <= len(BIG) // 2 + MORE, (g, len(data))


@roles_of
@pytest.mark.parametrize("source", [
    *SOURCE_CONF, *(pytest.param(k, marks=have_cache)
                    for k in ("cached", "cached_range"))])
def test_client_gone_with_copies_at_different_points(rig, raw_backend,
                                                     tmp_path, source, roles):
    """the client goes away in the middle of the body. The copies that
    are open end with ABORT, or with the whole body and LAST where nginx
    goes on with the fetch for the cache; that holds too for a client
    that had asked for a Range and has all of it. No stream and no
    request is left: the agents' conns take the next response, and the
    worker exits"""
    cached = source.startswith("cached")
    go = threading.Event()
    be = raw_backend({"/t/a": _upstream(
        "cl", False, go, "Content-Encoding: x\r\nAccept-Ranges: bytes\r\n",
        BIG), "/t/b": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m; " + (
        CACHE if cached else SOURCE_CONF[source])),
            main_extra=_cache_path(tmp_path) if cached else "")
    try:
        m = Middle(r, roles, *["Range: bytes=5-9"] * source.endswith(
            "range"))
        if source == "cached_range":
            assert b"HTTP/1.1 206 " in m.c.recv(65536)
        _reset(m.c)
        if cached:
            go.set()
        m.ends(whole=cached)
    finally:
        go.set()
    r.next_works("/t/b", BODY)
    _stops(r.s, signal.SIGQUIT)


@roles_of
@pytest.mark.parametrize("source,mode", [
    ("input", "cl"), ("input", "chunked"), ("input", "close"),
    ("filter", "cl"), ("filter", "chunked"), ("unbuffered", "close")])
def test_upstream_fails_with_copies_at_different_points(rig, raw_backend,
                                                        source, mode, roles):
    """the upstream's body ends in an error: short of its declared
    length, at an invalid chunk (nginx's own pipe filter fails), by a
    reset. No copy ends LAST: the open ones get an ABORT"""
    go = threading.Event()
    be = raw_backend({"/t/a": _upstream(mode, True, go,
                                        "Content-Encoding: x\r\n", BIG),
                      "/t/b": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, *ALL_ASYNC,
                 extra="xngin_res_body_max 1m; " + SOURCE_CONF[source]))
    try:
        m = Middle(r, roles)
        go.set()
        got = _rest(m.c)
        m.c.close()
        assert got.startswith(b"HTTP/1.1 200 ") and len(got) < len(BIG)
        m.ends(whole=False)
    finally:
        go.set()
    r.next_works("/t/b", BODY)
    _stops(r.s, signal.SIGQUIT)


@roles_of
@pytest.mark.parametrize("how", ["fast", "timeout"])
def test_worker_goes_away_with_copies_at_different_points(rig, raw_backend,
                                                          how, roles):
    """fast: the worker exits at once, the agents see their conns close
    and the open copies end with them. timeout: worker_shutdown_timeout
    closes the client's connection, and they get an ABORT"""
    go = threading.Event()
    be = raw_backend({"/": _upstream("cl", False, go, body=BIG)})
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m;"),
            edits=[SHUTDOWN] if how == "timeout" else ())
    try:
        m = Middle(r, roles)
        _stops(r.s, signal.SIGTERM if how == "fast" else signal.SIGQUIT)
        for g, x in m.role.items():
            r[g].resume()
            assert wait_until(lambda: r[g].conns[0].eof), g
            (c,) = r[g].conns[0].streams(ended=True)
            assert BIG.startswith(c["body"]) and c["body"], g
            assert not c["last"], g
            # what a stalled agent had not read went with the worker
            if x != "stalled":
                assert c["aborted"] == (how == "timeout" and x == "open"), g
    finally:
        go.set()
        m.c.close()


@roles_of
@pytest.mark.parametrize("process", ["workers", "single"])
@pytest.mark.parametrize("then", ["rest", "gone"])
def test_reload_with_copies_at_different_points(rig, raw_backend, process,
                                                then, roles):
    """a reload to a configuration without response inspection: the
    copies go on under the one they started with, in the old worker or
    with `master_process off`. The open ones, that of an agent which had
    stopped reading too, get the rest of the body, or an ABORT once the
    client goes away"""
    go, other = threading.Event(), threading.Event()
    be = raw_backend({"/t/": _upstream("cl", False, go, body=BIG),
                      "/o/": _upstream("cl", False, other)})
    # nginx looks at the errno of writev() after its debug line. The one
    # process has closed the old configuration's log, so at that level a
    # full socket buffer passes for a dead conn
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m;")
            + _loc(be, path="/o/"),
            edits=SINGLE if process == "single" else (), main_extra=TAPS,
            loglevel="notice")
    try:
        m = Middle(r, roles)
        # the old worker exits with its last request, and with what it
        # has not sent to an agent yet: another one keeps it
        c = _ask(r.s.listen_port, "/o/a")
        assert c.recv(100)
        old = _reload(r.s, process, _lines(*ALL_ASYNC))
        for g in GROUPS:
            r[g].resume()
        assert wait_until(lambda: all(
            len(_data(x)) > len(BIG) // 2 - 2 * FRAMES[g]
            for g, role in m.role.items() if role != "ended"
            for x in r[g].copies("/t/a")))
        if then == "gone":
            _reset(m.c)
            m.check(whole=False)
        else:
            go.set()
            got = _rest(m.c)
            assert got.partition(b"\r\n\r\n")[2] == BIG, len(got)
            m.check(whole=True)
    finally:
        go.set()
        other.set()
        m.c.close()
    assert _rest(c).endswith(BODY[HALF:])
    c.close()
    assert "[emerg]" not in r.s.error_log(), r.s.error_log()[-2000:]
    if process == "single":
        _quits_single(r.s)
        return
    end = "done" if then == "rest" else "aborted"
    assert _logged(r, "/t/a?k=a") == ", ".join(
        f"{g}:{'done' if x == 'ended' else end}" for g, x in m.role.items())
    assert wait_gone(old, 15), "the old worker did not exit"
    _stops(r.s, signal.SIGQUIT)


def test_failed_pipe_filter_ends_every_copy(rig, raw_backend):
    """a FastCGI reply without a length whose last record header is
    malformed, seen only after the upstream closed: nginx's filter fails
    and sets no upstream error, so every later check would take the body
    for complete. Each copy ends with ABORT at once"""
    bad = bytes([2]) + record(STDOUT, 1)[1:]
    rt = {"headers": PLAIN, "body": BODY, "cl": False, "short": len(BODY),
          "tail": bad}
    # the bad header is in the last buffer, which never fills
    assert len(encode_stdout(rt)) % 4096 >= len(bad)
    be = raw_backend({"*": FcgiResponder({
        "/t/a": rt, "/t/b": {"headers": PLAIN, "body": BODY}})}, proto="raw")
    r = rig("location /t/ { " + _lines(*ALL_ASYNC)
        + " xngin_res_body_max 1m; fastcgi_buffers 32 4k; "
          "fastcgi_buffer_size 4k; fastcgi_param REQUEST_URI $request_uri; "
          f"fastcgi_pass {be.addr}; }}\n")
    raw_get(r.s.listen_port, "/t/a")
    assert "unsupported FastCGI protocol version: 2" in r.s.error_log()
    assert wait_until(lambda: r.open() == [0, 0, 0])
    r.ended(GROUPS, "/t/a")
    for g in GROUPS:
        (c,) = r[g].conns[0].streams()
        assert c["aborted"] and not c["last"], g
        assert c["body"] and BODY.startswith(c["body"]), g
        assert r.stats(g, "sent", "trunc", "dropped") == (1, 0, 0), g
    r.next_works("/t/b", BODY)
    no_alerts(r.s)


# ---- a response replaced by a filter below the module ----

image = pytest.mark.skipif(
    not nginx_built_with("--with-http_image_filter_module"),
    reason="nginx built without image_filter")


@image
@pytest.mark.parametrize("how", ["415", "error_page", "error"])
def test_header_refused_below_drops_every_copy(rig, raw_backend, how):
    """image_filter refuses the response in its header filter, before a
    copy was opened: no group hears of it. A body over its buffer is
    answered 415, which goes to the groups whose lines match the page or
    the error_page's response; a multipart one ends the request"""
    head = PLAIN if how != "error" else {
        "Content-Type": "multipart/x-mixed-replace; boundary=B"}
    be = raw_backend({"/s/": http_resp(200, head, BODY),
                      "/t/": http_resp(200, PLAIN, SMALL)})
    lines = ("g1 mode=async if=$is_ok", "g2 mode=async if=$is_415",
             "g3 mode=async")
    r = rig(_loc(be, *lines, path="/s/", extra=(
        "image_filter test; image_filter_buffer 1k; "
        + ("error_page 415 =200 /t/a;" if how == "error_page" else "")))
        + _loc(be, *lines), main_extra=_status_maps(415))
    st, _, body, _ = raw_get(r.s.listen_port, "/s/a")
    assert st == {"415": 415, "error_page": 200, "error": 0}[how]
    want = {"415": ["g2", "g3"], "error_page": ["g1", "g3"],
            "error": []}[how]
    cs = r.took({g: 1 for g in want})
    for g in want:
        _whole(cs[g][0], body)
        assert cs[g][0]["kvs"]["status"] == st
    for g in GROUPS:
        assert r.stats(g, "sent", "dropped") == (g in want, 0), g
    no_alerts(r.s)


@image
@pytest.mark.parametrize("how", ["uncached", "error_page",
                                 pytest.param("cached", marks=have_cache)])
def test_body_refused_below_with_open_copies(rig, raw_backend, tmp_path, how):
    """image_filter refuses the first bytes of a body that is no image:
    nginx clears the request's module contexts with the copies open, and
    answers 415. The copies of the refused response end with ABORT, or
    whole where nginx reads on for the cache; the page is a response of
    its own, copied once per group. Each group gets what it gets
    alone"""
    ways = ["all", *GROUPS]
    go = {p: threading.Event() for p in ways}
    be = raw_backend({"/ep/": http_resp(200, PLAIN, SMALL), **{
        f"/{p}/": _upstream("cl", False, go[p], ctype="image/jpeg")
        for p in ways}})
    extra = "xngin_res_body_max 1m; image_filter test; " + {
        "uncached": "", "error_page": "error_page 415 = /ep/a;",
        "cached": CACHE.replace("$arg_k", "$uri")}[how]
    r = rig("".join(_loc(be, *(f"{g} mode=async" for g in GROUPS
                               if p in ("all", g)), path=f"/{p}/",
                         extra=extra) for p in ways)
            + _loc(be, *ALL_ASYNC, path="/ep/"),
            main_extra=_cache_path(tmp_path) if how == "cached" else "")
    try:
        for p in ways:
            c = _ask(r.s.listen_port, f"/{p}/a")
            buf = c.recv(65536)
            if how == "cached":
                go[p].set()
            buf += _rest(c)
            c.close()
            # nginx cannot send an error_page's response at that point
            assert buf[:13] == (b"" if how == "error_page" else
                                b"HTTP/1.1 415 "), buf
            page = buf.partition(b"\r\n\r\n")[2]
        assert wait_until(lambda: r.open() == [0, 0, 0]), r.open()
    finally:
        for e in go.values():
            e.set()
    cs = r.took(dict.fromkeys(GROUPS, 2 if how == "error_page" else 4))
    for g in GROUPS:
        by = {p: [c for c in cs[g] if c["kvs"]["uri"] == f"/{p}/a"]
              for p in ("all", g)}
        for first, *pages in by.values():
            assert first["kvs"]["status"] == 200
            assert first["kvs"]["content-type"] == "image/jpeg"
            if how == "cached":
                _whole(first)
            else:
                data = _data(first)
                assert first["frames"][-1][0] == xnap.FT_ABORT
                assert BODY.startswith(data) and 0 < len(data) <= HALF
            for c in pages:
                assert c["kvs"]["status"] == 415
                _whole(c, page)
        if how == "cached":
            assert by["all"][0]["frames"] == by[g][0]["frames"]
        assert [c["frames"] for c in by["all"][1:]] == [
            c["frames"] for c in by[g][1:]]
        assert r.stats(g, "trunc", "dropped") == (0, 0)
        # frame ids in sequence, nothing after the end
        assert all(x["last"] != x["aborted"]
                   for x in r[g].conns[0].streams())
    r.next_works("/ep/a", SMALL)
    _stops(r.s, signal.SIGQUIT)


# ---- $xngin_tap ----

@pytest.mark.parametrize("lines,extra", [
    (["{g} mode=async if=$arg_a"], ""),
    (["{g} mode=async if=$arg_no", "{g} mode=async if=$arg_a",
      "{g} mode=async if=$arg_a break"], ""),
    (["{g} mode=async if=$arg_a break",
      "waf mode=blocking timeout=15s if=$arg_hold break"], INSPECT),
    (["{g} mode=blocking timeout=15s if=$arg_hold",
      "{g} mode=async if=$arg_a"], INSPECT),
    # no `mode=` and no xngin_response: waf's line is not in effect
    (["waf", "{g} mode=async if=$arg_a"], ""),
], ids=["alone", "several_lines", "next_to_blocking", "own_blocking",
        "next_to_idle"])
def test_one_async_group_has_one_word(rig, raw_backend, tmp_path, lines,
                                      extra):
    """one group in the async lines of the location, on however many of
    them, whatever lines may hold and whatever other group's line is not
    in effect: the outcome alone, no name"""
    be = raw_backend({"/": http_resp(200, PLAIN, BODY)})
    (tmp_path / "a").write_bytes(BODY)
    r = rig("".join(_loc(be, *(ln.format(g=g) for ln in lines), path=path,
                         extra=f"{extra} xngin_res_body_max {cap}; ")
                    for path, g, cap in (("/done/", "g1", "1m"),
                                         ("/cap/", "g1", "1000"),
                                         ("/dead/", "g3", "1m")))
            + f"location /file/ {{ alias {tmp_path}/; sendfile on; {extra} "
            + _lines(*(ln.format(g="g2") for ln in lines)) + " }\n",
            dead=["g3"], main_extra=TAPS)
    for uri, want in (("/done/a?a=1", "done"), ("/cap/a?a=1", "trunc_cap"),
                      ("/file/a?a=1", "trunc_file"),
                      ("/dead/a?a=1", "dropped"), ("/done/a?b=1", "-")):
        st, _, body, _ = raw_get(r.s.listen_port, uri)
        assert (st, body) == (200, BODY), uri
        assert _logged(r, uri) == want, uri
    _counted(r, "g1:done", "g1:trunc_cap", "g2:trunc_file", "g3:dropped")


def test_only_the_groups_that_took_the_response_are_named(rig, raw_backend):
    """several groups: each one whose line matched, in the order of the
    lines that did; none for a false condition or below a `break`, and
    nothing at all where no line matched or a blocking one held the
    response. A single one is named too, also where `break` never lets
    two groups take one response (/b/)"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "g1 mode=async if=$arg_a", "g2 mode=async if=$arg_b",
                 "g1 mode=async if=$arg_c",
                 "g2 mode=async if=$arg_x break", "g3 mode=async if=$arg_d")
            + _loc(be, *HOLD, path="/h/", extra=INSPECT)
            + _loc(be, "g1 mode=async if=$arg_x break", "g2 mode=async",
                   path="/b/"), main_extra=TAPS)
    taps = []
    for uri, groups in {
            "/t/a?a=1&b=1&c=1&d=1": ["g1", "g2", "g3"],
            "/t/a?b=1&c=1": ["g2", "g1"],
            "/t/a?c=1": ["g1"],
            "/t/a?b=1&x=1&d=1": ["g2"],
            "/t/a?a=1&x=1&d=1": ["g1", "g2"],
            "/t/a?d=1": ["g3"],
            "/t/a?a=0": [],
            "/h/a?a=1&hold=1": ["g1"],
            "/h/a?hold=1": [],
            "/h/a?a=0": ["g2", "g3"],
            "/b/a?x=1": ["g1"],
            "/b/a?x=0": ["g2"]}.items():
        assert r.s.request(uri)[0] == 200, uri
        taps.append(_logged(r, uri))
        assert taps[-1] == (", ".join(f"{g}:done" for g in groups)
                            or "-"), uri
    _counted(r, *taps)
    no_alerts(r.s)


ENDS = {"whole": "done", "verdict": "done", "abort": "aborted",
        "close": "aborted", "gone": "aborted", "absent": "dropped",
        "cap": "trunc_cap", "queue": "trunc_queue",
        "timeout": "trunc_timeout"}


@pytest.mark.parametrize("source", ["input", "unbuffered"])
@pytest.mark.parametrize("ends", [
    ("whole", "abort", "absent"),
    ("absent", "whole", "timeout"),
    ("queue", "timeout", "whole"),
    ("cap", "verdict", "close"),
    ("queue", "gone", "verdict"),
], ids="-".join)
def test_each_group_has_its_own_outcome(rig, raw_backend, source, ends):
    """copies of one response that end in different ways, some in the
    middle of the body and some with it or with the client (gone): each
    group is logged with how its own copy ended, whichever ended last,
    and its counters say the same"""
    order = ["g2", "g3", "g1"]
    how = dict(zip(order, ends))
    go = threading.Event()
    be = raw_backend({"/": _upstream("cl", False, go, body=BIG)})
    r = rig(_loc(be, *(f"{g} mode=async timeout="
                       + ("300ms" if how[g] == "timeout" else "60s")
                       for g in order),
                 extra="xngin_res_body_max "
                 + ("600000; " if "cap" in ends else "1m; ")
                 + SOURCE_CONF[source]),
            dead=[g for g in order if how[g] == "absent"],
            extra={g: "send_queue 64k;" for g in order if how[g] == "queue"},
            main_extra=TAPS)
    for g in order:
        if how[g] == "queue":
            r[g].pause()
        elif how[g] in ("verdict", "abort", "close"):
            r[g].act = how[g]
    c = _ask(r.s.listen_port, "/t/a")
    try:
        assert wait_until(lambda: all(
            r.stats(g, "sent", "dropped") != (0, 0) for g in GROUPS))
        assert wait_until(lambda: r.open() == [
            int(how[g] in ("whole", "cap", "gone")) for g in GROUPS]), (
                r.open())
        if "gone" in ends:
            _reset(c)
        else:
            go.set()
            got = _rest(c)
            assert got.partition(b"\r\n\r\n")[2] == BIG, len(got)
        c.close()
        tap = _logged(r, "/t/a")
    finally:
        go.set()
        c.close()
    assert tap == ", ".join(f"{g}:{ENDS[how[g]]}" for g in order)
    _counted(r, tap)
    no_alerts(r.s)


def test_outcomes_the_groups_share(rig, raw_backend, tmp_path):
    """what ends or refuses every copy of a response alike: the cap, a
    body sent from a file, a multipart answer to a Range, no body at all;
    and a response that is not copied"""
    be = raw_backend({"/": http_resp(200, PLAIN, BODY),
                      "/empty/": http_resp(200, PLAIN, b"")})
    (tmp_path / "a").write_bytes(BODY)
    r = rig(_loc(be, *ALL_ASYNC, path="/cap/",
                 extra="xngin_res_body_max 1000;")
            + _loc(be, *ALL_ASYNC, path="/empty/")
            + "".join(f"location /{p}/ {{ alias {tmp_path}/; sendfile {v}; "
                      f"{_lines(*ALL_ASYNC)} }}\n"
                      for p, v in (("file", "on"), ("parts", "off"))),
            main_extra=TAPS)
    taps = []
    for uri, hdrs, method, want in (
            ("/cap/a", {}, "GET", "trunc_cap"),
            ("/file/a", {}, "GET", "trunc_file"),
            ("/parts/a", WINDOWS, "GET", "dropped"),
            ("/empty/a", {}, "GET", "done"),
            ("/cap/head", {}, "HEAD", None)):
        st = r.s.request(uri, method=method, headers=hdrs)[0]
        assert st == (206 if hdrs else 200), uri
        taps.append(_logged(r, uri))
        assert taps[-1] == (", ".join(f"{g}:{want}" for g in GROUPS)
                            if want else "-"), uri
    _counted(r, *taps)


def test_header_too_big_for_one_agent(rig, raw_backend):
    """a NOTIFY over the frame size of g2's agent: no copy for g2, the
    others are not touched"""
    be = raw_backend({"/": http_resp(200, {
        **PLAIN, "X-Long": "x" * (FRAMES["g2"] + 1000)}, SMALL)})
    r = rig(_loc(be, *ALL_ASYNC,
                 extra="proxy_buffer_size 16k; proxy_buffers 4 16k; "
                 "proxy_busy_buffers_size 16k;"), main_extra=TAPS)
    assert r.s.request("/t/a")[0] == 200
    tap = _logged(r, "/t/a")
    assert tap == "g1:done, g2:dropped, g3:done"
    _counted(r, tap)
    r.took({"g1": 1, "g3": 1}, dropped={"g2": 1})
    no_alerts(r.s)


ONE = ["g1 mode=async"]
TWO = ["g1 mode=async", "g2 mode=async"]


@pytest.mark.parametrize("hop", ["error_page", "accel", "try_files",
                                 "post_action"])
@pytest.mark.parametrize("first,last", [
    (ONE, TWO), (TWO, ONE), (TWO, []), ([], TWO)],
    ids=["one_two", "two_one", "two_none", "none_two"])
def test_form_is_of_the_location_that_copied(rig, raw_backend, tmp_path, hop,
                                             first, last):
    """an internal redirect between locations with one group, two and
    none: the value is one word or a list as the lines say that took the
    client's response. After a post_action, whose own response nobody
    gets, there is none, though the client's was copied"""
    be = raw_backend({"/s/": {
        "error_page": http_resp(500, PLAIN, b"ERR\n", reason="Error"),
        "accel": http_resp(200, {**PLAIN, "X-Accel-Redirect": "/t/a"}),
        }.get(hop, http_resp(200, PLAIN, SMALL)),
        "/t/": http_resp(200, PLAIN, SMALL)})
    extra = {"error_page": "proxy_intercept_errors on; "
                           "error_page 500 =200 /t/a;",
             "post_action": "post_action /t/a;"}.get(hop, "")
    r = rig((f"location /s/ {{ {_lines(*first)} root {tmp_path}; "
             "try_files /none /t/a; }\n" if hop == "try_files" else
             _loc(be, *first, path="/s/", extra=extra))
            + _loc(be, *last), main_extra=TAPS)
    st, _, body = r.s.request("/s/a")
    assert (st, body) == (200, SMALL)
    tap = _logged(r, "/s/a")
    names = [ln[:2] for ln in (first if hop == "post_action" else last)]
    each = [f"{g}:done" for g in names]
    assert tap == ("-" if hop == "post_action" or not each else
                   "done" if len(each) == 1 else ", ".join(each))
    _counted(r, *each)
    no_alerts(r.s)


@pytest.mark.parametrize("lines,dead,want,also", [
    # one group: the outcome stays until the page has its own
    (["g1 mode=async if=$is_ok"], "g1", "dropped", []),
    (["g1 mode=async"], "g1", "dropped", ["g1:dropped"]),
    (["g1 mode=async if=$is_ok", "g1 mode=async if=$is_416"], "", "done",
     []),
    # several: the outcomes of the page's copies, once it has any
    (["g1 mode=async if=$is_ok", "g2 mode=async if=$is_416"], "g1",
     "g2:done", ["g1:dropped"]),
    (["g1 mode=async if=$is_416", "g2 mode=async if=$is_ok",
      "g3 mode=async"], "g2", "g1:done, g3:done", ["g2:dropped"]),
    (["g1 mode=async if=$is_ok", "g2 mode=async if=$is_ok",
      "g1 mode=async if=$is_416"], "g2", "g1:done", ["g2:dropped"]),
    (["g1 mode=async if=$is_ok", "g2 mode=async if=$is_ok"], "g1",
     "g1:dropped", []),
    (["g1 mode=async if=$is_ok", "g2 mode=async if=$is_ok"], "", "-", []),
    (TWO, "", "g1:done, g2:done", []),
], ids=["one_kept", "one_again", "one", "replaced", "replaced_first",
        "replaced_shorter", "kept", "none", "all"])
def test_page_in_place_of_a_copied_response(rig, tmp_path, lines, dead, want,
                                            also):
    """a 416 takes the place of a file's 200 once its copies were
    started, in the same location and without a redirect: a dead agent's
    is counted as dropped by then, the others were not opened. also: the
    outcomes the log does not name"""
    (tmp_path / "a").write_bytes(SMALL)
    r = rig(f"location /t/ {{ alias {tmp_path}/; {_lines(*lines)} }}\n",
            dead=dead.split(), main_extra=TAPS + _status_maps(416))
    st = raw_get(r.s.listen_port, "/t/a", headers={"Range": "bytes=100-"})[0]
    assert st == 416
    tap = _logged(r, "/t/a")
    assert tap == want
    _counted(r, tap if ":" in tap or tap == "-" else f"g1:{tap}", more=also)


@image
@pytest.mark.parametrize("lines,page", [
    (["g1 mode=async if=$is_ok", "g2 mode=async if=$is_ok"], []),
    (["g1 mode=async if=$is_ok", "g2 mode=async if=$is_ok",
      "g3 mode=async if=$is_415"], ["g3"]),
    (TWO, ["g1", "g2"]),
], ids=["none", "another", "same"])
def test_outcomes_of_a_page_after_open_copies(rig, raw_backend, lines, page):
    """image_filter refuses the body with the copies open: the page is
    logged with the outcomes of its own copies, if it has any. The first
    ones end after that and change nothing of it"""
    go = threading.Event()
    be = raw_backend({"/": _upstream("cl", False, go, ctype="image/jpeg")})
    r = rig(_loc(be, *lines, extra="image_filter test;"),
            main_extra=TAPS + _status_maps(415))
    try:
        assert raw_get(r.s.listen_port, "/t/a")[0] == 415
        tap = _logged(r, "/t/a")
    finally:
        go.set()
    assert tap == (", ".join(f"{g}:done" for g in page) or "-")
    _counted(r, tap, more=["g1:aborted", "g2:aborted"])


@pytest.mark.parametrize("lines,mid,end", [
    (["g1 mode=async"], "sent", "done"),
    (["g1 mode=async", "g2 mode=async", "g3 mode=async"],
     "g1:sent, g2:done, g3:dropped", "g1:done, g2:done, g3:dropped"),
], ids=["one", "several"])
def test_read_before_the_end(rig, raw_backend, lines, mid, end):
    """the value is that of the moment, and reading it pins nothing: none
    before there is a response, the open copy `sent` in the middle of the
    body, none in a subrequest, and in the log what each came to"""
    go = threading.Event()
    head = b"<p>" + b"x" * 40000
    page = (b'<!--# echo var="xngin_tap" -->|'
            b'<!--# include virtual="/sub" -->|') + b"y" * 40000

    def serve(c, _req):
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n"
                  + head)
        go.wait(30)
        c.sendall(page)
    be = raw_backend({"/": serve})
    r = rig(_loc(be, *lines, extra="ssi on; set $early [$xngin_tap]; "
                 "add_header X-Early $early; proxy_buffering off; "
                 "xngin_res_body_max 1m;")
            + "location = /sub { return 200 [$xngin_tap]; }\n",
            dead=["g3"], main_extra=TAPS)
    r["g2"].act = "verdict"
    c = _ask(r.s.listen_port, "/t/a")
    try:
        assert wait_until(lambda: r.stats("g1", "sent") == (1,)
                          and r.open() == [1, 0, 0]
                          and (len(lines) == 1 or r["g2"].copies()))
        go.set()
        got = _rest(c)
    finally:
        go.set()
        c.close()
    hdrs, _, body = got.partition(b"\r\n\r\n")
    assert b"\r\nX-Early: []\r\n" in hdrs + b"\r\n", hdrs
    assert body == head + f"{mid}|[]|".encode() + b"y" * 40000, (
        body.replace(b"x", b"").replace(b"y", b""))
    tap = _logged(r, "/t/a")
    assert tap == end
    _counted(r, tap if ":" in tap else f"g1:{tap}")


def test_long_and_odd_group_names(stack, raw_backend):
    """the longest names, many of them, and ones with the characters the
    list itself is made of: they stand in it as they are, and the escape=
    of log_format makes the rest printable"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    names = ["a:b, c:done", 'say "hi" \\ {;}', "tab\tline\nend",
             "\u0444" * 128, *(f"{i:03}" + "n" * 253 for i in range(40))]
    assert max(len(n.encode()) for n in names) == 256

    def quoted(name):
        for a, b in (("\\", r"\\"), ('"', r'\"'), ("\t", r"\t"),
                     ("\n", r"\n")):
            name = name.replace(a, b)
        return f'"{name}"'
    lines = [f"{quoted(n)} mode=async" for n in names]
    lines.insert(20, "waf mode=async")
    s = stack(agents_rules=[ALLOW], extra_groups={
        quoted(n): [f"unix:/tmp/xngin-{os.getpid()}-none.sock"]
        for n in names}, loc_blocks=_loc(be, *lines), main_extra=(
            "log_format plain '$xngin_tap';\n"
            "log_format js escape=json '\"$xngin_tap\"';\n")
        + "access_log logs/tap.log plain; access_log logs/js.log js;\n")
    s.start()
    st, _, body = s.request("/t/a")
    assert (st, body) == (200, SMALL)
    want = [f"{n}:dropped" for n in names]
    want.insert(20, "waf:done")
    want = ", ".join(want)

    def line(name):
        return next(x for x in s.wait_log(
            lambda t: "waf:done" in t, name=name).splitlines()
            if "waf:done" in x)
    assert json.loads(line("js.log")) == want
    assert line("tap.log") == "".join(
        chr(b) if 32 <= b < 127 and b not in b'"\\' else f"\\x{b:02X}"
        for b in want.encode())
    by = {g["name"]: (g["tap_sent"], g["tap_dropped"])
          for g in s.status()["groups"]}
    assert by == {"waf": (1, 0), **dict.fromkeys(names, (0, 1))}
    no_alerts(s)


# ---- no memory ----

@fault
@pytest.mark.parametrize("hit,want", [
    # the list of the lines after the first, then the state of each copy
    (1, ["g1"]),
    (2, ["g2", "g3"]),
    (3, ["g1", "g3"]),
    (4, ["g1", "g2"]),
])
def test_no_memory_for_one_copy(rig, raw_backend, hit, want):
    """no memory for a copy, while others were started before it or
    follow: they go on, the client gets the response, and the next one
    goes to every group again"""
    be = raw_backend({"/": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m;"),
            nginx_env={"XNGIN_FAULT": f"resp_state:{hit}"})
    for path, groups in (("/t/a", want), ("/t/b", GROUPS)):
        st, _, body, _ = raw_get(r.s.listen_port, path)
        assert st == 200 and sha(body) == sha(BODY), (path, st, len(body))
        cs = r.took({g: 1 for g in groups}, path)
        for g in groups:
            _whole(cs[g][0])
        assert_injected(r.s.error_log(), [("resp_state", hit)])


@fault
@pytest.mark.parametrize("hit,want", [
    # the copy of the variables: no condition is evaluated
    (1, ["g2"]),
    # one evaluation each
    (2, ["g2", "g3"]),
    (3, ["g1", "g2"]),
])
def test_failed_condition_leaves_the_other_lines(rig, raw_backend, hit, want):
    """a condition that cannot be evaluated is false for an async line:
    the other groups get their copies"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "g1 mode=async if=$arg_a", "g2 mode=async",
                 "g3 mode=async if=$arg_a"),
            nginx_env={"XNGIN_FAULT": f"resp_cond:{hit}"})
    assert r.s.request("/t/a?a=1")[0] == 200
    r.took({g: 1 for g in want}, "/t/a")
    assert r.s.request("/t/b?a=1")[0] == 200
    r.took(dict.fromkeys(GROUPS, 1), "/t/b")
    assert_injected(r.s.error_log(), [("resp_cond", hit)])


@fault
@pytest.mark.parametrize("line,hit,want", [
    # the copy of the variables, then the condition of each line
    ("waf mode=async", 1, ["g2"]),
    ("waf mode=async", 2, ["g2"]),
    ("waf mode=blocking", 1, []),
    ("waf mode=blocking", 2, []),
])
def test_failed_condition_of_a_break_line(rig, raw_backend, line, hit, want):
    """the group has the response, and the condition of its line with
    `break` cannot be evaluated: false for an async line, the check goes
    on; true for a blocking one, which ends it and holds nothing"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "waf mode=async", f"{line} if=$arg_y break",
                 "g2 mode=async", extra=INSPECT),
            nginx_env={"XNGIN_FAULT": f"resp_cond:{hit}"})
    # the result it would have had is the other one
    st, _, body = r.s.request("/t/a" + ("?y=1" if want else ""))
    assert (st, body) == (200, SMALL)
    r.took({g: 1 for g in want})
    wait_stats(r.s.agents[0], lambda x: x["res_last"] == 1)
    assert [x["async"] for x in res_streams(r.s.agents[0])] == [True]
    assert_injected(r.s.error_log(), [("resp_cond", hit)])


@fault
@pytest.mark.parametrize("hit,query,want", [
    (1, "a=1", []),
    (2, "a=1", ["g2", "g3"]),
    (3, "", []),
], ids=["snapshot", "async", "blocking"])
def test_failed_condition_holds_alone(rig, raw_backend, hit, query, want):
    """a condition that cannot be evaluated is true for a blocking line:
    it holds the response, and no group gets a copy, also when the
    conditions of all lines fail at once (no copy of the variables)"""
    be = raw_backend({"/": http_resp(200, PLAIN, SMALL)})
    r = rig(_loc(be, "g1 mode=async if=$arg_a break",
                 "waf mode=blocking timeout=15s if=$arg_no break",
                 "g2 mode=async", "g3 mode=async", extra=INSPECT),
            nginx_env={"XNGIN_FAULT": f"resp_cond:{hit}"})
    st, _, body = r.s.request(f"/t/a?{query}")
    assert (st, body) == (200, SMALL)
    r.took({g: 1 for g in want})
    r.s.agents[0].fresh_stats()
    assert len(res_streams(r.s.agents[0])) == (not want)
    assert_injected(r.s.error_log(), [("resp_cond", hit)])


def _ended_by_fault(r, who, reset, body):
    """the copy of `who`: it has a prefix of the body, no LAST, and
    ended with an ABORT, or with its conn when that failed too; the conn
    was reset once"""
    if reset:
        assert wait_until(lambda: r[who].conns[0].eof), who
        (c,) = r[who].conns[0].streams(ended=True)
    else:
        r.ended([who], "/t/a")
        (c,) = r[who].conns[0].streams()
    assert c["aborted"] == (not reset) and not c["last"], who
    assert body.startswith(c["body"]) and c["body"], len(c["body"])
    assert r.s.error_log().count(CONN_RESET) == int(reset)


@fault
@pytest.mark.parametrize("n", [1, 2, 3])
@pytest.mark.parametrize("reset", [False, True], ids=["abort", "reset"])
def test_no_memory_for_the_last_frame_of_one_copy(rig, raw_backend, n, reset):
    """each copy has the whole body when the upstream closes, and needs
    one more frame, an empty LAST. The n-th cannot be queued: that copy
    ends with ABORT, or its conn is reset when the ABORT cannot be
    queued either; the others end LAST"""
    who = GROUPS[n - 1]
    others = [g for g in GROUPS if g != who]
    go = threading.Event()

    def serve(c, _req):
        c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + BODY)
        go.wait(30)
    be = raw_backend({"/t/a": serve, "/t/b": http_resp(200, PLAIN, BODY)})
    fired = [("conn_queue", n)]
    env = f"conn_queue@tap-body:{n}"
    if reset:
        env += ",conn_queue@tap-abort:1"
        fired.append(("conn_queue", 1))
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m; " + UNBUF),
            nginx_env={"XNGIN_FAULT": env})
    got = []
    t = threading.Thread(target=lambda: got.append(
        raw_get(r.s.listen_port, "/t/a", timeout=30)))
    t.start()
    try:
        assert wait_until(lambda: all(
            x and _data(x[0]) == BODY for x in (
                r[g].copies() for g in GROUPS)))
        assert r.open() == [1, 1, 1]
    finally:
        go.set()
        t.join(30)
    assert got[0][0] == 200 and got[0][2] == BODY

    _ended_by_fault(r, who, reset, BODY)
    r.ended(others, "/t/a")
    for g in others:
        _whole(r[g].copies()[0])
    for g in GROUPS:
        assert r.stats(g, "sent", "trunc", "dropped") == (1, 0, 0), g
    r.next_works("/t/b", BODY, reset=[who] if reset else ())
    assert_injected(r.s.error_log(), fired)


@fault
@pytest.mark.parametrize("who", ["g1", "g3"])
@pytest.mark.parametrize("reset", [False, True], ids=["abort", "reset"])
def test_no_memory_for_the_end_of_a_stalled_copy(rig, raw_backend, who, reset):
    """an agent that does not read, its send queue full: the copy ends
    inside the pipe filter, before or after the others had their share,
    and its empty LAST|TRUNCATED cannot be queued. It counts no
    truncation; the others get the whole body"""
    go = threading.Event()

    def serve(c, _req):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"
                  % len(BIG) + BIG[:30000])
        go.wait(30)
        c.sendall(BIG[30000:])
    be = raw_backend({"/t/a": serve, "/t/b": http_resp(200, PLAIN, SMALL)})
    fired = [("conn_queue", 1)] * (1 + reset)
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m;"),
            extra={who: "send_queue 64k;"},
            nginx_env={"XNGIN_FAULT": "conn_queue@tap-body:1" + (
                ",conn_queue@tap-abort:1" if reset else "")})
    r[who].pause()
    got = []
    t = threading.Thread(target=lambda: got.append(
        raw_get(r.s.listen_port, "/t/a", timeout=30)))
    t.start()
    try:
        # a frame of the paused agent's copy is on its way too
        assert wait_until(lambda: r.open() == [1, 1, 1] and all(
            c.unread() > FRAMES[who] for c in r[who].conns))
    finally:
        go.set()
        t.join(30)
    assert got[0][0] == 200 and got[0][2] == BIG
    assert wait_until(lambda: r.open() == [0, 0, 0]), r.open()
    r[who].resume()
    _ended_by_fault(r, who, reset, BIG)
    others = [g for g in GROUPS if g != who]
    r.ended(others, "/t/a")
    for g in others:
        _whole(r[g].copies()[0], BIG)
    for g in GROUPS:
        assert r.stats(g, "sent", "trunc", "dropped") == (1, 0, 0), g
    r.next_works("/t/b", SMALL, reset=[who] if reset else ())
    assert_injected(r.s.error_log(), fired)


@fault
@pytest.mark.parametrize("n", [1, 2, 3])
@pytest.mark.parametrize("source", ["input", "filter"])
def test_no_memory_for_the_abort_of_one_copy(rig, raw_backend, source, n):
    """the client goes away with three copies open, and the ABORT of the
    n-th cannot be queued: its agent's conn is reset, the others get
    theirs"""
    who = GROUPS[n - 1]
    go = threading.Event()
    be = raw_backend({"/t/a": _upstream("cl", False, go,
                                        "Content-Encoding: x\r\n"),
                      "/t/b": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, *ALL_ASYNC,
                 extra="xngin_res_body_max 1m; " + SOURCE_CONF[source]),
            nginx_env={"XNGIN_FAULT": f"conn_queue@tap-abort:{n}"})
    try:
        c = _ask(r.s.listen_port, "/t/a", http="1.1")
        assert wait_until(lambda: all(
            x and _data(x[0]) for x in (r[g].copies() for g in GROUPS)))
        c.close()
        _ended_by_fault(r, who, True, BODY)
        others = [g for g in GROUPS if g != who]
        r.ended(others, "/t/a")
        for g in others:
            (x,) = r[g].conns[0].streams()
            assert x["aborted"] and not x["last"], g
            assert BODY.startswith(x["body"]), g
    finally:
        go.set()
    for g in GROUPS:
        assert r.stats(g, "sent", "trunc", "dropped") == (1, 0, 0), g
    r.next_works("/t/b", BODY, reset=[who])
    assert_injected(r.s.error_log(), [("conn_queue", n)])


@fault
@pytest.mark.parametrize("window", [False, True], ids=["whole", "range"])
def test_no_memory_for_the_hook(rig, raw_backend, window):
    """no memory for the hook at the upstream input: the body filter
    feeds every copy of the response, no other one tries again. They
    are the copies the hook makes; where their NOTIFYs promised the
    upstream's body while the client gets a Range, the body filter does
    not have it, and each ends empty, TRUNCATED. The next response has
    its hook"""
    be = raw_backend({"/": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m; " + FORCE),
            nginx_env={"XNGIN_FAULT": "tap_hook:1"})
    for i, path in enumerate(("/t/a", "/t/b")):
        st, _, body, _ = raw_get(r.s.listen_port, path,
                                 headers=WINDOW if window else {})
        assert (st, body) == ((206, CUT) if window
                              else (200, BODY)), (st, len(body))
        r.took(dict.fromkeys(GROUPS, 1), path)
        assert_injected(r.s.error_log(), [("tap_hook", 1)])
        if stacklib.HAVE_DEBUG:
            assert r.s.error_log().count("xngin: tap hook installed") == i
    for g in GROUPS:
        failed, hooked = r[g].copies()
        _whole(hooked)
        if window:
            _whole(failed, b"", cut=True)
            assert failed["frames"][0] == hooked["frames"][0]
            assert failed["frames"][0][1] & xnap.FL_NOTIFY_FULL_BODY
        else:
            assert failed["frames"] == hooked["frames"], g
        assert r.stats(g, "sent", "trunc_file", "trunc", "dropped") == (
            2, *[int(window)] * 2, 0), g


@fault
@pytest.mark.parametrize("hit,want", [
    # the list of the lines after the first, then the state of each copy
    (1, "g1:done"),
    (2, "g2:done, g3:done"),
    (3, "g1:done, g3:done"),
    (4, "g1:done, g2:done"),
])
def test_group_without_memory_is_not_named(rig, raw_backend, hit, want):
    """no memory for a copy's state, or for the list of further lines:
    such a group has no outcome and no counter, as a copy alone in its
    location; the others are logged as they ended"""
    be = raw_backend({"/": http_resp(200, PLAIN, BODY)})
    r = rig(_loc(be, *ALL_ASYNC, extra="xngin_res_body_max 1m;"),
            main_extra=TAPS, nginx_env={"XNGIN_FAULT": f"resp_state:{hit}"})
    taps = []
    for uri in ("/t/a", "/t/b"):
        st, _, body, _ = raw_get(r.s.listen_port, uri)
        assert (st, body) == (200, BODY)
        taps.append(_logged(r, uri))
    assert taps == [want, "g1:done, g2:done, g3:done"]
    _counted(r, *taps)
    assert_injected(r.s.error_log(), [("resp_state", hit)])


@fault
@pytest.mark.parametrize("lines,hit,want,also", [
    (ONE, 1, "done", []),
    # alone, and no page: nothing to log
    (ONE, 0, "-", []),
    # the file's copies come first: a list and two, or one
    (["g3 mode=async"], 2, "dropped", []),
    (["g3 mode=async", "g2 mode=async"], 5, "g2:done", ["g3:dropped"]),
    (["g3 mode=async", "g2 mode=async"], 6, "g3:dropped", ["g3:dropped"]),
], ids=["page", "alone", "one_kept", "first", "second"])
def test_page_without_memory_for_a_copy(rig, tmp_path, lines, hit, want,
                                        also):
    """a 416 in place of a file's 200, as above, g3's agent is dead, and
    there is no memory for the state of a copy, of the file or the page:
    with one group an earlier outcome stays, of several groups one
    without a copy of the page is not named"""
    (tmp_path / "a").write_bytes(SMALL)
    r = rig(f"location /t/ {{ alias {tmp_path}/; {_lines(*lines)} }}\n",
            dead=["g3"], main_extra=TAPS,
            nginx_env={"XNGIN_FAULT": f"resp_state:{hit or 1}"})
    st = raw_get(r.s.listen_port, "/t/a", headers={
        "Range": "bytes=100-"} if hit else {})[0]
    assert st == (416 if hit else 200)
    tap = _logged(r, "/t/a")
    assert tap == want
    _counted(r, tap if ":" in tap or tap == "-" else
             f"{lines[0][:2]}:{tap}", more=also)
    assert_injected(r.s.error_log(), [("resp_state", hit or 1)])


@fault
@pytest.mark.parametrize("n", [1, 2, 3])
def test_outcome_of_a_copy_without_its_last_frame(rig, raw_backend, n):
    """the LAST of the n-th copy cannot be queued: `aborted`, and the
    others `done`"""
    go = threading.Event()

    def serve(c, _req):
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + BODY)
        go.wait(30)
    be = raw_backend({"/": serve})
    r = rig(_loc(be, *ALL_ASYNC,
                 extra="xngin_res_body_max 1m; " + UNBUF), main_extra=TAPS,
            nginx_env={"XNGIN_FAULT": f"conn_queue@tap-body:{n}"})
    c = _ask(r.s.listen_port, "/t/a")
    try:
        # nothing is left for the last frame to carry
        assert wait_until(lambda: all(
            x and _data(x[0]) == BODY for x in (
                r[g].copies() for g in GROUPS)))
        go.set()
        got = _rest(c)
    finally:
        go.set()
        c.close()
    assert got.partition(b"\r\n\r\n")[2] == BODY, len(got)
    tap = _logged(r, "/t/a")
    assert tap == ", ".join(
        f"{g}:{'aborted' if i == n else 'done'}"
        for i, g in enumerate(GROUPS, 1))
    _counted(r, tap)
    assert_injected(r.s.error_log(), [("conn_queue", n)])
