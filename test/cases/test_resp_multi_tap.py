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
"""

import os
import re
import signal
import socket
import struct
import subprocess
import threading

import pytest

import stacklib
from resp_path_util import raw_backend, wait_until  # noqa: F401
from resp_tap_util import (Backend, body_of, brief, check_tap, conn_streams,
                           group_stat, nginx_built_with, no_alerts, raw_get,
                           res_streams, sha, wait_stats)
from stacklib import wait_gone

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
