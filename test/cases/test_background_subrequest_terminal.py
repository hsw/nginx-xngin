"""A background subrequest (mirror) into an inspected location (default
`xngin_internal on`) that gets a terminal outcome, the agent's deny or
the default fail-close 503, after the main request has finished. It
holds the last reference to the main request then, so its finalize
closes the HTTP/2 stream, or a `Connection: close` connection, while
the module is still resuming it from the agent's event: nothing may
touch the connection after that finalize (a write event posted there
ran on freed memory: a worker crash or heap use-after-free). The same
outcome landing while the main request still runs leaves the
connection alive.

The allow and fail-open legs resume the mirror into its phases: the
module posts the connection's write event while the mirror still holds
its reference, before anything finalizes it, and a close that follows
drops the posted event. Two mirrors resolved in one timer pass put a
terminal finalize between that post and its run."""

import asyncio
import os
import re
import select
import socket
import ssl
import threading

import pytest

import stacklib
from resp_tap_util import Backend

try:
    from aioquic.asyncio import connect as aquic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    HAVE_AIOQUIC = True
except ImportError:
    HAVE_AIOQUIC = False

SUBLOG = "log_format sublog '$uri $status';"
MAIN = "location /m/ { mirror /evil/m; proxy_pass http://backend; }\n"


def _target(timeout, fail="close"):
    return ("location /evil/ { xngin_enable on; xngin_group waf; "
            f"xngin_timeout {timeout}; xngin_fail {fail}; "
            "log_subrequest on; access_log logs/sub.log sublog; "
            "proxy_pass http://backend; }\n")


def _rules(behavior, action="deny"):
    verdict = {"action": action}
    if action == "deny":
        verdict["status"] = 403
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": "/evil/"},
                       "verdict": verdict, "behavior": behavior}]}


# leg -> (agent verdict, agent behavior, the target's xngin_timeout and
# xngin_fail, mirror status): a deny or an allow that comes after the
# main response, and an agent too slow for the timeout (the fail-close
# 503 or the fail-open pass comes from the timer)
LEGS = {
    "deny": ("deny", {"delay_ms": 50}, "5s", "close", 403),
    "fail_close": ("deny", {"delay_ms": 500}, "100ms", "close", 503),
    "allow": ("allow", {"delay_ms": 50}, "5s", "close", 200),
    "fail_open": ("deny", {"delay_ms": 500}, "100ms", "open", 200),
}
TERMINAL_LEGS = ["deny", "fail_close"]


def _leg(leg):
    """(agent rules, target location block, mirror status) of *leg*"""
    action, behavior, timeout, fail, status = LEGS[leg]
    return _rules(behavior, action), _target(timeout, fail), status


SEQ = 20          # fresh conns, one request each
KEEPALIVE = 10    # requests on one keep-alive conn
THREADS, PER_THREAD = 10, 2


def _response(sock):
    """the status of the response read off *sock* (Content-Length
    framed, as the backend's are)"""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise AssertionError(f"closed before the headers: {buf!r}")
        buf += chunk
    head, _, body = buf.partition(b"\r\n\r\n")
    m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
    want = int(m.group(1)) if m else 0
    while len(body) < want:
        chunk = sock.recv(65536)
        if not chunk:
            raise AssertionError("closed before the body ended")
        body += chunk
    return int(head.split(b" ", 2)[1])


def _ask(sock, close):
    conn = "Connection: close\r\n" if close else ""
    sock.sendall(f"GET /m/x HTTP/1.1\r\nHost: t\r\n{conn}\r\n".encode())


def _send(sock, close):
    _ask(sock, close)
    return _response(sock)


def _sub_lines(s):
    try:
        return s.log("sub.log").splitlines()
    except FileNotFoundError:
        return []


def _wait_lines(s, n):
    return stacklib.poll(lambda: _sub_lines(s), lambda v: len(v) >= n, 5)


def _held_close(s):
    """one `Connection: close` request whose conn stays open until the
    server closes it, which it does when the mirror ends: the mirror's
    finalize is what closes it. A client close seen first would take
    the client-gone 499 path instead"""
    with socket.create_connection(("127.0.0.1", s.listen_port),
                                  timeout=5) as c:
        assert _send(c, close=True) == 200
        assert c.recv(1) == b""


def _asan_reports(pids):
    """ASan reports the stack's processes wrote (log_path=<p> writes
    <p>.<pid>); a shared log_path holds other tests' reports too"""
    opts = os.environ.get("ASAN_OPTIONS", "")
    m = re.search(r"(?:^|:)log_path=([^:]+)", opts)
    if not m:
        return []
    return [f"{m.group(1)}.{p}" for p in pids
            if os.path.exists(f"{m.group(1)}.{p}")]


def _assert_alive(s, master, workers):
    """the stack still serves, and no worker crashed or reported"""
    assert s.request("/__xngin_probe__")[0] == 204
    log = s.error_log()
    assert "exited on signal" not in log
    assert "AddressSanitizer" not in log
    assert s.worker_pids() == workers
    assert _asan_reports({master} | workers) == []


@pytest.mark.parametrize("leg", list(LEGS))
def test_mirror_terminal_after_main_done(stack, leg):
    rules, target, status = _leg(leg)
    s = stack(agents_rules=[rules], main_extra=SUBLOG,
              loc_blocks=MAIN + target).start()
    master = s.master_pid()
    workers = s.worker_pids()

    n = 0
    for _ in range(SEQ):
        n += 1
        _held_close(s)
        _wait_lines(s, n)
        # the error log has no line for it at warn: an ASan abort ends
        # the worker with an exit code
        assert s.worker_pids() == workers, f"worker died at request {n}"

    # keep-alive: each next request is served once the mirror ended
    with socket.create_connection(("127.0.0.1", s.listen_port),
                                  timeout=5) as c:
        for _ in range(KEEPALIVE):
            assert _send(c, close=False) == 200
            n += 1
            _wait_lines(s, n)

    errors = []

    def run():
        try:
            for _ in range(PER_THREAD):
                _held_close(s)
        except Exception as e:
            errors.append(e)
    ts = [threading.Thread(target=run) for _ in range(THREADS)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errors, errors
    n += THREADS * PER_THREAD
    lines = _wait_lines(s, n)

    # every mirror took the terminal path (not the client-gone 499)
    assert len(lines) == n, (len(lines), n, lines[-5:])
    assert all(ln == f"/evil/m {status}" for ln in lines), \
        [ln for ln in lines if ln != f"/evil/m {status}"][:5]

    _assert_alive(s, master, workers)


H2_STREAMS = 20


def _h2_requests(s, workers, streams, per):
    """*streams* requests one after another on one HTTP/2 connection,
    each answered 200 before its mirrors end; after each, wait for its
    *per* mirror log lines"""
    import h2.config as h2cfg
    import h2.connection as h2c
    import h2.events as h2e

    with socket.create_connection(("127.0.0.1", s.listen_port),
                                  timeout=5) as c:
        conn = h2c.H2Connection(config=h2cfg.H2Configuration(
            client_side=True))
        conn.initiate_connection()
        for n in range(1, streams + 1):
            sid = conn.get_next_available_stream_id()
            conn.send_headers(sid, [(":method", "GET"), (":path", "/m/x"),
                                    (":scheme", "http"),
                                    (":authority", "t")], end_stream=True)
            c.sendall(conn.data_to_send())
            st, done = 0, False
            while not done:
                d = c.recv(65536)
                assert d, f"connection closed at stream {n}"
                for ev in conn.receive_data(d):
                    if isinstance(ev, h2e.ResponseReceived):
                        st = int(dict(ev.headers)[b":status"])
                    elif isinstance(ev, h2e.DataReceived):
                        conn.acknowledge_received_data(
                            ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2e.StreamEnded):
                        done = ev.stream_id == sid
                out = conn.data_to_send()
                if out:
                    c.sendall(out)
            assert st == 200, (n, st)
            _wait_lines(s, n * per)
            assert s.worker_pids() == workers, f"worker died at stream {n}"


@pytest.mark.parametrize("leg", list(LEGS))
def test_h2_mirror_terminal_after_main_done(stack, leg):
    """the same over HTTP/2: the mirror's finalize closes the stream
    (its fake connection) while the connection lives on"""
    if not stacklib.HAVE_H2:
        pytest.skip("nginx built without http_v2")
    pytest.importorskip("h2.connection")
    rules, target, status = _leg(leg)
    s = stack(agents_rules=[rules], main_extra=SUBLOG,
              srv_extra="http2 on;",
              loc_blocks=MAIN + target).start()
    master = s.master_pid()
    workers = s.worker_pids()

    _h2_requests(s, workers, H2_STREAMS, 1)

    lines = _wait_lines(s, H2_STREAMS)
    assert lines == [f"/evil/m {status}"] * H2_STREAMS, lines[-5:]
    _assert_alive(s, master, workers)


LIVE = 5          # requests per conn kind while the main request runs


@pytest.mark.parametrize("leg", list(LEGS))
def test_mirror_terminal_while_main_runs(stack, leg):
    """the mirror's outcome lands while the main request still waits on
    its upstream (held until the mirror's log line is written): the
    mirror's finalize only drops its reference, the connection and the
    main request live on, and what the resume runs afterwards runs on
    a live connection. `Connection: close` and keep-alive conns"""
    rules, target, status = _leg(leg)
    route = {"body": b"main"}
    be = Backend({"/m/x": route})
    try:
        s = stack(agents_rules=[rules], main_extra=SUBLOG,
                  loc_blocks=("location /m/ { mirror /evil/m; "
                              f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
                              + target)).start()
        master = s.master_pid()
        workers = s.worker_pids()
        n = 0

        def one(c, close):
            nonlocal n
            n += 1
            gate = threading.Event()
            route["head_gate"] = gate
            _ask(c, close)
            try:
                # the main request waits at its upstream, the mirror
                # ends meanwhile
                hits = stacklib.poll(lambda: len(be.hits),
                                     lambda v: v >= n, 5)
                assert hits == n, (n, be.hits)
                lines = _wait_lines(s, n)
                assert len(lines) == n, (n, lines[-5:])
                assert not select.select([c], [], [], 0)[0], \
                    "main answered before its upstream did"
                assert s.worker_pids() == workers, \
                    f"worker died at request {n}"
            finally:
                gate.set()
            assert _response(c) == 200
            if close:
                assert c.recv(1) == b""

        for _ in range(LIVE):
            with socket.create_connection(("127.0.0.1", s.listen_port),
                                          timeout=5) as c:
                one(c, close=True)
        with socket.create_connection(("127.0.0.1", s.listen_port),
                                      timeout=5) as c:
            for _ in range(LIVE):
                one(c, close=False)

        lines = _wait_lines(s, n)
        assert lines == [f"/evil/m {status}"] * n, lines[-5:]
        _assert_alive(s, master, workers)
    finally:
        be.close()


# two mirrors, both timing out in one timer pass (equal timeouts armed
# in one event expire in arming order): the fail-open one resumes into
# its phases and finishes inline (empty_gif), the fail-close one ends
# terminal. Open first: its resume posts the connection's write event,
# then the terminal resume runs the posted requests, the open mirror
# among them, which finishes and, holding the last reference, closes
# the connection while that write event is still posted
def _two_targets():
    common = ("xngin_enable on; xngin_group waf; xngin_timeout 100ms; "
              "log_subrequest on; access_log logs/sub.log sublog;")
    return (f"location /evil/open/ {{ {common} xngin_fail open; "
            "empty_gif; }\n"
            f"location /evil/close/ {{ {common} "
            "proxy_pass http://backend; }\n")


TWO_ORDERS = {"open_first": ("open", "close"),
              "close_first": ("close", "open")}


@pytest.mark.parametrize("proto", ["h1", "h2"])
@pytest.mark.parametrize("order", list(TWO_ORDERS))
def test_two_mirrors_resolved_in_one_pass(stack, order, proto):
    if proto == "h2":
        if not stacklib.HAVE_H2:
            pytest.skip("nginx built without http_v2")
        pytest.importorskip("h2.connection")
    first, second = TWO_ORDERS[order]
    main = ("location /m/ { "
            f"mirror /evil/{first}/m; mirror /evil/{second}/m; "
            "proxy_pass http://backend; }\n")
    s = stack(agents_rules=[_rules({"drop": True})], main_extra=SUBLOG,
              srv_extra="http2 on;" if proto == "h2" else "",
              loc_blocks=main + _two_targets()).start()
    master = s.master_pid()
    workers = s.worker_pids()

    if proto == "h2":
        n = H2_STREAMS
        _h2_requests(s, workers, n, 2)
    else:
        n = 0
        for _ in range(SEQ):
            n += 1
            _held_close(s)
            _wait_lines(s, 2 * n)
            assert s.worker_pids() == workers, \
                f"worker died at request {n}"
        with socket.create_connection(("127.0.0.1", s.listen_port),
                                      timeout=5) as c:
            for _ in range(KEEPALIVE):
                assert _send(c, close=False) == 200
                n += 1
                _wait_lines(s, 2 * n)

    lines = _wait_lines(s, 2 * n)
    assert sorted(lines) == sorted(["/evil/open/m 200",
                                    "/evil/close/m 503"] * n), lines[-6:]
    _assert_alive(s, master, workers)


H3_STREAMS = 20
# the main request's log line is written when it is freed: after the
# mirror let go of it, whichever way the mirror ended
H3_MAIN = ("location /m/ { mirror /evil/m; access_log logs/main.log "
           "sublog; proxy_pass http://backend; }\n")


def _main_lines(s):
    try:
        return s.log("main.log").splitlines()
    except FileNotFoundError:
        return []


if HAVE_AIOQUIC:
    class _H3Client(QuicConnectionProtocol):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.h3 = None
            self.events = asyncio.Queue()

        def quic_event_received(self, event):
            if self.h3 is not None:
                for ev in self.h3.handle_event(event):
                    self.events.put_nowait(ev)

    async def _h3_streams(s, workers):
        """H3_STREAMS requests on one QUIC connection, each answered
        before its mirror ends; the connection stays open until the
        mirror is done"""
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                verify_mode=ssl.CERT_NONE)
        async with aquic_connect("127.0.0.1", s.listen_port,
                                 configuration=cfg,
                                 create_protocol=_H3Client) as proto:
            proto.h3 = H3Connection(proto._quic)
            for n in range(1, H3_STREAMS + 1):
                sid = proto._quic.get_next_available_stream_id()
                proto.h3.send_headers(
                    sid, [(b":method", b"GET"), (b":scheme", b"https"),
                          (b":authority", b"t"), (b":path", b"/m/x")],
                    end_stream=True)
                proto.transmit()
                st, done = 0, False
                while not done:
                    ev = await asyncio.wait_for(proto.events.get(), 10)
                    if getattr(ev, "stream_id", None) != sid:
                        continue
                    if isinstance(ev, HeadersReceived):
                        st = int(dict(ev.headers)[b":status"])
                    if isinstance(ev, (HeadersReceived, DataReceived)):
                        done = ev.stream_ended
                assert st == 200, (n, st)
                logged = await asyncio.to_thread(
                    stacklib.poll, lambda: _main_lines(s),
                    lambda v: len(v) >= n, 5)
                assert len(logged) == n, (n, logged[-5:])
                assert s.worker_pids() == workers, \
                    f"worker died at stream {n}"


@pytest.mark.skipif(not stacklib.HAVE_H3,
                    reason="nginx built without http_v3")
@pytest.mark.skipif(not HAVE_AIOQUIC, reason="aioquic not installed")
@pytest.mark.parametrize("leg", TERMINAL_LEGS)
def test_h3_mirror_terminal_after_main_done(stack, leg):
    """the same over HTTP/3: the mirror's outcome ends the request
    stream (its own connection) while the QUIC connection lives on.
    The module takes a request stream whose request side ended (FIN
    read: rev->eof) for a client gone, so on h3 the outcome currently
    takes the client-gone path (the mirror finalized 499, the main
    request terminated, no mirror log line) instead of the terminal
    one; either way nothing may touch the stream after it ends"""
    rules, target, status = _leg(leg)
    s = stack(agents_rules=[rules], main_extra=SUBLOG,
              ssl=True, quic=True,
              loc_blocks=H3_MAIN + target).start()
    master = s.master_pid()
    workers = s.worker_pids()

    asyncio.run(asyncio.wait_for(_h3_streams(s, workers),
                                 H3_STREAMS * 6 + 10))

    assert _main_lines(s) == ["/m/x 200"] * H3_STREAMS
    # every mirror reached the agent (the stub takes a conn's NOTIFYs
    # one at a time, each after the leg's delay); those that ended on
    # the terminal path logged its status
    st = stacklib.poll(s.agents[0].stats,
                       lambda v: v.get("notifies", 0) >= H3_STREAMS, 15)
    assert st.get("notifies", 0) >= H3_STREAMS, st
    lines = _sub_lines(s)
    assert all(ln == f"/evil/m {status}" for ln in lines), lines[-5:]
    _assert_alive(s, master, workers)
