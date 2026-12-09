"""A background subrequest (mirror) into an inspected location (default
`xngin_internal on`) that gets a terminal outcome, the agent's deny or
the default fail-close 503, after the main request has finished. It
holds the last reference to the main request then, so its finalize
closes the HTTP/2 stream, or a `Connection: close` connection, while
the module is still resuming it from the agent's event: nothing may
touch the connection after that finalize (a write event posted there
ran on freed memory: a worker crash or heap use-after-free)."""

import os
import re
import socket
import threading

import pytest

import stacklib

SUBLOG = "log_format sublog '$uri $status';"
MAIN = "location /m/ { mirror /evil/m; proxy_pass http://backend; }\n"


def _target(timeout):
    return ("location /evil/ { xngin_enable on; xngin_group waf; "
            f"xngin_timeout {timeout}; log_subrequest on; "
            "access_log logs/sub.log sublog; proxy_pass http://backend; }\n")


def _rules(behavior):
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": "/evil/"},
                       "verdict": {"action": "deny", "status": 403},
                       "behavior": behavior}]}


# leg -> (agent behavior, the target's xngin_timeout, mirror status):
# a deny that comes after the main response, and an agent too slow for
# the timeout (the fail-close 503 comes from the timer)
LEGS = {
    "deny": ({"delay_ms": 50}, "5s", 403),
    "fail_close": ({"delay_ms": 500}, "100ms", 503),
}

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


def _send(sock, close):
    conn = "Connection: close\r\n" if close else ""
    sock.sendall(f"GET /m/x HTTP/1.1\r\nHost: t\r\n{conn}\r\n".encode())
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


@pytest.mark.parametrize("leg", list(LEGS))
def test_mirror_terminal_after_main_done(stack, leg):
    behavior, timeout, status = LEGS[leg]
    s = stack(agents_rules=[_rules(behavior)], main_extra=SUBLOG,
              loc_blocks=MAIN + _target(timeout)).start()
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

    assert s.request("/__xngin_probe__")[0] == 204
    log = s.error_log()
    assert "exited on signal" not in log
    assert "AddressSanitizer" not in log
    assert s.worker_pids() == workers
    assert _asan_reports({master} | workers) == []


H2_STREAMS = 20


@pytest.mark.parametrize("leg", list(LEGS))
def test_h2_mirror_terminal_after_main_done(stack, leg):
    """the same over HTTP/2: the mirror's finalize closes the stream
    (its fake connection) while the connection lives on"""
    if not stacklib.HAVE_H2:
        pytest.skip("nginx built without http_v2")
    h2c = pytest.importorskip("h2.connection")
    h2cfg = pytest.importorskip("h2.config")
    h2e = pytest.importorskip("h2.events")
    behavior, timeout, status = LEGS[leg]
    s = stack(agents_rules=[_rules(behavior)], main_extra=SUBLOG,
              srv_extra="http2 on;",
              loc_blocks=MAIN + _target(timeout)).start()
    master = s.master_pid()
    workers = s.worker_pids()

    with socket.create_connection(("127.0.0.1", s.listen_port),
                                  timeout=5) as c:
        conn = h2c.H2Connection(config=h2cfg.H2Configuration(
            client_side=True))
        conn.initiate_connection()
        for n in range(1, H2_STREAMS + 1):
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
            _wait_lines(s, n)
            assert s.worker_pids() == workers, f"worker died at stream {n}"

    lines = _wait_lines(s, H2_STREAMS)
    assert lines == [f"/evil/m {status}"] * H2_STREAMS, lines[-5:]
    assert s.request("/__xngin_probe__")[0] == 204
    log = s.error_log()
    assert "exited on signal" not in log
    assert "AddressSanitizer" not in log
    assert s.worker_pids() == workers
    assert _asan_reports({master} | workers) == []
