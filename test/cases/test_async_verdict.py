"""`xngin_mode async`: the verdict is logged and the stream slot freed.

An async step dispatches its NOTIFY and the request goes on.  The
verdict that comes back must fill the log fields ($xngin_action,
$xngin_score, vars) without touching the request or response, and free
the agent stream slot at once.  An agent that never answers must not
hold the slot past the step timeout.

The request is kept in flight by a POST whose body has not arrived yet
(no body inspection: the access phase runs before the proxy reads the
body), so the slot can be checked while the request is still alive.
"""

import os
import socket
import time

import xnap


def _streams(s):
    return sum(c["streams"] for g in s.status()["groups"]
               for a in g["agents"] for c in a["conns"])


def _open_post(port, path, n=5):
    """headers sent, body withheld: the request waits in the proxy's
    body read"""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\n"
                 f"Content-Length: {n}\r\nConnection: close\r\n\r\n"
                 .encode())
    return sock


def _finish_post(sock, n=5):
    sock.sendall(b"x" * n)
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    sock.close()
    head, _, _ = data.partition(b"\r\n\r\n")
    return int(head.split(None, 2)[1]), head.decode(errors="replace")


def _wait(pred, deadline=3.0):
    end = time.time() + deadline
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


DENY_WITH_EFFECTS = {
    "default": {"action": "deny", "status": 403, "reason": "would-block",
                "score": 77, "vars": {"tag": "seen"},
                "res_hdr_set": {"x-async-res": "1"},
                "hdr_set": {"x-async-req": "1"}},
    "rules": []}


# reason and vars are not in the harness log format: a second log
# carries them for the locations that need them
VLOG_MAIN = ("log_format xnginvlog 'act=$xngin_action score=$xngin_score "
             "reason=$xngin_reason tag=$xngin_tag';")
VLOG_LOC = ("access_log logs/access.log xnginlog;\n"
            "            access_log logs/vars.log xnginvlog;")


def _vlog(s):
    with open(os.path.join(s.root, "logs", "vars.log")) as f:
        return f.read()


def test_async_verdict_logged_and_slot_freed(stack):
    """the verdict lands while the request is in flight: the slot is
    free at once, the log carries the verdict, and none of its effects
    reach the request or the response"""
    s = stack(agents_rules=[DENY_WITH_EFFECTS], timeout="5s",
              main_extra=VLOG_MAIN,
              loc_extra="xngin_mode async;\n            " + VLOG_LOC).start()
    sock = _open_post(s.listen_port, "/a")
    try:
        assert _wait(lambda: s.agents[0].stats().get("verdicts", 0) >= 1)
        assert _wait(lambda: _streams(s) == 0), \
            "async stream slot held after its verdict"
    finally:
        st, head = _finish_post(sock)
    assert st == 200
    assert "x-async-res" not in head.lower()
    time.sleep(0.2)
    log = s.access_log()
    assert "act=deny" in log and "score=77" in log, log
    vlog = _vlog(s)
    assert "reason=would-block" in vlog and "tag=seen" in vlog, vlog


def test_async_verdict_does_not_change_request_headers(stack):
    """hdr-set from an async verdict that arrives before the proxy
    builds the upstream request must not reach the backend"""
    s = stack(agents_rules=[DENY_WITH_EFFECTS], timeout="5s",
              loc_extra="xngin_mode async;").start()
    sock = _open_post(s.listen_port, "/echo")
    try:
        assert _wait(lambda: s.agents[0].stats().get("verdicts", 0) >= 1)
        time.sleep(0.1)
        sock.sendall(b"x" * 5)
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    assert b" 200 " in data.split(b"\r\n", 1)[0]
    assert b"x-async-req" not in data.lower()


def test_async_verdict_never_sent_frees_slot_at_timeout(stack):
    """an agent that never answers: the step timeout frees the slot
    and ABORTs the stream; the request is not affected"""
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {}, "behavior": {"drop": True},
                        "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[rules], timeout="200ms",
              loc_extra="xngin_mode async;").start()
    sock = _open_post(s.listen_port, "/t")
    try:
        assert _wait(lambda: s.agents[0].stats().get("aborts", 0) >= 1), \
            "no ABORT after the step timeout"
        assert _streams(s) == 0, "async stream slot held past the timeout"
    finally:
        st, _ = _finish_post(sock)
    assert st == 200
    time.sleep(0.2)
    assert "err=timeout" in s.access_log()


def test_async_verdict_before_blocking_step_still_ignored(stack):
    """a chain async -> blocking: the blocking step's dispatch takes the
    slot over; the async agent's verdict must not decide the request"""
    guard = {"default": {"action": "deny", "status": 403,
                         "reason": "guard"}, "rules": []}
    allow = {"default": {"action": "allow"},
             "rules": [{"match": {}, "behavior": {"delay_ms": 200},
                        "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[guard, allow],
              extra_groups={"guard": [0], "main": [1]},
              loc_group="xngin_group guard mode=async;\n"
                        "            xngin_group main;",
              timeout="2s").start()
    got = [s.request(f"/c{i}")[0] for i in range(3)]
    assert got == [200] * 3
    assert _wait(lambda: _streams(s) == 0)


DROP = {"default": {"action": "allow"},
        "rules": [{"match": {}, "behavior": {"drop": True},
                   "verdict": {"action": "allow"}}]}


def test_async_step_timeout_does_not_cut_blocking_step(stack):
    """async step timeout=50ms, then a blocking step whose agent needs
    300ms: the async timer must not end the blocking wait"""
    slow_allow = {"default": {"action": "allow"},
                  "rules": [{"match": {}, "behavior": {"delay_ms": 300},
                             "verdict": {"action": "allow"}}]}
    s = stack(agents_rules=[DROP, slow_allow],
              extra_groups={"audit": [0], "main": [1]},
              loc_group="xngin_group audit mode=async timeout=50ms;\n"
                        "            xngin_group main timeout=2s;",
              timeout="2s", fail="close").start()
    assert [s.request(f"/b{i}")[0] for i in range(3)] == [200] * 3
    assert s.agents[1].stats().get("aborts", 0) == 0
    # the blocking dispatch took the async stream over (no ABORT)
    assert _wait(lambda: _streams(s) == 0)


def test_async_tail_after_blocking_step_times_out(stack):
    """blocking step, then an async tail whose agent never answers:
    the tail's slot is freed at its timeout while the request is still
    in flight"""
    s = stack(agents_rules=[ALLOW, DROP],
              extra_groups={"main": [0], "audit": [1]},
              loc_group="xngin_group main;\n"
                        "            xngin_group audit mode=async;",
              timeout="200ms").start()
    sock = _open_post(s.listen_port, "/tail")
    try:
        assert _wait(lambda: s.agents[1].stats().get("aborts", 0) >= 1), \
            "async tail never timed out"
        assert _streams(s) == 0
    finally:
        st, _ = _finish_post(sock)
    assert st == 200


def test_async_body_stream_left_by_redirect_is_released(stack):
    """async + body inspection, then try_files hops to a location with
    no xngin: the old ctx's stream never gets LAST.  Its timer must
    release it (ABORT) while the request is still alive, here held in
    the fallback's body read, without reading the new location's
    config.  Request cleanup would also ABORT it, but only once the
    request ends"""
    blocks = ("location = /up { xngin_enable on; xngin_group waf;\n"
              "  xngin_mode async; xngin_body_inspect on;\n"
              "  xngin_timeout 200ms; try_files /nonexistent @fb; }\n"
              "location @fb { proxy_pass http://backend; }")
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
    sock = _open_post(s.listen_port, "/up")
    try:
        assert _wait(lambda: s.agents[0].stats().get("aborts", 0) >= 1), \
            "stream left by the redirect not ABORTed while the request lives"
        assert _streams(s) == 0
    finally:
        st, _ = _finish_post(sock)
    assert st == 200
    assert "exited on signal" not in s.error_log()


class HangBackend:
    """A listener that never accepts: nginx connects (the kernel
    completes the handshake), sends its request and waits for an answer
    that never comes, which keeps the request alive until close()"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def close(self):
        self.sock.close()


def test_async_upload_timer_outlives_error_page_hop(stack):
    """async + body inspection on a chunked upload: the step timer
    fires while the body still streams (the ctx is current, so it may
    not release yet), then a chunk over client_max_body_size makes
    nginx answer 413 through error_page.  The hop leaves the old ctx
    behind without LAST; the timer must keep checking and free the slot
    while the fallback is still running"""
    hang = HangBackend()
    try:
        blocks = ("location = /ch { xngin_enable on; xngin_group waf;\n"
                  "  xngin_mode async; xngin_body_inspect on;\n"
                  "  xngin_timeout 200ms; client_max_body_size 64;\n"
                  "  error_page 413 = @fb; proxy_pass http://backend; }\n"
                  "location @fb { proxy_pass_request_body off;\n"
                  f"  proxy_read_timeout 10s;\n"
                  f"  proxy_pass http://127.0.0.1:{hang.port}; }}")
        s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
        sock = socket.create_connection(("127.0.0.1", s.listen_port),
                                        timeout=5)
        try:
            sock.sendall(b"POST /ch HTTP/1.1\r\nHost: x\r\n"
                         b"Transfer-Encoding: chunked\r\n\r\n"
                         b"a\r\n0123456789\r\n")
            assert _wait(lambda: _streams(s) == 1)
            # past the step timeout with the upload still running
            time.sleep(0.6)
            assert s.agents[0].stats().get("aborts", 0) == 0
            assert _streams(s) == 1
            sock.sendall(b"80\r\n" + b"B" * 128 + b"\r\n")
            assert _wait(lambda: s.agents[0].stats().get("aborts", 0)
                         >= 1), \
                "stream left by the error_page hop not ABORTed"
            assert _streams(s) == 0
        finally:
            sock.close()
    finally:
        hang.close()
    assert "exited on signal" not in s.error_log()


ALLOW = {"default": {"action": "allow"}, "rules": []}
