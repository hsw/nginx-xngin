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

import pytest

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


def _wait(pred, deadline=8.0):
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
    """vars.log once it has a line"""
    return s.wait_log(str.strip, name="vars.log")


TLOG_MAIN = ("log_format xngintlog 'rtt=$xngin_agent_rtt_us "
             "agent=$xngin_agent_us';")
TLOG_LOC = "access_log logs/time.log xngintlog;"


def _tlog(s):
    """(rtt, agent) in µs from the single line of the timing log"""
    line = s.wait_log(str.strip, name="time.log").strip()
    kv = dict(w.split("=", 1) for w in line.split())
    return int(kv["rtt"]), int(kv["agent"])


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
    log = s.wait_log("act=deny")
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
    assert "err=timeout" in s.wait_log("err=timeout")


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
                        "            xngin_group main timeout=10s;",
              timeout="10s", fail="close").start()
    assert [s.request(f"/b{i}")[0] for i in range(3)] == [200] * 3
    assert s.agents[1].fresh_stats().get("aborts", 0) == 0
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
                  f"  proxy_read_timeout 30s;\n"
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
            assert s.agents[0].fresh_stats().get("aborts", 0) == 0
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


def _recv_response(sock):
    """status and body length of one Content-Length response"""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    n = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            n = int(v)
    while len(body) < n:
        chunk = sock.recv(65536)
        if not chunk:
            break
        body += chunk
    return int(head.split(None, 2)[1]), len(body)


@pytest.mark.parametrize("withhold", [False, True],
                         ids=["body-sent", "body-withheld"])
def test_async_discarded_body_released_at_timeout(stack, withhold):
    """async + body inspection on a static location: nginx discards the
    request body (at once when it came with the headers, or reading it
    in the background), so the body filter never sends BODY LAST.  The
    timer must free the slot at the step timeout while the slow
    response is still being sent, instead of re-arming until it ends"""
    blocks = ("location = /static.bin { xngin_enable on;\n"
              "  xngin_group waf; xngin_mode async;\n"
              "  xngin_body_inspect on; xngin_timeout 2s;\n"
              "  limit_rate 64k; }")
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
    size = 512 * 1024       # ~7 s at limit_rate
    os.makedirs(os.path.join(s.root, "html"), exist_ok=True)
    with open(os.path.join(s.root, "html", "static.bin"), "wb") as f:
        f.write(b"s" * size)
    sock = socket.create_connection(("127.0.0.1", s.listen_port),
                                    timeout=10)
    try:
        t0 = time.time()
        sock.sendall(b"GET /static.bin HTTP/1.1\r\nHost: x\r\n"
                     b"Content-Length: 5\r\nConnection: close\r\n\r\n"
                     + (b"" if withhold else b"xxxxx"))
        # nginx's own count: the stub may be late to log the ABORT
        assert _wait(lambda: _streams(s) == 1), "no stream"
        assert _wait(lambda: _streams(s) == 0, deadline=3), \
            "stream of a discarded body not freed at the timeout"
        t_abort = time.time() - t0
        st, n = _recv_response(sock)
        t_end = time.time() - t0
        # the ABORT hit the stream the agent was holding
        st1 = s.agents[0].fresh_stats()
        assert st1.get("aborts", 0) == 1, st1
        assert st1.get("orphan_aborts", 0) == 0, st1
    finally:
        sock.close()
    assert st == 200 and n == size
    # the slot was freed while the response was still being sent
    assert t_end - t_abort > 1.0, (t_abort, t_end)
    assert s.agents[0].fresh_stats().get("verdicts", 0) == 0
    assert "exited on signal" not in s.error_log()


@pytest.mark.parametrize("req_ms,min_agent,max_rtt",
                         [(1500, 1_700_000, 1_300_000),
                          (100, 380_000, None)],
                         ids=["req-late", "req-early"])
def test_async_verdict_does_not_overwrite_response_verdict(stack, req_ms,
                                                           min_agent,
                                                           max_rtt):
    """xngin_response on with an async request step: the response
    verdict decides what the client gets.  An async request verdict
    that lands after it, while the response is still being sent, must
    leave the logged action, reason, score and RTT alone; its vars are
    still added.  In either order the agent time is the sum of both
    verdicts'"""
    late_req = {"default": {"action": "allow"},
                "rules": [{"match": {},
                           "behavior": {"delay_ms": req_ms},
                           "verdict": {"action": "deny", "status": 403,
                                       "reason": "late-req", "score": 5,
                                       "vars": {"tag": "req"}}}]}
    resp = {"default": {"action": "allow"}, "rules": [],
            "res_rules": [{"match": {}, "behavior": {"delay_ms": 300},
                           "verdict": {"action": "allow",
                                       "reason": "resp-ok",
                                       "score": 1}}]}
    s = stack(agents_rules=[late_req, resp],
              extra_groups={"areq": [0], "resp": [1]},
              loc_group="xngin_group areq mode=async;",
              main_extra=VLOG_MAIN + "\n    " + TLOG_MAIN,
              loc_extra="xngin_response on; xngin_response_group resp;\n"
                        "            xngin_res_body_max 1m;\n"
                        "            limit_rate 200k;\n            "
                        + VLOG_LOC + "\n            " + TLOG_LOC,
              timeout="5s").start()
    t0 = time.time()
    st, _, body = s.request("/big")
    assert st == 200 and len(body) == 512 * 1024
    # the request outlived the late request verdict
    assert time.time() - t0 > 1.9
    st1 = s.agents[1].fresh_stats()
    assert st1.get("res_notifies", 0) >= 1, st1
    assert st1.get("verdicts", 0) >= 1, st1
    assert _wait(lambda: s.agents[0].stats().get("verdicts", 0) >= 1)
    vlog = _vlog(s)
    assert "act=allow score=1 reason=resp-ok" in vlog, vlog
    assert "tag=req" in vlog, vlog
    rtt, agent = _tlog(s)
    # the RTT is the response verdict's (~300ms), not that of the
    # request verdict (~1500ms later, or ~100ms)
    assert rtt >= 250_000, (rtt, agent)
    assert max_rtt is None or rtt < max_rtt, (rtt, agent)
    # and not the sum of both
    assert agent - rtt >= 80_000, (rtt, agent)
    # both verdicts' agent time: ~300ms + the request verdict's delay
    assert agent >= min_agent, (rtt, agent)


def _typed(tag, inner):
    """raw_kv entry value: a field of type *tag* whose payload is the
    length-prefixed bytes *inner*"""
    return (tag, (xnap.enc_varint(len(inner)) + inner).hex())


def _async_head(stack, verdict, loc_extra):
    """async location, the verdict lands while the request body is
    withheld: the response headers see the variables it filled"""
    s = stack(agents_rules=[{"default": verdict, "rules": []}],
              timeout="5s",
              loc_extra="xngin_mode async;\n            " + loc_extra
              ).start()
    sock = _open_post(s.listen_port, "/h")
    try:
        assert _wait(lambda: s.agents[0].stats().get("verdicts", 0) >= 1)
        assert _wait(lambda: _streams(s) == 0)
    finally:
        st, head = _finish_post(sock)
    assert st == 200
    return s, head.lower()


def test_async_verdict_action_with_crlf_ignored(stack):
    """an action with CR/LF must not reach add_header: the request goes
    on normally under async, so it would split the response header"""
    _, head = _async_head(stack, {"action": "allow\r\nx-inj: 1"},
                          "add_header x-act $xngin_action always;")
    assert "x-inj" not in head, head
    assert "x-act:" not in head, head


def test_async_verdict_unknown_action_ignored(stack):
    s, head = _async_head(stack, {"action": "bogus", "score": 3},
                          "add_header x-act $xngin_action always;\n"
                          "            add_header x-score $xngin_score "
                          "always;")
    assert "x-act:" not in head, head
    assert "x-score: 3" in head, head


def test_async_verdict_wrong_type_fields_ignored(stack):
    """vars must be a KVL, score an INT and action a STR or BIN: a STR
    carrying the bytes of a valid KVL is not parsed as vars, a STR
    score leaves the INT one and an IPV4 action the STR one"""
    verdict = {"action": "allow", "score": 9,
               "raw_kv": [["vars", *_typed(xnap.VT_STR,
                                           xnap.enc_kv("xinj", "1"))],
                          ["score", *_typed(xnap.VT_STR, b"7")],
                          ["action", xnap.VT_IPV4, b"deny".hex()]]}
    _, head = _async_head(stack, verdict,
                          "add_header x-var $xngin_xinj always;\n"
                          "            add_header x-act $xngin_action "
                          "always;\n"
                          "            add_header x-score $xngin_score "
                          "always;")
    assert "x-var:" not in head, head
    assert "x-score: 9" in head, head
    assert "x-act: allow" in head, head


ALLOW = {"default": {"action": "allow"}, "rules": []}


def test_async_verdict_unknown_value_type_skipped(stack):
    """an entry of a reserved type is skipped: the score after it is
    still taken"""
    verdict = {"action": "allow", "score": 9,
               "raw_kv": [["x-future", 0x0d, "00"]]}
    _, head = _async_head(stack, verdict,
                          "add_header x-score $xngin_score always;")
    assert "x-score: 9" in head, head


def test_async_verdict_malformed_applies_nothing(stack):
    """an entry that does not decode voids the whole verdict: the vars
    before it are not taken either, and the log says err=proto"""
    verdict = {"action": "allow", "vars": {"xinj": "1"}, "score": 9,
               "raw_kv": [["x", xnap.VT_UINT32, "80" * 10 + "00"]]}
    s, head = _async_head(stack, verdict,
                          "add_header x-var $xngin_xinj always;\n"
                          "            add_header x-act $xngin_action "
                          "always;")
    assert "x-var:" not in head, head
    assert "x-act:" not in head, head
    assert "err=proto" in s.wait_log("err=proto"), s.access_log()
