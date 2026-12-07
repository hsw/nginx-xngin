"""DISCON drains the agent's conn: no new stream goes to it, the streams
in flight on it still get their verdicts (or their xngin_timeout), and
the engine closes it once the last one has ended and what is queued for
the agent is written, then connects again. A DISCON with no stream open
and nothing queued closes the conn at once. An agent that
closes the conn while it drains fails or retries the rest like on any
lost conn."""

import json
import os
import signal
import threading
import time

import pytest

import stacklib
from resp_tap_util import Backend, raw_get, wait_stats
import xnap

LOG_FORMAT = ("log_format dlog "
              "'$uri $status err=$xngin_error agent=$xngin_agent';")
LOG = "access_log logs/drain.log dlog;"

# DISCON code 2 (overloaded), sent by the stub in place of a verdict
DISCON = xnap.enc_frame(
    xnap.FT_DISCON, 0, 0, 0,
    xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(2)))
    + xnap.enc_kv("reason", "drain-test"))

# the stub answers a conn's NOTIFYs in order: /slow's verdict is held
# back, so it is still in flight when a later request brings the DISCON
RULES = {"default": {"action": "allow"}, "rules": [
    # the DISCON, then the held verdicts
    {"match": {"uri_contains": "/discon"},
     "behavior": {"raw_hex": DISCON.hex(), "then_held": True}},
    # the DISCON alone: the held verdicts never go out
    {"match": {"uri_contains": "/dsolo"},
     "behavior": {"raw_hex": DISCON.hex()}},
    # the verdict, then the DISCON: nothing left in flight
    {"match": {"uri_contains": "/bye"}, "verdict": {"action": "allow"},
     "behavior": {"after_hex": DISCON.hex()}},
    {"match": {"uri_contains": "/slow"},
     "verdict": {"action": "deny", "status": 409},
     "behavior": {"hold": True}},
    {"match": {"uri_contains": "/after"},
     "verdict": {"action": "deny", "status": 403}}]}

BACKUP = {"default": {"action": "deny", "status": 418}, "rules": []}


def _stack(stack, agents_rules, **kw):
    return stack(agents_rules=agents_rules, main_extra=LOG_FORMAT,
                 srv_extra=LOG, loglevel="info", **kw).start()


def _conns(s, addr):
    for g in s.status()["groups"]:
        for a in g["agents"]:
            if a["addr"] == addr:
                return a["conns"]
    return []


def _streams(s, addr):
    return sum(c["streams"] for c in _conns(s, addr))


def _line(s, uri):
    """the drain.log line of `uri` (waits for it), without the uri"""
    log = s.wait_log(lambda t: stacklib.uri_lines(t, uri), name="drain.log")
    lines = stacklib.uri_lines(log, uri)
    assert len(lines) == 1, lines
    return lines[0].split(" ", 1)[1]


class _Bg:
    """a request in a thread: (status, end time)"""

    def __init__(self, s, path, **kw):
        self.res = None
        self.body = None
        self.th = threading.Thread(target=self._run, args=(s, path, kw))
        self.th.start()

    def _run(self, s, path, kw):
        st, _, self.body = s.request(path, timeout=12, **kw)
        self.res = (st, time.monotonic())

    def join(self, timeout=15):
        self.th.join(timeout)
        assert self.res is not None, "request did not finish"
        return self.res


def _wait_streams(s, addr, n, timeout=3.0):
    got = stacklib.poll(lambda: _streams(s, addr), lambda v: v >= n,
                        timeout)
    assert got >= n, _conns(s, addr)


def _wait_ready(s, a, timeout=5.0):
    cs = stacklib.poll(lambda: _conns(s, a.addr),
                       lambda cs: cs and all(c["ready"] and not c["draining"]
                                             for c in cs), timeout)
    assert cs and all(c["ready"] and not c["draining"] for c in cs), cs


def test_in_flight_stream_gets_its_verdict_after_discon(stack):
    """/slow is in flight when /discon brings the DISCON, and its
    verdict comes after it on the same conn: /slow gets that verdict
    (409), not the fail policy.  The /discon stream, which the DISCON
    answered, waits for xngin_timeout and then gets the fail policy: the
    draining conn takes no retry.  Then the conn closes and connects
    again"""
    s = _stack(stack, [RULES], timeout="3s", fail="close")
    a = s.agents[0]
    slow = _Bg(s, "/slow")
    _wait_streams(s, a.addr, 1)
    t0 = time.monotonic()
    disc = _Bg(s, "/discon")
    st, end = slow.join()
    assert st == 409, st
    assert end - t0 < 1.5, f"/slow took {end - t0:.2f}s"
    cs = _conns(s, a.addr)
    assert len(cs) == 1 and cs[0]["draining"] and cs[0]["streams"] == 1, cs
    # no other conn is ready: a new request gets the fail policy at
    # once, as when the group has none, and is not held for the drain
    t1 = time.monotonic()
    assert s.request("/new")[0] == 503
    assert time.monotonic() - t1 < 1.0
    st, end = disc.join()
    assert st == 503, st
    assert end - t0 >= 2.5, f"/discon took {end - t0:.2f}s"
    assert _line(s, "/discon").startswith("503 err=timeout"), \
        _line(s, "/discon")
    _wait_ready(s, a)
    assert s.request("/after")[0] == 403
    assert a.fresh_stats()["conns"] == 2
    log = s.error_log()
    assert "conn drained after DISCON, closing" in log, log[-600:]


def test_new_request_during_drain_skips_the_conn(stack):
    """while the primary drains, a new request goes to the backup agent:
    the primary sees no NOTIFY for it.  The DISCON's own stream, at its
    xngin_timeout, is retried on the backup, not on the draining conn"""
    s = _stack(stack, [RULES, BACKUP], timeout="8s", fail="close",
               server_suffix=["", " backup"])
    a0, a1 = s.agents
    slow = _Bg(s, "/slow")
    _wait_streams(s, a0.addr, 1)
    disc = _Bg(s, "/discon")
    assert slow.join()[0] == 409
    cs = _conns(s, a0.addr)
    assert any(c["draining"] for c in cs), cs
    n0 = a0.fresh_stats()["notifies"]
    assert s.request("/new")[0] == 418
    assert _line(s, "/new") == f"418 err=- agent={a1.addr}"
    # still the same drain: /new was picked while the primary drained
    cs = _conns(s, a0.addr)
    assert len(cs) == 1 and cs[0]["draining"], cs
    assert a0.fresh_stats()["notifies"] == n0
    assert disc.join()[0] == 418
    assert _line(s, "/discon").endswith(f"agent={a1.addr}"), \
        _line(s, "/discon")


def test_agent_closes_while_draining(stack):
    """the primary dies while /slow and the DISCON's own stream are in
    flight on its draining conn: both are sent again to the backup at
    once, as on any lost conn"""
    s = _stack(stack, [RULES, BACKUP], timeout="6s", fail="close",
               server_suffix=["", " backup"])
    a0, a1 = s.agents
    slow = _Bg(s, "/slow")
    _wait_streams(s, a0.addr, 1)
    disc = _Bg(s, "/dsolo")
    cs = stacklib.poll(lambda: _conns(s, a0.addr),
                       lambda cs: any(c["draining"] for c in cs), 2.0)
    assert any(c["draining"] and c["streams"] == 2 for c in cs), cs
    t0 = time.monotonic()
    os.kill(a0.proc.pid, signal.SIGKILL)
    for bg in (slow, disc):
        st, end = bg.join()
        assert st == 418, st
        assert end - t0 < 1.0, f"took {end - t0:.2f}s after the kill"


def test_discon_with_nothing_in_flight_closes_at_once(stack):
    """the DISCON comes after the verdict of the conn's only stream:
    no stream is left, so the conn closes at once and connects again"""
    s = _stack(stack, [RULES], timeout="3s", fail="close")
    a = s.agents[0]
    assert s.request("/bye")[0] == 200
    log = s.wait_log("sent DISCON", name="error.log")
    assert "sent DISCON code 2 (overloaded)" in log, log[-600:]
    conns = stacklib.poll(lambda: a.fresh_stats().get("conns", 0),
                          lambda n: n >= 2, 5.0)
    assert conns >= 2, conns
    _wait_ready(s, a)
    assert s.request("/after")[0] == 403
    # closed as a protocol close, not drained
    assert "conn drained after DISCON" not in s.error_log()


@pytest.mark.parametrize("fail,want", [("close", 503), ("open", 200)])
def test_silent_agent_after_discon_times_out(stack, fail, want):
    """the agent sends DISCON and nothing more: the stream it answered
    waits for xngin_timeout, then gets the fail policy (one agent: no
    other conn to retry on)"""
    s = _stack(stack, [RULES], timeout="1s", fail=fail)
    t0 = time.monotonic()
    st = s.request("/dsolo")[0]
    took = time.monotonic() - t0
    assert st == want, st
    assert took >= 0.9, f"answered after {took:.2f}s"
    assert _line(s, "/dsolo").startswith(f"{want} err=timeout"), \
        _line(s, "/dsolo")


def test_streamed_body_replacement_on_a_draining_conn(stack):
    """after the DISCON the conn's only stream is /bstream's, whose
    held body-stream verdict then arrives: the stream leaves the table
    and is added back for the BODY frame, which comes 3 s later.  In
    between the conn keeps draining with that one stream, and sends no
    PING ahead of its interval; then the request gets the replaced
    body and the conn closes"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/bye"}, "verdict": {"action": "allow"},
         "behavior": {"after_hex": DISCON.hex(), "held_after": True}},
        {"match": {"uri_contains": "/bstream"},
         "verdict": {"action": "allow", "body_stream": True},
         "behavior": {"hold": True, "stream_body": "REPLACED-BODY",
                      "body_delay_ms": 3000}}]}
    s = _stack(stack, [rules], timeout="5s", fail="close",
               loc_extra="xngin_body_inspect on; xngin_body_replace on;")
    a = s.agents[0]
    bs = _Bg(s, "/bstream", method="POST", data=b"original")
    # the stub has /bstream's whole body, so its verdict is held
    st = stacklib.poll(lambda: a.fresh_stats(),
                       lambda x: x["req_last"] >= 1, 3.0)
    assert st["req_last"] >= 1, st
    pings = st["pings"]
    t0 = time.monotonic()
    assert s.request("/bye")[0] == 200
    time.sleep(0.5)
    cs = _conns(s, a.addr)
    assert len(cs) == 1 and cs[0]["draining"] and cs[0]["streams"] == 1, cs
    st, end = bs.join()
    assert st == 200, st
    assert end - t0 >= 2.9, f"/bstream took {end - t0:.2f}s"
    assert json.loads(bs.body)["body"] == "REPLACED-BODY", bs.body
    _wait_ready(s, a)
    st = a.fresh_stats()
    assert st["conns"] == 2
    # no PING before ping_interval (10 s), on either conn
    assert st["pings"] == pings, st["pings"]
    assert "conn drained after DISCON, closing" in s.error_log()


def test_discon_waits_for_a_queued_tap_tail(stack):
    """the agent stops reading; a response tap queues all its frames,
    LAST included, and frees its stream; then the DISCON comes with no
    stream open but frames still queued.  The conn drains instead of
    closing: once the agent reads again it gets the whole tap, LAST
    included, and only then does the conn close and connect again"""
    # past what the socket buffers take, under half the send queue
    src = (b"<html>" + b"x" * (6 << 20) + b"</html>")
    rules = {"default": {"action": "allow"}, "rules": [],
             "rcvbuf": 1024, "usr1_hex": DISCON.hex(), "usr2_resume": True,
             "res_rules": [{"match": {"uri_contains": "/t/stall"},
                            "behavior": {"stall": True}}]}
    ct = {"Content-Type": "text/html"}
    be = Backend({"/t/stall": {"headers": ct, "body": b"<html>s</html>"},
                  "/t/big": {"headers": ct, "body": src}})
    try:
        s = _stack(stack, [rules], timeout="8s",
                   group_extra="send_queue 32m;",
                   loc_blocks="location /t/ { xngin_group waf; "
                              "xngin_response async; "
                              "xngin_res_body_max 8m; "
                              f"proxy_pass http://127.0.0.1:{be.port}; }}\n")
        a = s.agents[0]
        assert raw_get(s.listen_port, "/t/stall")[0] == 200
        # the stub read /t/stall's LAST: it stops reading until SIGUSR2
        st = wait_stats(a, lambda x: any(
            "/t/stall" in (r.get("uri") or "") and r["last"]
            for r in x["res_streams"]))
        assert any("/t/stall" in (r.get("uri") or "") and r["last"]
                   for r in st["res_streams"]), st["res_streams"]
        st, _, body, _ = raw_get(s.listen_port, "/t/big", timeout=10)
        assert st == 200 and body == src
        cs = stacklib.poll(lambda: _conns(s, a.addr),
                           lambda cs: cs and cs[0]["streams"] == 0
                           and cs[0]["out_bytes"] > 0, 2.0)
        assert cs[0]["streams"] == 0 and cs[0]["out_bytes"] > 0, cs
        os.kill(a.proc.pid, signal.SIGUSR1)
        cs = stacklib.poll(lambda: _conns(s, a.addr),
                           lambda cs: cs and cs[0]["draining"], 2.0)
        assert cs[0]["draining"] and cs[0]["streams"] == 0, cs
        assert cs[0]["out_bytes"] > 0, cs
        os.kill(a.proc.pid, signal.SIGUSR2)
        st = wait_stats(a, lambda x: any(
            "/t/big" in (r.get("uri") or "") and r["last"]
            for r in x["res_streams"]), 10.0)
        rs = [r for r in st["res_streams"] if "/t/big" in (r.get("uri") or "")]
        assert len(rs) == 1 and rs[0]["last"], rs
        assert rs[0]["len"] == len(src) and not rs[0]["trunc"], rs
        _wait_ready(s, a)
        assert a.fresh_stats()["conns"] == 2
        assert "conn drained after DISCON, closing" in s.error_log()
    finally:
        be.close()


def test_discon_nested_past_the_cap_closes_at_once(stack):
    """a DISCON whose payload nests a list past the cap is a malformed
    frame (SPEC §3.2): the conn closes at once, without a drain, and
    the stream in flight gets the fail policy"""
    deep = [("k", "v")]
    for _ in range(xnap.MAX_KVL_DEPTH):
        deep = [("k", deep)]
    bad = xnap.enc_frame(xnap.FT_DISCON, 0, 0, 0,
                         xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32,
                                                      xnap.enc_varint(2)))
                         + xnap.enc_kv("x", deep))
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/dsolo"},
         "behavior": {"raw_hex": bad.hex()}},
        {"match": {"uri_contains": "/slow"},
         "verdict": {"action": "deny", "status": 409},
         "behavior": {"hold": True}}]}
    s = _stack(stack, [rules], timeout="3s", fail="close")
    a = s.agents[0]
    slow = _Bg(s, "/slow")
    _wait_streams(s, a.addr, 1)
    t0 = time.monotonic()
    disc = _Bg(s, "/dsolo")
    for bg in (slow, disc):
        st, end = bg.join()
        assert st == 503, st
        assert end - t0 < 1.0, f"took {end - t0:.2f}s"
    log = s.error_log()
    assert "nested deeper" in log, log[-600:]
    assert "conn drained after DISCON" not in log
