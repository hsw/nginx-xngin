"""A misbehaving agent on its own conn: PING floods, HELLO values that
break the conn, a second AGENT_HELLO. The engine must bound what it
queues for the agent and keep the conn recoverable."""

import json
import os
import signal
import time

import xnap

ALLOW = {"default": {"action": "allow"}, "rules": []}
STATUS = "location = /status { xngin_status; }"


def _conns(s):
    st, _, body = s.request("/status")
    assert st == 200, st
    return json.loads(body)["groups"][0]["agents"][0]["conns"]


def _wait(pred, timeout, what):
    deadline = time.monotonic() + timeout
    while True:
        v = pred()
        if v:
            return v
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.05)


def _ping_burst(s, marks):
    """SIGUSR1: the stub sends its rules.ping_burst, then a frame of
    type 0x63. Waits until the engine logged that frame, so every PING
    before it has been handled."""
    os.kill(s.agents[0].proc.pid, signal.SIGUSR1)
    _wait(lambda: s.error_log().count("unknown frame type 99") > marks,
          30, "the end-of-burst marker frame")


def test_ping_flood_queues_one_pong(stack):
    """An agent that stops reading and floods PINGs: the engine keeps
    at most one PONG queued instead of one per PING (2000 x 8 KB
    PINGs would queue ~16 MB of PONGs)."""
    rules = dict(ALLOW, ping_burst={"count": 2000, "size": 8000,
                                    "stall": True})
    s = stack(agents_rules=[rules], loc_blocks=STATUS).start()
    _ping_burst(s, 0)
    out = _conns(s)[0]["out_bytes"]
    assert out < 64 * 1024, f"{out} bytes queued for a stalled agent"


def test_ping_over_send_queue_mark_gets_no_pong(stack):
    """A conn whose send queue is over its high-water mark queues no
    PONG, even when none is pending: the queue does not grow for
    PINGs."""
    rules = {"rcvbuf": 1024, "default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/stall"},
                        "behavior": {"stall": True}}],
             "ping_burst": {"count": 3, "size": 4000}}
    s = stack(agents_rules=[rules], timeout="100ms", loc_blocks=STATUS,
              group_extra="send_queue 2k;").start()
    s.request("/stall")      # the agent stops reading
    # back the queue up past the 2k mark (see
    # test_send_queue_high_water_fails_pick for the slack it fills)
    pad = {"x-pad-%d" % i: "y" * 3000 for i in range(5)}
    out = 0
    for _ in range(60):
        s.request("/", headers=pad)
        out = _conns(s)[0]["out_bytes"]
        if out >= 2048:
            break
    assert out >= 2048
    _ping_burst(s, 0)
    after = _conns(s)[0]["out_bytes"]
    assert after == out, f"PONG queued over the mark: {out} -> {after}"


def test_hello_max_frame_below_floor_fails_handshake(stack):
    """AGENT_HELLO max-frame-size 6 leaves no room for any frame. The
    engine fails that handshake; the agent's next conn, with a normal
    HELLO, serves requests."""
    rules = dict(ALLOW, hello_seq=[{"max_frame": 6}])
    s = stack(agents_rules=[rules], agent_ready=False,
              loc_blocks=STATUS).start()
    _wait(lambda: s.request("/")[0] == 200, 8,
          "a request answered after the reconnect")
    assert "max-frame-size 6" in s.error_log()


def test_hello_values_reset_on_reconnect(stack):
    """Values one AGENT_HELLO lowered (legal ones) apply to that conn
    only: after the agent closes it, the next conn starts from the
    configured values and takes the new HELLO's."""
    rules = dict(ALLOW, hello_seq=[{"max_frame": 2048, "max_streams": 1,
                                    "close": True}])
    s = stack(agents_rules=[rules], agent_ready=False,
              loc_blocks=STATUS).start()
    _wait(lambda: s.agents[0].stats().get("conns", 0) >= 2, 8,
          "the agent's second conn")
    c = _wait(lambda: [c for c in _conns(s) if c["ready"]], 8,
              "a ready conn")[0]
    assert c["max_streams"] == 4096, c
    # a NOTIFY over the first HELLO's 2048-byte cap
    st, _, _ = s.request("/" + "u" * 3000)
    assert st == 200, st


def test_second_agent_hello_not_applied(stack):
    """A second AGENT_HELLO on a ready conn is a protocol error: the
    engine closes that conn instead of lowering max-streams under live
    streams, and the reconnect negotiates afresh."""
    rules = dict(ALLOW, hello_seq=[{"hello_again": {"max_streams": 1}}])
    s = stack(agents_rules=[rules], agent_ready=False,
              loc_blocks=STATUS).start()
    c = _wait(lambda: [c for c in _conns(s) if c["ready"]], 8,
              "a ready conn")[0]
    assert c["max_streams"] == 4096, c
    assert "second AGENT_HELLO" in s.error_log()


# the send-queue stall check runs on the ping timer: with a 40 s
# interval its first tick comes after the 30 s drain timeout, and the
# missed-pong close (a third tick) cannot come before it
DRAIN_GROUP = "ping_interval 40s;"
DRAIN_TICK = 40
PAD = {"x-pad": "p" * 6000}


def _out_bytes(s):
    return s.status()["groups"][0]["agents"][0]["conns"][0]["out_bytes"]


def _back_up(s, mark, timeout=20):
    """send padded requests until the conn's send queue holds `mark`
    bytes: past what the socket and the stub's own buffers take
    (some 0.5 MB on a unix socket), so the agent cannot drain it in
    one read"""
    t0 = time.monotonic()
    while _out_bytes(s) < mark:
        assert time.monotonic() - t0 < timeout, \
            f"the send queue never reached {mark} bytes"
        assert s.request("/", headers=PAD)[0] == 200


def test_slow_steady_agent_keeps_the_conn(stack):
    """An agent that reads slowly but steadily, behind a request backlog
    that never empties for longer than the 30 s drain timeout, is making
    progress: the stall check leaves its conn alone and the NOTIFYs keep
    arriving on it."""
    rules = dict(ALLOW, rcvbuf=4096, read_bps=20000)
    s = stack(agents_rules=[rules], loc_extra="xngin_mode async;",
              group_extra=DRAIN_GROUP).start()
    t0 = time.monotonic()
    tick = t0 + DRAIN_TICK
    _back_up(s, 512 * 1024)
    # then offer a few times what the agent reads, sampling the queue
    # after every request: it must never be seen empty, or the stall
    # clock would restart without any write progress
    samples, mark = [], None
    while time.monotonic() < tick + 5:
        assert s.request("/", headers=PAD)[0] == 200
        now = time.monotonic()
        samples.append((round(now - t0, 2), _out_bytes(s)))
        if mark is None and now > tick:
            mark = s.agents[0].stats()["notifies"]
        time.sleep(0.05)
    log = s.error_log()
    assert "send queue stalled" not in log, log[-600:]
    # sampled every ~0.1 s from before the stall clock's 30 s to past
    # the first stall check, never empty
    assert samples[0][0] < DRAIN_TICK - 32, samples[:3]
    assert samples[-1][0] > DRAIN_TICK + 2, samples[-3:]
    assert len(samples) > 10 * (samples[-1][0] - samples[0][0]) / 2, \
        len(samples)
    assert min(q for _, q in samples) > 0, \
        [x for x in samples if x[1] == 0][:5]
    assert mark is not None
    _wait(lambda: s.agents[0].stats()["notifies"] > mark, 10,
          f"more NOTIFYs than {mark}")
    st = s.agents[0].stats()
    assert st["conns"] == 1, st


def test_stopped_agent_closed_as_stalled(stack):
    """An agent that stops reading with requests queued for it is closed
    by the stall check once nothing was written for the drain timeout,
    before the missed pongs would close it; the agent's next conn
    carries NOTIFYs again."""
    rules = {"rcvbuf": 4096, "default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/stall"},
                        "behavior": {"stall": True}}]}
    s = stack(agents_rules=[rules], loc_extra="xngin_mode async;",
              group_extra=DRAIN_GROUP).start()
    assert s.request("/stall")[0] == 200     # the agent stops reading
    _back_up(s, 1024 * 1024)
    _wait(lambda: "send queue stalled" in s.error_log(), 2 * DRAIN_TICK + 5,
          "the stall close")
    assert "missed pongs" not in s.error_log()
    _wait(lambda: s.agents[0].stats().get("conns", 0) >= 2, 10,
          "the agent's second conn")
    _wait(lambda: any(c["ready"] for c in
                      s.status()["groups"][0]["agents"][0]["conns"]),
          10, "the new conn ready")
    # the stalled conn is gone, so a NOTIFY counted now came on the new
    # one (a 200 alone could be a shed async NOTIFY)
    base = s.agents[0].stats()["notifies"]
    _wait(lambda: s.request("/")[0] == 200
          and s.agents[0].stats()["notifies"] > base, 10,
          "a NOTIFY on the new conn")


def _entry(name, tag, value):
    """one KV entry with its value bytes as given"""
    return (bytes([len(name)]) + name.encode() + bytes([tag]) + value)


def test_hello_reserved_type_entries_skipped(stack):
    """AGENT_HELLO entries of a reserved value type (SPEC §2.2) are
    skipped, even under a known name: a reserved-type `version` after
    the real one does not clear it, and the first conn handshakes."""
    raw = (_entry("version", 0x0d, b"\x00")
           + _entry("capabilities", 0x0e, b"\x01\x00"))
    rules = dict(ALLOW, hello_raw_kv_hex=raw.hex())
    s = stack(agents_rules=[rules], agent_ready=False,
              loc_blocks=STATUS).start()
    _wait(lambda: [c for c in _conns(s) if c["ready"]], 8, "a ready conn")
    assert s.request("/")[0] == 200
    assert s.agents[0].fresh_stats()["conns"] == 1, "the agent reconnected"
    assert "version mismatch" not in s.error_log()


def test_hello_malformed_nested_entry_fails_handshake(stack):
    """An AGENT_HELLO whose nested KVL holds an entry that does not
    decode is malformed as a whole: the handshake fails, though the
    top-level entries around it decode."""
    inner = (xnap.enc_kv("a", "1")
             + _entry("b", xnap.VT_STR, xnap.enc_varint(50) + b"ab"))
    raw = _entry("x-ext", xnap.VT_KVL, xnap.enc_varint(len(inner)) + inner)
    rules = dict(ALLOW, hello_raw_kv_hex=raw.hex())
    s = stack(agents_rules=[rules], agent_ready=False,
              loc_blocks=STATUS).start()
    _wait(lambda: "AGENT_HELLO from" in s.error_log()
          and "does not decode" in s.error_log(), 8,
          "the malformed HELLO logged")
    assert not [c for c in _conns(s) if c["ready"]], _conns(s)
