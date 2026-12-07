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
