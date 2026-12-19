"""Stub agent streamed bodies: behavior.stream_body / stream_body_size
split at the conn's negotiated max-frame-size, plus the pacing and
failure knobs (stream_gap_ms, stream_gate, stream_stop_before_last,
stream_abort_after, stream_close_after)."""

import asyncio
import socket
import threading
import time

import pytest

import stub_agent
import xnap


def engine_hello(max_frame=None):
    p = xnap.enc_kv("version", xnap.Raw(xnap.VT_UINT32,
                                        xnap.enc_varint(xnap.VERSION)))
    if max_frame is not None:
        p += xnap.enc_kv("max-frame-size", xnap.Raw(
            xnap.VT_UINT32, xnap.enc_varint(max_frame)))
    return xnap.enc_frame(xnap.FT_ENGINE_HELLO, 0, 0, 0, p)


def notify(sid, uri="/x", msg="http-request", flags=0):
    name = msg.encode()
    p = xnap.enc_varint(len(name)) + name + xnap.enc_kv("uri", uri)
    return xnap.enc_frame(xnap.FT_NOTIFY, flags, sid, 0, p)


def frame_len(fr):
    """frame-len of a parsed frame: every byte after the length varint"""
    return xnap.frame_len(fr.sid, fr.fid, len(fr.payload))


def conn_after_hello(rules, engine_mf):
    """a Conn that has answered an ENGINE_HELLO"""
    c = stub_agent.Conn(rules)
    c.seq = 0
    frames, _ = xnap.feed(engine_hello(engine_mf))
    asyncio.run(c.handle(frames[0]))
    return c


def check_body_frames(frames, sid, data, cap, last=True):
    """frames carry data in order, fids 1..n, each frame within cap and
    filled to it but the final one; LAST and FIN only on the final
    frame"""
    assert [fr.type for fr in frames] == [xnap.FT_BODY] * len(frames)
    assert [fr.sid for fr in frames] == [sid] * len(frames)
    assert [fr.fid for fr in frames] == list(range(1, len(frames) + 1))
    assert b"".join(fr.payload for fr in frames) == data
    for fr in frames[:-1]:
        assert frame_len(fr) == cap
        assert not fr.flags & (xnap.FL_BODY_LAST | xnap.FL_FIN)
    assert frame_len(frames[-1]) <= cap
    assert bool(frames[-1].flags & xnap.FL_BODY_LAST) == last
    assert bool(frames[-1].flags & xnap.FL_FIN) == last


@pytest.mark.parametrize("agent_mf,engine_mf,cap", [
    (8192, 4096, 4096),       # the engine's value is the smaller one
    (2048, 16384, 2048),      # the agent's value is the smaller one
    (16384, None, 16384),     # an ENGINE_HELLO without the field
])
def test_split_at_negotiated_frame(agent_mf, engine_mf, cap):
    c = conn_after_hello({"hello_seq": [{"max_frame": agent_mf}]},
                         engine_mf)
    out = c.enc_stream_body(300, {"stream_body_size": 40000})
    frames, rest = xnap.feed(out, max_frame=cap)
    assert rest == b""
    assert len(frames) > 2
    check_body_frames(frames, 300, stub_agent.stream_pattern(40000), cap)


def test_split_crosses_fid_varint_width():
    """fid 128 takes a two-byte varint: that frame's payload shrinks so
    the frame still fits the cap"""
    c = conn_after_hello({"hello_seq": [{"max_frame": 1024}]}, 16384)
    data = stub_agent.stream_pattern(1010 * 140)
    frames, _ = xnap.feed(c.enc_stream_body(1, {"stream_body": data}),
                          max_frame=1024)
    assert len(frames) > 128
    check_body_frames(frames, 1, data, 1024)


def test_stream_body_size_pattern():
    p = stub_agent.stream_pattern(100)
    assert len(p) == 100
    assert p[:16] == b"0000000\n0000008\n"
    assert stub_agent.stream_pattern(0) == b""
    # every 8-byte record names its own offset
    big = stub_agent.stream_pattern(1 << 20)
    assert big[0x9a538:0x9a540] == b"009a538\n"


def test_str_body_is_encoded():
    c = conn_after_hello({}, 16384)
    frames, _ = xnap.feed(c.enc_stream_body(7, {"stream_body": "PAGE"}))
    check_body_frames(frames, 7, b"PAGE", 16384)


@pytest.mark.parametrize("behavior", [
    {"stream_body": ""}, {"stream_body_size": 0}])
def test_empty_body_one_last_frame(behavior):
    c = conn_after_hello({}, 16384)
    frames, _ = xnap.feed(c.enc_stream_body(9, behavior))
    assert len(frames) == 1
    fr = frames[0]
    assert (fr.type, fr.sid, fr.fid, fr.payload) == (xnap.FT_BODY, 9, 1, b"")
    assert fr.flags & xnap.FL_BODY_LAST
    assert fr.flags & xnap.FL_FIN


def test_no_stream_body():
    c = conn_after_hello({}, 16384)
    assert c.enc_stream_body(1, {}) == b""


def test_stop_before_last():
    c = conn_after_hello({}, 4096)
    out = c.enc_stream_body(3, {"stream_body_size": 10000,
                                "stream_stop_before_last": True})
    frames, _ = xnap.feed(out)
    check_body_frames(frames, 3, stub_agent.stream_pattern(10000), 4096,
                      last=False)


@pytest.mark.parametrize("k", [0, 2])
def test_abort_after(k):
    c = conn_after_hello({}, 4096)
    out = c.enc_stream_body(3, {"stream_body_size": 20000,
                                "stream_abort_after": k})
    frames, _ = xnap.feed(out)
    assert len(frames) == k + 1
    assert all(fr.type == xnap.FT_BODY for fr in frames[:k])
    assert not any(fr.flags & xnap.FL_BODY_LAST for fr in frames[:k])
    assert (frames[-1].type, frames[-1].sid) == (xnap.FT_ABORT, 3)
    assert not c.close_after


def test_close_after_without_gap():
    c = conn_after_hello({}, 4096)
    out = c.enc_stream_body(3, {"stream_body_size": 20000,
                                "stream_close_after": 1})
    frames, _ = xnap.feed(out)
    assert len(frames) == 1 and frames[0].type == xnap.FT_BODY
    assert not frames[0].flags & xnap.FL_BODY_LAST
    assert c.close_after


# end to end: a Conn served on a socketpair, the test plays the engine


async def _scenario(rules, first, engine_mf=4096, secs=3.0):
    """ENGINE_HELLO, then `first` (frames); returns [(t, Frame)] read
    after AGENT_HELLO until EOF or secs, and whether the stub closed"""
    a, b = socket.socketpair()
    sr, sw = await asyncio.open_connection(sock=a)
    task = asyncio.ensure_future(stub_agent.Conn(rules).run(sr, sw))
    er, ew = await asyncio.open_connection(sock=b)
    ew.write(engine_hello(engine_mf))
    t0 = time.monotonic()
    buf, got, eof, sent = b"", [], False, False
    deadline = t0 + secs
    while time.monotonic() < deadline:
        try:
            data = await asyncio.wait_for(
                er.read(65536), deadline - time.monotonic())
        except asyncio.TimeoutError:
            break
        if not data:
            eof = True
            break
        now = time.monotonic() - t0
        buf += data
        frames, buf = xnap.feed(buf, max_frame=engine_mf)
        for fr in frames:
            if fr.type == xnap.FT_AGENT_HELLO and not sent:
                # times count from the frames the engine sends next
                ew.write(first)
                sent = True
                t0 = time.monotonic()
                continue
            got.append((now, fr))
    ew.close()
    task.cancel()
    try:
        await task
    except (asyncio.CancelledError, Exception):
        pass
    return got, eof


def scenario(rules, first, **kw):
    return asyncio.run(_scenario(rules, first, **kw))


DENY = {"action": "deny", "status": 403, "body_stream": 1}


def _verdict_then_bodies(got):
    assert got[0][1].type == xnap.FT_VERDICT
    # BODY frames follow: the verdict leaves the stream open (SPEC §4.3)
    assert not got[0][1].flags & xnap.FL_FIN
    return [(t, fr) for t, fr in got[1:]]


def test_e2e_decide_gap_frames():
    """request decide: frames paced stream_gap_ms apart, the first one
    with the verdict"""
    rules = {"rules": [{"match": {}, "verdict": DENY,
                        "behavior": {"stream_body_size": 10000,
                                     "stream_gap_ms": 150}}]}
    got, eof = scenario(rules, notify(1))
    assert not eof
    rest = _verdict_then_bodies(got)
    frames = [fr for _, fr in rest]
    check_body_frames(frames, 1, stub_agent.stream_pattern(10000), 4096)
    times = [t for t, _ in rest]
    assert len(times) == 3
    # at least half a gap each: a loaded runner delays timers, never
    # fires them early, but a late frame shortens the gap after it
    assert times[1] - times[0] >= 0.075, times
    for prev, cur in zip(times, times[1:]):
        assert cur - prev >= 0.075, times


def test_e2e_stream_gate_holds_later_frames(tmp_path):
    """stream_gate: the first frame goes with the verdict, later frames
    wait until the path exists"""
    gate = tmp_path / "go"

    def release():
        time.sleep(0.25)
        gate.write_text("1")

    threading.Thread(target=release, daemon=True).start()
    rules = {"rules": [{"match": {}, "verdict": DENY,
                        "behavior": {"stream_body_size": 10000,
                                     "stream_gate": str(gate)}}]}
    got, eof = scenario(rules, notify(1), secs=1.5)
    assert not eof
    rest = _verdict_then_bodies(got)
    frames = [fr for _, fr in rest]
    check_body_frames(frames, 1, stub_agent.stream_pattern(10000), 4096)
    times = [t for t, _ in rest]
    assert times[0] < 0.2, times
    assert times[1] >= 0.2, times


def test_e2e_early_abort_after_gap():
    """early path (NOTIFY with a body): k frames, then ABORT, paced"""
    rules = {"rules": [{"match": {}, "verdict": DENY,
                        "behavior": {"early": True,
                                     "stream_body_size": 20000,
                                     "stream_gap_ms": 100,
                                     "stream_abort_after": 2}}]}
    got, eof = scenario(rules, notify(5, flags=xnap.FL_NOTIFY_HAS_BODY))
    assert not eof
    rest = _verdict_then_bodies(got)
    assert [fr.type for _, fr in rest] == [xnap.FT_BODY, xnap.FT_BODY,
                                           xnap.FT_ABORT]
    assert rest[-1][1].sid == 5
    assert rest[-1][0] - rest[-2][0] >= 0.05


def test_e2e_res_close_after_gap():
    """response decide: k frames, then the stub closes the conn"""
    rules = {"res_rules": [{"match": {}, "verdict": DENY,
                            "behavior": {"stream_body_size": 20000,
                                         "stream_gap_ms": 100,
                                         "stream_close_after": 2}}]}
    got, eof = scenario(rules, notify(7, msg="http-response"))
    assert eof
    rest = _verdict_then_bodies(got)
    assert [fr.type for _, fr in rest] == [xnap.FT_BODY, xnap.FT_BODY]
    assert not any(fr.flags & xnap.FL_BODY_LAST for _, fr in rest)


def test_e2e_close_after_zero_no_gap():
    """close right after the verdict: the verdict still goes out"""
    rules = {"rules": [{"match": {}, "verdict": DENY,
                        "behavior": {"stream_body_size": 100,
                                     "stream_close_after": 0}}]}
    got, eof = scenario(rules, notify(1))
    assert eof
    assert [fr.type for _, fr in got] == [xnap.FT_VERDICT]


def test_e2e_res_stop_before_last():
    rules = {"res_rules": [{"match": {}, "verdict": DENY,
                            "behavior": {"stream_body_size": 5000,
                                         "stream_stop_before_last": True}}]}
    got, eof = scenario(rules, notify(3, msg="http-response"), secs=1.0)
    assert not eof
    frames = [fr for _, fr in _verdict_then_bodies(got)]
    check_body_frames(frames, 3, stub_agent.stream_pattern(5000), 4096,
                      last=False)


def test_e2e_res_verdict2():
    """response rules take verdict2 too: the second VERDICT comes
    before the streamed body"""
    rules = {"res_rules": [{"match": {}, "verdict": DENY,
                            "behavior": {"stream_body": "PAGE",
                                         "verdict2": {"action": "allow"}}}]}
    got, _ = scenario(rules, notify(3, msg="http-response"), secs=1.0)
    assert [fr.type for _, fr in got] == [xnap.FT_VERDICT, xnap.FT_VERDICT,
                                          xnap.FT_BODY]
