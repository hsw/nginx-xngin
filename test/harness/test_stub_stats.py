"""Stub agent stats file: atomic, frequent, with a write sequence."""

import json
import os
import sys
import time

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}

# a stub whose stats carry a multi-MiB string that changes every 20 ms,
# so every write re-encodes a big snapshot
_BIG_AGENT = '''
import asyncio, sys
sys.path.insert(0, HARNESS)
import stub_agent as sa

_writer = sa.stats_writer


async def writer(path):
    async def churn():
        i = 0
        while True:
            sa.stats.last_body = "abcdefghij"[i % 10] * (4 << 20)
            i += 1
            await asyncio.sleep(0.02)
    asyncio.ensure_future(churn())
    await _writer(path)

sa.stats_writer = writer
asyncio.run(sa.main())
'''


@pytest.fixture
def agents():
    started = []
    yield started
    for a in started:
        a.kill()
        try:
            os.unlink(a.sock)
        except FileNotFoundError:
            pass


def _read_loop(path, secs):
    """read the stats file in a tight loop; every read must parse"""
    snaps = []
    deadline = time.monotonic() + secs
    while time.monotonic() < deadline:
        try:
            with open(path) as f:
                text = f.read()
        except FileNotFoundError:
            continue
        try:
            snaps.append(json.loads(text))
        except ValueError:
            pytest.fail(f"partial stats file: {len(text)} bytes")
    return snaps


def test_stats_never_partial_and_seq_advances(tmp_path, agents):
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    agents.append(a)
    a.start(str(tmp_path))
    snaps = _read_loop(a.stats_file, 2.0)
    seqs = [s["seq"] for s in snaps]
    assert seqs == sorted(seqs), "seq went backwards"
    assert seqs[-1] - seqs[0] >= 20, (seqs[0], seqs[-1])


def test_big_stats_never_partial(tmp_path, agents):
    script = tmp_path / "big_agent.py"
    script.write_text(f"HARNESS = {stacklib.HARNESS!r}\n" + _BIG_AGENT)
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    a.cmd = [sys.executable, str(script), "--listen", "{listen}",
             "--rules", a.rules_file, "--stats", a.stats_file]
    agents.append(a)
    a.start(str(tmp_path))
    snaps = _read_loop(a.stats_file, 2.0)
    bodies = [s["last_body"] for s in snaps if s.get("last_body")]
    assert len(bodies) >= 5, len(bodies)
    for b in bodies:
        assert len(b) == 4 << 20 and b == b[0] * len(b)
    seqs = [s["seq"] for s in snaps]
    assert seqs == sorted(seqs), "seq went backwards"
    assert len(set(seqs)) >= 5, len(set(seqs))


def test_agent_stats_empty_before_first_write(tmp_path, agents):
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    t0 = time.monotonic()
    assert a.stats() == {}
    assert time.monotonic() - t0 < 0.5, "stats() waits on a missing file"
    agents.append(a)
    a.start(str(tmp_path))
    st = a.stats()
    assert isinstance(st, dict) and st["seq"] >= 1, st
    assert st["verdicts"] == 0, st


# a stub whose stats carry the time of their capture (within ~5 ms)
_CLOCK_AGENT = '''
import asyncio, sys, time
sys.path.insert(0, HARNESS)
import stub_agent as sa

_writer = sa.stats_writer


async def writer(path):
    async def tick():
        while True:
            sa.stats.now = time.time()
            await asyncio.sleep(0.005)
    asyncio.ensure_future(tick())
    await _writer(path)

sa.stats_writer = writer
asyncio.run(sa.main())
'''


def _clock_agent(tmp_path, agents):
    script = tmp_path / "clock_agent.py"
    script.write_text(f"HARNESS = {stacklib.HARNESS!r}\n" + _CLOCK_AGENT)
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    a.cmd = [sys.executable, str(script), "--listen", "{listen}",
             "--rules", a.rules_file, "--stats", a.stats_file]
    agents.append(a)
    a.start(str(tmp_path))
    return a


def test_fresh_stats_postdates_the_call(tmp_path, agents):
    a = _clock_agent(tmp_path, agents)
    for _ in range(20):
        t0 = time.time()
        st = a.fresh_stats()
        assert st["now"] >= t0 - 0.006, (st["now"], t0)
        assert time.time() - t0 < 2.0


def test_fresh_stats_raises_without_new_writes(tmp_path, agents):
    a = _clock_agent(tmp_path, agents)
    assert a.fresh_stats()["seq"] >= 1
    a.kill()
    t0 = time.monotonic()
    with pytest.raises(AssertionError, match="no fresh stats"):
        a.fresh_stats(timeout=0.3)
    assert time.monotonic() - t0 < 1.5


def test_restart_ignores_the_last_runs_stats_file(tmp_path, agents):
    """a restarted stub: wait_ready() waits for the new stub's own first
    write, not the file the last run left, and fresh_stats() counts the
    new stub's writes"""
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    agents.append(a)
    a.start(str(tmp_path))
    a.kill()
    with open(a.stats_file, "w") as f:
        json.dump({"seq": 10 ** 6, "stale": True}, f)
    a.start(str(tmp_path))
    st = a.stats()
    assert "stale" not in st and st["seq"] < 10 ** 6, st
    t0 = time.monotonic()
    assert a.fresh_stats()["seq"] < 10 ** 6
    assert time.monotonic() - t0 < 2.0


def test_fresh_stats_across_a_restart_mid_call(tmp_path):
    """the stub restarts while fresh_stats() waits: seq starts over at
    1, and the new stub's second write is the fresh one"""
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    snaps = iter([{"seq": 100}, {"seq": 101}, {"seq": 1}, {"seq": 2},
                  {"seq": 3}])
    a.stats = lambda: next(snaps)
    assert a.fresh_stats(timeout=1.0) == {"seq": 2}
