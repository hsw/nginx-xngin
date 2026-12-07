"""Stub agent stats file: atomic, frequent, with a write sequence."""

import asyncio
import json
import os
import sys
import threading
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


def _read_loop(path, done, secs=20.0, check=None):
    """read the stats file in a tight loop until done(seqs) holds or
    secs pass; every read must parse. check(snapshot) runs on each one
    as it is read, so no snapshot (a big one is MiBs) is kept; returns
    the seqs read. The deadline is only a cap: a slow runner reads for
    longer instead of seeing fewer writes in a fixed window"""
    seqs = []
    deadline = time.monotonic() + secs
    while time.monotonic() < deadline and not (seqs and done(seqs)):
        try:
            with open(path) as f:
                text = f.read()
        except FileNotFoundError:
            continue
        try:
            snap = json.loads(text)
        except ValueError:
            pytest.fail(f"partial stats file: {len(text)} bytes")
        del text
        seqs.append(snap["seq"])
        if check:
            check(snap)
    return seqs


def test_stats_never_partial_and_seq_advances(tmp_path, agents):
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    agents.append(a)
    a.start(str(tmp_path))
    seqs = _read_loop(a.stats_file, lambda s: len(set(s)) >= 21)
    assert seqs == sorted(seqs), "seq went backwards"
    assert len(set(seqs)) >= 21, (seqs[0], seqs[-1], len(set(seqs)))


def test_big_stats_never_partial(tmp_path, agents):
    script = tmp_path / "big_agent.py"
    script.write_text(f"HARNESS = {stacklib.HARNESS!r}\n" + _BIG_AGENT)
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    a.cmd = [sys.executable, str(script), "--listen", "{listen}",
             "--rules", a.rules_file, "--stats", a.stats_file]
    agents.append(a)
    a.start(str(tmp_path))
    # distinct published snapshots that carried a whole big body; once
    # one has, every later snapshot must carry one too
    bodies = set()

    def whole_body(snap):
        b = snap.get("last_body")
        if b:
            assert len(b) == 4 << 20 and b == b[0] * len(b)
            bodies.add(snap["seq"])
        else:
            assert not bodies, f"seq {snap['seq']} lost the body"
    seqs = _read_loop(a.stats_file, lambda s: len(bodies) >= 5,
                      check=whole_body)
    assert len(bodies) >= 5, len(bodies)
    assert seqs == sorted(seqs), "seq went backwards"


class _FlakyOs:
    """os for stub_agent: replace() fails on every other call; the seqs
    of the files it did publish are kept"""

    def __init__(self):
        self.calls = 0
        self.published = []
        self.errors = []

    def __getattr__(self, name):
        return getattr(os, name)

    def replace(self, src, dst):
        self.calls += 1
        if self.calls % 2 == 0:
            raise OSError("injected write failure")
        os.replace(src, dst)
        try:
            with open(dst) as f:
                self.published.append(json.load(f)["seq"])
        except Exception as e:  # the writer swallows errors: keep it
            self.errors.append(repr(e))


def test_failed_write_takes_no_seq(tmp_path, monkeypatch):
    """a write that fails publishes nothing and takes no seq: a gap of
    one in the published seqs would let fresh_stats() accept a snapshot
    taken before its call after a single new write"""
    import stub_agent
    flaky = _FlakyOs()
    monkeypatch.setattr(stub_agent, "os", flaky)
    monkeypatch.setattr(stub_agent, "STATS_PERIOD", 0.005)

    # 7 attempts: 4 published around 3 injected failures, the last one
    # after the third failure. Run until then, not for a fixed window (a
    # slow runner fits fewer 5 ms periods in any wall time), in a thread
    # so a writer that stops yielding fails the test instead of hanging it
    early = []

    async def run():
        w = asyncio.ensure_future(
            stub_agent.stats_writer(str(tmp_path / "stats.json")))
        while flaky.calls < 7 and not w.done():
            await asyncio.sleep(0.01)
        if w.done():
            early.append(repr(w.exception()))
            return
        w.cancel()
        try:
            await w
        except asyncio.CancelledError:
            pass
    t = threading.Thread(target=asyncio.run, args=(run(),), daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), f"writer stuck after {flaky.calls} writes"
    assert not early, f"writer ended by itself: {early}"
    assert not flaky.errors, flaky.errors
    assert flaky.calls >= 7 and len(flaky.published) >= 4, \
        (flaky.calls, flaky.published)
    pub = flaky.published
    assert pub == list(range(1, len(pub) + 1)), pub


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


@pytest.mark.parametrize("seq0", [1, 2, 100])
def test_fresh_stats_across_a_restart_mid_call(tmp_path, seq0):
    """the stub restarts while fresh_stats() waits: seq starts over at
    1 under a new gen, and the new stub's second write is the fresh one,
    whatever the old stub's seq was"""
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    snaps = iter([{"seq": seq0, "gen": "a"}, {"seq": seq0 + 1, "gen": "a"},
                  {"seq": 1, "gen": "b"}, {"seq": 2, "gen": "b"},
                  {"seq": 3, "gen": "b"}])
    a.stats = lambda: next(snaps)
    assert a.fresh_stats(timeout=1.0) == {"seq": 2, "gen": "b"}


def test_fresh_stats_needs_two_writes_of_the_same_gen(tmp_path):
    """no restart: seq0 + 1 may predate the call, seq0 + 2 is fresh"""
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    snaps = iter([{"seq": 1, "gen": "a"}, {"seq": 2, "gen": "a"},
                  {"seq": 3, "gen": "a"}])
    a.stats = lambda: next(snaps)
    assert a.fresh_stats(timeout=1.0) == {"seq": 3, "gen": "a"}


def test_stub_writes_its_gen(tmp_path, agents):
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    agents.append(a)
    a.start(str(tmp_path))
    gen = a.stats()["gen"]
    a.kill()
    a.start(str(tmp_path))
    assert a.stats()["gen"] != gen
