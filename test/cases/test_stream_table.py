"""The agent conn's stream table: streams added and deleted in many
orders, from the smallest table to the largest. The small ones see far
more stream ids than they have slots. A delete moves later entries of
its probe chain back; one it loses is a verdict that never reaches its
request, or a stream left on the conn.

OrderAgent (a FrameAgent of frame_agent.py, in the test process) answers
the requests it is told to, in that order; every answer names its
request.
"""

import itertools
import random
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

import xnap
from frame_agent import FrameAgent, conn_status, verdict
from stacklib import poll

ALLOW = {"default": {"action": "allow"}, "rules": []}


class OrderAgent(FrameAgent):
    """an agent for one conn of the engine"""

    def __init__(self):
        self.cond = threading.Condition()
        self.open = {}          # uri -> sid, unanswered, oldest first
        self.last_sid = 0
        super().__init__(max_streams=65536)

    def on_frame(self, conn, fr):
        if fr.type == xnap.FT_NOTIFY:
            uri = dict(fr.notify_msg()[1])["uri"]
            with self.cond:
                self.open[uri] = fr.sid
                self.last_sid = fr.sid
                self.cond.notify_all()

    def wait_open(self, n):
        """the open requests, oldest first, once there are n"""
        with self.cond:
            assert self.cond.wait_for(lambda: len(self.open) >= n, 10), \
                (len(self.open), n, self.conns[0].error)
            assert len(self.open) == n, self.open
            return sorted(self.open, key=self.open.get)

    def answer(self, uris):
        """deny each of uris, in this order, in one write"""
        with self.cond:
            sids = [self.open.pop(uri) for uri in uris]
        self.conns[0].send(b"".join(verdict(sid, "deny", 403, uri)
                                    for uri, sid in zip(uris, sids)))


@pytest.fixture
def agent():
    a = OrderAgent()
    yield a
    a.stop()


def _start(stack, agent, max_streams):
    """the agent serves group tab over one conn; the harness's own stub
    the default group"""
    s = stack(agents_rules=[ALLOW],
              loc_blocks="location /t/ { xngin_enable on; "
                         "xngin_group tab; xngin_timeout 20s; "
                         "xngin_fail close; "
                         "proxy_pass http://backend; }\n",
              extra_groups={"tab": {
                  "servers": [agent.addr],
                  "extra": f"max_streams {max_streams};"}}).start()
    c = poll(lambda: conn_status(s, "tab", agent), lambda c: c["ready"], 5)
    assert c["ready"] and c["max_streams"] == max_streams, c
    agent.refuse()              # no second conn
    return s


def _no_streams(s, agent):
    c = poll(lambda: conn_status(s, "tab", agent),
             lambda c: c["streams"] == 0, 5)
    assert c["streams"] == 0, c


def _pick(order, uris, rnd):
    """the open requests to answer next, in answer order"""
    if order == "fifo":
        return uris[:rnd.randint(1, len(uris))]
    if order == "lifo":
        return uris[::-1][:rnd.randint(1, len(uris))]
    # the oldest stays open for many rounds
    pool = uris if len(uris) == 1 or rnd.random() < 0.1 else uris[1:]
    return rnd.sample(pool, rnd.randint(1, len(pool)))


@pytest.mark.parametrize("order", ["fifo", "lifo", "mixed"])
@pytest.mark.parametrize("max_streams,n", [(1, 1), (5, 5), (8, 8),
                                           (32, 32), (65536, 64)])
def test_verdicts_reach_their_requests(stack, agent, max_streams, n, order):
    """n streams open (the table's limit, but for the largest), some
    answered, the free places filled again: each answer reaches the
    request it names, and no stream is left at the end."""
    s = _start(stack, agent, max_streams)
    rnd = random.Random(f"{max_streams} {order}")
    total = max(10 * n, 40)
    uris = (f"/t/{i}" for i in range(total))
    pending = {}

    with ThreadPoolExecutor(n) as pool:
        while True:
            for uri in itertools.islice(uris, n - len(pending)):
                pending[uri] = pool.submit(s.request, uri, timeout=30)
            if not pending:
                break
            opened = agent.wait_open(len(pending))
            assert conn_status(s, "tab", agent)["streams"] == len(pending)
            picked = _pick(order, opened, rnd)
            agent.answer(picked)
            for uri in picked:
                st, _, body = pending.pop(uri).result(10)
                assert (st, body.decode()) == (403, uri)

    _no_streams(s, agent)
    # every id once: the conn stayed, nothing was sent a second time
    assert agent.last_sid == 2 * total - 1
    assert agent.conns[0].error is None


@pytest.mark.parametrize("max_streams", [5, 32])
def test_conn_loss_ends_every_stream(stack, agent, max_streams):
    """The conn fails with streams all over the table, holes between
    them: the walk that fails them deletes as it goes, and each request
    gets its answer from the fail policy, once."""
    s = _start(stack, agent, max_streams)
    rnd = random.Random(max_streams)
    uris = (f"/t/{i}" for i in itertools.count())
    pending = {}

    with ThreadPoolExecutor(max_streams) as pool:
        for _ in range(12):
            for uri in itertools.islice(uris, max_streams - len(pending)):
                pending[uri] = pool.submit(s.request, uri, timeout=30)
            opened = agent.wait_open(max_streams)
            picked = rnd.sample(opened, max_streams // 3)
            agent.answer(picked)
            for uri in picked:
                assert pending.pop(uri).result(10)[0] == 403

        assert conn_status(s, "tab", agent)["streams"] == len(pending)
        agent.stop()
        for uri, res in pending.items():
            assert res.result(10)[0] == 503, uri

    _no_streams(s, agent)
    log = s.error_log()
    assert "exited on signal" not in log, log[-3000:]
