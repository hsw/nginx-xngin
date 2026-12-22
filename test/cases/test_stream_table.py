"""The agent conn's stream table: streams added and deleted in many
orders, from the smallest table to the largest. The small ones see far
more stream ids than they have slots. A delete moves later entries of
its probe chain back; one it loses is a verdict that never reaches its
request, or a stream left on the conn.

OrderAgent runs in the test process and answers the requests it is told
to, in that order; every answer names its request.
"""

import itertools
import os
import random
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

import xnap
from stacklib import poll

ALLOW = {"default": {"action": "allow"}, "rules": []}
_seq = itertools.count()


def _u32(v):
    return xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(v))


class OrderAgent:
    """an agent for one conn of the engine"""

    def __init__(self):
        self.path = f"/tmp/xngin-{os.getpid()}-order-{next(_seq)}.sock"
        self.addr = "unix:" + self.path
        self.cond = threading.Condition()
        self.open = {}          # uri -> sid, unanswered, oldest first
        self.last_sid = 0
        self.error = None
        self.sock = None
        self.lsock = socket.socket(socket.AF_UNIX)
        self.lsock.bind(self.path)
        self.lsock.listen(1)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.sock, _ = self.lsock.accept()
            self.lsock.close()      # no second conn
            buf = b""
            while True:
                data = self.sock.recv(65536)
                if not data:
                    return
                frames, buf = xnap.feed(buf + data, max_frame=16384)
                for fr in frames:
                    self._frame(fr)
        except (OSError, xnap.ProtoError) as e:
            self.error = repr(e)

    def _frame(self, fr):
        if fr.type == xnap.FT_ENGINE_HELLO:
            self.sock.sendall(xnap.enc_frame(
                xnap.FT_AGENT_HELLO, 0, 0, 0,
                xnap.enc_kv("version", _u32(xnap.VERSION))
                + xnap.enc_kv("max-frame-size", _u32(16384))
                + xnap.enc_kv("max-streams", _u32(65536))
                + xnap.enc_kv("capabilities", _u32(xnap.CAP_BODY))))
        elif fr.type == xnap.FT_PING:
            self.sock.sendall(xnap.enc_frame(xnap.FT_PONG, 0, 0, fr.fid,
                                             fr.payload))
        elif fr.type == xnap.FT_NOTIFY:
            uri = dict(fr.notify_msg()[1])["uri"]
            with self.cond:
                self.open[uri] = fr.sid
                self.last_sid = fr.sid
                self.cond.notify_all()

    def wait_open(self, n):
        """the open requests, oldest first, once there are n"""
        with self.cond:
            assert self.cond.wait_for(lambda: len(self.open) >= n, 10), \
                (len(self.open), n, self.error)
            assert len(self.open) == n, self.open
            return sorted(self.open, key=self.open.get)

    def answer(self, uris):
        """deny each of uris, in this order, in one write"""
        with self.cond:
            sids = [self.open.pop(uri) for uri in uris]
        self.sock.sendall(b"".join(
            xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                           xnap.enc_kv("action", "deny")
                           + xnap.enc_kv("status", xnap.Raw(
                               xnap.VT_INT32, xnap.enc_svarint(403)))
                           + xnap.enc_kv("body", uri))
            for uri, sid in zip(uris, sids)))

    def close(self):
        for sock in (self.lsock, self.sock):
            if sock is None:
                continue
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self.thread.join(5)
        if os.path.exists(self.path):
            os.unlink(self.path)


@pytest.fixture
def agent():
    a = OrderAgent()
    yield a
    a.close()


def _conn(s):
    g = next(g for g in s.status()["groups"] if g["name"] == "tab")
    (a,) = g["agents"]
    (c,) = a["conns"]
    return c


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
    c = poll(lambda: _conn(s), lambda c: c["ready"], 5)
    assert c["ready"] and c["max_streams"] == max_streams, c
    return s


def _no_streams(s):
    c = poll(lambda: _conn(s), lambda c: c["streams"] == 0, 5)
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
            assert _conn(s)["streams"] == len(pending)
            picked = _pick(order, opened, rnd)
            agent.answer(picked)
            for uri in picked:
                st, _, body = pending.pop(uri).result(10)
                assert (st, body.decode()) == (403, uri)

    _no_streams(s)
    # every id once: the conn stayed, nothing was sent a second time
    assert agent.last_sid == 2 * total - 1
    assert agent.error is None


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

        assert _conn(s)["streams"] == len(pending)
        agent.close()
        for uri, res in pending.items():
            assert res.result(10)[0] == 503, uri

    _no_streams(s)
    log = s.error_log()
    assert "exited on signal" not in log, log[-3000:]
