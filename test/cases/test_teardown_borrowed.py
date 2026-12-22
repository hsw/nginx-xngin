"""BODY frames that outlive their request.

A buffered request body and a held response go to the agent zero-copy:
the queued pkts point into the request's memory.  While the agent does
not read, a request can end (its client leaves, its verdict wait runs
out) with such pkts still queued, and they get their own copy of the
bytes then.  These tests stop the agent from reading, end requests and
then read everything: each frame has to arrive whole, in order and with
the bytes of its own request.  Where there is no memory for a copy (the
fault hook's `materialize`) the engine closes the conn instead: the
agent sees a clean part of the stream, then its end.

PausedAgent runs in the test process, so a test decides when the agent
reads and sees every frame it got.
"""

import array
import fcntl
import itertools
import os
import signal
import socket
import ssl
import subprocess
import termios
import threading
import time

import pytest

import stacklib
import xnap
from resp_tap_util import CONN_RESET
from stacklib import poll

ALLOW = {"default": {"action": "allow"}, "rules": []}
N = 400 * 1024
needs_fault = pytest.mark.skipif(
    not stacklib.HAVE_FAULT,
    reason="needs a build with -DXNGIN_FAULT (the fault hook)")
_seq = itertools.count()


def _bytes(tag, n=N):
    """n bytes that tell the request and the offset"""
    unit = b"".join(b"%s-%07d;" % (tag.encode(), i)
                    for i in range(n // (len(tag) + 9) + 1))
    return unit[:n]


class _Conn:
    """one conn of the engine: `frames` in arrival order, `end[i]` the
    stream offset just past frames[i]"""

    def __init__(self, agent, sock):
        self.agent = agent
        self.sock = sock
        self.frames = []
        self.end = []
        self.rest = b""
        self.nread = 0
        self.error = None
        self.eof = False
        self.idle = threading.Event()
        self.lock = threading.Lock()

    def send(self, data):
        with self.lock:
            self.sock.sendall(data)

    def run(self):
        try:
            if self.agent.tls:
                self.sock = self.agent.tls.wrap_socket(self.sock,
                                                       server_side=True)
            self.sock.settimeout(0.05)
            while not self.agent.stopped:
                if not self.agent.reading.is_set():
                    self.idle.set()
                    self.agent.reading.wait(0.05)
                    continue
                self.idle.clear()
                try:
                    data = self.sock.recv(65536)
                except (socket.timeout, ssl.SSLWantReadError):
                    continue
                except BrokenPipeError:
                    # the end of a TLS conn without a close_notify:
                    # OpenSSL answers it with an alert
                    data = b""
                if not data:
                    self.eof = True
                    break
                self._feed(data)
        except (OSError, xnap.ProtoError) as e:
            self.error = repr(e)
        self.idle.set()

    def _feed(self, data):
        self.nread += len(data)
        frames, self.rest = xnap.feed(self.rest + data, max_frame=16384)
        pos = self.nread - len(self.rest)
        ends = []
        for fr in reversed(frames):
            ends.append(pos)
            n = xnap.frame_len(fr.sid, fr.fid, len(fr.payload))
            pos -= n + len(xnap.enc_varint(n))
        for fr, end in zip(frames, reversed(ends)):
            if not xnap.FT_ENGINE_HELLO <= fr.type <= xnap.FT_CONTROL:
                raise xnap.ProtoError(f"frame type {fr.type}")
            self.frames.append(fr)
            self.end.append(end)
            self._answer(fr)

    def _answer(self, fr):
        if fr.type == xnap.FT_ENGINE_HELLO:
            self.agent.hello.wait()
            caps = (xnap.CAP_BODY | xnap.CAP_ASYNC | xnap.CAP_VCACHE
                    | xnap.CAP_RESP)
            self.send(xnap.enc_frame(
                xnap.FT_AGENT_HELLO, 0, 0, 0,
                b"".join(xnap.enc_kv(k, xnap.Raw(
                    xnap.VT_UINT32, xnap.enc_varint(v)))
                    for k, v in (("version", xnap.VERSION),
                                 ("max-frame-size", 16384),
                                 ("max-streams", 4096),
                                 ("capabilities", caps)))))
        elif fr.type == xnap.FT_PING:
            self.send(xnap.enc_frame(xnap.FT_PONG, 0, 0, fr.fid,
                                     fr.payload))
        elif (self.agent.allow and fr.type == xnap.FT_BODY
              and fr.flags & xnap.FL_BODY_LAST):
            self.send(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, fr.sid,
                                     0, xnap.enc_kv("action", "allow")))

    def unread(self):
        """bytes the kernel holds for this conn (a unix socket)"""
        n = array.array("i", [0])
        fcntl.ioctl(self.sock, termios.FIONREAD, n)
        return n[0]

    def cut(self):
        """while paused: what the kernel holds ends inside a frame's
        payload (a unix socket)"""
        data = self.sock.recv(self.unread(), socket.MSG_PEEK)
        return len(xnap.feed(self.rest + data, max_frame=16384)[1]) > 16

    def _cut_frame(self):
        """the frame the conn's end cut, as [Frame] with the payload
        bytes that arrived; [] when not even its header did"""
        if len(self.rest) < 16:
            return []
        rd = xnap.Reader(self.rest)
        flen = rd.varint()
        missing = rd.pos + flen - len(self.rest)
        (fr,), _ = xnap.feed(self.rest + bytes(missing), max_frame=16384)
        assert fr.type == xnap.FT_BODY, fr.type
        fr.payload = fr.payload[:-missing]
        fr.flags = 0
        return [fr]

    def streams(self, ended=False):
        """[{uri, msg, body, last, aborted}] by stream, in NOTIFY order;
        checks the conn's framing and each stream's frame order.
        ended: the engine closed the conn, so its last frame may be
        cut"""
        assert self.error is None, self.error
        frames = list(self.frames)
        if ended:
            assert self.eof
            frames += self._cut_frame()
        else:
            assert self.rest == b"", f"{len(self.rest)} bytes of a cut frame"
        out = {}
        for fr in frames:
            if fr.type == xnap.FT_NOTIFY:
                msg, kvs = fr.notify_msg()
                assert fr.sid not in out and fr.fid == 0
                out[fr.sid] = {"uri": dict(kvs)["uri"], "msg": msg,
                               "body": b"", "last": False,
                               "aborted": False, "fid": 0}
            elif fr.type in (xnap.FT_BODY, xnap.FT_ABORT):
                st = out[fr.sid]
                st["fid"] += 1
                assert fr.fid == st["fid"], (st["uri"], fr.fid, st["fid"])
                assert not st["aborted"], st["uri"]
                if fr.type == xnap.FT_ABORT:
                    st["aborted"] = True
                    continue
                assert not st["last"], st["uri"]
                st["body"] += fr.payload
                st["last"] = bool(fr.flags & xnap.FL_BODY_LAST)
        return list(out.values())


class PausedAgent:
    def __init__(self, tls=None, allow=False):
        self.tls = tls
        self.allow = allow      # answer each BODY LAST with an allow
        self.conns = []
        self.stopped = False
        self.reading = threading.Event()
        self.reading.set()
        self.hello = threading.Event()      # clear: no AGENT_HELLO yet
        self.hello.set()
        self.path = f"/tmp/xngin-{os.getpid()}-paused-{next(_seq)}.sock"
        self.addr = "unix:" + self.path
        self.lsock = socket.socket(socket.AF_UNIX)
        self.lsock.bind(self.path)
        self.lsock.listen(16)
        self.threads = [threading.Thread(target=self._accept, daemon=True)]
        self.threads[0].start()

    def _accept(self):
        while True:
            try:
                sock, _ = self.lsock.accept()
            except OSError:
                return
            if self.stopped:
                sock.close()
                return
            c = _Conn(self, sock)
            self.conns.append(c)
            t = threading.Thread(target=c.run, daemon=True)
            self.threads.append(t)
            t.start()

    def pause(self):
        self.reading.clear()
        for c in self.conns:
            assert c.idle.wait(5)

    def resume(self):
        self.reading.set()

    def refuse(self):
        """no new conns; the open ones stay"""
        try:
            self.lsock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.lsock.close()
        if os.path.exists(self.path):
            os.unlink(self.path)

    def stop(self):
        self.stopped = True
        self.reading.set()
        self.hello.set()
        self.refuse()
        for t in self.threads:
            t.join(5)
        for c in self.conns:
            c.sock.close()


@pytest.fixture
def paused():
    made = []

    def make(**kw):
        a = PausedAgent(**kw)
        made.append(a)
        return a

    yield make
    for a in made:
        a.stop()


def _tls(tmp_path):
    """(the agent's context, the group's directives)"""
    root = tmp_path / "certs"
    root.mkdir()
    certs = stacklib.gen_mtls_certs(str(root))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certs["agent_cert"], certs["agent_key"])
    ctx.load_verify_locations(certs["ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx, (f"ssl on; ssl_trusted_certificate {certs['ca']}; "
                 f"ssl_certificate {certs['engine_cert']}; "
                 f"ssl_certificate_key {certs['engine_key']};")


def _group(s):
    return next(g for g in s.status()["groups"] if g["name"] == "pg")


def _conn_status(s, agent):
    """status of the worker's one conn to `agent`"""
    a = next(a for a in _group(s)["agents"] if a["addr"] == agent.addr)
    assert len(a["conns"]) == 1
    return a["conns"][0]


def _wait(fetch, pred, what, timeout=10):
    v = poll(fetch, pred, timeout)
    assert pred(v), f"{what}: {v}"
    return v


def _start(stack, agents, blocks, servers=None, extra="", **kw):
    """the paused agents serve group pg; the harness's own stub the
    default group"""
    s = stack(agents_rules=[ALLOW], loc_blocks=blocks,
              extra_groups={"pg": {
                  "servers": servers or [a.addr for a in agents],
                  "extra": extra}}, **kw).start()
    for a in agents:
        _wait(lambda: _conn_status(s, a)["ready"], bool, "agent ready")
    return s


def _loc(path, extra="", timeout="300ms"):
    return (f"location {path} {{ xngin_enable on; xngin_group pg; "
            f"xngin_timeout {timeout}; xngin_fail close; "
            f"xngin_body_inspect on; xngin_body_max 1m; "
            f"client_max_body_size 2m; proxy_pass http://backend; "
            f"{extra} }}\n")


def _post(s, uri, body, cut=0):
    """send a POST, but for the last `cut` bytes of its body"""
    c = socket.create_connection(("127.0.0.1", s.listen_port), 10)
    c.sendall(b"POST %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
              b"Content-Length: %d\r\n\r\n" % (uri.encode(), len(body))
              + body[:len(body) - cut])
    return c


def _status_line(c):
    """read the response to its end; its status code"""
    data = b""
    while True:
        chunk = c.recv(65536)
        if not chunk:
            break
        data += chunk
    c.close()
    return int(data.split(b" ", 2)[1])


def _drained(s, agent):
    """the agent reads on: all of the queue arrives"""
    agent.resume()
    _wait(lambda: _conn_status(s, agent)["out_bytes"], lambda n: n == 0,
          "queue drained")
    conn = agent.conns[0]
    # out_bytes 0: written, not yet read
    seen = -1
    while seen != conn.nread:
        seen = conn.nread
        time.sleep(0.2)
    assert len(agent.conns) == 1 and not conn.eof, conn.error
    return conn


def _alive(s):
    assert s.request("/after")[0] == 200
    assert "exited" not in s.error_log(), s.error_log()[-2000:]


@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
def test_request_bodies_after_requests_end(stack, tmp_path, paused, tls):
    """Uploads queued on a conn whose agent does not read, ended in every
    way: the client leaves one byte short, the verdict wait runs out
    (twice: the retry queues the body again), and the 503 moves on to an
    error_page location while the body is still queued."""
    ctx, extra = _tls(tmp_path) if tls else (None, "")
    a = paused(tls=ctx)
    s = _start(stack, [a],
               _loc("/left", timeout="20s") + _loc("/late")
               + _loc("/hop", "error_page 503 = @hop;")
               + "location @hop { client_max_body_size 2m; "
                 "proxy_pass http://backend; }\n", extra=extra)
    a.pause()

    left = [_post(s, f"/left{i}", _bytes(f"left{i}"), cut=1)
            for i in range(3)]
    late = [_post(s, f"/late{i}", _bytes(f"late{i}")) for i in range(2)]
    hop = _post(s, "/hop", _bytes("hop"))

    assert [_status_line(c) for c in late] == [503, 503]
    assert _status_line(hop) == 200
    _wait(lambda: _conn_status(s, a)["streams"], lambda n: n == 3,
          "streams of the unfinished uploads")
    for c in left:
        c.close()
    _wait(lambda: _conn_status(s, a)["streams"], lambda n: n == 0,
          "every request ended")
    # nearly all of the nine bodies: the socket took the first bytes only
    assert _conn_status(s, a)["out_bytes"] > 7 * N

    # requests that take over the memory just freed
    for i in range(4):
        assert s.request(f"/churn{i}", method="POST",
                         data=b"#" * (N // 2))[0] == 200

    got = _drained(s, a).streams()
    assert sorted(st["uri"] for st in got) == [
        "/hop", "/hop", "/late0", "/late0", "/late1", "/late1",
        "/left0", "/left1", "/left2"]
    for st in got:
        want = _bytes(st["uri"][1:])
        if st["uri"].startswith("/left"):
            want = want[:-1]
        assert st["body"] == want, st["uri"]
        assert st["last"] == (len(want) == N) and st["aborted"], st["uri"]
    _alive(s)


def test_retry_queued_on_two_conns(stack, paused):
    """The first agent's queue is over its send_queue mark when the
    verdict wait runs out, so the retry queues the body on the second
    agent's conn: when the request ends, its frames sit on both."""
    a, b = paused(), paused()
    s = _start(stack, [a, b], _loc("/up"),
               servers=[a.addr, b.addr + " backup"],
               extra="send_queue 64k;")
    a.pause()
    b.pause()
    body = _bytes("up", 2 * N)
    assert _status_line(_post(s, "/up", body)) == 503
    for x in (a, b):
        assert _conn_status(s, x)["out_bytes"] > N
    assert s.request("/churn", method="POST", data=b"#" * N)[0] == 200

    for x in (a, b):
        (st,) = _drained(s, x).streams()
        assert st["body"] == body and st["last"] and st["aborted"]
    _alive(s)


@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
def test_held_response_after_request_ends(stack, tmp_path, paused, tls):
    """Held responses whose verdict wait runs out: the frames streamed as
    the body arrived and the ones the retry sent from the held copy are
    all queued when the 503 ends the request."""
    ctx, extra = _tls(tmp_path) if tls else (None, "")
    a = paused(tls=ctx)
    www = tmp_path / "www" / "held"
    www.mkdir(parents=True)
    for i in range(3):
        (www / str(i)).write_bytes(_bytes(f"held{i}"))
    s = _start(stack, [a],
               "location /held/ { xngin_enable on; xngin_group waf; "
               "xngin_response_group pg; xngin_response on; "
               "xngin_res_body_max 1m; xngin_timeout 300ms; "
               f"xngin_fail close; root {tmp_path}/www; }}\n", extra=extra)
    a.pause()
    for i in range(3):
        assert s.request(f"/held/{i}")[0] == 503
    st = _conn_status(s, a)
    assert st["streams"] == 0 and st["out_bytes"] > 5 * N, st
    for i in range(4):
        assert s.request(f"/churn{i}", method="POST",
                         data=b"#" * (N // 2))[0] == 200

    got = _drained(s, a).streams()
    assert [st["uri"] for st in got] == [
        f"/held/{i // 2}" for i in range(6)]
    for st in got:
        assert st["msg"] == "http-response"
        assert st["body"] == _bytes("held" + st["uri"][-1]), st["uri"]
        assert st["last"] and st["aborted"], st["uri"]
    _alive(s)


def test_conn_closes_under_live_requests(stack, paused):
    """The agent dies with the bodies of live requests queued: a request
    that waits for its verdict goes to the other agent, one whose upload
    is not over yet fails by policy when it is, one whose client leaves
    just ends.  None of them may still know the pkts of the dead conn."""
    a, b = paused(), paused(allow=True)
    s = _start(stack, [a, b], _loc("/up", timeout="20s"),
               servers=[a.addr, b.addr + " backup"])
    a.pause()
    whole = _post(s, "/up/whole", _bytes("whole"))
    slow = _post(s, "/up/slow", _bytes("slow"), cut=1)
    gone = _post(s, "/up/gone", _bytes("gone"), cut=1)
    _wait(lambda: _conn_status(s, a),
          lambda c: c["streams"] == 3 and c["out_bytes"] > 2 * N,
          "three bodies queued")

    a.stop()
    assert _status_line(whole) == 200
    assert not _conn_status(s, a)["ready"]
    gone.close()
    slow.sendall(_bytes("slow")[-1:])
    assert _status_line(slow) == 503

    (st,) = _drained(s, b).streams()
    assert st["uri"] == "/up/whole" and st["body"] == _bytes("whole")
    assert st["last"] and not st["aborted"]
    _wait(lambda: sum(c["streams"] for x in _group(s)["agents"]
                      for c in x["conns"]), lambda n: n == 0, "no stream")
    _alive(s)


def test_partly_sent_frame_stays_whole(stack, tmp_path, paused):
    """The request ends while a BODY frame of it is half on the wire.
    What is queued ahead of others afterwards (the engine's PING at the
    head, a PONG ahead of a tap) goes behind the rest of that frame."""
    a = paused()
    (tmp_path / "tap").mkdir()
    (tmp_path / "tap" / "x").write_bytes(_bytes("tap", 40000))
    s = _start(stack, [a],
               _loc("/up", timeout="20s")
               + "location /tap/ { xngin_response_group pg; "
                 "xngin_response async; xngin_res_body_max 1m; "
                 f"root {tmp_path}; }}\n", extra="ping_interval 1s;")

    conn = a.conns[0]

    def queued():
        return _conn_status(s, a)["out_bytes"]

    def pings():
        return sum(f.type == xnap.FT_PING for f in conn.frames)

    for _ in range(10):
        # start right after a PING: the next one, a second later, should
        # find the cut frame already there
        n = pings()
        _wait(pings, lambda v: v > n, "a PING")
        a.pause()
        c = _post(s, "/up", _bytes("up"), cut=1)
        _wait(lambda: _conn_status(s, a), lambda x: x["streams"] == 1
              and x["out_bytes"] > N // 4, "the body queued")
        cut = conn.cut()
        c.close()
        _wait(lambda: _conn_status(s, a)["streams"], lambda n: n == 0,
              "the request ended")
        if cut:
            break
        # nginx read the body in pieces of a frame or less and wrote each
        # on its own: the kernel took whole frames only
        _drained(s, a)

    n = queued()
    assert s.request("/tap/x")[0] == 200
    n = _wait(queued, lambda v: v > n + 40000, "the tap queued")
    data = xnap.enc_kv("data", b"from-the-agent")
    # the PONG: a conn that misses two is closed
    conn.send(xnap.enc_frame(xnap.FT_PONG, 0, 0, 0, data)
              + xnap.enc_frame(xnap.FT_PING, 0, 0, 7, data))
    n = _wait(queued, lambda v: v > n, "the PONG queued")
    _wait(queued, lambda v: v > n, "the engine's PING queued")
    cut = conn.nread + conn.unread()

    assert _drained(s, a) is conn
    *_, up, tap = conn.streams()
    assert up["body"] == _bytes("up")[:-1] and up["aborted"]
    assert tap["body"] == _bytes("tap", 40000) and tap["last"]
    # the setup: the kernel's part ended inside a BODY frame
    i = next(i for i, end in enumerate(conn.end) if end >= cut)
    assert conn.frames[i].type == xnap.FT_BODY and conn.end[i] > cut
    assert conn.frames[i + 1].type == xnap.FT_PING
    (pong,) = [i for i, f in enumerate(conn.frames)
               if f.type == xnap.FT_PONG]
    assert conn.frames[pong].payload == data
    assert conn.frames[pong + 1].type == xnap.FT_NOTIFY
    _alive(s)


def test_request_ends_after_single_process_reload(stack, paused):
    """master_process off: a reload leaves the replaced config's conns
    and requests running.  Such a request ends with its body queued: the
    config nginx runs by then does not list that conn."""
    a = paused()
    s = stack(agents_rules=[ALLOW], loglevel="notice",
              loc_blocks=_loc("/up", timeout="20s"),
              extra_groups={"pg": {"servers": [a.addr], "extra": ""}})
    with open(s.conf) as f:
        conf = f.read()
    with open(s.conf, "w") as f:
        f.write(conf.replace("master_process on;", "master_process off;")
                    .replace("daemon on;", "daemon off;"))
    s.start()
    proc = s.procs[-1]
    _wait(lambda: _conn_status(s, a)["ready"], bool, "agent ready")
    a.pause()
    c = _post(s, "/up", _bytes("up"), cut=1)
    _wait(lambda: _conn_status(s, a), lambda x: x["streams"] == 1
          and x["out_bytes"] > N // 4, "the body queued")

    proc.send_signal(signal.SIGHUP)
    # logged as the reload starts; it runs to its end before the next
    # event is handled
    _wait(s.error_log, lambda t: "reconfiguring" in t, "the reload")
    # no status page from here on: stock nginx accepts no new connection
    # after such a reload.  The upload cut short ends the request, and
    # nginx closes the connection after that
    c.shutdown(socket.SHUT_WR)
    c.settimeout(10)
    while c.recv(4096):
        pass
    c.close()

    a.resume()
    conn = a.conns[0]
    _wait(lambda: conn.eof or conn.error or proc.poll() is not None
          or any(f.type == xnap.FT_ABORT for f in list(conn.frames)),
          bool, "the stream's end")
    assert proc.poll() is None, s.error_log()[-2000:]
    (st,) = conn.streams()
    assert st["body"] == _bytes("up")[:-1]
    assert st["aborted"] and not st["last"]

    proc.send_signal(signal.SIGQUIT)
    try:
        assert proc.wait(timeout=10) == 0
    except subprocess.TimeoutExpired:
        proc.kill()
        raise


# ---- no memory for the copy ----

DENY = (xnap.enc_kv("action", "deny")
        + xnap.enc_kv("status", xnap.Raw(xnap.VT_INT32,
                                         xnap.enc_svarint(403))))


# the verdict's answer ends the request at once, inside the read of the
# verdict: no wait for the client to close first
AT_ONCE = "lingering_close off;"


def _verdict(sid):
    return xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0, DENY)


def _reset_logged(s, faults=(1,)):
    """the injected failure, its [crit] line and the conn's reset: one
    each; the worker lives"""
    log = s.wait_log(CONN_RESET, name="error.log")
    assert log.count(CONN_RESET) == 1, log[-2000:]
    assert log.count("materialize alloc failed") == len(faults)
    stacklib.assert_injected(log, [("materialize", n) for n in faults])


def _ended(conn):
    """the agent reads on: the queue is gone, the conn ends"""
    conn.agent.resume()
    _wait(lambda: conn.eof or conn.error, bool, "the conn's end")
    return conn.streams(ended=True)


@needs_fault
@pytest.mark.parametrize("ping", [False, True], ids=["quiet", "ping"])
@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
def test_failed_copy_resets_conn(stack, tmp_path, paused, tls, ping):
    """An early deny ends the request with most of its body queued, and
    the copy of the last frame fails.  The conn is writable at that very
    moment, and the PING behind the verdict asks for a write: still
    nothing goes out after what was sent before.  The conn closes, comes
    back, and its next request gets a verdict.  The request's other
    frames are not copied for a conn that is closing: the second fault
    entry never fires."""
    ctx, extra = _tls(tmp_path) if tls else (None, "")
    a = paused(tls=ctx, allow=True)
    s = _start(stack, [a], _loc("/up", AT_ONCE, "20s"), extra=extra,
               nginx_env={"XNGIN_FAULT": "materialize:1,materialize:2"})
    conn = a.conns[0]
    a.pause()
    c = _post(s, "/up", _bytes("up"))
    _wait(lambda: _conn_status(s, a)["out_bytes"], lambda n: n > N // 4,
          "the body queued")

    # the worker finds the verdict and room in the socket in one event
    (worker,) = s.worker_pids()
    os.kill(worker, signal.SIGSTOP)
    try:
        a.resume()
        seen = -1
        while seen != conn.nread or conn.unread():
            seen = conn.nread
            time.sleep(0.2)
        conn.send(_verdict(1) + (xnap.enc_frame(
            xnap.FT_PING, 0, 0, 7, xnap.enc_kv("data", b"x"))
            if ping else b""))
    finally:
        os.kill(worker, signal.SIGCONT)
    assert _status_line(c) == 403

    (st,) = _ended(conn)
    assert conn.nread == seen, "written to after the failed copy"
    assert _bytes("up").startswith(st["body"]) and st["body"]
    assert not st["last"] and not st["aborted"]
    _reset_logged(s)

    _wait(lambda: _conn_status(s, a)["ready"], bool, "the conn is back")
    assert s.request("/up/next", method="POST", data=b"next")[0] == 200
    assert len(a.conns) == 2
    (st,) = a.conns[1].streams()
    assert st["uri"] == "/up/next" and st["body"] == b"next"
    assert s.worker_pids() == {worker}
    _alive(s)


@needs_fault
def test_failed_copy_fails_other_streams(stack, paused):
    """A client leaves and its frames cannot be copied while the agent
    does not read: the other streams of that conn end as on any lost
    conn.  A request that waits for its verdict goes to the other agent,
    one whose upload is not over yet fails by policy when it is."""
    a, b = paused(), paused(allow=True)
    s = _start(stack, [a, b], _loc("/up", timeout="20s"),
               servers=[a.addr, b.addr + " backup"],
               nginx_env={"XNGIN_FAULT": "materialize:1"})
    conn = a.conns[0]
    a.pause()
    whole = _post(s, "/up/whole", _bytes("whole"))
    slow = _post(s, "/up/slow", _bytes("slow"), cut=1)
    gone = _post(s, "/up/gone", _bytes("gone"), cut=1)
    _wait(lambda: _conn_status(s, a),
          lambda c: c["streams"] == 3 and c["out_bytes"] > 2 * N,
          "three bodies queued")

    gone.close()
    assert _status_line(whole) == 200
    _reset_logged(s)
    slow.sendall(_bytes("slow")[-1:])
    assert _status_line(slow) == 503

    for st in _ended(conn):
        want = _bytes(st["uri"].rsplit("/", 1)[1])
        assert want.startswith(st["body"]), st["uri"]
        assert not st["aborted"], st["uri"]
    (st,) = _drained(s, b).streams()
    assert st["uri"] == "/up/whole" and st["body"] == _bytes("whole")
    assert st["last"] and not st["aborted"]
    _wait(lambda: _conn_status(s, a)["ready"], bool, "the conn is back")
    _wait(lambda: sum(c["streams"] for x in _group(s)["agents"]
                      for c in x["conns"]), lambda n: n == 0, "no stream")
    _alive(s)


@needs_fault
def test_failed_copy_spares_other_conn(stack, paused):
    """The frames of one request sit on two conns (a retry) and the copy
    of the last one queued fails: only the conn it is on is reset, the
    other still gets the whole body."""
    a, b = paused(), paused()
    s = _start(stack, [a, b], _loc("/up"),
               servers=[a.addr, b.addr + " backup"],
               extra="send_queue 64k;",
               nginx_env={"XNGIN_FAULT": "materialize:1"})
    conn = b.conns[0]
    a.pause()
    b.pause()
    body = _bytes("up", 2 * N)
    assert _status_line(_post(s, "/up", body)) == 503
    _reset_logged(s)
    assert s.request("/churn", method="POST", data=b"#" * N)[0] == 200

    (st,) = _ended(conn)
    assert body.startswith(st["body"]) and not st["last"]
    (st,) = _drained(s, a).streams()
    assert st["body"] == body and st["last"] and st["aborted"]
    _alive(s)


@needs_fault
def test_no_request_goes_to_a_conn_being_reset(stack, paused):
    """A request comes in after the failed copy but before the conn is
    closed (one batch of events).  The group has no other ready conn,
    one is still connecting: the request waits for that one, as it would
    a moment later, rather than go out on the conn about to close."""
    a, b = paused(), paused(allow=True)
    b.hello.clear()
    s = _start(stack, [a], _loc("/up", AT_ONCE, "20s"),
               servers=[a.addr, b.addr],
               nginx_env={"XNGIN_FAULT": "materialize:1"})
    conn = a.conns[0]
    a.pause()
    first = _post(s, "/up", _bytes("up"))
    _wait(lambda: _conn_status(s, a)["out_bytes"], lambda n: n > N // 4,
          "the body queued")
    # accepted before, so that its request is an event of its own
    late = socket.create_connection(("127.0.0.1", s.listen_port), 10)
    late.sendall(b"GET /after HTTP/1.1\r\nHost: x\r\n\r\n")
    assert late.recv(4096).startswith(b"HTTP/1.1 200 ")

    (worker,) = s.worker_pids()
    os.kill(worker, signal.SIGSTOP)
    try:
        conn.send(_verdict(1))
        late.sendall(b"POST /up/late HTTP/1.1\r\nHost: x\r\n"
                     b"Connection: close\r\nContent-Length: 4\r\n\r\n"
                     b"late")
    finally:
        os.kill(worker, signal.SIGCONT)
    assert _status_line(first) == 403
    _reset_logged(s)
    assert _group(s)["held"] == 1
    b.hello.set()
    assert _status_line(late) == 200

    (st,) = b.conns[0].streams()
    assert st["uri"] == "/up/late"
    assert [st["uri"] for st in _ended(conn)] == ["/up"]
    _alive(s)
