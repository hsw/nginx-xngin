"""An agent inside the test process, for tests that decide when it reads
and check every frame it got.

FrameAgent listens on a unix socket and runs a thread per conn, which
does the handshake, answers PINGs and keeps the frames
(FrameConn.frames, by stream: streams()).  pause()/resume() stop and
start the reading.  The verdicts are the test's: `allow` answers each
whole body, a subclass overrides on_frame().  For an agent that answers
by rules, in a process of its own, there is stub_agent.py.
"""

import array
import fcntl
import itertools
import os
import socket
import ssl
import termios
import threading
import time

import xnap

CAPS = xnap.CAP_BODY | xnap.CAP_ASYNC | xnap.CAP_VCACHE | xnap.CAP_RESP
_seq = itertools.count()

# the longest header of a BODY frame here: the length varint (3 bytes up
# to a 2 MiB frame), type (1), flags (4), stream id and frame id (up to 4
# each)
HEAD_MAX = 16


def verdict(sid, action, status=None, body=None):
    """a VERDICT frame"""
    kvs = xnap.enc_kv("action", action)
    if status is not None:
        kvs += xnap.enc_kv("status", xnap.Raw(xnap.VT_INT32,
                                              xnap.enc_svarint(status)))
    if body is not None:
        kvs += xnap.enc_kv("body", body)
    return xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0, kvs)


def group_status(s, name):
    """one agent group from s.status(), the harness's own status socket:
    unlike resp_tap_util.group_stat it needs no status location in the
    test's config"""
    return next(g for g in s.status()["groups"] if g["name"] == name)


def conn_status(s, name, agent):
    """the group's status of the worker's one conn to `agent`"""
    a = next(a for a in group_status(s, name)["agents"]
             if a["addr"] == agent.addr)
    (c,) = a["conns"]
    return c


class FrameConn:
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

    def close(self):
        """the agent closes the conn, whatever it has not read"""
        self.sock.shutdown(socket.SHUT_RDWR)

    def _parse(self, data):
        """(whole frames, the rest); a frame over the size the agent
        announced is an error"""
        return xnap.feed(data, self.agent.params["max-frame-size"])

    def _feed(self, data):
        self.nread += len(data)
        frames, self.rest = self._parse(self.rest + data)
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
            self.send(xnap.enc_frame(
                xnap.FT_AGENT_HELLO, 0, 0, 0,
                b"".join(xnap.enc_kv(k, xnap.Raw(
                    xnap.VT_UINT32, xnap.enc_varint(v)))
                    for k, v in self.agent.params.items())))
        elif fr.type == xnap.FT_PING:
            self.send(xnap.enc_frame(xnap.FT_PONG, 0, 0, fr.fid,
                                     fr.payload))
        else:
            self.agent.on_frame(self, fr)

    def unread(self):
        """bytes the kernel holds for this conn (a unix socket)"""
        n = array.array("i", [0])
        fcntl.ioctl(self.sock, termios.FIONREAD, n)
        return n[0]

    def settle(self):
        """while reading: wait until nothing more arrives; the bytes
        read so far (a unix socket)"""
        seen = -1
        while seen != self.nread or self.unread():
            seen = self.nread
            time.sleep(0.2)
        return seen

    def take(self, n):
        """while paused: read n of the bytes the kernel holds"""
        while n:
            data = self.sock.recv(n)
            assert data, "the conn ended"
            n -= len(data)
            self._feed(data)

    def cut(self):
        """while paused: what the kernel holds ends inside a frame's
        payload (a unix socket)"""
        data = self.sock.recv(self.unread(), socket.MSG_PEEK)
        return len(self._parse(self.rest + data)[1]) > HEAD_MAX

    def _cut_frame(self):
        """the frame the conn's end cut, as [Frame] with the payload
        bytes that arrived; [] when its header may be cut too"""
        if len(self.rest) < HEAD_MAX:
            return []
        rd = xnap.Reader(self.rest)
        flen = rd.varint()
        missing = rd.pos + flen - len(self.rest)
        (fr,), _ = self._parse(self.rest + bytes(missing))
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


class FrameAgent:
    def __init__(self, tls=None, allow=False, caps=CAPS, max_frame=16384,
                 max_streams=4096):
        self.tls = tls
        self.allow = allow      # answer each BODY LAST with an allow
        self.params = {"version": xnap.VERSION,
                       "max-frame-size": max_frame,
                       "max-streams": max_streams, "capabilities": caps}
        self.conns = []
        self.stopped = False
        self.reading = threading.Event()
        self.reading.set()
        self.hello = threading.Event()      # clear: no AGENT_HELLO yet
        self.hello.set()
        self.path = f"/tmp/xngin-{os.getpid()}-agent-{next(_seq)}.sock"
        self.addr = "unix:" + self.path
        self.lsock = socket.socket(socket.AF_UNIX)
        self.lsock.bind(self.path)
        self.lsock.listen(16)
        self.threads = [threading.Thread(target=self._accept, daemon=True)]
        self.threads[0].start()

    def on_frame(self, conn, fr):
        """a stream frame arrived, in the conn's thread"""
        if (self.allow and fr.type == xnap.FT_BODY
                and fr.flags & xnap.FL_BODY_LAST):
            conn.send(verdict(fr.sid, "allow"))

    def _accept(self):
        while True:
            try:
                sock, _ = self.lsock.accept()
            except OSError:
                return
            if self.stopped:
                sock.close()
                return
            c = FrameConn(self, sock)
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
