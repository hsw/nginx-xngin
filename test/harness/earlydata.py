"""HTTP/2 over TLS with the first request as 0-RTT data. Python's ssl
module cannot send early data, so `openssl s_client` is the TLS side:
it sends a file as early data and then copies stdin and stdout.

A relay between it and nginx holds back what follows the early data (the
client's Finished) until the test releases it. nginx reads a connection
until nothing is left: with the Finished already there, the handshake is
complete before the request runs, and it is no 0-RTT request any more.
"""

import os
import select
import socket
import subprocess
import tempfile
import threading
import time

import h2fp as h2

SETTINGS = [(h2.S_STREAMS, 100), (h2.S_WINDOW, 65536)]
WINDOW = 65536
ORDER = "m,s,p,a"
FP = h2.akamai_fp(SETTINGS, WINDOW, [], ORDER)
WAIT = 5        # seconds, for each answer and for the session ticket


def _request(sid, path):
    """one GET. The first one of a connection must be on stream 1:
    HPACK adds to the dynamic table only, which this client never reads"""
    return h2.frame(h2.HEADERS, 0x1 | 0x4, sid,
                    h2.headers_block(ORDER, authority="localhost",
                                     path=path))


def opening(path):
    """the client's first bytes: preface, SETTINGS, WINDOW_UPDATE, GET"""
    return (h2.PREFACE + h2.settings_frame(SETTINGS)
            + h2.window_update(0, WINDOW) + _request(1, path))


def bodies(data, sid):
    """the DATA payload of stream `sid`, None until it has ended"""
    out, off = b"", 0
    while off + 9 <= len(data):
        n = int.from_bytes(data[off:off + 3], "big")
        if off + 9 + n > len(data):
            break
        ftype, flags = data[off + 3], data[off + 4]
        if int.from_bytes(data[off + 5:off + 9], "big") == sid:
            if ftype == h2.DATA:
                out += data[off + 9:off + 9 + n]
            if ftype in (h2.DATA, h2.HEADERS) and flags & 0x1:
                return out.decode("latin-1")
        off += 9 + n
    return None


class Relay:
    """a TCP relay for one connection to `port`. From the client it lets
    the TLS records through up to the first application_data one, the
    early data, and the rest only after release()"""

    def __init__(self, port):
        self.lsn = socket.create_server(("127.0.0.1", 0))
        self.port = self.lsn.getsockname()[1]
        self.up = socket.create_connection(("127.0.0.1", port), timeout=WAIT)
        self.up.settimeout(None)
        self.down = None
        self.released = threading.Event()
        self.closed = False
        self.threads = [threading.Thread(target=self._client, daemon=True)]
        self.threads[0].start()

    def _client(self):
        try:
            self.down, _ = self.lsn.accept()
            t = threading.Thread(target=self._copy,
                                 args=(self.up, self.down), daemon=True)
            self.threads.append(t)
            t.start()
            f = self.down.makefile("rb")
            while True:
                head = f.read(5)
                if len(head) < 5:
                    return
                body = f.read(int.from_bytes(head[3:5], "big"))
                self.up.sendall(head + body)
                if head[0] == 23:
                    break
            self.released.wait()
            while not self.closed:
                data = f.read1(65536)
                if not data:
                    return
                self.up.sendall(data)
        except OSError:
            pass            # closed

    @staticmethod
    def _copy(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    dst.shutdown(socket.SHUT_WR)
                    return
                dst.sendall(data)
        except OSError:
            pass            # closed

    def release(self):
        self.released.set()

    def close(self):
        self.closed = True
        self.released.set()
        for s in (self.lsn, self.up, self.down):
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)    # wakes a blocked recv
                except OSError:
                    pass
                s.close()
        for t in self.threads:
            t.join(WAIT)


class Client:
    """one s_client connection; `sess`: resume that session file, with
    the GET of `path` as early data; the client's Finished reaches nginx
    only with the next get(). Without it the GET follows the
    handshake and the session is written to `save`"""

    def __init__(self, port, path, sess=None, save=None):
        self.data, self.sid = b"", 1
        self.tmp = tempfile.NamedTemporaryFile()
        self.relay = Relay(port) if sess else None
        if self.relay:
            port = self.relay.port
        cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
               "-servername", "localhost", "-alpn", "h2", "-tls1_3",
               "-quiet"]
        first = opening(path)
        if sess:
            self.tmp.write(first)
            self.tmp.flush()
            cmd += ["-sess_in", sess, "-early_data", self.tmp.name]
        else:
            cmd += ["-sess_out", save]
        self.p = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0)
        if not sess:
            self.p.stdin.write(first)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.p.kill()
        self.p.wait()
        self.p.stdin.close()
        self.p.stdout.close()
        if self.relay:
            self.relay.close()
        self.tmp.close()

    def answer(self):
        """the body of the answer to the last request"""
        end = time.monotonic() + WAIT
        while True:
            body = bodies(self.data, self.sid)
            left = end - time.monotonic()
            if body is not None:
                return body
            assert left > 0, f"no answer in {WAIT} s: {self.data!r}"
            if select.select([self.p.stdout], [], [], left)[0]:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                assert chunk, f"connection closed: {self.data!r}"
                self.data += chunk

    def get(self, path):
        """one more request on the connection"""
        if self.relay:
            self.relay.release()
        self.sid += 2
        self.p.stdin.write(_request(self.sid, path))
        return self.answer()


def full_handshake(port, path, save):
    """a GET on a new session, whose ticket goes to the file `save`;
    the body"""
    with Client(port, path, save=save) as c:
        body = c.answer()
        end = time.monotonic() + WAIT
        while not (os.path.exists(save) and os.path.getsize(save)):
            assert time.monotonic() < end, "no session ticket"
            time.sleep(0.02)
        return body
