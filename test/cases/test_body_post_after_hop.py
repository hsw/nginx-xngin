"""An upload that grows past a limit goes by `error_page 413` to another
location while nginx still reads its body.  What the end of that read
does there: nothing.  The target asks its agent and its upstream once,
and the client gets the target's answer.

nginx and Angie keep such a read open over HTTP/1.1 (chunked) and
HTTP/3, freenginx over HTTP/3 only, and none over HTTP/2.  It goes on in
the target when that has no read handler of its own, as under
`proxy_ignore_client_abort on` or `proxy_store on`.

Each step waits until the worker has read what the one before it sent,
and the target's log line has to show that the state was there."""

import asyncio
import os
import socket
import threading
import time

import pytest

import h3client
import stacklib
import xnap
from frame_agent import FrameAgent, conn_status
from resp_path_util import (chunk, dead_sock, http_resp,  # noqa: F401
                            parse_head, raw_backend, wait_until)
from resp_tap_util import no_alerts
from test_deny_body_stream import _H2c

pytestmark = pytest.mark.skipif(not os.path.exists("/proc/net/tcp"),
                                reason="no /proc/net/tcp")

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _queued(sock):
    """bytes of what `sock` sent over loopback that its peer's kernel
    has not taken yet, and that the peer has not read (a connection that
    is gone has none)"""
    me, peer = (f"0100007F:{a[1]:04X}"
                for a in (sock.getsockname(), sock.getpeername()))
    unsent = unread = 0
    with open("/proc/net/tcp") as f:
        for ln in f.read().splitlines()[1:]:
            col = ln.split()
            tx, rx = (int(n, 16) for n in col[4].split(":"))
            if (col[1], col[2]) == (me, peer):
                unsent = tx
            elif (col[1], col[2]) == (peer, me):
                unread = rx
    return unsent, unread


def _wait_taken(sock, read=True):
    """until the peer's kernel has all that `sock` sent; read: until the
    peer has read it too.  The kernel first: bytes on their way are not
    unread yet"""
    assert wait_until(lambda: _queued(sock)[0] == 0, 15), "not delivered"
    assert not read or wait_until(lambda: _queued(sock)[1] == 0, 15), \
        "not read"


class _H1Upload:
    """a chunked POST sent in parts"""

    def __init__(self, s, path):
        self.s = s
        self.c = socket.create_connection(("127.0.0.1", s.listen_port),
                                          timeout=15)
        self.c.sendall((f"POST {path} HTTP/1.1\r\nHost: a\r\n"
                        "Transfer-Encoding: chunked\r\n\r\n").encode())

    def send(self, data, last=False):
        self.c.sendall(chunk(data) + (b"0\r\n\r\n" if last else b""))

    def taken(self, read):
        _wait_taken(self.c, read)

    def answer(self):
        """(status, body); the 413 has ended keep-alive.  nginx logs the
        request when the client has closed too"""
        buf = b""
        while d := self.c.recv(65536):
            buf += d
        self.c.close()
        assert buf, "closed without an answer"
        return parse_head(buf)[0], buf.partition(b"\r\n\r\n")[2]

    def next(self, path):
        """the status of one more request, on a new connection"""
        return self.s.request(path)[0]

    def close(self):
        self.c.close()


class _H2Upload(_H2c):
    """the same as a stream of an h2c connection"""

    def __init__(self, s, path):
        super().__init__(s.listen_port)
        self.sock.settimeout(15)
        self.send_headers(1, "POST", path, end_stream=False)
        self.flush()

    def send(self, data, last=False):
        self.conn.send_data(1, data, end_stream=last)
        self.flush()

    def taken(self, read):
        """nginx reads the frames of a request that reads no body too"""
        _wait_taken(self.sock)

    def answer(self, sid=1):
        self.pump(lambda: self.resp.get(sid, {}).get("done"))
        r = self.resp[sid]
        return int(r["headers"][":status"]), r["body"]

    def next(self, path):
        """on the same connection"""
        self.send_headers(3, "GET", path, end_stream=True)
        self.flush()
        return self.answer(3)[0]


class _H3Upload:
    """the same as a stream of an HTTP/3 connection, whose client runs
    in a thread"""

    def __init__(self, s, path):
        self.path, self.sid = path, None
        self.loop = asyncio.new_event_loop()
        self.t = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.t.start()
        self.ctx = h3client.connect(s.listen_port)
        self.proto = self._run(self.ctx.__aenter__())

    def _run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(15)

    def send(self, data, last=False):
        async def go():
            if self.sid is None:
                self.sid = self.proto.send(self.path, last, data)
            else:
                self.proto.h3.send_data(self.sid, data, end_stream=last)
                self.proto.transmit()
        self._run(go())

    def taken(self, read):
        """until nginx has acknowledged all that was sent, which it does
        in the turn in which the stream's read handler runs"""
        def acked():
            st = self.proto._quic._streams.get(self.sid)
            if st is None or st.sender.is_finished:
                return True         # the end too
            return (st.sender._buffer_fin is None
                    and st.sender._buffer_start == st.sender._buffer_stop)
        assert wait_until(acked, 15), "not acknowledged"

    def answer(self):
        status, body = self._run(self.proto._response(self.sid))
        return status, body.encode()

    def next(self, path):
        """on the same connection"""
        return self._run(self.proto.request(path))[0]

    def close(self):
        try:
            self._run(self.ctx.__aexit__(None, None, None))
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.t.join(5)
            self.loop.close()


UPLOADS = {"h1": _H1Upload, "h2": _H2Upload, "h3": _H3Upload}
PROTOS = ["h1",
          pytest.param("h2", marks=pytest.mark.skipif(
              not stacklib.HAVE_H2, reason="nginx built without http_v2")),
          pytest.param("h3", marks=h3client.NEEDS_H3)]


class _Agent(FrameAgent):
    """keeps (message, uri) of each NOTIFY and leaves the uploads
    unanswered.  Another request gets the frames `answer` builds for its
    stream (None: no answer), without waiting for a body"""

    def __init__(self):
        self.asked = []
        self.answer = _allow
        super().__init__()

    def on_frame(self, conn, fr):
        if fr.type != xnap.FT_NOTIFY:
            return
        msg, kvs = fr.notify_msg()
        uri = dict(kvs)["uri"]
        self.asked.append((msg, uri))
        if msg == "http-request" and not uri.startswith("/up/"):
            for data in self.answer(fr.sid) or ():
                conn.send(data)


def _verdict(sid, fin=True, ttl=None, **kv):
    """a VERDICT frame"""
    kvs = b"".join(xnap.enc_kv(k.replace("_", "-"), v)
                   for k, v in kv.items())
    if ttl is not None:
        kvs += xnap.enc_kv("cache-ttl", xnap.Raw(xnap.VT_UINT32,
                                                 xnap.enc_varint(ttl)))
    return xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN if fin else 0, sid,
                          0, kvs)


def _allow(sid):
    return [_verdict(sid, action="allow", ttl=60)]


def _replace(sid):
    return [_verdict(sid, action="allow", req_body="NEW")]


def _replace_streamed(sid):
    return [_verdict(sid, fin=False, action="allow", body_stream=True),
            xnap.enc_frame(xnap.FT_BODY, xnap.FL_BODY_LAST | xnap.FL_FIN,
                           sid, 1, b"NEW")]


def _replace_begun(sid):
    """a streamed body whose end never comes"""
    return [_verdict(sid, fin=False, action="allow", body_stream=True),
            xnap.enc_frame(xnap.FT_BODY, 0, sid, 1, b"NEW")]


@pytest.fixture
def agent():
    a = _Agent()
    yield a
    a.stop()


@pytest.fixture
def upload():
    made = []

    def make(s, proto, path):
        made.append(UPLOADS[proto](s, path))
        return made[-1]
    yield make
    for up in made:
        up.close()


class _Target:
    """the upstream of the target location.  It answers /t/upload in two
    parts, the second once `go` is set; `begun`: the first part is the
    head and half the body, else nothing is sent before `go`.  `seen`:
    it has the request, and nginx has read the first part"""

    def __init__(self, raw_backend, begun):
        self.begun = begun
        self.paths = []
        self.bodies = []
        self.seen, self.go = threading.Event(), threading.Event()
        self.addr = raw_backend({"/": self._serve}).addr

    def _serve(self, c, req):
        self.paths.append(req.path)
        self.bodies.append(req.body)
        data = http_resp(200, {}, b"TARGET")
        if req.path == "/t/upload":
            cut = len(data) - 3 if self.begun else 0
            c.sendall(data[:cut])
            _wait_taken(c)
            self.seen.set()
            self.go.wait(15)
            data = data[cut:]
        c.sendall(data)


# the two limits a body can grow past
LIMITS = ["client_max_body_size", "xngin_body_max"]
END = b"c" * 3000       # the last part, more than all before it


def _start(stack, agent, proto, limit, target, lines, body=False,
           keep="proxy_ignore_client_abort on;"):
    """/up/ inspects bodies and its 413 goes to /t/upload; lines: the
    module's directives there; body: the target passes the body on;
    keep: why it sets no read handler of its own"""
    kw = {"h3": {"ssl": True, "quic": True},
          "h2": {"srv_extra": "http2 on;"}}.get(proto, {})
    s = stack(
        agents_rules=[ALLOW], timeout="20s",
        extra_groups={"g": [agent.addr], "down": [dead_sock("bodypost")]},
        main_extra="xngin_cache_zone verdicts:1m; log_format target "
                   "'$uri|$request_length|$upstream_addr';", loc_blocks=(
            "location /up/ { xngin_enable on; xngin_group g; "
            f"xngin_body_inspect on; {limit} 1k; "
            "error_page 413 =200 /t/upload; proxy_pass http://backend; }\n"
            f"location /t/ {{ {lines} {keep} "
            "access_log logs/target.log target; "
            + ("" if body else "proxy_pass_request_body off; "
               "proxy_set_header Content-Length ''; ")
            + f"proxy_pass http://{target.addr}; }}\n"), **kw).start()
    assert wait_until(lambda: conn_status(s, "g", agent)["ready"])
    return s


def _taken(s, up, read=True):
    """the worker has read what the upload sent (read=False: or leaves
    it unread) and is through with it: it answers a request that came
    after that"""
    up.taken(read)
    assert s.request("/__xngin_probe__")[0] == 204


def _over_the_limit(s, upload, proto):
    """an upload past the limit, its end still to come.  The first part
    is read on its own, so that the 413 comes from a later read.
    `crossed`: when the part that brings the 413 was about to be sent,
    so before anything of the target has begun"""
    up = upload(s, proto, "/up/a")
    up.send(b"a" * 600)
    _taken(s, up)
    up.crossed = time.monotonic()
    up.send(b"b" * 600)
    return up


def _reads_on(proto):
    """whether the server goes on reading the body after the 413"""
    return proto == "h3" or proto == "h1" and not stacklib.IS_FREENGINX


def _end_in_target(s, up, target, reads):
    """the upload ends while the target's upstream has the request and,
    when it has begun to answer, nginx has the head"""
    assert target.seen.wait(15)
    up.send(END, last=True)
    _taken(s, up, reads)
    target.go.set()


def _served_once(s, up, target, agent, pids, asked, reads):
    """the client has the target's answer, whose upstream got one request
    and whose agent `asked`; the worker serves the next request.  reads:
    the body was read to its end before the request was over"""
    assert up.answer() == (200, b"TARGET")
    log = os.path.join(s.root, "logs", "target.log")

    def logged():
        with open(log) as f:
            return [ln.split("|") for ln in f.read().splitlines()
                    if ln.startswith("/t/upload|")]
    assert wait_until(logged, 15), "the request was not logged"
    [(_, length, upstreams)] = logged()
    assert upstreams == target.addr
    assert not reads or int(length) > len(END), "the end was not read"
    assert up.next("/t/next") == 200
    assert target.paths == ["/t/upload", "/t/next"]
    assert agent.asked.count(("http-request", "/t/upload")) == asked
    assert s.worker_pids() == pids
    assert "exited on signal" not in s.error_log()
    no_alerts(s)


@pytest.mark.parametrize("limit", LIMITS)
@pytest.mark.parametrize("response", ["on", "async"])
@pytest.mark.parametrize("proto", PROTOS)
def test_target_without_request_lines(stack, raw_backend, agent, upload,
                                      tmp_path, proto, response, limit):
    """the target has no xngin_group, only a response group: its ctx is
    the header filter's or that of the response's copy (there with
    proxy_store, which keeps the old read handler too)"""
    kw = {}
    if response == "async":
        kw["keep"] = f"proxy_store on; root {tmp_path}/store;"
    target = _Target(raw_backend, begun=True)
    s = _start(stack, agent, proto, limit, target,
               f"xngin_response {response}; xngin_response_group g;", **kw)
    pids = s.worker_pids()
    up = _over_the_limit(s, upload, proto)
    _end_in_target(s, up, target, _reads_on(proto))
    _served_once(s, up, target, agent, pids, 0, _reads_on(proto))
    if response == "async":
        assert (tmp_path / "store/t/upload").read_bytes() == b"TARGET"


# (the target's lines, how often its agent is asked about the upload)
PASSED = {
    "async": ("xngin_group g mode=async;", 1),
    "cached": ("xngin_group g; xngin_cache_key k;", 0),
    "fail-open": ("xngin_group down fail=open;", 0),
}


@pytest.mark.parametrize("limit", LIMITS)
@pytest.mark.parametrize("begun", [False, True], ids=["waits", "begun"])
@pytest.mark.parametrize("lines", PASSED)
@pytest.mark.parametrize("proto", PROTOS)
def test_target_that_let_the_request_pass(stack, raw_backend, agent, upload,
                                          proto, lines, begun, limit):
    """the target's lines were done with the request at once, and its
    upstream has it: no second request goes there and no second question
    to the agent, before the answer has begun or after"""
    conf, asked = PASSED[lines]
    target = _Target(raw_backend, begun)
    s = _start(stack, agent, proto, limit, target, "xngin_enable on; " + conf)
    if lines == "cached":
        assert s.request("/t/warm")[0] == 200
        assert agent.asked == [("http-request", "/t/warm")]
        target.paths.clear()
    pids = s.worker_pids()
    up = _over_the_limit(s, upload, proto)
    _end_in_target(s, up, target, _reads_on(proto))
    _served_once(s, up, target, agent, pids, asked, _reads_on(proto))


# ---- guards: a target that waits for its own verdict ----

@pytest.mark.parametrize("answer", [_allow, _replace, _replace_streamed])
@pytest.mark.parametrize("proto", PROTOS)
def test_target_that_inspects_the_body(stack, raw_backend, agent, upload,
                                       proto, answer):
    """the target's own verdict is applied when it comes: a new body is
    in place before the upload has ended, which then changes nothing
    (the wait for the verdict has stopped the old read).
    freenginx's proxy sends no body once a read of it has failed"""
    agent.answer = answer
    target = _Target(raw_backend, begun=True)
    s = _start(stack, agent, proto, LIMITS[0], target,
               "xngin_enable on; xngin_group g; xngin_body_inspect on;",
               body=True)
    pids = s.worker_pids()
    up = _over_the_limit(s, upload, proto)
    _end_in_target(s, up, target, False)
    if answer is not _allow:
        assert target.bodies == [b"" if stacklib.IS_FREENGINX else b"NEW"]
    agent.answer = _allow       # the next request has no body to replace
    _served_once(s, up, target, agent, pids, 1, False)


STEP = 3        # seconds an agent has in the test below; a retry as many


# asked: twice where the step's one retry applies
@pytest.mark.parametrize("answer,fail,want,asked", [
    (lambda sid: None, "close", 503, 2),
    (lambda sid: None, "open", 200, 2),
    (_replace_begun, "open", 503, 1)], ids=["close", "open", "committed"])
@pytest.mark.parametrize("proto", PROTOS)
def test_target_whose_agent_stalls(stack, raw_backend, agent, upload, proto,
                                   answer, fail, want, asked):
    """the upload ends while the target waits for its agent, and the
    step's timer still decides: by the fail policy, and with a 503 once
    a new body was announced"""
    agent.answer = answer
    target = _Target(raw_backend, begun=False)
    target.go.set()
    s = _start(stack, agent, proto, LIMITS[0], target,
               "xngin_enable on; xngin_body_inspect on; "
               f"xngin_group g timeout={STEP}s fail={fail};")
    pids = s.worker_pids()
    up = _over_the_limit(s, upload, proto)
    question = ("http-request", "/t/upload")
    assert wait_until(lambda: question in agent.asked, 15)
    try:
        up.send(END, last=True)
        _taken(s, up, False)
    finally:
        # the step began after `crossed`, so its timer has not run out
        assert time.monotonic() - up.crossed < STEP, \
            "too slow to end within the step"
    assert up.answer()[0] == want
    assert target.paths == (["/t/upload"] if want == 200 else [])
    assert agent.asked.count(question) == asked
    assert s.worker_pids() == pids
    no_alerts(s)
