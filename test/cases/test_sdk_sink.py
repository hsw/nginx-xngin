"""nginx + xngin + the sink_gate example agent (Rust SDK body sinks) end
to end. The agent streams every request body and every held response
body (`xngin_response on`) through a BodySink and denies as soon as a
marker shows up, before the body ends; a second marker makes the sink
panic, which the SDK answers with ABORT on a blocking stream, so
`xngin_fail` decides, and with an allow with reason `sink-failed` on an
async step."""

import http.client
import os
import socket
import subprocess
import threading
import time

import pytest

from resp_tap_util import Backend
from stacklib import poll

ALLOW = {"default": {"action": "allow"}, "rules": []}

DENY = "EVIL-MARKER"
BOOM = "BOOM-MARKER"
# the sink_gate agent's stderr lines: a panic on BOOM, and a deny
# marker found across two BODY frames
PANIC_LOG = "sink-gate: panic marker"
SEAM_LOG = "sink-gate: deny marker across BODY frames"
# a status no other path of the engine answers with: a deny with it
# can only come from the sink
STATUS = 451
# long enough that an answer well under it cannot be a timeout
TIMEOUT_S = 5

HOST = "example.test"


def _missing(what, detail=""):
    """a missing tool (or a cargo build that fails) skips the test; with
    XNGIN_REQUIRE_CARGO=1 (the CI job that must run these tests) it
    fails instead. `detail`: a stderr tail to show"""
    msg = f"{what} is missing" + (f":\n{detail}" if detail else "")
    if os.environ.get("XNGIN_REQUIRE_CARGO") == "1":
        pytest.fail(f"{msg}\n(XNGIN_REQUIRE_CARGO=1)")
    pytest.skip(msg)


def _tail(err):
    if isinstance(err, bytes):
        err = err.decode(errors="replace")
    return (err or "")[-3000:]


def _cargo_target(crate, env=None):
    """cargo's target dir for a build run in `crate`: a relative
    CARGO_TARGET_DIR is relative to cargo's cwd, not to pytest's"""
    env = os.environ if env is None else env
    return os.path.join(crate, env.get("CARGO_TARGET_DIR") or "target")


def test_cargo_target_resolves_against_the_crate():
    crate = os.path.join(os.sep, "src", "agents", "rust")
    assert _cargo_target(crate, {}) == os.path.join(crate, "target")
    assert (_cargo_target(crate, {"CARGO_TARGET_DIR": "out/t"})
            == os.path.join(crate, "out/t"))
    assert (_cargo_target(crate, {"CARGO_TARGET_DIR": "/abs/t"})
            == "/abs/t")


@pytest.fixture(scope="module")
def sink_gate_bin():
    """release-build the sink_gate example agent; skip when cargo is
    missing, the build fails or times out (see _missing)"""
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                        "..", ".."))
    d = os.path.join(repo, "agents", "rust")
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--example", "sink_gate"],
            cwd=d, capture_output=True, text=True, timeout=900)
    except OSError:
        _missing("cargo")
    except subprocess.TimeoutExpired as e:
        _missing("a working cargo build of sink_gate",
                 "timed out after 900 s\n" + _tail(e.stderr))
    if r.returncode != 0:
        _missing("a working cargo build of sink_gate", _tail(r.stderr))
    b = os.path.join(_cargo_target(d), "release", "examples", "sink_gate")
    assert os.path.exists(b), b
    return b


def _loc(path, be, fail="close", res=False, extra="", body_max="1m"):
    """a location proxied to `be`: request bodies inspected (no upload
    drain) up to `body_max`, held responses with `res`"""
    hold = "xngin_response on; xngin_res_body_max 1m; " if res else ""
    return (f"location {path} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout {TIMEOUT_S}s; xngin_fail {fail}; "
            f"xngin_body_inspect on; xngin_body_max {body_max}; "
            f"xngin_upload_drain off; {hold}{extra} "
            f"proxy_pass http://127.0.0.1:{be.port}/; }}\n")


def _start(stack, binary, blocks, panic=True, main="", flags=(),
           keepalive=None, status=STATUS):
    """sink_gate denying with `status`, plus extra `flags`; `keepalive`
    agent conns per worker (None: the stack's default)"""
    argv = [binary, "--listen", "{listen}", "--deny-marker", DENY,
            "--status", str(status)]
    if panic:
        argv += ["--panic-marker", BOOM]
    argv += list(flags)
    kw = {} if keepalive is None else {"keepalive": keepalive}
    return stack(agents_rules=[ALLOW], go_agent=argv,
                 loc_blocks=blocks, main_extra=main, **kw).start()


def _agent_log(s, text, timeout=5.0):
    """the sink_gate agent's stderr once it contains `text`, else the
    last read at `timeout`"""
    path = os.path.join(s.root, "agent0.log")

    def read():
        with open(path, errors="replace") as f:
            return f.read()
    return poll(read, lambda log: text in log, timeout)


def _noise(n, seed=7):
    """pseudo-random text without either marker"""
    x, out = seed, bytearray()
    for _ in range(n):
        x = (x * 6364136223846793005 + 1) & 0xFFFFFFFFFFFFFFFF
        out.append(b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) % 31])
    return bytes(out)


def _fetch(s, method, path, body=None, timeout=TIMEOUT_S * 2):
    """(status, {lower name: value}, body) of one request on a fresh
    connection"""
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port,
                                   timeout=timeout)
    try:
        c.request(method, path, body, headers={"Host": HOST})
        r = c.getresponse()
        got = r.read()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, got
    finally:
        c.close()


def _req(s, method, path, body=None, timeout=TIMEOUT_S * 2):
    """(status, body) of one request on a fresh connection"""
    st, _, got = _fetch(s, method, path, body, timeout)
    return st, got


def _post_head(sock, path, length, first):
    """send a POST head declaring `length` body bytes, and `first`"""
    sock.sendall(b"POST " + path.encode() + b" HTTP/1.1\r\nHost: "
                 + HOST.encode() + b"\r\nContent-Length: %d\r\n\r\n"
                 % length + first)


def _quiet(sock, secs):
    """nothing arrives on `sock` for `secs`"""
    was = sock.gettimeout()
    sock.settimeout(secs)
    try:
        sock.recv(1)
    except socket.timeout:
        return True
    finally:
        sock.settimeout(was)
    return False     # data, or the connection closed


def _head(sock):
    """the response head (status line + headers) and what followed"""
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = sock.recv(65536)
        if not d:
            break
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _status(head):
    return int(head.split(b"\r\n", 1)[0].split(b" ", 2)[1])


def _drain(sock):
    """the rest of the response until the server closes"""
    out = b""
    while True:
        d = sock.recv(65536)
        if not d:
            return out
        out += d


# ---- early deny: the verdict beats the end of the body ----

def test_request_deny_before_upload_ends(stack, sink_gate_bin):
    """the client sends the marker, then stalls with most of the declared
    body unsent: the sink's deny comes back at once, the connection
    closes (xngin_upload_drain off), and the upstream is never asked"""
    be = Backend({})
    try:
        s = _start(stack, sink_gate_bin, _loc("/q/", be))
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.settimeout(TIMEOUT_S * 2)
            t0 = time.monotonic()
            _post_head(sock, "/q/up", 1000000,
                       _noise(3000) + DENY.encode() + _noise(1000))
            head, _ = _head(sock)
            took = time.monotonic() - t0
            assert head, "no response"
            assert _status(head) == STATUS, head
            assert took < TIMEOUT_S / 2, took
            _drain(sock)      # the engine closes: no drain of the upload
        finally:
            sock.close()
        assert be.hits == []
    finally:
        be.close()


def test_request_marker_split_across_body_frames(stack, sink_gate_bin):
    """the marker is cut in two client writes 300 ms apart, which the
    engine forwards as two BODY frames: the sink's carry-over finds it
    (the agent logs a find across BODY frames, so a run where nginx
    read both writes as one frame fails), and the upstream is never
    asked"""
    be = Backend({})
    try:
        s = _start(stack, sink_gate_bin, _loc("/q/", be))
        cut = len(DENY) // 2
        a = _noise(5000) + DENY[:cut].encode()
        b = DENY[cut:].encode() + _noise(5000)
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.settimeout(TIMEOUT_S * 2)
            _post_head(sock, "/q/split", len(a) + len(b), a)
            time.sleep(0.3)
            sock.sendall(b)
            head, _ = _head(sock)
            assert head, "no response"
            assert _status(head) == STATUS, head
        finally:
            sock.close()
        assert be.hits == []
        assert SEAM_LOG in _agent_log(s, SEAM_LOG)
    finally:
        be.close()


def test_response_deny_before_upstream_ends(stack, sink_gate_bin):
    """the upstream sends its head and a first part with the marker near
    its start, then stalls: the held response's deny comes back while
    the upstream still waits, nginx drops the upstream connection, and
    no upstream body byte reaches the client. The first part is 64 KB:
    nginx's event pipe passes a part-filled buffer on only at the end of
    the body, so the marker must sit in buffers the part fills. (A
    proxy_buffering off response is not held at all.)"""
    gate = threading.Event()
    first = _noise(1500, 3) + DENY.encode() + _noise(64000, 5)
    body = first + _noise(40000, 11)
    be = Backend({"/slow": {"headers": {"Content-Type": "text/plain"},
                            "body": body, "gate": (len(first), gate)}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/r/", be, res=True))
        t0 = time.monotonic()
        try:
            # the gate opens only in `finally`: the answer came while
            # the upstream was still held at it
            st, got = _req(s, "GET", "/r/slow")
            took = time.monotonic() - t0
            assert st == STATUS, (st, got[:200])
            assert took < TIMEOUT_S / 2, took
            assert DENY.encode() not in got
            assert first[:64] not in got and body[-64:] not in got
            # the upstream connection closed while its reply was gated
            closed = poll(lambda: be.closed, lambda c: "/slow" in c, 3)
            assert "/slow" in closed, closed
        finally:
            gate.set()
    finally:
        be.close()


# ---- no marker: the body passes intact ----

def test_request_without_marker_passes_intact(stack, sink_gate_bin):
    """a body of several BODY frames without the marker: finish allows,
    the upstream gets the body byte for byte"""
    be = Backend({"/clean": {"body": b"ok"}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/q/", be))
        body = _noise(50000, 13)
        st, got = _req(s, "POST", "/q/clean", body)
        assert st == 200 and got == b"ok"
        assert [(m, p) for m, p, _ in be.hits] == [("POST", "/clean")]
        assert be.hits[0][2] == body
    finally:
        be.close()


def test_response_without_marker_passes_intact(stack, sink_gate_bin):
    """a held body of several BODY frames without the marker: finish
    allows, the client gets the body byte for byte"""
    body = _noise(50000, 17)
    be = Backend({"/clean": {"headers": {"Content-Type": "text/plain"},
                             "body": body}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/r/", be, res=True))
        st, got = _req(s, "GET", "/r/clean")
        assert st == 200 and got == body
    finally:
        be.close()


# ---- a panicking sink: ABORT, then xngin_fail ----

@pytest.mark.parametrize("fail,want", [("open", 200), ("close", 503)])
def test_request_sink_panic_applies_xngin_fail(stack, sink_gate_bin, fail,
                                               want):
    """the sink panics on a request body: the SDK sends ABORT and the
    engine applies xngin_fail (`$xngin_error` down) at once, not at the
    timeout. The engine may retry on the same conn, so the number of
    panics is not asserted. The agent then still answers: a deny marker
    on the next request gets the sink's status"""
    be = Backend({"/p": {"body": b"upstream"}, "/d": {"body": b"no"}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/q/", be, fail=fail))
        body = _noise(2000, 19) + BOOM.encode() + _noise(2000, 23)
        t0 = time.monotonic()
        st, got = _req(s, "POST", "/q/p", body)
        took = time.monotonic() - t0
        assert st == want, (st, got[:200])
        assert took < TIMEOUT_S / 2, took
        if fail == "open":
            assert got == b"upstream"
            assert be.hits[0][2] == body
        else:
            assert be.hits == []
        assert "err=down" in s.wait_log("err=down"), s.access_log()
        st, _ = _req(s, "POST", "/q/d", _noise(100) + DENY.encode())
        assert st == STATUS
    finally:
        be.close()


@pytest.mark.parametrize("fail,want", [("open", 200), ("close", 503)])
def test_response_sink_panic_applies_xngin_fail(stack, sink_gate_bin, fail,
                                                want):
    """the sink panics on a held response body: the SDK sends ABORT and
    the engine applies xngin_fail (`$xngin_error` down) at once: fail
    open delivers the held body intact, fail close answers 503. The
    agent then still answers: a deny marker in the next response gets
    the sink's status"""
    body = _noise(2000, 29) + BOOM.encode() + _noise(2000, 31)
    be = Backend({"/p": {"headers": {"Content-Type": "text/plain"},
                         "body": body},
                  "/d": {"headers": {"Content-Type": "text/plain"},
                         "body": DENY.encode()}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/r/", be, fail=fail,
                                              res=True))
        t0 = time.monotonic()
        st, got = _req(s, "GET", "/r/p")
        took = time.monotonic() - t0
        assert st == want, (st, got[:200])
        assert took < TIMEOUT_S / 2, took
        if fail == "open":
            assert got == body
        else:
            assert BOOM.encode() not in got
        assert "err=down" in s.wait_log("err=down"), s.access_log()
        st, _ = _req(s, "GET", "/r/d")
        assert st == STATUS
    finally:
        be.close()


@pytest.mark.parametrize("fail,want", [("open", 200), ("close", 503)])
def test_request_sink_panic_mid_upload_fails_at_body_end(stack,
                                                         sink_gate_bin,
                                                         fail, want):
    """the sink panics on the first part of a larger upload: the SDK
    sends ABORT while the engine does not yet hold the whole body, so
    there is no retry, and xngin_fail decides only once the body has
    ended: nothing comes back while the client stalls, the answer comes
    after the rest is sent"""
    be = Backend({"/p": {"body": b"upstream"}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/q/", be, fail=fail))
        first = _noise(2000, 37) + BOOM.encode() + _noise(2000, 41)
        rest = _noise(60000, 43)
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.settimeout(TIMEOUT_S * 2)
            _post_head(sock, "/q/p", len(first) + len(rest), first)
            # the panic happened: the SDK's frame is out before the stall
            # is judged
            assert PANIC_LOG in _agent_log(s, PANIC_LOG)
            assert _quiet(sock, 1.0), "answered before the body ended"
            t0 = time.monotonic()
            sock.sendall(rest)
            head, got = _head(sock)
            took = time.monotonic() - t0
        finally:
            sock.close()
        assert head, "no response"
        assert _status(head) == want, head
        assert took < TIMEOUT_S / 2, took
        if fail == "open":
            assert [(m, p) for m, p, _ in be.hits] == [("POST", "/p")]
            assert be.hits[0][2] == first + rest
        else:
            assert be.hits == []
        assert "err=down" in s.wait_log("err=down"), s.access_log()
    finally:
        be.close()


# ---- an async request step: the sink's verdict is only logged ----

ALOG_MAIN = ("log_format xnginalog 'act=$xngin_action "
             "reason=\"$xngin_reason\" err=\"$xngin_error\"';")
ALOG_LOC = ("xngin_mode async; access_log logs/access.log xnginlog; "
            "access_log logs/async.log xnginalog;")


@pytest.mark.parametrize("marker,act,reason", [
    (DENY, "deny", "sink-gate: deny marker"),
    (BOOM, "allow", "sink-failed"),
])
def test_async_step_sink_verdict_is_logged(stack, sink_gate_bin, marker,
                                           act, reason):
    """an async request step with the marker early in its upload: the
    sink's deny, or the SDK's `sink-failed` allow after a panic, is only
    logged; the request still reaches the upstream with its whole body,
    and no timeout or ABORT is logged. The rest of the body follows
    300 ms after the marker, so the verdict likely lands mid-upload; no
    check depends on when it lands"""
    be = Backend({"/a": {"body": b"upstream"}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/q/", be, extra=ALOG_LOC),
                   main=ALOG_MAIN)
        first = _noise(3000, 47) + marker.encode() + _noise(1000, 53)
        rest = _noise(30000, 59)
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.settimeout(TIMEOUT_S * 2)
            _post_head(sock, "/q/a", len(first) + len(rest), first)
            time.sleep(0.3)
            t0 = time.monotonic()
            sock.sendall(rest)
            head, got = _head(sock)
            took = time.monotonic() - t0
        finally:
            sock.close()
        assert head, "no response"
        assert _status(head) == 200, head
        assert took < TIMEOUT_S / 2, took
        assert [(m, p) for m, p, _ in be.hits] == [("POST", "/a")]
        assert be.hits[0][2] == first + rest
        line = s.wait_log("act=", name="async.log").strip()
        assert line.startswith(f'act={act} reason="{reason}" '), line
        assert 'err=""' in line or 'err="-"' in line, line
    finally:
        be.close()


@pytest.mark.parametrize("fail,want", [("open", 200), ("close", 503)])
def test_response_sink_panic_mid_download_fails_at_body_end(stack,
                                                            sink_gate_bin,
                                                            fail, want):
    """the sink panics on the first part of a held response while the
    upstream stalls: the engine does not yet hold the whole body, so
    there is no retry, and xngin_fail decides only once the upstream
    body has ended: nothing reaches the client and the upstream
    connection stays open while it stalls; the answer comes after the
    rest is sent (the first part is 64 KB, see
    test_response_deny_before_upstream_ends)"""
    gate = threading.Event()
    first = _noise(1500, 61) + BOOM.encode() + _noise(64000, 67)
    body = first + _noise(40000, 71)
    be = Backend({"/slow": {"headers": {"Content-Type": "text/plain"},
                            "body": body, "gate": (len(first), gate)}})
    try:
        s = _start(stack, sink_gate_bin, _loc("/r/", be, fail=fail,
                                              res=True))
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.settimeout(TIMEOUT_S * 2)
            sock.sendall(b"GET /r/slow HTTP/1.1\r\nHost: " + HOST.encode()
                         + b"\r\nConnection: close\r\n\r\n")
            assert PANIC_LOG in _agent_log(s, PANIC_LOG)
            assert _quiet(sock, 1.0), "answered before the body ended"
            assert "/slow" not in be.closed, be.closed
            t0 = time.monotonic()
            gate.set()
            head, rest = _head(sock)
            got = rest + _drain(sock)
            took = time.monotonic() - t0
        finally:
            gate.set()
            sock.close()
        assert head, "no response"
        assert _status(head) == want, head
        assert took < TIMEOUT_S / 2, took
        if fail == "open":
            assert got == body
        else:
            assert BOOM.encode() not in got
        assert "err=down" in s.wait_log("err=down"), s.access_log()
    finally:
        be.close()


def test_truncated_request_body_is_denied(stack, sink_gate_bin):
    """a body over xngin_body_max under `xngin_body_uninspectable pass`
    reaches the sink as a prefix ending LAST|TRUNCATED: sink_gate denies
    it although the prefix holds no marker, and the upstream is never
    asked"""
    be = Backend({"/t": {"body": b"no"}})
    try:
        s = _start(stack, sink_gate_bin,
                   _loc("/q/", be, body_max="8k",
                        extra="xngin_body_uninspectable pass;"))
        st, got = _req(s, "POST", "/q/t", _noise(20000, 73))
        assert st == STATUS, (st, got[:200])
        assert be.hits == []
    finally:
        be.close()
