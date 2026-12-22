"""A module built --with-compat but without HTTP/3, in an nginx that has
both.

The module signature does not tell the two builds apart, so nginx loads
such a .so and calls it for h3 requests. There the module must find the
QUIC session of a request stream as the build with HTTP/3 does: a
fingerprint kept for the session but allocated from the pool of one
request is freed memory for the next request, and JA4 must start with
"q". Each case also runs on the ordinary build.

On nginx's OpenSSL compatibility layer for QUIC there is no JA4 and the
modules report that; the rest must work there too.
"""

import asyncio
import os
import signal
import socket
import sys
import time

import pytest

import fp_oracle
import h3client
import ja4
import stacklib
from h3client import run, worker_state

if h3client.HAVE_AIOQUIC:
    from aioquic.h3.connection import H3Connection

pytestmark = h3client.NEEDS_H3

XNGIN = h3client.builds(stacklib.MODULE_SO, "xngin")
FP = h3client.builds(h3client.FP_SO, "fp")

INSPECT = "xngin_tls_inspect on; xngin_h2_inspect on;"
# separated by spaces: an h3 fingerprint has "|" inside
VARS = INSPECT + """
        location = /fp {
            return 200 "$xngin_ja4 $xngin_ja4one $xngin_h3fp";
        }"""
SKIPPED = INSPECT + """
        location = /skipped { return 200 "$xngin_fp_skipped"; }"""

ALLOW = {"default": {"action": "allow"}, "rules": []}
REQUESTS = 3    # on one connection: the later ones read what the first kept
EXT_QUIC_TP = 0x39
# what a module lists as skipped for an h3 request
LOST = "ch-raw,ja4,ja4l" if stacklib.QUIC_COMPAT else ""
# the same when it could not take the h3 fingerprint either
LOST_H3FP = ",".join(filter(None, [LOST, "h3-fp"]))


@pytest.fixture
def hellos(monkeypatch):
    return h3client.record_hellos(monkeypatch)


@pytest.fixture
def streams(monkeypatch):
    return h3client.record_streams(monkeypatch)


@pytest.fixture
def big_settings(monkeypatch):
    """a SETTINGS frame over the 2 KB the modules read of an h3 stream:
    they give no h3 fingerprint and list it as skipped"""
    orig = H3Connection._get_local_settings

    def patched(self):
        return {**orig(self), **{0x1000 + i: 1 << 60 for i in range(300)}}

    monkeypatch.setattr(H3Connection, "_get_local_settings", patched)


def _want_ja4(hello):
    """(JA4, JA4one) the module must give for this ClientHello"""
    if stacklib.QUIC_COMPAT:
        return "", ""
    return ja4.compute_ja4(hello, "q")[0], ja4.compute_ja4one(hello, "q")[0]


def _notify(s, workers, n):
    """the n-th http-request NOTIFY, once the agent has it"""
    st = stacklib.poll(s.agents[0].stats,
                       lambda st: st.get("notifies", 0) >= n, 3.0)
    assert st.get("notifies") == n, worker_state(s, workers)
    return st["last_request"]


@pytest.mark.parametrize("so", XNGIN + FP)
def test_h3_fingerprint_variables(stack, hellos, streams, so):
    """every request on a connection gets the JA4 and JA4one of the
    ClientHello and the h3 fingerprint of the streams the client sent"""
    s = h3client.module_stack(stack, so, VARS)
    workers = s.worker_pids()

    bodies = run(h3client.get_all(s.listen_port, "/fp", REQUESTS),
                 s, workers)
    state = worker_state(s, workers)
    want = " ".join([*_want_ja4(hellos[0]), h3client.h3fp(streams)])
    assert bodies == [want] * REQUESTS, state
    assert s.worker_pids() == workers, state


@pytest.mark.parametrize("so", XNGIN)
def test_h3_notify_hello(stack, hellos, streams, so):
    """the fingerprint fields of an h3 request's NOTIFY, the client's
    transport parameters (no variable has them) among them"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True, module_so=so,
              srv_extra=INSPECT, nginx_env=h3client.FILL_FREED).start()
    workers = s.worker_pids()

    run(h3client.get_all(s.listen_port, "/", REQUESTS), s, workers)
    notify = _notify(s, workers, REQUESTS)
    state = worker_state(s, workers)

    tps, _ = fp_oracle.quic_tps(ja4.parse_ch(hellos[0])["exts"][EXT_QUIC_TP])
    assert tps
    ja4_full, ja4_one = _want_ja4(hellos[0])
    want = {"quic-tps": tps, "ja4": ja4_full, "ja4one": ja4_one,
            "h3-fp": h3client.h3fp(streams), "fp-skipped": LOST}
    if stacklib.QUIC_COMPAT:
        # may be there: computed for the ban check, from the part of the
        # ClientHello that OpenSSL's API shows
        del want["ja4"]
    assert {k: notify.get(k) or "" for k in want} == want, state
    assert s.worker_pids() == workers, state


@pytest.mark.parametrize("so", XNGIN)
def test_h3fp_skipped_in_notify(stack, big_settings, so):
    """the NOTIFY lists an h3 fingerprint that could not be taken"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True, module_so=so,
              srv_extra=INSPECT).start()
    workers = s.worker_pids()

    run(h3client.get_all(s.listen_port, "/", 1), s, workers)
    notify = _notify(s, workers, 1)
    assert "h3-fp" not in notify
    assert notify.get("fp-skipped") == LOST_H3FP


@pytest.mark.parametrize("so", FP)
def test_h3fp_skipped_variable(stack, big_settings, so):
    """as above, in the standalone module's $xngin_fp_skipped"""
    s = h3client.module_stack(stack, so, SKIPPED)
    workers = s.worker_pids()

    bodies = run(h3client.get_all(s.listen_port, "/skipped", 1), s, workers)
    assert bodies == [LOST_H3FP], worker_state(s, workers)


def _stop(pid):
    """SIGSTOP pid and wait until it is stopped"""
    def state():
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0]

    os.kill(pid, signal.SIGSTOP)
    assert stacklib.poll(state, lambda st: st == "T", 3.0) == "T"


@pytest.mark.skipif(sys.platform != "linux", reason="needs /proc and epoll")
@pytest.mark.parametrize("so", XNGIN)
def test_h3_deny_with_empty_datagram_waiting(stack, so):
    """a request whose stream the client has not ended is denied while
    an empty datagram waits in the QUIC listener's socket: the client
    gets the 403. A request stream has that socket's fd: a module that
    takes the stream for a TCP connection and peeks at the fd sees 0
    bytes, "the client has closed", and logs 499.

    The worker is stopped while the verdict and then the datagram
    arrive: epoll reports them in this order when it runs again, so it
    handles the verdict with the datagram still unread."""
    delay = 2.0
    s = stack(agents_rules=[{
        "rules": [{"verdict": {"action": "deny", "status": 403},
                   "behavior": {"delay_ms": int(delay * 1000)}}]}],
        ssl=True, quic=True, module_so=so, timeout="30s").start()
    workers = s.worker_pids()
    (worker,) = workers

    def verdict_behind_datagram():
        _notify(s, workers, 1)
        time.sleep(delay / 4)   # the client's last ACKs are read by then
        _stop(worker)
        try:
            # a snapshot with the verdict counted is written after it
            st = stacklib.poll(s.agents[0].stats,
                               lambda st: st.get("verdicts", 0) >= 1, 10.0)
            assert st.get("verdicts") == 1
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                c.sendto(b"", ("127.0.0.1", s.listen_port))
        finally:
            os.kill(worker, signal.SIGCONT)

    async def denied():
        async with h3client.connect(s.listen_port) as proto:
            request = asyncio.ensure_future(proto.request("/", end=False))
            await asyncio.to_thread(verdict_behind_datagram)
            return await request

    status, body = run(denied(), s, workers)
    state = worker_state(s, workers)
    assert status == 403, (body, s.access_log(), state)
    assert s.worker_pids() == workers, state
