"""The NOTIFY of 0-RTT requests, and of other requests that come before
what a fingerprint is taken from.

Such a request has the TLS fields of any other one (over QUIC nginx sets
`ssl->handshaked` only after it, and the NOTIFY once said `tls: false`
without `sni`), and `fp-skipped` lists the fingerprints it is too early
for: `ja4l` (computed at the client's Finished), `h2-fp` after accepted
early data over TCP (the recv tee is installed at the Finished, so for
the whole connection) and `h3-fp` before the client's SETTINGS.
"""

import asyncio
import re

import pytest

import earlydata
import h2fp as h2
import h3client
import stacklib
from h3client import WAIT, run, worker_state

if h3client.HAVE_AIOQUIC:
    from aioquic.h3.connection import H3Connection

ALLOW = {"default": {"action": "allow"}, "rules": []}
INSPECT = "xngin_tls_inspect on; xngin_h2_inspect on; "
EARLY = INSPECT + "ssl_early_data on; ssl_session_cache shared:S:1m;"
VARS = "xngin_var early $ssl_early_data;"
AWSLC = "AWS-LC" in stacklib._v

requires_h2 = pytest.mark.skipif(not stacklib.HAVE_H2,
                                 reason="nginx built without http_v2")


def _notify(s, path):
    """the NOTIFY of the one request for `path`"""
    n = stacklib.poll(lambda: s.agents[0].stats().get("last_request") or {},
                      lambda n: n.get("uri") == path, 3.0)
    assert n.get("uri") == path, (path, n, s.error_log()[-600:])
    return n


def _early(n):
    """$ssl_early_data of the request"""
    return dict(n.get("vars") or {}).get("early")


def _skipped(n):
    return [x for x in (n.get("fp-skipped") or "").split(",") if x]


def _tls(n):
    return {k: n.get(k) for k in ("tls", "tls-version", "sni", "alpn")}


def _want_tls(alpn):
    return {"tls": True, "tls-version": "TLSv1.3", "sni": "localhost",
            "alpn": alpn}


@requires_h2
def test_h2_0rtt(stack, tmp_path):
    """0-RTT over TCP: the first request lists ja4l and h2-fp, a later
    one on the connection has ja4l and still no h2-fp"""
    s = stack(agents_rules=[ALLOW], ssl=True, loc_extra=VARS,
              srv_extra="http2 on; " + EARLY).start()
    sess = str(tmp_path / "sess.pem")

    earlydata.full_handshake(s.listen_port, "/full", sess)
    n = _notify(s, "/full")
    assert _tls(n) == _want_tls("h2")
    assert n.get("h2-fp") == earlydata.FP and n.get("ja4l"), n
    assert _skipped(n) == [], n

    with earlydata.Client(s.listen_port, "/early", sess=sess) as c:
        c.answer()
        early = _notify(s, "/early")
        c.get("/later")
        later = _notify(s, "/later")

    assert _early(early) == "1", early      # the precondition
    assert _tls(early) == _want_tls("h2")
    if AWSLC:
        # another TLS stack, another order of events: only never silent
        for n in (early, later):
            assert (n.get("h2-fp") is None) == ("h2-fp" in _skipped(n)), n
            assert (n.get("ja4l") is None) == ("ja4l" in _skipped(n)), n
        return
    assert "h2-fp" not in early and "ja4l" not in early, early
    assert _skipped(early) == ["ja4l", "h2-fp"], early
    assert "h2-fp" not in later and later.get("ja4l"), later
    assert _skipped(later) == ["h2-fp"], later


@requires_h2
def test_h1_on_h2_listener_lists_nothing(stack):
    """no h2-fp is missing from an HTTP/1.1 request"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="http2 on; " + INSPECT).start()
    assert s.request("/h1")[0] == 200
    n = _notify(s, "/h1")
    assert n.get("http-version") == "1.1"
    assert _skipped(n) == [], n


async def _h3_full(port):
    ticket = asyncio.get_running_loop().create_future()

    def on_ticket(t):
        if not ticket.done():
            ticket.set_result(t)

    async with h3client.connect(
            port, session_ticket_handler=on_ticket) as proto:
        status, _ = await proto.request("/full")
        return status, await asyncio.wait_for(ticket, WAIT)


async def _h3_early(port, ticket, seen):
    async with h3client.connect(
            port, ticket, wait_connected=False) as proto:
        first, _ = await proto.request("/early")
        hs = await asyncio.wait_for(proto.handshake, WAIT)
        early = await asyncio.to_thread(seen, "/early")
        second, _ = await proto.request("/later")
        later = await asyncio.to_thread(seen, "/later")
        return first, second, hs.early_data_accepted, early, later


@h3client.NEEDS_H3[0]
@h3client.NEEDS_H3[1]
@h3client.skip_unless(not stacklib.QUIC_COMPAT,
                      "nginx's OpenSSL compatibility layer for QUIC has no "
                      "early data")
@pytest.mark.parametrize("so", h3client.builds(stacklib.MODULE_SO, "xngin"))
def test_h3_0rtt(stack, so):
    """0-RTT over QUIC: the TLS fields are those of any request, ja4l is
    listed as skipped; a later request has it"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True, module_so=so,
              loc_extra=VARS, srv_extra=EARLY).start()
    workers = s.worker_pids()

    status, ticket = run(_h3_full(s.listen_port), s, workers)
    assert status == 200, worker_state(s, workers)
    n = _notify(s, "/full")
    assert _tls(n) == _want_tls("h3") and _skipped(n) == [], n

    first, second, accepted, early, later = run(
        _h3_early(s.listen_port, ticket, lambda p: _notify(s, p)),
        s, workers)
    state = worker_state(s, workers)
    assert (first, second) == (200, 200), state
    assert accepted and _early(early) == "1", early     # the precondition
    assert _tls(early) == _want_tls("h3"), early
    assert "ja4l" not in early and _skipped(early) == ["ja4l"], early
    assert early.get("h3-fp"), early
    assert _tls(later) == _want_tls("h3"), later
    assert re.fullmatch(r"\d+_00", later.get("ja4l") or ""), later
    assert _skipped(later) == [], later
    assert s.worker_pids() == workers, state


@h3client.NEEDS_H3[0]
@h3client.NEEDS_H3[1]
@pytest.mark.parametrize("so", h3client.builds(stacklib.MODULE_SO, "xngin"))
def test_h3_without_settings(stack, monkeypatch, so):
    """a client that opens no control stream: no h3-fp, and listed"""
    monkeypatch.setattr(H3Connection, "_init_connection",
                        lambda self: None)
    # aioquic's encoder writes to its own stream, which is not open
    monkeypatch.setattr(H3Connection, "_encode_headers", _static_headers)
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True, module_so=so,
              srv_extra=INSPECT).start()
    workers = s.worker_pids()

    run(h3client.get_all(s.listen_port, "/none", 1), s, workers)
    n = _notify(s, "/none")
    assert "h3-fp" not in n, n
    assert _skipped(n)[-1:] == ["h3-fp"], n
    if not stacklib.QUIC_COMPAT:
        assert _skipped(n) == ["h3-fp"], n


def _static_headers(self, stream_id, headers):
    """QPACK field section: literals with literal names only"""
    out = b"\0\0"
    for name, value in headers:
        out += h2.hpack_int(len(name), 3, 0x20) + name
        out += h2.hpack_int(len(value), 7) + value
    return out


@requires_h2
@pytest.mark.skipif(not stacklib.HAVE_FAULT,
                    reason="needs a build with -DXNGIN_FAULT")
@pytest.mark.parametrize("hit", [1, 2], ids=["headers", "continuation"])
def test_h2fp_no_memory(stack, hit):
    """a header block that cannot be assembled gives no h2-fp, not one
    without its pseudo-header order"""
    s = stack(agents_rules=[ALLOW], srv_extra="http2 on; " + INSPECT,
              nginx_env={"XNGIN_FAULT": f"h2fp_block:{hit}"}).start()
    block = h2.headers_block(earlydata.ORDER, scheme="http")
    with h2.connect("127.0.0.1", s.listen_port, use_ssl=False) as sock:
        sock.sendall(h2.PREFACE + h2.settings_frame(earlydata.SETTINGS)
                     + h2.frame(h2.HEADERS, 0x1, 1, block[:2])
                     + h2.frame(h2.CONTINUATION, 0x4, 1, block[2:]))
        assert h2._answered(h2.read_answer(sock, 1), 1)
    n = _notify(s, "/")
    assert "h2-fp" not in n and _skipped(n) == ["h2-fp"], n
    stacklib.assert_injected(s.error_log(), [("h2fp_block", hit)])
