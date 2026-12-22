"""The standalone ssl-fingerprint module's QUIC transport parameters
($xngin_quic_tps, $xngin_quic_gir) when a 0-RTT request reads them first.

The module parses them on the first read and keeps the result for the
whole QUIC session. A 0-RTT request runs before the client's Finished,
so the first read happens on a request stream, whose pool is freed with
the request: the list must not live there, or the session's later
requests read freed memory.
"""

import asyncio

import pytest

import fp_oracle
import h3client
import stacklib
from h3client import WAIT, run, worker_state

if h3client.HAVE_AIOQUIC:
    from aioquic.quic.connection import QuicConnection

pytestmark = h3client.NEEDS_H3 + [
    pytest.mark.parametrize("so", h3client.builds(h3client.FP_SO, "fp")),
]

LOCATIONS = """
        location = /tps { return 200 "$ssl_early_data|$xngin_quic_tps"; }
        location = /gir { return 200 "$ssl_early_data|$xngin_quic_gir"; }"""

LATER = 3       # /tps requests after the first one on a connection


@pytest.fixture
def sent_tp(monkeypatch):
    """the transport parameters of each client connection, in order;
    google_initial_rtt is added to them (aioquic sends none), or
    $xngin_quic_gir would be empty whatever the module does"""
    sent = []
    orig = QuicConnection._serialize_transport_parameters

    def patched(self):
        sent.append(orig(self)
                    + fp_oracle.enc_tp(fp_oracle.GOOGLE_INITIAL_RTT,
                                       (100).to_bytes(4, "big")))
        return sent[-1]

    monkeypatch.setattr(QuicConnection, "_serialize_transport_parameters",
                        patched)
    return sent


def _want_tps(tp):
    """the list the module must give for these transport parameters"""
    tps, gir = fp_oracle.quic_tps(tp)
    assert tps and gir, tp.hex()
    return tps


async def _full_handshake(port, requests):
    """(bodies of /tps, session ticket or None) of a 1-RTT connection"""
    ticket = asyncio.get_running_loop().create_future()

    def on_ticket(t):
        if not ticket.done():
            ticket.set_result(t)

    async with h3client.connect(
            port, session_ticket_handler=on_ticket) as proto:
        bodies = [await proto.get("/tps") for _ in range(requests)]
        try:
            return bodies, await asyncio.wait_for(ticket, WAIT)
        except asyncio.TimeoutError:
            return bodies, None


async def _early_then_later(port, ticket, path):
    """resume with `ticket`: `path` as 0-RTT data, then, once the
    handshake is done, /tps LATER times and /gir. (early body, early
    data accepted, later bodies); (body, None, []) when the handshake
    does not complete"""
    async with h3client.connect(
            port, ticket, wait_connected=False) as proto:
        early = await proto.get(path)
        try:
            hs = await asyncio.wait_for(proto.handshake, WAIT)
        except asyncio.TimeoutError:
            return early, None, []
        later = [await proto.get("/tps") for _ in range(LATER)]
        later.append(await proto.get("/gir"))
        return early, hs.early_data_accepted, later


@h3client.skip_unless(not stacklib.QUIC_COMPAT,
                      "nginx's OpenSSL compatibility layer for QUIC has no "
                      "early data")
@pytest.mark.parametrize("path", ["/tps", "/gir"])
def test_quic_tps_after_0rtt_first_read(stack, sent_tp, so, path):
    """either variable, read first by a 0-RTT request, parses the list:
    that request and the session's later ones get the client's
    parameters"""
    s = h3client.module_stack(stack, so, LOCATIONS)
    workers = s.worker_pids()

    (first,), ticket = run(_full_handshake(s.listen_port, 1), s, workers)
    state = worker_state(s, workers)
    assert first == "|" + _want_tps(sent_tp[-1]), state
    assert ticket is not None, f"no session ticket in {WAIT} s\n{state}"

    early, accepted, later = run(
        _early_then_later(s.listen_port, ticket, path), s, workers)
    state = worker_state(s, workers)
    # the precondition: the first read was in a 0-RTT request
    assert accepted and early.startswith("1|"), \
        f"accepted={accepted} early={early!r}\n{state}"

    want = _want_tps(sent_tp[-1])
    assert early == "1|" + {"/tps": want, "/gir": "1"}[path], state
    assert later == ["|" + want] * LATER + ["|1"], state
    assert s.worker_pids() == workers, state


def test_quic_tps_1rtt_connection(stack, sent_tp, so):
    """control: without early data every request on a connection gets
    the client's parameters"""
    s = h3client.module_stack(stack, so, LOCATIONS)
    workers = s.worker_pids()

    bodies, _ = run(_full_handshake(s.listen_port, 1 + LATER), s, workers)
    state = worker_state(s, workers)
    assert bodies == ["|" + _want_tps(sent_tp[-1])] * (1 + LATER), state
    assert s.worker_pids() == workers, state
