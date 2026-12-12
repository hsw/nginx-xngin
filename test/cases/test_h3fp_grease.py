"""h3/QUIC fingerprint normalization end to end: GREASE setting ids
(RFC 9114 §7.2.4.1: 0x1f*N + 0x21) and GREASE transport-parameter ids
(RFC 9000 §18.1: 31*N + 27) render as the bare token GREASE instead of
per-connection raw ids, and a ClientHello whose transport parameters
carry google_initial_rtt (0x3127) surfaces the `quic-gir` NOTIFY flag.

aioquic already greases one h3 setting (Setting.DUMMY = 0x21); the test
client appends a second one, and a monkeypatch of the transport-param
serialization adds a GREASE id and google_initial_rtt.  Skip-guarded
like bench_fp.py: needs nginx http_v3 and the aioquic package.
"""

import asyncio
import re
import ssl

import pytest

import fp_oracle
import stacklib

try:
    from aioquic.asyncio import connect as aquic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    HAVE_AIOQUIC = True
except ImportError:
    HAVE_AIOQUIC = False

pytestmark = [
    pytest.mark.skipif(not stacklib.HAVE_H3,
                       reason="nginx built without http_v3"),
    pytest.mark.skipif(not HAVE_AIOQUIC, reason="aioquic not installed"),
]

ALLOW = {"default": {"action": "allow"}, "rules": []}

# 0x1f*1 + 0x21 — the N=1 GREASE setting id (aioquic ships N=0 as DUMMY)
H3_GREASE_N1 = 0x40

# 31*0 + 27 — the N=0 GREASE transport-parameter id
TP_GREASE_N0 = 0x1B


if HAVE_AIOQUIC:
    class GreasedH3(H3Connection):
        """aioquic's settings plus a second GREASE id — the fp must
        show the bare GREASE token twice and neither raw id."""

        def _get_local_settings(self):
            settings = super()._get_local_settings()
            settings[H3_GREASE_N1] = 1234
            return settings

    class H3Client(QuicConnectionProtocol):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.h3 = None
            self.events = asyncio.Queue()

        def quic_event_received(self, event):
            if self.h3 is not None:
                for ev in self.h3.handle_event(event):
                    self.events.put_nowait(ev)

    async def h3_status(port):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                verify_mode=ssl.CERT_NONE)
        async with aquic_connect("127.0.0.1", port, configuration=cfg,
                                 create_protocol=H3Client) as proto:
            proto.h3 = GreasedH3(proto._quic)
            proto.transmit()
            sid = proto._quic.get_next_available_stream_id()
            proto.h3.send_headers(
                sid,
                [(b":method", b"GET"), (b":scheme", b"https"),
                 (b":authority", b"127.0.0.1"), (b":path", b"/")],
                end_stream=True)
            proto.transmit()
            while True:
                ev = await asyncio.wait_for(proto.events.get(), 10)
                if isinstance(ev, HeadersReceived) and ev.stream_id == sid:
                    for name, value in ev.headers:
                        if name == b":status":
                            return int(value)


def _patch_transport_params(monkeypatch):
    """Append a GREASE param (31*N + 27) and google_initial_rtt to the
    client transport parameters aioquic puts in the ClientHello."""
    orig = QuicConnection._serialize_transport_parameters

    def patched(self):
        return (orig(self)
                + fp_oracle.enc_tp(TP_GREASE_N0, b"\x00")
                + fp_oracle.enc_tp(fp_oracle.GOOGLE_INITIAL_RTT,
                                   (100).to_bytes(4, "big")))

    monkeypatch.setattr(QuicConnection, "_serialize_transport_parameters",
                        patched)


def test_h3fp_grease_settings_and_quic_gir(stack, monkeypatch):
    _patch_transport_params(monkeypatch)
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on;"
              ).start()

    status = asyncio.run(asyncio.wait_for(h3_status(s.listen_port), 15))
    assert status == 200

    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          bool, 3.0)
    assert hello, "agent saw no hello fields"

    # h3-fp: GREASE tokens, no raw 33: (0x21) or 64: (0x40) entries
    fp = hello["h3-fp"]
    assert fp, "no h3-fp captured"
    parts = fp.split("|")
    assert len(parts) == 6, fp
    settings, ctrl_frames, uni_types, qpack, order, huff = parts
    entries = settings.split(";")
    assert entries.count("GREASE") >= 2, fp
    assert all(e == "GREASE" or re.match(r"^[0-9]+:[0-9]+$", e)
               for e in entries), fp
    assert not any(e.startswith(("33:", "64:")) for e in entries), fp
    assert ctrl_frames == "", fp
    assert uni_types == "0,2,3", fp
    assert qpack == "0:0:0:3:1:0:0:0", fp
    assert re.match(r"^[msap](,[msap])*$", order), fp
    assert huff == "all", fp

    # quic-tps: the injected GREASE param collapses; google_initial_rtt
    # stays numeric in the list and sets the quic-gir flag
    tps = hello["quic-tps"].split(",")
    assert "GREASE" in tps, hello["quic-tps"]
    assert str(fp_oracle.GOOGLE_INITIAL_RTT) in tps, hello["quic-tps"]
    assert hello["quic-gir"] is True, hello


def test_h3fp_no_gir_without_tp(stack):
    """a vanilla aioquic client: no google_initial_rtt -> no quic-gir"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on;"
              ).start()

    status = asyncio.run(asyncio.wait_for(h3_status(s.listen_port), 15))
    assert status == 200

    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          bool, 3.0)
    assert hello, "agent saw no hello fields"
    assert hello["quic-gir"] is not True
    # aioquic still greases its h3 DUMMY setting — the fp always shows
    # GREASE for this client
    fp = hello["h3-fp"]
    assert fp and "GREASE" in fp.split("|")[0], fp
    assert str(fp_oracle.GOOGLE_INITIAL_RTT) \
        not in hello["quic-tps"].split(",")


# Engine-side cap on the rendered quic-tps id list (SPEC.md): the
# list is a whole-id prefix of at most this many bytes.
QUIC_TPS_CAP = 512

# Zero-length GREASE params: 2 wire bytes each, 7 rendered bytes
# ("GREASE,"), the densest input for the id list.  3000 of them make a
# 6 KB extension whose uncapped list (~21 KB) does not fit the default
# 16 KB frame even in a slim NOTIFY.
TP_GREASE_FLOOD = 3000


def test_quic_tps_capped(stack, monkeypatch):
    """A ClientHello packed with empty GREASE transport params: quic-tps
    is cut to a whole-id prefix within the cap instead of growing at
    3.5 bytes per input byte, quic-gir still sees google_initial_rtt
    placed after the cut, and quic-tp is the extension as sent."""
    orig = QuicConnection._serialize_transport_parameters

    def flooded(self):
        return (orig(self)
                + fp_oracle.enc_tp(TP_GREASE_N0, b"") * TP_GREASE_FLOOD
                + fp_oracle.enc_tp(fp_oracle.GOOGLE_INITIAL_RTT,
                                   (100).to_bytes(4, "big")))

    monkeypatch.setattr(QuicConnection, "_serialize_transport_parameters",
                        flooded)
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_tls_inspect on;").start()

    status = asyncio.run(asyncio.wait_for(h3_status(s.listen_port), 15))
    assert status == 200

    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          bool, 3.0)
    assert hello, "agent saw no hello fields"

    tp = bytes.fromhex(hello["quic-tp"])
    assert len(tp) > 2 * TP_GREASE_FLOOD, len(tp)
    assert tp in bytes.fromhex(hello["ch_raw_hex"])

    full, gir = fp_oracle.quic_tps(tp)
    assert gir
    tps = hello["quic-tps"]
    assert 0 < len(tps) <= QUIC_TPS_CAP, len(tps)
    assert full.startswith(tps + ","), tps
    assert len(tps) + len(",GREASE") > QUIC_TPS_CAP, tps
    assert str(fp_oracle.GOOGLE_INITIAL_RTT) not in tps.split(",")
    assert hello["quic-gir"] is True, hello
