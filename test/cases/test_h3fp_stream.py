"""h3 stream-shape fingerprint end to end with a synthetic client.

Unlike the aioquic H3Connection tests, this client writes the h3 stream
bytes itself: post-SETTINGS control frames, decoder-before-encoder
unidirectional stream ordering, and a hand-built static-table QPACK field
section.  That makes the five-part h3 fingerprint deterministic.
"""

import asyncio
import ssl

import pytest

import stacklib

try:
    from aioquic.asyncio import connect as aquic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, FrameType, encode_frame
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.buffer import encode_uint_var
    HAVE_AIOQUIC = True
except ImportError:
    HAVE_AIOQUIC = False

pytestmark = [
    pytest.mark.skipif(not stacklib.HAVE_H3,
                       reason="nginx built without http_v3"),
    pytest.mark.skipif(not HAVE_AIOQUIC, reason="aioquic not installed"),
]

ALLOW = {"default": {"action": "allow"}, "rules": []}
H3_GREASE_N1 = 0x40
PRIORITY_UPDATE = 0xF0700


def qpack_static_get():
    """Minimal static-table GET: :method, :scheme, :authority, :path."""
    return (b"\x00\x00" + bytes([0xD1, 0xD7, 0x50, 0x09])
            + b"127.0.0.1" + bytes([0xC1]))


def enc_pfx_int(v, pfx):
    """HPACK/QPACK prefix integer with zero flag bits."""
    maximum = (1 << pfx) - 1
    if v < maximum:
        return bytes([v])
    out = bytearray([maximum])
    v -= maximum
    while v >= 128:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def qpack_big_get():
    """The static GET plus one x header large enough to truncate at the
    engine's 2048-byte h3 stream window."""
    value = b"z" * 3000
    return qpack_static_get() + bytes([0x21]) + b"x" \
        + enc_pfx_int(len(value), 7) + value


if HAVE_AIOQUIC:
    class RawH3Client(QuicConnectionProtocol):
        pass

    async def send_synthetic_h3(port, block=None):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                verify_mode=ssl.CERT_NONE)
        async with aquic_connect("127.0.0.1", port, configuration=cfg,
                                 create_protocol=RawH3Client) as proto:
            quic = proto._quic

            control = quic.get_next_available_stream_id(
                is_unidirectional=True)
            control_bytes = (
                encode_uint_var(0)
                + encode_frame(FrameType.SETTINGS, b"")
                + encode_frame(H3_GREASE_N1, b"")
                + encode_frame(PRIORITY_UPDATE, b"\x00u=3"))
            quic.send_stream_data(control, control_bytes)

            # Deliberately reverse aioquic's usual encoder-then-decoder
            # creation order: the fingerprint must record 0,3,2.
            decoder = quic.get_next_available_stream_id(
                is_unidirectional=True)
            quic.send_stream_data(decoder, encode_uint_var(3))
            encoder = quic.get_next_available_stream_id(
                is_unidirectional=True)
            quic.send_stream_data(encoder, encode_uint_var(2))

            request = quic.get_next_available_stream_id()
            quic.send_stream_data(
                request,
                encode_frame(FrameType.HEADERS,
                             block or qpack_static_get()),
                end_stream=True)
            proto.transmit()
            await asyncio.sleep(0.4)


def test_h3fp_stream_order_control_frames_and_qpack(stack):
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on;"
              ).start()

    asyncio.run(asyncio.wait_for(send_synthetic_h3(s.listen_port), 15))

    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          lambda h: bool(h and h.get("h3-fp")), 3.0)
    assert hello, "agent saw no hello fields"
    fp = hello["h3-fp"]
    parts = fp.split("|")
    assert len(parts) == 5, fp
    settings, ctrl_frames, uni_types, qpack, order = parts
    assert settings == "", fp
    assert ctrl_frames == "GREASE,984832", fp
    assert uni_types == "0,3,2", fp
    assert qpack == "0:0:0:3:1:0:0:0", fp
    assert order == "m,s,a,p", fp


def test_h3fp_truncated_headers_marks_qpack_unknown(stack):
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_tls_inspect on; xngin_h2_inspect on;"
              ).start()

    asyncio.run(asyncio.wait_for(
        send_synthetic_h3(s.listen_port, qpack_big_get()), 15))

    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          lambda h: bool(h and h.get("h3-fp")), 3.0)
    assert hello, "agent saw no hello fields"
    fp = hello["h3-fp"]
    parts = fp.split("|")
    assert len(parts) == 5, fp
    assert parts[3] == "u", fp
    assert parts[4] == "m,s,a,p", fp
