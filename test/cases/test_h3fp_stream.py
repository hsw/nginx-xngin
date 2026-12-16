"""h3 stream-shape fingerprint end to end with a synthetic client.

Unlike the aioquic H3Connection tests, this client writes the h3 stream
bytes itself: post-SETTINGS control frames, decoder-before-encoder
unidirectional stream ordering, and a hand-built static-table QPACK field
section.  That makes the six-part h3 fingerprint deterministic.
"""

import asyncio
import ssl

import pytest

import fp_oracle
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


def qpack_name_ref(idx, value, huffman):
    """Literal field line referencing QPACK static name idx 0/1."""
    return bytes([0x40 | 0x10 | idx]) \
        + fp_oracle.enc_string(value, 7, huffman)


def qpack_huff_get(authority_huff, path, path_huff):
    """GET whose authority/path literals have controlled Huffman bits."""
    return (b"\x00\x00" + bytes([0xD1, 0xD7])
            + qpack_name_ref(0, b"www.example.com", authority_huff)
            + qpack_name_ref(1, path, path_huff))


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

    DEFAULT_CONTROL = (encode_frame(FrameType.SETTINGS, b"")
                       + encode_frame(H3_GREASE_N1, b"")
                       + encode_frame(PRIORITY_UPDATE, b"\x00u=3"))

    async def send_synthetic_h3(port, block=None, control_frames=None):
        """control_frames (after the stream type) go out and are acked
        before any other stream, so the engine reads them as one chunk
        ending exactly at their last byte"""
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                verify_mode=ssl.CERT_NONE)
        async with aquic_connect("127.0.0.1", port, configuration=cfg,
                                 create_protocol=RawH3Client) as proto:
            quic = proto._quic

            control = quic.get_next_available_stream_id(
                is_unidirectional=True)
            control_bytes = encode_uint_var(0) + (
                DEFAULT_CONTROL if control_frames is None
                else control_frames)
            quic.send_stream_data(control, control_bytes)
            if control_frames is not None:
                proto.transmit()
                await proto.ping()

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
    assert len(parts) == 6, fp
    settings, ctrl_frames, uni_types, qpack, order, huff = parts
    assert settings == "", fp
    assert ctrl_frames == "GREASE,984832", fp
    assert uni_types == "0,3,2", fp
    assert qpack == "0:0:0:3:1:0:0:0", fp
    assert order == "m,s,a,p", fp
    assert huff == "none", fp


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
    assert len(parts) == 6, fp
    assert parts[3] == "u", fp
    assert parts[4] == "m,s,a,p", fp
    assert parts[5] == "u", fp


def _h3fp_for(s, control_frames=None, block=None):
    asyncio.run(asyncio.wait_for(
        send_synthetic_h3(s.listen_port, block, control_frames), 15))
    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          lambda h: bool(h and h.get("h3-fp")), 3.0)
    assert hello, "agent saw no hello fields"
    parts = hello["h3-fp"].split("|")
    assert len(parts) == 6, hello["h3-fp"]
    return parts


def test_h3fp_qpack_huffman_classes(stack):
    """End-to-end Huffman classes on valid request field sections."""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_h2_inspect on;").start()

    cases = [
        (qpack_huff_get(True, b"/www.example.com", True), "all"),
        (qpack_huff_get(False, b"/www.example.com", False), "none"),
        (qpack_huff_get(True, b"/~~", False), "if_shorter"),
        (qpack_huff_get(False, b"/~~", True), "mixed"),
    ]
    for block, want in cases:
        before = s.agents[0].stats().get("notifies", 0)
        asyncio.run(asyncio.wait_for(
            send_synthetic_h3(s.listen_port, block), 15))
        st = stacklib.poll(s.agents[0].stats,
                           lambda st: st.get("notifies", 0) > before, 3.0)
        fp = (st.get("hello") or {}).get("h3-fp")
        assert fp, "agent saw no h3-fp"
        parts = fp.split("|")
        assert len(parts) == 6, fp
        assert parts[3] == "0:0:0:2:2:0:0:0", fp
        assert parts[4] == "m,s,a,p", fp
        assert parts[5] == want, fp


def test_h3fp_empty_settings_ends_control_read(stack):
    """an empty SETTINGS frame that is the last byte of the control read
    is complete at its header: the request still gets an h3-fp"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_h2_inspect on;").start()
    settings, ctrl_frames, uni_types, qpack, order, huff = _h3fp_for(
        s, control_frames=encode_frame(FrameType.SETTINGS, b""))
    assert settings == "" and ctrl_frames == ""
    assert uni_types == "0,3,2"
    assert qpack == "0:0:0:3:1:0:0:0"
    assert order == "m,s,a,p"
    assert huff == "none"


def test_h3fp_empty_grease_frame_ends_control_read(stack):
    """an empty GREASE frame that ends the control read is recorded
    before the first request HEADERS freezes ctrl_frames"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_h2_inspect on;").start()
    settings, ctrl_frames, *_ = _h3fp_for(
        s, control_frames=(encode_frame(FrameType.SETTINGS,
                                        encode_uint_var(1)
                                        + encode_uint_var(0))
                           + encode_frame(H3_GREASE_N1, b"")))
    assert settings == "1:0"
    assert ctrl_frames == "GREASE"


def _big_settings():
    """30 distinct non-GREASE settings with 8-byte values: a ~650-byte
    h3-fp."""
    return encode_frame(FrameType.SETTINGS, b"".join(
        encode_uint_var(0x100 + i) + encode_uint_var((1 << 61) + i)
        for i in range(30)))
NOTIFY_CAP = 2048
FRAME_HDR = 7   # type, 4-byte flags, 1-byte sid and fid varints


def _padded_get(pad):
    value = b"v" * pad
    return qpack_static_get() + bytes([0x21]) + b"x" \
        + enc_pfx_int(len(value), 7) + value


def test_h3fp_dropped_when_only_it_overflows_notify(stack):
    """a request NOTIFY over max-frame-size only because of h3-fp goes
    out without it, flagged in fp-skipped, instead of failing the step
    (503 under xngin_fail close)"""
    srv = ("xngin_h2_inspect on; xngin_fail close;"
           " xngin_ja4h_inspect off;")

    # measure the full NOTIFY at the default 16 KiB cap
    pad0 = 200
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra=srv).start()
    asyncio.run(asyncio.wait_for(send_synthetic_h3(
        s.listen_port, _padded_get(pad0), _big_settings()), 15))
    st = stacklib.poll(s.agents[0].stats,
                       lambda st: st.get("notifies", 0) >= 1, 3.0)
    full = st["last_notify_len"]
    fp_len = len(st["hello"]["h3-fp"])
    assert fp_len > 500, st["hello"]["h3-fp"]
    s.stop()

    # same connection shape, padded ~32 bytes past a 2 KiB cap
    over = 32
    pad = pad0 + (NOTIFY_CAP - FRAME_HDR - full) + over
    assert 128 <= pad < 16384    # header-value varint size unchanged
    rules = dict(ALLOW, hello_seq=[{"max_frame": NOTIFY_CAP}] * 16)
    s = stack(agents_rules=[rules], ssl=True, quic=True,
              srv_extra=srv).start()
    asyncio.run(asyncio.wait_for(send_synthetic_h3(
        s.listen_port, _padded_get(pad), _big_settings()), 15))
    st = stacklib.poll(s.agents[0].stats,
                       lambda st: st.get("notifies", 0) >= 1, 3.0)
    assert st.get("notifies", 0) >= 1, "NOTIFY never reached the agent"
    n = st["last_request"]
    assert "h3-fp" not in n
    assert "h3-fp" in (n.get("fp-skipped") or "").split(",")
    assert st["last_notify_len"] + FRAME_HDR <= NOTIFY_CAP


def test_h3fp_var_in_log_format(stack):
    """$xngin_h3fp in a log_format equals the NOTIFY's h3-fp and the
    oracle's six parts for the bytes the client sent: `;`-separated
    SETTINGS pairs with GREASE collapsed, the post-SETTINGS control
    frames, the uni stream order and the QPACK summary of the GET"""
    s = stack(agents_rules=[ALLOW], ssl=True, quic=True,
              srv_extra="xngin_h2_inspect on;",
              main_extra="log_format h3fp '$uri $status $xngin_h3fp';",
              loc_extra="access_log logs/h3fp.log h3fp;").start()
    pairs = [(1, 0), (6, 123), (0x21 + 0x1F, 7)]
    settings = encode_frame(FrameType.SETTINGS, b"".join(
        encode_uint_var(i) + encode_uint_var(v) for i, v in pairs))
    control = (settings + encode_frame(H3_GREASE_N1, b"")
               + encode_frame(PRIORITY_UPDATE, b"\x00u=3"))
    block = qpack_static_get()
    want = "|".join([
        fp_oracle.parse_h3_control_settings(encode_uint_var(0) + control),
        f"GREASE,{PRIORITY_UPDATE}",
        "0,3,2",
        fp_oracle.qpack_summary(block),
        fp_oracle.parse_qpack_field_section(block)[8],
        fp_oracle.qpack_huffman(block)])
    assert want.startswith("1:0;6:123;GREASE|"), want

    asyncio.run(asyncio.wait_for(
        send_synthetic_h3(s.listen_port, block, control), 15))

    log = s.wait_log(lambda t: stacklib.uri_lines(t, "/"), name="h3fp.log")
    assert stacklib.uri_lines(log, "/") == [f"/ 200 {want}"]
    hello = stacklib.poll(lambda: s.agents[0].stats().get("hello"),
                          lambda h: bool(h and h.get("h3-fp")), 3.0)
    assert hello and hello["h3-fp"] == want, hello
