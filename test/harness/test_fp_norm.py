"""Fingerprint-normalization conformance vs the fp fixtures in
vectors.json: the Python oracle (fp_oracle.py) must produce the
normalized output each fixture carries.  The engine-side check of the
same normalization is the e2e fp tests (test_h2fp_parse.py,
test_h3fp_grease.py) — the wire codecs do not implement it, so the
fixtures live in the sibling "fp" array, not "vectors"."""

import json
import os

import pytest

import fp_oracle

VECTORS = os.path.join(os.path.dirname(__file__), "..",
                       "conformance", "vectors.json")


def load_fp():
    with open(VECTORS) as f:
        return json.load(f).get("fp", [])


@pytest.mark.parametrize("vec", load_fp(), ids=lambda v: v["name"])
def test_fp_vector(vec):
    wire = bytes.fromhex(vec["hex"])

    if vec["kind"] == "h3-settings":
        assert fp_oracle.parse_h3_control_settings(wire) == vec["expect"]

    elif vec["kind"] == "quic-tps":
        tps, gir = fp_oracle.quic_tps(wire)
        assert tps == vec["expect"]
        assert gir == vec.get("gir", False)

    elif vec["kind"] == "qpack":
        assert fp_oracle.qpack_summary(
            wire, truncated=vec.get("truncated", False)) == vec["expect"]
        if "order" in vec:
            assert fp_oracle.parse_qpack_field_section(wire)[8] \
                == vec["order"]
        if "huff" in vec:
            assert fp_oracle.qpack_huffman(
                wire, truncated=vec.get("truncated", False)) == vec["huff"]

    else:
        pytest.fail(f"unknown fp kind {vec['kind']}")


def test_h3_grease_boundaries():
    assert fp_oracle.h3_is_grease(0x21)          # N=0
    assert fp_oracle.h3_is_grease(0x40)          # N=1
    assert fp_oracle.h3_is_grease(0x21 + 0x1F * 1000)
    assert not fp_oracle.h3_is_grease(0x20)      # below the base
    assert not fp_oracle.h3_is_grease(0x21 + 1)
    assert not fp_oracle.h3_is_grease(0x06)      # MAX_FIELD_SECTION_SIZE
    assert not fp_oracle.h3_is_grease(0)


def test_tp_grease_boundaries():
    assert fp_oracle.tp_is_grease(0x1B)          # N=0
    assert fp_oracle.tp_is_grease(0x3A)          # N=1
    assert fp_oracle.tp_is_grease(27 + 31 * 1000)
    assert not fp_oracle.tp_is_grease(26)
    assert not fp_oracle.tp_is_grease(28)
    assert not fp_oracle.tp_is_grease(0x3127)    # google_initial_rtt is
                                                 # not a GREASE id
    assert not fp_oracle.tp_is_grease(0)


def test_qvarint_roundtrip():
    for v in (0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30,
              (1 << 62) - 1):
        wire = fp_oracle.enc_qvarint(v)
        got, pos = fp_oracle.qvarint(wire, 0)
        assert got == v and pos == len(wire)


def test_huffman_rfc7541_examples():
    examples = [
        (b"www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
        (b"no-cache", "a8eb10649cbf"),
        (b"custom-key", "25a849e95ba97d7f"),
        (b"custom-value", "25a849e95bb8e8b4bf"),
        (b"private", "aec3771a4b"),
    ]
    for raw, hexwire in examples:
        wire = bytes.fromhex(hexwire)
        assert fp_oracle.huffman_encode(raw) == wire
        assert fp_oracle.huffman_encode_len(raw) == len(wire)
        assert fp_oracle.huffman_decode_len(wire) == len(raw)


def test_huffman_rejects_eos_and_bad_padding():
    with pytest.raises(ValueError):
        fp_oracle.huffman_decode_len(bytes.fromhex("3fffffff"))
    with pytest.raises(ValueError):
        fp_oracle.huffman_decode_len(b"\x00")


def test_huffman_empty_string():
    assert fp_oracle.huffman_encode(b"") == b""
    assert fp_oracle.huffman_encode_len(b"") == 0
    assert fp_oracle.huffman_decode_len(b"") == 0


def test_qpack_literal_pseudo_names():
    """a pseudo header sent as a plain literal name joins the order, as
    in the engine; a Huffman-coded name and a near miss do not"""
    def line(name, huff):
        wire = fp_oracle.huffman_encode(name) if huff else name
        return (fp_oracle.enc_pfx_int(len(wire), 3, 0x28 if huff else 0x20)
                + wire + fp_oracle.enc_string(b"v", 7, False))

    sec = (b"\x00\x00" + line(b":method", False) + line(b":path", True)
           + line(b":path ", False) + line(b":scheme", False))
    parsed = fp_oracle.parse_qpack_field_section(sec)
    assert parsed[5] == 4                  # literal-name lines
    assert parsed[8] == "m,s"
