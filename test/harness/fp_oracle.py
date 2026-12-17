"""Fingerprint-normalization oracle for the h3/QUIC paths.

Mirrors the engine's emission-side normalization: h3 SETTINGS ids
matching 0x1f*N + 0x21 (RFC 9114 §7.2.4.1) and QUIC transport-parameter
ids matching 31*N + 27 (RFC 9000 §18.1) render as the bare token GREASE
so the fingerprint is stable across connections; transport parameter
0x3127 (google_initial_rtt) sets the gir flag, surfaced as the NOTIFY
`quic-gir` field while the numeric id stays in the list.
"""

GOOGLE_INITIAL_RTT = 0x3127


def qvarint(buf, pos):
    """QUIC varint (2-bit length prefix) at pos; (value, next pos)."""
    if pos >= len(buf):
        raise ValueError("truncated varint")
    n = 1 << (buf[pos] >> 6)
    if pos + n > len(buf):
        raise ValueError("truncated varint")
    v = buf[pos] & 0x3F
    pos += 1
    for _ in range(n - 1):
        v = (v << 8) | buf[pos]
        pos += 1
    return v, pos


def enc_qvarint(v):
    """Shortest-form QUIC varint encoding of v."""
    for n, shift in ((1, 0), (2, 1), (4, 2), (8, 3)):
        if v < 1 << (8 * n - 2):
            out = bytearray(v.to_bytes(n, "big"))
            out[0] |= shift << 6
            return bytes(out)
    raise ValueError("varint too large")


def h3_is_grease(i):
    return i >= 0x21 and (i - 0x21) % 0x1F == 0


def tp_is_grease(i):
    return i >= 27 and (i - 27) % 31 == 0


def h3_settings_list(pairs):
    """Normalized `;`-separated settings list from [(id, value)]."""
    return ";".join("GREASE" if h3_is_grease(i) else f"{i}:{v}"
                    for i, v in pairs)


def parse_h3_control_settings(data):
    """Control-stream prefix bytes -> normalized settings list: the
    stream-type varint (0x00), then the SETTINGS frame's {id, value}
    varint pairs."""
    t, pos = qvarint(data, 0)
    if t != 0:
        raise ValueError("not a control stream")
    ft, pos = qvarint(data, pos)
    if ft != 0x04:
        raise ValueError("first control-stream frame not SETTINGS")
    n, pos = qvarint(data, pos)
    end = pos + n
    if end > len(data):
        raise ValueError("truncated SETTINGS")
    pairs = []
    while pos < end:
        i, pos = qvarint(data, pos)
        v, pos = qvarint(data, pos)
        pairs.append((i, v))
    return h3_settings_list(pairs)


def quic_tps(blob):
    """Transport-parameters extension body -> (normalized comma-joined
    id list, gir): GREASE ids collapse; 0x3127 stays numeric and sets
    the gir flag."""
    pos = 0
    ids = []
    gir = False
    while pos < len(blob):
        i, pos = qvarint(blob, pos)
        n, pos = qvarint(blob, pos)
        if pos + n > len(blob):
            break
        pos += n
        if i == GOOGLE_INITIAL_RTT:
            gir = True
        ids.append("GREASE" if tp_is_grease(i) else str(i))
    return ",".join(ids), gir


def enc_tp(pid, value):
    """One transport parameter on the wire: varint id, varint len, val."""
    return enc_qvarint(pid) + enc_qvarint(len(value)) + value

# ---- HPACK/QPACK Huffman coding (RFC 7541 Appendix B) ----

HUFFMAN_TABLE = (
    (0x00001ff8, 13),
    (0x007fffd8, 23),
    (0x0fffffe2, 28),
    (0x0fffffe3, 28),
    (0x0fffffe4, 28),
    (0x0fffffe5, 28),
    (0x0fffffe6, 28),
    (0x0fffffe7, 28),
    (0x0fffffe8, 28),
    (0x00ffffea, 24),
    (0x3ffffffc, 30),
    (0x0fffffe9, 28),
    (0x0fffffea, 28),
    (0x3ffffffd, 30),
    (0x0fffffeb, 28),
    (0x0fffffec, 28),
    (0x0fffffed, 28),
    (0x0fffffee, 28),
    (0x0fffffef, 28),
    (0x0ffffff0, 28),
    (0x0ffffff1, 28),
    (0x0ffffff2, 28),
    (0x3ffffffe, 30),
    (0x0ffffff3, 28),
    (0x0ffffff4, 28),
    (0x0ffffff5, 28),
    (0x0ffffff6, 28),
    (0x0ffffff7, 28),
    (0x0ffffff8, 28),
    (0x0ffffff9, 28),
    (0x0ffffffa, 28),
    (0x0ffffffb, 28),
    (0x00000014, 6),
    (0x000003f8, 10),
    (0x000003f9, 10),
    (0x00000ffa, 12),
    (0x00001ff9, 13),
    (0x00000015, 6),
    (0x000000f8, 8),
    (0x000007fa, 11),
    (0x000003fa, 10),
    (0x000003fb, 10),
    (0x000000f9, 8),
    (0x000007fb, 11),
    (0x000000fa, 8),
    (0x00000016, 6),
    (0x00000017, 6),
    (0x00000018, 6),
    (0x00000000, 5),
    (0x00000001, 5),
    (0x00000002, 5),
    (0x00000019, 6),
    (0x0000001a, 6),
    (0x0000001b, 6),
    (0x0000001c, 6),
    (0x0000001d, 6),
    (0x0000001e, 6),
    (0x0000001f, 6),
    (0x0000005c, 7),
    (0x000000fb, 8),
    (0x00007ffc, 15),
    (0x00000020, 6),
    (0x00000ffb, 12),
    (0x000003fc, 10),
    (0x00001ffa, 13),
    (0x00000021, 6),
    (0x0000005d, 7),
    (0x0000005e, 7),
    (0x0000005f, 7),
    (0x00000060, 7),
    (0x00000061, 7),
    (0x00000062, 7),
    (0x00000063, 7),
    (0x00000064, 7),
    (0x00000065, 7),
    (0x00000066, 7),
    (0x00000067, 7),
    (0x00000068, 7),
    (0x00000069, 7),
    (0x0000006a, 7),
    (0x0000006b, 7),
    (0x0000006c, 7),
    (0x0000006d, 7),
    (0x0000006e, 7),
    (0x0000006f, 7),
    (0x00000070, 7),
    (0x00000071, 7),
    (0x00000072, 7),
    (0x000000fc, 8),
    (0x00000073, 7),
    (0x000000fd, 8),
    (0x00001ffb, 13),
    (0x0007fff0, 19),
    (0x00001ffc, 13),
    (0x00003ffc, 14),
    (0x00000022, 6),
    (0x00007ffd, 15),
    (0x00000003, 5),
    (0x00000023, 6),
    (0x00000004, 5),
    (0x00000024, 6),
    (0x00000005, 5),
    (0x00000025, 6),
    (0x00000026, 6),
    (0x00000027, 6),
    (0x00000006, 5),
    (0x00000074, 7),
    (0x00000075, 7),
    (0x00000028, 6),
    (0x00000029, 6),
    (0x0000002a, 6),
    (0x00000007, 5),
    (0x0000002b, 6),
    (0x00000076, 7),
    (0x0000002c, 6),
    (0x00000008, 5),
    (0x00000009, 5),
    (0x0000002d, 6),
    (0x00000077, 7),
    (0x00000078, 7),
    (0x00000079, 7),
    (0x0000007a, 7),
    (0x0000007b, 7),
    (0x00007ffe, 15),
    (0x000007fc, 11),
    (0x00003ffd, 14),
    (0x00001ffd, 13),
    (0x0ffffffc, 28),
    (0x000fffe6, 20),
    (0x003fffd2, 22),
    (0x000fffe7, 20),
    (0x000fffe8, 20),
    (0x003fffd3, 22),
    (0x003fffd4, 22),
    (0x003fffd5, 22),
    (0x007fffd9, 23),
    (0x003fffd6, 22),
    (0x007fffda, 23),
    (0x007fffdb, 23),
    (0x007fffdc, 23),
    (0x007fffdd, 23),
    (0x007fffde, 23),
    (0x00ffffeb, 24),
    (0x007fffdf, 23),
    (0x00ffffec, 24),
    (0x00ffffed, 24),
    (0x003fffd7, 22),
    (0x007fffe0, 23),
    (0x00ffffee, 24),
    (0x007fffe1, 23),
    (0x007fffe2, 23),
    (0x007fffe3, 23),
    (0x007fffe4, 23),
    (0x001fffdc, 21),
    (0x003fffd8, 22),
    (0x007fffe5, 23),
    (0x003fffd9, 22),
    (0x007fffe6, 23),
    (0x007fffe7, 23),
    (0x00ffffef, 24),
    (0x003fffda, 22),
    (0x001fffdd, 21),
    (0x000fffe9, 20),
    (0x003fffdb, 22),
    (0x003fffdc, 22),
    (0x007fffe8, 23),
    (0x007fffe9, 23),
    (0x001fffde, 21),
    (0x007fffea, 23),
    (0x003fffdd, 22),
    (0x003fffde, 22),
    (0x00fffff0, 24),
    (0x001fffdf, 21),
    (0x003fffdf, 22),
    (0x007fffeb, 23),
    (0x007fffec, 23),
    (0x001fffe0, 21),
    (0x001fffe1, 21),
    (0x003fffe0, 22),
    (0x001fffe2, 21),
    (0x007fffed, 23),
    (0x003fffe1, 22),
    (0x007fffee, 23),
    (0x007fffef, 23),
    (0x000fffea, 20),
    (0x003fffe2, 22),
    (0x003fffe3, 22),
    (0x003fffe4, 22),
    (0x007ffff0, 23),
    (0x003fffe5, 22),
    (0x003fffe6, 22),
    (0x007ffff1, 23),
    (0x03ffffe0, 26),
    (0x03ffffe1, 26),
    (0x000fffeb, 20),
    (0x0007fff1, 19),
    (0x003fffe7, 22),
    (0x007ffff2, 23),
    (0x003fffe8, 22),
    (0x01ffffec, 25),
    (0x03ffffe2, 26),
    (0x03ffffe3, 26),
    (0x03ffffe4, 26),
    (0x07ffffde, 27),
    (0x07ffffdf, 27),
    (0x03ffffe5, 26),
    (0x00fffff1, 24),
    (0x01ffffed, 25),
    (0x0007fff2, 19),
    (0x001fffe3, 21),
    (0x03ffffe6, 26),
    (0x07ffffe0, 27),
    (0x07ffffe1, 27),
    (0x03ffffe7, 26),
    (0x07ffffe2, 27),
    (0x00fffff2, 24),
    (0x001fffe4, 21),
    (0x001fffe5, 21),
    (0x03ffffe8, 26),
    (0x03ffffe9, 26),
    (0x0ffffffd, 28),
    (0x07ffffe3, 27),
    (0x07ffffe4, 27),
    (0x07ffffe5, 27),
    (0x000fffec, 20),
    (0x00fffff3, 24),
    (0x000fffed, 20),
    (0x001fffe6, 21),
    (0x003fffe9, 22),
    (0x001fffe7, 21),
    (0x001fffe8, 21),
    (0x007ffff3, 23),
    (0x003fffea, 22),
    (0x003fffeb, 22),
    (0x01ffffee, 25),
    (0x01ffffef, 25),
    (0x00fffff4, 24),
    (0x00fffff5, 24),
    (0x03ffffea, 26),
    (0x007ffff4, 23),
    (0x03ffffeb, 26),
    (0x07ffffe6, 27),
    (0x03ffffec, 26),
    (0x03ffffed, 26),
    (0x07ffffe7, 27),
    (0x07ffffe8, 27),
    (0x07ffffe9, 27),
    (0x07ffffea, 27),
    (0x07ffffeb, 27),
    (0x0ffffffe, 28),
    (0x07ffffec, 27),
    (0x07ffffed, 27),
    (0x07ffffee, 27),
    (0x07ffffef, 27),
    (0x07fffff0, 27),
    (0x03ffffee, 26),
    (0x3fffffff, 30)
)

HUFFMAN_PREFIXES = set()
HUFFMAN_LEAVES = {}
for _sym, (_code, _bits) in enumerate(HUFFMAN_TABLE):
    for _n in range(1, _bits + 1):
        _prefix = (_n, _code >> (_bits - _n))
        HUFFMAN_PREFIXES.add(_prefix)
        if _n == _bits:
            HUFFMAN_LEAVES[_prefix] = _sym
del _sym, _code, _bits, _n, _prefix


def huffman_encode(data):
    """RFC 7541 Huffman encoding of raw bytes, EOS-prefix padding."""
    bits = 0
    nbits = 0
    for b in data:
        code, length = HUFFMAN_TABLE[b]
        bits = (bits << length) | code
        nbits += length
    pad = (8 - nbits % 8) % 8
    bits = (bits << pad) | ((1 << pad) - 1)
    return bits.to_bytes((nbits + pad) // 8, "big")


def huffman_encode_len(data):
    """Length in bytes of huffman_encode(data), without encoding it."""
    return (sum(HUFFMAN_TABLE[b][1] for b in data) + 7) // 8


def huffman_decode_len(data):
    """Validate a Huffman string and return its decoded byte count."""
    code = 0
    nbits = 0
    raw = 0
    for byte in data:
        for bitpos in range(7, -1, -1):
            code = (code << 1) | ((byte >> bitpos) & 1)
            nbits += 1
            if (nbits, code) not in HUFFMAN_PREFIXES:
                raise ValueError("invalid Huffman code")
            sym = HUFFMAN_LEAVES.get((nbits, code))
            if sym is not None:
                if sym == 256:
                    raise ValueError("EOS in Huffman string")
                raw += 1
                code = 0
                nbits = 0
    if nbits and (nbits > 7 or code != (1 << nbits) - 1):
        raise ValueError("invalid Huffman padding")
    return raw


def enc_pfx_int(v, pfx, flags=0):
    """HPACK/QPACK prefix integer with the high flag bits pre-set."""
    maximum = (1 << pfx) - 1
    if v < maximum:
        return bytes([flags | v])
    out = bytearray([flags | maximum])
    v -= maximum
    while v >= 128:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def enc_string(data, pfx, huffman):
    """One HPACK/QPACK string literal with a pfx-bit length prefix."""
    wire = huffman_encode(data) if huffman else data
    flags = (1 << pfx) if huffman else 0
    return enc_pfx_int(len(wire), pfx, flags) + wire


# ---- QPACK field-section summary (h3 stream fingerprint) ----

QPACK_STATIC_PSEUDO = {0: "a", 1: "p", 22: "s", 23: "s"}
QPACK_STATIC_PSEUDO.update({i: "m" for i in range(15, 22)})
# a literal field name that is a pseudo header, when not Huffman-coded
QPACK_LITERAL_PSEUDO = {b":authority": "a", b":method": "m", b":path": "p",
                        b":scheme": "s"}


def pfx_int(buf, pos, pfx):
    """HPACK/QPACK N-bit-prefix integer at pos; (value, next pos)."""
    if pos >= len(buf):
        raise ValueError("truncated prefix integer")
    mask = (1 << pfx) - 1
    v = buf[pos] & mask
    pos += 1
    if v < mask:
        return v, pos
    shift = 0
    for _ in range(10):
        if pos >= len(buf):
            raise ValueError("truncated prefix integer")
        v += (buf[pos] & 0x7F) << shift
        shift += 7
        done = not (buf[pos] & 0x80)
        pos += 1
        if done:
            return v, pos
    raise ValueError("prefix integer too long")


def lit_skip(buf, pos, pfx):
    n, pos = pfx_int(buf, pos, pfx)
    if pos + n > len(buf):
        raise ValueError("truncated literal")
    return pos + n


def qpack_lit(buf, pos, pfx, use):
    """Consume one string literal and count its Huffman-use shape."""
    if pos >= len(buf):
        raise ValueError("truncated literal")
    huffman = bool(buf[pos] & (1 << pfx))
    n, pos = pfx_int(buf, pos, pfx)
    if pos + n > len(buf):
        raise ValueError("truncated literal")
    lit = buf[pos:pos + n]

    if huffman:
        use["huffman"] += 1
        try:
            raw = huffman_decode_len(lit)
        except ValueError:
            use["bad"] = True
        else:
            if len(lit) > raw:
                use["not_shortest"] += 1
    else:
        use["raw"] += 1
        if huffman_encode_len(lit) < len(lit):
            use["not_shortest"] += 1

    return pos + n


def huffman_class(use):
    """The h3 fingerprint's huff component from huffman-use counts."""
    if use["bad"] or use["huffman"] + use["raw"] == 0:
        return "u"
    if use["raw"] == 0:
        return "all"
    if use["huffman"] == 0:
        return "none"
    if use["not_shortest"] == 0:
        return "if_shorter"
    return "mixed"


def parse_qpack_field_section(data):
    """Independently parse one QPACK field section.

    Returns (encoded_ric, delta_base, dyn, indexed, name_ref, literal,
    post_base_indexed, post_base_name_ref, order, huff).  This mirrors
    the representation classification the engine fingerprints; it is not
    a general-purpose QPACK decoder.
    """
    pos = 0
    ric, pos = pfx_int(data, pos, 8)
    if pos >= len(data):
        raise ValueError("truncated field-section prefix")
    sign = bool(data[pos] & 0x80)
    delta, pos = pfx_int(data, pos, 7)
    # encoded RIC as sent (decoding it needs the decoder's table state,
    # RFC 9204 §4.5.1.1) and the signed Base offset from the decoded
    # RIC: Base = RIC + delta_base (§4.5.1.2)
    delta_base = -(delta + 1) if sign else delta

    dyn = bool(ric)
    counts = dict(indexed=0, name_ref=0, literal=0,
                  post_base_indexed=0, post_base_name_ref=0)
    order = []
    use = {"huffman": 0, "raw": 0, "not_shortest": 0, "bad": False}

    while pos < len(data):
        b = data[pos]
        if b & 0x80:                       # indexed field line
            idx, pos = pfx_int(data, pos, 6)
            counts["indexed"] += 1
            if b & 0x40:
                letter = QPACK_STATIC_PSEUDO.get(idx)
                if letter:
                    order.append(letter)
            else:
                dyn = True
        elif b & 0x40:                     # literal, name reference
            idx, pos = pfx_int(data, pos, 4)
            counts["name_ref"] += 1
            if b & 0x10:
                letter = QPACK_STATIC_PSEUDO.get(idx)
                if letter:
                    order.append(letter)
            else:
                dyn = True
            pos = qpack_lit(data, pos, 7, use)
        elif (b & 0xE0) == 0x20:           # literal, literal name
            counts["literal"] += 1
            end = qpack_lit(data, pos, 3, use)
            if not b & 0x08:
                _, start = pfx_int(data, pos, 3)
                letter = QPACK_LITERAL_PSEUDO.get(bytes(data[start:end]))
                if letter:
                    order.append(letter)
            pos = qpack_lit(data, end, 7, use)
        elif (b & 0xF0) == 0x10:           # indexed post-base
            _, pos = pfx_int(data, pos, 4)
            counts["post_base_indexed"] += 1
            dyn = True
        else:                              # literal, post-base name ref
            _, pos = pfx_int(data, pos, 3)
            counts["post_base_name_ref"] += 1
            dyn = True
            pos = qpack_lit(data, pos, 7, use)

    return (ric, delta_base, int(dyn), counts["indexed"], counts["name_ref"],
            counts["literal"], counts["post_base_indexed"],
            counts["post_base_name_ref"], ",".join(order),
            huffman_class(use))


def qpack_summary(data, truncated=False):
    """The h3 fingerprint's qpack component for a field section."""
    if truncated:
        return "u"
    parsed = parse_qpack_field_section(data)
    return "%d:%d:%d:%d:%d:%d:%d:%d" % parsed[:8]


def qpack_huffman(data, truncated=False):
    """The h3 fingerprint's huff component for a field section."""
    if truncated:
        return "u"
    return parse_qpack_field_section(data)[9]
