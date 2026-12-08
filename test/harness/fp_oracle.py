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

# ---- QPACK field-section summary (h3 stream fingerprint) ----

QPACK_STATIC_PSEUDO = {0: "a", 1: "p", 22: "s", 23: "s"}
QPACK_STATIC_PSEUDO.update({i: "m" for i in range(15, 22)})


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


def parse_qpack_field_section(data):
    """Independently parse one QPACK field section.

    Returns (encoded_ric, delta_base, dyn, indexed, name_ref, literal,
    post_base_indexed, post_base_name_ref, order).  This mirrors the
    representation classification the engine fingerprints; it is not a
    general-purpose QPACK decoder.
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
            pos = lit_skip(data, pos, 7)
        elif (b & 0xE0) == 0x20:           # literal, literal name
            counts["literal"] += 1
            pos += 1
            n, pos = pfx_int(data, pos - 1, 3)
            if pos + n > len(data):
                raise ValueError("truncated literal name")
            pos += n
            pos = lit_skip(data, pos, 7)
        elif (b & 0xF0) == 0x10:           # indexed post-base
            _, pos = pfx_int(data, pos, 4)
            counts["post_base_indexed"] += 1
            dyn = True
        else:                              # literal, post-base name ref
            _, pos = pfx_int(data, pos, 3)
            counts["post_base_name_ref"] += 1
            dyn = True
            pos = lit_skip(data, pos, 7)

    return (ric, delta_base, int(dyn), counts["indexed"], counts["name_ref"],
            counts["literal"], counts["post_base_indexed"],
            counts["post_base_name_ref"], ",".join(order))


def qpack_summary(data, truncated=False):
    """The h3 fingerprint's qpack component for a field section."""
    if truncated:
        return "u"
    parsed = parse_qpack_field_section(data)
    return "%d:%d:%d:%d:%d:%d:%d:%d" % parsed[:8]
