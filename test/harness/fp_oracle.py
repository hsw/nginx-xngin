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
