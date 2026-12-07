"""JA4 TLS client fingerprint — independent reference implementation.

Pure byte-level parser (no ssl module) written straight from the JA4
spec (technical_details/JA4.md), used as a third-party oracle against
the C engine's ja4 field and the Go SDK's ComputeJA4. Input is a
handshake message: 4-byte handshake header + ClientHello body (what
the engine captures via SSL_CTX_set_msg_callback and ships as the
"ch-raw" NOTIFY field).

Returns (ja4, ja4_r) matching the spec wire format:

    ja4   = ja4_a "_" sha256[:12](sorted cipher list)
                "_" sha256[:12](sorted ext list "_" sig-alg list)
    ja4_r = ja4_a "_" cipher list "_" ext list "_" sig-alg list

Version rule: supported_versions max wins; else the ClientHello
legacy_version (FoxIO/Wireshark semantics — the record-layer version
is not part of the fingerprint, and ch-raw carries no record header
anyway). transport lets callers emit the 'q' JA4_a char for QUIC.
"""

import hashlib
import struct

EXT_SNI, EXT_SIGALGS, EXT_ALPN, EXT_SUPVERS = 0x0000, 0x000d, 0x0010, 0x002b
EXT_PSK, EXT_PAD = 0x0029, 0x0015

_VERSION_MAP = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
                0x0300: "s3", 0x0002: "s2",
                0xfeff: "d1", 0xfefd: "d2", 0xfefc: "d3"}


def _is_grease(v):
    return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)


def _hash12(s):
    # spec: an empty list maps to all-zero hash, not sha256("")
    return hashlib.sha256(s.encode()).hexdigest()[:12] if s else "0" * 12


def _u16(b, i):
    return (b[i] << 8) | b[i + 1]


def _ascii_alnum(c):
    return (0x30 <= c <= 0x39) or (0x41 <= c <= 0x5a) or (0x61 <= c <= 0x7a)


def _alpn_chars(adata):
    """First+last char of the FIRST ALPN value: an empty first value
    stays '00'; non-alnum chars hex-encode (GREASE renders '1a', it
    does not skip to the next value)."""
    if adata is None or len(adata) < 3:
        return "00"
    list_len = _u16(adata, 0)
    plen = adata[2]
    if plen == 0 or plen > list_len or 3 + plen > len(adata):
        return "00"
    p = adata[3:3 + plen]
    f, l = p[0], p[-1]
    if _ascii_alnum(f) and _ascii_alnum(l):
        return chr(f) + chr(l)
    return f"{f >> 4:x}{l & 0x0f:x}"


def parse_ch(raw):
    """Parse ClientHello body fields needed for JA4. Raises ValueError."""
    if not raw or len(raw) < 4 or raw[0] != 0x01:
        raise ValueError("not a client_hello handshake message")
    body = raw[4:]
    if int.from_bytes(raw[1:4], "big") != len(body):
        raise ValueError("handshake length mismatch")
    if len(body) < 38:
        raise ValueError("truncated client_hello")

    pos = 0
    legacy_ver = _u16(body, pos)
    pos += 2 + 32                                  # version + random
    sid_len = body[pos]
    pos += 1 + sid_len                             # session_id
    clen = _u16(body, pos)
    pos += 2
    ciphers = [_u16(body, i) for i in range(pos, pos + clen, 2)]
    pos += clen
    ncomp = body[pos]
    pos += 1 + ncomp                               # compression methods

    # exts: the data of each type's last occurrence; ext_types: every
    # occurrence in wire order (a repeated type counts each time)
    # TLS forbids repeats and JA4 leaves them undefined: as the module does
    exts, ext_types = {}, []
    if pos < len(body):                            # ext block is optional
        elen = _u16(body, pos)
        pos += 2
        end = pos + elen
        while pos + 4 <= end:
            et, edl = _u16(body, pos), _u16(body, pos + 2)
            exts[et] = body[pos + 4:pos + 4 + edl]
            ext_types.append(et)
            pos += 4 + edl

    return {"ver": legacy_ver, "ciphers": ciphers, "exts": exts,
            "ext_types": ext_types}


def compute_ja4(raw, transport="t"):
    """Compute (ja4, ja4_r) from a raw client_hello handshake message."""
    ch = parse_ch(raw)
    exts = ch["exts"]

    ciphers = sorted(c for c in ch["ciphers"] if not _is_grease(c))
    ext_types = sorted(e for e in ch["ext_types"]
                       if not _is_grease(e) and e not in (EXT_SNI, EXT_ALPN))
    ext_total = sum(1 for e in ch["ext_types"] if not _is_grease(e))

    # spec: supported_versions wins; else the ClientHello
    # legacy_version (FoxIO/Wireshark semantics).
    highest = ch["ver"]
    sv = exts.get(EXT_SUPVERS)
    if sv and len(sv) >= 3:
        n = sv[0]
        vals = [_u16(sv, i) for i in range(1, min(1 + n, len(sv) - 1), 2)]
        cand = max((v for v in vals if not _is_grease(v)), default=0)
        if cand:
            highest = cand
    ver = _VERSION_MAP.get(highest, "00")

    sni = "d" if EXT_SNI in exts else "i"
    alpn = _alpn_chars(exts.get(EXT_ALPN))

    sigs = []
    sdata = exts.get(EXT_SIGALGS)
    if sdata and len(sdata) >= 2:
        n = _u16(sdata, 0)
        sigs = [_u16(sdata, i) for i in range(2, min(2 + n, len(sdata) - 1), 2)
                if not _is_grease(_u16(sdata, i))]

    ja4_a = (f"{transport}{ver}{sni}{min(len(ciphers), 99):02d}"
             f"{min(ext_total, 99):02d}{alpn}")

    b_raw = ",".join(f"{c:04x}" for c in ciphers)
    e_raw = ",".join(f"{e:04x}" for e in ext_types)
    s_raw = ",".join(f"{s:04x}" for s in sigs)

    # spec: sig-algs appended with a '_' delimiter only when present;
    # an empty sorted extension list yields 000000000000 regardless.
    if ext_types:
        c_in = f"{e_raw}_{s_raw}" if sigs else e_raw
        c_hash = _hash12(c_in)
    else:
        c_hash = "0" * 12

    # JA4_r: a_ciphers_extensions + _sigalgs only when sig-algs exist
    ja4_r = f"{ja4_a}_{b_raw}_{e_raw}"
    if s_raw:
        ja4_r += f"_{s_raw}"
    return (f"{ja4_a}_{_hash12(b_raw)}_{c_hash}", ja4_r)


def compute_ja4one(raw, transport="t"):
    """Compute (ja4one, ja4one_r) — JA4 with the dynamic extensions
    (pre_shared_key, padding) dropped from the extension count and hash.
    JA4one_c hashes the extension list alone: sig_algs do not join it."""
    ch = parse_ch(raw)
    exts = ch["exts"]

    ciphers = sorted(c for c in ch["ciphers"] if not _is_grease(c))
    ext_one = sorted(e for e in ch["ext_types"]
                     if not _is_grease(e)
                     and e not in (EXT_SNI, EXT_ALPN, EXT_PSK, EXT_PAD))

    highest = ch["ver"]
    sv = exts.get(EXT_SUPVERS)
    if sv and len(sv) >= 3:
        n = sv[0]
        vals = [_u16(sv, i) for i in range(1, min(1 + n, len(sv) - 1), 2)]
        cand = max((v for v in vals if not _is_grease(v)), default=0)
        if cand:
            highest = cand
    ver = _VERSION_MAP.get(highest, "00")

    sni = "d" if EXT_SNI in exts else "i"
    alpn = _alpn_chars(exts.get(EXT_ALPN))

    sigs = []
    sdata = exts.get(EXT_SIGALGS)
    if sdata and len(sdata) >= 2:
        n = _u16(sdata, 0)
        sigs = [_u16(sdata, i) for i in range(2, min(2 + n, len(sdata) - 1), 2)
                if not _is_grease(_u16(sdata, i))]

    ja4one_a = (f"{transport}{ver}{sni}{min(len(ciphers), 99):02d}"
                f"{min(len(ext_one), 99):02d}{alpn}")

    b_raw = ",".join(f"{c:04x}" for c in ciphers)
    o_raw = ",".join(f"{e:04x}" for e in ext_one)
    s_raw = ",".join(f"{s:04x}" for s in sigs)

    ja4one_r = f"{ja4one_a}_{b_raw}_{o_raw}"
    if s_raw:
        ja4one_r += f"_{s_raw}"
    return (f"{ja4one_a}_{_hash12(b_raw)}_{_hash12(o_raw)}", ja4one_r)


def u16s(*vals):
    return b"".join(struct.pack(">H", v) for v in vals)


def build_ch(ciphers, exts, legacy_version=0x0303):
    """Assemble a synthetic ClientHello handshake message (4-byte
    handshake header + body), the wire format the engine captures via
    SSL_CTX_set_msg_callback. exts: a dict, or a list of (type, data)
    pairs when a type repeats."""
    b = bytearray()
    b += struct.pack(">H", legacy_version)
    b += bytes(32)                      # random
    b.append(0)                         # session_id len
    b += struct.pack(">H", len(ciphers) * 2)
    for c in ciphers:
        b += struct.pack(">H", c)
    b += bytes([1, 0])                  # compression: null only
    eb = bytearray()
    for et, data in (exts.items() if isinstance(exts, dict) else exts):
        eb += struct.pack(">H", et) + struct.pack(">H", len(data)) + data
    b += struct.pack(">H", len(eb)) + eb
    return bytes([0x01]) + len(b).to_bytes(3, "big") + bytes(b)
