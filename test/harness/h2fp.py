"""HTTP/2 fingerprint oracle + raw frame client.

Builds the canonical Akamai-format string
    settings|window_update|priorities|pseudo_header_order
and a minimal raw-frames h2 client that exercises the engine's
recv tee (custom SETTINGS order, WINDOW_UPDATE, PRIORITY, and
pseudo-header order).
"""

import socket
import ssl as _ssl
import struct
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# frame types
DATA, HEADERS, PRIORITY, RST, SETTINGS = 0x0, 0x1, 0x2, 0x3, 0x4
PUSH, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = 0x5, 0x6, 0x7, 0x8, 0x9

# setting ids (RFC 7540 §6.5.2)
S_TABLE, S_PUSH, S_STREAMS, S_WINDOW, S_FRAME, S_HDR_LIST = range(1, 7)


def is_grease16(i):
    """h2 SETTINGS GREASE (draft-bishop-httpbis-grease §4.2): 0x?a?a
    with independent high nibbles (0x1a2a counts) — looser than TLS
    GREASE (RFC 8701), which needs both bytes equal."""
    return (i & 0x0F0F) == 0x0A0A


def akamai_fp(settings, window_update, priorities, order):
    """Canonical fingerprint from the frames a client sent.  GREASE
    setting ids render as the bare token GREASE, like the engine's
    normalization (and the BrowserLeaks reference format)."""
    s = ";".join("GREASE" if is_grease16(i) else f"{i}:{v}"
                 for i, v in settings)
    p = ",".join(f"{sid}:{int(ex)}:{dep}:{w}"
                 for sid, ex, dep, w in priorities) or "0"
    letters = order.split(",") if isinstance(order, str) else order
    return f"{s}|{window_update}|{p}|{','.join(letters)}"


def frame(ftype, flags, sid, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags])
            + (sid & 0x7FFFFFFF).to_bytes(4, "big") + payload)


def settings_frame(pairs, ack=False):
    if ack:
        return frame(SETTINGS, 0x1, 0)
    body = b"".join(struct.pack(">HI", i, v) for i, v in pairs)
    return frame(SETTINGS, 0, 0, body)


def window_update(sid, inc):
    return frame(WINDOW_UPDATE, 0, sid, struct.pack(">I", inc & 0x7FFFFFFF))


def priority_frame(sid, exclusive, depends, weight):
    dep = (depends & 0x7FFFFFFF) | (0x80000000 if exclusive else 0)
    return frame(PRIORITY, 0, sid, struct.pack(">I", dep)
                 + bytes([weight - 1]))


def hpack_int(value, prefix, flags=0):
    """HPACK integer (RFC 7541 5.1) with a `prefix`-bit prefix; `flags`
    fills the first byte's bits above the prefix."""
    top = (1 << prefix) - 1
    if value < top:
        return bytes([flags | value])
    out = [flags | top]
    value -= top
    while value >= 0x80:
        out.append(0x80 | (value & 0x7F))
        value >>= 7
    out.append(value)
    return bytes(out)


def _str(s):
    """HPACK string literal, not Huffman-coded."""
    return hpack_int(len(s), 7) + s.encode()


def idx(i):
    """HPACK static-table indexed field."""
    return hpack_int(i, 7, 0x80)


def lit_name_ref(name_idx, value):
    """HPACK literal-with-incremental-indexing, indexed name."""
    return hpack_int(name_idx, 6, 0x40) + _str(value)


def lit_name(name, value):
    """HPACK literal-with-incremental-indexing, literal name."""
    return bytes([0x40]) + _str(name) + _str(value)


# static-table indices for the pseudo headers
IDX_AUTHORITY, IDX_METHOD_GET, IDX_PATH, IDX_SCHEME = 1, 2, 4, 6

PSEUDO_FIELD = {
    "a": lambda scheme, auth: lit_name_ref(IDX_AUTHORITY, auth),
    "m": lambda scheme, auth: idx(IDX_METHOD_GET),
    "p": lambda scheme, auth: idx(IDX_PATH),
    "s": lambda scheme, auth: idx(IDX_SCHEME + (1 if scheme == "https" else 0)),
}


def headers_block(order, scheme="https", authority="127.0.0.1",
                  path="/", extra=None):
    """HPACK block emitting pseudo headers in the given letter order."""
    order = order.replace(",", "")
    out = []
    for ch in order:
        if ch == "p" and path != "/":
            out.append(lit_name_ref(IDX_PATH, path))
        else:
            out.append(PSEUDO_FIELD[ch](scheme, authority))
    for name, value in (extra or []):
        out.append(lit_name(name, value))
    return b"".join(out)


def _answered(data, sid=3):
    """data holds a whole frame that answers (or refuses) request stream
    sid: HEADERS or RST_STREAM on sid, or a GOAWAY whose last stream id
    lies below sid (a higher one lets the request finish)"""
    off = 0
    while off + 9 <= len(data):
        ln = int.from_bytes(data[off:off + 3], "big")
        if off + 9 + ln > len(data):
            return False
        ftype = data[off + 3]
        fsid = int.from_bytes(data[off + 5:off + 9], "big") & 0x7FFFFFFF
        if ftype in (HEADERS, RST) and fsid == sid:
            return True
        if ftype == GOAWAY and ln >= 8:
            last = int.from_bytes(data[off + 9:off + 13], "big") & 0x7FFFFFFF
            if last < sid:
                return True
        off += 9 + ln
    return False


def h2_handshake(sock, settings, window_inc, priorities,
                 order="m,a,s,p", scheme="https",
                 authority="127.0.0.1", sid=3, path_idx=IDX_PATH,
                 extra=None, timeout=5, raw=b""):
    """Send preface + frames + one GET request; return bytes read back.
    `raw`: extra frames sent right before HEADERS."""
    parts = [PREFACE, settings_frame(settings)]
    if window_inc:
        parts.append(window_update(0, window_inc))
    for psid, ex, dep, w in priorities:
        parts.append(priority_frame(psid, ex, dep, w))
    parts.append(raw)
    block = headers_block(order, scheme=scheme, authority=authority,
                          extra=extra)
    parts.append(frame(HEADERS, 0x1 | 0x4, sid, block))  # END_STREAM|END_HEADERS
    sock.sendall(b"".join(parts))
    return read_answer(sock, sid, timeout)


def read_answer(sock, sid=3, timeout=5):
    """bytes read back until the server answers (or refuses) stream
    `sid`, closes the conn, or `timeout` seconds pass"""
    # one deadline for the whole read: a server that keeps sending
    # frames without answering must not extend it recv by recv
    out = b""
    deadline = time.monotonic() + timeout
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:       # settimeout(0) would mean non-blocking
                break
            sock.settimeout(left)
            chunk = sock.recv(65535)
            if not chunk:
                break
            out += chunk
            if _answered(out, sid):
                break
    except socket.timeout:
        pass
    return out


def connect(host, port, use_ssl=True, timeout=5):
    s = socket.create_connection((host, port), timeout=timeout)
    if not use_ssl:
        return s
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    return ctx.wrap_socket(s, server_hostname="localhost")
