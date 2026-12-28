#!/usr/bin/env python3
"""XNAP seed corpus and differential: the module's payload decoder
(proto.c) vs test/harness/xnap.py's reader.

  xnap_diff.py --write-corpus DIR
      write the named seeds (the committed seeds/xnap is this output):
      the vectors of test/conformance/vectors.json (frames enter as
      their payloads) plus edges

  xnap_diff.py FUZZ_BIN [--corpus DIR]... [--random N] [--seed S]
      run every corpus file plus N generated inputs through the fuzz
      binary in print mode (XNGIN_FUZZ_PRINT=1) and fail on any input
      whose rendering differs from the one built here

The rendering (fuzz_xnap.c) is built here from xnap.Reader's varint and
bounds checks with the engine's rules where the agent-side reader
differs: varints are kept modulo 2^64 as the engine stores them, STR
bytes need not be UTF-8, an entry of a reserved type (SPEC 2.2) is
rendered by its tag, as the engine's walk returns it, where Reader.kv
leaves it out, and an entry that does not decode ends its KVL, not the
payload.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "harness"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import xnap  # noqa: E402
import fz_diff  # noqa: E402

KV, VALUE, VARINT = range(3)
M64 = (1 << 64) - 1

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "conformance", "vectors.json")


class Bad(Exception):
    pass


class Render:
    def __init__(self):
        self.deep = False
        self.bad = False


def _varint(r):
    try:
        return r.varint() & M64
    except xnap.ProtoError:
        raise Bad()


def _bytes(r):
    n = _varint(r)
    try:
        r.need(n)
    except xnap.ProtoError:
        raise Bad()
    b = r.data[r.pos:r.pos + n]
    r.pos += n
    return b


def value(rd, r, depth):
    """one typed value at r.pos, rendered; raises Bad"""
    try:
        r.need(1)
    except xnap.ProtoError:
        raise Bad()
    t = r.data[r.pos]
    r.pos += 1
    if t in (xnap.VT_NULL, xnap.VT_TRUE, xnap.VT_FALSE):
        return "ntf"[t]
    if t in (xnap.VT_INT32, xnap.VT_INT64):
        u = _varint(r)
        return "i%d" % ((u >> 1) ^ -(u & 1))
    if t in (xnap.VT_UINT32, xnap.VT_UINT64):
        return "u%d" % _varint(r)
    if t in (xnap.VT_IPV4, xnap.VT_IPV6):
        n = 4 if t == xnap.VT_IPV4 else 16
        try:
            r.need(n)
        except xnap.ProtoError:
            raise Bad()
        r.pos += n
        return ("4" if n == 4 else "6") + r.data[r.pos - n:r.pos].hex()
    if t in (xnap.VT_STR, xnap.VT_BIN):
        return ("s" if t == xnap.VT_STR else "b") + _bytes(r).hex()
    if t == xnap.VT_KVL:
        sub = _bytes(r)
        if depth >= xnap.MAX_KVL_DEPTH:
            rd.deep = True
            return "{!D}"
        return "{" + entries(rd, sub, depth + 1) + "}"
    if t == xnap.VT_STRLIST:
        n = _varint(r)
        items = [_bytes(r).hex() for _ in range(n)]
        return "[" + ",".join(items) + "]"
    _bytes(r)                       # reserved: framed like STR/BIN
    return "r%02x" % t


def entries(rd, data, depth):
    r = xnap.Reader(data)
    out = []
    while r.pos < r.end:
        try:
            name = _bytes(r)
            out.append(name.hex() + "=" + value(rd, r, depth))
        except Bad:
            out.append("!E")
            rd.bad = True
            break
    return ";".join(out)


def oracle(data):
    """the harness's print-mode rendering of one input"""
    if not data:
        return None
    mode, body = data[0] % 3, data[1:]
    rd = Render()
    if mode == KV:
        out = entries(rd, body, 0)
        check = "ERROR" if rd.deep else "DECLINED" if rd.bad else "OK"
        return "%s check=%s" % (out, check)
    if mode == VALUE:
        r = xnap.Reader(body)
        try:
            return "%s+%d" % (value(rd, r, 0), r.end - r.pos)
        except Bad:
            return "!E"
    r = xnap.Reader(body)
    out = []
    while r.pos < r.end:
        try:
            out.append("u%d" % _varint(r))
        except Bad:
            out.append("!E")
            break
    return ",".join(out)


# ---------- seeds ----------

def kvl(*entries_):
    return b"".join(entries_)


def nest(levels, inner=xnap.enc_kv("k", "v")):
    """`levels` KVLs around `inner`, as one top-level entry"""
    body = inner
    for _ in range(levels):
        body = xnap.enc_varint(1) + b"k" + bytes([xnap.VT_KVL]) \
            + xnap.enc_varint(len(body)) + body
    return body


def seeds():
    s = {}
    with open(VECTORS) as f:
        vec = json.load(f)["vectors"]
    for v in vec:
        raw = bytes.fromhex(v["hex"])
        k = v["kind"]
        if k in ("varint", "svarint"):
            s["vec-" + v["name"]] = bytes([VARINT]) + raw
        elif k == "value":
            s["vec-" + v["name"]] = bytes([VALUE]) + raw
        elif k == "kv":
            s["vec-" + v["name"]] = bytes([KV]) + raw
        elif k in ("frame", "malformed-frame"):
            frames, rest = xnap.feed(raw)
            assert len(frames) == 1 and not rest, v["name"]
            s["vec-" + v["name"]] = bytes([KV]) + frames[0].payload

    e = xnap.enc_kv
    s["kv-empty"] = bytes([KV])
    s["kv-reserved-types"] = bytes([KV]) + e("a", xnap.Raw(0x0d, b"\x02xy")) \
        + e("b", xnap.Raw(0xff, b"\x00")) + e("action", "deny")
    s["kv-action-names"] = bytes([KV]) + kvl(
        e("action", "allow"), e("action", "Allow"), e("action", b"deny"),
        e("action", "redirect"), e("action", ""), e("action", 1))
    s["kv-verdict-wrong-types"] = bytes([KV]) + kvl(
        e("status", "403"), e("hdr-set", xnap.StrList(["a"])),
        e("hdr-unset", [("a", "b")]), e("cache-ttl", -1),
        e("body-stream", True), e("score", 7))
    s["kv-strlist"] = bytes([KV]) + e("hdr-unset", xnap.StrList(
        ["x-a", "", "é"]))
    s["kv-strlist-count-over"] = bytes([KV, 1, 0x61, xnap.VT_STRLIST, 5, 1,
                                        0x61])
    s["kv-strlist-count-huge"] = bytes([KV, 1, 0x61, xnap.VT_STRLIST]) \
        + b"\xff" * 9 + b"\x01"
    s["kv-name-cut"] = bytes([KV, 5, 0x61, 0x62])
    s["kv-value-missing"] = bytes([KV, 1, 0x61])
    s["kv-str-len-over"] = bytes([KV, 1, 0x61, xnap.VT_STR, 9, 0x61])
    s["kv-str-len-wrap"] = bytes([KV, 1, 0x61, xnap.VT_STR]) \
        + b"\x80" * 9 + b"\x02" + b"zz"
    s["kv-ipv4-cut"] = bytes([KV, 1, 0x61, xnap.VT_IPV4, 1, 2])
    s["kv-ipv6"] = bytes([KV]) + e("ip", xnap.Raw(xnap.VT_IPV6, bytes(16)))
    s["kv-invalid-utf8"] = bytes([KV, 2, 0xff, 0xfe, xnap.VT_STR, 2, 0xc3,
                                  0x28])
    s["kv-depth-32"] = bytes([KV]) + nest(32)
    s["kv-depth-33"] = bytes([KV]) + nest(33)
    s["kv-depth-33-after-bad"] = bytes([KV]) + nest(
        2, bytes([1, 0x61, xnap.VT_KVL, 3, 1, 0x62, 0x09])
        + nest(31))
    s["kv-bad-inner-then-more"] = bytes([KV]) + kvl(
        b"\x01v" + bytes([xnap.VT_KVL, 4, 1, 0x61, xnap.VT_STR, 7]),
        e("action", "allow"))
    s["kv-kvl-len-over"] = bytes([KV, 1, 0x61, xnap.VT_KVL, 20, 0])
    s["value-int-min"] = bytes([VALUE, xnap.VT_INT64]) + b"\xff" * 9 + b"\x01"
    s["value-int32-big"] = bytes([VALUE, xnap.VT_INT32]) + b"\xff" * 5 \
        + b"\x7f"
    s["value-uint-wrap"] = bytes([VALUE, xnap.VT_UINT64]) + b"\xff" * 9 \
        + b"\x7f"
    s["value-reserved-cut"] = bytes([VALUE, 0x40, 5, 1])
    s["value-strlist-empty"] = bytes([VALUE, xnap.VT_STRLIST, 0, 0x99])
    s["value-type-only"] = bytes([VALUE, xnap.VT_STR])
    s["value-empty"] = bytes([VALUE])
    s["varint-10-bytes"] = bytes([VARINT]) + b"\xff" * 9 + b"\x01"
    s["varint-11-bytes"] = bytes([VARINT]) + b"\xff" * 10 + b"\x01"
    s["varint-cut"] = bytes([VARINT, 0x05, 0x80, 0x80])
    s["varint-zero-padded"] = bytes([VARINT, 0x80, 0x80, 0x00, 0x01])
    return s


# ---------- random ----------

def _val(r, depth):
    k = r.random()
    if k < 0.1:
        return r.choice([None, True, False])
    if k < 0.25:
        return r.choice([r.randint(-1 << 40, 1 << 40), -1, 0, 1 << 62,
                         -(1 << 63)])
    if k < 0.35:
        return r.choice([0, 1 << 63, M64, r.randint(0, 1 << 32)])
    if k < 0.5:
        return r.choice(["", "allow", "deny", "redirect", "x" * r.randint(
            0, 40), r.randbytes(r.randint(0, 9))])
    if k < 0.6:
        return xnap.StrList([r.choice(["a", "", "hdr"])
                             for _ in range(r.randint(0, 4))])
    if k < 0.7:
        return xnap.Raw(*r.choice([(xnap.VT_IPV4, r.randbytes(4)),
                                   (xnap.VT_IPV6, r.randbytes(16))]))
    if k < 0.75:
        data = r.randbytes(r.randint(0, 5))
        return xnap.Raw(r.randint(0x0d, 0xff),
                        xnap.enc_varint(len(data)) + data)
    if depth < 34 and k < 0.95:
        return [(r.choice(["k", "action", "x-a", ""]), _val(r, depth + 1))
                for _ in range(r.randint(0, 3 if depth < 3 else 1))]
    return None


def _enc(name, val):
    if isinstance(val, int) and not isinstance(val, bool) and val > 0 \
            and val >> 63:
        return xnap.enc_kv(name, xnap.Raw(xnap.VT_UINT64,
                                          xnap.enc_varint(val)))
    return xnap.enc_kv(name, val)


def random_input(r):
    mode = r.choice([KV, KV, KV, VALUE, VARINT])
    if mode == VARINT:
        body = b"".join(xnap.enc_varint(r.choice([0, 1, 300, M64,
                                                  r.randint(0, 1 << 70)]))
                        for _ in range(r.randint(0, 5)))
    else:
        names = ["action", "status", "hdr-set", "hdr-unset", "cache-ttl",
                 "vars", "body-stream", "x"]
        body = b"".join(_enc(r.choice(names), _val(r, 0))
                        for _ in range(r.randint(0, 6)))
        if mode == VALUE:
            body = body[1 + body[0]:] if body else b""
    if r.random() < 0.3 and body:
        b = bytearray(body)
        for _ in range(r.randint(1, 3)):
            b[r.randrange(len(b))] = r.randint(0, 255)
        body = bytes(b)
    if r.random() < 0.15:
        body = body[:r.randint(0, len(body))]
    return bytes([mode]) + body


def main():
    def judge(got):
        def check(raw, out):
            want = oracle(raw)
            return want is not None, want is None or out == want, want
        return check, "with an expected result"
    return fz_diff.main("xnap", seeds, lambda r: [random_input(r)], judge)


if __name__ == "__main__":
    sys.exit(main())
