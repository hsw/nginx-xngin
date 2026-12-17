#!/usr/bin/env python3
"""h2/h3 fingerprint seed corpus and differential: module HPACK, QPACK,
h2/h3 stream walks and Huffman lengths vs test/harness/h2fp.py and
fp_oracle.py.

  h2fp_diff.py --write-corpus DIR
      write the named seeds (the committed seeds/h2fp is this output)

  h2fp_diff.py FUZZ_BIN [--corpus DIR]... [--random N] [--seed S]
      run every corpus file plus N generated inputs of each mode through
      the fuzz binary in print mode (XNGIN_FUZZ_PRINT=1) and fail on any
      disagreement with the expected output.

Expected outputs come from two places: a generated input (seed or
random) carries the fingerprint the generator built it for (h2 streams,
h3 streams, HPACK blocks); a QPACK field section or a Huffman string is
parsed by fp_oracle.py, whatever its origin, when the oracle reads it.
Other inputs (the encoder round trip, fuzzer finds) are checked by the
harness alone.  Input layout: fuzz_h2fp.c.
"""

import os
import random
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "harness"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fp_oracle  # noqa: E402
import h2fp  # noqa: E402
import fz_diff  # noqa: E402

H2, H3, HPACK, QPACK, RT, HUFF = range(6)
M64 = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
ORD_MAX = 64            # letters the module's order buffer holds

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "conformance", "vectors.json")

qv = fp_oracle.enc_qvarint
pint = fp_oracle.enc_pfx_int
pstr = fp_oracle.enc_string


# ---------- HPACK field lines: (bytes, letter, dynamic-table effect) ----

HP_PSEUDO = {1: "a", 2: "m", 3: "m", 4: "p", 5: "p", 6: "s", 7: "s"}
NAMES = [b":authority", b":method", b":path", b":scheme", b":status",
         b"host", b"", b"x-a", b":path ", b"user-agent"]
NAME_LETTER = {b":authority": "a", b":method": "m", b":path": "p",
               b":scheme": "s"}


class Hpack:
    """HPACK block builder that tracks the pseudo-header order the
    module reads: static pseudo entries, plain literal names, and the
    names of dynamic-table entries"""

    def __init__(self):
        self.out = b""
        self.order = []
        self.dyn = []           # letter per entry, newest first

    def _letter(self, ch):
        if ch:
            self.order.append(ch)

    def _dyn(self, idx):
        d = idx - 62
        return self.dyn[d] if d < len(self.dyn) else None

    def indexed(self, idx):
        self.out += pint(idx, 7, 0x80)
        self._letter(HP_PSEUDO.get(idx) if idx <= 61 else self._dyn(idx))

    def literal(self, kind, idx=0, name=b"", huff=False, value=b"",
                vhuff=False):
        """kind 'inc' (indexed into the table), 'without', 'never'"""
        flags, pfx = {"inc": (0x40, 6), "without": (0, 4),
                      "never": (0x10, 4)}[kind]
        self.out += pint(idx, pfx, flags)
        if idx == 0:
            self.out += pstr(name, 7, huff)
            ch = None if huff else NAME_LETTER.get(name)
        elif idx <= 61:
            ch = HP_PSEUDO.get(idx)
        else:
            ch = self._dyn(idx)
        self._letter(ch)
        if kind == "inc":
            self.dyn = ([ch] + self.dyn)[:64]
        self.out += pstr(value, 7, vhuff)

    def size_update(self, v):
        self.out += pint(v, 5, 0x20)
        if v == 0:
            self.dyn = []

    def expect(self):
        return ",".join(self.order[:ORD_MAX])


def random_hpack(r, lines=None):
    h = Hpack()
    for _ in range(r.randint(0, 14) if lines is None else lines):
        k = r.random()
        if k < 0.3:
            h.indexed(r.choice([1, 2, 3, 4, 5, 6, 7, r.randint(8, 61)]))
        elif k < 0.4:
            h.indexed(62 + r.randint(0, len(h.dyn) + 2))
        elif k < 0.85:
            idx = r.choice([0, 0, r.randint(1, 7), r.randint(8, 61),
                            62 + r.randint(0, len(h.dyn) + 1)])
            h.literal(r.choice(["inc", "inc", "without", "never"]), idx,
                      r.choice(NAMES), r.random() < 0.3,
                      r.randbytes(r.randint(0, 20)), r.random() < 0.5)
        else:
            h.size_update(r.choice([0, 4096, 0]))
    return h


# ---------- h2 conn bytes ----------

def h2_conn(settings=(), wu=None, prios=(), block=b"", split=(),
            padded=0, prio_flag=False, extra=b""):
    """preface, SETTINGS, optional WINDOW_UPDATE, PRIORITY frames and
    `extra` frames, then HEADERS (+ CONTINUATION at the `split`
    offsets)"""
    out = h2fp.PREFACE + h2fp.settings_frame(list(settings)) + extra
    if wu is not None:
        out += h2fp.window_update(0, wu)
    for sid, ex, dep, w in prios:
        out += h2fp.priority_frame(sid, ex, dep, w)
    cuts = [0] + list(split) + [len(block)]
    frags = [block[a:b] for a, b in zip(cuts, cuts[1:])]
    first = frags[0]
    flags = 0x4 if len(frags) == 1 else 0
    if prio_flag:
        flags |= 0x20
        first = struct.pack(">IB", 0, 15) + first
    if padded:
        flags |= 0x8
        first = bytes([padded]) + first + bytes(padded)
    out += h2fp.frame(h2fp.HEADERS, flags, 1, first)
    for i, f in enumerate(frags[1:]):
        out += h2fp.frame(h2fp.CONTINUATION,
                          0x4 if i == len(frags) - 2 else 0, 1, f)
    return out


def h2_input(conn, chunk=0):
    return bytes([H2, chunk]) + conn


def h2_expect(settings, wu, prios, order):
    return h2fp.akamai_fp(list(settings), wu or 0, list(prios), order) + " 0"


def random_h2(r):
    settings = [(r.choice([1, 2, 3, 4, 5, 6, 8, 9, 0x0a0a, 0x1a2a,
                           r.randint(0, 0xffff)]), r.randint(0, 1 << 32 - 1))
                for _ in range(r.randint(0, 8))]
    wu = r.choice([None, r.randint(1, (1 << 31) - 1)])
    prios = [(r.randint(1, 99) * 2 + 1, r.random() < 0.5,
              r.randint(0, 99), r.randint(1, 256))
             for _ in range(r.randint(0, 4))]
    h = random_hpack(r)
    block = h.out
    split = sorted(r.sample(range(1, len(block)), min(len(block) - 1,
                                                      r.randint(0, 3)))) \
        if len(block) > 1 and r.random() < 0.3 else ()
    extra = b""
    if r.random() < 0.3:
        extra += r.choice([h2fp.settings_frame([], ack=True),
                           h2fp.frame(h2fp.PING, 0, 0, bytes(8)),
                           h2fp.window_update(3, 100),
                           h2fp.frame(0xfa, 0, 0, b"grease")])
    conn = h2_conn(settings, wu, prios, block, split,
                   padded=r.choice([0, 0, 0, 5]),
                   prio_flag=r.random() < 0.2, extra=extra)
    chunk = r.choice([0, 0, r.randint(1, 255)])
    return h2_input(conn, chunk), h2_expect(settings, wu, prios,
                                            h.expect())


# ---------- h3 streams ----------

def h3_frame(ftype, payload):
    return qv(ftype) + qv(len(payload)) + payload


def h3_settings(pairs):
    return h3_frame(0x04, b"".join(qv(i) + qv(v) for i, v in pairs))


def h3_input(a, b, req, flags=0):
    return (bytes([H3, flags]) + struct.pack(">H", len(a)) + a
            + bytes([len(b)]) + b + req)


def h3_list(ids):
    return ",".join("GREASE" if fp_oracle.h3_is_grease(i) else str(i)
                    for i in ids)


class Qpack:
    """QPACK field section builder; fp_oracle parses the result"""

    def __init__(self, ric=0, sign=False, delta=0):
        self.out = pint(ric, 8) + pint(delta, 7, 0x80 if sign else 0)

    def line(self, r):
        k = r.random()
        if k < 0.3:
            self.out += pint(r.choice([0, 1, 15, 17, 21, 22, 23,
                                       r.randint(0, 98)]), 6, 0xc0)
        elif k < 0.4:
            self.out += pint(r.randint(0, 300), 6, 0x80)
        elif k < 0.65:
            static = r.random() < 0.7
            self.out += pint(r.choice([0, 1, 17, 23, r.randint(0, 98)]), 4,
                             0x40 | (0x10 if static else 0))
            self.out += pstr(r.randbytes(r.randint(0, 16)), 7,
                             r.random() < 0.5)
        elif k < 0.85:
            name = r.choice(NAMES)
            nh = r.random() < 0.3
            wire = fp_oracle.huffman_encode(name) if nh else name
            self.out += pint(len(wire), 3, 0x20 | (0x08 if nh else 0)) + wire
            self.out += pstr(r.randbytes(r.randint(0, 16)), 7,
                             r.random() < 0.5)
        elif k < 0.92:
            self.out += pint(r.randint(0, 40), 4, 0x10)
        else:
            self.out += pint(r.randint(0, 40), 3, 0)
            self.out += pstr(r.randbytes(r.randint(0, 8)), 7,
                             r.random() < 0.5)


def random_qpack(r):
    q = Qpack(r.choice([0, 0, r.randint(1, 500)]), r.random() < 0.3,
              r.choice([0, r.randint(0, 200)]))
    for _ in range(r.randint(0, 14)):
        q.line(r)
    return q.out


def qpack_expect(section, trunc=False):
    """the module's "|||<qpack>|<order>|<huff>" for a field section, or
    None when fp_oracle does not read it.  Integers compare modulo 2^64
    as the module stores them, its Base offset saturates at int64."""
    try:
        p = parse_qpack(section)
    except ValueError:
        return None
    base = max(min(p[1], I64_MAX), -I64_MAX - 1)
    q = "u" if trunc else "%d:%d:%d:%d:%d:%d:%d:%d" % ((p[0], base) + p[2:8])
    order = ",".join(p[8].split(",")[:ORD_MAX]) if p[8] else ""
    return "|||%s|%s|%s" % (q, order, "u" if trunc else p[9])


def parse_qpack(section):
    real = fp_oracle.pfx_int

    def pfx_int64(buf, pos, pfx):
        v, pos = real(buf, pos, pfx)
        return v & M64, pos

    fp_oracle.pfx_int = pfx_int64
    try:
        return fp_oracle.parse_qpack_field_section(section)
    finally:
        fp_oracle.pfx_int = real


def h3_expect(streams, order):
    """the module's aggregate after feeding `streams` (A, B, request:
    lists of (type, payload) frames after an optional uni type) in
    `order`: "<fp> 0", or "NONE 0" when it never completes"""
    agg = {"set": None, "ctrl": [], "uni": [], "q": None, "done": False}
    for i in order:
        typ, frames = streams[i]
        if agg["done"] or (i == 2 and agg["q"] is not None):
            continue
        if i != 2:
            agg["uni"].append(typ)
            if typ != 0:
                continue
        for ft, payload in frames:
            if i != 2:
                if ft == 4 and agg["set"] is None:
                    pairs, pos = [], 0
                    while pos < len(payload):
                        a, pos = fp_oracle.qvarint(payload, pos)
                        b, pos = fp_oracle.qvarint(payload, pos)
                        pairs.append((a, b))
                    agg["set"] = fp_oracle.h3_settings_list(pairs)
                if agg["set"] is not None and ft != 4:
                    agg["ctrl"].append(ft)
            elif ft == 1 and agg["q"] is None:
                agg["q"] = qpack_expect(payload)
            if agg["set"] is not None and agg["q"] is not None:
                agg["done"] = True
                break
            if i == 2 and ft == 1:
                break
    if not agg["done"]:
        return "NONE 0"
    q = agg["q"][3:]                    # drop the empty settings parts
    return "%s|%s|%s|%s 0" % (agg["set"], h3_list(agg["ctrl"]),
                              h3_list(agg["uni"]), q)


def h3_streams_bytes(streams):
    out = []
    for i, (typ, frames) in enumerate(streams):
        b = b"" if i == 2 else qv(typ)
        out.append(b + b"".join(h3_frame(t, p) for t, p in frames))
    return out


def random_h3(r):
    pairs = [(r.choice([1, 6, 7, 8, 0x33, 0x21 + 0x1f * r.randint(0, 9),
                        r.randint(0, 1 << 20)]), r.randint(0, 1 << 30))
             for _ in range(r.randint(0, 6))]
    ctrl = [(4, b"".join(qv(i) + qv(v) for i, v in pairs))]
    for _ in range(r.randint(0, 3)):
        ctrl.append((r.choice([7, 0x0d, 0x21 + 0x1f * r.randint(0, 5), 4]),
                     r.randbytes(r.randint(0, 6))))
    a = (0, ctrl)
    b = (r.choice([2, 3, 1, 0x21 + 0x1f * r.randint(0, 5)]),
         [(r.randint(0, 9), r.randbytes(r.randint(0, 5)))])
    req = []
    if r.random() < 0.2:
        req.append((0x21 + 0x1f * r.randint(0, 5), r.randbytes(3)))
    req.append((1, random_qpack(r)))
    streams = [a, b, (None, req)]
    flags = r.randint(0, 3) | (r.choice([0, 0, r.randint(1, 63)]) << 2)
    order = [1, 0] if flags & 2 else [0, 1]
    order = [2] + order if flags & 1 else order + [2]
    sa, sb, sr = h3_streams_bytes(streams)
    return h3_input(sa, sb, sr, flags), h3_expect(streams, order)


# ---------- Huffman ----------

def huff_expect(data):
    try:
        dec = str(fp_oracle.huffman_decode_len(data))
    except ValueError:
        dec = "ERR"
    return "%s %d" % (dec, fp_oracle.huffman_encode_len(data))


def random_huff(r):
    if r.random() < 0.6:
        s = fp_oracle.huffman_encode(r.randbytes(r.randint(0, 40)))
        if s and r.random() < 0.3:
            b = bytearray(s)
            b[r.randrange(len(b))] ^= 1 << r.randint(0, 7)
            s = bytes(b)
        if s and r.random() < 0.2:
            s = s[:-1] if r.random() < 0.5 else s + b"\xff"
    else:
        s = r.randbytes(r.randint(0, 12))
    return bytes([HUFF]) + s


# ---------- expected output of any input ----------

def expect(data, known):
    """expected print-mode result, or None when only the harness checks
    the input"""
    if data in known:
        return known[data]
    if not data:
        return None
    mode = data[0] % 6
    if mode == QPACK and len(data) >= 2:
        return qpack_expect(data[2:], data[1] & 1)
    if mode == HUFF:
        return huff_expect(data[1:])
    return None


# ---------- seeds ----------

def vectors():
    import json
    with open(VECTORS) as f:
        return json.load(f)["fp"]


def seeds():
    """named, deterministic seeds: {name: input}"""
    return {n: d for n, (d, _) in seed_cases().items()}


def seed_cases():
    """the seeds with their results: {name: (input, expected or None)}"""
    s = {}

    def hp(*ops):
        h = Hpack()
        for op, *args in ops:
            getattr(h, op)(*args)
        return h

    # h2 conns
    chrome = [(1, 65536), (2, 0), (4, 6291456), (6, 262144)]
    blk = hp(("indexed", 2), ("literal", "inc", 1, b"", False, b"a.test"),
             ("indexed", 7), ("indexed", 4))
    s["h2-chrome"] = (h2_input(h2_conn(chrome, 15663105, (), blk.out)),
                      h2_expect(chrome, 15663105, (), blk.expect()))
    ff = [(1, 65536), (4, 131072), (5, 16384)]
    prios = [(3, False, 0, 201), (5, False, 0, 101), (7, False, 0, 1),
             (9, False, 7, 1), (11, False, 3, 1)]
    blk = hp(("indexed", 2), ("indexed", 4),
             ("literal", "inc", 1, b"", False, b"a.test", True),
             ("indexed", 7))
    s["h2-firefox"] = (h2_input(h2_conn(ff, 12517377, prios, blk.out)),
                       h2_expect(ff, 12517377, prios, blk.expect()))
    gs = [(0x0a0a, 1), (1, 4096), (0x1a2a, 7)]
    s["h2-grease-settings"] = (h2_input(h2_conn(gs, None, (), blk.out)),
                               h2_expect(gs, None, (), blk.expect()))
    s["h2-continuation"] = (
        h2_input(h2_conn(ff, 1, (), blk.out, split=(1, 4))),
        h2_expect(ff, 1, (), blk.expect()))
    s["h2-padded-prio-flag"] = (
        h2_input(h2_conn(ff, None, (), blk.out, padded=9, prio_flag=True)),
        h2_expect(ff, None, (), blk.expect()))
    s["h2-one-byte-reads"] = (h2_input(h2_conn(chrome, 7, prios, blk.out),
                                       61),
                              h2_expect(chrome, 7, prios, blk.expect()))
    s["h2-odd-reads"] = (h2_input(h2_conn(chrome, 7, prios, blk.out), 7),
                         h2_expect(chrome, 7, prios, blk.expect()))
    dyn = hp(("literal", "inc", 0, b":path", False, b"/x"),
             ("literal", "inc", 0, b":method", True, b"GET"),
             ("indexed", 63), ("indexed", 62), ("size_update", 0),
             ("indexed", 62), ("literal", "never", 0, b":scheme", False,
                               b"https"),
             ("literal", "without", 1, b"", False, b"h"))
    s["h2-dyn-table"] = (h2_input(h2_conn(chrome, None, (), dyn.out)),
                         h2_expect(chrome, None, (), dyn.expect()))
    s["h2-settings-ack-first"] = (
        h2_input(h2fp.PREFACE + h2fp.settings_frame([], ack=True)
                 + h2_conn(chrome, None, (), blk.out)[24:]),
        h2_expect(chrome, None, (), blk.expect()))
    many = [(i, i) for i in range(1, 41)]
    s["h2-settings-40"] = (h2_input(h2_conn(many, None, (), blk.out)),
                           h2_expect(many[:32], None, (), blk.expect()))
    s["h2-bad-preface"] = (h2_input(b"PRI * HTTP/1.1\r\n" + bytes(40)),
                           "NONE 0")
    s["h2-preface-only"] = (h2_input(h2fp.PREFACE), "NONE 0")
    s["h2-no-end-headers"] = (
        h2_input(h2fp.PREFACE + h2fp.settings_frame(chrome)
                 + h2fp.frame(h2fp.HEADERS, 0, 1, blk.out)), "NONE 0")
    s["h2-frame-over-window"] = (
        h2_input(h2fp.PREFACE + h2fp.settings_frame(chrome)
                 + (9000).to_bytes(3, "big") + b"\x00\x00\x00\x00\x00\x01"),
        "NONE 1")
    s["h2-bytes-over-window"] = (
        h2_input(h2fp.PREFACE
                 + b"".join(h2fp.frame(h2fp.PING, 0, 0, bytes(8))
                            for _ in range(500))), "NONE 1")
    s["h2-headers-pad-over"] = (
        h2_input(h2fp.PREFACE + h2fp.settings_frame(chrome)
                 + h2fp.frame(h2fp.HEADERS, 0xc, 1, b"\x09\x82\x84")),
        h2_expect(chrome, None, (), ""))
    # a zero-length frame ending the read completes there (the h2 walk
    # once waited for more bytes)
    s["h2-empty-headers-last"] = (
        h2_input(h2fp.PREFACE + h2fp.settings_frame(chrome)
                 + h2fp.frame(h2fp.HEADERS, 0x4, 1)),
        h2_expect(chrome, None, (), ""))
    s["h2-empty-settings-headers"] = (
        h2_input(h2fp.PREFACE + h2fp.settings_frame([])
                 + h2fp.frame(h2fp.HEADERS, 0x4, 1, blk.out)
                 + h2fp.frame(h2fp.HEADERS, 0x4, 3)),
        h2_expect([], None, (), blk.expect()))
    s["h2-truncated-frame"] = (h2_input(h2_conn(chrome, 7, (), blk.out)[:60]),
                               "NONE 0")

    # h3 streams (A, B, request)
    ctrl = (0, [(4, b"".join(qv(i) + qv(v) for i, v in
                             [(1, 65536), (6, 262144), (0x21 + 0x1f * 3, 5),
                              (0x33, 1)]))])
    sec = Qpack()
    sec.out += (pint(17, 6, 0xc0) + pint(23, 6, 0xc0)
                + pint(0, 4, 0x50) + pstr(b"a.test", 7, True)
                + pint(1, 6, 0xc0))
    req = (None, [(1, sec.out)])
    enc = (2, [(0x3f, b"")])
    for name, st, flags in [
            ("h3-chrome", [ctrl, enc, req], 0),
            ("h3-request-first", [ctrl, enc, req], 1),
            ("h3-uni-b-first", [ctrl, enc, req], 2),
            ("h3-grease-uni", [ctrl, (0x21 + 0x1f * 7, []), req], 2),
            ("h3-ctrl-frames", [(0, ctrl[1] + [(7, b"\x00"),
                                               (0x21 + 0x1f, b"xy"),
                                               (4, b"")]), enc, req], 0),
            ("h3-small-reads", [ctrl, enc, req], 61 << 2),
            ("h3-no-settings", [(0, [(7, b"\x00")]), enc, req], 0),
            ("h3-grease-then-headers", [ctrl, enc,
                                        (None, [(0x21, b"zz")] + req[1])],
             0)]:
        order = [1, 0] if flags & 2 else [0, 1]
        order = [2] + order if flags & 1 else order + [2]
        a, b, r_ = h3_streams_bytes(st)
        s[name] = (h3_input(a, b, r_, flags), h3_expect(st, order))
    a, b, r_ = h3_streams_bytes([ctrl, enc, req])
    s["h3-oversize-settings"] = (
        h3_input(qv(0) + qv(4) + qv(3000) + bytes(100), b, r_), "NONE 1")
    big = sec.out + pint(5, 4, 0x50) + pstr(bytes(3000), 7, False)
    s["h3-oversize-headers"] = (
        h3_input(a, b, h3_frame(1, big)), None)
    s["h3-truncated-type"] = (h3_input(b"\x40", b, r_), None)
    s["h3-empty"] = (bytes([H3]), "NONE 0")
    for v in vectors():
        if v["kind"] == "h3-settings":
            # vector: control stream type + SETTINGS frame
            s["h3-vec-" + v["name"][3:]] = (
                h3_input(bytes.fromhex(v["hex"]), b, r_),
                "%s||0,2|%s 0" % (v["expect"], qpack_expect(sec.out)[3:]))

    # HPACK blocks
    for order in ["masp", "mpas", "a", "", "spam"]:
        h = Hpack()
        for ch in order:
            h.indexed({"m": 2, "a": 1, "s": 7, "p": 4}[ch])
        h.literal("inc", 0, b"x-extra", False, b"1")
        s["hpack-" + (order or "empty")] = (bytes([HPACK]) + h.out,
                                            h.expect() or "-")
    s["hpack-dyn"] = (bytes([HPACK]) + dyn.out, dyn.expect())
    s["hpack-huffman-name"] = (
        bytes([HPACK]) + hp(("literal", "inc", 0, b":path", True, b"/"),
                            ("indexed", 62)).out, "-")
    s["hpack-int-overlong"] = (bytes([HPACK, 0xff]) + b"\xff" * 12, "-")
    s["hpack-int-max"] = (bytes([HPACK, 0xff]) + b"\xff" * 9 + b"\x01", "-")
    s["hpack-dyn-65"] = (
        bytes([HPACK]) + hp(*([("literal", "inc", 0, b":path", False, b"")]
                              + [("literal", "inc", 0, b"x", False, b"")]
                              * 64 + [("indexed", 62 + 64),
                                      ("indexed", 62 + 63)])).out,
        "p")
    many = Hpack()
    for _ in range(70):
        many.indexed(2)
    s["hpack-70-letters"] = (bytes([HPACK]) + many.out, many.expect())
    s["hpack-literal-cut"] = (bytes([HPACK]) + blk.out[:5], None)

    # QPACK field sections (vectors.json, then edges)
    for v in vectors():
        if v["kind"] == "qpack":
            data = bytes([QPACK, int(v.get("truncated", False))]) \
                + bytes.fromhex(v["hex"])
            s["qpack-vec-" + v["name"][6:]] = (data, None)
    s["qpack-empty"] = (bytes([QPACK, 0]), None)
    s["qpack-prefix-only"] = (bytes([QPACK, 0, 0x00]), None)
    s["qpack-ric-overlong"] = (bytes([QPACK, 0, 0xff]) + b"\xff" * 11, None)
    s["qpack-ric-max"] = (bytes([QPACK, 0, 0xff]) + b"\xff" * 9
                          + b"\x01\x00", None)
    s["qpack-base-min"] = (bytes([QPACK, 0, 0x00, 0xff]) + b"\xff" * 8
                           + b"\x7f", None)
    s["qpack-literal-names"] = (
        bytes([QPACK, 0, 0, 0]) + b"".join(
            pint(len(n), 3, 0x20) + n + pstr(b"v", 7, False)
            for n in [b":method", b":scheme", b":authority", b":path"]),
        None)
    s["qpack-huffman-bad"] = (bytes([QPACK, 0, 0, 0, 0x51, 0x81, 0x00]),
                              None)
    s["qpack-value-cut"] = (bytes([QPACK, 0, 0, 0, 0x51, 0x05, 0x61]), None)
    s["qpack-post-base"] = (bytes([QPACK, 0, 3, 0x81, 0x10, 0x08, 0x01,
                                   0x61]), None)

    # encoder round trip (the harness checks these)
    r = random.Random(17)
    for i in range(6):
        s["rt-hpack-%d" % i] = (bytes([RT, 0]) + r.randbytes(200), None)
        s["rt-qpack-%d" % i] = (bytes([RT, 1]) + r.randbytes(200), None)
    s["rt-hpack-pseudo"] = (bytes([RT, 0]) + bytes([0, 0, 0, 1, 0, 3, 0, 5]),
                            None)
    s["rt-qpack-pseudo"] = (bytes([RT, 1, 0, 0, 0]) + bytes([0, 17, 0, 23,
                                                             0, 0, 0, 1]),
                            None)

    # Huffman strings
    for raw in [b"www.example.com", b"no-cache", b"custom-value", b"",
                bytes(range(256))]:
        s["huff-" + (raw[:12].decode("latin-1").replace("/", "_")
                     if raw[:1].isalpha() else "bytes-%d" % len(raw))] = (
            bytes([HUFF]) + fp_oracle.huffman_encode(raw), None)
    s["huff-eos"] = (bytes([HUFF]) + bytes.fromhex("3fffffff"), None)
    s["huff-pad-8"] = (bytes([HUFF]) + fp_oracle.huffman_encode(b"a")
                       + b"\xff", None)
    s["huff-pad-zero"] = (bytes([HUFF, 0x00]), None)
    s["huff-long-code"] = (bytes([HUFF]) + fp_oracle.huffman_encode(
        b"\x00\x0a\xff\x80"), None)

    # fill in what the oracles say for the rest
    return {n: (d, e if e is not None else expect(d, {}))
            for n, (d, e) in s.items()}


GEN = {H2: random_h2, H3: random_h3,
       HPACK: lambda r: (lambda h: (bytes([HPACK]) + h.out,
                                    h.expect() or "-"))(random_hpack(r)),
       QPACK: lambda r: (bytes([QPACK, 0]) + random_qpack(r), None),
       RT: lambda r: (bytes([RT, r.randint(0, 1)])
                      + r.randbytes(r.randint(0, 300)), None),
       HUFF: lambda r: (random_huff(r), None)}


def main():
    known = {d: e for d, e in seed_cases().values() if e is not None}

    def gen(r):
        out = []
        for g in GEN.values():
            data, want = g(r)
            if want is not None:
                known[data] = want
            out.append(data)
        return out

    def judge(got):
        def check(raw, out):
            want = expect(raw, known)
            if want is None:
                return False, out is not None, "a result"
            return True, out == want, want
        return check, "with an expected result"
    return fz_diff.main("h2fp", seeds, gen, judge)


if __name__ == "__main__":
    sys.exit(main())
