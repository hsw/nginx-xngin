#!/usr/bin/env python3
"""JA4T seed corpus and differential: module parser vs test/harness/ja4t.py.

  ja4t_diff.py --write-corpus DIR
      write the named seeds (the committed seeds/ja4t is this output)

  ja4t_diff.py FUZZ_BIN [--corpus DIR]... [--random N] [--seed S]
      run every corpus file plus N generated packets through the fuzz
      binary in print mode (XNGIN_FUZZ_PRINT=1) and through the oracle,
      and fail on any input where the two disagree (a declined packet
      is NONE on both sides)
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "harness"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ja4t  # noqa: E402
import fz_diff  # noqa: E402

HOP, ROUTING, FRAG, AH, DSTOPTS = 0, 43, 44, 51, 60

# Linux SYN options: MSS 1460, SACK-permitted, timestamps, NOP, wscale 7
LINUX = ja4t.mk_tcp_options((2, b"\x05\xb4"), (4, b""),
                            (8, b"\x00" * 8), 1, (3, b"\x07"))
# Windows: MSS, NOP, wscale 8, NOP, NOP, SACK-permitted
WINDOWS = ja4t.mk_tcp_options((2, b"\x05\xb4"), 1, (3, b"\x08"), 1, 1,
                              (4, b""))


def ext(kind, nxt, size=None, fill=b"\x00"):
    """one IPv6 extension header naming `nxt` as the next header.

    `size` is the header's length byte (hop/routing/dstopts: (n+1)*8,
    AH: (n+2)*4); the fragment header is always 8 bytes."""
    if kind == FRAG:
        return bytes([nxt, 0]) + fill * 6
    n = size or 0
    total = (n + 2) * 4 if kind == AH else (n + 1) * 8
    return bytes([nxt, n]) + fill * (total - 2)


def chain(kinds, sizes=None):
    """extension blob for `kinds` (outermost first) ending in TCP, and
    the fixed header's next-header byte."""
    sizes = sizes or [0] * len(kinds)
    blob, nxt = b"", ja4t.IPPROTO_TCP
    for kind, size in reversed(list(zip(kinds, sizes))):
        blob = ext(kind, nxt, size) + blob
        nxt = kind
    return blob, nxt


def v6(options=LINUX, kinds=(), sizes=None, win=64800):
    blob, first = chain(list(kinds), sizes)
    return ja4t.mk_syn(win=win, options=options, v6=True, ext_headers=blob,
                       first_nxt=first)


def v4_ihl(ihl, options=LINUX):
    """IPv4 SYN with IHL `ihl`: (ihl - 5) * 4 bytes of IP options."""
    p = ja4t.mk_syn(options=options)
    ipopt = b"\x01" * max(0, (ihl - 5) * 4)
    return bytes([0x40 | ihl]) + p[1:20] + ipopt + p[20:]


def tcp_doff(pkt, ip_len, doff):
    """overwrite the TCP data offset of a packet whose IP part is
    `ip_len` bytes."""
    b = bytearray(pkt)
    b[ip_len + 12] = (doff << 4) | (b[ip_len + 12] & 0x0F)
    return bytes(b)


def seeds():
    """named, deterministic seeds: one per parser branch or edge."""
    opt = ja4t.mk_tcp_options
    s = {}

    # IPv4
    s["v4-linux"] = ja4t.mk_syn(win=64240, options=LINUX)
    s["v4-windows"] = ja4t.mk_syn(win=64240, options=WINDOWS)
    s["v4-no-options"] = ja4t.mk_syn(win=1024)
    s["v4-ihl6"] = v4_ihl(6)
    s["v4-ihl15"] = v4_ihl(15)
    s["v4-ihl4"] = v4_ihl(4)
    s["v4-ihl15-short"] = v4_ihl(15)[:70]
    s["v4-tcp-truncated"] = ja4t.mk_syn()[:30]
    s["v4-doff4"] = tcp_doff(ja4t.mk_syn(options=LINUX), 20, 4)
    s["v4-doff-past-end"] = tcp_doff(ja4t.mk_syn(options=LINUX), 20, 15)
    s["v4-eol-then-mss"] = ja4t.mk_syn(options=opt(
        1, 0, (2, b"\x05\xb4"), (3, b"\x07")))
    s["v4-40-nops"] = ja4t.mk_syn(options=b"\x01" * 40)
    s["v4-40-eols"] = ja4t.mk_syn(options=b"\x00" * 40)
    s["v4-optlen0"] = ja4t.mk_syn(options=b"\x02\x00\x05\xb4")
    s["v4-optlen1"] = ja4t.mk_syn(options=b"\x1e\x01\x01\x01")
    s["v4-optlen-past-end"] = ja4t.mk_syn(options=b"\x01\x01\x01\x08\x0a")
    s["v4-kind-at-end"] = ja4t.mk_syn(options=b"\x01\x01\x01\x02")
    s["v4-mss-len3"] = ja4t.mk_syn(options=b"\x02\x03\x05\x01")
    s["v4-mss-zero"] = ja4t.mk_syn(options=opt((2, b"\x00\x00")))
    s["v4-mss-max"] = ja4t.mk_syn(options=opt((2, b"\xff\xff")))
    s["v4-wscale-zero"] = ja4t.mk_syn(options=opt((3, b"\x00"), 1))
    s["v4-wscale-len4"] = ja4t.mk_syn(options=b"\x03\x04\x07\x00")
    s["v4-unknown-kinds"] = ja4t.mk_syn(options=opt(
        (30, b"\x00" * 10), (34, b""), (253, b"\xab\xcd"), (255, b"")))
    s["v4-win0"] = ja4t.mk_syn(win=0, options=LINUX)
    s["v4-20-bytes"] = ja4t.mk_syn()[:20]

    # IPv6, TCP right after the fixed header
    s["v6-linux"] = v6()
    s["v6-no-options"] = v6(options=b"")
    s["v6-40"] = v6()[:40]
    s["v6-50"] = v6()[:50]
    s["v6-59"] = v6()[:59]
    s["v6-39"] = v6()[:39]

    # IPv6 extension headers
    s["v6-hop"] = v6(kinds=[HOP])
    s["v6-routing"] = v6(kinds=[ROUTING], sizes=[2])
    s["v6-dstopts"] = v6(kinds=[DSTOPTS], sizes=[1])
    s["v6-frag"] = v6(kinds=[FRAG])
    s["v6-ah"] = v6(kinds=[AH], sizes=[4])
    s["v6-ah-len0"] = v6(kinds=[AH], sizes=[0])
    s["v6-chain"] = v6(kinds=[HOP, DSTOPTS, ROUTING, FRAG, AH, DSTOPTS],
                       sizes=[0, 1, 2, 0, 1, 0])
    s["v6-chain-20-hop"] = v6(kinds=[HOP] * 20)
    s["v6-ext-len255"] = v6(kinds=[HOP], sizes=[255])
    s["v6-ext-len255-cut"] = v6(kinds=[HOP], sizes=[255])[:200]
    s["v6-ext-past-end"] = v6(kinds=[ROUTING], sizes=[3])[:40 + 16]
    s["v6-ext-hdr-cut"] = v6(kinds=[HOP, DSTOPTS])[:49]
    s["v6-ext-then-short-tcp"] = v6(kinds=[FRAG])[:48 + 19]
    s["v6-ext-then-doff15"] = tcp_doff(v6(kinds=[DSTOPTS]), 48, 15)
    s["v6-hop-41"] = v6(kinds=[HOP])[:41]
    s["v6-frag-then-udp"] = ja4t.mk_syn(v6=True, ext_headers=ext(FRAG, 17),
                                        first_nxt=FRAG)
    s["v6-no-next-header"] = ja4t.mk_syn(v6=True, first_nxt=59)
    s["v6-udp"] = ja4t.mk_syn(v6=True, first_nxt=17)
    s["v6-esp"] = ja4t.mk_syn(v6=True, ext_headers=ext(HOP, 6),
                              first_nxt=50)

    # neither IPv4 nor IPv6, too short
    s["v5"] = bytes([0x55]) + ja4t.mk_syn()[1:]
    s["v0"] = bytes([0x05]) + ja4t.mk_syn()[1:]
    s["empty"] = b""
    s["19-bytes"] = ja4t.mk_syn()[:19]
    return s


def _options(r):
    o = b""
    for _ in range(r.randint(0, 14)):
        k = r.choice([0, 1, 1, 2, 3, 4, 8, 30, 34, 253, r.randint(5, 255)])
        if k in (0, 1):
            o += bytes([k])
            continue
        ln = {2: 4, 3: 3, 4: 2, 8: 10}.get(k, r.randint(2, 12))
        if r.random() < 0.1:
            ln = r.choice([0, 1, 2, 3, 40, 255])
        o += bytes([k, ln]) + r.randbytes(max(0, ln - 2))
    if r.random() < 0.7:
        o = o[:40]
    if r.random() < 0.8:
        o += b"\x01" * ((-len(o)) % 4)
    return o


def _tcp(r, o):
    if r.random() < 0.9:
        doff = min(15, (20 + len(o) + 3) // 4)
    else:
        doff = r.randint(0, 15)
    return struct.pack(">HHIIBBHHH", r.randint(1, 65535), 443, 0, 0,
                       doff << 4, 0x02, r.randint(0, 65535), 0, 0) + o


def random_pkt(r):
    """a mostly well-formed SYN with random options, IP options and
    extension-header chains, sometimes cut short."""
    t = _tcp(r, _options(r))
    if r.random() < 0.5:
        ihl = 5 if r.random() < 0.8 else r.randint(0, 15)
        ipopt = b"\x01" * ((ihl - 5) * 4) if ihl > 5 else b""
        p = (bytes([0x40 | ihl]) + r.randbytes(8) + bytes([6])
             + r.randbytes(10) + ipopt + t)
    else:
        blob, nxt = b"", ja4t.IPPROTO_TCP
        for _ in range(r.choice([0, 0, 1, 2, 3, 6])):
            kind = r.choice([HOP, ROUTING, DSTOPTS, FRAG, AH,
                             r.randint(0, 255)])
            if kind in (HOP, ROUTING, DSTOPTS, AH):
                n = r.randint(0, 4) if r.random() < 0.95 else 255
                total = (n + 2) * 4 if kind == AH else (n + 1) * 8
                body = bytes([nxt, n]) + r.randbytes(total - 2)
            else:
                body = bytes([nxt, 0]) + r.randbytes(6)
            blob, nxt = body + blob, kind
        p = (bytes([0x60]) + r.randbytes(5) + bytes([nxt, 64])
             + r.randbytes(32) + blob + t)
    if r.random() < 0.15:
        p = p[:r.randint(0, len(p))]
    return p


def oracle(data):
    try:
        out = ja4t.compute_ja4t(data)
    except Exception as e:  # an oracle crash is a divergence too
        return "ERR " + type(e).__name__
    return "NONE" if out is None else out


def main():
    def judge(got):
        def check(raw, out):
            want = oracle(raw)
            return want != "NONE", out == want, want
        return check, "fingerprinted"
    return fz_diff.main("ja4t", seeds, lambda r: [random_pkt(r)], judge)


if __name__ == "__main__":
    sys.exit(main())
