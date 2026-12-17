#!/usr/bin/env python3
"""JA4 seed corpus and differential: module ClientHello walks vs
test/harness/ja4.py (JA4, JA4one) and fp_oracle.py (quic-tps).

  ja4_diff.py --write-corpus DIR
      write the named seeds (the committed seeds/ja4 is this output)

  ja4_diff.py FUZZ_BIN [--corpus DIR]... [--random N] [--seed S]
      run every corpus file plus N generated ClientHellos through the
      fuzz binary in print mode (XNGIN_FUZZ_PRINT=1) and compare with
      the oracles on every well-formed ClientHello; a malformed one
      only has to come out NONE exactly when the module cannot read it
      (under 42 bytes or not a ClientHello).  The harness itself
      checks the shape of what it prints.

The oracles raise on lengths that do not add up, where the module
fingerprints whatever its bounded walk reads: well-formed here is a
handshake length that matches, an even cipher-suite length, and an
extension block that ends exactly at the end of the message.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "harness"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fp_oracle  # noqa: E402
import ja4  # noqa: E402
import fz_diff  # noqa: E402

SNI, SIGALGS, ALPN, SUPVERS = 0x0000, 0x000d, 0x0010, 0x002b
PAD, PSK, KEYSHARE, QUIC_TP = 0x0015, 0x0029, 0x0033, 0x0039
ECH, ALPS = 0xfe0d, 0x44cd
GREASE = [0x0a0a + 0x1010 * i for i in range(16)]
TPS_CAP = 512   # XNAP_QUIC_TPS_CAP

u16s = ja4.u16s


def sni(host=b"example.com"):
    entry = b"\x00" + struct.pack(">H", len(host)) + host
    return struct.pack(">H", len(entry)) + entry


def alpn(*protos):
    lst = b"".join(bytes([len(p)]) + p for p in protos)
    return struct.pack(">H", len(lst)) + lst


def supvers(*vers):
    return bytes([2 * len(vers)]) + u16s(*vers)


def sigalgs(*algs):
    return struct.pack(">H", 2 * len(algs)) + u16s(*algs)


def tps(*params):
    return b"".join(fp_oracle.enc_tp(i, v) for i, v in params)


def ch(ciphers, exts, ver=0x0303, sid=b"", comp=b"\x00"):
    """build_ch with a session id and a compression list of choice"""
    raw = ja4.build_ch(ciphers, exts, legacy_version=ver)
    body = raw[4:]
    body = (body[:34] + bytes([len(sid)]) + sid + body[35:])
    i = 34 + 1 + len(sid)
    clen = struct.unpack(">H", body[i:i + 2])[0]
    i += 2 + clen
    body = body[:i] + bytes([len(comp)]) + comp + body[i + 2:]
    return bytes([1]) + len(body).to_bytes(3, "big") + body


def hs_len(raw, n):
    return raw[:1] + n.to_bytes(3, "big") + raw[4:]


CHROME_CIPHERS = [0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c,
                  0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                  0x002f, 0x0035]
SIGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]


def chrome(extra=()):
    return ch(CHROME_CIPHERS, [
        (0x3a3a, b""), (SNI, sni()), (0x0017, b""), (0xff01, b"\x00"),
        (0x000a, b"\x00\x08\x2a\x2a\x00\x1d\x00\x17\x00\x18"),
        (0x000b, b"\x01\x00"), (0x0023, b""), (ALPN, alpn(b"h2",
                                                          b"http/1.1")),
        (0x0005, b"\x01\x00\x00\x00\x00"), (SIGALGS, sigalgs(*SIGS)),
        (0x0012, b""), (KEYSHARE, b"\x00\x05\x2a\x2a\x00\x01\x00"),
        (0x002d, b"\x01\x01"), (SUPVERS, supvers(0x6a6a, 0x0304, 0x0303)),
        (0x001b, b"\x02\x00\x02"), (ALPS, b"\x00\x03\x02h2"),
        (0x4a4a, b"\x00"), *extra], sid=bytes(range(32)))


def firefox():
    return ch([0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8],
              [(SNI, sni()), (0x0017, b""), (0xff01, b"\x00"),
               (0x000a, b"\x00\x04\x00\x1d\x00\x17"), (0x000b, b"\x01\x00"),
               (ALPN, alpn(b"h2", b"http/1.1")), (0x0005, b"\x01" + bytes(4)),
               (0x0022, b"\x00\x04\x04\x03\x05\x03"),
               (KEYSHARE, b"\x00\x02\x00\x1d"), (SUPVERS, supvers(0x0304,
                                                                 0x0303)),
               (SIGALGS, sigalgs(*SIGS[:6])), (0x001c, b"\x40\x01"),
               (PAD, bytes(40))])


def quic(params):
    return ch([0x1301, 0x1302, 0x1303],
              [(SNI, sni()), (ALPN, alpn(b"h3")), (SUPVERS, supvers(0x0304)),
               (SIGALGS, sigalgs(*SIGS[:3])), (QUIC_TP, params)])


def seeds():
    """named, deterministic seeds: one per walk branch or edge"""
    s = {}

    # whole ClientHellos
    s["chrome-grease"] = chrome()
    s["chrome-ech"] = chrome([(ECH, b"\x00\x00\x01\x00\x01\x20" + bytes(8))])
    s["firefox-psk-padding"] = ch([0x1301], [
        (SNI, sni()), (SUPVERS, supvers(0x0304)), (PAD, bytes(12)),
        (PSK, b"\x00\x06\x00\x01\x00\x00\x00\x00\x00\x00")])
    s["firefox"] = firefox()
    s["tls12-no-supvers"] = ch([0xc02f, 0x009c], [(SNI, sni()),
                                                  (SIGALGS, sigalgs(0x0401))])
    s["tls10-legacy"] = ch([0x002f], [], ver=0x0301)
    s["ssl3-legacy"] = ch([0x002f], [], ver=0x0300)
    s["dtls12-legacy"] = ch([0xc02b], [(ALPN, alpn(b"h2"))], ver=0xfefd)
    s["unknown-legacy"] = ch([0xc02b], [(SNI, sni())], ver=0x1234)
    s["supvers-only-grease"] = ch([0x1301], [(SUPVERS, supvers(0x7a7a))])
    s["supvers-odd"] = ch([0x1301], [(SUPVERS, b"\x03\x03\x04\x03")])
    s["supvers-listlen-over"] = ch([0x1301], [(SUPVERS, b"\xff\x03\x04")])
    s["supvers-short"] = ch([0x1301], [(SUPVERS, b"\x02\x03")])
    raw = ch([0x1301, 0x1302], [])[:-2]       # drop the empty ext block
    s["no-ext-block"] = hs_len(raw, len(raw) - 4)
    s["empty-ext-block"] = ch([0x1301], [])
    s["no-ciphers"] = ch([], [(SNI, sni())])
    s["only-grease"] = ch([0x0a0a, 0xfafa], [(0x1a1a, b""), (0x2a2a, b"")])
    s["sni-only"] = ch([0x1301], [(SNI, b"")])
    s["alpn-only"] = ch([0x1301], [(ALPN, alpn(b"http/1.1"))])
    s["alpn-grease-first"] = ch([0x1301], [(ALPN, alpn(b"\x1a\x1a", b"h2"))])
    s["alpn-empty-first"] = ch([0x1301], [(ALPN, alpn(b"", b"h2"))])
    s["alpn-nonalnum"] = ch([0x1301], [(ALPN, alpn(b"h-", b"h2"))])
    s["alpn-high-bytes"] = ch([0x1301], [(ALPN, alpn(b"\xc3\xa9"))])
    s["alpn-one-char"] = ch([0x1301], [(ALPN, alpn(b"x"))])
    s["alpn-listlen-short"] = ch([0x1301], [(ALPN, b"\x00\x01\x02h2")])
    s["alpn-plen-over"] = ch([0x1301], [(ALPN, b"\x00\x09\x09h2")])
    s["alpn-2-bytes"] = ch([0x1301], [(ALPN, b"\x00\x00")])
    s["sigalgs-grease"] = ch([0x1301], [(SIGALGS, sigalgs(0x0a0a, 0x0403))])
    s["sigalgs-listlen-over"] = ch([0x1301], [(SIGALGS, b"\x00\x20\x04\x03")])
    s["sigalgs-odd"] = ch([0x1301], [(SIGALGS, b"\x00\x03\x04\x03\x08")])
    s["sigalgs-empty"] = ch([0x1301], [(SIGALGS, b"\x00\x00")])
    s["repeated-exts"] = ch([0x1301], [(ALPN, alpn(b"h2")), (SNI, sni()),
                                       (ALPN, alpn(b"x1")), (SNI, sni()),
                                       (SIGALGS, sigalgs(0x0403)),
                                       (SIGALGS, sigalgs(0x0804))])
    s["ciphers-100"] = ch(list(range(0x0100, 0x0164)), [])
    s["exts-100"] = ch([0x1301], [(0x1000 + i, b"") for i in range(100)])
    s["sid-32"] = ch([0x1301], [(SNI, sni())], sid=b"\xee" * 32)
    s["sid-255"] = ch([0x1301], [(SNI, sni())], sid=b"\xee" * 255)
    s["comp-3"] = ch([0x1301], [(SNI, sni())], comp=b"\x01\x40\x00")
    s["comp-0"] = ch([0x1301], [(SNI, sni())], comp=b"")

    # QUIC transport parameters (extension 0x39)
    s["quic-tps-plain"] = quic(tps((1, b"\x40\x64"), (4, b"\x80\x00\x10\x00"),
                                   (0x0f, b"\x11\x22")))
    s["quic-tps-grease-gir"] = quic(tps((27, b""), (0x3127, b"\x40\x64"),
                                        (31 * 3 + 27, b"\x01")))
    s["quic-tps-empty"] = quic(b"")
    s["quic-tps-trunc-varint"] = quic(tps((1, b"\x01")) + b"\x80\x00")
    s["quic-tps-trunc-value"] = quic(tps((1, b"\x01")) + b"\x05\x09\x01")
    s["quic-tps-8-byte-ids"] = quic(tps((0x3fffffffffffffff, b""),
                                        (0x1234567890, b"")))
    s["quic-tps-cut-512"] = quic(tps(*[(0x3fffffffffffffff - i, b"")
                                       for i in range(40)]))
    s["quic-tps-grease-cut"] = quic(tps(*[(27, b"")] * 120))
    s["quic-tps-twice"] = ch([0x1301], [(QUIC_TP, tps((1, b""))),
                                        (QUIC_TP, tps((2, b"")))])

    # truncated and malformed
    good = chrome()
    s["cut-41"] = good[:41]
    s["cut-42"] = good[:42]
    s["cut-in-sid"] = good[:50]
    s["cut-in-ciphers"] = good[:80]
    s["cut-before-comp"] = hs_len(good[:4 + 35 + 32 + 2 + 32], 99)
    s["cut-in-ext-len"] = good[:4 + 35 + 32 + 2 + 32 + 2 + 1]
    s["cut-mid-ext"] = good[:len(good) - 7]
    s["hs-len-short"] = hs_len(good, 60)
    s["hs-len-long"] = hs_len(good, 0xffffff)
    s["ext-len-over"] = good[:len(good)] + b"\x00\x2b\x00\x40\x02"
    s["ext-block-over"] = (lambda r: r[:4 + 35 + 32 + 2 + 32 + 2] + b"\xff\xff"
                           + r[4 + 35 + 32 + 2 + 32 + 4:])(good)
    s["cipher-len-odd"] = (lambda r: r[:4 + 35 + 32] + b"\x00\x1f"
                           + r[4 + 35 + 32 + 2:])(good)
    s["cipher-len-over"] = (lambda r: r[:4 + 35 + 32] + b"\xff\xfe"
                            + r[4 + 35 + 32 + 2:])(good)
    s["sid-len-over"] = good[:38] + b"\xff" + good[39:]
    s["server-hello-type"] = b"\x02" + good[1:]
    s["empty"] = b""
    s["one-byte"] = b"\x01"
    s["header-only"] = b"\x01\x00\x00\x00"
    return s


# ---------- random ClientHellos ----------

def _rand_ext(r):
    k = r.random()
    if k < 0.08:
        return SNI, sni(r.randbytes(r.randint(0, 12)))
    if k < 0.2:
        protos = [r.choice([b"h2", b"http/1.1", b"h3", b"", b"\x1a\x1a",
                            b"h-", b"\xff", r.randbytes(r.randint(0, 5))])
                  for _ in range(r.randint(1, 3))]
        d = alpn(*protos)
        if r.random() < 0.2:
            d = d[:r.randint(0, len(d))]
        return ALPN, d
    if k < 0.32:
        vs = [r.choice([0x0304, 0x0303, 0x0302, 0x0301, 0x7f1c, 0xfefd,
                        r.choice(GREASE), r.randint(0, 0xffff)])
              for _ in range(r.randint(0, 4))]
        d = supvers(*vs)
        if r.random() < 0.2:
            d = bytes([r.randint(0, 12)]) + d[1:r.randint(1, len(d))]
        return SUPVERS, d
    if k < 0.44:
        algs = [r.choice(SIGS + GREASE[:2]) for _ in range(r.randint(0, 8))]
        d = sigalgs(*algs)
        if r.random() < 0.2:
            d = struct.pack(">H", r.randint(0, 40)) + d[2:]
        if r.random() < 0.1:
            d = d[:r.randint(0, len(d))]
        return SIGALGS, d
    if k < 0.54:
        ids = [r.choice([1, 4, 0x0f, 27, 58, 0x3127, 0x4752,
                         r.randint(0, 1 << 20), r.randint(0, 1 << 62)])
               for _ in range(r.randint(0, 10))]
        d = tps(*[(i, r.randbytes(r.randint(0, 4))) for i in ids])
        if r.random() < 0.2:
            d = d[:r.randint(0, len(d))]
        return QUIC_TP, d
    if k < 0.62:
        return r.choice(GREASE), r.randbytes(r.randint(0, 2))
    if k < 0.75:
        return r.choice([ECH, ALPS, PSK, PAD, KEYSHARE, 0x0017, 0x000a,
                         0x000b, 0x0023, 0xff01, 0x001b, 0x002d]), \
            r.randbytes(r.randint(0, 8))
    return r.randint(0, 0xffff), r.randbytes(r.randint(0, 6))


def random_ch(r):
    ciphers = [r.choice(CHROME_CIPHERS + GREASE[:3] + [r.randint(0, 0xffff)])
               for _ in range(r.randint(0, 24))]
    exts = [_rand_ext(r) for _ in range(r.randint(0, 22))]
    ver = r.choice([0x0303, 0x0301, 0x0300, 0x0304, 0xfefd, 0xfeff, 0x0002,
                    r.randint(0, 0xffff)])
    raw = ch(ciphers, exts, ver=ver,
             sid=r.randbytes(r.choice([0, 0, 32, r.randint(0, 40)])),
             comp=r.choice([b"\x00", b"\x00", b"", b"\x01\x00"]))
    if r.random() < 0.2:
        m = r.random()
        if m < 0.4:
            raw = raw[:r.randint(0, len(raw))]
        elif m < 0.7:
            b = bytearray(raw)
            for _ in range(r.randint(1, 3)):
                b[r.randrange(len(b))] = r.randint(0, 255)
            raw = bytes(b)
        else:
            raw = hs_len(raw, r.randint(0, len(raw) + 8))
    return raw


# ---------- oracles ----------

def well_formed(raw):
    """lengths add up: the oracles read what the module reads"""
    if len(raw) < 4 or raw[0] != 1:
        return False
    body = raw[4:]
    n = len(body)
    if int.from_bytes(raw[1:4], "big") != n or n < 38:
        return False
    pos = 34
    pos += 1 + body[pos]
    if pos + 2 > n:
        return False
    clen = (body[pos] << 8) | body[pos + 1]
    pos += 2 + clen
    if clen % 2 or pos >= n:
        return False
    pos += 1 + body[pos]
    if pos == n:
        return True                         # no extension block
    if pos + 2 > n or pos + 2 + ((body[pos] << 8) | body[pos + 1]) != n:
        return False
    pos += 2
    while pos < n:
        if pos + 4 > n:
            return False
        pos += 4 + ((body[pos + 2] << 8) | body[pos + 3])
    return pos == n


def first_ext(raw, et):
    """the data of the first extension of type et in a well-formed CH"""
    body = raw[4:]
    pos = 34
    pos += 1 + body[pos]
    pos += 2 + ((body[pos] << 8) | body[pos + 1])
    pos += 1 + body[pos]
    if pos >= len(body):
        return None
    pos += 2
    while pos < len(body):
        t = (body[pos] << 8) | body[pos + 1]
        n = (body[pos + 2] << 8) | body[pos + 3]
        if t == et:
            return body[pos + 4:pos + 4 + n]
        pos += 4 + n
    return None


def oracle_tps(raw):
    """'<tps> <gir>' as the module prints it, None when fp_oracle
    refuses the parameter bytes (a truncated varint it raises on, where
    the module stops and keeps what it read)"""
    data = first_ext(raw, QUIC_TP)
    if data is None:
        return "NONE 0"
    try:
        ids, gir = fp_oracle.quic_tps(data)
    except ValueError:
        return None
    # the module cuts the list before the first id that does not fit
    out = ""
    for tok in ids.split(",") if ids else []:
        if len(out) + (1 if out else 0) + len(tok) > TPS_CAP:
            break
        out += ("," if out else "") + tok
    return "%s %d" % (out or "NONE", int(gir))


def oracle(raw):
    """the module's print-mode line for a well-formed CH, or None for a
    malformed one; the tps half is '*' when only the module reads it"""
    if not well_formed(raw):
        return None
    try:
        j = ja4.compute_ja4(raw)[0]
        o = ja4.compute_ja4one(raw)[0]
    except Exception as e:      # an oracle crash is a divergence too
        return "ERR " + type(e).__name__
    t = oracle_tps(raw)
    return "%s %s %s" % (j, o, t if t is not None else "*")


def agree(got, want, quic):
    if got is None:
        return False
    g = got.split(" ")
    w = want.split(" ")
    if g[:2] != w[:2]:
        return False
    if not quic or w[2] == "*":
        return True
    return g[2:] == w[2:]


def main():
    def judge(got):
        quic = any(v.split(" ")[2] != "-" for v in got.values())

        def check(raw, out):
            want = oracle(raw)
            if want is None:
                # malformed: no fingerprint exactly when unreadable
                readable = len(raw) >= 42 and raw[0] == 1
                return (False,
                        out is not None and out.startswith("NONE") != readable,
                        "readable=%s" % readable)
            return True, agree(out, want, quic), want
        return check, "well-formed, quic-tps %s" % (
            "compared" if quic else "not built")
    return fz_diff.main("ja4", seeds, lambda r: [random_ch(r)], judge)


if __name__ == "__main__":
    sys.exit(main())
