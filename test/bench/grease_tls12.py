#!/usr/bin/env python3
"""Minimal pure-Python TLS 1.2 client that sends a ClientHello whose
cipher list leads with GREASE 0x0a0a, then completes a real handshake
(TLS_RSA_WITH_AES_128_CBC_SHA) and GETs a page.

A wire-level relay injection can't work: editing the ClientHello in
transit desyncs the TLS transcript MAC. Generating the hello ourselves
keeps the transcript consistent. No external deps — AES-128 is
implemented inline (test-only tool, speed irrelevant).

Usage: python3 grease_tls12.py <port>   # prints response body
"""

import hashlib
import hmac
import os
import socket
import struct
import sys

# ---------------------------------------------------------------- AES-128

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _gf_pow(a, n):
    r = 1
    while n:
        if n & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        n >>= 1
    return r


def _rotl(b, n):
    return ((b << n) | (b >> (8 - n))) & 0xFF


def _mk_sboxes():
    sbox = [0] * 256
    inv = [0] * 256
    for i in range(256):
        x = 0 if i == 0 else _gf_pow(i, 254)          # multiplicative inverse
        s = x ^ _rotl(x, 1) ^ _rotl(x, 2) ^ _rotl(x, 3) ^ _rotl(x, 4) ^ 0x63
        sbox[i] = s
        inv[s] = i
    return sbox, inv


_SBOX, _INV_SBOX = _mk_sboxes()


def _expand_key(k):
    w = list(k)
    for i in range(4, 44):
        t = w[4 * (i - 1):4 * i]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 4 - 1], _SBOX[t[2]],
                 _SBOX[t[3]], _SBOX[t[0]]]
        w += [w[4 * (i - 4) + j] ^ t[j] for j in range(4)]
    return [bytes(w[16 * r:16 * r + 16]) for r in range(11)]


def _mix_col_enc(s, c):
    a = s[4 * c:4 * c + 4]
    s[4 * c + 0] = _gf_mul(2, a[0]) ^ _gf_mul(3, a[1]) ^ a[2] ^ a[3]
    s[4 * c + 1] = a[0] ^ _gf_mul(2, a[1]) ^ _gf_mul(3, a[2]) ^ a[3]
    s[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(2, a[2]) ^ _gf_mul(3, a[3])
    s[4 * c + 3] = _gf_mul(3, a[0]) ^ a[1] ^ a[2] ^ _gf_mul(2, a[3])


def _mix_col_dec(s, c):
    a = s[4 * c:4 * c + 4]
    for i in range(4):
        s[4 * c + i] = (_gf_mul(14, a[i]) ^ _gf_mul(11, a[(i + 1) % 4]) ^
                        _gf_mul(13, a[(i + 2) % 4]) ^ _gf_mul(9, a[(i + 3) % 4]))


_SR_ENC = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
_SR_DEC = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]


def _aes_block(block, rk, decrypt=False):
    s = [block[i] ^ rk[0][i] for i in range(16)] if not decrypt else \
        [block[i] ^ rk[10][i] for i in range(16)]
    rounds = range(1, 11) if not decrypt else range(9, -1, -1)
    for r in rounds:
        if not decrypt:
            s = [_SBOX[s[_SR_ENC[i]]] for i in range(16)]
            if r < 10:
                for c in range(4):
                    _mix_col_enc(s, c)
            s = [s[i] ^ rk[r][i] for i in range(16)]
        else:
            s = [_INV_SBOX[s[_SR_DEC[i]]] for i in range(16)]
            s = [s[i] ^ rk[r][i] for i in range(16)]
            if r > 0:
                for c in range(4):
                    _mix_col_dec(s, c)
    return bytes(s)


def aes128_cbc(key, iv, data, decrypt=False):
    rk = _expand_key(key)
    out, prev = bytearray(), iv
    for off in range(0, len(data), 16):
        blk = data[off:off + 16]
        if decrypt:
            out += bytes(a ^ v for a, v in zip(_aes_block(blk, rk, True), prev))
            prev = blk
        else:
            prev = _aes_block(bytes(a ^ v for a, v in zip(blk, prev)), rk)
            out += prev
    return bytes(out)

# ------------------------------------------------------------- TLS pieces

TLS12 = b"\x03\x03"
CS_RSA_AES128_SHA = 0x002F


def _prf(secret, label, seed, out_len):
    seed = label + seed
    a = seed
    out = b""
    while len(out) < out_len:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:out_len]


def _hs(htype, body):
    return bytes([htype]) + len(body).to_bytes(3, "big") + body


def _ext(etype, data):
    return struct.pack(">HH", etype, len(data)) + data


def _der_tlv(buf, off):
    """Return (tag, content, next_off) for a DER TLV at buf[off:]."""
    tag = buf[off]
    off += 1
    ln = buf[off]
    off += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, buf[off:off + ln], off + ln


def _rsa_pubkey(cert_der):
    """cert -> RSAPublicKey (n, e). Walks Certificate/tbsCertificate/SPKI."""
    _, tbs, _ = _der_tlv(cert_der, 0)          # Certificate
    _, tbs, _ = _der_tlv(tbs, 0)               # tbsCertificate
    off = 0
    tag, _, off2 = _der_tlv(tbs, off)          # optional [0] version
    if tag == 0xA0:
        off = off2
    for _ in range(5):                         # serial..subject
        _, _, off = _der_tlv(tbs, off)
    _, spki, _ = _der_tlv(tbs, off)            # subjectPublicKeyInfo
    _, alg, spk_off = _der_tlv(spki, 0)
    tag, bitstr, _ = _der_tlv(spki, spk_off)   # BIT STRING
    _, pk, _ = _der_tlv(bitstr[1:], 0)         # RSAPublicKey SEQ
    _, n_b, off2 = _der_tlv(pk, 0)
    _, e_b, _ = _der_tlv(pk, off2)
    return int.from_bytes(n_b, "big"), int.from_bytes(e_b, "big")


def _client_hello(grease=True):
    rnd = os.urandom(32)
    ciphers = [0x0a0a, CS_RSA_AES128_SHA] if grease else [CS_RSA_AES128_SHA]
    cl = b"".join(struct.pack(">H", c) for c in ciphers)
    exts = (
        _ext(0x0000, struct.pack(">H", 12) + b"\x00" +
             struct.pack(">H", 9) + b"localhost") +          # SNI
        _ext(0x000a, struct.pack(">H", 6) +
             b"\x1a\x1a\x00\x1d\x00\x17") +                  # GREASE+groups
        _ext(0x000b, b"\x01\x00") +                          # ec_point_fmt
        _ext(0x000d, struct.pack(">H", 14) +
             b"\x04\x01\x05\x01\x06\x01\x04\x03\x05\x03\x06\x03\x02\x01") +
        _ext(0x002b, b"\x02\x03\x03")                        # versions: 1.2
    )
    body = (TLS12 + rnd + b"\x00" +
            struct.pack(">H", len(cl)) + cl + b"\x01\x00" +
            struct.pack(">H", len(exts)) + exts)
    return _hs(1, body), rnd


def _rec(htype, body):
    return b"\x16" + TLS12 + struct.pack(">H", len(body)) + body


class TLS12Conn:
    def __init__(self, port, grease=True):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.buf = b""
        self.cseq = self.sseq = 0
        self.cmac = self.smac = None
        self.ck = self.sk = None
        self.transcript = b""
        ch, self.crnd = _client_hello(grease)
        self.transcript += ch
        self.s.sendall(_rec(0x16, ch))

    def _fill(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError("server closed")
            self.buf += d

    def _next_rec(self):
        self._fill(5)
        typ = self.buf[0]
        ln = struct.unpack(">H", self.buf[3:5])[0]
        self._fill(5 + ln)
        rec, self.buf = self.buf[5:5 + ln], self.buf[5 + ln:]
        return typ, rec

    def _dec(self, rec):
        iv, ct = rec[:16], rec[16:]
        pt = aes128_cbc(self.sk, iv, ct, decrypt=True)
        pad = pt[-1] + 1
        body, _mac = pt[:-pad - 20], pt[-pad - 20:-pad]
        return body

    def _enc(self, typ, body):
        mac = hmac.new(self.cmac,
                       struct.pack(">Q", self.cseq) + bytes([typ]) +
                       TLS12 + struct.pack(">H", len(body)) + body,
                       hashlib.sha1).digest()
        self.cseq += 1
        data = body + mac
        pad = 16 - (len(data) % 16)          # 1..16 bytes of padlen-1 value
        data += bytes([pad - 1]) * pad
        iv = os.urandom(16)
        return bytes([typ]) + TLS12 + struct.pack(
            ">H", 16 + len(data)) + iv + aes128_cbc(self.ck, iv, data)

    def handshake(self):
        got_shd = False
        while not got_shd:
            typ, rec = self._next_rec()
            if typ == 0x15:
                raise ConnectionError(f"alert {rec.hex()}")
            assert typ == 0x16, f"unexpected record {typ:#x}"
            off = 0
            while off < len(rec):
                ht = rec[off]
                ln = int.from_bytes(rec[off + 1:off + 4], "big")
                msg = rec[off:off + 4 + ln]
                off += 4 + ln
                if ht == 2:                          # ServerHello
                    body = msg[4:]
                    assert body[:2] == TLS12
                    self.srnd = body[2:34]
                    sid_len = body[34]
                    cs = struct.unpack(">H", body[35 + sid_len:37 + sid_len])[0]
                    assert cs == CS_RSA_AES128_SHA, hex(cs)
                elif ht == 11:                       # Certificate
                    ln3 = int.from_bytes(msg[7:10], "big")
                    self.cert = msg[10:10 + ln3]
                elif ht == 14:                       # ServerHelloDone
                    got_shd = True
                self.transcript += msg

        # keys
        n, e = _rsa_pubkey(self.cert)
        pms = TLS12 + os.urandom(46)
        nlen = (n.bit_length() + 7) // 8
        ps = bytearray()
        while len(ps) < nlen - 3 - 48:
            b = os.urandom(1)
            if b != b"\x00":
                ps += b
        em = b"\x00\x02" + bytes(ps[:nlen - 3 - 48]) + b"\x00" + pms
        epms = pow(int.from_bytes(em, "big"), e, n).to_bytes(nlen, "big")

        ms = _prf(pms, b"master secret", self.crnd + self.srnd, 48)
        kb = _prf(ms, b"key expansion", self.srnd + self.crnd, 104)
        self.cmac, self.smac = kb[:20], kb[20:40]
        self.ck, self.sk = kb[40:56], kb[56:72]

        cke = _hs(16, struct.pack(">H", len(epms)) + epms)
        self.transcript += cke
        self.s.sendall(_rec(0x16, cke) + b"\x14\x03\x03\x00\x01\x01")

        fin = _hs(20, _prf(ms, b"client finished",
                           hashlib.sha256(self.transcript).digest(), 12))
        self.transcript += fin
        self.s.sendall(self._enc(0x16, fin))

        # read server CCS + encrypted Finished
        seen_ccs = False
        while True:
            typ, rec = self._next_rec()
            if typ == 0x14:                          # ChangeCipherSpec
                seen_ccs = True
                continue
            body = self._dec(rec) if typ == 0x16 and seen_ccs else rec
            if typ == 0x15:
                body = self._dec(rec) if seen_ccs else body
                raise ConnectionError(f"alert {body.hex()}")
            off = 0
            done = False
            while off < len(body):
                ht = body[off]
                ln = int.from_bytes(body[off + 1:off + 4], "big")
                if ht == 20:
                    done = True
                self.transcript += body[off:off + 4 + ln]
                off += 4 + ln
            self.sseq += 1
            if done:
                break

    def get(self):
        self.s.sendall(self._enc(0x17, b"GET / HTTP/1.0\r\nHost: x\r\n\r\n"))
        out = b""
        while True:
            try:
                typ, rec = self._next_rec()
            except ConnectionError:
                break
            if typ == 0x15:
                break
            if typ != 0x17:
                continue
            body = self._dec(rec)
            self.sseq += 1
            out += body
            if b"\r\n\r\n" in out:
                hdr_end = out.index(b"\r\n\r\n")
                head = out[:hdr_end].lower()
                if b"content-length:" in head:
                    clen = int(head.split(b"content-length:")[1]
                               .split(b"\r\n")[0].strip())
                    if len(out) - hdr_end - 4 >= clen:
                        break
        return out.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace").strip()


if __name__ == "__main__":
    c = TLS12Conn(int(sys.argv[1]), grease="--plain" not in sys.argv)
    c.handshake()
    print(c.get())
