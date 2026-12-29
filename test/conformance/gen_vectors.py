#!/usr/bin/env python3
"""Generate conformance vectors from the Python reference codec.

Each vector is {name, kind, ...input, "hex": wire-bytes}. Every SDK's
conformance test asserts decode(hex) == input and encode(input) == hex.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "harness"))
import xnap  # noqa: E402
import fp_oracle  # noqa: E402

V = []

# fingerprint-normalization fixtures: engine-side (C) normalization
# that the wire codecs do not implement.  A sibling of "vectors" so the
# Go/Rust/Python codec conformance suites (which iterate "vectors")
# skip it; validated by test/harness/test_fp_norm.py and the e2e fp
# tests.
FP = []


def fp(name, kind, wire, expect, gir=None, order=None, huff=None,
       truncated=False):
    e = {"name": name, "kind": kind, "hex": wire.hex(), "expect": expect}
    if gir is not None:
        e["gir"] = gir
    if order is not None:
        e["order"] = order
    if huff is not None:
        e["huff"] = huff
    if truncated:
        e["truncated"] = True
    FP.append(e)


def h3_control_stream(pairs):
    """h3 control-stream prefix: type 0x00, then a SETTINGS frame."""
    payload = b"".join(fp_oracle.enc_qvarint(i) + fp_oracle.enc_qvarint(v)
                       for i, v in pairs)
    return (fp_oracle.enc_qvarint(0) + fp_oracle.enc_qvarint(0x04)
            + fp_oracle.enc_qvarint(len(payload)) + payload)


def tp_blob(*tps):
    return b"".join(fp_oracle.enc_tp(pid, val) for pid, val in tps)


# h3 SETTINGS normalization: 0x1f*N + 0x21 -> GREASE (RFC 9114 §7.2.4.1)
fp("h3-settings-plain", "h3-settings",
   h3_control_stream([(1, 4096), (7, 16), (6, 65536), (8, 1)]),
   "1:4096;7:16;6:65536;8:1")
fp("h3-settings-grease", "h3-settings",
   h3_control_stream([(1, 4096), (0x21, 1), (6, 65536), (0x40, 1234)]),
   "1:4096;GREASE;6:65536;GREASE")
fp("h3-settings-grease-large-n", "h3-settings",
   h3_control_stream([(0x21 + 0x1F * 1000, 5), (0x21 + 0x1F * 1000 + 1, 5),
                      (0x21 - 1, 0)]),
   "GREASE;31034:5;32:0")  # N=1000 greases; id+1 and id 0x20 do not

def qpack_name_ref(idx, value, huffman):
    """Literal field line referencing QPACK static name idx 0/1."""
    return bytes([0x40 | 0x10 | idx]) \
        + fp_oracle.enc_string(value, 7, huffman)


def qpack_huff_get(authority_huff, path, path_huff):
    """GET with literal :authority and :path values, rest indexed."""
    return (b"\x00\x00" + bytes([0xD1, 0xD7])
            + qpack_name_ref(0, b"www.example.com", authority_huff)
            + qpack_name_ref(1, path, path_huff))


# QPACK field-section summaries for the h3 stream fingerprint.  These
# fixtures intentionally include representation shapes aioquic never emits
# (dynamic and post-base references); the parser is responsible only for
# the wire-level representation mix, not dynamic-table resolution.
qpack_simple = (b"\x00\x00" + bytes([0xD1, 0xD7, 0x50, 0x09])
                + b"127.0.0.1" + bytes([0xC1]))
fp("qpack-static-mix", "qpack", qpack_simple,
   "0:0:0:3:1:0:0:0", order="m,s,a,p", huff="none")

qpack_mixed = (b"\x00\x00" + bytes([0xD1, 0x50, 0x01]) + b"h"
               + bytes([0x21]) + b"x" + bytes([0x01]) + b"y"
               + bytes([0x80, 0x10, 0x00, 0x01]) + b"z")
fp("qpack-representation-mix", "qpack", qpack_mixed,
   "0:0:1:2:1:1:1:1", order="m,a", huff="none")

# the prefix renders as sent: encoded Required Insert Count, then the
# signed Base offset (S=0: +DeltaBase, S=1: -(DeltaBase + 1))
fp("qpack-base-positive", "qpack", bytes([5, 2]),
   "5:2:1:0:0:0:0:0", order="", huff="u")
fp("qpack-base-negative", "qpack", bytes([2, 0x85]),
   "2:-6:1:0:0:0:0:0", order="", huff="u")
# a valid dynamic-table request: one insert, encoded RIC 2
# (insert count 1 mod 2*MaxEntries + 1), Base = RIC, one dynamic
# indexed line at relative index 0 — Base 1 once decoded, never 2
fp("qpack-dynamic-ref", "qpack", bytes([2, 0x00, 0x80]),
   "2:0:1:1:0:0:0:0", order="", huff="u")
fp("qpack-truncated", "qpack", qpack_simple, "u", huff="u",
   truncated=True)

# Huffman-use classes.  www.example.com and /www.example.com are shorter
# Huffman-coded; /~~ is longer (ties would be neutral), so these exercise
# both choice directions rather than just the H bit.
for name, ah, path, ph, huff in [
    ("qpack-huffman-all", True, b"/www.example.com", True, "all"),
    ("qpack-huffman-none", False, b"/www.example.com", False, "none"),
    ("qpack-huffman-if-shorter", True, b"/~~", False, "if_shorter"),
    ("qpack-huffman-mixed", False, b"/~~", True, "mixed"),
]:
    fp(name, "qpack", qpack_huff_get(ah, path, ph),
       "0:0:0:2:2:0:0:0", order="m,s,a,p", huff=huff)

# eight one bits are not a valid code plus EOS-prefix padding
fp("qpack-huffman-invalid", "qpack", b"\x00\x00\x50\x81\xff",
   "0:0:0:0:1:0:0:0", order="a", huff="u")

# QUIC transport-parameter normalization: 31*N + 27 -> GREASE
# (RFC 9000 §18.1); 0x3127 (google_initial_rtt) stays numeric in the
# list and sets the gir flag
fp("quic-tps-plain", "quic-tps",
   tp_blob((0, b"\x01"), (1, b"\x02\x03")),
   "0,1", gir=False)
fp("quic-tps-grease-gir", "quic-tps",
   tp_blob((0x1B, b""), (1, b"\x02"), (0x3A, b"x"),
           (0x3127, b"\x00\x00\x00\x64")),
   "GREASE,1,GREASE,12583", gir=True)
fp("quic-tps-grease-neighbors", "quic-tps",
   tp_blob((0x1B - 1, b""), (0x1B, b""), (0x1B + 1, b""), (0x3A, b"")),
   "26,GREASE,28,GREASE", gir=False)


def decode_expect(wire):
    """Decode an encoded value back to its semantic form, then render as
       JSON-friendly 'expect'."""
    r = xnap.Reader(wire)
    return expect_repr(r.val())


def value(name, typ, pyval):
    wire = xnap.enc_val(pyval)
    V.append({
        "name": name,
        "kind": "value",
        "type": typ,
        "expect": decode_expect(wire),
        "hex": wire.hex(),
    })


def expect_repr(v):
    import ipaddress
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, bytes):
        return {"$bytes": v.hex()}
    if isinstance(v, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return {"$ip": str(v)}
    if isinstance(v, (list, tuple)):
        # decoded KVL arrives as list of (name, value) pairs; decoded
        # STRLIST as list of str — distinguish by element shape
        if all(isinstance(e, tuple) for e in v):
            return {"$pairs": [[k, expect_repr(x)] for k, x in v]}
        return [expect_repr(e) for e in v]
    raise TypeError(f"no repr for {type(v)}")


def kv(name, key, val):
    wire = xnap.enc_kv(key, val)
    V.append({
        "name": name,
        "kind": "kv",
        "kname": key,
        "expect": decode_expect(wire[len(xnap.enc_varint(len(key.encode()))) + len(key.encode()):]),
        "hex": wire.hex(),
    })


def frame(name, ftype, flags, sid, fid, payload_kv):
    payload = b"".join(xnap.enc_kv(k, v) for k, v in payload_kv)
    wire = xnap.enc_frame(ftype, flags, sid, fid, payload)
    # decode each value to get its semantic 'expect'
    r = xnap.Reader(payload)
    expect_kv = [(k, expect_repr(v)) for k, v in r.kv_iter()]
    V.append({
        "name": name,
        "kind": "frame",
        "ftype": ftype,
        "flags": flags,
        "sid": sid,
        "fid": fid,
        "expect_kv": expect_kv,
        "hex": wire.hex(),
    })


def malformed_frame(name, ftype, flags, sid, fid, payload_kv):
    """A frame whose header parses but whose KV payload every decoder
       MUST reject: no 'expect', since there is nothing to decode."""
    payload = b"".join(xnap.enc_kv(k, v) for k, v in payload_kv)
    V.append({
        "name": name,
        "kind": "malformed-frame",
        "ftype": ftype,
        "hex": xnap.enc_frame(ftype, flags, sid, fid, payload).hex(),
    })


def nested_kvl(levels, deepest=(("k", "v"),)):
    """A KVL `levels` deep; as a payload value it is level 1. `deepest`:
       the entries of the innermost one."""
    v = list(deepest)
    for _ in range(levels - 1):
        v = [("k", v)]
    return v


def reserved(tag, data):
    """A value of a reserved type (SPEC §2.2): varint byte-len + bytes."""
    return xnap.Raw(tag, xnap.enc_varint(len(data)) + data)


def varint(name, v):
    V.append({"name": name, "kind": "varint", "value": v,
              "hex": xnap.enc_varint(v).hex()})


def svarint(name, v):
    V.append({"name": name, "kind": "svarint", "value": v,
              "hex": xnap.enc_svarint(v).hex()})


varint("uvarint-0", 0)
varint("uvarint-1", 1)
varint("uvarint-127", 127)
varint("uvarint-128", 128)
varint("uvarint-300", 300)
varint("uvarint-16384", 16384)
varint("uvarint-1M", 1048576)
varint("uvarint-2^32", 4294967296)

svarint("svarint-0", 0)
svarint("svarint--1", -1)
svarint("svarint-42", 42)
svarint("svarint--300", -300)
svarint("svarint-big", 1 << 40)
svarint("svarint-neg-big", -(1 << 40))

value("null", "null", None)
value("true", "bool", True)
value("false", "bool", False)
value("int-neg", "int64", -42)
value("int-pos", "int64", 1337)
value("str-empty", "str", "")
value("str-ascii", "str", "hello xngin")
value("str-utf8", "str", "héllo→wörld")
value("bin", "bin", b"\x00\x01\x02\xff")
import ipaddress
value("ipv4", "ipv4", ipaddress.IPv4Address("10.20.30.40"))
value("ipv6", "ipv6", ipaddress.IPv6Address("::1"))
value("strlist", "strlist", xnap.StrList(["a", "bc", "def"]))
value("kvl-headers", "kvl", [("host", "example.com"),
                             ("user-agent", "curl/8"),
                             ("x-a", "1"), ("x-a", "2")])

kv("kv-action", "action", "allow")
kv("kv-score", "score", xnap.Raw(xnap.VT_INT32, xnap.enc_svarint(90)))
kv("kv-uri", "uri", "/admin?x=1")
kv("kv-ttl", "cache-ttl", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(30)))

frame("verdict-allow", xnap.FT_VERDICT, xnap.FL_FIN, 41, 0,
      [("action", "allow"),
       ("score", xnap.Raw(xnap.VT_INT32, xnap.enc_svarint(0))),
       ("reason", "clean")])

frame("verdict-deny", xnap.FT_VERDICT, xnap.FL_FIN, 7, 0,
      [("action", "deny"),
       ("status", xnap.Raw(xnap.VT_INT32, xnap.enc_svarint(403))),
       ("reason", "denylist hit"),
       ("body", b"forbidden")])

frame("verdict-redirect", xnap.FT_VERDICT, xnap.FL_FIN, 9, 0,
      [("action", "redirect"),
       ("status", xnap.Raw(xnap.VT_INT32, xnap.enc_svarint(302))),
       ("location", "https://example.com/")])

frame("ping", xnap.FT_PING, 0, 0, 3, [])

frame("verdict-mutations", xnap.FT_VERDICT, xnap.FL_FIN, 13, 0,
      [("action", "allow"),
       ("hdr-set", [("x-added", "1"), ("x-tag", "yes")]),
       ("hdr-unset", xnap.StrList(["x-secret"])),
       ("vars", [("rule", "acl-pass"), ("level", "3")]),
       ("cache-ttl", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(60)))])

frame("verdict-res-mutations", xnap.FT_VERDICT, xnap.FL_FIN, 15, 0,
      [("action", "allow"),
       ("req-body", b"REWRITTEN"),
       ("res-hdr-set", [("x-agent", "on"), ("x-ja4", "t13d0000h0_0_0")]),
       ("res-hdr-unset", xnap.StrList(["x-powered-by", "server"])),
       ("res-body", b"REPLACED")])

frame("verdict-response", xnap.FT_VERDICT, xnap.FL_FIN, 21, 0,
      [("action", "allow"),
       ("res-hdr-set", [("x-filtered", "yes")]),
       ("res-body", b"masked"),
       ("vars", [("res_rule", "pii-redact")])])

frame("verdict-body-stream", xnap.FT_VERDICT, xnap.FL_FIN, 23, 0,
      [("action", "allow"),
       ("body-stream", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(1)))])

frame("control-ban-ip", xnap.FT_CONTROL, 0, 2, 0,
      [("op", "ban-ip"),
       ("ip", "192.0.2.66"),
       ("ttl", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(300)))])

frame("control-ban-ja4", xnap.FT_CONTROL, 0, 2, 0,
      [("op", "ban-ja4"),
       ("ja4", "t13d1516h2_8daaf6152771_b186095e22b6"),
       ("ttl", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(60)))])

frame("control-cache-drop", xnap.FT_CONTROL, 0, 2, 0,
      [("op", "cache-drop"),
       ("key", "/cached-uri")])

# NOTIFY flag words, header only (a NOTIFY payload starts with its
# msg-name, which the frame kind does not model): FULL_BODY (bit 10) on
# an async response tap, and a bit no codec knows, which a decoder
# keeps (SPEC §3.3)
frame("notify-flags-full-body", xnap.FT_NOTIFY,
      xnap.FL_NOTIFY_ASYNC | xnap.FL_NOTIFY_HAS_BODY
      | xnap.FL_NOTIFY_FULL_BODY, 1, 0, [])
frame("notify-flags-unknown-bit", xnap.FT_NOTIFY,
      xnap.FL_NOTIFY_ASYNC | 1 << 15, 3, 0, [])

# KVL nesting cap (SPEC §3.2): exactly the cap decodes, one more is
# malformed
KVL_DEPTH = xnap.MAX_KVL_DEPTH
frame("verdict-kvl-depth-32", xnap.FT_VERDICT, xnap.FL_FIN, 25, 0,
      [("action", "allow"), ("vars", nested_kvl(KVL_DEPTH))])
malformed_frame("verdict-kvl-depth-33", xnap.FT_VERDICT, xnap.FL_FIN, 27, 0,
                [("action", "allow"), ("vars", nested_kvl(KVL_DEPTH + 1))])

# Entries of a reserved value type (SPEC §2.2) are left out of
# 'expect_kv', whatever their name or bytes; the rest decodes.
frame("verdict-reserved-types", xnap.FT_VERDICT, xnap.FL_FIN, 29, 0,
      [("", reserved(0x0D, b"\x01\x02")),
       ("action", "deny"),
       ("action", reserved(0x0E, b"allow")),
       (b"\xff\xfe", reserved(0x80, b"")),
       ("status", xnap.Raw(xnap.VT_INT32, xnap.enc_svarint(403))),
       ("x-last", reserved(0xFF, b"\xff" * 200))])
frame("verdict-reserved-types-kvl", xnap.FT_VERDICT, xnap.FL_FIN, 31, 0,
      [("action", "allow"),
       ("hdr-set", [("x-first", reserved(0x0D, b"\x01\x02")),
                    ("x-added", "1"),
                    ("x-last", reserved(0xFF, b"xyz"))]),
       ("vars", [("rule", "acl-pass"),
                 ("nested", [("k", reserved(0x0D, b"xyz")), ("k", "v")])]),
       ("res-hdr-set", [("x-only", reserved(0x0D, b"xyz"))]),
       ("reason", "clean")])
frame("engine-hello-reserved-types", xnap.FT_ENGINE_HELLO, 0, 0, 0,
      [("max-frame-size", reserved(0x0D, b"\x80\x80\x01")),
       ("max-frame-size", xnap.Raw(xnap.VT_UINT64, xnap.enc_varint(4096))),
       ("x-last", reserved(0xFF, b"xyz"))])
# In the deepest KVL allowed, a reserved value whose bytes read as a
# further KVL is no nesting level: a skipped value is not looked into.
frame("verdict-reserved-kvl-depth-32", xnap.FT_VERDICT, xnap.FL_FIN, 37, 0,
      [("action", "allow"),
       ("vars", nested_kvl(KVL_DEPTH, [
           ("x", reserved(0x0D, xnap.enc_kv("k", nested_kvl(1)))),
           ("k", "v")]))])

# A reserved value that runs past the end of its list is malformed.
malformed_frame("verdict-reserved-past-end", xnap.FT_VERDICT, xnap.FL_FIN,
                33, 0,
                [("action", "allow"),
                 ("x", xnap.Raw(0x0D, xnap.enc_varint(4) + b"xyz"))])
# Past the end of its KVL, but not of the payload: the byte-len covers
# the entry after the KVL to its last byte, so a decoder that checks
# against the payload's end finds nothing else wrong.
after = ("reason", "clean")
past_kvl = xnap.enc_kv("x", xnap.Raw(
    0x0D, xnap.enc_varint(3 + len(xnap.enc_kv(*after))) + b"xyz"))
malformed_frame("verdict-reserved-past-kvl-end", xnap.FT_VERDICT,
                xnap.FL_FIN, 35, 0,
                [("action", "allow"),
                 ("vars", xnap.Raw(xnap.VT_KVL, xnap.enc_varint(len(past_kvl))
                                   + past_kvl)),
                 after])

out = os.path.join(os.path.dirname(__file__), "vectors.json")
with open(out, "w") as f:
    json.dump({"protocol": "XNAP", "version": 2, "vectors": V,
               "fp": FP}, f, indent=2)
print(f"wrote {len(V)} vectors + {len(FP)} fp fixtures -> {out}")
