"""Wireshark Lua dissector (tools/wireshark/xngin.lua) vs xnap.py.

tshark runs the dissector over the recorded capture
(data/xngin-get-post.pcapng) and over synthetic pcaps built here; its
PDML is compared frame by frame with what xnap.py decodes from the same
bytes. Skipped when tshark is not installed, except under CI (env CI
set, as GitHub Actions does), where a missing tshark fails the run so it
can't pass with no dissector coverage.

tshark gets the script and the pcap as memfd fds (/dev/fd/N): a
confined tshark may not open files in the source tree. Its config dirs
point at an empty dir, so a personal copy of the script, Decode As
entries or prefs can't leak in.

PDML contract the dissector meets (field abbrevs as registered):
- one `xngin` proto per XNAP frame; a chunk that is not a frame (bad
  length, desynced data) may get its own `xngin` proto without
  `xngin.type`;
- in the proto, anywhere outside a `xngin.kv` item: `xngin.len`,
  `xngin.type`, `xngin.flags` with its bit fields (`xngin.flags.fin`,
  `.abort`, and only on their frame type every one of `.has_body`,
  `.async`, `.full_body` (NOTIFY) or `.last`, `.truncated` (BODY)),
  `xngin.sid`, `xngin.fid` (the sid and fid items cover exactly their
  varint bytes), then `xngin.msg`
  (NOTIFY), the payload's `xngin.kv` entries or `xngin.body` (BODY;
  an empty one may have none),
  and the pairing items `xngin.notify_in`, `xngin.verdict_in`,
  `xngin.verdict_time`;
- a `xngin.kv` entry holds, outside any nested `xngin.kv`, its
  `xngin.kv.name`, `xngin.kv.type` and its value item:
  `xngin.kv.int` (INT32/INT64), `xngin.kv.uint` (UINT32/UINT64),
  `xngin.kv.ipv4`, `xngin.kv.ipv6`, `xngin.kv.str`, `xngin.kv.bin`,
  `xngin.kv.item` per STRLIST item, `xngin.kv.reserved` (tags
  0x0D-0xFF); a KVL's entries are `xngin.kv` items nested in it;
- names, STR, BIN, items, reserved values, msg and BODY are compared by
  the hex `value` attribute, so their items cover exactly the content
  bytes (no tag, no length prefix); type and flags by `value` too; ints
  and IPs by `show`;
- expert infos are `xngin.expert.*` (bad_len, too_big, too_deep,
  malformed, reserved_type, unpaired, cut, unknown_type,
  small_max_frame, overflow, repeat_hello); no other expert sits in an
  `xngin` proto;
- a `xngin.kv.len` is the byte-len of a STR, BIN, KVL or reserved
  value, or the item count of a STRLIST.
"""

import errno
import ipaddress
import os
import re
import shutil
import struct
import subprocess
import xml.etree.ElementTree as ET
from decimal import Decimal

import pytest

import xnap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(ROOT, "tools", "wireshark", "xngin.lua")
CAPTURE = os.path.join(HERE, "data", "xngin-get-post.pcapng")

AGENT_PORT = 41019
TSHARK = shutil.which("tshark")

HAVE_TSHARK = TSHARK is not None and hasattr(os, "memfd_create")
IN_CI = bool(os.environ.get("CI"))

needs_tshark = pytest.mark.skipif(
    not HAVE_TSHARK, reason="needs tshark and os.memfd_create")

# packets of the recorded capture that complete an XNAP frame, one
# entry per frame (46, 81 and 97 carry two)
CAPTURE_FRAME_PKTS = [4, 6, 30, 31, 42, 46, 46, 48, 62, 63, 65, 76,
                      81, 81, 83, 97, 97, 98, 110, 111]

TCP_PREFS = [
    "-o", "tcp.desegment_tcp_streams:TRUE",
    "-o", "tcp.relative_sequence_numbers:TRUE",
    "-o", "tcp.check_checksum:FALSE",
    "-o", "ip.check_checksum:FALSE",
]
DECODE_AS = ["-d", "tcp.port==%d,xngin" % AGENT_PORT]

# value tags whose payload is a single scalar xnap.Reader can decode
SCALARS = (xnap.VT_NULL, xnap.VT_TRUE, xnap.VT_FALSE, xnap.VT_INT32,
           xnap.VT_INT64, xnap.VT_UINT32, xnap.VT_UINT64, xnap.VT_IPV4,
           xnap.VT_IPV6)
KV_TYPES = (xnap.FT_ENGINE_HELLO, xnap.FT_AGENT_HELLO, xnap.FT_DISCON,
            xnap.FT_VERDICT, xnap.FT_ABORT, xnap.FT_PING, xnap.FT_PONG,
            xnap.FT_CONTROL)
HEADER_LEN = 5          # type + flags, after the frame-len
ERROR_EXPERTS = ("xngin.expert.bad_len", "xngin.expert.too_big",
                 "xngin.expert.too_deep", "xngin.expert.malformed")

# ---------- tag-preserving walker (expected side) ----------
#
# An entry is (name: bytes, tag, value). value: None for NULL/TRUE/
# FALSE, int, ipaddress, bytes (STR, BIN, reserved), a list of entries
# (KVL) or a list of bytes (STRLIST). Unlike xnap.Reader.kv it keeps
# STR and names as bytes, and it returns the entries of a reserved type
# (SPEC 2.2), which Reader.kv leaves out.

def walk_kvs(data, depth=0):
    r = xnap.Reader(data)
    out = []
    while r.pos < r.end:
        n = r.varint()
        r.need(n)
        name = bytes(data[r.pos:r.pos + n])
        r.pos += n
        out.append((name,) + walk_val(r, depth))
    return out


def walk_val(r, depth):
    r.need(1)
    tag = r.data[r.pos]
    if tag in (xnap.VT_NULL, xnap.VT_TRUE, xnap.VT_FALSE):
        r.pos += 1
        return tag, None
    if tag in SCALARS:
        return tag, r.val()
    r.pos += 1
    if tag == xnap.VT_KVL:
        if depth >= xnap.MAX_KVL_DEPTH:
            raise xnap.ProtoError("kvl nested too deep")
        n = r.varint()
        r.need(n)
        sub = r.data[r.pos:r.pos + n]
        r.pos += n
        return tag, walk_kvs(sub, depth + 1)
    if tag == xnap.VT_STRLIST:
        items = []
        for _ in range(r.varint()):
            n = r.varint()
            r.need(n)
            items.append(bytes(r.data[r.pos:r.pos + n]))
            r.pos += n
        return tag, items
    # STR, BIN and reserved tags: varint byte-len + bytes
    n = r.varint()
    r.need(n)
    v = bytes(r.data[r.pos:r.pos + n])
    r.pos += n
    return tag, v


GENERIC_BITS = {"fin": xnap.FL_FIN, "abort": xnap.FL_ABORT}
TYPE_BITS = {
    xnap.FT_NOTIFY: {"has_body": xnap.FL_NOTIFY_HAS_BODY,
                     "async": xnap.FL_NOTIFY_ASYNC,
                     "full_body": xnap.FL_NOTIFY_FULL_BODY},
    xnap.FT_BODY: {"last": xnap.FL_BODY_LAST,
                   "truncated": xnap.FL_BODY_TRUNCATED},
}


def flag_bits(ftype, flags):
    """(names of the known bits set, the type-specific bit fields the
    frame type has)"""
    known = dict(GENERIC_BITS, **TYPE_BITS.get(ftype, {}))
    return (sorted(k for k, m in known.items() if flags & m),
            sorted(TYPE_BITS.get(ftype, {})))


def frame_len(f):
    return (HEADER_LEN + len(xnap.enc_varint(f.sid))
            + len(xnap.enc_varint(f.fid)) + len(f.payload))


def norm_frame(pkt, stream, src, f):
    """an xnap.Frame in the shape pdml_frame() gives"""
    out = {"pkt": pkt, "stream": stream, "src": src, "type": f.type,
           "flags": f.flags, "sid": f.sid, "fid": f.fid,
           "len": frame_len(f), "plen": len(f.payload),
           "bits": flag_bits(f.type, f.flags),
           "body": None, "msg": None, "kvs": None}
    if f.type == xnap.FT_BODY:
        out["body"] = bytes(f.payload)
    elif f.type == xnap.FT_NOTIFY:
        r = xnap.Reader(f.payload)
        n = r.varint()
        r.need(n)
        out["msg"] = bytes(f.payload[r.pos:r.pos + n])
        out["kvs"] = walk_kvs(f.payload[r.pos + n:])
    elif f.type in KV_TYPES:
        out["kvs"] = walk_kvs(f.payload)
    return out


def expected_frames(records):
    """records: (pkt, stream, src, payload) of the data packets in
    order. Splits each (stream, direction) with xnap.feed one packet at
    a time, so each frame is keyed to the packet that completes it."""
    bufs = {}
    out = []
    for pkt, stream, src, payload in records:
        key = (stream, src)
        frames, bufs[key] = xnap.feed(bufs.get(key, b"") + payload)
        out += [norm_frame(pkt, stream, src, f) for f in frames]
    for key, rest in bufs.items():
        assert rest == b"", "partial frame left in %r" % (key,)
    return out


HEADER_KEYS = ("pkt", "stream", "src", "type", "flags", "sid", "fid",
               "len", "plen", "bits", "body")


def headers(frames):
    return [{k: f[k] for k in HEADER_KEYS} for f in frames]


def payloads(frames):
    return [{"pkt": f["pkt"], "type": f["type"], "msg": f["msg"],
             "kvs": f["kvs"]} for f in frames]


def frame_ids(frames):
    """a key per frame, (pkt, sid, k): the k-th frame on that sid in the
    packet, so two frames of one packet on one sid stay apart"""
    seen = {}
    out = []
    for f in frames:
        key = (f["pkt"], f["sid"])
        out.append(key + (seen.get(key, 0),))
        seen[key] = seen.get(key, 0) + 1
    return out


def expected_pairs(frames, times):
    """{verdict id: (notify pkt, latency)}, {notify id: verdict pkt}
    from the expected frames, ids as frame_ids gives: a VERDICT pairs
    with the last NOTIFY on its (tcp.stream, sid)"""
    notify = {}
    verdict_of = {}
    notify_of = {}
    for fid, f in zip(frame_ids(frames), frames):
        key = (f["stream"], f["sid"])
        if f["type"] == xnap.FT_NOTIFY:
            notify[key] = fid
        elif f["type"] == xnap.FT_VERDICT and key in notify:
            n = notify[key]
            verdict_of[fid] = (n[0], times[f["pkt"]] - times[n[0]])
            notify_of[n] = f["pkt"]
    return verdict_of, notify_of


# ---------- synthetic pcap writer ----------

L2_L4_HDR = 14 + 20 + 20    # Ethernet + IPv4 + TCP before each payload

class Pcap:
    """classic libpcap, LINKTYPE_ETHERNET, IPv4/TCP over 127.0.0.1 with
    zero checksums. Each conn starts with SYN / SYN-ACK / ACK so a
    heuristic sees its start; seq/ack numbers are exact. Packet times
    step by dt_us (microsecond pcap)."""

    def __init__(self):
        self.t_us = 1_700_000_000_000_000
        self.pkts = []          # (time us, ethernet frame)
        self.records = []       # (pkt, stream, src port, payload)
        self.times = {}         # pkt -> Decimal seconds
        self.conns = 0

    def conn(self, cport=None, sport=AGENT_PORT):
        c = Conn(self, self.conns, cport or 40000 + self.conns, sport)
        self.conns += 1
        return c

    def add(self, sport, dport, seq, ack, flags, data, dt_us):
        tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4,
                          flags, 65535, 0, 0) + data
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0,
                         64, 6, 0, bytes([127, 0, 0, 1]),
                         bytes([127, 0, 0, 1])) + tcp
        eth = b"\x00" * 12 + b"\x08\x00" + ip
        assert len(eth) == L2_L4_HDR + len(data)
        self.t_us += dt_us
        self.pkts.append((self.t_us, eth))
        pkt = len(self.pkts)
        self.times[pkt] = Decimal(self.t_us) / 1000000
        return pkt

    def to_bytes(self, snaplen=65535):
        """the pcap, each packet cut to snaplen bytes (tcpdump -s)"""
        out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                    snaplen, 1))
        for t_us, p in self.pkts:
            out += struct.pack("<IIII", t_us // 1000000, t_us % 1000000,
                               min(len(p), snaplen), len(p)) + p[:snaplen]
        return bytes(out)


class Conn:
    FIN, SYN, ACK, PSH = 0x01, 0x02, 0x10, 0x08

    def __init__(self, pcap, stream, cport, sport):
        self.p = pcap
        self.stream = stream
        self.port = {False: cport, True: sport}    # by from_agent
        self.seq = {False: 1000, True: 5000}
        pcap.add(cport, sport, 999, 0, self.SYN, b"", 1000)
        pcap.add(sport, cport, 4999, 1000, self.SYN | self.ACK, b"", 10)
        pcap.add(cport, sport, 1000, 5000, self.ACK, b"", 10)

    def send(self, data, agent=False, cuts=None, dt_us=100):
        """data in segments of the sizes in cuts (default one), the
        first one dt_us after the previous packet, the rest 1 us
        apart. Returns the packet numbers."""
        cuts = cuts or [len(data)]
        assert sum(cuts) == len(data) and all(cuts)
        src, dst = self.port[agent], self.port[not agent]
        out = []
        pos = 0
        for i, n in enumerate(cuts):
            seg = data[pos:pos + n]
            pos += n
            pkt = self.p.add(src, dst, self.seq[agent], self.seq[not agent],
                             self.PSH | self.ACK, seg, dt_us if i == 0 else 1)
            self.seq[agent] += n
            self.p.records.append((pkt, self.stream, src, seg))
            out.append(pkt)
        return out

    def close(self):
        """FIN each way, then the last ACK"""
        c, s = self.port[False], self.port[True]
        ce, se = self.seq[False], self.seq[True]
        self.p.add(c, s, ce, se, self.FIN | self.ACK, b"", 10)
        self.p.add(s, c, se, ce + 1, self.FIN | self.ACK, b"", 10)
        self.p.add(c, s, ce + 1, se + 1, self.ACK, b"", 10)


def cuts_at(total, offsets):
    """segment sizes for cuts at the given absolute offsets"""
    edges = [0] + sorted(offsets) + [total]
    return [b - a for a, b in zip(edges, edges[1:])]


# ---------- synthetic streams ----------

def u64(v):
    return xnap.Raw(xnap.VT_UINT64, xnap.enc_varint(v))


def u32(v):
    return xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(v))


def i32(v):
    return xnap.Raw(xnap.VT_INT32, xnap.enc_varint((v << 1) ^ (v >> 31)))


def kvs(entries):
    return b"".join(xnap.enc_kv(k, v) for k, v in entries)


def notify(sid, fid, flags, msg, fields):
    m = msg.encode()
    return xnap.enc_frame(xnap.FT_NOTIFY, flags, sid, fid,
                          xnap.enc_varint(len(m)) + m + kvs(fields))


def hello(ftype, mfs=16384, idname="engine-id", idval="test/1"):
    return xnap.enc_frame(ftype, 0, 0, 0, kvs([
        ("version", u64(xnap.VERSION)), ("max-frame-size", u64(mfs)),
        ("max-streams", u64(4096)), (idname, idval),
        ("capabilities", u64(31))]))


def agent_hello(mfs=16384):
    return hello(xnap.FT_AGENT_HELLO, mfs, "agent-id", "stub/1")


def nested(levels):
    """a KVL value whose innermost KVL is at `levels` when it is a
    top-level payload entry's value"""
    v = [("leaf", True)]
    for _ in range(levels - 1):
        v = [("d", v)]
    return v


ALL_TYPES = [
    ("method", "GET"),
    ("uri", "/page?q=1&lang=en"),
    ("null", None), ("yes", True), ("no", False),
    ("i32", i32(-7)), ("i32max", i32(2**31 - 1)), ("i32min", i32(-2**31)),
    ("i64", -5), ("i64min", -2**63), ("i64max", 2**63 - 1),
    ("u32", u32(4000000000)), ("u64", u64(2**64 - 1)), ("u64zero", u64(0)),
    ("u64big", u64(2**53 + 1)),
    ("ip4", ipaddress.ip_address("10.1.2.3")),
    ("ip6", ipaddress.ip_address("2001:db8::1")),
    ("ip6mapped", ipaddress.ip_address("::ffff:1.2.3.4")),
    ("empty", ""), ("emptybin", b""), ("bin", bytes(range(256))),
    ("long", "a" + "\u00e9" * 40),     # label cut inside a 2-byte char
    ("ctl", "tab\there"), ("nul", "a\x00b"),
    ("headers", [("accept", "*/*"), ("x-dup", "a"), ("x-dup", "b")]),
    ("emptykvl", []),
    ("list", xnap.StrList(["a", "bc", ""])), ("emptylist", xnap.StrList([])),
    ("future", xnap.Raw(0x0D, xnap.enc_varint(3) + b"xyz")),
    ("after", "still decoded"),
]


def all_types_pcap():
    """every value type, every flag, every frame type, and frames cut
    inside the frame-len varint, inside the header, mid-payload, one
    byte at a time, and three frames in one segment"""
    eng = [
        hello(xnap.FT_ENGINE_HELLO),
        notify(1, 0, xnap.FL_NOTIFY_HAS_BODY | xnap.FL_NOTIFY_ASYNC
               | xnap.FL_NOTIFY_FULL_BODY, "http-request", ALL_TYPES),
        xnap.enc_frame(xnap.FT_BODY, 0, 1, 1, b"B" * 300),
        xnap.enc_frame(xnap.FT_BODY, xnap.FL_BODY_LAST
                       | xnap.FL_BODY_TRUNCATED | xnap.FL_FIN, 1, 2, b"tail"),
        notify(3, 0, 0, "http-request",
               [("uri", "/deep"), ("deep", nested(xnap.MAX_KVL_DEPTH))]),
        xnap.enc_frame(xnap.FT_PING, 0, 0, 0, kvs([("data", b"\x01" * 8)])),
        xnap.enc_frame(xnap.FT_ABORT, xnap.FL_ABORT | xnap.FL_FIN, 5, 1,
                       kvs([("reason", "client gone")])),
        notify(301, 2**40, xnap.FL_FIN, "http-response",
               [("status", u64(200)), ("ttfb", u32(17))]),
        xnap.enc_frame(xnap.FT_PONG, 0, 0, 0, kvs([("data", b"\x02" * 8)])),
        xnap.enc_frame(xnap.FT_DISCON, 0, 0, 0,
                       kvs([("code", u32(0)), ("reason", "bye")])),
    ]
    agt = [
        agent_hello(),
        xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, 1, 0, kvs([
            ("action", "allow"),
            ("add-headers", [("x-a", "1"), ("x-b", "2")])])),
        xnap.enc_frame(xnap.FT_CONTROL, 0, 2, 0, kvs([
            ("op", "purge"), ("keys", xnap.StrList(["k1", "k2"]))])),
        xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, 3, 0,
                       kvs([("action", "deny"), ("status", u64(403))])),
        xnap.enc_frame(xnap.FT_PING, 0, 0, 0, kvs([("data", b"\x02" * 8)])),
        xnap.enc_frame(xnap.FT_PONG, 0, 0, 0, kvs([("data", b"\x01" * 8)])),
        xnap.enc_frame(xnap.FT_DISCON, 0, 0, 0,
                       kvs([("code", u32(0)), ("reason", "bye")])),
    ]
    assert len(eng[1]) > 200 and eng[1][0] & 0x80   # 2-byte frame-len
    start = []
    pos = 0
    for f in eng:
        start.append(pos)
        pos += len(f)
    data = b"".join(eng)
    n1 = start[1]
    offs = [n1 + 1,                     # inside the frame-len varint
            n1 + 2 + 3,                 # inside the header (flags)
            n1 + len(eng[1]) // 2,      # mid-payload
            start[2],                   # NOTIFY ends
            start[5]]                   # BODY, BODY, NOTIFY: 3 frames
    offs += range(start[5] + 1, start[6])   # PING byte by byte
    offs.append(start[6])
    segs = cuts_at(len(data), offs)

    p = Pcap()
    c = p.conn()
    c.send(data[:sum(segs[:1])], cuts=segs[:1])
    c.send(agt[0], agent=True)
    pos = segs[0]
    for i, n in enumerate(segs[1:], 1):
        c.send(data[pos:pos + n])
        pos += n
        if i == 4:
            c.send(agt[1] + agt[2], agent=True, cuts=[7, len(agt[1]) - 7,
                                                      len(agt[2])])
        if i == 5:
            c.send(agt[3], agent=True)
    c.send(b"".join(agt[4:]), agent=True)
    return p


def pairing_pcap():
    """an ASYNC NOTIFY with no VERDICT, a NOTIFY answered 2.5 ms later,
    a VERDICT on a sid no NOTIFY opened, and two NOTIFYs on one sid in
    one segment, the second one answered"""
    p = Pcap()
    c = p.conn()
    c.send(hello(xnap.FT_ENGINE_HELLO))
    c.send(agent_hello(), agent=True)
    c.send(notify(1, 0, xnap.FL_NOTIFY_ASYNC, "http-request",
                  [("uri", "/async")]))
    c.send(notify(3, 0, 0, "http-request", [("uri", "/sync")]))
    c.send(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, 3, 0,
                          kvs([("action", "allow")])),
           agent=True, dt_us=2500)
    c.send(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, 7, 0,
                          kvs([("action", "allow")])), agent=True)
    c.send(notify(9, 0, 0, "http-request", [("uri", "/first")])
           + notify(9, 0, 0, "http-request", [("uri", "/second")]))
    c.send(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, 9, 0,
                          kvs([("action", "allow")])), agent=True)
    return p


def ping(sid=0):
    return xnap.enc_frame(xnap.FT_PING, 0, sid, 0, kvs([("data", b"pp")]))


def verdict(sid, action="allow"):
    return xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                          kvs([("action", action)]))


def bad_len_pcap(head):
    """head (a bad frame-len and a few bytes) engine->agent, then a PING
    each way"""
    p = Pcap()
    c = p.conn()
    c.send(head)
    c.send(ping())
    c.send(ping(), agent=True)
    return p


# a bad frame-len at the start of the engine->agent direction, the
# experts it gets and the text of its bad_len / too_big
BAD_LENGTHS = {
    "len5": (xnap.enc_varint(5) + b"\x08\x00\x00\x00\x00",
             ["xngin.expert.bad_len"], "frame-len 5 < 6"),
    "overlong": (b"\x80" * 10 + b"\x01" + b"\x08" + b"\x00" * 10,
                 ["xngin.expert.bad_len"],
                 "frame-len varint longer than 10 bytes"),
    # one too_big at once, with no wait for 20000 bytes
    "too_big": (xnap.enc_varint(20000) + b"\x04" + b"\x00" * 100,
                ["xngin.expert.too_big"],
                "frame-len 20000 > max-frame-size 16384"),
    # 10-byte varints >= 2^64: 2^64 + 2^63 - 1, then 2^64 + 100, whose
    # low 64 bits (100) are under the cap
    "overflow": (b"\xff" * 9 + b"\x7f" + b"\x08" + b"\x00" * 10,
                 ["xngin.expert.overflow", "xngin.expert.too_big"],
                 "frame-len over 64 bits > max-frame-size 16384"),
    "overflow_wraps": (b"\xe4" + b"\x80" * 8 + b"\x02" + b"\x08"
                       + b"\x00" * 10,
                       ["xngin.expert.overflow", "xngin.expert.too_big"],
                       "frame-len over 64 bits > max-frame-size 16384"),
}


def too_deep_pcap():
    """a KVL 33 deep, then an entry of the payload's own list"""
    p = Pcap()
    p.conn().send(xnap.enc_frame(xnap.FT_VERDICT, 0, 1, 0, kvs([
        ("deep", nested(xnap.MAX_KVL_DEPTH + 1)), ("after", "x")])),
        agent=True)
    return p


def trunc_str_pcap():
    payload = (xnap.enc_kv("ok", "fine") + xnap.enc_varint(1) + b"k"
               + bytes([xnap.VT_STR]) + xnap.enc_varint(50) + b"short")
    p = Pcap()
    p.conn().send(xnap.enc_frame(xnap.FT_VERDICT, 0, 1, 0, payload),
                  agent=True)
    return p


def pad_to(frame_fn, size):
    """frame_fn(pad bytes) -> frame; pad so frame-len == size"""
    flen0 = xnap.Reader(frame_fn(b"")).varint()
    for k in range(max(0, size - flen0 - 4), size - flen0 + 1):
        f = frame_fn(b"x" * k)      # the BIN length varint grows too
        if xnap.Reader(f).varint() == size:
            return f
    raise AssertionError("cannot pad to %d" % size)


def big_notify(sid, size):
    return pad_to(lambda pad: notify(sid, 0, 0, "http-request",
                                     [("uri", "/"), ("pad", pad)]), size)


def big_verdict(sid, size):
    return pad_to(lambda pad: xnap.enc_frame(
        xnap.FT_VERDICT, 0, sid, 0, kvs([("action", "allow"),
                                         ("pad", pad)])), size)


def bad_agent_hello(mfs, tail):
    """an AGENT_HELLO with version and max-frame-size mfs, then the raw
    tail bytes"""
    return xnap.enc_frame(xnap.FT_AGENT_HELLO, 0, 0, 0, kvs([
        ("version", u64(xnap.VERSION)), ("max-frame-size", u64(mfs))])
        + tail)


NAME_PAST_END = xnap.enc_varint(20) + b"abc"    # a KV name runs past
RESERVED_VALUE = xnap.Raw(0x0D, xnap.enc_varint(1) + b"x")


def mfs_hello(*values):
    """an AGENT_HELLO with version, then a max-frame-size entry per value
    (an int, or a raw value)"""
    return xnap.enc_frame(xnap.FT_AGENT_HELLO, 0, 0, 0, kvs(
        [("version", u64(xnap.VERSION))]
        + [("max-frame-size", v if isinstance(v, xnap.Raw) else u64(v))
           for v in values]))

# the frame-len cap: (ENGINE_HELLO max-frame-size (None: no HELLOs), the
# AGENT_HELLOs, extra tshark args, the cap that results, the experts on
# the last AGENT_HELLO as (site, expert) like BAD_FRAMES). The engine
# fails a HELLO that does not wholly decode, and a second AGENT_HELLO:
# their max-frame-size is not applied.
CAPS = {
    "default": (None, [], [], 16384, []),
    "agent_lowers": (16384, [agent_hello(1024)], [], 1024, []),
    # the lower one stays
    "engine_lowers": (1024, [agent_hello(2048)], [], 1024, []),
    # never above the pref
    "no_raise": (32768, [agent_hello(32768)], [], 16384, []),
    "pref": (None, [], ["-o", "xngin.max_frame_size:1024"], 1024, []),
    # under 1024 (SPEC 4.4): flagged, not applied
    "too_small": (16384, [agent_hello(0)], [], 16384, [
        (("kv", b"max-frame-size"), "xngin.expert.small_max_frame")]),
    "bad_kv": (16384, [bad_agent_hello(1024, NAME_PAST_END)], [], 16384,
               [(("kv", None), "xngin.expert.malformed")]),
    "bad_nested_kv": (16384, [bad_agent_hello(1024, xnap.enc_kv(
        "k", xnap.Raw(xnap.VT_KVL, xnap.enc_varint(len(NAME_PAST_END))
                      + NAME_PAST_END)))], [], 16384,
        [(("kv", None), "xngin.expert.malformed")]),
    "too_deep": (16384, [bad_agent_hello(1024, kvs([
        ("deep", nested(xnap.MAX_KVL_DEPTH + 1))]))], [], 16384,
        [(("kv", b"d"), "xngin.expert.too_deep")]),
    "second_hello": (16384, [agent_hello(), agent_hello(1024)], [], 16384,
                     [(None, "xngin.expert.repeat_hello")]),
    # the engine takes the last max-frame-size entry not of a reserved
    # type
    "last_lowers": (16384, [mfs_hello(16384, 1024)], [], 1024, []),
    "last_keeps": (16384, [mfs_hello(1024, 16384)], [], 16384, []),
    "reserved_first": (16384, [mfs_hello(RESERVED_VALUE, 1024)], [], 1024,
                       [(("kv", b"max-frame-size"),
                         "xngin.expert.reserved_type")]),
    "reserved_last": (16384, [mfs_hello(1024, RESERVED_VALUE)], [], 1024,
                      [(("kv", b"max-frame-size"),
                        "xngin.expert.reserved_type")]),
}


def cap_pcap(name):
    """CAPS[name]'s HELLOs, then each way a frame of exactly its cap and
    one a byte over it"""
    engine_mfs, agent_hellos, _, cap, _ = CAPS[name]
    p = Pcap()
    c = p.conn()
    if engine_mfs is not None:
        c.send(hello(xnap.FT_ENGINE_HELLO, engine_mfs))
        for h in agent_hellos:
            c.send(h, agent=True)
    c.send(big_notify(1, cap))
    c.send(big_verdict(1, cap), agent=True)
    c.send(big_notify(3, cap + 1))
    c.send(big_verdict(3, cap + 1), agent=True)
    return p


def bstr(b):
    """a STR value with arbitrary (maybe invalid UTF-8) bytes"""
    return xnap.Raw(xnap.VT_STR, xnap.enc_varint(len(b)) + b)


def bad_utf8_pcap():
    p = Pcap()
    c = p.conn()
    c.send(notify(1, 0, 0, "http-request", [
        ("uri", bstr(b"/\xff\xfe")), (b"h\xc0dr", "ok"),
        ("headers", [(b"\xe2\x28\xa1", bstr(b"v\x80"))])]))
    return p


def ping_kv(raw):
    """a PING whose payload is the entry ok: "fine", then raw"""
    return xnap.enc_frame(xnap.FT_PING, 0, 0, 0,
                          xnap.enc_kv("ok", "fine") + raw)


def entry_k(value):
    """an entry named k with the raw value bytes (tag first)"""
    return xnap.enc_varint(1) + b"k" + value


MALFORMED = "xngin.expert.malformed"
SITE_K = ("kv", b"k")
OK_ENTRY = (b"ok", xnap.VT_STR, b"fine")    # ping_kv's first entry, decoded

# one bad engine->agent frame each, where its experts sit (None for the
# frame, ("kv", name) for the innermost entry holding it) and the first
# entry that must still decode before it (None: no check). A PING
# follows the frame and must still decode.
BAD_FRAMES = {
    "tag_past_end": (ping_kv(entry_k(b"")), [(SITE_K, MALFORMED)],
                     OK_ENTRY),
    "ipv4_short": (ping_kv(entry_k(bytes([xnap.VT_IPV4]) + b"\x01\x02")),
                   [(SITE_K, MALFORMED)], OK_ENTRY),
    "ipv6_short": (ping_kv(entry_k(bytes([xnap.VT_IPV6]) + b"\x00" * 10)),
                   [(SITE_K, MALFORMED)], OK_ENTRY),
    "int_short": (ping_kv(entry_k(bytes([xnap.VT_INT64]) + b"\x80")),
                  [(SITE_K, MALFORMED)], OK_ENTRY),
    "int_overlong": (ping_kv(entry_k(bytes([xnap.VT_UINT64])
                                     + b"\x80" * 10 + b"\x01")),
                     [(SITE_K, MALFORMED)], OK_ENTRY),
    "strlist_count": (ping_kv(entry_k(bytes([xnap.VT_STRLIST])
                                      + xnap.enc_varint(5))),
                      [(SITE_K, MALFORMED)], OK_ENTRY),
    "strlist_item": (ping_kv(entry_k(
        bytes([xnap.VT_STRLIST]) + xnap.enc_varint(2) + xnap.enc_varint(1)
        + b"a" + xnap.enc_varint(9) + b"bc")), [(SITE_K, MALFORMED)],
        OK_ENTRY),
    "bin_len": (ping_kv(entry_k(bytes([xnap.VT_BIN]) + xnap.enc_varint(50)
                                + b"xy")), [(SITE_K, MALFORMED)], OK_ENTRY),
    "kvl_len": (ping_kv(entry_k(bytes([xnap.VT_KVL]) + xnap.enc_varint(50)
                                + b"xy")), [(SITE_K, MALFORMED)], OK_ENTRY),
    "reserved_len": (ping_kv(entry_k(b"\x0d" + xnap.enc_varint(50)
                                     + b"xy")), [(SITE_K, MALFORMED)],
                     OK_ENTRY),
    "name_len": (ping_kv(xnap.enc_varint(20) + b"abc"),
                 [(("kv", None), MALFORMED)], OK_ENTRY),
    "msg_len": (xnap.enc_frame(xnap.FT_NOTIFY, 0, 1, 0,
                               xnap.enc_varint(30) + b"http"),
                [(None, MALFORMED)], None),
    # frame-len 6, the least accepted: type, flags, sid and no fid
    "no_fid": (xnap.enc_varint(6) + bytes([xnap.FT_PING]) + b"\x00" * 5,
               [(None, MALFORMED)], None),
    "unknown_type": (xnap.enc_frame(0x0B, 0, 0, 0, b"abc"),
                     [(None, "xngin.expert.unknown_type")], None),
    # 10-byte varints >= 2^64: shown with the bits above 63 dropped
    "uint_overflow": (ping_kv(xnap.enc_kv("big", xnap.Raw(
        xnap.VT_UINT64, b"\xff" * 9 + b"\x7f")) + xnap.enc_kv("after", "x")),
        [(("kv", b"big"), "xngin.expert.overflow")], OK_ENTRY),
    "sid_overflow": (xnap.enc_frame(xnap.FT_PING, 0, 2**70 - 1, 0,
                                    kvs([("ok", "fine")])),
                     [(None, "xngin.expert.overflow")], OK_ENTRY),
    # a STR byte-len of 2^64 + 100: runs past the frame, though its low
    # 64 bits (100) would not
    "len_overflow": (ping_kv(entry_k(bytes([xnap.VT_STR]) + b"\xe4"
                                     + b"\x80" * 8 + b"\x02" + b"xy")),
                     [(SITE_K, "xngin.expert.overflow"), (SITE_K, MALFORMED)],
                     OK_ENTRY),
}

# the text of experts of BAD_FRAMES cases, in order: {name: [(expert,
# text)]}
BAD_FRAME_TEXTS = {
    "bin_len": [(MALFORMED, "BIN length 50 runs past the end")],
    "len_overflow": [
        ("xngin.expert.overflow", "STR length varint over 64 bits"),
        (MALFORMED, "STR length over 64 bits runs past the end")],
}


def bad_frame_pcap(frame):
    p = Pcap()
    c = p.conn()
    c.send(frame)
    c.send(ping())
    return p


def big_engine_hello(size):
    """an ENGINE_HELLO of frame-len size, version first"""
    return pad_to(lambda pad: xnap.enc_frame(
        xnap.FT_ENGINE_HELLO, 0, 0, 0, kvs([
            ("version", u64(xnap.VERSION)), ("max-frame-size", u64(16384)),
            ("pad", pad)])), size)


def multi_conn(split=20):
    """conns A and B interleaved, with the same sids, then C on A's
    address/port pair after A closes (port reuse, as an engine reconnect
    makes), then D, whose engine side the capture missed, and E on D's
    pair: no state crosses from one conn to another. The ENGINE_HELLOs
    of C and E are over A's and D's cap and come in two segments, the
    first split bytes long."""
    p = Pcap()
    a, b = p.conn(), p.conn()
    for c in (a, b):
        c.send(hello(xnap.FT_ENGINE_HELLO))
    a.send(agent_hello(1024), agent=True)
    b.send(agent_hello(), agent=True)
    a.send(notify(1, 0, 0, "http-request", [("uri", "/a")]))
    b.send(big_notify(3, 1500))         # A's cap is not B's
    b.send(verdict(1), agent=True)      # A's NOTIFY on sid 1 is not B's
    a.send(big_notify(5, 1500))         # too big on A: desyncs that way
    b.send(ping())                      # B's same direction decodes
    a.send(ping())
    a.close()
    c = p.conn(cport=a.port[False])
    # A's desync and cap must not swallow its first segment, which may
    # end inside the HELLO's header
    h = big_engine_hello(1500)
    c.send(h, cuts=[split, len(h) - split])
    c.send(agent_hello(), agent=True)
    c.send(big_notify(3, 1500))         # A's cap and desync are gone
    c.send(verdict(1), agent=True)      # and so is A's NOTIFY on sid 1
    c.send(notify(7, 0, 0, "http-request", [("uri", "/c")]))
    c.send(verdict(7), agent=True)
    d = p.conn()
    d.send(agent_hello(1024), agent=True)
    d.close()
    e = p.conn(cport=d.port[False])
    e.send(h, cuts=[split, len(h) - split])
    e.send(agent_hello(), agent=True)   # E's own first AGENT_HELLO
    e.send(big_notify(9, 1500))         # D's cap is gone
    e.send(verdict(9), agent=True)
    return p


def heuristic_conns():
    """not on the agent port: a conn whose capture starts at the
    AGENT_HELLO, with the start of the next frame in its segment; one
    whose ENGINE_HELLO puts max-frame-size before version; one whose
    AGENT_HELLO is empty, with a version entry past its frame-len; one
    whose AGENT_HELLO ends at the version entry's value tag"""
    p = Pcap()
    a = p.conn(sport=9000)
    ah, v = agent_hello(), verdict(1)
    a.send(ah + v, agent=True, cuts=[len(ah) + 4, len(v) - 4])
    a.send(ping())
    b = p.conn(sport=9001)
    b.send(xnap.enc_frame(xnap.FT_ENGINE_HELLO, 0, 0, 0, kvs([
        ("max-frame-size", u64(16384)), ("version", u64(xnap.VERSION))])))
    b.send(ping())
    c = p.conn(sport=9002)
    c.send(xnap.enc_frame(xnap.FT_AGENT_HELLO, 0, 0, 0, b"")
           + kvs([("version", u64(xnap.VERSION))]), agent=True)
    c.send(ping())
    d = p.conn(sport=9003)
    d.send(xnap.enc_frame(xnap.FT_AGENT_HELLO, 0, 0, 0,
                          xnap.enc_varint(7) + b"version"
                          + bytes([xnap.VT_UINT64])), agent=True)
    d.send(ping())
    return p


def multi_frame_pcap():
    """the pairing pcap, then two frames in one segment and one more
    segment: a snaplen can cut the second frame of a segment"""
    p = pairing_pcap()
    c = p.conn()
    c.send(ping(1) + notify(9, 0, 0, "http-request", [("uri", "/x" * 9)]))
    c.send(ping(5))
    return p


# ---------- tshark ----------

def _memfd(name, data):
    fd = os.memfd_create(name, 0)
    try:
        with open(fd, "wb", closefd=False) as f:
            f.write(data)
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise
    return fd


def tshark(home, pcap, args, script=False):
    """run tshark on the pcap bytes; returns (stdout bytes, stderr less
    the root warning)"""
    fds = []
    try:
        cmd = [TSHARK, "-n"]
        if script:
            assert os.path.exists(SCRIPT), \
                "dissector script tools/wireshark/xngin.lua is missing"
            with open(SCRIPT, "rb") as f:
                fds.append(_memfd("xngin.lua", f.read()))
            cmd += ["-X", "lua_script:/dev/fd/%d" % fds[-1]]
        fds.append(_memfd("capture", pcap))
        cmd += ["-r", "/dev/fd/%d" % fds[-1]] + TCP_PREFS + list(args)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": home, "XDG_CONFIG_HOME": home,
               "XDG_DATA_HOME": home, "WIRESHARK_CONFIG_DIR": home}
        p = subprocess.run(cmd, pass_fds=fds, env=env, capture_output=True,
                           timeout=300)
    finally:
        for fd in fds:
            os.close(fd)
    err = p.stderr.decode(errors="replace")
    assert p.returncode == 0, "tshark failed (%d): %s" % (p.returncode, err)
    return p.stdout, tshark_stderr(err)


# the line tshark prints when run as root (as in a container), from its
# format string: not an error, so every run drops it from stderr
ROOT_WARNING = re.compile(
    r'Running as user "[^"\n]*" and group "[^"\n]*"\. '
    r'This could be dangerous\.')


def tshark_stderr(err):
    """err without tshark's root warning lines"""
    return "".join(line for line in err.splitlines(keepends=True)
                   if not ROOT_WARNING.fullmatch(line.rstrip("\r\n")))


@pytest.fixture(scope="session")
def ws_home(tmp_path_factory):
    """an empty HOME / config dir for tshark"""
    return str(tmp_path_factory.mktemp("wshome"))


_records_cache = {}


def payload_records(home, pcap, conns="tcp.port == %d" % AGENT_PORT):
    """(records, times) from plain tshark (no dissector): the data
    packets of the conns the display filter conns matches"""
    key = (pcap, conns)
    if key not in _records_cache:
        out, err = tshark(home, pcap, [
            "-Y", "(%s) && tcp.len > 0" % conns,
            "-T", "fields", "-E", "separator=/t",
            "-e", "frame.number", "-e", "tcp.stream", "-e", "tcp.srcport",
            "-e", "frame.time_epoch", "-e", "tcp.payload"])
        assert err.strip() == "", err
        records = []
        times = {}
        for line in out.decode().splitlines():
            num, stream, src, t, payload = line.split("\t")
            records.append((int(num), int(stream), int(src),
                            bytes.fromhex(payload.replace(":", ""))))
            times[int(num)] = Decimal(t)
        _records_cache[key] = (records, times)
    return _records_cache[key]


def capture_bytes():
    with open(CAPTURE, "rb") as f:
        return f.read()


@pytest.fixture(scope="session")
def capture(ws_home):
    """the recorded capture: (pcap bytes, its expected frames, packet
    times)"""
    pcap = capture_bytes()
    records, times = payload_records(ws_home, pcap)
    return pcap, expected_frames(records), times


# ---------- PDML side ----------

class Packet:
    def __init__(self, elem):
        self.elem = elem
        self.num = int(_field(elem, "frame.number").get("show"))
        s = _field(elem, "tcp.stream")
        self.stream = int(s.get("show")) if s is not None else None
        s = _field(elem, "tcp.srcport")
        self.src = int(s.get("show")) if s is not None else None
        self.protos = [p for p in elem.iter("proto")
                       if p.get("name") == "xngin"]
        self.experts = [e.get("name") for e in elem.iter("field")
                        if e.get("name", "").startswith("xngin.expert.")]
        self.names = {e.get("name") for e in elem.iter()}
        # Wireshark's own experts on xngin items (e.g. a string's
        # "Trailing stray characters")
        self.foreign_experts = [
            e.get("showname") for p in self.protos for e in p.iter("field")
            if e.get("name") == "_ws.expert"
            and not any(c.get("name", "").startswith("xngin.expert.")
                        for c in e)]


def _field(elem, name):
    for e in elem.iter("field"):
        if e.get("name") == name:
            return e
    return None


def _own(elem):
    """items under elem, not descending into nested xngin.kv entries
    (which are yielded themselves)"""
    for ch in elem:
        yield ch
        if ch.get("name") != "xngin.kv":
            yield from _own(ch)


def _first(items, name):
    for e in items:
        if e.get("name") == name:
            return e
    return None


def _hex(e):
    return bytes.fromhex(e.get("value", "")) if e is not None else None


def _show_int(e):
    return int(e.get("show"), 0) if e is not None else None


def _value_int(e):
    return int(e.get("value"), 16) if e is not None else None


VALUE_FIELD = {
    xnap.VT_INT32: "xngin.kv.int", xnap.VT_INT64: "xngin.kv.int",
    xnap.VT_UINT32: "xngin.kv.uint", xnap.VT_UINT64: "xngin.kv.uint",
    xnap.VT_IPV4: "xngin.kv.ipv4", xnap.VT_IPV6: "xngin.kv.ipv6",
    xnap.VT_STR: "xngin.kv.str", xnap.VT_BIN: "xngin.kv.bin",
}


def pdml_kvs(elem):
    """the xngin.kv entries directly under elem, as walk_kvs gives"""
    return [pdml_kv(e) for e in _own(elem) if e.get("name") == "xngin.kv"]


def pdml_kv(entry):
    """(name, tag, value) as walk_kvs gives; checks xngin.kv.len against
    the value's items"""
    own = list(_own(entry))
    name = _hex(_first(own, "xngin.kv.name"))
    tag = _value_int(_first(own, "xngin.kv.type"))
    length = _show_int(_first(own, "xngin.kv.len"))
    if tag in (xnap.VT_NULL, xnap.VT_TRUE, xnap.VT_FALSE):
        return name, tag, None
    if tag == xnap.VT_KVL:
        sub = [e for e in own if e.get("name") == "xngin.kv"]
        if (_first(own, "xngin.expert.too_deep") is None
                and _first(own, "xngin.expert.malformed") is None):
            # decoded (an empty KVL too): its entries fill its byte-len
            assert length == sum(int(e.get("size")) for e in sub), name
        return name, tag, pdml_kvs(entry)
    if tag == xnap.VT_STRLIST:
        items = [_hex(e) for e in own if e.get("name") == "xngin.kv.item"]
        if _first(own, "xngin.expert.malformed") is None:
            assert length == len(items), name
        return name, tag, items
    want = VALUE_FIELD.get(tag, "xngin.kv.reserved")
    e = _first(own, want)
    if e is None:
        return name, tag, "<no %s>" % want
    if tag in (xnap.VT_INT32, xnap.VT_INT64, xnap.VT_UINT32,
               xnap.VT_UINT64):
        return name, tag, int(e.get("show"))
    if tag in (xnap.VT_IPV4, xnap.VT_IPV6):
        return name, tag, ipaddress.ip_address(e.get("show"))
    assert length == len(_hex(e)), name
    return name, tag, _hex(e)


def pdml_frame(pkt, proto):
    """an xngin proto in the shape norm_frame() gives, or None for a
    chunk with no frame header"""
    own = list(_own(proto))
    ftype = _value_int(_first(own, "xngin.type"))
    if ftype is None:
        return None
    sid = _first(own, "xngin.sid")
    fid = _first(own, "xngin.fid")
    flen = _show_int(_first(own, "xngin.len"))
    plen = None
    if None not in (flen, sid, fid):
        plen = (flen - HEADER_LEN - int(sid.get("size"))
                - int(fid.get("size")))
    bitf = [e for e in own
            if e.get("name", "").startswith("xngin.flags.")]
    generic = ["xngin.flags." + k for k in GENERIC_BITS]
    bits = (sorted(e.get("name")[12:] for e in bitf
                   if e.get("show") in ("True", "1")),
            sorted({e.get("name")[12:] for e in bitf
                    if e.get("name") not in generic}))
    out = {"pkt": pkt.num, "stream": pkt.stream, "src": pkt.src,
           "type": ftype, "flags": _value_int(_first(own, "xngin.flags")),
           "sid": _show_int(sid), "fid": _show_int(fid), "len": flen,
           "plen": plen, "bits": bits,
           "body": None, "msg": None, "kvs": None}
    if ftype == xnap.FT_BODY:
        out["body"] = _hex(_first(own, "xngin.body"))
        if out["body"] is None and plen == 0:
            out["body"] = b""       # an empty BODY may have no item
    elif ftype == xnap.FT_NOTIFY:
        out["msg"] = _hex(_first(own, "xngin.msg"))
        out["kvs"] = pdml_kvs(proto)
    elif ftype in KV_TYPES:
        out["kvs"] = pdml_kvs(proto)
    out["notify_in"] = _show_int(_first(own, "xngin.notify_in"))
    out["verdict_in"] = _show_int(_first(own, "xngin.verdict_in"))
    t = _first(own, "xngin.verdict_time")
    out["verdict_time"] = Decimal(t.get("show")) if t is not None else None
    out["experts"] = [e.get("name") for e in proto.iter("field")
                      if e.get("name", "").startswith("xngin.expert.")]
    return out


class Dissection:
    def __init__(self, packets):
        self.packets = packets
        self.frames = []
        for p in packets:
            for proto in p.protos:
                f = pdml_frame(p, proto)
                if f is not None:
                    self.frames.append(f)

    def pkt(self, num):
        return next(p for p in self.packets if p.num == num)

    def experts(self, name=None):
        """[(pkt, expert name)]"""
        return [(p.num, e) for p in self.packets for e in p.experts
                if name is None or e == name]

    def expert_sites(self, num):
        """[(site, expert name)] of packet num: site is None for a frame
        or chunk, ("kv", name) for the innermost entry holding it"""
        out = []

        def walk(elem, site):
            for ch in elem:
                n = ch.get("name", "")
                if n.startswith("xngin.expert."):
                    out.append((site, n))
                if n == "xngin.kv":
                    walk(ch, ("kv", _hex(_first(_own(ch), "xngin.kv.name"))))
                else:
                    walk(ch, site)

        for proto in self.pkt(num).protos:
            walk(proto, None)
        return out


_dissect_cache = {}


def check_stderr(err):
    """tshark exits 0 on a Lua error or a dissector bug: check stderr"""
    assert "Lua" not in err and "Dissector bug" not in err, err


def dissect(home, pcap, args=(), two_pass=False, allow_malformed=False):
    """tshark + the dissector -> Dissection, with the checks every run
    makes"""
    args = list(args) + (["-2"] if two_pass else []) + ["-T", "pdml"]
    key = (pcap, tuple(args))
    if key not in _dissect_cache:
        out, err = tshark(home, pcap, args, script=True)
        check_stderr(err)
        root = ET.fromstring(out)
        _dissect_cache[key] = [Packet(e) for e in root.iter("packet")]
    packets = _dissect_cache[key]
    check_packets(packets, allow_malformed)
    return Dissection(packets)


# a dissector bug: Wireshark 4.4+ and 4.2 name the marker differently
BUG_MARKERS = {"_ws.dissector_bug", "_ws.malformed.dissector_bug",
               "_ws.lua.error"}


def check_packets(packets, allow_malformed=False):
    """the PDML checks every dissect() run makes"""
    for p in packets:
        bad = BUG_MARKERS & p.names
        assert not bad, "packet %d: %s" % (p.num, sorted(bad))
        lua = [e.get("show") for e in p.elem.iter()
               if "Lua Error" in (e.get("show") or "")
               + (e.get("showname") or "")]
        assert not lua, "packet %d: %s" % (p.num, lua)
        if not allow_malformed:
            assert "_ws.malformed" not in p.names, \
                "packet %d is malformed" % p.num
        assert p.foreign_experts == [], (p.num, p.foreign_experts)
    assert any(p.protos for p in packets), "no xngin proto in the PDML"


# ---------- harness self-checks (no dissector) ----------

def test_walker_tricky_entries():
    payload = kvs([
        ("future", xnap.Raw(0x0D, xnap.enc_varint(3) + b"xyz")),
        ("empty", ""), ("emptybin", b""), ("emptykvl", []),
        ("emptylist", xnap.StrList([])), ("i64min", -2**63),
        ("i64max", 2**63 - 1), ("u64max", u64(2**64 - 1)),
        ("after", "x")])
    # the reserved tag is stepped over and the next entry still read
    assert walk_kvs(payload) == [
        (b"future", 0x0D, b"xyz"), (b"empty", xnap.VT_STR, b""),
        (b"emptybin", xnap.VT_BIN, b""), (b"emptykvl", xnap.VT_KVL, []),
        (b"emptylist", xnap.VT_STRLIST, []),
        (b"i64min", xnap.VT_INT64, -2**63),
        (b"i64max", xnap.VT_INT64, 2**63 - 1),
        (b"u64max", xnap.VT_UINT64, 2**64 - 1),
        (b"after", xnap.VT_STR, b"x")]


def test_nested_depth_matches_reader():
    ok = kvs([("deep", nested(xnap.MAX_KVL_DEPTH))])
    bad = kvs([("deep", nested(xnap.MAX_KVL_DEPTH + 1))])
    list(xnap.Reader(ok).kv_iter())
    walk_kvs(ok)
    with pytest.raises(xnap.ProtoError):
        list(xnap.Reader(bad).kv_iter())
    with pytest.raises(xnap.ProtoError):
        walk_kvs(bad)


def test_pad_to_exact():
    for size in (1024, 1025, 16384, 16385):
        assert xnap.Reader(big_notify(1, size)).varint() == size
        assert xnap.Reader(big_verdict(1, size)).varint() == size


def test_pairing_expected_pairs():
    p = pairing_pcap()
    want = expected_frames(p.records)
    verdict_of, notify_of = expected_pairs(want, p.times)
    n1, n3, v3, v7, n9a, n9b, v9 = (
        f["pkt"] for f in want
        if f["type"] in (xnap.FT_NOTIFY, xnap.FT_VERDICT))
    assert n9a == n9b
    assert [f["sid"] for f in want
            if f["type"] in (xnap.FT_NOTIFY, xnap.FT_VERDICT)] == \
        [1, 3, 3, 7, 9, 9, 9]
    assert verdict_of == {(v3, 3, 0): (n3, Decimal("0.0025")),
                          (v9, 9, 0): (n9b, Decimal("0.0001"))}
    assert notify_of == {(n3, 3, 0): v3, (n9b, 9, 1): v9}


def test_flag_bits():
    assert flag_bits(xnap.FT_BODY, xnap.FL_BODY_LAST | xnap.FL_FIN
                     | 0x80000) == (["fin", "last"], ["last", "truncated"])
    assert flag_bits(xnap.FT_VERDICT, 0x100 | xnap.FL_ABORT) == \
        (["abort"], [])


@pytest.mark.skipif(not hasattr(os, "memfd_create"),
                    reason="needs os.memfd_create")
def test_memfd_closed_on_error(monkeypatch):
    """_memfd closes its fd when filling it fails"""
    made = []
    create = os.memfd_create

    def tracked(name, flags=0):
        made.append(create(name, flags))
        return made[-1]

    def failing(*_):
        raise OSError(errno.EIO, "injected")

    monkeypatch.setattr(os, "memfd_create", tracked)
    monkeypatch.setattr(os, "lseek", failing)
    with pytest.raises(OSError, match="injected"):
        _memfd("x", b"abc")
    monkeypatch.undo()
    assert len(made) == 1
    with pytest.raises(OSError) as e:
        os.fstat(made[0])
    assert e.value.errno == errno.EBADF


def test_stderr_filter():
    """only tshark's root warning is dropped from its stderr"""
    warn = 'Running as user "root" and group "root". This could be dangerous.'
    assert tshark_stderr(warn + "\n") == ""
    assert tshark_stderr(warn) == ""
    lua = 'Lua: Error during loading:\n'
    assert tshark_stderr(warn + "\n" + lua) == lua
    assert tshark_stderr(lua + warn + "\n") == lua
    for near in ['Running as user "root" and group "root".',
                 "tshark: " + warn, warn + " Dissector bug",
                 warn.replace(" and group", ", group")]:
        assert tshark_stderr(near + "\n") == near + "\n"


def pdml_packets(extra):
    """one hand-written PDML packet with an xngin proto, plus extra"""
    pdml = ('<pdml><packet><proto name="frame">'
            '<field name="frame.number" show="1"/></proto>'
            '<proto name="xngin"/>%s</packet></pdml>' % extra)
    return [Packet(e) for e in ET.fromstring(pdml).iter("packet")]


@pytest.mark.parametrize("allow_malformed", [False, True])
@pytest.mark.parametrize("marker", [
    '<proto name="_ws.dissector_bug"><field name="_ws.dissector_bug"/>'
    '</proto>',
    '<proto name="_ws.malformed"><field name="_ws.malformed.dissector_bug"/>'
    '</proto>',
])
def test_check_packets_dissector_bug(marker, allow_malformed):
    """a dissector bug fails the run under both versions' marker names,
    even where a malformed packet is allowed"""
    check_packets(pdml_packets(""), allow_malformed)
    with pytest.raises(AssertionError, match="dissector_bug"):
        check_packets(pdml_packets(marker), allow_malformed)


def test_check_packets_malformed():
    bad = '<proto name="_ws.malformed"><field name="_ws.malformed"/></proto>'
    check_packets(pdml_packets(bad), allow_malformed=True)
    with pytest.raises(AssertionError, match="is malformed"):
        check_packets(pdml_packets(bad))


@pytest.mark.skipif(not IN_CI, reason="CI only")
def test_tshark_present():
    """in CI the tshark tests must run, not skip"""
    if not HAVE_TSHARK:
        pytest.fail("CI is set but tshark or os.memfd_create is missing: "
                    "the dissector tests would not run")


@needs_tshark
def test_capture_expected_frames(capture):
    _, frames, times = capture
    assert [f["pkt"] for f in frames] == CAPTURE_FRAME_PKTS
    assert {f["stream"] for f in frames} == {0}
    assert sorted({f["sid"] for f in frames}) == [0, 1, 3, 5, 7, 9, 11]
    verdict_of, _ = expected_pairs(frames, times)
    verdicts = [fid for fid, f in zip(frame_ids(frames), frames)
                if f["type"] == xnap.FT_VERDICT]
    assert verdicts and sorted(verdict_of) == verdicts


# what plain tshark must not flag in a synthetic pcap: TCP analysis
# flags, and experts of note severity or above
TCP_FLAGGED = "tcp.analysis.flags || _ws.expert.severity >= 0x00400000"

# the synthetic pcaps: (builder, TCP_FLAGGED or what replaces it)
SYNTHETIC = {
    "pairing": (pairing_pcap, TCP_FLAGGED),
    "all_types": (all_types_pcap, TCP_FLAGGED),
    # its close (FIN) and its port reuse are notes on purpose
    "multi_conn": (multi_conn,
                   "(tcp.analysis.flags && !tcp.analysis.reused_ports)"
                   " || _ws.expert.severity >= 0x00600000"),
    "heuristic_conns": (heuristic_conns, TCP_FLAGGED),
    "multi_frame": (multi_frame_pcap, TCP_FLAGGED),
    "too_big": (lambda: bad_len_pcap(BAD_LENGTHS["too_big"][0]),
                TCP_FLAGGED),
    "too_deep": (too_deep_pcap, TCP_FLAGGED),
    "trunc_str": (trunc_str_pcap, TCP_FLAGGED),
    "cap": (lambda: cap_pcap("agent_lowers"), TCP_FLAGGED),
    "bad_utf8": (bad_utf8_pcap, TCP_FLAGGED),
}


@needs_tshark
@pytest.mark.parametrize("name", sorted(SYNTHETIC))
def test_synthetic_pcap_reassembles(ws_home, name):
    """plain tshark reads the synthetic pcap cleanly: every packet, no
    TCP analysis flags or notes (but the ones multi_conn has on
    purpose), and the payload bytes and tcp.stream of every data packet
    are the ones the test sent"""
    build, flagged = SYNTHETIC[name]
    p = build()
    raw = p.to_bytes()
    out, err = tshark(ws_home, raw, ["-T", "fields", "-e", "frame.number"])
    assert err.strip() == "", err
    assert len(out.decode().splitlines()) == len(p.pkts)
    out, err = tshark(ws_home, raw, [
        "-Y", flagged + " || _ws.malformed",
        "-T", "fields", "-e", "frame.number"])
    assert (out.decode().strip(), err.strip()) == ("", "")
    records, times = payload_records(ws_home, raw, conns="tcp")
    assert records == p.records
    assert all(times[k] == p.times[k] for k in times)


# ---------- recorded capture, Decode As / port pref ----------

REGISTRATION = {
    "decode_as": DECODE_AS,
    "port_pref": ["-o", "xngin.tcp_ports:%d" % AGENT_PORT],
}


@needs_tshark
@pytest.mark.parametrize("how", sorted(REGISTRATION))
def test_capture_headers(ws_home, capture, how):
    pcap, want, _ = capture
    d = dissect(ws_home, pcap, REGISTRATION[how])
    assert headers(d.frames) == headers(want)
    assert d.experts() == []


@needs_tshark
def test_capture_payloads(ws_home, capture):
    pcap, want, _ = capture
    d = dissect(ws_home, pcap, DECODE_AS)
    assert payloads(d.frames) == payloads(want)


# ---------- heuristic only ----------

@needs_tshark
def test_heuristic_headers(ws_home, capture):
    pcap, want, _ = capture
    d = dissect(ws_home, pcap)
    assert headers(d.frames) == headers(want)
    # no xngin proto outside the packets that carry XNAP frames
    with_proto = sorted(p.num for p in d.packets if p.protos)
    assert with_proto == sorted(set(CAPTURE_FRAME_PKTS))
    assert d.experts() == []


@needs_tshark
def test_heuristic_payloads(ws_home, capture):
    pcap, want, _ = capture
    d = dissect(ws_home, pcap)
    assert payloads(d.frames) == payloads(want)


@needs_tshark
def test_heuristic_agent_hello_first(ws_home):
    """off the agent port, with no Decode As: a conn that starts at the
    AGENT_HELLO decodes, its next frame reassembled; a HELLO whose first
    entry is not version, whose version entry is past its frame-len, or
    whose version has no value, is not taken"""
    p = heuristic_conns()
    d = dissect(ws_home, p.to_bytes())
    want = expected_frames([r for r in p.records if r[1] == 0])
    assert [f["type"] for f in want] == [
        xnap.FT_AGENT_HELLO, xnap.FT_VERDICT, xnap.FT_PING]
    assert headers(d.frames) == headers(want)
    assert [pkt.num for pkt in d.packets if pkt.protos] == \
        [r[0] for r in p.records if r[1] == 0]


# ---------- NOTIFY / VERDICT pairing ----------

US = Decimal("0.000001")
PASSES = pytest.mark.parametrize("two_pass", [False, True],
                                 ids=["1pass", "2pass"])


def check_pairing(d, want, times, two_pass):
    """each frame's links, frame by frame (ids as frame_ids gives)"""
    verdict_of, notify_of = expected_pairs(want, times)
    assert verdict_of
    got = dict(zip(frame_ids(d.frames), d.frames))
    assert set(verdict_of) | set(notify_of) <= set(got)
    for fid, f in got.items():
        if f["type"] == xnap.FT_VERDICT:
            npkt, latency = verdict_of.get(fid, (None, None))
            assert f["notify_in"] == npkt, fid
            if npkt is not None:
                assert f["verdict_time"] is not None, fid
                assert abs(f["verdict_time"] - latency) <= US, fid
        elif f["type"] == xnap.FT_NOTIFY and two_pass:
            assert f["verdict_in"] == notify_of.get(fid), fid


@needs_tshark
@PASSES
def test_capture_pairing(ws_home, capture, two_pass):
    pcap, want, times = capture
    d = dissect(ws_home, pcap, DECODE_AS, two_pass=two_pass)
    check_pairing(d, want, times, two_pass)
    assert d.experts("xngin.expert.unpaired") == []


@needs_tshark
@PASSES
def test_synthetic_pairing(ws_home, two_pass):
    p = pairing_pcap()
    want = expected_frames(p.records)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass)
    check_pairing(d, want, p.times, two_pass)
    verdicts = {f["sid"]: f["pkt"] for f in want
                if f["type"] == xnap.FT_VERDICT}
    assert set(verdicts) == {3, 7, 9}
    # the ASYNC NOTIFY on sid 1 never gets a VERDICT: no note for it;
    # the VERDICT on sid 7 has no NOTIFY: one note, on its packet
    assert d.experts("xngin.expert.unpaired") == \
        [(verdicts[7], "xngin.expert.unpaired")]
    # of the two NOTIFYs on sid 9 in one packet only the second links
    # to the VERDICT
    sid9 = [f for f in d.frames
            if f["type"] == xnap.FT_NOTIFY and f["sid"] == 9]
    assert [f["verdict_in"] for f in sid9] == \
        [None, verdicts[9] if two_pass else None]


# where the ENGINE_HELLOs of C and E are split: inside their 2-byte
# frame-len, right after it, inside the header, a byte short of the
# header's end (9 bytes), at it, past it
SPLITS = [1, 2, 3, 8, 9, 20]


@needs_tshark
@PASSES
@pytest.mark.parametrize("split", SPLITS)
def test_conns_isolated(ws_home, two_pass, split):
    """pairing, the HELLO cap, HELLOs seen and desync stay in their
    conn, and a conn that reuses an earlier conn's ports starts afresh,
    also when the capture saw only the agent side of the earlier one"""
    # a 2-byte frame-len: the header ends at 2 + HEADER_LEN + 2 = 9
    assert 128 <= xnap.Reader(big_engine_hello(1500)).varint() < 16384
    p = multi_conn(split)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass,
                allow_malformed=True)
    a_port = p.records[0][2]
    big_a = next(f for f in expected_frames(p.records)
                 if f["stream"] == 0 and f["sid"] == 5)["pkt"]
    # A's engine->agent direction is desynced from its too big frame
    want = [f for f in expected_frames(p.records)
            if not (f["stream"] == 0 and f["src"] == a_port
                    and f["pkt"] >= big_a)]
    assert {f["stream"] for f in want} == {0, 1, 2, 3, 4}
    assert headers(d.frames) == headers(want)
    check_pairing(d, want, p.times, two_pass)
    unpaired = [f["pkt"] for f in want if f["type"] == xnap.FT_VERDICT
                and f["sid"] == 1]
    assert len(unpaired) == 2       # on B and on C
    assert d.experts() == sorted(
        [(big_a, "xngin.expert.too_big")]
        + [(n, "xngin.expert.unpaired") for n in unpaired])


@needs_tshark
@pytest.mark.parametrize("name", sorted(SYNTHETIC))
def test_two_pass_same(ws_home, name):
    """-2 shows the frames and experts one pass shows; only the
    verdict_in links need the second pass"""
    raw = SYNTHETIC[name][0]().to_bytes()
    one, two = (dissect(ws_home, raw, DECODE_AS, two_pass=t,
                        allow_malformed=True) for t in (False, True))
    assert one.experts() == two.experts()
    for f in one.frames + two.frames:
        del f["verdict_in"]
    assert one.frames == two.frames


# ---------- synthetic stream: every type, cut segments ----------

@needs_tshark
@PASSES
def test_synthetic_headers(ws_home, two_pass):
    p = all_types_pcap()
    want = expected_frames(p.records)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass)
    assert headers(d.frames) == headers(want)
    errors = [e for e in d.experts() if e[1] in ERROR_EXPERTS]
    assert errors == []


@needs_tshark
@PASSES
def test_synthetic_payloads(ws_home, two_pass):
    p = all_types_pcap()
    want = expected_frames(p.records)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass)
    assert payloads(d.frames) == payloads(want)
    # the reserved-tag entry gets one note; nothing else is flagged
    reserved = next(f["pkt"] for f in want
                    if f["kvs"] and any(kv[1] == 0x0D for kv in f["kvs"]))
    assert d.experts() == [(reserved, "xngin.expert.reserved_type")]


def info_column(home, pcap, args):
    """the Info column of every packet, from PSML"""
    out, err = tshark(home, pcap, list(args) + [
        "-o", 'gui.column.format:"Info","%i"', "-T", "psml"], script=True)
    check_stderr(err)
    root = ET.fromstring(out)
    return [p.find("section").text for p in root.iter("packet")]


@needs_tshark
def test_info_column(ws_home):
    p = all_types_pcap()
    info = info_column(ws_home, p.to_bytes(), DECODE_AS)
    frame_pkts = sorted({f["pkt"] for f in expected_frames(p.records)})
    assert [info[n - 1] for n in frame_pkts] == [
        "ENGINE_HELLO sid=0",
        "AGENT_HELLO sid=0",
        "NOTIFY http-request sid=1 GET /page?q=1&lang=en"
        " HAS_BODY ASYNC FULL_BODY",
        "BODY sid=1 fid=1 300B | BODY sid=1 fid=2 4B FIN LAST TRUNCATED"
        " | NOTIFY http-request sid=3 /deep",
        "VERDICT sid=1 allow FIN",
        "CONTROL sid=2 purge",
        "VERDICT sid=3 deny 403 FIN",
        "PING sid=0",
        "ABORT sid=5 FIN ABORT | NOTIFY http-response sid=301 200 FIN"
        " | PONG sid=0 | DISCON sid=0 bye",
        "PING sid=0 | PONG sid=0 | DISCON sid=0 bye",
    ]

    # repeated names: a VERDICT's Info shows its last action and status
    # and a CONTROL's its last op, not of a reserved type, the ones the
    # engine applies
    reserved = xnap.Raw(0x0D, xnap.enc_varint(3) + b"xyz")
    p = Pcap()
    c = p.conn()
    c.send(hello(xnap.FT_ENGINE_HELLO))
    c.send(agent_hello(), agent=True)
    pkts = [c.send(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                                  kvs(entries)), agent=True)[0]
            for sid, entries in [
                (1, [("action", "allow"), ("status", u64(200)),
                     ("action", "deny"), ("status", u64(403))]),
                (3, [("action", "deny"), ("status", u64(403)),
                     ("action", reserved), ("status", reserved)]),
            ]]
    pkts += [c.send(xnap.enc_frame(xnap.FT_CONTROL, 0, sid, 0,
                                   kvs(entries)), agent=True)[0]
             for sid, entries in [
                 (2, [("op", "purge"), ("op", "flush")]),
                 (4, [("op", "flush"), ("op", reserved)]),
             ]]
    info = info_column(ws_home, p.to_bytes(), DECODE_AS)
    assert [info[n - 1] for n in pkts] == [
        "VERDICT sid=1 deny 403 FIN", "VERDICT sid=3 deny 403 FIN",
        "CONTROL sid=2 flush", "CONTROL sid=4 flush"]


@needs_tshark
def test_item_labels(ws_home):
    """entry labels: typed values, a KVL's entry count, a long STR cut
    on a character boundary, control characters and NUL escaped"""
    p = all_types_pcap()
    d = dissect(ws_home, p.to_bytes(), DECODE_AS)
    labels = {e.get("showname") for pkt in d.packets for proto in pkt.protos
              for e in _own(proto) if e.get("name") == "xngin.kv"}
    want = [
        'uri: "/page?q=1&lang=en"',
        "headers (KVL, 3 entries)",
        "i64min: -9223372036854775808",
        "u64: 18446744073709551615",
        "ip6mapped: ::ffff:1.2.3.4",
        "list (STRLIST, 3 items)",
        "emptybin: (0 bytes)",
        'long: "a' + "é" * 31 + '..."',
        'ctl: "tab\\x09here"',
        'nul: "a\\x00b"',
        "future: reserved type 0x0d (3 bytes)",
    ]
    assert [w for w in want if w not in labels] == []



def caps_hello(ftype, caps):
    return xnap.enc_frame(ftype, 0, 0, 0, kvs([
        ("version", u64(xnap.VERSION)), ("capabilities", caps)]))


@needs_tshark
def test_bit_labels(ws_home):
    """capabilities bits, frame flags with unknown bits and DISCON codes
    are named in their labels; capabilities has a bit field per bit"""
    p = Pcap()
    caps = [u64(31), u32(5 | 0x40), u64(0), u64(2**64 - 1)]
    for i in range(0, len(caps), 2):
        c = p.conn()
        c.send(caps_hello(xnap.FT_ENGINE_HELLO, caps[i]))
        c.send(caps_hello(xnap.FT_AGENT_HELLO, caps[i + 1]), agent=True)
    c.send(notify(1, 0, xnap.FL_NOTIFY_HAS_BODY | 0x8004, "http-request",
                  [("uri", "/")]))
    c.send(xnap.enc_frame(xnap.FT_BODY, xnap.FL_BODY_LAST | xnap.FL_FIN,
                          1, 1, b"x"))
    c.send(xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_BODY_LAST, 1, 0,
                          kvs([("action", "allow")])), agent=True)
    for code in (1, 7):
        c.send(xnap.enc_frame(xnap.FT_DISCON, 0, 0, 0,
                              kvs([("code", u32(code))])), agent=True)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS)
    fields = [e for pkt in d.packets for proto in pkt.protos
              for e in proto.iter("field")]
    labels = [e.get("showname") for e in fields
              if e.get("name") in ("xngin.kv", "xngin.flags")]
    for want in [
        "capabilities: 31 (BODY, ASYNC, VCACHE, RESP, PUSH)",
        "capabilities: 69 (BODY, VCACHE, 0x40)",
        "capabilities: 0 (none)",
        "capabilities: 18446744073709551615"
        " (BODY, ASYNC, VCACHE, RESP, PUSH, 0xffffffffffffffe0)",
        "Flags: 0x00008104 (HAS_BODY, unknown 0x8004)",
        "Flags: 0x00000101 (FIN, LAST)",
        "Flags: 0x00000100 (unknown 0x100)",
        "Flags: 0x00000000",
        "code: 1 (protocol error)",
        "code: 7",
    ]:
        assert want in labels
    bits = [(e.get("name"), e.get("show")) for e in fields
            if e.get("name", "").startswith("xngin.cap.")]
    names = ["body", "async", "vcache", "resp", "push"]
    shows = {"True": True, "False": False, "1": True, "0": False}
    got = [[shows[s] for _, s in bits[i:i + 5]]
           for i in range(0, len(bits), 5)]
    assert [n for n, _ in bits[:5]] == ["xngin.cap." + n for n in names]
    assert got == [[True] * 5, [True, False, True, False, False],
                   [False] * 5, [True] * 5]

# ---------- malformed and cut input ----------

@needs_tshark
@PASSES
@pytest.mark.parametrize("name", sorted(BAD_LENGTHS))
def test_bad_length_desyncs(ws_home, name, two_pass):
    """the bad frame-len gets its experts at once; the rest of that
    direction is undecoded data; the other direction decodes"""
    head, experts, text = BAD_LENGTHS[name]
    p = bad_len_pcap(head)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass,
                allow_malformed=True)
    bad, later, agent = (r[0] for r in p.records)
    assert d.expert_sites(bad) == [(None, e) for e in experts]
    assert d.experts() == [(bad, e) for e in experts]
    assert [e.get("showname") for e in d.pkt(bad).elem.iter("field")
            if e.get("name") == experts[-1]] == [text]
    assert [(f["pkt"], f["type"]) for f in d.frames] == \
        [(agent, xnap.FT_PING)]
    assert "xngin.data" in d.pkt(later).names


# too_deep_pcap's "deep" KVL as shown: 32 levels, the last one holding
# the 33rd level's entry, whose KVL is not decoded
TOO_DEEP_KVS = [(b"d", xnap.VT_KVL, [])]
for _ in range(xnap.MAX_KVL_DEPTH - 1):
    TOO_DEEP_KVS = [(b"d", xnap.VT_KVL, TOO_DEEP_KVS)]

# (builder, the VERDICT's kvs as shown, (site, expert) of the error)
MALFORMED_PAYLOAD = {
    # the 33rd level is not decoded and ends only its own list: the
    # payload's next entry still decodes
    "too_deep": (too_deep_pcap, [
        (b"deep", xnap.VT_KVL, TOO_DEEP_KVS),
        (b"after", xnap.VT_STR, b"x")], (("kv", b"d"), "too_deep")),
    "trunc_str": (trunc_str_pcap, [
        (b"ok", xnap.VT_STR, b"fine"),
        (b"k", xnap.VT_STR, "<no xngin.kv.str>")], (SITE_K, "malformed")),
}


@needs_tshark
@PASSES
@pytest.mark.parametrize("name", sorted(MALFORMED_PAYLOAD))
def test_malformed_payload(ws_home, name, two_pass):
    build, want, (site, expert) = MALFORMED_PAYLOAD[name]
    p = build()
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass,
                allow_malformed=True)
    pkt = p.records[0][0]
    # the VERDICT opens no NOTIFY on its conn, hence the unpaired note
    assert d.expert_sites(pkt) == [(site, "xngin.expert." + expert),
                                   (None, "xngin.expert.unpaired")]
    assert [(f["pkt"], f["type"], f["sid"]) for f in d.frames] == \
        [(pkt, xnap.FT_VERDICT, 1)]
    assert d.frames[0]["kvs"] == want


@needs_tshark
@pytest.mark.parametrize("name", sorted(BAD_FRAMES))
def test_bad_frame(ws_home, name):
    """each bad value, name, msg-name or header: its experts on the
    right item, the entries before it still decoded, and the next frame
    that way decodes (no desync)"""
    frame, sites, first = BAD_FRAMES[name]
    p = bad_frame_pcap(frame)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, allow_malformed=True)
    bad, after = (r[0] for r in p.records)
    assert d.expert_sites(bad) == sites
    texts = BAD_FRAME_TEXTS.get(name, [])
    assert [(e.get("name"), e.get("showname"))
            for e in d.pkt(bad).elem.iter("field")
            if (e.get("name"), e.get("showname")) in texts] == texts
    assert [(f["pkt"], f["type"]) for f in d.frames][-1:] == \
        [(after, xnap.FT_PING)]
    f = d.frames[0]
    assert f["pkt"] == bad
    if first is not None:
        assert f["kvs"][0] == first


@needs_tshark
def test_overflow_values(ws_home):
    """a varint >= 2^64 shows its low 64 bits, as the engine reads it"""
    d = dissect(ws_home, bad_frame_pcap(BAD_FRAMES["uint_overflow"][0])
                .to_bytes(), DECODE_AS)
    assert d.frames[0]["kvs"] == [
        (b"ok", xnap.VT_STR, b"fine"),
        (b"big", xnap.VT_UINT64, 2**64 - 1),
        (b"after", xnap.VT_STR, b"x")]
    d = dissect(ws_home, bad_frame_pcap(BAD_FRAMES["sid_overflow"][0])
                .to_bytes(), DECODE_AS)
    assert d.frames[0]["sid"] == 2**64 - 1


@needs_tshark
@PASSES
@pytest.mark.parametrize("name", sorted(CAPS))
def test_max_frame_cap(ws_home, name, two_pass):
    """a frame of exactly the cap decodes, one a byte over is too big,
    each way: the cap is the pref, lowered by the max-frame-size of
    1024 or more of each side's first HELLO, if it wholly decodes"""
    _, agent_hellos, args, cap, hello_sites = CAPS[name]
    p = cap_pcap(name)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS + args, two_pass=two_pass,
                allow_malformed=True)
    pkts = [r[0] for r in p.records]
    ok, over = pkts[-4:-2], pkts[-2:]
    assert [f["pkt"] for f in d.frames] == pkts[:-2]
    assert [f["len"] for f in d.frames if f["pkt"] in ok] == [cap, cap]
    last_hello = pkts[len(agent_hellos)]
    if hello_sites:
        assert d.expert_sites(last_hello) == hello_sites
    assert d.experts() == ([(last_hello, e) for _, e in hello_sites]
                           + [(n, "xngin.expert.too_big") for n in over])


@needs_tshark
@PASSES
@pytest.mark.parametrize("cut", [None, 40], ids=["whole", "split"])
def test_cap_per_frame(ws_home, cut, two_pass):
    """the cap holds from the frame after the HELLO on, also in the
    HELLO's own segment: an AGENT_HELLO lowering it to 1024, then a
    VERDICT a byte over it, in one segment or with the HELLO's tail
    sharing a segment with the VERDICT"""
    p = Pcap()
    c = p.conn()
    engine = c.send(hello(xnap.FT_ENGINE_HELLO))
    data = agent_hello(1024) + big_verdict(3, 1025)
    agent = c.send(data, agent=True,
                   cuts=cut and cuts_at(len(data), [cut]))
    d = dissect(ws_home, p.to_bytes(), DECODE_AS, two_pass=two_pass,
                allow_malformed=True)
    assert [(f["pkt"], f["type"]) for f in d.frames] == [
        (engine[0], xnap.FT_ENGINE_HELLO), (agent[-1], xnap.FT_AGENT_HELLO)]
    assert d.experts() == [(agent[-1], "xngin.expert.too_big")]


# the header fields a frame cut short shows when captured whole
CUT_FIELDS = ("xngin.len", "xngin.type", "xngin.flags", "xngin.sid",
              "xngin.fid")


def captured_fields(f, have):
    """the CUT_FIELDS of xnap.Frame f whose bytes are all in its first
    have bytes"""
    ends = [len(xnap.enc_varint(frame_len(f)))]
    ends += [ends[0] + 1, ends[0] + HEADER_LEN]
    ends.append(ends[-1] + len(xnap.enc_varint(f.sid)))
    ends.append(ends[-1] + len(xnap.enc_varint(f.fid)))
    return [n for n, end in zip(CUT_FIELDS, ends) if end <= have]


@needs_tshark
@PASSES
@pytest.mark.parametrize("snaplen", [55, 56, 58, 60, 64, 76, 80, 81, 90])
def test_cut_by_capture(ws_home, snaplen, two_pass):
    """a snaplen-cut capture: each frame whose bytes were all captured
    decodes; one cut short gets a note and what header fields were
    captured, never an error expert; frames in later segments still
    decode"""
    p = multi_frame_pcap()
    d = dissect(ws_home, p.to_bytes(snaplen), DECODE_AS, two_pass=two_pass,
                allow_malformed=True)
    have = snaplen - L2_L4_HDR
    want_whole, want_cut = [], []
    for pkt, stream, src, payload in p.records:
        frames, rest = xnap.feed(payload)
        assert rest == b""
        off = 0
        for f in frames:
            size = len(xnap.enc_frame(f.type, f.flags, f.sid, f.fid,
                                      f.payload))
            if off + size <= have:
                want_whole.append(norm_frame(pkt, stream, src, f))
            elif off < have:
                want_cut.append((pkt, captured_fields(f, have - off)))
            off += size
    got_whole = [f for f in d.frames
                 if "xngin.expert.cut" not in f["experts"]]
    assert headers(got_whole) == headers(want_whole)
    got_cut = [(pkt.num, [n for n in CUT_FIELDS
                          if _first(_own(proto), n) is not None])
               for pkt in d.packets for proto in pkt.protos
               if "xngin.expert.cut" in {e.get("name")
                                         for e in proto.iter("field")}]
    assert got_cut == want_cut
    assert {e for _, e in d.experts()} <= {"xngin.expert.cut",
                                           "xngin.expert.unpaired"}


@needs_tshark
def test_reassembly_off(ws_home):
    """with TCP reassembly off a frame split across segments is cut
    short, and the frames of segments that start on a frame boundary
    still decode: nothing desyncs"""
    p = all_types_pcap()
    d = dissect(ws_home, p.to_bytes(), DECODE_AS + [
        "-o", "tcp.desegment_tcp_streams:FALSE"], allow_malformed=True)
    want = expected_frames(p.records)
    last_eng, last_agent = p.records[-2][0], p.records[-1][0]
    tail = [f for f in want if f["pkt"] in (last_eng, last_agent)]
    assert len(tail) == 7
    got = headers(d.frames)
    assert [h for h in headers(tail) if h not in got] == []
    assert not any(", desynced" in (proto.get("showname") or "")
                   for pkt in d.packets for proto in pkt.protos)
    assert "xngin.expert.cut" in {e for _, e in d.experts()}


@needs_tshark
def test_invalid_utf8(ws_home):
    p = bad_utf8_pcap()
    want = expected_frames(p.records)
    d = dissect(ws_home, p.to_bytes(), DECODE_AS)
    assert headers(d.frames) == headers(want)
    assert payloads(d.frames) == payloads(want)
    assert d.experts() == []
