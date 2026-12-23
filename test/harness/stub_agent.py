#!/usr/bin/env python3
"""Scriptable XNAP stub agent for integration tests.

Usage:
    stub_agent.py --listen unix:/tmp/xngin.sock \
                  --rules rules.json [--stats stats.json]

Rules JSON format:
{
  "default": {"action": "allow"},
  "rules": [
    {
      "match": {"uri_contains": "/admin", "header": {"x-bad": "1"},
                "method": "POST", "src_ip": "1.2.3.4"},
      "verdict": {"action": "deny", "status": 403, "reason": "blocked",
                  "body": "no", "content_type": "text/plain",
                  "location": "https://x/", "hdr_set": {"k": "v"},
                  "hdr_unset": ["h"], "vars": {"k": "v"},
                  "cache_ttl": 30, "score": 42, "raw_kv_hex": "0178..."},
      "behavior": {"delay_ms": 100, "drop": false, "abort": false,
                   "garbage": false, "raw_hex": "0608000000..."}
    }
  ]
}

Special behaviors: delay_ms, drop (never answer), abort (ABORT frame),
garbage (send malformed bytes instead of a frame), raw_hex (send these
exact bytes instead of a verdict), hold (keep the verdict back and send
it in one write with the next request verdict on the conn); response
rules also take stall_ms (stop reading the conn for that long, then
resume). control: CONTROL ops sent after the verdict (an op's
raw_kv_hex: pre-encoded KV entries appended to its payload); with
control_once the rule sends them on its first match only, in the whole
stub process (a NOTIFY the engine sends again after a timeout gets no
second burst).
after_hex: these exact bytes go out right after the verdict (and its
controls), in the same write. then_held (with raw_hex): the verdicts
held so far go out right after the raw bytes. held_after: the verdicts
held so far go out after this one (and its after_hex), not before.
body_delay_ms (with hold and stream_body): the BODY frames go out
that long after their held verdict is released, in a write of their own.
verdict2 (request and response rules, early ones too): a second VERDICT
on the same stream right after the first, before any stream_body frame.
stream_body (a string) or stream_body_size (N bytes of stream_pattern)
streams a body after the verdict, for any action (an allow's
replacement, a deny's page): BODY frames of fids 1..n split at the
conn's negotiated max-frame-size, LAST and FIN on the final one (an
empty body is one empty LAST frame); the verdict then goes without FIN
(SPEC §4.3: more frames follow). Knobs, not combined with hold:
  stream_gap_ms: the frames after the first go out this far apart
      (timers; the first goes with the verdict)
  stream_gate: path; the first frame still goes with the verdict, later
      frames (and the ABORT or the close) wait until this path exists.
      Combined with stream_gap_ms, the gaps start once the path exists
  stream_stop_before_last: every byte goes out, LAST never does
  stream_abort_after: k: k frames, then ABORT on the stream
  stream_close_after: k: k frames, then the stub closes the conn
early (NOTIFY with a body): the verdict goes out on the NOTIFY;
early "body": on the first BODY frame that is not the last one.

Misbehaving-agent hooks (top-level rules keys):
  "hello_seq": [{...}, ...]  per accepted conn, in order: AGENT_HELLO
      overrides "max_frame", "max_streams"; "close": close the conn
      right after AGENT_HELLO; "hello_again": {max_frame, max_streams}
      sends a second AGENT_HELLO right after the first
  "hello_raw_kv_hex": "..."  pre-encoded KV entries at the end of every
      AGENT_HELLO
  "ping_burst": {"count": N, "size": S, "stall": bool}  on SIGUSR1 every
      live conn sends N PINGs carrying S data bytes (after it stops
      reading when "stall"), then a frame of unassigned type 0x63 as an
      end marker (the engine logs "unknown frame type 99")
  "usr1_hex": "..."  on SIGUSR1 every live conn writes these bytes, even
      while it is not reading (stall, stall_ms), before any ping_burst
  "usr2_resume": true  on SIGUSR2 every live conn reads again after a
      stall or stall_ms

Stats file is rewritten atomically (temp file + rename) every 50 ms:
{"seq": N, "gen": G, "notifies": N, ...}; "seq" counts the writes,
"gen" is a token of this stub process (a restart starts a new one).
"""

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import sys
import time

import xnap


class Stats:
    def __init__(self):
        self.notifies = 0
        self.res_notifies = 0
        self.verdicts = 0
        self.bodies = 0
        self.body_bytes = 0
        self.pings = 0
        self.conns = 0
        self.live = []          # seqs of the conns open now
        self.aborts = 0
        self.hello = None
        self.last_response = None
        self.last_notify = None
        self.last_notify_len = 0    # payload bytes of the last NOTIFY
        self.last_request = None    # the last http-request NOTIFY
        self.controls = 0
        self.engine_hello = None
        self.hellos = 0         # ENGINE_HELLOs: engine conns, not accepts
        self.last_body = None
        self.last_body_wire = None
        # the last http-request stream's BODY bytes, hex
        self.last_req_body_wire = None
        self.last_undecodable = None
        self.body_undecodable = 0
        self.body_trunc = 0
        self.req_last = 0       # request streams that saw BODY LAST
        # BODY/ABORT frames for a sid with no open stream: e.g. a frame
        # after the stream's LAST or ABORT
        self.orphan_bodies = 0
        self.orphan_aborts = 0
        # BODY/ABORT frames whose frame-id is not the stream's next
        # one (SPEC 3.4: consecutive from the NOTIFY's 0), last 32:
        # [sid, frame type, got, want]
        self.fid_gaps = []
        # BODY/ABORT frames whose frame-id was checked: every frame of
        # an open stream (orphan ones after the stub decided are not)
        self.fid_checked = 0
        # NOTIFY size fields (body-len, content-length) not tagged UINT64
        self.size_not_u64 = 0
        self.last_size_types = None   # {name: tag} of the last NOTIFY
        # {name: tag} of the address fields of the last NOTIFY
        self.last_addr_types = None
        # per http-response stream log (last 200): async flag, response
        # headers, tapped/held body length + sha256, LAST/TRUNCATED/ABORT
        self.res_streams = []
        # every http-response stream (res_streams keeps only the last
        # 200): ended with LAST, LAST|TRUNCATED or ABORT; open now and
        # the most open at once
        self.res_last = 0
        self.res_trunc = 0
        self.res_aborted = 0
        self.res_open = 0
        self.res_open_max = 0
        # TLS listener: the SNI of each ClientHello (last 32), None for
        # a ClientHello without one
        self.tls_sni = []


stats = Stats()
controls_sent = set()   # ids of control_once rules that sent theirs
live_conns = set()


def _j(v):
    """JSON-safe rendering of a decoded XNAP value."""
    if isinstance(v, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return str(v)
    if isinstance(v, bytes):
        return {"bin": v.hex()}
    if isinstance(v, (list, tuple)):
        return [_j(i) for i in v]
    return v


def kvs_json(kvs):
    return {k: _j(v) for k, v in kvs}


def load_rules(path):
    if not path:
        return {"default": {"action": "allow"}, "rules": []}
    with open(path) as f:
        return json.load(f)


def decode_body(headers, wire, cap=64 * 1024 * 1024):
    """Decode a response wire body per its content-encoding header.

    XNAP v2: BODY frames carry the wire bytes — the same bytes the client
    decodes. Mirrors the agent-side contract from SPEC §4.5: exactly one
    Content-Encoding header carrying a single token; corrupt, truncated,
    trailing-garbage, or over-cap output all mean undecodable.
    Returns (decoded, None) or (None, reason)."""
    encs = headers.get("content-encoding", [])
    if not encs:
        return wire, None
    if len(encs) != 1:
        return None, "dup-content-encoding"
    enc = encs[0].strip().lower()
    if "," in enc:
        return None, "stacked-content-encoding"
    try:
        if enc in ("gzip", "x-gzip"):
            import gzip
            out = gzip.decompress(wire)   # walks the full member series
        elif enc == "deflate":
            import zlib
            try:
                d = zlib.decompressobj()
                out = d.decompress(wire)
            except zlib.error:
                d = zlib.decompressobj(-15)
                out = d.decompress(wire)
            if not d.eof or d.unused_data:
                return None, "deflate-tail"
        elif enc == "br":
            import brotli
            out = brotli.decompress(wire)
        elif enc == "zstd":
            try:
                import zstandard
            except ImportError:
                return None, "no-zstd"
            out = zstandard.ZstdDecompressor().decompress(
                wire, max_output_size=cap + 1)
        elif enc == "identity":
            out = wire
        else:
            return None, f"unknown-encoding:{enc}"
    except Exception as e:
        return None, f"decode-error:{type(e).__name__}"
    if len(out) > cap:
        return None, "over-decoded-cap"
    return out, None


def match_rule(rule, kvs, headers):
    m = rule.get("match", {})
    d = dict(kvs)
    if "uri_contains" in m and m["uri_contains"] not in d.get("uri", ""):
        return False
    if "method" in m and m["method"] != d.get("method", ""):
        return False
    if "src_ip" in m:
        sip = d.get("src-ip")
        if str(sip) != m["src_ip"]:
            return False
    if "header" in m:
        for hk, hv in m["header"].items():
            vals = headers.get(hk.lower(), [])
            if hv not in vals:
                return False
    # body_contains is evaluated in decide() once BODY frames have arrived
    return True


def msg_match(st, m, header_key):
    """Match stream kvs/headers against a rule match dict for early
    (pre-body) decisions: all matchers except body_contains."""
    kd = dict(st["kvs"])
    headers = st["headers"]
    if "uri_contains" in m and m["uri_contains"] not in kd.get("uri", ""):
        return False
    if "status" in m and m["status"] != kd.get("status"):
        return False
    if "method" in m and m["method"] != kd.get("method", ""):
        return False
    if "src_ip" in m and str(kd.get("src-ip")) != m["src_ip"]:
        return False
    if header_key in m:
        for hk, hv in m[header_key].items():
            if hv not in headers.get(hk.lower(), []):
                return False
    return True


def build_verdict(v):
    payload = bytearray()
    if v.get("action", "allow") is not None:
        # "action": None leaves the field out (a protocol error)
        payload += xnap.enc_kv("action", v.get("action", "allow"))
    if "status" in v:
        payload += xnap.enc_kv("status", xnap.Raw(
            xnap.VT_INT32, xnap.enc_svarint(v["status"])))
    if "body" in v:
        payload += xnap.enc_kv("body", v["body"])
    if "content_type" in v:
        payload += xnap.enc_kv("content-type", v["content_type"])
    if "location" in v:
        payload += xnap.enc_kv("location", v["location"])
    if "hdr_set" in v:
        payload += xnap.enc_kv("hdr-set",
                               [(k, vv) for k, vv in v["hdr_set"].items()])
    if "hdr_unset" in v:
        payload += xnap.enc_kv("hdr-unset", xnap.StrList(v["hdr_unset"]))
    if "req_body" in v:
        payload += xnap.enc_kv("req-body", v["req_body"])
    if "req_uri" in v:
        payload += xnap.enc_kv("req-uri", v["req_uri"])
    if "req_args" in v:
        payload += xnap.enc_kv("req-args", v["req_args"])
    if "res_hdr_set" in v:
        payload += xnap.enc_kv("res-hdr-set",
                               [(k, vv) for k, vv in v["res_hdr_set"].items()])
    if "res_hdr_unset" in v:
        payload += xnap.enc_kv("res-hdr-unset",
                               xnap.StrList(v["res_hdr_unset"]))
    if "res_body" in v:
        payload += xnap.enc_kv("res-body", v["res_body"])
    if "vars" in v:
        payload += xnap.enc_kv("vars",
                               [(k, vv) for k, vv in v["vars"].items()])
    for name, tag, hexval in v.get("raw_kv", []):
        # a field with an arbitrary type tag and value bytes
        payload += xnap.enc_kv(name, xnap.Raw(tag, bytes.fromhex(hexval)))
    if "cache_ttl" in v:
        payload += xnap.enc_kv("cache-ttl", xnap.Raw(
            xnap.VT_UINT32, xnap.enc_varint(v["cache_ttl"])))
    if v.get("body_stream"):
        if v["body_stream"] == "true":
            # spec TRUE form — engine must accept it like UINT 1
            payload += xnap.enc_kv("body-stream", True)
        else:
            payload += xnap.enc_kv("body-stream", xnap.Raw(
                xnap.VT_UINT32, xnap.enc_varint(1)))
    if "reason" in v:
        payload += xnap.enc_kv("reason", v["reason"])
    if "score" in v:
        payload += xnap.enc_kv("score", xnap.Raw(
            xnap.VT_INT32, xnap.enc_svarint(v["score"])))
    if "raw_kv_hex" in v:
        # pre-encoded KV entries, appended as is (wire-level tests)
        payload += bytes.fromhex(v["raw_kv_hex"])
    return bytes(payload)


def stream_pattern(n):
    """n bytes of 8-byte records "%07x\\n", each naming its own offset:
    a lost, doubled or reordered chunk shows in the bytes"""
    return b"".join(b"%07x\n" % off for off in range(0, n, 8))[:n]


def verdict_fin(behavior):
    """the flags of a rule's VERDICT: FIN, unless streamed BODY frames
    follow on the stream (they end with LAST and FIN)"""
    if (behavior.get("stream_body") is None
            and behavior.get("stream_body_size") is None):
        return xnap.FL_FIN
    return 0


def body_frames(sid, data, max_frame, last=True):
    """BODY frames carrying data, fids 1..n, each frame-len (type..
    payload) at most max_frame; LAST and FIN on the final frame when
    last"""
    frames = []
    pos, fid = 0, 1
    while True:
        room = max_frame - xnap.frame_len(sid, fid)
        chunk = data[pos:pos + room]
        pos += len(chunk)
        done = pos >= len(data)
        flags = xnap.FL_BODY_LAST | xnap.FL_FIN if done and last else 0
        frames.append(xnap.enc_frame(xnap.FT_BODY, flags, sid, fid, chunk))
        if done:
            return frames
        fid += 1


class Conn:
    def __init__(self, rules):
        self.rules = rules
        self.buf = b""
        self.stalled = False   # behavior.stall: stop reading, keep open
        self.stall_until = 0.0  # behavior.stall_ms: ... then resume
        self.streams = {}   # sid -> {kvs, headers, bodies, msg}
        self.next_fid = {}
        self.w = None
        # hello_seq "close", stream_close_after: close after the write
        self.close_after = False
        self.held_later = []  # (delay_ms, bytes): held BODY frames
        self.held = b""     # behavior.hold: verdicts sent with the next
        # the negotiated max-frame-size: the smaller of AGENT_HELLO's
        # and ENGINE_HELLO's, set when the stub answers the hello
        self.max_frame = 16384

    def hello_frame(self, max_frame=16384, max_streams=None):
        p = bytearray()
        # rules.hello_version: answer a wrong protocol version —
        # the engine must reject the conn and run the fail policy
        p += xnap.enc_kv("version", xnap.Raw(
            xnap.VT_UINT32, xnap.enc_varint(
                self.rules.get("hello_version", xnap.VERSION))))
        p += xnap.enc_kv("max-frame-size", xnap.Raw(
            xnap.VT_UINT32, xnap.enc_varint(max_frame)))
        # rules.max_streams: a per-agent stream limit (the engine
        # honours the smaller of its own and the agent's); the
        # default is the SDKs' default
        if max_streams is None:
            max_streams = self.rules.get("max_streams", 4096)
        p += xnap.enc_kv("max-streams", xnap.Raw(
            xnap.VT_UINT32, xnap.enc_varint(max_streams)))
        caps = (xnap.CAP_BODY | xnap.CAP_ASYNC | xnap.CAP_VCACHE
                | xnap.CAP_RESP | xnap.CAP_PUSH)
        # rules.no_resp_cap: hello without RESP — the engine must
        # treat this as "response inspection not negotiated", not
        # a saturated conn (resp side falls back to pass-through)
        if self.rules.get("no_resp_cap"):
            caps &= ~xnap.CAP_RESP
        # rules.drop_caps: clear these capability bits too (e.g.
        # RESP without ASYNC/BODY — the engine must not send it
        # what it did not negotiate)
        caps &= ~self.rules.get("drop_caps", 0)
        p += xnap.enc_kv("capabilities", xnap.Raw(
            xnap.VT_UINT32, xnap.enc_varint(caps)))
        p += xnap.enc_kv("agent-id", "xnap-stub/1")
        # rules.hello_raw_kv_hex: pre-encoded KV entries appended as is
        p += bytes.fromhex(self.rules.get("hello_raw_kv_hex", ""))
        return xnap.enc_frame(xnap.FT_AGENT_HELLO, 0, 0, 0, bytes(p))

    async def ping_burst(self, burst):
        """rules.ping_burst (on SIGUSR1): a PING flood, then an end
        marker frame of an unassigned type."""
        if self.w is None or self.w.is_closing():
            return
        if burst.get("stall"):
            self.stalled = True
            self.w.transport.pause_reading()
        data = b"p" * int(burst.get("size", 8))
        ping = xnap.enc_frame(xnap.FT_PING, 0, 0, 0,
                              xnap.enc_kv("data", data))
        try:
            for _ in range(int(burst.get("count", 1))):
                self.w.write(ping)
                await self.w.drain()
            self.w.write(xnap.enc_frame(0x63, 0, 0, 0, b""))
            await self.w.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass

    async def run(self, reader, writer):
        stats.conns += 1
        self.seq = stats.conns - 1
        self.w = writer
        live_conns.add(self)
        stats.live = sorted(c.seq for c in live_conns)
        try:
            rcvbuf = self.rules.get("rcvbuf")
            if rcvbuf:
                # shrink our receive buffer so a stalled read backs the
                # engine's send queue up after a few frames, not MBs
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET,
                                    socket.SO_RCVBUF, int(rcvbuf))
            while True:
                if self.stalled or time.monotonic() < self.stall_until:
                    await asyncio.sleep(0.05)
                    continue
                # rules.read_bps: read slowly but steadily (4 KiB reads)
                bps = self.rules.get("read_bps")
                data = await reader.read(4096 if bps else 65536)
                if not data:
                    return
                if bps:
                    await asyncio.sleep(len(data) / bps)
                self.buf += data
                # receivers MUST reject frames over the negotiated
                # max-frame-size — same conn-drop the real SDKs do
                frames, self.buf = xnap.feed(self.buf, max_frame=16384)
                for fr in frames:
                    out = await self.handle(fr)
                    if out is not None:
                        writer.write(out)
                        await writer.drain()
                    if self.close_after:
                        writer.close()
                        return
                    if fr.type == xnap.FT_DISCON:
                        writer.close()
                        return
        except (xnap.ProtoError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            live_conns.discard(self)
            stats.live = sorted(c.seq for c in live_conns)
            try:
                writer.close()
            except Exception:
                pass

    async def handle(self, fr):
        if fr.type == xnap.FT_ENGINE_HELLO:
            stats.hellos += 1
            engine_mf = None
            try:
                kvs = fr.kvs()
                stats.engine_hello = kvs_json(kvs)
                engine_mf = dict(kvs).get("max-frame-size")
            except Exception:
                stats.engine_hello = {}
            # rules.hello_delay: answer late — the conn is not ready
            # until AGENT_HELLO is in
            if self.rules.get("hello_delay"):
                await asyncio.sleep(float(self.rules["hello_delay"]))
            seq = self.rules.get("hello_seq", [])
            ov = seq[self.seq] if self.seq < len(seq) else {}
            hello = self.hello_frame(ov.get("max_frame", 16384),
                                     ov.get("max_streams"))
            self.max_frame = ov.get("max_frame", 16384)
            if isinstance(engine_mf, int):
                self.max_frame = min(self.max_frame, engine_mf)
            if "hello_again" in ov:
                ag = ov["hello_again"]
                hello += self.hello_frame(ag.get("max_frame", 16384),
                                          ag.get("max_streams"))
            self.close_after = bool(ov.get("close"))
            # rules.control_before_hello: protocol violation on purpose —
            # CONTROL must only take effect once AGENT_HELLO is in
            pre = self.enc_controls(
                self.rules.get("control_before_hello", []))
            return pre + hello

        if fr.type == xnap.FT_PING:
            stats.pings += 1
            return xnap.enc_frame(xnap.FT_PONG, 0, fr.sid, fr.fid, fr.payload)

        if fr.type in (xnap.FT_ABORT, xnap.FT_BODY):
            self.check_fid(fr)

        if fr.type == xnap.FT_ABORT:
            stats.aborts += 1
            st = self.streams.pop(fr.sid, None)
            if st is None:
                stats.orphan_aborts += 1
            elif st.get("log") is not None:
                st["log"]["aborted"] = True
                stats.res_aborted += 1
                stats.res_open -= 1
            return None

        if fr.type == xnap.FT_BODY:
            stats.body_bytes += len(fr.payload)
            st = self.streams.get(fr.sid)
            if st is None:
                stats.orphan_bodies += 1
            if st is not None:
                st["bodies"].append(fr.payload)
                stats.bodies += 1
                lg = st.get("log")
                if lg is not None:
                    st["sha"].update(fr.payload)
                    lg["len"] += len(fr.payload)
                    lg["frames"] += 1
                    lg["max_payload"] = max(lg["max_payload"],
                                            len(fr.payload))
                    lg["sha"] = st["sha"].hexdigest()
                    if fr.flags & xnap.FL_BODY_LAST:
                        lg["last"] = True
                        stats.res_last += 1
                        stats.res_open -= 1
                        lg["lasts"] += 1
                    if fr.flags & xnap.FL_BODY_TRUNCATED:
                        lg["trunc"] = True
                        stats.res_trunc += 1
                if fr.flags & xnap.FL_BODY_TRUNCATED:
                    stats.body_trunc += 1
                if (st.get("early_on_body")
                        and not fr.flags & xnap.FL_BODY_LAST):
                    return await self.decide_early(fr.sid, on_body=True)
                if fr.flags & xnap.FL_BODY_LAST:
                    if st["msg"] != "http-response":
                        stats.req_last += 1
                    v = await self.decide(fr.sid)
                    if v is not None:
                        return v
            return None

        if fr.type == xnap.FT_NOTIFY:
            stats.notifies += 1
            stats.last_notify_len = len(fr.payload)
            try:
                msg, kvs = fr.notify_msg()
            except Exception:
                print("BAD NOTIFY payload:", fr.payload.hex(), flush=True)
                raise
            headers = xnap.headers_dict(kvs)
            kd = dict(kvs)
            types = fr.notify_types()
            size_types = {k: v for k, v in types.items()
                          if k in ("content-length", "body-len")}
            stats.last_size_types = size_types
            stats.last_addr_types = {
                k: v for k, v in types.items()
                if k in ("src-ip", "dst-ip", "src-port", "dst-port")}
            stats.size_not_u64 += sum(v != xnap.VT_UINT64
                                      for v in size_types.values())
            if "ja4" in kd or "ch-raw" in kd or "h2-fp" in kd \
                    or "h3-fp" in kd or "quic-tp" in kd \
                    or "ja4one" in kd or "ja4h" in kd or "ja4t" in kd:
                ch_raw = kd.get("ch-raw") or b""
                quic_tp = kd.get("quic-tp") or b""
                stats.hello = {
                    "ja4": kd.get("ja4"),
                    "ja4one": kd.get("ja4one"),
                    "ja4h": kd.get("ja4h"),
                    "ja4h-raw": kd.get("ja4h-raw"),
                    "ja4t": kd.get("ja4t"),
                    "ja4l": kd.get("ja4l"),
                    "sni": kd.get("sni"),
                    "tls-version": kd.get("tls-version"),
                    "alpn": kd.get("alpn"),
                    "ch_raw_len": len(ch_raw),
                    "ch_raw_hex": ch_raw.hex(),
                    "h2-fp": kd.get("h2-fp"),
                    "h3-fp": kd.get("h3-fp"),
                    "quic-tps": kd.get("quic-tps"),
                    "quic-gir": kd.get("quic-gir"),
                    "quic-tp": quic_tp.hex(),
                }
            stats.last_notify = kvs_json(kvs)
            if msg == "http-request":
                stats.last_request = stats.last_notify
            if msg == "http-response":
                stats.res_notifies += 1
                stats.last_response = {
                    "status": kd.get("status"),
                    "uri": kd.get("uri"),
                    "headers": headers,
                    "request-id": kd.get("request-id"),
                    "kvs": stats.last_notify,
                }
            # BODY/ABORT frames may follow (an ABORT on a stream with
            # no body too): check_fid checks their ids
            self.next_fid[fr.sid] = fr.fid + 1
            self.streams[fr.sid] = {
                "msg": msg, "kvs": kvs, "headers": headers,
                "bodies": [], "async": bool(fr.flags & xnap.FL_NOTIFY_ASYNC),
                "has_body": bool(fr.flags & xnap.FL_NOTIFY_HAS_BODY),
            }
            if msg == "http-response":
                lg = {"uri": kd.get("uri"),
                      "async": bool(fr.flags & xnap.FL_NOTIFY_ASYNC),
                      "has_body": bool(fr.flags & xnap.FL_NOTIFY_HAS_BODY),
                      "full_body": bool(fr.flags
                                        & xnap.FL_NOTIFY_FULL_BODY),
                      "status": kd.get("status"),
                      "headers": headers,
                      "content_type": kd.get("content-type"),
                      "content_length": kd.get("content-length"),
                      "body_len": kd.get("body-len"),
                      "size_types": size_types,
                      "len": 0, "sha": "", "last": False, "trunc": False,
                      "aborted": False, "frames": 0, "max_payload": 0,
                      "lasts": 0, "keys": sorted(kd)}
                self.streams[fr.sid]["log"] = lg
                self.streams[fr.sid]["sha"] = hashlib.sha256()
                stats.res_streams.append(lg)
                if lg["has_body"]:
                    stats.res_open += 1
                    stats.res_open_max = max(stats.res_open_max,
                                             stats.res_open)
                del stats.res_streams[:-200]
            if fr.flags & xnap.FL_NOTIFY_HAS_BODY:
                v = await self.decide_early(fr.sid)
                return v   # None: wait for BODY LAST
            return await self.decide(fr.sid)

        if fr.type == xnap.FT_DISCON:
            return None

        return None

    def check_fid(self, fr):
        """frame-id of an engine BODY/ABORT against the stream's next
        one; the stream ends at its ABORT or BODY LAST, or, without
        HAS_BODY, at the stub's verdict"""
        want = self.next_fid.get(fr.sid)
        if want is None:
            return
        stats.fid_checked += 1
        if fr.fid != want:
            stats.fid_gaps.append([fr.sid, fr.type, fr.fid, want])
            del stats.fid_gaps[:-32]
        if fr.type == xnap.FT_ABORT or fr.flags & xnap.FL_BODY_LAST:
            del self.next_fid[fr.sid]
        else:
            self.next_fid[fr.sid] = fr.fid + 1

    async def decide_early(self, sid, on_body=False):
        """Speculative verdict on NOTIFY for rules marked
        behavior.early — the stream stays open when no early rule
        matches (normal decide runs at BODY LAST). early "body": the
        NOTIFY only marks the stream, the verdict goes out from the
        first BODY frame before the last (on_body)."""
        st = self.streams.get(sid)
        if st is None:
            return None

        if st["msg"] == "http-response":
            key, dflt, skip = "res_rules", "res_default", "res_header"
        else:
            key, dflt, skip = "rules", "default", "header"

        rule = None
        for r in self.rules.get(key, []):
            m = r.get("match", {})
            # body_contains can't be evaluated before the body arrives
            if "body_contains" in m:
                continue
            if msg_match(st, m, skip):
                rule = r
                break

        if rule is None or not rule.get("behavior", {}).get("early"):
            return None
        if rule["behavior"]["early"] == "body" and not on_body:
            st["early_on_body"] = True
            return None

        self.streams.pop(sid, None)
        if st.get("log") is not None:
            stats.res_open -= 1     # the engine sends nothing more
        verdict = rule.get("verdict") or self.rules.get(dflt,
                                                      {"action": "allow"})
        behavior = rule.get("behavior", {})
        if behavior.get("abort"):
            # ABORT instead of a verdict (counted with verdicts, as in
            # decide)
            stats.verdicts += 1
            return xnap.enc_frame(xnap.FT_ABORT, 0, sid, 0, b"")
        if behavior.get("delay_ms"):
            await asyncio.sleep(behavior["delay_ms"] / 1000)
        stats.verdicts += 1
        payload = build_verdict(verdict)
        second = b""
        if behavior.get("verdict2"):
            second = xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                                    build_verdict(behavior["verdict2"]))
        return (xnap.enc_frame(xnap.FT_VERDICT, verdict_fin(behavior),
                               sid, 0, payload)
                + second
                + self.enc_stream_body(sid, behavior))

    def enc_controls(self, controls):
        """Append agent-pushed CONTROL frames (even control sid 2)."""
        out = b""
        if isinstance(controls, dict):
            controls = [controls]
        for c in controls:
            p = bytearray()
            p += xnap.enc_kv("op", c.get("op", ""))
            for k, v in c.items():
                if k == "op":
                    continue
                if k == "ttl":
                    p += xnap.enc_kv("ttl", xnap.Raw(
                        xnap.VT_UINT32, xnap.enc_varint(v)))
                    continue
                if k == "raw_kv_hex":
                    # pre-encoded KV entries, appended as is
                    p += bytes.fromhex(v)
                    continue
                if k == "ja4" and v == "$hello":
                    v = (stats.hello or {}).get("ja4", "")
                p += xnap.enc_kv(k, v)
            stats.controls += 1
            out += xnap.enc_frame(xnap.FT_CONTROL, 0, 2, 0, bytes(p))
        return out

    def enc_stream_body(self, sid, behavior):
        """behavior.stream_body / stream_body_size → streamed BODY
        frames on the decision stream (see the module docstring).
        Returns the bytes that go out with the verdict; with
        stream_gap_ms timers write the later frames (and the ABORT or
        the close).  stream_gate holds those later frames until the
        path exists, so a test can keep the page due across a slow
        verdict observation."""
        sb = behavior.get("stream_body")
        size = behavior.get("stream_body_size")
        if sb is None and size is None:
            return b""
        if size is not None:
            sb = stream_pattern(int(size))
        elif isinstance(sb, str):
            sb = sb.encode()
        frames = body_frames(
            sid, sb, self.max_frame,
            last=not behavior.get("stream_stop_before_last"))
        close = False   # close the conn after the k-th frame
        if behavior.get("stream_abort_after") is not None:
            frames = frames[:int(behavior["stream_abort_after"])]
            frames.append(xnap.enc_frame(xnap.FT_ABORT, 0, sid, 0, b""))
        elif behavior.get("stream_close_after") is not None:
            close = True
            frames = frames[:int(behavior["stream_close_after"])]
        gap = behavior.get("stream_gap_ms", 0) / 1000
        gate = behavior.get("stream_gate")
        paced = bool(gap) or bool(gate)
        if close and (not paced or not frames):
            self.close_after = True     # run() closes after the write
            close = False
        if not paced:
            return b"".join(frames)
        loop = asyncio.get_running_loop()

        def send_rest():
            rest = frames[1:]
            if gap:
                for i, f in enumerate(rest, 1):
                    loop.call_later(gap * i, self.write_late, f)
                if close:
                    loop.call_later(gap * len(frames), self.close_late)
            else:
                for f in rest:
                    self.write_late(f)
                if close:
                    self.close_late()

        if gate:
            async def wait_gate():
                while not os.path.exists(gate):
                    await asyncio.sleep(0.01)
                send_rest()
            loop.create_task(wait_gate())
        else:
            send_rest()
        return frames[0] if frames else b""

    async def decide(self, sid):
        st = self.streams.pop(sid, None)
        if st is None:
            return None
        if not st["has_body"]:
            # nothing more is checked on it: keep no entry per stream
            self.next_fid.pop(sid, None)

        if st["msg"] == "http-response":
            return await self.decide_res(sid, st)

        kvs, headers = st["kvs"], st["headers"]
        stats.last_body = b"".join(st["bodies"]).decode(errors="replace")
        stats.last_req_body_wire = b"".join(st["bodies"]).hex()
        rule = None
        for r in self.rules.get("rules", []):
            if match_rule(r, kvs, headers):
                bc = r.get("match", {}).get("body_contains")
                if bc:
                    body = b"".join(st["bodies"])
                    if bc.encode() not in body:
                        continue
                rule = r
                break

        verdict = (rule or {}).get("verdict") or self.rules.get(
            "default", {"action": "allow"})
        behavior = (rule or {}).get("behavior", {})

        if behavior.get("stall"):
            # stop reading entirely — the engine's send queue must bound
            # itself rather than buffer against a dead-reader forever
            self.stalled = True
            return None
        if behavior.get("drop"):
            return None
        if behavior.get("abort"):
            stats.verdicts += 1
            return xnap.enc_frame(xnap.FT_ABORT, 0, sid, 0, b"")
        if behavior.get("garbage"):
            stats.verdicts += 1
            return b"\xff\xff\xff\xff garbage-not-a-frame"
        if behavior.get("raw_hex"):
            stats.verdicts += 1
            out = bytes.fromhex(behavior["raw_hex"])
            if behavior.get("then_held"):
                out, self.held = out + self.held, b""
                self.release_later()
            return out
        if behavior.get("delay_ms"):
            await asyncio.sleep(behavior["delay_ms"] / 1000)

        stats.verdicts += 1
        payload = build_verdict(verdict)
        controls = behavior.get("control", [])
        if controls and behavior.get("control_once"):
            if id(rule) in controls_sent:
                controls = []
            controls_sent.add(id(rule))
        body = self.enc_stream_body(sid, behavior)
        if behavior.get("hold") and behavior.get("body_delay_ms"):
            self.held_later.append((behavior["body_delay_ms"], body))
            body = b""
        if behavior.get("verdict2"):
            payload2 = build_verdict(behavior["verdict2"])
            body = xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                                  payload2) + body
        out = (xnap.enc_frame(xnap.FT_VERDICT, verdict_fin(behavior),
                              sid, 0, payload)
               + body
               + self.enc_controls(controls)
               + bytes.fromhex(behavior.get("after_hex", "")))
        if behavior.get("hold"):
            self.held += out
            return None
        if behavior.get("held_after"):
            out, self.held = out + self.held, b""
        else:
            out, self.held = self.held + out, b""
        self.release_later()
        return out

    def release_later(self):
        """held BODY frames (body_delay_ms) go out that long after the
        verdicts they were held with"""
        loop = asyncio.get_running_loop()
        for delay, data in self.held_later:
            loop.call_later(delay / 1000, self.write_late, data)
        self.held_later = []

    def write_late(self, data):
        if self.w is not None and not self.w.is_closing():
            self.w.write(data)

    def close_late(self):
        """stream_close_after with stream_gap_ms: close the conn (what
        was written so far still goes out first)"""
        if self.w is not None and not self.w.is_closing():
            self.w.close()

    async def decide_res(self, sid, st):
        """Verdict for an http-response stream: rules under "res_rules",
        fallback "res_default".  BODY frames carry wire bytes (XNAP v2):
        decode per content-encoding before body_contains matching; an
        undecodable body answers with the "res_undecodable" verdict
        (default deny 403)."""
        kvs, headers = st["kvs"], st["headers"]
        wire = b"".join(st["bodies"])
        stats.last_body_wire = wire.hex()
        cap = self.rules.get("decode_max", 64 * 1024 * 1024)
        body, dec_err = decode_body(headers, wire, cap)
        kd = dict(kvs)

        if dec_err is not None:
            stats.body_undecodable += 1
            stats.last_body = None
            stats.last_undecodable = dec_err
            verdict = self.rules.get(
                "res_undecodable", {"action": "deny", "status": 403,
                                    "reason": f"undecodable:{dec_err}"})
            stats.verdicts += 1
            return xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                                  build_verdict(verdict))

        stats.last_body = body.decode(errors="replace")

        rule = None
        for r in self.rules.get("res_rules", []):
            m = r.get("match", {})
            if "status" in m and m["status"] != kd.get("status"):
                continue
            if "uri_contains" in m \
                    and m["uri_contains"] not in kd.get("uri", ""):
                continue
            if "res_header" in m:
                miss = False
                for hk, hv in m["res_header"].items():
                    if hv not in headers.get(hk.lower(), []):
                        miss = True
                if miss:
                    continue
            if "body_contains" in m \
                    and m["body_contains"].encode() not in body:
                continue
            rule = r
            break

        verdict = (rule or {}).get("verdict") or self.rules.get(
            "res_default", {"action": "allow"})
        behavior = (rule or {}).get("behavior", {})

        if behavior.get("stall"):
            # same as request-side stall: stop reading, hold the conn —
            # response streams stay open and the resp group saturates
            self.stalled = True
            return None
        if behavior.get("stall_ms"):
            # stop reading for stall_ms, then resume: the engine's
            # queue backs up and must drain in order once read again
            self.stall_until = time.monotonic() + behavior["stall_ms"] / 1000
            return None
        if behavior.get("drop"):
            return None
        if behavior.get("delay_ms"):
            await asyncio.sleep(behavior["delay_ms"] / 1000)

        stats.verdicts += 1
        payload = build_verdict(verdict)
        second = b""
        if behavior.get("verdict2"):
            second = xnap.enc_frame(xnap.FT_VERDICT, xnap.FL_FIN, sid, 0,
                                    build_verdict(behavior["verdict2"]))
        return (xnap.enc_frame(xnap.FT_VERDICT, verdict_fin(behavior),
                               sid, 0, payload)
                + second
                + self.enc_stream_body(sid, behavior))


STATS_PERIOD = 0.05
# the longest a slow write may stretch the period: fresh_stats() waits
# for two writes
STATS_MAX_PERIOD = 1.0
# this process's writer generation: fresh_stats() tells a restarted
# stub's seq from the old one's by it
STATS_GEN = os.urandom(8).hex()
_BIG_STR = 1 << 16


class _StatsJSON:
    """Writes stats as JSON. A large top-level string (a decoded or wire
    body can be tens of MiB) is encoded once per value, not per write,
    and goes to the file without further copies."""

    def __init__(self):
        self.big = {}       # key -> (str value, its JSON bytes)

    def dump(self, d, f):
        big, sep = {}, b"{"
        for k, v in d.items():
            if isinstance(v, str) and len(v) >= _BIG_STR:
                c = self.big.get(k)
                if c is None or c[0] is not v:
                    c = (v, json.dumps(v).encode())
                big[k] = c
                e = c[1]
            else:
                e = json.dumps(v, default=_j).encode()
            f.write(sep + json.dumps(k).encode() + b": ")
            f.write(e)
            sep = b", "
        f.write(b"}")
        self.big = big


def _prof(cost):
    d = os.environ.get("STUBPROF")
    if d and cost > 0.05:
        with open(os.path.join(d, "stall"), "a") as f:
            f.write("%.3f write %.3f\n" % (time.time(), cost))


async def _lag():
    d = os.environ.get("STUBPROF")
    while d:
        t = time.monotonic()
        await asyncio.sleep(0.05)
        lag = time.monotonic() - t - 0.05
        if lag > 0.1:
            with open(os.path.join(d, "stall"), "a") as f:
                f.write("%.3f lag %.3f\n" % (time.time(), lag))


async def stats_writer(path):
    """Rewrite the stats file every STATS_PERIOD through <path>.tmp and
    os.replace(), so a reader never sees a partial file; "seq" counts
    the published writes (a failed one takes no number, or the next
    would skip one and pass fresh_stats() early). A slow write
    (multi-MiB bodies) stretches the period to 4x its cost, so the
    writer holds the loop for ~20 %, but never past STATS_MAX_PERIOD:
    on a loaded host the process can lose the CPU mid-write, and 4x
    that wait could silence the writer for longer than fresh_stats()
    waits. A failed write is reported once per distinct error."""
    asyncio.ensure_future(_lag())
    enc = _StatsJSON()
    tmp = path + ".tmp"
    seq = 0
    last_err = None
    while True:
        t0 = time.monotonic()
        try:
            with open(tmp, "wb") as f:
                enc.dump({"seq": seq + 1, "gen": STATS_GEN,
                          **stats.__dict__}, f)
            os.replace(tmp, path)
            seq += 1
        except Exception as e:
            if repr(e) != last_err:
                last_err = repr(e)
                print(f"stats write failed: {last_err}", file=sys.stderr,
                      flush=True)
        cost = time.monotonic() - t0
        _prof(cost)
        await asyncio.sleep(min(STATS_MAX_PERIOD,
                                max(STATS_PERIOD, 4 * cost)))


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True,
                    help="unix:/path or tcp:port or tcp:host:port")
    ap.add_argument("--rules", default=None)
    ap.add_argument("--stats", default=None)
    ap.add_argument("--tls-cert", default=None,
                    help="agent TLS certificate (enables TLS listener)")
    ap.add_argument("--tls-key", default=None)
    ap.add_argument("--tls-client-ca", default=None,
                    help="CA verifying engine client certs (enables mTLS)")
    args = ap.parse_args()

    rules = load_rules(args.rules)

    ctx = None
    if args.tls_cert:
        import ssl as _ssl
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        if args.tls_client_ca:
            ctx.load_verify_locations(args.tls_client_ca)
            ctx.verify_mode = _ssl.CERT_REQUIRED

        def sni(_sslobj, name, _ctx):
            stats.tls_sni.append(name)
            del stats.tls_sni[:-32]
        ctx.sni_callback = sni

    async def cb(r, w):
        await Conn(rules).run(r, w)

    if args.listen.startswith("unix:"):
        path = args.listen[5:]
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        srv = await asyncio.start_unix_server(cb, path, ssl=ctx)
        os.chmod(path, 0o777)
    else:
        parts = args.listen[4:].split(":")
        host = parts[0] if len(parts) > 1 else "127.0.0.1"
        port = int(parts[-1])
        srv = await asyncio.start_server(cb, host, port, ssl=ctx)
        args.listen = f"tcp:{host}:{port}"

    if args.stats:
        asyncio.create_task(stats_writer(args.stats))

    if rules.get("ping_burst") or rules.get("usr1_hex"):
        import signal

        def burst():
            for c in list(live_conns):
                if rules.get("usr1_hex"):
                    c.write_late(bytes.fromhex(rules["usr1_hex"]))
                if rules.get("ping_burst"):
                    asyncio.ensure_future(c.ping_burst(rules["ping_burst"]))
        asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1,
                                                      burst)

    if rules.get("usr2_resume"):
        import signal

        def resume():
            for c in list(live_conns):
                c.stalled = False
                c.stall_until = 0.0
        asyncio.get_running_loop().add_signal_handler(signal.SIGUSR2,
                                                      resume)

    print(f"stub-agent listening on {args.listen}", flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
