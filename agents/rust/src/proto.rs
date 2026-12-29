//! XNAP wire codec (SPEC.md v2): varints, typed values, KV payloads, frames.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const VERSION: u32 = 2;
/// Default `max-frame-size` (SPEC.md §3).
pub const DEFAULT_MAX_FRAME: u32 = 16384;
/// Smallest `max-frame-size` the engine negotiates (SPEC.md §5).
pub(crate) const MIN_MAX_FRAME: u32 = 1024;
/// Deepest KVL nesting a decoder accepts (SPEC.md §3.2); a payload's
/// KVL value is level 1. Bounds the decoder's recursion.
pub const MAX_KVL_DEPTH: usize = 32;
/// The first reserved value type: a value of it or of any type above is
/// framed as STR and BIN are (SPEC.md §2.2).
const VT_RESERVED: u8 = 0x0d;
/// The NOTIFY message name of a response (SPEC.md §4.5).
pub(crate) const MSG_HTTP_RESPONSE: &str = "http-response";

// frame types
pub const FT_ENGINE_HELLO: u8 = 0x01;
pub const FT_AGENT_HELLO: u8 = 0x02;
pub const FT_DISCON: u8 = 0x03;
pub const FT_NOTIFY: u8 = 0x04;
pub const FT_VERDICT: u8 = 0x05;
pub const FT_BODY: u8 = 0x06;
pub const FT_ABORT: u8 = 0x07;
pub const FT_PING: u8 = 0x08;
pub const FT_PONG: u8 = 0x09;
pub const FT_CONTROL: u8 = 0x0A;

// stream flags
pub const FL_FIN: u32 = 0x01;
pub const FL_ABORT: u32 = 0x02;
pub const FL_NOTIFY_HAS_BODY: u32 = 1 << 8;
pub const FL_NOTIFY_ASYNC: u32 = 1 << 9;
/// BODY is the upstream body from byte 0, not the client's Range window
/// (SPEC §4.5.1).
pub const FL_NOTIFY_FULL_BODY: u32 = 1 << 10;
pub const FL_BODY_LAST: u32 = 1 << 8;
pub const FL_BODY_TRUNCATED: u32 = 1 << 9;

// capabilities
pub const CAP_BODY: u32 = 0x01;
pub const CAP_ASYNC: u32 = 0x02;
pub const CAP_VCACHE: u32 = 0x04;
pub const CAP_RESP: u32 = 0x08;
pub const CAP_PUSH: u32 = 0x10;

#[derive(Debug)]
pub struct ProtoError(pub &'static str);

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "xnap protocol error: {}", self.0)
    }
}

impl std::error::Error for ProtoError {}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Str(String),
    Bin(Vec<u8>),
    Kvl(Vec<(String, Value)>),
    StrList(Vec<String>),
}

/// Borrowed value: scalars decoded, byte-ish values as slices into the
/// decoded buffer (no allocation), from [`Reader::value_ref`].
/// [`to_value`](Self::to_value) converts to an owned [`Value`].
///
/// A KVL or STRLIST is kept as its encoded bytes; there is no borrowed
/// walker over them. Decode one with [`to_value`](Self::to_value), or
/// look up a KVL field of a NOTIFY with
/// [`NotifyView::kvl_values`](crate::NotifyView::kvl_values) or walk it
/// with [`NotifyView::kvl_entries`](crate::NotifyView::kvl_entries).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ValueRef<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    /// raw wire bytes (not necessarily UTF-8)
    Str(&'a [u8]),
    Bin(&'a [u8]),
    /// the encoded KV list body
    Kvl(&'a [u8]),
    /// the encoded list: count varint, then length-prefixed items
    StrList(&'a [u8]),
}

impl<'a> ValueRef<'a> {
    /// STR or BIN bytes
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match *self {
            ValueRef::Str(b) | ValueRef::Bin(b) => Some(b),
            _ => None,
        }
    }

    /// STR as `&str` when it is valid UTF-8
    pub fn as_str(&self) -> Option<&'a str> {
        match *self {
            ValueRef::Str(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    /// UINT, or an INT that is not negative
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            ValueRef::Uint(u) => Some(u),
            ValueRef::Int(i) if i >= 0 => Some(i as u64),
            _ => None,
        }
    }

    /// INT, or a UINT that fits in `i64`
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            ValueRef::Int(i) => Some(i),
            ValueRef::Uint(u) => i64::try_from(u).ok(),
            _ => None,
        }
    }

    /// Owned copy, exactly what [`Reader::value`] returns: a STR,
    /// STRLIST item or KVL key that is not UTF-8 is decoded lossily
    /// (U+FFFD); a KVL entry of a reserved type is left out; a KVL with a
    /// malformed entry, or nested past [`MAX_KVL_DEPTH`] levels (this one
    /// counted as level 1), fails.
    pub fn to_value(&self) -> Result<Value, ProtoError> {
        Ok(match *self {
            ValueRef::Null => Value::Null,
            ValueRef::Bool(b) => Value::Bool(b),
            ValueRef::Int(i) => Value::Int(i),
            ValueRef::Uint(u) => Value::Uint(u),
            ValueRef::Ipv4(a) => Value::Ipv4(a),
            ValueRef::Ipv6(a) => Value::Ipv6(a),
            ValueRef::Str(b) => Value::Str(lossy(b)),
            ValueRef::Bin(b) => Value::Bin(b.to_vec()),
            // its entries sit inside this KVL: one level of the cap
            ValueRef::Kvl(b) => Value::Kvl(Reader::new(b).kv_list_in(1)?),
            ValueRef::StrList(b) => {
                let mut r = Reader::new(b);
                let n = r.varint()?;
                // every element needs at least one byte (its length)
                let remaining = (b.len() - r.pos) as u64;
                let mut out = Vec::with_capacity(n.min(remaining) as usize);
                for _ in 0..n {
                    out.push(lossy(r.take_len()?));
                }
                Value::StrList(out)
            }
        })
    }
}

// ---------- varint ----------

pub fn enc_varint(dst: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        dst.push((v as u8) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

pub fn enc_svarint(dst: &mut Vec<u8>, v: i64) {
    enc_varint(dst, ((v << 1) ^ (v >> 63)) as u64)
}

// ---------- value encode ----------

pub fn enc_value(dst: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => dst.push(0x00),
        Value::Bool(true) => dst.push(0x01),
        Value::Bool(false) => dst.push(0x02),
        Value::Int(i) => {
            dst.push(0x04);
            enc_svarint(dst, *i);
        }
        Value::Uint(u) => {
            dst.push(0x06);
            enc_varint(dst, *u);
        }
        Value::Ipv4(a) => {
            dst.push(0x07);
            dst.extend_from_slice(&a.octets());
        }
        Value::Ipv6(a) => {
            dst.push(0x08);
            dst.extend_from_slice(&a.octets());
        }
        Value::Str(s) => {
            dst.push(0x09);
            enc_varint(dst, s.len() as u64);
            dst.extend_from_slice(s.as_bytes());
        }
        Value::Bin(b) => {
            dst.push(0x0a);
            enc_varint(dst, b.len() as u64);
            dst.extend_from_slice(b);
        }
        Value::Kvl(kvs) => {
            let mut inner = Vec::new();
            for (k, vv) in kvs {
                enc_kv(&mut inner, k, vv);
            }
            dst.push(0x0b);
            enc_varint(dst, inner.len() as u64);
            dst.extend_from_slice(&inner);
        }
        Value::StrList(items) => {
            dst.push(0x0c);
            enc_varint(dst, items.len() as u64);
            for s in items {
                enc_varint(dst, s.len() as u64);
                dst.extend_from_slice(s.as_bytes());
            }
        }
    }
}

pub fn enc_kv(dst: &mut Vec<u8>, name: &str, v: &Value) {
    enc_varint(dst, name.len() as u64);
    dst.extend_from_slice(name.as_bytes());
    enc_value(dst, v);
}

// ---------- decode ----------

/// STR bytes carrying request or response data (header names and
/// values, URI) are passed as received and need not be UTF-8: decode
/// invalid sequences as U+FFFD rather than failing the whole frame,
/// which would leave the request uninspected.
fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub struct Reader<'a> {
    pub buf: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn varint(&mut self) -> Result<u64, ProtoError> {
        let mut v: u64 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() || shift >= 70 {
                return Err(ProtoError("varint"));
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
        }
    }

    pub fn svarint(&mut self) -> Result<i64, ProtoError> {
        let v = self.varint()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    fn need(&self, n: usize) -> Result<(), ProtoError> {
        if self.buf.len() - self.pos < n {
            return Err(ProtoError("truncated"));
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        self.need(n)?;
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// A varint length, then that many bytes.
    pub(crate) fn take_len(&mut self) -> Result<&'a [u8], ProtoError> {
        let n = self.varint()?;
        let n = usize::try_from(n).map_err(|_| ProtoError("truncated"))?;
        self.take(n)
    }

    /// Decode one typed value without allocating: scalars decoded,
    /// byte-ish values as slices of the buffer. The one XNAP type-tag
    /// decoder: [`value`](Self::value) is built on it. A STRLIST is
    /// walked to find its end; a KVL body is taken as is, unparsed.
    /// A reserved type (SPEC.md §2.2) is an error, there is no value to
    /// return: [`kv_list`](Self::kv_list) skips an entry of one.
    pub fn value_ref(&mut self) -> Result<ValueRef<'a>, ProtoError> {
        let t = self.take(1)?[0];
        Ok(match t {
            0x00 => ValueRef::Null,
            0x01 => ValueRef::Bool(true),
            0x02 => ValueRef::Bool(false),
            0x03 | 0x04 => ValueRef::Int(self.svarint()?),
            0x05 | 0x06 => ValueRef::Uint(self.varint()?),
            0x07 => {
                let b = self.take(4)?;
                ValueRef::Ipv4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            0x08 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(self.take(16)?);
                ValueRef::Ipv6(Ipv6Addr::from(o))
            }
            0x09 => ValueRef::Str(self.take_len()?),
            0x0a => ValueRef::Bin(self.take_len()?),
            0x0b => ValueRef::Kvl(self.take_len()?),
            0x0c => {
                let start = self.pos;
                let n = self.varint()?;
                for _ in 0..n {
                    self.take_len()?;
                }
                ValueRef::StrList(&self.buf[start..self.pos])
            }
            _ => return Err(ProtoError("bad value type")),
        })
    }

    /// Decode one typed value into an owned [`Value`]. A reserved type is
    /// an error, as in [`value_ref`](Self::value_ref); inside a KVL its
    /// entry is skipped.
    pub fn value(&mut self) -> Result<Value, ProtoError> {
        self.value_in(0)
    }

    /// Decode a value that sits inside `depth` enclosing KVLs.
    fn value_in(&mut self, depth: usize) -> Result<Value, ProtoError> {
        match self.value_ref()? {
            // decode the KVL body here, not through to_value(): each
            // nesting level then costs only value_in() and kv_in() frames
            ValueRef::Kvl(b) => {
                if depth >= MAX_KVL_DEPTH {
                    return Err(ProtoError("kvl nested too deep"));
                }
                let mut r = Reader::new(b);
                let mut out = Vec::new();
                while let Some(kv) = r.kv_in(depth + 1)? {
                    out.push(kv);
                }
                Ok(Value::Kvl(out))
            }
            v => v.to_value(),
        }
    }

    /// The name of the next entry, the position left at its value; None
    /// at the end of the list. Entries of a reserved type (SPEC.md §2.2)
    /// are stepped over, whatever their name, the value's bytes unseen.
    /// A missing tag is left for [`value_ref`](Self::value_ref) to refuse.
    pub(crate) fn entry_name(&mut self) -> Result<Option<&'a [u8]>, ProtoError> {
        while !self.eof() {
            let name = self.take_len()?;
            match self.buf.get(self.pos) {
                Some(&t) if t >= VT_RESERVED => {
                    self.pos += 1;
                    self.take_len()?;
                }
                _ => return Ok(Some(name)),
            }
        }
        Ok(None)
    }

    /// Next (name, value), stepping over entries of a reserved type
    /// (SPEC.md §2.2); an error when no entry is left. Only reserved
    /// entries may be left while [`eof`](Self::eof) is false, so a loop
    /// on `!eof()` can fail at the end of a valid payload: read a whole
    /// list with [`kv_list`](Self::kv_list).
    pub fn kv(&mut self) -> Result<(String, Value), ProtoError> {
        self.kv_in(0)?.ok_or(ProtoError("no entry left"))
    }

    /// The next entry not of a reserved type, None at the end of the list.
    fn kv_in(&mut self, depth: usize) -> Result<Option<(String, Value)>, ProtoError> {
        let Some(name) = self.entry_name()? else {
            return Ok(None);
        };
        // a header name inside a KVL is wire bytes too
        let name = lossy(name);
        Ok(Some((name, self.value_in(depth)?)))
    }

    /// The (name, value) entries up to the end. An entry of a reserved
    /// type (SPEC.md §2.2) is left out, whatever its name, in nested KVLs
    /// too; one that is cut or runs past the end of its list is an error.
    pub fn kv_list(&mut self) -> Result<Vec<(String, Value)>, ProtoError> {
        self.kv_list_in(0)
    }

    /// The KVs up to the end, each value inside `depth` enclosing KVLs.
    fn kv_list_in(&mut self, depth: usize) -> Result<Vec<(String, Value)>, ProtoError> {
        let mut out = Vec::new();
        while let Some(kv) = self.kv_in(depth)? {
            out.push(kv);
        }
        Ok(out)
    }
}

// ---------- frames ----------

#[derive(Debug, Clone)]
pub struct Frame {
    pub typ: u8,
    pub flags: u32,
    pub sid: u64,
    pub fid: u64,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(typ: u8, flags: u32, sid: u64, fid: u64, payload: Vec<u8>) -> Self {
        Frame { typ, flags, sid, fid, payload }
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_frame_into(
            &mut out,
            self.typ,
            self.flags,
            self.sid,
            self.fid,
            &self.payload,
        );
        out
    }

    /// Parse the NOTIFY payload: (msg-name, kv pairs)
    pub fn notify(&self) -> Result<(String, Vec<(String, Value)>), ProtoError> {
        parse_notify(&self.payload)
    }

    pub fn kvs(&self) -> Result<Vec<(String, Value)>, ProtoError> {
        Reader::new(&self.payload).kv_list()
    }
}

fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Bytes of the longest varint (a `u64`).
const MAX_VARINT_LEN: usize = 10;

/// The `frame-len` of a frame with this sid, fid and payload length, as
/// the engine measures it against `max-frame-size`: the bytes after the
/// length varint (SPEC §3).
pub(crate) fn frame_len(sid: u64, fid: u64, payload_len: usize) -> usize {
    1 + 4 + varint_len(sid) + varint_len(fid) + payload_len
}

/// Append one marshaled frame to `out` in a single pass (the frame
/// length is computed up front instead of encoding into a temp body).
pub(crate) fn encode_frame_into(
    out: &mut Vec<u8>,
    typ: u8,
    flags: u32,
    sid: u64,
    fid: u64,
    payload: &[u8],
) {
    let flen = frame_len(sid, fid, payload.len());
    // the length varint, then the frame
    out.reserve(MAX_VARINT_LEN + flen);
    enc_varint(out, flen as u64);
    out.push(typ);
    out.extend_from_slice(&flags.to_be_bytes());
    enc_varint(out, sid);
    enc_varint(out, fid);
    out.extend_from_slice(payload);
}

/// The payload of a plain `allow` verdict: `action = "allow"`.
pub(crate) const ALLOW_PAYLOAD: &[u8] = b"\x06action\x09\x05allow";

/// Append a FIN VERDICT{action=allow} frame for `sid` to `out`.
pub(crate) fn push_allow_verdict(out: &mut Vec<u8>, sid: u64) {
    encode_frame_into(out, FT_VERDICT, FL_FIN, sid, 0, ALLOW_PAYLOAD);
}

/// Peek a varint without consuming: Ok(Some((value, nbytes))) when complete,
/// Ok(None) when the buffer ends mid-varint, Err on overlong encoding.
pub(crate) fn peek_varint(buf: &[u8]) -> Result<Option<(u64, usize)>, ProtoError> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(Some((v, i + 1)));
        }
        shift += 7;
        if shift >= 70 {
            return Err(ProtoError("overlong varint"));
        }
    }
    Ok(None)
}

/// Parsed frame header plus the payload's byte range inside the
/// scanned buffer (zero-copy view; nothing is materialized).
pub(crate) struct FrameHdr {
    pub typ: u8,
    pub flags: u32,
    pub sid: u64,
    pub fid: u64,
    /// payload range relative to the start of the scanned buffer
    pub payload: std::ops::Range<usize>,
    /// bytes consumed by the whole frame (len varint + frame)
    pub total: usize,
}

/// Parse the frame at the start of `buf` without copying.
/// Ok(Some) — a complete frame; Ok(None) — incomplete (need more
/// bytes); Err — malformed. Bounds checks are identical to
/// [`feed_max`], which is implemented on top of this scanner.
pub(crate) fn next_frame(buf: &[u8], max_frame: u32)
    -> Result<Option<FrameHdr>, ProtoError>
{
    let Some((flen, hdr_len)) = peek_varint(buf)? else {
        return Ok(None);
    };
    if flen < 6 {
        return Err(ProtoError("bad frame len"));
    }
    if flen > max_frame as u64 {
        return Err(ProtoError("frame too large"));
    }
    let flen = flen as usize;
    let fstart = hdr_len;
    if buf.len() - fstart < flen {
        return Ok(None); // incomplete frame
    }
    let fend = fstart + flen;

    let mut fr = Reader::new(&buf[fstart..fend]);
    let typ = fr.take(1)?[0];
    let flags = u32::from_be_bytes(fr.take(4)?.try_into().unwrap());
    let sid = fr.varint()?;
    let fid = fr.varint()?;
    Ok(Some(FrameHdr {
        typ,
        flags,
        sid,
        fid,
        payload: fstart + fr.pos..fend,
        total: fend,
    }))
}

/// Parse a NOTIFY payload into (msg-name, kv pairs).
pub(crate) fn parse_notify(payload: &[u8])
    -> Result<(String, Vec<(String, Value)>), ProtoError>
{
    let mut r = Reader::new(payload);
    let msg = String::from_utf8(r.take_len()?.to_vec()).map_err(|_| ProtoError("utf8"))?;
    Ok((msg, r.kv_list()?))
}

/// Drain complete frames from `buf`, leaving the partial tail in place.
/// Frames larger than [`DEFAULT_MAX_FRAME`] are rejected.
pub fn feed(buf: &mut Vec<u8>) -> Result<Vec<Frame>, ProtoError> {
    feed_max(buf, DEFAULT_MAX_FRAME)
}

/// Like [`feed`], but rejects frames whose `frame-len` exceeds `max_frame`.
pub fn feed_max(buf: &mut Vec<u8>, max_frame: u32)
    -> Result<Vec<Frame>, ProtoError>
{
    let mut frames = Vec::new();
    let mut off = 0usize;
    while let Some(h) = next_frame(&buf[off..], max_frame)? {
        frames.push(Frame {
            typ: h.typ,
            flags: h.flags,
            sid: h.sid,
            fid: h.fid,
            payload: buf[off + h.payload.start..off + h.payload.end]
                .to_vec(),
        });
        off += h.total;
    }
    buf.drain(..off);
    Ok(frames)
}
