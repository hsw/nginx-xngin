//! Streaming body sinks: an additive, allocation-light path for ASYNC
//! streams whose verdict is informational (e.g. the engine's response
//! tap, `xngin_response async`).
//!
//! The regular path ([`AgentHandler::handle`](crate::AgentHandler::handle))
//! builds an owned [`Request`](crate::Request) per NOTIFY, buffers every
//! BODY frame and runs the handler on its own task. For a tap that is
//! most of the cost. A handler that implements
//! [`AgentHandler::body_sink`](crate::AgentHandler::body_sink) instead
//! gets:
//!
//! - a [`NotifyView`]: the NOTIFY payload copied once (no per-field
//!   `String`/`HashMap`), with lazy lookups;
//! - a [`BodySink`] fed each BODY frame's bytes in place, inline on the
//!   connection's read loop (no task, channel, lock or semaphore).
//!
//! The SDK answers a sink stream with a plain `allow` verdict when the
//! sink returns [`Flow::Stop`] before BODY_LAST (for a tap this stops
//! the engine copying), or after [`BodySink::finish`] at BODY_LAST.
//! An `http-response` tap gets no verdict once BODY_LAST has arrived,
//! whether the sink finished or stopped on that frame: the engine frees
//! the tap stream as soon as it queues LAST. An ABORT or a closed
//! connection drops the sink without `finish`. Sink callbacks run on
//! the read loop, so they must not block: a slow sink delays every
//! other stream on that connection.

use bytes::Bytes;

pub use crate::proto::ValueRef;
use crate::proto::{ProtoError, Reader, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY};

/// What a [`BodySink`] wants after a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// keep feeding BODY frames
    Continue,
    /// decided: the SDK sends the verdict now and drops the sink. For
    /// an async tap the engine also stops copying the body; BODY
    /// frames it had already queued for the stream are ignored.
    Stop,
}

/// Per-stream body consumer returned by
/// [`AgentHandler::body_sink`](crate::AgentHandler::body_sink).
///
/// Lifecycle: zero or more [`chunk`](Self::chunk) calls (empty BODY
/// frames are skipped), then exactly one of
/// - [`finish`](Self::finish) at BODY_LAST (unless a chunk returned
///   [`Flow::Stop`]);
/// - a plain drop: after `Flow::Stop`, on ABORT, or when the
///   connection closes. Put abort handling in `Drop` if you need it.
pub trait BodySink: Send {
    /// One BODY frame's bytes, borrowed from the read buffer.
    fn chunk(&mut self, data: &[u8]) -> Flow;

    /// BODY_LAST arrived; `truncated` is the engine's TRUNCATED flag
    /// (the body was cut at the engine's capture cap).
    fn finish(self: Box<Self>, truncated: bool);
}

/// Decode one typed value without allocating, walking a KVL's entries
/// (recursively): [`NotifyView::parse`] validates the whole payload
/// once, so later lookups can decode shallowly and cannot fail.
fn validate<'a>(r: &mut Reader<'a>) -> Result<ValueRef<'a>, ProtoError> {
    let v = r.value_ref()?;
    if let ValueRef::Kvl(b) = v {
        let mut inner = Reader::new(b);
        while !inner.eof() {
            inner.take_len()?;
            validate(&mut inner)?;
        }
    }
    Ok(v)
}

/// Iterate (name, value) over a validated KV list: shallow, a nested
/// KVL is not walked again.
fn kvs(buf: &[u8]) -> impl Iterator<Item = (&[u8], ValueRef<'_>)> {
    let mut r = Reader::new(buf);
    std::iter::from_fn(move || {
        if r.eof() {
            return None;
        }
        let k = r.take_len().ok()?;
        let v = r.value_ref().ok()?;
        Some((k, v))
    })
}

/// A NOTIFY, validated once and copied out of the read buffer (so a
/// sink that keeps it does not pin the connection's read chunk).
/// Lookups walk the encoded KVs (a NOTIFY has a dozen or so) and
/// allocate nothing; `Clone` is a refcount bump.
#[derive(Clone, Debug)]
pub struct NotifyView {
    buf: Bytes,
    /// end of the msg name; KVs follow
    kv_start: usize,
    msg_start: usize,
    flags: u32,
}

impl NotifyView {
    /// Validate and copy a NOTIFY payload (`flags` = the frame's flags).
    pub fn parse(payload: &[u8], flags: u32) -> Result<Self, ProtoError> {
        let mut r = Reader::new(payload);
        let msg = r.take_len()?;
        std::str::from_utf8(msg).map_err(|_| ProtoError("utf8"))?;
        let msg_start = r.pos - msg.len();
        let kv_start = r.pos;
        while !r.eof() {
            let k = r.take_len()?;
            std::str::from_utf8(k).map_err(|_| ProtoError("utf8"))?;
            validate(&mut r)?;
        }
        Ok(NotifyView {
            buf: Bytes::copy_from_slice(payload),
            kv_start,
            msg_start,
            flags,
        })
    }

    /// The message name ("http-request", "http-response", ...).
    pub fn msg(&self) -> &str {
        // validated UTF-8 in parse
        std::str::from_utf8(&self.buf[self.msg_start..self.kv_start])
            .unwrap_or("")
    }

    pub fn flags(&self) -> u32 {
        self.flags
    }

    pub fn is_async(&self) -> bool {
        self.flags & FL_NOTIFY_ASYNC != 0
    }

    pub fn has_body(&self) -> bool {
        self.flags & FL_NOTIFY_HAS_BODY != 0
    }

    /// The encoded payload this view was built from.
    pub fn payload(&self) -> &[u8] {
        &self.buf
    }

    /// Every top-level (name, value), in wire order.
    pub fn fields(&self) -> impl Iterator<Item = (&[u8], ValueRef<'_>)> {
        kvs(&self.buf[self.kv_start..])
    }

    /// First top-level field called `name`.
    pub fn get(&self, name: &str) -> Option<ValueRef<'_>> {
        self.fields()
            .find(|(k, _)| *k == name.as_bytes())
            .map(|(_, v)| v)
    }

    /// STR field as `&str` (None if absent, another type, or not UTF-8).
    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|v| v.as_str())
    }

    /// STR or BIN field bytes.
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        self.get(name).and_then(|v| v.as_bytes())
    }

    /// Every STR/BIN value under `key` (ASCII case-insensitive) in the
    /// KVL field `field`, in wire order.
    pub fn kvl_values<'s>(&'s self, field: &str, key: &'s str)
        -> impl Iterator<Item = &'s [u8]> + 's
    {
        let b = match self.get(field) {
            Some(ValueRef::Kvl(b)) => b,
            _ => &[][..],
        };
        kvs(b)
            .filter(move |(k, _)| k.eq_ignore_ascii_case(key.as_bytes()))
            .filter_map(|(_, v)| v.as_bytes())
    }

    /// First STR/BIN value under `key` (ASCII case-insensitive) in the
    /// KVL field `field` (e.g. `("req-headers", "host")`).
    pub fn kvl_bytes(&self, field: &str, key: &str) -> Option<&[u8]> {
        let ValueRef::Kvl(b) = self.get(field)? else { return None };
        kvs(b)
            .find(|(k, _)| k.eq_ignore_ascii_case(key.as_bytes()))
            .and_then(|(_, v)| v.as_bytes())
    }

    /// First value of header `name` in the `headers` KVL (case-
    /// insensitive), like [`Request::header`](crate::Request::header).
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.kvl_bytes("headers", name)
    }

    /// Every value of header `name` in the `headers` KVL, in wire order
    /// (a repeated header arrives as repeated entries).
    pub fn header_values<'s>(&'s self, name: &'s str)
        -> impl Iterator<Item = &'s [u8]> + 's
    {
        self.kvl_values("headers", name)
    }
}
