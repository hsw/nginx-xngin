//! Streaming body sinks.
//!
//! [`AgentHandler::body_sink`](crate::AgentHandler::body_sink) is offered
//! every NOTIFY with a body (`HAS_BODY`): a blocking `http-request`, an
//! async request step (`http-request` flagged ASYNC), a held response
//! (`xngin_response on`) and a response tap (`xngin_response async`).
//! A handler that returns a [`BodySink`] takes the stream off the
//! [`handle`](crate::AgentHandler::handle) path: no
//! [`Request`](crate::Request) is built, no body is buffered,
//! [`early_verdict`](crate::AgentHandler::early_verdict) is not called,
//! and each BODY frame's bytes go to [`BodySink::chunk`] in place.
//!
//! **A sink replaces `handle`**: it decides a request or a held response
//! by itself. Check [`NotifyView::msg`] and [`NotifyView::is_async`] and
//! return `None` for the streams the sink is not meant for. `None` (the
//! default) keeps the buffered path: `early_verdict`, then `handle` at
//! `LAST`. A stream without a body is never offered: it goes to
//! `handle` at once.
//!
//! # Slots
//!
//! - **No request slot.** Sink code runs inline on the connection's read
//!   loop, which never waits, so a sink for a blocking request, an async
//!   step or a held response takes none of the `max_streams` slots that
//!   `handle` and `early_verdict` calls wait for. The engine bounds how
//!   many are open: it uses the smaller of both sides' `max-streams`.
//! - **Tap slots.** Each connection has
//!   [`Server::max_tap_streams`](crate::Server::max_tap_streams) of them,
//!   apart from the `max_streams` slots. A tap takes one at its NOTIFY,
//!   before `body_sink` is offered, and holds it until its sink ends or
//!   its [`handle`](crate::AgentHandler::handle) returns. ABORT frees it
//!   at once, unless the tap is inside
//!   [`early_verdict`](crate::AgentHandler::early_verdict): then when
//!   that call returns, so the slots bound the handler calls running.
//! - **Skipped taps.** A tap that finds no slot free is skipped: no
//!   `body_sink`, `early_verdict` or `handle` call; the SDK answers a
//!   plain `allow` at once (it stops the engine's copy), drops the tap's
//!   BODY frames, and counts it in
//!   [`ServerStats::taps_skipped`](crate::ServerStats::taps_skipped).
//!
//! # Verdicts
//!
//! What a sink's verdict does depends on the stream:
//!
//! | stream | a verdict from the sink | a failed sink |
//! |---|---|---|
//! | blocking `http-request`, held `http-response` | applied, early too (SPEC §4.2, §4.5) | ABORT: the engine applies `xngin_fail`, after one retry when it holds the whole body (see *A panic may run twice*) |
//! | async request step | logged by the engine (`$xngin_action`, `$xngin_reason`, ...); releases the stream, not enforced | an `allow` with reason `sink-failed`, so `$xngin_reason` tells it from a clean scan |
//! | response tap | acts as [`Flow::Stop`]: the engine ignores a tap verdict's fields | see [Response taps](#response-taps) |
//!
//! A blocking or async-step sink ends with one frame, a VERDICT or an
//! ABORT, on whatever BODY frame it ends, `LAST` included, unless the
//! engine or the connection ends the stream first; the exceptions are
//! a `body_stream` allow on a blocking stream, whose VERDICT is followed
//! by the streamed body's BODY frames, and a deny on a blocking stream
//! whose `body` does not fit the VERDICT frame, streamed the same way as
//! the deny page (see [`Verdict`]):
//!
//! | how the sink ends | frame sent | `finish` called |
//! |---|---|---|
//! | `LAST` (an empty one too) after [`Flow::Continue`] | `finish`'s verdict; `None` is a plain `allow` | yes |
//! | [`Flow::Stop`] | a plain `allow` | no |
//! | [`Flow::Verdict`] | that verdict | no |
//! | a panic in `body_sink`, `chunk`, `finish` or the sink's `Drop` | ABORT on a blocking stream, the `sink-failed` `allow` on an async step | - |
//! | a verdict with `body_stream` set | on a blocking stream an `allow` goes out, then its streamed body as BODY frames (deny 500 "agent error" when that body is `None`); any other action, and an async step, go out without the flag and the streamed field (`req_body`/`res_body`) | - |
//! | a deny whose `body` does not fit the VERDICT frame | on a blocking stream the deny goes out without `body`, flagged `body-stream`, then the `body` as BODY frames, `LAST` and FIN on the final one; on an async step, or when it still does not fit without its `body`, it is cut to its `action` and `status` | - |
//! | engine ABORT, a repeated NOTIFY on the stream id, a closed connection, DISCON | nothing | no |
//!
//! The stream's later BODY frames are dropped. Put abort handling in
//! `Drop`: it is all a sink gets on the endings that send nothing.
//!
//! - **Drop order.** The sink is dropped before its frame is encoded, so
//!   a panic in its `Drop` replaces the verdict it gave with a failed
//!   sink's frame. On an ending that sends nothing, a `Drop` panic sends
//!   nothing either.
//! - **`body_stream`.** A sink's `body_stream` verdict follows the
//!   rules of [`Verdict::body_stream`](crate::Verdict::body_stream): on
//!   a blocking stream the SDK sends an `allow` VERDICT, then `req_body`
//!   (an `http-request`) or `res_body` (a held `http-response`) as BODY
//!   frames, `LAST` on the final one; with that field `None` it answers
//!   deny 500 "agent error", as the engine would otherwise wait for
//!   frames that never come until `xngin_timeout`. Another action, and
//!   any verdict on an async step, whose engine reads no BODY frames,
//!   goes out without the flag and without the streamed field; its log
//!   fields are kept.
//! - **A panic may run twice.** After an agent ABORT the engine retries
//!   the stream once, on any ready connection (the same one too), when
//!   it already holds the whole body; mid-body it applies `xngin_fail`
//!   at the body's end instead (SPEC §7). A sink that panics on some
//!   input can see that input twice for one request.
//! - **Held responses.** The engine sends a held body's BODY frames as
//!   nginx passes body buffers on, and nginx's event pipe keeps a
//!   part-filled buffer until it fills or the upstream body ends. So an
//!   early deny lands per buffer, not per byte. A held body that grows
//!   past `xngin_res_body_max` makes the engine ABORT the stream (SPEC
//!   §4.5).
//!
//! # Response taps
//!
//! An `http-response` NOTIFY flagged ASYNC is a response tap (SPEC
//! §4.5.1): the engine copies a prefix of the response body to the agent
//! without waiting for it. A tap needs no verdict: one sent before BODY
//! `LAST` only stops the copy, and the engine ignores one sent after.
//! A sink tap ends with exactly one of:
//!
//! - BODY `LAST` or `LAST|TRUNCATED`: [`BodySink::finish`], then a drop;
//!   no verdict (the engine freed the stream once it queued `LAST`), and
//!   what `finish` returns is ignored.
//! - [`Flow::Stop`] or [`Flow::Verdict`] from `chunk`: a drop, no
//!   `finish`. Before `LAST` the SDK answers a plain `allow`, which stops
//!   the copy; on the `LAST` frame it answers nothing.
//! - ABORT, a repeated NOTIFY on the stream id, or a closed connection: a
//!   drop, no `finish`, no verdict.
//! - A panic in `body_sink`, or in `chunk` before `LAST`: a plain
//!   `allow`, as [`Flow::Stop`]. A panic in `finish` or `Drop` adds no
//!   verdict of its own: the ending that dropped the sink decides, so
//!   `LAST`, ABORT, a repeated NOTIFY and a closed connection still send
//!   none.
//!
//! Either way the tap's slot is free once the sink ends.
//!
//! # Panics
//!
//! The SDK catches a panic in `body_sink`, `chunk`, `finish` or the
//! sink's `Drop` and drops the sink; the stream ends as the tables above
//! say, and the connection and its other streams go on. The SDK logs
//! nothing (the process's panic hook still runs). Built with
//! `panic = "abort"`, the process still dies; and as anywhere in Rust, a
//! `Drop` that panics while a panic unwinds (out of `finish`, which owns
//! the sink) aborts it.
//!
//! # Truncated bodies
//!
//! `finish`'s `truncated` is true when the last BODY frame was
//! `LAST|TRUNCATED` or the NOTIFY carried `body-truncated` (SPEC §4.1,
//! §4.2, §4.5.1 list why), on taps too: the merge
//! [`Request::body_truncated`](crate::Request::body_truncated) does. The
//! sink saw a prefix of the body, or none of it. An agent with body
//! rules SHOULD treat it as a deny signal (SPEC §4.2).
//!
//! A trimmed head (`headers-truncated`, SPEC §4.1) is not folded in:
//! `handle` never runs for a stream a sink took, so
//! [`Request::headers_truncated`](crate::Request::headers_truncated)
//! never reaches a sink agent. Read
//! [`NotifyView::headers_truncated`] in `body_sink`: an agent with rules
//! on headers SHOULD deny it, or decline the sink and deny in
//! `early_verdict`, as `examples/sink_gate.rs` does.
//!
//! # Known limit
//!
//! Sink callbacks run inline on the connection's read loop, so one
//! connection's sinks share one core. Keep them cheap and never block: a
//! slow sink delays every other stream on that connection, the verdicts
//! of blocking requests included. Hand heavy work to another task.
//!
//! The SDK does not decode the body: a sink sees the BODY bytes as the
//! engine sends them, a response body undecoded (SPEC §4.5); check
//! `content-encoding` in the `headers` field and push the chunks through
//! a [`StreamDecoder`](crate::decode::StreamDecoder) to read them
//! decoded.

use bytes::Bytes;

use crate::proto::{
    ProtoError, Reader, ValueRef, FL_NOTIFY_ASYNC, FL_NOTIFY_FULL_BODY, FL_NOTIFY_HAS_BODY,
    MAX_KVL_DEPTH,
};
use crate::server::Verdict;

/// What a [`BodySink`] wants after a chunk. Not `PartialEq`: test a
/// value with `matches!`.
#[derive(Debug)]
pub enum Flow {
    /// keep feeding BODY frames
    Continue,
    /// done, a plain `allow`: no `finish` call, later BODY frames
    /// dropped; what it does per stream is in [`crate::sink`]
    Stop,
    /// done with this verdict: no `finish` call, later BODY frames
    /// dropped; what it does per stream is in [`crate::sink`]
    Verdict(Box<Verdict>),
}

/// Per-stream body consumer returned by
/// [`AgentHandler::body_sink`](crate::AgentHandler::body_sink).
///
/// Zero or more [`chunk`](Self::chunk) calls (empty BODY frames are
/// skipped), then [`finish`](Self::finish) at `LAST`, or a plain drop;
/// the [module docs](crate::sink) list every ending. All calls run
/// inline on the connection's read loop: keep them cheap and
/// non-blocking.
///
/// # Example
///
/// A sink that counts the bytes of each response tap:
///
/// ```
/// use std::sync::atomic::{AtomicU64, Ordering};
/// use std::sync::Arc;
///
/// use xngin_rs::{
///     enc_varint, AgentHandler, BodySink, Flow, NotifyView, Request, Verdict, FL_NOTIFY_ASYNC,
///     FL_NOTIFY_HAS_BODY,
/// };
///
/// struct Counter {
///     seen: u64,
///     total: Arc<AtomicU64>,
/// }
///
/// impl BodySink for Counter {
///     fn chunk(&mut self, data: &[u8]) -> Flow {
///         self.seen += data.len() as u64;
///         Flow::Continue
///     }
///
///     fn finish(self: Box<Self>, _truncated: bool) -> Option<Verdict> {
///         self.total.fetch_add(self.seen, Ordering::Relaxed);
///         None
///     }
/// }
///
/// struct Agent {
///     total: Arc<AtomicU64>,
/// }
///
/// #[async_trait::async_trait]
/// impl AgentHandler for Agent {
///     async fn handle(&self, _req: &Request) -> Verdict {
///         Verdict::allow()
///     }
///
///     fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
///         // taps only: a sink would replace `handle` for a request or
///         // a held response
///         if view.msg() != "http-response" || !view.is_async() {
///             return None;
///         }
///         Some(Box::new(Counter { seen: 0, total: self.total.clone() }))
///     }
/// }
///
/// // What the server does for a tap: offer the NOTIFY, feed BODY
/// // frames, then finish at BODY_LAST.
/// let agent = Agent { total: Arc::default() };
/// let mut notify = Vec::new();
/// enc_varint(&mut notify, "http-response".len() as u64);
/// notify.extend_from_slice(b"http-response");
/// let flags = FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY;
/// let view = NotifyView::parse(&notify, flags).unwrap();
/// assert_eq!(view.msg(), "http-response");
///
/// let mut sink = agent.body_sink(&view).unwrap();
/// assert!(matches!(sink.chunk(b"hello, "), Flow::Continue));
/// assert!(matches!(sink.chunk(b"world"), Flow::Continue));
/// sink.finish(false);
/// assert_eq!(agent.total.load(Ordering::Relaxed), 12);
/// ```
pub trait BodySink: Send {
    /// One BODY frame's bytes, borrowed from the read buffer.
    fn chunk(&mut self, data: &[u8]) -> Flow;

    /// BODY `LAST` arrived; `truncated`: the sink saw a prefix of the
    /// body, or none of it ([Truncated bodies](crate::sink#truncated-bodies)).
    /// Returns the stream's verdict, `None` for a plain `allow`; a tap's
    /// is ignored ([`crate::sink`]).
    fn finish(self: Box<Self>, truncated: bool) -> Option<Verdict>;
}

/// Walk one typed value that sits inside `depth` enclosing KVLs,
/// without allocating, a KVL's entries recursively: [`NotifyView`]
/// validates the whole payload once, so later lookups can decode
/// shallowly and cannot fail. A KVL nested past [`MAX_KVL_DEPTH`]
/// fails, as in the owned decoder.
fn validate(r: &mut Reader<'_>, depth: usize) -> Result<(), ProtoError> {
    if let ValueRef::Kvl(b) = r.value_ref()? {
        if depth >= MAX_KVL_DEPTH {
            return Err(ProtoError("kvl nested too deep"));
        }
        let mut inner = Reader::new(b);
        while inner.entry_name()?.is_some() {
            validate(&mut inner, depth + 1)?;
        }
    }
    Ok(())
}

/// Iterate (name, value) over a validated KV list: shallow, a nested
/// KVL is not walked again. Entries of a reserved type are left out, as
/// in the owned decoder.
fn kvs(buf: &[u8]) -> impl Iterator<Item = (&[u8], ValueRef<'_>)> {
    let mut r = Reader::new(buf);
    std::iter::from_fn(move || {
        let k = r.entry_name().ok()??;
        Some((k, r.value_ref().ok()?))
    })
}

/// A NOTIFY as [`AgentHandler::body_sink`](crate::AgentHandler::body_sink)
/// sees it, validated once. Lookups walk the encoded KVs (a NOTIFY has a
/// dozen or so) and allocate nothing.
///
/// The view the server offers shares the connection's read buffer, so a
/// handler that declines a sink costs no copy of the payload. `Clone`
/// copies the payload: a view a sink keeps never pins the read buffer.
///
/// STR values and field names are bytes here, not checked for UTF-8:
/// header values, the URI and vars are passed as the engine received
/// them (SPEC §2). [`get_str`](Self::get_str) is strict and returns
/// `None` for a value that is not UTF-8; read such a value as bytes with
/// [`get_bytes`](Self::get_bytes), [`header`](Self::header) or
/// [`kvl_bytes`](Self::kvl_bytes), and decode it with
/// [`String::from_utf8_lossy`] where text is wanted, as
/// [`Request`](crate::Request) does (U+FFFD):
///
/// ```
/// # fn f(view: &xngin_rs::NotifyView) {
/// let ctype = view.header("content-type").map(String::from_utf8_lossy);
/// # }
/// ```
///
/// Lookups compare names byte-wise; a top-level name that is not UTF-8
/// is seen only by [`fields`](Self::fields).
#[derive(Debug)]
pub struct NotifyView {
    buf: Bytes,
    msg_start: usize,
    /// end of the msg name; KVs follow
    kv_start: usize,
    flags: u32,
}

impl Clone for NotifyView {
    fn clone(&self) -> Self {
        NotifyView {
            buf: Bytes::copy_from_slice(&self.buf),
            ..*self
        }
    }
}

impl NotifyView {
    /// Validate a NOTIFY payload and copy it (`flags` = the frame's
    /// flags).
    pub fn parse(payload: &[u8], flags: u32) -> Result<Self, ProtoError> {
        let (msg_start, kv_start) = Self::layout(payload)?;
        Ok(NotifyView {
            buf: Bytes::copy_from_slice(payload),
            msg_start,
            kv_start,
            flags,
        })
    }

    /// Validate a payload held in shared bytes, without a copy.
    pub(crate) fn shared(payload: Bytes, flags: u32) -> Result<Self, ProtoError> {
        let (msg_start, kv_start) = Self::layout(&payload)?;
        Ok(NotifyView {
            buf: payload,
            msg_start,
            kv_start,
            flags,
        })
    }

    /// Validate the payload: the msg name UTF-8 (the engine defines
    /// it), every value well-formed, KVLs nested at most
    /// [`MAX_KVL_DEPTH`] deep. KV names stay bytes, unchecked, as the
    /// owned decoder accepts any (SPEC §2): a NOTIFY it takes is never
    /// refused here, and one it refuses is refused here too. Returns where the msg name and the KVs start.
    fn layout(payload: &[u8]) -> Result<(usize, usize), ProtoError> {
        let mut r = Reader::new(payload);
        let msg = r.take_len()?;
        std::str::from_utf8(msg).map_err(|_| ProtoError("utf8"))?;
        let (msg_start, kv_start) = (r.pos - msg.len(), r.pos);
        while r.entry_name()?.is_some() {
            validate(&mut r, 0)?;
        }
        Ok((msg_start, kv_start))
    }

    /// The message name ("http-request", "http-response", ...).
    pub fn msg(&self) -> &str {
        // validated UTF-8 in layout
        std::str::from_utf8(&self.buf[self.msg_start..self.kv_start]).unwrap_or("")
    }

    /// The NOTIFY frame's flags (`FL_NOTIFY_*`).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The engine flagged the NOTIFY ASYNC (for `http-response`: a tap).
    pub fn is_async(&self) -> bool {
        self.flags & FL_NOTIFY_ASYNC != 0
    }

    /// BODY frames follow.
    pub fn has_body(&self) -> bool {
        self.flags & FL_NOTIFY_HAS_BODY != 0
    }

    /// The BODY frames carry the upstream body from byte 0, not the
    /// Range window the client gets (`status` 206); `content-length`
    /// and `body-len` give the full upstream length.
    pub fn full_body(&self) -> bool {
        self.flags & FL_NOTIFY_FULL_BODY != 0
    }

    /// The encoded payload this view was built from.
    pub fn payload(&self) -> &[u8] {
        &self.buf
    }

    /// Every top-level (name, value), in wire order. An entry of a
    /// reserved type (SPEC §2.2) is left out, whatever its name.
    pub fn fields(&self) -> impl Iterator<Item = (&[u8], ValueRef<'_>)> {
        kvs(&self.buf[self.kv_start..])
    }

    /// The NOTIFY carried `headers-truncated` (SPEC §4.1): the engine
    /// dropped whole `headers` entries to fit the agent's max-frame-size
    /// and names them in `headers-dropped`. Read as
    /// [`Request::headers_truncated`](crate::Request::headers_truncated)
    /// is: the last such field counts, and only a `true` BOOL sets it.
    pub fn headers_truncated(&self) -> bool {
        self.last_true(b"headers-truncated")
    }

    /// The last top-level field called `name` is a `true` BOOL.
    pub(crate) fn last_true(&self, name: &[u8]) -> bool {
        self.fields()
            .filter(|(k, _)| *k == name)
            .last()
            .is_some_and(|(_, v)| matches!(v, ValueRef::Bool(true)))
    }

    /// First top-level field called `name`.
    pub fn get(&self, name: &str) -> Option<ValueRef<'_>> {
        self.fields()
            .find(|(k, _)| *k == name.as_bytes())
            .map(|(_, v)| v)
    }

    /// STR field as `&str` (None if absent, another type, or not UTF-8:
    /// strict, see [`NotifyView`] to read such a value lossily).
    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|v| v.as_str())
    }

    /// STR or BIN field bytes.
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        self.get(name).and_then(|v| v.as_bytes())
    }

    /// Every top-level KVL field: (name, encoded entries), in wire
    /// order.
    fn kvls(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.fields().filter_map(|(k, v)| match v {
            ValueRef::Kvl(b) => Some((k, b)),
            _ => None,
        })
    }

    /// Every STR/BIN value under `key` (ASCII case-insensitive) in the
    /// KVL field `field`, in wire order. A repeated field reads as one
    /// list, as [`Request`](crate::Request) merges a repeated `headers`.
    pub fn kvl_values<'s>(
        &'s self,
        field: &'s str,
        key: &'s str,
    ) -> impl Iterator<Item = &'s [u8]> + 's {
        self.kvls()
            .filter(move |(f, _)| *f == field.as_bytes())
            .flat_map(|(_, b)| kvs(b))
            .filter(move |(k, _)| k.eq_ignore_ascii_case(key.as_bytes()))
            .filter_map(|(_, v)| v.as_bytes())
    }

    /// Every STR/BIN (name, value) of the KVL field `field`, in wire
    /// order; entries of another type are skipped. A repeated field
    /// reads as one list, as in [`kvl_values`](Self::kvl_values).
    pub fn kvl_entries<'s>(
        &'s self,
        field: &'s str,
    ) -> impl Iterator<Item = (&'s [u8], &'s [u8])> + 's {
        self.kvls()
            .filter(move |(f, _)| *f == field.as_bytes())
            .flat_map(|(_, b)| kvs(b))
            .filter_map(|(k, v)| v.as_bytes().map(|v| (k, v)))
    }

    /// First STR/BIN value under `key` (ASCII case-insensitive) in the
    /// KVL field `field` (e.g. `("req-headers", "host")`), a repeated
    /// field read as one list.
    pub fn kvl_bytes(&self, field: &str, key: &str) -> Option<&[u8]> {
        // kvl_values(..).next(), without tying the result to `field`
        // and `key`
        self.kvls()
            .filter(|(f, _)| *f == field.as_bytes())
            .flat_map(|(_, b)| kvs(b))
            .filter(|(k, _)| k.eq_ignore_ascii_case(key.as_bytes()))
            .find_map(|(_, v)| v.as_bytes())
    }

    /// First value of header `name` in the `headers` KVL, matched ASCII
    /// case-insensitively, as bytes.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.kvl_bytes("headers", name)
    }

    /// Every value of header `name` in the `headers` KVL, in wire order
    /// (a repeated header arrives as repeated entries, or in a repeated
    /// `headers` field).
    pub fn header_values<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s [u8]> + 's {
        self.kvl_values("headers", name)
    }
}
