//! XNAP agent server: listener, handshake, stream demux, verdict writeback.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::proto::*;
use crate::sink::{BodySink, Flow, NotifyView};

/// One NOTIFY stream, as [`AgentHandler::handle`] gets it. A stream
/// with a body that a [`BodySink`] took (see
/// [`AgentHandler::body_sink`]) never becomes a `Request`: its sink
/// decides it instead.
///
/// The engine gives up on a request stream (any stream but a response
/// tap) with an ABORT, as when `xngin_timeout` ran out. A handler call
/// the stream still waited for is not made then, so an agent that
/// records its decisions in `handle` has no record of that request. A
/// call already running gets no sign of the ABORT and runs to its end;
/// its verdict is not sent if the ABORT was read before the call
/// returned. A NOTIFY that reuses the stream id does the same. The end
/// of the connection does not: a request received whole by then is
/// still handled.
///
/// An `http-response` NOTIFY flagged ASYNC is a response tap (SPEC
/// §4.5.1): the engine copies the body without waiting for the agent.
/// Its stream ends with BODY `LAST` or `LAST|TRUNCATED` (`handle` runs
/// then), with the NOTIFY alone when the response has no body (`handle`
/// runs at once), with `ABORT` (no `handle` call), or with no further
/// frame after the agent's verdict or a conn failure. A verdict is
/// optional and only stops the copy: [`AgentHandler::early_verdict`] or
/// a [`BodySink`] returning [`Flow::Stop`] or [`Flow::Verdict`] can do
/// that; the verdict `handle` returns comes after the copy ended, and
/// the engine ignores it. A tap that finds no tap slot free is skipped;
/// see [`crate::sink`].
#[derive(Debug, Default)]
pub struct Request {
    /// The NOTIFY message name: "http-request", or "http-response"
    /// (response inspection or a tap).
    pub msg: String,
    pub fields: HashMap<String, Value>,
    /// lowercased header name -> values
    pub headers: HashMap<String, Vec<String>>,
    /// The BODY frames, concatenated (empty without HAS_BODY).
    pub body: Vec<u8>,
    /// The engine flagged the NOTIFY ASYNC.
    pub async_mode: bool,
    /// The engine flagged the NOTIFY FULL_BODY: the BODY frames carry
    /// the upstream body from byte 0, not the Range window the client
    /// gets (`status` 206); `content-length` and `body-len` give the
    /// full upstream length (SPEC §4.5.1).
    pub full_body: bool,
    /// The body is not complete: the NOTIFY carried `body-truncated`
    /// (over `xngin_body_max`, or no capture ran at all, so `body` may
    /// be empty; SPEC §4.1), or the last BODY frame was
    /// `LAST|TRUNCATED` (`body` is a prefix: over the cap or, in a
    /// response tap, the copy stopped early, SPEC §4.5.1). An agent with
    /// body rules SHOULD treat it as a deny signal (SPEC §4.2).
    pub body_truncated: bool,
    /// The NOTIFY carried `headers-truncated`: the engine dropped whole
    /// entries of `headers` to fit the frame cap
    /// (`xngin_head_uninspectable trim`); the raw `headers-dropped`
    /// field names them, comma-joined and lowercased. A header a rule
    /// needs may be missing: an agent with header rules SHOULD treat it
    /// as a deny signal, as it does [`body_truncated`](Self::body_truncated).
    pub headers_truncated: bool,
}

impl Request {
    pub fn get(&self, name: &str) -> Option<&str> {
        match self.fields.get(name) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        }
    }

    pub fn get_ip(&self, name: &str) -> Option<IpAddr> {
        match self.fields.get(name) {
            Some(Value::Ipv4(a)) => Some(IpAddr::V4(*a)),
            Some(Value::Ipv6(a)) => Some(IpAddr::V6(*a)),
            _ => None,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

/// The decision returned for one stream.
///
/// A verdict goes out as one VERDICT frame, so its fields together
/// (`body`, `req_body`, `res_body` above all) must fit the connection's
/// negotiated `max-frame-size`: the smaller of the engine's and
/// [`Server::max_frame`], 16384 by default. A deny whose `body` makes it
/// too big goes out without `body`, flagged `body-stream`, and the
/// `body` follows as BODY frames within the cap: a streamed deny page
/// (SPEC §6), on a blocking stream only, with
/// [`body_stream`](Self::body_stream) set or not. A deny that fits goes
/// inline. Any other verdict over the cap, and a deny still over it
/// without its `body`, is sent reduced instead, as
/// [`ServerStats::oversize_verdicts`] describes.
///
/// The engine answers the deny once the page's `LAST` lands; its caps,
/// caching and failures are the engine's (SPEC §6). An engine without
/// deny pages answers the status alone. A large static page is better
/// served from nginx: a deny without `body` and an `error_page` for its
/// status.
#[derive(Debug, Default)]
pub struct Verdict {
    pub action: String, // "allow" | "deny" | "redirect"
    pub status: Option<i32>,
    /// deny body (page); streamed when it does not fit the VERDICT
    /// frame (see [`Verdict`])
    pub body: Option<Vec<u8>>,
    pub content_type: Option<String>,
    pub location: Option<String>,
    pub set_headers: Vec<(String, String)>,
    pub unset_headers: Vec<String>,
    /// replace the request body forwarded upstream (needs body
    /// capture); with [`body_stream`](Self::body_stream) on an
    /// `http-request` stream it is streamed as BODY frames instead
    pub req_body: Option<Vec<u8>>,
    /// rewrite the request target forwarded upstream: `/path[?args]`,
    /// applied like nginx's `rewrite ... break` — escaped form, no '?'
    /// keeps the request's args (SPEC §6)
    pub req_uri: Option<String>,
    /// replace the query string forwarded upstream (no leading '?';
    /// an empty string clears it) — `req_uri` wins over it when both
    /// are set
    pub req_args: Option<String>,
    /// response headers set/replaced toward the client
    pub res_set_headers: Vec<(String, String)>,
    /// response headers removed toward the client
    pub res_unset_headers: Vec<String>,
    /// replace the response body; with
    /// [`body_stream`](Self::body_stream) on an `http-response` stream
    /// it is streamed as BODY frames instead
    pub res_body: Option<Vec<u8>>,
    pub vars: Vec<(String, String)>,
    pub cache_ttl: Option<u32>,
    /// Send the replacement body as BODY frames after the VERDICT
    /// instead of inline in it: the path for a replacement larger than
    /// one frame. On an allow the SDK takes the body from
    /// [`req_body`](Self::req_body) on an `http-request` stream and
    /// from [`res_body`](Self::res_body) on an `http-response` stream,
    /// leaves that field out of the VERDICT, and sends the bytes in
    /// frames within the connection's negotiated `max-frame-size` (see
    /// [`Verdict`]), `LAST` on the final one (an empty body is one empty
    /// `LAST` frame). The body is copied once into the frames. With that field `None` the verdict is a handler bug: the
    /// SDK answers deny 500 with reason "agent error". On an async step
    /// or a response tap, and on a verdict other than allow, the SDK
    /// drops the flag and that field: a deny's `body` streams by the
    /// frame size alone (see [`Verdict`]), and the engine reads no BODY
    /// frames for the rest. A [`BodySink`]'s verdict follows the same
    /// rules.
    ///
    /// The engine applies the replacement only when it fits
    /// `xngin_body_max` (request) or `xngin_res_body_max` (response),
    /// 64 KiB by default (over it the engine sends ABORT and answers
    /// 503), and on the request stream only under
    /// `xngin_body_replace on` (the default; off passes the original).
    /// The request stream needs `xngin_body_inspect on` and a request
    /// with a body, otherwise the engine answers 503 (the verdict voided
    /// the original); the response stream needs `xngin_response on`. An
    /// ABORT from the engine mid-replacement needs nothing from the
    /// handler: the engine drops the remaining frames.
    pub body_stream: bool,
    pub reason: Option<String>,
    pub score: Option<i64>,
}

impl Verdict {
    pub fn allow() -> Self {
        Verdict { action: "allow".into(), ..Default::default() }
    }

    pub fn deny(status: i32, reason: &str) -> Self {
        Verdict {
            action: "deny".into(),
            status: Some(status),
            reason: Some(reason.into()),
            ..Default::default()
        }
    }

    /// A bare `allow` (the common tap/monitoring answer), sent with a
    /// pre-encoded payload. The destructure names every field (no `..`):
    /// a new field must be added here or the build breaks, so it can
    /// never be dropped from an allow by this fast path.
    pub(crate) fn is_plain_allow(&self) -> bool {
        let Verdict {
            action,
            status,
            body,
            content_type,
            location,
            set_headers,
            unset_headers,
            req_body,
            req_uri,
            req_args,
            res_set_headers,
            res_unset_headers,
            res_body,
            vars,
            cache_ttl,
            body_stream,
            reason,
            score,
        } = self;
        action == "allow"
            && status.is_none()
            && body.is_none()
            && content_type.is_none()
            && location.is_none()
            && set_headers.is_empty()
            && unset_headers.is_empty()
            && req_body.is_none()
            && req_uri.is_none()
            && req_args.is_none()
            && res_set_headers.is_empty()
            && res_unset_headers.is_empty()
            && res_body.is_none()
            && vars.is_empty()
            && cache_ttl.is_none()
            && !body_stream
            && reason.is_none()
            && score.is_none()
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::new();
        enc_kv(&mut out, "action", &Value::Str(self.action.clone()));
        if let Some(s) = self.status {
            enc_kv(&mut out, "status", &Value::Int(s as i64));
        }
        if let Some(b) = &self.body {
            enc_kv(&mut out, "body", &Value::Bin(b.clone()));
        }
        if let Some(ct) = &self.content_type {
            enc_kv(&mut out, "content-type", &Value::Str(ct.clone()));
        }
        if let Some(l) = &self.location {
            enc_kv(&mut out, "location", &Value::Str(l.clone()));
        }
        if !self.set_headers.is_empty() {
            let kvl: Vec<(String, Value)> = self
                .set_headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            enc_kv(&mut out, "hdr-set", &Value::Kvl(kvl));
        }
        if !self.unset_headers.is_empty() {
            enc_kv(&mut out, "hdr-unset",
                   &Value::StrList(self.unset_headers.clone()));
        }
        if let Some(b) = &self.req_body {
            enc_kv(&mut out, "req-body", &Value::Bin(b.clone()));
        }
        if let Some(u) = &self.req_uri {
            enc_kv(&mut out, "req-uri", &Value::Str(u.clone()));
        }
        if let Some(a) = &self.req_args {
            enc_kv(&mut out, "req-args", &Value::Str(a.clone()));
        }
        if !self.res_set_headers.is_empty() {
            let kvl: Vec<(String, Value)> = self
                .res_set_headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            enc_kv(&mut out, "res-hdr-set", &Value::Kvl(kvl));
        }
        if !self.res_unset_headers.is_empty() {
            enc_kv(&mut out, "res-hdr-unset",
                   &Value::StrList(self.res_unset_headers.clone()));
        }
        if let Some(b) = &self.res_body {
            enc_kv(&mut out, "res-body", &Value::Bin(b.clone()));
        }
        if !self.vars.is_empty() {
            let kvl: Vec<(String, Value)> = self
                .vars
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            enc_kv(&mut out, "vars", &Value::Kvl(kvl));
        }
        if let Some(t) = self.cache_ttl {
            enc_kv(&mut out, "cache-ttl", &Value::Uint(t as u64));
        }
        if self.body_stream {
            enc_kv(&mut out, "body-stream", &Value::Uint(1));
        }
        if let Some(r) = &self.reason {
            enc_kv(&mut out, "reason", &Value::Str(r.clone()));
        }
        if let Some(s) = self.score {
            enc_kv(&mut out, "score", &Value::Int(s));
        }
        out
    }
}

/// Implement this to build an agent.
#[async_trait::async_trait]
pub trait AgentHandler: Send + Sync + 'static {
    /// Decide one stream: called at its NOTIFY when it has no body, at
    /// BODY `LAST` when it has one. A request stream aborted before the
    /// call gets none, one aborted during it no verdict (see
    /// [`Request`]). An ABORT never cuts a running call short: code
    /// after an `.await` in it still runs.
    async fn handle(&self, req: &Request) -> Verdict;

    /// Opt-in early verdict (SPEC §4.2): called once per NOTIFY that
    /// carries HAS_BODY, unless a sink took the stream
    /// ([`body_sink`](Self::body_sink)), before the request body
    /// finishes uploading — on the stream's own task, so it cannot
    /// stall the read loop.
    /// Return `Some` to answer immediately and close the stream (the
    /// engine stops sending BODY); `None` keeps accumulating BODY
    /// frames and calls [`handle`](Self::handle) at LAST. `req.body`
    /// is always empty at this point. It also runs for a buffered
    /// response tap with a body, where `Some` stops the engine's copy;
    /// not for a stream that ended (ABORT, a repeated NOTIFY) before the
    /// call. A request stream that ended during it gets no verdict and
    /// no `handle`; a tap's verdict is still sent then, and the engine
    /// ignores it. A panic here ends the stream with no verdict: its
    /// BODY frames are dropped and `handle` never runs.
    async fn early_verdict(&self, _req: &Request) -> Option<Verdict> {
        None
    }

    /// Opt-in streaming path for streams with a body. Return a
    /// [`BodySink`] to get the stream's BODY frames as they arrive
    /// instead of a buffered [`handle`](Self::handle) call; `None` (the
    /// default) keeps `handle`. Offered every NOTIFY with HAS_BODY (a
    /// response tap only once it got a tap slot), so check
    /// `view.msg()` and `view.is_async()`: a sink replaces `handle`
    /// and decides a request or held response itself. Called inline on
    /// the connection's read loop: keep it cheap. The rules (slots,
    /// endings, verdicts, panics) are in [`crate::sink`].
    fn body_sink(&self, _view: &NotifyView) -> Option<Box<dyn BodySink>> {
        None
    }
}

/// Build an agent-pushed CONTROL frame (SPEC §4.6): `op` is
/// "ban-ip" / "ban-ja4" / "cache-drop" / "peer-down" / "peer-up",
/// `fields` the op's KVs (e.g. `("ip", ip)` or `("ttl", secs)`). The
/// frame goes out on agent-allocated even sid 2; the engine must have
/// advertised [`CAP_PUSH`], which it leaves out when no op can take
/// effect (both ban kinds off, no verdict cache and no group
/// `upstream_control`).
///
/// `peer-down` takes one server of an nginx upstream out of rotation:
/// `("upstream", Value::Str(..))` names the upstream block,
/// `("server", Value::Str(..))` the server (its `server` text, e.g.
/// "app1:8080", or the address it resolved to) and `("ttl",
/// Value::Uint(..))` how long (absent: 30 s, capped at 86400).
/// `peer-up` with the same two fields lifts the mark early. The engine
/// applies them only to an upstream the agent's group lists in
/// `upstream_control` (which needs a `zone`), never to a server that is
/// `down` in the configuration, and drops all marks on a reload:
///
/// ```ignore
/// let frame = control_frame("peer-down", &[
///     ("upstream", Value::Str("pool".into())),
///     ("server", Value::Str("app1:8080".into())),
///     ("ttl", Value::Uint(60)),
/// ]);
/// ```
///
/// `ip` is a `Value::Str` holding a bare IPv4 or IPv6 address (no
/// brackets, port, prefix length, zone id or host name: the engine
/// drops such a ban), or a `Value::Ipv4` / `Value::Ipv6`. The engine
/// bans the address, so "::ffff:1.2.3.4" also bans a client at
/// 1.2.3.4. `ttl` is a `Value::Uint` in seconds (absent: 300, capped
/// at 86400); the engine drops a ban whose ttl has another type,
/// `Value::Int` included. A ttl of 0 stores nothing and does not lift
/// a ban; a re-ban never shortens a live one.
///
/// This only builds the bytes: whoever writes them to an engine
/// connection must keep the frame within that connection's negotiated
/// `max-frame-size` (the smaller of the engine's ENGINE_HELLO value,
/// 16384 when absent, and the agent's own). Its `frame-len` is the
/// frame's length less its leading length varint; over the cap the
/// engine closes the connection, replaying its in-flight streams once
/// on another connection or leaving them to `xngin_fail`.
pub fn control_frame(op: &str, fields: &[(&str, Value)]) -> Vec<u8> {
    let mut payload = Vec::new();
    enc_kv(&mut payload, "op", &Value::Str(op.into()));
    for (k, v) in fields {
        enc_kv(&mut payload, k, v);
    }
    Frame::new(FT_CONTROL, 0, 2, 0, payload).marshal()
}

/// Default AGENT_HELLO `max-streams`: the engine's default, so a conn
/// can keep that many response taps open at once.
pub const DEFAULT_MAX_STREAMS: u32 = 4096;

/// XNAP server. Build it with [`Server::new`], then set its fields.
pub struct Server<H> {
    pub handler: H,
    pub agent_id: String,
    /// Per connection: request streams whose handler calls run at
    /// once (more wait for a slot); advertised as `max-streams`
    /// (default [`DEFAULT_MAX_STREAMS`]). The engine uses the smaller
    /// of this and its own `max_streams`. A stream a sink took holds no
    /// slot (see [`crate::sink`]); the engine's limit bounds those.
    pub max_streams: u32,
    /// Per connection: tap slots for response taps (an `http-response`
    /// NOTIFY flagged ASYNC). `None` (the default) means twice
    /// `max_streams`; `Some(0)` means one, as `max_streams` 0 does.
    /// Taps never take a `max_streams` slot, so they never hold the
    /// slots request inspection waits for.
    ///
    /// The budget counts taps that are buffered or inside
    /// [`early_verdict`](AgentHandler::early_verdict) or
    /// [`handle`](AgentHandler::handle), which can outlast the stream
    /// on the engine's side (it frees a tap once it queues LAST), so it
    /// is wider than the engine's open-stream count. A tap that finds
    /// no slot free is skipped (see [`crate::sink`]) and counted in
    /// [`ServerStats::taps_skipped`]; raise the budget if that count
    /// grows. The engine never replays a tap.
    pub max_tap_streams: Option<u32>,
    /// The AGENT_HELLO `max-frame-size`: the largest frame the agent
    /// takes, and also a bound on what it sends, as a connection's send
    /// cap is the smaller of this and the engine's ENGINE_HELLO value.
    /// A lower value also caps the engine's request NOTIFY: a head that
    /// no longer fits is denied 400 by default
    /// (`xngin_head_uninspectable`, SPEC §4.1, §4.4).
    pub max_frame: u32,
    /// TLS on the listener (engine connects as the TLS client).
    /// Build via [`crate::tls::server_config`]; with a client CA it
    /// becomes mutual TLS.
    pub tls: Option<Arc<ServerConfig>>,
    stats: Arc<ServerStats>,
}

/// Counters and gauges of one [`Server`], summed over its connections:
/// plain atomics, read with `Relaxed` loads, so values read one after
/// another need not be from one instant. Get it with [`Server::stats`]
/// before [`Server::listen`].
#[derive(Debug, Default)]
pub struct ServerStats {
    taps_skipped: AtomicU64,
    accept_errors: AtomicU64,
    conns_accepted: AtomicU64,
    conns_open: AtomicU64,
    tls_errors: AtomicU64,
    protocol_errors: AtomicU64,
    notify_errors: AtomicU64,
    requests: AtomicU64,
    requests_open: AtomicU64,
    taps: AtomicU64,
    taps_open: AtomicU64,
    oversize_verdicts: AtomicU64,
    /// unix ns of the last oversize log line (0: none yet)
    oversize_logged_at: AtomicU64,
}

impl ServerStats {
    /// Response taps skipped because their connection had no tap slot
    /// free (see [`Server::max_tap_streams`]): no handler call, a plain
    /// `allow` that stops the copy, their BODY frames discarded.
    pub fn taps_skipped(&self) -> u64 {
        self.taps_skipped.load(Ordering::Relaxed)
    }

    fn count_skipped_tap(&self) {
        self.taps_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// Accept errors the listener survived (see [`Server::listen`]):
    /// out of descriptors or memory, for one. Each one also delayed the
    /// next accept by 100 ms; a connection aborted or reset before it
    /// was taken is not counted.
    pub fn accept_errors(&self) -> u64 {
        self.accept_errors.load(Ordering::Relaxed)
    }

    fn count_accept_error(&self) {
        self.accept_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Connections the listener took (see [`Server::listen`]), a
    /// counter: every socket `accept` returned, whether or not its TLS
    /// or XNAP handshake then succeeded.
    pub fn conns_accepted(&self) -> u64 {
        self.conns_accepted.load(Ordering::Relaxed)
    }

    fn count_accepted_conn(&self) {
        self.conns_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Connections open now, a gauge: from just before the TLS accept
    /// until the connection's read loop ends. It counts the read loop,
    /// not the descriptor: the write side and handler calls still
    /// running may hold the socket a little longer. A peer that
    /// connects and never completes its TLS handshake stays counted
    /// (there is no handshake timeout). At steady state it equals the
    /// engine's `xngin_agent_conns{state="ready"}` for this agent, plus
    /// the connections still in their TLS or XNAP handshake.
    pub fn conns_open(&self) -> u64 {
        self.conns_open.load(Ordering::Relaxed)
    }

    /// TLS handshakes that failed, a counter (listeners with
    /// [`Server::tls`] only). A TCP health check that connects and
    /// closes without a handshake counts here too.
    pub fn tls_errors(&self) -> u64 {
        self.tls_errors.load(Ordering::Relaxed)
    }

    fn count_tls_error(&self) {
        self.tls_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Connections closed because a frame could not be decoded, a
    /// counter: a bad frame length, a frame over the `max-frame-size`
    /// limit, or a short frame header. The complete frames that came
    /// in the same read before it are dropped with the connection,
    /// undispatched. Frames of an unknown type are ignored, not counted;
    /// a NOTIFY that does not parse is dropped without closing the
    /// connection, and does not count here either.
    pub fn protocol_errors(&self) -> u64 {
        self.protocol_errors.load(Ordering::Relaxed)
    }

    fn count_protocol_error(&self) {
        self.protocol_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// NOTIFYs dropped because they did not parse, a counter: no
    /// handler call and no verdict, so the engine waits for its verdict
    /// timeout on a request stream. A response tap's NOTIFY that took a
    /// tap slot and then did not parse counts here, not in
    /// [`taps`](Self::taps).
    pub fn notify_errors(&self) -> u64 {
        self.notify_errors.load(Ordering::Relaxed)
    }

    fn count_notify_error(&self) {
        self.notify_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Request streams dispatched, a counter: every NOTIFY that parsed
    /// and is not a response tap (`http-request`, and `http-response`
    /// for response inspection), blocking or an async step, whether a
    /// handler or a [`BodySink`] decides it. A stream with a body counts
    /// as its NOTIFY parses, before
    /// [`body_sink`](AgentHandler::body_sink) is called, so one whose
    /// `body_sink` panics counts too. Every such NOTIFY that reaches
    /// dispatch lands in exactly one of `requests` and
    /// [`notify_errors`](Self::notify_errors).
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    fn count_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Request streams open now, a gauge: from dispatch until the
    /// stream's task ends (its verdict queued, its stream ended by an
    /// ABORT, a repeated NOTIFY or, with its body incomplete, the end of
    /// its connection, or a handler panic). A stream a [`BodySink`] took
    /// has no task: it counts from before `body_sink` is called until
    /// its sink ended and the verdict or ABORT that ends it was queued
    /// (a `body_sink` panic included), or until an ABORT, a repeated
    /// NOTIFY or the end of its connection dropped the sink. A handler
    /// call already running counts until it returns, aborted or not. A
    /// stream waiting for a request slot (all `max_streams` taken by
    /// running calls) leaves the queue and the count at once on an ABORT
    /// or a repeated NOTIFY. The end of the connection stops neither: a
    /// queued stream still gets its slot and makes its calls (one with an
    /// incomplete body: `early_verdict` only), so this can be non-zero
    /// with no connection open.
    pub fn requests_open(&self) -> u64 {
        self.requests_open.load(Ordering::Relaxed)
    }

    /// Response taps given a tap slot whose NOTIFY parsed, a counter,
    /// counted as the NOTIFY parses: before
    /// [`body_sink`](AgentHandler::body_sink) is called for a tap with a
    /// body. Only `http-response` NOTIFYs flagged ASYNC are taps: a
    /// blocking stream or an async request step that a sink takes holds
    /// no tap slot and counts in [`requests`](Self::requests). Every tap
    /// NOTIFY that reaches dispatch lands in exactly one of `taps`,
    /// [`taps_skipped`](Self::taps_skipped) and
    /// [`notify_errors`](Self::notify_errors). One that does not is in
    /// none: a frame that cannot be decoded closes the connection before
    /// any frame of the same read is dispatched, complete ones included
    /// (only [`protocol_errors`](Self::protocol_errors) counts).
    pub fn taps(&self) -> u64 {
        self.taps.load(Ordering::Relaxed)
    }

    fn count_tap(&self) {
        self.taps.fetch_add(1, Ordering::Relaxed);
    }

    /// Response taps holding a tap slot now, a gauge (at most
    /// [`Server::max_tap_streams`] per connection): buffered, in a
    /// [`BodySink`], or inside a handler call. A slot is freed when the
    /// tap ends: at LAST for a sink, after `handle` (or an early
    /// verdict) for a buffered tap, at an ABORT, a repeated NOTIFY, a
    /// [`Flow::Stop`] or [`Flow::Verdict`], a panic or the end of the
    /// connection. A tap inside
    /// [`early_verdict`](AgentHandler::early_verdict) or
    /// [`handle`](AgentHandler::handle) keeps its slot until the call
    /// returns, so this can be non-zero with no connection open.
    pub fn taps_open(&self) -> u64 {
        self.taps_open.load(Ordering::Relaxed)
    }

    /// Verdicts sent in a degraded form because their frame exceeded
    /// the connection's negotiated `max-frame-size`, a counter: a deny
    /// cut to its action and status, a redirect to action, status and
    /// location, an allow without its `reason` and `score`, and
    /// anything else (or an allow still too big) replaced by a deny 500
    /// with reason "agent error". None of them carries a `cache-ttl`.
    /// A deny whose `body` went out as a streamed deny page instead
    /// (see [`Verdict`]) is not counted. Counted before the verdict is
    /// queued. The first one, and then at most one a minute, is also
    /// written to stderr, after the verdict is queued and from a thread
    /// of its own, so a stderr that blocks holds up no verdict.
    pub fn oversize_verdicts(&self) -> u64 {
        self.oversize_verdicts.load(Ordering::Relaxed)
    }

    /// Count a degraded verdict; the new total.
    fn count_oversize(&self) -> u64 {
        self.oversize_verdicts.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Whether an oversize log line may be written now, claiming the
    /// slot when it may: one per [`OVERSIZE_LOG_EVERY`].
    pub(crate) fn oversize_log_due(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| (d.as_nanos() as u64).max(1));
        let last = self.oversize_logged_at.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < OVERSIZE_LOG_EVERY.as_nanos() as u64 {
            return false;
        }
        self.oversize_logged_at
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

/// Spacing of the stderr lines about degraded verdicts: an agent that
/// echoes client data into its verdicts degrades on demand.
const OVERSIZE_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Holds one count in a [`ServerStats`] gauge while it lives.
struct Held {
    stats: Arc<ServerStats>,
    gauge: fn(&ServerStats) -> &AtomicU64,
}

impl Held {
    fn new(stats: &Arc<ServerStats>, gauge: fn(&ServerStats) -> &AtomicU64) -> Self {
        gauge(stats).fetch_add(1, Ordering::Relaxed);
        Held {
            stats: stats.clone(),
            gauge,
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        (self.gauge)(&self.stats).fetch_sub(1, Ordering::Relaxed);
    }
}

/// A conn's tap slots: the permits, and the lock under which a slot is
/// taken or freed together with its count in
/// [`ServerStats::taps_open`]. So the gauge never counts more slots
/// than the conn has, and a reader that sees it fall finds the slot
/// free: an admission waits out a release in flight.
pub(crate) struct TapBudget {
    sem: Arc<Semaphore>,
    lock: Arc<Mutex<()>>,
    stats: Arc<ServerStats>,
}

impl TapBudget {
    pub(crate) fn new(sem: Arc<Semaphore>, stats: Arc<ServerStats>) -> Self {
        TapBudget {
            sem,
            lock: Arc::default(),
            stats,
        }
    }

    /// A slot if one is free, never waiting for one.
    pub(crate) fn take(&self) -> Option<TapSlot> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let permit = self.sem.clone().try_acquire_owned().ok()?;
        self.stats.taps_open.fetch_add(1, Ordering::Relaxed);
        Some(TapSlot {
            permit: Some(permit),
            lock: self.lock.clone(),
            stats: self.stats.clone(),
        })
    }
}

/// A response tap's slot: its permit from the conn's [`TapBudget`],
/// and its count in [`ServerStats::taps_open`], both given back at
/// drop under the budget's lock.
pub(crate) struct TapSlot {
    permit: Option<OwnedSemaphorePermit>,
    lock: Arc<Mutex<()>>,
    stats: Arc<ServerStats>,
}

impl Drop for TapSlot {
    fn drop(&mut self) {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.stats.taps_open.fetch_sub(1, Ordering::Relaxed);
        drop(self.permit.take());
    }
}

/// A request stream's hold, owned by its task: the request semaphore
/// each handler call waits on, whether the engine ended the stream, and
/// its count in [`ServerStats::requests_open`]. A tap has none; it holds
/// a [`TapSlot`].
struct ReqStream {
    sem: Arc<Semaphore>,
    life: Arc<Life>,
    _open: Held,
}

/// Whether an ABORT or a repeated NOTIFY ended a buffered request
/// stream. The read loop sets it, the stream's task looks at it: before
/// each handler call, and before it sends a verdict.
#[derive(Default)]
pub(crate) struct Life {
    ended: AtomicBool,
    wake: Notify,
}

impl Life {
    fn end(&self) {
        self.ended.store(true, Ordering::Release);
        // stored when the task does not wait yet
        self.wake.notify_one();
    }

    fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    async fn until_ended(&self) {
        while !self.has_ended() {
            self.wake.notified().await;
        }
    }
}

/// The [`Life`] of each buffered request stream of a conn, for the read
/// loop alone (no lock). A task does not report its end here: an entry
/// whose task is gone (answered, panicked) stays until its sid is ended
/// or used again, or until a sweep.
#[derive(Default)]
pub(crate) struct Lives {
    pub(crate) map: HashMap<u64, Arc<Life>>,
    /// Entries at which the next sweep runs: twice what the last one
    /// left, so a sweep costs each new stream O(1).
    sweep_at: usize,
    /// Swept ones to use again (none was ended: that takes the entry
    /// out). Freeing a sweep's worth at once, and allocating one per
    /// request, would contend for the allocator's locks.
    pub(crate) free: Vec<Arc<Life>>,
}

/// The least [`Lives::sweep_at`].
pub(crate) const LIVES_FLOOR: usize = 64;

impl Lives {
    pub(crate) fn open(&mut self, sid: u64) -> Arc<Life> {
        if self.map.len() >= self.sweep_at {
            self.map.retain(|_, l| {
                // the task holds the only other reference
                let open = Arc::get_mut(l).is_none();
                if !open {
                    self.free.push(l.clone());
                }
                open
            });
            self.sweep_at = (2 * self.map.len()).max(LIVES_FLOOR);
            // after a burst of open streams, drop what it left. Not down
            // to sweep_at: a count that moves a little would free some
            // here and allocate them again
            self.free.truncate(4 * self.sweep_at);
        }
        let life = self.free.pop().unwrap_or_default();
        self.map.insert(sid, life.clone());
        life
    }

    fn end(&mut self, sid: u64) {
        if let Some(life) = self.map.remove(&sid) {
            life.end();
        }
    }
}

/// What a connection needs from its [`Server`], tap budget resolved.
pub(crate) struct ConnCfg {
    agent_id: String,
    max_streams: u32,
    max_tap_streams: u32,
    max_frame: u32,
    tls: Option<Arc<ServerConfig>>,
    stats: Arc<ServerStats>,
    /// where a degraded verdict's log line goes: stderr, or a test's
    /// probe
    pub(crate) log: LogSink,
}

/// Writes one log line; called on a thread of its own (see
/// [`VerdictTx::log`]).
pub(crate) type LogSink = Arc<dyn Fn(String) + Send + Sync>;

/// The default [`LogSink`]: the line on stderr, as accept errors are
/// (not `eprintln!`, which panics if stderr is gone).
fn stderr_line(line: String) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{line}");
}

impl<H: AgentHandler> Server<H> {
    pub fn new(handler: H) -> Self {
        Server {
            handler,
            agent_id: "xngin-rs/1".into(),
            max_streams: DEFAULT_MAX_STREAMS,
            max_tap_streams: None,
            max_frame: DEFAULT_MAX_FRAME,
            tls: None,
            stats: Arc::default(),
        }
    }

    /// The server's counters; a shared handle that stays live after
    /// [`listen`](Self::listen) consumes the server.
    pub fn stats(&self) -> Arc<ServerStats> {
        self.stats.clone()
    }

    pub(crate) fn conn_cfg(&self) -> Arc<ConnCfg> {
        Arc::new(ConnCfg {
            agent_id: self.agent_id.clone(),
            max_streams: self.max_streams,
            max_tap_streams: self
                .max_tap_streams
                .unwrap_or(self.max_streams.saturating_mul(2)),
            max_frame: self.max_frame,
            tls: self.tls.clone(),
            stats: self.stats.clone(),
            log: Arc::new(stderr_line),
        })
    }

    /// `addr` = "unix:/path" or "tcp:host:port" / "tcp:port".
    ///
    /// Returns only if it cannot bind (an error from the checks below
    /// included): an error on one accept does not end it (see
    /// [`ServerStats::accept_errors`]).
    ///
    /// A stale socket at a `unix:` path (left by an earlier run: a
    /// connect to it is refused) is removed before binding. A socket a
    /// server still accepts on, or anything else there, a symlink
    /// included, is left alone and `listen` returns an error naming the
    /// path (`AddrInUse` for a live socket). A path starting with NUL
    /// is a Linux abstract address and is bound as is.
    ///
    /// Limits: two servers starting at once on the same stale path can
    /// still race (there is no lock file), so run one instance per
    /// path. On macOS and FreeBSD a live socket whose accept backlog is
    /// full refuses a connect too, and looks stale there; Linux fails
    /// that connect with `EAGAIN`, which counts as in use.
    pub async fn listen(self, addr: &str) -> std::io::Result<()> {
        let cfg = self.conn_cfg();
        let handler = Arc::new(self.handler);

        if let Some(path) = addr.strip_prefix("unix:") {
            // a leading NUL is a Linux abstract address: no file
            if !path.starts_with('\0') {
                remove_stale_socket(path).await?;
            }
            let l = UnixListener::bind(path)?;
            accept_loop(
                || async { Ok(Box::new(l.accept().await?.0) as Box<dyn Io>) },
                handler,
                cfg,
            )
            .await
        } else {
            let a = addr.strip_prefix("tcp:").unwrap_or(addr);
            let a = if a.contains(':') { a.to_string() }
                    else { format!("0.0.0.0:{a}") };
            let l = TcpListener::bind(&a).await?;
            accept_loop(
                || async {
                    let (sock, _) = l.accept().await?;
                    let _ = sock.set_nodelay(true);
                    Ok(Box::new(sock) as Box<dyn Io>)
                },
                handler,
                cfg,
            )
            .await
        }
    }
}

/// Clear `path` for a bind. Nothing there: fine. A socket that refuses
/// a connect is stale and removed; one that accepts it belongs to a
/// running server and is refused, as is anything but a socket.
/// `symlink_metadata` does not follow a symlink, so a link to a socket
/// is refused too.
async fn remove_stale_socket(path: &str) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::FileTypeExt;

    let with_path = |e: Error| Error::new(e.kind(), format!("unix:{path}: {e}"));
    let probed = match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => m,
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("unix:{path}: exists and is not a socket"),
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(with_path(e)),
    };
    // non-blocking: a server whose backlog is full fails the connect
    // (EAGAIN) rather than stall it, and is refused all the same
    match tokio::net::UnixStream::connect(path).await {
        Ok(_) => Err(Error::new(
            ErrorKind::AddrInUse,
            format!("unix:{path}: in use by a running server"),
        )),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            still_the_socket(path, &probed)?;
            std::fs::remove_file(path).map_err(with_path)
        }
        Err(e) => Err(with_path(e)),
    }
}

/// `path` is still the socket `probed` described: the one that refused
/// the connect. A file or socket put in its place since (a new server's)
/// gets `AlreadyExists`, so it is not removed.
pub(crate) fn still_the_socket(path: &str, probed: &std::fs::Metadata) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let m = std::fs::symlink_metadata(path)
        .map_err(|e| Error::new(e.kind(), format!("unix:{path}: {e}")))?;
    if m.file_type().is_socket() && (m.dev(), m.ino()) == (probed.dev(), probed.ino()) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::AlreadyExists,
            format!("unix:{path}: replaced while it was checked"),
        ))
    }
}

/// Body accumulator for a stream awaiting LAST. The Request itself is
/// owned by the stream task, so nothing here is held across an await
/// and no per-stream lock can stall the read loop.
pub(crate) struct Slot {
    body: Vec<u8>,
    done: oneshot::Sender<Body>,
    /// A buffered tap's slot. Kept here, not in the task, so that an
    /// ABORT or a repeated NOTIFY frees it at once; the task takes it
    /// for its `early_verdict` call (see [`stream_task`]), and gets it
    /// at LAST to hold through `handle`.
    tap: Option<TapSlot>,
}

/// What a stream task gets at LAST.
struct Body {
    data: Vec<u8>,
    truncated: bool,
    tap: Option<TapSlot>,
}

pub(crate) type Streams = Arc<Mutex<HashMap<u64, Slot>>>;

/// Ends every stream still awaiting LAST once the conn stops reading,
/// on every return path. Each stream task holds a clone of the map, so
/// the map and its `done` senders would outlive the conn, and the
/// tasks (with the writer's queue) would wait forever. Dropping the
/// senders, outside the lock, wakes each task with an error to exit,
/// and frees the tap slot a buffered tap's Slot holds. A task inside
/// `early_verdict` holds its tap slot itself: it finds its Slot gone
/// when it would put the slot back, and exits.
///
/// A request received whole is not in the map and does not end with the
/// conn: queued or running, it is still handled, so an agent that
/// records its decisions keeps it when the engine reloads.
struct EndStreams(Streams);

impl Drop for EndStreams {
    fn drop(&mut self) {
        let open = match self.0.lock() {
            Ok(mut m) => std::mem::take(&mut *m),
            Err(e) => std::mem::take(&mut *e.into_inner()),
        };
        drop(open);
    }
}

/// How long the accept loop waits after an accept error that is not
/// one connection's own. Out of descriptors (`EMFILE`, `ENFILE`) or
/// memory, every accept fails until something is freed, so retrying at
/// once would spin.
pub(crate) const ACCEPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);

/// The loop behind [`Server::listen`]: a task for each conn `accept`
/// yields, until the task running it is dropped. An accept error does
/// not end it, as that would end the agent. A connection's own error
/// (aborted or reset before it was taken) is skipped; any other is
/// counted ([`ServerStats::accept_errors`]), the first of a run is
/// written to stderr, and the loop waits [`ACCEPT_PAUSE`] before the
/// next accept.
pub(crate) async fn accept_loop<H, F, Fut>(
    mut accept: F,
    handler: Arc<H>,
    cfg: Arc<ConnCfg>,
) -> std::io::Result<()>
where
    H: AgentHandler,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Box<dyn Io>>>,
{
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    use std::io::Write as _;

    let mut failing = false;
    loop {
        match accept().await {
            Ok(sock) => {
                failing = false;
                cfg.stats.count_accepted_conn();
                tokio::spawn(conn(sock, handler.clone(), cfg.clone()));
            }
            Err(e) if matches!(e.kind(), ConnectionAborted | ConnectionReset | Interrupted) => {}
            Err(e) => {
                cfg.stats.count_accept_error();
                if !failing {
                    failing = true;
                    // not eprintln!: it panics if stderr is gone
                    let _ = writeln!(
                        std::io::stderr(),
                        "xngin: accept: {e}; retrying every {} ms",
                        ACCEPT_PAUSE.as_millis()
                    );
                }
                // on the blocking pool, not tokio::time: a runtime built
                // without enable_time() has no timer, and its sleep panics
                let _ = tokio::task::spawn_blocking(|| std::thread::sleep(ACCEPT_PAUSE)).await;
            }
        }
    }
}

/// Object-safe stream type for plaintext or TLS connections.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T> Io for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// The capacity the writer's batch buffer keeps between batches.
const WRITE_BATCH: usize = 64 * 1024;

/// Conn write side: drains the marshal queue in batches so a burst of
/// verdicts costs one write and one flush, not one syscall per frame.
/// A message that is alone in the queue is written as it is, without a
/// copy into the batch buffer; after a batch the buffer shrinks back to
/// [`WRITE_BATCH`], so a burst of large replacements does not pin its
/// size for the conn's lifetime. On write failure it signals `stop` so
/// the read loop gives up too — a dead write side must not queue frames
/// forever.
pub(crate) async fn writer<W>(
    mut wr: W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    stop: oneshot::Sender<()>,
) where
    W: AsyncWrite + Unpin,
{
    let mut out = Vec::with_capacity(WRITE_BATCH);
    while let Some(first) = rx.recv().await {
        let res = match rx.try_recv() {
            Err(_) => wr.write_all(&first).await,
            Ok(next) => {
                out.extend_from_slice(&first);
                out.extend_from_slice(&next);
                while let Ok(next) = rx.try_recv() {
                    out.extend_from_slice(&next);
                }
                let res = wr.write_all(&out).await;
                out.clear();
                out.shrink_to(WRITE_BATCH);
                res
            }
        };
        if res.is_err() || wr.flush().await.is_err() {
            let _ = stop.send(());
            return;
        }
    }
}

/// The stream a verdict answers, as the `body_stream` rules need it
/// (see [`push_verdict`]).
#[derive(Clone, Copy)]
pub(crate) struct Answering {
    /// An `http-response` stream: `res_body` is the streamed field,
    /// else `req_body`.
    pub(crate) resp: bool,
    /// The engine reads BODY frames after the verdict: neither an async
    /// step nor a response tap.
    pub(crate) blocking: bool,
}

impl Answering {
    pub(crate) fn of(req: &Request) -> Self {
        Answering {
            resp: req.msg == MSG_HTTP_RESPONSE,
            blocking: !req.async_mode,
        }
    }
}

/// Append `body` as BODY frames on `sid` to `out`: fid 1..n, each
/// frame's `frame-len` within `limit`, the conn's negotiated
/// `max-frame-size` (the length varint excluded, SPEC §3), the last one
/// `LAST|FIN`. An empty body is one empty `LAST|FIN` frame.
fn push_body(out: &mut Vec<u8>, sid: u64, mut body: &[u8], limit: usize) {
    for fid in 1u64.. {
        let n = limit - frame_len(sid, fid, 0);
        if body.len() <= n {
            encode_frame_into(out, FT_BODY, FL_BODY_LAST | FL_FIN, sid, fid, body);
            return;
        }
        encode_frame_into(out, FT_BODY, 0, sid, fid, &body[..n]);
        body = &body[n..];
    }
}

/// A conn's send cap from its ENGINE_HELLO payload: the smaller of the
/// engine's `max-frame-size` and the agent's own, which the engine
/// enforces on what it receives. An absent, zero or unreadable value
/// (anything but the UINT64 SPEC §4.4 gives it) means the SPEC default.
pub(crate) fn send_cap(hello: &[u8], own: u32) -> u32 {
    let engine = Reader::new(hello)
        .kv_list()
        .ok()
        .and_then(|kvs| kvs.into_iter().find(|(k, _)| k == "max-frame-size"))
        .and_then(|(_, v)| match v {
            Value::Uint(n) if n != 0 => Some(n),
            _ => None,
        })
        .unwrap_or(DEFAULT_MAX_FRAME as u64);
    engine.min(own as u64) as u32
}

/// The verdict a stream whose verdict cannot be sent gets.
pub(crate) fn agent_error() -> Verdict {
    Verdict::deny(500, "agent error")
}

/// Replace `v`, whose frame at `sid` exceeds `max`, by a verdict whose
/// frame fits, and return that one encoded. It always fails closed and
/// never carries a cache-ttl, so nothing degraded is cached: a deny
/// keeps only its action and status (a deny without body is answered
/// by nginx's page or the location's `error_page`), a redirect with a
/// usable location its action, status and location, and an allow drops
/// only `reason` and `score`, which set nothing but log variables.
/// Anything else, or a form that still does not fit, becomes the
/// agent-error deny 500: an allow cut further would let the original
/// request or response through unsanitised, an ABORT would be retried
/// and then left to the engine's fail policy, and so would a redirect
/// the engine rejects for its location.
fn fit_verdict(v: &mut Verdict, sid: u64, max: u32) -> Vec<u8> {
    let reduced = match v.action.as_str() {
        "deny" => Some(Verdict {
            action: "deny".into(),
            status: v.status,
            ..Default::default()
        }),
        "redirect" if usable_location(v.location.as_deref()) => Some(Verdict {
            action: "redirect".into(),
            status: v.status,
            location: v.location.take(),
            ..Default::default()
        }),
        "allow" => Some(Verdict {
            reason: None,
            score: None,
            cache_ttl: None,
            ..std::mem::take(v)
        }),
        _ => None,
    };
    if let Some(r) = reduced {
        let p = r.marshal();
        if frame_len(sid, 0, p.len()) <= max as usize {
            *v = r;
            return p;
        }
    }
    *v = agent_error();
    v.marshal()
}

/// Whether the engine accepts `loc` as a redirect's location: present,
/// not empty and free of CR, LF and NUL. It rejects any other redirect,
/// which leaves the stream to its fail policy.
pub(crate) fn usable_location(loc: Option<&str>) -> bool {
    loc.is_some_and(|l| !l.is_empty() && !l.contains(['\r', '\n', '\0']))
}

/// Bytes of an agent's text a log line keeps.
const LOG_TEXT_MAX: usize = 1024;

/// An agent's text as one bounded log line: cut to [`LOG_TEXT_MAX`]
/// bytes (at a char boundary, "..." appended), then CR and LF escaped
/// as `\r` and `\n`, so one message cannot pass for several. The Go
/// SDK's `logText` makes the same line.
pub(crate) fn log_text(text: &str) -> String {
    let mut t = text;
    let mut cut = false;
    if t.len() > LOG_TEXT_MAX {
        let mut i = LOG_TEXT_MAX;
        while !t.is_char_boundary(i) {
            i -= 1;
        }
        t = &t[..i];
        cut = true;
    }
    let mut out = t.replace('\r', "\\r").replace('\n', "\\n");
    if cut {
        out.push_str("...");
    }
    out
}

/// A degraded verdict as a log line names it.
pub(crate) fn sent_label(v: &Verdict) -> String {
    match (v.action.as_str(), v.status) {
        ("allow", _) => "allow without reason and score".into(),
        (a, Some(s)) => format!("{a} {s}"),
        (a, None) => format!("{a} (default status)"),
    }
}

/// Append the answer `v` for `sid` to `out`: a bare allow from its
/// pre-encoded payload (its frame is far below any cap), anything else
/// marshalled. When its frame exceeds `max`, a deny on a blocking
/// stream streams its `body` as the deny page ([`deny_page`]); anything
/// else, or a deny that still does not fit without its `body`, is
/// degraded by [`fit_verdict`] and counted in
/// [`ServerStats::oversize_verdicts`].
///
/// A `body_stream` allow for a blocking stream goes out as the VERDICT
/// without FIN and without the streamed field, then that field as BODY
/// frames within the same `max` ([`push_body`]); `to` says which field
/// and whether the engine reads BODY frames at all. Elsewhere, and on
/// any other action, the flag and the field are dropped (whether a
/// deny's `body` streams depends on the frame size alone), and an allow
/// without the field becomes [`agent_error`]: the wire never carries
/// `body-stream` without the BODY frames after it. A deny page goes out
/// the same way. A degrade to anything but an allow drops the body
/// too.
///
/// The first degrade, and then at most one a minute, returns its log
/// line, which the caller hands to [`VerdictTx::log`] once `out` is
/// queued: nothing is written before the verdict is on its way.
#[must_use = "a degrade's log line is to be logged once the verdict is queued"]
pub(crate) fn push_verdict(
    out: &mut Vec<u8>,
    sid: u64,
    mut v: Verdict,
    to: Answering,
    max: u32,
    stats: &ServerStats,
) -> Option<String> {
    let mut body = None;
    if v.body_stream {
        let field = if to.resp {
            &mut v.res_body
        } else {
            &mut v.req_body
        };
        body = field.take();
        if !to.blocking || v.action != "allow" {
            // the engine reads no BODY frames here
            v.body_stream = false;
            body = None;
        } else if body.is_none() {
            v = agent_error();
        }
    }
    if body.is_none() && v.is_plain_allow() {
        push_allow_verdict(out, sid);
        return None;
    }
    let mut payload = v.marshal();
    let flen = frame_len(sid, 0, payload.len());
    let mut line = None;
    if flen > max as usize {
        if let Some((p, b)) = deny_page(&mut v, sid, to, max) {
            payload = p;
            body = Some(b);
        } else {
            let n = stats.count_oversize();
            let action = log_text(&v.action);
            payload = fit_verdict(&mut v, sid, max);
            if v.action != "allow" {
                // only an allow keeps its `body_stream`
                body = None;
            }
            line = stats.oversize_log_due().then(|| {
                format!(
                    "xngin: sid {sid}: {action} verdict frame of {flen} bytes exceeds \
                     max-frame-size {max}, sent {} instead ({n} oversize verdicts so far)",
                    sent_label(&v),
                )
            });
        }
    }
    match body {
        Some(b) => {
            // BODY frames follow: FIN goes on the last of them
            encode_frame_into(out, FT_VERDICT, 0, sid, 0, &payload);
            // the floor only keeps the chunk budget positive on a conn
            // whose cap is below the SPEC minimum, a handshake the
            // engine fails, so no stream comes on it
            push_body(out, sid, &b, max.max(MIN_MAX_FRAME) as usize);
        }
        None => encode_frame_into(out, FT_VERDICT, FL_FIN, sid, 0, &payload),
    }
    line
}

/// The VERDICT of a deny page for `v`, a deny whose inline frame at
/// `sid` exceeds `max`: `v` without its `body`, flagged `body-stream`,
/// encoded, and the `body` to stream after it as BODY frames (SPEC §6
/// body-stream). `None`, with `v` unchanged, when `v` is not a deny with
/// a non-empty `body` on a blocking stream (the engine reads no BODY
/// frames on an async step or a response tap) or still does not fit
/// without its `body`: [`fit_verdict`] degrades it then. A deny that
/// fits goes inline, flag or not: an engine without deny pages drops a
/// streamed one and answers the status alone.
fn deny_page(v: &mut Verdict, sid: u64, to: Answering, max: u32) -> Option<(Vec<u8>, Vec<u8>)> {
    if v.action != "deny" || !to.blocking {
        return None;
    }
    // an empty or absent `body` stays where it is: no page to stream
    let page = v.body.take_if(|b| !b.is_empty())?;
    v.body_stream = true;
    let p = v.marshal();
    if frame_len(sid, 0, p.len()) > max as usize {
        v.body = Some(page);
        v.body_stream = false;
        return None;
    }
    Some((p, page))
}

/// Append an agent ABORT for `sid` to `out`: the engine fails the
/// stream as `xngin_fail` says.
fn push_abort(out: &mut Vec<u8>, sid: u64) {
    encode_frame_into(out, FT_ABORT, 0, sid, 0, &[]);
}

/// Where a conn's verdicts go: its writer and its send cap, the
/// negotiated `max-frame-size` no queued frame may exceed (the engine
/// closes a conn that sends one). One per conn, shared by its stream
/// tasks and reached by the read pass through [`Out`].
pub(crate) struct VerdictTx {
    wtx: mpsc::UnboundedSender<Vec<u8>>,
    max: u32,
    stats: Arc<ServerStats>,
    log: LogSink,
}

impl VerdictTx {
    /// [`push_verdict`] against this conn's cap and counters; the log
    /// line it returns goes to [`log`](Self::log) once `out` is queued.
    #[must_use = "a degrade's log line is to be logged once the verdict is queued"]
    fn push(&self, out: &mut Vec<u8>, sid: u64, v: Verdict, to: Answering) -> Option<String> {
        push_verdict(out, sid, v, to, self.max, &self.stats)
    }

    /// Queue the answer `v` to `req` on `sid`, then log its degrade, if
    /// any. All its frames go as one message, so they reach the wire
    /// back-to-back and in order.
    fn send(&self, sid: u64, req: &Request, v: Verdict) {
        let mut out = Vec::new();
        let line = self.push(&mut out, sid, v, Answering::of(req));
        let _ = self.wtx.send(out);
        if let Some(line) = line {
            self.log(line);
        }
    }

    /// Write a degrade's log line on a thread of its own, called once
    /// its verdict is queued: a stderr that blocks stalls neither the
    /// conn's read loop nor a runtime worker, and holds up no verdict.
    /// A detached thread, not the blocking pool, which a runtime's
    /// shutdown waits for. The lines are throttled (one a minute), so
    /// a stuck stderr strands at most one thread a minute. The line is
    /// dropped when no thread can be started.
    fn log(&self, line: String) {
        let sink = self.log.clone();
        let _ = std::thread::Builder::new()
            .name("xngin-log".into())
            .spawn(move || sink(line));
    }
}

/// One read pass's frames, handed to the writer at once, the log lines
/// of the degrades among them, written once the frames are queued, and
/// the conn's [`VerdictTx`], whose cap the verdicts among them are
/// checked against.
struct Out {
    frames: Vec<u8>,
    logs: Vec<String>,
    tx: Arc<VerdictTx>,
}

/// A request stream ended before its handler call: no call is made.
struct Ended;

/// The request slot for one handler call: waited for on a request
/// stream (`rs` set), so one slow handler stalls only itself; none
/// for a tap, which holds its own tap slot. A request stream that ends
/// leaves the queue at once.
async fn request_slot(rs: Option<&ReqStream>) -> Result<Option<SemaphorePermit<'_>>, Ended> {
    let Some(r) = rs else { return Ok(None) };
    let slot = match r.sem.try_acquire() {
        Ok(slot) => slot,
        // boxed, or every task would carry the room for this wait
        Err(_) => {
            Box::pin(async {
                tokio::select! {
                    biased;
                    _ = r.life.until_ended() => Err(Ended),
                    slot = r.sem.acquire() => {
                        Ok(slot.expect("the request semaphore is never closed"))
                    }
                }
            })
            .await?
        }
    };
    // with a slot free too: the task may first run after its ABORT
    if r.life.has_ended() {
        return Err(Ended);
    }
    Ok(Some(slot))
}

/// Send a stream's verdict, unless its request stream ended. A tap's
/// always goes out; the engine ignores a late one.
fn answer(tx: &VerdictTx, rs: Option<&ReqStream>, sid: u64, req: &Request, v: Verdict) {
    if !rs.is_some_and(|r| r.life.has_ended()) {
        tx.send(sid, req, v);
    }
}

/// Headers-only stream: run `handle` on its own task. A request stream
/// brings its `rs` hold; a tap brings its `tap` slot.
async fn decide_task<H>(
    handler: Arc<H>,
    tx: Arc<VerdictTx>,
    rs: Option<ReqStream>,
    tap: Option<TapSlot>,
    req: Request,
    sid: u64,
) where
    H: AgentHandler,
{
    let v = {
        let Ok(_slot) = request_slot(rs.as_ref()).await else {
            return;
        };
        handler.handle(&req).await
    };
    // free a tap's slot before the verdict goes out: whoever reads the
    // verdict finds it free. `rs` (requests_open) falls once the
    // verdict is queued
    drop(tap);
    answer(&tx, rs.as_ref(), sid, &req, v);
}

/// End a body-carrying stream's Slot from its task. Closing the
/// receiver marks the Slot as this task's: a stream that replaced it
/// on the sid has an open one.
fn remove_own_slot(streams: &Streams, sid: u64, rx: &mut oneshot::Receiver<Body>) {
    rx.close();
    let Ok(mut map) = streams.lock() else { return };
    if map.get(&sid).is_some_and(|s| s.done.is_closed()) {
        map.remove(&sid);
    }
}

/// Held through `early_verdict`: if the call panics, the task's Slot
/// goes with it, so the read loop stops buffering a body no task will
/// read, and a tap's body is not buffered past its freed slot.
struct UnwindSlot<'a> {
    streams: &'a Streams,
    sid: u64,
    rx: &'a mut oneshot::Receiver<Body>,
}

impl Drop for UnwindSlot<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            remove_own_slot(self.streams, self.sid, self.rx);
        }
    }
}

/// Body-carrying stream: the task owns the Request; the body arrives
/// through the oneshot at LAST. `early_verdict` may answer first. A
/// request stream that ended gets no further call and no verdict.
///
/// A tap (`rs` None) holds its tap slot through `early_verdict`: the
/// task takes it out of the stream's Slot for the call, so an ABORT
/// during the call cannot free it, and puts it back after. A tap that
/// ended before the call gets none. The read loop takes a Slot out of
/// the map only to send its body at LAST or to drop it, so with the
/// map locked and `rx` still empty the Slot at `sid` is this stream's.
async fn stream_task<H>(
    handler: Arc<H>,
    streams: Streams,
    tx: Arc<VerdictTx>,
    rs: Option<ReqStream>,
    mut req: Request,
    mut rx: oneshot::Receiver<Body>,
    sid: u64,
) where
    H: AgentHandler,
{
    let mut tap = None;
    // the body, when LAST came before the task took it from `rx`
    let mut last = None;
    if rs.is_none() {
        let mut map = streams.lock().unwrap();
        match rx.try_recv() {
            Err(TryRecvError::Empty) => tap = map.get_mut(&sid).and_then(|s| s.tap.take()),
            // the body carries the slot
            Ok(b) => last = Some(b),
            // an ABORT or a repeated NOTIFY ended it, freeing the slot
            Err(TryRecvError::Closed) => return,
        }
    }
    let early = {
        let Ok(_slot) = request_slot(rs.as_ref()).await else {
            return;
        };
        // dropped before `tap`: on a panic the body buffer goes first
        let _unwind = UnwindSlot {
            streams: &streams,
            sid,
            rx: &mut rx,
        };
        handler.early_verdict(&req).await
    };
    if let Some(v) = early {
        // end this stream, then free a tap's slot, before the verdict
        // goes out: the Slot and any body that came during the call go
        // first, so the read loop never buffers past a freed slot. `rs`
        // falls once the verdict is queued
        remove_own_slot(&streams, sid, &mut rx);
        drop(rx);
        drop((tap, last));
        answer(&tx, rs.as_ref(), sid, &req, v);
        return;
    }
    if let Some(slot) = tap {
        // back into the Slot, where an ABORT frees it at once, or along
        // with the body that came during the call
        let mut map = streams.lock().unwrap();
        match rx.try_recv() {
            Err(TryRecvError::Empty) => {
                if let Some(s) = map.get_mut(&sid) {
                    s.tap = Some(slot);
                }
            }
            Ok(mut b) => {
                b.tap = Some(slot);
                last = Some(b);
            }
            Err(TryRecvError::Closed) => return,
        }
    }
    let b = match last {
        Some(b) => b,
        None => match rx.await {
            Ok(b) => b,
            // an ABORT or a repeated NOTIFY removed the Slot, freeing a
            // tap's slot with it
            Err(_) => return,
        },
    };
    req.body = b.data;
    req.body_truncated |= b.truncated;
    let v = {
        let Ok(_slot) = request_slot(rs.as_ref()).await else {
            return;
        };
        handler.handle(&req).await
    };
    // as in decide_task: the tap's slot first, `rs` after the queueing
    drop(b.tap);
    answer(&tx, rs.as_ref(), sid, &req, v);
}

/// What kind of stream a sink serves; it decides what the stream's end
/// sends (see [`sink_answer`]).
///
/// A tap counts in [`ServerStats::taps_open`] through its slot; the
/// other kinds are request streams and hold their count in
/// [`ServerStats::requests_open`] (see [`SinkKind::release`]).
enum SinkKind {
    /// A response tap, holding its tap slot until the sink ends: no
    /// verdict is due; one before `LAST` only stops the engine's copy.
    Tap { _slot: TapSlot },
    /// A blocking request or held response (`resp`): the engine waits
    /// for the verdict; a sink that fails ends it with ABORT.
    Blocking { open: Held, resp: bool },
    /// An async request step: a verdict releases the stream early and is
    /// logged; a sink that fails sends an allow with reason
    /// [`SINK_FAILED`], so the log tells it from a clean scan.
    AsyncStep(Held),
}

impl SinkKind {
    /// The stream this sink's verdict answers, for [`push_verdict`].
    fn answering(&self) -> Answering {
        match self {
            SinkKind::Tap { .. } => Answering {
                resp: true,
                blocking: false,
            },
            SinkKind::Blocking { resp, .. } => Answering {
                resp: *resp,
                blocking: true,
            },
            SinkKind::AsyncStep(_) => Answering {
                resp: false,
                blocking: false,
            },
        }
    }

    /// After the stream's end queued its frame in the read pass's
    /// output: a tap's slot is freed now (whoever reads the frame finds
    /// it free), a request stream's `requests_open` hold goes to
    /// `answered`, which the read loop drops once it handed the output
    /// to the writer, as a buffered stream's task drops its hold after
    /// queueing its verdict.
    fn release(self, answered: &mut Vec<Held>) {
        match self {
            SinkKind::Tap { .. } => {}
            SinkKind::Blocking { open, .. } | SinkKind::AsyncStep(open) => answered.push(open),
        }
    }
}

/// The `reason` of the allow that ends an async step whose sink failed:
/// it shows in `$xngin_reason`.
const SINK_FAILED: &str = "sink-failed";

/// An open body sink; sinks are owned by the read loop alone (no lock).
struct OpenSink {
    sink: Box<dyn BodySink>,
    kind: SinkKind,
    /// the NOTIFY carried `body-truncated`
    notify_truncated: bool,
}

/// A conn's open sinks. When the conn ends, each is dropped on its own
/// (see [`end_sink`]): a `Drop` that panics leaves the others to drop.
#[derive(Default)]
struct Sinks {
    open: HashMap<u64, OpenSink>,
}

impl Drop for Sinks {
    fn drop(&mut self) {
        for (_, sink) in self.open.drain() {
            end_sink(sink);
        }
    }
}

/// A response tap: an `http-response` NOTIFY flagged ASYNC (SPEC
/// §4.5.1). Only the msg name is read; the rest is parsed later.
fn is_tap(flags: u32, payload: &[u8]) -> bool {
    flags & FL_NOTIFY_ASYNC != 0
        && Reader::new(payload).take_len().ok() == Some(MSG_HTTP_RESPONSE.as_bytes())
}

/// Run sink code, catching a panic (None) so that it ends only its own
/// stream: the caller drops the sink.
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(AssertUnwindSafe(f)).ok()
}

/// Drop an ended sink that sends nothing, freeing its tap slot or its
/// count in [`ServerStats::requests_open`]; a panicking `Drop` is
/// caught too.
fn end_sink(sink: OpenSink) {
    let _ = guarded(move || drop(sink));
}

/// End whatever `sid` had (ABORT, or a NOTIFY reusing the sid): an open
/// sink is dropped, a buffered stream's task wakes to nothing, waiting
/// for its body or, on a request stream, for a request slot. A tap
/// slot either held is free when this returns. Sends nothing.
fn end_stream(sinks: &mut Sinks, lives: &mut Lives, streams: &Streams, sid: u64) {
    if let Some(old) = sinks.open.remove(&sid) {
        end_sink(old);
    }
    lives.end(sid);
    streams.lock().unwrap().remove(&sid);
}

/// How a sink stream ended, for the one frame its end sends.
enum Outcome {
    /// `Stop`, or `finish` returned `None`
    Allow,
    Verdict(Box<Verdict>),
    /// a panic in the sink's code, its `Drop` included
    Failed,
}

/// The frame that ends a sink stream before its `LAST` (a tap) or at
/// any point (a blocking stream or an async step); the rules are the
/// [`crate::sink`] tables. A verdict goes out as [`push_verdict`] says:
/// a `body_stream` allow or a deny page on a blocking stream with its
/// BODY frames after it, on an async step without the flag and
/// `req_body`, as the engine reads no BODY frames there; it goes
/// through [`push_verdict`]'s check against the conn's cap, and a
/// degrade's log line waits in `out.logs` until the pass's frames are
/// queued.
fn sink_answer(out: &mut Out, sid: u64, kind: &SinkKind, o: Outcome) {
    let v = match (kind, o) {
        // its fields ignored: the allow only stops the copy
        (SinkKind::Tap { .. }, _) | (_, Outcome::Allow) => {
            push_allow_verdict(&mut out.frames, sid);
            return;
        }
        (SinkKind::Blocking { .. }, Outcome::Failed) => {
            push_abort(&mut out.frames, sid);
            return;
        }
        (_, Outcome::Verdict(v)) => *v,
        (SinkKind::AsyncStep(_), Outcome::Failed) => Verdict {
            reason: Some(SINK_FAILED.into()),
            ..Verdict::allow()
        },
    };
    let line = out.tx.push(&mut out.frames, sid, v, kind.answering());
    out.logs.extend(line);
}

/// Feed one BODY frame to the sink of `sid`; false when the sid has no
/// sink. The sink ends at LAST, at [`Flow::Stop`] or [`Flow::Verdict`]
/// or on a panic; it is dropped before anything is sent.
///
/// A tap gets [`sink_answer`]'s frame only before LAST (none after:
/// the engine freed the tap once it queued LAST); a blocking or
/// async-step stream gets it on the LAST frame too. The ended stream's
/// count is released as [`SinkKind::release`] says.
fn feed_sink(
    sinks: &mut Sinks,
    out: &mut Out,
    answered: &mut Vec<Held>,
    sid: u64,
    flags: u32,
    payload: &[u8],
) -> bool {
    let Entry::Occupied(mut e) = sinks.open.entry(sid) else {
        return false;
    };
    let last = flags & FL_BODY_LAST != 0;
    // an empty frame (e.g. a bare LAST|TRUNCATED) is no chunk
    let flow = if payload.is_empty() {
        Some(Flow::Continue)
    } else {
        guarded(|| e.get_mut().sink.chunk(payload))
    };
    if matches!(flow, Some(Flow::Continue)) && !last {
        return true;
    }
    let OpenSink {
        sink,
        kind,
        notify_truncated,
    } = e.remove();
    let outcome = match flow {
        Some(Flow::Continue) => {
            let truncated = notify_truncated || flags & FL_BODY_TRUNCATED != 0;
            // `finish` owns the sink: a panicking `Drop` is its panic
            match guarded(move || sink.finish(truncated)) {
                Some(Some(v)) => Outcome::Verdict(Box::new(v)),
                Some(None) => Outcome::Allow,
                None => Outcome::Failed,
            }
        }
        // Stop, a verdict or a panic: the sink is dropped before
        // anything is sent, and a panicking `Drop` fails the stream
        flow => match (guarded(move || drop(sink)), flow) {
            (None, _) | (_, None) => Outcome::Failed,
            (Some(()), Some(Flow::Verdict(v))) => Outcome::Verdict(v),
            (Some(()), Some(_)) => Outcome::Allow,
        },
    };
    if !(last && matches!(kind, SinkKind::Tap { .. })) {
        sink_answer(out, sid, &kind, outcome);
    }
    kind.release(answered);
    true
}

/// Read batch size of a connection, not a body or tap bound: frames are
/// bounded by max-frame-size and a sink sees one BODY frame at a time.
const READ_CHUNK: usize = 64 * 1024;
/// Spare read capacity below which the buffer grows by [`READ_CHUNK`].
const READ_LOW_WATER: usize = 16 * 1024;

/// What [`admit`] left for the read loop to do with a NOTIFY.
enum Admit {
    /// Nothing: a skipped tap, a sink, or a `body_sink` panic.
    Done,
    /// The buffered path, with what [`admit`] took for the stream.
    Buffered(Pending),
}

/// A stream [`admit`] leaves to the buffered path.
enum Pending {
    /// Not counted yet: a NOTIFY without a body, or one the view could
    /// not read; the buffered path counts it once its NOTIFY parses. A
    /// tap brings its slot.
    Uncounted(Option<TapSlot>),
    /// Counted here, as its NOTIFY parsed before `body_sink` declined
    /// it: in [`ServerStats::taps`] with its slot, or in
    /// [`ServerStats::requests`] with its `requests_open` hold (the
    /// [`SinkKind`] a sink would have got).
    Counted(SinkKind),
}

/// Admit a NOTIFY (`notify` = its payload). A response tap takes a tap
/// slot now, never waiting (the read loop must not block), or is
/// skipped: a plain allow stops the engine's copy, and its BODY frames
/// find no stream. Any stream with a body is then offered a sink; only
/// a tap's holds a slot, as sink code runs on the read loop and never
/// waits for one. A `body_sink` panic ends the stream as a failed sink
/// does ([`sink_answer`]).
///
/// A stream with a body whose NOTIFY the view reads is counted at once,
/// before `body_sink` runs: in [`ServerStats::taps`] (a tap) or in
/// [`ServerStats::requests`] and `requests_open` (any other stream), so
/// a `body_sink` panic still counts. Any other stream is counted (or
/// dropped) by the buffered path.
fn admit<H: AgentHandler>(
    handler: &H,
    taps: &TapBudget,
    sinks: &mut Sinks,
    out: &mut Out,
    answered: &mut Vec<Held>,
    h: &FrameHdr,
    notify: Bytes,
) -> Admit {
    let stats = &taps.stats;
    let tap = if is_tap(h.flags, &notify) {
        let Some(slot) = taps.take() else {
            stats.count_skipped_tap();
            push_allow_verdict(&mut out.frames, h.sid);
            return Admit::Done;
        };
        Some(slot)
    } else {
        None
    };
    if h.flags & FL_NOTIFY_HAS_BODY == 0 {
        return Admit::Buffered(Pending::Uncounted(tap));
    }
    // a malformed NOTIFY goes on to the buffered path, which drops it
    let Ok(view) = NotifyView::shared(notify, h.flags) else {
        return Admit::Buffered(Pending::Uncounted(tap));
    };
    // counted before the call: the stream holds its slot or count and
    // has a parsed NOTIFY while body_sink runs. The buffered path's
    // parse takes what the view took (NotifyView::layout), so it cannot
    // then fail
    let kind = match tap {
        Some(_slot) => {
            stats.count_tap();
            SinkKind::Tap { _slot }
        }
        None => {
            stats.count_request();
            let open = Held::new(stats, |s| &s.requests_open);
            if view.is_async() {
                SinkKind::AsyncStep(open)
            } else {
                SinkKind::Blocking {
                    open,
                    resp: view.msg() == MSG_HTTP_RESPONSE,
                }
            }
        }
    };
    match guarded(|| handler.body_sink(&view)) {
        Some(Some(sink)) => {
            let open = OpenSink {
                sink,
                kind,
                // read as `build_request` does: the last one counts
                notify_truncated: view.last_true(b"body-truncated"),
            };
            sinks.open.insert(h.sid, open);
        }
        // declined: the buffered path
        Some(None) => return Admit::Buffered(Pending::Counted(kind)),
        // panicked: the stream ends
        None => {
            sink_answer(out, h.sid, &kind, Outcome::Failed);
            kind.release(answered);
        }
    }
    Admit::Done
}

pub(crate) async fn conn<H>(sock: Box<dyn Io>, handler: Arc<H>, cfg: Arc<ConnCfg>)
where
    H: AgentHandler,
{
    let tap_sem = Arc::new(Semaphore::new(cfg.max_tap_streams.max(1) as usize));
    let mut lives = Lives::default();
    conn_with_streams(sock, handler, cfg, Streams::default(), &mut lives, tap_sem).await
}

/// [`conn`] over a given map of buffered streams, given [`Lives`] and
/// tap slots, so a test can look at what the read loop holds.
pub(crate) async fn conn_with_streams<H>(
    sock: Box<dyn Io>,
    handler: Arc<H>,
    cfg: Arc<ConnCfg>,
    streams: Streams,
    lives: &mut Lives,
    tap_sem: Arc<Semaphore>,
) where
    H: AgentHandler,
{
    // declared first, so it drops last, after `sinks`: every return
    // path ends the buffered streams too
    let _end_streams = EndStreams(streams.clone());
    let _open = Held::new(&cfg.stats, |s| &s.conns_open);
    let sock: Box<dyn Io> = match cfg.tls.clone() {
        Some(tls) => {
            match TlsAcceptor::from(tls).accept(sock).await {
                Ok(s) => Box::new(s),
                Err(_) => {
                    // TLS handshake failed: drop conn
                    cfg.stats.count_tls_error();
                    return;
                }
            }
        }
        None => sock,
    };
    let (mut rd, wr) = tokio::io::split(sock);

    let (wtx, wrx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (stx, mut srx) = oneshot::channel::<()>();
    tokio::spawn(writer(wr, wrx, stx));

    // request streams and response taps have separate slots, so taps
    // never hold the slots request inspection waits for
    let sem = Arc::new(Semaphore::new(cfg.max_streams.max(1) as usize));
    let taps = TapBudget::new(tap_sem, cfg.stats.clone());
    let mut sinks = Sinks::default();
    // frames produced by one read pass, handed to the writer at once;
    // the cap is the SPEC default until the ENGINE_HELLO, which precedes
    // every NOTIFY, gives the engine's
    let conn_tx = |max| {
        Arc::new(VerdictTx {
            wtx: wtx.clone(),
            max,
            stats: cfg.stats.clone(),
            log: cfg.log.clone(),
        })
    };
    let mut out = Out {
        frames: Vec::new(),
        logs: Vec::new(),
        tx: conn_tx(DEFAULT_MAX_FRAME.min(cfg.max_frame)),
    };
    // `requests_open` holds of the sink streams `out` answers, dropped
    // once `out` went to the writer
    let mut answered: Vec<Held> = Vec::new();
    let mut buf = BytesMut::with_capacity(READ_CHUNK);

    loop {
        // keep reads large: after split_to the buffer's spare capacity
        // shrinks pass by pass; reserve reclaims the (unshared) block
        if buf.capacity() - buf.len() < READ_LOW_WATER {
            buf.reserve(READ_CHUNK);
        }
        // writer death (srx resolves) or read failure ends the conn
        let read = tokio::select! {
            r = rd.read_buf(&mut buf) => r,
            _ = &mut srx => return,
        };
        match read {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }

        // walk complete frames over the buffer front without copying;
        // split_to detaches the consumed prefix (no copy), payloads are
        // borrowed from it, and `buf` keeps only the partial tail
        let mut spans = Vec::new();
        let mut off = 0usize;
        loop {
            match next_frame(&buf[off..], cfg.max_frame) {
                Ok(Some(h)) => {
                    let base = off;
                    off += h.total;
                    spans.push((base, h));
                }
                Ok(None) => break,
                Err(_) => {
                    cfg.stats.count_protocol_error();
                    return;
                }
            }
        }
        if off == 0 {
            continue;
        }
        // frozen, so a NotifyView can share it without a copy
        let chunk = buf.split_to(off).freeze();

        let mut discon = false;
        for (base, h) in spans {
            let range = base + h.payload.start..base + h.payload.end;
            let payload = &chunk[range.clone()];
            match h.typ {
                FT_ENGINE_HELLO => {
                    out.tx = conn_tx(send_cap(payload, cfg.max_frame));
                    let mut p = Vec::new();
                    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
                    enc_kv(&mut p, "max-frame-size", &Value::Uint(cfg.max_frame as u64));
                    enc_kv(&mut p, "max-streams", &Value::Uint(cfg.max_streams as u64));
                    enc_kv(
                        &mut p,
                        "capabilities",
                        &Value::Uint(
                            (CAP_BODY | CAP_ASYNC | CAP_VCACHE | CAP_RESP | CAP_PUSH) as u64,
                        ),
                    );
                    enc_kv(&mut p, "agent-id", &Value::Str(cfg.agent_id.clone()));
                    encode_frame_into(&mut out.frames, FT_AGENT_HELLO, 0, 0, 0, &p);
                }
                FT_PING => {
                    encode_frame_into(&mut out.frames, FT_PONG, 0, h.sid, h.fid, payload);
                }
                FT_ABORT => end_stream(&mut sinks, lives, &streams, h.sid),
                FT_BODY => {
                    if feed_sink(&mut sinks, &mut out, &mut answered, h.sid, h.flags, payload) {
                        continue;
                    }
                    let mut map = streams.lock().unwrap();
                    if let Some(slot) = map.get_mut(&h.sid) {
                        slot.body.extend_from_slice(payload);
                        if h.flags & FL_BODY_LAST != 0 {
                            let truncated =
                                h.flags & FL_BODY_TRUNCATED != 0;
                            if let Some(slot) = map.remove(&h.sid) {
                                let _ = slot.done.send(Body {
                                    data: slot.body,
                                    truncated,
                                    tap: slot.tap,
                                });
                            }
                        }
                    }
                }
                FT_NOTIFY => {
                    // a repeated NOTIFY replaces what the sid had, and
                    // its tap slot is free before this one takes one
                    end_stream(&mut sinks, lives, &streams, h.sid);
                    let pending = match admit(
                        &*handler,
                        &taps,
                        &mut sinks,
                        &mut out,
                        &mut answered,
                        &h,
                        chunk.slice(range),
                    ) {
                        Admit::Done => continue,
                        Admit::Buffered(pending) => pending,
                    };
                    let req = match parse_notify(payload) {
                        Ok((msg, kvs)) => build_request(msg, kvs, h.flags),
                        Err(_) => {
                            // a tap's slot is freed here
                            cfg.stats.count_notify_error();
                            continue;
                        }
                    };
                    // a request stream waits for a request slot per
                    // handler call; a tap holds its tap slot instead
                    let (tap, open) = match pending {
                        Pending::Uncounted(Some(slot)) => {
                            cfg.stats.count_tap();
                            (Some(slot), None)
                        }
                        Pending::Uncounted(None) => {
                            cfg.stats.count_request();
                            (None, Some(Held::new(&cfg.stats, |s| &s.requests_open)))
                        }
                        Pending::Counted(SinkKind::Tap { _slot }) => (Some(_slot), None),
                        Pending::Counted(
                            SinkKind::Blocking { open, .. } | SinkKind::AsyncStep(open),
                        ) => (None, Some(open)),
                    };
                    let rs = open.map(|_open| ReqStream {
                        sem: sem.clone(),
                        life: lives.open(h.sid),
                        _open,
                    });
                    if h.flags & FL_NOTIFY_HAS_BODY != 0 {
                        let (tx, rx) = oneshot::channel();
                        streams.lock().unwrap().insert(
                            h.sid,
                            Slot {
                                body: Vec::new(),
                                done: tx,
                                tap,
                            },
                        );
                        tokio::spawn(stream_task(
                            handler.clone(),
                            streams.clone(),
                            out.tx.clone(),
                            rs,
                            req,
                            rx,
                            h.sid,
                        ));
                    } else {
                        tokio::spawn(decide_task(
                            handler.clone(),
                            out.tx.clone(),
                            rs,
                            tap,
                            req,
                            h.sid,
                        ));
                    }
                }
                FT_DISCON => {
                    discon = true;
                    break;
                }
                _ => {}
            }
        }
        if !out.frames.is_empty() {
            let _ = wtx.send(std::mem::take(&mut out.frames));
        }
        // the degrades' lines after their verdicts were queued
        for line in out.logs.drain(..) {
            out.tx.log(line);
        }
        answered.clear();
        if discon {
            return;
        }
    }
}

fn build_request(msg: String, kvs: Vec<(String, Value)>,
                 flags: u32) -> Request {
    let mut req = Request {
        msg,
        async_mode: flags & FL_NOTIFY_ASYNC != 0,
        full_body: flags & FL_NOTIFY_FULL_BODY != 0,
        ..Default::default()
    };
    for (k, v) in kvs {
        match k.as_str() {
            "headers" => {
                if let Value::Kvl(pairs) = v {
                    for (hk, hv) in pairs {
                        if let Value::Str(s) = hv {
                            req.headers.entry(hk).or_default().push(s);
                        }
                    }
                }
            }
            // both flags: keep in step with `NotifyView::last_true`,
            // which reads the same rule off a sink's NOTIFY
            "body-truncated" => {
                req.body_truncated = matches!(v, Value::Bool(true));
            }
            "headers-truncated" => {
                req.headers_truncated = matches!(v, Value::Bool(true));
            }
            _ => {
                req.fields.insert(k, v);
            }
        }
    }
    req
}


