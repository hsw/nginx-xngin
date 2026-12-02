//! min_waf handler: monitoring only (always allow). Response streams
//! run R1 over the decoded body prefix, request streams run R2 over the
//! form body. Hits become JSON lines on a bounded channel; a full
//! channel drops the event (counted) and never blocks the handler.
//!
//! Async response taps take the SDK's streaming path ([`RespSink`]):
//! each BODY frame is decoded and scanned as it arrives, and the sink
//! stops the tap at the first hit, at the decoded cap, or on a broken
//! stream. Other responses (hold mode) and requests use `handle` on
//! the whole body; a held response arrives already inflated (marked by
//! the NOTIFY's `decompressed` field) and is scanned as is.
//!
//! Content-Encoding comes from the NOTIFY's response headers, which
//! `xngin_header_include`/`exclude` may filter. Without it a tap body
//! that starts with the gzip or zstd magic is decoded as such
//! (`sniffed`); `no_encoding` counts responses that had no
//! Content-Encoding header at all. Exactly one coding is decoded:
//! a stacked one (`gzip, br`, or repeated header lines) is neither
//! decoded nor scanned and counts as `unsupported`.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::json;
use xngin_rs::{AgentHandler, BodySink, Flow, NotifyView, Request, Value,
               Verdict, MSG_HTTP_REQUEST, MSG_HTTP_RESPONSE};

use crate::decode::{Outcome, Progress, StreamDecoder};
use crate::rules::{has_form_arg, PmSet, PmStream};

pub const R1_ID: u32 = 951101;
pub const R1_MSG: &str = "Local Data";
pub const R2_ID: u32 = 1009100;
pub const R2_MSG: &str = "Monitor: session id in request body";

/// Declares the counters once: the live atomics, the [`Counters`]
/// snapshot and the snapshot sum over [`Shards`].
macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// One shard of the counters, on cache lines of its own.
        #[derive(Default)]
        #[repr(align(128))]
        struct Atomics {
            $($name: AtomicU64,)*
        }

        /// snapshot of the counters (printed with {:?})
        #[allow(dead_code)]
        #[derive(Debug, Default, Clone, Copy)]
        pub struct Counters {
            $(pub $name: u64,)*
        }

        impl Shards {
            fn snapshot(&self) -> Counters {
                let mut c = Counters::default();
                for s in self.0.iter() {
                    $(c.$name += s.$name.load(Relaxed);)*
                }
                c
            }
        }
    };
}

/// Counter shards: each runtime thread bumps the shard picked for it
/// (round robin at first use), so workers do not bounce one cache line;
/// a snapshot sums them. Threads beyond `SHARDS` share shards.
const SHARDS: usize = 32;

struct Shards(Box<[Atomics]>);

impl Default for Shards {
    fn default() -> Self {
        Shards((0..SHARDS).map(|_| Atomics::default()).collect())
    }
}

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD: usize = NEXT_SHARD.fetch_add(1, Relaxed) % SHARDS;
}

impl Shards {
    /// This thread's shard.
    fn get(&self) -> &Atomics {
        &self.0[SHARD.try_with(|s| *s).unwrap_or(0)]
    }
}

counters!(responses, requests, truncated, decode_partial, decode_error,
          unsupported, no_encoding, sniffed, hits_r1, hits_r2,
          events_dropped);

/// Default for `--tap-max`: the engine's default `xngin_res_body_max`
/// (64k raw, still-encoded bytes). Only the `truncated` guess of a
/// sink that stopped early reads it; it never limits decoding and is
/// independent of `max_decoded`.
pub const TAP_MAX: usize = 64 * 1024;

pub struct Inner {
    pm: PmSet,
    /// decoded bytes scanned per response (`--max-decoded`)
    max_decoded: usize,
    /// the engine's tap cap: tells whether a response stopped early
    /// would have been truncated (see [`RespSink`])
    tap_max: usize,
    arg: String,
    events: SyncSender<String>,
    shards: Shards,
}

/// Cheap to clone; response sinks share it.
#[derive(Clone)]
pub struct MinWaf(Arc<Inner>);

impl std::ops::Deref for MinWaf {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

fn field<'a>(req: &'a Request, k: &str) -> &'a str {
    req.get(k).unwrap_or("")
}

/// Host: the request NOTIFY carries `host`; the response NOTIFY only
/// the request headers KVL (subject to xngin_header_include/exclude),
/// looked up case-insensitively. [`RespSink::hit`] reads a
/// [`NotifyView`] the same way.
fn host(req: &Request) -> &str {
    if let Some(h) = req.get("host") {
        return h;
    }
    let Some(Value::Kvl(kv)) = req.fields.get("req-headers") else {
        return "";
    };
    kv.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .and_then(|(_, v)| match v {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or("")
}

/// Every Content-Encoding value joined with "," (a repeated header is
/// one list, RFC 9110 5.3); borrowed in the usual single-header case.
fn join_encodings<'a>(mut vals: impl Iterator<Item = &'a [u8]>)
    -> Cow<'a, str>
{
    let Some(first) = vals.next() else { return Cow::Borrowed("") };
    let mut ce = String::from_utf8_lossy(first);
    for v in vals {
        let s = ce.to_mut();
        s.push(',');
        s.push_str(&String::from_utf8_lossy(v));
    }
    ce
}

const MAGIC: [(&[u8], &str); 2] = [(&[0x1f, 0x8b, 0x08], "gzip"),
                                   (&[0x28, 0xb5, 0x2f, 0xfd], "zstd")];
/// The longest [`MAGIC`].
const SNIFF_LEN: usize = 4;

enum Sniff {
    Is(&'static str),
    Not,
    /// a proper prefix of a magic: more bytes decide
    NeedMore,
}

/// The encoding a body announces by its magic bytes (for a tap whose
/// Content-Encoding header was filtered out of the NOTIFY).
fn sniff(b: &[u8]) -> Sniff {
    if let Some((_, e)) = MAGIC.iter().find(|(m, _)| b.starts_with(m)) {
        Sniff::Is(e)
    } else if MAGIC.iter().any(|(m, _)| m.starts_with(b)) {
        Sniff::NeedMore
    } else {
        Sniff::Not
    }
}

/// A decoder output callback that runs the R1 scan, storing the first
/// hit in `found` and stopping there.
fn scanner<'a>(pm: &'a PmSet, scan: &'a mut PmStream,
               found: &'a mut Option<Vec<u8>>)
    -> impl FnMut(&[u8], usize) -> bool + 'a
{
    move |b, at| {
        *found = scan.feed_at(pm, b, at);
        found.is_none()
    }
}

/// What an R1 event reports besides the match.
struct R1Fields<'a> {
    host: Cow<'a, str>,
    method: Cow<'a, str>,
    uri: Cow<'a, str>,
    status: i64,
    request_id: Cow<'a, str>,
    ct: Cow<'a, str>,
    encoding: Cow<'a, str>,
    truncated: bool,
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

impl MinWaf {
    /// `tap_max`: the engine's `xngin_res_body_max` ([`TAP_MAX`] by
    /// default)
    pub fn new(pm: PmSet, max_decoded: usize, tap_max: usize, arg: String,
               events: SyncSender<String>) -> Self {
        MinWaf(Arc::new(Inner { pm, max_decoded, tap_max, arg, events,
                                shards: Shards::default() }))
    }
}

impl Inner {
    pub fn counters(&self) -> Counters {
        self.shards.snapshot()
    }

    /// This thread's counter shard.
    fn c(&self) -> &Atomics {
        self.shards.get()
    }

    /// A decoder for `ce` whose output keeps the scan's overlap.
    fn decoder(&self, ce: &str) -> Option<StreamDecoder> {
        StreamDecoder::new(ce, self.max_decoded).ok()
            .map(|d| d.with_overlap(self.pm.max_len().saturating_sub(1)))
    }

    fn emit(&self, ev: serde_json::Value) {
        // full or closed: the event is dropped, never waited for
        if self.events.try_send(ev.to_string()).is_err() {
            self.c().events_dropped.fetch_add(1, Relaxed);
        }
    }

    fn emit_r1(&self, matched: &[u8], f: R1Fields) {
        self.c().hits_r1.fetch_add(1, Relaxed);
        self.emit(json!({
            "ts": now(),
            "rule": R1_ID,
            "msg": R1_MSG,
            "matched": String::from_utf8_lossy(matched),
            "host": f.host,
            "method": f.method,
            "uri": f.uri,
            "status": f.status,
            "request_id": f.request_id,
            "ct": f.ct,
            "encoding": f.encoding,
            "truncated": f.truncated,
        }));
    }

    fn scan_response(&self, req: &Request) {
        self.c().responses.fetch_add(1, Relaxed);
        if req.body_truncated {
            self.c().truncated.fetch_add(1, Relaxed);
        }
        let ce = join_encodings(req.headers.get("content-encoding")
            .into_iter().flatten().map(|v| v.as_bytes()));
        if ce.is_empty() {
            self.c().no_encoding.fetch_add(1, Relaxed);
        }
        if req.body.is_empty() {
            return;
        }
        // hold mode sends the body inflated already and names the wire
        // encoding in `decompressed`: never decode it twice
        let wire = if req.fields.contains_key("decompressed") { "" }
                   else { &ce };
        let Some(mut dec) = self.decoder(wire) else {
            self.c().unsupported.fetch_add(1, Relaxed);
            return;
        };
        let mut scan = self.pm.stream();
        let mut found = None;
        let mut on = scanner(&self.pm, &mut scan, &mut found);
        let o = match dec.push(&req.body, &mut on) {
            Progress::More => dec.finish(&mut on),
            Progress::Stopped => Outcome::Ok,
            Progress::Done(o) => o,
        };
        drop(on); // releases `found`
        match o {
            Outcome::Ok => {}
            Outcome::Partial => {
                self.c().decode_partial.fetch_add(1, Relaxed);
            }
            Outcome::Error => {
                self.c().decode_error.fetch_add(1, Relaxed);
            }
        }
        let Some(m) = found else { return };
        let status = match req.fields.get("status") {
            Some(Value::Uint(s)) => *s as i64,
            Some(Value::Int(s)) => *s,
            _ => 0,
        };
        self.emit_r1(&m, R1Fields {
            host: host(req).into(),
            method: field(req, "method").into(),
            uri: field(req, "uri").into(),
            status,
            request_id: field(req, "request-id").into(),
            ct: req.get("content-type")
                .or_else(|| req.header("content-type"))
                .unwrap_or("").into(),
            encoding: ce,
            truncated: req.body_truncated,
        });
    }

    fn scan_request(&self, req: &Request) {
        self.c().requests.fetch_add(1, Relaxed);
        if req.body.is_empty() {
            return;
        }
        let ct = req.header("content-type").unwrap_or("");
        if !has_form_arg(ct, &req.body, &self.arg) {
            return;
        }
        self.c().hits_r2.fetch_add(1, Relaxed);
        self.emit(json!({
            "ts": now(),
            "rule": R2_ID,
            "msg": R2_MSG,
            "matched": self.arg,
            "host": host(req),
            "method": field(req, "method"),
            "uri": field(req, "uri"),
            "request_id": field(req, "request-id"),
            "ct": ct,
            "truncated": req.body_truncated,
        }));
    }
}

fn lossy(b: Option<&[u8]>) -> Cow<'_, str> {
    String::from_utf8_lossy(b.unwrap_or(b""))
}

/// R1 over an async response tap, chunk by chunk. Counters follow the
/// whole-buffer path where the stream runs to BODY_LAST. When the sink
/// stops early (hit, decoded cap, corrupt or unsupported encoding):
/// - `truncated` (event field and counter) cannot come from the
///   engine's TRUNCATED flag, which only BODY_LAST carries; it is
///   derived as declared length (`body-len`, else Content-Length) >
///   tap cap, or, with neither, as "the tap cap was already reached";
/// - a hit does not count decode_partial/decode_error: the rest of the
///   stream is never seen.
pub struct RespSink {
    w: MinWaf,
    view: NotifyView,
    /// None: unsupported Content-Encoding
    dec: Option<StreamDecoder>,
    /// no Content-Encoding header: sniff the first bytes
    sniff_pending: bool,
    /// first bytes held while they are a magic prefix (split frames)
    head: [u8; SNIFF_LEN - 1],
    head_len: usize,
    /// the encoding found by sniffing
    sniffed: Option<&'static str>,
    scan: PmStream,
    /// raw (still encoded) body bytes received so far
    raw: usize,
}

impl RespSink {
    fn guess_truncated(&self) -> bool {
        let v = &self.view;
        let cl = v.get("body-len")
            .or_else(|| v.get("content-length"))
            .and_then(|n| n.as_u64())
            .and_then(|n| usize::try_from(n).ok())
            .or_else(|| v.header("content-length")
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|v| v.trim().parse::<usize>().ok()));
        match cl {
            Some(n) => n > self.w.tap_max,
            None => self.raw >= self.w.tap_max,
        }
    }

    fn account(&self, truncated: bool, outcome: Option<Outcome>) {
        let c = self.w.c();
        c.responses.fetch_add(1, Relaxed);
        if truncated {
            c.truncated.fetch_add(1, Relaxed);
        }
        match outcome {
            Some(Outcome::Partial) => {
                c.decode_partial.fetch_add(1, Relaxed);
            }
            Some(Outcome::Error) => {
                c.decode_error.fetch_add(1, Relaxed);
            }
            Some(Outcome::Ok) => {}
            None => {
                c.unsupported.fetch_add(1, Relaxed);
            }
        }
    }

    fn hit(&self, m: &[u8], truncated: bool) {
        let v = &self.view;
        // same lookup as host()
        let host = v.get_bytes("host")
            .or_else(|| v.kvl_bytes("req-headers", "host"));
        let encoding = match self.sniffed {
            Some(e) => Cow::Borrowed(e),
            None => join_encodings(v.header_values("content-encoding")),
        };
        self.w.emit_r1(m, R1Fields {
            host: lossy(host),
            method: lossy(v.get_bytes("method")),
            uri: lossy(v.get_bytes("uri")),
            status: v.get("status").and_then(|s| s.as_i64()).unwrap_or(0),
            request_id: lossy(v.get_bytes("request-id")),
            ct: lossy(v.get_bytes("content-type")
                .or_else(|| v.header("content-type"))),
            encoding,
            truncated,
        });
    }

    /// Sniff the first bytes, holding them while they are a magic
    /// prefix; then feed the held bytes and `data`.
    fn sniff_chunk(&mut self, data: &[u8]) -> Flow {
        let n = self.head_len;
        let take = data.len().min(SNIFF_LEN - n);
        let mut probe = [0u8; SNIFF_LEN];
        probe[..n].copy_from_slice(&self.head[..n]);
        probe[n..n + take].copy_from_slice(&data[..take]);
        match sniff(&probe[..n + take]) {
            Sniff::NeedMore => {
                // n + data.len() < SNIFF_LEN here
                self.head[n..n + data.len()].copy_from_slice(data);
                self.head_len += data.len();
                return Flow::Continue;
            }
            Sniff::Is(e) => {
                self.dec = self.w.decoder(e);
                self.sniffed = Some(e);
                self.w.c().sniffed.fetch_add(1, Relaxed);
            }
            Sniff::Not => {}
        }
        if self.unhold() == Flow::Stop {
            return Flow::Stop;
        }
        self.feed(data)
    }

    /// End sniffing: feed the held first bytes.
    fn unhold(&mut self) -> Flow {
        self.sniff_pending = false;
        let (head, n) = (self.head, self.head_len);
        self.head_len = 0;
        if n == 0 {
            return Flow::Continue;
        }
        self.feed(&head[..n])
    }

    /// Decode and scan one raw piece.
    fn feed(&mut self, data: &[u8]) -> Flow {
        let Some(dec) = &mut self.dec else {
            self.account(self.guess_truncated(), None);
            return Flow::Stop;
        };
        let mut found = None;
        let p = dec.push(data,
                         &mut scanner(&self.w.pm, &mut self.scan, &mut found));
        match p {
            Progress::More => Flow::Continue,
            Progress::Stopped => {
                let t = self.guess_truncated();
                self.account(t, Some(Outcome::Ok));
                if let Some(m) = found {
                    self.hit(&m, t);
                }
                Flow::Stop
            }
            Progress::Done(o) => {
                self.account(self.guess_truncated(), Some(o));
                Flow::Stop
            }
        }
    }
}

impl BodySink for RespSink {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        self.raw += data.len();
        if self.sniff_pending {
            return self.sniff_chunk(data);
        }
        self.feed(data)
    }

    fn finish(mut self: Box<Self>, truncated: bool) {
        if self.raw == 0 {
            // empty body: nothing to decode, like the handle path
            self.account(truncated, Some(Outcome::Ok));
            return;
        }
        // the body ended inside a magic prefix: identity
        if self.sniff_pending && self.unhold() == Flow::Stop {
            return;
        }
        let Some(dec) = &mut self.dec else {
            self.account(truncated, None);
            return;
        };
        let mut found = None;
        let o = dec.finish(&mut scanner(&self.w.pm, &mut self.scan,
                                        &mut found));
        self.account(truncated, Some(o));
        if let Some(m) = found {
            self.hit(&m, truncated);
        }
    }
}

#[async_trait]
impl AgentHandler for MinWaf {
    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        if view.msg() != MSG_HTTP_RESPONSE {
            return None;
        }
        let ce = join_encodings(view.header_values("content-encoding"));
        if ce.is_empty() {
            self.c().no_encoding.fetch_add(1, Relaxed);
        }
        Some(Box::new(RespSink {
            w: self.clone(),
            view: view.clone(),
            dec: self.decoder(&ce),
            sniff_pending: ce.is_empty(),
            head: [0; SNIFF_LEN - 1],
            head_len: 0,
            sniffed: None,
            scan: self.pm.stream(),
            raw: 0,
        }))
    }

    async fn handle(&self, req: &Request) -> Verdict {
        // decode + scan runs inline on the runtime, ~0.1 ms per 64 KiB
        // decoded, so it grows with --max-decoded; the SDK's per-conn
        // semaphore bounds concurrency
        match req.msg.as_str() {
            MSG_HTTP_RESPONSE => self.scan_response(req),
            MSG_HTTP_REQUEST => self.scan_request(req),
            _ => {}
        }
        Verdict::allow()
    }
}
