//! The leak_watch handler: monitoring only, every verdict is `allow`.
//!
//! Each response tap (`xngin_response async`) gets a [`BodySink`]: its
//! BODY frames are decoded per Content-Encoding (gzip, deflate, br,
//! zstd) and scanned as they arrive, up to `--max-decoded` decoded
//! bytes. The first hit writes one JSON event line and stops the tap.
//! Nothing else is scanned: a held response (hold mode), a tap without
//! a body and request streams get a plain `allow` from `handle`.
//!
//! Content-Encoding comes from the NOTIFY's response headers (the
//! engine sends it whatever `xngin_header_include`/`exclude` say). A
//! body without one (an upstream that compresses without saying so, or
//! a `proxy_hide_header Content-Encoding`) that starts with the gzip or
//! zstd magic is decoded as such (`sniffed`);
//! `no_encoding` counts taps without the header. Exactly one coding is
//! decoded: a list (`gzip, br`, or repeated header lines) is
//! `unsupported` and not scanned.
//!
//! Sinks run inline on the connection's read loop: the work per frame
//! is a decode step and a scan, and an event is handed to the writer
//! thread with `try_send`. A full queue drops the event (counted in
//! `events_dropped`); the sink never waits.

use std::borrow::Cow;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::{json, Value};
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{AgentHandler, BodySink, Flow, NotifyView, Request, ValueRef, Verdict};

use crate::phrases::{Matcher, Scan};

/// Declares the counters once: the live atomics and the [`Counters`]
/// snapshot, printed as `name=value` pairs.
macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        #[derive(Default)]
        struct Atomics {
            $($name: AtomicU64,)*
        }

        /// A snapshot of the counters.
        #[derive(Debug, Default, Clone, Copy)]
        pub struct Counters {
            $(pub $name: u64,)*
        }

        impl Atomics {
            fn snapshot(&self) -> Counters {
                Counters { $($name: self.$name.load(Relaxed),)* }
            }
        }

        impl fmt::Display for Counters {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let pairs = [$((stringify!($name), self.$name)),*];
                for (i, (k, v)) in pairs.iter().enumerate() {
                    let sep = if i > 0 { " " } else { "" };
                    write!(f, "{sep}{k}={v}")?;
                }
                Ok(())
            }
        }
    };
}

// responses: taps scanned; truncated: the engine cut the tap or the
// scan stopped at --max-decoded
counters!(
    responses,
    truncated,
    decode_partial,
    decode_error,
    unsupported,
    no_encoding,
    sniffed,
    hits,
    events_dropped,
);

struct Inner {
    m: Matcher,
    /// decoded bytes scanned per response (`--max-decoded`)
    max_decoded: usize,
    events: SyncSender<String>,
    c: Atomics,
}

/// The handler. Cheap to clone; every sink holds a clone.
#[derive(Clone)]
pub struct Watch(Arc<Inner>);

impl Watch {
    /// `max_decoded`: `--max-decoded`; `events`: the writer thread's
    /// queue, one JSON line per hit.
    pub fn new(m: Matcher, max_decoded: usize, events: SyncSender<String>) -> Watch {
        Watch(Arc::new(Inner {
            m,
            max_decoded,
            events,
            c: Atomics::default(),
        }))
    }

    pub fn counters(&self) -> Counters {
        self.0.c.snapshot()
    }
}

/// Every Content-Encoding value joined with ",": a repeated header is
/// one list (RFC 9110 5.3), which the decoder refuses.
fn join_encodings<'a>(mut vals: impl Iterator<Item = &'a [u8]>) -> Cow<'a, str> {
    let Some(first) = vals.next() else {
        return Cow::Borrowed("");
    };
    let mut ce = String::from_utf8_lossy(first);
    for v in vals {
        let s = ce.to_mut();
        s.push(',');
        s.push_str(&String::from_utf8_lossy(v));
    }
    ce
}

const MAGIC: [(&[u8], &str); 2] = [
    (&[0x1f, 0x8b, 0x08], "gzip"),
    (&[0x28, 0xb5, 0x2f, 0xfd], "zstd"),
];
/// The longest [`MAGIC`].
const SNIFF_LEN: usize = 4;

enum Sniff {
    Is(&'static str),
    Not,
    /// a proper prefix of a magic: more bytes decide
    NeedMore,
}

/// The coding a body announces by its first bytes.
fn sniff(b: &[u8]) -> Sniff {
    if let Some((_, e)) = MAGIC.iter().find(|(m, _)| b.starts_with(m)) {
        Sniff::Is(e)
    } else if MAGIC.iter().any(|(m, _)| m.starts_with(b)) {
        Sniff::NeedMore
    } else {
        Sniff::Not
    }
}

fn lossy(b: Option<&[u8]>) -> Cow<'_, str> {
    String::from_utf8_lossy(b.unwrap_or(b""))
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// One JSON line. serde_json escapes quotes, backslashes and control
/// characters; U+0085, U+2028 and U+2029 are escaped as well, since
/// some JSON-lines readers split lines on them.
fn json_line(v: &Value) -> String {
    let s = v.to_string();
    if !s.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return s;
    }
    s.replace('\u{85}', "\\u0085")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// The decoded side of one tap: the scan and how far it got.
struct Cursor {
    scan: Scan,
    /// decoded bytes scanned
    seen: usize,
    /// bytes past `--max-decoded` arrived: the scan stopped short
    cut: bool,
    /// the pattern hit
    hit: Option<usize>,
}

impl Cursor {
    /// Scan one decoded piece up to the `max` bytes cap; false to stop
    /// (a hit, or output past the cap). Identity and decoded output alike:
    /// see [`decoder`].
    fn take(&mut self, m: &Matcher, max: usize, b: &[u8]) -> bool {
        let n = b.len().min(max - self.seen);
        self.seen += n;
        self.cut = n < b.len();
        if n > 0 {
            self.hit = self.scan.feed(m, &b[..n]);
        }
        self.hit.is_none() && !self.cut
    }
}

/// The sink of one response tap.
struct Sink {
    w: Watch,
    view: NotifyView,
    /// None: unsupported Content-Encoding
    dec: Option<StreamDecoder>,
    /// no Content-Encoding header: sniff the first bytes
    sniff_pending: bool,
    /// first bytes held while they are a magic prefix (split frames)
    head: [u8; SNIFF_LEN - 1],
    head_len: usize,
    /// the coding found by sniffing
    sniffed: Option<&'static str>,
    cur: Cursor,
    /// raw (still coded) body bytes received
    raw: usize,
}

/// A decoder for `ce`, None if unsupported.
///
/// The decoder could keep earlier output in front of each new piece
/// (`with_overlap`), but not for identity bodies, which it passes
/// through as they come: the scan keeps one uniform tail of its own
/// across chunk boundaries for every coding instead, so the decoder
/// keeps none.
///
/// The same goes for `--max-decoded`: identity output is uncapped, so
/// [`Cursor::take`] applies the cap to every coding. The decoder's own
/// cap is one byte more, so that output past the cap reaches the cursor
/// and a body of exactly the cap stays whole.
fn decoder(ce: &str, max_decoded: usize) -> Option<StreamDecoder> {
    StreamDecoder::new(ce, max_decoded.saturating_add(1))
        .ok()
        .map(|d| d.with_overlap(0))
}

impl Sink {
    /// Count the response once it is over; `truncated`: the engine cut
    /// the tap or the scan stopped at the cap. `None`: unsupported.
    fn account(&self, truncated: bool, outcome: Option<Outcome>) {
        let c = &self.w.0.c;
        c.responses.fetch_add(1, Relaxed);
        if truncated {
            c.truncated.fetch_add(1, Relaxed);
        }
        match outcome {
            Some(Outcome::Ok | Outcome::Capped) => {}
            // a cut tap ends a coded stream mid-way: truncated, not partial
            Some(Outcome::Partial) if !truncated => {
                c.decode_partial.fetch_add(1, Relaxed);
            }
            Some(Outcome::Partial) => {}
            Some(Outcome::Error) => {
                c.decode_error.fetch_add(1, Relaxed);
            }
            None => {
                c.unsupported.fetch_add(1, Relaxed);
            }
        }
    }

    /// Write the event of a hit on pattern `i`.
    fn emit(&self, i: usize, truncated: bool) {
        let w = &self.w.0;
        w.c.hits.fetch_add(1, Relaxed);
        let v = &self.view;
        let host = v
            .get_bytes("host")
            .or_else(|| v.kvl_bytes("req-headers", "host"));
        let encoding = match self.sniffed {
            Some(e) => Cow::Borrowed(e),
            None => join_encodings(v.header_values("content-encoding")),
        };
        let mut ev = json!({
            "ts": now(),
            "kind": w.m.kind(),
            "matched": w.m.patterns()[i],
            "host": lossy(host),
            "method": lossy(v.get_bytes("method")),
            "uri": lossy(v.get_bytes("uri")),
            "status": v.get("status").and_then(|s| s.as_i64()).unwrap_or(0),
            "request_id": lossy(v.get_bytes("request-id")),
            "ct": lossy(v.get_bytes("content-type").or_else(|| v.header("content-type"))),
            "encoding": encoding,
            "truncated": truncated,
        });
        // the client's own ID, first value; absent when the header was
        // not sent or filtered out of `req-headers`
        if let Some(id) = v.kvl_bytes("req-headers", "x-request-id") {
            ev["x_request_id"] = String::from_utf8_lossy(id).into();
        }
        match v.get("src-ip") {
            Some(ValueRef::Ipv4(a)) => ev["client_ip"] = a.to_string().into(),
            Some(ValueRef::Ipv6(a)) => ev["client_ip"] = a.to_string().into(),
            _ => {}
        }
        // full or closed: the event is dropped, never waited for
        if w.events.try_send(json_line(&ev)).is_err() {
            w.c.events_dropped.fetch_add(1, Relaxed);
        }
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
                self.dec = decoder(e, self.w.0.max_decoded);
                self.sniffed = Some(e);
                self.w.0.c.sniffed.fetch_add(1, Relaxed);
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
            self.account(false, None);
            return Flow::Stop;
        };
        let (m, max) = (&self.w.0.m, self.w.0.max_decoded);
        let cur = &mut self.cur;
        let p = dec.push(data, &mut |b: &[u8], at: usize| cur.take(m, max, &b[at..]));
        match p {
            Progress::More => Flow::Continue,
            // a hit or the cap
            Progress::Stopped => {
                let cut = self.cur.cut;
                self.account(cut, Some(Outcome::Ok));
                if let Some(i) = self.cur.hit {
                    self.emit(i, cut);
                }
                Flow::Stop
            }
            Progress::Done(o) => {
                self.account(o == Outcome::Capped, Some(o));
                Flow::Stop
            }
        }
    }
}

impl BodySink for Sink {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        self.raw += data.len();
        if self.sniff_pending {
            return self.sniff_chunk(data);
        }
        self.feed(data)
    }

    fn finish(mut self: Box<Self>, truncated: bool) {
        if self.raw == 0 {
            // empty body: nothing to decode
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
        let (m, max) = (&self.w.0.m, self.w.0.max_decoded);
        let cur = &mut self.cur;
        let o = dec.finish(&mut |b: &[u8], at: usize| cur.take(m, max, &b[at..]));
        let truncated = truncated || o == Outcome::Capped || self.cur.cut;
        self.account(truncated, Some(o));
        if let Some(i) = self.cur.hit {
            self.emit(i, truncated);
        }
    }
}

#[async_trait]
impl AgentHandler for Watch {
    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        if view.msg() != "http-response" {
            return None;
        }
        let ce = join_encodings(view.header_values("content-encoding"));
        if ce.is_empty() {
            self.0.c.no_encoding.fetch_add(1, Relaxed);
        }
        Some(Box::new(Sink {
            w: self.clone(),
            view: view.clone(),
            dec: decoder(&ce, self.0.max_decoded),
            sniff_pending: ce.is_empty(),
            head: [0; SNIFF_LEN - 1],
            head_len: 0,
            sniffed: None,
            cur: Cursor {
                scan: self.0.m.stream(),
                seen: 0,
                cut: false,
                hit: None,
            },
            raw: 0,
        }))
    }

    /// Everything without a sink: a held response, a tap without a
    /// body, a request. Nothing to scan.
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::allow()
    }
}
