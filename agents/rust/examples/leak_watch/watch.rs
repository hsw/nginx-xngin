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
//! zstd magic is decoded as such (`sniffed`); `no_encoding` counts taps
//! without the header. Exactly one coding is decoded: a list (`gzip,
//! br`, or repeated header lines) is `unsupported` and not scanned.
//!
//! Sinks run inline on the connection's read loop: the work per frame
//! is a decode step and a scan, and an event is handed to the writer
//! thread with `try_send`. A full queue drops the event (counted in
//! `events_dropped`); the sink never waits.
//!
//! The list lives in a [`ListHandle`] slot that a reload can swap. A
//! sink takes the list once, when its tap starts, and keeps it to the
//! end: a swap only affects taps that start after it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::{json, Value};
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{AgentHandler, BodySink, Flow, NotifyView, Request, ValueRef, Verdict};

use crate::phrases::{Matcher, Scan};

/// A snapshot of the counters (see the README's Stats).
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    /// taps that ended: last frame, hit, cap, decode end or unsupported
    /// coding, and taps without a body (not an aborted tap)
    pub responses: u64,
    /// of those, bodies not scanned whole: the engine cut the tap, or
    /// decoded output went past --max-decoded
    pub truncated: u64,
    /// coded bodies corrupt after some output (not a cut tap)
    pub decode_partial: u64,
    /// coded bodies corrupt before any output (not a cut tap)
    pub decode_error: u64,
    /// responses with a list of codings or an unknown one, not scanned
    pub unsupported: u64,
    /// taps without Content-Encoding, counted when the tap starts
    pub no_encoding: u64,
    /// of those, bodies decoded by their magic bytes
    pub sniffed: u64,
    /// hits, logged or dropped
    pub hits: u64,
    /// events lost to a full queue
    pub events_dropped: u64,
    /// taps whose sink was dropped before their end (ABORT, a repeated
    /// NOTIFY, a lost conn, shutdown): not in `responses`
    pub aborted: u64,
}

impl Counters {
    /// The counters as a JSON object, keyed as in the stats line.
    pub fn json(&self) -> Value {
        json!({
            "responses": self.responses,
            "truncated": self.truncated,
            "decode_partial": self.decode_partial,
            "decode_error": self.decode_error,
            "unsupported": self.unsupported,
            "no_encoding": self.no_encoding,
            "sniffed": self.sniffed,
            "hits": self.hits,
            "events_dropped": self.events_dropped,
            "aborted": self.aborted,
        })
    }
}

impl fmt::Display for Counters {
    /// `name=value` pairs, for the stats line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "responses={} truncated={} decode_partial={} decode_error={} unsupported={} \
             no_encoding={} sniffed={} hits={} events_dropped={} aborted={}",
            self.responses,
            self.truncated,
            self.decode_partial,
            self.decode_error,
            self.unsupported,
            self.no_encoding,
            self.sniffed,
            self.hits,
            self.events_dropped,
            self.aborted
        )
    }
}

/// The live counters, one atomic per [`Counters`] field.
#[derive(Default)]
struct Atomics {
    responses: AtomicU64,
    truncated: AtomicU64,
    decode_partial: AtomicU64,
    decode_error: AtomicU64,
    unsupported: AtomicU64,
    no_encoding: AtomicU64,
    sniffed: AtomicU64,
    hits: AtomicU64,
    events_dropped: AtomicU64,
    aborted: AtomicU64,
}

/// Add one.
fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

/// Count a finished tap in `responses`, after its other counters. The
/// `Release` pairs with the `Acquire` load in [`Atomics::snapshot`]: a
/// reader that sees this tap in `responses` sees its other increments too.
fn inc_responses(c: &Atomics) {
    c.responses.fetch_add(1, Release);
}

impl Atomics {
    fn snapshot(&self) -> Counters {
        // first, and `Acquire`: see [`inc_responses`]
        let responses = self.responses.load(Acquire);
        Counters {
            responses,
            truncated: self.truncated.load(Relaxed),
            decode_partial: self.decode_partial.load(Relaxed),
            decode_error: self.decode_error.load(Relaxed),
            unsupported: self.unsupported.load(Relaxed),
            no_encoding: self.no_encoding.load(Relaxed),
            sniffed: self.sniffed.load(Relaxed),
            hits: self.hits.load(Relaxed),
            events_dropped: self.events_dropped.load(Relaxed),
            aborted: self.aborted.load(Relaxed),
        }
    }
}

/// A live view of a [`Watch`]'s counters (see
/// [`Watch::counters_handle`]).
#[derive(Clone)]
pub struct CountersHandle(Arc<Atomics>);

impl CountersHandle {
    pub fn counters(&self) -> Counters {
        self.0.snapshot()
    }
}

/// A compiled list with a hit counter per entry (logged or dropped
/// hits). The counters are shared with the lists swapped in after it
/// (see [`ListHandle::swap`]): a tap still running on this list counts
/// its hit where the current list reports it.
pub struct List {
    pub m: Matcher,
    /// by entry index, as `m.patterns()`
    hits: Vec<Arc<AtomicU64>>,
}

impl List {
    /// `m` with fresh counters.
    fn new(m: Matcher) -> List {
        let hits = m.patterns().iter().map(|_| Arc::default()).collect();
        List { m, hits }
    }

    /// `m` with the counters of `old` carried over: an entry takes the
    /// counter of the first `old` entry with the same text that no
    /// earlier entry took; any other entry starts at 0. Later copies of
    /// a repeated line get fresh counters (only the first copy can
    /// hit), and an entry dropped from the list loses its counter.
    fn carry(m: Matcher, old: &List) -> List {
        let mut prev: HashMap<&str, &Arc<AtomicU64>> = HashMap::new();
        for (p, h) in old.m.patterns().iter().zip(&old.hits) {
            prev.entry(p.as_str()).or_insert(h);
        }
        let hits = m
            .patterns()
            .iter()
            .map(|p| {
                prev.remove(p.as_str())
                    .map_or_else(Arc::default, Arc::clone)
            })
            .collect();
        List { m, hits }
    }
}

/// The slot of the current list. Holds no event sender: see
/// [`ListHandle`].
struct Lists {
    cur: RwLock<Arc<List>>,
}

/// The current list, shared by the [`Watch`] and whoever reloads or
/// reports it. Cheap to clone; unlike a [`Watch`], it holds no event
/// sender, so it does not keep the writer's queue open.
#[derive(Clone)]
pub struct ListHandle(Arc<Lists>);

impl ListHandle {
    fn new(m: Matcher) -> ListHandle {
        ListHandle(Arc::new(Lists {
            cur: RwLock::new(Arc::new(List::new(m))),
        }))
    }

    /// The list now. A poisoned lock is used as is: its critical
    /// sections only clone or store an `Arc`.
    pub fn current(&self) -> Arc<List> {
        Arc::clone(&self.0.cur.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Make `m` the current list, with the counters carried over as in
    /// [`List::carry`]. Taps already open finish on the list they took.
    ///
    /// One writer at a time. Two concurrent swaps could both carry from
    /// the same old list, and the one stored last would drop the
    /// counters of an entry that only the other one's list had.
    #[allow(dead_code)] // nothing in the agent swaps yet; tests use this
    pub fn swap(&self, m: Matcher) {
        // built outside the slot's lock: a sink starting meanwhile
        // takes the old list without waiting
        let new = List::carry(m, &self.current());
        // and freed outside it, when no tap holds it any more
        drop(self.store(new));
    }

    /// Make `new` the current list; the old one is returned for the
    /// caller to drop where freeing it blocks nobody.
    fn store(&self, new: List) -> Arc<List> {
        let mut cur = self.0.cur.write().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *cur, Arc::new(new))
    }

    /// Hits per entry of the current list, in list order: since the
    /// entry came into the list (carried over from the lists before
    /// that had it).
    pub fn pattern_hits(&self) -> Vec<(String, u64)> {
        let l = self.current();
        l.m.patterns()
            .iter()
            .zip(&l.hits)
            .map(|(p, h)| (p.clone(), h.load(Relaxed)))
            .collect()
    }
}

struct Inner {
    lists: ListHandle,
    /// decoded bytes scanned per response (`--max-decoded`)
    max_decoded: usize,
    events: SyncSender<String>,
    c: Arc<Atomics>,
}

/// The handler. Cheap to clone; every sink shares its state.
#[derive(Clone)]
pub struct Watch(Arc<Inner>);

impl Watch {
    /// `max_decoded`: `--max-decoded`; `events`: the writer thread's
    /// queue, one JSON line per hit.
    pub fn new(m: Matcher, max_decoded: usize, events: SyncSender<String>) -> Watch {
        Watch(Arc::new(Inner {
            lists: ListHandle::new(m),
            max_decoded,
            events,
            c: Arc::default(),
        }))
    }

    /// The counters now (the tests read them here; the agent through a
    /// [`CountersHandle`]).
    #[allow(dead_code)]
    pub fn counters(&self) -> Counters {
        self.0.c.snapshot()
    }

    /// The counters without the rest of the watch: unlike a [`Watch`],
    /// it holds no event sender, so it does not keep the writer's
    /// queue open.
    pub fn counters_handle(&self) -> CountersHandle {
        CountersHandle(Arc::clone(&self.0.c))
    }

    /// The list slot, without the rest of the watch (see
    /// [`ListHandle`]).
    pub fn list_handle(&self) -> ListHandle {
        self.0.lists.clone()
    }
}

impl Inner {
    /// Count a tap that ended with its NOTIFY (no BODY frames): the
    /// coding as [`AgentHandler::body_sink`] classifies it, then as an
    /// empty body.
    fn header_only(&self, req: &Request) {
        let c = &self.c;
        // a repeated header is one list, as in `body_sink`
        let encoding = req
            .headers
            .get("content-encoding")
            .map(|v| v.join(","))
            .unwrap_or_default();
        if encoding.is_empty() {
            inc(&c.no_encoding);
        }
        if decoder(&encoding, self.max_decoded).is_none() {
            inc(&c.unsupported);
        } else if req.body_truncated {
            inc(&c.truncated);
        }
        // last: see `inc_responses`
        inc_responses(c);
    }
}

const MAGIC: [(&[u8], &str); 2] = [
    (&[0x1f, 0x8b, 0x08], "gzip"),
    (&[0x28, 0xb5, 0x2f, 0xfd], "zstd"),
];
/// The longest [`MAGIC`].
const SNIFF_LEN: usize = {
    let (mut n, mut i) = (0, 0);
    while i < MAGIC.len() {
        if MAGIC[i].0.len() > n {
            n = MAGIC[i].0.len();
        }
        i += 1;
    }
    n
};

enum Sniff {
    Is(&'static str),
    Not,
    /// a proper prefix of a magic: more bytes decide
    NeedMore,
}

/// The coding a body announces by its first bytes.
fn sniff_magic(b: &[u8]) -> Sniff {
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

pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// One JSON line. serde_json escapes quotes, backslashes and control
/// characters; U+0085, U+2028 and U+2029 are escaped as well, since
/// some JSON-lines readers split lines on them.
pub fn json_line(v: &Value) -> String {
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

/// The decoder's output callback: each new piece of output goes to
/// [`Cursor::take`] under `--max-decoded`.
fn taker<'a>(
    cur: &'a mut Cursor,
    m: &'a Matcher,
    max: usize,
) -> impl FnMut(&[u8], usize) -> bool + 'a {
    move |b, at| cur.take(m, max, &b[at..])
}

/// The sink of one response tap.
struct Sink {
    w: Arc<Inner>,
    /// the list when the tap started: the scan, the hit index, its
    /// counter and the event's `kind` and `matched` all go by it
    list: Arc<List>,
    view: NotifyView,
    /// the event's `encoding`: Content-Encoding as sent (repeated values
    /// joined with ","), or the sniffed coding
    encoding: String,
    /// None: unsupported Content-Encoding
    dec: Option<StreamDecoder>,
    /// no Content-Encoding: sniffing the first bytes, which are held
    /// here while they are a magic prefix (split frames)
    sniffing: Option<Vec<u8>>,
    cur: Cursor,
    /// a body byte arrived
    got_body: bool,
    /// counted in `responses`: a drop before that is an abort
    ended: bool,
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
    /// The tap is over: count it and write the event of a hit.
    /// `engine_cut`: the engine cut the tap (BODY `LAST|TRUNCATED`).
    fn end(&mut self, engine_cut: bool, o: Outcome) {
        self.ended = true;
        let c = &self.w.c;
        let truncated = engine_cut || self.cur.cut || o == Outcome::Capped;
        if truncated {
            inc(&c.truncated);
        }
        match o {
            // a cut tap ends a coded stream mid-way, before or after some
            // output: truncated, not partial or error
            Outcome::Partial if !engine_cut => inc(&c.decode_partial),
            Outcome::Error if !engine_cut => inc(&c.decode_error),
            _ => {}
        }
        if let Some(i) = self.cur.hit {
            self.emit(i, truncated);
        }
        // last: see `inc_responses`
        inc_responses(c);
    }

    /// Write the event of a hit on pattern `i`.
    fn emit(&self, i: usize, truncated: bool) {
        let (w, l) = (&self.w, &self.list);
        inc(&w.c.hits);
        inc(&l.hits[i]);
        let v = &self.view;
        let mut ev = json!({
            "ts": now(),
            "kind": l.m.kind(),
            "matched": l.m.patterns()[i],
            "host": lossy(v.kvl_bytes("req-headers", "host")),
            "method": lossy(v.get_bytes("method")),
            "uri": lossy(v.get_bytes("uri")),
            "status": v.get("status").and_then(|s| s.as_i64()).unwrap_or(0),
            "request_id": lossy(v.get_bytes("request-id")),
            "ct": lossy(v.get_bytes("content-type")),
            "encoding": self.encoding,
            "truncated": truncated,
            "full_body": v.full_body(),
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
            inc(&w.c.events_dropped);
        }
    }

    /// Sniff the first bytes, holding them while they are a magic
    /// prefix; then feed the held bytes and `data`.
    fn sniff(&mut self, mut held: Vec<u8>, data: &[u8]) -> Flow {
        let n = held.len();
        held.extend_from_slice(&data[..data.len().min(SNIFF_LEN - n)]);
        match sniff_magic(&held) {
            // all of `data` is held: no magic is longer than SNIFF_LEN
            Sniff::NeedMore => {
                self.sniffing = Some(held);
                return Flow::Continue;
            }
            Sniff::Is(e) => {
                self.dec = decoder(e, self.w.max_decoded);
                self.encoding = e.into();
                inc(&self.w.c.sniffed);
            }
            Sniff::Not => {}
        }
        held.truncate(n);
        self.feed(&[&held, data], false)
    }

    /// A tap with an unsupported coding ends unscanned.
    fn unsupported(&mut self) {
        self.ended = true;
        let c = &self.w.c;
        inc(&c.unsupported);
        // last, as in `end`
        inc_responses(c);
    }

    /// Decode and scan raw pieces, in order. `engine_cut`: as in
    /// [`Sink::end`], for a tap that ends here.
    fn feed(&mut self, pieces: &[&[u8]], engine_cut: bool) -> Flow {
        let Some(dec) = &mut self.dec else {
            self.unsupported();
            return Flow::Stop;
        };
        let p = {
            let mut out = taker(&mut self.cur, &self.list.m, self.w.max_decoded);
            let mut p = Progress::More;
            for d in pieces.iter().filter(|d| !d.is_empty()) {
                p = dec.push(d, &mut out);
                if p != Progress::More {
                    break;
                }
            }
            p
        };
        match p {
            Progress::More => return Flow::Continue,
            // a hit or the cap: the decode itself went well
            Progress::Stopped => self.end(engine_cut, Outcome::Ok),
            Progress::Done(o) => self.end(engine_cut, o),
        }
        Flow::Stop
    }
}

/// A sink the SDK drops without an end: after `Flow::Stop` (counted by
/// then) or the tap's end before `LAST` (not counted yet: `aborted`).
impl Drop for Sink {
    fn drop(&mut self) {
        if !self.ended {
            inc(&self.w.c.aborted);
        }
    }
}

impl BodySink for Sink {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        self.got_body |= !data.is_empty();
        match self.sniffing.take() {
            Some(held) => self.sniff(held, data),
            None => self.feed(&[data], false),
        }
    }

    fn finish(mut self: Box<Self>, truncated: bool) {
        // an unsupported coding, empty: a body byte would have stopped
        // the tap in `feed`, which has no `finish`
        if self.dec.is_none() {
            self.unsupported();
            return;
        }
        if !self.got_body {
            // empty body: nothing to decode
            self.end(truncated, Outcome::Ok);
            return;
        }
        // the body ended inside a magic prefix: identity, and a hit or
        // the cap found there ends the tap with the engine's flag
        if let Some(held) = self.sniffing.take() {
            if self.feed(&[&held], truncated) == Flow::Stop {
                return;
            }
        }
        let Some(dec) = &mut self.dec else { return };
        let o = dec.finish(&mut taker(&mut self.cur, &self.list.m, self.w.max_decoded));
        self.end(truncated, o);
    }
}

#[async_trait]
impl AgentHandler for Watch {
    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        if view.msg() != "http-response" {
            return None;
        }
        // a repeated header is one list (RFC 9110 5.3), which the
        // decoder refuses
        let encoding = view
            .header_values("content-encoding")
            .map(String::from_utf8_lossy)
            .collect::<Vec<_>>()
            .join(",");
        if encoding.is_empty() {
            inc(&self.0.c.no_encoding);
        }
        let list = self.0.lists.current();
        Some(Box::new(Sink {
            w: Arc::clone(&self.0),
            cur: Cursor {
                scan: list.m.stream_capped(self.0.max_decoded),
                seen: 0,
                cut: false,
                hit: None,
            },
            list,
            view: view.clone(),
            dec: decoder(&encoding, self.0.max_decoded),
            sniffing: encoding.is_empty().then(Vec::new),
            encoding,
            got_body: false,
            ended: false,
        }))
    }

    /// Everything without a sink: a held response, a tap without a
    /// body, a request. Nothing to scan; a tap without a body (the
    /// engine sends a `Content-Length: 0` one as a NOTIFY without
    /// `HAS_BODY`) is counted as an empty body is in [`Sink::finish`].
    async fn handle(&self, req: &Request) -> Verdict {
        if req.msg == "http-response" && req.async_mode {
            self.0.header_only(req);
        }
        Verdict::allow()
    }
}
