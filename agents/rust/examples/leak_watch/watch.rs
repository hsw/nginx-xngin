//! The leak_watch handler: scans response bodies, logs each hit and,
//! under `--action deny`, denies a held response that hits.
//!
//! Each response with a body, a tap (`xngin_response async`) or a held
//! one (`xngin_response on`), gets a [`BodySink`]: its BODY frames are
//! decoded per Content-Encoding (gzip, deflate, br, zstd) and scanned as
//! they arrive, up to `--max-decoded` decoded bytes. The first hit
//! writes one JSON event line and ends the stream: a tap stops, a held
//! response is allowed at once, or denied (reason `leak`) under
//! [`Action::Deny`]. A tap is never denied. A held response without a
//! hit is allowed at its end, the cap or an unsupported coding. A
//! request is allowed at its NOTIFY (`early_verdict`), unscanned; a
//! response without a body gets a plain `allow` from `handle`.
//!
//! Content-Encoding comes from the NOTIFY's response headers (the
//! engine sends it whatever `xngin_header_include`/`exclude` say). A
//! body without one (an upstream that compresses without saying so, or
//! a `proxy_hide_header Content-Encoding`) that starts with the gzip or
//! zstd magic is decoded as such (`sniffed`), except on a held response
//! under `--action deny`: a deny goes by the declared coding only.
//! `no_encoding` counts responses without the header. Exactly one
//! coding is decoded: a list (`gzip, br`, or repeated header lines) is
//! `unsupported` and not scanned.
//!
//! Sinks run inline on the connection's read loop: the work per frame
//! is a decode step and a scan, and an event is handed to the writer
//! thread with `try_send`. A full queue drops the event (counted in
//! `events_dropped`); the sink never waits, and a deny goes out
//! without its event.
//!
//! The list lives in a [`ListHandle`] slot that a reload can swap. A
//! sink takes the list once, when its response starts, and keeps it to
//! the end: a swap only affects responses that start after it. A
//! [`Reloader`] reads the list's file again and swaps in what it
//! compiles to.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::Serialize;
use serde_json::{json, Value};
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{AgentHandler, BodySink, Flow, NotifyView, Request, ValueRef, Verdict};

use crate::phrases::{compile, ListKind, ListOpts, Matcher, Scan};

/// A snapshot of the counters (see the README's Stats).
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    /// responses (taps and held ones) that ended: last frame, hit, cap,
    /// decode end or unsupported coding, and responses without a body
    /// (not an aborted one)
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
    /// responses without Content-Encoding, counted when the response
    /// starts
    pub no_encoding: u64,
    /// of those, bodies decoded by their magic bytes (never a held
    /// response under `--action deny`, which does not sniff)
    pub sniffed: u64,
    /// hits, logged or dropped
    pub hits: u64,
    /// events lost to a full queue
    pub events_dropped: u64,
    /// responses whose sink was dropped before their end (ABORT, a held
    /// body over `xngin_res_body_max` among them, a repeated NOTIFY, a
    /// lost conn, shutdown): not in `responses`
    pub aborted: u64,
    /// of `responses`, held responses (`xngin_response on`)
    pub held: u64,
    /// of `hits`, hits on held responses: each one a deny under
    /// `--action deny`
    pub held_hits: u64,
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
            "held": self.held,
            "held_hits": self.held_hits,
        })
    }
}

impl fmt::Display for Counters {
    /// `name=value` pairs, for the stats line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "responses={} truncated={} decode_partial={} decode_error={} unsupported={} \
             no_encoding={} sniffed={} hits={} events_dropped={} aborted={} held={} \
             held_hits={}",
            self.responses,
            self.truncated,
            self.decode_partial,
            self.decode_error,
            self.unsupported,
            self.no_encoding,
            self.sniffed,
            self.hits,
            self.events_dropped,
            self.aborted,
            self.held,
            self.held_hits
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
    held: AtomicU64,
    held_hits: AtomicU64,
}

/// Add one.
fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

/// Count a finished response in `responses` (and in `held` when `hold`),
/// after its other counters. The `Release` pairs with the `Acquire` load
/// in [`Atomics::snapshot`]: a reader that sees this response in
/// `responses` sees its other increments too.
fn inc_responses(c: &Atomics, hold: bool) {
    if hold {
        inc(&c.held);
    }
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
            held: self.held.load(Relaxed),
            held_hits: self.held_hits.load(Relaxed),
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
/// (see [`ListHandle::swap`]): a response still running on this list
/// counts its hit where the current list reports it.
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
    /// lists a [`Reloader`] swapped in
    reloads: AtomicU64,
    /// reloads that kept the old list (see [`Reload::Kept`])
    reload_errors: AtomicU64,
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
            reloads: AtomicU64::new(0),
            reload_errors: AtomicU64::new(0),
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
    /// One writer at a time: the agent swaps from its one reload thread.
    /// Two concurrent swaps could both carry from the same old list, and
    /// the one stored last would drop the counters of an entry that only
    /// the other one's list had.
    #[allow(dead_code)] // the agent's reloader stores a carried list; tests use this
    pub fn swap(&self, m: Matcher) {
        // built outside the slot's lock: a sink starting meanwhile
        // takes the old list without waiting
        let new = List::carry(m, &self.current());
        // and freed outside it, when no response holds it any more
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

    /// `(reloads, reload_errors)`: lists a [`Reloader`] swapped in, and
    /// reloads that kept the old list.
    pub fn reload_counts(&self) -> (u64, u64) {
        (
            self.0.reloads.load(Relaxed),
            self.0.reload_errors.load(Relaxed),
        )
    }

    /// Count a list a [`Reloader`] swapped in.
    fn count_reload(&self) {
        inc(&self.0.reloads);
    }

    /// Count a reload that kept the old list.
    fn count_reload_error(&self) {
        inc(&self.0.reload_errors);
    }
}

/// What one [`Reloader::reload`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Reload {
    /// the file has the bytes last read: nothing done
    Unchanged,
    /// the file has the running list's bytes again, after a reload that
    /// failed: nothing compiled or swapped
    Reverted,
    /// a new list of `n` patterns of `kind` swapped in
    Swapped { n: usize, kind: ListKind },
    /// the file could not be read or compiled: the running list of `n`
    /// patterns stays
    Kept { err: String, n: usize },
    /// the path is not a regular file (a FIFO would block the read):
    /// nothing read. `first`: the first time this reloader saw that
    NotRegular { first: bool },
    /// a stop began: nothing swapped, counted or noted, as if this
    /// reload had not run
    Stopping,
}

/// What a [`Reloader`] read last, compared with the next read.
enum Seen {
    /// the running list's bytes (also at start)
    Running,
    /// other bytes, which did not compile
    Bad(Vec<u8>),
    /// nothing: the file could not be read
    Unreadable,
}

/// What a read that did not find the bytes last read asks for, before a
/// stop is checked and it takes effect.
enum Step {
    NotRegular,
    Unreadable(String),
    Reverted,
    Bad(Vec<u8>, String),
    /// the new list, its counters already carried over
    Good(Vec<u8>, List),
}

/// Reloads the list from its file into a [`ListHandle`]: same path,
/// kind and options as the list it started with. Holds the handle only,
/// never a [`Watch`].
///
/// A file is compiled only when its bytes differ from the last ones
/// read, good or bad: a reload of an unchanged file (a logrotate
/// SIGHUP), or of the same broken edit again, is silent and cheap.
///
/// The one writer of its [`ListHandle`] (see [`ListHandle::swap`]).
pub struct Reloader {
    lists: ListHandle,
    path: String,
    opts: ListOpts,
    /// the bytes of the running list
    running: Vec<u8>,
    /// what the last read found
    seen: Seen,
    /// a [`Reload::NotRegular`] was returned already
    not_regular: bool,
}

impl Reloader {
    /// `initial`: the bytes the running list was compiled from.
    pub fn new(lists: ListHandle, path: String, opts: ListOpts, initial: Vec<u8>) -> Reloader {
        Reloader {
            lists,
            path,
            opts,
            running: initial,
            seen: Seen::Running,
            not_regular: false,
        }
    }

    /// The list file's path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Read the file again and swap in its list if it changed and
    /// compiles; keep the running list otherwise.
    ///
    /// `stopping` is asked before the read and again just before the
    /// outcome takes effect (the swap, a counter, the state the next
    /// reload compares with). Once it says yes the reload returns
    /// [`Reload::Stopping`] and changes nothing; any other outcome has
    /// taken effect, and is the caller's to report.
    #[allow(dead_code)] // the agent uses reload_said; tests use this
    pub fn reload(&mut self, stopping: &dyn Fn() -> bool) -> Reload {
        self.reload_said(stopping, &Mutex::new(()), |_| {})
    }

    /// [`Reloader::reload`], with `say` called on the outcome before the
    /// reload returns, unless the file was unchanged or a stop came
    /// first. The second ask of `stopping`, the effect and `say` all
    /// run under `said` (never the read or the compile, so a stop does
    /// not wait for those): a stop that sets what `stopping` reads, then
    /// takes `said`, sees each counter a reload moved together with
    /// what `say` made of it, and no reload takes effect after that.
    /// The new list's counters are carried over before `said` is taken,
    /// and the old list is dropped after it is released. A poisoned
    /// `said` is used as is.
    pub fn reload_said(
        &mut self,
        stopping: &dyn Fn() -> bool,
        said: &Mutex<()>,
        say: impl FnOnce(&Reload),
    ) -> Reload {
        if stopping() {
            return Reload::Stopping;
        }
        let Some(step) = self.step() else {
            return Reload::Unchanged;
        };
        let guard = said.lock().unwrap_or_else(PoisonError::into_inner);
        if stopping() {
            drop(guard);
            return Reload::Stopping;
        }
        let (r, old) = self.apply(step);
        say(&r);
        drop(guard);
        drop(old);
        r
    }

    /// Make what a read found take effect; a swap returns the old list.
    fn apply(&mut self, step: Step) -> (Reload, Option<Arc<List>>) {
        let n = self.lists.current().m.patterns().len();
        let r = match step {
            Step::NotRegular => {
                let first = !self.not_regular;
                self.not_regular = true;
                Reload::NotRegular { first }
            }
            Step::Unreadable(err) => {
                self.seen = Seen::Unreadable;
                self.kept(err, n)
            }
            Step::Reverted => {
                self.seen = Seen::Running;
                Reload::Reverted
            }
            Step::Bad(b, err) => {
                self.seen = Seen::Bad(b);
                self.kept(err, n)
            }
            Step::Good(b, l) => {
                let (n, kind) = (l.m.patterns().len(), l.m.list_kind());
                let old = self.lists.store(l);
                self.running = b;
                self.seen = Seen::Running;
                self.lists.count_reload();
                return (Reload::Swapped { n, kind }, Some(old));
            }
        };
        (r, None)
    }

    /// Read the file and compile it if it is new; changes nothing. None:
    /// the file has the bytes last read.
    fn step(&self) -> Option<Step> {
        let b = match self.read() {
            Ok(Some(b)) => b,
            Ok(None) => return Some(Step::NotRegular),
            Err(err) => return Some(Step::Unreadable(err)),
        };
        if b == self.running {
            return match self.seen {
                Seen::Running => None,
                _ => Some(Step::Reverted),
            };
        }
        if matches!(&self.seen, Seen::Bad(last) if *last == b) {
            return None;
        }
        let kind = self.lists.current().m.list_kind();
        Some(match compile(kind, &b, &self.opts) {
            // one reloader per list: the current list is still the
            // one the swap replaces
            Ok(m) => Step::Good(b, List::carry(m, &self.lists.current())),
            Err(err) => Step::Bad(b, err),
        })
    }

    /// The file's bytes; None when it is not a regular file. The type is
    /// checked before the open (a FIFO is never opened) and again on the
    /// open file, non-blocking, in case the path was replaced between.
    fn read(&self) -> Result<Option<Vec<u8>>, String> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let err = |e: std::io::Error| e.to_string();
        if !std::fs::metadata(&self.path).map_err(err)?.is_file() {
            return Ok(None);
        }
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&self.path)
            .map_err(err)?;
        if !f.metadata().map_err(err)?.is_file() {
            return Ok(None);
        }
        let mut b = Vec::new();
        f.read_to_end(&mut b).map_err(err)?;
        Ok(Some(b))
    }

    /// `n`: the running list's entries.
    fn kept(&self, err: String, n: usize) -> Reload {
        self.lists.count_reload_error();
        Reload::Kept { err, n }
    }
}

/// `err` on one line: a journal makes each line of a message an entry
/// of its own, and the regex crate's errors span lines (the pattern,
/// a drawing of carets under the bad spot, the cause). Lines are
/// trimmed and joined with "; " (with " " after one ending in ':');
/// the caret drawing and empty lines go.
pub fn one_line(err: &str) -> String {
    let mut s = String::new();
    for l in err.lines().map(str::trim) {
        if l.is_empty() || l.chars().all(|c| c == '^' || c == ' ') {
            continue;
        }
        if !s.is_empty() {
            s.push_str(if s.ends_with(':') { " " } else { "; " });
        }
        s.push_str(l);
    }
    s
}

/// What a hit on a held response does (`--action`). A tap cannot deny:
/// its hits are only logged, whatever the action.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
// the agent sets it from its flags; until then only the tests build a deny
#[allow(dead_code)]
pub enum Action {
    /// log the hit, allow the response
    #[default]
    Log,
    /// log the hit, deny the response with this status
    Deny(u16),
}

impl Action {
    /// The `--action` value: `log` or `deny`.
    pub fn name(self) -> &'static str {
        match self {
            Action::Log => "log",
            Action::Deny(_) => "deny",
        }
    }
}

/// The name, and a deny's status after it (`deny 403`).
impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())?;
        if let Action::Deny(n) = self {
            write!(f, " {n}")?;
        }
        Ok(())
    }
}

struct Inner {
    lists: ListHandle,
    /// decoded bytes scanned per response (`--max-decoded`)
    max_decoded: usize,
    events: SyncSender<String>,
    c: Arc<Atomics>,
    action: Action,
}

/// The handler. Cheap to clone; every sink shares its state.
#[derive(Clone)]
pub struct Watch(Arc<Inner>);

impl Watch {
    /// `max_decoded`: `--max-decoded`; `events`: the writer thread's
    /// queue, one JSON line per hit. The action is [`Action::Log`]; see
    /// [`Watch::with_action`].
    pub fn new(m: Matcher, max_decoded: usize, events: SyncSender<String>) -> Watch {
        Watch(Arc::new(Inner {
            lists: ListHandle::new(m),
            max_decoded,
            events,
            c: Arc::default(),
            action: Action::Log,
        }))
    }

    /// This watch with `action`. Set it before the watch is cloned
    /// (panics otherwise): every clone and sink shares one action.
    #[allow(dead_code)] // the agent sets it from its flags; tests use this
    pub fn with_action(mut self, action: Action) -> Watch {
        Arc::get_mut(&mut self.0)
            .expect("with_action before any clone")
            .action = action;
        self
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
    /// Count a response that ended with its NOTIFY (no BODY frames): the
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
        inc_responses(c, !req.async_mode);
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
    line_seps_escaped(v.to_string())
}

/// `s` with U+0085, U+2028 and U+2029 escaped (see [`json_line`]).
fn line_seps_escaped(s: String) -> String {
    if !s.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return s;
    }
    s.replace('\u{85}', "\\u0085")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// The event of one hit, as one JSON object. The fields are declared
/// sorted, as a `serde_json::Map` keeps its keys: the line reads as
/// [`json_line`] of the same fields in a `json!` object. Borrowed: no
/// map, no owned keys or values.
#[derive(Serialize)]
struct Event<'a> {
    action: &'static str,
    /// absent for a unix-socket client
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<IpAddr>,
    ct: Cow<'a, str>,
    encoding: &'a str,
    full_body: bool,
    host: Cow<'a, str>,
    kind: &'static str,
    matched: &'a str,
    method: Cow<'a, str>,
    mode: &'static str,
    request_id: Cow<'a, str>,
    status: i64,
    truncated: bool,
    /// `null` when not finite, as `Value::from(ts)` writes it
    ts: f64,
    uri: Cow<'a, str>,
    /// the client's own ID, first value; absent when the header was not
    /// sent or filtered out of `req-headers`
    #[serde(skip_serializing_if = "Option::is_none")]
    x_request_id: Option<Cow<'a, str>>,
}

impl Event<'_> {
    fn line(&self) -> String {
        let cap = 256
            + self.host.len()
            + self.method.len()
            + self.uri.len()
            + self.request_id.len()
            + self.ct.len()
            + self.matched.len();
        let mut buf = Vec::with_capacity(cap);
        serde_json::to_writer(&mut buf, self).expect("into a Vec");
        line_seps_escaped(String::from_utf8(buf).expect("serde_json writes UTF-8"))
    }
}

/// The decoded side of one response: the scan and how far it got.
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

/// The sink of one response: a tap or a held response.
struct Sink {
    w: Arc<Inner>,
    /// the list when the response started: the scan, the hit index, its
    /// counter and the event's `kind` and `matched` all go by it
    list: Arc<List>,
    view: NotifyView,
    /// a held response (`xngin_response on`), not a tap
    hold: bool,
    /// the status a hit denies with: a held response under `--action
    /// deny` only
    deny: Option<u16>,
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
    /// The response is over: count it and write the event of a hit.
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
        inc_responses(c, self.hold);
    }

    /// The verdict of a sink that ended: a deny for a hit on a held
    /// response under `--action deny`; None (a plain `allow`) otherwise.
    fn verdict(&self) -> Option<Verdict> {
        match (self.cur.hit, self.deny) {
            (Some(_), Some(n)) => Some(Verdict::deny(n.into(), "leak")),
            _ => None,
        }
    }

    /// Write the event of a hit on pattern `i`.
    fn emit(&self, i: usize, truncated: bool) {
        let (w, l) = (&self.w, &self.list);
        inc(&w.c.hits);
        if self.hold {
            inc(&w.c.held_hits);
        }
        inc(&l.hits[i]);
        let v = &self.view;
        let ev = Event {
            action: if self.deny.is_some() { "deny" } else { "log" },
            client_ip: match v.get("src-ip") {
                Some(ValueRef::Ipv4(a)) => Some(a.into()),
                Some(ValueRef::Ipv6(a)) => Some(a.into()),
                _ => None,
            },
            ct: lossy(v.get_bytes("content-type")),
            encoding: &self.encoding,
            full_body: v.full_body(),
            host: lossy(v.kvl_bytes("req-headers", "host")),
            kind: l.m.kind(),
            matched: &l.m.patterns()[i],
            method: lossy(v.get_bytes("method")),
            mode: if self.hold { "hold" } else { "tap" },
            request_id: lossy(v.get_bytes("request-id")),
            status: v.get("status").and_then(|s| s.as_i64()).unwrap_or(0),
            truncated,
            ts: now(),
            uri: lossy(v.get_bytes("uri")),
            x_request_id: v
                .kvl_bytes("req-headers", "x-request-id")
                .map(String::from_utf8_lossy),
        };
        // full or closed: the event is dropped, never waited for (a
        // deny still happens)
        if w.events.try_send(ev.line()).is_err() {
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

    /// A response with an unsupported coding ends unscanned.
    fn unsupported(&mut self) {
        self.ended = true;
        let c = &self.w.c;
        inc(&c.unsupported);
        // last, as in `end`
        inc_responses(c, self.hold);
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
        match self.verdict() {
            Some(v) => Flow::Verdict(Box::new(v)),
            None => Flow::Stop,
        }
    }
}

/// A sink the SDK drops without an end: after `Flow::Stop` or
/// `Flow::Verdict` (counted by then) or the stream's end before `LAST`
/// (an engine ABORT, a held body over `xngin_res_body_max` included; not
/// counted yet: `aborted`).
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

    fn finish(mut self: Box<Self>, truncated: bool) -> Option<Verdict> {
        // an unsupported coding, empty: a body byte would have ended
        // the response in `feed`, which has no `finish`
        if self.dec.is_none() {
            self.unsupported();
            return None;
        }
        if !self.got_body {
            // empty body: nothing to decode
            self.end(truncated, Outcome::Ok);
            return None;
        }
        // the body ended inside a magic prefix: identity, and a hit or
        // the cap found there ends the stream with the engine's flag.
        // Only a sink without a deny sniffs (see `body_sink`), so that
        // end is a plain allow
        if let Some(held) = self.sniffing.take() {
            debug_assert!(self.deny.is_none(), "a deny sink never sniffs");
            if !matches!(self.feed(&[&held], truncated), Flow::Continue) {
                return self.verdict();
            }
        }
        let Some(dec) = &mut self.dec else {
            return None;
        };
        let o = dec.finish(&mut taker(&mut self.cur, &self.list.m, self.w.max_decoded));
        self.end(truncated, o);
        // a hit in the decoder's flush: a deny on a held response under
        // `--action deny`, else a plain allow (a tap never has a deny)
        self.verdict()
    }
}

#[async_trait]
impl AgentHandler for Watch {
    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        // responses only, taps and held ones: a request goes to
        // `early_verdict`
        if view.msg() != "http-response" {
            return None;
        }
        let hold = !view.is_async();
        let deny = match self.0.action {
            Action::Deny(n) if hold => Some(n),
            _ => None,
        };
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
            hold,
            deny,
            dec: decoder(&encoding, self.0.max_decoded),
            // a deny goes by the declared coding only: an opaque
            // download (a .tar.gz without Content-Encoding) is never
            // denied for what it holds decompressed
            sniffing: (encoding.is_empty() && deny.is_none()).then(Vec::new),
            encoding,
            got_body: false,
            ended: false,
        }))
    }

    /// Requests are not scanned: one with a body is allowed at its
    /// NOTIFY, so the engine sends no BODY frames and nothing is
    /// buffered here.
    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        (req.msg == "http-request").then(Verdict::allow)
    }

    /// Everything without a sink: a response without a body, a request
    /// without one. Nothing to scan; a response without a body (the
    /// engine sends a `Content-Length: 0` one as a NOTIFY without
    /// `HAS_BODY`) is counted as an empty body is in [`Sink::finish`].
    async fn handle(&self, req: &Request) -> Verdict {
        if req.msg == "http-response" {
            self.0.header_only(req);
        }
        Verdict::allow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The derived line reads as `json_line` of the same fields in a
    /// `serde_json::Map`: the fields are declared sorted.
    #[test]
    fn event_fields_sorted() {
        let mut ev = Event {
            action: "deny",
            client_ip: Some("2001:db8::1".parse().unwrap()),
            ct: "text/html".into(),
            encoding: "gzip",
            full_body: true,
            host: "h\u{e9}\"x".into(),
            kind: "pm",
            matched: "Fatal\u{2028}error",
            method: "GET".into(),
            mode: "hold",
            request_id: "rid\t1".into(),
            status: 500,
            truncated: true,
            ts: 1.5,
            uri: "/p?x=\u{85}".into(),
            x_request_id: Some("req-\u{2029}".into()),
        };
        let want = |ev: &Event| json_line(&serde_json::to_value(ev).unwrap());
        assert_eq!(ev.line(), want(&ev));
        (ev.client_ip, ev.x_request_id, ev.ts) = (None, None, f64::NAN);
        assert_eq!(ev.line(), want(&ev));
    }
}
