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
//! zstd magic is decoded as such (`sniffed`), as is one whose single
//! header value is empty, except on a held response under `--action
//! deny`: a deny goes by the declared coding only. `no_encoding` counts
//! responses without the header or with one empty value. Exactly one
//! coding is decoded: a list (`gzip, br`, or repeated header lines) is
//! `unsupported` and not scanned.
//!
//! Sinks run inline on the connection's read loop: the work per frame
//! is a decode step and a scan, and an event is handed to the writer
//! thread with `try_send`. A full queue, or a writer that is gone (its
//! receiver dropped), drops the event (counted in `events_dropped`);
//! the sink never waits, and a deny goes out without its event.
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
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{AgentHandler, BodySink, Flow, NotifyView, Request, ValueRef, Verdict};

use crate::phrases::{compile, Hit, ListKind, ListOpts, Matcher, Scan};

/// A snapshot of the counters (exported by `metrics.rs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    /// responses (taps and held ones) that ended: last frame, hit, cap,
    /// decode end or unsupported coding, and responses without a body
    /// (not an aborted one)
    pub responses: u64,
    /// of those, bodies not scanned whole: the engine cut the tap, or
    /// decoded output went past --max-decoded
    pub truncated: u64,
    /// coded bodies corrupt after some output (a cut tap only when the
    /// corruption shows inside a frame, before the engine's flag)
    pub decode_partial: u64,
    /// coded bodies corrupt before any output (likewise)
    pub decode_error: u64,
    /// responses with a list of codings or an unknown one, not scanned
    pub unsupported: u64,
    /// responses without Content-Encoding or with one empty value,
    /// counted when the response starts
    pub no_encoding: u64,
    /// of those, bodies decoded by their magic bytes (never a held
    /// response under `--action deny`, which does not sniff)
    pub sniffed: u64,
    /// hits, logged or dropped
    pub hits: u64,
    /// events lost to a full queue or a writer that is gone (its
    /// receiver dropped)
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
    /// decoded bytes kept each side of a match (`--context`)
    context: usize,
    /// the list file as given, `-` for none: the events' `file`
    list_path: String,
    /// the events' `server_id`
    server_id: Option<String>,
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
            context: CONTEXT,
            list_path: "-".into(),
            server_id: hostname(),
        }))
    }

    /// The state the `with_*` setters change: only before the watch is
    /// cloned (panics otherwise), since every clone and sink shares it.
    fn inner_mut(&mut self) -> &mut Inner {
        Arc::get_mut(&mut self.0).expect("set before any clone")
    }

    /// This watch with `action`. Set it before the watch is cloned
    /// (panics otherwise): every clone and sink shares one action.
    pub fn with_action(mut self, action: Action) -> Watch {
        self.inner_mut().action = action;
        self
    }

    /// This watch with `--context` `n` (0: no body bytes kept). Set it
    /// before the watch is cloned, as [`Watch::with_action`].
    pub fn with_context(mut self, n: usize) -> Watch {
        self.inner_mut().context = n;
        self
    }

    /// This watch with the list file's path, as the events name it (`-`
    /// by default). Set it before the watch is cloned, as
    /// [`Watch::with_action`].
    pub fn with_list_path(mut self, path: &str) -> Watch {
        self.inner_mut().list_path = path.into();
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

/// Seconds since the epoch.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The host's name, the events' `server_id`; None when unreadable or
/// empty. Read once, when the watch is built.
fn hostname() -> Option<String> {
    let s = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// `t` (seconds since the epoch) in local time, as ModSecurity writes
/// `time_stamp`: see [`ctime_of`].
fn time_stamp(t: i64) -> String {
    // SAFETY: an all-zero `tm` is valid (a null `tm_zone` included)
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let tt = t as libc::time_t;
    // SAFETY: both pointers are to locals; on failure `tm` stays zeroed
    unsafe { libc::localtime_r(&tt, &mut tm) };
    ctime_of(&tm)
}

/// `tm` in ctime's form, `%a %b %e %H:%M:%S %Y`: `Tue Dec 15 13:27:25 2026`.
fn ctime_of(tm: &libc::tm) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let name = |a: &[&'static str], i: libc::c_int| *a.get(i as usize).unwrap_or(&"???");
    format!(
        "{} {} {:>2} {:02}:{:02}:{:02} {}",
        name(&DAYS, tm.tm_wday),
        name(&MONTHS, tm.tm_mon),
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        i64::from(tm.tm_year) + 1900
    )
}

/// `s`, serialized JSON, as one JSON line. serde_json escapes quotes,
/// backslashes and control characters; U+0085, U+2028 and U+2029 are
/// escaped as well, since some JSON-lines readers split lines on them.
fn line_seps_escaped(s: String) -> String {
    if !s.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return s;
    }
    s.replace('\u{85}', "\\u0085")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// `producer.modsecurity`: this agent and its version.
const PRODUCER: &str = concat!("leak_watch ", env!("CARGO_PKG_VERSION"));

/// The event of one hit, in the shape of a ModSecurity v3 JSON audit-log
/// record. A field leak_watch cannot know is left out, never written
/// empty; keys come in declaration order. Borrowed from the view and
/// the list where it can be.
#[derive(Serialize)]
struct Event<'a> {
    transaction: Transaction<'a>,
}

#[derive(Serialize)]
struct Transaction<'a> {
    /// absent for a unix-socket client
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<IpAddr>,
    /// the hit's local time, ctime's form
    time_stamp: String,
    /// the agent's hostname
    #[serde(skip_serializing_if = "Option::is_none")]
    server_id: Option<&'a str>,
    /// `request-id`; absent when empty or not sent
    #[serde(skip_serializing_if = "Option::is_none")]
    unique_id: Option<Cow<'a, str>>,
    /// the hit denied the response (a held response under `--action
    /// deny`): it never reached the client
    is_interrupted: bool,
    request: ReqPart<'a>,
    response: ResPart<'a>,
    producer: Producer,
    /// the hit's lines, the first one (counted in the metrics) first
    messages: Vec<Message<'a>>,
    leak_watch: LeakWatch<'a>,
}

#[derive(Serialize)]
struct ReqPart<'a> {
    method: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_version: Option<Cow<'a, str>>,
    /// the first `Host` of `req-headers`
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<Cow<'a, str>>,
    uri: Cow<'a, str>,
    /// `req-headers`: absent when filtered out or dropped by the engine
    #[serde(skip_serializing_if = "Headers::is_empty")]
    headers: Headers<'a>,
}

#[derive(Serialize)]
struct ResPart<'a> {
    /// the fragment around the first match; absent under `--context 0`
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<Cow<'a, str>>,
    /// `status`, 0 when absent
    http_code: i64,
    #[serde(skip_serializing_if = "Headers::is_empty")]
    headers: Headers<'a>,
}

#[derive(Serialize)]
struct Producer {
    modsecurity: &'static str,
    connector: &'static str,
    /// `On` when the sink can deny, else `DetectionOnly`
    secrules_engine: &'static str,
}

/// One line of the list that matched.
#[derive(Serialize)]
struct Message<'a> {
    /// the line, as written
    message: &'a str,
    details: Details<'a>,
}

#[derive(Serialize)]
struct Details<'a> {
    #[serde(rename = "match")]
    matched: String,
    /// the line's number in the list file, as `lineNumber`
    #[serde(rename = "ruleId")]
    rule_id: String,
    file: &'a str,
    #[serde(rename = "lineNumber")]
    line_number: String,
    /// `Matched Data: <bytes>`; absent under `--context 0` or when no
    /// byte of the match was kept
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<String>,
}

/// What a ModSecurity record has no place for.
#[derive(Serialize)]
struct LeakWatch<'a> {
    mode: &'static str,
    action: &'static str,
    kind: &'static str,
    encoding: &'a str,
    truncated: bool,
    full_body: bool,
}

impl Event<'_> {
    /// One JSON line, no larger in memory than its length: it may wait
    /// in the writer's queue.
    fn line(&self) -> String {
        let s = serde_json::to_string(self).expect("into a String");
        let mut s = line_seps_escaped(s);
        s.shrink_to_fit();
        s
    }
}

/// A header object: name → value, in wire order of first occurrence,
/// with that occurrence's spelling. Names are lossy UTF-8, grouped ASCII
/// case-insensitively as written (two invalid names that both come out
/// as `X-\u{fffd}` are one key); a repeated name's values are joined
/// with ", " (`cookie`: "; ").
#[derive(Default)]
struct Headers<'a>(Vec<(Cow<'a, str>, Cow<'a, str>)>);

impl<'a> Headers<'a> {
    /// Linear in the entries: a client sends as many names as fit in
    /// the frame, and the grouping runs inline on the connection.
    fn of(entries: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Headers<'a> {
        let mut h = Headers::default();
        // ASCII-lowercased name → its entry in `h.0`
        let mut at: HashMap<Cow<'a, str>, usize> = HashMap::new();
        for (k, v) in entries {
            let (name, v) = (String::from_utf8_lossy(k), String::from_utf8_lossy(v));
            let key = match name {
                // nginx sends names lower-cased: no copy for those
                Cow::Borrowed(s) if !s.bytes().any(|b| b.is_ascii_uppercase()) => Cow::Borrowed(s),
                _ => Cow::Owned(name.to_ascii_lowercase()),
            };
            match at.get(&key) {
                Some(&i) => {
                    let s = h.0[i].1.to_mut();
                    s.push_str(if key == "cookie" { "; " } else { ", " });
                    s.push_str(&v);
                }
                None => {
                    at.insert(key, h.0.len());
                    h.0.push((name, v));
                }
            }
        }
        h
    }

    /// `v` under `name`, unless a header of that name is there already.
    fn add_missing(&mut self, name: &'static str, v: Cow<'a, str>) {
        if !self.0.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            self.0.push((name.into(), v));
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Headers<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            m.serialize_entry(k, v)?;
        }
        m.end()
    }
}

/// The response's headers, with `Content-Type` and `Content-Length`
/// from the view's own fields where the headers lack them.
fn res_headers(v: &NotifyView) -> Headers<'_> {
    let mut h = Headers::of(v.kvl_entries("headers"));
    if let Some(ct) = v.get_bytes("content-type") {
        h.add_missing("Content-Type", String::from_utf8_lossy(ct));
    }
    if let Some(n) = v.get("content-length").and_then(|n| n.as_u64()) {
        h.add_missing("Content-Length", n.to_string().into());
    }
    h
}

/// ` (N bytes omitted)` after a match cut at the context, as ModSecurity
/// writes `(N characters omitted)`; empty for none.
fn omitted_mark(n: usize) -> String {
    match n {
        0 => String::new(),
        n => format!(" ({n} bytes omitted)"),
    }
}

/// ModSecurity's `details.match`: the operator, its parameter (the list
/// path) and, unless None, the matched value.
fn match_text(op: &str, file: &str, value: Option<&str>) -> String {
    let mut s = format!(
        "Matched \"Operator `{op}' with parameter `{file}' against variable `RESPONSE_BODY'"
    );
    if let Some(v) = value {
        s.push_str(&format!(" (Value: `{v}' )"));
    }
    s
}

/// `--context` by default: decoded bytes kept each side of a match.
pub const CONTEXT: usize = 4096;

/// Largest `--context` (64 KiB): an event holds up to three times that
/// in its body, and twice that per matched line.
pub const CONTEXT_MAX: usize = 64 * 1024;

/// The value of `--context`: bytes, 0 to [`CONTEXT_MAX`]; the error
/// is the message to exit with. A function here, not a range check in
/// `parse_args` like `--re-window`'s, so that the test crates can call
/// it.
pub fn context_bytes(v: &str) -> Result<usize, String> {
    match v.parse() {
        Ok(n) if n <= CONTEXT_MAX => Ok(n),
        Ok(_) => Err(format!(
            "--context is at most {CONTEXT_MAX} ({} KiB)",
            CONTEXT_MAX >> 10
        )),
        Err(_) => Err(format!("bad --context: {v}")),
    }
}

/// The decoded bytes of a hit, as the body had them (not lowercased).
#[derive(Debug, Default, PartialEq, Eq)]
struct Fragment {
    /// up to context bytes before the first match, its first ≤ context
    /// bytes (then ` (N bytes omitted)`), up to context bytes after it
    body: Vec<u8>,
    /// per hit, in hit order: the kept matched bytes (empty when the
    /// match lies wholly before the tail) and how many were omitted
    /// (past the context, or before the tail)
    data: Vec<(Vec<u8>, usize)>,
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
    /// `--context`
    context: usize,
    /// the last ≤ context bytes scanned before the current piece, in
    /// their original case: the scan's window is lowercased for
    /// `--pm-icase` and keeps less for phrases
    tail: Vec<u8>,
    /// cut on a hit, unless context is 0
    frag: Option<Fragment>,
}

impl Cursor {
    fn new(scan: Scan, context: usize) -> Cursor {
        Cursor {
            scan,
            seen: 0,
            cut: false,
            hit: None,
            context,
            tail: Vec::new(),
            frag: None,
        }
    }

    /// Scan one decoded piece up to the `max` bytes cap; false to stop
    /// (a hit, or output past the cap). Identity and decoded output alike:
    /// see [`decoder`].
    fn take(&mut self, m: &Matcher, max: usize, b: &[u8]) -> bool {
        let n = b.len().min(max - self.seen);
        self.seen += n;
        self.cut = n < b.len();
        if n > 0 {
            let p = &b[..n];
            self.hit = self.scan.feed(m, p);
            // the piece lives only for this call: cut now or keep its end
            if self.context > 0 {
                match self.hit {
                    Some(_) => self.frag = Some(self.fragment(p)),
                    None => self.keep_tail(p, max),
                }
            }
        }
        self.hit.is_none() && !self.cut
    }

    /// The tail after `p`: at most context bytes moved, and no
    /// allocation past the first piece's exact reserve (never more than
    /// the cap lets in).
    fn keep_tail(&mut self, p: &[u8], max: usize) {
        let (t, c) = (&mut self.tail, self.context);
        if t.capacity() == 0 {
            t.reserve_exact(c.min(max));
        }
        if p.len() >= c {
            t.clear();
            t.extend_from_slice(&p[p.len() - c..]);
        } else {
            let over = (t.len() + p.len()).saturating_sub(c);
            t.drain(..over);
            t.extend_from_slice(p);
        }
    }

    /// The fragment of the hit in `p`, the scanned part of the piece:
    /// the scan's window spans mapped onto the tail then `p`, read as
    /// two slices (the piece is never copied whole). A span that began
    /// before the tail keeps its part in it; the bytes before the tail
    /// count as omitted, as the bytes past the context do.
    fn fragment(&self, p: &[u8]) -> Fragment {
        let (t, c) = (&self.tail[..], self.context);
        let len = t.len() + p.len();
        let shift = t.len() as isize - self.scan.piece_at() as isize;
        let at = |w: usize| (w as isize + shift).clamp(0, len as isize) as usize;
        let mut f = Fragment::default();
        for (k, h) in self.scan.hits().iter().enumerate() {
            let (s, e) = (at(h.start), at(h.end));
            let keep = (e - s).min(c);
            let mut d = Vec::new();
            span(&mut d, t, p, s, s + keep);
            let omitted = h.end - h.start - keep;
            if k == 0 {
                let (from, to) = (s.saturating_sub(c), (e + c).min(len));
                let mark = omitted_mark(omitted);
                span(&mut f.body, t, p, from, s);
                f.body.extend_from_slice(&d);
                f.body.extend_from_slice(mark.as_bytes());
                span(&mut f.body, t, p, e, to);
            }
            f.data.push((d, omitted));
        }
        f
    }
}

/// Bytes `a..b` of `t` then `p`, read as one buffer, onto `out`.
fn span(out: &mut Vec<u8>, t: &[u8], p: &[u8], a: usize, b: usize) {
    let tl = t.len();
    if a < tl {
        out.extend_from_slice(&t[a..b.min(tl)]);
    }
    if b > tl {
        out.extend_from_slice(&p[a.max(tl) - tl..b - tl]);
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
    /// counter and the event's `kind` and `messages` all go by it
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
            // output: truncated, not partial or error. Only known at
            // finish: a stream found corrupt in a chunk (the last frame's
            // included) ends here with engine_cut false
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
        // the first line only: the others are in the event alone. The
        // event's messages[0] is the same line: Scan::hits puts it first
        inc(&l.hits[i]);
        // full or closed: the event is dropped, never waited for (a
        // deny still happens)
        if w.events.try_send(self.event(truncated).line()).is_err() {
            inc(&w.c.events_dropped);
        }
    }

    /// The event of this sink's hit.
    fn event(&self, truncated: bool) -> Event<'_> {
        let (w, l, v) = (&self.w, &self.list, &self.view);
        // a held response under --action deny: blocked on this hit
        let deny = self.deny.is_some();
        let messages = self
            .cur
            .scan
            .hits()
            .iter()
            .enumerate()
            .map(|(k, h)| self.message(k, h))
            .collect();
        Event {
            transaction: Transaction {
                client_ip: match v.get("src-ip") {
                    Some(ValueRef::Ipv4(a)) => Some(a.into()),
                    Some(ValueRef::Ipv6(a)) => Some(a.into()),
                    _ => None,
                },
                time_stamp: time_stamp(now()),
                server_id: w.server_id.as_deref(),
                unique_id: v
                    .get_bytes("request-id")
                    .filter(|b| !b.is_empty())
                    .map(String::from_utf8_lossy),
                is_interrupted: deny,
                request: ReqPart {
                    method: lossy(v.get_bytes("method")),
                    http_version: v.get_bytes("http-version").map(String::from_utf8_lossy),
                    hostname: v
                        .kvl_bytes("req-headers", "host")
                        .map(String::from_utf8_lossy),
                    uri: lossy(v.get_bytes("uri")),
                    headers: Headers::of(v.kvl_entries("req-headers")),
                },
                response: ResPart {
                    body: self
                        .cur
                        .frag
                        .as_ref()
                        .map(|f| String::from_utf8_lossy(&f.body)),
                    http_code: v.get("status").and_then(|s| s.as_i64()).unwrap_or(0),
                    headers: res_headers(v),
                },
                producer: Producer {
                    modsecurity: PRODUCER,
                    connector: "xngin",
                    secrules_engine: if deny { "On" } else { "DetectionOnly" },
                },
                messages,
                leak_watch: LeakWatch {
                    mode: if self.hold { "hold" } else { "tap" },
                    action: if deny { "deny" } else { "log" },
                    kind: l.m.kind(),
                    encoding: &self.encoding,
                    truncated,
                    full_body: v.full_body(),
                },
            },
        }
    }

    /// The `messages` entry of hit `h`, the `k`th of the scan's hits.
    fn message(&self, k: usize, h: &Hit) -> Message<'_> {
        let (l, file) = (&self.list, self.w.list_path.as_str());
        // None under --context 0: no body byte in the event; no data when
        // no byte of the match was kept
        let (value, data) = match self.cur.frag.as_ref().and_then(|f| f.data.get(k)) {
            None => (None, None),
            Some((d, o)) => {
                let v = String::from_utf8_lossy(d).into_owned() + &omitted_mark(*o);
                let data = (!d.is_empty()).then(|| format!("Matched Data: {v}"));
                (Some(v), data)
            }
        };
        let line = l.m.line_no(h.pattern).to_string();
        Message {
            message: &l.m.patterns()[h.pattern],
            details: Details {
                matched: match_text(l.m.list_kind().operator(), file, value.as_deref()),
                rule_id: line.clone(),
                file,
                line_number: line,
                data,
            },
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
            cur: Cursor::new(list.m.stream_capped(self.0.max_decoded), self.0.context),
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

    /// An event with every field set.
    fn full_event() -> Event<'static> {
        Event {
            transaction: Transaction {
                client_ip: Some("2001:db8::1".parse().unwrap()),
                time_stamp: "Tue Dec 15 13:27:25 2026".into(),
                server_id: Some("lw1"),
                unique_id: Some("rid\t1".into()),
                is_interrupted: true,
                request: ReqPart {
                    method: "GET".into(),
                    http_version: Some("1.1".into()),
                    hostname: Some("h\u{e9}".into()),
                    uri: "/p?x=\u{85}".into(),
                    headers: Headers(vec![
                        ("Host".into(), "h".into()),
                        ("cookie".into(), "a=1; b=2".into()),
                    ]),
                },
                response: ResPart {
                    body: Some("x secret\u{2028}y".into()),
                    http_code: 500,
                    headers: Headers(vec![("Content-Type".into(), "text/html".into())]),
                },
                producer: Producer {
                    modsecurity: PRODUCER,
                    connector: "xngin",
                    secrules_engine: "On",
                },
                messages: vec![Message {
                    message: "secret",
                    details: Details {
                        matched: match_text("PmFromFile", "/l.txt", Some("secret")),
                        rule_id: "4".into(),
                        file: "/l.txt",
                        line_number: "4".into(),
                        data: Some("Matched Data: secret".into()),
                    },
                }],
                leak_watch: LeakWatch {
                    mode: "hold",
                    action: "deny",
                    kind: "pm",
                    encoding: "gzip",
                    truncated: true,
                    full_body: false,
                },
            },
        }
    }

    /// Keys in declaration order (a ModSecurity record's), one line, and
    /// every optional field left out when unknown. (The fields never
    /// written are checked on the events a sink writes, in
    /// leak_watch_handler.)
    #[test]
    fn event_keys_in_order_and_unknown_left_out() {
        let mut ev = full_event();
        let line = ev.line();
        assert_eq!(
            line,
            concat!(
                r#"{"transaction":{"client_ip":"2001:db8::1","time_stamp":"Tue Dec 15 13:27:25 2026","#,
                r#""server_id":"lw1","unique_id":"rid\t1","is_interrupted":true,"#,
                r#""request":{"method":"GET","http_version":"1.1","hostname":"h"#,
                "\u{e9}",
                r#"","uri":"/p?x=\u0085","headers":{"Host":"h","cookie":"a=1; b=2"}},"#,
                r#""response":{"body":"x secret\u2028y","http_code":500,"#,
                r#""headers":{"Content-Type":"text/html"}},"#,
                r#""producer":{"modsecurity":"leak_watch "#,
                env!("CARGO_PKG_VERSION"),
                r#"","connector":"xngin","secrules_engine":"On"},"#,
                r#""messages":[{"message":"secret","details":{"#,
                r#""match":"Matched \"Operator `PmFromFile' with parameter `/l.txt' against "#,
                r#"variable `RESPONSE_BODY' (Value: `secret' )","ruleId":"4","file":"/l.txt","#,
                r#""lineNumber":"4","data":"Matched Data: secret"}}],"#,
                r#""leak_watch":{"mode":"hold","action":"deny","kind":"pm","encoding":"gzip","#,
                r#""truncated":true,"full_body":false}}}"#,
            )
        );
        // every optional field absent: left out, never written empty
        let t = &mut ev.transaction;
        (t.client_ip, t.server_id, t.unique_id) = (None, None, None);
        // written either way
        t.is_interrupted = false;
        (t.request.http_version, t.request.hostname) = (None, None);
        (t.request.headers, t.response.headers) = (Headers::default(), Headers::default());
        t.response.body = None;
        t.messages[0].details.data = None;
        t.messages[0].details.matched = match_text("Rx", "-", None);
        let bare = ev.line();
        assert_eq!(
            bare,
            concat!(
                r#"{"transaction":{"time_stamp":"Tue Dec 15 13:27:25 2026","is_interrupted":false,"#,
                r#""request":{"method":"GET","uri":"/p?x=\u0085"},"response":{"http_code":500},"#,
                r#""producer":{"modsecurity":"leak_watch "#,
                env!("CARGO_PKG_VERSION"),
                r#"","connector":"xngin","secrules_engine":"On"},"#,
                r#""messages":[{"message":"secret","details":{"#,
                r#""match":"Matched \"Operator `Rx' with parameter `-' against "#,
                r#"variable `RESPONSE_BODY'","ruleId":"4","file":"/l.txt","lineNumber":"4"}}],"#,
                r#""leak_watch":{"mode":"hold","action":"deny","kind":"pm","encoding":"gzip","#,
                r#""truncated":true,"full_body":false}}}"#,
            )
        );
        for l in [&line, &bare] {
            assert!(l.capacity() == l.len(), "no slack in a queued line");
        }
    }

    #[test]
    fn headers_grouped_and_joined() {
        let e: [(&[u8], &[u8]); 7] = [
            (b"Accept", b"a"),
            (b"Cookie", b"x=1"),
            (b"accept", b"b"),
            (b"cookie", b"y=2"),
            (b"X-\xff", b"\xfe"),
            (b"ACCEPT", b"c"),
            // another invalid name, the same once lossy: one key, never
            // a duplicate one in the JSON object
            (b"x-\xfe", b"d"),
        ];
        let mut h = Headers::of(e.into_iter());
        h.add_missing("accept", "no".into());
        h.add_missing("Content-Type", "text/html".into());
        assert_eq!(
            serde_json::to_string(&h).unwrap(),
            "{\"Accept\":\"a, b, c\",\"Cookie\":\"x=1; y=2\",\"X-\u{fffd}\":\"\u{fffd}, d\",\
             \"Content-Type\":\"text/html\"}"
        );
    }

    #[test]
    fn many_distinct_headers_grouped() {
        // as many names as a frame holds, each seen twice in another
        // case: one key per name, first-seen order and spelling
        const N: usize = 5000;
        let names: Vec<String> = (0..N).map(|i| format!("X-H{i}")).collect();
        let lower: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        let vals: Vec<String> = (0..N).map(|i| format!("v{i}")).collect();
        let e = (names.iter().zip(&vals))
            .chain(lower.iter().rev().zip(vals.iter().rev()))
            .map(|(k, v)| (k.as_bytes(), v.as_bytes()));
        let h = Headers::of(e);
        assert_eq!(h.0.len(), N);
        for (i, (k, v)) in h.0.iter().enumerate() {
            assert_eq!(k, &names[i]);
            assert_eq!(v, &format!("v{i}, v{i}"));
        }
    }

    #[test]
    fn time_stamp_in_ctime_form() {
        // SAFETY: an all-zero `tm` is valid
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_wday) = (126, 11, 15, 2);
        (tm.tm_hour, tm.tm_min, tm.tm_sec) = (13, 7, 5);
        assert_eq!(ctime_of(&tm), "Tue Dec 15 13:07:05 2026");
        // %e: the day padded with a space
        (tm.tm_mday, tm.tm_wday, tm.tm_mon) = (3, 6, 0);
        assert_eq!(ctime_of(&tm), "Sat Jan  3 13:07:05 2026");
        // local time, whatever the zone: libc's own ctime form of the
        // same localtime (strftime in the C locale: Rust never calls
        // setlocale) as the oracle
        let oracle = |t: i64| {
            let tt = t as libc::time_t;
            // SAFETY: an all-zero `tm` is valid; pointers to locals
            let mut tm: libc::tm = unsafe { std::mem::zeroed() };
            assert!(!unsafe { libc::localtime_r(&tt, &mut tm) }.is_null());
            let mut buf = [0u8; 64];
            // SAFETY: the buffer's own length; a NUL-terminated format
            let n = unsafe {
                libc::strftime(
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    c"%a %b %e %H:%M:%S %Y".as_ptr(),
                    &tm,
                )
            };
            String::from_utf8(buf[..n].to_vec()).unwrap()
        };
        // 2001-09-09, 2024-02-29 (a leap day), 2026-12-15, now
        for t in [1_000_000_000, 1_709_208_000, 1_797_340_045, now()] {
            assert_eq!(time_stamp(t), oracle(t), "{t}");
            assert_eq!(time_stamp(t).len(), 24);
        }
    }

    /// A cursor under `max` and `context` fed `pieces` until it stops.
    fn fed(m: &Matcher, max: usize, context: usize, pieces: &[&[u8]]) -> Cursor {
        let mut c = Cursor::new(m.stream_capped(max), context);
        for p in pieces {
            if !c.take(m, max, p) {
                break;
            }
        }
        c
    }

    /// The fragment as text: body, then each hit's data and omitted count.
    fn frag(c: &Cursor) -> (String, Vec<(String, usize)>) {
        let f = c.frag.as_ref().expect("a fragment");
        let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (s(&f.body), f.data.iter().map(|(d, o)| (s(d), *o)).collect())
    }

    fn d(v: &[(&str, usize)]) -> Vec<(String, usize)> {
        v.iter().map(|(s, o)| (s.to_string(), *o)).collect()
    }

    #[test]
    fn fragment_around_a_match_mid_piece() {
        let body: &[u8] = b"0123456789secretABCDEFGHIJ";
        let pm = Matcher::pm("secret", false).unwrap();
        let re = Matcher::re("sec[a-z]+", false, 1024).unwrap();
        for m in [&pm, &re] {
            let c = fed(m, 1 << 20, 6, &[body]);
            assert_eq!(c.hit, Some(0));
            assert_eq!(frag(&c), ("456789secretABCDEF".into(), d(&[("secret", 0)])));
        }
        // several lines: the reported one first, each with its own bytes
        let m = Matcher::pm("secret\ntoken", false).unwrap();
        let c = fed(&m, 1 << 20, 6, &[b"..token..secret.."]);
        assert_eq!(c.hit, Some(1));
        assert_eq!(
            frag(&c),
            ("..token..secr".into(), d(&[("token", 0), ("secret", 0)]))
        );
    }

    #[test]
    fn fragment_keeps_the_original_case() {
        let m = Matcher::pm("secret", true).unwrap();
        let c = fed(&m, 1 << 20, 6, &[b"aXx", b"SeCrEtyYz"]);
        assert_eq!(frag(&c), ("aXxSeCrEtyYz".into(), d(&[("SeCrEt", 0)])));
    }

    #[test]
    fn fragment_at_a_piece_boundary() {
        let m = Matcher::pm("secret", false).unwrap();
        // split across pieces: its start comes from the tail
        let c = fed(&m, 1 << 20, 8, &[b"0123sec", b"ret4567"]);
        assert_eq!(frag(&c), ("0123secret4567".into(), d(&[("secret", 0)])));
        // the tail is the last context bytes, the match's start included:
        // fewer bytes before it
        let c = fed(&m, 1 << 20, 6, &[b"0123sec", b"ret4567"]);
        assert_eq!(frag(&c), ("123secret4567".into(), d(&[("secret", 0)])));
        // right at the piece's start
        let c = fed(&m, 1 << 20, 6, &[b"0123", b"secret45"]);
        assert_eq!(frag(&c), ("0123secret45".into(), d(&[("secret", 0)])));
    }

    #[test]
    fn fragment_of_a_match_that_began_before_the_tail() {
        // no longest match: the scan keeps the whole --re-window, more
        // than the context
        let m = Matcher::re("a[0-9]+z", false, 1024).unwrap();
        let c = fed(&m, 1 << 20, 4, &[b"a0123456789", b"0123456789z!!"]);
        // the kept part: the tail "6789", the piece up to z (15 bytes);
        // omitted: the 22-byte match less the 4 kept, the 7 bytes lost
        // before the tail included
        assert_eq!(
            frag(&c),
            ("6789 (18 bytes omitted)!!".into(), d(&[("6789", 18)]))
        );
    }

    #[test]
    fn fragment_of_a_later_hit_wholly_before_the_tail() {
        // `ab\B` fails at the first piece's end (an incomplete character
        // is no word character) and matches once the next piece completes
        // `é`: its match lies before the 1-byte tail
        let m = Matcher::re("Z\nab\\B", false, 1024).unwrap();
        let c = fed(&m, 1 << 20, 1, &[b"ab\xc3", b"\xa9Z"]);
        let f = c.frag.as_ref().unwrap();
        assert_eq!(c.hit, Some(0));
        assert_eq!(f.body, b"\xa9Z");
        // nothing kept of `ab`: both its bytes omitted
        assert_eq!(f.data, [(b"Z".to_vec(), 0), (Vec::new(), 2)]);
    }

    #[test]
    fn fragment_cuts_a_long_match_at_context() {
        let m = Matcher::re("secret[a-z]*", false, 1024).unwrap();
        let c = fed(&m, 1 << 20, 4, &[b"xxsecretaaaaaaaaaaaaYY"]);
        assert_eq!(
            frag(&c),
            ("xxsecr (14 bytes omitted)YY".into(), d(&[("secr", 14)]))
        );
    }

    #[test]
    fn fragment_stops_at_the_decoded_cap() {
        let m = Matcher::pm("secret", false).unwrap();
        let c = fed(&m, 16, 8, &[b"0123456secret789ABCDEF"]);
        assert!(c.cut);
        assert_eq!(frag(&c), ("0123456secret789".into(), d(&[("secret", 0)])));
        // a tail under a cap below the context reserves no more than the cap
        let c = fed(&m, 6, 8, &[b"abc", b"defghi"]);
        assert!(c.tail.capacity() <= 6, "{}", c.tail.capacity());
        assert!(c.frag.is_none());
    }

    #[test]
    fn tail_rolls_over_small_pieces() {
        let m = Matcher::pm("secret", false).unwrap();
        let mut c = Cursor::new(m.stream(), 8);
        for p in [&b"abc"[..], b"def", b"ghi", b"jkl", b"mno"] {
            assert!(c.take(&m, usize::MAX, p));
            assert!(c.tail.len() <= 8 && c.tail.capacity() <= 8);
        }
        assert_eq!(c.tail, b"hijklmno");
        let cap = c.tail.capacity();
        assert!(!c.take(&m, usize::MAX, b"Xsecret"));
        assert_eq!(c.tail.capacity(), cap, "no growth");
        assert_eq!(frag(&c), ("ijklmnoXsecret".into(), d(&[("secret", 0)])));
        // pieces longer than the context: their last context bytes
        let mut c = Cursor::new(m.stream(), 8);
        for p in [[b'a'; 100], [b'b'; 100]] {
            assert!(c.take(&m, usize::MAX, &p));
            assert_eq!(c.tail.capacity(), 8);
        }
        assert_eq!(c.tail, b"bbbbbbbb");
        // both ways mixed: small after large, large after small
        let mut c = Cursor::new(m.stream(), 8);
        let steps: [(&[u8], &[u8]); 5] = [
            (b"abc", b"abc"),
            (b"0123456789", b"23456789"),
            (b"xy", b"456789xy"),
            (b"z", b"56789xyz"),
            (b"ABCDEFGHI", b"BCDEFGHI"),
        ];
        for (p, tail) in steps {
            assert!(c.take(&m, usize::MAX, p));
            assert_eq!(c.tail, tail);
            assert_eq!(c.tail.capacity(), 8, "no growth");
        }
    }

    #[test]
    fn context_zero_keeps_nothing() {
        let m = Matcher::pm("secret", false).unwrap();
        let c = fed(&m, 1 << 20, 0, &[b"abc", b"xsecrety"]);
        assert_eq!(c.hit, Some(0));
        assert!(c.frag.is_none());
        assert_eq!(c.tail.capacity(), 0);
    }

    #[test]
    fn fragment_of_a_body_shorter_than_context() {
        let m = Matcher::pm("secret", false).unwrap();
        let c = fed(&m, 1 << 20, CONTEXT, &[b"ab ", b"secret", b" cd"]);
        assert_eq!(frag(&c), ("ab secret".into(), d(&[("secret", 0)])));
        let c = fed(&m, 1 << 20, CONTEXT, &[b"ab ", b"x secret cd"]);
        assert_eq!(frag(&c), ("ab x secret cd".into(), d(&[("secret", 0)])));
    }

    #[test]
    fn fragment_after_is_the_piece_of_the_hit() {
        // the scan stops at the hit: the next piece is never read
        let m = Matcher::pm("secret", false).unwrap();
        let c = fed(&m, 1 << 20, 8, &[b"xxsecretyy", b"zzzz"]);
        assert_eq!(c.seen, 10);
        assert_eq!(frag(&c), ("xxsecretyy".into(), d(&[("secret", 0)])));
    }
}
