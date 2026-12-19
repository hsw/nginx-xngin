//! The event log of crs_waf (`--events PATH|-`): one JSON line per
//! record, written by a thread of its own.
//!
//! Copied from examples/leak_watch, so that both agents write and rotate
//! their logs the same way: the writer thread, `put`, `write_failed`,
//! `open_events`, `reopen`, the stop accounting and the signal thread
//! from its main.rs (less the list reload, `--check-config` and the
//! `SAID` lock, which crs_waf has no use for), and the record helpers
//! (`hostname`, `time_stamp`/`ctime_of`, `line_seps_escaped`, `Headers`)
//! from its watch.rs. Change one copy, change the other.
//!
//! What the copy keeps:
//! - verdict paths only `try_send` a finished line (see [`Events`]);
//!   a full queue or a gone writer drops it and counts the drop;
//! - each line and its newline go out in one write ([`put`]);
//! - not in leak_watch's copy: a line a failed write cut short is ended
//!   before the next one ([`Sink`]), so it never runs into it, also when
//!   a SIGHUP reopens the path, carried bytes included, or a start finds
//!   the file cut ([`file_sink`], [`reopen`]);
//! - the writer flushes after each batch, looks at [`REOPEN`] between
//!   batches and on an idle tick, and ends when the last sender is gone
//!   and the queue drained;
//! - a SIGHUP reopens the path ([`reopen`]); the first SIGTERM or SIGINT
//!   stops the agent and waits up to [`STOP_WAIT`] for the writer, a
//!   second one stops waiting ([`handle_signals`], [`finish`]).
//!
//! The records are crs_waf's own ([`Audit`]): one ModSecurity v3 JSON
//! audit-log record per relevant decision, with v3's relevance rule.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;
use xngin_rs::{Request, Value, Verdict};
use zentinel_modsec::engine::control::AuditEngineMode;
use zentinel_modsec::engine::ruleset::RuleEngineMode;
use zentinel_modsec::engine::transaction::MatchedData;
use zentinel_modsec::engine::RuleMessage;
use zentinel_modsec::{ModSecurity, Transaction};

/// `eprintln!` that ignores a failed write: with stderr gone (a closed
/// pipe) a diagnostic is lost, but the event writer keeps running
/// instead of panicking.
macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// Event lines queued for the writer thread; more are dropped. A bound
/// on lines, not bytes: a record's rule texts are capped, but not the
/// number of its rule messages or its headers.
pub const EVENT_QUEUE: usize = 1024;

/// Failed event write and flush attempts (disk full, closed pipe, ...):
/// attempts, not lost events, since a failed flush may leave bytes
/// buffered that a later flush writes. A SIGHUP moves them to the new
/// file; at a stop the last flush is the last try.
pub static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count a failed event write; the first failure is reported. The text
/// differs from leak_watch's: crs_waf has no metrics for a
/// `write_errors` counter, so [`finish`] says the count.
pub fn write_failed(e: std::io::Error) {
    if WRITE_ERRORS.fetch_add(1, Relaxed) == 0 {
        say!("crs_waf: event write failed: {e} (further failures are counted at the stop)");
    }
}

/// Write one event line, newline included, in one write. A line longer
/// than the buffer goes straight to the output, and a write that fails
/// there (a disk that fills up) may leave a part of it: the next line
/// then starts with a newline, so the cut line stays a line of its own.
/// A line still buffered after a failed flush needs none: the next
/// flush goes on with its rest. (leak_watch's `put` lacks this.)
pub fn put<W: Write>(w: &mut BufWriter<Sink<W>>, mut line: String) {
    if w.buffer().is_empty() && w.get_ref().cut {
        line.insert(0, '\n');
    }
    line.push('\n');
    if let Err(e) = w.write_all(line.as_bytes()) {
        write_failed(e);
    }
}

/// The output under the writer's buffer, which notes whether the last
/// byte it took ended a line (see [`put`]). Not in leak_watch's copy.
pub struct Sink<W> {
    out: W,
    /// the output ends inside a line
    cut: bool,
    /// dev and inode of the file it writes to, if [`file_sink`] made it
    file: Option<(u64, u64)>,
}

impl<W> Sink<W> {
    pub fn new(out: W) -> Self {
        Sink {
            out,
            cut: false,
            file: None,
        }
    }
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(b)?;
        if n > 0 {
            self.cut = b[n - 1] != b'\n';
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// The writer thread's output, buffered.
pub type Writer = BufWriter<Sink<Box<dyn Write + Send>>>;

/// The [`Sink`] for `f`, just opened on `path`: cut when the file
/// already ends inside a line, as a failed write leaves it, before a
/// SIGHUP that reopens the same file or in an earlier run. The last byte
/// is read through a second, read-only open of `path` (`f` is
/// write-only), used only if it is the same file. An empty file, and
/// anything but a regular file, end a line. A non-empty file whose last
/// byte cannot be read (a write-only file, say) keeps the cut of `was`,
/// the sink it replaces, when that wrote to the same file, and is cut
/// otherwise: taking a whole file for cut costs at most one empty line
/// before the next record, taking a cut file for whole would merge two.
/// Not in leak_watch's copy.
fn file_sink(
    f: File,
    path: &str,
    was: Option<&Sink<Box<dyn Write + Send>>>,
) -> Sink<Box<dyn Write + Send>> {
    let m = f.metadata().ok();
    let file = m.as_ref().map(|m| (m.dev(), m.ino()));
    let last_cut = |m: &std::fs::Metadata| {
        let r = File::open(path).ok()?;
        let rm = r.metadata().ok()?;
        if (rm.dev(), rm.ino()) != (m.dev(), m.ino()) {
            return None;
        }
        let mut b = [0u8];
        (r.read_at(&mut b, m.len() - 1).ok()? == 1).then_some(b[0] != b'\n')
    };
    let cut = match m.filter(|m| m.is_file() && m.len() > 0) {
        None => false,
        Some(m) => last_cut(&m).unwrap_or_else(|| match was {
            Some(w) if w.file.is_some() && w.file == file => w.cut,
            _ => true,
        }),
    };
    Sink {
        out: Box::new(f),
        cut,
        file,
    }
}

/// Open `--events` for appending. A file it creates gets mode 0640 (less
/// the umask): events carry client addresses and full URIs. An existing
/// file keeps its mode.
fn open_events(path: &str) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
}

/// Events the writer has handed to the output in a batch it finished
/// (or failed to: see [`WRITE_ERRORS`]).
pub static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// How long a stop waits for the writer, from the first stop signal.
pub const STOP_WAIT: Duration = Duration::from_secs(5);

/// How long after [`STOP_WAIT`] (or after a second stop signal) the
/// watchdog ends the process, whatever main is blocked on.
pub const STOP_MARGIN: Duration = Duration::from_millis(500);

/// The first SIGTERM or SIGINT: when it came, and its name.
pub static STOP: OnceLock<(Instant, &'static str)> = OnceLock::new();

/// Set by a second SIGTERM or SIGINT: stop waiting for the writer.
pub static HURRY: AtomicBool = AtomicBool::new(false);

/// Set on SIGHUP: the writer reopens --events.
pub static REOPEN: AtomicBool = AtomicBool::new(false);

/// How often the idle writer looks at [`REOPEN`].
pub const WRITER_TICK: Duration = Duration::from_millis(100);

/// The most event lines the writer takes from the queue before it
/// flushes and looks at [`REOPEN`]: a queue that never runs empty still
/// lets a rotation through.
pub const WRITER_BATCH: u64 = 256;

/// Handle SIGTERM, SIGINT and SIGHUP from now on, on a thread of their
/// own; called before anything slow, so a rotation or a stop during
/// startup does not kill the agent (SIGHUP's default action would).
/// SIGHUP sets [`REOPEN`]. The first SIGTERM or SIGINT sets [`STOP`]
/// and wakes `stop`; a later one sets [`HURRY`]. The thread writes
/// nothing, so a stuck stderr cannot hold it, and it is the stop's
/// watchdog: it exits 1 [`STOP_WAIT`] plus [`STOP_MARGIN`] after the
/// first stop signal, or [`STOP_MARGIN`] after a second one.
pub fn handle_signals(stop: Arc<Notify>) {
    async fn until(t: Option<tokio::time::Instant>) {
        match t {
            Some(t) => tokio::time::sleep_until(t).await,
            None => std::future::pending().await,
        }
    }
    let (ok_tx, ok_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => return drop(ok_tx.send(Err(e))),
        };
        rt.block_on(async move {
            let (mut term, mut int, mut hup) = match (|| {
                Ok((
                    signal(SignalKind::terminate())?,
                    signal(SignalKind::interrupt())?,
                    signal(SignalKind::hangup())?,
                ))
            })() {
                Ok(s) => {
                    let _ = ok_tx.send(Ok(()));
                    s
                }
                Err(e) => return drop(ok_tx.send(Err(e))),
            };
            let mut exit_at = None;
            loop {
                let name = tokio::select! {
                    _ = hup.recv() => {
                        REOPEN.store(true, Relaxed);
                        continue;
                    }
                    _ = term.recv() => "SIGTERM",
                    _ = int.recv() => "SIGINT",
                    _ = until(exit_at) => std::process::exit(1),
                };
                let now = tokio::time::Instant::now();
                if STOP.set((now.into_std(), name)).is_ok() {
                    exit_at = Some(now + STOP_WAIT + STOP_MARGIN);
                    stop.notify_one();
                } else {
                    HURRY.store(true, Relaxed);
                    exit_at = exit_at.min(Some(now + STOP_MARGIN));
                }
            }
        })
    });
    match ok_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => fail(&format!("signals: {e}")),
        Err(_) => fail("signals: the signal thread ended"),
    }
}

/// After the first SIGTERM or SIGINT: wait for the writer until
/// [`STOP_WAIT`] after the signal, or a second one. False: it did not
/// finish.
pub fn wait_for_writer(writer: &std::thread::JoinHandle<()>) -> bool {
    let since = STOP.get().map_or_else(Instant::now, |s| s.0);
    while !writer.is_finished() {
        if HURRY.load(Relaxed) || since.elapsed() >= STOP_WAIT {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// SIGHUP: go on in a fresh open of `path` (a rotation renamed the old
/// file), after writing to the old file what it still has buffered. If
/// that flush fails (a full disk, a file at its size cap), the failure
/// counts in [`WRITE_ERRORS`] and the bytes it left go to the new file
/// instead, ahead of the next event: the old fd is closed either way,
/// so a deleted or full old file cannot hold the agent. A `path` that
/// still names the old file (no rotation) keeps a line cut there apart
/// from the next one, also when the file is write-only ([`file_sink`]);
/// carried bytes go on with that line. A new file left cut gets a line
/// break before them.
/// If the open fails, keep writing to the old file, buffered bytes
/// included; the next SIGHUP tries again.
pub fn reopen(w: &mut Writer, path: &str) {
    let f = match open_events(path) {
        Ok(f) => f,
        Err(e) => {
            say!("crs_waf: reopen {path}: {e}; still writing to the old file");
            return;
        }
    };
    let flushed = w.flush();
    let new = file_sink(f, path, Some(w.get_ref()));
    // carried bytes go on with the old file's line only in that file
    let was = w.get_ref().file;
    let apart: &[u8] = if new.cut && !(was.is_some() && was == new.file) {
        b"\n"
    } else {
        b""
    };
    let old = std::mem::replace(w, BufWriter::new(new));
    if let Err(e) = flushed {
        write_failed(e);
        say!("crs_waf: reopen {path}: the old file's buffered events did not flush; writing them to the new file");
        // into_parts: dropping the old BufWriter would try its file once
        // more, uncounted
        let left = old.into_parts().1.unwrap_or_else(|p| p.into_inner());
        if let Err(e) = w
            .write_all(apart)
            .and_then(|()| w.write_all(&left))
            .and_then(|()| w.flush())
        {
            write_failed(e);
        }
    }
}

/// An I/O or runtime failure: exit 1.
pub fn fail(msg: &str) -> ! {
    say!("crs_waf: {msg}");
    std::process::exit(1);
}

/// Where the writer writes: `--events` opened, or stdout for `-`.
pub struct Output {
    out: Sink<Box<dyn Write + Send>>,
    /// the path a SIGHUP reopens; None for stdout
    path: Option<String>,
}

/// Open `--events` as a start does: `-` is stdout (never reopened),
/// anything else a file opened for appending (see [`open_events`]). The
/// error is the line to fail the start with: `PATH: reason`.
pub fn open(path: &str) -> Result<Output, String> {
    if path == "-" {
        return Ok(Output {
            out: Sink::new(Box::new(std::io::stdout())),
            path: None,
        });
    }
    match open_events(path) {
        Ok(f) => Ok(Output {
            out: file_sink(f, path, None),
            path: Some(path.to_string()),
        }),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// The counts a stop needs: records handed to [`Events::send`] and the
/// ones it dropped.
#[derive(Default)]
pub struct Counts {
    /// every record handed to `send`, dropped ones included
    queued: AtomicU64,
    /// records not queued: the queue was full or the writer gone
    dropped: AtomicU64,
}

impl Counts {
    pub fn queued(&self) -> u64 {
        self.queued.load(Relaxed)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }

    /// Records possibly lost once the writer handed `written` lines to
    /// the output: queued, less dropped, less written (never below 0).
    pub fn lost_of(&self, written: u64) -> u64 {
        self.queued()
            .saturating_sub(self.dropped())
            .saturating_sub(written)
    }

    /// [`Counts::lost_of`] what the writer has written so far.
    pub fn lost(&self) -> u64 {
        self.lost_of(WRITTEN.load(Relaxed))
    }
}

/// The sending end of the event queue: held by the handler only, and
/// not `Clone`, so that dropping the handler (with the runtime) ends the
/// writer once it drained the queue. Anything else that needs the
/// counts takes [`Events::counts`].
pub struct Events {
    tx: SyncSender<String>,
    counts: Arc<Counts>,
}

impl Events {
    /// Queue one finished line; never waits. A full queue or a gone
    /// writer drops it, counted.
    pub fn send(&self, line: String) {
        self.counts.queued.fetch_add(1, Relaxed);
        if self.tx.try_send(line).is_err() {
            self.counts.dropped.fetch_add(1, Relaxed);
        }
    }

    pub fn counts(&self) -> Arc<Counts> {
        self.counts.clone()
    }
}

/// The event queue: [`EVENT_QUEUE`] lines.
pub fn channel() -> (Events, Receiver<String>) {
    let (tx, rx) = sync_channel::<String>(EVENT_QUEUE);
    let counts = Arc::new(Counts::default());
    (Events { tx, counts }, rx)
}

/// The writer thread: takes lines from `rx` until every sender is gone
/// and the queue is drained, writes them to `out` in batches and
/// reopens its path on [`REOPEN`].
pub fn start_writer(rx: Receiver<String>, out: Output) -> std::thread::JoinHandle<()> {
    let Output { out, path } = out;
    std::thread::spawn(move || {
        let mut w: Writer = BufWriter::new(out);
        loop {
            match rx.recv_timeout(WRITER_TICK) {
                Ok(line) => {
                    put(&mut w, line);
                    let mut n = 1;
                    while n < WRITER_BATCH {
                        let Ok(more) = rx.try_recv() else { break };
                        put(&mut w, more);
                        n += 1;
                    }
                    if let Err(e) = w.flush() {
                        write_failed(e);
                    }
                    WRITTEN.fetch_add(n, Relaxed);
                }
                Err(RecvTimeoutError::Timeout) => {}
                // every sender is gone: the queue is drained and flushed
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if REOPEN.swap(false, Relaxed) {
                if let Some(p) = &path {
                    reopen(&mut w, p);
                }
            }
        }
        // the last try for bytes an earlier flush left buffered, counted
        // like any other; into_parts then drops them, where dropping the
        // BufWriter would try once more uncounted
        if let Err(e) = w.flush() {
            write_failed(e);
        }
        drop(w.into_parts());
    })
}

/// The end of a stop, once the runtime (and with it the handler that
/// held the [`Events`]) is dropped: wait for the writer (see
/// [`wait_for_writer`]); say how many records were dropped and how many
/// writes failed, if any (crs_waf has no metrics to show them while it
/// runs, unlike leak_watch); if the writer did not finish, exit 1 with
/// one line that counts the records possibly lost, or, with none, says
/// the writer did not finish in time.
pub fn finish(writer: std::thread::JoinHandle<()>, counts: &Counts) {
    let finished = wait_for_writer(&writer);
    if finished && writer.join().is_err() {
        fail("the event writer panicked");
    }
    let dropped = counts.dropped();
    if dropped > 0 {
        say!("crs_waf: {dropped} events dropped: the queue was full or the writer gone");
    }
    let failed = WRITE_ERRORS.load(Relaxed);
    if failed > 0 {
        say!("crs_waf: {failed} event writes failed");
    }
    if !finished {
        // records possibly lost: the ones still queued, plus the
        // writer's unfinished batch (some of which may have reached
        // the output)
        let lost = counts.lost();
        if lost > 0 {
            say!("crs_waf: the event writer did not finish; at most {lost} events lost");
        } else {
            // stuck with nothing queued (in a SIGHUP reopen, say)
            say!("crs_waf: the event writer did not finish in time");
        }
        std::process::exit(1);
    }
}

/// Seconds since the epoch.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The host's name, the records' `server_id`; None when unreadable or
/// empty. Read once, at startup.
pub fn hostname() -> Option<String> {
    let s = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// `t` (seconds since the epoch) in local time, as ModSecurity writes
/// `time_stamp`: see [`ctime_of`].
pub fn time_stamp(t: i64) -> String {
    // SAFETY: an all-zero `tm` is valid (a null `tm_zone` included)
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let tt = t as libc::time_t;
    // SAFETY: both pointers are to locals; on failure `tm` stays zeroed
    unsafe { libc::localtime_r(&tt, &mut tm) };
    ctime_of(&tm)
}

/// `tm` in ctime's form, `%a %b %e %H:%M:%S %Y`: `Tue Dec 15 13:27:25 2026`.
pub fn ctime_of(tm: &libc::tm) -> String {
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
pub fn line_seps_escaped(s: String) -> String {
    if !s.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return s;
    }
    s.replace('\u{85}', "\\u0085")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// `r` as one JSON line, no larger in memory than its length: it may
/// wait in the writer's queue.
pub fn json_line<T: Serialize>(r: &T) -> String {
    let s = serde_json::to_string(r).expect("into a String");
    let mut s = line_seps_escaped(s);
    s.shrink_to_fit();
    s
}

/// A header object: name → value, in the order of first occurrence,
/// with that occurrence's spelling. Names are grouped ASCII
/// case-insensitively; a repeated name's values are joined with ", "
/// (`cookie`: "; ").
#[derive(Default)]
pub struct Headers<'a>(Vec<(Cow<'a, str>, Cow<'a, str>)>);

impl<'a> Headers<'a> {
    /// Linear in the entries: a client sends as many names as fit in
    /// the frame, and the grouping runs inline on the verdict path.
    pub fn of(entries: impl Iterator<Item = (&'a str, &'a str)>) -> Headers<'a> {
        let mut h = Headers::default();
        // ASCII-lowercased name → its entry in `h.0`
        let mut at: HashMap<Cow<'a, str>, usize> = HashMap::new();
        for (k, v) in entries {
            let (name, v) = (Cow::Borrowed(k), Cow::Borrowed(v));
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

    /// The headers of an `xngin_rs::Request` (a map: the wire order is
    /// gone), names sorted, so the same request always gives the same
    /// text; a name's values keep their order, joined as in [`of`].
    /// Names are taken as they are: nginx sends them lower-cased (SPEC
    /// §4.1, §4.5).
    ///
    /// [`of`]: Headers::of
    pub fn of_map(m: &'a HashMap<String, Vec<String>>) -> Headers<'a> {
        let mut names: Vec<&'a String> = m.keys().filter(|k| !m[*k].is_empty()).collect();
        names.sort_unstable();
        let join = |k: &str, vs: &'a [String]| match vs {
            [v] => Cow::Borrowed(v.as_str()),
            _ => Cow::Owned(vs.join(if k == "cookie" { "; " } else { ", " })),
        };
        Headers(
            names
                .into_iter()
                .map(|k| (Cow::Borrowed(k.as_str()), join(k, &m[k])))
                .collect(),
        )
    }

    /// `v` under `name`, unless a header of that name is there already.
    fn add_missing(&mut self, name: &'static str, v: Cow<'a, str>) {
        if !self.0.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            self.0.push((name.into(), v));
        }
    }

    pub fn is_empty(&self) -> bool {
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

// --- the records ---------------------------------------------------------

/// `producer.modsecurity`: this agent and its version.
const PRODUCER: &str = concat!("crs_waf ", env!("CARGO_PKG_VERSION"));

/// The most bytes of a rule's `msg`, its `logdata` and a matched value a
/// record keeps; see [`capped`].
pub const TEXT_CAP: usize = 512;

/// `s` cut at [`TEXT_CAP`] bytes, back to a UTF-8 boundary, and marked
/// as ModSecurity marks a cut (`limitTo`): ` (N characters omitted)`,
/// N counting the bytes left out.
pub fn capped(s: &str) -> Cow<'_, str> {
    if s.len() <= TEXT_CAP {
        return Cow::Borrowed(s);
    }
    let mut cut = TEXT_CAP;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    Cow::Owned(format!(
        "{} ({} characters omitted)",
        &s[..cut],
        s.len() - cut
    ))
}

/// Which stream a record is of.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// `http-request`: phases 1 and 2.
    Request,
    /// `http-response`: phases 3 and 4, after a replay of 1 and 2.
    Response,
}

/// Where a decision is made: what the records of a stream share.
#[derive(Clone, Copy)]
pub struct At<'a> {
    pub req: &'a Request,
    pub stream: Stream,
    pub profile: &'a str,
    pub waf: &'a ModSecurity,
    /// The record's messages are `tx.messages()[skip..]`: on a response,
    /// the count after the request replay.
    pub skip: usize,
    /// `tx.matched_rules().len()` after the request replay: on a
    /// response, no record unless a rule matched past it (or a deny).
    pub skip_rules: usize,
}

impl<'a> At<'a> {
    /// Nothing to skip: every message is the record's.
    pub fn new(req: &'a Request, stream: Stream, profile: &'a str, waf: &'a ModSecurity) -> At<'a> {
        At {
            req,
            stream,
            profile,
            waf,
            skip: 0,
            skip_rules: 0,
        }
    }
}

/// What one decision point saw: the input of its record.
pub struct Seen<'a> {
    pub at: At<'a>,
    pub tx: &'a Transaction,
    /// The verdict this decision answers.
    pub verdict: &'a Verdict,
    /// The phase of the rule intervention that denied.
    pub phase: Option<u8>,
    /// crs_waf's own deny reason (a truncated head or body; with
    /// `--decode-request-body` a request body that decodes past
    /// `--max-decoded` or does not decode; an undecodable response
    /// body); on an allow, the own deny the engine mode waived.
    pub reason: Option<&'a str>,
}

/// The anomaly score a decision reports, in its verdict and its record.
/// CRS v4 fills `TX:anomaly_score` only in phase 5, which crs_waf does
/// not run; what its blocking checks compare is
/// `TX:blocking_inbound_anomaly_score` (REQUEST-949, phases 1 and 2) and
/// `TX:blocking_outbound_anomaly_score` (RESPONSE-959, phases 3 and 4).
/// A rule intervention takes the one of its `phase` (a response whose
/// request replay denied: the inbound one); anything else the one of
/// its stream. A rule set without it: `TX:anomaly_score`.
pub fn score_of(tx: &Transaction, phase: Option<u8>, stream: Stream) -> i64 {
    let inbound = phase.map_or(stream == Stream::Request, |p| p <= 2);
    let name = if inbound {
        "blocking_inbound_anomaly_score"
    } else {
        "blocking_outbound_anomaly_score"
    };
    tx.tx()
        .values(name)
        .first()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| i64::from(tx.anomaly_score()))
}

/// Whether ModSecurity v3 keeps a transaction in its audit log
/// (`AuditLog::saveIfRelevant`): `ctl:auditEngine` decides when a rule
/// set it, else crs_waf's `RelevantOnly`. Off: never. On: always.
/// RelevantOnly: a `flagged` transaction — denied (standing in for v3's
/// relevant status codes, which the library cannot read), or allowed
/// with an own deny that DetectionOnly waived (a crs_waf extension) —
/// or one with a message not marked `noauditlog`.
pub fn relevant(mode: Option<AuditEngineMode>, flagged: bool, messages: &[RuleMessage]) -> bool {
    match mode.unwrap_or(AuditEngineMode::RelevantOnly) {
        AuditEngineMode::Off => false,
        AuditEngineMode::On => true,
        AuditEngineMode::RelevantOnly => flagged || messages.iter().any(|m| !m.no_audit_log),
    }
}

/// The event log of a CrsWaf: the queue's sending end and the
/// `server_id` of its records.
pub struct Audit {
    events: Events,
    server_id: Option<String>,
}

impl Audit {
    /// `server_id`: the host's name, read once ([`hostname`]).
    pub fn new(events: Events, server_id: Option<String>) -> Audit {
        Audit { events, server_id }
    }

    pub fn counts(&self) -> Arc<Counts> {
        self.events.counts()
    }

    /// Queue the record of `s` if it is relevant (see [`relevant`]);
    /// never waits.
    pub fn offer(&self, s: &Seen<'_>) {
        let all = s.tx.messages();
        let messages = all.get(s.at.skip..).unwrap_or_default();
        let denied = s.verdict.action != "allow";
        // an allow with an own deny reason: DetectionOnly waived it (Off
        // ran nothing, as in v3: no record)
        let flagged = denied
            || (s.reason.is_some() && s.tx.engine_mode() != RuleEngineMode::Off);
        // a response record says what phases 3 and 4 did
        if s.at.stream == Stream::Response
            && !flagged
            && messages.is_empty()
            && s.tx.matched_rules().len() <= s.at.skip_rules
        {
            return;
        }
        if !relevant(s.tx.audit_engine_override(), flagged, messages) {
            return;
        }
        let r = record(s, messages, denied, self.server_id.as_deref());
        self.events.send(json_line(&r));
    }
}

/// A non-empty `Str` field of the NOTIFY.
fn str_of<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.get(name).filter(|s| !s.is_empty())
}

/// A `UINT` field of the NOTIFY.
fn uint_of(req: &Request, name: &str) -> Option<u64> {
    match req.fields.get(name) {
        Some(Value::Uint(u)) => Some(*u),
        _ => None,
    }
}

/// The `Str` entries of a KVL field, in wire order.
fn kvl_of<'a>(req: &'a Request, name: &str) -> impl Iterator<Item = (&'a str, &'a str)> {
    let pairs = match req.fields.get(name) {
        Some(Value::Kvl(p)) => p.as_slice(),
        _ => &[],
    };
    pairs.iter().filter_map(|(k, v)| match v {
        Value::Str(s) => Some((k.as_str(), s.as_str())),
        _ => None,
    })
}

/// A response's headers, names sorted, then Content-Type and
/// Content-Length from their own NOTIFY fields (nginx keeps both outside
/// its header list) where `headers` lacks them, as leak_watch's record.
fn res_headers(req: &Request) -> Headers<'_> {
    let mut h = Headers::of_map(&req.headers);
    if let Some(ct) = req.get("content-type") {
        h.add_missing("Content-Type", Cow::Borrowed(ct));
    }
    if let Some(n) = uint_of(req, "content-length") {
        h.add_missing("Content-Length", n.to_string().into());
    }
    h
}

/// The record of `s`, made now; `messages` are its messages in scope.
fn record<'a>(
    s: &Seen<'a>,
    messages: &'a [RuleMessage],
    denied: bool,
    server_id: Option<&'a str>,
) -> Record<'a> {
    let (req, tx) = (s.at.req, s.tx);
    let response = s.at.stream == Stream::Response;
    // a tap's (async) verdict is never enforced
    let enforced = denied && !req.async_mode;
    // what the client got
    let http_code = if enforced {
        s.verdict.status.map_or(0, i64::from)
    } else if response {
        uint_of(req, "status").map_or(0, |u| u as i64)
    } else {
        0
    };
    let matched = tx.matched_data();
    Record {
        transaction: Txn {
            client_ip: req.get_ip("src-ip"),
            time_stamp: time_stamp(now()),
            server_id,
            client_port: uint_of(req, "src-port"),
            host_ip: req.get_ip("dst-ip"),
            host_port: uint_of(req, "dst-port"),
            unique_id: str_of(req, "request-id")
                .map_or_else(|| Cow::Owned(tx.unique_id().to_string()), Cow::Borrowed),
            is_interrupted: enforced,
            request: ReqPart {
                // what the rules saw when the NOTIFY has none
                method: req.get("method").unwrap_or("GET"),
                http_version: str_of(req, "http-version"),
                hostname: str_of(req, "host").or_else(|| {
                    kvl_of(req, "req-headers")
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v)
                        .filter(|v| !v.is_empty())
                }),
                uri: req.get("uri").unwrap_or("/"),
                headers: if response {
                    Headers::of(kvl_of(req, "req-headers"))
                } else {
                    Headers::of_map(&req.headers)
                },
            },
            response: ResPart {
                http_code,
                headers: if response {
                    res_headers(req)
                } else {
                    Headers::default()
                },
            },
            producer: Producer {
                modsecurity: PRODUCER,
                connector: "xngin",
                secrules_engine: match tx.engine_mode() {
                    RuleEngineMode::On => "On",
                    RuleEngineMode::DetectionOnly => "DetectionOnly",
                    RuleEngineMode::Off => "Off",
                },
                components: s.at.waf.ruleset().components(),
            },
            messages: messages.iter().map(|m| message(m, matched)).collect(),
            crs_waf: CrsWafPart {
                profile: s.at.profile,
                stream: if response { "response" } else { "request" },
                score: score_of(tx, s.phase, s.at.stream),
                phase: s.phase,
                reason: s.reason,
            },
        },
    }
}

/// A non-empty text, capped.
fn text(s: Option<&str>) -> Option<Cow<'_, str>> {
    s.filter(|s| !s.is_empty()).map(capped)
}

/// The `messages` entry of `m`; its `match` from the first entry of
/// `matched` with the same rule id.
fn message<'a>(m: &'a RuleMessage, matched: &'a [MatchedData]) -> Message<'a> {
    let hit = m
        .rule_id
        .as_ref()
        .and_then(|id| matched.iter().find(|d| d.rule_id.as_ref() == Some(id)));
    Message {
        message: text(m.msg.as_deref()),
        details: Details {
            matched: hit.map(|d| {
                format!(
                    "Matched variable `{}' (Value: `{}')",
                    capped(&d.variable),
                    capped(&d.value)
                )
            }),
            rule_id: m.rule_id.as_deref().filter(|s| !s.is_empty()),
            rev: m.rev.as_deref().filter(|s| !s.is_empty()),
            ver: m.ver.as_deref().filter(|s| !s.is_empty()),
            tags: &m.tags,
            data: text(m.data.as_deref()),
            severity: m.severity.map(|n| n.to_string()),
            maturity: m.maturity.map(|n| n.to_string()),
            accuracy: m.accuracy.map(|n| n.to_string()),
        },
    }
}

/// One record, in the shape of a ModSecurity v3 JSON audit-log record
/// (`Transaction::toJSON`). A field crs_waf cannot know is left out,
/// never written empty; keys come in declaration order.
#[derive(Serialize)]
struct Record<'a> {
    transaction: Txn<'a>,
}

#[derive(Serialize)]
struct Txn<'a> {
    /// absent for a unix-socket client
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<IpAddr>,
    /// the decision's local time, ctime's form
    time_stamp: String,
    /// the agent's hostname
    #[serde(skip_serializing_if = "Option::is_none")]
    server_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_port: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_port: Option<u64>,
    /// `request-id` (joins a request's two records), else the library's
    unique_id: Cow<'a, str>,
    is_interrupted: bool,
    request: ReqPart<'a>,
    response: ResPart<'a>,
    producer: Producer<'a>,
    messages: Vec<Message<'a>>,
    crs_waf: CrsWafPart<'a>,
}

#[derive(Serialize)]
struct ReqPart<'a> {
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<&'a str>,
    uri: &'a str,
    /// a request record: `headers`, names sorted; a response record:
    /// `req-headers`, in wire order
    #[serde(skip_serializing_if = "Headers::is_empty")]
    headers: Headers<'a>,
}

#[derive(Serialize)]
struct ResPart<'a> {
    /// a deny's status; else a response's `status`, or 0 on a request
    http_code: i64,
    /// a response record's `headers`, names sorted, then Content-Type
    /// and Content-Length from their own fields
    #[serde(skip_serializing_if = "Headers::is_empty")]
    headers: Headers<'a>,
}

#[derive(Serialize)]
struct Producer<'a> {
    modsecurity: &'static str,
    connector: &'static str,
    secrules_engine: &'static str,
    /// `SecComponentSignature`s
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    components: &'a [String],
}

#[derive(Serialize)]
struct Message<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<Cow<'a, str>>,
    details: Details<'a>,
}

#[derive(Serialize)]
struct Details<'a> {
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    matched: Option<String>,
    #[serde(rename = "ruleId", skip_serializing_if = "Option::is_none")]
    rule_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rev: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ver: Option<&'a str>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    tags: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Cow<'a, str>>,
    /// numbers as strings, as v3 writes them
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maturity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accuracy: Option<String>,
}

/// What a ModSecurity record has no place for.
#[derive(Serialize)]
struct CrsWafPart<'a> {
    profile: &'a str,
    stream: &'static str,
    /// what the verdict carries: [`score_of`] (an own deny's verdict
    /// has none)
    score: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    phase: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}
