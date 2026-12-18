//! leak_watch: an xngin agent that watches response bodies for data
//! leaks (SQL errors, stack traces, secrets), like the CRS "data
//! leakages" response rules: a monitor by default, optionally a
//! blocker of held responses.
//!
//!   leak_watch --listen unix:/run/leak_watch.sock --pm-file phrases.txt \
//!              [--pm-icase] [--events PATH|-] [--max-decoded N] \
//!              [--metrics-listen IP:PORT] [--threads N] [--tap-max N] \
//!              [--action log|deny] [--deny-status N] [--max-streams N] \
//!              [--context BYTES]
//!   leak_watch --listen ADDR --re-file regexes.txt [--re-icase] \
//!              [--re-window N] [...]
//!   leak_watch --check-config [the flags of a start]
//!
//! Defaults: see `usage`. A bad command line or list exits with status
//! 2; failing to open --events, bind --metrics-listen, start the
//! runtime or listen, with 1.
//! --check-config loads the list and checks --events as a start would,
//! with the same exit statuses, prints one line to stdout and exits 0
//! (see `check_config`).
//! SIGTERM or SIGINT: stop listening, write the queued events and exit
//! 0; if the writer is not done 5 s after the signal (or on a second
//! signal), exit 1 with one warning line: it counts the events
//! possibly lost when there are any, and only says the writer did not
//! finish in time when there are none.
//! SIGHUP: reopen --events (after a rotation renamed it) and reload the
//! list from its file (see `watch::Reloader`): a list that fails to load
//! leaves the old one running. All three are handled from the start,
//! before the lists load.
//!
//! nginx sends response bodies to the agent with `xngin_response
//! async` (a tap: the client never waits for the agent) or
//! `xngin_response on` (held: the client waits for the verdict). Each
//! body is decoded per Content-Encoding and searched as its BODY frames
//! arrive, for any phrase of --pm-file or any regex of --re-file (see
//! `phrases.rs`). The first hit writes one JSON line to --events
//! (stdout by default), in the shape of a ModSecurity v3 JSON audit
//! record, and ends the stream. Requests are allowed at their NOTIFY,
//! unscanned.
//!
//! --context: decoded bytes the event keeps each side of the first
//! match, and the most it keeps of each line's matched bytes (default
//! 4096, at most 65536); 0 writes no body byte to the event.
//!
//! Two sizes, independent of each other:
//! - the engine's `xngin_res_body_max`: raw (still coded) bytes the
//!   engine copies; set in nginx, not here;
//! - --max-decoded: decoded bytes scanned per response (default 256 KiB).
//!
//! --tap-max sets the SDK's tap budget per connection
//! (`Server::max_tap_streams`, default twice `max_streams`, 0 means
//! 1); a tap that finds no slot free is not scanned and counts in
//! `xngin_rs_taps_skipped_total`.
//!
//! --action deny (with --deny-status, default 403) denies a held
//! response that hits, with reason `leak`; the default `log` only
//! writes the event and allows. A tap is never denied. --max-streams
//! sets the `max-streams` the agent advertises (`Server::max_streams`),
//! which bounds the held responses open per connection, and with it
//! the --tap-max default. A held response that finds every connection
//! full is not held: nginx runs its `xngin_fail` policy (a 503 by
//! default); a tap is skipped, unscanned.
//!
//! --metrics-listen serves `GET /metrics` (Prometheus text format) on
//! an IP literal and port, e.g. `127.0.0.1:9464` or `[::1]:9464`: the
//! counters, the SDK's stats and, on Linux, the process's (see
//! `metrics.rs`). Off by default; no auth, so bind it to localhost.
//! It runs on a thread of its own, not on the agent's runtime.

mod metrics;
mod phrases;
mod watch;

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;
use xngin_rs::{Server, ServerStats};

use phrases::{ListKind, ListOpts};
use watch::{Action, CountersHandle, ListHandle, Reload, Reloader, Watch};

/// `eprintln!` that ignores a failed write: with stderr gone (a closed
/// pipe) a diagnostic is lost, but the event writer and list reload
/// threads keep running instead of panicking.
macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// Default --max-decoded: 256 KiB of decoded body per response (the
/// README says how to size it).
const DEFAULT_MAX_DECODED: usize = 256 * 1024;

/// Default --threads: tokio worker threads.
const DEFAULT_THREADS: usize = 2;

/// Default --deny-status.
const DEFAULT_DENY_STATUS: u16 = 403;

/// Event lines queued for the writer thread; more are dropped. A bound
/// on lines, not bytes. An event is a few KiB typically; with the
/// default --context, one full of escaped control bytes matching 16
/// long regexes is ~0.9 MiB with its headers, so a queue of such events
/// ~0.9 GiB, plus the list lines in `messages[].message`, which are not
/// capped.
const EVENT_QUEUE: usize = 1024;

/// Failed event write and flush attempts (disk full, closed pipe, ...):
/// attempts, not lost events, since a failed flush may leave bytes
/// buffered that a later flush writes. A SIGHUP moves them to the new
/// file; at a stop the last flush is the last try.
static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count a failed event write; the first failure is reported.
fn write_failed(e: std::io::Error) {
    if WRITE_ERRORS.fetch_add(1, Relaxed) == 0 {
        say!("leak_watch: event write failed: {e} (further failures counted as write_errors)");
    }
}

/// Write one event line, newline included, in one write: a failed
/// write never leaves half a line for the next event to continue.
fn put(w: &mut impl Write, mut line: String) {
    line.push('\n');
    if let Err(e) = w.write_all(line.as_bytes()) {
        write_failed(e);
    }
}

/// Open `--events` for appending. A file it creates gets mode 0640 (less
/// the umask): events carry client addresses and full URIs. An existing
/// file keeps its mode.
fn open_events(path: &str) -> std::io::Result<std::fs::File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
}

/// Events the writer has handed to the output in a batch it finished
/// (or failed to: see `write_errors`).
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// How long a stop waits for the writer, from the first stop signal.
const STOP_WAIT: Duration = Duration::from_secs(5);

/// How long after [`STOP_WAIT`] (or after a second stop signal) the
/// watchdog ends the process, whatever main is blocked on.
const STOP_MARGIN: Duration = Duration::from_millis(500);

/// The first SIGTERM or SIGINT: when it came, and its name.
static STOP: OnceLock<(Instant, &'static str)> = OnceLock::new();

/// Set by a second SIGTERM or SIGINT: stop waiting for the writer.
static HURRY: AtomicBool = AtomicBool::new(false);

/// Set on SIGHUP: the writer reopens --events.
static REOPEN: AtomicBool = AtomicBool::new(false);

/// How often the idle writer looks at [`REOPEN`].
const WRITER_TICK: Duration = Duration::from_millis(100);

/// The most event lines the writer takes from the queue before it
/// flushes and looks at [`REOPEN`]: a queue that never runs empty still
/// lets a rotation through.
const WRITER_BATCH: u64 = 256;

/// Handle SIGTERM, SIGINT and SIGHUP from now on, on a thread of their
/// own; called before anything slow, so a reload or a stop during
/// startup does not kill the agent (SIGHUP's default action would).
/// SIGHUP sets [`REOPEN`] and asks the list reload thread for a reload
/// through `reload` (one slot: a burst of SIGHUPs is one more reload;
/// one during startup waits for the thread). The first SIGTERM or
/// SIGINT sets [`STOP`] and wakes `stop`; a later one sets [`HURRY`].
/// The thread writes nothing, so a stuck stderr cannot hold it, and it
/// is the stop's watchdog: it exits 1 [`STOP_WAIT`] plus
/// [`STOP_MARGIN`] after the first stop signal, or [`STOP_MARGIN`]
/// after a second one.
fn handle_signals(stop: Arc<Notify>, reload: SyncSender<()>) {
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
                        let _ = reload.try_send(());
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
fn wait_for_writer(writer: &std::thread::JoinHandle<()>) -> bool {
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
/// counts in `write_errors` and the bytes it left go to the new file
/// instead, ahead of the next event: the old fd is closed either way,
/// so a deleted or full old file cannot hold the agent. If the open
/// fails, keep writing to the old file, buffered bytes included; the
/// next SIGHUP tries again.
fn reopen(w: &mut BufWriter<Box<dyn Write + Send>>, path: &str) {
    let f = match open_events(path) {
        Ok(f) => f,
        Err(e) => {
            say!("leak_watch: reopen {path}: {e}; still writing to the old file");
            return;
        }
    };
    let flushed = w.flush();
    let old = std::mem::replace(w, BufWriter::new(Box::new(f)));
    if let Err(e) = flushed {
        write_failed(e);
        say!("leak_watch: reopen {path}: the old file's buffered events did not flush; writing them to the new file");
        // into_parts: dropping the old BufWriter would try its file once
        // more, uncounted
        let left = old.into_parts().1.unwrap_or_else(|p| p.into_inner());
        if let Err(e) = w.write_all(&left).and_then(|()| w.flush()) {
            write_failed(e);
        }
    }
}

/// Taken by a reload from the moment it checks for a stop to take
/// effect until it has said what it did (see
/// [`Reloader::reload_said`]), and by the stop before it exits: a
/// reload that took effect is said before the exit, ahead of the stop's
/// last line.
static SAID: Mutex<()> = Mutex::new(());

/// The list reload thread: one reload per request on `rx`, never on the
/// signal thread (the stop's watchdog), the event writer or a tokio
/// worker, since compiling a large list takes a while. The reloader
/// holds the list handle only, so the thread never keeps the event
/// queue open; it is not joined. Once a stop began, a reload that has
/// not taken effect yet does nothing and says nothing; one that did
/// is said before the exit.
fn reload_lists(rx: Receiver<()>, mut r: Reloader) {
    let stopping = || STOP.get().is_some();
    let spawned = std::thread::Builder::new()
        .name("list-reload".into())
        .spawn(move || {
            for () in rx {
                let path = r.path().to_owned();
                r.reload_said(&stopping, &SAID, |r| say_reload(&path, r));
            }
        });
    if let Err(e) = spawned {
        fail(&format!("list reload thread: {e}"));
    }
}

/// The stderr line for a reload that took effect, if it needs one.
fn say_reload(path: &str, r: &Reload) {
    // a line break in the name would split the line
    let path = path.replace('\n', "\\n").replace('\r', "\\r");
    match r {
        Reload::Unchanged | Reload::Stopping | Reload::NotRegular { first: false } => {}
        Reload::NotRegular { first: true } => {
            say!("leak_watch: reload {path}: not a regular file; list reload needs one")
        }
        Reload::Reverted => say!("leak_watch: {path} is the running list again"),
        Reload::Swapped { n, kind } => {
            let kind = kind.name();
            say!("leak_watch: reloaded {path}: {n} {kind} patterns")
        }
        Reload::Kept { err, n } => {
            let err = watch::one_line(err);
            say!("leak_watch: reload {path}: {err}; keeping the old list ({n} patterns)")
        }
    }
}

/// A bad command line or list: exit 2.
fn die(msg: &str) -> ! {
    say!("leak_watch: {msg}");
    std::process::exit(2);
}

/// An I/O or runtime failure (events file, metrics or agent listen,
/// runtime): exit 1.
fn fail(msg: &str) -> ! {
    say!("leak_watch: {msg}");
    std::process::exit(1);
}

fn usage() -> ! {
    say!(
        "usage: leak_watch --listen ADDR (--pm-file FILE [--pm-icase] |\n\
         \x20                 --re-file FILE [--re-icase] [--re-window {}])\n\
         \x20      [--events PATH|-] [--max-decoded {}]\n\
         \x20      [--metrics-listen IP:PORT] [--threads {}] [--tap-max N]\n\
         \x20      [--action log|deny] [--deny-status {}] [--max-streams {}]\n\
         \x20      [--context {}] [--check-config]",
        phrases::RE_WINDOW,
        DEFAULT_MAX_DECODED,
        DEFAULT_THREADS,
        DEFAULT_DENY_STATUS,
        xngin_rs::DEFAULT_MAX_STREAMS,
        watch::CONTEXT
    );
    std::process::exit(2);
}

/// The value `v` of flag `flag` parsed as a `T`; exits on a malformed
/// value.
fn parsed<T: std::str::FromStr>(flag: &str, v: &str) -> T {
    v.parse()
        .unwrap_or_else(|_| die(&format!("bad {flag}: {v}")))
}

struct Opts {
    listen: String,
    pm_file: Option<String>,
    re_file: Option<String>,
    lists: ListOpts,
    events: String,
    max_decoded: usize,
    metrics_listen: Option<SocketAddr>,
    threads: usize,
    tap_max: Option<u32>,
    action: Action,
    max_streams: Option<u32>,
    context: usize,
    check_config: bool,
}

fn parse_args(args: &[String]) -> Opts {
    let (mut listen, mut pm_file, mut re_file, mut re_window) = (None, None, None, None);
    let (mut pm_icase, mut re_icase) = (false, false);
    let mut check_config = false;
    let mut events = "-".to_string();
    let (mut max_decoded, mut threads) = (DEFAULT_MAX_DECODED, DEFAULT_THREADS);
    let (mut tap_max, mut metrics_listen) = (None, None);
    let (mut max_streams, mut action, mut deny_status) = (None, None, None);
    let mut context = watch::CONTEXT;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage()).clone();
        match flag.as_str() {
            "--pm-icase" => pm_icase = true,
            "--re-icase" => re_icase = true,
            "--check-config" => check_config = true,
            "--listen" => listen = Some(val()),
            "--pm-file" => pm_file = Some(val()),
            "--re-file" => re_file = Some(val()),
            "--re-window" => re_window = Some(parsed(flag, &val())),
            "--events" => events = val(),
            "--max-decoded" => max_decoded = parsed(flag, &val()),
            // an IP literal and a port only: no DNS, no unix socket
            "--metrics-listen" => metrics_listen = Some(parsed(flag, &val())),
            "--threads" => threads = parsed(flag, &val()),
            "--tap-max" => tap_max = Some(parsed(flag, &val())),
            "--max-streams" => max_streams = Some(parsed(flag, &val())),
            "--action" => action = Some(val()),
            "--deny-status" => deny_status = Some(parsed(flag, &val())),
            "--context" => context = watch::context_bytes(&val()).unwrap_or_else(|e| die(&e)),
            _ => usage(),
        }
    }
    // a switch of the other list kind would be silently ignored
    if pm_file.is_some() && (re_icase || re_window.is_some()) {
        die("--re-icase and --re-window go with --re-file, not --pm-file");
    }
    if re_file.is_some() && pm_icase {
        die("--pm-icase goes with --pm-file, not --re-file");
    }
    if re_window.is_some_and(|w| w > phrases::RE_WINDOW_MAX) {
        die(&format!(
            "--re-window is at most {} ({} MiB)",
            phrases::RE_WINDOW_MAX,
            phrases::RE_WINDOW_MAX >> 20
        ));
    }
    if max_decoded == 0 {
        die("--max-decoded must be at least 1");
    }
    if max_streams == Some(0) {
        die("--max-streams must be at least 1");
    }
    let action = match action.as_deref() {
        None | Some("log") if deny_status.is_some() => {
            // a status that would never be sent
            die("--deny-status goes with --action deny")
        }
        None | Some("log") => Action::Log,
        Some("deny") => match deny_status.unwrap_or(DEFAULT_DENY_STATUS) {
            n @ 400..=599 => Action::Deny(n),
            n => die(&format!("--deny-status is 400 to 599, not {n}")),
        },
        Some(a) => die(&format!("bad --action: {a} (log or deny)")),
    };
    Opts {
        listen: listen.unwrap_or_else(|| die("--listen ADDR is required")),
        pm_file,
        re_file,
        lists: ListOpts {
            pm_icase,
            re_icase,
            re_window: re_window.unwrap_or(phrases::RE_WINDOW),
        },
        events,
        max_decoded,
        metrics_listen,
        threads,
        tap_max,
        action,
        max_streams,
        context,
        check_config,
    }
}

/// --check-config: the checks of a start that need no runtime, with
/// its exit statuses, then exit 0 with one line on stdout. Installs no
/// signal handler and creates nothing: the list is loaded and compiled
/// (exit 2 on an error), and --events (unless `-`) is checked by
/// [`check_events`] (exit 1 on an error), which opens an existing path
/// for appending and closes it, except a FIFO, never opened. The listen
/// address is not looked at: the SDK has no parser to check its syntax
/// with, and binding it, even to test it, would disturb a running
/// agent's socket; --metrics-listen likewise (a running agent holds the
/// port, so a bind would fail), its syntax is checked by the parse.
/// Checks run as the user running this, so run it as the service user.
fn check_config(o: &Opts) -> ! {
    let (m, _) = phrases::load(o.pm_file.as_deref(), o.re_file.as_deref(), &o.lists)
        .unwrap_or_else(|e| die(&e));
    let fifo = o.events != "-"
        && check_events(&o.events).unwrap_or_else(|e| fail(&format!("{}: {e}", o.events)));
    let events = if fifo {
        "; events: a FIFO, a start waits for a reader"
    } else {
        ""
    };
    let searcher = match (m.list_kind(), m.is_packed()) {
        (ListKind::Pm, true) => ", packed searcher",
        (ListKind::Pm, false) => ", automaton searcher",
        (ListKind::Re, _) => "",
    };
    // a closed stdout loses the line, not the exit status
    let _ = writeln!(
        std::io::stdout(),
        "leak_watch: config ok: {} {} patterns, window {}{searcher}, context {}{events}",
        m.patterns().len(),
        m.kind(),
        m.kept(),
        o.context
    );
    std::process::exit(0);
}

/// Can a start open `path` for --events? Without creating it, and
/// without waiting. `Ok(true)`: it is a FIFO, which a start waits on
/// for a reader.
/// - a FIFO is not opened (a write end opened and closed would give a
///   reader waiting in its open an end of file): it needs write
///   permission;
/// - any other existing path is opened for appending, non-blocking, and
///   closed (a socket or a device with no driver fails as at start);
/// - a missing one needs a directory to create it in that this user
///   may write and search: the one of the last name in the path, after
///   following a symlink to a missing target as a start's create does
///   (an empty directory part is the current one); a missing path whose
///   last name is `.` or `..` (or a link to one) fails as a start does,
///   since what is missing is a directory on the way;
/// - a path, or the target of such a link, ending in `/` fails as in
///   a start's create (see [`slash_name`]), existing or not.
///
/// A start's open also creates (`O_CREAT`), which this cannot try: the
/// kernel can refuse that for a file it could otherwise open (see
/// `protected_regular` and `protected_fifos` in proc(5)).
fn check_events(path: &str) -> std::io::Result<bool> {
    use std::os::unix::fs::FileTypeExt;
    let path = Path::new(path);
    if let Some(r) = slash_name(path) {
        return r;
    }
    match std::fs::metadata(path) {
        Ok(m) if m.file_type().is_fifo() => {
            access(path, libc::W_OK)?;
            return Ok(true);
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let target = link_target(path)?;
            if let Some(r) = slash_name(&target) {
                return r;
            }
            // `.`, `..` or an empty path: nothing a create can make
            if dot_name(&target) {
                return Err(e);
            }
            let dir = match target.parent() {
                Some(d) if !d.as_os_str().is_empty() => d,
                _ => Path::new("."),
            };
            access(dir, libc::W_OK | libc::X_OK)?;
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map(|_| false)
}

/// The last name in `p`, as written (`Path` drops a trailing `.`), is
/// `.` or `..`, or there is none (an empty path, or `/`): never a name
/// a create makes. Slashes at the end are skipped.
fn dot_name(p: &Path) -> bool {
    let b = p.as_os_str().as_bytes();
    let b = &b[..b.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1)];
    let name = b.rsplit(|&c| c == b'/').next().unwrap_or(b);
    matches!(name, b"" | b"." | b"..")
}

/// A create of a name ending in `/` (`Path` itself ignores the slash)
/// fails with EISDIR, existing or not, once the directory it is in is
/// found, which takes a directory there (ENOTDIR otherwise) and search
/// permission on it only: the error a start's create gives. None for any other name, and for a last name that
/// [`dot_name`] refuses, which a start's open looks up as any other
/// path.
fn slash_name(p: &Path) -> Option<std::io::Result<bool>> {
    if !p.as_os_str().as_bytes().ends_with(b"/") || dot_name(p) {
        return None;
    }
    // `join("")` adds a `/`: the lookup then wants a directory
    let found = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => access(&d.join(""), libc::X_OK),
        _ => access(Path::new("."), libc::X_OK),
    };
    Some(found.and(Err(std::io::Error::from_raw_os_error(libc::EISDIR))))
}

/// Where a create of `path` lands: `path` itself, or the end of its
/// chain of symlinks (a relative target is in the link's directory).
/// Called once an open of `path` found it missing (not ELOOP), so the
/// chain is within the kernel's limit; the count here only bounds the
/// loop.
fn link_target(path: &Path) -> std::io::Result<PathBuf> {
    let mut p = path.to_path_buf();
    // the kernel follows up to 40 links in one lookup, then looks up
    // the name the last one gives
    for _ in 0..=40 {
        match std::fs::read_link(&p) {
            // `join` keeps an absolute target as it is
            Ok(t) => p = p.parent().map_or_else(|| t.clone(), |d| d.join(&t)),
            // not a link (EINVAL), or missing: the name a create makes
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(p),
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::from_raw_os_error(libc::ELOOP))
}

/// access(2): may this user `mode` (`W_OK`, `X_OK`) `path`?
fn access(path: &Path, mode: libc::c_int) -> std::io::Result<()> {
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: a NUL-terminated path; access only reads it
    if unsafe { libc::access(c.as_ptr(), mode) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Serve `/metrics` on `l` from a thread of its own; returns the
/// address it serves on.
fn start_metrics(
    l: TcpListener,
    counts: CountersHandle,
    lists: ListHandle,
    server: Arc<ServerStats>,
) -> SocketAddr {
    let at = l
        .local_addr()
        .unwrap_or_else(|e| fail(&format!("--metrics-listen: {e}")));
    let (l1, l2) = (lists.clone(), lists.clone());
    let registry = metrics::registry(metrics::Inputs {
        counters: Box::new(move || counts.counters()),
        server,
        write_errors: Box::new(|| WRITE_ERRORS.load(Relaxed)),
        reloads: Box::new(move || l1.reload_counts().0),
        reload_errors: Box::new(move || l2.reload_counts().1),
        // the current list's: a reload changes the entries
        pattern_hits: metrics::pattern_hits(lists),
    });
    // not on the runtime: sinks saturate it exactly when the metrics
    // matter; process exit ends the thread
    std::thread::Builder::new()
        .name("metrics".into())
        .spawn(move || metrics::serve(l, registry))
        .unwrap_or_else(|e| fail(&format!("metrics thread: {e}")));
    at
}

fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| {
            a.into_string()
                .unwrap_or_else(|a| die(&format!("argument {a:?} is not valid UTF-8")))
        })
        .collect();
    let o = parse_args(&args);
    if o.check_config {
        check_config(&o);
    }
    let stop = Arc::new(Notify::new());
    // before the signals: a SIGHUP during startup is queued, not lost
    let (reload_tx, reload_rx) = sync_channel::<()>(1);
    handle_signals(stop.clone(), reload_tx);
    // startup errors exit here, before anything listens
    let (m, list_bytes) = phrases::load(o.pm_file.as_deref(), o.re_file.as_deref(), &o.lists)
        .unwrap_or_else(|e| die(&e));
    let npat = m.patterns().len();
    let kind = m.kind();

    // the writer thread: sinks only try_send, never wait on output
    let (tx, rx) = sync_channel::<String>(EVENT_QUEUE);
    let out: Box<dyn Write + Send> = if o.events == "-" {
        Box::new(std::io::stdout())
    } else {
        Box::new(open_events(&o.events).unwrap_or_else(|e| fail(&format!("{}: {e}", o.events))))
    };
    let path = (o.events != "-").then(|| o.events.clone());
    // bound before the agent listens: a bad address exits before nginx
    // can connect
    let metrics_listener = o.metrics_listen.map(|a| {
        TcpListener::bind(a).unwrap_or_else(|e| fail(&format!("--metrics-listen {a}: {e}")))
    });
    let writer = std::thread::spawn(move || {
        let mut w = BufWriter::new(out);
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
    });

    let list_path = o.pm_file.as_ref().or(o.re_file.as_ref());
    let list_path = list_path.expect("load checked it");
    let watch = Watch::new(m, o.max_decoded, tx)
        .with_action(o.action)
        .with_context(o.context)
        .with_list_path(list_path);
    // the metrics and the reload thread need the counters and the list
    // only: a Watch kept here would keep the event queue open, and the
    // writer could never be joined
    let counts = watch.counters_handle();
    let lists = watch.list_handle();
    reload_lists(
        reload_rx,
        Reloader::new(
            lists.clone(),
            list_path.clone(),
            o.lists.clone(),
            list_bytes,
        ),
    );
    let mut srv = Server::new(watch);
    srv.agent_id = "leak-watch/1.0".into();
    srv.max_tap_streams = o.tap_max;
    if let Some(n) = o.max_streams {
        srv.max_streams = n;
    }
    let metrics_at = metrics_listener.map(|l| start_metrics(l, counts.clone(), lists, srv.stats()));

    // a small fixed runtime: the default (a thread per core) mostly
    // burns CPU parking and stealing at this per-stream cost
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(o.threads.max(1))
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(&format!("runtime: {e}")));
    let metrics_note = metrics_at
        .map(|a| format!(", metrics on http://{a}/metrics"))
        .unwrap_or_default();
    rt.block_on(async move {
        say!(
            "leak_watch: listening on {} ({npat} {kind} patterns, action {}){metrics_note}",
            o.listen,
            o.action
        );
        tokio::select! {
            r = srv.listen(&o.listen) => {
                if let Err(e) = r {
                    fail(&format!("{}: {e}", o.listen));
                }
            }
            // a diagnostic that blocks (stderr on a full pipe) is
            // bounded by the signal thread's watchdog
            _ = stop.notified() => say!(
                "leak_watch: {}, stopping",
                STOP.get().map_or("a signal", |s| s.1)
            ),
        }
    });
    // stops accepting and ends every conn and sink (a tap still open
    // counts as aborted); with them go the last event senders
    drop(rt);
    let finished = wait_for_writer(&writer);
    if finished && writer.join().is_err() {
        fail("the event writer panicked");
    }
    // a reload past its last stop check has said what it did once SAID
    // is free; no reload takes effect after that
    drop(SAID.lock().unwrap_or_else(PoisonError::into_inner));
    if !finished {
        // every hit is in: the sinks are gone with the runtime
        let c = counts.counters();
        let queued = c.hits - c.events_dropped;
        // events possibly lost: the ones still queued, plus the
        // writer's unfinished batch (some of which may have reached
        // the output)
        let lost = queued.saturating_sub(WRITTEN.load(Relaxed));
        // the one count /metrics cannot report: the process is ending
        if lost > 0 {
            say!("leak_watch: the event writer did not finish; at most {lost} events lost");
        } else {
            // stuck with nothing queued (in a SIGHUP reopen, say)
            say!("leak_watch: the event writer did not finish in time");
        }
        std::process::exit(1);
    }
}
