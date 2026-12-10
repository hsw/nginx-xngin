//! leak_watch: an xngin agent that watches response bodies for data
//! leaks (SQL errors, stack traces, secrets), like the CRS "data
//! leakages" response rules, in monitoring mode.
//!
//!   leak_watch --listen unix:/run/leak_watch.sock --pm-file phrases.txt \
//!              [--pm-icase] [--events PATH|-] [--max-decoded N] \
//!              [--metrics-listen IP:PORT] [--threads N] [--tap-max N]
//!   leak_watch --listen ADDR --re-file regexes.txt [--re-icase] \
//!              [--re-window N] [...]
//!
//! Defaults: see `usage`. A bad command line or list exits with status
//! 2; failing to open --events, bind --metrics-listen, start the
//! runtime or listen, with 1.
//! SIGTERM or SIGINT: stop listening, write the queued events and exit
//! 0; if the writer is not done 5 s after the signal (or on a second
//! signal), exit 1 with one warning line: it counts the events
//! possibly lost when there are any, and only says the writer did not
//! finish in time when there are none.
//! SIGHUP: reopen --events (after a rotation renamed it). All three are
//! handled from the start, before the lists load.
//!
//! nginx copies response bodies to the agent with `xngin_response
//! async` (a tap: the client never waits for the agent). Each body is
//! decoded per Content-Encoding and searched as its BODY frames arrive,
//! for any phrase of --pm-file or any regex of --re-file (see
//! `phrases.rs`). The first hit writes one JSON line to --events
//! (stdout by default) and stops the tap. The agent always answers
//! allow.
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
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;
use xngin_rs::{Server, ServerStats};

use phrases::ListOpts;
use watch::{CountersHandle, Watch};

/// `eprintln!` that ignores a failed write: with stderr gone (a closed
/// pipe) a diagnostic is lost, but the event writer thread keeps
/// running instead of panicking.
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

/// Event lines queued for the writer thread; more are dropped.
const EVENT_QUEUE: usize = 16 * 1024;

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
/// SIGHUP sets [`REOPEN`]. The first SIGTERM or SIGINT sets [`STOP`] and
/// wakes `stop`; a later one sets [`HURRY`]. The thread writes nothing,
/// so a stuck stderr cannot hold it, and it is the stop's watchdog: it
/// exits 1 [`STOP_WAIT`] plus [`STOP_MARGIN`] after the first stop
/// signal, or [`STOP_MARGIN`] after a second one.
fn handle_signals(stop: Arc<Notify>) {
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
         \x20      [--metrics-listen IP:PORT] [--threads {}] [--tap-max N]",
        phrases::RE_WINDOW,
        DEFAULT_MAX_DECODED,
        DEFAULT_THREADS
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
}

fn parse_args(args: &[String]) -> Opts {
    let (mut listen, mut pm_file, mut re_file, mut re_window) = (None, None, None, None);
    let (mut pm_icase, mut re_icase) = (false, false);
    let mut events = "-".to_string();
    let (mut max_decoded, mut threads) = (DEFAULT_MAX_DECODED, DEFAULT_THREADS);
    let (mut tap_max, mut metrics_listen) = (None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage()).clone();
        match flag.as_str() {
            "--pm-icase" => pm_icase = true,
            "--re-icase" => re_icase = true,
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
    }
}

/// Serve `/metrics` on `l` from a thread of its own; returns the
/// address it serves on.
fn start_metrics(
    l: TcpListener,
    pats: Vec<String>,
    counts: CountersHandle,
    server: Arc<ServerStats>,
) -> SocketAddr {
    let at = l
        .local_addr()
        .unwrap_or_else(|e| fail(&format!("--metrics-listen: {e}")));
    let hits = metrics::pattern_hits(pats, counts.clone());
    let registry = metrics::registry(metrics::Inputs {
        counters: Box::new(move || counts.counters()),
        server,
        write_errors: Box::new(|| WRITE_ERRORS.load(Relaxed)),
        pattern_hits: hits,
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
    let stop = Arc::new(Notify::new());
    handle_signals(stop.clone());
    // startup errors exit here, before anything listens
    let m = phrases::load(o.pm_file.as_deref(), o.re_file.as_deref(), &o.lists)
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

    // the list entries, for the pattern hits only
    let metrics_parts = metrics_listener.map(|l| (l, m.patterns().to_vec()));
    let watch = Watch::new(m, o.max_decoded, tx);
    // the metrics need the counters only: a Watch kept here would keep
    // the event queue open, and the writer could never be joined
    let counts = watch.counters_handle();
    let mut srv = Server::new(watch);
    srv.agent_id = "leak-watch/1.0".into();
    srv.max_tap_streams = o.tap_max;
    let metrics_at =
        metrics_parts.map(|(l, pats)| start_metrics(l, pats, counts.clone(), srv.stats()));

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
            "leak_watch: listening on {} ({npat} {kind} patterns){metrics_note}",
            o.listen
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
