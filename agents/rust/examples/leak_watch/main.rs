//! leak_watch: an xngin agent that watches response bodies for data
//! leaks (SQL errors, stack traces, secrets), like the CRS "data
//! leakages" response rules, in monitoring mode.
//!
//!   leak_watch --listen unix:/run/leak_watch.sock --pm-file phrases.txt \
//!              [--pm-icase] [--events PATH|-] [--max-decoded 65536] \
//!              [--stats-interval 60] [--threads 2] [--tap-max N]
//!   leak_watch --listen ADDR --re-file regexes.txt [--re-icase] \
//!              [--re-window 4096] [...]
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
//! - --max-decoded: decoded bytes scanned per response (default 64 KiB).
//!
//! --tap-max sets the SDK's tap budget per connection
//! (`Server::max_tap_streams`, default twice `max_streams`); a tap
//! that finds no slot free is not scanned and counts as
//! `taps_skipped` in the stats line.

mod phrases;
mod watch;

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use xngin_rs::Server;

use phrases::ListOpts;
use watch::Watch;

/// Default --max-decoded: 64 KiB of decoded body per response.
const DEFAULT_MAX_DECODED: usize = 64 * 1024;

/// Event lines queued for the writer thread; more are dropped.
const EVENT_QUEUE: usize = 16 * 1024;

/// Failed event writes or flushes (disk full, closed pipe, ...): events
/// were lost.
static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count a failed event write; the first failure is reported.
fn write_failed(e: std::io::Error) {
    if WRITE_ERRORS.fetch_add(1, Relaxed) == 0 {
        eprintln!("leak_watch: event write failed: {e} (further failures counted as write_errors)");
    }
}

fn die(msg: &str) -> ! {
    eprintln!("leak_watch: {msg}");
    std::process::exit(2);
}

fn usage() -> ! {
    eprintln!(
        "usage: leak_watch --listen ADDR (--pm-file FILE [--pm-icase] |\n\
         \x20                 --re-file FILE [--re-icase] [--re-window 4096])\n\
         \x20      [--events PATH|-] [--max-decoded 65536] [--stats-interval 60]\n\
         \x20      [--threads 2] [--tap-max N]"
    );
    std::process::exit(2);
}

/// Value of numeric flag `flag`; exits on a malformed number.
fn num<T: std::str::FromStr>(flag: &str, v: &str) -> T {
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
    stats_interval: u64,
    threads: usize,
    tap_max: Option<u32>,
}

fn parse_args(args: &[String]) -> Opts {
    let mut listen = None;
    let mut o = Opts {
        listen: String::new(),
        pm_file: None,
        re_file: None,
        lists: ListOpts::default(),
        events: "-".into(),
        max_decoded: DEFAULT_MAX_DECODED,
        stats_interval: 60,
        threads: 2,
        tap_max: None,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        // the switches take no value
        match flag.as_str() {
            "--pm-icase" => {
                o.lists.pm_icase = true;
                continue;
            }
            "--re-icase" => {
                o.lists.re_icase = true;
                continue;
            }
            _ => {}
        }
        let Some(v) = it.next() else { usage() };
        match flag.as_str() {
            "--listen" => listen = Some(v.clone()),
            "--pm-file" => o.pm_file = Some(v.clone()),
            "--re-file" => o.re_file = Some(v.clone()),
            "--re-window" => o.lists.re_window = num(flag, v),
            "--events" => o.events = v.clone(),
            "--max-decoded" => o.max_decoded = num(flag, v),
            "--stats-interval" => o.stats_interval = num(flag, v),
            "--threads" => o.threads = num(flag, v),
            "--tap-max" => o.tap_max = Some(num(flag, v)),
            _ => usage(),
        }
    }
    o.listen = listen.unwrap_or_else(|| die("--listen ADDR is required"));
    o
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let o = parse_args(&args);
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
        let f = OpenOptions::new().create(true).append(true).open(&o.events);
        Box::new(f.unwrap_or_else(|e| die(&format!("{}: {e}", o.events))))
    };
    std::thread::spawn(move || {
        let mut w = BufWriter::new(out);
        while let Ok(line) = rx.recv() {
            if let Err(e) = writeln!(w, "{line}") {
                write_failed(e);
            }
            while let Ok(more) = rx.try_recv() {
                if let Err(e) = writeln!(w, "{more}") {
                    write_failed(e);
                }
            }
            if let Err(e) = w.flush() {
                write_failed(e);
            }
        }
    });

    let watch = Watch::new(m, o.max_decoded, tx);
    let mut srv = Server::new(watch.clone());
    srv.agent_id = "leak_watch/0.1".into();
    srv.max_tap_streams = o.tap_max;
    let stats = srv.stats();

    // a small fixed runtime: the default (a thread per core) mostly
    // burns CPU parking and stealing at this per-stream cost
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(o.threads.max(1))
        .enable_all()
        .build()
        .unwrap_or_else(|e| die(&format!("runtime: {e}")));
    rt.block_on(async move {
        if o.stats_interval > 0 {
            let every = Duration::from_secs(o.stats_interval);
            tokio::spawn(async move {
                let mut t = tokio::time::interval(every);
                t.tick().await;
                loop {
                    t.tick().await;
                    eprintln!(
                        "leak_watch: stats {} taps_skipped={} write_errors={}",
                        watch.counters(),
                        stats.taps_skipped(),
                        WRITE_ERRORS.load(Relaxed)
                    );
                }
            });
        }
        eprintln!(
            "leak_watch: listening on {} ({npat} {kind} patterns)",
            o.listen
        );
        if let Err(e) = srv.listen(&o.listen).await {
            die(&format!("{}: {e}", o.listen));
        }
    });
}
