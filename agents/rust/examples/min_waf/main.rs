//! min_waf: a minimal monitoring WAF agent for xngin.
//!
//!   min_waf --listen unix:/run/min_waf.sock --pm-file patterns.txt \
//!           [--events PATH|-] [--max-decoded 65536] [--arg PHPSESSID]
//!           [--stats-interval 60] [--threads 2] [--tap-max 65536]
//!
//! R1 (951101): response body (engine tap, `xngin_response async`)
//! decoded per Content-Encoding (gzip/deflate/br/zstd) and searched for
//! any string of --pm-file (ModSecurity @pmFromFile semantics).
//! R2 (1009100): urlencoded/multipart request body has an argument named
//! --arg. Hits go to --events as JSON lines (stdout by default); the
//! agent always answers allow.
//!
//! Async response taps are scanned as BODY frames arrive and the tap
//! is stopped at the first hit.
//!
//! Three sizes, independent of each other:
//! - the engine's `xngin_res_body_max`: raw (still compressed) bytes
//!   the engine taps and sends; set in nginx, not here;
//! - --max-decoded: the decoded window, bytes of decoded body scanned
//!   per response (default 64 KiB; e.g. 1048576 for 1 MiB);
//! - --tap-max: tell min_waf the engine's xngin_res_body_max. Only the
//!   event's `truncated` field reads it, when the tap stopped early (a
//!   hit, the decoded cap): declared length (body-len, else
//!   Content-Length) > --tap-max, or, without one, raw bytes received
//!   >= --tap-max.

mod decode;
mod rules;
mod waf;

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use xngin_rs::Server;

/// failed event writes/flushes (disk full, closed pipe, ...): events
/// were lost
static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count a failed event write; the first failure is reported.
fn write_failed(e: std::io::Error) {
    if WRITE_ERRORS.fetch_add(1, Relaxed) == 0 {
        eprintln!("min_waf: event write failed: {e} (further failures \
                   counted in stats as write_errors)");
    }
}

fn die(msg: &str) -> ! {
    eprintln!("min_waf: {msg}");
    std::process::exit(2);
}

fn usage() -> ! {
    eprintln!(
        "usage: min_waf --listen ADDR --pm-file FILE [--events PATH|-] \\\n\
         \x20      [--max-decoded 65536] [--arg PHPSESSID] \\\n\
         \x20      [--stats-interval 60] [--threads 2] [--tap-max 65536]\n\
         \n\
         \x20 --max-decoded N  decoded window: bytes of decoded body scanned\n\
         \x20                  per response; independent of the engine's\n\
         \x20                  xngin_res_body_max (raw, compressed bytes)\n\
         \x20 --tap-max N      the engine's xngin_res_body_max; only guesses\n\
         \x20                  the event's `truncated` field when the tap\n\
         \x20                  stopped early (declared length > N, or,\n\
         \x20                  without one, raw bytes received >= N);\n\
         \x20                  never limits decoding"
    );
    std::process::exit(2);
}

/// Value of numeric flag `flag`; exits on a malformed number.
fn num<T: std::str::FromStr>(flag: &str, v: &str) -> T {
    v.parse().unwrap_or_else(|_| die(&format!("bad {flag}")))
}

struct Opts {
    listen: String,
    pm_file: String,
    events: String,
    max_decoded: usize,
    arg: String,
    tap_max: usize,
    stats_interval: u64,
    threads: usize,
}

/// Every flag takes a value; anything else is a usage error.
fn parse_args(args: &[String]) -> Opts {
    let (mut listen, mut pm_file) = (None, None);
    let mut o = Opts {
        listen: String::new(),
        pm_file: String::new(),
        events: "-".into(),
        // the decoded window; any size, independent of the tap cap
        max_decoded: 64 * 1024,
        arg: "PHPSESSID".into(),
        tap_max: waf::TAP_MAX,
        stats_interval: 60,
        threads: 2,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let Some(v) = it.next() else { usage() };
        match flag.as_str() {
            "--listen" => listen = Some(v.clone()),
            "--pm-file" => pm_file = Some(v.clone()),
            "--events" => o.events = v.clone(),
            "--max-decoded" => o.max_decoded = num(flag, v),
            "--arg" => o.arg = v.clone(),
            "--tap-max" => o.tap_max = num(flag, v),
            "--stats-interval" => o.stats_interval = num(flag, v),
            "--threads" => o.threads = num(flag, v),
            _ => usage(),
        }
    }
    o.listen = listen.unwrap_or_else(|| die("--listen ADDR is required"));
    o.pm_file = pm_file.unwrap_or_else(|| die("--pm-file FILE is required"));
    o
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_args(&args);
    // a small fixed runtime: the default (one thread per core) mostly
    // burns CPU parking and stealing at this per-stream cost
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(opts.threads.max(1))
        .enable_all()
        .build()
        .unwrap_or_else(|e| die(&format!("runtime: {e}")))
        .block_on(run(opts));
}

async fn run(o: Opts) {
    let Opts { listen, pm_file, events, max_decoded, arg: field, tap_max,
               stats_interval: every, .. } = o;

    let text = std::fs::read_to_string(&pm_file)
        .unwrap_or_else(|e| die(&format!("{pm_file}: {e}")));
    let pm = rules::PmSet::from_text(&text)
        .unwrap_or_else(|e| die(&format!("{pm_file}: {e}")));
    let npat = pm.patterns().len();

    // event writer thread: the handler never blocks on output
    let (tx, rx) = sync_channel::<String>(16 * 1024);
    let out: Box<dyn Write + Send> = if events == "-" {
        Box::new(std::io::stdout())
    } else {
        Box::new(OpenOptions::new().create(true).append(true).open(&events)
            .unwrap_or_else(|e| die(&format!("{events}: {e}"))))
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

    let waf = waf::MinWaf::new(pm, max_decoded, tap_max, field, tx);

    if every > 0 {
        let w = waf.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(every));
            t.tick().await;
            loop {
                t.tick().await;
                eprintln!("min_waf: stats {:?} write_errors={}",
                          w.counters(), WRITE_ERRORS.load(Relaxed));
            }
        });
    }

    eprintln!("min_waf: listening on {listen} ({npat} patterns)");
    let mut srv = Server::new(waf);
    srv.agent_id = "min_waf/0.1".into();
    if let Err(e) = srv.listen(&listen).await {
        die(&format!("{listen}: {e}"));
    }
}
