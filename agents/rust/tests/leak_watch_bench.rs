//! leak_watch cost per tap: CPU per tap of a 32 KiB response through the
//! whole sink path (decode, scan, event), on the calling thread, for a
//! `--pm-file` list (exact case). No nginx, no socket, no NOTIFY
//! parsing: the cost a sink adds to its connection's read loop. Ignored
//! by default; run with the README's build flags:
//!
//!   RUSTFLAGS="-C target-cpu=x86-64-v3 -C llvm-args=-x86-branches-within-32B-boundaries" \
//!       cargo test --release --test leak_watch_bench -- --ignored --nocapture --exact cost_per_tap

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;
#[allow(dead_code)]
#[path = "common/tap.rs"]
mod tap;
#[allow(dead_code)]
#[path = "../examples/leak_watch/watch.rs"]
mod watch;

use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use common::{encode, header, lcg, FRAME, MAX_DECODED};
use phrases::Matcher;
use tap::{drive, Notify, LIST};
use watch::Watch;

#[test]
#[ignore]
fn cost_per_tap() {
    const PAGE: usize = 32 * 1024;
    let mut page = Vec::new();
    let mut x: u64 = 1;
    while page.len() < PAGE {
        page.extend_from_slice(
            ["lorem ", "ipsum ", "order ", "<b>x</b> ", "price 10.50 "]
                [(lcg(&mut x) >> 60) as usize % 5]
                .as_bytes(),
        );
    }
    page.truncate(PAGE);
    // the phrase 1 KiB in: the first frame hits and stops the tap
    let mut hit = page.clone();
    hit.splice(1024..1024 + 11, b"Fatal error".iter().copied());
    let cases: [(&str, &str, &[u8]); 5] = [
        ("plain", "", &page),
        ("gzip", "gzip", &page),
        ("br", "br", &page),
        ("zstd", "zstd", &page),
        ("plain-hit", "", &hit),
    ];
    for (name, enc, p) in cases {
        let (tx, rx) = sync_channel(1);
        let w = Watch::new(Matcher::pm(LIST, false).unwrap(), MAX_DECODED, tx);
        let view = Notify::ce(header(enc)).view();
        let body = encode(enc, p);
        let run = |n: u64| {
            for _ in 0..n {
                drive(&w, &view, std::hint::black_box(&body), FRAME, false);
                while rx.try_recv().is_ok() {}
            }
        };
        run(200);
        let t = Instant::now();
        let mut n = 0;
        while t.elapsed() < Duration::from_millis(1500) {
            run(64);
            n += 64;
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        // each tap took the path its case names
        let c = w.counters();
        let all = n + 200;
        let hits = if name.ends_with("-hit") { all } else { 0 };
        assert_eq!(
            (c.responses, c.hits, c.events_dropped, c.aborted),
            (all, hits, 0, 0),
            "{name}"
        );
        assert_eq!(
            (c.truncated, c.decode_partial, c.decode_error, c.unsupported),
            (0, 0, 0, 0),
            "{name}"
        );
        println!("{name} {us:.2} µs/tap");
    }
}
