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

/// Synthetic HTML of `n` bytes: markup, attributes, URLs and shop text
/// in mixed case, so a list of domain names finds its first letters
/// everywhere, as on a real page.
fn html_page(n: usize) -> Vec<u8> {
    let parts: &[&str] = &[
        "<div class=\"product-card__title\">",
        "</div>\n",
        "<a href=\"https://static.cdnhost.net/img/p/",
        "\" rel=\"noopener\">",
        "</a>",
        "<span class=\"price\">",
        "1 299,00",
        "</span>",
        "Free delivery on orders over 50",
        "Add to Cart",
        "<script type=\"application/ld+json\">{\"@context\":\"https://schema.org\",\"@type\":\"Product\"}</script>\n",
        "<li class=\"menu-item menu-item--level-2\"><a href=\"/catalog/",
        "smartphones-and-gadgets",
        "Wireless Headphones",
        " data-track=\"click\" data-id=\"",
        "8f3a9c0e",
        "<img loading=\"lazy\" src=\"/media/catalog/product/cache/",
        "\" alt=\"",
        "Kitchen Appliances",
        " &nbsp;",
        "<meta property=\"og:description\" content=\"",
        "Best prices and fast shipping",
        "\">\n",
        ".css?v=20260101",
        "function(e){return e&&e.__esModule?e:{default:e}}",
        "window.dataLayer=window.dataLayer||[];",
    ];
    let mut p = Vec::new();
    let mut x: u64 = 7;
    while p.len() < n {
        p.extend_from_slice(parts[(lcg(&mut x) >> 40) as usize % parts.len()].as_bytes());
    }
    p.truncate(n);
    p
}

/// `n` made-up domain names, none of them on the page: words of common
/// letters, as real names are. (Random letters bring rare ones, which
/// the automaton's prefilter can skip to; real lists rarely do.)
fn domains(n: usize) -> Vec<String> {
    const WORDS: [&str; 16] = [
        "alpha", "beta", "market", "store", "shop", "trade", "deal", "mall", "outlet", "goods",
        "retail", "supply", "prime", "smart", "home", "north",
    ];
    const TLDS: [&str; 5] = ["com", "net", "org", "io", "de"];
    (0..n)
        .map(|i| {
            let (a, b) = (WORDS[i % 16], WORDS[(i / 16 + i * 7 + 1) % 16]);
            let tld = TLDS[i % 5];
            if i < 256 {
                format!("{a}{b}.{tld}")
            } else {
                format!("{a}{b}{}.{tld}", i / 256)
            }
        })
        .collect()
}

/// The scan alone: one 256 KiB decoded page (the default
/// `--max-decoded`), fed in BODY-sized pieces, no hit. Decoding is not
/// included.
///
///   cargo test --release --test leak_watch_bench -- --ignored --nocapture --exact scan_cost_per_page
#[test]
#[ignore]
fn scan_cost_per_page() {
    let page = html_page(256 * 1024);
    let bounded = |d: &String| format!("(?:^|[^a-z0-9-]){}(?:[^a-z0-9-]|$)", regex::escape(d));
    let re_list = |n: usize| {
        let lines: Vec<String> = domains(n).iter().map(bounded).collect();
        Matcher::re(&lines.join("\n"), true, phrases::RE_WINDOW).unwrap()
    };
    // the first domain, `at` bytes in
    let hit_at = |at: usize| {
        let mut p = page.clone();
        p.splice(at..at, format!(" {} ", domains(1)[0]).bytes());
        p.truncate(page.len());
        p
    };
    // a body of near-matches for a phrase of q's and one z: every
    // position starts a candidate that fails only at the z
    let qs = vec![b'q'; page.len()];
    let near = |len: usize| "q".repeat(len - 1) + "z";
    let mut cases: Vec<(String, Matcher, &[u8], Option<usize>)> = Vec::new();
    for icase in [false, true] {
        for n in [20, 64, 200] {
            if !icase && n != 20 {
                continue;
            }
            let pm = if icase { "pm-icase" } else { "pm" };
            let m = Matcher::pm(&domains(n).join("\n"), icase).unwrap();
            cases.push((format!("{pm}, {n} domains"), m, &page, None));
        }
    }
    cases.push((
        "pm, a 200-byte phrase, near-matches".into(),
        Matcher::pm(&near(200), false).unwrap(),
        &qs,
        None,
    ));
    for len in [16, 64, 65] {
        cases.push((
            format!("pm, 20 domains + a {len}-byte one, near"),
            Matcher::pm(&(domains(20).join("\n") + "\n" + &near(len)), false).unwrap(),
            &qs,
            None,
        ));
    }
    let (early, late) = (hit_at(1024), hit_at(page.len() - 1024));
    for n in [1, 20] {
        cases.push((
            format!("re-icase, {n} bounded domains"),
            re_list(n),
            &page,
            None,
        ));
        cases.push((format!("  hit 1 KiB in"), re_list(n), &early, Some(0)));
        cases.push((
            format!("  hit 1 KiB before the end"),
            re_list(n),
            &late,
            Some(0),
        ));
    }
    // one piece; BODY frames of the default 16 KiB max frame; 4 KiB
    // pieces, as an upstream read through 4k proxy buffers sends them
    let sizes = [("whole", page.len()), ("16k", FRAME), ("4k", 4096)];
    println!("µs per 256 KiB page, by piece size:");
    for (name, m, body, want) in cases {
        let mut row = format!("{name:38}");
        for (label, size) in sizes {
            let scan = || {
                let mut s = m.stream();
                let mut got = None;
                for piece in body.chunks(size) {
                    got = s.feed(&m, std::hint::black_box(piece));
                    if got.is_some() {
                        break;
                    }
                }
                assert_eq!(got, want, "{name}");
            };
            for _ in 0..5 {
                scan();
            }
            let t = Instant::now();
            let mut n = 0;
            while t.elapsed() < Duration::from_millis(500) {
                scan();
                n += 1;
            }
            let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
            row += &format!(" {label} {us:6.0}");
        }
        println!("{row}");
    }
}
