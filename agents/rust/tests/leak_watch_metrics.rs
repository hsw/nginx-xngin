//! leak_watch's Prometheus collector: each family reads its own input
//! (the handler's counters fixed, the SDK's driven through a real
//! `Server::listen`), with its HELP and TYPE, the pattern_hits rules
//! (absent before a hit, one series per entry text, escaping) and the
//! process families (Linux only); and the `/metrics` HTTP server:
//! status codes, headers, limits and timeouts.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "common/listen.rs"]
mod listen;
#[allow(dead_code)]
#[path = "../examples/leak_watch/metrics.rs"]
mod metrics;
#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;
#[allow(dead_code)]
#[path = "common/tap.rs"]
mod tap;
#[allow(dead_code)]
#[path = "common/tls.rs"]
mod tls_pair;
#[allow(dead_code)]
#[path = "../examples/leak_watch/watch.rs"]
mod watch;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use listen::{first_conn, handshake, wait_for, SockPath};
use metrics::{
    authority_ok, pattern_hits, registry, render, serve_with, Inputs, OneAtATime, ServeCfg,
};
use phrases::{ListKind, ListOpts, Matcher};
use tap::{drive, pm_watch, watch_with, Notify};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use watch::{Counters, Reload, Reloader, Watch};
use xngin_rs::*;

/// One parsed exposition: samples by series (`name{labels}`), and the
/// HELP and TYPE of each family.
#[derive(Debug, Default)]
struct Expo {
    samples: BTreeMap<String, i64>,
    help: HashMap<String, String>,
    typ: HashMap<String, String>,
}

impl Expo {
    fn get(&self, series: &str) -> Option<i64> {
        self.samples.get(series).copied()
    }

    /// Whether any line names family `name` (sample, HELP or TYPE).
    fn has_family(&self, name: &str) -> bool {
        self.help.contains_key(name)
            || self.typ.contains_key(name)
            || self.samples.keys().any(|s| family(s) == name)
    }
}

/// The family name of a series.
fn family(series: &str) -> &str {
    series.split('{').next().unwrap()
}

/// Parse `text`: every sample line is `series value` with an integer
/// value and no series repeats. Exposition validity (HELP and TYPE
/// before the samples, the final newline) is prom_parse's job in the
/// e2e tests.
fn parse(text: &str) -> Expo {
    let mut e = Expo::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').expect("HELP name text");
            e.help.insert(name.into(), help.into());
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, typ) = rest.split_once(' ').expect("TYPE name type");
            e.typ.insert(name.into(), typ.into());
        } else {
            let (series, value) = line.rsplit_once(' ').expect("series value");
            let v: i64 = value
                .parse()
                .unwrap_or_else(|_| panic!("not an integer: {line}"));
            assert!(
                e.samples.insert(series.into(), v).is_none(),
                "duplicate series: {series}"
            );
        }
    }
    e
}

/// `w`'s counters as main.rs passes them.
fn counters_of(w: &Watch) -> metrics::CountersNow {
    let h = w.counters_handle();
    Box::new(move || h.counters())
}

/// `w`'s reload counters as main.rs passes them.
fn reloads_of(w: &Watch) -> (metrics::CountNow, metrics::CountNow) {
    let (a, b) = (w.list_handle(), w.list_handle());
    (
        Box::new(move || a.reload_counts().0),
        Box::new(move || b.reload_counts().1),
    )
}

/// A registry over `w`'s counters and list, a fresh server's stats and
/// no write errors.
fn reg_for(w: &Watch) -> prometheus::Registry {
    let (reloads, reload_errors) = reloads_of(w);
    registry(Inputs {
        counters: counters_of(w),
        server: Server::new(w.clone()).stats(),
        write_errors: Box::new(|| 0),
        reloads,
        reload_errors,
        pattern_hits: pattern_hits(w.list_handle()),
    })
}

/// A registry whose pattern hits are `hits`, other inputs fresh.
fn reg_with_hits(hits: Vec<(String, u64)>) -> prometheus::Registry {
    let (w, _rx) = pm_watch();
    registry(Inputs {
        counters: counters_of(&w),
        server: Server::new(w).stats(),
        write_errors: Box::new(|| 0),
        reloads: Box::new(|| 0),
        reload_errors: Box::new(|| 0),
        pattern_hits: Box::new(move || hits.clone()),
    })
}

fn scrape(r: &prometheus::Registry) -> (String, Expo) {
    let text = render(r).expect("render");
    let e = parse(&text);
    (text, e)
}

const PATTERN_HITS: &str = "leak_watch_pattern_hits_total";

/// A tap of `body` on stream `sid`: its NOTIFY and one BODY frame with
/// LAST.
fn tap_frames(sid: u64, n: &Notify, body: &[u8]) -> Vec<u8> {
    let mut out = Frame::new(FT_NOTIFY, n.flags, sid, 0, n.payload()).marshal();
    out.extend(Frame::new(FT_BODY, FL_BODY_LAST, sid, 0, body.to_vec()).marshal());
    out
}

/// A NOTIFY on `sid` with `flags` that does not parse.
fn malformed(sid: u64, flags: u32) -> Vec<u8> {
    let mut p = Notify::default().payload();
    p.extend_from_slice(&[1, b'k', 0x7f]); // unknown value type
    Frame::new(FT_NOTIFY, flags, sid, 0, p).marshal()
}

/// Handler counters that differ from each other and from every other
/// input of [`families_match_the_inputs`].
fn fixed_counters() -> Counters {
    Counters {
        responses: 101,
        truncated: 102,
        decode_partial: 103,
        decode_error: 104,
        unsupported: 105,
        no_encoding: 106,
        sniffed: 107,
        hits: 108,
        events_dropped: 109,
        aborted: 110,
        held: 111,
        held_hits: 112,
    }
}

/// Every family without labels reads its own input: each input has a
/// value no other has (the handler's counters fixed, the SDK's driven
/// through a real server), so a family wired to the wrong one shows.
/// The two SDK counters left at 0 there, tls_errors and accept_errors,
/// are told apart by a second server with TLS.
#[tokio::test]
async fn families_match_the_inputs() {
    // no `..`: a new field fails to compile until it has a row below
    let Counters {
        responses,
        truncated,
        decode_partial,
        decode_error,
        unsupported,
        no_encoding,
        sniffed,
        hits,
        events_dropped,
        aborted,
        held,
        held_hits,
    } = fixed_counters();
    let (w, _rx) = pm_watch();
    let mut srv = Server::new(w.clone());
    srv.max_tap_streams = Some(4);
    let stats = srv.stats();
    let reg = registry(Inputs {
        counters: Box::new(fixed_counters),
        server: stats.clone(),
        write_errors: Box::new(|| 17),
        reloads: Box::new(|| 18),
        reload_errors: Box::new(|| 19),
        pattern_hits: pattern_hits(w.list_handle()),
    });
    let path = SockPath::new("families");
    let (task, mut c) = first_conn(srv, &path).await;
    handshake(&mut c).await;

    // three taps that end: a hit, a clean body, a body-less one
    let mut out = tap_frames(1, &Notify::default(), b"x Fatal error y");
    out.extend(tap_frames(3, &Notify::ce("identity"), b"nothing here"));
    out.extend(
        Frame::new(
            FT_NOTIFY,
            FL_NOTIFY_ASYNC,
            5,
            0,
            Notify::default().payload(),
        )
        .marshal(),
    );
    c.write_all(&out).await.unwrap();
    wait_for("three taps ended", || {
        stats.taps() == 3 && stats.taps_open() == 0
    })
    .await;
    // five NOTIFYs that do not parse (two taps, each freeing the slot
    // it took, and three request streams), then four taps left open on
    // the four slots and six skipped
    let mut out = Vec::new();
    for sid in [7, 9] {
        out.extend(malformed(sid, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY));
    }
    for sid in [11, 13, 15] {
        out.extend(malformed(sid, 0));
    }
    let open = Notify::default();
    for sid in (17..).step_by(2).take(10) {
        out.extend(Frame::new(FT_NOTIFY, open.flags, sid, 0, open.payload()).marshal());
    }
    c.write_all(&out).await.unwrap();
    wait_for("malformed, open and skipped taps", || {
        stats.notify_errors() == 5
            && stats.taps() == 7
            && stats.taps_open() == 4
            && stats.taps_skipped() == 6
    })
    .await;
    // held responses: eleven request streams, eight of them left open
    // in their sinks (a body without LAST), three without a body
    let mut out = Vec::new();
    for sid in (37..).step_by(2).take(11) {
        let mut n = Notify::default().held();
        if sid > 51 {
            n.flags = 0;
        }
        out.extend(Frame::new(FT_NOTIFY, n.flags, sid, 0, n.payload()).marshal());
        if n.flags != 0 {
            out.extend(Frame::new(FT_BODY, 0, sid, 0, b"nothing yet".to_vec()).marshal());
        }
    }
    c.write_all(&out).await.unwrap();
    wait_for("eleven request streams, eight open", || {
        stats.requests() == 11 && stats.requests_open() == 8
    })
    .await;
    // an idle conn, and one closed on a bad frame
    let mut idle = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut idle).await;
    let mut bad = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut bad).await;
    bad.write_all(&[0x01, 0x00]).await.unwrap();
    wait_for("the bad frame's conn closed", || {
        stats.protocol_errors() == 1 && stats.conns_open() == 2
    })
    .await;

    let (text, e) = scrape(&reg);
    let want: &[(&str, &str, u64)] = &[
        ("leak_watch_responses_total", "counter", responses),
        ("leak_watch_truncated_total", "counter", truncated),
        ("leak_watch_decode_partial_total", "counter", decode_partial),
        ("leak_watch_decode_error_total", "counter", decode_error),
        ("leak_watch_unsupported_total", "counter", unsupported),
        ("leak_watch_no_encoding_total", "counter", no_encoding),
        ("leak_watch_sniffed_total", "counter", sniffed),
        ("leak_watch_hits_total", "counter", hits),
        ("leak_watch_events_dropped_total", "counter", events_dropped),
        ("leak_watch_aborted_total", "counter", aborted),
        ("leak_watch_held_total", "counter", held),
        ("leak_watch_held_hits_total", "counter", held_hits),
        ("leak_watch_write_errors_total", "counter", 17),
        ("leak_watch_reloads_total", "counter", 18),
        ("leak_watch_reload_errors_total", "counter", 19),
        ("xngin_rs_conns_accepted_total", "counter", 3),
        ("xngin_rs_conns_open", "gauge", 2),
        ("xngin_rs_tls_errors_total", "counter", 0),
        ("xngin_rs_accept_errors_total", "counter", 0),
        ("xngin_rs_protocol_errors_total", "counter", 1),
        ("xngin_rs_notify_errors_total", "counter", 5),
        ("xngin_rs_requests_total", "counter", 11),
        ("xngin_rs_requests_open", "gauge", 8),
        ("xngin_rs_taps_total", "counter", 7),
        ("xngin_rs_taps_open", "gauge", 4),
        ("xngin_rs_taps_skipped_total", "counter", 6),
    ];
    // the inputs tell the families apart: only the two zeros repeat
    let mut seen = BTreeSet::new();
    for (name, _, v) in want {
        assert!(seen.insert(*v) || *v == 0, "{name}: {v} twice");
    }
    for (name, typ, v) in want {
        assert_eq!(
            e.typ.get(*name).map(String::as_str),
            Some(*typ),
            "{name}\n{text}"
        );
        assert!(!e.help[*name].is_empty(), "{name}: empty HELP");
        assert_eq!(e.get(name), Some(*v as i64), "{name}\n{text}");
    }
    // nothing more: every family is in the table
    let families: BTreeSet<&str> = e
        .samples
        .keys()
        .map(|s| family(s))
        .filter(|f| !f.starts_with("process_") && *f != PATTERN_HITS)
        .collect();
    let names: BTreeSet<&str> = want.iter().map(|w| w.0).collect();
    assert_eq!(families, names, "{text}");
    assert_eq!(
        e.get(&format!("{PATTERN_HITS}{{matched=\"Fatal error\"}}")),
        Some(1)
    );

    drop((c, idle));
    wait_for("conns closed", || stats.conns_open() == 0).await;
    let (_, e) = scrape(&reg);
    assert_eq!(e.get("xngin_rs_conns_open"), Some(0));
    task.abort();

    // TLS: two conns closed before a handshake, one idle
    let (srv_tls, _) = tls_pair::pair("families");
    let (w, _rx) = pm_watch();
    let mut srv = Server::new(w.clone());
    srv.tls = Some(srv_tls);
    let stats = srv.stats();
    let reg = registry(Inputs {
        counters: Box::new(fixed_counters),
        server: stats.clone(),
        write_errors: Box::new(|| 17),
        reloads: Box::new(|| 18),
        reload_errors: Box::new(|| 19),
        pattern_hits: pattern_hits(w.list_handle()),
    });
    let path = SockPath::new("families-tls");
    let (task, first) = first_conn(srv, &path).await;
    drop(first);
    drop(UnixStream::connect(&path.0).await.unwrap());
    let _idle = UnixStream::connect(&path.0).await.unwrap();
    wait_for("two tls errors, one conn open", || {
        stats.tls_errors() == 2 && stats.conns_open() == 1 && stats.conns_accepted() == 3
    })
    .await;
    let (text, e) = scrape(&reg);
    for (name, v) in [
        ("xngin_rs_tls_errors_total", 2),
        ("xngin_rs_accept_errors_total", 0),
        ("xngin_rs_conns_accepted_total", 3),
        ("xngin_rs_conns_open", 1),
    ] {
        assert_eq!(e.get(name), Some(v), "{name}\n{text}");
    }
    task.abort();
}

/// The family is absent (no sample, HELP or TYPE) until an entry hits,
/// then has one series per entry that hit.
#[test]
fn pattern_hits_absent_before_a_hit() {
    let (w, _rx) = pm_watch();
    let reg = reg_for(&w);
    let (text, e) = scrape(&reg);
    assert!(!e.has_family(PATTERN_HITS), "{text}");
    assert!(!text.contains(PATTERN_HITS), "{text}");
    assert_eq!(e.get("leak_watch_hits_total"), Some(0));

    assert!(
        drive(
            &w,
            &Notify::default().view(),
            b"a Fatal error b",
            1000,
            false
        )
        .1
    );
    let (text, e) = scrape(&reg);
    assert_eq!(e.typ.get(PATTERN_HITS).map(String::as_str), Some("counter"));
    let series: Vec<_> = e
        .samples
        .keys()
        .filter(|s| family(s) == PATTERN_HITS)
        .collect();
    assert_eq!(
        series,
        [&format!("{PATTERN_HITS}{{matched=\"Fatal error\"}}")],
        "{text}"
    );
    assert_eq!(e.get(series[0]), Some(1));
    assert_eq!(e.get("leak_watch_hits_total"), Some(1));
}

/// Two identical list lines: one series, its hits summed. The matcher
/// credits the first line only; the collector's sum is checked with
/// hits on both.
#[test]
fn duplicate_list_line_is_one_series() {
    let m = Matcher::pm("Fatal error\nTraceback\nFatal error\n", false).unwrap();
    assert_eq!(m.patterns().len(), 3);
    let (w, _rx) = watch_with(m, common::MAX_DECODED);
    let reg = reg_for(&w);
    for _ in 0..2 {
        assert!(drive(&w, &Notify::default().view(), b"Fatal error", 1000, false).1);
    }
    let (text, e) = scrape(&reg);
    let series: Vec<_> = e
        .samples
        .iter()
        .filter(|(s, _)| family(s) == PATTERN_HITS)
        .collect();
    assert_eq!(series.len(), 1, "{text}");
    assert_eq!(*series[0].1, 2);

    let reg = reg_with_hits(vec![
        ("a".into(), 2),
        ("b".into(), 0),
        ("a".into(), 3),
        ("c".into(), 1),
    ]);
    let (text, e) = scrape(&reg);
    let series: Vec<_> = e
        .samples
        .iter()
        .filter(|(s, _)| family(s) == PATTERN_HITS)
        .collect();
    assert_eq!(
        series,
        [
            (&format!("{PATTERN_HITS}{{matched=\"a\"}}"), &5),
            (&format!("{PATTERN_HITS}{{matched=\"c\"}}"), &1),
        ],
        "{text}"
    );
}

/// `"`, `\` and a newline in an entry are escaped in the label value.
#[test]
fn pattern_label_is_escaped() {
    let reg = reg_with_hits(vec![(r#"say "hi" \d+"#.into(), 1), ("a\nb".into(), 2)]);
    let (text, e) = scrape(&reg);
    assert_eq!(
        e.get(&format!(r#"{PATTERN_HITS}{{matched="say \"hi\" \\d+"}}"#)),
        Some(1),
        "{text}"
    );
    assert_eq!(
        e.get(&format!(r#"{PATTERN_HITS}{{matched="a\nb"}}"#)),
        Some(2),
        "{text}"
    );
}

/// A reload from the list file: the pattern hits are the new list's
/// (an entry kept keeps its count, a dropped one goes, a new one shows
/// once it hits), and the reload counters move. A list that does not
/// compile counts an error and leaves the old list's hits as they were.
#[test]
fn pattern_hits_and_reloads_follow_a_reload() {
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("leak_watch_metrics_reload");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("pm.txt");
    let path = f.to_str().unwrap();
    std::fs::write(&f, "Fatal error\nTraceback\n").unwrap();
    let opts = ListOpts::default();
    let (m, b) = phrases::load(Some(path), None, &opts).unwrap();
    let (w, _rx) = watch_with(m, common::MAX_DECODED);
    let mut r = Reloader::new(w.list_handle(), path.into(), opts, b);
    let reg = reg_for(&w);
    let tap = |body: &[u8]| drive(&w, &Notify::default().view(), body, 1000, false).1;
    let series = |e: &Expo| -> Vec<(String, i64)> {
        e.samples
            .iter()
            .filter(|(s, _)| family(s) == PATTERN_HITS)
            .map(|(s, v)| (s.clone(), *v))
            .collect()
    };
    let hit = |p: &str, n: i64| (format!("{PATTERN_HITS}{{matched=\"{p}\"}}"), n);
    let reloads = |e: &Expo| {
        (
            e.get("leak_watch_reloads_total"),
            e.get("leak_watch_reload_errors_total"),
        )
    };

    assert!(tap(b"a Fatal error b"));
    assert!(tap(b"a Traceback b"));
    let (text, e) = scrape(&reg);
    assert_eq!(reloads(&e), (Some(0), Some(0)), "{text}");
    assert_eq!(series(&e), [hit("Fatal error", 1), hit("Traceback", 1)]);

    // Traceback goes, ORA-00942 comes: no series for it until it hits
    std::fs::write(&f, "ORA-00942\nFatal error\n").unwrap();
    assert_eq!(
        r.reload(&|| false),
        Reload::Swapped {
            n: 2,
            kind: ListKind::Pm
        }
    );
    let (text, e) = scrape(&reg);
    assert_eq!(reloads(&e), (Some(1), Some(0)), "{text}");
    assert_eq!(series(&e), [hit("Fatal error", 1)]);
    assert!(tap(b"x ORA-00942 y"));
    assert!(!tap(b"a Traceback b"));
    let (_, e) = scrape(&reg);
    assert_eq!(series(&e), [hit("Fatal error", 1), hit("ORA-00942", 1)]);

    // a list that does not compile (not UTF-8): the error counts, the
    // running list and its hits stay
    std::fs::write(&f, b"caf\xe9\n").unwrap();
    assert!(matches!(r.reload(&|| false), Reload::Kept { n: 2, .. }));
    assert!(tap(b"x ORA-00942 y"));
    let (text, e) = scrape(&reg);
    assert_eq!(reloads(&e), (Some(1), Some(1)), "{text}");
    assert_eq!(series(&e), [hit("Fatal error", 1), hit("ORA-00942", 2)]);
}

/// The process collector's families, with integer values.
#[cfg(target_os = "linux")]
#[test]
fn process_families_on_linux() {
    let (text, e) = scrape(&reg_with_hits(Vec::new()));
    for name in [
        "process_cpu_seconds_total",
        "process_open_fds",
        "process_max_fds",
        "process_virtual_memory_bytes",
        "process_resident_memory_bytes",
        "process_start_time_seconds",
        "process_threads",
    ] {
        assert!(e.get(name).is_some(), "{name}\n{text}");
    }
    assert!(e.get("process_resident_memory_bytes").unwrap() > 0);

    // the first scrapes of a fresh collector, all at once: each reports
    // at most the CPU time the process used (two at once could add the
    // same seconds twice)
    burn_cpu(2.0);
    let reg = reg_with_hits(Vec::new());
    let go = Arc::new(Barrier::new(8));
    let scrapes: Vec<_> = (0..8)
        .map(|_| {
            let (reg, go) = (reg.clone(), go.clone());
            std::thread::spawn(move || {
                go.wait();
                scrape(&reg).1.get("process_cpu_seconds_total").unwrap()
            })
        })
        .collect();
    let got: Vec<i64> = scrapes.into_iter().map(|t| t.join().unwrap()).collect();
    let used = cpu_seconds();
    assert!(
        got.iter().all(|&v| v >= 1 && v as f64 <= used),
        "{got:?} > {used}"
    );
}

/// The process's CPU time so far, user and system, in seconds.
#[cfg(target_os = "linux")]
fn cpu_seconds() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) }, 0);
    let s = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    s(ru.ru_utime) + s(ru.ru_stime)
}

/// Spin until the process used `secs` of CPU.
#[cfg(target_os = "linux")]
fn burn_cpu(secs: f64) {
    let spin = move || {
        let t = Instant::now();
        while cpu_seconds() < secs && t.elapsed() < Duration::from_secs(10) {
            std::hint::black_box((0..10_000u64).sum::<u64>());
        }
    };
    let ts: Vec<_> = (0..4).map(|_| std::thread::spawn(spin)).collect();
    ts.into_iter().for_each(|t| t.join().unwrap());
}

/// A collector that records how many of its `collect` calls overlap.
struct Overlaps {
    inside: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
}

impl prometheus::core::Collector for Overlaps {
    fn desc(&self) -> Vec<&prometheus::core::Desc> {
        Vec::new()
    }

    fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
        let n = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(20));
        self.inside.fetch_sub(1, Ordering::SeqCst);
        Vec::new()
    }
}

/// `OneAtATime` runs one `collect` at a time, however many scrapes
/// call it at once.
#[test]
fn one_collect_at_a_time() {
    use prometheus::core::Collector;
    let most = Arc::new(AtomicUsize::new(0));
    let c = Arc::new(OneAtATime::new(Overlaps {
        inside: Arc::default(),
        most: most.clone(),
    }));
    let go = Arc::new(Barrier::new(4));
    let ts: Vec<_> = (0..4)
        .map(|_| {
            let (c, go) = (c.clone(), go.clone());
            std::thread::spawn(move || {
                go.wait();
                c.collect();
            })
        })
        .collect();
    ts.into_iter().for_each(|t| t.join().unwrap());
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

/// No process collector off Linux.
#[cfg(not(target_os = "linux"))]
#[test]
fn no_process_families_off_linux() {
    let (text, e) = scrape(&reg_with_hits(Vec::new()));
    assert!(
        !e.samples.keys().any(|s| s.starts_with("process_")),
        "{text}"
    );
    assert!(!text.contains("process_"), "{text}");
}

/// A `/metrics` server for `reg` on 127.0.0.1:0 with the default
/// limits but a slot for every request a test sends: a client that
/// read its response to EOF may still hold its slot (the server drains
/// until it sees the client's close), so back-to-back requests could
/// otherwise find all 4 taken.
fn start(reg: prometheus::Registry) -> SocketAddr {
    let cfg = ServeCfg {
        max_conns: 64,
        ..ServeCfg::default()
    };
    start_with(cfg, move || render(&reg))
}

/// A server with limits `cfg` answering `body` on 127.0.0.1:0. Its
/// accept thread stays blocked in `accept` until the test binary exits
/// (`serve_with` has no stop): a `body` must not hold anything large.
fn start_with<F>(cfg: ServeCfg, body: F) -> SocketAddr
where
    F: Fn() -> prometheus::Result<String> + Send + Sync + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || serve_with(l, cfg, body));
    a
}

/// Short limits for the timeout tests.
fn short(max_conns: usize) -> ServeCfg {
    ServeCfg {
        deadline: Duration::from_millis(400),
        head_max: 8 << 10,
        max_conns,
        drain: Duration::from_millis(100),
    }
}

/// A client socket that never hangs a test.
fn client(a: SocketAddr) -> TcpStream {
    let c = TcpStream::connect(a).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    c
}

#[derive(Debug)]
struct Resp {
    status: u16,
    /// header names lowercased
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse a whole response read to EOF.
fn parse_resp(raw: &[u8]) -> Resp {
    let n = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head end: {:?}", String::from_utf8_lossy(raw)));
    let head = std::str::from_utf8(&raw[..n]).unwrap();
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap();
    assert!(line.starts_with("HTTP/1.1 "), "{line}");
    let status = line[9..12].parse().unwrap();
    let headers = lines
        .map(|l| {
            let (k, v) = l.split_once(':').expect("header line");
            (k.to_ascii_lowercase(), v.trim().to_string())
        })
        .collect();
    Resp {
        status,
        headers,
        body: raw[n + 4..].to_vec(),
    }
}

/// Send `raw`, read the response to EOF.
fn request(a: SocketAddr, raw: &[u8]) -> Resp {
    let mut c = client(a);
    c.write_all(raw).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("response read to EOF");
    parse_resp(&out)
}

const GET: &[u8] = b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n";

/// A registry with one pattern hit.
fn hit_reg() -> prometheus::Registry {
    reg_with_hits(vec![("Fatal error".into(), 1)])
}

/// 200, the exposition's content type, its length, close, no coding
/// even when gzip is offered; the body is the exposition. Header bytes
/// that are not UTF-8 (obs-text) and an absolute-form target are
/// served too.
#[test]
fn http_get_metrics() {
    let a = start(hit_reg());
    let r = request(
        a,
        b"GET /metrics HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n",
    );
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(
        r.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert_eq!(r.header("content-length"), Some(&*r.body.len().to_string()));
    assert_eq!(r.header("connection"), Some("close"));
    assert_eq!(r.header("content-encoding"), None);
    let e = parse(std::str::from_utf8(&r.body).unwrap());
    assert_eq!(
        e.get(&format!("{PATTERN_HITS}{{matched=\"Fatal error\"}}")),
        Some(1)
    );
    assert_eq!(e.get("leak_watch_hits_total"), Some(0));

    for raw in [
        b"GET /metrics HTTP/1.1\r\nX-Note: caf\xe9 \xff\r\n\r\n".to_vec(),
        format!("GET http://{a}/metrics HTTP/1.1\r\nHost: {a}\r\n\r\n").into_bytes(),
        b"GET HTTPS://x/metrics?a=b HTTP/1.1\r\n\r\n".to_vec(),
        b"GET http://u@[::1]:9464/metrics HTTP/1.1\r\n\r\n".to_vec(),
        b"GET http://[v1.x]:/metrics HTTP/1.1\r\n\r\n".to_vec(),
        b"GET http://u:p@%41b:9464/metrics HTTP/1.1\r\n\r\n".to_vec(),
    ] {
        let r = request(a, &raw);
        assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&raw));
        parse(std::str::from_utf8(&r.body).unwrap());
    }
}

/// A query string (Prometheus `params:`) is allowed.
#[test]
fn http_query() {
    let a = start(hit_reg());
    let r = request(a, b"GET /metrics?x=y&z HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(r.status, 200);
    assert!(!r.body.is_empty());
}

/// HTTP/1.0 clients get the whole exposition and a close.
#[test]
fn http_10_client() {
    let a = start(hit_reg());
    let r = request(a, b"GET /metrics HTTP/1.0\r\n\r\n");
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-length"), Some(&*r.body.len().to_string()));
    parse(std::str::from_utf8(&r.body).unwrap());
}

/// Send `raw`, half-close, read the response to EOF.
fn request_closed(a: SocketAddr, raw: &[u8]) -> Resp {
    let mut c = client(a);
    c.write_all(raw).unwrap();
    c.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("response read to EOF");
    parse_resp(&out)
}

/// HEAD: the GET headers, the GET length, no body; its 404 and 400s
/// (a bad request line, a head over the cap, a head cut short) have no
/// body either.
#[test]
fn http_head() {
    let a = start(hit_reg());
    let get = request(a, GET);
    let r = request(a, b"HEAD /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty(), "{r:?}");
    let len: usize = r.header("content-length").unwrap().parse().unwrap();
    // the process families may change length between two scrapes
    assert!(len > 0 && len.abs_diff(get.body.len()) < 256, "{len}");
    assert_eq!(r.header("content-type"), get.header("content-type"));
    let r = request(a, b"HEAD /nope HTTP/1.1\r\n\r\n");
    assert_eq!(r.status, 404);
    assert!(r.body.is_empty(), "{r:?}");

    let mut long = b"HEAD /metrics HTTP/1.1\r\nX-Long: ".to_vec();
    long.extend(std::iter::repeat_n(b'a', 9 << 10));
    for raw in [
        &b"HEAD /metrics HTTP/2.0\r\n\r\n"[..],
        b"HEAD http:///metrics HTTP/1.1\r\n\r\n",
        &long,
        b"HEAD /metrics HTTP/1.1\r\nHost: x\r\n",
        b"HEAD /met",
    ] {
        let r = request_closed(a, raw);
        assert_eq!(r.status, 400, "{raw:?}");
        assert!(r.body.is_empty(), "{r:?}");
        assert_eq!(r.header("content-length"), Some("12"));
    }
    // the same 400s for another method carry their body
    let r = request_closed(a, b"GET /met");
    assert_eq!((r.status, &*r.body), (400, &b"bad request\n"[..]));
}

/// Other paths are 404 whatever the method; other methods on /metrics
/// 405 with Allow.
#[test]
fn http_404_405() {
    let a = start(hit_reg());
    for raw in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"GET /metricsx HTTP/1.1\r\n\r\n",
        b"GET /metrics/ HTTP/1.1\r\n\r\n",
        b"POST /other HTTP/1.1\r\n\r\n",
        b"GET http://x HTTP/1.1\r\n\r\n",
        b"GET http://x/metricsx HTTP/1.1\r\n\r\n",
        b"GET ftp://x/metrics HTTP/1.1\r\n\r\n",
        b"GET * HTTP/1.1\r\n\r\n",
    ] {
        let r = request(a, raw);
        assert_eq!(r.status, 404, "{raw:?}");
        assert_eq!(r.header("content-length"), Some(&*r.body.len().to_string()));
    }
    for m in ["POST", "PUT", "DELETE", "get"] {
        let r = request(a, format!("{m} /metrics HTTP/1.1\r\n\r\n").as_bytes());
        assert_eq!(r.status, 405, "{m}");
        assert_eq!(r.header("allow"), Some("GET, HEAD"));
    }
}

/// The authority of an absolute target, by the RFC 3986 §3.2 grammar:
/// `[userinfo "@"] host [":" port]`.
#[test]
fn authority_grammar() {
    let valid: &[&str] = &[
        "x",
        "127.0.0.1",
        "127.0.0.1:9464",
        "x:",
        "x:080",
        "Ex-a_m.p~le",
        "%41%2fb",
        "a!$&'()*+,;=b",
        "u@x",
        "u:p@x:1",
        "@x",
        ":@x",
        "u%40v@x",
        "[::1]",
        "[::1]:",
        "[::1]:9464",
        "[2001:DB8::1]",
        "[::ffff:1.2.3.4]",
        "u@[::1]:9464",
        "[v1.a]",
        "[VF.a:b!~]",
    ];
    let invalid: &[&str] = &[
        "",
        ":9464",
        "u@",
        "u@:1",
        "[]",
        "[]:1",
        "[",
        "[::1",
        "::1]",
        "x]",
        "[::1]]",
        "[::1]x",
        "[::1]:x",
        "[::1]9464",
        "[x]",
        "[:]",
        "[1]",
        "[1.2.3.4]",
        "[::1%25eth0]",
        "[v]",
        "[v.a]",
        "[v1.]",
        "[vg.a]",
        "[v1.a/b]",
        "[v1.%41]",
        "x:x",
        "x:8a",
        "x: 1",
        "x:80:90",
        "x:-1",
        "a@b@x",
        "u[@x",
        "x#y",
        "x y",
        "x\"y",
        "x%",
        "x%4",
        "x%zz",
        "x^",
        "x{y}",
    ];
    for a in valid {
        assert!(authority_ok(a.as_bytes()), "{a:?} refused");
    }
    for a in invalid {
        assert!(!authority_ok(a.as_bytes()), "{a:?} accepted");
    }
}

/// The target-form contract, one row per form: a target starting with
/// `http:` or `https:` (any case) is `scheme://authority[path]` with an
/// authority `authority_ok` takes, else 400; every other target (origin
/// form, `*`, authority form, another scheme, a relative one) is a path
/// compared with `/metrics` as it is. The query is cut at the first `?`.
#[test]
fn http_target_forms() {
    let a = start(hit_reg());
    let table: &[(&str, u16)] = &[
        ("/metrics", 200),
        ("/metrics?x=1", 200),
        ("http://x/metrics", 200),
        ("hTtP://x/metrics", 200),
        ("HTTPS://x:1/metrics?a", 200),
        // a scheme without `//authority`
        ("http:", 400),
        ("https:", 400),
        ("http:/metrics", 400),
        ("http:metrics", 400),
        ("HTTPS:/x/metrics", 400),
        ("http:?x", 400),
        ("http:80", 400),
        ("http:\\\\x/metrics", 400),
        ("https:/", 400),
        // `//` with an authority that fails `authority_ok`
        ("http:///metrics", 400),
        ("http://", 400),
        // no `http(s):` scheme: a path, not `/metrics`
        ("httpx://x/metrics", 404),
        ("http", 404),
        ("https", 404),
        ("http//x/metrics", 404),
        ("/http://x/metrics", 404),
        ("ftp:/metrics", 404),
        ("ftp://x/metrics", 404),
        ("x:80", 404),
        ("metrics", 404),
        ("*", 404),
        // the host's path only
        ("http://x", 404),
        ("http://x/metricsx", 404),
        ("http://x//metrics", 404),
    ];
    for &(target, status) in table {
        let r = request(a, format!("GET {target} HTTP/1.1\r\n\r\n").as_bytes());
        assert_eq!(r.status, status, "{target:?}");
    }
}

/// Heads that are not HTTP/1.x requests (a method that is not a token,
/// a target not ASCII and an `http(s):` target without `//` or whose
/// authority fails `authority_ok` included): 400.
#[test]
fn http_400() {
    let a = start(hit_reg());
    for raw in [
        &b"hello\r\n\r\n"[..],
        b"GET /metrics\r\n\r\n",
        b"GET /metrics HTTP/2.0\r\n\r\n",
        b"GET  /metrics HTTP/1.1\r\n\r\n",
        b"GET /metrics HTTP/1.1 x\r\n\r\n",
        b"GET /m\xe9trics HTTP/1.1\r\n\r\n",
        b"GET /metrics HTTP/1.1\rX\r\n\r\n",
        b"GET /metrics HTTP/1.1\nHost: x\r\n\r\n",
        b"G\x01T /metrics HTTP/1.1\r\n\r\n",
        b"\x7fGET /metrics HTTP/1.1\r\n\r\n",
        b"GET\t /metrics HTTP/1.1\r\n\r\n",
        b"GE(T /metrics HTTP/1.1\r\n\r\n",
        b"G\xc3\xa9T /nope HTTP/1.1\r\n\r\n",
        b"GET http:/metrics HTTP/1.1\r\n\r\n",
        b"GET HTTPS:x/metrics HTTP/1.1\r\n\r\n",
        b"GET http: HTTP/1.1\r\n\r\n",
        b"GET http:///metrics HTTP/1.1\r\n\r\n",
        b"GET https:///metrics HTTP/1.1\r\n\r\n",
        b"GET http:// HTTP/1.1\r\n\r\n",
        b"GET http://?x HTTP/1.1\r\n\r\n",
        b"GET http://:9464/metrics HTTP/1.1\r\n\r\n",
        b"GET http://u@/metrics HTTP/1.1\r\n\r\n",
        b"GET http://[]/metrics HTTP/1.1\r\n\r\n",
        b"GET http://[::1/metrics HTTP/1.1\r\n\r\n",
        b"GET http://::1]/metrics HTTP/1.1\r\n\r\n",
        b"GET http://x]/metrics HTTP/1.1\r\n\r\n",
        b"GET http://[::1]x/metrics HTTP/1.1\r\n\r\n",
        b"GET http://x:http/metrics HTTP/1.1\r\n\r\n",
        b"GET http://[::1]:x/metrics HTTP/1.1\r\n\r\n",
        b"GET http://a@b@x/metrics HTTP/1.1\r\n\r\n",
        b"GET http://x%zz/metrics HTTP/1.1\r\n\r\n",
        // closed before the empty line
        b"GET /metrics HTTP/1.1\r\n",
    ] {
        let mut c = client(a);
        c.write_all(raw).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).unwrap();
        assert_eq!(parse_resp(&out).status, 400, "{raw:?}");
    }
}

/// A client of another protocol that waits for an answer (an xngin
/// engine whose agent address is the metrics port: a binary
/// ENGINE_HELLO frame, no line end) is answered 400 as soon as its
/// bytes cannot start a request line, not held to the deadline: with
/// every slot taken by such clients, a scrape still gets through.
#[test]
fn http_other_protocol_answered_at_once() {
    let cfg = ServeCfg {
        deadline: Duration::from_secs(30),
        ..short(4)
    };
    let start = || start_with(cfg, || Ok("x 1\n".into()));
    // a frame-len varint that is a token byte ('d'), then the type
    // 0x01: refused at the second byte; one refused at the first; and
    // a space first, an empty method (RFC 9112 section 3)
    for hello in [
        &b"d\x01\x00\x00\x00\x00\x00\x00"[..],
        b"\x90\x01\x01",
        b" ",
        b" /metrics HTTP/1.1",
    ] {
        // a server per round: the last round's scrape keeps its slot
        // until the server reads the client's close, which may come
        // after this round's clients are accepted; one over the cap is
        // closed at accept, its hello unread, so it sees a reset
        let a = start();
        let t = Instant::now();
        let mut held = Vec::new();
        for _ in 0..4 {
            let mut c = client(a);
            c.write_all(hello).unwrap();
            held.push(c);
        }
        for c in &mut held {
            let mut out = Vec::new();
            c.read_to_end(&mut out).expect("an answer, not a reset");
            assert_eq!(parse_resp(&out).status, 400, "{hello:?}");
        }
        // still open: their slots go once the drain after the answer
        // (100 ms here) ends, far before the deadline
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(request(a, GET).status, 200);
        drop(held);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }
    // a method still coming in is waited for
    let mut c = client(start());
    c.write_all(b"GE").unwrap();
    std::thread::sleep(Duration::from_millis(50));
    c.write_all(b"T /metrics HTTP/1.1\r\n\r\n").unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert_eq!(parse_resp(&out).status, 200);
}

/// A render error is a 500, and the server keeps serving.
#[test]
fn http_500_on_render_error() {
    let a = start_with(ServeCfg::default(), || {
        Err(prometheus::Error::Msg("boom".into()))
    });
    for _ in 0..2 {
        let r = request(a, GET);
        assert_eq!(r.status, 500);
        assert!(String::from_utf8_lossy(&r.body).contains("boom"));
    }
}

/// Bytes the server does not read (a request body) are drained after
/// the response, so the close is a FIN, not a reset that loses it.
#[test]
fn http_unread_bytes_drained() {
    let a = start(hit_reg());
    let mut raw = b"POST /metrics HTTP/1.1\r\nContent-Length: 65536\r\n\r\n".to_vec();
    raw.extend(std::iter::repeat_n(b'x', 65536));
    for _ in 0..5 {
        assert_eq!(request(a, &raw).status, 405);
    }
    let mut raw = GET.to_vec();
    raw.extend(std::iter::repeat_n(b'y', 32 << 10));
    for _ in 0..5 {
        assert_eq!(request(a, &raw).status, 200);
    }
}

/// A head over the cap is answered 400 and closed at once; the rest of
/// it is drained, so the answer is not lost to a reset.
#[test]
fn http_oversized_head_closed() {
    let a = start(hit_reg());
    let t = Instant::now();
    let mut c = client(a);
    let mut raw = b"GET /metrics HTTP/1.1\r\nX-Long: ".to_vec();
    // a little over the cap: it all fits the socket buffers
    raw.extend(std::iter::repeat_n(b'a', 9 << 10));
    c.write_all(&raw).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("an answer, not a reset");
    assert_eq!(parse_resp(&out).status, 400);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    // exactly at the cap with its end: served
    let mut raw = b"GET /metrics HTTP/1.1\r\nX-Long: ".to_vec();
    let fill = (8 << 10) - raw.len() - 4;
    raw.extend(std::iter::repeat_n(b'a', fill));
    raw.extend_from_slice(b"\r\n\r\n");
    assert_eq!(raw.len(), 8 << 10);
    assert_eq!(request(a, &raw).status, 200);
}

/// Wait until the server closes `c`: EOF or reset. Returns the bytes
/// read before.
fn read_until_closed(c: &mut TcpStream) -> usize {
    let mut n = 0;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match c.read(&mut buf) {
            Ok(0) => return n,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::ConnectionReset => return n,
            Err(e) => panic!("not closed: {e}"),
        }
    }
}

/// A client that never sends a whole head, one that sends its head a
/// byte at a time and one that reads a large response a chunk at a
/// time are all cut at the connection's deadline: every read and write
/// of theirs makes progress, so a timeout per read or write alone
/// would never end them. A good scrape alongside them is not held up.
#[test]
fn http_slow_clients_time_out() {
    // more than the loopback socket buffers hold: the server's writes
    // wait on a client that reads slowly. Built per render: the accept
    // thread outlives the test (serve_with never returns), and a body
    // its closure held would stay allocated with it
    const BIG: usize = 16 << 20;
    let cfg = ServeCfg {
        deadline: Duration::from_secs(1),
        ..short(4)
    };
    let tick = cfg.deadline / 4;
    let a = start_with(cfg, || Ok("x".repeat(BIG)));

    let t = Instant::now();
    let mut mute = client(a);
    mute.write_all(b"GET /met").unwrap();
    // a head byte every tick, never its end
    let drip = std::thread::spawn(move || {
        let mut c = client(a);
        let mut r = c.try_clone().unwrap();
        let t = Instant::now();
        let reader = std::thread::spawn(move || {
            let n = read_until_closed(&mut r);
            (n, t.elapsed())
        });
        for &b in b"GET /metrics HTTP/1.1\r\nX-Slow: "
            .iter()
            .chain([b'a'; 64].iter())
        {
            if reader.is_finished() || c.write_all(&[b]).is_err() {
                break;
            }
            std::thread::sleep(tick);
        }
        reader.join().unwrap()
    });
    // a GET, then 64 KiB every tick for three deadlines, then the rest
    // at once
    let slow = std::thread::spawn(move || {
        let mut c = client(a);
        c.write_all(GET).unwrap();
        let mut buf = vec![0u8; 64 << 10];
        let mut got = 0;
        let t = Instant::now();
        while t.elapsed() < cfg.deadline * 3 {
            match c.read(&mut buf) {
                Ok(0) => return got,
                Ok(n) => got += n,
                Err(e) if e.kind() == ErrorKind::ConnectionReset => return got,
                Err(e) => panic!("{e}"),
            }
            std::thread::sleep(tick);
        }
        got + read_until_closed(&mut c)
    });

    let r = request(a, GET);
    assert_eq!(r.status, 200);
    assert_eq!(r.body.len(), BIG);

    // closed without an answer, at the deadline and not long after
    assert_eq!(read_until_closed(&mut mute), 0);
    let e = t.elapsed();
    assert!(e >= cfg.deadline / 2, "{e:?}");
    assert!(e < cfg.deadline * 2, "{e:?}");
    let (n, e) = drip.join().unwrap();
    assert_eq!(n, 0);
    assert!(e >= cfg.deadline / 2, "{e:?}");
    assert!(e < cfg.deadline * 2, "{e:?}");
    // the server gave up: fewer bytes than the response it started
    let got = slow.join().unwrap();
    assert!(got > 0 && got < BIG, "{got}");
}

/// A render is not timed: one still running at the deadline keeps its
/// conn's slot (a conn over `max_conns` is closed unanswered), and
/// once it returns the conn closes without a response, the deadline
/// having passed. The next scrape is served.
#[test]
fn http_slow_render_holds_its_slot() {
    let cfg = ServeCfg {
        deadline: Duration::from_millis(200),
        ..short(1)
    };
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (in_tx, in_rx) = std::sync::mpsc::channel::<()>();
    let (go_rx, in_tx) = (std::sync::Mutex::new(go_rx), std::sync::Mutex::new(in_tx));
    let renders = Arc::new(AtomicUsize::new(0));
    let n = renders.clone();
    let a = start_with(cfg, move || {
        // the first render waits for the test's go
        if n.fetch_add(1, Ordering::SeqCst) == 0 {
            in_tx.lock().unwrap().send(()).unwrap();
            go_rx.lock().unwrap().recv().unwrap();
        }
        Ok("x 1\n".into())
    });
    let t = Instant::now();
    let mut slow = client(a);
    slow.write_all(GET).unwrap();
    in_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    while t.elapsed() < cfg.deadline * 2 {
        std::thread::sleep(cfg.deadline / 4);
    }
    // past the deadline, the render still runs: its slot is taken, so
    // a whole scrape is closed at once, unanswered and not rendered
    let t = Instant::now();
    let mut probe = client(a);
    // the server may have closed it already
    let _ = probe.write_all(GET);
    assert_eq!(read_until_closed(&mut probe), 0);
    // before a served conn's deadline could have closed it
    assert!(t.elapsed() < cfg.deadline, "{:?}", t.elapsed());
    assert_eq!(renders.load(Ordering::SeqCst), 1);
    go_tx.send(()).unwrap();
    assert_eq!(read_until_closed(&mut slow), 0);
    // the slot is freed just after the close: retry until it is
    assert_eq!(scrape_once_free(a).status, 200);
    assert_eq!(renders.load(Ordering::SeqCst), 2);
}

/// A GET once a slot is free: a conn the server closes unanswered (all
/// slots taken), whether before or after the request was written, is
/// retried for up to 5 s.
fn scrape_once_free(a: SocketAddr) -> Resp {
    let t = Instant::now();
    loop {
        let mut c = client(a);
        let mut out = Vec::new();
        let sent = match c.write_all(GET) {
            Ok(()) => true,
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => {
                false
            }
            Err(e) => panic!("{e}"),
        };
        if sent && c.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return parse_resp(&out);
        }
        assert!(t.elapsed() < Duration::from_secs(5), "no slot freed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Conns over `max_conns` are closed at once, unanswered, while every
/// holder stays open; a scrape works again once the holders timed out.
#[test]
fn http_over_cap_closed() {
    let cfg = ServeCfg {
        deadline: Duration::from_secs(1),
        ..short(2)
    };
    let reg = hit_reg();
    let a = start_with(cfg, move || render(&reg));
    let mut holders = [client(a), client(a)];
    // FIFO accept: both holders are taken before the next conn
    let t = Instant::now();
    let mut extra = client(a);
    assert_eq!(read_until_closed(&mut extra), 0);
    // at once, not at the deadline a served conn would get
    assert!(t.elapsed() < cfg.deadline / 2, "{:?}", t.elapsed());
    // the holders are still open: each has its slot
    for h in &mut holders {
        h.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let e = h.read(&mut [0u8; 1]).unwrap_err();
        assert!(
            matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{e}"
        );
        h.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    assert!(t.elapsed() < cfg.deadline / 2, "{:?}", t.elapsed());
    for h in &mut holders {
        assert_eq!(read_until_closed(h), 0);
    }
    // a slot freed just after its close: retry until one is
    assert_eq!(scrape_once_free(a).status, 200);
}
