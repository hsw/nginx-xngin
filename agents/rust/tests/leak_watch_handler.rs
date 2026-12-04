//! leak_watch handler: the event a tap's sink writes (NOTIFY fields ->
//! one JSON line per hit), and `handle`, which scans nothing: a held
//! response, a body-less tap and a request get a plain allow.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;
#[allow(dead_code)]
#[path = "../examples/leak_watch/watch.rs"]
mod watch;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::mpsc::sync_channel;

use common::{drive, encode, event, gz, header, page, pm_watch, watch_with, Notify, LIST};
use phrases::{Matcher, RE_WINDOW};
use watch::Watch;
use xngin_rs::{AgentHandler, NotifyView, Request};

fn keys(e: &serde_json::Value) -> BTreeSet<String> {
    e.as_object().unwrap().keys().cloned().collect()
}

/// A page with `phrase` in the middle.
fn page_with(phrase: &[u8]) -> Vec<u8> {
    let mut p = page(6_000);
    p.splice(3_000..3_000, phrase.iter().copied());
    p
}

/// Run a tap through its sink in BODY frames of `size`; whether the sink
/// stopped.
fn sink(w: &Watch, n: &Notify, body: &[u8], size: usize) -> bool {
    drive(w, &n.view(), body, size, false).1
}

const CODINGS: [&str; 6] = ["", "gzip", "zlib", "deflate", "br", "zstd"];

#[test]
fn hit_on_identity_and_each_coding() {
    let (w, rx) = pm_watch();
    let p = page_with(b"You have an error in your SQL syntax error near '1'");
    for enc in CODINGS {
        let n = Notify::ce(header(enc));
        assert!(sink(&w, &n, &encode(enc, &p), 1000), "{enc}");
        let e = event(&rx);
        assert_eq!(e["kind"], "pm", "{enc}");
        assert_eq!(e["matched"], "SQL syntax error", "{enc}");
        assert_eq!(e["host"], "shop.example");
        assert_eq!(e["method"], "GET");
        assert_eq!(e["uri"], "/p?x=1");
        assert_eq!(e["status"], 500);
        assert_eq!(e["request_id"], "rid-1");
        assert_eq!(e["ct"], "text/html");
        assert_eq!(e["encoding"], header(enc), "{enc}");
        assert_eq!(e["truncated"], false);
        assert!(e["ts"].as_f64().unwrap() > 1.0e9);
    }
    assert!(rx.try_recv().is_err(), "one event per response");
    let c = w.counters();
    assert_eq!(
        (
            c.responses,
            c.hits,
            c.decode_error,
            c.decode_partial,
            c.unsupported
        ),
        (6, 6, 0, 0, 0)
    );
}

#[test]
fn event_has_the_documented_fields_only() {
    let all: BTreeSet<String> = [
        "ts",
        "kind",
        "matched",
        "host",
        "method",
        "uri",
        "status",
        "request_id",
        "x_request_id",
        "client_ip",
        "ct",
        "encoding",
        "truncated",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut n = Notify::ce("gzip");
    n.src_ip = Some("192.0.2.7".parse().unwrap());
    n.req_headers
        .push(("x-request-id".into(), "req-7f3a".into()));
    let body = gz(&page_with(b"Fatal error"));
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, &body, 1000));
    let e = event(&rx);
    assert_eq!(keys(&e), all);
    assert_eq!(e["client_ip"], "192.0.2.7");
    assert_eq!(e["x_request_id"], "req-7f3a");
    // no rule id, no message: a single rule needs neither
    assert!(e.get("rule").is_none() && e.get("msg").is_none());
}

#[test]
fn client_ip_from_src_ip() {
    let body = page_with(b"Traceback (most recent call last)");
    for (ip, want) in [
        (Some("192.0.2.7"), Some("192.0.2.7")),
        (Some("2001:db8::1"), Some("2001:db8::1")),
        // a unix-socket client: no src-ip, no field
        (None, None),
    ] {
        let n = Notify {
            src_ip: ip.map(|s| s.parse::<IpAddr>().unwrap()),
            ..Notify::default()
        };
        let (w, rx) = pm_watch();
        assert!(sink(&w, &n, &body, 999));
        let e = event(&rx);
        match want {
            Some(ip) => assert_eq!(e["client_ip"], ip),
            None => assert!(e.get("client_ip").is_none(), "{e}"),
        }
    }
}

#[test]
fn x_request_id_from_req_headers() {
    let body = page_with(b"PHP Fatal error: Uncaught");
    type Case<'a> = (&'a [(&'a str, &'a str)], Option<&'a str>);
    let cases: [Case; 5] = [
        (&[("x-request-id", "4bf92f35-0001")], Some("4bf92f35-0001")),
        // header names compare ASCII case-insensitively
        (&[("X-Request-ID", "4bf92f35-0002")], Some("4bf92f35-0002")),
        // a repeated header: the first value
        (
            &[("x-request-id", "first-id"), ("x-request-id", "second-id")],
            Some("first-id"),
        ),
        (&[("x-request-id", "")], Some("")),
        // absent (or filtered by xngin_header_include/exclude): no field
        (&[("x-trace", "other")], None),
    ];
    for (hdrs, want) in cases {
        let mut n = Notify::default();
        n.req_headers
            .extend(hdrs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let (w, rx) = pm_watch();
        assert!(sink(&w, &n, &body, 4096));
        let e = event(&rx);
        match want {
            Some(id) => assert_eq!(e["x_request_id"], id, "{hdrs:?}"),
            None => assert!(e.get("x_request_id").is_none(), "{e}"),
        }
        assert_eq!(e["host"], "shop.example");
    }
}

#[test]
fn event_fields_from_client_bytes_are_json_escaped() {
    let body = page_with(b"SQL syntax error");
    let n = Notify {
        uri: "/p?q=\"x\"\n{\"inject\":1}\\".into(),
        ct: Some("text/html; v=\"1\"\r\n".into()),
        req_headers: vec![
            ("host".into(), "shop.example\"\n".into()),
            ("x-request-id".into(), "id\"\n\t\u{1}".into()),
        ],
        ..Notify::default()
    };
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, &body, 4096));
    let e = event(&rx);
    assert_eq!(e["uri"], n.uri.as_str());
    assert_eq!(e["ct"], "text/html; v=\"1\"\r\n");
    assert_eq!(e["host"], "shop.example\"\n");
    assert_eq!(e["x_request_id"], "id\"\n\t\u{1}");
    assert!(e.get("inject").is_none());
}

#[test]
fn event_line_has_no_raw_line_separators() {
    // JSON allows U+2028/U+2029 (and U+0085) raw in a string, but some
    // JSON-lines readers split lines on them: they come escaped
    let n = Notify {
        uri: "/p?a=\u{85}b\u{2028}c\u{2029}d".into(),
        ..Notify::default()
    };
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, &page_with(b"Fatal error"), 4096));
    let line = rx.try_recv().expect("event");
    assert!(
        !line.contains(['\u{85}', '\u{2028}', '\u{2029}']),
        "{line:?}"
    );
    let e: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(e["uri"], n.uri.as_str());
}

#[test]
fn event_fields_that_are_not_utf8_are_replaced() {
    // a STR from the engine is the client's bytes, possibly not UTF-8:
    // encode with a marker, then turn the marker into ff fe fd
    const MARK: &str = "\x7f\x7f\x7f";
    let n = Notify {
        uri: format!("/p?q={MARK}\""),
        ct: Some(format!("text/html; x={MARK}")),
        req_headers: vec![
            ("host".into(), format!("shop{MARK}.example")),
            ("x-request-id".into(), format!("id-{MARK}\n")),
        ],
        ..Notify::default()
    };
    let mut p = n.payload();
    let mut i = 0;
    while let Some(at) = p[i..].windows(3).position(|w| w == MARK.as_bytes()) {
        p[i + at..i + at + 3].copy_from_slice(b"\xff\xfe\xfd");
        i += at + 3;
    }
    let v = NotifyView::parse(&p, n.flags).unwrap();
    let (w, rx) = pm_watch();
    assert!(drive(&w, &v, &page_with(b"SQL syntax error"), 4096, false).1);
    let e = event(&rx);
    for (k, keep) in [
        ("uri", "/p?q="),
        ("ct", "text/html; x="),
        ("host", "shop"),
        ("x_request_id", "id-"),
    ] {
        let s = e[k].as_str().unwrap_or_else(|| panic!("{k}: {e}"));
        assert!(s.starts_with(keep) && s.contains('\u{fffd}'), "{k}: {s:?}");
    }
    assert!(e["uri"].as_str().unwrap().ends_with('"'));
    assert!(e["x_request_id"].as_str().unwrap().ends_with('\n'));
    assert_eq!(e["matched"], "SQL syntax error");
}

#[test]
fn matched_is_the_listed_phrase_never_body_bytes() {
    let body = page_with(b"sql SYNTAX Error");
    let (w, rx) = pm_watch();
    assert!(sink(&w, &Notify::default(), &body, 1000));
    let e = event(&rx);
    assert_eq!(e["kind"], "pm");
    assert_eq!(e["matched"], "SQL syntax error");
    // exact case by default: no hit at all
    let (w, rx) = watch_with(Matcher::pm(LIST, false).unwrap(), 64 * 1024);
    assert!(!sink(&w, &Notify::default(), &body, 1000));
    assert!(rx.try_recv().is_err());
    assert_eq!(w.counters().hits, 0);
}

#[test]
fn re_event_reports_the_regex_source() {
    let re = Matcher::re("ORA-\\d{5}\n(?i)fatal error\n", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, 64 * 1024);
    let n = Notify::ce("br");
    let body = encode("br", &page_with(b"java.sql.SQLException: ORA-00933"));
    assert!(sink(&w, &n, &body, 1000));
    let e = event(&rx);
    assert_eq!(e["kind"], "re");
    assert_eq!(e["matched"], "ORA-\\d{5}");
    assert_eq!(e["encoding"], "br");
    let n = Notify::default();
    assert!(sink(&w, &n, &page_with(b"PHP FATAL ERROR: x"), 100));
    let e = event(&rx);
    assert_eq!(
        (e["kind"].as_str(), e["matched"].as_str()),
        (Some("re"), Some("(?i)fatal error"))
    );
}

#[test]
fn unsupported_encoding_counted() {
    let (w, rx) = pm_watch();
    assert!(sink(&w, &Notify::ce("compress"), b"SQL syntax error", 1000));
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.unsupported, c.responses), (1, 1));
}

#[tokio::test]
async fn handle_allows_without_scanning() {
    // everything without a sink reaches handle, which never scans: a tap
    // without a body (never offered a sink), a held response (hold mode:
    // the SDK buffers it for handle) and a request
    let (w, rx) = pm_watch();
    for (msg, async_mode) in [
        ("http-response", true),
        ("http-response", false),
        ("http-request", true),
    ] {
        let r = Request {
            msg: msg.into(),
            body: b"SQL syntax error; Fatal error".to_vec(),
            async_mode,
            ..Default::default()
        };
        assert_eq!(w.handle(&r).await.action, "allow", "{msg} {async_mode}");
    }
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.hits, c.truncated), (0, 0, 0));
}

#[test]
fn full_event_queue_drops_and_counts() {
    let (tx, _rx) = sync_channel(1);
    let w = Watch::new(common::pm(), 64 * 1024, tx);
    for _ in 0..3 {
        assert!(sink(&w, &Notify::default(), b"Fatal error", 1000));
    }
    let c = w.counters();
    assert_eq!((c.hits, c.events_dropped), (3, 2));
}

#[test]
fn host_from_req_headers_is_case_insensitive() {
    let (w, rx) = pm_watch();
    let mut n = Notify {
        req_headers: vec![("Host".into(), "www.example.com".into())],
        ..Notify::default()
    };
    assert!(sink(&w, &n, b"Fatal error", 1000));
    assert_eq!(event(&rx)["host"], "www.example.com");
    // no host at all: an empty field
    n.req_headers.clear();
    assert!(sink(&w, &n, b"Fatal error", 1000));
    assert_eq!(event(&rx)["host"], "");
}

/// CPU per tap of a 32 KiB response through the whole sink path
/// (decode, scan, event), on the calling thread, for a `--pm-file` list
/// (exact case). No nginx, no socket, no NOTIFY parsing: the cost a sink
/// adds to its connection's read loop. With the README's build flags:
///
/// RUSTFLAGS="-C target-cpu=x86-64-v3 -C llvm-args=-x86-branches-within-32B-boundaries" \
///     cargo test --release --test leak_watch_handler -- --ignored --nocapture --exact cost_per_tap
#[test]
#[ignore]
fn cost_per_tap() {
    use std::time::{Duration, Instant};
    // a BODY payload of a 16 KiB frame (the SDK's default max frame)
    const FRAME: usize = 16 * 1024 - 32;
    const PAGE: usize = 32 * 1024;
    let mut page = Vec::new();
    let mut x: u64 = 1;
    while page.len() < PAGE {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        page.extend_from_slice(
            ["lorem ", "ipsum ", "order ", "<b>x</b> ", "price 10.50 "][(x >> 60) as usize % 5]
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
        let w = Watch::new(Matcher::pm(LIST, false).unwrap(), 64 * 1024, tx);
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
            (c.responses, c.hits, c.events_dropped),
            (all, hits, 0),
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
