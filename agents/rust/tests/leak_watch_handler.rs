//! leak_watch handler: the buffered `handle` path (a held response, a
//! body-less tap) and the event every path writes: NOTIFY fields ->
//! one JSON line per hit.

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
use std::sync::mpsc::{sync_channel, Receiver};

use common::{encode, gz, header, noise, page, Notify, NOT_UTF8};
use phrases::{Matcher, RE_WINDOW};
use watch::{Watch, RES_BODY_MAX};
use xngin_rs::{AgentHandler, Flow, Request, Value, FL_NOTIFY_ASYNC};

const LIST: &str = "SQL syntax error\nTraceback (most recent call last)\nFatal error\n";

fn pm_icase() -> Matcher {
    Matcher::pm(LIST, true).unwrap()
}

/// a watch with an event queue of `cap` lines
fn watch(cap: usize) -> (Watch, Receiver<String>) {
    watch_with(pm_icase(), cap, 64 * 1024)
}

fn watch_with(m: Matcher, cap: usize, max_decoded: usize) -> (Watch, Receiver<String>) {
    let (tx, rx) = sync_channel(cap);
    (Watch::new(m, max_decoded, RES_BODY_MAX, tx), rx)
}

/// The next event: one line, valid JSON.
fn event(rx: &Receiver<String>) -> serde_json::Value {
    let line = rx.try_recv().expect("event");
    assert!(
        !line.contains('\n') && !line.contains('\r'),
        "one line: {line:?}"
    );
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
}

fn keys(e: &serde_json::Value) -> BTreeSet<String> {
    e.as_object().unwrap().keys().cloned().collect()
}

/// A page with `phrase` in the middle.
fn page_with(phrase: &[u8]) -> Vec<u8> {
    let mut p = page(6_000);
    p.splice(3_000..3_000, phrase.iter().copied());
    p
}

/// Run a tap through the sink path in BODY frames of `size`, as the
/// SDK does. Returns whether the sink stopped.
fn sink(w: &Watch, n: &Notify, body: &[u8], size: usize, truncated: bool) -> bool {
    let mut s = w.body_sink(&n.view()).expect("a sink for a response tap");
    for c in body.chunks(size) {
        if s.chunk(c) == Flow::Stop {
            return true;
        }
    }
    s.finish(truncated);
    false
}

const CODINGS: [&str; 6] = ["", "gzip", "zlib", "deflate", "br", "zstd"];

#[tokio::test]
async fn hit_on_identity_and_each_coding() {
    let (w, rx) = watch(16);
    let p = page_with(b"You have an error in your SQL syntax error near '1'");
    for enc in CODINGS {
        let n = Notify::ce(header(enc));
        let v = w.handle(&n.request(&encode(enc, &p), false)).await;
        assert_eq!(v.action, "allow", "{enc}");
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

#[tokio::test]
async fn event_has_the_documented_fields_only() {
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
    let (w, rx) = watch(16);
    w.handle(&n.request(&body, false)).await;
    let held = event(&rx);
    assert_eq!(keys(&held), all);
    assert!(sink(&w, &n, &body, 1000, false));
    let tapped = event(&rx);
    assert_eq!(keys(&tapped), all);
    // both paths write the same event
    for k in all.iter().filter(|k| *k != "ts") {
        assert_eq!(held[k], tapped[k], "{k}");
    }
    // no rule id, no message: a single rule needs neither
    assert!(held.get("rule").is_none() && held.get("msg").is_none());
}

#[tokio::test]
async fn client_ip_from_src_ip() {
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
        let (w, rx) = watch(16);
        w.handle(&n.request(&body, false)).await;
        let held = event(&rx);
        assert!(sink(&w, &n, &body, 999, false));
        let tapped = event(&rx);
        for e in [held, tapped] {
            match want {
                Some(ip) => assert_eq!(e["client_ip"], ip),
                None => assert!(e.get("client_ip").is_none(), "{e}"),
            }
        }
    }
}

#[tokio::test]
async fn x_request_id_from_req_headers() {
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
        let (w, rx) = watch(16);
        w.handle(&n.request(&body, false)).await;
        let held = event(&rx);
        assert!(sink(&w, &n, &body, 4096, false));
        let tapped = event(&rx);
        for e in [held, tapped] {
            match want {
                Some(id) => assert_eq!(e["x_request_id"], id, "{hdrs:?}"),
                None => assert!(e.get("x_request_id").is_none(), "{e}"),
            }
            assert_eq!(e["host"], "shop.example");
        }
    }
}

#[tokio::test]
async fn event_fields_from_client_bytes_are_json_escaped() {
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
    let (w, rx) = watch(16);
    w.handle(&n.request(&body, false)).await;
    let held = event(&rx);
    assert!(sink(&w, &n, &body, 4096, false));
    let tapped = event(&rx);
    for e in [held, tapped] {
        assert_eq!(e["uri"], n.uri.as_str());
        assert_eq!(e["ct"], "text/html; v=\"1\"\r\n");
        assert_eq!(e["host"], "shop.example\"\n");
        assert_eq!(e["x_request_id"], "id\"\n\t\u{1}");
        assert!(e.get("inject").is_none());
    }
}

#[test]
fn event_fields_that_are_not_utf8_are_replaced() {
    // a STR from the engine is the client's bytes: possibly not UTF-8
    let body = page_with(b"SQL syntax error");
    let n = Notify {
        uri: format!("/p?q={NOT_UTF8}\""),
        ct: Some(format!("text/html; x={NOT_UTF8}")),
        req_headers: vec![
            ("host".into(), format!("shop{NOT_UTF8}.example")),
            ("x-request-id".into(), format!("id-{NOT_UTF8}\n")),
        ],
        ..Notify::default()
    };
    let (w, rx) = watch(16);
    assert!(sink(&w, &n, &body, 4096, false));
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

#[tokio::test]
async fn matched_is_the_listed_phrase_never_body_bytes() {
    let (w, rx) = watch(16);
    w.handle(&Notify::default().request(&page_with(b"sql SYNTAX Error"), false))
        .await;
    let e = event(&rx);
    assert_eq!(e["kind"], "pm");
    assert_eq!(e["matched"], "SQL syntax error");
    // exact case by default: no hit at all
    let (w, rx) = watch_with(Matcher::pm(LIST, false).unwrap(), 16, 64 * 1024);
    w.handle(&Notify::default().request(&page_with(b"sql SYNTAX Error"), false))
        .await;
    assert!(rx.try_recv().is_err());
    assert_eq!(w.counters().hits, 0);
}

#[tokio::test]
async fn re_event_reports_the_regex_source() {
    let re = Matcher::re("ORA-\\d{5}\n(?i)fatal error\n", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, 16, 64 * 1024);
    let n = Notify::ce("br");
    w.handle(&n.request(
        &encode("br", &page_with(b"java.sql.SQLException: ORA-00933")),
        false,
    ))
    .await;
    let e = event(&rx);
    assert_eq!(e["kind"], "re");
    assert_eq!(e["matched"], "ORA-\\d{5}");
    assert_eq!(e["encoding"], "br");
    let n = Notify::default();
    assert!(sink(&w, &n, &page_with(b"PHP FATAL ERROR: x"), 100, false));
    let e = event(&rx);
    assert_eq!(
        (e["kind"].as_str(), e["matched"].as_str()),
        (Some("re"), Some("(?i)fatal error"))
    );
}

#[tokio::test]
async fn decode_error_and_partial_counted() {
    let (w, rx) = watch(16);
    let gz_n = Notify::ce("gzip");
    w.handle(&gz_n.request(b"not gzip", false)).await;
    // a cut stream: what decoded is still scanned
    let mut p = b"<p>SQL syntax error</p>".to_vec();
    p.extend(noise(200_000));
    let data = gz(&p);
    w.handle(&gz_n.request(&data[..data.len() / 2], true)).await;
    assert_eq!(event(&rx)["matched"], "SQL syntax error");
    let c = w.counters();
    assert_eq!(
        (c.decode_error, c.decode_partial, c.hits),
        (1, 0, 1),
        "a hit stops decoding: the cut is never reached"
    );
    // cut before the 64 KiB decoded cap: Partial
    let data = gz(&noise(60_000));
    w.handle(&gz_n.request(&data[..data.len() / 2], true)).await;
    let c = w.counters();
    assert_eq!((c.decode_partial, c.responses, c.truncated), (1, 3, 2));
}

#[tokio::test]
async fn whole_body_scans_up_to_max_decoded() {
    // the buffered path honours --max-decoded as the sink does: a hit at
    // ~600 KiB decoded is found at 1 MiB, and past the cap at 64 KiB,
    // gzip-coded or identity. Reaching the cap is a clean decode, and
    // the body counts as truncated.
    let mut p = page(900_000);
    p.splice(600_000..600_000, b"Fatal error".iter().copied());
    for enc in ["", "gzip"] {
        for (dec, hit) in [(64 * 1024, false), (1 << 20, true)] {
            let (w, rx) = watch_with(pm_icase(), 16, dec);
            w.handle(&Notify::ce(enc).request(&encode(enc, &p), false))
                .await;
            let got = rx.try_recv().ok();
            assert_eq!(got.is_some(), hit, "{enc:?} dec {dec}");
            let c = w.counters();
            assert_eq!(
                (
                    c.responses,
                    c.hits,
                    c.truncated,
                    c.decode_partial,
                    c.decode_error
                ),
                (1, hit as u64, !hit as u64, 0, 0),
                "{enc:?} dec {dec}"
            );
        }
    }
}

#[tokio::test]
async fn more_than_one_coding_is_unsupported() {
    // one coding at most: stacked (one list or repeated header lines,
    // `identity` among them too) is neither decoded nor scanned, even
    // with a plain-text hit
    let p = page_with(b"SQL syntax error");
    let many = vec!["gzip".to_string(); 200];
    let cases: [Vec<String>; 5] = [
        vec!["gzip, br".into()],
        vec!["br, gzip".into()],
        vec!["gzip".into(), "zstd".into()],
        vec!["identity".into(), "gzip".into()],
        many,
    ];
    for ces in cases {
        let (w, rx) = watch(16);
        let n = Notify {
            ces,
            ..Notify::default()
        };
        w.handle(&n.request(&p, false)).await;
        assert!(rx.try_recv().is_err());
        let c = w.counters();
        assert_eq!((c.unsupported, c.responses, c.hits), (1, 1, 0));
    }
}

#[tokio::test]
async fn no_hit_and_truncated_flag() {
    let (w, rx) = watch(16);
    w.handle(&Notify::default().request(b"<p>clean</p>", false))
        .await;
    assert!(rx.try_recv().is_err());
    let n = Notify {
        ct: Some("application/json".into()),
        ..Notify::default()
    };
    w.handle(&n.request(b"{\"err\":\"Traceback (most recent call last):\"}", true))
        .await;
    let e = event(&rx);
    assert_eq!(e["truncated"], true);
    assert_eq!(e["ct"], "application/json");
    assert_eq!(e["matched"], "Traceback (most recent call last)");
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.hits), (2, 1, 1));
}

#[tokio::test]
async fn unsupported_encoding_counted() {
    let (w, rx) = watch(16);
    w.handle(&Notify::ce("compress").request(b"SQL syntax error", false))
        .await;
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.unsupported, c.responses), (1, 1));
}

#[tokio::test]
async fn bodyless_tap_is_allowed() {
    // a tap without a body is never offered a sink: the SDK calls handle
    let (w, rx) = watch(16);
    let n = Notify {
        flags: FL_NOTIFY_ASYNC,
        ..Notify::default()
    };
    let v = w.handle(&n.request(b"", false)).await;
    assert_eq!(v.action, "allow");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (c.responses, c.hits, c.unsupported, c.decode_error),
        (1, 0, 0, 0)
    );
}

#[tokio::test]
async fn requests_are_allowed_and_never_scanned() {
    let (w, rx) = watch(16);
    let mut r = Request {
        msg: "http-request".into(),
        body: b"q=SQL syntax error&Fatal error".to_vec(),
        async_mode: true,
        ..Default::default()
    };
    r.fields.insert("uri".into(), Value::Str("/upload".into()));
    r.fields.insert("method".into(), Value::Str("POST".into()));
    r.headers.insert(
        "content-type".into(),
        vec!["application/x-www-form-urlencoded".into()],
    );
    assert_eq!(w.handle(&r).await.action, "allow");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.hits), (0, 0));
}

#[tokio::test]
async fn full_event_queue_drops_and_counts() {
    let (w, _rx) = watch(1);
    for _ in 0..3 {
        w.handle(&Notify::default().request(b"Fatal error", false))
            .await;
    }
    let c = w.counters();
    assert_eq!((c.hits, c.events_dropped), (3, 2));
}

#[tokio::test]
async fn host_from_req_headers_is_case_insensitive() {
    let (w, rx) = watch(16);
    let mut n = Notify {
        req_headers: vec![("Host".into(), "www.example.com".into())],
        ..Notify::default()
    };
    w.handle(&n.request(b"Fatal error", false)).await;
    assert_eq!(event(&rx)["host"], "www.example.com");
    // no host at all: an empty field
    n.req_headers.clear();
    w.handle(&n.request(b"Fatal error", false)).await;
    assert_eq!(event(&rx)["host"], "");
}

/// cargo test --release --test leak_watch_handler -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn microbench_scan_cost() {
    let (w, _rx) = watch(1);
    let mut page = Vec::new();
    let mut x: u64 = 1;
    while page.len() < 32 * 1024 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        page.extend_from_slice(
            ["lorem ", "ipsum ", "order ", "<b>x</b> ", "price 10.50 "][(x >> 60) as usize % 5]
                .as_bytes(),
        );
    }
    for enc in ["", "gzip", "br", "zstd"] {
        let req = Notify::ce(header(enc)).request(&encode(enc, &page), false);
        let n = 5000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            w.handle(&req).await;
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        eprintln!("{enc:9} 32 KiB page: {us:.1} us/response");
    }
}
