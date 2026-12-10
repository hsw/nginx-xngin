//! leak_watch handler: the event a response's sink writes (NOTIFY
//! fields -> one JSON line per hit), `early_verdict`, which allows a
//! request with a body at its NOTIFY, and `handle`, which scans nothing:
//! a body-less response and a body-less request get a plain allow, and a
//! body-less response is counted.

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

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::mpsc::sync_channel;

use common::{encode, gz, header, page, MAX_DECODED};
use phrases::{Matcher, RE_WINDOW};
use tap::{
    assert_mode_action, drive, drive_held, drive_held_pieces, event, pm_watch, pm_watch_action,
    ts_masked, watch_with, Notify, LIST,
};
use watch::{Action, Watch};
use xngin_rs::{AgentHandler, NotifyView, Request, FL_NOTIFY_FULL_BODY};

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
        "full_body",
        "mode",
        "action",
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
    assert_mode_action(&e, "tap", "log");
    assert_eq!(e["client_ip"], "192.0.2.7");
    assert_eq!(e["x_request_id"], "req-7f3a");
    // no rule id, no message: a single rule needs neither
    assert!(e.get("rule").is_none() && e.get("msg").is_none());
}

#[test]
fn full_body_from_the_notify_flag() {
    // FULL_BODY: the scanned body is the upstream body from byte 0, not
    // the client's 206 window; the event says so
    let p = page_with(b"Fatal error");
    for full in [false, true] {
        let mut n = Notify::default();
        if full {
            n.flags |= FL_NOTIFY_FULL_BODY;
        }
        let (w, rx) = pm_watch();
        assert!(sink(&w, &n, &p, 1000));
        assert_eq!(event(&rx)["full_body"], full, "{full}");
    }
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
    assert_eq!(ts_masked(&watch::json_line(&e)), ts_masked(&line));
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
    let (w, rx) = watch_with(Matcher::pm(LIST, false).unwrap(), MAX_DECODED);
    assert!(!sink(&w, &Notify::default(), &body, 1000));
    assert!(rx.try_recv().is_err());
    assert_eq!(w.counters().hits, 0);
}

#[test]
fn re_event_reports_the_regex_source() {
    let re = Matcher::re("ORA-\\d{5}\n(?i)fatal error\n", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, MAX_DECODED);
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
    // stopped at the first byte: counted, not aborted
    assert_eq!((c.unsupported, c.responses, c.aborted), (1, 1, 0));
}

#[tokio::test]
async fn handle_allows_without_scanning() {
    // everything without a sink reaches handle, which never scans: a
    // response without a body (never offered a sink; counted, a held
    // one in `held` too) and a request without one; under deny too
    for action in [Action::Log, Action::Deny(403)] {
        let (w, rx) = pm_watch_action(action);
        for (msg, async_mode) in [
            ("http-response", true),
            ("http-response", false),
            ("http-request", true),
            ("http-request", false),
        ] {
            let r = Request {
                msg: msg.into(),
                body: b"SQL syntax error; Fatal error".to_vec(),
                async_mode,
                ..Default::default()
            };
            let v = w.handle(&r).await;
            assert_eq!(v.action, "allow", "{msg} {async_mode}");
            assert!(v.status.is_none() && v.reason.is_none());
        }
        assert!(rx.try_recv().is_err());
        let c = w.counters();
        assert_eq!(
            (c.responses, c.held, c.hits, c.held_hits, c.truncated),
            (2, 1, 0, 0, 0)
        );
    }
}

#[tokio::test]
async fn early_verdict_allows_requests_only() {
    // a request with a body is allowed at its NOTIFY (the engine then
    // sends no BODY frames); a response is never asked here (a sink
    // takes it), and gets None if it were
    for action in [Action::Log, Action::Deny(403)] {
        let (w, rx) = pm_watch_action(action);
        for async_mode in [false, true] {
            let r = Request {
                msg: "http-request".into(),
                async_mode,
                ..Default::default()
            };
            let v = w.early_verdict(&r).await.expect("an early verdict");
            assert_eq!(v.action, "allow");
            assert!(v.status.is_none() && v.reason.is_none());
            let r = Request {
                msg: "http-response".into(),
                async_mode,
                ..Default::default()
            };
            assert!(w.early_verdict(&r).await.is_none());
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(w.counters().responses, 0);
    }
}

#[tokio::test]
async fn header_only_held_response_counted_like_an_empty_body() {
    // a held response that ends with its NOTIFY gets the counters an
    // empty held body gets through a sink, `held` included
    let ces: [&[&str]; 4] = [&[], &["gzip"], &["compress"], &["gzip", "br"]];
    let (by_handle, _rx) = pm_watch_action(Action::Deny(403));
    let (by_sink, _rx2) = pm_watch_action(Action::Deny(403));
    for ce in ces {
        let mut r = Request {
            msg: "http-response".into(),
            ..Default::default()
        };
        if !ce.is_empty() {
            let v = ce.iter().map(|s| s.to_string()).collect();
            r.headers.insert("content-encoding".into(), v);
        }
        assert_eq!(by_handle.handle(&r).await.action, "allow");
        let n = Notify {
            ces: ce.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
        .held();
        let (_, end) = drive_held_pieces(&by_sink, &n.view(), &[]);
        assert!(end.verdict().is_none());
    }
    let (h, s) = (by_handle.counters(), by_sink.counters());
    let pick = |c: watch::Counters| (c.responses, c.held, c.unsupported, c.no_encoding, c.hits);
    assert_eq!(pick(h), (4, 4, 2, 1, 0));
    assert_eq!(pick(h), pick(s));
}

#[test]
fn held_deny_event_and_full_queue() {
    // a held deny writes an event with every documented field, `mode`
    // and `action` included; a full queue drops the event, not the deny,
    // and the hit is still counted
    let (tx, rx) = sync_channel(1);
    let w = Watch::new(tap::pm(), MAX_DECODED, tx).with_action(Action::Deny(502));
    let n = Notify::ce("gzip").held();
    let body = gz(&page_with(b"Fatal error"));
    for _ in 0..3 {
        let (_, end) = drive_held(&w, &n.view(), &body, 1000);
        tap::assert_leak_deny(end.verdict(), 502);
    }
    let e = event(&rx);
    assert_mode_action(&e, "hold", "deny");
    assert_eq!(e["encoding"], "gzip");
    assert_eq!(e["matched"], "Fatal error");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (c.responses, c.held, c.hits, c.held_hits, c.events_dropped),
        (3, 3, 3, 3, 2)
    );
}

#[tokio::test]
async fn header_only_tap_counted_like_an_empty_body() {
    // a tap that ends with its NOTIFY (Content-Length: 0) gets the
    // counters an empty body gets through a sink, coding included
    let taps: [(&[&str], bool); 5] = [
        (&[], false),
        (&["gzip"], false),
        (&["compress"], false),
        (&["gzip", "br"], false),
        (&["gzip"], true),
    ];
    let (by_handle, _rx) = pm_watch();
    let (by_sink, _rx2) = pm_watch();
    for (ce, truncated) in taps {
        let mut r = Request {
            msg: "http-response".into(),
            async_mode: true,
            body_truncated: truncated,
            ..Default::default()
        };
        if !ce.is_empty() {
            let v = ce.iter().map(|s| s.to_string()).collect();
            r.headers.insert("content-encoding".into(), v);
        }
        assert_eq!(by_handle.handle(&r).await.action, "allow");
        let n = Notify {
            ces: ce.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        drive(&by_sink, &n.view(), b"", 5, truncated);
    }
    let (h, s) = (by_handle.counters(), by_sink.counters());
    let pick = |c: watch::Counters| {
        (
            c.responses,
            c.unsupported,
            c.no_encoding,
            c.truncated,
            c.hits,
        )
    };
    assert_eq!(pick(h), (5, 2, 1, 1, 0));
    assert_eq!(pick(h), pick(s));
}

#[test]
fn full_event_queue_drops_and_counts() {
    let (tx, _rx) = sync_channel(1);
    let w = Watch::new(tap::pm(), MAX_DECODED, tx);
    for _ in 0..3 {
        assert!(sink(&w, &Notify::default(), b"Fatal error", 1000));
    }
    let c = w.counters();
    assert_eq!((c.hits, c.events_dropped), (3, 2));
}

#[test]
fn hits_counted_per_list_entry() {
    // LIST: SQL syntax error, Traceback (...), Fatal error; a dropped
    // event counts too, as in `hits`
    let (tx, _rx) = sync_channel(1);
    let w = Watch::new(tap::pm(), MAX_DECODED, tx);
    for body in [&b"Fatal error"[..], b"SQL syntax error", b"x Fatal error"] {
        assert!(sink(&w, &Notify::default(), body, 1000));
    }
    assert!(!sink(&w, &Notify::default(), b"nothing", 1000));
    let h = w.counters_handle();
    let by_entry: Vec<(String, u64)> = LIST.lines().map(String::from).zip([1, 0, 2]).collect();
    assert_eq!(w.list_handle().pattern_hits(), by_entry);
    assert_eq!((h.counters().hits, h.counters().events_dropped), (3, 2));
    let j = h.counters().json();
    for k in [
        "responses",
        "truncated",
        "decode_partial",
        "decode_error",
        "unsupported",
        "no_encoding",
        "sniffed",
        "hits",
        "events_dropped",
        "aborted",
        "held",
        "held_hits",
    ] {
        assert!(j[k].is_u64(), "{k}: {j}");
        assert!(h.counters().to_string().contains(&format!("{k}=")), "{k}");
    }
    assert_eq!(j["hits"], 3);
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

#[test]
fn event_line_is_pinned() {
    // the exact line, ts aside: keys sorted, as a serde_json map writes
    // them; a reader may depend on the order and spelling
    let mut n = Notify::ce("gzip");
    n.src_ip = Some("192.0.2.7".parse().unwrap());
    n.req_headers
        .push(("x-request-id".into(), "req-\"7f3a\"\u{2028}".into()));
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, &gz(&page_with(b"Fatal error")), 1000));
    let tap = rx.try_recv().expect("event");
    assert_eq!(
        ts_masked(&tap),
        concat!(
            r#"{"action":"log","client_ip":"192.0.2.7","ct":"text/html","encoding":"gzip","#,
            r#""full_body":false,"host":"shop.example","kind":"pm","matched":"Fatal error","#,
            r#""method":"GET","mode":"tap","request_id":"rid-1","status":500,"truncated":false,"#,
            r#""ts":TS,"uri":"/p?x=1","x_request_id":"req-\"7f3a\"\u2028"}"#,
        )
    );

    // no src-ip (a unix-socket client), no x-request-id: no such keys
    let (w, rx) = pm_watch();
    assert!(sink(
        &w,
        &Notify::default(),
        &page_with(b"Fatal error"),
        1000
    ));
    let bare = rx.try_recv().expect("event");
    assert_eq!(
        ts_masked(&bare),
        concat!(
            r#"{"action":"log","ct":"text/html","encoding":"","full_body":false,"#,
            r#""host":"shop.example","kind":"pm","matched":"Fatal error","method":"GET","#,
            r#""mode":"tap","request_id":"rid-1","status":500,"truncated":false,"ts":TS,"#,
            r#""uri":"/p?x=1"}"#,
        )
    );

    let mut n = Notify::default().held();
    n.src_ip = Some("2001:db8::1".parse().unwrap());
    n.uri = "/a?b=\u{e9}\t".into();
    let (w, rx) = pm_watch_action(Action::Deny(502));
    let (_, end) = drive_held_pieces(&w, &n.view(), &[b"x Traceback (most recent call last)"]);
    tap::assert_leak_deny(end.verdict(), 502);
    let held = rx.try_recv().expect("event");
    assert_eq!(
        ts_masked(&held),
        concat!(
            r#"{"action":"deny","client_ip":"2001:db8::1","ct":"text/html","encoding":"","#,
            r#""full_body":false,"host":"shop.example","kind":"pm","#,
            r#""matched":"Traceback (most recent call last)","method":"GET","mode":"hold","#,
            r#""request_id":"rid-1","status":500,"truncated":false,"ts":TS,"#,
            "\"uri\":\"/a?b=\u{e9}\\t\"}",
        )
    );
}
