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
    assert_mode_action, assert_time_stamp, at, drive, drive_held, drive_held_pieces, drive_pieces,
    event, event_of, matched, pm_watch, pm_watch_action, watch_with, Notify, LIST,
};
use watch::{Action, Watch};
use xngin_rs::{AgentHandler, NotifyView, Request, FL_NOTIFY_FULL_BODY};

fn keys(e: &serde_json::Value) -> BTreeSet<String> {
    e.as_object().unwrap().keys().cloned().collect()
}

/// Where [`page_with`] puts its phrase.
const PHRASE_AT: usize = 3_000;

/// A page with `phrase` in the middle, at [`PHRASE_AT`].
fn page_with(phrase: &[u8]) -> Vec<u8> {
    let mut p = page(6_000);
    p.splice(PHRASE_AT..PHRASE_AT, phrase.iter().copied());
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
        assert_eq!(at(&e, "leak_watch/kind"), "pm", "{enc}");
        assert_eq!(matched(&e), "SQL syntax error", "{enc}");
        assert_eq!(at(&e, "request/hostname"), "shop.example");
        assert_eq!(at(&e, "request/method"), "GET");
        assert_eq!(at(&e, "request/uri"), "/p?x=1");
        assert_eq!(at(&e, "response/http_code"), 500);
        assert_eq!(at(&e, "unique_id"), "rid-1");
        assert_eq!(at(&e, "response/headers/Content-Type"), "text/html");
        assert_eq!(at(&e, "leak_watch/encoding"), header(enc), "{enc}");
        assert_eq!(at(&e, "leak_watch/truncated"), false);
        assert_time_stamp(&e);
        let frag = at(&e, "response/body").as_str().unwrap();
        assert!(
            frag.contains("SQL syntax error near"),
            "{enc}: decoded bytes"
        );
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
    let want = |k: &[&str]| k.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    let mut n = Notify::ce("gzip");
    n.src_ip = Some("192.0.2.7".parse().unwrap());
    n.content_length = Some(1234);
    n.req_headers
        .as_mut()
        .unwrap()
        .push(("x-request-id".into(), "req-7f3a".into()));
    let body = gz(&page_with(b"Fatal error"));
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, &body, 1000));
    let e = event(&rx);
    let t = &e["transaction"];
    assert_eq!(
        keys(t),
        want(&[
            "client_ip",
            "time_stamp",
            "server_id",
            "unique_id",
            "is_interrupted",
            "request",
            "response",
            "producer",
            "messages",
            "leak_watch",
        ])
    );
    assert_eq!(
        keys(&t["request"]),
        want(&["method", "http_version", "hostname", "uri", "headers"])
    );
    assert_eq!(
        keys(&t["response"]),
        want(&["body", "http_code", "headers"])
    );
    assert_eq!(
        keys(&t["producer"]),
        want(&["modsecurity", "connector", "secrules_engine"])
    );
    assert_eq!(t["messages"].as_array().unwrap().len(), 1);
    assert_eq!(keys(&t["messages"][0]), want(&["message", "details"]));
    assert_eq!(
        keys(&t["messages"][0]["details"]),
        want(&["match", "ruleId", "file", "lineNumber", "data"])
    );
    assert_eq!(
        keys(&t["leak_watch"]),
        want(&[
            "mode",
            "action",
            "kind",
            "encoding",
            "truncated",
            "full_body"
        ])
    );
    assert_mode_action(&e, "tap", "log");
    assert_eq!(at(&e, "client_ip"), "192.0.2.7");
    // the client's own ID is a request header like any other
    assert_eq!(at(&e, "request/headers/x-request-id"), "req-7f3a");
    assert_eq!(at(&e, "response/headers/Content-Length"), "1234");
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
        assert_eq!(at(&event(&rx), "leak_watch/full_body"), full, "{full}");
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
            Some(ip) => assert_eq!(at(&e, "client_ip"), ip),
            None => assert!(at(&e, "client_ip").is_null(), "{e}"),
        }
    }
}

#[test]
fn unique_id_is_request_id_only() {
    // `request-id` is the unique_id; X-Request-ID is never a fallback,
    // only a header in request.headers
    let body = page_with(b"PHP Fatal error: Uncaught");
    for rid in [Some("rid-9"), Some(""), None] {
        let mut n = Notify {
            request_id: rid.map(String::from),
            ..Notify::default()
        };
        n.req_headers
            .as_mut()
            .unwrap()
            .push(("X-Request-ID".into(), "4bf92f35-0002".into()));
        let (w, rx) = pm_watch();
        assert!(sink(&w, &n, &body, 4096));
        let e = event(&rx);
        match rid {
            Some(id) if !id.is_empty() => assert_eq!(at(&e, "unique_id"), id),
            // empty or absent (no request inspection): no field
            _ => assert!(at(&e, "unique_id").is_null(), "{e}"),
        }
        assert_eq!(at(&e, "request/headers/X-Request-ID"), "4bf92f35-0002");
        assert_eq!(at(&e, "request/hostname"), "shop.example");
    }
}

#[test]
fn repeated_headers_are_joined() {
    // grouped ASCII case-insensitively under the first spelling, in
    // wire order of first occurrence; values joined with ", ", a cookie's
    // with "; "
    let n = Notify {
        req_headers: Some(
            [
                ("Host", "shop.example"),
                ("Cookie", "a=1"),
                ("Accept", "text/html"),
                ("cookie", "b=2"),
                ("ACCEPT", "*/*"),
                ("host", "other.example"),
            ]
            .map(|(k, v)| (k.into(), v.into()))
            .into(),
        ),
        res_headers: [
            ("Set-Cookie", "s=1"),
            ("Vary", "Accept"),
            ("set-cookie", "t=2"),
        ]
        .map(|(k, v)| (k.into(), v.into()))
        .into(),
        ..Notify::default()
    };
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, b"x Fatal error y", 1000));
    let line = rx.try_recv().expect("event");
    let e = event_of(&line);
    assert_eq!(
        *at(&e, "request/headers"),
        serde_json::json!({
            "Host": "shop.example, other.example",
            "Cookie": "a=1; b=2",
            "Accept": "text/html, */*",
        })
    );
    // the first Host, not the joined value
    assert_eq!(at(&e, "request/hostname"), "shop.example");
    assert!(
        line.contains(
            r#""headers":{"Host":"shop.example, other.example","Cookie":"a=1; b=2","Accept""#
        ),
        "wire order: {line}"
    );
    assert_eq!(
        *at(&e, "response/headers"),
        serde_json::json!({
            "Set-Cookie": "s=1, t=2",
            "Vary": "Accept",
            "Content-Type": "text/html",
        })
    );
    // a repeated `headers` field reads as one list
    let n2 = Notify {
        ces: vec!["gzip".into()],
        ces_split: true,
        ..n
    };
    assert!(sink(&w, &n2, &gz(b"x Fatal error y"), 1000));
    let e = event(&rx);
    assert_eq!(at(&e, "response/headers/Set-Cookie"), "s=1, t=2");
    assert_eq!(at(&e, "response/headers/content-encoding"), "gzip");
}

#[test]
fn absent_req_headers_and_response_headers_added() {
    // req-headers filtered out or dropped to fit the frame: no
    // request.headers, no hostname
    let n = Notify {
        req_headers: None,
        ct: None,
        http_version: None,
        ..Notify::default()
    };
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, b"Fatal error", 1000));
    let e = event(&rx);
    for k in [
        "request/headers",
        "request/hostname",
        "request/http_version",
        "response/headers",
    ] {
        assert!(at(&e, k).is_null(), "{k}: {e}");
    }
    assert_eq!(
        keys(at(&e, "request")),
        ["method", "uri"].map(String::from).into()
    );
    // Content-Type and Content-Length from their own fields, unless the
    // headers have them (any spelling)
    let mut n = Notify {
        content_length: Some(6556),
        ..Notify::default()
    };
    assert!(sink(&w, &n, b"Fatal error", 1000));
    let e = event(&rx);
    assert_eq!(
        *at(&e, "response/headers"),
        serde_json::json!({"Content-Type": "text/html", "Content-Length": "6556"})
    );
    assert_eq!(at(&e, "request/http_version"), "1.1");
    n.res_headers = vec![
        ("content-type".into(), "text/plain".into()),
        ("Content-length".into(), "7".into()),
    ];
    assert!(sink(&w, &n, b"Fatal error", 1000));
    let e = event(&rx);
    assert_eq!(
        *at(&e, "response/headers"),
        serde_json::json!({"content-type": "text/plain", "Content-length": "7"})
    );
}

#[test]
fn event_fields_from_client_bytes_are_json_escaped() {
    let body = page_with(b"SQL syntax error");
    let n = Notify {
        uri: "/p?q=\"x\"\n{\"inject\":1}\\".into(),
        ct: Some("text/html; v=\"1\"\r\n".into()),
        req_headers: Some(vec![
            ("host".into(), "shop.example\"\n".into()),
            ("x-request-id".into(), "id\"\n\t\u{1}".into()),
        ]),
        ..Notify::default()
    };
    let (w, rx) = pm_watch();
    assert!(sink(&w, &n, &body, 4096));
    let e = event(&rx);
    assert_eq!(at(&e, "request/uri"), n.uri.as_str());
    assert_eq!(
        at(&e, "response/headers/Content-Type"),
        "text/html; v=\"1\"\r\n"
    );
    assert_eq!(at(&e, "request/hostname"), "shop.example\"\n");
    assert_eq!(at(&e, "request/headers/x-request-id"), "id\"\n\t\u{1}");
    assert!(at(&e, "inject").is_null() && e.get("inject").is_none());
}

#[test]
fn event_line_has_no_raw_line_separators() {
    // JSON allows U+2028/U+2029 (and U+0085) raw in a string, but some
    // JSON-lines readers split lines on them: they come escaped, in the
    // body fragment and the headers too
    let n = Notify {
        uri: "/p?a=\u{85}b\u{2028}c\u{2029}d".into(),
        req_headers: Some(vec![("x-a".into(), "1\u{2028}2".into())]),
        res_headers: vec![("x-b".into(), "3\u{2029}4\n".into())],
        ..Notify::default()
    };
    let (w, rx) = pm_watch();
    let body = "a\u{2028}\u{85} Fatal error \u{2029}\r\nz";
    assert!(sink(&w, &n, body.as_bytes(), 4096));
    let line = rx.try_recv().expect("event");
    for raw in ['\u{85}', '\u{2028}', '\u{2029}', '\n', '\r'] {
        assert!(!line.contains(raw), "{raw:?}: {line:?}");
    }
    assert!(
        line.contains(r"\u2028") && line.contains(r"\u0085"),
        "{line}"
    );
    let e = event_of(&line);
    assert_eq!(at(&e, "request/uri"), n.uri.as_str());
    assert_eq!(at(&e, "request/headers/x-a"), "1\u{2028}2");
    assert_eq!(at(&e, "response/headers/x-b"), "3\u{2029}4\n");
    assert_eq!(at(&e, "response/body"), body);
}

#[test]
fn event_fields_that_are_not_utf8_are_replaced() {
    // a STR from the engine is the client's bytes, possibly not UTF-8:
    // encode with a marker, then turn the marker into ff fe fd
    const MARK: &str = "\x7f\x7f\x7f";
    let n = Notify {
        uri: format!("/p?q={MARK}\""),
        ct: Some(format!("text/html; x={MARK}")),
        req_headers: Some(vec![
            ("host".into(), format!("shop{MARK}.example")),
            ("x-request-id".into(), format!("id-{MARK}\n")),
        ]),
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
    let body = b"a\xff\xfe SQL syntax error \xc3z";
    assert!(drive(&w, &v, body, 4096, false).1);
    let e = event(&rx);
    for (k, keep) in [
        ("request/uri", "/p?q="),
        ("response/headers/Content-Type", "text/html; x="),
        ("request/hostname", "shop"),
        ("request/headers/host", "shop"),
        ("request/headers/x-request-id", "id-"),
    ] {
        let s = at(&e, k).as_str().unwrap_or_else(|| panic!("{k}: {e}"));
        assert!(s.starts_with(keep) && s.contains('\u{fffd}'), "{k}: {s:?}");
    }
    assert!(at(&e, "request/uri").as_str().unwrap().ends_with('"'));
    assert!(at(&e, "request/headers/x-request-id")
        .as_str()
        .unwrap()
        .ends_with('\n'));
    assert_eq!(matched(&e), "SQL syntax error");
    assert_eq!(
        at(&e, "response/body"),
        "a\u{fffd}\u{fffd} SQL syntax error \u{fffd}z"
    );
}

#[test]
fn matched_is_the_listed_phrase_body_bytes_are_data() {
    // the message is the list line as written; the body's own bytes
    // (its case under --pm-icase) are in details.data and the fragment
    let body = page_with(b"sql SYNTAX Error");
    let (w, rx) = pm_watch();
    assert!(sink(&w, &Notify::default(), &body, 1000));
    let e = event(&rx);
    assert_eq!(at(&e, "leak_watch/kind"), "pm");
    assert_eq!(matched(&e), "SQL syntax error");
    assert_eq!(
        at(&e, "messages/0/details/data"),
        "Matched Data: sql SYNTAX Error"
    );
    // LIST's first line
    assert_eq!(at(&e, "messages/0/details/ruleId"), "1");
    assert_eq!(at(&e, "messages/0/details/lineNumber"), "1");
    let frag = at(&e, "response/body").as_str().unwrap();
    assert!(frag.contains("sql SYNTAX Error"), "{frag}");
    // exact case by default: no hit at all
    let (w, rx) = watch_with(Matcher::pm(LIST, false).unwrap(), MAX_DECODED);
    assert!(!sink(&w, &Notify::default(), &body, 1000));
    assert!(rx.try_recv().is_err());
    assert_eq!(w.counters().hits, 0);
}

#[test]
fn messages_list_every_line_of_the_hit_window() {
    // the lines that matched in the first hit's window, the reported
    // one first, each with its own line number and bytes; the metrics
    // count the first one only
    let list = "# leaks\nSQL syntax error\n\nTraceback (most recent call last)\nFatal error\n";
    let (w, rx) = watch_with(Matcher::pm(list, false).unwrap(), MAX_DECODED);
    let w = w.with_list_path("/etc/leak_watch/leaks.txt");
    let body = b"x Fatal error, then SQL syntax error, Fatal error again";
    assert!(sink(&w, &Notify::default(), body, 4096));
    let e = event(&rx);
    let m = at(&e, "messages").as_array().unwrap();
    let got: Vec<_> = m
        .iter()
        .map(|m| {
            let d = &m["details"];
            (
                m["message"].as_str().unwrap(),
                d["lineNumber"].as_str().unwrap(),
                d["ruleId"].as_str().unwrap(),
                d["data"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("Fatal error", "5", "5", "Matched Data: Fatal error"),
            (
                "SQL syntax error",
                "2",
                "2",
                "Matched Data: SQL syntax error"
            ),
        ]
    );
    assert_eq!(
        at(&e, "messages/1/details/match"),
        "Matched \"Operator `PmFromFile' with parameter `/etc/leak_watch/leaks.txt' \
         against variable `RESPONSE_BODY' (Value: `SQL syntax error' )"
    );
    assert_eq!(
        at(&e, "messages/1/details/file"),
        "/etc/leak_watch/leaks.txt"
    );
    assert_eq!(w.counters().hits, 1);
    let by_entry: Vec<u64> = w.list_handle().pattern_hits().iter().map(|h| h.1).collect();
    assert_eq!(by_entry, [0, 0, 1]);
}

#[test]
fn context_zero_writes_no_body_byte() {
    let (w, rx) = pm_watch();
    let w = w.with_context(0);
    assert!(sink(
        &w,
        &Notify::default(),
        &page_with(b"Fatal error"),
        1000
    ));
    let line = rx.try_recv().expect("event");
    let e = event_of(&line);
    assert!(at(&e, "response/body").is_null(), "{e}");
    assert!(at(&e, "messages/0/details/data").is_null(), "{e}");
    // no list path given: `-`; no Value
    assert_eq!(
        at(&e, "messages/0/details/match"),
        "Matched \"Operator `PmFromFile' with parameter `-' against variable `RESPONSE_BODY'"
    );
    assert_eq!(at(&e, "messages/0/details/file"), "-");
    assert_eq!(matched(&e), "Fatal error");
    assert!(!line.contains("item-"), "{line}");
}

#[test]
fn context_bytes_range() {
    assert_eq!(watch::context_bytes("4096"), Ok(4096));
    assert_eq!(watch::context_bytes("0"), Ok(0));
    assert_eq!(watch::context_bytes("65536"), Ok(watch::CONTEXT_MAX));
    assert_eq!(
        watch::context_bytes("65537"),
        Err("--context is at most 65536 (64 KiB)".into())
    );
    for bad in ["", "4k", "-1", " 1", "0x10"] {
        assert_eq!(
            watch::context_bytes(bad),
            Err(format!("bad --context: {bad}"))
        );
    }
    // more than usize holds: not a number, not too large
    assert!(watch::context_bytes("99999999999999999999999")
        .unwrap_err()
        .starts_with("bad --context"));
}

#[test]
fn fragment_in_event_is_decoded_bytes_around_the_match() {
    // a gzip body: the fragment is the decoded body, up to --context
    // bytes each side of the match
    let phrase = b"Fatal error";
    let p = page_with(phrase);
    let (w, rx) = pm_watch();
    let w = w.with_context(64);
    assert!(sink(&w, &Notify::ce("gzip"), &gz(&p), 1000));
    let e = event(&rx);
    let end = PHRASE_AT + phrase.len();
    let want = String::from_utf8(p[PHRASE_AT - 64..end + 64].to_vec()).unwrap();
    assert_eq!(at(&e, "response/body"), want.as_str());
    assert_eq!(
        at(&e, "messages/0/details/data"),
        "Matched Data: Fatal error"
    );
    assert_eq!(at(&e, "leak_watch/encoding"), "gzip");
    // the default context: 4096 each side, or the body's ends
    let (w, rx) = pm_watch();
    assert!(sink(&w, &Notify::ce("gzip"), &gz(&p), 1000));
    let e = event(&rx);
    assert_eq!(
        at(&e, "response/body"),
        String::from_utf8(p).unwrap().as_str()
    );
}

#[test]
fn long_match_cut_at_the_context_is_marked_in_the_event() {
    // a match longer than --context: its first context bytes, then
    // ` (N bytes omitted)`, alike in response.body, details.data and
    // the Value of details.match
    let re = Matcher::re("secret[a-z]*", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, MAX_DECODED);
    let w = w.with_context(4);
    assert!(sink(
        &w,
        &Notify::default(),
        b"xxsecretaaaaaaaaaaaaYY",
        1000
    ));
    let e = event(&rx);
    assert_eq!(at(&e, "response/body"), "xxsecr (14 bytes omitted)YY");
    assert_eq!(
        at(&e, "messages/0/details/data"),
        "Matched Data: secr (14 bytes omitted)"
    );
    assert_eq!(
        at(&e, "messages/0/details/match"),
        "Matched \"Operator `Rx' with parameter `-' against variable `RESPONSE_BODY' \
         (Value: `secr (14 bytes omitted)' )"
    );
}

#[test]
fn line_matched_wholly_before_the_tail_has_no_data() {
    // `ab\B` matches only once the next piece completes `é` (an
    // incomplete character is no word character): by then `ab` lies
    // before the 1-byte tail, so nothing of it is kept
    let re = Matcher::re("Z\nab\\B", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, MAX_DECODED);
    let w = w.with_context(1);
    let v = Notify::default().view();
    assert!(drive_pieces(&w, &v, &[b"ab\xc3", b"\xa9Z"], false).1);
    let e = event(&rx);
    assert_eq!(matched(&e), "Z");
    assert_eq!(at(&e, "messages/0/details/data"), "Matched Data: Z");
    assert_eq!(at(&e, "messages/1/message"), "ab\\B");
    assert!(at(&e, "messages/1/details/data").is_null(), "{e}");
    assert_eq!(
        at(&e, "messages/1/details/match"),
        "Matched \"Operator `Rx' with parameter `-' against variable `RESPONSE_BODY' \
         (Value: ` (2 bytes omitted)' )"
    );
}

#[test]
fn event_lists_at_most_16_lines_each_with_its_bytes() {
    // 20 lines in the body: the first 16 by position, each message with
    // its own line number and matched bytes
    let list: String = (0..20).map(|i| format!("tok{i:02}x\n")).collect();
    let (w, rx) = watch_with(Matcher::pm(&list, false).unwrap(), MAX_DECODED);
    let body: String = (0..20).map(|i| format!("tok{i:02}x ")).collect();
    assert!(sink(&w, &Notify::default(), body.as_bytes(), 1 << 16));
    let e = event(&rx);
    let msgs = at(&e, "messages").as_array().unwrap();
    assert_eq!(msgs.len(), 16, "{e}");
    for (k, m) in msgs.iter().enumerate() {
        let tok = format!("tok{k:02}x");
        assert_eq!(m["message"], tok.as_str());
        assert_eq!(m["details"]["lineNumber"], (k + 1).to_string());
        assert_eq!(m["details"]["data"], format!("Matched Data: {tok}"));
    }
}

#[test]
fn re_event_reports_the_regex_source() {
    let re = Matcher::re("ORA-\\d{5}\n(?i)fatal error\n", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, MAX_DECODED);
    let w = w.with_list_path("/etc/leak_watch/re.txt");
    let n = Notify::ce("br");
    let body = encode("br", &page_with(b"java.sql.SQLException: ORA-00933"));
    assert!(sink(&w, &n, &body, 1000));
    let e = event(&rx);
    assert_eq!(at(&e, "leak_watch/kind"), "re");
    assert_eq!(matched(&e), "ORA-\\d{5}");
    assert_eq!(at(&e, "leak_watch/encoding"), "br");
    assert_eq!(
        at(&e, "messages/0/details/match"),
        "Matched \"Operator `Rx' with parameter `/etc/leak_watch/re.txt' against \
         variable `RESPONSE_BODY' (Value: `ORA-00933' )"
    );
    assert_eq!(at(&e, "messages/0/details/data"), "Matched Data: ORA-00933");
    let n = Notify::default();
    assert!(sink(&w, &n, &page_with(b"PHP FATAL ERROR: x"), 100));
    let e = event(&rx);
    assert_eq!(
        (at(&e, "leak_watch/kind").as_str(), matched(&e).as_str()),
        (Some("re"), Some("(?i)fatal error"))
    );
    assert_eq!(at(&e, "messages/0/details/lineNumber"), "2");
}

#[test]
fn event_message_is_the_whole_regex_line_however_long() {
    // a verbose regex whose comment makes the line 100 KiB: the match
    // and its data stay small, messages[].message is the whole line,
    // not cut at --context (no byte bound on an event)
    let line = format!("(?x) ORA- \\d{{5}} # {}", "c".repeat(100 * 1024));
    let re = Matcher::re(&format!("{line}\n"), false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, MAX_DECODED);
    assert!(sink(&w, &Notify::default(), &page_with(b"ORA-00933"), 1000));
    let e = event(&rx);
    assert_eq!(at(&e, "messages").as_array().unwrap().len(), 1);
    assert_eq!(at(&e, "messages/0/message"), line.as_str());
    assert_eq!(at(&e, "messages/0/details/data"), "Matched Data: ORA-00933");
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
    assert_eq!(at(&e, "leak_watch/encoding"), "gzip");
    assert_eq!(matched(&e), "Fatal error");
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
    let taps: [(&[&str], bool); 6] = [
        (&[], false),
        // one empty value: no coding, as without the header
        (&[""], false),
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
    assert_eq!(pick(h), (6, 2, 2, 1, 0));
    assert_eq!(pick(h), pick(s));
}

#[test]
fn full_event_queue_drops_and_counts() {
    let (tx, rx) = sync_channel(1);
    let w = Watch::new(tap::pm(), MAX_DECODED, tx);
    for _ in 0..3 {
        assert!(sink(&w, &Notify::default(), b"Fatal error", 1000));
    }
    let c = w.counters();
    assert_eq!((c.hits, c.events_dropped), (3, 2));
    // the writer is gone: its queue's slot free, the event dropped all
    // the same
    assert_eq!(rx.try_recv().map(|_| ()), Ok(()));
    drop(rx);
    assert!(sink(&w, &Notify::default(), b"Fatal error", 1000));
    let c = w.counters();
    assert_eq!((c.hits, c.events_dropped), (4, 3));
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
}

#[test]
fn host_from_req_headers_is_case_insensitive() {
    let (w, rx) = pm_watch();
    let mut n = Notify {
        req_headers: Some(vec![("Host".into(), "www.example.com".into())]),
        ..Notify::default()
    };
    assert!(sink(&w, &n, b"Fatal error", 1000));
    assert_eq!(at(&event(&rx), "request/hostname"), "www.example.com");
    // no host at all: no hostname; an empty req-headers: no headers
    n.req_headers = Some(Vec::new());
    assert!(sink(&w, &n, b"Fatal error", 1000));
    let e = event(&rx);
    assert!(at(&e, "request/hostname").is_null());
    assert!(at(&e, "request/headers").is_null(), "{e}");
}

/// Fields leak_watch never writes: what a ModSecurity record may hold
/// and leak_watch never knows, and `x_request_id`, which `unique_id`
/// carries.
const NEVER: [&str; 12] = [
    "client_port",
    "host_ip",
    "host_port",
    "reference",
    "ver",
    "rev",
    "tags",
    "severity",
    "maturity",
    "accuracy",
    "components",
    "x_request_id",
];

/// Event `line` parsed, after checking it has no field leak_watch never
/// writes, its time_stamp's form and that `server_id` is this host's
/// name (absent when that is empty or unreadable); both are then
/// removed.
fn pinned(line: &str) -> serde_json::Value {
    for k in NEVER {
        assert!(!line.contains(&format!("\"{k}\":")), "{k}: {line}");
    }
    let mut e = event_of(line);
    assert!(at(&e, "request/body").is_null(), "{line}");
    assert_time_stamp(&e);
    let t = e["transaction"].as_object_mut().unwrap();
    t.remove("time_stamp").expect("time_stamp");
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    assert_eq!(t.remove("server_id"), host.map(Into::into));
    e
}

#[test]
fn event_record_is_pinned() {
    // the whole record, time_stamp and server_id aside; key order is
    // pinned by the unit test in watch.rs
    let mut n = Notify::ce("gzip");
    n.src_ip = Some("192.0.2.7".parse().unwrap());
    n.content_length = Some(77);
    n.res_headers = vec![("cache-control".into(), "no-store".into())];
    n.req_headers
        .as_mut()
        .unwrap()
        .push(("x-request-id".into(), "req-\"7f3a\"\u{2028}".into()));
    let (w, rx) = pm_watch();
    let w = w.with_list_path("/etc/leak_watch/leaks.txt");
    assert!(sink(&w, &n, &gz(b"<p>Fatal error</p>"), 1000));
    let tap = rx.try_recv().expect("event");
    let ver = env!("CARGO_PKG_VERSION");
    let mtch = |op: &str, v: &str| {
        format!(
            "Matched \"Operator `{op}' with parameter `/etc/leak_watch/leaks.txt' against \
             variable `RESPONSE_BODY' (Value: `{v}' )"
        )
    };
    assert_eq!(
        pinned(&tap),
        serde_json::json!({"transaction": {
            "client_ip": "192.0.2.7",
            "unique_id": "rid-1",
            "is_interrupted": false,
            "request": {
                "method": "GET", "http_version": "1.1", "hostname": "shop.example",
                "uri": "/p?x=1",
                "headers": {"host": "shop.example", "x-request-id": "req-\"7f3a\"\u{2028}"},
            },
            "response": {
                "body": "<p>Fatal error</p>",
                "http_code": 500,
                "headers": {
                    "cache-control": "no-store", "content-encoding": "gzip",
                    "Content-Type": "text/html", "Content-Length": "77",
                },
            },
            "producer": {
                "modsecurity": format!("leak_watch {ver}"),
                "connector": "xngin",
                "secrules_engine": "DetectionOnly",
            },
            "messages": [{"message": "Fatal error", "details": {
                "match": mtch("PmFromFile", "Fatal error"),
                "ruleId": "3", "file": "/etc/leak_watch/leaks.txt", "lineNumber": "3",
                "data": "Matched Data: Fatal error",
            }}],
            "leak_watch": {
                "mode": "tap", "action": "log", "kind": "pm", "encoding": "gzip",
                "truncated": false, "full_body": false,
            },
        }})
    );

    // a held deny under --re-file, a unix-socket client, no request-id
    let mut n = Notify::default().held();
    n.request_id = None;
    n.uri = "/a?b=\u{e9}\t".into();
    let re = Matcher::re("Trace[a-z]+", false, RE_WINDOW).unwrap();
    let (w, rx) = watch_with(re, MAX_DECODED);
    let w = w
        .with_action(Action::Deny(502))
        .with_list_path("/etc/leak_watch/leaks.txt");
    let (_, end) = drive_held_pieces(&w, &n.view(), &[b"x Traceback (most recent call last)"]);
    tap::assert_leak_deny(end.verdict(), 502);
    let held = rx.try_recv().expect("event");
    assert_eq!(
        pinned(&held),
        serde_json::json!({"transaction": {
            "is_interrupted": true,
            "request": {
                "method": "GET", "http_version": "1.1", "hostname": "shop.example",
                "uri": "/a?b=\u{e9}\t", "headers": {"host": "shop.example"},
            },
            "response": {
                "body": "x Traceback (most recent call last)",
                "http_code": 500,
                "headers": {"Content-Type": "text/html"},
            },
            "producer": {
                "modsecurity": format!("leak_watch {ver}"),
                "connector": "xngin",
                "secrules_engine": "On",
            },
            "messages": [{"message": "Trace[a-z]+", "details": {
                "match": mtch("Rx", "Traceback"),
                "ruleId": "1", "file": "/etc/leak_watch/leaks.txt", "lineNumber": "1",
                "data": "Matched Data: Traceback",
            }}],
            "leak_watch": {
                "mode": "hold", "action": "deny", "kind": "re", "encoding": "",
                "truncated": false, "full_body": false,
            },
        }})
    );
}
