//! leak_watch streaming path: the phrase scan fed by the SDK's push
//! decoder, and the response tap's body sink (BODY frames as they
//! arrive, a stop at the first hit).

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

use common::{
    br, chunk_cycle, encode, flushed_between, gz, header, noise, page, valid_then_corrupt, zlib,
    zst, FRAME, MAX_DECODED,
};
use phrases::{Matcher, RE_WINDOW};
use tap::{
    assert_leak_deny, assert_mode_action, at, drive, drive_held, drive_held_pieces, drive_pieces,
    event, held_view, matched, pm, pm_watch, pm_watch_action, view, watch_with, Held, Notify, LIST,
};
use watch::Action;
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{enc_varint, AgentHandler, Flow, NotifyView, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY};

/// `--max-decoded` values the cap-dependent cases run with: 64 KiB and
/// 1 MiB (several decode steps per push).
const DECODED: [usize; 2] = [MAX_DECODED, 1 << 20];

// ---------- the scan behind the push decoder ----------

#[test]
fn window_scan_through_the_decoder() {
    // coded input in tiny pieces, a hit far from the first output piece
    let m = pm();
    let mut p = page(40_000);
    p.splice(
        30_000..30_000,
        b"Traceback (most RECENT call last)".iter().copied(),
    );
    for enc in ["gzip", "br", "zlib", "zstd"] {
        let (ce, data) = (header(enc), encode(enc, &p));
        for (sizes, cap) in [
            (&[1usize][..], DECODED[0]),
            (&[7, 3, 1001], DECODED[0]),
            (&[7, 3, 1001], DECODED[1]),
            (&[4096], DECODED[0]),
            (&[4096], DECODED[1]),
        ] {
            let mut d = StreamDecoder::new(ce, cap).unwrap();
            let mut s = m.stream();
            let mut found = None;
            for piece in chunk_cycle(&data, sizes) {
                let p = d.push(piece, &mut |b: &[u8], at: usize| {
                    found = s.feed(&m, &b[at..]);
                    found.is_none()
                });
                if p != Progress::More {
                    break;
                }
            }
            assert_eq!(found, Some(1), "{ce} {sizes:?} {cap}");
        }
    }
}

#[test]
fn many_unfinished_streams_interleave() {
    for cap in DECODED {
        // many streams open at once on one thread, fed in turns:
        // every stream must find its own hit, also when it spans two
        // pushes' output (each scan carries its own tail)
        /// One open stream: its decoder and scan, the coded body and how
        /// far it was fed, the page, the output so far and the hit.
        struct Stream {
            d: StreamDecoder,
            s: phrases::Scan,
            data: Vec<u8>,
            pos: usize,
            page: Vec<u8>,
            got: Vec<u8>,
            found: Option<usize>,
        }
        let m = pm();
        let encs = ["gzip", "zlib", "br", "zstd", ""];
        let mut st = Vec::new();
        for i in 0..25 {
            let mut p = page(6_000 + 37 * i);
            let at = 1_000 + 13 * i;
            p.splice(at..at, b"FATAL Error".iter().copied());
            let enc = encs[i % encs.len()];
            st.push(Stream {
                d: StreamDecoder::new(header(enc), cap).unwrap(),
                s: m.stream(),
                data: encode(enc, &p),
                pos: 0,
                page: p,
                got: Vec::new(),
                found: None,
            });
        }
        let mut active = st.len();
        let mut round = 0usize;
        while active > 0 {
            active = 0;
            for (i, t) in st.iter_mut().enumerate() {
                if t.pos >= t.data.len() || t.found.is_some() {
                    continue;
                }
                active += 1;
                let n = (1 + (i * 7 + round * 13) % 97).min(t.data.len() - t.pos);
                let (got, s, found) = (&mut t.got, &mut t.s, &mut t.found);
                let r =
                    t.d.push(&t.data[t.pos..t.pos + n], &mut |b: &[u8], at: usize| {
                        got.extend_from_slice(&b[at..]);
                        *found = s.feed(&m, &b[at..]);
                        found.is_none()
                    });
                t.pos += n;
                assert!(matches!(r, Progress::More | Progress::Stopped), "{i}");
            }
            round += 1;
        }
        for (i, t) in st.iter().enumerate() {
            assert_eq!(t.found, Some(2), "{i}");
            // the output up to the hit is exactly the stream's own page
            assert!(t.got.len() >= 1_000 + 13 * i + 11, "{i}: {}", t.got.len());
            assert!(t.page.starts_with(&t.got), "{i}");
        }
    }
}

#[test]
fn hit_split_between_two_pushes() {
    for cap in DECODED {
        // a hit whose bytes come out of two different pushes is found: the
        // scan carries its own tail across decoder output pieces
        let m = pm();
        let phrase = b"Traceback (most recent call last)";
        let mut p = page(20_000);
        p.splice(12_345..12_345, phrase.iter().copied());
        // not zstd: a 20 KB page is one zstd block, decoded whole or not
        // at all, so no raw cut ends a push inside the hit (the frame
        // boundary tests cut zstd at a flushed block end instead)
        for enc in ["gzip", "zlib", "br"] {
            let (ce, data) = (header(enc), encode(enc, &p));
            // find a raw cut whose first push ends inside the hit
            let mut hits = 0;
            for cut in (1..data.len()).step_by(3) {
                let mut d = StreamDecoder::new(ce, cap).unwrap();
                let mut s = m.stream();
                let mut found = None;
                let mut first = 0;
                d.push(&data[..cut], &mut |b: &[u8], at: usize| {
                    first += b.len() - at;
                    found = s.feed(&m, &b[at..]);
                    found.is_none()
                });
                if !(12_345 < first && first < 12_345 + phrase.len()) {
                    continue;
                }
                assert!(found.is_none(), "{ce} {cut}: hit before it is complete");
                d.push(&data[cut..], &mut |b: &[u8], at: usize| {
                    found = s.feed(&m, &b[at..]);
                    found.is_none()
                });
                assert_eq!(found, Some(1), "{ce} cut {cut}");
                hits += 1;
            }
            assert!(hits > 0, "{ce}: no cut inside the hit");
        }
    }
}

// ---------- the response sink ----------

#[test]
fn sink_only_for_responses() {
    // a request, blocking or an async step, gets no sink under either
    // action: `early_verdict` allows it
    for action in [Action::Log, Action::Deny(403)] {
        let (w, _rx) = pm_watch_action(action);
        let mut p = Vec::new();
        enc_varint(&mut p, "http-request".len() as u64);
        p.extend_from_slice(b"http-request");
        for flags in [FL_NOTIFY_HAS_BODY, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY] {
            let v = NotifyView::parse(&p, flags).unwrap();
            assert!(w.body_sink(&v).is_none(), "{action:?} {flags:#x}");
        }
    }
}

#[test]
fn sink_for_a_held_response_too() {
    // a held response (not ASYNC) gets a sink like a tap, whatever its
    // coding and the action
    for action in [Action::Log, Action::Deny(403)] {
        let (w, _rx) = pm_watch_action(action);
        for ce in ["", "gzip"] {
            assert!(w.body_sink(&held_view(ce)).is_some(), "{ce:?}");
        }
    }
}

#[test]
fn sink_hit_stops_at_once_with_the_event() {
    for dec in DECODED {
        let (w, rx) = watch_with(pm(), dec);
        let mut body = b"<pre>".repeat(3000);
        body.extend_from_slice(b"PHP Fatal ERROR: Uncaught");
        body.extend(b"z".repeat(40_000));
        // identity, split so the phrase straddles chunks
        let (n, stopped) = drive(&w, &view(""), &body, 15_006, false);
        assert!(stopped);
        assert_eq!(n, 2, "stops in the chunk that completes the match");
        let e = event(&rx);
        assert_eq!(at(&e, "leak_watch/kind"), "pm");
        assert_eq!(matched(&e), "Fatal error");
        assert_eq!(at(&e, "request/hostname"), "shop.example");
        assert_eq!(at(&e, "request/uri"), "/p?x=1");
        assert_eq!(at(&e, "request/method"), "GET");
        assert_eq!(at(&e, "response/http_code"), 500);
        assert_eq!(at(&e, "unique_id"), "rid-1");
        assert_eq!(at(&e, "response/headers/Content-Type"), "text/html");
        assert_eq!(at(&e, "leak_watch/encoding"), "");
        assert_eq!(at(&e, "leak_watch/truncated"), false);
        let c = w.counters();
        // a Stop drops the sink without finish: counted, not aborted
        assert_eq!((c.responses, c.hits, c.truncated, c.aborted), (1, 1, 0, 0));

        // gzip, fed in odd sizes
        let mut big = body.clone();
        big.extend(noise(200_000));
        let data = gz(&big);
        let (_, stopped) = drive(&w, &view("gzip"), &data, 333, false);
        assert!(stopped);
        let e = event(&rx);
        assert_eq!(matched(&e), "Fatal error");
        assert_eq!(at(&e, "leak_watch/encoding"), "gzip");
        assert_eq!(at(&e, "leak_watch/truncated"), false);
    }
}

#[test]
fn sink_truncated_is_the_last_frame_flag_or_the_cap() {
    // `truncated` is the TRUNCATED flag of BODY LAST, or the scan's own
    // cut at --max-decoded (sink_cap_is_the_same_for_identity_and_coded)
    let (w, rx) = pm_watch();
    let clean = page(10_000);
    drive(&w, &view(""), &clean, 4096, false);
    assert_eq!(w.counters().truncated, 0);
    drive(&w, &view(""), &clean, 4096, true);
    assert_eq!(w.counters().truncated, 1);
    assert!(rx.try_recv().is_err());
    // a hit stops the tap before LAST: its flag is never seen
    let body = [page(3_000), b"Fatal error".to_vec(), page(3_000)].concat();
    assert!(drive(&w, &view(""), &body, 1000, true).1);
    assert_eq!(at(&event(&rx), "leak_watch/truncated"), false);
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.hits), (3, 1, 1));
}

/// A body made of `a` then `b`, cut into BODY frames between them, in
/// each coding: the decoded output of the first frame is exactly `a`.
/// The `deflate` coding is raw deflate here: a zlib-wrapped start may be
/// held by the decoder until it knows which reading applies (see
/// StreamDecoder), so its first frame need not decode to `a`.
fn split_bodies(a: &[u8], b: &[u8]) -> Vec<(&'static str, Vec<u8>, usize)> {
    let mut v = Vec::new();
    for enc in ["", "gzip", "deflate", "br", "zstd"] {
        let (wire, cut) = flushed_between(enc, a, b);
        if !enc.is_empty() {
            // the precondition: the first frame decodes to `a`, no more
            let mut d = StreamDecoder::new(header(enc), 1 << 20).unwrap();
            let mut first = Vec::new();
            let p = d.push(&wire[..cut], &mut |o: &[u8], at: usize| {
                first.extend_from_slice(&o[at..]);
                true
            });
            assert_eq!((p, first.as_slice()), (Progress::More, a), "{enc}");
        }
        v.push((enc, wire, cut));
    }
    v
}

#[test]
fn sink_phrase_across_a_frame_boundary_in_every_coding() {
    // the decoded boundary falls inside the phrase: the sink carries a
    // tail across frames, whatever the coding
    for (m, kind, line) in [
        (Matcher::pm(LIST, false).unwrap(), "pm", "SQL syntax error"),
        (Matcher::pm(LIST, true).unwrap(), "pm", "SQL syntax error"),
        (
            Matcher::re("ORA-\\d{5}\nSQL syntax error\n", false, RE_WINDOW).unwrap(),
            "re",
            "SQL syntax error",
        ),
    ] {
        let a = [page(5_000), b"xx SQL syn".to_vec()].concat();
        let b = [b"tax error yy".to_vec(), page(3_000)].concat();
        // the fragment: the tail of the earlier output (its last 64
        // decoded bytes, the match's start included), the rest of the
        // match and 64 bytes after it
        let want = [&a[a.len() - 64..], &b[..9 + 64]].concat();
        for (enc, wire, cut) in split_bodies(&a, &b) {
            let (w, rx) = watch_with(m.clone(), MAX_DECODED);
            let w = w.with_context(64);
            let (n, stopped) = drive_pieces(
                &w,
                &Notify::ce(header(enc)).view(),
                &[&wire[..cut], &wire[cut..]],
                false,
            );
            assert_eq!((n, stopped), (2, true), "{kind} {enc:?}");
            let e = event(&rx);
            assert_eq!(
                (at(&e, "leak_watch/kind").as_str(), matched(&e).as_str()),
                (Some(kind), Some(line)),
                "{enc:?}"
            );
            assert_eq!(at(&e, "leak_watch/encoding"), header(enc));
            // the match's bytes span the frames: tail then piece
            assert_eq!(
                at(&e, "messages/0/details/data"),
                "Matched Data: SQL syntax error",
                "{kind} {enc:?}"
            );
            assert_eq!(
                at(&e, "response/body").as_str().map(str::as_bytes),
                Some(&want[..]),
                "{kind} {enc:?}"
            );
        }
    }
}

#[test]
fn sink_long_phrase_across_a_frame_boundary_in_every_coding() {
    // a phrase longer than 256 bytes (the SDK decoder's default overlap)
    let long: String = "leak-marker-".to_string() + &"0123456789".repeat(30);
    let pm = Matcher::pm(&format!("SQL syntax error\n{long}\n"), false).unwrap();
    let re = Matcher::re(
        "SQL syntax error\nleak-marker-(0123456789){30}\n",
        false,
        RE_WINDOW,
    )
    .unwrap();
    for m in [pm, re] {
        let a = [page(5_000), long.as_bytes()[..150].to_vec()].concat();
        let b = [long.as_bytes()[150..].to_vec(), page(3_000)].concat();
        for (enc, wire, cut) in split_bodies(&a, &b) {
            let (w, rx) = watch_with(m.clone(), MAX_DECODED);
            let (n, stopped) = drive_pieces(
                &w,
                &Notify::ce(header(enc)).view(),
                &[&wire[..cut], &wire[cut..]],
                false,
            );
            assert_eq!((n, stopped), (2, true), "{} {enc:?}", m.kind());
            assert_eq!(matched(&event(&rx)), m.patterns()[1].as_str());
        }
    }
}

#[test]
fn sink_identity_phrase_across_many_small_frames() {
    // the sink's own tail is of everything fed so far
    for m in [
        pm(),
        Matcher::re(
            "(?i)traceback \\(most recent call last\\)\n",
            false,
            RE_WINDOW,
        )
        .unwrap(),
    ] {
        let mut body = page(3_000);
        body.extend_from_slice(b"Traceback (most recent call last):");
        body.extend(page(1_000));
        for size in [1, 2, 5, 13] {
            let (w, rx) = watch_with(m.clone(), MAX_DECODED);
            let (n, stopped) = drive(&w, &view(""), &body, size, false);
            assert!(stopped, "{} {size}", m.kind());
            assert_eq!(
                n,
                (3_000usize + 33).div_ceil(size),
                "{} {size}: stops at the completing frame",
                m.kind()
            );
            assert!(matched(&event(&rx)).is_string());
        }
    }
}

#[test]
fn sink_regex_beyond_the_window_is_a_known_miss() {
    // a regex match crossing a frame boundary is seen only if it starts
    // within --re-window bytes before it, whatever the coding; keep
    // `.{0,N}` under the window
    let text = "(?s)BEGIN KEY.{0,9000}END KEY\n";
    let near = [page(3_000), b"BEGIN KEY".to_vec(), b"q".repeat(100)].concat();
    let far = [page(3_000), b"BEGIN KEY".to_vec(), b"q".repeat(5_000)].concat();
    let tail = [b"qq END KEY".to_vec(), page(1_000)].concat();
    for (window, a, found) in [
        (RE_WINDOW, &near, true),
        (RE_WINDOW, &far, false),
        (16 * 1024, &far, true),
    ] {
        for (enc, wire, cut) in split_bodies(a, &tail) {
            let m = Matcher::re(text, false, window).unwrap();
            let (w, rx) = watch_with(m, MAX_DECODED);
            let (_, stopped) = drive_pieces(
                &w,
                &Notify::ce(header(enc)).view(),
                &[&wire[..cut], &wire[cut..]],
                false,
            );
            assert_eq!(stopped, found, "window {window} gap {} {enc:?}", a.len());
            assert_eq!(rx.try_recv().is_ok(), found);
            let c = w.counters();
            assert_eq!(
                (c.responses, c.hits, c.decode_error, c.decode_partial),
                (1, found as u64, 0, 0)
            );
        }
    }
}

#[test]
fn sink_one_event_per_response() {
    let (w, rx) = pm_watch();
    let body = b"Fatal error; SQL syntax error; Fatal error\n".repeat(100);
    for enc in ["", "gzip", "br"] {
        let (_, stopped) = drive(&w, &view(header(enc)), &encode(enc, &body), 7, false);
        assert!(stopped);
        assert_eq!(matched(&event(&rx)), "Fatal error");
        assert!(rx.try_recv().is_err(), "{enc:?}");
    }
    assert_eq!(w.counters().hits, 3);
}

#[test]
fn sink_sniffs_a_body_without_content_encoding() {
    for dec in DECODED {
        // an upstream that compresses without a Content-Encoding header
        let (w, rx) = watch_with(pm(), dec);
        let mut p = page(20_000);
        p.splice(9_000..9_000, b"SQL syntax error".iter().copied());
        for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
            let (_, stopped) = drive(&w, &view(""), &data, 4096, false);
            assert!(stopped, "{enc}");
            let e = event(&rx);
            assert_eq!(matched(&e), "SQL syntax error", "{enc}");
            assert_eq!(at(&e, "leak_watch/encoding"), enc);
        }
        // identity stays identity
        drive(&w, &view(""), &p, 4096, false);
        assert_eq!(at(&event(&rx), "leak_watch/encoding"), "");
        // a declared encoding is never second-guessed
        drive(&w, &view("br"), &br(&p), 4096, false);
        assert_eq!(at(&event(&rx), "leak_watch/encoding"), "br");
        let c = w.counters();
        assert_eq!((c.sniffed, c.no_encoding, c.hits), (2, 3, 4));
    }
}

#[test]
fn sink_sniffs_after_a_one_byte_first_frame() {
    // the first BODY frame is shorter than the magic: held until the
    // next one decides
    let (w, rx) = pm_watch();
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"Fatal error".iter().copied());
    for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
        let (n, stopped) = drive_pieces(&w, &view(""), &[&data[..1], &data[1..]], false);
        assert_eq!((n, stopped), (2, true), "{enc}");
        let e = event(&rx);
        assert_eq!(
            (matched(&e).as_str(), at(&e, "leak_watch/encoding").as_str()),
            (Some("Fatal error"), Some(enc))
        );
    }
    // a one-byte identity frame that is no magic prefix decides at once
    let mut q = b"F".to_vec();
    q.extend_from_slice(b"atal error");
    let (n, stopped) = drive_pieces(&w, &view(""), &[&q[..1], &q[1..]], false);
    assert_eq!((n, stopped), (2, true));
    assert_eq!(at(&event(&rx), "leak_watch/encoding"), "");
    let c = w.counters();
    assert_eq!((c.sniffed, c.hits, c.decode_error), (2, 3, 0));
}

#[test]
fn sink_sniffs_a_magic_split_across_frames() {
    for dec in DECODED {
        let (w, rx) = watch_with(pm(), dec);
        let mut p = page(20_000);
        p.splice(9_000..9_000, b"SQL syntax error".iter().copied());
        let mut n = 0;
        for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
            // the first frames hold 1..3 bytes of the magic (an empty frame
            // too), then the rest
            for first in [&[1usize][..], &[2], &[3], &[1, 1, 1], &[0, 2, 1]] {
                let mut s = w.body_sink(&view("")).unwrap();
                let mut pos = 0;
                for &k in first {
                    assert!(matches!(s.chunk(&data[pos..pos + k]), Flow::Continue));
                    pos += k;
                }
                let stopped = data[pos..]
                    .chunks(4096)
                    .any(|c| matches!(s.chunk(c), Flow::Stop));
                assert!(stopped, "{enc} {first:?}");
                let e = event(&rx);
                assert_eq!(matched(&e), "SQL syntax error", "{enc} {first:?}");
                assert_eq!(at(&e, "leak_watch/encoding"), enc, "{enc} {first:?}");
                n += 1;
            }
        }
        let c = w.counters();
        assert_eq!((c.sniffed, c.hits, c.decode_error), (n, n, 0));
        // a body that ends inside a magic prefix is identity
        for body in [&b"\x1f"[..], b"\x1f\x8b", b"\x28\xb5\x2f"] {
            let (_, stopped) = drive(&w, &view(""), body, 1, false);
            assert!(!stopped);
        }
        // a non-magic first byte decides at once
        let (k, stopped) = drive(&w, &view(""), b"zSQL syntax error", 1, false);
        assert!(stopped && k == 17);
        assert_eq!(at(&event(&rx), "leak_watch/encoding"), "");
        let c = w.counters();
        assert_eq!(
            (c.sniffed, c.responses, c.decode_error, c.unsupported),
            (n, n + 4, 0, 0)
        );
    }
}

#[test]
fn sink_hit_before_a_corrupt_block_is_found_in_any_split() {
    for dec in DECODED {
        // a valid block holding the phrase, then a corrupt one: what was
        // decoded before the failure is scanned, in one BODY frame or many.
        // Not br: how much output before a corrupt part reaches the scan
        // depends on where the frames cut it (see StreamDecoder).
        let (w, rx) = watch_with(pm(), dec);
        let mut p = page(6_000);
        p.splice(5_000..5_000, b"SQL syntax error".iter().copied());
        let mut n = 0;
        for enc in ["gzip", "zlib", "deflate", "zstd"] {
            let data = valid_then_corrupt(enc, &p);
            for size in [data.len(), data.len() - 1, 1000, 7, 1] {
                let (_, stopped) = drive(&w, &view(header(enc)), &data, size, false);
                assert!(stopped, "{enc} {size}");
                assert_eq!(matched(&event(&rx)), "SQL syntax error", "{enc} {size}");
                n += 1;
            }
        }
        let c = w.counters();
        assert_eq!((c.hits, c.decode_error, c.decode_partial), (n, 0, 0));
        // no phrase: the stream ends Partial
        let data = valid_then_corrupt("deflate", &page(6_000));
        let (_, stopped) = drive(&w, &view("deflate"), &data, data.len(), false);
        assert!(stopped);
        assert_eq!(w.counters().decode_partial, 1);
    }
}

#[test]
fn sink_refuses_more_than_one_coding() {
    // one coding at most: a stacked Content-Encoding (one list, repeated
    // header entries, or repeated `headers` fields: all one list) is
    // unsupported, never scanned. The body is plain text with a hit an
    // identity scan would report.
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"SQL syntax error".iter().copied());
    let many = vec!["gzip"; 200];
    let cases: [&[&str]; 6] = [
        &["gzip, br"],
        &["br, gzip"],
        &["gzip", "br"],
        &["identity", "gzip"],
        &["identity", "zstd", "gzip"],
        &many,
    ];
    for split in [false, true] {
        for ces in cases {
            let (w, rx) = pm_watch();
            let n = Notify {
                ces: ces.iter().map(|s| s.to_string()).collect(),
                ces_split: split,
                ..Notify::default()
            };
            let (_, stopped) = drive(&w, &n.view(), &p, 4096, false);
            let what = format!("{:?} split {split}", &ces[..ces.len().min(3)]);
            assert!(stopped, "{what}");
            assert!(rx.try_recv().is_err(), "scanned {what}");
            let c = w.counters();
            assert_eq!(
                (
                    c.unsupported,
                    c.responses,
                    c.hits,
                    c.decode_error,
                    c.decode_partial
                ),
                (1, 1, 0, 0, 0),
                "{what}"
            );
        }
    }
    // one coding in a `headers` field of its own is still one coding
    let (w, rx) = pm_watch();
    let mut n = Notify::ce("gzip");
    n.ces_split = true;
    let (_, stopped) = drive(&w, &n.view(), &gz(&p), 4096, false);
    assert!(stopped);
    assert_eq!(at(&event(&rx), "leak_watch/encoding"), "gzip");
}

#[test]
fn sink_clean_page_finishes_with_counters() {
    for dec in DECODED {
        let (w, rx) = watch_with(pm(), dec);
        let p = page(32 * 1024);
        for ce in ["", "gzip", "br", "zstd"] {
            let data = encode(ce, &p);
            let (_, stopped) = drive(&w, &view(ce), &data, FRAME, false);
            assert!(!stopped, "{ce:?}");
        }
        assert!(rx.try_recv().is_err());
        // truncated tap of a compressed body: the engine's cut explains the
        // partial decode, so it counts as truncated only
        let data = gz(&noise(300_000));
        drive(&w, &view("gzip"), &data[..20_000], FRAME, true);
        let c = w.counters();
        assert_eq!(
            (c.responses, c.truncated, c.decode_partial, c.hits),
            (5, 1, 0, 0)
        );
        // corrupt and unsupported
        drive(&w, &view("gzip"), b"not gzip at all", 4, false);
        let (n, stopped) = drive(&w, &view("compress"), b"xxxx", 2, false);
        assert!(stopped && n == 1);
        let c = w.counters();
        assert_eq!((c.responses, c.decode_error, c.unsupported), (7, 1, 1));
    }
}

#[test]
fn sink_hit_in_the_last_chunk_and_empty_body() {
    let (w, rx) = pm_watch();
    // the match completes in the final chunk: still a Stop
    let body = b"aaaa Fatal error";
    let (_, stopped) = drive(&w, &view(""), body, 5, true);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(matched(&e), "Fatal error");
    // a Stop never sees the LAST frame's TRUNCATED flag
    assert_eq!(at(&e, "leak_watch/truncated"), false);
    // empty body: finish only, nothing to find or decode; an
    // unsupported coding is counted as such, cut or not
    drive(&w, &view(""), b"", 5, false);
    drive(&w, &view("compress"), b"", 5, false);
    drive(&w, &view("gzip, br"), b"", 5, true);
    drive(&w, &view("gzip"), b"", 5, true);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (c.responses, c.unsupported, c.decode_error, c.truncated),
        (5, 2, 0, 1)
    );
}

#[test]
fn sink_decoded_cap_stops_scanning() {
    // the hit sits past the 64 KiB decoded cap: never reported, and the
    // sink stops once the cap is reached. The cap is a clean decode
    // (Capped: not partial, not an error) that leaves the body truncated.
    let mut p = vec![b'q'; 70 * 1024];
    p.extend_from_slice(b" Fatal error ");
    for ce in ["gzip", "br", "zstd", "deflate"] {
        let data = encode(ce, &p);
        let (w, rx) = pm_watch();
        let (_, stopped) = drive(&w, &view(ce), &data, 100, false);
        assert!(stopped, "{ce}");
        assert!(rx.try_recv().is_err(), "{ce}");
        let c = w.counters();
        assert_eq!(
            (
                c.responses,
                c.truncated,
                c.decode_partial,
                c.decode_error,
                c.hits,
                c.aborted
            ),
            (1, 1, 0, 0, 0, 0),
            "{ce}"
        );
    }
}

#[test]
fn sink_identity_body_capped_at_max_decoded() {
    // --max-decoded bounds the bytes scanned for identity bodies too
    // (the decoder passes identity through uncapped)
    let mut p = vec![b'q'; 70 * 1024];
    p.extend_from_slice(b" Fatal error ");
    p.extend(vec![b'q'; 70 * 1024]);
    let (w, rx) = pm_watch();
    let (n, stopped) = drive(&w, &view(""), &p, 4096, false);
    assert!(stopped && n < p.len().div_ceil(4096), "{n}");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (
            c.responses,
            c.truncated,
            c.decode_partial,
            c.decode_error,
            c.hits
        ),
        (1, 1, 0, 0, 0)
    );
    // a hit that ends on the last byte the cap allows is found
    let (w, rx) = pm_watch();
    let exact = [vec![b'q'; MAX_DECODED - 11], b"Fatal error".to_vec()].concat();
    assert!(drive(&w, &view(""), &exact, 4096, false).1);
    assert_eq!(matched(&event(&rx)), "Fatal error");
    // a larger cap finds the hit
    let (w, rx) = watch_with(pm(), 1 << 20);
    assert!(drive(&w, &view(""), &p, 4096, false).1);
    assert_eq!(matched(&event(&rx)), "Fatal error");
}

/// Feed a raw tap to a sink in engine-sized BODY frames; at the end of
/// the tap, finish with the TRUNCATED flag. (frames fed, stopped)
fn drive_tap(w: &watch::Watch, v: &NotifyView, tap: &[u8]) -> (usize, bool) {
    drive(w, v, tap, FRAME, true)
}

/// Decode `data` whole in pieces of `size`.
fn decode(ce: &str, data: &[u8], cap: usize, size: usize) -> (Vec<u8>, Outcome) {
    let mut d = StreamDecoder::new(ce, cap).unwrap();
    let mut out = Vec::new();
    for piece in data.chunks(size) {
        if let Progress::Done(o) = d.push(piece, &mut |b: &[u8], at: usize| {
            out.extend_from_slice(&b[at..]);
            true
        }) {
            return (out, o);
        }
    }
    let o = d.finish(&mut |b: &[u8], at: usize| {
        out.extend_from_slice(&b[at..]);
        true
    });
    (out, o)
}

#[test]
fn sink_small_raw_tap_inflates_past_the_default_cap() {
    // the raw tap (xngin_res_body_max 64k: compressed bytes) inflates to
    // ~500 KiB: a hit at 300 KiB decoded is found with --max-decoded
    // 1 MiB and lies past a cap of 64 KiB (and the default, 256 KiB)
    let tap = 64 * 1024;
    let mut p = page(4 << 20);
    p.splice(
        300_000..300_000,
        b"Traceback (most recent call last)".iter().copied(),
    );
    let data = gz(&p);
    let raw = &data[..tap];
    let (inflated, o) = decode("gzip", raw, 8 << 20, tap);
    assert_eq!(o, Outcome::Partial);
    assert!(
        inflated.len() > 400_000 && inflated.len() < 1 << 20,
        "{}",
        inflated.len()
    );
    let v = view("gzip");

    let (w, rx) = watch_with(pm(), 1 << 20);
    let (_, stopped) = drive_tap(&w, &v, raw);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(matched(&e), "Traceback (most recent call last)");
    // the hit stops the tap before LAST and its TRUNCATED flag
    assert_eq!(at(&e, "leak_watch/truncated"), false);
    let c = w.counters();
    assert_eq!(
        (c.responses, c.hits, c.decode_partial, c.decode_error),
        (1, 1, 0, 0)
    );

    let (w, rx) = watch_with(pm(), MAX_DECODED);
    let (n, stopped) = drive_tap(&w, &v, raw);
    assert!(stopped && n < raw.len() / (FRAME), "{n}");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (
            c.responses,
            c.truncated,
            c.hits,
            c.decode_partial,
            c.decode_error
        ),
        (1, 1, 0, 0, 0)
    );

    // no hit at 1 MiB: the whole tap is decoded, cut mid-stream
    let clean = gz(&page(4 << 20));
    let (w, rx) = watch_with(pm(), 1 << 20);
    let (_, stopped) = drive_tap(&w, &v, &clean[..tap]);
    assert!(!stopped);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.decode_partial), (1, 1, 0));
}

#[test]
fn sink_large_raw_tap_stops_at_the_decoded_cap() {
    // the raw tap (1 MiB) is larger than what the decoded cap needs:
    // decoding stops at the cap, before the end of the tap, and counts
    // as a clean decode (no partial, no error)
    let tap = 1 << 20;
    let p = noise(2 << 20);
    let data = gz(&p);
    assert!(data.len() > tap);
    let raw = &data[..tap];
    let frames = raw.len().div_ceil(FRAME);
    for dec in DECODED {
        assert_eq!(
            decode("gzip", raw, dec, FRAME),
            (p[..dec].to_vec(), Outcome::Capped),
            "{dec}"
        );
        let (w, rx) = watch_with(pm(), dec);
        let (n, stopped) = drive_tap(&w, &view("gzip"), raw);
        assert!(stopped && n < frames, "{dec}: {n} of {frames} frames");
        assert!(rx.try_recv().is_err());
        let c = w.counters();
        assert_eq!(
            (c.responses, c.truncated, c.decode_partial, c.decode_error),
            (1, 1, 0, 0),
            "{dec}"
        );
    }
}

#[test]
fn sink_hit_out_of_finish() {
    // a zlib-wrapped deflate start is held by the decoder until it knows
    // the reading (see StreamDecoder): a tap cut after 200 bytes gives
    // its output only at finish, where the hit and the engine's TRUNCATED
    // flag meet
    let p = [b"<p>Fatal error</p>".to_vec(), page(20_000)].concat();
    let data = zlib(&p);
    let (w, rx) = pm_watch();
    let (n, stopped) = drive(&w, &view("deflate"), &data[..200], 200, true);
    assert_eq!((n, stopped), (1, false), "no output before finish");
    let e = event(&rx);
    assert_eq!(matched(&e), "Fatal error");
    assert_eq!(at(&e, "leak_watch/truncated"), true);
    let c = w.counters();
    assert_eq!(
        (
            c.responses,
            c.truncated,
            c.hits,
            c.decode_partial,
            c.decode_error
        ),
        (1, 1, 1, 0, 0)
    );
}

#[test]
fn sink_hit_in_a_held_magic_prefix_keeps_the_engine_cut() {
    // no Content-Encoding and a cut tap that ends inside a magic prefix
    // ("(" is the first byte of the zstd magic): the held byte is scanned
    // as identity at finish, and the hit there carries the engine's flag
    let (w, rx) = watch_with(Matcher::pm("(\n", false).unwrap(), MAX_DECODED);
    let (n, stopped) = drive(&w, &view(""), b"(", 1, true);
    assert_eq!((n, stopped), (1, false), "held until finish");
    let e = event(&rx);
    assert_eq!(matched(&e), "(");
    assert_eq!(at(&e, "leak_watch/truncated"), true);
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.hits), (1, 1, 1));
}

#[test]
fn sink_cut_before_any_output_is_truncated_not_an_error() {
    // a coded tap that ends before the decoder gave any output: with the
    // engine's TRUNCATED flag it is a cut copy (`truncated`, like a cut
    // after some output), without it a corrupt body (`decode_error`)
    let data = gz(&page(5_000));
    for (flag, want) in [(true, (1, 1, 0, 0)), (false, (1, 0, 0, 1))] {
        let (w, rx) = pm_watch();
        let (_, stopped) = drive(&w, &view("gzip"), &data[..5], 5, flag);
        assert!(!stopped);
        assert!(rx.try_recv().is_err());
        let c = w.counters();
        assert_eq!(
            (c.responses, c.truncated, c.decode_partial, c.decode_error),
            want,
            "TRUNCATED flag {flag}"
        );
    }
}

#[test]
fn sink_cap_is_the_same_for_identity_and_coded() {
    // --max-decoded 4096: output past it is truncated, a body of exactly
    // the cap is whole, whatever the coding; a hit in the piece that goes
    // past the cap says truncated in its event
    const CAP: usize = 4096;
    let exact = vec![b'q'; CAP];
    let over = vec![b'q'; CAP + 1];
    let hit_over = [vec![b'q'; 4000], b"Fatal error".to_vec(), vec![b'q'; 1000]].concat();
    let hit_at_cap = [vec![b'q'; CAP - 11], b"Fatal error".to_vec()].concat();
    for enc in ["", "gzip", "deflate", "br", "zstd"] {
        let (w, rx) = watch_with(pm(), CAP);
        let v = view(header(enc));
        let whole = |body: &[u8]| drive(&w, &v, &encode(enc, body), 1 << 20, false).1;
        assert!(!whole(&exact), "{enc:?}");
        assert_eq!(
            w.counters().truncated,
            0,
            "{enc:?}: exactly the cap is whole"
        );
        assert!(whole(&over), "{enc:?}: stops past the cap");
        assert_eq!(w.counters().truncated, 1, "{enc:?}");
        assert!(rx.try_recv().is_err());
        assert!(whole(&hit_over));
        assert_eq!(at(&event(&rx), "leak_watch/truncated"), true, "{enc:?}");
        assert!(whole(&hit_at_cap));
        assert_eq!(at(&event(&rx), "leak_watch/truncated"), false, "{enc:?}");
        let c = w.counters();
        assert_eq!(
            (
                c.responses,
                c.truncated,
                c.hits,
                c.decode_partial,
                c.decode_error
            ),
            (4, 2, 2, 0, 0),
            "{enc:?}"
        );
    }
}

#[test]
fn sink_dropped_without_finish_counts_as_aborted() {
    // ABORT, a repeated NOTIFY or a closed connection drop the sink with
    // no finish: the tap counts as `aborted`, not in `responses` (nor
    // anywhere else but `no_encoding`/`sniffed`, counted when the tap
    // starts)
    let (w, rx) = pm_watch();
    for (enc, body) in [("", page(5_000)), ("gzip", gz(&page(50_000)))] {
        let mut s = w.body_sink(&view(enc)).unwrap();
        assert!(matches!(s.chunk(&body[..1000]), Flow::Continue));
        drop(s);
    }
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (
            c.responses,
            c.truncated,
            c.hits,
            c.decode_partial,
            c.decode_error
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!((c.aborted, c.no_encoding), (2, 1));
}

// ---------- held responses (`xngin_response on`) ----------

#[test]
fn held_log_hit_allows_before_last() {
    // hold + log: the hit writes its event and ends the stream with a
    // plain allow, before LAST
    let (w, rx) = pm_watch_action(Action::Log);
    let body = [page(5_000), b"Fatal error".to_vec(), page(20_000)].concat();
    let (n, end) = drive_held(&w, &held_view(""), &body, 4096);
    assert!(matches!(end, Held::Stop), "{end:?}");
    let frames = body.len().div_ceil(4096);
    assert!(n < frames, "before LAST: {n} of {frames}");
    let e = event(&rx);
    assert_eq!(matched(&e), "Fatal error");
    assert_mode_action(&e, "hold", "log");
    assert!(rx.try_recv().is_err(), "one event");
    let c = w.counters();
    assert_eq!(
        (c.responses, c.hits, c.held, c.held_hits, c.aborted),
        (1, 1, 1, 1, 0)
    );
}

#[test]
fn held_deny_hit_denies_at_once() {
    // hold + deny: the hit's frame ends the stream with the deny; the
    // later frames are never fed
    for ce in ["", "gzip", "br"] {
        let (w, rx) = pm_watch_action(Action::Deny(451));
        let body = [page(5_000), b"SQL syntax error".to_vec(), page(60_000)].concat();
        let data = encode(ce, &body);
        let (n, end) = drive_held(&w, &held_view(ce), &data, 1000);
        assert!(matches!(end, Held::Verdict(_)), "{ce:?}: {end:?}");
        assert_leak_deny(end.verdict(), 451);
        assert!(n < data.len().div_ceil(1000), "{ce:?}: later BODY ignored");
        let e = event(&rx);
        assert_eq!(matched(&e), "SQL syntax error", "{ce:?}");
        assert_eq!(at(&e, "leak_watch/encoding"), ce);
        assert_mode_action(&e, "hold", "deny");
        assert!(rx.try_recv().is_err(), "{ce:?}: one event");
        let c = w.counters();
        assert_eq!(
            (c.responses, c.hits, c.held, c.held_hits, c.aborted),
            (1, 1, 1, 1, 0),
            "{ce:?}"
        );
    }
}

#[test]
fn held_deny_hit_in_the_last_frame() {
    // the match completes in the last BODY frame: still a deny from
    // `chunk`, before `finish`
    let (w, rx) = pm_watch_action(Action::Deny(403));
    let body = b"aaaa Fatal error";
    let (n, end) = drive_held(&w, &held_view(""), body, 5);
    assert_eq!(n, body.len().div_ceil(5));
    assert!(matches!(end, Held::Verdict(_)), "{end:?}");
    assert_leak_deny(end.verdict(), 403);
    assert_eq!(at(&event(&rx), "leak_watch/action"), "deny");
    assert_eq!((w.counters().hits, w.counters().held_hits), (1, 1));
}

#[test]
fn held_deny_hit_in_the_decoder_flush() {
    // a zlib-wrapped deflate start gives its output only at finish
    // (sink_hit_out_of_finish): the hit found there is a deny from
    // `finish`, with one event and one count
    let p = [b"<p>Fatal error</p>".to_vec(), page(20_000)].concat();
    let data = zlib(&p);
    let (w, rx) = pm_watch_action(Action::Deny(403));
    let (n, end) = drive_held_pieces(&w, &held_view("deflate"), &[&data[..200]]);
    assert_eq!(n, 1);
    assert!(matches!(end, Held::Finish(Some(_))), "{end:?}");
    assert_leak_deny(end.verdict(), 403);
    let e = event(&rx);
    assert_eq!(
        (matched(&e).as_str(), at(&e, "leak_watch/action").as_str()),
        (Some("Fatal error"), Some("deny"))
    );
    assert!(rx.try_recv().is_err(), "one event");
    let c = w.counters();
    assert_eq!((c.responses, c.hits, c.held, c.held_hits), (1, 1, 1, 1));

    // the same body as a tap under --action deny: the hit in the flush
    // is logged, and `finish` gives no verdict (drive checks it)
    let (w, rx) = pm_watch_action(Action::Deny(403));
    assert_eq!(
        drive_pieces(&w, &view("deflate"), &[&data[..200]], false),
        (1, false)
    );
    let e = event(&rx);
    assert_eq!(matched(&e), "Fatal error");
    assert_mode_action(&e, "tap", "log");
    assert!(rx.try_recv().is_err(), "one event");
    let c = w.counters();
    assert_eq!((c.responses, c.hits, c.held, c.held_hits), (1, 1, 0, 0));
}

#[test]
fn held_deny_regex_across_a_frame_boundary() {
    // a --re-file match split across two BODY frames, in every coding:
    // the deny comes from the second frame's `chunk`
    let a = [page(5_000), b"xx ORA-12".to_vec()].concat();
    let b = [b"345 yy".to_vec(), page(3_000)].concat();
    for (enc, wire, cut) in split_bodies(&a, &b) {
        let m = Matcher::re("SQL syntax error\nORA-\\d{5}\n", false, RE_WINDOW).unwrap();
        let (w, rx) = watch_with(m, MAX_DECODED);
        let w = w.with_action(Action::Deny(403));
        let (n, end) =
            drive_held_pieces(&w, &held_view(header(enc)), &[&wire[..cut], &wire[cut..]]);
        assert_eq!(n, 2, "{enc:?}");
        assert!(matches!(end, Held::Verdict(_)), "{enc:?}: {end:?}");
        assert_leak_deny(end.verdict(), 403);
        let e = event(&rx);
        assert_eq!(
            (at(&e, "leak_watch/kind").as_str(), matched(&e).as_str()),
            (Some("re"), Some("ORA-\\d{5}")),
            "{enc:?}"
        );
        assert_mode_action(&e, "hold", "deny");
        assert!(rx.try_recv().is_err(), "{enc:?}: one event");
    }
}

#[test]
fn held_hit_in_a_magic_prefix() {
    // "(" is the first byte of the zstd magic. Hold + log sniffs as a
    // tap does: the byte is held until finish, scanned there as
    // identity, and the hit is logged with a plain allow. Hold + deny
    // does not sniff: the byte is scanned as it comes, and the deny
    // comes from that frame
    let m = || Matcher::pm("(\n", false).unwrap();
    let (w, rx) = watch_with(m(), MAX_DECODED);
    let (n, end) = drive_held_pieces(&w, &held_view(""), &[b"("]);
    assert_eq!(n, 1);
    assert!(matches!(end, Held::Finish(None)), "{end:?}");
    let e = event(&rx);
    assert_eq!(
        (matched(&e).as_str(), at(&e, "leak_watch/action").as_str()),
        (Some("("), Some("log"))
    );
    assert!(rx.try_recv().is_err(), "one event");
    let c = w.counters();
    assert_eq!((c.responses, c.hits, c.held, c.held_hits), (1, 1, 1, 1));

    let (w, rx) = watch_with(m(), MAX_DECODED);
    let w = w.with_action(Action::Deny(403));
    let (n, end) = drive_held_pieces(&w, &held_view(""), &[b"("]);
    assert_eq!(n, 1);
    assert!(matches!(end, Held::Verdict(_)), "{end:?}");
    assert_leak_deny(end.verdict(), 403);
    assert_eq!(at(&event(&rx), "leak_watch/action"), "deny");
    assert!(rx.try_recv().is_err(), "one event");
    let c = w.counters();
    assert_eq!((c.responses, c.hits, c.held, c.held_hits), (1, 1, 1, 1));
}

#[test]
fn held_without_a_hit_is_allowed() {
    // no hit, a --max-decoded cut, an unsupported coding, an empty body:
    // no verdict (a plain allow) and no event, under either action
    for action in [Action::Log, Action::Deny(403)] {
        let (w, rx) = watch_with(pm(), 4096);
        let w = w.with_action(action);
        let clean = page(3_000);
        let (_, end) = drive_held(&w, &held_view(""), &clean, 4096);
        assert!(
            matches!(end, Held::Finish(None)),
            "{action:?} clean: {end:?}"
        );
        let gzc = gz(&clean);
        let (_, end) = drive_held(&w, &held_view("gzip"), &gzc, 4096);
        assert!(end.verdict().is_none(), "{action:?} clean gzip: {end:?}");
        // the hit lies past the cap
        let late = [page(5_000), b"Fatal error".to_vec()].concat();
        let (n, end) = drive_held(&w, &held_view(""), &late, 4096);
        assert!(
            matches!(end, Held::Stop) && n == 2,
            "{action:?} cut: {end:?}"
        );
        let (n, end) = drive_held_pieces(&w, &held_view("compress"), &[b"Fatal error"]);
        assert!(
            matches!(end, Held::Stop) && n == 1,
            "{action:?} unsupported: {end:?}"
        );
        let (_, end) = drive_held_pieces(&w, &held_view("compress"), &[]);
        assert!(
            matches!(end, Held::Finish(None)),
            "{action:?} empty: {end:?}"
        );
        let (_, end) = drive_held_pieces(&w, &held_view(""), &[]);
        assert!(
            matches!(end, Held::Finish(None)),
            "{action:?} empty: {end:?}"
        );
        // a broken coding: corrupt from the first byte, or after some
        // clean output
        let (_, end) = drive_held_pieces(&w, &held_view("gzip"), &[b"not gzip at all"]);
        assert!(end.verdict().is_none(), "{action:?} broken: {end:?}");
        let bad = valid_then_corrupt("deflate", &page(2_000));
        let (_, end) = drive_held(&w, &held_view("deflate"), &bad, 4096);
        assert!(end.verdict().is_none(), "{action:?} partial: {end:?}");
        assert!(rx.try_recv().is_err(), "{action:?}");
        let c = w.counters();
        assert_eq!(
            (
                c.responses,
                c.held,
                c.hits,
                c.held_hits,
                c.truncated,
                c.unsupported,
                c.decode_error,
                c.decode_partial
            ),
            (8, 8, 0, 0, 1, 2, 1, 1),
            "{action:?}"
        );
    }
}

#[test]
fn held_sink_dropped_without_finish_counts_as_aborted() {
    // an engine ABORT (a held body over xngin_res_body_max) drops the
    // sink with no finish: `aborted`, no verdict, not in `held`
    let (w, rx) = pm_watch_action(Action::Deny(403));
    let mut s = w.body_sink(&held_view("")).unwrap();
    assert!(matches!(s.chunk(&page(5_000)), Flow::Continue));
    drop(s);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.aborted, c.responses, c.held, c.hits), (1, 0, 0, 0));
}

#[test]
fn held_deny_does_not_sniff() {
    // a gzip body without Content-Encoding (an opaque .tar.gz download)
    // whose content holds a phrase: hold + deny scans the bytes as they
    // are and finds nothing; hold + log and a tap sniff it as before
    let p = [page(9_000), b"SQL syntax error".to_vec(), page(9_000)].concat();
    let data = gz(&p);
    let (w, rx) = pm_watch_action(Action::Deny(403));
    let (_, end) = drive_held(&w, &held_view(""), &data, 4096);
    assert!(matches!(end, Held::Finish(None)), "{end:?}");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.sniffed, c.no_encoding, c.hits, c.held), (0, 1, 0, 1));
    // the same watch's taps still sniff
    assert!(drive(&w, &view(""), &data, 4096, false).1);
    assert_eq!(at(&event(&rx), "leak_watch/action"), "log");

    let (w, rx) = pm_watch_action(Action::Log);
    let (_, end) = drive_held(&w, &held_view(""), &data, 4096);
    assert!(matches!(end, Held::Stop), "{end:?}");
    let e = event(&rx);
    assert_eq!(
        (
            at(&e, "leak_watch/encoding").as_str(),
            at(&e, "leak_watch/mode").as_str()
        ),
        (Some("gzip"), Some("hold"))
    );
    let c = w.counters();
    assert_eq!((c.sniffed, c.hits, c.held_hits), (1, 1, 1));
}

#[test]
fn tap_under_deny_only_logs() {
    // a tap cannot deny: under --action deny its hit is a plain Stop and
    // its event says `log`
    let (w, rx) = pm_watch_action(Action::Deny(403));
    let mut s = w.body_sink(&view("")).unwrap();
    assert!(matches!(s.chunk(b"x Fatal error x"), Flow::Stop));
    drop(s);
    assert_mode_action(&event(&rx), "tap", "log");
    // no hit, and the engine's cut (LAST|TRUNCATED): as under log
    let clean = page(10_000);
    assert!(!drive(&w, &view(""), &clean, 4096, false).1);
    assert!(!drive(&w, &view(""), &clean, 4096, true).1);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (c.responses, c.hits, c.truncated, c.held, c.held_hits),
        (3, 1, 1, 0, 0)
    );
}

#[test]
fn held_counters_only_on_held_responses() {
    // the same bodies as taps and as held responses: every counter but
    // `held`/`held_hits` is the same, and taps leave those at 0
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        ("", page(10_000)),
        ("", [page(3_000), b"Fatal error".to_vec()].concat()),
        (
            "gzip",
            gz(&[page(3_000), b"SQL syntax error".to_vec()].concat()),
        ),
        ("gzip", b"not gzip".to_vec()),
        ("compress", b"xx".to_vec()),
        ("", gz(&page(10_000))),
    ];
    let (tap, _rx) = pm_watch_action(Action::Deny(403));
    let (hold, _rx2) = pm_watch_action(Action::Log);
    for (ce, b) in &bodies {
        drive(&tap, &view(ce), b, 1000, false);
        drive_held(&hold, &held_view(ce), b, 1000);
    }
    let (t, h) = (tap.counters(), hold.counters());
    assert_eq!((t.held, t.held_hits), (0, 0));
    assert_eq!((h.held, h.held_hits), (6, 2));
    let pick = |c: watch::Counters| {
        (
            c.responses,
            c.truncated,
            c.decode_partial,
            c.decode_error,
            c.unsupported,
            c.no_encoding,
            c.sniffed,
            c.hits,
            c.events_dropped,
            c.aborted,
        )
    };
    assert_eq!(pick(t), pick(h));
    assert_eq!(pick(t), (6, 0, 0, 1, 1, 3, 1, 2, 0, 0));
}
