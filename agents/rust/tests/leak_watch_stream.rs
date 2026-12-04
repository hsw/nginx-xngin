//! leak_watch streaming path: the phrase scan fed by the SDK's push
//! decoder, and the response tap's body sink (BODY frames as they
//! arrive, a stop at the first hit).

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;
#[allow(dead_code)]
#[path = "../examples/leak_watch/watch.rs"]
mod watch;

use std::sync::mpsc::{sync_channel, Receiver};

use common::{
    br, encode, flushed_between, gz, header, noise, page, raw_deflate, valid_then_corrupt, zlib,
    zst, Notify,
};
use phrases::{Matcher, RE_WINDOW};
use watch::Watch;
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{enc_varint, AgentHandler, Flow, NotifyView, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY};

const LIST: &str = "SQL syntax error\nTraceback (most recent call last)\nFatal error\n";

fn pm() -> Matcher {
    Matcher::pm(LIST, true).unwrap()
}

/// `data` in pieces of `sizes` (cycled)
fn chunk_cycle<'a>(data: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
    let mut v = Vec::new();
    let (mut pos, mut i) = (0, 0);
    while pos < data.len() {
        let n = sizes[i % sizes.len()].min(data.len() - pos);
        v.push(&data[pos..pos + n]);
        pos += n;
        i += 1;
    }
    v
}

/// Decoded caps the cap-dependent cases run with: the default window
/// and 1 MiB (several decode steps per push).
const DECODED: [usize; 2] = [64 * 1024, 1 << 20];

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
    for (ce, data) in [
        ("gzip", gz(&p)),
        ("br", br(&p)),
        ("deflate", zlib(&p)),
        ("zstd", zst(&p)),
    ] {
        for (sizes, cap) in [
            (&[1usize][..], 64 * 1024),
            (&[7, 3, 1001], 64 * 1024),
            (&[7, 3, 1001], 1 << 20),
            (&[4096], 64 * 1024),
            (&[4096], 1 << 20),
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
        many_unfinished_streams(cap);
    }
}

fn many_unfinished_streams(cap: usize) {
    // hundreds of streams open at once on one thread, fed in turns:
    // every stream must find its own hit, also when it spans two
    // pushes' output (each scan carries its own tail)
    let m = pm();
    let encs = ["gzip", "deflate", "br", "zstd", ""];
    let mut st = Vec::new();
    for i in 0..300 {
        let mut p = page(6_000 + 37 * i);
        let at = 1_000 + 13 * i;
        p.splice(at..at, b"FATAL Error".iter().copied());
        let ce = encs[i % encs.len()];
        let data = match ce {
            "gzip" => gz(&p),
            "deflate" => zlib(&p),
            "br" => br(&p),
            "zstd" => zst(&p),
            _ => p.clone(),
        };
        let d = StreamDecoder::new(ce, cap).unwrap();
        st.push((d, m.stream(), data, 0usize, p, Vec::new(), None));
    }
    let mut active = st.len();
    let mut round = 0usize;
    while active > 0 {
        active = 0;
        for (i, (d, s, data, pos, _, got, found)) in st.iter_mut().enumerate() {
            if *pos >= data.len() || found.is_some() {
                continue;
            }
            active += 1;
            let n = (1 + (i * 7 + round * 13) % 97).min(data.len() - *pos);
            let r = d.push(&data[*pos..*pos + n], &mut |b: &[u8], at: usize| {
                got.extend_from_slice(&b[at..]);
                *found = s.feed(&m, &b[at..]);
                found.is_none()
            });
            *pos += n;
            assert!(matches!(r, Progress::More | Progress::Stopped), "{i}");
        }
        round += 1;
    }
    for (i, (_, _, _, _, p, got, found)) in st.iter().enumerate() {
        assert_eq!(*found, Some(2), "{i}");
        // the output up to the hit is exactly the stream's own page
        assert!(got.len() >= 1_000 + 13 * i + 11, "{i}: {}", got.len());
        assert!(p.starts_with(got), "{i}");
    }
}

#[test]
fn hit_split_between_two_pushes() {
    for cap in DECODED {
        hit_split_between_two_pushes_at(cap);
    }
}

fn hit_split_between_two_pushes_at(cap: usize) {
    // a hit whose bytes come out of two different pushes is found: the
    // scan carries its own tail across decoder output pieces
    let m = pm();
    let phrase = b"Traceback (most recent call last)";
    let mut p = page(20_000);
    p.splice(12_345..12_345, phrase.iter().copied());
    for (ce, data) in [
        ("gzip", gz(&p)),
        ("deflate", zlib(&p)),
        ("br", br(&p)),
        ("zstd", zst(&p)),
    ] {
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
        assert!(hits > 0 || ce == "zstd", "{ce}: no cut inside the hit");
    }
}

// ---------- the response sink ----------

fn watch() -> (Watch, Receiver<String>) {
    watch_with(pm(), 64 * 1024)
}

/// `max_decoded`: --max-decoded
fn watch_with(m: Matcher, max_decoded: usize) -> (Watch, Receiver<String>) {
    let (tx, rx) = sync_channel(64);
    (Watch::new(m, max_decoded, tx), rx)
}

/// A tap with one Content-Encoding header (none for `None`) and a
/// Content-Length header.
fn view(ce: Option<&str>, cl: Option<usize>) -> NotifyView {
    let mut n = Notify::ce(ce.unwrap_or(""));
    n.cl_header = cl;
    n.view()
}

/// Drive a sink like the SDK: chunks, then finish unless it stopped.
/// Returns how many chunks were consumed and whether it stopped.
fn drive(w: &Watch, v: &NotifyView, body: &[u8], size: usize, truncated: bool) -> (usize, bool) {
    drive_pieces(
        w,
        v,
        &body.chunks(size.max(1)).collect::<Vec<_>>(),
        truncated,
    )
}

fn drive_pieces(w: &Watch, v: &NotifyView, pieces: &[&[u8]], truncated: bool) -> (usize, bool) {
    let mut s = w.body_sink(v).expect("response sink");
    let mut n = 0;
    for c in pieces {
        n += 1;
        if s.chunk(c) == Flow::Stop {
            return (n, true);
        }
    }
    s.finish(truncated);
    (n, false)
}

/// The next event: one line, valid JSON.
fn event(rx: &Receiver<String>) -> serde_json::Value {
    let line = rx.try_recv().expect("event");
    assert!(!line.contains('\n'), "one line: {line:?}");
    serde_json::from_str(&line).unwrap()
}

#[test]
fn sink_only_for_responses() {
    let (w, _rx) = watch();
    let mut p = Vec::new();
    enc_varint(&mut p, "http-request".len() as u64);
    p.extend_from_slice(b"http-request");
    let v = NotifyView::parse(&p, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY).unwrap();
    assert!(w.body_sink(&v).is_none());
}

#[test]
fn sink_hit_stops_at_once_with_the_event() {
    for dec in DECODED {
        sink_hit_stops_at_once_with_the_event_at(dec);
    }
}

fn sink_hit_stops_at_once_with_the_event_at(dec: usize) {
    let (w, rx) = watch_with(pm(), dec);
    let mut body = b"<pre>".repeat(3000);
    body.extend_from_slice(b"PHP Fatal ERROR: Uncaught");
    body.extend(b"z".repeat(40_000));
    // identity, split so the phrase straddles chunks
    let (n, stopped) = drive(&w, &view(None, Some(body.len())), &body, 15_006, false);
    assert!(stopped);
    assert_eq!(n, 2, "stops in the chunk that completes the match");
    let e = event(&rx);
    assert_eq!(e["kind"], "pm");
    assert_eq!(e["matched"], "Fatal error");
    assert_eq!(e["host"], "shop.example");
    assert_eq!(e["uri"], "/p?x=1");
    assert_eq!(e["method"], "GET");
    assert_eq!(e["status"], 500);
    assert_eq!(e["request_id"], "rid-1");
    assert_eq!(e["ct"], "text/html");
    assert_eq!(e["encoding"], "");
    assert_eq!(e["truncated"], false);
    let c = w.counters();
    assert_eq!((c.responses, c.hits, c.truncated), (1, 1, 0));

    // gzip, fed in odd sizes
    let mut big = body.clone();
    big.extend(noise(200_000));
    let data = gz(&big);
    let (_, stopped) = drive(&w, &view(Some("gzip"), Some(data.len())), &data, 333, false);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(e["matched"], "Fatal error");
    assert_eq!(e["encoding"], "gzip");
    assert_eq!(e["truncated"], false);
}

#[test]
fn sink_truncated_is_the_last_frame_flag_or_the_cap() {
    // `truncated` is the TRUNCATED flag of BODY LAST, or the scan's own
    // cut at --max-decoded; nothing is guessed from a declared length
    let (w, rx) = watch();
    let n = Notify {
        cl_header: Some(1 << 20),
        body_len: Some(1 << 20),
        ..Notify::default()
    };
    let clean = page(10_000);
    drive(&w, &n.view(), &clean, 4096, false);
    assert_eq!(w.counters().truncated, 0);
    drive(&w, &view(None, None), &clean, 4096, true);
    assert_eq!(w.counters().truncated, 1);
    assert!(rx.try_recv().is_err());
    // a hit stops the tap before LAST: its flag is never seen
    let body = [page(3_000), b"Fatal error".to_vec(), page(3_000)].concat();
    assert!(drive(&w, &n.view(), &body, 1000, true).1);
    assert_eq!(event(&rx)["truncated"], false);
    assert_eq!(w.counters().truncated, 1);

    // identity at a 4 KiB cap: a body of exactly the cap is whole, one
    // byte more is cut
    let (w, rx) = watch_with(pm(), 4096);
    drive(&w, &view(None, None), &[b'q'; 4096], 1000, false);
    assert_eq!(w.counters().truncated, 0);
    assert!(drive(&w, &view(None, None), &[b'q'; 4097], 1000, false).1);
    assert_eq!(w.counters().truncated, 1);
    // a hit in the frame that crosses the cap: the event says truncated
    let body = [vec![b'q'; 4000], b"Fatal error".to_vec(), vec![b'q'; 1000]].concat();
    assert!(drive(&w, &view(None, None), &body, body.len(), false).1);
    assert_eq!(event(&rx)["truncated"], true);
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.hits), (3, 2, 1));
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
    for (m, kind, matched) in [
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
        for (enc, wire, cut) in split_bodies(&a, &b) {
            let (w, rx) = watch_with(m.clone(), 64 * 1024);
            let (n, stopped) = drive_pieces(
                &w,
                &Notify::ce(header(enc)).view(),
                &[&wire[..cut], &wire[cut..]],
                false,
            );
            assert_eq!((n, stopped), (2, true), "{kind} {enc:?}");
            let e = event(&rx);
            assert_eq!(
                (e["kind"].as_str(), e["matched"].as_str()),
                (Some(kind), Some(matched)),
                "{enc:?}"
            );
            assert_eq!(e["encoding"], header(enc));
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
            let (w, rx) = watch_with(m.clone(), 64 * 1024);
            let (n, stopped) = drive_pieces(
                &w,
                &Notify::ce(header(enc)).view(),
                &[&wire[..cut], &wire[cut..]],
                false,
            );
            assert_eq!((n, stopped), (2, true), "{} {enc:?}", m.kind());
            assert_eq!(event(&rx)["matched"], m.patterns()[1].as_str());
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
            let (w, rx) = watch_with(m.clone(), 64 * 1024);
            let (n, stopped) = drive(&w, &view(None, None), &body, size, false);
            assert!(stopped, "{} {size}", m.kind());
            assert_eq!(
                n,
                (3_000usize + 33).div_ceil(size),
                "{} {size}: stops at the completing frame",
                m.kind()
            );
            assert!(event(&rx)["matched"].is_string());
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
            let (w, rx) = watch_with(m, 64 * 1024);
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
    let (w, rx) = watch();
    let body = b"Fatal error; SQL syntax error; Fatal error\n".repeat(100);
    for enc in ["", "gzip", "br"] {
        let (_, stopped) = drive(
            &w,
            &view(Some(header(enc)), None),
            &encode(enc, &body),
            7,
            false,
        );
        assert!(stopped);
        assert_eq!(event(&rx)["matched"], "Fatal error");
        assert!(rx.try_recv().is_err(), "{enc:?}");
    }
    assert_eq!(w.counters().hits, 3);
}

#[test]
fn sink_sniffs_a_body_without_content_encoding() {
    for dec in DECODED {
        sink_sniffs_a_body_without_content_encoding_at(dec);
    }
}

fn sink_sniffs_a_body_without_content_encoding_at(dec: usize) {
    // xngin_header_include may filter Content-Encoding out of the NOTIFY
    let (w, rx) = watch_with(pm(), dec);
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"SQL syntax error".iter().copied());
    for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
        let (_, stopped) = drive(&w, &view(None, None), &data, 4096, false);
        assert!(stopped, "{enc}");
        let e = event(&rx);
        assert_eq!(e["matched"], "SQL syntax error", "{enc}");
        assert_eq!(e["encoding"], enc);
    }
    // identity stays identity
    drive(&w, &view(None, None), &p, 4096, false);
    assert_eq!(event(&rx)["encoding"], "");
    // a declared encoding is never second-guessed
    drive(&w, &view(Some("br"), None), &br(&p), 4096, false);
    assert_eq!(event(&rx)["encoding"], "br");
    let c = w.counters();
    assert_eq!((c.sniffed, c.no_encoding, c.hits), (2, 3, 4));
}

#[test]
fn sink_sniffs_after_a_one_byte_first_frame() {
    // the first BODY frame is shorter than the magic: held until the
    // next one decides
    let (w, rx) = watch();
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"Fatal error".iter().copied());
    for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
        let (n, stopped) = drive_pieces(&w, &view(None, None), &[&data[..1], &data[1..]], false);
        assert_eq!((n, stopped), (2, true), "{enc}");
        let e = event(&rx);
        assert_eq!(
            (e["matched"].as_str(), e["encoding"].as_str()),
            (Some("Fatal error"), Some(enc))
        );
    }
    // a one-byte identity frame that is no magic prefix decides at once
    let mut q = b"F".to_vec();
    q.extend_from_slice(b"atal error");
    let (n, stopped) = drive_pieces(&w, &view(None, None), &[&q[..1], &q[1..]], false);
    assert_eq!((n, stopped), (2, true));
    assert_eq!(event(&rx)["encoding"], "");
    let c = w.counters();
    assert_eq!((c.sniffed, c.hits, c.decode_error), (2, 3, 0));
}

#[test]
fn sink_sniffs_a_magic_split_across_frames() {
    for dec in DECODED {
        sink_sniffs_a_magic_split_across_frames_at(dec);
    }
}

fn sink_sniffs_a_magic_split_across_frames_at(dec: usize) {
    let (w, rx) = watch_with(pm(), dec);
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"SQL syntax error".iter().copied());
    let mut n = 0;
    for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
        // the first frames hold 1..3 bytes of the magic (an empty frame
        // too), then the rest
        for first in [&[1usize][..], &[2], &[3], &[1, 1, 1], &[0, 2, 1]] {
            let mut s = w.body_sink(&view(None, None)).unwrap();
            let mut pos = 0;
            for &k in first {
                assert_eq!(s.chunk(&data[pos..pos + k]), Flow::Continue);
                pos += k;
            }
            let stopped = data[pos..].chunks(4096).any(|c| s.chunk(c) == Flow::Stop);
            assert!(stopped, "{enc} {first:?}");
            let e = event(&rx);
            assert_eq!(e["matched"], "SQL syntax error", "{enc} {first:?}");
            assert_eq!(e["encoding"], enc, "{enc} {first:?}");
            n += 1;
        }
    }
    let c = w.counters();
    assert_eq!((c.sniffed, c.hits, c.decode_error), (n, n, 0));
    // a body that ends inside a magic prefix is identity
    for body in [&b"\x1f"[..], b"\x1f\x8b", b"\x28\xb5\x2f"] {
        let (_, stopped) = drive(&w, &view(None, None), body, 1, false);
        assert!(!stopped);
    }
    // a non-magic first byte decides at once
    let (k, stopped) = drive(&w, &view(None, None), b"zSQL syntax error", 1, false);
    assert!(stopped && k == 17);
    assert_eq!(event(&rx)["encoding"], "");
    let c = w.counters();
    assert_eq!(
        (c.sniffed, c.responses, c.decode_error, c.unsupported),
        (n, n + 4, 0, 0)
    );
}

#[test]
fn sink_hit_before_a_corrupt_block_is_found_in_any_split() {
    for dec in DECODED {
        sink_hit_before_a_corrupt_block_is_found_in_any_split_at(dec);
    }
}

fn sink_hit_before_a_corrupt_block_is_found_in_any_split_at(dec: usize) {
    // a valid block holding the phrase, then a corrupt one: what was
    // decoded before the failure is scanned, in one BODY frame or many.
    // Not br: how much output before a corrupt part reaches the scan
    // depends on where the frames cut it (see StreamDecoder).
    let (w, rx) = watch_with(pm(), dec);
    let mut p = page(6_000);
    p.splice(5_000..5_000, b"SQL syntax error".iter().copied());
    let mut n = 0;
    for (ce, enc) in [
        ("gzip", "gzip"),
        ("deflate", "zlib"),
        ("deflate", "deflate"),
        ("zstd", "zstd"),
    ] {
        let data = valid_then_corrupt(enc, &p);
        for size in [data.len(), data.len() - 1, 1000, 7, 1] {
            let (_, stopped) = drive(&w, &view(Some(ce), None), &data, size, false);
            assert!(stopped, "{enc} {size}");
            assert_eq!(event(&rx)["matched"], "SQL syntax error", "{enc} {size}");
            n += 1;
        }
    }
    let c = w.counters();
    assert_eq!((c.hits, c.decode_error, c.decode_partial), (n, 0, 0));
    // no phrase: the stream ends Partial
    let data = valid_then_corrupt("deflate", &page(6_000));
    let (_, stopped) = drive(&w, &view(Some("deflate"), None), &data, data.len(), false);
    assert!(stopped);
    assert_eq!(w.counters().decode_partial, 1);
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
            let (w, rx) = watch();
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
    let (w, rx) = watch();
    let mut n = Notify::ce("gzip");
    n.ces_split = true;
    let (_, stopped) = drive(&w, &n.view(), &gz(&p), 4096, false);
    assert!(stopped);
    assert_eq!(event(&rx)["encoding"], "gzip");
}

#[test]
fn sink_clean_page_finishes_with_counters() {
    for dec in DECODED {
        sink_clean_page_finishes_with_counters_at(dec);
    }
}

fn sink_clean_page_finishes_with_counters_at(dec: usize) {
    let (w, rx) = watch_with(pm(), dec);
    let p = page(32 * 1024);
    for (ce, data) in [
        (None, p.clone()),
        (Some("gzip"), gz(&p)),
        (Some("br"), br(&p)),
        (Some("zstd"), zst(&p)),
    ] {
        let (_, stopped) = drive(&w, &view(ce, None), &data, 16 * 1024 - 32, false);
        assert!(!stopped, "{ce:?}");
    }
    assert!(rx.try_recv().is_err());
    // truncated tap of a compressed body: the engine's cut explains the
    // partial decode, so it counts as truncated only
    let data = gz(&noise(300_000));
    drive(
        &w,
        &view(Some("gzip"), None),
        &data[..20_000],
        16 * 1024 - 32,
        true,
    );
    let c = w.counters();
    assert_eq!(
        (c.responses, c.truncated, c.decode_partial, c.hits),
        (5, 1, 0, 0)
    );
    // corrupt and unsupported
    drive(&w, &view(Some("gzip"), None), b"not gzip at all", 4, false);
    let (n, stopped) = drive(&w, &view(Some("compress"), None), b"xxxx", 2, false);
    assert!(stopped && n == 1);
    let c = w.counters();
    assert_eq!((c.responses, c.decode_error, c.unsupported), (7, 1, 1));
}

#[test]
fn sink_hit_in_the_last_chunk_and_empty_body() {
    let (w, rx) = watch();
    // the match completes in the final chunk: still a Stop
    let body = b"aaaa Fatal error";
    let (_, stopped) = drive(&w, &view(None, None), body, 5, true);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(e["matched"], "Fatal error");
    // a Stop never sees the LAST frame's TRUNCATED flag
    assert_eq!(e["truncated"], false);
    // empty body: finish only, nothing to find or decode
    drive(&w, &view(None, None), b"", 5, false);
    drive(&w, &view(Some("compress"), None), b"", 5, false);
    drive(&w, &view(Some("gzip"), None), b"", 5, true);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!(
        (c.responses, c.unsupported, c.decode_error, c.truncated),
        (4, 0, 0, 1)
    );
}

#[test]
fn sink_decoded_cap_stops_scanning() {
    // the hit sits past the 64 KiB decoded cap: never reported, and the
    // sink stops once the cap is reached. The cap is a clean decode
    // (Capped: not partial, not an error) that leaves the body truncated.
    let mut p = vec![b'q'; 70 * 1024];
    p.extend_from_slice(b" Fatal error ");
    for (ce, data) in [
        ("gzip", gz(&p)),
        ("br", br(&p)),
        ("zstd", zst(&p)),
        ("deflate", raw_deflate(&p)),
    ] {
        let (w, rx) = watch();
        let (_, stopped) = drive(&w, &view(Some(ce), None), &data, 100, false);
        assert!(stopped, "{ce}");
        assert!(rx.try_recv().is_err(), "{ce}");
        let c = w.counters();
        assert_eq!(
            (
                c.responses,
                c.truncated,
                c.decode_partial,
                c.decode_error,
                c.hits
            ),
            (1, 1, 0, 0, 0),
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
    let (w, rx) = watch();
    let (n, stopped) = drive(&w, &view(None, None), &p, 4096, false);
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
    let (w, rx) = watch();
    let exact = [vec![b'q'; 64 * 1024 - 11], b"Fatal error".to_vec()].concat();
    assert!(drive(&w, &view(None, None), &exact, 4096, false).1);
    assert_eq!(event(&rx)["matched"], "Fatal error");
    // a larger cap finds the hit
    let (w, rx) = watch_with(pm(), 1 << 20);
    assert!(drive(&w, &view(None, None), &p, 4096, false).1);
    assert_eq!(event(&rx)["matched"], "Fatal error");
}

/// Feed a raw tap to a sink in engine-sized BODY frames; at the end of
/// the tap, finish with the TRUNCATED flag. (frames fed, stopped)
fn drive_tap(w: &Watch, v: &NotifyView, tap: &[u8]) -> (usize, bool) {
    drive(w, v, tap, 16 * 1024 - 32, true)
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
fn sink_small_raw_tap_inflates_past_the_default_window() {
    // the raw tap (xngin_res_body_max 64k: compressed bytes) inflates to
    // ~500 KiB: a hit at 300 KiB decoded is found with --max-decoded
    // 1 MiB and lies past the cap at 64 KiB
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
    let v = view(Some("gzip"), Some(data.len()));

    let (w, rx) = watch_with(pm(), 1 << 20);
    let (_, stopped) = drive_tap(&w, &v, raw);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(e["matched"], "Traceback (most recent call last)");
    // the hit stops the tap before LAST and its TRUNCATED flag
    assert_eq!(e["truncated"], false);
    let c = w.counters();
    assert_eq!(
        (c.responses, c.hits, c.decode_partial, c.decode_error),
        (1, 1, 0, 0)
    );

    let (w, rx) = watch_with(pm(), 64 * 1024);
    let (n, stopped) = drive_tap(&w, &v, raw);
    assert!(stopped && n < raw.len() / (16 * 1024 - 32), "{n}");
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
    let frames = raw.len().div_ceil(16 * 1024 - 32);
    for dec in DECODED {
        assert_eq!(
            decode("gzip", raw, dec, 16 * 1024 - 32),
            (p[..dec].to_vec(), Outcome::Capped),
            "{dec}"
        );
        let (w, rx) = watch_with(pm(), dec);
        let (n, stopped) = drive_tap(&w, &view(Some("gzip"), Some(data.len())), raw);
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
    let (w, rx) = watch();
    let (n, stopped) = drive(&w, &view(Some("deflate"), None), &data[..200], 200, true);
    assert_eq!((n, stopped), (1, false), "no output before finish");
    let e = event(&rx);
    assert_eq!(e["matched"], "Fatal error");
    assert_eq!(e["truncated"], true);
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
        let v = view(Some(header(enc)), None);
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
        assert_eq!(event(&rx)["truncated"], true, "{enc:?}");
        assert!(whole(&hit_at_cap));
        assert_eq!(event(&rx)["truncated"], false, "{enc:?}");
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
fn sink_dropped_without_finish_is_not_counted() {
    // ABORT, a repeated NOTIFY or a closed connection drop the sink with
    // no finish: the tap is not counted in `responses` (nor anywhere but
    // `no_encoding`/`sniffed`, counted when the tap starts)
    let (w, rx) = watch();
    for (enc, body) in [("", page(5_000)), ("gzip", gz(&page(50_000)))] {
        let mut s = w.body_sink(&view(Some(enc), None)).unwrap();
        assert_eq!(s.chunk(&body[..1000]), Flow::Continue);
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
    assert_eq!(c.no_encoding, 1);
}
