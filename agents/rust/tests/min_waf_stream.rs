//! min_waf streaming path: chunked pattern scan with a carry, push
//! decoders fed in odd chunk sizes, and the response body sink.

#[allow(dead_code)]
#[path = "../examples/min_waf/decode.rs"]
mod decode;
#[allow(dead_code)]
#[path = "../examples/min_waf/rules.rs"]
mod rules;
#[allow(dead_code)]
#[path = "../examples/min_waf/waf.rs"]
mod waf;
#[allow(dead_code)]
mod common;

use std::io::Write;
use std::sync::mpsc::{sync_channel, Receiver};

use common::{br, gz, raw_deflate, valid_then_corrupt, zlib, zst};
use decode::{Outcome, Progress, StreamDecoder};
use rules::PmSet;
use xngin_rs::{enc_kv, enc_varint, AgentHandler, Flow, NotifyView,
               Value, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY};

const LIST: &str = "alpha.lan\nbeta.lan\nsvc.gamma.lan\n";

fn pm() -> PmSet {
    PmSet::from_text(LIST).unwrap()
}

/// feed `data` to a fresh scanner in pieces of `sizes` (cycled)
fn scan_chunks(pm: &PmSet, data: &[u8], sizes: &[usize]) -> Option<Vec<u8>> {
    let mut s = pm.stream();
    let mut pos = 0;
    let mut i = 0;
    while pos < data.len() {
        let n = sizes[i % sizes.len()].min(data.len() - pos);
        if let Some(m) = s.feed(pm, &data[pos..pos + n]) {
            return Some(m);
        }
        pos += n;
        i += 1;
    }
    None
}

// ---------- scanner ----------

#[test]
fn scan_pattern_split_across_two_and_three_chunks() {
    let pm = pm();
    assert_eq!(pm.max_len(), "svc.gamma.lan".len());
    let body = b"xxxx db1.Alpha.LAN yyyy";
    for cut in 1..body.len() {
        assert_eq!(scan_chunks(&pm, body, &[cut, body.len()]).as_deref(),
                   Some(&b"Alpha.LAN"[..]), "cut {cut}");
    }
    // three chunks: the match spans all of them
    let mut s = pm.stream();
    assert_eq!(s.feed(&pm, b"zz svc.ga"), None);
    assert_eq!(s.feed(&pm, b"MMA."), None);
    assert_eq!(s.feed(&pm, b"lan zz").as_deref(), Some(&b"svc.gaMMA.lan"[..]));
}

#[test]
fn window_scan_finds_hits_across_piece_boundaries() {
    let pm = pm();
    let body = b"xxxx db1.Alpha.LAN yyyy";
    // window mode: earlier bytes stay in place, the overlap comes from them
    for cut in 1..body.len() {
        let mut s = pm.stream();
        let first = s.feed_at(&pm, &body[..cut], 0);
        let hit = first.or_else(|| s.feed_at(&pm, &body[..], cut));
        assert_eq!(hit.as_deref(), Some(&b"Alpha.LAN"[..]), "cut {cut}");
    }
    // through the decoder: gzip/br input in tiny pieces, hit far from the
    // first output piece, original case reported
    let mut page = page(40_000);
    page.splice(30_000..30_000, b"svc.GAMMA.lan".iter().copied());
    for (ce, data) in [("gzip", gz(&page)), ("br", br(&page)),
                       ("deflate", zlib(&page))] {
        for (sizes, cap) in [(&[1usize][..], 64 * 1024),
                             (&[7, 3, 1001], 64 * 1024),
                             (&[7, 3, 1001], 1 << 20),
                             (&[4096], 64 * 1024), (&[4096], 1 << 20)] {
            let mut d = StreamDecoder::new(ce, cap).unwrap();
            let mut s = pm.stream();
            let mut found = None;
            for piece in chunk_cycle(&data, sizes) {
                let p = d.push(piece, &mut |b: &[u8], at: usize| {
                    found = s.feed_at(&pm, b, at);
                    found.is_none()
                });
                if p != Progress::More {
                    break;
                }
            }
            assert_eq!(found.as_deref(), Some(&b"svc.GAMMA.lan"[..]),
                       "{ce} {sizes:?} {cap}");
        }
    }
}

#[test]
fn pooled_windows_never_leak_earlier_output() {
    // a long stream fills a window, a short one reuses it from the pool:
    // the consumer must only ever see the short stream's own bytes
    let long = page(60_000);
    let (got, o) = stream("gzip", &gz(&long), 64 * 1024, &[4096]);
    assert_eq!((got.as_slice(), o), (&long[..], Outcome::Ok));
    let short = b"short alpha page".to_vec();
    let mut d = StreamDecoder::new("gzip", 64 * 1024).unwrap();
    let mut seen = Vec::new();
    let mut ctx_ok = true;
    let data = gz(&short);
    for piece in data.chunks(5) {
        d.push(piece, &mut |b: &[u8], at: usize| {
            ctx_ok &= b[..at] == seen[..];
            seen.extend_from_slice(&b[at..]);
            true
        });
    }
    assert_eq!(d.finish(&mut |_b: &[u8], _at: usize| true), Outcome::Ok);
    assert!(ctx_ok);
    assert_eq!(seen, short);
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

#[test]
fn scan_one_byte_chunks_and_case_variants() {
    let pm = pm();
    for v in [&b"ALPHA.LAN"[..], b"alpha.lan", b"AlPhA.lAn", b"Beta.Lan",
              b"SVC.GAMMA.LAN"] {
        let mut body = b"<p>".repeat(100);
        body.extend_from_slice(v);
        body.extend_from_slice(b"</p>");
        assert_eq!(scan_chunks(&pm, &body, &[1]).as_deref(), Some(v));
        assert_eq!(scan_chunks(&pm, &body, &[7, 3, 1, 5000]).as_deref(),
                   Some(v));
        assert_eq!(pm.first(&body), Some(v));
    }
    assert_eq!(scan_chunks(&pm, &b"alpha lan beta.la".repeat(50), &[1]),
               None);
}

#[test]
fn scan_agrees_with_whole_buffer() {
    // bodies of pattern fragments, so hits form at random places and
    // across piece boundaries. No suffix of one listed pattern is a
    // prefix of another, so the reported match must equal the
    // whole-buffer one exactly, in carry and in window mode.
    let pm = pm();
    let tokens: &[&[u8]] = &[b"alp", b"ha.", b"lan", b"Alpha.L", b"AN",
                             b"bet", b"a.lan", b"svc.ga", b"mma.", b"x",
                             b" ", b".", b"SVC.gamma.lan", b"beta.la"];
    let mut x: u64 = 9;
    let (mut hits, mut misses) = (0, 0);
    for round in 0..400 {
        let mut body = Vec::new();
        for _ in 0..(5 + round % 40) {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            body.extend_from_slice(tokens[(x >> 33) as usize % tokens.len()]);
        }
        let whole = pm.first(&body).map(|m| m.to_vec());
        if whole.is_some() { hits += 1 } else { misses += 1 }
        for sizes in [&[1usize][..], &[2, 3], &[5, 1, 11], &[64]] {
            assert_eq!(scan_chunks(&pm, &body, sizes), whole,
                       "round {round} {sizes:?}");
            // window mode: earlier pieces stay in place
            let mut s = pm.stream();
            let mut got = None;
            for (i, piece) in chunk_cycle(&body, sizes).iter().enumerate() {
                let end = piece.as_ptr() as usize - body.as_ptr() as usize
                    + piece.len();
                let start = end - piece.len();
                got = if i == 0 { s.feed_at(&pm, &body[..end], 0) }
                      else { s.feed_at(&pm, &body[..end], start) };
                if got.is_some() {
                    break;
                }
            }
            assert_eq!(got, whole, "window round {round} {sizes:?}");
        }
    }
    assert!(hits > 50 && misses > 50, "{hits} hits, {misses} misses");
}

// ---------- push decoders ----------

fn page(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = 0;
    while v.len() < n {
        v.extend_from_slice(format!("<p>row {i} host-{i}.example.test</p>\n")
                            .as_bytes());
        i += 1;
    }
    v.truncate(n);
    v
}

fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 7;
    (0..n).map(|_| {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) as usize % 31]
    }).collect()
}

/// push `data` in `sizes` pieces (cycled), then finish
fn stream(ce: &str, data: &[u8], cap: usize, sizes: &[usize])
    -> (Vec<u8>, Outcome)
{
    let mut d = StreamDecoder::new(ce, cap).unwrap();
    let mut out = Vec::new();
    let mut pos = 0;
    let mut i = 0;
    while pos < data.len() {
        let n = sizes[i % sizes.len()].min(data.len() - pos);
        let p = d.push(&data[pos..pos + n], &mut |b: &[u8], at: usize| {
            out.extend_from_slice(&b[at..]);
            true
        });
        match p {
            Progress::More => {}
            Progress::Done(o) => return (out, o),
            Progress::Stopped => panic!("consumer never stops"),
        }
        pos += n;
        i += 1;
    }
    let o = d.finish(&mut |b: &[u8], at: usize| {
        out.extend_from_slice(&b[at..]);
        true
    });
    (out, o)
}

/// Decoded caps the cap-dependent cases run with: the default window
/// and 1 MiB (several decode steps per push).
const DECODED: [usize; 2] = [64 * 1024, 1 << 20];

const SIZES: &[&[usize]] = &[&[1], &[7, 3, 1001], &[16 * 1024 - 32],
                             &[100_000]];

#[test]
fn every_encoding_streams_in_any_piece_size() {
    let p = page(40_000);
    for (ce, data) in [("", p.clone()), ("identity", p.clone()),
                       ("gzip", gz(&p)), ("x-gzip", gz(&p)),
                       ("deflate", zlib(&p)), ("deflate", raw_deflate(&p)),
                       ("br", br(&p)), ("zstd", zst(&p)), (" GZIP ", gz(&p))] {
        for sizes in SIZES {
            if sizes[0] == 1 && !matches!(ce, "" | "identity") {
                // 1-byte pushes through a codec: a cut half, quickly;
                // same result as one push of the whole half
                let half = &data[..data.len() / 2];
                let (out, o) = stream(ce, half, 1 << 20, sizes);
                // (zstd yields whole blocks only: nothing, an Error)
                assert_ne!(o, Outcome::Ok, "{ce} 1b");
                assert_eq!(out, p[..out.len()], "{ce} 1b");
                assert_eq!((out, o), stream(ce, half, 1 << 20, &[1 << 20]),
                           "{ce} 1b");
                continue;
            }
            let (out, o) = stream(ce, &data, 1 << 20, sizes);
            assert_eq!(o, Outcome::Ok, "{ce:?} {sizes:?}");
            assert_eq!(out, p, "{ce:?} {sizes:?}");
        }
    }
}

#[test]
fn truncated_streams_decode_up_to_the_cut_as_partial() {
    let p = noise(1_000_000);
    for (ce, data) in [("gzip", gz(&p)), ("br", br(&p)), ("zstd", zst(&p)),
                       ("deflate", zlib(&p)), ("deflate", raw_deflate(&p))] {
        let cut = &data[..data.len() / 3];
        for sizes in [&[4093usize][..], &[16 * 1024 - 32], &[333, 77]] {
            let (out, o) = stream(ce, cut, 1 << 20, sizes);
            assert_eq!(o, Outcome::Partial, "{ce} {sizes:?}");
            assert!(out.len() > 1000, "{ce}: {}", out.len());
            assert_eq!(out, p[..out.len()], "{ce} {sizes:?}");
        }
    }
}

#[test]
fn raw_deflate_with_a_zlib_looking_header_in_pieces() {
    // `78 01` passes the zlib header check but starts a raw stored
    // block: the zlib reading fails first, the raw one wins the trial
    let p = page(40_000);
    let mut data = vec![0x78, 0x01, 0x00, 0xfe, 0xff, b'A'];
    data.extend(raw_deflate(&p));
    let mut want = b"A".to_vec();
    want.extend_from_slice(&p);
    for sizes in [&[1usize][..], &[1, 2, 3], &[5, 1000], &[7, 3, 1001],
                  &[100_000]] {
        assert_eq!(stream("deflate", &data, 1 << 20, sizes),
                   (want.clone(), Outcome::Ok), "{sizes:?}");
    }
}

#[test]
fn zlib_looking_stored_block_decodes_whatever_the_split() {
    // `78 01 0a fe f5`: a raw non-final stored block of 2561 bytes whose
    // first two bytes pass the zlib header check and whose zlib reading
    // (`0a ...`: a fixed-Huffman block) yields output before it fails;
    // then a final empty block `03 00`. The outcome must not depend on
    // where the BODY frames cut it.
    let p = page(40_000);
    let payload = &p[..2561];
    let mut data = vec![0x78, 0x01, 0x0a, 0xfe, 0xf5];
    data.extend_from_slice(payload);
    data.extend_from_slice(&[0x03, 0x00]);
    let mut d = flate2::read::DeflateDecoder::new(&data[..]);
    let mut all = Vec::new();
    std::io::Read::read_to_end(&mut d, &mut all).unwrap();
    assert_eq!(all, payload, "valid raw deflate");
    let splits: &[&[usize]] = &[&[8, 100_000], &[8], &[9], &[1], &[2, 6, 1],
                                &[5, 3, 1000], &[7, 3, 1001], &[2000, 1],
                                &[100_000]];
    for sizes in splits {
        let (out, o) = stream("deflate", &data, 1 << 20, sizes);
        assert!(out == payload && o == Outcome::Ok,
                "{sizes:?}: {o:?} {} bytes", out.len());
    }
    // cut short anywhere: whichever reading wins, it is the same one for
    // every split
    for cut in [3, 8, 9, 64, 600, 2566] {
        let whole = stream("deflate", &data[..cut], 1 << 20, &[100_000]);
        for sizes in splits {
            assert!(stream("deflate", &data[..cut], 1 << 20, sizes) == whole,
                    "cut {cut} {sizes:?}");
        }
    }
}

#[test]
fn real_zlib_streams_are_not_delayed_or_doubled() {
    // the zlib reading wins as soon as the raw one fails (a stored
    // block LEN/NLEN mismatch, within the first bytes): every split of
    // a zlib stream decodes it, a cut one up to the cut
    let p = noise(300_000);
    let z = zlib(&p);
    for sizes in SIZES {
        assert_eq!(stream("deflate", &z, 1 << 20, sizes),
                   (p.clone(), Outcome::Ok), "{sizes:?}");
    }
    let (out, o) = stream("deflate", &z[..z.len() / 2], 1 << 20, &[3000]);
    assert_eq!(o, Outcome::Partial);
    assert!(out.len() > 1000);
    assert_eq!(out, p[..out.len()]);
}

#[test]
fn many_unfinished_streams_interleave() {
    for cap in DECODED {
        many_unfinished_streams(cap);
    }
}

fn many_unfinished_streams(cap: usize) {
    // hundreds of streams open at once on one thread, fed in turns:
    // each keeps only its decoder state and the scan overlap between
    // pushes, the decode scratch is shared. Every stream must still
    // decode exactly its own bytes and find its own hit with the
    // original case, also when the hit spans two pushes' output.
    let pm = pm();
    let keep = pm.max_len() - 1;
    let encs = ["gzip", "deflate", "br", "zstd", ""];
    let mut st = Vec::new();
    for i in 0..300 {
        let mut p = page(6_000 + 37 * i);
        let at = 1_000 + 13 * i;
        p.splice(at..at, b"Svc.GAMMA.lan".iter().copied());
        let ce = encs[i % encs.len()];
        let data = match ce {
            "gzip" => gz(&p),
            "deflate" => zlib(&p),
            "br" => br(&p),
            "zstd" => zst(&p),
            _ => p.clone(),
        };
        let d = StreamDecoder::new(ce, cap).unwrap().with_overlap(keep);
        st.push((d, pm.stream(), data, 0usize, p, Vec::new(), None));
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
                *found = s.feed_at(&pm, b, at);
                found.is_none()
            });
            *pos += n;
            assert!(matches!(r, Progress::More | Progress::Stopped), "{i}");
        }
        round += 1;
    }
    for (i, (_, _, _, _, p, got, found)) in st.iter().enumerate() {
        assert_eq!(found.as_deref(), Some(&b"Svc.GAMMA.lan"[..]), "{i}");
        // the output up to the hit is exactly the stream's own page
        assert!(got.len() >= 1_000 + 13 * i + 13, "{i}: {}", got.len());
        assert!(p.starts_with(got), "{i}");
    }
}

#[test]
fn hit_split_between_two_pushes_keeps_its_case() {
    for cap in DECODED {
        hit_split_between_two_pushes(cap);
    }
}

fn hit_split_between_two_pushes(cap: usize) {
    // the overlap is exactly max_len - 1: a hit whose bytes come out of
    // two different pushes is found, reported in the original case
    let pm = pm();
    let keep = pm.max_len() - 1;
    let mut p = page(20_000);
    p.splice(12_345..12_345, b"svc.GaMmA.LAN".iter().copied());
    for (ce, data) in [("gzip", gz(&p)), ("deflate", zlib(&p)),
                       ("br", br(&p)), ("zstd", zst(&p))] {
        // find a raw cut whose first push ends inside the hit
        let mut hits = 0;
        for cut in (1..data.len()).step_by(3) {
            let mut d = StreamDecoder::new(ce, cap).unwrap()
                .with_overlap(keep);
            let mut s = pm.stream();
            let mut found = None;
            let mut first = 0;
            d.push(&data[..cut], &mut |b: &[u8], at: usize| {
                first += b.len() - at;
                found = s.feed_at(&pm, b, at);
                found.is_none()
            });
            if !(12_345 < first && first < 12_345 + 13) {
                continue;
            }
            assert!(found.is_none(), "{ce} {cut}: hit before it is complete");
            let mut second = 0;
            d.push(&data[cut..], &mut |b: &[u8], at: usize| {
                // only the overlap is carried over from the first push
                assert!(second > 0 || at == keep, "{ce}: overlap {at}");
                second += 1;
                found = s.feed_at(&pm, b, at);
                found.is_none()
            });
            assert_eq!(found.as_deref(), Some(&b"svc.GaMmA.LAN"[..]),
                       "{ce} cut {cut}");
            hits += 1;
        }
        assert!(hits > 0 || ce == "zstd", "{ce}: no cut inside the hit");
    }
}

#[test]
fn output_cap_ends_the_stream_early() {
    for cap in DECODED {
        output_cap_ends_the_stream(cap);
    }
}

fn output_cap_ends_the_stream(cap: usize) {
    let zeros = vec![0u8; 50 << 20];
    for (ce, data) in [("gzip", gz(&zeros)), ("zstd", zst(&zeros)),
                       ("br", br(&zeros[..4 << 20]))] {
        let mut d = StreamDecoder::new(ce, cap).unwrap();
        let mut got = 0usize;
        let mut fed = 0usize;
        let mut done = None;
        for piece in data.chunks(16) {
            fed += piece.len();
            if let Progress::Done(o) = d.push(piece, &mut |b: &[u8], at: usize| {
                got += b.len() - at;
                true
            }) {
                done = Some(o);
                break;
            }
        }
        assert_eq!(done, Some(Outcome::Ok), "{ce}");
        assert_eq!(got, cap, "{ce}");
        assert!(fed < data.len() || data.len() <= 16,
                "{ce}: stopped at {fed} of {}", data.len());
    }
    let p = page(cap + 100_000);
    assert_eq!(stream("", &p, cap, &[16_000]), (p[..cap].to_vec(),
                                                  Outcome::Ok));
}

#[test]
fn consumer_stop_and_corrupt_input() {
    let p = page(50_000);
    let data = gz(&p);
    let mut d = StreamDecoder::new("gzip", 1 << 20).unwrap();
    let mut calls = 0;
    assert_eq!(d.push(&data, &mut |_b: &[u8], _at: usize| {
        calls += 1;
        false
    }), Progress::Stopped);
    assert_eq!(calls, 1);

    assert_eq!(stream("gzip", b"not gzip at all", 1 << 20, &[3]),
               (Vec::new(), Outcome::Error));
    assert_eq!(stream("br", b"\xff\xff\xff\xffgarbage", 1 << 20, &[3]).1,
               Outcome::Error);
    assert_eq!(stream("gzip", b"", 1 << 20, &[3]),
               (Vec::new(), Outcome::Error));
    // corrupt mid-stream: what decoded so far, Partial
    let mut bad = gz(&noise(200_000));
    let n = bad.len();
    for b in &mut bad[n / 2..n / 2 + 64] {
        *b ^= 0x5a;
    }
    let (out, o) = stream("gzip", &bad, 1 << 20, &[4096]);
    assert_eq!(o, Outcome::Partial);
    assert!(!out.is_empty());
    // gzip trailer skipped unchecked: a wrong CRC still ends cleanly
    let mut bad = gz(&p);
    let n = bad.len();
    bad[n - 8] ^= 1;
    assert_eq!(stream("gzip", &bad, 1 << 20, &[4096]), (p.clone(), Outcome::Ok));
    // multi-member gzip
    let mut two = gz(b"first alpha ");
    two.extend(gz(b"second"));
    assert_eq!(stream("gzip", &two, 1 << 20, &[3]),
               (b"first alpha second".to_vec(), Outcome::Ok));
    assert!(StreamDecoder::new("gzip, compress", 10).is_err());
}

#[test]
fn gzip_optional_header_fields_in_small_pieces() {
    let p = page(5000);
    let mut e = flate2::GzBuilder::new()
        .filename("page.html").comment("a comment").extra(vec![7u8; 300])
        .write(Vec::new(), flate2::Compression::new(6));
    e.write_all(&p).unwrap();
    let full = e.finish().unwrap();
    // FHCRC: flag bit 1 plus two (unchecked) bytes after the header
    let hlen = 10 + 2 + 300 + "page.html".len() + 1 + "a comment".len() + 1;
    let mut hcrc = full.clone();
    hcrc[3] |= 0x02;
    hcrc.splice(hlen..hlen, [0xab, 0xcd]);
    for data in [&full, &hcrc] {
        for sizes in [&[1usize][..], &[2], &[3], &[7, 3, 1001]] {
            assert_eq!(stream("gzip", data, 1 << 20, sizes),
                       (p.clone(), Outcome::Ok), "{sizes:?}");
        }
    }
    // a header over 64 KiB is not a page: rejected
    let mut e = flate2::GzBuilder::new().extra(vec![1u8; 65_535])
        .write(Vec::new(), flate2::Compression::new(6));
    e.write_all(&p).unwrap();
    let huge = e.finish().unwrap();
    assert_eq!(stream("gzip", &huge, 1 << 20, &[4096]),
               (Vec::new(), Outcome::Error));
}

// ---------- response sink ----------

fn waf() -> (waf::MinWaf, Receiver<String>) {
    waf_tap(waf::TAP_MAX)
}

fn waf_tap(tap_max: usize) -> (waf::MinWaf, Receiver<String>) {
    waf_with(64 * 1024, tap_max)
}

/// `max_decoded`: --max-decoded; `tap_max`: --tap-max (independent)
fn waf_with(max_decoded: usize, tap_max: usize)
    -> (waf::MinWaf, Receiver<String>)
{
    let (tx, rx) = sync_channel(64);
    (waf::MinWaf::new(pm(), max_decoded, tap_max, "PHPSESSID".into(), tx),
     rx)
}

fn view(ce: Option<&str>, cl: Option<usize>) -> NotifyView {
    view_with(&ce.into_iter().collect::<Vec<_>>(), cl, None)
}

/// `ces`: one Content-Encoding header per entry; `body_len`: the
/// engine's top-level declared length
fn view_with(ces: &[&str], cl: Option<usize>, body_len: Option<u64>)
    -> NotifyView
{
    let mut p = Vec::new();
    enc_varint(&mut p, "http-response".len() as u64);
    p.extend_from_slice(b"http-response");
    enc_kv(&mut p, "status", &Value::Uint(500));
    enc_kv(&mut p, "method", &Value::Str("GET".into()));
    enc_kv(&mut p, "uri", &Value::Str("/p?x=1".into()));
    enc_kv(&mut p, "request-id", &Value::Str("rid-1".into()));
    let mut hdrs = vec![("content-type".to_string(),
                         Value::Str("text/html".into()))];
    for e in ces {
        hdrs.push(("content-encoding".into(), Value::Str((*e).into())));
    }
    if let Some(n) = cl {
        hdrs.push(("content-length".into(), Value::Str(n.to_string())));
    }
    enc_kv(&mut p, "headers", &Value::Kvl(hdrs));
    enc_kv(&mut p, "req-headers", &Value::Kvl(vec![
        ("host".into(), Value::Str("shop.example.test".into()))]));
    if let Some(n) = body_len {
        enc_kv(&mut p, "body-len", &Value::Uint(n));
    }
    NotifyView::parse(&p, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY).unwrap()
}

/// drive a sink like the SDK: chunks, then finish unless it stopped.
/// Returns how many chunks were consumed and whether it stopped.
fn drive(w: &waf::MinWaf, v: &NotifyView, body: &[u8], size: usize,
         truncated: bool) -> (usize, bool) {
    let mut s = w.body_sink(v).expect("response sink");
    let mut n = 0;
    for c in body.chunks(size) {
        n += 1;
        if s.chunk(c) == Flow::Stop {
            return (n, true);
        }
    }
    s.finish(truncated);
    (n, false)
}

fn event(rx: &Receiver<String>) -> serde_json::Value {
    serde_json::from_str(&rx.try_recv().expect("event")).unwrap()
}

#[test]
fn sink_only_for_responses() {
    let (w, _rx) = waf();
    let mut p = Vec::new();
    enc_varint(&mut p, "http-request".len() as u64);
    p.extend_from_slice(b"http-request");
    let v = NotifyView::parse(&p, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY)
        .unwrap();
    assert!(w.body_sink(&v).is_none());
}

#[test]
fn sink_hit_stops_at_once_with_the_event() {
    for dec in DECODED {
        sink_hit_stops_at_once_with_the_event_at(dec);
    }
}

fn sink_hit_stops_at_once_with_the_event_at(dec: usize) {
    let (w, rx) = waf_with(dec, waf::TAP_MAX);
    let mut body = b"<pre>".repeat(3000);
    body.extend_from_slice(b"db1.Alpha.lan");
    body.extend(b"z".repeat(40_000));
    // identity, split so the pattern straddles chunks
    let (n, stopped) = drive(&w, &view(None, Some(body.len())), &body,
                             15_004, false);
    assert!(stopped);
    assert_eq!(n, 2, "stops in the chunk that completes the match");
    let e = event(&rx);
    assert_eq!(e["rule"], 951101);
    assert_eq!(e["matched"], "Alpha.lan");
    assert_eq!(e["host"], "shop.example.test");
    assert_eq!(e["uri"], "/p?x=1");
    assert_eq!(e["method"], "GET");
    assert_eq!(e["status"], 500);
    assert_eq!(e["request_id"], "rid-1");
    assert_eq!(e["ct"], "text/html");
    assert_eq!(e["encoding"], "");
    assert_eq!(e["truncated"], false);
    let c = w.counters();
    assert_eq!((c.responses, c.hits_r1, c.truncated), (1, 1, 0));

    // gzip, fed in odd sizes; Content-Length past the tap cap means the
    // engine would have cut the body: reported truncated
    let mut big = body.clone();
    big.extend(noise(200_000));
    let data = gz(&big);
    assert!(data.len() > 64 * 1024);
    let (_, stopped) = drive(&w, &view(Some("gzip"), Some(data.len())),
                             &data, 333, false);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(e["matched"], "Alpha.lan");
    assert_eq!(e["encoding"], "gzip");
    assert_eq!(e["truncated"], true);
    // the engine's body-len wins over a (filterable) Content-Length
    drive(&w, &view_with(&["gzip"], None, Some(data.len() as u64)), &data,
          333, false);
    assert_eq!(event(&rx)["truncated"], true);
    drive(&w, &view_with(&["gzip"], Some(1 << 20), Some(100)), &data, 333,
          false);
    assert_eq!(event(&rx)["truncated"], false);
}

#[test]
fn sink_truncated_without_a_declared_length() {
    // no body-len, no Content-Length: truncated means "the tap cap was
    // already reached" when the hit stops the sink
    let (w, rx) = waf_tap(1000);
    let mut early = b"x alpha.lan ".to_vec();
    early.extend(vec![b'z'; 3000]);
    drive(&w, &view(None, None), &early, 500, false);
    assert_eq!(event(&rx)["truncated"], false);
    let mut late = vec![b'z'; 1200];
    late.extend_from_slice(b" alpha.lan");
    drive(&w, &view(None, None), &late, 500, false);
    assert_eq!(event(&rx)["truncated"], true);
    assert_eq!(w.counters().truncated, 1);
}

#[test]
fn sink_sniffs_a_body_without_content_encoding() {
    for dec in DECODED {
        sink_sniffs_a_body_without_content_encoding_at(dec);
    }
}

fn sink_sniffs_a_body_without_content_encoding_at(dec: usize) {
    // xngin_header_include may filter Content-Encoding out of the NOTIFY
    let (w, rx) = waf_with(dec, waf::TAP_MAX);
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"beta.lan".iter().copied());
    for (data, enc) in [(gz(&p), "gzip"), (zst(&p), "zstd")] {
        let (_, stopped) = drive(&w, &view(None, None), &data, 4096, false);
        assert!(stopped, "{enc}");
        let e = event(&rx);
        assert_eq!(e["matched"], "beta.lan", "{enc}");
        assert_eq!(e["encoding"], enc);
    }
    // identity stays identity
    drive(&w, &view(None, None), &p, 4096, false);
    assert_eq!(event(&rx)["encoding"], "");
    // a declared encoding is never second-guessed
    drive(&w, &view(Some("br"), None), &br(&p), 4096, false);
    assert_eq!(event(&rx)["encoding"], "br");
    let c = w.counters();
    assert_eq!((c.sniffed, c.no_encoding, c.hits_r1), (2, 3, 4));
}

#[test]
fn sink_sniffs_a_magic_split_across_frames() {
    for dec in DECODED {
        sink_sniffs_a_magic_split_across_frames_at(dec);
    }
}

fn sink_sniffs_a_magic_split_across_frames_at(dec: usize) {
    let (w, rx) = waf_with(dec, waf::TAP_MAX);
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"beta.lan".iter().copied());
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
            let stopped = data[pos..].chunks(4096)
                .any(|c| s.chunk(c) == Flow::Stop);
            assert!(stopped, "{enc} {first:?}");
            let e = event(&rx);
            assert_eq!(e["matched"], "beta.lan", "{enc} {first:?}");
            assert_eq!(e["encoding"], enc, "{enc} {first:?}");
            n += 1;
        }
    }
    let c = w.counters();
    assert_eq!((c.sniffed, c.hits_r1, c.decode_error), (n, n, 0));
    // a body that ends inside a magic prefix is identity
    for body in [&b"\x1f"[..], b"\x1f\x8b", b"\x28\xb5\x2f"] {
        let (_, stopped) = drive(&w, &view(None, None), body, 1, false);
        assert!(!stopped);
    }
    // a non-magic first byte decides at once
    let (k, stopped) = drive(&w, &view(None, None), b"zbeta.lan", 1, false);
    assert!(stopped && k == 9);
    assert_eq!(event(&rx)["encoding"], "");
    let c = w.counters();
    assert_eq!((c.sniffed, c.responses, c.decode_error, c.unsupported),
               (n, n + 4, 0, 0));
}

#[test]
fn sink_hit_before_a_corrupt_block_is_found_in_any_split() {
    for dec in DECODED {
        sink_hit_before_a_corrupt_block_is_found_in_any_split_at(dec);
    }
}

fn sink_hit_before_a_corrupt_block_is_found_in_any_split_at(dec: usize) {
    // a valid block holding the pattern, then a corrupt one: what was
    // decoded before the failure is scanned, in one BODY frame or many
    let (w, rx) = waf_with(dec, waf::TAP_MAX);
    let mut p = page(6_000);
    p.splice(5_000..5_000, b"beta.lan".iter().copied());
    let mut n = 0;
    for (ce, enc) in [("gzip", "gzip"), ("deflate", "zlib"),
                      ("deflate", "deflate"), ("br", "br"),
                      ("zstd", "zstd")] {
        let data = valid_then_corrupt(enc, &p);
        for size in [data.len(), data.len() - 1, 1000, 7, 1] {
            let (_, stopped) = drive(&w, &view(Some(ce), None), &data, size,
                                     false);
            assert!(stopped, "{enc} {size}");
            assert_eq!(event(&rx)["matched"], "beta.lan", "{enc} {size}");
            n += 1;
        }
    }
    let c = w.counters();
    assert_eq!((c.hits_r1, c.decode_error, c.decode_partial), (n, 0, 0));
    // no pattern: the stream ends Partial
    let data = valid_then_corrupt("deflate", &page(6_000));
    let (_, stopped) = drive(&w, &view(Some("deflate"), None), &data,
                             data.len(), false);
    assert!(stopped);
    assert_eq!(w.counters().decode_partial, 1);
}

#[test]
fn sink_refuses_more_than_one_coding() {
    // one coding at most: a stacked Content-Encoding (one list or
    // repeated header lines, joined) is unsupported, never scanned —
    // the body is plain text with a hit an identity scan would report
    let mut p = page(20_000);
    p.splice(9_000..9_000, b"beta.lan".iter().copied());
    let many = vec!["gzip"; 200];
    let cases: [&[&str]; 5] = [&["gzip, br"], &["br, gzip"], &["gzip", "br"],
                               &["identity", "zstd", "gzip"], &many];
    for ces in cases {
        let (w, rx) = waf();
        let (_, stopped) = drive(&w, &view_with(ces, None, None), &p, 4096,
                                 false);
        assert!(stopped, "{:?}", &ces[..ces.len().min(3)]);
        assert!(rx.try_recv().is_err(), "scanned {:?}", &ces[..1]);
        let c = w.counters();
        assert_eq!((c.unsupported, c.responses, c.hits_r1, c.decode_error,
                    c.decode_partial), (1, 1, 0, 0, 0), "{:?}", &ces[..1]);
    }
    // identity tokens next to one coding are ignored
    let (w, rx) = waf();
    let (_, stopped) = drive(&w, &view_with(&["identity", "gzip"], None,
                                            None),
                             &gz(&p), 4096, false);
    assert!(stopped);
    assert_eq!(event(&rx)["matched"], "beta.lan");
    assert_eq!(w.counters().unsupported, 0);
}

#[test]
fn sink_clean_page_finishes_with_counters() {
    for dec in DECODED {
        sink_clean_page_finishes_with_counters_at(dec);
    }
}

fn sink_clean_page_finishes_with_counters_at(dec: usize) {
    let (w, rx) = waf_with(dec, waf::TAP_MAX);
    let p = page(32 * 1024);
    for (ce, data) in [(None, p.clone()), (Some("gzip"), gz(&p)),
                       (Some("br"), br(&p)), (Some("zstd"), zst(&p))] {
        let (_, stopped) = drive(&w, &view(ce, None), &data, 16 * 1024 - 32,
                                 false);
        assert!(!stopped, "{ce:?}");
    }
    assert!(rx.try_recv().is_err());
    // truncated tap of a compressed body: partial decode, flag counted
    let data = gz(&noise(300_000));
    drive(&w, &view(Some("gzip"), None), &data[..20_000], 16 * 1024 - 32,
          true);
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.decode_partial, c.hits_r1),
               (5, 1, 1, 0));
    // corrupt and unsupported
    drive(&w, &view(Some("gzip"), None), b"not gzip at all", 4, false);
    let (n, stopped) = drive(&w, &view(Some("compress"), None), b"xxxx", 2,
                             false);
    assert!(stopped && n == 1);
    let c = w.counters();
    assert_eq!((c.responses, c.decode_error, c.unsupported), (7, 1, 1));
}

#[test]
fn sink_hit_in_the_last_chunk_and_empty_body() {
    let (w, rx) = waf();
    // the match completes in the final chunk: still a Stop
    let body = b"aaaa beta.lan";
    let (_, stopped) = drive(&w, &view(None, None), body, 5, true);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(e["matched"], "beta.lan");
    // a Stop never sees the LAST frame's TRUNCATED flag: guessed from
    // the length seen (< tap cap)
    assert_eq!(e["truncated"], false);
    // empty body: finish only, nothing to find or decode
    drive(&w, &view(None, None), b"", 5, false);
    drive(&w, &view(Some("compress"), None), b"", 5, false);
    drive(&w, &view(Some("gzip"), None), b"", 5, true);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.unsupported, c.decode_error, c.truncated),
               (4, 0, 0, 1));
}

#[test]
fn sink_decoded_cap_stops_scanning() {
    let (w, rx) = waf();
    // the hit sits past the 64 KiB decoded cap: never reported, and the
    // sink stops once the cap is reached
    let mut p = vec![b'q'; 70 * 1024];
    p.extend_from_slice(b" alpha.lan ");
    let data = gz(&p);
    let (_, stopped) = drive(&w, &view(Some("gzip"), None), &data, 100,
                             false);
    assert!(stopped);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.decode_partial, c.hits_r1), (1, 0, 0));
}

/// Feed a raw tap to a sink in engine-sized BODY frames; at the end of
/// the tap, finish with the TRUNCATED flag. (frames fed, stopped)
fn drive_tap(w: &waf::MinWaf, v: &NotifyView, tap: &[u8]) -> (usize, bool) {
    drive(w, v, tap, 16 * 1024 - 32, true)
}

#[test]
fn sink_small_raw_tap_inflates_past_the_default_window() {
    // the raw tap (xngin_res_body_max 64k: compressed bytes) inflates to
    // ~500 KiB: a hit at 300 KiB decoded is found with --max-decoded
    // 1 MiB and lies past the cap at 64 KiB
    let tap = 64 * 1024;
    let mut p = page(4 << 20);
    p.splice(300_000..300_000, b"svc.Gamma.lan".iter().copied());
    let data = gz(&p);
    let raw = &data[..tap];
    let (inflated, o) = stream("gzip", raw, 8 << 20, &[tap]);
    assert_eq!(o, Outcome::Partial);
    assert!(inflated.len() > 400_000 && inflated.len() < 1 << 20,
            "{}", inflated.len());
    let v = view(Some("gzip"), Some(data.len()));

    let (w, rx) = waf_with(1 << 20, tap);
    let (_, stopped) = drive_tap(&w, &v, raw);
    assert!(stopped);
    let e = event(&rx);
    assert_eq!(e["matched"], "svc.Gamma.lan");
    assert_eq!(e["truncated"], true);
    let c = w.counters();
    assert_eq!((c.responses, c.hits_r1, c.decode_partial, c.decode_error),
               (1, 1, 0, 0));

    let (w, rx) = waf_with(64 * 1024, tap);
    let (n, stopped) = drive_tap(&w, &v, raw);
    assert!(stopped && n < raw.len() / (16 * 1024 - 32), "{n}");
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.hits_r1, c.decode_partial, c.decode_error),
               (1, 0, 0, 0));

    // no hit at 1 MiB: the whole tap is decoded, cut mid-stream
    let clean = gz(&page(4 << 20));
    let (w, rx) = waf_with(1 << 20, tap);
    let (_, stopped) = drive_tap(&w, &v, &clean[..tap]);
    assert!(!stopped);
    assert!(rx.try_recv().is_err());
    let c = w.counters();
    assert_eq!((c.responses, c.truncated, c.decode_partial), (1, 1, 1));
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
    for dec in [64 * 1024, 1 << 20] {
        assert_eq!(stream("gzip", raw, dec, &[16 * 1024 - 32]),
                   (p[..dec].to_vec(), Outcome::Ok), "{dec}");
        let (w, rx) = waf_with(dec, tap);
        let (n, stopped) = drive_tap(&w, &view(Some("gzip"), Some(data.len())),
                                     raw);
        assert!(stopped && n < frames, "{dec}: {n} of {frames} frames");
        assert!(rx.try_recv().is_err());
        let c = w.counters();
        assert_eq!((c.responses, c.truncated, c.decode_partial,
                    c.decode_error), (1, 1, 0, 0), "{dec}");
    }
}

#[tokio::test]
async fn whole_buffer_handle_path_unchanged() {
    let (w, rx) = waf();
    let mut r = xngin_rs::Request { msg: "http-response".into(),
                                    body: b"x beta.lan".to_vec(),
                                    body_truncated: true,
                                    ..Default::default() };
    r.headers.insert("content-type".into(), vec!["text/html".into()]);
    assert_eq!(w.handle(&r).await.action, "allow");
    let e = event(&rx);
    assert_eq!(e["truncated"], true);
}
