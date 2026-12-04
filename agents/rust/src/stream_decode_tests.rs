//! `StreamDecoder` unit tests: whole and split bodies in every coding,
//! the output cap, the strictness rules it shares with `decode_body`
//! (trailing bytes, truncation, corrupt input, unknown and stacked
//! codings, empty bodies, gzip members and checksums, the zstd window)
//! and parity with `decode_body` / `decode_prefix` on the same inputs.

use std::io::Write;

use crate::decode::{
    coding, decode_body, decode_prefix, CodingError, DecodeError, Encoding, Out, Outcome, Progress,
    StreamDecoder, DEFAULT_OVERLAP, MAX_OVERLAP,
};
use crate::decode_tests::{
    br, br_large_window, gz, gz_flags, raw_deflate, zlib, zlib_looking_raw, zst, zst_legacy,
    zst_single_segment, zst_window,
};
use crate::stream_decode::{
    clear_pools, pooled_scratch, pooled_zstd, DECODE_STEP, SCRATCH_POOL_BOUND, TRIAL_IN_MAX,
    TRIAL_STEP, ZSTD_POOL_MAX_BYTES,
};

// a decoder can move to another thread between pushes
const _: fn() = || {
    fn send<T: Send>() {}
    send::<StreamDecoder>();
};

// ---- test encoders (the plain ones are shared with decode_tests) ----

/// `p` encoded and flushed to a byte boundary (deflate sync flush, a
/// brotli flush, a zstd block end), then a block header of a reserved
/// type: valid output first, then a hard failure.
fn valid_then_corrupt(enc: &str, p: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    let lvl = Compression::new(6);
    let mut v = match enc {
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), lvl);
            e.write_all(p).unwrap();
            e.flush().unwrap();
            e.get_ref().clone()
        }
        "zlib" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), lvl);
            e.write_all(p).unwrap();
            e.flush().unwrap();
            e.get_ref().clone()
        }
        "deflate" => {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), lvl);
            e.write_all(p).unwrap();
            e.flush().unwrap();
            e.get_ref().clone()
        }
        "br" => {
            let mut w = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            w.write_all(p).unwrap();
            w.flush().unwrap();
            w.get_ref().clone()
        }
        "zstd" => {
            let mut e = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
            e.write_all(p).unwrap();
            e.flush().unwrap();
            e.get_ref().clone()
        }
        _ => unreachable!(),
    };
    v.extend_from_slice(match enc {
        // BFINAL 0, BTYPE 11
        "gzip" | "zlib" | "deflate" => &[0x06][..],
        // ISLAST 0, MNIBBLES 11 (metadata), reserved bit set
        "br" => &[0x0e],
        // block type 3 (reserved)
        _ => &[0x06, 0x00, 0x00],
    });
    v
}

/// `p` in every form a decoder takes: identity, each coding, and both
/// deflate framings (zlib and raw).
fn encodings(p: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("identity", p.to_vec()),
        ("gzip", gz(p)),
        ("deflate", zlib(p)),
        ("deflate", raw_deflate(p)),
        ("br", br(p)),
        ("zstd", zst(p)),
    ]
}

/// [`encodings`] without identity.
fn coded(p: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    encodings(p).into_iter().skip(1).collect()
}

/// A 16 MiB-window zstd frame (long-distance mode) of `p`.
fn zst_big_window(p: &[u8]) -> Vec<u8> {
    use zstd::stream::raw::{CParameter, Operation};
    let mut c = zstd::stream::raw::Encoder::new(3).unwrap();
    c.set_parameter(CParameter::WindowLog(24)).unwrap();
    c.set_parameter(CParameter::EnableLongDistanceMatching(true))
        .unwrap();
    let mut big = vec![0u8; p.len() + 1024];
    let mut inb = zstd::stream::raw::InBuffer::around(p);
    let mut outb = zstd::stream::raw::OutBuffer::around(&mut big[..]);
    c.run(&mut inb, &mut outb).unwrap();
    c.finish(&mut outb, true).unwrap();
    let n = outb.pos();
    big.truncate(n);
    big
}

/// A "deflate" body both readings take to its end: `78 01` passes the
/// zlib header check; read raw, it is a 2049-byte stored block, then
/// `raw_tail` (raw deflate blocks); read as zlib, a 63486-byte stored
/// block still open at the end. Raw output: `01 08`, 2047 filler bytes,
/// then what `raw_tail` decodes to.
fn trial_polyglot(raw_tail: &[u8]) -> Vec<u8> {
    let mut v = vec![0x78, 0x01, 0x08, 0xfe, 0xf7, 0x01, 0x08];
    v.extend_from_slice(&[b'f'; 2047]);
    v.extend_from_slice(raw_tail);
    assert!(v.len() < 7 + 63486, "zlib reading stays open");
    v
}

fn polyglot_raw_out(tail_plain: &[u8]) -> Vec<u8> {
    let mut w = vec![0x01, 0x08];
    w.extend_from_slice(&[b'f'; 2047]);
    w.extend_from_slice(tail_plain);
    w
}

fn adler32(d: &[u8]) -> [u8; 4] {
    let (mut a, mut b) = (1u32, 0u32);
    for &c in d {
        a = (a + u32::from(c)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16 | a).to_be_bytes()
}

/// A "deflate" body whose zlib reading ends clean at byte 1801 with
/// input after it, and whose raw reading goes on to a clean end. zlib:
/// `78 01`, a final 1790-byte stored block, its Adler-32. Raw: a
/// 63745-byte stored block from byte 5 (zlib's LEN is raw's NLEN), then
/// a final empty block.
fn zlib_ends_early() -> Vec<u8> {
    let mut v = vec![0x78, 0x01, 0xf9, 0xfe, 0x06, 0x01, 0xf9];
    let data = text(1790);
    v.extend_from_slice(&data);
    v.extend_from_slice(&adler32(&data));
    assert_eq!(v.len(), 1801);
    let mut z = flate2::read::ZlibDecoder::new(&v[..]);
    let mut zout = Vec::new();
    std::io::Read::read_to_end(&mut z, &mut zout).unwrap();
    assert!(zout == data, "valid zlib");
    v.resize(5 + 63745, b'f');
    v.extend_from_slice(b"\x03\x00");
    v
}

// ---- inputs ----

/// About 150 KiB of HTML-ish rows.
fn long_page() -> Vec<u8> {
    let mut v = Vec::new();
    for i in 0..4000 {
        v.extend_from_slice(format!("<p>row {i} host-{i}.example.com</p>\n").as_bytes());
    }
    v
}

/// `n` bytes of text that compresses about 4:1.
fn text(n: usize) -> Vec<u8> {
    let mut x: u64 = 7;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) as usize % 31]
        })
        .collect()
}

/// A sample small enough to cut at every byte.
fn small() -> Vec<u8> {
    long_page()[..2000].to_vec()
}

const CAP: usize = 64 * 1024;
/// A cap of several decoder steps, past most bodies here.
const BIG_CAP: usize = 1 << 20;
/// Decoded caps every cap-dependent case runs with: 64 KiB and 1 MiB
/// (several decoder steps per push).
const CAPS: [usize; 2] = [CAP, BIG_CAP];

// ---- drivers ----

/// Push `input` cut at `cuts` (sorted, at most `input.len()`), then
/// finish, unless a push ended the decoder.
fn feed(d: &mut StreamDecoder, input: &[u8], cuts: &[usize], on: &mut Out) -> Outcome {
    let mut from = 0;
    for &c in cuts.iter().chain([&input.len()]) {
        match d.push(&input[from..c], on) {
            Progress::More => {}
            Progress::Done(o) => return o,
            Progress::Stopped => panic!("the consumer never stops"),
        }
        from = c;
    }
    d.finish(on)
}

/// A consumer that appends the new bytes of each piece to `out`.
fn collect(out: &mut Vec<u8>) -> impl FnMut(&[u8], usize) -> bool + '_ {
    |b, at| {
        out.extend_from_slice(&b[at..]);
        true
    }
}

/// Decode `input` cut at `cuts`: the decoded output and the outcome.
fn decode_split(ce: &str, input: &[u8], cuts: &[usize], cap: usize) -> (Vec<u8>, Outcome) {
    let mut d = StreamDecoder::new(ce, cap).expect("supported coding");
    let mut out = Vec::new();
    let o = feed(&mut d, input, cuts, &mut collect(&mut out));
    (out, o)
}

/// One push of the whole input, then finish.
fn decode(ce: &str, input: &[u8], cap: usize) -> (Vec<u8>, Outcome) {
    decode_split(ce, input, &[], cap)
}

/// The decoded output is `plain` up to the cap; the outcome is
/// `Capped` when the cap cut it, `Ok` when all of it fits.
fn check(ce: &str, (out, o): (Vec<u8>, Outcome), cap: usize, plain: &[u8]) {
    let n = cap.min(plain.len());
    assert!(
        out == plain[..n],
        "{ce} cap {cap}: {} of {n} bytes",
        out.len()
    );
    let want = if plain.len() > cap {
        Outcome::Capped
    } else {
        Outcome::Ok
    };
    assert_eq!(o, want, "{ce} cap {cap}, {} plain bytes", plain.len());
}

/// [`check`] of one whole-body push.
fn whole(ce: &str, input: &[u8], cap: usize, plain: &[u8]) {
    check(ce, decode(ce, input, cap), cap, plain);
}

/// What `decode_body` and `decode_prefix` say about `wire`, in
/// `StreamDecoder` terms: the decoded bytes with `Ok`, the first `cap`
/// bytes with `Capped`, or None for an undecodable body. The two agree
/// with each other.
fn reference(ce: &str, wire: &[u8], cap: usize) -> Option<(Vec<u8>, Outcome)> {
    match (
        decode_prefix(Some(ce), wire, cap),
        decode_body(Some(ce), wire, cap),
    ) {
        (Ok((v, false)), Ok(b)) => {
            assert!(v == b, "{ce}: decode_prefix and decode_body differ");
            Some((v, Outcome::Ok))
        }
        (Ok((v, true)), Err(DecodeError::OverCap { cap: c })) => {
            assert_eq!(c, cap, "{ce}");
            Some((v, Outcome::Capped))
        }
        (Err(DecodeError::Undecodable(_)), Err(DecodeError::Undecodable(_))) => None,
        (p, b) => panic!(
            "{ce}: decode_prefix {:?}, decode_body {:?}",
            p.map(|(v, t)| (v.len(), t)),
            b.map(|v| v.len())
        ),
    }
}

/// The outcome agrees with the output: an `Error` decoded nothing, a
/// `Partial` something, a `Capped` exactly the cap; a coded body never
/// goes past the cap.
fn sane(ce: &str, out: &[u8], o: Outcome, cap: usize, what: &str) {
    match o {
        Outcome::Error => assert!(out.is_empty(), "{what}: Error after {} bytes", out.len()),
        Outcome::Partial => assert!(!out.is_empty(), "{what}: Partial with no output"),
        Outcome::Capped => assert_eq!(out.len(), cap, "{what}: Capped"),
        Outcome::Ok => {}
    }
    // a coded body: identity output is not capped
    if !matches!(coding(ce), Ok(None)) {
        assert!(out.len() <= cap, "{what}: {} bytes over cap", out.len());
    }
}

/// `StreamDecoder` agrees with `decode_body` on `wire` cut at `cuts`:
/// the same bytes with `Ok` or `Capped`, and `Partial` or `Error` (or
/// a refused coding) where `decode_body` finds the body undecodable.
fn parity(ce: &str, wire: &[u8], cuts: &[usize], cap: usize) {
    let what = format!(
        "{ce:?} cap {cap}, {} wire bytes, cuts {:?}",
        wire.len(),
        &cuts[..cuts.len().min(4)]
    );
    let want = reference(ce, wire, cap);
    if let Err(e) = StreamDecoder::new(ce, cap) {
        assert!(want.is_none(), "{what}: refused ({e}), decode_body decodes");
        return;
    }
    let (out, o) = decode_split(ce, wire, cuts, cap);
    sane(ce, &out, o, cap, &what);
    match want {
        Some((v, w)) => {
            assert_eq!(o, w, "{what}");
            assert!(out == v, "{what}: {} of {} bytes", out.len(), v.len());
        }
        None => assert!(
            matches!(o, Outcome::Partial | Outcome::Error),
            "{what}: {o:?} after {} bytes, decode_body: undecodable",
            out.len()
        ),
    }
}

/// [`parity`] for a corrupt body whose valid output passes `cap`:
/// `decode_body` may call it OverCap or undecodable (see
/// `DecodeError::OverCap`; whole-body brotli decodes the valid part and
/// the corrupt meta-block in one call and reports the failure), so
/// `Capped` with the first `cap` bytes also agrees with undecodable.
fn parity_past_cap(ce: &str, wire: &[u8], cuts: &[usize], cap: usize) {
    let (out, o) = decode_split(ce, wire, cuts, cap);
    sane(ce, &out, o, cap, ce);
    agrees(ce, wire, cap, &out, o, ce);
}

/// The parity rule for corrupt bodies, as in [`parity_past_cap`]: an
/// `Ok` on either side is an `Ok` on both, with the same bytes. Where
/// `decode_body` says OverCap, the stream is `Capped` with the same
/// bytes, except that `br` may fail first with a prefix of them (see
/// [`kept_before_failure`]). A corrupt body past the cap may be
/// `Capped` here and undecodable in `decode_body`.
fn agrees(ce: &str, wire: &[u8], cap: usize, out: &[u8], o: Outcome, what: &str) {
    match (reference(ce, wire, cap), o) {
        (Some((v, w)), _) if w == Outcome::Ok || o == Outcome::Ok => {
            assert_eq!((o, w), (Outcome::Ok, Outcome::Ok), "{what}");
            assert!(out == v, "{what}: output differs");
        }
        (None, Outcome::Ok) => panic!("{what}: Ok, decode_body: undecodable"),
        (Some((v, _)), Outcome::Capped) => assert!(out == v, "{what}: capped output differs"),
        (Some((v, _)), _) => {
            assert_eq!(ce, "br", "{what}: {o:?}, decode_body: OverCap");
            assert!(v.starts_with(out), "{what}: not a prefix");
        }
        (None, _) => {}
    }
}

// ---- codings ----

#[test]
fn encoding_names_the_coding() {
    let cases = [
        ("gzip", Some(Encoding::Gzip)),
        ("x-gzip", Some(Encoding::Gzip)),
        ("GZip", Some(Encoding::Gzip)),
        (" br ", Some(Encoding::Br)),
        ("Deflate", Some(Encoding::Deflate)),
        ("zstd", Some(Encoding::Zstd)),
        ("identity", None),
        ("Identity", None),
        ("", None),
    ];
    for (ce, want) in cases {
        let d = StreamDecoder::new(ce, CAP).expect(ce);
        assert_eq!(d.encoding(), want, "{ce:?}");
    }
    for (e, name) in [
        (Encoding::Gzip, "gzip"),
        (Encoding::Deflate, "deflate"),
        (Encoding::Br, "br"),
        (Encoding::Zstd, "zstd"),
    ] {
        assert_eq!(e.name(), name);
    }
}

#[test]
fn unknown_coding_is_refused() {
    for (ce, name) in [
        ("compress", "compress"),
        ("Compress", "compress"),
        (" br2 ", "br2"),
        ("X-Foo", "x-foo"),
    ] {
        let e = StreamDecoder::new(ce, CAP).err();
        assert_eq!(e, Some(CodingError::Unknown(name.into())), "{ce:?}");
        parity(ce, &gz(b"body"), &[], CAP);
    }
    let e = CodingError::Unknown("compress".into());
    assert_eq!(e.to_string(), "unknown coding: compress");
    let _: &dyn std::error::Error = &e;
    // content-codings are case-insensitive ASCII tokens: "gzİp"
    // (U+0130, which Unicode lowercases to "i") is not gzip
    for ce in ["gzİp", "GZİP"] {
        assert!(
            matches!(
                StreamDecoder::new(ce, CAP).err(),
                Some(CodingError::Unknown(_))
            ),
            "{ce}"
        );
        parity(ce, &gz(b"body"), &[], CAP);
    }
}

#[test]
fn stacked_codings_are_refused() {
    // decode_body decodes exactly one token: any list is stacked, also
    // with identity in it, and so is a list naming an unknown coding
    let wire = gz(b"x");
    for ce in [
        "gzip, br",
        "br, gzip",
        "zstd,gzip",
        "gzip,gzip",
        "gzip, identity",
        "identity,gzip",
        " br , zstd",
        "gzip, compress",
        "identity, identity",
    ] {
        assert_eq!(
            StreamDecoder::new(ce, CAP).err(),
            Some(CodingError::Multiple),
            "{ce}"
        );
        parity(ce, &wire, &[], CAP);
        parity(ce, b"", &[], CAP);
    }
    // a long list is refused without building any decoder state
    let many = vec!["zstd"; 5000].join(",");
    assert_eq!(
        StreamDecoder::new(&many, CAP).err(),
        Some(CodingError::Multiple)
    );
    assert_eq!(CodingError::Multiple.to_string(), "more than one coding");
}

#[test]
fn identity_passes_through_whole() {
    // as in decode_prefix, the cap bounds decoding only: an identity
    // body goes through whole, whatever its size
    let p = long_page();
    for ce in ["identity", "Identity", " identity ", ""] {
        for cap in [0, 4, CAP, usize::MAX] {
            for cuts in [vec![], vec![1, 2], vec![10, 70_000]] {
                assert_eq!(
                    decode_split(ce, &p, &cuts, cap),
                    (p.clone(), Outcome::Ok),
                    "{ce:?} {cap}"
                );
                parity(ce, &p, &cuts, cap);
                // each piece as pushed, no earlier bytes in front
                let mut d = StreamDecoder::new(ce, cap).unwrap();
                let mut pieces = Vec::new();
                let o = feed(&mut d, &p, &cuts, &mut |b: &[u8], at: usize| {
                    assert_eq!(at, 0, "{ce:?}");
                    pieces.push(b.len());
                    true
                });
                assert_eq!(o, Outcome::Ok);
                let mut from = 0;
                let mut want = Vec::new();
                for &c in cuts.iter().chain([&p.len()]) {
                    if c > from {
                        want.push(c - from);
                    }
                    from = c;
                }
                assert_eq!(pieces, want, "{ce:?} {cuts:?}");
            }
            assert_eq!(decode(ce, b"", cap), (Vec::new(), Outcome::Ok));
        }
    }
}

// ---- whole and split bodies ----

#[test]
fn each_coding_round_trips_around_the_cap() {
    let p = long_page();
    let n = p.len();
    let caps = [0, 1, 100, n - 1, n, n + 1, CAP, BIG_CAP, usize::MAX];
    for (ce, data) in [
        ("gzip", gz(&p)),
        ("x-gzip", gz(&p)),
        ("GZIP", gz(&p)),
        ("deflate", zlib(&p)),
        ("deflate", raw_deflate(&p)),
        ("br", br(&p)),
        (" br ", br(&p)),
        ("zstd", zst(&p)),
    ] {
        for cap in caps {
            whole(ce, &data, cap, &p);
            parity(ce, &data, &[], cap);
        }
        for cap in CAPS {
            let cuts: Vec<usize> = (1..data.len()).step_by(1000).collect();
            check(ce, decode_split(ce, &data, &cuts, cap), cap, &p);
        }
    }
}

#[test]
fn every_chunk_boundary_on_a_small_sample() {
    // one cut at every position, then a push per byte: the same output
    // and outcome as one push, at a cap above and below the body
    let p = small();
    let n = p.len();
    for (ce, data) in encodings(&p) {
        for cap in [BIG_CAP, n, n - 1, 100] {
            for i in 0..=data.len() {
                parity(ce, &data, &[i], cap);
            }
            for i in (0..data.len()).step_by(7) {
                parity(ce, &data, &[i / 2, i], cap);
            }
            let every: Vec<usize> = (1..data.len()).collect();
            parity(ce, &data, &every, cap);
            if ce != "identity" {
                check(ce, decode_split(ce, &data, &every, cap), cap, &p);
            }
        }
    }
}

#[test]
fn empty_pushes_leave_the_decoder_waiting() {
    // an empty BODY frame is no input: many of them, before the first
    // byte, mid-stream and after the stream end, change nothing (zstd
    // fails a stream after 16 calls without progress)
    let p = long_page();
    for (ce, data) in encodings(&p) {
        let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap();
        let mut out = Vec::new();
        let mut on = collect(&mut out);
        let mid = data.len() / 2;
        for piece in [&data[..mid], &data[mid..], &[]] {
            for _ in 0..40 {
                assert_eq!(d.push(&[], &mut on), Progress::More, "{ce}");
            }
            assert_eq!(d.push(piece, &mut on), Progress::More, "{ce}");
        }
        assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce}");
        drop(on);
        assert!(out == p, "{ce}: {} of {} bytes", out.len(), p.len());
    }
}

// ---- empty bodies ----

#[test]
fn empty_body_decodes_to_nothing() {
    // HEAD, 204, 304 and empty upstream bodies keep Content-Encoding
    // with no body: no input at all is an empty body, as in decode_body
    for ce in ["gzip", "x-gzip", "deflate", "br", "zstd"] {
        for cap in [0, 1, CAP] {
            assert_eq!(decode(ce, b"", cap), (Vec::new(), Outcome::Ok), "{ce}");
            parity(ce, b"", &[], cap);
            // only empty pushes
            let mut d = StreamDecoder::new(ce, cap).unwrap();
            let mut calls = 0;
            let mut on = |_: &[u8], _: usize| {
                calls += 1;
                true
            };
            for _ in 0..20 {
                assert_eq!(d.push(&[], &mut on), Progress::More, "{ce}");
            }
            assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce}");
            assert_eq!(calls, 0, "{ce}");
        }
    }
}

#[test]
fn empty_coded_body_is_ok_at_any_cap() {
    // a coded stream of no bytes, e.g. gzip of nothing
    for (ce, data) in coded(b"") {
        for cap in [0, 1, CAP] {
            whole(ce, &data, cap, b"");
            parity(ce, &data, &[], cap);
            let every: Vec<usize> = (1..data.len()).collect();
            parity(ce, &data, &every, cap);
        }
    }
}

// ---- the output cap ----

#[test]
fn capped_only_when_output_is_cut() {
    // `Capped` means the body decodes to more than the cap; a body that
    // ends exactly at the cap is `Ok`, also when the end of the coding
    // (a gzip trailer, the last zstd block) comes in a later push
    let p = text(100_000);
    for n in [1usize, 5000, 100_000] {
        let plain = &p[..n];
        for (ce, data) in coded(plain) {
            for cap in [n - 1, n, n + 1] {
                whole(ce, &data, cap, plain);
                parity(ce, &data, &[], cap);
                if n <= 5000 {
                    let cuts: Vec<usize> = (1..data.len()).collect();
                    check(ce, decode_split(ce, &data, &cuts, cap), cap, plain);
                }
            }
        }
    }
}

#[test]
fn bomb_stops_at_the_cap() {
    let zeros = vec![0u8; 16 << 20];
    for (ce, data) in [
        ("gzip", gz(&zeros)),
        ("deflate", zlib(&zeros)),
        ("deflate", raw_deflate(&zeros)),
        ("zstd", zst(&zeros)),
        ("br", br(&zeros[..4 << 20])),
    ] {
        for cap in CAPS {
            let (out, o) = decode(ce, &data, cap);
            assert_eq!((out.len(), o), (cap, Outcome::Capped), "{ce} {cap}");
            assert!(out.iter().all(|&b| b == 0), "{ce}");
            // the push itself ends the stream at the cap
            let mut d = StreamDecoder::new(ce, cap).unwrap();
            assert_eq!(
                d.push(&data, &mut |_: &[u8], _| true),
                Progress::Done(Outcome::Capped),
                "{ce} {cap}"
            );
            parity(ce, &data, &[], cap);
        }
    }
}

#[test]
fn over_cap_before_trailing_bytes_is_capped() {
    // a body whose valid output passes the cap is Capped, as decode_body
    // says OverCap, also with a trailing byte after the stream
    let p = b"body";
    for (ce, mut data) in coded(p) {
        data.push(b'X');
        assert_eq!(
            decode(ce, &data, p.len() - 1),
            (p[..p.len() - 1].to_vec(), Outcome::Capped),
            "{ce}"
        );
        parity(ce, &data, &[], p.len() - 1);
    }
}

// ---- strictness: truncated, trailing, corrupt ----

#[test]
fn truncated_body_is_undecodable() {
    // a cut at any byte of a single stream is undecodable, as in
    // decode_body; what decoded before the cut is still passed on
    let p = small();
    for (ce, data) in coded(&p) {
        for n in 1..data.len() {
            parity(ce, &data[..n], &[], BIG_CAP);
            parity(ce, &data[..n], &[n / 2], BIG_CAP);
        }
    }
    // zstd only yields whole blocks (<= 128 KiB plain): use text that
    // compresses evenly so a third of the stream holds complete blocks
    let p = text(1_000_000);
    for (ce, data) in coded(&p) {
        let cut = &data[..data.len() / 3];
        let (out, o) = decode(ce, cut, BIG_CAP);
        assert_eq!(o, Outcome::Partial, "{ce}");
        assert!(out.len() > 1000, "{ce}: {}", out.len());
        assert!(out == p[..out.len()], "{ce}");
    }
    // a zlib body cut where its raw reading is still open and has
    // decoded nothing (a stored-block header), after the zlib reading
    // decoded a literal: the literal is passed on, Partial, whatever
    // the split. The fixed-Huffman block of
    // deflate_distance_too_far_back_is_undecodable ("aaaa").
    let data = b"\x78\x9c\x4b\x04\x02\x00\x03\xce\x01\x85";
    let mut seen = false;
    for n in 2..data.len() {
        let cut = &data[..n];
        let zr = zlib_reading(cut);
        assert!(zr == b"aaaa"[..zr.len()], "cut {n}");
        let want = if zr.is_empty() {
            Outcome::Error
        } else {
            Outcome::Partial
        };
        // the raw reading's stored header needs bytes 1..5
        seen |= n < 5 && !zr.is_empty();
        let every: Vec<usize> = (1..n).collect();
        for cuts in [vec![], vec![1], vec![n / 2], vec![n - 1], every] {
            let (out, o) = decode_split("deflate", cut, &cuts, CAP);
            assert_eq!(o, want, "cut {n}, cuts {cuts:?}");
            assert!(out == zr, "cut {n}, cuts {cuts:?}: {out:?}");
            parity("deflate", cut, &cuts, CAP);
        }
    }
    assert!(seen, "a cut with the raw reading open and zlib output");
}

#[test]
fn bytes_after_the_stream_end_are_undecodable() {
    // the client may act on bytes past the end of the coded stream that
    // were never decoded: the body is not seen whole, for every coding
    // and wherever the pieces are cut
    for p in [long_page(), b"short body".to_vec()] {
        for (ce, data) in coded(&p) {
            let n = data.len();
            for tail in [&[0u8; 8][..], b"x", b"\x1f\x8b", b"TRAILING-GARBAGE"] {
                let mut body = data.clone();
                body.extend_from_slice(tail);
                for cuts in [
                    vec![],
                    vec![n],
                    vec![n - 1, n + 1],
                    (1..body.len()).step_by(97).collect(),
                ] {
                    let (out, o) = decode_split(ce, &body, &cuts, BIG_CAP);
                    assert_eq!(
                        o,
                        Outcome::Partial,
                        "{ce} {tail:?} {:?}",
                        &cuts[..cuts.len().min(4)]
                    );
                    assert!(
                        out == p,
                        "{ce} {tail:?}: {} of {} bytes",
                        out.len(),
                        p.len()
                    );
                    parity(ce, &body, &cuts, BIG_CAP);
                }
            }
            // the stream alone ends clean
            assert_eq!(decode(ce, &data, BIG_CAP).1, Outcome::Ok, "{ce}");
        }
    }
    // after a stream of nothing: no output, an error
    for (ce, mut data) in coded(b"") {
        data.push(b'x');
        assert_eq!(decode(ce, &data, CAP), (Vec::new(), Outcome::Error), "{ce}");
        parity(ce, &data, &[], CAP);
    }
}

#[test]
fn corrupt_input_is_undecodable() {
    for ce in ["gzip", "deflate", "br", "zstd"] {
        for data in [&b"not a body at all"[..], b"\xff", b"\xff\xfe not a body"] {
            assert_eq!(
                decode(ce, data, CAP),
                (Vec::new(), Outcome::Error),
                "{ce} {data:?}"
            );
            parity(ce, data, &[], CAP);
        }
    }
}

/// The output of `p` followed by a corrupt part, at `cap`: all of `p`
/// up to the cap, `Capped` past it, `Partial` otherwise. For `br` a
/// failing push may pass on only a first part of what it decoded (the
/// brotli decoder holds output until it needs input): a prefix of that,
/// `Partial` or `Error` (or `Capped` at the cap), never `Ok`.
fn kept_before_failure(ce: &str, (out, o): (Vec<u8>, Outcome), p: &[u8], cap: usize, what: &str) {
    let n = p.len().min(cap);
    let want = if p.len() > cap {
        Outcome::Capped
    } else {
        Outcome::Partial
    };
    if ce != "br" {
        assert_eq!(o, want, "{what}");
        assert!(out == p[..n], "{what}: {} of {n} bytes", out.len());
        return;
    }
    assert!(p[..n].starts_with(&out), "{what}: not a prefix");
    match o {
        Outcome::Capped => assert_eq!((want, out.len()), (Outcome::Capped, n), "{what}"),
        Outcome::Partial => assert!(!out.is_empty(), "{what}"),
        Outcome::Error => assert!(out.is_empty(), "{what}"),
        Outcome::Ok => panic!("{what}: Ok"),
    }
}

#[test]
fn output_before_a_failure_is_kept_whatever_the_split() {
    // 6000 bytes, and 300 that code to less than one deflate trial step
    for n in [6000, 300] {
        output_before_a_failure_is_kept(&long_page()[..n]);
    }
}

/// Each coding of `p`, then a corrupt block, cut in many ways: the
/// output of `p` is passed on before the failure.
fn output_before_a_failure_is_kept(p: &[u8]) {
    for (ce, enc) in [
        ("gzip", "gzip"),
        ("deflate", "zlib"),
        ("deflate", "deflate"),
        ("br", "br"),
        ("zstd", "zstd"),
    ] {
        let data = valid_then_corrupt(enc, p);
        let n = data.len();
        let mut splits = vec![
            vec![],
            vec![n - 1],
            vec![n - 2],
            vec![n - 4],
            vec![n / 2],
            vec![1, 2, 3, n - 1],
        ];
        splits.push((1..n).step_by(97).collect());
        splits.push((1..n).collect());
        for cuts in &splits {
            for cap in CAPS {
                let what = format!(
                    "{enc} {} plain, cuts {:?}",
                    p.len(),
                    &cuts[..cuts.len().min(4)]
                );
                kept_before_failure(ce, decode_split(ce, &data, cuts, cap), p, cap, &what);
                parity(ce, &data, cuts, cap);
            }
        }
        // a push per byte: every brotli call that needs input passes on
        // what it decoded, so all of it goes out before the failure
        let every: Vec<usize> = (1..n).collect();
        assert_eq!(
            decode_split(ce, &data, &every, CAP),
            (p.to_vec(), Outcome::Partial),
            "{enc} {} plain",
            p.len()
        );
    }
}

#[test]
fn output_before_a_failure_is_kept_past_one_decode_step() {
    // several 64 KiB steps of valid output, then a corrupt block: all of
    // it is passed on at a 1 MiB cap, up to the cap at 64 KiB
    let p = text(300_000);
    for (ce, enc) in [
        ("gzip", "gzip"),
        ("deflate", "zlib"),
        ("deflate", "deflate"),
        ("br", "br"),
        ("zstd", "zstd"),
    ] {
        let data = valid_then_corrupt(enc, &p);
        let n = data.len();
        for cuts in [vec![], vec![n - 1], vec![n / 2], vec![4096, 70_000]] {
            for cap in [BIG_CAP, CAP] {
                let what = format!("{enc} {cuts:?} cap {cap}");
                kept_before_failure(ce, decode_split(ce, &data, &cuts, cap), &p, cap, &what);
            }
            parity(ce, &data, &cuts, BIG_CAP);
            parity_past_cap(ce, &data, &cuts, CAP);
        }
    }
}

// ---- gzip ----

#[test]
fn gzip_members_decode_as_one_body() {
    // each member starts on a fresh inflater, whatever the split
    let p = long_page();
    let (a, b) = p.split_at(50_000);
    let first = gz(a);
    let mut data = first.clone();
    data.extend_from_slice(&gz(b));
    let m = first.len();
    let mut splits = vec![vec![], vec![m], vec![m - 4], vec![m + 5]];
    splits.push((m - 10..m + 12).collect());
    for cuts in &splits {
        for cap in CAPS {
            check("gzip", decode_split("gzip", &data, cuts, cap), cap, &p);
            parity("gzip", &data, cuts, cap);
        }
    }
    // cut short inside the second member (its header, body or
    // trailer): undecodable, the first member's output passed on
    for n in (m + 1..m + 30).chain(data.len() - 12..data.len()) {
        parity("gzip", &data[..n], &[], BIG_CAP);
        parity("gzip", &data[..n], &[m], BIG_CAP);
    }
    // three small members, cut at every byte
    let mut data = gz(b"member one ");
    data.extend(gz(b""));
    data.extend(gz(b"member two"));
    let every: Vec<usize> = (1..data.len()).collect();
    check(
        "gzip",
        decode_split("gzip", &data, &every, CAP),
        CAP,
        b"member one member two",
    );
    for i in 0..=data.len() {
        parity("gzip", &data, &[i], CAP);
    }
}

#[test]
fn gzip_checksums_are_checked() {
    // a member whose CRC32 or ISIZE does not match its output is
    // corrupt, as decode_body finds it: the output before the trailer is
    // passed on, the outcome is Partial
    let p = long_page();
    let good = gz(&p);
    let n = good.len();
    for at in [n - 8, n - 5, n - 4, n - 1] {
        let mut data = good.clone();
        data[at] ^= 1;
        for cuts in [vec![], vec![n - 8], vec![at], (n - 12..n).collect()] {
            let (out, o) = decode_split("gzip", &data, &cuts, BIG_CAP);
            assert_eq!(o, Outcome::Partial, "byte {at} of {n}, cuts {cuts:?}");
            assert!(out == p, "byte {at}: {} of {} bytes", out.len(), p.len());
            parity("gzip", &data, &cuts, BIG_CAP);
        }
        // in the first of two members
        let mut two = data.clone();
        two.extend(gz(b"second"));
        parity("gzip", &two, &[], BIG_CAP);
        parity("gzip", &two, &[n], BIG_CAP);
    }
    // zlib's Adler-32
    let good = zlib(&p);
    let n = good.len();
    for at in [n - 4, n - 1] {
        let mut data = good.clone();
        data[at] ^= 1;
        for cuts in [vec![], vec![n - 4], (n - 8..n).collect()] {
            let (_, o) = decode_split("deflate", &data, &cuts, BIG_CAP);
            assert_ne!(o, Outcome::Ok, "byte {at}");
            parity("deflate", &data, &cuts, BIG_CAP);
        }
    }
    // a short zlib body: both trial readings fail in its one step (the
    // raw one at once, with no output), and the zlib reading's output
    // before the bad Adler-32 is passed on, Partial. Past a cap it
    // reaches only in the failing call it stays undecodable, as in
    // decode_body
    for p in [&b"hello, a short zlib body"[..], &long_page()[..3000]] {
        let good = zlib(p);
        let n = good.len();
        assert!(n < TRIAL_STEP, "one trial step");
        for at in [n - 4, n - 1] {
            let mut data = good.clone();
            data[at] ^= 1;
            let every: Vec<usize> = (1..n).collect();
            for cuts in [vec![], vec![2], vec![n - 4], every] {
                let what = format!("{} plain, byte {at}, cuts {}", p.len(), cuts.len());
                let got = decode_split("deflate", &data, &cuts, BIG_CAP);
                assert_eq!(got.1, Outcome::Partial, "{what}");
                assert!(got.0 == p, "{what}: {} bytes", got.0.len());
                for cap in [p.len() - 1, p.len(), p.len() + 1, BIG_CAP] {
                    parity("deflate", &data, &cuts, cap);
                }
                let at_cap = decode_split("deflate", &data, &cuts, p.len() - 1);
                assert_eq!(at_cap, (Vec::new(), Outcome::Error), "{what}");
            }
        }
    }
}

#[test]
fn gzip_header_fields_are_skipped() {
    let p = &long_page()[..20_000];
    let data = gz_flags(p, b"AB\x04\x00test", "index.html", "a comment");
    let every: Vec<usize> = (1..data.len()).collect();
    for cuts in [vec![], vec![5], vec![12], vec![20, 30], every] {
        for cap in CAPS {
            check("gzip", decode_split("gzip", &data, &cuts, cap), cap, p);
            parity("gzip", &data, &cuts, cap);
        }
    }
    // each field alone
    for data in [
        gz_flags(p, &[], "", ""),
        gz_flags(p, &[1; 300], "", ""),
        gz_flags(p, &[], "a.txt", ""),
        gz_flags(p, &[], "", "c"),
        gz_flags(p, &[], &"n".repeat(600), "c"),
        gz_flags(p, &[], "n", &"c".repeat(600)),
    ] {
        whole("gzip", &data, CAP, p);
        parity("gzip", &data, &[], CAP);
    }
    // a name past what decode_body takes is undecodable, whole or split
    let data = gz_flags(p, &[], &"n".repeat(70_000), "");
    for cuts in [vec![], vec![11], vec![40_000]] {
        parity("gzip", &data, &cuts, CAP);
    }
}

#[test]
fn long_gzip_name_split_into_bytes() {
    // a 30 000-byte FNAME and FCOMMENT pushed a byte at a time
    let p = &long_page()[..20_000];
    let n = 60_000;
    let data = gz_flags(p, &[], &"n".repeat(n / 2), &"c".repeat(n / 2));
    let cuts: Vec<usize> = (1..n + 30).collect();
    check("gzip", decode_split("gzip", &data, &cuts, CAP), CAP, p);
    parity("gzip", &data, &cuts, CAP);
}

#[test]
fn gzip_reserved_flags_are_undecodable() {
    // RFC 1952: a decoder must fail on FLG bits 5-7, in every member
    let p = &long_page()[..20_000];
    for bit in [0x20u8, 0x40, 0x80] {
        let mut data = gz(p);
        data[3] |= bit;
        for cuts in [vec![], vec![3], vec![4], vec![5, 11]] {
            assert_eq!(
                decode_split("gzip", &data, &cuts, CAP),
                (Vec::new(), Outcome::Error),
                "{bit:#x} {cuts:?}"
            );
            parity("gzip", &data, &cuts, CAP);
        }
        // in a second member: the first one decodes
        let mut two = gz(p);
        two.extend_from_slice(&data);
        assert_eq!(
            decode("gzip", &two, BIG_CAP),
            (p.to_vec(), Outcome::Partial)
        );
        parity("gzip", &two, &[], BIG_CAP);
    }
}

// ---- deflate ----

#[test]
fn raw_deflate_with_a_zlib_looking_header() {
    let p = long_page();
    let data = zlib_looking_raw(&p);
    let mut want = b"A".to_vec();
    want.extend_from_slice(&p);
    for cap in CAPS {
        whole("deflate", &data, cap, &want);
        parity("deflate", &data, &[], cap);
        parity("deflate", &data, &[3, 6, 100], cap);
    }
    // one stored byte, then a final empty block
    let data = b"\x78\x01\x00\xfe\xff\x41\x03\x00";
    whole("deflate", data, CAP, b"A");
    for i in 0..=data.len() {
        parity("deflate", data, &[i], CAP);
    }
    // a 2561-byte stored block whose zlib reading yields output before
    // it fails (`78 01 0a fe f5`), then a final empty block
    let mut data = vec![0x78, 0x01, 0x0a, 0xfe, 0xf5];
    data.extend_from_slice(&p[..2561]);
    data.extend_from_slice(&[0x03, 0x00]);
    whole("deflate", &data, CAP, &p[..2561]);
    parity("deflate", &data, &[1000], CAP);
    // corrupt either way: still an error
    let data = b"\x78\x01\xff\xff\xff\xff";
    assert_eq!(decode("deflate", data, CAP), (Vec::new(), Outcome::Error));
    parity("deflate", data, &[], CAP);
}

#[test]
fn deflate_reads_zlib_first_then_raw() {
    // decode_body's rule: the zlib reading, unless it fails; then the
    // raw reading. Here zlib runs out of input mid-block and raw ends
    // clean: raw wins, so no output can go out before the end of the
    // body, wherever it is cut
    let data = trial_polyglot(b"\x03\x00");
    let want = polyglot_raw_out(b"");
    for cuts in [vec![], vec![3], vec![1000, 2050]] {
        // under 100 bytes, the zlib reading passes the cap first: zlib
        // is picked, Capped with its bytes, as decode_body says OverCap
        for cap in [0, 1, 100] {
            parity("deflate", &data, &cuts, cap);
            let (out, o) = decode_split("deflate", &data, &cuts, cap);
            assert_eq!((o, &out[..]), (Outcome::Capped, &data[7..7 + cap]), "{cap}");
        }
        for cap in CAPS {
            check(
                "deflate",
                decode_split("deflate", &data, &cuts, cap),
                cap,
                &want,
            );
            parity("deflate", &data, &cuts, cap);
        }
    }
    let mut d = StreamDecoder::new("deflate", CAP).unwrap();
    let mut calls = 0;
    assert_eq!(
        d.push(&data, &mut |_: &[u8], _| {
            calls += 1;
            true
        }),
        Progress::More
    );
    assert_eq!(calls, 0, "nothing goes out before the reading is known");
    // a zlib reading that ends clean with input after it has trailing
    // bytes: undecodable, though a raw reading would end clean
    let data = zlib_ends_early();
    for cuts in [
        vec![],
        vec![1801],
        vec![1800, 1801, 1802],
        (1790..1810).collect(),
    ] {
        parity("deflate", &data, &cuts, BIG_CAP);
    }
}

/// Decode `data` whole, then cut at each of `at` alone and at all of
/// them: every split gives what the whole push gives.
fn split_independent(
    ce: &str,
    data: &[u8],
    cap: usize,
    at: std::ops::Range<usize>,
) -> (Vec<u8>, Outcome) {
    let whole = decode(ce, data, cap);
    let mut splits: Vec<Vec<usize>> = at.clone().map(|c| vec![c]).collect();
    splits.push(at.collect());
    for cuts in splits {
        let (out, o) = decode_split(ce, data, &cuts, cap);
        assert_eq!(o, whole.1, "cuts {:?}", &cuts[..cuts.len().min(4)]);
        assert!(
            out == whole.0,
            "cuts {:?}: output differs",
            &cuts[..cuts.len().min(4)]
        );
    }
    whole
}

#[test]
fn zlib_failing_right_after_the_cap_is_read_raw_whatever_the_split() {
    // the zlib reading of zlib_ends_early with a bad Adler-32: its
    // 1790th and last byte, one past a 1789-byte cap, and the failed
    // check come from one 512-byte step (1536..2048). However the body
    // is cut, the zlib reading fails and the raw one is read, as in
    // decode_body
    let mut data = zlib_ends_early();
    data[1797] ^= 0xff;
    let cap = 1789;
    let raw = data[5..5 + cap].to_vec();
    assert_eq!(
        reference("deflate", &data, cap),
        Some((raw.clone(), Outcome::Capped))
    );
    let got = split_independent("deflate", &data, cap, 1785..1805);
    assert_eq!(got, (raw.clone(), Outcome::Capped));
    parity("deflate", &data, &[1797], cap);
    // the same step as the last, short one: the body ends at 1900
    let short = &data[..1900];
    assert_eq!(
        reference("deflate", short, cap),
        Some((raw.clone(), Outcome::Capped))
    );
    let got = split_independent("deflate", short, cap, 1785..1805);
    assert_eq!(got, (raw, Outcome::Capped));
    parity("deflate", short, &[1797], cap);
}

#[test]
fn zlib_failing_one_step_after_the_cap_is_read_zlib_whatever_the_split() {
    // as zlib_ends_early, but the zlib reading is a non-final 2046-byte
    // stored block (`78 01 f8 fe 07 01 f8`), then a final 500-byte one
    // whose bad Adler-32 at 2558 crosses the step boundary at 2560: the
    // reading passes a 2545-byte cap within the step 2048..2560 and
    // fails only in the next, so zlib is picked, however the body is
    // cut. decode_body takes the input in larger slices: it sees the
    // failure with the last byte and reads the body raw
    let mut v = vec![0x78, 0x01, 0xf8, 0xfe, 0x07, 0x01, 0xf8];
    let data = text(2546);
    v.extend_from_slice(&data[..2046]);
    v.extend_from_slice(&[0x01, 0xf4, 0x01, 0x0b, 0xfe]);
    v.extend_from_slice(&data[2046..]);
    assert_eq!(v.len(), 2558);
    let mut check = adler32(&data);
    let valid = [&v[..], &check[..]].concat();
    let mut z = flate2::read::ZlibDecoder::new(&valid[..]);
    let mut zout = Vec::new();
    std::io::Read::read_to_end(&mut z, &mut zout).unwrap();
    assert!(zout == data, "valid zlib");
    check[0] ^= 0xff;
    v.extend_from_slice(&check);
    // read raw: a 63489-byte stored block from byte 5, a final empty one
    v.resize(5 + 63489, b'f');
    v.extend_from_slice(b"\x03\x00");
    let cap = 2545;
    let got = split_independent("deflate", &v, cap, 2550..2565);
    assert_eq!(got, (data[..cap].to_vec(), Outcome::Capped));
    let raw = v[5..5 + cap].to_vec();
    assert_eq!(reference("deflate", &v, cap), Some((raw, Outcome::Capped)));
}

#[test]
fn zlib_preset_dictionary_is_undecodable() {
    // 78 bb: FDICT; the client has no preset dictionary: not zlib, and
    // not raw deflate either
    let data = b"\x78\xbb\x00\x00\x00\x01\x03\x00\x00\x00\x00\x01";
    for i in 0..=data.len() {
        parity("deflate", data, &[i], CAP);
    }
}

#[test]
fn deflate_distance_too_far_back_is_undecodable() {
    // one fixed-Huffman block: literal 'a', a length-3 match, end of
    // block. Distance 1 is "aaaa"; distance 4 reaches before the output
    // start (zlib: "invalid distance too far back")
    let ok: [(&str, &[u8]); 3] = [
        ("deflate", b"\x4b\x04\x02\x00"),
        ("deflate", b"\x78\x9c\x4b\x04\x02\x00\x03\xce\x01\x85"),
        (
            "gzip",
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x4b\x04\x02\x00\
              \x45\xe5\x98\xad\x04\x00\x00\x00",
        ),
    ];
    for (ce, data) in ok {
        whole(ce, data, CAP, b"aaaa");
        parity(ce, data, &[], CAP);
    }
    let too_far: [(&str, &[u8]); 3] = [
        ("deflate", b"\x4b\x04\x62\x00"),
        ("deflate", b"\x78\x9c\x4b\x04\x62\x00\x01\x88\x00\x62"),
        (
            "gzip",
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x4b\x04\x62\x00\
              \x7a\x4f\xde\xa2\x04\x00\x00\x00",
        ),
    ];
    for (ce, data) in too_far {
        for i in 0..=data.len() {
            parity(ce, data, &[i], CAP);
        }
    }
}

// ---- brotli ----

#[test]
fn brotli_nonzero_final_padding_is_undecodable() {
    // "body": WBITS 22, an uncompressed meta-block, then ISLAST and
    // ISLASTEMPTY (03) and six zero fill bits
    let mut data = b"\x8b\x01\x80body\x03".to_vec();
    whole("br", &data, CAP, b"body");
    // a set fill bit makes the stream invalid (RFC 7932 section 9.2)
    data[7] |= 0x04;
    for i in 0..=data.len() {
        parity("br", &data, &[i], CAP);
    }
}

#[test]
fn brotli_commands_past_the_meta_block_are_undecodable() {
    // one meta-block, MLEN 96, then an empty last meta-block
    let p = b"<p>7zz6<p>7.example.com6zz2zz2abc5abc2<p>1host-1row \
              4.example.com9.example.com5.example.com5row ";
    let mut data = vec![
        0x8b, 0x2f, 0x00, 0x00, 0x80, 0xaa, 0xaa, 0xaa, 0xea, 0xff, 0x74, 0xd5, 0xc3, 0xc5, 0x04,
        0x40, 0x05, 0x4c, 0xd5, 0xc0, 0x00, 0x14, 0xf4, 0x74, 0x57, 0x15, 0x10, 0x00, 0x3b, 0x98,
        0x82, 0x08, 0xa8, 0x19, 0x80, 0x2a, 0x30, 0x38, 0xe1, 0x2e, 0x57, 0xcf, 0x71, 0x18, 0x60,
        0x80, 0x01, 0x62, 0xb0, 0x31, 0xe6, 0xd8, 0x22, 0xd5, 0xc5, 0xeb, 0x05, 0x64, 0xbd, 0x2d,
        0xe9, 0x6e, 0xc3, 0x5f, 0x25, 0xb1, 0x91, 0x01, 0x06, 0xb8, 0x75, 0x49, 0xad, 0x0b, 0x17,
        0xaf, 0xf1, 0xb1, 0xef, 0x3f, 0xe2, 0xb4, 0x15, 0x4e, 0xd2, 0xbd, 0x7e, 0xee, 0xab, 0x90,
        0x82, 0x66, 0xda, 0x0a, 0x03,
    ];
    assert_eq!(p.len(), 96);
    let every: Vec<usize> = (1..data.len()).collect();
    whole("br", &data, CAP, p);
    check("br", decode_split("br", &data, &every, CAP), CAP, p);
    // MLEN 95: the commands write one byte past the meta-block
    data[0] ^= 0x80;
    for i in 0..=data.len() {
        parity("br", &data, &[i], CAP);
    }
    parity("br", &data, &every, CAP);
}

#[test]
fn brotli_large_window_is_undecodable() {
    // the br content coding is RFC 7932 (16 MiB window at most): a
    // large-window stream is refused, as decode_body refuses it
    let p = long_page();
    let big = br_large_window(&p);
    let mut d = brotli::Decompressor::new(&big[..], 4096);
    let mut v = Vec::new();
    std::io::Read::read_to_end(&mut d, &mut v).unwrap();
    assert!(v == p, "valid large-window stream");
    assert_eq!(decode("br", &big, CAP), (Vec::new(), Outcome::Error));
    for cuts in [vec![], vec![1], vec![2, 3]] {
        parity("br", &big, &cuts, CAP);
    }
    // a regular stream at the largest window passes
    whole("br", &br(&p), CAP, &p);
}

// ---- zstd ----

#[test]
fn zstd_frames_decode_as_one_body() {
    // a second frame is not trailing: it decodes on, whatever the split
    let p = long_page();
    let (a, b) = p.split_at(50_000);
    let first = zst(a);
    let mut data = first.clone();
    data.extend_from_slice(&zst(b));
    let m = first.len();
    let mut splits = vec![vec![], vec![m], vec![m - 2], vec![m + 2]];
    splits.push((m - 10..m + 12).collect());
    for cuts in &splits {
        for cap in CAPS {
            check("zstd", decode_split("zstd", &data, cuts, cap), cap, &p);
            parity("zstd", &data, cuts, cap);
        }
    }
    // cut short inside the second frame (its header, a block, its end)
    for n in (m + 1..m + 30).chain(data.len() - 12..data.len()) {
        parity("zstd", &data[..n], &[], BIG_CAP);
        parity("zstd", &data[..n], &[m], BIG_CAP);
    }
}

/// `p` as a zstd frame with a content checksum.
fn zst_checksum(p: &[u8]) -> Vec<u8> {
    let mut e = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    e.include_checksum(true).unwrap();
    e.write_all(p).unwrap();
    e.finish().unwrap()
}

#[test]
fn zstd_checksum_is_checked() {
    let p = small();
    let good = zst_checksum(&p);
    whole("zstd", &good, CAP, &p);
    let n = good.len();
    for i in 0..=n {
        parity("zstd", &good, &[i], CAP);
    }
    for at in [n - 4, n - 1] {
        let mut data = good.clone();
        data[at] ^= 1;
        assert_ne!(decode("zstd", &data, CAP).1, Outcome::Ok, "byte {at}");
        for i in 0..=n {
            parity("zstd", &data, &[i], CAP);
        }
    }
}

/// A zstd frame that declares a content size of 200 bytes and holds
/// one last raw block of `n` bytes `q`: it fails at its end.
fn zst_short_raw(n: usize) -> Vec<u8> {
    // magic, descriptor (single segment, 1-byte content size), size
    let mut v = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, 200];
    // block header: size, raw, last
    let bh = ((n as u32) << 3) | 1;
    v.extend_from_slice(&bh.to_le_bytes()[..3]);
    v.extend(std::iter::repeat_n(b'q', n));
    v
}

#[test]
fn zstd_frame_end_failure_keeps_a_prefix() {
    // how much of the raw block is passed on depends on the pieces (see
    // StreamDecoder); what holds whatever the cut: never Ok, a prefix of
    // the block, Capped only with the cap's worth of real bytes
    for n in [2, 3, 100] {
        let data = zst_short_raw(n);
        let block = vec![b'q'; n];
        let len = data.len();
        let mut splits: Vec<Vec<usize>> = (1..len).map(|i| vec![i]).collect();
        splits.push(vec![]);
        splits.push((1..len).collect());
        splits.push(vec![3, 7, len - 2]);
        for cap in [1, n - 1, n, 97, BIG_CAP] {
            assert!(reference("zstd", &data, cap).is_none(), "{n} cap {cap}");
            for cuts in &splits {
                let what = format!(
                    "{n} raw bytes, cap {cap}, cuts {:?}",
                    &cuts[..cuts.len().min(4)]
                );
                let (out, o) = decode_split("zstd", &data, cuts, cap);
                sane("zstd", &out, o, cap, &what);
                assert_ne!(o, Outcome::Ok, "{what}");
                assert!(block.starts_with(&out), "{what}: not a prefix");
                agrees("zstd", &data, cap, &out, o, &what);
            }
        }
    }
}

/// A skippable zstd frame (magic 0x184D2A5x) of `n` bytes.
fn zst_skippable(nibble: u8, n: usize) -> Vec<u8> {
    let mut v = vec![0x50 | nibble, 0x2a, 0x4d, 0x18];
    v.extend_from_slice(&(n as u32).to_le_bytes());
    v.extend(std::iter::repeat_n(0xab, n));
    v
}

#[test]
fn zstd_skippable_frames_are_skipped() {
    // before, between and after frames, and alone; wherever the cuts
    let p = small();
    let (a, b) = p.split_at(700);
    let mut data = zst_skippable(0, 5);
    data.extend(zst(a));
    data.extend(zst_skippable(0xf, 40));
    data.extend(zst(b));
    data.extend(zst_skippable(3, 0));
    whole("zstd", &data, CAP, &p);
    for i in 0..=data.len() {
        parity("zstd", &data, &[i], CAP);
    }
    let every: Vec<usize> = (1..data.len()).collect();
    check("zstd", decode_split("zstd", &data, &every, CAP), CAP, &p);
    let alone = zst_skippable(1, 20);
    for i in 0..=alone.len() {
        parity("zstd", &alone, &[i], CAP);
    }
    // cut short inside one
    parity("zstd", &data[..10], &[], CAP);
}

#[test]
fn zstd_window_limit_holds_for_a_whole_small_frame() {
    // a frame that declares its (small) content size and a 16 MiB
    // window, in a call with room for all of its output: zstd decodes
    // it in one shot, past the window check. The stream feeds a frame
    // header in 3-byte pieces, so the check runs: refused, wherever the
    // cuts. Stricter than decode_body, which can take such a frame in
    // one shot
    let p = b"small frame, big window";
    // FHD 0x80: a 4-byte content size, a Window_Descriptor (0x70: 16 MiB)
    let mut data = vec![0x28, 0xb5, 0x2f, 0xfd, 0x80, 0x70];
    data.extend_from_slice(&(p.len() as u32).to_le_bytes());
    let bh = (p.len() as u32) << 3 | 1;
    data.extend_from_slice(&bh.to_le_bytes()[..3]);
    data.extend_from_slice(p);
    for cap in [CAP, BIG_CAP] {
        for i in 0..=data.len() {
            assert_eq!(
                decode_split("zstd", &data, &[i], cap),
                (Vec::new(), Outcome::Error),
                "cut {i}"
            );
        }
    }
    // the same as a second frame
    let mut two = zst(b"first");
    let m = two.len();
    two.extend_from_slice(&data);
    for i in [0, m, m + 2, m + 5, two.len()] {
        assert_eq!(
            decode_split("zstd", &two, &[i], CAP),
            (b"first".to_vec(), Outcome::Partial),
            "cut {i}"
        );
    }
    // the same frame declaring an 8 MiB window decodes
    data[5] = 0x68;
    whole("zstd", &data, CAP, p);
    parity("zstd", &data, &[], CAP);
}

#[test]
fn zstd_window_over_8_mib_is_undecodable() {
    // RFC 9659: zstd content coding windows are at most 8 MB, refused
    // before the window is allocated, as in decode_body
    let p = b"zstd window body";
    whole("zstd", &zst_window(0x68, p), CAP, p);
    for wd in [0x69, 0x70, 0x90] {
        let data = zst_window(wd, p);
        assert_eq!(
            decode("zstd", &data, CAP),
            (Vec::new(), Outcome::Error),
            "{wd:#x}"
        );
        for i in 0..=data.len() {
            parity("zstd", &data, &[i], CAP);
        }
    }
    let n = 8 << 20;
    let (out, o) = decode("zstd", &zst_single_segment(n), 2 * n);
    assert_eq!(o, Outcome::Ok, "single segment, 8 MiB");
    assert!(out.len() == n && out.iter().all(|&b| b == b'z'));
    let data = zst_single_segment(n + 1);
    assert_eq!(decode("zstd", &data, 2 * n), (Vec::new(), Outcome::Error));
    parity("zstd", &data, &[], 2 * n);
    // a long-distance frame declaring 16 MiB
    let page = long_page();
    let big = zst_big_window(&page);
    assert!(zstd::decode_all(&big[..]).unwrap() == page, "valid frame");
    assert_eq!(decode("zstd", &big, CAP), (Vec::new(), Outcome::Error));
    parity("zstd", &big, &[], CAP);
    // the default (level 3: <= 2 MiB) window passes
    whole("zstd", &zst(&page), CAP, &page);
}

#[test]
fn zstd_legacy_frames_are_undecodable() {
    // the zstd coding is the 1.0 frame format (RFC 8878): a pre-1.0
    // frame is refused at the start of a body and between frames,
    // wherever the pieces are cut
    let p = &long_page()[..3000];
    let old = zst_legacy(p);
    // decode_body decodes the frame when a crate in the build turns on
    // zstd's `legacy` feature: then only the refusal here is checked
    let legacy = reference("zstd", &old, CAP).is_some();
    let parity_unless_legacy = |wire: &[u8], cuts: &[usize], cap: usize| {
        if !legacy {
            parity("zstd", wire, cuts, cap);
        }
    };
    for cuts in [vec![], vec![4], vec![2], vec![5, 6]] {
        assert_eq!(
            decode_split("zstd", &old, &cuts, CAP),
            (Vec::new(), Outcome::Error),
            "{cuts:?}"
        );
        parity_unless_legacy(&old, &cuts, CAP);
    }
    let mut two = zst(p);
    let n = two.len();
    two.extend_from_slice(&old);
    let magic_by_byte: Vec<usize> = (n..=n + 5).collect();
    for cuts in [vec![], vec![n], vec![n + 4], vec![n + 2], magic_by_byte] {
        let (out, o) = decode_split("zstd", &two, &cuts, CAP);
        assert_eq!(o, Outcome::Partial, "{cuts:?}");
        assert!(out == p, "{cuts:?}: {} bytes", out.len());
        parity_unless_legacy(&two, &cuts, CAP);
    }
    // a pre-1.0 frame inside a frame header zstd fails to parse: a 1.x
    // magic, a descriptor with the reserved bit (0x08), a single
    // segment (0x20) and a 4-byte dictionary ID (0x03) that is the
    // pre-1.0 frame; or just the first bytes of a 1.x magic. libzstd
    // 1.5.7 with its legacy decoders would decode the pre-1.0 frame from
    // the call's first bytes if a call started there
    let mut bad_fhd = vec![0x28, 0xb5, 0x2f, 0xfd, 0x2b];
    bad_fhd.extend_from_slice(&old);
    let mut half_magic = vec![0x28, 0xb5];
    half_magic.extend_from_slice(&old);
    for wire in [bad_fhd, half_magic] {
        let every: Vec<usize> = (1..wire.len().min(16)).collect();
        for cuts in [vec![], vec![2], vec![5], every] {
            assert_eq!(
                decode_split("zstd", &wire, &cuts, CAP),
                (Vec::new(), Outcome::Error),
                "{:x?} {cuts:?}",
                &wire[..6]
            );
            parity_unless_legacy(&wire, &cuts, CAP);
        }
        let mut two = zst(p);
        let n = two.len();
        two.extend_from_slice(&wire);
        for cuts in [vec![], vec![n], vec![n + 2], vec![n + 5]] {
            let (out, o) = decode_split("zstd", &two, &cuts, CAP);
            assert_eq!(o, Outcome::Partial, "{cuts:?}");
            assert!(out == p, "{cuts:?}: {} bytes", out.len());
            parity_unless_legacy(&two, &cuts, CAP);
        }
    }
    // a first frame long enough to need flush calls with no input
    let t = text(300_000);
    let mut two = zst(&t);
    let n = two.len();
    two.extend_from_slice(&old);
    for cuts in [vec![], vec![n], vec![n - 1], vec![n / 2, n + 4]] {
        let (out, o) = decode_split("zstd", &two, &cuts, BIG_CAP);
        assert_eq!(o, Outcome::Partial, "{cuts:?}");
        assert!(out == t, "{cuts:?}: {} bytes", out.len());
        parity_unless_legacy(&two, &cuts, BIG_CAP);
    }
}

#[test]
fn zstd_frame_headers_go_in_small_pieces() {
    // a frame's first 18 bytes (the largest header) go to zstd at most
    // 3 at a time, so no call starts with a whole magic number and no
    // call holds a whole frame; the rest of a frame goes faster
    let p = small();
    let (a, b) = p.split_at(700);
    let mut data = zst(a);
    data.extend(zst_skippable(0xf, 40));
    data.extend(zst(b));
    let every: Vec<usize> = (1..data.len()).collect();
    for cuts in [vec![], vec![1], vec![7], every] {
        let mut d = StreamDecoder::new("zstd", CAP).unwrap();
        let mut out = Vec::new();
        let o = feed(&mut d, &data, &cuts, &mut collect(&mut out));
        check("zstd", (out, o), CAP, &p);
        // byte by byte: 1 byte a call; the first 18 bytes of each of
        // the three frames
        let most = if cuts.len() > 1 { 1 } else { 3 };
        let (m, all) = d.zstd_header_in();
        let what = format!("{:?}", &cuts[..cuts.len().min(2)]);
        assert_eq!(m, most, "{what}");
        assert!(all >= 3 * 18, "{what}: {all} header bytes");
    }
}

// ---- the consumer ----

#[test]
fn consumer_stop_ends_the_push() {
    // the callback returning false stops decoding at once: the push
    // returns Stopped after that one call
    let p = text(300_000);
    for (ce, data) in encodings(&p) {
        let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap();
        let mut calls = 0;
        let r = d.push(&data, &mut |_: &[u8], _| {
            calls += 1;
            false
        });
        assert_eq!((r, calls), (Progress::Stopped, 1), "{ce}");
    }
}

#[test]
fn consumer_stop_in_finish_reports_ok() {
    // the deflate reading is known only at the end of the body, so the
    // output comes in finish: a stop there, before the stream end,
    // reports Ok (the caller knows it stopped)
    let t = long_page();
    let tail = raw_deflate(&t);
    let data = trial_polyglot(&tail);
    check(
        "deflate",
        decode("deflate", &data, BIG_CAP),
        BIG_CAP,
        &polyglot_raw_out(&t),
    );
    parity("deflate", &data, &[], BIG_CAP);
    let mut d = StreamDecoder::new("deflate", BIG_CAP).unwrap();
    let calls = std::cell::Cell::new(0);
    let mut on = |_: &[u8], _: usize| {
        calls.set(calls.get() + 1);
        false
    };
    assert_eq!(d.push(&data, &mut on), Progress::More);
    assert_eq!(d.finish(&mut on), Outcome::Ok);
    assert_eq!(calls.get(), 1);
    // over: no more calls
    assert_eq!(d.push(&data, &mut on), Progress::Stopped);
    assert_eq!(d.finish(&mut on), Outcome::Ok);
    assert_eq!(calls.get(), 1);
}

#[test]
fn push_and_finish_after_stop() {
    // a stop ends the stream: later pushes say Stopped and finish says
    // Ok, with no more calls and nothing decoded (the rest of the body,
    // and a cut or corrupt end, are not looked at)
    let p = text(300_000);
    for (ce, data) in encodings(&p) {
        for stop_at in [1, 2] {
            let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap();
            let calls = std::cell::Cell::new(0);
            let mut on = |_: &[u8], _: usize| {
                calls.set(calls.get() + 1);
                calls.get() < stop_at
            };
            let mut pieces = data.chunks(20_000);
            let mut r = Progress::More;
            while r == Progress::More {
                r = d.push(pieces.next().expect("stopped before the end"), &mut on);
            }
            assert_eq!(r, Progress::Stopped, "{ce} {stop_at}");
            assert_eq!(calls.get(), stop_at, "{ce}");
            for piece in pieces {
                assert_eq!(d.push(piece, &mut on), Progress::Stopped, "{ce}");
            }
            assert_eq!(d.push(b"garbage", &mut on), Progress::Stopped, "{ce}");
            assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce}");
            assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce}");
            assert_eq!(calls.get(), stop_at, "{ce} {stop_at}");
        }
    }
    // a stop on the call that reaches the cap is a stop, not Capped
    for (ce, data) in coded(&p) {
        let cap = 1000;
        let mut d = StreamDecoder::new(ce, cap).unwrap();
        let got = std::cell::Cell::new(0);
        let mut on = |b: &[u8], at: usize| {
            got.set(got.get() + b.len() - at);
            got.get() < cap
        };
        let mut r = Progress::More;
        for piece in data.chunks(10) {
            r = d.push(piece, &mut on);
            if r != Progress::More {
                break;
            }
        }
        assert_eq!((r, got.get()), (Progress::Stopped, cap), "{ce}");
        assert_eq!(d.push(&data, &mut on), Progress::Stopped, "{ce}");
        assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce}");
        assert_eq!(got.get(), cap, "{ce}");
    }
}

#[test]
fn overlap_carries_earlier_output_across_pushes() {
    // each callback gets at least the last `keep` earlier output bytes
    // (all of them while there are fewer) in front of the new ones
    let p = text(200_000);
    for (ce, data) in coded(&p) {
        for keep in [None, Some(0), Some(16), Some(DEFAULT_OVERLAP), Some(4096)] {
            let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap();
            if let Some(k) = keep {
                d = d.with_overlap(k);
            }
            let keep = keep.unwrap_or(DEFAULT_OVERLAP);
            let mut out: Vec<u8> = Vec::new();
            let mut on = |b: &[u8], at: usize| {
                assert!(at >= keep.min(out.len()), "{ce} {keep}: {at}");
                assert!(b[..at] == out[out.len() - at..], "{ce} {keep}");
                out.extend_from_slice(&b[at..]);
                true
            };
            for piece in data.chunks(1000) {
                assert_eq!(d.push(piece, &mut on), Progress::More, "{ce}");
            }
            assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce} {keep}");
            assert!(out == p, "{ce} {keep}");
        }
    }
}

#[test]
fn overlap_is_clamped() {
    // an overlap past MAX_OVERLAP is clamped: an absurd value neither
    // overflows nor allocates it
    let p = text(300_000);
    let huge = usize::try_from(1u64 << 40).unwrap_or(usize::MAX);
    for keep in [MAX_OVERLAP + 1, huge, usize::MAX] {
        for (ce, data) in [("gzip", gz(&p)), ("zstd", zst(&p))] {
            let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap().with_overlap(keep);
            let mut out: Vec<u8> = Vec::new();
            let mut on = |b: &[u8], at: usize| {
                assert!(at >= MAX_OVERLAP.min(out.len()), "{ce} {keep}: {at}");
                assert!(b[..at] == out[out.len() - at..], "{ce} {keep}");
                out.extend_from_slice(&b[at..]);
                true
            };
            for piece in data.chunks(10_000) {
                assert_eq!(d.push(piece, &mut on), Progress::More, "{ce}");
            }
            assert_eq!(d.finish(&mut on), Outcome::Ok, "{ce} {keep}");
            assert!(out == p, "{ce} {keep}");
        }
    }
}

#[test]
fn decoders_nest_in_callbacks() {
    // a decoder pushed from inside another one's callback: each decodes
    // its own body
    let p = text(1 << 20);
    let mut a = StreamDecoder::new("gzip", BIG_CAP).unwrap();
    let mut b = StreamDecoder::new("zstd", BIG_CAP).unwrap();
    let mut c = StreamDecoder::new("br", BIG_CAP).unwrap();
    let (gzd, zsd, brd) = (gz(&p[..200_000]), zst(&p[..200_000]), br(&p[..200_000]));
    // each consumer checks its overlap against its own output, also
    // after a nested push borrowed a scratch of its own
    fn take(out: &mut Vec<u8>, b: &[u8], at: usize) {
        assert!(b[..at] == out[out.len() - at..], "overlap");
        out.extend_from_slice(&b[at..]);
    }
    let (mut a_out, mut b_out, mut c_out) = (Vec::new(), Vec::new(), Vec::new());
    let (mut rb, mut rc) = (None, None);
    let r = a.push(&gzd, &mut |x: &[u8], at| {
        take(&mut a_out, x, at);
        if rb.is_none() {
            rb = Some(b.push(&zsd, &mut |y: &[u8], at| {
                take(&mut b_out, y, at);
                if rc.is_none() {
                    rc = Some(c.push(&brd, &mut |z: &[u8], at| {
                        take(&mut c_out, z, at);
                        true
                    }));
                }
                true
            }));
        }
        true
    });
    assert_eq!(
        (r, rb, rc),
        (Progress::More, Some(Progress::More), Some(Progress::More))
    );
    for (d, out) in [
        (&mut a, &mut a_out),
        (&mut b, &mut b_out),
        (&mut c, &mut c_out),
    ] {
        let o = d.finish(&mut |x: &[u8], at| {
            take(out, x, at);
            true
        });
        assert_eq!(o, Outcome::Ok);
        assert!(*out == p[..200_000], "{} bytes", out.len());
    }
}

#[test]
fn reused_decoder_states_start_clean() {
    for cap in CAPS {
        reused_states_start_clean(cap);
    }
}

fn reused_states_start_clean(cap: usize) {
    // a stream abandoned mid-way or failed must not leak into the next
    // one, whatever state is kept between streams
    let p = long_page();
    let small = &p[..20_000];
    for _ in 0..3 {
        let mut a_small = b"A".to_vec();
        a_small.extend_from_slice(small);
        for (ce, data, want) in [
            ("gzip", gz(small), small),
            ("deflate", zlib(small), small),
            ("deflate", raw_deflate(small), small),
            ("deflate", zlib_looking_raw(small), &a_small[..]),
            ("zstd", zst(small), small),
            ("br", br(small), small),
        ] {
            // abandoned mid-stream
            let mut d = StreamDecoder::new(ce, cap).unwrap();
            let _ = d.push(&data[..data.len() / 3], &mut |_: &[u8], _| true);
            drop(d);
            // failed
            let bad = valid_then_corrupt(
                match ce {
                    "deflate" => "zlib",
                    c => c,
                },
                small,
            );
            let _ = decode(ce, &bad, cap);
            // a fresh stream
            whole(ce, &data, cap, want);
        }
    }
    // a reused zstd context keeps the 8 MiB window limit
    let big = zst_big_window(&p);
    for _ in 0..3 {
        assert_eq!(decode("zstd", &big, CAP), (Vec::new(), Outcome::Error));
        whole("zstd", &zst(small), CAP, small);
    }
}

// ---- hostile input ----

#[test]
fn random_and_corrupt_input_never_panics_and_agrees_with_decode_body() {
    // random bytes, bit flips and cuts: no panic, the output within the
    // cap, and never a body decode_body rejects (or the other way round)
    let mut rnd = rng(0x9e37_79b9_7f4a_7c15);
    let p = text(20_000);
    let streams = coded(&p);
    for round in 0..200 {
        for (ce, valid) in &streams {
            let data: Vec<u8> = if round % 4 == 0 {
                (0..rnd() % 4096).map(|_| rnd() as u8).collect()
            } else {
                let mut d = valid.clone();
                for _ in 0..1 + rnd() % 4 {
                    let i = rnd() % d.len();
                    d[i] ^= 1 << (rnd() % 8);
                }
                if round % 3 == 0 {
                    d.truncate(rnd() % d.len());
                }
                d
            };
            fuzz_check(ce, &data, &mut rnd, &format!("{ce} round {round}"));
        }
    }
}

/// An xorshift generator: the same numbers on every run.
fn rng(mut x: u64) -> impl FnMut() -> usize {
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as usize
    }
}

/// One fuzz case: `data` at a random cap and random cuts. No panic,
/// the output within the cap, a push or finish after the end decodes
/// nothing, and [`agrees`] with `decode_body`.
fn fuzz_check(ce: &str, data: &[u8], rnd: &mut impl FnMut() -> usize, what: &str) {
    let cap = [0, 1, 100, 4096, BIG_CAP][rnd() % 5];
    let mut cuts: Vec<usize> = (0..rnd() % 8).map(|_| rnd() % (data.len() + 1)).collect();
    cuts.sort_unstable();
    let what = format!("{what} cap {cap}");
    let mut d = StreamDecoder::new(ce, cap).unwrap();
    let mut out = Vec::new();
    let mut on = collect(&mut out);
    let o = feed(&mut d, data, &cuts, &mut on);
    assert_eq!(d.push(data, &mut on), Progress::Done(o), "{what}");
    assert_eq!(d.finish(&mut on), o, "{what}");
    drop(on);
    sane(ce, &out, o, cap, &what);
    agrees(ce, data, cap, &out, o, &what);
}

#[test]
fn hostile_shapes_never_panic_and_agree_with_decode_body() {
    // the loop above over the less common shapes: gzip header fields
    // and members, zstd frames, zlib-looking raw deflate, both deflate
    // readings in play, empty streams, a brotli failure. A push or a
    // finish after the end decodes nothing.
    let mut rnd = rng(0x2545_f491_4f6c_dd1d);
    let p = text(5_000);
    let mut two_gz = gz(&p[..2000]);
    two_gz.extend(gz(&p[2000..]));
    let mut two_zst = zst(&p[..2000]);
    two_zst.extend(zst(&p[2000..]));
    let samples = [
        ("gzip", gz_flags(&p, b"AB\x02\x00xy", "name", "comment")),
        ("gzip", two_gz),
        ("zstd", two_zst),
        ("deflate", zlib_looking_raw(&p)),
        ("deflate", trial_polyglot(&raw_deflate(&p))),
        ("deflate", zlib_ends_early()),
        ("gzip", gz(b"")),
        ("deflate", zlib(b"")),
        ("deflate", raw_deflate(b"")),
        ("br", br(b"")),
        ("zstd", zst(b"")),
        ("br", valid_then_corrupt("br", &p)),
    ];
    for round in 0..100 {
        for (ce, valid) in &samples {
            let mut data = valid.clone();
            if round % 5 != 0 {
                for _ in 0..1 + rnd() % 3 {
                    let i = rnd() % data.len();
                    data[i] ^= 1 << (rnd() % 8);
                }
            }
            if round % 3 == 0 {
                data.truncate(rnd() % data.len());
            }
            let what = format!("{ce} sample {} round {round}", valid.len());
            fuzz_check(ce, &data, &mut rnd, &what);
        }
    }
}

// ---- bounds ----

#[test]
fn gzip_header_is_parsed_not_gathered() {
    // header fields as long as decode_body takes them (65535 bytes),
    // pushed a few bytes at a time: at most a 10-byte fixed part is
    // held between pushes
    let p = &long_page()[..20_000];
    let data = gz_flags(
        p,
        &vec![7; 65_535],
        &"n".repeat(65_535),
        &"c".repeat(65_535),
    );
    let mut d = StreamDecoder::new("gzip", CAP).unwrap();
    let mut out = Vec::new();
    let mut on = collect(&mut out);
    for piece in data.chunks(7) {
        assert_eq!(d.push(piece, &mut on), Progress::More);
        assert!(d.held_input() <= 10, "{}", d.held_input());
    }
    assert_eq!(d.finish(&mut on), Outcome::Ok);
    drop(on);
    assert!(out == p);
    parity("gzip", &data, &[], CAP);
    // one byte more in a field: refused, as decode_body refuses it
    for data in [
        gz_flags(p, &[], &"n".repeat(65_536), ""),
        gz_flags(p, &[], "", &"c".repeat(65_536)),
    ] {
        for cuts in [vec![], vec![30_000]] {
            assert_eq!(
                decode_split("gzip", &data, &cuts, CAP),
                (Vec::new(), Outcome::Error)
            );
            parity("gzip", &data, &cuts, CAP);
        }
    }
}

#[test]
fn gzip_header_crc_is_checked() {
    // FHCRC, the low 16 bits of the header's CRC32, as decode_body
    // checks it
    let p = &long_page()[..20_000];
    let good = gz_flags(p, b"AB\x02\x00xy", "name", "comment");
    let hl = 10 + 2 + 6 + 5 + 8;
    whole("gzip", &good, CAP, p);
    for at in [hl, hl + 1] {
        let mut data = good.clone();
        data[at] ^= 0x10;
        for cuts in [vec![], vec![hl], vec![hl + 1], (1..hl + 4).collect()] {
            assert_eq!(
                decode_split("gzip", &data, &cuts, CAP),
                (Vec::new(), Outcome::Error),
                "byte {at} {cuts:?}"
            );
            parity("gzip", &data, &cuts, CAP);
        }
    }
}

/// A "deflate" body whose zlib and raw readings both stay open to its
/// end: the [`trial_polyglot`] start, then non-final 65535-byte stored
/// blocks, each reading's block header inside the other's block. Both
/// are cut short at the end of `n` bytes.
fn both_readings_open(n: usize) -> Vec<u8> {
    let mut v = vec![b'f'; n];
    v[..7].copy_from_slice(&[0x78, 0x01, 0x08, 0xfe, 0xf7, 0x01, 0x08]);
    // the next block header of each reading
    let (mut raw, mut zl) = (5 + 2049, 7 + 63486);
    while raw.min(zl) + 5 <= n {
        let at = raw.min(zl);
        v[at..at + 5].copy_from_slice(&[0x00, 0xff, 0xff, 0x00, 0x00]);
        if at == raw {
            raw += 5 + 65535;
        } else {
            zl += 5 + 65535;
        }
    }
    v
}

#[test]
fn deflate_trial_holds_bounded_input() {
    // a real zlib stream settles at the first look (its raw reading
    // fails in the first bytes): no more than one trial step is held,
    // and output goes out before the end of the body
    let p = long_page();
    let data = zlib(&p);
    let mut d = StreamDecoder::new("deflate", BIG_CAP).unwrap();
    let mut out = Vec::new();
    let mut first = None;
    const PIECE: usize = 100;
    for (i, piece) in data.chunks(PIECE).enumerate() {
        let r = d.push(piece, &mut collect(&mut out));
        assert_eq!(r, Progress::More);
        assert!(d.held_input() < TRIAL_STEP, "{}", d.held_input());
        if first.is_none() && !out.is_empty() {
            first = Some(i);
        }
    }
    // the first look is after TRIAL_STEP bytes, in the piece that holds
    // the last of them
    assert_eq!(first, Some((TRIAL_STEP - 1) / PIECE));
    assert_eq!(d.finish(&mut |_: &[u8], _| true), Outcome::Ok);
    assert!(out == p);
    // both readings open past TRIAL_IN_MAX: the trial reads it as zlib
    // there and holds no more; still undecodable (both are cut short)
    let data = both_readings_open(200_000);
    for chunk in [1000, 70_000] {
        let mut d = StreamDecoder::new("deflate", BIG_CAP).unwrap();
        let mut n = 0;
        let mut on = |b: &[u8], at: usize| {
            n += b.len() - at;
            true
        };
        for piece in data.chunks(chunk) {
            assert_eq!(d.push(piece, &mut on), Progress::More);
            assert!(d.held_input() <= TRIAL_IN_MAX, "{}", d.held_input());
        }
        assert_eq!(d.finish(&mut on), Outcome::Partial);
        assert!(n > TRIAL_IN_MAX / 2, "{n}");
    }
    parity("deflate", &data, &[], BIG_CAP);
    parity("deflate", &data, &[1000, 100_000], BIG_CAP);
}

#[test]
fn deflate_trial_past_the_bound_reads_zlib() {
    // the one place the stream is stricter than decode_body: both
    // readings still open after TRIAL_IN_MAX bytes, the trial picks
    // zlib. Here the raw reading then ends clean (a final empty block
    // at its third block header) and the zlib reading is cut short in
    // its second stored block: decode_body reads it raw, the stream
    // passes on the zlib reading and says Partial
    let mut data = both_readings_open(5 + 2049 + 2 * (5 + 65535));
    let raw_end = 5 + 2049 + 5 + 65535;
    assert!(raw_end > TRIAL_IN_MAX);
    data.truncate(raw_end);
    data.extend_from_slice(b"\x03\x00");
    // decode_body: raw, whole
    let raw = decode_body(Some("deflate"), &data, BIG_CAP).expect("raw reading");
    assert_eq!(raw.len(), 2049 + 65535);
    let zout = zlib_reading(&data);
    for cuts in [vec![], vec![1000], (1..data.len()).step_by(7000).collect()] {
        let (out, o) = decode_split("deflate", &data, &cuts, BIG_CAP);
        assert_eq!(o, Outcome::Partial, "{:?}", &cuts[..cuts.len().min(4)]);
        assert!(out == zout, "{} of {} zlib bytes", out.len(), zout.len());
    }
    // a body that ends at the bound is judged at its end, as a shorter
    // one is: its raw reading ends clean at byte TRIAL_IN_MAX, its zlib
    // reading is cut short, it reads raw. One byte longer, both
    // readings are open past the bound: zlib, Partial. Cuts at the
    // bound end a push there (an empty push follows the first body's)
    for end in [TRIAL_IN_MAX, TRIAL_IN_MAX + 1] {
        let mut data = both_readings_open(end);
        // the raw reading's second block runs to the final empty block
        // in the last two bytes, past the zlib reading's next header
        let at = 5 + 2049;
        let len = u16::try_from(end - 2 - (at + 5)).unwrap();
        data[at] = 0x00;
        data[at + 1..at + 3].copy_from_slice(&len.to_le_bytes());
        data[at + 3..at + 5].copy_from_slice(&(!len).to_le_bytes());
        assert!(7 + 63486 + 5 <= end - 2);
        data[end - 2..].copy_from_slice(b"\x03\x00");
        let raw = decode_body(Some("deflate"), &data, BIG_CAP).expect("raw reading");
        assert_eq!(raw.len(), 2049 + usize::from(len));
        let zout = zlib_reading(&data);
        let cuts: [Vec<usize>; 5] = [
            vec![],
            vec![1000],
            vec![TRIAL_IN_MAX - 1],
            vec![TRIAL_IN_MAX],
            (1..data.len()).step_by(7000).collect(),
        ];
        for cuts in cuts {
            let (out, o) = decode_split("deflate", &data, &cuts, BIG_CAP);
            let what = format!("end {end}, cuts {:?}", &cuts[..cuts.len().min(4)]);
            if end == TRIAL_IN_MAX {
                assert_eq!(o, Outcome::Ok, "{what}");
                assert!(
                    out == raw,
                    "{what}: {} of {} raw bytes",
                    out.len(),
                    raw.len()
                );
                parity("deflate", &data, &cuts, BIG_CAP);
            } else {
                assert_eq!(o, Outcome::Partial, "{what}");
                assert!(
                    out == zout,
                    "{what}: {} of {} zlib bytes",
                    out.len(),
                    zout.len()
                );
            }
        }
    }
    // both readings cut short at the bound: read raw at the end, as
    // decode_body reads it
    let data = both_readings_open(TRIAL_IN_MAX);
    for cuts in [vec![], vec![TRIAL_IN_MAX], vec![TRIAL_IN_MAX - 1]] {
        parity("deflate", &data, &cuts, BIG_CAP);
        let (out, _) = decode_split("deflate", &data, &cuts, BIG_CAP);
        assert!(out != zlib_reading(&data), "read raw");
    }
}

/// The output of `data`'s zlib reading, which must still be open at
/// its end.
fn zlib_reading(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::Decompress::new(true);
    let mut zout = vec![0u8; 1 << 20];
    let st = z.decompress(data, &mut zout, flate2::FlushDecompress::None);
    assert!(matches!(
        st,
        Ok(flate2::Status::Ok | flate2::Status::BufError)
    ));
    assert_eq!(z.total_in() as usize, data.len(), "zlib reading still open");
    zout.truncate(z.total_out() as usize);
    zout
}

#[test]
fn brotli_input_goes_in_bounded_pieces() {
    // brotli takes under 4 GiB of input per call: a longer push is fed
    // in pieces. A 1000-byte bound runs the same loop.
    let bounded = |ce: &str, data: &[u8], cuts: &[usize], cap: usize| {
        let mut d = StreamDecoder::new(ce, cap).unwrap();
        d.brotli_in(Some(1000));
        let mut out = Vec::new();
        let o = feed(&mut d, data, cuts, &mut collect(&mut out));
        assert_eq!(d.brotli_in(None), 1000, "pieces of the bound");
        (out, o)
    };
    let p = long_page();
    let data = br(&p);
    assert!(data.len() > 3000);
    for cap in CAPS {
        check("br", bounded("br", &data, &[], cap), cap, &p);
    }
    let p = text(20_000);
    let data = valid_then_corrupt("br", &p);
    assert!(data.len() > 3000);
    for cuts in [vec![], vec![data.len() / 2]] {
        let what = format!("{cuts:?}");
        kept_before_failure("br", bounded("br", &data, &cuts, CAP), &p, CAP, &what);
    }
}

/// `p` as a zstd frame with an 8 MiB window, the largest allowed.
fn zst_8m_window(p: &[u8]) -> Vec<u8> {
    let mut e = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    e.window_log(23).unwrap();
    e.write_all(p).unwrap();
    e.finish().unwrap()
}

#[test]
fn large_zstd_contexts_are_not_pooled() {
    // a reset keeps the buffers sized from the last frame's window: a
    // context that grew past the bound is freed, a common one is kept
    clear_pools();
    let p = &long_page()[..20_000];
    let big = zst_8m_window(p);
    whole("zstd", &zst(p), CAP, p);
    let (n, size) = pooled_zstd();
    assert_eq!(n, 1, "a default-window context is pooled");
    assert!(size <= ZSTD_POOL_MAX_BYTES, "{size}");
    for _ in 0..3 {
        whole("zstd", &big, CAP, p);
        assert_eq!(pooled_zstd(), (0, 0), "an 8 MiB window context is freed");
        whole("zstd", &zst(p), CAP, p);
        assert_eq!(pooled_zstd().0, 1);
    }
}

#[test]
fn scratch_pool_does_not_grow_with_the_cap() {
    // a 1 MiB (or 8 MiB) cap decodes in fixed steps: the per-thread
    // scratch pool holds what a 64 KiB cap holds, never more than its
    // fixed bound, also when decoders are pushed from inside another's
    // callback (several scratches borrowed at once)
    let p = text(3 << 20);
    let streams = [
        ("gzip", gz(&p)),
        ("deflate", zlib(&p)),
        ("br", br(&p)),
        ("zstd", zst(&p)),
    ];
    let one = DECODE_STEP + DEFAULT_OVERLAP;
    clear_pools();
    for cap in [CAP, BIG_CAP, 8 << 20] {
        for (ce, data) in &streams {
            whole(ce, data, cap, &p);
            assert_eq!(pooled_scratch(), (1, one), "{ce} {cap}");
        }
    }
    let mut a = StreamDecoder::new("gzip", BIG_CAP).unwrap();
    let mut b = StreamDecoder::new("zstd", BIG_CAP).unwrap();
    let mut c = StreamDecoder::new("br", BIG_CAP).unwrap();
    let (gzd, zsd, brd) = (gz(&p[..200_000]), zst(&p[..200_000]), br(&p[..200_000]));
    let mut seen = 0usize;
    let (mut rb, mut rc) = (None, None);
    let r = a.push(&gzd, &mut |_: &[u8], _| {
        if rb.is_none() {
            rb = Some(b.push(&zsd, &mut |_: &[u8], _| {
                if rc.is_none() {
                    rc = Some(c.push(&brd, &mut |bb: &[u8], at| {
                        seen += bb.len() - at;
                        true
                    }));
                }
                true
            }));
        }
        true
    });
    assert_eq!(
        (r, rb, rc),
        (Progress::More, Some(Progress::More), Some(Progress::More))
    );
    assert_eq!(seen, 200_000);
    // three scratches were out at once; the pool keeps two
    assert_eq!(pooled_scratch(), (2, 2 * one));
    assert!(2 * one <= SCRATCH_POOL_BOUND);
    // a pooled scratch with room for the largest overlap, reused by a
    // stream that keeps less: still one decode step per call
    for (ce, data) in &streams {
        for keep in [0, DEFAULT_OVERLAP] {
            clear_pools();
            let mut d = StreamDecoder::new("gzip", BIG_CAP)
                .unwrap()
                .with_overlap(MAX_OVERLAP);
            assert_eq!(
                feed(&mut d, &gz(&p[..1000]), &[], &mut collect(&mut Vec::new())),
                Outcome::Ok
            );
            drop(d);
            assert_eq!(pooled_scratch(), (1, MAX_OVERLAP + DECODE_STEP));
            let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap().with_overlap(keep);
            let (mut n, mut most) = (0, 0);
            let o = feed(&mut d, data, &[], &mut |b: &[u8], at| {
                n += b.len() - at;
                most = most.max(b.len() - at);
                true
            });
            assert_eq!((o, n), (Outcome::Capped, BIG_CAP), "{ce} {keep}");
            assert!(most <= DECODE_STEP, "{ce} {keep}: {most} bytes in one call");
        }
    }
}

// the bound itself is far below a 1 MiB window
const _: () = assert!(SCRATCH_POOL_BOUND < 1 << 20);

#[test]
fn clamped_overlap_scratch_is_pooled() {
    // an overlap clamped to MAX_OVERLAP still fits the pooled scratch
    let p = text(300_000);
    clear_pools();
    for keep in [MAX_OVERLAP + 1, usize::MAX] {
        for (ce, data) in [("gzip", gz(&p)), ("zstd", zst(&p))] {
            let mut d = StreamDecoder::new(ce, BIG_CAP).unwrap().with_overlap(keep);
            let mut n = 0;
            let o = feed(&mut d, &data, &[100_000], &mut |b: &[u8], at| {
                n += b.len() - at;
                true
            });
            assert_eq!((o, n), (Outcome::Ok, p.len()), "{ce}");
            drop(d);
            assert_eq!(pooled_scratch(), (1, MAX_OVERLAP + DECODE_STEP), "{ce}");
        }
    }
}

#[test]
fn consumer_panic_ends_the_stream() {
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
    // a consumer that panics out of a call, caught by the caller,
    // leaves the rest of that call's input undecoded: the stream is
    // over and undecodable, not Ok with the second frame skipped
    let p = long_page();
    let (a, b) = (&p[..1000], &p[1000..3000]);
    let mut wire = zst(a);
    wire.extend_from_slice(&zst(b));
    assert_eq!(
        decode_body(Some("zstd"), &wire, BIG_CAP).unwrap(),
        &p[..3000]
    );
    // without the panic: both frames
    assert_eq!(
        decode("zstd", &wire, BIG_CAP),
        (p[..3000].to_vec(), Outcome::Ok)
    );
    let panics = |b: &[u8], _: usize| -> bool {
        if !b.is_empty() {
            resume_unwind(Box::new(()));
        }
        true
    };
    let after = |d: &mut StreamDecoder| {
        let mut called = false;
        let mut on = |_: &[u8], _: usize| {
            called = true;
            true
        };
        assert_eq!(d.push(&wire, &mut on), Progress::Done(Outcome::Error));
        assert_eq!(d.finish(&mut on), Outcome::Error);
        assert_eq!(d.push(b"", &mut on), Progress::Done(Outcome::Error));
        assert!(!called, "the consumer is not called again");
    };
    // in a push
    let mut d = StreamDecoder::new("zstd", BIG_CAP).unwrap();
    let r = catch_unwind(AssertUnwindSafe(|| d.push(&wire, &mut { panics })));
    assert!(r.is_err());
    after(&mut d);
    // in a finish: a zlib-looking raw body under one trial step gives
    // its output only there
    let data = zlib_looking_raw(&p[..100]);
    assert!(data.len() < TRIAL_STEP);
    let mut d = StreamDecoder::new("deflate", BIG_CAP).unwrap();
    assert_eq!(d.push(&data, &mut { panics }), Progress::More);
    let r = catch_unwind(AssertUnwindSafe(|| d.finish(&mut { panics })));
    assert!(r.is_err());
    after(&mut d);
    // identity
    let mut d = StreamDecoder::new("identity", BIG_CAP).unwrap();
    let r = catch_unwind(AssertUnwindSafe(|| d.push(&wire, &mut { panics })));
    assert!(r.is_err());
    after(&mut d);
}
