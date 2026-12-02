//! min_waf decoder, whole bodies in one push (the hold-mode path):
//! gzip/deflate/br/zstd prefixes with an output cap.

#[allow(dead_code)]
#[path = "../examples/min_waf/decode.rs"]
mod decode;
#[allow(dead_code)]
mod common;

use common::{br, gz, raw_deflate, valid_then_corrupt, zlib, zst};
use decode::{pooled_scratch, Outcome, Progress, StreamDecoder,
             DECODE_STEP, DEFAULT_OVERLAP, SCRATCH_POOL_BOUND};

fn page() -> Vec<u8> {
    let mut v = Vec::new();
    for i in 0..4000 {
        v.extend_from_slice(format!("<p>row {i} host-{i}.alpha.lan</p>\n")
                            .as_bytes());
    }
    v
}

const CAP: usize = 64 * 1024;
/// Decoded caps every cap-dependent case runs with: the default window
/// and a 1 MiB one (several decode steps per push).
const CAPS: [usize; 2] = [CAP, 1 << 20];

/// One push of the whole input, then finish (unless the decoder ended).
fn decode(ce: &str, input: &[u8], cap: usize) -> (Vec<u8>, Outcome) {
    let mut d = StreamDecoder::new(ce, cap).expect("supported encoding");
    let mut out = Vec::new();
    let mut on = |b: &[u8], at: usize| {
        out.extend_from_slice(&b[at..]);
        true
    };
    let o = match d.push(input, &mut on) {
        Progress::More => d.finish(&mut on),
        Progress::Done(o) => o,
        Progress::Stopped => unreachable!("consumer never stops"),
    };
    (out, o)
}

fn ok(ce: &str, input: &[u8], cap: usize) -> Vec<u8> {
    let (out, o) = decode(ce, input, cap);
    assert_eq!(o, Outcome::Ok, "{ce}");
    out
}

#[test]
fn identity_is_capped_copy() {
    let p = page();
    for cap in CAPS {
        assert_eq!(ok("", &p, cap), p[..cap.min(p.len())]);
        assert_eq!(ok("identity", &p[..10], cap), p[..10]);
    }
}

#[test]
fn each_encoding_round_trips_to_the_cap() {
    for cap in CAPS {
        each_encoding_round_trips(cap);
    }
}

fn each_encoding_round_trips(cap: usize) {
    let p = page();
    for (enc, data) in [("gzip", gz(&p)), ("x-gzip", gz(&p)),
                        ("deflate", zlib(&p)), ("deflate", raw_deflate(&p)),
                        ("br", br(&p)), ("zstd", zst(&p)),
                        ("GZIP", gz(&p)), (" br ", br(&p))] {
        assert_eq!(ok(enc, &data, cap), p[..cap.min(p.len())], "{enc}");
        let small = &p[..5000];
        let d = match enc.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => gz(small),
            "deflate" => zlib(small),
            "br" => br(small),
            _ => zst(small),
        };
        assert_eq!(ok(enc, &d, cap), small, "{enc} small");
    }
}

#[test]
fn more_than_one_coding_is_refused() {
    // exactly one coding is decoded; identity tokens do not count
    let p = page();
    assert_eq!(ok("identity, gzip, identity", &gz(&p), CAP), p[..CAP]);
    for ce in ["gzip, br", "br, gzip", "zstd,gzip", "gzip,gzip",
               "gzip, identity, deflate"] {
        assert_eq!(StreamDecoder::new(ce, CAP).err().as_deref(),
                   Some("more than one coding"), "{ce}");
    }
    // a long list is refused at its second coding, before any state
    let many = vec!["zstd"; 5000].join(",");
    assert!(StreamDecoder::new(&many, CAP).is_err());
}

#[test]
fn truncated_input_decodes_up_to_the_cut() {
    // zstd only yields whole blocks (<= 128 KiB plain): use text that
    // compresses evenly so a third of the stream holds complete blocks
    let mut x: u64 = 7;
    let p: Vec<u8> = (0..1_000_000)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) as usize % 31]
        })
        .collect();
    for (enc, data) in [("gzip", gz(&p)), ("br", br(&p)), ("zstd", zst(&p)),
                        ("deflate", zlib(&p)),
                        ("deflate", raw_deflate(&p))] {
        let cut = &data[..data.len() / 3];
        let (out, o) = decode(enc, cut, 1 << 20);
        assert_eq!(o, Outcome::Partial, "{enc}");
        assert!(out.len() > 1000, "{enc}: {}", out.len());
        assert_eq!(out, p[..out.len()], "{enc}");
    }
}

#[test]
fn bomb_stops_at_the_cap() {
    let zeros = vec![0u8; 50 << 20];
    for (enc, data) in [("gzip", gz(&zeros)), ("zstd", zst(&zeros)),
                        ("br", br(&zeros[..4 << 20]))] {
        for cap in CAPS {
            assert_eq!(ok(enc, &data, cap).len(), cap, "{enc} {cap}");
        }
    }
}

#[test]
fn corrupt_and_unknown() {
    assert_eq!(decode("gzip", b"not gzip at all", CAP),
               (Vec::new(), Outcome::Error));
    assert_eq!(decode("deflate", b"\xff", CAP), (Vec::new(), Outcome::Error));
    assert!(StreamDecoder::new("compress", CAP).is_err());
    assert!(StreamDecoder::new("gzip, compress", CAP).is_err());
}

/// A raw deflate stream whose first two bytes pass the zlib header
/// check: a non-final stored block of one byte, `A`, with set padding
/// bits (`78 01 00 fe ff 41`), then more raw blocks.
fn zlib_looking_raw(p: &[u8]) -> Vec<u8> {
    let mut v = vec![0x78, 0x01, 0x00, 0xfe, 0xff, b'A'];
    v.extend(raw_deflate(p));
    v
}

#[test]
fn raw_deflate_with_a_zlib_looking_header() {
    let p = page();
    let data = zlib_looking_raw(&p);
    let mut want = b"A".to_vec();
    want.extend_from_slice(&p);
    let mut d = flate2::read::DeflateDecoder::new(&data[..]);
    let mut all = Vec::new();
    std::io::Read::read_to_end(&mut d, &mut all).unwrap();
    assert_eq!(all, want, "valid raw deflate");
    for cap in CAPS {
        assert_eq!(ok("deflate", &data, cap), want[..cap.min(want.len())]);
    }
    // the bare codex sample: one stored byte, then a final empty block
    assert_eq!(ok("deflate", b"\x78\x01\x00\xfe\xff\x41\x03\x00", CAP),
               b"A");
    // a 2561-byte stored block whose zlib reading yields output before
    // it fails (`78 01 0a fe f5`), then a final empty block
    let mut data = vec![0x78, 0x01, 0x0a, 0xfe, 0xf5];
    data.extend_from_slice(&p[..2561]);
    data.extend_from_slice(&[0x03, 0x00]);
    assert!(ok("deflate", &data, CAP) == p[..2561]);
    // corrupt either way: still an error
    assert_eq!(decode("deflate", b"\x78\x01\xff\xff\xff\xff", CAP),
               (Vec::new(), Outcome::Error));
}

#[test]
fn zstd_window_over_8_mib_is_refused() {
    // a frame declaring a 16 MiB window (long-distance mode) would make
    // the decoder allocate it: RFC 9659 caps the coding at 8 MiB
    let p = page();
    let mut c = zstd::stream::raw::Encoder::new(3).unwrap();
    use zstd::stream::raw::{CParameter, Operation};
    c.set_parameter(CParameter::WindowLog(24)).unwrap();
    c.set_parameter(CParameter::EnableLongDistanceMatching(true)).unwrap();
    let mut big = vec![0u8; p.len() + 1024];
    let mut inb = zstd::stream::raw::InBuffer::around(&p);
    let mut outb = zstd::stream::raw::OutBuffer::around(&mut big[..]);
    c.run(&mut inb, &mut outb).unwrap();
    c.finish(&mut outb, true).unwrap();
    let n = outb.pos();
    big.truncate(n);
    assert_eq!(zstd::decode_all(&big[..]).unwrap(), p, "valid frame");
    assert_eq!(decode("zstd", &big, CAP), (Vec::new(), Outcome::Error));
    // the default (level 3: <= 2 MiB) window passes
    assert_eq!(ok("zstd", &zst(&p), CAP), p[..CAP]);
}

#[test]
fn pooled_decoder_states_start_clean() {
    for cap in CAPS {
        pooled_states_start_clean(cap);
    }
}

fn pooled_states_start_clean(cap: usize) {
    // decoder states go back to a per-thread pool when a stream ends,
    // also mid-stream or after a failure: the next stream must decode
    // as if its state were new
    let p = page();
    let small = &p[..20_000];
    for _ in 0..3 {
        let mut a_small = b"A".to_vec();
        a_small.extend_from_slice(small);
        for (ce, data, want) in [("gzip", gz(small), small),
                                 ("deflate", zlib(small), small),
                                 ("deflate", raw_deflate(small), small),
                                 ("deflate", zlib_looking_raw(small),
                                  &a_small[..]),
                                 ("zstd", zst(small), small),
                                 ("br", br(small), small)] {
            // abandoned mid-stream (a trial still running for deflate)
            let mut d = StreamDecoder::new(ce, cap).unwrap();
            let _ = d.push(&data[..data.len() / 3], &mut |_: &[u8], _| true);
            drop(d);
            // failed
            let bad = valid_then_corrupt(match ce {
                "deflate" => "zlib",
                c => c,
            }, small);
            let _ = decode(ce, &bad, cap);
            // a fresh stream on the reused state
            assert!(ok(ce, &data, cap) == want, "{ce}");
        }
    }
    // a pooled zstd context keeps the 8 MiB window limit
    let _ = ok("zstd", &zst(small), CAP);
    let mut c = zstd::stream::raw::Encoder::new(3).unwrap();
    use zstd::stream::raw::{CParameter, Operation};
    c.set_parameter(CParameter::WindowLog(24)).unwrap();
    c.set_parameter(CParameter::EnableLongDistanceMatching(true)).unwrap();
    let mut big = vec![0u8; p.len() + 1024];
    let mut inb = zstd::stream::raw::InBuffer::around(&p);
    let mut outb = zstd::stream::raw::OutBuffer::around(&mut big[..]);
    c.run(&mut inb, &mut outb).unwrap();
    c.finish(&mut outb, true).unwrap();
    let n = outb.pos();
    big.truncate(n);
    for _ in 0..3 {
        assert_eq!(decode("zstd", &big, CAP), (Vec::new(), Outcome::Error));
        assert_eq!(ok("zstd", &zst(small), CAP), small);
    }
}

/// Push `input` cut at `cuts`, then finish.
fn decode_split(ce: &str, input: &[u8], cuts: &[usize], cap: usize)
    -> (Vec<u8>, Outcome)
{
    let mut d = StreamDecoder::new(ce, cap).expect("supported encoding");
    let mut out = Vec::new();
    let mut on = |b: &[u8], at: usize| {
        out.extend_from_slice(&b[at..]);
        true
    };
    let mut from = 0;
    let mut res = None;
    for &c in cuts.iter().chain([&input.len()]) {
        match d.push(&input[from..c], &mut on) {
            Progress::More => {}
            Progress::Done(o) => {
                res = Some(o);
                break;
            }
            Progress::Stopped => unreachable!("consumer never stops"),
        }
        from = c;
    }
    let o = res.unwrap_or_else(|| d.finish(&mut on));
    (out, o)
}

#[test]
fn output_before_a_failure_is_kept_whatever_the_split() {
    let p = &page()[..6000];
    for (ce, enc) in [("gzip", "gzip"), ("deflate", "zlib"),
                      ("deflate", "deflate"), ("br", "br"),
                      ("zstd", "zstd")] {
        let data = valid_then_corrupt(enc, p);
        let n = data.len();
        let mut splits = vec![vec![], vec![n - 1], vec![n - 2], vec![n - 4],
                              vec![n / 2], vec![1, 2, 3, n - 1]];
        splits.push((1..n).step_by(97).collect());
        splits.push((1..n).collect());
        for cuts in &splits {
            for cap in CAPS {
                let (out, o) = decode_split(ce, &data, cuts, cap);
                assert_eq!(o, Outcome::Partial, "{enc} {cuts:?}");
                assert!(out == p, "{enc}: {} of {} bytes, cuts {:?}",
                        out.len(), p.len(), &cuts[..cuts.len().min(4)]);
            }
        }
    }
}

/// `n` bytes of text that compresses about 4:1 (no pattern-list hits).
fn text(n: usize) -> Vec<u8> {
    let mut x: u64 = 7;
    (0..n).map(|_| {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) as usize % 31]
    }).collect()
}

#[test]
fn output_before_a_failure_is_kept_past_one_decode_step() {
    // several decode steps of valid output, then a corrupt block: all of
    // it is recovered at a 1 MiB cap (brotli holds it unpushed in its
    // ring buffer, more than one step), up to the cap at 64 KiB
    let p = text(300_000);
    assert!(p.len() > 4 * DECODE_STEP);
    for (ce, enc) in [("gzip", "gzip"), ("deflate", "zlib"),
                      ("deflate", "deflate"), ("br", "br"),
                      ("zstd", "zstd")] {
        let data = valid_then_corrupt(enc, &p);
        let n = data.len();
        for cuts in [vec![], vec![n - 1], vec![n / 2], vec![4096, 70_000]] {
            let (out, o) = decode_split(ce, &data, &cuts, 1 << 20);
            assert_eq!(o, Outcome::Partial, "{enc} {cuts:?}");
            assert!(out == p, "{enc}: {} of {} bytes, cuts {cuts:?}",
                    out.len(), p.len());
            let (out, o) = decode_split(ce, &data, &cuts, CAP);
            assert_eq!(o, Outcome::Ok, "{enc} {cuts:?} at 64 KiB");
            assert!(out == p[..CAP], "{enc} {cuts:?} at 64 KiB");
        }
    }
}

#[test]
fn scratch_pool_does_not_grow_with_the_cap() {
    // a 1 MiB (or 8 MiB) cap decodes in fixed steps: the per-thread
    // scratch pool holds what a 64 KiB cap holds, never more than its
    // fixed bound, also when decoders are pushed from inside another's
    // callback (several scratches borrowed at once)
    let p = text(3 << 20);
    let streams = [("gzip", gz(&p)), ("deflate", zlib(&p)), ("br", br(&p)),
                   ("zstd", zst(&p))];
    let one = DECODE_STEP + DEFAULT_OVERLAP;
    for cap in [CAP, 1 << 20, 8 << 20] {
        for (ce, data) in &streams {
            assert!(ok(ce, data, cap) == p[..cap.min(p.len())], "{ce} {cap}");
            assert_eq!(pooled_scratch(), (1, one), "{ce} {cap}");
        }
    }
    // nested: three decoders borrow at once, the pool keeps at most
    // its bound
    let mut a = StreamDecoder::new("gzip", 1 << 20).unwrap();
    let mut b = StreamDecoder::new("zstd", 1 << 20).unwrap();
    let mut c = StreamDecoder::new("br", 1 << 20).unwrap();
    let (gzd, zsd, brd) = (gz(&p[..200_000]), zst(&p[..200_000]),
                           br(&p[..200_000]));
    let mut seen = 0usize;
    a.push(&gzd, &mut |_: &[u8], _| {
        b.push(&zsd, &mut |_: &[u8], _| {
            c.push(&brd, &mut |bb: &[u8], at| {
                seen += bb.len() - at;
                true
            });
            true
        });
        true
    });
    assert_eq!(seen, 200_000);
    let (n, bytes) = pooled_scratch();
    assert!(n >= 1 && bytes <= SCRATCH_POOL_BOUND, "{n} {bytes}");
}

// the bound itself is far below a 1 MiB window
const _: () = assert!(SCRATCH_POOL_BOUND < 1 << 20);
