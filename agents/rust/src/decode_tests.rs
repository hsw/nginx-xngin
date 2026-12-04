//! decode_body unit tests (SPEC §4.5 agent-side contract).

use crate::decode::{decode_body, decode_prefix, DecodeError};
use crate::server::Request;

const CAP: usize = 1024;

pub(crate) fn gz(data: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn identity_and_absent_pass_through() {
    assert_eq!(decode_body(None, b"raw", CAP).unwrap(), b"raw");
    assert_eq!(decode_body(Some("identity"), b"raw", CAP).unwrap(),
               b"raw");
    assert_eq!(decode_body(Some("Identity"), b"raw", CAP).unwrap(),
               b"raw");
}

#[test]
fn gzip_decodes() {
    let wire = gz(b"hello world");
    assert_eq!(decode_body(Some("gzip"), &wire, CAP).unwrap(),
               b"hello world");
    assert_eq!(decode_body(Some("x-gzip"), &wire, CAP).unwrap(),
               b"hello world");
}

#[test]
fn gzip_multi_member_decodes_all() {
    let mut wire = gz(b"member one ");
    wire.extend(gz(b"member two"));
    assert_eq!(decode_body(Some("gzip"), &wire, CAP).unwrap(),
               b"member one member two");
}

#[test]
fn gzip_trailing_garbage_undecodable() {
    let mut wire = gz(b"ok");
    wire.extend(b"TRAILING-GARBAGE");
    assert!(matches!(
        decode_body(Some("gzip"), &wire, CAP),
        Err(DecodeError::Undecodable(_))
    ));
}

#[test]
fn gzip_truncated_undecodable() {
    let wire = gz(b"some longer body");
    let wire = &wire[..wire.len() - 4];
    assert!(matches!(
        decode_body(Some("gzip"), wire, CAP),
        Err(DecodeError::Undecodable(_))
    ));
}

#[test]
fn deflate_zlib_and_raw() {
    use flate2::write::{DeflateEncoder, ZlibEncoder};
    use flate2::Compression;
    use std::io::Write;

    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(b"zlib-wrapped").unwrap();
    assert_eq!(decode_body(Some("deflate"), &e.finish().unwrap(), CAP)
                   .unwrap(),
               b"zlib-wrapped");

    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(b"raw deflate").unwrap();
    assert_eq!(decode_body(Some("deflate"), &e.finish().unwrap(), CAP)
                   .unwrap(),
               b"raw deflate");
}

#[test]
fn brotli_decodes() {
    use std::io::Write;
    let wire = {
        let mut out = Vec::new();
        brotli::CompressorWriter::new(&mut out, 4096, 5, 22)
            .write_all(b"brotli body")
            .unwrap();
        out
    };
    assert_eq!(decode_body(Some("br"), &wire, CAP).unwrap(),
               b"brotli body");
}

#[test]
fn zstd_decodes() {
    let wire = zstd::encode_all(&b"zstd body"[..], 3).unwrap();
    assert_eq!(decode_body(Some("zstd"), &wire, CAP).unwrap(),
               b"zstd body");
}

#[test]
fn stacked_and_unknown_undecodable() {
    assert!(matches!(
        decode_body(Some("gzip, gzip"), b"x", CAP),
        Err(DecodeError::Undecodable(_))
    ));
    assert!(matches!(
        decode_body(Some("br2"), b"x", CAP),
        Err(DecodeError::Undecodable(_))
    ));
    assert!(matches!(
        decode_body(Some("gzip"), b"not-gzip-at-all", CAP),
        Err(DecodeError::Undecodable(_))
    ));
}

#[test]
fn unsupported_and_stacked_messages() {
    for (enc, want) in [
        ("Br2", "unsupported content-encoding: br2"),
        (" X-Foo ", "unsupported content-encoding: x-foo"),
        ("gzip, br", "stacked content-encoding"),
        ("identity,gzip", "stacked content-encoding"),
    ] {
        for r in [
            decode_prefix(Some(enc), b"x", CAP).map(|(v, _)| v),
            decode_body(Some(enc), b"x", CAP),
        ] {
            match r {
                Err(DecodeError::Undecodable(m)) => assert_eq!(m, want, "{enc}"),
                r => panic!("{enc}: {r:?}"),
            }
        }
    }
}

#[test]
fn decoded_over_cap() {
    let wire = gz(&vec![b'P'; CAP * 4]);
    assert!(matches!(
        decode_body(Some("gzip"), &wire, CAP),
        Err(DecodeError::OverCap { cap: CAP })
    ));
}

#[test]
fn request_decoded_body_header_rules() {
    use std::collections::HashMap;

    let mut req = Request {
        body: b"plain".to_vec(),
        ..Default::default()
    };
    assert_eq!(req.decoded_body(CAP).unwrap(), b"plain");

    req.headers = HashMap::from([(
        "content-encoding".to_string(),
        vec!["gzip".into(), "gzip".into()],
    )]);
    assert!(matches!(
        req.decoded_body(CAP),
        Err(DecodeError::Undecodable(_))
    ));

    req.headers = HashMap::from([(
        "content-encoding".to_string(),
        vec!["gzip".into()],
    )]);
    req.body = gz(b"via header");
    assert_eq!(req.decoded_body(CAP).unwrap(), b"via header");
}

// ---- strict decoding: trailing bytes, OverCap, empty bodies ----

pub(crate) fn zlib(data: &[u8]) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

pub(crate) fn raw_deflate(data: &[u8]) -> Vec<u8> {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

pub(crate) fn br(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    brotli::CompressorWriter::new(&mut out, 4096, 5, 22)
        .write_all(data)
        .unwrap();
    out
}

pub(crate) fn zst(data: &[u8]) -> Vec<u8> {
    zstd::encode_all(data, 3).unwrap()
}

/// `p` in each coding: (label, content-encoding token, wire bytes).
fn codings(p: &[u8]) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    vec![
        ("gzip", "gzip", gz(p)),
        ("zlib", "deflate", zlib(p)),
        ("raw deflate", "deflate", raw_deflate(p)),
        ("br", "br", br(p)),
        ("zstd", "zstd", zst(p)),
    ]
}

/// About 3 KiB of text: compresses well, decodes past the default cap.
fn page() -> Vec<u8> {
    let mut v = Vec::new();
    for i in 0..100 {
        v.extend_from_slice(
            format!("<p>row {i} host-{i}.example.com</p>\n").as_bytes());
    }
    v
}

fn want_undecodable(r: Result<Vec<u8>, DecodeError>, what: &str) {
    match r {
        Err(DecodeError::Undecodable(_)) => {}
        Ok(v) => panic!("{what}: want Undecodable, got Ok({:?})",
                        String::from_utf8_lossy(&v)),
        Err(e) => panic!("{what}: want Undecodable, got {e:?}"),
    }
}

fn want_trailing_undecodable(enc: &str, wire: &[u8]) {
    for tail in [&b"X"[..], b"\0", b"TRAILING-GARBAGE"] {
        let mut w = wire.to_vec();
        w.extend_from_slice(tail);
        want_undecodable(decode_body(Some(enc), &w, CAP),
                         &format!("{enc} + {tail:?}"));
    }
}

#[test]
fn gzip_any_trailing_bytes_undecodable() {
    want_trailing_undecodable("gzip", &gz(b"gzip body"));
}

#[test]
fn zlib_trailing_bytes_undecodable() {
    want_trailing_undecodable("deflate", &zlib(b"zlib body"));
}

#[test]
fn raw_deflate_trailing_bytes_undecodable() {
    want_trailing_undecodable("deflate", &raw_deflate(b"raw body"));
}

#[test]
fn brotli_trailing_bytes_undecodable() {
    want_trailing_undecodable("br", &br(b"brotli body"));
}

#[test]
fn zstd_trailing_bytes_undecodable() {
    want_trailing_undecodable("zstd", &zst(b"zstd body"));
}

#[test]
fn each_coding_truncated_undecodable() {
    let mut bad = Vec::new();
    for (what, enc, wire) in codings(&page()) {
        for n in [1, wire.len() / 2, wire.len() - 1] {
            match decode_body(Some(enc), &wire[..n], 1 << 20) {
                Err(DecodeError::Undecodable(_)) => {}
                r => bad.push(format!("{what} cut to {n}: {:?}", r.map(|v| v.len()))),
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn brotli_body_over_many_output_buffers() {
    // far more output than one decode call writes: the cap, trailing
    // and truncation checks must hold across calls
    let p = page().repeat(50);
    let wire = br(&p);
    assert_eq!(decode_body(Some("br"), &wire, p.len()).unwrap(), p);
    let r = decode_body(Some("br"), &wire, p.len() - 1);
    assert!(matches!(r, Err(DecodeError::OverCap { .. })), "{r:?}");
    let mut w = wire.clone();
    w.push(0);
    want_undecodable(decode_body(Some("br"), &w, p.len()), "trailing");
    let w = &wire[..wire.len() - 1];
    want_undecodable(decode_body(Some("br"), w, p.len()), "truncated");
}

#[test]
fn zlib_deflate_over_cap() {
    // the zlib reading's OverCap must not turn into a raw-deflate retry
    // (which fails on the zlib header) and come back as Undecodable
    let r = decode_body(Some("deflate"), &zlib(&vec![b'P'; CAP * 4]), CAP);
    assert!(matches!(r, Err(DecodeError::OverCap { cap: CAP })), "{r:?}");

    let p = page();
    let r = decode_body(Some("deflate"), &zlib(&p), p.len() - 1);
    assert!(matches!(r, Err(DecodeError::OverCap { .. })), "{r:?}");
}

#[test]
fn empty_coded_body_is_empty() {
    // HEAD, 204, 304 and empty upstream bodies keep Content-Encoding
    // with no body: a client shows them as empty
    let mut bad = Vec::new();
    for enc in ["gzip", "x-gzip", "deflate", "br", "zstd"] {
        for cap in [0, CAP] {
            match decode_body(Some(enc), b"", cap) {
                Ok(v) if v.is_empty() => {}
                other => bad.push(format!("{enc} cap {cap}: {other:?}")),
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn empty_body_with_an_unknown_coding_undecodable() {
    // only a supported coding makes an empty body decodable
    for enc in ["br2", "compress", "gzip, br"] {
        want_undecodable(decode_body(Some(enc), b"", CAP), enc);
    }
}

#[test]
fn request_empty_coded_body_is_empty() {
    use std::collections::HashMap;

    let req = Request {
        headers: HashMap::from([(
            "content-encoding".to_string(),
            vec!["gzip".into()],
        )]),
        ..Default::default()
    };
    assert_eq!(req.decoded_body(CAP).unwrap(), b"");
}

/// A pre-1.0 (v0.7) zstd frame of `p` in one raw block, declaring a
/// 1 MiB window, built by hand from libzstd's v0.7 frame format
/// (lib/legacy/zstd_v07.c). zstd's legacy decoders accept it: with the
/// crate's default features, decode_body returned exactly `p`. The
/// zstd content coding (RFC 8878) is the 1.0 frame format only.
pub(crate) fn zst_legacy(p: &[u8]) -> Vec<u8> {
    assert!(p.len() < 1 << 16);
    let mut v = vec![
        0x27, 0xb5, 0x2f, 0xfd, // v0.7 magic
        0x00,                   // no dict id, checksum, FCS
        (20 - 10) << 3,         // window log 20
    ];
    v.extend_from_slice(&[0x40, (p.len() >> 8) as u8, p.len() as u8]);
    v.extend_from_slice(p);
    v.extend_from_slice(&[0xc0, 0, 0]); // end of frame
    v
}

#[test]
fn zstd_legacy_frame_undecodable() {
    let p = b"pre-1.0 zstd frame body";
    want_undecodable(decode_body(Some("zstd"), &zst_legacy(p), CAP),
                     "legacy frame");
    // after a valid frame too
    let mut two = zst(p);
    two.extend(zst_legacy(p));
    want_undecodable(decode_body(Some("zstd"), &two, CAP),
                     "frame + legacy frame");
}

/// A large-window brotli stream (1 GiB window, beyond RFC 7932) of `p`.
pub(crate) fn br_large_window(p: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let params = brotli::enc::BrotliEncoderParams {
        quality: 5,
        lgwin: 30,
        large_window: true,
        ..Default::default()
    };
    let mut out = Vec::new();
    brotli::CompressorWriter::with_params(&mut out, 4096, &params)
        .write_all(p)
        .unwrap();
    out
}

#[test]
fn brotli_large_window_undecodable() {
    use std::io::Read;

    let p = b"large-window brotli body";
    let big = br_large_window(p);
    // a valid stream: the crate's default reader takes large windows
    let mut v = Vec::new();
    brotli::Decompressor::new(&big[..], 4096)
        .read_to_end(&mut v)
        .unwrap();
    assert_eq!(v, p, "valid large-window stream");
    // a regular stream at the largest RFC 7932 window passes
    let params = brotli::enc::BrotliEncoderParams {
        quality: 5,
        lgwin: 24,
        ..Default::default()
    };
    let mut wire = Vec::new();
    {
        use std::io::Write;
        brotli::CompressorWriter::with_params(&mut wire, 4096, &params)
            .write_all(p)
            .unwrap();
    }
    assert_eq!(decode_body(Some("br"), &wire, CAP).unwrap(), p);
    want_undecodable(decode_body(Some("br"), &big, CAP), "large window");
}

// ---- regressions that must stay green ----

#[test]
fn each_coding_decodes_up_to_the_cap() {
    let p = page();
    let n = p.len();
    let mut bad = Vec::new();
    for (what, enc, wire) in codings(&p) {
        for cap in [n, n + 1] {
            match decode_body(Some(enc), &wire, cap) {
                Ok(v) if v == p => {}
                other => bad.push(format!("{what} cap {cap}: {other:?}")),
            }
        }
        match decode_body(Some(enc), &wire, n - 1) {
            Err(DecodeError::OverCap { cap }) if cap == n - 1 => {}
            other => bad.push(format!("{what} cap n-1: {other:?}")),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A raw deflate stream whose first two bytes pass the zlib header
/// check: a non-final stored block of one byte, `A`, with set padding
/// bits (`78 01 00 fe ff 41`), then more raw blocks.
pub(crate) fn zlib_looking_raw(p: &[u8]) -> Vec<u8> {
    let mut v = vec![0x78, 0x01, 0x00, 0xfe, 0xff, b'A'];
    v.extend(raw_deflate(p));
    v
}

#[test]
fn raw_deflate_with_a_zlib_looking_header() {
    let p = page();
    let mut want = b"A".to_vec();
    want.extend_from_slice(&p);
    assert_eq!(decode_body(Some("deflate"), &zlib_looking_raw(&p), 4096)
                   .unwrap(),
               want);
    // one stored byte, then a final empty block
    assert_eq!(decode_body(Some("deflate"),
                           b"\x78\x01\x00\xfe\xff\x41\x03\x00", CAP)
                   .unwrap(),
               b"A");
}

/// `p` gzipped with FEXTRA, FNAME and FCOMMENT set, and FHCRC patched
/// in (flate2 does not write it).
pub(crate) fn gz_flags(p: &[u8], extra: &[u8], name: &str, comment: &str)
    -> Vec<u8>
{
    use std::io::Write;
    let mut e = flate2::GzBuilder::new()
        .extra(extra.to_vec())
        .filename(name)
        .comment(comment)
        .write(Vec::new(), flate2::Compression::default());
    e.write_all(p).unwrap();
    let mut v = e.finish().unwrap();
    let hl = 10 + 2 + extra.len() + name.len() + 1 + comment.len() + 1;
    v[3] |= 0x02;
    let mut crc = flate2::Crc::new();
    crc.update(&v[..hl]);
    let c = (crc.sum() as u16).to_le_bytes();
    v.splice(hl..hl, c);
    v
}

#[test]
fn gzip_header_fields_are_skipped() {
    let p = b"gzip body with header fields";
    let wire = gz_flags(p, b"AB\x04\x00test", "index.html", "a comment");
    assert_eq!(decode_body(Some("gzip"), &wire, CAP).unwrap(), p);
}

#[test]
fn gzip_long_header_strings_decode() {
    // no FNAME/FCOMMENT length limit here; the Go SDK refuses 512
    // bytes or more (compress/gzip)
    let p = b"gzip body with a long header string";
    let s = "n".repeat(600);
    for (name, comment) in [(s.as_str(), "c"), ("n", s.as_str())] {
        let wire = gz_flags(p, b"AB\x04\x00test", name, comment);
        assert_eq!(decode_body(Some("gzip"), &wire, CAP).unwrap(), p);
    }
}

#[test]
fn zstd_two_frames_decode_as_one_body() {
    let mut wire = zst(b"frame one ");
    wire.extend(zst(b"frame two"));
    assert_eq!(decode_body(Some("zstd"), &wire, CAP).unwrap(),
               b"frame one frame two");
}

#[test]
fn stacked_codings_undecodable() {
    let wire = gz(b"x");
    for enc in ["gzip,br", "gzip, identity", "identity,gzip", " br , zstd"] {
        want_undecodable(decode_body(Some(enc), &wire, CAP), enc);
    }
}

// ---- corrupt brotli streams ----

/// `wire` through `decode_body` (whole input in one decoder call) and
/// fed in 7, 3 and 1 byte slices.
fn br_feeds(wire: &[u8]) -> Vec<(String, Result<Vec<u8>, DecodeError>)> {
    let mut v = vec![("whole".into(), decode_body(Some("br"), wire, CAP))];
    for max_in in [7, 3, 1] {
        v.push((format!("{max_in} byte slices"),
                crate::decode::whole_body(
                    crate::decode::unbrotli_sliced(wire, CAP, max_in), CAP)));
    }
    v
}

fn want_br_undecodable(wire: &[u8], what: &str) {
    for (feed, r) in br_feeds(wire) {
        want_undecodable(r, &format!("{what}, {feed}"));
    }
}

fn want_br_ok(wire: &[u8], p: &[u8]) {
    for (feed, r) in br_feeds(wire) {
        assert_eq!(r.unwrap(), p, "{feed}");
    }
}

#[test]
fn brotli_nonzero_final_padding_undecodable() {
    // "body": WBITS 22, an uncompressed meta-block, then ISLAST and
    // ISLASTEMPTY (03) and six zero fill bits
    let mut wire = b"\x8b\x01\x80body\x03".to_vec();
    want_br_ok(&wire, b"body");
    // a set fill bit: RFC 7932 section 9.2 makes the stream invalid
    // (libbrotli: PADDING_2)
    wire[7] |= 0x04;
    want_br_undecodable(&wire, "nonzero padding");
}

#[test]
fn brotli_commands_past_the_meta_block_undecodable() {
    // the 96-byte payload below, brotli crate 9.1.3 encoder, quality 1,
    // lgwin 22: one meta-block, MLEN 96 (MLEN-1 starts at bit 7 of
    // byte 0), then an empty last meta-block
    let p = b"<p>7zz6<p>7.example.com6zz2zz2abc5abc2<p>1host-1row \
              4.example.com9.example.com5.example.com5row ";
    let mut wire = vec![
        0x8b, 0x2f, 0x00, 0x00, 0x80, 0xaa, 0xaa, 0xaa, 0xea, 0xff, 0x74, 0xd5,
        0xc3, 0xc5, 0x04, 0x40, 0x05, 0x4c, 0xd5, 0xc0, 0x00, 0x14, 0xf4, 0x74,
        0x57, 0x15, 0x10, 0x00, 0x3b, 0x98, 0x82, 0x08, 0xa8, 0x19, 0x80, 0x2a,
        0x30, 0x38, 0xe1, 0x2e, 0x57, 0xcf, 0x71, 0x18, 0x60, 0x80, 0x01, 0x62,
        0xb0, 0x31, 0xe6, 0xd8, 0x22, 0xd5, 0xc5, 0xeb, 0x05, 0x64, 0xbd, 0x2d,
        0xe9, 0x6e, 0xc3, 0x5f, 0x25, 0xb1, 0x91, 0x01, 0x06, 0xb8, 0x75, 0x49,
        0xad, 0x0b, 0x17, 0xaf, 0xf1, 0xb1, 0xef, 0x3f, 0xe2, 0xb4, 0x15, 0x4e,
        0xd2, 0xbd, 0x7e, 0xee, 0xab, 0x90, 0x82, 0x66, 0xda, 0x0a, 0x03,
    ];
    assert_eq!(p.len(), 96);
    want_br_ok(&wire, p);
    // MLEN 95: the commands write one byte past the meta-block
    // (libbrotli: BLOCK_LENGTH_2)
    wire[0] ^= 0x80;
    want_br_undecodable(&wire, "MLEN one short");
}

// ---- deflate back-references before the output start ----

#[test]
fn deflate_distance_too_far_back_undecodable() {
    // one fixed-Huffman block: literal 'a', a length-3 match, end of
    // block. Byte 2 holds the distance code: 02 is distance 1 ("aaaa"),
    // 62 is distance 4, three bytes before the output start
    // (RFC 1951 section 3.2.3; zlib: "invalid distance too far back").
    // The wrapped streams carry the checksum of "aaaa", or of "a\0\0\0"
    // for distance 4, what a decoder that zero-fills would produce.
    let ok: [(&str, &[u8]); 3] = [
        ("deflate", b"\x4b\x04\x02\x00"),
        ("deflate", b"\x78\x9c\x4b\x04\x02\x00\x03\xce\x01\x85"),
        ("gzip", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x4b\x04\x02\x00\
                   \x45\xe5\x98\xad\x04\x00\x00\x00"),
    ];
    for (enc, wire) in ok {
        assert_eq!(decode_body(Some(enc), wire, CAP).unwrap(), b"aaaa",
                   "{enc} {wire:02x?}");
    }
    let too_far: [(&str, &[u8]); 3] = [
        ("deflate", b"\x4b\x04\x62\x00"),
        ("deflate", b"\x78\x9c\x4b\x04\x62\x00\x01\x88\x00\x62"),
        ("gzip", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x4b\x04\x62\x00\
                   \x7a\x4f\xde\xa2\x04\x00\x00\x00"),
    ];
    for (enc, wire) in too_far {
        want_undecodable(decode_body(Some(enc), wire, CAP),
                         &format!("{enc} {wire:02x?}"));
    }
}

#[test]
fn gzip_reserved_flags_undecodable() {
    // RFC 1952 section 2.3.1.2: a decoder must fail on set reserved FLG
    // bits, in every member
    let one = gz(b"one ");
    let mut both = one.clone();
    both.extend(gz(b"two"));
    assert_eq!(decode_body(Some("gzip"), &both, CAP).unwrap(), b"one two");
    for bit in [0x20, 0x40, 0x80] {
        for flg in [3, one.len() + 3] {
            let mut m = both.clone();
            m[flg] |= bit;
            want_undecodable(decode_body(Some("gzip"), &m, CAP),
                             &format!("FLG {bit:#x} at {flg}"));
        }
    }
}

#[test]
fn zlib_preset_dictionary_undecodable() {
    // 78 bb: FLEVEL 2, FDICT, FCHECK; DICTID 1 (Adler-32 of an empty
    // dictionary); an empty final block; Adler-32 of nothing. The
    // client has no preset dictionary (RFC 1950 section 2.2): not
    // zlib, tried as raw deflate, which these bytes are not.
    let wire = b"\x78\xbb\x00\x00\x00\x01\x03\x00\x00\x00\x00\x01";
    want_undecodable(decode_body(Some("deflate"), wire, CAP), "FDICT");
}

#[test]
fn token_case_folding_is_ascii_only() {
    // content-codings are case-insensitive ASCII tokens: "gzİp"
    // (U+0130, which Unicode lowercases to "i") is not gzip
    let wire = gz(b"body");
    assert_eq!(decode_body(Some("GZip"), &wire, CAP).unwrap(), b"body");
    for enc in ["gzİp", "GZİP"] {
        want_undecodable(decode_body(Some(enc), &wire, CAP), enc);
    }
}

#[test]
fn over_cap_before_a_decode_error() {
    // a body whose valid output passes the cap is OverCap, also with
    // a trailing byte after the stream
    let p = b"body";
    for (what, enc, mut wire) in codings(p) {
        wire.push(b'X');
        let r = decode_body(Some(enc), &wire, p.len() - 1);
        assert!(matches!(r, Err(DecodeError::OverCap { .. })), "{what}: {r:?}");
    }
}

#[test]
fn no_limit_cap_decodes_the_body() {
    // usize::MAX as "no limit": the cap + 1 read limit must not wrap
    let p = page();
    for (what, enc, wire) in codings(&p) {
        assert_eq!(decode_body(Some(enc), &wire, usize::MAX).unwrap(), p,
                   "{what}");
    }
}

// ---- zstd window size ----

/// A zstd frame (RFC 8878 section 3.1.1) of `p` in one raw block, with
/// Window_Descriptor `wd`: window log 10 + (wd >> 3), plus (wd & 7)
/// eighths.
pub(crate) fn zst_window(wd: u8, p: &[u8]) -> Vec<u8> {
    let mut v = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, wd];
    let bh = (p.len() as u32) << 3 | 1; // last block, raw
    v.extend_from_slice(&bh.to_le_bytes()[..3]);
    v.extend_from_slice(p);
    v
}

/// A single-segment zstd frame of `n` bytes of 'z' in RLE blocks: its
/// window is the content size.
pub(crate) fn zst_single_segment(n: usize) -> Vec<u8> {
    let mut v = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0]; // 4-byte FCS
    v.extend_from_slice(&(n as u32).to_le_bytes());
    let mut left = n;
    while left > 0 {
        let k = left.min(128 << 10);
        left -= k;
        let bh = (k as u32) << 3 | 1 << 1 | (left == 0) as u32; // RLE
        v.extend_from_slice(&bh.to_le_bytes()[..3]);
        v.push(b'z');
    }
    v
}

#[test]
fn zstd_window_over_8_mib_undecodable() {
    // RFC 9659 section 3: zstd content coding encoders don't send
    // windows over 8 MB, so a larger one is refused before its window
    // is allocated
    let p = b"zstd window body";
    assert_eq!(decode_body(Some("zstd"), &zst_window(0x68, p), CAP)
                   .unwrap(),
               p, "8 MiB");
    for (wd, what) in [(0x69, "9 MiB"), (0x70, "16 MiB"), (0x90, "256 MiB")] {
        want_undecodable(decode_body(Some("zstd"), &zst_window(wd, p), CAP),
                         what);
    }
    let n = 8 << 20;
    let v = decode_body(Some("zstd"), &zst_single_segment(n), 2 * n)
        .unwrap();
    assert!(v.len() == n && v.iter().all(|&b| b == b'z'),
            "single segment, 8 MiB");
    want_undecodable(
        decode_body(Some("zstd"), &zst_single_segment(n + 1), 2 * n),
        "single segment, 8 MiB + 1");
}

// ---- decoded prefix of an over-cap body ----

fn want_prefix(r: Result<(Vec<u8>, bool), DecodeError>, want: &[u8],
               truncated: bool, what: &str)
{
    match r {
        Ok((v, t)) if v == want && t == truncated => {}
        Ok((v, t)) => panic!("{what}: want {} bytes truncated={truncated}, \
                              got {} bytes truncated={t}",
                             want.len(), v.len()),
        Err(e) => panic!("{what}: want {} bytes, got {e:?}", want.len()),
    }
}

fn want_prefix_undecodable(r: Result<(Vec<u8>, bool), DecodeError>,
                           what: &str)
{
    match r {
        Err(DecodeError::Undecodable(_)) => {}
        Ok((v, t)) => panic!("{what}: want Undecodable, got Ok({} bytes, \
                              truncated={t})", v.len()),
        Err(e) => panic!("{what}: want Undecodable, got {e:?}"),
    }
}

#[test]
fn prefix_of_each_coding_around_the_cap() {
    let p = page();
    let n = p.len();
    for (what, enc, wire) in codings(&p) {
        want_prefix(decode_prefix(Some(enc), &wire, n - 1), &p[..n - 1],
                    true, &format!("{what} cap n-1"));
        want_prefix(decode_prefix(Some(enc), &wire, n), &p, false,
                    &format!("{what} cap n"));
        want_prefix(decode_prefix(Some(enc), &wire, n + 1), &p, false,
                    &format!("{what} cap n+1"));
        want_prefix(decode_prefix(Some(enc), &wire, 100), &p[..100], true,
                    &format!("{what} cap 100"));
        want_prefix(decode_prefix(Some(enc), &wire, 0), b"", true,
                    &format!("{what} cap 0"));
    }
}

#[test]
fn prefix_of_a_brotli_body_over_many_output_buffers() {
    // the cap falls inside a later decoder output buffer
    let p = page().repeat(50);
    let wire = br(&p);
    for cap in [16384 + 1000, 100_000, p.len() - 1] {
        want_prefix(decode_prefix(Some("br"), &wire, cap), &p[..cap], true,
                    &format!("cap {cap}"));
        // the decoder fed one byte per call reaches the cap in between
        want_prefix(crate::decode::unbrotli_sliced(&wire, cap, 1),
                    &p[..cap], true, &format!("cap {cap}, 1 byte slices"));
    }
    want_prefix(decode_prefix(Some("br"), &wire, p.len()), &p, false,
                "cap n");
}

#[test]
fn prefix_of_an_over_cap_zlib_body() {
    // the zlib reading's cap must not turn into a raw-deflate retry
    let p = vec![b'P'; CAP * 4];
    want_prefix(decode_prefix(Some("deflate"), &zlib(&p), CAP), &p[..CAP],
                true, "zlib");
}

#[test]
fn prefix_ignores_bytes_past_the_cap() {
    // decoding stops at the cap: trailing bytes after the stream are
    // not read, as decode_body reports OverCap for them
    let p = b"body";
    for (what, enc, mut wire) in codings(p) {
        wire.push(b'X');
        want_prefix(decode_prefix(Some(enc), &wire, p.len() - 1),
                    &p[..p.len() - 1], true, what);
    }
}

#[test]
fn prefix_of_an_undecodable_body_undecodable() {
    let p = page();
    for (what, enc, wire) in codings(&p) {
        let mut w = wire.clone();
        w.push(b'X');
        want_prefix_undecodable(decode_prefix(Some(enc), &w, 1 << 20),
                                &format!("{what} trailing"));
        for n in [1, wire.len() / 2, wire.len() - 1] {
            want_prefix_undecodable(
                decode_prefix(Some(enc), &wire[..n], 1 << 20),
                &format!("{what} cut to {n}"));
        }
    }
    let wire = gz(&p);
    for enc in ["br2", "compress", "gzip, gzip", "gzip,br"] {
        want_prefix_undecodable(decode_prefix(Some(enc), &wire, CAP), enc);
    }
    want_prefix_undecodable(decode_prefix(Some("gzip"), b"not-gzip", CAP),
                            "not gzip");
}

#[test]
fn prefix_of_an_empty_coded_body_is_empty() {
    for enc in ["gzip", "x-gzip", "deflate", "br", "zstd"] {
        for cap in [0, CAP] {
            want_prefix(decode_prefix(Some(enc), b"", cap), b"", false,
                        &format!("{enc} cap {cap}"));
        }
    }
    want_prefix_undecodable(decode_prefix(Some("br2"), b"", CAP), "br2");
}

#[test]
fn prefix_of_a_plain_body_is_the_whole_body() {
    // the cap bounds decoding only, as in decode_body
    let p = page();
    for enc in [None, Some("identity"), Some("")] {
        want_prefix(decode_prefix(enc, &p, 100), &p, false,
                    &format!("{enc:?}"));
    }
}

#[test]
fn prefix_with_no_limit_cap() {
    let p = page();
    for (what, enc, wire) in codings(&p) {
        want_prefix(decode_prefix(Some(enc), &wire, usize::MAX), &p, false,
                    what);
    }
}

#[test]
fn request_decoded_prefix_header_rules() {
    use std::collections::HashMap;

    let p = page();
    let mut req = Request {
        body: p.clone(),
        ..Default::default()
    };
    want_prefix(req.decoded_prefix(100), &p, false, "no header");

    req.headers = HashMap::from([(
        "content-encoding".to_string(),
        vec!["gzip".into()],
    )]);
    req.body = gz(&p);
    want_prefix(req.decoded_prefix(100), &p[..100], true, "gzip");
    want_prefix(req.decoded_prefix(p.len()), &p, false, "gzip cap n");

    req.headers = HashMap::from([(
        "content-encoding".to_string(),
        vec!["gzip".into(), "gzip".into()],
    )]);
    want_prefix_undecodable(req.decoded_prefix(CAP), "duplicated");
}
