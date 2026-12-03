//! decode_body unit tests (SPEC §4.5 agent-side contract).

use crate::decode::{decode_body, DecodeError};
use crate::server::Request;

const CAP: usize = 1024;

fn gz(data: &[u8]) -> Vec<u8> {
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

    let mut req = Request::default();
    req.body = b"plain".to_vec();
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
