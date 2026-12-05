//! Fixtures shared by the leak_watch test crates: Content-Encoding
//! encoders, bodies, a pseudo-random sequence and sizes. Nothing here
//! needs the example; the NOTIFYs and the sink driver, which need its
//! `watch` module, are in `tap.rs`.

use std::io::Write;

use flate2::Compression;

/// The `--max-decoded` most cases run with: 64 KiB (the example's
/// default is 256 KiB).
pub const MAX_DECODED: usize = 64 * 1024;

/// A BODY payload of a 16 KiB frame (the SDK's default max frame).
pub const FRAME: usize = 16 * 1024 - 32;

/// The level of every deflate-based coding (gzip, zlib, raw deflate).
const DEFLATE_LEVEL: Compression = Compression::new(6);

/// The zstd level.
const ZSTD_LEVEL: i32 = 3;

/// A brotli encoder: 4 KiB buffer, quality 5, 4 MiB window.
fn br_writer<W: Write>(w: W) -> brotli::CompressorWriter<W> {
    brotli::CompressorWriter::new(w, 4096, 5, 22)
}

/// The next value of a 64-bit LCG with state `x`.
pub fn lcg(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
    *x
}

pub fn gz(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), DEFLATE_LEVEL);
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn zlib(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), DEFLATE_LEVEL);
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn raw_deflate(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), DEFLATE_LEVEL);
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn br(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = br_writer(&mut out);
        w.write_all(d).unwrap();
    }
    out
}

pub fn zst(d: &[u8]) -> Vec<u8> {
    zstd::encode_all(d, ZSTD_LEVEL).unwrap()
}

/// `d` in the coding `enc`: "" (identity), "gzip", "zlib" (the
/// `deflate` coding, zlib-wrapped), "deflate" (raw), "br" or "zstd".
pub fn encode(enc: &str, d: &[u8]) -> Vec<u8> {
    match enc {
        "" => d.to_vec(),
        "gzip" => gz(d),
        "zlib" => zlib(d),
        "deflate" => raw_deflate(d),
        "br" => br(d),
        "zstd" => zst(d),
        _ => unreachable!("{enc}"),
    }
}

/// The `content-encoding` value for an [`encode`] coding name.
pub fn header(enc: &str) -> &str {
    match enc {
        "zlib" => "deflate",
        e => e,
    }
}

/// `a` then `b` in the coding `enc` (as [`encode`]), with a flush
/// between them (deflate sync flush, brotli flush, zstd block end), and
/// the offset of the flush: the wire bytes up to it decode to exactly
/// `a`. Cutting the BODY frames there puts the decoded boundary between
/// `a` and `b`, whatever the coding.
pub fn flushed_between(enc: &str, a: &[u8], b: &[u8]) -> (Vec<u8>, usize) {
    fn two<W: Write>(mut w: W, a: &[u8], b: &[u8], len: impl Fn(&W) -> usize) -> (W, usize) {
        w.write_all(a).unwrap();
        w.flush().unwrap();
        let cut = len(&w);
        w.write_all(b).unwrap();
        (w, cut)
    }
    match enc {
        "" => ([a, b].concat(), a.len()),
        "gzip" => {
            let w = flate2::write::GzEncoder::new(Vec::new(), DEFLATE_LEVEL);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        "zlib" => {
            let w = flate2::write::ZlibEncoder::new(Vec::new(), DEFLATE_LEVEL);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        "deflate" => {
            let w = flate2::write::DeflateEncoder::new(Vec::new(), DEFLATE_LEVEL);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        "br" => {
            let w = br_writer(Vec::new());
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.into_inner(), cut)
        }
        "zstd" => {
            let w = zstd::stream::write::Encoder::new(Vec::new(), ZSTD_LEVEL).unwrap();
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        _ => unreachable!("{enc}"),
    }
}

/// `p` encoded and flushed to a byte boundary (deflate sync flush, a
/// brotli flush, a zstd block end), then a block header of a reserved
/// type: valid output first, then a hard failure.
pub fn valid_then_corrupt(enc: &str, p: &[u8]) -> Vec<u8> {
    let (wire, cut) = flushed_between(enc, p, b"");
    let mut v = wire[..cut].to_vec();
    v.extend_from_slice(match enc {
        // BFINAL 0, BTYPE 11
        "gzip" | "zlib" | "deflate" => &[0x06][..],
        // ISLAST 0, MNIBBLES 11 (metadata), reserved bit set
        "br" => &[0x0e],
        // block type 3 (reserved)
        "zstd" => &[0x06, 0x00, 0x00],
        _ => unreachable!("{enc}"),
    });
    v
}

/// A page of HTML rows, `n` bytes, with nothing a test list matches.
pub fn page(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = 0;
    while v.len() < n {
        v.extend_from_slice(format!("<p>row {i} item-{i}.example.com</p>\n").as_bytes());
        i += 1;
    }
    v.truncate(n);
    v
}

/// Pseudo-random lower-case text, `n` bytes (barely compressible).
pub fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 7;
    (0..n)
        .map(|_| b"abcdefghijklmnopqrstuvwxyz .<>/"[(lcg(&mut x) >> 59) as usize % 31])
        .collect()
}

/// `data` in pieces of `sizes` (cycled).
pub fn chunk_cycle<'a>(data: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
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
