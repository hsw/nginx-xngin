//! Content-Encoding test encoders shared by the min_waf test crates.

use std::io::Write;

pub fn gz(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(),
                                              flate2::Compression::new(6));
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn zlib(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(),
                                                flate2::Compression::new(6));
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn raw_deflate(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(
        Vec::new(), flate2::Compression::new(6));
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn br(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        w.write_all(d).unwrap();
    }
    out
}

pub fn zst(d: &[u8]) -> Vec<u8> {
    zstd::encode_all(d, 3).unwrap()
}

/// `p` encoded and flushed to a byte boundary (deflate sync flush, a
/// brotli flush, a zstd block end), then a block header of a reserved
/// type: valid output first, then a hard failure.
pub fn valid_then_corrupt(enc: &str, p: &[u8]) -> Vec<u8> {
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
            let mut e = zstd::stream::write::Encoder::new(Vec::new(), 3)
                .unwrap();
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
