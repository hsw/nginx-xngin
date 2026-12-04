//! Content-Encoding fixtures shared by the leak_watch test crates.

use std::io::Write;

use flate2::Compression;

pub fn gz(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), Compression::new(6));
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn zlib(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), Compression::new(6));
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn raw_deflate(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), Compression::new(6));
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
    let lvl = Compression::new(6);
    match enc {
        "" => ([a, b].concat(), a.len()),
        "gzip" => {
            let w = flate2::write::GzEncoder::new(Vec::new(), lvl);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        "zlib" => {
            let w = flate2::write::ZlibEncoder::new(Vec::new(), lvl);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        "deflate" => {
            let w = flate2::write::DeflateEncoder::new(Vec::new(), lvl);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.finish().unwrap(), cut)
        }
        "br" => {
            let w = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            let (w, cut) = two(w, a, b, |w| w.get_ref().len());
            (w.into_inner(), cut)
        }
        "zstd" => {
            let w = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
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
        _ => unreachable!("{enc}"),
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
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) as usize % 31]
        })
        .collect()
}

// ---------- response NOTIFYs ----------

use std::net::IpAddr;

use xngin_rs::{
    enc_kv, enc_varint, NotifyView, Request, Value, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY,
};

/// Three bytes [`Notify::view`] turns into `ff fe fd` after encoding:
/// put them in a STR value to make it invalid UTF-8, as the engine may
/// send it (a STR is the client's bytes, unchecked).
pub const NOT_UTF8: &str = "\x7f\x7f\x7f";

/// An `http-response` NOTIFY of a tap, as the engine sends it; the same
/// fields as a [`NotifyView`] (the sink path) or a [`Request`] (the
/// `handle` path).
#[derive(Clone)]
pub struct Notify {
    pub status: u64,
    pub method: String,
    pub uri: String,
    pub request_id: Option<String>,
    pub src_ip: Option<IpAddr>,
    /// the top-level `content-type` field
    pub ct: Option<String>,
    /// one `content-encoding` header entry each
    pub ces: Vec<String>,
    /// each `content-encoding` entry in a `headers` field of its own (a
    /// repeated KVL field)
    pub ces_split: bool,
    /// a `content-length` response header
    pub cl_header: Option<usize>,
    /// the engine's declared length: `body-len`
    pub body_len: Option<u64>,
    /// `req-headers`, in order
    pub req_headers: Vec<(String, String)>,
    /// the frame's flags
    pub flags: u32,
}

impl Default for Notify {
    fn default() -> Self {
        Notify {
            status: 500,
            method: "GET".into(),
            uri: "/p?x=1".into(),
            request_id: Some("rid-1".into()),
            src_ip: None,
            ct: Some("text/html".into()),
            ces: Vec::new(),
            ces_split: false,
            cl_header: None,
            body_len: None,
            req_headers: vec![("host".into(), "shop.example".into())],
            flags: FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY,
        }
    }
}

impl Notify {
    /// One `content-encoding` header (none for `""`).
    pub fn ce(enc: &str) -> Notify {
        let mut n = Notify::default();
        if !enc.is_empty() {
            n.ces.push(enc.into());
        }
        n
    }

    pub fn view(&self) -> NotifyView {
        let mut p = Vec::new();
        enc_varint(&mut p, "http-response".len() as u64);
        p.extend_from_slice(b"http-response");
        enc_kv(&mut p, "status", &Value::Uint(self.status));
        enc_kv(&mut p, "method", &Value::Str(self.method.clone()));
        enc_kv(&mut p, "uri", &Value::Str(self.uri.clone()));
        if let Some(r) = &self.request_id {
            enc_kv(&mut p, "request-id", &Value::Str(r.clone()));
        }
        match self.src_ip {
            Some(IpAddr::V4(a)) => enc_kv(&mut p, "src-ip", &Value::Ipv4(a)),
            Some(IpAddr::V6(a)) => enc_kv(&mut p, "src-ip", &Value::Ipv6(a)),
            None => {}
        }
        if let Some(ct) = &self.ct {
            enc_kv(&mut p, "content-type", &Value::Str(ct.clone()));
        }
        if let Some(n) = self.cl_header {
            enc_kv(&mut p, "content-length", &Value::Uint(n as u64));
        }
        let mut hdrs = Vec::new();
        if let Some(ct) = &self.ct {
            hdrs.push(("content-type".to_string(), Value::Str(ct.clone())));
        }
        if let Some(n) = self.cl_header {
            hdrs.push(("content-length".into(), Value::Str(n.to_string())));
        }
        let ce = |e: &String| ("content-encoding".to_string(), Value::Str(e.clone()));
        if self.ces_split {
            enc_kv(&mut p, "headers", &Value::Kvl(hdrs));
            for e in &self.ces {
                enc_kv(&mut p, "headers", &Value::Kvl(vec![ce(e)]));
            }
        } else {
            hdrs.extend(self.ces.iter().map(ce));
            enc_kv(&mut p, "headers", &Value::Kvl(hdrs));
        }
        let rh = self
            .req_headers
            .iter()
            .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
            .collect();
        enc_kv(&mut p, "req-headers", &Value::Kvl(rh));
        if let Some(n) = self.body_len {
            enc_kv(&mut p, "body-len", &Value::Uint(n));
        }
        let mark = NOT_UTF8.as_bytes();
        let mut i = 0;
        while i + mark.len() <= p.len() {
            if &p[i..i + mark.len()] == mark {
                p[i..i + mark.len()].copy_from_slice(b"\xff\xfe\xfd");
                i += mark.len();
            } else {
                i += 1;
            }
        }
        NotifyView::parse(&p, self.flags).unwrap()
    }

    /// The same NOTIFY with its BODY frames, as `handle` gets it.
    pub fn request(&self, body: &[u8], truncated: bool) -> Request {
        let mut r = Request {
            msg: "http-response".into(),
            body: body.to_vec(),
            async_mode: self.flags & FL_NOTIFY_ASYNC != 0,
            body_truncated: truncated,
            ..Default::default()
        };
        r.fields.insert("status".into(), Value::Uint(self.status));
        r.fields
            .insert("method".into(), Value::Str(self.method.clone()));
        r.fields.insert("uri".into(), Value::Str(self.uri.clone()));
        if let Some(id) = &self.request_id {
            r.fields.insert("request-id".into(), Value::Str(id.clone()));
        }
        match self.src_ip {
            Some(IpAddr::V4(a)) => {
                r.fields.insert("src-ip".into(), Value::Ipv4(a));
            }
            Some(IpAddr::V6(a)) => {
                r.fields.insert("src-ip".into(), Value::Ipv6(a));
            }
            None => {}
        }
        if let Some(ct) = &self.ct {
            r.fields
                .insert("content-type".into(), Value::Str(ct.clone()));
            r.headers.insert("content-type".into(), vec![ct.clone()]);
        }
        if let Some(n) = self.cl_header {
            r.fields
                .insert("content-length".into(), Value::Uint(n as u64));
            r.headers
                .insert("content-length".into(), vec![n.to_string()]);
        }
        if !self.ces.is_empty() {
            r.headers
                .insert("content-encoding".into(), self.ces.clone());
        }
        if let Some(n) = self.body_len {
            r.fields.insert("body-len".into(), Value::Uint(n));
        }
        let rh = self
            .req_headers
            .iter()
            .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
            .collect();
        r.fields.insert("req-headers".into(), Value::Kvl(rh));
        r
    }
}
