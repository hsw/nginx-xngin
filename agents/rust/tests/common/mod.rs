//! Fixtures shared by the leak_watch test crates that include the
//! example's `phrases` and `watch` modules: Content-Encoding encoders,
//! bodies, response NOTIFYs and a sink driver.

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
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) as usize % 31]
        })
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

// ---------- response NOTIFYs ----------

use std::net::IpAddr;
use std::sync::mpsc::{sync_channel, Receiver};

use xngin_rs::{
    enc_kv, enc_varint, AgentHandler, Flow, NotifyView, Value, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY,
};

use crate::phrases::Matcher;
use crate::watch::Watch;

/// An `http-response` NOTIFY of a tap, in the engine's shape:
/// `content-type` is a top-level field (never in `headers`), the host is
/// only in `req-headers`.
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

    /// The encoded NOTIFY payload.
    pub fn payload(&self) -> Vec<u8> {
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
        let ce = |e: &String| ("content-encoding".to_string(), Value::Str(e.clone()));
        if self.ces_split {
            enc_kv(&mut p, "headers", &Value::Kvl(Vec::new()));
            for e in &self.ces {
                enc_kv(&mut p, "headers", &Value::Kvl(vec![ce(e)]));
            }
        } else {
            enc_kv(
                &mut p,
                "headers",
                &Value::Kvl(self.ces.iter().map(ce).collect()),
            );
        }
        if let Some(ct) = &self.ct {
            enc_kv(&mut p, "content-type", &Value::Str(ct.clone()));
        }
        let rh = self
            .req_headers
            .iter()
            .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
            .collect();
        enc_kv(&mut p, "req-headers", &Value::Kvl(rh));
        p
    }

    pub fn view(&self) -> NotifyView {
        NotifyView::parse(&self.payload(), self.flags).unwrap()
    }
}

/// A tap with one Content-Encoding header (none for `""`).
pub fn view(ce: &str) -> NotifyView {
    Notify::ce(ce).view()
}

// ---------- the sink ----------

/// No suffix of one phrase is a prefix of another (ASCII case folded).
pub const LIST: &str = "SQL syntax error\nTraceback (most recent call last)\nFatal error\n";

/// [`LIST`] as `--pm-file`, `--pm-icase`.
pub fn pm() -> Matcher {
    Matcher::pm(LIST, true).unwrap()
}

/// A watch with `--max-decoded` `max_decoded` and an event queue of 64.
pub fn watch_with(m: Matcher, max_decoded: usize) -> (Watch, Receiver<String>) {
    let (tx, rx) = sync_channel(64);
    (Watch::new(m, max_decoded, tx), rx)
}

/// [`pm`] at the default `--max-decoded` (64 KiB).
pub fn pm_watch() -> (Watch, Receiver<String>) {
    watch_with(pm(), 64 * 1024)
}

/// The next event: one line, valid JSON.
pub fn event(rx: &Receiver<String>) -> serde_json::Value {
    let line = rx.try_recv().expect("event");
    assert!(
        !line.contains('\n') && !line.contains('\r'),
        "one line: {line:?}"
    );
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
}

/// Drive a sink like the SDK: BODY frames of `size`, then finish with the
/// TRUNCATED flag unless it stopped. (frames fed, stopped)
pub fn drive(
    w: &Watch,
    v: &NotifyView,
    body: &[u8],
    size: usize,
    truncated: bool,
) -> (usize, bool) {
    drive_iter(w, v, body.chunks(size.max(1)), truncated)
}

/// [`drive`] with the frames given.
pub fn drive_pieces(w: &Watch, v: &NotifyView, pieces: &[&[u8]], truncated: bool) -> (usize, bool) {
    drive_iter(w, v, pieces.iter().copied(), truncated)
}

fn drive_iter<'a>(
    w: &Watch,
    v: &NotifyView,
    pieces: impl IntoIterator<Item = &'a [u8]>,
    truncated: bool,
) -> (usize, bool) {
    let mut s = w.body_sink(v).expect("a sink for a response tap");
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
