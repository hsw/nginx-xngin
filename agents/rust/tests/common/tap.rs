//! Fixtures of the leak_watch test crates that include the example's
//! `watch` module: response NOTIFYs, a watch with the test list and a
//! sink driver. Included as `#[path = "common/tap.rs"] mod tap;`.

use std::net::IpAddr;
use std::sync::mpsc::{sync_channel, Receiver};

use xngin_rs::{
    enc_kv, enc_varint, AgentHandler, Flow, NotifyView, Value, FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY,
};

use crate::common::MAX_DECODED;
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

/// [`pm`] at a 64 KiB `--max-decoded` ([`MAX_DECODED`]).
pub fn pm_watch() -> (Watch, Receiver<String>) {
    watch_with(pm(), MAX_DECODED)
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
        if matches!(s.chunk(c), Flow::Stop) {
            return (n, true);
        }
    }
    s.finish(truncated);
    (n, false)
}
