//! Fixtures of the leak_watch test crates that include the example's
//! `watch` module: response NOTIFYs (taps and held responses), a watch
//! with the test list and sink drivers. Included as
//! `#[path = "common/tap.rs"] mod tap;`.

use std::net::IpAddr;
use std::sync::mpsc::{sync_channel, Receiver};

use xngin_rs::{
    enc_kv, enc_varint, AgentHandler, Flow, NotifyView, Value, Verdict, FL_NOTIFY_ASYNC,
    FL_NOTIFY_HAS_BODY,
};

use crate::common::MAX_DECODED;
use crate::phrases::Matcher;
use crate::watch::{Action, Watch};

/// An `http-response` NOTIFY of a tap, in the engine's shape:
/// `content-type` and `content-length` are top-level fields (never in
/// `headers`), the host is only in `req-headers`.
#[derive(Clone)]
pub struct Notify {
    pub status: u64,
    pub http_version: Option<String>,
    pub method: String,
    pub uri: String,
    pub request_id: Option<String>,
    pub src_ip: Option<IpAddr>,
    /// the top-level `content-type` field
    pub ct: Option<String>,
    /// the top-level `content-length` field
    pub content_length: Option<u64>,
    /// `headers` entries other than `content-encoding`, in order, before
    /// those
    pub res_headers: Vec<(String, String)>,
    /// one `content-encoding` header entry each
    pub ces: Vec<String>,
    /// each `content-encoding` entry in a `headers` field of its own (a
    /// repeated KVL field)
    pub ces_split: bool,
    /// `req-headers`, in order; None: no such field (filtered out, or
    /// dropped by the engine to fit the frame)
    pub req_headers: Option<Vec<(String, String)>>,
    /// the frame's flags
    pub flags: u32,
}

impl Default for Notify {
    fn default() -> Self {
        Notify {
            status: 500,
            http_version: Some("1.1".into()),
            method: "GET".into(),
            uri: "/p?x=1".into(),
            request_id: Some("rid-1".into()),
            src_ip: None,
            ct: Some("text/html".into()),
            content_length: None,
            res_headers: Vec::new(),
            ces: Vec::new(),
            ces_split: false,
            req_headers: Some(vec![("host".into(), "shop.example".into())]),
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
        if let Some(v) = &self.http_version {
            enc_kv(&mut p, "http-version", &Value::Str(v.clone()));
        }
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
        let kvl = |h: &[(String, String)]| {
            let e = h.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone())));
            Value::Kvl(e.collect())
        };
        let ce = |e: &String| ("content-encoding".to_string(), e.clone());
        let ces: Vec<(String, String)> = self.ces.iter().map(ce).collect();
        if self.ces_split {
            enc_kv(&mut p, "headers", &kvl(&self.res_headers));
            for e in &ces {
                enc_kv(&mut p, "headers", &kvl(std::slice::from_ref(e)));
            }
        } else {
            enc_kv(
                &mut p,
                "headers",
                &kvl(&[&self.res_headers[..], &ces].concat()),
            );
        }
        if let Some(ct) = &self.ct {
            enc_kv(&mut p, "content-type", &Value::Str(ct.clone()));
        }
        if let Some(n) = self.content_length {
            enc_kv(&mut p, "content-length", &Value::Uint(n));
        }
        if let Some(rh) = &self.req_headers {
            enc_kv(&mut p, "req-headers", &kvl(rh));
        }
        p
    }

    pub fn view(&self) -> NotifyView {
        NotifyView::parse(&self.payload(), self.flags).unwrap()
    }

    /// This NOTIFY as a held response's (`xngin_response on`): `HAS_BODY`
    /// without `ASYNC`.
    pub fn held(self) -> Notify {
        Notify {
            flags: FL_NOTIFY_HAS_BODY,
            ..self
        }
    }
}

/// A tap with one Content-Encoding header (none for `""`).
pub fn view(ce: &str) -> NotifyView {
    Notify::ce(ce).view()
}

/// A held response with one Content-Encoding header (none for `""`).
pub fn held_view(ce: &str) -> NotifyView {
    Notify::ce(ce).held().view()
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

/// [`pm_watch`] with `action`.
pub fn pm_watch_action(action: Action) -> (Watch, Receiver<String>) {
    let (w, rx) = pm_watch();
    (w.with_action(action), rx)
}

/// The next event: one line, valid JSON, a `transaction` object.
pub fn event(rx: &Receiver<String>) -> serde_json::Value {
    event_of(&rx.try_recv().expect("event"))
}

/// Event `line` parsed, after checking it is one line (no raw U+0085,
/// U+2028 or U+2029 either: some JSON-lines readers split on them).
pub fn event_of(line: &str) -> serde_json::Value {
    assert!(
        !line.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']),
        "one line: {line:?}"
    );
    let v: serde_json::Value =
        serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    assert!(v["transaction"].is_object(), "{line}");
    assert_eq!(v.as_object().unwrap().len(), 1, "{line}");
    v
}

/// The value at `path` (`/`-separated, array indexes as numbers) under
/// the event's `transaction`; `Null` when absent.
pub fn at<'a>(e: &'a serde_json::Value, path: &str) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    e.pointer(&format!("/transaction/{path}")).unwrap_or(&NULL)
}

/// The first line that matched: `messages[0].message`.
pub fn matched(e: &serde_json::Value) -> &serde_json::Value {
    at(e, "messages/0/message")
}

/// Assert event `e`'s `time_stamp` has ctime's form
/// (`Tue Dec 15 13:27:25 2026`).
pub fn assert_time_stamp(e: &serde_json::Value) {
    let ts = at(e, "time_stamp").as_str().expect("time_stamp");
    let f: Vec<&str> = ts.split_whitespace().collect();
    assert!(
        ts.len() == 24
            && f.len() == 5
            && f[3].len() == 8
            && f[3].split(':').count() == 3
            && f[4].parse::<u32>().is_ok_and(|y| y > 2000),
        "{ts}"
    );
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
        if !matches!(s.chunk(c), Flow::Continue) {
            return (n, true);
        }
    }
    let fin = s.finish(truncated);
    // a tap never gets a verdict, whatever the action
    assert!(!v.is_async() || fin.is_none(), "a tap's finish: {fin:?}");
    (n, false)
}

/// How a held response's sink ended.
#[derive(Debug)]
pub enum Held {
    /// [`Flow::Stop`] from `chunk`: a plain `allow` before `LAST`
    Stop,
    /// [`Flow::Verdict`] from `chunk`
    Verdict(Verdict),
    /// what `finish` returned at `LAST`
    Finish(Option<Verdict>),
}

impl Held {
    /// The verdict the SDK sends: None for a plain `allow`.
    pub fn verdict(&self) -> Option<&Verdict> {
        match self {
            Held::Stop | Held::Finish(None) => None,
            Held::Verdict(v) | Held::Finish(Some(v)) => Some(v),
        }
    }
}

/// Drive a held response's sink like the SDK: BODY frames of `size`,
/// then `finish` (never TRUNCATED: a held body over `xngin_res_body_max`
/// is ABORTed instead) unless a frame ended it. (frames fed, the ending)
pub fn drive_held(w: &Watch, v: &NotifyView, body: &[u8], size: usize) -> (usize, Held) {
    drive_held_iter(w, v, body.chunks(size.max(1)))
}

/// [`drive_held`] with the frames given.
pub fn drive_held_pieces(w: &Watch, v: &NotifyView, pieces: &[&[u8]]) -> (usize, Held) {
    drive_held_iter(w, v, pieces.iter().copied())
}

fn drive_held_iter<'a>(
    w: &Watch,
    v: &NotifyView,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> (usize, Held) {
    assert!(!v.is_async(), "a held response");
    let mut s = w.body_sink(v).expect("a sink for a held response");
    let mut n = 0;
    for c in pieces {
        n += 1;
        match s.chunk(c) {
            Flow::Continue => {}
            Flow::Stop => return (n, Held::Stop),
            Flow::Verdict(v) => return (n, Held::Verdict(*v)),
        }
    }
    (n, Held::Finish(s.finish(false)))
}

/// Assert event `e`'s `mode` and `action`, and the ModSecurity fields
/// that go with them: a deny (a held response under `--action deny`)
/// is `secrules_engine` `On` and `is_interrupted`; anything else, a tap
/// under `--action deny` included, is `DetectionOnly` and not
/// interrupted.
pub fn assert_mode_action(e: &serde_json::Value, mode: &str, action: &str) {
    assert_eq!(
        (
            at(e, "leak_watch/mode").as_str(),
            at(e, "leak_watch/action").as_str()
        ),
        (Some(mode), Some(action)),
        "{e}"
    );
    let deny = action == "deny";
    assert_eq!(
        (
            at(e, "producer/secrules_engine").as_str(),
            at(e, "is_interrupted").as_bool()
        ),
        (Some(if deny { "On" } else { "DetectionOnly" }), Some(deny)),
        "{e}"
    );
}

/// Assert `v` is the deny leak_watch sends: `status`, reason `leak`.
pub fn assert_leak_deny(v: Option<&Verdict>, status: i32) {
    let v = v.expect("a deny verdict");
    assert_eq!(v.action, "deny");
    assert_eq!(v.status, Some(status));
    assert_eq!(v.reason.as_deref(), Some("leak"));
}
