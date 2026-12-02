//! Server-level tests over tokio duplex streams: handshake, head-of-line
//! independence, and the early-verdict path.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Notify;

use crate::proto::*;
use crate::server::*;
use crate::sink::*;

fn notify_payload(msg: &str, kvs: &[(&str, Value)]) -> Vec<u8> {
    let mut p = Vec::new();
    enc_varint(&mut p, msg.len() as u64);
    p.extend_from_slice(msg.as_bytes());
    for (k, v) in kvs {
        enc_kv(&mut p, k, v);
    }
    p
}

async fn send(c: &mut DuplexStream, f: &Frame) {
    c.write_all(&f.marshal()).await.unwrap();
}

/// Read frames until one matches `want`; returns every frame seen so
/// callers can assert on ordering.
async fn read_through(c: &mut DuplexStream, want_typ: u8, want_sid: u64) -> Vec<Frame> {
    let mut buf = Vec::new();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = c.read_buf(&mut buf).await.unwrap();
            assert!(n > 0, "conn closed waiting for type {want_typ}");
            for f in feed(&mut buf).unwrap() {
                let done = f.typ == want_typ && f.sid == want_sid;
                out.push(f);
                if done {
                    return;
                }
            }
        }
    })
    .await
    .expect("timed out waiting for frame");
    out
}

fn spawn_conn<H: AgentHandler>(handler: H) -> DuplexStream {
    spawn_conn_with(handler, 256)
}

fn spawn_conn_with<H: AgentHandler>(handler: H, max_streams: u32)
    -> DuplexStream
{
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(conn(
        Box::new(server),
        Arc::new(handler),
        Arc::new("test-agent/1".to_string()),
        max_streams,
        DEFAULT_MAX_FRAME,
        None,
    ));
    client
}

/// A raw STR KV whose bytes need not be UTF-8.
fn raw_str_kv(out: &mut Vec<u8>, k: &str, v: &[u8]) {
    enc_varint(out, k.len() as u64);
    out.extend_from_slice(k.as_bytes());
    out.push(0x09);
    enc_varint(out, v.len() as u64);
    out.extend_from_slice(v);
}

fn reason(f: &Frame) -> Option<Value> {
    f.kvs().unwrap().into_iter().find(|(k, _)| k == "reason").map(|kv| kv.1)
}

async fn handshake(c: &mut DuplexStream) {
    send(
        c,
        &Frame::new(FT_ENGINE_HELLO, 0, 0, 0, {
            let mut p = Vec::new();
            enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
            p
        }),
    )
    .await;
    read_through(c, FT_AGENT_HELLO, 0).await;
}

struct Gated {
    gate: Arc<Notify>,
}

#[async_trait]
impl AgentHandler for Gated {
    async fn handle(&self, req: &Request) -> Verdict {
        if req.get("uri") == Some("/slow") {
            self.gate.notified().await;
        }
        Verdict::allow()
    }
}

/// A blocked handler on one stream must not delay verdicts for other
/// streams — the whole point of spawning decide tasks.
#[tokio::test]
async fn slow_handler_does_not_stall_others() {
    let gate = Arc::new(Notify::new());
    let mut c = spawn_conn(Gated { gate: gate.clone() });
    handshake(&mut c).await;

    send(
        &mut c,
        &Frame::new(
            FT_NOTIFY,
            0,
            1,
            0,
            notify_payload("http-request", &[("uri", Value::Str("/slow".into()))]),
        ),
    )
    .await;
    // sid 3 lands while sid 1's handler is parked on the gate
    send(
        &mut c,
        &Frame::new(
            FT_NOTIFY,
            0,
            3,
            0,
            notify_payload("http-request", &[("uri", Value::Str("/fast".into()))]),
        ),
    )
    .await;

    read_through(&mut c, FT_VERDICT, 3).await;

    gate.notify_waiters();
    read_through(&mut c, FT_VERDICT, 1).await;
}

struct Early;

#[async_trait]
impl AgentHandler for Early {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::deny(500, "handle must not run")
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        assert!(req.body.is_empty());
        let mut v = Verdict::allow();
        v.reason = Some("early".into());
        Some(v)
    }
}

#[tokio::test]
async fn early_verdict_precedes_body() {
    let mut c = spawn_conn(Early);
    handshake(&mut c).await;

    send(
        &mut c,
        &Frame::new(
            FT_NOTIFY,
            FL_NOTIFY_HAS_BODY,
            1,
            0,
            notify_payload("http-request", &[("method", Value::Str("POST".into()))]),
        ),
    )
    .await;

    let f = read_through(&mut c, FT_VERDICT, 1).await.remove(0);
    let kvs = f.kvs().unwrap();
    assert_eq!(
        kvs.iter().find(|(k, _)| k == "reason"),
        Some(&("reason".to_string(), Value::Str("early".into())))
    );

    // BODY after the verdict is ignored; the conn still answers PING.
    send(
        &mut c,
        &Frame::new(FT_BODY, FL_BODY_LAST, 1, 0, b"late".to_vec()),
    )
    .await;
    send(&mut c, &Frame::new(FT_PING, 0, 0, 0, b"x".to_vec())).await;
    for f in read_through(&mut c, FT_PONG, 0).await {
        assert_ne!(f.typ, FT_VERDICT, "verdict for a decided stream");
    }
}

// ---------- streaming body sinks ----------

#[derive(Debug, PartialEq)]
enum Ev {
    Open(String),
    Chunk(Vec<u8>),
    Finish(bool),
    Drop,
}

type Log = Arc<std::sync::Mutex<Vec<Ev>>>;

struct Rec {
    log: Log,
    stop_on: Option<&'static [u8]>,
}

impl BodySink for Rec {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        self.log.lock().unwrap().push(Ev::Chunk(data.to_vec()));
        match self.stop_on {
            Some(s) if data == s => Flow::Stop,
            _ => Flow::Continue,
        }
    }

    fn finish(self: Box<Self>, truncated: bool) {
        self.log.lock().unwrap().push(Ev::Finish(truncated));
    }
}

impl Drop for Rec {
    fn drop(&mut self) {
        self.log.lock().unwrap().push(Ev::Drop);
    }
}

/// Sinks for "tap" NOTIFYs; every other stream goes to `handle`, which
/// answers deny so a misrouted stream is visible in its verdict.
struct Sinker {
    log: Log,
    stop_on: Option<&'static [u8]>,
}

#[async_trait]
impl AgentHandler for Sinker {
    async fn handle(&self, req: &Request) -> Verdict {
        Verdict::deny(403, &format!("handle:{}:{}", req.msg, req.body.len()))
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        if view.msg() != "tap" && view.msg() != "http-response" {
            return None;
        }
        self.log.lock().unwrap()
            .push(Ev::Open(view.get_str("uri").unwrap_or("").into()));
        Some(Box::new(Rec { log: self.log.clone(), stop_on: self.stop_on }))
    }
}

fn sinker(stop_on: Option<&'static [u8]>) -> (Sinker, Log) {
    let log: Log = Default::default();
    (Sinker { log: log.clone(), stop_on }, log)
}

const TAP: u32 = FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY;

fn tap_notify(sid: u64, msg: &str, flags: u32) -> Frame {
    Frame::new(FT_NOTIFY, flags, sid, 0,
               notify_payload(msg, &[("uri", Value::Str(format!("/{sid}")))]))
}

fn action(f: &Frame) -> Value {
    f.kvs().unwrap().into_iter().find(|(k, _)| k == "action").unwrap().1
}

/// PING/PONG round trip: every frame the agent wrote before the PONG.
async fn settle(c: &mut DuplexStream) -> Vec<Frame> {
    send(c, &Frame::new(FT_PING, 0, 0, 0, b"p".to_vec())).await;
    read_through(c, FT_PONG, 0).await
}

#[tokio::test]
async fn sink_gets_chunks_then_finish_and_an_allow() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, 0, 1, 0, b"ab".to_vec())).await;
    send(&mut c, &Frame::new(FT_BODY, 0, 1, 1, Vec::new())).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST | FL_BODY_TRUNCATED,
                             1, 2, b"cd".to_vec())).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(action(fs.last().unwrap()), Value::Str("allow".into()));
    assert_eq!(*log.lock().unwrap(), vec![
        Ev::Open("/1".into()), Ev::Chunk(b"ab".to_vec()),
        Ev::Chunk(b"cd".to_vec()), Ev::Finish(true), Ev::Drop]);
}

#[tokio::test]
async fn response_tap_sink_needs_no_verdict_at_last() {
    // the engine frees a response tap's stream once LAST is queued: the
    // SDK answers an http-response sink only to stop it early
    let (h, log) = sinker(Some(b"stop"));
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "http-response", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 1, 0, b"ab".to_vec()))
        .await;
    send(&mut c, &tap_notify(3, "http-response", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, 0, 3, 0, b"stop".to_vec())).await;
    let fs = settle(&mut c).await;
    let v: Vec<u64> = fs.iter().filter(|f| f.typ == FT_VERDICT)
        .map(|f| f.sid).collect();
    assert_eq!(v, vec![3]);
    assert!(log.lock().unwrap().contains(&Ev::Finish(false)));
}

#[tokio::test]
async fn sink_stop_answers_at_once_and_ignores_late_body() {
    let (h, log) = sinker(Some(b"stop"));
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, 0, 1, 0, b"stop".to_vec())).await;
    // the verdict comes before LAST was ever sent
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(action(fs.last().unwrap()), Value::Str("allow".into()));
    // frames the engine had already queued: ignored, no second verdict
    send(&mut c, &Frame::new(FT_BODY, 0, 1, 1, b"more".to_vec())).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 1, 2, b"x".to_vec()))
        .await;
    for f in settle(&mut c).await {
        assert_ne!(f.typ, FT_VERDICT, "second verdict");
    }
    assert_eq!(*log.lock().unwrap(), vec![
        Ev::Open("/1".into()), Ev::Chunk(b"stop".to_vec()), Ev::Drop]);
}

#[tokio::test]
async fn sink_abort_drops_without_finish_or_verdict() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, 0, 1, 0, b"ab".to_vec())).await;
    send(&mut c, &Frame::new(FT_ABORT, 0, 1, 0, Vec::new())).await;
    for f in settle(&mut c).await {
        assert_ne!(f.typ, FT_VERDICT);
    }
    assert_eq!(*log.lock().unwrap(), vec![
        Ev::Open("/1".into()), Ev::Chunk(b"ab".to_vec()), Ev::Drop]);
}

#[tokio::test]
async fn sink_streams_interleave_and_others_use_handle() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    send(&mut c, &tap_notify(3, "tap", TAP)).await;
    // not ASYNC: the verdict matters, so it takes the handle path
    send(&mut c, &tap_notify(5, "tap", FL_NOTIFY_HAS_BODY)).await;
    // the handler declines a sink for other messages
    send(&mut c, &tap_notify(7, "other", TAP)).await;
    let mut out = Vec::new();
    for sid in [3u64, 1, 5, 7] {
        out.extend(Frame::new(FT_BODY, FL_BODY_LAST, sid, 0,
                              format!("b{sid}").into_bytes()).marshal());
    }
    c.write_all(&out).await.unwrap();      // one write, one read pass

    let mut verdicts = std::collections::HashMap::new();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while verdicts.len() < 4 {
            assert!(c.read_buf(&mut buf).await.unwrap() > 0);
            for f in feed(&mut buf).unwrap() {
                assert_eq!(f.typ, FT_VERDICT);
                assert!(verdicts.insert(f.sid, action(&f)).is_none());
            }
        }
    })
    .await
    .expect("verdicts");
    assert_eq!(verdicts[&1], Value::Str("allow".into()));
    assert_eq!(verdicts[&3], Value::Str("allow".into()));
    assert_eq!(verdicts[&5], Value::Str("deny".into()));
    assert_eq!(verdicts[&7], Value::Str("deny".into()));
    let log = log.lock().unwrap();
    assert_eq!(log.iter().filter(|e| matches!(e, Ev::Finish(false))).count(),
               2);
    assert!(log.contains(&Ev::Chunk(b"b3".to_vec())));
}

#[tokio::test]
async fn conn_close_drops_open_sinks() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;
    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    settle(&mut c).await;
    drop(c);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !log.lock().unwrap().contains(&Ev::Drop) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("sink not dropped on conn close");
    assert!(!log.lock().unwrap().iter().any(|e| matches!(e, Ev::Finish(_))));
}

#[tokio::test]
async fn sink_stop_on_last_frame_of_a_response_tap_sends_no_verdict() {
    // the engine freed the response tap at LAST: a Stop on that very
    // frame follows the LAST rule; other sinks still get their allow
    let (h, log) = sinker(Some(b"stop"));
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "http-response", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 1, 0, b"stop".to_vec()))
        .await;
    send(&mut c, &tap_notify(3, "tap", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 3, 0, b"stop".to_vec()))
        .await;
    let v: Vec<u64> = settle(&mut c).await.iter()
        .filter(|f| f.typ == FT_VERDICT).map(|f| f.sid).collect();
    assert_eq!(v, vec![3]);
    let log = log.lock().unwrap();
    assert!(!log.iter().any(|e| matches!(e, Ev::Finish(_))), "{log:?}");
}

#[tokio::test]
async fn malformed_tap_notify_is_dropped_and_its_body_ignored() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    let mut bad = notify_payload("tap", &[]);
    bad.extend_from_slice(&[1, b'k', 0x7f]);           // unknown value type
    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 1, 0, bad)).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 1, 0, b"x".to_vec()))
        .await;
    for f in settle(&mut c).await {
        assert_ne!(f.typ, FT_VERDICT);
    }
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn repeated_notify_replaces_the_open_sink() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    send(&mut c, &tap_notify(1, "tap", TAP)).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 1, 0, b"ab".to_vec()))
        .await;
    read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(*log.lock().unwrap(), vec![
        Ev::Open("/1".into()), Ev::Open("/1".into()), Ev::Drop,
        Ev::Chunk(b"ab".to_vec()), Ev::Finish(false), Ev::Drop]);
}

#[tokio::test]
async fn stale_sinks_are_capped_at_max_streams() {
    // a tap that ended with neither LAST nor ABORT must not pin its
    // sink for the conn's life: past max-streams the oldest goes
    let (h, log) = sinker(None);
    let mut c = spawn_conn_with(h, 2);
    handshake(&mut c).await;

    for sid in [1u64, 3, 5] {
        send(&mut c, &tap_notify(sid, "tap", TAP)).await;
    }
    for sid in [1u64, 3, 5] {
        send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, sid, 0,
                                 b"x".to_vec())).await;
    }
    let v: Vec<u64> = settle(&mut c).await.iter()
        .filter(|f| f.typ == FT_VERDICT).map(|f| f.sid).collect();
    assert_eq!(v, vec![3, 5]);
    let log = log.lock().unwrap();
    assert_eq!(log[..4], [Ev::Open("/1".into()), Ev::Open("/3".into()),
                          Ev::Open("/5".into()), Ev::Drop]);
    assert_eq!(log.iter().filter(|e| matches!(e, Ev::Finish(_))).count(), 2);
}

#[tokio::test]
async fn discon_flushes_frames_of_the_same_read_pass() {
    let (h, _log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    let mut out = Frame::new(FT_PING, 0, 0, 0, b"p".to_vec()).marshal();
    out.extend(Frame::new(FT_DISCON, 0, 0, 0, Vec::new()).marshal());
    c.write_all(&out).await.unwrap();
    read_through(&mut c, FT_PONG, 0).await;
}

struct Echo;

#[async_trait]
impl AgentHandler for Echo {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        match req.get("uri").unwrap_or("") {
            "/vars" => v.vars.push(("k".into(), "v".into())),
            "/ttl" => v.cache_ttl = Some(5),
            "/res-hdr" => v.res_set_headers.push(("x-a".into(), "1".into())),
            "/score" => v.score = Some(7),
            "/plain" => {}
            u => {
                v.reason = Some(format!(
                    "{u}|{}", req.header("user-agent").unwrap_or("")));
            }
        }
        v
    }
}

#[tokio::test]
async fn allow_with_extra_fields_keeps_them() {
    // only a bare allow takes the pre-encoded verdict
    let mut c = spawn_conn(Echo);
    handshake(&mut c).await;
    let cases = [("/vars", "vars"), ("/ttl", "cache-ttl"),
                 ("/res-hdr", "res-hdr-set"), ("/score", "score"),
                 ("/plain", "")];
    for (i, (uri, field)) in cases.iter().enumerate() {
        let sid = 2 * i as u64 + 1;
        send(&mut c, &Frame::new(FT_NOTIFY, 0, sid, 0,
             notify_payload("http-request",
                            &[("uri", Value::Str((*uri).into()))]))).await;
        let f = read_through(&mut c, FT_VERDICT, sid).await.pop().unwrap();
        let keys: Vec<String> =
            f.kvs().unwrap().into_iter().map(|kv| kv.0).collect();
        if field.is_empty() {
            assert_eq!(keys, vec!["action"], "{uri}");
        } else {
            assert_eq!(keys, vec!["action", *field], "{uri}");
        }
    }
}

#[tokio::test]
async fn non_utf8_str_reaches_handle_and_sinks() {
    // header values and URIs are wire bytes: a NOTIFY carrying invalid
    // UTF-8 must still be inspected on both paths
    let mut c = spawn_conn(Echo);
    handshake(&mut c).await;
    let mut p = notify_payload("http-request", &[]);
    raw_str_kv(&mut p, "uri", b"/a\xff");
    let mut hdrs = Vec::new();
    raw_str_kv(&mut hdrs, "user-agent", b"ua\xfe");
    enc_varint(&mut p, "headers".len() as u64);
    p.extend_from_slice(b"headers");
    p.push(0x0b);
    enc_varint(&mut p, hdrs.len() as u64);
    p.extend_from_slice(&hdrs);
    send(&mut c, &Frame::new(FT_NOTIFY, 0, 1, 0, p.clone())).await;
    let f = read_through(&mut c, FT_VERDICT, 1).await.pop().unwrap();
    assert_eq!(reason(&f),
               Some(Value::Str("/a\u{fffd}|ua\u{fffd}".into())));

    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;
    let mut p = notify_payload("tap", &[("uri", Value::Str("/1".into()))]);
    raw_str_kv(&mut p, "x", b"\xff\xfe");
    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 1, 0, p)).await;
    send(&mut c, &Frame::new(FT_BODY, FL_BODY_LAST, 1, 0, b"ab".to_vec()))
        .await;
    read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(log.lock().unwrap()[0], Ev::Open("/1".into()));
}

/// Records, per chunk, (first payload byte, ticker count at that time).
struct Ticked {
    ticks: Arc<std::sync::atomic::AtomicUsize>,
    seen: Arc<std::sync::Mutex<Vec<(u8, usize)>>>,
}

impl BodySink for Ticked {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        let t = self.ticks.load(std::sync::atomic::Ordering::Relaxed);
        self.seen.lock().unwrap().push((data[0], t));
        Flow::Continue
    }

    fn finish(self: Box<Self>, _truncated: bool) {}
}

struct TickSinks(Ticked);

#[async_trait]
impl AgentHandler for TickSinks {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::allow()
    }

    fn body_sink(&self, _view: &NotifyView) -> Option<Box<dyn BodySink>> {
        Some(Box::new(Ticked { ticks: self.0.ticks.clone(),
                               seen: self.0.seen.clone() }))
    }
}

#[tokio::test]
async fn sink_bursts_yield_between_frames_in_order() {
    // a burst of tap frames in large reads: the read loop yields after
    // its sink budget, so another task on the same (single) runtime
    // thread runs between frames; frames and verdicts keep their order
    let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen: Arc<std::sync::Mutex<Vec<(u8, usize)>>> = Default::default();
    let h = TickSinks(Ticked { ticks: ticks.clone(), seen: seen.clone() });
    let t = ticks.clone();
    let ticker = tokio::spawn(async move {
        loop {
            t.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    let mut out = Vec::new();
    for sid in [1u64, 3] {
        out.extend(tap_notify(sid, "tap", TAP).marshal());
    }
    for i in 0..200u32 {
        let sid = if i % 2 == 0 { 1 } else { 3 };
        let flags = if i >= 198 { FL_BODY_LAST } else { 0 };
        out.extend(Frame::new(FT_BODY, flags, sid, u64::from(i / 2),
                              vec![i as u8; 1024]).marshal());
    }
    c.write_all(&out).await.unwrap();
    let v: Vec<u64> = settle(&mut c).await.iter()
        .filter(|f| f.typ == FT_VERDICT).map(|f| f.sid).collect();
    ticker.abort();
    assert_eq!(v, vec![1, 3]);
    let seen = seen.lock().unwrap();
    let order: Vec<u8> = seen.iter().map(|s| s.0).collect();
    assert_eq!(order, (0..200u32).map(|i| i as u8).collect::<Vec<_>>());
    // a 64 KiB read holds ~63 of these frames: without the budget the
    // ticker is not seen to move within a read. Test builds use a zero
    // time budget, so the loop yields at every SINK_CHECK_FRAMES check;
    // tokio's deferred wakeups may let the ticker run only at every
    // other yield, hence the 2x.
    let mut run = 1;
    for w in seen.windows(2) {
        run = if w[0].1 == w[1].1 { run + 1 } else { 1 };
        assert!(run <= 2 * SINK_CHECK_FRAMES,
                "{run} frames unyielded");
    }
}
