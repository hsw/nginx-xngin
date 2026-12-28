//! Server-level tests over tokio duplex streams: handshake, head-of-line
//! independence, the early-verdict path, body sinks and the tap budget.

use std::os::unix::fs::FileTypeExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::proto::*;
use crate::server::*;
use crate::sink::*;

/// A NOTIFY payload: the msg name, then the KVs.
pub(crate) fn notify_payload(msg: &str, kvs: &[(&str, Value)]) -> Vec<u8> {
    let mut p = Vec::new();
    enc_varint(&mut p, msg.len() as u64);
    p.extend_from_slice(msg.as_bytes());
    for (k, v) in kvs {
        enc_kv(&mut p, k, v);
    }
    p
}

async fn send(c: &mut (impl AsyncWrite + Unpin), f: &Frame) {
    c.write_all(&f.marshal()).await.unwrap();
}

/// Read frames until one matches `want`; returns every frame seen so
/// callers can assert on ordering, including the frames that arrived
/// behind the match (reading on to a frame boundary), so a negative
/// check never misses one.
async fn read_through(
    c: &mut (impl AsyncRead + Unpin),
    want_typ: u8,
    want_sid: u64,
) -> Vec<Frame> {
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut found = false;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !found || !buf.is_empty() {
            let n = c.read_buf(&mut buf).await.unwrap();
            assert!(n > 0, "conn closed waiting for type {want_typ}");
            for f in feed(&mut buf).unwrap() {
                found |= f.typ == want_typ && f.sid == want_sid;
                out.push(f);
            }
        }
    })
    .await
    .expect("timed out waiting for frame");
    out
}

/// The one frame for `sid` among `fs` whose type is one of `types`.
fn one_of<'a>(fs: &'a [Frame], sid: u64, types: &[u8]) -> &'a Frame {
    let mut v = fs.iter().filter(|f| types.contains(&f.typ) && f.sid == sid);
    let f = v.next().unwrap_or_else(|| panic!("no {types:?} frame for {sid}"));
    assert!(v.next().is_none(), "two {types:?} frames for {sid}");
    f
}

/// The one verdict for `sid` among `fs`.
fn verdict_for(fs: &[Frame], sid: u64) -> &Frame {
    one_of(fs, sid, &[FT_VERDICT])
}

fn spawn_conn<H: AgentHandler>(handler: H) -> DuplexStream {
    spawn_server(server_with(handler, 256, None)).0
}

/// A [`Server`] with the given stream budgets.
fn server_with<H: AgentHandler>(
    handler: H,
    max_streams: u32,
    max_tap_streams: Option<u32>,
) -> Server<H> {
    let mut srv = Server::new(handler);
    srv.agent_id = "test-agent/1".into();
    srv.max_streams = max_streams;
    srv.max_tap_streams = max_tap_streams;
    srv
}

/// Run one connection of `srv` over a duplex, as the listener would:
/// the client end and the server's counters.
fn spawn_server<H: AgentHandler>(srv: Server<H>) -> (DuplexStream, Arc<ServerStats>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let stats = srv.stats();
    let cfg = srv.conn_cfg();
    tokio::spawn(conn(Box::new(server), Arc::new(srv.handler), cfg));
    (client, stats)
}

/// [`conn_with_streams`], handing back the read loop's map of request
/// streams as the conn's end left it.
async fn conn_over<H: AgentHandler>(
    sock: Box<dyn Io>,
    handler: Arc<H>,
    cfg: Arc<ConnCfg>,
    streams: Streams,
    tap_sem: Arc<Semaphore>,
) -> Lives {
    let mut lives = Lives::default();
    conn_with_streams(sock, handler, cfg, streams, &mut lives, tap_sem).await;
    lives
}

async fn handshake(c: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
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

struct EchoHeader;

#[async_trait]
impl AgentHandler for EchoHeader {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        v.reason = req.header("x-name").map(str::to_string);
        v
    }
}

/// A header value that is not valid UTF-8 must not cost the request
/// its inspection: the NOTIFY reaches the handler, decoded lossily.
#[tokio::test]
async fn non_utf8_header_value_reaches_handler() {
    let mut c = spawn_conn(EchoHeader);
    handshake(&mut c).await;

    let mut p = notify_payload(
        "http-request",
        &[(
            "headers",
            Value::Kvl(vec![("x-name".into(), Value::Str("cafX".into()))]),
        )],
    );
    let at = p.windows(4).position(|w| w == b"cafX").unwrap();
    p[at + 3] = 0xe9; // Latin-1 'é', invalid UTF-8 on its own
    send(&mut c, &Frame::new(FT_NOTIFY, 0, 1, 0, p)).await;

    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    let kvs = verdict_for(&fs, 1).kvs().unwrap();
    assert_eq!(
        kvs.iter().find(|(k, _)| k == "reason"),
        Some(&("reason".to_string(), Value::Str("caf\u{FFFD}".into())))
    );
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

    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    let kvs = verdict_for(&fs, 1).kvs().unwrap();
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

#[test]
fn default_max_streams_matches_engine_default() {
    // the engine uses the smaller of its max_streams (default 4096) and
    // this one: a lower SDK default would cap every conn's open taps
    assert_eq!(DEFAULT_MAX_STREAMS, 4096);
    assert_eq!(Server::new(Early).max_streams, DEFAULT_MAX_STREAMS);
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

/// The deny a [`Rec`] answers: 403, reason "sink".
fn sink_deny() -> Verdict {
    Verdict::deny(403, "sink")
}

/// An allow that keeps the stream open for agent BODY frames, with a
/// reason and a score to show which fields survive.
fn body_stream_allow() -> Verdict {
    Verdict {
        body_stream: true,
        reason: Some("stream".into()),
        score: Some(7),
        ..Verdict::allow()
    }
}

/// [`body_stream_allow`] streaming `body`: from `res_body` on a
/// response (`resp`), else from `req_body`.
fn streamed(resp: bool, body: Vec<u8>) -> Verdict {
    let mut v = body_stream_allow();
    if resp {
        v.res_body = Some(body);
    } else {
        v.req_body = Some(body);
    }
    v
}

/// The body field a stream of `msg` streams, as the test sinks name
/// it: `res` on a response, else `req`.
fn stream_kind(msg: &str) -> &'static [u8] {
    if msg == "http-response" {
        b"res"
    } else {
        b"req"
    }
}

/// The replacement a [`Rec`] streams: more than two frames.
fn sink_body() -> Vec<u8> {
    pattern(40000)
}

/// [`body_stream_allow`] as an async step sends it: the flag dropped,
/// the other fields kept.
fn is_body_stream_allow_unflagged(f: &Frame) -> bool {
    f.typ == FT_VERDICT
        && f.kvs().unwrap()
            == vec![
                ("action".to_string(), Value::Str("allow".into())),
                ("reason".to_string(), Value::Str("stream".into())),
                ("score".to_string(), Value::Int(7)),
            ]
}

/// The allow that ends an async step whose sink failed.
fn is_sink_failed(f: &Frame) -> bool {
    f.typ == FT_VERDICT
        && f.kvs().unwrap()
            == vec![
                ("action".to_string(), Value::Str("allow".into())),
                ("reason".to_string(), Value::Str("sink-failed".into())),
            ]
}

/// Records every call. A chunk "panic" panics in `chunk`; after a
/// chunk "panic-finish", `finish` panics. A chunk "deny" returns
/// [`Flow::Verdict`] with [`sink_deny`], a chunk "stream" one with
/// [`body_stream_allow`], "stream-req" / "stream-res" one
/// [`streamed`] with [`sink_body`]. The last chunk starting "finish-"
/// picks what `finish` returns: "finish-deny" [`sink_deny`],
/// "finish-req-body" an allow with `req-body` "new", "finish-stream"
/// [`body_stream_allow`], "finish-stream-req" / "finish-stream-res"
/// [`streamed`] with [`sink_body`].
struct Rec {
    log: Log,
    stop_on: Option<&'static [u8]>,
    panic_finish: bool,
    finish_with: Option<Vec<u8>>,
}

impl Rec {
    fn new(log: &Log, stop_on: Option<&'static [u8]>) -> Box<Self> {
        Box::new(Rec {
            log: log.clone(),
            stop_on,
            panic_finish: false,
            finish_with: None,
        })
    }
}

impl BodySink for Rec {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        self.log.lock().unwrap().push(Ev::Chunk(data.to_vec()));
        assert_ne!(data, b"panic", "sink chunk panics");
        self.panic_finish |= data == b"panic-finish";
        if data.starts_with(b"finish-") {
            self.finish_with = Some(data.to_vec());
        }
        match self.stop_on {
            Some(s) if data == s => Flow::Stop,
            _ if data == b"deny" => Flow::Verdict(Box::new(sink_deny())),
            _ if data == b"stream" => Flow::Verdict(Box::new(body_stream_allow())),
            _ if data == b"stream-req" => Flow::Verdict(Box::new(streamed(false, sink_body()))),
            _ if data == b"stream-res" => Flow::Verdict(Box::new(streamed(true, sink_body()))),
            _ => Flow::Continue,
        }
    }

    fn finish(self: Box<Self>, truncated: bool) -> Option<Verdict> {
        self.log.lock().unwrap().push(Ev::Finish(truncated));
        assert!(!self.panic_finish, "sink finish panics");
        match self.finish_with.as_deref() {
            Some(b"finish-deny") => Some(sink_deny()),
            Some(b"finish-req-body") => Some(Verdict {
                req_body: Some(b"new".to_vec()),
                ..Verdict::allow()
            }),
            Some(b"finish-stream") => Some(body_stream_allow()),
            Some(b"finish-stream-req") => Some(streamed(false, sink_body())),
            Some(b"finish-stream-res") => Some(streamed(true, sink_body())),
            _ => None,
        }
    }
}

impl Drop for Rec {
    fn drop(&mut self) {
        self.log.lock().unwrap().push(Ev::Drop);
    }
}

/// A [`Rec`] sink for every tap the server offers, or with `all` for
/// every stream with a body but those whose uri starts "/buf" (uri
/// "/boom" makes `body_sink` panic); every other stream goes to
/// `handle`, which answers deny so a misrouted stream is visible in its
/// verdict.
struct Sinker {
    log: Log,
    stop_on: Option<&'static [u8]>,
    all: bool,
}

#[async_trait]
impl AgentHandler for Sinker {
    async fn handle(&self, req: &Request) -> Verdict {
        Verdict::deny(403, &format!("handle:{}:{}", req.msg, req.body.len()))
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        let tap = view.is_async() && view.msg() == "http-response";
        let uri = view.get_str("uri").unwrap_or("");
        if !(tap || self.all) || uri.starts_with("/buf") {
            return None;
        }
        assert_ne!(uri, "/boom", "body_sink panics");
        self.log.lock().unwrap().push(Ev::Open(uri.into()));
        Some(Rec::new(&self.log, self.stop_on))
    }
}

/// A [`Sinker`] for taps only.
fn sinker(stop_on: Option<&'static [u8]>) -> (Sinker, Log) {
    sinker_with(stop_on, false)
}

fn sinker_with(stop_on: Option<&'static [u8]>, all: bool) -> (Sinker, Log) {
    let log: Log = Default::default();
    (
        Sinker {
            log: log.clone(),
            stop_on,
            all,
        },
        log,
    )
}

const TAP: u32 = FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY;

fn resp_notify(sid: u64, uri: &str, flags: u32) -> Frame {
    open_notify("http-response", sid, uri, flags, &[])
}

fn req_notify(sid: u64, uri: &str, flags: u32) -> Frame {
    open_notify("http-request", sid, uri, flags, &[])
}

/// A response tap with a body, uri "/{sid}".
fn tap(sid: u64) -> Frame {
    resp_notify(sid, &format!("/{sid}"), TAP)
}

fn body(sid: u64, flags: u32, fid: u64, data: &[u8]) -> Frame {
    Frame::new(FT_BODY, flags, sid, fid, data.to_vec())
}

fn abort(sid: u64) -> Frame {
    Frame::new(FT_ABORT, 0, sid, 0, Vec::new())
}

fn is_plain_allow(f: &Frame) -> bool {
    let kvs = f.kvs().unwrap();
    kvs == vec![("action".to_string(), Value::Str("allow".into()))]
}

fn reason(f: &Frame) -> Option<Value> {
    kv(f, "reason")
}

/// A raw STR KV whose bytes need not be UTF-8.
fn raw_str_kv(out: &mut Vec<u8>, k: &str, v: &[u8]) {
    enc_varint(out, k.len() as u64);
    out.extend_from_slice(k.as_bytes());
    out.push(0x09);
    enc_varint(out, v.len() as u64);
    out.extend_from_slice(v);
}

/// PING/PONG round trip: every frame the agent wrote before the PONG.
async fn settle(c: &mut DuplexStream) -> Vec<Frame> {
    send(c, &Frame::new(FT_PING, 0, 0, 0, b"p".to_vec())).await;
    read_through(c, FT_PONG, 0).await
}

fn verdict_sids(fs: &[Frame]) -> Vec<u64> {
    fs.iter()
        .filter(|f| f.typ == FT_VERDICT)
        .map(|f| f.sid)
        .collect()
}

/// Poll `cond` until it holds (state another task updates).
async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

#[tokio::test]
async fn sink_gets_every_chunk_in_order_and_no_verdict() {
    // frames packed into one stream of bytes and cut at odd offsets, so
    // frames straddle reads and several land in one read pass
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    let chunks: Vec<Vec<u8>> = (0..40u8)
        .map(|i| vec![i; 1 + usize::from(i) * 97])
        .collect();
    let mut wire = tap(1).marshal();
    for (i, ch) in chunks.iter().enumerate() {
        let last = if i + 1 == chunks.len() {
            FL_BODY_LAST
        } else {
            0
        };
        wire.extend(body(1, last, i as u64, ch).marshal());
    }
    for piece in wire.chunks(777) {
        c.write_all(piece).await.unwrap();
    }
    let fs = settle(&mut c).await;
    assert_eq!(
        verdict_sids(&fs),
        Vec::<u64>::new(),
        "a tap needs no verdict"
    );
    let mut want = vec![Ev::Open("/1".into())];
    want.extend(chunks.into_iter().map(Ev::Chunk));
    want.extend([Ev::Finish(false), Ev::Drop]);
    assert_eq!(*log.lock().unwrap(), want);
}

#[tokio::test]
async fn sink_last_truncated_finishes_truncated() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"ab")).await;
    // an empty frame is no chunk
    send(&mut c, &body(1, 0, 1, b"")).await;
    send(&mut c, &body(1, FL_BODY_LAST | FL_BODY_TRUNCATED, 2, b"cd")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/1".into()),
            Ev::Chunk(b"ab".to_vec()),
            Ev::Chunk(b"cd".to_vec()),
            Ev::Finish(true),
            Ev::Drop
        ]
    );
}

#[tokio::test]
async fn sink_abort_drops_without_finish_or_verdict() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"ab")).await;
    send(&mut c, &abort(1)).await;
    // a stray BODY for the aborted sid reaches no sink
    send(&mut c, &body(1, FL_BODY_LAST, 1, b"late")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(
        *log.lock().unwrap(),
        vec![Ev::Open("/1".into()), Ev::Chunk(b"ab".to_vec()), Ev::Drop]
    );
}

#[tokio::test]
async fn sink_stop_answers_at_once_and_ignores_late_body() {
    let (h, log) = sinker(Some(b"stop"));
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"stop")).await;
    // the allow comes before LAST was ever sent: it stops the copy
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert!(is_plain_allow(verdict_for(&fs, 1)));
    // frames the engine had already queued: ignored, no second verdict
    send(&mut c, &body(1, 0, 1, b"more")).await;
    send(&mut c, &body(1, FL_BODY_LAST, 2, b"x")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new(), "second verdict");
    assert_eq!(
        *log.lock().unwrap(),
        vec![Ev::Open("/1".into()), Ev::Chunk(b"stop".to_vec()), Ev::Drop]
    );
}

/// A handler that sinks only taps: they get sinks and no verdict; every
/// stream it declines, an async request body included, is buffered for
/// `handle`.
#[tokio::test]
async fn sink_streams_interleave_and_others_use_handle() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &tap(3)).await;
    // not ASYNC (response hold): the verdict matters, so `handle`
    send(&mut c, &resp_notify(5, "/5", FL_NOTIFY_HAS_BODY)).await;
    // an async request body: buffered, as without sinks
    send(&mut c, &req_notify(7, "/7", TAP)).await;
    let mut out = Vec::new();
    for sid in [3u64, 1, 5, 7] {
        out.extend(body(sid, FL_BODY_LAST, 0, format!("b{sid}").as_bytes()).marshal());
    }
    c.write_all(&out).await.unwrap(); // one write, one read pass

    let mut fs = read_verdicts(&mut c, &[5, 7]).await;
    fs.extend(settle(&mut c).await);
    let mut sids = verdict_sids(&fs);
    sids.sort_unstable();
    assert_eq!(sids, vec![5, 7]);
    assert_eq!(
        reason(verdict_for(&fs, 5)),
        Some(Value::Str("handle:http-response:2".into()))
    );
    assert_eq!(
        reason(verdict_for(&fs, 7)),
        Some(Value::Str("handle:http-request:2".into()))
    );
    let log = log.lock().unwrap();
    let opened: Vec<&Ev> = log.iter().filter(|e| matches!(e, Ev::Open(_))).collect();
    assert_eq!(opened, vec![&Ev::Open("/1".into()), &Ev::Open("/3".into())]);
    assert_eq!(
        log.iter()
            .filter(|e| matches!(e, Ev::Finish(false)))
            .count(),
        2
    );
    assert!(log.contains(&Ev::Chunk(b"b3".to_vec())));
}

#[tokio::test]
async fn conn_close_drops_open_sinks() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;
    send(&mut c, &tap(1)).await;
    settle(&mut c).await;
    drop(c);
    wait_for("sink drop on conn close", || {
        log.lock().unwrap().contains(&Ev::Drop)
    })
    .await;
    assert!(!log
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, Ev::Finish(_))));
}

/// A sink whose `Drop` logs, then panics (unless already unwinding). A
/// chunk "deny" returns [`Flow::Verdict`] with [`sink_deny`], a chunk
/// "stop" [`Flow::Stop`].
struct DropPanics(Log);

impl BodySink for DropPanics {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        match data {
            b"deny" => Flow::Verdict(Box::new(sink_deny())),
            b"stop" => Flow::Stop,
            _ => Flow::Continue,
        }
    }

    fn finish(self: Box<Self>, _truncated: bool) -> Option<Verdict> {
        None
    }
}

impl Drop for DropPanics {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(Ev::Drop);
        if !std::thread::panicking() {
            panic!("sink drop panics");
        }
    }
}

struct DropPanicker(Log);

#[async_trait]
impl AgentHandler for DropPanicker {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::allow()
    }

    fn body_sink(&self, _view: &NotifyView) -> Option<Box<dyn BodySink>> {
        Some(Box::new(DropPanics(self.0.clone())))
    }
}

/// A conn that closes drops each open sink on its own: one whose `Drop`
/// panics does not keep the others from being dropped. A `Drop` that
/// panics at ABORT sends no verdict either.
#[tokio::test]
async fn conn_close_drops_every_sink_when_a_drop_panics() {
    let log: Log = Default::default();
    let mut c = spawn_conn(DropPanicker(log.clone()));
    handshake(&mut c).await;
    for sid in (1u64..16).step_by(2) {
        send(&mut c, &tap(sid)).await;
    }
    send(&mut c, &abort(1)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(log.lock().unwrap().len(), 1, "the aborted sink dropped");
    drop(c);
    wait_for("every sink dropped on conn close", || {
        log.lock().unwrap().len() == 8
    })
    .await;
}

/// On a tap `Flow::Verdict` is a `Stop`: a plain allow before LAST (the
/// engine ignores a tap verdict's fields), nothing on the LAST frame,
/// no `finish`, and later BODY frames reach no sink.
#[tokio::test]
async fn sink_verdict_on_a_tap_is_a_plain_allow() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"deny")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert!(is_plain_allow(verdict_for(&fs, 1)));
    send(&mut c, &body(1, 0, 1, b"more")).await;
    send(&mut c, &body(1, FL_BODY_LAST, 2, b"x")).await;
    // the same verdict on the LAST frame: nothing
    send(&mut c, &tap(3)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"deny")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new(), "second verdict");
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/1".into()),
            Ev::Chunk(b"deny".to_vec()),
            Ev::Drop,
            Ev::Open("/3".into()),
            Ev::Chunk(b"deny".to_vec()),
            Ev::Drop
        ]
    );
}

/// A tap sends no verdict at LAST: what its `finish` returns is dropped.
#[tokio::test]
async fn tap_finish_verdict_is_not_sent() {
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"finish-deny")).await;
    send(&mut c, &body(1, FL_BODY_LAST, 1, b"x")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/1".into()),
            Ev::Chunk(b"finish-deny".to_vec()),
            Ev::Chunk(b"x".to_vec()),
            Ev::Finish(false),
            Ev::Drop
        ]
    );
}

#[tokio::test]
async fn sink_stop_on_last_frame_sends_no_verdict() {
    // the engine freed the tap at LAST: a Stop on that very frame gets
    // no verdict and no finish
    let (h, log) = sinker(Some(b"stop"));
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"stop")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(
        *log.lock().unwrap(),
        vec![Ev::Open("/1".into()), Ev::Chunk(b"stop".to_vec()), Ev::Drop]
    );
}

/// A repeated NOTIFY drops the open sink first; at a budget of one it
/// takes the slot the old sink held, so it is not skipped.
#[tokio::test]
async fn repeated_notify_replaces_the_open_sink() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/old", TAP)).await;
    send(&mut c, &resp_notify(1, "/new", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"ab")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/old".into()),
            Ev::Drop,
            Ev::Open("/new".into()),
            Ev::Chunk(b"ab".to_vec()),
            Ev::Finish(false),
            Ev::Drop
        ]
    );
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

#[tokio::test]
async fn non_utf8_str_reaches_sinks() {
    // the view keeps STR values as bytes: a tap NOTIFY carrying invalid
    // UTF-8 still opens its sink
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;
    let mut p = notify_payload("http-response", &[("uri", Value::Str("/1".into()))]);
    raw_str_kv(&mut p, "x", b"\xff\xfe");
    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 1, 0, p)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"ab")).await;
    settle(&mut c).await;
    assert_eq!(log.lock().unwrap()[0], Ev::Open("/1".into()));
    assert!(log.lock().unwrap().contains(&Ev::Finish(false)));
}

/// What [`RawSinker`] saw at `body_sink`: the `x-name` header bytes
/// and the top-level field names.
type SinkSeen = Arc<std::sync::Mutex<Option<(Option<Vec<u8>>, Vec<Vec<u8>>)>>>;

/// Opens a sink for every tap, recording what it read from the view;
/// `handle` answers deny, so a tap that missed `body_sink` shows.
struct RawSinker {
    log: Log,
    seen: SinkSeen,
}

#[async_trait]
impl AgentHandler for RawSinker {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::deny(403, "handle")
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        let names = view.fields().map(|(k, _)| k.to_vec()).collect();
        *self.seen.lock().unwrap() = Some((view.header("x-name").map(<[u8]>::to_vec), names));
        Some(Rec::new(&self.log, None))
    }
}

#[tokio::test]
async fn non_utf8_header_and_name_reach_sinks() {
    // a header value and a top-level KV name that are not UTF-8: the
    // owned decoder takes such a NOTIFY (lossily), so the view does too,
    // and the sink reads the header's bytes as the engine sent them
    let log: Log = Default::default();
    let seen: SinkSeen = Default::default();
    let mut c = spawn_conn(RawSinker {
        log: log.clone(),
        seen: seen.clone(),
    });
    handshake(&mut c).await;
    let mut p = notify_payload(
        "http-response",
        &[
            ("uri", Value::Str("/1".into())),
            (
                "headers",
                Value::Kvl(vec![("x-name".into(), Value::Str("cafX".into()))]),
            ),
        ],
    );
    let at = p.windows(4).position(|w| w == b"cafX").unwrap();
    p[at + 3] = 0xe9;
    raw_str_kv(&mut p, "nX", b"v");
    let at = p.windows(2).position(|w| w == b"nX").unwrap();
    p[at + 1] = 0xff;
    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 1, 0, p)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"ab")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new(), "went to handle");
    let (header, names) = seen.lock().unwrap().take().expect("no body_sink");
    assert_eq!(header.as_deref(), Some(&b"caf\xe9"[..]));
    assert_eq!(
        String::from_utf8_lossy(header.as_deref().unwrap()),
        "caf\u{FFFD}"
    );
    assert!(names.contains(&b"n\xff".to_vec()), "{names:?}");
    assert_eq!(
        *log.lock().unwrap(),
        [Ev::Chunk(b"ab".to_vec()), Ev::Finish(false), Ev::Drop]
    );
}

#[tokio::test]
async fn tap_nested_past_the_cap_reaches_no_sink() {
    // a tap NOTIFY with a KVL 33 levels deep: the owned decoder refuses
    // it and drops the stream, so the view must not offer it to
    // body_sink either; the conn stays up and a 32-level tap reaches
    // the sink
    let log: Log = Default::default();
    let seen: SinkSeen = Default::default();
    let mut c = spawn_conn(RawSinker {
        log: log.clone(),
        seen: seen.clone(),
    });
    handshake(&mut c).await;
    let deep = |levels| {
        notify_payload(
            "http-response",
            &[
                ("uri", Value::Str("/".into())),
                ("deep", crate::proto_tests::nested_kvl(levels)),
            ],
        )
    };
    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 1, 0, deep(MAX_KVL_DEPTH + 1))).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"ab")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert!(seen.lock().unwrap().is_none(), "offered to body_sink");
    assert!(log.lock().unwrap().is_empty());

    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 3, 0, deep(MAX_KVL_DEPTH))).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"cd")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new(), "went to handle");
    assert!(seen.lock().unwrap().is_some(), "no body_sink");
    assert_eq!(
        *log.lock().unwrap(),
        [Ev::Chunk(b"cd".to_vec()), Ev::Finish(false), Ev::Drop]
    );
}

/// `f`, a NOTIFY, with entries of a reserved value type around its
/// fields, the first under the name `uri`, and in a `headers` KVL.
fn with_reserved(mut f: Frame) -> Frame {
    use crate::proto_tests::{entry, len_entry, reserved_entry};
    let fields = f.payload.split_off(1 + f.payload[0] as usize);
    let headers = [
        reserved_entry(b"x-name"),
        entry("x-name", Value::Str("v".into())),
        reserved_entry(b"x"),
    ]
    .concat();
    f.payload.extend(reserved_entry(b"uri"));
    f.payload.extend(fields);
    f.payload.extend(len_entry(b"headers", 0x0b, &headers));
    f.payload.extend(reserved_entry(b"x"));
    f
}

/// A request NOTIFY with entries of a reserved type gets the handler's
/// verdict, without a body and with one; the handler reads the header
/// that stands between two of them.
#[tokio::test]
async fn request_with_reserved_entries_is_served() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(Seen { calls }, 256, None));
    handshake(&mut c).await;

    send(&mut c, &with_reserved(req_notify(1, "/a", 0))).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    let got = reason_str(verdict_for(&fs, 1));
    assert_eq!(got, "http-request|/a||false|false");

    let f = req_notify(3, "/b", FL_NOTIFY_HAS_BODY);
    send(&mut c, &with_reserved(f)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"xy")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    let got = reason_str(verdict_for(&fs, 3));
    assert_eq!(got, "http-request|/b|xy|false|false");
    assert_eq!((stats.requests(), stats.notify_errors()), (2, 0));

    let mut c = spawn_conn(EchoHeader);
    handshake(&mut c).await;
    send(&mut c, &with_reserved(req_notify(1, "/c", 0))).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(reason_str(verdict_for(&fs, 1)), "v");
}

/// A stream whose NOTIFY has entries of a reserved type is offered to
/// `body_sink`: a blocking request and a tap.
#[tokio::test]
async fn sinks_open_for_notifies_with_reserved_entries() {
    for f in [held(BLOCKING[0], 1, "/1"), tap(1)] {
        let (h, log) = sinker_with(None, true);
        let (mut c, stats) = spawn_server(server_with(h, 256, None));
        handshake(&mut c).await;
        let is_tap = f.flags == TAP;

        send(&mut c, &with_reserved(f)).await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"ab")).await;
        let fs = settle(&mut c).await;
        assert_eq!(
            *log.lock().unwrap(),
            [
                Ev::Open("/1".into()),
                Ev::Chunk(b"ab".to_vec()),
                Ev::Finish(false),
                Ev::Drop
            ],
            "tap: {is_tap}"
        );
        if is_tap {
            assert_eq!(answers(&fs), vec![]);
        } else {
            assert!(is_plain_allow(verdict_for(&fs, 1)));
        }
        let counts = (stats.requests(), stats.taps(), stats.notify_errors());
        assert_eq!(counts, (!is_tap as u64, is_tap as u64, 0));
    }
}

#[tokio::test]
async fn sink_burst_keeps_frame_order() {
    // a burst of interleaved tap frames in large reads: every chunk
    // reaches its sink in wire order, and both sinks finish
    let (h, log) = sinker(None);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    let mut out = Vec::new();
    for sid in [1u64, 3] {
        out.extend(tap(sid).marshal());
    }
    for i in 0..200u32 {
        let sid = if i % 2 == 0 { 1 } else { 3 };
        let flags = if i >= 198 { FL_BODY_LAST } else { 0 };
        out.extend(body(sid, flags, u64::from(i / 2), &[i as u8; 1024]).marshal());
    }
    c.write_all(&out).await.unwrap();
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    let log = log.lock().unwrap();
    let order: Vec<u8> = log
        .iter()
        .filter_map(|e| match e {
            Ev::Chunk(d) => Some(d[0]),
            _ => None,
        })
        .collect();
    assert_eq!(order, (0..200u32).map(|i| i as u8).collect::<Vec<_>>());
    assert_eq!(log.iter().filter(|e| **e == Ev::Finish(false)).count(), 2);
}

// ---------- sinks on blocking and async-step streams ----------

/// The msg names of a blocking stream with a body: a request and a held
/// response (`xngin_response on`, not ASYNC).
const BLOCKING: [&str; 2] = ["http-request", "http-response"];

/// A NOTIFY for `msg` with uri `uri`, then `extra`.
fn open_notify(msg: &str, sid: u64, uri: &str, flags: u32, extra: &[(&str, Value)]) -> Frame {
    let mut kvs = vec![("uri", Value::Str(uri.into()))];
    kvs.extend(extra.iter().cloned());
    Frame::new(FT_NOTIFY, flags, sid, 0, notify_payload(msg, &kvs))
}

/// A blocking NOTIFY with a body.
fn held(msg: &str, sid: u64, uri: &str) -> Frame {
    open_notify(msg, sid, uri, FL_NOTIFY_HAS_BODY, &[])
}

/// An async request step with a body.
fn async_step(sid: u64, uri: &str) -> Frame {
    req_notify(sid, uri, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY)
}

/// The (type, sid) of every VERDICT and ABORT among `fs`, in order.
fn answers(fs: &[Frame]) -> Vec<(u8, u64)> {
    fs.iter()
        .filter(|f| f.typ == FT_VERDICT || f.typ == FT_ABORT)
        .map(|f| (f.typ, f.sid))
        .collect()
}

/// The value of the `name` field of `f`.
fn kv(f: &Frame, name: &str) -> Option<Value> {
    f.kvs()
        .unwrap()
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|kv| kv.1)
}

/// The frame is [`sink_deny`], sent as is.
fn is_sink_deny(f: &Frame) -> bool {
    f.typ == FT_VERDICT
        && kv(f, "action") == Some(Value::Str("deny".into()))
        && kv(f, "status") == Some(Value::Int(403))
        && kv(f, "reason") == Some(Value::Str("sink".into()))
}

/// The one frame for `sid` among `fs`, VERDICT or ABORT.
fn answer_for(fs: &[Frame], sid: u64) -> &Frame {
    one_of(fs, sid, &[FT_VERDICT, FT_ABORT])
}

fn finishes(log: &Log) -> usize {
    log.lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, Ev::Finish(_)))
        .count()
}

fn drops(log: &Log) -> usize {
    log.lock().unwrap().iter().filter(|e| **e == Ev::Drop).count()
}

/// A verdict from `chunk` goes out before LAST, the sink is dropped
/// without `finish`, and the stream's later BODY frames reach nothing.
#[tokio::test]
async fn blocking_sink_denies_before_last() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, 0, 0, b"a")).await;
        send(&mut c, &body(1, 0, 1, b"deny")).await;
        let fs = read_through(&mut c, FT_VERDICT, 1).await;
        assert!(is_sink_deny(answer_for(&fs, 1)), "{msg}");
        send(&mut c, &body(1, 0, 2, b"more")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 3, b"x")).await;
        let late = settle(&mut c).await;
        assert_eq!(answers(&fs), vec![(FT_VERDICT, 1)], "{msg}");
        assert_eq!(answers(&late), vec![], "{msg}");
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                Ev::Open("/1".into()),
                Ev::Chunk(b"a".to_vec()),
                Ev::Chunk(b"deny".to_vec()),
                Ev::Drop
            ],
            "{msg}"
        );
    }
}

/// `Stop` before LAST is a plain allow, sent at once.
#[tokio::test]
async fn blocking_sink_stop_is_an_allow() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(Some(b"stop"), true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, 0, 0, b"stop")).await;
        let fs = read_through(&mut c, FT_VERDICT, 1).await;
        assert!(is_plain_allow(answer_for(&fs, 1)), "{msg}");
        send(&mut c, &body(1, FL_BODY_LAST, 1, b"x")).await;
        let late = settle(&mut c).await;
        assert_eq!(answers(&late), vec![], "{msg}");
        assert_eq!(finishes(&log), 0, "{msg}");
    }
}

/// At LAST, `finish` decides: `None` is a plain allow, `Some` is sent;
/// an empty LAST reaches `finish` too.
#[tokio::test]
async fn blocking_sink_finish_decides() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
        send(&mut c, &held(msg, 3, "/3")).await;
        send(&mut c, &body(3, 0, 0, b"finish-deny")).await;
        send(&mut c, &body(3, FL_BODY_LAST, 1, b"y")).await;
        // an empty LAST
        send(&mut c, &held(msg, 5, "/5")).await;
        send(&mut c, &body(5, 0, 0, b"finish-deny")).await;
        send(&mut c, &body(5, FL_BODY_LAST, 1, b"")).await;
        send(&mut c, &held(msg, 7, "/7")).await;
        send(&mut c, &body(7, 0, 0, b"ab")).await;
        send(&mut c, &body(7, FL_BODY_LAST, 1, b"")).await;
        let fs = settle(&mut c).await;
        assert_eq!(
            answers(&fs),
            vec![(FT_VERDICT, 1), (FT_VERDICT, 3), (FT_VERDICT, 5), (FT_VERDICT, 7)],
            "{msg}"
        );
        assert!(is_plain_allow(answer_for(&fs, 1)), "{msg}");
        assert!(is_sink_deny(answer_for(&fs, 3)), "{msg}");
        assert!(is_sink_deny(answer_for(&fs, 5)), "{msg}");
        assert!(is_plain_allow(answer_for(&fs, 7)), "{msg}");
        assert_eq!(finishes(&log), 4, "{msg}");
        assert!(!log.lock().unwrap().contains(&Ev::Chunk(Vec::new())), "{msg}");
    }
}

/// On the LAST frame `Stop` is an allow, a verdict is sent and a panic
/// is an ABORT; none of them calls `finish`.
#[tokio::test]
async fn blocking_sink_outcomes_on_the_last_frame() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(Some(b"stop"), true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"stop")).await;
        send(&mut c, &held(msg, 3, "/3")).await;
        send(&mut c, &body(3, FL_BODY_LAST, 0, b"deny")).await;
        send(&mut c, &held(msg, 5, "/5")).await;
        send(&mut c, &body(5, FL_BODY_LAST, 0, b"panic")).await;
        let fs = settle(&mut c).await;
        assert_eq!(
            answers(&fs),
            vec![(FT_VERDICT, 1), (FT_VERDICT, 3), (FT_ABORT, 5)],
            "{msg}"
        );
        assert!(is_plain_allow(answer_for(&fs, 1)), "{msg}");
        assert!(is_sink_deny(answer_for(&fs, 3)), "{msg}");
        assert_eq!(finishes(&log), 0, "{msg}");
    }
}

/// A panic in `body_sink`, `chunk` or `finish` ends a blocking stream
/// with an ABORT and no VERDICT; later BODY frames reach nothing and
/// the conn serves other streams.
#[tokio::test]
async fn blocking_sink_panics_send_abort() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/boom")).await;
        let fs = read_through(&mut c, FT_ABORT, 1).await;
        assert_eq!(answers(&fs), vec![(FT_ABORT, 1)], "{msg}");
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"late")).await;
        send(&mut c, &held(msg, 3, "/3")).await;
        send(&mut c, &body(3, 0, 0, b"panic")).await;
        send(&mut c, &body(3, FL_BODY_LAST, 1, b"late")).await;
        send(&mut c, &held(msg, 5, "/5")).await;
        send(&mut c, &body(5, 0, 0, b"panic-finish")).await;
        send(&mut c, &body(5, FL_BODY_LAST, 1, b"x")).await;
        send(&mut c, &held(msg, 7, "/7")).await;
        send(&mut c, &body(7, FL_BODY_LAST, 0, b"x")).await;
        let fs = settle(&mut c).await;
        assert_eq!(
            answers(&fs),
            vec![(FT_ABORT, 3), (FT_ABORT, 5), (FT_VERDICT, 7)],
            "{msg}"
        );
        assert!(is_plain_allow(answer_for(&fs, 7)), "{msg}");
        assert_eq!(drops(&log), 3, "{msg}");
        let log = log.lock().unwrap();
        assert!(!log.contains(&Ev::Open("/boom".into())), "{msg}");
        assert!(!log.contains(&Ev::Chunk(b"late".to_vec())), "{msg}");
    }
}

/// The sink is dropped before its verdict is encoded: a `Drop` that
/// panics after a verdict or a `Stop` from `chunk`, or inside `finish`,
/// turns a blocking stream's answer into an ABORT alone, and an async
/// step's into the `sink-failed` allow. On an engine ABORT or a
/// repeated NOTIFY it sends nothing.
#[tokio::test]
async fn sink_drop_panic_replaces_the_verdict() {
    let log: Log = Default::default();
    let mut c = spawn_conn(DropPanicker(log.clone()));
    handshake(&mut c).await;

    // (label, the stream's NOTIFY, the answer each failed sink sends)
    type Open = fn(u64, &str) -> Frame;
    type Failed = fn(&Frame) -> bool;
    let cases: [(&str, Open, Failed); 3] = [
        (BLOCKING[0], |sid, uri| held(BLOCKING[0], sid, uri), |f| f.typ == FT_ABORT),
        (BLOCKING[1], |sid, uri| held(BLOCKING[1], sid, uri), |f| f.typ == FT_ABORT),
        ("async step", async_step, is_sink_failed),
    ];
    let mut dropped = 0;
    for (label, open, failed) in cases {
        send(&mut c, &open(1, "/1")).await;
        send(&mut c, &body(1, 0, 0, b"deny")).await;
        send(&mut c, &open(3, "/3")).await;
        send(&mut c, &body(3, 0, 0, b"stop")).await;
        send(&mut c, &open(5, "/5")).await;
        send(&mut c, &body(5, FL_BODY_LAST, 0, b"x")).await;
        // endings that send nothing
        send(&mut c, &open(7, "/7")).await;
        send(&mut c, &body(7, 0, 0, b"a")).await;
        send(&mut c, &abort(7)).await;
        send(&mut c, &open(9, "/old")).await;
        send(&mut c, &body(9, 0, 0, b"a")).await;
        send(&mut c, &open(9, "/new")).await;
        send(&mut c, &abort(9)).await;
        let fs = settle(&mut c).await;
        dropped += 6;
        assert_eq!(log.lock().unwrap().len(), dropped, "{label}: every sink dropped");
        let sids: Vec<u64> = answers(&fs).iter().map(|a| a.1).collect();
        assert_eq!(sids, [1, 3, 5], "{label}");
        for sid in [1, 3, 5] {
            assert!(failed(answer_for(&fs, sid)), "{label}: sid {sid}");
        }
    }
}

/// A sink's `body_stream` verdict on a blocking stream streams the
/// stream kind's body field after the VERDICT, from `chunk` or from
/// `finish`; with that field unset it is a handler bug, answered deny
/// 500 "agent error" (never ABORT). On an async step, where the engine
/// reads no BODY frames, the verdict goes out without the flag and
/// without `req_body`, its other fields kept.
#[tokio::test]
async fn sink_body_stream_verdicts() {
    for msg in BLOCKING {
        let kind = stream_kind(msg);
        let (h, _log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        // no body: agent error
        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, 0, 0, b"stream")).await;
        send(&mut c, &held(msg, 3, "/3")).await;
        send(&mut c, &body(3, 0, 0, b"finish-stream")).await;
        send(&mut c, &body(3, FL_BODY_LAST, 1, b"x")).await;
        // with the body: streamed
        send(&mut c, &held(msg, 5, "/5")).await;
        send(&mut c, &body(5, 0, 0, &[b"stream-", kind].concat())).await;
        send(&mut c, &held(msg, 7, "/7")).await;
        send(&mut c, &body(7, 0, 0, &[b"finish-stream-", kind].concat())).await;
        send(&mut c, &body(7, FL_BODY_LAST, 1, b"x")).await;
        let fs = settle(&mut c).await;
        assert_eq!(
            answers(&fs),
            [1u64, 3, 5, 7]
                .iter()
                .map(|s| (FT_VERDICT, *s))
                .collect::<Vec<_>>(),
            "{msg}"
        );
        for sid in [1, 3] {
            let v = answer_for(&fs, sid);
            assert!(is_agent_error(v), "{msg}: sid {sid}");
            assert_eq!(v.flags, FL_FIN, "{msg}: sid {sid}");
        }
        for sid in [5, 7] {
            let of: Vec<Frame> = fs.iter().filter(|f| f.sid == sid).cloned().collect();
            check_streamed(&of, &sink_body(), DEFAULT_MAX_FRAME as usize);
        }
    }
    let (h, _log) = sinker_with(None, true);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;
    send(&mut c, &async_step(1, "/1")).await;
    send(&mut c, &body(1, 0, 0, b"stream")).await;
    send(&mut c, &async_step(3, "/3")).await;
    send(&mut c, &body(3, 0, 0, b"finish-stream")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 1, b"x")).await;
    send(&mut c, &async_step(5, "/5")).await;
    send(&mut c, &body(5, 0, 0, b"stream-req")).await;
    send(&mut c, &async_step(7, "/7")).await;
    send(&mut c, &body(7, 0, 0, b"finish-stream-req")).await;
    send(&mut c, &body(7, FL_BODY_LAST, 1, b"x")).await;
    let fs = settle(&mut c).await;
    assert_eq!(
        answers(&fs),
        [1u64, 3, 5, 7]
            .iter()
            .map(|s| (FT_VERDICT, *s))
            .collect::<Vec<_>>()
    );
    for sid in [1, 3, 5, 7] {
        assert!(
            is_body_stream_allow_unflagged(answer_for(&fs, sid)),
            "sid {sid}"
        );
    }
    assert!(fs.iter().all(|f| f.typ != FT_BODY), "BODY on an async step");
}

/// A sink's streamed verdict honours [`Server::max_frame`] as a
/// handler's does.
#[tokio::test]
async fn sink_body_stream_honours_max_frame() {
    for msg in BLOCKING {
        let kind = stream_kind(msg);
        let (h, _log) = sinker_with(None, true);
        let mut srv = server_with(h, 256, None);
        srv.max_frame = 4096;
        let (mut c, _) = spawn_server(srv);
        handshake(&mut c).await;
        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, 0, 0, &[b"stream-", kind].concat())).await;
        send(&mut c, &held(msg, 3, "/3")).await;
        send(&mut c, &body(3, 0, 0, &[b"finish-stream-", kind].concat())).await;
        send(&mut c, &body(3, FL_BODY_LAST, 1, b"x")).await;
        let fs = settle(&mut c).await;
        for sid in [1, 3] {
            let of: Vec<Frame> = fs.iter().filter(|f| f.sid == sid).cloned().collect();
            check_streamed(&of, &sink_body(), 4096);
        }
    }
}

/// `finish` can replace the request body.
#[tokio::test]
async fn sink_finish_sends_req_body() {
    for msg in BLOCKING {
        let (h, _log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, 0, 0, b"finish-req-body")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 1, b"x")).await;
        let fs = settle(&mut c).await;
        let v = answer_for(&fs, 1);
        assert_eq!(v.typ, FT_VERDICT, "{msg}");
        assert_eq!(kv(v, "action"), Some(Value::Str("allow".into())), "{msg}");
        assert_eq!(kv(v, "req-body"), Some(Value::Bin(b"new".to_vec())), "{msg}");
    }
}

/// `finish(true)` from LAST|TRUNCATED, and from a NOTIFY's
/// `body-truncated` with a plain LAST (the last such field counts, and
/// only a `true` BOOL sets it, as in a [`Request`]), on every stream
/// kind: blocking, async step and tap.
#[tokio::test]
async fn sink_finish_merges_truncated() {
    let kinds = [
        ("http-request", FL_NOTIFY_HAS_BODY),
        ("http-response", FL_NOTIFY_HAS_BODY),
        ("http-request", FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY),
        ("http-response", TAP),
    ];
    for (msg, flags) in kinds {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        let bt = |v: Value| ("body-truncated", v);
        let cases: [&[(&str, Value)]; 7] = [
            &[],
            &[bt(Value::Bool(true))],
            &[bt(Value::Bool(true)), bt(Value::Bool(false))],
            &[bt(Value::Bool(false))],
            &[bt(Value::Int(1))],
            &[bt(Value::Str("true".into()))],
            &[bt(Value::Bool(false)), bt(Value::Bool(true))],
        ];
        // sid 1: LAST|TRUNCATED, no field; then one sid per case
        send(&mut c, &open_notify(msg, 1, "/1", flags, &[])).await;
        send(&mut c, &body(1, 0, 0, b"a")).await;
        send(&mut c, &body(1, FL_BODY_LAST | FL_BODY_TRUNCATED, 1, b"b")).await;
        for (i, extra) in cases[1..].iter().enumerate() {
            let sid = 3 + 2 * i as u64;
            send(&mut c, &open_notify(msg, sid, "/n", flags, extra)).await;
            send(&mut c, &body(sid, FL_BODY_LAST, 0, b"c")).await;
        }
        let fs = settle(&mut c).await;
        let tap = msg == "http-response" && flags == TAP;
        let want = if tap { 0 } else { cases.len() };
        assert_eq!(answers(&fs).len(), want, "{msg} {flags:#x}");
        let ends: Vec<bool> = log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Ev::Finish(t) => Some(*t),
                _ => None,
            })
            .collect();
        assert_eq!(
            ends,
            vec![true, true, false, false, false, false, true],
            "{msg} {flags:#x}"
        );
    }
}

/// An async request step: a verdict is sent as is (the engine logs its
/// action, reason, score and vars); a panic anywhere gives the
/// `sink-failed` allow, never an ABORT.
#[tokio::test]
async fn async_step_sink_verdicts_and_panics() {
    let (h, _log) = sinker_with(None, true);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &async_step(1, "/1")).await;
    send(&mut c, &body(1, 0, 0, b"deny")).await;
    send(&mut c, &async_step(3, "/3")).await;
    send(&mut c, &body(3, 0, 0, b"finish-deny")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 1, b"x")).await;
    send(&mut c, &async_step(5, "/boom")).await;
    send(&mut c, &async_step(7, "/7")).await;
    send(&mut c, &body(7, 0, 0, b"panic")).await;
    send(&mut c, &async_step(9, "/9")).await;
    send(&mut c, &body(9, 0, 0, b"panic-finish")).await;
    send(&mut c, &body(9, FL_BODY_LAST, 1, b"x")).await;
    send(&mut c, &async_step(11, "/11")).await;
    send(&mut c, &body(11, FL_BODY_LAST, 0, b"panic")).await;
    let fs = settle(&mut c).await;
    assert_eq!(
        answers(&fs),
        [1u64, 3, 5, 7, 9, 11]
            .iter()
            .map(|s| (FT_VERDICT, *s))
            .collect::<Vec<_>>()
    );
    assert!(is_sink_deny(answer_for(&fs, 1)));
    assert!(is_sink_deny(answer_for(&fs, 3)));
    for sid in [5, 7, 9, 11] {
        assert!(is_sink_failed(answer_for(&fs, sid)), "sid {sid}");
    }
}

/// An engine ABORT or a conn close ends an open blocking sink with no
/// frame and no `finish`; its `Drop` runs.
#[tokio::test]
async fn blocking_sink_abort_and_close_send_nothing() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/1")).await;
        send(&mut c, &body(1, 0, 0, b"a")).await;
        send(&mut c, &abort(1)).await;
        send(&mut c, &body(1, FL_BODY_LAST, 1, b"late")).await;
        send(&mut c, &held(msg, 3, "/3")).await;
        send(&mut c, &body(3, 0, 0, b"b")).await;
        let fs = settle(&mut c).await;
        assert_eq!(answers(&fs), vec![], "{msg}");
        assert_eq!(drops(&log), 1, "{msg}");
        drop(c);
        wait_for("sink drop on conn close", || drops(&log) == 2).await;
        assert_eq!(finishes(&log), 0, "{msg}");
    }
}

/// A repeated NOTIFY drops an open blocking sink with no ABORT; the new
/// stream on the sid is answered as usual.
#[tokio::test]
async fn repeated_notify_replaces_an_open_blocking_sink() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/old")).await;
        send(&mut c, &body(1, 0, 0, b"a")).await;
        send(&mut c, &held(msg, 1, "/new")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"b")).await;
        let fs = settle(&mut c).await;
        assert_eq!(answers(&fs), vec![(FT_VERDICT, 1)], "{msg}");
        assert!(is_plain_allow(answer_for(&fs, 1)), "{msg}");
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                Ev::Open("/old".into()),
                Ev::Chunk(b"a".to_vec()),
                Ev::Drop,
                Ev::Open("/new".into()),
                Ev::Chunk(b"b".to_vec()),
                Ev::Finish(false),
                Ev::Drop
            ],
            "{msg}"
        );
    }
}

/// A stream whose sink the handler declines is buffered for `handle`.
#[tokio::test]
async fn declined_sink_still_buffers() {
    for msg in BLOCKING {
        let (h, log) = sinker_with(None, true);
        let mut c = spawn_conn(h);
        handshake(&mut c).await;

        send(&mut c, &held(msg, 1, "/buf1")).await;
        send(&mut c, &body(1, 0, 0, b"ab")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 1, b"c")).await;
        let fs = read_through(&mut c, FT_VERDICT, 1).await;
        assert_eq!(
            reason(answer_for(&fs, 1)),
            Some(Value::Str(format!("handle:{msg}:3")))
        );
        assert!(log.lock().unwrap().is_empty(), "{msg}");
    }
}

/// Open blocking and async-step sinks hold no request slot: with
/// `max_streams` 1, a buffered stream and a body-less one still get
/// their `handle` calls.
#[tokio::test]
async fn blocking_sinks_hold_no_request_slot() {
    let (h, log) = sinker_with(None, true);
    let (mut c, _stats) = spawn_server(server_with(h, 1, None));
    handshake(&mut c).await;

    for (sid, msg) in [(1u64, BLOCKING[0]), (3, BLOCKING[1])] {
        send(&mut c, &held(msg, sid, &format!("/{sid}"))).await;
        send(&mut c, &body(sid, 0, 0, b"a")).await;
    }
    send(&mut c, &async_step(9, "/9")).await;
    send(&mut c, &body(9, 0, 0, b"a")).await;
    send(&mut c, &held(BLOCKING[0], 5, "/buf5")).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &req_notify(7, "/7", 0)).await;
    let fs = read_verdicts(&mut c, &[5, 7]).await;
    assert_eq!(answers(&fs), vec![(FT_VERDICT, 5), (FT_VERDICT, 7)]);
    assert_eq!(finishes(&log), 0, "the sinks are still open");

    send(&mut c, &body(1, FL_BODY_LAST, 1, b"b")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 1, b"b")).await;
    send(&mut c, &body(9, FL_BODY_LAST, 1, b"b")).await;
    let fs = settle(&mut c).await;
    assert_eq!(
        answers(&fs),
        vec![(FT_VERDICT, 1), (FT_VERDICT, 3), (FT_VERDICT, 9)]
    );
}

/// An async step's sink ends as a blocking one does: `Stop` is an
/// allow before LAST and on it, a verdict on the LAST frame is sent,
/// `finish` decides at LAST (an empty LAST too); an engine ABORT, a
/// repeated NOTIFY and a conn close send nothing.
#[tokio::test]
async fn async_step_sink_ends_like_a_blocking_one() {
    let (h, log) = sinker_with(Some(b"stop"), true);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    send(&mut c, &async_step(1, "/1")).await;
    send(&mut c, &body(1, 0, 0, b"stop")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(answers(&fs), vec![(FT_VERDICT, 1)]);
    send(&mut c, &body(1, FL_BODY_LAST, 1, b"late")).await;
    send(&mut c, &async_step(3, "/3")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"stop")).await;
    send(&mut c, &async_step(5, "/5")).await;
    send(&mut c, &body(5, 0, 0, b"a")).await;
    send(&mut c, &body(5, FL_BODY_LAST, 1, b"b")).await;
    send(&mut c, &async_step(7, "/7")).await;
    send(&mut c, &body(7, 0, 0, b"finish-deny")).await;
    send(&mut c, &body(7, FL_BODY_LAST, 1, b"")).await;
    send(&mut c, &async_step(9, "/9")).await;
    send(&mut c, &body(9, FL_BODY_LAST, 0, b"deny")).await;
    send(&mut c, &async_step(11, "/11")).await;
    send(&mut c, &body(11, 0, 0, b"a")).await;
    send(&mut c, &abort(11)).await;
    send(&mut c, &async_step(13, "/old")).await;
    send(&mut c, &body(13, 0, 0, b"a")).await;
    send(&mut c, &async_step(13, "/new")).await;
    send(&mut c, &body(13, FL_BODY_LAST, 0, b"b")).await;
    send(&mut c, &async_step(15, "/15")).await;
    send(&mut c, &body(15, 0, 0, b"a")).await;
    let fs = settle(&mut c).await;
    assert_eq!(
        answers(&fs),
        [3u64, 5, 7, 9, 13]
            .iter()
            .map(|s| (FT_VERDICT, *s))
            .collect::<Vec<_>>()
    );
    for sid in [3, 5, 13] {
        assert!(is_plain_allow(answer_for(&fs, sid)), "sid {sid}");
    }
    assert!(is_sink_deny(answer_for(&fs, 7)));
    assert!(is_sink_deny(answer_for(&fs, 9)));
    assert!(!log.lock().unwrap().contains(&Ev::Chunk(b"late".to_vec())));
    assert_eq!(finishes(&log), 3, "sids 5, 7 and 13");

    drop(c);
    wait_for("every sink dropped on conn close", || drops(&log) == 9).await;
    assert_eq!(finishes(&log), 3, "no finish at conn close");
}

/// A DISCON ends the conn with every open sink dropped: no frame for
/// any of them, no `finish`, and the conn closes.
#[tokio::test]
async fn discon_drops_open_sinks_without_a_frame() {
    let (h, log) = sinker_with(None, true);
    let mut c = spawn_conn(h);
    handshake(&mut c).await;

    let mut out = Vec::new();
    for (sid, f) in [
        (1u64, held(BLOCKING[0], 1, "/1")),
        (3, held(BLOCKING[1], 3, "/3")),
        (5, async_step(5, "/5")),
        (7, tap(7)),
    ] {
        out.extend(f.marshal());
        out.extend(body(sid, 0, 0, b"a").marshal());
    }
    out.extend(Frame::new(FT_PING, 0, 0, 0, b"p".to_vec()).marshal());
    out.extend(Frame::new(FT_DISCON, 0, 0, 0, Vec::new()).marshal());
    c.write_all(&out).await.unwrap();
    let mut fs = read_through(&mut c, FT_PONG, 0).await;
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut rest))
        .await
        .expect("conn still open after DISCON")
        .unwrap();
    fs.extend(feed(&mut rest).unwrap());
    assert_eq!(answers(&fs), vec![]);
    wait_for("every sink dropped on DISCON", || drops(&log) == 4).await;
    assert_eq!(finishes(&log), 0);
}

/// Answers early for every stream it is asked about, and opens a
/// [`Rec`] sink for a uri starting "/sink"; records each uri
/// `early_verdict` saw.
struct EarlySinker {
    early: Entered,
    log: Log,
}

#[async_trait]
impl AgentHandler for EarlySinker {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::deny(500, "handle must not run")
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        let uri = req.get("uri").unwrap_or("").to_string();
        self.early.lock().unwrap().push(uri);
        Some(Verdict::deny(451, "early"))
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        let uri = view.get_str("uri")?;
        if !uri.starts_with("/sink") {
            return None;
        }
        Some(Rec::new(&self.log, None))
    }
}

/// A stream given a sink never reaches `early_verdict`; one whose sink
/// is declined does.
#[tokio::test]
async fn early_verdict_skips_sink_streams() {
    let early: Entered = Default::default();
    let mut c = spawn_conn(EarlySinker {
        early: early.clone(),
        log: Default::default(),
    });
    handshake(&mut c).await;

    send(&mut c, &held(BLOCKING[0], 1, "/sink1")).await;
    send(&mut c, &held(BLOCKING[1], 3, "/sink3")).await;
    send(&mut c, &async_step(5, "/sink5")).await;
    for sid in [1u64, 3, 5] {
        send(&mut c, &body(sid, FL_BODY_LAST, 0, b"a")).await;
    }
    send(&mut c, &held(BLOCKING[0], 7, "/buf7")).await;
    let fs = read_verdicts(&mut c, &[1, 3, 5, 7]).await;
    for sid in [1, 3, 5] {
        assert!(is_plain_allow(answer_for(&fs, sid)), "sid {sid}");
    }
    assert_eq!(kv(answer_for(&fs, 7), "reason"), Some(Value::Str("early".into())));
    assert_eq!(*early.lock().unwrap(), vec!["/buf7".to_string()]);
}

/// Blocking sinks take no tap slot, and a tap over the tap budget is
/// still skipped while they are open.
#[tokio::test]
async fn tap_budget_ignores_blocking_sinks() {
    let (h, log) = sinker_with(None, true);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &held(BLOCKING[0], 1, "/1")).await;
    send(&mut c, &held(BLOCKING[1], 3, "/3")).await;
    send(&mut c, &tap(5)).await;
    send(&mut c, &tap(7)).await;
    let fs = read_through(&mut c, FT_VERDICT, 7).await;
    assert_eq!(answers(&fs), vec![(FT_VERDICT, 7)]);
    assert!(is_plain_allow(answer_for(&fs, 7)));
    assert_eq!(stats.taps_skipped(), 1);
    let log = log.lock().unwrap();
    let opened: Vec<&Ev> = log.iter().filter(|e| matches!(e, Ev::Open(_))).collect();
    assert_eq!(
        opened,
        vec![&Ev::Open("/1".into()), &Ev::Open("/3".into()), &Ev::Open("/5".into())]
    );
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
                v.reason = Some(format!("{u}|{}", req.header("user-agent").unwrap_or("")));
            }
        }
        v
    }
}

#[test]
fn only_a_bare_allow_is_plain() {
    // anything else takes the generic verdict encoding
    assert!(Verdict::allow().is_plain_allow());
    let mut v = Verdict::allow();
    v.reason = Some("r".into());
    assert!(!v.is_plain_allow());
    assert!(!Verdict::deny(403, "x").is_plain_allow());
}

#[tokio::test]
async fn allow_with_extra_fields_keeps_them() {
    // only a bare allow takes the pre-encoded payload
    let mut c = spawn_conn(Echo);
    handshake(&mut c).await;
    let cases = [
        ("/vars", "vars"),
        ("/ttl", "cache-ttl"),
        ("/res-hdr", "res-hdr-set"),
        ("/score", "score"),
        ("/plain", ""),
    ];
    for (i, (uri, field)) in cases.iter().enumerate() {
        let sid = 2 * i as u64 + 1;
        send(&mut c, &req_notify(sid, uri, 0)).await;
        let fs = read_through(&mut c, FT_VERDICT, sid).await;
        let f = verdict_for(&fs, sid);
        let keys: Vec<String> = f.kvs().unwrap().into_iter().map(|kv| kv.0).collect();
        if field.is_empty() {
            assert_eq!(keys, vec!["action"], "{uri}");
        } else {
            assert_eq!(keys, vec!["action", *field], "{uri}");
        }
    }
}

// ---------- tap budget: taps never starve request inspection ----------

type Entered = Arc<std::sync::Mutex<Vec<String>>>;

/// Buffered `handle` parks every http-response until the gate closes;
/// taps whose uri starts with "/sink" get a sink instead. Records every
/// uri that reaches `handle`.
struct Parked {
    gate: Arc<Semaphore>,
    entered: Entered,
    log: Log,
}

#[async_trait]
impl AgentHandler for Parked {
    async fn handle(&self, req: &Request) -> Verdict {
        let uri = req.get("uri").unwrap_or("").to_string();
        self.entered.lock().unwrap().push(uri.clone());
        if req.msg == "http-response" {
            // closed gate: acquire fails at once
            let _ = self.gate.acquire().await;
        }
        let mut v = Verdict::allow();
        v.reason = Some(uri);
        v
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        let uri = view.get_str("uri")?;
        if !uri.starts_with("/sink") {
            return None;
        }
        self.log.lock().unwrap().push(Ev::Open(uri.into()));
        Some(Rec::new(&self.log, None))
    }
}

fn parked() -> (Parked, Arc<Semaphore>, Entered, Log) {
    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let log: Log = Default::default();
    let h = Parked {
        gate: gate.clone(),
        entered: entered.clone(),
        log: log.clone(),
    };
    (h, gate, entered, log)
}

fn has(entered: &Entered, uri: &str) -> bool {
    entered.lock().unwrap().iter().any(|u| u == uri)
}

/// Read frames until a verdict arrived for every sid in `want`; returns
/// every frame read.
async fn read_verdicts(c: &mut DuplexStream, want: &[u64]) -> Vec<Frame> {
    let mut buf = Vec::new();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !want.iter().all(|s| verdict_sids(&out).contains(s)) {
            let n = c.read_buf(&mut buf).await.unwrap();
            assert!(n > 0, "conn closed waiting for verdicts {want:?}");
            out.extend(feed(&mut buf).unwrap());
        }
    })
    .await
    .expect("timed out waiting for verdicts");
    out
}

/// With `max_streams` N, N taps parked in `handle` (one with a body,
/// one body-less) must not delay a request NOTIFY's verdict.
#[tokio::test]
async fn parked_taps_do_not_delay_request_verdicts() {
    let (h, gate, entered, _log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 2, Some(2)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/tap1", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &resp_notify(3, "/tap3", FL_NOTIFY_ASYNC)).await;
    wait_for("both taps in handle", || {
        has(&entered, "/tap1") && has(&entered, "/tap3")
    })
    .await;

    send(&mut c, &req_notify(5, "/req5", 0)).await;
    let fs = read_through(&mut c, FT_VERDICT, 5).await;
    assert_eq!(verdict_sids(&fs), vec![5]);
    send(&mut c, &req_notify(7, "/req7", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(7, FL_BODY_LAST, 0, b"y")).await;
    let fs = read_through(&mut c, FT_VERDICT, 7).await;
    assert_eq!(verdict_sids(&fs), vec![7]);

    // a third tap is over budget: skipped with a plain allow
    send(&mut c, &resp_notify(9, "/tap9", TAP)).await;
    send(&mut c, &body(9, FL_BODY_LAST, 0, b"z")).await;
    let fs = read_through(&mut c, FT_VERDICT, 9).await;
    assert!(is_plain_allow(verdict_for(&fs, 9)));
    assert_eq!(stats.taps_skipped(), 1);

    gate.close();
    let mut fs = read_verdicts(&mut c, &[1, 3]).await;
    // the budget is free again: a new tap is handled as before
    send(&mut c, &resp_notify(11, "/tap11", TAP)).await;
    send(&mut c, &body(11, FL_BODY_LAST, 0, b"w")).await;
    fs.extend(read_through(&mut c, FT_VERDICT, 11).await);
    let mut sids = verdict_sids(&fs);
    sids.sort_unstable();
    assert_eq!(sids, vec![1, 3, 11]);
    assert!(!has(&entered, "/tap9"), "a skipped tap reached handle");
    assert_eq!(stats.taps_skipped(), 1);
}

/// Open sink taps and parked buffered taps share the tap budget and
/// leave every request slot free.
#[tokio::test]
async fn sink_and_parked_taps_do_not_delay_request_verdicts() {
    let (h, gate, entered, log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 2, Some(2)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/sink1", TAP)).await;
    send(&mut c, &body(1, 0, 0, b"a")).await;
    send(&mut c, &resp_notify(3, "/tap3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"b")).await;
    wait_for("tap in handle", || has(&entered, "/tap3")).await;

    send(&mut c, &req_notify(5, "/req5", 0)).await;
    send(&mut c, &req_notify(7, "/req7", 0)).await;
    let mut sids = verdict_sids(&read_verdicts(&mut c, &[5, 7]).await);
    sids.sort_unstable();
    assert_eq!(sids, vec![5, 7]);

    // both tap slots are taken: a third tap, sink or not, is skipped
    send(&mut c, &resp_notify(9, "/sink9", TAP)).await;
    send(&mut c, &body(9, FL_BODY_LAST, 0, b"c")).await;
    let fs = read_through(&mut c, FT_VERDICT, 9).await;
    assert!(is_plain_allow(verdict_for(&fs, 9)));
    assert_eq!(stats.taps_skipped(), 1);
    assert!(!log.lock().unwrap().contains(&Ev::Open("/sink9".into())));

    // the sink tap ends: its slot is free for the next tap
    send(&mut c, &body(1, FL_BODY_LAST, 1, b"d")).await;
    send(&mut c, &resp_notify(11, "/sink11", TAP)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert!(log.lock().unwrap().contains(&Ev::Open("/sink11".into())));
    assert_eq!(stats.taps_skipped(), 1);
    gate.close();
    read_through(&mut c, FT_VERDICT, 3).await;
}

/// Taps take no request slot: one request slot, three parked taps.
#[tokio::test]
async fn taps_never_take_a_request_slot() {
    let (h, gate, entered, _log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 1, Some(3)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/tap1", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &resp_notify(3, "/tap3", FL_NOTIFY_ASYNC)).await;
    send(&mut c, &resp_notify(5, "/tap5", TAP)).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"y")).await;
    wait_for("three taps in handle", || {
        has(&entered, "/tap1") && has(&entered, "/tap3") && has(&entered, "/tap5")
    })
    .await;

    send(&mut c, &req_notify(7, "/req7", 0)).await;
    let fs = read_through(&mut c, FT_VERDICT, 7).await;
    assert_eq!(verdict_sids(&fs), vec![7]);
    assert_eq!(stats.taps_skipped(), 0);
    gate.close();
    read_verdicts(&mut c, &[1, 3, 5]).await;
}

/// Over budget, a buffered tap is skipped at NOTIFY time: a plain allow,
/// no `handle` call, its BODY frames discarded; the counter shows it.
#[tokio::test]
async fn over_budget_buffered_tap_is_skipped_and_counted() {
    let (h, gate, entered, _log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 4, Some(1)));
    handshake(&mut c).await;
    assert_eq!(stats.taps_skipped(), 0);

    send(&mut c, &resp_notify(1, "/tap1", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    wait_for("tap in handle", || has(&entered, "/tap1")).await;

    send(&mut c, &resp_notify(3, "/tap3", TAP)).await;
    send(&mut c, &body(3, 0, 0, b"a")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 1, b"b")).await;
    send(&mut c, &resp_notify(5, "/tap5", FL_NOTIFY_ASYNC)).await;
    let mut fs = read_verdicts(&mut c, &[3, 5]).await;
    assert_eq!(stats.taps_skipped(), 2);

    // request inspection is unaffected
    send(&mut c, &req_notify(7, "/req7", 0)).await;
    fs.extend(read_through(&mut c, FT_VERDICT, 7).await);

    gate.close();
    fs.extend(read_through(&mut c, FT_VERDICT, 1).await);
    // the tap slot came back with tap 1's verdict
    send(&mut c, &resp_notify(9, "/tap9", TAP)).await;
    send(&mut c, &body(9, FL_BODY_LAST, 0, b"y")).await;
    fs.extend(read_through(&mut c, FT_VERDICT, 9).await);
    fs.extend(settle(&mut c).await);

    assert_eq!(verdict_sids(&fs), vec![3, 5, 7, 1, 9]);
    assert!(is_plain_allow(verdict_for(&fs, 3)) && is_plain_allow(verdict_for(&fs, 5)));
    assert_eq!(
        reason(verdict_for(&fs, 9)),
        Some(Value::Str("/tap9".into()))
    );
    assert!(!has(&entered, "/tap3") && !has(&entered, "/tap5"));
    assert_eq!(stats.taps_skipped(), 2);
}

/// Over budget, a new sink tap is refused (and counted); open sinks are
/// never evicted to make room.
#[tokio::test]
async fn over_budget_sink_tap_is_refused_without_eviction() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(2)));
    handshake(&mut c).await;

    for sid in [1u64, 3, 5] {
        send(&mut c, &tap(sid)).await;
    }
    for sid in [1u64, 3, 5] {
        send(
            &mut c,
            &body(sid, FL_BODY_LAST, 0, format!("b{sid}").as_bytes()),
        )
        .await;
    }
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), vec![5], "the refused tap's allow");
    assert_eq!(stats.taps_skipped(), 1);
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/1".into()),
            Ev::Open("/3".into()),
            Ev::Chunk(b"b1".to_vec()),
            Ev::Finish(false),
            Ev::Drop,
            Ev::Chunk(b"b3".to_vec()),
            Ev::Finish(false),
            Ev::Drop
        ]
    );

    // both sinks ended: the budget is free again
    send(&mut c, &tap(7)).await;
    send(&mut c, &body(7, FL_BODY_LAST, 0, b"b7")).await;
    settle(&mut c).await;
    let log = log.lock().unwrap();
    assert!(log.contains(&Ev::Open("/7".into())));
    assert!(log.contains(&Ev::Chunk(b"b7".to_vec())));
    assert_eq!(stats.taps_skipped(), 1);
}

/// An open sink tap holds only its tap slot: with one request slot,
/// request NOTIFYs (whose bodies the taps-only handler declines) are
/// answered while the sink is still open.
#[tokio::test]
async fn open_sink_tap_leaves_the_request_slot_free() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 1, Some(2)));
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"a")).await;
    send(&mut c, &req_notify(3, "/req3", 0)).await;
    send(&mut c, &req_notify(5, "/req5", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"x")).await;
    let mut sids = verdict_sids(&read_verdicts(&mut c, &[3, 5]).await);
    sids.sort_unstable();
    assert_eq!(sids, vec![3, 5]);
    assert_eq!(
        *log.lock().unwrap(),
        vec![Ev::Open("/1".into()), Ev::Chunk(b"a".to_vec())],
        "the sink is still open"
    );

    send(&mut c, &body(1, FL_BODY_LAST, 1, b"b")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert!(log.lock().unwrap().contains(&Ev::Finish(false)));
    assert_eq!(stats.taps_skipped(), 0);
}

/// A sink tap gives its slot back at ABORT, at Stop and at LAST.
#[tokio::test]
async fn sink_tap_slot_is_released_at_abort_stop_and_last() {
    let (h, log) = sinker(Some(b"stop"));
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &abort(1)).await;
    send(&mut c, &tap(3)).await;
    send(&mut c, &body(3, 0, 0, b"stop")).await;
    send(&mut c, &tap(5)).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &tap(7)).await;
    let fs = settle(&mut c).await;
    // only the Stop before LAST is answered
    assert_eq!(verdict_sids(&fs), vec![3]);
    let opened: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            Ev::Open(u) => Some(u.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec!["/1", "/3", "/5", "/7"]);
    assert_eq!(stats.taps_skipped(), 0);
}

// ---------- compatibility: no sink, behaviour as before ----------

/// Echoes what `handle` saw; records the uris it was called for.
struct Seen {
    calls: Entered,
}

#[async_trait]
impl AgentHandler for Seen {
    async fn handle(&self, req: &Request) -> Verdict {
        let uri = req.get("uri").unwrap_or("").to_string();
        self.calls.lock().unwrap().push(uri.clone());
        assert_ne!(uri, "/panic", "handler panics");
        let mut v = Verdict::allow();
        v.reason = Some(format!(
            "{}|{uri}|{}|{}|{}",
            req.msg,
            String::from_utf8_lossy(&req.body),
            req.body_truncated,
            req.async_mode
        ));
        v
    }
}

fn reason_str(f: &Frame) -> String {
    match reason(f) {
        Some(Value::Str(s)) => s,
        r => panic!("reason {r:?}"),
    }
}

#[tokio::test]
async fn buffered_request_body_is_unchanged() {
    let calls: Entered = Default::default();
    let mut c = spawn_conn(Seen {
        calls: calls.clone(),
    });
    handshake(&mut c).await;

    send(&mut c, &req_notify(1, "/a", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(1, 0, 0, b"ab")).await;
    send(&mut c, &body(1, 0, 1, b"")).await;
    send(&mut c, &body(1, FL_BODY_LAST | FL_BODY_TRUNCATED, 2, b"cd")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    let f = verdict_for(&fs, 1);
    assert_eq!(reason_str(f), "http-request|/a|abcd|true|false");

    send(&mut c, &req_notify(3, "/b", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    let f = verdict_for(&fs, 3);
    assert_eq!(reason_str(f), "http-request|/b|x|false|false");
}

/// Reports what `handle` saw of a trimmed head: `headers_truncated`,
/// the raw `headers-dropped` field, and whether `headers-truncated`
/// stayed out of `fields` (it is parsed, like `body-truncated`).
struct HeadSeen;

#[async_trait]
impl AgentHandler for HeadSeen {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        v.reason = Some(format!(
            "{}|{}|{}|{}",
            req.headers_truncated,
            req.get("headers-dropped").unwrap_or("-"),
            req.fields.contains_key("headers-truncated"),
            req.body_truncated
        ));
        v
    }
}

/// A NOTIFY's `headers-truncated` sets [`Request::headers_truncated`]
/// as `body-truncated` sets `body_truncated`: the last such field
/// counts and only a `true` BOOL sets it, with or without a body;
/// `headers-dropped` stays a raw field.
#[tokio::test]
async fn notify_headers_truncated_sets_the_flag() {
    let mut c = spawn_conn(HeadSeen);
    handshake(&mut c).await;

    let ht = |v: Value| ("headers-truncated", v);
    let hd = ("headers-dropped", Value::Str("cookie,x-pad".into()));
    let cases: [(&[(&str, Value)], &str); 6] = [
        (&[], "false|-|false|false"),
        (
            &[ht(Value::Bool(true)), hd.clone()],
            "true|cookie,x-pad|false|false",
        ),
        (
            &[ht(Value::Bool(true)), ht(Value::Bool(false))],
            "false|-|false|false",
        ),
        (
            &[ht(Value::Bool(false)), ht(Value::Bool(true))],
            "true|-|false|false",
        ),
        (&[ht(Value::Int(1))], "false|-|false|false"),
        (&[ht(Value::Str("true".into()))], "false|-|false|false"),
    ];
    for (i, (extra, want)) in cases.iter().enumerate() {
        let sid = 1 + 2 * i as u64;
        send(&mut c, &open_notify("http-request", sid, "/h", 0, extra)).await;
        let fs = read_through(&mut c, FT_VERDICT, sid).await;
        assert_eq!(reason_str(verdict_for(&fs, sid)), *want, "case {i}");
    }

    // a buffered body keeps it, and the two flags stay apart
    let extra = [ht(Value::Bool(true)), hd];
    send(
        &mut c,
        &open_notify("http-request", 21, "/b", FL_NOTIFY_HAS_BODY, &extra),
    )
    .await;
    send(&mut c, &body(21, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 21).await;
    assert_eq!(
        reason_str(verdict_for(&fs, 21)),
        "true|cookie,x-pad|false|false"
    );
}

#[tokio::test]
async fn buffered_response_tap_is_unchanged() {
    // a handler without a sink: the tap's body is buffered and `handle`
    // runs at LAST, its verdict written as before; ABORT means no call
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        Seen {
            calls: calls.clone(),
        },
        256,
        Some(1),
    ));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/t1", TAP)).await;
    send(&mut c, &body(1, 0, 0, b"ab")).await;
    send(&mut c, &body(1, FL_BODY_LAST | FL_BODY_TRUNCATED, 1, b"cd")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(
        reason_str(verdict_for(&fs, 1)),
        "http-response|/t1|abcd|true|true"
    );

    send(&mut c, &resp_notify(3, "/t3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(
        reason_str(verdict_for(&fs, 3)),
        "http-response|/t3|x|false|true"
    );

    send(&mut c, &resp_notify(5, "/t5", TAP)).await;
    send(&mut c, &body(5, 0, 0, b"ab")).await;
    send(&mut c, &abort(5)).await;
    // a stray LAST after the ABORT reaches nothing
    send(&mut c, &body(5, FL_BODY_LAST, 1, b"late")).await;
    // a body-less tap afterwards: it finds the one slot free, and its
    // verdict anchors "nothing for 5"
    send(&mut c, &resp_notify(7, "/t7", FL_NOTIFY_ASYNC)).await;
    let mut fs = read_through(&mut c, FT_VERDICT, 7).await;
    fs.extend(settle(&mut c).await);
    assert_eq!(verdict_sids(&fs), vec![7]);
    assert_eq!(
        reason_str(verdict_for(&fs, 7)),
        "http-response|/t7||false|true"
    );
    assert_eq!(*calls.lock().unwrap(), vec!["/t1", "/t3", "/t7"]);
    assert_eq!(stats.taps_skipped(), 0);
}

/// Echoes `full_body` of the request `handle` saw.
struct SeenFull;

#[async_trait]
impl AgentHandler for SeenFull {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        v.reason = Some(format!("{}|{}", req.async_mode, req.full_body));
        v
    }
}

#[tokio::test]
async fn buffered_tap_reports_full_body() {
    // NOTIFY FULL_BODY (a Range window nginx cut, tapped from byte 0)
    // reaches `handle` as `full_body`; without the flag it is false
    let mut c = spawn_conn(SeenFull);
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/f", TAP | FL_NOTIFY_FULL_BODY)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"whole")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(reason_str(verdict_for(&fs, 1)), "true|true");

    send(&mut c, &resp_notify(3, "/w", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"window")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(reason_str(verdict_for(&fs, 3)), "true|false");
}

// ---------- tap slots: freed on time, never lost ----------

/// ABORT frees a buffered tap's slot in the same read pass: a tap that
/// follows the ABORT in one write is not skipped.
#[tokio::test]
async fn buffered_tap_abort_frees_its_slot_at_once() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        Seen {
            calls: calls.clone(),
        },
        256,
        Some(1),
    ));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/old", TAP)).await;
    send(&mut c, &body(1, 0, 0, b"a")).await;
    settle(&mut c).await;
    let mut w = abort(1).marshal();
    w.extend(resp_notify(3, "/new", TAP).marshal());
    w.extend(body(3, FL_BODY_LAST, 0, b"x").marshal());
    c.write_all(&w).await.unwrap();
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(
        reason_str(verdict_for(&fs, 3)),
        "http-response|/new|x|false|true"
    );
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(*calls.lock().unwrap(), vec!["/new"]);
}

/// A tap with no slot free gets the plain allow (pre-encoded payload),
/// which stops the engine's copy; its BODY frames reach nothing.
#[tokio::test]
async fn skipped_tap_gets_a_plain_allow() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/1", TAP)).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"skipped")).await;
    send(&mut c, &resp_notify(5, "/5", FL_NOTIFY_ASYNC)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), vec![3, 5]);
    assert!(is_plain_allow(verdict_for(&fs, 3)));
    assert!(is_plain_allow(verdict_for(&fs, 5)));
    assert_eq!(stats.taps_skipped(), 2);
    assert_eq!(*log.lock().unwrap(), vec![Ev::Open("/1".into())]);
}

/// A repeated NOTIFY on a buffered stream replaces it: the new stream
/// gets its body and its verdict, the old one nothing.
#[tokio::test]
async fn repeated_buffered_notify_keeps_the_new_stream() {
    let calls: Entered = Default::default();
    let mut c = spawn_conn(Seen {
        calls: calls.clone(),
    });
    handshake(&mut c).await;

    send(&mut c, &req_notify(1, "/old", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &req_notify(1, "/new", FL_NOTIFY_HAS_BODY)).await;
    // let the replaced stream's task see that it was replaced
    settle(&mut c).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(
        reason_str(verdict_for(&fs, 1)),
        "http-request|/new|x|false|false"
    );
    assert_eq!(*calls.lock().unwrap(), vec!["/new"]);
}

/// A repeated tap NOTIFY at a budget of one takes the slot the stream it
/// replaces held: it is not skipped.
#[tokio::test]
async fn repeated_buffered_tap_notify_is_not_skipped() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        Seen {
            calls: calls.clone(),
        },
        256,
        Some(1),
    ));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/old", TAP)).await;
    settle(&mut c).await;
    send(&mut c, &resp_notify(1, "/new", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(
        reason_str(verdict_for(&fs, 1)),
        "http-response|/new|x|false|true"
    );
    assert_eq!(stats.taps_skipped(), 0);
}

/// An early verdict on a tap frees its slot: the next tap is handled,
/// not skipped, and BODY frames after the verdict are ignored.
#[tokio::test]
async fn early_verdict_on_a_tap_frees_its_slot() {
    let (mut c, stats) = spawn_server(server_with(Early, 256, Some(1)));
    handshake(&mut c).await;

    for sid in [1u64, 3] {
        send(&mut c, &resp_notify(sid, "/t", TAP)).await;
        let fs = read_through(&mut c, FT_VERDICT, sid).await;
        assert_eq!(
            reason(verdict_for(&fs, sid)),
            Some(Value::Str("early".into()))
        );
        send(&mut c, &body(sid, FL_BODY_LAST, 0, b"late")).await;
    }
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(stats.taps_skipped(), 0);
}

/// The engine ends a tap with an empty BODY `LAST|TRUNCATED`: the sink
/// finishes truncated, gets no verdict, and frees its slot.
#[tokio::test]
async fn empty_last_truncated_finishes_a_sink() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/1", TAP)).await;
    send(&mut c, &body(1, 0, 0, b"ab")).await;
    send(&mut c, &body(1, FL_BODY_LAST | FL_BODY_TRUNCATED, 1, b"")).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/1".into()),
            Ev::Chunk(b"ab".to_vec()),
            Ev::Finish(true),
            Ev::Drop,
            Ev::Open("/3".into())
        ]
    );
    assert_eq!(stats.taps_skipped(), 0);
}

/// `max_tap_streams: None` gives taps twice `max_streams` slots.
#[tokio::test]
async fn default_tap_budget_is_twice_max_streams() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 1, None));
    handshake(&mut c).await;

    for sid in [1u64, 3, 5] {
        send(&mut c, &resp_notify(sid, &format!("/{sid}"), TAP)).await;
    }
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), vec![5]);
    assert_eq!(stats.taps_skipped(), 1);
    assert_eq!(
        *log.lock().unwrap(),
        vec![Ev::Open("/1".into()), Ev::Open("/3".into())]
    );
}

/// `max_tap_streams: Some(0)` means one slot, as `max_streams` 0 does.
#[tokio::test]
async fn zero_tap_budget_means_one_slot() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(0)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/1", TAP)).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    settle(&mut c).await;
    assert_eq!(stats.taps_skipped(), 1);
    assert_eq!(*log.lock().unwrap(), vec![Ev::Open("/1".into())]);
}

/// A malformed tap NOTIFY gives back the slot it took.
#[tokio::test]
async fn malformed_tap_notify_frees_its_slot() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    let mut bad = notify_payload("http-response", &[]);
    bad.extend_from_slice(&[1, b'k', 0x7f]); // no byte-len
    send(&mut c, &Frame::new(FT_NOTIFY, TAP, 1, 0, bad)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/3".into()),
            Ev::Chunk(b"y".to_vec()),
            Ev::Finish(false),
            Ev::Drop
        ]
    );
}

/// A tap whose handler panics frees its slot.
#[tokio::test]
async fn handler_panic_frees_the_tap_slot() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        Seen {
            calls: calls.clone(),
        },
        256,
        Some(1),
    ));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/panic", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    wait_for("the panicking handler", || {
        calls.lock().unwrap().contains(&"/panic".to_string())
    })
    .await;
    send(&mut c, &resp_notify(3, "/t3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(verdict_sids(&fs), vec![3]);
    assert_eq!(
        reason_str(verdict_for(&fs, 3)),
        "http-response|/t3|y|false|true"
    );
    assert_eq!(stats.taps_skipped(), 0);
}

/// The tap budget is per connection; the counter sums over them.
#[tokio::test]
async fn tap_budget_is_per_conn_and_stats_sum_over_conns() {
    let (h, log) = sinker(None);
    let srv = server_with(h, 256, Some(1));
    let stats = srv.stats();
    let cfg = srv.conn_cfg();
    let handler = Arc::new(srv.handler);
    let mut cs = Vec::new();
    for _ in 0..2 {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(conn(Box::new(server), handler.clone(), cfg.clone()));
        cs.push(client);
    }
    for (i, c) in cs.iter_mut().enumerate() {
        handshake(c).await;
        send(c, &resp_notify(1, &format!("/c{i}"), TAP)).await;
        send(c, &resp_notify(3, "/over", TAP)).await;
        settle(c).await;
    }
    assert_eq!(stats.taps_skipped(), 2);
    let log = log.lock().unwrap();
    assert!(log.contains(&Ev::Open("/c0".into())) && log.contains(&Ev::Open("/c1".into())));
    assert!(!log.contains(&Ev::Open("/over".into())));
}

// ---------- a panicking sink ends only its own stream ----------

/// A sink whose `chunk` panics is dropped: its stream gets the allow a
/// Stop would, its slot is free, and the conn serves other streams.
#[tokio::test]
async fn sink_chunk_panic_ends_only_its_stream() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/1", TAP)).await;
    send(&mut c, &body(1, 0, 0, b"panic")).await;
    send(&mut c, &req_notify(3, "/req3", 0)).await;
    let fs = read_verdicts(&mut c, &[1, 3]).await;
    assert!(is_plain_allow(verdict_for(&fs, 1)));
    send(&mut c, &body(1, FL_BODY_LAST, 1, b"late")).await;
    send(&mut c, &resp_notify(5, "/5", TAP)).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"x")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            Ev::Open("/1".into()),
            Ev::Chunk(b"panic".to_vec()),
            Ev::Drop,
            Ev::Open("/5".into()),
            Ev::Chunk(b"x".to_vec()),
            Ev::Finish(false),
            Ev::Drop
        ]
    );
}

/// A `body_sink` that panics: the tap is answered allow and dropped, its
/// slot is free, and the conn serves other streams.
#[tokio::test]
async fn body_sink_panic_ends_only_its_stream() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/boom", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &req_notify(3, "/req3", 0)).await;
    let fs = read_verdicts(&mut c, &[1, 3]).await;
    assert!(is_plain_allow(verdict_for(&fs, 1)));
    send(&mut c, &resp_notify(5, "/5", TAP)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(*log.lock().unwrap(), vec![Ev::Open("/5".into())]);
}

/// A sink whose `finish` panics at LAST: no verdict (none is due), the
/// slot is free, and the conn serves other streams.
#[tokio::test]
async fn sink_finish_panic_ends_only_its_stream() {
    let (h, log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/1", TAP)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"panic-finish")).await;
    send(&mut c, &req_notify(3, "/req3", 0)).await;
    let fs = read_verdicts(&mut c, &[3]).await;
    assert_eq!(verdict_sids(&fs), vec![3]);
    send(&mut c, &resp_notify(5, "/5", TAP)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    assert_eq!(stats.taps_skipped(), 0);
    let log = log.lock().unwrap();
    assert!(log.contains(&Ev::Finish(false)), "{log:?}");
    assert_eq!(log.last(), Some(&Ev::Open("/5".into())));
}

// ---------- request slots ----------

/// Request streams wait for a `max_streams` slot: with one slot, a
/// second request is answered only once the first handler returns.
#[tokio::test]
async fn request_streams_wait_for_a_request_slot() {
    let gate = Arc::new(Notify::new());
    let (mut c, _stats) = spawn_server(server_with(Gated { gate: gate.clone() }, 1, None));
    handshake(&mut c).await;

    send(&mut c, &req_notify(1, "/slow", 0)).await;
    send(&mut c, &req_notify(3, "/fast", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    let fs = settle(&mut c).await;
    assert_eq!(
        verdict_sids(&fs),
        Vec::<u64>::new(),
        "sid 3 ran without a slot"
    );
    gate.notify_waiters();
    let fs = read_verdicts(&mut c, &[1, 3]).await;
    assert_eq!(verdict_sids(&fs), vec![1, 3]);
}

// ---------- an ended request stream never reaches its handler ----------

/// Records every call as "early:{uri}" or "handle:{uri}|{body}".
/// `handle` waits on the gate for a uri starting "/hold",
/// `early_verdict` for one starting "/park", and "/late" in either
/// waits on a gate of its own; a call past its gate is recorded in
/// `done`. `handle` panics for "/panic". `early_verdict` answers when
/// the uri ends "/stop".
struct Queue {
    gate: Arc<Semaphore>,
    late: Arc<Semaphore>,
    calls: Entered,
    done: Entered,
}

impl Queue {
    /// Wait for `gate` to close: acquire fails at once then.
    async fn wait(&self, gate: &Semaphore, call: String) {
        let _ = gate.acquire().await;
        self.done.lock().unwrap().push(call);
    }
}

#[async_trait]
impl AgentHandler for Queue {
    async fn handle(&self, req: &Request) -> Verdict {
        let uri = req.get("uri").unwrap_or("").to_string();
        let seen = format!("{uri}|{}", String::from_utf8_lossy(&req.body));
        let call = format!("handle:{seen}");
        self.calls.lock().unwrap().push(call.clone());
        assert!(uri != "/panic", "handle panics");
        if uri.starts_with("/hold") {
            self.wait(&self.gate, call).await;
        } else if uri.starts_with("/late") {
            self.wait(&self.late, call).await;
        }
        let mut v = Verdict::allow();
        v.reason = Some(seen);
        v
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        let uri = req.get("uri").unwrap_or("").to_string();
        let call = format!("early:{uri}");
        self.calls.lock().unwrap().push(call.clone());
        if uri.starts_with("/park") {
            self.wait(&self.gate, call).await;
        }
        uri.ends_with("/stop").then(|| {
            let mut v = Verdict::allow();
            v.reason = Some("early".into());
            v
        })
    }
}

/// A conn over a [`Queue`] handler, with what the tests look at.
struct Queued {
    c: DuplexStream,
    gate: Arc<Semaphore>,
    late: Arc<Semaphore>,
    calls: Entered,
    done: Entered,
    stats: Arc<ServerStats>,
    conn: JoinHandle<Lives>,
}

impl Queued {
    async fn new(max_streams: u32) -> Self {
        let gate = Arc::new(Semaphore::new(0));
        let late = Arc::new(Semaphore::new(0));
        let calls: Entered = Default::default();
        let done: Entered = Default::default();
        let h = Queue {
            gate: gate.clone(),
            late: late.clone(),
            calls: calls.clone(),
            done: done.clone(),
        };
        let srv = server_with(h, max_streams, Some(4));
        let (stats, cfg) = (srv.stats(), srv.conn_cfg());
        let (mut c, server) = tokio::io::duplex(64 * 1024);
        let conn = tokio::spawn(conn_over(
            Box::new(server),
            Arc::new(srv.handler),
            cfg,
            Streams::default(),
            Arc::new(Semaphore::new(4)),
        ));
        handshake(&mut c).await;
        Queued {
            c,
            gate,
            late,
            calls,
            done,
            stats,
            conn,
        }
    }

    /// Park a call for "/hold" on sid 1: it holds a request slot until
    /// the gate closes.
    async fn hold(&mut self) {
        send(&mut self.c, &req_notify(1, "/hold", 0)).await;
        wait_for("the parked call", || has(&self.calls, "handle:/hold|")).await;
    }

    async fn open(&self, n: u64) {
        wait_for(&format!("{n} open requests"), || {
            self.stats.requests_open() == n
        })
        .await;
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// Queue the stream `at` says, its NOTIFY flagged `flags`, on sid 3
    /// behind the parked "/hold" call, which has the only slot; the
    /// calls made so far.
    async fn queue(&mut self, at: At, flags: u32) -> Vec<String> {
        let with_body = flags | FL_NOTIFY_HAS_BODY;
        match at {
            At::NoBody => {
                self.hold().await;
                send(&mut self.c, &req_notify(3, "/q", flags)).await;
            }
            At::Early => {
                self.hold().await;
                send(&mut self.c, &req_notify(3, "/q", with_body)).await;
            }
            At::AfterLast => {
                send(&mut self.c, &req_notify(3, "/q", with_body)).await;
                wait_for("its early_verdict", || has(&self.calls, "early:/q")).await;
                self.hold().await;
                send(&mut self.c, &body(3, FL_BODY_LAST, 0, b"x")).await;
            }
        }
        settle(&mut self.c).await;
        self.open(2).await;
        self.calls()
    }

    /// Open sid 3 and wait until it is inside the call `at` says, which
    /// waits on the gate; how the call is recorded.
    async fn enter(&mut self, at: At) -> &'static str {
        let (uri, flags, call) = match at {
            At::NoBody => ("/hold", 0, "handle:/hold|"),
            At::Early => ("/park/stop", FL_NOTIFY_HAS_BODY, "early:/park/stop"),
            At::AfterLast => ("/hold", FL_NOTIFY_HAS_BODY, "handle:/hold|x"),
        };
        send(&mut self.c, &req_notify(3, uri, flags)).await;
        if matches!(at, At::AfterLast) {
            send(&mut self.c, &body(3, FL_BODY_LAST, 0, b"x")).await;
        }
        wait_for(call, || has(&self.calls, call)).await;
        call
    }
}

/// The call a request stream waits for its slot for, or is inside.
#[derive(Clone, Copy, Debug)]
enum At {
    /// `handle`, without a body
    NoBody,
    /// `early_verdict`
    Early,
    /// `handle`, its body complete
    AfterLast,
}

/// ABORT on a stream queued for a slot: it is gone while the slot is
/// still held, its call is never made, and the stream queued behind it
/// is answered once the slot is free.
async fn abort_in_the_queue(at: At) {
    let mut q = Queued::new(1).await;
    let mut want = q.queue(at, 0).await;
    send(&mut q.c, &req_notify(5, "/live", 0)).await;
    send(&mut q.c, &abort(3)).await;
    let fs = settle(&mut q.c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    q.open(2).await;
    assert_eq!(q.calls(), want);

    q.gate.close();
    let mut fs = read_verdicts(&mut q.c, &[1, 5]).await;
    q.open(0).await;
    fs.extend(settle(&mut q.c).await);
    assert_eq!(verdict_sids(&fs), vec![1, 5]);
    want.push("handle:/live|".into());
    assert_eq!(q.calls(), want);
}

#[tokio::test]
async fn abort_ends_a_queued_request_without_a_body() {
    abort_in_the_queue(At::NoBody).await;
}

#[tokio::test]
async fn abort_ends_a_request_queued_for_early_verdict() {
    abort_in_the_queue(At::Early).await;
}

#[tokio::test]
async fn abort_after_last_ends_a_queued_request() {
    abort_in_the_queue(At::AfterLast).await;
}

/// NOTIFY and ABORT in one read pass, slots free: the task first runs
/// after the ABORT and makes no call.
#[tokio::test]
async fn abort_before_the_task_runs_makes_no_call() {
    let mut q = Queued::new(256).await;
    let mut w = req_notify(1, "/a", 0).marshal();
    w.extend(abort(1).marshal());
    w.extend(req_notify(3, "/b", FL_NOTIFY_HAS_BODY).marshal());
    w.extend(abort(3).marshal());
    w.extend(req_notify(5, "/c", FL_NOTIFY_HAS_BODY).marshal());
    w.extend(body(5, FL_BODY_LAST, 0, b"x").marshal());
    w.extend(abort(5).marshal());
    w.extend(req_notify(7, "/live", 0).marshal());
    q.c.write_all(&w).await.unwrap();
    let mut fs = read_verdicts(&mut q.c, &[7]).await;
    q.open(0).await;
    fs.extend(settle(&mut q.c).await);
    assert_eq!(verdict_sids(&fs), vec![7]);
    assert_eq!(q.calls(), vec!["handle:/live|"]);
    assert_eq!(q.stats.requests(), 4);
}

/// LAST and ABORT come while `early_verdict` runs, which declines: with
/// a slot free too, `handle` is not called.
#[tokio::test]
async fn abort_after_last_during_early_verdict_makes_no_handle_call() {
    let mut q = Queued::new(256).await;
    send(&mut q.c, &req_notify(3, "/park", FL_NOTIFY_HAS_BODY)).await;
    wait_for("early_verdict entered", || has(&q.calls, "early:/park")).await;
    send(&mut q.c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    send(&mut q.c, &abort(3)).await;
    settle(&mut q.c).await;
    q.gate.close();
    q.open(0).await;
    assert_eq!(q.calls(), vec!["early:/park"]);
    assert_eq!(verdict_sids(&settle(&mut q.c).await), Vec::<u64>::new());
}

/// A repeated NOTIFY that opens no stream itself, here one that does
/// not parse, still ends the queued stream on its sid.
#[tokio::test]
async fn malformed_repeated_notify_ends_a_queued_request() {
    for at in [At::NoBody, At::Early, At::AfterLast] {
        let mut q = Queued::new(1).await;
        let want = q.queue(at, 0).await;
        send(&mut q.c, &Frame::new(FT_NOTIFY, 0, 3, 0, vec![0xff])).await;
        settle(&mut q.c).await;
        q.open(1).await;
        q.gate.close();
        q.open(0).await;
        assert_eq!(q.calls(), want, "{at:?}");
    }
}

/// A repeated NOTIFY on the sid of a queued stream: only the second
/// stream is handled, with its own body, and answered once.
#[tokio::test]
async fn repeated_notify_replaces_a_queued_request() {
    for at in [At::NoBody, At::Early, At::AfterLast] {
        let mut q = Queued::new(1).await;
        let mut want = q.queue(at, 0).await;
        send(&mut q.c, &req_notify(3, "/new", FL_NOTIFY_HAS_BODY)).await;
        send(&mut q.c, &body(3, FL_BODY_LAST, 0, b"y")).await;
        settle(&mut q.c).await;
        // the parked call and the new stream
        q.open(2).await;
        assert_eq!(q.stats.requests(), 3, "{at:?}");

        q.gate.close();
        let mut fs = read_verdicts(&mut q.c, &[1, 3]).await;
        q.open(0).await;
        fs.extend(settle(&mut q.c).await);
        assert_eq!(verdict_sids(&fs), vec![1, 3], "{at:?}");
        assert_eq!(reason_str(verdict_for(&fs, 3)), "/new|y", "{at:?}");
        want.extend(["early:/new".into(), "handle:/new|y".into()]);
        assert_eq!(q.calls(), want, "{at:?}");
    }
}

/// The conn's end takes no request received whole: queued for a slot,
/// blocking or async, it is handled once the slot is free. One whose
/// body is incomplete ends with its conn, after `early_verdict`.
#[tokio::test]
async fn queued_requests_are_handled_after_the_conn_ended() {
    for flags in [0, FL_NOTIFY_ASYNC] {
        for (at, whole, then) in [
            (At::NoBody, true, &["handle:/q|"][..]),
            (At::AfterLast, true, &["handle:/q|x"]),
            (At::Early, true, &["early:/q", "handle:/q|x"]),
            (At::Early, false, &["early:/q"]),
        ] {
            let mut q = Queued::new(1).await;
            let mut want = q.queue(at, flags).await;
            if whole && matches!(at, At::Early) {
                send(&mut q.c, &body(3, FL_BODY_LAST, 0, b"x")).await;
            }
            // read in order: every frame sent so far is taken before it
            send(&mut q.c, &Frame::new(FT_DISCON, 0, 0, 0, Vec::new())).await;
            wait_for("the conn's end", || q.stats.conns_open() == 0).await;
            assert_eq!(q.stats.requests_open(), 2, "{at:?}");
            assert_eq!(q.calls(), want, "{at:?}");

            q.gate.close();
            all_closed(&q.stats).await;
            want.extend(then.iter().map(|c| c.to_string()));
            assert_eq!(q.calls(), want, "{at:?} {flags} {whole}");
        }
    }
}

/// A complete tap is handled though its conn ended before the call: its
/// copy is whole. One without a body, one at LAST, and one whose LAST
/// came during `early_verdict`.
#[tokio::test]
async fn complete_taps_are_handled_after_the_conn_ended() {
    let mut q = Queued::new(1).await;
    send(&mut q.c, &resp_notify(1, "/park", TAP)).await;
    wait_for("early_verdict entered", || has(&q.calls, "early:/park")).await;
    // one read pass: neither new tap's task runs before the conn ended
    let mut w = body(1, FL_BODY_LAST, 0, b"x").marshal();
    w.extend(resp_notify(3, "/t3", FL_NOTIFY_ASYNC).marshal());
    w.extend(resp_notify(5, "/t5", TAP).marshal());
    w.extend(body(5, FL_BODY_LAST, 0, b"y").marshal());
    w.extend(Frame::new(FT_DISCON, 0, 0, 0, Vec::new()).marshal());
    q.c.write_all(&w).await.unwrap();
    wait_for("the conn's end", || q.stats.conns_open() == 0).await;
    q.gate.close();
    all_closed(&q.stats).await;
    let mut calls = q.calls();
    calls.sort();
    assert_eq!(
        calls,
        vec![
            "early:/park",
            "early:/t5",
            "handle:/park|x",
            "handle:/t3|",
            "handle:/t5|y"
        ]
    );
}

// ---------- no verdict for a request stream that ended in a call ----------

/// ABORT while a call of the stream runs: the call runs to its end, past
/// the await it was in, and its verdict is not sent. Another stream is
/// answered meanwhile.
async fn abort_in_a_call(at: At) {
    let mut q = Queued::new(256).await;
    let call = q.enter(at).await;
    send(&mut q.c, &abort(3)).await;
    send(&mut q.c, &req_notify(5, "/live", 0)).await;
    let mut fs = read_verdicts(&mut q.c, &[5]).await;
    // the running call keeps its count
    q.open(1).await;
    assert!(!has(&q.done, call));

    q.gate.close();
    q.open(0).await;
    assert!(has(&q.done, call), "the ABORT dropped the call");
    fs.extend(settle(&mut q.c).await);
    assert_eq!(verdict_sids(&fs), vec![5]);
    // no `handle` after the ended stream's `early_verdict`
    let early = usize::from(matches!(at, At::AfterLast));
    assert_eq!(q.calls().len(), 2 + early);
}

#[tokio::test]
async fn abort_during_handle_without_a_body_drops_the_verdict() {
    abort_in_a_call(At::NoBody).await;
}

#[tokio::test]
async fn abort_during_handle_after_last_drops_the_verdict() {
    abort_in_a_call(At::AfterLast).await;
}

#[tokio::test]
async fn abort_during_early_verdict_drops_the_verdict() {
    abort_in_a_call(At::Early).await;
}

/// A repeated NOTIFY while a call of the sid's first stream runs: one
/// verdict, the second stream's, whichever call returns first.
#[tokio::test]
async fn repeated_notify_during_a_call_gets_one_verdict() {
    for at in [At::NoBody, At::Early, At::AfterLast] {
        for old_first in [true, false] {
            let mut q = Queued::new(256).await;
            let call = q.enter(at).await;
            send(&mut q.c, &req_notify(3, "/late", FL_NOTIFY_HAS_BODY)).await;
            send(&mut q.c, &body(3, FL_BODY_LAST, 0, b"y")).await;
            wait_for("the second call", || has(&q.calls, "handle:/late|y")).await;

            let mut fs = Vec::new();
            if old_first {
                q.gate.close();
                q.open(1).await;
                fs.extend(settle(&mut q.c).await);
                assert_eq!(verdict_sids(&fs), Vec::<u64>::new(), "{at:?}");
                q.late.close();
                fs.extend(read_verdicts(&mut q.c, &[3]).await);
            } else {
                q.late.close();
                fs.extend(read_verdicts(&mut q.c, &[3]).await);
                q.gate.close();
            }
            q.open(0).await;
            fs.extend(settle(&mut q.c).await);
            assert_eq!(verdict_sids(&fs), vec![3], "{at:?} {old_first}");
            assert_eq!(reason_str(verdict_for(&fs, 3)), "/late|y", "{at:?}");
            assert!(has(&q.done, call), "{at:?}");
        }
    }
}

/// The conn's end is no ABORT: a call that runs then still answers,
/// into the write side it finds open.
#[tokio::test]
async fn conn_end_during_a_call_keeps_the_verdict() {
    for at in [At::NoBody, At::Early, At::AfterLast] {
        let mut q = Queued::new(256).await;
        q.enter(at).await;
        send(&mut q.c, &Frame::new(FT_DISCON, 0, 0, 0, Vec::new())).await;
        wait_for("the conn's end", || q.stats.conns_open() == 0).await;
        q.gate.close();
        let fs = read_verdicts(&mut q.c, &[3]).await;
        assert_eq!(verdict_sids(&fs), vec![3], "{at:?}");
        all_closed(&q.stats).await;
    }
}

/// An ABORT that comes after the stream's answer changes nothing: no
/// frame, no other stream ended, and the sid can be used again.
#[tokio::test]
async fn abort_for_an_answered_sid_changes_nothing() {
    let mut q = Queued::new(256).await;
    q.hold().await;
    for flags in [0, FL_NOTIFY_HAS_BODY] {
        for uri in ["/a", "/b"] {
            send(&mut q.c, &req_notify(3, uri, flags)).await;
            if flags != 0 {
                send(&mut q.c, &body(3, FL_BODY_LAST, 0, b"x")).await;
            }
            let fs = read_verdicts(&mut q.c, &[3]).await;
            let want = if flags != 0 { "|x" } else { "|" };
            assert_eq!(reason_str(verdict_for(&fs, 3)), format!("{uri}{want}"));
            send(&mut q.c, &abort(3)).await;
            assert_eq!(verdict_sids(&settle(&mut q.c).await), Vec::<u64>::new());
        }
    }
    q.gate.close();
    let fs = read_verdicts(&mut q.c, &[1]).await;
    assert_eq!(verdict_sids(&fs), vec![1]);
}

/// The read loop's map of request streams holds no more than its floor
/// when few are open, however many were answered, panicked or were
/// aborted, before their answer or after it. The open ones stay in it:
/// an ABORT still finds them.
#[tokio::test]
async fn the_map_of_request_streams_stays_bounded() {
    for (uri, aborted) in [("/a", false), ("/panic", false), ("/a", true), ("/hold", true)] {
        let mut q = Queued::new(256).await;
        q.hold().await;
        let mut fs = Vec::new();
        for i in 0..5 * LIVES_FLOOR as u64 {
            // half of them with a body
            let (sid, with_body) = (2 * i + 3, i % 2 == 1);
            let flags = if with_body { FL_NOTIFY_HAS_BODY } else { 0 };
            send(&mut q.c, &req_notify(sid, uri, flags)).await;
            if with_body {
                send(&mut q.c, &body(sid, FL_BODY_LAST, 0, b"x")).await;
            }
            if aborted {
                send(&mut q.c, &abort(sid)).await;
            }
            if i % 16 == 15 {
                fs.extend(settle(&mut q.c).await);
            }
            if uri != "/hold" {
                q.open(1).await;
            }
        }
        send(&mut q.c, &abort(1)).await;
        fs.extend(settle(&mut q.c).await);
        q.gate.close();
        q.open(0).await;
        fs.extend(settle(&mut q.c).await);
        let answered = verdict_sids(&fs);
        assert!(!answered.contains(&1), "{uri} {aborted}");
        if uri == "/a" && !aborted {
            assert_eq!(answered.len(), 5 * LIVES_FLOOR);
        }
        drop(q.c);
        let lives = q.conn.await.unwrap();
        let left = lives.map.len() + lives.free.len();
        assert!(left <= LIVES_FLOOR, "{uri} {aborted}: {left} entries");
    }
}

/// A stream opened after sweeps over aborted ones is live: no entry of
/// an ended stream is used again.
#[tokio::test]
async fn streams_after_aborted_ones_are_answered() {
    let mut q = Queued::new(256).await;
    let n = 3 * LIVES_FLOOR as u64;
    for sid in 1..=n {
        send(&mut q.c, &req_notify(sid, "/a", 0)).await;
        send(&mut q.c, &abort(sid)).await;
        settle(&mut q.c).await;
        q.open(0).await;
    }
    for sid in n + 1..=2 * n {
        send(&mut q.c, &req_notify(sid, "/live", 0)).await;
        read_verdicts(&mut q.c, &[sid]).await;
    }
}

/// With many streams open the map stays within twice their number, and
/// a sweep drops none of them. Once they are gone, few entries stay.
#[test]
fn a_sweep_keeps_the_open_request_streams() {
    let mut lives = Lives::default();
    let n = 3 * LIVES_FLOOR as u64;
    let open: Vec<_> = (0..n).map(|sid| lives.open(sid)).collect();
    for sid in n..20 * n {
        drop(lives.open(sid));
        assert!(lives.map.len() + lives.free.len() <= 2 * open.len());
    }
    for (sid, life) in open.iter().enumerate() {
        assert!(Arc::ptr_eq(&lives.map[&(sid as u64)], life));
    }

    drop(open);
    for sid in 20 * n..30 * n {
        drop(lives.open(sid));
    }
    assert!(lives.map.len() <= LIVES_FLOOR);
    assert!(lives.free.len() <= 4 * LIVES_FLOOR);
}

/// A tap's verdict goes out though the tap ended during the call: an
/// early one, and `handle`'s after LAST. The engine ignores both.
#[tokio::test]
async fn an_ended_taps_verdict_is_still_sent() {
    let mut q = Queued::new(256).await;
    send(&mut q.c, &resp_notify(1, "/park/stop", TAP)).await;
    send(&mut q.c, &resp_notify(3, "/hold", TAP)).await;
    send(&mut q.c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    wait_for("both calls", || {
        has(&q.calls, "early:/park/stop") && has(&q.calls, "handle:/hold|x")
    })
    .await;
    send(&mut q.c, &abort(1)).await;
    send(&mut q.c, &abort(3)).await;
    settle(&mut q.c).await;
    q.gate.close();
    let fs = read_verdicts(&mut q.c, &[1, 3]).await;
    assert_eq!(reason_str(verdict_for(&fs, 1)), "early");
    assert_eq!(reason_str(verdict_for(&fs, 3)), "/hold|x");
}

/// `early_verdict` for "/old" waits on a gate and answers; any other
/// stream gets `handle` at LAST.
struct LateEarly {
    gate: Arc<Semaphore>,
    entered: Entered,
}

#[async_trait]
impl AgentHandler for LateEarly {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        v.reason = Some(format!(
            "{}|{}",
            req.get("uri").unwrap_or(""),
            String::from_utf8_lossy(&req.body)
        ));
        v
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        if req.get("uri") != Some("/old") {
            return None;
        }
        self.entered.lock().unwrap().push("/old".into());
        // closed gate: acquire fails at once
        let _ = self.gate.acquire().await;
        let mut v = Verdict::allow();
        v.reason = Some("early".into());
        Some(v)
    }
}

/// A replaced request stream's late early verdict is not sent, and
/// leaves the stream that replaced it on the sid alone: it still gets
/// its body and `handle`.
#[tokio::test]
async fn late_early_verdict_leaves_the_replacing_stream() {
    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let h = LateEarly {
        gate: gate.clone(),
        entered: entered.clone(),
    };
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(4)));
    handshake(&mut c).await;

    send(&mut c, &req_notify(1, "/old", FL_NOTIFY_HAS_BODY)).await;
    wait_for("early_verdict entered", || has(&entered, "/old")).await;
    send(&mut c, &req_notify(1, "/new", FL_NOTIFY_HAS_BODY)).await;
    settle(&mut c).await;
    assert_eq!(stats.requests_open(), 2);
    gate.close();
    wait_for("the replaced stream's end", || stats.requests_open() == 1).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(
        reason(verdict_for(&fs, 1)),
        Some(Value::Str("/new|x".into()))
    );
}

// ---------- a tap inside early_verdict holds its slot ----------

/// `early_verdict` records "in:{uri}" and panics for a uri starting
/// "/panic"; for a uri starting "/park" it waits on a gate, records
/// "out:{uri}", and answers "early" when the uri ends "/stop" (None
/// otherwise). `handle` answers "{uri}|{body}".
struct ParkedEarly {
    gate: Arc<Semaphore>,
    entered: Entered,
}

#[async_trait]
impl AgentHandler for ParkedEarly {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        v.reason = Some(format!(
            "{}|{}",
            req.get("uri").unwrap_or(""),
            String::from_utf8_lossy(&req.body)
        ));
        v
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        let uri = req.get("uri").unwrap_or("").to_string();
        self.entered.lock().unwrap().push(format!("in:{uri}"));
        assert!(!uri.starts_with("/panic"), "early_verdict panics");
        if !uri.starts_with("/park") {
            return None;
        }
        // closed gate: acquire fails at once
        let _ = self.gate.acquire().await;
        self.entered.lock().unwrap().push(format!("out:{uri}"));
        if !uri.ends_with("/stop") {
            return None;
        }
        let mut v = Verdict::allow();
        v.reason = Some("early".into());
        Some(v)
    }
}

/// A [`ParkedEarly`] conn with a tap budget of one: the client end, the
/// gate, the calls and the counters.
async fn parked_early() -> (DuplexStream, Arc<Semaphore>, Entered, Arc<ServerStats>) {
    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let h = ParkedEarly {
        gate: gate.clone(),
        entered: entered.clone(),
    };
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;
    (c, gate, entered, stats)
}

/// An `early_verdict` that panics before LAST takes its stream's body
/// buffer with it: the read loop holds nothing more for that sid, so a
/// tap's buffer never outlives the slot that bounded it. Request
/// streams go the same way.
#[tokio::test]
async fn early_verdict_panic_drops_the_body_buffer() {
    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let srv = server_with(
        ParkedEarly {
            gate,
            entered: entered.clone(),
        },
        256,
        Some(1),
    );
    let stats = srv.stats();
    let cfg = srv.conn_cfg();
    let streams = Streams::default();
    let (mut c, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(conn_over(
        Box::new(server),
        Arc::new(srv.handler),
        cfg,
        streams.clone(),
        Arc::new(Semaphore::new(1)),
    ));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/panic", TAP)).await;
    send(&mut c, &req_notify(5, "/panic-req", FL_NOTIFY_HAS_BODY)).await;
    wait_for("both early_verdict calls", || {
        has(&entered, "in:/panic") && has(&entered, "in:/panic-req")
    })
    .await;
    // the panicking tap's slot is free: the next tap is admitted
    send(&mut c, &resp_notify(3, "/t3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(reason_str(verdict_for(&fs, 3)), "/t3|y");
    assert_eq!(stats.taps_skipped(), 0);
    // and nothing buffers the ended streams' bodies
    send(&mut c, &body(1, 0, 0, b"more")).await;
    send(&mut c, &body(5, 0, 0, b"more")).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), Vec::<u64>::new());
    let map = streams.lock().unwrap();
    assert!(!map.contains_key(&1), "the panicked tap still buffers");
    assert!(!map.contains_key(&5), "the panicked request still buffers");
}

/// ABORT during a tap's `early_verdict` does not free its slot while
/// the call runs: the budget bounds handler calls. The slot is free
/// once the call returns.
#[tokio::test]
async fn abort_during_early_verdict_keeps_the_slot_until_it_returns() {
    let (mut c, gate, entered, stats) = parked_early().await;

    send(&mut c, &resp_notify(1, "/park", TAP)).await;
    wait_for("early_verdict entered", || has(&entered, "in:/park")).await;
    send(&mut c, &abort(1)).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), vec![3]);
    assert!(is_plain_allow(verdict_for(&fs, 3)));
    assert_eq!(stats.taps_skipped(), 1);
    assert!(!has(&entered, "in:/3"), "two calls at a budget of one");

    gate.close();
    wait_for("early_verdict returned", || has(&entered, "out:/park")).await;
    send(&mut c, &resp_notify(5, "/5", TAP)).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 5).await;
    assert_eq!(verdict_sids(&fs), vec![5], "a verdict for the aborted tap");
    assert_eq!(reason(verdict_for(&fs, 5)), Some(Value::Str("/5|x".into())));
    assert_eq!(stats.taps_skipped(), 1);
}

/// NOTIFY, ABORT and the next tap in one read pass: the aborted tap's
/// task has not run, so it never calls `early_verdict`, and its slot is
/// free at once.
#[tokio::test]
async fn abort_before_early_verdict_frees_the_slot_at_once() {
    let (mut c, _gate, entered, stats) = parked_early().await;

    let mut w = resp_notify(1, "/park", TAP).marshal();
    w.extend(abort(1).marshal());
    w.extend(resp_notify(3, "/3", TAP).marshal());
    w.extend(body(3, FL_BODY_LAST, 0, b"x").marshal());
    c.write_all(&w).await.unwrap();
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(reason(verdict_for(&fs, 3)), Some(Value::Str("/3|x".into())));
    assert_eq!(stats.taps_skipped(), 0);
    assert!(!has(&entered, "in:/park"), "early_verdict for an ended tap");
}

/// LAST during a tap's `early_verdict`: the slot stays held through
/// `handle` (None) or until the early verdict is queued (Some); the
/// next tap after that verdict is not skipped.
#[tokio::test]
async fn last_during_early_verdict_holds_the_slot_to_the_verdict() {
    for (uri, want) in [("/park", "/park|x"), ("/park/stop", "early")] {
        let (mut c, gate, entered, stats) = parked_early().await;

        send(&mut c, &resp_notify(1, uri, TAP)).await;
        wait_for("early_verdict entered", || {
            has(&entered, &format!("in:{uri}"))
        })
        .await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
        send(&mut c, &resp_notify(3, "/3", TAP)).await;
        let fs = settle(&mut c).await;
        assert_eq!(verdict_sids(&fs), vec![3], "{uri}");
        assert_eq!(stats.taps_skipped(), 1, "{uri}");

        gate.close();
        let fs = read_through(&mut c, FT_VERDICT, 1).await;
        assert_eq!(
            reason(verdict_for(&fs, 1)),
            Some(Value::Str(want.into())),
            "{uri}"
        );
        send(&mut c, &resp_notify(5, "/5", TAP)).await;
        send(&mut c, &body(5, FL_BODY_LAST, 0, b"y")).await;
        let fs = read_through(&mut c, FT_VERDICT, 5).await;
        assert_eq!(
            reason(verdict_for(&fs, 5)),
            Some(Value::Str("/5|y".into())),
            "{uri}"
        );
        assert_eq!(stats.taps_skipped(), 1, "{uri}");
    }
}

/// After an `early_verdict` that answers None, a buffered tap holds its
/// slot again until `handle` returns.
#[tokio::test]
async fn buffered_tap_holds_its_slot_after_early_verdict() {
    let (mut c, _gate, entered, stats) = parked_early().await;

    send(&mut c, &resp_notify(1, "/1", TAP)).await;
    wait_for("early_verdict entered", || has(&entered, "in:/1")).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    let fs = settle(&mut c).await;
    assert_eq!(verdict_sids(&fs), vec![3]);
    assert_eq!(stats.taps_skipped(), 1);

    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(reason(verdict_for(&fs, 1)), Some(Value::Str("/1|x".into())));
    send(&mut c, &resp_notify(5, "/5", TAP)).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"y")).await;
    let fs = read_through(&mut c, FT_VERDICT, 5).await;
    assert_eq!(reason(verdict_for(&fs, 5)), Some(Value::Str("/5|y".into())));
    assert_eq!(stats.taps_skipped(), 1);
}

/// An early verdict on a buffered tap ends its stream before its slot
/// is free: when the verdict arrives the read loop holds no body buffer
/// for that sid, a BODY frame sent during the call included, later BODY
/// frames buffer nothing, and the next tap is admitted.
#[tokio::test]
async fn early_verdict_drops_the_body_buffer_before_the_slot() {
    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let srv = server_with(
        ParkedEarly {
            gate: gate.clone(),
            entered: entered.clone(),
        },
        256,
        Some(1),
    );
    let stats = srv.stats();
    let cfg = srv.conn_cfg();
    let streams = Streams::default();
    let (mut c, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(conn_over(
        Box::new(server),
        Arc::new(srv.handler),
        cfg,
        streams.clone(),
        Arc::new(Semaphore::new(1)),
    ));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/park/stop", TAP)).await;
    wait_for("early_verdict entered", || has(&entered, "in:/park/stop")).await;
    send(&mut c, &body(1, 0, 0, b"during")).await;
    settle(&mut c).await;
    assert!(
        streams.lock().unwrap().contains_key(&1),
        "the parked tap buffers"
    );

    gate.close();
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(
        reason(verdict_for(&fs, 1)),
        Some(Value::Str("early".into()))
    );
    assert!(
        !streams.lock().unwrap().contains_key(&1),
        "the tap's body buffer outlived its verdict"
    );
    send(&mut c, &body(1, 0, 1, b"late")).await;
    send(&mut c, &resp_notify(3, "/3", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    let fs = read_through(&mut c, FT_VERDICT, 3).await;
    assert_eq!(verdict_sids(&fs), vec![3]);
    assert_eq!(reason(verdict_for(&fs, 3)), Some(Value::Str("/3|y".into())));
    assert_eq!(stats.taps_skipped(), 0);
    assert!(
        !streams.lock().unwrap().contains_key(&1),
        "a BODY frame after the verdict buffered"
    );
}

/// An early verdict on a buffered tap frees its slot only once its
/// Slot is out of the map. The test holds the map's lock, as the read
/// loop does on another worker: until it lets go, the slot stays taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_verdict_frees_the_tap_slot_after_the_body_buffer() {
    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let srv = server_with(
        ParkedEarly {
            gate: gate.clone(),
            entered: entered.clone(),
        },
        256,
        Some(1),
    );
    let cfg = srv.conn_cfg();
    let streams = Streams::default();
    let tap_sem = Arc::new(Semaphore::new(1));
    let (mut c, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(conn_over(
        Box::new(server),
        Arc::new(srv.handler),
        cfg,
        streams.clone(),
        tap_sem.clone(),
    ));
    handshake(&mut c).await;
    send(&mut c, &resp_notify(1, "/park/stop", TAP)).await;
    wait_for("early_verdict entered", || has(&entered, "in:/park/stop")).await;
    assert_eq!(tap_sem.available_permits(), 0);

    // this thread blocks, the conn's tasks run on the workers
    let freed_with_slot_in_map = {
        let map = streams.lock().unwrap();
        gate.close();
        let t0 = std::time::Instant::now();
        while !has(&entered, "out:/park/stop") {
            if t0.elapsed() > Duration::from_secs(2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let t1 = std::time::Instant::now();
        let mut freed = false;
        while !freed && t1.elapsed() < Duration::from_millis(100) {
            freed = tap_sem.available_permits() == 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        freed && map.contains_key(&1)
    };
    assert!(
        has(&entered, "out:/park/stop"),
        "early_verdict never returned"
    );
    assert!(
        !freed_with_slot_in_map,
        "the tap slot was freed while its body buffer was in the map"
    );

    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(
        reason(verdict_for(&fs, 1)),
        Some(Value::Str("early".into()))
    );
    wait_for("the tap slot freed", || tap_sem.available_permits() == 1).await;
    assert!(!streams.lock().unwrap().contains_key(&1));
}

struct Waiting {
    started: tokio::sync::mpsc::UnboundedSender<()>,
    handled: Arc<AtomicBool>,
    // dropped with the handler: once the conn and every stream task
    // holding the handler's Arc are gone
    _alive: tokio::sync::mpsc::Sender<()>,
}

#[async_trait]
impl AgentHandler for Waiting {
    async fn handle(&self, _req: &Request) -> Verdict {
        self.handled.store(true, Ordering::SeqCst);
        Verdict::allow()
    }

    async fn early_verdict(&self, _req: &Request) -> Option<Verdict> {
        let _ = self.started.send(());
        None
    }
}

/// A conn that ends while a stream still waits for BODY LAST must end
/// that stream: its task exits, and the writer and socket close.
#[tokio::test]
async fn conn_close_ends_streams_awaiting_last() {
    let (started_tx, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (alive_tx, mut alive) = tokio::sync::mpsc::channel::<()>(1);
    let handled = Arc::new(AtomicBool::new(false));
    let mut c = spawn_conn(Waiting {
        started: started_tx,
        handled: handled.clone(),
        _alive: alive_tx,
    });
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
    send(&mut c, &Frame::new(FT_BODY, 0, 1, 0, b"partial".to_vec())).await;
    tokio::time::timeout(Duration::from_secs(2), started.recv())
        .await
        .expect("stream task never started")
        .expect("handler dropped before the stream started");

    // engine closes its side; the conn's read loop sees EOF
    c.shutdown().await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), alive.recv())
        .await
        .expect("stream task still alive after the conn closed");
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut rest))
        .await
        .expect("conn write half still open after the conn closed")
        .unwrap();
    assert_eq!(n, 0, "unexpected frames after close");
    assert!(!handled.load(Ordering::SeqCst), "handle ran without LAST");
}

/// An accept error does not end the listener. `EMFILE` (no descriptor
/// for the next conn) is counted and waited out; an aborted conn is
/// skipped. The conn accepted after them gets its handshake.
#[tokio::test]
async fn accept_errors_do_not_end_the_listener() {
    use std::collections::VecDeque;
    use std::io::{Error, ErrorKind};

    let srv = server_with(
        Gated {
            gate: Arc::new(Notify::new()),
        },
        256,
        None,
    );
    let (stats, cfg) = (srv.stats(), srv.conn_cfg());
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let emfile = || Error::from_raw_os_error(24); // EMFILE on Linux and BSDs
    let mut script: VecDeque<std::io::Result<Box<dyn Io>>> = VecDeque::from([
        Err(emfile()),
        Err(emfile()),
        Err(Error::from(ErrorKind::ConnectionAborted)),
        Ok(Box::new(server) as Box<dyn Io>),
    ]);
    let accept = move || {
        let next = script.pop_front();
        async move {
            match next {
                Some(r) => r,
                None => std::future::pending().await,
            }
        }
    };

    let t0 = std::time::Instant::now();
    let task = tokio::spawn(accept_loop(accept, Arc::new(srv.handler), cfg));
    tokio::time::timeout(Duration::from_secs(5), handshake(&mut client))
        .await
        .expect("the conn after the accept errors is served");
    assert!(t0.elapsed() >= 2 * ACCEPT_PAUSE, "{:?}", t0.elapsed());
    assert_eq!(stats.accept_errors(), 2);
    assert!(!task.is_finished());
    task.abort();
}

/// The pause after an accept error needs no timer: a runtime built
/// with `enable_io()` alone goes through it and serves the next conn.
#[test]
fn accept_pause_runs_without_a_timer() {
    use std::collections::VecDeque;
    use std::io::Error;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        rt.block_on(async {
            let srv = server_with(
                Gated {
                    gate: Arc::new(Notify::new()),
                },
                256,
                None,
            );
            let (stats, cfg) = (srv.stats(), srv.conn_cfg());
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let mut script: VecDeque<std::io::Result<Box<dyn Io>>> = VecDeque::from([
                Err(Error::from_raw_os_error(24)), // EMFILE
                Ok(Box::new(server) as Box<dyn Io>),
            ]);
            let accept = move || {
                let next = script.pop_front();
                async move {
                    match next {
                        Some(r) => r,
                        None => std::future::pending().await,
                    }
                }
            };
            tokio::spawn(accept_loop(accept, Arc::new(srv.handler), cfg));
            // handshake() and read_through() time out with tokio::time
            let mut hello = Vec::new();
            enc_kv(&mut hello, "version", &Value::Uint(VERSION as u64));
            send(&mut client, &Frame::new(FT_ENGINE_HELLO, 0, 0, 0, hello)).await;
            let mut buf = Vec::new();
            loop {
                assert!(client.read_buf(&mut buf).await.unwrap() > 0, "conn closed");
                if feed(&mut buf)
                    .unwrap()
                    .iter()
                    .any(|f| f.typ == FT_AGENT_HELLO)
                {
                    break;
                }
            }
            done.send(stats.accept_errors()).unwrap();
        });
    });
    // no timer in that runtime: the deadline is kept out here
    let errors = wait
        .recv_timeout(Duration::from_secs(5))
        .expect("the conn after the accept error is served");
    assert_eq!(errors, 1);
}

/// A fresh, empty directory for one test's unix socket path.
fn listen_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir()
        .join(format!("xngin-listen-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// `listen("unix:…")` must not delete what is not a socket: a regular
/// file, or a symlink (even one to a socket), stays as it was and the
/// error names the path.
#[tokio::test]
async fn unix_listen_refuses_a_path_that_is_not_a_socket() {
    let d = listen_dir("refuse");
    let file = d.join("file");
    std::fs::write(&file, b"keep me").unwrap();
    let sock = d.join("sock");
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let to_file = d.join("to-file");
    std::os::unix::fs::symlink(&file, &to_file).unwrap();
    let to_sock = d.join("to-sock");
    std::os::unix::fs::symlink(&sock, &to_sock).unwrap();

    for p in [&file, &to_file, &to_sock] {
        let addr = format!("unix:{}", p.display());
        // Bound the wait: a listen that took the path serves forever.
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            Server::new(EchoHeader).listen(&addr),
        )
        .await;
        let e = r
            .unwrap_or_else(|_| panic!("{addr}: listen took the path"))
            .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{addr}");
        assert!(e.to_string().contains(&addr), "{addr}: {e}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
    for l in [&to_file, &to_sock] {
        assert!(std::fs::symlink_metadata(l).unwrap().is_symlink());
    }
    assert!(std::fs::symlink_metadata(&sock).unwrap().file_type().is_socket());
    std::fs::remove_dir_all(&d).unwrap();
}

/// A socket left by an earlier run is removed, and the new listener
/// takes its path.
#[tokio::test]
async fn unix_listen_replaces_a_stale_socket() {
    let d = listen_dir("stale");
    let sock = d.join("sock");
    // std does not unlink on drop: the file outlives its listener.
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    assert!(tokio::net::UnixStream::connect(&sock).await.is_err());

    let addr = format!("unix:{}", sock.display());
    let srv = tokio::spawn(async move { Server::new(EchoHeader).listen(&addr).await });
    let mut up = false;
    for _ in 0..200 {
        if tokio::net::UnixStream::connect(&sock).await.is_ok() {
            up = true;
            break;
        }
        assert!(!srv.is_finished(), "listen ended: {:?}", srv.await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    srv.abort();
    assert!(up, "no listener took the stale socket's path");
    std::fs::remove_dir_all(&d).unwrap();
}

/// A second server started on a running one's path is refused, and the
/// first keeps its path and keeps accepting.
#[tokio::test]
async fn unix_listen_refuses_a_running_servers_socket() {
    let d = listen_dir("live");
    let sock = d.join("sock");
    let addr = format!("unix:{}", sock.display());
    let a = addr.clone();
    let first = tokio::spawn(async move { Server::new(EchoHeader).listen(&a).await });
    let mut up = false;
    for _ in 0..200 {
        if tokio::net::UnixStream::connect(&sock).await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(up, "the first server never listened");
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sock).unwrap());

    let r = tokio::time::timeout(
        Duration::from_secs(2),
        Server::new(EchoHeader).listen(&addr),
    )
    .await;
    let e = r
        .unwrap_or_else(|_| panic!("{addr}: the second server took the path"))
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
    assert!(e.to_string().contains(&addr), "{e}");

    // the same socket file, and the first server still on it: a new
    // conn completes the handshake
    let m = std::fs::metadata(&sock).unwrap();
    assert_eq!(std::os::unix::fs::MetadataExt::ino(&m), ino);
    assert!(!first.is_finished());
    let mut c = tokio::net::UnixStream::connect(&sock).await.unwrap();
    handshake(&mut c).await;
    first.abort();
    std::fs::remove_dir_all(&d).unwrap();
}

/// `unix:` with a leading NUL is a Linux abstract address: no file to
/// check or remove, and the listener binds it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn unix_listen_binds_an_abstract_address() {
    let name = format!("\0xngin-listen-{}-abstract", std::process::id());
    let addr = format!("unix:{name}");
    let srv = tokio::spawn(async move { Server::new(EchoHeader).listen(&addr).await });
    let mut c = None;
    for _ in 0..200 {
        if let Ok(s) = tokio::net::UnixStream::connect(&name).await {
            c = Some(s);
            break;
        }
        assert!(!srv.is_finished(), "listen ended: {:?}", srv.await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut c = c.expect("no listener on the abstract address");
    handshake(&mut c).await;
    srv.abort();
}

/// Between the probe and the unlink the stale socket is checked again:
/// only the same socket (dev and inode) is removed, not a file or a new
/// server's socket put in its place.
#[test]
fn stale_socket_is_removed_only_while_unchanged() {
    let d = listen_dir("recheck");
    let sock = d.join("sock");
    let p = sock.to_str().unwrap();
    let bind = || drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());

    bind();
    let probed = std::fs::symlink_metadata(&sock).unwrap();
    still_the_socket(p, &probed).unwrap();

    // a new socket at the path: another inode (the old one is moved
    // aside, not freed, so its number cannot be reused)
    std::fs::rename(&sock, d.join("old")).unwrap();
    bind();
    let e = still_the_socket(p, &probed).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
    assert!(e.to_string().contains(p), "{e}");

    // a regular file at the path
    let probed = std::fs::symlink_metadata(&sock).unwrap();
    std::fs::remove_file(&sock).unwrap();
    std::fs::write(&sock, b"x").unwrap();
    let e = still_the_socket(p, &probed).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");

    // gone: the lstat error, with the path
    std::fs::remove_file(&sock).unwrap();
    let e = still_the_socket(p, &probed).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}");
    std::fs::remove_dir_all(&d).unwrap();
}

// ---------- ServerStats: request and tap gauges never drift ----------

/// Wait until no stream is open and the conn's read loop ended (the
/// client end dropped first).
async fn all_closed(stats: &ServerStats) {
    wait_for("every gauge back to 0", || {
        stats.requests_open() == 0 && stats.taps_open() == 0 && stats.conns_open() == 0
    })
    .await;
}

/// ABORT on a buffered tap frees its slot and its count.
#[tokio::test]
async fn stats_abort_on_a_buffered_tap() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(Seen { calls }, 256, Some(4)));
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"x")).await;
    settle(&mut c).await;
    assert_eq!((stats.taps(), stats.taps_open()), (1, 1));
    send(&mut c, &abort(1)).await;
    settle(&mut c).await;
    wait_for("the aborted tap's slot", || stats.taps_open() == 0).await;
    assert_eq!(
        (stats.taps(), stats.requests(), stats.notify_errors()),
        (1, 0, 0)
    );
    drop(c);
    all_closed(&stats).await;
}

/// ABORT on a sink tap frees its slot and its count.
#[tokio::test]
async fn stats_abort_on_a_sink_tap() {
    let (h, _log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(4)));
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &tap(3)).await;
    send(&mut c, &body(1, 0, 0, b"x")).await;
    settle(&mut c).await;
    assert_eq!((stats.taps(), stats.taps_open()), (2, 2));
    send(&mut c, &abort(1)).await;
    settle(&mut c).await;
    wait_for("the aborted sink's slot", || stats.taps_open() == 1).await;
    // LAST ends the other sink
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    settle(&mut c).await;
    wait_for("the finished sink's slot", || stats.taps_open() == 0).await;
    assert_eq!(stats.taps(), 2);
    drop(c);
    all_closed(&stats).await;
}

/// ABORT on a request stream still reading its body ends the stream
/// and its count; the conn stays up.
#[tokio::test]
async fn stats_abort_on_a_request_stream() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        Seen {
            calls: calls.clone(),
        },
        256,
        Some(4),
    ));
    handshake(&mut c).await;

    send(&mut c, &req_notify(1, "/r", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(1, 0, 0, b"part")).await;
    settle(&mut c).await;
    wait_for("the request stream open", || stats.requests_open() == 1).await;
    send(&mut c, &abort(1)).await;
    settle(&mut c).await;
    wait_for("the aborted stream's count", || stats.requests_open() == 0).await;
    assert_eq!((stats.requests(), stats.conns_open()), (1, 1));
    assert!(calls.lock().unwrap().is_empty(), "handle ran");
    drop(c);
    all_closed(&stats).await;
}

/// A repeated NOTIFY on a sid ends the stream it had: a request stream's
/// task and a tap's slot each go, the new stream is counted once.
#[tokio::test]
async fn stats_repeated_notify_on_a_sid() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(Seen { calls }, 256, Some(4)));
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &tap(1)).await;
    send(&mut c, &req_notify(3, "/r", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &req_notify(3, "/r", FL_NOTIFY_HAS_BODY)).await;
    settle(&mut c).await;
    assert_eq!((stats.taps(), stats.requests()), (2, 2));
    wait_for("one stream open per sid", || {
        stats.taps_open() == 1 && stats.requests_open() == 1
    })
    .await;

    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    let fs = read_verdicts(&mut c, &[1, 3]).await;
    assert_eq!(verdict_sids(&fs).len(), 2);
    wait_for("both streams ended", || {
        stats.taps_open() == 0 && stats.requests_open() == 0
    })
    .await;
    drop(c);
    all_closed(&stats).await;
}

/// The conn's end (EOF) with buffered streams and an open sink: every
/// stream ends with it.
#[tokio::test]
async fn stats_conn_eof_with_streams_buffered() {
    let (h, _gate, _entered, log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(4)));
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    send(&mut c, &resp_notify(3, "/sink3", TAP)).await;
    send(&mut c, &req_notify(5, "/r5", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(5, 0, 0, b"part")).await;
    settle(&mut c).await;
    assert!(log.lock().unwrap().contains(&Ev::Open("/sink3".into())));
    wait_for("three streams open", || {
        stats.taps_open() == 2 && stats.requests_open() == 1 && stats.conns_open() == 1
    })
    .await;
    assert_eq!((stats.taps(), stats.requests()), (2, 1));
    drop(c);
    all_closed(&stats).await;
}

/// A request and a tap inside `handle` when the conn ends keep their
/// counts until the calls return: the gauges can be non-zero with no
/// conn open, and fall to 0 once the handlers finish. Of the requests
/// queued for the request slot (`max_streams` 1, held by the parked
/// call), an ABORT takes one at once, and it is never handled; the rest
/// stay counted through the conn's end until they are handled.
#[tokio::test]
async fn stats_handlers_outlive_their_conn() {
    let (h, gate, entered, _log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 1, Some(4)));
    handshake(&mut c).await;

    // response inspection without a body: a request stream that parks
    send(&mut c, &resp_notify(1, "/req", 0)).await;
    // a buffered tap that parks at LAST
    send(&mut c, &tap(3)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    wait_for("both handle calls", || {
        has(&entered, "/req") && has(&entered, "/3")
    })
    .await;
    // queued behind /req for the one request slot: two without a body
    // (`handle` waits) and one with (`early_verdict`)
    send(&mut c, &req_notify(5, "/q5", 0)).await;
    send(&mut c, &req_notify(7, "/q7", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &req_notify(9, "/q9", 0)).await;
    settle(&mut c).await;
    assert_eq!((stats.requests(), stats.taps()), (4, 1));
    assert_eq!((stats.requests_open(), stats.taps_open()), (4, 1));
    send(&mut c, &abort(5)).await;
    send(&mut c, &abort(7)).await;
    wait_for("the aborted streams' counts", || stats.requests_open() == 2).await;
    drop(c);
    wait_for("the conn's read loop ended", || stats.conns_open() == 0).await;
    assert_eq!((stats.requests_open(), stats.taps_open()), (2, 1));
    assert!(!has(&entered, "/q9"));
    // closed gate: both parked calls return, the queued one gets the slot
    gate.close();
    all_closed(&stats).await;
    assert!(has(&entered, "/q9"));
    assert!(!has(&entered, "/q5") && !has(&entered, "/q7"));
}

/// A panic in `handle` (a request with no body, a tap at LAST) or in
/// `early_verdict` (a tap, a request with a body) ends the stream and
/// its count.
#[tokio::test]
async fn stats_handler_panics() {
    let calls: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        Seen {
            calls: calls.clone(),
        },
        256,
        Some(4),
    ));
    handshake(&mut c).await;
    send(&mut c, &req_notify(1, "/panic", 0)).await;
    send(&mut c, &resp_notify(3, "/panic", TAP)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    wait_for("both handle calls", || calls.lock().unwrap().len() == 2).await;
    wait_for("both streams ended", || {
        stats.requests_open() == 0 && stats.taps_open() == 0
    })
    .await;
    assert_eq!((stats.requests(), stats.taps()), (1, 1));
    drop(c);
    all_closed(&stats).await;

    let gate = Arc::new(Semaphore::new(0));
    let entered: Entered = Default::default();
    let (mut c, stats) = spawn_server(server_with(
        ParkedEarly {
            gate,
            entered: entered.clone(),
        },
        256,
        Some(4),
    ));
    handshake(&mut c).await;
    send(&mut c, &resp_notify(1, "/panic", TAP)).await;
    send(&mut c, &req_notify(3, "/panic-req", FL_NOTIFY_HAS_BODY)).await;
    wait_for("both early_verdict calls", || {
        has(&entered, "in:/panic") && has(&entered, "in:/panic-req")
    })
    .await;
    wait_for("both streams ended", || {
        stats.requests_open() == 0 && stats.taps_open() == 0
    })
    .await;
    assert_eq!((stats.requests(), stats.taps()), (1, 1));
    drop(c);
    all_closed(&stats).await;
}

/// A `body_sink` panic ends the tap: counted in `taps`, its slot free.
#[tokio::test]
async fn stats_body_sink_panic() {
    let (h, _log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(4)));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/boom", TAP)).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert!(is_plain_allow(verdict_for(&fs, 1)));
    assert_eq!((stats.taps(), stats.taps_open()), (1, 0));
    drop(c);
    all_closed(&stats).await;
}

/// A `body_sink` that parks until the test lets it go, then declines;
/// `handle` answers deny.
struct PausedSink {
    entered: Arc<AtomicBool>,
    go: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

#[async_trait]
impl AgentHandler for PausedSink {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::deny(403, "handle")
    }

    fn body_sink(&self, _view: &NotifyView) -> Option<Box<dyn BodySink>> {
        self.entered.store(true, Ordering::SeqCst);
        // a timeout, so a failed assert cannot hang the read loop
        let _ = self
            .go
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
        None
    }
}

/// `taps` counts a tap with a body as its NOTIFY parses: it reads 1
/// while `body_sink` runs, and stays 1 once the declined tap goes on to
/// the buffered path and `handle`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stats_taps_counted_before_body_sink() {
    let (go, rx) = std::sync::mpsc::channel();
    let entered = Arc::new(AtomicBool::new(false));
    let srv = server_with(
        PausedSink {
            entered: entered.clone(),
            go: std::sync::Mutex::new(rx),
        },
        256,
        Some(4),
    );
    let (mut c, stats) = spawn_server(srv);
    handshake(&mut c).await;

    send(&mut c, &tap(1)).await;
    // no settle: the read loop is parked inside body_sink
    wait_for("body_sink entered", || entered.load(Ordering::SeqCst)).await;
    assert_eq!((stats.taps(), stats.taps_open()), (1, 1));
    go.send(()).unwrap();

    send(&mut c, &body(1, FL_BODY_LAST, 0, b"x")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_eq!(reason(verdict_for(&fs, 1)), Some(Value::Str("handle".into())));
    wait_for("the tap's slot", || stats.taps_open() == 0).await;
    assert_eq!((stats.taps(), stats.notify_errors()), (1, 0));
    drop(c);
    all_closed(&stats).await;
}

/// A sink's `Flow::Stop` frees the slot; so does a sink whose `Drop`
/// panics, at ABORT and at the conn's end.
#[tokio::test]
async fn stats_sink_stop_and_drop_panic() {
    let (h, _log) = sinker(Some(b"stop"));
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(4)));
    handshake(&mut c).await;
    send(&mut c, &tap(1)).await;
    send(&mut c, &body(1, 0, 0, b"stop")).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert!(is_plain_allow(verdict_for(&fs, 1)));
    assert_eq!((stats.taps(), stats.taps_open()), (1, 0));
    drop(c);
    all_closed(&stats).await;

    let log: Log = Default::default();
    let (mut c, stats) = spawn_server(server_with(DropPanicker(log.clone()), 256, Some(4)));
    handshake(&mut c).await;
    for sid in [1u64, 3, 5] {
        send(&mut c, &tap(sid)).await;
    }
    send(&mut c, &abort(1)).await;
    settle(&mut c).await;
    assert_eq!((stats.taps(), stats.taps_open()), (3, 2));
    drop(c);
    all_closed(&stats).await;
    assert_eq!(log.lock().unwrap().len(), 3);
}

/// A tap given a slot whose NOTIFY then does not parse counts in
/// `notify_errors`, not `taps`; so does a malformed request NOTIFY.
/// `taps + taps_skipped + malformed tap NOTIFYs` is every tap NOTIFY.
#[tokio::test]
async fn stats_malformed_notifies_and_the_tap_sum() {
    let (h, _log) = sinker(None);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(2)));
    handshake(&mut c).await;

    let malformed = |msg: &str, flags: u32, sid: u64| {
        let mut p = notify_payload(msg, &[]);
        p.extend_from_slice(&[1, b'k', 0x7f]); // no byte-len
        Frame::new(FT_NOTIFY, flags, sid, 0, p)
    };
    // tap NOTIFYs: two sinks (holding both slots), one malformed while a
    // slot was free, two skipped (a malformed one among them: no slot,
    // so never parsed), one body-less tap once a slot is free
    send(&mut c, &tap(1)).await;
    send(&mut c, &malformed("http-response", TAP, 3)).await;
    send(&mut c, &tap(5)).await;
    send(&mut c, &tap(7)).await;
    send(&mut c, &malformed("http-response", TAP, 9)).await;
    // a malformed request NOTIFY, with and without a body
    send(&mut c, &malformed("http-request", 0, 11)).await;
    send(&mut c, &malformed("http-request", FL_NOTIFY_HAS_BODY, 13)).await;
    settle(&mut c).await;
    assert_eq!(stats.taps(), 2);
    assert_eq!(stats.taps_skipped(), 2);
    assert_eq!(stats.notify_errors(), 3);
    assert_eq!(stats.taps_open(), 2);
    assert_eq!((stats.requests(), stats.requests_open()), (0, 0));

    send(&mut c, &abort(1)).await;
    send(&mut c, &resp_notify(15, "/15", FL_NOTIFY_ASYNC)).await;
    let fs = read_through(&mut c, FT_VERDICT, 15).await;
    assert_eq!(verdict_sids(&fs), vec![15]);
    let tap_notifies = 6;
    let malformed_taps = 1;
    assert_eq!(
        stats.taps() + stats.taps_skipped() + malformed_taps,
        tap_notifies
    );
    assert_eq!(stats.taps(), 3);
    drop(c);
    all_closed(&stats).await;
}

/// Blocking and async-step streams a sink takes are request streams,
/// never taps: they count in `requests` and `requests_open` (a
/// `body_sink` panic too) and take no tap slot, so `taps`, `taps_open`
/// and `taps_skipped` stay 0. With the conn's only tap slot held by a
/// tap, a request sink is still taken and no tap is skipped.
#[tokio::test]
async fn stats_request_sinks_are_not_taps() {
    let (h, log) = sinker_with(None, true);
    let (mut c, stats) = spawn_server(server_with(h, 256, Some(1)));
    handshake(&mut c).await;

    // a sink for each blocking kind and for an async step
    for (sid, msg) in [(1, BLOCKING[0]), (3, BLOCKING[1])] {
        send(&mut c, &held(msg, sid, &format!("/{sid}"))).await;
    }
    send(&mut c, &async_step(5, "/5")).await;
    send(&mut c, &body(1, 0, 0, b"x")).await;
    settle(&mut c).await;
    assert_eq!((stats.requests(), stats.requests_open()), (3, 3));
    let taps = |s: &ServerStats| (s.taps(), s.taps_open(), s.taps_skipped());
    assert_eq!(taps(&stats), (0, 0, 0));

    // a body_sink panic still counts: ABORT and the sink-failed allow
    send(&mut c, &held(BLOCKING[0], 7, "/boom")).await;
    send(&mut c, &async_step(9, "/boom")).await;
    // a verdict before LAST, a LAST, an async step's LAST
    send(&mut c, &body(1, 0, 1, b"deny")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"y")).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"z")).await;
    let fs = settle(&mut c).await;
    assert_eq!(
        answers(&fs),
        vec![
            (FT_ABORT, 7),
            (FT_VERDICT, 9),
            (FT_VERDICT, 1),
            (FT_VERDICT, 3),
            (FT_VERDICT, 5)
        ]
    );
    assert_eq!(
        reason(answer_for(&fs, 9)),
        Some(Value::Str("sink-failed".into()))
    );
    wait_for("the sink streams ended", || stats.requests_open() == 0).await;
    assert_eq!(stats.requests(), 5);
    assert_eq!(taps(&stats), (0, 0, 0));

    // the tap takes the only slot; a request sink after it is still
    // taken, and nothing is skipped
    send(&mut c, &tap(11)).await;
    send(&mut c, &held(BLOCKING[0], 13, "/13")).await;
    settle(&mut c).await;
    assert!(log.lock().unwrap().contains(&Ev::Open("/13".into())));
    assert_eq!(taps(&stats), (1, 1, 0));
    assert_eq!((stats.requests(), stats.requests_open()), (6, 1));
    // an engine ABORT drops the request sink and its count
    send(&mut c, &abort(13)).await;
    settle(&mut c).await;
    wait_for("the aborted request sink", || stats.requests_open() == 0).await;
    assert_eq!(taps(&stats), (1, 1, 0));
    drop(c);
    all_closed(&stats).await;
    assert_eq!(stats.taps_skipped(), 0);
}

/// `requests_open` counts a request stream while its handler runs, with
/// and without a body, and falls once the task ends. The slow streams
/// are response inspection (no ASYNC: request streams, not taps), which
/// `Parked` holds until its gate closes.
#[tokio::test]
async fn stats_requests_open_during_a_slow_handler() {
    let (h, gate, entered, _log) = parked();
    let (mut c, stats) = spawn_server(server_with(h, 256, None));
    handshake(&mut c).await;

    send(&mut c, &resp_notify(1, "/slow1", 0)).await;
    send(&mut c, &resp_notify(3, "/slow3", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"x")).await;
    send(&mut c, &req_notify(5, "/fast", 0)).await;
    let fs = read_through(&mut c, FT_VERDICT, 5).await;
    assert_eq!(verdict_sids(&fs), vec![5]);
    // the fast stream's task ends just after its verdict is queued
    wait_for("both slow handlers parked", || {
        has(&entered, "/slow1") && has(&entered, "/slow3") && stats.requests_open() == 2
    })
    .await;
    assert_eq!((stats.requests(), stats.taps()), (3, 0));

    gate.close();
    let fs = read_verdicts(&mut c, &[1, 3]).await;
    assert_eq!(verdict_sids(&fs).len(), 2);
    wait_for("both slow streams ended", || stats.requests_open() == 0).await;
    drop(c);
    all_closed(&stats).await;
}

/// A tap slot and its count in `taps_open` are taken and given back as
/// one step. This thread takes the conn's only slot over and over and
/// reads the gauge right after; another thread frees each slot it is
/// handed. The gauge never counts more slots than the budget has, and
/// once it reads 0 the slot can be taken.
#[test]
fn tap_slot_reuse_keeps_the_gauge_in_step() {
    let stats = Arc::new(ServerStats::default());
    let taps = TapBudget::new(Arc::new(Semaphore::new(1)), stats.clone());
    let (tx, rx) = std::sync::mpsc::sync_channel::<TapSlot>(1);
    let freer = std::thread::spawn(move || rx.into_iter().for_each(drop));
    let t = std::time::Instant::now();
    let (mut taken, mut most) = (0u32, 0u64);
    while taken < 100_000 && t.elapsed() < Duration::from_secs(5) {
        let seen_free = stats.taps_open() == 0;
        match taps.take() {
            Some(slot) => {
                most = most.max(stats.taps_open());
                taken += 1;
                tx.send(slot).unwrap();
            }
            None => assert!(!seen_free, "taps_open read 0 with the slot taken"),
        }
    }
    drop(tx);
    freer.join().unwrap();
    assert!(taken > 1000, "{taken}");
    assert_eq!(most, 1, "taps_open over the budget");
    assert_eq!(stats.taps_open(), 0);
}

/// req_uri/req_args marshal as `req-uri`/`req-args` STR entries — and a
/// verdict carrying them is not a plain allow (the fast path must not
/// drop them).
#[test]
fn verdict_marshal_req_uri_req_args() {
    let v = Verdict {
        action: "allow".into(),
        req_uri: Some("/new?x=1".into()),
        req_args: Some("y=2".into()),
        ..Default::default()
    };
    assert!(!v.is_plain_allow());
    let f = Frame::new(FT_VERDICT, 0, 1, 0, v.marshal());
    assert_eq!(kv(&f, "req-uri"), Some(Value::Str("/new?x=1".into())));
    assert_eq!(kv(&f, "req-args"), Some(Value::Str("y=2".into())));

    // an empty req-args is meaningful (clears the query): it marshals
    let v = Verdict {
        action: "allow".into(),
        req_args: Some(String::new()),
        ..Default::default()
    };
    assert!(!v.is_plain_allow());
    let f = Frame::new(FT_VERDICT, 0, 1, 0, v.marshal());
    assert_eq!(kv(&f, "req-args"), Some(Value::Str(String::new())));
}

// ---------- body-stream replacements ----------

/// Bytes in which a lost, repeated or misplaced chunk shows.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + (i >> 8)) as u8).collect()
}

/// The verdict a handler bug gets: deny 500 "agent error".
fn is_agent_error(f: &Frame) -> bool {
    f.typ == FT_VERDICT
        && f.kvs().unwrap()
            == vec![
                ("action".to_string(), Value::Str("deny".into())),
                ("status".to_string(), Value::Int(500)),
                ("reason".to_string(), Value::Str("agent error".into())),
            ]
}

/// The frames of `sid`, read up to and including the one that ends it
/// (a VERDICT with FIN, or a BODY with LAST), then a PING round trip
/// that proves no frame for `sid` follows.
async fn sid_frames(c: &mut DuplexStream, sid: u64) -> Vec<Frame> {
    sid_frames_max(c, sid, DEFAULT_MAX_FRAME).await
}

/// [`sid_frames`] reading frames of up to `max` bytes: an engine that
/// announced a `max-frame-size` above 16384.
async fn sid_frames_max(c: &mut DuplexStream, sid: u64, max: u32) -> Vec<Frame> {
    let mut buf = Vec::new();
    let mut out: Vec<Frame> = Vec::new();
    let mut ended = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !ended || !buf.is_empty() {
            let n = c.read_buf(&mut buf).await.unwrap();
            assert!(n > 0, "conn closed after {} frames of sid {sid}", out.len());
            for f in feed_max(&mut buf, max).unwrap() {
                if f.sid != sid {
                    continue;
                }
                assert!(!ended, "frame type {} for sid {sid} after its end", f.typ);
                ended = (f.typ == FT_VERDICT && f.flags & FL_FIN != 0)
                    || (f.typ == FT_BODY && f.flags & FL_BODY_LAST != 0);
                out.push(f);
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out after {} frames of sid {sid}", out.len()));
    for f in settle(c).await {
        assert_ne!(
            f.sid, sid,
            "frame type {} for sid {sid} after its end",
            f.typ
        );
    }
    out
}

/// `frames` are a streamed replacement of `body`: a VERDICT with flags
/// 0 and fid 0 that carries `body-stream` and neither `req-body` nor
/// `res-body`, then BODY frames fid 1..n, flags 0 but LAST|FIN on the
/// last one, every frame within `limit`, the payloads `body`.
fn check_streamed(frames: &[Frame], body: &[u8], limit: usize) {
    check_streamed_as(frames, body, limit, "allow");
}

/// [`check_streamed`] for a streamed deny page: the VERDICT is a deny
/// and carries no `body` either.
fn check_page(frames: &[Frame], body: &[u8], limit: usize) {
    check_streamed_as(frames, body, limit, "deny");
    assert!(kv(&frames[0], "body").is_none(), "VERDICT inlines the page");
}

/// [`check_streamed`] for a VERDICT of `action`.
fn check_streamed_as(frames: &[Frame], body: &[u8], limit: usize, action: &str) {
    assert!(
        frames.len() >= 2,
        "{} frames, want a VERDICT and BODY frames",
        frames.len()
    );
    let v = &frames[0];
    assert_eq!(v.typ, FT_VERDICT);
    assert_eq!((v.flags, v.fid), (0, 0), "VERDICT flags and fid");
    assert_eq!(kv(v, "body-stream"), Some(Value::Uint(1)));
    assert_eq!(kv(v, "action"), Some(Value::Str(action.into())));
    assert!(
        kv(v, "req-body").is_none() && kv(v, "res-body").is_none(),
        "VERDICT inlines the body"
    );
    assert!(
        wire_frame_len(v) <= limit,
        "VERDICT {} bytes > cap {limit}",
        wire_frame_len(v)
    );
    let mut got = Vec::new();
    let n = frames.len() - 1;
    for (i, f) in frames[1..].iter().enumerate() {
        assert_eq!(f.typ, FT_BODY, "frame {}", i + 1);
        assert_eq!(f.fid, i as u64 + 1, "BODY {} fid", i + 1);
        let want = if i + 1 == n { FL_BODY_LAST | FL_FIN } else { 0 };
        assert_eq!(f.flags, want, "BODY {} flags", i + 1);
        assert!(
            wire_frame_len(f) <= limit,
            "BODY {} is {} bytes > cap {limit}",
            i + 1,
            wire_frame_len(f)
        );
        got.extend_from_slice(&f.payload);
    }
    assert_eq!(got.len(), body.len(), "streamed length");
    assert!(got == body, "streamed bytes differ");
}

/// Answers every stream with what its function makes of the request.
struct Fixed<F>(F);

#[async_trait]
impl<F> AgentHandler for Fixed<F>
where
    F: Fn(&Request) -> Verdict + Send + Sync + 'static,
{
    async fn handle(&self, req: &Request) -> Verdict {
        (self.0)(req)
    }
}

/// [`Fixed`] from `early_verdict`; `handle` must not run.
struct EarlyFixed<F>(F);

#[async_trait]
impl<F> AgentHandler for EarlyFixed<F>
where
    F: Fn(&Request) -> Verdict + Send + Sync + 'static,
{
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::deny(500, "handle must not run")
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        Some((self.0)(req))
    }
}

/// An allow with `body_stream` streams the stream kind's body field:
/// `req_body` on an http-request stream, `res_body` on an http-response
/// stream. The first chunk budget is the cap less the BODY header of
/// sid 1, fid 1: a body of exactly that size is one frame of the cap.
#[tokio::test]
async fn body_stream_sends_body_frames() {
    let limit = DEFAULT_MAX_FRAME as usize;
    let budget = limit - frame_len(1, 1, 0);
    for msg in BLOCKING {
        let resp = msg == "http-response";
        for n in [0, 1, budget - 1, budget, budget + 1, 2 * budget, 1 << 20] {
            let mut c = spawn_conn(Fixed(move |_: &Request| streamed(resp, pattern(n))));
            handshake(&mut c).await;
            send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
            let fs = sid_frames(&mut c, 1).await;
            check_streamed(&fs, &pattern(n), limit);
            if n == budget {
                assert_eq!(wire_frame_len(&fs[1]), limit, "{msg}: one-chunk BODY");
            }
            if n <= budget {
                assert_eq!(fs.len(), 2, "{msg}/{n}: one BODY frame");
            }
        }
    }
}

/// A `max_frame` below the default lowers the chunk size: the agent
/// announced it, so the negotiated max-frame-size is that.
#[tokio::test]
async fn body_stream_honours_max_frame() {
    let mut srv = server_with(
        Fixed(|_: &Request| streamed(false, pattern(10000))),
        256,
        None,
    );
    srv.max_frame = 4096;
    let (mut c, _) = spawn_server(srv);
    handshake(&mut c).await;
    send(&mut c, &req_notify(1, "/", 0)).await;
    let fs = sid_frames(&mut c, 1).await;
    check_streamed(&fs, &pattern(10000), 4096);
    assert_eq!(fs.len(), 4, "VERDICT + 3 BODY");
}

/// A `max_frame` above the default is clamped to the engine's
/// max-frame-size (here none announced: [`DEFAULT_MAX_FRAME`]). A cap
/// below the SPEC minimum, [`MIN_MAX_FRAME`], is raised to it for the
/// chunk budget: the engine fails such a handshake, so no stream ever
/// comes on it.
#[tokio::test]
async fn body_stream_frame_cap_bounds() {
    for (max_frame, limit) in [
        (65536u32, DEFAULT_MAX_FRAME as usize),
        (512, MIN_MAX_FRAME as usize),
    ] {
        // exactly two full frames at sid 1, fid 1 and 2
        let n = 2 * (limit - frame_len(1, 1, 0));
        let mut srv = server_with(
            Fixed(move |_: &Request| streamed(false, pattern(n))),
            256,
            None,
        );
        srv.max_frame = max_frame;
        let (mut c, _) = spawn_server(srv);
        handshake(&mut c).await;
        send(&mut c, &req_notify(1, "/", 0)).await;
        let fs = sid_frames(&mut c, 1).await;
        check_streamed(&fs, &pattern(n), limit);
        assert_eq!(fs.len(), 3, "{max_frame}: VERDICT + 2 BODY");
        for f in &fs[1..] {
            assert_eq!(wire_frame_len(f), limit, "{max_frame}: BODY fid {}", f.fid);
        }
    }
}

/// The chunks follow the conn's negotiated max-frame-size, the smaller
/// of the ENGINE_HELLO value and `max_frame`, below and above the 16384
/// default alike: every BODY frame but the last is exactly that cap,
/// and none exceeds it.
#[tokio::test]
async fn body_stream_negotiated_cap() {
    const DEF: u32 = DEFAULT_MAX_FRAME;
    let big = || Some(Value::Uint(65536));
    let cases: [(&str, Option<Value>, u32, usize); 6] = [
        ("engine-4096", Some(Value::Uint(4096)), DEF, 4096),
        ("own-2048", big(), 2048, 2048),
        ("engine-65536", big(), 65536, 65536),
        ("engine-32768", Some(Value::Uint(32768)), 65536, 32768),
        ("own-default", big(), DEF, CAP),
        ("engine-absent", None, 65536, CAP),
    ];
    for (name, engine, own, limit) in cases {
        // two full frames at fid 1 and 2, then one byte
        let n = 2 * (limit - frame_len(1, 1, 0)) + 1;
        let (mut c, _) = cap_conn(
            Fixed(move |_: &Request| streamed(true, pattern(n))),
            own,
            engine,
        )
        .await;
        send(&mut c, &resp_notify(1, "/", 0)).await;
        let fs = sid_frames_max(&mut c, 1, 1 << 20).await;
        check_streamed(&fs, &pattern(n), limit);
        assert_eq!(fs.len(), 4, "{name}: VERDICT + 3 BODY");
        for f in &fs[1..3] {
            assert_eq!(wire_frame_len(f), limit, "{name}: BODY fid {}", f.fid);
        }
    }
}

/// An oversize `body_stream` VERDICT degrades like any other: an allow
/// that fits once `reason` is dropped still streams its body; one that
/// still does not fit becomes the agent-error deny, with FIN and no
/// BODY frames after it.
#[tokio::test]
async fn body_stream_oversize_verdict() {
    let big = "x".repeat(CAP);
    let n = 3 * CAP;
    for keeps_body in [true, false] {
        let big = big.clone();
        let (mut c, stats) = cap_conn(
            Fixed(move |_: &Request| {
                let mut v = streamed(false, pattern(n));
                if keeps_body {
                    v.reason = Some(big.clone());
                } else {
                    v.set_headers = vec![("x-big".into(), big.clone())];
                }
                v
            }),
            DEFAULT_MAX_FRAME,
            None,
        )
        .await;
        send(&mut c, &req_notify(1, "/", 0)).await;
        let fs = sid_frames(&mut c, 1).await;
        if keeps_body {
            check_streamed(&fs, &pattern(n), CAP);
            assert!(kv(&fs[0], "reason").is_none(), "reason kept");
        } else {
            assert_eq!(fs.len(), 1, "BODY frames after the agent error");
            assert_eq!(fs[0].flags, FL_FIN);
            assert!(is_agent_error(&fs[0]));
        }
        assert_eq!(stats.oversize_verdicts(), 1, "keeps_body {keeps_body}");
    }
}

/// The chunk budget counts the sid and fid varints: a sid of two or
/// three varint bytes (the engine's sids pass 127 after 64 streams on a
/// conn) leaves that much less room, so a body of exactly the budget
/// is one frame of exactly the cap, and one byte more is two frames.
#[tokio::test]
async fn body_stream_budget_counts_sid_varint() {
    let limit = DEFAULT_MAX_FRAME as usize;
    for sid in [129u64, 16385] {
        let budget = limit - frame_len(sid, 1, 0);
        for (n, bodies) in [(budget, 1), (budget + 1, 2)] {
            let mut c = spawn_conn(Fixed(move |_: &Request| streamed(false, pattern(n))));
            handshake(&mut c).await;
            send(&mut c, &req_notify(sid, "/", 0)).await;
            let fs = sid_frames(&mut c, sid).await;
            check_streamed(&fs, &pattern(n), limit);
            assert_eq!(fs.len(), 1 + bodies, "sid {sid}, {n} bytes");
            if bodies == 1 {
                assert_eq!(wire_frame_len(&fs[1]), limit, "sid {sid}: one-chunk BODY");
            }
        }
    }
}

/// The chunk budget shrinks by one byte once the fid needs a two-byte
/// varint (fid 128 on): with the smallest cap a body spans ~140
/// frames, every one but the last exactly the cap.
#[tokio::test]
async fn body_stream_budget_counts_fid_varint() {
    let limit = MIN_MAX_FRAME as usize;
    let n = 140 * 1000;
    let mut srv = server_with(
        Fixed(move |_: &Request| streamed(false, pattern(n))),
        256,
        None,
    );
    srv.max_frame = limit as u32;
    let (mut c, _) = spawn_server(srv);
    handshake(&mut c).await;
    send(&mut c, &req_notify(1, "/", 0)).await;
    let fs = sid_frames(&mut c, 1).await;
    check_streamed(&fs, &pattern(n), limit);
    assert!(fs.len() >= 130, "{} frames, want fids past 127", fs.len());
    for f in &fs[1..fs.len() - 1] {
        assert_eq!(
            f.payload.len(),
            limit - frame_len(1, f.fid, 0),
            "BODY fid {}",
            f.fid
        );
    }
}

/// An early verdict streams the same way.
#[tokio::test]
async fn body_stream_early_verdict() {
    let mut c = spawn_conn(EarlyFixed(|_: &Request| streamed(false, pattern(40000))));
    handshake(&mut c).await;
    send(&mut c, &req_notify(1, "/", FL_NOTIFY_HAS_BODY)).await;
    let fs = sid_frames(&mut c, 1).await;
    check_streamed(&fs, &pattern(40000), DEFAULT_MAX_FRAME as usize);
}

/// Without `body_stream` a verdict encodes as before: one VERDICT with
/// FIN, the body fields inline.
#[tokio::test]
async fn verdict_without_body_stream_unchanged() {
    fn make() -> Verdict {
        Verdict {
            req_body: Some(b"rb".to_vec()),
            res_body: Some(Vec::new()),
            req_args: Some(String::new()),
            set_headers: vec![("a".into(), "b".into())],
            reason: Some("x".into()),
            score: Some(3),
            ..Verdict::allow()
        }
    }
    for msg in BLOCKING {
        let mut c = spawn_conn(Fixed(|_: &Request| make()));
        handshake(&mut c).await;
        send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
        let fs = sid_frames(&mut c, 1).await;
        assert_eq!(fs.len(), 1, "{msg}: one VERDICT");
        let f = &fs[0];
        assert_eq!((f.typ, f.flags, f.fid), (FT_VERDICT, FL_FIN, 0), "{msg}");
        assert_eq!(f.payload, make().marshal(), "{msg}");
    }
}

/// `body_stream` with the stream kind's body field unset is a handler
/// bug: answered deny 500 "agent error" (never ABORT). The other
/// kind's field does not count.
#[tokio::test]
async fn body_stream_without_body_is_agent_error() {
    for msg in BLOCKING {
        let resp = msg == "http-response";
        let mut c = spawn_conn(Fixed(move |_: &Request| streamed(!resp, b"x".to_vec())));
        handshake(&mut c).await;
        send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
        let fs = sid_frames(&mut c, 1).await;
        assert_eq!(fs.len(), 1, "{msg}: one VERDICT");
        assert_eq!(fs[0].flags, FL_FIN, "{msg}");
        assert!(is_agent_error(&fs[0]), "{msg}");
    }
}

/// Where the engine reads no replacement (an async step, a tap, or a
/// verdict other than allow) the flag and the stream kind's body field
/// are dropped, so a large body never lands inline in the VERDICT. A
/// deny's page is its `body`, not that field: a deny with the flag and
/// no `body` is a plain deny ([`deny_page_flag_without_body`]).
#[tokio::test]
async fn body_stream_dropped_where_not_streamed() {
    fn big() -> Vec<u8> {
        pattern(1 << 20)
    }
    type Make = fn(&Request) -> Verdict;
    let cases: [(&str, &str, u32, &str, Make); 4] = [
        (
            "async request",
            "http-request",
            FL_NOTIFY_ASYNC,
            "allow",
            |_| streamed(false, big()),
        ),
        ("response tap", "http-response", TAP, "allow", |_| {
            streamed(true, big())
        }),
        ("deny request", "http-request", 0, "deny", |_| Verdict {
            body_stream: true,
            req_body: Some(big()),
            ..Verdict::deny(403, "no")
        }),
        ("redirect response", "http-response", 0, "redirect", |_| {
            Verdict {
                action: "redirect".into(),
                location: Some("/x".into()),
                body_stream: true,
                res_body: Some(big()),
                ..Default::default()
            }
        }),
    ];
    for (name, msg, flags, action, make) in cases {
        let mut c = spawn_conn(Fixed(make));
        handshake(&mut c).await;
        send(&mut c, &open_notify(msg, 1, "/", flags, &[])).await;
        if flags & FL_NOTIFY_HAS_BODY != 0 {
            // a tap copies the body; `handle` runs at LAST
            send(&mut c, &body(1, FL_BODY_LAST, 0, b"b")).await;
        }
        let fs = sid_frames(&mut c, 1).await;
        assert_eq!(fs.len(), 1, "{name}: one VERDICT");
        let f = &fs[0];
        assert_eq!((f.typ, f.flags), (FT_VERDICT, FL_FIN), "{name}");
        for field in ["body-stream", "req-body", "res-body"] {
            assert!(kv(f, field).is_none(), "{name}: VERDICT carries {field}");
        }
        assert_eq!(kv(f, "action"), Some(Value::Str(action.into())), "{name}");
        assert!(
            wire_frame_len(f) <= DEFAULT_MAX_FRAME as usize,
            "{name}: VERDICT over the cap"
        );
    }
}

/// Answers a stream once both streams of
/// [`body_stream_concurrent_streams`] are in `handle`, streaming the
/// body its uri names.
struct Paired(tokio::sync::Barrier);

#[async_trait]
impl AgentHandler for Paired {
    async fn handle(&self, req: &Request) -> Verdict {
        self.0.wait().await;
        streamed(false, paired_body(req.get("uri").unwrap_or("")))
    }
}

fn paired_body(uri: &str) -> Vec<u8> {
    if uri == "/a" {
        pattern(300000)
    } else {
        vec![b'z'; 200000]
    }
}

/// Two streams replacing at once on one conn: each verdict's frames go
/// to the writer as one message, so a sid's frames are contiguous, in
/// order and complete, and nothing follows them.
#[tokio::test]
async fn body_stream_concurrent_streams() {
    let mut c = spawn_conn(Paired(tokio::sync::Barrier::new(2)));
    handshake(&mut c).await;
    send(&mut c, &req_notify(1, "/a", 0)).await;
    send(&mut c, &req_notify(3, "/b", 0)).await;
    let mut buf = Vec::new();
    let mut per: std::collections::HashMap<u64, Vec<Frame>> = Default::default();
    let mut order: Vec<u64> = Vec::new(); // sid of each run of frames
    let mut done = 0;
    tokio::time::timeout(Duration::from_secs(5), async {
        while done < 2 {
            let n = c.read_buf(&mut buf).await.unwrap();
            assert!(n > 0, "conn closed");
            for f in feed(&mut buf).unwrap() {
                done += (f.typ == FT_BODY && f.flags & FL_BODY_LAST != 0) as usize;
                if order.last() != Some(&f.sid) {
                    order.push(f.sid);
                }
                per.entry(f.sid).or_default().push(f);
            }
        }
    })
    .await
    .expect("timed out");
    assert_eq!(order.len(), 2, "frames of sids {order:?} interleave");
    assert!(buf.is_empty(), "bytes after the second LAST");
    for f in settle(&mut c).await {
        assert!(
            f.sid != 1 && f.sid != 3,
            "frame type {} for sid {} after its end",
            f.typ,
            f.sid
        );
    }
    check_streamed(&per[&1], &paired_body("/a"), DEFAULT_MAX_FRAME as usize);
    check_streamed(&per[&3], &paired_body("/b"), DEFAULT_MAX_FRAME as usize);
}

/// The writer sends a message alone in the queue as it is and queued
/// messages as one batch, past its batch buffer's capacity too: byte
/// for byte and in order, either way.
#[tokio::test]
async fn writer_sends_lone_messages_and_batches_in_order() {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (stx, _srx) = tokio::sync::oneshot::channel();
    // queued before the writer starts: one batch over WRITE_BATCH
    let batch: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 50_000]).collect();
    for m in &batch {
        tx.send(m.clone()).unwrap();
    }
    tokio::spawn(writer(server, rx, stx));
    let mut got = vec![0; 200_000];
    client.read_exact(&mut got).await.unwrap();
    assert!(got == batch.concat(), "batch bytes differ");
    for lone in [pattern(300_000), b"small".to_vec()] {
        tx.send(lone.clone()).unwrap();
        let mut got = vec![0; lone.len()];
        client.read_exact(&mut got).await.unwrap();
        assert!(got == lone, "lone message bytes differ");
    }
}

// ---------- deny page: an oversize deny streams its body ----------

/// A deny whose body is `body`, with every other field a deny page
/// keeps.
fn page_deny(body: Vec<u8>, flag: bool) -> Verdict {
    Verdict {
        body: Some(body),
        content_type: Some("text/html".into()),
        score: Some(4),
        vars: vec![("rule".into(), "942100".into())],
        cache_ttl: Some(30),
        body_stream: flag,
        ..Verdict::deny(451, "page")
    }
}

/// The streamed page's VERDICT kept every field of [`page_deny`] but
/// its body.
fn assert_page_verdict(f: &Frame) {
    assert_eq!(
        field_names(f),
        [
            "action",
            "status",
            "content-type",
            "vars",
            "cache-ttl",
            "body-stream",
            "reason",
            "score"
        ]
    );
    assert_eq!(kv(f, "status"), Some(Value::Int(451)));
    assert_eq!(kv(f, "content-type"), Some(Value::Str("text/html".into())));
    assert_eq!(kv(f, "reason"), Some(Value::Str("page".into())));
    assert_eq!(kv(f, "cache-ttl"), Some(Value::Uint(30)));
}

/// A log sink that collects its lines.
fn log_lines() -> (LogSink, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let l = lines.clone();
    (Arc::new(move |line| l.lock().unwrap().push(line)), lines)
}

/// A deny whose VERDICT would exceed the conn's cap streams its body as
/// the deny page (SPEC §6 body-stream) on a request and a response
/// stream alike: the VERDICT keeps every other field, carries
/// `body-stream` and no `body`, goes without FIN, and BODY frames within
/// the cap follow, LAST|FIN on the last. It is no degrade: nothing is
/// counted in `oversize_verdicts` or logged. The flag changes nothing
/// here.
#[tokio::test]
async fn deny_page_streams_oversize_body() {
    for msg in BLOCKING {
        for flag in [false, true] {
            for n in [CAP, 200 << 10] {
                let what = format!("{msg}/flag={flag}/{n}");
                let (log, lines) = log_lines();
                let (mut c, stats) = cap_conn_logged(
                    Fixed(move |_: &Request| page_deny(pattern(n), flag)),
                    DEFAULT_MAX_FRAME,
                    None,
                    Some(log),
                )
                .await;
                send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
                let fs = sid_frames(&mut c, 1).await;
                check_page(&fs, &pattern(n), CAP);
                assert_page_verdict(&fs[0]);
                // the counter is the deterministic check: a degrade line
                // is only built where `push_verdict` counts, before the
                // frames are queued, while the line itself is written on
                // a detached thread after them that no barrier can join
                assert_eq!(stats.oversize_verdicts(), 0, "{what}");
                assert!(lines.lock().unwrap().is_empty(), "{what}: logged");
            }
        }
    }
}

/// The page's frames follow the conn's negotiated max-frame-size, below
/// the default too: a 5000-byte page is over a 4096 cap, so it streams.
#[tokio::test]
async fn deny_page_negotiated_cap() {
    let cases: [(&str, Option<Value>, u32, usize); 2] = [
        (
            "engine-4096",
            Some(Value::Uint(4096)),
            DEFAULT_MAX_FRAME,
            4096,
        ),
        ("own-2048", Some(Value::Uint(16384)), 2048, 2048),
    ];
    for (name, engine, own, limit) in cases {
        let (mut c, _) = cap_conn(
            Fixed(|_: &Request| page_deny(pattern(5000), false)),
            own,
            engine,
        )
        .await;
        send(&mut c, &resp_notify(1, "/", 0)).await;
        let fs = sid_frames(&mut c, 1).await;
        check_page(&fs, &pattern(5000), limit);
        assert!(fs.len() >= 3, "{name}: VERDICT + at least 2 BODY");
    }
}

/// An early verdict, one from `handle` after the body arrived, and a
/// body sink's verdict (before LAST and at it) stream a page the same
/// way.
#[tokio::test]
async fn deny_page_early_after_body_and_sinks() {
    let page = || pattern(40000);
    let mut c = spawn_conn(EarlyFixed(move |_: &Request| page_deny(page(), false)));
    handshake(&mut c).await;
    send(&mut c, &req_notify(1, "/", FL_NOTIFY_HAS_BODY)).await;
    check_page(&sid_frames(&mut c, 1).await, &page(), CAP);

    for msg in BLOCKING {
        let mut c = spawn_conn(Fixed(move |_: &Request| page_deny(page(), true)));
        handshake(&mut c).await;
        send(&mut c, &held(msg, 1, "/")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"b")).await;
        check_page(&sid_frames(&mut c, 1).await, &page(), CAP);
    }

    let (mut c, stats) = cap_conn(
        SinkByUri(Box::new(move |_| page_deny(page(), false))),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    send(&mut c, &held("http-request", 1, "/chunk-deny")).await;
    send(&mut c, &body(1, 0, 0, b"a")).await;
    check_page(&sid_frames(&mut c, 1).await, &page(), CAP);
    send(&mut c, &held("http-response", 3, "/finish-deny")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"a")).await;
    check_page(&sid_frames(&mut c, 3).await, &page(), CAP);
    assert_eq!(stats.oversize_verdicts(), 0);
}

/// A deny with `body_stream` whose VERDICT fits one frame goes inline,
/// the flag dropped: an engine without deny pages would drop a streamed
/// one. The boundary is the engine's measure: a frame of exactly the
/// cap is inline, one byte more streams.
#[tokio::test]
async fn deny_page_fits_inline() {
    // the largest body whose inline frame at sid 1 still fits
    let fits = |n: usize| {
        let p = page_deny(vec![b'b'; n], false).marshal();
        wire_frame_len(&Frame::new(FT_VERDICT, 0, 1, 0, p)) <= CAP
    };
    let mut at = CAP;
    while !fits(at) {
        at -= 1;
    }
    for msg in BLOCKING {
        for n in [0, 1000, at] {
            let (mut c, stats) = cap_conn(
                Fixed(move |_: &Request| page_deny(vec![b'b'; n], true)),
                DEFAULT_MAX_FRAME,
                None,
            )
            .await;
            send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
            let fs = sid_frames(&mut c, 1).await;
            assert_eq!(fs.len(), 1, "{msg}/{n}: one VERDICT");
            assert_eq!(fs[0].flags, FL_FIN, "{msg}/{n}");
            assert!(kv(&fs[0], "body-stream").is_none(), "{msg}/{n}: flag kept");
            assert_eq!(kv(&fs[0], "body"), Some(Value::Bin(vec![b'b'; n])));
            assert_eq!(stats.oversize_verdicts(), 0, "{msg}/{n}");
        }
        let mut c = spawn_conn(Fixed(move |_: &Request| {
            page_deny(vec![b'b'; at + 1], true)
        }));
        handshake(&mut c).await;
        send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
        check_page(&sid_frames(&mut c, 1).await, &vec![b'b'; at + 1], CAP);
    }
}

/// A deny with `body_stream` and no body is a plain deny, the flag
/// dropped: a deny without a page is a valid deny, not a handler bug.
#[tokio::test]
async fn deny_page_flag_without_body() {
    for msg in BLOCKING {
        let mut c = spawn_conn(Fixed(|_: &Request| Verdict {
            action: "deny".into(),
            status: Some(403),
            body_stream: true,
            ..Default::default()
        }));
        handshake(&mut c).await;
        send(&mut c, &open_notify(msg, 1, "/", 0, &[])).await;
        let fs = sid_frames(&mut c, 1).await;
        assert_eq!(fs.len(), 1, "{msg}: one VERDICT");
        assert_compact_deny(&fs[0], CAP, msg);
        assert_eq!(fs[0].flags, FL_FIN, "{msg}");
    }
}

/// Where the engine reads no BODY frames (an async step or a response
/// tap) an oversize deny streams nothing, flag or not: it degrades to
/// action and status as any oversize deny did before deny pages.
#[tokio::test]
async fn deny_page_not_streamed_async() {
    let cases = [
        ("async request", "http-request", FL_NOTIFY_ASYNC),
        ("response tap", "http-response", TAP),
    ];
    for (name, msg, flags) in cases {
        for flag in [false, true] {
            let (mut c, stats) = cap_conn(
                Fixed(move |_: &Request| Verdict {
                    status: Some(403),
                    ..page_deny(pattern(20000), flag)
                }),
                DEFAULT_MAX_FRAME,
                None,
            )
            .await;
            send(&mut c, &open_notify(msg, 1, "/", flags, &[])).await;
            if flags & FL_NOTIFY_HAS_BODY != 0 {
                send(&mut c, &body(1, FL_BODY_LAST, 0, b"b")).await;
            }
            let fs = sid_frames(&mut c, 1).await;
            assert_eq!(fs.len(), 1, "{name}/flag={flag}: one VERDICT");
            assert_eq!(fs[0].flags, FL_FIN, "{name}/flag={flag}");
            assert_compact_deny(&fs[0], CAP, name);
            assert_eq!(stats.oversize_verdicts(), 1, "{name}/flag={flag}");
        }
    }
}

/// A deny still over the cap once its body is moved out (a huge reason,
/// or response headers) streams no page: it degrades to action and
/// status, counted and logged. A redirect never streams its body.
#[tokio::test]
async fn deny_page_still_oversize_degrades() {
    fn pick(uri: &str) -> Verdict {
        let huge = "r".repeat(20000);
        match uri {
            "/reason" => Verdict {
                reason: Some(huge),
                ..page_deny(pattern(20000), true)
            },
            "/res-hdr" => Verdict {
                res_set_headers: vec![("x-echo".into(), huge)],
                ..page_deny(pattern(20000), false)
            },
            _ => Verdict {
                action: "redirect".into(),
                status: Some(302),
                location: Some("/x".into()),
                body: Some(pattern(20000)),
                body_stream: true,
                ..Default::default()
            },
        }
    }
    let cases: [(&str, &str, &[&str]); 5] = [
        ("/reason", "http-request", &["action", "status"]),
        ("/reason", "http-response", &["action", "status"]),
        ("/res-hdr", "http-response", &["action", "status"]),
        (
            "/redirect",
            "http-request",
            &["action", "status", "location"],
        ),
        (
            "/redirect",
            "http-response",
            &["action", "status", "location"],
        ),
    ];
    for (uri, msg, fields) in cases {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let tx = std::sync::Mutex::new(tx);
        let log: LogSink = Arc::new(move |line| {
            let _ = tx.lock().unwrap().send(line);
        });
        let (mut c, stats) =
            cap_conn_logged(by_uri(pick), DEFAULT_MAX_FRAME, None, Some(log)).await;
        send(&mut c, &open_notify(msg, 1, uri, 0, &[])).await;
        let fs = sid_frames(&mut c, 1).await;
        assert_eq!(fs.len(), 1, "{uri} {msg}: one VERDICT");
        assert_eq!(fs[0].flags, FL_FIN, "{uri} {msg}");
        assert!(wire_frame_len(&fs[0]) <= CAP, "{uri} {msg}");
        assert_eq!(field_names(&fs[0]), fields, "{uri} {msg}");
        assert_eq!(stats.oversize_verdicts(), 1, "{uri} {msg}");
        // the log line follows the verdict
        let line = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(line.contains("exceeds max-frame-size"), "{line}");
    }
}

// ---------- frame cap: every agent frame fits the negotiated cap ----------

/// Bytes of the varint for `v`.
fn varint_len_of(v: u64) -> usize {
    let mut b = Vec::new();
    enc_varint(&mut b, v);
    b.len()
}

/// A frame's frame-len as the engine measures it: the bytes after the
/// length varint (SPEC §3).
fn wire_frame_len(f: &Frame) -> usize {
    1 + 4 + varint_len_of(f.sid) + varint_len_of(f.fid) + f.payload.len()
}

/// The field names of a VERDICT, in order.
fn field_names(f: &Frame) -> Vec<String> {
    f.kvs().unwrap().into_iter().map(|(k, _)| k).collect()
}

/// A `Verdict::deny(403, "x")` with an `n`-byte body.
fn deny_body(n: usize) -> Verdict {
    Verdict {
        body: Some(vec![b'b'; n]),
        ..Verdict::deny(403, "x")
    }
}

/// A `Verdict::deny(403, ..)` with an `n`-byte reason and no body: over
/// the cap it has no page to stream and degrades.
fn deny_reason(n: usize) -> Verdict {
    Verdict::deny(403, &"x".repeat(n))
}

/// The largest body of a [`deny_body`] whose frame at sid 1 fits `cap`.
fn deny_body_at(cap: usize) -> usize {
    let fits =
        |n: usize| wire_frame_len(&Frame::new(FT_VERDICT, 0, 1, 0, deny_body(n).marshal())) <= cap;
    let mut n = cap;
    while !fits(n) {
        n -= 1;
    }
    n
}

type Pick = Box<dyn Fn(&str) -> Verdict + Send + Sync>;

/// Answers each stream with the verdict `pick` gives for its uri: from
/// `early_verdict` when `early` is set, else from `handle`.
struct ByUri {
    pick: Pick,
    early: bool,
}

#[async_trait]
impl AgentHandler for ByUri {
    async fn handle(&self, req: &Request) -> Verdict {
        (self.pick)(req.get("uri").unwrap_or(""))
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        let uri = req.get("uri").unwrap_or("");
        self.early.then(|| (self.pick)(uri))
    }
}

fn by_uri(pick: impl Fn(&str) -> Verdict + Send + Sync + 'static) -> ByUri {
    ByUri {
        pick: Box::new(pick),
        early: false,
    }
}

/// A conn of a server with its own `max_frame`, after an ENGINE_HELLO
/// whose `max-frame-size` is `engine` (None: no such field).
async fn cap_conn<H: AgentHandler>(
    h: H,
    own: u32,
    engine: Option<Value>,
) -> (DuplexStream, Arc<ServerStats>) {
    cap_conn_logged(h, own, engine, None).await
}

/// [`cap_conn`] whose degrade log lines go to `log` (None: stderr).
async fn cap_conn_logged<H: AgentHandler>(
    h: H,
    own: u32,
    engine: Option<Value>,
    log: Option<LogSink>,
) -> (DuplexStream, Arc<ServerStats>) {
    let mut srv = server_with(h, 256, None);
    srv.max_frame = own;
    let (mut c, server) = tokio::io::duplex(64 * 1024);
    let stats = srv.stats();
    let mut cfg = srv.conn_cfg();
    if let Some(log) = log {
        Arc::get_mut(&mut cfg).unwrap().log = log;
    }
    tokio::spawn(conn(Box::new(server), Arc::new(srv.handler), cfg));
    let mut p = Vec::new();
    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
    if let Some(v) = engine {
        enc_kv(&mut p, "max-frame-size", &v);
    }
    send(&mut c, &Frame::new(FT_ENGINE_HELLO, 0, 0, 0, p)).await;
    read_through(&mut c, FT_AGENT_HELLO, 0).await;
    (c, stats)
}

/// Send a headers-only request NOTIFY for `uri` on `sid` and return its
/// VERDICT. Frames are read as the engine reads them, capped at 16384:
/// a larger one fails the read.
async fn ask(c: &mut DuplexStream, sid: u64, uri: &str) -> Frame {
    send(c, &req_notify(sid, uri, 0)).await;
    let fs = read_through(c, FT_VERDICT, sid).await;
    verdict_for(&fs, sid).clone()
}

/// The verdict is a compact deny 403: action and status only.
fn assert_compact_deny(f: &Frame, cap: usize, what: &str) {
    let flen = wire_frame_len(f);
    assert!(flen <= cap, "{what}: frame-len {flen} over the cap {cap}");
    assert_eq!(field_names(f), ["action", "status"], "{what}");
    assert_eq!(kv(f, "action"), Some(Value::Str("deny".into())), "{what}");
    assert_eq!(kv(f, "status"), Some(Value::Int(403)), "{what}");
}

/// The verdict is the agent-error deny 500, with no cache-ttl.
fn assert_agent_error(f: &Frame, cap: usize, what: &str) {
    let flen = wire_frame_len(f);
    assert!(flen <= cap, "{what}: frame-len {flen} over the cap {cap}");
    assert_eq!(field_names(f), ["action", "status", "reason"], "{what}");
    assert_eq!(kv(f, "action"), Some(Value::Str("deny".into())), "{what}");
    assert_eq!(kv(f, "status"), Some(Value::Int(500)), "{what}");
    let reason = Some(Value::Str("agent error".into()));
    assert_eq!(kv(f, "reason"), reason, "{what}");
}

const CAP: usize = DEFAULT_MAX_FRAME as usize;

/// The boundary is the engine's own measure: at sid 1 the largest
/// `deny(403, "x")` body whose frame is 16384 bytes goes out unchanged
/// (16336 bytes, as in the Go SDK); one more byte and the body streams
/// as the deny page: the VERDICT keeps every other field (content type,
/// reason, vars, cache-ttl, score) and the body follows in BODY frames.
/// That is no degrade. At sid 129 the sid takes two varint bytes, so
/// the body that fits is one byte shorter.
#[tokio::test]
async fn verdict_frame_cap_boundary() {
    let at = deny_body_at(CAP);
    assert_eq!(at, 16336, "same boundary as the Go SDK");
    let (mut c, stats) = cap_conn(
        by_uri(move |uri| match uri {
            "/fit" => deny_body(at),
            "/over" => deny_body(at + 1),
            "/fit129" => deny_body(16335),
            "/over129" => deny_body(16336),
            _ => Verdict {
                content_type: Some("text/html".into()),
                vars: vec![("rule".into(), "942100".into())],
                cache_ttl: Some(60),
                score: Some(7),
                ..deny_body(20000)
            },
        }),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;

    let f = ask(&mut c, 1, "/fit").await;
    assert_eq!((wire_frame_len(&f), f.flags), (CAP, FL_FIN));
    assert_eq!(kv(&f, "body"), Some(Value::Bin(vec![b'b'; at])));
    assert_eq!(kv(&f, "reason"), Some(Value::Str("x".into())));

    send(&mut c, &req_notify(1, "/over", 0)).await;
    let fs = sid_frames(&mut c, 1).await;
    check_page(&fs, &vec![b'b'; at + 1], CAP);
    assert_eq!(
        field_names(&fs[0]),
        ["action", "status", "body-stream", "reason"]
    );
    send(&mut c, &req_notify(1, "/big", 0)).await;
    let fs = sid_frames(&mut c, 1).await;
    check_page(&fs, &[b'b'; 20000], CAP);
    assert_eq!(
        field_names(&fs[0]),
        [
            "action",
            "status",
            "content-type",
            "vars",
            "cache-ttl",
            "body-stream",
            "reason",
            "score"
        ]
    );

    let f = ask(&mut c, 129, "/fit129").await;
    assert_eq!(wire_frame_len(&f), CAP);
    assert_eq!(kv(&f, "body"), Some(Value::Bin(vec![b'b'; 16335])));
    send(&mut c, &req_notify(129, "/over129", 0)).await;
    check_page(&sid_frames(&mut c, 129).await, &[b'b'; 16336], CAP);
    assert_eq!(stats.oversize_verdicts(), 0);
}

/// An oversize verdict that is not a deny or a redirect cannot be cut
/// down without changing what reaches upstream or the client: it
/// becomes the agent-error deny 500, never cached. An allow whose
/// replacement body is lost would otherwise pass the original.
#[tokio::test]
async fn verdict_frame_cap_allow_fails_closed() {
    fn pick(uri: &str) -> Verdict {
        let huge = "v".repeat(20000);
        let allow = Verdict {
            cache_ttl: Some(60),
            ..Verdict::allow()
        };
        match uri {
            "/req-body" => Verdict {
                req_body: Some(vec![b'b'; 20000]),
                ..allow
            },
            "/res-body" => Verdict {
                res_body: Some(vec![b'b'; 20000]),
                ..allow
            },
            "/vars" => Verdict {
                vars: vec![("echo".into(), huge)],
                ..allow
            },
            "/hdr-set" => Verdict {
                set_headers: vec![("X-Echo".into(), huge)],
                ..allow
            },
            "/res-hdr-set" => Verdict {
                res_set_headers: vec![("X-Echo".into(), huge)],
                ..allow
            },
            "/unknown" => Verdict {
                action: "tarpit".into(),
                reason: Some(huge),
                ..Default::default()
            },
            _ => Verdict {
                action: "redirect".into(),
                status: Some(302),
                location: Some(format!("/{huge}")),
                ..Default::default()
            },
        }
    }
    let (mut c, stats) = cap_conn(by_uri(pick), DEFAULT_MAX_FRAME, None).await;
    let uris = [
        "/req-body",
        "/res-body",
        "/vars",
        "/hdr-set",
        "/res-hdr-set",
        "/unknown",
        "/redirect-huge",
    ];
    for (n, uri) in uris.into_iter().enumerate() {
        let f = ask(&mut c, 1, uri).await;
        assert_agent_error(&f, CAP, uri);
        assert_eq!(stats.oversize_verdicts(), n as u64 + 1, "{uri}");
    }
}

/// An oversize redirect keeps its target: action, status and location.
#[tokio::test]
async fn verdict_frame_cap_redirect_keeps_location() {
    let (mut c, stats) = cap_conn(
        by_uri(|_| Verdict {
            action: "redirect".into(),
            status: Some(302),
            location: Some("/login".into()),
            reason: Some("r".repeat(20000)),
            cache_ttl: Some(30),
            ..Default::default()
        }),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    let f = ask(&mut c, 1, "/r").await;
    assert!(wire_frame_len(&f) <= CAP);
    assert_eq!(field_names(&f), ["action", "status", "location"]);
    assert_eq!(kv(&f, "action"), Some(Value::Str("redirect".into())));
    assert_eq!(kv(&f, "status"), Some(Value::Int(302)));
    assert_eq!(kv(&f, "location"), Some(Value::Str("/login".into())));
    assert_eq!(stats.oversize_verdicts(), 1);
}

/// An oversize redirect whose location the engine rejects (none, empty,
/// or with CR, LF or NUL) cannot keep it: the engine would answer the
/// reduced redirect with its fail policy, and on a held response
/// `xngin_fail open` passes the original. It becomes the agent-error
/// deny 500, on a request stream and on a held response alike.
#[tokio::test]
async fn verdict_frame_cap_redirect_bad_location_fails_closed() {
    fn pick(uri: &str) -> Verdict {
        let location = match uri {
            "/none" => None,
            "/empty" => Some(String::new()),
            "/cr" => Some("/a\rb".into()),
            "/lf" => Some("/a\nb".into()),
            _ => Some("/a\0b".into()),
        };
        Verdict {
            action: "redirect".into(),
            status: Some(302),
            location,
            reason: Some("r".repeat(20000)),
            cache_ttl: Some(30),
            ..Default::default()
        }
    }
    let (mut c, stats) = cap_conn(by_uri(pick), DEFAULT_MAX_FRAME, None).await;
    let mut sid = 0;
    for uri in ["/none", "/empty", "/cr", "/lf", "/nul"] {
        for msg in ["http-request", "http-response"] {
            sid += 2;
            send(&mut c, &open_notify(msg, sid, uri, 0, &[])).await;
            let fs = read_through(&mut c, FT_VERDICT, sid).await;
            let f = verdict_for(&fs, sid).clone();
            assert_agent_error(&f, CAP, &format!("{uri} {msg}"));
            assert_eq!(stats.oversize_verdicts(), sid / 2, "{uri} {msg}");
        }
    }
}

#[test]
fn usable_location_is_the_engines_test() {
    assert!(!usable_location(None));
    assert!(!usable_location(Some("")));
    assert!(usable_location(Some("/")));
    assert!(usable_location(Some("https://example.com/x?y")));
    for bad in ["/a\rb", "/a\nb", "/a\0b"] {
        assert!(!usable_location(Some(bad)), "{bad:?}");
    }
}

/// The send cap is min(engine HELLO max-frame-size, `Server::max_frame`);
/// an engine HELLO without the field, or with 0, means 16384 (the other
/// fallbacks: [`send_cap_fallbacks`]). A deny whose body fits that cap
/// goes inline; one byte more and the body streams as the deny page
/// within it.
#[tokio::test]
async fn verdict_frame_cap_negotiated() {
    const OWN: u32 = DEFAULT_MAX_FRAME;
    let cases: [(&str, Option<Value>, u32, usize); 4] = [
        ("engine-4096", Some(Value::Uint(4096)), OWN, 4096),
        ("engine-absent", None, OWN, CAP),
        ("engine-0", Some(Value::Uint(0)), OWN, CAP),
        ("own-2048", Some(Value::Uint(16384)), 2048, 2048),
    ];
    for (name, engine, own, limit) in cases {
        let at = deny_body_at(limit);
        let (mut c, stats) = cap_conn(
            by_uri(move |uri| deny_body(if uri == "/at" { at } else { at + 1 })),
            own,
            engine,
        )
        .await;
        let f = ask(&mut c, 1, "/at").await;
        assert_eq!(wire_frame_len(&f), limit, "{name}");
        assert!(kv(&f, "body").is_some(), "{name}: body dropped");
        assert_eq!(stats.oversize_verdicts(), 0, "{name}");
        send(&mut c, &req_notify(1, "/over", 0)).await;
        check_page(&sid_frames(&mut c, 1).await, &vec![b'b'; at + 1], limit);
        assert_eq!(stats.oversize_verdicts(), 0, "{name}");
    }
}

/// The early-verdict path shares the check: an early deny that does
/// not fit even without its body degrades like a final one.
#[tokio::test]
async fn verdict_frame_cap_early() {
    let (mut c, stats) = cap_conn(
        ByUri {
            pick: Box::new(|_| Verdict {
                body: Some(vec![b'b'; 100]),
                ..deny_reason(20000)
            }),
            early: true,
        },
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    send(&mut c, &req_notify(1, "/e", FL_NOTIFY_HAS_BODY)).await;
    let fs = read_through(&mut c, FT_VERDICT, 1).await;
    assert_compact_deny(verdict_for(&fs, 1), CAP, "early");
    assert_eq!(stats.oversize_verdicts(), 1);
}

/// A sink that answers with `v`: on its first chunk when `on_chunk`,
/// else from `finish`.
struct OneShot {
    v: Option<Verdict>,
    on_chunk: bool,
}

impl BodySink for OneShot {
    fn chunk(&mut self, _data: &[u8]) -> Flow {
        match self.v.take() {
            Some(v) if self.on_chunk => Flow::Verdict(Box::new(v)),
            v => {
                self.v = v;
                Flow::Continue
            }
        }
    }

    fn finish(self: Box<Self>, _truncated: bool) -> Option<Verdict> {
        self.v
    }
}

/// Every stream with a body gets a [`OneShot`] sink with the verdict
/// `pick` gives for its uri; a uri starting "/chunk" answers on the
/// first chunk.
struct SinkByUri(Pick);

#[async_trait]
impl AgentHandler for SinkByUri {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::deny(403, "handle must not run")
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        let uri = view.get_str("uri").unwrap_or("");
        Some(Box::new(OneShot {
            v: Some((self.0)(uri)),
            on_chunk: uri.starts_with("/chunk"),
        }))
    }
}

/// A sink's verdict goes through the same check: on a blocking stream
/// (before LAST and at it) and on an async step. Its denies here do not
/// fit even without a body (a sink's deny page:
/// [`deny_page_early_after_body_and_sinks`]).
#[tokio::test]
async fn verdict_frame_cap_sinks() {
    let (mut c, stats) = cap_conn(
        SinkByUri(Box::new(|uri| {
            if uri.ends_with("-allow") {
                Verdict {
                    req_body: Some(vec![b'b'; 20000]),
                    ..Verdict::allow()
                }
            } else {
                deny_reason(20000)
            }
        })),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    send(&mut c, &held("http-request", 1, "/chunk-deny")).await;
    send(&mut c, &body(1, 0, 0, b"a")).await;
    send(&mut c, &held("http-response", 3, "/finish-deny")).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"a")).await;
    send(&mut c, &held("http-request", 5, "/finish-allow")).await;
    send(&mut c, &body(5, FL_BODY_LAST, 0, b"a")).await;
    send(&mut c, &async_step(7, "/chunk-allow")).await;
    send(&mut c, &body(7, 0, 0, b"a")).await;
    send(&mut c, &Frame::new(FT_PING, 0, 0, 0, b"p".to_vec())).await;
    let fs = read_through(&mut c, FT_PONG, 0).await;
    let want: Vec<_> = [1, 3, 5, 7].map(|s| (FT_VERDICT, s)).into();
    assert_eq!(answers(&fs), want);
    assert_compact_deny(answer_for(&fs, 1), CAP, "blocking chunk deny");
    assert_compact_deny(answer_for(&fs, 3), CAP, "blocking finish deny");
    assert_agent_error(answer_for(&fs, 5), CAP, "blocking finish allow");
    assert_agent_error(answer_for(&fs, 7), CAP, "async step allow");
    assert_eq!(stats.oversize_verdicts(), 4);
}

/// The plain-allow fast path skips the check: its frame is tiny, under
/// any cap an engine would announce, at the largest sid too.
#[test]
fn plain_allow_frame_fits_1024() {
    let f = Frame::new(FT_VERDICT, FL_FIN, u64::MAX, 0, Verdict::allow().marshal());
    assert!(wire_frame_len(&f) <= 1024, "{}", wire_frame_len(&f));
}

/// The send cap falls back to 16384 on anything but a non-zero UINT64
/// `max-frame-size` (SPEC types it so; the engine encodes a UINT), and
/// on a HELLO that does not decode; the agent's own cap still bounds it.
/// An entry of a reserved type counts as absent.
#[test]
fn send_cap_fallbacks() {
    let hello = |v: Value| {
        let mut p = Vec::new();
        enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
        enc_kv(&mut p, "max-frame-size", &v);
        p
    };
    let reserved = crate::proto_tests::reserved_entry(b"max-frame-size");
    let before = [reserved.clone(), hello(Value::Uint(4096))].concat();
    let after = [hello(Value::Uint(4096)), reserved.clone()].concat();
    let mut only = Vec::new();
    enc_kv(&mut only, "version", &Value::Uint(VERSION as u64));
    only.extend_from_slice(&reserved);
    let cases: [(&str, Vec<u8>, u32, u32); 9] = [
        ("uint", hello(Value::Uint(4096)), 16384, 4096),
        ("int", hello(Value::Int(1500)), 16384, 16384),
        ("negative int", hello(Value::Int(-1)), 16384, 16384),
        ("str", hello(Value::Str("x".into())), 16384, 16384),
        ("reserved type before", before, 16384, 4096),
        ("reserved type after", after, 16384, 4096),
        ("reserved type only", only, 16384, 16384),
        ("malformed", vec![0xff, 0xff, 0xff], 16384, 16384),
        ("malformed, own 2048", vec![0xff, 0xff, 0xff], 2048, 2048),
    ];
    for (name, p, own, want) in cases {
        assert_eq!(send_cap(&p, own), want, "{name}");
    }
}

/// An oversize allow first drops `reason` and `score` (and cache-ttl),
/// which set only log variables: what it changes still goes out. Still
/// too big, it fails closed.
#[tokio::test]
async fn verdict_frame_cap_allow_drops_reason_score() {
    let (mut c, stats) = cap_conn(
        by_uri(|uri| {
            let v = Verdict {
                reason: Some("r".repeat(20000)),
                score: Some(9),
                cache_ttl: Some(60),
                vars: vec![("rule".into(), "942100".into())],
                ..Verdict::allow()
            };
            match uri {
                "/info" => v,
                _ => Verdict {
                    req_body: Some(vec![b'b'; 20000]),
                    ..v
                },
            }
        }),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    let f = ask(&mut c, 1, "/info").await;
    assert!(wire_frame_len(&f) <= CAP);
    assert_eq!(field_names(&f), ["action", "vars"]);
    assert_eq!(kv(&f, "action"), Some(Value::Str("allow".into())));
    assert_eq!(stats.oversize_verdicts(), 1);
    let f = ask(&mut c, 1, "/info-and-req-body").await;
    assert_agent_error(&f, CAP, "/info-and-req-body");
    assert_eq!(stats.oversize_verdicts(), 2);
}

/// An oversize deny without a status (here its reason does not fit)
/// degrades to a bare deny: no status field, so the engine answers its
/// default 403.
#[tokio::test]
async fn verdict_frame_cap_deny_default_status() {
    let (mut c, stats) = cap_conn(
        by_uri(|_| Verdict {
            action: "deny".into(),
            reason: Some("r".repeat(20000)),
            ..Default::default()
        }),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    let f = ask(&mut c, 1, "/d").await;
    assert_eq!(field_names(&f), ["action"]);
    assert_eq!(kv(&f, "action"), Some(Value::Str("deny".into())));
    assert_eq!(stats.oversize_verdicts(), 1);
}

/// A body-carrying stream's verdict from `handle` (after LAST) goes
/// through the same check: an oversize deny streams its page, one that
/// does not fit even without its body degrades.
#[tokio::test]
async fn verdict_frame_cap_after_body() {
    let (mut c, stats) = cap_conn(
        by_uri(|uri| match uri {
            "/b" => deny_body(20000),
            _ => Verdict {
                body: Some(vec![b'b'; 100]),
                ..deny_reason(20000)
            },
        }),
        DEFAULT_MAX_FRAME,
        None,
    )
    .await;
    send(&mut c, &req_notify(1, "/b", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(1, FL_BODY_LAST, 0, b"a")).await;
    check_page(&sid_frames(&mut c, 1).await, &[b'b'; 20000], CAP);
    assert_eq!(stats.oversize_verdicts(), 0);
    send(&mut c, &req_notify(3, "/s", FL_NOTIFY_HAS_BODY)).await;
    send(&mut c, &body(3, FL_BODY_LAST, 0, b"a")).await;
    let fs = sid_frames(&mut c, 3).await;
    assert_eq!(fs.len(), 1, "one VERDICT");
    assert_compact_deny(&fs[0], CAP, "after body");
    assert_eq!(stats.oversize_verdicts(), 1);
}

/// A log line names what was sent; an allow says what it lost and a
/// deny without status that the engine's default applies.
#[test]
fn oversize_sent_label() {
    let bare_deny = Verdict {
        action: "deny".into(),
        ..Default::default()
    };
    assert_eq!(sent_label(&Verdict::deny(403, "x")), "deny 403");
    assert_eq!(sent_label(&agent_error()), "deny 500");
    assert_eq!(sent_label(&bare_deny), "deny (default status)");
    assert_eq!(
        sent_label(&Verdict::allow()),
        "allow without reason and score"
    );
}

/// An agent's text in a log line: one line, cut at 1024 bytes on a char
/// boundary with "..." appended, as the Go SDK's `logText` cuts it.
#[test]
fn log_text_bounds_one_line() {
    assert_eq!(log_text("deny"), "deny");
    assert_eq!(log_text("a\r\nb"), "a\\r\\nb");
    let long = format!("a\nb{}", "é".repeat(20000));
    let got = log_text(&long);
    assert!(!got.contains('\n') && got.ends_with("..."), "{got:?}");
    // 3 ASCII bytes, then 2-byte chars: byte 1024 splits one, so the
    // cut falls back to 1023 (3 + 510 * 2); the LF is 2 bytes escaped
    assert_eq!(got.len(), 1 + 2 + 1 + 510 * 2 + 3);
    let exact = "x".repeat(1024);
    assert_eq!(log_text(&exact), exact);
}

/// A degrade is counted and claims the once-a-minute log slot (the line
/// itself, on stderr, is checked end to end); a verdict that fits is
/// neither counted nor logged, and every frame fits the cap.
#[test]
fn oversize_count_and_log_slot() {
    // a blocking request stream at the default cap
    fn push(out: &mut Vec<u8>, sid: u64, v: Verdict, stats: &ServerStats) -> Option<String> {
        let to = Answering {
            resp: false,
            blocking: true,
        };
        push_verdict(out, sid, v, to, DEFAULT_MAX_FRAME, stats)
    }
    let stats = ServerStats::default();
    let mut out = Vec::new();
    let line = push(&mut out, 9, deny_body(10), &stats);
    assert_eq!(line, None);
    assert_eq!(stats.oversize_verdicts(), 0);
    assert!(stats.oversize_log_due(), "a fitting verdict took the slot");
    let stats = ServerStats::default();
    let mut lines = Vec::new();
    for sid in [5, 7] {
        lines.push(push(&mut out, sid, deny_reason(20000), &stats));
    }
    assert!(lines[0].as_deref().is_some_and(|l| l.contains("sid 5")));
    assert_eq!(lines[1], None, "throttled");
    assert_eq!(stats.oversize_verdicts(), 2);
    assert!(!stats.oversize_log_due(), "the first degrade took the slot");
    let fs = feed(&mut out).unwrap();
    assert_eq!(fs.iter().map(|f| f.sid).collect::<Vec<_>>(), [9, 5, 7]);
}

/// A degrade's log line is written once its verdict is queued, and off
/// the conn's tasks: a log sink that blocks until the peer has read the
/// verdict, as a stuck stderr would, holds up neither a handler's
/// verdict (sent from its stream task) nor a sink's (sent by the read
/// pass). Were the line written first, or on the runtime's thread, the
/// sink would time out before the verdict went out.
#[tokio::test]
async fn verdict_frame_cap_log_after_queue() {
    log_after_queue(by_uri(|_| deny_reason(20000)), false).await;
    log_after_queue(SinkByUri(Box::new(|_| deny_reason(20000))), true).await;
}

async fn log_after_queue<H: AgentHandler>(h: H, sink: bool) {
    let what = match sink {
        true => "sink verdict",
        false => "handler verdict",
    };
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let (logged_tx, logged) = std::sync::mpsc::channel::<(String, bool)>();
    let logged_tx = std::sync::Mutex::new(logged_tx);
    let log: LogSink = Arc::new(move |line| {
        let read = released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .is_ok();
        let _ = logged_tx.lock().unwrap().send((line, read));
    });
    let (mut c, stats) = cap_conn_logged(h, DEFAULT_MAX_FRAME, None, Some(log)).await;
    let f = if sink {
        send(&mut c, &held("http-request", 1, "/finish-deny")).await;
        send(&mut c, &body(1, FL_BODY_LAST, 0, b"a")).await;
        let fs = read_through(&mut c, FT_VERDICT, 1).await;
        verdict_for(&fs, 1).clone()
    } else {
        ask(&mut c, 1, "/x").await
    };
    assert_compact_deny(&f, CAP, what);
    release.send(()).unwrap();
    let (line, read) = logged.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(read, "{what}: logged before the verdict was read");
    assert!(line.contains("sid 1: deny verdict frame of"), "{line}");
    assert!(line.contains("sent deny 403 instead (1 oversize"), "{line}");
    assert_eq!(stats.oversize_verdicts(), 1, "{what}");
}
