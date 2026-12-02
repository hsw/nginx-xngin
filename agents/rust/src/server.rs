//! XNAP agent server: listener, handshake, stream demux, verdict writeback.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::proto::*;
use crate::sink::{BodySink, Flow, NotifyView};

/// One offload decision request.
#[derive(Debug, Default)]
pub struct Request {
    pub msg: String,
    pub fields: HashMap<String, Value>,
    /// lowercased header name -> values
    pub headers: HashMap<String, Vec<String>>,
    pub body: Vec<u8>,
    pub async_mode: bool,
    pub body_truncated: bool,
}

impl Request {
    pub fn get(&self, name: &str) -> Option<&str> {
        match self.fields.get(name) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        }
    }

    pub fn get_ip(&self, name: &str) -> Option<IpAddr> {
        match self.fields.get(name) {
            Some(Value::Ipv4(a)) => Some(IpAddr::V4(*a)),
            Some(Value::Ipv6(a)) => Some(IpAddr::V6(*a)),
            _ => None,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

/// The decision returned for one stream.
#[derive(Debug, Default)]
pub struct Verdict {
    pub action: String, // "allow" | "deny" | "redirect"
    pub status: Option<i32>,
    pub body: Option<Vec<u8>>,
    pub content_type: Option<String>,
    pub location: Option<String>,
    pub set_headers: Vec<(String, String)>,
    pub unset_headers: Vec<String>,
    /// replace the request body forwarded upstream (needs body capture)
    pub req_body: Option<Vec<u8>>,
    /// response headers set/replaced toward the client
    pub res_set_headers: Vec<(String, String)>,
    /// response headers removed toward the client
    pub res_unset_headers: Vec<String>,
    /// replace the response body
    pub res_body: Option<Vec<u8>>,
    pub vars: Vec<(String, String)>,
    pub cache_ttl: Option<u32>,
    /// keep the decision stream open: the agent streams a replacement
    /// body back via BODY frames on the same sid (ended by BODY_LAST)
    pub body_stream: bool,
    pub reason: Option<String>,
    pub score: Option<i64>,
}

impl Verdict {
    pub fn allow() -> Self {
        Verdict { action: "allow".into(), ..Default::default() }
    }

    pub fn deny(status: i32, reason: &str) -> Self {
        Verdict {
            action: "deny".into(),
            status: Some(status),
            reason: Some(reason.into()),
            ..Default::default()
        }
    }

    /// A bare `allow` (the common tap/monitoring answer), sent from a
    /// pre-encoded frame. The destructure names every field (no `..`):
    /// a new field must be added here or the build breaks, so it can
    /// never be dropped from an allow by this fast path.
    fn is_plain_allow(&self) -> bool {
        let Verdict {
            action, status, body, content_type, location, set_headers,
            unset_headers, req_body, res_set_headers, res_unset_headers,
            res_body, vars, cache_ttl, body_stream, reason, score,
        } = self;
        action == "allow"
            && status.is_none() && body.is_none()
            && content_type.is_none() && location.is_none()
            && set_headers.is_empty() && unset_headers.is_empty()
            && req_body.is_none() && res_set_headers.is_empty()
            && res_unset_headers.is_empty() && res_body.is_none()
            && vars.is_empty() && cache_ttl.is_none()
            && !body_stream && reason.is_none()
            && score.is_none()
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::new();
        enc_kv(&mut out, "action", &Value::Str(self.action.clone()));
        if let Some(s) = self.status {
            enc_kv(&mut out, "status", &Value::Int(s as i64));
        }
        if let Some(b) = &self.body {
            enc_kv(&mut out, "body", &Value::Bin(b.clone()));
        }
        if let Some(ct) = &self.content_type {
            enc_kv(&mut out, "content-type", &Value::Str(ct.clone()));
        }
        if let Some(l) = &self.location {
            enc_kv(&mut out, "location", &Value::Str(l.clone()));
        }
        if !self.set_headers.is_empty() {
            let kvl: Vec<(String, Value)> = self
                .set_headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            enc_kv(&mut out, "hdr-set", &Value::Kvl(kvl));
        }
        if !self.unset_headers.is_empty() {
            enc_kv(&mut out, "hdr-unset",
                   &Value::StrList(self.unset_headers.clone()));
        }
        if let Some(b) = &self.req_body {
            enc_kv(&mut out, "req-body", &Value::Bin(b.clone()));
        }
        if !self.res_set_headers.is_empty() {
            let kvl: Vec<(String, Value)> = self
                .res_set_headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            enc_kv(&mut out, "res-hdr-set", &Value::Kvl(kvl));
        }
        if !self.res_unset_headers.is_empty() {
            enc_kv(&mut out, "res-hdr-unset",
                   &Value::StrList(self.res_unset_headers.clone()));
        }
        if let Some(b) = &self.res_body {
            enc_kv(&mut out, "res-body", &Value::Bin(b.clone()));
        }
        if !self.vars.is_empty() {
            let kvl: Vec<(String, Value)> = self
                .vars
                .iter()
                .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
                .collect();
            enc_kv(&mut out, "vars", &Value::Kvl(kvl));
        }
        if let Some(t) = self.cache_ttl {
            enc_kv(&mut out, "cache-ttl", &Value::Uint(t as u64));
        }
        if self.body_stream {
            enc_kv(&mut out, "body-stream", &Value::Uint(1));
        }
        if let Some(r) = &self.reason {
            enc_kv(&mut out, "reason", &Value::Str(r.clone()));
        }
        if let Some(s) = self.score {
            enc_kv(&mut out, "score", &Value::Int(s));
        }
        out
    }
}

/// Implement this to build an agent.
#[async_trait::async_trait]
pub trait AgentHandler: Send + Sync + 'static {
    async fn handle(&self, req: &Request) -> Verdict;

    /// Opt-in early verdict (SPEC §4.2): called once per NOTIFY that
    /// carries HAS_BODY, before the request body finishes uploading —
    /// on the stream's own task, so it cannot stall the read loop.
    /// Return `Some` to answer immediately and close the stream (the
    /// engine stops sending BODY); `None` keeps accumulating BODY
    /// frames and calls [`handle`](Self::handle) at LAST. `req.body`
    /// is always empty at this point.
    async fn early_verdict(&self, _req: &Request) -> Option<Verdict> {
        None
    }

    /// Opt-in streaming path for ASYNC NOTIFYs that carry HAS_BODY
    /// (e.g. the engine's response tap). Return a [`BodySink`] to take
    /// the stream off the [`handle`](Self::handle) path: no
    /// [`Request`] is built, BODY frames go to the sink in place on the
    /// connection's read loop, and the SDK answers a plain `allow` at
    /// [`Flow::Stop`] or after [`BodySink::finish`] — except once LAST
    /// arrived on an `http-response` tap, which needs no verdict (the
    /// engine frees the stream once LAST is queued). `None`
    /// (the default) keeps the regular path. Called inline on the read
    /// loop: keep it cheap. See [`crate::sink`].
    fn body_sink(&self, _view: &NotifyView) -> Option<Box<dyn BodySink>> {
        None
    }
}

/// Build an agent-pushed CONTROL frame (SPEC §4.6): `op` is
/// "ban-ip" / "ban-ja4" / "cache-drop", `fields` the op's KVs
/// (e.g. `("ip", ip)` or `("ttl", secs)`). The frame goes out on
/// agent-allocated even sid 2; the engine must have advertised
/// [`CAP_PUSH`].
pub fn control_frame(op: &str, fields: &[(&str, Value)]) -> Vec<u8> {
    let mut payload = Vec::new();
    enc_kv(&mut payload, "op", &Value::Str(op.into()));
    for (k, v) in fields {
        enc_kv(&mut payload, k, v);
    }
    Frame::new(FT_CONTROL, 0, 2, 0, payload).marshal()
}

/// XNAP server.
pub struct Server<H> {
    pub handler: H,
    pub agent_id: String,
    pub max_streams: u32,
    pub max_frame: u32,
    /// TLS on the listener (engine connects as the TLS client).
    /// Build via [`crate::tls::server_config`]; with a client CA it
    /// becomes mutual TLS.
    pub tls: Option<Arc<ServerConfig>>,
}

impl<H: AgentHandler> Server<H> {
    pub fn new(handler: H) -> Self {
        Server {
            handler,
            agent_id: "xngin-rs/1".into(),
            max_streams: 256,
            max_frame: DEFAULT_MAX_FRAME,
            tls: None,
        }
    }

    /// `addr` = "unix:/path" or "tcp:host:port" / "tcp:port".
    pub async fn listen(self, addr: &str) -> std::io::Result<()> {
        let handler = Arc::new(self.handler);
        let agent_id = Arc::new(self.agent_id);
        let (max_streams, max_frame, tls) =
            (self.max_streams, self.max_frame, self.tls);

        if let Some(path) = addr.strip_prefix("unix:") {
            let _ = std::fs::remove_file(path);
            let l = UnixListener::bind(path)?;
            loop {
                let (sock, _) = l.accept().await?;
                tokio::spawn(conn(Box::new(sock), handler.clone(),
                                  agent_id.clone(), max_streams,
                                  max_frame, tls.clone()));
            }
        } else {
            let a = addr.strip_prefix("tcp:").unwrap_or(addr);
            let a = if a.contains(':') { a.to_string() }
                    else { format!("0.0.0.0:{a}") };
            let l = TcpListener::bind(&a).await?;
            loop {
                let (sock, _) = l.accept().await?;
                let _ = sock.set_nodelay(true);
                tokio::spawn(conn(Box::new(sock), handler.clone(),
                                  agent_id.clone(), max_streams,
                                  max_frame, tls.clone()));
            }
        }
    }
}

/// Body accumulator for a stream awaiting LAST. The Request itself is
/// owned by the stream task, so nothing here is held across an await
/// and no per-stream lock can stall the read loop.
struct Slot {
    body: Vec<u8>,
    done: oneshot::Sender<(Vec<u8>, bool)>,
}

type Streams = Arc<Mutex<HashMap<u64, Slot>>>;

/// Object-safe stream type for plaintext or TLS connections.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T> Io for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Conn write side: drains the marshal queue in batches so a burst of
/// verdicts costs one write and one flush, not one syscall per frame.
/// On write failure it signals `stop` so the read loop gives up too —
/// a dead write side must not queue frames forever.
async fn writer<W>(mut wr: W, mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
                   stop: oneshot::Sender<()>)
where
    W: AsyncWrite + Unpin,
{
    // coalescing buffer for a backlog; keeps its capacity across writes
    // (an I/O batch size, unrelated to any body or tap size)
    let mut out = Vec::with_capacity(64 * 1024);
    while let Some(first) = rx.recv().await {
        // a lone batch (the read loop sends one per pass) goes out as
        // is; only a backlog is coalesced
        let buf: &[u8] = match rx.try_recv() {
            Err(_) => &first,
            Ok(next) => {
                out.clear();
                out.extend_from_slice(&first);
                out.extend_from_slice(&next);
                while let Ok(more) = rx.try_recv() {
                    out.extend_from_slice(&more);
                }
                &out
            }
        };
        if wr.write_all(buf).await.is_err()
            || wr.flush().await.is_err()
        {
            let _ = stop.send(());
            return;
        }
    }
}

fn send_verdict(wtx: &mpsc::UnboundedSender<Vec<u8>>, sid: u64,
                v: Verdict) {
    let mut out = Vec::new();
    if v.is_plain_allow() {
        push_allow_verdict(&mut out, sid);
    } else {
        encode_frame_into(&mut out, FT_VERDICT, FL_FIN, sid, 0,
                          &v.marshal());
    }
    let _ = wtx.send(out);
}

/// Headers-only stream: run `handle` on its own task, bounded by the
/// max-streams semaphore so one slow handler stalls only itself.
async fn decide_task<H>(handler: Arc<H>,
                        wtx: mpsc::UnboundedSender<Vec<u8>>,
                        sem: Arc<Semaphore>, req: Request, sid: u64)
where
    H: AgentHandler,
{
    let _permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => return,
    };
    let v = handler.handle(&req).await;
    send_verdict(&wtx, sid, v);
}

/// Body-carrying stream: the task owns the Request; the body arrives
/// through the oneshot at LAST. `early_verdict` may answer first.
async fn stream_task<H>(handler: Arc<H>, streams: Streams,
                        wtx: mpsc::UnboundedSender<Vec<u8>>,
                        sem: Arc<Semaphore>, mut req: Request,
                        rx: oneshot::Receiver<(Vec<u8>, bool)>, sid: u64)
where
    H: AgentHandler,
{
    {
        let _permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        if let Some(v) = handler.early_verdict(&req).await {
            streams.lock().unwrap().remove(&sid);
            send_verdict(&wtx, sid, v);
            return;
        }
    }
    match rx.await {
        Ok((body, truncated)) => {
            req.body = body;
            req.body_truncated |= truncated;
        }
        Err(_) => {
            // aborted or conn died before LAST
            streams.lock().unwrap().remove(&sid);
            return;
        }
    }
    let v = {
        let _permit = match sem.acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        handler.handle(&req).await
    };
    send_verdict(&wtx, sid, v);
}

/// Inline sink work (wall time since the last yield) after which the
/// read loop hands the verdicts it has so far to the writer and yields,
/// so a burst of tap frames (a 64 KiB read holds several compressed
/// responses, ~25 us each to decode and scan) does not hold the runtime
/// thread from other connections and the writer. Time, not bytes: a
/// byte budget small enough for gzip yields several times per plain
/// page, and each yield costs a reschedule (measured +7% CPU per
/// identity tap at 16 KiB). The clock is read every SINK_CHECK_FRAMES
/// sink frames (1: a frame can carry an arbitrary amount of decode work
/// when the decoded window is large, and the read costs ~25 ns); frames
/// keep their order. The SDK does not know a
/// handler's decode window: one frame's cost is the sink's (e.g. min_waf
/// decodes at most its decoded cap per stream), so the gap between
/// clock reads grows with what a sink does per frame.
#[cfg(not(test))]
const SINK_BUDGET: Duration = Duration::from_micros(200);
#[cfg(test)]
const SINK_BUDGET: Duration = Duration::ZERO;
pub(crate) const SINK_CHECK_FRAMES: usize = 1;

/// A body-sink stream; sinks are owned by the read loop alone (no lock).
struct SinkSlot {
    sink: Box<dyn BodySink>,
    /// answer BODY_LAST with a verdict. False for an `http-response`
    /// tap: the engine frees its stream once LAST is queued, so only a
    /// Stop before LAST is answered (it makes the engine stop copying).
    verdict_at_last: bool,
}

type Sinks = HashMap<u64, SinkSlot>;

/// Offer an ASYNC | HAS_BODY NOTIFY to [`AgentHandler::body_sink`];
/// true when a sink took the stream. Anything else (other flags, a
/// payload the view rejects, no sink) goes to the regular parser,
/// which decides on its own.
fn open_sink<H: AgentHandler>(handler: &H, sinks: &mut Sinks,
                              max_sinks: usize, sid: u64, flags: u32,
                              payload: &[u8]) -> bool {
    const TAP: u32 = FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY;
    if flags & TAP != TAP {
        return false;
    }
    let Ok(view) = NotifyView::parse(payload, flags) else { return false };
    let Some(sink) = handler.body_sink(&view) else { return false };
    if sinks.len() >= max_sinks && !sinks.contains_key(&sid) {
        // the engine keeps at most max-streams streams open: beyond
        // that a sink is stale (its stream ended with neither LAST nor
        // ABORT); drop the oldest — engine sids only grow
        if let Some(&old) = sinks.keys().min() {
            sinks.remove(&old);
        }
    }
    let verdict_at_last = view.msg() != MSG_HTTP_RESPONSE;
    sinks.insert(sid, SinkSlot { sink, verdict_at_last });
    true
}

/// Feed one BODY frame to the sink of `sid`, ending it at Stop or
/// LAST (with the verdict, if any, appended to `out`); false when the
/// stream has no sink.
fn feed_sink(sinks: &mut Sinks, out: &mut Vec<u8>, sid: u64, flags: u32,
             payload: &[u8]) -> bool {
    let Some(slot) = sinks.get_mut(&sid) else { return false };
    let flow = if payload.is_empty() {
        Flow::Continue
    } else {
        slot.sink.chunk(payload)
    };
    let last = flags & FL_BODY_LAST != 0;
    if flow == Flow::Continue && !last {
        return true;
    }
    let Some(slot) = sinks.remove(&sid) else { return true };
    let answer = if flow == Flow::Stop {
        // a Stop on the LAST frame follows the LAST rule: no verdict
        // for a freed response tap
        slot.verdict_at_last || !last
    } else {
        slot.sink.finish(flags & FL_BODY_TRUNCATED != 0);
        slot.verdict_at_last
    };
    if answer {
        push_allow_verdict(out, sid);
    }
    true
}

pub(crate) async fn conn<H>(sock: Box<dyn Io>, handler: Arc<H>,
                            agent_id: Arc<String>, max_streams: u32,
                            max_frame: u32, tls: Option<Arc<ServerConfig>>)
where
    H: AgentHandler,
{
    let sock: Box<dyn Io> = match tls {
        Some(cfg) => {
            match TlsAcceptor::from(cfg).accept(sock).await {
                Ok(s) => Box::new(s),
                Err(_) => return,    // TLS handshake failed: drop conn
            }
        }
        None => sock,
    };

    let (mut rd, wr) = tokio::io::split(sock);

    let (wtx, wrx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (stx, mut srx) = oneshot::channel::<()>();
    tokio::spawn(writer(wr, wrx, stx));

    let sem = Arc::new(Semaphore::new(max_streams.max(1) as usize));
    let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
    let mut sinks: Sinks = HashMap::new();
    let max_sinks = max_streams.max(1) as usize;
    // frames produced by one read pass, handed to the writer at once
    let mut out: Vec<u8> = Vec::new();
    // read batch size, not a body or tap bound: frames are bounded by
    // max-frame-size and a sink sees one BODY frame at a time
    let mut buf = BytesMut::with_capacity(64 * 1024);
    // sink (bytes, frames) since the last yield
    let mut since = Instant::now();
    let mut frames = 0usize;

    loop {
        // keep reads large: after split_to the buffer's spare capacity
        // shrinks pass by pass; reserve reclaims the (unshared) block
        if buf.capacity() - buf.len() < 16 * 1024 {
            buf.reserve(64 * 1024);
        }
        // writer death (srx resolves) or read failure ends the conn
        let read = tokio::select! {
            r = rd.read_buf(&mut buf) => r,
            _ = &mut srx => return,
        };
        match read {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }

        // walk complete frames over the buffer front without copying;
        // split_to detaches the consumed prefix (no copy), payloads are
        // borrowed from it, and `buf` keeps only the partial tail
        let mut spans = Vec::new();
        let mut off = 0usize;
        loop {
            match next_frame(&buf[off..], max_frame) {
                Ok(Some(h)) => {
                    let base = off;
                    off += h.total;
                    spans.push((base, h));
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
        if off == 0 {
            continue;
        }
        let chunk = buf.split_to(off);

        let mut discon = false;
        for (base, h) in spans {
            if frames >= SINK_CHECK_FRAMES {
                frames = 0;
                if since.elapsed() >= SINK_BUDGET {
                    if !out.is_empty() {
                        let _ = wtx.send(std::mem::take(&mut out));
                    }
                    tokio::task::yield_now().await;
                    since = Instant::now();
                }
            }
            let payload =
                &chunk[base + h.payload.start..base + h.payload.end];
            match h.typ {
                FT_ENGINE_HELLO => {
                    let mut p = Vec::new();
                    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
                    enc_kv(&mut p, "max-frame-size",
                           &Value::Uint(max_frame as u64));
                    enc_kv(&mut p, "max-streams",
                           &Value::Uint(max_streams as u64));
                    enc_kv(&mut p, "capabilities",
                           &Value::Uint((CAP_BODY | CAP_ASYNC | CAP_VCACHE
                                         | CAP_RESP | CAP_PUSH) as u64));
                    enc_kv(&mut p, "agent-id",
                           &Value::Str(agent_id.as_str().to_string()));
                    encode_frame_into(&mut out, FT_AGENT_HELLO, 0, 0, 0, &p);
                }
                FT_PING => {
                    encode_frame_into(&mut out, FT_PONG, 0, h.sid, h.fid,
                                      payload);
                }
                FT_ABORT => {
                    if sinks.remove(&h.sid).is_none() {
                        streams.lock().unwrap().remove(&h.sid);
                    }
                }
                FT_BODY => {
                    if feed_sink(&mut sinks, &mut out, h.sid, h.flags,
                                 payload)
                    {
                        frames += 1;
                        continue;
                    }
                    let mut map = streams.lock().unwrap();
                    if let Some(slot) = map.get_mut(&h.sid) {
                        slot.body.extend_from_slice(payload);
                        if h.flags & FL_BODY_LAST != 0 {
                            let truncated =
                                h.flags & FL_BODY_TRUNCATED != 0;
                            if let Some(slot) = map.remove(&h.sid) {
                                let _ =
                                    slot.done.send((slot.body, truncated));
                            }
                        }
                    }
                }
                FT_NOTIFY => {
                    if open_sink(&*handler, &mut sinks, max_sinks, h.sid,
                                 h.flags, payload)
                    {
                        frames += 1;
                        continue;
                    }
                    let req = match parse_notify(payload) {
                        Ok((msg, kvs)) => build_request(msg, kvs, h.flags),
                        Err(_) => continue,
                    };
                    if h.flags & FL_NOTIFY_HAS_BODY != 0 {
                        let (tx, rx) = oneshot::channel();
                        streams.lock().unwrap().insert(
                            h.sid,
                            Slot { body: Vec::new(), done: tx },
                        );
                        tokio::spawn(stream_task(
                            handler.clone(), streams.clone(),
                            wtx.clone(), sem.clone(), req, rx, h.sid,
                        ));
                    } else {
                        tokio::spawn(decide_task(
                            handler.clone(), wtx.clone(), sem.clone(),
                            req, h.sid,
                        ));
                    }
                }
                FT_DISCON => {
                    discon = true;
                    break;
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            let _ = wtx.send(std::mem::take(&mut out));
        }
        if discon {
            return;
        }
    }
}

fn build_request(msg: String, kvs: Vec<(String, Value)>,
                 flags: u32) -> Request {
    let mut req = Request {
        msg,
        async_mode: flags & FL_NOTIFY_ASYNC != 0,
        ..Default::default()
    };
    for (k, v) in kvs {
        match k.as_str() {
            "headers" => {
                if let Value::Kvl(pairs) = v {
                    for (hk, hv) in pairs {
                        if let Value::Str(s) = hv {
                            req.headers.entry(hk).or_default().push(s);
                        }
                    }
                }
            }
            "body-truncated" => {
                req.body_truncated = matches!(v, Value::Bool(true));
            }
            _ => {
                req.fields.insert(k, v);
            }
        }
    }
    req
}


