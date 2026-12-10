//! XNAP agent server: listener, handshake, stream demux, verdict writeback.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::proto::*;
use crate::sink::{BodySink, Flow, NotifyView};

/// One NOTIFY stream, as [`AgentHandler::handle`] gets it. A stream
/// with a body that a [`BodySink`] took (see
/// [`AgentHandler::body_sink`]) never becomes a `Request`: its sink
/// decides it instead.
///
/// An `http-response` NOTIFY flagged ASYNC is a response tap (SPEC
/// §4.5.1): the engine copies the body without waiting for the agent.
/// Its stream ends with BODY `LAST` or `LAST|TRUNCATED` (`handle` runs
/// then), with the NOTIFY alone when the response has no body (`handle`
/// runs at once), with `ABORT` (no `handle` call), or with no further
/// frame after the agent's verdict or a conn failure. A verdict is
/// optional and only stops the copy: [`AgentHandler::early_verdict`] or
/// a [`BodySink`] returning [`Flow::Stop`] or [`Flow::Verdict`] can do
/// that; the verdict `handle` returns comes after the copy ended, and
/// the engine ignores it. A tap that finds no tap slot free is skipped;
/// see [`crate::sink`].
#[derive(Debug, Default)]
pub struct Request {
    /// The NOTIFY message name: "http-request", or "http-response"
    /// (response inspection or a tap).
    pub msg: String,
    pub fields: HashMap<String, Value>,
    /// lowercased header name -> values
    pub headers: HashMap<String, Vec<String>>,
    /// The BODY frames, concatenated (empty without HAS_BODY).
    pub body: Vec<u8>,
    /// The engine flagged the NOTIFY ASYNC.
    pub async_mode: bool,
    /// The engine flagged the NOTIFY FULL_BODY: the BODY frames carry
    /// the upstream body from byte 0, not the Range window the client
    /// gets (`status` 206); `content-length` and `body-len` give the
    /// full upstream length (SPEC §4.5.1).
    pub full_body: bool,
    /// The body is not complete: the NOTIFY carried `body-truncated`
    /// (over `xngin_body_max`, or no capture ran at all, so `body` may
    /// be empty; SPEC §4.1), or the last BODY frame was
    /// `LAST|TRUNCATED` (`body` is a prefix: over the cap or, in a
    /// response tap, the copy stopped early, SPEC §4.5.1). An agent with
    /// body rules SHOULD treat it as a deny signal (SPEC §4.2).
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

    /// A bare `allow` (the common tap/monitoring answer), sent with a
    /// pre-encoded payload. The destructure names every field (no `..`):
    /// a new field must be added here or the build breaks, so it can
    /// never be dropped from an allow by this fast path.
    pub(crate) fn is_plain_allow(&self) -> bool {
        let Verdict {
            action,
            status,
            body,
            content_type,
            location,
            set_headers,
            unset_headers,
            req_body,
            res_set_headers,
            res_unset_headers,
            res_body,
            vars,
            cache_ttl,
            body_stream,
            reason,
            score,
        } = self;
        action == "allow"
            && status.is_none()
            && body.is_none()
            && content_type.is_none()
            && location.is_none()
            && set_headers.is_empty()
            && unset_headers.is_empty()
            && req_body.is_none()
            && res_set_headers.is_empty()
            && res_unset_headers.is_empty()
            && res_body.is_none()
            && vars.is_empty()
            && cache_ttl.is_none()
            && !body_stream
            && reason.is_none()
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
    /// carries HAS_BODY, unless a sink took the stream
    /// ([`body_sink`](Self::body_sink)), before the request body
    /// finishes uploading — on the stream's own task, so it cannot
    /// stall the read loop.
    /// Return `Some` to answer immediately and close the stream (the
    /// engine stops sending BODY); `None` keeps accumulating BODY
    /// frames and calls [`handle`](Self::handle) at LAST. `req.body`
    /// is always empty at this point. It also runs for a buffered
    /// response tap with a body, where `Some` stops the engine's copy;
    /// not for a tap that ended (ABORT, a repeated NOTIFY) before the
    /// call. A verdict for a stream that ended meanwhile is still sent;
    /// the engine ignores it. A panic here ends the stream with no
    /// verdict: its BODY frames are dropped and `handle` never runs.
    async fn early_verdict(&self, _req: &Request) -> Option<Verdict> {
        None
    }

    /// Opt-in streaming path for streams with a body. Return a
    /// [`BodySink`] to get the stream's BODY frames as they arrive
    /// instead of a buffered [`handle`](Self::handle) call; `None` (the
    /// default) keeps `handle`. Offered every NOTIFY with HAS_BODY (a
    /// response tap only once it got a tap slot), so check
    /// `view.msg()` and `view.is_async()`: a sink replaces `handle`
    /// and decides a request or held response itself. Called inline on
    /// the connection's read loop: keep it cheap. The rules (slots,
    /// endings, verdicts, panics) are in [`crate::sink`].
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

/// Default AGENT_HELLO `max-streams`: the engine's default, so a conn
/// can keep that many response taps open at once.
pub const DEFAULT_MAX_STREAMS: u32 = 4096;

/// XNAP server. Build it with [`Server::new`], then set its fields.
pub struct Server<H> {
    pub handler: H,
    pub agent_id: String,
    /// Per connection: request streams whose handler calls run at
    /// once (more wait for a slot); advertised as `max-streams`
    /// (default [`DEFAULT_MAX_STREAMS`]). The engine uses the smaller
    /// of this and its own `max_streams`. A stream a sink took holds no
    /// slot (see [`crate::sink`]); the engine's limit bounds those.
    pub max_streams: u32,
    /// Per connection: tap slots for response taps (an `http-response`
    /// NOTIFY flagged ASYNC). `None` (the default) means twice
    /// `max_streams`; `Some(0)` means one, as `max_streams` 0 does.
    /// Taps never take a `max_streams` slot, so they never hold the
    /// slots request inspection waits for.
    ///
    /// The budget counts taps that are buffered or inside
    /// [`early_verdict`](AgentHandler::early_verdict) or
    /// [`handle`](AgentHandler::handle), which can outlast the stream
    /// on the engine's side (it frees a tap once it queues LAST), so it
    /// is wider than the engine's open-stream count. A tap that finds
    /// no slot free is skipped (see [`crate::sink`]) and counted in
    /// [`ServerStats::taps_skipped`]; raise the budget if that count
    /// grows. The engine never replays a tap.
    pub max_tap_streams: Option<u32>,
    pub max_frame: u32,
    /// TLS on the listener (engine connects as the TLS client).
    /// Build via [`crate::tls::server_config`]; with a client CA it
    /// becomes mutual TLS.
    pub tls: Option<Arc<ServerConfig>>,
    stats: Arc<ServerStats>,
}

/// Counters of one [`Server`], summed over its connections. Get it
/// with [`Server::stats`] before [`Server::listen`].
#[derive(Debug, Default)]
pub struct ServerStats {
    taps_skipped: AtomicU64,
    accept_errors: AtomicU64,
}

impl ServerStats {
    /// Response taps skipped because their connection had no tap slot
    /// free (see [`Server::max_tap_streams`]): no handler call, a plain
    /// `allow` that stops the copy, their BODY frames discarded.
    pub fn taps_skipped(&self) -> u64 {
        self.taps_skipped.load(Ordering::Relaxed)
    }

    fn count_skipped_tap(&self) {
        self.taps_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// Accept errors the listener survived (see [`Server::listen`]):
    /// out of descriptors or memory, for one. Each one also delayed the
    /// next accept by 100 ms; a connection aborted or reset before it
    /// was taken is not counted.
    pub fn accept_errors(&self) -> u64 {
        self.accept_errors.load(Ordering::Relaxed)
    }

    fn count_accept_error(&self) {
        self.accept_errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// What a connection needs from its [`Server`], tap budget resolved.
pub(crate) struct ConnCfg {
    agent_id: String,
    max_streams: u32,
    max_tap_streams: u32,
    max_frame: u32,
    tls: Option<Arc<ServerConfig>>,
    stats: Arc<ServerStats>,
}

impl<H: AgentHandler> Server<H> {
    pub fn new(handler: H) -> Self {
        Server {
            handler,
            agent_id: "xngin-rs/1".into(),
            max_streams: DEFAULT_MAX_STREAMS,
            max_tap_streams: None,
            max_frame: DEFAULT_MAX_FRAME,
            tls: None,
            stats: Arc::default(),
        }
    }

    /// The server's counters; a shared handle that stays live after
    /// [`listen`](Self::listen) consumes the server.
    pub fn stats(&self) -> Arc<ServerStats> {
        self.stats.clone()
    }

    pub(crate) fn conn_cfg(&self) -> Arc<ConnCfg> {
        Arc::new(ConnCfg {
            agent_id: self.agent_id.clone(),
            max_streams: self.max_streams,
            max_tap_streams: self
                .max_tap_streams
                .unwrap_or(self.max_streams.saturating_mul(2)),
            max_frame: self.max_frame,
            tls: self.tls.clone(),
            stats: self.stats.clone(),
        })
    }

    /// `addr` = "unix:/path" or "tcp:host:port" / "tcp:port".
    ///
    /// Returns only if it cannot bind (an error from the checks below
    /// included): an error on one accept does not end it (see
    /// [`ServerStats::accept_errors`]).
    ///
    /// A stale socket at a `unix:` path (left by an earlier run: a
    /// connect to it is refused) is removed before binding. A socket a
    /// server still accepts on, or anything else there, a symlink
    /// included, is left alone and `listen` returns an error naming the
    /// path (`AddrInUse` for a live socket). A path starting with NUL
    /// is a Linux abstract address and is bound as is.
    ///
    /// Limits: two servers starting at once on the same stale path can
    /// still race (there is no lock file), so run one instance per
    /// path. On macOS and FreeBSD a live socket whose accept backlog is
    /// full refuses a connect too, and looks stale there; Linux fails
    /// that connect with `EAGAIN`, which counts as in use.
    pub async fn listen(self, addr: &str) -> std::io::Result<()> {
        let cfg = self.conn_cfg();
        let handler = Arc::new(self.handler);

        if let Some(path) = addr.strip_prefix("unix:") {
            // a leading NUL is a Linux abstract address: no file
            if !path.starts_with('\0') {
                remove_stale_socket(path).await?;
            }
            let l = UnixListener::bind(path)?;
            accept_loop(
                || async { Ok(Box::new(l.accept().await?.0) as Box<dyn Io>) },
                handler,
                cfg,
            )
            .await
        } else {
            let a = addr.strip_prefix("tcp:").unwrap_or(addr);
            let a = if a.contains(':') { a.to_string() }
                    else { format!("0.0.0.0:{a}") };
            let l = TcpListener::bind(&a).await?;
            accept_loop(
                || async {
                    let (sock, _) = l.accept().await?;
                    let _ = sock.set_nodelay(true);
                    Ok(Box::new(sock) as Box<dyn Io>)
                },
                handler,
                cfg,
            )
            .await
        }
    }
}

/// Clear `path` for a bind. Nothing there: fine. A socket that refuses
/// a connect is stale and removed; one that accepts it belongs to a
/// running server and is refused, as is anything but a socket.
/// `symlink_metadata` does not follow a symlink, so a link to a socket
/// is refused too.
async fn remove_stale_socket(path: &str) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::FileTypeExt;

    let with_path = |e: Error| Error::new(e.kind(), format!("unix:{path}: {e}"));
    let probed = match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => m,
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("unix:{path}: exists and is not a socket"),
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(with_path(e)),
    };
    // non-blocking: a server whose backlog is full fails the connect
    // (EAGAIN) rather than stall it, and is refused all the same
    match tokio::net::UnixStream::connect(path).await {
        Ok(_) => Err(Error::new(
            ErrorKind::AddrInUse,
            format!("unix:{path}: in use by a running server"),
        )),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            still_the_socket(path, &probed)?;
            std::fs::remove_file(path).map_err(with_path)
        }
        Err(e) => Err(with_path(e)),
    }
}

/// `path` is still the socket `probed` described: the one that refused
/// the connect. A file or socket put in its place since (a new server's)
/// gets `AlreadyExists`, so it is not removed.
pub(crate) fn still_the_socket(path: &str, probed: &std::fs::Metadata) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let m = std::fs::symlink_metadata(path)
        .map_err(|e| Error::new(e.kind(), format!("unix:{path}: {e}")))?;
    if m.file_type().is_socket() && (m.dev(), m.ino()) == (probed.dev(), probed.ino()) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::AlreadyExists,
            format!("unix:{path}: replaced while it was checked"),
        ))
    }
}

/// Body accumulator for a stream awaiting LAST. The Request itself is
/// owned by the stream task, so nothing here is held across an await
/// and no per-stream lock can stall the read loop.
pub(crate) struct Slot {
    body: Vec<u8>,
    done: oneshot::Sender<Body>,
    /// A buffered tap's slot. Kept here, not in the task, so that an
    /// ABORT or a repeated NOTIFY frees it at once; the task takes it
    /// for its `early_verdict` call (see [`stream_task`]), and gets it
    /// at LAST to hold through `handle`.
    tap: Option<OwnedSemaphorePermit>,
}

/// What a stream task gets at LAST.
struct Body {
    data: Vec<u8>,
    truncated: bool,
    tap: Option<OwnedSemaphorePermit>,
}

pub(crate) type Streams = Arc<Mutex<HashMap<u64, Slot>>>;

/// Ends every stream still awaiting LAST once the conn stops reading,
/// on every return path. Each stream task holds a clone of the map, so
/// the map and its `done` senders would outlive the conn, and the
/// tasks (with the writer's queue) would wait forever. Dropping the
/// senders, outside the lock, wakes each task with an error to exit,
/// and frees the tap slot a buffered tap's Slot holds. A task inside
/// `early_verdict` holds its tap slot itself: it finds its Slot gone
/// when it would put the slot back, and exits.
struct EndStreams(Streams);

impl Drop for EndStreams {
    fn drop(&mut self) {
        let open = match self.0.lock() {
            Ok(mut m) => std::mem::take(&mut *m),
            Err(e) => std::mem::take(&mut *e.into_inner()),
        };
        drop(open);
    }
}

/// How long the accept loop waits after an accept error that is not
/// one connection's own. Out of descriptors (`EMFILE`, `ENFILE`) or
/// memory, every accept fails until something is freed, so retrying at
/// once would spin.
pub(crate) const ACCEPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);

/// The loop behind [`Server::listen`]: a task for each conn `accept`
/// yields, until the task running it is dropped. An accept error does
/// not end it, as that would end the agent. A connection's own error
/// (aborted or reset before it was taken) is skipped; any other is
/// counted ([`ServerStats::accept_errors`]), the first of a run is
/// written to stderr, and the loop waits [`ACCEPT_PAUSE`] before the
/// next accept.
pub(crate) async fn accept_loop<H, F, Fut>(
    mut accept: F,
    handler: Arc<H>,
    cfg: Arc<ConnCfg>,
) -> std::io::Result<()>
where
    H: AgentHandler,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Box<dyn Io>>>,
{
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    use std::io::Write as _;

    let mut failing = false;
    loop {
        match accept().await {
            Ok(sock) => {
                failing = false;
                tokio::spawn(conn(sock, handler.clone(), cfg.clone()));
            }
            Err(e) if matches!(e.kind(), ConnectionAborted | ConnectionReset | Interrupted) => {}
            Err(e) => {
                cfg.stats.count_accept_error();
                if !failing {
                    failing = true;
                    // not eprintln!: it panics if stderr is gone
                    let _ = writeln!(
                        std::io::stderr(),
                        "xngin: accept: {e}; retrying every {} ms",
                        ACCEPT_PAUSE.as_millis()
                    );
                }
                // on the blocking pool, not tokio::time: a runtime built
                // without enable_time() has no timer, and its sleep panics
                let _ = tokio::task::spawn_blocking(|| std::thread::sleep(ACCEPT_PAUSE)).await;
            }
        }
    }
}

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
    let mut out = Vec::with_capacity(64 * 1024);
    while let Some(first) = rx.recv().await {
        out.extend_from_slice(&first);
        while let Ok(next) = rx.try_recv() {
            out.extend_from_slice(&next);
        }
        if wr.write_all(&out).await.is_err()
            || wr.flush().await.is_err()
        {
            let _ = stop.send(());
            return;
        }
        out.clear();
    }
}

/// Append `v` for `sid` to `out`: a bare allow from its pre-encoded
/// payload, anything else marshalled.
fn push_verdict(out: &mut Vec<u8>, sid: u64, v: &Verdict) {
    if v.is_plain_allow() {
        push_allow_verdict(out, sid);
    } else {
        encode_frame_into(out, FT_VERDICT, FL_FIN, sid, 0, &v.marshal());
    }
}

/// Append an agent ABORT for `sid` to `out`: the engine fails the
/// stream as `xngin_fail` says.
fn push_abort(out: &mut Vec<u8>, sid: u64) {
    encode_frame_into(out, FT_ABORT, 0, sid, 0, &[]);
}

fn send_verdict(wtx: &mpsc::UnboundedSender<Vec<u8>>, sid: u64,
                v: Verdict) {
    let mut out = Vec::new();
    push_verdict(&mut out, sid, &v);
    let _ = wtx.send(out);
}

/// The request slot for one handler call: waited for on a request
/// stream (`sem` set), so one slow handler stalls only itself; none
/// for a tap, which holds its own tap slot.
async fn request_slot(sem: Option<&Semaphore>) -> Option<SemaphorePermit<'_>> {
    match sem {
        Some(s) => Some(
            s.acquire()
                .await
                .expect("the request semaphore is never closed"),
        ),
        None => None,
    }
}

/// Headers-only stream: run `handle` on its own task. `sem` is the
/// request semaphore of a request stream; a tap brings its `tap` slot.
async fn decide_task<H>(
    handler: Arc<H>,
    wtx: mpsc::UnboundedSender<Vec<u8>>,
    sem: Option<Arc<Semaphore>>,
    tap: Option<OwnedSemaphorePermit>,
    req: Request,
    sid: u64,
) where
    H: AgentHandler,
{
    let v = {
        let _slot = request_slot(sem.as_deref()).await;
        handler.handle(&req).await
    };
    // free the slot before the verdict goes out: whoever reads the
    // verdict finds it free
    drop(tap);
    send_verdict(&wtx, sid, v);
}

/// End a body-carrying stream's Slot from its task. Closing the
/// receiver marks the Slot as this task's: a stream that replaced it
/// on the sid has an open one.
fn remove_own_slot(streams: &Streams, sid: u64, rx: &mut oneshot::Receiver<Body>) {
    rx.close();
    let Ok(mut map) = streams.lock() else { return };
    if map.get(&sid).is_some_and(|s| s.done.is_closed()) {
        map.remove(&sid);
    }
}

/// Held through `early_verdict`: if the call panics, the task's Slot
/// goes with it, so the read loop stops buffering a body no task will
/// read, and a tap's body is not buffered past its freed slot.
struct UnwindSlot<'a> {
    streams: &'a Streams,
    sid: u64,
    rx: &'a mut oneshot::Receiver<Body>,
}

impl Drop for UnwindSlot<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            remove_own_slot(self.streams, self.sid, self.rx);
        }
    }
}

/// Body-carrying stream: the task owns the Request; the body arrives
/// through the oneshot at LAST. `early_verdict` may answer first.
///
/// A tap (`sem` None) holds its tap slot through `early_verdict`: the
/// task takes it out of the stream's Slot for the call, so an ABORT
/// during the call cannot free it, and puts it back after. A tap that
/// ended before the call gets none. The read loop takes a Slot out of
/// the map only to send its body at LAST or to drop it, so with the
/// map locked and `rx` still empty the Slot at `sid` is this stream's.
async fn stream_task<H>(
    handler: Arc<H>,
    streams: Streams,
    wtx: mpsc::UnboundedSender<Vec<u8>>,
    sem: Option<Arc<Semaphore>>,
    mut req: Request,
    mut rx: oneshot::Receiver<Body>,
    sid: u64,
) where
    H: AgentHandler,
{
    let mut tap = None;
    // the body, when LAST came before the task took it from `rx`
    let mut last = None;
    if sem.is_none() {
        let mut map = streams.lock().unwrap();
        match rx.try_recv() {
            Err(TryRecvError::Empty) => tap = map.get_mut(&sid).and_then(|s| s.tap.take()),
            // the body carries the slot
            Ok(b) => last = Some(b),
            // an ABORT or a repeated NOTIFY ended it, freeing the slot
            Err(TryRecvError::Closed) => return,
        }
    }
    let early = {
        let _slot = request_slot(sem.as_deref()).await;
        // dropped before `tap`: on a panic the body buffer goes first
        let _unwind = UnwindSlot {
            streams: &streams,
            sid,
            rx: &mut rx,
        };
        handler.early_verdict(&req).await
    };
    if let Some(v) = early {
        // end this stream, then free a tap's slot, before the verdict
        // goes out: the Slot and any body that came during the call go
        // first, so the read loop never buffers past a freed slot
        remove_own_slot(&streams, sid, &mut rx);
        drop(rx);
        drop((tap, last));
        send_verdict(&wtx, sid, v);
        return;
    }
    if let Some(slot) = tap {
        // back into the Slot, where an ABORT frees it at once, or along
        // with the body that came during the call
        let mut map = streams.lock().unwrap();
        match rx.try_recv() {
            Err(TryRecvError::Empty) => {
                if let Some(s) = map.get_mut(&sid) {
                    s.tap = Some(slot);
                }
            }
            Ok(mut b) => {
                b.tap = Some(slot);
                last = Some(b);
            }
            Err(TryRecvError::Closed) => return,
        }
    }
    let b = match last {
        Some(b) => b,
        None => match rx.await {
            Ok(b) => b,
            // an ABORT or a repeated NOTIFY removed the Slot, freeing a
            // tap's slot with it
            Err(_) => return,
        },
    };
    req.body = b.data;
    req.body_truncated |= b.truncated;
    let v = {
        let _slot = request_slot(sem.as_deref()).await;
        handler.handle(&req).await
    };
    drop(b.tap);
    send_verdict(&wtx, sid, v);
}

/// What kind of stream a sink serves; it decides what the stream's end
/// sends (see [`sink_answer`]).
enum SinkKind {
    /// A response tap, holding its tap slot until the sink ends: no
    /// verdict is due; one before `LAST` only stops the engine's copy.
    Tap { _slot: OwnedSemaphorePermit },
    /// A blocking request or held response: the engine waits for the
    /// verdict; a sink that fails ends it with ABORT.
    Blocking,
    /// An async request step: a verdict releases the stream early and is
    /// logged; a sink that fails sends an allow with reason
    /// [`SINK_FAILED`], so the log tells it from a clean scan.
    AsyncStep,
}

/// The `reason` of the allow that ends an async step whose sink failed:
/// it shows in `$xngin_reason`.
const SINK_FAILED: &str = "sink-failed";

/// An open body sink; sinks are owned by the read loop alone (no lock).
struct OpenSink {
    sink: Box<dyn BodySink>,
    kind: SinkKind,
    /// the NOTIFY carried `body-truncated`
    notify_truncated: bool,
}

/// A conn's open sinks. When the conn ends, each is dropped on its own
/// (see [`end_sink`]): a `Drop` that panics leaves the others to drop.
#[derive(Default)]
struct Sinks(HashMap<u64, OpenSink>);

impl Drop for Sinks {
    fn drop(&mut self) {
        for (_, sink) in self.0.drain() {
            end_sink(sink);
        }
    }
}

/// A response tap: an `http-response` NOTIFY flagged ASYNC (SPEC
/// §4.5.1). Only the msg name is read; the rest is parsed later.
fn is_tap(flags: u32, payload: &[u8]) -> bool {
    flags & FL_NOTIFY_ASYNC != 0
        && Reader::new(payload).take_len().ok() == Some(MSG_HTTP_RESPONSE.as_bytes())
}

/// Run sink code, catching a panic (None) so that it ends only its own
/// stream: the caller drops the sink.
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(AssertUnwindSafe(f)).ok()
}

/// Drop an ended sink that sends nothing, freeing its tap slot; a
/// panicking `Drop` is caught too.
fn end_sink(sink: OpenSink) {
    let _ = guarded(move || drop(sink));
}

/// End whatever `sid` had (ABORT, or a NOTIFY reusing the sid): an open
/// sink is dropped, a buffered stream's task wakes to nothing. A tap
/// slot either held is free when this returns. Sends nothing.
fn end_stream(sinks: &mut Sinks, streams: &Streams, sid: u64) {
    if let Some(old) = sinks.0.remove(&sid) {
        end_sink(old);
    }
    streams.lock().unwrap().remove(&sid);
}

/// How a sink stream ended, for the one frame its end sends.
enum Outcome {
    /// `Stop`, or `finish` returned `None`
    Allow,
    Verdict(Box<Verdict>),
    /// a panic in the sink's code, its `Drop` included
    Failed,
}

/// The one frame that ends a sink stream before its `LAST` (a tap) or
/// at any point (a blocking stream or an async step); the rules are
/// the [`crate::sink`] tables. A sink cannot send the BODY frames a
/// `body_stream` verdict announces: on a blocking stream, which would
/// wait for them, it fails; an async step's verdict goes out without
/// the flag, as the engine reads none there.
fn sink_answer(out: &mut Vec<u8>, sid: u64, kind: &SinkKind, o: Outcome) {
    match (kind, o) {
        // its fields ignored: the allow only stops the copy
        (SinkKind::Tap { .. }, _) | (_, Outcome::Allow) => push_allow_verdict(out, sid),
        (SinkKind::Blocking, Outcome::Verdict(v)) if !v.body_stream => {
            push_verdict(out, sid, &v)
        }
        (SinkKind::Blocking, _) => push_abort(out, sid),
        (SinkKind::AsyncStep, Outcome::Verdict(mut v)) => {
            v.body_stream = false;
            push_verdict(out, sid, &v)
        }
        (SinkKind::AsyncStep, Outcome::Failed) => {
            let v = Verdict {
                reason: Some(SINK_FAILED.into()),
                ..Verdict::allow()
            };
            push_verdict(out, sid, &v)
        }
    }
}

/// Feed one BODY frame to the sink of `sid`; false when the sid has no
/// sink. The sink ends at LAST, at [`Flow::Stop`] or [`Flow::Verdict`]
/// or on a panic; it is dropped before anything is sent.
///
/// A tap gets [`sink_answer`]'s frame only before LAST (none after:
/// the engine freed the tap once it queued LAST); a blocking or
/// async-step stream gets it on the LAST frame too.
fn feed_sink(sinks: &mut Sinks, out: &mut Vec<u8>, sid: u64, flags: u32, payload: &[u8]) -> bool {
    let Entry::Occupied(mut e) = sinks.0.entry(sid) else {
        return false;
    };
    let last = flags & FL_BODY_LAST != 0;
    // an empty frame (e.g. a bare LAST|TRUNCATED) is no chunk
    let flow = if payload.is_empty() {
        Some(Flow::Continue)
    } else {
        guarded(|| e.get_mut().sink.chunk(payload))
    };
    if matches!(flow, Some(Flow::Continue)) && !last {
        return true;
    }
    let OpenSink {
        sink,
        kind,
        notify_truncated,
    } = e.remove();
    let outcome = match flow {
        Some(Flow::Continue) => {
            let truncated = notify_truncated || flags & FL_BODY_TRUNCATED != 0;
            // `finish` owns the sink: a panicking `Drop` is its panic
            match guarded(move || sink.finish(truncated)) {
                Some(Some(v)) => Outcome::Verdict(Box::new(v)),
                Some(None) => Outcome::Allow,
                None => Outcome::Failed,
            }
        }
        // Stop, a verdict or a panic: the sink is dropped before
        // anything is sent, and a panicking `Drop` fails the stream
        flow => match (guarded(move || drop(sink)), flow) {
            (None, _) | (_, None) => Outcome::Failed,
            (Some(()), Some(Flow::Verdict(v))) => Outcome::Verdict(v),
            (Some(()), Some(_)) => Outcome::Allow,
        },
    };
    if !(last && matches!(kind, SinkKind::Tap { .. })) {
        sink_answer(out, sid, &kind, outcome);
    }
    true
}

/// Read batch size of a connection, not a body or tap bound: frames are
/// bounded by max-frame-size and a sink sees one BODY frame at a time.
const READ_CHUNK: usize = 64 * 1024;
/// Spare read capacity below which the buffer grows by [`READ_CHUNK`].
const READ_LOW_WATER: usize = 16 * 1024;

/// What [`admit`] left for the read loop to do with a NOTIFY.
enum Admit {
    /// Nothing: a skipped tap, a sink, or a `body_sink` panic.
    Done,
    /// The buffered path; a tap brings its slot.
    Buffered(Option<OwnedSemaphorePermit>),
}

/// The NOTIFY's `body-truncated`, read as [`build_request`] does: the
/// last one counts, and only a `true` BOOL sets it.
fn notify_says_truncated(view: &NotifyView) -> bool {
    view.fields()
        .filter(|(k, _)| *k == b"body-truncated")
        .last()
        .is_some_and(|(_, v)| matches!(v, ValueRef::Bool(true)))
}

/// Admit a NOTIFY (`notify` = its payload). A response tap takes a tap
/// slot now, never waiting (the read loop must not block), or is
/// skipped: a plain allow stops the engine's copy, and its BODY frames
/// find no stream. Any stream with a body is then offered a sink; only
/// a tap's holds a slot, as sink code runs on the read loop and never
/// waits for one. A `body_sink` panic ends the stream as a failed sink
/// does ([`sink_answer`]).
fn admit<H: AgentHandler>(
    handler: &H,
    tap_sem: &Arc<Semaphore>,
    stats: &ServerStats,
    sinks: &mut Sinks,
    out: &mut Vec<u8>,
    h: &FrameHdr,
    notify: Bytes,
) -> Admit {
    let tap = if is_tap(h.flags, &notify) {
        let Ok(permit) = tap_sem.clone().try_acquire_owned() else {
            stats.count_skipped_tap();
            push_allow_verdict(out, h.sid);
            return Admit::Done;
        };
        Some(permit)
    } else {
        None
    };
    if h.flags & FL_NOTIFY_HAS_BODY == 0 {
        return Admit::Buffered(tap);
    }
    // a malformed NOTIFY goes on to the buffered path, which drops it
    let Ok(view) = NotifyView::shared(notify, h.flags) else {
        return Admit::Buffered(tap);
    };
    let sink = match guarded(|| handler.body_sink(&view)) {
        Some(Some(sink)) => Some(sink),
        // declined: the buffered path
        Some(None) => return Admit::Buffered(tap),
        // panicked: the stream ends
        None => None,
    };
    let kind = match tap {
        Some(_slot) => SinkKind::Tap { _slot },
        None if view.is_async() => SinkKind::AsyncStep,
        None => SinkKind::Blocking,
    };
    match sink {
        Some(sink) => {
            let open = OpenSink {
                sink,
                kind,
                notify_truncated: notify_says_truncated(&view),
            };
            sinks.0.insert(h.sid, open);
        }
        // a tap's slot is freed with `kind`
        None => sink_answer(out, h.sid, &kind, Outcome::Failed),
    }
    Admit::Done
}

pub(crate) async fn conn<H>(sock: Box<dyn Io>, handler: Arc<H>, cfg: Arc<ConnCfg>)
where
    H: AgentHandler,
{
    let tap_sem = Arc::new(Semaphore::new(cfg.max_tap_streams.max(1) as usize));
    conn_with_streams(sock, handler, cfg, Streams::default(), tap_sem).await
}

/// [`conn`] over a given map of buffered streams and tap slots, so a
/// test can look at what the read loop holds.
pub(crate) async fn conn_with_streams<H>(
    sock: Box<dyn Io>,
    handler: Arc<H>,
    cfg: Arc<ConnCfg>,
    streams: Streams,
    tap_sem: Arc<Semaphore>,
) where
    H: AgentHandler,
{
    // declared first, so it drops last, after `sinks`: every return
    // path ends the buffered streams too
    let _end_streams = EndStreams(streams.clone());
    let sock: Box<dyn Io> = match cfg.tls.clone() {
        Some(tls) => {
            match TlsAcceptor::from(tls).accept(sock).await {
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

    // request streams and response taps have separate slots, so taps
    // never hold the slots request inspection waits for
    let sem = Arc::new(Semaphore::new(cfg.max_streams.max(1) as usize));
    let mut sinks = Sinks::default();
    // frames produced by one read pass, handed to the writer at once
    let mut out: Vec<u8> = Vec::new();
    let mut buf = BytesMut::with_capacity(READ_CHUNK);

    loop {
        // keep reads large: after split_to the buffer's spare capacity
        // shrinks pass by pass; reserve reclaims the (unshared) block
        if buf.capacity() - buf.len() < READ_LOW_WATER {
            buf.reserve(READ_CHUNK);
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
            match next_frame(&buf[off..], cfg.max_frame) {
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
        // frozen, so a NotifyView can share it without a copy
        let chunk = buf.split_to(off).freeze();

        let mut discon = false;
        for (base, h) in spans {
            let range = base + h.payload.start..base + h.payload.end;
            let payload = &chunk[range.clone()];
            match h.typ {
                FT_ENGINE_HELLO => {
                    let mut p = Vec::new();
                    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
                    enc_kv(&mut p, "max-frame-size", &Value::Uint(cfg.max_frame as u64));
                    enc_kv(&mut p, "max-streams", &Value::Uint(cfg.max_streams as u64));
                    enc_kv(
                        &mut p,
                        "capabilities",
                        &Value::Uint(
                            (CAP_BODY | CAP_ASYNC | CAP_VCACHE | CAP_RESP | CAP_PUSH) as u64,
                        ),
                    );
                    enc_kv(&mut p, "agent-id", &Value::Str(cfg.agent_id.clone()));
                    encode_frame_into(&mut out, FT_AGENT_HELLO, 0, 0, 0, &p);
                }
                FT_PING => {
                    encode_frame_into(&mut out, FT_PONG, 0, h.sid, h.fid, payload);
                }
                FT_ABORT => end_stream(&mut sinks, &streams, h.sid),
                FT_BODY => {
                    if feed_sink(&mut sinks, &mut out, h.sid, h.flags, payload) {
                        continue;
                    }
                    let mut map = streams.lock().unwrap();
                    if let Some(slot) = map.get_mut(&h.sid) {
                        slot.body.extend_from_slice(payload);
                        if h.flags & FL_BODY_LAST != 0 {
                            let truncated =
                                h.flags & FL_BODY_TRUNCATED != 0;
                            if let Some(slot) = map.remove(&h.sid) {
                                let _ = slot.done.send(Body {
                                    data: slot.body,
                                    truncated,
                                    tap: slot.tap,
                                });
                            }
                        }
                    }
                }
                FT_NOTIFY => {
                    // a repeated NOTIFY replaces what the sid had, and
                    // its tap slot is free before this one takes one
                    end_stream(&mut sinks, &streams, h.sid);
                    let tap = match admit(
                        &*handler,
                        &tap_sem,
                        &cfg.stats,
                        &mut sinks,
                        &mut out,
                        &h,
                        chunk.slice(range),
                    ) {
                        Admit::Done => continue,
                        Admit::Buffered(tap) => tap,
                    };
                    let req = match parse_notify(payload) {
                        Ok((msg, kvs)) => build_request(msg, kvs, h.flags),
                        Err(_) => continue,
                    };
                    // a request stream waits for a request slot per
                    // handler call; a tap holds its tap slot instead
                    let req_sem = tap.is_none().then(|| sem.clone());
                    if h.flags & FL_NOTIFY_HAS_BODY != 0 {
                        let (tx, rx) = oneshot::channel();
                        streams.lock().unwrap().insert(
                            h.sid,
                            Slot {
                                body: Vec::new(),
                                done: tx,
                                tap,
                            },
                        );
                        tokio::spawn(stream_task(
                            handler.clone(),
                            streams.clone(),
                            wtx.clone(),
                            req_sem,
                            req,
                            rx,
                            h.sid,
                        ));
                    } else {
                        tokio::spawn(decide_task(
                            handler.clone(),
                            wtx.clone(),
                            req_sem,
                            tap,
                            req,
                            h.sid,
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
        full_body: flags & FL_NOTIFY_FULL_BODY != 0,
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
            // keep in step with `notify_says_truncated`, which reads
            // the same rule off a sink's NOTIFY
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


