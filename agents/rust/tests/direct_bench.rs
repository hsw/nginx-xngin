//! Direct XNAP throughput probe — drives the wire protocol against a
//! live mini_waf agent with NO nginx in the path. Diagnostic for
//! separating agent-side throughput from engine-mediated throughput
//! (e.g. the macOS loopback TCP delivery coalescing that caps the
//! nginx rust-tcp bench lane: see docs/benchmarks.md).
//! Not a #[test]: run with
//!   cargo test --test direct_bench -- --ignored --nocapture
//! Env: XNAP_ADDR (e.g. "tcp:127.0.0.1:9000" or "unix:/tmp/x.sock"),
//!      XNAP_CONNS (default 8), XNAP_INFLIGHT (default 64),
//!      XNAP_SECS (default 5), XNAP_BODY (default 0: body-less NOTIFYs;
//!      N > 0: a POST NOTIFY with headers and HAS_BODY, then the
//!      N-byte body in BODY frames within the negotiated max-frame-size,
//!      the last one BODY|LAST)

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use xngin_rs::proto::*;

fn notify(sid: u64) -> Vec<u8> {
    let mut p = Vec::new();
    enc_varint(&mut p, "http-request".len() as u64);
    p.extend_from_slice(b"http-request");
    enc_kv(&mut p, "uri", &Value::Str("/x".into()));
    Frame::new(FT_NOTIFY, FL_FIN, sid, 0, p).marshal()
}

/// The most a frame's type, flags, sid and fid add to its payload in
/// `frame-len`, which max-frame-size bounds (both ids up to 10 bytes).
const FRAME_OVERHEAD: usize = 1 + 4 + 10 + 10;

/// A POST stream as the engine sends one with a body: a NOTIFY with
/// headers and HAS_BODY, then the body in BODY frames of at most
/// `chunk` payload bytes, the last one BODY|LAST. Frame ids count up
/// per stream from the NOTIFY's 0 (SPEC §3.4). The payloads are
/// encoded once per conn; a stream writes only the frame headers.
struct BodyStream {
    notify: Vec<u8>,
    body: Vec<u8>,
    chunk: usize,
}

impl BodyStream {
    /// `max_frame`: the conn's negotiated max-frame-size.
    fn new(body: &[u8], max_frame: u32) -> Self {
        assert!(!body.is_empty(), "a body stream needs a body");
        let mut p = Vec::new();
        enc_varint(&mut p, "http-request".len() as u64);
        p.extend_from_slice(b"http-request");
        let s = |v: &str| Value::Str(v.into());
        enc_kv(&mut p, "method", &s("POST"));
        enc_kv(&mut p, "uri", &s("/api/v1/orders?id=12345&page=2"));
        enc_kv(&mut p, "version", &s("1.1"));
        enc_kv(&mut p, "host", &s("shop.example.com"));
        enc_kv(&mut p, "client", &s("192.0.2.10:51234"));
        let headers = [
            ("host", "shop.example.com"),
            ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"),
            ("accept", "application/json, text/plain, */*"),
            ("accept-language", "en-US,en;q=0.5"),
            ("accept-encoding", "gzip, deflate, br"),
            ("content-type", "application/json"),
            ("content-length", body.len().to_string().as_str()),
            ("cookie", "session=0123456789abcdef0123456789abcdef; theme=dark"),
            ("x-request-id", "5f1c2e7a-8d3b-4a6e-9c0f-1b2d3e4f5a6b"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), s(v)))
        .collect();
        enc_kv(&mut p, "headers", &Value::Kvl(headers));
        let chunk = (max_frame as usize).saturating_sub(FRAME_OVERHEAD);
        assert!(
            p.len() <= chunk,
            "max-frame-size {max_frame} is too small for the NOTIFY"
        );
        BodyStream { notify: p, body: body.to_vec(), chunk }
    }

    /// Append the stream's frames for `sid` to `out`.
    fn push(&self, out: &mut Vec<u8>, sid: u64) {
        push_frame(out, FT_NOTIFY, FL_NOTIFY_HAS_BODY, sid, 0, &self.notify);
        let n = self.body.len().div_ceil(self.chunk);
        for (i, part) in self.body.chunks(self.chunk).enumerate() {
            let flags = if i + 1 == n { FL_BODY_LAST | FL_FIN } else { 0 };
            push_frame(out, FT_BODY, flags, sid, i as u64 + 1, part);
        }
    }
}

/// [`Frame::marshal`], from a borrowed payload.
fn push_frame(out: &mut Vec<u8>, typ: u8, flags: u32, sid: u64, fid: u64, payload: &[u8]) {
    let vlen = |v: u64| (u64::BITS - v.leading_zeros()).max(1).div_ceil(7) as usize;
    enc_varint(out, (1 + 4 + vlen(sid) + vlen(fid) + payload.len()) as u64);
    out.push(typ);
    out.extend_from_slice(&flags.to_be_bytes());
    enc_varint(out, sid);
    enc_varint(out, fid);
    out.extend_from_slice(payload);
}

/// The cached frames equal freshly marshalled ones, for any sid width
/// and fids past one varint byte, and a body past max-frame-size is
/// split into frames within it.
#[test]
fn body_stream_frames_match_marshal() {
    let body: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    for (len, max_frame) in [
        (2, DEFAULT_MAX_FRAME),
        (40_000, DEFAULT_MAX_FRAME),
        (40_000, 1024),
        (200_000, 1024),
    ] {
        let bs = BodyStream::new(&body[..len], max_frame);
        for sid in [0, 1, 127, 128, 16_383, 16_384, u64::MAX] {
            let mut got = Vec::new();
            bs.push(&mut got, sid);
            let mut want =
                Frame::new(FT_NOTIFY, FL_NOTIFY_HAS_BODY, sid, 0, bs.notify.clone()).marshal();
            let parts: Vec<&[u8]> = body[..len].chunks(bs.chunk).collect();
            for (i, part) in parts.iter().enumerate() {
                let flags = if i + 1 == parts.len() { FL_BODY_LAST | FL_FIN } else { 0 };
                let fid = i as u64 + 1;
                want.extend(Frame::new(FT_BODY, flags, sid, fid, part.to_vec()).marshal());
            }
            assert_eq!(got, want, "len {len} max {max_frame} sid {sid}");
            // a receiver with this max-frame-size takes every frame
            let frames = feed_max(&mut got, max_frame).unwrap();
            assert!(got.is_empty(), "len {len} max {max_frame} sid {sid}");
            assert_eq!(frames.len(), 1 + parts.len());
            let fids: Vec<u64> = frames.iter().map(|f| f.fid).collect();
            assert_eq!(fids, (0..frames.len() as u64).collect::<Vec<_>>());
        }
    }
}

/// Returns the conn's negotiated max-frame-size: the smaller of ours
/// (what `feed` takes) and the AGENT_HELLO's.
async fn handshake<W: AsyncWriteExt + Unpin, R: AsyncReadExt + Unpin>(
    wr: &mut W, rd: &mut R, buf: &mut Vec<u8>) -> u32 {
    let mut p = Vec::new();
    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
    enc_kv(&mut p, "max-frame-size", &Value::Uint(DEFAULT_MAX_FRAME as u64));
    wr.write_all(&Frame::new(FT_ENGINE_HELLO, 0, 0, 0, p).marshal())
        .await.unwrap();
    let mut tmp = [0u8; 4096];
    loop {
        let n = rd.read(&mut tmp).await.unwrap();
        assert!(n > 0, "the agent closed the conn before its AGENT_HELLO");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(f) = feed(buf).unwrap().into_iter().find(|f| f.typ == FT_AGENT_HELLO) {
            let agent = f.kvs().unwrap().into_iter().find_map(|(k, v)| match v {
                Value::Uint(n) if k == "max-frame-size" => Some(n),
                _ => None,
            });
            return agent.map_or(DEFAULT_MAX_FRAME, |a| a.min(DEFAULT_MAX_FRAME as u64) as u32);
        }
    }
}

// A conn task: writer keeps INFLIGHT notify frames outstanding; reader
// counts verdicts.
async fn run_conn<WH, RH>(mut wr: WH, mut rd: RH, inflight: usize,
                          counter: Arc<AtomicU64>, stop: Duration,
                          body: Arc<Vec<u8>>)
where
    WH: AsyncWriteExt + Unpin + Send + 'static,
    RH: AsyncReadExt + Unpin + Send + 'static,
{
    let mut buf = Vec::new();
    let max_frame = handshake(&mut wr, &mut rd, &mut buf).await;

    // writer: continuously top up `inflight` outstanding notifies,
    // woken by the reader on every verdict batch.
    let outstanding = Arc::new(AtomicU64::new(0));
    let wake = Arc::new(tokio::sync::Notify::new());
    let wout = outstanding.clone();
    let wwake = wake.clone();
    let stream = (!body.is_empty()).then(|| BodyStream::new(&body, max_frame));
    let wtask = tokio::spawn(async move {
        let mut sid = 1u64;
        let mut batch = Vec::new();
        let deadline = Instant::now() + stop;
        loop {
            let need = inflight as u64 - wout.load(Ordering::Relaxed);
            if need == 0 {
                tokio::select! {
                    _ = wwake.notified() => {}
                    _ = tokio::time::sleep_until(deadline.into()) => break,
                }
                continue;
            }
            for _ in 0..need {
                match &stream {
                    Some(bs) => bs.push(&mut batch, sid),
                    None => batch.extend_from_slice(&notify(sid)),
                }
                sid += 2;
            }
            wout.fetch_add(need, Ordering::Relaxed);
            if wr.write_all(&batch).await.is_err() {
                return;
            }
            batch.clear();
        }
    });

    let mut tmp = [0u8; 64 * 1024];
    let reader = async {
        loop {
            match rd.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    let fs = match feed(&mut buf) {
                        Ok(f) => f,
                        Err(_) => break,
                    };
                    for f in fs {
                        if f.typ == FT_VERDICT {
                            counter.fetch_add(1, Ordering::Relaxed);
                            outstanding.fetch_sub(1, Ordering::Relaxed);
                            wake.notify_one();
                        }
                    }
                }
            }
        }
    };
    // conn stays open — bound the run by the deadline + slack
    let _ = tokio::time::timeout(stop + Duration::from_secs(2),
                               reader).await;
    wtask.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn direct_throughput() {
    let addr = std::env::var("XNAP_ADDR").unwrap();
    let conns: usize =
        std::env::var("XNAP_CONNS").unwrap_or("8".into()).parse().unwrap();
    let inflight: usize = std::env::var("XNAP_INFLIGHT")
        .unwrap_or("64".into()).parse().unwrap();
    let secs: u64 =
        std::env::var("XNAP_SECS").unwrap_or("5".into()).parse().unwrap();
    let body_len: usize =
        std::env::var("XNAP_BODY").unwrap_or("0".into()).parse().unwrap();
    // benign JSON-ish filler: no rule of the agent should match it
    let body: Arc<Vec<u8>> = Arc::new(
        b"{\"item\":\"widget\",\"qty\":3,\"note\":\"blue\"}"
            .iter()
            .copied()
            .cycle()
            .take(body_len)
            .collect(),
    );
    let counter = Arc::new(AtomicU64::new(0));

    let mut tasks = Vec::new();
    for _ in 0..conns {
        let c = counter.clone();
        let addr = addr.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            if let Some(a) = addr.strip_prefix("tcp:") {
                let s = TcpStream::connect(a).await.unwrap();
                let _ = s.set_nodelay(true);
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, inflight, c,
                         Duration::from_secs(secs), body).await;
            } else {
                let path = addr.strip_prefix("unix:").unwrap();
                let s = UnixStream::connect(path).await.unwrap();
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, inflight, c,
                         Duration::from_secs(secs), body).await;
            }
        }));
    }
    let t0 = Instant::now();
    for t in tasks {
        let _ = t.await;
    }
    let el = t0.elapsed().as_secs_f64();
    let n = counter.load(Ordering::Relaxed);
    eprintln!("{addr}: {n} verdicts in {el:.1}s = {:.0} rps",
              n as f64 / el);
}
