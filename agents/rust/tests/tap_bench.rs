//! Response-tap throughput probe: drives a running agent with
//! synthetic async tap streams — NOTIFY "http-response" (ASYNC |
//! HAS_BODY, ~1 KB of fields) + BODY frames of a 32 KiB HTML page —
//! with no nginx in the path, and reports streams/s plus the agent's
//! CPU per stream. Ignored by default; run with
//!   cargo test --release --test tap_bench -- --ignored --nocapture
//! Env: XNAP_ADDR ("unix:/path" or "tcp:host:port"), XNAP_PID (agent
//!      pid, for /proc CPU accounting), XNAP_CONNS (default 4),
//!      XNAP_INFLIGHT (streams outstanding per conn, default 64),
//!      XNAP_SECS (default 5), XNAP_PAGE (page bytes, default 32768,
//!      at least 1: a tap with a body needs a LAST frame).
//!
//! Every conn connects and handshakes under one deadline before the
//! warm-up starts; a conn that fails or stalls there fails the run.
//! BODY frames fit the max frame the agent advertises in AGENT_HELLO.
//! After the end each conn must finish its last write and get every
//! batch answered within a second, or the run fails as stalled.
//!
//! The agent is not in this repo: point it at one built on this SDK
//! whose handler returns a body sink. A stream counts as done when the
//! PONG behind it comes back, which for a sink means its BODY frames
//! went through the sink; a buffered agent PONGs before its handlers
//! ran. A tap the agent skipped also counts: check the agent's
//! `ServerStats::taps_skipped` stays 0, or keep XNAP_INFLIGHT below
//! its tap budget (`max_tap_streams`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use xngin_rs::proto::*;

fn env<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn page(n: usize) -> Vec<u8> {
    let mut v = b"<!doctype html><html><head><title>Catalog</title>\
                  </head><body><ul>"
        .to_vec();
    let mut x: u64 = 17;
    let words = [
        "lorem",
        "ipsum",
        "order",
        "price",
        "<b>sale</b>",
        "10.50",
        "item",
        "<a href=\"/p/1\">more</a>",
        "cart",
    ];
    while v.len() < n {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        v.extend_from_slice(b"<li class=\"row\">");
        for _ in 0..8 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            v.extend_from_slice(words[(x >> 60) as usize % words.len()].as_bytes());
            v.push(b' ');
        }
        v.extend_from_slice(b"</li>\n");
    }
    v.truncate(n);
    v
}

fn notify_payload(page_len: usize) -> Vec<u8> {
    let s = |v: &str| Value::Str(v.into());
    let mut p = Vec::new();
    enc_varint(&mut p, "http-response".len() as u64);
    p.extend_from_slice(b"http-response");
    enc_kv(&mut p, "status", &Value::Uint(200));
    enc_kv(&mut p, "http-version", &s("1.1"));
    enc_kv(&mut p, "method", &s("GET"));
    enc_kv(&mut p, "uri", &s("/catalog/items?page=3&sort=price"));
    enc_kv(&mut p, "request-id", &s("5f0c8e2a9b7d4c1e8f3a6b2d0c9e7f41"));
    enc_kv(
        &mut p,
        "src-ip",
        &Value::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
    );
    enc_kv(
        &mut p,
        "headers",
        &Value::Kvl(vec![
            ("server".into(), s("nginx")),
            ("date".into(), s("Tue, 01 Dec 2026 10:00:00 GMT")),
            ("cache-control".into(), s("private, max-age=0")),
            (
                "set-cookie".into(),
                s("sid=0123456789abcdef; Path=/; HttpOnly"),
            ),
            ("content-type".into(), s("text/html; charset=utf-8")),
            ("content-length".into(), s(&page_len.to_string())),
        ]),
    );
    enc_kv(
        &mut p,
        "req-headers",
        &Value::Kvl(vec![
            ("host".into(), s("shop.example.test")),
            (
                "user-agent".into(),
                s("Mozilla/5.0 (compatible; tap-bench/1.0)"),
            ),
            (
                "accept".into(),
                s("text/html,application/xhtml+xml,\
                             application/xml;q=0.9,*/*;q=0.8"),
            ),
            ("accept-language".into(), s("en-US,en;q=0.9")),
            ("accept-encoding".into(), s("gzip, deflate, br, zstd")),
            (
                "cookie".into(),
                s("sid=0123456789abcdef; pref=compact; \
                             cart=3f2a"),
            ),
            ("referer".into(), s("https://shop.example.test/catalog")),
        ]),
    );
    p
}

/// Room the engine leaves for a frame's header when it chunks a body.
const FRAME_HDR_ROOM: u32 = 32;

/// One tap stream: NOTIFY + BODY frames of `chunk` bytes at most (the
/// engine's chunking: the conn's max frame minus [`FRAME_HDR_ROOM`]),
/// the last one BODY_LAST.
fn tap_stream(out: &mut Vec<u8>, sid: u64, notify: &[u8], body: &[u8], chunk: usize) {
    let flags = FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY;
    out.extend(Frame::new(FT_NOTIFY, flags, sid, 0, notify.to_vec()).marshal());
    let n = body.len().div_ceil(chunk);
    for (i, c) in body.chunks(chunk).enumerate() {
        let fl = if i + 1 == n { FL_BODY_LAST } else { 0 };
        out.extend(Frame::new(FT_BODY, fl, sid, i as u64, c.to_vec()).marshal());
    }
}

type Res = Result<(), String>;
type Rd = Box<dyn AsyncRead + Unpin + Send>;
type Wr = Box<dyn AsyncWrite + Unpin + Send>;

/// ENGINE_HELLO, then read up to AGENT_HELLO: the conn's max frame,
/// the smaller of the agent's `max-frame-size` and ours (the default,
/// as the ENGINE_HELLO sends none).
async fn handshake<W: AsyncWriteExt + Unpin, R: AsyncReadExt + Unpin>(
    wr: &mut W,
    rd: &mut R,
    buf: &mut Vec<u8>,
) -> Result<u32, String> {
    let mut p = Vec::new();
    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
    wr.write_all(&Frame::new(FT_ENGINE_HELLO, 0, 0, 0, p).marshal())
        .await
        .map_err(|e| format!("handshake write: {e}"))?;
    let mut tmp = [0u8; 4096];
    loop {
        let n = rd
            .read(&mut tmp)
            .await
            .map_err(|e| format!("handshake read: {e}"))?;
        if n == 0 {
            return Err("agent closed during handshake".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        let fs = feed(buf).map_err(|e| format!("handshake frame: {e:?}"))?;
        if let Some(f) = fs.iter().find(|f| f.typ == FT_AGENT_HELLO) {
            let kvs = f.kvs().map_err(|e| format!("AGENT_HELLO: {e:?}"))?;
            let agent = match kvs.iter().find(|(k, _)| k == "max-frame-size") {
                None => DEFAULT_MAX_FRAME,
                Some((_, Value::Uint(n))) => u32::try_from(*n).unwrap_or(u32::MAX),
                Some((_, v)) => return Err(format!("AGENT_HELLO max-frame-size: {v:?}")),
            };
            return Ok(agent.min(DEFAULT_MAX_FRAME));
        }
    }
}

struct Cfg {
    inflight: u64,
    page: Arc<Vec<u8>>,
    notify: Arc<Vec<u8>>,
    stop: Instant,
}

/// A handshaken conn: its halves, the bytes read past AGENT_HELLO and
/// the BODY chunk size its max frame allows.
struct Ready {
    rd: Rd,
    wr: Wr,
    buf: Vec<u8>,
    chunk: usize,
}

/// Connect to `addr` and handshake; fails when the agent's max frame
/// cannot carry a NOTIFY of `notify_len` bytes.
async fn open(addr: &str, notify_len: usize) -> Result<Ready, String> {
    let (mut rd, mut wr): (Rd, Wr) = if let Some(a) = addr.strip_prefix("tcp:") {
        let s = TcpStream::connect(a)
            .await
            .map_err(|e| format!("connect {a}: {e}"))?;
        let _ = s.set_nodelay(true);
        let (rd, wr) = tokio::io::split(s);
        (Box::new(rd), Box::new(wr))
    } else {
        let path = addr.strip_prefix("unix:").unwrap_or(addr);
        let s = UnixStream::connect(path)
            .await
            .map_err(|e| format!("connect {path}: {e}"))?;
        let (rd, wr) = tokio::io::split(s);
        (Box::new(rd), Box::new(wr))
    };
    let mut buf = Vec::new();
    let max = handshake(&mut wr, &mut rd, &mut buf).await?;
    let chunk = match max.checked_sub(FRAME_HDR_ROOM) {
        Some(c) if c as usize >= notify_len => c as usize,
        _ => {
            return Err(format!(
                "agent max-frame-size {max} cannot carry the {notify_len}-byte NOTIFY"
            ))
        }
    };
    Ok(Ready { rd, wr, buf, chunk })
}

/// How long past `cfg.stop` a conn may take to finish its last write
/// and get every outstanding batch answered.
const GRACE: Duration = Duration::from_secs(1);

/// Drive one ready conn until `cfg.stop`, then wait for the PONG of
/// every batch written. An I/O error, a bad frame, an agent close, or a
/// write or batch still pending [`GRACE`] after the end fails it.
async fn run_conn(conn: Ready, cfg: Arc<Cfg>, done: Arc<AtomicU64>) -> Res {
    let Ready {
        mut rd,
        mut wr,
        mut buf,
        chunk,
    } = conn;
    let outstanding = AtomicU64::new(0);
    // the reader wakes the writer when batches come back
    let wake = tokio::sync::Notify::new();
    // the writer wakes the reader when it wrote its last batch
    let wdone = AtomicBool::new(false);
    let wdone_wake = tokio::sync::Notify::new();

    let writer = async {
        let mut sid = 1u64;
        let mut batch = Vec::new();
        while Instant::now() < cfg.stop {
            let need = cfg.inflight - outstanding.load(Ordering::Relaxed);
            if need == 0 {
                tokio::select! {
                    _ = wake.notified() => {}
                    _ = tokio::time::sleep_until(cfg.stop.into()) => break,
                }
                continue;
            }
            for _ in 0..need {
                tap_stream(&mut batch, sid, &cfg.notify, &cfg.page, chunk);
                sid += 2;
            }
            // response taps get no verdict at LAST: a PING after the
            // batch comes back as a PONG once every frame before it was
            // processed (one read loop per conn, in order); fid = count
            batch.extend(Frame::new(FT_PING, 0, 0, need, b"b".to_vec()).marshal());
            outstanding.fetch_add(need, Ordering::Relaxed);
            wr.write_all(&batch)
                .await
                .map_err(|e| format!("write: {e}"))?;
            batch.clear();
        }
        wdone.store(true, Ordering::Relaxed);
        wdone_wake.notify_one();
        Ok::<_, String>(())
    };

    let mut tmp = vec![0u8; 64 * 1024];
    let reader = async {
        loop {
            if wdone.load(Ordering::Relaxed) && outstanding.load(Ordering::Relaxed) == 0 {
                return Ok::<_, String>(());
            }
            let n = tokio::select! {
                r = rd.read(&mut tmp) => r.map_err(|e| format!("read: {e}"))?,
                _ = wdone_wake.notified() => continue,
            };
            if n == 0 {
                return Err("agent closed the conn".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            let fs = feed(&mut buf).map_err(|e| format!("frame: {e:?}"))?;
            let v: u64 = fs.iter().filter(|f| f.typ == FT_PONG).map(|f| f.fid).sum();
            if v > 0 {
                if Instant::now() < cfg.stop {
                    done.fetch_add(v, Ordering::Relaxed);
                }
                outstanding.fetch_sub(v, Ordering::Relaxed);
                wake.notify_one();
            }
        }
    };

    let end = (cfg.stop + GRACE).into();
    match tokio::time::timeout_at(end, async { tokio::try_join!(writer, reader) }).await {
        Ok(r) => r.map(|_| ()),
        Err(_) => Err(format!(
            "stalled: {} streams unanswered or a write pending {GRACE:?} after the end",
            outstanding.load(Ordering::Relaxed)
        )),
    }
}

/// (utime, stime) of `pid` (all threads), in seconds (USER_HZ = 100)
fn cpu_secs(pid: u32) -> Option<(f64, f64)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // fields after the ")" of comm: state is field 3, utime 14, stime 15
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ut: f64 = f.get(11)?.parse().ok()?;
    let st: f64 = f.get(12)?.parse().ok()?;
    Some((ut / 100.0, st / 100.0))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tap_throughput() {
    let addr = std::env::var("XNAP_ADDR").expect("XNAP_ADDR");
    let pid: Option<u32> = std::env::var("XNAP_PID").ok().and_then(|v| v.parse().ok());
    let conns: usize = env("XNAP_CONNS", 4);
    let secs: u64 = env("XNAP_SECS", 5);
    let plen: usize = env("XNAP_PAGE", 32 * 1024);
    assert!(
        plen > 0,
        "XNAP_PAGE must be at least 1: a tap with a body needs a LAST frame"
    );

    let notify = Arc::new(notify_payload(plen));
    // every conn ready before the clock starts, or the run fails
    let mut opening = Vec::new();
    for _ in 0..conns {
        let addr = addr.clone();
        let notify_len = notify.len();
        opening.push(tokio::spawn(async move { open(&addr, notify_len).await }));
    }
    let ready = tokio::time::timeout(Duration::from_secs(5), async {
        let mut ready = Vec::new();
        for t in opening {
            ready.push(t.await.expect("connect task panicked")?);
        }
        Ok::<_, String>(ready)
    })
    .await
    .unwrap_or_else(|_| Err("connect or handshake timed out".into()))
    .unwrap_or_else(|e| panic!("conn setup failed: {e}"));

    let warm = Duration::from_millis(500);
    let start = Instant::now() + warm;
    let cfg = Arc::new(Cfg {
        inflight: env("XNAP_INFLIGHT", 64),
        page: Arc::new(page(plen)),
        notify,
        stop: start + Duration::from_secs(secs),
    });
    let done = Arc::new(AtomicU64::new(0));

    let tasks: Vec<_> = ready
        .into_iter()
        .map(|r| tokio::spawn(run_conn(r, cfg.clone(), done.clone())))
        .collect();
    // measure after a short warm-up
    tokio::time::sleep_until(start.into()).await;
    let n0 = done.load(Ordering::Relaxed);
    let c0 = pid.and_then(cpu_secs);
    let t0 = Instant::now();
    tokio::time::sleep_until(cfg.stop.into()).await;
    let n = done.load(Ordering::Relaxed) - n0;
    let el = t0.elapsed().as_secs_f64();
    let c1 = pid.and_then(cpu_secs);
    for t in tasks {
        if let Err(e) = t.await.expect("conn task panicked") {
            panic!("conn failed, the run is partial: {e}");
        }
    }
    let rate = n as f64 / el;
    match (c0, c1) {
        (Some(a), Some(b)) => {
            let (u, s) = (b.0 - a.0, b.1 - a.1);
            eprintln!(
                "RESULT streams={n} secs={el:.2} rate={rate:.0}/s \
                 agent_cpu={:.2}s (user {u:.2} sys {s:.2}) \
                 cpu_us_per_stream={:.1} cores={:.2}",
                u + s,
                (u + s) * 1e6 / n.max(1) as f64,
                (u + s) / el
            )
        }
        _ => eprintln!("RESULT streams={n} secs={el:.2} rate={rate:.0}/s"),
    }
}
