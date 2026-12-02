//! Response-tap throughput probe: drives a running agent (e.g. min_waf)
//! with synthetic async tap streams — NOTIFY "http-response" (ASYNC |
//! HAS_BODY, ~1 KB of fields) + BODY frames of a 32 KiB HTML page —
//! with no nginx in the path, and reports streams/s plus the agent's
//! CPU per stream. Not a #[test]: run with
//!   cargo test --release --test tap_bench -- --ignored --nocapture
//! Env: XNAP_ADDR ("unix:/path" or "tcp:host:port"), XNAP_PID (agent
//!      pid, for /proc CPU accounting), XNAP_CONNS (default 4),
//!      XNAP_INFLIGHT (streams outstanding per conn, default 64),
//!      XNAP_SECS (default 5), XNAP_MATCH_EVERY (every Nth stream's
//!      page carries a pattern hit; 0 = never, default 100),
//!      XNAP_PAGE (page bytes, default 32768).
//! The pattern in hit pages is "alpha.lan": give the agent a pattern
//! list containing it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use xngin_rs::proto::*;

fn env<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

fn page(n: usize, hit: bool) -> Vec<u8> {
    let mut v = b"<!doctype html><html><head><title>Catalog</title>\
                  </head><body><ul>"
        .to_vec();
    let mut x: u64 = 17;
    let words = ["lorem", "ipsum", "order", "price", "<b>sale</b>",
                 "10.50", "item", "<a href=\"/p/1\">more</a>", "cart"];
    let mut i = 0;
    while v.len() < n {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        v.extend_from_slice(b"<li class=\"row\">");
        for _ in 0..8 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            v.extend_from_slice(words[(x >> 60) as usize % words.len()]
                                .as_bytes());
            v.push(b' ');
        }
        if hit && i == 300 {
            v.extend_from_slice(b"db1.Alpha.LAN:5432 ");
        }
        v.extend_from_slice(b"</li>\n");
        i += 1;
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
    enc_kv(&mut p, "src-ip",
           &Value::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, 10)));
    enc_kv(&mut p, "headers", &Value::Kvl(vec![
        ("server".into(), s("nginx")),
        ("date".into(), s("Tue, 01 Dec 2026 10:00:00 GMT")),
        ("cache-control".into(), s("private, max-age=0")),
        ("set-cookie".into(), s("sid=0123456789abcdef; Path=/; HttpOnly")),
        ("content-type".into(), s("text/html; charset=utf-8")),
        ("content-length".into(), s(&page_len.to_string())),
    ]));
    enc_kv(&mut p, "req-headers", &Value::Kvl(vec![
        ("host".into(), s("shop.example.test")),
        ("user-agent".into(), s("Mozilla/5.0 (X11; Linux x86_64) \
                                 AppleWebKit/537.36 (KHTML, like Gecko) \
                                 Chrome/130.0 Safari/537.36")),
        ("accept".into(), s("text/html,application/xhtml+xml,\
                             application/xml;q=0.9,*/*;q=0.8")),
        ("accept-language".into(), s("en-US,en;q=0.9")),
        ("accept-encoding".into(), s("gzip, deflate, br, zstd")),
        ("cookie".into(), s("sid=0123456789abcdef; pref=compact; \
                             cart=3f2a")),
        ("referer".into(), s("https://shop.example.test/catalog")),
    ]));
    p
}

/// One tap stream: NOTIFY + BODY frames (engine chunking: max frame
/// minus 32), the last one BODY_LAST.
fn tap_stream(out: &mut Vec<u8>, sid: u64, notify: &[u8], body: &[u8]) {
    encode_frame_into(out, FT_NOTIFY, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY,
                      sid, 0, notify);
    let chunk = DEFAULT_MAX_FRAME as usize - 32;
    let n = body.len().div_ceil(chunk);
    for (i, c) in body.chunks(chunk).enumerate() {
        let fl = if i + 1 == n { FL_BODY_LAST } else { 0 };
        encode_frame_into(out, FT_BODY, fl, sid, i as u64, c);
    }
}

async fn handshake<W: AsyncWriteExt + Unpin, R: AsyncReadExt + Unpin>(
    wr: &mut W, rd: &mut R, buf: &mut Vec<u8>) {
    let mut p = Vec::new();
    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
    wr.write_all(&Frame::new(FT_ENGINE_HELLO, 0, 0, 0, p).marshal())
        .await.unwrap();
    let mut tmp = [0u8; 4096];
    loop {
        let n = rd.read(&mut tmp).await.unwrap();
        assert!(n > 0, "agent closed during handshake");
        buf.extend_from_slice(&tmp[..n]);
        if feed(buf).unwrap().iter().any(|f| f.typ == FT_AGENT_HELLO) {
            return;
        }
    }
}

struct Cfg {
    inflight: u64,
    match_every: u64,
    clean: Arc<Vec<u8>>,
    hit: Arc<Vec<u8>>,
    notify: Arc<Vec<u8>>,
    stop: Instant,
}

async fn run_conn<W, R>(mut wr: W, mut rd: R, cfg: Arc<Cfg>,
                        done: Arc<AtomicU64>)
where
    W: AsyncWriteExt + Unpin + Send + 'static,
    R: AsyncReadExt + Unpin + Send + 'static,
{
    let mut buf = Vec::new();
    handshake(&mut wr, &mut rd, &mut buf).await;

    let outstanding = Arc::new(AtomicU64::new(0));
    let wake = Arc::new(tokio::sync::Notify::new());
    let (wout, wwake, wcfg) = (outstanding.clone(), wake.clone(), cfg.clone());
    let wtask = tokio::spawn(async move {
        let mut sid = 1u64;
        let mut n = 0u64;
        let mut batch = Vec::new();
        while Instant::now() < wcfg.stop {
            let need = wcfg.inflight - wout.load(Ordering::Relaxed);
            if need == 0 {
                tokio::select! {
                    _ = wwake.notified() => {}
                    _ = tokio::time::sleep_until(wcfg.stop.into()) => break,
                }
                continue;
            }
            for _ in 0..need {
                n += 1;
                let hit = wcfg.match_every > 0 && n % wcfg.match_every == 0;
                tap_stream(&mut batch, sid, &wcfg.notify,
                           if hit { &wcfg.hit } else { &wcfg.clean });
                sid += 2;
            }
            // response taps get no verdict at LAST: a PING after the
            // batch comes back as a PONG once every frame before it was
            // processed (one read loop per conn, in order); fid = count
            batch.extend(Frame::new(FT_PING, 0, 0, need, b"b".to_vec())
                .marshal());
            wout.fetch_add(need, Ordering::Relaxed);
            if wr.write_all(&batch).await.is_err() {
                return;
            }
            batch.clear();
        }
    });

    let mut tmp = vec![0u8; 64 * 1024];
    let reader = async {
        loop {
            match rd.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    let Ok(fs) = feed(&mut buf) else { break };
                    let v: u64 = fs.iter().filter(|f| f.typ == FT_PONG)
                        .map(|f| f.fid).sum();
                    if v > 0 {
                        if Instant::now() < cfg.stop {
                            done.fetch_add(v, Ordering::Relaxed);
                        }
                        outstanding.fetch_sub(v, Ordering::Relaxed);
                        wake.notify_one();
                    }
                }
            }
            if Instant::now() >= cfg.stop {
                break;
            }
        }
    };
    let _ = tokio::time::timeout_at(
        (cfg.stop + Duration::from_secs(1)).into(), reader).await;
    wtask.abort();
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
    let pid: Option<u32> = std::env::var("XNAP_PID").ok()
        .and_then(|v| v.parse().ok());
    let conns: usize = env("XNAP_CONNS", 4);
    let secs: u64 = env("XNAP_SECS", 5);
    let plen: usize = env("XNAP_PAGE", 32 * 1024);
    let warm = Duration::from_millis(500);
    let start = Instant::now() + warm;
    let cfg = Arc::new(Cfg {
        inflight: env("XNAP_INFLIGHT", 64),
        match_every: env("XNAP_MATCH_EVERY", 100),
        clean: Arc::new(page(plen, false)),
        hit: Arc::new(page(plen, true)),
        notify: Arc::new(notify_payload(plen)),
        stop: start + Duration::from_secs(secs),
    });
    let done = Arc::new(AtomicU64::new(0));

    let mut tasks = Vec::new();
    for _ in 0..conns {
        let (cfg, done, addr) = (cfg.clone(), done.clone(), addr.clone());
        tasks.push(tokio::spawn(async move {
            if let Some(a) = addr.strip_prefix("tcp:") {
                let s = TcpStream::connect(a).await.unwrap();
                let _ = s.set_nodelay(true);
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, cfg, done).await;
            } else {
                let path = addr.strip_prefix("unix:").unwrap_or(&addr);
                let s = UnixStream::connect(path).await.unwrap();
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, cfg, done).await;
            }
        }));
    }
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
        let _ = t.await;
    }
    let rate = n as f64 / el;
    match (c0, c1) {
        (Some(a), Some(b)) => {
            let (u, s) = (b.0 - a.0, b.1 - a.1);
            eprintln!(
                "RESULT streams={n} secs={el:.2} rate={rate:.0}/s \
                 agent_cpu={:.2}s (user {u:.2} sys {s:.2}) \
                 cpu_us_per_stream={:.1} cores={:.2}",
                u + s, (u + s) * 1e6 / n.max(1) as f64, (u + s) / el)
        }
        _ => eprintln!("RESULT streams={n} secs={el:.2} rate={rate:.0}/s"),
    }
}
