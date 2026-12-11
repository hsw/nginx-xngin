//! `ServerStats` through a real `Server::listen` on a temp socket:
//! the counters and gauges a conn moves, from the accept to the end of
//! its read loop.

#[allow(dead_code)]
#[path = "common/listen.rs"]
mod listen;
#[allow(dead_code)]
#[path = "common/tls.rs"]
mod tls_pair;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use listen::{first_conn, handshake, wait_for, SockPath};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;
use xngin_rs::*;

struct Allow;

#[async_trait]
impl AgentHandler for Allow {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::allow()
    }
}

/// Start `srv` on `path`; returns its stats and the listen task.
async fn start(
    srv: Server<Allow>,
    path: &SockPath,
) -> (Arc<ServerStats>, JoinHandle<std::io::Result<()>>) {
    let stats = srv.stats();
    // listening once a connect succeeds; that probe conn is closed at
    // once and counted like any other
    let (task, probe) = first_conn(srv, path).await;
    drop(probe);
    wait_for("the probe conn counted and closed", || {
        stats.conns_accepted() == 1 && stats.conns_open() == 0
    })
    .await;
    (stats, task)
}

/// Read until the server closes the conn.
async fn wait_closed(c: &mut UnixStream) {
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match c.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("conn not closed");
}

#[tokio::test]
async fn plain_conn_counts_accepted_and_open() {
    let path = SockPath::new("plain");
    let (stats, task) = start(Server::new(Allow), &path).await;

    let mut a = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut a).await;
    let mut b = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut b).await;
    assert_eq!(stats.conns_accepted(), 3);
    assert_eq!(stats.conns_open(), 2);

    drop(a);
    wait_for("one conn closed", || stats.conns_open() == 1).await;
    drop(b);
    wait_for("both conns closed", || stats.conns_open() == 0).await;

    assert_eq!(stats.conns_accepted(), 3);
    assert_eq!(stats.tls_errors(), 0);
    assert_eq!(stats.protocol_errors(), 0);
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(stats.accept_errors(), 0);
    task.abort();
}

#[tokio::test]
async fn failed_tls_handshake_counts_tls_errors() {
    let path = SockPath::new("tls");
    let mut srv = Server::new(Allow);
    let (srv_tls, cli_tls) = tls_pair::pair("stats-tls");
    srv.tls = Some(srv_tls);
    let (stats, task) = start(srv, &path).await;
    // the probe in start() connected and closed: a failed handshake
    wait_for("the probe's tls error", || stats.tls_errors() == 1).await;

    // not TLS at all: the handshake fails and the conn is closed
    let mut c = UnixStream::connect(&path.0).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    wait_closed(&mut c).await;
    wait_for("a second tls error", || stats.tls_errors() == 2).await;
    wait_for("conn no longer open", || stats.conns_open() == 0).await;

    // a peer that never starts its handshake stays open
    let idle = UnixStream::connect(&path.0).await.unwrap();
    wait_for("idle conn open", || stats.conns_open() == 1).await;
    assert_eq!(stats.tls_errors(), 2);
    drop(idle);
    wait_for("idle conn's tls error", || stats.tls_errors() == 3).await;
    wait_for("no conn open", || stats.conns_open() == 0).await;

    // a handshake that succeeds is no error, and its conn is open
    let io = UnixStream::connect(&path.0).await.unwrap();
    let mut ok = tls_pair::connect(cli_tls, io).await;
    handshake(&mut ok).await;
    assert_eq!(stats.tls_errors(), 3);
    assert_eq!(stats.conns_open(), 1);
    drop(ok);
    wait_for("the TLS conn closed", || stats.conns_open() == 0).await;
    assert_eq!(stats.tls_errors(), 3);

    assert_eq!(stats.conns_accepted(), 4);
    assert_eq!(stats.protocol_errors(), 0);
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(stats.accept_errors(), 0);
    task.abort();
}

/// A body-less response tap NOTIFY frame on stream `sid`.
fn tap_notify(sid: u64) -> Vec<u8> {
    let mut p = Vec::new();
    enc_varint(&mut p, "http-response".len() as u64);
    p.extend_from_slice(b"http-response");
    enc_kv(&mut p, "uri", &Value::Str("/tap".into()));
    Frame::new(FT_NOTIFY, FL_NOTIFY_ASYNC, sid, 0, p).marshal()
}

/// A bad frame closes its conn. A tap NOTIFY in the same read before
/// it is dropped with the conn, undispatched and in no tap counter.
#[tokio::test]
async fn bad_frame_counts_protocol_errors_and_closes() {
    let path = SockPath::new("proto");
    let (stats, task) = start(Server::new(Allow), &path).await;

    let mut c = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut c).await;
    // its own read: the hello was answered before it is sent
    // frame-len 1 is below the 6-byte minimum: "bad frame len"
    c.write_all(&[0x01, 0x00]).await.unwrap();
    wait_closed(&mut c).await;
    wait_for("a protocol error", || stats.protocol_errors() == 1).await;
    wait_for("conn no longer open", || stats.conns_open() == 0).await;

    // a frame over max-frame-size closes the conn too
    let mut c = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut c).await;
    let mut big = Vec::new();
    enc_varint(&mut big, DEFAULT_MAX_FRAME as u64 + 1);
    c.write_all(&big).await.unwrap();
    wait_closed(&mut c).await;
    wait_for("a second protocol error", || stats.protocol_errors() == 2).await;
    wait_for("no conn open", || stats.conns_open() == 0).await;

    // a frame of an unknown type is ignored: the conn stays up
    let mut c = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut c).await;
    c.write_all(&Frame::new(0x7f, 0, 1, 0, Vec::new()).marshal())
        .await
        .unwrap();
    handshake(&mut c).await;
    assert_eq!(stats.protocol_errors(), 2);
    assert_eq!(stats.conns_open(), 1);

    // a tap NOTIFY on its own is dispatched and counted
    c.write_all(&tap_notify(1)).await.unwrap();
    wait_for("the tap counted", || stats.taps() == 1).await;
    drop(c);
    wait_for("last conn closed", || stats.conns_open() == 0).await;

    // the same NOTIFY in one read with a bad frame after it: the conn
    // closes before anything of that read is dispatched, so the tap is
    // in none of the tap counters
    let mut c = UnixStream::connect(&path.0).await.unwrap();
    handshake(&mut c).await;
    let mut batch = tap_notify(1);
    batch.extend_from_slice(&[0x01, 0x00]);
    c.write_all(&batch).await.unwrap();
    wait_closed(&mut c).await;
    wait_for("a third protocol error", || stats.protocol_errors() == 3).await;
    wait_for("no conn open after the batch", || stats.conns_open() == 0).await;
    assert_eq!(
        (stats.taps(), stats.taps_skipped(), stats.notify_errors()),
        (1, 0, 0)
    );

    assert_eq!(stats.conns_accepted(), 5);
    assert_eq!(stats.tls_errors(), 0);
    assert_eq!(stats.taps_skipped(), 0);
    assert_eq!(stats.accept_errors(), 0);
    task.abort();
}
