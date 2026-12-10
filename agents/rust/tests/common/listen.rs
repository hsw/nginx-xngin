//! `Server::listen` tests on a temp unix socket: the socket path, the
//! first conn that gets through, the XNAP handshake and a poll.
//! Included as `#[path = "common/listen.rs"] mod listen;`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;
use xngin_rs::*;

/// A socket path of its own for each test, removed on drop.
pub struct SockPath(pub PathBuf);

impl SockPath {
    pub fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("xngin-test-{}-{name}.sock", std::process::id()));
        let _ = std::fs::remove_file(&p);
        SockPath(p)
    }

    /// The path as a `Server::listen` address.
    pub fn arg(&self) -> String {
        format!("unix:{}", self.0.display())
    }
}

impl Drop for SockPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `srv` listening on `path`, and the first conn that got through
/// (counted like any other).
pub async fn first_conn<H: AgentHandler>(
    srv: Server<H>,
    path: &SockPath,
) -> (JoinHandle<std::io::Result<()>>, UnixStream) {
    let arg = path.arg();
    let task = tokio::spawn(async move { srv.listen(&arg).await });
    let t = Instant::now();
    loop {
        match UnixStream::connect(&path.0).await {
            Ok(c) => return (task, c),
            Err(e) => {
                assert!(!task.is_finished(), "listen ended: {e}");
                assert!(t.elapsed() < Duration::from_secs(5), "not listening: {e}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
}

/// Poll `cond` until it holds; fails after 5 s.
pub async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < Duration::from_secs(5), "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// ENGINE_HELLO, then wait for AGENT_HELLO.
pub async fn handshake(c: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let mut hello = Vec::new();
    enc_kv(&mut hello, "version", &Value::Uint(VERSION as u64));
    c.write_all(&Frame::new(FT_ENGINE_HELLO, 0, 0, 0, hello).marshal())
        .await
        .unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            assert!(c.read_buf(&mut buf).await.unwrap() > 0, "conn closed");
            if feed(&mut buf)
                .unwrap()
                .iter()
                .any(|f| f.typ == FT_AGENT_HELLO)
            {
                return;
            }
        }
    })
    .await
    .expect("no AGENT_HELLO");
}
