//! `Server::listen` out of file descriptors: an accept that fails with
//! `EMFILE` must not end it. Its own test binary, so its own process:
//! it lowers `RLIMIT_NOFILE` and uses up every descriptor, which no
//! other test may share.

use std::fs::File;
use std::io::ErrorKind;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use xngin_rs::*;

struct Allow;

#[async_trait]
impl AgentHandler for Allow {
    async fn handle(&self, _req: &Request) -> Verdict {
        Verdict::allow()
    }
}

/// Where the server listens, and a way to connect to it.
#[derive(Clone)]
enum Addr {
    Unix(String),
    Tcp(String),
}

impl Addr {
    fn listen_arg(&self) -> String {
        match self {
            Addr::Unix(p) => format!("unix:{p}"),
            Addr::Tcp(a) => format!("tcp:{a}"),
        }
    }

    async fn connect(&self) -> std::io::Result<Box<dyn Io>> {
        Ok(match self {
            Addr::Unix(p) => Box::new(tokio::net::UnixStream::connect(p).await?),
            Addr::Tcp(a) => Box::new(tokio::net::TcpStream::connect(a).await?),
        })
    }
}

/// ENGINE_HELLO, then wait for AGENT_HELLO.
async fn handshake(c: &mut Box<dyn Io>) {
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

/// Open /dev/null until the process is out of descriptors, then close
/// `spare` of them again.
fn use_up_fds(spare: usize) -> Vec<File> {
    let mut held = Vec::new();
    loop {
        match File::open("/dev/null") {
            Ok(f) => held.push(f),
            Err(e) if e.raw_os_error() == Some(libc::EMFILE) => break,
            Err(e) => panic!("open /dev/null: {e}"),
        }
    }
    held.truncate(held.len() - spare);
    held
}

async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < Duration::from_secs(5), "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Listen on `addr`; run a conn out of descriptors and the next one
/// after them; then stop the listener in its pause and check that its
/// socket is gone.
async fn survives_emfile(addr: Addr) {
    let srv = Server::new(Allow);
    let stats = srv.stats();
    let arg = addr.listen_arg();
    let task: JoinHandle<std::io::Result<()>> = tokio::spawn(async move { srv.listen(&arg).await });
    let mut first = loop {
        match addr.connect().await {
            Ok(c) => break c,
            Err(_) if !task.is_finished() => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(e) => panic!("listen ended: {e}, {:?}", task.await),
        }
    };
    handshake(&mut first).await;

    // one descriptor left: the client's socket takes it, so the
    // server's accept of that conn fails with EMFILE
    let held = use_up_fds(1);
    let mut second = addr.connect().await.expect("connect with one fd left");
    wait_for("an accept error", || stats.accept_errors() > 0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!task.is_finished(), "listen ended: {:?}", task.await);
    let errors = stats.accept_errors();
    assert!(errors <= 5, "{errors} accept errors in ~300 ms: no pause");
    drop(held);
    handshake(&mut second).await;
    assert!(!task.is_finished());

    // stopped during its pause, the listener lets go of its socket
    let held = use_up_fds(1);
    let _third = addr.connect().await.expect("connect with one fd left");
    let before = stats.accept_errors();
    wait_for("another accept error", || stats.accept_errors() > before).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(held);
    match addr.connect().await {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "{e}"),
        Ok(_) => panic!("the listener outlived its task"),
    }
}

#[tokio::test]
async fn listen_survives_running_out_of_fds() {
    // a low limit keeps use_up_fds quick
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
    lim.rlim_cur = lim.rlim_cur.min(256);
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);

    let path = std::env::temp_dir().join(format!("xngin-emfile-{}.sock", std::process::id()));
    let path = path.to_str().unwrap().to_string();
    let _ = std::fs::remove_file(&path);
    survives_emfile(Addr::Unix(path.clone())).await;
    let _ = std::fs::remove_file(&path);

    // a free port: bound, read and let go; listen binds it again
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    survives_emfile(Addr::Tcp(format!("127.0.0.1:{port}"))).await;
}
