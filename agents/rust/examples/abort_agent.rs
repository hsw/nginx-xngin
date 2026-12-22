//! abort-agent: a test helper for `test/cases/test_sdk_abort.py`, not an
//! example. It serves one request at a time (`max_streams` 1). A request
//! whose `uri` holds `/slow` keeps that slot until the `--gate` file
//! exists; everything else is allowed at once.
//!
//! It logs to stderr the conns accepted so far at each call, the start
//! and the end of each slow call, and, while one runs, the changes of
//! `ServerStats::requests` (all so far) and `requests_open` it sees
//! every 10 ms: the running call counts as one open, a request waiting
//! for the slot as one more.
//!
//!   abort_agent --listen unix:/tmp/xngin-abort.sock --gate /tmp/gate

use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use xngin_rs::{AgentHandler, Request, Server, ServerStats, Verdict};

struct Agent {
    gate: PathBuf,
    /// Set right after `Server::new`, which takes the handler first.
    stats: Option<Arc<ServerStats>>,
}

#[async_trait]
impl AgentHandler for Agent {
    async fn handle(&self, req: &Request) -> Verdict {
        let stats = self.stats.as_ref().expect("set before listen");
        eprintln!("conns accepted {}", stats.conns_accepted());
        if !req.get("uri").unwrap_or("").contains("/slow") {
            return Verdict::allow();
        }

        eprintln!("slow started");
        let mut last = (0, 0);
        while !self.gate.exists() {
            let now = (stats.requests(), stats.requests_open());
            if now != last {
                eprintln!("requests {} open {}", now.0, now.1);
                last = now;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        eprintln!("slow ended");
        Verdict::allow()
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut listen = "unix:/tmp/xngin-abort.sock".to_string();
    let mut gate = None;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        let val = || {
            args.get(i + 1)
                .cloned()
                .unwrap_or_else(|| panic!("{} needs a value", args[i]))
        };
        match args[i].as_str() {
            "--listen" => listen = val(),
            "--gate" => gate = Some(PathBuf::from(val())),
            a => panic!("unknown argument {a}"),
        }
        i += 2;
    }

    let mut srv = Server::new(Agent {
        gate: gate.expect("--gate is required"),
        stats: None,
    });
    srv.handler.stats = Some(srv.stats());
    srv.agent_id = "abort-test/1.0".into();
    srv.max_streams = 1;
    eprintln!("abort-agent listening on {listen}");
    srv.listen(&listen).await
}
