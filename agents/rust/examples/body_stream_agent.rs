//! body-stream-agent: a test helper for
//! `test/cases/test_sdk_body_stream.py`, not an example. It answers a
//! blocking stream with an allow whose replacement body goes out as
//! BODY frames (`Verdict::body_stream`), or with a deny whose page is
//! too large for one VERDICT frame, so the SDK streams it as BODY
//! frames too:
//!
//! - an `http-request` stream whose `uri` starts with `/q/stream` gets a
//!   `req_body` of 200 KiB, `/q/flag` the flag with no `req_body`,
//!   `/q/deny` a deny 403 with a 200 KiB `text/html` body;
//! - an `http-response` stream whose `uri` starts with `/r/stream` gets a
//!   `res_body` of 200 KiB, `/r/flag` the flag with no `res_body`,
//!   `/r/deny` a deny 403 with a 200 KiB `text/html` body;
//! - everything else is allowed as is.
//!
//! Byte i of the replacement or page is `(i*7 + seed) % 251`, seed 1 on
//! a request, 2 on a response, 3 on a request deny page and 4 on a
//! response deny page, so the test can rebuild it and a reordered or
//! lost frame shows.
//!
//!   body_stream_agent --listen unix:/tmp/xngin-bs.sock

use std::env;

use async_trait::async_trait;
use xngin_rs::{AgentHandler, Request, Server, Verdict};

fn fill(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + seed) % 251) as u8).collect()
}

/// The replacement body size, `N` in the test.
const SIZE: usize = 200 * 1024;

/// A deny whose body is too large for one VERDICT frame: the SDK
/// streams it as the deny page.
fn page(seed: usize) -> Verdict {
    Verdict {
        body: Some(fill(SIZE, seed)),
        content_type: Some("text/html".into()),
        ..Verdict::deny(403, "page")
    }
}

struct Agent;

#[async_trait]
impl AgentHandler for Agent {
    async fn handle(&self, req: &Request) -> Verdict {
        let mut v = Verdict::allow();
        let uri = req.get("uri").unwrap_or("");
        match req.msg.as_str() {
            "http-request" if uri.starts_with("/q/deny") => return page(3),
            "http-response" if uri.starts_with("/r/deny") => return page(4),
            "http-request" if uri.starts_with("/q/stream") => {
                v.body_stream = true;
                v.req_body = Some(fill(SIZE, 1));
            }
            "http-request" if uri.starts_with("/q/flag") => v.body_stream = true,
            "http-response" if uri.starts_with("/r/stream") => {
                v.body_stream = true;
                v.res_body = Some(fill(SIZE, 2));
            }
            "http-response" if uri.starts_with("/r/flag") => v.body_stream = true,
            _ => {}
        }
        v
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut listen = "unix:/tmp/xngin-bs.sock".to_string();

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
            a => panic!("unknown argument {a}"),
        }
        i += 2;
    }

    eprintln!("body-stream-agent listening on {listen}");
    let mut srv = Server::new(Agent);
    srv.agent_id = "body-stream-test/1.0".into();
    srv.listen(&listen).await
}
