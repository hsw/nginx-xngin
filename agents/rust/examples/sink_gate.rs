//! sink-gate: an SDK body sink example. It streams every request body
//! and every held response body (`xngin_response on`) through a
//! [`BodySink`], and denies as soon as a marker shows up, before the
//! body ends. A body that ends truncated (over `xngin_body_max` under
//! `xngin_body_uninspectable pass`, or flagged `body-truncated`) is
//! denied too, with the same status: its unseen part may hold the
//! marker. So is a request whose NOTIFY carried `headers-truncated`
//! (`xngin_head_uninspectable trim` dropped headers), with or without a
//! body: the gate fails closed on input the engine cut short. It takes
//! no sink: `early_verdict` denies it before any body, `handle` when it
//! has none. Response taps and other streams without a body go to
//! `handle`, which allows.
//!
//!   sink_gate --listen unix:/tmp/xngin-gate.sock --deny-marker EVIL \
//!             [--status 403] [--panic-marker BOOM] \
//!             [--deny-body-bytes N] [--allow-req-body-bytes N]
//!
//! Held responses are scanned as the engine sends them: wire bytes, not
//! decoded. A gzip, br or zstd response carrying the marker passes; an
//! agent that must see such bodies pushes the chunks through
//! `xngin_rs::decode::StreamDecoder` first.
//!
//! `--panic-marker` makes the sink panic when it sees that marker: the
//! SDK then sends ABORT for a blocking stream (a request or a held
//! response), and nginx applies `xngin_fail`; an async step gets an
//! `allow` with reason `sink-failed`. It exists to exercise those
//! paths; a real agent has no use for it.
//!
//! Test helpers, with no use in a real agent either:
//! `--deny-body-bytes N` gives the marker deny an N-byte `body` (a
//! block page); `--allow-req-body-bytes N` allows a request body
//! without the marker with an N-byte `req-body` replacement. They make
//! verdicts of a chosen size, to exercise the SDK's bound on a verdict
//! frame (the negotiated `max-frame-size`).
//!
//! The sink keeps the last `marker length - 1` bytes of each chunk, so a
//! marker split across two BODY frames is still found, and holds no more
//! of the body than that. Such a find is logged to stderr
//! (`sink-gate: <which> marker across BODY frames`).

use std::env;
use std::sync::Arc;

use async_trait::async_trait;
use xngin_rs::{AgentHandler, BodySink, Flow, NotifyView, Request, Server, Verdict};

/// The markers and the deny status, shared by every stream's sink.
struct Config {
    deny: Vec<u8>,
    panic: Option<Vec<u8>>,
    status: i32,
    /// test helper: the marker deny's body size (`--deny-body-bytes`)
    deny_body: Option<usize>,
    /// test helper: the `req-body` size of a clean request's allow
    /// (`--allow-req-body-bytes`)
    allow_req_body: Option<usize>,
}

struct Gate(Arc<Config>);

struct GateSink {
    cfg: Arc<Config>,
    /// the previous chunks' last `keep` bytes
    tail: Vec<u8>,
    keep: usize,
    /// a request body, not a held response
    request: bool,
}

const HEAD_TRUNCATED: &str = "sink-gate: headers truncated";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// `needle` in the chunk, or across the seam with the previous ones
/// (`seam` = the old tail + the chunk's first `keep` bytes); a find
/// across the seam is logged
fn hit(seam: &[u8], data: &[u8], needle: &[u8], which: &str) -> bool {
    if contains(data, needle) {
        return true;
    }
    let across = contains(seam, needle);
    if across {
        eprintln!("sink-gate: {which} marker across BODY frames");
    }
    across
}

impl GateSink {
    fn deny(&self) -> Verdict {
        let mut v = Verdict::deny(self.cfg.status, "sink-gate: deny marker");
        if let Some(n) = self.cfg.deny_body {
            v.body = Some(vec![b'D'; n]);
            v.content_type = Some("text/plain".into());
        }
        v
    }
}

impl BodySink for GateSink {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        // a marker that straddles the frame boundary starts in the tail
        // and ends within the chunk's first `keep` bytes
        let mut seam = std::mem::take(&mut self.tail);
        seam.extend_from_slice(&data[..data.len().min(self.keep)]);
        if hit(&seam, data, &self.cfg.deny, "deny") {
            return Flow::Verdict(Box::new(self.deny()));
        }
        if let Some(p) = &self.cfg.panic {
            if hit(&seam, data, p, "panic") {
                panic!("sink-gate: panic marker");
            }
        }
        // the new tail: the last `keep` bytes of tail + chunk (a chunk
        // shorter than `keep` is all in `seam` already)
        if data.len() >= self.keep {
            seam.clear();
            seam.extend_from_slice(&data[data.len() - self.keep..]);
        } else {
            let cut = seam.len().saturating_sub(self.keep);
            seam.drain(..cut);
        }
        self.tail = seam;
        Flow::Continue
    }

    fn finish(self: Box<Self>, truncated: bool) -> Option<Verdict> {
        // no marker in what the sink saw: allow, unless part of the
        // body was never seen
        if truncated {
            return Some(Verdict::deny(self.cfg.status, "sink-gate: body truncated"));
        }
        let n = self.cfg.allow_req_body.filter(|_| self.request)?;
        let mut v = Verdict::allow();
        v.req_body = Some(vec![b'R'; n]);
        Some(v)
    }
}

#[async_trait]
impl AgentHandler for Gate {
    async fn handle(&self, req: &Request) -> Verdict {
        if req.headers_truncated {
            return Verdict::deny(self.0.status, HEAD_TRUNCATED);
        }
        Verdict::allow()
    }

    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        // a trimmed head with a body: no sink took it (below)
        req.headers_truncated
            .then(|| Verdict::deny(self.0.status, HEAD_TRUNCATED))
    }

    fn body_sink(&self, view: &NotifyView) -> Option<Box<dyn BodySink>> {
        // requests (blocking or an async step) and held responses; a
        // response tap is left to `handle`, a trimmed head to
        // `early_verdict`
        if (view.msg() == "http-response" && view.is_async()) || view.headers_truncated() {
            return None;
        }
        let cfg = &self.0;
        let longest = cfg.deny.len().max(cfg.panic.as_ref().map_or(0, Vec::len));
        Some(Box::new(GateSink {
            cfg: cfg.clone(),
            tail: Vec::new(),
            keep: longest.saturating_sub(1),
            request: view.msg() != "http-response",
        }))
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut listen = "unix:/tmp/xngin-gate.sock".to_string();
    let mut deny = b"EVIL".to_vec();
    let mut panic = None;
    let mut status = 403;
    let mut deny_body = None;
    let mut allow_req_body = None;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        let val = || args.get(i + 1).cloned().unwrap_or_else(|| panic!("{} needs a value", args[i]));
        match args[i].as_str() {
            "--listen" => listen = val(),
            "--deny-marker" => deny = val().into_bytes(),
            "--panic-marker" => panic = Some(val().into_bytes()),
            "--status" => status = val().parse().expect("--status"),
            "--deny-body-bytes" => deny_body = Some(val().parse().expect("--deny-body-bytes")),
            "--allow-req-body-bytes" => {
                allow_req_body = Some(val().parse().expect("--allow-req-body-bytes"))
            }
            a => panic!("unknown argument {a}"),
        }
        i += 2;
    }
    assert!(!deny.is_empty(), "--deny-marker must not be empty");
    assert!(panic.as_ref().is_none_or(|p| !p.is_empty()), "--panic-marker must not be empty");

    eprintln!("sink-gate listening on {listen}");
    let mut srv = Server::new(Gate(Arc::new(Config {
        deny,
        panic,
        status,
        deny_body,
        allow_req_body,
    })));
    srv.agent_id = "sink-gate/1.0".into();
    srv.listen(&listen).await
}
