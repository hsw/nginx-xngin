//! leak_watch's Prometheus metrics: its own counters, the SDK's
//! [`ServerStats`] and, on Linux, the process collector, rendered in
//! the text exposition format.
//!
//! [`Collector`] builds the families at every gather from the inputs
//! it was given, so nothing here keeps a copy that could go stale. The
//! inputs are explicit (the test crates include this module by path and
//! cannot reach main.rs).
//!
//! [`serve`] answers `GET /metrics` on a blocking listener, on the
//! thread that calls it: not on the agent's runtime, which sinks
//! saturate exactly when the metrics matter, and `/proc` reads block.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use prometheus::core::{Collector as PromCollector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};
use xngin_rs::ServerStats;

use crate::watch::{Counters, ListHandle};

/// Hits per list entry: (entry text, hits). Entries may repeat (two
/// identical list lines); the collector sums them. Entries without a
/// hit may be left out.
pub type PatternHits = Box<dyn Fn() -> Vec<(String, u64)> + Send + Sync>;

/// The handler's counters now (`CountersHandle::counters`).
pub type CountersNow = Box<dyn Fn() -> Counters + Send + Sync>;

/// One count now.
pub type CountNow = Box<dyn Fn() -> u64 + Send + Sync>;

/// The pattern hits of the current list in `lists`: each entry with
/// its count, the entries that hit only, in list order. After a reload
/// that is the new list's entries, with the counts they carried over.
pub fn pattern_hits(lists: ListHandle) -> PatternHits {
    Box::new(move || {
        lists
            .pattern_hits()
            .into_iter()
            .filter(|&(_, n)| n > 0)
            .collect()
    })
}

/// What the collector reads at each gather.
pub struct Inputs {
    /// the handler's counters
    pub counters: CountersNow,
    /// the SDK's counters (`Server::stats`)
    pub server: Arc<ServerStats>,
    /// failed event writes, flushes and connects (event_log.rs
    /// `WRITE_ERRORS`)
    pub write_errors: CountNow,
    /// lists a reload swapped in (`ListHandle::reload_counts`)
    pub reloads: CountNow,
    /// reloads that kept the old list (likewise)
    pub reload_errors: CountNow,
    /// hits per list entry
    pub pattern_hits: PatternHits,
}

/// The values of one gather.
struct Now<'a> {
    c: Counters,
    s: &'a ServerStats,
    write_errors: u64,
    reloads: u64,
    reload_errors: u64,
}

#[derive(Clone, Copy)]
enum Kind {
    Counter,
    Gauge,
}

/// One family without labels.
struct Family {
    name: &'static str,
    help: &'static str,
    kind: Kind,
    get: fn(&Now) -> u64,
}

const fn counter(name: &'static str, help: &'static str, get: fn(&Now) -> u64) -> Family {
    Family {
        name,
        help,
        kind: Kind::Counter,
        get,
    }
}

const fn gauge(name: &'static str, help: &'static str, get: fn(&Now) -> u64) -> Family {
    Family {
        name,
        help,
        kind: Kind::Gauge,
        get,
    }
}

/// Every family without labels, in the order the README lists them.
const FAMILIES: &[Family] = &[
    counter(
        "leak_watch_responses_total",
        "Responses (taps and held ones) that ended: last frame, hit, cap, decode end, unsupported coding, or no body.",
        |n| n.c.responses,
    ),
    counter(
        "leak_watch_truncated_total",
        "Ended responses whose body was not scanned whole (cut by the engine or over --max-decoded).",
        |n| n.c.truncated,
    ),
    counter(
        "leak_watch_decode_partial_total",
        "Coded bodies found corrupt after some decoded output.",
        |n| n.c.decode_partial,
    ),
    counter(
        "leak_watch_decode_error_total",
        "Coded bodies found corrupt before any decoded output.",
        |n| n.c.decode_error,
    ),
    counter(
        "leak_watch_unsupported_total",
        "Responses with a list of codings or an unknown one, not scanned.",
        |n| n.c.unsupported,
    ),
    counter(
        "leak_watch_no_encoding_total",
        "Responses without Content-Encoding or with one empty value.",
        |n| n.c.no_encoding,
    ),
    counter(
        "leak_watch_sniffed_total",
        "Responses without Content-Encoding or with one empty value, decoded by their magic bytes.",
        |n| n.c.sniffed,
    ),
    counter(
        "leak_watch_hits_total",
        "Hits, events logged or dropped.",
        |n| n.c.hits,
    ),
    counter(
        "leak_watch_events_dropped_total",
        "Events dropped because the writer's queue was full or the writer was gone.",
        |n| n.c.events_dropped,
    ),
    counter(
        "leak_watch_aborted_total",
        "Responses that ended before their last frame (ABORT, repeated NOTIFY, lost conn, shutdown).",
        |n| n.c.aborted,
    ),
    counter(
        "leak_watch_held_total",
        "Held responses (xngin_response on) that ended, of leak_watch_responses_total.",
        |n| n.c.held,
    ),
    counter(
        "leak_watch_held_hits_total",
        "Hits on held responses, of leak_watch_hits_total: each one a deny under --action deny.",
        |n| n.c.held_hits,
    ),
    counter(
        "leak_watch_write_errors_total",
        "Failed attempts to write or flush events, or to connect to the events socket.",
        |n| n.write_errors,
    ),
    counter(
        "leak_watch_reloads_total",
        "Lists a SIGHUP reload swapped in.",
        |n| n.reloads,
    ),
    counter(
        "leak_watch_reload_errors_total",
        "SIGHUP reloads that kept the old list (unreadable file or a list that did not compile).",
        |n| n.reload_errors,
    ),
    counter(
        "xngin_rs_conns_accepted_total",
        "Connections the agent's listener accepted.",
        |n| n.s.conns_accepted(),
    ),
    gauge(
        "xngin_rs_conns_open",
        "Engine connections open now, until their read loop ends.",
        |n| n.s.conns_open(),
    ),
    counter(
        "xngin_rs_tls_errors_total",
        "TLS handshakes that failed (a TCP check that connects and closes counts too).",
        |n| n.s.tls_errors(),
    ),
    counter(
        "xngin_rs_accept_errors_total",
        "Accept errors the listener survived.",
        |n| n.s.accept_errors(),
    ),
    counter(
        "xngin_rs_protocol_errors_total",
        "Connections closed on a frame that could not be decoded.",
        |n| n.s.protocol_errors(),
    ),
    counter(
        "xngin_rs_notify_errors_total",
        "NOTIFYs dropped because they did not parse.",
        |n| n.s.notify_errors(),
    ),
    counter(
        "xngin_rs_requests_total",
        "Request streams dispatched: NOTIFYs that parsed and are not taps (held responses, request steps).",
        |n| n.s.requests(),
    ),
    gauge(
        "xngin_rs_requests_open",
        "Request streams open now, until their verdict is queued or the stream ends.",
        |n| n.s.requests_open(),
    ),
    counter(
        "xngin_rs_taps_total",
        "Response taps given a tap slot whose NOTIFY parsed.",
        |n| n.s.taps(),
    ),
    gauge(
        "xngin_rs_taps_open",
        "Response taps holding a tap slot now.",
        |n| n.s.taps_open(),
    ),
    counter(
        "xngin_rs_taps_skipped_total",
        "Response taps skipped because their connection had no tap slot free.",
        |n| n.s.taps_skipped(),
    ),
];

const PATTERN_HITS: &str = "leak_watch_pattern_hits_total";
const PATTERN_HITS_HELP: &str = "Hits per list entry (entries that hit only).";

/// The leak_watch and SDK families, built from [`Inputs`] at gather
/// time.
pub struct Collector {
    inputs: Inputs,
    descs: Vec<Desc>,
}

impl Collector {
    pub fn new(inputs: Inputs) -> Collector {
        let mut descs: Vec<Desc> = FAMILIES
            .iter()
            .map(|f| {
                Desc::new(f.name.into(), f.help.into(), Vec::new(), HashMap::new())
                    .expect("a valid family name")
            })
            .collect();
        descs.push(
            Desc::new(
                PATTERN_HITS.into(),
                PATTERN_HITS_HELP.into(),
                vec!["matched".into()],
                HashMap::new(),
            )
            .expect("a valid family name"),
        );
        Collector { inputs, descs }
    }
}

impl PromCollector for Collector {
    fn desc(&self) -> Vec<&Desc> {
        self.descs.iter().collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let i = &self.inputs;
        let now = Now {
            c: (i.counters)(),
            s: &i.server,
            write_errors: (i.write_errors)(),
            reloads: (i.reloads)(),
            reload_errors: (i.reload_errors)(),
        };
        let mut out = Vec::with_capacity(FAMILIES.len() + 1);
        for f in FAMILIES {
            let v = (f.get)(&now);
            out.extend(match f.kind {
                Kind::Counter => {
                    let m = IntCounter::new(f.name, f.help).expect("a valid family name");
                    m.inc_by(v);
                    m.collect()
                }
                Kind::Gauge => {
                    let m = IntGauge::new(f.name, f.help).expect("a valid family name");
                    m.set(i64::try_from(v).unwrap_or(i64::MAX));
                    m.collect()
                }
            });
        }
        // one series per entry text: an entry that repeats adds to the
        // series its first line made
        let v = IntCounterVec::new(Opts::new(PATTERN_HITS, PATTERN_HITS_HELP), &["matched"])
            .expect("a valid family name");
        for (p, n) in (i.pattern_hits)() {
            if n > 0 {
                v.with_label_values(&[p.as_str()]).inc_by(n);
            }
        }
        // no hit yet: a family without series, which the registry drops
        out.extend(v.collect());
        out
    }
}

/// A collector whose `collect` runs one call at a time.
///
/// The process collector needs it: it adds the CPU time read from
/// `/proc` minus the total it last reported, with nothing held between
/// the read and the add, so two scrapes at once could both add the
/// same seconds to `process_cpu_seconds_total` for good.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct OneAtATime<C> {
    inner: C,
    lock: Mutex<()>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl<C> OneAtATime<C> {
    pub fn new(inner: C) -> Self {
        OneAtATime {
            inner,
            lock: Mutex::new(()),
        }
    }
}

impl<C: PromCollector> PromCollector for OneAtATime<C> {
    fn desc(&self) -> Vec<&Desc> {
        self.inner.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.collect()
    }
}

/// A registry with the [`Collector`] for `inputs` and, on Linux, the
/// process collector (`process_*`).
pub fn registry(inputs: Inputs) -> Registry {
    let r = Registry::new();
    r.register(Box::new(Collector::new(inputs)))
        .expect("the leak_watch collector registers");
    #[cfg(target_os = "linux")]
    r.register(Box::new(OneAtATime::new(
        prometheus::process_collector::ProcessCollector::for_self(),
    )))
    .expect("the process collector registers");
    r
}

/// The registry's families in the text exposition format (version
/// 0.0.4). An error only if the encoder refuses a family.
pub fn render(r: &Registry) -> prometheus::Result<String> {
    TextEncoder::new().encode_to_string(&r.gather())
}

/// Limits of the `/metrics` server.
#[derive(Clone, Copy, Debug)]
pub struct ServeCfg {
    /// the connection's reads and writes: head, response and drain,
    /// counted from accept. The render between them is not cut short
    /// (it reads atomics and `/proc`, and waits only for another
    /// scrape's process families): a render still running at the
    /// deadline keeps the conn's slot until it returns, and its time
    /// counts against the deadline, so one that returns past it gets no
    /// response sent
    pub deadline: Duration,
    /// request line plus headers; a longer head gets 400
    pub head_max: usize,
    /// connections served at once; more are closed at accept
    pub max_conns: usize,
    /// how long to read what the client still sends after the
    /// response (within `deadline`), so unread bytes do not turn the
    /// close into a reset that loses the response
    pub drain: Duration,
}

impl Default for ServeCfg {
    fn default() -> Self {
        ServeCfg {
            deadline: Duration::from_secs(5),
            head_max: 8 << 10,
            max_conns: 4,
            drain: Duration::from_millis(500),
        }
    }
}

/// Serve `registry` on `listener` with the default [`ServeCfg`].
/// Never returns; process exit ends it.
pub fn serve(listener: TcpListener, registry: Registry) -> ! {
    serve_with(listener, ServeCfg::default(), move || render(&registry))
}

/// The body for `/metrics`: an error answers 500.
type Body = dyn Fn() -> prometheus::Result<String> + Send + Sync;

/// Serve `GET`/`HEAD /metrics` with the exposition `body` returns, on
/// the calling thread: one thread per connection, at most
/// `cfg.max_conns` at once (more are closed at once, unanswered), each
/// conn's reads and writes under `cfg.deadline`. A conn whose first
/// bytes cannot start a request line (another protocol) is answered
/// 400 at once, not held to the deadline. The render is not
/// timed: one that runs past the deadline holds the slot until it
/// returns, then the conn closes unanswered (see [`ServeCfg::deadline`]).
/// Never returns.
pub fn serve_with<F>(listener: TcpListener, cfg: ServeCfg, body: F) -> !
where
    F: Fn() -> prometheus::Result<String> + Send + Sync + 'static,
{
    let body: Arc<Body> = Arc::new(body);
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        let s = match listener.accept() {
            Ok((s, _)) => s,
            // one conn's trouble, as in the SDK's accept loop: the next
            // accept may work at once
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(_) => {
                // EMFILE and the like: no spin, and nothing to log per
                // conn; the next accept may work
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let start = Instant::now();
        // only this thread takes slots: a slot freed late closes one
        // conn too many, never lets one more in
        if busy.load(Relaxed) >= cfg.max_conns {
            drop(s);
            continue;
        }
        busy.fetch_add(1, Relaxed);
        let slot = Slot(busy.clone());
        let body = body.clone();
        // a failed spawn drops the closure: the stream closes and the
        // slot is freed
        let _ = thread::Builder::new()
            .name("metrics-conn".into())
            .spawn(move || {
                let _slot = slot;
                let _ = conn(s, start + cfg.deadline, &cfg, &*body);
            });
    }
}

/// One connection's claim on `max_conns`.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// The time left until `end`, or a timeout error once it passed (a
/// zero socket timeout would be refused as "no timeout").
fn left(end: Instant) -> io::Result<Duration> {
    let d = end.saturating_duration_since(Instant::now());
    if d.is_zero() {
        Err(ErrorKind::TimedOut.into())
    } else {
        Ok(d)
    }
}

/// One read that gives up at `end`.
fn read_by(s: &mut TcpStream, buf: &mut [u8], end: Instant) -> io::Result<usize> {
    loop {
        s.set_read_timeout(Some(left(end)?))?;
        match s.read(buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => return r,
        }
    }
}

/// `write_all` that gives up at `end` (a timeout per `write` would let
/// a client that reads a byte at a time hold the conn for ever).
fn write_by(s: &mut TcpStream, mut buf: &[u8], end: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        s.set_write_timeout(Some(left(end)?))?;
        match s.write(buf) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The end of the head (the index past its empty line), if `buf` has
/// one. Lines end in CRLF.
fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Whether `buf`, the start of a head, can still begin a request line:
/// what comes before its first space (all of it, before one) is HTTP
/// token bytes, a method, and not empty once a space came (a space
/// first is an empty method, RFC 9112 section 3).
fn may_start_request(buf: &[u8]) -> bool {
    buf.first() != Some(&b' ') && buf.iter().take_while(|&&b| b != b' ').all(is_tchar)
}

/// What a head asks for.
#[derive(Debug)]
enum Req {
    /// `GET /metrics` (`head_only`: `HEAD`, no body in the answer)
    Metrics { head_only: bool },
    /// another path
    NotFound { head_only: bool },
    /// `/metrics` with another method
    BadMethod,
    /// not an HTTP/1.x request (`head_only`: its method is `HEAD`)
    Bad { head_only: bool },
}

/// Whether a head, whole or cut short, starts with the `HEAD` method:
/// its answer has no body, whatever the rest of the head holds.
fn is_head(buf: &[u8]) -> bool {
    buf.starts_with(b"HEAD ")
}

/// An HTTP token byte (RFC 9110 `tchar`).
fn is_tchar(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b)
}

/// Parse a head by its request line, `METHOD SP target SP HTTP/1.x`,
/// with METHOD an HTTP token (case kept: `get` is a method, not `GET`).
/// The header lines are not used (no Host check, no gzip), so they may
/// carry any bytes. The target is ASCII graphic, else 400. One that
/// starts with `http:` or `https:` (any case) is an absolute URL,
/// `scheme://authority[path]` with an authority that passes
/// [`authority_ok`], else 400 (see [`path_of`]); any other target is a
/// path. The path is what comes before `?`; one other than `/metrics`
/// is 404 whatever the method.
fn parse_head(head: &[u8]) -> Req {
    // up to the first CRLF: a stray CR or LF stays in the line and
    // fails the version match
    let line = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .map_or(head, |i| &head[..i]);
    let mut it = line.split(|&b| b == b' ');
    let bad = Req::Bad {
        head_only: is_head(head),
    };
    let (Some(method), Some(target), Some(version), None) =
        (it.next(), it.next(), it.next(), it.next())
    else {
        return bad;
    };
    if method.is_empty()
        || !method.iter().all(is_tchar)
        || !matches!(version, b"HTTP/1.0" | b"HTTP/1.1")
        || target.is_empty()
        || !target.iter().all(u8::is_ascii_graphic)
    {
        return bad;
    }
    let Some(path) = path_of(target) else {
        return bad;
    };
    let head_only = method == b"HEAD";
    if path != b"/metrics" {
        Req::NotFound { head_only }
    } else if head_only || method == b"GET" {
        Req::Metrics { head_only }
    } else {
        Req::BadMethod
    }
}

/// The path of a request target, before `?`. A target that starts with
/// `http:` or `https:` (any case) must go on with `//` and an authority
/// that passes [`authority_ok`] (`None` otherwise); its path is what
/// follows the authority, `/` when nothing does. Any other target (an
/// origin-form path, `*`, an authority form, another scheme) is its own
/// path, compared with `/metrics` as it is.
fn path_of(target: &[u8]) -> Option<&[u8]> {
    let t = target.split(|&b| b == b'?').next().unwrap_or(&[]);
    let url = [&b"http:"[..], b"https:"].into_iter().find_map(|scheme| {
        let n = scheme.len();
        (t.len() >= n && t[..n].eq_ignore_ascii_case(scheme)).then(|| &t[n..])
    });
    let Some(rest) = url else {
        return Some(t);
    };
    let rest = rest.strip_prefix(b"//")?;
    let (authority, path) = match rest.iter().position(|&b| b == b'/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, &b"/"[..]),
    };
    authority_ok(authority).then_some(path)
}

/// Whether `a` is an `http(s)` URI authority, by the RFC 3986 §3.2
/// grammar `[ userinfo "@" ] host [ ":" port ]`:
/// - userinfo: up to the last `@`; unreserved, pct-encoded, sub-delims
///   and `:` (§3.2.1)
/// - host: an IP literal, `[` IPv6address or IPvFuture `]` (§3.2.2;
///   no RFC 6874 zone ID), or a reg-name (an IPv4 address is one) of
///   unreserved, pct-encoded and sub-delims, not empty (an `http(s)`
///   URI needs a host, RFC 9110 §4.2)
/// - port: empty or digits (§3.2.3)
pub fn authority_ok(a: &[u8]) -> bool {
    let (userinfo, hostport) = match a.iter().rposition(|&b| b == b'@') {
        Some(i) => (&a[..i], &a[i + 1..]),
        None => (&a[..0], a),
    };
    let (host_ok, port) = match hostport.strip_prefix(b"[") {
        Some(lit) => match lit.iter().position(|&b| b == b']') {
            Some(i) => (ip_literal_ok(&lit[..i]), &lit[i + 1..]),
            None => return false,
        },
        None => {
            let i = hostport
                .iter()
                .position(|&b| b == b':')
                .unwrap_or(hostport.len());
            let host = &hostport[..i];
            (!host.is_empty() && uri_chars_ok(host, b""), &hostport[i..])
        }
    };
    let port_ok = match port.split_first() {
        None => true,
        Some((b':', digits)) => digits.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    };
    host_ok && port_ok && uri_chars_ok(userinfo, b":")
}

/// The inside of an IP literal: an IPv6 address (as `std` parses
/// one), or IPvFuture, `v` 1*HEXDIG `.` 1*( unreserved / sub-delims /
/// `:` ).
fn ip_literal_ok(s: &[u8]) -> bool {
    match s.split_first() {
        Some((b'v' | b'V', rest)) => match rest.iter().position(|&b| b == b'.') {
            Some(dot) => {
                let (ver, addr) = (&rest[..dot], &rest[dot + 1..]);
                !ver.is_empty()
                    && ver.iter().all(u8::is_ascii_hexdigit)
                    && !addr.is_empty()
                    && !addr.contains(&b'%')
                    && uri_chars_ok(addr, b":")
            }
            None => false,
        },
        _ => std::str::from_utf8(s).is_ok_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok()),
    }
}

/// Whether `s` is made of RFC 3986 unreserved and sub-delims chars,
/// the bytes in `extra`, and pct-encoded triplets (`%` and two hex
/// digits).
fn uri_chars_ok(s: &[u8], extra: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b == b'%' {
            let hex = s.get(i + 1..i + 3);
            if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric()
            || b"-._~".contains(&b)
            || b"!$&'()*+,;=".contains(&b)
            || extra.contains(&b)
        {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

const TEXT_04: &str = "text/plain; version=0.0.4; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";

/// The response to a [`Req`].
struct Answer {
    status: &'static str,
    ctype: &'static str,
    body: String,
    /// `HEAD`: the header lines only (Content-Length still the body's)
    head_only: bool,
    /// an `Allow` header line with its CRLF, or empty
    allow: &'static str,
}

impl Answer {
    /// A plain-text answer without an `Allow` line.
    fn text(status: &'static str, body: String, head_only: bool) -> Answer {
        Answer {
            status,
            ctype: TEXT,
            body,
            head_only,
            allow: "",
        }
    }
}

impl Req {
    /// The answer, with the exposition `body` renders for `/metrics`.
    fn answer(self, body: &Body) -> Answer {
        match self {
            Req::Metrics { head_only } => match body() {
                Ok(b) => Answer {
                    ctype: TEXT_04,
                    ..Answer::text("200 OK", b, head_only)
                },
                Err(e) => Answer::text(
                    "500 Internal Server Error",
                    format!("render: {e}\n"),
                    head_only,
                ),
            },
            Req::NotFound { head_only } => {
                Answer::text("404 Not Found", "not found\n".into(), head_only)
            }
            Req::BadMethod => Answer {
                allow: "Allow: GET, HEAD\r\n",
                ..Answer::text("405 Method Not Allowed", "GET or HEAD only\n".into(), false)
            },
            Req::Bad { head_only } => {
                Answer::text("400 Bad Request", "bad request\n".into(), head_only)
            }
        }
    }
}

/// Serve one connection until `end`.
fn conn(mut s: TcpStream, end: Instant, cfg: &ServeCfg, body: &Body) -> io::Result<()> {
    s.set_nodelay(true)?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let req = loop {
        if let Some(n) = head_end(&buf) {
            break parse_head(&buf[..n]);
        }
        // another protocol: a client of a binary one (an xngin engine
        // whose agent address is this port) sends no line end and waits
        // for an answer, which would hold the slot to the deadline
        if !may_start_request(&buf) {
            break Req::Bad {
                head_only: is_head(&buf),
            };
        }
        if buf.len() >= cfg.head_max {
            break Req::Bad {
                head_only: is_head(&buf),
            };
        }
        let room = (cfg.head_max - buf.len()).min(chunk.len());
        match read_by(&mut s, &mut chunk[..room], end)? {
            // closed before a whole head: nothing to answer
            0 if buf.is_empty() => return Ok(()),
            0 => {
                break Req::Bad {
                    head_only: is_head(&buf),
                }
            }
            n => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let a = req.answer(body);
    // HTTP/1.1 with Content-Length and close: what a 1.0 client reads too
    let resp_head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
        a.status,
        a.ctype,
        a.body.len(),
        a.allow
    );
    write_by(&mut s, resp_head.as_bytes(), end)?;
    if !a.head_only {
        write_by(&mut s, a.body.as_bytes(), end)?;
    }
    // our FIN, then read what the client still sends (a request body,
    // the rest of a long head) until its FIN: closing with unread bytes
    // would send a reset that may discard the response in flight
    s.shutdown(Shutdown::Write)?;
    let end = end.min(Instant::now() + cfg.drain);
    while read_by(&mut s, &mut chunk, end)? > 0 {}
    Ok(())
}
