//! Unit tests for the crs_waf example's event log (examples/crs_waf/
//! events.rs): the record helpers and the writer pieces copied from
//! leak_watch (`ctime_of`, `line_seps_escaped`, `Headers`; `put`,
//! `reopen`, the writer thread, the queue and its counts), then
//! crs_waf's own records, through the handler: the field table, the
//! relevance rule, the decision points, the caps on rule texts, the
//! response's request replay and taps, and the stop's accounting in a
//! child process.
//!
//! The example's files are included at the crate root, as in the
//! binary, so `crate::events` names the same module in both.

#[allow(dead_code)]
#[path = "../examples/crs_waf/events.rs"]
mod events;
#[allow(dead_code)]
#[path = "../examples/crs_waf/waf.rs"]
mod waf;
#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "common/crs.rs"]
mod crs;

use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value as Json;
use xngin_rs::{AgentHandler, Request, Value};
use zentinel_modsec::ModSecurity;

use common::gz;
use crs::{coded_post, cut_post, CRS_SHAPED};
use events::{Audit, Headers, EVENT_QUEUE, REOPEN, WRITER_BATCH, WRITE_ERRORS, WRITTEN};
use waf::{CrsWaf, Profile};

/// Taken by every test that reads or sets the writer's process-wide
/// statics (`WRITTEN`, `WRITE_ERRORS`, `REOPEN`): tests run in parallel.
static GLOBALS: Mutex<()> = Mutex::new(());

fn globals() -> MutexGuard<'static, ()> {
    GLOBALS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A fresh, empty directory of this test process.
fn scratch(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "crs-waf-events-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A sink that records each `write` call, or fails every one.
#[derive(Clone, Default)]
struct Calls {
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    fail: bool,
}

impl Write for Calls {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.fail {
            return Err(std::io::Error::other("refused"));
        }
        self.writes.lock().unwrap().push(b.to_vec());
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.fail {
            return Err(std::io::Error::other("refused"));
        }
        Ok(())
    }
}

impl Calls {
    fn bytes(&self) -> Vec<u8> {
        self.writes.lock().unwrap().concat()
    }
}

fn boxed(c: &Calls) -> events::Writer {
    BufWriter::new(events::Sink::new(Box::new(c.clone())))
}

/// Poll `f` every 5 ms until it holds; false after 5 s.
fn until(mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while !f() {
        if t.elapsed() > Duration::from_secs(5) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

// --- record helpers ---------------------------------------------------

#[test]
fn time_stamp_in_ctime_form() {
    // SAFETY: an all-zero `tm` is valid
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_wday) = (126, 11, 15, 2);
    (tm.tm_hour, tm.tm_min, tm.tm_sec) = (13, 7, 5);
    assert_eq!(events::ctime_of(&tm), "Tue Dec 15 13:07:05 2026");
    // %e: the day padded with a space
    (tm.tm_mday, tm.tm_wday, tm.tm_mon) = (3, 6, 0);
    assert_eq!(events::ctime_of(&tm), "Sat Jan  3 13:07:05 2026");
    // out of range fields never panic
    (tm.tm_wday, tm.tm_mon) = (9, -1);
    assert_eq!(events::ctime_of(&tm), "??? ???  3 13:07:05 2026");
    // local time, whatever the zone: libc's own strftime of the same
    // localtime (the C locale: Rust never calls setlocale) as the oracle
    let oracle = |t: i64| {
        let tt = t as libc::time_t;
        // SAFETY: an all-zero `tm` is valid; pointers to locals
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        assert!(!unsafe { libc::localtime_r(&tt, &mut tm) }.is_null());
        let mut buf = [0u8; 64];
        // SAFETY: the buffer's own length; a NUL-terminated format
        let n = unsafe {
            libc::strftime(
                buf.as_mut_ptr().cast(),
                buf.len(),
                c"%a %b %e %H:%M:%S %Y".as_ptr(),
                &tm,
            )
        };
        String::from_utf8(buf[..n].to_vec()).unwrap()
    };
    // 2001-09-09, 2024-02-29 (a leap day), 2026-12-15, now
    for t in [1_000_000_000, 1_709_208_000, 1_797_340_045, events::now()] {
        assert_eq!(events::time_stamp(t), oracle(t), "{t}");
        assert_eq!(events::time_stamp(t).len(), 24);
    }
}

#[test]
fn line_separators_escaped() {
    let s = serde_json::to_string("a\u{85}b\u{2028}c\u{2029}d\ne").unwrap();
    let l = events::line_seps_escaped(s);
    assert_eq!(l, r#""a\u0085b\u2028c\u2029d\ne""#);
    // and it still reads back as the same string
    let back: String = serde_json::from_str(&l).unwrap();
    assert_eq!(back, "a\u{85}b\u{2028}c\u{2029}d\ne");
    // nothing to escape: the same String back
    let plain = String::from(r#""plain""#);
    let ptr = plain.as_ptr();
    let same = events::line_seps_escaped(plain);
    assert_eq!(same.as_ptr(), ptr);
}

#[test]
fn json_line_is_one_line_without_slack() {
    let v = serde_json::json!({"k": "x\u{2028}y\nz"});
    let l = events::json_line(&v);
    assert_eq!(l, r#"{"k":"x\u2028y\nz"}"#);
    assert!(!l.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']));
    assert_eq!(l.capacity(), l.len(), "no slack in a queued line");
}

#[test]
fn headers_grouped_and_joined() {
    let e = [
        ("Accept", "a"),
        ("Cookie", "x=1"),
        ("accept", "b"),
        ("cookie", "y=2"),
        ("X-\u{fffd}", "\u{fffd}"),
        ("ACCEPT", "c"),
        ("x-\u{fffd}", "d"),
    ];
    let h = Headers::of(e.into_iter());
    assert!(!h.is_empty());
    assert_eq!(
        serde_json::to_string(&h).unwrap(),
        "{\"Accept\":\"a, b, c\",\"Cookie\":\"x=1; y=2\",\"X-\u{fffd}\":\"\u{fffd}, d\"}"
    );
    assert!(Headers::of(std::iter::empty()).is_empty());
}

#[test]
fn many_distinct_headers_grouped() {
    // each name seen twice in another case: one key per name, in
    // first-seen order and spelling
    const N: usize = 5000;
    let names: Vec<String> = (0..N).map(|i| format!("X-H{i}")).collect();
    let lower: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
    let vals: Vec<String> = (0..N).map(|i| format!("v{i}")).collect();
    let e = (names.iter().zip(&vals))
        .chain(lower.iter().rev().zip(vals.iter().rev()))
        .map(|(k, v)| (k.as_str(), v.as_str()));
    let h = Headers::of(e);
    let json: serde_json::Value = serde_json::to_value(&h).unwrap();
    let m = json.as_object().unwrap();
    assert_eq!(m.len(), N);
    for (i, n) in names.iter().enumerate() {
        assert_eq!(m[n.as_str()], format!("v{i}, v{i}"));
    }
}

#[test]
fn headers_of_a_map_sorted_and_joined() {
    // names as nginx sends them, lower-cased (SPEC §4.1)
    let m: HashMap<String, Vec<String>> = HashMap::from([
        ("user-agent".into(), vec!["ua".into()]),
        ("cookie".into(), vec!["a=1".into(), "b=2".into(), "c=3".into()]),
        ("accept".into(), vec!["x".into(), "y".into()]),
        ("x-up".into(), vec!["1".into()]),
        ("empty".into(), vec![]),
    ]);
    let want = "{\"accept\":\"x, y\",\"cookie\":\"a=1; b=2; c=3\",\
                \"user-agent\":\"ua\",\"x-up\":\"1\"}";
    // the same text whatever the map's iteration order
    for _ in 0..8 {
        let m2: HashMap<String, Vec<String>> = m.clone().into_iter().collect();
        assert_eq!(serde_json::to_string(&Headers::of_map(&m2)).unwrap(), want);
    }
    assert!(Headers::of_map(&HashMap::new()).is_empty());
}

#[test]
fn hostname_is_this_hosts() {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    assert_eq!(events::hostname(), host);
}

// --- writer -----------------------------------------------------------

#[test]
fn put_writes_line_and_newline_in_one_write() {
    let c = Calls::default();
    // no buffer: each write_all goes to the sink as it is
    let mut w = BufWriter::with_capacity(0, events::Sink::new(c.clone()));
    events::put(&mut w, "{\"a\":1}".into());
    events::put(&mut w, String::new());
    let writes = c.writes.lock().unwrap().clone();
    assert_eq!(writes, vec![b"{\"a\":1}\n".to_vec(), b"\n".to_vec()]);
}

/// A sink that takes `budget` more bytes, then fails every write (a
/// disk that fills up); `None` takes everything.
#[derive(Clone, Default)]
struct Partial {
    took: Arc<Mutex<Vec<u8>>>,
    budget: Arc<Mutex<Option<usize>>>,
}

impl Write for Partial {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let mut budget = self.budget.lock().unwrap();
        let n = budget.map_or(b.len(), |left| left.min(b.len()));
        if n == 0 && !b.is_empty() {
            return Err(std::io::Error::other("disk full"));
        }
        if let Some(left) = budget.as_mut() {
            *left -= n;
        }
        self.took.lock().unwrap().extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Partial {
    fn set(&self, budget: Option<usize>) {
        *self.budget.lock().unwrap() = budget;
    }
    fn lines(&self) -> Vec<String> {
        let took = String::from_utf8(self.took.lock().unwrap().clone()).unwrap();
        took.lines().map(String::from).collect()
    }
}

fn partial_writer(p: &Partial) -> events::Writer {
    BufWriter::new(events::Sink::new(Box::new(p.clone())))
}

#[test]
fn a_line_cut_by_a_failed_write_does_not_take_the_next_one() {
    let _g = globals();
    let p = Partial::default();
    let mut w = partial_writer(&p);
    // larger than the buffer: BufWriter hands it to the sink at once,
    // which takes a prefix, then fails
    let big = format!("{{\"big\":\"{}\"}}", "x".repeat(3 * w.capacity()));
    p.set(Some(100));
    events::put(&mut w, big.clone());
    p.set(None);
    events::put(&mut w, "{\"next\":1}".into());
    w.flush().unwrap();
    assert_eq!(p.lines(), [&big[..100], "{\"next\":1}"]);
}

#[test]
fn a_failed_write_adds_no_line_break_where_none_is_cut() {
    let _g = globals();
    // nothing of the line taken: it is dropped whole, no empty line
    let p = Partial::default();
    let mut w = partial_writer(&p);
    let big = "y".repeat(3 * w.capacity());
    events::put(&mut w, "{\"a\":1}".into());
    w.flush().unwrap();
    p.set(Some(0));
    events::put(&mut w, big.clone());
    p.set(None);
    events::put(&mut w, "{\"b\":2}".into());
    w.flush().unwrap();
    assert_eq!(p.lines(), ["{\"a\":1}", "{\"b\":2}"]);
    // a buffered line cut by a failed flush: the rest stays buffered
    // and the next flush goes on with it
    let p = Partial::default();
    let mut w = partial_writer(&p);
    events::put(&mut w, "{\"c\":3}".into());
    p.set(Some(4));
    assert!(w.flush().is_err());
    p.set(None);
    events::put(&mut w, "{\"d\":4}".into());
    w.flush().unwrap();
    assert_eq!(p.lines(), ["{\"c\":3}", "{\"d\":4}"]);
}

/// A file that takes `left` more bytes, then fails every write (a disk
/// that fills up).
struct Capped {
    f: std::fs::File,
    left: usize,
}

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.left == 0 && !b.is_empty() {
            return Err(std::io::Error::other("disk full"));
        }
        let n = self.f.write(&b[..b.len().min(self.left)])?;
        self.left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.f.flush()
    }
}

#[test]
fn a_reopen_of_the_same_file_keeps_its_cut_line_apart() {
    let _g = globals();
    let d = scratch("reopen-cut");
    let p = d.join("events.log");
    let ps = p.to_str().unwrap();
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .unwrap();
    let capped = Capped { f, left: 100 };
    let mut w: events::Writer = BufWriter::new(events::Sink::new(Box::new(capped)));
    let big = format!("{{\"big\":\"{}\"}}", "x".repeat(3 * w.capacity()));
    events::put(&mut w, big.clone());
    // a SIGHUP with no rotation: the same file again
    events::reopen(&mut w, ps);
    events::put(&mut w, "{\"next\":1}".into());
    w.flush().unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert_eq!(text, format!("{}\n{{\"next\":1}}\n", &big[..100]));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_start_on_a_file_left_cut_keeps_that_line_apart() {
    let _g = globals();
    let d = scratch("open-cut");
    let p = d.join("events.log");
    let ps = p.to_str().unwrap();
    // an earlier run's last write, cut short
    std::fs::write(&p, b"{\"a\":1}\n{\"cut").unwrap();
    write_through(ps, "{\"b\":2}");
    assert_eq!(
        std::fs::read(&p).unwrap(),
        b"{\"a\":1}\n{\"cut\n{\"b\":2}\n"
    );
    // a file that ends a line, or an empty one, gets no line break
    std::fs::write(&p, b"").unwrap();
    write_through(ps, "{\"c\":3}");
    write_through(ps, "{\"d\":4}");
    assert_eq!(std::fs::read(&p).unwrap(), b"{\"c\":3}\n{\"d\":4}\n");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Make `p` write-only (0200); false if this process can still read it
/// (root can), and the test has nothing to show.
fn write_only(p: &std::path::Path) -> bool {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o200)).unwrap();
    if std::fs::File::open(p).is_ok() {
        eprintln!("skipped: {} is still readable (root?)", p.display());
        return false;
    }
    true
}

#[test]
fn a_reopen_of_a_write_only_file_keeps_its_cut_line_apart() {
    let _g = globals();
    let d = scratch("reopen-cut-wo");
    let p = d.join("events.log");
    let ps = p.to_str().unwrap();
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .unwrap();
    if !write_only(&p) {
        return std::fs::remove_dir_all(&d).unwrap();
    }
    let capped = Capped { f, left: 100 };
    let mut w: events::Writer = BufWriter::new(events::Sink::new(Box::new(capped)));
    let big = format!("{{\"big\":\"{}\"}}", "x".repeat(3 * w.capacity()));
    events::put(&mut w, big.clone());
    // its last byte cannot be read: taken for cut
    events::reopen(&mut w, ps);
    events::put(&mut w, "{\"next\":1}".into());
    w.flush().unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert_eq!(text, format!("{}\n{{\"next\":1}}\n", &big[..100]));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_start_on_a_write_only_file_takes_it_for_cut() {
    let _g = globals();
    let d = scratch("open-cut-wo");
    let p = d.join("events.log");
    let ps = p.to_str().unwrap();
    std::fs::write(&p, b"{\"a\":1}\n{\"cut").unwrap();
    if !write_only(&p) {
        return std::fs::remove_dir_all(&d).unwrap();
    }
    write_through(ps, "{\"b\":2}");
    // one that ends a line gets an empty line: the price of not merging
    write_through(ps, "{\"c\":3}");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        std::fs::read(&p).unwrap(),
        b"{\"a\":1}\n{\"cut\n{\"b\":2}\n\n{\"c\":3}\n"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_reopen_of_the_same_write_only_file_keeps_what_the_writer_knew() {
    let _g = globals();
    let written = WRITTEN.load(Relaxed);
    let d = scratch("reopen-same-wo");
    let p = d.join("events.log");
    std::fs::write(&p, b"").unwrap();
    if !write_only(&p) {
        return std::fs::remove_dir_all(&d).unwrap();
    }
    let (ev, rx) = events::channel();
    let writer = events::start_writer(rx, events::open(p.to_str().unwrap()).unwrap());
    ev.send("a0".into());
    assert!(until(|| WRITTEN.load(Relaxed) == written + 1));
    // a SIGHUP with no rotation: the writer ended a line in this file
    REOPEN.store(true, Relaxed);
    assert!(until(|| !REOPEN.load(Relaxed)));
    ev.send("b0".into());
    drop(ev);
    writer.join().unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "a0\nb0\n");
    std::fs::remove_dir_all(&d).unwrap();
}

/// One line written to `path` through `open` and the writer thread.
fn write_through(path: &str, line: &str) {
    let (ev, rx) = events::channel();
    let writer = events::start_writer(rx, events::open(path).unwrap());
    ev.send(line.into());
    drop(ev);
    writer.join().unwrap();
}

#[test]
fn open_creates_0640_appends_and_keeps_mode() {
    // its writers count in WRITTEN, which other tests wait on
    let _g = globals();
    let d = scratch("open");
    let p = d.join("events.log");
    let ps = p.to_str().unwrap();
    write_through(ps, "a");
    // the process's umask, read without setting it (tests run in
    // parallel): Linux has it in /proc
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let mask = status
            .lines()
            .find_map(|l| l.strip_prefix("Umask:"))
            .map(|m| u32::from_str_radix(m.trim(), 8).unwrap())
            .expect("Umask in /proc/self/status");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640 & !mask);
    }
    // an existing file keeps its mode and its bytes
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    write_through(ps, "b");
    assert_eq!(std::fs::read(&p).unwrap(), b"a\nb\n");
    let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn open_failure_names_the_path() {
    let d = scratch("open-fail");
    let p = d.join("missing-dir/events.log");
    let ps = p.to_str().unwrap();
    let e = events::open(ps).err().expect("a missing directory fails");
    assert!(e.starts_with(&format!("{ps}: ")), "{e}");
    assert!(e.contains("No such file or directory"), "{e}");
    assert!(!e.contains('\n'));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn reopen_keeps_the_old_writer_when_the_open_fails() {
    let c = Calls::default();
    let mut w = boxed(&c);
    w.write_all(b"buffered\n").unwrap();
    let d = scratch("reopen-fail");
    let p = d.join("no-such-dir/events.log");
    events::reopen(&mut w, p.to_str().unwrap());
    // nothing flushed, nothing lost: the old writer still holds it
    assert!(c.bytes().is_empty());
    w.write_all(b"next\n").unwrap();
    w.flush().unwrap();
    assert_eq!(c.bytes(), b"buffered\nnext\n");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn reopen_flushes_the_old_file_then_writes_the_new_one() {
    let c = Calls::default();
    let mut w = boxed(&c);
    w.write_all(b"old\n").unwrap();
    let d = scratch("reopen");
    let p = d.join("events.log");
    events::reopen(&mut w, p.to_str().unwrap());
    assert_eq!(c.bytes(), b"old\n");
    w.write_all(b"new\n").unwrap();
    w.flush().unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"new\n");
    assert_eq!(c.bytes(), b"old\n");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn reopen_carries_what_the_old_file_could_not_take() {
    let _g = globals();
    let before = WRITE_ERRORS.load(Relaxed);
    let c = Calls {
        fail: true,
        ..Default::default()
    };
    let mut w = boxed(&c);
    w.write_all(b"stuck 1\nstuck 2\n").unwrap();
    let d = scratch("reopen-carry");
    let p = d.join("events.log");
    std::fs::write(&p, b"earlier\n").unwrap();
    events::reopen(&mut w, p.to_str().unwrap());
    // the failed flush is counted; its bytes went to the new file,
    // ahead of the next line
    assert_eq!(WRITE_ERRORS.load(Relaxed), before + 1);
    assert_eq!(std::fs::read(&p).unwrap(), b"earlier\nstuck 1\nstuck 2\n");
    events::put(&mut w, "after".into());
    w.flush().unwrap();
    assert_eq!(
        std::fs::read(&p).unwrap(),
        b"earlier\nstuck 1\nstuck 2\nafter\n"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn reopen_carries_onto_a_new_file_left_cut_on_a_line_of_its_own() {
    let _g = globals();
    let before = WRITE_ERRORS.load(Relaxed);
    // the old file took none of the flush
    let c = Calls {
        fail: true,
        ..Default::default()
    };
    let mut w = boxed(&c);
    events::put(&mut w, "stuck".into());
    let d = scratch("reopen-carry-cut");
    let p = d.join("events.log");
    // a rotation onto a file that another run left cut
    std::fs::write(&p, b"earlier\n{\"cut").unwrap();
    events::reopen(&mut w, p.to_str().unwrap());
    assert_eq!(WRITE_ERRORS.load(Relaxed), before + 1);
    events::put(&mut w, "after".into());
    w.flush().unwrap();
    assert_eq!(
        std::fs::read(&p).unwrap(),
        b"earlier\n{\"cut\nstuck\nafter\n"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// `f`, run on a thread of its own: fails after 30 s instead of hanging
/// the test binary on a send that waits.
fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(30))
        .expect("done within 30 s: a send never waits")
}

#[test]
fn full_queue_counts_drops_without_blocking() {
    let (ev, rx) = events::channel();
    let counts = ev.counts();
    let ev = bounded(move || {
        for i in 0..EVENT_QUEUE + 3 {
            ev.send(format!("{i}"));
        }
        ev
    });
    assert_eq!(counts.queued(), EVENT_QUEUE as u64 + 3);
    assert_eq!(counts.dropped(), 3);
    // the first EVENT_QUEUE lines are the ones kept
    let got: Vec<String> = rx.try_iter().collect();
    assert_eq!(got.len(), EVENT_QUEUE);
    assert_eq!(got[0], "0");
    assert_eq!(got[EVENT_QUEUE - 1], format!("{}", EVENT_QUEUE - 1));
    // a gone writer drops too
    drop(rx);
    ev.send("late".into());
    assert_eq!(counts.queued(), EVENT_QUEUE as u64 + 4);
    assert_eq!(counts.dropped(), 4);
}

#[test]
fn writer_writes_every_line_and_ends_with_the_sender() {
    let _g = globals();
    let written = WRITTEN.load(Relaxed);
    let d = scratch("writer");
    let p = d.join("events.log");
    let (ev, rx) = events::channel();
    let counts = ev.counts();
    let writer = events::start_writer(rx, events::open(p.to_str().unwrap()).unwrap());
    // more than two batches
    let n = 2 * WRITER_BATCH as usize + 7;
    for i in 0..n {
        ev.send(format!("{{\"n\":{i}}}"));
    }
    // dropping the only sender ends the writer once it drained
    drop(ev);
    writer.join().unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), n);
    for (i, l) in lines.iter().enumerate() {
        assert_eq!(*l, format!("{{\"n\":{i}}}"));
    }
    assert!(text.ends_with('\n'));
    assert_eq!(WRITTEN.load(Relaxed), written + n as u64);
    assert_eq!(counts.dropped(), 0);
    assert_eq!(counts.lost_of(n as u64), 0);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn writer_reopens_on_request() {
    let _g = globals();
    let written = WRITTEN.load(Relaxed);
    let d = scratch("writer-reopen");
    let p = d.join("events.log");
    let rotated = d.join("events.log.1");
    let (ev, rx) = events::channel();
    let writer = events::start_writer(rx, events::open(p.to_str().unwrap()).unwrap());
    for i in 0..3 {
        ev.send(format!("a{i}"));
    }
    assert!(until(|| WRITTEN.load(Relaxed) == written + 3));
    std::fs::rename(&p, &rotated).unwrap();
    REOPEN.store(true, Relaxed);
    // the idle writer looks at REOPEN every tick and opens the path anew
    assert!(until(|| p.exists() && !REOPEN.load(Relaxed)));
    for i in 0..2 {
        ev.send(format!("b{i}"));
    }
    drop(ev);
    writer.join().unwrap();
    assert_eq!(std::fs::read_to_string(&rotated).unwrap(), "a0\na1\na2\n");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "b0\nb1\n");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn lost_counts_queued_lines_not_written() {
    // what was queued and not dropped, less what the writer finished
    let (ev, rx) = events::channel();
    let counts = ev.counts();
    ev.send("x".into());
    ev.send("y".into());
    drop(rx);
    ev.send("z".into());
    assert_eq!(counts.queued(), 3);
    assert_eq!(counts.dropped(), 1);
    assert_eq!(counts.lost_of(0), 2);
    assert_eq!(counts.lost_of(1), 1);
    // saturating: never below 0
    assert_eq!(counts.lost_of(5), 0);
}

// --- records: the field table ------------------------------------------

/// One record line, parsed. Key order is checked on the line itself
/// (serde_json's own `Value` sorts the keys without its
/// `preserve_order` feature, which the leak_watch tests' build would
/// share).
fn parse(line: &str) -> Json {
    assert!(!line.contains('\n'), "one line: {line}");
    serde_json::from_str(line).unwrap()
}

/// `line` holds `part` verbatim: keys in this order, nothing between.
#[track_caller]
fn has(line: &str, part: &str) {
    assert!(line.contains(part), "no {part}\nin {line}");
}

/// 1 MiB: the decode cap of [`crs_waf`].
const MIB: usize = 1 << 20;

/// The rule ids of transaction `t`'s messages, in order.
fn rule_ids(t: &Json) -> Vec<String> {
    t["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["details"]["ruleId"].as_str().unwrap().to_string())
        .collect()
}

/// A CrsWaf with one profile `p` from `conf` (the default) and `audit`
/// for its event log.
fn crs_waf(conf: &str, audit: Option<Audit>) -> CrsWaf {
    let mut rulesets = HashMap::new();
    rulesets.insert("p".to_string(), Profile::new(ModSecurity::from_string(conf).unwrap()));
    CrsWaf {
        rulesets,
        policy_var: "waf_profile".into(),
        default_profile: Some("p".into()),
        max_decoded: MIB,
        decode_request_body: false,
        audit,
    }
}

/// A CrsWaf with one profile `p` from `conf` and an event log, and the
/// queue's receiving end.
fn audited(conf: &str) -> (CrsWaf, Receiver<String>) {
    let (ev, rx) = events::channel();
    let w = crs_waf(conf, Some(Audit::new(ev, Some("waf-host".into()))));
    (w, rx)
}

/// Every record queued so far.
fn records(rx: &Receiver<String>) -> Vec<String> {
    rx.try_iter().collect()
}

/// An `http-request` NOTIFY for `uri` with every field the record reads.
fn full_req(uri: &str) -> Request {
    let mut r = Request {
        msg: "http-request".into(),
        ..Default::default()
    };
    for (k, v) in [
        ("method", "GET"),
        ("uri", uri),
        ("host", "shop.example"),
        ("http-version", "1.1"),
        ("request-id", "rid-0001"),
    ] {
        r.fields.insert(k.into(), Value::Str(v.into()));
    }
    r.fields.insert("src-ip".into(), Value::Ipv4(Ipv4Addr::new(192, 0, 2, 7)));
    r.fields.insert("src-port".into(), Value::Uint(40000));
    r.fields.insert("dst-ip".into(), Value::Ipv6(Ipv6Addr::LOCALHOST));
    r.fields.insert("dst-port".into(), Value::Uint(443));
    r.headers.insert("user-agent".into(), vec!["curl/8".into()]);
    r.headers.insert("accept".into(), vec!["a/b".into(), "c/d".into()]);
    r
}

/// A bare `http-request` NOTIFY: method and uri only.
fn bare_req(uri: &str) -> Request {
    let mut r = Request {
        msg: "http-request".into(),
        ..Default::default()
    };
    r.fields.insert("method".into(), Value::Str("GET".into()));
    r.fields.insert("uri".into(), Value::Str(uri.into()));
    r
}

const RESP: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule REQUEST_URI "@beginsWith /" "id:10,phase:1,pass,log,msg:'request seen'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403,msg:'leak'"
SecRule RESPONSE_BODY "@contains notice" "id:6,phase:4,pass,log,msg:'notice'"
"#;

/// An `http-response` NOTIFY of `body` (status 200) for a request with
/// headers in this wire order.
fn resp_req(body: &[u8]) -> Request {
    let mut r = Request {
        msg: "http-response".into(),
        body: body.to_vec(),
        ..Default::default()
    };
    r.fields.insert("method".into(), Value::Str("GET".into()));
    r.fields.insert("uri".into(), Value::Str("/page".into()));
    r.fields.insert("status".into(), Value::Uint(200));
    r.fields.insert("request-id".into(), Value::Str("rid-0002".into()));
    r.fields.insert(
        "req-headers".into(),
        Value::Kvl(vec![
            ("x-b".into(), Value::Str("1".into())),
            ("host".into(), Value::Str("shop.example".into())),
            ("x-a".into(), Value::Str("2".into())),
            ("x-b".into(), Value::Str("3".into())),
        ]),
    );
    r.headers.insert("content-type".into(), vec!["text/html".into()]);
    r.headers.insert("server".into(), vec!["up".into()]);
    r
}

const TAGGED: &str = r#"
SecRuleEngine On
SecComponentSignature "OWASP_CRS/4.0.0"
SecRule ARGS "@contains evil" \
    "id:1,phase:2,deny,status:403,msg:'evil arg',logdata:'got %{MATCHED_VAR}',\
severity:2,ver:'crs/4',rev:'3',tag:'attack',tag:'paranoia-level/1',\
maturity:9,accuracy:8,setvar:tx.anomaly_score=+5"
"#;

#[tokio::test]
async fn denied_request_record_follows_the_field_table() {
    let (w, rx) = audited(TAGGED);
    let v = w.handle(&full_req("/x?q=evil")).await;
    assert_eq!(v.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let ts = r["transaction"]["time_stamp"].as_str().unwrap();
    assert_eq!(ts.len(), 24);
    // the whole line: every key in the table's order, request headers
    // sorted (the SDK hands them over as a map)
    let want = format!(
        concat!(
            r#"{{"transaction":{{"client_ip":"192.0.2.7","time_stamp":"{ts}","#,
            r#""server_id":"waf-host","client_port":40000,"host_ip":"::1","host_port":443,"#,
            r#""unique_id":"rid-0001","is_interrupted":true,"#,
            r#""request":{{"method":"GET","http_version":"1.1","hostname":"shop.example","#,
            r#""uri":"/x?q=evil","headers":{{"accept":"a/b, c/d","user-agent":"curl/8"}}}},"#,
            r#""response":{{"http_code":403}},"#,
            r#""producer":{{"modsecurity":"{producer}","connector":"xngin","#,
            r#""secrules_engine":"On","components":["OWASP_CRS/4.0.0"]}},"#,
            r#""messages":[{{"message":"evil arg","details":{{"#,
            r#""match":"Matched variable `ARGS:q' (Value: `evil')","ruleId":"1","rev":"3","#,
            r#""ver":"crs/4","tags":["attack","paranoia-level/1"],"data":"got evil","#,
            r#""severity":"2","maturity":"9","accuracy":"8"}}}}],"#,
            r#""crs_waf":{{"profile":"p","stream":"request","score":5,"phase":2}}}}}}"#
        ),
        ts = ts,
        producer = concat!("crs_waf ", env!("CARGO_PKG_VERSION")),
    );
    assert_eq!(recs[0], want);
}

#[tokio::test]
async fn detection_only_record_is_not_interrupted() {
    let (w, rx) = audited(r#"
SecRuleEngine DetectionOnly
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403,msg:'evil arg'"
"#);
    let v = w.handle(&bare_req("/x?q=evil")).await;
    assert_eq!(v.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    // absent, never empty: no addresses, host, version, headers,
    // components; no phase or reason without a deny
    let want = format!(
        concat!(
            r#"{{"transaction":{{"time_stamp":"{ts}","server_id":"waf-host","#,
            r#""unique_id":"{uid}","is_interrupted":false,"#,
            r#""request":{{"method":"GET","uri":"/x?q=evil"}},"response":{{"http_code":0}},"#,
            r#""producer":{{"modsecurity":"{producer}","connector":"xngin","#,
            r#""secrules_engine":"DetectionOnly"}},"#,
            r#""messages":[{{"message":"evil arg","details":{{"#,
            r#""match":"Matched variable `ARGS:q' (Value: `evil')","ruleId":"1"}}}}],"#,
            r#""crs_waf":{{"profile":"p","stream":"request","score":0}}}}}}"#
        ),
        ts = t["time_stamp"].as_str().unwrap(),
        uid = t["unique_id"].as_str().unwrap(),
        producer = concat!("crs_waf ", env!("CARGO_PKG_VERSION")),
    );
    assert_eq!(recs[0], want);
}

// --- records: relevance -------------------------------------------------

#[tokio::test]
async fn clean_request_writes_nothing() {
    let (w, rx) = audited(TAGGED);
    assert_eq!(w.handle(&full_req("/x?q=fine")).await.action, "allow");
    assert!(records(&rx).is_empty());
}

const QUIET: &str = r#"
SecRuleEngine On
SecRule ARGS:q "@contains quiet" "id:30,phase:2,pass,noauditlog,log,msg:'quiet'"
SecRule ARGS:r "@contains loud" "id:32,phase:2,pass,log,msg:'loud'"
"#;

#[tokio::test]
async fn noauditlog_message_alone_is_not_relevant() {
    let (w, rx) = audited(QUIET);
    assert_eq!(w.handle(&bare_req("/x?q=quiet")).await.action, "allow");
    assert!(records(&rx).is_empty());
    // a message for the audit log makes the record, and the noauditlog
    // one is written in it too
    assert_eq!(w.handle(&bare_req("/x?q=quiet&r=loud")).await.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    assert_eq!(rule_ids(&r["transaction"]), ["30", "32"]);
}

#[tokio::test]
async fn ctl_audit_engine_off_drops_a_denied_request() {
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /off" "id:40,phase:1,pass,nolog,ctl:auditEngine=Off"
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403,msg:'evil arg'"
"#);
    assert_eq!(w.handle(&bare_req("/off?q=evil")).await.action, "deny");
    assert!(records(&rx).is_empty());
    // the control is per transaction
    assert_eq!(w.handle(&bare_req("/on?q=evil")).await.action, "deny");
    assert_eq!(records(&rx).len(), 1);
}

#[tokio::test]
async fn ctl_audit_engine_on_records_a_clean_request() {
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /trace" "id:41,phase:1,pass,nolog,ctl:auditEngine=On"
"#);
    assert_eq!(w.handle(&bare_req("/trace")).await.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    assert_eq!(r["transaction"]["messages"], serde_json::json!([]));
    assert_eq!(r["transaction"]["is_interrupted"], false);
    assert_eq!(w.handle(&bare_req("/other")).await.action, "allow");
    assert!(records(&rx).is_empty());
}

#[tokio::test]
async fn ctl_audit_engine_relevant_only_keeps_filtering() {
    // phase 1 turns the log On for every request; a later
    // RelevantOnly takes it back to the relevance rule
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule REQUEST_URI "@rx ." "id:41,phase:1,pass,nolog,ctl:auditEngine=On"
SecRule ARGS:back "@streq 1" "id:42,phase:2,pass,nolog,ctl:auditEngine=RelevantOnly"
SecRule ARGS:q "@contains quiet" "id:30,phase:2,pass,noauditlog,log,msg:'quiet'"
SecRule ARGS:r "@contains loud" "id:32,phase:2,pass,log,msg:'loud'"
"#);
    w.handle(&bare_req("/x")).await;
    assert_eq!(records(&rx).len(), 1, "On: a clean request is kept");
    w.handle(&bare_req("/x?back=1")).await;
    w.handle(&bare_req("/x?back=1&q=quiet")).await;
    assert!(records(&rx).is_empty());
    w.handle(&bare_req("/x?back=1&r=loud")).await;
    assert_eq!(records(&rx).len(), 1);
}

#[tokio::test]
async fn own_403_for_a_truncated_body_is_recorded() {
    let (w, rx) = audited(TAGGED);
    let mut r = bare_req("/upload");
    r.fields.insert("method".into(), Value::Str("POST".into()));
    r.body_truncated = true;
    // at NOTIFY time (the SDK then never calls handle)
    let e = w.early_verdict(&r).await.expect("truncated denies early");
    assert_eq!(e.status, Some(403));
    // and at LAST, where handle decides
    let h = w.handle(&r).await;
    assert_eq!(h.status, Some(403));
    let recs = records(&rx);
    assert_eq!(recs.len(), 2, "{recs:?}");
    for rec in &recs {
        let r = parse(rec);
        let t = &r["transaction"];
        assert_eq!(t["is_interrupted"], true);
        assert_eq!(t["response"]["http_code"], 403);
        assert_eq!(t["request"]["method"], "POST");
        assert_eq!(
            t["crs_waf"],
            serde_json::json!({
                "profile": "p", "stream": "request", "score": 0,
                "reason": "crs-waf: request body truncated"
            })
        );
        has(
            rec,
            r#""crs_waf":{"profile":"p","stream":"request","score":0,"reason":"#,
        );
    }
}

#[tokio::test]
async fn own_403_for_truncated_headers_is_recorded() {
    let (w, rx) = audited(TAGGED);
    let mut r = bare_req("/x");
    r.headers_truncated = true;
    r.body_truncated = true;
    let e = w.early_verdict(&r).await.expect("truncated denies early");
    assert_eq!(e.reason.as_deref(), Some("crs-waf: request headers truncated"));
    let h = w.handle(&r).await;
    assert_eq!(h.status, Some(403));
    assert_eq!(h.reason.as_deref(), Some("crs-waf: request headers truncated"));
    let recs = records(&rx);
    assert_eq!(recs.len(), 2, "{recs:?}");
    for rec in &recs {
        let t = &parse(rec)["transaction"];
        assert_eq!(t["is_interrupted"], true);
        assert_eq!(t["response"]["http_code"], 403);
        assert_eq!(t["crs_waf"]["reason"], "crs-waf: request headers truncated");
    }
}

#[tokio::test]
async fn own_403_for_an_undecodable_response_is_recorded() {
    let (w, rx) = audited(RESP);
    let mut r = resp_req(b"not gzip at all");
    r.headers.insert("content-encoding".into(), vec!["gzip".into()]);
    let v = w.handle(&r).await;
    assert_eq!(v.status, Some(403));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["is_interrupted"], true);
    assert_eq!(t["response"]["http_code"], 403);
    assert_eq!(t["messages"], serde_json::json!([]));
    has(
        &recs[0],
        r#""crs_waf":{"profile":"p","stream":"response","score":0,"reason":"#,
    );
    assert_eq!(t["crs_waf"]["stream"], "response");
    assert_eq!(t["crs_waf"]["reason"], v.reason.as_deref().unwrap());
}

#[tokio::test]
async fn own_403_after_a_phase2_ctl_rule_engine_on_is_recorded() {
    // DetectionOnly after phase 1 waived the truncated body's 403; a
    // phase-2 ctl turned the engine On, so the 403 stands, recorded
    let (w, rx) = audited(&format!("{}{}", CUT.replace("{engine}", "DetectionOnly"), r#"
SecRule REQUEST_HEADERS:X-Enforce "@streq 1" "id:61,phase:2,pass,nolog,ctl:ruleEngine=On"
"#));
    let mut r = cut_post(b"benign prefix");
    r.headers.insert("x-enforce".into(), vec!["1".into()]);
    assert!(w.early_verdict(&r).await.is_none());
    let v = w.handle(&r).await;
    assert_eq!((v.status, v.reason.as_deref()),
               (Some(403), Some("crs-waf: request body truncated")));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let t = &parse(&recs[0])["transaction"];
    assert_eq!(t["is_interrupted"], true);
    assert_eq!(t["response"]["http_code"], 403);
    assert_eq!(t["producer"]["secrules_engine"], "On");
    assert_eq!(t["crs_waf"]["reason"], "crs-waf: request body truncated");
}

/// A request-body rule (7) and a response-body rule (5) under
/// `SecRuleEngine {engine}`.
const CUT: &str = r#"
SecRuleEngine {engine}
SecRequestBodyAccess On
SecResponseBodyAccess On
SecRule REQUEST_BODY "@contains evil" "id:7,phase:2,deny,status:403,msg:'evil body'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403,msg:'leak'"
"#;

/// What crs_waf would deny on its own under `SecRuleEngine On`: a cut
/// body with a match in its prefix, a cut head, an undecodable response.
async fn own_deny_cases(w: &CrsWaf) -> [xngin_rs::Verdict; 3] {
    let r = cut_post(b"an evil prefix");
    // at NOTIFY time: no verdict, no record
    assert!(w.early_verdict(&r).await.is_none());
    let body = w.handle(&r).await;
    let mut r = bare_req("/x");
    r.headers_truncated = true;
    let head = w.handle(&r).await;
    let mut r = resp_req(b"not gzip at all");
    r.headers.insert("content-encoding".into(), vec!["gzip".into()]);
    let resp = w.handle(&r).await;
    for v in [&body, &head, &resp] {
        assert_eq!((v.action.as_str(), v.status), ("allow", None), "{:?}", v.reason);
    }
    [body, head, resp]
}

#[tokio::test]
async fn detection_only_records_the_allow_with_the_own_deny_reason() {
    // a crs_waf extension: v3 writes nothing for a DetectionOnly
    // body-limit overrun
    let (w, rx) = audited(&CUT.replace("{engine}", "DetectionOnly"));
    let [_, _, resp] = own_deny_cases(&w).await;
    let recs = records(&rx);
    assert_eq!(recs.len(), 3, "{recs:?}");
    let ts: Vec<Json> = recs.iter().map(|l| parse(l)["transaction"].clone()).collect();
    for t in &ts {
        assert_eq!(t["is_interrupted"], false, "{t}");
        assert_eq!(t["producer"]["secrules_engine"], "DetectionOnly", "{t}");
        assert!(t["crs_waf"].get("phase").is_none(), "{t}");
    }
    // the match in the cut body's prefix is logged
    assert_eq!(rule_ids(&ts[0]), ["7"]);
    assert_eq!(ts[0]["response"], serde_json::json!({"http_code": 0}));
    assert_eq!(
        ts[0]["crs_waf"],
        serde_json::json!({
            "profile": "p", "stream": "request", "score": 0,
            "reason": "crs-waf: request body truncated"
        })
    );
    assert_eq!(ts[1]["messages"], serde_json::json!([]));
    assert_eq!(ts[1]["response"], serde_json::json!({"http_code": 0}));
    assert_eq!(ts[1]["crs_waf"]["reason"], "crs-waf: request headers truncated");
    assert_eq!(ts[2]["response"]["http_code"], 200);
    assert_eq!(ts[2]["crs_waf"]["stream"], "response");
    assert_eq!(ts[2]["crs_waf"]["reason"], resp.reason.as_deref().unwrap());
}

#[tokio::test]
async fn engine_off_records_no_own_deny_reason() {
    // nothing runs in v3: no record, though the allows of a truncated
    // body or head say what was waived (nothing is decoded under Off)
    let (w, rx) = audited(&CUT.replace("{engine}", "Off"));
    let [body, head, resp] = own_deny_cases(&w).await;
    assert_eq!(body.reason.as_deref(), Some("crs-waf: request body truncated"));
    assert_eq!(head.reason.as_deref(), Some("crs-waf: request headers truncated"));
    assert_eq!(resp.reason, None);
    assert!(records(&rx).is_empty());
}

#[tokio::test]
async fn phase1_ctl_rule_engine_records_the_truncated_body_as_an_allow() {
    let (w, rx) = audited(&format!("{}{}", CUT.replace("{engine}", "On"), r#"
SecRule REQUEST_URI "@beginsWith /upload" "id:50,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
"#));
    let r = cut_post(b"an evil prefix");
    assert!(w.early_verdict(&r).await.is_none());
    assert!(records(&rx).is_empty());
    assert_eq!(w.handle(&r).await.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let t = &parse(&recs[0])["transaction"];
    assert_eq!(t["is_interrupted"], false);
    assert_eq!(t["producer"]["secrules_engine"], "DetectionOnly");
    assert_eq!(rule_ids(t), ["7"]);
    assert_eq!(t["crs_waf"]["reason"], "crs-waf: request body truncated");
}

/// A `--decode-request-body` CrsWaf on [`CUT`] under `engine` with a
/// 4 KiB decode cap, and its event log.
fn decoding(engine: &str) -> (CrsWaf, Receiver<String>) {
    let (mut w, rx) = audited(&CUT.replace("{engine}", engine));
    w.decode_request_body = true;
    w.max_decoded = 4096;
    (w, rx)
}

/// `len` bytes of gzip-coded text, `evil` at its start.
fn gz_evil(len: usize) -> Vec<u8> {
    let mut plain = vec![b'a'; len];
    plain[..4].copy_from_slice(b"evil");
    gz(&plain)
}

#[tokio::test]
async fn own_403_for_an_undecodable_or_capped_request_body_is_recorded() {
    let (w, rx) = decoding("On");
    let over = w.handle(&coded_post(&gz_evil(65536), "gzip")).await;
    let undec = w.handle(&coded_post(b"not gzip at all", "gzip")).await;
    let recs = records(&rx);
    assert_eq!(recs.len(), 2, "{recs:?}");
    for (rec, v) in recs.iter().zip([&over, &undec]) {
        assert_eq!(v.status, Some(403));
        let t = &parse(rec)["transaction"];
        assert_eq!(t["is_interrupted"], true);
        assert_eq!(t["response"]["http_code"], 403);
        assert_eq!(t["messages"], serde_json::json!([]));
        assert_eq!(t["crs_waf"]["stream"], "request");
        assert_eq!(t["crs_waf"]["reason"], v.reason.as_deref().unwrap());
    }
    assert_eq!(over.reason.as_deref(), Some("crs-waf: decoded request body over --max-decoded"));
    assert!(undec.reason.as_deref().unwrap().starts_with("crs-waf: undecodable"));
}

#[tokio::test]
async fn detection_only_records_the_request_decode_reason() {
    let (w, rx) = decoding("DetectionOnly");
    let over = w.handle(&coded_post(&gz_evil(65536), "gzip")).await;
    let undec = w.handle(&coded_post(b"benign, not gzip", "gzip")).await;
    let recs = records(&rx);
    assert_eq!(recs.len(), 2, "{recs:?}");
    let ts: Vec<Json> = recs.iter().map(|l| parse(l)["transaction"].clone()).collect();
    for (t, v) in ts.iter().zip([&over, &undec]) {
        assert_eq!(v.action, "allow");
        assert_eq!(t["is_interrupted"], false, "{t}");
        assert_eq!(t["response"], serde_json::json!({"http_code": 0}));
        assert_eq!(t["crs_waf"]["reason"], v.reason.as_deref().unwrap());
    }
    // the decoded prefix is scored
    assert_eq!(rule_ids(&ts[0]), ["7"]);
    assert_eq!(ts[1]["messages"], serde_json::json!([]));
    // Off: nothing runs, nothing recorded
    let (w, rx) = decoding("Off");
    w.handle(&coded_post(&gz_evil(65536), "gzip")).await;
    w.handle(&coded_post(b"not gzip at all", "gzip")).await;
    assert!(records(&rx).is_empty());
}

#[tokio::test]
async fn own_500_is_not_recorded() {
    let (w, rx) = audited(TAGGED);
    let mut r = bare_req("/x?q=evil");
    r.fields.insert(
        "vars".into(),
        Value::Kvl(vec![("waf_profile".into(), Value::Str("nope".into()))]),
    );
    assert_eq!(w.handle(&r).await.status, Some(500));
    r.body_truncated = true;
    // the truncated 403 with no profile to name: nothing either
    assert_eq!(w.early_verdict(&r).await.unwrap().status, Some(403));
    assert!(records(&rx).is_empty());
}

#[tokio::test]
async fn response_phase_ctl_audit_engine_on_records_a_clean_response() {
    // a matched rule that leaves no message (nolog) still makes the
    // response the record's when it turns the log On
    let (w, rx) = audited(r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@contains trace" "id:7,phase:4,pass,nolog,ctl:auditEngine=On"
"#);
    assert_eq!(w.handle(&resp_req(b"trace me")).await.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["messages"], serde_json::json!([]));
    assert_eq!(t["is_interrupted"], false);
    assert_eq!(t["response"]["http_code"], 200);
    assert_eq!(t["crs_waf"]["stream"], "response");
}

#[tokio::test]
async fn request_phase_ctl_audit_engine_on_leaves_a_clean_response_out() {
    // the replayed phase 1 turns the log On: the request's record has
    // it, a response no phase-3 or phase-4 rule matched gets none
    let (w, rx) = audited(r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule REQUEST_URI "@beginsWith /page" "id:41,phase:1,pass,nolog,ctl:auditEngine=On"
"#);
    assert_eq!(w.handle(&bare_req("/page")).await.action, "allow");
    assert_eq!(records(&rx).len(), 1);
    assert_eq!(w.handle(&resp_req(b"benign")).await.action, "allow");
    assert!(records(&rx).is_empty());
}

// --- records: decision points -------------------------------------------

#[tokio::test]
async fn early_deny_writes_one_record() {
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:2,phase:1,deny,status:403,msg:'scanner'"
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403,msg:'evil arg'"
"#);
    let mut r = bare_req("/post");
    r.fields.insert("method".into(), Value::Str("POST".into()));
    r.headers.insert("user-agent".into(), vec!["sqlmap/1".into()]);
    assert!(w.early_verdict(&r).await.is_some());
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let j = parse(&recs[0]);
    assert_eq!(j["transaction"]["crs_waf"]["phase"], 1);
    assert_eq!(j["transaction"]["messages"][0]["details"]["ruleId"], "2");

    // early_verdict None writes nothing; handle's deny writes the one
    let r = bare_req("/post?q=evil");
    assert!(w.early_verdict(&r).await.is_none());
    assert!(records(&rx).is_empty());
    assert_eq!(w.handle(&r).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let j = parse(&recs[0]);
    assert_eq!(j["transaction"]["crs_waf"]["phase"], 2);
}

#[tokio::test]
async fn response_record_holds_only_response_phase_messages() {
    let (w, rx) = audited(RESP);
    let v = w.handle(&resp_req(b"the secret page")).await;
    assert_eq!(v.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(
        rule_ids(t),
        ["5"],
        "the replayed phase-1 message is the request record's"
    );
    assert_eq!(t["unique_id"], "rid-0002");
    assert_eq!(t["is_interrupted"], true);
    assert_eq!(t["crs_waf"]["stream"], "response");
    assert_eq!(t["crs_waf"]["phase"], 4);
    assert_eq!(t["request"]["hostname"], "shop.example");
    // request headers in wire order, repeated names joined
    has(
        &recs[0],
        r#""headers":{"x-b":"1, 3","host":"shop.example","x-a":"2"}}"#,
    );
    has(
        &recs[0],
        r#""response":{"http_code":403,"headers":{"content-type":"text/html","server":"up"}},"#,
    );

    // not denied: the response's own status
    assert_eq!(w.handle(&resp_req(b"a notice")).await.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    assert_eq!(r["transaction"]["response"]["http_code"], 200);
    assert_eq!(r["transaction"]["is_interrupted"], false);
    assert_eq!(r["transaction"]["messages"][0]["details"]["ruleId"], "6");
}

#[tokio::test]
async fn response_record_shows_content_type_and_length_fields() {
    // nginx keeps both outside its header list: the NOTIFY carries them
    // in their own fields, and the record adds them where `headers`
    // lacks them, as leak_watch's does
    let (w, rx) = audited(RESP);
    let mut r = resp_req(b"the secret page");
    r.headers.remove("content-type");
    r.fields.insert("content-type".into(), Value::Str("text/html; charset=utf-8".into()));
    r.fields.insert("content-length".into(), Value::Uint(15));
    assert_eq!(w.handle(&r).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    has(
        &recs[0],
        concat!(
            r#""headers":{"server":"up","Content-Type":"text/html; charset=utf-8","#,
            r#""Content-Length":"15"}}"#
        ),
    );

    // a header of the name wins
    let mut r = resp_req(b"the secret page");
    r.fields.insert("content-type".into(), Value::Str("text/plain".into()));
    r.fields.insert("content-length".into(), Value::Uint(15));
    r.headers.insert("content-length".into(), vec!["15".into()]);
    assert_eq!(w.handle(&r).await.action, "deny");
    has(
        &records(&rx)[0],
        r#""headers":{"content-length":"15","content-type":"text/html","server":"up"}}"#,
    );
    // an empty Content-Type is written as sent, as leak_watch's
    let mut r = resp_req(b"the secret page");
    r.headers.clear();
    r.fields.insert("content-type".into(), Value::Str(String::new()));
    assert_eq!(w.handle(&r).await.action, "deny");
    has(&records(&rx)[0], r#""headers":{"Content-Type":""}}"#);
}

#[tokio::test]
async fn response_record_without_headers_leaves_them_out() {
    let (w, rx) = audited(RESP);
    let mut r = resp_req(b"the secret page");
    r.headers.clear();
    r.fields.remove("req-headers");
    assert_eq!(w.handle(&r).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    has(
        &recs[0],
        r#""request":{"method":"GET","uri":"/page"},"response":{"http_code":403},"#,
    );
}

#[tokio::test]
async fn odd_header_bytes_make_one_valid_line() {
    // the SDK hands over bytes that are not UTF-8 as U+FFFD; control
    // characters and line separators are escaped by the JSON
    let (w, rx) = audited(TAGGED);
    let mut r = full_req("/x?q=evil&\u{fffd}=1");
    let odd = "a\u{fffd}b\nc\r\u{2028}d\u{1}e\u{85}";
    r.headers.insert("x-\u{fffd}".into(), vec![odd.into(), "\"q\"\\".into()]);
    assert_eq!(w.handle(&r).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert!(!recs[0].contains(['\n', '\r', '\u{1}', '\u{85}', '\u{2028}', '\u{2029}']));
    let t = parse(&recs[0]);
    assert_eq!(
        t["transaction"]["request"]["headers"]["x-\u{fffd}"],
        format!("{odd}, \"q\"\\").as_str()
    );
    assert_eq!(t["transaction"]["request"]["uri"], "/x?q=evil&\u{fffd}=1");
}

#[test]
fn full_queue_drops_records_not_verdicts() {
    let (w, rx) = audited(TAGGED);
    let counts = w.audit.as_ref().unwrap().counts();
    bounded(move || {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            for _ in 0..EVENT_QUEUE + 2 {
                assert_eq!(w.handle(&bare_req("/x?q=evil")).await.action, "deny");
            }
        })
    });
    assert_eq!(counts.queued(), EVENT_QUEUE as u64 + 2);
    assert_eq!(counts.dropped(), 2);
    assert_eq!(records(&rx).len(), EVENT_QUEUE);
}

#[tokio::test]
async fn response_without_a_response_phase_match_writes_nothing() {
    let (w, rx) = audited(RESP);
    assert_eq!(w.handle(&resp_req(b"benign")).await.action, "allow");
    assert!(records(&rx).is_empty());
}

#[tokio::test]
async fn unique_id_is_the_request_id_else_the_library_id() {
    let (w, rx) = audited(TAGGED);
    w.handle(&full_req("/x?q=evil")).await;
    let mut r = full_req("/x?q=evil");
    r.fields.remove("request-id");
    w.handle(&r).await;
    r.fields.insert("request-id".into(), Value::Str(String::new()));
    w.handle(&r).await;
    let ids: Vec<String> = records(&rx)
        .iter()
        .map(|l| parse(l)["transaction"]["unique_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[0], "rid-0001");
    assert!(!ids[1].is_empty() && ids[1] != "rid-0001");
    assert!(!ids[2].is_empty() && ids[2] != ids[1], "one library id per transaction");
}

#[tokio::test]
async fn redirect_is_interrupted_with_its_status() {
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule ARGS "@contains go" "id:8,phase:2,redirect:/blocked,msg:'sent away'"
"#);
    let v = w.handle(&bare_req("/x?q=go")).await;
    assert_eq!((v.action.as_str(), v.status), ("redirect", Some(302)));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["is_interrupted"], true);
    assert_eq!(t["response"]["http_code"], 302);
    assert_eq!(t["crs_waf"]["phase"], 2);
    assert_eq!(t["messages"][0]["details"]["ruleId"], "8");
}

#[tokio::test]
async fn response_header_rule_deny_is_phase_3() {
    let (w, rx) = audited(r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule REQUEST_URI "@beginsWith /" "id:10,phase:1,pass,log,msg:'request seen'"
SecRule RESPONSE_HEADERS:Server "@streq up" "id:9,phase:3,deny,status:403,msg:'bad server'"
"#);
    assert_eq!(w.handle(&resp_req(b"page")).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["crs_waf"]["phase"], 3);
    assert_eq!(t["crs_waf"]["stream"], "response");
    assert_eq!(rule_ids(t), ["9"]);
    assert_eq!(t["messages"][0]["message"], "bad server");
}

#[tokio::test]
async fn detection_only_response_record_has_the_response_status() {
    let (w, rx) = audited(&RESP.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"));
    let v = w.handle(&resp_req(b"the secret page")).await;
    assert_eq!(v.action, "allow");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["producer"]["secrules_engine"], "DetectionOnly");
    assert_eq!(t["is_interrupted"], false);
    assert_eq!(t["response"]["http_code"], 200);
    assert_eq!(t["messages"].as_array().unwrap().len(), 1);
    assert_eq!(t["messages"][0]["details"]["ruleId"], "5");
    has(&recs[0], r#""crs_waf":{"profile":"p","stream":"response","score":0}}}"#);
}

/// The verdict of `r` and the `crs_waf.score` of its one record.
async fn scored(w: &CrsWaf, rx: &Receiver<String>, r: &Request) -> (Option<i64>, i64) {
    let v = w.handle(r).await;
    let recs = records(rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let score = parse(&recs[0])["transaction"]["crs_waf"]["score"].as_i64().unwrap();
    (v.score, score)
}

#[tokio::test]
async fn record_score_is_the_verdicts() {
    let (w, rx) = audited(CRS_SHAPED);
    // request deny (949110, phase 2) and allow: the inbound score
    assert_eq!(scored(&w, &rx, &bare_req("/x?a=evil&b=odd")).await, (Some(8), 8));
    assert_eq!(scored(&w, &rx, &bare_req("/x?b=odd")).await, (Some(3), 3));
    // response deny (959100, phase 4) and allow: the outbound score
    assert_eq!(scored(&w, &rx, &resp_req(b"the secret notice")).await, (Some(6), 6));
    assert_eq!(scored(&w, &rx, &resp_req(b"a notice")).await, (Some(2), 2));
    // a response the request replay denied: the inbound score
    assert_eq!(scored(&w, &rx, &evil_replay(b"the secret page")).await, (Some(5), 5));
    // DetectionOnly: the allow carries what the deny would have
    let (w, rx) = audited(&CRS_SHAPED.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"));
    assert_eq!(scored(&w, &rx, &bare_req("/x?a=evil&b=odd")).await, (Some(8), 8));
    assert_eq!(scored(&w, &rx, &resp_req(b"the secret notice")).await, (Some(6), 6));
}

#[tokio::test]
async fn own_403_record_score_follows_the_stream() {
    // crs_waf's own 403 carries no score; its record has the stream's
    // blocking score so far: the inbound sum of phase 1 for a truncated
    // request body, the outbound sum of phase 3 for an undecodable
    // response (not TX:anomaly_score, unset, nor the other stream's)
    let (w, rx) = audited(CRS_SHAPED);
    let mut r = cut_post(b"a prefix");
    r.headers.insert("x-evil".into(), vec!["yes".into()]);
    let v = w.handle(&r).await;
    assert_eq!((v.status, v.score, v.reason.as_deref()),
               (Some(403), None, Some("crs-waf: request body truncated")));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(parse(&recs[0])["transaction"]["crs_waf"]["score"], 5);
    let mut r = resp_req(b"not gzip at all");
    r.headers.insert("content-encoding".into(), vec!["gzip".into()]);
    r.headers.insert("x-leak".into(), vec!["yes".into()]);
    let v = w.handle(&r).await;
    assert_eq!((v.status, v.score), (Some(403), None));
    assert!(v.reason.as_deref().unwrap().starts_with("crs-waf: undecodable"));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(parse(&recs[0])["transaction"]["crs_waf"]["score"], 1);
}

// --- records: caps ------------------------------------------------------

#[test]
fn capped_cuts_at_512_bytes_on_a_char_boundary() {
    let short = "x".repeat(512);
    assert_eq!(events::capped(&short), short);
    // é is 2 bytes at 511..513: the cut moves back to 511
    let s = format!("{}é{}", "a".repeat(511), "b".repeat(100));
    assert_eq!(s.len(), 613);
    assert_eq!(
        events::capped(&s),
        format!("{} (102 characters omitted)", "a".repeat(511))
    );
    let s = "c".repeat(600);
    assert_eq!(
        events::capped(&s),
        format!("{} (88 characters omitted)", "c".repeat(512))
    );
}

#[tokio::test]
async fn long_rule_texts_are_capped() {
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'"
"#);
    let long = format!("evil{}%C3%A9{}", "a".repeat(507), "b".repeat(100));
    assert_eq!(w.handle(&bare_req(&format!("/x?q={long}"))).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let m = &r["transaction"]["messages"][0];
    let want = format!("evil{} (102 characters omitted)", "a".repeat(507));
    assert_eq!(m["message"], want.as_str());
    assert_eq!(m["details"]["data"], want.as_str());
    assert_eq!(
        m["details"]["match"],
        format!("Matched variable `ARGS:q' (Value: `{want}')").as_str()
    );
}

#[tokio::test]
async fn long_matched_variable_names_are_capped() {
    // a body or query argument's name is the client's, and as long as
    // the body may be: cut like the value
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403,msg:'evil arg'"
"#);
    let name = "a".repeat(600);
    assert_eq!(w.handle(&bare_req(&format!("/x?{name}=evil"))).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let var = format!("ARGS:{} (93 characters omitted)", "a".repeat(507));
    assert_eq!(
        r["transaction"]["messages"][0]["details"]["match"],
        format!("Matched variable `{var}' (Value: `evil')").as_str()
    );
}

// --- records: the response's request replay ------------------------------

/// [`resp_req`] of `body` for a request whose last header is
/// `X-Evil: yes`.
fn evil_replay(body: &[u8]) -> Request {
    let mut r = resp_req(body);
    let Some(Value::Kvl(p)) = r.fields.get_mut("req-headers") else {
        panic!("resp_req sends req-headers");
    };
    p.push(("x-evil".into(), Value::Str("yes".into())));
    r
}

#[tokio::test]
async fn response_denied_by_the_request_replay_names_its_rule() {
    // the request stream did not run crs_waf (or failed open): the
    // replay of phase 1 denies, phases 3 and 4 never run, and the
    // response record holds the message that decided
    let (w, rx) = audited(r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule REQUEST_HEADERS:X-Evil "@streq yes" "id:2,phase:1,deny,status:406,msg:'evil header'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403,msg:'leak'"
"#);
    let v = w.handle(&evil_replay(b"the secret page")).await;
    assert_eq!((v.action.as_str(), v.status), ("deny", Some(406)));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["messages"][0]["details"]["ruleId"], "2");
    assert_eq!(t["messages"].as_array().unwrap().len(), 1);
    assert_eq!(t["crs_waf"]["stream"], "response");
    assert_eq!(t["crs_waf"]["phase"], 1);
    assert_eq!(t["is_interrupted"], true);
    assert_eq!(t["response"]["http_code"], 406);
}

#[tokio::test]
async fn undecodable_response_after_a_replay_deny_is_the_rules() {
    // the body is not decoded after the replay's deny: the rule's
    // verdict stands, and its record names the rule and its phase
    let (w, rx) = audited(r#"
SecRuleEngine On
SecRule REQUEST_HEADERS:X-Evil "@streq yes" "id:2,phase:1,deny,status:406,msg:'evil header'"
"#);
    let mut r = evil_replay(b"not gzip at all");
    r.headers.insert("content-encoding".into(), vec!["gzip".into()]);
    let v = w.handle(&r).await;
    assert_eq!((v.action.as_str(), v.status, v.reason.as_deref()),
               ("deny", Some(406), Some("evil header")));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(t["messages"][0]["details"]["ruleId"], "2");
    assert_eq!(t["messages"].as_array().unwrap().len(), 1);
    assert!(t["crs_waf"].get("reason").is_none(), "{t}");
    assert_eq!(t["crs_waf"]["phase"], 1);
    assert_eq!(t["response"]["http_code"], 406);
}

#[tokio::test]
async fn undecodable_response_after_a_phase3_deny_is_the_rules() {
    // a phase-3 deny skips the decode step too: the record names the
    // rule and its phase, with no decode reason
    let (w, rx) = audited(r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule REQUEST_URI "@beginsWith /" "id:10,phase:1,pass,log,msg:'request seen'"
SecRule RESPONSE_STATUS "@streq 503" "id:9,phase:3,deny,status:502,msg:'upstream down'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403,msg:'leak'"
"#);
    let mut r = resp_req(b"not gzip at all");
    r.fields.insert("status".into(), Value::Uint(503));
    r.headers.insert("content-encoding".into(), vec!["gzip".into()]);
    let v = w.handle(&r).await;
    assert_eq!((v.action.as_str(), v.status, v.reason.as_deref()),
               ("deny", Some(502), Some("upstream down")));
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = parse(&recs[0]);
    let t = &r["transaction"];
    assert_eq!(rule_ids(t), ["9"]);
    assert!(t["crs_waf"].get("reason").is_none(), "{t}");
    assert_eq!(t["crs_waf"]["phase"], 3);
    assert_eq!(t["crs_waf"]["stream"], "response");
    assert_eq!(t["is_interrupted"], true);
    assert_eq!(t["response"]["http_code"], 502);
}

#[tokio::test]
async fn the_event_log_leaves_verdicts_as_they_are() {
    // with --events the response's replay messages and matches are read
    // between phases 2 and 3: the verdicts must not change
    let detect = RESP.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly");
    for conf in [RESP, detect.as_str()] {
        let (with, _rx) = audited(conf);
        let without = crs_waf(conf, None);
        for body in [&b"the secret notice"[..], b"a notice", b"benign"] {
            let a = with.handle(&resp_req(body)).await;
            let b = without.handle(&resp_req(body)).await;
            let shape = |v: &xngin_rs::Verdict| {
                (v.action.clone(), v.status, v.reason.clone(), v.score, v.vars.clone())
            };
            assert_eq!(shape(&a), shape(&b), "{conf} {body:?}");
        }
    }
}

// --- records: taps --------------------------------------------------------

#[tokio::test]
async fn request_tap_deny_has_no_response_code() {
    // xngin_mode async: the verdict is never enforced, and no response
    // exists yet
    let (w, rx) = audited(TAGGED);
    let mut r = full_req("/x?q=evil");
    r.async_mode = true;
    assert_eq!(w.handle(&r).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let j = parse(&recs[0]);
    assert_eq!(j["transaction"]["is_interrupted"], false);
    assert_eq!(j["transaction"]["response"]["http_code"], 0);
    assert_eq!(j["transaction"]["crs_waf"]["phase"], 2);
}

#[tokio::test]
async fn tap_deny_is_not_interrupted() {
    let (w, rx) = audited(RESP);
    let mut r = resp_req(b"the secret page");
    r.async_mode = true;
    assert_eq!(w.handle(&r).await.action, "deny");
    let recs = records(&rx);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let j = parse(&recs[0]);
    assert_eq!(j["transaction"]["is_interrupted"], false);
    // the status the client got: a tap's deny is not enforced
    assert_eq!(j["transaction"]["response"]["http_code"], 200);
    assert_eq!(j["transaction"]["crs_waf"]["phase"], 4);
}

// --- the stop, in a child process -----------------------------------------

/// Whether this is the child of [`in_child`].
fn is_child() -> bool {
    std::env::var_os("CRS_WAF_EVENTS_CHILD").is_some()
}

/// Run test `name` of this binary alone in a child process: for code
/// that exits the process, or that needs the process-wide statics
/// fresh. (exit code, the child's `crs_waf:` stderr lines)
fn in_child(name: &str) -> (Option<i32>, Vec<String>) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env("CRS_WAF_EVENTS_CHILD", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let says = err
        .lines()
        .filter(|l| l.starts_with("crs_waf:"))
        .map(String::from)
        .collect();
    (out.status.code(), says)
}

#[test]
fn write_failure_said_once() {
    if is_child() {
        let e = || std::io::Error::other("disk full");
        events::write_failed(e());
        events::write_failed(e());
        // a failing put counts too, and does not panic
        let c = Calls {
            fail: true,
            ..Default::default()
        };
        let mut w = BufWriter::with_capacity(0, events::Sink::new(c));
        events::put(&mut w, "x".into());
        assert_eq!(WRITE_ERRORS.load(Relaxed), 3);
        return;
    }
    let (code, says) = in_child("write_failure_said_once");
    assert_eq!(code, Some(0), "{says:?}");
    assert_eq!(
        says,
        ["crs_waf: event write failed: disk full (further failures are counted at the stop)"]
    );
}

#[test]
fn stop_counts_dropped_records_and_failed_writes() {
    if is_child() {
        let d = scratch("stop-drops");
        let (ev, rx) = events::channel();
        let counts = ev.counts();
        // the writer is not running yet: the queue fills
        for i in 0..EVENT_QUEUE + 2 {
            ev.send(format!("{i}"));
        }
        let out = events::open(d.join("ev").to_str().unwrap()).unwrap();
        let writer = events::start_writer(rx, out);
        drop(ev);
        let e = || std::io::Error::other("disk full");
        events::write_failed(e());
        events::write_failed(e());
        events::finish(writer, &counts);
        std::fs::remove_dir_all(&d).unwrap();
        return;
    }
    let (code, says) = in_child("stop_counts_dropped_records_and_failed_writes");
    assert_eq!(code, Some(0), "{says:?}");
    assert_eq!(
        says,
        [
            "crs_waf: event write failed: disk full (further failures are counted at the stop)",
            "crs_waf: 2 events dropped: the queue was full or the writer gone",
            "crs_waf: 2 event writes failed",
        ]
    );
}

#[test]
fn clean_stop_says_nothing() {
    if is_child() {
        let d = scratch("stop-clean");
        let (ev, rx) = events::channel();
        let counts = ev.counts();
        let out = events::open(d.join("ev").to_str().unwrap()).unwrap();
        let writer = events::start_writer(rx, out);
        ev.send("x".into());
        drop(ev);
        events::finish(writer, &counts);
        std::fs::remove_dir_all(&d).unwrap();
        return;
    }
    let (code, says) = in_child("clean_stop_says_nothing");
    assert_eq!(code, Some(0), "{says:?}");
    assert!(says.is_empty(), "{says:?}");
}

#[test]
fn stop_after_a_writer_panic_exits_1() {
    if is_child() {
        let writer = std::thread::spawn(|| panic!("the sink broke"));
        events::finish(writer, &events::Counts::default());
        unreachable!("finish exits");
    }
    let (code, says) = in_child("stop_after_a_writer_panic_exits_1");
    assert_eq!(code, Some(1), "{says:?}");
    assert_eq!(says, ["crs_waf: the event writer panicked"]);
}
