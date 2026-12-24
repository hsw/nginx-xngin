//! Unit tests for the example agents' event writer
//! (examples/common/event_log.rs): `address`, `put`, `open`, `reopen`
//! and the writer thread, how a line cut by a failed write is kept apart
//! from the next one, the unix socket output against a listener of the
//! test, and what goes to stderr.

#[allow(dead_code)]
#[path = "../examples/common/event_log.rs"]
mod events;

use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use events::{Address, Output, REOPEN, WRITER_BATCH, WRITE_ERRORS, WRITTEN};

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
        "event-log-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The writer thread's buffered output over `out`.
fn writer(out: impl Write + Send + 'static) -> events::Writer {
    BufWriter::new(events::Sink::new(Box::new(out)))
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

const WAIT: Duration = Duration::from_secs(30);

/// Poll `f` every 5 ms until it holds; false after 30 s, which only a
/// broken writer takes, not a loaded machine.
fn until(mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while !f() {
        if t.elapsed() > WAIT {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// `--events to`, opened.
fn open(to: &str) -> Result<Output, String> {
    events::open(&events::address(to).unwrap())
}

/// One line written to `path` through `open` and the writer thread.
fn write_through(path: &str, line: &str) {
    let (tx, rx) = sync_channel(1);
    let writer = events::start_writer(rx, open(path).unwrap());
    tx.send(line.to_string()).unwrap();
    drop(tx);
    writer.join().unwrap();
}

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

#[test]
fn a_line_cut_by_a_failed_write_does_not_take_the_next_one() {
    let _g = globals();
    let p = Partial::default();
    let mut w = writer(p.clone());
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
    let mut w = writer(p.clone());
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
    let mut w = writer(p.clone());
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
    let mut w = writer(Capped { f, left: 100 });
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
    let mut w = writer(Capped { f, left: 100 });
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
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, open(p.to_str().unwrap()).unwrap());
    tx.send("a0".into()).unwrap();
    assert!(until(|| WRITTEN.load(Relaxed) == written + 1));
    // a SIGHUP with no rotation: the writer ended a line in this file
    REOPEN.store(true, Relaxed);
    assert!(until(|| !REOPEN.load(Relaxed)));
    tx.send("b0".into()).unwrap();
    drop(tx);
    writer.join().unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "a0\nb0\n");
    std::fs::remove_dir_all(&d).unwrap();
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
    let e = open(ps).err().expect("a missing directory fails");
    assert!(e.starts_with(&format!("{ps}: ")), "{e}");
    assert!(e.contains("No such file or directory"), "{e}");
    assert!(!e.contains('\n'));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn reopen_keeps_the_old_writer_when_the_open_fails() {
    let c = Calls::default();
    let mut w = writer(c.clone());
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
    let mut w = writer(c.clone());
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
    let mut w = writer(c.clone());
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
    let mut w = writer(c.clone());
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

#[test]
fn writer_writes_every_line_and_ends_with_the_sender() {
    let _g = globals();
    let written = WRITTEN.load(Relaxed);
    let d = scratch("writer");
    let p = d.join("events.log");
    // more than two batches
    let n = 2 * WRITER_BATCH as usize + 7;
    let (tx, rx) = sync_channel(n);
    let writer = events::start_writer(rx, open(p.to_str().unwrap()).unwrap());
    for i in 0..n {
        tx.send(format!("{{\"n\":{i}}}")).unwrap();
    }
    // dropping the only sender ends the writer once it drained
    drop(tx);
    writer.join().unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), n);
    for (i, l) in lines.iter().enumerate() {
        assert_eq!(*l, format!("{{\"n\":{i}}}"));
    }
    assert!(text.ends_with('\n'));
    assert_eq!(WRITTEN.load(Relaxed), written + n as u64);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn writer_reopens_on_request() {
    let _g = globals();
    let written = WRITTEN.load(Relaxed);
    let d = scratch("writer-reopen");
    let p = d.join("events.log");
    let rotated = d.join("events.log.1");
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, open(p.to_str().unwrap()).unwrap());
    for i in 0..3 {
        tx.send(format!("a{i}")).unwrap();
    }
    assert!(until(|| WRITTEN.load(Relaxed) == written + 3));
    std::fs::rename(&p, &rotated).unwrap();
    REOPEN.store(true, Relaxed);
    // the idle writer looks at REOPEN every tick and opens the path anew
    assert!(until(|| p.exists() && !REOPEN.load(Relaxed)));
    for i in 0..2 {
        tx.send(format!("b{i}")).unwrap();
    }
    drop(tx);
    writer.join().unwrap();
    assert_eq!(std::fs::read_to_string(&rotated).unwrap(), "a0\na1\na2\n");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "b0\nb1\n");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Set in the child process of [`child_stderr`]: the path given to it.
const CHILD_PATH: &str = "EVENT_LOG_TEST_PATH";

/// The path given to [`child_stderr`], in its child process only.
fn child_path() -> Option<PathBuf> {
    std::env::var_os(CHILD_PATH).map(PathBuf::from)
}

/// Run test `name` of this binary alone in a child process, which has to
/// pass: there the statics are fresh and stderr, returned line by line,
/// is only the writer's.
fn child_stderr(name: &str, path: &Path) -> Vec<String> {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD_PATH, path)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    err.lines().map(String::from).collect()
}

#[test]
fn messages_name_no_agent() {
    if let Some(d) = child_path() {
        let c = Calls {
            fail: true,
            ..Default::default()
        };
        let mut w = writer(c);
        w.write_all(b"stuck\n").unwrap();
        // a line break in the path does not split the line
        events::reopen(&mut w, d.join("missing/e\nv").to_str().unwrap());
        events::reopen(&mut w, d.join("e\r\nv").to_str().unwrap());
        // only the first failed write is said
        events::write_failed(std::io::Error::other("disk full"));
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
    let d = scratch("messages");
    let err = child_stderr("messages_name_no_agent", &d);
    let d_s = d.display();
    let want = [
        format!(
            r"reopen {d_s}/missing/e\nv: No such file or directory (os error 2); still writing to the old file"
        ),
        "event write failed: refused (further failures are counted)".to_string(),
        format!(
            r"reopen {d_s}/e\r\nv: the old file's buffered events did not flush; writing them to the new file"
        ),
    ];
    assert_eq!(err, want);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A path for a listener, in a fresh directory removed on drop. In /tmp:
/// a socket path is at most 103 bytes on macOS, whose temp_dir is long.
struct Sock(PathBuf);

impl Sock {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Relaxed);
        let d = PathBuf::from(format!("/tmp/event-log-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        Sock(d.join("s"))
    }

    fn listen(&self) -> UnixListener {
        UnixListener::bind(&self.0).unwrap()
    }

    fn output(&self) -> Output {
        socket_output(&self.0)
    }
}

impl Drop for Sock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// What `open` makes of a socket's address, with a short pause.
fn socket_output(path: &Path) -> Output {
    match open(&format!("unix:{}", path.display())).unwrap() {
        Output::Socket { path, .. } => Output::Socket {
            path,
            pause: Duration::from_millis(5),
        },
        Output::File { .. } => panic!("a file"),
    }
}

/// The next connection to `l`; one that never comes, or stops sending,
/// fails the test instead of hanging it.
fn accept(l: &UnixListener) -> BufReader<UnixStream> {
    l.set_nonblocking(true).unwrap();
    let mut conn = None;
    assert!(until(|| {
        conn = l.accept().ok();
        conn.is_some()
    }));
    let (c, _) = conn.unwrap();
    c.set_nonblocking(false).unwrap();
    c.set_read_timeout(Some(WAIT)).unwrap();
    BufReader::new(c)
}

/// One line of `c`, its newline included.
fn line(c: &mut BufReader<UnixStream>) -> String {
    let mut s = String::new();
    c.read_line(&mut s).unwrap();
    s
}

/// Everything up to the end of the connection.
fn rest(mut c: BufReader<UnixStream>) -> String {
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    s
}

/// `WRITTEN` and `WRITE_ERRORS`; the caller holds [`globals`].
fn counts() -> (u64, u64) {
    (WRITTEN.load(Relaxed), WRITE_ERRORS.load(Relaxed))
}

/// Wait until `n` more connects or writes have failed.
fn failures(n: u64) {
    let from = WRITE_ERRORS.load(Relaxed);
    assert!(until(|| WRITE_ERRORS.load(Relaxed) >= from + n));
}

/// A line no socket buffer holds: its write blocks until it is read.
fn huge(c: &str) -> String {
    format!("{{\"huge\":\"{}\"}}", c.repeat(8 << 20))
}

#[test]
fn address_tells_stdout_a_socket_and_a_file() {
    let of = |s| events::address(s).unwrap();
    assert_eq!(of("-"), Address::Stdout);
    assert_eq!(
        of("unix:/run/ev.sock"),
        Address::Unix("/run/ev.sock".into())
    );
    // the longest path that fits on macOS as well
    let long = format!("unix:/{}", "x".repeat(102));
    assert_eq!(of(&long), Address::Unix(long[5..].into()));
    for f in [
        "/var/log/ev.jsonl",
        "ev.jsonl",
        "./unix:/run/ev.sock",
        "./tcp:x",
        "unix",
        "tcp.jsonl",
    ] {
        assert_eq!(of(f), Address::File(f.into()));
    }
}

#[test]
fn a_bad_address_is_refused() {
    let long = format!("unix:/tmp/{}", "x".repeat(200));
    for a in [
        "unix:",
        "unix:ev.sock",
        "unix:./ev.sock",
        "unix:ev\r\n.sock",
        &long,
        "tcp:",
        "tcp:127.0.0.1:5170",
        "tls:",
        "tls:localhost:5170",
    ] {
        let e = events::address(a).unwrap_err();
        let shown = a.replace("\r\n", r"\r\n");
        let why = e
            .strip_prefix(&format!("{shown}: "))
            .expect("ADDRESS: reason");
        assert!(!why.is_empty() && !why.contains('\n'), "{e}");
    }
}

#[test]
fn socket_gets_every_line_in_order() {
    let _g = globals();
    let (written, errors) = counts();
    let s = Sock::new();
    let l = s.listen();
    let n = 2 * WRITER_BATCH as usize + 7;
    let (tx, rx) = sync_channel(n);
    let writer = events::start_writer(rx, s.output());
    let mut want = String::new();
    for i in 0..n {
        let line = format!("{{\"n\":{i}}}");
        want += &format!("{line}\n");
        tx.send(line).unwrap();
    }
    // a line of 1 MB, and one after it
    let big = format!("{{\"big\":\"{}\"}}", "x".repeat(1 << 20));
    want += &format!("{big}\nlast\n");
    tx.send(big).unwrap();
    tx.send("last".into()).unwrap();
    drop(tx);
    // not assert_eq: a failure would print the 1 MB
    assert!(rest(accept(&l)) == want);
    writer.join().unwrap();
    assert_eq!(counts(), (written + n as u64 + 2, errors));
}

#[test]
fn socket_waits_for_a_receiver_that_comes_later() {
    let _g = globals();
    let (written, errors) = counts();
    let s = Sock::new();
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, s.output());
    // it connects before there is an event, once
    assert!(until(|| counts().1 == errors + 1));
    tx.send("a".into()).unwrap();
    tx.send("b".into()).unwrap();
    // a stop: with a line left it goes on trying
    drop(tx);
    failures(3);
    assert!(!writer.is_finished());
    assert_eq!(counts().0, written);
    let l = s.listen();
    assert_eq!(rest(accept(&l)), "a\nb\n");
    writer.join().unwrap();
    assert_eq!(counts().0, written + 2);
}

#[test]
fn socket_writer_ends_without_a_receiver_when_nothing_is_queued() {
    let _g = globals();
    let (written, errors) = counts();
    let s = Sock::new();
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, s.output());
    drop(tx);
    assert!(until(|| writer.is_finished()));
    writer.join().unwrap();
    // the connect at the start failed, and no other was tried
    assert_eq!(counts(), (written, errors + 1));
}

#[test]
fn a_line_cut_by_a_lost_connection_is_sent_whole_on_the_next() {
    let _g = globals();
    let (written, errors) = counts();
    let s = Sock::new();
    let l = s.listen();
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, s.output());
    let mut c = accept(&l);
    tx.send("a".into()).unwrap();
    assert_eq!(line(&mut c), "a\n");
    let big = huge("x");
    tx.send(big.clone()).unwrap();
    tx.send("b".into()).unwrap();
    // the receiver goes away inside the line
    let mut start = [0; 1000];
    c.read_exact(&mut start).unwrap();
    assert!(start == big.as_bytes()[..1000]);
    assert_eq!(counts(), (written + 1, errors));
    drop(c);
    let mut c = accept(&l);
    assert!(line(&mut c) == big + "\n");
    assert_eq!(line(&mut c), "b\n");
    // and between two lines, all read: the next event connects again
    assert!(until(|| counts().0 == written + 3));
    drop(c);
    tx.send("c".into()).unwrap();
    drop(tx);
    assert_eq!(rest(accept(&l)), "c\n");
    writer.join().unwrap();
    // each line counted once, each lost connection once
    assert_eq!(counts(), (written + 4, errors + 2));
}

#[test]
fn a_receiver_that_does_not_read_fills_the_queue() {
    let _g = globals();
    let (written, errors) = counts();
    let s = Sock::new();
    let l = s.listen();
    let (tx, rx) = sync_channel(2);
    let writer = events::start_writer(rx, s.output());
    let big = huge("y");
    tx.try_send(big.clone()).unwrap();
    // its first byte is here: the writer is inside this line, and the
    // queue is empty
    let mut c = accept(&l);
    let mut first = [0; 1];
    c.read_exact(&mut first).unwrap();
    tx.try_send("a".into()).unwrap();
    tx.try_send("b".into()).unwrap();
    let full = tx.try_send("dropped".into());
    assert!(matches!(full, Err(TrySendError::Full(_))));
    assert_eq!(counts(), (written, errors));
    // it reads again: what was queued arrives
    drop(tx);
    assert!(rest(c) == format!("{}\na\nb\n", &big[1..]));
    writer.join().unwrap();
    assert_eq!(counts(), (written + 3, errors));
}

#[test]
fn a_sighup_keeps_the_connection() {
    let _g = globals();
    let (written, errors) = counts();
    let s = Sock::new();
    let l = s.listen();
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, s.output());
    let mut c = accept(&l);
    tx.send("a".into()).unwrap();
    assert_eq!(line(&mut c), "a\n");
    REOPEN.store(true, Relaxed);
    tx.send("b".into()).unwrap();
    drop(tx);
    assert_eq!(rest(c), "b\n");
    writer.join().unwrap();
    REOPEN.store(false, Relaxed);
    // accept() left the listener non-blocking
    let again = l.accept().err().map(|e| e.kind());
    assert_eq!(again, Some(std::io::ErrorKind::WouldBlock));
    assert_eq!(counts(), (written + 2, errors));
}

/// Whether a socket of mode 0 refuses this process: not root.
fn permissions_hold() -> bool {
    let s = Sock::new();
    let _l = s.listen();
    std::fs::set_permissions(&s.0, std::fs::Permissions::from_mode(0o0)).unwrap();
    UnixStream::connect(&s.0).is_err()
}

/// The child of [`socket_messages`]: the socket at `p` fails in every
/// way, one after the other, and works in the end. `p` is no [`Sock`]:
/// its drop would remove the parent's directory.
fn fail_and_recover(p: &Path) {
    let (tx, rx) = sync_channel(4);
    let writer = events::start_writer(rx, socket_output(p));
    // no socket: the start and each try with an event
    tx.send("canary 1".into()).unwrap();
    failures(4);
    // then one a killed receiver left, put there in one step
    let aside = p.with_extension("aside");
    drop(UnixListener::bind(&aside).unwrap());
    std::fs::rename(&aside, p).unwrap();
    failures(4);
    // then one this process may not use
    let l = UnixListener::bind(&aside).unwrap();
    if permissions_hold() {
        std::fs::set_permissions(&aside, std::fs::Permissions::from_mode(0o0)).unwrap();
        std::fs::rename(&aside, p).unwrap();
        failures(4);
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    } else {
        std::fs::rename(&aside, p).unwrap();
    }
    let mut c = accept(&l);
    assert_eq!(line(&mut c), "canary 1\n");
    assert!(until(|| WRITTEN.load(Relaxed) == 1));
    // a receiver that goes away, then takes connections and closes
    // them inside a line: that is no "connected"
    drop(c);
    let big = huge("canary 2");
    tx.send(big.clone()).unwrap();
    drop(tx);
    for _ in 0..3 {
        drop(accept(&l));
    }
    assert!(rest(accept(&l)) == big + "\n");
    writer.join().unwrap();
}

/// What connecting to a socket file nobody listens on says: its error
/// number is not the same on every system.
fn refused() -> String {
    let s = Sock::new();
    drop(s.listen());
    UnixStream::connect(&s.0).unwrap_err().to_string()
}

#[test]
fn socket_messages() {
    if let Some(p) = child_path() {
        return fail_and_recover(&p);
    }
    let s = Sock::new();
    // a line break in the path does not split the lines
    let err = child_stderr("socket_messages", &s.0.with_file_name("s\r\n1"));
    let shown = format!(r"{}\r\n1", s.0.display());
    let refused = format!("{}; events wait in the queue", refused());
    let mut want = vec![
        "No such file or directory (os error 2); events wait in the queue",
        &refused,
        "Permission denied (os error 13); events wait in the queue",
        "connected",
        "Broken pipe (os error 32); events wait in the queue",
        "connected",
    ];
    if !permissions_hold() {
        eprintln!("skipped: permissions do not stop this process (root?)");
        want.remove(2);
    }
    let want: Vec<String> = want
        .iter()
        .map(|w| format!("event socket {shown}: {w}"))
        .collect();
    assert_eq!(err, want);
}
