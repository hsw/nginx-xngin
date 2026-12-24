//! The event log of an agent (`--events PATH|unix:PATH|-`, see
//! [`address`]): one JSON line per event, written by a thread of its own
//! ([`start_writer`]) to a file, stdout or a unix socket. Not an example
//! of its own: an agent includes this file with `#[path]`.
//!
//! Each line and its newline go out in one write ([`put`]). A file is
//! reopened on SIGHUP ([`REOPEN`], [`reopen`]). A line a failed write cut
//! short is ended before the next one ([`Sink`]), so it never runs into
//! it, also when a SIGHUP reopens the path, carried bytes included, or a
//! start finds the file cut ([`file_sink`], [`reopen`]). A lost
//! connection to a socket is made again, and the line that failed is
//! sent again whole ([`write_socket`]).
//!
//! What goes to stderr from here names no agent and holds no part of an
//! event.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{SocketAddr, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

/// `eprintln!` that ignores a failed write: with stderr gone (a closed
/// pipe) a diagnostic is lost, but the event writer keeps running
/// instead of panicking.
macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// `path` as the messages here name it: a line break in it would split
/// the line.
pub fn shown(path: &str) -> String {
    path.replace('\n', "\\n").replace('\r', "\\r")
}

/// Failed event write and flush attempts (disk full, closed pipe, ...):
/// attempts, not lost events, since a failed flush may leave bytes
/// buffered that a later flush writes. A SIGHUP moves them to the new
/// file; at a stop the last flush is the last try. For a socket, failed
/// connects and writes: the line is sent again after each.
pub static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count a failed event write; the first failure is reported.
pub fn write_failed(e: std::io::Error) {
    if WRITE_ERRORS.fetch_add(1, Relaxed) == 0 {
        say!("event write failed: {e} (further failures are counted)");
    }
}

/// Write one event line, newline included, in one write. A line longer
/// than the buffer goes straight to the output, and a write that fails
/// there (a disk that fills up) may leave a part of it: the next line
/// then starts with a newline, so the cut line stays a line of its own.
/// A line still buffered after a failed flush needs none: the next
/// flush goes on with its rest.
pub fn put<W: Write>(w: &mut BufWriter<Sink<W>>, mut line: String) {
    if w.buffer().is_empty() && w.get_ref().cut {
        line.insert(0, '\n');
    }
    line.push('\n');
    if let Err(e) = w.write_all(line.as_bytes()) {
        write_failed(e);
    }
}

/// The output under the writer's buffer, which notes whether the last
/// byte it took ended a line (see [`put`]).
pub struct Sink<W> {
    out: W,
    /// the output ends inside a line
    cut: bool,
    /// dev and inode of the file it writes to, if [`file_sink`] made it
    file: Option<(u64, u64)>,
}

impl<W> Sink<W> {
    pub fn new(out: W) -> Self {
        Sink {
            out,
            cut: false,
            file: None,
        }
    }
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(b)?;
        if n > 0 {
            self.cut = b[n - 1] != b'\n';
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// The writer thread's output, buffered.
pub type Writer = BufWriter<Sink<Box<dyn Write + Send>>>;

/// The [`Sink`] for `f`, just opened on `path`: cut when the file
/// already ends inside a line, as a failed write leaves it, before a
/// SIGHUP that reopens the same file or in an earlier run. The last byte
/// is read through a second, read-only open of `path` (`f` is
/// write-only), used only if it is the same file. An empty file, and
/// anything but a regular file, end a line. A non-empty file whose last
/// byte cannot be read (a write-only file, say) keeps the cut of `was`,
/// the sink it replaces, when that wrote to the same file, and is cut
/// otherwise: taking a whole file for cut costs at most one empty line
/// before the next event, taking a cut file for whole would merge two.
fn file_sink(
    f: File,
    path: &str,
    was: Option<&Sink<Box<dyn Write + Send>>>,
) -> Sink<Box<dyn Write + Send>> {
    let m = f.metadata().ok();
    let file = m.as_ref().map(|m| (m.dev(), m.ino()));
    let last_cut = |m: &std::fs::Metadata| {
        let r = File::open(path).ok()?;
        let rm = r.metadata().ok()?;
        if (rm.dev(), rm.ino()) != (m.dev(), m.ino()) {
            return None;
        }
        let mut b = [0u8];
        (r.read_at(&mut b, m.len() - 1).ok()? == 1).then_some(b[0] != b'\n')
    };
    let cut = match m.filter(|m| m.is_file() && m.len() > 0) {
        None => false,
        Some(m) => last_cut(&m).unwrap_or_else(|| match was {
            Some(w) if w.file.is_some() && w.file == file => w.cut,
            _ => true,
        }),
    };
    Sink {
        out: Box::new(f),
        cut,
        file,
    }
}

/// Open `--events` for appending. A file it creates gets mode 0640 (less
/// the umask): events carry client addresses and full URIs. An existing
/// file keeps its mode.
fn open_events(path: &str) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
}

/// Events the writer has handed to the output: for a file in a batch it
/// finished (or failed to: see [`WRITE_ERRORS`]), for a socket each line
/// once it was written whole.
pub static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Set on SIGHUP: the writer reopens --events. A socket's writer does
/// not look at it.
pub static REOPEN: AtomicBool = AtomicBool::new(false);

/// How often the idle writer looks at [`REOPEN`].
pub const WRITER_TICK: Duration = Duration::from_millis(100);

/// The most event lines the writer takes from the queue before it
/// flushes and looks at [`REOPEN`]: a queue that never runs empty still
/// lets a rotation through.
pub const WRITER_BATCH: u64 = 256;

/// SIGHUP: go on in a fresh open of `path` (a rotation renamed the old
/// file), after writing to the old file what it still has buffered. If
/// that flush fails (a full disk, a file at its size cap), the failure
/// counts in [`WRITE_ERRORS`] and the bytes it left go to the new file
/// instead, ahead of the next event: the old fd is closed either way,
/// so a deleted or full old file cannot hold the agent. A `path` that
/// still names the old file (no rotation) keeps a line cut there apart
/// from the next one, also when the file is write-only ([`file_sink`]);
/// carried bytes go on with that line. A new file left cut gets a line
/// break before them.
/// If the open fails, keep writing to the old file, buffered bytes
/// included; the next SIGHUP tries again.
pub fn reopen(w: &mut Writer, path: &str) {
    let f = match open_events(path) {
        Ok(f) => f,
        Err(e) => {
            say!("reopen {}: {e}; still writing to the old file", shown(path));
            return;
        }
    };
    let flushed = w.flush();
    let new = file_sink(f, path, Some(w.get_ref()));
    // carried bytes go on with the old file's line only in that file
    let was = w.get_ref().file;
    let apart: &[u8] = if new.cut && !(was.is_some() && was == new.file) {
        b"\n"
    } else {
        b""
    };
    let old = std::mem::replace(w, BufWriter::new(new));
    if let Err(e) = flushed {
        write_failed(e);
        say!(
            "reopen {}: the old file's buffered events did not flush; writing them to the new file",
            shown(path)
        );
        // into_parts: dropping the old BufWriter would try its file once
        // more, uncounted
        let left = old.into_parts().1.unwrap_or_else(|p| p.into_inner());
        if let Err(e) = w
            .write_all(apart)
            .and_then(|()| w.write_all(&left))
            .and_then(|()| w.flush())
        {
            write_failed(e);
        }
    }
}

/// What `--events` names.
#[derive(Debug, PartialEq, Eq)]
pub enum Address {
    /// `-`
    Stdout,
    /// `unix:PATH`: the path of a unix stream socket to connect to
    Unix(String),
    /// anything else: the path of a file
    File(String),
}

/// Tell what `--events` names; opens and connects to nothing. A socket's
/// path has to be absolute and fit a socket address. `tcp:` and `tls:`
/// are refused, or the events would go to a file of that name. `./` in
/// front makes a file of any such name. The error, `ADDRESS: reason`, is
/// a bad command line: such a value can never work.
pub fn address(events: &str) -> Result<Address, String> {
    let bad = |why: &str| Err(format!("{}: {why}", shown(events)));
    if events == "-" {
        return Ok(Address::Stdout);
    }
    if events.starts_with("tcp:") || events.starts_with("tls:") {
        return bad("not supported (a file of that name: put ./ in front)");
    }
    let Some(path) = events.strip_prefix("unix:") else {
        return Ok(Address::File(events.into()));
    };
    if path.is_empty() {
        return bad("no socket path");
    }
    if !path.starts_with('/') {
        return bad("the socket path is not absolute");
    }
    match SocketAddr::from_pathname(path) {
        Ok(_) => Ok(Address::Unix(path.into())),
        // too long
        Err(e) => bad(&e.to_string()),
    }
}

/// Where the writer writes.
pub enum Output {
    /// a file opened, or stdout
    File {
        out: Sink<Box<dyn Write + Send>>,
        /// the path a SIGHUP reopens; None for stdout
        path: Option<String>,
    },
    /// a unix socket, which the writer connects to
    Socket {
        path: String,
        /// the wait after a failed connect or write
        pause: Duration,
    },
}

/// The [`Output::Socket`] `pause` of [`open`].
const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// Open `--events` as a start does: `-` is stdout (never reopened), a
/// file is opened for appending (see [`open_events`]), a unix socket is
/// left to the writer to connect to, so one that is not there yet is no
/// error. The error is the line to fail the start with: `PATH: reason`.
pub fn open(events: &Address) -> Result<Output, String> {
    match events {
        Address::Stdout => Ok(Output::File {
            out: Sink::new(Box::new(std::io::stdout())),
            path: None,
        }),
        Address::File(path) => match open_events(path) {
            Ok(f) => Ok(Output::File {
                out: file_sink(f, path, None),
                path: Some(path.clone()),
            }),
            Err(e) => Err(format!("{}: {e}", shown(path))),
        },
        Address::Unix(path) => Ok(Output::Socket {
            path: path.clone(),
            pause: RETRY_PAUSE,
        }),
    }
}

/// The writer thread: takes lines from `rx` until every sender is gone
/// and the queue is drained, and writes them to `out`.
pub fn start_writer(rx: Receiver<String>, out: Output) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || match out {
        Output::File { out, path } => write_file(rx, out, path),
        Output::Socket { path, pause } => write_socket(rx, &path, pause),
    })
}

/// The writer of a file or stdout: writes in batches and reopens `path`
/// on [`REOPEN`].
fn write_file(rx: Receiver<String>, out: Sink<Box<dyn Write + Send>>, path: Option<String>) {
    let mut w: Writer = BufWriter::new(out);
    loop {
        match rx.recv_timeout(WRITER_TICK) {
            Ok(line) => {
                put(&mut w, line);
                let mut n = 1;
                while n < WRITER_BATCH {
                    let Ok(more) = rx.try_recv() else { break };
                    put(&mut w, more);
                    n += 1;
                }
                if let Err(e) = w.flush() {
                    write_failed(e);
                }
                WRITTEN.fetch_add(n, Relaxed);
            }
            Err(RecvTimeoutError::Timeout) => {}
            // every sender is gone: the queue is drained and flushed
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if REOPEN.swap(false, Relaxed) {
            if let Some(p) = &path {
                reopen(&mut w, p);
            }
        }
    }
    // the last try for bytes an earlier flush left buffered, counted
    // like any other; into_parts then drops them, where dropping the
    // BufWriter would try once more uncounted
    if let Err(e) = w.flush() {
        write_failed(e);
    }
    drop(w.into_parts());
}

/// The writer of a unix socket. It connects at once, so that a wrong
/// path shows on stderr at the start, and from then on only with a line
/// to send: a connection lost while there is none is noticed, and made
/// again, by the next line. Each line and its newline go out in one
/// `write_all`, unbuffered. After a failure the writer waits `pause`,
/// connects again and sends the same line from its first byte, however
/// long that takes, so the receiver may see the cut start of a line at
/// the end of the old connection. Meanwhile the queue fills, and its
/// senders drop what does not fit. A SIGHUP changes nothing: a socket
/// has nothing to reopen.
///
/// Nothing is acknowledged: what the receiver had not read, or lost
/// itself, when it went away counts as written.
fn write_socket(rx: Receiver<String>, path: &str, pause: Duration) {
    let mut state = LinkState { path, said: None };
    let mut conn = UnixStream::connect(path)
        .inspect_err(|e| state.failed(e))
        .ok();
    // ends when every sender is gone and the queue is drained
    for mut line in rx {
        line.push('\n');
        while let Err(e) = send(&mut conn, path, line.as_bytes()) {
            conn = None;
            state.failed(&e);
            std::thread::sleep(pause);
        }
        WRITTEN.fetch_add(1, Relaxed);
        state.works();
    }
}

/// Write `line` to `conn`, connected to `path` first if it is not.
fn send(conn: &mut Option<UnixStream>, path: &str, line: &[u8]) -> std::io::Result<()> {
    let c = match conn {
        Some(c) => c,
        None => conn.insert(UnixStream::connect(path)?),
    };
    c.write_all(line)
}

/// What stderr was told about the connection to `path`.
struct LinkState<'a> {
    path: &'a str,
    /// the last error said, None while it works
    said: Option<String>,
}

impl LinkState<'_> {
    /// Count a failed connect or write; it is reported unless the last
    /// one reported was the same.
    fn failed(&mut self, e: &std::io::Error) {
        WRITE_ERRORS.fetch_add(1, Relaxed);
        let e = e.to_string();
        if self.said.as_ref() != Some(&e) {
            let path = shown(self.path);
            say!("event socket {path}: {e}; events wait in the queue");
            self.said = Some(e);
        }
    }

    /// A line was written: say so if a failure was reported before. Not
    /// said for a mere connect: a receiver that accepts and closes at
    /// once would get two stderr lines at each try. One that takes a
    /// line first still gets them, at most once per `pause`.
    fn works(&mut self) {
        if self.said.take().is_some() {
            say!("event socket {}: connected", shown(self.path));
        }
    }
}
