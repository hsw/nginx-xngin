//! The event log of leak_watch (`--events PATH|-`): one JSON line per
//! event, written by a thread of its own ([`start_writer`]), reopened
//! on SIGHUP ([`REOPEN`], [`reopen`]).
//!
//! Each line and its newline go out in one write ([`put`]). A line a
//! failed write cut short is ended before the next one ([`Sink`]), so it
//! never runs into it, also when a SIGHUP reopens the path, carried
//! bytes included, or a start finds the file cut ([`file_sink`],
//! [`reopen`]).
//!
//! crs_waf's events.rs carries a copy of this writer: change one copy,
//! change the other.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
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

/// Failed event write and flush attempts (disk full, closed pipe, ...):
/// attempts, not lost events, since a failed flush may leave bytes
/// buffered that a later flush writes. A SIGHUP moves them to the new
/// file; at a stop the last flush is the last try.
pub static WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Count a failed event write; the first failure is reported.
pub fn write_failed(e: std::io::Error) {
    if WRITE_ERRORS.fetch_add(1, Relaxed) == 0 {
        say!("leak_watch: event write failed: {e} (further failures counted as write_errors)");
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

/// Events the writer has handed to the output in a batch it finished
/// (or failed to: see `write_errors`).
pub static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Set on SIGHUP: the writer reopens --events.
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
/// counts in `write_errors` and the bytes it left go to the new file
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
            say!("leak_watch: reopen {path}: {e}; still writing to the old file");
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
        say!("leak_watch: reopen {path}: the old file's buffered events did not flush; writing them to the new file");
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

/// Where the writer writes: `--events` opened, or stdout for `-`.
pub struct Output {
    out: Sink<Box<dyn Write + Send>>,
    /// the path a SIGHUP reopens; None for stdout
    path: Option<String>,
}

/// Open `--events` as a start does: `-` is stdout (never reopened),
/// anything else a file opened for appending (see [`open_events`]). The
/// error is the line to fail the start with: `PATH: reason`.
pub fn open(path: &str) -> Result<Output, String> {
    if path == "-" {
        return Ok(Output {
            out: Sink::new(Box::new(std::io::stdout())),
            path: None,
        });
    }
    match open_events(path) {
        Ok(f) => Ok(Output {
            out: file_sink(f, path, None),
            path: Some(path.to_string()),
        }),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// The writer thread: takes lines from `rx` until every sender is gone
/// and the queue is drained, writes them to `out` in batches and
/// reopens its path on [`REOPEN`].
pub fn start_writer(rx: Receiver<String>, out: Output) -> std::thread::JoinHandle<()> {
    let Output { out, path } = out;
    std::thread::spawn(move || {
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
    })
}
