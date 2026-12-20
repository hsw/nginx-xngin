//! The event log of leak_watch (`--events PATH|-`): one JSON line per
//! event, written by a thread of its own ([`start_writer`]), reopened
//! on SIGHUP ([`REOPEN`], [`reopen`]).
//!
//! crs_waf's events.rs carries a copy of this writer: change one copy,
//! change the other.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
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

/// Write one event line, newline included, in one write: a failed
/// write never leaves half a line for the next event to continue.
pub fn put(w: &mut impl Write, mut line: String) {
    line.push('\n');
    if let Err(e) = w.write_all(line.as_bytes()) {
        write_failed(e);
    }
}

/// The writer thread's output, buffered.
pub type Writer = BufWriter<Box<dyn Write + Send>>;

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
/// so a deleted or full old file cannot hold the agent. If the open
/// fails, keep writing to the old file, buffered bytes included; the
/// next SIGHUP tries again.
pub fn reopen(w: &mut Writer, path: &str) {
    let f = match open_events(path) {
        Ok(f) => f,
        Err(e) => {
            say!("leak_watch: reopen {path}: {e}; still writing to the old file");
            return;
        }
    };
    let flushed = w.flush();
    let old = std::mem::replace(w, BufWriter::new(Box::new(f)));
    if let Err(e) = flushed {
        write_failed(e);
        say!("leak_watch: reopen {path}: the old file's buffered events did not flush; writing them to the new file");
        // into_parts: dropping the old BufWriter would try its file once
        // more, uncounted
        let left = old.into_parts().1.unwrap_or_else(|p| p.into_inner());
        if let Err(e) = w.write_all(&left).and_then(|()| w.flush()) {
            write_failed(e);
        }
    }
}

/// Where the writer writes: `--events` opened, or stdout for `-`.
pub struct Output {
    out: Box<dyn Write + Send>,
    /// the path a SIGHUP reopens; None for stdout
    path: Option<String>,
}

/// Open `--events` as a start does: `-` is stdout (never reopened),
/// anything else a file opened for appending (see [`open_events`]). The
/// error is the line to fail the start with: `PATH: reason`.
pub fn open(path: &str) -> Result<Output, String> {
    if path == "-" {
        return Ok(Output {
            out: Box::new(std::io::stdout()),
            path: None,
        });
    }
    match open_events(path) {
        Ok(f) => Ok(Output {
            out: Box::new(f),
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
