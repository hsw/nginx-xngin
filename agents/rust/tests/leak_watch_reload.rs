//! leak_watch list swaps: a tap keeps the list it started with, and the
//! per-entry hit counters follow the entry text from one list to the
//! next. Reloads from the list's file: what is compiled, swapped,
//! kept and counted.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;
#[allow(dead_code)]
#[path = "common/tap.rs"]
mod tap;
#[allow(dead_code)]
#[path = "../examples/leak_watch/watch.rs"]
mod watch;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use common::MAX_DECODED;
use phrases::{ListKind, ListOpts, Matcher};
use tap::{drive, event, view, watch_with};
use watch::{Reload, Reloader, Watch};
use xngin_rs::{AgentHandler, Flow};

const A: &str = "alpha leak";
const B: &str = "beta leak";
const C: &str = "gamma leak";
const D: &str = "delta leak";

/// A `--pm-file` list of `entries`, one per line.
fn pm(entries: &[&str]) -> Matcher {
    Matcher::pm(&entries.join("\n"), false).unwrap()
}

fn watch(entries: &[&str]) -> (Watch, Receiver<String>) {
    watch_with(pm(entries), MAX_DECODED)
}

/// Run a whole identity tap; whether it hit.
fn hit(w: &Watch, body: &str) -> bool {
    drive(w, &view(""), body.as_bytes(), 1000, false).1
}

/// The current list's (entry, hits), in list order.
fn hits(w: &Watch) -> Vec<(String, u64)> {
    w.list_handle().pattern_hits()
}

fn by_entry(v: &[(&str, u64)]) -> Vec<(String, u64)> {
    v.iter().map(|(p, n)| (p.to_string(), *n)).collect()
}

#[test]
fn open_tap_finishes_on_its_list() {
    // the entries sit at different indices in the two lists: a sink that
    // read the current list would name or count the wrong entry
    let (w, rx) = watch(&[A, B]);
    let mut old1 = w.body_sink(&view("")).unwrap();
    let mut old2 = w.body_sink(&view("")).unwrap();
    assert!(matches!(old1.chunk(b"<html>nothing yet "), Flow::Continue));
    assert!(matches!(old2.chunk(b"<html>nothing yet "), Flow::Continue));
    w.list_handle().swap(pm(&[B, C]));

    // new-only: no hit on the old list
    assert!(matches!(old1.chunk(C.as_bytes()), Flow::Continue));
    // old-only: still a hit
    assert!(matches!(old1.chunk(A.as_bytes()), Flow::Stop));
    let e = event(&rx);
    assert_eq!(
        (e["kind"].as_str(), e["matched"].as_str()),
        (Some("pm"), Some(A))
    );
    drop(old1);

    // an entry in both: index 1 on the old list, 0 on the new one; the
    // shared counter takes the hit
    assert!(matches!(old2.chunk(B.as_bytes()), Flow::Stop));
    assert_eq!(event(&rx)["matched"], B);
    drop(old2);
    assert_eq!(hits(&w), by_entry(&[(B, 1), (C, 0)]));

    // a tap that starts after the swap runs on the new list
    assert!(!hit(&w, A));
    assert!(hit(&w, C));
    assert_eq!(event(&rx)["matched"], C);
    assert_eq!(hits(&w), by_entry(&[(B, 1), (C, 1)]));

    // `hits` counts every hit; the dropped entry's one is in no counter
    // of the current list
    let c = w.counters();
    assert_eq!((c.hits, c.responses, c.aborted), (3, 4, 0));
    assert!(rx.try_recv().is_err());
}

#[test]
fn counters_follow_the_entry_text() {
    let (w, _rx) = watch(&[A, B, C]);
    assert!(hit(&w, A));
    assert!(hit(&w, B));
    assert!(hit(&w, B));
    assert_eq!(hits(&w), by_entry(&[(A, 1), (B, 2), (C, 0)]));

    // reordered, one dropped, one new
    w.list_handle().swap(pm(&[C, B, D]));
    assert_eq!(hits(&w), by_entry(&[(C, 0), (B, 2), (D, 0)]));
    assert!(hit(&w, D));
    assert!(hit(&w, B));
    assert_eq!(hits(&w), by_entry(&[(C, 0), (B, 3), (D, 1)]));
}

#[test]
fn duplicate_lines_get_their_own_counters() {
    let (w, _rx) = watch(&[A, B]);
    assert!(hit(&w, A));
    assert!(hit(&w, A));

    // the first copy carries A's counter, the second starts at 0
    w.list_handle().swap(pm(&[B, A, A]));
    assert_eq!(hits(&w), by_entry(&[(B, 0), (A, 2), (A, 0)]));
    // only the first copy can hit
    assert!(hit(&w, A));
    assert_eq!(hits(&w), by_entry(&[(B, 0), (A, 3), (A, 0)]));

    // from a list with copies, the first one's counter carries
    w.list_handle().swap(pm(&[A]));
    assert_eq!(hits(&w), by_entry(&[(A, 3)]));
}

#[test]
fn readded_entry_starts_at_zero() {
    let (w, _rx) = watch(&[A]);
    assert!(hit(&w, A));
    w.list_handle().swap(pm(&[B]));
    assert_eq!(hits(&w), by_entry(&[(B, 0)]));
    w.list_handle().swap(pm(&[A]));
    assert_eq!(hits(&w), by_entry(&[(A, 0)]));
    assert!(hit(&w, A));
    assert_eq!(hits(&w), by_entry(&[(A, 1)]));
    assert_eq!(w.counters().hits, 2);
}

#[test]
fn old_tap_hit_after_two_swaps_counts_where_the_entry_is() {
    // a tap on the first list, the entry carried through two swaps
    let (w, rx) = watch(&[A, B]);
    let mut old = w.body_sink(&view("")).unwrap();
    assert!(matches!(old.chunk(b"x"), Flow::Continue));
    w.list_handle().swap(pm(&[C, A]));
    w.list_handle().swap(pm(&[D, C, A]));
    assert!(matches!(old.chunk(A.as_bytes()), Flow::Stop));
    assert_eq!(event(&rx)["matched"], A);
    drop(old);
    assert_eq!(hits(&w), by_entry(&[(D, 0), (C, 0), (A, 1)]));
}

#[test]
fn list_handle_outlives_the_watch_without_the_queue() {
    // the handle holds no event sender: with the watch gone, the queue
    // is closed
    let (w, rx) = watch(&[A]);
    let h = w.list_handle();
    drop(w);
    assert!(matches!(
        rx.recv_timeout(std::time::Duration::from_millis(10)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
    h.swap(pm(&[B]));
    assert_eq!(h.pattern_hits(), by_entry(&[(B, 0)]));
    assert_eq!(h.current().m.patterns(), [B]);
}

// ---------- reloads from the file ----------

/// A fresh directory for one test (tests run in parallel).
fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("leak_watch_reload")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A watch on the `kind` list in `path`, loaded from the file as at
/// start, and its reloader.
fn loaded(kind: ListKind, path: &Path, opts: ListOpts) -> (Watch, Receiver<String>, Reloader) {
    let p = path.to_str().unwrap();
    let (m, b) = match kind {
        ListKind::Pm => phrases::load(Some(p), None, &opts),
        ListKind::Re => phrases::load(None, Some(p), &opts),
    }
    .unwrap();
    let (w, rx) = watch_with(m, MAX_DECODED);
    let r = Reloader::new(w.list_handle(), p.to_string(), opts, b);
    (w, rx, r)
}

/// What a reload that swapped in `n` patterns of `kind` returns.
fn swapped(n: usize, kind: ListKind) -> Reload {
    Reload::Swapped { n, kind }
}

fn never() -> bool {
    false
}

/// The same list as before: no reload.
fn same(w: &Watch, before: &Arc<watch::List>) -> bool {
    Arc::ptr_eq(before, &w.list_handle().current())
}

fn counts(w: &Watch) -> (u64, u64) {
    w.list_handle().reload_counts()
}

#[test]
fn reload_of_an_unchanged_file_does_nothing() {
    let f = dir("unchanged").join("pm.txt");
    std::fs::write(&f, [A, B].join("\n")).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    let before = w.list_handle().current();
    for _ in 0..3 {
        assert_eq!(r.reload(&never), Reload::Unchanged);
    }
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 0));
}

#[test]
fn reload_of_a_changed_list_swaps_it_in() {
    let f = dir("changed").join("pm.txt");
    std::fs::write(&f, [A, B].join("\n")).unwrap();
    let (w, rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    assert!(hit(&w, B));
    let _ = event(&rx);
    // a tap open across the reload finishes on the old list
    let mut old = w.body_sink(&view("")).unwrap();

    std::fs::write(&f, [B, C].join("\n")).unwrap();
    assert_eq!(r.reload(&never), swapped(2, ListKind::Pm));
    assert_eq!(counts(&w), (1, 0));
    assert_eq!(hits(&w), by_entry(&[(B, 1), (C, 0)]));
    assert!(hit(&w, C));
    assert!(!hit(&w, A));
    assert_eq!(event(&rx)["matched"], C);
    assert!(matches!(old.chunk(A.as_bytes()), Flow::Stop));
    assert_eq!(event(&rx)["matched"], A);

    // read again: nothing new
    let before = w.list_handle().current();
    assert_eq!(r.reload(&never), Reload::Unchanged);
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (1, 0));
}

#[test]
fn reload_keeps_the_list_kind_and_options() {
    let f = dir("options").join("re.txt");
    std::fs::write(&f, "fatal error\n").unwrap();
    let opts = ListOpts {
        re_icase: true,
        ..ListOpts::default()
    };
    let (w, rx, mut r) = loaded(ListKind::Re, &f, opts);
    std::fs::write(&f, "ORA-\\d{5}\nother error\n").unwrap();
    assert_eq!(r.reload(&never), swapped(2, ListKind::Re));
    // --re-icase still applies; a phrase-list reading would not match
    assert!(hit(&w, "OTHER ERROR"));
    assert!(hit(&w, "ora-12345"));
    assert!(!hit(&w, "FATAL ERROR"));
    let e = event(&rx);
    assert_eq!(
        (e["kind"].as_str(), e["matched"].as_str()),
        (Some("re"), Some("other error"))
    );
}

#[test]
fn bad_regex_keeps_the_old_list_once() {
    let f = dir("bad").join("re.txt");
    let good = "# db\nORA-\\d{5}\nfatal error\n";
    std::fs::write(&f, good).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Re, &f, ListOpts::default());
    let before = w.list_handle().current();

    std::fs::write(&f, "# c\nORA-\\d{5}\nunclosed(\n").unwrap();
    match r.reload(&never) {
        Reload::Kept { err, n } => {
            assert!(err.contains("line 3"), "{err}");
            // the path is the caller's to say
            assert!(!err.contains("re.txt"), "{err}");
            assert_eq!(n, 2);
        }
        o => panic!("{o:?}"),
    }
    assert!(same(&w, &before));
    assert!(hit(&w, "fatal error"));
    assert_eq!(counts(&w), (0, 1));

    // the same broken bytes again: silent, not counted again
    assert_eq!(r.reload(&never), Reload::Unchanged);
    assert_eq!(counts(&w), (0, 1));

    // back to the running list: nothing compiled or swapped
    std::fs::write(&f, good).unwrap();
    assert_eq!(r.reload(&never), Reload::Reverted);
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 1));
    assert_eq!(r.reload(&never), Reload::Unchanged);

    // a good edit still goes in
    std::fs::write(&f, "fatal error\n").unwrap();
    assert_eq!(r.reload(&never), swapped(1, ListKind::Re));
    assert_eq!(counts(&w), (1, 1));
}

#[test]
fn empty_or_non_utf8_list_is_kept_out() {
    let f = dir("empty").join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    let before = w.list_handle().current();
    for (bytes, want) in [
        (&b"# only a comment\n\n"[..], "no phrases"),
        (&b""[..], "no phrases"),
        (&b"alpha\xff leak\n"[..], "UTF-8"),
    ] {
        std::fs::write(&f, bytes).unwrap();
        match r.reload(&never) {
            Reload::Kept { err, n: 1 } => assert!(err.contains(want), "{err}"),
            o => panic!("{bytes:?}: {o:?}"),
        }
    }
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 3));
}

#[test]
fn unreadable_list_is_kept_out_each_time() {
    let d = dir("missing");
    let f = d.join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    let before = w.list_handle().current();
    std::fs::rename(&f, d.join("pm.txt.old")).unwrap();
    // no bytes to compare: every attempt says so
    for i in 1..=2 {
        match r.reload(&never) {
            Reload::Kept { err, n: 1 } => assert!(err.contains("No such file"), "{err}"),
            o => panic!("{o:?}"),
        }
        assert_eq!(counts(&w), (0, i));
    }
    // the running list's file back: nothing to compile
    std::fs::rename(d.join("pm.txt.old"), &f).unwrap();
    assert_eq!(r.reload(&never), Reload::Reverted);
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 2));
}

#[test]
fn not_a_regular_file_is_skipped_without_blocking() {
    let d = dir("fifo");
    let f = d.join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    let before = w.list_handle().current();
    std::fs::remove_file(&f).unwrap();
    let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

    // on a thread: a read of the FIFO would block until a writer came
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let a = r.reload(&never);
        let b = r.reload(&never);
        let _ = tx.send((a, b, r));
    });
    let (a, b, mut r) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the reload blocked on the FIFO");
    // said once
    assert_eq!(a, Reload::NotRegular { first: true });
    assert_eq!(b, Reload::NotRegular { first: false });
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 0));

    // a directory, too
    std::fs::remove_file(&f).unwrap();
    std::fs::create_dir(&f).unwrap();
    assert_eq!(r.reload(&never), Reload::NotRegular { first: false });

    // a regular file again: reloaded as usual
    std::fs::remove_dir(&f).unwrap();
    std::fs::write(&f, B).unwrap();
    assert_eq!(r.reload(&never), swapped(1, ListKind::Pm));
    assert_eq!(counts(&w), (1, 0));
}

#[test]
fn stop_during_reload_swaps_nothing() {
    let f = dir("stopping").join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    assert_eq!(r.path(), f.to_str().unwrap());
    let before = w.list_handle().current();
    std::fs::write(&f, B).unwrap();
    assert_eq!(r.reload(&|| true), Reload::Stopping);
    // a stop that comes during the read and compile
    let asked = std::cell::Cell::new(0);
    let late = || {
        asked.set(asked.get() + 1);
        asked.get() > 1
    };
    assert_eq!(r.reload(&late), Reload::Stopping);
    assert_eq!(asked.get(), 2);
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 0));
    assert!(hit(&w, A));
    // nothing was noted either: the next reload compiles the file
    assert_eq!(r.reload(&never), swapped(1, ListKind::Pm));
    assert_eq!(counts(&w), (1, 0));
}

#[test]
fn stop_keeps_a_failed_reload_uncounted() {
    let d = dir("stopping-errors");
    let f = d.join("re.txt");
    std::fs::write(&f, "fatal error\n").unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Re, &f, ListOpts::default());
    let before = w.list_handle().current();
    let late = || {
        let asked = std::cell::Cell::new(0);
        move || {
            asked.set(asked.get() + 1);
            asked.get() > 1
        }
    };
    // a list that does not compile
    std::fs::write(&f, "unclosed(\n").unwrap();
    assert_eq!(r.reload(&late()), Reload::Stopping);
    assert_eq!(counts(&w), (0, 0));
    // a file that cannot be read
    std::fs::rename(&f, d.join("re.txt.old")).unwrap();
    assert_eq!(r.reload(&late()), Reload::Stopping);
    assert_eq!(counts(&w), (0, 0));
    // none of it was noted: the broken list, back in place, is
    // reported when no stop comes
    std::fs::rename(d.join("re.txt.old"), &f).unwrap();
    assert!(matches!(r.reload(&never), Reload::Kept { n: 1, .. }));
    assert_eq!(counts(&w), (0, 1));
    // the running list back after that failed reload: not said as a
    // revert either
    std::fs::write(&f, "fatal error\n").unwrap();
    assert_eq!(r.reload(&late()), Reload::Stopping);
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 1));
    // nor noted: it is said when no stop comes
    assert_eq!(r.reload(&never), Reload::Reverted);
    assert!(same(&w, &before));
    assert_eq!(counts(&w), (0, 1));
}

#[test]
fn a_stop_takes_a_reload_with_its_line() {
    // the worker pauses in `say`: after the reload took effect, before
    // its line is out. A stop that comes then waits on `said` for the
    // line, so its stats never show a counter without one
    let f = dir("said").join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    std::fs::write(&f, B).unwrap();
    let said = Arc::new(Mutex::new(()));
    let stop = Arc::new(AtomicBool::new(false));
    let line = Arc::new(AtomicBool::new(false));
    let (in_say, paused) = std::sync::mpsc::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let worker = {
        let (said, stop, line) = (said.clone(), stop.clone(), line.clone());
        std::thread::spawn(move || {
            let stopping = || stop.load(SeqCst);
            let first = r.reload_said(&stopping, &said, |_| {
                in_say.send(()).unwrap();
                wait.recv().unwrap();
                line.store(true, SeqCst);
            });
            // a reload after the stop: nothing, not even `say`
            std::fs::write(&f, C).unwrap();
            let second = r.reload_said(&stopping, &said, |_| panic!("said"));
            (first, second)
        })
    };
    paused.recv_timeout(Duration::from_secs(5)).unwrap();
    stop.store(true, SeqCst);
    assert_eq!(counts(&w), (1, 0));
    assert!(matches!(said.try_lock(), Err(TryLockError::WouldBlock)));
    go.send(()).unwrap();
    // the stop's final stats line: after the reload's line
    {
        let _stats = said.lock().unwrap();
        assert!(line.load(SeqCst));
        assert_eq!(counts(&w), (1, 0));
    }
    let (first, second) = worker.join().unwrap();
    assert_eq!(first, swapped(1, ListKind::Pm));
    assert_eq!(second, Reload::Stopping);
    assert_eq!(counts(&w), (1, 0));
    assert!(hit(&w, B) && !hit(&w, C));
}

#[test]
fn said_is_not_held_through_the_compile() {
    // the read and compile run between the two asks of `stopping`:
    // `said` is free at the first (a stop's stats line does not wait
    // for a compile) and held at the second; the old list is freed
    // after `said` is released
    let f = dir("said-compile").join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, _rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    let old = Arc::downgrade(&w.list_handle().current());
    std::fs::write(&f, B).unwrap();
    let said = Mutex::new(());
    let held = std::cell::RefCell::new(Vec::new());
    let stopping = || {
        held.borrow_mut()
            .push(matches!(said.try_lock(), Err(TryLockError::WouldBlock)));
        false
    };
    let mut line = false;
    assert_eq!(
        r.reload_said(&stopping, &said, |_| line = old.strong_count() == 1),
        swapped(1, ListKind::Pm)
    );
    assert_eq!(*held.borrow(), [false, true]);
    assert!(line && said.try_lock().is_ok() && old.strong_count() == 0);
    assert_eq!(counts(&w), (1, 0));
}

#[test]
fn taps_take_a_whole_list_while_it_is_swapped() {
    // one swapper (the reload thread), taps starting on other threads
    // meanwhile. A is in every list, at index 0 or 1, next to an entry
    // that comes and goes: a tap that took the matcher of one list and
    // the names or counters of another would name or count the wrong
    // entry
    let (w, rx) = watch(&[A]);
    let lists = w.list_handle();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let taps: Vec<_> = (0..4)
        .map(|_| {
            let (w, stop) = (w.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    assert!(hit(&w, A));
                    n += 1;
                }
                n
            })
        })
        .collect();
    // swaps go on until the taps hit a while (the threads may start
    // late), ending on the last list of a turn
    let in_turn = [[B, A], [A, C], [D, A]];
    let end = std::time::Instant::now() + Duration::from_secs(10);
    let mut i = 0;
    while i % 3 != 0 || i < 300 || (w.counters().hits < 2000 && std::time::Instant::now() < end) {
        lists.swap(pm(&in_turn[i % 3]));
        i += 1;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let taps: u64 = taps.into_iter().map(|t| t.join().unwrap()).sum();
    let mut events = 0;
    while let Ok(line) = rx.try_recv() {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap()["matched"],
            A
        );
        events += 1;
    }
    let c = w.counters();
    assert_eq!((c.hits, c.hits - c.events_dropped), (taps, events));
    // the last list is [D, A]: A's counter, carried through every swap,
    // has every hit
    assert_eq!(hits(&w), by_entry(&[(D, 0), (A, taps)]));
}

#[test]
fn reloader_holds_no_event_sender() {
    // like the list handle: with the watch gone, the queue is closed
    let f = dir("sender").join("pm.txt");
    std::fs::write(&f, A).unwrap();
    let (w, rx, mut r) = loaded(ListKind::Pm, &f, ListOpts::default());
    drop(w);
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(10)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
    std::fs::write(&f, B).unwrap();
    assert_eq!(r.reload(&never), swapped(1, ListKind::Pm));
}

#[test]
fn reload_errors_go_on_one_line() {
    // a real error of the regex crate: the pattern, a caret drawing,
    // the cause
    let err = match Matcher::re("ok\n---(\n", false, 4096) {
        Err(e) => e,
        Ok(_) => panic!("compiled"),
    };
    assert!(err.lines().count() > 1, "{err}");
    assert!(err.lines().any(|l| l.trim() == "^"), "{err}");
    // the echoed pattern stays, though it starts with dashes
    assert_eq!(
        watch::one_line(&err),
        "line 2: regex parse error: ---(; error: unclosed group"
    );
    // a line of dashes alone stays too: only carets go
    assert_eq!(
        watch::one_line("regex parse error:\n    ---\n    ^^^\nerror: x"),
        "regex parse error: ---; error: x"
    );
    // one line: as it is
    let one = "No such file or directory (os error 2)";
    assert_eq!(watch::one_line(one), one);
    assert_eq!(watch::one_line("  a\n\n  b:\n c  \n"), "a; b: c");
}
