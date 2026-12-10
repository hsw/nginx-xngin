//! leak_watch list swaps: a tap keeps the list it started with, and the
//! per-entry hit counters follow the entry text from one list to the
//! next.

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

use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;

use common::MAX_DECODED;
use phrases::Matcher;
use tap::{drive, event, view, watch_with};
use watch::Watch;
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
    assert_eq!(old1.chunk(b"<html>nothing yet "), Flow::Continue);
    assert_eq!(old2.chunk(b"<html>nothing yet "), Flow::Continue);
    w.list_handle().swap(pm(&[B, C]));

    // new-only: no hit on the old list
    assert_eq!(old1.chunk(C.as_bytes()), Flow::Continue);
    // old-only: still a hit
    assert_eq!(old1.chunk(A.as_bytes()), Flow::Stop);
    let e = event(&rx);
    assert_eq!(
        (e["kind"].as_str(), e["matched"].as_str()),
        (Some("pm"), Some(A))
    );
    drop(old1);

    // an entry in both: index 1 on the old list, 0 on the new one; the
    // shared counter takes the hit
    assert_eq!(old2.chunk(B.as_bytes()), Flow::Stop);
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
    assert_eq!(old.chunk(b"x"), Flow::Continue);
    w.list_handle().swap(pm(&[C, A]));
    w.list_handle().swap(pm(&[D, C, A]));
    assert_eq!(old.chunk(A.as_bytes()), Flow::Stop);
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
