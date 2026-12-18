//! leak_watch: the sink's scan buffer is sized by `--max-decoded`, not
//! by the `--re-window`, and its tail of body bytes not by `--context`
//! past the cap. A counting allocator records the largest block the
//! test thread asks for while a sink runs.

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

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use phrases::{Matcher, RE_WINDOW_MAX};
use tap::{drive, view, watch_with};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

/// System, noting the largest block asked for on a counting thread.
struct Largest;

fn note(size: usize) {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            LARGEST.with(|l| l.set(l.get().max(size)));
        }
    });
}

unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        note(size);
        unsafe { System.realloc(p, l, size) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Largest = Largest;

#[test]
fn sink_scan_buffer_is_bounded_by_the_decoded_cap() {
    // a 1 MiB window under a 4 KiB --max-decoded, an identity body fed
    // in 100-byte frames past the cap. The scan reserves room for the
    // cap on the first frame and never grows (the bound of
    // re_scan_reserves_no_more_than_the_decoded_cap); nothing else on
    // the sink path asks for as much. A scan capped at anything larger
    // than this tap's --max-decoded (the whole window, a default) fails.
    // The cursor's tail is a block of its own, reserved exactly once at
    // min(--context, --max-decoded): MAX under the default context, and
    // under the largest --context too, so the bound stays.
    const MAX: usize = 4 << 10;
    const FRAME: usize = 100;
    for context in [None, Some(64 << 10)] {
        // no longest match, so the scan keeps the whole window
        let m = Matcher::re("secret[a-z]*\n", false, RE_WINDOW_MAX).unwrap();
        let (w, _rx) = watch_with(m, MAX);
        let w = match context {
            Some(n) => w.with_context(n),
            None => w,
        };
        let body = vec![b'x'; 2 * MAX];
        let v = view("");
        LARGEST.with(|l| l.set(0));
        COUNTING.with(|c| c.set(true));
        let (_, stopped) = drive(&w, &v, &body, FRAME, false);
        COUNTING.with(|c| c.set(false));
        assert!(stopped, "the cap ends the scan");
        let largest = LARGEST.with(Cell::get);
        assert!(
            largest <= MAX + FRAME + 64,
            "{context:?}: largest block {largest}"
        );
        assert!(
            largest >= MAX,
            "{context:?}: no block for the scan: {largest}"
        );
        assert_eq!(w.counters().truncated, 1);
    }
}
