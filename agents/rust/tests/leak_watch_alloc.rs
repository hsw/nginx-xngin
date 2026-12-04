//! leak_watch: the sink's scan buffer is sized by `--max-decoded`, not
//! by the `--re-window`. A counting allocator records the largest block
//! the test thread asks for while a sink runs.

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
    // in 100-byte frames up to the cap: an uncapped scan would reserve
    // the whole window on the first frame
    const MAX: usize = 4 << 10;
    let m = Matcher::re("secret\n", false, RE_WINDOW_MAX).unwrap();
    let (w, _rx) = watch_with(m, MAX);
    let body = vec![b'x'; 2 * MAX];
    let v = view("");
    COUNTING.with(|c| c.set(true));
    let (_, stopped) = drive(&w, &v, &body, 100, false);
    COUNTING.with(|c| c.set(false));
    assert!(stopped, "the cap ends the scan");
    let largest = LARGEST.with(Cell::get);
    assert!(largest <= 64 << 10, "largest block {largest}");
    assert_eq!(w.counters().truncated, 1);
}
