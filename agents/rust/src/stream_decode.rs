//! Push-mode response body decoding: [`StreamDecoder`], re-exported
//! from `decode`. The rules and memory bounds are on `StreamDecoder`;
//! the parity tests run it and `decode_body` on the same inputs.

use std::cell::RefCell;
use std::fmt;

use crate::decode::{
    brotli_strict, coding, BrState, CodingError, Encoding, BR_IN_MAX, ZSTD_WINDOW_LOG_MAX,
};

/// How a [`StreamDecoder`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// clean end of the coding: all of the body was decoded (also when
    /// it is exactly as long as the cap), or no body at all. Also what
    /// [`StreamDecoder::finish`] says after a consumer stop: then it
    /// says nothing about the rest of the body.
    Ok,
    /// the body decodes to more than the output cap: the callback got
    /// exactly the first `max_out` bytes. That byte count is all it
    /// guarantees: the body's integrity is undetermined. Decoding stops
    /// just past the cap, and a corrupt part, a bad checksum or trailing
    /// bytes go unreported, also when the decoder call that passed the
    /// cap ran into them
    Capped,
    /// input cut, corrupt or followed by trailing bytes after some
    /// output: the output is what decoded before that point (for `br`,
    /// and for `zstd` when a frame fails at its end, possibly only its
    /// first part: see [`StreamDecoder`])
    Partial,
    /// input cut, corrupt or followed by trailing bytes before any
    /// output was passed on; also after the consumer panicked out of a
    /// call (see [`StreamDecoder::push`])
    Error,
}

/// Result of [`StreamDecoder::push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// all input consumed; feed more (or `finish`)
    More,
    /// the consumer returned false (also on the call that reached the
    /// cap): the stream is over. Later pushes say `Stopped` again and
    /// [`StreamDecoder::finish`] says [`Outcome::Ok`], neither calling
    /// the consumer.
    Stopped,
    /// the decoder is done (output cap, corrupt data): no more input
    Done(Outcome),
}

/// Decoded output: `(buf, start)` where `buf[start..]` is new and
/// `buf[..start]` is earlier output kept in front of it: at least the
/// last [`StreamDecoder::with_overlap`] bytes of it (all of it when
/// there is less), so a consumer can match across pieces of a coded
/// body without a carry of its own. Identity output comes with
/// `start == 0` and no earlier bytes: a consumer keeps its own carry
/// for it. Return false to stop (see [`Progress::Stopped`]).
pub type Out<'a> = dyn FnMut(&[u8], usize) -> bool + 'a;

/// Earlier output kept in front of new output unless set otherwise.
pub const DEFAULT_OVERLAP: usize = 256;

/// Most earlier output a decoder keeps: [`StreamDecoder::with_overlap`]
/// clamps to it. A lookbehind bound, not a body limit: independent of
/// the decoded cap. One 64 KiB decode step, so the scratch stays within
/// what the per-thread pool keeps.
pub const MAX_OVERLAP: usize = DECODE_STEP;

/// Decoded bytes one decoder call may write: the output cap is reached
/// in steps of this size, so the scratch and its pool do not grow with
/// the cap.
pub(crate) const DECODE_STEP: usize = 64 * 1024;

// ---- per-thread pools ----

/// Bounded per-thread LIFO pools of decoder states and scratch
/// buffers: a finished stream's state is reset and reused by the next
/// one on the same thread instead of being freed and built again (an
/// inflater is ~46 KiB, a fresh zstd context ~94 KiB). Each pool keeps
/// a few entries at most; beyond that a state is freed.
mod pool {
    use std::cell::RefCell;
    use std::thread::LocalKey;

    pub type Pool<T> = LocalKey<RefCell<Vec<T>>>;

    pub fn take<T: 'static>(p: &'static Pool<T>) -> Option<T> {
        p.try_with(|p| p.borrow_mut().pop()).ok().flatten()
    }

    pub fn put<T: 'static>(p: &'static Pool<T>, v: T, max: usize) {
        let _ = p.try_with(|p| {
            let mut p = p.borrow_mut();
            if p.len() < max {
                p.push(v);
            }
        });
    }
}

/// Inflaters pooled per thread.
const INFLATE_POOL: usize = 8;
/// zstd contexts pooled per thread.
const ZSTD_POOL: usize = 2;
/// Largest zstd context pooled. A reset keeps the stream buffers the
/// last frame needed, sized from its window: ~1 MiB after a level 1
/// stream, ~2.5 MiB after the 2 MiB window of levels 3-7, ~8.5 MiB
/// after an 8 MiB window. A context over this is freed, so the pool
/// holds at most `ZSTD_POOL` x 3 MiB.
pub(crate) const ZSTD_POOL_MAX_BYTES: usize = 3 << 20;

/// Decode scratches pooled per thread. A scratch (the overlap plus
/// `DECODE_STEP` bytes) is borrowed for one synchronous `push`/`finish`
/// and returned, so an unfinished stream holds only its decoder state
/// and the overlap.
const SCRATCH_POOL: usize = 2;
/// Largest scratch, the overlap at most [`MAX_OVERLAP`]: the pool does
/// not grow with the output cap.
const SCRATCH_MAX_BYTES: usize = 2 * DECODE_STEP;
#[cfg(test)]
pub(crate) const SCRATCH_POOL_BOUND: usize = SCRATCH_POOL * SCRATCH_MAX_BYTES;

thread_local! {
    static INFLATERS: RefCell<Vec<flate2::Decompress>> = const { RefCell::new(Vec::new()) };
    static ZSTDS: RefCell<Vec<zstd::zstd_safe::DCtx<'static>>> =
        const { RefCell::new(Vec::new()) };
    static SCRATCHES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// How a deflate stream is wrapped.
#[derive(Clone, Copy, PartialEq)]
enum Wrap {
    /// zlib header and Adler-32 trailer
    Zlib,
    /// raw deflate blocks
    Raw,
}

impl Wrap {
    /// flate2's `zlib_header` flag.
    fn zlib_header(self) -> bool {
        self == Wrap::Zlib
    }
}

/// An inflater for `wrap`, reset from the pool.
fn inflater(wrap: Wrap) -> flate2::Decompress {
    match pool::take(&INFLATERS) {
        Some(mut d) => {
            d.reset(wrap.zlib_header());
            d
        }
        None => flate2::Decompress::new(wrap.zlib_header()),
    }
}

fn inflater_put(d: flate2::Decompress) {
    pool::put(&INFLATERS, d, INFLATE_POOL);
}

fn scratch_get(n: usize) -> Vec<u8> {
    // a smaller buffer (another overlap) is dropped. Stale bytes are
    // never exposed: the consumer sees only the overlap copied in and
    // what the decoder wrote.
    pool::take(&SCRATCHES)
        .filter(|w| w.len() >= n)
        .unwrap_or_else(|| vec![0u8; n])
}

fn scratch_put(w: Vec<u8>) {
    // overlap + DECODE_STEP, the overlap at most MAX_OVERLAP
    debug_assert!(!w.is_empty() && w.len() <= SCRATCH_MAX_BYTES);
    pool::put(&SCRATCHES, w, SCRATCH_POOL);
}

/// Empty this thread's pools: a pool test starts from nothing.
#[cfg(test)]
pub(crate) fn clear_pools() {
    INFLATERS.with(|p| p.borrow_mut().clear());
    ZSTDS.with(|p| p.borrow_mut().clear());
    SCRATCHES.with(|p| p.borrow_mut().clear());
}

/// zstd contexts pooled on this thread: (count, largest size).
#[cfg(test)]
pub(crate) fn pooled_zstd() -> (usize, usize) {
    ZSTDS
        .try_with(|p| {
            let p = p.borrow();
            (p.len(), p.iter().map(|d| d.sizeof()).max().unwrap_or(0))
        })
        .unwrap_or((0, 0))
}

/// Scratch buffers pooled on this thread: (count, bytes).
#[cfg(test)]
pub(crate) fn pooled_scratch() -> (usize, usize) {
    SCRATCHES
        .try_with(|p| {
            let p = p.borrow();
            (p.len(), p.iter().map(Vec::len).sum())
        })
        .unwrap_or((0, 0))
}

// ---- codings ----

/// One decoder step: `(input consumed, output produced)`, or
/// `Err(output produced)` when the input is undecodable: `out[..n]` was
/// decoded before the failure and is still passed on.
type Step = Result<(usize, usize), usize>;

/// The trailing-bytes rule of a single-stream coding (deflate, brotli),
/// once its stream has ended: more input was never decoded, so the
/// body is not seen whole. gzip and zstd read more input as the next
/// member or frame, which fails on anything else.
fn after_end(more: bool) -> Step {
    if more {
        Err(0)
    } else {
        Ok((0, 0))
    }
}

/// One inflate step: (input consumed, output produced, stream end), or
/// Err(output produced before the failure).
fn inflate(
    d: &mut flate2::Decompress,
    input: &[u8],
    out: &mut [u8],
) -> Result<(usize, usize, bool), usize> {
    let (i0, o0) = (d.total_in(), d.total_out());
    let st = d.decompress(input, out, flate2::FlushDecompress::None);
    // flate2 counts the output of a failing call
    let p = (d.total_out() - o0) as usize;
    match st {
        Ok(st) => Ok((
            (d.total_in() - i0) as usize,
            p,
            st == flate2::Status::StreamEnd,
        )),
        Err(_) => Err(p),
    }
}

/// gzip member start: ID1, ID2, CM (8, deflate).
const GZ_MAGIC: [u8; 3] = [0x1f, 0x8b, 8];
/// gzip fixed header: magic, FLG, MTIME, XFL, OS.
const GZ_FIXED: usize = 10;
/// Where FLG is in the fixed header.
const GZ_FLG_AT: usize = 3;
/// gzip member trailer: CRC32, ISIZE.
const GZ_TRAILER: usize = 8;
const GZ_FHCRC: u8 = 0x02;
const GZ_FEXTRA: u8 = 0x04;
const GZ_FNAME: u8 = 0x08;
const GZ_FCOMMENT: u8 = 0x10;
/// gzip FLG bits 5-7: reserved, a decoder must fail on them (RFC 1952).
const GZ_FLG_RESERVED: u8 = 0xe0;
/// Longest FNAME or FCOMMENT, its zero byte left out: flate2's bound,
/// so a header `decode_body` refuses is refused here too.
const GZ_FIELD_MAX: usize = 65535;

/// Where a gzip member is. Header fields are parsed as they arrive,
/// never gathered: only the fixed-size parts (at most 10 bytes) are.
#[derive(Clone, Copy, PartialEq)]
enum GzSt {
    /// the 10-byte fixed header
    Fixed,
    /// FEXTRA's XLEN
    Xlen,
    /// FEXTRA bytes still to skip
    Extra(usize),
    /// FNAME bytes seen so far, zero byte not yet
    Name(usize),
    /// FCOMMENT bytes seen so far, zero byte not yet
    Comment(usize),
    /// FHCRC, if set
    Hcrc,
    Body,
    /// CRC32 + ISIZE
    Trailer,
}

/// gzip, member after member like `MultiGzDecoder`: the header with
/// its CRC16 (FHCRC), raw inflate, then the trailer checked against the
/// member's output (CRC32 and ISIZE).
struct Gzip {
    st: GzSt,
    flg: u8,
    /// a fixed-size part gathered so far: `buf[..have]`
    buf: [u8; GZ_FIXED],
    have: usize,
    /// CRC32 of the header bytes so far (FHCRC is its low 16 bits)
    hcrc: flate2::Crc,
    /// CRC32 and length of the member's output
    crc: flate2::Crc,
    inflate: flate2::Decompress,
    /// a whole member was read
    member_done: bool,
}

impl Gzip {
    fn new() -> Self {
        Gzip {
            st: GzSt::Fixed,
            flg: 0,
            buf: [0; GZ_FIXED],
            have: 0,
            hcrc: flate2::Crc::new(),
            crc: flate2::Crc::new(),
            inflate: inflater(Wrap::Raw),
            member_done: false,
        }
    }

    /// Gather input into `buf[..want]`: bytes taken.
    fn gather(&mut self, input: &[u8], want: usize) -> usize {
        let k = (want - self.have).min(input.len());
        self.buf[self.have..self.have + k].copy_from_slice(&input[..k]);
        self.have += k;
        k
    }

    /// Header bytes from `input`: `(bytes taken, 0)`, Err when it is
    /// not a gzip header (`decode_body` refuses the same headers).
    fn header(&mut self, input: &[u8]) -> Step {
        let mut i = 0;
        loop {
            let rest = &input[i..];
            match self.st {
                GzSt::Fixed => {
                    let k = self.gather(rest, GZ_FIXED);
                    self.hcrc.update(&rest[..k]);
                    i += k;
                    // as many of the checked bytes as are in yet
                    let b = &self.buf[..self.have];
                    if b.iter().zip(GZ_MAGIC).any(|(&c, m)| c != m)
                        || b.get(GZ_FLG_AT).is_some_and(|f| f & GZ_FLG_RESERVED != 0)
                    {
                        return Err(0);
                    }
                    if self.have < GZ_FIXED {
                        return Ok((i, 0));
                    }
                    self.flg = self.buf[GZ_FLG_AT];
                    self.have = 0;
                    self.st = if self.flg & GZ_FEXTRA != 0 {
                        GzSt::Xlen
                    } else {
                        GzSt::Name(0)
                    };
                }
                GzSt::Xlen => {
                    let k = self.gather(rest, 2);
                    self.hcrc.update(&rest[..k]);
                    i += k;
                    if self.have < 2 {
                        return Ok((i, 0));
                    }
                    self.have = 0;
                    self.st =
                        GzSt::Extra(usize::from(u16::from_le_bytes([self.buf[0], self.buf[1]])));
                }
                GzSt::Extra(n) => {
                    let k = n.min(rest.len());
                    self.hcrc.update(&rest[..k]);
                    i += k;
                    if k < n {
                        self.st = GzSt::Extra(n - k);
                        return Ok((i, 0));
                    }
                    self.st = GzSt::Name(0);
                }
                GzSt::Name(seen) | GzSt::Comment(seen) => {
                    let name = matches!(self.st, GzSt::Name(_));
                    let (bit, next) = if name {
                        (GZ_FNAME, GzSt::Comment(0))
                    } else {
                        (GZ_FCOMMENT, GzSt::Hcrc)
                    };
                    if self.flg & bit == 0 {
                        self.st = next;
                        continue;
                    }
                    // zero-terminated; no more than GZ_FIELD_MAX bytes
                    // before the zero are searched
                    let room = GZ_FIELD_MAX - seen;
                    let look = &rest[..rest.len().min(room + 1)];
                    match look.iter().position(|&c| c == 0) {
                        Some(z) => {
                            self.hcrc.update(&look[..=z]);
                            i += z + 1;
                            self.st = next;
                        }
                        None if look.len() > room => return Err(0),
                        None => {
                            self.hcrc.update(look);
                            i += look.len();
                            let seen = seen + look.len();
                            self.st = if name {
                                GzSt::Name(seen)
                            } else {
                                GzSt::Comment(seen)
                            };
                            return Ok((i, 0));
                        }
                    }
                }
                GzSt::Hcrc => {
                    if self.flg & GZ_FHCRC != 0 {
                        i += self.gather(rest, 2);
                        if self.have < 2 {
                            return Ok((i, 0));
                        }
                        self.have = 0;
                        let want = self.hcrc.sum() as u16;
                        if u16::from_le_bytes([self.buf[0], self.buf[1]]) != want {
                            return Err(0);
                        }
                    }
                    self.st = GzSt::Body;
                    return Ok((i, 0));
                }
                GzSt::Body | GzSt::Trailer => return Ok((i, 0)),
            }
        }
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        match self.st {
            GzSt::Body => {
                let (c, p, end) = inflate(&mut self.inflate, input, out)?;
                self.crc.update(&out[..p]);
                if end {
                    self.st = GzSt::Trailer;
                }
                Ok((c, p))
            }
            GzSt::Trailer => {
                let k = self.gather(input, GZ_TRAILER);
                if self.have == GZ_TRAILER {
                    let b = &self.buf;
                    if b[..4] != self.crc.sum().to_le_bytes()
                        || b[4..GZ_TRAILER] != self.crc.amount().to_le_bytes()
                    {
                        return Err(0);
                    }
                    self.next_member();
                }
                Ok((k, 0))
            }
            _ => self.header(input),
        }
    }

    fn next_member(&mut self) {
        self.st = GzSt::Fixed;
        self.have = 0;
        self.hcrc.reset();
        self.crc.reset();
        self.inflate.reset(Wrap::Raw.zlib_header());
        self.member_done = true;
    }

    fn ended(&self) -> bool {
        self.member_done && self.st == GzSt::Fixed && self.have == 0
    }

    fn recycle(self) {
        inflater_put(self.inflate);
    }

    /// Input held: a fixed-size header part.
    #[cfg(test)]
    fn held_input(&self) -> usize {
        self.have
    }
}

/// zlib FLG bit: a preset dictionary follows the header.
const ZLIB_FDICT: u8 = 0x20;

/// A zlib header as zlib takes it: CM 8 (deflate), CINFO <= 7, FCHECK,
/// no FDICT (no preset dictionary; the zlib reading fails on it). A raw
/// deflate stream can start like this too (a non-final stored block
/// with set padding bits, e.g. `78 01 00 fe ff`): see [`Trial`].
fn is_zlib(b0: u8, b1: u8) -> bool {
    b0 & 0x0f == 8
        && b0 >> 4 <= 7
        && b1 & ZLIB_FDICT == 0
        && (u16::from(b0) << 8 | u16::from(b1)) % 31 == 0
}

/// Input a [`Trial`] holds at most before it settles on zlib: bounds
/// the held input per stream, independent of the body size. A real zlib
/// stream settles within its first bytes (its raw reading fails), a
/// real raw one at its first bytes or when its zlib reading fails.
pub(crate) const TRIAL_IN_MAX: usize = 64 * 1024;
/// Input fed to both trial readings at once, between two looks at
/// them. The steps fall at fixed offsets of the body, so where the
/// pieces are cut changes neither the readings nor the pick.
pub(crate) const TRIAL_STEP: usize = 512;
// the bound falls on a step: both readings have read all of it
const _: () = assert!(TRIAL_IN_MAX.is_multiple_of(TRIAL_STEP));

/// One reading of a [`Trial`].
#[derive(Clone, Copy, PartialEq)]
enum Reading {
    Alive,
    /// clean stream end
    Ended,
    /// more output than the cap: it is `Capped` if picked
    Full,
    /// corrupt, or (raw) input after its stream end
    Failed,
}

struct Cand {
    d: flate2::Decompress,
    wrap: Wrap,
    st: Reading,
    /// output so far, a failing call's included
    out: usize,
}

impl Cand {
    fn new(wrap: Wrap) -> Self {
        Cand {
            d: inflater(wrap),
            wrap,
            st: Reading::Alive,
            out: 0,
        }
    }

    /// Read on through `input`, the output discarded, up to `limit`
    /// output bytes.
    fn feed(&mut self, mut input: &[u8], scratch: &mut [u8], limit: usize) {
        loop {
            match self.st {
                Reading::Alive => {}
                // the raw reading would have trailing bytes; a zlib
                // reading that ended wins anyway (see Trial::pick)
                Reading::Ended if self.wrap == Wrap::Raw && !input.is_empty() => {
                    self.st = Reading::Failed;
                    return;
                }
                _ => return,
            }
            let room = scratch.len().min(limit - self.out);
            match inflate(&mut self.d, input, &mut scratch[..room]) {
                Err(p) => {
                    // the output before the failure counts (see
                    // Trial::pick)
                    self.out += p;
                    self.st = Reading::Failed;
                }
                Ok((c, p, end)) => {
                    input = &input[c..];
                    self.out += p;
                    if end {
                        self.st = Reading::Ended;
                    } else if self.out >= limit {
                        self.st = Reading::Full;
                    } else if c == 0 && p == 0 {
                        return;
                    }
                }
            }
        }
    }
}

/// A zlib-looking "deflate" body is read both ways, zlib and raw, with
/// the output discarded, until the pick `decode_body` would make is
/// known: zlib unless the zlib reading fails, then raw. zlib is picked
/// once its reading ends (input after the end is trailing, not a reason
/// to read raw), passes the cap, or the raw reading fails; raw once the
/// zlib reading fails, or is still open at the end of the body. The
/// chosen decoder then replays the held input.
///
/// When both readings fail in one step (a short zlib body with a bad
/// Adler-32 or a corrupt block), or both are still open at the end of
/// the body (a cut one), `decode_body` has no reading and the pick
/// decides only what goes out before the failure: zlib, when only its
/// reading gave output and no more than the cap, so its output is
/// passed on (`Partial`) as for a longer zlib body; raw otherwise.
///
/// A body that keeps both readings going past [`TRIAL_IN_MAX`] bytes
/// is read as zlib once a byte past the bound comes (one that ends at
/// the bound is picked at its end, as above): such a body is crafted,
/// not served, and if its zlib reading fails later it is undecodable
/// here, where `decode_body` might have read it raw. The bound can only make this decoder
/// stricter than `decode_body`, never laxer.
struct Trial {
    z: Cand,
    r: Cand,
    /// input held, replayed by the chosen decoder
    buf: Vec<u8>,
    /// `buf[..fed]` went to both readings
    fed: usize,
}

impl Trial {
    fn new() -> Self {
        Trial {
            z: Cand::new(Wrap::Zlib),
            r: Cand::new(Wrap::Raw),
            buf: Vec::new(),
            fed: 0,
        }
    }

    /// Take input until a pick: (bytes taken, the pick once made).
    /// `eof`: no input after this. `limit`: the cap plus one.
    /// `scratch`: room for the discarded output (the layer's output
    /// room, at least one byte).
    fn feed(
        &mut self,
        input: &[u8],
        eof: bool,
        limit: usize,
        scratch: &mut [u8],
    ) -> (usize, Option<Wrap>) {
        let mut n = 0;
        while n < input.len() {
            if self.buf.len() >= TRIAL_IN_MAX {
                // both readings open after the bound, and the body goes
                // on: zlib. A body that ends at the bound is judged at
                // its end, as a shorter one is.
                return (n, Some(Wrap::Zlib));
            }
            let k = (TRIAL_STEP - self.buf.len() % TRIAL_STEP).min(input.len() - n);
            self.buf.extend_from_slice(&input[n..n + k]);
            n += k;
            if self.buf.len().is_multiple_of(TRIAL_STEP) {
                self.read(scratch, limit);
                if let Some(wrap) = self.pick(false, limit) {
                    return (n, Some(wrap));
                }
            }
        }
        if !eof {
            return (n, None);
        }
        // the last step, short
        self.read(scratch, limit);
        (n, self.pick(true, limit))
    }

    /// Both readings read the held input they have not read yet: a
    /// whole step, or at the end of the body the short last one. One
    /// call per step, whatever pieces it came in, so what a reading
    /// sees within one call (its last output byte and a failure right
    /// after it, such as a bad checksum) does not depend on the split.
    fn read(&mut self, scratch: &mut [u8], limit: usize) {
        let step = &self.buf[self.fed..];
        if !step.is_empty() {
            self.z.feed(step, scratch, limit);
            self.r.feed(step, scratch, limit);
        }
        self.fed = self.buf.len();
    }

    /// The reading to decode with, or None to read on. `limit`: the
    /// cap plus one.
    fn pick(&self, eof: bool, limit: usize) -> Option<Wrap> {
        use Reading::*;
        match (self.z.st, self.r.st) {
            (Failed, Failed) if self.r.out == 0 && (1..limit).contains(&self.z.out) => {
                Some(Wrap::Zlib)
            }
            (Failed, _) => Some(Wrap::Raw),
            (Ended | Full, _) | (_, Failed) => Some(Wrap::Zlib),
            // both readings cut short: as when both fail
            (Alive, Alive) if eof && self.r.out == 0 && (1..limit).contains(&self.z.out) => {
                Some(Wrap::Zlib)
            }
            // the zlib reading is cut short: it fails
            _ if eof => Some(Wrap::Raw),
            _ => None,
        }
    }

    /// Return both readings' inflaters to the pool.
    fn recycle(self) {
        inflater_put(self.z.d);
        inflater_put(self.r.d);
    }
}

/// "deflate": zlib-wrapped per RFC 9110, raw in the wild, read as
/// `decode_body` reads it: the zlib reading unless it fails, then the
/// raw one. The first two bytes decide when they can (a lone first byte
/// waits in `pend`): not a zlib header, raw at once; a zlib header, a
/// [`Trial`], whose held input the chosen decoder replays from `pend`.
struct Deflate {
    d: Option<flate2::Decompress>,
    trial: Option<Box<Trial>>,
    /// bytes to feed before the next input
    pend: Vec<u8>,
    /// the cap plus one: a trial reading past it is settled
    limit: usize,
    /// no more input will come
    eof: bool,
    ended: bool,
}

impl Deflate {
    fn new(max_out: usize) -> Self {
        Deflate {
            d: None,
            trial: None,
            pend: Vec::new(),
            limit: max_out.saturating_add(1),
            eof: false,
            ended: false,
        }
    }

    fn run(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        let Some(d) = &mut self.d else { return Err(0) };
        let (c, p, end) = inflate(d, input, out)?;
        self.ended |= end;
        Ok((c, p))
    }

    /// [`Deflate::run`] over `pend`, then over `input`. Output from
    /// `pend` is returned with no input consumed; the pump comes back
    /// for the rest.
    fn run_after_pend(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        while !self.pend.is_empty() {
            let mut pend = std::mem::take(&mut self.pend);
            let r = self.run(&pend, out);
            let (c, p) = match r {
                Ok(cp) => cp,
                Err(p) => {
                    self.pend = pend;
                    return Err(p);
                }
            };
            pend.drain(..c);
            self.pend = pend;
            if p > 0 {
                return Ok((0, p));
            }
            if self.ended {
                return after_end(!self.pend.is_empty() || !input.is_empty());
            }
            if c == 0 {
                // neither input taken nor output given, not at the end
                return Err(0);
            }
        }
        self.run(input, out)
    }

    /// Input into the trial, if one runs: bytes taken. Once it picks,
    /// the chosen decoder starts on the held input. `out` is scratch.
    fn trial_feed(&mut self, input: &[u8], out: &mut [u8]) -> usize {
        let Some(t) = &mut self.trial else { return 0 };
        let (n, pick) = t.feed(input, self.eof, self.limit, out);
        if let Some(wrap) = pick {
            if let Some(mut t) = self.trial.take() {
                self.pend = std::mem::take(&mut t.buf);
                t.recycle();
            }
            self.d = Some(inflater(wrap));
        }
        n
    }

    fn recycle(self) {
        if let Some(d) = self.d {
            inflater_put(d);
        }
        if let Some(t) = self.trial {
            t.recycle();
        }
    }

    fn ended(&self) -> bool {
        self.ended
    }

    /// No more input will come: a [`Trial`] settles.
    fn input_end(&mut self) {
        self.eof = true;
    }

    /// Input held: a lone first byte, a trial's input, or held input
    /// the chosen decoder still has to replay.
    #[cfg(test)]
    fn held_input(&self) -> usize {
        self.pend.len() + self.trial.as_ref().map_or(0, |t| t.buf.len())
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        if self.ended {
            // input here or still held from a trial
            return after_end(!input.is_empty() || !self.pend.is_empty());
        }
        if self.d.is_none() && self.trial.is_none() {
            let mut hd = self.pend.iter().chain(input).copied();
            match (hd.next(), hd.next()) {
                (Some(b0), Some(b1)) if is_zlib(b0, b1) => {
                    self.trial = Some(Box::new(Trial::new()));
                    let held = std::mem::take(&mut self.pend);
                    let n = self.trial_feed(&held, out);
                    self.pend.extend_from_slice(&held[n..]);
                }
                // not zlib: the zlib reading fails on its header
                (Some(_), Some(_)) => self.d = Some(inflater(Wrap::Raw)),
                // under two bytes in all: the zlib reading is cut short
                _ if self.eof => self.d = Some(inflater(Wrap::Raw)),
                _ => {
                    self.pend.extend_from_slice(input);
                    return Ok((input.len(), 0));
                }
            }
        }
        let n = self.trial_feed(input, out);
        if self.trial.is_some() {
            return Ok((n, 0));
        }
        let (c, p) = self.run_after_pend(&input[n..], out)?;
        Ok((n + c, p))
    }
}

struct Brotli {
    st: Box<BrState>,
    ended: bool,
    /// most input one call takes ([`BR_IN_MAX`]; a test sets it small)
    max_in: usize,
    /// most input one call took
    #[cfg(test)]
    most_in: usize,
}

impl Brotli {
    fn new() -> Self {
        Brotli {
            st: Box::new(brotli_strict()),
            ended: false,
            max_in: BR_IN_MAX,
            #[cfg(test)]
            most_in: 0,
        }
    }

    fn ended(&self) -> bool {
        self.ended
    }

    /// Feed at most `n` input bytes per call; the most one call took so
    /// far.
    #[cfg(test)]
    fn limit_in(&mut self, n: Option<usize>) -> usize {
        if let Some(n) = n {
            self.max_in = n;
        }
        self.most_in
    }

    /// A failing call reports only what it pushed out: the decoder
    /// keeps decoded bytes in its ring buffer until it needs input or
    /// the buffer wraps, so how much of the output before a corrupt
    /// meta-block is passed on depends on where the pieces cut the body.
    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        use brotli::{BrotliDecompressStream, BrotliResult};
        if self.ended {
            return after_end(!input.is_empty());
        }
        // feed at most max_in bytes: the pump steps on with the rest
        let input = &input[..input.len().min(self.max_in)];
        #[cfg(test)]
        {
            self.most_in = self.most_in.max(input.len());
        }
        let (mut avail_in, mut in_off) = (input.len(), 0usize);
        let (mut avail_out, mut out_off, mut total) = (out.len(), 0usize, 0);
        match BrotliDecompressStream(
            &mut avail_in,
            &mut in_off,
            input,
            &mut avail_out,
            &mut out_off,
            out,
            &mut total,
            &mut self.st,
        ) {
            BrotliResult::ResultSuccess => self.ended = true,
            BrotliResult::ResultFailure => return Err(out_off),
            _ => {}
        }
        Ok((in_off, out_off))
    }
}

/// zstd block header size.
const ZSTD_BLOCK_HDR: usize = 3;
/// Largest zstd frame header (RFC 8878): magic 4, descriptor 1,
/// window 1, dictionary ID 4, content size 8.
const ZSTD_FRAME_HDR_MAX: usize = 18;
/// Most input one call takes over a frame's first
/// [`ZSTD_FRAME_HDR_MAX`] bytes: one short of a magic number. zstd
/// built with its pre-1.0 decoders (the `legacy` cargo feature, or a
/// system libzstd) may hand a frame whose header fails to parse to
/// them when the call's input starts with a pre-1.0 magic (libzstd
/// 1.5.7 looks at the call's first bytes, not the frame's), and those
/// size their buffers from the declared window without the window
/// limit. In 3-byte pieces no call starts with a magic number, a bad
/// magic fails in libzstd itself, and no call holds a whole frame (the
/// library then decodes it in one shot, without the window check).
const ZSTD_HDR_PIECE: usize = 3;

/// zstd reports no output of a failing call, so input goes in no
/// faster than the decoder asks for it, minus the next block header it
/// preloads: one call decodes at most one block, a block header is
/// read in a call of its own, and output still buffered is flushed
/// before more input. A corrupt compressed block or a corrupt block
/// header then fails a call that decoded nothing, so the output of the
/// blocks before it is kept whatever the pieces.
///
/// A failure at a frame's end is not paced: a raw block goes in as its
/// bytes arrive, and the call that brings its last bytes runs the
/// frame's end check (a declared content size the blocks do not match)
/// and loses what it decoded. How much of that block's output is passed
/// on, and so the outcome (`Partial`, `Error`, or `Capped` when it
/// passes the cap), then depends on where the pieces cut the body, as
/// for `br`. Such a body is still never decoded.
///
/// The pacing relies on how libzstd sizes its hint (the rest of the
/// block plus the next block header); its API promises only that the
/// hint stays within the current frame. With the crate's libzstd the
/// output before a failure is pinned by the
/// `output_before_a_failure_*` tests. A library that hinted more could
/// lose a valid block's output to a failure in the next block (less
/// `Partial` output, or `Error`), never decode a corrupt body.
struct Zstd {
    dec: zstd::zstd_safe::DCtx<'static>,
    /// the decoder's last size hint: 0 once a frame is complete
    hint: usize,
    /// the last call filled the output: flush before more input
    full: bool,
    /// bytes of the current frame in so far, counted to
    /// [`ZSTD_FRAME_HDR_MAX`]
    in_frame: usize,
    /// most input one call took over a frame's first bytes, and all of
    /// it
    #[cfg(test)]
    hdr_in: (usize, usize),
}

impl Zstd {
    fn new() -> Self {
        use zstd::zstd_safe::{DCtx, DParameter};
        let dec = pool::take(&ZSTDS).unwrap_or_else(|| {
            let mut dec = DCtx::create();
            // a session reset keeps it
            dec.set_parameter(DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX))
                .expect("a window log in zstd's range");
            dec
        });
        Zstd {
            dec,
            // not 0: a body with no complete frame is cut short
            hint: ZSTD_BLOCK_HDR + ZSTD_HDR_PIECE,
            full: false,
            in_frame: 0,
            #[cfg(test)]
            hdr_in: (0, 0),
        }
    }

    /// Reset the session (parameters stay) and pool the context,
    /// unless its buffers grew past [`ZSTD_POOL_MAX_BYTES`].
    fn recycle(mut self) {
        use zstd::zstd_safe::ResetDirective;
        if self.dec.sizeof() <= ZSTD_POOL_MAX_BYTES
            && self.dec.reset(ResetDirective::SessionOnly).is_ok()
        {
            pool::put(&ZSTDS, self.dec, ZSTD_POOL);
        }
    }

    fn ended(&self) -> bool {
        self.hint == 0
    }

    fn run(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        use zstd::zstd_safe::{InBuffer, OutBuffer};
        let mut inb = InBuffer::around(input);
        let mut outb = OutBuffer::around(out);
        let r = self
            .dec
            .decompress_stream(&mut outb, &mut inb)
            .map_err(|_| 0usize)?;
        let (c, p) = (inb.pos(), outb.pos());
        if c > 0 || p > 0 {
            self.hint = r;
        }
        self.in_frame = if r == 0 {
            0
        } else {
            (self.in_frame + c).min(ZSTD_FRAME_HDR_MAX)
        };
        self.full = p == out.len();
        Ok((c, p))
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        if input.is_empty() && !self.full {
            // nothing to flush and no input: zstd fails a stream after
            // 16 calls in a row without progress (empty pushes, the
            // last step of every push)
            return Ok((0, 0));
        }
        if self.full && !input.is_empty() {
            let (_, p) = self.run(&[], out)?;
            if p > 0 {
                return Ok((0, p));
            }
        }
        let want = match self.hint {
            0 => ZSTD_HDR_PIECE,
            h if h > ZSTD_BLOCK_HDR => h - ZSTD_BLOCK_HDR,
            h => h,
        };
        let mut input = &input[..input.len().min(want)];
        if self.in_frame < ZSTD_FRAME_HDR_MAX {
            input = &input[..input.len().min(ZSTD_HDR_PIECE)];
            #[cfg(test)]
            {
                self.hdr_in.0 = self.hdr_in.0.max(input.len());
                self.hdr_in.1 += input.len();
            }
        }
        self.run(input, out)
    }
}

enum Layer {
    Gzip(Gzip),
    Deflate(Deflate),
    Br(Brotli),
    Zstd(Zstd),
}

impl Layer {
    fn new(e: Encoding, max_out: usize) -> Layer {
        match e {
            Encoding::Gzip => Layer::Gzip(Gzip::new()),
            Encoding::Deflate => Layer::Deflate(Deflate::new(max_out)),
            Encoding::Br => Layer::Br(Brotli::new()),
            Encoding::Zstd => Layer::Zstd(Zstd::new()),
        }
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        match self {
            Layer::Gzip(g) => g.step(input, out),
            Layer::Deflate(d) => d.step(input, out),
            Layer::Br(b) => b.step(input, out),
            Layer::Zstd(z) => z.step(input, out),
        }
    }

    /// No more input will come (a [`Trial`] settles on it).
    fn input_end(&mut self) {
        if let Layer::Deflate(d) = self {
            d.input_end();
        }
    }

    /// Input bytes held outside the decoder libraries.
    #[cfg(test)]
    fn held_input(&self) -> usize {
        match self {
            Layer::Gzip(g) => g.held_input(),
            Layer::Deflate(d) => d.held_input(),
            Layer::Br(_) | Layer::Zstd(_) => 0,
        }
    }

    /// Pool the decoder state (brotli has no reset: freed).
    fn recycle(self) {
        match self {
            Layer::Gzip(g) => g.recycle(),
            Layer::Deflate(d) => d.recycle(),
            Layer::Br(_) => {}
            Layer::Zstd(z) => z.recycle(),
        }
    }

    /// The coded stream reached its end: input that stops anywhere else
    /// is cut short.
    fn ended(&self) -> bool {
        match self {
            Layer::Gzip(g) => g.ended(),
            Layer::Deflate(d) => d.ended(),
            Layer::Br(b) => b.ended(),
            Layer::Zstd(z) => z.ended(),
        }
    }
}

/// Push-mode decoder for a `Content-Encoding` value: raw body pieces go
/// in as they arrive, decoded bytes come out through a callback (which
/// returns false to stop).
///
/// It is for a body that arrives in pieces: an agent that reads BODY
/// frames itself, or any other piecewise source. A handler that holds a
/// whole [`Request`](crate::server::Request) uses
/// [`Request::decoded_body`](crate::server::Request::decoded_body) or
/// [`Request::decoded_prefix`](crate::server::Request::decoded_prefix).
///
/// The rules are [`decode_body`](crate::decode::decode_body)'s: one
/// coding token (a list is [`CodingError::Multiple`]); `identity` and
/// an empty value pass the body through uncapped; output past
/// `max_out` ends the stream with [`Outcome::Capped`] after exactly
/// `max_out` bytes; trailing bytes, a cut and corrupt input are
/// [`Outcome::Partial`] (or [`Outcome::Error`] before any output); a
/// body of no bytes decodes to nothing, [`Outcome::Ok`]. It never
/// decodes a body `decode_body` refuses, and refuses three kinds of
/// body `decode_body` may decode:
/// - a `deflate` body whose zlib and raw readings both stay open past
///   its first 64 KiB is read as zlib from there: if that reading fails
///   later, the body is undecodable here, where `decode_body` may read
///   it raw. Only crafted bodies read both ways that far.
/// - a zstd frame that declares a window over 8 MiB is refused also when
///   it is small and declares its content size: `decode_body` may
///   decode such a frame in one shot, without the window check.
/// - a pre-1.0 zstd frame is refused, also when another crate in the
///   build turns on zstd's `legacy` feature (its pre-1.0 decoders),
///   with which `decode_body` decodes it. Tested with the crate's own
///   libzstd, with and without `legacy`.
///
/// A corrupt body whose valid output passes the cap may be `Capped`
/// here and undecodable in `decode_body`, or the other way round (see
/// [`DecodeError::OverCap`](crate::decode::DecodeError::OverCap)).
/// A `deflate` body that both readings still read when its zlib
/// reading passes the cap and then fails (a bad checksum, say) is read
/// raw here if the failure falls in the same 512-byte step of the body,
/// and as zlib, `Capped` with zlib's bytes, if it falls in a later
/// step, where `decode_body` may still read it raw.
///
/// Identity output (`identity` or an empty value) goes to the callback
/// piece by piece as pushed, with no earlier bytes in front: a consumer
/// that matches across pieces keeps its own carry for it. Coded output
/// comes with the overlap (see [`Out`]).
///
/// For `br`, how much of the output before a corrupt part reaches the
/// callback can depend on where the pieces cut the body (the brotli
/// decoder holds decoded bytes until it needs input), and so can the
/// outcome: `Partial`, `Error`, or `Capped` when that output passes the
/// cap. The same holds for `zstd` when a frame fails at its end, such as
/// a declared content size its blocks do not match: the decoder call
/// that brings a raw block's last bytes runs that check and its output
/// is lost, so how much of the block is passed on depends on the
/// pieces. Either way the stream never decodes a body `decode_body`
/// refuses: the outcome is never `Ok`, and `Capped` only when the
/// output before the failure reaches the cap.
///
/// Memory: the decoder writes straight into a per-thread scratch behind
/// the kept overlap (a 64 KiB decode step plus the overlap, borrowed
/// for one call), so the consumer scans new bytes with the previous
/// ones still in front (no chunk buffer). Between pushes a stream holds
/// the overlap and its decoder state: the coding's sliding window (at
/// most 32 KiB deflate, 8 MiB zstd, 16 MiB brotli) and the decoder's
/// working buffers on top: an inflater is ~46 KiB in all, a zstd
/// context ~94 KiB fresh and ~8.5 MiB after an 8 MiB window. A
/// `deflate` body that starts like zlib is read both ways until the
/// reading is known: two inflaters, and up to 64 KiB of its input is
/// held, so its first output may come only in
/// [`finish`](Self::finish). None of this grows with `max_out`.
///
/// ```
/// use std::io::Write;
/// use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
///
/// let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
/// gz.write_all(b"hello, streamed world").unwrap();
/// let wire = gz.finish().unwrap();
/// let (a, rest) = wire.split_at(wire.len() / 3);
/// let (b, c) = rest.split_at(rest.len() / 2);
///
/// let mut dec = StreamDecoder::new("gzip", 1 << 20).unwrap();
/// let mut body = Vec::new();
/// // buf[..start] is earlier output kept as overlap: take only buf[start..]
/// let mut out = |buf: &[u8], start: usize| {
///     body.extend_from_slice(&buf[start..]);
///     true
/// };
/// let mut outcome = None;
/// for piece in [a, b, c] {
///     match dec.push(piece, &mut out) {
///         Progress::More => {}
///         // capped or undecodable: the rest of the body is not needed
///         Progress::Done(o) => {
///             outcome = Some(o);
///             break;
///         }
///         // the consumer returned false
///         Progress::Stopped => break,
///     }
/// }
/// let outcome = outcome.unwrap_or_else(|| dec.finish(&mut out));
/// assert_eq!(outcome, Outcome::Ok);
/// assert_eq!(body, b"hello, streamed world");
/// ```
pub struct StreamDecoder {
    enc: Option<Encoding>,
    /// None: identity
    layer: Option<Layer>,
    max_out: usize,
    total_out: usize,
    /// any input byte came in
    fed: bool,
    /// how a stream that is over ended
    done: Option<Outcome>,
    /// the consumer returned false: the stream is over
    stopped: bool,
    /// set across a push or finish: still set at the next call, the
    /// consumer panicked out of the last one
    in_call: bool,
    /// earlier output kept in front of new output
    keep: usize,
    /// the last `keep` output bytes, between pushes
    tail: Vec<u8>,
    /// the scratch borrowed during a push (empty otherwise) and the
    /// write position in it
    scratch: Vec<u8>,
    wpos: usize,
}

impl fmt::Debug for StreamDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamDecoder")
            .field("encoding", &self.enc)
            .field("max_out", &self.max_out)
            .field("total_out", &self.total_out)
            .field("overlap", &self.keep)
            .field("done", &self.done)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

impl StreamDecoder {
    /// A decoder for one `content-encoding` header value with an output
    /// cap of `max_out` bytes (identity output is not capped).
    /// [`CodingError`] names an unknown coding, or says the value is a
    /// list.
    ///
    /// A response whose `content-encoding` header appears more than
    /// once is undecodable (SPEC §4.5), as
    /// [`Request::decoded_body`](crate::server::Request::decoded_body)
    /// treats it. This takes one value: refuse such a response, or pass
    /// its values joined with `, `, which this refuses as
    /// [`CodingError::Multiple`].
    pub fn new(content_encoding: &str, max_out: usize) -> Result<StreamDecoder, CodingError> {
        let enc = coding(content_encoding)?;
        Ok(StreamDecoder {
            enc,
            layer: enc.map(|e| Layer::new(e, max_out)),
            max_out,
            total_out: 0,
            fed: false,
            done: None,
            stopped: false,
            in_call: false,
            keep: DEFAULT_OVERLAP,
            tail: Vec::new(),
            scratch: Vec::new(),
            wpos: 0,
        })
    }

    /// Keep `n` bytes of earlier output in front of new output (see
    /// [`Out`]); a pattern scan needs its longest pattern minus one.
    /// Default [`DEFAULT_OVERLAP`]; at most [`MAX_OVERLAP`], a larger
    /// `n` is clamped to it. Set it before the first push: raised later,
    /// the next piece may come with fewer earlier bytes than asked.
    pub fn with_overlap(mut self, n: usize) -> Self {
        self.keep = n.min(MAX_OVERLAP);
        self
    }

    /// The coding decoded; `None` for `identity` or an empty value.
    pub fn encoding(&self) -> Option<Encoding> {
        self.enc
    }

    /// Input bytes held between pushes outside the decoder libraries: a
    /// gzip header part, a deflate start or trial.
    #[cfg(test)]
    pub(crate) fn held_input(&self) -> usize {
        self.layer.as_ref().map_or(0, Layer::held_input)
    }

    /// Feed brotli at most `n` input bytes per call; the most one call
    /// took so far.
    #[cfg(test)]
    pub(crate) fn brotli_in(&mut self, n: Option<usize>) -> usize {
        let Some(Layer::Br(b)) = &mut self.layer else {
            panic!("not br")
        };
        b.limit_in(n)
    }

    /// The most input one zstd call took over a frame's first bytes,
    /// and all input fed over them.
    #[cfg(test)]
    pub(crate) fn zstd_header_in(&self) -> (usize, usize) {
        let Some(Layer::Zstd(z)) = &self.layer else {
            panic!("not zstd")
        };
        z.hdr_in
    }

    /// Decode into the borrowed scratch behind the overlap, at most
    /// [`DECODE_STEP`] bytes per decoder call, until the input runs out
    /// or the output goes past the cap. Each call has room for one byte
    /// more than the cap allows: that byte is never passed on, it only
    /// tells a body cut by the cap from one that ends exactly there.
    /// Sets `done` when the stream is over.
    fn pump(&mut self, mut input: &[u8], out: &mut Out) -> Progress {
        self.fed |= !input.is_empty();
        let Some(layer) = self.layer.as_mut() else {
            // identity: the body whole, uncapped, as decode_body has it
            if !input.is_empty() && !out(input, 0) {
                return Progress::Stopped;
            }
            return Progress::More;
        };
        if self.scratch.is_empty() {
            let mut w = scratch_get(self.keep + DECODE_STEP);
            let t = &self.tail[self.tail.len().saturating_sub(self.keep)..];
            w[..t.len()].copy_from_slice(t);
            self.wpos = t.len();
            self.scratch = w;
        }
        loop {
            if self.wpos > self.keep && self.scratch.len() - self.wpos < DECODE_STEP {
                // carry the overlap to the front: a full step of room
                self.scratch
                    .copy_within(self.wpos - self.keep..self.wpos, 0);
                self.wpos = self.keep;
            }
            let pos = self.wpos;
            let left = self.max_out - self.total_out;
            // a pooled scratch may be larger than this stream needs
            let room = left
                .saturating_add(1)
                .min(DECODE_STEP)
                .min(self.scratch.len() - pos);
            let (c, p, failed) = match layer.step(input, &mut self.scratch[pos..pos + room]) {
                Ok((c, p)) => (c, p, false),
                Err(p) => (0, p, true),
            };
            input = &input[c..];
            let n = p.min(left);
            if n > 0 {
                self.wpos += n;
                self.total_out += n;
                if !out(&self.scratch[..pos + n], pos) {
                    return Progress::Stopped;
                }
            }
            if p > n {
                return self.end(Outcome::Capped);
            }
            // a decoder that neither takes input nor gives output with
            // input left would drop it: undecodable
            if failed || c == 0 && p == 0 && !input.is_empty() {
                return self.end(self.outcome(true));
            }
            if c == 0 && p == 0 {
                return Progress::More;
            }
        }
    }

    fn end(&mut self, o: Outcome) -> Progress {
        self.done = Some(o);
        Progress::Done(o)
    }

    /// How the stream ended; `failed`: the decoder found it undecodable.
    fn outcome(&self, failed: bool) -> Outcome {
        // a coded body of no bytes is an empty body (HEAD, 204, 304)
        let cut = self.fed && self.layer.as_ref().is_some_and(|l| !l.ended());
        match (failed || cut, self.total_out > 0) {
            (false, _) => Outcome::Ok,
            (true, true) => Outcome::Partial,
            (true, false) => Outcome::Error,
        }
    }

    /// Return the scratch; `save`: keep its last `keep` output bytes
    /// for the next push.
    fn release(&mut self, save: bool) {
        if self.scratch.is_empty() {
            return;
        }
        let w = std::mem::take(&mut self.scratch);
        if save {
            self.tail.clear();
            self.tail
                .extend_from_slice(&w[self.wpos.saturating_sub(self.keep)..self.wpos]);
        }
        scratch_put(w);
    }

    /// A consumer that panicked out of the last call left that call's
    /// input partly decoded: the stream is over, undecodable.
    fn unwound(&mut self) {
        if std::mem::take(&mut self.in_call) {
            self.done = Some(Outcome::Error);
            self.release(false);
        }
    }

    /// Feed the next raw piece. After [`Progress::Done`] the stream is
    /// over: a later push decodes nothing and says `Done` again. After
    /// [`Progress::Stopped`] likewise: a later push decodes nothing and
    /// says `Stopped`.
    ///
    /// A consumer that panics out of a push or [`finish`](Self::finish)
    /// leaves that call's input partly decoded. If the panic is caught,
    /// the stream is over: later calls say `Done(Outcome::Error)` and
    /// [`Outcome::Error`] without calling the consumer.
    pub fn push(&mut self, input: &[u8], out: &mut Out) -> Progress {
        if self.stopped {
            return Progress::Stopped;
        }
        self.unwound();
        if let Some(o) = self.done {
            return Progress::Done(o);
        }
        self.in_call = true;
        let p = self.pump(input, out);
        self.in_call = false;
        self.stopped = p == Progress::Stopped;
        self.release(p == Progress::More);
        p
    }

    /// The input ended: flush, then report how decoding went; a later
    /// call returns the same. After a consumer stop (in a push or in
    /// this flush) it reports [`Outcome::Ok`] without calling the
    /// consumer again: that `Ok` says only that the consumer ended the
    /// stream, nothing about the rest of the body.
    pub fn finish(&mut self, out: &mut Out) -> Outcome {
        if self.stopped {
            return Outcome::Ok;
        }
        self.unwound();
        if let Some(o) = self.done {
            return o;
        }
        if let Some(l) = &mut self.layer {
            l.input_end();
        }
        self.in_call = true;
        let p = self.pump(&[], out);
        self.in_call = false;
        let o = match p {
            Progress::More => self.outcome(false),
            Progress::Stopped => {
                self.stopped = true;
                Outcome::Ok
            }
            Progress::Done(o) => o,
        };
        self.done = Some(o);
        self.release(false);
        o
    }
}

impl Drop for StreamDecoder {
    fn drop(&mut self) {
        self.release(false);
        if let Some(l) = self.layer.take() {
            l.recycle();
        }
    }
}
