//! Response body decoding for min_waf: the engine taps the raw upstream
//! bytes (a prefix, possibly cut mid-stream), the agent undoes
//! `Content-Encoding` here, push-style ([`StreamDecoder`]): a tap is
//! fed BODY frame by frame, a whole held body in one piece. Output is
//! capped; a truncated input decodes as far as it goes.

#[derive(Clone, Copy)]
enum Enc {
    Gzip,
    Deflate,
    Br,
    Zstd,
}

const CODINGS: [(&str, Option<Enc>); 7] = [
    ("gzip", Some(Enc::Gzip)), ("br", Some(Enc::Br)),
    ("zstd", Some(Enc::Zstd)), ("deflate", Some(Enc::Deflate)),
    ("x-gzip", Some(Enc::Gzip)), ("identity", None), ("", None),
];

/// A coding token, compared without allocating; the lower-cased token
/// is built only for the error.
fn parse(token: &str) -> Result<Option<Enc>, String> {
    let t = token.trim();
    CODINGS.iter().find(|(n, _)| t.eq_ignore_ascii_case(n))
        .map(|&(_, e)| e)
        .ok_or_else(|| t.to_ascii_lowercase())
}

/// How a [`StreamDecoder`] ended: `Ok` — clean end of the coding or
/// the output cap reached; `Partial` — input cut or corrupt after some
/// output; `Error` — nothing decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Partial,
    Error,
}

/// Result of [`StreamDecoder::push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// all input consumed; feed more (or `finish`)
    More,
    /// the consumer returned false: scanning is over
    Stopped,
    /// the decoder is done (output cap, corrupt data): no more input
    Done(Outcome),
}

// Window sizes: none of the limits below is the inspection window.
// The engine's raw tap cap (`xngin_res_body_max`, compressed bytes),
// the decoded cap (`max_out`, `--max-decoded`) and [`DECODE_STEP`] are
// independent; each constant here bounds one decoder's own work.

/// Discarded-output scratch of a deflate [`Trial`]: a buffer size only.
const PUSH_BUF: usize = 16 * 1024;
/// Largest gzip header gathered (FEXTRA/FNAME/FCOMMENT included):
/// headers are tiny, a huge one is not a page. A header-format bound,
/// not the tap window: a bigger tap or decoded cap does not change it.
const GZ_HDR_MAX: usize = 64 * 1024;
/// gzip member trailer: CRC32 + ISIZE.
const GZ_TRAILER: usize = 8;

/// Bounded per-thread LIFO pools of decoder states and scratch
/// buffers: a finished stream's state is reset and reused by the next
/// one on the same runtime thread instead of being freed and built
/// again (an inflater is ~46 KiB, a zstd context ~94 KiB plus its CPU
/// detection). Each pool keeps at most a few entries; beyond that a
/// state is freed as before.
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

/// Pooled inflaters / zstd contexts per thread.
const INFLATE_POOL: usize = 8;
const ZSTD_POOL: usize = 4;
/// Pooled [`PUSH_BUF`] buffers per thread (deflate trial scratch).
const BUF_POOL: usize = 2;

thread_local! {
    static INFLATERS: std::cell::RefCell<Vec<flate2::Decompress>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static ZSTDS: std::cell::RefCell<Vec<zstd::stream::raw::Decoder<'static>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static BUFS: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A raw (`zlib == false`) or zlib inflater, reset from the pool.
fn inflater(zlib: bool) -> flate2::Decompress {
    match pool::take(&INFLATERS) {
        Some(mut d) => {
            d.reset(zlib);
            d
        }
        None => flate2::Decompress::new(zlib),
    }
}

fn inflater_put(d: flate2::Decompress) {
    pool::put(&INFLATERS, d, INFLATE_POOL);
}

/// A [`PUSH_BUF`] scratch buffer, borrowed for one synchronous call.
/// Its bytes are stale: only what a decoder writes is ever read.
fn buf_get() -> Vec<u8> {
    pool::take(&BUFS).unwrap_or_else(|| vec![0u8; PUSH_BUF])
}

fn buf_put(b: Vec<u8>) {
    pool::put(&BUFS, b, BUF_POOL);
}

/// One decoder step: `(input consumed, output produced)`, or
/// `Err(output produced)` when the input is corrupt: `out[..n]` was
/// decoded before the failure and is still scanned, so what a corrupt
/// stream yields does not depend on where BODY frames cut it.
type Step = Result<(usize, usize), usize>;

/// One raw-inflate step: (input consumed, output produced, stream end),
/// or Err(output produced before the failure).
fn inflate(d: &mut flate2::Decompress, input: &[u8], out: &mut [u8])
    -> Result<(usize, usize, bool), usize>
{
    let (i0, o0) = (d.total_in(), d.total_out());
    let st = d.decompress(input, out, flate2::FlushDecompress::None);
    // both flate2 backends count the output of a failing call
    let p = (d.total_out() - o0) as usize;
    match st {
        Ok(st) => Ok(((d.total_in() - i0) as usize, p,
                      st == flate2::Status::StreamEnd)),
        Err(_) => Err(p),
    }
}

/// gzip member state: header bytes are gathered until complete, then
/// raw inflate, then the [`GZ_TRAILER`] (CRC32 + ISIZE), skipped
/// unchecked: the scan only reads the decoded prefix, a corrupt stream
/// is still scanned, and the checksum would cost a pass over the output.
/// Concatenated members are decoded like `MultiGzDecoder`.
struct Gzip {
    st: GzSt,
    hdr: Vec<u8>,
    inflate: flate2::Decompress,
    trailer: usize,
    members: usize,
}

#[derive(PartialEq)]
enum GzSt {
    Header,
    Body,
    Trailer,
}

/// Length of a complete gzip header at the start of `b`: Ok(None) when
/// more bytes are needed, Err when it is not gzip.
fn gzip_header_len(b: &[u8]) -> Result<Option<usize>, ()> {
    if !b.is_empty() && b[0] != 0x1f || b.len() >= 2 && b[1] != 0x8b
        || b.len() >= 3 && b[2] != 8
    {
        return Err(());
    }
    if b.len() < 10 {
        return Ok(None);
    }
    let flg = b[3];
    let mut p = 10;
    if flg & 0x04 != 0 {
        // FEXTRA
        if b.len() < p + 2 {
            return Ok(None);
        }
        p += 2 + (b[p] as usize | (b[p + 1] as usize) << 8);
    }
    for bit in [0x08u8, 0x10] {
        // FNAME, FCOMMENT: zero-terminated
        if flg & bit != 0 {
            if p > b.len() {
                return Ok(None);
            }
            match b[p..].iter().position(|&c| c == 0) {
                Some(z) => p += z + 1,
                None => return Ok(None),
            }
        }
    }
    if flg & 0x02 != 0 {
        p += 2; // FHCRC
    }
    Ok(if p <= b.len() { Some(p) } else { None })
}

impl Gzip {
    fn new() -> Self {
        Gzip {
            st: GzSt::Header,
            hdr: Vec::new(),
            inflate: inflater(false),
            trailer: 0,
            members: 0,
        }
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        match self.st {
            GzSt::Header => {
                if input.is_empty() {
                    return Ok((0, 0));
                }
                if self.hdr.is_empty() {
                    // usual case: the whole header is in this piece
                    match gzip_header_len(input) {
                        Err(()) => return Err(0),
                        Ok(Some(n)) if n <= GZ_HDR_MAX => {
                            self.st = GzSt::Body;
                            return Ok((n, 0));
                        }
                        _ => {}
                    }
                }
                // gather a header split across pieces
                let had = self.hdr.len();
                let take = input.len().min(GZ_HDR_MAX - had);
                if take == 0 {
                    return Err(0);
                }
                self.hdr.extend_from_slice(&input[..take]);
                match gzip_header_len(&self.hdr).map_err(|()| 0usize)? {
                    Some(n) => {
                        self.hdr.clear();
                        self.st = GzSt::Body;
                        Ok((n - had, 0))
                    }
                    None => Ok((take, 0)),
                }
            }
            GzSt::Body => {
                let (c, p, end) = inflate(&mut self.inflate, input, out)?;
                if end {
                    self.st = GzSt::Trailer;
                }
                Ok((c, p))
            }
            GzSt::Trailer => {
                let n = input.len().min(GZ_TRAILER - self.trailer);
                self.trailer += n;
                if self.trailer == GZ_TRAILER {
                    self.trailer = 0;
                    self.inflate.reset(false);
                    self.members += 1;
                    self.st = GzSt::Header;
                }
                Ok((n, 0))
            }
        }
    }

    fn ended(&self) -> bool {
        self.st == GzSt::Header && self.hdr.is_empty() && self.members > 0
    }
}

/// A zlib header: CM 8 (deflate), CINFO <= 7, FCHECK. A raw deflate
/// stream can start like this too (a non-final stored block with set
/// padding bits, e.g. `78 01 00 fe ff`): see [`Trial`].
fn is_zlib(b0: u8, b1: u8) -> bool {
    b0 & 0x0f == 8 && b0 >> 4 <= 7
        && (u16::from(b0) << 8 | u16::from(b1)) % 31 == 0
}

/// Input a [`Trial`] holds at most before it settles: bounds the
/// probe's memory per stream, independent of the tap size (a real zlib
/// stream settles within its first bytes; a larger tap is replayed past
/// the pick as usual).
const TRIAL_IN_MAX: usize = 64 * 1024;
/// Discarded output one trial reading may produce before it counts as
/// settled (bomb guard): bounds the probe's CPU, independent of the
/// decoded cap (the chosen decoder still decodes up to `max_out`).
const TRIAL_OUT_MAX: usize = 1 << 20;
/// Input fed to both trial readings per lockstep round.
const TRIAL_STEP: usize = 512;

/// One reading of a [`Trial`]: still going, stream end, output bound
/// reached, or failed at this input offset.
#[derive(Clone, Copy, PartialEq)]
enum Reading {
    Alive,
    Ended,
    Full,
    Failed(u64),
}

struct Cand {
    d: flate2::Decompress,
    st: Reading,
    out: usize,
}

impl Cand {
    fn new(zlib: bool) -> Self {
        Cand { d: inflater(zlib), st: Reading::Alive, out: 0 }
    }

    fn feed(&mut self, mut input: &[u8], scratch: &mut [u8]) {
        while self.st == Reading::Alive {
            let room = scratch.len().min(TRIAL_OUT_MAX - self.out);
            match inflate(&mut self.d, input, &mut scratch[..room]) {
                Err(_) => self.st = Reading::Failed(self.d.total_in()),
                Ok((c, p, end)) => {
                    input = &input[c..];
                    self.out += p;
                    if end {
                        self.st = Reading::Ended;
                    } else if self.out >= TRIAL_OUT_MAX {
                        self.st = Reading::Full;
                    } else if c == 0 && p == 0 {
                        break;
                    }
                }
            }
        }
    }
}

/// A zlib-looking "deflate" body is read both ways, zlib and raw, in
/// lockstep with the output discarded, until a reading fails or both
/// settle (stream end, output bound, [`TRIAL_IN_MAX`] input, end of
/// body). The pick then replays the held input. It depends only on
/// where in the stream each reading fails or settles, never on how the
/// body was cut into BODY frames: a lone failure loses; both failed,
/// the later one wins (it decodes more); both settled, a clean stream
/// end wins, zlib first (RFC 9110), else zlib. A real zlib stream
/// settles within its first bytes: its raw reading, a stored block,
/// fails the LEN/NLEN check.
struct Trial {
    z: Cand,
    r: Cand,
    buf: Vec<u8>,
}

impl Trial {
    fn new() -> Self {
        Trial { z: Cand::new(true), r: Cand::new(false), buf: Vec::new() }
    }

    /// Take input until a pick: (bytes taken, Some(zlib) once picked).
    fn feed(&mut self, input: &[u8], eof: bool) -> (usize, Option<bool>) {
        let mut scratch = Vec::new();
        let mut n = 0;
        let res = loop {
            if let Some(zlib) = self.pick(eof && n == input.len()) {
                break (n, Some(zlib));
            }
            if n == input.len() {
                break (n, None);
            }
            // pick() is Some once buf holds TRIAL_IN_MAX: k > 0
            let k = (input.len() - n).min(TRIAL_STEP)
                .min(TRIAL_IN_MAX - self.buf.len());
            let piece = &input[n..n + k];
            if scratch.is_empty() {
                scratch = buf_get();
            }
            self.buf.extend_from_slice(piece);
            self.z.feed(piece, &mut scratch);
            self.r.feed(piece, &mut scratch);
            n += k;
        };
        if !scratch.is_empty() {
            buf_put(scratch);
        }
        res
    }

    /// Return both readings' inflaters to the pool.
    fn recycle(self) {
        inflater_put(self.z.d);
        inflater_put(self.r.d);
    }

    /// Some(true) for zlib, Some(false) for raw, None to read on.
    fn pick(&self, eof: bool) -> Option<bool> {
        use Reading::*;
        match (self.z.st, self.r.st) {
            (Failed(z), Failed(r)) => return Some(z >= r),
            (Failed(_), _) => return Some(false),
            (_, Failed(_)) => return Some(true),
            _ => {}
        }
        let settled = eof || self.buf.len() >= TRIAL_IN_MAX
            || self.z.st != Alive && self.r.st != Alive;
        settled.then_some(self.z.st == Ended || self.r.st != Ended)
    }
}

/// "deflate": zlib-wrapped per RFC 9110, raw in the wild. The first two
/// bytes pick the format (a lone first byte waits in `pend`); a
/// zlib-looking start is settled by a [`Trial`], whose held input the
/// chosen decoder then replays from `pend`.
struct Deflate {
    d: Option<flate2::Decompress>,
    trial: Option<Box<Trial>>,
    /// bytes to feed before the next input
    pend: Vec<u8>,
    /// no more input will come
    eof: bool,
    ended: bool,
}

impl Deflate {
    fn new() -> Self {
        Deflate { d: None, trial: None, pend: Vec::new(), eof: false,
                  ended: false }
    }

    fn run(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        let Some(d) = &mut self.d else { return Err(0) };
        let (c, p, end) = inflate(d, input, out)?;
        self.ended |= end;
        Ok((c, p))
    }

    fn ended(&self) -> bool {
        self.ended
    }

    /// `pend`, then `input`.
    fn feed(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        if !self.pend.is_empty() {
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
            if !self.pend.is_empty() || p > 0 {
                return Ok((0, p));
            }
        }
        self.run(input, out)
    }

    /// Input into the trial, if one runs: bytes taken. Once it picks,
    /// the chosen decoder starts on the held input.
    fn trial_feed(&mut self, input: &[u8]) -> usize {
        let Some(t) = &mut self.trial else { return 0 };
        let (n, pick) = t.feed(input, self.eof);
        if let Some(zlib) = pick {
            if let Some(mut t) = self.trial.take() {
                self.pend = std::mem::take(&mut t.buf);
                t.recycle();
            }
            self.d = Some(inflater(zlib));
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

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        if self.ended {
            // trailing bytes after the stream end are ignored
            return Ok((input.len(), 0));
        }
        if self.d.is_none() && self.trial.is_none() {
            let mut hd = self.pend.iter().chain(input).copied();
            let (Some(b0), Some(b1)) = (hd.next(), hd.next()) else {
                self.pend.extend_from_slice(input);
                return Ok((input.len(), 0));
            };
            if is_zlib(b0, b1) {
                self.trial = Some(Box::new(Trial::new()));
                let held = std::mem::take(&mut self.pend);
                let n = self.trial_feed(&held);
                self.pend.extend_from_slice(&held[n..]);
            } else {
                self.d = Some(inflater(false));
            }
        }
        let n = self.trial_feed(input);
        if self.trial.is_some() {
            return Ok((n, 0));
        }
        let (c, p) = self.feed(&input[n..], out)?;
        Ok((n + c, p))
    }
}

type BrState = brotli::BrotliState<brotli::enc::StandardAlloc,
                                   brotli::enc::StandardAlloc,
                                   brotli::enc::StandardAlloc>;

struct Brotli {
    st: Box<BrState>,
    ended: bool,
    /// after a failure: unpushed bytes already copied out (see
    /// [`Brotli::unpushed`]); the rest goes out on the next steps
    salvaged: Option<usize>,
}

impl Brotli {
    fn new() -> Self {
        use brotli::enc::StandardAlloc;
        Brotli {
            st: Box::new(BrState::new(StandardAlloc::default(),
                                      StandardAlloc::default(),
                                      StandardAlloc::default())),
            ended: false,
            salvaged: None,
        }
    }

    fn ended(&self) -> bool {
        self.ended
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        if self.salvaged.is_some() {
            return self.salvage(out, 0);
        }
        if self.ended {
            return Ok((input.len(), 0));
        }
        let (mut avail_in, mut in_off) = (input.len(), 0usize);
        let (mut avail_out, mut out_off, mut total) = (out.len(), 0usize, 0);
        match brotli::BrotliDecompressStream(
            &mut avail_in, &mut in_off, input, &mut avail_out,
            &mut out_off, out, &mut total, &mut self.st)
        {
            brotli::BrotliResult::ResultSuccess => self.ended = true,
            brotli::BrotliResult::ResultFailure => {
                self.salvaged = Some(0);
                let (head, rest) = out.split_at_mut(out_off);
                return self.salvage(rest, head.len());
            }
            _ => {}
        }
        Ok((in_off, out_off))
    }

    /// After a failure: copy the next unpushed bytes into `out` behind
    /// `pushed` bytes the failing call wrote. The unpushed bytes can
    /// exceed one decode step (a ring buffer holds up to the window), so
    /// they go out over several steps (`Ok` with no input consumed)
    /// and the last one reports the failure.
    fn salvage(&mut self, out: &mut [u8], pushed: usize) -> Step {
        let from = self.salvaged.unwrap_or(0);
        let rest = self.unpushed().get(from..).unwrap_or(&[]);
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        let more = n < rest.len();
        self.salvaged = Some(from + n);
        if more && pushed + n > 0 {
            Ok((0, pushed + n))
        } else {
            Err(pushed + n)
        }
    }

    /// What the failing call decoded but did not push. The decoder
    /// moves its ring buffer to the output only when it needs input or
    /// the buffer wraps, so a corrupt metablock would otherwise take the
    /// good ones before it in the same call with it. The unpushed bytes
    /// are `ringbuffer[partial_pos_out .. pos]`, relative to the current
    /// round trip (the write-ahead slack past `ringbuffer_size`
    /// continues it contiguously).
    fn unpushed(&self) -> &[u8] {
        use brotli::SliceWrapper;
        let s = &*self.st;
        if s.should_wrap_ringbuffer || s.ringbuffer_size <= 0 || s.pos < 0 {
            return &[];
        }
        let base = s.rb_roundtrips.saturating_mul(s.ringbuffer_size as u64);
        let Some(start) = s.partial_pos_out.checked_sub(base) else {
            return &[];
        };
        usize::try_from(start).ok()
            .and_then(|a| s.ringbuffer.slice().get(a..s.pos as usize))
            .unwrap_or(&[])
    }
}

/// zstd block header size.
const ZSTD_BLOCK_HDR: usize = 3;
/// zstd frame header bytes fed first: one short of the smallest header
/// (6), so a frame never starts in a call that holds all of it (the
/// library then decodes the whole frame in one shot).
const ZSTD_FRAME_PREFIX: usize = 5;

/// zstd reports no output of a failing call, so input goes in no
/// faster than the decoder asks for it, minus the next block header it
/// preloads: one call decodes at most one block, a block header is
/// read in a call of its own, and output still buffered is flushed
/// before more input. A corrupt block or header then fails a call that
/// decoded nothing, whatever the BODY frame splits.
struct Zstd {
    dec: zstd::stream::raw::Decoder<'static>,
    /// the decoder's last size hint: 0 once a frame is complete
    hint: usize,
    /// the last call filled the output: flush before more input
    full: bool,
}

impl Zstd {
    fn new() -> Option<Self> {
        use zstd::stream::raw::DParameter;
        let dec = match pool::take(&ZSTDS) {
            Some(d) => d,
            None => {
                let mut dec = zstd::stream::raw::Decoder::new().ok()?;
                // RFC 9659: the zstd content coding uses at most an 8 MiB
                // window (the library default allows 128 MiB); a frame
                // asking for more fails. Brotli's window is 16 MiB at
                // most (no large-window mode). A session reset keeps it.
                // Both are coding limits (decoder memory), unrelated to
                // the decoded cap.
                dec.set_parameter(DParameter::WindowLogMax(23)).ok()?;
                dec
            }
        };
        Some(Zstd { dec, hint: ZSTD_FRAME_PREFIX + ZSTD_BLOCK_HDR,
                    full: false })
    }

    /// Reset the session (parameters stay) and pool the context.
    fn recycle(mut self) {
        use zstd::stream::raw::Operation;
        if self.dec.reinit().is_ok() {
            pool::put(&ZSTDS, self.dec, ZSTD_POOL);
        }
    }

    fn ended(&self) -> bool {
        self.hint == 0
    }

    fn run(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
        let mut inb = InBuffer::around(input);
        let mut outb = OutBuffer::around(out);
        let r = self.dec.run(&mut inb, &mut outb).map_err(|_| 0usize)?;
        let (c, p) = (inb.pos(), outb.pos());
        if c > 0 || p > 0 {
            self.hint = r;
        }
        self.full = p == out.len();
        Ok((c, p))
    }

    fn step(&mut self, input: &[u8], out: &mut [u8]) -> Step {
        if self.full && !input.is_empty() {
            let (_, p) = self.run(&[], out)?;
            if p > 0 {
                return Ok((0, p));
            }
        }
        let want = match self.hint {
            0 => ZSTD_FRAME_PREFIX,
            h if h > ZSTD_BLOCK_HDR => h - ZSTD_BLOCK_HDR,
            h => h,
        };
        self.run(&input[..input.len().min(want)], out)
    }
}

enum Layer {
    Gzip(Gzip),
    Deflate(Deflate),
    Br(Brotli),
    Zstd(Zstd),
}

impl Layer {
    fn new(e: Enc) -> Option<Layer> {
        Some(match e {
            Enc::Gzip => Layer::Gzip(Gzip::new()),
            Enc::Deflate => Layer::Deflate(Deflate::new()),
            Enc::Br => Layer::Br(Brotli::new()),
            Enc::Zstd => Layer::Zstd(Zstd::new()?),
        })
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
            d.eof = true;
        }
    }

    /// Pool the decoder state (brotli has no reset: freed).
    fn recycle(self) {
        match self {
            Layer::Gzip(g) => inflater_put(g.inflate),
            Layer::Deflate(d) => d.recycle(),
            Layer::Br(_) => {}
            Layer::Zstd(z) => z.recycle(),
        }
    }

    fn ended(&self) -> bool {
        match self {
            Layer::Gzip(g) => g.ended(),
            Layer::Deflate(d) => d.ended(),
            Layer::Br(b) => b.ended(),
            Layer::Zstd(z) => z.ended(),
        }
    }
}

/// How one pump through the decoder ended.
enum Pump {
    Continue,
    Stop,
    /// the output cap
    Cap,
    /// corrupt input
    Fail,
}

/// Decoded output: `(buf, start)` where `buf[start..]` is new and
/// `buf[..start]` is earlier output kept in front of it: at least the
/// last [`StreamDecoder::with_overlap`] bytes of it (all of it when
/// there is less), so a consumer can match across pieces without a
/// carry of its own. Return false to stop. Identity output comes with
/// `start == 0` and no earlier bytes.
pub type Out<'a> = dyn FnMut(&[u8], usize) -> bool + 'a;

/// Earlier output kept in front of new output unless set otherwise.
pub const DEFAULT_OVERLAP: usize = 256;

/// Decoded bytes one decoder call may write: the output cap
/// (`--max-decoded`) is reached in steps of this size, so the scratch
/// and its pool do not grow with the cap. Steps of 32 KiB and up cost
/// the same as one call over the whole output; smaller ones cost more.
pub const DECODE_STEP: usize = 64 * 1024;

/// Decode scratch per runtime thread: `overlap + DECODE_STEP` bytes,
/// borrowed for one synchronous `push`/`finish` and returned, so an
/// unfinished stream holds only its decoder state and the overlap, not
/// a window. When a step's room runs out, the last `overlap` bytes move
/// to the front and decoding goes on behind them. LIFO keeps it
/// cache-hot. One push borrows one scratch, so a thread rarely needs
/// more than one: at most `WIN_POOL` are pooled, each at most
/// `WIN_POOL_MAX` (a longer overlap, i.e. a very long pattern, is not
/// pooled), so the pool never holds more than [`SCRATCH_POOL_BOUND`]
/// whatever the output cap.
const WIN_POOL: usize = 2;
const WIN_POOL_MAX: usize = 2 * DECODE_STEP;
#[allow(dead_code)]
pub const SCRATCH_POOL_BOUND: usize = WIN_POOL * WIN_POOL_MAX;

thread_local! {
    static WINS: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn win_get(n: usize) -> Vec<u8> {
    // the overlap is fixed per process: a smaller buffer (tests mix
    // overlaps) is simply dropped. Stale bytes are never exposed: the
    // consumer sees only the overlap copied in and what the decoder
    // wrote.
    pool::take(&WINS)
        .filter(|w| w.len() >= n)
        .unwrap_or_else(|| vec![0u8; n])
}

fn win_put(w: Vec<u8>) {
    if !w.is_empty() && w.len() <= WIN_POOL_MAX {
        pool::put(&WINS, w, WIN_POOL);
    }
}

/// Scratch buffers pooled on this thread: (count, bytes).
#[allow(dead_code)]
pub fn pooled_scratch() -> (usize, usize) {
    WINS.try_with(|p| {
        let p = p.borrow();
        (p.len(), p.iter().map(Vec::len).sum())
    }).unwrap_or((0, 0))
}

/// Push-mode decoder for a `Content-Encoding` value: raw body pieces go
/// in as they arrive, decoded bytes come out through a callback (which
/// returns false to stop). Exactly one coding is decoded; identity
/// tokens are ignored, and more than one coding is refused like an
/// unknown one. Output is capped at `max_out`; identity passes bytes
/// through, capped. The decoder inflates straight into a borrowed
/// scratch buffer behind the kept overlap, so the consumer scans new
/// bytes with the previous ones still in front (no chunk buffer). The
/// scratch is a fixed [`DECODE_STEP`] plus the overlap: memory per
/// thread and per unfinished stream does not depend on `max_out`.
pub struct StreamDecoder {
    /// None: identity
    layer: Option<Layer>,
    max_out: usize,
    total_out: usize,
    failed: bool,
    /// earlier output kept in front of new output
    keep: usize,
    /// the last `keep` output bytes, between pushes
    tail: Vec<u8>,
    /// the scratch borrowed during a push (empty otherwise) and the
    /// write position in it
    win: Vec<u8>,
    wpos: usize,
}

impl StreamDecoder {
    /// `Err(token)` for an encoding min_waf does not handle, or more
    /// than one coding.
    pub fn new(content_encoding: &str, max_out: usize)
        -> Result<StreamDecoder, String>
    {
        let mut enc = None;
        for tok in content_encoding.split(',') {
            if let Some(e) = parse(tok)? {
                if enc.is_some() {
                    return Err("more than one coding".into());
                }
                enc = Some(e);
            }
        }
        let layer = match enc {
            Some(e) => Some(Layer::new(e)
                .ok_or_else(|| "zstd init".to_string())?),
            None => None,
        };
        Ok(StreamDecoder {
            layer,
            max_out,
            total_out: 0,
            failed: false,
            keep: DEFAULT_OVERLAP,
            tail: Vec::new(),
            win: Vec::new(),
            wpos: 0,
        })
    }

    /// Keep `n` bytes of earlier output in front of new output (see
    /// [`Out`]); a pattern scan needs its longest pattern minus one.
    pub fn with_overlap(mut self, n: usize) -> Self {
        self.keep = n;
        self
    }

    fn emit(&mut self, data: &[u8], out: &mut Out) -> Pump {
        let d = &data[..data.len().min(self.max_out - self.total_out)];
        self.total_out += d.len();
        if !d.is_empty() && !out(d, 0) {
            return Pump::Stop;
        }
        if self.total_out >= self.max_out {
            return Pump::Cap;
        }
        Pump::Continue
    }

    /// Decode into the borrowed scratch behind the overlap, at most
    /// [`DECODE_STEP`] bytes per decoder call, until the input or the
    /// output cap runs out.
    fn pump(&mut self, mut input: &[u8], out: &mut Out) -> Pump {
        if self.layer.is_none() {
            return self.emit(input, out);
        }
        if self.win.is_empty() {
            if self.max_out == 0 {
                return Pump::Cap;
            }
            let mut w = win_get(self.keep + DECODE_STEP);
            let t = &self.tail[self.tail.len().saturating_sub(self.keep)..];
            w[..t.len()].copy_from_slice(t);
            self.wpos = t.len();
            self.win = w;
        }
        loop {
            if self.total_out >= self.max_out {
                return Pump::Cap;
            }
            if self.wpos > self.keep
                && self.win.len() - self.wpos < DECODE_STEP
            {
                // carry the overlap to the front: a full step of room
                self.win.copy_within(self.wpos - self.keep..self.wpos, 0);
                self.wpos = self.keep;
            }
            let pos = self.wpos;
            let room = (self.max_out - self.total_out)
                .min(self.win.len() - pos);
            let Some(layer) = &mut self.layer else { return Pump::Cap };
            let (c, p, failed) =
                match layer.step(input, &mut self.win[pos..pos + room]) {
                    Ok((c, p)) => (c, p, false),
                    Err(p) => (0, p, true),
                };
            input = &input[c..];
            if p > 0 {
                self.wpos += p;
                self.total_out += p;
                if !out(&self.win[..pos + p], pos) {
                    return Pump::Stop;
                }
                if self.total_out >= self.max_out {
                    return Pump::Cap;
                }
            }
            if failed {
                return Pump::Fail;
            }
            if c == 0 && p == 0 {
                return Pump::Continue;
            }
        }
    }

    fn outcome(&self) -> Outcome {
        let err = self.failed
            || self.layer.as_ref().is_some_and(|l| !l.ended());
        match (err, self.total_out > 0) {
            (false, _) => Outcome::Ok,
            (true, true) => Outcome::Partial,
            (true, false) => Outcome::Error,
        }
    }

    fn conclude(&mut self, f: Pump) -> Progress {
        match f {
            Pump::Continue => Progress::More,
            Pump::Stop => Progress::Stopped,
            Pump::Cap => Progress::Done(Outcome::Ok),
            Pump::Fail => {
                self.failed = true;
                Progress::Done(self.outcome())
            }
        }
    }

    /// Return the scratch; `save`: keep its last `keep` output bytes
    /// for the next push.
    fn release(&mut self, save: bool) {
        if self.win.is_empty() {
            return;
        }
        let w = std::mem::take(&mut self.win);
        if save {
            if self.tail.capacity() == 0 {
                self.tail.reserve_exact(self.keep);
            }
            self.tail.clear();
            self.tail.extend_from_slice(
                &w[self.wpos.saturating_sub(self.keep)..self.wpos]);
        }
        win_put(w);
    }

    /// Feed the next raw piece. After anything but `More` the decoder
    /// is finished and must not be fed again.
    pub fn push(&mut self, input: &[u8], out: &mut Out) -> Progress {
        let f = self.pump(input, out);
        let p = self.conclude(f);
        self.release(p == Progress::More);
        p
    }

    /// The input ended: flush, then report how decoding went. A
    /// consumer stop during the flush reports `Ok` (the caller knows it
    /// stopped).
    pub fn finish(&mut self, out: &mut Out) -> Outcome {
        if let Some(l) = &mut self.layer {
            l.input_end();
        }
        let f = self.pump(&[], out);
        let o = match self.conclude(f) {
            Progress::More => self.outcome(),
            Progress::Stopped => Outcome::Ok,
            Progress::Done(o) => o,
        };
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
