//! Body decoding (XNAP v2, SPEC §4.2, §4.5).
//!
//! BODY frames carry bodies undecoded: `http-response` ones the
//! response's wire bytes as xngin captures them (a later nginx filter
//! can still change what the client receives, SPEC §4.5) and
//! `http-request` ones (`xngin_body_inspect`) the client's body with
//! the transfer framing removed but its `Content-Encoding` still
//! applied (SPEC §4.1, §4.2). When `Content-Encoding` applies the
//! agent decodes itself and owns the policies that come with it:
//! bounded decoded size (decompression bombs) and an undecodable
//! verdict for anything that doesn't decode exactly.
//!
//! [`decode_body`] and [`decode_prefix`] decode a whole held body in
//! one call; [`StreamDecoder`] decodes a body pushed in pieces as they
//! arrive. Both apply the same rules: one coding token, no trailing
//! bytes, no truncation, the zstd and brotli window limits.
//! [`StreamDecoder`] never decodes a body [`decode_body`] refuses, and
//! refuses a few crafted bodies it may decode; past the cap the two may
//! differ on a corrupt body (see there).
//!
//! A handler that holds the whole [`Request`] uses
//! [`Request::decoded_body`] or [`Request::decoded_prefix`]; any other
//! buffered body goes to [`decode_body`]. [`StreamDecoder`] is for a
//! body that arrives in pieces, as in a [`BodySink`](crate::sink::BodySink)
//! or an agent that reads BODY frames itself: memory bounded whatever
//! the body size, and the consumer can stop early. The wire bytes it holds itself are bounded: a gzip header
//! or trailer part in a fixed 10-byte buffer (header fields are parsed
//! as they arrive, not gathered), a `deflate` body's first byte, and,
//! for a `deflate` body that starts like zlib, up to 64 KiB of input
//! until it is known whether to read it as zlib or raw.

use std::fmt;
use std::io::Read;

use crate::server::Request;

pub use crate::stream_decode::{
    Out, Outcome, Progress, StreamDecoder, DEFAULT_OVERLAP, MAX_OVERLAP,
};

/// A content coding this module decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// `gzip`, also `x-gzip`
    Gzip,
    /// `deflate`, zlib-wrapped or raw
    Deflate,
    /// `br`
    Br,
    /// `zstd`
    Zstd,
}

impl Encoding {
    /// The coding's `content-encoding` token, lower case (`gzip` for
    /// `x-gzip` too).
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Gzip => "gzip",
            Encoding::Deflate => "deflate",
            Encoding::Br => "br",
            Encoding::Zstd => "zstd",
        }
    }
}

/// Why [`StreamDecoder::new`] refused a `content-encoding` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodingError {
    /// a coding this module does not decode: the token, trimmed and
    /// ASCII lower case
    Unknown(String),
    /// a list of tokens (any comma): stacked codings, as
    /// [`decode_body`] refuses them
    Multiple,
}

impl fmt::Display for CodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodingError::Unknown(c) => write!(f, "unknown coding: {c}"),
            CodingError::Multiple => f.write_str("more than one coding"),
        }
    }
}

impl std::error::Error for CodingError {}

/// The coding rule both decoders share: exactly one token, trimmed,
/// compared ASCII case-insensitively. Any comma is a list (stacked
/// codings, even `identity, gzip`): [`CodingError::Multiple`]. `None`
/// for `identity` and an empty value.
pub(crate) fn coding(value: &str) -> Result<Option<Encoding>, CodingError> {
    let t = value.trim();
    if t.contains(',') {
        return Err(CodingError::Multiple);
    }
    Ok(Some(match t.to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => Encoding::Gzip,
        "deflate" => Encoding::Deflate,
        "br" => Encoding::Br,
        "zstd" => Encoding::Zstd,
        "identity" | "" => return Ok(None),
        other => return Err(CodingError::Unknown(other.into())),
    }))
}

/// RFC 9659: zstd content coding windows are at most 8 MB (the library
/// default allows 128 MiB); a frame asking for more is undecodable.
pub(crate) const ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// Most input one brotli call takes: the decoder takes under 4 GiB per
/// call.
pub(crate) const BR_IN_MAX: usize = 1 << 31;

/// The brotli decoder state both decoders use.
pub(crate) type BrState = brotli::BrotliState<
    brotli::HeapAlloc<u8>,
    brotli::HeapAlloc<u32>,
    brotli::HeapAlloc<brotli::HuffmanCode>,
>;

/// A brotli state for the `br` coding: RFC 7932 windows (16 MiB) only.
/// `new_strict` refuses large-window streams (up to a 1 GiB window),
/// which `brotli::Decompressor` and `BrotliState::new` take.
pub(crate) fn brotli_strict() -> BrState {
    BrState::new_strict(
        brotli::HeapAlloc::default(),
        brotli::HeapAlloc::default(),
        brotli::HeapAlloc::default(),
    )
}

/// Why a wire body can't be inspected.
#[derive(Debug)]
pub enum DecodeError {
    /// The body cannot be reproduced as plaintext: an encoding this
    /// agent doesn't support, stacked or duplicated `Content-Encoding`
    /// values, corrupt or truncated compressed data, or trailing bytes
    /// past the compressed stream's end.
    Undecodable(String),
    /// Decoded plaintext exceeded the caller's cap. A body whose valid
    /// output passes the cap is `OverCap`; a corrupt body past the cap
    /// may be either variant.
    OverCap {
        cap: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Undecodable(why) => write!(f, "undecodable: {why}"),
            DecodeError::OverCap { cap } => {
                write!(f, "decoded body over cap ({cap} bytes)")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decoded bytes, at most the cap, and whether the decoded body goes
/// past the cap (truncated).
type Prefix = (Vec<u8>, bool);

/// The first `cap` bytes `r` yields, truncated when it yields more.
fn read_capped<R: Read>(r: R, cap: usize) -> Result<Prefix, DecodeError> {
    let mut out = Vec::new();
    let n = r
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| DecodeError::Undecodable(e.to_string()))?;
    if n > cap {
        out.truncate(cap);
        return Ok((out, true));
    }
    Ok((out, false))
}

/// `dec` decoded from the first `used` bytes of `wire`: bytes past the
/// end of the compressed stream make it undecodable. A truncated
/// decoding stopped before the stream's end: nothing to check.
fn whole(dec: Prefix, used: u64, wire: &[u8]) -> Result<Prefix, DecodeError> {
    if !dec.1 && used != wire.len() as u64 {
        return Err(DecodeError::Undecodable(
            "trailing bytes after the compressed stream".into(),
        ));
    }
    Ok(dec)
}

/// `decode_body`'s view of a prefix: past the cap is `OverCap`.
pub(crate) fn whole_body(dec: Result<Prefix, DecodeError>, cap: usize)
    -> Result<Vec<u8>, DecodeError>
{
    match dec? {
        (_, true) => Err(DecodeError::OverCap { cap }),
        (out, false) => Ok(out),
    }
}

fn inflate(wire: &[u8], cap: usize) -> Result<Prefix, DecodeError> {
    let mut d = flate2::read::ZlibDecoder::new(wire);
    match read_capped(&mut d, cap) {
        Ok(dec) => whole(dec, d.total_in(), wire),
        // not a zlib stream: raw deflate
        Err(_) => {
            let mut d = flate2::read::DeflateDecoder::new(wire);
            let dec = read_capped(&mut d, cap)?;
            whole(dec, d.total_in(), wire)
        }
    }
}

fn unbrotli(wire: &[u8], cap: usize) -> Result<Prefix, DecodeError> {
    unbrotli_sliced(wire, cap, BR_IN_MAX)
}

/// [`unbrotli`] feeding the decoder at most `max_in` bytes per call.
pub(crate) fn unbrotli_sliced(wire: &[u8], cap: usize, max_in: usize)
    -> Result<Prefix, DecodeError>
{
    use brotli::{BrotliDecompressStream, BrotliResult};
    let mut st = brotli_strict();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16384];
    let mut rest = wire;
    let mut total = 0;
    loop {
        let input = &rest[..rest.len().min(max_in)];
        let (mut avail_in, mut in_off) = (input.len(), 0);
        let (mut avail_out, mut out_off) = (buf.len(), 0);
        let r = BrotliDecompressStream(
            &mut avail_in,
            &mut in_off,
            input,
            &mut avail_out,
            &mut out_off,
            &mut buf,
            &mut total,
            &mut st,
        );
        rest = &rest[in_off..];
        let room = cap - out.len();
        if out_off > room {
            out.extend_from_slice(&buf[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(&buf[..out_off]);
        match r {
            BrotliResult::ResultSuccess => {
                let used = (wire.len() - rest.len()) as u64;
                return whole((out, false), used, wire);
            }
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::NeedsMoreInput if !rest.is_empty() => {}
            BrotliResult::NeedsMoreInput => {
                return Err(DecodeError::Undecodable("truncated brotli stream".into()));
            }
            BrotliResult::ResultFailure => {
                return Err(DecodeError::Undecodable("corrupt brotli stream".into()));
            }
        }
    }
}

/// Decode `wire` per a single `Content-Encoding` token, bounding the
/// decoded output at `cap` bytes: past the cap is
/// [`DecodeError::OverCap`]. `None` (no such header) and `identity`
/// pass the bytes through unchanged. Anything that doesn't decode
/// exactly — unknown token, stacked values, corrupt, truncated, or
/// trailing bytes — is [`DecodeError::Undecodable`]. An empty `wire`
/// with a supported coding decodes to an empty body (HEAD, 204, 304).
///
/// A gzip body is a series of members: every member is decoded, like
/// the client's decoder. `deflate` accepts the zlib wrapper first and
/// falls back to raw deflate; a zlib header with FDICT is not zlib (no
/// preset dictionaries). A zstd frame needing a window over 8 MB
/// is undecodable (RFC 9659).
pub fn decode_body(enc: Option<&str>, wire: &[u8], cap: usize)
    -> Result<Vec<u8>, DecodeError>
{
    whole_body(decode_prefix(enc, wire, cap), cap)
}

/// [`decode_body`] for a body that may decode past `cap`: returns
/// `(prefix, truncated)`, the first `cap` decoded bytes and `true`
/// instead of [`DecodeError::OverCap`], which this never returns.
/// Decoding stops at the cap, so corruption or trailing bytes after
/// that point may go unseen; only corruption detected before the cap is
/// [`DecodeError::Undecodable`], as in [`decode_body`]. A body of at
/// most `cap` decoded bytes, an empty one, and a `None` or `identity`
/// one (passed through whole, whatever its size) come back with
/// `false`.
pub fn decode_prefix(enc: Option<&str>, wire: &[u8], cap: usize)
    -> Result<(Vec<u8>, bool), DecodeError>
{
    let enc = match enc.map(coding) {
        None | Some(Ok(None)) => return Ok((wire.to_vec(), false)),
        Some(Ok(Some(e))) => e,
        Some(Err(CodingError::Unknown(other))) => {
            return Err(DecodeError::Undecodable(format!(
                "unsupported content-encoding: {other}"
            )));
        }
        Some(Err(CodingError::Multiple)) => {
            return Err(DecodeError::Undecodable("stacked content-encoding".into()));
        }
    };

    // HEAD, 204, 304 and empty upstream bodies keep the header
    if wire.is_empty() {
        return Ok((Vec::new(), false));
    }

    match enc {
        Encoding::Gzip => read_capped(flate2::read::MultiGzDecoder::new(wire), cap),
        Encoding::Deflate => inflate(wire, cap),
        Encoding::Br => unbrotli(wire, cap),
        Encoding::Zstd => {
            let undec = |e: std::io::Error| DecodeError::Undecodable(e.to_string());
            let mut d = zstd::stream::Decoder::new(wire).map_err(undec)?;
            d.window_log_max(ZSTD_WINDOW_LOG_MAX).map_err(undec)?;
            read_capped(d, cap)
        }
    }
}

impl Request {
    /// Decode `self.body` per the `content-encoding` header in
    /// `self.headers` (SPEC §4.1, §4.5). `cap` bounds the size a
    /// decompression may reach — a wire body under `xngin_body_max` or
    /// `xngin_res_body_max` may still inflate far past it. Without the
    /// header, or with an empty or `identity` value, nothing is decoded
    /// and `self.body` comes back whole, whatever its size.
    ///
    /// Otherwise exactly one header value carrying one token is
    /// decodable; anything else is [`DecodeError::Undecodable`].
    pub fn decoded_body(&self, cap: usize) -> Result<Vec<u8>, DecodeError> {
        whole_body(self.decoded_prefix(cap), cap)
    }

    /// [`decoded_body`](Self::decoded_body) as [`decode_prefix`]:
    /// `(prefix, truncated)`, the first `cap` decoded bytes and `true`
    /// for a body that decodes past `cap`.
    pub fn decoded_prefix(&self, cap: usize)
        -> Result<(Vec<u8>, bool), DecodeError>
    {
        match self.headers.get("content-encoding").map(Vec::as_slice) {
            None | Some([]) => Ok((self.body.clone(), false)),
            Some([enc]) => decode_prefix(Some(enc), &self.body, cap),
            Some(_) => Err(DecodeError::Undecodable(
                "duplicated content-encoding".into())),
        }
    }
}
