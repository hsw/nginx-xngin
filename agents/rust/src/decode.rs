//! Response body decoding (XNAP v2, SPEC §4.5).
//!
//! `http-response` BODY frames carry the response's wire bytes — the
//! same bytes the client receives. When `Content-Encoding` applies the
//! agent decodes itself and owns the policies the engine used to
//! enforce: bounded decoded size (decompression bombs) and an
//! undecodable verdict for anything that doesn't decode exactly.

use std::fmt;
use std::io::Read;

use crate::server::Request;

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
    // the decoder takes under 4 GiB of input per call
    unbrotli_sliced(wire, cap, 1 << 31)
}

/// [`unbrotli`] feeding the decoder at most `max_in` bytes per call.
pub(crate) fn unbrotli_sliced(wire: &[u8], cap: usize, max_in: usize)
    -> Result<Prefix, DecodeError>
{
    use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, HeapAlloc};
    // new_strict: RFC 7932 windows only (`brotli::Decompressor` also
    // takes large-window streams)
    let mut st = BrotliState::new_strict(
        HeapAlloc::default(),
        HeapAlloc::default(),
        HeapAlloc::default(),
    );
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
    let enc = match enc {
        None => return Ok((wire.to_vec(), false)),
        Some(e) => e.trim(),
    };

    if enc.contains(',') {
        return Err(DecodeError::Undecodable(
            "stacked content-encoding".into()));
    }

    match enc.to_ascii_lowercase().as_str() {
        // HEAD, 204, 304 and empty upstream bodies keep the header
        "gzip" | "x-gzip" | "deflate" | "br" | "zstd" if wire.is_empty() => Ok((Vec::new(), false)),
        "gzip" | "x-gzip" => {
            read_capped(flate2::read::MultiGzDecoder::new(wire), cap)
        }
        "deflate" => inflate(wire, cap),
        "br" => unbrotli(wire, cap),
        "zstd" => {
            let undec = |e: std::io::Error| DecodeError::Undecodable(e.to_string());
            let mut d = zstd::stream::Decoder::new(wire).map_err(undec)?;
            // RFC 9659: zstd content coding windows are at most 8 MB
            d.window_log_max(23).map_err(undec)?;
            read_capped(d, cap)
        }
        "identity" | "" => Ok((wire.to_vec(), false)),
        other => Err(DecodeError::Undecodable(format!(
            "unsupported content-encoding: {other}"))),
    }
}

impl Request {
    /// Decode `self.body` per the response's `content-encoding` header
    /// (SPEC §4.5). `cap` bounds the decoded size — a wire body under
    /// `xngin_res_body_max` may still inflate far past it.
    ///
    /// Exactly one header value carrying one token is decodable;
    /// anything else is [`DecodeError::Undecodable`].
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
