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
    /// Decoded plaintext exceeded the caller's cap.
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

fn read_capped<R: Read>(r: R, cap: usize) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let n = r
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| DecodeError::Undecodable(e.to_string()))?;
    if n > cap {
        return Err(DecodeError::OverCap { cap });
    }
    Ok(out)
}

/// Decode `wire` per a single `Content-Encoding` token, bounding the
/// decoded output at `cap` bytes. `None` (no such header) and `identity`
/// pass the bytes through unchanged. Anything that doesn't decode
/// exactly — unknown token, stacked values, corrupt, truncated, or
/// trailing bytes — is [`DecodeError::Undecodable`].
///
/// A gzip body is a series of members: every member is decoded, like
/// the client's decoder. `deflate` accepts the zlib wrapper first and
/// falls back to raw deflate.
pub fn decode_body(enc: Option<&str>, wire: &[u8], cap: usize)
    -> Result<Vec<u8>, DecodeError>
{
    let enc = match enc {
        None => return Ok(wire.to_vec()),
        Some(e) => e.trim(),
    };

    if enc.contains(',') {
        return Err(DecodeError::Undecodable(
            "stacked content-encoding".into()));
    }

    match enc.to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => {
            read_capped(flate2::read::MultiGzDecoder::new(wire), cap)
        }
        "deflate" => read_capped(flate2::read::ZlibDecoder::new(wire), cap)
            .or_else(|_| {
                read_capped(flate2::read::DeflateDecoder::new(wire), cap)
            }),
        "br" => read_capped(brotli::Decompressor::new(wire, 4096), cap),
        "zstd" => read_capped(
            zstd::stream::Decoder::new(wire)
                .map_err(|e| DecodeError::Undecodable(e.to_string()))?,
            cap,
        ),
        "identity" | "" => Ok(wire.to_vec()),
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
        match self.headers.get("content-encoding").map(Vec::as_slice) {
            None | Some([]) => Ok(self.body.clone()),
            Some([enc]) => decode_body(Some(enc), &self.body, cap),
            Some(_) => Err(DecodeError::Undecodable(
                "duplicated content-encoding".into())),
        }
    }
}
