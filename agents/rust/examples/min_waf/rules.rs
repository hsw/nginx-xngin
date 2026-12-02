//! The two min_waf rules, ModSecurity-compatible:
//! - R1 `@pmFromFile`: case-insensitive substring set (Aho-Corasick),
//!   first match is reported (`TX.0`);
//! - R2 `ARGS_POST:<name>`: an argument name in an urlencoded or
//!   multipart body (file parts are FILES, not ARGS_POST); JSON is not
//!   parsed (no `requestBodyProcessor=JSON` in the source config).

use std::borrow::Cow;

use aho_corasick::{packed, AhoCorasick, AhoCorasickBuilder, Match,
                   MatchKind};

pub struct PmSet {
    ac: AhoCorasick,
    /// packed (SIMD Teddy) searcher when the list allows it (<= 128
    /// patterns): for small lists the automaton otherwise falls back to
    /// a start-byte prefilter, which is slow when those bytes are common
    teddy: Option<packed::Searcher>,
    pats: Vec<String>,
    max_len: usize,
}

/// Per-stream state of a chunked [`PmSet`] scan: the original-case
/// tail (`max_len - 1` bytes) of what was fed so far, prepended to the
/// next piece so a pattern split across pieces is still found.
///
/// Hit or miss always equals a whole-buffer [`PmSet::first`] over the
/// concatenation (every match is at most `max_len` long, so it lies
/// within one carry + piece window). The *reported* match can differ
/// only when two different patterns overlap a piece boundary: the scan
/// stops at the first window that completes any match, so a shorter
/// pattern that ends in this piece wins over a longer one that starts
/// earlier but ends in the next piece (whole-buffer leftmost-first
/// would report the longer one).
pub struct PmStream {
    carry: Vec<u8>,
}

thread_local! {
    static SCRATCH: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

impl PmSet {
    /// One pattern per line; blank lines and `#` comments are skipped,
    /// surrounding whitespace trimmed (the `@pmFromFile` file format).
    pub fn from_text(text: &str) -> Result<PmSet, String> {
        let pats: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
        if pats.is_empty() {
            return Err("pattern file has no patterns".into());
        }
        // case-insensitive = search a lower-cased copy with lower-cased
        // patterns: keeps the SIMD (Teddy) prefilter, which the
        // automaton's own ascii_case_insensitive mode gives up
        let lower: Vec<String> =
            pats.iter().map(|p| p.to_ascii_lowercase()).collect();
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(&lower)
            .map_err(|e| e.to_string())?;
        let teddy = packed::Config::new()
            .match_kind(packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(&lower)
            .build();
        let max_len = lower.iter().map(String::len).max().unwrap_or(1);
        Ok(PmSet { ac, teddy, pats, max_len })
    }

    fn find(&self, hay: &[u8]) -> Option<Match> {
        match &self.teddy {
            Some(t) => t.find(hay),
            None => self.ac.find(hay),
        }
    }

    /// Longest pattern, in bytes.
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Start a chunked scan (see [`PmStream`]).
    pub fn stream(&self) -> PmStream {
        PmStream { carry: Vec::new() }
    }

    pub fn patterns(&self) -> &[String] {
        &self.pats
    }

    /// The first (leftmost) match, as the bytes found in `hay`: the
    /// whole-buffer reference the tests hold [`PmStream`] to.
    #[allow(dead_code)]
    pub fn first<'a>(&self, hay: &'a [u8]) -> Option<&'a [u8]> {
        SCRATCH.with(|s| {
            let mut s = s.borrow_mut();
            s.clear();
            lower_into(&mut s, hay);
            self.find(&s[..]).map(|m| &hay[m.start()..m.end()])
        })
    }
}

impl PmStream {
    /// Scan the next piece. Returns the first match (original-case
    /// bytes, possibly starting in the carried tail) or None; after a
    /// match the scan is over and further feeding is meaningless.
    pub fn feed(&mut self, pm: &PmSet, data: &[u8]) -> Option<Vec<u8>> {
        SCRATCH.with(|s| {
            let mut s = s.borrow_mut();
            let cl = self.carry.len();
            s.clear();
            s.reserve(cl + data.len());
            lower_into(&mut s, &self.carry);
            lower_into(&mut s, data);
            if let Some(m) = pm.find(&s[..]) {
                let mut out = Vec::with_capacity(m.len());
                for i in m.start()..m.end() {
                    out.push(if i < cl { self.carry[i] } else { data[i - cl] });
                }
                return Some(out);
            }
            let keep = pm.max_len() - 1;
            if data.len() >= keep {
                self.carry.clear();
                self.carry.extend_from_slice(&data[data.len() - keep..]);
            } else {
                let drop = (cl + data.len()).saturating_sub(keep);
                self.carry.drain(..drop);
                self.carry.extend_from_slice(data);
            }
            None
        })
    }

    /// Scan decoder output given as `(buf, start)`: `buf[start..]` is
    /// new, `buf[..start]` earlier output still in place. With earlier
    /// bytes present the overlap comes from `buf` itself; at `start == 0`
    /// (identity output, or a window's first piece) the carried tail is
    /// used as in [`PmStream::feed`].
    pub fn feed_at(&mut self, pm: &PmSet, buf: &[u8], start: usize)
        -> Option<Vec<u8>>
    {
        if start == 0 {
            return self.feed(pm, buf);
        }
        // a hit wholly inside buf[..start] was already ruled out, so any
        // leftmost hit here ends in the new bytes
        let from = start.saturating_sub(pm.max_len() - 1);
        SCRATCH.with(|s| {
            let mut s = s.borrow_mut();
            s.clear();
            lower_into(&mut s, &buf[from..]);
            pm.find(&s[..]).map(|m| buf[from + m.start()..from + m.end()].to_vec())
        })
    }
}

/// Append `src` ASCII-lower-cased to `dst`.
fn lower_into(dst: &mut Vec<u8>, src: &[u8]) {
    dst.extend(src.iter().map(u8::to_ascii_lowercase));
}

/// The `; name=value` parameters after a header value's first `;`,
/// quote aware (RFC 2045 / 2183 / 7578): a `;` inside a quoted-string
/// is part of the value. Inside quotes `\"` and `\\` unescape and any
/// other backslash is kept, as ModSecurity's multipart parser does; an
/// unterminated quote runs to the end. Names are returned as sent
/// (compare them ASCII case-insensitively); a part without `=` is
/// skipped.
struct Params<'a>(&'a str);

impl<'a> Iterator for Params<'a> {
    type Item = (&'a str, Cow<'a, str>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let s = self.0;
            if s.is_empty() {
                return None;
            }
            let e = s.find(['=', ';']).unwrap_or(s.len());
            if s.as_bytes().get(e) != Some(&b'=') {
                self.0 = s.get(e + 1..).unwrap_or("");
                continue;
            }
            let name = s[..e].trim();
            let rest = s[e + 1..].trim_start();
            let (val, after) = match rest.strip_prefix('"') {
                Some(q) => {
                    let (v, after) = quoted(q);
                    (Cow::Owned(v), after)
                }
                None => {
                    let e = rest.find(';').unwrap_or(rest.len());
                    (Cow::Borrowed(rest[..e].trim()), &rest[e..])
                }
            };
            // anything between a closing quote and the next `;` is junk
            self.0 = after.find(';').map_or("", |i| &after[i + 1..]);
            return Some((name, val));
        }
    }
}

/// A quoted-string body after its opening quote: the unescaped value
/// and the rest after the closing quote.
fn quoted(q: &str) -> (String, &str) {
    let mut v = String::new();
    let mut it = q.char_indices();
    while let Some((i, c)) = it.next() {
        match c {
            '"' => return (v, &q[i + 1..]),
            '\\' if matches!(q[i + 1..].chars().next(), Some('"' | '\\')) => {
                if let Some((_, n)) = it.next() {
                    v.push(n);
                }
            }
            c => v.push(c),
        }
    }
    (v, "")
}

/// Parameters of a header value: everything after its first `;`.
fn params(v: &str) -> Params<'_> {
    Params(v.split_once(';').map_or("", |(_, p)| p))
}

/// `type/subtype` lower-cased, and the value of parameter `param`.
fn media(ct: &str, param: &str) -> (String, Option<String>) {
    let mt = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let v = params(ct).find(|(k, _)| k.eq_ignore_ascii_case(param))
        .map(|(_, v)| v.into_owned());
    (mt, v)
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// An application/x-www-form-urlencoded name (`+`, `%XX`; a malformed
/// `%` stays literal) equals `name`, ASCII case-insensitively. Decoded
/// while comparing: nothing is allocated.
fn url_name_eq(s: &[u8], name: &[u8]) -> bool {
    if !s.iter().any(|&c| c == b'+' || c == b'%') {
        return s.eq_ignore_ascii_case(name);
    }
    let mut want = name.iter();
    let mut i = 0;
    while i < s.len() {
        let c = match s[i] {
            b'+' => b' ',
            b'%' if i + 2 < s.len() => {
                match (unhex(s[i + 1]), unhex(s[i + 2])) {
                    (Some(h), Some(l)) => {
                        i += 2;
                        h << 4 | l
                    }
                    _ => b'%',
                }
            }
            c => c,
        };
        match want.next() {
            Some(w) if w.eq_ignore_ascii_case(&c) => {}
            _ => return false,
        }
        i += 1;
    }
    want.next().is_none()
}

fn urlencoded_has(body: &[u8], name: &str) -> bool {
    body.split(|&c| c == b'&').any(|pair| {
        let n = pair.split(|&c| c == b'=').next().unwrap_or(b"");
        !n.is_empty() && url_name_eq(n, name.as_bytes())
    })
}

/// Offset of the first `needle` in `hay[from..]`, relative to `hay`.
fn memmem_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() {
        return None;
    }
    memchr::memmem::find(&hay[from..], needle).map(|p| p + from)
}

/// `name` and `filename` of a Content-Disposition header value
fn disposition(v: &[u8]) -> (Option<Vec<u8>>, bool) {
    let s = String::from_utf8_lossy(v);
    let mut name = None;
    let mut file = false;
    for (k, val) in params(&s) {
        if k.eq_ignore_ascii_case("name") {
            name = Some(val.as_bytes().to_vec());
        } else if k.eq_ignore_ascii_case("filename")
            || k.eq_ignore_ascii_case("filename*")
        {
            file = true;
        }
    }
    (name, file)
}

/// A `--boundary` match at `d` (`dlen` bytes) is a delimiter line when
/// it starts a line (or the body) and ends, after an optional closing
/// `--` and transport padding, at CRLF / bare LF or the cut end of the
/// body (RFC 2046 5.1.1); anything else is part content. Some((close,
/// offset past the line)) for a delimiter.
fn delimiter(body: &[u8], d: usize, dlen: usize) -> Option<(bool, usize)> {
    if d > 0 && body[d - 1] != b'\n' {
        return None;
    }
    let mut p = d + dlen;
    let close = body[p..].starts_with(b"--");
    if close {
        p += 2;
    }
    while p < body.len() && matches!(body[p], b' ' | b'\t') {
        p += 1;
    }
    match body.get(p..) {
        Some([]) => Some((close, p)),
        Some([b'\n', ..]) | Some([b'\r']) => Some((close, p + 1)),
        Some([b'\r', b'\n', ..]) => Some((close, p + 2)),
        _ => None,
    }
}

fn multipart_has(body: &[u8], boundary: &str, name: &str) -> bool {
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
    let mut pos = 0;
    while let Some(d) = memmem_from(body, delim, pos) {
        let Some((close, mut h)) = delimiter(body, d, delim.len()) else {
            pos = d + 1;                           // inside a value
            continue;
        };
        if close {
            return false;
        }
        // part headers up to the blank line (CRLF or bare LF); a line
        // starting with SP/HT continues the previous header (obsolete
        // folding), joined with one space like ModSecurity does
        let mut hdr: Option<Cow<[u8]>> = None;
        loop {
            let (line, next) = match memmem_from(body, b"\n", h) {
                Some(e) => (&body[h..e], Some(e + 1)),
                // truncated inside the headers: check what is there
                None => (&body[h..], None),
            };
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if let (true, Some(n)) = (line.is_empty(), next) {
                h = n;
                break;
            }
            match line.first() {
                Some(b' ' | b'\t') => {
                    // a continuation with no header before it is ignored
                    if let Some(v) = &mut hdr {
                        let v = v.to_mut();
                        v.push(b' ');
                        v.extend_from_slice(line.trim_ascii_start());
                    }
                }
                _ => {
                    if hdr.replace(Cow::Borrowed(line))
                        .is_some_and(|v| disposition_names(&v, name))
                    {
                        return true;
                    }
                }
            }
            let Some(n) = next else {
                return hdr.is_some_and(|v| disposition_names(&v, name));
            };
            h = n;
        }
        if hdr.is_some_and(|v| disposition_names(&v, name)) {
            return true;
        }
        pos = h;
    }
    false
}

/// `line` is a Content-Disposition header naming form field `name`
/// (not a file part).
fn disposition_names(line: &[u8], name: &str) -> bool {
    let colon = match line.iter().position(|&c| c == b':') {
        Some(c) => c,
        None => return false,
    };
    if !line[..colon].eq_ignore_ascii_case(b"content-disposition") {
        return false;
    }
    let (n, file) = disposition(&line[colon + 1..]);
    !file && n.is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()))
}

/// R2: whether ModSecurity's `ARGS_POST:<name>` would find argument
/// `name` (ASCII case-insensitive) in this body. `content_type` is the
/// request header.
pub fn has_form_arg(content_type: &str, body: &[u8], name: &str) -> bool {
    let (mt, boundary) = media(content_type, "boundary");
    match mt.as_str() {
        "application/x-www-form-urlencoded" => urlencoded_has(body, name),
        "multipart/form-data" => match boundary {
            Some(b) if !b.is_empty() => multipart_has(body, &b, name),
            _ => false,
        },
        _ => false,
    }
}
