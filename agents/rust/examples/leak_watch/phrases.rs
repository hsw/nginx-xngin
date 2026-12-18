//! The phrase list: exactly one of
//! - `--pm-file`: literal phrases (Aho-Corasick, like ModSecurity's
//!   `@pmFromFile`), exact case unless `--pm-icase` (ASCII folding);
//! - `--re-file`: regexes in one `RegexSet` (like `@rx`), searched over
//!   the original bytes; inline flags work per line, `--re-icase`
//!   makes every line case-insensitive unless it says `(?-i)`.
//!
//! One pattern per line; blank lines and `#` comments are skipped and
//! surrounding whitespace is trimmed. A hit reports the pattern's index:
//! `patterns()[i]` is the line as written in the file.
//!
//! [`Scan`] searches a body that arrives in pieces: it keeps a tail of
//! what it was fed, so a phrase split across pieces is still found; a
//! regex match only when it fits the `--re-window` (see [`Scan::feed`]).

use aho_corasick::{packed, AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

/// Default `--re-window`: bytes before a new piece that a regex match
/// crossing into it may start in.
pub const RE_WINDOW: usize = 4096;

/// Largest `--re-window` (1 MiB): a regex scan keeps up to that many
/// bytes per tap, and never more than `--max-decoded`.
pub const RE_WINDOW_MAX: usize = 1 << 20;

/// `--pm-icase`, `--re-icase` and `--re-window`.
#[derive(Clone)]
pub struct ListOpts {
    pub pm_icase: bool,
    pub re_icase: bool,
    pub re_window: usize,
}

impl Default for ListOpts {
    fn default() -> Self {
        ListOpts {
            pm_icase: false,
            re_icase: false,
            re_window: RE_WINDOW,
        }
    }
}

/// Longest phrase, in bytes, of a list the packed searcher takes.
const PACKED_MAX_PHRASE: usize = 64;

/// The phrase search, leftmost-first over the same keys either way.
#[derive(Clone)]
enum PmSearch {
    /// aho-corasick's packed (SIMD) searcher: 2 to 64 phrases (fewer
    /// when one is a single byte), none longer than [`PACKED_MAX_PHRASE`],
    /// where the CPU has the instructions it needs. Several times faster
    /// than the automaton on text full of the phrases' first bytes, as
    /// HTML is for a list of domain names; several times slower on a
    /// body made of near matches of one phrase.
    Packed(packed::Searcher),
    /// the automaton, for any list
    Ac(AhoCorasick),
}

#[derive(Clone)]
enum Engine {
    Pm {
        search: PmSearch,
        /// phrases and windows are ASCII-lowercased, and the search is
        /// case-sensitive: the packed searcher has no case-insensitive
        /// mode, and the automaton's would be slower
        icase: bool,
        max_len: usize,
    },
    Re {
        set: RegexSet,
        /// each line alone, built as the set builds it: where a line's
        /// match lies, after the set said it matched
        each: Vec<Regex>,
        window: usize,
    },
}

/// A compiled phrase list. Cheap to clone.
#[derive(Clone)]
pub struct Matcher {
    engine: Engine,
    pats: Vec<String>,
    /// 1-based line in the file of each pattern
    lines: Vec<usize>,
}

/// The list's lines with their 1-based line numbers.
fn lines(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The patterns of `ls` (from [`lines`]) and their 1-based file lines.
fn split(ls: &[(usize, &str)]) -> (Vec<String>, Vec<usize>) {
    ls.iter().map(|(n, l)| (l.to_string(), *n)).unzip()
}

impl Matcher {
    /// A `--pm-file` list; `icase`: `--pm-icase`.
    pub fn pm(text: &str, icase: bool) -> Result<Matcher, String> {
        let ls = lines(text);
        if ls.is_empty() {
            return Err("no phrases in the list".into());
        }
        let (pats, lines) = split(&ls);
        let keys: Vec<String> = if icase {
            pats.iter().map(|p| p.to_ascii_lowercase()).collect()
        } else {
            pats.clone()
        };
        let max_len = keys.iter().map(String::len).max().expect("a phrase");
        // the packed searcher compares each candidate (a position where
        // a phrase's first bytes occur) whole: on a body dense with near
        // matches its cost per byte grows with the phrase's length. One
        // phrase stays on the automaton (a linear memmem), and so does a
        // list with a phrase past PACKED_MAX_PHRASE.
        let packed = if keys.len() > 1 && max_len <= PACKED_MAX_PHRASE {
            packed::Config::new()
                .match_kind(packed::MatchKind::LeftmostFirst)
                .builder()
                .extend(&keys)
                .build()
        } else {
            None
        };
        let search = match packed {
            Some(p) => PmSearch::Packed(p),
            None => PmSearch::Ac(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostFirst)
                    .build(&keys)
                    .map_err(|e| e.to_string())?,
            ),
        };
        Ok(Matcher {
            engine: Engine::Pm {
                search,
                icase,
                max_len,
            },
            pats,
            lines,
        })
    }

    /// A `--re-file` list; `icase`: `--re-icase`; `window`:
    /// `--re-window`.
    pub fn re(text: &str, icase: bool, window: usize) -> Result<Matcher, String> {
        let ls = lines(text);
        if ls.is_empty() {
            return Err("no regexes in the list".into());
        }
        // one by one first, to name the line of a bad one; kept to find
        // each line's match on a hit
        let each = ls
            .iter()
            .map(|(n, l)| {
                RegexBuilder::new(l)
                    .case_insensitive(icase)
                    .build()
                    .map_err(|e| format!("line {n}: {e}"))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let (pats, lines) = split(&ls);
        let set = RegexSetBuilder::new(&pats)
            .case_insensitive(icase)
            .build()
            .map_err(|e| e.to_string())?;
        let window = match longest_match(&pats, icase) {
            Some(n) => window.min(n.saturating_add(CTX_MAX)),
            None => window,
        };
        Ok(Matcher {
            engine: Engine::Re { set, each, window },
            pats,
            lines,
        })
    }

    /// "pm" or "re": the event's `kind`.
    pub fn kind(&self) -> &'static str {
        self.list_kind().name()
    }

    /// The kind of list it was compiled from.
    pub fn list_kind(&self) -> ListKind {
        match self.engine {
            Engine::Pm { .. } => ListKind::Pm,
            Engine::Re { .. } => ListKind::Re,
        }
    }

    /// The list's lines, as written in the file.
    pub fn patterns(&self) -> &[String] {
        &self.pats
    }

    /// The 1-based line in the list file of pattern `i` (comments and
    /// blank lines count).
    pub fn line_no(&self, i: usize) -> usize {
        self.lines[i]
    }

    /// A phrase list searched by the packed searcher, not the
    /// automaton: see [`PmSearch`] (it also depends on the CPU).
    pub fn is_packed(&self) -> bool {
        matches!(
            self.engine,
            Engine::Pm {
                search: PmSearch::Packed(_),
                ..
            }
        )
    }

    /// Bytes a [`Scan`] keeps between pieces: the effective window.
    pub fn kept(&self) -> usize {
        self.keep()
    }

    /// Bytes a [`Scan`] keeps between pieces: the longest phrase minus
    /// one; for regexes the window, or less when every line has a
    /// longest match: that plus [`CTX_MAX`] (a match that ends up to
    /// one character before the piece's end looked ahead past it, so it
    /// is searched again with the new piece). Either way a scan finds
    /// what one with the whole window would.
    fn keep(&self) -> usize {
        match self.engine {
            Engine::Pm { max_len, .. } => max_len - 1,
            Engine::Re { window, .. } => window,
        }
    }

    /// The first hit in `win[from..]` (`win` already lowercased for
    /// `--pm-icase`); `win[..from]` is look-behind context for regexes.
    fn find(&self, win: &[u8], from: usize) -> Option<usize> {
        match &self.engine {
            Engine::Pm { search, .. } => match search {
                PmSearch::Packed(p) => p.find(&win[from..]),
                PmSearch::Ac(ac) => ac.find(&win[from..]),
            }
            .map(|m| m.pattern().as_usize()),
            // is_match_at stops at the first match and skips the
            // all-patterns search, which most windows (no hit) never need;
            // with one line, its yes is the answer
            Engine::Re { set, .. } => {
                if !set.is_match_at(win, from) {
                    None
                } else if set.len() == 1 {
                    Some(0)
                } else {
                    set.matches_at(win, from).iter().next()
                }
            }
        }
    }

    /// Up to [`MAX_HITS`] lines that match in `win[from..]` into `out`,
    /// with their spans in `win`: the line [`Matcher::find`] reports
    /// first, then phrases by first occurrence, regexes in line order.
    /// Called on a hit only.
    fn hits(&self, win: &[u8], from: usize, out: &mut Vec<Hit>) {
        out.clear();
        match &self.engine {
            Engine::Pm { search, .. } => match search {
                PmSearch::Packed(p) => first_each(p.find_iter(&win[from..]), from, out),
                PmSearch::Ac(ac) => first_each(ac.find_iter(&win[from..]), from, out),
            },
            // the same window and look-behind as the set saw: the same
            // match; one line needs no matches_at
            Engine::Re { set, each, .. } => {
                let mut push = |pattern: usize| {
                    if let Some(s) = each[pattern].find_at(win, from) {
                        out.push(Hit {
                            pattern,
                            start: s.start(),
                            end: s.end(),
                        })
                    }
                };
                if set.len() == 1 {
                    push(0)
                } else {
                    set.matches_at(win, from)
                        .iter()
                        .take(MAX_HITS)
                        .for_each(push)
                }
            }
        }
    }

    /// `hay` scanned as one piece: for phrases the leftmost hit (at one
    /// start, the earlier line); for regexes the lowest line that
    /// matches anywhere. A [`Scan`] fed in pieces reports the first
    /// piece's window that has a hit, leftmost within that window, so
    /// with nested or overlapping phrases it may name another line
    /// (`abcdefgh`/`cd` over `abcd` + `efgh` reports `cd`).
    #[allow(dead_code)]
    pub fn first(&self, hay: &[u8]) -> Option<usize> {
        self.stream().feed(self, hay)
    }

    /// Start a scan of one body.
    pub fn stream(&self) -> Scan {
        self.stream_capped(usize::MAX)
    }

    /// Start a scan of one body that is fed at most `max` bytes in all
    /// (`--max-decoded`): its buffer never holds more, so it reserves
    /// no more, however large the `--re-window`.
    pub fn stream_capped(&self, max: usize) -> Scan {
        Scan {
            win: Vec::new(),
            ctx: 0,
            max,
            hits: Vec::new(),
            piece_at: 0,
        }
    }
}

/// Most lines a hit reports (`Scan::hits`).
pub const MAX_HITS: usize = 16;

/// A line that matched in the window of a hit, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// the pattern's index
    pub pattern: usize,
    /// the match in window coordinates (lowercased for `--pm-icase`:
    /// the same length as the original)
    pub start: usize,
    pub end: usize,
}

/// The first occurrence of each phrase in `it` (matches in `win[from..]`),
/// shifted to window coordinates, up to [`MAX_HITS`].
fn first_each(it: impl Iterator<Item = aho_corasick::Match>, from: usize, out: &mut Vec<Hit>) {
    for m in it {
        let pattern = m.pattern().as_usize();
        if out.iter().any(|h| h.pattern == pattern) {
            continue;
        }
        out.push(Hit {
            pattern,
            start: from + m.start(),
            end: from + m.end(),
        });
        if out.len() == MAX_HITS {
            break;
        }
    }
}

/// One body's scan, fed piece by piece.
pub struct Scan {
    /// the tail of what was fed, then the new piece: the bytes searched
    /// (ASCII-lowercased for `--pm-icase`). Between pieces only the tail
    /// stays; the buffer is reused, so a piece costs no allocation once
    /// it has room for the tail and the largest piece.
    win: Vec<u8>,
    /// `win[..ctx]` is look-behind context only: it lies before the
    /// regex window, so no match may start there
    ctx: usize,
    /// most bytes fed in all
    max: usize,
    /// the lines that matched in the window of the hit; empty before
    hits: Vec<Hit>,
    /// where the last piece fed starts in `win`, at the hit
    piece_at: usize,
}

/// Most bytes of look-behind context: one UTF-8 character.
const CTX_MAX: usize = 4;

/// The longest match, in bytes, any of `pats` can make, if each has
/// one (no `*`, `+` or open `{n,}`). Parsed as `RegexSet` parses them
/// for bytes; a pattern this cannot parse counts as unbounded.
fn longest_match(pats: &[String], icase: bool) -> Option<usize> {
    let mut longest = 0;
    for p in pats {
        let hir = regex_syntax::ParserBuilder::new()
            .case_insensitive(icase)
            .utf8(false)
            .build()
            .parse(p)
            .ok()?;
        longest = longest.max(hir.properties().maximum_len()?);
    }
    Some(longest)
}

impl Scan {
    /// Search the next piece together with the tail of what came
    /// before. Returns the index of the pattern hit, if any; after a
    /// hit the scan is over.
    ///
    /// A phrase split across pieces is always found (the tail is the
    /// longest phrase minus one). A regex match that crosses into the
    /// new piece is found when it starts at most the window (in bytes)
    /// before it: always when the match is at most window + 1 bytes
    /// long, unless it ends in an assertion that needs bytes beyond the
    /// match (`\b`, `\B`, `$`; in Unicode mode a word boundary next to a
    /// multi-byte character), which may be in the next piece; a longer
    /// one only when it starts late enough. Look-behind (`^`, `\b`) sees
    /// the whole character before the window. Look-ahead (`$`, `\z`,
    /// `\b`, `\B`) sees the end of the piece as the end of the text.
    pub fn feed(&mut self, m: &Matcher, data: &[u8]) -> Option<usize> {
        let win = &mut self.win;
        if win.is_empty() {
            // room for the tail too: a body of same-sized pieces grows the
            // buffer once. It never holds more than was fed, so never more
            // than the cap.
            let room = data.len().saturating_add(m.keep()).saturating_add(CTX_MAX);
            win.reserve(room.min(self.max.max(data.len())));
        }
        match m.engine {
            Engine::Pm { icase: true, .. } => win.extend(data.iter().map(u8::to_ascii_lowercase)),
            _ => win.extend_from_slice(data),
        }
        if let Some(i) = m.find(win, self.ctx) {
            self.piece_at = win.len() - data.len();
            m.hits(win, self.ctx, &mut self.hits);
            return Some(i);
        }
        let keep = m.keep();
        if win.len() > keep {
            // a regex scan keeps the character before the window too,
            // for \b and ^: one byte, or back to a UTF-8 lead byte
            let start = win.len() - keep;
            let mut ctx = 0;
            if matches!(m.engine, Engine::Re { .. }) {
                ctx = 1;
                while ctx < CTX_MAX.min(start) && win[start - ctx] & 0xc0 == 0x80 {
                    ctx += 1;
                }
            }
            win.drain(..start - ctx);
            self.ctx = ctx;
        }
        None
    }

    /// The lines that matched in the window of the hit, the one `feed`
    /// returned first, at most [`MAX_HITS`]; spans in window
    /// coordinates (see [`Scan::piece_at`]). Empty until a hit.
    pub fn hits(&self) -> &[Hit] {
        &self.hits
    }

    /// Where the last piece fed starts in the window, at the hit: a
    /// window offset `w` is byte `w - piece_at()` of that piece
    /// (negative: in the bytes before it).
    pub fn piece_at(&self) -> usize {
        self.piece_at
    }

    /// The buffer's capacity, for tests.
    #[doc(hidden)]
    #[allow(dead_code)]
    pub fn capacity(&self) -> usize {
        self.win.capacity()
    }
}

/// The kind of a list: `--pm-file` or `--re-file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    Pm,
    Re,
}

impl ListKind {
    /// "pm" or "re", as [`Matcher::kind`].
    pub fn name(self) -> &'static str {
        match self {
            ListKind::Pm => "pm",
            ListKind::Re => "re",
        }
    }

    /// The ModSecurity operator of the list: `PmFromFile` or `Rx`, as an
    /// event's `details.match` names it.
    pub fn operator(self) -> &'static str {
        match self {
            ListKind::Pm => "PmFromFile",
            ListKind::Re => "Rx",
        }
    }
}

/// Compile a list of `kind` from the file's bytes, with the options of
/// the command line. The error does not name the file.
pub fn compile(kind: ListKind, b: &[u8], o: &ListOpts) -> Result<Matcher, String> {
    let text = std::str::from_utf8(b).map_err(|e| format!("not UTF-8: {e}"))?;
    match kind {
        ListKind::Pm => Matcher::pm(text, o.pm_icase),
        ListKind::Re => Matcher::re(text, o.re_icase, o.re_window),
    }
}

/// Load the one list given: `pm_file` (`--pm-file`) or `re_file`
/// (`--re-file`). The file is read once; its bytes come back with the
/// list, for a reload to compare with.
pub fn load(
    pm_file: Option<&str>,
    re_file: Option<&str>,
    o: &ListOpts,
) -> Result<(Matcher, Vec<u8>), String> {
    let (p, kind) = match (pm_file, re_file) {
        (Some(p), None) => (p, ListKind::Pm),
        (None, Some(p)) => (p, ListKind::Re),
        _ => return Err("exactly one of --pm-file and --re-file is required".into()),
    };
    let b = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
    let m = compile(kind, &b, o).map_err(|e| format!("{p}: {e}"))?;
    Ok((m, b))
}
