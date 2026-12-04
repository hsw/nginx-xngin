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

use std::cell::RefCell;

use aho_corasick::{packed, AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::{RegexBuilder, RegexSet, RegexSetBuilder};

/// Default `--re-window`: bytes before a new piece that a regex match
/// crossing into it may start in.
pub const RE_WINDOW: usize = 4096;

/// `--pm-icase`, `--re-icase` and `--re-window`.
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

#[derive(Clone)]
enum Engine {
    Pm {
        ac: AhoCorasick,
        /// packed (SIMD Teddy) searcher when the list allows it (up to
        /// 128 phrases): for small lists the automaton otherwise falls
        /// back to a start-byte prefilter, slow when those bytes are
        /// common
        teddy: Option<packed::Searcher>,
        /// phrases and windows are ASCII-lowercased: the automaton's
        /// own case-insensitive mode would give up the packed searcher
        icase: bool,
        max_len: usize,
    },
    Re {
        set: RegexSet,
        window: usize,
    },
}

/// A compiled phrase list. Cheap to clone.
#[derive(Clone)]
pub struct Matcher {
    engine: Engine,
    pats: Vec<String>,
}

/// The list's lines with their 1-based line numbers.
fn lines(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

thread_local! {
    /// The window a [`Scan::feed`] searches: tail + new piece.
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl Matcher {
    /// A `--pm-file` list; `icase`: `--pm-icase`.
    pub fn pm(text: &str, icase: bool) -> Result<Matcher, String> {
        let pats: Vec<String> = lines(text).iter().map(|(_, l)| l.to_string()).collect();
        if pats.is_empty() {
            return Err("no phrases in the list".into());
        }
        let keys: Vec<String> = if icase {
            pats.iter().map(|p| p.to_ascii_lowercase()).collect()
        } else {
            pats.clone()
        };
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(&keys)
            .map_err(|e| e.to_string())?;
        let teddy = packed::Config::new()
            .match_kind(packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(&keys)
            .build();
        let max_len = keys.iter().map(String::len).max().unwrap_or(1);
        Ok(Matcher {
            engine: Engine::Pm {
                ac,
                teddy,
                icase,
                max_len,
            },
            pats,
        })
    }

    /// A `--re-file` list; `icase`: `--re-icase`; `window`:
    /// `--re-window`.
    pub fn re(text: &str, icase: bool, window: usize) -> Result<Matcher, String> {
        let ls = lines(text);
        if ls.is_empty() {
            return Err("no regexes in the list".into());
        }
        // one by one first, to name the line of a bad one
        for (n, l) in &ls {
            RegexBuilder::new(l)
                .case_insensitive(icase)
                .build()
                .map_err(|e| format!("line {n}: {e}"))?;
        }
        let pats: Vec<String> = ls.iter().map(|(_, l)| l.to_string()).collect();
        let set = RegexSetBuilder::new(&pats)
            .case_insensitive(icase)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Matcher {
            engine: Engine::Re { set, window },
            pats,
        })
    }

    /// "pm" or "re": the event's `kind`.
    pub fn kind(&self) -> &'static str {
        match self.engine {
            Engine::Pm { .. } => "pm",
            Engine::Re { .. } => "re",
        }
    }

    /// The list's lines, as written in the file.
    pub fn patterns(&self) -> &[String] {
        &self.pats
    }

    /// Bytes a [`Scan`] keeps between pieces: the longest phrase minus
    /// one, or the regex window.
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
            Engine::Pm { ac, teddy, .. } => {
                let m = match teddy {
                    Some(t) => t.find(&win[from..]),
                    None => ac.find(&win[from..]),
                };
                m.map(|m| m.pattern().as_usize())
            }
            Engine::Re { set, .. } => set.matches_at(win, from).iter().next(),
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
        Scan {
            tail: Vec::new(),
            ctx: 0,
        }
    }
}

/// One body's scan, fed piece by piece.
pub struct Scan {
    /// the last bytes fed (ASCII-lowercased for `--pm-icase`)
    tail: Vec<u8>,
    /// `tail[..ctx]` is look-behind context only: it lies before the
    /// regex window, so no match may start there
    ctx: usize,
}

/// Most bytes of look-behind context: one UTF-8 character.
const CTX_MAX: usize = 4;

impl Scan {
    /// Search the next piece together with the tail of what came
    /// before. Returns the index of the pattern hit, if any; after a
    /// hit the scan is over.
    ///
    /// A phrase split across pieces is always found (the tail is the
    /// longest phrase minus one). A regex match that crosses into the
    /// new piece is found when it starts at most the window (in bytes)
    /// before it: always when the match is at most window + 1 bytes
    /// long, a longer one only when it starts late enough. Look-behind
    /// (`^`, `\b`) sees the whole character before the window. Look-ahead
    /// (`$`, `\b`) sees the end of the piece as the end of the text.
    pub fn feed(&mut self, m: &Matcher, data: &[u8]) -> Option<usize> {
        SCRATCH.with(|s| {
            let mut win = s.borrow_mut();
            win.clear();
            win.extend_from_slice(&self.tail);
            match m.engine {
                Engine::Pm { icase: true, .. } => {
                    win.extend(data.iter().map(u8::to_ascii_lowercase))
                }
                _ => win.extend_from_slice(data),
            }
            if let Some(i) = m.find(&win, self.ctx) {
                return Some(i);
            }
            let keep = m.keep();
            self.tail.clear();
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
                self.tail.extend_from_slice(&win[start - ctx..]);
                self.ctx = ctx;
            } else {
                self.tail.extend_from_slice(&win);
            }
            None
        })
    }
}

/// Load the one list given: `pm_file` (`--pm-file`) or `re_file`
/// (`--re-file`).
pub fn load(pm_file: Option<&str>, re_file: Option<&str>, o: &ListOpts) -> Result<Matcher, String> {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    match (pm_file, re_file) {
        (Some(p), None) => Matcher::pm(&read(p)?, o.pm_icase).map_err(|e| format!("{p}: {e}")),
        (None, Some(p)) => {
            Matcher::re(&read(p)?, o.re_icase, o.re_window).map_err(|e| format!("{p}: {e}"))
        }
        _ => Err("exactly one of --pm-file and --re-file is required".into()),
    }
}
