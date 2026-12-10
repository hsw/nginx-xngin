//! leak_watch phrase lists: `--pm-file` (literal phrases, Aho-Corasick)
//! and `--re-file` (regexes, one `RegexSet`), whole-buffer and chunked.

#[allow(dead_code)]
mod common;
#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;

use common::{chunk_cycle, lcg};
use phrases::{load, ListOpts, Matcher, RE_WINDOW, RE_WINDOW_MAX};
use regex::bytes::RegexSet;

/// No suffix of one phrase is a prefix of another (ASCII case folded):
/// a chunked scan reports the same phrase as a whole-buffer one.
const LIST: &str =
    "# leak phrases\nSQL syntax error\r\n\n  Traceback (most recent call last)  \nFatal error\n";

fn pm(icase: bool) -> Matcher {
    Matcher::pm(LIST, icase).unwrap()
}

/// feed `data` to a fresh scan in pieces of `sizes` (cycled), up to
/// the first hit
fn scan_chunks(m: &Matcher, data: &[u8], sizes: &[usize]) -> Option<usize> {
    let mut s = m.stream();
    chunk_cycle(data, sizes)
        .into_iter()
        .find_map(|piece| s.feed(m, piece))
}

// ---------- the --pm-file list ----------

#[test]
fn pm_file_parsing() {
    let m = pm(false);
    assert_eq!(m.kind(), "pm");
    assert_eq!(
        m.patterns(),
        [
            "SQL syntax error",
            "Traceback (most recent call last)",
            "Fatal error"
        ]
    );
    assert!(Matcher::pm("# only comments\n\n   \n", false).is_err());
    assert!(Matcher::pm("", true).is_err());
}

#[test]
fn pm_is_exact_case_by_default() {
    let m = pm(false);
    assert_eq!(
        m.first(b"<pre>You have an error in your SQL syntax error near</pre>"),
        Some(0)
    );
    assert_eq!(m.first(b"<pre>sql syntax error</pre>"), None);
    assert_eq!(m.first(b"<pre>SQL SYNTAX ERROR</pre>"), None);
    assert_eq!(m.first(b"PHP Fatal error: Uncaught"), Some(2));
    assert_eq!(m.first(b"PHP fatal error: Uncaught"), None);
    // a plain substring match, like ModSecurity @pm
    assert_eq!(m.first(b"xFatal errorsx"), Some(2));
    assert_eq!(m.first(b""), None);
}

#[test]
fn pm_icase_folds_ascii_only() {
    let m = pm(true);
    assert_eq!(m.kind(), "pm");
    for body in [
        &b"sql syntax error"[..],
        b"SQL SYNTAX ERROR",
        b"sQl SyNtAx ErRoR",
    ] {
        assert_eq!(m.first(body), Some(0), "{}", String::from_utf8_lossy(body));
    }
    assert_eq!(m.first(b"x TRACEBACK (MOST RECENT CALL LAST): y"), Some(1));
    // non-ASCII letters are not folded: that is --re-file with (?i)
    let m = Matcher::pm("Échec de connexion\n", true).unwrap();
    assert_eq!(m.first("ÉCHEC DE CONNEXION".as_bytes()), Some(0));
    assert_eq!(m.first("échec de connexion".as_bytes()), None);
    let m = Matcher::pm("Échec de connexion\n", false).unwrap();
    assert_eq!(m.first("Échec de connexion".as_bytes()), Some(0));
    assert_eq!(m.first("ÉCHEC DE CONNEXION".as_bytes()), None);
}

/// leftmost start wins; at one start the earlier phrase in the list
fn naive_first(pats: &[String], hay: &[u8], icase: bool) -> Option<usize> {
    let fold = |b: &[u8]| {
        if icase {
            b.to_ascii_lowercase()
        } else {
            b.to_vec()
        }
    };
    let low = fold(hay);
    for s in 0..hay.len() {
        for (i, p) in pats.iter().enumerate() {
            if low[s..].starts_with(&fold(p.as_bytes())) {
                return Some(i);
            }
        }
    }
    None
}

#[test]
fn pm_first_is_leftmost_first_for_small_and_large_lists() {
    let small = "ab.err\nb.err\nerr\nAx\n".to_string();
    // small: the packed searcher; large and huge (past 64 phrases): the
    // automaton, huge also past 128, where its own prefilter changes
    let large: String = (0..80).map(|i| format!("k{i}.err\n")).collect::<String>() + "b.err\nab\n";
    let huge: String = (0..200).map(|i| format!("k{i}.err\n")).collect::<String>() + "b.err\nab\n";
    let mut x: u64 = 3;
    for icase in [false, true] {
        for text in [&small, &large, &huge] {
            let m = Matcher::pm(text, icase).unwrap();
            for n in [0usize, 1, 2, 5, 17, 64, 300] {
                for _ in 0..50 {
                    let hay: Vec<u8> = (0..n)
                        .map(|_| b"abAB.erERxk0179"[(lcg(&mut x) >> 59) as usize % 15])
                        .collect();
                    assert_eq!(
                        m.first(&hay),
                        naive_first(m.patterns(), &hay, icase),
                        "icase {icase}: {}",
                        String::from_utf8_lossy(&hay)
                    );
                }
            }
        }
    }
}

/// 2 to 64 phrases of at most 64 bytes go to the packed (SIMD) searcher,
/// several times faster than the automaton on text full of the
/// phrases' letters. One phrase, more than 64, or a longer phrase stay
/// on the automaton: the packed searcher compares each candidate whole,
/// so a body of near matches costs it more per byte. The CI runs on
/// x86-64, which has the SSSE3 the packed searcher needs.
#[test]
#[cfg(target_arch = "x86_64")]
fn pm_packed_searcher_takes_short_lists_of_short_phrases() {
    if !std::arch::is_x86_feature_detected!("ssse3") {
        return;
    }
    let list = |n: usize| {
        (0..n)
            .map(|i| format!("shop{i}.example\n"))
            .collect::<String>()
    };
    let long = |len: usize| format!("shop.example\n{}\n", "q".repeat(len));
    for icase in [false, true] {
        let packed = |text: &str| Matcher::pm(text, icase).unwrap().is_packed();
        assert!(!packed(&list(1)));
        assert!(packed(&list(2)));
        assert!(packed(&list(64)));
        assert!(!packed(&list(65)));
        assert!(packed(&long(64)));
        assert!(!packed(&long(65)));
        assert!(!packed(&"q".repeat(64)));
    }
}

#[test]
fn pm_phrase_split_across_two_and_three_chunks() {
    for icase in [false, true] {
        let m = pm(icase);
        let body = b"xxxx PHP Fatal error: yyyy";
        for cut in 1..body.len() {
            assert_eq!(
                scan_chunks(&m, body, &[cut, body.len()]),
                Some(2),
                "cut {cut}"
            );
        }
        // three chunks: the match spans all of them
        let mut s = m.stream();
        assert_eq!(s.feed(&m, b"zz Traceback (most"), None);
        assert_eq!(s.feed(&m, b" recent call "), None);
        assert_eq!(s.feed(&m, b"last) zz"), Some(1));
    }
    // case folding in the carry too
    let m = pm(true);
    let mut s = m.stream();
    assert_eq!(s.feed(&m, b"zz traceBACK (MOST"), None);
    assert_eq!(s.feed(&m, b" Recent CALL LAST)"), Some(1));
    // exact case: the carry is not folded either
    let m = pm(false);
    let mut s = m.stream();
    assert_eq!(s.feed(&m, b"zz SQL SYN"), None);
    assert_eq!(s.feed(&m, b"TAX ERROR"), None);
}

#[test]
fn pm_one_byte_chunks_and_case_variants() {
    let m = pm(true);
    for (v, want) in [
        (&b"SQL SYNTAX ERROR"[..], 0),
        (b"sql syntax error", 0),
        (b"TrAcEbAcK (most recent call LAST)", 1),
        (b"FATAL ERROR", 2),
    ] {
        let mut body = b"<p>".repeat(100);
        body.extend_from_slice(v);
        body.extend_from_slice(b"</p>");
        assert_eq!(scan_chunks(&m, &body, &[1]), Some(want));
        assert_eq!(scan_chunks(&m, &body, &[7, 3, 1, 5000]), Some(want));
        assert_eq!(m.first(&body), Some(want));
    }
    assert_eq!(
        scan_chunks(
            &m,
            &b"sql syntax fatal  error sql syntax erro".repeat(50),
            &[1]
        ),
        None
    );
}

#[test]
fn pm_chunked_scan_agrees_with_whole_buffer() {
    // bodies of phrase fragments, so hits form at random places and
    // across piece boundaries; the reported phrase must equal the
    // whole-buffer one
    let tokens: &[&[u8]] = &[
        b"SQL ",
        b"syn",
        b"tax ",
        b"error",
        b"SQL syntax",
        b" error",
        b"Trace",
        b"back (most ",
        b"recent call",
        b" last)",
        b"Fatal",
        b" err",
        b"or",
        b"x",
        b" ",
        b"sql SYNTAX ERROR",
        b"Fatal erro",
        b"Traceback (",
    ];
    for icase in [false, true] {
        let m = pm(icase);
        let mut x: u64 = 9;
        let (mut hits, mut misses) = (0, 0);
        for round in 0..400 {
            let mut body = Vec::new();
            for _ in 0..(5 + round % 40) {
                body.extend_from_slice(tokens[(lcg(&mut x) >> 33) as usize % tokens.len()]);
            }
            // the oracle is a naive search, not the scan under test
            let whole = naive_first(m.patterns(), &body, icase);
            assert_eq!(m.first(&body), whole, "{icase} round {round}");
            if whole.is_some() {
                hits += 1
            } else {
                misses += 1
            }
            for sizes in [&[1usize][..], &[2, 3], &[5, 1, 11], &[64]] {
                assert_eq!(
                    scan_chunks(&m, &body, sizes),
                    whole,
                    "{icase} round {round} {sizes:?}"
                );
            }
        }
        assert!(
            hits > 50 && misses > 50,
            "{icase}: {hits} hits, {misses} misses"
        );
    }
}

#[test]
fn pm_nested_phrases_report_the_first_window_with_a_hit() {
    // the whole buffer's leftmost hit is "abcdefgh"; fed in two pieces,
    // the first piece already holds "cd": the scan reports it
    let m = Matcher::pm("abcdefgh\ncd\n", false).unwrap();
    assert_eq!(m.first(b"abcdefgh"), Some(0));
    assert_eq!(scan_chunks(&m, b"abcdefgh", &[4]), Some(1));
    assert_eq!(scan_chunks(&m, b"abcdefgh", &[8]), Some(0));
}

#[test]
fn pm_long_phrase_across_many_chunks() {
    // a phrase longer than any chunk, longer than 256 bytes
    let long: String = "leak-marker-".to_string() + &"0123456789".repeat(30);
    let m = Matcher::pm(&format!("SQL syntax error\n{long}\n"), false).unwrap();
    let mut body = b"q".repeat(1000);
    body.extend_from_slice(long.as_bytes());
    body.extend(b"q".repeat(1000));
    for sizes in [&[1usize][..], &[7], &[100], &[299, 1]] {
        assert_eq!(scan_chunks(&m, &body, sizes), Some(1), "{sizes:?}");
    }
    // one byte short of the phrase: no hit
    let short = &long.as_bytes()[..long.len() - 1];
    assert_eq!(scan_chunks(&m, short, &[7]), None);
}

// ---------- the --re-file list ----------

const RE_LIST: &str =
    "# database errors\nORA-\\d{5}\n\n(?i)fatal error\nTraceback \\(most recent call last\\)\n";

#[test]
fn re_file_parsing_and_errors() {
    let m = Matcher::re(RE_LIST, false, RE_WINDOW).unwrap();
    assert_eq!(m.kind(), "re");
    assert_eq!(
        m.patterns(),
        [
            "ORA-\\d{5}",
            "(?i)fatal error",
            "Traceback \\(most recent call last\\)"
        ]
    );
    assert!(Matcher::re("# only comments\n\n", false, RE_WINDOW).is_err());
    // a bad regex names its line (comments and blank lines count)
    let e = Matcher::re("# c\n\nfine\nbad(\nalso fine\n", false, RE_WINDOW)
        .err()
        .expect("a bad regex is an error");
    assert!(e.contains("line 4"), "{e}");
    let e = Matcher::re("[z-a]\n", true, RE_WINDOW)
        .err()
        .expect("error");
    assert!(e.contains("line 1"), "{e}");
}

#[test]
fn re_is_exact_case_by_default_with_inline_flags() {
    let m = Matcher::re(RE_LIST, false, RE_WINDOW).unwrap();
    assert_eq!(
        m.first(b"java.sql.SQLException: ORA-00933: SQL command"),
        Some(0)
    );
    // never matched against a lower-cased copy: \d and case stay exact
    assert_eq!(m.first(b"ora-00933"), None);
    assert_eq!(m.first(b"ORA-0093x"), None);
    // a line's own (?i)
    assert_eq!(m.first(b"PHP FATAL ERROR: x"), Some(1));
    assert_eq!(m.first(b"php fatal error: x"), Some(1));
    assert_eq!(m.first(b"Traceback (most recent call last):"), Some(2));
    assert_eq!(m.first(b"traceback (most recent call last):"), None);
    assert_eq!(m.first(b"nothing here"), None);
    // other inline flags pass through: (?s) dot matches a newline,
    // (?m) anchors at lines
    let m = Matcher::re("(?s)BEGIN.{0,20}END\n(?m)^Warning:\n", false, RE_WINDOW).unwrap();
    assert_eq!(m.first(b"x BEGIN\nkey\nEND"), Some(0));
    assert_eq!(m.first(b"<br>\nWarning: mysql_connect()"), Some(1));
    assert_eq!(m.first(b"<br> Warning: mysql_connect()"), None);
}

#[test]
fn re_icase_and_a_line_override() {
    // --re-icase adds (?i) to every line; a line's (?-i) turns it off
    let text = "(?-i)ORA-\\d{5}\nfatal error\n";
    let m = Matcher::re(text, true, RE_WINDOW).unwrap();
    // `matched` is the line as in the file, without the added flag
    assert_eq!(m.patterns(), ["(?-i)ORA-\\d{5}", "fatal error"]);
    assert_eq!(m.first(b"ORA-12345"), Some(0));
    assert_eq!(m.first(b"ora-12345"), None);
    assert_eq!(m.first(b"PHP FATAL Error"), Some(1));
    let m = Matcher::re(text, false, RE_WINDOW).unwrap();
    assert_eq!(m.first(b"PHP FATAL Error"), None);
    assert_eq!(m.first(b"PHP fatal error"), Some(1));
}

#[test]
fn re_icase_folds_unicode() {
    // the regex engine folds non-ASCII letters, unlike --pm-icase
    let m = Matcher::re("(?i)échec de connexion\n", false, RE_WINDOW).unwrap();
    assert_eq!(m.first("ÉCHEC DE CONNEXION".as_bytes()), Some(0));
    let m = Matcher::re("échec de connexion\n", true, RE_WINDOW).unwrap();
    assert_eq!(m.first("Échec De Connexion".as_bytes()), Some(0));
    let m = Matcher::re("échec de connexion\n", false, RE_WINDOW).unwrap();
    assert_eq!(m.first("Échec de connexion".as_bytes()), None);
    // bodies need not be UTF-8
    let m = Matcher::re("(?i)fatal error\n", false, RE_WINDOW).unwrap();
    assert_eq!(m.first(b"\xff\xfe FATAL ERROR \xc3"), Some(0));
}

#[test]
fn re_match_across_chunks_within_the_window() {
    for icase in [false, true] {
        let m = Matcher::re(RE_LIST, icase, RE_WINDOW).unwrap();
        let body = b"xxxx java.sql.SQLException: ORA-00933 yyyy";
        for cut in 1..body.len() {
            assert_eq!(
                scan_chunks(&m, body, &[cut, body.len()]),
                Some(0),
                "cut {cut}"
            );
        }
        // the tail is of all bytes fed so far, not only the last chunk
        assert_eq!(scan_chunks(&m, body, &[1]), Some(0));
        assert_eq!(scan_chunks(&m, b"ORA-1234 ORA-123 x", &[1]), None);
    }
}

#[test]
fn re_match_longer_than_the_window_is_a_known_miss() {
    // a match is seen across a chunk boundary only if it fits in the
    // window plus the new chunk: keep `.{0,N}` with N under the window
    let text = "(?s)BEGIN KEY.{0,9000}END KEY\n";
    let near = [b"BEGIN KEY".to_vec(), b"q".repeat(100)].concat();
    let far = [b"BEGIN KEY".to_vec(), b"q".repeat(5000)].concat();
    let tail = b"qq END KEY".to_vec();
    for (window, start, found) in [
        (RE_WINDOW, &near, true),
        // the documented limitation, pinned
        (RE_WINDOW, &far, false),
        (16 * 1024, &far, true),
    ] {
        let m = Matcher::re(text, false, window).unwrap();
        let mut s = m.stream();
        assert_eq!(s.feed(&m, start), None);
        assert_eq!(
            s.feed(&m, &tail).is_some(),
            found,
            "window {window} start {}",
            start.len()
        );
        // the same body whole: always a match
        assert_eq!(m.first(&[start.clone(), tail.clone()].concat()), Some(0));
    }
}

#[test]
fn re_window_is_exactly_the_bytes_before_the_new_piece() {
    // a match that crosses into the new piece is found when it starts
    // `window` bytes before it, and missed one byte further back
    for window in [64, RE_WINDOW] {
        let m = Matcher::re("START q*STOP\n", false, window).unwrap();
        for (back, found) in [(window - 1, true), (window, true), (window + 1, false)] {
            // `back` bytes before the piece boundary: "START " + q's
            let a = [b"x".repeat(100), b"START ".to_vec(), b"q".repeat(back - 6)].concat();
            let mut s = m.stream();
            assert_eq!(s.feed(&m, &a), None);
            assert_eq!(
                s.feed(&m, b"qSTOP").is_some(),
                found,
                "window {window}, start {back} back"
            );
            assert_eq!(m.first(&[a, b"qSTOP".to_vec()].concat()), Some(0));
        }
    }
}

#[test]
fn re_look_behind_sees_the_character_before_the_window() {
    // the bytes just before the window are context: \b and ^ must not
    // see the window start as the start of the text
    for (pat, window, a, b) in [
        ("\\bkey=", 3, &b"aaxkey"[..], &b"="[..]),
        ("^ORA", 3, b"xxORA", b"z"),
        // the window starts after the A9 of "é" (c3 a9): a word
        // character, whole only with its lead byte
        ("\\bfoo", 2, "zzéfo".as_bytes(), b"o"),
    ] {
        let m = Matcher::re(pat, false, window).unwrap();
        let mut s = m.stream();
        assert_eq!(s.feed(&m, a), None, "{pat}");
        assert_eq!(
            s.feed(&m, b),
            None,
            "{pat}: a false hit at the window start"
        );
        assert_eq!(m.first(&[a, b].concat()), None, "{pat}");
    }
    // and a real word boundary at the window start still matches
    let m = Matcher::re("\\bkey=", false, 3).unwrap();
    let mut s = m.stream();
    assert_eq!(s.feed(&m, b"aa key"), None);
    assert_eq!(s.feed(&m, b"="), Some(0));
    let m = Matcher::re("\\bfoo", false, 2).unwrap();
    let mut s = m.stream();
    assert_eq!(s.feed(&m, "zz€fo".as_bytes()), None);
    assert_eq!(s.feed(&m, b"o"), Some(0));
}

#[test]
fn re_piece_end_is_the_end_of_the_text() {
    // the documented false positive: `\b`, `$` and `\z` see the end of a
    // piece as the end of the text, so a match can fire before the next
    // piece would have ruled it out. Pinned.
    let m = Matcher::re("ORA-\\d{3}\\b\n", false, RE_WINDOW).unwrap();
    let mut s = m.stream();
    assert_eq!(s.feed(&m, b"xx ORA-123"), Some(0));
    assert_eq!(m.first(b"xx ORA-12345"), None);
    let m = Matcher::re("END\\z\n", false, RE_WINDOW).unwrap();
    let mut s = m.stream();
    assert_eq!(s.feed(&m, b"xx END"), Some(0));
    assert_eq!(m.first(b"xx END of it"), None);
}

/// The regex scan with the whole window, as it was before short
/// windows: each piece searched with `window` bytes and one character
/// of context in front of it, by `matches_at` alone. The reference for
/// [`re_bounded_list_keeps_less_and_finds_the_same`].
fn full_window_scan(set: &RegexSet, window: usize, data: &[u8], sizes: &[usize]) -> Option<usize> {
    let (mut win, mut ctx) = (Vec::new(), 0);
    for piece in chunk_cycle(data, sizes) {
        win.extend_from_slice(piece);
        if let Some(i) = set.matches_at(&win, ctx).iter().next() {
            return Some(i);
        }
        if win.len() > window {
            let start = win.len() - window;
            ctx = 1;
            while ctx < 4.min(start) && win[start - ctx] & 0xc0 == 0x80 {
                ctx += 1;
            }
            win.drain(..start - ctx);
        }
    }
    None
}

/// A list whose every line has a longest match keeps only that plus 4
/// bytes between pieces, not the whole `--re-window`, and finds what
/// the whole window finds ([`full_window_scan`]).
/// `list`'s lines in one set, as `Matcher::re` builds it.
fn re_set(list: &str, icase: bool) -> RegexSet {
    let pats: Vec<&str> = list.lines().collect();
    regex::bytes::RegexSetBuilder::new(&pats)
        .case_insensitive(icase)
        .build()
        .unwrap()
}

#[test]
fn re_bounded_list_keeps_less_and_finds_the_same() {
    let bold_a = "\u{1d400}".as_bytes(); // 𝐀, a 4-byte word character
    let lists = [
        "ORA-\\d{5}\nfatal error\n",
        "(?:^|[^a-z0-9-])shop\\.example(?:[^a-z0-9-]|$)\n",
        // assertions that look past the match's end
        "ab\\B\n\\bcd\\b\n(?m)^ef$\n",
        "é{2}x\n\\bkey=\\w{1,3}\\b\n",
    ];
    // ab\B: 𝐀 cut after its third byte. At the end of the first piece
    // the \B fails (no word character follows yet); with the fourth
    // byte it holds, and the match lies wholly before the new piece.
    let cut = [b"xxab".as_slice(), &bold_a[..3]].concat();
    let body = [cut.as_slice(), &bold_a[3..], b" z"].concat();
    let m = Matcher::re("ab\\B\n", false, RE_WINDOW).unwrap();
    let sizes = [cut.len(), 8];
    assert_eq!(
        full_window_scan(&re_set("ab\\B", false), RE_WINDOW, &body, &sizes),
        Some(0)
    );
    assert_eq!(scan_chunks(&m, &body, &sizes), Some(0));

    let tokens: &[&[u8]] = &[
        b"ORA-",
        b"12345",
        b"1",
        b"fatal",
        b" error",
        b"FATAL",
        b"shop.example",
        b"-",
        b" ",
        b"\n",
        b"ab",
        b"Ab",
        b"cd",
        b"ef",
        "é".as_bytes(),
        b"\xc3",
        b"\xa9",
        b"x",
        b"key=",
        b"zz",
        bold_a,
        &bold_a[..3],
        &bold_a[3..],
        &bold_a[..1],
        &bold_a[1..],
    ];
    let mut x: u64 = 5;
    let mut hits = 0;
    for icase in [false, true] {
        for list in lists {
            let m = Matcher::re(list, icase, RE_WINDOW).unwrap();
            assert!(m.kept() < 64, "{list}: keeps {}", m.kept());
            let set = re_set(list, icase);
            for round in 0..300 {
                let mut body = Vec::new();
                for _ in 0..(5 + round % 60) {
                    body.extend_from_slice(tokens[(lcg(&mut x) >> 33) as usize % tokens.len()]);
                }
                for sizes in [&[1usize][..], &[2, 3], &[5, 1, 11], &[7]] {
                    let want = full_window_scan(&set, RE_WINDOW, &body, sizes);
                    hits += want.is_some() as usize;
                    assert_eq!(
                        scan_chunks(&m, &body, sizes),
                        want,
                        "{list} icase {icase} {sizes:?}: {:?}",
                        String::from_utf8_lossy(&body)
                    );
                }
            }
        }
    }
    assert!(hits > 1000, "{hits} hits");
}

#[test]
fn re_scan_reserves_no_more_than_the_decoded_cap() {
    // a 1 MiB window under a 64 KiB --max-decoded: the first piece
    // reserves room for the whole cap, not for the window, and the
    // rest of the budget, fed in small pieces, never grows the buffer.
    // The line has no longest match, so the scan keeps the window.
    let m = Matcher::re("secret[a-z]*\n", false, RE_WINDOW_MAX).unwrap();
    assert_eq!(m.kept(), RE_WINDOW_MAX);
    let (max, piece) = (64 << 10, [b'x'; 100]);
    let mut s = m.stream_capped(max);
    assert_eq!(s.feed(&m, &piece), None);
    let cap = s.capacity();
    assert!(cap <= max + piece.len() + 64, "capacity {cap}");
    let mut fed = piece.len();
    while fed < max {
        let n = piece.len().min(max - fed);
        assert_eq!(s.feed(&m, &piece[..n]), None);
        fed += n;
        assert_eq!(s.capacity(), cap, "grew at {fed}");
    }
}

#[test]
fn re_chunked_scan_agrees_with_the_whole_buffer() {
    // random bodies of pattern fragments, scanned in random pieces: a
    // chunked scan hits exactly when the whole body has a match (no
    // piece-end assertions, matches shorter than the window), and the
    // line it names matches the whole body. Which line can differ: the
    // scan reports the first window with a hit.
    let pats = ["ab+c", "x[0-9]{2}y", "(?i)fo+o", "q.r", "(?s)be.{0,30}gin"];
    let text: String = pats.iter().map(|p| format!("{p}\n")).collect();
    let m = Matcher::re(&text, false, 64).unwrap();
    let set = regex::bytes::RegexSet::new(pats).unwrap();
    let tokens: &[&[u8]] = &[
        b"a", b"b", b"bb", b"c", b"x", b"1", b"23", b"y", b"F", b"o", b"OO", b"q", b"\n", b"r",
        b"be", b"gin", b"zz", b" ",
    ];
    let mut x: u64 = 11;
    let mut next = |n: usize| (lcg(&mut x) >> 33) as usize % n;
    let (mut hits, mut misses) = (0, 0);
    for round in 0..600 {
        let body: Vec<u8> = (0..(4 + round % 30))
            .flat_map(|_| tokens[next(tokens.len())].iter().copied())
            .collect();
        let whole = set.is_match(&body);
        if whole {
            hits += 1
        } else {
            misses += 1
        }
        let sizes = [1 + next(5), 1 + next(9), 1 + next(17)];
        let got = scan_chunks(&m, &body, &sizes);
        assert_eq!(
            got.is_some(),
            whole,
            "{sizes:?} {:?}",
            String::from_utf8_lossy(&body)
        );
        if let Some(i) = got {
            assert!(
                regex::bytes::Regex::new(pats[i]).unwrap().is_match(&body),
                "{i} {:?}",
                String::from_utf8_lossy(&body)
            );
        }
    }
    assert!(hits > 100 && misses > 100, "{hits} hits, {misses} misses");
}

// ---------- load: exactly one list ----------

fn tmp_file(name: &str, text: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("leak_watch_phrases");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_string()
}

#[test]
fn load_needs_exactly_one_list() {
    let pm_path = tmp_file("pm.txt", LIST);
    let re_path = tmp_file("re.txt", RE_LIST);
    let o = ListOpts::default();
    assert_eq!(o.re_window, RE_WINDOW);
    assert_eq!(RE_WINDOW, 4096);
    assert!(!o.pm_icase && !o.re_icase);

    let (m, b) = load(Some(&pm_path), None, &o).unwrap();
    assert_eq!(b, LIST.as_bytes());
    assert_eq!(m.kind(), "pm");
    assert_eq!(m.first(b"sql syntax error"), None);
    let (m, _) = load(
        Some(&pm_path),
        None,
        &ListOpts {
            pm_icase: true,
            ..ListOpts::default()
        },
    )
    .unwrap();
    assert_eq!(m.first(b"sql syntax error"), Some(0));

    let (m, _) = load(None, Some(&re_path), &o).unwrap();
    assert_eq!(m.kind(), "re");
    assert_eq!(m.first(b"traceback (most recent call last)"), None);
    let (m, _) = load(
        None,
        Some(&re_path),
        &ListOpts {
            re_icase: true,
            ..ListOpts::default()
        },
    )
    .unwrap();
    assert_eq!(m.first(b"traceback (most recent call last)"), Some(2));

    let both = load(Some(&pm_path), Some(&re_path), &o)
        .err()
        .expect("both lists: error");
    assert!(
        both.contains("--pm-file") && both.contains("--re-file"),
        "{both}"
    );
    let neither = load(None, None, &o).err().expect("no list: error");
    assert!(
        neither.contains("--pm-file") && neither.contains("--re-file"),
        "{neither}"
    );

    let bad = tmp_file("bad.txt", "ok\n(unclosed\n");
    let e = load(None, Some(&bad), &o).err().expect("bad regex: error");
    assert!(e.contains("line 2"), "{e}");
    let latin1 = tmp_file("latin1.txt", "ok\n");
    std::fs::write(&latin1, b"caf\xe9\n").unwrap();
    let e = load(Some(&latin1), None, &o)
        .err()
        .expect("not UTF-8: error");
    assert!(e.contains(&latin1) && e.contains("UTF-8"), "{e}");
    let missing = load(Some("/nonexistent/leak_watch/pm.txt"), None, &o)
        .err()
        .expect("missing file");
    assert!(
        missing.contains("/nonexistent/leak_watch/pm.txt"),
        "{missing}"
    );
}
