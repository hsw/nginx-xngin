//! leak_watch phrase lists: `--pm-file` (literal phrases, Aho-Corasick)
//! and `--re-file` (regexes, one `RegexSet`), whole-buffer and chunked.

#[allow(dead_code)]
#[path = "../examples/leak_watch/phrases.rs"]
mod phrases;

use phrases::{load, ListOpts, Matcher, RE_WINDOW};

/// No suffix of one phrase is a prefix of another (ASCII case folded):
/// a chunked scan reports the same phrase as a whole-buffer one.
const LIST: &str =
    "# leak phrases\nSQL syntax error\r\n\n  Traceback (most recent call last)  \nFatal error\n";

fn pm(icase: bool) -> Matcher {
    Matcher::pm(LIST, icase).unwrap()
}

/// feed `data` to a fresh scan in pieces of `sizes` (cycled)
fn scan_chunks(m: &Matcher, data: &[u8], sizes: &[usize]) -> Option<usize> {
    let mut s = m.stream();
    let mut pos = 0;
    let mut i = 0;
    while pos < data.len() {
        let n = sizes[i % sizes.len()].min(data.len() - pos);
        if let Some(hit) = s.feed(m, &data[pos..pos + n]) {
            return Some(hit);
        }
        pos += n;
        i += 1;
    }
    None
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
    let large: String = (0..80).map(|i| format!("k{i}.err\n")).collect::<String>() + "b.err\nab\n";
    // over the packed searcher's 128-pattern limit
    let huge: String = (0..200).map(|i| format!("k{i}.err\n")).collect::<String>() + "b.err\nab\n";
    let mut x: u64 = 3;
    for icase in [false, true] {
        for text in [&small, &large, &huge] {
            let m = Matcher::pm(text, icase).unwrap();
            for n in [0usize, 1, 2, 5, 17, 64, 300] {
                for _ in 0..50 {
                    let hay: Vec<u8> = (0..n)
                        .map(|_| {
                            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                            b"abAB.erERxk0179"[(x >> 59) as usize % 15]
                        })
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
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                body.extend_from_slice(tokens[(x >> 33) as usize % tokens.len()]);
            }
            let whole = m.first(&body);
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

    let m = load(Some(&pm_path), None, &o).unwrap();
    assert_eq!(m.kind(), "pm");
    assert_eq!(m.first(b"sql syntax error"), None);
    let m = load(
        Some(&pm_path),
        None,
        &ListOpts {
            pm_icase: true,
            ..ListOpts::default()
        },
    )
    .unwrap();
    assert_eq!(m.first(b"sql syntax error"), Some(0));

    let m = load(None, Some(&re_path), &o).unwrap();
    assert_eq!(m.kind(), "re");
    assert_eq!(m.first(b"traceback (most recent call last)"), None);
    let m = load(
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
    let missing = load(Some("/nonexistent/leak_watch/pm.txt"), None, &o)
        .err()
        .expect("missing file");
    assert!(
        missing.contains("/nonexistent/leak_watch/pm.txt"),
        "{missing}"
    );
}

/// cargo test --release --test leak_watch_phrases -- --ignored --nocapture
#[test]
#[ignore]
fn microbench_lists() {
    let mut page = Vec::new();
    let mut x: u64 = 1;
    while page.len() < 32 * 1024 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        page.extend_from_slice(
            ["lorem ", "ipsum ", "order ", "<b>x</b> ", "price 10.50 "][(x >> 60) as usize % 5]
                .as_bytes(),
        );
    }
    let list: String = (0..27).map(|i| format!("marker {i} phrase\n")).collect();
    for (name, m) in [
        ("pm 3", pm(false)),
        ("pm 3 icase", pm(true)),
        ("pm 27", Matcher::pm(&list, false).unwrap()),
        ("re 3", Matcher::re(RE_LIST, false, RE_WINDOW).unwrap()),
    ] {
        let n = 20000;
        let t = std::time::Instant::now();
        let mut hits = 0;
        for _ in 0..n {
            hits += m.first(std::hint::black_box(&page)).is_some() as u32;
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        eprintln!("{name}: {us:.2} us per 32 KiB ({hits} hits)");
    }
}
