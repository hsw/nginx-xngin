//! min_waf rules: R1 (@pmFromFile over the response body) and R2
//! (ARGS_POST name in urlencoded / multipart bodies).

#[allow(dead_code)]
#[path = "../examples/min_waf/rules.rs"]
mod rules;

use rules::{has_form_arg, PmSet};

const LIST: &str = "# internal zones\nalpha.lan\r\n\n  beta.lan  \nsvc.gamma.lan\n";

#[test]
fn pm_file_parsing() {
    let pm = PmSet::from_text(LIST).unwrap();
    assert_eq!(pm.patterns(), ["alpha.lan", "beta.lan", "svc.gamma.lan"]);
    assert!(PmSet::from_text("# only comments\n\n").is_err());
}

#[test]
fn pm_is_case_insensitive_substring_first_match() {
    let pm = PmSet::from_text(LIST).unwrap();
    let body = b"<a href=\"http://DB1.Alpha.LAN:5432\">x</a> beta.lan";
    assert_eq!(pm.first(body), Some(&b"Alpha.LAN"[..]));
    assert_eq!(pm.first(b"{\"h\":\"api.svc.gamma.lan\"}"),
               Some(&b"svc.gamma.lan"[..]));
    // @pm is a plain substring match, like ModSecurity
    assert_eq!(pm.first(b"alpha.lands"), Some(&b"alpha.lan"[..]));
    assert_eq!(pm.first(b"<html>clean page alpha lan</html>"), None);
    assert_eq!(pm.first(b""), None);
}

#[test]
fn urlencoded_names() {
    let ct = "application/x-www-form-urlencoded";
    for body in [&b"PHPSESSID=abc"[..], b"a=1&PHPSESSID=2", b"phpsessid=x",
                 b"PHPSESS%49D=1", b"a=1&PHPSESSID", b"x=1&&PHPSESSID=",
                 b"PHPSESS%49d=1"] {
        assert!(has_form_arg(ct, body, "PHPSESSID"),
                "{}", String::from_utf8_lossy(body));
    }
    for body in [&b"x=PHPSESSID"[..], b"PHPSESSIDX=1", b"aPHPSESSID=1",
                 b"PHP+SESSID=1", b""] {
        assert!(!has_form_arg(ct, body, "PHPSESSID"),
                "{}", String::from_utf8_lossy(body));
    }
    // escapes decode while comparing: `+`, %XX (any case), a malformed
    // `%` kept literally, decoded length must match exactly
    for (body, name, hit) in [(&b"a+b=1"[..], "a b", true),
                              (b"%41%62=1", "AB", true),
                              (b"%41%42%43=1", "ab", false),
                              (b"%41=1", "ab", false),
                              (b"a%2=1", "a%2", true),
                              (b"a%zz=1", "A%ZZ", true),
                              (b"%=1", "%", true),
                              (b"PHPSESSID%=1", "PHPSESSID", false),
                              (b"PHPSESSI%44%=1", "PHPSESSID%", true)] {
        assert_eq!(has_form_arg(ct, body, name), hit,
                   "{} {name}", String::from_utf8_lossy(body));
    }
    // charset parameter on the content type
    assert!(has_form_arg("application/x-www-form-urlencoded; charset=UTF-8",
                         b"PHPSESSID=1", "PHPSESSID"));
}

fn mp(parts: &[(&str, &str)], nl: &str) -> Vec<u8> {
    let mut v = String::new();
    for (hdr, val) in parts {
        v += &format!("--XyZ{nl}{hdr}{nl}{nl}{val}{nl}");
    }
    v += &format!("--XyZ--{nl}");
    v.into_bytes()
}

#[test]
fn multipart_names() {
    let ct = "multipart/form-data; boundary=XyZ";
    let cd = |n: &str| format!("Content-Disposition: form-data; name={n}");
    for nl in ["\r\n", "\n"] {
        let b = mp(&[(&cd("\"a\""), "1"), (&cd("\"PHPSESSID\""), "abc")], nl);
        assert!(has_form_arg(ct, &b, "PHPSESSID"));
        let b = mp(&[(&cd("phpsessid"), "abc")], nl);          // unquoted
        assert!(has_form_arg(ct, &b, "PHPSESSID"));
        let b = mp(&[(&cd("\"a\""), "PHPSESSID")], nl);         // value only
        assert!(!has_form_arg(ct, &b, "PHPSESSID"));
    }
    // a file part is FILES, not ARGS_POST (ModSecurity semantics)
    let b = mp(&[(&format!("{}; filename=\"x\"", cd("\"PHPSESSID\"")),
                  "data")], "\r\n");
    assert!(!has_form_arg(ct, &b, "PHPSESSID"));
    // quoted boundary, extra header lines, truncated tail
    let b = b"--B 1\r\nContent-Type: text/plain\r\ncontent-disposition: \
              form-data; name=\"PHPSESSID\"\r\n\r\nv\r\n--B 1\r\nContent-Dis";
    assert!(has_form_arg("multipart/form-data; boundary=\"B 1\"", b,
                         "PHPSESSID"));
}

#[test]
fn multipart_delimiter_must_be_a_whole_line() {
    let ct = "multipart/form-data; boundary=XyZ";
    let cd = |n: &str| format!("Content-Disposition: form-data; name=\"{n}\"");
    for nl in ["\r\n", "\n"] {
        // the boundary string inside a value, mid-line or at a line start
        // with more text after it, neither closes nor opens a part
        for val in ["hello--XyZ--world", "--XyZ--world", "a--XyZ", "--XyZabc",
                    &format!("x{nl}--XyZ-- tail")] {
            let b = mp(&[(&cd("a"), val), (&cd("PHPSESSID"), "1")], nl);
            assert!(has_form_arg(ct, &b, "PHPSESSID"), "{val:?} {nl:?}");
        }
        // a fake part header behind an in-value boundary is still value
        let fake = format!("x--XyZ{nl}{}{nl}{nl}v", cd("PHPSESSID"));
        let b = mp(&[(&cd("a"), &fake)], nl);
        assert!(!has_form_arg(ct, &b, "PHPSESSID"), "{nl:?}");
    }
    // transport padding after the delimiter, and after the close: the
    // epilogue is not parsed
    let b = b"--XyZ \t\r\nContent-Disposition: form-data; name=PHPSESSID\r\n\r\n\
              v\r\n--XyZ--";
    assert!(has_form_arg(ct, b, "PHPSESSID"));
    let b = b"--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nv\r\n\
              --XyZ--  \r\n--XyZ\r\nContent-Disposition: form-data; \
              name=PHPSESSID\r\n\r\nv\r\n";
    assert!(!has_form_arg(ct, b, "PHPSESSID"));
    // a preamble before the first delimiter
    let b = b"preamble\r\n--XyZ\r\nContent-Disposition: form-data; \
              name=PHPSESSID\r\n\r\nv\r\n--XyZ--";
    assert!(has_form_arg(ct, b, "PHPSESSID"));
}

#[test]
fn disposition_parameters_are_quote_aware() {
    let ct = "multipart/form-data; boundary=XyZ";
    let part = |params: &str| {
        mp(&[(&format!("Content-Disposition: form-data; {params}"), "v")],
           "\r\n")
    };
    let has = |params: &str| has_form_arg(ct, &part(params), "PHPSESSID");
    // a `;` inside a quoted value neither ends it nor starts a parameter
    assert!(has(r#"name="PHPSESSID"; x="; filename=a""#));
    assert!(!has(r#"name="other; name=PHPSESSID; x""#));
    assert!(!has(r#"x="a;b"; name="other; name=PHPSESSID""#));
    // escaped quotes stay inside the value; names are case-insensitive
    assert!(!has(r#"name="a\"; name=PHPSESSID; \"""#));
    assert!(has(r#"x="\"; filename=a"; NAME="PHPSESSID""#));
    assert!(has(r#"Name = "PHPSESSID" ; foo"#));
    // a file part, however the parameter name is cased
    assert!(!has(r#"name="PHPSESSID"; FileName="a;b""#));
    // `\"` and `\\` unescape; any other backslash is kept (ModSecurity)
    let b = part(r#"name="PHP\SESS\\ID""#);
    assert!(has_form_arg(ct, &b, "PHP\\SESS\\ID"));
    let b = part(r#"name="PHP\"SESS""#);
    assert!(has_form_arg(ct, &b, "PHP\"SESS"));
    // the boundary parameter is parsed the same way
    let b = mp(&[("Content-Disposition: form-data; name=PHPSESSID", "v")],
               "\r\n");
    assert!(has_form_arg(r#"multipart/form-data; x="; boundary=Q"; boundary=XyZ"#,
                         &b, "PHPSESSID"));
}

#[test]
fn folded_part_headers_are_unfolded() {
    let ct = "multipart/form-data; boundary=XyZ";
    let has = |hdrs: &str, nl: &str| {
        has_form_arg(ct, &mp(&[(hdrs, "v")], nl), "PHPSESSID")
    };
    for nl in ["\r\n", "\n"] {
        // the name parameter on a continuation line (SP or HT)
        for fold in [" ", "\t", "  \t "] {
            let h = format!("Content-Disposition: form-data;{nl}{fold}\
                             name=\"PHPSESSID\"");
            assert!(has(&h, nl), "{fold:?} {nl:?}");
        }
        // folded over several lines, other headers around it
        let h = format!("Content-Type: text/plain{nl}Content-Disposition:{nl} \
                         form-data;{nl}\tname=PHPSESSID{nl}X-A: b");
        assert!(has(&h, nl), "{nl:?}");
        // a folded filename makes it a file part (FILES, not ARGS_POST)
        let h = format!("Content-Disposition: form-data; \
                         name=\"PHPSESSID\";{nl} filename=\"a.txt\"");
        assert!(!has(&h, nl), "{nl:?}");
        // the continuation belongs to the header before it, not to a
        // Content-Disposition two lines up
        let h = format!("Content-Disposition: form-data; name=a{nl}\
                         X-B: c{nl} ; name=PHPSESSID");
        assert!(!has(&h, nl), "{nl:?}");
        // a continuation with no header before it is ignored
        let h = format!(" name=PHPSESSID{nl}Content-Disposition: form-data; \
                         name=b");
        assert!(!has(&h, nl), "{nl:?}");
    }
    // a body cut inside a folded header: what is there counts
    let b = b"--XyZ\r\nContent-Disposition: form-data;\r\n name=PHPSESSID";
    assert!(has_form_arg(ct, b, "PHPSESSID"));
    let b = b"--XyZ\r\nContent-Disposition: form-data; name=PHPSESSID\r\n \
              ; filename=x";
    assert!(!has_form_arg(ct, b, "PHPSESSID"));
}

#[test]
fn other_bodies_are_not_parsed() {
    assert!(!has_form_arg("application/json", b"{\"PHPSESSID\":1}",
                          "PHPSESSID"));
    assert!(!has_form_arg("text/plain", b"PHPSESSID=1", "PHPSESSID"));
    // no boundary
    assert!(!has_form_arg("multipart/form-data", b"--x\r\n", "PHPSESSID"));
}

/// cargo test --release --test min_waf_rules -- --ignored --nocapture
#[test]
#[ignore]
fn microbench_pm() {
    let mut page = Vec::new();
    let mut x: u64 = 1;
    while page.len() < 32 * 1024 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        page.extend_from_slice(["lorem ", "ipsum ", "order ", "<b>x</b> ",
                                "price 10.50 "][(x >> 60) as usize % 5]
                               .as_bytes());
    }
    let list: String = (0..27).map(|i| format!("z{i}.zone{i}.lan\n")).collect();
    for (name, l) in [("2 patterns", "alpha.lan\nbeta.lan\n".to_string()),
                      ("27 patterns", list)] {
        let pm = PmSet::from_text(&l).unwrap();
        let n = 20000;
        let t = std::time::Instant::now();
        let mut hits = 0;
        for _ in 0..n {
            hits += pm.first(std::hint::black_box(&page)).is_some() as u32;
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        eprintln!("{name}: {us:.2} us per 32 KiB ({hits} hits)");
    }
}

/// leftmost start wins; at one start the earlier pattern in the list
fn naive_first<'a>(pats: &[String], hay: &'a [u8]) -> Option<&'a [u8]> {
    let low: Vec<u8> = hay.to_ascii_lowercase();
    for s in 0..hay.len() {
        for p in pats {
            let p = p.to_ascii_lowercase();
            if low[s..].starts_with(p.as_bytes()) {
                return Some(&hay[s..s + p.len()]);
            }
        }
    }
    None
}

#[test]
fn pm_first_is_leftmost_first_for_small_and_large_lists() {
    let small = "ab.lan\nb.lan\nlan\nAx\n".to_string();
    let large: String = (0..80).map(|i| format!("k{i}.lan\n")).collect::<String>()
        + "b.lan\nab\n";
    // over the packed searcher's 128-pattern limit: the automaton path
    let huge: String = (0..200).map(|i| format!("k{i}.lan\n")).collect::<String>()
        + "b.lan\nab\n";
    let mut x: u64 = 3;
    for text in [small, large, huge] {
        let pm = PmSet::from_text(&text).unwrap();
        for n in [0usize, 1, 2, 5, 17, 64, 300] {
            for _ in 0..50 {
                let hay: Vec<u8> = (0..n).map(|_| {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    b"abAB.lnLNxk0179"[(x >> 59) as usize % 15]
                }).collect();
                assert_eq!(pm.first(&hay), naive_first(pm.patterns(), &hay),
                           "{}", String::from_utf8_lossy(&hay));
            }
        }
    }
}
