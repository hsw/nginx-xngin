use std::net::Ipv4Addr;

use crate::proto::*;
use crate::proto_tests::{cut_reserved_lists, entry, len_entry, reserved_entry};
use crate::server_tests::notify_payload as payload;
use crate::sink::*;

fn sample() -> NotifyView {
    let p = payload(
        "http-response",
        &[
            ("status", Value::Uint(502)),
            ("delta", Value::Int(-3)),
            ("method", Value::Str("GET".into())),
            ("src-ip", Value::Ipv4(Ipv4Addr::new(10, 1, 2, 3))),
            ("blob", Value::Bin(vec![0, 1, 2])),
            ("tags", Value::StrList(vec!["a".into(), "b".into()])),
            (
                "headers",
                Value::Kvl(vec![
                    ("content-type".into(), Value::Str("text/html".into())),
                    ("set-cookie".into(), Value::Str("a=1".into())),
                    ("set-cookie".into(), Value::Str("b=2".into())),
                ]),
            ),
            (
                "req-headers",
                Value::Kvl(vec![(
                    "host".into(),
                    Value::Str("shop.example.test".into()),
                )]),
            ),
            ("uri", Value::Str("/p?x=1".into())),
        ],
    );
    NotifyView::parse(&p, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY).unwrap()
}

#[test]
fn view_msg_flags_and_scalars() {
    let v = sample();
    assert_eq!(v.msg(), "http-response");
    assert!(v.is_async() && v.has_body() && !v.full_body());
    assert_eq!(v.flags(), FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY);
    assert_eq!(v.get("status").and_then(|x| x.as_u64()), Some(502));
    assert_eq!(v.get("delta").and_then(|x| x.as_i64()), Some(-3));
    assert_eq!(v.get("status").and_then(|x| x.as_i64()), Some(502));
    assert_eq!(v.get_str("method"), Some("GET"));
    assert_eq!(v.get_str("uri"), Some("/p?x=1"));
    assert_eq!(v.get_bytes("blob"), Some(&[0u8, 1, 2][..]));
    assert_eq!(
        v.get("src-ip").map(|x| x.to_value().unwrap()),
        Some(Value::Ipv4(Ipv4Addr::new(10, 1, 2, 3)))
    );
    assert_eq!(
        v.get("tags").map(|x| x.to_value().unwrap()),
        Some(Value::StrList(vec!["a".into(), "b".into()]))
    );
    assert!(v.get("missing").is_none());
    assert!(v.get_str("status").is_none(), "uint is not a string");
}

#[test]
fn view_headers_and_kvl_lookup() {
    let v = sample();
    assert_eq!(v.header("content-type"), Some(&b"text/html"[..]));
    assert_eq!(v.header("Content-Type"), Some(&b"text/html"[..]));
    assert_eq!(v.header("set-cookie"), Some(&b"a=1"[..]), "first value");
    assert_eq!(v.header("host"), None);
    assert_eq!(
        v.kvl_bytes("req-headers", "host"),
        Some(&b"shop.example.test"[..])
    );
    assert_eq!(v.kvl_bytes("nope", "host"), None);
}

#[test]
fn view_repeated_header_values_in_wire_order() {
    let v = sample();
    let all: Vec<&[u8]> = v.header_values("Set-Cookie").collect();
    assert_eq!(all, vec![&b"a=1"[..], b"b=2"]);
    assert_eq!(v.header_values("nope").count(), 0);
    assert_eq!(v.kvl_values("nope", "set-cookie").count(), 0);
}

/// A repeated `headers` field (SPEC §3.2 allows repeated names) is read
/// as one list in wire order, as [`crate::Request`] merges it.
#[test]
fn view_reads_every_repeated_headers_field() {
    let kvl = |pairs: &[(&str, &str)]| {
        Value::Kvl(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), Value::Str(v.to_string())))
                .collect(),
        )
    };
    let p = payload(
        "http-response",
        &[
            ("headers", kvl(&[("set-cookie", "a=1")])),
            ("status", Value::Uint(200)),
            ("headers", kvl(&[("Set-Cookie", "b=2"), ("vary", "accept")])),
        ],
    );
    let v = NotifyView::parse(&p, 0).unwrap();
    let all: Vec<&[u8]> = v.header_values("set-cookie").collect();
    assert_eq!(all, vec![&b"a=1"[..], b"b=2"]);
    assert_eq!(v.header("set-cookie"), Some(&b"a=1"[..]));
    assert_eq!(v.header("vary"), Some(&b"accept"[..]));
    assert_eq!(v.kvl_bytes("headers", "vary"), Some(&b"accept"[..]));
    assert_eq!(v.kvl_values("headers", "vary").count(), 1);
}

/// `headers_truncated` reads the NOTIFY as `Request::headers_truncated`
/// does: the last `headers-truncated` counts, only a `true` BOOL sets it
#[test]
fn view_headers_truncated() {
    let ht = |v: Value| ("headers-truncated", v);
    let cases: [(&[(&str, Value)], bool); 6] = [
        (&[], false),
        (&[ht(Value::Bool(true))], true),
        (&[ht(Value::Bool(true)), ht(Value::Bool(false))], false),
        (&[ht(Value::Bool(false)), ht(Value::Bool(true))], true),
        (&[ht(Value::Int(1))], false),
        (&[ht(Value::Str("true".into()))], false),
    ];
    for (i, (fields, want)) in cases.iter().enumerate() {
        let v = NotifyView::parse(&payload("http-request", fields), 0).unwrap();
        assert_eq!(v.headers_truncated(), *want, "case {i}");
    }
}

#[test]
fn view_kvl_entries_in_wire_order() {
    let v = sample();
    let all: Vec<(&[u8], &[u8])> = v.kvl_entries("headers").collect();
    assert_eq!(
        all,
        vec![
            (&b"content-type"[..], &b"text/html"[..]),
            (b"set-cookie", b"a=1"),
            (b"set-cookie", b"b=2"),
        ]
    );
    let req: Vec<(&[u8], &[u8])> = v.kvl_entries("req-headers").collect();
    assert_eq!(req, vec![(&b"host"[..], &b"shop.example.test"[..])]);
}

/// A repeated KVL field reads as one list; entries that are neither STR
/// nor BIN are skipped; a scalar field of that name is not a KVL.
#[test]
fn view_kvl_entries_merge_repeated_fields_and_skip_other_types() {
    let p = payload(
        "http-response",
        &[
            (
                "headers",
                Value::Kvl(vec![
                    ("a".into(), Value::Str("1".into())),
                    ("n".into(), Value::Uint(7)),
                    (
                        "nested".into(),
                        Value::Kvl(vec![("x".into(), Value::Str("y".into()))]),
                    ),
                ]),
            ),
            ("status", Value::Uint(200)),
            (
                "headers",
                Value::Kvl(vec![
                    ("B".into(), Value::Bin(vec![0xff, 0])),
                    ("list".into(), Value::StrList(vec!["s".into()])),
                    ("a".into(), Value::Str("2".into())),
                ]),
            ),
            (
                "other",
                Value::Kvl(vec![("z".into(), Value::Str("9".into()))]),
            ),
        ],
    );
    let v = NotifyView::parse(&p, 0).unwrap();
    let all: Vec<(&[u8], &[u8])> = v.kvl_entries("headers").collect();
    assert_eq!(
        all,
        vec![(&b"a"[..], &b"1"[..]), (b"B", &[0xff, 0][..]), (b"a", b"2")]
    );
    assert_eq!(v.kvl_entries("status").count(), 0, "not a KVL");
}

#[test]
fn view_kvl_entries_of_an_absent_field_yield_nothing() {
    let v = sample();
    assert_eq!(v.kvl_entries("nope").count(), 0);
    let p = payload("http-response", &[]);
    let empty = NotifyView::parse(&p, 0).unwrap();
    assert_eq!(empty.kvl_entries("headers").count(), 0);
}

#[test]
fn view_owned_values_match_the_owned_codec() {
    use std::net::Ipv6Addr;
    let p = payload(
        "m",
        &[
            ("n", Value::Null),
            ("t", Value::Bool(true)),
            ("f", Value::Bool(false)),
            ("i", Value::Int(-7)),
            ("u", Value::Uint(1 << 40)),
            ("v6", Value::Ipv6(Ipv6Addr::LOCALHOST)),
            ("s", Value::Str("caf\u{e9}".into())),
            ("b", Value::Bin(vec![0xff, 0])),
            ("l", Value::StrList(vec!["b".into(), String::new()])),
            ("kv", Value::Kvl(vec![("a".into(), Value::Uint(1))])),
        ],
    );
    assert!(view_and_owned_accept("all types", &p));
    // a lookup by name gives the same values
    let v = NotifyView::parse(&p, 0).unwrap();
    let (_, kvs) = parse_notify(&p).unwrap();
    for (k, want) in kvs {
        assert_eq!(v.get(&k).map(|x| x.to_value().unwrap()), Some(want), "{k}");
    }
}

#[test]
fn view_keeps_non_utf8_str_as_bytes() {
    // STR "s" = 61 ff (not UTF-8); STRLIST "l" = ["b", fe]. The view
    // accepts them (lookups are on bytes); converting to an owned Value
    // decodes them lossily, exactly like the owned codec does.
    let mut p = payload("m", &[("k", Value::Str("v".into()))]);
    p.extend_from_slice(&[1, b's', 0x09, 2, b'a', 0xff]);
    p.extend_from_slice(&[1, b'l', 0x0c, 2, 1, b'b', 1, 0xfe]);
    let v = NotifyView::parse(&p, 0).unwrap();
    assert_eq!(v.get_str("k"), Some("v"));
    assert_eq!(v.get_str("s"), None, "not UTF-8");
    assert_eq!(v.get("s").and_then(|x| x.as_str()), None);
    assert_eq!(v.get_bytes("s"), Some(&b"a\xff"[..]));
    let s = Value::Str("a\u{FFFD}".into());
    let l = Value::StrList(vec!["b".into(), "\u{FFFD}".into()]);
    assert_eq!(v.get("s").unwrap().to_value().unwrap(), s);
    assert_eq!(v.get("l").unwrap().to_value().unwrap(), l);
    assert_eq!(Reader::new(&[0x09, 2, b'a', 0xff]).value().unwrap(), s);
    let (_, kvs) = parse_notify(&p).unwrap();
    assert_eq!(kvs[1..], [("s".into(), s), ("l".into(), l)]);
}

#[test]
fn view_accepts_what_the_owned_codec_accepts() {
    // a top-level name that is not UTF-8: the owned codec decodes it
    // lossily, so the view must not refuse the NOTIFY; it keeps the
    // name as bytes, and the other fields stay readable
    let mut p = payload("m", &[("k", Value::Str("v".into()))]);
    p.extend_from_slice(&[2, b'n', 0xff, 0x09, 1, b'x']);
    let v = NotifyView::parse(&p, 0).unwrap();
    assert_eq!(v.get_str("k"), Some("v"));
    let names: Vec<&[u8]> = v.fields().map(|(k, _)| k).collect();
    assert_eq!(names, [&b"k"[..], &b"n\xff"[..]]);
    let (_, kvs) = parse_notify(&p).unwrap();
    assert_eq!(kvs[1], ("n\u{FFFD}".into(), Value::Str("x".into())));

    // the msg name stays strict in both: the engine defines it
    let mut p = vec![2, b'm', 0xff];
    p.extend_from_slice(&[1, b'k', 0x00]);
    assert!(NotifyView::parse(&p, 0).is_err());
    assert!(parse_notify(&p).is_err());
}

/// True when both the view and the owned codec accept `p`, false when
/// both refuse it. Panics when only one accepts it, or when the names
/// and values they read differ, wire order included.
pub(crate) fn view_and_owned_accept(name: &str, p: &[u8]) -> bool {
    match (NotifyView::parse(p, 0), parse_notify(p)) {
        (Ok(v), Ok((msg, want))) => {
            assert_eq!(v.msg(), msg, "{name}");
            let owned = |(k, x): (&[u8], ValueRef<'_>)| {
                let k = String::from_utf8_lossy(k).into_owned();
                (k, x.to_value().unwrap())
            };
            let got: Vec<(String, Value)> = v.fields().map(owned).collect();
            assert_eq!(got, want, "{name}");
            true
        }
        (Err(_), Err(_)) => false,
        (v, o) => panic!("{name}: view {v:?}, owned codec {o:?}"),
    }
}

/// Entries of a reserved type (SPEC 2.2) are left out of the view as of
/// the owned codec's list; lookups find what stands around them and
/// never one of them.
#[test]
fn view_skips_reserved_entries() {
    let str = |k: &str, v: &str| entry(k, Value::Str(v.into()));
    let headers = [
        reserved_entry(b"host"),
        str("host", "a"),
        len_entry(b"\xff", 0xff, &[0xff; 200]),
        str("vary", "b"),
        len_entry(b"l", 0x0b, &[reserved_entry(b"x"), str("k", "v")].concat()),
        reserved_entry(b"gone"),
    ]
    .concat();
    let p = [
        payload("http-response", &[]),
        reserved_entry(b""),
        reserved_entry(b"uri"),
        str("uri", "/1"),
        len_entry(b"headers", 0x0b, &headers),
        len_entry(b"empty", 0x0b, &reserved_entry(b"x")),
        entry("status", Value::Uint(200)),
        reserved_entry(b"status"),
        reserved_entry(b"gone"),
    ]
    .concat();
    assert!(view_and_owned_accept("reserved", &p));

    let v = NotifyView::parse(&p, 0).unwrap();
    let names: Vec<&[u8]> = v.fields().map(|(k, _)| k).collect();
    assert_eq!(names, [&b"uri"[..], b"headers", b"empty", b"status"]);
    assert_eq!(v.get_str("uri"), Some("/1"));
    assert_eq!(v.get("status"), Some(ValueRef::Uint(200)));
    assert_eq!(v.get("gone"), None);
    assert_eq!(v.header("host"), Some(&b"a"[..]));
    assert_eq!(v.header("vary"), Some(&b"b"[..]));
    assert_eq!(v.header("gone"), None);
    let hosts: Vec<&[u8]> = v.kvl_values("headers", "host").collect();
    assert_eq!(hosts, [b"a"]);
    let all: Vec<(&[u8], &[u8])> = v.kvl_entries("headers").collect();
    assert_eq!(all, [(&b"host"[..], &b"a"[..]), (b"vary", b"b")]);
    assert_eq!(v.kvl_entries("empty").count(), 0);
}

#[test]
fn view_refuses_cut_reserved_entries() {
    for (name, list) in cut_reserved_lists() {
        let p = [payload("m", &[]), list].concat();
        assert!(!view_and_owned_accept(&name, &p), "{name}: accepted");
    }
}

#[test]
fn view_full_body_flag() {
    let p = payload("http-response", &[("status", Value::Uint(206))]);
    let f = FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY | FL_NOTIFY_FULL_BODY;
    let v = NotifyView::parse(&p, f).unwrap();
    assert!(v.is_async() && v.has_body() && v.full_body());
    assert_eq!(v.flags(), f);
    // a bit no SDK knows yet is kept, not rejected
    let v = NotifyView::parse(&p, FL_NOTIFY_ASYNC | 1 << 15).unwrap();
    assert!(!v.full_body() && v.flags() & 1 << 15 != 0);
}

#[test]
fn view_owns_its_bytes_and_a_clone_owns_a_copy() {
    let p = payload("m", &[("k", Value::Str("v".into()))]);
    let v = NotifyView::parse(&p, 0).unwrap();
    drop(p);
    let w = v.clone();
    assert_eq!(w.get_str("k"), Some("v"));
    assert!(!w.is_async() && !w.has_body() && !w.full_body());
    assert_eq!(w.payload(), v.payload());
    // a clone never shares the buffer it came from (in the server: the
    // connection's read buffer)
    assert_ne!(w.payload().as_ptr(), v.payload().as_ptr());
}

#[test]
fn view_rejects_malformed_payloads() {
    let good = payload("m", &[("k", Value::Str("value".into()))]);
    // (a cut right after the msg name is a valid KV-less NOTIFY)
    for cut in (1..good.len()).filter(|&c| c != 2) {
        assert!(NotifyView::parse(&good[..cut], 0).is_err(), "cut {cut}");
    }
    assert!(NotifyView::parse(&[], 0).is_err());
    let mut bad = payload("m", &[]);
    bad.extend_from_slice(&[1, b'k', 0x7f]); // no byte-len
    assert!(NotifyView::parse(&bad, 0).is_err());
    let mut bad = payload("m", &[]);
    bad.extend_from_slice(&[1, b'k', 0x0b, 3, 1, b'x']); // kvl inner cut
    assert!(NotifyView::parse(&bad, 0).is_err());
}

#[test]
fn view_caps_kvl_nesting_like_the_owned_codec() {
    // 32 levels pass both; at 33 both refuse the NOTIFY, top-level or
    // in a field after others
    for (levels, ok) in [(MAX_KVL_DEPTH, true), (MAX_KVL_DEPTH + 1, false)] {
        let p = payload(
            "http-response",
            &[
                ("uri", Value::Str("/".into())),
                ("deep", crate::proto_tests::nested_kvl(levels)),
            ],
        );
        let view = NotifyView::parse(&p, 0);
        let owned = parse_notify(&p);
        assert_eq!(view.is_ok(), ok, "{levels} levels");
        assert_eq!(owned.is_ok(), ok, "{levels} levels");
        if let (Err(v), Err(o)) = (view, owned) {
            assert_eq!(v.0, o.0);
            assert!(v.0.contains("deep"), "{v}");
        }
    }
}

#[test]
fn to_value_decodes_like_the_owned_codec() {
    // a KVL whose key is not UTF-8: the view keeps it (lookups are on
    // bytes), the owned conversion decodes it lossily like Reader::value
    let mut p = payload("m", &[]);
    p.extend_from_slice(&[1, b'k', 0x0b, 3, 1, 0xff, 0x00]);
    let v = NotifyView::parse(&p, 0).unwrap();
    let k = v.get("k").unwrap();
    assert!(matches!(k, ValueRef::Kvl(_)));
    let want = Value::Kvl(vec![("\u{FFFD}".into(), Value::Null)]);
    assert_eq!(k.to_value().unwrap(), want);
    assert_eq!(Reader::new(&p[4..]).value().unwrap(), want);
    assert_eq!(parse_notify(&p).unwrap().1, [("k".into(), want)]);
}

#[test]
fn value_ref_decodes_both_uint_tags() {
    // UINT32 (0x05) and UINT64 (0x06) size fields read alike
    for (tag, v) in [(0x05u8, 1234u64), (0x06, 5 << 30)] {
        let mut b = vec![tag];
        enc_varint(&mut b, v);
        let mut r = Reader::new(&b);
        assert_eq!(r.value_ref().unwrap(), ValueRef::Uint(v));
        assert!(r.eof());
    }
}

#[test]
fn value_ref_integer_conversions_stop_at_the_bounds() {
    assert_eq!(ValueRef::Int(0).as_u64(), Some(0));
    assert_eq!(ValueRef::Int(-1).as_u64(), None, "negative INT");
    assert_eq!(ValueRef::Uint(u64::MAX).as_u64(), Some(u64::MAX));
    assert_eq!(ValueRef::Uint(i64::MAX as u64).as_i64(), Some(i64::MAX));
    assert_eq!(
        ValueRef::Uint(i64::MAX as u64 + 1).as_i64(),
        None,
        "past i64"
    );
    assert_eq!(ValueRef::Int(i64::MIN).as_i64(), Some(i64::MIN));
    assert_eq!(ValueRef::Str(b"1").as_u64(), None);
    assert_eq!(ValueRef::Bool(true).as_i64(), None);
}
