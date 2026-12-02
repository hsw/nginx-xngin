use std::net::Ipv4Addr;

use crate::proto::*;
use crate::sink::*;

fn payload(msg: &str, kvs: &[(&str, Value)]) -> Vec<u8> {
    let mut p = Vec::new();
    enc_varint(&mut p, msg.len() as u64);
    p.extend_from_slice(msg.as_bytes());
    for (k, v) in kvs {
        enc_kv(&mut p, k, v);
    }
    p
}

fn sample() -> NotifyView {
    let p = payload("http-response", &[
        ("status", Value::Uint(502)),
        ("delta", Value::Int(-3)),
        ("method", Value::Str("GET".into())),
        ("src-ip", Value::Ipv4(Ipv4Addr::new(10, 1, 2, 3))),
        ("blob", Value::Bin(vec![0, 1, 2])),
        ("tags", Value::StrList(vec!["a".into(), "b".into()])),
        ("headers", Value::Kvl(vec![
            ("content-type".into(), Value::Str("text/html".into())),
            ("set-cookie".into(), Value::Str("a=1".into())),
            ("set-cookie".into(), Value::Str("b=2".into())),
        ])),
        ("req-headers", Value::Kvl(vec![
            ("host".into(), Value::Str("shop.example.test".into())),
        ])),
        ("uri", Value::Str("/p?x=1".into())),
    ]);
    NotifyView::parse(&p, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY).unwrap()
}

#[test]
fn view_msg_flags_and_scalars() {
    let v = sample();
    assert_eq!(v.msg(), "http-response");
    assert!(v.is_async() && v.has_body());
    assert_eq!(v.get("status").and_then(|x| x.as_u64()), Some(502));
    assert_eq!(v.get("delta").and_then(|x| x.as_i64()), Some(-3));
    assert_eq!(v.get("status").and_then(|x| x.as_i64()), Some(502));
    assert_eq!(v.get_str("method"), Some("GET"));
    assert_eq!(v.get_str("uri"), Some("/p?x=1"));
    assert_eq!(v.get_bytes("blob"), Some(&[0u8, 1, 2][..]));
    assert_eq!(v.get("src-ip").map(|x| x.to_value().unwrap()),
               Some(Value::Ipv4(Ipv4Addr::new(10, 1, 2, 3))));
    assert_eq!(v.get("tags").map(|x| x.to_value().unwrap()),
               Some(Value::StrList(vec!["a".into(), "b".into()])));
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
    assert_eq!(v.kvl_bytes("req-headers", "host"),
               Some(&b"shop.example.test"[..]));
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

#[test]
fn view_non_utf8_str_and_owned_values() {
    use std::net::Ipv6Addr;
    let mut p = payload("m", &[
        ("n", Value::Null),
        ("t", Value::Bool(true)),
        ("f", Value::Bool(false)),
        ("v6", Value::Ipv6(Ipv6Addr::LOCALHOST)),
        ("kv", Value::Kvl(vec![("a".into(), Value::Uint(1))])),
    ]);
    // STR "s" = 61 ff (not UTF-8); STRLIST "l" = ["b", fe]
    p.extend_from_slice(&[1, b's', 0x09, 2, b'a', 0xff]);
    p.extend_from_slice(&[1, b'l', 0x0c, 2, 1, b'b', 1, 0xfe]);
    let v = NotifyView::parse(&p, 0).unwrap();
    assert_eq!(v.get_str("s"), None, "not UTF-8");
    assert_eq!(v.get("s").and_then(|x| x.as_str()), None);
    assert_eq!(v.get_bytes("s"), Some(&b"a\xff"[..]));
    assert_eq!(v.get("s").map(|x| x.to_value().unwrap()),
               Some(Value::Str("a\u{fffd}".into())));
    assert_eq!(v.get("l").map(|x| x.to_value().unwrap()),
               Some(Value::StrList(vec!["b".into(), "\u{fffd}".into()])));
    assert_eq!(v.get("n").map(|x| x.to_value().unwrap()), Some(Value::Null));
    assert_eq!(v.get("t").map(|x| x.to_value().unwrap()),
               Some(Value::Bool(true)));
    assert_eq!(v.get("f").map(|x| x.to_value().unwrap()),
               Some(Value::Bool(false)));
    assert_eq!(v.get("v6").map(|x| x.to_value().unwrap()),
               Some(Value::Ipv6(Ipv6Addr::LOCALHOST)));
    assert_eq!(v.get("kv").map(|x| x.to_value().unwrap()),
               Some(Value::Kvl(vec![("a".into(), Value::Uint(1))])));
    // the owned codec agrees, value for value
    let (_, kvs) = parse_notify(&p).unwrap();
    for (k, want) in kvs {
        assert_eq!(v.get(&k).map(|x| x.to_value().unwrap()), Some(want), "{k}");
    }
}

#[test]
fn view_owns_its_bytes_and_clones_cheaply() {
    let p = payload("m", &[("k", Value::Str("v".into()))]);
    let v = NotifyView::parse(&p, 0).unwrap();
    drop(p);
    let w = v.clone();
    assert_eq!(w.get_str("k"), Some("v"));
    assert!(!w.is_async() && !w.has_body());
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
    bad.extend_from_slice(&[1, b'k', 0x7f]); // unknown value type
    assert!(NotifyView::parse(&bad, 0).is_err());
    let mut bad = payload("m", &[]);
    bad.extend_from_slice(&[1, b'k', 0x0b, 3, 1, b'x']); // kvl inner cut
    assert!(NotifyView::parse(&bad, 0).is_err());
}

#[test]
fn to_value_fails_like_the_owned_codec() {
    // a KVL whose key is not UTF-8: the view keeps it (lookups are on
    // bytes), the owned conversion fails exactly like Reader::value
    let mut p = payload("m", &[]);
    p.extend_from_slice(&[1, b'k', 0x0b, 3, 1, 0xff, 0x00]);
    let v = NotifyView::parse(&p, 0).unwrap();
    let k = v.get("k").unwrap();
    assert!(matches!(k, ValueRef::Kvl(_)));
    assert!(k.to_value().is_err());
    assert!(Reader::new(&p[3..]).value().is_err());
    assert!(parse_notify(&p).is_err());
}
