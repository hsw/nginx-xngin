use super::*;

#[test]
fn varint_roundtrip() {
    for v in [0u64, 1, 127, 128, 300, 16384, 1 << 32, u64::MAX] {
        let mut b = Vec::new();
        enc_varint(&mut b, v);
        let mut r = Reader::new(&b);
        assert_eq!(r.varint().unwrap(), v);
        assert!(r.eof());
    }
}

#[test]
fn svarint_roundtrip() {
    for v in [0i64, 1, -1, 42, -300, 1 << 40, -(1 << 40), i64::MIN + 1] {
        let mut b = Vec::new();
        enc_svarint(&mut b, v);
        let mut r = Reader::new(&b);
        assert_eq!(r.svarint().unwrap(), v);
    }
}

#[test]
fn value_roundtrip() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let cases = vec![
        Value::Null,
        Value::Bool(true),
        Value::Bool(false),
        Value::Int(-42),
        Value::Uint(300),
        Value::Ipv4(Ipv4Addr::new(10, 0, 0, 7)),
        Value::Ipv6(Ipv6Addr::LOCALHOST),
        Value::Str("hello".into()),
        Value::Bin(vec![1, 2, 3]),
        Value::StrList(vec!["a".into(), "b".into()]),
        Value::Kvl(vec![("k".into(), Value::Str("v".into())),
                        ("n".into(), Value::Int(7))]),
    ];
    for c in cases {
        let mut b = Vec::new();
        enc_value(&mut b, &c);
        let mut r = Reader::new(&b);
        let got = r.value().unwrap();
        assert_eq!(got, c);
    }
}

#[test]
fn frame_roundtrip() {
    let mut p = Vec::new();
    enc_kv(&mut p, "action", &Value::Str("allow".into()));
    enc_kv(&mut p, "score", &Value::Int(7));
    let f = Frame::new(FT_VERDICT, FL_FIN, 41, 2, p);
    let wire = f.marshal();

    let mut buf = wire.clone();
    let frames = feed(&mut buf).unwrap();
    assert_eq!(frames.len(), 1);
    assert!(buf.is_empty());
    let g = &frames[0];
    assert_eq!((g.typ, g.sid, g.fid), (FT_VERDICT, 41, 2));
    let kvs = g.kvs().unwrap();
    assert_eq!(kvs[0], ("action".into(), Value::Str("allow".into())));
    assert_eq!(kvs[1], ("score".into(), Value::Int(7)));
}

#[test]
fn partial_frames() {
    let f = Frame::new(FT_PING, 0, 1, 0, b"ab".to_vec()).marshal();
    for cut in 1..f.len() {
        let mut buf = f[..cut].to_vec();
        let frames = feed(&mut buf).unwrap();
        assert!(frames.is_empty(), "cut {cut}");
        assert_eq!(buf.len(), cut);
    }
}

#[test]
fn uint_tags_decode_alike() {
    // UINT32 (0x05) and UINT64 (0x06) both decode to Value::Uint
    for (tag, v) in [(0x05u8, 1234u64), (0x06, 1234), (0x06, 5 << 30)] {
        let mut b = Vec::new();
        enc_varint(&mut b, 8);
        b.extend_from_slice(b"body-len");
        b.push(tag);
        enc_varint(&mut b, v);
        let mut r = Reader::new(&b);
        let (name, got) = r.kv().unwrap();
        assert_eq!(name, "body-len");
        assert_eq!(got, Value::Uint(v), "tag {tag:#x}");
        assert!(r.eof());
    }
}

#[test]
fn notify_parse() {
    let mut p = Vec::new();
    enc_varint(&mut p, 12);
    p.extend_from_slice(b"http-request");
    enc_kv(&mut p, "method", &Value::Str("GET".into()));
    enc_kv(&mut p, "headers",
           &Value::Kvl(vec![("host".into(), Value::Str("x".into()))]));
    let f = Frame::new(FT_NOTIFY, 0, 1, 0, p);
    let (msg, kvs) = f.notify().unwrap();
    assert_eq!(msg, "http-request");
    assert_eq!(kvs[0].0, "method");
}

#[test]
fn strlist_huge_count_is_err_not_abort() {
    // STRLIST with count 2^60 and no elements
    let wire = [0x0c, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10];
    let mut r = Reader::new(&wire);
    assert!(r.value().is_err());
}

#[test]
fn strlist_count_exceeding_elements_is_err() {
    let mut wire = Vec::new();
    enc_value(&mut wire, &Value::StrList(vec!["a".into(), "b".into()]));
    wire[1] = 3; // claim 3 elements, only 2 present
    assert!(Reader::new(&wire).value().is_err());
}

/// Replace the last byte of the one occurrence of `ascii` in `wire`
/// with 0xE9, a Latin-1 'é' that is not valid UTF-8 on its own.
fn break_utf8(wire: &mut [u8], ascii: &[u8]) {
    let at = wire
        .windows(ascii.len())
        .position(|w| w == ascii)
        .expect("placeholder not in wire");
    wire[at + ascii.len() - 1] = 0xe9;
}

#[test]
fn str_invalid_utf8_decodes_lossily() {
    let mut wire = Vec::new();
    enc_value(&mut wire, &Value::Str("cafX".into()));
    break_utf8(&mut wire, b"cafX");
    assert_eq!(
        Reader::new(&wire).value().unwrap(),
        Value::Str("caf\u{FFFD}".into())
    );
}

#[test]
fn strlist_invalid_utf8_decodes_lossily() {
    let mut wire = Vec::new();
    enc_value(&mut wire, &Value::StrList(vec!["ok".into(), "cafX".into()]));
    break_utf8(&mut wire, b"cafX");
    assert_eq!(
        Reader::new(&wire).value().unwrap(),
        Value::StrList(vec!["ok".into(), "caf\u{FFFD}".into()])
    );
}

#[test]
fn kv_name_invalid_utf8_decodes_lossily() {
    // a header name is client bytes too (ignore_invalid_headers off)
    let mut wire = Vec::new();
    enc_value(
        &mut wire,
        &Value::Kvl(vec![("x-cafX".into(), Value::Str("v".into()))]),
    );
    break_utf8(&mut wire, b"x-cafX");
    assert_eq!(
        Reader::new(&wire).value().unwrap(),
        Value::Kvl(vec![("x-caf\u{FFFD}".into(), Value::Str("v".into()))])
    );
}

#[test]
fn feed_rejects_oversized_frame() {
    // header alone declaring DEFAULT_MAX_FRAME + 1 must fail immediately
    let mut buf = Vec::new();
    enc_varint(&mut buf, DEFAULT_MAX_FRAME as u64 + 1);
    assert!(feed(&mut buf).is_err());

    let mut buf = Vec::new();
    enc_varint(&mut buf, u64::MAX);
    assert!(feed(&mut buf).is_err());

    let f = Frame::new(FT_PING, 0, 1, 0, vec![0u8; 100]).marshal();
    let mut buf = f.clone();
    assert!(feed_max(&mut buf, 50).is_err());
    let mut buf = f;
    assert_eq!(feed_max(&mut buf, 200).unwrap().len(), 1);
}

#[test]
fn feed_accepts_max_sized_frame() {
    let body_len = DEFAULT_MAX_FRAME as usize;
    // type(1) + flags(4) + sid(1) + fid(1) + payload
    let f = Frame::new(FT_PING, 0, 1, 0, vec![0u8; body_len - 7]).marshal();
    let mut buf = f;
    assert_eq!(feed(&mut buf).unwrap().len(), 1);
    assert!(buf.is_empty());
}

const KVL_DEPTH: usize = MAX_KVL_DEPTH;

/// A KVL `levels` deep, innermost holding one STR.
pub(crate) fn nested_kvl(levels: usize) -> Value {
    let mut v = Value::Kvl(vec![("k".into(), Value::Str("v".into()))]);
    for _ in 1..levels {
        v = Value::Kvl(vec![("k".into(), v)]);
    }
    v
}

fn nested_notify(levels: usize) -> Vec<u8> {
    let mut p = Vec::new();
    enc_varint(&mut p, 12);
    p.extend_from_slice(b"http-request");
    enc_kv(&mut p, "headers", &nested_kvl(levels));
    p
}

fn too_deep<T: std::fmt::Debug>(r: Result<T, ProtoError>) -> bool {
    matches!(r, Err(ProtoError(m)) if m.contains("deep"))
}

#[test]
fn kvl_depth_cap_value() {
    let mut b = Vec::new();
    enc_value(&mut b, &nested_kvl(KVL_DEPTH));
    assert_eq!(Reader::new(&b).value().unwrap(), nested_kvl(KVL_DEPTH));

    let mut b = Vec::new();
    enc_value(&mut b, &nested_kvl(KVL_DEPTH + 1));
    assert!(too_deep(Reader::new(&b).value()));
    // a borrowed KVL converts under the same cap
    let v = Reader::new(&b).value_ref().unwrap();
    assert!(too_deep(v.to_value()));

    let mut b = Vec::new();
    enc_value(&mut b, &nested_kvl(KVL_DEPTH));
    let v = Reader::new(&b).value_ref().unwrap();
    assert_eq!(v.to_value().unwrap(), nested_kvl(KVL_DEPTH));
}

#[test]
fn kvl_depth_cap_payload() {
    assert!(parse_notify(&nested_notify(KVL_DEPTH)).is_ok());
    assert!(too_deep(parse_notify(&nested_notify(KVL_DEPTH + 1))));

    for (levels, ok) in [(KVL_DEPTH, true), (KVL_DEPTH + 1, false)] {
        let mut p = Vec::new();
        enc_kv(&mut p, "action", &Value::Str("allow".into()));
        enc_kv(&mut p, "vars", &nested_kvl(levels));
        let kvs = Frame::new(FT_VERDICT, FL_FIN, 1, 0, p).kvs();
        assert_eq!(kvs.is_ok(), ok, "{levels} levels");
        if !ok {
            assert!(too_deep(kvs));
        }
    }
}

/// Stack guard: a NOTIFY nested exactly to the cap decodes on a small
/// (2 MiB) thread even in a debug build, owned and as a tap's borrowed
/// NotifyView.
#[test]
fn kvl_depth_cap_fits_small_stack() {
    let payload = nested_notify(KVL_DEPTH);
    let t = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let view = crate::sink::NotifyView::parse(&payload, 0).map(|_| ());
            (parse_notify(&payload).map(|_| ()), view)
        })
        .unwrap();
    let (owned, view) = t.join().unwrap();
    assert!(owned.is_ok());
    assert!(view.is_ok());
}

#[test]
fn verdict_encoding_matches_the_generic_codec() {
    use crate::server::Verdict;
    let mut generic = Vec::new();
    enc_kv(&mut generic, "action", &Value::Str("allow".into()));
    assert_eq!(Verdict::allow().marshal(), generic);
    assert_eq!(ALLOW_PAYLOAD, &generic[..]);

    for sid in [1u64, 127, 128, 300_001] {
        let want = {
            // reference two-pass marshal
            let mut body = vec![FT_VERDICT];
            body.extend_from_slice(&FL_FIN.to_be_bytes());
            enc_varint(&mut body, sid);
            enc_varint(&mut body, 0);
            body.extend_from_slice(&generic);
            let mut out = Vec::new();
            enc_varint(&mut out, body.len() as u64);
            out.extend_from_slice(&body);
            out
        };
        let mut out = vec![0xee];
        push_allow_verdict(&mut out, sid);
        assert_eq!(&out[1..], &want[..], "sid {sid}");
        let mut out = vec![0xee];
        encode_frame_into(&mut out, FT_VERDICT, FL_FIN, sid, 0, &generic);
        assert_eq!(&out[1..], &want[..], "sid {sid}");
        assert_eq!(
            Frame::new(FT_VERDICT, FL_FIN, sid, 0, generic.clone()).marshal(),
            want
        );
    }
    let d = Verdict::deny(403, "x").marshal();
    assert_eq!(
        Reader::new(&d).kv_list().unwrap()[0].1,
        Value::Str("deny".into())
    );
}

// A NOTIFY that is all nested KVLs, decoded on a thread with a
// tokio-worker-sized stack: neither the owned decoder nor the
// validation of a tap's NotifyView may overflow it. In release the
// payload fills a default-size frame; a debug build spends more stack
// per level, so it checks a shallower nesting. Either way it is past
// MAX_KVL_DEPTH, so both refuse it.
#[test]
fn notify_nested_kvl_fits_worker_stack() {
    let fits = |p: &[u8]| {
        let f = Frame::new(FT_NOTIFY, 0, 1, 1, p.to_vec()).marshal();
        matches!(next_frame(&f, DEFAULT_MAX_FRAME), Ok(Some(_)))
    };
    let max_depth = if cfg!(debug_assertions) {
        512
    } else {
        usize::MAX
    };
    let mut body: Vec<u8> = Vec::new();
    let mut depth = 0;
    while depth < max_depth {
        let mut next = vec![0, 0x0b];
        enc_varint(&mut next, body.len() as u64);
        next.extend_from_slice(&body);
        let mut payload = vec![1, b'n'];
        payload.extend_from_slice(&next);
        if !fits(&payload) {
            break;
        }
        body = next;
        depth += 1;
    }
    let mut payload = vec![1, b'n'];
    payload.extend_from_slice(&body);
    assert!(fits(&payload));
    let r = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            // the borrowed view a tap's sink is offered validates it too
            let view = crate::sink::NotifyView::parse(&payload, 0).map(|v| v.fields().count());
            (parse_notify(&payload).map(|(m, kv)| (m, kv.len())), view)
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(too_deep(r.0));
    assert!(too_deep(r.1));
}
