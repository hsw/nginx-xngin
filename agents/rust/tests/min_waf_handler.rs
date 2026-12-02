//! min_waf handler: NOTIFY fields -> rule hits -> JSON event lines.

#[allow(dead_code)]
#[path = "../examples/min_waf/decode.rs"]
mod decode;
#[allow(dead_code)]
#[path = "../examples/min_waf/rules.rs"]
mod rules;
#[allow(dead_code)]
#[path = "../examples/min_waf/waf.rs"]
mod waf;
#[allow(dead_code)]
mod common;

use std::io::Write;
use std::sync::mpsc::sync_channel;

use xngin_rs::{AgentHandler, Request, Value};

use common::gz;
use waf::MinWaf;

fn waf(cap: usize) -> (MinWaf, std::sync::mpsc::Receiver<String>) {
    waf_dec(cap, 64 * 1024)
}

/// `max_decoded`: --max-decoded
fn waf_dec(cap: usize, max_decoded: usize)
    -> (MinWaf, std::sync::mpsc::Receiver<String>)
{
    let (tx, rx) = sync_channel(cap);
    let pm = rules::PmSet::from_text("alpha.lan\nbeta.lan\n").unwrap();
    (MinWaf::new(pm, max_decoded, waf::TAP_MAX, "PHPSESSID".into(), tx), rx)
}

fn response(ct: &str, ce: Option<&str>, body: Vec<u8>, trunc: bool)
    -> Request
{
    let mut r = Request { msg: "http-response".into(), body,
                          async_mode: true, body_truncated: trunc,
                          ..Default::default() };
    r.fields.insert("uri".into(), Value::Str("/p?x=1".into()));
    r.fields.insert("method".into(), Value::Str("GET".into()));
    r.fields.insert("status".into(), Value::Uint(500));
    r.fields.insert("req-headers".into(), Value::Kvl(vec![
        ("host".into(), Value::Str("shop.example".into()))]));
    r.headers.insert("content-type".into(), vec![ct.into()]);
    if let Some(e) = ce {
        r.headers.insert("content-encoding".into(), vec![e.into()]);
    }
    r
}

fn request(ct: &str, body: &[u8]) -> Request {
    let mut r = Request { msg: "http-request".into(), body: body.to_vec(),
                          async_mode: true, ..Default::default() };
    r.fields.insert("uri".into(), Value::Str("/upload".into()));
    r.fields.insert("method".into(), Value::Str("POST".into()));
    r.fields.insert("host".into(), Value::Str("shop.example".into()));
    r.headers.insert("content-type".into(), vec![ct.into()]);
    r
}

fn json(line: &str) -> serde_json::Value {
    serde_json::from_str(line).unwrap()
}

#[tokio::test]
async fn r1_hit_on_identity_and_compressed_bodies() {
    let (w, rx) = waf(16);
    let page = b"<pre>PDOException: SQLSTATE[HY000] host db1.Alpha.lan</pre>";
    let gz = {
        let mut e = flate2::write::GzEncoder::new(Vec::new(),
                                                  flate2::Compression::fast());
        e.write_all(page).unwrap();
        e.finish().unwrap()
    };
    let zs = zstd::encode_all(&page[..], 3).unwrap();
    for (ce, body) in [(None, page.to_vec()), (Some("gzip"), gz),
                       (Some("zstd"), zs)] {
        let v = w.handle(&response("text/html", ce, body, false)).await;
        assert_eq!(v.action, "allow");
        let e = json(&rx.try_recv().expect("event"));
        assert_eq!(e["rule"], 951101);
        assert_eq!(e["matched"], "Alpha.lan");
        assert_eq!(e["host"], "shop.example");
        assert_eq!(e["uri"], "/p?x=1");
        assert_eq!(e["status"], 500);
        assert_eq!(e["encoding"], ce.unwrap_or(""));
    }
    assert!(rx.try_recv().is_err());
}

fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 7;
    (0..n).map(|_| {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        b"qwertyuiop <>/"[(x >> 59) as usize % 14]
    }).collect()
}

#[tokio::test]
async fn r1_hit_on_br_and_deflate_bodies() {
    let (w, rx) = waf(16);
    let page = b"<pre>host db1.Alpha.lan</pre>";
    let br = {
        let mut out = Vec::new();
        {
            let mut c = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            c.write_all(page).unwrap();
        }
        out
    };
    let zl = {
        let mut e = flate2::write::ZlibEncoder::new(
            Vec::new(), flate2::Compression::new(6));
        e.write_all(page).unwrap();
        e.finish().unwrap()
    };
    for (ce, body) in [("br", br), ("deflate", zl)] {
        w.handle(&response("text/html", Some(ce), body, false)).await;
        let e = json(&rx.try_recv().expect("event"));
        assert_eq!(e["matched"], "Alpha.lan", "{ce}");
        assert_eq!(e["encoding"], ce);
    }
}

#[tokio::test]
async fn r1_decode_error_and_partial_counted() {
    let (w, rx) = waf(16);
    w.handle(&response("text/html", Some("gzip"), b"not gzip".to_vec(),
                       false)).await;
    // a cut stream: what decoded is still scanned
    let mut page = b"<p>beta.lan</p>".to_vec();
    page.extend(noise(200_000));
    let data = gz(&page);
    w.handle(&response("text/html", Some("gzip"), data[..data.len() / 2]
                       .to_vec(), true)).await;
    assert_eq!(json(&rx.try_recv().expect("event"))["matched"], "beta.lan");
    let c = w.counters();
    assert_eq!((c.decode_error, c.decode_partial, c.hits_r1), (1, 0, 1),
               "a hit stops decoding: the cut is never reached");
    // cut before the 64 KiB decoded cap: Partial
    let data = gz(&noise(60_000));
    w.handle(&response("text/html", Some("gzip"), data[..data.len() / 2]
                       .to_vec(), true)).await;
    assert_eq!(w.counters().decode_partial, 1);
}

#[tokio::test]
async fn r1_held_body_already_inflated_is_not_decoded_again() {
    // hold mode (`xngin_response on`): the engine inflates, keeps
    // Content-Encoding as on the wire and names it in `decompressed`
    let (w, rx) = waf(16);
    let mut r = response("text/html", Some("gzip"),
                         b"<p>db1.alpha.lan</p>".to_vec(), false);
    r.fields.insert("decompressed".into(), Value::Str("gzip".into()));
    w.handle(&r).await;
    let e = json(&rx.try_recv().expect("event"));
    assert_eq!(e["matched"], "alpha.lan");
    assert_eq!(e["encoding"], "gzip");
    assert_eq!(w.counters().decode_error, 0);
}

#[tokio::test]
async fn r1_whole_body_scans_up_to_max_decoded() {
    // the whole-buffer path (hold mode, or a held tap) honours
    // --max-decoded as the sink does: a hit at ~600 KiB decoded is found
    // at 1 MiB, past the cap at 64 KiB; gzip-coded or already inflated
    let mut p: Vec<u8> = (0..30_000)
        .flat_map(|i| format!("<p>row {i} host-{i}.example</p>\n").into_bytes())
        .collect();
    p.splice(600_000..600_000, b"db1.Beta.lan".iter().copied());
    for held in [false, true] {
        for (dec, hit) in [(64 * 1024, false), (1 << 20, true)] {
            let (w, rx) = waf_dec(16, dec);
            let r = if held {
                let mut r = response("text/html", Some("gzip"), p.clone(),
                                     false);
                r.fields.insert("decompressed".into(),
                                Value::Str("gzip".into()));
                r
            } else {
                response("text/html", Some("gzip"), gz(&p), false)
            };
            w.handle(&r).await;
            let got = rx.try_recv().ok().map(|l| json(&l));
            assert_eq!(got.is_some(), hit, "held {held} dec {dec}");
            if let Some(e) = got {
                assert_eq!(e["matched"], "Beta.lan");
            }
            let c = w.counters();
            assert_eq!((c.decode_partial, c.decode_error), (0, 0));
        }
    }
}

#[tokio::test]
async fn r1_more_than_one_coding_is_unsupported() {
    // one coding at most: stacked (one list or repeated header lines)
    // is neither decoded nor scanned, even with a plain-text hit
    let page = b"<p>db1.alpha.lan</p>".to_vec();
    let many = vec!["gzip".to_string(); 200];
    let cases: [Vec<String>; 4] = [vec!["gzip, br".into()],
                                   vec!["br, gzip".into()],
                                   vec!["gzip".into(), "zstd".into()],
                                   many];
    for ces in cases {
        let (w, rx) = waf(16);
        let mut r = response("text/html", None, page.clone(), false);
        r.headers.insert("content-encoding".into(), ces);
        w.handle(&r).await;
        assert!(rx.try_recv().is_err());
        let c = w.counters();
        assert_eq!((c.unsupported, c.responses, c.hits_r1), (1, 1, 0));
    }
}

#[tokio::test]
async fn r1_no_hit_and_truncated_flag() {
    let (w, rx) = waf(16);
    w.handle(&response("text/html", None, b"<p>clean</p>".to_vec(), false))
        .await;
    assert!(rx.try_recv().is_err());
    w.handle(&response("application/json", None,
                       b"{\"h\":\"beta.lan\"}".to_vec(), true)).await;
    let e = json(&rx.try_recv().unwrap());
    assert_eq!(e["truncated"], true);
    assert_eq!(e["matched"], "beta.lan");
    assert_eq!(w.counters().responses, 2);
}

#[tokio::test]
async fn r1_unsupported_encoding_counted() {
    let (w, rx) = waf(16);
    w.handle(&response("text/html", Some("compress"), b"xx".to_vec(), false))
        .await;
    assert!(rx.try_recv().is_err());
    assert_eq!(w.counters().unsupported, 1);
}

#[tokio::test]
async fn r2_form_hits_and_json_ignored() {
    let (w, rx) = waf(16);
    w.handle(&request("application/x-www-form-urlencoded",
                      b"a=1&PHPSESSID=abc")).await;
    let e = json(&rx.try_recv().unwrap());
    assert_eq!(e["rule"], 1009100);
    assert_eq!(e["matched"], "PHPSESSID");
    assert_eq!(e["method"], "POST");
    assert_eq!(e["host"], "shop.example");
    w.handle(&request("application/json", b"{\"PHPSESSID\":1}")).await;
    w.handle(&request("multipart/form-data; boundary=b",
                      b"--b\r\nContent-Disposition: form-data; \
                        name=\"other\"\r\n\r\nx\r\n--b--\r\n")).await;
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn full_event_queue_drops_and_counts() {
    let (w, _rx) = waf(1);
    for _ in 0..3 {
        w.handle(&request("application/x-www-form-urlencoded",
                          b"PHPSESSID=1")).await;
    }
    let c = w.counters();
    assert_eq!(c.hits_r2, 3);
    assert_eq!(c.events_dropped, 2);
}

/// cargo test --release --test min_waf_handler -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn microbench_scan_cost() {
    let (w, _rx) = waf(1);
    let mut page = Vec::new();
    let mut x: u64 = 1;
    while page.len() < 32 * 1024 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        page.extend_from_slice(["lorem ", "ipsum ", "order ", "<b>x</b> ",
                                "price 10.50 "][(x >> 60) as usize % 5]
                               .as_bytes());
    }
    let gz = {
        let mut e = flate2::write::GzEncoder::new(Vec::new(),
                                                  flate2::Compression::new(6));
        e.write_all(&page).unwrap();
        e.finish().unwrap()
    };
    let zs = zstd::encode_all(&page[..], 3).unwrap();
    for (name, ce, body) in [("identity", None, page.clone()),
                             ("gzip", Some("gzip"), gz),
                             ("zstd", Some("zstd"), zs)] {
        let req = response("text/html", ce, body, false);
        let n = 5000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            w.handle(&req).await;
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        eprintln!("{name:9} 32 KiB page: {us:.1} us/response");
    }
}

#[tokio::test]
async fn r1_host_from_req_headers_is_case_insensitive() {
    // like the sink path's kvl_bytes lookup
    let (w, rx) = waf(16);
    let mut r = response("text/html", None, b"db1.alpha.lan".to_vec(), false);
    r.fields.insert("req-headers".into(), Value::Kvl(vec![
        ("Host".into(), Value::Str("shop.example".into()))]));
    w.handle(&r).await;
    let e = json(&rx.try_recv().expect("event"));
    assert_eq!(e["host"], "shop.example");
}
