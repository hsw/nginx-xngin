//! Unit tests for the crs_waf example handler: profile selection via
//! the NOTIFY `vars` KVL, request/response phase wiring, and verdict
//! shape — all against inline SecRule confs (no CRS download needed).

#[allow(dead_code)]
#[path = "../examples/crs_waf/events.rs"]
mod events;
#[path = "../examples/crs_waf/waf.rs"]
mod waf;
#[allow(dead_code)]
mod common;
#[path = "common/crs.rs"]
mod crs;

use std::collections::HashMap;

use xngin_rs::{AgentHandler, Request, Value};
use zentinel_modsec::ModSecurity;

use common::{gz, zlib};
use crs::{coded_post, cut_post, CRS_SHAPED};
use waf::{CrsWaf, Profile};

const STRICT: &str = r#"
SecRuleEngine On
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403,msg:'evil arg'"
SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" \
    "id:2,phase:1,deny,status:403"
"#;

const LENIENT: &str = r#"
SecRuleEngine On
SecRule ARGS "@contains apiattack" "id:9,phase:2,deny,status:403"
"#;

const DETECT: &str = r#"
SecRuleEngine DetectionOnly
SecRule ARGS "@contains evil" "id:1,phase:2,deny,status:403"
"#;

const RESP_RULES: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403"
"#;

/// 1 MiB: the decode cap of `waf()`.
const MIB: usize = 1 << 20;

fn waf(profiles: &[(&str, &str)], default: Option<&str>) -> CrsWaf {
    let mut rulesets = HashMap::new();
    for (name, conf) in profiles {
        rulesets.insert(
            name.to_string(),
            Profile::new(ModSecurity::from_string(conf).unwrap()),
        );
    }
    CrsWaf {
        rulesets,
        policy_var: "waf_profile".into(),
        default_profile: default.map(str::to_string),
        max_decoded: MIB,
        decode_request_body: false,
        audit: None,
    }
}

fn req(uri: &str, profile: Option<&str>) -> Request {
    let mut r = Request {
        msg: "http-request".into(),
        ..Default::default()
    };
    r.fields.insert("uri".into(), Value::Str(uri.into()));
    r.fields.insert("method".into(), Value::Str("GET".into()));
    if let Some(p) = profile {
        r.fields.insert(
            "vars".into(),
            Value::Kvl(vec![("waf_profile".into(), Value::Str(p.into()))]),
        );
    }
    r
}

/// An `http-response` NOTIFY of `body` on `profile`.
fn response(profile: &str, body: &[u8]) -> Request {
    let mut r = req("/x", Some(profile));
    r.msg = "http-response".into();
    r.body = body.to_vec();
    r
}

/// An `http-response` on the `resp` profile; no `content-encoding`
/// header when `ce` is empty.
fn coded(body: &[u8], ce: &str) -> Request {
    let mut r = response("resp", body);
    if !ce.is_empty() {
        r.headers.insert("content-encoding".into(), vec![ce.into()]);
    }
    r
}

fn var<'a>(v: &'a xngin_rs::Verdict, name: &str) -> Option<&'a str> {
    v.vars
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// `(action, status, reason, score, waf_rules)` of a verdict.
fn shape(v: &xngin_rs::Verdict)
         -> (&str, Option<i32>, Option<&str>, Option<i64>, Option<&str>) {
    (v.action.as_str(), v.status, v.reason.as_deref(), v.score,
     var(v, "waf_rules"))
}

#[tokio::test]
async fn profile_selects_ruleset() {
    let w = waf(&[("strict", STRICT), ("lenient", LENIENT)], None);
    // "evil" arg trips STRICT but not LENIENT.
    let d = w.handle(&req("/x?q=evil", Some("strict"))).await;
    assert_eq!(d.action, "deny");
    assert_eq!(d.status, Some(403));
    let a = w.handle(&req("/x?q=evil", Some("lenient"))).await;
    assert_eq!(a.action, "allow");
}

#[tokio::test]
async fn args_rules_see_query_string() {
    let w = waf(&[("strict", STRICT)], None);
    let d = w.handle(&req("/search?q=evil-thing", Some("strict"))).await;
    assert_eq!(d.action, "deny");
    assert!(d.vars.iter().any(|(k, v)| k == "waf_rules" && v.contains("1")));
}

#[tokio::test]
async fn missing_profile_uses_default() {
    let w = waf(&[("strict", STRICT), ("lenient", LENIENT)],
                Some("lenient"));
    let a = w.handle(&req("/x?q=evil", None)).await;
    assert_eq!(a.action, "allow");
}

#[tokio::test]
async fn unknown_profile_fails_closed() {
    let w = waf(&[("strict", STRICT)], Some("strict"));
    let d = w.handle(&req("/x", Some("nope"))).await;
    assert_eq!(d.action, "deny");
    assert_eq!(d.status, Some(500));
}

#[tokio::test]
async fn no_var_no_default_fails_closed() {
    let w = waf(&[("strict", STRICT)], None);
    let d = w.handle(&req("/x", None)).await;
    assert_eq!(d.action, "deny");
    assert_eq!(d.status, Some(500));
}

#[tokio::test]
async fn phase1_denies_early() {
    let w = waf(&[("strict", STRICT)], None);
    let mut r = req("/x", Some("strict"));
    r.headers.insert("user-agent".into(), vec!["sqlmap/1.0".into()]);
    let v = w.early_verdict(&r).await;
    assert_eq!(v.map(|v| v.action), Some("deny".into()));
    // same request minus the bad UA does not verdict early
    let r2 = req("/x", Some("strict"));
    assert!(w.early_verdict(&r2).await.is_none());
}

/// A trimmed head (`headers-truncated`) is denied as a truncated body
/// is: early, and in `handle` unless a phase-1 rule denied first — when
/// the engine enforces. A DetectionOnly ruleset lets it through with the
/// would-deny reason (v3 never denies there).
#[tokio::test]
async fn truncated_headers_deny_only_when_enforced() {
    const WHY: &str = "crs-waf: request headers truncated";
    let w = waf(&[("strict", STRICT), ("audit", DETECT)], None);
    let mut r = req("/x?q=fine", Some("strict"));
    r.headers_truncated = true;
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!((e.action.as_str(), e.status), ("deny", Some(403)));
    assert_eq!(e.reason.as_deref(), Some(WHY));
    let d = w.handle(&r).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)));
    assert_eq!(d.reason.as_deref(), Some(WHY));
    // DetectionOnly: no early verdict, an allow that says why it would
    // have denied, and the phase-2 rules still run
    let mut r = req("/x?q=evil", Some("audit"));
    r.headers_truncated = true;
    assert!(w.early_verdict(&r).await.is_none());
    let a = w.handle(&r).await;
    assert_eq!((a.action.as_str(), a.status), ("allow", None));
    assert_eq!(a.reason.as_deref(), Some(WHY));
    assert_eq!(var(&a, "waf_rules"), Some("1"));
    for profile in ["strict", "audit"] {
        // the same head untrimmed passes
        let a = w.handle(&req("/x?q=fine", Some(profile))).await;
        assert_eq!(a.action, "allow", "{profile}");
        assert_eq!(a.reason, None, "{profile}");
    }
    // a phase-1 hit on what was sent still answers with its rule
    let mut r = req("/x", Some("strict"));
    r.headers_truncated = true;
    r.headers
        .insert("user-agent".into(), vec!["sqlmap/1.0".into()]);
    let d = w.handle(&r).await;
    assert_eq!(d.action, "deny");
    assert!(
        d.vars.iter().any(|(k, v)| k == "waf_rules" && v == "2"),
        "{:?}",
        d.vars
    );
    // and early, ahead of crs_waf's own deny
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(var(&e, "waf_rules"), Some("2"));
    assert_eq!(e.reason.as_deref(), Some("crs-waf: rules 2"));
}

#[tokio::test]
async fn detection_only_allows_and_reports() {
    let w = waf(&[("audit", DETECT)], None);
    let v = w.handle(&req("/x?q=evil", Some("audit"))).await;
    assert_eq!(v.action, "allow");
    assert!(v.vars.iter().any(|(k, v)| k == "waf_rules" && v.contains("1")));
}

#[tokio::test]
async fn response_body_rules_deny() {
    let w = waf(&[("resp", RESP_RULES)], None);
    let resp = |body: &[u8]| {
        let mut r = Request {
            msg: "http-response".into(),
            body: body.to_vec(),
            ..Default::default()
        };
        r.fields.insert("uri".into(), Value::Str("/x".into()));
        r.fields.insert("method".into(), Value::Str("GET".into()));
        r.fields.insert(
            "vars".into(),
            Value::Kvl(vec![("waf_profile".into(), Value::Str("resp".into()))]),
        );
        r
    };
    let d = w.handle(&resp(b"the secret payload")).await;
    assert_eq!(d.action, "deny");
    assert_eq!(d.status, Some(403));
    assert_eq!(w.handle(&resp(b"benign")).await.action, "allow");
}

/// The response NOTIFY carries Content-Type as its own `content-type`
/// field, not in `headers`: phase 3 must see it, and so must
/// SecResponseBodyMimeType, or no body of a listed type is inspected.
#[tokio::test]
async fn response_content_type_field_reaches_the_rules() {
    const RULES: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403"
SecRule RESPONSE_HEADERS:Content-Type "@contains x-evil" "id:6,phase:3,deny,status:403"
"#;
    let w = waf(&[("resp", RULES)], None);
    let resp = |ct: Option<&str>, body: &[u8]| {
        let mut r = coded(body, "");
        if let Some(ct) = ct {
            r.fields.insert("content-type".into(), Value::Str(ct.into()));
        }
        r
    };
    let d = w.handle(&resp(Some("text/plain; charset=utf-8"), b"a secret")).await;
    let s = shape(&d);
    assert_eq!((s.0, s.1, s.4), ("deny", Some(403), Some("5")));
    let d = w.handle(&resp(Some("application/x-evil"), b"benign")).await;
    let s = shape(&d);
    assert_eq!((s.0, s.4), ("deny", Some("6")));
    // a type the list leaves out, or none at all: the body is not seen
    assert_eq!(w.handle(&resp(Some("image/png"), b"a secret")).await.action, "allow");
    assert_eq!(w.handle(&resp(None, b"a secret")).await.action, "allow");
}

// ---- coded response bodies past the decode cap ----

/// `len` bytes of page rows, `secret` at byte offset `secret_at`.
fn page(len: usize, secret_at: Option<usize>) -> Vec<u8> {
    let mut v = Vec::new();
    let mut i = 0;
    while v.len() < len {
        v.extend_from_slice(
            format!("<li>row {i} at host-{i}.example.com</li>\n").as_bytes());
        i += 1;
    }
    v.truncate(len);
    if let Some(at) = secret_at {
        v[at..at + 6].copy_from_slice(b"secret");
    }
    v
}

#[tokio::test]
async fn large_coded_page_is_inspected_up_to_the_cap() {
    // a 2 MiB page decodes past the cap: phase 4 sees the first MiB,
    // like SecResponseBodyLimitAction ProcessPartial
    let w = waf(&[("resp", RESP_RULES)], None);
    let a = w.handle(&coded(&gz(&page(2 * MIB, None)), "gzip")).await;
    assert_eq!(a.action, "allow", "{:?}", a.reason);
    assert_eq!(var(&a, "waf_decode"), Some("capped"));

    let d = w
        .handle(&coded(&gz(&page(2 * MIB, Some(1000))), "gzip"))
        .await;
    assert_eq!(d.action, "deny");
    assert_eq!(d.status, Some(403));
    assert_eq!(var(&d, "waf_rules"), Some("5"), "{:?}", d.reason);
    assert_eq!(var(&d, "waf_decode"), Some("capped"));
}

#[tokio::test]
async fn hit_past_the_decode_cap_is_not_seen() {
    // the limit of prefix inspection: what decodes past the cap is not
    // scanned
    let w = waf(&[("resp", RESP_RULES)], None);
    let at = MIB + MIB / 2;
    let a = w.handle(&coded(&gz(&page(2 * MIB, Some(at))), "gzip")).await;
    assert_eq!(a.action, "allow", "{:?}", a.reason);
    assert_eq!(var(&a, "waf_decode"), Some("capped"));
}

#[tokio::test]
async fn plain_body_is_scanned_past_the_decode_cap() {
    // the cap bounds decoding only: a body that is not coded is scanned
    // whole
    let w = waf(&[("resp", RESP_RULES)], None);
    let p = page(2 * MIB, Some(MIB + MIB / 2));
    for ce in ["", "identity"] {
        let d = w.handle(&coded(&p, ce)).await;
        assert_eq!(d.action, "deny", "{ce:?}");
        assert_eq!(var(&d, "waf_rules"), Some("5"), "{ce:?}");
        assert_eq!(var(&d, "waf_decode"), None, "{ce:?}");
    }
}

#[tokio::test]
async fn undecodable_response_bodies_deny() {
    // fail close: a coded body that does not decode exactly within the
    // cap is not passed
    let w = waf(&[("resp", RESP_RULES)], None);
    let p = page(50_000, None);
    let z = gz(&p);
    let mut trailing = z.clone();
    trailing.extend_from_slice(b"TRAILING");
    for (what, wire, ce) in [
        ("corrupt", b"not gzip at all".to_vec(), "gzip"),
        ("cut", z[..z.len() / 2].to_vec(), "gzip"),
        ("trailing bytes", trailing, "gzip"),
        ("unsupported", z.clone(), "compress"),
        ("stacked", z.clone(), "gzip, br"),
    ] {
        let d = w.handle(&coded(&wire, ce)).await;
        assert_eq!(d.action, "deny", "{what}");
        assert_eq!(d.status, Some(403), "{what}");
        assert!(d.reason.as_deref().unwrap_or("")
                    .starts_with("crs-waf: undecodable"),
                "{what}: {:?}", d.reason);
        assert_eq!(var(&d, "waf_decode"), None, "{what}");
    }
    // identity in several header entries is no coding: the body as
    // received
    let mut r = coded(b"the secret page", "");
    r.headers.insert("content-encoding".into(), vec!["identity".into(), "".into()]);
    let d = w.handle(&r).await;
    assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("5")));
}

#[tokio::test]
async fn max_decoded_sets_the_cap() {
    // a 4 KiB cap: a hit past 4 KiB is not seen, one ending at the cap is
    let mut w = waf(&[("resp", RESP_RULES)], None);
    w.max_decoded = 4096;
    let a = w.handle(&coded(&gz(&page(16384, Some(8000))), "gzip")).await;
    assert_eq!(a.action, "allow", "{:?}", a.reason);
    assert_eq!(var(&a, "waf_decode"), Some("capped"));

    let d = w
        .handle(&coded(&gz(&page(16384, Some(4096 - 6))), "gzip"))
        .await;
    assert_eq!(d.action, "deny", "{:?}", d.reason);
    assert_eq!(var(&d, "waf_rules"), Some("5"));
    assert_eq!(var(&d, "waf_decode"), Some("capped"));

    // a body of exactly the cap is not cut
    let a = w.handle(&coded(&gz(&page(4096, None)), "gzip")).await;
    assert_eq!(a.action, "allow", "{:?}", a.reason);
    assert_eq!(var(&a, "waf_decode"), None);
}

/// A phase-1 rule the response's request replay trips on `x-evil`.
const REPLAY_RULES: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule REQUEST_HEADERS:X-Evil "@streq yes" "id:2,phase:1,deny,status:406,msg:'evil header'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403"
"#;

/// [`coded`] for a request whose replay trips rule 2 of [`REPLAY_RULES`].
fn replay_denied(body: &[u8], ce: &str) -> Request {
    let mut r = coded(body, ce);
    r.fields.insert(
        "req-headers".into(),
        Value::Kvl(vec![("x-evil".into(), Value::Str("yes".into()))]),
    );
    r
}

#[tokio::test]
async fn replay_deny_skips_the_decode_step() {
    // the replay's intervention skips phases 3 and 4: the body is not
    // decoded, and the rule's verdict stands whatever the body is
    let mut w = waf(&[("resp", REPLAY_RULES)], None);
    w.max_decoded = 4096;
    for (what, wire, ce) in [
        ("undecodable", b"not gzip at all".to_vec(), "gzip"),
        ("past the cap", gz(&page(16384, None)), "gzip"),
        ("plain", b"the secret page".to_vec(), ""),
    ] {
        let d = w.handle(&replay_denied(&wire, ce)).await;
        assert_eq!(shape(&d), ("deny", Some(406), Some("evil header"), Some(0), Some("2")),
                   "{what}");
        assert_eq!(var(&d, "waf_decode"), None, "{what}");
    }
}

#[tokio::test]
async fn phase3_deny_skips_the_decode_step() {
    // a phase-3 intervention skips phase 4 the same way: the body is
    // not decoded, and the rule's status, message and id stand
    const RULES: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule RESPONSE_STATUS "@streq 503" "id:7,phase:3,deny,status:502,msg:'upstream down'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403"
"#;
    let mut w = waf(&[("resp", RULES)], None);
    w.max_decoded = 4096;
    for (what, wire, ce) in [
        ("undecodable", b"not gzip at all".to_vec(), "gzip"),
        ("unsupported", gz(&page(1000, None)), "compress"),
        ("past the cap", gz(&page(16384, None)), "gzip"),
        ("plain", b"the secret page".to_vec(), ""),
    ] {
        let mut r = coded(&wire, ce);
        r.fields.insert("status".into(), Value::Uint(503));
        let d = w.handle(&r).await;
        assert_eq!(shape(&d), ("deny", Some(502), Some("upstream down"), Some(0), Some("7")),
                   "{what}");
        assert_eq!(var(&d, "waf_decode"), None, "{what}");
    }
}

// ---- verdicts the zentinel-modsec upgrade must not move ----
//
// Each case pins the full verdict shape: action, status, reason,
// score and the waf_* verdict vars.

#[tokio::test]
async fn noauditlog_rule_still_denies() {
    // noauditlog only keeps a message out of the audit log: the rule
    // still intervenes with its own status and message
    let w = waf(&[("p", r#"
SecRuleEngine On
SecRule ARGS "@contains quiet" \
    "id:10,phase:2,deny,status:403,noauditlog,msg:'quiet arg',setvar:tx.anomaly_score=+5"
"#)], None);
    let d = w.handle(&req("/x?q=quiet", Some("p"))).await;
    assert_eq!(shape(&d),
               ("deny", Some(403), Some("quiet arg"), Some(5), Some("10")));
    assert_eq!(var(&d, "waf_profile"), Some("p"));
}

#[tokio::test]
async fn chain_rule_denies() {
    // both links must match; the starter carries id, msg and the deny
    let w = waf(&[("p", r#"
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /admin" \
    "id:20,phase:1,deny,status:403,msg:'admin probe',chain"
    SecRule REQUEST_HEADERS:User-Agent "@contains curl" \
        "setvar:tx.anomaly_score=+3"
"#)], None);
    let mut r = req("/admin/x", Some("p"));
    r.headers.insert("user-agent".into(), vec!["curl/8".into()]);
    let d = w.handle(&r).await;
    assert_eq!(shape(&d),
               ("deny", Some(403), Some("admin probe"), Some(3), Some("20")));
    let e = w.early_verdict(&r).await.expect("phase-1 chain denies early");
    assert_eq!(shape(&e),
               ("deny", Some(403), Some("admin probe"), Some(3), Some("20")));

    // one link alone does not match
    let a = w.handle(&req("/admin/x", Some("p"))).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
    let mut r2 = req("/public", Some("p"));
    r2.headers.insert("user-agent".into(), vec!["curl/8".into()]);
    let a = w.handle(&r2).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
}

#[tokio::test]
async fn detection_only_reports_rules_and_score() {
    let w = waf(&[("audit", r#"
SecRuleEngine DetectionOnly
SecRule ARGS "@contains evil" \
    "id:1,phase:2,deny,status:403,msg:'evil arg',setvar:tx.anomaly_score=+5"
SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" \
    "id:2,phase:1,deny,status:403,msg:'scanner',setvar:tx.anomaly_score=+2"
"#)], None);
    let mut r = req("/x?q=evil", Some("audit"));
    r.headers.insert("user-agent".into(), vec!["sqlmap/1.0".into()]);
    assert!(w.early_verdict(&r).await.is_none(),
            "DetectionOnly never denies early");
    let v = w.handle(&r).await;
    assert_eq!(shape(&v), ("allow", None, None, Some(7), Some("2,1")));
    assert_eq!(var(&v, "waf_profile"), Some("audit"));
}

#[tokio::test]
async fn phase1_header_rule_verdict_shape() {
    let w = waf(&[("p", r#"
SecRuleEngine On
SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" \
    "id:2,phase:1,deny,status:406,msg:'scanner %{MATCHED_VAR}',setvar:tx.anomaly_score=+5"
"#)], None);
    let mut r = req("/x", Some("p"));
    r.headers.insert("user-agent".into(), vec!["sqlmap/1.0".into()]);
    let want = ("deny", Some(406), Some("scanner sqlmap/1.0"), Some(5),
                Some("2"));
    let e = w.early_verdict(&r).await.expect("phase-1 rule denies early");
    assert_eq!(shape(&e), want);
    assert_eq!(shape(&w.handle(&r).await), want);
}

#[tokio::test]
async fn response_body_rule_verdict_shape() {
    let w = waf(&[("resp", r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@contains secret" \
    "id:5,phase:4,deny,status:403,msg:'leak',setvar:tx.anomaly_score=+4"
"#)], None);
    let mut r = coded(b"the secret payload", "");
    r.headers.insert("content-type".into(), vec!["text/html".into()]);
    let d = w.handle(&r).await;
    assert_eq!(shape(&d),
               ("deny", Some(403), Some("leak"), Some(4), Some("5")));
    assert_eq!(var(&d, "waf_profile"), Some("resp"));
    let mut r = coded(b"benign", "");
    r.headers.insert("content-type".into(), vec!["text/html".into()]);
    assert_eq!(shape(&w.handle(&r).await),
               ("allow", None, None, Some(0), None));
}

/// A `block` with no `SecDefaultAction` for its phase denies under
/// zentinel-modsec (ModSecurity v3 passes); a profile that sets a
/// passing default for phases 3 and 4, as docs/examples.md suggests
/// for stock CRS, keeps a response rule's `block` to the scoring.
#[tokio::test]
async fn response_block_follows_the_phase_default() {
    let rule = r#"SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,block,msg:'leak'""#;
    let bare = format!("SecRuleEngine On\nSecResponseBodyAccess On\n{rule}\n");
    let with_default = format!(
        "SecRuleEngine On\nSecResponseBodyAccess On\n\
         SecDefaultAction \"phase:3,log,auditlog,pass\"\n\
         SecDefaultAction \"phase:4,log,auditlog,pass\"\n{rule}\n"
    );
    let w = waf(&[("bare", &bare), ("default", &with_default)], None);
    let resp = |profile: &str| response(profile, b"the secret payload");
    assert_eq!(w.handle(&resp("bare")).await.action, "deny");
    let v = w.handle(&resp("default")).await;
    assert_eq!(v.action, "allow");
    assert_eq!(var(&v, "waf_rules"), Some("5"));
}

// ---- the anomaly score a verdict reports ----

#[tokio::test]
async fn request_verdicts_report_the_blocking_inbound_score() {
    let w = waf(&[("crs", CRS_SHAPED)], None);
    // 949110 denies in phase 2: 5 (evil) + 3 (odd)
    let d = w.handle(&req("/x?a=evil&b=odd", Some("crs"))).await;
    assert_eq!(shape(&d), ("deny", Some(403),
                           Some("Inbound Anomaly Score Exceeded"), Some(8),
                           Some("949110")));
    // under the threshold: the allow carries the inbound score
    let a = w.handle(&req("/x?b=odd", Some("crs"))).await;
    assert_eq!((a.action.as_str(), a.score), ("allow", Some(3)));
    let a = w.handle(&req("/x", Some("crs"))).await;
    assert_eq!((a.action.as_str(), a.score), ("allow", Some(0)));
    // DetectionOnly: the same score on the allow
    let detect = CRS_SHAPED.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly");
    let w = waf(&[("crs", &detect)], None);
    let a = w.handle(&req("/x?a=evil&b=odd", Some("crs"))).await;
    assert_eq!((a.action.as_str(), a.score), ("allow", Some(8)));
}

#[tokio::test]
async fn response_verdicts_report_the_blocking_outbound_score() {
    let w = waf(&[("resp", CRS_SHAPED)], None);
    // 959100 denies in phase 4: 4 (secret) + 2 (notice); the request
    // replay's inbound 3 is not the response's score
    let mut r = coded(b"the secret notice", "");
    r.fields.insert("uri".into(), Value::Str("/x?b=odd".into()));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403),
                           Some("Outbound Anomaly Score Exceeded"), Some(6),
                           Some("959100")));
    let a = w.handle(&coded(b"a notice", "")).await;
    assert_eq!((a.action.as_str(), a.score), ("allow", Some(2)));
    let a = w.handle(&coded(b"benign", "")).await;
    assert_eq!((a.action.as_str(), a.score), ("allow", Some(0)));
}

#[tokio::test]
async fn replay_denied_response_reports_the_inbound_score() {
    // the replay's 949110 denies in phase 2: the inbound score decided
    let w = waf(&[("resp", CRS_SHAPED)], None);
    let d = w.handle(&replay_denied(b"the secret page", "")).await;
    assert_eq!(shape(&d), ("deny", Some(403),
                           Some("Inbound Anomaly Score Exceeded"), Some(5),
                           Some("949110")));
}

#[tokio::test]
async fn rules_without_the_crs_scores_report_tx_anomaly_score() {
    // no TX:blocking_*_anomaly_score: TX:anomaly_score, on both streams
    let w = waf(&[("resp", r#"
SecRuleEngine On
SecResponseBodyAccess On
SecRule ARGS "@contains odd" "id:3,phase:2,pass,log,setvar:tx.anomaly_score=+3"
SecRule RESPONSE_BODY "@contains notice" "id:6,phase:4,pass,log,setvar:tx.anomaly_score=+2"
SecRule RESPONSE_BODY "@contains secret" \
    "id:5,phase:4,deny,status:403,msg:'leak',setvar:tx.anomaly_score=+4"
"#)], None);
    let a = w.handle(&req("/x?b=odd", Some("resp"))).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(3), Some("3")));
    let a = w.handle(&coded(b"a notice", "")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(2), Some("6")));
    let d = w.handle(&coded(b"the secret notice", "")).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some("leak"), Some(6), Some("5")));
}

// ---- crs_waf's own denies only when the engine enforces ----

const TRUNCATED: &str = "crs-waf: request body truncated";
const HEADERS_TRUNCATED: &str = "crs-waf: request headers truncated";

/// A request-body rule (rule 7) and a phase-1 rule (rule 2) under
/// `SecRuleEngine {engine}`.
const BODY_RULES: &str = r#"
SecRuleEngine {engine}
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:2,phase:1,deny,status:406"
SecRule REQUEST_BODY "@contains evil" "id:7,phase:2,deny,status:403,msg:'evil body'"
"#;

/// [`BODY_RULES`] as profile `p` under `engine`.
fn body_waf(engine: &str) -> CrsWaf {
    waf(&[("p", &BODY_RULES.replace("{engine}", engine))], None)
}

#[tokio::test]
async fn truncated_body_denies_when_the_engine_enforces() {
    let w = body_waf("On");
    let r = cut_post(b"benign prefix");
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(TRUNCATED), None, None));
    // a phase-1 rule answers first, early and in handle
    let mut r = cut_post(b"benign prefix");
    r.headers.insert("user-agent".into(), vec!["sqlmap/1".into()]);
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!((e.status, var(&e, "waf_rules")), (Some(406), Some("2")));
    let d = w.handle(&r).await;
    assert_eq!((d.status, var(&d, "waf_rules")), (Some(406), Some("2")));
}

#[tokio::test]
async fn detection_only_scores_a_truncated_body_prefix() {
    // v3 ProcessPartial: the prefix goes through phase 2, nothing denies
    let w = body_waf("DetectionOnly");
    let r = cut_post(b"an evil prefix");
    assert!(w.early_verdict(&r).await.is_none());
    let a = w.handle(&r).await;
    assert_eq!(shape(&a), ("allow", None, Some(TRUNCATED), Some(0), Some("7")));
    let r = cut_post(b"benign prefix");
    let a = w.handle(&r).await;
    assert_eq!(shape(&a), ("allow", None, Some(TRUNCATED), Some(0), None));
    // a cut head too: its reason, the first waived, is the one kept
    let mut r = cut_post(b"an evil prefix");
    r.headers_truncated = true;
    let a = w.handle(&r).await;
    assert_eq!(shape(&a), ("allow", None, Some(HEADERS_TRUNCATED), Some(0), Some("7")));
}

#[tokio::test]
async fn engine_off_lets_own_denies_through() {
    // a truncated head or body: the allow says what was waived
    let w = body_waf("Off");
    let r = cut_post(b"an evil prefix");
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(shape(&w.handle(&r).await), ("allow", None, Some(TRUNCATED), Some(0), None));
    let mut r = req("/x", Some("p"));
    r.headers_truncated = true;
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(shape(&w.handle(&r).await),
               ("allow", None, Some(HEADERS_TRUNCATED), Some(0), None));
    // a response body: no rule would read it, so it is not decoded and
    // there is no decode error to waive
    let mut w = waf(&[("resp", &RESP_RULES.replace("SecRuleEngine On", "SecRuleEngine Off"))], None);
    w.max_decoded = 4096;
    for wire in [b"the secret, not gzip".to_vec(), gz(&page(16384, Some(10)))] {
        let a = w.handle(&coded(&wire, "gzip")).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
        assert_eq!(var(&a, "waf_decode"), None);
    }
}

#[tokio::test]
async fn phase1_ctl_rule_engine_lets_a_truncated_body_through() {
    // an On ruleset turned DetectionOnly for one client in phase 1
    let w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "On"), r#"
SecRule REMOTE_ADDR "@ipMatch 192.0.2.7" "id:50,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
"#))], None);
    let from = |ip: [u8; 4]| {
        let mut r = cut_post(b"an evil prefix");
        r.fields.insert("src-ip".into(), Value::Ipv4(ip.into()));
        r
    };
    let r = from([192, 0, 2, 7]);
    assert!(w.early_verdict(&r).await.is_none());
    let a = w.handle(&r).await;
    assert_eq!(shape(&a), ("allow", None, Some(TRUNCATED), Some(0), Some("50,7")));
    // any other client: the 403 stays
    let r = from([192, 0, 2, 8]);
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(TRUNCATED), None, None));
}

#[tokio::test]
async fn detection_only_inspects_an_undecodable_response_as_received() {
    // phase 4 still runs, on the wire bytes (what v3 sees): the allow
    // carries the decode error as its reason
    let w = waf(&[("resp", &RESP_RULES.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"))], None);
    let a = w.handle(&coded(b"the secret, not gzip", "gzip")).await;
    assert_eq!((a.action.as_str(), a.status), ("allow", None));
    assert!(a.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", a.reason);
    assert_eq!(var(&a, "waf_rules"), Some("5"));
    assert_eq!(var(&a, "waf_decode"), None);
    let a = w.handle(&coded(b"benign, not gzip", "gzip")).await;
    assert_eq!((a.action.as_str(), var(&a, "waf_rules")), ("allow", None));
    assert!(a.reason.is_some());
}

#[tokio::test]
async fn response_own_deny_follows_the_mode_after_phase_3() {
    // a ctl:ruleEngine of the replay's phase 1 or of phase 3 decides
    // the undecodable body's own 403, as it decides phase 4
    let set = |what: &str, mode: &str| -> (CrsWaf, Request) {
        let (target, phase) = if what == "phase 1" {
            ("REQUEST_HEADERS", 1)
        } else {
            ("RESPONSE_HEADERS", 3)
        };
        let w = waf(&[("resp", &format!(
            "{RESP_RULES}SecRule {target}:X-Mode \"@streq {mode}\" \
             \"id:50,phase:{phase},pass,nolog,ctl:ruleEngine={mode}\"\n"))], None);
        let mut r = coded(b"the secret, not gzip", "gzip");
        if phase == 1 {
            r.fields.insert("req-headers".into(),
                            Value::Kvl(vec![("x-mode".into(), Value::Str(mode.into()))]));
        } else {
            r.headers.insert("x-mode".into(), vec![mode.into()]);
        }
        (w, r)
    };
    for what in ["phase 1", "phase 3"] {
        // DetectionOnly: phase 4 gets the wire bytes, the allow says why
        let (w, r) = set(what, "DetectionOnly");
        let a = w.handle(&r).await;
        assert_eq!((a.action.as_str(), a.status, var(&a, "waf_rules")),
                   ("allow", None, Some("50,5")), "{what}");
        assert!(a.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
                "{what}: {:?}", a.reason);
        // Off: nothing decoded, nothing waived
        let (w, r) = set(what, "Off");
        let a = w.handle(&r).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), Some("50")), "{what}");
        // the rule not matching: the 403 stays
        let (w, mut r) = set(what, "DetectionOnly");
        r.fields.remove("req-headers");
        r.headers.remove("x-mode");
        let d = w.handle(&r).await;
        assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)), "{what}");
    }
}

// ---- phase 4 for a body out of scope (libmodsecurity v3.0.18) ----
//
// v3 runs phase 4 for every response, as 2.x does: under
// SecResponseBodyAccess Off, or for a Content-Type that
// SecResponseBodyMimeType does not list, the body is not kept and
// RESPONSE_BODY stays empty, but the rules of the phase still run.

/// Phase-4 rules of which only rule 5 reads the body.
const PHASE4_RULES: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403"
SecRule RESPONSE_HEADERS:X-Leak "@streq yes" "id:7,phase:4,deny,status:403"
"#;

/// A `text/plain` response NOTIFY of `body` (coded `ce`), with
/// `x-leak: yes` when `leak`.
fn plain_resp(body: &[u8], ce: &str, ct: &str, leak: bool) -> Request {
    let mut r = coded(body, ce);
    r.fields.insert("content-type".into(), Value::Str(ct.into()));
    if leak {
        r.headers.insert("x-leak".into(), vec!["yes".into()]);
    }
    r
}

/// The two ways a body leaves the scope of phase 4: access off, or a
/// Content-Type outside the list.
fn out_of_scope() -> [(&'static str, CrsWaf, &'static str); 2] {
    let off = PHASE4_RULES.replace("SecResponseBodyAccess On", "SecResponseBodyAccess Off");
    assert_ne!(off, PHASE4_RULES);
    [
        ("access off", waf(&[("resp", &off)], None), "text/plain"),
        ("mime mismatch", waf(&[("resp", PHASE4_RULES)], None), "image/png"),
    ]
}

#[tokio::test]
async fn phase4_runs_for_a_body_out_of_scope() {
    // in scope: both rules fire
    let w = waf(&[("resp", PHASE4_RULES)], None);
    let d = w.handle(&plain_resp(b"a secret", "", "text/plain", false)).await;
    assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("5")));
    let d = w.handle(&plain_resp(b"benign", "", "text/plain", true)).await;
    assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("7")));
    for (what, w, ct) in out_of_scope() {
        // a rule that does not read the body still fires, as in v3
        let d = w.handle(&plain_resp(b"benign", "", ct, true)).await;
        assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
                   ("deny", Some(403), Some("7")), "{what}");
        // the body is not seen
        let a = w.handle(&plain_resp(b"a secret", "", ct, false)).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None), "{what}");
    }
}

#[tokio::test]
async fn a_body_out_of_scope_is_not_decoded() {
    // v3 never reads such a body: no own 403 for one that does not
    // decode, no waf_decode for one past the cap
    let p = page(16384, Some(1000));
    for (what, mut w, ct) in out_of_scope() {
        for wire in [b"not gzip at all".to_vec(), gz(&p)[..100].to_vec()] {
            let a = w.handle(&plain_resp(&wire, "gzip", ct, false)).await;
            assert_eq!(shape(&a), ("allow", None, None, Some(0), None), "{what}");
        }
        w.max_decoded = 4096;
        let a = w.handle(&plain_resp(&gz(&p), "gzip", ct, false)).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None), "{what}");
        assert_eq!(var(&a, "waf_decode"), None, "{what}");
        // phase 4 still runs
        let d = w.handle(&plain_resp(b"not gzip at all", "gzip", ct, true)).await;
        assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("7")), "{what}");
    }
    // in scope the same bodies keep their own 403 and the capped mark
    let mut w = waf(&[("resp", PHASE4_RULES)], None);
    let d = w.handle(&plain_resp(b"not gzip at all", "gzip", "text/plain", false)).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)));
    assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", d.reason);
    w.max_decoded = 4096;
    let d = w.handle(&plain_resp(&gz(&p), "gzip", "text/plain", false)).await;
    assert_eq!((var(&d, "waf_rules"), var(&d, "waf_decode")), (Some("5"), Some("capped")));
}

#[tokio::test]
async fn the_scope_follows_the_content_type_header_before_the_field() {
    // the last Content-Type header, else the NOTIFY field, else none:
    // an undecodable body is denied only in scope
    let w = waf(&[("resp", PHASE4_RULES)], None);
    for (what, headers, field, in_scope) in [
        ("header out", &["image/png"][..], None, false),
        ("header out, field in", &["image/png"][..], Some("text/plain"), false),
        ("header in, field out", &["text/plain"][..], Some("image/png"), true),
        ("last header out", &["text/plain", "image/png"][..], None, false),
        ("last header in", &["image/png", "Text/Plain; charset=utf-8"][..], None, true),
        ("none", &[][..], None, false),
    ] {
        let mut r = coded(b"not gzip at all", "gzip");
        if !headers.is_empty() {
            r.headers.insert("content-type".into(),
                             headers.iter().map(|h| h.to_string()).collect());
        }
        if let Some(ct) = field {
            r.fields.insert("content-type".into(), Value::Str(ct.into()));
        }
        let v = w.handle(&r).await;
        if in_scope {
            assert_eq!((v.action.as_str(), v.status), ("deny", Some(403)), "{what}");
        } else {
            assert_eq!(shape(&v), ("allow", None, None, Some(0), None), "{what}");
        }
    }
}

// ---- RESPONSE_STATUS / RESPONSE_PROTOCOL from the response NOTIFY ----

/// A response NOTIFY on `rules` with `status` (absent: None) and
/// `http-version` (absent: None).
fn status_resp(status: Option<Value>, version: Option<&str>) -> Request {
    let mut r = coded(b"", "");
    if let Some(s) = status {
        r.fields.insert("status".into(), s);
    }
    if let Some(v) = version {
        r.fields.insert("http-version".into(), Value::Str(v.into()));
    }
    r
}

#[tokio::test]
async fn response_status_reaches_phase3_rules() {
    const RULES: &str = r#"
SecRuleEngine On
SecRule RESPONSE_STATUS "@streq 503" "id:20,phase:3,deny,status:403"
"#;
    let w = waf(&[("resp", RULES)], None);
    let d = w.handle(&status_resp(Some(Value::Uint(503)), Some("1.1"))).await;
    assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
               ("deny", Some(403), Some("20")));
    let a = w.handle(&status_resp(Some(Value::Uint(200)), Some("1.1"))).await;
    assert_eq!(a.action, "allow");
}

#[tokio::test]
async fn response_status_stays_zero_without_a_usable_status() {
    const RULES: &str = r#"
SecRuleEngine On
SecRule RESPONSE_STATUS "@streq 0" "id:21,phase:3,deny,status:403"
"#;
    let w = waf(&[("resp", RULES)], None);
    // absent, or past u16: not set, RESPONSE_STATUS keeps "0"
    for s in [None, Some(Value::Uint(70000)), Some(Value::Str("503".into()))] {
        let d = w.handle(&status_resp(s.clone(), Some("1.1"))).await;
        assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("21")),
                   "{s:?}");
    }
    let a = w.handle(&status_resp(Some(Value::Uint(200)), Some("1.1"))).await;
    assert_eq!(a.action, "allow");
}

#[test]
fn response_protocol_matches_the_nginx_connector() {
    // ModSecurity-nginx passes "HTTP 1.1" for every HTTP/1.x request
    // (nginx answers HTTP/1.1), "HTTP 2.0" and "HTTP 3.0" otherwise.
    // zentinel-modsec 0.19 resolves no RESPONSE_PROTOCOL for rules, so
    // the string is pinned here
    for (ver, want) in [(Some("1.0"), "HTTP 1.1"), (Some("1.1"), "HTTP 1.1"),
                        (Some("0.9"), "HTTP 1.1"), (None, "HTTP 1.1"),
                        (Some("2.0"), "HTTP 2.0"), (Some("3.0"), "HTTP 3.0")] {
        let r = status_resp(Some(Value::Uint(200)), ver);
        assert_eq!(waf::response_protocol(&r), want, "{ver:?}");
    }
}

// ---- --decode-request-body: a coded request body (beyond v3) ----

const OVER_CAP: &str = "crs-waf: decoded request body over --max-decoded";

/// [`body_waf`] with `--decode-request-body` and a 4 KiB decode cap.
fn decoding(engine: &str) -> CrsWaf {
    let mut w = body_waf(engine);
    w.decode_request_body = true;
    w.max_decoded = 4096;
    w
}

/// `len` bytes of form-ish text, `evil` at byte offset `at`.
fn evil_at(len: usize, at: Option<usize>) -> Vec<u8> {
    let mut v = vec![b'a'; len];
    if let Some(at) = at {
        v[at..at + 4].copy_from_slice(b"evil");
    }
    v
}

#[tokio::test]
async fn decode_request_body_inspects_the_plain_body() {
    let w = decoding("On");
    type Encoder = fn(&[u8]) -> Vec<u8>;
    let codings: [(&str, Encoder); 3] = [("gzip", gz), ("X-Gzip", gz), ("deflate", zlib)];
    for (ce, encode) in codings {
        let d = w.handle(&coded_post(&encode(b"an evil body"), ce)).await;
        assert_eq!(shape(&d), ("deny", Some(403), Some("evil body"), Some(0), Some("7")),
                   "{ce}");
        assert_eq!(var(&d, "waf_decode"), None, "{ce}");
        let a = w.handle(&coded_post(&encode(b"a benign body"), ce)).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None), "{ce}");
    }
    // identity or no coding, in one header entry or several: the body
    // as received
    for ce in [&[][..], &["identity"], &[" Identity "], &["identity", "identity"],
               &["", "identity"]] {
        let post = |body: &[u8]| {
            let mut r = coded_post(body, "");
            r.headers.insert("content-encoding".into(),
                             ce.iter().map(|c| c.to_string()).collect());
            r
        };
        let d = w.handle(&post(b"an evil body")).await;
        assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("7")), "{ce:?}");
        let a = w.handle(&post(b"a benign body")).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None), "{ce:?}");
    }
}

#[tokio::test]
async fn decode_request_body_skips_an_empty_body() {
    // a GET, or a POST with no body, that names a coding
    let w = decoding("On");
    let mut r = req("/x", Some("p"));
    r.headers.insert("content-encoding".into(), vec!["gzip".into()]);
    assert_eq!(shape(&w.handle(&r).await), ("allow", None, None, Some(0), None));
    let r = coded_post(b"", "gzip");
    assert_eq!(shape(&w.handle(&r).await), ("allow", None, None, Some(0), None));
    let r = coded_post(b"", "compress");
    assert_eq!(shape(&w.handle(&r).await), ("allow", None, None, Some(0), None));
}

#[tokio::test]
async fn decode_request_body_fails_closed_when_the_engine_enforces() {
    let w = decoding("On");
    // decodes past the cap: ~1 KB of gzip could hide the attack past it
    let d = w.handle(&coded_post(&gz(&evil_at(65536, None)), "gzip")).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(OVER_CAP), None, None));
    assert_eq!(var(&d, "waf_decode"), None);
    // a body of exactly the cap is not cut, one byte more is
    let a = w.handle(&coded_post(&gz(&evil_at(4096, None)), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
    let d = w.handle(&coded_post(&gz(&evil_at(4097, None)), "gzip")).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(OVER_CAP), None, None));
    // undecodable: corrupt, cut, stacked, or a coding not decoded here
    let cut = gz(b"an evil body");
    for (what, wire, ce, why) in [
        ("corrupt", b"an evil body, not gzip".to_vec(), "gzip", "crs-waf: undecodable"),
        ("cut", cut[..cut.len() - 4].to_vec(), "gzip", "crs-waf: undecodable"),
        ("stacked", gz(b"x"), "gzip, br", "crs-waf: undecodable: stacked"),
        ("compress", b"x".to_vec(), "compress",
         "crs-waf: undecodable: unsupported content-encoding: compress"),
        ("aws-chunked", b"x".to_vec(), "aws-chunked",
         "crs-waf: undecodable: unsupported content-encoding: aws-chunked"),
    ] {
        let d = w.handle(&coded_post(&wire, ce)).await;
        assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
                   ("deny", Some(403), None), "{what}");
        assert!(d.reason.as_deref().unwrap_or("").starts_with(why),
                "{what}: {:?}", d.reason);
    }
    // a coding in two header entries is not decoded either
    let mut r = coded_post(&gz(b"x"), "");
    r.headers.insert("content-encoding".into(), vec!["gzip".into(), "gzip".into()]);
    let d = w.handle(&r).await;
    assert_eq!((d.action.as_str(), d.status, d.reason.as_deref()),
               ("deny", Some(403),
                Some("crs-waf: undecodable: duplicated content-encoding")));
    // a truncated coded body: the truncation's 403 comes first
    let mut r = coded_post(&gz(b"an evil body"), "gzip");
    r.body_truncated = true;
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    assert_eq!(shape(&w.handle(&r).await), ("deny", Some(403), Some(TRUNCATED), None, None));
}

#[tokio::test]
async fn decode_request_body_detection_only_inspects_what_it_can() {
    let w = decoding("DetectionOnly");
    // capped: the prefix is scored, a match past the cap is not seen
    let a = w.handle(&coded_post(&gz(&evil_at(65536, Some(1000))), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, Some(OVER_CAP), Some(0), Some("7")));
    assert_eq!(var(&a, "waf_decode"), Some("capped"));
    let a = w.handle(&coded_post(&gz(&evil_at(65536, Some(8000))), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, Some(OVER_CAP), Some(0), None));
    assert_eq!(var(&a, "waf_decode"), Some("capped"));
    // undecodable: the wire bytes, as v3 sees them, reason kept
    let a = w.handle(&coded_post(b"an evil body, not gzip", "gzip")).await;
    assert_eq!((a.action.as_str(), a.status, var(&a, "waf_rules")),
               ("allow", None, Some("7")));
    assert!(a.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", a.reason);
    assert_eq!(var(&a, "waf_decode"), None);
    let a = w.handle(&coded_post(b"benign", "compress")).await;
    assert_eq!((a.action.as_str(), var(&a, "waf_rules")), ("allow", None));
    assert!(a.reason.is_some());
    // a truncated coded body does not decode (the stream is cut): the
    // wire bytes, and the truncation's reason, the first waived, stays
    let wire = gz(b"an evil body");
    let mut r = coded_post(&wire[..wire.len() / 2], "gzip");
    r.body_truncated = true;
    let a = w.handle(&r).await;
    assert_eq!(shape(&a), ("allow", None, Some(TRUNCATED), Some(0), None));
    assert_eq!(var(&a, "waf_decode"), None);
}

#[tokio::test]
async fn decode_request_body_decodes_nothing_under_engine_off() {
    // no rule would read the body: nothing decoded, nothing waived
    let phase1_off = format!("{}{}", BODY_RULES.replace("{engine}", "On"), r#"
SecRule REQUEST_URI "@beginsWith /upload" "id:51,phase:1,pass,nolog,ctl:ruleEngine=Off"
"#);
    for (what, conf) in [("SecRuleEngine Off", BODY_RULES.replace("{engine}", "Off")),
                         ("phase-1 ctl:ruleEngine=Off", phase1_off)] {
        let mut w = waf(&[("p", &conf)], None);
        w.decode_request_body = true;
        w.max_decoded = 4096;
        for (wire, ce) in [(gz(&evil_at(65536, Some(10))), "gzip"),
                           (b"an evil body, not gzip".to_vec(), "gzip"),
                           (b"x".to_vec(), "compress")] {
            let a = w.handle(&coded_post(&wire, ce)).await;
            assert_eq!((a.action.as_str(), a.status, a.reason.as_deref()),
                       ("allow", None, None), "{what} {ce}");
            assert_eq!(var(&a, "waf_decode"), None, "{what} {ce}");
        }
    }
}

#[tokio::test]
async fn decode_request_body_does_not_see_a_phase1_request_body_access_off() {
    // a known limit (docs/examples.md, crs_waf notes): zentinel-modsec
    // 0.19 has no getter for the transaction's body access, so under
    // SecRequestBodyAccess On the body a phase-1 ctl:requestBodyAccess=Off
    // keeps from phase 2 is still decoded and an undecodable one still
    // gets the own 403 (fail closed, as for the =On case in
    // decode_request_body_sees_a_phase1_request_body_access_on). Flip
    // this test when the library has one
    let mut w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "On"), r#"
SecRule REQUEST_URI "@beginsWith /upload" "id:52,phase:1,pass,nolog,ctl:requestBodyAccess=Off"
"#))], None);
    w.decode_request_body = true;
    let d = w.handle(&coded_post(b"benign, not gzip", "gzip")).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)));
    assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", d.reason);
    // without the flag the body goes in as received, and phase 2 drops it
    w.decode_request_body = false;
    let a = w.handle(&coded_post(b"an evil body", "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), Some("52")));
}

#[tokio::test]
async fn request_body_is_wire_bytes_without_the_flag() {
    // today's and v3's behaviour: nothing decoded, no own 403
    let mut w = body_waf("On");
    w.max_decoded = 4096;
    let a = w.handle(&coded_post(&gz(b"an evil body"), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
    let a = w.handle(&coded_post(&gz(&evil_at(65536, None)), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
    assert_eq!(var(&a, "waf_decode"), None);
    let d = w.handle(&coded_post(b"an evil body, not gzip", "gzip")).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some("evil body"), Some(0), Some("7")));
    let a = w.handle(&coded_post(b"benign", "compress")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
}

#[tokio::test]
async fn decode_request_body_skips_a_body_the_library_drops() {
    // SecRequestBodyAccess Off: phase 2 gets no body, so none is decoded
    // and none fails closed
    let mut w = waf(&[("p", &BODY_RULES.replace("{engine}", "On")
                       .replace("SecRequestBodyAccess On", "SecRequestBodyAccess Off"))], None);
    w.decode_request_body = true;
    w.max_decoded = 4096;
    for wire in [b"an evil body, not gzip".to_vec(), gz(&evil_at(65536, Some(10)))] {
        let a = w.handle(&coded_post(&wire, "gzip")).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
        assert_eq!(var(&a, "waf_decode"), None);
    }
}

#[tokio::test]
async fn decode_request_body_sees_a_phase1_request_body_access_on() {
    // SecRequestBodyAccess Off, turned On per location by a phase-1 ctl:
    // the library keeps the body there and runs phase 2 on it, so it is
    // decoded and fails closed as under a static On
    let mut w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "On")
                          .replace("SecRequestBodyAccess On", "SecRequestBodyAccess Off"), r#"
SecRule REQUEST_URI "@beginsWith /upload" "id:53,phase:1,pass,nolog,ctl:requestBodyAccess=On"
"#))], None);
    w.decode_request_body = true;
    w.max_decoded = 4096;
    let d = w.handle(&coded_post(&gz(b"an evil body"), "gzip")).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some("evil body"), Some(0), Some("7")));
    let a = w.handle(&coded_post(&gz(b"a benign body"), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), Some("53")));
    let d = w.handle(&coded_post(&gz(&evil_at(65536, None)), "gzip")).await;
    assert_eq!((d.action.as_str(), d.status, d.reason.as_deref()),
               ("deny", Some(403), Some(OVER_CAP)));
    let d = w.handle(&coded_post(b"an evil body, not gzip", "gzip")).await;
    assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
               ("deny", Some(403), None));
    assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", d.reason);
    // a known limit (docs/examples.md): crs_waf sees that the profile has
    // such a ctl, not whether it ran — where it did not, the body the
    // library drops still gets the own 403. Flip this when zentinel-modsec
    // has a getter for the transaction's body access
    let mut r = coded_post(b"benign, not gzip", "gzip");
    r.fields.insert("uri".into(), Value::Str("/elsewhere".into()));
    let d = w.handle(&r).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)));
    assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", d.reason);
    // DetectionOnly: decoded, an own deny waived as under a static On
    let mut w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "DetectionOnly")
                          .replace("SecRequestBodyAccess On", "SecRequestBodyAccess Off"), r#"
SecRule REQUEST_URI "@beginsWith /upload" "id:53,phase:1,pass,nolog,ctl:requestBodyAccess=On"
"#))], None);
    w.decode_request_body = true;
    w.max_decoded = 4096;
    let a = w.handle(&coded_post(&gz(&evil_at(65536, Some(1000))), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, Some(OVER_CAP), Some(0), Some("53,7")));
    assert_eq!(var(&a, "waf_decode"), Some("capped"));
}

// ---- an allow in force: the phases it covers get nothing ----
//
// Under On a disruptive `allow` leaves phases unevaluated (zentinel-
// modsec 0.19 as v3, src/rules_set.cc): plain `allow` every later phase
// but logging, `allow:request` the request phases, `allow:phase` only
// the rest of its own. crs_waf neither decodes a body for a phase the
// allow skips nor denies it on its own: the operator's allow stands.

/// `rule` (an `allow` of some scope) appended to [`RESP_RULES`]; the
/// response NOTIFY of an undecodable gzip body, with `req-headers`
/// `x-trusted: yes` when `trusted`.
fn resp_with(rule: &str, wire: &[u8], ce: &str, trusted: bool) -> (CrsWaf, Request) {
    let mut w = waf(&[("resp", &format!("{RESP_RULES}{rule}\n"))], None);
    w.max_decoded = 4096;
    let mut r = coded(wire, ce);
    if trusted {
        r.fields.insert("req-headers".into(),
                        Value::Kvl(vec![("x-trusted".into(), Value::Str("yes".into()))]));
    }
    (w, r)
}

const ALLOW_P1: &str =
    r#"SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,allow,nolog""#;

#[tokio::test]
async fn an_allow_skips_the_response_decode() {
    let cases: [(&str, Vec<u8>, &str); 4] = [
        ("undecodable", b"the secret, not gzip".to_vec(), "gzip"),
        ("unsupported", gz(b"the secret"), "compress"),
        ("past the cap", gz(&page(16384, Some(10))), "gzip"),
        ("plain", b"the secret page".to_vec(), ""),
    ];
    for (scope, rule) in [
        ("phase-1 allow", ALLOW_P1.to_string()),
        ("phase-3 allow", r#"SecRule RESPONSE_HEADERS:X-Trusted "@streq yes" "id:60,phase:3,allow,nolog""#.to_string()),
        ("chained phase-1 allow", r#"SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,allow,nolog,chain"
    SecRule REQUEST_METHOD "@streq GET" """#.to_string()),
    ] {
        for (what, wire, ce) in &cases {
            let (w, mut r) = resp_with(&rule, wire, ce, true);
            if scope == "phase-3 allow" {
                r.fields.remove("req-headers");
                r.headers.insert("x-trusted".into(), vec!["yes".into()]);
            }
            let a = w.handle(&r).await;
            assert_eq!(shape(&a), ("allow", None, None, Some(0), Some("60")),
                       "{scope}: {what}");
            assert_eq!(var(&a, "waf_decode"), None, "{scope}: {what}");
        }
    }
    // the allow's rule not matching: the 403s stay
    for (what, wire, ce) in &cases[..2] {
        let (w, r) = resp_with(ALLOW_P1, wire, ce, false);
        let d = w.handle(&r).await;
        assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)), "{what}");
    }
}

#[tokio::test]
async fn an_allow_under_detection_only_skips_nothing() {
    // an allow is disruptive: under DetectionOnly it only matches, phase
    // 4 runs, and the decode error is waived as usual
    let (_, r) = resp_with(ALLOW_P1, b"the secret, not gzip", "gzip", true);
    let w = waf(&[("resp", &format!("{}{ALLOW_P1}\n", RESP_RULES.replace(
        "SecRuleEngine On", "SecRuleEngine DetectionOnly")))], None);
    let a = w.handle(&r).await;
    assert_eq!((a.action.as_str(), var(&a, "waf_rules")), ("allow", Some("60,5")));
    assert!(a.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", a.reason);
}

#[tokio::test]
async fn allow_phase_and_allow_request_skip_only_their_scope() {
    // allow:phase in phase 1 ends phase 1 only; allow:request covers
    // phases 1-2 only: phase 4 runs, so the body is decoded and an
    // undecodable one denied
    for scope in ["allow:phase", "allow:request"] {
        let rule = format!(
            r#"SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,{scope},nolog""#);
        let (w, r) = resp_with(&rule, b"the secret, not gzip", "gzip", true);
        let d = w.handle(&r).await;
        assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
                   ("deny", Some(403), None), "{scope}");
        assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
                "{scope}: {:?}", d.reason);
        let (w, r) = resp_with(&rule, &gz(b"the secret page"), "gzip", true);
        let d = w.handle(&r).await;
        assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
                   ("deny", Some(403), Some("5")), "{scope}");
    }
}

/// [`BODY_RULES`] under On with a decode cap of 4 KiB and
/// `--decode-request-body`, plus a phase-1 `scope` for `x-trusted: yes`.
fn trusting(scope: &str) -> CrsWaf {
    let mut w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "On"), format_args!(
        r#"SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,{scope},nolog"
"#)))], None);
    w.decode_request_body = true;
    w.max_decoded = 4096;
    w
}

/// `r` sent with `x-trusted: yes`.
fn trusted(mut r: Request) -> Request {
    r.headers.insert("x-trusted".into(), vec!["yes".into()]);
    r
}

#[tokio::test]
async fn an_allow_covering_phase_2_skips_the_request_body_checks() {
    for scope in ["allow", "allow:request"] {
        let w = trusting(scope);
        // a truncated body: no own 403, early or in handle (phase 1
        // never reads the body, so the allow is what the full request
        // gets)
        let r = trusted(cut_post(b"an evil prefix"));
        assert!(w.early_verdict(&r).await.is_none(), "{scope}");
        assert_eq!(shape(&w.handle(&r).await), ("allow", None, None, Some(0), Some("60")),
                   "{scope}");
        // a truncated head: the allow was decided on the trimmed head,
        // so the own 403 stays
        let mut r = trusted(cut_post(b"an evil prefix"));
        r.headers_truncated = true;
        let e = w.early_verdict(&r).await.expect("early deny");
        assert_eq!(shape(&e), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None),
                   "{scope}");
        let d = w.handle(&r).await;
        assert_eq!(shape(&d), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None),
                   "{scope}");
        // a coded body: not decoded, so neither the undecodable nor the
        // over-cap 403, nor waf_decode=capped; phase 2 does not run
        for (what, wire, ce) in [
            ("undecodable", b"an evil body, not gzip".to_vec(), "gzip"),
            ("unsupported", gz(b"an evil body"), "aws-chunked"),
            ("past the cap", gz(&evil_at(65536, Some(10))), "gzip"),
            ("decodable", gz(b"an evil body"), "gzip"),
        ] {
            let a = w.handle(&trusted(coded_post(&wire, ce))).await;
            assert_eq!(shape(&a), ("allow", None, None, Some(0), Some("60")),
                       "{scope}: {what}");
            assert_eq!(var(&a, "waf_decode"), None, "{scope}: {what}");
        }
        // the allow's rule not matching: the 403s stay
        let r = cut_post(b"benign prefix");
        let e = w.early_verdict(&r).await.expect("early deny");
        assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None), "{scope}");
        let d = w.handle(&coded_post(b"benign, not gzip", "gzip")).await;
        assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)), "{scope}");
    }
}

/// [`BODY_RULES`] under `engine` plus phase-1 `rules`, as profile `p`.
fn body_waf_with(engine: &str, rules: &str) -> CrsWaf {
    waf(&[("p", &format!("{}{rules}\n", BODY_RULES.replace("{engine}", engine)))], None)
}

/// `r` with a trimmed head (`headers-truncated`).
fn trimmed(mut r: Request) -> Request {
    r.headers_truncated = true;
    r
}

#[tokio::test]
async fn a_trimmed_head_keeps_its_403_whatever_phase_1_decided() {
    // xngin_head_uninspectable trim drops the largest headers, the
    // client picks which: phase 1 ran on what it chose to leave. An
    // allow or a ctl:ruleEngine keyed on a header's absence must not
    // waive the own 403 under a static On
    for rule in [
        r#"SecRule &REQUEST_HEADERS:Cookie "@eq 0" "id:60,phase:1,allow,nolog""#,
        r#"SecRule &REQUEST_HEADERS:Cookie "@eq 0" "id:60,phase:1,allow:request,nolog""#,
        r#"SecRule &REQUEST_HEADERS:Cookie "@eq 0" "id:60,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly""#,
        r#"SecRule &REQUEST_HEADERS:Cookie "@eq 0" "id:60,phase:1,pass,nolog,ctl:ruleEngine=Off""#,
    ] {
        let w = body_waf_with("On", rule);
        // the Cookie went with the trim
        let r = trimmed(cut_post(b"an evil prefix"));
        let e = w.early_verdict(&r).await.expect("early deny");
        assert_eq!(shape(&e), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None),
                   "{rule}");
        let d = w.handle(&r).await;
        assert_eq!(shape(&d), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None),
                   "{rule}");
        let r = trimmed(req("/x", Some("p")));
        assert!(w.early_verdict(&r).await.is_some(), "{rule}");
        assert_eq!(w.handle(&r).await.status, Some(403), "{rule}");
        // a phase-1 rule's own deny still answers first
        let mut r = trimmed(req("/x", Some("p")));
        r.headers.insert("user-agent".into(), vec!["sqlmap/1".into()]);
        let e = w.early_verdict(&r).await.expect("early deny");
        assert_eq!((e.status, var(&e, "waf_rules")), (Some(406), Some("2")), "{rule}");
    }
}

#[tokio::test]
async fn a_trimmed_head_follows_the_static_engine_mode() {
    // DetectionOnly: an allow with the reason, phase 2 still runs
    let w = body_waf("DetectionOnly");
    let r = trimmed(cut_post(b"an evil prefix"));
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(shape(&w.handle(&r).await),
               ("allow", None, Some(HEADERS_TRUNCATED), Some(0), Some("7")));
    // a phase-1 ctl:ruleEngine=On to a client's header could have been
    // dropped by the trim: such a profile keeps the 403
    let w = body_waf_with("DetectionOnly",
        r#"SecRule REQUEST_HEADERS:X-Enforce "@streq 1" "id:61,phase:1,pass,nolog,ctl:ruleEngine=On""#);
    let r = trimmed(coded_post(b"benign", ""));
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None));
    // the untrimmed head without the header: DetectionOnly, no 403
    let r = coded_post(b"an evil body", "");
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(shape(&w.handle(&r).await), ("allow", None, None, Some(0), Some("7")));
    // a phase-2 ctl:ruleEngine=On too
    let w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "DetectionOnly"),
        "SecRule REQUEST_HEADERS:X-Enforce \"@streq 1\" \"id:61,phase:2,pass,nolog,ctl:ruleEngine=On\"\n"))], None);
    let d = w.handle(&trimmed(coded_post(b"benign", ""))).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(HEADERS_TRUNCATED), None, None));
    // Off: nothing runs, so nothing can turn it On
    let w = body_waf_with("Off",
        r#"SecRule REQUEST_HEADERS:X-Enforce "@streq 1" "id:61,phase:1,pass,nolog,ctl:ruleEngine=On""#);
    let r = trimmed(coded_post(b"an evil body", ""));
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(shape(&w.handle(&r).await),
               ("allow", None, Some(HEADERS_TRUNCATED), Some(0), None));
}

#[tokio::test]
async fn allow_phase_skips_no_request_body_check() {
    // allow:phase ends phase 1 only: phase 2 runs, the own 403s stay
    let w = trusting("allow:phase");
    let r = trusted(cut_post(b"benign prefix"));
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&trusted(coded_post(b"benign, not gzip", "gzip"))).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)));
    assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", d.reason);
    let d = w.handle(&trusted(coded_post(&gz(b"an evil body"), "gzip"))).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some("evil body"), Some(0), Some("7")));
}

#[tokio::test]
async fn an_allow_that_only_matched_skips_nothing() {
    // under DetectionOnly the allow of rule 60 only matches; a rule
    // without an id (never in matched_rules) then turns the engine On:
    // phase 2 runs under On, so the truncated body keeps its 403 —
    // crs_waf must not take the last matched allow for one in force
    let w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "DetectionOnly"), r#"
SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,allow,nolog"
SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "phase:1,pass,nolog,ctl:ruleEngine=On"
"#))], None);
    let r = trusted(cut_post(b"benign prefix"));
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(TRUNCATED), None, None));
}

#[tokio::test]
async fn an_allow_sharing_its_id_is_not_taken_for_one_in_force() {
    // two rules of id 60: the one that matched passes, the allow did not
    // match; the id alone cannot tell them apart, so the 403 stays
    let w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "On"), r#"
SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,pass,nolog"
SecRule REQUEST_HEADERS:X-Other "@streq yes" "id:60,phase:1,allow,nolog"
"#))], None);
    let r = trusted(cut_post(b"benign prefix"));
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(TRUNCATED), None, None));
    // the allow first: the lookup must not settle on either rule
    let w = waf(&[("p", &format!("{}{}", BODY_RULES.replace("{engine}", "On"), r#"
SecRule REQUEST_HEADERS:X-Other "@streq yes" "id:60,phase:1,allow,nolog"
SecRule REQUEST_HEADERS:X-Trusted "@streq yes" "id:60,phase:1,pass,nolog"
"#))], None);
    let e = w.early_verdict(&r).await.expect("early deny");
    assert_eq!(shape(&e), ("deny", Some(403), Some(TRUNCATED), None, None));
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some(TRUNCATED), None, None));
}

// ---- a body-side own 403 waived after phase 1 or 3, enforced later ----

/// `SecRuleEngine DetectionOnly`; in phase `{phase}`, `X-Enforce: 1`
/// turns the engine On (rule 61) before the body rule (rule 7 or 5),
/// and `X-Relax: 1` takes it back to DetectionOnly after it (rule 62).
const LATE_ON: &str = r#"
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecResponseBodyAccess On
SecRule {target}:X-Enforce "@streq 1" "id:61,phase:{phase},pass,nolog,ctl:ruleEngine=On"
SecRule REQUEST_BODY "@contains evil" "id:7,phase:2,deny,status:403,msg:'evil body'"
SecRule RESPONSE_BODY "@contains secret" "id:5,phase:4,deny,status:403,msg:'leak'"
SecRule {target}:X-Relax "@streq 1" "id:62,phase:{phase},pass,nolog,ctl:ruleEngine=DetectionOnly"
"#;

/// [`LATE_ON`] keyed on request headers in phase 2, as profile `p`.
fn late_on_request() -> CrsWaf {
    waf(&[("p", &LATE_ON.replace("{target}", "REQUEST_HEADERS").replace("{phase}", "2"))],
        None)
}

/// `r` with each of `headers` set to "1".
fn with(mut r: Request, headers: &[&str]) -> Request {
    for h in headers {
        r.headers.insert(h.to_string(), vec!["1".into()]);
    }
    r
}

#[tokio::test]
async fn a_phase2_ctl_rule_engine_on_keeps_the_truncated_body_403() {
    // phase 1 left the engine in DetectionOnly; a phase-2 rule turned
    // it On, so phase 2 enforced on a prefix: v3 saw the whole body
    let w = late_on_request();
    let r = with(cut_post(b"benign prefix"), &["x-enforce"]);
    assert!(w.early_verdict(&r).await.is_none(), "phase 1 enforces nothing");
    assert_eq!(shape(&w.handle(&r).await), ("deny", Some(403), Some(TRUNCATED), None, None));
    // On again in force only for part of phase 2: still enforced there
    let r = with(cut_post(b"benign prefix"), &["x-enforce", "x-relax"]);
    assert_eq!(shape(&w.handle(&r).await), ("deny", Some(403), Some(TRUNCATED), None, None));
    // a hit in the prefix: the rule's deny
    let r = with(cut_post(b"an evil prefix"), &["x-enforce"]);
    let d = w.handle(&r).await;
    assert_eq!(shape(&d), ("deny", Some(403), Some("evil body"), Some(0), Some("7")));
    // the ctl did not run: the allow with the waived reason, as before
    for (hs, rules) in [(&[][..], None), (&["x-relax"][..], Some("62"))] {
        let r = with(cut_post(b"benign prefix"), hs);
        assert_eq!(shape(&w.handle(&r).await), ("allow", None, Some(TRUNCATED), Some(0), rules),
                   "{hs:?}");
    }
    let a = w.handle(&cut_post(b"an evil prefix")).await;
    assert_eq!(shape(&a), ("allow", None, Some(TRUNCATED), Some(0), Some("7")));
    // a whole body: nothing was waived, nothing to deny
    let r = with(coded_post(b"benign body", ""), &["x-enforce"]);
    assert_eq!(shape(&w.handle(&r).await), ("allow", None, None, Some(0), Some("61")));
}

#[tokio::test]
async fn a_phase2_ctl_rule_engine_on_keeps_the_request_decode_403() {
    let mut w = late_on_request();
    w.decode_request_body = true;
    w.max_decoded = 4096;
    let over = || coded_post(&gz(&evil_at(65536, None)), "gzip");
    let bad = || coded_post(b"benign, not gzip", "gzip");
    for hs in [&["x-enforce"][..], &["x-enforce", "x-relax"]] {
        let d = w.handle(&with(over(), hs)).await;
        assert_eq!(shape(&d), ("deny", Some(403), Some(OVER_CAP), None, None), "{hs:?}");
        assert_eq!(var(&d, "waf_decode"), None);
        let d = w.handle(&with(bad(), hs)).await;
        assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
                   ("deny", Some(403), None), "{hs:?}");
        assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
                "{hs:?}: {:?}", d.reason);
    }
    // the ctl did not run: unchanged
    let a = w.handle(&over()).await;
    assert_eq!(shape(&a), ("allow", None, Some(OVER_CAP), Some(0), None));
    assert_eq!(var(&a, "waf_decode"), Some("capped"));
    let a = w.handle(&bad()).await;
    assert_eq!((a.action.as_str(), a.status), ("allow", None));
    assert!(a.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", a.reason);
}

#[tokio::test]
async fn a_phase4_ctl_rule_engine_on_keeps_the_undecodable_response_403() {
    let w = waf(&[("resp", &LATE_ON.replace("{target}", "RESPONSE_HEADERS")
                   .replace("{phase}", "4"))], None);
    for hs in [&["x-enforce"][..], &["x-enforce", "x-relax"]] {
        let d = w.handle(&with(coded(b"benign, not gzip", "gzip"), hs)).await;
        assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
                   ("deny", Some(403), None), "{hs:?}");
        assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
                "{hs:?}: {:?}", d.reason);
    }
    // a hit in the wire bytes: the rule's deny
    let d = w.handle(&with(coded(b"the secret, not gzip", "gzip"), &["x-enforce"])).await;
    assert_eq!((d.action.as_str(), d.status, var(&d, "waf_rules")),
               ("deny", Some(403), Some("5")));
    // the ctl did not run: phase 4 got the wire bytes, the allow says why
    let a = w.handle(&coded(b"benign, not gzip", "gzip")).await;
    assert_eq!((a.action.as_str(), a.status, var(&a, "waf_rules")), ("allow", None, None));
    assert!(a.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", a.reason);
    // a body that decodes: nothing waived
    let a = w.handle(&with(coded(&gz(b"benign"), "gzip"), &["x-enforce"])).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), Some("61")));
}

#[tokio::test]
async fn a_phase2_ctl_rule_engine_on_counts_in_a_chain_link_and_without_an_id() {
    // a chain link's ctl acts under the starter's id: seen when the
    // chain matched, though rule 62 takes the mode back after it
    let w = body_waf_with("DetectionOnly", r#"
SecRule REQUEST_HEADERS:X-Enforce "@streq 1" "id:61,phase:2,chain,pass,nolog"
    SecRule REQUEST_HEADERS:X-Also "@streq 1" "ctl:ruleEngine=On"
SecRule REQUEST_HEADERS:X-Relax "@streq 1" "id:62,phase:2,pass,nolog,ctl:ruleEngine=DetectionOnly""#);
    let r = with(cut_post(b"benign prefix"), &["x-enforce", "x-also", "x-relax"]);
    assert_eq!(shape(&w.handle(&r).await), ("deny", Some(403), Some(TRUNCATED), None, None));
    for hs in [&["x-enforce", "x-relax"][..], &["x-also", "x-relax"]] {
        let r = with(cut_post(b"benign prefix"), hs);
        assert_eq!(shape(&w.handle(&r).await),
                   ("allow", None, Some(TRUNCATED), Some(0), Some("62")), "{hs:?}");
    }
    // a rule without an id never shows in matched_rules: whether it ran
    // is not seen, so the 403 stays (fail closed)
    let w = body_waf_with("DetectionOnly", r#"
SecRule REQUEST_HEADERS:X-Enforce "@streq 1" "phase:2,pass,nolog,ctl:ruleEngine=On"
SecRule REQUEST_HEADERS:X-Relax "@streq 1" "id:62,phase:2,pass,nolog,ctl:ruleEngine=DetectionOnly""#);
    for hs in [&[][..], &["x-enforce", "x-relax"]] {
        let r = with(cut_post(b"benign prefix"), hs);
        assert_eq!(shape(&w.handle(&r).await), ("deny", Some(403), Some(TRUNCATED), None, None),
                   "{hs:?}");
    }
}
