//! Unit tests for the crs_waf example handler: profile selection via
//! the NOTIFY `vars` KVL, request/response phase wiring, and verdict
//! shape — all against inline SecRule confs (no CRS download needed).

#[allow(dead_code)]
#[path = "../examples/crs_waf/events.rs"]
mod events;
#[path = "../examples/crs_waf/waf.rs"]
mod waf;

use std::collections::HashMap;

use xngin_rs::{AgentHandler, Request, Value};
use zentinel_modsec::ModSecurity;

use waf::CrsWaf;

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
            ModSecurity::from_string(conf).unwrap(),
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
async fn truncated_headers_deny() {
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

fn gz(d: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(),
                                              flate2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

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
async fn replay_deny_keeps_the_decode_step() {
    // the replay's intervention skips phases 3 and 4, but the body is
    // still decoded: an undecodable one gets crs_waf's own 403, and a
    // cut one marks the rule's verdict capped
    let mut w = waf(&[("resp", REPLAY_RULES)], None);
    let d = w.handle(&replay_denied(b"not gzip at all", "gzip")).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(403)));
    assert!(d.reason.as_deref().unwrap_or("").starts_with("crs-waf: undecodable"),
            "{:?}", d.reason);
    assert_eq!(var(&d, "waf_rules"), None);

    w.max_decoded = 4096;
    let d = w.handle(&replay_denied(&gz(&page(16384, None)), "gzip")).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(406)));
    assert_eq!(var(&d, "waf_rules"), Some("2"));
    assert_eq!(var(&d, "waf_decode"), Some("capped"));

    // a plain body: the rule's verdict, phase 4 never ran
    let d = w.handle(&replay_denied(b"the secret page", "")).await;
    assert_eq!((d.action.as_str(), d.status), ("deny", Some(406)));
    assert_eq!(var(&d, "waf_rules"), Some("2"));
    assert_eq!(var(&d, "waf_decode"), None);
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

/// A rule set shaped like CRS v4: phase-1 init of the blocking scores
/// (REQUEST-901), per-rule `inbound/outbound_anomaly_score_pl1`, the
/// phase-2 inbound sum and check (REQUEST-949) and the phase-4
/// outbound sum and check (RESPONSE-959). `TX:anomaly_score` stays
/// unset: CRS fills it only in phase 5.
const CRS_SHAPED: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecAction "id:901,phase:1,pass,nolog,\
setvar:tx.blocking_inbound_anomaly_score=0,\
setvar:tx.blocking_outbound_anomaly_score=0,\
setvar:tx.inbound_anomaly_score_pl1=0,\
setvar:tx.outbound_anomaly_score_pl1=0"
SecRule REQUEST_HEADERS:X-Evil "@streq yes" \
    "id:2,phase:1,pass,log,msg:'evil header',setvar:tx.inbound_anomaly_score_pl1=+5"
SecRule ARGS "@contains evil" \
    "id:1,phase:2,pass,log,msg:'evil arg',setvar:tx.inbound_anomaly_score_pl1=+5"
SecRule ARGS "@contains odd" \
    "id:3,phase:2,pass,log,msg:'odd arg',setvar:tx.inbound_anomaly_score_pl1=+3"
SecAction "id:949060,phase:2,pass,nolog,\
setvar:tx.blocking_inbound_anomaly_score=+%{tx.inbound_anomaly_score_pl1}"
SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge 5" \
    "id:949110,phase:2,deny,status:403,msg:'Inbound Anomaly Score Exceeded'"
SecRule RESPONSE_BODY "@contains secret" \
    "id:5,phase:4,pass,log,msg:'leak',setvar:tx.outbound_anomaly_score_pl1=+4"
SecRule RESPONSE_BODY "@contains notice" \
    "id:6,phase:4,pass,log,msg:'notice',setvar:tx.outbound_anomaly_score_pl1=+2"
SecAction "id:959060,phase:4,pass,nolog,\
setvar:tx.blocking_outbound_anomaly_score=+%{tx.outbound_anomaly_score_pl1}"
SecRule TX:BLOCKING_OUTBOUND_ANOMALY_SCORE "@ge 4" \
    "id:959100,phase:4,deny,status:403,msg:'Outbound Anomaly Score Exceeded'"
"#;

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

/// A POST of `body` on profile `p`, cut short by the engine.
fn cut_post(body: &[u8]) -> Request {
    let mut r = req("/upload", Some("p"));
    r.fields.insert("method".into(), Value::Str("POST".into()));
    r.headers.insert("content-type".into(), vec!["text/plain".into()]);
    r.body = body.to_vec();
    r.body_truncated = true;
    r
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
}

#[tokio::test]
async fn engine_off_lets_own_denies_through() {
    let w = body_waf("Off");
    let r = cut_post(b"an evil prefix");
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(w.handle(&r).await.action, "allow");
    let mut r = req("/x", Some("p"));
    r.headers_truncated = true;
    assert!(w.early_verdict(&r).await.is_none());
    assert_eq!(w.handle(&r).await.action, "allow");
    let w = waf(&[("resp", &RESP_RULES.replace("SecRuleEngine On", "SecRuleEngine Off"))], None);
    let a = w.handle(&coded(b"the secret, not gzip", "gzip")).await;
    assert_eq!((a.action.as_str(), var(&a, "waf_rules")), ("allow", None));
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

/// A POST of `body` on profile `p`; no `content-encoding` header when
/// `ce` is empty.
fn coded_post(body: &[u8], ce: &str) -> Request {
    let mut r = cut_post(body);
    r.body_truncated = false;
    if !ce.is_empty() {
        r.headers.insert("content-encoding".into(), vec![ce.into()]);
    }
    r
}

/// `len` bytes of form-ish text, `evil` at byte offset `at`.
fn evil_at(len: usize, at: Option<usize>) -> Vec<u8> {
    let mut v = vec![b'a'; len];
    if let Some(at) = at {
        v[at..at + 4].copy_from_slice(b"evil");
    }
    v
}

fn zlib(d: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(),
                                                flate2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

#[tokio::test]
async fn decode_request_body_inspects_the_plain_body() {
    let w = decoding("On");
    for (what, wire, ce) in [("gzip", gz(b"an evil body"), "gzip"),
                             ("x-gzip", gz(b"an evil body"), "X-Gzip"),
                             ("deflate", zlib(b"an evil body"), "deflate")] {
        let d = w.handle(&coded_post(&wire, ce)).await;
        assert_eq!(shape(&d), ("deny", Some(403), Some("evil body"), Some(0), Some("7")),
                   "{what}");
        assert_eq!(var(&d, "waf_decode"), None, "{what}");
        let a = w.handle(&coded_post(&gz(b"a benign body"), "gzip")).await;
        assert_eq!(shape(&a), ("allow", None, None, Some(0), None), "{what}");
    }
    // identity or no coding: the body as received
    for ce in ["", "identity", " Identity "] {
        let d = w.handle(&coded_post(b"an evil body", ce)).await;
        assert_eq!((d.action.as_str(), var(&d, "waf_rules")), ("deny", Some("7")), "{ce:?}");
        let a = w.handle(&coded_post(b"a benign body", ce)).await;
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
    // a body of exactly the cap is not cut
    let a = w.handle(&coded_post(&gz(&evil_at(4096, None)), "gzip")).await;
    assert_eq!(shape(&a), ("allow", None, None, Some(0), None));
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
