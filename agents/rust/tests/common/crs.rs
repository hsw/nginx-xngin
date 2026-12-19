//! Fixtures shared by the crs_waf test crates (`tests/crs_waf.rs`,
//! `tests/crs_waf_events.rs`): a CRS v4-shaped rule set and request
//! bodies on profile `p`. Encoders come from `common/mod.rs`.

use xngin_rs::{Request, Value};

/// A rule set shaped like CRS v4's scoring: the phase-1 init of the
/// blocking scores (REQUEST-901), per-rule
/// `inbound/outbound_anomaly_score_pl1`, the blocking sums of
/// REQUEST-949 (phase 1, then reset and summed again in phase 2, where
/// the inbound check denies) and of RESPONSE-959 (phase 3, then reset
/// and summed again in phase 4, where the outbound check denies).
/// `TX:anomaly_score` stays unset: CRS fills it only in phase 5.
pub const CRS_SHAPED: &str = r#"
SecRuleEngine On
SecResponseBodyAccess On
SecAction "id:901,phase:1,pass,nolog,\
setvar:tx.blocking_inbound_anomaly_score=0,\
setvar:tx.blocking_outbound_anomaly_score=0,\
setvar:tx.inbound_anomaly_score_pl1=0,\
setvar:tx.outbound_anomaly_score_pl1=0"
SecRule REQUEST_HEADERS:X-Evil "@streq yes" \
    "id:2,phase:1,pass,log,msg:'evil header',setvar:tx.inbound_anomaly_score_pl1=+5"
SecAction "id:949052,phase:1,pass,nolog,\
setvar:tx.blocking_inbound_anomaly_score=+%{tx.inbound_anomaly_score_pl1}"
SecRule ARGS "@contains evil" \
    "id:1,phase:2,pass,log,msg:'evil arg',setvar:tx.inbound_anomaly_score_pl1=+5"
SecRule ARGS "@contains odd" \
    "id:3,phase:2,pass,log,msg:'odd arg',setvar:tx.inbound_anomaly_score_pl1=+3"
SecAction "id:949059,phase:2,pass,nolog,setvar:tx.blocking_inbound_anomaly_score=0"
SecAction "id:949060,phase:2,pass,nolog,\
setvar:tx.blocking_inbound_anomaly_score=+%{tx.inbound_anomaly_score_pl1}"
SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge 5" \
    "id:949110,phase:2,deny,status:403,msg:'Inbound Anomaly Score Exceeded'"
SecRule RESPONSE_HEADERS:X-Leak "@streq yes" \
    "id:8,phase:3,pass,log,msg:'leak header',setvar:tx.outbound_anomaly_score_pl1=+1"
SecAction "id:959052,phase:3,pass,nolog,\
setvar:tx.blocking_outbound_anomaly_score=+%{tx.outbound_anomaly_score_pl1}"
SecRule RESPONSE_BODY "@contains secret" \
    "id:5,phase:4,pass,log,msg:'leak',setvar:tx.outbound_anomaly_score_pl1=+4"
SecRule RESPONSE_BODY "@contains notice" \
    "id:6,phase:4,pass,log,msg:'notice',setvar:tx.outbound_anomaly_score_pl1=+2"
SecAction "id:959059,phase:4,pass,nolog,setvar:tx.blocking_outbound_anomaly_score=0"
SecAction "id:959060,phase:4,pass,nolog,\
setvar:tx.blocking_outbound_anomaly_score=+%{tx.outbound_anomaly_score_pl1}"
SecRule TX:BLOCKING_OUTBOUND_ANOMALY_SCORE "@ge 4" \
    "id:959100,phase:4,deny,status:403,msg:'Outbound Anomaly Score Exceeded'"
"#;

/// A `text/plain` POST to `/upload` of `body` on profile `p`, cut
/// short by the engine (`body-truncated`).
pub fn cut_post(body: &[u8]) -> Request {
    let mut r = Request {
        msg: "http-request".into(),
        body: body.to_vec(),
        body_truncated: true,
        ..Default::default()
    };
    r.fields.insert("method".into(), Value::Str("POST".into()));
    r.fields.insert("uri".into(), Value::Str("/upload".into()));
    r.fields.insert(
        "vars".into(),
        Value::Kvl(vec![("waf_profile".into(), Value::Str("p".into()))]),
    );
    r.headers
        .insert("content-type".into(), vec!["text/plain".into()]);
    r
}

/// [`cut_post`] of `wire` in full, coded `ce` (no `content-encoding`
/// header when `ce` is empty).
pub fn coded_post(wire: &[u8], ce: &str) -> Request {
    let mut r = cut_post(wire);
    r.body_truncated = false;
    if !ce.is_empty() {
        r.headers.insert("content-encoding".into(), vec![ce.into()]);
    }
    r
}
