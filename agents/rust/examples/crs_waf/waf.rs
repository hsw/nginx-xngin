//! crs-waf core: per-request ruleset selection + zentinel-modsec
//! transaction glue. Kept in its own module so tests/crs_waf.rs can
//! `#[path]`-include it without the CLI in main.rs.

use std::collections::HashMap;

use xngin_rs::{AgentHandler, Request, Value, Verdict};
use zentinel_modsec::engine::ruleset::RuleEngineMode;
use zentinel_modsec::{ModSecurity, Transaction};

use crate::events::{score_of, At, Audit, Seen, Stream};

/// crs_waf's own deny of a request body it did not get in full (only
/// when the engine enforces, see [`enforces`]).
const TRUNCATED: &str = "crs-waf: request body truncated";
const HEADERS_TRUNCATED: &str = "crs-waf: request headers truncated";
/// crs_waf's own deny of a request body that decodes past
/// `--max-decoded` (`--decode-request-body`, only when the engine
/// enforces).
const DECODED_OVER: &str = "crs-waf: decoded request body over --max-decoded";

/// One xngin WAF agent: a map of named rulesets ("profiles"), each an
/// independent ModSecurity engine built from its own conf file — a full
/// CRS tree or a tuned subset. nginx blocks pick a profile by shipping
/// `xngin_var <policy_var> "<name>"` in the NOTIFY `vars` KVL.
pub struct CrsWaf {
    pub rulesets: HashMap<String, ModSecurity>,
    /// NOTIFY `vars` key carrying the profile name (default
    /// "waf_profile").
    pub policy_var: String,
    /// Profile used when the var is absent or empty.
    pub default_profile: Option<String>,
    /// Decoded-size bound for coded response bodies, and with
    /// `decode_request_body` for coded request bodies (XNAP v2: BODY
    /// frames carry wire bytes — the decoded plaintext is unbounded
    /// without this). Phase 4 sees at most this many decoded bytes; a
    /// request body that decodes past it is denied when the engine
    /// enforces, else phase 2 sees this many.
    pub max_decoded: usize,
    /// `--decode-request-body`: decode a coded request body before phase
    /// 2, also bounded by `max_decoded` (off: phase 2 sees the wire
    /// bytes, as v3 behind nginx does).
    pub decode_request_body: bool,
    /// The event log (`--events`): a record per relevant decision. None:
    /// no record is built.
    pub audit: Option<Audit>,
}

impl CrsWaf {
    /// Resolve the request's profile to a loaded engine. Missing or
    /// unknown profiles fail closed: a WAF that can't find its rules
    /// must not silently pass traffic.
    fn engine_for<'a>(&'a self, req: &Request)
                      -> Result<(String, &'a ModSecurity), String> {
        let name = match var_of(req, &self.policy_var) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => match &self.default_profile {
                Some(d) => d.clone(),
                None => {
                    return Err(format!(
                        "crs-waf: no {} var and no default profile",
                        self.policy_var))
                }
            },
        };
        match self.rulesets.get(&name) {
            Some(m) => Ok((name, m)),
            None => Err(format!("crs-waf: unknown profile '{name}'")),
        }
    }

    /// Populate a transaction's request context: addresses, URI, method,
    /// protocol and request headers — everything phase-1 rules see.
    /// Header pairs come from the request `headers` KVL on
    /// `http-request` and from `req-headers` on `http-response`.
    fn tx_request(&self, waf: &ModSecurity, req: &Request,
                  response_stream: bool) -> zentinel_modsec::Result<Transaction> {
        let mut tx = waf.new_transaction();
        if let Some(ip) = req.get_ip("src-ip") {
            tx.set_client_addr(&ip.to_string(), u16_of(req, "src-port"));
        }
        if let Some(ip) = req.get_ip("dst-ip") {
            tx.set_server_addr(&ip.to_string(), u16_of(req, "dst-port"));
        }
        if let Some(host) = req.get("host") {
            if !host.is_empty() {
                tx.set_server_name(host);
            }
        }
        tx.process_uri(
            req.get("uri").unwrap_or("/"),
            req.get("method").unwrap_or("GET"),
            &protocol(req),
        )?;
        if response_stream {
            if let Some(Value::Kvl(pairs)) = req.fields.get("req-headers") {
                for (k, v) in pairs {
                    if let Value::Str(s) = v {
                        tx.add_request_header(k, s)?;
                    }
                }
            }
        } else {
            for (k, vs) in &req.headers {
                for v in vs {
                    tx.add_request_header(k, v)?;
                }
            }
        }
        Ok(tx)
    }

    /// Offer the event log the record of a decision (see
    /// `Audit::offer`); `rule_phase`: the phase of a rule intervention
    /// that made `v`, `reason`: crs_waf's own deny reason.
    fn offer(&self, at: At<'_>, tx: &Transaction, v: &Verdict,
             rule_phase: Option<u8>, reason: Option<&str>) {
        if let Some(a) = &self.audit {
            a.offer(&Seen { at, tx, verdict: v, phase: rule_phase, reason });
        }
    }

    /// A rule intervention's verdict, offered to the event log.
    fn rule_verdict(&self, itv: &zentinel_modsec::Intervention, at: At<'_>,
                    tx: &Transaction) -> Verdict {
        let v = self.deny_of(itv, tx, at);
        self.offer(at, tx, &v, Some(itv.phase.number()), None);
        v
    }

    /// crs_waf's own 403 (no rule made it), offered to the event log.
    fn own_deny(&self, at: At<'_>, tx: &Transaction, reason: &str) -> Verdict {
        let v = Verdict::deny(403, reason);
        self.offer(at, tx, &v, None, Some(reason));
        v
    }

    /// The allow verdict, offered to the event log; `reason`: the own
    /// deny the engine mode waived (see [`enforces`]), carried as the
    /// allow's reason (`$xngin_reason`) and in its record.
    fn allow_verdict(&self, at: At<'_>, tx: &Transaction,
                     reason: Option<&str>) -> Verdict {
        let mut v = self.allow_of(tx, at);
        v.reason = reason.map(str::to_string);
        self.offer(at, tx, &v, None, reason);
        v
    }

    /// Turn a modsec intervention into a verdict. XNAP has no
    /// connection-drop action, so `drop_connection` collapses to deny.
    fn deny_of(&self, itv: &zentinel_modsec::Intervention,
               tx: &Transaction, at: At<'_>) -> Verdict {
        let mut v = if let Some(url) = &itv.url {
            let mut v = Verdict {
                action: "redirect".into(),
                location: Some(url.clone()),
                ..Default::default()
            };
            v.status = Some(if itv.status == 0 { 302 } else { itv.status as i32 });
            v
        } else {
            let reason = itv.log.clone().unwrap_or_else(|| {
                format!("crs-waf: rules {}", itv.rule_ids.join(","))
            });
            let status = if itv.status == 0 { 403 } else { itv.status as i32 };
            Verdict::deny(status, &reason)
        };
        v.score = Some(score_of(tx, Some(itv.phase.number()), at.stream));
        v.vars.push(("waf_profile".into(), at.profile.into()));
        v.vars.push(("waf_rules".into(), itv.rule_ids.join(",")));
        v
    }

    /// Allow verdict annotated with the stream's score and any rules
    /// that matched under DetectionOnly.
    fn allow_of(&self, tx: &Transaction, at: At<'_>) -> Verdict {
        let mut v = Verdict::allow();
        v.score = Some(score_of(tx, None, at.stream));
        v.vars.push(("waf_profile".into(), at.profile.into()));
        if !tx.matched_rules().is_empty() {
            v.vars.push(("waf_rules".into(), tx.matched_rules().join(",")));
        }
        v
    }

    /// http-request: phases 1+2. `process_request_body` runs even with
    /// no body — CRS ARGS/query rules are phase:2 and only evaluate
    /// there.
    fn handle_request(&self, waf: &ModSecurity, req: &Request,
                      profile: &str) -> Verdict {
        let mut tx = match self.tx_request(waf, req, false) {
            Ok(t) => t,
            Err(e) => return Verdict::deny(500, &format!("crs-waf: {e}")),
        };
        if tx.process_request_headers().is_err() {
            return Verdict::deny(500, "crs-waf: header phase error");
        }
        let at = At::new(req, Stream::Request, profile, waf);
        if let Some(i) = tx.intervention() {
            return self.rule_verdict(i, at, &tx);
        }
        // read after phase 1: a ctl:ruleEngine there counts
        let enforcing = enforces(&tx);
        let mut waived: Option<String> = None;
        if req.headers_truncated {
            // the engine dropped headers to fit the frame cap: rules
            // on them never saw them — deny fail-closed
            if enforcing {
                return self.own_deny(at, &tx, HEADERS_TRUNCATED);
            }
            waived = Some(HEADERS_TRUNCATED.into());
        }
        if req.body_truncated {
            // phase-2 rules can't be fully evaluated on a truncated
            // body — deny fail-closed instead of scoring a prefix.
            // Not enforcing: score the prefix, as v3's ProcessPartial
            if enforcing {
                return self.own_deny(at, &tx, TRUNCATED);
            }
            waived = waived.or(Some(TRUNCATED.into()));
        }
        let mut capped = false;
        if !req.body.is_empty() {
            if self.decode_request_body && coded(req) && keeps_request_body(waf) {
                // --decode-request-body (beyond v3, which sees the wire
                // bytes): phase 2 gets the decoded body. One that
                // decodes past max_decoded or does not decode fails
                // closed when the engine enforces — a cap alone would
                // let ~1 KB of gzip padding hide an attack past it.
                // Not enforcing: the decoded prefix, or the wire bytes
                match req.decoded_prefix(self.max_decoded) {
                    Ok((plain, cut)) => {
                        if cut {
                            if enforcing {
                                return self.own_deny(at, &tx, DECODED_OVER);
                            }
                            waived = waived.or(Some(DECODED_OVER.into()));
                            capped = true;
                        }
                        let _ = tx.append_request_body(&plain);
                    }
                    Err(e) => {
                        let why = format!("crs-waf: {e}");
                        if enforcing {
                            return self.own_deny(at, &tx, &why);
                        }
                        waived = waived.or(Some(why));
                        let _ = tx.append_request_body(&req.body);
                    }
                }
            } else {
                let _ = tx.append_request_body(&req.body);
            }
        }
        if tx.process_request_body().is_err() {
            return Verdict::deny(500, "crs-waf: body phase error");
        }
        let mut v = match tx.intervention() {
            Some(i) => self.rule_verdict(i, at, &tx),
            None => self.allow_verdict(at, &tx, waived.as_deref()),
        };
        if capped {
            v.vars.push(("waf_decode".into(), "capped".into()));
        }
        v
    }

    /// http-response (`xngin_response on`): rebuild request context
    /// from `req-headers`, then run response phases 3+4 — CRS
    /// RESPONSE-9xx data-leak rules live there. An intervention
    /// discards the held response and denies.
    fn handle_response(&self, waf: &ModSecurity, req: &Request,
                       profile: &str) -> Verdict {
        let mut tx = match self.tx_request(waf, req, true) {
            Ok(t) => t,
            Err(e) => return Verdict::deny(500, &format!("crs-waf: {e}")),
        };
        if tx.process_request_headers().is_err()
            || tx.process_request_body().is_err()
        {
            return Verdict::deny(500, "crs-waf: request replay error");
        }
        let mut at = At::new(req, Stream::Response, profile, waf);
        // the response record's messages and matches come after these
        // (read only for the event log: reading publishes them). A
        // replay that denies (the request stream ran no crs_waf, or
        // failed open) keeps its intervention: the library runs no phase
        // 3 or 4 after it, the decode step still runs as without the
        // log, and the record holds the replay's messages, the deciding
        // one among them
        if self.audit.is_some() && tx.intervention().is_none() {
            at.skip = tx.messages().len();
            at.skip_rules = tx.matched_rules().len();
        }
        for (k, vs) in &req.headers {
            for v in vs {
                if tx.add_response_header(k, v).is_err() {
                    return Verdict::deny(500, "crs-waf: response header error");
                }
            }
        }
        // Content-Type rides its own NOTIFY field, not `headers`:
        // phase 3 and SecResponseBodyMimeType read it from the header
        // (the last one added)
        let ct = match req.headers.get("content-type") {
            Some(vs) => vs.last().map(String::as_str),
            None => {
                let ct = req.get("content-type");
                if let Some(ct) = ct {
                    if tx.add_response_header("Content-Type", ct).is_err() {
                        return Verdict::deny(500, "crs-waf: response header error");
                    }
                }
                ct
            }
        };
        // RESPONSE_STATUS / RESPONSE_PROTOCOL; a NOTIFY without a
        // usable status leaves RESPONSE_STATUS at "0"
        if let Some(Value::Uint(s)) = req.fields.get("status") {
            if let Ok(s) = u16::try_from(*s) {
                tx.set_response_status(s, response_protocol(req));
            }
        }
        if tx.process_response_headers().is_err() {
            return Verdict::deny(500, "crs-waf: response phase error");
        }
        let mut capped = false;
        let mut waived = None;
        // a body the library does not keep is not decoded: phase 4 runs
        // without it, and v3 never reads it to fail on it
        if !req.body.is_empty() && keeps_response_body(waf, ct.unwrap_or("")) {
            // XNAP v2: body holds the wire bytes — decode per
            // content-encoding. A body that decodes past max_decoded is
            // inspected up to the cap (as SecResponseBodyLimitAction
            // ProcessPartial) and marked waf_decode=capped. Undecodable
            // bodies fail closed when the engine enforces; else phase 4
            // sees the wire bytes, as v3 (which decodes nothing) does.
            match req.decoded_prefix(self.max_decoded) {
                Ok((plain, truncated)) => {
                    let _ = tx.append_response_body(&plain);
                    capped = truncated;
                }
                Err(e) => {
                    let why = format!("crs-waf: {e}");
                    if enforces(&tx) {
                        return self.own_deny(at, &tx, &why);
                    }
                    let _ = tx.append_response_body(&req.body);
                    waived = Some(why);
                }
            }
        }
        if tx.process_response_body().is_err() {
            return Verdict::deny(500, "crs-waf: response body phase error");
        }
        let mut v = match tx.intervention() {
            Some(i) => self.rule_verdict(i, at, &tx),
            None => self.allow_verdict(at, &tx, waived.as_deref()),
        };
        if capped {
            v.vars.push(("waf_decode".into(), "capped".into()));
        }
        v
    }
}

#[async_trait::async_trait]
impl AgentHandler for CrsWaf {
    /// Early deny: phase-1 rules (protocol enforcement, header rules)
    /// can answer at NOTIFY time — the body upload is cut short and
    /// `handle` never runs on that stream. Phase-2 (ARGS/body) rules
    /// always wait for `handle`. A truncated head or body is crs_waf's
    /// own 403 here when no phase-1 rule answered first and the engine
    /// enforces; a profile that does not resolve (or a phase-1 error)
    /// keeps that 403 without a record.
    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        if req.msg != "http-request" {
            return None;
        }
        let truncated = if req.headers_truncated {
            Some(HEADERS_TRUNCATED)
        } else if req.body_truncated {
            Some(TRUNCATED)
        } else {
            None
        };
        let unchecked = || truncated.map(|reason| Verdict::deny(403, reason));
        let Ok((profile, waf)) = self.engine_for(req) else {
            return unchecked();
        };
        let Ok(mut tx) = self.tx_request(waf, req, false) else {
            return unchecked();
        };
        if tx.process_request_headers().is_err() {
            return unchecked();
        }
        let at = At::new(req, Stream::Request, &profile, waf);
        if let Some(i) = tx.intervention() {
            return Some(self.rule_verdict(i, at, &tx));
        }
        // None: handle runs phase 1 again and decides (and records)
        match truncated {
            Some(reason) if enforces(&tx) => Some(self.own_deny(at, &tx, reason)),
            _ => None,
        }
    }

    async fn handle(&self, req: &Request) -> Verdict {
        let (profile, waf) = match self.engine_for(req) {
            Ok(v) => v,
            Err(e) => return Verdict::deny(500, &e),
        };
        if req.msg == "http-response" {
            self.handle_response(waf, req, &profile)
        } else {
            self.handle_request(waf, req, &profile)
        }
    }
}

/// Whether crs_waf's own fail-closed denies (a truncated head or body,
/// an undecodable response body) apply: only when the engine mode in
/// force — `SecRuleEngine`, or a `ctl:ruleEngine` of a rule run so far —
/// is On. Under DetectionOnly v3 denies nothing, under Off it runs
/// nothing; crs_waf then goes on with what it got.
fn enforces(tx: &Transaction) -> bool {
    tx.engine_mode() == RuleEngineMode::On
}

/// Whether phase 4 gets the response body of Content-Type `ct`: not
/// under `SecResponseBodyAccess Off`, nor for a media type outside a
/// `SecResponseBodyMimeType` list. Mirrors zentinel-modsec's own check
/// in `append_response_body` (which drops such a body); phase 4 runs
/// either way, as in libmodsecurity v3.0.18 and 2.x.
fn keeps_response_body(waf: &ModSecurity, ct: &str) -> bool {
    let c = waf.ruleset().body_config();
    let media = ct.split(';').next().unwrap_or("").trim();
    c.response_access
        && (c.response_mime_types.is_empty()
            || c.response_mime_types.iter().any(|t| t.eq_ignore_ascii_case(media)))
}

/// Whether phase 2 gets the request body: not under
/// `SecRequestBodyAccess Off`, where zentinel-modsec drops it. A phase-1
/// `ctl:requestBodyAccess` is not seen: zentinel-modsec 0.19 has no
/// getter for it.
fn keeps_request_body(waf: &ModSecurity) -> bool {
    waf.ruleset().body_config().request_access
}

/// Whether the request names a `content-encoding` to decode: any value
/// but none, an empty one or `identity` (a body with neither is
/// appended as received, not copied).
fn coded(req: &Request) -> bool {
    match req.headers.get("content-encoding").map(Vec::as_slice) {
        None | Some([]) => false,
        Some([v]) => {
            let t = v.trim();
            !(t.is_empty() || t.eq_ignore_ascii_case("identity"))
        }
        Some(_) => true,
    }
}

/// A `vars` KVL field lookup.
fn var_of<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k == name {
                if let Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn u16_of(req: &Request, name: &str) -> u16 {
    match req.fields.get(name) {
        Some(Value::Uint(u)) => *u as u16,
        Some(Value::Int(i)) => *i as u16,
        _ => 0,
    }
}

/// RESPONSE_PROTOCOL as the ModSecurity-nginx connector passes it:
/// nginx answers every HTTP/1.x request with HTTP/1.1, HTTP/2 and
/// HTTP/3 requests with their own version.
pub fn response_protocol(req: &Request) -> &'static str {
    match req.get("http-version") {
        Some("2.0") => "HTTP 2.0",
        Some("3.0") => "HTTP 3.0",
        _ => "HTTP 1.1",
    }
}

/// `http-version` is "1.0"/"1.1"/"2"; modsec wants a protocol string.
fn protocol(req: &Request) -> String {
    match req.get("http-version") {
        Some(v) if v.starts_with("HTTP/") => v.to_string(),
        Some(v) => format!("HTTP/{v}"),
        None => "HTTP/1.1".into(),
    }
}
