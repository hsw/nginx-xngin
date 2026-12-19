//! crs-waf core: per-request ruleset selection + zentinel-modsec
//! transaction glue. Kept in its own module so tests/crs_waf.rs can
//! `#[path]`-include it without the CLI in main.rs.

use std::borrow::Cow;
use std::collections::HashMap;

use xngin_rs::{AgentHandler, Request, Value, Verdict};
use zentinel_modsec::actions::DisruptiveOutcome;
use zentinel_modsec::engine::phase::Phase;
use zentinel_modsec::engine::ruleset::{CompiledRule, RuleEngineMode};
use zentinel_modsec::engine::CtlDirective;
use zentinel_modsec::parser::{Action, DisruptiveAction};
use zentinel_modsec::{ModSecurity, Transaction};

use crate::events::{score_of, At, Audit, Seen, Stream};

/// crs_waf's own deny of a request body it did not get in full: when
/// [`enforces`] and no [`allowed`] covers phase 2 (see [`own_checks`]),
/// when phase 2 then [`enforced_in`] (`handle`), and always when the
/// profile does not resolve (`early_verdict`).
const TRUNCATED: &str = "crs-waf: request body truncated";
/// crs_waf's own deny of a trimmed head: when the profile's
/// [`head_enforced`] (static mode), and always when the profile does not
/// resolve (`early_verdict`).
const HEADERS_TRUNCATED: &str = "crs-waf: request headers truncated";
/// crs_waf's own deny of a request body that decodes past
/// `--max-decoded` (`--decode-request-body`): when [`enforces`] and no
/// [`allowed`] covers phase 2, or when phase 2 then [`enforced_in`].
const DECODED_OVER: &str = "crs-waf: decoded request body over --max-decoded";

/// One profile: its engine and the facts crs_waf reads from its rules,
/// computed once at load (the rules never change after it).
pub struct Profile {
    pub waf: ModSecurity,
    /// [`head_enforced`].
    head_enforced: bool,
    /// [`keeps_request_body`].
    keeps_request_body: bool,
    /// Every rule id, at its first rule: what [`allowed`] looks up.
    ids: HashMap<String, IdRule>,
    /// The first phase with a rule that has no id and carries a
    /// `ctl:ruleEngine` (see [`allowed`]).
    idless_engine_ctl: Option<Phase>,
    /// Per rule id, the phases (bit `1 << number`) where a rule of that
    /// id, or a link of its chain, carries `ctl:ruleEngine=On` (see
    /// [`enforced_in`]).
    engine_on: HashMap<String, u8>,
    /// The phases where such a rule has no id (a chain without one).
    idless_engine_on: u8,
}

/// The first rule with an id, and the phase of a second one.
struct IdRule {
    phase: Phase,
    /// Its `allow`: None when its disruptive action is not one.
    allow: Option<AllowScope>,
    /// The phase of the next rule with the same id, if any.
    again: Option<Phase>,
}

/// The scope of an `allow`, from the rule's last disruptive action —
/// the library's own `AllowType::of`.
#[derive(Clone, Copy)]
enum AllowScope {
    /// `allow:phase`: no later phase.
    Phase,
    /// `allow:request`: phases 1-2.
    Request,
    /// plain `allow`: every phase but logging.
    All,
}

impl AllowScope {
    fn of(r: &CompiledRule) -> Option<AllowScope> {
        if !matches!(r.on_match.disruptive, Some(DisruptiveOutcome::Allow)) {
            return None;
        }
        let last = r.actions.iter().rev().find_map(|a| match a {
            Action::Disruptive(d) => Some(d),
            _ => None,
        });
        Some(match last {
            Some(DisruptiveAction::AllowRequest) => AllowScope::Request,
            Some(DisruptiveAction::AllowPhase) => AllowScope::Phase,
            _ => AllowScope::All,
        })
    }

    /// Whether it leaves `phase` unevaluated — the library's `covers`.
    fn covers(self, phase: Phase) -> bool {
        match self {
            AllowScope::Request => phase <= Phase::RequestBody,
            AllowScope::Phase => false,
            AllowScope::All => phase != Phase::Logging,
        }
    }
}

impl Profile {
    pub fn new(waf: ModSecurity) -> Profile {
        let set = waf.ruleset();
        let mut ids: HashMap<String, IdRule> = HashMap::new();
        let mut idless_engine_ctl = None;
        let mut engine_on: HashMap<String, u8> = HashMap::new();
        let mut idless_engine_on = 0u8;
        for p in Phase::ALL {
            // the id a chain's links act under: its starter's
            let mut chain: Option<Option<&str>> = None;
            for r in set.rules_for_phase(p) {
                let owner = chain.unwrap_or(r.id.as_deref());
                if carries_ctl(r, |c| matches!(c, CtlDirective::RuleEngine(RuleEngineMode::On))) {
                    match owner {
                        Some(id) => *engine_on.entry(id.to_string()).or_default() |= bit(p),
                        None => idless_engine_on |= bit(p),
                    }
                }
                chain = r.is_chain.then_some(owner);
                match r.id.as_deref() {
                    Some(id) => match ids.get_mut(id) {
                        Some(first) => {
                            first.again.get_or_insert(p);
                        }
                        None => {
                            ids.insert(id.to_string(), IdRule {
                                phase: p,
                                allow: AllowScope::of(r),
                                again: None,
                            });
                        }
                    },
                    None => {
                        if idless_engine_ctl.is_none()
                            && carries_ctl(r, |c| matches!(c, CtlDirective::RuleEngine(_)))
                        {
                            idless_engine_ctl = Some(p);
                        }
                    }
                }
            }
        }
        Profile {
            head_enforced: head_enforced(&waf),
            keeps_request_body: keeps_request_body(&waf),
            ids,
            idless_engine_ctl,
            engine_on,
            idless_engine_on,
            waf,
        }
    }
}

/// What crs_waf's own checks after phase 1 leave of an `http-request`
/// stream when they deny nothing (see [`own_checks`]).
struct Checked {
    /// The engine mode waived the trimmed head's own deny: the allow's
    /// reason, before any body-side one.
    head_waived: bool,
    /// The body-side own deny the engine mode waived (the truncated
    /// body's): the allow's reason unless phase 2 [`enforced_in`].
    body_waived: Option<Cow<'static, str>>,
    /// An [`allowed`] covering phase 2 waives the body checks: nothing
    /// to deny, decode or hand over for it.
    allow_waives_body: bool,
}

/// One xngin WAF agent: a map of named rulesets ("profiles"), each an
/// independent ModSecurity engine built from its own conf file — a full
/// CRS tree or a tuned subset. nginx blocks pick a profile by shipping
/// `xngin_var <policy_var> "<name>"` in the NOTIFY `vars` KVL.
pub struct CrsWaf {
    pub rulesets: HashMap<String, Profile>,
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
                      -> Result<(String, &'a Profile), String> {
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
    fn handle_request(&self, p: &Profile, req: &Request,
                      profile: &str) -> Verdict {
        let waf = &p.waf;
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
        // --decode-request-body (beyond v3, which sees the wire bytes):
        // a coded body phase 2 may get is decoded for it
        let decodes = self.decode_request_body && !req.body.is_empty() && coded(req)
            && p.keeps_request_body;
        let checked = match own_checks(p, &tx, req, decodes) {
            Ok(c) => c,
            Err(reason) => return self.own_deny(at, &tx, reason),
        };
        // body-side reasons only: the head's comes from checked
        let mut waived = checked.body_waived;
        // read after phase 1: a ctl:ruleEngine there counts (the head
        // is whole here, or the mode cannot be On). One of phase 2 is
        // read after it (enforced_in)
        let enforcing = enforces(&tx);
        let mut capped = false;
        // under Off (or an allow) no phase-2 rule runs: the body is not
        // needed. Not gated on keeps_request_body, unlike the response
        // side on its exact keeps_response_body: the transaction's
        // access has no getter, so the library decides whether it keeps
        // the body (a body it drops costs the append only)
        if !req.body.is_empty() && runs(&tx) && !checked.allow_waives_body {
            let mut body = Cow::Borrowed(req.body.as_slice());
            if decodes {
                // phase 2 gets the decoded body. One that decodes past
                // max_decoded or does not decode fails closed when the
                // engine enforces — a cap alone would let ~1 KB of gzip
                // padding hide an attack past it. Not enforcing: the
                // decoded prefix, or the wire bytes (and the 403 after
                // all if phase 2 turns the engine On)
                match decode(req, self.max_decoded) {
                    Ok((plain, cut)) => {
                        if cut {
                            if enforcing {
                                return self.own_deny(at, &tx, DECODED_OVER);
                            }
                            waive(&mut waived, DECODED_OVER);
                            capped = true;
                        }
                        body = plain;
                    }
                    Err(why) => {
                        if enforcing {
                            return self.own_deny(at, &tx, &why);
                        }
                        waive(&mut waived, why);
                    }
                }
            }
            let _ = tx.append_request_body(&body);
        }
        if tx.process_request_body().is_err() {
            return Verdict::deny(500, "crs-waf: body phase error");
        }
        let mut v = match tx.intervention() {
            Some(i) => self.rule_verdict(i, at, &tx),
            // a body-side deny waived before phase 2 stands when phase
            // 2 enforced after all: its rules saw a prefix or a decode
            // fallback, not the body v3 sees
            None => match &waived {
                Some(why) if enforced_in(p, &tx, Phase::RequestBody) => {
                    return self.own_deny(at, &tx, why);
                }
                _ => {
                    let reason = match checked.head_waived {
                        true => Some(HEADERS_TRUNCATED),
                        false => waived.as_deref(),
                    };
                    self.allow_verdict(at, &tx, reason)
                }
            },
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
    fn handle_response(&self, p: &Profile, req: &Request,
                       profile: &str) -> Verdict {
        let waf = &p.waf;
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
        // 3 or 4 after it, the body is not decoded, and the record holds
        // the replay's messages, the deciding one among them
        let replay_denied = tx.intervention().is_some();
        if self.audit.is_some() && !replay_denied {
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
        if phase4_gets_body(p, &tx, req, ct.unwrap_or("")) {
            // XNAP v2: body holds the wire bytes — decode per
            // content-encoding. A body that decodes past max_decoded is
            // inspected up to the cap (as SecResponseBodyLimitAction
            // ProcessPartial) and marked waf_decode=capped. Undecodable
            // bodies fail closed when the engine enforces; else phase 4
            // sees the wire bytes, as v3 (which decodes nothing) does.
            let body = match decode(req, self.max_decoded) {
                Ok((plain, cut)) => {
                    capped = cut;
                    plain
                }
                Err(why) => {
                    if enforces(&tx) {
                        return self.own_deny(at, &tx, &why);
                    }
                    waive(&mut waived, why);
                    Cow::Borrowed(req.body.as_slice())
                }
            };
            let _ = tx.append_response_body(&body);
        }
        if tx.process_response_body().is_err() {
            return Verdict::deny(500, "crs-waf: response body phase error");
        }
        let mut v = match tx.intervention() {
            Some(i) => self.rule_verdict(i, at, &tx),
            // the decode error waived after phase 3 stands when phase 4
            // enforced after all (a ctl:ruleEngine=On there)
            None => match &waived {
                Some(why) if enforced_in(p, &tx, Phase::ResponseBody) => {
                    return self.own_deny(at, &tx, why);
                }
                _ => self.allow_verdict(at, &tx, waived.as_deref()),
            },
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
    /// always wait for `handle`. When no phase-1 rule answered first,
    /// crs_waf's own 403 of a truncated head or body is answered here as
    /// [`own_checks`] says; a profile that does not resolve (or a
    /// phase-1 error) keeps that 403 without a record.
    async fn early_verdict(&self, req: &Request) -> Option<Verdict> {
        if req.msg != "http-request" {
            return None;
        }
        let unchecked = || {
            let reason = if req.headers_truncated {
                HEADERS_TRUNCATED
            } else if req.body_truncated {
                TRUNCATED
            } else {
                return None;
            };
            Some(Verdict::deny(403, reason))
        };
        let Ok((profile, p)) = self.engine_for(req) else {
            return unchecked();
        };
        let Ok(mut tx) = self.tx_request(&p.waf, req, false) else {
            return unchecked();
        };
        if tx.process_request_headers().is_err() {
            return unchecked();
        }
        let at = At::new(req, Stream::Request, &profile, &p.waf);
        if let Some(i) = tx.intervention() {
            return Some(self.rule_verdict(i, at, &tx));
        }
        // None: handle runs phase 1 again and decides (and records)
        match own_checks(p, &tx, req, false) {
            Err(reason) => Some(self.own_deny(at, &tx, reason)),
            Ok(_) => None,
        }
    }

    async fn handle(&self, req: &Request) -> Verdict {
        let (profile, p) = match self.engine_for(req) {
            Ok(v) => v,
            Err(e) => return Verdict::deny(500, &e),
        };
        if req.msg == "http-response" {
            self.handle_response(p, req, &profile)
        } else {
            self.handle_request(p, req, &profile)
        }
    }
}

/// crs_waf's own fail-closed checks of an `http-request` stream after
/// phase 1 answered nothing: `Err` names the own 403, `Ok` what is
/// left (see [`Checked`]). `decodes`: a coded body is to be decoded
/// for phase 2 (`--decode-request-body`). `handle` and `early_verdict`
/// both decide here.
///
/// A trimmed head is denied as [`head_enforced`] says — nothing phase 1
/// decided on it counts; else its reason is waived. A truncated body is
/// denied when [`enforces`] (read after phase 1: a ctl:ruleEngine there
/// counts), unless an [`allowed`] leaves phase 2 unevaluated, as in v3
/// (nothing to deny or decode for it); not enforcing, its reason is
/// waived and phase 2 scores the prefix, as v3's ProcessPartial —
/// `handle` still denies it when phase 2 [`enforced_in`] after all.
fn own_checks(p: &Profile, tx: &Transaction, req: &Request,
              decodes: bool) -> Result<Checked, &'static str> {
    let mut body_waived = None;
    if req.headers_truncated && p.head_enforced {
        return Err(HEADERS_TRUNCATED);
    }
    // never an allow decided on a trimmed head: head_enforced leaves
    // such a head here only where the mode cannot be On after phase 1,
    // so the term is defensive (a ctl:ruleEngine=On it cannot see)
    let allow_waives_body = !req.headers_truncated
        && (req.body_truncated || decodes)
        && allowed(p, tx, Phase::RequestBody);
    if req.body_truncated && !allow_waives_body {
        if enforces(tx) {
            return Err(TRUNCATED);
        }
        waive(&mut body_waived, TRUNCATED);
    }
    Ok(Checked { head_waived: req.headers_truncated, body_waived, allow_waives_body })
}

/// Whether the engine mode in force — `SecRuleEngine`, or a
/// `ctl:ruleEngine` of a rule run so far — is On. crs_waf's own
/// fail-closed denies need it: under DetectionOnly v3 denies nothing,
/// under Off it runs nothing.
fn enforces(tx: &Transaction) -> bool {
    tx.engine_mode() == RuleEngineMode::On
}

/// Whether the engine was On during `phase`, the body phase just run,
/// for a body-side own deny waived before it: the mode in force after
/// it is On ([`enforces`]), or a rule of `phase` carrying
/// `ctl:ruleEngine=On` matched (its id in `matched_rules()`; a later
/// ctl may have taken the mode back, after rules that enforced on what
/// v3 would not have seen). A rule without an id never shows there, so
/// a profile with such a rule in `phase` counts as enforced (fail
/// closed); so does a matched id shared with such a rule. Only asked
/// when a deny was waived (rare), so the matched ids are read then.
fn enforced_in(p: &Profile, tx: &Transaction, phase: Phase) -> bool {
    enforces(tx)
        || p.idless_engine_on & bit(phase) != 0
        || tx.matched_rules().iter()
            .any(|id| p.engine_on.get(id.as_str()).is_some_and(|m| m & bit(phase) != 0))
}

/// `phase`'s bit in a phase set.
fn bit(phase: Phase) -> u8 {
    1 << phase.number()
}

/// Whether a truncated head (`headers-truncated`) is crs_waf's own 403.
/// `xngin_head_uninspectable trim` drops the largest headers, so the
/// client picks which go: phase 1 ran on the head it chose to leave,
/// and nothing decided there — an `allow`, a `ctl:ruleEngine` keyed on
/// a header's absence — counts. The configured `SecRuleEngine` decides
/// instead: On denies, Off runs nothing (no ctl can turn it On), and
/// DetectionOnly denies nothing unless a request-phase rule carries
/// `ctl:ruleEngine=On` — the header it keys on may be one the trim
/// dropped, so such a profile denies (fail closed; also when that rule
/// would not have matched). Read once, into [`Profile`].
fn head_enforced(waf: &ModSecurity) -> bool {
    let set = waf.ruleset();
    match set.engine_mode() {
        RuleEngineMode::On => true,
        RuleEngineMode::Off => false,
        RuleEngineMode::DetectionOnly => [Phase::RequestHeaders, Phase::RequestBody]
            .into_iter()
            .flat_map(|p| set.rules_for_phase(p))
            .any(|r| carries_ctl(r, |c| matches!(c, CtlDirective::RuleEngine(RuleEngineMode::On)))),
    }
}

/// Whether the engine mode in force (as in [`enforces`]) is not Off:
/// under Off no rule runs, so a body is neither decoded nor handed
/// over.
fn runs(tx: &Transaction) -> bool {
    tx.engine_mode() != RuleEngineMode::Off
}

/// Whether an `allow` leaves `phase` unevaluated: zentinel-modsec 0.19
/// (as v3, src/rules_set.cc) keeps the allow private, so it is inferred
/// from what is public. A disruptive `allow` runs only under On and ends
/// its phase; while its scope covers the next phases (plain `allow`:
/// every phase but logging; `allow:request`: phases 1-2; `allow:phase`:
/// none) they run no rule, so it is still the last matched rule when
/// `phase` begins. Hence: the engine is On, the last id in
/// `matched_rules()` names exactly one rule of an earlier phase, that
/// rule's disruptive action is an allow (a chain's starter holds it),
/// and its last disruptive action covers `phase` — the library's own
/// `AllowType::of`/`covers`. Fails closed (false) when the lookup is
/// ambiguous (a duplicate id), and when a rule without an id (never in
/// `matched_rules()`) could have turned the engine On after an allow
/// that only matched under DetectionOnly: a false "in force" would let
/// through what an own 403 denies. The rules are read once, into
/// [`Profile`]; the last match and the mode are the transaction's.
fn allowed(p: &Profile, tx: &Transaction, phase: Phase) -> bool {
    if !enforces(tx) {
        return false;
    }
    let Some(last) = tx.matched_rules().last() else {
        return false;
    };
    if p.idless_engine_ctl.is_some_and(|q| q < phase) {
        return false;
    }
    let Some(r) = p.ids.get(last.as_str()) else {
        return false;
    };
    // exactly one rule with that id before `phase`
    r.phase < phase
        && r.again.is_none_or(|q| q >= phase)
        && r.allow.is_some_and(|a| a.covers(phase))
}

/// Whether phase 4 gets the response body: it has one, the replay and
/// phase 3 denied nothing (the library runs no phase 4 after an
/// intervention: the rule's verdict stands), the mode in force is not
/// Off (read after phase 3: a ctl there counts), the library keeps it
/// ([`keeps_response_body`]), and no [`allowed`] of phases 1-3 leaves
/// phase 4 unevaluated (only asked for a coded body: a plain one is
/// handed over for the library to skip; the operator's allow stands) —
/// v3 never reads a body it does not inspect, so crs_waf does not
/// decode it to fail on it.
fn phase4_gets_body(p: &Profile, tx: &Transaction, req: &Request, ct: &str) -> bool {
    !req.body.is_empty()
        && tx.intervention().is_none()
        && runs(tx)
        && keeps_response_body(&p.waf, ct)
        && !(coded(req) && allowed(p, tx, Phase::ResponseBody))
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

/// Whether phase 2 may get the request body: under
/// `SecRequestBodyAccess On`, or under Off in a profile with a phase-1
/// rule carrying `ctl:requestBodyAccess=On` (the library reads the
/// transaction's access when the body is appended and when phase 2
/// starts, so only a phase-1 ctl turns it On in time). zentinel-modsec
/// 0.19 has no getter for the transaction's access, so whether such a
/// ctl ran is not seen, nor a phase-1 `ctl:requestBodyAccess=Off`
/// under On: a body the library then drops is still decoded, and still
/// gets crs_waf's own 403 (engine enforcing) when it decodes past the
/// cap or does not decode — fail closed, never a body phase 2 reads
/// undecoded. Read once, into [`Profile`].
fn keeps_request_body(waf: &ModSecurity) -> bool {
    let set = waf.ruleset();
    set.body_config().request_access
        || set.rules_for_phase(Phase::RequestHeaders).iter().any(|r| {
            carries_ctl(r, |c| matches!(c, CtlDirective::RequestBodyAccess(true)))
        })
}

/// Whether rule `r` carries a `ctl` that `f` picks.
fn carries_ctl(r: &CompiledRule, f: impl Fn(&CtlDirective) -> bool) -> bool {
    r.on_match.control_ops.iter().any(|c| f(&CtlDirective::parse(c)))
}

/// Keep the first own deny the engine mode waived: the allow carries
/// that one.
fn waive(waived: &mut Option<Cow<'static, str>>, reason: impl Into<Cow<'static, str>>) {
    if waived.is_none() {
        *waived = Some(reason.into());
    }
}

/// Whether the message names a `content-encoding` to decode: an entry
/// that is not empty or `identity`, trimmed, any case — the identity
/// rule of the SDK's `coding()` (src/decode.rs): change one, change the
/// other. A message without one is inspected as received, without the
/// copy `decoded_prefix` makes; unlike there, several entries that are
/// all identity are no coding either. Several entries of which one
/// names a coding go to `decoded_prefix`, which takes them for
/// undecodable.
fn coded(req: &Request) -> bool {
    req.headers.get("content-encoding").is_some_and(|vs| {
        vs.iter().any(|v| {
            let t = v.trim();
            !(t.is_empty() || t.eq_ignore_ascii_case("identity"))
        })
    })
}

/// The body to inspect: as received when it names no coding (see
/// [`coded`]), else decoded up to `max` and whether `max` cut it; the
/// decode error as crs_waf's own deny reason.
fn decode(req: &Request, max: usize) -> Result<(Cow<'_, [u8]>, bool), String> {
    if !coded(req) {
        return Ok((Cow::Borrowed(req.body.as_slice()), false));
    }
    match req.decoded_prefix(max) {
        Ok((plain, cut)) => Ok((Cow::Owned(plain), cut)),
        Err(e) => Err(format!("crs-waf: {e}")),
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

/// `http-version` is "1.0"/"1.1"/"2.0"/"3.0"; modsec wants a protocol
/// string.
fn protocol(req: &Request) -> String {
    match req.get("http-version") {
        Some(v) if v.starts_with("HTTP/") => v.to_string(),
        Some(v) => format!("HTTP/{v}"),
        None => "HTTP/1.1".into(),
    }
}
