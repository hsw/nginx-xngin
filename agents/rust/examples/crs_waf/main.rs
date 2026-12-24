//! crs-waf: a real-world xngin agent — OWASP CRS / ModSecurity WAF with
//! a different ruleset per nginx server/location block.
//!
//!   crs_waf --listen unix:/tmp/xngin-waf.sock \
//!           --profile storefront=/etc/crs/storefront.conf \
//!           --profile api-strict=/etc/crs/api-strict.conf \
//!           --default-profile storefront
//!
//! Each --profile name=path loads an independent ModSecurity engine
//! from a conf file that may `Include` a full CRS tree. nginx blocks
//! pick a profile with `xngin_var waf_profile "<name>"` — the var
//! rides the NOTIFY `vars` KVL, so it is config-bound and cannot be
//! spoofed by the client. See docs/multi-vhost.md.
//!
//! Request-phase rules (phases 1+2) run on `http-request` streams —
//! phase-1 hits deny at NOTIFY time before the body finishes uploading.
//! Response-phase rules (phases 3+4, CRS RESPONSE-9xx data-leak rules)
//! run on `http-response` streams for vhosts with `xngin_response on`.
//! Body rules need `xngin_body_inspect on` plus `SecRequestBodyAccess
//! On` in the profile conf. Coded response bodies are decoded up to
//! --max-decoded bytes (default 1 MiB): phase 4 sees that prefix, and
//! the verdict on a body cut there carries `waf_decode=capped`.
//!
//! Request bodies reach phase 2 as received, `Content-Encoding` still
//! applied, as ModSecurity v3 behind nginx sees them. With
//! --decode-request-body (off by default; hardening beyond v3) a coded
//! request body is decoded first, bounded by the same --max-decoded:
//! when the engine enforces (mode `On` after phase 1, a
//! `ctl:ruleEngine` counted), one that decodes past the cap or does not
//! decode (an unknown coding included) is denied 403; under
//! DetectionOnly phase 2 scores the decoded prefix (`waf_decode=capped`)
//! or the wire bytes; under Off nothing is decoded.
//!
//! `--events PATH` (`-` for stdout) appends one ModSecurity v3 JSON
//! audit-log record per relevant transaction (see events.rs).
//! `--events unix:PATH` sends the records to the unix stream socket at
//! PATH (absolute) instead; it need not be there at the start. An
//! address that can never work exits 2. With `--events`, SIGHUP reopens
//! a file (log rotation), and the first SIGTERM or SIGINT stops the
//! agent and waits a bounded time for the queued records; a second one
//! stops waiting. Without it no signal is handled.

#[macro_use]
mod events;
mod waf;

use std::collections::HashMap;
use std::env;
use std::io::Write;
use std::path::Path;
use std::process::exit;
use std::sync::Arc;

use tokio::sync::Notify;

use xngin_rs::Server;
use zentinel_modsec::ModSecurity;

use events::{Audit, STOP};
use waf::{CrsWaf, Profile};

/// Default --max-decoded: 1 MiB of decoded body (response, and request
/// with --decode-request-body).
const DEFAULT_MAX_DECODED: usize = 1 << 20;

fn usage() -> ! {
    eprintln!(
        "usage: crs_waf --listen ADDR --profile NAME=CONF [--profile ...] \\\n\
         \x20      [--policy-var waf_profile] [--default-profile NAME] \\\n\
         \x20      [--max-decoded BYTES] [--decode-request-body] \\\n\
         \x20      [--events PATH|unix:PATH|-] \\\n\
         \x20      [--tls-cert P --tls-key P [--tls-client-ca P]]"
    );
    exit(2);
}

fn main() -> std::io::Result<()> {
    let mut listen = "unix:/tmp/xngin-waf.sock".to_string();
    let mut profiles: Vec<(String, String)> = Vec::new();
    let mut policy_var = "waf_profile".to_string();
    let mut default_profile = None;
    let mut max_decoded = DEFAULT_MAX_DECODED;
    let mut decode_request_body = false;
    let mut cert = None;
    let mut key = None;
    let mut client_ca = None;
    let mut events_to = None;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                listen = args[i + 1].clone();
                i += 1;
            }
            "--profile" => {
                let spec = &args[i + 1];
                match spec.split_once('=') {
                    Some((n, p)) if !n.is_empty() && !p.is_empty() => {
                        profiles.push((n.to_string(), p.to_string()));
                    }
                    _ => {
                        eprintln!("bad --profile '{spec}': want NAME=CONF");
                        exit(2);
                    }
                }
                i += 1;
            }
            "--policy-var" => {
                policy_var = args[i + 1].clone();
                i += 1;
            }
            "--default-profile" => {
                default_profile = Some(args[i + 1].clone());
                i += 1;
            }
            "--max-decoded" => {
                let Some(v) = args.get(i + 1) else { usage() };
                // 0 would leave every coded body uninspected
                max_decoded = match v.parse() {
                    Ok(n) if n > 0 => n,
                    _ => {
                        eprintln!("bad --max-decoded '{v}': want a byte count > 0");
                        usage();
                    }
                };
                i += 1;
            }
            "--decode-request-body" => decode_request_body = true,
            "--events" => {
                let Some(v) = args.get(i + 1) else { usage() };
                events_to = Some(events::address(v).unwrap_or_else(|e| {
                    say!("crs_waf: bad --events: {e}");
                    exit(2);
                }));
                i += 1;
            }
            "--tls-cert" => {
                cert = Some(args[i + 1].clone());
                i += 1;
            }
            "--tls-key" => {
                key = Some(args[i + 1].clone());
                i += 1;
            }
            "--tls-client-ca" => {
                client_ca = Some(args[i + 1].clone());
                i += 1;
            }
            _ => usage(),
        }
        i += 1;
    }

    if profiles.is_empty() {
        eprintln!("no --profile given: need at least one ruleset");
        usage();
    }

    // with --events, the signals are handled from here on, before the
    // rulesets load (slow with a full CRS tree): a rotation or a stop
    // during startup does not kill the agent. Without it SIGHUP and
    // SIGTERM keep their default actions.
    let events_cfg = events_to.map(|to| {
        let stop = Arc::new(Notify::new());
        events::handle_signals(stop.clone());
        (to, stop)
    });

    let mut rulesets = HashMap::new();
    for (name, path) in &profiles {
        match ModSecurity::from_file(path) {
            Ok(m) => {
                eprintln!("profile '{name}': {} rules from {path}",
                          m.rule_count());
                rulesets.insert(name.clone(), Profile::new(m));
            }
            Err(e) => {
                eprintln!("profile '{name}': {path}: {e}");
                exit(1);
            }
        }
    }
    if let Some(d) = &default_profile {
        if !rulesets.contains_key(d) {
            eprintln!("--default-profile '{d}' is not a loaded --profile");
            exit(2);
        }
    }
    let tls = match cert {
        Some(c) => Some(xngin_rs::tls::server_config(
            Path::new(&c),
            Path::new(key.as_deref().expect("--tls-key")),
            client_ca.as_deref().map(Path::new),
        )?),
        None => None,
    };

    // startup errors exit above, before --events is opened; then the
    // writer thread: the handler only try_sends finished records. The
    // handler (through the Server) holds the only sender, so dropping
    // the runtime ends the writer once it drained the queue; main keeps
    // the counts only.
    let (audit, events_run) = match events_cfg {
        Some((to, stop)) => {
            let out = events::open(&to).unwrap_or_else(|e| events::fail(&e));
            let (ev, rx) = events::channel();
            let writer = events::start_writer(rx, out);
            let audit = Audit::new(ev, events::hostname());
            let counts = audit.counts();
            (Some(audit), Some((stop, writer, counts)))
        }
        None => (None, None),
    };

    eprintln!(
        "crs-waf listening on {listen} ({} profiles, policy var '{policy_var}')",
        rulesets.len()
    );
    let mut srv = Server::new(CrsWaf {
        rulesets,
        policy_var,
        default_profile,
        max_decoded,
        decode_request_body,
        audit,
    });
    srv.agent_id = "crs-waf/1.0".into();
    srv.tls = tls;
    // the runtime #[tokio::main] builds
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let Some((stop, writer, counts)) = events_run else {
        return rt.block_on(srv.listen(&listen));
    };
    rt.block_on(async move {
        tokio::select! {
            r = srv.listen(&listen) => {
                if let Err(e) = r {
                    events::fail(&format!("{listen}: {e}"));
                }
            }
            // a diagnostic that blocks (stderr on a full pipe) is
            // bounded by the signal thread's watchdog
            _ = stop.notified() => say!(
                "crs_waf: {}, stopping",
                STOP.get().map_or("a signal", |s| s.1)
            ),
        }
    });
    // stops accepting and ends every conn and stream; with them goes
    // the handler, the last event sender
    drop(rt);
    events::finish(writer, &counts);
    Ok(())
}
