# Multi-vhost agent policies

Running one nginx instance with many virtual hosts against a shared
fleet of xngin agents, where each vhost gets its own rules/policy.
The config model splits cleanly along that line:

- **the fleet** is defined once at `http{}` (`xngin_agent_group`) —
  a named conn pool of agent servers, shared by every vhost that
  references it;
- **the policy wiring** is all location-conf — every `xngin_*`
  directive except the `http{}`-only group/cache/ban-store definitions
  and the `server{}`-only TLS knobs (`xngin_tls_inspect`,
  `xngin_h2_inspect`, `xngin_tcp_inspect`, `xngin_tls_deny`; §below) is
  legal in `server{}` and `location{}` only — not `http{}`, there is no
  http-wide policy default — and inherits downward (server → location),
  so each vhost picks its own group,
  timeouts, fail mode, body handling, cache key, and forwarded vars;
- **the rules themselves live in the agent**. The engine ships enough
  per-request context (`host`, `sni`, `uri`, TLS info, plus arbitrary
  `xngin_var` KVs) for one agent to select the right ruleset.

## One fleet, many vhosts

```nginx
http {
    xngin_agent_group fleet {
        server 10.0.0.11:9000;
        server 10.0.0.12:9000 weight=2;
        server 10.0.0.13:9000 backup resolve;
        keepalive 4;
        balance hash $binary_remote_addr;
    }

    xngin_cache_zone verdicts:16m;
    xngin_ip_bans shared:bans:4m;
    xngin_ja4_bans shared:bans:4m;

    server {
        server_name a.example.com;

        xngin_enable on;
        xngin_group fleet timeout=30ms fail=close;
        xngin_body_inspect on;
        xngin_var policy "tenant-a";            # agent reads vars.policy
        xngin_cache_key "a|$uri$is_args$args";  # per-vhost keyspace
        xngin_header_exclude cookie authorization;
        proxy_pass http://backend_a;
    }

    server {
        server_name b.example.com;

        xngin_enable on;
        xngin_group fleet timeout=10ms fail=open;
        xngin_group audit mode=async;           # chained second group
        xngin_var policy "tenant-b";
        xngin_cache_key "b|$uri$is_args$args";
        xngin_response on;
        proxy_pass http://backend_b;
    }
}
```

All vhosts referencing `fleet` share the same persistent conns —
`keepalive` conns per worker per weight unit, multiplexed by stream id
(4096 streams/conn default). There is no per-vhost conn overhead and no
head-of-line queueing between vhosts at the conn level.

## Per-vhost knobs

Everything below is location-conf, so it can be set at `server{}`
(inherits to all its locations) or inside a `location{}` (replaces the
inherited value for that location only). See `config-reference.md` for
defaults.

| knob | per-vhost use |
|---|---|
| `xngin_enable` | opt a vhost/location in or out — `on` at `server{}` covers all its locations |
| `xngin_group name [timeout=] [fail=] [mode=] [if=] [break]` | pick the fleet; **repeatable** = sequential decision chain, each step with its own overrides. `if=` limits a line to some requests: those no line matches are not inspected |
| `xngin_mode` / `xngin_timeout` / `xngin_fail` | enforce vs. observe posture, latency bound, blast radius when the agent is down |
| `xngin_body_inspect` / `xngin_body_max` / `xngin_body_replace` | request-body capture per vhost |
| `xngin_response off\|on\|async` / `xngin_response_group name [mode=] [timeout=] [fail=] [if=] [break]` / `xngin_res_body_max` / `xngin_res_oversize` / `xngin_res_range` | held response round-trip (`on`) or passive response tap (`async`); may use a different group than requests. `xngin_response_group` is **repeatable**: each line has its own mode, timeout, fail policy and condition (`if=`, by media type or anything else), and the first line whose condition holds takes the response; where that line is `async`, further `async` groups can get a copy each. A vhost's or location's lines replace all the inherited ones. `xngin_response` and the lines may also be set in `http{}` |
| `xngin_var <name> <complex>` | arbitrary KVs in the NOTIFY `vars` field — the policy-token mechanism below |
| `xngin_cache_key` | engine-side verdict-cache key template |
| `xngin_header_include` / `xngin_header_exclude` | per-vhost header hygiene toward the agent |
| `xngin_ja4h_inspect` | per-request JA4H in the NOTIFY (default `off`); leave it off on vhosts behind another proxy |
| `xngin_internal` | `off` skips request inspection of subrequests and internal redirects (`error_page`, `try_files`, named locations); rewritten requests are still inspected |

## Telling the agent which policy applies

Every NOTIFY already carries `method`, `scheme`, `host` (the host
nginx routes by, `$host`), `uri`, `http-version`, `headers`,
`src-ip`/`src-port`, `dst-ip`/`dst-port`, `tls`, `tls-version`, `sni`,
`alpn`, `ja4`, `ch-raw`, `request-id`, and `body-len`/`body-truncated`.
Two ways for the agent to pick a ruleset:

1. **Key off `host`/`sni` directly.** Works out of the box, but both
   are client-controlled wire values — fine for routing, weak as a
   security boundary.
2. **Ship a config-bound policy token** (recommended for tenant
   identity): `xngin_var policy "tenant-a"` is set in the vhost's
   config, so the client cannot spoof it. It arrives in the NOTIFY's
   `vars` KVL on both request and response streams.

```go
// Go SDK: read the policy token, fall back to host
func policyOf(r *xngin.Request) string {
    if kvl, ok := r.Fields["vars"].([]xngin.Pair); ok {
        if v, ok := xngin.PairsGet(kvl, "policy"); ok {
            if s, ok := v.(string); ok {
                return s
            }
        }
    }
    return r.Get("host")
}
```

```rust
// Rust SDK
fn policy_of(req: &Request) -> String {
    if let Some(Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k == "policy" {
                if let Value::Str(s) = v { return s.clone(); }
            }
        }
    }
    match req.fields.get("host") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    }
}
```

Because it's a complex value, `xngin_var` also forwards anything nginx
knows that the wire doesn't show — `$ssl_client_s_dn`, GeoIP results,
`$server_name`, map-derived tenant ids.

A working example: `agents/rust/examples/crs_waf` maps a `waf_profile`
var to separate OWASP CRS rulesets — one ModSecurity engine per
`--profile name=conf` — so each vhost gets genuinely different WAF
rules (see `examples.md` §9).

## Isolation boundaries

| shared thing | scope |
|---|---|
| agent conns (`xngin_agent_group`) | shared by every vhost referencing the group; streams multiplex freely across vhosts |
| verdict cache (`xngin_cache_zone`) | one shm zone; node identity is **(group-name, key)** — vhosts on the same group share entries for equal keys, vhosts on different groups never see each other's entries even for identical keys |
| `cache-drop` CONTROL | evicts only entries stored by the pushing group |
| `ban-ip` CONTROL | enforced only in locations with an `xngin_group` line of the pushing group, whatever its condition says |
| `peer-down` / `peer-up` CONTROL | acts only on upstreams the pushing group lists in `upstream_control`; groups that list the same upstream share its marks |
| `ban-ja4` CONTROL / `xngin_tls_deny` | resolved per-server by SNI (below) |
| ban stores (`xngin_ip_bans`, `xngin_ja4_bans`) | one per kind (both kinds may name one shared zone), per worker (`local`) or a shm zone (`shared`); scoping is by group reach, not by vhost |

### Verdict cache

Cache lookups only run in locations with **one `xngin_group` line** (a
chain's cached step would skip the earlier groups), and only for the
requests that line matches. When several vhosts share a group,
their keys share one namespace — so bake the vhost or policy into the
template:

```nginx
xngin_cache_key "a|$binary_remote_addr$uri";
```

When vhosts use **different** groups, the `(group, key)` identity makes
them fully isolated — identical keys can't see or overwrite each other,
and a `cache-drop` pushed by group A can't evict group B's entry for
the same key.

### JA4 bans and `xngin_tls_deny` across vhosts

The ClientHello callback runs on the SSL_CTX of each `listen` address's
**default server**, before SNI switching, and the module installs it
only when that default server sets an xngin TLS directive
(`xngin_tls_inspect`, `xngin_h2_inspect` or `xngin_tls_deny`). Capture
(`xngin_tls_inspect`, and `xngin_h2_inspect` over TLS) follows the
default server's own setting. But the ban check itself is
per-server:

- at hello time the engine decodes the SNI and resolves it to a server
  the same way `ngx_http_find_virtual_server` does (combined hash, then
  regex names);
- the resolved server's own `xngin_tls_deny` list applies, and pushed
  `ban-ja4` ops only fire if **that server's** locations can reach the
  pushing group — a ban pushed by group A kills `a.example.com`
  handshakes but leaves `b.example.com` handshakes on the same listen
  untouched;
- no SNI, an unparsable SNI, or an SNI matching no `server_name` falls
  back to the default server's entry.

Consequences for multi-vhost TLS:

- every vhost keeps its own static `xngin_tls_deny` list — a
  non-default vhost can list JA4s without enabling `xngin_tls_inspect`
  itself, as long as the default server of each of its TLS `listen`
  addresses sets an xngin TLS directive. Where it sets none, the
  vhost's list is not enforced on that address and nginx logs a
  warning at config load (see
  [config-reference](config-reference.md#tls-directives-on-vhosts));
- per-tenant JA4 bans require per-tenant groups (the ban binds to
  "servers that can reach the pushing group"), or the shared group plus
  an agent that only pushes bans meant for all tenants.

## Separate groups when sharing isn't enough

Declare a second `xngin_agent_group` — possibly pointing at the same
agent endpoints — when a vhost needs:

- a different mTLS identity (each group has its own SSL_CTX /
  `ssl_certificate`);
- a separate failure domain (one group's conn pool wedging can't stall
  another's traffic);
- hard verdict-cache and JA4-ban isolation without key-prefixing
  discipline;
- a different agent binary/ruleset entirely (per-tenant WAF vs. shared
  rate-limiter — chain them: `xngin_group tenant-waf; xngin_group
  shared-acl;`).

```nginx
xngin_agent_group tenant-c {
    server 10.0.0.20:9000;
    ssl on;
    ssl_trusted_certificate /etc/xngin/ca.pem;
    ssl_certificate     /etc/xngin/engine-c.pem;   # distinct identity
    ssl_certificate_key /etc/xngin/engine-c.key;
    ssl_server_name agents.internal;
}
```

## Gotchas

- **Inheritance is all-or-nothing per directive.** A location that sets
  one `xngin_var` replaces the parent's whole var list; same for
  `xngin_group` lines, conditions included, and the header
  include/exclude lists. Repeat the
  shared bits in the child or factor them into an `include` file.
- **`host` is the client's name for the vhost**, not the matched
  `server_name`: the value of `$host` (the absolute-form authority,
  else the Host header, lower-cased, without port and trailing dot;
  the server's first `server_name` only when the request has neither).
  A request with `Host: a.example.com` lands on the default server if
  no vhost matches, and the agent still sees `a.example.com`. Use an
  `xngin_var` token, not the wire `host`, when the policy choice must
  be trustworthy.
- **Slow-agent blast radius is per-group, not per-vhost.** Vhosts
  sharing a group share its conns; a stalled agent affects them all.
  `xngin_timeout`/`xngin_fail` bound the decision-side damage.
- **`xngin_response_group` defaults to the group of the first
  `xngin_group` line**, whichever lines a request matches — set it when
  response inspection should run on a different fleet. Where responses
  are inspected, it must be set when that line has `if=`.
- **`vars` in a verdict are marked mutable** and prevent that verdict
  from being cached — per-tenant verdict metadata is free, but such
  verdicts won't skip the wire on repeat traffic.
