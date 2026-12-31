# xngin examples

Copy-pasteable recipes for every mutation the verdict language supports.
Each shows the nginx config, the agent-side verdict, and what you'll see.
Verdict fields are XNAP KV entries — see `SPEC.md` §4.3 for wire types.

All examples assume a group is configured:

```nginx
http {
    xngin_agent_group waf { server unix:/run/xngin/waf.sock; }
    server {
        location / {
            xngin_enable on;
            xngin_group waf;
            proxy_pass http://backend;
        }
    }
}
```

## 1. Request headers (hdr-set / hdr-unset)

Agent sets `x-tenant` and strips `x-secret` before the request reaches
upstream.

```go
// Go SDK
v := xngin.Allow()
v.SetHeaders  = map[string]string{"x-tenant": "acme"}
v.UnsetHeader = []string{"x-secret"}
```

```python
# stub agent rules
{"match": {}, "verdict": {"action": "allow",
                          "hdr_set": {"x-tenant": "acme"},
                          "hdr_unset": ["x-secret"]}}
```

Result: upstream receives `x-tenant: acme`, never sees `x-secret`.

## 2. Request body rewrite (req-body)

Replace the body forwarded upstream. Requires `xngin_body_inspect on`
(the engine must capture the original body to swap it); `Content-Length`
is fixed up automatically.

```nginx
location / {
    xngin_enable on; xngin_group waf;
    xngin_body_inspect on; xngin_body_max 64k;
    proxy_pass http://backend;
}
```

```python
{"match": {"uri_contains": "/preview"},
 "verdict": {"action": "allow", "req_body": "REWRITTEN-BY-AGENT"}}
```

Result: `POST /preview` with any payload reaches upstream as
`REWRITTEN-BY-AGENT` with a corrected `Content-Length`.

A verdict is one frame (16 KiB by default), so a larger replacement
goes as a body stream. In the Go and Rust SDKs set `BodyStream`
(`body_stream`) on the allow, with the bytes in `ReqBody` (`req_body`),
or in `ResBody` (`res_body`) on an `http-response` stream (§5); the SDK
sends them as BODY frames after the VERDICT. The replacement must fit
`xngin_body_max` (`xngin_res_body_max` for a response), else the engine
answers 503.

```go
return &xngin.Verdict{Action: "allow", BodyStream: true, ReqBody: big}, nil
```

## 3. Response headers (res-hdr-set / res-hdr-unset)

Stamp headers on the downstream response, or strip leaky ones — no
second round-trip needed; the verdict-time fields apply in the response
header filter.

```python
{"match": {},
 "verdict": {"action": "allow",
             "res_hdr_set": {"x-waf": "clean"},
             "res_hdr_unset": ["x-powered-by", "server"]}}
```

Result: clients see `x-waf: clean`; `x-powered-by`/`server` are gone.

## 4. Blind response body rewrite (res-body)

Replace the response body at verdict time without inspecting it —
upstream still runs; the engine swaps the body on the way out and clears
`Content-Length`/`ETag`.

```python
{"match": {"uri_contains": "/preview"},
 "verdict": {"action": "allow", "res_body": "REPLACED-RESPONSE"}}
```

Result: any request to `/preview` returns exactly `REPLACED-RESPONSE`.
For *inspection* of the real body before rewriting, use `http-response`
below instead.

## 5. Response inspection (http-response round-trip)

`xngin_response on` holds the upstream response — headers are not sent —
and sends the agent a second `http-response` NOTIFY with status,
headers, and buffered body. The second VERDICT applies `res-*` fields.
For a copy that never holds the response, see §10.

```nginx
location / {
    xngin_enable on; xngin_group waf;
    xngin_response on;          # second round-trip
    xngin_res_body_max 64k;     # body cap; over this → pass uninspected
                                # (xngin_res_oversize fail → 503 instead)
    proxy_pass http://backend;
}
```

```python
{"res_rules": [
    {"match": {"body_contains": "SSN"},
     "verdict": {"action": "allow", "res_body": "masked",
                 "res_hdr_set": {"x-redacted": "1"},
                 "vars": {"res_rule": "pii-redact"}}}]}
```

Result: responses containing `SSN` become `masked` with
`x-redacted: 1`; `$xngin_res_rule` logs `pii-redact`.

Semantics:

- `action deny` on a response stream discards the held response and
  emits `status`/`body`/`content-type`, exactly like a request deny.
- Responses larger than `xngin_res_body_max` bypass inspection —
  never truncated-and-redacted — unless `xngin_res_oversize fail`
  routes them to the `xngin_fail` policy instead.
- Timeout/agent-down follows `xngin_fail` (headers haven't been sent,
  so `close` still yields 503).
- Requires the agent to negotiate capability bit 8 (`CAP_RESP`). When
  no connection can take a response, it passes through if every
  connection to every agent of the response group completed its last
  handshake without it and one of them is up. Otherwise (a connection
  that negotiated it is down or saturated, one has not completed a
  handshake since the worker started, or none is up) it follows
  `xngin_fail`, also next to agents without it.
- A replacement larger than one frame goes as a body stream (§2).

## 6. JA4 fingerprinting (ja4-fp agent)

`agents/go/cmd/ja4-fp` recomputes JA4 + JA4_r from the raw ClientHello
(`ch-raw`) via `xngin.ComputeJA4` and surfaces them upstream, to the
client, and as nginx variables.

```nginx
server {
    listen 443 ssl;
    ssl_certificate     cert.pem;
    ssl_certificate_key key.pem;
    xngin_tls_inspect on;               # capture ClientHello (default server)

    location / {
        xngin_enable on; xngin_group waf;
        add_header x-echo-ja4 $xngin_agent_ja4 always;
        proxy_pass http://backend;
    }
    access_log /var/log/nginx/ja4.log xnginlog;
}
```

```sh
(cd agents/go && go run ./cmd/ja4-fp -listen unix:/run/xngin/waf.sock)
```

Result:

- upstream gets `x-ja4` / `x-ja4-raw` request headers (`hdr-set`)
- client gets `x-ja4` / `x-ja4-raw` response headers (`res-hdr-set`)
- nginx vars: `$xngin_agent_ja4`, `$xngin_agent_ja4_r`, `$xngin_ja4_match`
  (1 = agent JA4 equals the engine's own `$xngin_ja4`)
- `$xngin_ja4` is the engine-computed fingerprint for the same hello

## 7. Deny / custom response (existing behavior)

```python
{"match": {"uri_contains": "/admin"},
 "verdict": {"action": "deny", "status": 451,
             "body": "unavailable for legal reasons",
             "content_type": "text/plain"}}
```

Result: `GET /admin` → `451` with the custom body; never reaches
upstream.

The body travels inside the verdict frame, so it must fit the
negotiated `max-frame-size` (16 KiB by default) with the other fields.
A larger page can be streamed after the verdict (a deny with
`body-stream`, SPEC §6; the Go and Rust SDKs do it on their own when
the `Body`/`body` does not fit). A static page is still cheapest in
nginx: send the deny without `body` and serve the page with
`error_page 451 /blocked.html;` in the location.

## 8. mTLS agent transport

Encrypt + mutually authenticate the engine↔agent link (TCP agents —
pointless on same-host UDS). Engine is the TLS client, agent is the
server.

```nginx
xngin_agent_group waf {
    server 10.0.1.5:9000;
    ssl on;
    ssl_trusted_certificate /etc/xngin/ca.pem;      # verifies agent cert
    ssl_certificate     /etc/xngin/engine.pem;      # engine client cert
    ssl_certificate_key /etc/xngin/engine.key;
    ssl_server_name waf.internal;                   # SNI + SAN check
}
```

Agent side — same CA issues the agent's cert and verifies engine certs:

```sh
# Go
(cd agents/go && go run ./cmd/edge-guard \
    -listen tcp:0.0.0.0:9000 \
    -tls-cert /etc/xngin/agent.pem -tls-key /etc/xngin/agent.key \
    -tls-client-ca /etc/xngin/ca.pem)

# Rust
(cd agents/rust && cargo run --example mini_waf -- \
    --listen tcp:0.0.0.0:9000 \
    --tls-cert /etc/xngin/agent.pem --tls-key /etc/xngin/agent.key \
    --tls-client-ca /etc/xngin/ca.pem)

# test stub
python3 test/harness/stub_agent.py --listen tcp:0.0.0.0:9000 \
    --tls-cert /etc/xngin/agent.pem --tls-key /etc/xngin/agent.key \
    --tls-client-ca /etc/xngin/ca.pem
```

Result: handshake only succeeds when both certs chain to the CA — a
certless engine or a wrong-CA agent is rejected and the conn drops to
`xngin_fail` handling (503 with `fail close`). Omit
`ssl_certificate`/`ssl_certificate_key` for server-auth-only TLS and
drop `--tls-client-ca` on the agent.

## 9. OWASP CRS WAF (crs_waf example)

`agents/rust/examples/crs_waf` runs real ModSecurity/CRS rule files via
[`zentinel-modsec`](https://docs.rs/zentinel-modsec) — a pure-Rust
SecLang engine (no C++ FFI, no libmodsecurity). It loads the stock CRS
tree (`Include`, `SecRuleRemoveById`, `@pmFromFile`, `@detectSQLi`,
anomaly scoring), so each vhost can run a full CRS install or a tuned
subset.

**Different rules per nginx block.** The agent maps *profiles* to
engines; each `server{}`/`location{}` picks a profile by shipping
`xngin_var waf_profile "<name>"`. The var arrives in the NOTIFY `vars`
KVL — config-bound, so the client cannot spoof it (see
`docs/multi-vhost.md`).

```sh
git clone https://github.com/coreruleset/coreruleset /etc/crs/coreruleset
cp /etc/crs/coreruleset/crs-setup.conf.example /etc/crs/coreruleset/crs-setup.conf

# a body the engine could not parse whole: from ModSecurity's
# modsecurity.conf-recommended, CRS does not ship these
cat > /etc/crs/body-errors.conf <<'EOF'
SecRule REQBODY_ERROR "!@eq 0" \
    "id:200002,phase:2,t:none,log,deny,status:400,\
msg:'Failed to parse request body',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    "id:200003,phase:2,t:none,log,deny,status:400,\
msg:'Multipart request body failed strict validation',severity:2"
SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" \
    "id:200004,phase:2,t:none,log,deny,status:400,\
msg:'Multipart parser detected a possible unmatched boundary',severity:2"
SecRule &ARGS "@ge 1000" \
    "id:200007,phase:2,t:none,log,deny,status:400,\
msg:'Too many request arguments',severity:2"
EOF

cat > /etc/crs/storefront.conf <<'EOF'
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/crs/coreruleset/crs-setup.conf
Include /etc/crs/body-errors.conf
Include /etc/crs/coreruleset/rules/*.conf
SecRuleRemoveById 942100                        # tuned out for this vhost
EOF

cat > /etc/crs/api-strict.conf <<'EOF'
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/crs/coreruleset/crs-setup.conf
Include /etc/crs/body-errors.conf
Include /etc/crs/coreruleset/rules/*.conf
# strict-sibling rules + per-tenant exclusions go here
EOF

(cd agents/rust && cargo run --example crs_waf -- \
    --listen unix:/run/xngin/crs-waf.sock \
    --profile storefront=/etc/crs/storefront.conf \
    --profile api-strict=/etc/crs/api-strict.conf \
    --default-profile storefront)
```

```nginx
xngin_agent_group waf { server unix:/run/xngin/crs-waf.sock; }

server {
    server_name shop.example;
    xngin_enable on; xngin_group waf;
    xngin_var waf_profile "storefront";
    xngin_body_inspect on;            # CRS request-body rules (phase 2)
    proxy_pass http://shop_backend;
}
server {
    server_name api.example;
    xngin_enable on; xngin_group waf;
    xngin_var waf_profile "api-strict";
    xngin_body_inspect on;
    xngin_response on;                # CRS RESPONSE-9xx data-leak rules
    proxy_pass http://api_backend;
}
```

Notes:

- `xngin_var` is location-conf, so the same mechanism works inside a
  `location{}` — e.g. `xngin_var waf_profile "uploads-strict";` on
  `location /upload`.
- Phase-1 rules (protocol enforcement, request-header rules) can deny
  at NOTIFY time — before the client body finishes uploading.
- Keep `body-errors.conf` in every profile that inspects bodies. The
  engine stops parsing a JSON or XML body at 64 levels or 4096 values,
  and a JSON, XML or multipart body at a syntax error; it then sets
  `REQBODY_ERROR` and runs phase 2 on what it has. What follows is
  missing from `ARGS`, which most CRS rules read, and no CRS rule reads
  `REQBODY_ERROR`: without 200002 a payload past that point can pass.
  200002 also refuses legitimate bodies that large, and 200007 any
  request with 1000 arguments, query string included. Excluding them
  for a bulk endpoint brings the gap back there: such a body is then
  inspected only up to the limit. 200004 is the permissive form
  ModSecurity recommends: a stray boundary-like line followed by a
  valid delimiter passes it.
- Stock CRS scores every request `Content-Encoding` (920450). In a
  profile that allows it, start the agent with `--decode-request-body`:
  without it 200002 refuses a compressed JSON or multipart body, and a
  compressed form or XML body can pass uninspected.
- Including the whole `modsecurity.conf-recommended` works too. Copy
  ModSecurity's `unicode.mapping` next to it: the profile does not load
  if the engine does not find that file. Put the include first and
  override after it what does not suit. It sets `SecRuleEngine
  DetectionOnly`, a `SecResponseBodyMimeType` without JSON (a later one
  adds types), and `SecResponseBodyLimit 524288` with `ProcessPartial`:
  the rules do not see a decoded response body past 512 KiB
  (`SecResponseBodyLimit 0` lifts that). The module's own cap comes
  first: a response over `xngin_res_body_max` (64k by default, wire
  bytes) passes uninspected unless `xngin_res_oversize fail` is set.
- Set `SecRequestBodyLimitAction` with `SecRequestBodyLimit` (and the
  `SecResponseBodyLimit` pair alike): without an action a body over the
  limit is dropped and allowed uninspected.
- Rules cost CPU by body size: a 64 KB form of binary data takes on the
  order of 100 ms with stock CRS, over the default `xngin_timeout` of
  50 ms. Where clients may post bodies, keep `xngin_body_max` as small
  as the application allows, put `limit_req` in front and size the
  agent's cores for the largest body.
- `--default-profile` picks the ruleset when no `waf_profile` var
  arrives; without one an untagged request is denied 500 (fail-closed).
  A var naming an unloaded profile is denied 500 likewise.
- The verdict carries `vars` `waf_profile` + `waf_rules` (matched rule
  ids), `waf_decode=capped` on an allow or rule verdict for a body cut
  at the decode cap, and `score`: the anomaly score CRS v4's blocking
  rules compare, `TX:blocking_inbound_anomaly_score` on the request
  stream (phases 1 and 2) and `TX:blocking_outbound_anomaly_score` on
  the response stream (phases 3 and 4; a response whose request replay
  denied reports the inbound one). A rule set without these variables
  reports `TX:anomaly_score`. Under `SecRuleEngine DetectionOnly`
  requests are allowed but `waf_rules` still lists what would have
  fired.
- crs_waf's own fail-closed 403s apply only when the engine enforces:
  the mode in force where the 403 would fire (`SecRuleEngine`, or a
  `ctl:ruleEngine` of a rule run so far: after phase 1 for a request,
  after phase 3 for a response) is `On`, or the body phase that ran
  on what crs_waf got turned it `On` (below). A request flagged
  `body-truncated` is then denied 403 (`crs-waf: request body
  truncated`): its rules could not see the whole body. A request
  flagged `headers-truncated` (`crs-waf: request headers truncated`)
  follows the configured `SecRuleEngine` instead: phase 1 ran on the
  head `xngin_head_uninspectable trim` left, and the client picks which
  headers the trim drops, so nothing decided there (an `allow`, a
  `ctl:ruleEngine` keyed on a header's absence) waives this 403. It is
  denied under `On`, and under `DetectionOnly` in a profile where a
  phase-1 or phase-2 rule carries `ctl:ruleEngine=On` (the header that
  rule keys on may be one the trim dropped; fail closed, also where it
  would not have matched). Under `DetectionOnly` or `Off`, where v3
  denies nothing, crs_waf goes on with what it got: under
  `DetectionOnly` phase 2 scores the body prefix (as
  `SecRequestBodyLimitAction ProcessPartial` does), and the allow
  carries the waived deny as its reason (`$xngin_reason`), under `Off`
  too. A phase-1 rule's deny comes before the own 403. A body-side 403
  waived this way (a truncated request body; with
  `--decode-request-body` an over-cap or undecodable coded body; an
  undecodable response body) stands after all when the body phase
  (2, or 4 for a response) enforced: a rule there with
  `ctl:ruleEngine=On` matched (also if a later `ctl:ruleEngine` took
  the mode back) or the mode is `On` after it. Its rules then enforced
  on a prefix or a fallback, not the body v3 sees, so a rule's deny
  there comes first and otherwise the request or response gets the
  own 403. crs_waf sees which rules matched by id, so a profile with
  an id-less phase-2 (or phase-4) rule carrying `ctl:ruleEngine=On`
  keeps every such 403 (fail closed).
- Response bodies arrive as wire bytes; the agent decodes
  `Content-Encoding` (gzip/deflate/br/zstd) itself, up to
  `--max-decoded BYTES` (default 1 MiB; 0 is refused). The cap applies
  to coded bodies only — a plain body, already bounded by
  `xngin_res_body_max`, is scanned whole. A coded body that decodes
  past the cap is inspected up to it, as
  `SecResponseBodyLimitAction ProcessPartial` does: a rule hit in that
  prefix denies, and the allow or deny verdict carries
  `waf_decode=capped`. Content past the cap is not inspected; a large
  `--max-decoded` inspects bodies whole, at the memory cost of holding
  the decoded body. An undecodable body
  (unsupported or stacked coding, corrupt, truncated, trailing bytes)
  is denied 403 when the engine enforces; otherwise phase 4 gets its
  wire bytes, as v3 (which decodes nothing) does, and the allow carries
  the reason (the 403 after all if phase 4 enforced, see above). A body phase 4 does not get is not decoded at all (no own
  403, no `waf_decode=capped`): under `SecResponseBodyAccess Off`, for
  a `Content-Type` outside `SecResponseBodyMimeType` (the last
  `Content-Type` header, else the NOTIFY's `content-type`), when the
  engine is `Off` after phase 3, after the request replay or a
  phase-3 rule denied (below; no phase 4 runs then, and the rule's
  verdict stands), and while an `allow` covering phase 4 is in force
  (see the `allow` note below). With the body out of scope phase 4 still runs, with
  `RESPONSE_BODY` empty, as in libmodsecurity v3.0.18 and 2.x: a
  phase-4 rule on the response headers still matches (libmodsecurity
  up to v3.0.17 ran no phase 4 there).
- Request bodies reach phase 2 as received, as ModSecurity v3 behind
  nginx sees them: nginx never decodes a request `Content-Encoding`, so
  for a coded upload (`Content-Encoding: gzip`) phase-2 rules see the
  compressed bytes. `--decode-request-body` (off by default) is
  hardening beyond v3: crs_waf decodes a coded request body before
  phase 2, bounded by the same `--max-decoded`. When the engine
  enforces, a body that decodes past the cap (`crs-waf: decoded request
  body over --max-decoded`: an attack could hide behind a little
  compressed padding) or does not decode (an unknown, stacked or cut
  coding: `crs-waf: ` and the error) is denied 403; otherwise phase 2
  scores the decoded prefix (`waf_decode=capped`) or the wire bytes,
  and the allow carries the reason (the 403 after all if phase 2
  enforced, see above). No body is decoded when the engine
  is `Off` after phase 1 (no rule would read it), nor under
  `SecRequestBodyAccess Off` in a profile where no phase-1 rule carries
  `ctl:requestBodyAccess=On` (phase 2 never gets the body there).
  `SecRequestBodyLimit` and `SecRequestBodyLimitAction` apply to the
  decoded body, not to the wire bytes v3 counts: keep the limit at or
  above `--max-decoded` (ModSecurity's recommended 13107200 is), or a
  body that v3 takes whole is cut (`ProcessPartial`) or denied
  (`Reject`). With the flag, a client that sends a coding crs_waf
  cannot decode is denied though the backend may take it:
  `aws-chunked` (S3 SDK streaming uploads), `compress`. Serve such uploads through a crs_waf without the flag;
  without the flag, a location whose backend decodes request bodies
  itself can refuse coded uploads in nginx before xngin runs (`if ($http_content_encoding) {
  return 415; }`). Whether a phase-1 `ctl:requestBodyAccess` ran is not
  visible to crs_waf (zentinel-modsec keeps transaction controls
  private), so with the flag it decides per profile and fails closed:
  under `SecRequestBodyAccess On`, and under Off in a profile with a
  phase-1 `ctl:requestBodyAccess=On`, every coded body is decoded and a
  request whose body decodes past the cap or does not decode gets the
  403 when the engine enforces, also where a `ctl:requestBodyAccess=Off`
  ran or the `=On` did not (the library then drops the body).
- A disruptive `allow` (it acts only under `On`) leaves the phases it
  covers unevaluated, as in v3: plain `allow` every later phase,
  `allow:request` phases 1 and 2, `allow:phase` none past its own. For
  a phase it skips crs_waf decodes no body and issues none of its own
  403s: a phase-1 `allow` or `allow:request` lets a truncated body and
  (with `--decode-request-body`) an undecodable or over-cap coded
  request body through (not a truncated head: the allow was decided on
  the trimmed head, so the head's 403 stays and the body checks with
  it), and a plain `allow` in phases 1 to 3 an
  undecodable or over-cap response body, with no reason and no
  `waf_decode=capped`. zentinel-modsec 0.19 keeps the allow private,
  so crs_waf infers it from the last matched rule id; where that is
  ambiguous (two rules share the id, or a rule without an id carries
  `ctl:ruleEngine`) it takes no allow to be in force and keeps the 403.
- `zentinel-modsec` (0.19) is young. Its gaps (operators that parse
  but never match, such as `@rbl`, `@geoLookup` and `@inspectFile`; no
  XPath: `XML:` targets resolve against the flattened body) are listed
  in its README, and where it differs from ModSecurity v3 on purpose in
  its `docs/v3-compatibility.md`. Read both before relying on it for a
  boundary that matters. crs_waf prints none of the library's load
  warnings (unknown or skipped directives, a `SecRuleUpdateActionById`
  that takes a rule's blocking away, operators it cannot compile): the
  library's own CLI shows them (`zentinel-modsec check --rules
  PROFILE.conf`). One of the gaps shows with stock CRS v4: a `block`
  with no `SecDefaultAction` for its phase denies, where v3 passes.
  CRS's `crs-setup.conf` sets the defaults for phases 1 and 2 only, so
  a RESPONSE-95x rule denies on its own match (`waf_rules` names the
  rule, e.g. 951230, not the outbound score rule 959100), even one
  whose score stays below the outbound threshold. With
  `xngin_response on`, set the defaults for phases 3 and 4 too, after
  the `crs-setup.conf` `Include`:
  `SecDefaultAction "phase:3,log,auditlog,pass"` and
  `SecDefaultAction "phase:4,log,auditlog,pass"`. A response rule's
  `block` then only scores, and the outbound evaluation (959100, an
  explicit `deny`) decides, as in v3.
- `RESPONSE_STATUS` is the response's status (the NOTIFY `status`), so
  status rules match on `http-response` streams. At paranoia level 2
  and up, CRS 950100 scores a 5xx response and 959100 denies it in
  phase 4 (with the phase-3 default above; without it 950100 denies on
  its own). `RESPONSE_PROTOCOL` is set as the ModSecurity-nginx
  connector sets it, but zentinel-modsec 0.19 does not support the
  variable: a rule on it never matches.
- crs_waf runs phases 1 to 4, no phase 5. CRS v4 sums
  `TX:anomaly_score` there (RESPONSE-980), which is why `score` reports
  the blocking scores instead; the 980170 correlation message of a v3
  record, with that sum, has no counterpart in `--events`.

### Audit log (`--events`)

`--events PATH` makes crs_waf write one JSON line per relevant
decision, in the shape of a ModSecurity v3 JSON audit-log record, as
leak_watch's events (§11) are: a log pipeline that takes
ModSecurity's records takes these too. `-` writes to stdout,
`unix:PATH` [to a unix socket](#records-to-a-unix-socket). Lines are
appended; a file the agent creates gets mode 0640 (less the umask), an
existing one keeps its mode. A path that cannot be opened fails the
start with one line on stderr (`crs_waf: PATH: reason`, exit 1) before
the agent listens. The rulesets and the `--tls-cert`/`--tls-key` pair
load first, so a profile or a key pair that fails to load creates no
file. A listen failure after that is one line too (`crs_waf: ADDR:
reason`, exit 1); without `--events` it is Rust's `Error: reason`.

```sh
(cd agents/rust && cargo run --release --example crs_waf -- \
    --listen unix:/run/xngin/crs-waf.sock \
    --profile storefront=/etc/crs/storefront.conf \
    --default-profile storefront \
    --events /var/log/xngin/crs-waf.jsonl)
```

The record of `GET /?q=attack-xyz&n=1` denied by this rule (in a
profile with `SecRuleEngine On` and
`SecComponentSignature "e2e-rules/1.0"`):

```
SecRule ARGS:q "@contains attack" \
    "id:1001,phase:2,deny,status:403,msg:'attack in q',\
logdata:'q=%{MATCHED_VAR}',severity:2,rev:'3',ver:'e2e/1',\
tag:'attack/q',tag:'e2e',maturity:9,accuracy:8"
```

Shown here indented; in the log it is one line:

```json
{"transaction":{
  "client_ip":"127.0.0.1",
  "time_stamp":"Sat Dec 19 12:07:29 2026",
  "server_id":"web1",
  "client_port":33170,
  "host_ip":"0.0.0.0",
  "host_port":80,
  "unique_id":"18452-3071",
  "is_interrupted":true,
  "request":{"method":"GET","http_version":"1.1","hostname":"example.test","uri":"/?q=attack-xyz&n=1",
    "headers":{"accept-encoding":"identity","host":"example.test","user-agent":"e2e","x-multi":"a"}},
  "response":{"http_code":403},
  "producer":{"modsecurity":"crs_waf 0.1.0","connector":"xngin","secrules_engine":"On","components":["e2e-rules/1.0"]},
  "messages":[{"message":"attack in q","details":{
    "match":"Matched variable `ARGS:q' (Value: `attack-xyz')",
    "ruleId":"1001","rev":"3","ver":"e2e/1","tags":["attack/q","e2e"],
    "data":"q=attack-xyz","severity":"2","maturity":"9","accuracy":"8"}}],
  "crs_waf":{"profile":"enforce","stream":"request","score":0,"phase":2}}}
```

Keys come in the order shown, not sorted. A field crs_waf cannot know
is left out, never written empty. All fields are under `transaction`:

| field | value | absent when |
|---|---|---|
| `client_ip` | the client address (`src-ip`) | the client connected over a unix socket |
| `time_stamp` | local time of the decision, in ctime's form as ModSecurity writes it (`%a %b %e %H:%M:%S %Y`: a day below 10 is padded with a space) | never |
| `server_id` | the agent host's name, read from `/proc/sys/kernel/hostname` once at start | it cannot be read |
| `client_port` | the client's port (`src-port`) | a unix-socket client; every response record (the `http-response` NOTIFY sends no port) |
| `host_ip`, `host_port` | the address and port nginx took the connection on (`dst-ip`, `dst-port`), best effort: `0.0.0.0` on a wildcard `listen` | a unix-socket listener; every response record |
| `unique_id` | the engine's `request-id`: the request record and the response record of one request carry the same one | never: without a `request-id` it is the id the library made for the transaction, which no other record shares |
| `is_interrupted` | `true` when the verdict was not `allow` (a rule's deny or redirect, or crs_waf's own 403, below) and is enforced; `false` on a tap (`xngin_response async`) or an async request step (`xngin_mode async`), whose verdict never is | never |
| `request.method`, `request.uri` | the request's method, and its URI with the query string as the NOTIFY sends it: the client's target (in a request record after a `rewrite` or an internal redirect, the current URI) | never (`GET` and `/` when not sent, what the rules then saw) |
| `request.http_version` | the request's HTTP version, as the engine sends it | not sent |
| `request.hostname` | the NOTIFY's `host`; in a response record, whose NOTIFY has none, the first `Host` in `req-headers` | not sent, or empty |
| `request.headers` | the request headers nginx sent, names lowercased (as nginx sends them), a repeated name once with its values joined by `, ` (`cookie`: `; `): in a request record with names sorted (the SDK hands them over as a map, without their order); in a response record from `req-headers`, in the order nginx sent them | none sent |
| `response.http_code` | when the verdict is not `allow` and is enforced, its status (403, a rule's `status:N`, a redirect's status); else in a response record the response's status (on a tap, the status the client got), in a request record `0` (no response yet) | never |
| `response.headers` | response records only: the response headers nginx sent, names lowercased and sorted, a repeated name joined as in `request.headers`, then `Content-Type` and `Content-Length` from the NOTIFY's own fields when the headers lack them | a request record; nothing to write |
| `producer.modsecurity` | `crs_waf` and its version | never |
| `producer.connector` | `xngin` | never |
| `producer.secrules_engine` | the transaction's engine mode: the profile's `SecRuleEngine`, or what a rule's `ctl:ruleEngine` set: `On`, `DetectionOnly` or `Off` | never |
| `producer.components` | the profile's `SecComponentSignature`s (stock CRS: `OWASP_CRS/<version>`) | the profile has none |
| `messages[]` | one entry per rule message in scope (see below) | never; `[]` when there is none (a record that `ctl:auditEngine=On`, crs_waf's own 403, or a `DetectionOnly` allow that waived one made) |
| `messages[].message` | the rule's `msg`, macros expanded, capped (below) | the rule has no `msg` |
| `messages[].details.match` | ``Matched variable `VAR' (Value: `VALUE')``: the variable the rule matched (`ARGS:q`) and its value after the rule's transformations (`t:`), not as the client sent it, each capped; the first match the library kept for the rule | the library kept no match for the rule |
| `messages[].details.ruleId`, `rev`, `ver`, `tags` | the rule's `id`, `rev`, `ver` and `tag`s | the rule has none |
| `messages[].details.data` | the rule's `logdata`, macros expanded, capped | the rule has no `logdata` |
| `messages[].details.severity`, `maturity`, `accuracy` | the rule's numbers, as strings (as v3 writes them) | the rule has none |
| `crs_waf.profile` | the profile that ran | never |
| `crs_waf.stream` | `request` (phases 1 and 2) or `response` (phases 3 and 4) | never |
| `crs_waf.score` | the score a verdict's `score` carries, when the record was made: `TX:blocking_inbound_anomaly_score` in a request record, `TX:blocking_outbound_anomaly_score` in a response record (the inbound one when the request replay denied), `TX:anomaly_score` in a rule set without them. crs_waf's own 403s send no score; their record has the stream's | never |
| `crs_waf.phase` | the phase (1 to 4) of the rule that denied or redirected | the verdict is not a rule's |
| `crs_waf.reason` | crs_waf's own deny reason: `crs-waf: request headers truncated`, `crs-waf: request body truncated`, `crs-waf: decoded request body over --max-decoded`, or `crs-waf: ` and the error for a body it cannot decode; on an allow, the own deny `DetectionOnly` waived | the verdict is neither crs_waf's own deny nor an allow that waived one |

How the record differs from ModSecurity v3's:

- v3 writes one record per transaction. crs_waf runs the request and
  a held or tapped response as two transactions, and writes up to two
  records, joined by `unique_id`;
- `secrules_engine` is `On`/`DetectionOnly`/`Off`, as leak_watch
  writes it, where v3 writes `Enabled`/`DetectionOnly`/`Disabled`;
- `match` names no operator: zentinel-modsec gives the matched
  variable and value only. `details` keys come in another order than
  v3's (JSON readers take them by name), and `components` is left out
  when empty, where v3 writes `[]`;
- never written, though a v3 record has them: `request.body`,
  `response.body` (no body is written, whatever `ctl:auditLogParts`
  says) and `details.file`, `lineNumber` and `reference`
  (zentinel-modsec exposes no rule file or line);
- `crs_waf` has no place in a ModSecurity record. A pipeline that
  expects the record's fields only can drop it.

### Which decisions get a record

crs_waf keeps a decision the way ModSecurity v3 keeps a transaction
in a `SecAuditEngine RelevantOnly` audit log:

- a rule's `ctl:auditEngine` decides when one ran (the last one wins):
  `On` writes the record, `Off` drops it, `RelevantOnly` keeps the
  rule below;
- otherwise, a decision gets a record when the verdict is not `allow`
  (a rule's deny or redirect, or crs_waf's own 403 for request headers
  or a request body it did not get in full, `headers-truncated` or
  `body-truncated`, when the request's profile resolves and its phase 1
  runs, or for a
  body it cannot decode or that decodes past `--max-decoded`), when
  `DetectionOnly` waived such a 403 (an allow with `crs_waf.reason`
  and `is_interrupted` false; a crs_waf extension: v3 writes nothing
  for it, and under `Off` neither does crs_waf), or when a
  message in scope is not marked `noauditlog`. v3 tells a relevant
  transaction by its response status (`SecAuditLogRelevantStatus`,
  which zentinel-modsec skips); the verdict stands in for it, a tap's
  or an async step's deny too, though it is not enforced;
- crs_waf's own 500s (no profile, an unknown profile, a phase error)
  get none: they are configuration or engine errors, and the verdict's
  reason names them. So does the 403 for a truncated body, or for
  truncated headers of a request with a body, whose profile does not
  resolve or whose phase 1 fails, which has no transaction to record
  (truncated headers without a body and such a profile get the 500);
- a request or held response the engine gave up on (`xngin_timeout` ran
  out, the client left) before crs_waf started on it gets none, also
  when `xngin_fail open` let it pass. One given up on while the rules
  ran can have a record, though its verdict was not applied.

`SecAuditEngine`, `SecAuditLog`, `SecAuditLogParts` and the other
`SecAudit*` directives in a profile do nothing: zentinel-modsec skips
them as unknown directives, without a word on stderr. `--events` turns
the log on, and the mode is always the one above.

A record holds every message in scope, `noauditlog` ones included;
`noauditlog` only keeps a message from making a record by itself, as in
v3. A rule leaves a message when it matches, unless the last of its
`log`, `nolog`, `auditlog` and `noauditlog` (its phase's
`SecDefaultAction` counted first) is `nolog` or `noauditlog`: such a
rule is in no record (CRS 901450 and 980170 are). A rule with
`noauditlog` before a later `log` leaves a message marked
`noauditlog`.

One record per decision at most:

- request (`http-request`): one record once phase 1 denied or phase 2
  is done. A request with a body that a phase-1 rule denies gets it at
  NOTIFY time, before the body arrives;
- response (`xngin_response`): phases 1 and 2 run again on the request
  headers nginx sends with the response (`req-headers`), then 3 and 4.
  The record holds the messages of phases 3 and 4 only, and there is
  one only when the response was denied (by a rule or by crs_waf's own
  403), `DetectionOnly` waived crs_waf's own 403 (an allow with
  `crs_waf.reason`), or phases 3 and 4 left a message or matched a
  rule, and the rules above keep it. A response allowed with no
  phase-3 or phase-4 match gets no record, whatever the request phases
  logged. When the replay of phases 1 and 2 denies (the request stream
  did not run crs_waf, or failed open), phases 3 and 4 do not run and
  the body is not decoded: the response is denied by that rule, and its
  record holds the replay's messages, the deciding one among them. When
  a phase-3 rule denies, phase 4 does not run and the body is not
  decoded either: the response is denied by that rule (its status,
  message and id, no `waf_decode`), and its record names it, phase 3.

The request record and the response record of one request carry the
same `unique_id`, the engine's `request-id`. When the engine sends
none, each record gets the library's own id, and the two cannot be
joined.

### Size, rotation and stop

A record of the rule above is about 1 KiB; a record of a stock CRS v4
deny with a browser's request headers was 1 to 3 KiB (up to five
messages) over a corpus of attacks. The bounds:

- the method, URI and headers come from one NOTIFY of at most 16 KiB
  (crs_waf takes no larger frame): escaped, up to 96 KiB, since JSON
  writes a control byte as six (`\u0001`);
- each message adds its `msg`, `logdata`, matched variable and matched
  value, each cut at 512 bytes and then marked ` (N characters
  omitted)` (N counting the bytes left out, as v3 marks a cut): up to
  about 13 KiB escaped. The variable is cut too because a body
  argument's name (`ARGS:name`) is the client's, as long as the body.
  The rule's own `rev`, `ver` and tags come on top;
- a record has one message per rule that matched and logged, with no
  limit.

Records go to a writer thread through a queue of 1024 lines, as in
leak_watch. The queue counts lines, not bytes: full of 3 KiB records it
holds 3 MiB; full of records with 96 KiB of headers and ten messages at
the caps, about 230 MiB. A decision never waits for the log: a record
that finds the queue full (a stalled writer) or the writer gone is
dropped. crs_waf has no metrics, so nothing reports these drops while
it runs; a stop says how many there were (below). The thread writes
in batches of at most 256 lines and flushes after each one (to a
socket, line by line).

SIGHUP reopens an `--events` file, as leak_watch's does: after a rotation
renamed the file, the agent writes what it still buffers to the renamed
one and goes on in a new file at the path. If that write fails, the
bytes go to the new file instead (`reopen PATH: the old file's buffered
events did not flush; writing them to the new file`); if the open fails,
the agent keeps writing to the old file (`reopen PATH: reason; still
writing to the old file`) and the next SIGHUP tries again. With
`--events -` a SIGHUP does nothing. In logrotate, rename and send SIGHUP
in `postrotate` rather than use `copytruncate`, which can lose lines
written during the copy.

SIGTERM or SIGINT stops the agent (`crs_waf: SIGTERM, stopping`): it
stops listening, ends its conns, writes every record still queued and
exits 0. It waits for the writer up to 5 s after the signal. A failed
write (a full disk, a closed pipe; not a unix socket, see
[below](#records-to-a-unix-socket)) does not hold the writer up: the
first one is reported on stderr (`event write failed: reason (further
failures are counted)`), and the agent still exits 0. Before it exits,
the stop says what went missing, one line each when there is any:
`crs_waf: N events dropped: the queue was full or the writer gone` and
`crs_waf: N event writes failed` (attempts, not events: a failed flush
may leave bytes that a later one writes). When a write blocks instead
(a FIFO nobody reads, a hung network mount), or on a second SIGTERM or
SIGINT, the agent gives up and exits 1, after one line on stderr:
`crs_waf: the event writer did not finish; at most N events lost` (an
upper bound: the writer's last batch counts whole), or, with none waiting,
`crs_waf: the event writer did not finish in time`. If stderr is stuck
too, it still exits 1 half a second later. Records still queued or
being written when it is killed (SIGKILL) or crashes are lost uncounted.

Without `--events` crs_waf handles no signal: SIGHUP, SIGTERM and
SIGINT end it at once, as before.

Records hold client addresses, full URIs with their query strings, the
request headers nginx sends (credentials included: `Authorization`,
`Cookie`) and, in a response record, the response headers
(`Set-Cookie`), plus up to 512 bytes of each value a rule matched,
which can be a password or a token a rule looked at. crs_waf redacts
nothing. Keeping a header out with `xngin_header_exclude` keeps it out
of the rules too (CRS inspects `Cookie`), so limit who can read the log
instead: the file's group can, and so can anyone a default ACL on its
directory lets in.

### Records to a unix socket

`--events unix:/run/collector/events.sock` writes no file: crs_waf
connects to the unix stream socket at that absolute path, where a log
collector listens, and sends each record there as the line a file would
get. The writer is leak_watch's:
[its README](../agents/rust/examples/leak_watch/README.md#events-to-a-unix-socket)
says how it connects again, what it reports on stderr and which records
can be lost uncounted. Let only the receiver's user, or root, write to
the socket's directory: crs_waf sends the records to whatever listens
at the path. What differs from a file:

- it starts and decides without a receiver. Up to 1024 records wait in
  the queue behind the one being sent, later ones are dropped;
- while it runs, only stderr tells of a socket that fails (`event socket
  PATH: reason; events wait in the queue`), and nothing tells of a
  receiver that is connected but does not read;
- a stop with records still to send tries for up to 5 s, then exits 1 with
  the `at most N events lost` line; with none it exits 0. Its `N event
  writes failed` counts failed connects too;
- a SIGHUP changes nothing.

A socket path that is empty, relative or too long, and any address that
starts with `tcp:` or `tls:`, is refused at the start (`crs_waf: bad
--events: ADDRESS: reason`, exit 2). A file whose own name starts with
`unix:`, `tcp:` or `tls:` is given with `./` in front.

## 10. Async response tap

`xngin_response async` copies the first `xngin_res_body_max` body bytes
of each response to the agent while the response goes to the client
unchanged. The agent gets an `http-response` NOTIFY flagged `ASYNC`,
BODY frames, and `LAST` (whole body) or `LAST|TRUNCATED` (a prefix). A
verdict is optional and only stops the copy.

```nginx
http {
    xngin_agent_group waf     { server unix:/run/xngin/waf.sock; }
    xngin_agent_group monitor { server unix:/run/xngin/monitor.sock; }

    # the types worth reading; `volatile`: decide on this response
    map $xngin_response_media_type $is_text {
        volatile;
        default           0;
        text/html         1;
        text/plain        1;
        application/json  1;
    }

    server {
        location / {
            xngin_enable on; xngin_group waf;   # blocking request inspection
            xngin_response async;               # copy, never hold
            xngin_response_group monitor if=$is_text;  # taps on their own conns
            xngin_res_body_max 256k;            # bytes copied per response
            proxy_pass http://backend;
        }

        location /files/ {
            xngin_response async;               # tap without request inspection
            xngin_response_group monitor;
            sendfile off;                       # file bodies reach the tap
            root /srv;
        }

        location = /xngin-status { xngin_status; }
    }
}
```

Notes:

- Compressed upstream bodies are copied as sent (`content-encoding` is
  in the NOTIFY); the agent decodes and bounds the decoded size (SPEC
  §4.5). A body nginx compresses itself (`gzip on`) is copied before
  compression.
- `xngin_status` per group: `tap_sent` (taps opened), `tap_trunc`
  (ended `LAST|TRUNCATED`), split by reason into `tap_trunc_cap` (the
  cap), `tap_trunc_file` (file-backed bytes), `tap_trunc_queue` (the
  send-queue mark) and `tap_trunc_timeout` (`xngin_tap_timeout`),
  `tap_dropped` (skipped, never queued: no ready conn with the caps and
  a free stream, a NOTIFY that does not fit the conn's tap share of the
  send queue, or a multi-range response nginx builds itself from a
  body it does not copy at the upstream input, a cache hit for one).
  Per request, `$xngin_tap` in `log_format`; monitoring: §12 and
  [metrics.md](metrics.md#group-counters).
- The separate group keeps tap bytes off the conns that carry blocking
  request inspection. One shared group works too (request frames go
  first), but an agent that reads its conn in order sees request frames
  behind the tap bytes it has already received.
- `xngin_enable off` does not stop a tap; `xngin_response off` does.
- `$xngin_response_media_type` is the Content-Type before any
  parameter, in lower case. A response whose type the `map` does not
  list, or without a Content-Type, gets the `default` and passes
  untapped; leave out `if=` to tap every type, as `/files/` above does.
  More conditions: §16. A copy for each of several agents: §17.
- The module never reads a file for the tap. A buffered proxied body
  (a `proxy_cache` miss and a body that spills to a temp file
  included) is copied as nginx reads it from the upstream. With
  `sendfile on` (no TLS, or kTLS) a cache hit or a static file reaches
  the tap as file buffers and ends `LAST|TRUNCATED`, counted in
  `tap_trunc_file`; hence `sendfile off` in `/files/` above. The config
  reference, *Which response bodies the async tap sees*, lists the
  cases and the settings that inspect every body.

## 11. Data-leak monitoring (leak_watch example)

`agents/rust/examples/leak_watch` searches response bodies for phrases
or regexes from a list (SQL errors, stack traces, keys) and writes one
JSON line per hit. On tapped responses (§10) it only logs, and no
client byte waits for it. On held responses (`xngin_response on`) it
logs too by default, and with `--action deny` denies a response that
hits. Flags, list syntax, event fields and metrics:
[its README](../agents/rust/examples/leak_watch/README.md).

```sh
cat > /etc/xngin/leaks.txt <<'EOT'
You have an error in your SQL syntax
Traceback (most recent call last)
-----BEGIN RSA PRIVATE KEY-----
EOT

(cd agents/rust && cargo run --release --example leak_watch -- \
    --listen unix:/run/xngin/leak.sock --pm-file /etc/xngin/leaks.txt \
    --max-decoded 1048576 --events /var/log/xngin/leaks.jsonl)
```

`--max-decoded` bounds the decoded bytes scanned per response (default
256 KiB). A compressed copy of `xngin_res_body_max` bytes decodes to
several times that, so set it to at least `xngin_res_body_max`, higher
to scan all of a compressed copy.

```nginx
http {
    xngin_agent_group leaks { server unix:/run/xngin/leak.sock; keepalive 4; }

    # the types worth reading; `volatile`: decide on this response
    map $xngin_response_media_type $is_text {
        volatile;
        default           0;
        text/html         1;
        text/plain        1;
        application/json  1;
    }

    server {
        server_name www.example.com;
        # realip (--with-http_realip_module): client_ip is the client,
        # not the load balancer
        set_real_ip_from 192.0.2.0/24;
        real_ip_header X-Forwarded-For;

        location / {
            xngin_response async;               # copy, never hold
            xngin_response_group leaks if=$is_text;
            xngin_res_body_max 256k;            # raw bytes copied per response
            xngin_header_include host x-request-id;  # event host, x_request_id
            proxy_pass http://backend;
        }
    }
}
```

Result: a response whose decoded body contains `Traceback (most recent
call last)` within the first `--max-decoded` bytes (of a copy of at
most `xngin_res_body_max` raw bytes) goes to the client unchanged, and
the agent appends one event line to `leaks.jsonl`.

A response of a type the `map` does not list, or without a
Content-Type, passes untapped, so a leak in a skipped type
(`application/problem+json`, a backend that echoes a client-chosen
type) goes unseen. Leave out `if=` to tap every type.

To block leaks, hold the response and start the agent with
`--action deny` (`--deny-status`, default 403). Run it with
`--action log` (the default) first to see what it would deny: the
events say `"action":"log"`, `"mode":"hold"`. The two differ on one
kind of body: `log` decodes a body without `Content-Encoding` that
starts with the gzip or zstd magic, `deny` scans it as it is. Such a
body can log a hit that `deny` would let through, or fail to decode
(`decode_error`) where `deny` would scan it; `sniffed` counts these
bodies, taps included.

```nginx
http {
    xngin_agent_group waf       { server unix:/run/xngin/waf.sock; }
    xngin_agent_group leaks_on  { server unix:/run/xngin/leak.sock; keepalive 4; }

    # the types worth reading; `volatile`: decide on this response
    map $xngin_response_media_type $is_text {
        volatile;
        default           0;
        text/html         1;
        text/plain        1;
        application/json  1;
    }

    server {
        location /api/ {
            xngin_enable on; xngin_group waf;   # hold needs an xngin_group line
            xngin_response on;                  # hold: the client waits for the verdict
            xngin_response_group leaks_on if=$is_text;  # held responses on conns of their own
            xngin_res_body_max 256k;            # larger bodies pass (see below)
            xngin_timeout 200ms;                # verdict wait; the waf step's too
            xngin_fail open;                    # default close: agent outage = 503
            proxy_pass http://backend;
        }
    }
}
```

The request step may use leak_watch's group too: it allows every
request at its NOTIFY, unscanned, and takes no request body. A request
head over that agent's frame cap is still denied 400 by default, as
`xngin_fail open` does not cover it; add `xngin_head_uninspectable
pass;` when the request step inspects nothing.

Result: under `--action deny` a response whose decoded body contains a
list entry within the first `--max-decoded` bytes gets the deny status
instead of its body, with `$xngin_reason` `leak`; the event says
`"action":"deny"`. Other responses go out unchanged once scanned.

- `xngin_fail` defaults to `close`: an agent that is down or does not
  answer in time gives the client a 503, under `--action log` too.
- `xngin_timeout` bounds the wait for the verdict from the body's last
  frame. It must cover the scan, and a verdict also waits behind the
  scans of the other responses on the same agent conn: give held
  responses a group of their own.
- Set in the location, `xngin_timeout` and `xngin_fail` apply to the
  request step too; `timeout=` and `fail=` on the
  `xngin_response_group` line set them for the held responses alone.
- The agent's `--max-streams` bounds the streams open per conn: a
  response that finds every conn of `leaks_on` full is not held but
  gets `xngin_fail` (a 503 under `close`, unscanned under `open`), so
  size `keepalive` and `--max-streams` for the held responses open at
  peak.
- List text types only in the `map`: a held body of another type costs
  the client the hold and the agent a decode for nothing.
- A body declared over `xngin_res_body_max` is not scanned. One of
  unknown length is scanned until it grows past the cap; if the scan
  is still running then, the rest passes unscanned, or the response
  fails under `xngin_res_oversize fail`. An `allow` that comes back
  before the cap (a hit under `--action log`, the `--max-decoded`
  cut, an unsupported or corrupt coding) ends the hold, and the rest
  passes unscanned even under `xngin_res_oversize fail`.
- Under `proxy_cache` hold inspects every cached serve again, so
  `--action log` writes an event per cache hit of a leaking response.
  A deny that comes while the body is still downloading keeps it out
  of the cache; one that comes after nginx read the whole upstream
  body does not, and each hit is denied again.
- `--action deny` does not block taps: an `xngin_response async`
  location only logs.

Hold has side effects of its own (`Range`, 103 Early Hints) and
response shapes it cannot hold: see *Hold side effects*,
*Uninspectable response shapes* and *Responses and `proxy_cache`* in
the [config reference](config-reference.md#location--server-context).

## 12. Monitoring (xngin_status, Prometheus)

`xngin_status` reports counters and agent gauges for the whole nginx
instance, whichever worker answers ([metrics.md](metrics.md)). Serve
both formats on a port only the monitoring host reaches, and log each
tap's outcome:

```nginx
http {
    xngin_agent_group monitor { server unix:/run/xngin/monitor.sock; }
    log_format tap '$remote_addr "$request" $status tap=$xngin_tap';

    server {
        listen 8080;
        allow 192.0.2.10;                       # the Prometheus host
        deny all;
        location = /xngin-status  { xngin_status; }             # JSON
        location = /xngin-metrics { xngin_status prometheus; }  # text 0.0.4
    }

    server {
        location / {
            xngin_response async;
            xngin_response_group monitor;
            access_log /var/log/nginx/tap.log tap;
            proxy_pass http://backend;
        }
    }
}
```

The log line carries `tap=done`, `tap=trunc_queue`, `tap=dropped`,
`tap=aborted`, … per response (`tap=-` without a tap), so truncation and
drops can be counted by host or URI from the logs. In a location whose
`async` lines name several groups the value is a list of `group:outcome`
(§17). The list has spaces: quote it in the format then,
`tap="$xngin_tap"`.

Scrape config (one target per nginx instance; any worker answers for
all):

```yaml
scrape_configs:
  - job_name: xngin
    metrics_path: /xngin-metrics
    static_configs:
      - targets: ["web1.example.com:8080", "web2.example.com:8080"]
```

On Angie, `prometheus xngin;` can serve the same series in place of
`xngin_status prometheus`
([metrics.md](metrics.md#angie-api-and-prometheus-xngin), limits
included); the scrape config and rules below stay.

```nginx
include /etc/angie/prometheus_xngin.conf;  # http block, from module/
location = /xngin-metrics { prometheus xngin; }  # the 8080 server
```

Alert rules. Counters restart from zero on an nginx restart or a group
rename, so use `rate()`/`increase()`, never raw values. A truncated tap
is one of the `result="sent"` taps; tap attempts are `sent` + `dropped`.

```yaml
groups:
  - name: xngin
    rules:
      # the agent reads too slowly: tap frames hit the send-queue mark
      # and body bytes it should have had are lost
      - alert: XnginTapQueueTruncation
        expr: sum by (instance, group) (rate(xngin_tap_truncated_total{reason="queue"}[5m])) > 0
        for: 10m
        annotations:
          summary: "{{ $labels.group }}: response taps cut at the send queue"

      # taps never opened: no ready conn with room, or the agents are down
      - alert: XnginTapsDropped
        expr: |
          sum by (instance, group) (rate(xngin_tap_total{result="dropped"}[5m]))
            / sum by (instance, group) (rate(xngin_tap_total[5m])) > 0.01
        for: 10m
        annotations:
          summary: "{{ $labels.group }}: over 1% of response taps dropped"

      # coverage: the share of tap attempts the agent got whole or up to
      # the configured cap (cut at the cap is expected; dropped, file,
      # queue and timeout cuts are not)
      - alert: XnginTapCoverageLow
        expr: |
          (
            sum by (instance, group) (rate(xngin_tap_total{result="sent"}[5m]))
            - sum by (instance, group) (rate(xngin_tap_truncated_total{reason!="cap"}[5m]))
          )
            / sum by (instance, group) (rate(xngin_tap_total[5m])) < 0.95
        for: 15m
        annotations:
          summary: "{{ $labels.group }}: agents see under 95% of tapped responses"
```

Taps that end without `LAST` (the request ended first, a frame could
not be queued, the agent sent ABORT or a verdict, or its conn was lost)
have no counter of their own: they stay in `result="sent"`, so they
count as covered here; `$xngin_tap` shows them as `aborted`, or `done`
when a verdict ended the tap. A tap the agent skipped over its own
budget counts as covered too: export `TapsSkipped()` (Go SDK) or
`taps_skipped()` (Rust).

`xngin_agent_conns{state="ready"}` at 0 means no worker has a ready
conn to that agent; after a reload it can exceed the steady value while
old workers drain.

## 13. Deciding on a body before it ends (sink_gate example)

A Rust agent can take the body of a blocking request or a held
response (`xngin_response on`) through a `BodySink` and answer before
the body ends. `agents/rust/examples/sink_gate.rs` denies as soon as a
marker shows up, across BODY frames too; its module docs give the flags
and what it does with truncated and encoded bodies, and the SDK's
`sink` module docs the rules.

```sh
(cd agents/rust && cargo run --release --example sink_gate -- \
    --listen unix:/run/xngin/waf.sock --deny-marker EVIL --status 403)
```

```nginx
location /upload/ {
    xngin_enable on;
    xngin_group waf;
    xngin_body_inspect on;          # stream the request body
    xngin_response on;              # hold the response, sink it too
    proxy_pass http://backend;
}
```

## 14. Request target rewrite (req-uri / req-args)

Send the request upstream under a different target than the client
asked for — a `rewrite ... break` decided by the agent at verdict
time: no location re-matching, `$uri`/`$args` follow the rewrite,
`$request_uri` still shows the original. `req-uri` carries the full
`/path[?args]` percent-encoded as it should go on the wire; `req-args`
replaces the query string alone (empty clears it). `req-uri` wins when
both are set.

```python
{"match": {"uri_contains": "/legacy/"},
 "verdict": {"action": "allow", "req_uri": "/v2/items?src=legacy"}}
```

Result: `GET /legacy/42?x=1` reaches upstream as `/v2/items?src=legacy`
— the `?` in the value replaces the query wholesale; without it the
client's args would carry over. Values are wire-format: escape `&`,
`=`, spaces and non-ASCII bytes in any resolved data (`%26` must not
become a parameter separator). A value that does not parse as a
request-line URI is ignored with a warning and the original target
stands.

## 15. Take a backend out of rotation (peer-down / peer-up)

An agent that health-checks or judges your backends pushes a CONTROL
op and nginx stops picking the server, in every worker, until the mark
expires or the agent lifts it. No request goes through the agent for
this. The upstream needs a `zone`, and the group must list it:

```nginx
http {
    upstream app {
        zone app 128k;
        server 10.0.0.5:8080;
        server 10.0.0.6:8080;
    }
    xngin_agent_group health {
        server unix:/run/xngin/health.sock;
        upstream_control app;
    }
    server {
        location / { proxy_pass http://app; }
    }
}
```

```go
// in the agent, when 10.0.0.5 starts failing; repeat within the ttl to
// keep it down
srv.PushControl(xngin.ControlOp{Op: "peer-down", Upstream: "app",
    Server: "10.0.0.5:8080", TTL: 30})
// when it recovers
srv.PushControl(xngin.ControlOp{Op: "peer-up", Upstream: "app",
    Server: "10.0.0.5:8080"})
```

Result: requests go to `10.0.0.6` only; the error log shows
`xngin: server "10.0.0.5:8080" of upstream "app" marked down by group
"health" (ttl 30)`. With every server down nginx answers 502. A server
that is `down` in the config is not touched, and a reload clears all
marks. Details: [config-reference.md](config-reference.md#taking-a-backend-down-from-an-agent).

## 16. Choosing which agent gets a response

`xngin_response_group` is repeatable, and each line can have a
condition, which holds when the value of `if=` is neither empty nor `0`.
The lines are checked from the top. Here text for one client network is
held for a scan by `leaks`, and `audit` gets a copy of every other 5xx
and of a tenth of the other text responses; everything else reaches no
agent.

```nginx
http {
    xngin_agent_group waf   { server unix:/run/xngin/waf.sock; }
    xngin_agent_group leaks { server unix:/run/xngin/leak.sock; }
    xngin_agent_group audit { server unix:/run/xngin/audit.sock; }

    # by media type and by status: `volatile`, as both belong to the
    # response
    map $xngin_response_media_type $is_text {
        volatile;
        default           0;
        ~^text/           1;
        application/json  1;
    }
    map $status $is_5xx {
        volatile;
        default  0;
        ~^5      1;
    }

    # by client network
    geo $from_partner {
        default          0;
        198.51.100.0/24  1;
    }

    # a sample: a tenth of the requests
    split_clients $request_id $in_sample {
        10%  1;
        *    0;
    }

    # two conditions at once
    map "$is_text:$from_partner" $partner_text {
        volatile;
        default  0;
        "1:1"    1;
    }
    map "$is_text:$in_sample" $sampled_text {
        volatile;
        default  0;
        "1:1"    1;
    }

    log_format resp '$remote_addr $status "$sent_http_content_type" '
                    'tap=$xngin_tap reason=$xngin_reason';

    server {
        xngin_enable on; xngin_group waf;       # requests; a hold needs it

        xngin_response_group leaks mode=blocking timeout=200ms fail=open
                                   if=$partner_text break;
        xngin_response_group audit mode=async if=$is_5xx;
        xngin_response_group audit mode=async if=$sampled_text;

        xngin_res_body_max 256k;                # for every line
        access_log /var/log/nginx/resp.log resp;

        location / {
            proxy_pass http://backend;
        }

        location /static/ {
            xngin_response off;                 # none of the lines here
            root /srv;
        }
    }
}
```

What goes where in `/`:

| response | goes to |
|---|---|
| text to 198.51.100.0/24, any status | `leaks`, held. With that agent down it passes (`fail=open`); `audit` does not get it |
| a 5xx, any type, to anyone else; a 5xx that is no text to 198.51.100.0/24 | `audit`, a copy |
| other text to anyone else | `audit`, a copy, for a tenth of the requests |
| the rest | no agent |

- The first line needs `break`: it holds the response, and a line of
  another group follows. The two `audit` lines name one group and need
  none: a response both conditions hold for is copied once.
- `xngin_response` is not set in the server: every line has its own
  `mode=`. `xngin_response off` still ends them all in `/static/`.
- `$sampled_text` takes a tenth of the requests, not of the clients. Use
  `$remote_addr` in `split_clients` to follow whole clients.
- The hold's side effects do not wait for the condition: `/` forwards no
  client `Range` upstream and drops 103 Early Hints for everyone.
- The rules, the inheritance and the reason for `volatile`: *Response
  group lines* in the
  [config reference](config-reference.md#response-group-lines).

## 17. One response to several agents

Each group with an `async` line whose condition holds gets its own copy
of the response. Here `leaks` searches text for leaked data (§11), `crs`
runs the response rules of the CRS and only logs what they find (§9,
with `SecResponseBodyAccess On`), and `audit` gets every 5xx and the
responses to a tenth of the requests.

```nginx
http {
    xngin_agent_group leaks { server unix:/run/xngin/leak.sock; }
    xngin_agent_group crs   { server unix:/run/xngin/crs.sock; }
    xngin_agent_group audit { server unix:/run/xngin/audit.sock; }

    # `volatile`: both belong to the response
    map $xngin_response_media_type $is_text {
        volatile;
        default           0;
        ~^text/           1;
        application/json  1;
    }
    map $status $is_5xx {
        volatile;
        default  0;
        ~^5      1;
    }

    split_clients $request_id $in_sample {
        10%  1;
        *    0;
    }

    log_format copies '$request_id "$request" $status tap="$xngin_tap"';

    server {
        xngin_response_group leaks mode=async if=$is_text;
        xngin_response_group crs   mode=async if=$is_text timeout=30s;
        xngin_response_group audit mode=async if=$is_5xx;
        xngin_response_group audit mode=async if=$in_sample;

        xngin_res_body_max 256k;                # for every copy
        xngin_var rid $request_id;              # the same id for every agent
        access_log /var/log/nginx/copies.log copies;

        location / {
            proxy_pass http://backend;
        }

        location /reports/ {                    # a 5xx to audit alone
            xngin_response_group audit mode=async if=$is_5xx break;
            xngin_response_group leaks mode=async;
            proxy_pass http://backend;
        }
    }
}
```

What the log shows when every copy is complete:

| response | `/` | `/reports/` |
|---|---|---|
| text, 200 | `leaks:done, crs:done` | `leaks:done` |
| text, 503 | `leaks:done, crs:done, audit:done` | `audit:done` |
| an image, 200 | `-` | `leaks:done` |
| an image, 503 | `audit:done` | `audit:done` |

In `/`, a request in the sample has `audit:done` in the first and third row
too.

- The copies do not depend on each other. While the `leaks` agent is
  down, a text 503 in `/` logs `leaks:dropped, crs:done, audit:done`,
  and the client gets the response as always.
- No line needs `break` here: lines of different groups may follow each
  other when all of them are `async`. In `/reports/` it keeps a 5xx from
  `leaks`.
- `audit` gets one copy of a 5xx that is in the sample too: a group
  takes a response by its first line that matches.
- Each copy costs worker CPU time, memory and traffic: a text 503 goes
  to three agents, up to 256 KB to each. Name a group only for the
  responses its agent reads.
- `$request_id` is the same in the log and in the `rid` variable of
  every copy, for an agent that records it. leak_watch and crs_waf do
  not: their records of one request share the `unique_id`, and only
  where a request step ran (`xngin_enable on` and an `xngin_group` line
  that matches).
- The limits and the counters are per group: *Several copies* in the
  [config reference](config-reference.md#several-copies).

## 18. Copying the traffic of some clients

`if=` on an `xngin_group` line selects requests as §16 selects
responses. Here `record` gets copies of requests, bodies included, and
of responses of one client network; the table below says of which
requests. Nothing waits for it, and for all other clients nothing is
copied.

```nginx
http {
    xngin_agent_group waf    { server unix:/run/xngin/waf.sock; }
    xngin_agent_group strict { server unix:/run/xngin/strict.sock; }
    xngin_agent_group record { server unix:/run/xngin/record.sock; }

    # by client network
    geo $watched {
        default          0;
        198.51.100.0/24  1;
    }

    server {
        xngin_enable on;
        xngin_body_inspect on;
        xngin_body_max     256k;                # bytes copied per request
        xngin_res_body_max 256k;                # and per response
        xngin_response_group record mode=async if=$watched;

        # copies only
        location / {
            xngin_group record mode=async if=$watched;
            xngin_body_uninspectable pass;      # never refuse a request
            proxy_pass http://backend;
        }

        # requests are inspected, and copied for the same clients
        location /api/ {
            xngin_group waf;
            xngin_group record mode=async if=$watched;
            proxy_pass http://backend;
        }

        # one agent or the other
        location /login/ {
            xngin_group strict if=$watched break;
            xngin_group waf;
            proxy_pass http://backend;
        }
    }
}
```

Who gets the request:

| request | from 198.51.100.0/24 | from anyone else |
|---|---|---|
| `/` | `record` | no agent |
| `/api/` | `waf`, then `record` if it allowed | `waf` |
| `/login/` | `strict` | `waf` |

- `xngin_body_uninspectable pass` in `/` is needed: the default `deny`
  answers 413 to a body over `xngin_body_max`, also when the only line
  that matches is async. Under `pass` the agent gets the first 256 KiB,
  the last frame flagged `TRUNCATED`, and the upstream the whole body.
  nginx's own `client_max_body_size` still applies.
- With one async line matching, the module does not read the body ahead
  of the upstream. Add `proxy_request_buffering off` where the upstream
  should get an upload as it comes.
- `/api/` keeps the default `deny`. There a body over the cap is refused
  whoever sends it, and `waf` gets every other body whole. So does
  `record`, for a client in the network and once `waf` has allowed the
  request. For such a client two lines match: the module reads the whole
  body before `waf` is asked. Under `pass` neither agent would get any
  byte of its bodies with a declared length over the cap, and `waf`
  would have only the `body-truncated` flag to go by.
- `/login/` needs the `break`, or a client in the network is sent to
  `waf` as well once `strict` has allowed it.
- `record` may be down or slow: no request waits for an async line or
  fails with its agent. The copy is missing then, or ends early.
- The request and the response of one exchange have the same
  `request-id` in both NOTIFYs. In `/login/` the responses to the
  network go to `record` too, by the server's `xngin_response_group`.
- A client cannot choose its address. With a header or a cookie in the
  condition any client decides whether its requests are copied. Do not
  use one in `/login/`, where it would pick the agent that decides, nor
  next to a blocking line as in `/api/`.
- The rules in full: *Request group lines* in the
  [config reference](config-reference.md#request-group-lines).
