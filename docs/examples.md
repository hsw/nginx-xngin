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
- Requires the agent to negotiate capability bit 8 (`CAP_RESP`); agents
  without it are skipped and responses pass through.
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

cat > /etc/crs/storefront.conf <<'EOF'
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/crs/coreruleset/crs-setup.conf
Include /etc/crs/coreruleset/rules/*.conf
SecRuleRemoveById 942100                        # tuned out for this vhost
EOF

cat > /etc/crs/api-strict.conf <<'EOF'
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/crs/coreruleset/crs-setup.conf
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
- `--default-profile` picks the ruleset when no `waf_profile` var
  arrives; without one an untagged request is denied 500 (fail-closed).
  A var naming an unloaded profile is denied 500 likewise.
- The verdict carries `vars` `waf_profile` + `waf_rules` (matched rule
  ids), `waf_decode=capped` on an allow or rule verdict for a response
  body cut at the decode cap, and `score` (accumulated anomaly score) — under
  `SecRuleEngine DetectionOnly` requests are allowed but `waf_rules`
  still lists what would have fired. A request flagged
  `headers-truncated` or `body-truncated` is denied 403 (`crs-waf:
  request headers truncated` / `... body truncated`), DetectionOnly
  included: its rules could not see the whole request.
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
  is denied 403.
- Request bodies are scanned as received: a coded upload
  (`Content-Encoding: gzip` and the like) is not decoded, so phase-2
  rules see the compressed bytes (a known limitation).
- `zentinel-modsec` is young; its measured CRS gaps (a handful of inert
  operators, `XML:` targets flattened) are documented in its README —
  read them before relying on it for a boundary that matters.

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

    server {
        location / {
            xngin_enable on; xngin_group waf;   # blocking request inspection
            xngin_response async;               # copy, never hold
            xngin_response_group monitor;       # taps on their own conns
            xngin_response_types text/html text/plain application/json;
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
- `xngin_response_types` matches the media type before any parameter,
  case-insensitive. A config entry with a parameter lists its media
  type (`nginx -t` warns that the parameter is ignored); a config entry
  with no media type, such as `";x=y"`, fails the config. A response
  whose Content-Type is unlisted, missing or has no media type (the
  header `Content-Type: ;x=y`) passes untapped; use `*` to tap every
  type.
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

    server {
        server_name www.example.com;
        # realip (--with-http_realip_module): client_ip is the client,
        # not the load balancer
        set_real_ip_from 192.0.2.0/24;
        real_ip_header X-Forwarded-For;

        location / {
            xngin_response async;               # copy, never hold
            xngin_response_group leaks;
            xngin_response_types text/html text/plain application/json;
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

`xngin_response_types` matches the media type before any parameter;
unlisted or missing types, and an empty media type such as `;x=y`, pass
untapped, so a leak in a skipped type (`application/problem+json`, a
backend that echoes a client-chosen type) goes unseen. Use `*` to tap
every type.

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

    server {
        location /api/ {
            xngin_enable on; xngin_group waf;   # hold needs a request step
            xngin_response on;                  # hold: the client waits for the verdict
            xngin_response_group leaks_on;      # held responses on conns of their own
            xngin_response_types text/html text/plain application/json;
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
  responses a group of their own. Set in the location, it is the
  request step's timeout there too.
- The agent's `--max-streams` bounds the streams open per conn: a
  response that finds every conn of `leaks_on` full is not held but
  gets `xngin_fail` (a 503 under `close`, unscanned under `open`), so
  size `keepalive` and `--max-streams` for the held responses open at
  peak.
- List text types in `xngin_response_types`: a held body of another
  type costs the client the hold and the agent a decode for nothing.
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
drops can be counted by host or URI from the logs.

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
when a verdict ended the tap.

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
