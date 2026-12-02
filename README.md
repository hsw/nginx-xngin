# xngin

[![CI](https://github.com/ne4u/nginx-xngin/actions/workflows/ci.yml/badge.svg)](https://github.com/ne4u/nginx-xngin/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%2B%20Commons%20Clause-blue)](LICENSE)

Engine and agent offload protocol for nginx traffic decisions. An http 
module (`ngx_http_xngin_module`) offloads request allow/deny/mutate 
decisions to N external agents — local (Unix sockets) or remote (TCP) — 
over **XNAP**, a custom low-latency multiplexed binary protocol. Use it
for WAF, ACL, rate limiting, bot detection, auth, fraud scoring, 
anything.

```
GET / ──► nginx ──NOTIFY──► agent ──VERDICT──► allow → upstream
```

## Features

- **Multiplexed persistent conns**: many requests share one conn per
  worker↔agent; stream-id demux; ~1 local RTT per decision
- **Scale to N agents**: `xngin_agent_group` of mixed UDS/TCP servers,
  weights, keepalive conns, PING/PONG health checks, automatic failover
  and stream replay
- **Blocking + async modes**: enforce on the request path, or observe
  (detect/monitor) with zero added latency
- **Full verdicts**: allow, deny (status + custom body), redirect,
  request header set/unset before upstream, request body replacement,
  response header set/unset and body replacement, `$xngin_*` variables
- **Two-stage response handling**: blind verdict-time `res-*` ops, or a
  held `http-response` round-trip where the agent inspects the real
  upstream response before it's released (`xngin_response on`), or an
  async response tap that copies the first bytes to the agent without
  delaying the client (`xngin_response async`)
- **Verdict cache**: shm zone keyed by `xngin_cache_key`; agents opt in
  with `cache-ttl` — repeat traffic skips the wire entirely
- **Body inspection**: flag-gated, capped, streamed as BODY frames
- **TLS fingerprinting**: `xngin_tls_inspect` captures the ClientHello —
  raw `ch-raw` plus engine JA4 and JA4one (dynamic extensions dropped:
  stable across resumption) in the NOTIFY (a `q` transport char on
  QUIC, plus the client's QUIC transport params as `quic-tp`/`quic-tps`),
  as `$xngin_ja4`/`$xngin_ja4one` vars; the `ja4-fp` example agent
  recomputes JA4/JA4_r and returns them as headers and `$xngin_*` vars
- **HTTP/2 + HTTP/3 fingerprinting**: `xngin_h2_inspect` tees the first
  bytes off each connection (no nginx patches — installed through
  `c->ssl->handler` on TLS and `ls->handler` for h2c/QUIC streams) and
  produces `h2-fp` (Akamai format:
  `settings|window_update|priorities|pseudo_header_order`) and `h3-fp`
  (`settings|pseudo_header_order`), in the NOTIFY and as
  `$xngin_h2fp`/`$xngin_h3fp` vars
- **JA4H / JA4T / JA4L**: every request's `ja4h` (JA4H: method/version/
  header-order/cookie fingerprint) + `ja4h-raw` ride the NOTIFY along
  with `$xngin_ja4h`. On Linux, `xngin_tcp_inspect` sets `TCP_SAVE_SYN`
  on the listener and emits `ja4t` (the client's TCP-stack fingerprint)
  + `$xngin_ja4t` — no nginx patch, unlike the FoxIO module this is
  derived from. `ja4l` (+`$xngin_ja4l`) approximates JA4L from the
  TLS CH→Finished span and the socket TTL
- **Optional mTLS to agents**: `ssl on` in the agent group — engine
  verifies agent certs and can present its own for mutual auth; FIPS-
  capable stacks on every SDK (OpenSSL FIPS / boringcrypto / aws-lc-rs)
- **Tiny dependency footprint**: zlib + libbrotlidec (response-body
  inflate for inspection); everything else is pure nginx APIs

## Prior art

Offloading traffic decisions to an external agent is a proven pattern —
nginx was just missing an open implementation of it:

- **HAProxy [SPOE/SPOP](https://github.com/haproxy/haproxy/blob/master/doc/SPOE.txt)**
  — the model XNAP follows: multiplexed binary frames over persistent
  conns, `set-var` actions back to the engine. Production-proven
  (`coraza-spoa`, `spoa-server`), but HAProxy-only.
- **Envoy [`ext_proc`](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)**
  — the same idea over gRPC bidi-streams, including streamed body
  modes. Capable, but pulls in an h2 + HPACK + protobuf stack.
- **Fastly (Signal Sciences) [Next-Gen WAF](https://www.fastly.com/documentation/guides/next-gen-waf/deployment-types/module-agent-deployment/nginx-module/about-the-nginx-module/)**
  — a commercial nginx C module doing request→agent RPC over UDS/TCP
  for allow/block/rate-limit verdicts. Validates the architecture at
  scale, but closed-source and WAF-specific.
- **ICAP (RFC 3507)** — request/response content adaptation; mostly AV
  scanning, heavyweight, no multiplexing.
- **In-process alternatives** — [`ngx_wasm_module`](https://github.com/Kong/ngx_wasm_module)
  (proxy-wasm), njs, `auth_request` subrequests: either no agent at
  all or headers-only decisions.

**The gap**: no open, spec'd, mutation-capable offload protocol for
nginx. XNAP combines what none of the above do together — streamed
bodies with early verdicts, full request/response mutation, agent
output as first-class `$xngin_*` variables for logs and headers, and
TLS ClientHello/JA4 + h2/h3 fingerprint visibility — on a ~400-line
zero-dependency codec.

## Repo

| path | what |
|---|---|
| `SPEC.md` | XNAP wire protocol (v1) |
| `module/` | the nginx module (C) |
| `ssl-fingerprint/` | standalone patch-free JA4/h2 fingerprint module pair — phuslu/nginx-ssl-fingerprint parity without source patches |
| `agents/go/` | `xngin-go` SDK + **edge-guard** (IP ACL + rate limit) and **ja4-fp** (JA4 fingerprint → headers + vars) agents |
| `agents/rust/` | `xngin-rs` SDK + **mini-waf** (regex rules + anomaly score), **crs-waf** (OWASP CRS via `zentinel-modsec`, per-vhost rulesets) and **min_waf** (monitoring WAF on the async response tap) agents |
| `test/` | pytest harness, scriptable stub agent (3rd impl), conformance vectors, benches, fuzz targets |
| `docs/` | architecture, latency analysis, benchmarks, config reference, examples, multi-vhost policies |

## Quick start

```sh
# requires: nginx mainline >= 1.29 or stable >= 1.30 (verified on
#   1.29.3 / 1.30.2 / 1.31.8); --with-http_ssl_module + OpenSSL >= 1.1.1
#   for TLS fingerprinting and agent mTLS (BoringSSL/AWS-LC/LibreSSL
#   builds work but lose those features with a config-time warning)
# deps: zlib + libbrotlidec dev packages
#   macOS: brew install brotli   Debian/Ubuntu: apt-get install zlib1g-dev libbrotli-dev
#   custom brotli prefix: BROTLI_INC=<dir>/include BROTLI_LIB="-L<dir>/lib" ./configure ...

# build module against nginx source
./configure --add-dynamic-module=$PWD/module && make modules

# nginx.conf
load_module objs/ngx_http_xngin_module.so;
http {
    xngin_agent_group waf { server unix:/run/waf.sock; }
    server {
        location / {
            xngin_enable on; xngin_group waf;
            proxy_pass http://backend;
        }
    }
}

# run an agent
(cd agents/go   && go run ./cmd/edge-guard -listen unix:/run/waf.sock -rate 50)
(cd agents/rust && cargo run --example mini_waf -- --listen unix:/run/waf.sock)
```

See `AGENTS.md` for build/test commands and `docs/` for details.

## Standalone TLS fingerprinting (`ssl-fingerprint/`)

A self-contained, **patch-free** alternative to
[phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint)
for anyone who only wants JA4 / HTTP2 fingerprints as nginx variables:
no nginx or OpenSSL source patches, no agent machinery — loads into a
stock nginx binary with `load_module`.

- `$http_ssl_ja4`, `$http_ssl_greased`, `$http2_fingerprint` (Akamai
  `settings|window_update|priorities|pseudo_header_order`) behind a
  `ja4` directive; stream flavor provides `$stream_ssl_ja4` and
  `$stream_ssl_greased`
- Feature parity with phuslu's build **except JA3**; output verified
  byte-identical across TLS 1.2/1.3, h1/h2, and GREASE ClientHellos by
  `test/bench/fp_parity.py` (6/6 matches)
- Same-or-lower CPU cost under saturation (~1–2% of handshake CPU):
  phuslu's patch serializes fingerprint data on every handshake even
  when disabled — this module defers everything but a single memcpy to
  the first variable read, so `ja4 off` is ~free. Numbers and
  methodology in `docs/benchmarks.md`

```sh
# build against nginx source (stock ./configure args plus:)
./configure --add-dynamic-module=$PWD/ssl-fingerprint \
            --with-http_ssl_module --with-http_v2_module && make modules
# add --with-stream --with-stream_ssl_module for the stream .so

load_module objs/ngx_http_ssl_fingerprint_module.so;
http {
    server {
        listen 443 ssl;
        http2 on;
        ja4 on;
        location / { return 200 "$http_ssl_ja4 $http2_fingerprint\n"; }
    }
}
```

## License

Apache-2.0 with the [Commons Clause](https://commonsclause.com/)
restriction — free to use, modify, and self-host; selling the software
or a hosted/managed service built on it requires a commercial license.
See `LICENSE`.
