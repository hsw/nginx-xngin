# xngin (external engine for nginx)

[![CI](https://github.com/ne4u/nginx-xngin/actions/workflows/ci.yml/badge.svg)](https://github.com/ne4u/nginx-xngin/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%2B%20Commons%20Clause-blue)](LICENSE)

**Programmable traffic decisions for nginx.** `ngx_http_xngin_module`
offloads allow/deny/mutate decisions to external agents — written in
any language, running out-of-process, hot-updatable without touching
nginx — over **XNAP**, a multiplexed binary protocol carried on Unix
sockets or TCP. A blocking decision costs about **5µs** against a
native agent; async observation and cache hits are indistinguishable
from baseline.

```
GET /api ──► nginx ──NOTIFY──► agent ──VERDICT──► allow ──► upstream
                 (multiplexed frames)            deny / redirect / mutate
```

Use it for WAF, bot mitigation, ACLs, rate limiting, auth, fraud
scoring — anywhere the decision logic changes faster than nginx
config, or is easier to express in Go, Rust, or Python than in C or
`nginx.conf`.

## Why

HAProxy has SPOE, Envoy has ext_proc, Fastly has a closed commercial
module. nginx has `auth_request` (headers-only, one subrequest per
decision), njs (in-process, single-threaded JS), and proxy-wasm
(in-process sandbox). There is no open, spec'd, mutation-capable
decision-offload protocol for nginx — XNAP is that, on a ~400-line
zero-dependency codec with Go, Rust, and Python implementations kept
in lockstep by shared conformance vectors.

The fingerprints are a second story: JA4 / JA4H / JA4T / JA4L and
h2/h3 (Akamai-format) client fingerprints on a **stock, unpatched
nginx binary** — previously this required patching nginx and OpenSSL
sources ([phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint))
or a FoxIO nginx patch (JA4T).

## Features

- **Decide in any language.** Agents are ordinary processes speaking
  XNAP — no nginx API, no C, no Lua. The NOTIFY carries rich context:
  method/URI/headers, src+dst IP:port, TLS version/SNI/ALPN, every
  fingerprint, a request-id for log correlation, plus arbitrary nginx
  variables via `xngin_var` (e.g. `$ssl_client_s_dn` → per-tenant
  policy). SDKs for Go and Rust; a Python stub in `test/harness/` is
  the third reference implementation.
- **Mutate, don't just filter.** Verdicts allow, deny (status +
  custom body), or redirect — and can set/unset request headers,
  replace the request body, set/unset response headers, replace the
  response body, and return `$xngin_<name>` variables for logs,
  headers, and downstream config. `satisfy any` cannot rescue a deny.
- **Fingerprint clients without patches.** `xngin_tls_inspect`
  captures the raw ClientHello plus computed JA4 and JA4one (stable
  across resumption), QUIC transport params on h3. `xngin_h2_inspect`
  produces Akamai-format h2 fingerprints and five-part h3 stream
  fingerprints (settings, control frames, unidirectional stream
  ordering, QPACK mix, pseudo-header order) over TLS, h2c, and
  QUIC. `xngin_tcp_inspect` adds JA4T, and the TTL half of JA4L
  (with `xngin_tls_inspect`), from the saved SYN (Linux).
  `xngin_ja4h_inspect` adds the per-request JA4H to the NOTIFY. All
  of it lands in the NOTIFY
  and as `$xngin_ja4*` / `$xngin_h2fp` / `$xngin_h3fp` / `$xngin_ja4t`
  / `$xngin_ja4l` variables; `fp-skipped` distinguishes "absent" from
  "lost". JA4 output is byte-identical to phuslu's patched build
  (verified across TLS 1.2/1.3, h1/h2, GREASE hellos).
- **Push enforcement back to the edge.** Agents send CONTROL ops —
  `ban-ip` (403 at access phase), `ban-ja4` (**abort matching
  ClientHellos mid-handshake**, no request ever forms), `cache-drop`,
  `peer-down`/`peer-up` (take a backend out of an nginx upstream's
  rotation for a TTL) — scoped to the pushing agent group, with TTLs; each ban kind is kept
  per worker, in a cross-worker shm zone, or turned off
  (`xngin_ip_bans`, `xngin_ja4_bans`). Plus static `xngin_tls_deny <ja4>` for
  handshake-time denies with no agent round-trip.
- **Stream bodies, verdict early.** Request and response bodies flow
  as BODY frames while the transfer is still in flight — upload and
  analysis overlap instead of serializing. An agent can return a
  verdict before `LAST` (headers-only decisions skip the body); the
  engine stops forwarding. Caps, truncation signalling, and chunked/
  undeclared-length bodies are all handled; `body-stream` lets an
  agent stream a replacement body or a deny page back for payloads
  bigger than one frame.
- **Hold or tap responses.** `xngin_response on` holds the upstream
  response and runs a second `http-response` round-trip — the agent
  sees real status/headers/body and can rewrite or deny before
  anything reaches the client. `xngin_response_group` lines pick the
  responses and their agent by condition (`if=`: media type, status,
  client address, a sample), each with its own mode, timeout and fail
  policy. `xngin_response async` copies the first
  `xngin_res_body_max` bytes to the agent instead, or a copy each to
  several agents that do not affect one another, without holding the
  response or changing anything the client gets (best effort: shed when
  the agent has no room; a location that can also hold still drops the
  client's `Range` and 103 Early Hints). A buffered proxied body
  (cache misses and bodies that spill to a temp file included) is copied
  as nginx reads it from the upstream. The module never reads a file:
  where nginx sends a cache hit or a static file with `sendfile` (no
  TLS, or kTLS), the tap ends `LAST|TRUNCATED` (counted in
  `tap_trunc_file`); under TLS without kTLS, with `sendfile off` or in
  hold mode the agent gets them. BODY frames carry the body undecoded — the
  upstream's encoding, before nginx's own
  `gzip`/`sub_filter`/SSI; SDK helpers decode gzip/deflate/br/zstd with
  a bounded output size, and agents own the undecodable policy. Oversize and uninspectable shapes
  have explicit pass/fail policies in hold mode, not silent truncation.
- **Scale and fail deliberately.** `xngin_agent_group` pools UDS/TCP
  agents with weights, `backup` servers, DNS `resolve`, keepalive
  conns, PING/PONG health checks, automatic failover with stream
  replay, and optional hash balancing for sticky agent affinity.
  `xngin_fail open|close` (default **closed** → 503) and per-step
  `timeout=`/`fail=`/`mode=` overrides put the degradation policy in
  your hands; a request head too large for the agent's frame cap is
  denied 400 whatever `xngin_fail` says (`xngin_head_uninspectable`
  passes or trims it instead). `if=` on an `xngin_group` line sends its
  agent only some requests (by client network, method, a sample), for a
  decision or as an async copy, bodies included. A shared-memory verdict
  cache (`xngin_cache_key` + agent `cache-ttl`) removes repeat decisions
  from the wire entirely.
- **Privacy controls built in.** `xngin_header_include` /
  `xngin_header_exclude` decide which headers ever cross to an agent
  — `cookie` and `authorization` stay inside nginx unless you say
  otherwise. The response's `content-encoding` (as present when xngin
  captures the response) always goes, and so does the request's under
  `xngin_body_inspect on`, so the agent can decode the body.
- **Observe the engine itself.** `$xngin_agent_rtt_us` split into
  encode/syscall/agent-side microseconds, `$xngin_cache`,
  `$xngin_error`, `$xngin_agent` (failover-visible in the access log),
  `$xngin_reason`/`$xngin_score`, `$xngin_tap`, and an `xngin_status`
  handler with instance-wide group counters and agent gauges, as JSON
  or Prometheus text; on Angie also in its API tree, with a template
  for its `prometheus`.
- **Optional mTLS to agents.** `ssl on` in the agent group — engine
  verifies agent certs and can present its own; FIPS-capable stacks
  on every SDK (OpenSSL FIPS / boringcrypto / aws-lc-rs).
- **Tiny footprint.** No external libraries — pure nginx APIs, no Lua
  runtime, no wasm sandbox, no protobuf.

## Performance

Measured on loopback, macOS arm64, nginx 1.31.8; methodology and
per-lane tables in [docs/benchmarks.md](docs/benchmarks.md).

| lane | added latency vs baseline | throughput |
|---|---|---|
| blocking, C agent (~1µs CPU) | **+0µs** — round-trip ≈5µs | 63k vs 64k rps baseline |
| blocking, Go agent | +12µs | ~55k rps |
| blocking, Go agent **mTLS** | +17µs | ~54k rps |
| async (detect/monitor) | free (noise) | baseline |
| verdict cache hit | free (noise) | baseline |
| response inspection | ≈ blocking (streamed overlap) | ~38k rps |

Fingerprinting cost: JA4 + vhost pick + ban check ≈ **4µs per TLS
handshake** (6µs on QUIC) — ~1–2% of handshake CPU, equal or lower
than the source-patched alternative. When `ja4`-style capture is
configured but unused, the deferred-parse design keeps it ~free.

## Quick start

```sh
# nginx.conf
load_module objs/ngx_http_xngin_module.so;
http {
    xngin_agent_group waf { server unix:/run/xngin/waf.sock; }
    server {
        location / {
            xngin_enable on; xngin_group waf;
            proxy_pass http://backend;
        }
    }
}
```

```sh
# run an agent
(cd agents/go   && go run ./cmd/edge-guard -listen unix:/run/xngin/waf.sock -rate 50)
(cd agents/rust && cargo run --example mini_waf -- --listen unix:/run/xngin/waf.sock)
```

Build steps for the module are below; the full directive and verdict
reference is [docs/config-reference.md](docs/config-reference.md).
The status endpoint and its metrics are in
[docs/metrics.md](docs/metrics.md).

## Writing an agent

An agent accepts a connection, completes the XNAP handshake, and
answers NOTIFY streams with VERDICTs. With the Go SDK that's ~20
lines:

```go
package main

import (
	"context"
	"log"
	"strings"

	"github.com/xngin/xngin-go/xngin"
)

func main() {
	srv := &xngin.Server{Handler: xngin.HandlerFunc(
		func(ctx context.Context, r *xngin.Request) (*xngin.Verdict, error) {
			if strings.Contains(r.Get("uri"), "..") {
				return xngin.Deny(403, "traversal"), nil
			}
			v := xngin.Allow()
			v.Vars = map[string]string{"score": "0"} // → $xngin_score
			return v, nil
		}),
		Logger: log.Default(), // nil: accept errors and panics are not logged
	}
	log.Fatal(srv.ListenAndServe("unix:/run/xngin/waf.sock"))
}
```

`r.Fields` carries the full NOTIFY context — `src-ip`, `sni`,
`alpn`, `ja4`, `h2-fp`, `ja4t`, `vars`, `body-len`, and more (§4.1 of
[SPEC.md](SPEC.md)); `r.Header` is the filtered header multi-map and
`r.Body` accumulates streamed BODY frames. `EarlyHandler` agents can
verdict before the body finishes arriving, and `Server.PushControl`
sends ban/cache-drop/peer ops on the push channel. A panic in `Handle` or
`EarlyVerdict` fails only its stream: the agent answers it deny 500
and logs it through `Server.Logger`; the conn and the agent stay up.
What the deny does is the engine's usual: a blocking inspection
denies the request, an async one (`xngin_mode async`) only logs the
verdict, and a response tap (`xngin_response async`) only stops its
copy. Goroutines a handler starts itself are not covered. A verdict
too big for one frame (the negotiated `max-frame-size`, 16 KiB by
default) is sent reduced and fail-closed instead
([config-reference](docs/config-reference.md#verdict-fields)).

`ctx` is cancelled when the engine aborts the stream, when the conn ends
and once the verdict is out. A verdict returned after an ABORT is
dropped, a panic after one only logged. A blocking stream is aborted
when `xngin_timeout` (counted from the end of the body when it is
inspected) runs out or the request ends; an async request that ends
before the timeout usually gets no ABORT, and `ctx` stays live. Work
that must finish anyway, such as an audit write, needs
`context.WithoutCancel(ctx)`. A conn holds at most
`Server.MaxTapStreams` response taps (default: twice `MaxStreams`; set
it lower to bound memory). A tap over that is not inspected:
`Server.TapsSkipped()` counts it, and `Server.Logger` gets at most one
line a minute.

The Rust SDK (`agents/rust/`) exposes the same surface, plus
streaming body sinks for every stream with a body (blocking requests,
async steps, held responses and response taps; a sink can answer
before the body ends) and `ServerStats` counters and gauges for its
conns, streams and taps. Its tap budget is `Server::max_tap_streams`.
A request or held response whose ABORT the SDK read before its `handle`
started is not handled. A `handle` that already runs gets no sign of an
ABORT and runs to its end; its verdict is dropped if the SDK read the
ABORT before `handle` returned. The end of the conn is no ABORT: a
request received whole by then is still handled. A
panicking Rust `handle` ends its stream with no verdict: under
blocking inspection the engine's `xngin_fail` decides, an async
request proceeds anyway; a panicking body sink ends a blocking stream
with ABORT (the engine retries it once when it holds the whole body,
then `xngin_fail` decides), answers an async step `allow` with reason `sink-failed`, and stops
a tap's copy with a plain `allow`.
The Python stub (`test/harness/stub_agent.py`) is a readable minimal
implementation — XNAP is small enough to implement from the spec in
an afternoon.

## Compiling

### Requirements

- nginx **mainline ≥ 1.29 or stable ≥ 1.30** (verified on
  1.29.3 / 1.30.2 / 1.31.8), built or configured from source. The
  nginx forks build the same way: **Angie 1.12.x** (verified on
  1.12.6) and, best-effort, **freenginx 1.30.x stable / 1.31.x
  mainline** (verified on 1.30.3 / 1.31.6); CI runs the integration
  suite on nginx 1.31.8, Angie 1.12.6 and one freenginx stable release,
  1.30.3. freenginx has no 103 Early Hints
  and no `proxy_pass_trailers`, so the module's handling of those is
  absent there. Fork notes: [config reference](docs/config-reference.md#nginx-forks)
- `--with-http_ssl_module` + **OpenSSL ≥ 1.1.1** for TLS
  fingerprinting and agent mTLS. BoringSSL/AWS-LC/LibreSSL builds
  work but degrade gracefully (config-time warning, fingerprinting
  off; see the AWS-LC subsection below — it's the fully-supported
  alternative).
- `--with-http_v2_module` for h2 fingerprints,
  `--with-http_v3_module` for QUIC/h3.

### Build

```sh
curl -sO https://nginx.org/download/nginx-<VER>.tar.gz
tar xzf nginx-<VER>.tar.gz && cd nginx-<VER>

./configure --add-dynamic-module=/path/to/repo/module \
            --with-http_ssl_module --with-http_v2_module
            # macOS Homebrew pcre2:
            # --with-cc-opt="-I/opt/homebrew/include" \
            # --with-ld-opt="-L/opt/homebrew/lib"

make modules      # → objs/ngx_http_xngin_module.so
make              # a matching nginx binary for testing
```

The `.so` must be built against the same nginx version **and** the
same `./configure` arguments as the binary that loads it — re-running
`./configure` with different args changes the module signature and
`load_module` fails with "module is not binary compatible". On
macOS, `rm` an already-loaded `.so` before copying a new build over
it (overwriting in place invalidates the loaded code signature).

`--with-http_v3_module` is an exception when both sides are built
`--with-compat` (nginx 1.25+): an nginx with HTTP/3 also loads a module
built without it, and the module captures QUIC/h3 there. Building the
module with it is still recommended: with freenginx, or nginx before
1.29.0, when HTTP/3 runs on nginx's OpenSSL compatibility layer, a
module built without it reports neither the QUIC transport parameters
nor that they and JA4 were skipped. Without `--with-compat` the module
needs it for h3 capture.

Then `load_module objs/ngx_http_xngin_module.so;` in `nginx.conf`.

### Building against AWS-LC

AWS-LC is a fully supported TLS backend — CI builds nginx + module
against a pinned AWS-LC tag with HTTP/3 enabled and runs the
integration suite (the h3 tests that use curl need an HTTP/3-capable
one and skip on the runners; the aioquic-based ones run) — and gets
you FIPS-capable crypto for the agent links. Two requirements: AWS-LC
**≥ v1.58.0** (earlier tags either fail to compile or silently stub
out TLS fingerprinting) and a fresh nginx source tree (never reuse an
OpenSSL-configured one — configure-arg mismatches break the module
signature).

```sh
# 1. build AWS-LC (needs cmake, a C toolchain, Go and Perl for codegen)
cmake -S aws-lc -B aws-lc-build -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_TESTING=OFF -DCMAKE_INSTALL_PREFIX=$PWD/awslc-install
cmake --build aws-lc-build --target install -j

# 2. configure nginx + module against it — static .a paths plus a -L
#    so nginx's openssl feature check doesn't resolve a system libssl
./configure --add-dynamic-module=/path/to/repo/module \
    --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
    --with-cc-opt="-I$PWD/awslc-install/include" \
    --with-ld-opt="-L$PWD/awslc-install/lib \
                   $PWD/awslc-install/lib/libssl.a \
                   $PWD/awslc-install/lib/libcrypto.a"
make modules && make
```

`test/awslc/build.sh` automates the whole lane — resolves and builds
the latest AWS-LC release tag (`AWSLC_TAG` pins one; CI pins the
tag in `.github/workflows/ci.yml`), builds nginx + module (and the
standalone `ssl-fingerprint/` http module, for its test), and runs
the integration suite against it:

```sh
test/awslc/build.sh                     # build + run tests
RUN_TESTS=0 test/awslc/build.sh         # build only, prints env exports
AWSLC_TAG=v5.15.0 QUIC=0 test/awslc/build.sh   # pinned tag, no h3
```

## Prebuilt packages

The `dist` workflow ships `.deb`/`.rpm`/`.apk` packages and bare `.so`s
for Debian 12/13, Ubuntu 22.04–26.10, AlmaLinux 9/10, and Alpine
3.22–3.24 (amd64 + arm64), with per-artifact provenance attestation and
`SHA256SUMS` on `v*` releases:

- **distro packages** install onto the stock `apt/dnf/apk install
  nginx`: the ssl-fingerprint pair works on every supported distro;
  `ngx_http_xngin` requires the distro's nginx ≥ 1.29/1.30 (currently
  Ubuntu 26.10, Alpine 3.24+/edge).
- **nginx.org packages** target `nginx.org` mainline+stable binary
  packages (`--with-compat`) on deb/rpm distros. nginx.org's
  `nginx.conf` includes no module directory, so installing the package
  does not load the module: add its `load_module` line at the top of
  `/etc/nginx/nginx.conf`, e.g.
  `load_module /usr/lib/nginx/modules/ngx_http_xngin_module.so;`
  (`/usr/lib64/nginx/modules/` on rpm distros). The distro packages
  need no such line.

Every module is `nginx -t` validated inside its distro container plus a
live TLS smoke check and a wrong-version negative control. The xngin
and ssl-fingerprint packages are mutually exclusive (they conflict via
package metadata — both claim the same per-connection SSL storage slot,
so they must never be `load_module`'d together); pick one per nginx
instance. Lane model, floors, and reproduce-locally instructions:
`docs/packaging.md`. Verify artifacts with
`gh attestation verify <file> --repo ne4u/nginx-xngin`.

## Standalone TLS fingerprinting (`ssl-fingerprint/`)

A self-contained, **patch-free** fingerprinting module pair for anyone
who wants the xngin fingerprint suite as nginx variables without the
agent machinery: no nginx or OpenSSL source patches — loads into a
stock nginx binary with `load_module`.

The HTTP module provides:

- TLS ClientHello fingerprints: `$xngin_ja4`, `$xngin_ja4one`,
  `$xngin_ja4l`, `$xngin_quic_tps` (ordered QUIC transport-parameter
  ids), and `$xngin_quic_gir` (Google initial RTT, when present)
- HTTP/2 and HTTP/3 fingerprints: `$xngin_h2fp` and `$xngin_h3fp`,
  using the same canonical rendering as the xngin module (bare
  `GREASE`, priority frames, and pseudo-header order)
- TCP SYN fingerprints: `$xngin_ja4t` (Linux; uses the kernel-saved SYN)
- Per-request HTTP fingerprints: `$xngin_ja4h` and `$xngin_ja4h_raw`;
  the raw form includes cookie names **and values**, so treat it as
  sensitive
- `$xngin_fp_skipped`: comma-separated capture-loss reasons for the
  connection (`ch-raw`, `ja4`, `ja4l`, `quic-tp`, `h2-fp`, `h3-fp`)
- Legacy compatibility aliases `$http_ssl_ja4`, `$http_ssl_greased`,
  and `$http2_fingerprint` behind the original `ja4` location directive

`xngin_tls_inspect` and `xngin_h2_inspect` default to `on` and are
independent; `xngin_tcp_inspect` defaults to `off`. On TLS listeners
the TLS and HTTP/2 inspection settings act through the `listen`
address's default server: ClientHello callbacks run before SNI
selects a virtual server. On cleartext h2c, QUIC, and TCP listeners,
inspection enabled on any server sharing the address covers that
listener. TLS ClientHello capture requires OpenSSL ≥ 1.1.1. HTTP/3
capture requires an nginx with HTTP/3 (for the module's own configure
options see [Build](#build)). On QUIC builds using nginx's OpenSSL
compatibility layer, transport parameters are still captured through the
ClientHello callback while unavailable ClientHello-backed fingerprints
are reported in `$xngin_fp_skipped`. So are the ones a request comes too
early for: `ja4l` in a 0-RTT request, `h2-fp` on an HTTP/2 connection
that began with accepted 0-RTT data, and `h3-fp` before the client's
SETTINGS. JA4T and the SYN-derived TTL half
of JA4L require Linux `TCP_SAVE_SYN`/`TCP_SAVED_SYN`; elsewhere JA4L
falls back to the ClientHello→Finished span with TTL `00`.

```sh
# build against nginx source (stock ./configure args plus:)
./configure --add-dynamic-module=$PWD/ssl-fingerprint \
            --with-http_ssl_module --with-http_v2_module && make modules
# add --with-http_v3_module for h3/QUIC capture where supported
# add --with-stream --with-stream_ssl_module for the stream .so
```

```nginx
load_module objs/ngx_http_ssl_fingerprint_module.so;

http {
    log_format fp "ja4=$xngin_ja4 ja4l=$xngin_ja4l ja4t=$xngin_ja4t "
                  "h2=$xngin_h2fp h3=$xngin_h3fp ja4h=$xngin_ja4h "
                  "skipped=$xngin_fp_skipped";

    server {
        listen 443 ssl;
        http2 on;
        # Optional, Linux only: enables JA4T and SYN TTLs for JA4L.
        xngin_tcp_inspect on;
        access_log /var/log/nginx/fingerprints.log fp;
    }
}
```

The stream preread flavor remains the smaller TLS-only module:
`$stream_ssl_ja4` and `$stream_ssl_greased` behind its `ja4` directive.

Do not load the standalone fingerprint modules together with the main
`ngx_http_xngin` module in one nginx instance: the families share nginx's
single ClientHello/msg-callback storage seam and are mutually exclusive.

The module keeps the lazy-cost model of the original standalone
implementation: capture is a small handshake-time copy, while JA4/JA4H
hashing and formatting are deferred to the first variable read.
Disabling `xngin_tls_inspect` removes TLS capture; disabling
`xngin_h2_inspect` removes h2/h3 listener and TLS tees. Historical
phuslu cost comparisons are in `docs/benchmarks.md`; output is no
longer phuslu's h2 dialect.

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

XNAP combines what none of the above do together — streamed bodies
with early verdicts, full request/response mutation, agent output as
first-class `$xngin_*` variables, agent-pushed handshake-level bans,
and patch-free TLS/TCP/h2/h3 fingerprint visibility.

## Repo

| path | what |
|---|---|
| `SPEC.md` | XNAP wire protocol (v1) |
| `module/` | the nginx module (C) and `prometheus_xngin.conf` (Angie Prometheus template) |
| `ssl-fingerprint/` | standalone patch-free fingerprint module pair — xngin-format JA4/TCP/h2/h3/HTTP fingerprints without source patches |
| `agents/go/` | `xngin-go` SDK + **edge-guard** (IP ACL + rate limit) and **ja4-fp** (JA4 fingerprint → headers + vars) agents |
| `agents/rust/` | `xngin-rs` SDK + **mini-waf** (regex rules + anomaly score), **crs-waf** (OWASP CRS via `zentinel-modsec`, per-vhost rulesets, ModSecurity v3 JSON audit log with `--events`), **leak-watch** (phrase/regex search in response taps and held responses, JSONL events, Prometheus `/metrics`; logs by default, `--action deny` blocks held responses) and **sink-gate** (body-sink example: denies on a marker before the body ends) agents |
| `test/` | pytest harness, scriptable stub agent (3rd impl), conformance vectors, benches, fuzz targets |
| `packaging/` | `dist` workflow driver — per-distro container builds, smoke validation, .deb/.rpm/.apk packaging |
| `docs/` | architecture, latency analysis, benchmarks, config reference, metrics, examples, multi-vhost policies, packaging |
| `tools/wireshark/` | Wireshark/tshark Lua dissector for XNAP (filter `xngin`; written for Wireshark 4.2+, tested on 4.6); see its README |

See `CONTRIBUTING.md` for build/test commands.

## License

Apache-2.0 with the [Commons Clause](https://commonsclause.com/)
restriction — free to use, modify, and self-host; selling the software
or a hosted/managed service built on it requires a commercial license.
See `LICENSE`.
