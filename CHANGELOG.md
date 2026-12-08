# Changelog

## [Unreleased]

### Changed (breaking)
- **XNAP protocol version 2.** The engine no longer decompresses
  response bodies: `http-response` BODY frames carry the body
  undecoded (as the upstream encoded it), the `decompressed` field is
  gone, and `xngin_res_body_max`/`xngin_res_oversize` now bound wire
  bytes.
  Decode (gzip/deflate/br/zstd), the decoded-size bound, and the
  undecodable policy moved to the agents — see SPEC §4.5. HELLO
  `version` is now `2`; v1 agents are rejected at handshake and the
  `xngin_fail` policy answers their requests. SDK decode helpers:
  `decode_body`/`Request::decoded_body` (Rust),
  `DecodeBody`/`Request.DecodedBody` (Go). The module no longer links
  zlib or libbrotlidec
- KVL values nest at most 32 levels deep (SPEC §3.2); a deeper frame
  is malformed. The Rust and Go SDK decoders return a protocol error
  for it instead of recursing once per level (a deep enough NOTIFY
  overflowed the Rust decoder's stack); a Rust tap's `NotifyView`
  refuses it too, so such a tap never reaches `body_sink`. The engine
  closes an agent conn whose AGENT_HELLO, VERDICT or CONTROL nests
  deeper, as for a bad frame header; it never recursed into KVLs
- Config bounds checked at load: `server ... weight=` is 1–256;
  `xngin_timeout` and the per-step `timeout=` are 1ms–10m (`0` was
  accepted); the agent conns every worker opens (`keepalive` ×
  `weight` summed over all servers of all groups) must stay below
  `worker_connections`. Each check fails `nginx -t` instead of starting
  workers that exhaust memory or connection slots
- An `xngin_agent_group` name and a `server` address must be valid
  UTF-8, or `nginx -t` fails: `xngin_status` prints them into JSON and
  Prometheus text, which are UTF-8
- Rust SDK: `Server` gained a private field, so build it with
  `Server::new` and set its fields; a struct literal no longer
  compiles

### Added
- `xngin_status prometheus`: the status in the Prometheus text format
  0.0.4 (`xngin_shed_total`, `xngin_held_total`,
  `xngin_held_timeout_total`, `xngin_control_dropped_total`,
  `xngin_tap_total{result}`, `xngin_tap_truncated_total{reason}`,
  `xngin_agent_conns{state}`, `xngin_agent_streams`,
  `xngin_agent_queued_bytes`, and the verdict-cache families);
  `xngin_status json` names the default. Any other argument fails the
  configuration
- `xngin_status` per group: `tap_trunc_cap`, `tap_trunc_file`,
  `tap_trunc_queue`, `tap_trunc_timeout` — why a response tap ended
  `LAST|TRUNCATED` (`xngin_res_body_max`, file-backed bytes, the
  send-queue mark, `xngin_tap_timeout`); `tap_trunc` stays their sum
- `xngin_status` per agent: `conns_ready`, `conns_down`, `streams`,
  `queued_bytes`, summed over every worker
- `$xngin_tap`: the outcome of the request's response tap (`done`,
  `trunc_cap|file|queue|timeout`, `dropped`, `aborted`), for access
  logs
- config reference, *Which response bodies the async tap sees*: which
  bodies an async tap copies in full, which end `LAST|TRUNCATED` (a
  cacheable cache miss, a cache hit and a body spilled to a temp file on
  a `sendfile` connection, counted in `tap_trunc`), and the settings
  that give full inspection
- Builds and runs on Angie 1.12.x and, best-effort, freenginx
  1.30.x/1.31.x (CI: Angie 1.12.6, freenginx 1.30.3). Notes on where
  they differ: config reference, *nginx forks*
- `xngin_tap_timeout <time>` (server, location; 1ms–10m, default 10s):
  how long an async response tap may stay open before it ends
  `LAST|TRUNCATED` (was a fixed 10 s)
- `control_rate n|off` (`xngin_agent_group`, default `off`): the most
  CONTROL frames a conn applies per second; the rest are dropped and
  counted in `control_dropped`. Each ban is applied under the ban
  zone's mutex, which every worker's ban lookups share, so a flooding
  agent can serialise them; without a limit nothing changes
- Rust SDK body sinks for response taps: `AgentHandler::body_sink`
  returns a `BodySink` that gets a tap's BODY frames as they arrive
  (`chunk`, `finish` at `LAST` with the truncated flag, a plain drop on
  `ABORT`) instead of a buffered `Request`; `Flow::Stop` ends the tap
  and stops the copy, and `NotifyView` reads the NOTIFY in place,
  without owned fields. It keeps STR values and KV names as bytes:
  `get_str` is strict (`None` for a value that is not UTF-8), `header`
  and `get_bytes` read any value, and a NOTIFY whose KV names are not
  UTF-8 is still offered to `body_sink`. A panic in sink code ends only
  its own tap.
  Sinks run inline on the conn's read loop, so they must stay cheap.
  Every other stream, async request bodies included, stays buffered.
  The Go SDK keeps its buffered API
- `leak_watch` Rust example agent: monitors `xngin_response async`
  taps for data leaks. Searches each decoded body, across BODY-frame
  boundaries, for phrases (`--pm-file`, Aho-Corasick) or regexes
  (`--re-file`, one `RegexSet`) and writes one JSON line per hit, with
  the client IP and the request's `X-Request-ID`. Every verdict is
  `allow`; a hit stops the copy. Shows `BodySink`, `StreamDecoder` and
  `Flow::Stop`; docs/examples.md §11
- Rust SDK tap budget: response taps take slots from
  `Server::max_tap_streams` (default `None` = twice `max_streams`: a
  tap holds its slot until its handler returns, past the point where
  the engine frees it), never from `max_streams`, so taps never hold
  the slots request inspection waits for. Taps of a handler without
  `body_sink` count too. A tap that finds no slot free is skipped (no
  handler call; a plain `allow` stops the copy) and counted in
  `Server::stats().taps_skipped()`
- SDK `decode::StreamDecoder` (Rust): push-mode decoding of a
  response body that arrives in pieces, such as the BODY frames of an
  `xngin_response async` tap. The codings and rules of `decode_body`
  (one token, no trailing bytes, no truncation, the zstd and brotli
  window limits); it never decodes a body `decode_body` refuses and
  refuses a few crafted ones it accepts (see the rustdoc). Output goes
  to a callback that can stop early, up to an output cap, with the
  tail of earlier output in front for matches across pieces; identity
  bodies pass through whole and uncapped, as in `decode_prefix`, with
  no tail. Memory per stream does not grow with the body or the cap
- CI `coverage` job: gcov/gcovr line, function and branch coverage
  of `module/` from the integration suite, in the job summary and
  as an HTML/Cobertura artifact
- `xngin_response async`: a passive response tap. The engine copies
  the first `xngin_res_body_max` body bytes to the agent (NOTIFY
  `ASYNC`, BODY frames, `LAST` or `LAST|TRUNCATED`) while the response
  goes to the client unchanged; the upstream request is unchanged too
  (`Range` forwarded). No verdict is awaited; a tap is skipped when no
  agent conn has room, cut at 10 s or at the conn's send-queue mark
  (half of it on a group that also inspects requests), and ends where
  file-backed body bytes start (`sendfile on`). Works without
  `xngin_enable`; stops with `xngin_response off`. SPEC §4.5.1,
  config-reference "Async response tap"
- `xngin_response_types mime ...` (http, server, location; default
  `*`): Content-Types held or tapped
- `xngin_response_group` works without `xngin_group` for
  `xngin_response async` (hold mode still needs `xngin_group`)
- `xngin_status` per group: `tap_sent`, `tap_trunc`, `tap_dropped`
- SDK `decode_prefix`/`Request::decoded_prefix` (Rust) and
  `DecodePrefix`/`Request.DecodedPrefix` (Go): the first `cap` decoded
  bytes of a response body and a truncated flag instead of `OverCap`.
  Decoding stops at the cap, so anything past it (corrupt data
  included) may go unseen; only corruption detected before the cap is
  an error, as in `decode_body`/`DecodeBody`, which are unchanged
- `xngin_ja4h_inspect on|off` (server, location; default `on`): `off`
  leaves `ja4h` and `ja4h-raw` out of the request NOTIFY and skips
  computing them for it. `$xngin_ja4h` still computes when read
- `dist` workflow + `packaging/` scripts: per-distro container builds
  producing `.deb`/`.rpm`/`.apk` packages and bare `.so`s for Debian
  12/13, Ubuntu 22.04–26.10, AlmaLinux 9/10, and Alpine 3.22–3.24
  (amd64 + arm64). Two lanes per cell: the distro lane replays the
  distro's own `nginx -V` args so modules load into the stock packaged
  nginx (ssl-fingerprint pair everywhere; `ngx_http_xngin` where the
  distro nginx is ≥ 1.29/1.30 — today Ubuntu 26.10 and Alpine 3.24+),
  and nginx.org mainline+stable lanes build `--with-compat` for
  nginx.org package users. Every artifact is `nginx -t` + live TLS
  smoke validated in-container (wrong-version negative control
  included), `actions/attest`-attested, and released with
  `SHA256SUMS` on `v*` tags. The two module families are mutually
  exclusive — packages declare the opposing family as a conflict
  (`Conflicts:` on deb/rpm, `!` depends on apk) because
  `ngx_http_xngin` and the `ssl-fingerprint` pair both claim SSL
  app_data slot 0 and the single ctx `SSL_CTX_set_msg_callback`;
  co-loaded they type-confuse each other's hello structs and workers
  SIGSEGV. Smoke validates each family in isolation. See
  `docs/packaging.md`
- `xngin_res_oversize pass|fail` (default `pass`): policy for responses
  over `xngin_res_body_max`. `fail` runs the `xngin_fail` policy (503
  under `fail close`) instead of releasing uninspected bytes on both
  over-cap paths — declared Content-Length and undeclared-length
  bodies growing past the cap mid-download
- `xngin_h2_inspect on` (server context): connection-level HTTP/2 and
  HTTP/3 fingerprinting without nginx patches. The module tees
  connection bytes off `c->recv` (installed at client-Finished for TLS,
  via the `ls->handler` dispatch for cleartext h2c and QUIC streams) and
  parses the fingerprint itself: `h2-fp` (Akamai format —
  `settings|window_update|priorities|pseudo_header_order`, HPACK-lite
  for the pseudo order), `h3-fp` (`settings|pseudo_header_order` via
  QPACK-lite over the client control stream + first field section), and
  on QUIC `ja4` gains the `q` transport char plus `quic-tp`/`quic-tps`
  (raw + ordered ids of TLS ext `0x0039`). New nginx variables
  `$xngin_h2fp` / `$xngin_h3fp`. Independent of `xngin_tls_inspect` —
  gated fields carry their capture scope on the hello so they work for
  non-default SNI vhosts too. The h3 tee only touches the streams that
  can contribute (control SETTINGS + first request HEADERS, 2KB buffer
  with prefix parse for oversized blocks) and drops off each stream as
  soon as it's done, so later requests on a QUIC conn pay nothing
- Early verdicts before BODY `LAST` in both SDKs (SPEC §4.2): Go
  `EarlyHandler` interface (`EarlyVerdict` may return a verdict at
  NOTIFY time) and Rust `AgentHandler::early_verdict` (default `None`,
  opt-in by overriding). Handlers that need the body keep the
  wait-for-`LAST` behavior; the engine stops sending BODY after a
  verdict
- Zero-copy BODY frames: payloads that reference provably stable memory
  (the single-buffer request body, the pool-held response chain) are
  queued as borrowed packets instead of memcpy'd; request cleanup
  materializes any still-queued borrowed packets into owned copies
  before the request pool dies
- `xngin_body_replace off` (default on): opt out of
  `request_body_in_single_buf` when the agent never replaces the
  request body — streamed BODY frames fall back to copies. A `req-body`
  verdict that violates the contract is still applied, with a warning
- `xngin_upload_drain off` (default on): deny/redirect verdicts that
  land while the upload is in flight answer immediately and close the
  connection instead of draining the body to keep it alive
- Request mutation: `req-body` replacement (Content-Length fixup),
  `hdr-set`/`hdr-unset` upstream header ops
- Response mutation: `res-hdr-set`/`res-hdr-unset`/`res-body` applied
  at verdict time in output filters
- `xngin_response` staged round-trip: `http-response` NOTIFY carries
  status + headers + buffered body to `CAP_RESP` agents;
  `xngin_res_body_max` cap with pass-through bypass; deny/redirect/vars
  on response streams
- `CAP_RESP` capability bit (8) negotiated in ENGINE_HELLO
- `ja4-fp` Go example agent: JA4/JA4_r recomputed from `ch-raw` via new
  `xngin.ComputeJA4`, surfaced as request/response headers and
  `$xngin_*` variables
- `fp-skipped` NOTIFY field (STR, comma-joined): names fingerprints
  that were configured but could not be produced — `ch-raw`, `ja4`,
  `ja4l`, `quic-tp`, `h2-fp`, `h3-fp` — so agents can distinguish
  "absent" from "lost" (capture-window overflow or a shadowed TLS
  msg callback under QUIC openssl-compat)
- `docs/examples.md`, verdict-field table in `docs/config-reference.md`
- Optional TLS/mTLS on engine↔agent links: `ssl on` in the agent group
  makes the engine a TLS client — verifies the agent cert against
  `ssl_trusted_certificate`, optional `ssl_server_name` SNI/SAN pinning,
  `ssl_certificate`/`ssl_certificate_key` presents an engine client
  cert for mutual auth. Matching `--tls-cert`/`--tls-key`/
  `--tls-client-ca` flags in `stub_agent.py`, edge-guard, and mini_waf.
  FIPS-capable stacks: engine OpenSSL FIPS provider, Go `crypto/tls`
  (boringcrypto/GOFIPS140), rustls + aws-lc-rs (Rust).
- GitHub release prep: LICENSE (Apache-2.0 + Commons Clause),
  SECURITY.md, CONTRIBUTING.md, CI workflow, issue/PR templates
- `xngin_res_range strip|pass|fail` (server, location; default
  `strip`): what hold mode (`xngin_response on`) does with the
  client's `Range`. `strip` keeps it from the upstream, as before.
  `pass` forwards it and releases the upstream's `206` to it
  uninspected under every `xngin_fail` mode; `fail` forwards it and
  runs the `xngin_fail` policy on such a `206` where it would be
  held, also one over `xngin_res_body_max` under `xngin_res_oversize
  pass` (`$xngin_error` = `range`, or `down` / `oversize` when dead
  agents or `xngin_res_oversize fail` decide first). A held `200`, a
  local `206` (also after an `X-Accel-Redirect` hop), and a `206` to a
  request that did not carry the client's `Range` (none sent, stripped
  by an earlier location, added by an agent's `hdr-set`), are held
  under all three. Under a cacheable `proxy_cache` request or
  `proxy_pass_request_headers off` (where `proxy_set_header Range` may
  still forward it) `pass` holds the `206` and `fail` runs the fail
  policy, also for a `206` served from the cache (`fail close` does
  not store the one it replaces). A location whose configuration otherwise drops or rewrites
  `Range` (`proxy_set_header Range`) uses `strip`. Under `strip` a response too large to inspect
  (`xngin_res_oversize pass`) is still downloaded from the upstream in
  full; `pass` lets the upstream send only the window, and lets any
  client skip response inspection (`Range: bytes=0-` gets the whole
  body as one `206`) (#34)

### Changed
- `xngin_response on` keeps a response out of `proxy_cache` (and the
  other `*_cache` directives) when the module passes it uninspected or
  answers in its place before nginx stores it: a body over
  `xngin_res_body_max` under `xngin_res_oversize pass`, the
  `xngin_fail` policy at header time, a deny, redirect or replacement
  verdict while the body still downloads, the agent conn lost
  mid-download, a request verdict that replaces the body (`res-body`).
  nginx deletes the cache temp file (of a `proxy_cache_bypass` fill
  too) and releases the entry. A verdict on the complete body, deny
  included, comes after the body was stored; hold hits inspect it again
- `xngin_status` group counters (`shed`, `held`, `held_timeout`,
  `tap_*`, `control_dropped`) count for the whole instance in a shared
  memory zone (`xngin_stats`, a reserved zone name) instead of per
  worker: every worker reports the same values, and a reload keeps
  them by group name (a renamed group starts from zero). A reload that
  finds no room in the zone for a group or agent logs a warning and
  reports it as `"stats":false` until a reload with room. The JSON keeps
  its shape, apart from such `"stats":false` entries, which have no
  counter or gauge keys; `conns` is still the answering worker's own
  view
- A DISCON from an agent no longer fails the requests in flight on that
  conn at once. The engine sends no new request on the conn, lets the
  ones in flight get their verdicts (or reach `xngin_timeout`, then be
  retried on another conn or get the `xngin_fail` policy), and closes
  the conn when the last stream has ended and what is queued for the
  agent is written, then connects again. A DISCON with no stream open
  and nothing queued still closes the conn at once. `xngin_status` shows
  a draining conn with `"draining": true`
- Default `max_streams` 4096 (was 256); `max_streams` and `server
  max_streams=` accept 1–65536 (was 1–512). Each agent conn's stream
  table is sized from its `max_streams` (a power of two ≥ 2 ×
  `max_streams`, 16 B a slot: 128 KiB per conn at 4096) instead of a
  fixed 512 slots, so a worker keeps more than 512 async response taps
  open. The default `send_queue` (4 × max-frame-size × `max_streams`)
  is capped at 32 MiB, its old largest value. The Go and Rust SDKs
  default to 4096 max-streams too (Go `DefaultMaxStreams`, Rust
  `DEFAULT_MAX_STREAMS`)
- Rust SDK: verdicts and other frames answered in one read pass go out
  as one batch, and a plain `allow` is sent with a pre-encoded payload;
  no change on the wire
- `xngin_response on` no longer inspects the IP ban 403, nor the page
  an `error_page` hop serves after a module answer (ban, deny,
  redirect, fail-close, 413), upstream-served ones included;
  `$xngin_action` on a ban 403 is `-` (was `allow`)
- Rust SDK: a STR or STRLIST value, or a KV name, that is not valid
  UTF-8 is decoded lossily (U+FFFD) instead of failing the frame, so a
  client's non-UTF-8 header no longer leaves its request uninspected
- `nginx -t` warns in a location where `xngin_response` has no
  effect: no `xngin_group`/`xngin_response_group`, or `on` without
  `xngin_enable on` or without `xngin_group`
- **wire-format**: `http-response` `content-length` and `body-len` are
  UINT64 (were UINT32; request `body-len` already was): a length over
  4 GiB no longer overflows the tag or drops `body-len`. The Rust and
  Go SDKs decode either tag to the same value
- crs_waf example: a coded response body that decodes past the cap is
  inspected up to the cap (phase 4 on the decoded prefix) instead of
  denied 403, and the verdict carries `waf_decode=capped`; content past
  the cap is not inspected. The cap is `--max-decoded BYTES` (default
  1 MiB; 0 is refused). Undecodable bodies are still denied 403
- `xngin_header_include` and `xngin_header_exclude` take several names
  per directive (`xngin_header_exclude cookie authorization;`); one-name
  and repeated directives work as before; a name that is not a header
  token (`cookie,`) is a config error
- Go SDK fast path: frame payloads are scanned, not copied (retained
  bytes copy once — decoded `net.IP` values are now owned), marshal
  buffers are pooled, and a per-conn writer batches frames through
  `net.Buffers` writev; handler ctx is cancelled on conn teardown
- Rust SDK fast path: `BytesMut` + `freeze` zero-copy dispatch replaces
  per-frame `to_vec` and per-read `drain`; decide runs in spawned tasks
  bounded by the negotiated `max-streams` semaphore instead of inline
  in the read loop (a slow handler no longer stalls other streams); a
  writer task batches frames and flushes once per batch
- mini_waf: rules match borrowed request bytes via `regex::bytes` (no
  `to_string`/`from_utf8_lossy` copies) and denies early when URI or
  header rules alone cross the threshold
- edge-guard: `-ttl` now applies to deny verdicts only (allow verdicts
  stay uncached so every request still takes a token), clamped to the
  rate-limit refill window; `hdr-set`/`vars` are sent only on uncached
  denies since both make a verdict uncacheable; rate buckets are keyed
  by raw `netip.Addr` bytes and sharded across 64 lock shards
- **wire-format**: `h2-fp` settings pairs are now `;`-separated
  (canonical Akamai: `1:8192;3:100|15663105|...`) — was `,`. Agents
  parsing the field must update
- **JA4 semantics** (engine, oracle, and Go `ComputeJA4` in lockstep):
  JA4 is computed from the raw ClientHello bytes — unknown extensions
  (ECH `0xfe0d`, ALPS `0x44cd`) now count, so values change for modern
  browsers. Version char is `supported_versions` max falling back to
  the CH `legacy_version` field (was: record-layer version, which
  reported `t13` for TLS <=1.2 clients). ALPN is the first advertised
  value verbatim — empty renders `00`, GREASE renders its hex pair
- JA4_r/JA4one_r emit the `_sigalgs` section only when signature
  algorithms are present (was a fixed fourth section)
- JA4L on Linux uses `TCP_INFO` RTT and the saved-SYN IP TTL when
  `xngin_tcp_inspect` is on (was CH→Finished span + socket TTL)
- JA4T keeps the option kinds parsed before a malformed/truncated
  option instead of discarding the fingerprint
- `xngin_response` with an agent that negotiated no `CAP_RESP` now
  passes the response through (documented "not negotiated" semantics)
  instead of applying the fail policy; a saturated conn still fails per
  `xngin_fail`
- module build now requires zlib + libbrotlidec (configure-time probe
  with `BROTLI_INC`/`BROTLI_LIB` overrides). TLS features need
  `--with-http_ssl_module` + OpenSSL >= 1.1.1 — other TLS stacks
  (BoringSSL/AWS-LC/LibreSSL) build and run with those directives
  disabled and a config-time warning. Verified on nginx 1.29.3/1.30.2
  (dynamic + static `--add-module`) and 1.31.8
- Agent-conn flushes from request/response dispatch now coalesce on the
  posted-events queue (one writev per event-loop pass instead of one
  per dispatch); NOTIFY delivery is end-of-pass rather than inline
- TLS agent conns coalesce queued packets into a staging buffer sized
  to the negotiated frame cap — one `nc->send` per batch (~one TLS
  record) instead of one record per packet
- Zero-copy BODY descriptors recycle through a per-conn freelist
  instead of malloc+free per frame
- JA4H digests reuse a per-worker `EVP_MD_CTX` (and a fetched
  `EVP_MD` on OpenSSL 3) instead of three implicit
  `EVP_Digest(EVP_sha256())` allocations per request
- JA4 is computed only when something can consume it
  (`xngin_tls_inspect`, a static `xngin_tls_deny`, or a reachable
  group a ban-ja4 push could target) — an h2-inspect-only conn with
  no groups/deny skips the byte-parse + hashes; the never-emitted
  `ja4_raw`/`ja4one_raw` debug strings were dropped entirely
- The TLS message callback detaches per-conn at client Finished —
  post-handshake records (NewSessionTicket, KeyUpdate) no longer
  dispatch through it for the conn's remaining lifetime
- `quic-tp`/`quic-tps` are recovered via the `SSL_client_hello`
  accessor on QUIC openssl-compat builds (nginx's per-SSL compat
  message callback shadows the ctx callback — ch-raw/JA4/JA4L are
  unrecoverable there and are reported via `fp-skipped` instead)
- Single-server listeners skip the SNI→vserver validate+hash walk
  per handshake
- `$xngin_encode_us`/`$xngin_syscall_us`/`$xngin_agent_rtt_us`/
  `$xngin_agent_us` only cost their ~7 clock reads per request when
  at least one is referenced in config (auto-detected at startup)
- Verdict-cache expiry sweeps the whole LRU queue every 64th call —
  expired entries parked behind a live tail are reaped periodically
  instead of only under eviction pressure
- Test suite and CI: the stub agent replaces its stats file atomically
  every 50 ms with a write counter (`seq`), and tests wait on it
  (`Agent.fresh_stats`, `wait_stats`, `Stack.wait_log`,
  `stacklib.poll`) instead of sleeping. CI runs the integration suites
  with pytest-xdist (`-n 4`, then the `serial`-marked tests alone) and
  caches the example agents' Rust build; `XNGIN_PORT_RANGE` gives a
  parallel run its own ports (CONTRIBUTING.md)
- The `http-response` NOTIFY carries `ja4` and `ja4one` only under
  `xngin_tls_inspect`, as SPEC §4.5 says and as the request NOTIFY
  already did. A server that captures the ClientHello only for
  `xngin_h2_inspect` or `xngin_tls_deny` sent both in the response
  NOTIFY and no longer does

### Fixed
- `xngin_response on` passed a response uninspected as a streamed one
  in a location with `proxy_buffering off` (or after a cached
  `X-Accel-Buffering: no`) when the body came from the cache file (a
  hit filled by a buffered location on the zone, a stale answer) or
  was a local body reached by `X-Accel-Redirect` or `error_page`. Only
  a body read from a live upstream connection streams; these are now
  held
- `xngin_response on`: a response body frame that could not be queued
  for lack of memory left the agent a body with a gap in it, which it
  could allow; the stream now ends (the agent conn is closed when its
  ABORT cannot be queued either) and the `xngin_fail` policy runs
  when the body has arrived. When the frame belonged to a held body
  resent after a lost agent conn, the stream was dropped without an
  ABORT and the agent kept waiting for its end; it now ends the same
  way. Without memory for the module's state of a held response, the
  response went out uninspected, under `xngin_fail close` too, and was
  stored; it is now kept out of the cache, and `fail close` ends the
  request. Without memory for the held copy of a body the request
  ended, but nginx still stored the body; it is now kept out of the
  cache
- `xngin_response on` took a cache hit or stale answer longer than one
  output buffer for an upstream that died mid-body: the `xngin_fail`
  policy answered it (503 under `fail close`, an allowed hit
  included), and the bytes that tripped the check followed that answer
  on the wire. A cached body is now held like a fetched one, and no
  body byte follows a fail answer
- `xngin_response on` answered 503 under `xngin_fail close` to a static
  file longer than one output buffer reached from a proxied response by
  `X-Accel-Redirect` or `error_page` (`proxy_intercept_errors`): it was
  taken for an upstream that died mid-body. It is now held and released
  like any local body
- `xngin_response on` with `aio threads` answered 503 under `xngin_fail
  close` (or released the held part under `fail open`) to a response
  nginx buffered to a temp file, a cacheable one included: the temp file
  is read in a thread, so body buffers can reach the hold after the
  upstream has finished, which was taken for an upstream that died
  mid-body. An upstream that finished its body cleanly no longer counts
- `xngin_response on` with `xngin_res_oversize pass` answered a
  response whose declared length is over `xngin_res_body_max` with the
  `xngin_fail` policy (503 under `fail close`) when no agent could take
  it, though with an agent up it passes uninspected; it now passes
  (and is not stored) either way
- HTTP/2: a stream the module closed without a response (a request or
  response deny with 444, 408 or 499, a client that had already gone)
  was reset only when another stream on the same connection next had
  something to send, e.g. after a sibling's `xngin_timeout`. The reset
  now goes out at once
- `xngin_status` JSON escapes group names and agent addresses; a quote
  or backslash in one produced invalid JSON
- An agent that read slowly but steadily had its conn closed as
  stalled ("send queue stalled") once requests had been queued for it
  for 30 s, though bytes went out the whole time. The 30 s window still
  starts when request (non-tap) bytes are first queued, but now
  restarts on every write to the agent; the check, on the ping timer,
  closes the conn only when nothing was written for 30 s. `send_queue`
  still bounds a slow agent's backlog
- A DISCON from an agent closed its conn without a word in error.log.
  The engine now logs the agent, the DISCON's `code` and its `reason`
  (cut at 256 bytes, bytes outside printable ASCII shown as `?`): at
  info for code 0 (normal), at warn for any other code, for none, and
  for a payload that does not decode
- A verdict with an entry that does not decode (a truncated value, a
  length past the end of the frame or of its KVL, an overlong varint)
  applied the fields read before that entry and dropped the rest; the
  request then got whatever action had been read by then (none: a 500).
  Such a verdict now fails as a whole: none of it applies, the step's
  `xngin_fail` policy answers (`close`: 503), `$xngin_error` is `proto`
  and error.log names the agent. A response verdict fails the same
  way; of an async verdict no field is taken, and it logs `proto` too.
  A CONTROL frame with such an entry applied the op read before it; it
  is now dropped as a whole and counted in `control_dropped`. The agent
  conn stays open, except for a KVL nested past the depth limit, which
  still closes it
- A verdict entry of a value type the engine does not know dropped
  every field after it. Tags 0x0D–0xFF are now reserved for later
  types and framed like STR and BIN (SPEC §2.2): the engine skips such
  an entry, with a debug log line, and applies the rest. AGENT_HELLO
  and CONTROL frames skip it the same way, whatever its name
- SPEC §4.1 said the `http-request` NOTIFY `uri` is the original
  request URI. In a subrequest and after a rewrite or an internal
  redirect the engine sends the request's current URI and args, and
  the spec now says so; both NOTIFYs' `uri` rows also say that an
  absolute-form target's scheme and authority are not included
- A request on a `listen unix:` server sent a malformed NOTIFY: the
  `src-ip` and `dst-ip` names went out with no value. The agent could
  not decode it and closed the conn, so the request got the
  `xngin_fail` policy (`err=down`), and so could requests on other
  listeners while the conn reconnected. `src-ip`/`src-port` and
  `dst-ip`/`dst-port` are now left out for a non-IP address (SPEC §4.1)
- An `xngin_agent_group` with `ssl on` whose `ssl_certificate` or
  `ssl_trusted_certificate` file could not be loaded crashed
  `nginx -t` and the master (SIGSEGV) instead of failing with an
  `[emerg]`: the group's TLS context had no log for the SSL error
  report. A reload to such a config took the running master down; it
  now logs the `[emerg]` and keeps serving the old config
- A deny answered from the verdict cache cut the Content-Type to 256
  bytes and `$xngin_reason` to 1024 bytes, so a hit could differ from
  the live deny it was stored from. Both are now stored whole; a
  verdict too large for a cache entry is not cached, as before
- A request with an invalid chunked body that the module answered
  itself is now answered at once and the connection closes, as with
  stock nginx: a deny with a custom body gets the 400 a stock content
  handler gives, and an answer without a body (deny, IP ban, cached
  deny, fail-close) keeps its status, as a stock `deny` does. A live
  deny with a custom body sent nothing and held the connection until
  the client closed it (logged as 000); a cached deny with a custom
  body closed with no response; an IP ban and a cached deny without a
  body answered 500
- The module's own answers no longer send `100 Continue` to a client
  that asked with `Expect: 100-continue`, so the client does not upload
  a body that is refused anyway. An IP ban, a cached deny and a deny
  with a custom body sent it before their answer
- A live request deny with status 444, 408 or 499 and no custom body
  sent nothing and left the connection (or the h2 stream) open, and
  the request unlogged, until the client sent more or closed it. It
  now closes at once, as the same statuses on a response deny do
- A `ban-ip` or `ban-ja4` CONTROL op whose key is over 256 bytes was
  dropped without a trace. It is now counted in `control_dropped` and
  logged at info. An `xngin_agent_group` name over 256 bytes now fails
  `nginx -t`; such a group's verdicts were never served from the cache
  and `cache-drop` from its agents had nothing to evict
- The JA4 parse kept its sorted cipher and extension lists and their
  joined text with the TLS connection until it closed: about 300 KiB
  for a ClientHello near the 64 KiB capture cap, so a client holding
  many such handshakes open grew the worker by that much each. The
  parse now keeps only the fingerprint's parts and frees the rest at
  once. JA4 is also no longer computed for a request NOTIFY or a
  `$xngin_ja4`/`$xngin_ja4one` read on a server without
  `xngin_tls_inspect`, where neither carries it
- An allowed subrequest that was the active request (an
  `auth_request`, the first SSI include) was run a second time after
  the verdict resumed it. On freenginx 1.30 an included file served
  from disk was sent twice: "header already sent", and the page was
  cut
- nginx before 1.31.3 and freenginx: an SSI include allowed by the
  same agent read that denied the include before it ran twice and the
  page was lost ("header already sent")
- Angie: a `resolver` in a later server{} was ignored for a group's
  `resolve` servers once a location without one had referenced the
  group, and with no `resolver` anywhere the agents were re-resolved
  through `/etc/resolv.conf` without the warning nginx gives
- Angie and nginx before 1.31.7: `ssl_server_name` set to an IP
  address failed the agent certificate check when the certificate
  named the address only in an iPAddress SAN
- The module failed to build with `-Werror` and
  `--without-pcre --without-http_rewrite_module` (unused variables)
- freenginx: an MPTCP listener (`listen ... multipath`) with
  `xngin_tcp_inspect on` logged a failed `setsockopt(TCP_SAVE_SYN)` at
  every start
- Five or more `xngin_agent_group` blocks crashed every worker on the
  first AGENT_HELLO: the group table moved when it grew past four
  entries and the agents kept the address of the old copy, whose
  wait queue and wake event were never set up. Each group is now
  allocated on its own and never moves
- A request body replaced by the agent (`req-body`) could not be resent
  when nginx retried the request on the next upstream server
  (`proxy_next_upstream`, or a stale keepalive upstream conn): the
  retry sent from a NULL buffer start, failing with a 502 on plain
  upstreams and crashing the worker on TLS upstreams. The replacement
  now rewinds like any other request body
- Verdict fields are checked for their type: `hdr-set`, `res-hdr-set`
  and `vars` must be KVLs and `hdr-unset`/`res-hdr-unset` STRLISTs. A
  STR or BIN value was parsed as KV entries, so an agent bug could
  apply headers it never meant to send; a field of the wrong type is
  now ignored
- Verdict cache: a store into a full zone walked the whole LRU under
  the zone mutex to find an expired node, and every 64th store swept
  the whole queue; on a large zone each walk holds the mutex for
  milliseconds. Both now probe a 32-node window above the LRU tail.
  A store also evicts at most 64 live entries: a verdict that needs a
  free page in a zone full of small entries could flush most of the
  zone first; it is now not cached instead. The cache and ban zones
  also set `log_nomem` off, so a full zone no longer logs a CRIT
  `ngx_slab_alloc() failed` for every store
- Both SDKs: `Server::listen` (Rust) and `Server.Serve` (Go) returned
  on any accept error, so an agent out of file descriptors (`EMFILE`)
  stopped serving, and usually exited. Rust now waits 100 ms after an
  accept error and accepts again; a conn aborted or reset before it was
  taken is skipped at once. The errors are counted in
  `ServerStats::accept_errors`, and the first of a run is written to
  stderr. Go does the same for a temporary error (`EMFILE`, `ENFILE`),
  as `net/http` does, and logs it through `Server.Logger`; any other
  error, the listener's close included, still ends `Serve`
- An `xngin_response on` deny without a body (nginx renders the
  status page) that came while the upstream was still sending let the
  rest of the denied upstream body follow the page to the client, and
  took one request ref that nothing released, so the connection stayed
  open after the upstream finished and a pipelined or keep-alive
  request on it was never answered. The module now ends the upstream
  before it answers in its place (as `proxy_intercept_errors` does),
  and the extra ref is gone. A deny with 408, 444 or 499, or one whose
  page write failed, only queued nginx's terminate handler, and
  nothing ran it until the client sent more: the connection (or h2
  stream) stayed open and the request went unlogged. It now closes at
  once
- The `xngin_fail close` 503 that replaces a response still arriving
  from the upstream (`xngin_res_oversize fail`, response agents down
  when the response arrives) was cut off for a client that had not
  taken it in at once (`limit_rate`, a slow reader): the connection
  was closed under it. The upstream is now stopped and the 503
  written in full, and the keep-alive connection serves the next
  request, also when the upstream closes short of its length before
  it is stopped. A 503 that answers a held response whose agent died
  before its verdict while the body was still downloading (or whose
  upstream died mid-download) is written in full too, and the request
  then completes instead of holding the connection open. So is a
  streamed replacement, or the fail-close 503 given when its agent
  stalls or its replacement goes over the cap, sent after the upstream
  had finished while the held body was over `xngin_res_body_max`: it
  was cut off the same way and the keep-alive connection closed. A
  body the module puts in place of the upstream's (a response deny
  page, `res-body`, the fail-close 503) no longer swallows the flush
  calls nginx makes to write out what the client has not yet taken:
  under `limit_rate` or to a slow reader the rest of it was never
  sent. Neither does a
  released response that ends at its headers (an agent status of 204
  or 304 given once the upstream's body was held in full), whose
  headers were left half-written and the next request on the
  connection unanswered. When the 503 itself could not be
  allocated, the fail-close path sent the held, uninspected upstream
  bytes in its place; it now sends nothing and closes the connection,
  at once also when a streamed replacement over `xngin_res_body_max`
  ran into it (the close used to wait for the client's next event).
  An empty streamed replacement whose end could not be allocated
  released the held upstream response even under `xngin_fail close`;
  it now gets the fail policy's answer. A body the module sends in
  place of the upstream's on the response path (the fail-close 503,
  a response deny page or `res-body`) no longer takes a `Content-Length` or
  `Transfer-Encoding` from the request verdict's `res-hdr-set`, which
  was meant for the upstream's response: a wrong length there made the
  client misread the next response on the keep-alive connection. Such
  a body now carries its own `Content-Length`, so with
  `chunked_transfer_encoding off` the connection is no longer closed to
  delimit it. The fail-close 503 that replaces a streamed replacement
  (over `xngin_res_body_max`, or one that could not be finished) no
  longer keeps the replacement's `Content-Encoding` and other
  representation headers, and no fail-close 503 takes them from the
  request verdict's `res-hdr-set` any more: a `Content-Encoding: gzip`
  meant for the upstream's response made the client decode the plain
  503 as gzip. A `res-hdr-set` header whose name or value could not be
  allocated left a half-filled entry in the response headers, which
  crashed the worker when they were walked or written; it is now
  dropped whole
- `xngin_response on`: an answer the module gives in place of a
  response the upstream was still sending (an early deny page,
  redirect or `res-body` verdict, a streamed replacement that ended
  first, the `xngin_fail close` 503 when the agent stalls past
  `xngin_timeout`, dies or sends a replacement over
  `xngin_res_body_max`, or a malformed verdict) was cut off for a
  client that had not taken it in at once (`limit_rate`, a slow
  reader), and the keep-alive connection was closed. The headers of an
  early allow with a 204 or 304 status stalled half-written, also past
  the upstream's end, or were cut off when the upstream closed short of
  its length. The upstream is now stopped, the answer written in full,
  and the keep-alive connection serves the next request. A `xngin_fail
  open` release of the held bytes short of their end is still
  terminated: the incomplete response ends where the write stopped (a
  slow client loses what was still queued) and the connection closes.
  With `proxy_cache`, such an early 204 or 304 allow no longer stores
  the upstream's body, which it now stops
- `xngin_response on` with `aio threads` and `aio_write on`: when the
  module stopped the upstream for its own answer while the cache temp
  file write was still running in a thread, it ended the request under
  that write: the request's memory was freed while the thread still
  used it (keep-alive), or the connection was never closed. The request
  now ends once the write completes
- `xngin_response on`: a response verdict whose `res-body` could not
  be copied for lack of memory passed the upstream body as a plain
  allow, also under `xngin_fail close`. The fail policy now answers,
  with `$xngin_error` = `error` (also for a lost `action` or
  `location`, which reported `proto`)
- `xngin_response on`: an early allow verdict without `res-body` that
  came before the first body byte reached the hold (`aio_write on`
  delays it by the cache temp file write) was taken for a failed
  allocation: a 503 under `xngin_fail close`, `$xngin_error` = `error`
  under `fail open`. The headers now go out, the body follows as it
  arrives, and a 204 or 304 status ends the response at the headers
- h2 fingerprint: the capture buffer (up to 8 KiB) and the header
  block buffer were freed only on the window-exceeded path; after a
  fingerprint completed they stayed allocated for the life of the
  connection. Both are freed once the fingerprint is done, and the
  header block buffer frees its old copy when it grows
- A deny or fail-close verdict for a client that had already gone
  finalized the request as 499 but nothing ran the posted terminate:
  the request, its log line and the client fd stayed until the next
  event on that conn (CLOSE-WAIT). It now closes at once
- `xngin_mode async`: the agent's verdict was dropped and its stream
  slot stayed taken until the request ended, so under load async
  steps were shed. The verdict now fills the log variables and frees
  the slot; an agent that does not answer gets an ABORT at
  `xngin_timeout`
- A `Range` request on a response held by `xngin_response on` gets
  `200` and the full body. A response nginx ranges itself (static
  file, `proxy_force_ranges on`, cache) went out as a `206` header
  followed by the whole held body, which split the response on a
  keep-alive conn. An unsatisfiable `Range` on a held response now
  gets the same `200` instead of `416`, and nginx no longer adds
  `Accept-Ranges: bytes` to a held response. On responses an
  `xngin_response on` location does not hold, nginx honours `Range`
  also when it is not the last request header (#34)
- An `xngin_internal off` hop (an internal redirect such as
  `error_page` or `try_files`) into an `xngin_response on` location
  forwarded the client's `Range` upstream: the upstream's `206` window
  was held and inspected alone, and a client could fetch a body in
  windows the agent never saw whole. The hop now strips `Range` like
  the main request under the default `xngin_res_range strip`: the
  client gets `200` and the full body instead of the `206` window.
  `xngin_res_range pass` forwards `Range` again, without whole-body
  inspection (#34)
- An unsatisfiable `Range` on a response the `xngin_fail open` policy
  releases at header time (a declared length over `xngin_res_body_max`
  under `xngin_res_oversize fail`, or no usable agent) closed the
  connection with an empty reply where nginx ranges the response
  itself (static files, `proxy_force_ranges on`, cache). The client
  now gets nginx's `416`, and the keep-alive connection stays usable
  (#34)
- Stripping `Range` on a request that reached its hold location by an
  internal redirect compacted the header list a mirror subrequest
  started earlier still shares: the mirror lost a header and sent
  another twice. The request now strips its own copy of the list
- With no memory for the response's inspection state, a response
  `xngin_response on` would hold or answer with the fail policy went
  out uninspected even under `xngin_fail close`. The request now ends
  with an error there; `fail open` still releases it
- JA4H: the cookie field count had no cap. A Cookie of `;` is one
  field per byte, each one pushed into a doubling array and sorted, so
  any client could buy a large sort and pool allocation per request.
  JA4H_c/d now cover at most the first 256 fields in wire order, and
  the array is sized once
- An async response tap waiting for more body bytes held a whole frame
  (up to 16 KiB, not charged to `send_queue`) from its first bytes on;
  it now holds about the bytes it has staged
- ENGINE_HELLO advertised `max-streams` 256 whatever `max_streams` was;
  it now sends the conn's configured value. After a reconnect a conn
  kept the previous agent's lower `max-streams`; it now negotiates
  afresh
- A ban that a full ban store had no room for was lost without a
  trace. It is now counted in `xngin_status` (`control_dropped`, per
  group) and logged at `warn` at most once a second
- `xngin_body_uninspectable deny` now also applies to requests served
  from the verdict cache: a body past `xngin_body_max` gets the 413,
  declared up front or chunked mid-upload, instead of being proxied
  uninspected under a cached allow. A declared over-cap body on a
  cached deny gets the 413 too, rather than the cached status
- A subrequest to a location with `xngin_body_inspect on` (a `mirror`
  with `mirror_request_body off`, `auth_request`)
  inherits the parent's `Content-Length` but never reads a body. Its
  NOTIFY announced `HAS_BODY` with no BODY frames to follow, so the
  agent waited until `xngin_timeout` ABORTed the stream and the step
  was retried. With a parent body over `xngin_body_max`, the default
  `xngin_body_uninspectable deny` answered the subrequest 413. The
  NOTIFY is now headers-only with `body-truncated`, and no 413
- Two sequential steps that both answered `body-stream` sent the
  concatenation of both replacements upstream, and the second
  replacement was capped against `xngin_body_max` together with the
  first. Each step's replacement now replaces the body on its own
- When nginx failed a request-body read part-way (a malformed chunk
  400, a chunk over `client_max_body_size` 413) and
  `error_page` sent the request to a location with
  `xngin_body_inspect on`, the agent there got the saved prefix as a
  complete body. It is now flagged: `body-truncated` in the NOTIFY and
  `TRUNCATED` on the last BODY frame
- Go SDK: each stream's context was cancelled only on ABORT. As a
  child of the conn's context it stayed registered there, so a
  long-lived engine conn kept one entry per stream it ever carried.
  The context now ends when the stream does.
- Rust SDK: an `early_verdict` that panics ends its stream at once;
  the SDK no longer buffers the rest of its body until `LAST` (for a
  tap, past the freed tap slot)
- Rust SDK: a NOTIFY repeated on an open stream's sid ends the old
  stream; before, the old stream's task removed the new one, which
  then never got a verdict
- An agent that sent PINGs without reading their PONGs grew its conn's
  send queue by one PONG per PING, without bound (2000 PINGs of 8 KB
  queued 16 MB). The engine now keeps at most one PONG queued
  per conn and queues none while the conn is over its `send_queue` mark
- An AGENT_HELLO `max-frame-size` too small for any frame (e.g. 6) left
  the conn unusable, and the lowered value outlived the conn: no
  reconnect of it became ready again until a reload. A `max-frame-size`
  below 1024 now fails the handshake, and a conn's negotiated
  `max-frame-size`, `max-streams` and capabilities reset when it closes
- A second AGENT_HELLO on a ready conn renegotiated its limits under
  live streams and reset its missed-PONG count. It now closes the conn
  as a protocol error
- SPEC §3.4 claimed `frame-id` enables replay detection; the engine
  does not check received frame-ids, and the spec now says so
- An `xngin_response on` allow verdict that sets status 204 or 304 no
  longer writes a body after the headers: the held body, a `res-body`
  replacement, and upstream bytes that arrive after an early verdict
  are dropped. Before, the next response on the keep-alive
  connection started with those bytes
- A subrequest (e.g. `mirror`) into an `xngin_response on` location
  no longer strips `Range`: it removed it from the header list the
  subrequest shares with the main request
- A PING queued while an agent conn's send queue was stalled mid-frame
  (a materialized BODY frame, or a TLS record waiting for a write
  retry) could land inside that frame and break the conn's framing;
  PINGs now go in at frame boundaries
- A TLS agent conn with more than one TLS record of frames queued sent
  one record and then waited for an unrelated event (TCP agents): the
  queue drained at a few dozen KB/s. The engine now writes on while
  the socket takes data
- Requests that arrive while no agent conn of the group is ready
  and one is still connecting (worker start, every reload) wait up
  to `xngin_timeout` for a conn, then get the normal verdict timeout,
  instead of running the `xngin_fail` policy at once: `fail close` no
  longer answers 503 and `fail open` no longer passes them
  uninspected in that window. At most the connecting conns'
  configured `max_streams` requests wait; a ready but full conn still
  sheds by policy. A conn whose last attempt failed before
  AGENT_HELLO holds no requests, so a refused agent still fails fast;
  an agent that accepts TCP but never sends AGENT_HELLO holds
  requests (each up to `xngin_timeout`) for its first attempt, up to
  the 10 s handshake deadline. `xngin_status` counts them per group
  in `held` and `held_timeout`
- `$xngin_h2fp` and the `h2-fp` NOTIFY field were empty on some TLS h2
  connections: when the client's Finished was already in the socket
  during the first handshake call, nginx completed the handshake and
  read the h2 preface before the fingerprint capture was attached.
  On servers with `xngin_h2_inspect`, a TLS connection that negotiates
  h2 (without accepted 0-RTT) now returns to the event loop once
  before the first handshake call reads the client's reply
- `xngin_mode async` with `xngin_body_inspect on` no longer leaves the
  agent stream open when no BODY `LAST` follows the NOTIFY: a body the
  content handler discards (static files), a client that leaves
  mid-upload, or a chunked body past `xngin_body_max` under
  `xngin_body_uninspectable deny` (413) now ends the stream with ABORT
- SDK `decode_body`/`DecodeBody` match their doc: trailing bytes
  after a zlib or raw `deflate` stream (Rust, Go) or a `br` stream
  (Rust) are undecodable; a valid zlib `deflate` body over the cap is
  `OverCap`, not undecodable (Rust); an empty body with a supported
  coding decodes to empty — HEAD, 204, 304 (both; Go `br`/`zstd`
  already did). Go `deflate` falls back to raw deflate on any zlib
  error except over-cap, so a raw stream that starts with a valid
  zlib header decodes, as in Rust
- Rust SDK refuses large-window brotli streams (not RFC 7932) and
  builds `zstd` without default features, dropping the pre-1.0
  (legacy) frame decoders; a crate that enables `zstd/legacy` in the
  same build, or linking the system libzstd (`pkg-config`), brings
  them back
- Rust SDK: `brotli` 7 → 9 — a corrupt `br` stream (nonzero fill bits
  after the last meta-block, commands past a meta-block's length) is
  undecodable; `flate2` uses the zlib-rs backend — a deflate
  back-reference before the output start is undecodable instead of
  zero-filled
- Go SDK `DecodeBody`, as in Rust: reserved gzip header flags in any
  member and a non-ASCII case variant of the coding token (`gzİp`)
  are undecodable; a zlib header with FDICT is not taken as zlib (no
  preset dictionaries), so the body is tried as raw deflate; a body
  whose valid output passes the cap is `OverCap`, also with bytes
  after the stream. A corrupt body past the cap may be either
  `OverCap` or undecodable; both reject
- Both SDKs: a `zstd` frame needing a window over 8 MB (RFC 9659) is
  undecodable; a no-limit cap (`usize::MAX`, `math.MaxInt64`) no
  longer wraps to an empty decoded body
- Go SDK: `andybalholm/brotli` v1.1.0 → v1.2.7 — a truncated `br`
  body is undecodable instead of its decoded prefix; fixes
  GO-2026-6888
- The `http-response` NOTIFY always carries `content-encoding` in
  `headers` (every value, in order), whatever
  `xngin_header_include`/`xngin_header_exclude` say, when the response
  has one as the xngin filter captures it (one added later by
  `add_header` is not seen). A filter that left
  it out made agents treat the compressed wire bytes as plaintext, so
  body inspection silently missed what the client would decode.
  Request-side filtering is unchanged
- `ja4h-raw` honors `xngin_header_include`/`xngin_header_exclude`:
  excluded header names redact out of the `_b` name list, and a
  location whose `cookie` can't reach the agent emits no `ja4h-raw`
  at all — the `_c`/`_d` sections are the cookie `name=value` pairs
  verbatim. The `ja4h` digest is unchanged (spec-conformant over all
  inputs; a hash is not a plaintext leak)
- The h2/h3 recv-tee buffer (~8KB per fingerprinted conn) is freed
  when parsing reaches DONE/BAD instead of lingering until conn close
- Typed request/connection arrays (`ngx_str_t`, `ngx_uint_t`, hello
  ext table) are allocated via aligned `ngx_palloc` instead of
  `ngx_pnalloc` — undefined-behavior risk on strict-alignment CPUs
- Rust SDK AGENT_HELLO advertised a hardcoded `max-streams` 256 instead
  of `Server::max_streams`; `-ttl` on edge-guard previously cached
  allow verdicts, silently disabling the rate limiter for repeat keys
- Response hold uses `r->buffered` so upstream completion no longer
  finalizes the request before the response verdict lands; zero-size
  `last_buf` sentinel buffers propagate correctly
- `request-id` corruption in `http-response` NOTIFY (`%uxc` → `%uA`
  format bug)
- Deny overrides now clear upstream `headers_out.status_line`
- Response-stream fail-close returns 503 (consistent with request side)
- BODY frames no longer exceed negotiated `max-frame-size`
- Worker crash (SIGSEGV) in the ban store under a control-flood of
  local-cap bans — a self-linked queue node led to a double rbtree
  delete in the expiry path
- `hdr-unset` marked request headers removed but left the dedicated
  `headers_in` slots (`host`, `user-agent`, `authorization`, …) live —
  `$http_*` vars and proxy directives kept seeing the stripped value
  upstream; `hdr-set` didn't maintain dedicated slots, `->next` chains,
  or `headers_in.server` either
- Duplicate `Content-Type`/`Content-Length` headers when `res-hdr-set`
  or a deny `content-type` touched the dedicated slots
- A per-request allocation failure killed the whole shared agent conn
  (verdict parse `NGX_ERROR` tore the conn down and could leave held
  responses hanging)
- Response pass-through when agent conns existed but were all
  saturated — now distinguished from "no conns" and follows
  `xngin_fail`
- `SSL_CTX` for `ssl on` agent groups was leaked on every config cycle
- Agent-supplied header names/values are validated against CR/LF/NUL
  injection (`hdr-set`, `res-hdr-set`, redirect `Location`); a redirect
  verdict whose location is dropped answers 500 instead of emitting an
  empty `Location`
- Verdict cache + ban store: equal-hash rbtree nodes were scanned via a
  two-subtree walk; expiry queues are now sorted so expire stops at the
  first live entry and eviction is O(1)
- TLS features compiled under `NGX_SSL` alone referenced
  `ngx_http_ssl_module` — the module failed to load on
  stream/mail-SSL-only builds
- Latent NULL-deref in the <1.29.2-style client_hello_cb fallback:
  chaining into `ngx_ssl_client_hello_callback` fetched the absent
  ex_data arg and dereferenced `cb->servername` — the path now returns
  `SSL_CLIENT_HELLO_SUCCESS` (nginx's SNI still runs via its own
  tlsext_servername_callback)
- Rust SDK: when an engine conn closed while a buffered stream still
  waited for `LAST`, its task never woke and leaked with its request,
  its body and the conn's write half. The conn now ends its open
  streams when it stops reading
- `res-body` swallow loop now advances `file_pos` for `in_file`
  buffers — a forwarded chain would have re-emitted the file range
  from the start
- Go SDK: when an engine conn closed while a stream was still open (a
  body awaiting `LAST`, or a handler blocked on its context), the
  conn goroutine waited for that stream before cancelling the conn's
  context, so it never returned and its goroutines leaked. The conn
  now cancels its streams first, then stops the writer and waits
- Verdict `hdr-unset` of request headers: a removal that emptied the
  last part of nginx's header list (more than 20 headers) crashed the
  worker on the next removal; a removed header was refilled with the
  list's last one, so repeated headers (Cookie, X-Forwarded-For) reached
  upstream reordered and FastCGI, SCGI and uwsgi could lose a cookie
  from `$cookie_*`; and on an inspected subrequest (`xngin_internal
  on`) `hdr-unset`/`hdr-set` rewrote the parent request's headers,
  which the subrequest shares, and could crash the worker. Removal now
  keeps the surviving headers in order, and a subrequest gets its own
  copy of the header list before a verdict changes it
- A `req-body` replacement on an inspected subrequest (`xngin_internal
  on`) replaced the body of the parent request, which the subrequest
  shares: later subrequests sent the new body upstream framed with the
  original length. The subrequest now gets its own body. A replacement
  that runs out of memory leaves the body and its `Content-Length` /
  `Transfer-Encoding` headers as they were, instead of sending the new
  body under the old framing
- Rust SDK: `Server::listen("unix:/path")` deleted whatever was at the
  path before binding: a regular file, a symlink, or the socket of an
  agent still running there, which then lost its address. It now
  removes only a stale socket, one that refuses a connect. A live
  socket gets an `AddrInUse` error, anything else an `AlreadyExists`
  error, both naming the path. Two agents starting at once on one
  stale path can still race, so run one per path; on macOS and
  FreeBSD a live socket with a full accept backlog can look stale
- A request NOTIFY over the negotiated max frame size was encoded
  three times (twice in full, then slim) and left up to ~140 KiB per
  request in the request pool for the whole upstream wait. The slim
  NOTIFY is now encoded straight into the send packet, at once when
  `ch-raw`/`quic-tp`/`ja4h-raw` alone exceed the cap. When even the
  slim NOTIFY of an async step with `xngin_body_inspect on` is over
  the cap, the step is shed without streaming the request body as
  BODY frames on a stream the agent never got a NOTIFY for. Headers
  that `xngin_header_include`/`xngin_header_exclude` keep out of the
  NOTIFY no longer size its send packet, so a large excluded header
  no longer counts against `send_queue` and sheds async steps
- `$host` after an agent `hdr-set` of Host is now derived from the new
  value as nginx derives it from a client's Host: the port is stripped
  past an IPv6 literal's brackets (`[::1]:8080` gave `[`), a trailing
  dot is dropped and the name is lowercased. A value nginx would answer
  400 for (`a/b`, `a..b`, `[::1`, a port over 65535) is still the
  request's Host header (`$http_host`), but `$host` falls back to
  `server_name`, as for an empty Host, and a warning is logged; it was
  cut at the first `:` and could carry `/` or `..`
- A variable read before the verdict now gives the edited header or body
  afterwards. nginx keeps a variable's first read for the rest of the
  request, so after a server-level `set $x $host`, an `if`, or an
  `xngin_var` in the NOTIFY, `$host`, `$http_<name>`, `$cookie_<name>`,
  `$content_type` and `$content_length` kept the client's value past an
  agent `hdr-set`/`hdr-unset`, and `$content_length` and `$request_body`
  past a `req-body` replacement, in `proxy_set_header`, the access log
  and maps evaluated after the verdict. An edit now drops the cached
  values of the variables over that header or body; a map evaluated
  before the edit keeps its cached result unless it is `volatile`. A
  replacement body is in memory, so `$request_body_file` is empty after
  it instead of naming the original upload's file. An inspected
  subrequest shares its parent's variables: its edits refresh none of
  them, so a value the parent has read is not replaced by the
  subrequest's. A `set $http_<name>` or `set $cookie_<name>` anywhere in
  the configuration keeps that variable the operator's own: it is not
  refreshed
