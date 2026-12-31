# xngin architecture

```
client ──► nginx worker ──► [access phase] ngx_http_xngin_module
                 │                    │
                 │              XNAP frames (multiplexed)
                 │                    ▼
                 │            ┌───────────────────────┐
                 │            │  agent conn pool      │
                 │            │  per worker, per group│
                 │            └───────────────────────┘
                 │              ▲ unix / TCP
                 ▼              │
            upstream ◄─── VERDICT: allow / deny / redirect /
                              hdr-set / hdr-unset / req-body /
                              req-uri / req-args / res-hdr-* /
                              res-body / vars / cache-ttl
                 │
                 │   (optional) xngin_response on: response held,
                 │   second http-response NOTIFY → VERDICT → release;
                 │   xngin_response async: body prefix copied, not held
```

## Pieces

- **`ngx_http_xngin_module`** — dynamic http module. Registers an
  ACCESS_PHASE handler that suspends the request (`r->main->count++` +
  `NGX_DONE`), serializes request context into a `NOTIFY` frame, waits for
  a `VERDICT`, applies it, and re-enters `ngx_http_core_run_phases`.
  Async mode dispatches the same frame but returns immediately.
- **Conn pool** (`ngx_http_xngin_conn.c`) — per-worker persistent
  connections to every agent server in each `xngin_agent_group`. Frames
  for many requests are multiplexed on one connection; a stream-id keyed
  open-addressed table maps replies to request contexts. Nonblocking
  connect via `ngx_event_connect_peer`, kqueue/epoll driven.
- **Codec** (`ngx_http_xngin_proto.c`) — varint/typed-KV encoder and a
  frame parser over a per-conn 64 KB read buffer.
- **Response filters** (`ngx_http_xngin_resp.c`) — a top header/body
  filter pair. Verdict-time `res-hdr-*`/`res-body` ops rewrite
  `headers_out` and substitute the body inline. The header filter
  picks the `xngin_response_group` lines the response goes to
  (`ngx_http_xngin_resp_select`): the first whose `if=` holds, and after
  an async one the first such async line of each further group; group,
  mode, timeout and fail policy come from the line. With
  `xngin_response on` the header filter instead *holds* the response:
  it returns `NGX_OK` without calling the next filter, sets our bit in
  `r->buffered` (so `ngx_http_finalize_request` diverts into
  `ngx_http_writer` and the request stays alive after upstream
  finishes), and pool-copies body bufs until `last_buf`. Then a second
  `http-response` NOTIFY (own stream, `CAP_RESP` conns only) carries
  status + headers + body to the agent; the VERDICT applies `res-*`
  ops/deny, the held chain is emitted, and the request re-finalizes.
  Bodies over `xngin_res_body_max` are passed through uninspected
  instead of truncated, unless `xngin_res_oversize fail` applies the
  `xngin_fail` policy. With `xngin_response async` the filters hold
  nothing: the header filter sends an `ASYNC` NOTIFY and the first
  `xngin_res_body_max` bytes go out as BODY frames while every buffer
  passes on unchanged (SPEC §4.5.1). Each group that takes the response
  has a tap of its own on the request ctx's list `ctx->taps`, with its
  own conn, stream, timer and staging buffer. For a buffered body from a
  live upstream (`u->pipe->input_ctx == r`: proxy, fastcgi, uwsgi, scgi)
  `tap_open` wraps `u->input_filter_init`; that wrapper calls the
  original and then wraps the final `u->pipe->input_filter`, so the
  copy runs on the bytes nginx reads from the upstream, before any
  cache or temp-file write, at upstream pace. Both wrappers find their
  hook by walking `r->pool->cleanup`, never `r->ctx`. One hook feeds
  all taps of the response: the original filter runs once, then each tap
  copies the new bytes, and `tap_unhook` puts the originals back when
  the last tap ends. The pipe wrapper ends a tap `LAST` once the
  upstream body ends (`upstream_done`, `p->length` 0, or `upstream_eof`
  without `upstream_error` at `p->length` -1, nginx's own test for a
  complete close-delimited body), and `ABORT` when the original filter
  fails (nginx then aborts the fetch without setting `upstream_error`);
  the body filter only watches for `last_buf` (an end the wrapper did
  not see). The hook goes in only while the response headers carry the
  upstream's `Content-Length` and `Content-Encoding`
  (`tap_entity_same`): a filter module above xngin's that changes either
  keeps the copy in the body filter. Other responses are copied in the
  body filter.
- **Verdict cache** (`ngx_http_xngin_cache.c`) — optional shm zone
  (`xngin_cache_zone`) rbtree + LRU queue keyed by an engine-side
  `xngin_cache_key` template; agents opt a verdict in with `cache-ttl`.
- **Status** (`ngx_http_xngin_status.c`) — `xngin_status` JSON or
  Prometheus output. With an agent group configured the module adds
  the `xngin_stats` shm zone: per group a block of counters
  (`ngx_atomic_t`, one per cache line, bumped with an atomic add by
  every worker), per agent a gauge slot per worker process (claimed by
  pid at worker start, written with plain stores by its owner only,
  summed over live pids by the reader). A reload keeps the nodes by
  name. On Angie (`#if (NGX_API)`) postconfiguration also adds the
  group counters, agent gauges and verdict-cache counters to Angie's
  API tree (`/status/http/xngin/`, read per request from this zone and
  the cache zone); `module/prometheus_xngin.conf` renders them through
  Angie's `prometheus` as the `xngin_status prometheus` families.
  Operator reference: [metrics.md](metrics.md).
- **Agents** — any process speaking XNAP. Two SDKs provided: `xngin-go`
  and `xngin-rs`. A Python stub (`test/harness/stub_agent.py`) serves as
  the third reference implementation and the test double.
- **TLS capture** (`ngx_http_xngin_tls.c`, opt-in via
  `xngin_tls_inspect`) — in postconfiguration the module iterates
  `cmcf->servers` and, for each enabled server's `SSL_CTX`, installs an
  `SSL_CTX` msg_callback that copies the raw ClientHello into a
  per-connection struct (`SSL` ex_data, `c->pool`). On nginx >= 1.29.2
  the JA4/deny work hangs off nginx's own `ngx_ssl_client_hello_arg`
  ex_data slot (chained to the previous `servername` fn), so core SNI
  handling is preserved; on older nginx a `client_hello_cb` is set
  directly. At the access phase the NOTIFY gains `ch-raw`, `ja4`,
  `tls-version`, `sni`, `alpn`. `xngin_tls_deny <ja4>` aborts the
  handshake synchronously — agents cannot be consulted mid-handshake.

## Request lifecycle

1. Access phase: in a location where an `xngin_group` line has `if=` or
   `break`, `ngx_http_xngin_step_select` picks the lines that match the
   request; when none does, the request is not inspected.
   Cache lookup (`xngin_cache_key`) → hit applies verdict.
2. Optional body read (flag-gated, capped) via
   `ngx_http_read_client_request_body`.
3. Pick ready conn (least in-flight / max-streams ratio), assign odd
   stream-id, send `NOTIFY` (+ `BODY` frames).
4. Blocking: suspend, arm `xngin_timeout`. Async: return DECLINED.
5. `VERDICT` → apply action: resume phases (allow), return status (deny),
   set `r->content_handler` for custom deny body, set `Location` + 3xx
   (redirect), mutate `r->headers_in` (hdr-set/unset), swap the captured
   request body (req-body), rewrite the request target
   (req-uri/req-args), stash vars, and arm response mutations
   (res-hdr-*, res-body) for the output filters. A `body-stream`
   verdict keeps the stream registered (`repl_wait`) and collects the
   agent's BODY frames in the `repl` chain up to `LAST`
   (`ngx_http_xngin_repl_body`, capped at `xngin_body_max` /
   `xngin_res_body_max`): a replacement body on `allow`, the deny page
   on `deny` (see *Deny pages*).
6. Optional second round-trip (`xngin_response on`): response
   headers/body held → `http-response` NOTIFY + BODY frames → response
   VERDICT → emit mutated/denied/held response. `xngin_response async`
   copies a body prefix instead and awaits nothing.
7. Failure paths: conn death → stream replay on another conn (once;
   response taps are not replayed, a blocking step's stream lost while
   the request body still streams to the agent (before its `LAST`)
   gets `xngin_fail` once the upload is in, and a request or held
   response whose streamed replacement is under way gets the
   fail-close 503 under either `xngin_fail` mode: its verdict voided
   the original);
   timeout → one retry on another conn, then `xngin_fail open|close`
   (a streamed replacement under way: the 503, no retry); agent `ABORT`
   → same as conn death.
   A streamed deny page under way is never retried and never takes
   the fail policy: its failure answers the bare deny status.
   A request NOTIFY still over the conn's `max-frame-size` after the
   slim drops is never sent and never takes the fail policy either:
   `xngin_head_uninspectable` denies (494), passes, or trims headers
   (`ngx_http_xngin_head_trim`); dispatch returns `NGX_DECLINED`
   unless a trim made it fit, in the access phase and on the held and
   retry paths alike. A deny drains a still-unread body before the
   answer (`ngx_http_xngin_own_refusal`), so an `error_page` hop never
   reads it from the client; one already read for inspection stays.
   Request cleanup sends `ABORT` best-effort; a tap at the upstream
   input whose upstream body has ended gets `LAST` there instead (a
   client gone during a cacheable or stored fetch, a Range window, a
   filter-finalized response).

## Deny pages

A deny with `body-stream` (SPEC §6) sets `repl_deny` on the request
or response ctx, the one predicate every failure choke point checks.
The page also counts as `committed` (and seals the request against an
`error_page` hop), so a path that missed `repl_deny` would answer the
503, never a pass.

- Request stream: the verdict saves `deny_status`, `content-type`
  and the cache TTL, drops any inline `body`, and stops feeding the
  agent the upload and counting it against `xngin_body_max`
  (`body_stream`, `body_track`). At `LAST` `ngx_http_xngin_req_deny_done`
  keeps the collected chain as `deny_page` (no flattened copy), stores
  it in the cache when the verdict was cacheable, and resumes with the
  deny status (`req_deny_answer`); the seal ends there once the upload
  is in, else in `body_post`. `terminal` → `deny_content` sends the
  chain. A failure (timeout, conn loss or agent `ABORT`, over the cap,
  alloc, second VERDICT), mid-upload too, reaches
  `ngx_http_xngin_fail`: with `body_stream` clear neither the timer
  nor a conn loss defers to `body_post`. It calls `deny_bare` instead
  of the fail policy, which clears the page state and the seal, so the
  bare status answers like a plain deny (`error_page` applies).
- Response stream: the verdict saves the status and content-type on
  the response ctx and keeps the hold. `resp_collect` stops collecting
  the original once the page is due and swallows the rest; an
  upstream death mid-hold is swallowed in filter context too, so the
  page or its failure answers from event context. At `LAST`
  `resp_repl_done` applies the content-type and releases the page as
  a replacement; failures funnel through `resp_fail_finish`, which
  calls `resp_deny_bare` (shared with the plain no-body deny).

## Scaling

- `xngin_agent_group` lists N `server` entries (unix or host:port),
  `weight=` multiplies conn count (and sets the agent's share of keys
  under `balance hash`, weighted rendezvous hashing), `keepalive` sets
  conns per worker per weight unit. Agents can be local (UDS, ~0.1 ms RTT) or remote (TCP).
- Streams cap (`max-streams`, negotiated) bounds per-conn concurrency;
  excess requests shed per fail policy after timeout.
- Every nginx worker has its own pool — no locks on the hot path until a
  shared zone is configured: `xngin_cache_zone` and `shared:` ban
  store (`xngin_ip_bans`, `xngin_ja4_bans`) lookups and stores take
  nginx's per-zone slab mutex. The cache queue is ordered by last use:
  a store frees at most 64 expired entries at its tail, looks at 32 more
  and evicts at most 64 for space. A hit copies the entry out under the
  mutex, twice locked when its data is over 4 KiB. A ban queue is
  ordered by expiry and searched from both ends: a ban that expires
  before or after all the others is placed at once, one in between
  walks to the nearer end, and a re-ban that does not extend the ban
  moves nothing. Expired bans are all freed by the next ban or lookup.
  `upstream_control` adds the `xngin_peer_marks` zone: a
  `peer-down` takes its mutex, then the upstream's peers write lock
  (always in that order), and a 1 s timer per worker lifts expired
  marks.
