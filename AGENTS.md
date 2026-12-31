# xngin — build & test notes

## Layout
- `SPEC.md` — XNAP wire protocol spec (normative, read first)
- `module/` — ngx_http_xngin_module (C, no external deps), plus
  `prometheus_xngin.conf` (Angie `prometheus_template`, not compiled);
  a new counter or gauge also gets its row in `docs/metrics.md`
- `ssl-fingerprint/` — standalone patch-free xngin-format fingerprint
  .so pair (TLS/TCP/h2/h3/HTTP fingerprints; no agent machinery); see
  gotchas
- `agents/go/` — xngin-go SDK + `cmd/edge-guard` (ACL + rate-limit agent)
  + the test helpers `internal/bodystreamagent`
  (`test/cases/test_sdk_body_stream.py`) and `internal/abortagent`
  (`test/cases/test_sdk_abort.py`)
- `agents/rust/` — xngin-rs SDK + `examples/mini_waf.rs` (regex WAF
  agent) + `examples/crs_waf/` (OWASP CRS agent via zentinel-modsec;
  per-vhost rulesets selected by `xngin_var waf_profile`; `events.rs`
  = the `--events` ModSecurity v3 audit log: its writer is the shared
  `examples/common/event_log.rs`, its stop accounting, signal handling
  and record helpers are copies of leak_watch's (change one, change the
  other), its record builder (`Audit`, `relevant`, the record) is
  crs_waf's own; a test crate that `#[path]`-includes `waf.rs` includes
  `events.rs` at its root too (`waf.rs` names `crate::events`); e2e
  `test/cases/test_crs_waf.py`) +
  `examples/leak_watch/` (response-body agent for taps and held
  responses: phrase/regex list hits in decoded bodies logged as JSON
  lines, `--action deny` denies held hits; SIGHUP reloads the list,
  `--check-config` checks a start's flags; `metrics.rs` = Prometheus
  collector + blocking `/metrics` server; see its README) +
  `examples/common/event_log.rs` (not an example: the `--events` writer
  of leak_watch and crs_waf, which include it by `#[path]`: `address`
  tells a file, `-` and `unix:PATH` apart, and an agent exits 2 on its
  error while it parses the command line; the writer thread, the open,
  the reopen on SIGHUP; for a socket the connect and the resend of a
  failed line, in `write_socket`; its stderr lines name no agent and
  hold no part of an event) +
  `examples/sink_gate.rs` (body-sink deny/panic example; fixture for
  `test/cases/test_sdk_sink.py` and, with its test-helper flags
  `--deny-body-bytes`/`--allow-req-body-bytes`,
  `test/cases/test_sdk_verdict_frame_cap.py`) +
  `examples/body_stream_agent.rs` (test helper for
  `test/cases/test_sdk_body_stream.py`, with the Go twin
  `agents/go/internal/bodystreamagent`) + `examples/abort_agent.rs`
  (test helper for `test/cases/test_sdk_abort.py`, with the Go twin
  `agents/go/internal/abortagent`). Tests:
  `tests/event_log.rs` (the shared writer), `tests/leak_watch_*.rs`,
  `tests/crs_waf.rs` and `tests/crs_waf_events.rs` (all include the
  examples' modules by `#[path]`), `tests/server_stats.rs`
  (`ServerStats` through a real `Server::listen`), shared fixtures in
  `tests/common/` (`tls.rs`: throwaway CA + client config;
  `listen.rs`: `Server::listen` on a temp socket, XNAP handshake;
  `crs.rs`: the crs_waf crates' CRS-shaped rule set and POSTs)
- `test/harness/` — Python ref codec (`xnap.py`), scriptable `stub_agent.py`,
  `stacklib.py` test stack, codec unit tests, upstream responders
  `fcgi_backend.py` (FastCGI) and `scgi_backend.py` (SCGI/uwsgi, over
  `RawBackend`) with their unit tests, `frame_agent.py` (agent inside
  the test process: the test pauses its reading, checks every frame and
  picks when to answer), `event_receiver.py` (listens on a unix socket
  for the agents' `--events unix:PATH`), `resp_tap_util.py` (tap test
  helpers, read-volume probes `worker_rchar`/`debug_reads`, worker CPU
  and memory probes, strict Prometheus parser `prom_parse` with an
  Angie mode), `h3client.py` (aioquic client for several h3 requests
  on one connection), `earlydata.py` (h2 client whose first request is
  0-RTT data, over `openssl s_client`), and `test_wireshark_xngin.py`
  (tshark runs the Wireshark dissector vs `xnap.py`; fails instead of
  skipping without tshark when `CI` is set)
- `test/conformance/` — shared `vectors.json` consumed by all three codecs;
  regenerate with `python3 test/conformance/gen_vectors.py`, then the
  `xnap` fuzz seeds made from it with `python3
  test/fuzz/module/xnap_diff.py --write-corpus
  test/fuzz/module/seeds/xnap` (`test_fuzz_seeds.py` compares them)
- `test/cases/` — pytest integration suite
- `test/bench/` — `bench.py` lane harness + `echo_agent.c` (minimal C
  XNAP agent; bench.py cc-compiles it for the `c-echo` lane) +
  `bench_fp.py` (per-connection h2/h3 fingerprint cost)
- `test/fuzz/` — SDK fuzz targets + `module/`: libFuzzer harnesses for
  the module's C parsers (`fuzz_ja4t`/`fuzz_ja4`/`fuzz_h2fp`/`fuzz_xnap`,
  committed `seeds/`, `<target>_diff.py` differentials vs the Python
  oracles over the shared `fz_diff.py` driver); `docker-compose.yml`,
  `test/Dockerfile`
- `tools/wireshark/` — `xngin.lua` Wireshark/tshark XNAP dissector
  (filter `xngin`) + `README.md` (loading, filters, capture recipes)
- `changelog.d/` — per-PR changelog fragments (`<pr>.<category>.md`,
  category breaking|added|changed|fixed); `CHANGELOG.md` is assembled
  at release via `changelog.d/assemble.py` and must NOT be edited in
  a PR (CI enforces; fragment edits can never conflict). Revising an
  existing entry: full new bullet text + `<!-- revises -->` note.
  A name must miss `.gitignore`'s fuzzing globs (`crash-*`, `leak-*`,
  `timeout-*`, `oom-*`): `leak-watch-x.added.md` is silently ignored
- `packaging/` — `dist` workflow driver: `build.sh` (in-distro-container
  orchestrator), `smoke.sh` (load + live TLS + negative control),
  `resolve-version.sh` (deb/rpm/apk repo version queries),
  `keys/` (the only GPG keys trusted for nginx.org tarballs and
  packages; how to add one: `docs/packaging.md`)

## Build the module (macOS/Linux)
Module has no external deps (XNAP v2: response decode is agent-side —
BODY frames carry wire bytes, `xngin_res_body_max` caps wire size).
Only what nginx itself needs (pcre2; openssl for the TLS/mTLS bits).
```sh
curl -sO https://nginx.org/download/nginx-<VER>.tar.gz && tar xzf nginx-<VER>.tar.gz
cd nginx-<VER>
./configure --add-dynamic-module=<repo>/module \
            --with-cc-opt="-I/opt/homebrew/include" \
            --with-ld-opt="-L/opt/homebrew/lib"   # macOS Homebrew pcre2
make modules && make                            # .so lands in objs/
```

## Tests
```sh
# codec + conformance (all three SDKs)
python3 -m pytest test/harness -q
(cd agents/go && go test ./...)
(cd agents/rust && cargo test)

# Wireshark dissector only (part of test/harness; needs tshark, written
# for 4.2+ and tested on 4.6, and Linux memfd; skips without them unless
# CI is set)
python3 -m pytest test/harness/test_wireshark_xngin.py -q

# integration (needs NGINX_BIN + MODULE_SO env vars)
export XNGIN_NGINX_BIN=/path/to/nginx
export XNGIN_MODULE_SO=/path/to/objs/ngx_http_xngin_module.so
python3 -m pytest test/cases -q
```
- Rust formatting: CI runs no `cargo fmt --check`, and much of
  `agents/rust` is not rustfmt-clean (most of `src/`, mini_waf,
  crs_waf; list them with `cargo fmt --check | grep '^Diff in'`). Run
  `rustfmt` only on the files you touch that are clean (it follows
  `mod`/`#[path]` into other files: check `git status` after), and
  keep edits to unclean files hand-formatted.
- Coverage (CI `coverage` job: required, but failed tests there only
  warn — it fails only when no report comes out): `--coverage -O0 -g
  -DXNGIN_FAULT` with threads, file-aio, debug; v3 per the runner's
  OpenSSL (QUIC bullet below), and without it a `::warning::` and a
  step-summary line say h3 is not measured; aioquic is in its pip
  install. `XNGIN_COVERAGE=1` makes `Stack.stop()` wait for nginx to
  exit (counters are written at a clean exit only). Locally: gcov
  counters accumulate per tree across runs and stale `.gcda` survive a
  module source change, so measure in a fresh tree; pass
  `<tree>/objs/addon/module` to gcovr as its search path (`gcovr
  --root . --filter module/ <tree>/objs/addon/module`) —
  `--object-directory` alone still scans all of `--root`, and other
  trees' `.gcda` under it get merged in. `COVERAGE=1
  test/awslc/build.sh` gives a gcov AWS-LC build (own
  `XNGIN_AWSLC_WORK`, or it replaces the plain one).
- Fault hook (module.h comment block): `-DXNGIN_FAULT` compiles it in
  (coverage and ASan CI cc-opt; release builds carry no hook symbol).
  `XNGIN_FAULT=<site>[@<frame>]:<n>[,...]` read per worker at
  init_process; each entry fires at its site's n-th hit only. Sites:
  `pkt_reserve`, `conn_queue` (stream frames only; `@<frame>` = notify,
  body, abort, tap-body or tap-abort), `conn_queue_ref` (the zero-copy
  BODY data frames: a single-buffer request body, a held response;
  same filter), `cache_tail` (cache_lookup's pool copy of an entry
  tail over 512 bytes), `head_trim` (the trim allocations of an
  over-cap request NOTIFY under `xngin_head_uninspectable trim`),
  `hdr_edit` (an hdr-set or hdr-unset entry's allocations; a held
  response's Range removal counts too), `materialize` (the copy of a
  zero-copy BODY pkt still queued when its request ends), `h2fp_block`
  (a non-empty fragment of a first h2 header block split into
  CONTINUATIONs), `resp_cond` (the `if=` conditions of the
  `xngin_group` and the `xngin_response_group` lines: the copy of the
  variables made before the first one of a request or a response, then
  each evaluation; a request's hits come before its response's),
  `req_steps` (the list of the `xngin_group` lines that match a request,
  where a line has `if=` or `break`: at the first match, answered 500),
  `resp_state` (the
  module's state of a response: the request ctx when the header filter
  of a location that may hold makes it, then, where a second async group
  matches, the list of the lines after the first, then the ctx of each
  response stream), `tap_hook` (the hook at the upstream input: one hit
  per response whose taps would use it; the body filter feeds them all
  then). Each fire logs WARN `xngin: fault <site> injected at hit
  <n>`: assert it (`stacklib.assert_injected`), or a fault that never
  fired passes; an invalid entry (an empty one too: `,,` or a trailing
  comma) and any past the 8th in the list, valid or not, is an ALERT and
  ignored. Tests
  (`test/cases/test_fault_*.py` and single cases elsewhere, such as the
  failed copies in `test_teardown_borrowed.py`: `grep -rl HAVE_FAULT
  test/cases`) gate on `stacklib.HAVE_FAULT` and pass
  `Stack(nginx_env={"XNGIN_FAULT": ...})`: Stack then writes
  `env XNGIN_FAULT;` into the main context — `main_extra` lands in
  `http{}`, where `env` is not allowed.
- Use after free without ASan: a plain build usually reads the stale
  bytes back unchanged and the test passes. Have glibc fill freed
  memory, `Stack(nginx_env={"GLIBC_TUNABLES":
  "glibc.malloc.perturb=165:glibc.malloc.tcache_count=0"})`.
  `MALLOC_PERTURB_` (or `perturb`) alone is not enough: a freed block
  that goes to the tcache was not filled (checked on glibc 2.39 and
  2.43). `malloc` fills too, with the inverted byte, so compare with
  the expected value, never with a fill byte.
- `test_leak_watch.py::test_metrics_conns_match_engine` needs a module
  built from a tree with `xngin_status prometheus`; an older .so fails
  the config with "invalid number of arguments".
- Module fuzz build: `test/fuzz/module/build.sh <configured nginx tree>
  [out]` (tree ran `make -f objs/Makefile binary`; clang
  fuzzer+ASan+UBSan, `-DXNGIN_FUZZ=1`, core objects minus `nginx.o`,
  `fz_common.c` stubs its other symbols). The core objects must be
  clang-built too (gcc's sanitizer runtime does not mix). Static
  parsers are exposed only under `#if (XNGIN_FUZZ)`. Seeds are
  generator output (`<target>_diff.py --write-corpus`, checked by
  `test/harness/test_fuzz_seeds.py`): add a seed to the generator, not
  a file; `corpus/` is git-ignored. CI (integration-asan) replays the
  seeds and runs the differentials, no mutation. Details:
  `test/fuzz/README.md`.

## Agents
```sh
(cd agents/go && go run ./cmd/edge-guard -listen unix:/tmp/eg.sock -rate 50)
(cd agents/rust && cargo run --example mini_waf -- --listen unix:/tmp/waf.sock)
(cd agents/rust && cargo run --example crs_waf -- --profile default=/path/rules.conf)
(cd agents/rust && cargo run --example crs_waf -- --profile default=/path/rules.conf --events /tmp/crs.jsonl)
(cd agents/rust && cargo run --example leak_watch -- --listen unix:/tmp/lw.sock --pm-file /path/leaks.txt)
(cd agents/rust && cargo run --example leak_watch -- --check-config --listen unix:/tmp/lw.sock --pm-file /path/leaks.txt)
```

## Gotchas learned
- `master_process off` runs reloads inline: `ngx_single_process_cycle`
  calls `ngx_init_cycle` in the serving process, `init_process` hooks do
  NOT run again (the new config's agent conns are never started), the old
  cycle's pool lingers in `ngx_old_cycles` until its connections close,
  and an shm zone the new config does not reuse is `ngx_shm_free`d
  (unmapped) right in `ngx_init_cycle`. The module tracks the config the
  process actually runs in the `ngx_http_xngin_running` static (set in
  init_process): a single-process reload's init_module calls
  `ngx_http_xngin_stats_detach` on it while the zone is still mapped, and
  a pool cleanup cancels its conn timers when the cycle is freed.
  Detection via `ngx_process == NGX_PROCESS_SINGLE && ngx_http_xngin_running`
  is what makes it safe: in master mode init_module runs in the master,
  where the static is always NULL — keying on the config (`ccf->master`)
  instead misfires on a master-loop reload that merely flips the
  directive. Stock nginx can't even accept client connections after a
  single-process reload ("worker_connections are not enough" — the event
  module's init_process never re-runs), so post-reload probes must check
  liveness, not served requests. A test that needs its agent conns after
  such a reload logs at notice: at debug, nginx core writes to the closed
  old log, which overwrites errno, and closes them.
  A single-process reload that swaps `load_module` to a DIFFERENT file
  loads a second image — but what that means splits on the loader.
  Mach-O (macOS) binds symbols per-image: the new image's statics are
  empty and its module object address differs, so the zone tag differs
  and the old zone would be unmapped under live agent conns — the
  module refuses such a reload at postconfiguration by scanning the
  running cycle's `cycle->modules` for a same-named module at a
  different address (`ngx_cycle` points to the running cycle through
  the whole parse; a parse error aborts the reload harmlessly —
  `ngx_init_cycle` returning NULL in the single-process loop keeps the
  old cycle, unlike init_module failure which nginx treats as fatal).
  ELF (Linux) interposes exported data symbols: dlsym in the second
  image resolves `ngx_http_xngin_module` to the FIRST definition, so
  the new cycle's module array literally contains the running image's
  objects and runs the running image's code+statics —
  `ngx_http_xngin_running` is seen set, the detach fires as on any
  single-process reload, and the zone tag aliases to the same address.
  A replacement is indistinguishable from a same-file reload — and
  just as safe, even across a resize — and the scan can never detect
  it. Plain `cp` copies of a .so are separate images on BOTH platforms
  (glibc keys on dev+ino, not content), so the copy-based test
  exercises real behavior on each.
- Angie API tree (`#if (NGX_API)`: Angie's flag, unrelated to
  `XNGIN_NGX_API`): handlers walk `ngx_api_root(ngx_cycle)` and read
  the main conf of the cycle that registered the entry (after a
  `master_process off` reload: the new config).
  `prometheus` renders the WHOLE `/status` tree on every scrape: one
  `NGX_ERROR` anywhere fails all scrapes (`prometheus all;` too), so
  absent data declines or is skipped. `ngx_api_object_handler` hands
  one ctx to every child (a group's: the group, not its stats); leaf
  handlers copy at once, so an iterator may reuse one struct.
  Keys join into paths by `/`, unescaped: the groups iterator skips
  names with `/` (`x/agents/<a>` would alias group `x`). Template
  syntax traps (escaping, caseless regex, first match wins): the
  header of `module/prometheus_xngin.conf`.
- Socket read/write events carry `ngx_connection_t*` in `ev->data`; get the
  app ptr via `nc->data`. Timer events carry your own `ev->data`.
- `ngx_http_read_client_request_body` returns NGX_OK on the fast path after
  calling post_handler inline — do NOT return NGX_DONE for it; continue.
  It returns NGX_AGAIN/NGX_DONE when reading is pending.
- Request body lands in `rb->bufs` chain: every successful read links its
  data there through the save filter, single-buf mode included.
  `rb->bufs` is NULL with data in `rb->buf` mid-read after a spill to
  the temp file, after a failed read (bad chunk 400, 413; freenginx
  clears `rb->bufs` on every failed read) and after an unbuffered
  upstream send (`proxy_request_buffering off`: ngx_http_upstream sets
  `request_body->bufs = NULL`) — then `rb->buf` holds raw wire bytes:
  chunk framing, undecoded data, a pipelined request. Never use
  `rb->buf` as body data (an `error_page` hop once forwarded it to the
  agent and the upstream).
- After a request-body spill a later read saves into `rb->bufs` again,
  and only a completed save links the file part in front (an `in_file`
  buf): a failed read or a failed final write leaves just the
  post-spill chunks there, which `ngx_http_xngin_body_chain` (req.c)
  takes for no body. The save filter sets `last_saved` before it links
  the last buf, so a complete in-memory chain is one ending in
  `last_buf`, not just `rest == 0 && last_saved`.
- Unbuffered (`request_body_no_buffering`, which a failed or partial
  read leaves set into an `error_page` hop) the upstream takes
  `rb->bufs` piece by piece, so whatever is there is never the body's
  start: a failed read keeps what the failing read call saved first —
  one call runs two filter passes when a recv returns exactly the
  `rb->rest` it asked for (8k for chunked) with room left in `rb->buf`.
  The flag is reset by the next `ngx_http_read_client_request_body`
  call (an `error_page` target's buffered proxy), so a later hop sees
  it clear; `r->main->reading_body` stays set until the unbuffered read
  completes (freenginx clears it and `rb->bufs` at that call).
  `ngx_http_xngin_body_chain` gives no body while either is set.
  freenginx clears `rb->bufs` at EVERY later read call after an
  unbuffered read (`rb->no_buffering`, request_body.c), even one that
  completed: a `req-body` replacement installed in an `error_page` hop
  reaches the hop's later agent steps, but the hop's proxy then reads
  the body, the replacement is dropped and the upstream gets the
  request with no body (no Content-Length, no body bytes). Stock nginx
  and Angie keep it and send it.
- A body read outlives an `error_page` hop: after the 413 of a chunked or
  HTTP/3 body that grows past a limit nginx and Angie keep the read
  handler, freenginx only over HTTP/3 (HTTP/2 skips the rest of the
  data). Where the target waits without a read handler of its own
  (`proxy_ignore_client_abort on`, `proxy_store`), the end of the upload
  runs `ngx_http_xngin_body_post` on the TARGET's ctx, which may be past
  the phases or made by the header filter. So body_post acts only on a
  ctx with `body_reader`, set right before the module's one
  `ngx_http_read_client_request_body` call. Nothing in a target may wait
  for body_post: its handler sets `body_read` before the launch, so a
  verdict's `req-body` goes in place at once.
- AF_UNIX sun_path is ~104 bytes on macOS — keep test socket paths in /tmp.
- `ngx_str_set` with a ternary doesn't compile; branch explicitly.
- Verdict cache uses engine-side `xngin_cache_key` — agent only supplies ttl.
- nginx >= 1.29.2 occupies `SSL_CTX_set_client_hello_cb` itself (SNI via
  `ngx_ssl_client_hello_callback` + `ngx_ssl_client_hello_arg` in ctx
  ex_data). Never overwrite the cb — swap the stored arg (first member =
  `servername` fn ptr) and chain to the saved arg. On older nginx a raw
  `client_hello_cb` is fine (slot unused).
- `SSL_ERROR_WANT_CLIENT_HELLO_CB` is unhandled by `ngx_ssl_handshake` —
  `SSL_CLIENT_HELLO_RETRY` kills the connection; no agent round-trips at
  hello time. Deny must be local/synchronous.
- `client_hello_cb` fires on the *default* server's ctx per listen socket,
  pre-SNI — `xngin_tls_inspect` only makes sense there.
- `SSL_CTX_set_msg_callback` gives the full raw handshake msg (4-byte
  header included); filter `write_p==0 && SSL3_RT_HANDSHAKE &&
  buf[0]==SSL3_MT_CLIENT_HELLO`. Keep the first CH (HRR sends two).
- A body filter cannot "hold" output by returning NGX_OK — upstream
  finalizes the request anyway (pool freed, conn closed). To hold a
  response: take a `r->main->count++` ref (`ctx->resp_counted`) — each
  `ngx_http_finalize_request` consumes one ref via close_request, and
  terminate paths force-reset the count so they self-balance.  Do NOT
  use a bit in `r->buffered`: the divert installs `test_reading`,
  which 499s a half-closed client mid-hold even under
  `proxy_ignore_client_abort` (a FIN can't be told from a close).
  Unhold by context: event context (verdicts/timers/conn-fail) may
  `ngx_http_finalize_request` inline; FILTER context must not — a
  finalize frees the pool under upstream's caller.  In filters,
  decrement the ref when a producer close is pending (`u == NULL` or
  `u->cleanup != NULL`); when `u->cleanup == NULL` (upstream inside or
  past finalize_request — it NULLs cleanup at the top, then pushes
  terminal bufs through the chain), arm a deferred finalize on the
  stream timer instead (resp_unhold_filter / resp_finalize_ev).
  Stream-slot invariant: at most ONE c->streams[] entry per ctx —
  ctx->conn/stream_id track it, ctx_abort reaps it.  An async step
  leaves its slot live when advance() moves on; the next dispatch MUST
  del the tracked slot before overwriting (orphaned slots point at the
  freed ctx — conn_free_worker/fail_streams UAF at request teardown).
  conn_fail_streams takes each stream out through stream_del BEFORE
  its callback: a fail can end the whole main request inline (a
  client-gone 499 terminates it), whose sweep runs every sibling
  subrequest ctx's ctx_abort -> stream_del on the same conn. Clearing
  slots in place broke the probe chains, so such a del stopped at the
  cleared slot and left a slot pointing at the freed ctx.
  Local ASan lane: configure a second tree with
  `--with-cc-opt='-fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize=nonnull-attribute -DNGX_DEBUG_PALLOC=1 -DXNGIN_FAULT -g'`
  + `--with-ld-opt='-fsanitize=address,undefined'` (`-DXNGIN_FAULT`
  goes in configure's cc-opt, not a make-time CFLAGS: `HAVE_FAULT`
  reads it from `nginx -V`, and the fault tests skip without it), then
  `ASAN_OPTIONS=log_path=<dir>/asan:detect_leaks=0:detect_odr_violation=0`
  + pytest --basetemp=<dir>/pytest; works on macOS/Apple clang.
  nonnull-attribute is off because nginx core memcpy(dst,NULL,0)s empty
  strings on purpose (proxy vars.uri — gcc-only report; Apple clang
  doesn't flag it).
  Event-context finalizes on a LIVE-upstream request go through
  resp_finalize(): ngx_http_terminate_request's cleanup sweep fires a
  still-armed upstream_cleanup whose nested close drops a count ref —
  at count==1 the pool frees mid-sweep (ASan UAF on `cln->next`; stock
  paths disarm `*u->cleanup` via upstream_finalize_request first).
  The spare `count++` self-balances (terminate_handler force-resets).
  Same trap after terminal(): ngx_http_xngin_terminal's finalize frees
  `r` — hoist `r != r->main` and `r->connection` into locals BEFORE
  calling it (resume's post-finalize `r->main` read UAF'd). It can
  close `c` too: a background subrequest (mirror) finalizes through
  ngx_http_finalize_connection, and holding the last ref of a finished
  main request it closes the conn (h2: the stream's fake conn) — never
  post `c->write` after it: what is freed is the request pool and
  `c->pool` (the `c->log->data` ctx with it), and `c->data` is
  recycled (free-list link). The `ngx_connection_t` itself is not
  freed at once — a `cycle->connections` slot, or an h2 fake conn on
  the h2c free list — so reading `c->destroyed` stays valid for the
  rest of the current handler only: the h2 fake conn lives in
  `h2c->pool`, which the posted idle handler
  (ngx_http_v2_handle_connection) destroys once no stream is left.
  Hoist `r->background` and use ngx_http_run_posted_requests(c),
  which stops on `c->destroyed` (ngx_http_free_request sets it, h2
  too) — as stock ngx_http_request_handler does after
  terminate_request.
  A post made BEFORE any finalize (post_phases on allow/fail-open) is
  safe: the mirror's own count ref keeps the conn alive at the post,
  a later close unposts it (ngx_close_connection,
  ngx_http_v2_close_stream), and set_keepalive (pipelined next
  request too) / set_lingering_close switch `c->write->handler` to
  ngx_http_empty_handler (TLS lingering defers the switch but keeps
  the request alive). The post can outlive the request: a mirror that
  finishes inline from another mirror's resume moves the conn to
  keep-alive with it still queued. It then runs the empty handler —
  or, under `accept_mutex on` (epoll events posted before timers
  expire), lands as one spurious write event on the next request,
  which phase handlers already take from any writable edge.
- While the phase handler returns NGX_DONE for a verdict wait, the
  checker stays on it and every writable edge runs it again (epoll is
  edge-triggered: once an EAGAIN armed the conn's write event, each
  EPOLLIN edge reports EPOLLOUT too). Nothing ahead of the
  `ctx->dispatched` return may answer the request (an IP ban once
  did: the late verdict finalized it again). Test recipe: a big
  response to a client with a small SO_RCVBUF on the same keep-alive
  conn, then one pipelined byte while the next request waits.
- Upstream often sends `last_buf` as a standalone EMPTY buf. Dropping
  zero-size bufs loses the terminal flag → write filter postpones the
  chain (< postpone_output) → nothing ever reaches the client. Append a
  special empty buf carrying `last_buf`/`last_in_chain` instead. Zero-size
  NON-special bufs error the write filter outright — never emit them.
- `ngx_snprintf`: `%x`/`%u` are FLAGS, not conversions — `%uxc` sets hex
  then consumes `%c` (single char). Connection numbers use `%uA`
  (`ngx_atomic_uint_t`), like `$connection`. `%L` negates a
  negative value before printing it, which is UB at INT64_MIN (a
  value that saturates there): print a sign and the `%uL` magnitude
  (`0 - (uint64_t) v`), as h2fp.c's h3_agg_done does.
- `proxy_pass` keeps the upstream `headers_out.status_line` verbatim —
  overriding `headers_out.status` is not enough; clear `status_line` too
  or the wire shows the upstream status.
- VERDICT is a single frame: fields (e.g. a large `req-body`) must fit
  the negotiated `max-frame-size` (16k default); big payload tests should
  route bodies through BODY frames/echo, not the verdict. The engine
  closes a conn on any oversize frame (its in-flight streams replay
  once elsewhere or fall to `xngin_fail`), so the
  Go/Rust SDKs check the frame-len (bytes after the length varint)
  against min(ENGINE_HELLO max-frame-size, own MaxFrame/max_frame).
  A blocking deny that is too big only because of its Body/body goes
  out as a deny page: the VERDICT without it, with `body-stream`, then
  the page as BODY frames, `LAST|FIN` on the last (not counted as
  oversize). Anything else degrades instead: deny (async step, or still
  too big without its body) → action+status, redirect → +location (only
  a location the engine takes: non-empty, no CR/LF/NUL), allow
  → minus reason/score, else (or still too big) deny 500 "agent
  error", never cache-ttl; counted
  in `OversizeVerdicts()`/`oversize_verdicts()`, logged ≤1/min. Go
  `PushControl` skips conns the frame doesn't fit and returns an error;
  a conn joins its set only once AGENT_HELLO is queued (cap set first);
  Rust `control_frame()` only builds bytes (caller's check).
- stub_agent stats flush every 0.5s — poll `stats()` or sleep 0.7s+ in
  tests; don't assert on stats immediately after a request.
- `XNGIN_FAILED_LOGS=<dir>` makes test/cases copy a failed test's
  tmp_path files (nginx error.log, agent/backend logs, nginx.conf) to
  `<dir>/<test id>-<hash>/` after its teardown; the integration CI jobs
  set it and upload the dir as `failed-test-logs*-<attempt>` when they
  fail — read those first on a CI-only flake.
- `ngx_http_read_client_request_body` takes a `r->main->count` ref that
  stock callers release when the *content*-phase checker finalizes
  NGX_DONE. The *access*-phase checker does not finalize NGX_DONE —
  release the ref yourself (`r->main->count--`) before returning from
  the handler's first run, or the request ends with count 2, keepalive
  never re-arms, and the NEXT request on that connection stalls in
  test_reading. Symptom: first POST works, second POST on the same
  keep-alive conn hangs before reaching the handler.
- Agent mTLS (`ssl on` in the group) needs `--with-http_ssl_module`;
  the engine is the TLS CLIENT, the agent is the TLS server.
- `ngx_ssl_create_connection` allocates from `c->pool` — agent conns
  from `ngx_event_connect_peer` have NO pool → segfault in ngx_pcalloc.
  Create a small `nc->pool` first and `ngx_destroy_pool` it in
  conn_close (same as ngx_http_upstream does).
- During `ngx_ssl_handshake`, openssl hijacks `rev/wev->handler` with
  its own `ngx_ssl_handshake_handler` — restore `conn_read`/`conn_write`
  in `c->ssl->handler` before resuming normal I/O.
- TLS conns can't `writev` — drain the pkt queue via `nc->send`
  (= `ngx_ssl_send`) one pkt at a time when `c->ssl`.
- Config-time: `ssl on` requires `ssl_trusted_certificate` (engine
  verifies agent cert; VERIFY_PEER + explicit X509_V_OK check +
  optional `ngx_ssl_check_host` via `ssl_server_name` which doubles as
  SNI — IPs send no SNI).
- stacklib `gen_mtls_certs(root)` makes CA + agent + engine certs via
  openssl; `Stack(mtls=True)` wires `ssl on` + engine client cert into
  the group and `--tls-cert/--tls-key/--tls-client-ca` into the stub.
  Knobs: `agent_tls=False` (plaintext agent), `wrong_ca=True`,
  `client_cert=False` — all should yield fail-close 503.
- Re-running `./configure` for `make modules` MUST repeat the original
  args exactly (`--without-http_rewrite_module` etc.) or the .so
  signature mismatches: "module is not binary compatible".
- macOS: overwriting a dlopen'd .so in place invalidates its code
  signature — the process dies with `Killed: 9` ("Code Signature
  Invalid" in the .ips crash report). `rm` the old .so first, then cp.
- If the .so is built missing a source file (e.g. ./configure ran while
  sources were stashed), `load_module` fails on the undefined symbol —
  every stack() test errors "nginx didn't start"; check the error log
  for `dlopen`.
- `ngx_http_optimize_servers` runs AFTER http postconfig —
  `cycle->listening`, `ls->handler`, `ls->servers`, and per-addr
  `conf.default_server`/`conf.ssl`/`conf.quic` do NOT exist at
  postconfiguration. Listener swaps (`ls->handler`) belong in the
  module's `init_module` (ngx_module_t slot), which runs after
  ngx_open_listening_sockets. When sweeping `cycle->listening`, filter
  `ls->handler == ngx_http_init_connection` — stream{} listeners share
  the array with a different `ls->servers` port-struct type.
  Per-address server confs at that point: `addr_conf->default_server`
  plus `virtual_names` (exact hash, `wc_head`/`wc_tail`, regex). Exact
  hash values are plain `cscf`s; WILDCARD hash values are tagged in
  the two low bits (0/1 `cscf`, 2/3 a nested `ngx_hash_wildcard_t`
  whose own `value` is an untagged `cscf` or NULL — see
  `ngx_hash_find_wc_head`). Untag and recurse, or the walk SIGSEGVs
  `nginx -t`, start and the reloading master.
- TLS recv tee seam: `c->recv = ngx_ssl_recv` is only assigned inside
  ngx_ssl_handshake right before `c->ssl->handler(c)` — wrapping at
  ClientHello time gets overwritten. Swap `c->ssl->handler` at the
  client-Finished msg_cb instead.
- QUIC: `ls->handler` (ngx_http_init_connection) dispatches BOTH the
  session conn (c->quic==NULL) and stream conns (c->quic =
  ngx_quic_stream_t*, ->parent = session conn). Stream conns inherit
  `sc->ssl = c->ssl`, so a hello stored via SSL app_data is reachable
  from r->connection on h3 requests.
- On an h3 request stream `rev->eof` means that the request was read to
  its end, not that the client left. A client that gives a request up
  sends RESET_STREAM (`rev->error`) or, after its FIN, only
  STOP_SENDING (`c->write->error`). The verdict wait runs under
  `ngx_http_block_reading`, so neither ends the request before the
  verdict: `ngx_http_xngin_client_gone()` has to see both. A closed QUIC
  connection ends its requests inside nginx (`c->close`, logged as 000).
- NEVER allocate an ex_data index in the module (SSL_get_ex_new_index /
  SSL_CTX_get_ex_new_index): when nginx and the .so link separate copies
  of the TLS lib (e.g. static AWS-LC via --with-ld-opt .a paths on BOTH
  link lines), each copy keeps its own ex-index counter — the .so's
  index 1 collided with ngx_ssl_connection_index == 1, SSL_get_ex_data
  returned the ngx_connection_t as a hello_t, and h->h2fp writes landed
  at c+0x90 == c->quic (SIGSEGV at +0x38 in ngx_http_xngin_h3fp_get).
  SSL_set_app_data/SSL_get_app_data (reserved slot 0, never dynamically
  allocated) is collision-proof AGAINST nginx/AWS-LC — but NOT against a
  second .so in this repo: ngx_http_xngin and the ssl-fingerprint pair
  each claim slot 0 for their hello struct, and co-loaded they
  type-confuse each other's structs → worker SIGSEGV on every request
  (found by the dist pipeline smoke on debian13). Same for
  `SSL_CTX_set_msg_callback` — one cb per ctx, second installer wins,
  and NO `SSL_CTX_get_msg_callback` exists in OpenSSL to chain with.
  Resolution: the families are MUTUALLY EXCLUSIVE — never load_module
  ngx_http_xngin together with either ssl-fingerprint module. The dist
  packages encode this (Conflicts on deb/rpm, !deps on apk) and
  packaging/smoke.sh refuses mixed --so sets; CI smokes each family
  separately. (A magic-tagged list + trampoline registry sharing the
  slots was implemented and reverted — keep it that way; the
  standalone module stays standalone.)
  Reading/set ex_data with an index nginx allocated is still safe (per-
  object storage) — only per-class index ALLOCATION is global state.
- AWS-LC lane: `test/awslc/build.sh` builds nginx+module against latest
  AWS-LC (v5.15.0 resolved) into /tmp/nginx-awslc, floors at v1.58.0
  (v1.56-1.57 defines SSL_CLIENT_HELLO_SUCCESS but lacks
  SSL_client_hello_get0_legacy_version/get1_extensions_present →
  compile break; <1.56 stubs out all TLS fp). QUIC=0 drops v3,
  COVERAGE=1 builds with gcov. Lane is green: full suite passes incl.
  h3fp (q-JA4, quic-tp). It also builds `ssl-fingerprint/` into the
  same tree, for `test_fp_quic_0rtt.py` and `test_compat_nov3.py`: the
  one CI job with that .so and h3. nginx is `--with-compat` here, and
  unless QUIC=0 the script first builds both modules without v3 in the
  same tree (`./configure --builddir=objs/nov3`), for the `nov3` cases
  of those two tests. The job sets `XNGIN_REQUIRE_H3_MODULES=1`: a
  missing .so, http_v3 or aioquic then fails them instead of a skip
  (`h3client.skip_unless`).
- QUIC guard: code that reads `c->quic` or `ls->quic` goes under
  `XNGIN_QUIC` (`ngx_http_xngin_quic.h`) or, in `ssl-fingerprint/`,
  `NGX_SSL_FP_QUIC`, never under plain `NGX_QUIC` or `NGX_HTTP_V3`.
  `--with-compat` gives a module built without v3 the signature of one
  built with it, so an nginx with HTTP/3 loads it; under `NGX_QUIC` such
  a module took an h3 stream conn for an ordinary one and kept session
  data in the stream's pool (use after free on the next request,
  `t13...` JA4).
  The macros also hold in an nginx without HTTP/3: only read fields
  under them, a call to `ngx_quic_*()` or `ngx_http_v3_*()` would be an
  undefined symbol there. Test: `test_compat_nov3.py`.
- h3-fp SETTINGS pairs are `;`-separated (`6:123;1:0|m,s,a,p`), matching
  the Akamai h2 oracle in h2fp.py — a `,` regex in test_h3fp_quic was a
  latent bug (never ran; no QUIC build existed before these lanes).
- Hello field gating scope: capture flags (hello->tlsfp / ->h2fp) must
  come from the SSL_CTX owner (default server of the listen) — the ctx
  that installed the callback — NOT the request's routed/sni-picked
  xscf. Routed-server gating suppressed ja4 on a non-default vhost and
  broke ban-ja4 pushes (agent substitutes `$hello` from the notify).
- h2/h3 fingerprinting lives in module/ngx_http_xngin_h2fp.c: pool-
  cleanup conn ctx, recv tee, h2 frame parser + HPACK-lite (pseudo-
  header order only, no Huffman), QPACK-lite for h3 control-stream
  SETTINGS + first field section. `xngin_h2_inspect` srv flag.
  h2/h3 tests: `test/harness/h2fp.py` oracle + raw-frame client;
  `Stack(quic=True)` adds `listen <port> quic;` (needs ssl=True);
  h3 client = `curl --http3-only` (system curl has ngtcp2/nghttp3),
  aioquic is pip-installed too.
- The live build tree is `/tmp/nginx-src/nginx-1.31.8` (the
  `/tmp/nginx-1.31.8` dir is a stale partial copy — `make modules`
  fails there on missing src files). Use
  `XNGIN_MODULE_SO=/tmp/nginx-src/nginx-1.31.8/objs/ngx_http_xngin_module.so`,
  not the stacklib default.
- Stack.wait_ready probes `location = /__xngin_probe__` (a `return 204`
  with no xngin_enable) — NEVER `location /`: probing the xngin path
  dispatches a real NOTIFY to whichever agent conn finished its hello
  first, which raced backup picks (backup agent got a notify+verdict,
  test_backup_failover flaked in CI). notify counts in tests are now
  exact — none include a probe request.
- `test/bench/bench_ja4.py` measures `xngin_tls_inspect` (JA4) cost per
  handshake: off/on ports, interleaved blocks, wall median + worker
  CPU/conn via /proc/<wpid>/stat (needs Linux). Result: ~+20µs CPU/conn
  on both OpenSSL 3.5.9 and AWS-LC 5.15.0 (≈1-2% of the ~1ms handshake).
  EVP_MD_CTX reuse in tls.c's sha256_hex12 (same pattern as ja4h.c)
  removed ~80µs/conn of OpenSSL-3 provider-fetch+ctx-alloc that
  EVP_Digest(EVP_sha256()) paid per call — AWS-LC never had that cost
  (no provider model), which is why JA4 first appeared cheaper there.
  Remote bench host: ssh into a private Alpine box (no sudo —
  ~/awslc-tools venv has cmake/ninja, ~/go-sdk, ~/bashpkg/bin/bash,
  lanes at ~/xngin-build-ossl and ~/xngin-build-awslc).
- `test/bench/bench_fp_compare.py` benches our JA4 vs
  phuslu/nginx-ssl-fingerprint (nginx+openssl source patches) on
  identical nginx-1.31.9 + openssl-3.6.2 (in-tree build, both lanes
  same version; remote lanes under ~/xngin-build-phuslu/install-*).
  Their ja_data serialize runs UNCONDITIONALLY in nginx's
  client_hello cb (~+5µs/conn even with `ja3 off; ja4 off` — flags
  only gate lazy ngx_ssl_ja4 at $http_ssl_ja4 access, ~<10µs).
  Ours now lazy too: cb keeps only ch_raw capture (~5µs); JA4 is
  eager ONLY when a hello-time deny can fire (tls_deny, or reachable
  groups while ja4 bans are on; want=XNAP_JA4_JA4 only), else
  ja4_ensure(c,h,want) byte-parses once (state stashed on
  hello->ja4_parse) and emits ja4/ja4one independently on first
  read — notify/res paths pass JA4|JA4ONE, $xngin_ja4 passes JA4
  only. ja4l stays at client-Finished (deferring changes what
  TCP_INFO measures). Stress bench
  (48thr 20s, worker saturated ~1030c/s): phuslu ≈ +0-0.5%,
  xngin ≈ -1.2%/+12µs (hello+ch_raw+ja4l+ja4 scope vs their one
  var). Post-lazy: byte-identical JA4 strings;
  byte-identical JA4 strings. Lazy-alloc trap: h lives on the
  SESSION ssl's app_data — an h3 stream conn's pool dies with the
  stream, so ensure() resolves c->quic->parent for allocs (same
  walk as h3fp_get). Note: musl lacks linux/mman.h — ~/linuxhdr +
  ~/gccwrap/gcc (ABSOLUTE /usr/bin/gcc, never bare `gcc`: wrapper
  on PATH would self-recurse) inject -I for in-tree openssl builds.
- `ssl-fingerprint/` — standalone, patch-free .so pair using xngin's
  canonical fingerprint rendering rather than phuslu's h2 dialect.
  HTTP: `xngin_tls_inspect`/`xngin_h2_inspect` (both default on,
  independent) and `xngin_tcp_inspect` (default off); vars
  `$xngin_{ja4,ja4one,ja4l,h2fp,h3fp,ja4h,ja4h_raw,ja4t,quic_tps,quic_gir,fp_skipped}`.
  Legacy aliases `$http_ssl_{ja4,greased}` and `$http2_fingerprint`
  remain behind the loc-level `ja4` directive. Stream preread stays
  TLS-only (`ja4`, `$stream_ssl_{ja4,greased}`; `#if (NGX_STREAM_SSL)`).
  Core (`ngx_ssl_fingerprint.c`): msg_cb captures first raw CH into
  c->pool via SSL app_data slot 0; lazy JA4 parse+SHA256 (EVP_MD_CTX
  reuse) on first var read. It also parses QUIC TPs, computes JA4L at
  client Finished, and reports fp-skipped bits. Pool rule: the hello
  struct lives as long as the QUIC session, so anything stored on it
  comes from the session conn's pool (`c->quic->parent`), never from the
  h3 stream conn a variable getter is called with. A 0-RTT request
  shows a breach: it runs before the client's Finished, so its getter is
  the first to parse the QUIC TPs. `ngx_ssl_fp_h2.c` is a
  near-port of `module/ngx_http_xngin_h2fp.c` (listener wrappers,
  h2c/h3 tees, canonical emit, saved-SYN JA4T hooks); h3/QUIC requires
  an nginx with v3. JA4H handles both nginx >=1.23 linked-list cookies
  and <1.23 array cookies. Build: repeat vanilla ./configure args
  exactly + `--add-dynamic-module=<repo>/ssl-fingerprint`; stream .so
  needs `--with-stream --with-stream_ssl_module`. `make modules` after
  re-configure descends into in-tree openssl because
  .openssl/include/openssl/ssl.h depends on objs/Makefile —
  `find ../openssl-*/.openssl -exec touch {} +` skips the rebuild
  (musl's missing linux/mman.h workaround then isn't even needed).
  Cross-.so trap: shared ngx_ssl_fingerprint.o calls
  ngx_ssl_fp_h2_hook which lives only in the http .so — declare it
  `extern ... __attribute__((weak))` so the stream .so resolves NULL.
  The msg callback has TLS-only, TLS+h2, and h2-only variants chosen
  per setter so `xngin_tls_inspect off` does not capture JA4 while
  h2-only TLS still gets its Finished hook/deferral, and a stream ctx
  can NEVER install the h2 tee even if -Wl,-E interposition binds the
  weak ref to the http .so's def when both are loaded.
  Test: `test/cases/test_fp_quic_0rtt.py` (0-RTT over aioquic) loads
  only the standalone http .so, from next to `XNGIN_MODULE_SO`;
  without it, http_v3 or aioquic it skips (`-rs` shows why), and its
  0-RTT cases skip on nginx's OpenSSL compat layer for QUIC, which has
  no early data (`stacklib.QUIC_COMPAT`).
- `test/bench/fp_parity.py` — legacy-output spot check vs phuslu lanes
  only, NOT a canonical h2 contract (standalone now deliberately emits
  xngin h2 edge-case rendering: bare `GREASE`, priorities, broader
  pseudo-header order). Common vectors still match, incl. h2fp
  `3:100;4:65536;2:0|1048510465|0|m,s,a,p`. GREASE probe
  (`grease_tls12.py`) is a ~370-line pure-Python TLS 1.2 client
  (RSA kx + inline AES-128-CBC) that GENERATES a CH leading with
  GREASE 0x0a0a cipher + 0x1a1a group — wire-level CH injection can
  never work (modified hello desyncs the TLS1.3 transcript →
  bad_record_mac), and Go/pyssl refuse to emit arbitrary codepoints.
- Standalone-vs-phuslu stress (48thr 15s x2 runs, ~1020 c/s
  saturated; historical JA4-only measurement): phuslu on-off +15/+26us
  cpu/conn (-16/-26 c/s), standalone +3/+17us (-3/-19 c/s), vanilla
  baseline ±7us. `bench_fp_compare.py` now disables both standalone
  inspections on its off port because `ja4 off` only gates legacy
  aliases, not xngin capture.
- A stalled agent reader still absorbs ~290KB on Linux before the
  engine sees EAGAIN (asyncio's 64KB userspace drain + peer rcvbuf +
  the SENDER's unix-socket sk_sndbuf ~220KB — Linux AF_UNIX has a real
  send buffer, macOS ~70KB slack). Buffer-fill tests must pump >>300KB;
  nginx has no SO_SNDBUF knob for outbound agent conns.
- stub_agent serializes `handle()` per conn: a `delay_ms` verdict
  blocks every stream queued behind it on that conn — later verdicts
  land in notify order, not delay order. Use this to order same-key
  cache stores deterministically (e.g. deny with a longer delay
  replaces an allow sent earlier).
- The verdict cache rbtree keys on crc32 only — equal-hash nodes need
  a byte-compare walk of BOTH subtrees (rotations park them either
  side). `zlib.crc32 == ngx_crc32_long`, so test key pairs can be
  precomputed in Python (e.g. k29685295/k32060020 → 0x3973d855).
- FIPS crypto stack per side: engine → OpenSSL FIPS provider;
  Go SDK → stdlib `crypto/tls` with `GOFIPS140=v1.0.0` (Go 1.24+) or
  `GOEXPERIMENT=boringcrypto`; Rust SDK → rustls + aws-lc-rs
  (FIPS 140-3 validated); Python harness → `ssl` on FIPS OpenSSL.
- `r->reading_body` is only set for UNBUFFERED body reads
  (`request_body_no_buffering`) and v2/v3 — a buffered read-in-flight
  does NOT set it. To force "answer then close" on a pending buffered
  read, set `r->keepalive = 0; r->lingering_close = 1;` directly
  (ngx_http_finalize_connection derives the same pair from
  reading_body).
- Borrowed (zero-copy) pkts, `cap == 0`, reference the request's memory.
  `conn_queue_ref` links each on `ctx->borrowed` (through the pkts:
  `bnext`/`bprev`); `pkt_ref_done` unlinks it when it is sent (`pkt_put`)
  and in `conn_close`, which frees the queue without `pkt_put`: a new
  path that frees a queued pkt must call it too. The ctx passed is one
  with a cleanup: response code passes `rctx->parent`, a response ctx
  has none. `ctx_abort` (cleanup, pool still valid) ends with
  `ctx_materialize`, after its ABORTs (they can close a conn, which frees
  its pkts). It walks that list only, never a conn's out queue or the
  groups: a stalled agent's queue grows with every request, and after a
  `master_process off` reload `ngx_cycle` has the new config's groups,
  not the conns in use. The list spans conns (a retry). The copy is made
  in place, from `pos`: the pkt keeps its place, `charge` and `cont` (a
  part-sent pkt is still mid-frame), `heap` marks `frame` as malloced.
  A failed copy leaves the pkt queued but empty and marks the conn with
  `conn_reset`: the frame's header, maybe sent, promised the bytes, so
  the agent would read the next frames as body, and an empty last pkt
  loops the plaintext flush. So until the close `conn_write` writes
  nothing and `ngx_http_xngin_conn_up` is false: `conn_usable` refuses
  the conn, `group_ready` does not count it (else a request fails by
  policy instead of being held for a conn still connecting), nor does
  `resp_negotiated` (else a response passes uninspected). The close
  waits for the posted event: the caller may be inside the conn's own
  frame parser or a request filter, and `conn_close` fails the other
  streams synchronously.
- macOS loopback TCP input delivery is kernel-coalesced under moderate
  concurrent load: one-way send->recv latency inflates ~15us -> ~370us
  even between two bare Python processes. Every XNAP round-trip pays it
  twice, so `*-tcp` bench lanes cap ~27-38k rps vs ~46k UDS regardless
  of agent (stub and mini_waf direct-drive to the same ~60-75k
  ceiling; high in-flight escapes the coalescing entirely ~200k+).
  Not fixable in userspace: nodelay, keepalive counts, max_streams and
  runtime flavor all measured flat. Diagnose transport-vs-agent gaps
  with `cargo test --test direct_bench -- --ignored` (XNAP_ADDR/CONNS/
  INFLIGHT env) bypassing nginx; XNAP_BODY=N sends POST NOTIFYs with
  HAS_BODY, then the N-byte body in BODY frames split at the
  negotiated max-frame-size (last one BODY|LAST), the only bench that
  drives the body-carrying (sink offer) path.
- QUIC + `worker_processes >1` on loopback is flaky: datagrams landing
  on the wrong worker are forwarded via socketpairs with ms-level
  stalls and occasional client-visible timeouts (~40% of aioquic conns
  timed out at 4 workers; 1 worker is clean). bench_fp.py therefore
  uses a single worker.
- aioquic handshakes swing ±0.5ms+ run to run (pure-Python crypto):
  never run all "off" samples then all "on" — a sequential ordering
  once produced a phantom "+1ms h3 handshake cost". bench_fp.py
  interleaves off/on and reports an `h3-aa` (off vs off) noise floor.
  For sub-µs questions, time inside nginx with temporary
  `clock_gettime` + `ngx_log_error(WARN)` instead (servername hook
  measured 4µs TCP / 6µs QUIC).
- Each h3 request is a fresh QUIC *stream conn* through `ls->handler`;
  the h3 tee skips streams the session agg can't learn from
  (uni after `seen_settings`, bidi after `seen_headers`) and every
  stream restores `c->recv` on `XFPS_DONE`/`XFPS_BAD` — keep both or
  warm h3 requests regain a per-request buffer + tee.
- JA4 conformance is tracked against FoxIO technical_details/JA4.md
  plus the FoxIO python/rust references + Wireshark (the spec text is
  ambiguous on several edges):
  version = supported_versions > CH legacy_version (record version is
  NOT part of the fingerprint — OpenSSL's msg-cb `version` arg and
  `SSL_client_hello_get0_legacy_version` disagree for TLS≤1.2);
  'd' on mere SNI-ext presence; JA4_c is `000000000000` when the
  sorted ext list (SNI/ALPN excluded) is empty — sig_algs only join
  via `_` when present; JA4_r drops the `_sigalgs` section entirely
  when no sig-algs exist; ALPN takes the FIRST value verbatim — empty
  → `00`, GREASE → hex (`1a`), never skips to the next value.
  Engine JA4 byte-parses `hello->ch_raw` (the OpenSSL API drops
  unknown exts like ECH/ALPS → wrong counts); engine tls.c,
  test/harness/ja4.py oracle, and Go ComputeJA4 must stay in
  lockstep. JA4H header-name case and Accept-Language digits remain
  an open conformance question (AGENTS-md history vs audit-FoxIO
  references disagree) — currently lowercase/digit-bearing as
  shipped.
- `ngx_del_timer` is unconditional — it rbtree-deletes whether or not
  the event was ever armed. Guard it on `ev->timer_set`, NEVER
  `!ev->timedout`: `timedout` latches 1 after the first expiry and stays
  0 before the first `ngx_add_timer`, so `!timedout` is true exactly in
  the "never armed" window where del_timer null-derefs in
  `ngx_rbtree_min`. conn_close once crashed the worker on the first
  agent-conn failure of a worker's lifetime (mTLS wrong-CA loop);
  symptom was a client-side ECONNRESET racing the worker respawn, and
  `test_mtls_*` error logs show "exited on signal" when it regresses.
- `ngx_queue_insert_after(h, x)` is an alias for insert_head and its
  macro body references `h` THREE times while mutating it — never pass
  a mutable expression like `ngx_queue_prev(q)` as `h`: step 2 writes
  `q->prev = x`, then step 3 reads the NEW `q->prev` so `x->prev = x`
  (self-link) and step 4 writes `x->next = x`. Node detaches as a
  self-loop, later node_free double-rbtree_deletes → SIGSEGV at 0x8
  in `ngx_rbtree_min` (left==NULL after the first delete zeroed links).
  To insert before q use `ngx_queue_insert_before(q, x)` (= insert_tail;
  reads `(h)->prev` only before writing it) or a temp for `h`.
- The ban/cache rbtrees key on crc32 but order equal-hash nodes by
  (key, group) in the insert comparator — with a tiebreak the order is
  total and find is a directed descent; WITHOUT a tiebreak rotations
  park equal-hash nodes on either side and you must subtree-walk.
- CI's stock-OpenSSL integration jobs (integration, forks, ASan)
  build nginx without `--with-http_v3_module`; the coverage job adds
  it when the runner's OpenSSL is 3.5.1+, integration-awslc always
  has it. Any static
  function whose call sites are all under `XNGIN_QUIC` or
  `NGX_SSL_FP_QUIC` MUST have its decl + definition guarded by the same
  macro — unused-function trips -Werror on a build with neither v3 nor
  `--with-compat` (this broke CI on the h2fp PR). fp tests gate
  on `stacklib.HAVE_H2` / `HAVE_H3` / `HAVE_CURL_H3` (nginx -V +
  curl --version detection at harness import); tests that need
  `*_cache` gate on `stacklib.HAVE_CACHE` (`--without-http-cache`);
  Angie API tests on `HAVE_API`/`HAVE_PROMETHEUS` (the latter needs PCRE).
  CONNECT tests gate on `HAVE_TUNNEL` (`tunnel_pass`; not in
  freenginx); `HAVE_EARLY_HINTS`/`HAVE_PROXY_TRAILERS` likewise skip
  on freenginx.
- JA4+ suite (ja4one / ja4h / ja4t / ja4l) ports FoxIO semantics —
  FoxIO's reference implementations are FoxIO-License-1.1 (source-
  available, not OSS), so the C here was reimplemented from the spec
  behaviors, not lifted:
  - JA4one drops psk (0x0029 — OpenSSL's `TLSEXT_TYPE_psk`, not
    `TLSEXT_TYPE_pre_shared_key`) and padding (0x0015) from BOTH the
    count and hash; its _c section excludes sig_algs entirely
    (unlike JA4_c's `exts_sigalgs` input).
  - JA4H names hash must be LOWERCASE: `h[i].key` on h1 is wire case —
    use `h[i].lowcase_key` (NULL on h2 → fall back to key, which h2
    already sends lowercase). `r->headers_in` has no `accept_language`
    slot unless built with NGX_HTTP_HEADERS (`--with-compat`) — find
    it by name in the walk.
  - `ngx_snprintf` has no `%s`-with-precision gotcha resolved by
    emitting fixed 12-byte pieces with `ngx_cpymem` — and `a[12]`-style
    scratch buffers need EXACT write accounting: a "0000\0" memcpy of
    5 bytes into a[8..11] once stack-smashed the worker (signal 5,
    only when Accept-Language was present — the is_cr strncasecmp bug
    had masked it).
  - JA4T needs `TCP_SAVE_SYN` on the LISTEN socket (capture is
    listener-scoped: one server's `xngin_tcp_inspect` captures every
    server sharing the address) + `TCP_SAVED_SYN` per accepted conn in
    the ls->handler wrap (h2fp.c; self-defined sockopt values 27/28,
    gated `#if (NGX_LINUX)` — `ls->protocol != 0` rejects MPTCP on
    nginx >= 1.29.7). Parser (ja4t.c) is pure bytes, always compiled.
    EOL kind 0 and post-EOL kinds LIST but MSS/wscale only count
    pre-EOL; absent sections render "00".
  - `r->http_major`/`http_minor` are unset (0/0) on h2/h3 requests —
    fingerprint version digits come from `r->http_version`; tests
    infer the version for "0.0" notifies from h2-fp/h3-fp presence.
  - JA4L (tls.c `ngx_http_xngin_ja4l`, at client Finished) emits
    `<rtt_us/2>_<ttl>`: rtt from `TCP_INFO.tcpi_rtt` on Linux, else
    CH→client-Finished (msg_cb timestamps, `ngx_gettimeofday` for real
    µs — `ngx_time_t` has no `usec` field). The TTL comes only from the
    saved SYN (`xngin_tcp_inspect`): getsockopt `IP_TTL` on the
    accepted socket returns OUR outbound TTL. So `xngin_tls_inspect`
    alone gives `<us>_00`, both give `<us>_<ttl>`, and
    `xngin_tcp_inspect` alone gives no `$xngin_ja4l` (not found: no
    hello). Tested in `test_ja4l_var.py`.
- `ngx_http_top_request_body_filter` runs AFTER the length/chunked
  decoders and BEFORE save_filter — the `in` chain carries decoded
  body bytes (h1 chunked framing is already stripped; h2/h3 deliver
  decoded DATA). Chaining at `top` is the right seam for body
  inspection. A filter error >= NGX_HTTP_SPECIAL_RESPONSE (e.g. 413)
  aborts the body read like client_max_body_size does — tear the ctx
  down yourself first (del_timer guarded on timer_set, ABORT +
  stream_del, release ctx->counted, state=DONE, lingering_close=1).
- `request_body_in_single_buf` is only meaningful for declared-length
  non-chunked bodies that fit client_body_buffer_size — never set it
  for chunked/undeclared reads or over-cap bodies; the flag switches
  the streaming filter to zero-copy borrows of buffers that get
  recycled mid-upload there.
- The step timer never retries while the body still streams to the
  agent (`ngx_http_xngin_timeout` returns early on `body_stream` or
  `stream_failed`), and fails a request then only while a committed
  replacement is due (`repl_wait`: the slot goes, the 503 answers
  once the upload is in; `retried` was set at the verdict): a
  blocking step's stream lost before its body's LAST (conn close or
  agent ABORT) is resolved by body_post via the fail policy (a
  committed replacement gets its 503 there, fail_policy overrides
  open; an async step just ends). After a pass-mode LAST|TRUNCATED the upload
  goes on with body_stream clear, and a loss or the timer still
  retries. A truncated retry once landed a bare deny under fail open
  in terminal() as NGX_DECLINED, re-running the phases until the stack
  overflowed: body_post's fail-policy pass now clears terminal/own_resp,
  and terminal() answers 500 + alert for NGX_DECLINED.
- Tests: `http.client` `request(..., encode_chunked=True)` sends a
  real h1 chunked POST; hyper-h2 is pip-installed for h2c clients;
  `go_agent=[bin, "--listen", "{listen}"]` slots a foreign agent
  binary into a stack() lane (mini_waf fixture builds via
  `cargo build --release --example mini_waf`). The mini_waf,
  leak_watch and crs_waf fixtures look for the binary under `agents/rust/target`
  whatever `CARGO_TARGET_DIR` says (sink_gate's honours it): with it
  set they skip, fail or run a stale binary, so unset it for pytest.
- Held responses (`xngin_response on`) reach the agent per nginx body
  buffer: the event pipe keeps a part-filled buffer until it fills or
  the upstream body ends, so an early (sink) deny is early per buffer,
  not per byte. A test of an early held deny must put the marker in
  buffers the upstream's first part fills (test_sdk_sink sends 64 KB).
- `xngin_body_uninspectable deny|pass` (default deny): over-cap bodies
  → 413 (up front when declared, mid-read for chunked/undeclared);
  pass streams a body_max prefix + LAST|TRUNCATED. Agents with body
  rules must treat `body-truncated`/TRUNCATED as deny — engine-local
  refusals set `own_resp` so xngin_response doesn't re-inspect them.
- `xngin_head_uninspectable` deny answers 494, not 431: 431 is past
  `NGX_HTTP_LAST_4XX` (430), so nginx sends it without a reason
  phrase or page. 494 goes out as nginx's own "400 Request Header Or
  Cookie Too Large", but `error_page` matches the INTERNAL status:
  `error_page 494` catches it, `error_page 400` does not (same as
  nginx's native header limit). Tests assert the 400 status line.
- stacklib `Stack(root, agents_rules, ...)` takes a list of RULE DICTS —
  a malformed spec (e.g. a tuple) lands in rules.json and the stub's
  `run()` crashes on `rules.get` right after `conns += 1`: stats then
  show conns climbing (engine reconnects on the handshake deadline)
  with `engine_hello`/`notifies` stuck at None/0 — looks exactly like
  an engine-side handshake bug but isn't.
- Version-gated nginx APIs in use: `ngx_http_validate_host` gained a
  4th (port) arg in 1.29.4; `clcf->predicate_locations` is >=1.31.5;
  `headers_out.proxy_authenticate` and `ls->protocol` >=1.29.7;
  `headers_in.count` >=1.29.8. All sites are `nginx_version >=`
  `#if`d — keep the pattern when adding more.
- `ngx_http_headers_in[]` is `extern` (ngx_http_request.h) in nginx,
  Angie and freenginx — iterate it for headers_in slots, never keep a
  hand copy. Entries with `offset == 0` (Proxy-Connection on nginx
  1.31 and Angie) have no slot: offset 0 is `headers_in.headers`, the
  `ngx_list_t` itself, and writing it as `ngx_table_elt_t *` corrupts
  the list (ASan SEGV in hdr_set). Never call `hh->handler` from
  verdict context: unique/host/proxy_connection finalize the request
  with 400.
- `NGX_SSL` vs `NGX_HTTP_SSL`: stream/mail-SSL-only builds have
  OpenSSL + ngx_ssl_t but no `ngx_http_ssl_module` symbol — gating
  http-side SSL code on `NGX_SSL` compiles but dlopen-fails on the
  missing ctx_index. Everything touching http ssl confs/ctx_index uses
  `NGX_HTTP_SSL`; pure OpenSSL code (h2fp ssl_wrap, ja4h EVP) uses
  `NGX_SSL`.
- h2 PRIORITY self-dependency (sid==dep) is a protocol error on
  nginx <=1.30.x (conn killed before HEADERS) but ignored entirely on
  >=1.31 (dep tree removed) — tests exercising PRIORITY must use
  sid != dep to be version-portable.
- `ngx_ssl_cleanup_ctx` is the pool-cleanup for an `ngx_ssl_t` created
  by `ngx_ssl_create` — without it each reload leaks the group's
  OpenSSL heap ctx.
- QUIC + vanilla OpenSSL <3.5.1, or any version in nginx <1.29.1 and
  freenginx (`NGX_QUIC_OPENSSL_COMPAT`, defined in `ngx_event_quic.h` —
  include it through the header that defines the QUIC guard macro, or it
  is invisible; in freenginx and nginx <1.29.0 configure defines it,
  only with v3, so a no-v3 module has none of the handling below there;
  no CI job runs HTTP/3 on this layer): nginx installs
  `ngx_quic_compat_message_callback` per-SSL
  (`ngx_event_quic_openssl_compat.c`), which SHADOWS our
  ctx-level `SSL_CTX_set_msg_callback` — and OpenSSL has no msg-cb
  getter to chain it. ch_raw/JA4/JA4L are unrecoverable there → the
  hello marks `fp_skip` (emitted as the `fp-skipped` NOTIFY field);
  `quic-tp`/`quic-tps` ARE still reachable via
  `SSL_client_hello_get0_ext(s, 0x39, ...)` inside the hello cb.
  That pointer is OpenSSL memory, valid only inside the cb: `quic_tp`
  is a copy there, but points into `ch_raw` on the normal path. The
  capture runs only under `tlsfp` (nothing else reads it), and
  `quic_tps` renders into a fixed 512-byte buffer: the list grows
  up to 3.5 bytes per input byte (`GREASE,` from a 2-byte
  zero-length param), and slim NOTIFYs keep it.
- A 0-RTT request runs before the client's Finished. Over QUIC
  `c->ssl->handshaked` is still 0 then (over TCP nginx sets it once early
  data is accepted): test `c->ssl`, the version, SNI and ALPN are
  negotiated. What the Finished hook makes is missing: `ja4l` for that
  request, the h2 tee for the whole connection. `fp-skipped` derives both
  from the empty value when it is read, no bit is set for them. Tests:
  `test_0rtt_notify.py`, `test_fp_0rtt_skipped.py` (early data over TCP
  from `openssl s_client`; Python's `ssl` cannot send any).
- TLS msg cb is detached per-conn at client Finished
  (`SSL_set_msg_callback(ssl, NULL)`) — the ctx cb stays installed for
  future conns; only the per-SSL copy drops, so post-handshake records
  (NST, KeyUpdate) stop dispatching for that conn's lifetime.
- `ngx_http_test_content_type` hashes `r->headers_out.content_type_len`
  bytes, not the media type. Only `ngx_http_upstream_copy_content_type`
  shortens that length, and only at `;` + spaces + `charset=` (TAB not
  skipped). The cut lands on the `;`, so whitespace before it stays in
  the hashed bytes (`text/html ; charset=x` hashes `text/html `). Any
  other parameter, or a `default_type`/`types` value with parameters,
  keeps the full length, and a module that leaves `content_type_len` 0
  never matches. Every agent `content-type` (deny, `res-hdr-set`)
  goes through `ngx_http_xngin_set_content_type` (resp.c), which cuts
  like the upstream copy: a full-length `text/html; charset=utf-8`
  deny was never gzipped. The function caches `content_type_lowcase`/
  `content_type_hash` for that length in `r->headers_out`; charset,
  addition, gzip, ssi, sub and xslt read the cache later in the filter
  chain (autoindex, range, stub_status, image_filter, xslt reset it), so
  code here must never write the cache with a different length. xngin
  itself uses neither: `$xngin_response_media_type` and the hold's
  SSE/gRPC skip cut the media type out of the value
  (`ngx_http_xngin_media_type`, resp.c). The variable lowercases into a
  copy: the header's own bytes go to the client as they are.
- `xngin_response_group` lines exist twice. `lcf->resp_conf` has them
  raw: an inheriting level shares its parent's array and resolves it
  again with its own defaults, so nothing may write to a raw line after
  the parser. `lcf->resp_lines` has the lines in effect, with group,
  mode, timeout and fail policy filled in. A response stream reads those
  through `rctx->line`, never `lcf->timeout`, `lcf->fail` or
  `lcf->response`: an async line can sit under `xngin_response on`, and
  after a hop `r->loc_conf` is another location's. Merge traps:
  `resp_conf` NULL inherits, an empty array is `xngin_response_group
  "";`; `off` over inherited lines only sets `resp_cancelled`, as a
  deeper `on` must find them again; a line without `mode=` under `off`
  still has its group looked up, which may be the only resolver call
  that group gets; `http` is only ever a merge parent, so a check that
  has to see it belongs in the directive handler. `resp_may_hold` counts
  blocking lines that lack `xngin_enable` or `xngin_group` too: the
  header filter plants a ctx there, or header ops an earlier hop
  persisted are lost.
- That a blocking line and a line of another group never take one
  response together is refused at load (`check_resp_lines`) and not
  tested at run time: `resp_select` relies on it. The two and
  `resp_line_dead` (the `never matches`/`never holds` warnings) state one
  set of rules: change them together.
- `ctx->resp_ctx` is the response ctx of a hold, never of a tap. Taps are
  on `ctx->taps`, one per group in line order, each with its own line,
  conn, `streams[]` entry, timer and `tap_pkt`. A tap leaves the list at
  every end (`tap_finish`), so an empty list does not mean that the
  response had none: that is `tap_opened`, and the outcomes for
  `$xngin_tap` are outside the taps (`tap_first`, `tap_more`; a tap
  writes through `tap_out`). A tap that left keeps its `tap_next`: a loop
  reads the next one first and skips a tap that is not SENT or has no
  conn (a worker exit detaches it). A group's conns serve no other group,
  so two taps of one response never share a conn: closing one ends no
  other tap of the list. `resp_abort`, where an ABORT that cannot be sent
  does close the conn at once, pops from the head and does not depend on
  it.
- `ctx->run` against `ctx->steps`: `run` holds the steps of this
  request, and everything that walks the chain or asks "the only step?",
  "the last one?" reads it. It is `lcf->steps` itself where no line has
  `if=` or `break` (`lcf->steps_select` unset), else copies of the lines
  that match (`ngx_http_xngin_step_select`, once per ctx). NULL: the ctx
  has no chain and `cur_step` must not be reached, because no line
  matches (or their list got no memory), or the ctx was made for a ban,
  a tap, a hop `xngin_internal off` skips, the header filter or a
  response stream. So never read it as "no line matched". `ctx->steps`
  only tells that the request left the location (`ctx_moved`): compare
  it, never walk it. By the configured lines on purpose: the
  verdict cache (`lcf->steps->nelts == 1`), the bans (`lcf->groups`),
  `group->blocking` and the implicit response group (`lcf->group`). A
  level without lines of its own shares its parent's array: a flag per
  location goes into the lcf, not into the steps.
- A condition is evaluated ahead of other readers of the same variables:
  nginx caches what it evaluates and a regex `map` overwrites `$1`. Save
  the variables once per request or response and restore them after every
  evaluation (`ngx_http_xngin_cond_eval`), also between two lines. A
  test `map` over the response needs `volatile`, or one early read pins
  the value it had before the response.
- "Was a variable referenced in config?" → `cmcf->variables` (indexed
  vars — every `ngx_http_get_variable_index` caller lands there, incl.
  `ngx_http_compile_complex_value` inside `xngin_var`), NOT
  `cmcf->variables_keys` (all DEFINED vars). Used at postconfig to
  gate the ~7 `gettimeofday`s/req on `$xngin_*_us` presence
  (`mmcf->timing`) and JA4 compute on `$xngin_ja4{,one}` (`ja4_var`).
- JA4 consumer gate (tls.c): JA4 is computed only when
  `tctx->tls || ts->deny || ts->groups || mmcf->ja4_var` — the deny
  term keeps fail-closed intact (`denied` treats absent JA4 as deny
  only when static rules exist). Groups term covers ban-ja4 pushes
  (agent sends just the ja4 string; hello must have computed it).
  With `xngin_ja4_bans off`, `tls_server_add` collects no groups
  (`ts->groups` NULL): the term drops out of both eager gates and
  `denied` skips the ban check — decided at config time, no
  per-handshake mode test. `test_ja4_hello_gate` sees it through the
  debug line "ja4 computed at hello time" (`--with-debug` builds).
- Ban stores (ban.c): `xngin_ip_bans`, `xngin_ja4_bans` and the
  `xngin_ban_zone` alias all declare zones with ONE shm tag
  (`&ngx_http_xngin_ban_zone_set`): a name in both kinds is one zone
  and one pool, nginx refuses it at another size, and a zone the alias
  declared is reused when a reload switches to the new directives.
  Eviction is per kind, so a reused zone can hold live entries of a
  kind the new config keeps elsewhere: `ngx_http_xngin_ban_reclaim`
  (init_module) frees them, and add/check expire BOTH stores of a zone
  under its lock. ip keys are the binary address (v4-mapped folds to
  4 bytes; rbtree key = the IPv4 address itself, else crc32), parsed
  with nginx's `ngx_inet_addr`/`ngx_inet6_addr` (owner choice: one
  style with nginx). Both are lenient: `1..2.3` reads as 1.0.2.3,
  `01.2.3.4` as 1.2.3.4, a lone leading `:` in IPv6 is skipped; and
  255.255.255.255 is their error value `INADDR_NONE`, so that address
  (`::ffff:` form too) is not an address. Agents send well-formed text.
- Agent-pushed peer marks (`peer-down`/`peer-up`, `upstream_control`;
 module/ngx_http_xngin_peer.c): marks live in the `xngin_peer_marks`
 shm zone, an expiry-sorted `ngx_queue` of slab records (cap 1024),
 and the flag itself on the upstream's `ngx_http_upstream_rr_peer_t`
 (`down`), which needs the upstream `zone` (peers shared across
 workers; config check refuses a zoneless or non-explicit upstream;
 stubs compile when `NGX_HTTP_UPSTREAM_ZONE` is undefined). Lock
 order is store mutex, then `ngx_http_upstream_rr_peers_wlock` per
 list (primary and `peers->next` backup each have their own). The
 zone is `noreuse` like nginx's upstream zones, so a reload starts an
 empty store paired with fresh peers (marks are cleared, verified on
 nginx, Angie and freenginx); workers still draining keep the old
 store. A peer `down` in the config is never marked (drop), and
 `peer-up` without a mark is a silent no-op. A server has two
 spellings (`peer->server` text, `peer->name` address): each takes its
 own mark, the already-down check skips peers a mark covers,
 `peer-up` lifts every mark sharing a peer with its name, and a lift
 or expiry re-applies the remaining marks. `ttl 0` runs the checks
 before storing nothing. `service=` upstreams are refused (their
 `peer->server` is the SRV target; field exists for XNGIN_NGX_API >=
 1027003, not in freenginx). A re-mark re-sets the
 flag (a `resolve` re-created server loses it). Sweep is a 1 s
 cancelable static timer armed in init_process and after a
 `peer-down`, resolving the upstream through the CURRENT `ngx_cycle`.
 Upstream zones need >= 8 pages: 128k on macOS (16k pages), tests
 use that; `HAVE_UPSTREAM_ZONE` gates them and the multi-worker test
 is Linux-only (no reuseport on macOS).
- Posted-events for agent conns use a module-owned `ngx_event_t`
  embedded in the conn struct (`post_ev`) — NEVER post `pc.connection
  ->write`: the posted queue calls `ev->handler` after the nginx
  connection is freed on close (UAF). `conn_close` must
  `ngx_delete_posted_event` if `post_ev.posted`.
- The `ngx_xnap_wbuf_*` writers (inline, module.h) check for room once
  per entry, for its longest varints: name + value + `XNAP_KV_OVERHEAD`
  (21). A size computed for `ngx_xnap_wbuf_init_fixed` has to leave that
  for every entry (notify_bound adds 24): a miss is no error, the encode
  silently takes the slower pool path.
- `ngx_queue` expiry sweeps: the verdict-cache queue is recency-
  ordered (LRU), not expiry-ordered — tail-only early-stop strands
  expired nodes behind a live tail. Every 64th expire call walks the
  whole queue (`sweep_ctr`); save `ngx_queue_next` BEFORE freeing.
- Tapping at the upstream input (event pipe) rests on nginx facts:
  `u->pipe->input_filter` is final only after `u->input_filter_init`
  runs (proxy installs its chunked filter there), so a wrap set from the
  header filter is overwritten: wrap the init.
  `ngx_http_filter_finalize_request()` (image_filter, xslt) zeroes every
  other module's `r->ctx` slot mid-body, so state the pipe hook needs
  must not be reachable only through `r->ctx` (hence the pool-cleanup
  lookup). The singlepart range filter sets `last_buf` at the end of
  the client's window and drops later bufs: `last_buf` is not the
  upstream end. Without sendfile (TLS without kTLS, `sendfile off`) the
  copy filter holds `last_buf` until the client drained the temp file,
  so the end comes from the pipe: `upstream_done`, `p->length` 0
  after the input filter (the pipe sets `upstream_done` from it after
  its read loop; fastcgi keeps `p->length` >= 1 until END_REQUEST), or
  for a close-delimited body `upstream_eof` without `upstream_error` at
  `p->length` -1 (nginx's own test for a complete fetch; the pipe
  passes the last part-filled buffer to the input filter after the
  close, and an input filter's `NGX_ERROR` there aborts the fetch
  without setting `upstream_error`). On
  a client abort the event pipe of a cacheable or `*_store` fetch keeps
  reading, and upstream finalize skips `send_special(LAST)`.
- One hook at the upstream input feeds all taps of a response
  (`h->taps`). The original filter runs once per call, and each tap gets
  the call's totals (`tin`) by value, as `tap_copy` counts them down. A
  tap may end in its turn, so the walk reads the next element first: a
  debug build clears the links of a removed `ngx_queue` element. Only
  the tap whose turn it is can leave, as the walk queues and posts and
  never writes to a conn; `h->next`, which `tap_unhook` moves on, is a
  guard for a path that would end another one. The last tap to leave
  puts the original init and filter back. No tap joins once the init
  wrapper ran: it would start in mid-body, and without a declared length
  end with a false `LAST`. No memory for the hook (`tap_no_hook`): the
  body filter feeds every tap of that response. That an error of the
  original filter ends all taps at once shows only with FastCGI: on a
  proxied body the request cleanup sends the ABORTs anyway.
- Go SDK panic containment: `streamTask` answers a stream whose
  callback panicked or called `runtime.Goexit` with
  `Deny(500, "agent error")` — never ABORT (the engine retries, then
  applies `xngin_fail`: under fail open the request would pass).
  `runStream` must send nothing after its verdict, or the recover
  could answer twice. A stream stays in the conn's map while its
  callbacks run, so an ABORT finds it. The stream task takes it out only
  through `streamState.take`, and only a successful take may answer: on
  false the engine ended the stream (ABORT, or a new NOTIFY on its sid)
  and nothing is sent, a panic is still logged. Skip a callback by
  `streamState.ended`, never by the ctx: the end of the conn cancels
  that too, and the async requests and taps received by then must still
  reach `Handle`. Never format a recovered panic value with `%v`
  (`panicText`): a self-referential slice or a String method that
  formats its own type overflows the stack, a fatal error no recover
  stops. Recovery goes by a `finished` flag, not by `recover() != nil`:
  under `GODEBUG=panicnil=1` a `panic(nil)` recovers as nil.
  The `net.Conn` is the caller's (Serve takes any listener): every
  `Write`/`Close`/`RemoteAddr` call on it is guarded (`writeQueue.write`,
  `closeConn`, `remoteAddr`), and a failed write shuts the write queue
  under its mutex before releasing the writer claim — a part-written
  frame must never be followed by another. Cleanup after a caller call
  goes in a defer, never after the call: a `runtime.Goexit` in `Write`
  skips the rest of the frame (the claim release, the queue shut, and in
  `streamTask`'s recover `st.release`: the stream's cancel, a response
  tap's slot of `MaxTapStreams`, `wg.Done`). An ABORT must not free that
  slot: the budget counts handlers still running. A `Close` that does
  not return may leave the transport open: `closeConn` then expires the
  deadline so serveConn's `Read` returns.
  `guardDecode`'s recover covers only its own goroutine: keep zstd at
  `WithDecoderConcurrency(1)` or a decoder panic escapes it. The Rust
  SDK sends no verdict on a handler panic.
- Rust SDK (`server.rs`): an ABORT or a repeated NOTIFY ends a buffered
  request stream (not a response tap) through its `Life`, which the read
  loop sets. The stream's task checks the `Life` right before each
  handler call (`request_slot`, which also stops waiting for a slot) and
  before it sends a verdict (`answer`); a new call or send in a stream
  task needs the same check. `Lives` (sid to `Life`) belongs to the read
  loop alone (no lock): never reach it from a task. An answered stream
  therefore stays in it until a sweep, which finds it by the `Arc` count
  (so only the task may hold a second reference) and keeps the `Life`
  for reuse: one more allocation per request, or a larger stream task,
  shows in the direct bench. The `Streams` map holds a stream only while
  its body is due. The end of the conn sets no `Life`: a request
  received whole by then is still handled, as in the Go SDK. A tap has
  no `Life`: its verdict is always sent.
- A committed decision fails closed on both streams.
  `ngx_http_xngin_committed()` (repl.c) is the one notion: on a held
  response `res_body_set && !resp_sent` (res_body_set is set in
  resp_verdict for deny, redirect with location, allow with `res-body`
  or `body-stream`, only after the action validated; a rejected
  verdict, err=proto, does not void it), on the request stream
  `ctx->committed`, set with `repl_wait` by an accepted `body-stream`
  verdict and cleared only by `ngx_http_xngin_req_body_put` once the
  swap succeeded (`apply_req_body` returns NGX_DECLINED for a body
  not captured, NGX_ERROR on no memory: both 503 while committed;
  mid-upload the put runs in body_post).  A deny page (`repl_deny`)
  sets it too, as a safety net: `req_deny_done` and `deny_bare` clear
  it, and ngx_http_xngin_fail checks `repl_deny` before the fail
  policy, so a failed page answers the bare deny status, never the
  503.  Commit also seals the request (req_seal: `r->error_page = 1`,
  the saved value restored by req_unseal once the put succeeds) — the
  special response handler follows `error_page` BEFORE discarding the
  body, so a `= @fallback` named location keeps POST and its
  proxy_pass sends rb->bufs; the seal also covers 413/408/400 nginx
  raises from the body read.  `r->post_action` can NOT be borrowed
  the same way: the header filter sends no status line for a
  post_action request.  A 503 that body_post decides must set
  own_resp + terminal like resume's.  Never key it on `repl_wait`
  (repl_drop clears that before failing) or on the request ctx's
  `res_body_set` (a request verdict's `res-body` sets it).
  `ngx_http_xngin_fail_policy()` turns the fail policy (the step's on
  the request stream, the line's on a response stream) into close while
  committed; ngx_http_xngin_fail,
  body_post's `stream_failed` branch (mid-upload conn loss never
  reaches ngx_http_xngin_fail) and resp_fail all go through it. A
  request chain stops at that 503. A streamed response replacement is
  buffered in `rctx->repl` and nothing reaches the wire before its
  BODY LAST, so the 503 is always still possible. A request-time
  `res-body` never reaches the hold (resp_skip). While `repl_wait` the
  stream is re-registered in state SENT, so a second VERDICT would be
  accepted: the VERDICT dispatch in conn.c gates it for both streams
  (`ngx_http_xngin_repl_verdict`, next to the BODY gate) as a protocol
  error, never a release of the original. Dispatch clears `repl_wait`
  for each new stream (defensive: a committed failure never reaches a
  later step). Engine-side drops of a due replacement (that verdict,
  over-cap or unallocatable BODY) go through `ngx_http_xngin_repl_drop`,
  which ABORTs the stream best effort (queued + posted flush: it runs
  inside the agent conn's frame parser; a failed queue sends none).
- Deny pages (`body-stream` on a deny, SPEC §6) traps. Request
  stream: the verdict must clear `body_stream` (else a mid-upload
  timeout or conn loss takes the `stream_failed`/body_post wait instead
  of ngx_http_xngin_fail → `deny_bare`) and `body_track` (else a
  chunked upload growing past `xngin_body_max` while the page is due
  turns the deny into the uninspectable 413); a completed page keeps
  the seal until the upload is in (body_post unseals), so a 413/408/400
  from the read cannot hop to an `error_page`. Response stream: with a
  page due, resp_collect swallows both the original and an upstream
  death in FILTER context, keeping the hold ref, stream and timer and
  never finalizing; the page's LAST (resp_repl_done) or
  resp_fail_finish → resp_deny_bare answers from event context. The
  page's `content-type` goes on at LAST, not at the verdict: a failed
  page answers nginx's page or the `error_page`, which it does not
  describe.
  The header filter applies ctx's res-hdr ops to nginx's own pages
  too, and the body filter swaps in ctx's `res-body`: a request-side
  answer of the module's own goes through
  ngx_http_xngin_own_answer_strip (the deny or redirect status keeps
  all but `resp_body_hdr_name`, any other status loses
  `resp_entity_name`; `res-body` dropped, also from the persisted
  node), the response side through resp_deny_bare (body list) or the
  503's res_hdr_strip_entity. A 400/408/413 nginx raises from a body
  read after a verdict gets the ops unstripped.
- Two `stack()` calls in one test share `tmp_path`: the second nginx
  takes over the first's prefix and pid file, the first master is
  never signalled and conftest's session end kills it after 30 s
  ("nginx masters [..] still ran", exit status 1). One stack per test.
- Test trap: a strict xfail can hide a racy reproduction. An undeclared
  body that crosses `xngin_res_body_max` before the verdict
  legitimately passes under fail open; hold tests that need a committed
  verdict gate the upstream body on the agent's sync file
  (`repl_agent_cmd(..., sync=)`) and assert the wait did not time out.
  A stall test that needs the hold past the cap first keeps the
  replacement alive with frames (each re-arms `xngin_timeout`) until a
  `gate=` file the test creates once `worker_rchar` shows the read.
- Assigning a value type (SPEC 2.2, reserved tags 0x0D and up): add its
  decoding and move the reserved boundary in every codec. The SDKs and
  the harness name the first reserved tag: `vtReserved` (proto.go),
  `VT_RESERVED` (proto.rs), `FIRST_RESERVED_VT` (xnap.py). The engine and
  the dissector compare with the last assigned type, STRLIST today: the
  `XNAP_VT_RESERVED()` macro (ngx_http_xngin_module.h) and the
  `<= VT.STRLIST` test in `dissect_kv_list` (xngin.lua, which also needs
  the type in `value_types`). A codec left behind drops the type's
  entries without an error, so add a `frame` vector that has one. In
  xnap.py only assigned types get a `VT_` name:
  `test_known_bugs_req.py::test_unknown_value_type_skipped` scans those
  names to check that its tag is still reserved.
- Verdict fields must gate on `v.type`: `ngx_xnap_rbuf_val` fills
  `v.s` for STR, BIN, KVL, IPV4 and IPV6, and `v.u` for UINT and for a
  STRLIST's item count (a STRLIST `body-stream` once committed a
  replacement, a UINT `req-body` emptied the upstream body). The one
  place is the field table in proto.c: `ngx_xnap_verdict_field()`
  returns the field id, or `XNAP_VF_NONE` for an unknown name, a
  reserved type or a wrong type; the request, response and async-log
  parsers switch on the id and keep their own apply logic. A new
  verdict field goes into the table, never into a parser's own name
  match. A skipped entry must not clear an earlier one of the same
  name (duplicates are legal; stub `raw_kv_hex` lands after every
  field, so it builds the "valid, then wrong-typed" pair).
  `$xngin_action` gets `ngx_xnap_action_name()`, never the agent's
  bytes. `test_verdict_field_types.py` iterates the table per path;
  a new field gets a row there. Wrong-type tests need well-formed
  values: the KVL pre-walk fails a verdict whose KVL value does not
  decode as one (err=proto), whatever its name.
- `rewrite` (any flag, server or location level, identity too) sets
  `r->internal` but keeps `r->ctx`. Internal redirects
  (`ngx_http_internal_redirect`, `ngx_http_named_location`: error_page,
  try_files, index, X-Accel-Redirect, post_action, njs) set it AND zero
  `r->ctx`; a subrequest starts with a zeroed `ctx` but shares
  `r->pool` with its parent, so state kept across hops in a pool
  cleanup must match on `r` (persist_find), or a subrequest adopts
  and overwrites the main request's. A hop's ctx shares the persisted
  arrays: cache_store skips the adopted head (`res_hdr_*_adopted`,
  kept in step by res_hdr_strip) or the key replays another location's
  ops.
  POST_READ runs once per main request (internal ones enter at
  `server_rewrite_index`). So `r->internal` alone cannot tell a rewrite
  from a hop: when some location has `xngin_internal off`
  (`mmcf->internal_off`, the one main-conf flag set in merge_loc_conf
  rather than derived at postconfiguration — every merge precedes
  postconfiguration), a POST_READ handler stores a static sentinel in
  `ngx_http_xngin_filter_module`'s ctx slot, and `off` skips only
  `r != r->main` or (`r->internal` and not
  `ngx_http_xngin_main_marked`). That slot is reserved for the mark:
  only the `ngx_http_xngin_main_mark_set`/`_marked` accessor pair in
  ngx_http_xngin_module.c touches it — never store a ctx there, never
  read it as one. Phase handlers run in
  reverse push order: a module whose postconfiguration runs after
  ours has its POST_READ handler run first, and its `NGX_OK` ends the
  phase before the mark (stock realip declines) — `off` then skips
  rewritten requests again.
- Wireshark dissector (`tools/wireshark/xngin.lua`) is Lua 5.2–5.4
  common subset: no bitwise operators, `utf8`, `string.pack` or `bit32`,
  and never mix UInt64/Int64 with Lua numbers (5.2 raises on a mixed
  `<`; `UInt64 == 6` is always false). tshark 4.2 packages may embed
  Lua 5.2 and newer ones 5.4, so check syntax with both `luac -p`.
  `tcp.stream` is nil on a pass that builds no tree (first pass of
  `tshark -2`, GUI file load): per-conn state is keyed by the
  address/port pair and reset by an ENGINE_HELLO at a segment start
  after frames either way (port reuse; a second ENGINE_HELLO on one
  conn looks the same, a documented limitation), and
  per-packet tables carry first-pass results to later passes (per PDU
  ones are keyed by the PDU's ordinal in the packet: TCP hands over a
  reassembled frame and the rest of the segment, both at offset 0).
  `xngin.dissector` reads back as the dissector handle: calling it
  from the heuristic goes through `call_dissector` and leaves
  `can_desegment` 0, so call the Lua function itself. tshark
  exits 0 on a Lua error or a missing script, so the test checks
  stderr (less the one warning tshark prints when run as root; as root
  tshark loads no user Lua script, so only the plain-tshark checks pass
  there) and the PDML (a dissector bug is `_ws.dissector_bug` in 4.4+,
  `_ws.malformed.dissector_bug` in 4.2); `-2` refuses a pipe or stdin,
  so the test hands tshark memfd fds. CI runs the runner image's distro tshark (its
  version is in the `tshark -v` log line): 4.2/Lua 5.2 is covered only
  while that image ships 4.2; past that, `luac -p` 5.2 is the guard.
- zentinel-modsec (crs_waf) writes no audit log: `SecAudit*` are
  skipped as unknown directives (silently: crs_waf installs no
  `tracing` subscriber), so `--events` relevance is crs_waf's own
  (`events::relevant`, v3 `saveIfRelevant`). Since 0.18 a rule whose
  last `log`/`nolog`/`auditlog`/`noauditlog` is `nolog` or `noauditlog`
  leaves no `RuleMessage` at all (CRS 901450, 980170);
  `no_audit_log == true` needs `noauditlog` before a later `log`, so a
  relevance test builds that pair. A `block` with no `SecDefaultAction`
  for its phase denies (v3: passes); CRS v4 sets defaults for phases
  1-2 only, so its response rules deny per rule. The library's
  `anomaly_score()` reads `TX:anomaly_score`, which CRS v4 fills in
  phase 5 only (crs_waf runs no phase 5): crs_waf's score is
  `events::score_of` — `TX:blocking_inbound_anomaly_score` for
  phases 1-2 / request streams, `..._outbound_...` for 3-4 /
  response streams, `anomaly_score()` only when the CRS var is absent.
  Other 0.19 facts crs_waf relies on: `RESPONSE_PROTOCOL` resolves
  nothing (a rule on it never matches; `waf::response_protocol` is
  pinned by a unit test); `append_*_body` drops a body under
  `SecRequestBodyAccess`/`SecResponseBodyAccess Off` or a response
  `Content-Type` outside `SecResponseBodyMimeType` (the last header),
  but phase 4 still runs (as libmodsecurity v3.0.18 and 2.x; up to
  v3.0.17 it did not), and `SecRequestBodyLimit` counts the appended
  (decoded) bytes; `engine_mode()` honours a `ctl:ruleEngine` of a
  rule run so far, so read it after the phase that may set it;
  transaction controls are private with no getter, so whether a
  phase-1 `ctl:requestBodyAccess` ran is invisible to
  `keeps_request_body`: it reads the static `SecRequestBodyAccess` or,
  under Off, a phase-1 rule carrying `ctl:requestBodyAccess=On`
  (`rules_for_phase` + `on_match.control_ops`), and fails closed.
  The `allow` in force is private too (set only under On, it ends its
  phase; plain `allow` skips every later phase but logging,
  `allow:request` phases 1-2, `allow:phase` none; no intervention):
  `waf::allowed` infers it from the last `matched_rules()` id looked up
  in the ruleset (a chain's starter holds the allow) and its last
  disruptive action, and fails closed on a duplicate id or an id-less
  rule carrying `ctl:ruleEngine` (id-less rules never reach
  `matched_rules()`). A body-side own 403 waived before phase 2/4
  (mode not On) is still due when that phase enforced:
  `waf::enforced_in` = `engine_mode()` On after it, or a matched id
  whose rule (or chain link: links act under the starter's id) in that
  phase carries `ctl:ruleEngine=On` (a later ctl may switch back), or
  any id-less such rule there (fail closed). Neither the allow nor
  `engine_mode()` after phase 1 may waive the `headers-truncated`
  403: the trim drops the headers the client picks, so phase 1
  decided on a head it shaped;
  `waf::head_enforced` reads the static `ruleset().engine_mode()`
  (DetectionOnly counts as On when a phase-1/2 rule carries
  `ctl:ruleEngine=On`).
- A `body-stream` VERDICT goes out WITHOUT FIN — FIN means no more
  frames on the stream (SPEC §3.3); the SDKs put `LAST|FIN` on the last
  BODY frame. `stub_agent.py` does the same (`verdict_fin`,
  `body_frames`); the engine ignores FIN either way. The BODY frames are
  chunked to the conn's negotiated cap, the same one the VERDICT is
  checked against (floored at 1024 only to keep the chunk budget
  positive); an oversize body-stream VERDICT degraded to anything but
  an allow sends no BODY frames. The Go SDK applies the rules to a
  copy of the handler's verdict: a handler may return one shared
  `*Verdict` from many goroutines.

## dist pipeline (packaging/)
Local cell repro: `docker run --rm -v $PWD:/src:ro -v /tmp/out:/out
-e TARGET=debian13 debian:13-slim bash /src/packaging/build.sh`
(toggles: SKIP_DISTRO/SKIP_ORG/SKIP_SMOKE). Notes learned the hard way:
- Debian splits stream into `libnginx-mod-stream` (`ngx_stream_module.so`)
  — stream-fp distro package must Depends on it AND its conf needs a
  `70-mod-` prefix so it loads after `50-mod-stream.conf` (`-` < `.`
  byte-wise). EPEL/rpm puts module confs in `/usr/share/nginx/modules/`
  with ABSOLUTE load_module paths (no symlink), `nginx(abi) = V.R`
  provided by `nginx-core`, epoch `2:` on nginx.org Requires.
- `apk info -v` prints an info dump not a version on apk3; use
  `apk mkpkg` on apk3 (Alpine ≥3.23). apk2 (3.22) needs two gzip
  streams, control (`abuild-tar --cut`) then data (`abuild-tar --hash`),
  and `datahash` in `.PKGINFO`; one plain tar.gz is refused as "BAD
  signature". `abuild-tar --hash` without `--cut` exits 1 even on
  success (it treats the end of its input as an error). `apk mkpkg`
  keeps only the last `--info depends:`: pass one space-separated value.
- Alpine `nginx -V` replay fails on `--with-file-aio` (probe can't run
  in-container) — when the distro build is `--with-compat`, fall back
  to the canonical compat configure; the signature is fixed per
  version so the .so still loads.
- EPEL `nginx-core` file-conflicts with the nginx.org package —
  `dnf remove` it before org-lane install (--allowerasing doesn't
  cover file conflicts).
- nginx <1.20 needs PCRE1 (--without-pcre2? no: `--with-pcre` picks
  pcre1 by default; just don't pass rewrite off) — ubuntu22.04 is
  the floor test cell (nginx 1.18).
- Distro tarballs pre-1.23 are signed by Maxim Dounin's key
  (`packaging/keys/mdounin.key`), 1.22.1 and 1.24.0 by `thresh.key`:
  never drop a key because it expired.
- `hashFiles()` in a workflow ignores files outside `GITHUB_WORKSPACE`
  (`runner.temp` too) and returns '': as a step condition it skipped the
  attestation in every run without an error.
- Compile floors (verified): http fp ≤1.18 (OpenSSL 1.1.1+ is the real
  dep), stream fp ~1.26 (`ngx_stream_ssl_srv_conf_t`), xngin ≥1.29/1.30
  (`ngx_http_top_early_hints_filter`, `headers_out.proxy_authenticate`).
- xngin and the ssl-fingerprint pair are mutually exclusive (slot-0 +
  ctx msg-cb collision — see ex_data gotcha): packages Conflicts each
  other, smoke.sh refuses mixed --so sets, and build.sh smokes the fp
  family and xngin in separate passes per lane.
- Signature check: `load_module` compares the .so's `NGX_MODULE_SIGNATURE`
  bitstring to the binary's (extract via `strings bin | grep '^8,'`).
  Alpine <3.23 nginx is NOT --with-compat but its binary defines
  NGX_HTTP_HEADERS anyway (bit _30) — probably a build-time -D.  We
  verify the sig post-build and retry once with the compat-block ABI
  defines via --with-cc-opt (cc-opt doesn't affect the signature).
  linux-headers is needed for --with-file-aio's probe (linux/aio_abi.h)
  on apk; libaio-dev does NOT satisfy it.
- Ubuntu 26.x renamed libxml2 → optional replay-support debs install
  per-package with || true (compat fallback covers missing ones).

## CI / merge policy
- main is protected by a "main" ruleset: required status checks =
  unit, integration, integration (angie), integration (freenginx),
  integration-asan, integration-awslc, coverage — with strict
  up-to-date policy, so a PR must contain main's tip before merge.
- GitHub's merge queue is org-repos-only; a merge_queue ruleset rule
  on this personal-account repo 422s ("Invalid rule 'merge_queue'").
  ci.yml already carries the inert merge_group trigger for the day the
  repo moves under an org.
