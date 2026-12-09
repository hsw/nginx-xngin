# xngin config reference

## Main context

```nginx
xngin_agent_group waf {
    server unix:/run/xngin/waf.sock;
    server 10.0.0.5:7777 weight=2 max_streams=128;
    server 10.0.0.6:7777 backup;            # only used when primaries down
    server agent.svc.local:7777 resolve;    # re-resolved periodically
    keepalive 2;          # conns per worker per weight unit (default 2)
    ping_interval 10s;    # health/RTT probe (default 10s, min 1s)
    max_streams 4096;     # default per-conn cap, min'd with agent's
    balance hash $binary_remote_addr;  # sticky pick by request key
    resolve_interval 30s;                  # DNS re-resolution period
    ssl on;                        # optional TLS to agents (engine = client)
    ssl_trusted_certificate ca.pem;    # CA verifying agent certs (required)
    ssl_certificate engine.pem;        # engine client cert -> mTLS
    ssl_certificate_key engine.key;
    ssl_server_name waf.internal;      # SNI + cert hostname check
}

xngin_cache_zone verdicts:8m;   # shm zone for verdict cache (name:size)
xngin_ban_zone bans:1m;         # shm zone for CONTROL-pushed bans;
                                # without it bans are per-worker
```

## HTTP context

| directive | default | notes |
|---|---|---|
| `xngin_agent_group name { … }` | — | named pool of agent servers (see §Agent group directives); shareable across vhosts. The name must be valid UTF-8 and at most 256 bytes |
| `xngin_cache_zone name:size` | — | shm zone for the verdict cache; without it `cache-ttl` verdicts are not stored |
| `xngin_ban_zone name:size` | — | shm zone for CONTROL-pushed bans (cross-worker); without it bans are per-worker |

## Location / server context

| directive | default | notes |
|---|---|---|
| `xngin_enable on\|off` | off | enable request inspection for this location; hold mode (`xngin_response on`) needs it, `xngin_response async` does not |
| `xngin_group name [timeout=] [fail=] [mode=]` | — | which `xngin_agent_group` to use. **Repeatable**: sequential decision chain — each step runs in order, `allow` advances, `deny`/`redirect` is terminal. Per-step `timeout=` (1ms–10m), `fail=`, `mode=` override the location defaults |
| `xngin_response_group name` | — | group used for `http-response` streams (defaults to the first `xngin_group`). Enough on its own for `xngin_response async`; `on` also needs `xngin_group` |
| `xngin_mode blocking\|async` | blocking | async = fire-and-forget, verdict logged only: it fills `$xngin_action`, `$xngin_reason`, `$xngin_score` and the vars and frees the agent stream; its other fields (deny, headers, bodies) are ignored. An agent that does not answer within `xngin_timeout` (counted from the end of the upload when the body is inspected; a body nginx discards, as a static location does, is not waited for) gets an ABORT (`$xngin_error` = `timeout`). A verdict that arrives after the request has finished is not logged; if the request finishes first, its slot is freed at cleanup, with an ABORT only when the body was still streaming to the agent. In a chain, an async step's verdict counts only until the next step dispatches. With `xngin_response on`, a response verdict that has landed keeps its `$xngin_action`, `$xngin_reason`, `$xngin_score` and `$xngin_agent_rtt_us`; a later async verdict only adds vars. `$xngin_agent_us` sums both verdicts' agent time in either order. The variables fill whenever the verdict lands, so outside `log_format` (`add_header`, `proxy_set_header`, `map`) their value under async depends on timing. An `action` other than `allow`, `deny` or `redirect` is ignored |
| `xngin_timeout 50ms` | 50ms | verdict wait bound, 1ms–10m. Also bounds the wait for an agent conn that is still connecting when none of the group is ready (worker start, reload): a held request waits up to `xngin_timeout` for a conn, then the normal verdict timeout applies |
| `xngin_fail open\|close` | close | timeout/down: open=proceed, close=503. A request that arrives while no conn of the group is ready and one is still connecting waits for it (up to `xngin_timeout`, at most the connecting conns' configured `max_streams` requests) before this applies; when no conn can become ready (agent refused, handshake failed) it applies at once. Hold mode (`xngin_response on`): `open` passes the held original only until a valid response verdict voids it (deny, redirect, `res-body`, `body-stream`); when a `body-stream` replacement then fails (`xngin_timeout` between replacement frames, agent conn lost, a replacement over `xngin_res_body_max`, a second verdict before its `LAST`, the upstream dying mid-hold after an early `body-stream` verdict, before its `LAST`, while the held body is still at or below `xngin_res_body_max`; over it the hold has stopped collecting, and the replacement or its failure answers) the 503 answers under either mode. A deny, redirect or `res-body` answer goes out at once; only an internal allocation failure while applying it can still end in the 503. A verdict the engine rejects (`$xngin_error` `proto`: missing or unknown `action`, `redirect` without a usable `location`: none, empty, or one with CR/LF/NUL) does not void the original: `open` passes it (the verdict's `res-hdr-set`/`res-hdr-unset` still apply) |
| `xngin_body_inspect on\|off` | off | capture request body for agent |
| `xngin_ja4h_inspect on\|off` | on | send the per-request JA4H fingerprint (`ja4h`, `ja4h-raw`) in the request NOTIFY. `off` skips computing it for the NOTIFY (three SHA-256 and a cookie sort per request) and drops both fields; `$xngin_ja4h` still computes when read. Use `off` behind another proxy, where the fingerprint describes that proxy. The cookie parts (JA4H_c/d) cover at most the first 256 cookie fields in wire order: the count is client-controlled and every field is sorted |
| `xngin_body_max 64k` | 64k | capture cap, applied to declared and streamed (chunked/undeclared) bodies alike; over-cap bodies follow `xngin_body_uninspectable`. Also raises `client_body_buffer_size` so the body stays in memory |
| `xngin_body_uninspectable deny\|pass` | deny | policy for request bodies that can't be captured in full. `deny`: declared-over-cap → 413 up front; a chunked/undeclared body that grows past `xngin_body_max` → 413 mid-upload. `pass`: the agent gets the first `xngin_body_max` bytes and a `body-truncated`/`BODY TRUNCATED` signal to decide on |
| `xngin_body_replace on\|off` | on | contract that the agent may send `req-body`. `on` keeps the body in one contiguous buffer (`request_body_in_single_buf`) so it can be swapped; `off` skips that allocation and streams BODY frames as copies — a violating `req-body` is still applied, with a warning |
| `xngin_upload_drain on\|off` | on | `on` (default) reads the client upload to completion before answering a verdict, preserving keep-alive. `off` answers deny/redirect verdicts that arrive mid-upload immediately and closes the connection (keep-alive off + lingering close) |
| `xngin_cache_key $expr` | — | engine-side cache key template (complex value, e.g. `$binary_remote_addr`) |
| `xngin_response off\|on\|async` | off | send the response to the agent as a second `http-response` stream (status + headers + body). `on` (hold): hold the response until the agent's verdict, which may rewrite or deny it; needs `xngin_enable on` and `xngin_group`. `async` (tap): copy the first `xngin_res_body_max` body bytes to the agent while the response goes to the client unchanged; no verdict is awaited (see *Async response tap*). BODY frames carry the body undecoded, before nginx's own later output filters (`gzip`, `gunzip`, `sub_filter`, SSI, …) — agents decode `Content-Encoding` themselves and own the undecodable/over-decoded-size policy (SPEC §4.5). Requires the agent to negotiate `CAP_RESP` (a tap also `CAP_ASYNC`, and `CAP_BODY` for a body) — otherwise the response passes through (taps count `tap_dropped`). Main-request responses only: subrequest output (SSI includes, addition-module bodies, `mirror` subrequests) is not inspected — the agent sees the pre-SSI template. `nginx -t` warns in a location where it has no effect (no group; `on` without `xngin_enable on` or without `xngin_group`) |
| `xngin_response_types mime …` | `*` | Content-Types sent to the agent in both modes (http, server, location). Matched on the media type: the bytes before the first `;`, trailing SP and HTAB trimmed, case-insensitive; parameters take no part (`application/json; profile=x` matches `application/json`). The type tested is the one the response has at xngin's header filter (the upstream's or the handler's), before a later `add_header Content-Type` (Angie), `image_filter` or `xslt` changes it. An entry is cut the same way, with a warning (`nginx -t` shows it): the parameters and the SP and HTAB before them or at the end go, leading whitespace stays. So `"application/json; profile=x"` lists `application/json` and matches it with any parameters or none, and `"*;x"` is `*`: every type, replacing the rest of the list at that level. An entry with no media type (`";x=y"`) or with a NUL byte in its media type fails the config. `*` (default) = every response, also one without Content-Type; a list never matches a response without Content-Type or with an empty media type (`;x=y`). A response of another type is neither held nor tapped. The upstream picks the Content-Type, so a list is a scope filter, not a boundary: a backend that echoes a client-chosen type takes its response out of inspection. Keep `*` where response rules enforce |
| `xngin_tap_timeout <time>` | 10s | `xngin_response async`: a tap still open this long after its NOTIFY ends `LAST\|TRUNCATED` with the bytes already sent (`LAST` when it copies at the upstream input and the upstream body has ended), freeing its stream; the client response is not affected. 1ms–10m (server, location) |
| `xngin_res_body_max 64k` | 64k | response body capture cap for `http-response`, applied to WIRE bytes (before any `Content-Encoding` decode — the decoded-size bound is the agent's job). Hold: larger bodies follow `xngin_res_oversize` (never truncated). Async: the bytes copied per response; a longer body ends the copy with `LAST\|TRUNCATED` |
| `xngin_res_oversize pass\|fail` | pass | hold mode: policy for responses over `xngin_res_body_max` — declared Content-Length and undeclared-length bodies growing past the cap mid-download. `pass`: release uninspected. `fail`: run the `xngin_fail` policy (503 under `fail close`, pass-through under `fail open`). While an early `body-stream` replacement is due, neither applies: the original's over-cap rest is discarded and the replacement goes on (a failure of the replacement gets the 503 under either `xngin_fail` mode) |
| `xngin_res_range strip\|pass\|fail` | strip | hold mode: the client's `Range`. `strip`: not forwarded upstream where a response can be held, so a held body is the whole body (unless the upstream answers `206` unasked). `pass`: forwarded; the upstream's `206` to it passes uninspected under every `xngin_fail` mode and agent state, so any client can skip response inspection (`Range: bytes=0-` gets the whole body as one `206`). `fail`: forwarded; the upstream's `206` to it runs the `xngin_fail` policy where it would be held or passes only for its declared length, with `$xngin_error` = `range` (`down` or `oversize` when dead agents or `xngin_res_oversize fail` decide first; 503 under `fail close`; under `fail open` it passes, as under `pass`). A held `200` ignores `Range` in all three; with `proxy_cache` nginx leaves `Range` out of a cacheable request unless `proxy_set_header Range` puts it back, and forwards one at or past `proxy_cache_max_range_offset`, which makes the request uncacheable (see *Hold side effects*). (server, location) |
| `xngin_var <name> <complex>` | — | repeatable; evaluates an nginx variable/expression per request and ships it as `vars` in both NOTIFYs (e.g. `xngin_var tenant $ssl_client_s_dn;`). In a location without a request step, an async tap evaluates them when the response header is sent and does not keep the values for the rest of the request, except `$request_id`; a third-party variable that generates a new value on each evaluation can differ between the tap and the log |
| `xngin_header_include <name> …` | — | header allowlist for NOTIFY `headers`/`req-headers` KVLs (several names per directive, repeatable; when set, only listed names are sent; a level with its own list replaces the inherited one). The response `headers` KVL always carries `content-encoding` when the response has one, listed or not — the agent needs it to decode the body; one added by `add_header` or a filter after xngin is not seen (SPEC §4.5) |
| `xngin_header_exclude <name> …` | — | header blocklist (several names per directive, repeatable; a level with its own list replaces the inherited one); use to strip `cookie`, `authorization`, etc. before they cross to remote agents. Excluding `content-encoding` does not remove it from the response `headers` KVL when the response has one (limits: SPEC §4.5) |
| `xngin_internal on\|off` | on | governs access-phase inspection of subrequests and internal redirects: `on` (default) inspects them like main requests; `off` skips them — prevents double-counting rate-limit decisions on `error_page`/`try_files` hops. Under `off` the main request is inspected, also after a `rewrite` that lets it reach the access phase (`last`, `break` or no flag, at server or location level); skipped are internal redirects of any origin (e.g. `error_page`, a `try_files` fallback, `index`, `X-Accel-Redirect`, a named location, `post_action`, njs `r.internalRedirect()`), also when the new location rewrites the request again, and subrequests (`auth_request`, `mirror`, SSI includes). Under either value a `rewrite … redirect\|permanent` or a rewrite-phase `return` answers before the access phase, so that request is not inspected. `off` assumes the location before the hop already inspected the request: one that reaches an xngin location only through a hop from a location without xngin is never inspected. `xngin_enable` at server level closes that gap only for requests that reach the access phase: an `error_page` hop out of a rewrite-phase `return` still leaves the request uninspected. A skipped hop keeps the response handling of its target location, as under `on`: the same hold eligibility (an `xngin_response on` target holds the response; a `post_action` response is header-only and never held) and `Range` handling per `xngin_res_range`. The main request is told from a hop by a mark set in the post-read phase; a third-party post-read handler that runs before it and ends the phase (returns `NGX_OK`) makes `off` skip rewritten requests too. Subrequest *output* is never response-inspected regardless (see `xngin_response`) |
| `xngin_status [json\|prometheus]` | — | installs a status content handler on its location (server, location): the instance-wide group counters, agent gauges and verdict-cache counters, as JSON (no argument or `json`, also this worker's agent conns) or in the Prometheus text format (`prometheus`). See *Status and metrics*. Usage: `location = /xngin-status { xngin_status; }` |

**`proxy_request_buffering` interaction**: when `xngin_body_inspect` is
on, the engine performs its own buffered body read (the agent verdict
must precede upstream delivery, so upstream streaming can't start
early). `proxy_request_buffering off` therefore doesn't avoid the
capture buffer on inspected locations — it only takes effect for
uninspected requests, or after an `allow` releases the body upstream.

**`satisfy any` interaction**: deny/redirect verdicts are finalized by
the module itself — they do not return 403 to the access-phase checker,
so another `satisfy` grant (e.g. `allow`/`auth_basic` under
`satisfy any`) cannot rescue a denied request. This is intentional WAF
semantics: an agent deny is terminal.

**`*_store` interaction**: `xngin_response on` is incompatible with
`proxy_store`/`fastcgi_store`/`uwsgi_store`/`scgi_store` on the same
location. nginx would write the upstream body to disk as it arrives —
before the response verdict — so the engine disarms `u->store` when a
response is held (a denied body must never reach the store). The disarm
cannot be undone on `allow`: the pipe's `cacheable` flag is fixed when
the response starts and the store decision is not revisited, so *no*
held response is stored — allowed ones included. A one-time warning is
logged per worker the first time this bites. Responses that are never
held (agent unreachable under `xngin_fail open`, `CAP_RESP` not
negotiated, `xngin_response` off or `async`) still store normally.
`proxy_cache` differs: see *Responses and `proxy_cache`*.

**Uninspectable response shapes** (`xngin_response on`): some responses
cannot be held for a verdict and pass through uninspected under *every*
fail mode — `xngin_fail` governs agent health (timeout/down), not
structural uninspectability:

- streamed responses (`proxy_buffering off`, `X-Accel-Buffering: no`)
  read from a live upstream connection; a cache hit or stale answer in
  such a location, or a local body reached from it by an internal
  redirect, is held (but see the next item)
- the `error_page` page of a response an nginx filter finalized: the
  not-modified filter's `412` (failed `If-Unmodified-Since` or
  `If-Match`), `image_filter` and `xslt` errors. Once the NOTIFY is
  sent, the agent has it headers-only, the page goes out without
  waiting, and the verdict is ignored, also under `xngin_fail close`.
  Before that the page is checked like any response: no ready agent in
  the response group, a NOTIFY that cannot be sent, or a declared
  length over the cap under `xngin_res_oversize fail` runs the fail
  policy (`fail close` answers 503 instead of the page, `fail open`
  sends it)
- `text/event-stream` (SSE), `application/grpc` and its
  `application/grpc+…`/`application/grpc-…` variants (`+proto`, `-web`)
  bodies, whatever their parameters (matched on the media type, as
  `xngin_response_types`); another type such as `application/grpcx` is
  not exempt and stays eligible for hold under the normal checks
  (`xngin_response_types` and the rest of this list)
- responses assembled by the `slice` module: subrequest bodies re-enter
  the chain below the response filter, so only slice 1 could ever be
  held. A one-time warning is logged per worker when a sliced response
  is bypassed. Slice *subrequests* are still inspected on the request
  path under `xngin_internal on` — only response bodies bypass
- the upstream's `206` to the client's `Range` under `xngin_res_range
  pass`. It can be the whole body (`Range: bytes=0-`): under `pass` any
  client can skip response inspection

Uninspectable-but-failable cases run the fail policy instead:
dead/saturated RESP conns (but a declared length over
`xngin_res_body_max` under `xngin_res_oversize pass` passes, except
the upstream's `206` to the client's `Range` under `xngin_res_range
fail`), bodies over `xngin_res_body_max` under `xngin_res_oversize
fail`, and the upstream's `206` to the client's `Range` under
`xngin_res_range fail`.

**Hold side effects** (`xngin_response on`): 103 Early Hints are
dropped wherever `xngin_response on` is set. Under `xngin_res_range
strip` (default) the client's `Range` is not forwarded upstream where a
response can be held (`xngin_enable on`, `xngin_group`, main request),
`xngin_internal off` hops included. Both are decided before the
response's Content-Type is known, so `xngin_response_types` narrows
neither. `async` does neither. Once a location strips `Range`, the
header is gone for the rest of the request: a later location of an
internal-redirect chain under `pass` or `fail` has nothing to forward. A
held response ignores the client's `Range`: the client gets `200` and
the full body, also where nginx would range the response itself
(static files, `proxy_force_ranges on`, cache, also on `xngin_internal
off` hops) and for an unsatisfiable or multi-range `Range`; nginx does
not add `Accept-Ranges` to a held response. This holds under `pass` and
`fail` too: they forward `Range` and change only what happens to an
upstream `206`; a `200` is still held and ignores `Range`. A
response the location passes without holding (e.g. a declared length
over `xngin_res_body_max` under `xngin_res_oversize pass`, a type
outside `xngin_response_types`, or one the `xngin_fail open` policy
releases at header time) is ranged by nginx as usual.

Under `xngin_res_range pass` and `fail` the client's `Range` reaches
the upstream, except where `proxy_cache` applies: nginx leaves `Range`
out of a cacheable request, so the upstream answers `200` and the
response is held (unless `proxy_set_header Range` puts it back, see
below). A `Range` starting at or past
`proxy_cache_max_range_offset` (or a suffix range) makes the request
uncacheable, so it is forwarded like any other. The
upstream's `206` to the client's
`Range` is released uninspected (`pass`) or runs the `xngin_fail`
policy (`fail`, `$xngin_error` = `range`, or the error of a check that
decides first, see below); neither sends an
`http-response` stream for it. `pass` decides after every check that
passes a response unheld up to `xngin_response_types` (`HEAD` and
other answers without a body, streamed, SSE, gRPC and sliced
responses, a type outside `xngin_response_types`) and before the agent
and size checks, so it passes under every agent state. `fail` decides
last: a `206` that would pass unheld for reasons independent of its
size still passes (the shapes above, no agent negotiated `CAP_RESP`),
and dead agents or `xngin_res_oversize fail` run the fail policy with
their own error (`down`, `oversize`); every other `206` to the client's
`Range` fails. Its size does not exempt it: the client picks the
window's length (one window over `xngin_res_body_max`, or overlapping
ranges whose `multipart/byteranges` body is over it), which says
nothing about the entity, so `xngin_res_oversize pass` does not apply
to it. Under `fail close` a `Range` on an entity that is itself over
the cap gets `503` while the plain `200` passes uninspected. One
exception: a `multipart/byteranges` `206`
(the answer to a multi-range `Range`) carries parts of the entity
whatever their type, so `fail` treats it as inspectable whatever
`xngin_response_types` lists. `pass` and `fail` act on the active
upstream's `206` to a request that carries the client's `Range` (not
stripped by an earlier location of the same request), and assume the
location forwards that `Range` upstream. A `206` the upstream sends to a
request without the client's `Range` (none sent, stripped by an earlier
location, added by an agent's `hdr-set`), and a local `206` (`return
206`, also after an `X-Accel-Redirect` or `error_page` hop from an
upstream), are held and inspected like any other response under all
three settings. A `206` to a cacheable `proxy_cache` request, or under
`proxy_pass_request_headers off` and its fastcgi/uwsgi/scgi
equivalents, may or may not answer the client's `Range`
(`proxy_set_header Range` forwards it in both): `pass` holds it, and
the agent inspects the window alone; `fail` runs the fail policy, as
for any live upstream's `206` to a request carrying the client's
`Range`, and also for such a `206` served from the cache (a hit, a
stale or updating entry); under `fail close` the replaced `206` is not
stored. Other configuration that drops or rewrites `Range` is not
seen: `proxy_set_header Range` elsewhere, or a cacheable request whose
response turns caching off by its own headers (`Set-Cookie`,
`Cache-Control: private`), where nginx has already left `Range` out. There the
upstream's `206` counts as the answer to the client's `Range`: `pass`
releases it, as it would release the answer to the `Range` the client
sent to opt out of inspection, and `fail` runs the fail policy. Such a
location should use `strip`. The trade-off: `pass` gives
up response inspection for any client that sends `Range`; `Range: bytes=0-` gets the whole
body as one uninspected `206`. Under `strip` a response passed
uninspected for its size (`xngin_res_oversize pass`) is still
downloaded from the upstream in full, also when the client asked for a
window; `pass` lets the upstream send just the window.

**Async response tap** (`xngin_response async`; wire behaviour: SPEC
§4.5.1). The tap is passive: the client response, the upstream request
(`Range` included), what nginx caches and the access-log `$xngin_*`
variables are those of `xngin_response off` (`$xngin_tap` aside, which
reports the tap), and no client byte waits for the agent.

- Independent of `xngin_enable`, which controls request inspection
  only: a tap needs `xngin_response_group` or `xngin_group`, works under
  `xngin_enable off` (also inherited), and stops with
  `xngin_response off`.
- The stream ends `LAST`, or `LAST|TRUNCATED` when the agent has only a
  prefix: the body is longer than `xngin_res_body_max`, the tap was open
  `xngin_tap_timeout` (default 10s; `xngin_timeout` does not apply),
  file-backed bytes follow, a copy at the upstream input ended with
  fewer bytes than the upstream declared, or the conn's send queue
  reached its `send_queue` mark (half of it on a group that also serves
  request inspection or hold). `ABORT` when the request ends first (a
  copy at the upstream input ends `LAST` instead once the upstream
  body has ended, see below). A verdict only stops the copy;
  `xngin_fail`, `xngin_res_oversize` and `xngin_res_range` do not
  apply.
- Where the copy runs. A buffered response from a live upstream
  (`proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass` with
  response buffering on, the default) is copied where nginx reads it
  from the upstream, before nginx writes it to the cache or a temp
  file: a cacheable cache miss (a `proxy_cache_bypass` refill too), a
  `proxy_store` fetch and a body that spills to `proxy_temp_path` for
  a slow client are tapped in full, up to the cap. That copy runs at
  the upstream's pace, whatever the client does (unless
  `proxy_max_temp_file_size 0`, see the limits below), and ends `LAST`
  as soon as the upstream body ends (its `Content-Length` reached, the
  last chunk, FastCGI's end of request, or, for a body with neither a
  length nor chunking, the upstream closing the connection without an
  error), before the client has the body, also where nginx reads the
  temp file back into memory for a slow client (TLS without kTLS,
  `sendfile off`). A slow upstream keeps it open, up to
  `xngin_tap_timeout`. A copy that
  ends with fewer bytes than the upstream declared (`proxy_method HEAD`
  for a client's `GET`) ends `LAST|TRUNCATED`, reason `file`. When the
  client leaves and nginx goes on with the fetch (a cacheable or
  stored response), the copy goes on too and ends `LAST` with the
  whole fetched body, so the agent can see more than the client got;
  a fetch nginx stops when the client leaves ends `ABORT`. Every other
  response is copied as it goes to the client (from the module's body
  filter): streamed responses (`proxy_buffering off`, an upstream
  `X-Accel-Buffering: no`, SSE, gRPC, memcached), cache hits, static
  files, nginx's own pages, a response the tap cannot hook at the
  upstream (an upstream module whose event pipe does not run in the
  request's context), and a response whose headers no longer declare
  the upstream's body: its `Content-Length` or `Content-Encoding`
  differs from what the upstream sent (`proxy_hide_header
  Content-Encoding`, a filter module out of order, below). Both copies
  carry the same bytes: the body as the upstream module decoded its
  transfer framing, before nginx's own body filters, which all run
  after xngin's.
- Module order. A filter module that changes the body must run after
  xngin's filters too, like nginx's own: put xngin's `load_module`
  after that module's (in a static build, xngin's `--add-module` after
  that module's). A module loaded after xngin runs its filters first,
  and xngin then sees its output. Where such a module changes the
  `Content-Length` or `Content-Encoding`, the copy stays where the
  response goes to the client and carries that output; where it
  changes the body but neither header, a copy at the upstream input
  carries the upstream's bytes under that module's headers.
- Range. Copied at the upstream input, a `Range` nginx answers itself
  from the full upstream response (a cache miss, `proxy_force_ranges
  on`) is tapped from byte 0: the NOTIFY carries `FULL_BODY` (SPEC
  §3.3) and the full upstream length in `content-length` and
  `body-len`, and the BODY frames carry the upstream body up to the
  cap, not the client's window. A window past `xngin_res_body_max` is
  therefore not in the copy. nginx ranges these responses as a single
  range only, so a multi-range request there gets the whole `200`,
  tapped whole, without the flag. An upstream's own `206` (the
  `Range` forwarded, no cache) is tapped as that window, without the
  flag, and so is a `Range` nginx answers as the response goes to the
  client (`proxy_force_ranges on` with `proxy_buffering off`).
- The module never reads a file for the tap: the copy takes only bytes
  nginx holds in memory. Bodies the module's body filter copies from
  files (cache hits `HIT`, `STALE`, `UPDATING`, `REVALIDATED`; static
  files, also after an internal redirect from a proxied response,
  `X-Accel-Redirect` or `error_page`) depend on the client connection:
  - under TLS without kTLS (HTTP/2 and HTTP/3 included) nginx itself
    reads file bodies into memory before its body filters, so the tap
    sees them in full, up to the cap, at the client's pace. The same
    holds with `sendfile off`, for a `directio` file, and for a
    response a body-rewriting filter handles (`gzip`, `gunzip`,
    `sub_filter`, `ssi`, `charset` recoding);
  - with `sendfile on` on a connection without TLS (HTTP/1.x, h2c) or
    with kTLS, nginx passes them on as file buffers. The tap ends
    `LAST|TRUNCATED` at the first one, with reason `file`: the agent
    has only the bytes before it (none for a hit or a static file), and
    the rest reaches the client unscanned. The traces are
    `tap_trunc_file` and `trunc_file` in `$xngin_tap` (counted when
    that frame is queued: when it is dropped for send-queue room the
    tap counts as `queue`, when it cannot be queued as `aborted`), and
    the agent's truncated flag, which marks every truncation reason.
    Reason `file` also marks a copy at the upstream input that ends
    without the bytes the upstream declared, and a `FULL_BODY` tap
    whose upstream input could not be hooked (no memory, or nginx ended
    the upstream before its input filter init): the source side had no
    bytes for the tap.

  `sendfile off` covers them: nginx then reads file bodies into
  memory, at the client's pace, before the tap sees them. nginx keeps
  the setting on the connection and each location it runs sets it
  again, so a subrequest (a `mirror` target, for one) in a location
  with `sendfile on` turns it back on for the main response. Setting it
  at `server` level avoids that.
  Hold mode (`xngin_response on`) has nginx read such bodies into
  memory and inspects them.
- Streamed responses (`proxy_buffering off`, SSE) are tapped as they
  flow, up to the cap or `xngin_tap_timeout`. Not tapped: responses
  assembled by `slice` (warned once per worker), subrequest output, the
  module's own answers and their `error_page` pages, HEAD/1xx/204/304,
  and a multi-range request nginx answers itself as the response goes
  to the client (`multipart/byteranges`, counted in `tap_dropped`).
- Best effort: a tap needs a ready conn with `CAP_RESP` + `CAP_ASYNC`
  (+ `CAP_BODY` for a body), a free stream and send-queue room;
  otherwise it is skipped, never queued. No tap opens past
  max(4 MiB, 8 × `xngin_res_body_max`) queued bytes, and an open tap ends
  `LAST|TRUNCATED` where its next frame would reach the `send_queue`
  mark. On a group that also serves request inspection or hold, taps
  stop at half that mark, leaving the other half to request inspection,
  and at most half the streams carry open taps (a tap's stream is freed
  when its `LAST` is queued, before the agent reads it); a group used
  only by taps lends them every stream and the whole send queue. With a
  large `xngin_res_body_max` or an agent announcing few streams, raise
  `send_queue` so whole windows fit. Other frames are sent ahead of
  queued tap frames, and a TCP conn that carried a tap keeps at most
  64 KiB unsent in its socket (`TCP_NOTSENT_LOWAT`, where the OS has it).
- An agent that reads one conn in order still sees request frames behind
  the tap bytes already in its receive buffer. With heavy taps and tight
  `xngin_timeout`, give taps their own group (`xngin_response_group`).
- Capacity: a tap holds a stream from the response header to its
  `LAST`, so a worker keeps at most `keepalive` × `weight` ×
  `max_streams` taps open per server (half of that on a group that also
  serves request inspection or hold), with `max_streams` the smaller of
  the group's and the agent's. Defaults: 2 × 4096. An open tap's
  staging buffer holds the body bytes it has not sent yet, up to one
  frame: with no declared length it is the smallest of the conn's
  buffer sizes (512 bytes to 16 KiB, doubling) that fits them and 32
  bytes of frame header, under twice that (512 bytes at least); for a
  buffered body with a `Content-Length` it is sized for the rest of the
  current frame as soon as the frame's first bytes arrive, so a tap
  waiting on a slow upstream can hold one frame (16 KiB at the default
  frame size). A streamed body (`proxy_buffering off`) is sized for the
  bytes at hand either way, as nginx flushes each of its writes.
- `xngin_status` per group: `tap_sent` (taps opened), `tap_trunc`
  (ended `LAST|TRUNCATED`, split by reason into `tap_trunc_cap`,
  `tap_trunc_file`, `tap_trunc_queue`, `tap_trunc_timeout`),
  `tap_dropped` (skipped); per request: `$xngin_tap`. See *Status and
  metrics*.

## Status and metrics

`xngin_status` installs a content handler on its location: JSON with no
argument or `json`, the Prometheus text format 0.0.4 with `prometheus`
(`Content-Type: text/plain; version=0.0.4; charset=utf-8`); any other
argument fails the configuration. It answers GET and HEAD; other methods
get 405, and a request body is read and discarded. Restrict access as
for `stub_status`:

```nginx
location = /xngin-status  { xngin_status;            allow 127.0.0.1; deny all; }
location = /xngin-metrics { xngin_status prometheus; allow 127.0.0.1; deny all; }
```

**Instance-wide.** The group counters and agent gauges live in a shared
memory zone the module adds when at least one `xngin_agent_group` is
configured. Every worker counts into it, so whichever worker answers
reports the whole nginx instance: one scrape target per instance is
enough. A counted event costs one atomic increment; a gauge is a plain
store into the worker's own slot. The zone is named `xngin_stats`: with
an agent group configured, any other zone of that name
(`xngin_cache_zone` and `xngin_ban_zone` included) fails the
configuration ("already declared for a different use"). Without an
agent group there
is no zone: JSON lists no groups, and the Prometheus output has only the
verdict-cache families (an empty body without `xngin_cache_zone`). The
verdict-cache counters live in the cache zone and were instance-wide
already.

**Restart and reload.** A restart (stop and start, or a binary upgrade)
starts every counter from zero. A reload keeps each group's counters
under its name:

- when the zone size stays the same nginx keeps the zone, and old
  workers still draining count into the same counters as the new ones.
  The size is three times the memory pages of each group's and each
  agent's entry; an entry holds the group name (and the agent's
  address), so the size follows the number of groups and agents, and a
  name or address long enough to need one more page (with 4 KiB pages:
  a group name past about 2800 bytes, a group name and address past
  about 4000 together) changes it too. A rename or a reorder within
  those lengths keeps it;
- with a group or agent added or removed, or a name crossing such a
  length, the zone is made anew at its new size: the counters are
  copied over by group name at the reload, and what old workers count
  after that is lost;
- a renamed group starts from zero, the others keep their counts. A
  name that returns after an earlier rename may resume its old counts,
  while the zone still holds them.

Prometheus `rate()` and `increase()` treat a drop to zero as a counter
reset.

Agent gauges are kept per agent: group name, place in the group and
address. While old workers drain after a reload that keeps the zone and
the agent, their conns count too, so `conns_ready` can exceed the steady
value until they exit. After a rename, a reorder, an address change or a
new zone size, old workers' conns are left out of the new view. A worker
that dies without exiting (killed, crashed) cannot release its slot: the
next status read skips and frees it, so its conns drop out. A slot is
known by its pid only: while another process runs under the dead
worker's pid, its last values still count (a new worker with that pid
takes the slot over and starts it from zero).

Counts can go astray, but never the zone's memory, in two rare cases:
several reloads in quick succession, before a generation's workers have
started, can let such a worker count into another group's or agent's
entry until it exits; and a status read that frees a dead worker's slot
just as a new worker reuses that pid can leave two workers on one slot.

Each agent has `NGX_MAX_PROCESSES` (1024) slots, shared by the workers
of every generation still running. A worker that finds none free logs
a `warn` and its conns are left out of the gauges; its own status
shows that agent as `"stats":false` (no Prometheus series). One that
gets no slot for any agent of a group also leaves its counts for that
group out, and its own status shows the group so too.

**No room.** The zone keeps room for the counters of names old workers
may still use. A reload that needs more (many renames or reorders while
old workers drain long requests) still takes: what does not fit is
logged at `warn` and left out. Such a group or agent shows
`"stats":false` in JSON, without its counter or gauge keys, and has no
Prometheus series; requests through it are served as usual. A later
reload with room brings them back; what such a group counted meanwhile
is not reported.

**`master_process off`.** A reload in single-process mode leaves the
running configuration in charge: nginx keeps its agent and client
connections and starts none for the new one, yet unmaps the old zone
when the new configuration resizes or drops it. So from the first
reload on, the running configuration counts into nothing: its groups
and agents show `"stats":false` and have no Prometheus series until
nginx is restarted. Angie's API tree and `prometheus xngin;` show the
new configuration instead, which serves no requests: its groups with
the counts frozen at the reload, its agents at zero. Do not drop `load_module` of xngin in such
a reload: no xngin code runs then to take the running configuration off
the zone, and nginx crashes at its next agent connect, ping or
counted request. With a master process reloads behave as above.

**JSON** (`xngin_status;`):

```json
{"worker":4242,
 "groups":[{"name":"waf","shed":0,"held":2,"held_timeout":0,
   "tap_sent":120,"tap_trunc":7,"tap_trunc_cap":5,"tap_trunc_file":0,
   "tap_trunc_queue":2,"tap_trunc_timeout":0,"tap_dropped":1,
   "control_dropped":0,
   "agents":[{"addr":"unix:/run/xngin/waf.sock","conns_ready":8,
     "conns_down":0,"streams":3,"queued_bytes":0,
     "conns":[{"ready":true,"draining":false,"down":false,"ssl":false,
       "streams":1,"max_streams":4096,"out_bytes":0,"rtt_ms":0,
       "missed_pongs":0},
       {"ready":true,"draining":false,"down":false,"ssl":false,
       "streams":0,"max_streams":4096,"out_bytes":0,"rtt_ms":0,
       "missed_pongs":0}]}]}],
 "cache":{"enabled":true,"hits":10,"misses":3,"entries":3}}
```

- `worker`: pid of the worker that answered.
- Group counters and agent gauges: instance-wide, see the tables below.
- `conns`: this worker's own conns to the agent, one entry each (every
  worker has its own); another worker answers with its own list. The
  agent gauges are the sum over every worker's list. `draining`: the
  agent sent DISCON; the conn takes no new request and closes once the
  ones in flight end and what is queued for the agent is written
  (`ready` stays true, and it counts in `conns_ready`).
- `cache`: the verdict cache (`xngin_cache_zone`).
- Group names and addresses are JSON-escaped; `addr` is the `server`
  argument as written.

**Group counters** (Prometheus labels: `group`, plus the one shown):

| JSON key | Prometheus | counts |
|---|---|---|
| `shed` | `xngin_shed_total` | async request inspections not sent: no conn of the group was ready with a free stream and send-queue room (all down or connecting, stream tables full, or send queues at their mark), or the NOTIFY could not be built or queued (over the agent's max frame size, no memory) |
| `held` | `xngin_held_total` | requests held while no conn of the group was ready yet |
| `held_timeout` | `xngin_held_timeout_total` | held requests whose `xngin_timeout` ran out while held |
| `tap_sent` | `xngin_tap_total{result="sent"}` | async response taps opened (NOTIFY queued); every truncated tap is one of them |
| `tap_dropped` | `xngin_tap_total{result="dropped"}` | taps skipped, never opened (see *Async response tap*) |
| `tap_trunc_cap` | `xngin_tap_truncated_total{reason="cap"}` | taps ended `LAST\|TRUNCATED` at `xngin_res_body_max`: expected |
| `tap_trunc_file` | `xngin_tap_truncated_total{reason="file"}` | ... at file-backed bytes (`sendfile`): a config matter; also a copy at the upstream input that ended with fewer bytes than the upstream declared, or a `FULL_BODY` tap whose upstream input could not be hooked (no memory, or nginx ended the upstream before its input filter init) |
| `tap_trunc_queue` | `xngin_tap_truncated_total{reason="queue"}` | ... where the next frame would pass the tap share of the send queue: the agent reads too slowly, body bytes it should have had are lost |
| `tap_trunc_timeout` | `xngin_tap_truncated_total{reason="timeout"}` | ... still open at `xngin_tap_timeout` |
| `tap_trunc` | — | the sum of the four |
| `control_dropped` | `xngin_control_dropped_total` | agent CONTROL ops dropped: over `control_rate`, a frame with an entry that does not decode, a ban the ban store had no room for, or a ban whose `ip`/`ja4` is over 256 bytes |

A truncated tap counts one reason: the one that ended it, except that a
final frame dropped for send-queue room counts as `queue` whatever cut
the copy (the agent lost bytes it would have had). A tap whose `LAST`
could not be queued ends with `ABORT` and counts no reason. A tap that
ends without `LAST` (the request ended first, the agent sent ABORT or a
verdict, or its conn was lost) stays in `tap_sent` and has no counter
of its own; `$xngin_tap` shows it per request, as `aborted`, or as
`done` when a verdict ended it.

**Agent gauges** (labels `group`, `agent`, plus the one shown), summed
over every worker:

| JSON key | Prometheus | value |
|---|---|---|
| `conns_ready` | `xngin_agent_conns{state="ready"}` | conns past AGENT_HELLO |
| `conns_down` | `xngin_agent_conns{state="down"}` | conns waiting to reconnect. A conn that is connecting or in its handshake is neither ready nor down, so ready + down can be less than the configured conns |
| `streams` | `xngin_agent_streams` | open streams |
| `queued_bytes` | `xngin_agent_queued_bytes` | frame bytes queued to the agent and not yet written to the socket (the `conns` `out_bytes`, summed) |

**Prometheus** (`xngin_status prometheus;`): the families above, then,
with `xngin_cache_zone`, `xngin_cache_hits_total`,
`xngin_cache_misses_total` and the gauge `xngin_cache_entries` (no
labels). Every family has `# HELP` and `# TYPE`; counters end in
`_total`. Label values escape `\`, `"` and newline. A group that lists
the same address twice gets one series for it, the sum of both (JSON
lists each). The per-worker `conns` list and `worker` are JSON only.

```text
# HELP xngin_tap_truncated_total Response taps that ended truncated, by reason: cap (xngin_res_body_max), file (a file-backed buffer, or no upstream bytes for the tap), queue (no room in the send queue), timeout (xngin_tap_timeout).
# TYPE xngin_tap_truncated_total counter
xngin_tap_truncated_total{group="waf",reason="cap"} 5
xngin_tap_truncated_total{group="waf",reason="file"} 0
xngin_tap_truncated_total{group="waf",reason="queue"} 2
xngin_tap_truncated_total{group="waf",reason="timeout"} 0
# HELP xngin_agent_conns Agent connections of all workers: ready (past AGENT_HELLO) or down (waiting to reconnect).
# TYPE xngin_agent_conns gauge
xngin_agent_conns{group="waf",agent="unix:/run/xngin/waf.sock",state="ready"} 8
xngin_agent_conns{group="waf",agent="unix:/run/xngin/waf.sock",state="down"} 0
```

The endpoint works the same on Angie, which can also serve these
numbers itself (below). A scrape config and alert examples:
`docs/examples.md` §12.

**Angie API and Prometheus.** On Angie with its API tree (built by
default; its `api` or `metric` module enables it) the module also adds
the instance-wide part of `xngin_status` to the tree, under
`/status/http/xngin/`:

```text
/status/http/xngin/
  groups/<group>/
    shed, held, held_timeout, control_dropped
    taps/              sent, dropped
    taps_truncated/    cap, file, queue, timeout
    agents/<address>/
      conns/           ready, down
      streams, queued_bytes
  cache/               hits, misses, entries   (with xngin_cache_zone)
```

Values are those of the tables above (`taps/sent` is `tap_sent`,
`conns/ready` is `conns_ready`; no `tap_trunc` sum), keyed by group
name and `server` address as written. A group shown as
`"stats":false` keeps only its `agents`, an agent shown so has no key,
and an address listed twice is one key with the sum. `conns` here is
the summed gauges; the per-worker list is in `xngin_status` JSON.
Reloads act as on `xngin_status` (but see **`master_process off`**
above).

`module/prometheus_xngin.conf` holds `prometheus_template xngin`, one
entry per `xngin_status prometheus` family (same names, labels, types
and HELP). Copy the file next to Angie's configuration and include it
as is rather than copying entries into another template: it changes
with the module and is tested against `xngin_status`. It needs Angie's
`prometheus` module and PCRE (both in a default build); the `api`
location is only for reading the tree as JSON.

```nginx
include /etc/angie/prometheus_xngin.conf;   # http block; copied from module/

location /status/   { api /status/;     allow 127.0.0.1; deny all; }   # optional
location = /metrics { prometheus xngin; allow 127.0.0.1; deny all; }
```

`prometheus xngin;` returns the samples of `xngin_status prometheus`
(which stays available), within the limits below. The text differs: a
leading `# Angie Prometheus template "xngin"` comment, `# HELP` and
`# TYPE` only for families with samples, `Content-Type: text/plain`.

Limits, from how Angie builds paths and series:

- `"`, `\` or a newline in a group name or address: no series in
  `prometheus xngin;` (Angie copies label values unescaped, and one bad
  line fails the scrape). The API JSON and `xngin_status` show it.
- `/` in a group name: the group is left out of the API tree, since
  Angie joins keys with `/` (`x/agents/unix:/d` would read as an agent
  of group `x`). Read it through `xngin_status`.
- The empty group name has series (`group=""`) but no GET path: the
  API skips empty segments, so `/status/http/xngin/groups//shed` names
  a group `shed`. Read it through `groups`.
- A `unix:` address with `/` keeps its slashes in the key, so a GET
  naming it is a 404; read it through its group or `agents`. Other
  addresses read by name.
- A series whose template path
  (`/http/xngin/groups/<group>/agents/<address>/conns/ready`) is over
  2048 bytes is not rendered.

nginx and freenginx have no API tree; there `xngin_status` is the
endpoint.

**Which response bodies the async tap sees.** The module never reads a
file for the tap; it copies bytes nginx holds in memory, from one of
two places (see *Async response tap*): where nginx reads a buffered
body from the upstream, or where the response goes to the client.

| response | body tapped | how it shows |
|---|---|---|
| proxied, buffered (the default): kept in memory, spilled to `proxy_temp_path` for a slow client, a cacheable cache miss (`proxy_cache_bypass` refill too), `proxy_store`; `fastcgi_pass`, `uwsgi_pass`, `scgi_pass` alike | in full, up to the cap, as nginx reads it from the upstream | `LAST`; past the cap `LAST\|TRUNCATED`, `tap_trunc_cap` |
| the same requested with `Range` that nginx answers itself (a cache miss, `proxy_force_ranges on`) | the upstream body from byte 0, up to the cap, not the client's window | NOTIFY flag `FULL_BODY`; then as above |
| proxied with `proxy_buffering off` or `X-Accel-Buffering: no`, gRPC, memcached | in full, up to the cap, as it goes to the client | as above; also `LAST\|TRUNCATED` at `xngin_tap_timeout`, `tap_trunc_timeout` |
| cache `HIT`, `STALE`, `UPDATING`, `REVALIDATED` (also in a location with `proxy_buffering off` or `proxy_no_cache`), static files, `X-Accel-Redirect` or `error_page` to a file | under TLS without kTLS, with `sendfile off` or a body-rewriting filter: in full, up to the cap, as it goes to the client. With `sendfile on` without TLS or with kTLS: no | in full: as above. Else: headers, empty `LAST\|TRUNCATED`, `tap_trunc_file` |
| subrequests (SSI includes, `mirror`, background cache update) and responses assembled by `slice` | not tapped | no stream, no counter (`slice`: a warning once per worker) |

Under TLS without kTLS (HTTP/2 and HTTP/3 included) nginx reads every
file body into memory itself before its body filters (`sendfile`
cannot send through userspace TLS); `sendfile off`, a `directio` file
and a body-rewriting filter (`gzip`, `gunzip`, `sub_filter`, `ssi`,
`charset` recoding) have it do the same. With plaintext HTTP/1.x, h2c
or kTLS and `sendfile on`, nginx passes the file on as is, and the tap
ends there with reason `file`.

To inspect every response body:

- `sendfile off` for the locations that serve cache hits and static
  files: nginx reads them into memory as the client takes them, and
  the tap copies them up to the cap. The client is then sent the body
  from memory, not with `sendfile`. Proxied bodies need nothing: a
  buffered one is copied at the upstream input, a streamed one is in
  memory anyway.
- `xngin_response on` (hold) on the locations that need it. It holds
  and inspects every response it can hold, cache hits included, at the
  cost of holding the response until the verdict. A body over
  `xngin_res_body_max` follows `xngin_res_oversize` (the default `pass`
  releases it uninspected); *Uninspectable response shapes* lists the
  other exceptions, among them filter-finalized error pages, which the
  agent sees headers-only (with no agent ready they follow the fail
  policy).
- `proxy_buffering off` on a proxied location keeps a body streamed
  from the upstream in memory, and it is tapped up to the cap. It is
  not needed for the tap (a buffered body is copied at the upstream
  input) and costs more than it gives: nginx then reads the upstream
  at the client's pace (see the limits below), and the location no
  longer fills the cache. It still looks the cache up: with
  `proxy_cache` on a zone another location fills, a hit is sent from
  the cache file like any hit. An upstream that answers
  `X-Accel-Buffering: yes` turns buffering back on for that response,
  which is then copied at the upstream input.
- `proxy_no_cache` with `proxy_cache_bypass` on the same condition,
  where hits must be inspected as fetched from the upstream: the
  matching requests skip the cache lookup (`proxy_cache_bypass`) and
  are not stored (`proxy_no_cache`), so each is fetched and copied at
  the upstream input. `proxy_cache_bypass` alone refetches the body,
  which is tapped, but stores it, and other requests get the hit.

Limits of the async tap:

- A copy made as the response goes to the client follows the client:
  a non-buffered response (`proxy_buffering off`, `X-Accel-Buffering:
  no`, gRPC, memcached) and a file body nginx reads into memory
  (`sendfile off`, TLS without kTLS) stay client-paced, so a client
  that reads slowly enough keeps the tap open past
  `xngin_tap_timeout`, which ends it `LAST|TRUNCATED`
  (`tap_trunc_timeout`).
- `proxy_max_temp_file_size 0` stops the spill to a temp file: nginx
  then reads a non-cacheable upstream body only as fast as the client
  takes it, which couples the upstream-input copy to the client again,
  with the same timeout. Leave it at its default under async.
- A `Range` tapped from byte 0 (`FULL_BODY`) carries the first
  `xngin_res_body_max` bytes of the upstream body: a client window past
  the cap is not in the copy.

Hold reads the whole body before the client gets any of it.

**Responses and `proxy_cache`** (`fastcgi_cache`, `uwsgi_cache` and
`scgi_cache` alike).

- `xngin_response async` never changes what nginx stores or serves. It
  taps a cache miss where nginx reads it from the upstream, before
  nginx writes it to the cache temp file, and an answer from the cache
  file (`$upstream_cache_status` `HIT`, `STALE`, `UPDATING`,
  `REVALIDATED`) as it goes to the client, like a static file: on a
  connection where nginx uses `sendfile` (no TLS, or kTLS) the agent
  gets the headers and an empty `LAST|TRUNCATED`, counted in
  `tap_trunc_file` (see *Which response bodies the async tap sees*).
- `xngin_response on` holds a cached body like any other response: a
  response the location inspects is inspected when it is fetched, and
  every hit through a held location that hold inspects is inspected
  again and gets a fresh verdict, which may differ from the one at
  fetch time when the request or the agent's policy differs. A hit hold does not inspect at all
  (over the cap under `xngin_res_oversize pass`, a type outside
  `xngin_response_types`) gets no verdict. nginx stores the upstream
  body once it has read all of it. A response the module passes
  uninspected or answers in place of before that point is not stored:
  a body over `xngin_res_body_max` under `xngin_res_oversize pass`
  (declared, whether or not an agent can take it; or found mid-body), the
  `xngin_fail` policy at header time (either fail mode: no agent can
  serve, the NOTIFY cannot be sent, or a declared length over the cap
  under `xngin_res_oversize fail`), a deny, redirect or replacement
  verdict that comes while the body is still downloading (also an
  allow whose 204 or 304 status ends the response at its headers: the
  module then stops the upstream), the agent conn lost
  mid-download, and a request verdict that replaces the body
  (`res-body`). nginx then deletes the cache temp file (of a
  `proxy_cache_bypass` fill too) and releases the entry, so a
  `proxy_cache_lock` waiter fetches it itself.
  An outcome known only after the body ended is stored as fetched: an
  allowed response, a verdict on the complete body (deny included), and
  the `xngin_fail` policy when the verdict does not come.

**Invariant exceptions**: responses stored, and then served from the
cache, without a complete inspection. The module does not mark them;
the general tap counters are the only trace.

- Under async, the hits of a stored response on a connection where
  nginx uses `sendfile`: the miss was tapped as fetched, its hits get
  their headers only (`tap_trunc_file`).
- An async tap that did not finish: `xngin_tap_timeout`, the send-queue
  mark, a tap skipped for lack of room (`tap_dropped`), the agent conn
  lost, the request aborted. The response is stored as fetched; its
  hits are tapped like any other response.
- A cache miss requested with `Range` that nginx ranges itself (the
  upstream sends `Accept-Ranges`): nginx fetches and stores the whole
  body, and the tap copies it from byte 0 (`FULL_BODY`), up to
  `xngin_res_body_max`; the stored body past the cap is not tapped,
  and neither is a client window past it.
- Under async, a request verdict that replaces the body (`res-body`):
  the upstream body is fetched and stored, but not tapped.
- Responses a location does not inspect at all are stored and served
  exactly as without xngin: types outside `xngin_response_types` and
  responses assembled by `slice` in both modes; under `xngin_response
  on` also SSE and gRPC bodies and responses of a group whose agents do
  not take response inspection, which pass through unheld.
- Background cache update (`proxy_cache_background_update on`): the
  refresh runs as a subrequest whose body never passes the output
  filters, so the refreshed body is stored uninspected in both modes.
  Held hits inspect it. With `proxy_cache_background_update off` the
  request that finds the entry expired fetches it and is inspected as
  a miss.
- Fills whose body never reaches the client: a `HEAD` nginx converts
  to `GET` (`proxy_cache_convert_head on`, the default) and a
  conditional request nginx answers `304` while it stores the upstream
  `200`. The body is stored uninspected; a held location inspects it on
  its first hit.
- The `xngin_fail` policy of a held response that runs after the body
  ended (the verdict did not come) leaves the body stored uninspected;
  held hits inspect it again.
- A location without xngin (or with `xngin_response off`) that shares
  the zone and key serves whatever is stored, a body a held location
  denies included, and stores what it fetches uninspected. Give
  inspected locations a zone or key of their own.

## Agent group directives

| directive | default | notes |
|---|---|---|
| `server <addr>` | — | `unix:/path` or `host:port` (valid UTF-8); `weight=` (1–256), `max_streams=` (1–65536, overrides the group's), `backup`, `resolve` params. `backup` conns are only used when no primary agent is ready. `resolve` re-resolves the hostname on `resolve_interval` via the nginx `resolver` |
| `balance hash <complex>` | — | sticky pick by a per-request key (e.g. `balance hash $binary_remote_addr;`): the key maps to an **agent**, then a live conn on it — `keepalive` conns of one agent share its bucket and a downed agent only remaps its own keys |
| `resolve_interval <t>` | 30s | re-resolution period for `resolve` servers |
| `keepalive n` | 2 | conns per worker per weight unit (1–64). Every worker opens `keepalive` × `weight` conns per server, summed over all groups; the sum must stay below `worker_connections` (`nginx -t` fails otherwise) |
| `control_rate n\|off` | off | the most agent CONTROL frames (bans, unbans) a conn applies per second; the rest are dropped and counted in `xngin_status` `control_dropped`. Each ban is applied under the ban zone's mutex, which every worker's ban lookups share. The limit is per conn: an agent's total is `n` × its conns (`keepalive` × `weight` per worker) |
| `ping_interval t` | 10s | health/RTT probe (min 1s) |
| `max_streams n` | 4096 | per-conn cap on open streams, 1–65536. Sent in ENGINE_HELLO; the conn uses the smaller of it and the agent's AGENT_HELLO `max-streams`. Each conn's stream table has a power of two ≥ 2 × `max_streams` slots of 16 B: 128 KiB at 4096 |
| `send_queue <size>` | 4 × max-frame-size × max_streams, at most 32 MiB | per-conn cap on memory held by queued frames (allocated packet size, not payload bytes): a conn over it takes no new stream (blocking requests run `xngin_fail`, async ones are shed) and answers no agent PING |
| `ssl on` | off | TLS transport to agents (§SPEC 1.1); engine connects as the TLS client |
| `ssl_trusted_certificate <path>` | — | CA bundle verifying agent certs. **Required** with `ssl on`; the handshake fails on unverifiable agent certs |
| `ssl_certificate <path>` | — | engine client certificate → mutual TLS. Requires `ssl_certificate_key` |
| `ssl_certificate_key <path>` | — | private key for `ssl_certificate` |
| `ssl_server_name <name>` | — | expected agent hostname: sent as SNI and verified against the cert SAN/CN. IP literals (`10.0.0.5`, `[::1]`) skip SNI and are matched against the cert's iPAddress SANs |

`ssl` requires nginx built `--with-http_ssl_module`. TLS over Unix
sockets is legal but pointless for same-host deployments; it's meant
for TCP agents. For FIPS-validated crypto (FedRAMP), build nginx
against an OpenSSL FIPS provider.

## Server context (TLS)

Requires nginx built `--with-http_ssl_module` and OpenSSL >= 1.1.1.

| directive | default | notes |
|---|---|---|
| `xngin_tls_inspect on\|off` | off | capture the ClientHello on this server's SSL_CTX: raw bytes and a computed JA4 are stored per connection and forwarded in the NOTIFY (`ch-raw`, `ja4`). Set on the **default server** of each `listen` — the callback runs before SNI switching |
| `xngin_h2_inspect on\|off` | off | capture the HTTP/2 connection fingerprint (`h2-fp`, Akamai format: SETTINGS pairs, connection WINDOW_UPDATE, PRIORITY frames, pseudo-header order) and the HTTP/3 stream fingerprint (`h3-fp`: `settings|ctrl_frames|uni_types|qpack|pseudo_header_order|huff`, including post-SETTINGS control-frame types, unidirectional stream-type ordering, the first QPACK field-section prefix/representation mix, and QPACK Huffman-use classification (`all`/`none`/`if_shorter`/`mixed`, or `u` when unknown)) by teeing connection bytes. GREASE settings (any `0x?a?a` in h2, high nibbles independent; `0x1f*N + 0x21` in h3) render as the bare token `GREASE` instead of an `id:value` pair, as do h3 GREASE frame and stream types, so browser fingerprints are stable across connections. Independent of `xngin_tls_inspect`; covers TLS (h2 via ALPN), cleartext h2c prior-knowledge, and QUIC listeners. Set on the **default server** of each `listen` |
| `xngin_tcp_inspect on\|off` | off | Linux only: sets `TCP_SAVE_SYN` on the listener and reads `TCP_SAVED_SYN` per accepted connection — emits the client's TCP-stack fingerprint `ja4t` (`$xngin_ja4t`, NOTIFY `ja4t`) and the SYN-TTL-derived half of `ja4l`. One server's flag covers every server sharing the `listen` address. MPTCP listeners (`listen ... multipath`) take no `TCP_SAVE_SYN` and are skipped. Independent of `xngin_tls_inspect` (works on cleartext too) |
| `xngin_tls_deny <ja4>` | — | repeatable; aborts the TLS handshake (`illegal_parameter` alert) when the computed JA4 matches. Local/synchronous — no agent round-trip |

## Variables

| variable | value |
|---|---|
| `$xngin_action` | allow / deny / redirect |
| `$xngin_score` | agent score (int) |
| `$xngin_reason` | agent reason string |
| `$xngin_error` | timeout / down / proto / oversize (hold: over `xngin_res_body_max` under `xngin_res_oversize fail`) / range (hold: the upstream's `206` to the client's `Range` under `xngin_res_range fail`) / repl (a response replacement body over `xngin_res_body_max`, or no memory for it) / repl-too-big, repl-alloc (a request replacement body over `xngin_body_max`, or no memory for it) / error (no memory to apply a response verdict or to hold a response) (empty when clean). After an internal redirect (`error_page`, `try_files`) it keeps the error of the step before the hop, unless the new location's own step sets one; the other `$xngin_*` variables read the new location alone |
| `$xngin_agent_rtt_us` | engine↔agent round-trip, microseconds |
| `$xngin_encode_us` | engine CPU: NOTIFY/BODY encode + queue, microseconds |
| `$xngin_syscall_us` | time inside agent-conn send/recv calls (incl. TLS record I/O), microseconds |
| `$xngin_agent_us` | rtt minus attributed recv time ≈ agent-side wait (agent CPU + propagation + wakeup), microseconds |
| `$xngin_cache` | hit / miss / bypass / disabled |
| `$xngin_ja4` | JA4 fingerprint of the ClientHello, when `xngin_tls_inspect` is on (also computed when a JA4 consumer exists — `xngin_tls_deny`, a reachable group, or a referenced `$xngin_ja4`/`$xngin_ja4one` var) |
| `$xngin_ja4t` | JA4T TCP-stack fingerprint from the saved SYN, when `xngin_tcp_inspect` is on (Linux) |
| `$xngin_ja4l` | JA4L latency/TTL measurement, when `xngin_tls_inspect` (TLS CH→Finished span) and/or `xngin_tcp_inspect` (SYN TTL) contributed |
| NOTIFY `fp-skipped` | comma-joined names of fingerprints that were configured but could not be produced — `ch-raw`, `ja4`, `ja4l`, `quic-tp`, `h2-fp`, `h3-fp`. Causes: capture-window overflow (h2 >8KB, h3 >2KB, CH >64KB), or QUIC on an OpenSSL build without the QUIC API (nginx's per-SSL compat callback shadows the message hook — `quic-tp`/`quic-tps` are still captured via the `SSL_client_hello` accessor there) |
| `$xngin_h2fp` | HTTP/2 connection fingerprint (Akamai format), when `xngin_h2_inspect` captured it |
| `$xngin_h3fp` | HTTP/3 fingerprint, when `xngin_h2_inspect` captured it |
| `$xngin_agent` | agent URL that served the last decision (failover-visible in access log) |
| `$xngin_tap` | outcome of the request's async response tap (`xngin_response async`): `done` (the whole body went out with `LAST`; a response without a body is complete with the NOTIFY alone, no BODY frame; or the agent ended the tap with a verdict, without `LAST`); `trunc_cap`, `trunc_file`, `trunc_queue`, `trunc_timeout` (`LAST\|TRUNCATED` and why, as the `tap_trunc_*` counters); `dropped` (skipped, counted in `tap_dropped`); `aborted` (ended without `LAST`: the request ended first, a frame could not be queued, the agent sent ABORT or its conn was lost); `sent` (open; a log never shows it: a tap still open when the request ends is ended before the access log runs, `aborted`, or `done` when it copies at the upstream input and the upstream body has ended). Not found (`-` in a log) when the request had no tap: no `xngin_response async`, a type outside `xngin_response_types`, an untapped response (HEAD, 304, …), or a response whose header did not go out. Taps run on the main request only, so it is not found in a subrequest. Meant for `log_format`; read elsewhere, its value depends on when it is read |
| `$xngin_<name>` | any key from verdict `vars` (e.g. vars `rule` → `$xngin_rule`); response-stream vars also land here |

## Verdict fields

| field | type | effect |
|---|---|---|
| `action` | STR | `allow` / `deny` / `redirect` (required) |
| `status` | INT32 | deny status (default 403); on response streams, status override |
| `body` | BIN/STR | deny body |
| `content-type` | STR | deny body type |
| `location` | STR | redirect target |
| `hdr-set` / `hdr-unset` | KVL / STRLIST | request headers set/stripped upstream |
| `req-body` | BIN/STR | replace upstream-bound request body (needs `xngin_body_inspect`) |
| `res-hdr-set` / `res-hdr-unset` | KVL / STRLIST | response headers set/stripped toward the client |
| `res-body` | BIN/STR | replace the response body (C-L/ETag cleared) |
| `vars` | KVL | exposed as `$xngin_<name>` |
| `cache-ttl` | UINT32 | verdict cache seconds |
| `body-stream` | UINT/TRUE | on `allow`: keep the decision stream open; the agent streams the replacement body back as BODY frames on the same sid ending with LAST (works on request and response streams; for payloads that don't fit one frame) |
| `reason` / `score` | STR / INT32 | `$xngin_reason` / `$xngin_score` |

On `http-response` streams the `res-*` fields, `vars`, `reason`, `score`
and `action deny`/`redirect` apply; `hdr-*`, `req-body` and `cache-ttl`
are ignored (the upstream exchange is already done).

## CONTROL ops (agent → engine)

When the engine advertises `CAP_PUSH` (it always does), agents may send
CONTROL frames on even sid 2 — no stream, no reply, local enforcement:

| op | fields | effect |
|---|---|---|
| `ban-ip` | `ip`, `ttl` (s, default 300, max 86400) | requests are rejected with 403 — but only in locations whose `xngin_group` chain includes the pushing group |
| `ban-ja4` | `ja4`, `ttl` | TLS ClientHello carrying the JA4 is aborted — only on servers whose locations use the pushing group (requires `xngin_tls_inspect` there) |
| `cache-drop` | `key` | evicts the verdict-cache entry for the raw `xngin_cache_key` value — only when the entry was stored by the pushing group |

CONTROL frames are ignored until the conn's AGENT_HELLO completes. With
`control_rate` set, a conn applies at most that many CONTROL frames per
second and drops the rest; a frame with an entry that does not decode is
dropped as a whole; a ban the store has no room for is dropped too (a full store evicts the soonest-expiring ban
of the same kind first), and so is a ban whose `ip` or `ja4` is over 256
bytes. Dropped ops count in `xngin_status` `control_dropped` and are
logged at `warn` (an oversized key at `info`), at most once a second.

Bans live in `xngin_ban_zone` when configured (cross-worker) or
per-worker otherwise; they expire at `ttl` (capped at one day).

## nginx forks

The module builds against Angie and freenginx as against nginx (see
the README for the verified versions). freenginx support is
best-effort: CI builds and tests one stable release. Where they behave
differently:

- **Angie, `resolver`.** Angie gives every location without
  `resolver` one that reads `/etc/resolv.conf`. For `server ...
  resolve` the module counts only a resolver with servers listed in
  the config, as on nginx: with none, agents keep their config-time
  addresses and each worker logs a warning at start. A resolver that
  reads another file (`resolver conf=/etc/xngin-resolv.conf;`) counts.
  A bare `resolver conf;` (or `conf=/etc/resolv.conf`) has the same
  shape as the implicit one and counts as none; list the name servers
  (`resolver 10.0.0.53;` or `resolver 10.0.0.53 conf;`).
- **Angie, `metric ... on=response`.** A response held by `xngin_response
  on` reaches the client below Angie's metric filter, so the
  `response` stage never sees it (allowed, replaced and fail-close
  responses are not counted; status-only denies are). Count at
  `on=end`, the default, which runs with the final status.
- **Angie, `acme_http_port` in address form.** `acme_http_port
  0.0.0.0:80;` plus a `listen 10.0.0.1:80;` without `bind` puts the
  user address on ACME's listener, whose connection handler Angie
  replaces. `xngin_h2_inspect` (h2c) and `xngin_tcp_inspect` then skip
  that listener: no h2 fingerprint and no `ja4t` for that server. Use
  the port-only form (`acme_http_port 80;`, the default) or `listen
  ... bind`.
- **Angie, API and Prometheus.** The status is also in Angie's API
  tree and `prometheus`: *Angie API and Prometheus* under *Status and
  metrics*.
- **freenginx ≥ 1.31.6, named captures.** A named regex capture
  whose name is a writable builtin variable (`(?<limit_rate>...)`)
  sets that builtin through its setter. In a `map` evaluated by
  `xngin_var` under an async response tap, that setter runs when the
  tap evaluates the vars (for `limit_rate`: the client response is
  throttled only because the tap is on). Do not name captures after
  writable builtins in maps that `xngin_var` reads.
- **freenginx.** No 103 Early Hints and no `proxy_pass_trailers`: the
  module's suppression of early hints under `xngin_response on` and
  of upstream trailers on a replaced response have nothing to act on.

## Example

```nginx
location /api {
    xngin_enable on;
    xngin_group waf;
    xngin_fail open;
    xngin_timeout 40ms;
    xngin_body_inspect on;
    xngin_body_max 32k;
    xngin_cache_key $binary_remote_addr;
    proxy_pass http://api;
}
```
