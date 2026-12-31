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
xngin_ip_bans shared:bans:1m;   # CONTROL-pushed ip bans: one zone for
xngin_ja4_bans shared:bans:1m;  # all workers, shared by both kinds
                                # (default: local, per worker)
```

## HTTP context

| directive | default | notes |
|---|---|---|
| `xngin_agent_group name { … }` | — | named pool of agent servers (see §Agent group directives); shareable across vhosts. The name must be valid UTF-8 and at most 256 bytes |
| `xngin_cache_zone name:size` | — | shm zone for the verdict cache; without it `cache-ttl` verdicts are not stored |
| `xngin_ip_bans off\|local[:N]\|shared:name:size` | local | where `ban-ip` bans live (see *CONTROL ops*). `off`: ban-ip ops are dropped. `local`: per worker, at most `N` bans (1–1048576, default 1024), lost on worker respawn and on reload, except a `master_process off` reload that keeps the kind `local`. `shared`: a shm zone of at least 80k seen by all workers; `xngin_ja4_bans` naming the same zone shares its pool, another name keeps the kinds apart |
| `xngin_ja4_bans off\|local[:N]\|shared:name:size` | local | the same for `ban-ja4` bans. With `off` no ban check runs at hello time, so a handshake computes JA4 there only for an `xngin_tls_deny` list |
| `xngin_ban_zone name:size` | — | alias of `shared:name:size` for both kinds; not combinable with `xngin_ip_bans` or `xngin_ja4_bans` |

## Location / server context

| directive | default | notes |
|---|---|---|
| `xngin_enable on\|off` | off | enable request inspection for this location; holding a response (`xngin_response on`, `mode=blocking`) needs it, copying one (`async`) does not |
| `xngin_group name [timeout=] [fail=] [mode=] [if=] [break]` | — | which `xngin_agent_group` to use. **Repeatable**: sequential decision chain — each step runs in order, `allow` advances, `deny`/`redirect` is terminal. Per-step `timeout=` (1ms–10m), `fail=`, `mode=` override the location defaults. The steps of a request are the lines without `if=` and those whose condition holds; `break` on one of them ends the check. A request no line matches is not inspected. See [Request group lines](#request-group-lines) |
| `xngin_response_group name [mode=] [timeout=] [fail=] [if=] [break]` | — | which `xngin_agent_group` gets a response, how and under which condition (http, server, location). **Repeatable**: the first line whose condition holds takes the response, and where it is `async`, each further group with such an `async` line gets a copy too. `mode=`, `timeout=` and `fail=` override `xngin_response`, `xngin_timeout` (a tap's: `xngin_tap_timeout`) and `xngin_fail`. Without a line the responses go to the first `xngin_group`, as `xngin_response` says. Holding a response also needs `xngin_enable on` and `xngin_group`, copying one does not. See [Response group lines](#response-group-lines) |
| `xngin_mode blocking\|async` | blocking | async = fire-and-forget, verdict logged only: it fills `$xngin_action`, `$xngin_reason`, `$xngin_score` and the vars and frees the agent stream; its other fields (deny, headers, bodies) are ignored. An agent that does not answer within `xngin_timeout` (counted from the end of the upload when the body is inspected; a body nginx discards, as a static location does, is not waited for) gets an ABORT (`$xngin_error` = `timeout`). A verdict that arrives after the request has finished is not logged; if the request finishes first, its slot is freed at cleanup, with an ABORT only when the body was still streaming to the agent. In a chain, an async step's verdict counts only until the next step dispatches. With `xngin_response on`, a response verdict that has landed keeps its `$xngin_action`, `$xngin_reason`, `$xngin_score` and `$xngin_agent_rtt_us`; a later async verdict only adds vars. `$xngin_agent_us` sums both verdicts' agent time in either order. The variables fill whenever the verdict lands, so outside `log_format` (`add_header`, `proxy_set_header`, `map`) their value under async depends on timing. Its fields take the same types as a blocking verdict's (SPEC §4.3); an `action` other than `allow`, `deny` or `redirect` leaves `$xngin_action` empty, as on the blocking paths (an earlier step's action is not kept), and a verdict with no `action` leaves it as it was |
| `xngin_timeout 50ms` | 50ms | verdict wait bound, 1ms–10m; `timeout=` of an `xngin_group` step, or of an `xngin_response_group` line for the responses it holds, overrides it. Also bounds the wait for an agent conn that is still connecting when none of the group is ready (worker start, reload): a held request waits up to `xngin_timeout` for a conn, then the normal verdict timeout applies. With `xngin_body_inspect on` the wait does not fail or retry a request while its body still streams to the agent (before its `LAST`); `client_body_timeout` bounds the upload. A streamed request-body replacement or deny page (`body-stream` verdict) under way is the exception: `xngin_timeout` bounds it also while the upload is in flight (see `xngin_fail`) |
| `xngin_fail open\|close` | close | timeout/down: open=proceed, close=503; `fail=` of an `xngin_group` step, or of an `xngin_response_group` line for the responses it holds, overrides it. Its triggers: the verdict wait running out (`timeout`, after one retry); no usable conn or a NOTIFY that cannot be queued (`down`: none ready, every one draining, at its stream limit or over its `send_queue` mark, no memory); the conn closed or the agent's `ABORT` before the verdict (`down`, after one retry); a buffered request body that cannot be read or queued after its NOTIFY (`down`: a temporary-file read error, no memory); a verdict the engine rejects (`proto`); an `allow` whose `hdr-set` or `hdr-unset` finds no memory (`nomem`); and the replacement failures below. A request NOTIFY over the agent's `max-frame-size` is not one: `xngin_head_uninspectable` decides it under either mode. A request that arrives while no conn of the group is ready and one is still connecting waits for it (up to `xngin_timeout`, at most the connecting conns' configured `max_streams` requests) before this applies; when no conn can become ready (agent refused, handshake failed) it applies at once. A blocking step's request stream lost (agent conn closed, or the agent's `ABORT`) while the body still streams to the agent (`xngin_body_inspect on`, before its `LAST`) is not retried: the policy applies once the upload is in (a streamed replacement under way gets the 503, below). Hold mode (`xngin_response on`): `open` passes the held original only until a valid response verdict voids it (deny, redirect, `res-body`, `body-stream`); when a `body-stream` replacement then fails (`xngin_timeout` between replacement frames, agent conn lost, a replacement over `xngin_res_body_max`, a second verdict before its `LAST`, the upstream dying mid-hold after an early `body-stream` verdict, before its `LAST`, while the held body is still at or below `xngin_res_body_max`; over it the hold has stopped collecting, and the replacement or its failure answers) the 503 answers under either mode. A deny without `body-stream`, a redirect or a `res-body` answer goes out at once; only an internal allocation failure while applying it can still end in the 503. A verdict the engine rejects (`$xngin_error` `proto`: missing or unknown `action`, `redirect` without a usable `location`: none, empty, or one with CR/LF/NUL) does not void the original: `open` passes it (the verdict's `res-hdr-set`/`res-hdr-unset` still apply) Request body replacement (`body-stream` on a request verdict): once the engine accepted the verdict, a replacement that fails (`xngin_timeout` between replacement frames, agent conn lost, also while the upload is in flight, a replacement over `xngin_body_max`, a second verdict before its `LAST`, a completed replacement that cannot be put in place, e.g. under `xngin_body_inspect off`) answers the 503 under either mode; `xngin_timeout` bounds the replacement also while the upload is in flight. The original body never goes upstream and a chain stops there: until the replacement is in place no `error_page` hop runs (the 503, or a 413/408/400 from the body read, answers as it is), and `xngin_response` does not inspect the 503. `post_action`, which runs after every request (a deny too), is not covered. Once the replacement is in place a later step's failure gets that step's mode again. A streamed deny page (`body-stream` on a `deny`, request or response) that fails answers the deny status without a body under either mode, never the 503 or a pass (see *Streamed deny pages*). |
| `xngin_body_inspect on\|off` | off | capture request body for agent. BODY frames carry it with the transfer framing removed but not decoded: a `Content-Encoding: gzip` upload arrives gzip-coded, and the request NOTIFY `headers` then always carry its `content-encoding`, whatever `xngin_header_include`/`xngin_header_exclude` say (SPEC §4.1, §4.2). It counts toward `max-frame-size`, which bounds the whole NOTIFY: under nginx's default `large_client_header_buffers 4 8k` one Content-Encoding line is at most 8 KiB, but it pushes the NOTIFY past the default 16 KiB frame when the other fields already take more than the rest, and two such lines are over on their own; an over-cap NOTIFY follows `xngin_head_uninspectable`, whose `trim` never drops `content-encoding` here (nor `content-type`, `content-length` and `transfer-encoding`, which the agent parses the body by) |
| `xngin_ja4h_inspect on\|off` | off | send the per-request JA4H fingerprint (`ja4h`, `ja4h-raw`) in the request NOTIFY. It costs three SHA-256 and a cookie sort per request, so it is off like the other inspections; `off` leaves both fields out, and `$xngin_ja4h` still computes when read. Leave it off behind another proxy, where the fingerprint describes that proxy. The cookie parts (JA4H_c/d) cover at most the first 256 cookie fields in wire order: the count is client-controlled and every field is sorted |
| `xngin_body_max 64k` | 64k | capture cap, applied to declared and streamed (chunked/undeclared) bodies alike; counts the coded bytes as received, the decoded size is the agent's to bound; over-cap bodies follow `xngin_body_uninspectable`. Also raises `client_body_buffer_size` so the body stays in memory. Also caps a streamed request deny page (under `0` every non-empty page fails) |
| `xngin_body_uninspectable deny\|pass` | deny | policy for request bodies that can't be captured in full. `deny`: declared-over-cap → 413 up front; a chunked/undeclared body that grows past `xngin_body_max` → 413 mid-upload. `pass`: the agent gets the first `xngin_body_max` bytes and a `body-truncated`/`BODY TRUNCATED` signal to decide on — except a declared over-cap length when more than one `xngin_group` line matches the request: no capture runs, each step gets a headers-only NOTIFY flagged `body-truncated`. Both apply also when only an async line matches, so a copy that must never refuse a request needs `pass`. A request no line matches has no such limit. See [Request bodies and several lines](#request-bodies-and-several-lines) |
| `xngin_head_uninspectable deny\|pass\|trim` | deny | policy for a request NOTIFY still over the agent conn's negotiated `max-frame-size` after its optional fields are dropped (SPEC §4.1). The engine offers 16 KiB and an agent can only lower it, while nginx's default `large_client_header_buffers 4 8k` admits heads of about 32 KiB; an agent that lowers its cap makes ordinary heads over-cap. Such a NOTIFY is never sent, and this policy decides, not `xngin_fail` (`fail open` does not pass it). `deny`: the request is answered 494, which nginx sends as its own "400 Request Header Or Cookie Too Large" (`error_page 494` catches it, `error_page 400` does not); it is the module's own answer, like the up-front 413: no `100 Continue`, the body is discarded before an `error_page` hop (whose location gets none) unless it was already read for inspection (`xngin_body_inspect on`), in which case an `error_page` proxy hop gets it, as after nginx's own errors once a body is read; the discard happens also when the deny comes from an event (a held request's wake, a retry onto a conn with a lower cap), and `xngin_response` does not inspect it. In an `auth_request` subrequest the client gets auth_request's 500 instead (it accepts only 2xx, 401 and 403), as with the fail-close 503. `pass`: the step is skipped and the request goes on uninspected (a chain's later steps still run). `trim`: whole `headers` entries are dropped, largest first, until the NOTIFY fits; it goes out with `headers-truncated` and `headers-dropped` (the dropped names). Under `xngin_body_inspect on` the headers the agent parses the body by are never dropped (`content-encoding`, `content-type`, `content-length`, `transfer-encoding`; a padded one that does not fit alone gets the deny), and headers `xngin_header_include`/`xngin_header_exclude` leave out are not candidates; with nothing left to drop and the NOTIFY still over, the request is denied as under `deny`. The dropped headers are not inspected: an agent that ignores `headers-truncated` sees the request without them (for it `trim` works like `pass`, and rules keyed on a header's absence are misled), so an agent with header rules must treat `headers-truncated` as deny, as it does `body-truncated` (the Go SDK's `Request.HeadersTruncated`, the Rust SDK's `Request::headers_truncated`; the example agents do). An async step over the cap is shed under every mode (under `trim` only when the trimmed NOTIFY still does not fit). Every case logs one `info` line with the frame size, the cap and the agent, counts once in the group's `head_oversize` ([metrics](metrics.md)) and sets `$xngin_error` to `head-oversize`, a trim that fit included |
| `xngin_body_replace on\|off` | on | contract that the agent may send `req-body`. `on` keeps the body in one contiguous buffer (`request_body_in_single_buf`) so it can be swapped; `off` skips that allocation and streams BODY frames as copies — a violating `req-body` is ignored with a warning (the original body goes upstream), and a `body-stream` allow is taken as a plain `allow`. A `body-stream` deny still streams its page |
| `xngin_upload_drain on\|off` | on | `on` (default) reads the client upload to completion before answering a verdict, preserving keep-alive. `off` answers deny/redirect verdicts that arrive mid-upload immediately and closes the connection (keep-alive off + lingering close). A stream lost while the body still streams to the agent (agent conn closed or `ABORT`) waits for the upload under either setting; `xngin_fail` applies then. A deny with a streamed page answers once the page's `LAST` lands: under `off` the upload goes on being read until then, and the connection closes after the answer when the upload is still in flight at that `LAST` (an upload already read keeps it) |
| `xngin_cache_key $expr` | — | engine-side cache key template (complex value, e.g. `$binary_remote_addr`). Used only in a location with one `xngin_group` line, for the requests that line matches |
| `xngin_response off\|on\|async` | off | send the response to the agent as a second `http-response` stream (status + headers + body) (http, server, location). It is the mode of the `xngin_response_group` lines without `mode=`, and of the first `xngin_group` where there is no line; `off` also ends the inherited lines with `mode=` (see [Response group lines](#response-group-lines)). `on` (hold): hold the response until the agent's verdict, which may rewrite or deny it; needs `xngin_enable on` and `xngin_group`. `async` (tap): copy the first `xngin_res_body_max` body bytes to the agent while the response goes to the client unchanged; no verdict is awaited (see *Async response tap*). BODY frames carry the body undecoded, before nginx's own later output filters (`gzip`, `gunzip`, `sub_filter`, SSI, …) — agents decode `Content-Encoding` themselves and own the undecodable/over-decoded-size policy (SPEC §4.5). Requires the agent to negotiate `CAP_RESP` (a tap also `CAP_ASYNC`, and `CAP_BODY` for a body). When no connection can take the response, a hold passes it through if every connection to every agent of the response group completed its last handshake without `CAP_RESP` and one of them is up; otherwise (a connection that negotiated it is down or saturated, one has not completed a handshake since the worker started — a backup agent that is never up, a slower agent right after a reload — or none is up) it runs `xngin_fail`, except for a body declared over `xngin_res_body_max` under `xngin_res_oversize pass`, which passes. A tap no agent can take counts `tap_dropped`. Main-request responses only: subrequest output (SSI includes, addition-module bodies, `mirror` subrequests) is not inspected — the agent sees the pre-SSI template. `nginx -t` warns in a location where it has no effect (no group; `on` without `xngin_enable on` or without `xngin_group`; every inherited line has its own `mode=`) |
| `xngin_tap_timeout <time>` | 10s | `xngin_response async`: a tap still open this long after its NOTIFY ends `LAST\|TRUNCATED` with the bytes already sent (`LAST` when it copies at the upstream input and the upstream body has ended), freeing its stream; the client response is not affected. 1ms–10m; `timeout=` of an `xngin_response_group` line overrides it for the responses the line copies (server, location) |
| `xngin_res_body_max 64k` | 64k | response body capture cap for `http-response`, applied to WIRE bytes (before any `Content-Encoding` decode — the decoded-size bound is the agent's job). Hold: larger bodies follow `xngin_res_oversize` (never truncated). Async: the bytes copied to each group that takes the response; a longer body ends the copy with `LAST\|TRUNCATED`. Also caps a streamed response deny page |
| `xngin_res_oversize pass\|fail` | pass | hold mode: policy for responses over `xngin_res_body_max` — declared Content-Length and undeclared-length bodies growing past the cap mid-download. `pass`: release uninspected. `fail`: run the `xngin_fail` policy (503 under `fail close`, pass-through under `fail open`). While an early `body-stream` replacement is due, neither applies: the original's over-cap rest is discarded and the replacement goes on (a failure of the replacement gets the 503 under either `xngin_fail` mode). While an early deny page is due the rest of the original is discarded as it arrives, whatever its size |
| `xngin_res_range strip\|pass\|fail` | strip | hold mode: the client's `Range`. `strip`: not forwarded upstream where a response can be held, so a held body is the whole body (unless the upstream answers `206` unasked). `pass`: forwarded; the upstream's `206` to it passes uninspected under every `xngin_fail` mode and agent state, so any client can skip response inspection (`Range: bytes=0-` gets the whole body as one `206`). `fail`: forwarded; the upstream's `206` to it runs the `xngin_fail` policy where it would be held or passes only for its declared length, with `$xngin_error` = `range` (`down` or `oversize` when dead agents or `xngin_res_oversize fail` decide first; 503 under `fail close`; under `fail open` it passes, as under `pass`). A held `200` ignores `Range` in all three; with `proxy_cache` nginx leaves `Range` out of a cacheable request unless `proxy_set_header Range` puts it back, and forwards one at or past `proxy_cache_max_range_offset`, which makes the request uncacheable (see *Hold side effects*). (server, location) |
| `xngin_var <name> <complex>` | — | repeatable; evaluates an nginx variable/expression per request and ships it as `vars` in both NOTIFYs (e.g. `xngin_var tenant $ssl_client_s_dn;`). For a request that no step inspects (a location without one, or no `xngin_group` line matches), an async tap evaluates them when the response header is sent and does not keep the values for the rest of the request, except `$request_id`; a third-party variable that generates a new value on each evaluation can differ between the tap and the log, and between the copies of one response |
| `xngin_header_include <name> …` | — | header allowlist for NOTIFY `headers`/`req-headers` KVLs (several names per directive, repeatable; when set, only listed names are sent; a level with its own list replaces the inherited one). The response `headers` KVL always carries `content-encoding` when the response has one, listed or not, and so does the request `headers` KVL under `xngin_body_inspect on` — BODY frames carry the coded body and the agent needs it to decode them; on the response side one added by `add_header` or a filter after xngin is not seen (SPEC §4.1, §4.5). Without body inspection the request `headers` follow the list; `req-headers` in the response NOTIFY always does |
| `xngin_header_exclude <name> …` | — | header blocklist (several names per directive, repeatable; a level with its own list replaces the inherited one); use to strip `cookie`, `authorization`, etc. before they cross to remote agents. Excluding `content-encoding` does not remove it from the response `headers` KVL when the response has one, nor from the request `headers` KVL under `xngin_body_inspect on`; it removes it from the request `headers` KVL without body inspection, from `req-headers` and from `ja4h-raw` (limits: SPEC §4.1, §4.5) |
| `xngin_internal on\|off` | on | governs access-phase inspection of subrequests and internal redirects: `on` (default) inspects them like main requests; `off` skips them — prevents double-counting rate-limit decisions on `error_page`/`try_files` hops. Under `off` the main request is inspected, also after a `rewrite` that lets it reach the access phase (`last`, `break` or no flag, at server or location level); skipped are internal redirects of any origin (e.g. `error_page`, a `try_files` fallback, `index`, `X-Accel-Redirect`, a named location, `post_action`, njs `r.internalRedirect()`), also when the new location rewrites the request again, and subrequests (`auth_request`, `mirror`, SSI includes). Under either value a `rewrite … redirect\|permanent` or a rewrite-phase `return` answers before the access phase, so that request is not inspected. `off` assumes the location before the hop already inspected the request: one that reaches an xngin location only through a hop from a location without xngin is never inspected. The same goes for a request that no `xngin_group` line of the location before the hop matched ([`if=`](#request-group-lines)): the hop's location does not check its own lines, blocking ones without `if=` included. `xngin_enable` at server level closes the first gap, and only for requests that reach the access phase: an `error_page` hop out of a rewrite-phase `return` still leaves the request uninspected. A skipped hop keeps the response handling of its target location, as under `on`: the same hold eligibility (an `xngin_response on` target holds the response; a `post_action` response is header-only and never held) and `Range` handling per `xngin_res_range`. The main request is told from a hop by a mark set in the post-read phase; a third-party post-read handler that runs before it and ends the phase (returns `NGX_OK`) makes `off` skip rewritten requests too. Subrequest *output* is never response-inspected regardless (see `xngin_response`), and a subrequest's verdict `res-hdr-set`, `res-hdr-unset` and `res-body` apply to no response |
| `xngin_status [json\|prometheus]` | — | installs a status content handler on its location (server, location): the instance-wide group counters, agent gauges and verdict-cache counters, as JSON (no argument or `json`, also this worker's agent conns) or in the Prometheus text format (`prometheus`). See [metrics.md](metrics.md). Usage: `location = /xngin-status { xngin_status; }` |

**`proxy_request_buffering` interaction**: when `xngin_body_inspect` is
on, the engine performs its own buffered body read for a blocking step
(the agent verdict must precede upstream delivery, so upstream streaming
can't start early) and for a request with several steps, async ones too
(except a declared length over `xngin_body_max` under
`xngin_body_uninspectable pass`, which it does not read, see
[Request bodies and several lines](#request-bodies-and-several-lines)).
`proxy_request_buffering off` therefore doesn't avoid the capture buffer
there — it only takes effect for uninspected requests, for a request
whose only step is async (its body is copied as nginx passes it on), or
after an `allow` releases the body upstream.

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
held (agent unreachable under `xngin_fail open`, every agent of the
response group negotiated without `CAP_RESP`, `xngin_response` off or
`async`) still store normally.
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
  Before that the page is checked like any response: an agent state
  that fails a held response (see `xngin_response`), a NOTIFY that
  cannot be sent, or a declared length over the cap under
  `xngin_res_oversize fail` runs the fail policy (`fail close` answers
  503 instead of the page, `fail open` sends it)
- `text/event-stream` (SSE), `application/grpc` and its
  `application/grpc+…`/`application/grpc-…` variants (`+proto`, `-web`)
  bodies, whatever their parameters (matched on the media type, as
  `$xngin_response_media_type` gives it); another type such as
  `application/grpcx` is not exempt and stays eligible for hold under
  the normal checks (the conditions of the group lines and the rest of
  this list)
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
dropped wherever `xngin_response on` or a line with `mode=blocking`
applies, also without `xngin_enable on`; not where every line has
`mode=async`. Under `xngin_res_range
strip` (default) the client's `Range` is not forwarded upstream where a
response can be held (`xngin_enable on`, `xngin_group`, main request),
`xngin_internal off` hops included. Both are decided before there is a
response, so the conditions of the group lines (`if=`) narrow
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
over `xngin_res_body_max` under `xngin_res_oversize pass`, one no
blocking line takes, or one the `xngin_fail open` policy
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
passes a response unheld for what it is (`HEAD` and
other answers without a body, sliced responses, one no blocking line
takes, streamed, SSE and gRPC responses) and before the agent
and size checks, so it passes under every agent state. `fail` decides
last: a `206` that would pass unheld for reasons independent of its
size still passes (the shapes above, every connection negotiated
without `CAP_RESP` and one is up), and dead agents or
`xngin_res_oversize fail` run the fail policy with their own error
(`down`, `oversize`); every other `206` to the client's `Range` fails.
Its size does not exempt it: the client picks the window's length (one
window over `xngin_res_body_max`, or overlapping ranges whose
`multipart/byteranges` body is over it), which says
nothing about the entity, so `xngin_res_oversize pass` does not apply
to it. Under `fail close` a `Range` on an entity that is itself over
the cap gets `503` while the plain `200` passes uninspected. One
exception: a `multipart/byteranges` `206`
(the answer to a multi-range `Range`) carries parts of the entity
whatever the conditions of the group lines say of it, so under `fail`
one that no blocking line takes is treated as if the first blocking
line had taken it, with `fail=close` when any blocking line of the
location has that policy; an `async` line whose condition holds gets
no copy of it. `pass` and `fail` act on the active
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
reports the tap), and no client byte waits for the agent. That holds for
a location without a blocking line. One that has a blocking line too
keeps the effects a hold has on every request, whichever line takes the
response: see *What a condition cannot select* under
[Conditions](#conditions). Where `async` lines of several groups take a
response, each group has a tap of its own, and what follows holds for
each of them: see [Several copies](#several-copies).

- Independent of `xngin_enable`, which controls request inspection
  only: a tap needs `xngin_response_group` or `xngin_group`, works under
  `xngin_enable off` (also inherited), and stops with
  `xngin_response off`, whichever level the line is written on.
- The stream ends `LAST`, or `LAST|TRUNCATED` when the agent has only a
  prefix: the body is longer than `xngin_res_body_max`, the tap was open
  `xngin_tap_timeout` (default 10s; `xngin_timeout` does not apply),
  file-backed bytes follow, a copy at the upstream input ended with
  fewer bytes than the upstream declared and no upstream error, or the
  conn's send queue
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
  for a client's `GET`) ends `LAST|TRUNCATED`, reason `file`, when
  nginx saw no upstream error; after one it ends `ABORT` when the
  request ends, or `LAST|TRUNCATED`, reason `timeout`, if
  `xngin_tap_timeout` comes first. When the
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
    without the bytes the upstream declared and without an upstream
    error, and a `FULL_BODY` tap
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
  `tap_dropped` (skipped); per request: `$xngin_tap`. See
  [metrics.md](metrics.md#group-counters).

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

- `xngin_response async` never changes what nginx stores or serves (for
  a location that has a blocking line too, see *What a condition cannot
  select*). It taps a cache miss where nginx reads it from the
  upstream, before nginx writes it to the cache temp file, and an answer
  from the cache file (`$upstream_cache_status` `HIT`, `STALE`, `UPDATING`,
  `REVALIDATED`) as it goes to the client, like a static file: on a
  connection where nginx uses `sendfile` (no TLS, or kTLS) the agent
  gets the headers and an empty `LAST|TRUNCATED`, counted in
  `tap_trunc_file` (see *Which response bodies the async tap sees*).
- `xngin_response on` holds a cached body like any other response: a
  response the location inspects is inspected when it is fetched, and
  every hit through a held location that hold inspects is inspected
  again and gets a fresh verdict, which may differ from the one at
  fetch time when the request or the agent's policy differs. A hit hold does not inspect at all
  (over the cap under `xngin_res_oversize pass`, or no blocking line
  takes it) gets no verdict. nginx stores the upstream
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
- Under async, in a location without a blocking line, a request verdict
  that replaces the body (`res-body`): the upstream body is fetched and
  stored, but not tapped.
- Responses a location does not inspect at all are stored and served
  exactly as without xngin: responses no group line takes and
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

### Request group lines

```nginx
xngin_group name [mode=blocking|async] [timeout=time]
                 [fail=open|close] [if=condition] [break];
```

Context: server, location. The lines inspect requests only under
`xngin_enable on`. Each line names one `xngin_agent_group`; the
parameters come in any order. The lines of a level replace all the lines
of the outer level; inherited lines keep their conditions.

| parameter | default | meaning |
|---|---|---|
| `mode=` | `xngin_mode` | `blocking`: the request waits for the verdict. `async`: it does not, and the verdict is only logged |
| `timeout=` | `xngin_timeout` | 1ms–10m, the wait for the verdict |
| `fail=` | `xngin_fail` | what happens to the request when a blocking line gets no verdict. No effect on an async line |
| `if=` | every request | the line is there only for requests for which this value is neither empty nor `0`. The value may join several variables and text; `00` is true |
| `break` | — | when the line matches, the lines below it are not checked |

How a request gets its lines:

1. The lines are checked from the top, once, before the first agent is
   asked and before the body is read. A line whose condition is false
   does not exist for this request. `break` on a line that matches ends
   the check, after that line; the one exception is a condition nginx
   could not evaluate, see below.
2. The lines that match are the chain: they run in their order, `allow`
   goes on to the next one, `deny` and `redirect` end it. Unlike
   response lines, several may match, in any mix of groups and modes. A
   group on two lines that match is asked twice. What a verdict changes
   in the request changes no condition.
3. When no line matches, the request passes uninspected, under
   `fail=close` and with every agent down too: its body is not captured,
   and the module's own refusals (413 for the body, 494 for the head) do
   not apply. `$xngin_cache` is `bypass` then, `$xngin_score` is `0`,
   and `$xngin_action`, `$xngin_reason`, `$xngin_agent` and the `_us`
   variables are empty. The verdict on a held response still sets action,
   reason and score.
4. Some things do not depend on the conditions. The bans an agent pushes
   (`ban-ip`, `ban-ja4`) bind the groups of all the lines. The response
   is held or copied as its own lines say, and the effects a hold has on
   every request stay (*What a condition cannot select* under
   [Conditions](#conditions)). A response NOTIFY has no `request-id` when
   no line matched the request. What a verdict in an earlier location
   did to the response (`res-hdr-set`, `res-hdr-unset`, `res-body`) stays
   after an internal redirect, also when no line matches in the new one.
5. The verdict cache (`xngin_cache_key`) works only in a location with
   one `xngin_group` line, and only for the requests that line matches.
   With more lines it is off, also when just one of them matches.

**A false condition on a blocking line means no inspection.** The
condition is a filter, not a boundary: one on a header, a cookie, an
argument or the method lets the client choose whether it is inspected.
Where request rules enforce, write the blocking line without `if=`, or
with a condition the client does not control, such as its address.

#### Conditions on a request

A condition is evaluated as on a response line, see
[Conditions](#conditions): cached values and captures are put back, and
several conditions are joined with a `map`. One that nginx cannot
evaluate for lack of memory runs a blocking line and leaves out an async
one; its `break` does not count, so the lines below are checked. Without
memory for the list of the lines that match, the request gets a 500
(`$xngin_error` `nomem`).

The conditions are evaluated in the access phase, after the rewrite
rules. What nginx learns later is not there yet:

- `$upstream_*`, `$request_body`, `$sent_http_*` (except
  `$sent_http_connection` and `$sent_http_keep_alive`, which nginx
  computes at any time), `$xngin_response_media_type`, and
  `$xngin_action` and the others a verdict sets are empty or `0`, so a
  condition on them is false. So are the variables of
  `auth_request_set`: with `auth_request` built into nginx the module
  runs first.
- `$http_range` is empty where a location may hold a response and strips
  `Range` (`xngin_res_range strip`).
- `$status` is `000`, which is true.

`$content_length` has its value, empty for a chunked body. In a location
an internal redirect leads to (`error_page`, `X-Accel-Redirect`) some of
these variables still have the values of the answer before it, and a
`mirror` subrequest has the `$request_body` of its main request.

The location a redirect leads to checks its own lines. Under
`xngin_internal off` it does not, also when no line matched before the
redirect: such a request passes uninspected, whatever lines the location
has.

A `map` that something has read earlier in the request (`set`, `if`, a
server-level `rewrite`) keeps the value it had then. It needs `volatile`
when its source can change in between, such as `$uri`.

A condition is evaluated for each request of the location, also when it
turns out false. The cost grows a little with the number of variables in
the configuration. With `error_log ... debug` (nginx built
`--with-debug`) each line checked is logged as `true`, `false` or
`failed`.

#### Request bodies and several lines

With `xngin_body_inspect on` the number of lines that match decides how
the body is read:

- **One line matches**: as in a location with one line. The agent gets
  the body while it is uploaded. An async line does not hold the upload
  back: under `proxy_request_buffering off` the upstream gets each part
  as it comes.
- **Several lines match**, async ones too: the module reads the whole
  body before the first step, so the upload is not passed on early. Each
  agent that is asked gets the body, or the first `xngin_body_max` bytes
  of one sent without a length under `xngin_body_uninspectable pass`.
- **Several lines match, and the declared length is over
  `xngin_body_max` under `xngin_body_uninspectable pass`**: the module
  does not read the body. Each agent that is asked gets a NOTIFY without
  a body, flagged `body-truncated`, and the upload goes to the upstream
  once the blocking lines have allowed it. A body the blocking line alone
  would have denied for its first bytes can pass then.

So under `pass` a second line weakens the body inspection of the
requests it matches. Do not put a line whose condition the client
controls next to a blocking line.

Under the default `xngin_body_uninspectable deny` a body over the limit
is refused with 413 whatever the mode of the lines that match, see that
directive.

`client_body_buffer_size` is raised to `xngin_body_max` for the whole
location, whatever matches.

#### Checks of request lines at load

Errors:

- an unknown parameter, an empty or repeated `if=`, a repeated `break`.
  `mode=`, `timeout=` and `fail=` may repeat, the last one counts;
- an unknown group in a line in use, also when its condition is never
  true;
- `if=` on the first `xngin_group` where that line also names the group
  of the responses: there is no `xngin_response_group`, and
  `xngin_response async`, or `on` with `xngin_enable on`, is in effect.
  It is not clear whether the condition is meant for the responses too,
  so the message asks for an `xngin_response_group`. A server is checked
  as well, even if each of its locations has such a line: a request that
  comes to no location uses the server's.

Warning: `never matches`, for a line after one that has `break` and no
`if=`, on the level that writes them.

Copies of the requests and responses of some clients:
[examples.md §18](examples.md#18-copying-the-traffic-of-some-clients).

### Response group lines

```nginx
xngin_response_group name [mode=blocking|async] [timeout=time]
                          [fail=open|close] [if=condition] [break];
```

Context: http, server, location. Each line names one
`xngin_agent_group`; the parameters come in any order, each at most
once.

| parameter | default | meaning |
|---|---|---|
| `mode=` | `xngin_response` | `blocking` holds the response, as `xngin_response on` does; `async` copies it, as `xngin_response async` does. Without it a line follows `xngin_response`, and does nothing under `off` |
| `timeout=` | `xngin_timeout`; for `async` `xngin_tap_timeout` | 1ms–10m. `blocking`: the wait for the verdict. `async`: how long the copy may stay open |
| `fail=` | `xngin_fail` | `blocking` only: an error next to `mode=async`, not used where `xngin_response async` makes the line `async` |
| `if=` | every response | the line takes a response only when this value is neither empty nor `0`. The value may join several variables and text; `00` is true |
| `break` | — | when the line's condition holds, the lines below it are not checked |

Everywhere else in this reference `xngin_response on` and *hold* stand
for a response a blocking line takes, `xngin_response async` and *tap*
for one an async line takes, and `xngin_timeout`, `xngin_fail` and
`xngin_tap_timeout` for the line's own value where it has one.

How a response gets its line:

1. Some responses are passed on before any line is checked: those
   without a body (HEAD, 1xx, 204, 304), the module's own answers and
   the pages an `error_page` serves for them, a response whose body a
   request verdict replaced, responses assembled by `slice`, and
   subrequest output.
2. The lines are checked from the top. A line whose condition is false
   does not exist for this response. The first other line takes it. If
   that is a blocking line, only its group gets the response.
3. After an async line the check goes on, and each further group with an
   async line whose condition holds gets a copy too (see
   [Several copies](#several-copies)). A line with `break` whose
   condition holds ends the check: the lines below it get nothing.
4. A group gets a response once, by its first line whose condition
   holds. That line gives `mode=`, `timeout=` and `fail=`: with the
   lines `a mode=async if=$x` and `a mode=blocking break`, a response
   for which `$x` is true is copied and not held. The group's later
   lines add nothing, but a `break` among them still ends the check when
   its condition holds: with the async lines `a if=$x`, `a break` and
   `b`, group `b` never gets a response, whatever `$x` is.
5. A line without `break` may have a line of another group below it only
   when both are async. A held response goes to one group, and nginx
   cannot tell that two conditions never hold together, so any other
   pair fails the configuration. Write `break` on a blocking line that
   another group follows, and on an async line that a blocking line of
   another group follows. To hold some responses and copy the others to
   several groups, write the blocking line first, with `break`: on the
   async lines it would also end the check for the async groups below
   them.
6. The choice is final. When the agent is down or the NOTIFY cannot be
   sent, a blocking line runs its fail policy and an async line makes no
   copy; no other line is tried instead. The same goes for a response a
   blocking line takes and then does not hold (*Uninspectable response
   shapes*, a body over the cap): no other line gets it.
7. The conditions come before the agent's state, the size and `Range`. A
   response no line takes passes, also with every agent down under
   `fail=close`.
8. A `multipart/byteranges` answer to the client's `Range` under
   `xngin_res_range fail` is the exception to 2 and 7: it gets the fail
   policy whatever the conditions say, and no copy is made (see *Hold
   side effects*).

#### Several copies

Every async group that takes a response gets a copy of its own, on a
connection of its own: a NOTIFY, then the BODY frames of the first
`xngin_res_body_max` body bytes.

- The copies are independent. An agent that is down, reads slowly, ends
  its copy early (a verdict, `ABORT`, a closed connection) or runs into
  the `timeout=` of its line changes nothing for the other agents or for
  the client.
- Each copy costs worker CPU time, memory and traffic to its agent. The
  body is sent once per group. Until the agent reads it, a copy waits in
  the send queue of its own group's connection, so each group has its
  own `send_queue` mark, its own streams and its own `tap_*` counters
  (*Async response tap* above has the limits). A condition on each line
  and a smaller `xngin_res_body_max` keep the cost down.
- `xngin_res_body_max`, the header lists and `xngin_var` are the
  location's: every copy ends at the same cap and carries the same
  headers and variables, with two exceptions. A NOTIFY over its agent's
  `max-frame-size` goes without `req-headers`, and a third-party
  variable may have a new value in each copy.
- A `request-id` too is the same in every copy, but there is none where
  no request step ran. With `xngin_var rid $request_id;` every agent
  gets an id that the access log can have too.

`$xngin_tap` in the access log names the outcome of each copy. An
example with several agents:
[examples.md §17](examples.md#17-one-response-to-several-agents).

#### Inheritance

The lines of a level replace all the lines of the outer levels.
`xngin_response` and the lines may be written on different levels; the
nearest level decides:

| written on this level | result |
|---|---|
| `xngin_response off` alone | no response inspection, also for inherited lines with `mode=`, here and below, until a nested level writes `on`, `async` or lines of its own |
| `xngin_response on` or `async` alone | the mode of the inherited lines without `mode=`; it also brings back lines that an outer `off` had ended. No line on any level: the first `xngin_group` gets the responses |
| lines alone | lines with `mode=` work, also under an outer `off`; lines without it take the outer `xngin_response` |
| `xngin_response off` and a line with `mode=` | an error |
| `xngin_response_group "";` | drops the inherited lines: the first `xngin_group` gets the responses again, as `xngin_response` says. It must be the only line of its level |

Without a line, the first `xngin_group` gets the responses with
`xngin_timeout`, `xngin_fail` and `xngin_tap_timeout`, whichever
`xngin_group` lines the request matched; the `timeout=`, `fail=` and
`mode=` of the `xngin_group` line are for requests only. That line must
have no `if=` then, see
[Checks of request lines at load](#checks-of-request-lines-at-load).

A blocking line where `xngin_enable on` or `xngin_group` is missing is
not in effect: it takes no response, and its `break` does not keep the
lines below it from being checked. An async line works there.

#### Checks at load

Errors:

- an unknown or repeated parameter, an empty `if=`, `fail=` next to
  `mode=async`;
- `xngin_response off` and a line with `mode=` on one level;
- a line without `break` and, anywhere below it, a line of another
  group, among the lines in effect, unless both are async;
- an unknown group, in a line in effect. A line without `mode=` that
  `xngin_response off` (or no `xngin_response` at all) keeps out of
  effect is checked too where there are `xngin_enable on` and
  `xngin_group`.

Warnings; a level that only inherits the directives gets none:

- `has no effect in this location`: a location writes `xngin_response`
  or a line, and a hold lacks `xngin_enable on` or `xngin_group`, or
  there is no group at all; or it writes `xngin_response on` or `async`
  while every inherited line has its own `mode=` and works already;
- `never matches`: a line below one without `if=` that has `break`, or
  that is a blocking line of the same group; and a line without `break`
  below an async one of the same group without `if=`;
- `never holds a response`: a blocking line with `break` below an async
  one of the same group without `if=`. Its `break` works. An async line
  there gets no warning: its `break` is what it is for.

Only lines in effect on the level that writes them are compared for the
last two, and none written in `http`. Such a line takes no response, but
a blocking one still counts as a line that may hold: the location keeps
the effects of a hold (*What a condition cannot select*), taps to its
group get at most half of the agent's room, as on any group that holds,
and under `xngin_res_range fail` its fail policy counts for a
multi-range request no blocking line takes.

#### Conditions

A condition is evaluated at most once per response, when its status and
headers are known and before any agent gets anything: as the upstream or
the content handler set them, before `add_header` and nginx's later
filters.
A page that replaces a response (`error_page`, an internal redirect,
`X-Accel-Redirect`) is a response of its own, checked against the lines
of the location that serves it. Evaluating a condition changes no other
variable: cached values and captures (`$1`) are put back, except that a
`$request_id` generated on the way stays. What reading a variable does
besides giving its value is not undone, such as a variable of another
module that writes shared memory, or on freenginx a capture named after
a writable builtin (see *freenginx ≥ 1.31.6, named captures* below).

A condition nginx cannot evaluate for lack of memory counts as true for
a blocking line, so that the hold does not end there, and as false for
an async one. A failure inside a variable (a `map`,
`$xngin_response_media_type`) does not count as one: nginx goes on with
an empty value, which is false, or which a `map` on that variable turns
into its `default`.

Most conditions are the value of a `map`, `geo` or `split_clients`:

```nginx
map $xngin_response_media_type $is_text {
    volatile;
    default           0;
    ~^text/           1;
    application/json  1;
}
```

**`volatile`.** nginx keeps the value of a `map` for the rest of the
request once something has read it. If that was before the response
(`set`, `if`, `proxy_set_header`, `limit_req_zone`, `xngin_var`,
`xngin_cache_key`), a condition sees the value from then, computed
without a response. `volatile` makes nginx compute the value on each
read. A `map` needs it when its source changes with the response, such
as `$status`, `$upstream_http_*` or `$xngin_response_media_type`, and
so does each `map` that reads such a `map`. It has no use for a source
that stays the same for the whole request, such as `$remote_addr`.
`volatile` does not help where nginx caches the source itself:
`$sent_http_content_type` read before the response stays empty. Use
`$xngin_response_media_type`.

To join conditions, map them together:
`map "$is_text:$from_partner" $partner_text { volatile; default 0; "1:1" 1; }`.

**What a condition cannot select.** Two effects of a hold come before
there is a response, so they apply to every request of a location with
a blocking line, whether or not the condition holds later, also when an
async line takes the response: the client's `Range` is not forwarded
(`xngin_res_range strip`), and 103 Early Hints are dropped (see *Hold
side effects*). Two more do not depend on the line either: a response
whose body a request verdict replaced (`res-body`) is not cached, and
the response headers a verdict set before an internal redirect into the
location are applied. `xngin_res_body_max`, `xngin_res_oversize`,
`xngin_res_range`, `xngin_header_include`, `xngin_header_exclude` and
`xngin_var` are the location's, the same for all its lines.

**A condition is a filter, not a boundary.** A response no blocking line
takes goes out uninspected, under `fail=close` too. The upstream picks
the Content-Type: a backend that echoes a type the client chose takes
its response out of a condition on the type. The same goes for a
condition on anything the client sends. Under `xngin_res_range fail` a
`$status` condition that lists 200 alone lets the `206` to a single
range pass, which the fail policy would otherwise answer. Where response
rules enforce, write the blocking line without `if=`.

An example with several conditions:
[examples.md §16](examples.md#16-choosing-which-agent-gets-a-response).

#### Migration from `xngin_response_types`

`xngin_response_types` is removed: `nginx -t` fails with `unknown
directive "xngin_response_types"`. The list becomes a `map` in `http{}`
and a condition on the group line. Before:

```nginx
# server{} or location{}
xngin_response       on;
xngin_response_group waf;
xngin_response_types text/html application/json;
```

After:

```nginx
# http{}
map $xngin_response_media_type $is_text {
    volatile;
    default           0;
    text/html         1;
    application/json  1;
}

# server{} or location{}
xngin_response       on;
xngin_response_group waf if=$is_text;
```

| before | after |
|---|---|
| a list, and no `xngin_response_group` | name the group the first `xngin_group` names: `xngin_response_group waf if=$is_text;` |
| `*`, and no list on an outer level | delete the line |
| `*` that lifts the list of an outer level | repeat the group line in that location, without `if=` |
| a location that changes only the list | repeat the group line there, with another condition |
| the list outside, no `xngin_response_group`, and a nested location with its own `xngin_group` | repeat the group line in that location with its group: the responses went to that group, and an inherited line names the outer one |
| an entry with a parameter (`"text/html; charset=utf-8"`), read as its media type | the media type alone: the variable never has a parameter |

What differs:

- The list took whole types or `*` and had no prefix form: `text/*`
  matched nothing. A `map` takes regular expressions (`~^text/ 1;`) and
  exclusions (`default 1; image/png 0;`).
- A list never matched a response without Content-Type. In a `map` it
  gets the value of `""`, or `default` without such an entry.
- The list applied to the whole location. A condition belongs to one
  line, so two lines can select by different types.

## Status and metrics

The status endpoint (`xngin_status`), the counters it reports and
Angie's API tree are described in [metrics.md](metrics.md).

## Agent group directives

| directive | default | notes |
|---|---|---|
| `server <addr>` | — | `unix:/path` or `host:port` (valid UTF-8); `weight=` (1–256: `keepalive` × `weight` conns per worker, and under `balance hash` the agent's share of the keys), `max_streams=` (1–65536, overrides the group's), `backup`, `resolve` params. `backup` conns are only used when no primary agent is ready. `resolve` re-resolves the hostname on `resolve_interval` via the nginx `resolver` |
| `balance hash <complex>` | — | sticky pick by a per-request key (e.g. `balance hash $binary_remote_addr;`): the key maps to an **agent**, then the least-loaded live conn on it. Weighted rendezvous (highest random weight) hashing over the agents of a tier: each agent gets `weight` / (sum of the tier's weights) of the keys, and a key stays on its agent while the set of agents and their weights do not change. When its agent is down or full, a key goes to the next agent in its own ranking (backup servers only when no primary can serve), so a downed agent only remaps its own keys, spread over the rest in proportion to their weights. The ranking hashes the `server` address as written: changing that text or a weight remaps keys. An empty key falls back to the least-loaded pick |
| `resolve_interval <t>` | 30s | re-resolution period for `resolve` servers |
| `keepalive n` | 2 | conns per worker per weight unit (1–64). Every worker opens `keepalive` × `weight` conns per server, summed over all groups; the sum must stay below `worker_connections` (`nginx -t` fails otherwise) |
| `control_rate n\|off` | off | the most agent CONTROL frames (`ban-ip`, `ban-ja4`, `cache-drop`, `peer-down`, `peer-up`) a conn applies per second; the rest are dropped and counted in `xngin_status` `control_dropped`. A ban in a `shared` store is applied under its zone's mutex, which every worker's ban lookups in that zone share. The limit is per conn: an agent's total is `n` × its conns (`keepalive` × `weight` per worker) |
| `upstream_control <upstream> ...` | — | the `upstream{}` blocks this group's `peer-down` / `peer-up` CONTROL ops may act on (see *CONTROL ops* and [Taking a backend down from an agent](#taking-a-backend-down-from-an-agent)). Each name must be an `upstream{}` block with a `zone` and no `service=` server, or the configuration is refused; the directive may be repeated, but a name may not appear twice in a group. A group that lists none has its peer ops dropped. Needs nginx built with the upstream zone module (the default). Listing an upstream makes the engine advertise `CAP_PUSH` and declare a small shm zone `xngin_peer_marks` (512k) for the marks |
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
| `xngin_tls_inspect on\|off` | off | capture the ClientHello on this server's SSL_CTX: raw bytes and a computed JA4 are stored per connection and forwarded in the NOTIFY (`ch-raw`, `ja4`); on QUIC also the transport parameters (`quic-tp`, `quic-tps` capped at 512 bytes, `quic-gir`), captured only under this flag. Acts per `listen` address through its **default server**: the ClientHello callback runs on the default server's SSL_CTX before SNI switching, so capture follows the default server's own setting — on any other server of that `listen` this directive has no effect of its own. See [TLS directives on vhosts](#tls-directives-on-vhosts) |
| `xngin_h2_inspect on\|off` | off | capture the HTTP/2 connection fingerprint (`h2-fp`, Akamai format: SETTINGS pairs, connection WINDOW_UPDATE, PRIORITY frames, pseudo-header order) and the HTTP/3 stream fingerprint (`h3-fp`: `settings|ctrl_frames|uni_types|qpack|pseudo_header_order|huff`, including post-SETTINGS control-frame types, unidirectional stream-type ordering, the first QPACK field-section prefix/representation mix, and QPACK Huffman-use classification (`all`/`none`/`if_shorter`/`mixed`, or `u` when unknown)) by teeing connection bytes. GREASE settings (any `0x?a?a` in h2, high nibbles independent; `0x1f*N + 0x21` in h3) render as the bare token `GREASE` instead of an `id:value` pair, as do h3 GREASE frame and stream types, so browser fingerprints are stable across connections. Independent of `xngin_tls_inspect`; covers TLS (h2 via ALPN), cleartext h2c prior-knowledge, and QUIC listeners. Over TLS (h2) it acts through the `listen` address's **default server** and follows that server's own setting, as `xngin_tls_inspect` does; on h2c and QUIC (h3) listeners any server on the address, whatever form its `server_name` takes (exact, wildcard or regex), turns the tee on. See [TLS directives on vhosts](#tls-directives-on-vhosts) |
| `xngin_tcp_inspect on\|off` | off | Linux only: sets `TCP_SAVE_SYN` on the listener and reads `TCP_SAVED_SYN` per accepted connection — emits the client's TCP-stack fingerprint `ja4t` (`$xngin_ja4t`, NOTIFY `ja4t`) and the SYN-TTL-derived half of `ja4l`. One server's flag, whatever form its `server_name` takes (exact, wildcard or regex), covers every server sharing the `listen` address. MPTCP listeners (`listen ... multipath`) take no `TCP_SAVE_SYN` and are skipped. Independent of `xngin_tls_inspect` (works on cleartext too) |
| `xngin_tls_deny <ja4>` | — | repeatable; aborts the TLS handshake (`illegal_parameter` alert) when the computed JA4 matches. Local/synchronous — no agent round-trip. Each server's list applies to the hellos whose SNI selects that server (no SNI or an unknown name: the default server's list), but only on `listen` addresses whose **default server** sets at least one xngin TLS directive — elsewhere it is not enforced. See [TLS directives on vhosts](#tls-directives-on-vhosts) |

### TLS directives on vhosts

The xngin TLS directives (`xngin_tls_inspect`, `xngin_h2_inspect`,
`xngin_tls_deny`) act per `listen` address, through that address's
default server (`listen ... default_server`, else the first server
listed for the address). OpenSSL runs the ClientHello callbacks on the
connection's initial SSL_CTX, the default server's, before SNI selects
a vhost; the module installs them only on the SSL_CTX of a server that
sets one of these directives. So on a TLS or QUIC `listen`:

- a vhost's `xngin_tls_deny` list, and `ban-ja4` for the groups its
  locations use, apply only when the default server of that `listen`
  sets at least one xngin TLS directive;
- JA4/ClientHello capture and TLS h2 fingerprinting follow the default
  server's own `xngin_tls_inspect` / `xngin_h2_inspect`, whatever the
  vhost sets.

`127.0.0.1:443` and `*:443` (`listen 443`) are different addresses with
their own default servers, and a QUIC `listen` is a third. When a
non-default server sets one of these directives on a TLS address whose
default server sets none, nginx logs a warning at config load (`nginx
-t`, start, reload), once per server and address. On a QUIC address
the same holds for `xngin_tls_inspect` and `xngin_tls_deny` only: h3
fingerprinting (`xngin_h2_inspect`) there comes from a listener tee
that any server on the address turns on, needs no ClientHello hook, and
is not reported:

```
[warn] xngin: xngin_tls_deny of server "api.example" in /etc/nginx/nginx.conf:57 has no effect on "listen 0.0.0.0:443 ssl" until the default server of that listen (in /etc/nginx/nginx.conf:30) sets xngin_tls_inspect, xngin_h2_inspect or xngin_tls_deny
```

Lines that list `xngin_tls_inspect` or `xngin_h2_inspect` add "capture
then follows the default server's own xngin_tls_inspect and
xngin_h2_inspect" (on a QUIC address: "... own xngin_tls_inspect"). A
non-matching `xngin_tls_deny` on the default server is enough to apply
the vhosts' deny lists without enabling capture. When the default
server does set an xngin TLS directive but not a vhost's
`xngin_tls_inspect` (or, on a TLS address, `xngin_h2_inspect`), nginx
warns too: that vhost flag has no effect, since capture on the listen
follows the default server, which does not set it.

## Variables

| variable | value |
|---|---|
| `$xngin_action` | allow / deny / redirect (empty for a missing or unknown action) |
| `$xngin_score` | agent score (int) |
| `$xngin_reason` | agent reason string |
| `$xngin_error` | timeout / down / proto / head-oversize (a request NOTIFY over the agent's `max-frame-size`, whatever `xngin_head_uninspectable` did with it, a trim that fit included) / oversize (hold: over `xngin_res_body_max` under `xngin_res_oversize fail`) / range (hold: the upstream's `206` to the client's `Range` under `xngin_res_range fail`) / repl (a response replacement body over `xngin_res_body_max`, or no memory for it) / repl-too-big, repl-alloc (a request replacement body over `xngin_body_max`, or no memory for it; `repl` when a completed one cannot be put in place: the body was not captured, or no memory to swap it in) / error (no memory to apply a response verdict or to hold a response) / nomem (no memory for a request verdict's changes to the request, a cached deny or the list of the `xngin_group` lines that match) (empty when clean). A streamed deny page that fails names its cause the same way: `timeout`, `down`, `proto`, and `repl-too-big`/`repl-alloc` for a request page or `repl` for a response page over its cap or out of memory. After an internal redirect (`error_page`, `try_files`) it keeps the error of the step before the hop, unless the new location's own step sets one; the other `$xngin_*` variables read the new location alone |
| `$xngin_agent_rtt_us` | engine↔agent round-trip, microseconds |
| `$xngin_encode_us` | engine CPU: NOTIFY/BODY encode + queue, microseconds |
| `$xngin_syscall_us` | time inside agent-conn send/recv calls (incl. TLS record I/O), microseconds |
| `$xngin_agent_us` | rtt minus attributed recv time ≈ agent-side wait (agent CPU + propagation + wakeup), microseconds |
| `$xngin_cache` | hit / miss / bypass / disabled |
| `$xngin_ja4` | JA4 fingerprint of the ClientHello, when `xngin_tls_inspect` is on (also computed when a JA4 consumer exists — `xngin_tls_deny`, a reachable group, or a referenced `$xngin_ja4`/`$xngin_ja4one` var) |
| `$xngin_ja4t` | JA4T TCP-stack fingerprint from the saved SYN, when `xngin_tcp_inspect` is on (Linux) |
| `$xngin_ja4l` | JA4L `<rtt_us/2>_<ttl>`, only under `xngin_tls_inspect` (set at the client Finished). RTT is `TCP_INFO.tcpi_rtt` on a Linux TCP connection, else ClientHello→client Finished. TTL is the saved SYN's when `xngin_tcp_inspect` is also on, else `00`. `xngin_tcp_inspect` alone gives none |
| NOTIFY `fp-skipped` | comma-joined names of fingerprints that were configured but could not be produced — `ch-raw`, `ja4`, `ja4l`, `quic-tp`, `h2-fp`, `h3-fp`. Causes: capture-window overflow (h2 >8KB, h3 >2KB, CH >64KB); no memory for the `h2-fp` header block; a 0-RTT request (`ssl_early_data on`), which comes before the client Finished that `ja4l` needs; accepted 0-RTT over TCP on an HTTP/2 connection (`h2-fp`, for the whole connection); an HTTP/3 request read before the client's SETTINGS, or from a client that sends none (`h3-fp`); or QUIC on an OpenSSL build without the QUIC API (nginx's per-SSL compat callback shadows the message hook — `quic-tp`/`quic-tps` are still captured via the `SSL_client_hello` accessor there; for one exception see [nginx forks](#nginx-forks), freenginx) |
| `$xngin_h2fp` | HTTP/2 connection fingerprint (Akamai format), when `xngin_h2_inspect` captured it |
| `$xngin_h3fp` | HTTP/3 fingerprint, when `xngin_h2_inspect` captured it |
| `$xngin_agent` | agent URL that served the last decision (failover-visible in access log) |
| `$xngin_tap` | outcome of the request's async response tap (`xngin_response async`): `done` (the whole body went out with `LAST`; a response whose length is known to be zero is complete with the NOTIFY alone, no BODY frame, while an empty body of unknown length ends with an empty `LAST`; or the agent ended the tap with a verdict, without `LAST`); `trunc_cap`, `trunc_file`, `trunc_queue`, `trunc_timeout` (`LAST\|TRUNCATED` and why, as the `tap_trunc_*` counters); `dropped` (skipped, counted in `tap_dropped`); `aborted` (ended without `LAST`: the request ended first, a frame could not be queued, the agent sent ABORT or its conn was lost); `sent` (open; a log never shows it: a tap still open when the request ends is ended before the access log runs, `aborted`, or `done` when it copies at the upstream input and the upstream body has ended). Not found (`-` in a log) when the request had no tap: no `async` line took the response, an untapped response (HEAD, 304, …), or a response whose header did not go out. Taps run on the main request only, so it is not found in a subrequest. In a location whose `async` lines name several groups it is a list, `leak:done, audit:trunc_cap`: `group:outcome`, joined by `, `, in the order of the lines that took the response, for each group that a line gave it to, also when only one did. A group is not named when no line of it matched, when `break` ended the check above it, or when there was no memory for the state of its copy (`tap_dropped` does not count such a copy either; one that cannot start for another reason is `dropped`). The form and the names are those of the location whose lines took the response, not of one an internal redirect came from. The names stand as they are written in the configuration: a name with `:` or `, ` makes the list ambiguous. `log_format` escapes the rest (`escape=default` or `json`); with `escape=none` or outside a log nothing does. Meant for `log_format`; read elsewhere, its value depends on when it is read |
| `$xngin_response_media_type` | the media type of the response's Content-Type in lower case: the bytes before the first `;`, without the spaces and tabs at the end (`text/html` for `Text/HTML ; charset=utf-8`). Empty before there is a response and for one without Content-Type. Not cached: each read gives the type the response has then, in an `if=` condition the one the upstream or the content handler set, before `add_header` and nginx's later filters. Meant for `if=` of `xngin_response_group`, usually through a `map` (see [Conditions](#conditions)) |
| `$xngin_<name>` | any key from verdict `vars` (e.g. vars `rule` → `$xngin_rule`); response-stream vars also land here |

## Verdict fields

| field | type | effect |
|---|---|---|
| `action` | STR | `allow` / `deny` / `redirect` (required) |
| `status` | INT32 | deny status (default 403); on response streams, status override |
| `body` | BIN/STR | deny body, ignored on a request verdict that is no deny (must fit the verdict frame; a larger page streams, `body-stream`) |
| `content-type` | STR | deny body type (of a streamed page too, applied once it completes) |
| `location` | STR | redirect target (a `res-hdr-set` of `Location` in the same verdict wins over it) |
| `hdr-set` / `hdr-unset` | KVL / STRLIST | request headers set/stripped upstream; a set replaces every copy the client sent; a set of `content-length` or `transfer-encoding`, or of a name that is not an RFC 9110 token, is ignored |
| `req-body` | BIN/STR | replace upstream-bound request body (needs `xngin_body_inspect`) |
| `req-uri` | STR/BIN | rewrite the upstream-bound request target `/path[?args]` — a `rewrite ... break` at verdict time: no re-routing, `$uri`/`$args` update, `$request_uri` keeps the original (SPEC §6) |
| `req-args` | STR/BIN | rewrite the query string alone, verbatim (empty clears it); `req-uri` wins when both are present |
| `res-hdr-set` / `res-hdr-unset` | KVL / STRLIST | response headers set/stripped toward the client; a set replaces every copy the response had (a `Set-Cookie` only those of the same cookie name: the other cookies stay); a set of `content-length` or `transfer-encoding`, or of a name that is not an RFC 9110 token, is ignored (nginx frames the body). nginx's page for a deny or redirect keeps only the entries that do not describe a body; the fail-close 503/500 and the module's 413/403 refusals none of the representation (`Set-Cookie`, `Cache-Control`, `WWW-Authenticate` included; SPEC §6). A subrequest's apply to no response |
| `res-body` | BIN/STR | replace the response body (C-L/ETag cleared); never an answer of the module's own (deny, redirect, 503) |
| `vars` | KVL | exposed as `$xngin_<name>` |
| `cache-ttl` | UINT32 | verdict cache seconds |
| `body-stream` | UINT/TRUE | on `allow`: keep the decision stream open; the agent streams the replacement body back as BODY frames on the same sid ending with LAST (works on request and response streams; for payloads that don't fit one frame). The Go and Rust SDKs send those frames themselves: set `BodyStream`/`body_stream` on the allow with the bytes in `ReqBody`/`req_body` (request) or `ResBody`/`res_body` (response). On `deny`: the agent streams the deny page the same way (see *Streamed deny pages*); the Go and Rust SDKs do so on their own for a deny whose `Body`/`body` does not fit the verdict frame, and `BodyStream`/`body_stream` and `ReqBody`/`ResBody` play no part on a deny |
| `reason` / `score` | STR / INT32 | `$xngin_reason` / `$xngin_score` |

On `http-response` streams the `res-*` fields, `vars`, `reason`, `score`
and `action deny`/`redirect` apply; `hdr-*`, `req-body`, `req-uri`,
`req-args` and `cache-ttl` are ignored (the upstream exchange is already done).

Each field counts only with its own types, the same on either stream and
in an async step's verdict; an entry of another type is skipped, as if
absent (an earlier entry of the same name stands): the STR fields take
STR or BIN, `status`/`score` INT32 or INT64, `cache-ttl` UINT32 or
UINT64, `body-stream` TRUE, FALSE or UINT (SPEC §4.3). Of several
`action` entries the last one decides; `$xngin_action` is set only for
`allow`, `deny` or `redirect`, never to an agent's other value.

A verdict is one frame: all its fields together must fit the negotiated
`max-frame-size` (16 KiB by default). The engine closes an agent
connection that sends a larger frame: its in-flight streams are
replayed once on another ready connection or fall to `xngin_fail`
(SPEC §7). The Go and Rust SDKs never send such a verdict. A `deny`
whose `Body`/`body` makes it too big goes out without it, with
`body-stream`, and the page follows as BODY frames (on an async step,
whose verdict is only logged, it is cut instead); a `deny` that fits
goes inline, `BodyStream`/`body_stream` or not. Anything still too big
is cut: a `deny` to its `action` and `status` (a `redirect` keeps its
`location` too), an `allow` loses `reason` and `score`, and anything
else, or an `allow` still too big, becomes a deny 500 "agent error";
none keeps `cache-ttl`. A `redirect` without a usable `location`
(none, empty, or one with CR/LF/NUL), which the engine would reject,
also becomes that deny 500. They count the cut verdicts
(`Server.OversizeVerdicts()`, `ServerStats::oversize_verdicts()`) and
log the first, then at most one a minute. On an async step that deny
500 shows in `$xngin_action` and `$xngin_reason` though nothing is
denied.

### Streamed deny pages

A `deny` with `body-stream` (request or `http-response` stream) is
answered once the page's `LAST` lands: the deny status with the page
and the verdict's `content-type`. SPEC §6 has the rules (caps, the
failures that answer the bare status, the cache); what they mean for
the configuration:

- Caps: `xngin_body_max` on the request stream, `xngin_res_body_max`
  on the response. Under `xngin_body_inspect on`, raising
  `xngin_body_max` for larger pages also raises `client_body_buffer_size`
  and the `xngin_body_uninspectable` threshold; with the defaults a
  request page over 64 KiB fails to the bare status.
- Memory: the page is held in the request's pool until `LAST`, so each
  deny in flight can take up to its cap. On the response side a held
  original that arrived before an early verdict stays in the pool too:
  up to twice `xngin_res_body_max`. Once a page is due the rest of the
  original is discarded as it arrives.
- `xngin_body_replace off` gates allow replacements only; a deny page
  still streams. Under `xngin_upload_drain off` the answer waits for
  the page while the upload goes on being read; the connection closes
  after it when the upload is still in flight then.
- A page that fails answers the deny status without a body under
  either `xngin_fail` mode: nginx's page for the status or the
  location's `error_page`, which runs only then (a completed page is
  sent as it is). `$xngin_error` names the cause (see *Variables*).
  That answer, like an empty page's or a deny's without `body`, drops
  the verdict's `res-hdr-set` entries that describe a body
  (`Content-Encoding`, `Content-Type`, `ETag`, digests, `Trailer`) and
  keeps the rest (`WWW-Authenticate`, `Set-Cookie`, `Cache-Control`).
- With `cache-ttl` (request stream) the page is cached once it
  completes and only up to 64 KiB; a larger page is served but not
  cached and logs `$xngin_cache` `miss`.
- The page goes through nginx's output filters like any response:
  `gzip on` compresses it for a 403 or 404 per the `gzip_*` rules.
  `gzip_types` and the other `*_types` lists match the media type of
  the verdict's `content-type`: a `charset` parameter is taken as
  nginx takes an upstream's (the same for any agent `content-type`,
  inline deny or `res-hdr-set`).
- The engine adds no caching headers to a deny, and on the response
  stream none of the upstream's headers (`Cache-Control`, `Expires`,
  `ETag`, `Last-Modified`, `Set-Cookie` among them) reach the page; an
  agent that wants e.g. `Cache-Control: no-store` on it sets that with
  the verdict's `res-hdr-set`, on either stream. `proxy_cache` stores
  upstream bytes only, never the page (see *Responses and
  `proxy_cache`* for when a denied original is stored).
- A large static block page is better served by nginx: a deny without
  `body` and an `error_page` for its status pointing at a static file
  costs no agent traffic and no buffering.

## CONTROL ops (agent → engine)

When the engine advertises `CAP_PUSH`, agents may send CONTROL frames
on even sid 2 — no stream, no reply, local enforcement. The engine
advertises it unless both `xngin_ip_bans` and `xngin_ja4_bans` are
`off`, there is no `xngin_cache_zone` and no group sets
`upstream_control`:

| op | fields | effect |
|---|---|---|
| `ban-ip` | `ip`, `ttl` (s, default 300, max 86400) | requests are rejected with 403 — but only in locations with an `xngin_group` line of the pushing group, whatever the conditions of the lines say. `ip` is a bare IPv4 or IPv6 address in text (STR), or an IPV4/IPV6 value; `::ffff:1.2.3.4` bans 1.2.3.4 |
| `ban-ja4` | `ja4`, `ttl` | TLS ClientHello carrying the JA4 is aborted — only on servers whose locations use the pushing group (whatever the conditions of their lines say), picked by the hello's SNI, and only on `listen` addresses whose default server sets at least one xngin TLS directive (`xngin_tls_inspect`, `xngin_h2_inspect` or `xngin_tls_deny`) — the server the ban binds needs none of them itself; see [TLS directives on vhosts](#tls-directives-on-vhosts) |
| `cache-drop` | `key` | evicts the verdict-cache entry for the raw `xngin_cache_key` value — only when the entry was stored by the pushing group |
| `peer-down` | `upstream`, `server`, `ttl` (s, default 30, max 86400) | takes one server of an nginx upstream out of rotation for `ttl` seconds, in every worker — only for an upstream the pushing group lists in `upstream_control`. `server` is the server's text as written in the `upstream{}` block (`app1:8080`) or the address it resolved to (`10.0.0.5:8080`); primary and `backup` servers both qualify. Each spelling takes its own mark, and the server stays down while any mark names it. A server that is `down` in the configuration is never marked |
| `peer-up` | `upstream`, `server` | lifts every mark that names one of the servers `server` names, under either spelling. A server with no mark is left as it is (no error, no drop) |

A CONTROL frame must fit the conn's negotiated `max-frame-size` like
any other (the engine closes the conn otherwise). The Go SDK's
`PushControl` sends only on conns whose handshake is done (never
ahead of the AGENT_HELLO, always within the negotiated cap; with no
such conn it returns an error), skips a conn the frame does not fit
and returns an error, also when other conns got the op; the Rust SDK's
`control_frame` only builds the bytes, and whoever writes them keeps
that bound.

CONTROL frames are ignored until the conn's AGENT_HELLO completes. A
ban expires at `ttl`, capped at one day; a re-ban extends a live ban and
never shortens it, and `ttl 0` stores nothing (it does not lift a ban;
a `peer-down` mark works the same way, and `peer-up` is its lift).
`ttl` is a UINT32 or UINT64; a signed integer (what an SDK's plain
integer may encode to) or any other type drops the ban or mark.

Dropped ops count in `xngin_status` `control_dropped` and are logged at
most once a second, at `warn`:

- over `control_rate`;
- a frame with an entry that does not decode (dropped as a whole);
- a ban of a kind that is `off`;
- a ban a `shared` store has no room for after evicting up to four of
  the soonest-expiring bans of the same kind (a freed entry makes room
  only for a key of a similar size; the evicted bans stay gone);
- a `peer-down` / `peer-up` for an upstream the group does not list in
  `upstream_control`;
- a `peer-down` with the mark store full (1024 live marks);

and at `info`:

- an empty or absent `ip` or `ja4`;
- an `ip` that is not a bare address (a port, brackets, a prefix
  length, a zone id or a host name);
- a `ja4` over 256 bytes;
- a `ttl` that is not a UINT32 or UINT64;
- a `peer-down` / `peer-up` with no `upstream` or `server`, a
  `peer-down` for a server the upstream does not have, or for one that
  is down in the configuration (these apply with `ttl 0` too).

Where bans live:

- `local` (the default) keeps bans in each worker's own memory: a
  worker holds the bans that arrived on its own agent conns, and all of
  them are lost on reload and on worker respawn. A full local store
  evicts the soonest-expiring ban of the kind. With `master_process
  off` there are no new workers: a reload that keeps the kind `local`
  keeps its bans (cut down to a lower `N` by the next ban), and one that
  moves the kind to `off` or `shared` frees them;
- `shared` keeps them in a shm zone every worker checks. They survive
  a reload while the kind keeps the same zone name and size, including
  a switch from `xngin_ban_zone name:size` to `shared:name:size`; a size
  change, a move of the kind to `local`, `off` or another zone, a
  restart or a binary upgrade clears them.

Use `shared` for every kind that agents push bans for.

### Taking a backend down from an agent

An agent that health-checks (or just judges) your backends can pull one
out of nginx's rotation with a `peer-down` CONTROL op, and put it back
with `peer-up` or by letting the `ttl` run out. nginx's own balancers
then skip the server; no per-request agent round trip is involved.

```nginx
http {
    upstream app {
        zone app 128k;               # required: shared across workers
        server 10.0.0.5:8080;
        server 10.0.0.6:8080;
        server 10.0.0.7:8080 backup;
    }

    xngin_agent_group health {
        server unix:/run/health-agent.sock;
        upstream_control app;        # this group may touch `app` only
    }

    server {
        location / { proxy_pass http://app; }
    }
}
```

The agent then pushes (Go SDK):

```go
srv.PushControl(xngin.ControlOp{Op: "peer-down", Upstream: "app",
    Server: "10.0.0.5:8080", TTL: 60})
// ... the server recovers:
srv.PushControl(xngin.ControlOp{Op: "peer-up", Upstream: "app",
    Server: "10.0.0.5:8080"})
```

What to know:

- The upstream needs a `zone`: its server list is then shared by all
  workers, and one push reaches every one. `upstream_control` refuses an
  upstream without one at `nginx -t`, and one with a `service=` server
  (its servers are named by the SRV targets, which an agent cannot know
  from the configuration).
- `peer-down` with `app1:8080` and `peer-up` with `10.0.0.5:8080` (or
  the other way round) work together: `peer-up` lifts every mark that
  shares a server with the name it is given.
- A mark is temporary by design: it ends at its `ttl` (default 30 s) and
  the agent keeps a server down by repeating `peer-down` before it runs
  out. A repeat extends the mark and never shortens it.
- Only marks the engine set are lifted. A server with `down` in the
  `upstream{}` block stays down: `peer-down` for it is dropped and
  `peer-up` does not bring it up.
- A reload clears every mark (nginx rebuilds the server lists from the
  new configuration), and a server that a `resolve` parameter
  re-creates loses its flag; an agent that repeats `peer-down` while
  the server is bad restores both.
- When every server of an upstream is down nginx answers 502, as it
  does with all servers failed.
- A group can act only on the upstreams it lists; two groups that list
  the same upstream share its marks.
- An applied mark, its lift and its expiry are logged at `notice`
  (`xngin: server "10.0.0.5:8080" of upstream "app" marked down by group
  "health" (ttl 60)`, `... lifted by group ...`, `... is back up (mark
  expired)`); dropped ops count in `control_dropped`.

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
  tree and `prometheus`:
  [metrics.md](metrics.md#angie-api-and-prometheus-xngin).
- **freenginx ≥ 1.31.6, named captures.** A named regex capture
  whose name is a writable builtin variable (`(?<limit_rate>...)`)
  sets that builtin through its setter. In a `map` evaluated by
  `xngin_var` under an async response tap, that setter runs when the
  tap evaluates the vars (for `limit_rate`: the client response is
  throttled only because the tap is on). In a `map` read by an `if=` of
  `xngin_response_group` it runs for every response the condition is
  checked for, also when it is false. Do not name captures after
  writable builtins in maps that `xngin_var` or such an `if=` reads.
- **freenginx.** No 103 Early Hints and no `proxy_pass_trailers`: the
  module's suppression of early hints under `xngin_response on` and
  of upstream trailers on a replaced response have nothing to act on.
- **freenginx, HTTP/3.** Build the module `--with-http_v3_module`. A
  `--with-compat` module built without it loads too, but when HTTP/3
  runs on nginx's OpenSSL compatibility layer it gets no ClientHello
  there: `quic-tp`, `quic-tps` and `quic-gir` are missing, and
  `fp-skipped` lists neither them nor the lost `ch-raw`, `ja4` and
  `ja4l`.

## Example

```nginx
location /api {
    xngin_enable on;
    xngin_group waf;
    xngin_fail open;                    # agent timeout/down only: a head over
                                        # the agent's frame cap still gets
                                        # xngin_head_uninspectable (deny)
    xngin_timeout 40ms;
    xngin_body_inspect on;
    xngin_body_max 32k;
    xngin_cache_key $binary_remote_addr;
    proxy_pass http://api;
}
```
