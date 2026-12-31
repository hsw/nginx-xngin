# xngin metrics

xngin counts per agent group, keeps gauges per agent and reports the
verdict-cache values; the [Metrics](#metrics) tables list them all.
[`xngin_status`](#xngin_status) serves them as JSON or in the Prometheus
text format. The endpoint works the same on Angie, which can also serve
these numbers itself, in its [API tree](#angie-api-and-prometheus-xngin)
and through [`prometheus xngin;`](#prometheus-xngin). nginx and
freenginx have no API tree; there `xngin_status` is the endpoint.

## Counters: scope and lifetime

### Instance-wide

The group counters and agent gauges live in a shared memory zone the
module adds when at least one `xngin_agent_group` is configured. Every
worker counts into it, so whichever worker answers reports the whole
nginx instance: one scrape target per instance is enough. A counted
event costs one atomic increment; a gauge is a plain store into the
worker's own slot. The zone is named `xngin_stats`: with an agent group
configured, any other zone of that name (`xngin_cache_zone`, a
`shared:` zone of `xngin_ip_bans` or `xngin_ja4_bans`, and
`xngin_ban_zone` included) fails the configuration ("already declared
for a different use"). Without an agent group there is no zone: JSON
lists no groups, and the Prometheus output has only the verdict-cache
families (an empty body without `xngin_cache_zone`). The verdict-cache
values live in the cache zone and are instance-wide too.

### Restart and reload

A restart (stop and start, or a binary upgrade) starts every counter
from zero. A reload keeps each group's counters under its name:

- when the zone size stays the same nginx keeps the zone, and old
  workers still draining count into the same counters as the new ones.
  The size is three times the memory pages of each group's and each
  agent's entry; an entry holds the group name (and the agent's
  address), so the size follows the number of groups and agents. A
  group name (at most 256 bytes) always fits its entry's page; only an
  address long enough to need one more page changes the size too (with
  4 KiB pages: a group name and address past about 4000 bytes
  together). A rename, a reorder or a new address within that length
  keeps it;
- when the size changes (more or fewer groups or agents, or an address
  crossing that length), the zone is made anew at its new size: the
  counters are copied over by group name at the reload, and what old
  workers count after that is lost;
- a renamed group starts from zero, the others keep their counts. A
  name that returns after an earlier rename may resume its old counts,
  while the zone still holds them.

Prometheus `rate()` and `increase()` treat a drop to zero as a counter
reset.

Agent gauges are kept per agent: group name, place in the group and
address. While old workers drain after a reload that keeps the zone and
the agent, their conns count too, so [`conns_ready`](#agent-gauges) can
exceed the steady value until they exit. After a rename, a reorder, an
address change or a new zone size, old workers' conns are left out of
the new view. A worker that dies without exiting (killed, crashed)
cannot release its slot: the next status read skips and frees it, so its
conns drop out. A slot is known by its pid only: while another process
runs under the dead worker's pid, its last values still count (a new
worker with that pid takes the slot over and starts it from zero).

Counts can go astray, but never the zone's memory, in two rare cases:
several reloads in quick succession, before a generation's workers have
started, can let such a worker count into another group's or agent's
entry until it exits; and a status read that frees a dead worker's slot
just as a new worker reuses that pid can leave two workers on one slot.

Each agent has `NGX_MAX_PROCESSES` (1024) slots, shared by the workers
of every generation still running. A worker that finds none free logs a
`warn` and its conns are left out of the gauges; its own status shows
that agent as [`"stats":false`](#no-room) (no Prometheus series). One
that gets no slot for any agent of a group also leaves its counts for
that group out, and its own status shows the group so too.

### No room

The zone keeps room for the counters of names old workers may still use.
A reload that needs more (many renames or reorders while old workers
drain long requests) still takes: what does not fit is logged at `warn`
and left out. Such a group shows `"stats":false` in JSON without its
counter keys and has no counter series, while its agents that found
room keep their gauges; such an agent shows it without its gauge keys
and has no series. Requests through either are served as usual. A later
reload with room brings them back; what such a group counted meanwhile
is not reported.

### `master_process off`

A reload in single-process mode leaves the running configuration in
charge: nginx keeps its agent and client connections and starts none for
the new one, yet unmaps the old zone when the new configuration resizes
or drops it. So from the first reload on, the running configuration
counts into nothing: its groups and agents show `"stats":false` and have
no Prometheus series until nginx is restarted. Angie's API tree and
`prometheus xngin;` show the new configuration instead, which serves no
requests: its groups with the counts frozen at the reload, its agents at
zero. Do not drop `load_module` of xngin in such a reload: no xngin code
runs then to take the running configuration off the zone, and nginx
crashes at its next agent connect, ping or counted request. Do not
resize, rename or drop `xngin_cache_zone` in such a reload either:
nginx unmaps the old zone, which the running configuration still uses,
and crashes at its next use of that zone: an `xngin_status` request,
or a verdict-cache lookup or store on a request; restart instead. With a
master process reloads behave as described in
[Restart and reload](#restart-and-reload) and [No room](#no-room).

## Metrics

Each row gives a value's `xngin_status` JSON key, its Prometheus
family and its path in Angie's API tree. Angie API paths are relative
to `/status/http/xngin/`.

### Group counters

Prometheus labels: `group`, plus the one shown.

| JSON key | Prometheus | Angie API | value |
|---|---|---|---|
| `shed` | `xngin_shed_total` | `groups/<group>/shed` | async request inspections not sent: no conn of the group was ready, not draining, with a free stream and send-queue room (all down, connecting or draining, stream tables full, or send queues at their mark), or the NOTIFY could not be built or queued (no memory; a NOTIFY over the agent's max frame size counts in `head_oversize` instead); also those whose buffered request body could not be read or queued after the NOTIFY (no memory, a temp-file read error): the agent may still get the NOTIFY, without the body's `LAST` |
| `held` | `xngin_held_total` | `groups/<group>/held` | requests held for a connecting conn while no conn of the group was ready (draining ones do not count) |
| `held_timeout` | `xngin_held_timeout_total` | `groups/<group>/held_timeout` | held requests whose step timeout (`xngin_timeout`, or the step's `timeout=`) ran out while held |
| `head_oversize` | `xngin_head_oversize_total` | `groups/<group>/head_oversize` | request NOTIFYs still over the picked conn's negotiated `max-frame-size` after the optional fields (`ch-raw`, `ja4h-raw`, `quic-tp`, `h3-fp`) were dropped, once per NOTIFY whatever `xngin_head_uninspectable` did: denied (494), passed uninspected, shed (async step), or trimmed (`trim`, also when the trimmed NOTIFY fit and went out). A retry onto a conn with a lower cap counts again. Steady growth: heads larger than the agent accepts, or an agent that lowered its `max-frame-size` |
| `tap_sent` | `xngin_tap_total{result="sent"}` | `groups/<group>/taps/sent` | async response taps opened (NOTIFY queued); every truncated tap is one of them |
| `tap_dropped` | `xngin_tap_total{result="dropped"}` | `groups/<group>/taps/dropped` | taps skipped, never opened (see [config-reference.md](config-reference.md), *Async response tap*) |
| `tap_trunc_cap` | `xngin_tap_truncated_total{reason="cap"}` | `groups/<group>/taps_truncated/cap` | taps ended `LAST\|TRUNCATED` at `xngin_res_body_max`: expected |
| `tap_trunc_file` | `xngin_tap_truncated_total{reason="file"}` | `groups/<group>/taps_truncated/file` | ... at file-backed bytes (`sendfile`): a config matter; also a copy at the upstream input that ended with fewer bytes than the upstream declared while nginx saw no upstream error, or a `FULL_BODY` tap whose upstream input could not be hooked (no memory, or nginx ended the upstream before its input filter init) |
| `tap_trunc_queue` | `xngin_tap_truncated_total{reason="queue"}` | `groups/<group>/taps_truncated/queue` | ... where the next frame would pass the tap share of the send queue: body bytes the agent should have had are lost; the agent reads too slowly for the traffic on its conn, or `send_queue` is too small for the window (a large `xngin_res_body_max`, an agent announcing few streams) |
| `tap_trunc_timeout` | `xngin_tap_truncated_total{reason="timeout"}` | `groups/<group>/taps_truncated/timeout` | ... still open at `xngin_tap_timeout`, or at the `timeout=` of its `xngin_response_group` line |
| `tap_trunc` | — | — | the sum of the four |
| `control_dropped` | `xngin_control_dropped_total` | `groups/<group>/control_dropped` | agent CONTROL ops dropped: over `control_rate`, a frame with an entry that does not decode, a ban of a kind that is `off`, a ban with no `ip`/`ja4`, an `ip` that is not an address, a `ja4` over 256 bytes, a `ttl` that is not UINT32/UINT64, a ban a shared ban store had no room for, or a `peer-down`/`peer-up` for an upstream not in `upstream_control`, an unknown server or one down in the configuration, or with the mark store full |

A response copied to several groups counts in each of them, with the
outcome of that group's copy.

A truncated tap counts one reason: the one that ended it, except that a
final frame dropped for send-queue room counts as `queue` whatever cut
the copy (the agent lost bytes it would have had). A tap whose `LAST`
could not be queued ends with `ABORT` and counts no reason. A tap that
ends without `LAST` (the request ended first, the agent sent ABORT or a
verdict, or its conn was lost) stays in `tap_sent` and has no counter
of its own; `$xngin_tap` shows it per request (and per group, where the
location names several), as `aborted`, or as `done` when a verdict ended
it. A tap of a response whose length is known to be zero is complete
with its NOTIFY alone: no BODY frame, only `tap_sent` counts it, and
`$xngin_tap` shows `done`. An empty body of unknown length (chunked)
still ends with an empty `LAST`.

### Agent gauges

Prometheus labels: `group`, `agent`, plus the one shown. Each value is
summed over every worker.

| JSON key | Prometheus | Angie API | value |
|---|---|---|---|
| `conns_ready` | `xngin_agent_conns{state="ready"}` | `groups/<group>/agents/<address>/conns/ready` | conns past AGENT_HELLO |
| `conns_down` | `xngin_agent_conns{state="down"}` | `groups/<group>/agents/<address>/conns/down` | conns waiting to reconnect. A conn that is connecting or in its handshake is neither ready nor down, so ready + down can be less than the configured conns |
| `streams` | `xngin_agent_streams` | `groups/<group>/agents/<address>/streams` | open streams |
| `queued_bytes` | `xngin_agent_queued_bytes` | `groups/<group>/agents/<address>/queued_bytes` | frame bytes queued to the agent and not yet written to the socket (the [`conns`](#json) `out_bytes`, summed) |

### Verdict cache

The Prometheus families and the `cache/` node exist only with
`xngin_cache_zone`; no labels. `xngin_cache_entries` is a gauge, the
other two are counters.

| JSON key (under `cache`) | Prometheus | Angie API | value |
|---|---|---|---|
| `enabled` | — | — | `true` with `xngin_cache_zone`; without it `false`, and the other three are 0 |
| `hits` | `xngin_cache_hits_total` | `cache/hits` | verdict cache hits |
| `misses` | `xngin_cache_misses_total` | `cache/misses` | verdict cache misses |
| `entries` | `xngin_cache_entries` | `cache/entries` | verdicts in the cache |

## `xngin_status`

`xngin_status` (server, location) installs a content handler on its
location: JSON with no argument or `json`, the Prometheus text format
0.0.4 with `prometheus` (`Content-Type: text/plain; version=0.0.4;
charset=utf-8`); any other argument fails the configuration. It answers
GET and HEAD; other methods get 405, and a request body is read and
discarded. Restrict access as for `stub_status`:

```nginx
location = /xngin-status  { xngin_status;            allow 127.0.0.1; deny all; }
location = /xngin-metrics { xngin_status prometheus; allow 127.0.0.1; deny all; }
```

The directive is listed with the others in the
[config-reference.md](config-reference.md#location--server-context).

### JSON

`xngin_status;` (or `xngin_status json;`) returns the values of
[Metrics](#metrics), the group counters and agent gauges
instance-wide, plus this worker's own conns:

```json
{"worker":4242,
 "groups":[{"name":"waf","shed":0,"held":2,"held_timeout":0,
   "head_oversize":0,"tap_sent":120,"tap_trunc":7,"tap_trunc_cap":5,"tap_trunc_file":0,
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
- `conns`: this worker's own conns to the agent, one entry each (every
  worker has its own); another worker answers with its own list. The
  agent gauges are the sum over every worker's list. `draining`: the
  agent sent DISCON; the conn takes no new request and closes once the
  ones in flight end and what is queued for the agent is written
  (`ready` stays true, and it counts in `conns_ready`).
- `cache`: the verdict cache (`xngin_cache_zone`).
- Group names and addresses are JSON-escaped; `addr` is the `server`
  argument as written.

### Prometheus

`xngin_status prometheus;` returns the group-counter and agent-gauge
families of [Metrics](#metrics), then the verdict-cache ones (only
with `xngin_cache_zone`). Every family has `# HELP` and `# TYPE`;
counters end in `_total`. Label values escape `\`, `"` and newline. A
group that lists the same address twice gets one series for it, the
sum of both (JSON lists each); an entry shown as `"stats":false` adds
nothing, and with both so there is no series. The per-worker `conns`
list and `worker` are JSON only.

```text
# HELP xngin_tap_truncated_total Response taps that ended truncated, by reason: cap (xngin_res_body_max), file (a file-backed buffer, or no upstream bytes for the tap), queue (no room in the send queue), timeout (xngin_tap_timeout, or the timeout= of an xngin_response_group line).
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

A scrape config and alert examples:
[examples.md §12](examples.md#12-monitoring-xngin_status-prometheus).

## Angie API and `prometheus xngin`

On Angie with its API tree (built by default; its `api` or `metric`
module enables it) the module also adds the instance-wide part of
`xngin_status` to the tree; the Angie API column of the
[Metrics](#metrics) tables gives the path of each value. Values are
keyed by group name and `server` address as written. A group shown as
`"stats":false` keeps only its `agents`, an agent shown so has no key,
and an address listed twice is one key with the sum (an entry shown so
adds nothing, and with both so there is no key). `conns` here is the
summed gauges; the per-worker list is in `xngin_status` JSON.
Reloads act as on `xngin_status` (but see
[`master_process off`](#master_process-off)).

### `prometheus xngin`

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

### Limits

From how Angie builds paths and series:

- `"`, `\` or a newline in a group name or address: no series in
  `prometheus xngin;` (Angie copies label values unescaped, and one bad
  line fails the scrape). The API tree and `xngin_status` show it.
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
