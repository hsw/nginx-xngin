# leak_watch

An xngin agent that watches response bodies for data leaks: SQL errors,
stack traces, keys, as the CRS "data leakages" response rules do. It is
a monitor. It never blocks: every answer is `allow`, and each hit is one
JSON line in an event log.

It works on async response taps (`xngin_response async`): nginx copies
the first `xngin_res_body_max` body bytes to the agent while the
response goes to the client unchanged, so the client never waits for
the agent. The agent takes each tap's BODY frames through an SDK
`BodySink` as they arrive, decodes them per `Content-Encoding`
(`xngin_rs::decode::StreamDecoder`) and searches the decoded bytes,
across frame boundaries. The first hit writes the event and stops the
copy (`Flow::Stop`).

Only taps are scanned. A held response (`xngin_response on`) gets an
immediate `allow` with no scan, so use `xngin_response async`.

nginx side: [docs/examples.md §11](../../../../docs/examples.md#11-data-leak-monitoring-leak_watch-example).

## Run

```sh
cd agents/rust
cargo run --release --example leak_watch -- \
    --listen unix:/run/xngin/leak.sock --pm-file leaks.txt \
    --events /var/log/xngin/leaks.jsonl
```

| flag | default | meaning |
|---|---|---|
| `--listen ADDR` | required | `unix:/path` or `[tcp:]host:port` |
| `--pm-file FILE` | — | a list of phrases |
| `--re-file FILE` | — | a list of regexes |
| `--pm-icase` | off | phrases match in any ASCII case |
| `--re-icase` | off | every regex is case-insensitive unless it says `(?-i)` |
| `--re-window N` | 4096 | bytes before a new piece of body that a regex match may start in |
| `--events PATH\|-` | `-` | event log, appended to; `-` is stdout |
| `--max-decoded N` | 65536 | decoded bytes scanned per response |
| `--stats-interval S` | 60 | seconds between stats lines on stderr; `0`: none |
| `--threads N` | 2 | tokio worker threads |
| `--tap-max N` | twice `max_streams` (512) | tap slots per agent conn (`Server::max_tap_streams`) |

Exactly one of `--pm-file` and `--re-file` is required. A bad start
(both lists, neither, an unreadable or empty list, a bad regex, which
is named by its line number) exits with status 2 before anything
listens.

## Lists

One pattern per line. Blank lines and lines starting with `#` are
skipped, and surrounding whitespace is trimmed.

```text
# leaks.txt
You have an error in your SQL syntax
Traceback (most recent call last)
-----BEGIN RSA PRIVATE KEY-----
```

- `--pm-file`: literal phrases in one Aho-Corasick automaton, like
  ModSecurity's `@pmFromFile`. Matching is exact case by default.
  `--pm-icase` makes the whole list case-insensitive for ASCII letters
  only, so `Échec` does not match `échec`.
- `--re-file`: Rust [`regex`](https://docs.rs/regex) syntax, all lines
  in one `RegexSet`, like `@rx`, searched over the body bytes as they
  are. Flags go inline per line: `(?i)` (Unicode case folding), `(?s)`,
  `(?m)`, `(?x)`, `(?-u)`. `--re-icase` makes every line
  case-insensitive; a line's own `(?-i)` wins.

A process runs one list. To watch phrases and regexes, run two agents
or write the phrases as regexes. Use `--re-file` with `(?i)` for
non-ASCII case folding, or for a list where only some lines ignore
case.

The body arrives in pieces (BODY frames, then decoder output). A phrase
split across pieces is always found. A regex is matched against each
new piece with the last `--re-window` bytes in front of it, so a match
that crosses a piece boundary is missed when it starts further back than
that. Keep bounded repeats under the window (`.{0,N}` with N below it)
or raise `--re-window`; each piece is searched again with the window in
front, which costs CPU. `$` and `\b` treat the end of a piece as the end
of the text.

## Decoding and sizes

`Content-Encoding` `gzip` (`x-gzip`), `deflate`, `br` and `zstd` are
decoded; a body without one is scanned as is, unless it starts with the
gzip or zstd magic bytes, then it is decoded as that (`sniffed`). A
list of codings (`gzip, br`, a repeated header, even `identity, gzip`)
or an unknown one is not scanned (`unsupported`). The engine sends
`content-encoding` even when header filters would drop it.

Two sizes bound a response, independently:

| setting | where | bounds |
|---|---|---|
| `xngin_res_body_max` | nginx | raw (still coded) bytes the engine copies per response |
| `--max-decoded` | leak_watch | decoded bytes scanned per response; identity bodies too |

`truncated` (in the event and as a counter) means the body was not
scanned whole: the engine cut the copy (BODY `LAST|TRUNCATED`, see
[docs/examples.md §10](../../../../docs/examples.md#10-async-response-tap))
or the agent reached `--max-decoded` (for a coded body, the decoder's
`Capped`). The engine's flag comes with the last frame, so a tap that
stops early (a hit, an unsupported coding, a corrupt stream) never sees
it. The event of a hit therefore usually says `false`, even when the
response was longer than `xngin_res_body_max`.

## Events

One line per hit (keys are sorted):

```json
{"client_ip":"192.0.2.10","ct":"text/html","encoding":"gzip","host":"www.example.com","kind":"pm","matched":"Traceback (most recent call last)","method":"GET","request_id":"","status":500,"truncated":false,"ts":1764680000.123,"uri":"/orders?id=7","x_request_id":"4f6c1d2e9a0b"}
```

| field | value |
|---|---|
| `ts` | Unix time of the hit, in seconds |
| `kind` | `pm` (`--pm-file`) or `re` (`--re-file`) |
| `matched` | the list entry that hit, as written in the file (a regex: its source); never body bytes |
| `host` | the request's `Host` header from `req-headers`; `""` without one |
| `method`, `uri` | the request's method and URI with its arguments |
| `status` | the status the client got |
| `request_id` | the engine's `request-id`, the same as in the request's NOTIFY; `""` where the location has no request inspection |
| `x_request_id` | the first `X-Request-ID` request header; absent without one |
| `client_ip` | the client address (`src-ip`); absent when the client connected over a unix socket |
| `ct` | the response `Content-Type`; `""` without one |
| `encoding` | the `Content-Encoding` values joined with `,`, or the sniffed coding; `""` for none |
| `truncated` | the body was not scanned whole (see above) |

Fields from the client's bytes are JSON-escaped, invalid UTF-8 becomes
U+FFFD, and U+0085, U+2028 and U+2029 are escaped too, so one event is
always one line.

`host` and `x_request_id` come from the NOTIFY's `req-headers`, which
`xngin_header_include`/`xngin_header_exclude` filter: with an include
list, name `host` and `x-request-id` in it. `X-Request-ID` reaches nginx
only if the client or the proxy in front sends it; an edge nginx can set
it with `proxy_set_header X-Request-ID $request_id;`.

`client_ip` is the address of nginx's client. Behind a proxy or a load
balancer that is the proxy, unless the realip module replaces it
(`set_real_ip_from` + `real_ip_header`).

An event has no rule id: `kind` and `matched` name the hit. If your log
pipeline needs one, add a field in `Sink::emit` (`watch.rs`) or map
`matched` to ids downstream.

Events go to a writer thread through a queue of 16384 lines. When it is
full the event is dropped (`events_dropped`); a scan never waits for
the log.

## Scaling

Sinks run inline on their connection's read loop: one agent conn
decodes and scans its taps one at a time, on one core. To use more
cores, give the agent more conns (each nginx worker opens `keepalive` ×
`weight` per `server` of the `xngin_agent_group`) and set `--threads`
to match. A group of its own (`xngin_response_group`) keeps tap work
off the conns that carry blocking request inspection.

## Stats

Every `--stats-interval` seconds, on stderr:

```text
leak_watch: stats responses=N truncated=N decode_partial=N decode_error=N unsupported=N no_encoding=N sniffed=N hits=N events_dropped=N taps_skipped=N write_errors=N
```

| counter | counts |
|---|---|
| `responses` | taps scanned to their end: a hit, a stop or the last frame (an aborted tap is not counted) |
| `truncated` | responses not scanned whole |
| `decode_partial` | coded bodies cut or corrupt after some output; a coded body the engine cut usually counts here too |
| `decode_error` | coded bodies corrupt before any output |
| `unsupported` | responses with a list of codings or an unknown one, not scanned |
| `no_encoding` | taps without `Content-Encoding` |
| `sniffed` | of those, bodies decoded by their magic bytes |
| `hits` | hits, logged or dropped |
| `events_dropped` | events lost to a full queue |
| `taps_skipped` | taps the SDK skipped because their conn had no tap slot free: not scanned at all. When it grows, raise `--tap-max` |
| `write_errors` | failed event writes or flushes; the first is reported on stderr |

## Cost per tap

CPU time of the sink for one 32 KiB response, measured on one x86-64
core (release build with the flags in Build; 16 KiB BODY frames; a
three-phrase list; no match unless noted):

| Response | µs per tap |
|---|---|
| identity | 5.5 |
| gzip | 21 |
| br | 34 |
| zstd | 36 |
| identity, hit 1 KiB in | 3.6 |

The body is a synthetic text page that compresses well; real pages
differ. NOTIFY parsing and socket I/O are not included. To measure on
your machine:

```sh
cd agents/rust
RUSTFLAGS="-C target-cpu=x86-64-v3 -C llvm-args=-x86-branches-within-32B-boundaries" \
    cargo test --release --test leak_watch_handler -- --ignored --nocapture --exact cost_per_tap
```

## Build

```sh
cd agents/rust
RUSTFLAGS="-C target-cpu=x86-64-v3 -C llvm-args=-x86-branches-within-32B-boundaries" \
    cargo build --release --example leak_watch
# target/release/examples/leak_watch
```

`x86-64-v3` lets the compiler use AVX2, BMI2 and FMA everywhere, not
only where a library checks the CPU at run time; the binary then needs
a CPU that has them. The second flag keeps branches from crossing or
ending on 32-byte boundaries, which the microcode update for Intel's
JCC erratum makes slow on the affected cores. Drop both flags for other
targets.
