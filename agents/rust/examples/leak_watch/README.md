# leak_watch

An xngin agent that watches response bodies for data leaks: SQL errors,
stack traces, keys, as the CRS "data leakages" response rules do. Each
hit is one JSON line in an event log, in the shape of a ModSecurity v3
JSON audit-log record. By default it is a monitor and
answers `allow` to everything; with `--action deny` it also denies a
held response that hits.

It scans both kinds of response stream:

- async response taps (`xngin_response async`): nginx copies the first
  `xngin_res_body_max` body bytes to the agent while the response goes
  to the client unchanged, so the client never waits for the agent;
- held responses (`xngin_response on`): nginx holds the response until
  the agent's verdict, so the client waits for the scan.

The agent takes each response's BODY frames through an SDK `BodySink`
as they arrive, decodes them per `Content-Encoding`
(`xngin_rs::decode::StreamDecoder`) and searches the decoded bytes,
across frame boundaries. The first hit writes the event and ends the
stream:

| stream | hit, `--action log` | hit, `--action deny` | no hit |
|---|---|---|---|
| tap | event, the copy stops | the same: a tap cannot deny | no event; the scan ends at the body's end, the engine's cut, the `--max-decoded` cut, an unsupported coding or a corrupt one |
| held | event, `allow` at once | event, deny with `--deny-status` and reason `leak` | `allow` at the body's end, the `--max-decoded` cut, an unsupported coding or a corrupt one |
| request | allowed at its NOTIFY, not scanned | the same | the same |

A request is allowed at its NOTIFY (`early_verdict`), so the engine
sends no request body and the agent buffers none: a request group may
point at leak_watch. `--action deny` with only taps configured in
nginx blocks nothing.

nginx side: [docs/examples.md §11](../../../../docs/examples.md#11-data-leak-monitoring-leak_watch-example).

## Held responses

Hold costs the client the scan: nginx sends no byte of the response
until the verdict. Under hold:

- the verdict reason is `leak` (`$xngin_reason`); the matched entry is
  only in the event;
- a body whose declared length is over `xngin_res_body_max` never
  reaches the agent. A body of unknown length (chunked) streams to the
  agent until it grows past the cap. A verdict that comes back before
  then ends the hold: a hit is denied under `--action deny`; an `allow`
  (a hit under `--action log`, the `--max-decoded` cut, an unsupported
  or corrupt coding) releases the response, and the rest of the body
  passes unscanned, even under `xngin_res_oversize fail`. A body still
  being scanned when it grows past the cap gets the engine's ABORT
  (`aborted`, no event): the engine releases the response, or fails it
  under `xngin_res_oversize fail`;
- a hit past `--max-decoded` is not found, so it is not denied;
- under `--action deny`, a body without `Content-Encoding` is scanned
  as it is, never sniffed (see [Decoding and sizes](#decoding-and-sizes)):
  an opaque download such as a `.tar.gz` is not denied for what it
  holds decompressed. `--action log` sniffs as on a tap, so as a
  shadow of `deny` it can differ: a body without `Content-Encoding`
  that starts with the gzip or zstd magic is decoded under `log` and
  may log a hit that `deny` would not act on (or, if it fails to
  decode, count as `decode_error` where `deny` scans it as is). The
  event does not say whether its `leak_watch.encoding` was sniffed; `sniffed`
  bounds how many responses (taps included) this can concern;
- a deny that comes while the upstream body is still downloading keeps
  the response out of `proxy_cache`; a deny that comes after nginx read
  the whole upstream body (a hit in the last frame, say) does not, and
  every cached serve of it is held and scanned again, as hold does for
  every cached response.

nginx's side of hold (`xngin_fail`, `xngin_timeout`, `proxy_cache`):
[docs/examples.md §11](../../../../docs/examples.md#11-data-leak-monitoring-leak_watch-example).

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
| `--re-window N` | 4096 | bytes before a new piece of body that a regex match may start in (fewer when every line has a longest match); at most 1048576 (1 MiB) |
| `--events PATH\|unix:PATH\|-` | `-` | event log, appended to (created with mode 0640, less the umask); `unix:PATH` sends the events to a unix socket instead (see [Events to a unix socket](#events-to-a-unix-socket)); `-` is stdout |
| `--max-decoded N` | 262144 | decoded bytes scanned per response |
| `--metrics-listen IP:PORT` | off | serve Prometheus metrics at `http://IP:PORT/metrics` (see Metrics); port `0` picks a free one |
| `--threads N` | 2 | tokio worker threads |
| `--tap-max N` | twice `--max-streams` | tap slots per agent conn (`Server::max_tap_streams`); `0` means 1 |
| `--action log\|deny` | `log` | what a hit on a held response does: `log` writes the event and allows, `deny` also denies the response. A tap only logs |
| `--deny-status N` | 403 | the status of a deny, 400 to 599; only with `--action deny` |
| `--max-streams N` | 4096 (the SDK's) | the `max-streams` the agent advertises (`Server::max_streams`): the engine keeps at most that many streams open per agent conn, held responses included. A held response (or a request step) that finds every conn full is not held: it gets nginx's `xngin_fail` (default `close`: a 503; `open`: it passes unscanned), under `--action log` too, and a tap is skipped, unscanned; so a low value trades memory for failed or unscanned responses (see [Scaling](#scaling)) |
| `--context BYTES` | 4096 | decoded body bytes an event keeps each side of the first match, and the most it keeps of each line's matched bytes; `0` keeps no body byte; at most 65536 (see [Events](#body-bytes-and---context)). Each open response keeps up to this many decoded bytes for it (see [Scaling](#scaling)) |
| `--check-config` | off | check the list and `--events`, print one line and exit (see [Checking a configuration](#checking-a-configuration)) |

Exactly one of `--pm-file` and `--re-file` is required. A bad start
exits with status 2 before anything listens: both lists or neither, an
unreadable (named by its path), non-UTF-8 or empty list, a bad regex
(named by its line number), a set of regexes over the regex crate's
size limit, a switch of the other list kind (`--pm-icase` with
`--re-file`, `--re-icase` or `--re-window` with `--pm-file`), a
malformed number, `--re-window` above 1 MiB, `--context` above 65536,
`--max-decoded 0`, a
`--metrics-listen` that is not an IP address with a port, an
`--action` other than `log` or `deny`, a `--deny-status` outside 400
to 599 or without `--action deny`, `--max-streams 0`, or an `--events`
that starts with `tcp:` or `tls:` or names a unix socket by an empty,
relative or too long path.
An events file that cannot be opened, a runtime that cannot start or
an address it cannot listen on (`--listen` or `--metrics-listen`)
exits with status 1.

The list is read at start and again on SIGHUP (see
[Reloading the list](#reloading-the-list)).

## Lists

One pattern per line. Surrounding whitespace is trimmed, then blank
lines and lines starting with `#` are skipped, so a phrase cannot start
with `#` or keep leading or trailing spaces: write it as a regex
(`\#`, `[ ]`).

```text
# leaks.txt
You have an error in your SQL syntax
Traceback (most recent call last)
-----BEGIN RSA PRIVATE KEY-----
```

- `--pm-file`: literal phrases, like ModSecurity's `@pmFromFile`,
  searched with [`aho-corasick`](https://docs.rs/aho-corasick): its
  packed SIMD searcher for a list of 2 to 64 phrases of at most 64
  bytes each (fewer phrases when one is a single byte; on CPUs that
  have the instructions it needs), else an automaton. On text that
  keeps meeting the phrases' letters, such as HTML for a list of domain
  names, the automaton costs several times more per byte; on a body
  made of near matches of one phrase (its first bytes over and over),
  the packed searcher does. Matching is exact
  case by default. `--pm-icase` makes the whole list case-insensitive
  for ASCII letters only, so `Échec` does not match `échec`.
- `--re-file`: Rust [`regex`](https://docs.rs/regex) syntax, all lines
  in one `RegexSet`, like `@rx`, searched over the body bytes as they
  are. Flags go inline per line: `(?i)` (Unicode case folding), `(?s)`,
  `(?m)`, `(?x)`, `(?-u)`. `--re-icase` makes every line
  case-insensitive; a line's own `(?-i)` wins.

A process runs one list. A group sends a response, tapped or held, to
one of its agents, so two agents in one group would each see only part
of the traffic. To search tapped responses with two lists, run two
agents, each in a group of its own, with an `async`
`xngin_response_group` line for each group: every group gets its own copy
([docs/examples.md §17](../../../../docs/examples.md#17-one-response-to-several-agents)).
A held response goes to one group only. To search phrases and regexes
in one agent, write the phrases as regexes (escape `.`, `(`, `[` and the
like). Use `--re-file` with `(?i)` for non-ASCII case folding, or for a
list where only some lines ignore case.

The body arrives in pieces (BODY frames, then decoder output). A phrase
split across pieces is always found. A regex is matched against each
new piece with the last `--re-window` bytes in front of it (and the
character before them, for `\b` and `^`), so a match that crosses into
a piece is found when it starts at most `--re-window` bytes before it.
Put as a limit on length: a match of at most `--re-window` + 1 bytes is
always found, unless it ends in an assertion that needs bytes beyond
the match (`\b`, `\B`, `$`; in Unicode mode a word boundary next to a
multi-byte character), which may be in the next piece. Count bytes, not
characters: fixed text counts too, and a Unicode `.` can take 4 bytes.
Keep bounded repeats under the window (`.{0,N}` with N below it) or
raise `--re-window`. `$`, `\z`, `\b` and `\B` treat the end of a piece
as the end of the text, so `ORA-\d{3}\b` can fire on `ORA-123` when
`45` follows in the next piece.

When every line has a longest match (no `*`, `+` or open `{n,}`), the
scan keeps only that many bytes plus 4 in front of a new piece, if that
is less than `--re-window`, and finds the same matches as with the
whole window.

Regexes cost more than phrases:

- Each piece is searched again with the window in front of it,
  however small the piece: with a line that has no longest match
  (`.*`, `\w+`), many small BODY frames (an upstream read through 4k
  proxy buffers) multiply the work. Lines of bounded length keep the
  window short, so the piece size hardly matters.
- `\b` is Unicode-aware by default. On a body with non-ASCII text it
  makes the regex engine fall back from its fast DFA to a much slower
  one, many times slower per window, and this runs on the conn's read
  loop. Write `(?-u:\b)` (an ASCII word boundary) unless you need
  Unicode words.
- Each line is compiled a second time on its own, which a hit uses
  to find the bytes each line matched for the event, so a list takes about
  twice the memory of the set alone. A reload holds the new list and
  the running one at once (see
  [Reloading the list](#reloading-the-list)): twice that again while it
  runs. Size `MemoryMax` for a large `--re-file` with this in mind.

## Decoding and sizes

`Content-Encoding` `gzip` (`x-gzip`), `deflate`, `br` and `zstd` are
decoded, and `identity` is scanned as is. A body without the header,
or with one empty value, is scanned as is too, unless it starts with
the gzip or zstd magic bytes: then it is decoded as that (`sniffed`),
except on a held response under `--action deny`, which is always
scanned as is. A list of codings (`gzip, br`, a repeated header, even
`identity, gzip`) or an unknown one is not scanned (`unsupported`).
The engine sends `content-encoding` even when header filters would
drop it.

Sniffing has a blind spot: a body without the header that starts with
the gzip or zstd magic and then fails to decode counts as
`decode_error` and is not scanned as plain text. Whoever controls the
response body can use that to hide it from the monitor. A held
response under `--action deny` has no such blind spot, and no sniffing.

Two sizes bound a response, independently:

| setting | where | bounds |
|---|---|---|
| `xngin_res_body_max` | nginx | raw (still coded) bytes the engine copies per tap; a held body over it is released or failed, not cut (see [Held responses](#held-responses)) |
| `--max-decoded` | leak_watch | decoded bytes scanned per response; identity bodies too |

A coded body decodes to several times its raw size, so a cap equal to
`xngin_res_body_max` scans only the start of a compressed copy. Set
`--max-decoded` to at least the largest decoded size of a copy of
`xngin_res_body_max` raw bytes, and never below `xngin_res_body_max`
itself. The default, 256 KiB, covers a 64k copy that decodes to four
times its size. The scan's CPU time per response grows roughly
linearly with the decoded bytes it scans.

`truncated` (`leak_watch.truncated` in the event, and a counter) means the body was not
scanned whole: the engine cut the copy (BODY `LAST|TRUNCATED`, see
[docs/examples.md §10](../../../../docs/examples.md#10-async-response-tap);
taps only, the engine never cuts a held body)
or decoded output went past `--max-decoded`, for identity and coded
bodies alike (a body of exactly `--max-decoded` bytes is whole). The
engine's flag comes with the last frame, so a tap that stops early (a
hit, an unsupported coding, a corrupt stream) never sees it. Nor does
a stop on the last frame itself (a hit or a decode end inside the
`LAST|TRUNCATED` frame): the tap ends before the flag reaches it, so
neither the event nor the counter carries it. The event of a hit
therefore usually says `false`, even when the response was longer than
`xngin_res_body_max`; it says `true` when the hit lies in the piece
that went past `--max-decoded`, or in bytes held until the last frame
of a cut tap (decoder output, or a body that ended inside a gzip/zstd
magic prefix).

## Events

One JSON line per hit, in the shape of a ModSecurity v3 JSON audit-log
record: a log pipeline that takes ModSecurity's records from nginx
takes these too. Shown here indented; in the log it is one line:

```json
{"transaction":{
  "client_ip":"192.0.2.10",
  "time_stamp":"Tue Dec 15 13:27:25 2026",
  "server_id":"web1",
  "unique_id":"5f0e4d3c2b1a09f8e7d6c5b4a3928170",
  "is_interrupted":false,
  "request":{"method":"GET","http_version":"1.1","hostname":"www.example.com","uri":"/orders?id=7",
    "headers":{"host":"www.example.com","user-agent":"curl/8.5.0","x-request-id":"4f6c1d2e9a0b"}},
  "response":{"body":"<pre>Traceback (most recent call last)\n  File \"/app/views.py\", line 12\n","http_code":500,
    "headers":{"Content-Encoding":"gzip","Content-Type":"text/html","Content-Length":"1832"}},
  "producer":{"modsecurity":"leak_watch 0.1.0","connector":"xngin","secrules_engine":"DetectionOnly"},
  "messages":[{"message":"Traceback (most recent call last)","details":{
    "match":"Matched \"Operator `PmFromFile' with parameter `/etc/leak_watch/leaks.txt' against variable `RESPONSE_BODY' (Value: `Traceback (most recent call last)' )",
    "ruleId":"3","file":"/etc/leak_watch/leaks.txt","lineNumber":"3",
    "data":"Matched Data: Traceback (most recent call last)"}}],
  "leak_watch":{"mode":"tap","action":"log","kind":"pm","encoding":"gzip","truncated":false,"full_body":false}}}
```

Keys come in the order shown, not sorted. A field leak_watch cannot
know is left out, never written empty. All fields are under
`transaction`:

| field | value | absent when |
|---|---|---|
| `client_ip` | the client address (`src-ip`) | the client connected over a unix socket |
| `time_stamp` | local time of the hit, in ctime's form as ModSecurity writes it (`%a %b %e %H:%M:%S %Y`: a day below 10 is padded with a space) | never |
| `server_id` | the agent host's name, read from `/proc/sys/kernel/hostname` once at start | it cannot be read |
| `unique_id` | the engine's `request-id`, the same as in the request's NOTIFY | no `http-request` was made for it in the location that serves the response (the id is empty or not sent): for example, the location has no request inspection, no `xngin_group` line matched, the verdict came from the cache, or no agent connection was usable |
| `is_interrupted` | `true` when the hit denied the response (a held response under `--action deny`: the client never got it), else `false` | never |
| `request.method`, `request.uri` | the request's method, and its URI as the client sent it: with its full query string (tokens and personal data included), not normalized | never (`""` when not sent) |
| `request.http_version` | the request's HTTP version, as the engine sends it | not sent |
| `request.hostname` | the first `Host` request header | no `Host` among the request headers |
| `request.headers` | every request header nginx sent (`req-headers`) | none sent: filtered out, or dropped by the engine |
| `response.body` | the decoded body around the first match (see below) | `--context 0` |
| `response.http_code` | the response's status as nginx had it: on a tap, the one the client got; on a held response, the upstream's, also when a deny replaced it | never (`0` when not sent) |
| `response.headers` | every response header nginx sent (`headers`), plus `Content-Type` and `Content-Length` from the NOTIFY's own fields when the headers lack them | nothing to write |
| `producer.modsecurity` | `leak_watch` and its version | never |
| `producer.connector` | `xngin` | never |
| `producer.secrules_engine` | `On` for a held response under `--action deny` (the hit denies it), else `DetectionOnly` | never |
| `messages[]` | one entry per list line that matched, at most 16 (see below) | never empty |
| `messages[].message` | the list line, as written in the file (a regex: its source) | never |
| `messages[].details.match` | ``Matched "Operator `OP' with parameter `LIST' against variable `RESPONSE_BODY' (Value: `BYTES' )``: OP is `PmFromFile` (`--pm-file`) or `Rx` (`--re-file`), LIST the list path, BYTES the matched bytes, cut at `--context`. Under `--context 0` the `(Value: ...)` part is left out | never |
| `messages[].details.ruleId`, `lineNumber` | the line's number in the list file, from 1, comments and blank lines counted, as a string | never |
| `messages[].details.file` | the list path as given on the command line | never |
| `messages[].details.data` | `Matched Data: BYTES`, BYTES as in `match` | `--context 0`, or no byte of the match was kept (below) |
| `leak_watch.mode` | `tap` (`xngin_response async`) or `hold` (`xngin_response on`) | never |
| `leak_watch.action` | what the hit did: `deny` (a held response under `--action deny`) or `log` (everything else, a tap under `--action deny` included) | never |
| `leak_watch.kind` | `pm` (`--pm-file`) or `re` (`--re-file`) | never |
| `leak_watch.encoding` | the `Content-Encoding` as sent (e.g. `x-gzip`), or the sniffed coding; `""` for none | never |
| `leak_watch.truncated` | the body was not scanned whole (see [Decoding and sizes](#decoding-and-sizes)) | never |
| `leak_watch.full_body` | the NOTIFY carried `FULL_BODY`: the scanned body is the upstream body from byte 0, not the Range window of the client's 206, so the hit may lie outside the bytes the client got | never |

How the fields map onto a ModSecurity record:

- each list line is a rule: `ruleId` and `lineNumber` are its line
  number, `file` the list, `message` the line itself;
- a phrase list is ModSecurity's `@pmFromFile`, a regex list its `@rx`,
  both against `RESPONSE_BODY`;
- `secrules_engine` says whether the hit could block: `On` only where
  it denies, `DetectionOnly` for every tap and for `--action log`;
  `is_interrupted` is `true` for the same events, as ModSecurity marks
  a transaction it blocked;
- `leak_watch` has no place in a ModSecurity record. A pipeline that
  expects the record's fields only can drop it.

Never written, though a ModSecurity record has them: `client_port`,
`host_ip`, `host_port`, `request.body`,
`details.reference`, `ver`, `rev`, `tags`, `severity`, `maturity`,
`accuracy` and `producer.components`. Nor is `X-Request-ID` a field of
its own: it is in `request.headers` when nginx sends it, and
`unique_id` never falls back to it.

### Body bytes and `--context`

`--context BYTES` (default 4096, at most 65536) sets how much of the
decoded body an event keeps:

- `response.body`: up to `--context` bytes before the first match, the
  match, and up to `--context` bytes after it. The bytes before it may
  come from earlier pieces of the body; the bytes after it come only
  from the piece of the body the hit is in (a BODY frame, or one output
  of the decoder), and never from past the `--max-decoded` cut;
- each line's matched bytes (in `details.match` and `details.data`, and
  the match in `response.body`): at most `--context` bytes, then
  ` (N bytes omitted)`, as ModSecurity writes `(N characters omitted)`.
  A phrase is never that long; a regex such as `secret.*` could
  otherwise take the rest of the piece. N counts every byte of the
  match not written, the ones lost before the kept tail included
  (below).

The bytes are the decoded ones, in their original case (also under
`--pm-icase`), not the coded bytes of the wire. Of the bytes before
the piece of the hit, only the last `--context` are kept: a match that
began earlier (a long regex match, with `--re-window` above
`--context`) keeps its part from there on, and a match that lies
wholly before them has no `details.data` and a `Value` of the mark
alone (`` ` (N bytes omitted)' ``). Either way N counts the bytes lost
before the tail too.

`--context 0` writes no body byte: no `response.body`, no
`details.data` and no `(Value: ...)`.

### Matched lines

`messages[]` holds every list line that matched, up to 16, in the
bytes the scan searched when it found the hit: the piece of body that
hit and the window in front of it (see [Lists](#lists)). The scan stops
at the first hit, so nothing after that piece is searched. The first
entry is the line the scan reported, and the only one the metrics
count (`hits`, `held_hits`, `pattern_hits`); the others are in the event
alone. Then:

- phrases: each phrase once, at its first occurrence, in body order
  (the first entry is the leftmost match). Occurrences are taken
  without overlap, so a phrase found only inside another one's match
  is not listed;
- regexes: in line order (the first entry is the lowest line that
  matched), each with the leftmost match of its line.

A line that matches only past the piece of the hit is not listed.

### Headers

`request.headers` and `response.headers` are objects of name to value,
in the order nginx sent them. Names keep the spelling of their first
occurrence and are grouped ASCII case-insensitively (`Cookie` and
`cookie` are one); a repeated name's values are joined with `, `, those
of `cookie` with `; `. `Content-Length` added from the NOTIFY is a
decimal string.

They hold what nginx sends after `xngin_header_include` and
`xngin_header_exclude`, which filter both: with an include list only
the names it lists are there (`content-encoding` of a response is sent
listed or not). Without filters every header is there, credentials
included: `Authorization`, `Cookie`, `Set-Cookie`. The request headers
are also the first part the engine leaves out when a NOTIFY would not
fit the frame size: then `request.headers` and `request.hostname` are
absent. `X-Request-ID` reaches nginx only if the client or the proxy in
front sends it; an edge nginx can set it with
`proxy_set_header X-Request-ID $request_id;`.

### Text and escaping

The scanned bytes are the ones the engine copied, which are not always
the ones the client got. Under `FULL_BODY` (a Range nginx answered from
a live upstream's 200) they are the whole upstream body up to the cap,
while `http_code` stays the client's 206. When the client goes away
during a cacheable or `proxy_store` fetch, nginx completes the fetch,
and the engine copies the body to its end: a hit may lie past what the
client received.

Body bytes, matched bytes, header names and values, the method and
the URI are written as text: invalid UTF-8 becomes U+FFFD (a
multi-byte character cut at the edge of `response.body` too). Header
names are grouped after that, so two names that differ only in their
invalid bytes are one key. They are JSON-escaped, and
U+0085, U+2028 and U+2029 are escaped too, so one event is always one
line.

`client_ip` is the address of nginx's client. Behind a proxy or a load
balancer that is the proxy, unless the realip module replaces it
(`set_real_ip_from` + `real_ip_header`).

### Size and the queue

An event is 3 to 20 KiB typically: the request and response headers,
and with the default `--context` up to 12 KiB of body. The body bytes
in an event are bounded by `--context`: `response.body` holds up to 3
× context, and each of the 16 lines its matched bytes, up to context,
twice (`Value` in `details.match` and `details.data`). That is 35 ×
context bytes, which JSON writes as up to six bytes each when they are
control bytes (`\u0001`): about 0.8 MiB with the default `--context`,
about 13 MiB at 65536. The method, URI and headers come from a NOTIFY
of at most 16 KiB: escaped, up to 96 KiB more. Only a body full of
control bytes that matches 16 long regexes gets near these figures.
The list lines are not bounded: each of the 16 `messages[].message` is
a whole line of the list, and a regex line can be long (a `(?x)` regex
with a long comment, say), so an event is as large as the list's
longest 16 lines on top of the figures above.

Events go to a writer thread through a queue of 1024 lines. The bound
is fixed so that the worst case below is known; a larger queue would
only put off the drops while the writer is stalled. The queue counts
lines, not bytes: full of events of the size above, it holds
about 0.9 GiB with the default `--context` (13 GiB at 65536), more
with long list lines. `MemoryMax` has to cover it on top of the open
responses (see [Scaling](#scaling)) if the writer can stall (a slow or
full disk, a socket's receiver that is away or slow). When it is full,
or the writer thread is gone (it panicked; the agent then exits 1 at its
stop), the event is dropped (`events_dropped`); a scan never waits for
the log. A deny still happens without its event, and still counts in
`hits` and `held_hits`. The thread writes in batches of at most 256
lines and flushes after each one (to a socket, line by line).

### Events to a unix socket

`--events unix:/run/collector/events.sock` keeps the events out of any
file: the agent connects to the unix stream socket at that path, where
a log collector listens, and sends each event as one JSON line, the
same line a file gets. The path has to be absolute. A file whose own
name starts with `unix:`, `tcp:` or `tls:` is given with `./` in front.

The agent needs no receiver to start or to scan. It connects at the
start, and when a connect or a write fails, it tries again every second
while an event waits: the event goes out whole on the new connection,
then the queued ones, in order. (The receiver may find the cut start of
that event at the end of the old connection: drop a last line without
its newline.) With no event waiting a lost connection stays unnoticed
until the next event, which is then sent on a new one.

stderr gets one line when the socket fails, another only when the
reason changes, and one when events go out again, none with any part of
an event:

```text
event socket /run/collector/events.sock: No such file or directory (os error 2); events wait in the queue
event socket /run/collector/events.sock: connected
```

Every failed connect and write counts in `write_errors`: while it
rises, events wait. A receiver that is connected but does not read
raises nothing until the queue is full: watch `events_dropped` too.
Events are lost

- when the queue is full: up to 1024 events wait behind the one being
  sent, later ones are dropped and count in `events_dropped`, so a long
  outage keeps the oldest;
- when the agent stops while the receiver is away or does not read:
  what it could not send in 5 s, counted on stderr (see
  [Stop and rotation](#stop-and-rotation));
- uncounted, when the receiver ends or crashes with events it had taken,
  or the kernel still held for it: nothing acknowledges an event.

### Stop and rotation

SIGTERM or SIGINT stops the agent cleanly: it stops listening, ends its
conns (a response still open counts as `aborted`), writes every event
still queued and exits 0. It waits for the writer up to 5 s after the
signal. A write that fails (a full disk, `ENOSPC`; a closed pipe) does
not hold the writer up: it counts in `write_errors`, the writer goes on
and finishes (its last flush tries once more what earlier failed
flushes left buffered, a failure counted too, and then drops it), and
the agent still exits 0 without the lost-events line below (the first
failed write was reported on stderr when it came). A unix socket is
different: the writer tries its line again until the 5 s are over, so
with an event still to send and no receiver the agent exits 1, and with
none 0. When a write blocks (a pipe, FIFO or socket nobody reads, a
hung network mount), or on a second SIGTERM or SIGINT, the agent gives
up and exits 1. It says so on stderr first, in one line: if events may
not have been written, `at most N events lost`, an upper bound, since
the writer's last batch counts whole even if part of it went out; if
none were waiting (the writer stuck reopening a FIFO nobody reads, or
connecting to a socket whose receiver accepts no connection and has a
full backlog), `the event writer did not finish in time`. This count is
not a metric: the process is ending. If stderr is stuck too, the line
may not get out, but the agent still exits 1 half a second later. Events
still queued or being written when it is killed (SIGKILL) or crashes are
lost uncounted.

A write that fails part way through an event longer than the writer's
8 KiB buffer (a disk that fills up, a file at its size cap) leaves the
part it wrote in the file: that line is cut, and the next event starts
on a line of its own after it. A start or a SIGHUP on a file that ends
inside a line (cut in an earlier run) does the same. A file whose last
byte the agent cannot read (write-only to it) is taken for cut unless
the agent itself wrote its end, at the cost of at most one empty line.

SIGHUP reopens an `--events` file (a unix socket has nothing to reopen
and stays connected): after a rotation renamed the file, the
agent writes what it still buffers to the renamed one and goes on in a
new file at the path. If that write fails (a full disk, a file at its
size cap), it counts in `write_errors` and the bytes the renamed file
did not take go to the new file instead (when the renamed file took
part of a line, the rest starts the new one), with a line on stderr;
the old file is closed either way, so deleting it frees its space. If
the open fails, the agent keeps writing to the old file, buffered bytes
included, and says so on stderr; the next SIGHUP tries again. The
writer reopens between batches, so a queue that
never runs empty does not hold the rotation back. In logrotate, rename
and send SIGHUP in `postrotate` rather than use `copytruncate`, which
can lose lines written during the copy. The same SIGHUP also reloads
the list, independently of the reopen (see below).

### Who can read the events

Events hold client addresses, full URIs with their query strings,
fragments of response bodies (the leak itself, and whatever surrounds
it) and the request and response headers nginx sends, credentials
included (`Authorization`, `Cookie`, `Set-Cookie`) unless
`xngin_header_exclude` (or an include list) keeps them out. Treat the
log as you treat the data the list looks for: `--context 0` keeps body
bytes out.

The agent redacts no header: it writes what it gets, and which headers
it gets is nginx's choice, as for any agent. Keep credentials out in
nginx, where the tap is configured:

```nginx
xngin_header_exclude authorization proxy-authorization cookie set-cookie;
```

or list the headers the events need with `xngin_header_include`, as
[docs/examples.md §11](../../../../docs/examples.md#11-data-leak-monitoring-leak_watch-example)
does. Both filter the request and the response headers. A level with
a list of its own replaces the inherited one: a `location` with its
own `xngin_header_exclude` has to name the credentials again.

A file the agent creates gets mode 0640 (less the umask); an existing
one keeps its mode. Everyone in the file's group can read it, and in
the [Service](#service) unit below, or the package's, the nginx workers
are in that group. A default ACL on the directory replaces the umask
for new files and can give others access: keep the events directory
free of default ACLs (`getfacl -d DIR` lists none).

With `--events unix:PATH` the agent writes no event to a disk; who can
read the events is then up to the receiver and where it sends them.
Being allowed to connect to its socket lets a user send events, not
read any. But the agent sends them to whatever listens at the path: let
only the receiver's user, or root, write to the socket's directory. If
the agent's user is to be the only sender, keep the nginx workers out
of the socket's group. Root can still read events in the memory of
nginx, the agent and the receiver.

## Reloading the list

SIGHUP also reads the list file again: the same path, as the same kind
(`--pm-file` or `--re-file`), with the same options. Changing any of
those takes a restart. The new list is compiled on a thread of its
own, then swapped in at once. Responses (taps and held ones) already
open finish on the list they started with; those that start after the
swap use the new one. A list is freed when the last response on it
ends, so the agent can hold several compiled lists at once: the running
one, the one a reload is compiling, and every earlier one that a
response still open runs on (a long
response can outlive more than one reload). Size `MemoryMax` for all
of them.

The events reopen and the list reload of one SIGHUP are independent:
the writer reopens between batches (within 0.1 s of the signal when it
is idle), and the reload runs on its own thread. Neither waits for the
other, they come in no set order, and one that fails does not stop the
other: a failed open keeps the old events file, a failed reload the
old list. SIGHUPs that come while a reload runs make one more reload,
not one each.

The agent compares the file with the bytes it read last, good or bad.
The same bytes: nothing is done or said, so a logrotate SIGHUP costs
little, also while a broken edit sits in the file. Other bytes, even a
changed comment, are compiled:

- a list that compiles replaces the running one, counts in `reloads`
  and says `leak_watch: reloaded PATH: N pm patterns` (or `re`) on
  stderr;
- a list that does not keeps the running one, counts in
  `reload_errors` and says, on one line,
  `leak_watch: reload PATH: ERROR; keeping the old list (N patterns)`.
  ERROR is one a start would exit 2 with: an unreadable or non-UTF-8
  file, a list with no entries (blank lines and comments only), a bad
  regex (named by its line number), or a set of regexes over the regex
  crate's size limit.

A file that cannot be read has no bytes to compare, so every SIGHUP
while it stays unreadable reports and counts it again. A file put back
to the running list's bytes after a failed reload says
`leak_watch: PATH is the running list again`; nothing is compiled or
counted.

`systemctl reload` only sends the signal, and the reload runs after it,
so the command succeeds whatever the file holds: a bad list shows only
in that stderr line and in `reload_errors`. Alert on any rise of
`reload_errors` (`increase(leak_watch_reload_errors_total[10m]) > 0`).

Replace a list by rename: write the new one to a temporary file in the
same directory, then `mv` it over the old one. An edit in place can be
read half written, and a half-written list that still compiles goes
in. Every SIGHUP reloads, so a logrotate run also picks up an edit of
the list file that was not meant to go in yet: keep drafts at another
path.

Only a regular file is reloaded. When the path is anything else (a
FIFO, whose read would block, or a directory), the agent keeps the
running list and says once per process
`leak_watch: reload PATH: not a regular file; list reload needs one`;
neither counter moves.

The stop does not wait for a reload. A reload checks for SIGTERM or
SIGINT before it reads the file and again just before it takes effect:
once one has come, the reload ends there, with no swap, no counter
moved and no stderr line. A reload already past that second check
still finishes and says what it did, and the stop waits for that line
before it exits. A scrape does not wait for a reload: for a moment one
can show the new list's `pattern_hits` before `reloads` counts the
swap, or the counter before the stderr line is out.

How `pattern_hits` counts across reloads: see
[leak_watch counters](#leak_watch-counters).

## Checking a configuration

`--check-config` takes the command line of a start (the flags of the
unit's `ExecStart`; `--listen` is still required) and makes the
checks a start makes before it listens:

- the command line parses and the list loads and compiles, with a
  start's messages and exit status 2 when they do not;
- an `--events` file: an existing path must open for appending
  (a FIFO is only checked for write permission, see below), and a
  missing one needs a directory that this user may write and search
  to be created in (a bare name: the current directory; a symlink to
  a missing file: the directory of its target, where a start creates
  it). Otherwise, and for an empty path, one ending in `/` or whose
  last name is `.` or `..` (or a symlink to such a path), which a
  start cannot create, it exits 1;
- `--events unix:PATH`: the path only (exit 2, as at a start). The check
  does not connect, and a socket that is missing or refuses this user
  is no error.

It creates and changes nothing: no events file, no socket, no signal
handler. The listen address is not checked, not even its syntax: the
SDK has no parser to check it with, and binding it would disturb the
socket of the agent already running. Nor is the nginx side; that is
`nginx -t`.

A start opens the events path with `O_CREAT`, which the check cannot
try without creating the file, and Linux can refuse that for a file or
FIFO the check found writable: one in a sticky, world-writable
directory such as `/tmp`, owned by neither the service user nor the
directory's owner (`fs.protected_regular`, `fs.protected_fifos`). Keep
the events file in a directory of the service's own.

On success it prints one line to stdout and exits 0:

```text
leak_watch: config ok: 3 pm patterns, window 35, packed searcher, context 4096
```

`window` is the bytes a scan keeps in front of a new piece of body:
the longest phrase less one for `--pm-file`, `--re-window` or less for
`--re-file` (see [Lists](#lists)). A phrase list names its searcher,
`packed` or `automaton`, which depends on the CPU too. `context` is
`--context`. An events FIFO
is not opened: a write end opened and closed would hand a reader
waiting for one (a log shipper) an end of file. It passes with write
permission and adds `; events: a FIFO, a start waits for a reader`. For
a unix socket the line ends in `; events: a unix socket, not connected
to`.

The checks run as the user that runs them: run it as the service user
(`runuser -u leak-watch -- leak_watch --check-config ...`).

## Service

A systemd unit, as a starting point:

```ini
[Unit]
Description=leak_watch xngin agent
After=network.target

[Service]
User=leak-watch
# the nginx workers' group: it may connect to the socket
Group=nginx
# socket 0770, events file 0640
UMask=0007
RuntimeDirectory=leak_watch
RuntimeDirectoryMode=0750
LogsDirectory=leak_watch
LogsDirectoryMode=0750
# to deny held responses add --action deny, and size --max-streams
# (see Scaling)
ExecStart=/usr/local/bin/leak_watch \
    --listen unix:/run/leak_watch/leak.sock \
    --pm-file /etc/leak_watch/leaks.txt \
    --events /var/log/leak_watch/leaks.jsonl --tap-max 64 \
    --metrics-listen 127.0.0.1:9464
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
# a decoder's state is not bounded by --max-decoded (up to 16 MiB for a
# brotli window): size this, and --tap-max (and --max-streams for held
# responses), from a load test, and count the event queue (see Size
# and the queue); a list
# reload compiles a new list while open responses keep the older ones
MemoryMax=<from a load test>

[Install]
WantedBy=multi-user.target
```

nginx then names `server unix:/run/leak_watch/leak.sock;` in the
agent group. Its messages go to the journal, its counters to
Prometheus (see Metrics); `systemctl reload` reloads the list and
reopens the events file.

A list change then goes out as a check of the new file, with the
unit's flags, followed by a rename and a reload:

```sh
cp leaks.txt /etc/leak_watch/leaks.txt.new
runuser -u leak-watch -- /usr/local/bin/leak_watch --check-config \
    --listen unix:/run/leak_watch/leak.sock \
    --pm-file /etc/leak_watch/leaks.txt.new \
    --events /var/log/leak_watch/leaks.jsonl --tap-max 64 \
    --metrics-listen 127.0.0.1:9464 &&
mv /etc/leak_watch/leaks.txt.new /etc/leak_watch/leaks.txt &&
systemctl reload leak_watch
```

Use `reload` for a list change, not `restart`. A restart stops the
running agent before the new one loads the list: a list that fails
then leaves no agent running (the start exits 2), and nothing is
scanned until the list is fixed. A reload with a bad list keeps the
old one running. An `ExecStartPre=` with `--check-config` would not
help a restart: it runs after the old agent has stopped and fails
where the start would.

The unit is `Type=simple`, so systemd counts the agent as started
before it has loaded its lists and opened its socket, and a reload or
a stop can come during that time. The agent handles SIGHUP, SIGTERM
and SIGINT before it loads anything, so neither kills it uncleanly: a
reload then reopens the events file just opened and, once the list is
loaded, reads it again, which changes nothing unless the file was
edited meanwhile; a stop during startup takes effect once it is up.

## Scaling

Sinks run inline on their connection's read loop: one agent conn
decodes and scans its responses one at a time, on one core. To use more
cores, give the agent more conns (each nginx worker opens `keepalive` ×
`weight` per `server` of the `xngin_agent_group`) and set `--threads`
to match. Give the taps a group of their own, as
[§10](../../../../docs/examples.md#10-async-response-tap) shows.

A held response's verdict waits behind the scans of the other
responses on its conn, so the client of a held response waits for
them too: keep held and tapped responses in separate groups, and size
`xngin_timeout` (or `timeout=` of the `xngin_response_group` line) for
that wait.

Each open response keeps its decoder's state, which `--max-decoded`
does not bound (up to 16 MiB for a brotli window), and the last
min(`--context`, `--max-decoded`) decoded bytes it scanned, for the
event (4 KiB by default, 64 KiB at `--context 65536`). Taps are
bounded per conn by `--tap-max`; held responses by `--max-streams`,
the most the engine keeps open on one conn. Size memory for held
responses as `--max-streams` × agent conns × (decoder state +
`--context`), for taps as `--tap-max` × agent conns × the same, and
add the event queue (see [Size and the queue](#size-and-the-queue)).
Do not lower
`--max-streams` to save memory without counting the streams a conn
needs at peak: once every conn of the group is full, the engine does
not hold a new response (or inspect a request) but runs `xngin_fail`
(by default a 503, with `open` the response passes unscanned), and it
skips a new tap, unscanned.

## Metrics

`--metrics-listen IP:PORT` serves `GET /metrics` in the Prometheus
text format (version 0.0.4). It is off by default. The address is an
IP address and a port, `127.0.0.1:9464` or `[::1]:9464`; a host name,
an address without a port or a unix socket exits with status 2. With
port `0` the system picks a free port, and the startup line on stderr
names the address bound (`metrics on http://127.0.0.1:41234/metrics`).

The endpoint has no authentication and no TLS: bind it to localhost,
or to an address only the Prometheus host reaches. The `matched`
labels show the entries of the list, and the `process_*` series the
agent's memory and descriptors.

```yaml
scrape_configs:
  - job_name: leak_watch
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

The server runs on a thread of its own, not on the agent's runtime, so
a scrape is answered while the sinks keep every worker thread busy.
`GET` and `HEAD` of `/metrics` answer 200; a query string (Prometheus
`params`) is allowed and ignored, and so is the scheme and host of an
absolute target (`GET http://host:port/metrics`). Another path answers
404, another method on `/metrics` 405, a malformed request (a request
line that is not `METHOD target HTTP/1.0` or `HTTP/1.1`, a method that
is not an HTTP token, a target that is not ASCII, a target starting
with `http:` or `https:` that does not go on with `//` and an authority
that follows RFC 3986 and has a host, a head
over 8 KiB or cut short by the client) 400, and a render failure 500.
A connection whose first bytes cannot start a request line gets its
400 at once, without waiting for a line end: a client of another
protocol (an xngin engine whose agent address is this port, say) does
not hold a slot until the deadline.
A request whose method is `HEAD` gets no body, its 400 included. The
header lines are not read. Lines end in CRLF. The body is never
compressed (`Accept-Encoding` is ignored), and each connection closes
after one response. At most 4 connections are served at once, each given 5 s in
all to send its request and take the response; a connection beyond
those is closed unanswered, so clients that hold the 4 slots make
scrapes fail until they time out. Rendering is not timed: it reads
counters and `/proc`, one scrape at a time. A render still running at
the 5 s mark keeps its slot until it returns, and the connection then
closes unanswered. A stop never waits for the metrics server.

The values are read at each scrape. The `leak_watch_*` and
`xngin_rs_*` series start at 0 when the agent starts; the process
metrics report the process's current values from the first scrape.

### leak_watch counters

The other sections of this README name these counters without the
`leak_watch_` prefix and the `_total` suffix (`aborted`,
`events_dropped`).

| metric | counts |
|---|---|
| `leak_watch_responses_total` | responses, taps and held ones alike, that ended: the last frame, a hit, the `--max-decoded` cap, the end of decoding or an unsupported coding, and responses without a body (`Content-Length: 0`). Not one that ended early (`aborted`), nor a skipped tap |
| `leak_watch_truncated_total` | responses not scanned whole (see Decoding and sizes) |
| `leak_watch_decode_partial_total` | coded bodies corrupt after some output. A body the engine cut counts as `truncated` instead when the decoder fails only at its end; one found corrupt inside a frame, the last included, counts here, cut or not, since the engine's flag comes after it (see Decoding and sizes) |
| `leak_watch_decode_error_total` | coded bodies corrupt before any output. A body the engine cut counts as `truncated` instead when the decoder fails only at its end; one found corrupt inside a frame, the last included, counts here, cut or not, since the engine's flag comes after it (see Decoding and sizes) |
| `leak_watch_unsupported_total` | responses with a list of codings or an unknown one, not scanned, an empty body included; never in `truncated` |
| `leak_watch_no_encoding_total` | responses without `Content-Encoding` or with one empty value, counted when the response starts |
| `leak_watch_sniffed_total` | of those, bodies decoded by their magic bytes, counted when sniffed (never a held response under `--action deny`) |
| `leak_watch_hits_total` | hits, logged or dropped |
| `leak_watch_events_dropped_total` | events lost to a full queue or a writer thread that is gone |
| `leak_watch_aborted_total` | responses that ended before their last frame: the engine aborted them (a held body that grew past `xngin_res_body_max` among them) or sent a new NOTIFY on the stream, the conn was lost, or the agent stopped. Their bodies were not scanned whole and they are not in `responses` |
| `leak_watch_held_total` | of `responses`, held ones (`xngin_response on`) |
| `leak_watch_held_hits_total` | of `hits`, hits on held responses; under `--action deny` each one is a deny |
| `leak_watch_write_errors_total` | failed attempts to write or flush events, or to connect to the events socket (not lost events: a failed flush keeps its bytes for a later one, until the stop's last flush, and a socket gets the event again); the first is reported on stderr, for a socket each change of the reason |
| `leak_watch_reloads_total` | lists a SIGHUP swapped in (see [Reloading the list](#reloading-the-list)) |
| `leak_watch_reload_errors_total` | reloads that kept the old list: its file could not be read or compiled. Alert on any rise |
| `leak_watch_pattern_hits_total{matched="..."}` | hits per list entry (below) |

`leak_watch_pattern_hits_total` has one series per entry of the
current list that hit since the entry came into the list, with
`matched` set to the entry as written in the file (a regex: its
source), as in an event's `messages[].message`. A hit counts for the
first line of its event only, not for the other lines in `messages[]`
(see [Matched lines](#matched-lines)). Until the first reload its series
sum to `leak_watch_hits_total` once the counts settle; a scrape taken
while hits arrive may read the total before some of them. An entry
that never hit has no series, so until the first hit the family is
absent: write `sum(leak_watch_pattern_hits_total) or vector(0)` where
an absent family matters. Two identical list lines make one series. A
long entry makes a long label value: a scrape config whose
`label_value_length_limit` is below it fails the whole scrape.

After a reload an entry keeps its count when the list before had the
same line, a new entry has no series until it hits, and a dropped one
leaves the scrape (Prometheus marks its series stale); an entry dropped
and added back later starts at 0 again, which `rate()` and `increase()`
take as a counter reset. A response that began before the reload goes
on counting on the entries of its own list: its hit on an entry the
reload dropped is in `hits` but in no `pattern_hits` series. So after
a reload the sum of the series need not equal `hits`.

### SDK counters

These counters of the Rust SDK for the agent's listener (from
`ServerStats`, see `Server::stats`) are exported as `xngin_rs_*`;
`ServerStats` has others that are not. The engine reports its
side of the same conns as `xngin_agent_*`
([metrics.md, *Metrics*](../../../../docs/metrics.md#metrics));
the names do not collide, so both can go to one Prometheus.

| metric | type | value |
|---|---|---|
| `xngin_rs_conns_accepted_total` | counter | connections the listener accepted, whether or not their handshake then succeeded |
| `xngin_rs_conns_open` | gauge | connections open now, until their read loop ends. At steady state it equals the engine's `xngin_agent_conns{state="ready"}` for this agent (summed over the nginx instances that connect to it), plus the conns still in their handshake |
| `xngin_rs_tls_errors_total` | counter | failed TLS handshakes; always 0 here, since leak_watch listens without TLS |
| `xngin_rs_accept_errors_total` | counter | accept errors the listener survived (out of descriptors or memory) |
| `xngin_rs_protocol_errors_total` | counter | connections closed on a frame that could not be decoded |
| `xngin_rs_notify_errors_total` | counter | NOTIFYs dropped because they did not parse |
| `xngin_rs_requests_total` | counter | request streams dispatched: every NOTIFY that parsed and is not a tap. Here, held responses and the request steps of a hold location, if they use this agent's group |
| `xngin_rs_requests_open` | gauge | request streams open now: a held response from its NOTIFY until its verdict is queued or the engine ends it. The engine opens at most `--max-streams` per conn, but a stream whose handler call is still running stays counted a little after its conn closed |
| `xngin_rs_taps_total` | counter | taps given a tap slot whose NOTIFY parsed, counted as it parses (before the tap is scanned) |
| `xngin_rs_taps_open` | gauge | taps holding a tap slot now: at most `--tap-max` per conn (1 when `--tap-max` is 0) |
| `xngin_rs_taps_skipped_total` | counter | taps the SDK skipped because their conn had no tap slot free: not scanned at all. When it grows, raise `--tap-max` |

Each tap NOTIFY the SDK dispatches counts once: in `taps`, in
`taps_skipped`, or (a tap that took a slot and then did not parse) in
`notify_errors`. A conn closed on a bad frame counts in
`protocol_errors` only: the frames that came in the same read as the
bad one, complete ones included, are dropped undispatched and
uncounted. Every other NOTIFY that parses counts in `requests`, and
one that does not in `notify_errors`.

### Process metrics

On Linux only, the process collector of the `prometheus` crate adds
`process_cpu_seconds_total`, `process_resident_memory_bytes`,
`process_virtual_memory_bytes`, `process_open_fds`, `process_max_fds`,
`process_threads` and `process_start_time_seconds`, read from `/proc`
at each scrape. On other systems these series are absent.

- `process_cpu_seconds_total` counts whole seconds: take its `rate()`
  over minutes, not over a few scrapes.
- `process_resident_memory_bytes` is sampled at the scrape. It misses
  short peaks: a decoder's state is not bounded by `--max-decoded` (up
  to 16 MiB for a brotli window) and lives only as long as its
  response, and a queue of events behind a stalled writer can hold
  far more (see [Size and the queue](#size-and-the-queue)). Size
  `MemoryMax`, `--tap-max` and `--max-streams` from a load test, or
  from `max_over_time()` over a long busy period, not from one scrape.

## Build

```sh
cd agents/rust
export RUSTFLAGS="-C target-cpu=x86-64-v3 -C llvm-args=-x86-branches-within-32B-boundaries"
cargo build --release --example leak_watch
# target/release/examples/leak_watch
```

`x86-64-v3` lets the compiler use AVX2, BMI2 and FMA everywhere, not
only where a library checks the CPU at run time; the binary then needs
a CPU that has them. The second flag keeps branches from crossing or
ending on 32-byte boundaries, which the microcode update for Intel's
JCC erratum makes slow on the affected cores. Drop both flags for other
targets.

## Cost per tap

Time the sink takes for one 32 KiB response (decode, scan and event),
measured on one x86-64 core: wall time on one thread, release build with
the flags in Build, a three-phrase `--pm-file` list, no match unless
noted:

| Response | µs per tap |
|---|---|
| identity | 5.8 |
| gzip | 21 |
| br | 35 |
| zstd | 36 |
| identity, hit 1 KiB in | 15 |

An identity body comes in BODY frames of 16 KiB less 32 bytes: two
full ones and a 64-byte rest; the hit row stops in the first, and
its time includes the event, which keeps about 5 KiB of the body under
the default `--context`. The page
is synthetic text that compresses well, so each coded body is a few
KiB in one frame and the time is mostly decoding; real pages differ.
NOTIFY parsing and socket I/O are not included. A held response costs
the agent the same per response; its client also waits for the
verdict. To measure on your machine, in the shell where you exported
`RUSTFLAGS` as in Build:

```sh
cargo test --release --test leak_watch_bench -- --ignored --nocapture --exact cost_per_tap
```
