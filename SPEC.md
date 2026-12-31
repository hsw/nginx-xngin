# XNAP — xngin Agent Protocol

Version: **2**

Version 2 changed `http-response` BODY semantics: frames now carry the
response body undecoded (compressed when `Content-Encoding` applies; §4.5
says where the body is captured) and the
`decompressed` NOTIFY field is removed. See §4.5. `http-response`
`content-length` and `body-len` are UINT64 (were UINT32).

XNAP is a framed, multiplexed binary protocol between an nginx worker (the
*engine*) and a traffic-decision agent (the *agent*), modelled on HAProxy SPOP.
One persistent connection carries many in-flight requests concurrently, so the
steady-state cost of a decision is one frame out and one frame back.

## 1. Transport

- Unix domain stream socket or TCP. `TCP_NODELAY` MUST be set on TCP.
- Byte order: integers are uvarints (§2); multi-byte fixed fields are big-endian.
- Either side may close the connection at any time. The engine treats an
  unexpected close as a connection failure (§7).

### 1.1 TLS transport (optional)

When `ssl on` is configured on the engine's agent group, the connection
runs standard TLS (1.2 or 1.3) underneath the XNAP framing. The engine
is the TLS **client** (it initiates the connection); the agent is the
TLS **server** and presents its certificate.

- The engine MUST verify the agent certificate against the configured
  `ssl_trusted_certificate` CA and MUST close on verify failure.
- `ssl_server_name` optionally pins the expected agent hostname: it is
  sent as SNI and checked against the certificate SAN/CN. IP literals
  send no SNI.
- `ssl_certificate` + `ssl_certificate_key` present an engine client
  certificate; agents that require one get mutual TLS. Without them the
  connection is server-authenticated TLS only.
- All XNAP frames are carried unchanged inside TLS records. The HELLO
  exchange happens after the handshake completes.
- A TLS failure (handshake error, bad or missing peer certificate)
  behaves like a dead agent: the connection drops and `xngin_fail`
  policy applies.

TLS on agent links is intended for deployments that need peer
authentication, key rotation, or compliance (PCI DSS, FedRAMP) on the
engine↔agent path. For FIPS module requirements, build against a
validated crypto library (OpenSSL FIPS provider on the engine,
aws-lc-rs on the Rust SDK, boringcrypto/GOFIPS140 on the Go SDK).

The handshake cost is amortized: connections are persistent and
pre-warmed at worker init, so steady-state cost is just the record
layer (~22 bytes/frame, AES-GCM/ChaCha20 hardware-accelerated).

## 2. Primitive encodings

### 2.1 varint

Unsigned LEB128: 7 payload bits per byte, low bits first, continuation bit 0x80.

```
0        → 00
300      → AC 02
```

Signed integers use zigzag: `u = (v << 1) ^ (v >> 63)` for INT64,
`u = (v << 1) ^ (v >> 31)` for INT32.

### 2.2 Typed values

Every value in a KV payload is: `type: u8` then the encoding below.

| tag  | name    | encoding                                   |
|------|---------|--------------------------------------------|
| 0x00 | NULL    | (none)                                     |
| 0x01 | TRUE    | (none)                                     |
| 0x02 | FALSE   | (none)                                     |
| 0x03 | INT32   | zigzag varint                              |
| 0x04 | INT64   | zigzag varint                              |
| 0x05 | UINT32  | varint                                     |
| 0x06 | UINT64  | varint                                     |
| 0x07 | IPV4    | 4 bytes, network order                     |
| 0x08 | IPV6    | 16 bytes, network order                    |
| 0x09 | STR     | varint byte-len + UTF-8 bytes              |
| 0x0A | BIN     | varint byte-len + opaque bytes             |
| 0x0B | KVL     | varint byte-len + nested KV entries (§3.2) |
| 0x0C | STRLIST | varint count + count × STR                 |

UINT32 and UINT64 share one encoding; the engine and the SDKs accept either
tag for an unsigned field.

Tags 0x0D–0xFF are reserved for later types. A value with a reserved tag is
encoded as STR and BIN are, varint byte-len + that many bytes, so a decoder
that does not know the type can step over it. A receiver skips such an entry,
whatever its name, in the payload and in a KVL at any depth, and decodes the
rest. A byte-len that runs past the end of the payload or KVL that holds the
entry is malformed.

A STR or KV name that carries request or response data (e.g. header names
and values, `host`, `uri`, `vars`) is passed as the engine received it and may
not be valid UTF-8. Agents MUST NOT reject the frame for it; an SDK MAY decode
such bytes lossily (U+FFFD).

## 3. Frame layout

```
+-------------+--------+-----------+-----------+----------+==========+
| frame-len   | type   | flags     | stream-id | frame-id | payload  |
| varint      | u8     | u32 BE    | varint    | varint   |          |
+-------------+--------+-----------+-----------+----------+==========+
```

`frame-len` counts every byte after itself (type..payload inclusive).
Receivers MUST reject frames larger than the negotiated `max-frame-size`
(default 16384) and frames declaring `frame-len` < 6.

### 3.1 Frame types

| type | name        | sender  | purpose                              |
|------|-------------|---------|--------------------------------------|
| 0x01 | ENGINE_HELLO| engine  | connection handshake                 |
| 0x02 | AGENT_HELLO | agent   | handshake reply                      |
| 0x03 | DISCON      | both    | graceful disconnect                  |
| 0x04 | NOTIFY      | engine  | request context (§4.1)               |
| 0x05 | VERDICT     | agent   | decision (§4.2)                      |
| 0x06 | BODY        | both    | body chunk (§4.2)                    |
| 0x07 | ABORT       | both    | cancel one stream                    |
| 0x08 | PING        | both    | liveness + RTT probe                 |
| 0x09 | PONG        | both    | echo reply                           |
| 0x0A | CONTROL     | agent   | engine control op (§4.6)             |

### 3.2 KV payloads

A KV payload is a sequence of entries, terminated by end of frame:

```
name-len: varint | name: bytes | value: typed-value
```

Repeated names are legal (e.g. repeated headers inside a KVL). Order is
preserved. Unknown names MUST be ignored for forward compatibility.

KVL values nest at most 32 levels deep (a top-level payload's KVL value is
level 1); a decoder MUST reject a deeper frame as malformed.

### 3.3 Flags

Generic stream lifecycle flags (bits 0-1):

| bit | name  | meaning                                        |
|-----|-------|------------------------------------------------|
| 0   | FIN   | sender will send no more frames on this stream |
| 1   | ABORT | stream aborted (see also ABORT frame)          |

Frame-specific flags (bits 8+):

| frame  | bit | name         | meaning                                  |
|--------|-----|--------------|------------------------------------------|
| NOTIFY | 8   | HAS_BODY     | BODY frames follow                       |
| NOTIFY | 9   | ASYNC        | verdict must not block the request       |
| NOTIFY | 10  | FULL_BODY    | BODY is the upstream body from byte 0, not the client's Range window (§4.5.1) |
| BODY   | 8   | LAST         | final body chunk                         |
| BODY   | 9   | TRUNCATED    | the body is partial: it exceeded the capture cap, the request-body read failed part-way, or, in a response tap, the copy stopped early (§4.5.1) |

Unknown flag bits MUST be ignored: a receiver acts on the bits it knows
and does not reject a frame for one it does not.

### 3.4 Stream and frame ids

`stream-id` is odd when allocated by the engine (engine sends on odd streams)
and even when allocated by the agent. Agent-allocated even sids carry
agent-initiated messages: CONTROL ops (§4.6) use sid 2. `frame-id` is a
per-stream sequence number starting at 0, incremented per frame sent by that
side. The engine numbers its own frames this way but does not check the
`frame-id` of frames it receives: it detects neither replayed nor reordered
frames.

## 4. Message payloads

### 4.1 NOTIFY — `http-request`

The steps of a request are the `xngin_group` lines of its location that match
it: a line may have a condition (`if=`), and `break` on one that matches leaves
out those below. The steps run in order, and each one that runs sends a NOTIFY
of its own; a request no line matches sends none.

Payload: `msg-name: STR` then a flat KV entry list. The only defined message in
v1 is `http-request`:

| name          | type         | notes                                     |
|---------------|--------------|-------------------------------------------|
| `method`      | STR          |                                           |
| `scheme`      | STR          | `http` or `https`                         |
| `host`        | STR          | the host nginx routes the request by, as `$host` returns it: the absolute-form authority of the request line, else the Host header (`:authority` on HTTP/2 and HTTP/3), lower-cased, without port and trailing dot; for a request with neither (HTTP/1.0) the matched server's first `server_name` as nginx stores it (lower-cased, a leading `.` dropped, `$hostname` resolved; a regex stays `~...` in its own case, a wildcard `*.example.com`); absent when that is empty too (the default `server_name ""`). After an earlier step's `hdr-set host`, the host it set, derived the same way (it wins over an absolute-form authority; a value nginx would reject leaves the `server_name` fallback). It is the key nginx matched server names against: a request no `server_name` matches is served by the default server and still carries the client's host (`xngin_var` `$server_name` names the serving server). The raw Host header stays in `headers`. A subrequest carries its main request's host |
| `uri`         | STR          | the client's request target, path and query (an absolute-form target's scheme and authority are not included). In a subrequest, and after a `rewrite`, an internal redirect (`try_files`, `index`, `error_page`, a named location) or a `req-uri`/`req-args` rewrite applied by an earlier step's verdict, the request's current URI instead, re-encoded as upstream modules emit it (nginx keeps it percent-decoded — a decoded `?`, `#`, `%` or space must not corrupt the target an agent parses back out), then `?` and the current args when there are any. The `http-response` NOTIFY (§4.5) always carries the client's target |
| `http-version`| STR          | `1.0`, `1.1`, `2.0`, `3.0`                |
| `headers`     | KVL          | lower-cased names; one entry per value; filtered by `xngin_header_include`/`xngin_header_exclude`; with `xngin_body_inspect on` `content-encoding` is always sent when present |
| `headers-truncated` | TRUE   | present when `xngin_head_uninspectable trim` dropped whole entries of `headers` to fit `max-frame-size` (below); a header a rule needs may be missing |
| `headers-dropped` | STR      | with `headers-truncated`: the comma-joined lower-cased names of the dropped entries, each name once, in drop order. Informational: a name may itself contain `,` (nginx accepts one under `ignore_invalid_headers off`), so the list does not split unambiguously; `headers-truncated` is the signal |
| `src-ip`      | IPV4 / IPV6  | client address (after `realip`); absent when it is not an IP address (a Unix-socket client) |
| `src-port`    | UINT64       | present with `src-ip`                     |
| `dst-ip`      | IPV4 / IPV6  | local address, best effort; absent on a Unix-socket listener, even when `realip` gives the client an IP address |
| `dst-port`    | UINT64       | present with `dst-ip`                     |
| `tls`         | TRUE / FALSE | TRUE also for a 0-RTT request             |
| `tls-version` | STR          | negotiated version, when `tls`            |
| `sni`         | STR          | client SNI, when `tls` and sent           |
| `alpn`        | STR          | negotiated ALPN, when `tls` and selected  |
| `ja4`         | STR          | JA4 fingerprint of the ClientHello (`q` transport char over QUIC); present when `xngin_tls_inspect` captured it. Agents MAY ignore it and fingerprint `ch-raw` with any scheme. Version char rule (FoxIO): `supported_versions` max, else the CH `legacy_version` field — record-layer version is never used |
| `ja4one`      | STR          | JA4one fingerprint of the ClientHello — JA4 with the "dynamic" extensions (pre_shared_key `0x0029`, padding `0x0015`) dropped from the extension count and hash; same presence rule as `ja4`. Stable across fresh vs resumed handshakes |
| `ch-raw`      | BIN          | raw ClientHello handshake message (incl. 4-byte handshake header); present when `xngin_tls_inspect` captured it — canonical material for arbitrary TLS fingerprinting |
| `quic-tp`     | BIN          | raw QUIC transport-parameters extension body (TLS ext `0x0039`) from the ClientHello; present on QUIC handshakes when `xngin_tls_inspect` captured it; dropped from a slim NOTIFY (one over the negotiated `max-frame-size`) |
| `quic-tps`    | STR          | comma-separated transport-parameter ids in wire order (e.g. `0,1,3,57`); GREASE ids (`31*N + 27`, RFC 9000 §18.1) render as the literal token `GREASE` so the list is stable across connections; at most 512 bytes — a longer list is cut before the first id that does not fit (always a whole-id prefix, never a partial id). Captured under the same rule as `quic-tp`, but kept in a slim NOTIFY |
| `quic-gir`    | TRUE         | the transport parameters carried `google_initial_rtt` (`0x3127`) — Chrome sends it only with a cached RTT estimate, so presence is a returning-client / real-browser signal. The numeric id stays in `quic-tps` (unless it falls past that list's 512-byte cut; the flag covers the whole extension); captured under the same rule as `quic-tp`, kept in a slim NOTIFY |
| `h2-fp`       | STR          | HTTP/2 connection fingerprint in Akamai format `settings|window_update|priorities|pseudo_header_order` (e.g. `1:65536;4:6291456|15663105|0|m,a,s,p`) — `id:value` pairs are `;`-separated, priority entries `,`-separated; GREASE settings (any `0x?a?a` id — the two high nibbles are independent, e.g. `0x1a2a`; draft-bishop-httpbis-grease §4.2) render as the bare token `GREASE` instead of an `id:value` pair (e.g. `1:65536;2:0;4:6291456;6:262144;GREASE|15663105|0|m,a,s,p`); present on HTTP/2 connections when `xngin_h2_inspect` captured it |
| `h3-fp`       | STR          | HTTP/3 stream fingerprint `settings|ctrl_frames|uni_types|qpack|pseudo_header_order|huff`. `settings` is the client control-stream SETTINGS list; `ctrl_frames` is the comma-separated arrival-order list of post-SETTINGS control-stream frame types; `uni_types` is the comma-separated first-read-order list of client unidirectional stream types; `qpack` is `enc_ric:delta_base:dyn:indexed:name_ref:literal:post_base_indexed:post_base_name_ref` for the first request field-section prefix and representation mix — `enc_ric` is the Required Insert Count as encoded on the wire (RFC 9204 §4.5.1.1; decoding it needs the decoder's table state) and `delta_base` the signed Base offset (`DeltaBase` when the sign bit is clear, `-(DeltaBase + 1)` when set, so Base = decoded RIC + `delta_base`) (`u` when the field-section capture is truncated); `pseudo_header_order` is the comma-separated pseudo-header letter list; `huff` classifies Huffman use in the first field section's string literals (names and values): `all`, `none`, `if_shorter` when both raw and Huffman forms appear and every choice is shortest (ties neutral), or `mixed` when both forms appear with a non-shortest choice in either direction. It is `u` when the capture is truncated, a Huffman string is invalid, or the section has no string literals. GREASE settings, frame types, and stream types (`0x1f*N + 0x21`, RFC 9114 §7.2.4.1) render as the bare token `GREASE`; absent `ctrl_frames` or `uni_types` components are empty. Present on HTTP/3 connections when `xngin_h2_inspect` captured it; dropped (and listed in `fp-skipped`) when the NOTIFY without the optional bulk fields still exceeds `max-frame-size` and only fits without it |
| `ja4h`        | STR          | JA4H request fingerprint `method+version+c/r+count+lang_header-hash_cookie-hash_pair-hash` (e.g. `ge11cn04enus_...`); present only with `xngin_ja4h_inspect on` |
| `ja4h-raw`    | STR          | unhashed JA4H components `a_header-names_cookie-names_cookie-pairs` for debugging; honors `xngin_header_include`/`xngin_header_exclude` — excluded names redact out of `_b`, and the field is absent entirely when `cookie` is excluded (its `_c`/`_d` sections are the cookie name=value pairs verbatim) |
| `ja4t`        | STR          | JA4T client TCP-stack fingerprint `window_option-kinds_mss_wscale` (e.g. `65535_2-4-8-1-3_1460_7`); Linux only — present when `xngin_tcp_inspect` is on and the kernel captured the SYN. Absent under SYN cookies, AF_UNIX, QUIC, MPTCP, or an L4 proxy (then it fingerprints the proxy's SYN) |
| `ja4l`        | STR          | JA4L-style latency/TTL `rtt_us/2_ttl` (e.g. `37_64`). NOTE: the spec times the TCP handshake, which userspace cannot see. RTT is `TCP_INFO.tcpi_rtt` on a Linux TCP connection, with or without `xngin_tcp_inspect`, else (other platforms, QUIC) ClientHello→client-Finished (≈ one RTT + client Finished computation); TTL is the saved-SYN IP header TTL under `xngin_tcp_inspect`, else `00` (a socket's own TTL is its *outbound* value — the client's receive TTL is unobservable without a saved SYN). Under an L4 proxy both halves describe the proxy's hop, not the end client. Same presence rule as `ja4` |
| `request-id`  | STR          | engine request id, for log correlation    |
| `vars`        | KVL          | nginx variables captured via `xngin_var` (e.g. `$ssl_client_s_dn`, GeoIP, userid) |
| `fp-skipped`  | STR          | comma-joined names of fingerprints that were configured but could not be produced — `ch-raw`, `ja4` (covers `ja4one`), `ja4l`, `quic-tp`, `h2-fp`, `h3-fp`. Causes: a capture window overflow (h2 >8KB, h3 >2KB, CH >64KB); no memory for the `h2-fp` header block; a 0-RTT request, which precedes the client Finished `ja4l` is computed at (later requests of the connection have it); accepted 0-RTT over TCP on an HTTP/2 connection, which can leave the whole connection without `h2-fp`; an HTTP/3 request read before the client's SETTINGS, or from a client that sends none (`h3-fp`; later requests have it once the SETTINGS arrived); or the ctx-level TLS message callback being shadowed by nginx's per-SSL QUIC openssl-compat callback (then `ch-raw,ja4,ja4l` are listed and `quic-tp` is still captured via the `SSL_client_hello` accessor). Lets agents distinguish "absent" from "lost". |
| `body-len`    | UINT64       | declared Content-Length when known        |
| `body-truncated` | TRUE      | present when the body was not — or will not be — captured in full: it exceeded `xngin_body_max`; no capture ran at all (e.g. a subrequest, which never reads a body; an `error_page` hop after an unbuffered upstream, `proxy_request_buffering off`, read the body or part of it; or a declared length over `xngin_body_max` under `xngin_body_uninspectable pass` for a request with more than one step); or nginx failed the read part-way and `error_page` sent the request here. Over the cap, when a capture runs, BODY frames carry the first `xngin_body_max` bytes, from memory or a temporary file, ending `LAST\|TRUNCATED`. After a failed read they carry the decoded prefix nginx kept in memory, ending `LAST\|TRUNCATED`; when it kept no prefix in memory (nothing saved yet, part of the body already written to a temporary file, an unbuffered read, or freenginx, which keeps none after a failed read), and when no capture ran, the NOTIFY has no `HAS_BODY` and no BODY frame follows. A replacement an earlier step installed (`req-body`) counts as captured in full, and so does an empty chunked body read in full, `client_body_in_file_only` included (`HAS_BODY`, one empty BODY frame with `LAST`) |

`headers` is filtered by `xngin_header_include` /
`xngin_header_exclude` when configured — sensitive values such as
`cookie` and `authorization` only cross the wire when the operator
allows them. One name is exempt where the location inspects the
request body (`xngin_body_inspect on`): there `headers` always carries
`content-encoding` when the request has one — every value, in order —
whatever the filters say, because the BODY frames carry the coded body
(§4.2) and the agent decodes it by that header. Without body
inspection no BODY frames follow and the filters apply to it as to any
name. The exempt header counts toward `max-frame-size` like any header
sent, and `trim` (below) never drops it (nor, under body inspection,
`content-type`, `content-length` and `transfer-encoding`, which the
agent parses the body by). Under nginx's default
`large_client_header_buffers 4 8k` one header line is at most 8 KiB,
while `max-frame-size` (16 KiB unless the agent lowers it, §4.4) bounds
the whole NOTIFY: one Content-Encoding line pushes it over when the
other fields already take more than the rest, and the same buffers
admit up to four such lines, two of which are over on their own. The
`req-headers` copy in the `http-response` NOTIFY (§4.5) has no such exemption, so it can
lack a `content-encoding` this NOTIFY carried. `ja4h-raw` follows the
filters, also without the exemption (excluded names redact out;
`cookie` excluded → the field is omitted); `ja4h` itself is a hash and
is emitted whether or not `cookie` is excluded. Both fields are sent
only with `xngin_ja4h_inspect on`.

A NOTIFY over the conn's negotiated `max-frame-size` is encoded again
without the optional bulk fields (`ch-raw`, `ja4h-raw`, `quic-tp`),
then without `h3-fp` (listed in `fp-skipped`). One still over the cap
is never sent (the agent would close the conn), and the engine's
`xngin_head_uninspectable` decides, not `xngin_fail`:

- `deny` (the default): the request is answered 494, which nginx sends
  as its own "400 Request Header Or Cookie Too Large", the answer to
  its native header limit.
- `pass`: the step is skipped and the request goes on uninspected.
- `trim`: whole `headers` entries are dropped one at a time, largest
  encoded entry first, until the NOTIFY fits; it then carries
  `headers-truncated` and `headers-dropped`; the rest of the slim
  NOTIFY (method, uri, host, vars) and the BODY stream go as usual.
  Under body inspection the headers the agent reads the BODY frames by
  are never dropped: `content-encoding` (exempt above), `content-type`
  (the body parser), `content-length` and `transfer-encoding`; a
  padded one of them that does not fit alone gets the request denied.
  Headers the filters leave out are not counted. With nothing left to
  drop and the NOTIFY still over, the request is denied as under
  `deny`.
- An async step over the cap is shed under every mode (under `trim`
  only when the trimmed NOTIFY still does not fit).

The dropped headers are not inspected. An agent that ignores
`headers-truncated` sees a request without them, so rules keyed on a
header's absence are misled: an agent with header rules SHOULD treat
`headers-truncated` as a deny signal, as it does `body-truncated`.

### 4.2 BODY

Payload is raw body bytes. Chunks are arbitrary; `LAST` flag marks the end.
An agent MAY return a VERDICT before `LAST` (headers-only decision), in which
case the engine stops sending BODY frames for that stream.

Request BODY frames carry the body with the transfer framing removed
(HTTP/1.1 chunked, HTTP/2 and HTTP/3 DATA frames) but not decoded: a
request sent with a `Content-Encoding` (e.g. `gzip`) arrives coded, and
the NOTIFY `headers` always carry that Content-Encoding (§4.1). The
engine never decodes a request body: an agent that inspects a coded
request body decodes it itself, under the rules §4.5 sets for response
bodies — it bounds the decoded size (`xngin_body_max` caps the coded
bytes only) and treats what it cannot decode as undecodable.

Bodies without a declared length (HTTP/1.1 `Transfer-Encoding: chunked`,
HTTP/2 and HTTP/3 DATA without `content-length`) stream through the same
BODY frames — `HAS_BODY` is set on the NOTIFY, `body-len` simply stays
absent; an empty one ends with one empty BODY frame carrying `LAST`.
`xngin_body_max` applies to them mid-stream: under
`xngin_body_uninspectable deny` (the default) the engine fails the read
with `413` once the body grows past the cap (a declared over-cap length is
refused up front, before the NOTIFY); under `pass` the engine forwards the
first `body_max` bytes and closes the body with `LAST|TRUNCATED` (under
`xngin_body_max 0`: one empty BODY frame), so the
agent can decide on a partial body it is told about. A declared over-cap
length under `pass` gets the same capped prefix when the request has one step;
with more than one (async ones count) no capture runs, and each step gets a
headers-only NOTIFY flagged `body-truncated`. `body-truncated` in
the NOTIFY flags the cases known up front; `TRUNCATED` on the last BODY
frame flags truncation discovered mid-stream. Agents with body rules
SHOULD treat either as a deny signal.

In the agent→engine direction, BODY frames carry a streamed replacement
body after an `allow` `body-stream` VERDICT, or the deny page after a
`deny` one (§4.3): the stream stays open, the agent streams the body,
and `LAST` applies it; a deny answers only once its page's `LAST` lands.
The `body-stream` VERDICT does not carry FIN (§3.3: more frames
follow); the final BODY frame carries `LAST` (and FIN). The engine
ignores FIN on agent frames.
A replacement of a held response that never reaches `LAST` gets the
fail-close `503`, whatever `xngin_fail` says; a deny page that never
reaches `LAST` gets the deny `status` without a body (§6).

With `xngin_body_inspect on` the engine dispatches the `http-request`
NOTIFY as soon as the request headers are parsed — while the client
upload is still in flight — and forwards body bytes to the agent as
they arrive. Agents MUST NOT assume the upload is complete when the
NOTIFY lands; `body-len` is the declared Content-Length and BODY frames
simply trail the client upload until `LAST`.

### 4.3 VERDICT

KV payload:

| name        | type    | notes                                        |
|-------------|---------|----------------------------------------------|
| `action`    | STR/BIN | `allow` / `deny` / `redirect` (required)     |
| `status`    | INT32/INT64 | HTTP status for `deny` (default 403)     |
| `body`      | BIN/STR | optional deny response body                  |
| `content-type` | STR/BIN | for deny `body`; a request VERDICT's `body` and `content-type` count on a `deny` only |
| `location`  | STR/BIN | URL for `redirect` (status 301/302/303/307)  |
| `hdr-set`   | KVL     | request headers added/replaced upstream (every copy of the name, see §6); a set of `content-length` or `transfer-encoding`, or of a name that is not an RFC 9110 token, is ignored and logged at `warn` |
| `hdr-unset` | STRLIST | request headers removed upstream             |
| `req-body`  | BIN/STR | replace the request body forwarded upstream (see §6) |
| `req-uri`   | STR/BIN | replace the request target forwarded upstream: `/path[?args]` (see §6) |
| `req-args`  | STR/BIN | replace the query string alone — verbatim, no leading `?` (see §6) |
| `res-hdr-set` | KVL   | response headers added/replaced toward the client (every copy of the name; `set-cookie` by cookie name, see §6) |
| `res-hdr-unset` | STRLIST | response headers removed                 |
| `res-body`  | BIN/STR | replace the response body after upstream produces it |
| `vars`      | KVL     | exposed to nginx as `$xngin_<name>`          |
| `cache-key` | STR/BIN | reserved (engine key is authoritative)       |
| `cache-ttl` | UINT32/UINT64 | seconds; >0 lets engine cache this verdict |
| `body-stream` | TRUE/FALSE/UINT | on `allow`: keep the stream open; agent streams a replacement body back via BODY frames ending with LAST (§4.2). On `deny`: the agent streams the deny page the same way (§6) |
| `reason`    | STR/BIN | logged via `$xngin_reason`                   |
| `score`     | INT32/INT64 | logged via `$xngin_score`                |

A request VERDICT with no `action`, or one other than `allow`, `deny` or
`redirect`, is a protocol error and MUST be treated as `deny 500` in blocking
mode (fail-closed semantics inside the agent decision itself), whatever
`xngin_fail` says. A held response's VERDICT without a valid `action` is
rejected instead and gets the `xngin_fail` policy (§4.5).
Every field has one set of types it counts as, the same in a request
VERDICT, a response VERDICT and an async step's verdict (which is only
logged): `action`, `body`, `content-type`, `location`, `req-body`,
`req-uri`, `req-args`, `res-body`, `reason` and `cache-key` count only
as STR or BIN, `status`
and `score` as INT32 or INT64, `cache-ttl` as UINT32 or UINT64 (a value
past 32 bits is the longest TTL, not a wrapped one), `body-stream` as
TRUE, FALSE or UINT, `hdr-set`, `res-hdr-set` and `vars` as KVL,
`hdr-unset` and `res-hdr-unset` as STRLIST. An entry of another type is
skipped, as if absent: a STR `hdr-set` carrying the bytes of a KVL
applies nothing, a STRLIST `body-stream`'s or `cache-ttl`'s item count is
no opt-in or TTL, an IPV4 `action` no `deny` and a UINT `req-body` no
empty body. A skipped entry neither sets nor clears its field: an
earlier entry of the same name stands. Of several `action` entries of a
string type the last one is the verdict's action; a value other than
`allow`, `deny` or `redirect` makes it an unknown action. A skipped
`action` counts as a missing one, and a `redirect` left without a
`location` as an unknown action: `deny 500` on the request stream,
rejected on a held response (§4.5), nothing applied for an async step.
`$xngin_action` holds the engine's own name of a known action, never the
agent's bytes, so a missing or unknown one (a `redirect` without a
usable `location` included) leaves it empty; an async step's verdict
with no `action` entry leaves it as it was. A
`location` or `reason` with CR, LF or NUL is skipped too, and so is a
request VERDICT's `content-type` (a response VERDICT's sets no header).
A VERDICT with an entry that does not decode is a protocol error of another
kind: the engine applies none of it. A blocking inspection, of the request or
of a held response, then gets the step's `xngin_fail` policy; for an async
step the exchange goes on unchanged and only the log records it
(`err=proto`).

Deny and redirect are terminal answers: the engine owns the response and
ends the request — the upstream exchange is never started for a request
deny, and a held response is discarded for a response deny. If the client
upload is still in flight when the terminal verdict lands, the engine
either drains the remainder to keep the connection alive
(`xngin_upload_drain on`, the default) or answers immediately and closes
the connection (`xngin_upload_drain off`). The drained remainder is no
longer inspected: a chunked upload that grows past `xngin_body_max` after
the verdict still gets the deny or redirect, not the
`xngin_body_uninspectable deny` `413` (nginx's own `client_max_body_size`
still applies). A `deny` with `body-stream`
answers once its page's `LAST` lands (§6): under `xngin_upload_drain on`
the remainder is drained as before; under `off` the upload goes on being
read until then, and the connection closes after the answer when the
upload is still in flight at that `LAST` (an upload already read keeps
the connection). Agents therefore cannot assume a body they saw
reaches upstream only with their consent: under `fail open` a step
whose inspection ends in the `xngin_fail` policy passes the request on
with its body (to the next step or upstream). A stream lost or
`ABORT`ed while the body still streams to the agent (before its `LAST`)
gets the policy once the upload is in, without a retry, though the agent
saw part of the body; an `xngin_timeout` or a later loss is retried once
first (§7), and the retry's verdict decides. A streamed replacement under
way is not retried either: its failure gets the `503` (§6). Nor is a
streamed deny page under way: its failure gets the deny `status` without
a body (§6).

### 4.4 HELLO / DISCON / PING

`ENGINE_HELLO` KV payload:

| name             | type   | notes                               |
|------------------|--------|-------------------------------------|
| `version`        | UINT64 | protocol version, currently 2       |
| `max-frame-size` | UINT64 | receiver cap, bytes. The engine always offers 16384 |
| `max-streams`    | UINT64 | max concurrent streams on this conn (a response tap's stream counts until its `LAST` is queued, §4.5.1). The engine sends its configured `max_streams` (default 4096) |
| `engine-id`      | STR    | free-form, e.g. `nginx/1.27.2 w3`   |
| `capabilities`   | UINT64 | bitmask: 1=BODY 2=ASYNC 4=VCACHE 8=RESP 16=PUSH |

`AGENT_HELLO`: same fields (`agent-id` instead of `engine-id`), plus the
agent MAY set `capabilities` lower than offered — the engine must honour the
intersection. Version mismatch (agent cannot serve version 2) ⇒ DISCON.
`max-frame-size` MUST be at least 1024: the engine fails a handshake whose
AGENT_HELLO sets less (it closes the conn and reconnects). The
negotiated cap is the minimum of both values (§5), so an agent can only
lower it, and a lower cap applies to the request NOTIFY too: at a few
KiB, ordinary request heads (long cookies, many headers) no longer fit
and fall to `xngin_head_uninspectable` (§4.1). AGENT_HELLO is sent
once per conn; the engine closes a conn that sends a second one.

`DISCON` KV: `code` UINT32 (0=normal, 1=protocol error, 2=overloaded),
`reason` STR.
The engine logs a DISCON's code and reason and sends no new stream on
that conn. The streams already open on it go on as they would without
the DISCON: a request waiting for its verdict gets it, or at its
`xngin_timeout` is retried on another conn or gets the `xngin_fail`
policy; an async inspection or a response tap ends as usual. The
engine closes the conn once its last stream has ended and the frames
queued for the agent are written, at once when there is neither, and
connects again as after any close. A draining conn counts as not
ready: with no other conn ready, a new request is handled as when the
group has none (§7), and is not held for the drain. PING and PONG go
on while the conn drains.
An agent that leaves this way answers the streams already open and
keeps reading until the engine closes the conn. One that closes the
conn first ends the drain: the streams still on it are handled as
after a read failure (§7).

`PING`/`PONG` KV: `data` BIN — echoed verbatim. Used for health and RTT.
The engine keeps at most one PONG queued per conn and queues none while the
conn's send queue is over its `send_queue` mark: a PING that arrives then
gets no PONG.

`ABORT` KV: `reason` STR (optional).

### 4.6 CONTROL — agent-pushed ops

When the engine advertises PUSH (capability bit 16), an agent MAY send
CONTROL frames on its own even sid (sid 2). They take effect locally and
immediately — no stream is opened and no reply is sent. The engine
advertises PUSH unless no op can take effect: both ban kinds are `off`,
there is no `xngin_cache_zone` and no agent group sets
`upstream_control`. A CONTROL frame that arrives anyway is read: a ban
op is dropped as below (its kind is `off`), a `cache-drop` does nothing
and a `peer-down` / `peer-up` is dropped as not allowed; the conn is
kept.

KV payload:

| name    | type   | notes                                       |
|---------|--------|---------------------------------------------|
| `op`    | STR    | `ban-ip` / `ban-ja4` / `cache-drop` / `peer-down` / `peer-up` |
| `ip`    | STR / IPV4 / IPV6 | client address, for `ban-ip`: a bare IPv4 or IPv6 address in text, or the address as an IPV4/IPV6 value |
| `ja4`   | STR    | JA4 fingerprint, for `ban-ja4` (at most 256 bytes) |
| `key`   | STR    | raw `xngin_cache_key` value, for `cache-drop` |
| `upstream` | STR / BIN | name of an nginx `upstream{}` block, for `peer-down` / `peer-up` (at most 255 bytes) |
| `server` | STR / BIN | a server of that upstream, for `peer-down` / `peer-up`: its `server` text as written in the block (`app1:8080`) or the address it resolved to (`10.0.0.5:8080`); at most 255 bytes |
| `ttl`   | UINT32 | ban lifetime seconds (default 300, max 86400); for `peer-down` the mark's lifetime (default 30, max 86400); UINT64 is read too, any other type drops the op. `peer-up` does not read it |

CONTROL frames received before the conn's AGENT_HELLO completes are
ignored.

Semantics — every pushed state is scoped to the agent's own group:

- `ban-ip`: subsequent requests from `ip` are refused (403) in the
  ACCESS phase — only in locations with an `xngin_group` line of the
  pushing group, whatever the conditions of the lines say.
- `ban-ja4`: subsequent ClientHellos carrying `ja4` are aborted during
  the handshake — the TLS equivalent of `xngin_tls_deny`, but dynamic —
  on servers whose locations use the pushing group, picked by the
  hello's SNI. The check runs in the ClientHello callback on the SSL_CTX
  of the `listen` address's default server, before SNI switching, so it
  applies only on addresses whose default server sets an xngin TLS
  directive (`xngin_tls_inspect`, `xngin_h2_inspect` or
  `xngin_tls_deny`); the server the ban binds needs none itself.
- `cache-drop`: evicts the verdict-cache entry whose key equals the
  raw `xngin_cache_key` value, but only when the entry was stored by a
  verdict from the pushing group.
- `peer-down`: takes the named server out of rotation in the named
  upstream for `ttl` seconds: nginx's own balancers (round robin,
  `least_conn`, `hash`, `ip_hash`, `random`, and `keepalive` on top of
  them) skip a server flagged down, so no request is sent to it by
  them; requests already in flight are not touched. When every server
  of the upstream is down nginx answers its usual 502 ("no live
  upstreams"). See *Peer marks* below.
- `peer-up`: lifts such a mark before its `ttl` ends.

#### Peer marks

`peer-down` and `peer-up` act on an upstream only when the pushing
group lists it in `upstream_control` (a group directive; every name
must be an `upstream{}` block that has a `zone` and no `service=`
server, or the configuration is refused: the peers of a `service=`
server are named by the SRV targets the resolver returns, not by the
line as written). The peer lists of a zone live in shared memory, so one op
reaches every worker; an upstream without a `zone` is per worker and
is not offered. Another group's ops, and those on an upstream the
group does not list, are dropped.

- A mark is the engine's own record of one (upstream, server) pair: the
  op sets nginx's `down` flag on every server of the upstream that the
  `server` value names (primary and `backup` lists; a host name that
  resolved to several addresses names all of them), and the record
  remembers that it did. At most 1024 marks live at once, in all groups.
- A mark belongs to the pair, not to a group: two groups that list the
  same upstream share its marks (one extends or lifts the other's). That
  is the one place a pushed state is not scoped to the pushing group:
  the allowlist is what keeps an agent off an upstream it was not given.
- A mark expires `ttl` seconds after it is pushed (default 30, max
  86400); the engine lifts expired marks about once a second, so a
  server is back up within about a second after its `ttl`.
- A re-mark of a live pair extends it and never shortens it: the mark
  expires at the later of its old expiry and now + `ttl`. It also sets
  the flag again on servers the resolver has re-created since. `ttl 0`
  stores nothing: a new mark is not added and an existing one keeps its
  expiry (it is not a lift; use `peer-up`). A `ttl 0` op is checked like
  any other first: a server the upstream does not have, or one down in
  the configuration, drops it.
- A server has two spellings, its `server` text and its address, and
  each takes a mark of its own: a `peer-down` under the second spelling
  of a server already marked under the first adds a mark (not a drop)
  that lasts its own `ttl`. The server stays down while any mark names
  it: an expiry or lift sets the flag again on the servers the remaining
  marks name.
- `peer-up` lifts every mark of the upstream that names one of the
  servers its `server` value names, under either spelling, clears the
  flag on those servers and forgets the marks. A server with no mark is
  left as it is, and that is not an error: an agent may send `peer-up`
  whenever it sees a server healthy.
- Only the engine's own marks are ever lifted. A server that is `down`
  in the configuration is not marked (`peer-down` is dropped) and no
  `peer-up` or expiry brings it up, also when a `resolve` has moved it
  onto an address a mark names.
- A dropped op changes no mark: a `peer-down` for a server the upstream
  no longer has (the resolver dropped it) leaves that server's mark to
  expire.
- A configuration reload drops every mark: nginx builds fresh peer
  lists from the new configuration, and the engine starts with an empty
  store. Servers that a `resolve` re-creates lose the flag the same
  way; a repeated `peer-down` restores it.
- The ops ride the normal `control_rate` budget and are counted and
  logged like the other CONTROL drops.

`ip` is a dotted IPv4 quad or an IPv6 address in text form, the
`::ffff:a.b.c.d` form included; brackets, a zone id (`%eth0`), a port,
a prefix length or a host name make it not an address. The engine
reads the text with nginx's own address parsers, the ones `allow` and
`set_real_ip_from` use: an agent sends a well-formed address, as its
platform formats one. A malformed spelling (an empty or zero-padded
octet such as `1..2.3` or `01.2.3.4`) may be read as an address rather
than dropped, and `255.255.255.255`, in the `::ffff:` form too, is not
an address. An IPV4 or IPV6
value is the address itself (its bytes are never read as text); a value
of any other type is not an address. The engine
bans the address, not the spelling: an IPv4-mapped IPv6 address is the
IPv4 address, so a ban for `::ffff:1.2.3.4` and one for `1.2.3.4` both
match a client at 1.2.3.4, also on a dual-stack listener that sees it
as `::ffff:1.2.3.4`. A client with no IP address (a unix socket) is
never ip-banned.

`ttl`:

- a ban expires `ttl` seconds after it is pushed; a `ttl` over 86400
  (at any width) is 86400;
- a re-ban of a live key extends it and never shortens it: the ban
  expires at the later of its old expiry and now + `ttl`;
- `ttl 0` stores nothing: a new ban is not added and an existing one
  keeps its expiry. There is no op that lifts a ban early;
- a `ttl` of a reserved type is skipped (§2.2), so the default applies;
  a `ttl` of any other type that is not UINT32/UINT64 (a signed integer
  included) drops the ban, as the table below gives.

Each ban kind has its own store, set by `xngin_ip_bans` and
`xngin_ja4_bans`: `off` (the kind's ops are dropped), `local` (per
worker, the default) or `shared` (a shm zone seen by all workers;
`xngin_ban_zone` is `shared` for both kinds). A full `local` store
evicts the soonest-expiring ban of the same kind. A full `shared` store
evicts the soonest-expiring bans of the same kind, at most four per new
ban, and drops the new ban if it still does not fit: a freed entry
makes room only for a key of a similar size. Bans evicted for a ban
that is then dropped stay evicted.
Unknown `op` values are logged and ignored.

With `control_rate` set on the agent group, the engine applies at most
that many CONTROL frames per conn per second and drops the rest (no
limit by default). Dropped ops are counted per group in `xngin_status`
(`control_dropped`) and logged at most once a second per group, at the
level the table gives. The cases are checked in this order:

| case | log level |
|---|---|
| over `control_rate` | `warn` |
| a frame with an entry that does not decode (dropped as a whole) | `warn` |
| a ban of a kind that is `off` | `warn` |
| `ip` / `ja4` absent or empty | `info` |
| `ip` not an address, `ja4` over 256 bytes | `info` |
| `ttl` not UINT32/UINT64 | `info` |
| a shared store with no room for it after evicting up to four bans of the same kind | `warn` |
| `peer-down` / `peer-up` with `upstream` or `server` absent, empty or over 255 bytes | `info` |
| `peer-down` with a `ttl` not UINT32/UINT64 | `info` |
| `peer-down` / `peer-up` for an upstream the group does not list in `upstream_control` | `warn` |
| `peer-down` for a server the upstream does not have | `info` |
| `peer-down` for a server that is down in the configuration (no mark holds it) | `info` |
| `peer-down` with the mark store full (1024 marks) | `warn` |

These apply to a `ttl 0` op as to any other. A `ttl 0` ban or mark
that passes them is not a drop, nor is a
`peer-up` for a server with no mark.

### 4.5 NOTIFY — `http-response`

Second defined message (requires capability bit 8, `RESP`). It runs on its
own stream, in one of two modes:

- **hold** (`xngin_response on`, or `mode=blocking` on an
  `xngin_response_group` line; with `xngin_enable on`): the engine holds
  the response headers and sends the NOTIFY as soon as they are available —
  before anything reaches the client. Body bytes then stream to the agent
  as BODY frames while the upstream download continues (the engine keeps a
  buffered copy for release/deny), and the stream gets its own VERDICT.
- **tap** (`xngin_response async`, or `mode=async` on the line): the
  NOTIFY carries `ASYNC`, the engine copies a prefix of the body to the
  agent, and the response goes to the client as it would without the tap
  (§4.5.1).

Both upstream-proxied and nginx-generated (local) responses are covered.
Not covered: the module's own answers (deny, redirect, fail-close, IP ban
403, cached deny, 413 for an over-cap request body, 494 for a request head
over the agent's frame cap under `xngin_head_uninspectable`) and the page
an `error_page` hop serves for them; responses whose body a request VERDICT
replaced (`res-body`, `body-stream`); responses without a body (HEAD, 1xx,
204, 304); responses assembled by the `slice` module; responses no
`xngin_response_group` line takes. Each line may have a condition (`if=`).
A held response goes to one group: one `http-response` stream. A tapped one
goes to every group with an async line that takes it, one `http-response`
stream to each (§4.5.1). Without conditions every response is taken. Main
request only — subrequest output (SSI includes, addition-module bodies,
`mirror` subrequests) passes to the client unseen, and the agent sees the
pre-SSI template. Whether subrequests are inspected at the *request*
(access) phase is governed by `xngin_internal` (default on). A subrequest's
request VERDICT mutates no response headers or body: its `res-hdr-set`,
`res-hdr-unset` and `res-body` apply neither to the subrequest's output nor
to the main response (an `auth_request` agent cannot add `WWW-Authenticate`
to the `401` this way).

With a response cache (`proxy_cache` and the like) hold inspects a
response when it is fetched and again every cached body it serves and
would inspect when fetched (not one over the cap under
`xngin_res_oversize pass` or one that no blocking line takes). A tap
copies a cache miss and a cached body (HIT, STALE, UPDATING,
REVALIDATED) like any response: a miss as nginx reads it from the
upstream, a cached body only as far as its bytes pass through memory
(§4.5.1). Cache fills whose body never passes
nginx's output filters are not inspected at all: the background cache
update subrequest, a HEAD nginx converts to GET, and a conditional
request answered 304 while the upstream 200 is stored. Hold keeps a
response out of the cache when it answers in its place or passes it
uninspected before the body has been stored; a tap never changes what
is stored (config-reference, *Responses and `proxy_cache`*).

BODY frames carry the body as it enters the xngin filter, undecoded: what
the upstream, `gzip_static` or the content handler produced, before
nginx's later output filters (`add_header`/`expires`, `gunzip`,
`addition`, `sub_filter`, SSI, `charset`, `gzip`). Where those leave the
body alone, these are the wire bytes the client receives. `headers` is
captured at the same point: a header that `add_header` or a later filter
adds is not sent. When the body has a `Content-Encoding`, the agent
receives the *compressed* body, and `headers` always carries that
Content-Encoding — every value, in order — regardless of
`xngin_header_include`/`xngin_header_exclude`. Under nginx `gzip on` the
agent gets the body before that compression (and no `content-encoding`);
under `gunzip on` it gets the compressed body the client receives
decompressed. The engine never decodes: it cannot tell a decodable
encoding from an undecodable one, so no Content-Encoding value — `gzip`,
`br`, `zstd`, stacked values, a duplicated header, or garbage — triggers
any engine policy by itself.

An agent that inspects bodies decodes itself, and owns the policies the
engine used to enforce:

- It MUST bound the decoded size. `xngin_res_body_max` caps wire bytes
  only; a small compressed body may decode to far more (decompression
  bombs), and the wire cap does not bound the plaintext.
- It MUST treat as undecodable: an encoding it doesn't support, stacked
  or duplicated `Content-Encoding` values, corrupt or truncated
  compressed data, and trailing bytes past the compressed stream's end.
- It SHOULD deny (or otherwise refuse) what it cannot inspect — the
  fail-closed posture for uninspectable bodies is now the agent's
  responsibility, not the engine's.

| name          | type    | notes                                        |
|---------------|---------|----------------------------------------------|
| `status`      | UINT32  | response status; in a tap, the status the client gets |
| `http-version`| STR     | request HTTP version, as in `http-request`   |
| `method`      | STR     | original request method                      |
| `uri`         | STR     | the client's request target, path and query, as the `http-request` NOTIFY sends it without a rewrite or internal redirect (§4.1) |
| `request-id`  | STR     | same id as the matching `http-request`; absent when no `http-request` was made in the location that serves the response (no step ran there, or a cached verdict answered) |
| `src-ip`      | IPV4 / IPV6 | client address (after `realip`); absent when it is not an IP address (a Unix-socket client) |
| `headers`     | KVL     | response headers, lower-cased names; filtered by `xngin_header_include`/`xngin_header_exclude` except `content-encoding`, which is always sent when present at capture |
| `content-type`| STR     | response Content-Type, when set; not filtered |
| `content-length` | UINT64 | response Content-Length, when known; not filtered; absent in a tap when the request carries `Range` and the response is a `200` nginx could range itself, unless the tap copies a live buffered upstream body at the upstream input: that copy starts at byte 0 and this is the full upstream length (a `206` nginx cuts from it carries `FULL_BODY`, §4.5.1) |
| `req-headers` | KVL     | request headers (filtered), for correlation; filtered without the `content-encoding` exemption of the `http-request` `headers` (§4.1); dropped when the NOTIFY would exceed `max-frame-size` |
| `ja4`         | STR     | client JA4, when the ClientHello was captured (`xngin_tls_inspect`) |
| `ja4one`      | STR     | client JA4one, same rule as `ja4`            |
| `vars`        | KVL     | the same `xngin_var` set as the request      |
| `body-len`    | UINT64  | declared Content-Length when known (wire bytes); absent, or the full upstream length, like `content-length` |

Response BODY frames follow with `LAST` on the final chunk (or a lone
`body-len`-less NOTIFY when the response was empty). As with
`http-request`, an agent MAY verdict before `LAST`; the engine then
stops sending BODY frames.

From here up to §4.5.1 the text applies to hold mode only. In both modes
`xngin_timeout`, `xngin_tap_timeout` and `xngin_fail` stand for the
`timeout=` and `fail=` of the `xngin_response_group` line that took the
response, where it has them.

A response whose declared Content-Length already exceeds
`xngin_res_body_max` is never inspected — no `http-response` stream is
sent at all. When the length is undeclared (e.g. chunked) and the body
grows past the cap mid-download, the engine sends `ABORT` for the
stream and releases the response uninspected rather than letting an
agent redact half a payload and leak the rest. The cap counts wire
bytes — including for a compressed body.
`xngin_res_oversize fail` replaces both releases with the
`xngin_fail` policy — `503` under `fail close`, pass-through under
`fail open` — for operators who want over-cap responses fail-closed.
While a `body-stream` replacement or deny page is due (an early verdict
before its `LAST`), neither applies: the original's over-cap rest is
discarded and the replacement or page goes on; if the replacement then
fails, the `503` answers under either `xngin_fail` mode, and if the page
fails, the deny `status` without a body (§6).

The client's `Range` follows `xngin_res_range`. Under `strip` (default)
the engine removes it from the upstream request, so a held body is the
whole body; a held response ignores `Range` and the client gets `200`
with that body. Under `pass` and `fail` the upstream gets `Range`
(unless `proxy_cache` leaves it out of a cacheable request and no
`proxy_set_header Range` puts it back; one at or past
`proxy_cache_max_range_offset` makes the request uncacheable and is
forwarded), and no
`http-response` stream is sent for its `206` to that `Range`. `pass`
releases the `206` uninspected; it may hold the whole body
(`Range: bytes=0-`), so under `pass` any client can skip response
inspection. `fail` runs the `xngin_fail` policy (`503` under `fail
close`, pass-through under `fail open`) for a `206` that would
be held, a `multipart/byteranges` one whatever the conditions of the
lines say of it, and for one over `xngin_res_body_max`
whatever `xngin_res_oversize` says (`pass` does not exempt it: the
client picks the window's length; under `fail` the error is
`oversize`); a `206` that would pass unheld for other reasons still
passes. A `200` is still held under both and ignores `Range`. `pass`
and `fail` act on the active upstream's `206` to a request that carries
the client's `Range` (not stripped by an earlier location of the same
request) and assume the location forwards that `Range` upstream. A
`206` the upstream sends to a request without the client's `Range`
(none sent, stripped by an earlier location, added by an agent's
`hdr-set`) is held under all three settings, and the agent sees
`status` `206` with the window as the body; so is a local `206`
(`return 206`, also after an `X-Accel-Redirect` or `error_page` hop
from an upstream). A `206` the engine cannot tie to the client's
`Range` (a cacheable `proxy_cache` request, `proxy_pass_request_headers
off` or its equivalent for another upstream module; `proxy_set_header
Range` can forward it in both) is held under `pass`, the agent seeing
the window alone; under `fail` any live upstream's `206` to a request
carrying the client's `Range` runs the fail policy, as does one served
from the cache, and under `fail close` the replaced `206` is not
stored. Configuration that
otherwise drops or rewrites `Range` (`proxy_set_header Range`
elsewhere, a cacheable request whose response turns caching off by its
own headers) is not seen: an upstream `206`
there under `pass` or `fail` counts as the answer to the client's
`Range`. This is no bypass a client controls: under `pass` the client
opted out of inspection by sending `Range`, under `fail` the `206`
gets the fail policy. Such a location uses `strip`.

The response VERDICT uses the same fields as §4.3 with these differences:

- `action allow`: `res-hdr-set`/`res-hdr-unset`/`res-body`
  rewrite the held response; `vars` are recorded too late for headers
  already sent on the request pass but still reach the access log.
  `body-stream` on `allow` keeps the stream open so the agent can
  stream a replacement body back via BODY frames (§4.2).
- `action deny`: the held response is discarded; the engine emits
  `status` (default 403) + `body`/`content-type` exactly like a request
  deny. `redirect` behaves likewise. Without a `body`, nginx's error
  page for `status` (or the location's `error_page` for it) answers.
  Either answer carries none of the upstream's headers, as with
  `proxy_intercept_errors`: only the verdict's own `res-hdr-set` and
  that of the request verdict apply (the latter does not follow an
  `error_page` hop); on the bare status, only those that do not
  describe a body (§6). With `body-stream` the agent streams the page
  (§6): the held response is discarded all the same, the answer waits
  for the page's `LAST`, and a page that fails gets the `status`
  without a body (nginx's page or the location's `error_page`), never
  the `503` or the original. An upstream that dies mid-hold while the
  page is due does not fail it.
- `hdr-set`/`hdr-unset`/`req-body`/`req-uri`/`req-args`/`cache-ttl`
  are meaningless here — the upstream exchange is over — and are
  ignored.
- `reason`/`score` update `$xngin_reason`/`$xngin_score` for the log.

Timeout/error policy follows `xngin_fail`: `open` releases the buffered
response while no valid response verdict voided it (a
`body-stream` replacement that then fails gets the `503` under either
mode, and a streamed deny page that fails the deny `status` without a
body, §6), `close` emits 503 (headers haven't been sent yet, so this
is still possible — unlike mid-stream failures). The 503 carries none
of the upstream's headers, nor those of a response verdict whose
answer failed; the request verdict's `res-hdr-set` still applies,
except for the entries §6 drops from a fail-close `503`. A
verdict the engine rejects (`$xngin_error` `proto`: a missing or
unknown `action`, a `redirect` without a usable `location`) does not
void the original: under `open` it passes, whatever `res-body` or `body-stream` the verdict
carries (its `res-hdr-set`/`res-hdr-unset` still apply). A missing
`action` is no `deny 500` here, unlike on the request stream (§4.3).

#### 4.5.1 Async response tap (`xngin_response async`)

Several agent groups may tap one response. Each group then has a stream
of its own, on a conn of its own, with its own NOTIFY, BODY frames and
end. The streams are independent, nothing in one tells of the others,
and this section describes each of them.

The engine sends the NOTIFY with `ASYNC` (+`HAS_BODY` unless the response
declares an empty body) once the response headers have passed nginx's
header filters, then copies the first `xngin_res_body_max` body bytes as
BODY frames, packed up to the frame size. A buffered response from a
live upstream connection (nginx's proxy, FastCGI, uwsgi and SCGI
modules) is copied as nginx reads it from the upstream, before nginx
writes it to a cache or temp file (the *upstream input*); any other
response is copied as it streams to the client. The copy moves to the
upstream input only while the response headers that reach the module
still declare the upstream's body: the `Content-Length` and
`Content-Encoding` the upstream sent. Both copies carry the same bytes:
nginx's own body filters run after the module's, and a filter module
that changes the body must too (loaded before the module), else a copy
at the upstream input whose headers it left unchanged carries the
upstream's bytes. The engine never reads a file for a tap. Nothing waits for the
agent: the client response, the upstream request and what nginx caches
are those of `xngin_response off` — the client's `Range` is forwarded,
and an upstream `206` is tapped as that window. A `Range` nginx answers
itself from a full upstream response copied at the upstream input (a
cache miss, `proxy_force_ranges`) is tapped from byte 0 instead: the
NOTIFY carries `FULL_BODY`, `content-length` and `body-len` give the
full upstream length (§4.5), and BODY frames carry the upstream body,
not the client's window.

A location that also has a blocking `xngin_response_group` line keeps
what a hold does before there is a response, for the responses it taps
too: `Range` is not forwarded under `xngin_res_range strip`, and 103
Early Hints are dropped. A response whose body a request verdict
replaced is not cached there, and response headers a verdict set before
an internal redirect into the location are applied.

The stream ends with:

- `LAST`: the whole body was copied. At the upstream input that is
  when the upstream body ended (its declared length reached, the last
  chunk, the end of a FastCGI request; for a body with neither a
  declared length nor chunking, the upstream's close without a read
  error), whatever the
  client still has to read, also after the client left while nginx
  finished a cacheable or stored fetch: the agent can then have more
  than the client got. A read error after that end (the upstream
  resets the connection once it sent the body) does not change it:
  nginx completes such a fetch too. In one corner Angie fails a fetch
  whose tap ended `LAST` with the whole body: its HTTP/3 proxy, a body
  without a declared length that ends with a trailers frame, when Angie
  parses that frame only after a failed read or the end of the
  upstream stream. The client's response is then cut and nothing is
  cached.
- the NOTIFY alone (no `HAS_BODY`): the response declared an empty body.
- `LAST|TRUNCATED`: the agent has a prefix. The body is longer than
  `xngin_res_body_max`, the tap was still open `xngin_tap_timeout`
  (default 10s) after the NOTIFY (the upstream paces a copy at the
  upstream input, the upstream and the client any other; the last BODY
  carries `LAST|TRUNCATED`, possibly empty, and the client response goes
  on unchanged; a copy at the upstream input whose upstream body has
  ended ends `LAST`), a copy made as the response streams to the client
  reached file-backed bytes (a cache hit or a static file nginx sends
  with sendfile), or the next frame would take the conn's send queue to
  its `send_queue` mark (half of it when the group also serves request
  inspection or hold). A copy at the upstream input whose upstream
  body ended without an upstream error but with fewer bytes than the
  upstream declared (`proxy_method HEAD` for a client's `GET`) ends
  this way too, and so does a `FULL_BODY` tap whose upstream input
  could not be hooked (no memory, or nginx ended the upstream before
  its input filter init), with no BODY bytes: the client's
  window is never sent under the flag.
- `ABORT`: the request ended before the copy did (client gone while
  nginx stopped the fetch, upstream error before the body's end, also
  a FastCGI stdout closed short of its Content-Length, which nginx
  with `fastcgi_keep_conn` may finalize as complete, or upstream bytes
  nginx's input filter rejects, such as a malformed FastCGI record,
  even one right before the upstream closes), or the engine
  failed to queue a frame.
- no further frame: the agent sent a VERDICT (it stops the copy), or the
  conn failed (taps are not replayed).

A VERDICT is optional. Before `LAST` it only stops the copy; after `LAST`
it is ignored; no verdict field applies to the response. The engine frees
the stream once `LAST` is queued, so while that `LAST` waits to be sent
the agent can see more open streams than `max-streams`. `xngin_timeout`,
`xngin_fail`, `xngin_res_oversize` and `xngin_res_range` do not apply.

Taps are best effort. A tap opens only on a ready conn that negotiated
`RESP` and `ASYNC` (and `BODY` when a body follows) and has room: a free
stream and a send queue within max(4 MiB, 8 × `xngin_res_body_max`)
and the group's `send_queue` mark. Otherwise the tap is skipped, never
queued or retried. An open tap stops (`LAST|TRUNCATED`) where its next
frame would reach that mark. When the group also serves request
inspection or hold, taps take at most half of `max-streams` and stop at
half the mark, so they leave the other half to request inspection; a
group only taps use gives them every stream and the whole mark. Every other
frame on the conn is sent ahead of queued tap frames, at frame
boundaries.

`status` is the one the client gets, e.g. `416`, or `206` for a Range
nginx answers from a full response. Copied at the upstream input, such
a `206` carries `FULL_BODY` and the BODY frames carry the upstream body
from byte 0 (so a window past `xngin_res_body_max` is not in the copy);
nginx ranges such a response as a single range only, so a multi-range
request there gets the whole `200`, tapped whole without the flag.
Copied as it streams to the client, such a Range's BODY frames
carry the window the client gets, neither `content-length` nor
`body-len` is sent, and a multi-range request nginx answers with a
`multipart/byteranges` body is not tapped. Exception: a filter that defers
its header to the body (`image_filter`, `xslt`) leaves the earlier status,
and the BODY frames carry its input, not its output. When that filter
fails and answers with its own error, a copy at the upstream input ends
`LAST` with the filter's input once the fetch completes (`ABORT` when
it does not); any other ends with `ABORT`.

## 5. Connection state machine

```
engine connect → ENGINE_HELLO → AGENT_HELLO → READY
                                   │
     READY: engine may send NOTIFY (new stream-id). Agent replies VERDICT.
     Either side: PING→PONG, DISCON, ABORT, or socket close.
```

- The engine opens each connection and speaks first.
- Streams are independent; VERDICT frames may arrive out of order relative to
  request order.
- After AGENT_HELLO the negotiated `max-streams` and `max-frame-size` are the
  **minimum** of both advertised values. They hold for that conn only: a
  reconnect negotiates afresh from the engine's configured values.

## 6. Agent verdict semantics

- `allow`: request proceeds; `hdr-set`/`hdr-unset` applied to the upstream-bound
  request; `vars` visible for the rest of the request lifetime and access log.
  An `hdr-set` leaves one header of the name, with the verdict's value,
  however many the client sent; an `hdr-unset` leaves none. An `allow`
  whose `hdr-set` or `hdr-unset` the engine has no memory to apply gets
  the step's `xngin_fail` policy (`$xngin_error` `nomem`): the request
  still carries the client's own header.
- `req-body`: replaces the body forwarded upstream (Content-Length and
  Transfer-Encoding are rewritten to match). Honored only when the engine
  captured the request body (`xngin_body_inspect`); an unread body cannot be
  swapped and the field is ignored (a streamed `body-stream` replacement
  gets the `503` instead, below). Ignored in ASYNC mode — the request has
  already been proxied.
- `req-uri`: rewrites the request target forwarded upstream — the full
  `/path[?args]`. It applies on an `allow` verdict as the verdict lands,
  before the request's processing resumes: the phases already ran, so
  this is a `rewrite ... break` the rewrite phase can no longer
  express — no location re-matching, no second pass of the pipeline. The
  value is wire-format data the agent percent-encodes itself: the path
  part decodes exactly as a client-sent request-line URI does
  (`%XX` escapes resolve, dot segments merge, duplicate slashes
  collapse under `merge_slashes`, a `%2F` becomes a path `/`), the upstream
  request then carries nginx's canonical re-encoding of it, and a
  value that does not start with `/` or fails that parse is ignored
  with a warning — the original target stands. The query part after a
  `?` replaces the args verbatim (escaping is the agent's own
  responsibility: an unescaped `&` or `=` in a resolved value splits
  the query), no `?` keeps the request's own args, and a trailing `?`
  with nothing after it clears them. After the rewrite `$uri` and
  `$args` name the new target — as do the NOTIFYs of the chain's
  later steps — while `$request_uri` still names what the client
  asked for, and a `proxy_pass` URI part neither strips nor prefixes
  the rewritten target. Ignored in ASYNC mode (the request has
  already been proxied) and meaningless on `deny`/`redirect`, which
  never reach upstream.
- `req-args`: the query string alone, replaced verbatim — a
  `set $args` at verdict time; an empty value clears the query, and a
  value carrying an unescaped control, space or `#` (so does
  `req-uri`, anywhere in it) is ignored with a warning since it can
  never be valid wire data. Like nginx's `set $args`, it clears
  `valid_unparsed_uri`, so a URI-less `proxy_pass` rebuilds the
  upstream path from the decoded `$uri` (e.g. `%2F` normalizes to `/`)
  while `$request_uri` keeps the original target. `req-uri` wins when
  both are present — an ignored `req-uri` suppresses a `req-args` too.
- `body-stream`: on an `allow` verdict the engine keeps the stream
  registered and the agent streams the replacement body back as BODY
  frames on the same sid; the frame carrying `LAST` completes the
  replacement. On the request stream it replaces the upstream-bound
  body (like `req-body`); on an `http-response` stream it replaces the
  held response (like `res-body`) — this is the path for payloads that
  do not fit a single frame. A `body-stream` verdict voids the
  original, on either stream: once the engine accepted it, a
  replacement that does not complete (`xngin_timeout` between frames,
  the agent conn lost, the replacement over its cap, `xngin_body_max`
  on the request stream or `xngin_res_body_max` on the response, a
  second VERDICT on the stream before `LAST`: a protocol error,
  `$xngin_error` `proto`, never applied as a verdict) gets the
  fail-close `503` whatever `xngin_fail` says. `fail open` never sends
  the original request body upstream after it, nor releases the held
  response. On the request stream that includes a verdict landing while
  the upload is still in flight (the `503` answers once the upload is
  in), and in a chain the request stops there: no later step runs.
  So does a request replacement that completes but cannot be put in
  place (a body the engine did not capture, `xngin_body_inspect off`,
  or no memory to swap it in; `$xngin_error` `repl`).
  `xngin_timeout` (the own `timeout=` of the step or of the
  `xngin_response_group` line when it has one, here and for a deny page)
  bounds the replacement from the
  verdict on, each gap between frames included, also
  while the upload is still in flight: the agent gets `ABORT` then and
  the `503` answers once the upload is in. That `503` is the engine's
  own answer, never offered to `xngin_response`. From the verdict
  until the replacement is in place no `error_page` hop runs (e.g.
  `= @fallback` with a `proxy_pass` would send the original body): the
  `503`, or an error nginx raises from the body read (`413`, `408`,
  `400`), answers as it is. `post_action` is the operator's own
  routing and runs after every request, a `deny` included; it is not
  covered.
  Once the request replacement is in place, a later step's failure
  gets that step's `xngin_fail` as before (`open` sends the
  replacement). A `req-body` in the `body-stream` verdict itself is
  superseded by the streamed body and never applied. On an
  `http-response` stream the same holds for an early `body-stream`
  verdict whose upstream dies mid-hold before `LAST` while the held
  body is still at or below `xngin_res_body_max` (over it the hold has
  stopped collecting, and the replacement or its failure answers).
  When the engine drops a stream whose replacement is due (a
  replacement over its cap or a second VERDICT, on either stream) it
  sends `ABORT` for it, so the agent stops streaming. That `ABORT` is
  best effort: when it cannot be queued none is sent, and the agent's
  side of the stream stays open until the conn ends. After a
  `redirect`, a `res-body` verdict or a `deny` without `body-stream`
  the answer goes out at once; only an internal allocation failure
  while applying it can still fail, and that gets the `503` too.

  On a `deny` verdict, on the request stream or an `http-response`
  stream, `body-stream` streams the deny page the same way: the engine
  keeps the stream, collects the BODY frames, and once the frame
  carrying `LAST` lands answers the deny `status` with the page and the
  verdict's `content-type`. This is the path for a page that does not
  fit the VERDICT frame. The streamed page supersedes an inline `body`.
  Its cap is a replacement's: `xngin_body_max` on the request stream
  (under `xngin_body_max 0` no request page can stream),
  `xngin_res_body_max` on the response. An empty page (`LAST` with no
  bytes) answers the bare `status`. `xngin_body_replace off` gates
  replacements only, not a deny page. An async step's verdict is only
  logged: it ignores `body-stream` and its BODY frames are dropped.
  A page that does not complete (`xngin_timeout` between frames, the
  agent conn lost, the agent's `ABORT`, the page over its cap, a second
  VERDICT on the stream before `LAST`, no memory for it) answers the
  deny `status` without a body under either `xngin_fail` mode: nginx's
  error page for the status, or the location's `error_page` for it.
  Never the `503` and never a pass: the decision is the deny, only its
  page is lost. No inline `body` the verdict carried is sent either.
  `$xngin_action` reads `deny` and `$xngin_error` names the cause
  (`timeout`, `down`, `proto`; for the page over its cap or no memory,
  `repl-too-big` or `repl-alloc` on the request stream, `repl` on the
  response). After an `error_page` hop `$xngin_error` keeps that cause,
  while `$xngin_action`, like the other `$xngin_*` variables, reads the
  new location alone, as after any deny. The page is not retried, and
  the engine sends `ABORT` when it drops the stream, as for a
  replacement. Until the page fails, or completes with the upload in
  (or with the connection closing under `xngin_upload_drain off`), no
  `error_page` hop runs on the request stream; an error nginx raises
  from the body read meanwhile (`413`, `408`, `400`) answers as it is.
  The rest of an upload is no longer inspected once the verdict lands:
  a chunked one that grows past `xngin_body_max` then does not get the
  `xngin_body_uninspectable deny` `413`. An engine without deny pages
  ignores `body-stream` on a `deny` and answers the `status` alone (or
  the inline `body`), dropping the BODY frames; under
  `xngin_body_replace off` it also logs one warning per such request
  deny.
  nginx's page for a `deny` without a body (no `body`, an empty or
  failed page; live or cached) or a request-stream `redirect` takes
  only the `res-hdr-set` entries that do not describe a body
  (challenges, cookies, cache policy, custom headers). The fail-close
  `503`, the request stream's `500`, the `413` for an over-cap body
  and the IP-ban `403` take none of the representation (cookies, cache
  policy and challenges included), as the response `503` (§4.5). None
  of them, nor a deny page, is replaced by a `res-body`; an
  `error_page` hop for them gets the same entries. A `400`, `408` or
  `413` nginx raises from the body read after a verdict is not
  covered.
- `res-hdr-set` / `res-hdr-unset`: applied to the downstream response headers
  before they reach the client (works in both blocking and ASYNC modes).
  An answer of the module's own takes only some of them (deny pages
  above); a subrequest's apply to no response (§4.5).
  A `res-hdr-set` leaves one header of the name, with the verdict's
  value, however many the response had. `set-cookie` goes by the cookie's
  name instead (what precedes its `=`, case-sensitive): it replaces every
  `set-cookie` of that name, whatever its `Path` or `Domain`, is added
  when there is none, and the response's other cookies stay.
  A `res-hdr-set` of `content-length` or `transfer-encoding` is ignored
  and logged at `warn`, from any verdict and on a cached replay: nginx
  frames the body it sends, and an agent value would desync the
  client's connection. `hdr-set` refuses the same names on the request
  side, and refuses a name that is not a token the same way. A
  `res-hdr-set` name that is not an RFC 9110 field-name token
  (whitespace, a control, a separator, a non-ASCII byte) is ignored and
  logged at `warn` too: it would be malformed on the wire, and a
  lenient client may read `Content-Length ` as `Content-Length`.
- `res-body`: the upstream request still runs; the response body is replaced
  with this value as it streams to the client (Content-Length/ETag cleared).
  For agent-driven *inspection* of the real response body, see `http-response`
  (§4.5).
- `deny`: engine emits `status` (default 403) + optional `body`/`content-type`
  (or a streamed page: `body-stream` above).
- `redirect`: engine emits 3xx with one `Location`: the verdict's
  `location`, or its `res-hdr-set` of `location` when it carries both, on
  either stream.
- `cache-ttl`: the engine looks up a per-request key computed by its own
  `xngin_cache_key` config directive *before* dispatch. When a verdict carries
  `cache-ttl` > 0 (and no `hdr-set`, `hdr-unset`, `req-body`, `req-uri`,
  `req-args`, `res-body`, `location`, `redirect` or `vars` — those
  verdicts are not cacheable),
  the engine MAY store the verdict in shared memory under that key —
  including the deny `status`, `body`/`content-type`, and
  `res-hdr-set`/`res-hdr-unset` response mutations, which replay without
  an agent round-trip and, as a live verdict's, are kept across a
  later `try_files` or `error_page` hop. Only this verdict's
  mutations are stored: those an earlier location's verdict of the
  same request left (kept across such a hop) still apply to its
  response but stay out of the entry. A streamed deny page (`body-stream`) is stored
  only once its `LAST` lands and only when the page is at most 64 KiB
  (and the whole entry fits the cache node limit, as for an inline
  `body`): a larger one is served but not cached (`$xngin_cache` logs
  `miss`, as for any deny not stored), and a page that failed is never
  stored (nor is its bare-status answer). Verdict `cache-key` is
  accepted but ignored; the engine key is authoritative so lookups
  stay computable without an agent round-trip. A cached entry can be
  evicted with the `cache-drop` CONTROL op (§4.6).

## 7. Failure handling (engine side)

- Connect/write/read failure on a conn: conn marked down; in-flight streams are
  replayed on another ready conn in the same group (new stream-id, frame-id
  reset), at most once per stream. If no conn is ready, the location's
  `xngin_fail` policy applies to affected requests. A replay whose
  NOTIFY is over the new conn's `max-frame-size` (a lower cap the
  agent negotiated) gets `xngin_head_uninspectable` (§4.1), not
  `xngin_fail`; so does a held request's first dispatch, below, and a
  retry after a timeout or an ABORT. A blocking request
  step whose body still streams to the agent (before its `LAST`) is not
  replayed: once the upload is in, the `xngin_fail` policy applies
  (`$xngin_error` `down`), unless a streamed replacement or deny page
  is under way (below); an error nginx raises from the body read
  answers as it is.
  A request or held response whose streamed replacement is under way is
  not replayed: it gets the fail-close `503` whatever `xngin_fail` says.
  One whose deny page is under way is not replayed either: it answers
  the deny `status` without a body under either `xngin_fail` mode (§6).
  Async response taps (§4.5.1) are not replayed; their streams just
  end.
- No conn of the group ready (either tier), but one still connecting
  (TCP/TLS handshake or HELLO sent: worker start, reload): a new dispatch of
  a blocking step, first or later in a chain, waits for it instead of
  failing at once and goes out on the first conn that becomes ready. A held
  request waits up to `xngin_timeout` for a conn, then the normal verdict
  timeout applies (a full `xngin_timeout`, one retry). When the hold runs
  out the `xngin_fail` policy applies (`$xngin_error` `timeout`); when no
  connecting conn is left it applies at once (`down`). At most as many
  requests wait as the connecting conns' configured `max_streams`; when a
  connecting conn fails, the newest held requests over the rest's slots
  fail first. Not held: a request that finds a ready conn full (shed by
  policy as before), async steps, response streams, in-flight streams of a
  failed conn and the timeout/conn-failure retries.
- A conn whose last attempt ended before AGENT_HELLO (refused, TLS or
  version failure, handshake deadline) holds no requests on its reconnects
  until it is ready again, so a refused agent fails fast. An agent that
  accepts TCP but never sends AGENT_HELLO (or a blackholed address) holds
  requests during its first attempt, up to the 10 s connect/handshake
  deadline, at every worker start and reload and on the first reconnect
  after a ready conn closed; each of them waits its `xngin_timeout`. When
  the group's last ready conn closes (agent restart), requests fail by
  policy during the 1 s reconnect delay; the reconnect holds them unless it
  is refused.
- `xngin_status` counts per group `held` (requests held) and
  `held_timeout` (held requests whose `xngin_timeout` ran out while held).
- Missed `xngin_ping_interval` PONGs (2 consecutive) ⇒ conn marked down and
  re-established.
- Version/handshake failure ⇒ conn closed and retried after 1 s.
- Request cancelled by client ⇒ engine sends ABORT for the stream (best effort).
- Agent ABORT for a stream ⇒ that stream alone fails: once the engine holds
  the whole body (or there is none, or a request body's `LAST` went to the
  agent: an over-cap upload under `xngin_body_uninspectable pass` may still
  be in flight) it is retried, at most once per stream,
  on any ready conn of the group, the same conn included, and when it was
  retried already or no conn is ready the `xngin_fail` policy applies
  (`$xngin_error` `down`); mid-body (a request body still streaming to
  the agent, before its `LAST`, or a held download still in flight) the
  policy applies at the body's end, without a retry; an async step or a
  response tap just ends. A stream whose streamed replacement or deny
  page is under way is not retried: a replacement gets the fail-close
  `503` whatever `xngin_fail` says, a deny page the deny `status`
  without a body under either mode (§6).
