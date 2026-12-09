# Wireshark dissector for XNAP

`xngin.lua` decodes XNAP, the engine↔agent protocol (`SPEC.md`), in
Wireshark and tshark: frame headers and flags, every typed KV value
with nested KVLs and STRLISTs, NOTIFY message names, BODY bytes, and
NOTIFY↔VERDICT pairing with the verdict latency.

The protocol and display-filter name is `xngin` (Wireshark's own `xnap`
is 3GPP XnAP). Written for Wireshark 4.2 or newer (Lua 5.2-5.4);
tested on Wireshark 4.6.

## Loading

- Wireshark: copy `xngin.lua` into the personal Lua plugins folder
  (Help → About Wireshark → Folders → "Personal Lua Plugins") and
  restart, or reload with Analyze → Reload Lua Plugins.
- tshark, without installing it:

  ```sh
  tshark -X lua_script:xngin.lua -r capture.pcapng -Y xngin
  ```

## Finding the frames

Any one of these marks a TCP conn as XNAP:

- **Heuristic** (on by default): a segment that starts with an
  ENGINE_HELLO or AGENT_HELLO whose first KV is `version`. It needs the
  handshake in the capture. The engine and the SDK agents send
  `version` first; a third-party agent that orders its HELLO fields
  differently, or a capture that starts after the handshake, needs one
  of the two below. The HELLO's header and its whole `version` entry
  must arrive in the first data segment of that direction: a HELLO
  that TCP splits before the end of its `version` entry is not
  recognised. Either direction's HELLO is enough; if both are split
  that way, use one of the two below.
- **Decode As**: TCP port → `XNGIN` (GUI), or
  `-d tcp.port==9000,xngin` (tshark).
- **Port pref** `xngin.tcp_ports` (a port range, empty by default):
  Preferences → Protocols → XNGIN, or `-o xngin.tcp_ports:9000`.

A conn is decoded from its first captured byte, so a capture that
starts after the handshake must also start on a frame boundary. One
that starts mid-frame shows garbage frames (unknown types get a
`xngin.expert.unknown_type` note) until a bad frame-len desyncs that
direction.

## Fields

| field | what |
| ----- | ---- |
| `xngin.len` | frame-len (bytes after the varint) |
| `xngin.type` | frame type: 1 ENGINE_HELLO, 2 AGENT_HELLO, 3 DISCON, 4 NOTIFY, 5 VERDICT, 6 BODY, 7 ABORT, 8 PING, 9 PONG, 10 CONTROL |
| `xngin.flags` | flags; bits `xngin.flags.fin`, `.abort`, and per type `.has_body`, `.async`, `.full_body` (NOTIFY), `.last`, `.truncated` (BODY); the label names the bits set and any bits unknown for the type |
| `xngin.cap.body`, `.async`, `.vcache`, `.resp`, `.push` | the bits of a HELLO's `capabilities` (the entry the engine applies), named in its label too; a DISCON `code` label names the code |
| `xngin.sid`, `xngin.fid` | stream id, frame id |
| `xngin.msg` | NOTIFY message name (`http-request`, ...) |
| `xngin.kv` | one KV entry: `xngin.kv.name`, `xngin.kv.type`, and its value |
| `xngin.kv.int`, `.uint`, `.ipv4`, `.ipv6`, `.str`, `.bin` | typed values |
| `xngin.kv.item` | a STRLIST item |
| `xngin.kv.len` | byte length of STR/BIN/KVL/reserved values, item count of STRLIST |
| `xngin.kv.reserved` | value bytes of a reserved type tag (0x0D–0xFF), stepped over |
| `xngin.body` | BODY frame bytes |
| `xngin.data` | bytes not decoded as a frame or payload: bad length, desynced direction, unknown frame type, a frame cut short |
| `xngin.verdict_in` | on a NOTIFY: the packet with its VERDICT |
| `xngin.notify_in` | on a VERDICT: the packet with its NOTIFY |
| `xngin.verdict_time` | on a VERDICT: seconds since its NOTIFY |

Filter examples (a flag bit field is present whenever its frame type
is, so test its value):

```
xngin.type == 4                       # NOTIFY frames
xngin.msg == "http-request"
xngin.kv.str contains "deny"          # deny verdicts, among others
xngin.kv.name == "uri" && xngin.kv.str contains "/admin"
xngin.verdict_time > 0.005            # verdicts slower than 5 ms
xngin.flags.truncated == 1            # cut-off BODY streams
xngin.type == 2 && xngin.cap.push == 0  # agents that refuse PUSH
```

A STR, name or item value with a NUL byte shows (and filters) with the
NUL escaped as `\x00`, so it matches the same `==` filter as a string
holding the literal text `\x00`. For an exact match compare the raw
bytes with the `@` operator (Wireshark 4.2+):

```
@xngin.kv.str == 61:00:62             # "a", NUL, "b"
@xngin.kv.str == "a\\x00b"            # the literal text a\x00b
```

The Info column lists every frame in the packet, e.g.
`NOTIFY http-request sid=1 GET /page`, `VERDICT sid=1 allow FIN`,
`BODY sid=3 fid=1 159B | BODY sid=3 fid=2 0B LAST`.

## Pairing

A VERDICT is paired with the latest NOTIFY on the same sid and conn.
A new TCP conn on an earlier conn's address/port pair (an engine
reconnect) starts afresh at its ENGINE_HELLO: pairing, the max frame
size, the HELLOs seen and desync don't carry over.
Limitation: a Lua dissector can't tell TCP conns apart on Wireshark's
first pass, so every ENGINE_HELLO that starts a segment after XNAP
frames on the pair is taken as a new conn. A second ENGINE_HELLO on one
conn, which the engine never sends, therefore resets the state too and
gets no `xngin.expert.repeat_hello`.
Pairing follows the order Wireshark dissects the frames in. With
out-of-order TCP reassembly on (`tcp.reassemble_out_of_order`), a
NOTIFY held back by a lost or reordered segment can be dissected after
its VERDICT, which then stays unpaired (`xngin.expert.unpaired`).
`xngin.notify_in` and `xngin.verdict_time` show on the first pass.
`xngin.verdict_in` on the NOTIFY needs a second pass: Wireshark does
one itself; tshark needs `-2` (which does not work with `-r -`):

```sh
tshark -X lua_script:xngin.lua -2 -r capture.pcapng -Y xngin.verdict_in
```

## Max frame size

Pref `xngin.max_frame_size` (default 16384) is the largest frame-len
accepted. Like the engine, the dissector keeps one cap per conn: the
pref, lowered by the `max-frame-size` of the conn's ENGINE_HELLO and
AGENT_HELLO, from the next frame on. As in the engine, a HELLO's last
`max-frame-size` entry counts, skipping any of a reserved value type.
One under 1024 is flagged and not applied, and so is the value of a
HELLO whose payload does not wholly decode, or of a second HELLO of a
kind on the conn (the engine fails such a handshake). A frame over the
cap is flagged and the rest of that direction is shown as undecoded
`xngin.data`, since the stream can't be resynced (the engine closes
such a conn).

## Cut frames

A frame cut short by the capture's snaplen (`tcpdump -s`), or split
across segments with TCP reassembly off, shows the header fields that
were captured and a `xngin.expert.cut` note, not a malformed error.
Once a frame ran past a segment that couldn't be reassembled, the next
segment in that direction may start mid-frame, so a bad frame-len there
no longer desyncs the direction.

## Expert infos

| expert | when |
| ------ | ---- |
| `xngin.expert.bad_len` | frame-len under 6, or a varint over 10 bytes |
| `xngin.expert.too_big` | frame-len over the conn's max frame size |
| `xngin.expert.too_deep` | KVL nested more than 32 levels |
| `xngin.expert.malformed` | a value or the sid/fid runs past the frame |
| `xngin.expert.small_max_frame` | a HELLO `max-frame-size` under 1024, not applied (warning) |
| `xngin.expert.repeat_hello` | a second HELLO of a kind on a conn, not applied (warning); an ENGINE_HELLO that starts a segment opens a new conn instead (see Pairing) |
| `xngin.expert.overflow` | a varint of 2^64 or more: a value is shown with the bits above 63 dropped, as the engine reads it; a frame-len, byte-len or count is taken as too big (warning) |
| `xngin.expert.reserved_type` | a reserved value type, stepped over (note) |
| `xngin.expert.unknown_type` | an unknown frame type, payload not decoded (note) |
| `xngin.expert.cut` | a frame cut short by the capture or by TCP reassembly being off (note) |
| `xngin.expert.unpaired` | a VERDICT with no NOTIFY seen on its sid (note) |

Filter them with `_ws.expert` or by name, e.g. `xngin.expert.too_big`.

## Capturing

Agent on TCP loopback (the engine's `xngin_agent_group` has
`server 127.0.0.1:9000;`):

```sh
tcpdump -i lo -w xnap.pcap 'tcp port 9000'
```

Agent on a unix socket: put a TCP relay in front of it and point the
engine at the relay port instead of the socket, then capture as above:

```sh
socat TCP-LISTEN:9000,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/agent.sock
```

TLS to the agent (`ssl on`): the engine writes no key log. A Go or
Rust agent can write one by setting `KeyLogWriter` / `key_log` on the
TLS config it passes in. The dissector is not registered for TLS
application data yet, so capture a cleartext link.
