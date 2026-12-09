<!-- revises existing entry -->
<!-- the first bullet revises the existing entry; the others are new -->
- The `http-response` NOTIFY always carries `content-encoding` in
  `headers` (every value, in order), whatever
  `xngin_header_include`/`xngin_header_exclude` say, when the response
  has one as the xngin filter captures it (one added later by
  `add_header` is not seen). A filter that left
  it out made agents treat the compressed wire bytes as plaintext, so
  body inspection silently missed what the client would decode
- In a location with `xngin_body_inspect on`, the `http-request`
  NOTIFY always carries `content-encoding` in `headers` (every value,
  in order) when the request has one, whatever
  `xngin_header_include`/`xngin_header_exclude` say, as the
  `http-response` NOTIFY does: request BODY frames carry the
  coded body, and a filter that left the header out made agents scan
  compressed bytes as plaintext. Without body inspection the filters
  apply as before. Where it is forced through an
  `xngin_header_include` list without it or `xngin_header_exclude
  content-encoding`, the client's Content-Encoding counts toward
  `max-frame-size`. Under nginx's default `large_client_header_buffers
  4 8k` it is at most 8 KiB and cannot push the NOTIFY past the
  default 16 KiB frame alone; with raised header buffers (or many
  other headers) the NOTIFY can go over the cap and is then not sent,
  like any over-cap NOTIFY: a blocking step follows `xngin_fail` (503
  under `fail close`), an async step is shed. `req-headers` in the
  `http-response` NOTIFY and `ja4h-raw` keep the plain filter
- A response tap's NOTIFY no longer takes more of the send queue than
  it carries: response headers the filters leave out, the flat
  per-`xngin_var` allowance and, after an internal redirect, the new
  target's length were counted in its size, so such a tap could be
  dropped with room to spare. `xngin_var` values are evaluated once
  per NOTIFY
