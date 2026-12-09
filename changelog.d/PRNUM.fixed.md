<!-- revises existing entry: the first bullet; the second is new -->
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
  content-encoding`, a long client Content-Encoding counts toward
  `max-frame-size` and can push the NOTIFY over it; the NOTIFY is
  then not sent and the step follows `xngin_fail` like any over-cap
  NOTIFY (503 under `fail close`). `req-headers` in the
  `http-response` NOTIFY and `ja4h-raw` keep the plain filter
