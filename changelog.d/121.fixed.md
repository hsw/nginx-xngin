- Correction to the earlier entry on `content-encoding` in the
  `http-response` NOTIFY, which ends "Request-side filtering is
  unchanged": in a location with `xngin_body_inspect on`, the
  `http-request` NOTIFY now also always carries `content-encoding` in
  `headers` (every value, in order) when the request has one, whatever
  `xngin_header_include`/`xngin_header_exclude` say. Request BODY
  frames carry the coded body, and a filter that left the header out
  made agents scan compressed bytes as plaintext. Without body
  inspection the filters apply as before; `req-headers` in the
  `http-response` NOTIFY and `ja4h-raw` keep the plain filter. Where
  it is forced through an `xngin_header_include` list without it or
  `xngin_header_exclude content-encoding`, the client's
  Content-Encoding counts toward `max-frame-size`, which bounds the
  whole NOTIFY: under nginx's default `large_client_header_buffers 4
  8k` one line is at most 8 KiB, but it pushes the NOTIFY past the
  default 16 KiB frame when the other fields already take more than
  the rest, and the client may send several, two of which are over on
  their own. Such a NOTIFY is not sent, like any over-cap NOTIFY: a
  blocking step follows `xngin_fail` (503 under `fail close`), an
  async step is shed
- A response tap's NOTIFY is charged against the send queue by the
  buffer that holds it (allocation, metadata and frame headroom), and
  that buffer is now chosen from the NOTIFY's encoded length: a 4 KiB
  buffer at least, a 16 KiB one when the NOTIFY and headroom need more
  than 4 KiB, and an exact allocation of the two when they need more
  than 16 KiB. The size no longer follows the fast-path estimate, which
  counted response headers the filters leave out, a flat allowance per
  `xngin_var` in place of its value, after an internal redirect the
  new target in place of the original URI the NOTIFY carries, and
  fixed allowances on top, nor a larger buffer left over when the
  NOTIFY was re-encoded to fit the agent's `max-frame-size`; each
  could drop a tap with room to spare.
  `xngin_var` values are evaluated once per NOTIFY
