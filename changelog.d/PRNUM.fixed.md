<!-- revises existing entry -->
- When nginx failed a request-body read part-way (a malformed chunk
  400, a chunk over `client_max_body_size` 413) and
  `error_page` sent the request to a location with
  `xngin_body_inspect on`, the agent there got the saved prefix as a
  complete body. It is now flagged: `body-truncated` in the NOTIFY and
  `TRUNCATED` on the last BODY frame. Such a hop could also send bytes
  that were not the decoded body (raw chunk framing, undecoded data, a
  following pipelined request) to the agent as the body, and to the
  upstream as the request body or after a `Content-Length: 0` request,
  where a keepalive backend could parse them as a second, uninspected
  request: after a failed read (also the 413 for a body over
  `xngin_body_max`) that left no decoded body in memory, and after an
  unbuffered upstream (`proxy_request_buffering off`) had sent the
  body and failed, e.g. into `error_page 502`. After a failed read
  that followed a spill to a temporary file, the agent could get a
  piece from the middle of the body as if it were its start. In all
  these cases the NOTIFY now carries `body-truncated` with no
  `HAS_BODY`, and no BODY frames follow; on freenginx, which keeps no
  body after a failed read, that is every such hop
