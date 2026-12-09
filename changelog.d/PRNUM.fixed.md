<!-- revises existing entry -->
- When nginx failed a request-body read part-way (a malformed chunk
  400, a chunk over `client_max_body_size` 413) and
  `error_page` sent the request to a location with
  `xngin_body_inspect on`, the agent there got the saved prefix as a
  complete body. It is now flagged: `body-truncated` in the NOTIFY and
  `TRUNCATED` on the last BODY frame. When nginx kept none of the body
  in memory (always on freenginx), the NOTIFY has no `HAS_BODY` and no
  BODY frames follow
- An `error_page` hop with `xngin_body_inspect on` could send bytes
  that were not the decoded body (raw chunk framing, undecoded data, a
  pipelined request) to the agent as the body, and to the upstream as
  the body or after the request, where a keepalive backend could parse
  them as a second, uninspected request: after a failed read (also the
  413 for a body over `xngin_body_max`) and after an unbuffered
  upstream (`proxy_request_buffering off`) had sent the body and
  failed, e.g. into `error_page 502`. After a failed read that
  followed a spill to a temporary file, or an unbuffered read that
  failed mid-upload, the agent got a piece from the middle of the body
  as if it were its start. Such a hop now gets `body-truncated` with
  no BODY frames
- With `xngin_body_max 0`, a body nginx had read in full before the
  NOTIFY (a chunked body under `xngin_body_uninspectable pass` in a
  location with several `xngin_group` steps, or the body an
  `error_page` hop inherits) was announced to the agent and never
  ended, so the step waited out `xngin_timeout`. The body now ends
  with one empty BODY frame flagged `LAST|TRUNCATED`
- An empty chunked request body that nginx had read in full before
  the NOTIFY (a location with several `xngin_group` steps, or an
  `error_page` hop) was announced as `body-truncated` with no BODY
  frames, so an agent following the spec could deny a complete
  request. It now gets `HAS_BODY` and one empty BODY frame flagged
  `LAST`
- When a request body sent from its temporary file came back from a
  short read, the agent got part of the body and never its end, and
  the step waited out `xngin_timeout`. The engine now reads on until
  the body is in; when the file ends early or the read fails, it
  aborts the stream and `xngin_fail` applies at once
