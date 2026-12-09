- After a failed request-body read (a malformed chunk, a body over
  `client_max_body_size`, or the 413 for a body over `xngin_body_max`),
  an `error_page` hop into a location with `xngin_body_inspect` could
  send bytes that were not the decoded request body, such as raw chunk
  framing or bytes of a following pipelined request, to the agent as
  the body and on to the upstream after the proxied request. Only the
  decoded body nginx kept is sent now; when it kept none, also when
  part of the body had gone to a temporary file, the NOTIFY carries
  `body-truncated` and no BODY frames follow
