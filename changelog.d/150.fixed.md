- `xngin_body_inspect on`: when the agent conn was lost while the
  client was still uploading the body and `xngin_timeout` ran out
  before the upload ended, the request was retried on another conn
  with the body cut short (`body-truncated`), and a deny without a
  page, a redirect or a malformed verdict of that retry crashed the
  worker under `xngin_fail open` (the request ran its phases again
  until the stack overflowed). A request stream lost while its body
  still streams to the agent, also by the agent's `ABORT`, is no
  longer retried: the `xngin_fail` policy applies once the upload is
  in, as it already did when the upload ended first. The retry's
  verdict no longer decides the request, and under
  `xngin_upload_drain off` its deny no longer answers before the
  upload ends
