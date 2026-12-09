- `xngin_response on` with `xngin_fail open`: when a held response's
  streamed replacement did not complete after the agent had committed
  to it (a `body-stream` verdict, then `xngin_timeout` between
  replacement frames, the agent conn lost, the replacement over
  `xngin_res_body_max`, or the upstream dying mid-hold after an early
  `body-stream` verdict while the held body was still at or below
  `xngin_res_body_max`), the original body the verdict replaced went
  out, without its `Content-Length` and `Content-Encoding` or cut
  short. Such a failure now gets the 503 as under `fail close`;
  `$xngin_error` stays `timeout`, `down` or `repl`, and an info-level
  error-log line notes `fail open overridden`.
- A second response VERDICT on a stream whose `body-stream`
  replacement was still due released the held original under either
  `xngin_fail` mode. It is now a protocol error (`$xngin_error`
  `proto`) and gets the 503.
- `xngin_response on` with `xngin_fail open`: a response verdict the
  engine rejects (a missing or unknown `action`, or `redirect` without
  `location`) that carried `res-body` or `body-stream` released the
  original without its representation headers (`Content-Type`,
  `Content-Encoding`, `ETag`, `Last-Modified`, `Cache-Control` and
  the like). The original now goes out with them.
- When the engine drops a stream whose streamed replacement is due
  (the replacement over its cap, or a second response VERDICT), it now
  sends `ABORT` for the stream, best effort as on the timeout path; the
  agent used to get no word and kept streaming BODY frames the engine
  discarded.
- `xngin_response on` with `aio threads`: when the module answered a
  held local response (a static file) with a body of its own (a deny
  page, a `res-body` or streamed replacement, the fail-close 503) while
  the copy filter's thread read of the file was in flight, the request
  was terminated: an answer still queued for a slow or rate-limited
  client was cut off and the keep-alive connection closed. The answer
  now drains once the read completes, and the keep-alive survives.
- Response verdicts: a field of the wrong wire type decided the held
  response. A STRLIST `body-stream` opted in by its item count (the
  engine then waited for a replacement that never came, until
  `xngin_timeout` handed the response to the fail policy), and
  `action`, `location` and `res-body` of a non-string type (IPV4, KVL,
  UINT) were read as their raw bytes or as an empty body; a
  non-integer `status` or `score` overwrote an earlier one with 0 (a
  deny's status then fell back to 403, the request verdict's score was
  lost from the log). Such entries are now skipped, as a wrong-typed
  `res-hdr-set` already was, and an earlier entry of the same name
  stands; `body-stream` counts only as TRUE or a nonzero UINT.
- Response verdicts: a `redirect` whose `location` held CR, LF or NUL
  sent it as the `Location` header, splitting the response. Such a
  location is now skipped like a missing one (the redirect is
  rejected and `xngin_fail` answers), as on the request stream.
