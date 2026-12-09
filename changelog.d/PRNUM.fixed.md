- `xngin_response on` with `xngin_fail open`: when a held response's
  streamed replacement did not complete after the agent had committed
  to it (a `body-stream` verdict, then `xngin_timeout` between
  replacement frames, the agent conn lost, the replacement over
  `xngin_res_body_max`, or the upstream dying mid-hold after an early
  `body-stream` verdict), the original body the verdict replaced went
  out, without its `Content-Length` and `Content-Encoding` or cut
  short. Such a failure now gets the 503 as under `fail close`;
  `$xngin_error` stays `timeout`, `down` or `repl`, and an info-level
  error-log line notes `fail open overridden`.
- A second response VERDICT on a stream whose `body-stream`
  replacement was still due released the held original under either
  `xngin_fail` mode. It is now a protocol error (`$xngin_error`
  `proto`) and gets the 503.
