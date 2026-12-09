- `xngin_response on` with `xngin_fail open`: when a held response's
  replacement did not complete after the agent had committed to it (a
  `body-stream` verdict, then `xngin_timeout` between replacement
  frames, the agent conn lost or the replacement over
  `xngin_res_body_max`; also the upstream dying mid-hold after an early
  verdict), the original body the verdict replaced went out, without
  its `Content-Length` and `Content-Encoding` or cut short. Such a
  failure now gets the 503 as under `fail close`, logged at info
