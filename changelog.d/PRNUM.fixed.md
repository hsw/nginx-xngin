- `xngin_internal off` skipped rewritten requests: a matched `rewrite`
  (`last`, `break` or no flag, at server or location level, even an
  identity one) marks the request internal, so it reached the
  upstream, body included, without a NOTIFY inside its own
  `xngin_enable on` location. Under `off` the main request is now
  inspected also after a rewrite; only internal redirects of any
  origin (e.g. `error_page`, a `try_files` fallback, `index`,
  `X-Accel-Redirect`, named locations) and subrequests (e.g.
  `auth_request`, `mirror`, SSI includes) are skipped
