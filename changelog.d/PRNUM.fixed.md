- Go SDK: a panic in a handler (`Handle` or `EarlyVerdict`) crashed
  the whole agent process, so every engine conn fell into the fail
  policy. It now fails only its stream: answered deny 500 whatever
  `xngin_fail` says (a request that panics the agent no longer passes
  under fail open), then logged through `Server.Logger`, with its
  stack at most once a minute. A `runtime.Goexit` in a handler is
  answered the same way
- Go SDK: a panic inside a body decoder (`DecodeBody`, `DecodePrefix`,
  `Request.DecodedBody`, `Request.DecodedPrefix`) went up to the
  caller, and when it came from a stream handler it crashed the agent.
  It is now returned as an undecodable `DecodeError`
