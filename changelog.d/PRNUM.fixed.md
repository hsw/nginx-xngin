- Go SDK: a panic in a handler (`Handle` or `EarlyVerdict`) crashed
  the whole agent process, so every engine conn fell into the fail
  policy. It now fails only its stream: answered deny 500 whatever
  `xngin_fail` says (under blocking inspection a request that panics
  the agent no longer passes under fail open; an async inspection only
  logs the verdict, a response tap only stops its copy), then logged
  through `Server.Logger`, with its stack at most once a minute. A
  `runtime.Goexit` in a handler is answered the same way
- Go SDK: a panic inside a body decoder (`DecodeBody`, `DecodePrefix`,
  `Request.DecodedBody`, `Request.DecodedPrefix`) went up to the
  caller, and when it came from a stream handler it crashed the agent.
  It is now returned as an undecodable `DecodeError`
- Go SDK: a conn whose `Write` panicked crashed the agent, or left
  the conn's writer stuck so that no later verdict went out. The
  write now counts as failed and that conn is closed
