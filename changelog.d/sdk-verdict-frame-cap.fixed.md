- The Go and Rust agent SDKs sent a verdict whose frame exceeded the
  negotiated `max-frame-size` (for example a deny with a large `body`
  or an allow with a large `req-body`); the engine then closed the
  agent connection, replaying its in-flight streams once on another
  connection or leaving them to `xngin_fail`. Such a verdict is now
  sent reduced and still fails closed: a deny keeps its action and
  status, a redirect also its location, an allow loses only `reason`
  and `score`, anything else (a redirect without a usable location
  included, or an allow still too big) becomes a deny 500 "agent
  error", none with `cache-ttl`. The SDKs count these
  (`Server.OversizeVerdicts()`, `ServerStats::oversize_verdicts()`)
  and log at most one a minute. Go `PushControl` no longer sends a
  CONTROL frame to a connection it does not fit; it returns an error
  instead (also when other connections got the op). It also skips a
  connection still in its handshake, which could get a CONTROL ahead
  of the AGENT_HELLO (ignored by the engine) or one sized against the
  default cap before the hello lowered it.
