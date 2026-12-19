- `xngin_response on` with a response group that mixes agents with and
  without `CAP_RESP` passed a response uninspected (and into
  `proxy_cache`) when the agent that negotiated `CAP_RESP` had its
  connections down, or was saturated while an agent without it was
  listed first. The hold now runs `xngin_fail` then. A connection that
  has not completed a handshake since the worker started counts as
  down too, also in a group whose agents all lack `CAP_RESP` (a backup
  agent that is never up, a slower agent right after a reload); while
  every connection completed its last handshake without `CAP_RESP` and
  one of them is up, responses pass through as before
