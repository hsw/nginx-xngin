- `xngin_response on` with a response group that mixes agents with and
  without `CAP_RESP` passed a response uninspected (and into
  `proxy_cache`) when the agent that negotiated `CAP_RESP` was
  saturated or its connections were down, depending on which agent the
  group listed first. The hold now runs `xngin_fail` then, in any
  order. A connection that has not completed a handshake since the
  worker started counts as down too, also in a group whose agents all
  lack `CAP_RESP` (a backup agent that is never up, a slower agent
  right after a reload); once every connection completed one without
  `CAP_RESP`, responses pass through as before
