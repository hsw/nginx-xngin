- When a request ended with body frames still queued for the agent and
  there was no memory to copy them, the agent got a frame cut short and
  read the next frames as its body, or, on a connection without TLS,
  the worker could loop at 100% CPU. The agent connection is now closed
  and set up again; its other requests are retried or follow
  `xngin_fail`, as on any lost connection
