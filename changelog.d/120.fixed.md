- A worker could crash (a use-after-free) when a `mirror` or other
  background subrequest into an `xngin_enable` location got a deny or
  the `xngin_fail close` 503 after the main request had finished:
  ending that subrequest closed the HTTP/2 stream, or a
  `Connection: close` connection, and the module still posted an
  event to it
