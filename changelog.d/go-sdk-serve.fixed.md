- Go SDK: an agent on a `unix:` path starts again after it was killed.
  `ListenAndServe` removes the socket file left there if a connect to
  it is refused, as the Rust SDK does; a live socket, a symlink or
  anything else at the path is left alone and named in the error
- Go SDK: `ListenAndServe` takes `tcp:port` as documented (it failed
  with "missing port in address") and closes its listener when `Serve`
  fails, so a retry in the same process can bind again
- Go SDK: `Serve` returns the error of a listener past its deadline
  instead of retrying it forever
