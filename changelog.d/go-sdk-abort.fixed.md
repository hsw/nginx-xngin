- Go SDK: an engine ABORT did not reach the `Handle` of a complete
  request, running or still waiting for a CPU, so an overloaded agent
  spent its CPU on verdicts nobody waited for. ABORT now cancels the
  `ctx` of a running `Handle` and drops what it returns (an error is not
  logged either, nor is `ctx.Err()` returned because the conn ended); a
  `Handle` not started when the ABORT is read is skipped. The engine
  sends ABORT when `xngin_timeout` (default 50 ms) runs out, under
  `xngin_mode async` too if the request is still open: a handler slower
  than that now sees its `ctx` cancelled, and work that must finish
  anyway, such as an audit write, needs `context.WithoutCancel(ctx)`
