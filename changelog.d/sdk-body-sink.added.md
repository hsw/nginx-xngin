<!-- revises existing entry -->
- Rust SDK body sinks: `AgentHandler::body_sink` is offered every
  NOTIFY with a body (a blocking request, an async request step, a
  held response under `xngin_response on`, a response tap) and returns
  a `BodySink` that gets the stream's BODY frames as they arrive
  (`chunk`, `finish` at `LAST` with the truncated flag, which
  `LAST|TRUNCATED` or the NOTIFY's `body-truncated` sets, a plain drop
  on `ABORT`) instead of a buffered `Request`. A returned sink replaces
  `handle` and `early_verdict` for its stream: check `view.msg()` and
  `view.is_async()` and return `None` for the streams it is not meant
  for. A sink can answer before the body ends: `Flow::Stop` is a plain
  `allow`, `Flow::Verdict` sends a verdict (test a `Flow` with
  `matches!`), and `finish` returns `Option<Verdict>` (`None` is a
  plain `allow`). A blocking request or held response applies the
  verdict, an async step logs it, and on a tap any verdict only stops
  the copy. A panic in sink code ends only its own stream: a blocking
  stream ends with ABORT (the engine retries it once when it holds the
  whole body, then `xngin_fail` decides), as it does for a
  `body_stream` verdict, which a sink cannot serve; an async step gets
  an `allow` with reason `sink-failed` (its `body_stream` verdicts go
  out without the flag); a tap still being copied gets a plain
  `allow`, which stops the copy. Sinks take no `max_streams` slot.
  `NotifyView` reads the NOTIFY in place, without owned fields. It
  keeps STR values and KV names as bytes: `get_str` is strict (`None`
  for a value that is not UTF-8), `header` and `get_bytes` read any
  value, and a NOTIFY whose KV names are not UTF-8 is still offered to
  `body_sink`. Sinks run inline on the conn's read loop, so they must
  stay cheap. The `sink_gate` example agent denies on a marker before
  the body ends (docs/examples.md §13). The Go SDK keeps its buffered
  API.
