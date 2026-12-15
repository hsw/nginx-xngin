- A streamed request body BODY frame that could not be queued while
  the agent connection stayed up (out of memory) was skipped, and the
  next chunk went out on the same stream in its place: the agent judged
  a body with a hole in it, got its LAST and its verdict was applied.
  The stream is now ended with an ABORT at once (the connection is
  reset when the ABORT cannot be queued either), and the request is
  resolved by `xngin_fail` once its body is read, as when the agent
  connection is lost mid-upload (a step timeout during the rest of the
  upload does not retry the step). A failed frame also no longer uses
  up a frame id, so the agent sees consecutive ids
