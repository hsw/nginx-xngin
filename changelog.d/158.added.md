- Streamed deny pages: a `deny` verdict with `body-stream`, on the
  request or an `http-response` stream, sends its page as BODY frames
  after the VERDICT, so a block page no longer has to fit one frame
  (SPEC §6 has the caps, the failures and the cache rules). The engine
  answers the deny status with the page and the verdict's
  `content-type` once `LAST` lands; a page that fails answers the
  status without a body under either `xngin_fail` mode, never a 503 or
  a pass. An engine without this answers the status alone. The Go and
  Rust SDKs stream a deny's `Body`/`body` this way when the verdict
  would exceed the connection's `max-frame-size`: for such a deny this
  replaces the cut to its action and status of the oversize-verdict fix
  (#152), and it is no longer counted as an oversize verdict. A deny
  that fits stays inline
