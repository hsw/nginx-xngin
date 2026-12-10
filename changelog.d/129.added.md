<!-- revises existing entry -->
- `leak_watch` Rust example agent: scans the response bodies of
  `xngin_response async` taps and of held responses (`xngin_response
  on`) for data leaks. Searches each decoded body, across BODY-frame
  boundaries, for phrases (`--pm-file`, Aho-Corasick) or regexes
  (`--re-file`, one `RegexSet`) and writes one JSON line per hit, with
  the client IP and the request's `X-Request-ID`. By default every
  verdict is `allow` and a hit ends the stream (a tap's copy stops);
  `--action deny` denies a held response that hits, with reason `leak`.
  A tap is never denied. Requests are allowed at their NOTIFY,
  unscanned. Shows `BodySink`, `StreamDecoder`, `Flow::Stop` and
  `Flow::Verdict`; docs/examples.md §11
- `leak_watch` hold and deny: `--deny-status` (400 to 599, default 403)
  sets the deny status. Held responses get the same decoding and
  limits as taps, except that under `--action deny` a body without
  `Content-Encoding` is scanned as it is, never sniffed, so the default
  `--action log` is a shadow of `deny` except for bodies that start
  with the gzip or zstd magic. `--max-streams` sets the advertised
  `max-streams`, which bounds the held responses open per conn (and
  the `--tap-max` default); a held response that finds every conn full
  gets `xngin_fail`, a tap is skipped. Events gain `mode`
  (`tap`/`hold`) and `action` (`log`/`deny`); stats gain `held` and
  `held_hits`, and the other counters cover held responses too
  (`aborted` includes a held body that grows past
  `xngin_res_body_max`)
