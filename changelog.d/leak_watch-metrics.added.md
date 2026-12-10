- Rust SDK `ServerStats`: counters and gauges for the agent's
  connections, request streams and taps, next to `taps_skipped` and
  `accept_errors`: `conns_accepted`, `conns_open`, `tls_errors`,
  `protocol_errors` (conns closed on an undecodable frame),
  `notify_errors` (NOTIFYs dropped unparsed), `requests`,
  `requests_open`, `taps`, `taps_open`. Plain atomics read through
  `Server::stats()`; no new SDK dependency
- `leak_watch --metrics-listen IP:PORT`: Prometheus `/metrics` on a
  thread of its own, off by default and without auth (bind it to
  localhost). Exports the agent's counters as `leak_watch_*_total`,
  the list reloads as `leak_watch_reloads_total` and
  `leak_watch_reload_errors_total`, hits per entry of the current list
  as `leak_watch_pattern_hits_total{matched}`, the SDK's stats as
  `xngin_rs_*` (apart from the engine's `xngin_agent_*`), and on Linux
  the `process_*` series (CPU, memory, descriptors, threads); see the
  example's README, *Metrics*
