- `leak_watch`: counters are read from `--metrics-listen`'s
  `/metrics` only; the periodic stderr stats line and its
  `--stats-interval` and `--stats-json` flags are removed (unknown
  flags exit 2). The list reload counters `reloads` and
  `reload_errors` are `leak_watch_reloads_total` and
  `leak_watch_reload_errors_total`, and `pattern_hits` is
  `leak_watch_pattern_hits_total`. A stop that gives up on a stuck
  event writer prints one line, counting the events possibly lost when
  there are any
