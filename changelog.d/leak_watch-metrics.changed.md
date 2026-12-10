- `leak_watch`: counters are read from `--metrics-listen`'s
  `/metrics` only; the periodic stderr stats line and its
  `--stats-interval` and `--stats-json` flags are removed (unknown
  flags exit 2). A stop that gives up on a stuck event writer prints
  one line, counting the events possibly lost when there are any
