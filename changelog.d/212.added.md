- `leak_watch` and `crs_waf` Rust example agents: `--events unix:PATH`
  sends the events to the unix stream socket at PATH (absolute), where
  a log collector listens, instead of writing them to a file. An agent
  starts and scans without a receiver: it tries to connect every second
  while an event waits, sends an event whose write failed again whole,
  and keeps up to 1024 more queued, later ones are dropped and counted.
  A stop tries for up to 5 s, then exits 1 with the number of events
  lost. stderr says when the socket fails, when the reason changes and
  when events go out again. Nothing acknowledges an event: what a
  receiver that dies had taken is lost uncounted. SIGHUP leaves the
  connection alone; `leak_watch --check-config` checks the path and does
  not connect. `tcp:` and `tls:` addresses are refused, and so is a
  socket path that is empty, relative or too long (exit 2)
