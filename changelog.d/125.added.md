- `leak_watch`: SIGHUP reloads the list from its file as well as
  reopening `--events`. A changed file is compiled off the scan path
  and swapped in; taps already open finish on the list they started
  with. A list that cannot be read or compiled keeps the old one
  running and says so on stderr; an unchanged file is a no-op. Every
  SIGHUP reloads, a logrotate one too: an edit of the list file goes in
  at the next rotation, so replace the list by rename and keep drafts
  at another path. New stats counters `reloads` and `reload_errors`.
  `--check-config` takes the flags of a start, loads the list and
  checks the `--events` path with a start's exit statuses, prints one
  summary line and exits, creating nothing and leaving the listen
  address alone
