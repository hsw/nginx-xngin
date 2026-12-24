- `leak_watch` and `crs_waf` Rust example agents: an `--events` file
  whose name starts with `unix:`, `tcp:` or `tls:` now needs `./` in
  front. The stderr lines for a failed event write and a failed reopen
  no longer start with the agent's name (`event write failed: ...`,
  `reopen PATH: ...`), and the first ends in `(further failures are
  counted)` for both agents; it was `(further failures counted as
  write_errors)` for `leak_watch` and `(further failures are counted at
  the stop)` for `crs_waf`. Adjust alerts that match these lines
