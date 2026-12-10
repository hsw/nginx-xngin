- `docs/metrics.md`: the status endpoint, its metrics and Angie's API
  tree, moved out of `docs/config-reference.md`. The moved text also
  corrects several descriptions (`shed`, `held`, `held_timeout`,
  `tap_trunc_file`, `tap_trunc_queue`, the stats zone size, duplicate
  agent addresses, bodyless taps) and warns that a `master_process off`
  reload must not resize, rename or drop `xngin_cache_zone`
