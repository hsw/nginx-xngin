- With `master_process off`, a request that was running across a reload
  and ended with body frames still queued for the agent left those
  frames pointing at freed memory: the agent could get a broken frame,
  or the process could crash
