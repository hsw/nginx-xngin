- `xngin_ip_bans` and `xngin_ja4_bans off | local[:N] | shared:name:size`
  (http): where each kind of agent-pushed ban lives. `off` drops the
  kind's ban ops (counted in `control_dropped`, logged at warn);
  `local`, the default, keeps them per worker, at most `N` per kind
  (default 1024, up to 1048576), and loses them on reload and on worker
  respawn (with `master_process off` a reload that keeps the kind
  `local` keeps them); `shared` keeps them in a zone all workers check
  (min 80k). Both kinds naming one zone share its pool, as
  `xngin_ban_zone` did; different names keep them apart. A full shared
  store evicts up to four of the kind's soonest-expiring bans per new
  ban, and drops the new one if it still does not fit.
  `xngin_ban_zone name:size` stays, as `shared:name:size` for both
  kinds, and cannot be combined with the new directives; a reload from
  it to `shared:name:size` with the same name and size keeps the bans.
  A reload that moves a kind out of a shared zone frees that kind's
  bans in it
