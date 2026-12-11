- `xngin_ip_bans` and `xngin_ja4_bans off | local[:N] | shared:name:size`
  (http): where each kind of agent-pushed ban lives. `off` drops the
  kind's ban ops (counted in `control_dropped`, logged at warn);
  `local`, the default, keeps them per worker, at most `N` per kind
  (default 1024, up to 1048576), and loses them on reload and on worker
  respawn; `shared` keeps them in a zone all workers check (min 80k).
  Both kinds naming one zone share its pool, as `xngin_ban_zone` did;
  different names keep them apart. `xngin_ban_zone name:size` stays,
  as `shared:name:size` for both kinds, and cannot be combined with the
  new directives. A reload that moves a kind out of a shared zone frees
  that kind's bans in it
