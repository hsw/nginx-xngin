- With `master_process off`, a request on a connection opened before a
  reload no longer crashes the process when the reload resized the
  `xngin_ban_zone` zone or moved ip bans out of a `shared` zone: the ip
  ban check now uses the current config's store, where pushed bans go
