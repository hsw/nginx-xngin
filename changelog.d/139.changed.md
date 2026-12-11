- `ban-ip` bans the address, not its spelling: `ip` must be a bare
  IPv4 or IPv6 address, and an IPv4-mapped address (`::ffff:1.2.3.4`)
  bans the IPv4 client, also on a dual-stack listener. An `ip` with a
  port, brackets, a prefix length, a zone id or a host name is dropped
  as not an address (counted in `control_dropped`, logged at info)
  instead of being stored as text that never matched. The "ban added"
  log line shows the address in canonical form. An `ip` sent as an
  IPV4 or IPV6 value bans that address (its bytes were read as text);
  one of another type is not an address. An absent or empty `ip` or
  `ja4` is now counted and logged at info too
- A ban with `ttl 0` stores nothing: a new ban is no longer added
  already expired (and logged as added), and an existing ban keeps its
  expiry. A ban whose `ttl` is not a UINT32 or UINT64 (a signed
  integer, as the SDKs' plain integers encode, included) is dropped,
  counted in `control_dropped` and logged at info, where it was read
  as ttl 0
- ENGINE_HELLO leaves out the PUSH capability when both ban kinds are
  `off` and there is no `xngin_cache_zone`. With `xngin_ja4_bans off`
  a TLS handshake no longer computes JA4 for the ban check; JA4 stays
  lazy unless `xngin_tls_deny` needs it
