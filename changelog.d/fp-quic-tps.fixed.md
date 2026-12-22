- Standalone `ssl-fingerprint`: with HTTP/3 and `ssl_early_data on`,
  when a 0-RTT request was the first on its QUIC connection to read
  `$xngin_quic_tps` or `$xngin_quic_gir`, later requests on that
  connection read `$xngin_quic_tps` from freed memory and could get
  unrelated bytes (up to 512) instead of the parameter list. The list
  is now kept for the whole connection
