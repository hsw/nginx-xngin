- `ngx_http_xngin_module` and standalone `ssl-fingerprint`: a module
  built `--with-compat` but without `--with-http_v3_module` can be
  loaded by an nginx that has HTTP/3, and did not recognise QUIC
  connections there. For HTTP/3 requests JA4 and JA4one started with
  `t` instead of `q`, and later requests on a connection could read
  them (and, after a 0-RTT request, the standalone module's
  `$xngin_quic_tps`) from freed memory: wrong bytes or a worker crash.
  The HTTP/3 fingerprint was missing, and so were the transport
  parameters in `ngx_http_xngin_module`. Such a module now handles
  HTTP/3 like one built with it, with one exception: with freenginx,
  or nginx before 1.29.0, when HTTP/3 runs on nginx's OpenSSL
  compatibility layer, the transport parameters are missing, and the
  list of skipped fingerprints names neither them nor the lost JA4.
  Building the module `--with-http_v3_module` is still recommended
