- `xngin_tls_deny`, `xngin_tls_inspect` and `xngin_h2_inspect` on a
  server that is not the default server of a TLS `listen` now draw a
  config-load warning (`nginx -t`, start, reload) when that listen's
  default server sets none of them (on a QUIC `listen`: only
  `xngin_tls_deny` and `xngin_tls_inspect`, as h3 fingerprinting does
  not depend on the default server there): the ClientHello callbacks
  run only on the default server's SSL_CTX, before SNI switching, so
  such a vhost's deny list (and `ban-ja4` for its groups) was silently
  not enforced there. A vhost's `xngin_tls_inspect` (or TLS
  `xngin_h2_inspect`) also warns when the default server sets other
  xngin TLS directives but not that flag, as capture follows the
  default server. Enforcement is unchanged; the docs now describe
  these directives as acting per listen through its default server
