- Standalone `ssl-fingerprint` HTTP module: added xngin-format
  JA4one, JA4L, JA4T, JA4H/raw-JA4H, canonical HTTP/2 and HTTP/3
  fingerprints, QUIC transport-parameter and Google-initial-RTT
  variables (including the OpenSSL-compat QUIC fallback),
  capture-skip reporting, and independent
  `xngin_tls_inspect`/`xngin_h2_inspect`/`xngin_tcp_inspect` controls.
  The legacy `$http_ssl_ja4`, `$http_ssl_greased`, and
  `$http2_fingerprint` aliases remain available through the `ja4`
  location directive.
