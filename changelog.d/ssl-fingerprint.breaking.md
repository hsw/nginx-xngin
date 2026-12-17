- Standalone `ssl-fingerprint` HTTP/2 fingerprints now use xngin's
  canonical rendering instead of phuslu's filtered dialect: GREASE
  settings render as the bare `GREASE` token, PRIORITY frames are
  included, WINDOW_UPDATE capture follows xngin semantics, and the
  pseudo-header order reflects the first HEADERS block. Common curl
  output is unchanged, but edge-case fingerprints can differ from
  previous standalone/phuslu-compatible output.
