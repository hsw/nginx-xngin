- Standalone `ssl-fingerprint`: `$http2_fingerprint` no longer goes
  missing when the client's Finished completes inside nginx's first TLS
  handshake read on TLS libraries with the extended BIO callback API,
  zero-length final h2 frames complete immediately, the h2 capture tee
  and buffers detach once parsing finishes, JA4 parsing no longer
  retains its temporary sorted lists for the connection lifetime, and
  h2 GREASE setting ids are recognised by the h2-specific `0x?a?a`
  rule while remaining filtered from the phuslu-compatible output.
