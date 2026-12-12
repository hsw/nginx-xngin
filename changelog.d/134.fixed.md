- `xngin_tls_inspect` on QUIC listeners: a ClientHello packed with
  small transport parameters made the engine keep about seven times
  the extension's size per connection, and on any listener with a
  ClientHello hook (`xngin_h2_inspect` or `xngin_tls_deny` alone too).
  The parameter id list `quic-tps` grew to 3.5 bytes per input byte
  and a long one failed the request NOTIFY even when slimmed. The
  transport parameters are now captured only under
  `xngin_tls_inspect`, `quic-tp` shares the stored ClientHello instead
  of a second copy, and `quic-tps` is cut to a whole-id prefix of at
  most 512 bytes
