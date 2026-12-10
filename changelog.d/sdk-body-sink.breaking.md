<!-- revises existing entry -->
- KVL values nest at most 32 levels deep (SPEC §3.2); a deeper frame
  is malformed. The Rust and Go SDK decoders return a protocol error
  for it instead of recursing once per level (a deep enough NOTIFY
  overflowed the Rust decoder's stack); the Rust SDK's `NotifyView`
  refuses it too, so such a stream never reaches `body_sink`. The
  engine closes an agent conn whose AGENT_HELLO, VERDICT or CONTROL
  nests deeper, as for a bad frame header; it never recursed into KVLs
