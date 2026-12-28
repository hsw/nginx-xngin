- Go and Rust SDKs: an entry of a value type reserved for later (tags
  0x0D–0xFF) is now skipped and the rest of the payload decoded, as the
  engine does; the SDKs refused the whole payload. No engine sends such
  a type yet, but an agent has to get along with a later one that does.
  A NOTIFY with such an entry was dropped without a verdict, so the
  request ran into `xngin_timeout` and then `xngin_fail`. In an
  ENGINE_HELLO it hid the engine's `max-frame-size`: the agent assumed
  16384 and, had the engine announced less, could send a frame the
  engine closes the connection for
