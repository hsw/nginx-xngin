- The h2 fingerprint tee left a zero-length frame that ended a read
  unparsed until more bytes came in, so a connection whose bytes so far
  ended in an empty HEADERS frame had no `$xngin_h2fp` yet; such a
  frame now counts at once, as on h3. A QPACK field section whose Base
  offset saturates at the lowest 64-bit value no longer formats it
  through a signed negation that overflows (the h3 fingerprint text is
  unchanged)
