- Go SDK: a panic in a handler (`Handle` or `EarlyVerdict`) crashed
  the whole agent process, so every engine conn fell into the fail
  policy. It now fails only its stream, answered deny 500, and is
  logged with its stack
- Go SDK: a decoder panic in `DecodeBody` or `DecodePrefix` is
  returned as an undecodable `DecodeError`
