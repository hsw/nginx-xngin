- `xngin_response_types`: a listed type whose Content-Type carried a
  parameter nginx does not cut off (anything but an upstream's
  `; charset=`, e.g. `application/json; profile=x`, or a `default_type`
  with parameters), or whitespace before the `;`
  (`text/html ;charset=utf-8`), was neither held nor tapped, so the
  client got the body uninspected. The list now matches the media type
  before the first `;`, case-insensitive: narrowed lists hold or tap
  more responses
