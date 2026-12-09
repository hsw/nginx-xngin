- `xngin_response_types`: a listed type whose Content-Type carried a
  parameter nginx does not cut off (anything but an upstream's
  `; charset=`, e.g. `application/json; profile=x`, or a `default_type`
  with parameters), or whitespace before the `;`
  (`text/html ;charset=utf-8`), was neither held nor tapped, so the
  client got the body uninspected. The list now matches the media type
  before the first `;`, case-insensitive: narrowed lists hold or tap
  more responses. A list entry containing `;`, a space or a tab no
  longer matches anything (it used to match that exact value);
  `nginx -t` warns about it, list the bare media type. The
  `xngin_response on` skip for SSE and gRPC recognises these types with
  parameters too (`text/event-stream; charset=utf-8`,
  `application/grpc ;x=y`): they now stream uninspected, like the bare
  types, instead of being held (and inspected) to the end
