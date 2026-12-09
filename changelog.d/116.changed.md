- `xngin_response_types` matches the media type, so a list entry with
  a parameter or trailing whitespace (`"text/html;foo=bar"`) no longer
  matches anything (it used to match that exact value); `nginx -t`
  warns about it, list the bare media type. The `xngin_response on`
  skip for SSE and gRPC recognises these types with parameters too
  (`text/event-stream; charset=utf-8`, `application/grpc ;x=y`): they
  now stream uninspected, like the bare types, instead of being held
  (and inspected) to the end
