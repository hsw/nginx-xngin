- `res-hdr-set` of `Content-Length` or `Transfer-Encoding` went to the
  client as given, from a request or response verdict, on held and
  non-held responses and on cached verdict replays: a length that did
  not match the body, or a `Transfer-Encoding: chunked` next to the
  real `Content-Length`, desynced the client's keep-alive connection.
  Both names are now ignored with a warning, as `hdr-set` already does
  on the request side
