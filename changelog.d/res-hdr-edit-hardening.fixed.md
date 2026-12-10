- `res-hdr-set` of `Content-Length` or `Transfer-Encoding` went to the
  client as given, from a request or response verdict, on held and
  non-held responses and on cached verdict replays: a length that did
  not match the body, or a `Transfer-Encoding: chunked` next to the
  real `Content-Length`, desynced the client's keep-alive connection.
  Both names are now ignored with a warning, as `hdr-set` already does
  on the request side
- `res-hdr-unset` of `Date` or `Link` also removed `ETag`, and of
  `Cache-Control`, `Content-Range` or `Accept-Ranges` also removed
  `Last-Modified`, so clients lost the validators they revalidate
  with. An unset now removes only the header it names
- `xngin_response on`: an answer the module sent in place of a held
  response (a response `deny`, with or without a `body`, a response
  `redirect`, the `xngin_fail close` 503) kept the upstream's headers
  other than its representation headers, for example internal `X-`
  headers. These answers now carry none of the upstream's headers, as
  with `proxy_intercept_errors`: only the `res-hdr-set` of the deny or
  redirect verdict and of the request verdict apply
- `res-hdr-set` sent header names that are not RFC 9110 tokens as
  given: whitespace, controls, separators and non-ASCII bytes reached
  the wire, and `Content-Length ` (trailing space) passed the check
  above while a lenient client could still read it as
  `Content-Length`. Such names are now ignored with a warning
