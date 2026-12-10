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
- `xngin_response on`: a response `deny` without a `body` sent nginx's
  error page with the upstream's headers on it other than its
  representation headers, for example internal `X-` headers. The page
  now carries none of them, as with `proxy_intercept_errors`; the
  deny's own `res-hdr-set` still applies
