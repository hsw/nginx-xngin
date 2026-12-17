- An agent's `content-type` (a deny's, or a `res-hdr-set` of it) with
  a `charset` parameter no longer keeps the response out of
  `gzip_types` and the other `*_types` lists: the engine takes it as
  nginx takes an upstream's, matching on the media type and sending
  the value as given. A `text/html; charset=utf-8` deny page is now
  compressed under `gzip on`.
