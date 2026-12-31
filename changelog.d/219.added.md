- `xngin_response_group` takes parameters and is repeatable:
  `xngin_response_group name [mode=blocking|async] [timeout=time]
  [fail=open|close] [if=condition] [break];`. A response goes to the
  first line whose condition holds, with that line's mode, timeout and
  fail policy; one no line takes passes uninspected. A line that a line
  of another group follows needs `break`. `xngin_response_group` and
  `xngin_response` are also allowed in `http`. `nginx -t` now also gives
  the "has no effect in this location" warning for a location that
  writes only `xngin_response_group b;` under an inherited
  `xngin_response on` without `xngin_enable on` or `xngin_group`. Config
  reference, *Response group lines*
- `$xngin_response_media_type`: the media type of the response's
  Content-Type, in lower case and without parameters, for conditions. It
  is not cached, unlike `$sent_http_content_type`
