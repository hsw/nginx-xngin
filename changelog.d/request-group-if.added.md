- `xngin_group` takes `if=condition` and `break`: `xngin_group name
  [mode=blocking|async] [timeout=time] [fail=open|close]
  [if=condition] [break];`. The lines whose condition holds are the
  chain of the request; `break` on one of them ends the check. A request
  no line matches is not inspected: no fail policy, body or head limit
  applies to it, while bans and response inspection do. So an async
  agent can get the requests of some clients only, bodies included; such
  a copy needs `xngin_body_uninspectable pass`, or a body over
  `xngin_body_max` is refused with 413. The verdict cache works as
  before only in a location with one line, for the requests it matches.
  Where `xngin_response` is on without an `xngin_response_group`, `if=`
  on the first `xngin_group` is an error. Configs without `if=` and
  `break` work as before. Config reference, *Request group lines*
