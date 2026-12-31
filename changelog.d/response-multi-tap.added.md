<!-- revises existing entry: response-group-lines.added.md -->
- `xngin_response_group` takes parameters and is repeatable:
  `xngin_response_group name [mode=blocking|async] [timeout=time]
  [fail=open|close] [if=condition] [break];`. The first line whose
  condition holds takes a response, with that line's mode, timeout and
  fail policy; one no line takes passes uninspected. After an `async`
  line the check goes on, and each further group with a matching `async`
  line gets a copy of its own. The copies are independent: a slow or
  absent agent affects only its own. Each costs worker CPU time, memory
  and traffic. `break` ends the check where the line's condition holds.
  A line without `break` may have a line of another group below it only
  when both are `async`. `xngin_response_group` and
  `xngin_response` are also allowed in `http`. `nginx -t` now also gives
  the "has no effect in this location" warning for a location that
  writes only `xngin_response_group b;` under an inherited
  `xngin_response on` without `xngin_enable on` or `xngin_group`. Config
  reference, *Response group lines*
<!-- revises existing entry -->
- `$xngin_tap`: the outcome of the request's response tap (`done`,
  `trunc_cap|file|queue|timeout`, `dropped`, `aborted`), for access
  logs. Where the `async` lines of a location name several groups it is
  a list with the outcome of each copy, `leak:done, audit:trunc_cap`
