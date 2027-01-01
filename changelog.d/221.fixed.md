- When `error_page` sends an upload that grew past `client_max_body_size`
  or `xngin_body_max` to another location, the end of that upload no
  longer acts on the request there. In a location that had already let the
  request pass, it could send the request to the upstream and the agent a
  second time or break the answer, and in one without `xngin_group` lines
  it could crash the worker
