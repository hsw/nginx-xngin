- docs: the crs_waf example profiles now include ModSecurity's
  recommended rules for a request body that cannot be parsed whole
  (200002, 200003, 200004, 200007). With CRS alone such a body, for
  example JSON nested over 64 levels, was allowed with the rest of it
  uninspected. Add them to profiles copied from the example.
