<!-- drop the "`xngin_response_types mime ...`" entry under Added; 116.changed and 116.fixed describe the removed directive too -->
- `xngin_response_types` is removed; a config that has it fails with
  "unknown directive". Select types with a condition on the group line,
  over a `map` on the new `$xngin_response_media_type`:

      map $xngin_response_media_type $is_text {
          volatile;
          default           0;
          text/html         1;
          application/json  1;
      }
      xngin_response_group waf if=$is_text;

  Name the group also where the first `xngin_group` got the responses. A
  `*` that lifted an outer list becomes the group line without `if=` in
  that location. A response without Content-Type matched no list; in a
  `map` it gets the `default`. Configs without `xngin_response_types`
  load and work as before: `xngin_response` with one
  `xngin_response_group name;` or with none. All cases: config
  reference, *Migration from `xngin_response_types`*
