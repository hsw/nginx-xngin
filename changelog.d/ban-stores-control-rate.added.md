<!-- revises existing entry -->
- `control_rate n|off` (`xngin_agent_group`, default `off`): the most
  CONTROL frames a conn applies per second; the rest are dropped and
  counted in `control_dropped`. A ban in a `shared` store is applied
  under that zone's mutex, which every worker's ban lookups in the zone
  share, so a flooding agent can serialise them; without a limit
  nothing changes
