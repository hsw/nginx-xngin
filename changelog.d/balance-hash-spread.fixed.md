- `balance hash` split keys unevenly (three agents got about 50/25/25 %,
  four 50/25/12.5/12.5 %) and ignored `weight=`. It now uses weighted
  rendezvous hashing: each agent gets a share of the keys in proportion
  to its weight, and a downed agent still remaps only its own keys. The
  key-to-agent mapping changes once on upgrade
