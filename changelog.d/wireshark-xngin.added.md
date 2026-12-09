<!-- rename to <pr>.added.md when the PR is opened -->
- Wireshark/tshark Lua dissector for XNAP, `tools/wireshark/xngin.lua`
  (filter name `xngin`, Wireshark 4.2+): frame headers and flags, every
  typed KV value with nested KVLs and STRLISTs, NOTIFY message names,
  BODY bytes, NOTIFY↔VERDICT pairing with the verdict latency, and
  expert infos for bad or oversized frame lengths, over-deep KVLs,
  truncated values and frames cut short by the capture. Found by
  Decode As, the `xngin.tcp_ports` pref or a heuristic on the HELLO;
  see `tools/wireshark/README.md`
