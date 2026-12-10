- Loading the module crashed `nginx -t`, start and reload (the master
  too) with SIGSEGV when one `listen` had several servers and one of
  them a wildcard `server_name` (`*.example.com`, `www.example.*`),
  even with no xngin directive in the config. `xngin_h2_inspect` (h2c)
  and `xngin_tcp_inspect` set on a server reached only through a
  wildcard name now also turn the capture on for its `listen`
