- `xngin_body_inspect on`: an agent that stopped reading for a second
  or two could drive the worker to 100% CPU. Each request that ended
  walked the whole send queue of the agent connections, which grew with
  every request; the worker stopped answering its clients and did not
  recover while the load lasted, even once the agent read again. A
  request that ends now handles only its own queued frames
