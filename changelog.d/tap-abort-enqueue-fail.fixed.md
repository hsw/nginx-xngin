- An async response tap whose closing frame could not be queued (out
  of memory) freed its stream slot while the stream stayed open on the
  agent, which kept it, and its tap permit, until the connection
  ended; the request-cleanup ABORT of a tapped or held response had
  the same gap. When that ABORT cannot be queued the agent connection
  is now reset, as the held-response path already did. A tap frame
  that could not be queued no longer uses up a frame id either, so
  the ABORT after a failed LAST is the stream's next one
