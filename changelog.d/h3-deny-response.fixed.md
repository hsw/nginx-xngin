- HTTP/3: an agent's deny, or a fail-close 503 after a timeout or a lost
  agent connection, now reaches the client. When nginx had already read
  the request to its end (every request without a body, and one whose
  body the agent inspects), the module took that for a client that had
  left: the stream was reset with no response, and the access log said
  499. The request was never passed upstream. A client that cancels the
  request or closes the connection is still not answered
