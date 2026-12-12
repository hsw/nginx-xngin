- An IP ban an agent pushed while a request was waiting for its
  verdict could answer that request with 403 when the client
  connection became writable (for example after a large earlier
  response on the same keep-alive connection), and the verdict then
  finalized it a second time: nginx logged "header already sent" and
  closed the connection, and with an `error_page` for 403 the
  connection stayed open until the worker exited. A request that is
  waiting for its verdict now gets the verdict's answer; the ban
  applies from the next request on
