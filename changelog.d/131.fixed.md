- When an agent connection failed while two SSI includes of one page
  waited on it, and the page's client had already gone, the worker
  could read and write the freed request of the second include and
  crash. The first include's failure ends the whole page; the second
  include's stream is now removed from the connection whatever the
  order in which its stream ids reached the connection's stream table
