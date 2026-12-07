"""`xngin_body_uninspectable deny` binds requests answered from the
verdict cache too: a body past `xngin_body_max` gets the 413 a cache
miss gets, whether its length is declared or not. A body within the
cap is still served from the cache."""

import http.client
import socket
import time

CACHED_ALLOW = {"default": {"action": "allow", "cache_ttl": 60},
                "rules": []}
LOC = ("xngin_cache_key $arg_k; xngin_body_inspect on; "
       "xngin_body_max 1k; xngin_body_uninspectable deny;")
MAIN = "xngin_cache_zone vcache:1m;"
BIG = b"B" * 4096


def _post(port, path, body, chunked=False):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    if chunked:
        # http.client sends Content-Length for a bytes body; an
        # iterable has no length, so it goes out chunked
        body = iter([body])
    try:
        c.request("POST", path, body=body, encode_chunked=chunked,
                  headers={"content-type": "text/plain"})
        r = c.getresponse()
        r.read()
        return r.status
    finally:
        c.close()


def _warm(stack):
    """Stack with one allow cached for key k=a (one agent NOTIFY)."""
    s = stack(agents_rules=[CACHED_ALLOW], loc_extra=LOC,
              main_extra=MAIN).start()
    st, _, _ = s.request("/p?k=a")
    assert st == 200
    return s


def _notifies(s):
    # a 413 can come back while a NOTIFY sent before it is on its way
    time.sleep(0.7)
    return s.agents[0].fresh_stats()["notifies"]


def test_cached_allow_refuses_declared_over_cap_body(stack):
    s = _warm(stack)
    assert _post(s.listen_port, "/p?k=a", BIG) == 413
    assert _notifies(s) == 1


def test_cached_allow_refuses_declared_over_cap_up_front(stack):
    """The 413 for a declared over-cap length comes before any body
    byte is read, as on a cache miss: the client sends headers only."""
    s = _warm(stack)
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    try:
        c.sendall(b"POST /p?k=a HTTP/1.1\r\nHost: x\r\n"
                  b"Content-Length: 4096\r\n\r\n")
        try:
            head = c.recv(64)
        except socket.timeout:
            head = b""
    finally:
        c.close()
    assert head.startswith(b"HTTP/1.1 413"), head


def test_cached_allow_refuses_chunked_over_cap_body(stack):
    s = _warm(stack)
    assert _post(s.listen_port, "/p?k=a", BIG, chunked=True) == 413
    assert _notifies(s) == 1


def test_cached_allow_serves_body_within_cap(stack):
    s = _warm(stack)
    assert _post(s.listen_port, "/p?k=a", b"small") == 200
    assert _post(s.listen_port, "/p?k=a", b"small", chunked=True) == 200
    assert _notifies(s) == 1
    # each request on its own conn: wait for the lines of all three
    # (the readiness probe's line has act=-), then count the hits
    log = s.wait_log(lambda log: log.count(" act=allow ") >= 3)
    assert log.count("cache=hit") == 2, log
