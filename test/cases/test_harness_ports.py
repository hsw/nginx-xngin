"""The harness itself: a stack must come up on its own nginx even when
another HTTP server already holds the port it picked."""

import http.server
import threading

import stacklib


def test_free_port_never_repeats():
    seen = set()
    for _ in range(3000):
        p = stacklib.free_port()
        assert p not in seen, p
        seen.add(p)


def test_stack_start_skips_a_port_another_server_holds(stack):
    """free_port() closes its probe socket before nginx binds, so another
    server can take the port in between. That server must not pass for
    nginx: start() has to see nginx's bind failure and move on."""
    s = stack(agents_rules=[{"default": {"action": "allow"}}])

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    other = http.server.ThreadingHTTPServer(("127.0.0.1", s.listen_port), H)
    t = threading.Thread(target=other.serve_forever, daemon=True)
    t.start()
    held = s.listen_port
    try:
        s.start()
        assert s.listen_port != held
        assert s.request("/")[0] == 200
    finally:
        other.shutdown()
        other.server_close()
