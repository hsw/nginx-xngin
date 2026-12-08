"""The harness itself: a stack must come up on its own nginx even when
another HTTP server already holds the port it picked."""

import http.server
import threading
import time

import pytest

import stacklib


# the bind(0) path a serial run takes; under xdist the worker's slice
# cannot repeat a port (test/harness/test_free_port.py), and 3000 ports
# would be more than half of a worker's slice
@pytest.mark.serial
def test_free_port_never_repeats():
    seen = set()
    for _ in range(3000):
        p = stacklib.free_port()
        assert p not in seen, p
        seen.add(p)
        # no 3000 held sockets: a released port is one bind(0) may
        # return again, which free_port() must pass over
        stacklib.release_ports()


@pytest.mark.parametrize("answer", ["at once", "stalled"])
def test_stack_start_skips_a_port_another_server_holds(stack, answer):
    """free_port() holds the port until the test ends, but a socket
    with SO_REUSEADDR can still bind and listen on it (as nginx does),
    so a server outside the harness can take it before nginx. That
    server must not pass for nginx, even one that answers like it, nor
    hold start() up with an answer it stalls: start() has to see
    nginx's bind failure and move on, without probing the port before
    its launcher daemonised"""
    s = stack(agents_rules=[{"default": {"action": "allow"}}])
    hits = []

    # it even answers the readiness probe as a harness nginx would
    class H(http.server.BaseHTTPRequestHandler):
        def version_string(self):
            return "nginx"

        def do_GET(self):
            hits.append(self.path)
            if answer == "stalled":
                time.sleep(20)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    other = http.server.ThreadingHTTPServer(("127.0.0.1", s.listen_port), H)
    t = threading.Thread(target=other.serve_forever, daemon=True)
    t.start()
    held = s.listen_port
    try:
        t0 = time.monotonic()
        s.start()
        took = time.monotonic() - t0
        assert s.listen_port != held
        assert "could not bind" in s.error_log()
        assert s.request("/")[0] == 200
        # the launcher on the held port never daemonised: never probed
        assert hits == [], hits
        # nginx retries a busy bind for ~2.5 s, then its launcher exits
        # non-zero: start() must move on then, not wait out its 10 s of
        # probes
        assert took < 9.0, f"start() took {took:.1f}s"
    finally:
        other.shutdown()
        other.server_close()
