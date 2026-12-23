"""Stale read handler after the verdict -> use-after-free on client close.

While waiting for a verdict the module sets r->read_event_handler =
ngx_http_test_reading (module.c:1911, :1983, :2085) and never restores
it. The upstream replaces it with its broken-connection check, except
with proxy_ignore_client_abort on (or *_store). Then a client close
during proxying runs test_reading -> finalize 499 -> terminate_request
-> upstream cleanup closes the request (count 1, pool freed) while
terminate_request is still walking the cleanup list: heap-use-after-free
in ngx_http_terminate_request (ASan + NGX_DEBUG_PALLOC); every such
request is logged 499 instead of finishing the upstream exchange. Fixed:
as stock nginx (control) - logged 200, no ASan report.
"""

import queue
import socket
import threading
import time

ALLOW = {"default": {"action": "allow"}, "rules": []}


class SlowBackend:
    """Answers 200 1.5 s after the client left."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        # per request read: an Event to set once its client has left
        self.asked = queue.Queue()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        try:
            c.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d:
                    return
                buf += d
            left = threading.Event()
            self.asked.put(left)
            if not left.wait(15):
                return
            time.sleep(1.5)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n"
                      b"Connection: close\r\n\r\nok\n")
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        # close() alone does not wake the accept() thread on Linux
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def _run(stack, xngin):
    be = SlowBackend()
    try:
        x = ("xngin_enable on; xngin_group waf; xngin_timeout 10s; "
             if xngin else "")
        blocks = (f"location /ica/ {{ {x}proxy_ignore_client_abort on; "
                  f"proxy_pass http://127.0.0.1:{be.port}; }}\n")
        s = stack(agents_rules=[ALLOW], loc_blocks=blocks).start()
        for _ in range(4):
            c = socket.create_connection(("127.0.0.1", s.listen_port))
            c.sendall(b"GET /ica/x HTTP/1.1\r\nHost: example.test\r\n\r\n")
            # verdict done, upstream still pending
            left = be.asked.get(timeout=15)
            c.close()
            left.set()
        time.sleep(2.0)
        st, _, _ = s.request("/__xngin_probe__")
        assert st == 204
        log = s.error_log()
        assert "exited on signal" not in log
        assert "AddressSanitizer" not in log
        # the lines of the four upstream requests can follow the probe
        def ended(log):
            return [l.split(" ", 1)[0] for l in log.splitlines()
                    if l.startswith(("200", "499"))]
        return ended(s.wait_log(lambda log: len(ended(log)) >= 4))
    finally:
        be.close()


def test_client_close_ignore_client_abort_control(stack):
    """stock nginx: the upstream response completes, logged 200"""
    assert _run(stack, xngin=False) == ["200"] * 4


def test_client_close_ignore_client_abort_after_verdict(stack):
    assert _run(stack, xngin=True) == ["200"] * 4
