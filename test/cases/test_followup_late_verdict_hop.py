"""H-4 / RP-2 residual: a late verdict after an nginx-raised 400/413
and an error_page hop.

nginx fails the body read (malformed chunk -> 400, chunk over
client_max_body_size -> 413) while the request's agent stream is still
waiting for a verdict. error_page keeps the request alive through an
internal redirect, so no cleanup runs: the ctx stays SENT and stays in
the agent conn's stream table. When the verdict arrives the handler
re-reads the loc conf from r, which is now the hop target's (no xngin
steps), and dereferences NULL -> worker SIGSEGV.
"""

import re
import socket
import threading
import time

AGENT_DELAY_MS = 400      # verdict arrives after nginx's 400/413 ...
HOP_DELAY_S = 2.0         # ... and while the error_page target waits


class SlowBackend:
    """Reads a request head, waits HOP_DELAY_S, answers 200."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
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
            time.sleep(HOP_DELAY_S)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n"
                      b"Connection: close\r\n\r\nfallback\n")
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


RULES = {"default": {"action": "allow"},
         "rules": [{"match": {"uri_contains": "/u/"},
                    "verdict": {"action": "allow"},
                    "behavior": {"early": True,
                                 "delay_ms": AGENT_DELAY_MS}}]}

BAD_CHUNK = (b"POST /u/x HTTP/1.1\r\nHost: example.test\r\n"
             b"Transfer-Encoding: chunked\r\n\r\n"
             b"10\r\nAAAAAAAAAAAAAAAA\r\nzz\r\nbad\r\n")
BIG_CHUNK = (b"POST /u/x HTTP/1.1\r\nHost: example.test\r\n"
             b"Transfer-Encoding: chunked\r\n\r\n"
             b"20\r\n" + b"B" * 32 + b"\r\n")


def _send(port, data, out, key):
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    s.sendall(data)
    got = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            got += d
    except (socket.timeout, ConnectionResetError):
        pass
    s.close()
    out[key] = got


def _run(stack, hop):
    be = SlowBackend()
    try:
        loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
               f"xngin_timeout 10s; xngin_fail close; "
               f"xngin_body_inspect on; client_max_body_size 16; "
               f"error_page 400 413 {hop}; proxy_pass http://backend; }}\n"
               f"location @fb {{ proxy_pass http://127.0.0.1:{be.port}; }}\n"
               f"location = /fallback {{ internal; "
               f"proxy_pass http://127.0.0.1:{be.port}; }}\n")
        s = stack(agents_rules=[RULES], loc_blocks=loc).start()
        out = {}
        ts = [threading.Thread(target=_send,
                               args=(s.listen_port, d, out, k))
              for k, d in (("400", BAD_CHUNK), ("413", BIG_CHUNK))]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=20)
        time.sleep(0.3)
        dead = [ln for ln in s.error_log().splitlines()
                if re.search(r"worker process \d+ exited (on signal|with "
                             r"code [1-9])", ln)]
        assert not dead, f"worker died on the late verdict: {dead[0]}"
        for k in ("400", "413"):
            got = out.get(k, b"")
            assert got.endswith(b"fallback\n"), (
                f"{k} case: no error_page response, got {got[:40]!r}")
    finally:
        be.close()


def test_late_verdict_after_body_error_named_hop(stack):
    """H-4 / RP-2. After the fix the late verdict is dropped for the
    hopped request: no worker crash, and both clients get the @fb
    response."""
    _run(stack, "= @fb")


def test_late_verdict_after_body_error_uri_hop(stack):
    """H-4 / RP-2, URI error_page target. After the fix: no worker
    crash, both clients get the /fallback body (status stays 400/413)."""
    _run(stack, "/fallback")


# The error_page target is itself inspected and shares the dispatching
# location's steps (same location, or a server-level xngin_group that
# every location inherits).  The original stream's late allow must not
# resolve the target's own pending inspection: the target's deny wins.

SHARED_STEPS_RULES = {
    "default": {"action": "allow"},
    "rules": [{"match": {"uri_contains": "/fb"},
               "verdict": {"action": "deny", "status": 403},
               "behavior": {"delay_ms": 1500}},
              {"match": {"uri_contains": "/u/"},
               "verdict": {"action": "allow"},
               "behavior": {"early": True,
                            "delay_ms": AGENT_DELAY_MS}}]}


def _run_shared_steps(stack, loc, srv_extra, target, req):
    be = SlowBackend()
    try:
        loc = loc.format(port=be.port)
        s = stack(agents_rules=[SHARED_STEPS_RULES], loc_blocks=loc,
                  srv_extra=srv_extra).start()
        st, _, _ = s.request(target, timeout=15)
        assert st == 403, f"control: {target} requested directly got {st}"
        out = {}
        _send(s.listen_port, req, out, "hop")
        got = out.get("hop", b"")
        assert b"fallback\n" not in got, (
            f"late verdict of the original request resolved the hop "
            f"target: {got[:80]!r}")
        assert b" 403 " in got.split(b"\r\n")[0], got[:80]
    finally:
        be.close()


def test_late_verdict_hop_target_server_level_group(stack):
    """Server-level xngin_group: /v/fb inherits the same steps as /u/.
    After a 413 hop the original stream's late allow (0.4 s) must be
    dropped; /v/fb gets its own verdict (deny 403 at 1.5 s), the same
    answer as when /v/fb is requested directly."""
    loc = ("location /u/ {{ xngin_enable on; xngin_timeout 10s; "
           "xngin_fail close; xngin_body_inspect on; "
           "client_max_body_size 16; error_page 400 413 /v/fb; "
           "proxy_pass http://backend; }}\n"
           "location /v/ {{ xngin_enable on; xngin_timeout 10s; "
           "xngin_fail close; proxy_pass http://127.0.0.1:{port}; }}\n")
    _run_shared_steps(stack, loc, "xngin_group waf;", "/v/fb", BIG_CHUNK)


def test_late_verdict_hop_target_same_location(stack):
    """error_page target /u/fb lives in the same xngin location as the
    failed request.  After a 400 hop the original stream's late allow
    must be dropped; /u/fb gets its own verdict (deny 403), the same
    answer as when /u/fb is requested directly."""
    loc = ("location /u/ {{ xngin_enable on; xngin_group waf; "
           "xngin_timeout 10s; xngin_fail close; xngin_body_inspect on; "
           "client_max_body_size 16; error_page 400 413 /u/fb; "
           "proxy_pass http://127.0.0.1:{port}; }}\n")
    _run_shared_steps(stack, loc, "", "/u/fb", BAD_CHUNK)
