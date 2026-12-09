#!/usr/bin/env python3
"""Echo backend for integration tests.

Returns JSON: {"headers": {...}, "body": "...", "path": "..."}.
Single-threaded is fine — tests are sequential.
"""

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HITS = {"n": 0}


class H(BaseHTTPRequestHandler):
    def _reply(self):
        n = int(self.headers.get("content-length", 0))
        body = self.rfile.read(n).decode(errors="replace") if n else ""
        if self.path == "/__hits__":
            # request-count probe: not itself counted
            payload = json.dumps({"hits": HITS["n"]}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        HITS["n"] += 1
        if self.path == "/big":
            # fixed-size plain response for byte-exact assertions
            payload = b"B" * (512 * 1024)
        elif self.path == "/nolength":
            # no Content-Length, close-delimited: exercises the
            # undeclared-length over-cap path in the response filter
            payload = b"N" * (8 * 1024)
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.close_connection = True
            return
        elif self.path == "/gzip-big":
            # plaintext far above res_body_max but tiny on the wire:
            # under XNAP v2 the wire cap doesn't trip — the body reaches
            # the agent, whose decoded-size cap is the bomb bound
            import gzip
            payload = gzip.compress(b"P" * (200 * 1024))
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-encoding", "gzip")
            self.send_header("x-backend-tag", "backend")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif self.path == "/gzip-corrupt":
            # Content-Encoding: gzip with undecodable bytes: the
            # agent can't decode the wire body — its res_undecodable
            # policy decides
            payload = b"GARBAGE-NOT-GZIP" * 32
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-encoding", "gzip")
            self.send_header("x-backend-tag", "backend")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif self.path in ("/gzip2", "/gzip-tail", "/br-tail",
                           "/ce-list", "/ce-dup"):
            # adversarial compressed bodies for the agent-side
            # decode/undecodable tests
            import gzip
            import brotli
            enc = "gzip"
            if self.path == "/gzip2":
                # multi-member gzip: clients decode the whole series
                payload = (gzip.compress(b"benign member one ")
                           + gzip.compress(b"HIDDEN-SECOND-MEMBER"))
            elif self.path == "/gzip-tail":
                payload = gzip.compress(b"member one") + b"GARBAGE-TAIL"
            elif self.path == "/br-tail":
                payload = brotli.compress(b"brotli body") + b"TRAILER"
                enc = "br"
            else:
                payload = gzip.compress(b"stacked encodings")
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            if self.path == "/ce-list":
                self.send_header("content-encoding", "gzip, gzip")
            else:
                self.send_header("content-encoding", enc)
            if self.path == "/ce-dup":
                self.send_header("content-encoding", "gzip")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif self.path in ("/gzip", "/br"):
            # compressed wire body: the agent decodes to plaintext
            import gzip
            import brotli
            plain = json.dumps({
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
                "path": self.path,
            }).encode()
            payload = (gzip.compress(plain) if self.path == "/gzip"
                       else brotli.compress(plain))
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-encoding",
                             "gzip" if self.path == "/gzip" else "br")
            self.send_header("x-backend-tag", "backend")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        else:
            payload = json.dumps({
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
                "path": self.path,
            }).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("x-backend-tag", "backend")
        if self.headers.get("x-resp-pad"):
            # a response header of the requested size
            self.send_header("x-big", "b" * int(self.headers["x-resp-pad"]))
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _reply

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    if len(sys.argv) > 2:
        # test-only startup delay: bind late, as a slow start would
        time.sleep(float(sys.argv[2]))
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
