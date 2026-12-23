"""Agent header mutations as the upstream actually receives them.

The harness echo backend (http.server) silently drops a header line
with an empty name, so these tests capture the raw request bytes with
a socket backend instead.

- H-7: `hdr-unset` blanks the entry's name but leaves the value, and
  nginx's proxy module still emits it as `: <value>` (the "removed"
  secret reaches the upstream; strict parsers reject the request).
  The same path removes Transfer-Encoding when `req-body` replaces a
  chunked body, leaving `: chunked`.
- NEW-hdrset-cl: agent `hdr-set content-length` changes the declared
  length but not the body that is sent (request smuggling toward the
  upstream on a keep-alive connection).
"""

import socket
import threading

import pytest

import stacklib


class RawBackend:
    """Accepts connections, stores the raw request bytes, answers 200.
    The body is read until Content-Length is exceeded or the peer
    goes idle for 0.3 s, so bytes sent past the declared length are
    captured too."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.reqs = []          # [(head bytes, body bytes)]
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
        c.settimeout(2)
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d:
                    return
                buf += d
            head, _, body = buf.partition(b"\r\n\r\n")
            c.settimeout(0.3)
            try:
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    body += d
            except socket.timeout:
                pass
            self.reqs.append((head, body))
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                      b"Connection: close\r\n\r\nok")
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


def _lines(head):
    return head.split(b"\r\n")[1:]


def _hdr(head, name):
    name = name.lower().encode()
    return [ln.partition(b":")[2].strip() for ln in _lines(head)
            if ln.partition(b":")[0].strip().lower() == name]


RULES = {"default": {"action": "allow"},
         "rules": [
             {"match": {"uri_contains": "/raw/unset"},
              "verdict": {"action": "allow", "hdr_unset": ["x-secret"]}},
             {"match": {"uri_contains": "/raw/setcl"},
              "verdict": {"action": "allow",
                          "hdr_set": {"content-length": "5"}}},
             {"match": {"uri_contains": "/raw/reqbody"},
              "verdict": {"action": "allow",
                          "req_body": "REPLACED-BODY"}},
         ]}


def _stack(stack, be):
    loc = (f"location /raw/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_fail close; xngin_body_inspect on; "
           f"xngin_body_max 16k; proxy_http_version 1.1; "
           f"proxy_pass http://127.0.0.1:{be.port}; }}\n")
    return stack(agents_rules=[RULES], loc_blocks=loc).start()


def _raw(port, req):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    s.close()
    return out


def test_hdr_unset_removes_header_upstream(stack):
    """H-7. After the fix the upstream request has no trace of the
    unset header: no `X-Secret` line, no empty-name line, and the
    value `SECRET=1` is nowhere in the request head."""
    be = RawBackend()
    try:
        s = _stack(stack, be)
        st, _, _ = s.request("/raw/unset", headers={"X-Secret": "SECRET=1"})
        assert st == 200
        assert len(be.reqs) == 1
        head = be.reqs[0][0]
        bad = [ln for ln in _lines(head)
               if ln.startswith(b":") or b"SECRET=1" in ln]
        assert not bad, f"upstream request still carries: {bad}"
    finally:
        be.close()


def test_req_body_replace_chunked_no_empty_name_te(stack):
    """H-7 (req-body on a chunked request). After the fix the upstream
    gets the replacement with one Content-Length and no leftover
    `: chunked` line."""
    be = RawBackend()
    try:
        s = _stack(stack, be)
        resp = _raw(s.listen_port,
                    b"POST /raw/reqbody HTTP/1.1\r\nHost: example.test\r\n"
                    b"Transfer-Encoding: chunked\r\nConnection: close\r\n"
                    b"\r\na\r\n0123456789\r\n0\r\n\r\n")
        assert resp.startswith(b"HTTP/1.1 200"), resp[:40]
        assert len(be.reqs) == 1
        head, body = be.reqs[0]
        bad = [ln for ln in _lines(head)
               if ln.startswith(b":") or b"chunked" in ln.lower()]
        assert not bad, f"upstream request still carries: {bad}"
        assert _hdr(head, "content-length") == [b"13"]
        assert body == b"REPLACED-BODY"
    finally:
        be.close()


def test_hdr_set_content_length_keeps_framing(stack):
    """NEW-hdrset-cl. After the fix the Content-Length the upstream
    sees matches the body bytes it receives (an agent hdr-set of a
    framing header is refused, or the request is not forwarded)."""
    be = RawBackend()
    try:
        s = _stack(stack, be)
        st, _, _ = s.request("/raw/setcl", method="POST",
                             data=b"0123456789",
                             headers={"content-type": "text/plain"})
        if not be.reqs:
            assert st >= 400       # refused verdict: nothing forwarded
            return
        head, body = be.reqs[0]
        cls = _hdr(head, "content-length")
        assert len(cls) == 1, f"Content-Length lines upstream: {cls}"
        assert int(cls[0]) == len(body), (
            f"upstream Content-Length {cls[0].decode()} but "
            f"{len(body)} body bytes: {body!r}")
    finally:
        be.close()


@pytest.mark.parametrize("name", ["Content-Length ", "Transfer-Encoding\t",
                                  " content-length", "X-Bad Name",
                                  "X-Bad\x01", "X-Bad(paren)",
                                  "X-Bad\x7f", "X-Bad\xc3\xa9"])
def test_hdr_set_drops_non_token_names(stack, name):
    """A request hdr-set name that is not an RFC 9110 token (whitespace,
    controls, separators, non-ASCII) never reaches the upstream, so a
    lookalike of a framing name can't slip past the exact-name framing
    check; a valid name of the same verdict still applies and the
    upstream sees one Content-Length that matches the body"""
    be = RawBackend()
    try:
        rules = {"default": {"action": "allow"},
                 "rules": [{"match": {"uri_contains": "/raw/badname"},
                            "verdict": {"action": "allow",
                                        "hdr_set": {name: "3",
                                                    "x-kept": "yes"}}}]}
        loc = (f"location /raw/ {{ xngin_enable on; xngin_group waf; "
               f"xngin_timeout 2s; proxy_http_version 1.1; "
               f"proxy_pass http://127.0.0.1:{be.port}; }}\n")
        s = stack(agents_rules=[rules], loc_blocks=loc).start()
        st, _, _ = s.request("/raw/badname", method="POST",
                             data=b"0123456789",
                             headers={"content-type": "text/plain"})
        assert st == 200
        assert len(be.reqs) == 1
        head, body = be.reqs[0]
        assert name.encode("utf-8") not in head, head
        assert _hdr(head, "x-kept") == [b"yes"], head
        assert _hdr(head, "content-length") == [b"10"], head
        assert body == b"0123456789"
        assert "invalid name" in s.error_log()
    finally:
        be.close()
