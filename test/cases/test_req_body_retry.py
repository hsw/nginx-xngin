"""A replaced request body survives an upstream retry.

nginx rewinds every request buf to its start before it sends the
request to the next upstream server.  The agent's req-body
replacement must be a buf that rewinds to the replacement bytes, for
plain and TLS upstreams alike.
"""

import http.client
import json
import os
import subprocess

import stacklib

RULES = {"default": {"action": "allow"},
         "rules": [{"match": {"uri_contains": "/retry/"},
                    "verdict": {"action": "allow",
                                "req_body": "REPLACED"}}]}

LOC = ("location /retry/ {{ xngin_enable on; xngin_group waf; "
       "xngin_timeout 2s; xngin_fail close; xngin_body_inspect on; "
       "xngin_body_replace on; xngin_body_max 16k; "
       "proxy_next_upstream error timeout non_idempotent; "
       "proxy_connect_timeout 1s; proxy_send_timeout 1s; "
       "proxy_read_timeout 1s; proxy_pass {scheme}://rbretry; }}\n")


def _first_fails(root, ssl_conf=""):
    """Server blocks: upstream rbretry tries A first, then backup B.
    A takes the request and closes without an answer (444).  B passes
    the request to the harness echo backend.  With ssl_conf both
    listen with TLS."""
    a, b = stacklib.free_port(), stacklib.free_port()
    tls = " ssl" if ssl_conf else ""

    def blocks(s):
        return f"""
    upstream rbretry {{
        server 127.0.0.1:{a};
        server 127.0.0.1:{b} backup;
    }}
    server {{
        listen 127.0.0.1:{a}{tls};
        {ssl_conf}
        access_log {root}/logs/a.log;
        location / {{ return 444; }}
    }}
    server {{
        listen 127.0.0.1:{b}{tls};
        {ssl_conf}
        access_log {root}/logs/b.log;
        location / {{ proxy_pass http://backend; }}
    }}
"""
    return blocks


def _put(s, path, data):
    """PUT over a fresh conn: (status, body), or (None, error) when
    nginx drops the conn without an answer (a crashed worker)."""
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=10)
    try:
        c.request("PUT", path, body=data,
                  headers={"content-type": "text/plain"})
        r = c.getresponse()
        return r.status, r.read()
    except (ConnectionError, http.client.HTTPException) as e:
        return None, repr(e)
    finally:
        c.close()


def _lines(root, name):
    with open(os.path.join(root, "logs", name)) as f:
        return f.read().splitlines()


def _check(s, root):
    st, body = _put(s, "/retry/x", b"original")
    assert st == 200, (st, body, s.error_log()[-2000:])
    echo = json.loads(body)
    assert echo["body"] == "REPLACED"
    assert int(echo["headers"]["content-length"]) == len("REPLACED")
    # the first server really got the request and failed it: the body
    # B received is the retried one. A server writes its line after
    # sending its response, so the client can be done before it
    for name in ("a.log", "b.log"):
        lines = stacklib.poll(lambda: _lines(root, name), bool, 5.0)
        assert len(lines) == 1, (name, lines)


def test_replaced_body_resent_on_retry(stack, tmp_path):
    """The first upstream server closes without an answer; nginx
    retries the PUT on the backup.  The backup gets the replacement,
    not a send from a NULL buf start (EFAULT, 502)."""
    root = str(tmp_path)
    s = stack(agents_rules=[RULES], server_blocks=_first_fails(root),
              loc_blocks=LOC.format(scheme="http")).start()
    _check(s, root)


def test_replaced_body_resent_on_tls_retry(stack, tmp_path):
    """Same over a TLS upstream: the retry must not read the body from
    a NULL buf start (a worker crash in the TLS send)."""
    root = str(tmp_path)
    crt, key = os.path.join(root, "up.pem"), os.path.join(root, "up.key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", crt, "-days", "1",
         "-subj", "/CN=localhost"],
        check=True, capture_output=True)
    ssl_conf = f"ssl_certificate {crt}; ssl_certificate_key {key};"
    s = stack(agents_rules=[RULES],
              server_blocks=_first_fails(root, ssl_conf),
              loc_blocks=LOC.format(scheme="https")).start()
    _check(s, root)
