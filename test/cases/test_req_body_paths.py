"""Request-body paths outside the plain single-request upload: a
subrequest that inherits the parent's body headers, a sequential chain
where every step streams a body replacement, and an error_page hop
after nginx failed the body read part-way.
"""

import json
import shutil
import socket
import subprocess
import time

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _stats(agent, settle):
    """stats after a `settle` window the test observes (e.g. past
    xngin_timeout); a test that only needs what the agent had by the
    response reads agent.fresh_stats()"""
    time.sleep(settle)
    return agent.fresh_stats()


# ---- subrequest with the parent's body headers ----

def test_subrequest_with_body_headers_sends_no_dangling_has_body(stack):
    """A mirror subrequest (mirror_request_body off) inherits the
    parent's Content-Length but has no body of its own: nginx never
    reads a body for a subrequest.  The NOTIFY must be headers-only
    and flagged body-truncated.  Announcing HAS_BODY with no BODY
    frames to follow leaves the agent waiting for LAST until
    xngin_timeout ABORTs the stream and the step is retried."""
    loc = ("location /m/ { mirror /insp; mirror_request_body off; "
           "proxy_pass http://backend; }\n"
           "location = /insp { internal; xngin_enable on; "
           "xngin_group sub; xngin_body_inspect on; xngin_timeout 1s; "
           "xngin_fail open; proxy_pass_request_body off; "
           "proxy_set_header Content-Length ''; "
           "proxy_pass http://backend; }\n")
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"sub": [1]}, loc_blocks=loc).start()
    st, _, body = s.request("/m/x", method="POST", data=b"parent-body",
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == "parent-body"
    # past xngin_timeout: a dangling HAS_BODY stream has been ABORTed
    # and retried by now
    stats = _stats(s.agents[1], settle=1.6)
    assert stats.get("aborts", 0) == 0, stats
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"].get("body-truncated") is True
    assert stats.get("bodies", 0) == 0



def test_subrequest_with_parent_body_still_sends_it(stack):
    """Control: with mirror_request_body on the parent reads the body
    first and the mirror subrequest shares it; the agent still gets
    that body, complete and unflagged."""
    loc = ("location /m/ { mirror /insp; mirror_request_body on; "
           "proxy_pass http://backend; }\n"
           "location = /insp { internal; xngin_enable on; "
           "xngin_group sub; xngin_body_inspect on; xngin_timeout 1s; "
           "xngin_fail open; proxy_pass http://backend; }\n")
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"sub": [1]}, loc_blocks=loc).start()
    st, _, body = s.request("/m/x", method="POST", data=b"parent-body",
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == "parent-body"
    stats = _stats(s.agents[1], settle=1.0)
    assert stats.get("aborts", 0) == 0, stats
    assert stats.get("notifies", 0) == 1, stats
    assert stats.get("body_bytes", 0) == len(b"parent-body"), stats
    assert "body-truncated" not in stats["last_notify"], stats


def test_subrequest_inherited_over_cap_length_is_not_refused(stack):
    """A parent POST whose Content-Length is over the subrequest
    location's xngin_body_max: the subrequest has no body, so the
    default xngin_body_uninspectable deny must not answer it 413.  It
    is inspected headers-only, flagged body-truncated."""
    loc = ("location /m/ { mirror /insp; mirror_request_body off; "
           "proxy_pass http://backend; }\n"
           "location = /insp { internal; xngin_enable on; "
           "xngin_group sub; xngin_body_inspect on; xngin_body_max 16; "
           "xngin_timeout 1s; xngin_fail open; "
           "proxy_pass_request_body off; "
           "proxy_set_header Content-Length ''; "
           "proxy_pass http://backend; }\n")
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"sub": [1]}, loc_blocks=loc).start()
    data = b"x" * 64
    st, _, body = s.request("/m/x", method="POST", data=data,
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == data.decode()
    stats = _stats(s.agents[1], settle=1.0)
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"].get("body-truncated") is True
    assert stats.get("bodies", 0) == 0, stats

# ---- chained streamed replacements ----

def _stream_repl(text):
    return {"default": {"action": "allow", "body_stream": True},
            "rules": [{"match": {"uri_contains": "/p"},
                       "verdict": {"action": "allow", "body_stream": True},
                       "behavior": {"stream_body": text}}]}


def test_chained_streamed_replacements_do_not_concatenate(stack):
    """Two sequential steps both answer body-stream.  Step 2 inspects
    step 1's replacement, and the upstream gets step 2's replacement
    alone, not step 1's bytes followed by step 2's."""
    s = stack(agents_rules=[_stream_repl("FIRST-REPL"),
                            _stream_repl("SECOND-REPL")],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    st, _, body = s.request("/p", method="POST", data=b"original",
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == "SECOND-REPL"
    # sync steps: step 2's body was in before the response came back
    stats = s.agents[1].fresh_stats()
    assert stats["last_body"] == "FIRST-REPL"
    # a completely read (and replaced) body is not flagged partial
    assert "body-truncated" not in stats["last_notify"]
    assert stats.get("body_trunc", 0) == 0, stats


@pytest.mark.skipif(not stacklib.HAVE_H2 or shutil.which("curl") is None,
                    reason="needs nginx http_v2 and curl")
def test_chained_h2_body_not_truncated(stack):
    """Control: an h2 POST without content-length, read in full and
    sent to the second step as a buffered body, is not flagged
    partial."""
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on;",
              srv_extra="http2 on;").start()
    rc = subprocess.run(
        ["curl", "-s", "--http2-prior-knowledge", "-o", "/dev/null",
         "-w", "%{http_code} %{http_version}", "-H", "Content-Length:",
         "-H", "Transfer-Encoding:", "--data-binary", "@-",
         s.url("/p")],
        input=b"h2-body-" * 4, capture_output=True, timeout=10)
    assert rc.stdout == b"200 2", rc
    for a in s.agents:
        stats = a.fresh_stats()
        assert stats["last_body"] == "h2-body-" * 4
        assert "body-truncated" not in stats["last_notify"]
        assert stats.get("body_trunc", 0) == 0, stats


def test_chained_streamed_replacements_cap_counts_each_step(stack):
    """Each replacement is checked against xngin_body_max on its own:
    two 12-byte replacements under a 16-byte cap both pass."""
    s = stack(agents_rules=[_stream_repl("A" * 12), _stream_repl("B" * 12)],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on; xngin_body_max 16; "
                        "xngin_body_replace on;").start()
    st, _, body = s.request("/p", method="POST", data=b"original",
                            headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(body)["body"] == "B" * 12


# ---- error_page hop after a failed body read ----

# the first chunk is read and saved on its own; the second read fails
GOOD_CHUNK = b"10\r\n" + b"A" * 16 + b"\r\n"
FAILING = {"400": b"zz\r\nbad\r\n",
           "413": b"20\r\n" + b"B" * 32 + b"\r\n0\r\n\r\n"}


def _hop_stack(stack, tmp_path, extra=""):
    www = tmp_path / "www" / "insp"
    www.mkdir(parents=True)
    (www / "hop.txt").write_text("hop\n")
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 3s; xngin_body_inspect on; "
           f"client_max_body_size 40; "
           f"error_page 400 413 502 /insp/hop.txt; "
           f"proxy_pass http://backend; }}\n"
           f"location /insp/ {{ xngin_enable on; xngin_group hop; "
           f"xngin_timeout 3s; xngin_body_inspect on; "
           f"root {tmp_path}/www; }}\n" + extra)
    return stack(agents_rules=[ALLOW, ALLOW],
                 extra_groups={"hop": [1]}, loc_blocks=loc).start()


def _send_parts(port, path, parts):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(b"POST " + path + b" HTTP/1.1\r\nHost: x\r\n"
                 b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    got = b""
    try:
        for p in parts:
            time.sleep(0.2)   # each part arrives in a read of its own
            sock.sendall(p)
        while True:
            d = sock.recv(65536)
            if not d:
                break
            got += d
    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        pass
    sock.close()
    return got


@pytest.mark.parametrize("status", ["400", "413"])
def test_error_page_hop_flags_partial_body_truncated(stack, tmp_path,
                                                     status):
    """nginx fails the chunked body read part-way (bad chunk -> 400,
    chunk over client_max_body_size -> 413) after the first chunk was
    saved.  The error_page target is inspected with the request body it
    inherits: that prefix must reach its agent flagged truncated, in
    the NOTIFY and on the last BODY frame, not as a complete body."""
    s = _hop_stack(stack, tmp_path)
    got = _send_parts(s.listen_port, b"/u/x", [GOOD_CHUNK, FAILING[status]])
    assert got.startswith(b"HTTP/1.1 " + status.encode()), got[:60]
    assert got.endswith(b"hop\n"), got[-60:]
    # the hop target's step is sync: its NOTIFY and BODY were in
    # before the hop page came back
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"].get("body-truncated") is True
    assert stats.get("body_trunc", 0) == 1, stats
    if stacklib.IS_FREENGINX:
        # strict by hand: only the body is the expected failure here
        if stats["last_body"] == "A" * 16:
            pytest.fail("freenginx sends the saved prefix now: drop the "
                        "expected failure")
        pytest.xfail("freenginx drops the saved body on a failed read; "
                     "the module then forwards the read buffer (fix "
                     "pending)")
    assert stats["last_body"] == "A" * 16


def test_error_page_hop_complete_body_not_truncated(stack, tmp_path):
    """Control: the body read completed and the request hops later (the
    upstream is down -> 502).  The hop target's agent gets the whole
    body, not flagged truncated."""
    # nothing listens there: unlike a closed bind(0) port, free_port()
    # keeps other xdist workers' listeners off it
    port = stacklib.free_port()
    extra = (f"location /c/ {{ client_max_body_size 40; "
             f"error_page 502 /insp/hop.txt; "
             f"proxy_pass http://127.0.0.1:{port}; }}\n")
    s = _hop_stack(stack, tmp_path, extra)
    got = _send_parts(s.listen_port, b"/c/x",
                      [GOOD_CHUNK, b"0\r\n\r\n"])
    assert got.startswith(b"HTTP/1.1 502"), got[:60]
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert "body-truncated" not in stats["last_notify"]
    assert stats.get("body_trunc", 0) == 0, stats
    assert stats["last_body"] == "A" * 16
