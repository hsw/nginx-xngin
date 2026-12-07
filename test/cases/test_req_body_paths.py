"""Request-body paths outside the plain single-request upload: a
subrequest that inherits the parent's body headers, a sequential chain
where every step streams a body replacement, an error_page hop after
nginx failed the body read part-way, a chunked body over the cap in a
chain, an agent that dies while the body streams to it, and a chain
step that fails before it sends anything.
"""

import json
import shutil
import socket
import subprocess
import time

import pytest

import stacklib
from resp_path_util import chunk, raw_exchange, split_responses
from resp_tap_util import wait_stats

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


# ---- buffered chain body over the cap ----

def _post_chunked(port, path, body, piece=1000):
    """a well-formed chunked POST in one write; returns the response"""
    data = (b"POST " + path + b" HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + b"".join(chunk(body[i:i + piece])
                       for i in range(0, len(body), piece))
            + b"0\r\n\r\n")
    buf, eof, _ = raw_exchange(port, data, timeout=5)
    assert eof, buf[:200]
    resps, _ = split_responses(buf)
    assert len(resps) == 1, buf[:200]
    return resps[0]


@pytest.mark.parametrize("buffer", ["64k", "2k"])
def test_chained_chunked_body_over_cap_pass(stack, buffer):
    """A chunked POST over xngin_body_max into a two-step chain under
    xngin_body_uninspectable pass: a chain cannot stream, so the body
    is read in full first (in memory, or spilled to a temp file past
    client_body_buffer_size).  Each step's agent gets the first
    body_max bytes closed LAST|TRUNCATED, and the upstream still gets
    the whole body."""
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on; xngin_body_max 1k; "
                        "xngin_body_uninspectable pass; "
                        f"client_body_buffer_size {buffer};").start()
    body = b"".join(b"%05d." % i for i in range(2000))[:10000]
    st, _, got = _post_chunked(s.listen_port, b"/p", body)
    assert st == 200
    assert json.loads(got)["body"] == body.decode()
    for a in s.agents:
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 1, stats
        assert stats.get("body_bytes", 0) == 1024, stats
        assert stats.get("body_trunc", 0) == 1, stats
        assert stats["last_body"] == body[:1024].decode()
        # the read is complete before the NOTIFY: it is flagged too
        assert stats["last_notify"].get("body-truncated") is True


# ---- the agent dies during a streamed upload ----

PLAIN = ("location = /__hits__ { proxy_pass http://backend; }\n"
         "location /plain/ { proxy_pass http://backend; }\n")


def _hits(s):
    st, _, body = s.request("/__hits__")
    assert st == 200
    return json.loads(body)["hits"]


@pytest.mark.parametrize("fail", ["close", "open"])
def test_agent_dies_mid_upload_fail_policy_after_upload(stack, fail):
    """The agent dies while a body streams to it.  The body cannot be
    replayed on another conn, so the fail policy applies once the
    upload is in, and not before: the client gets its answer after the
    last byte (a request pipelined behind the body is answered next, in
    order), close answers 503 without reaching the upstream, open
    passes the whole body upstream; $xngin_error is down."""
    s = stack(agents_rules=[ALLOW], fail=fail, timeout="5s",
              loc_extra="xngin_body_inspect on; xngin_body_max 16k;",
              loc_blocks=PLAIN).start()
    a = s.agents[0]
    hits = _hits(s)
    body = b"".join(b"%05d." % i for i in range(1000))[:6000]
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=5)
    try:
        c.sendall(b"POST /up HTTP/1.1\r\nHost: x\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(body) + body[:2000])
        st = wait_stats(a, lambda x: x.get("body_bytes", 0) >= 2000)
        assert st.get("body_bytes", 0) >= 2000, st
        a.kill()
        conns = stacklib.poll(
            lambda: s.status()["groups"][0]["agents"][0]["conns"],
            lambda cs: not any(x["ready"] for x in cs), 5)
        assert not any(x["ready"] for x in conns), conns
        # the engine knows the agent is gone: still no answer while
        # the upload is short of its last byte
        c.settimeout(0.3)
        try:
            early = c.recv(65536)
        except socket.timeout:
            early = None
        assert early is None, f"answered mid-upload: {early[:200]!r}"
        c.settimeout(5)
        c.sendall(body[2000:] + b"GET /plain/next HTTP/1.1\r\nHost: x\r\n"
                  b"Connection: close\r\n\r\n")
        buf = b""
        while True:
            d = c.recv(65536)
            if not d:
                break
            buf += d
    finally:
        c.close()
    resps, tail = split_responses(buf)
    assert [r[0] for r in resps] == [503 if fail == "close" else 200,
                                     200], buf[:300]
    assert tail == b"", tail[:100]
    assert json.loads(resps[1][2])["path"] == "/plain/next"
    if fail == "open":
        assert json.loads(resps[0][2])["body"] == body.decode()
    log = s.wait_log("err=down")
    assert [ln.split(" act=")[0] for ln in log.splitlines()
            if "err=down" in ln] == [str(resps[0][0])], log
    # the upstream saw /plain/next, and /up only when failing open
    assert _hits(s) == hits + (1 if fail == "close" else 2)


# ---- a chain step that fails inline ----

# two xngin_var values far past the per-var allowance of the
# precomputed NOTIFY size: even the slim NOTIFY is over 4 KiB
BIG = "".join(f"{i:05d}." for i in range(600))[:3000]
BIG_VARS = f'xngin_var big1 "{BIG}"; xngin_var big2 "{BIG}";'
CAPPED = {"default": {"action": "allow"}, "rules": [],
          "hello_seq": [{"max_frame": 4096}] * 16}
DENY_EVIL = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/p", "body_contains": "evil"},
     "verdict": {"action": "deny", "status": 403}}]}


def _post_inline(port, body):
    """a POST whose body comes in the same write as its headers, so
    nginx reads it whole inside the phase handler"""
    buf, eof, _ = raw_exchange(
        port, b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n"
        b"Content-Type: text/plain\r\nConnection: close\r\n\r\n%s"
        % (len(body), body), timeout=5)
    assert eof, buf[:200]
    resps, _ = split_responses(buf)
    assert len(resps) == 1, buf[:200]
    return resps[0]


def _conn_ids(a):
    """(conns accepted, seqs of the conns open now) at the stub"""
    st = a.fresh_stats()
    return st["conns"], st["live"]


def _same_conns(a, before):
    """the stub's conns after a short window: a close is seen at once,
    a reconnect after it as a new seq; both must be absent"""
    after = stacklib.poll(lambda: _conn_ids(a), lambda x: x != before,
                          0.5)
    assert before[1], before
    assert after == before, (before, after)


def _chain_stack(stack, step1):
    return stack(agents_rules=[CAPPED, DENY_EVIL],
                 extra_groups={"s1": [0], "s2": [1]},
                 loc_group=f"xngin_group s1 {step1};\n"
                           "            xngin_group s2;",
                 timeout="5s", fail="close", loc_blocks=PLAIN,
                 loc_extra="xngin_body_inspect on; " + BIG_VARS).start()


def test_chain_step_over_frame_cap_fails_close(stack):
    """Step 1's NOTIFY cannot fit its agent's 4 KiB frame cap, even
    slim: the step fails locally, inside the phase handler, without
    sending anything.  Under fail close the request is answered 503 at
    once, step 2 is never asked, the upstream never sees the request,
    and step 1's agent conn stays up."""
    s = _chain_stack(stack, "fail=close")
    hits = _hits(s)
    conns = [_conn_ids(a) for a in s.agents]
    st, _, _ = _post_inline(s.listen_port, b"harmless")
    assert st == 503
    log = s.wait_log("err=down")
    assert [ln.split(" rtt=")[0] for ln in log.splitlines()
            if "err=down" in ln] == ["503 act=- score=0 err=down"], log
    assert _hits(s) == hits
    for a, before in zip(s.agents, conns):
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 0, stats
        _same_conns(a, before)


def test_chain_step_over_frame_cap_fails_open(stack):
    """Step 1 fails open the same way: step 2 decides alone.  Its
    agent gets the NOTIFY (big vars intact) and the whole body, its
    deny applies, and its allow passes the body upstream; step 1's
    agent gets nothing and its conn stays up.  $xngin_error keeps the
    failed step's down."""
    s = _chain_stack(stack, "fail=open")
    hits = _hits(s)
    conns = _conn_ids(s.agents[0])
    st, _, _ = _post_inline(s.listen_port, b"evil")
    assert st == 403
    st, _, body = _post_inline(s.listen_port, b"harmless")
    assert st == 200
    assert json.loads(body)["body"] == "harmless"
    assert _hits(s) == hits + 1
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 2, stats
    assert stats["last_body"] == "harmless"
    assert stats["last_notify"]["vars"] == [["big1", BIG], ["big2", BIG]]
    a0 = s.agents[0].fresh_stats()
    assert a0.get("notifies", 0) == 0, a0
    _same_conns(s.agents[0], conns)
    log = s.wait_log(lambda t: t.count("err=down") >= 2)
    assert [ln.split(" score=")[0] for ln in log.splitlines()
            if "err=down" in ln] == ["403 act=deny", "200 act=allow"], log
