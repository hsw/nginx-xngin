"""Request-body paths outside the plain single-request upload: a
subrequest that inherits the parent's body headers, a sequential chain
where every step streams a body replacement, a second VERDICT while a
streamed replacement is due and other failures of a committed
replacement, an error_page hop after nginx failed the body read
part-way, a hop that replaces a body whose read is still open, a
chunked body over the cap in a chain, an agent that dies while the
body streams to it, and a chain step that fails before it sends
anything.
"""

import json
import shutil
import socket
import subprocess
import threading
import time

import pytest

import h2fp
import stacklib
from resp_path_util import chunk, hits, raw_exchange, split_responses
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

def _stream_repl(text, uri="/p"):
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": uri},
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


# ---- a committed request-body replacement that fails ----
# A body-stream verdict voids the original body.  Once it is accepted,
# whatever ends the replacement before its LAST (xngin_timeout between
# frames, the agent conn lost, a replacement over xngin_body_max, a
# second VERDICT) answers the fail-close 503 under fail open too: the
# original body never goes upstream, and a chain stops there.

def _commit_rules(behavior, verdict=None):
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": verdict or {"action": "allow", "body_stream": True},
         "behavior": behavior}]}


def _commit_stack(stack, behavior, fail="open", extra="", verdict=None,
                  **kw):
    return stack(agents_rules=[_commit_rules(behavior, verdict)],
                 fail=fail, loglevel="info", loc_blocks=PLAIN,
                 loc_extra="xngin_body_inspect on; xngin_body_replace on; "
                           + extra, **kw).start()


def _fails_closed(s, st, body, err, h0, fail="open"):
    """the fail-close 503 answered, logged with *err*; the upstream
    never saw the request; under fail open error.log says it was
    overridden"""
    assert st == 503, body[:200]
    assert b"REPLACED" not in body, body[:200]
    want = f"503 act="

    def logged(log):
        return any(ln.startswith(want) and f"err={err} " in ln + " "
                   for ln in log.splitlines())
    log = s.wait_log(logged)
    assert logged(log), log
    if fail == "open":
        assert "fail open overridden" in s.error_log(), \
            s.error_log()[-2000:]
    assert hits(s) == h0, "the original body went upstream"


def _post(s, path=b"/p", body=b"original"):
    return s.request(path.decode(), method="POST", data=body,
                     headers={"content-type": "text/plain"})


FAILED_REPL = {
    # the agent never streams the replacement: xngin_timeout
    "stall": ({}, "timeout", {"timeout": "500ms"}, ""),
    # the replacement is over xngin_body_max
    "over-cap": ({"stream_body": "REPLACED" * 512}, "repl-too-big", {},
                 "xngin_body_max 1k;"),
}


@pytest.mark.parametrize("how", list(FAILED_REPL))
def test_failed_req_replacement_fails_closed(stack, how):
    behavior, err, kw, extra = FAILED_REPL[how]
    s = _commit_stack(stack, behavior, extra=extra, **kw)
    h0 = hits(s)
    st, _, body = _post(s)
    _fails_closed(s, st, body, err, h0)


def _raw_post(s, whole=False):
    """a POST of /p with an 8-byte body, its second half held back
    unless *whole*; the socket"""
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    sock.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                 b"Content-Type: text/plain\r\nContent-Length: 8\r\n\r\n"
                 + (b"original" if whole else b"orig"))
    return sock


def _read_all(sock):
    """the one response the peer sends until EOF; a reset ends the read
    too (a crashed worker), a stalled read raises"""
    buf = b""
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                break
            buf += data
    except ConnectionResetError:
        pass
    sock.close()
    resps, _ = split_responses(buf)
    assert len(resps) == 1, buf[:300]
    return resps[0]


def _agent_gone(s, idx=0):
    conns = stacklib.poll(
        lambda: s.status()["groups"][0]["agents"][idx]["conns"],
        lambda cs: not any(x["ready"] for x in cs), 5)
    assert not any(x["ready"] for x in conns), conns


@pytest.mark.parametrize("mid_upload", [False, True])
def test_conn_lost_during_req_replacement_fails_closed(stack, mid_upload):
    """the agent conn is lost after the body-stream verdict, before the
    replacement's LAST: with the whole body read (the stream is not
    replayed: fail policy at once), or with the verdict landing while
    the upload is in flight (the policy applies once the upload is
    in)"""
    s = _commit_stack(stack, {"early": True} if mid_upload else {},
                      timeout="5s")
    h0 = hits(s)
    sock = _raw_post(s, whole=not mid_upload)
    a = s.agents[0]
    st = wait_stats(a, lambda d: d.get("verdicts", 0) >= 1)
    assert st.get("verdicts", 0) >= 1, st
    a.kill()
    _agent_gone(s)
    if mid_upload:
        sock.sendall(b"inal")
    code, _, body = _read_all(sock)
    _fails_closed(s, code, body, "down", h0)


@pytest.mark.parametrize("second", ["allow", "deny"])
@pytest.mark.parametrize("fail", ["close", "open"])
def test_second_verdict_during_req_replacement(stack, fail, second):
    """a body-stream verdict, then a second VERDICT on the same stream
    before the replacement's LAST: a protocol error (err=proto), never
    applied as a verdict.  The agent gets an ABORT for the stream and
    the fail-close 503 answers under either fail mode: a second deny
    under fail open must not turn into the original body going
    upstream, a second allow's hdr-set is not applied.  The next
    request is served on the same agent conn"""
    v2 = ({"action": "allow", "hdr_set": {"x-second": "1"}}
          if second == "allow" else {"action": "deny", "status": 403})
    # a late verdict would be retried: a second NOTIFY and ABORT
    s = _commit_stack(stack, {"verdict2": v2,
                              "stream_body": "REPLACED-REQ-BODY"},
                      fail=fail, timeout="5s")
    conns = s.agents[0].fresh_stats()["conns"]
    h0 = hits(s)
    st, _, body = _post(s)
    assert st == 503, body[:200]
    assert b"REPLACED-REQ-BODY" not in body, body[:200]

    def logged(log):
        return any(ln.startswith("503 act=") and "err=proto" in ln
                   for ln in log.splitlines())
    log = s.wait_log(logged)
    assert logged(log), log
    assert hits(s) == h0, "the request went upstream"
    assert "request verdict from" in s.error_log()
    assert "during a streamed replacement" in s.error_log()
    if fail == "open":
        assert "fail open overridden" in s.error_log()
    st_ = wait_stats(s.agents[0], lambda d: d["aborts"] >= 1)
    assert st_.get("aborts", 0) == 1, st_
    st, _, body = s.request("/ok", method="POST", data=b"next",
                            headers={"content-type": "text/plain"})
    assert st == 200 and json.loads(body)["body"] == "next"
    assert s.agents[0].fresh_stats()["conns"] == conns, "agent reconnected"


def test_second_verdict_mid_upload_fails_closed(stack):
    """the body-stream verdict lands while the upload is in flight and
    carries a req-body too; a second VERDICT then fails the stream
    (fail open).  Neither the req-body (the streamed body supersedes
    it) nor the original body goes upstream: the 503 answers"""
    s = _commit_stack(stack, {"early": True,
                              "verdict2": {"action": "allow"}},
                      verdict={"action": "allow", "body_stream": True,
                               "req_body": "VERDICT-BODY"},
                      timeout="5s")
    h0 = hits(s)
    sock = _raw_post(s)
    # both verdicts land while the rest of the body is held back
    st = wait_stats(s.agents[0], lambda d: d["aborts"] >= 1)
    assert st.get("aborts", 0) == 1, st
    sock.sendall(b"inal")
    code, _, body = _read_all(sock)
    assert b"VERDICT-BODY" not in body, body[:200]
    _fails_closed(s, code, body, "proto", h0)
    assert "during a streamed replacement" in s.error_log()


def test_uncaptured_req_replacement_fails_closed(stack):
    """xngin_body_inspect off: the engine does not capture the body, so
    a streamed replacement that completes cannot be put in place.  The
    verdict voided the original all the same: the 503 answers
    ($xngin_error repl) instead of the original body going upstream"""
    rules = _commit_rules({"stream_body": "REPLACED-REQ-BODY"})
    s = stack(agents_rules=[rules], fail="open", loglevel="info",
              loc_blocks=PLAIN, loc_extra="xngin_body_replace on;").start()
    h0 = hits(s)
    st, _, body = _post(s)
    _fails_closed(s, st, body, "repl", h0)
    assert "cannot be applied" in s.error_log()


FALLBACK = ("location = /__hits__ { proxy_pass http://backend; }\n"
            "location @fallback { proxy_pass http://backend; }\n")

COMMITTED_FAILS = {
    # the whole body is in when the replacement stalls: xngin_timeout
    "stall": ({}, "xngin_body_inspect on; ", {"timeout": "500ms"}, False),
    # the conn is lost while the upload is in flight: body_post decides
    "lost-mid-upload": ({"early": True}, "xngin_body_inspect on; ",
                        {"timeout": "5s"}, True),
    # the body was never captured: the replacement cannot be put in
    "uncaptured": ({"stream_body": "REPLACED-REQ-BODY"},
                   "xngin_body_inspect off; ", {}, False),
}

@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("how", list(COMMITTED_FAILS))
def test_committed_fail_error_page_gets_no_original_body(stack, how, fail):
    """`error_page 503 = @fallback` with a proxy_pass there: a failed
    committed replacement answers the 503 as it is, and the hop never
    takes the body the agent voided to an upstream"""
    behavior, inspect, kw, mid_upload = COMMITTED_FAILS[how]
    s = stack(agents_rules=[_commit_rules(behavior)], fail=fail,
              loglevel="info", loc_blocks=FALLBACK,
              loc_extra=inspect + "xngin_body_replace on; "
                        "error_page 503 = @fallback;", **kw).start()
    h0 = hits(s)
    sock = _raw_post(s, whole=not mid_upload)
    if how == "lost-mid-upload":
        a = s.agents[0]
        st = wait_stats(a, lambda d: d.get("verdicts", 0) >= 1)
        assert st.get("verdicts", 0) >= 1, st
        a.kill()
        _agent_gone(s)
        sock.sendall(b"inal")
    code, _, body = _read_all(sock)
    assert code == 503, (code, body[:300])
    assert b"orig" not in body, body[:300]
    assert hits(s) == h0, "error_page took the original body upstream"


def test_committed_fail_mid_read_413_gets_no_hop(stack):
    """an early body-stream verdict, then the chunked upload grows past
    xngin_body_max: the 413 answers as it is, and `error_page 413 =
    @fallback` does not take the body read so far to an upstream"""
    s = stack(agents_rules=[_commit_rules({"early": True})],
              fail="open", loglevel="info", loc_blocks=FALLBACK,
              loc_extra="xngin_body_inspect on; xngin_body_replace on; "
                        "xngin_body_max 1k; error_page 413 = @fallback;",
              timeout="5s").start()
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    sock.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                 b"Content-Type: text/plain\r\n"
                 b"Transfer-Encoding: chunked\r\n\r\n" + chunk(b"orig"))
    st = wait_stats(s.agents[0], lambda d: d.get("verdicts", 0) >= 1)
    assert st.get("verdicts", 0) >= 1, st
    try:
        sock.sendall(chunk(b"x" * 2000) + b"0\r\n\r\n")
    except OSError:
        pass
    code, _, body = _read_all(sock)
    assert code == 413, (code, body[:300])
    assert b"orig" not in body, body[:300]
    assert hits(s) == h0, "error_page took the original body upstream"


@pytest.mark.parametrize("fail", ["close", "open"])
def test_committed_fail_mid_upload_not_offered_to_response(stack, fail):
    """the request agent's conn is lost after an early body-stream
    verdict, mid-upload: the 503 body_post decides is
    the module's own answer, so a healthy response agent never gets it
    and cannot rewrite it"""
    req = _commit_rules({"early": True})
    resp = {"default": {"action": "allow"}, "rules": [], "res_rules": [],
            "res_default": {"action": "deny", "status": 418,
                            "body": "REWRITTEN"}}
    s = stack(agents_rules=[req, resp], fail=fail, loglevel="info",
              extra_groups={"areq": [0], "resp": [1]},
              loc_group="xngin_group areq;", loc_blocks=PLAIN,
              loc_extra="xngin_body_inspect on; xngin_body_replace on; "
                        "xngin_response on; xngin_response_group resp;",
              timeout="5s").start()
    h0 = hits(s)
    sock = _raw_post(s)
    a = s.agents[0]
    st = wait_stats(a, lambda d: d.get("verdicts", 0) >= 1)
    assert st.get("verdicts", 0) >= 1, st
    a.kill()
    # the engine sees the conn close at once (EOF on its socket)
    time.sleep(1.0)
    sock.sendall(b"inal")
    code, _, body = _read_all(sock)
    assert b"REWRITTEN" not in body, (code, body[:200])
    _fails_closed(s, code, body, "down", h0, fail)
    time.sleep(0.7)
    assert s.agents[1].fresh_stats().get("res_notifies", 0) == 0


@pytest.mark.parametrize("fail", ["close", "open"])
def test_req_replacement_stall_mid_upload_times_out(stack, fail):
    """an early body-stream verdict, then no replacement frame, while
    the client is slow to send the rest: xngin_timeout still bounds the
    replacement (the agent gets its ABORT and the slot goes before the
    upload ends), and the 503 answers once the upload is in"""
    s = _commit_stack(stack, {"early": True}, fail=fail, timeout="300ms")
    h0 = hits(s)
    sock = _raw_post(s)
    a = s.agents[0]
    st = wait_stats(a, lambda d: d.get("verdicts", 0) >= 1)
    assert st.get("verdicts", 0) >= 1, st
    # the upload is still in flight: well past xngin_timeout
    st = wait_stats(a, lambda d: d.get("aborts", 0) >= 1)
    assert st.get("aborts", 0) == 1, st
    sock.sendall(b"inal")
    code, _, body = _read_all(sock)
    _fails_closed(s, code, body, "timeout", h0, fail)


def test_chain_stops_after_failed_req_replacement(stack):
    """step 1 answers body-stream and never streams the replacement:
    xngin_timeout fails the step.  Its decision voided the original
    body, so fail open does not move the chain on: step 2 would inspect
    and could pass the original.  The 503 answers and step 2 is never
    notified"""
    step1 = {"default": {"action": "allow", "body_stream": True,
                         "req_body": "STEP1-BODY"},
             "rules": []}
    step2 = {"default": {"action": "allow", "hdr_set": {"x-step2": "1"}},
             "rules": []}
    s = stack(agents_rules=[step1, step2], fail="open", timeout="500ms",
              loglevel="info", loc_blocks=PLAIN,
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    h0 = hits(s)
    st, _, body = _post(s)
    assert b"STEP1-BODY" not in body, body[:200]
    _fails_closed(s, st, body, "timeout", h0)
    assert s.agents[1].fresh_stats().get("notifies", 0) == 0
    assert "during a streamed replacement" not in s.error_log()


def test_chain_step_after_completed_req_replacement_fails_open(stack):
    """step 1 streams its replacement to the end; step 2 then times out
    under fail open.  The replacement is in place, so fail open passes
    it upstream: the committed decision ended with the replacement"""
    step1 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": {"action": "allow", "body_stream": True},
         "behavior": {"stream_body": "STEP1-REPLACED"}}]}
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"}, "verdict": {"action": "allow"},
         "behavior": {"drop": True}}]}
    s = stack(agents_rules=[step1, step2], fail="open", timeout="500ms",
              loglevel="info",
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    st, _, body = _post(s)
    assert st == 200, body[:200]
    assert json.loads(body)["body"] == "STEP1-REPLACED"
    assert "fail open overridden" not in s.error_log()
    log = s.wait_log("err=timeout")
    assert "err=timeout" in log, log


# ---- error_page hop after a failed body read ----

# the first chunk is read and saved on its own; the second read fails
GOOD_CHUNK = b"10\r\n" + b"A" * 16 + b"\r\n"
FAILING = {"400": b"zz\r\nbad\r\n",
           "413": b"20\r\n" + b"B" * 32 + b"\r\n0\r\n\r\n"}


def _hop_stack(stack, tmp_path, extra="", **kw):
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
                 extra_groups={"hop": [1]}, loc_blocks=loc, **kw).start()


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
    the NOTIFY and on the last BODY frame, not as a complete body.
    freenginx drops the saved prefix on a failed read: the NOTIFY
    flags the body truncated and no body goes out."""
    s = _hop_stack(stack, tmp_path)
    got = _send_parts(s.listen_port, b"/u/x", [GOOD_CHUNK, FAILING[status]])
    assert got.startswith(b"HTTP/1.1 " + status.encode()), got[:60]
    assert got.endswith(b"hop\n"), got[-60:]
    # the hop target's step is sync: its NOTIFY and BODY were in
    # before the hop page came back
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"].get("body-truncated") is True
    if stacklib.IS_FREENGINX:
        assert stats.get("bodies", 0) == 0, stats
        assert stats.get("body_trunc", 0) == 0, stats
        assert not stats.get("last_body"), stats
        return
    assert stats.get("body_trunc", 0) == 1, stats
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


@pytest.mark.skipif(not stacklib.HAVE_H2 or not stacklib.HAVE_CURL_H2,
                    reason="needs http_v2_module and curl with HTTP/2")
def test_error_page_hop_h2_over_max_sends_no_body(stack, tmp_path):
    """h2: DATA past client_max_body_size fails the read (413) before
    any of it is saved, and error_page hops into an inspected location.
    Its agent gets a NOTIFY flagged body-truncated and no BODY: the
    refused DATA is not the body."""
    s = _hop_stack(stack, tmp_path, srv_extra="http2 on;")
    rc = subprocess.run(
        ["curl", "-s", "--http2-prior-knowledge",
         "-w", "%{http_code} %{http_version}", "-H", "Content-Length:",
         "-H", "Transfer-Encoding:", "--data-binary", "@-",
         s.url("/u/x")],
        input=b"h2-body-" * 8, capture_output=True, timeout=10)
    assert rc.stdout == b"hop\n413 2", rc
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"].get("body-truncated") is True, stats
    assert stats.get("bodies", 0) == 0, stats
    assert not stats.get("last_body"), stats


# ---- error_page hop never forwards raw request bytes ----

class _Recorder:
    """A keepalive upstream that keeps every byte nginx sends on each
    conn.  It frames requests by Content-Length alone and answers each
    one without closing, so bytes past a declared body are taken as
    the next request, as a real keepalive backend takes them.  With
    answer=False it answers nothing and closes the conn once the
    terminating chunk of a chunked request is in: nginx fails the
    request with 502."""

    def __init__(self, answer=True):
        self.answer = answer
        self.errors = []        # (error, conn bytes): bad Content-Length
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.conns = []         # bytearray per accepted conn
        self.last = time.monotonic()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        buf = bytearray()
        self.conns.append(buf)
        self.last = time.monotonic()
        answered = 0
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
                self.last = time.monotonic()
                if not self.answer:
                    if b"\r\n0\r\n\r\n" in buf:
                        break
                    continue
                n = len(_split_requests(bytes(buf))[0])
                for _ in range(answered, n):
                    c.sendall(b"HTTP/1.1 200 OK\r\n"
                              b"Content-Length: 2\r\n\r\nok")
                answered = n
        except ValueError as e:
            self.errors.append((repr(e), bytes(buf)))
        except OSError:
            pass
        finally:
            c.close()

    def settled(self, idle=0.3, limit=3.0):
        """the bytes of every conn once nothing arrived for `idle`"""
        idled = stacklib.poll(lambda: time.monotonic() - self.last,
                              lambda t: t >= idle, limit)
        assert idled >= idle, "recorder never went idle"
        assert not self.errors, self.errors
        return [bytes(b) for b in self.conns]

    def close(self):
        # close() alone does not wake the accept() thread on Linux
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def _split_requests(raw):
    """[(head, body)] framed by Content-Length (a body short of it is
    taken as it is), and the bytes after the last complete head.  A
    chunked head takes every byte after it as its body: after a failed
    unbuffered read stock nginx sends the hop's body unframed under
    Transfer-Encoding: chunked"""
    reqs, pos = [], 0
    while True:
        end = raw.find(b"\r\n\r\n", pos)
        if end < 0:
            return reqs, raw[pos:]
        head = raw[pos:end]
        n = 0
        for ln in head.split(b"\r\n")[1:]:
            k, _, v = ln.partition(b":")
            k = k.strip().lower()
            if k == b"content-length":
                n = int(v.strip() or 0)
            elif k == b"transfer-encoding":
                n = len(raw) - end - 4
        reqs.append((head, raw[end + 4:end + 4 + n]))
        pos = end + 4 + n


# marks every byte of the client's body that is not decoded body data
MARK = b"SMUGGLED"
# an invalid chunk size line that is also a complete request
SMUGGLE = b"GET /" + MARK + b" HTTP/1.1\r\nHost: x\r\n\r\n"
# one valid chunk whose wire bytes fill a 1k body buffer exactly
FILL_1K = b"3f9\r\n" + b"A" * 0x3f9 + b"\r\n"
# a first chunk over the limit, nothing saved before it
OVER = b"100\r\n" + MARK * 32 + b"\r\n0\r\n\r\n"

# proxying to a keepalive recorder, Host pinned so the lanes compare
UP = ('proxy_http_version 1.1; proxy_set_header Connection ""; '
      'proxy_set_header Host x; proxy_read_timeout 2s;')


def _inspected(extra=""):
    """an origin that reads the body for its agent and hops when nginx
    fails the read"""
    return ("xngin_enable on; xngin_group waf; xngin_timeout 3s; "
            "xngin_body_inspect on; " + extra +
            " error_page 400 413 = {target}; proxy_pass http://backend;")


# the module raises client_body_buffer_size to xngin_body_max, so the
# cap comes down too; the body past it passes uninspected
SPILL = _inspected("xngin_body_max 1k; xngin_body_uninspectable pass; "
                   "client_body_buffer_size 1k;")

# an unbuffered origin proxying to `closer`
UNBUF = ("proxy_request_buffering off; proxy_next_upstream off; " + UP +
         " error_page {codes} = {{target}}; proxy_pass http://closer;")

# one client write of valid chunk data past the 8k a chunked read asks
# for at a time (large_client_header_buffers), then a bad size line:
# with room in the body buffer (no flush) nginx reads it in two passes
# of one read call, the first saves its data in rb->bufs, the second
# fails
MID = b"3000\r\n" + b"B" * 0x3000 + b"\r\n" + SMUGGLE

# trigger -> (origin location directives, body parts after the head,
# the byte the control's hop forwards as its whole body, if any: that
# rb->bufs held a piece of the body, so the trigger hit its case;
# freenginx clears rb->bufs on a failed read and forwards none)
RAW_HOP = {
    # bad chunk size before the first chunk is saved: nginx 400
    "bad_chunk_400": (_inspected(), [SMUGGLE], None),
    # first chunk over client_max_body_size: nginx 413
    "over_max_413": (_inspected("client_max_body_size 40;"), [OVER],
                     None),
    # valid chunks spilled to a temp file past client_body_buffer_size
    # (nginx empties rb->bufs and reuses rb->buf), then a bad one
    "spill_400": (SPILL, [FILL_1K, FILL_1K, SMUGGLE], None),
    # a spill, then a chunk saved in rb->bufs by a read of its own,
    # then a bad one: rb->bufs holds only that chunk, from the middle
    # of the body, while its start sits in the temp file
    "spill_tail_400": (SPILL, [FILL_1K, b"10\r\n" + b"B" * 16 + b"\r\n",
                               SMUGGLE], b"B"),
    # the module's own mid-read 413 (xngin_body_uninspectable deny):
    # the decoder stops at the last chunk, so what the client sent
    # after it in the same read (here a pipelined request) stays in
    # rb->buf
    "xngin_413": (_inspected("xngin_body_max 64;"), [OVER + SMUGGLE],
                  None),
    # a successful unbuffered read: the upstream sent the body and
    # emptied rb->bufs, then failed (502); the pipelined request read
    # with the last chunk stays in rb->buf
    "unbuffered_502": (UNBUF.format(codes="502"),
                       [b"5\r\nhello\r\n0\r\n\r\n" + SMUGGLE], None),
    # an unbuffered read that fails mid-upload (400) after the upstream
    # took the first chunk: rb->bufs holds what the failing read call
    # saved before the bad size line, from the middle of the body
    "unbuffered_mid_400": ("client_body_buffer_size 64k; "
                           + UNBUF.format(codes="400"),
                           [b"5\r\nhello\r\n", MID], b"B"),
}


def _raw_hop_stack(stack, recs, origin):
    """/u/ and /c/ read the body the same way and hop on its failure
    to a proxying location: @hop inspects the body on an agent of its
    own, @plain (the control) does not.  Each proxies to its own
    keepalive recorder; `closer` fails what it gets."""
    main = "".join(f"upstream rec_{n} {{ server 127.0.0.1:{r.port}; "
                   f"keepalive 2; }}\n" for n, r in recs.items()
                   if n != "closer")
    main += f"upstream closer {{ server 127.0.0.1:{recs['closer'].port}; }}\n"
    loc = "".join(
        f"location /{lane}/ {{ {origin.format(target=target)} }}\n"
        for lane, target in (("u", "@hop"), ("c", "@plain")))
    loc += (f"location @hop {{ xngin_enable on; xngin_group hop; "
            f"xngin_timeout 3s; xngin_body_inspect on; {UP} "
            f"proxy_pass http://rec_u; }}\n"
            f"location @plain {{ {UP} proxy_pass http://rec_c; }}\n")
    # the hop agent is a backup in waf: waf picks never reach it
    return stack(agents_rules=[ALLOW, ALLOW], extra_groups={"hop": [1]},
                 server_suffix=["", " backup"], main_extra=main,
                 loc_blocks=loc).start()


@pytest.mark.parametrize("trigger", list(RAW_HOP))
def test_error_page_hop_forwards_no_raw_body_bytes(stack, trigger):
    """rb->bufs holds no body, or not the body from its start, while
    rb->buf holds raw wire bytes: chunk framing, data never decoded,
    or bytes past the last chunk.  error_page hops into a location
    that inspects the body and proxies it to a keepalive upstream.
    None of those bytes may reach the agent as body or the upstream
    after the request, where they would be a second request nobody
    inspected: the hop's agent gets a NOTIFY flagged body-truncated
    and no BODY, and the upstream gets exactly the bytes the control
    hop without xngin sends (stock nginx may declare a length it does
    not send: not checked here)."""
    origin, parts, tail = RAW_HOP[trigger]
    recs = {"u": _Recorder(), "c": _Recorder(),
            "closer": _Recorder(answer=False)}
    try:
        s = _raw_hop_stack(stack, recs, origin)
        got = {lane: _send_parts(s.listen_port, b"/%s/x" % lane.encode(),
                                 parts)
               for lane in ("c", "u")}
        raw = {lane: recs[lane].settled() for lane in ("c", "u")}
    finally:
        for r in recs.values():
            r.close()
    for lane in ("c", "u"):
        assert got[lane].startswith(b"HTTP/1.1 200"), (lane,
                                                       got[lane][:200])
    if trigger.startswith("spill"):
        # each lane spilled: the warning names its request
        spilled = [ln for ln in s.error_log().splitlines()
                   if "buffered to a temporary file" in ln]
        for lane in ("c", "u"):
            assert any(f'"POST /{lane}/x ' in ln for ln in spilled), \
                (lane, spilled)
    # the control: stock nginx forwards one request, nothing raw
    assert len(raw["c"]) == 1, raw["c"]
    reqs, rest = _split_requests(raw["c"][0])
    assert len(reqs) == 1 and rest == b"", raw["c"]
    assert MARK not in raw["c"][0], raw["c"]
    if tail is not None and not stacklib.IS_FREENGINX:
        # rb->bufs held a piece of the body when the read failed
        body = reqs[0][1]
        assert body and body == tail * len(body), raw["c"]
    hop = b"".join(raw["u"])
    assert MARK not in hop, hop
    assert hop == raw["c"][0].replace(b" /c/x ", b" /u/x ", 1), hop
    # the hop's step is sync: its NOTIFY (and any BODY) was in before
    # the upstream saw the request
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"]["uri"] == "/u/x", stats["last_notify"]
    assert stats["last_notify"].get("body-truncated") is True, stats
    assert stats.get("bodies", 0) == 0, stats
    assert stats.get("body_trunc", 0) == 0, stats
    assert not stats.get("last_body"), stats


@pytest.mark.parametrize("codes,parts", [
    ("400", [b"5\r\nhello\r\n", MID]),
    ("502", [b"5\r\nhello\r\n0\r\n\r\n"])], ids=["mid_400", "done_502"])
def test_second_hop_after_unbuffered_failure_sends_no_body(stack, codes,
                                                           parts):
    """An unbuffered read fails mid-upload with a piece from the middle
    of the body in rb->bufs (or completes, and the upstream that took
    the body away fails).  error_page hops to a location without
    xngin whose buffered proxy resets request_body_no_buffering and
    fails (502), and a second error_page hops into an inspected
    location.  Its agent still gets no body: the piece is not the
    body's start, and an emptied rb->bufs is not an empty body."""
    recs = {"closer": _Recorder(answer=False), "u": _Recorder()}
    down = stacklib.free_port()
    try:
        main = (f"upstream closer {{ server 127.0.0.1:"
                f"{recs['closer'].port}; }}\n"
                f"upstream rec_u {{ server 127.0.0.1:{recs['u'].port}; "
                f"keepalive 2; }}\n")
        loc = ("location /u/ { recursive_error_pages on; "
               "client_body_buffer_size 64k; "
               + UNBUF.format(codes=codes).format(target="@relay")
               + " }\n"
               "location @relay { recursive_error_pages on; "
               "proxy_next_upstream off; error_page 502 = @hop; " + UP +
               f" proxy_pass http://127.0.0.1:{down}; }}\n"
               "location @hop { xngin_enable on; xngin_group hop; "
               "xngin_timeout 3s; xngin_body_inspect on; " + UP +
               " proxy_pass http://rec_u; }\n")
        s = stack(agents_rules=[ALLOW, ALLOW], extra_groups={"hop": [1]},
                  server_suffix=["", " backup"], main_extra=main,
                  loc_blocks=loc).start()
        got = _send_parts(s.listen_port, b"/u/x", parts)
        raw = recs["u"].settled()
    finally:
        for r in recs.values():
            r.close()
    assert got.startswith(b"HTTP/1.1 200"), got[:200]
    hop = b"".join(raw)
    assert MARK not in hop, hop
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats["last_notify"]["uri"] == "/u/x", stats["last_notify"]
    assert stats["last_notify"].get("body-truncated") is True, stats
    assert stats.get("bodies", 0) == 0, stats
    assert not stats.get("last_body"), stats


def test_hop_after_unbuffered_failure_chain_inspects_replacement(stack):
    """An unbuffered upstream took the body and failed (502); the
    error_page hop inspects in a two-step chain.  Step 1 gets no body
    (the upstream has it) and installs a replacement; step 2 inspects
    that replacement as a complete body, and the upstream gets it.
    freenginx drops the body of an unbuffered read at every later read
    call (the hop's proxy included): its upstream gets none."""
    recs = {"closer": _Recorder(answer=False), "u": _Recorder()}
    repl = {"default": {"action": "allow", "req_body": "REPLACED"},
            "rules": []}
    try:
        main = (f"upstream closer {{ server 127.0.0.1:"
                f"{recs['closer'].port}; }}\n"
                f"upstream rec_u {{ server 127.0.0.1:{recs['u'].port}; "
                f"keepalive 2; }}\n")
        loc = ("location /u/ { "
               + UNBUF.format(codes="502").format(target="@hop") + " }\n"
               "location @hop { xngin_enable on; xngin_group s1; "
               "xngin_group s2; xngin_timeout 3s; xngin_body_inspect on; "
               "xngin_body_replace on; " + UP +
               " proxy_pass http://rec_u; }\n")
        s = stack(agents_rules=[repl, ALLOW],
                  extra_groups={"s1": [0], "s2": [1]},
                  server_suffix=["", " backup"], main_extra=main,
                  loc_blocks=loc).start()
        got = _send_parts(s.listen_port, b"/u/x",
                          [b"5\r\nhello\r\n0\r\n\r\n"])
        raw = recs["u"].settled()
    finally:
        for r in recs.values():
            r.close()
    assert got.startswith(b"HTTP/1.1 200"), got[:200]
    reqs, rest = _split_requests(b"".join(raw))
    assert len(reqs) == 1 and rest == b"", raw
    assert reqs[0][1] == (b"" if stacklib.IS_FREENGINX else b"REPLACED"), \
        raw
    first = s.agents[0].fresh_stats()
    assert first["last_notify"].get("body-truncated") is True, first
    assert first.get("bodies", 0) == 0, first
    second = s.agents[1].fresh_stats()
    assert second.get("notifies", 0) == 1, second
    assert "body-truncated" not in second["last_notify"], second
    assert second.get("body_trunc", 0) == 0, second
    assert second["last_body"] == "REPLACED", second


# ---- a read still open when a hop installs a replacement ----

REPL = {"default": {"action": "allow", "req_body": "REPLACED"},
        "rules": []}
# step 2 holds its verdict: the window for the client's late bytes.
# A verdict that came first would answer before them: the tests check
# no answer is out when they send, so a slow run fails loudly
SLOW = {"default": {"action": "allow"},
        "rules": [{"match": {"uri_contains": "/u/"},
                   "verdict": {"action": "allow"},
                   "behavior": {"delay_ms": 4000}}]}
# the origin's own agent answers deny on the NOTIFY, mid-upload
EARLY_DENY = {"default": {"action": "allow"},
              "rules": [{"match": {"uri_contains": "/u/"},
                         "verdict": {"action": "deny", "status": 403},
                         "behavior": {"early": True}}]}

# origin -> how the read is left open when error_page hops: an
# unbuffered read whose upstream refuses the connection (502), or the
# module's own read cut short by an early deny under upload_drain off
OPEN_READ = {
    "unbuffered_502": ("proxy_request_buffering off; "
                       "proxy_next_upstream off; error_page 502 = @hop; "
                       + UP + " proxy_pass http://127.0.0.1:{down};"),
    "early_deny_403": ("xngin_enable on; xngin_group waf; "
                       "xngin_timeout 3s; xngin_body_inspect on; "
                       "xngin_upload_drain off; error_page 403 = @hop; "
                       + UP + " proxy_pass http://127.0.0.1:{down};"),
}


def _open_read_stack(stack, rec, origin, **kw):
    """/u/ leaves the body read open and hops to @hop, a two-step chain
    whose step 1 replaces the body and whose step 2 is slow"""
    down = stacklib.free_port()
    main = (f"upstream rec_u {{ server 127.0.0.1:{rec.port}; "
            f"keepalive 2; }}\n")
    loc = ("location /u/ { " + OPEN_READ[origin].format(down=down)
           + " }\n"
           "location @hop { xngin_enable on; xngin_group s1; "
           "xngin_group s2; xngin_timeout 8s; xngin_body_inspect on; "
           "xngin_body_replace on; " + UP + " proxy_pass http://rec_u; }\n")
    return stack(agents_rules=[EARLY_DENY, REPL, SLOW],
                 extra_groups={"s1": [1], "s2": [2]},
                 server_suffix=["", " backup", " backup"], main_extra=main,
                 loc_blocks=loc, **kw).start()


def _step2_waits(s):
    """step 2 has its NOTIFY: step 1's replacement is installed"""
    st = stacklib.poll(lambda: s.agents[2].fresh_stats(),
                       lambda x: x.get("notifies", 0) >= 1, 3.0)
    assert st.get("notifies", 0) >= 1, st


def _assert_replacement_alone(s, rec, origin):
    raw = rec.settled()
    hop = b"".join(raw)
    assert MARK not in hop, hop
    reqs, rest = _split_requests(hop)
    assert len(reqs) == 1 and rest == b"", raw
    # freenginx drops the body of an unbuffered read at the hop's read
    dropped = stacklib.IS_FREENGINX and origin == "unbuffered_502"
    assert reqs[0][1] == (b"" if dropped else b"REPLACED"), raw
    second = s.agents[2].fresh_stats()
    assert second.get("notifies", 0) == 1, second
    assert second["last_body"] == "REPLACED", second
    assert "exited on signal" not in s.error_log()


def _h2_post_head(sid, path):
    """HEADERS for an h2c POST without content-length, the stream left
    open for DATA"""
    block = (h2fp.idx(3) + h2fp.idx(6)            # :method POST, http
             + h2fp.lit_name_ref(h2fp.IDX_PATH, path)
             + h2fp.lit_name_ref(h2fp.IDX_AUTHORITY, "x"))
    return h2fp.frame(h2fp.HEADERS, 0x4, sid, block)


def _frames(data):
    """[(type, flags, sid)] of the whole frames in data"""
    out, off = [], 0
    while off + 9 <= len(data):
        ln = int.from_bytes(data[off:off + 3], "big")
        if off + 9 + ln > len(data):
            break
        out.append((data[off + 3], data[off + 4],
                    int.from_bytes(data[off + 5:off + 9], "big")
                    & 0x7FFFFFFF))
        off += 9 + ln
    return out


def _drain(sock, secs, until=None):
    got = b""
    sock.settimeout(0.1)
    t0 = time.monotonic()
    while time.monotonic() - t0 < secs:
        try:
            d = sock.recv(65536)
        except socket.timeout:
            if until and until(got):
                break
            continue
        if not d:
            break
        got += d
    return got


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="needs http_v2_module")
@pytest.mark.parametrize("origin", list(OPEN_READ))
def test_h2_data_after_hop_replacement_is_not_body(stack, origin):
    """h2: the body read is still open when error_page hops into a
    two-step chain, and step 1 installs a replacement.  The client
    sends DATA while step 2 waits: nginx pushes DATA into the request
    body as it arrives, whoever reads it.  The replacement is the whole
    body: the DATA reaches neither the upstream nor the agent, and the
    worker survives it (the replacement once left rb->buf NULL under
    the DATA path: SIGSEGV)."""
    rec = _Recorder()
    try:
        s = _open_read_stack(stack, rec, origin, srv_extra="http2 on;")
        sock = h2fp.connect("127.0.0.1", s.listen_port, use_ssl=False)
        try:
            sock.sendall(h2fp.PREFACE + h2fp.settings_frame([])
                         + h2fp.settings_frame([], ack=True)
                         + _h2_post_head(1, "/u/x"))
            if origin == "early_deny_403":
                sock.sendall(h2fp.frame(h2fp.DATA, 0, 1, b"x" * 16))
            _step2_waits(s)
            got = _drain(sock, 0.2)
            # step 2 still holds the request: no answer on stream 1 yet
            assert not any(t in (h2fp.HEADERS, h2fp.RST) and sid == 1
                           for t, _, sid in _frames(got)), got
            sock.sendall(h2fp.frame(h2fp.DATA, 0x1, 1,
                                    MARK + b" " + SMUGGLE))
            got += _drain(sock, 8, lambda g: (h2fp.DATA, 0x1, 1)
                          in _frames(g))
        finally:
            sock.close()
        frames = _frames(got)
        assert (h2fp.HEADERS, 0x4, 1) in frames, frames
        assert (h2fp.DATA, 0x1, 1) in frames, frames
        _assert_replacement_alone(s, rec, origin)
    finally:
        rec.close()


@pytest.mark.parametrize("origin", list(OPEN_READ))
def test_h1_bytes_after_hop_replacement_are_not_body(stack, origin):
    """The same hop over HTTP/1.1: the client sends the rest of its
    chunked body and a pipelined request while step 2 waits.  The
    upstream gets the replacement alone, never those bytes, and the
    connection closes after the answer instead of taking them for the
    next request."""
    rec = _Recorder()
    try:
        s = _open_read_stack(stack, rec, origin)
        sock = socket.create_connection(("127.0.0.1", s.listen_port),
                                        timeout=5)
        try:
            sock.sendall(b"POST /u/x HTTP/1.1\r\nHost: x\r\n"
                         b"Transfer-Encoding: chunked\r\n\r\n"
                         b"5\r\nhello\r\n")
            _step2_waits(s)
            got = _drain(sock, 0.2)
            assert got == b"", got
            tail = MARK + b" " + SMUGGLE
            sock.sendall(b"%x\r\n" % len(tail) + tail + b"\r\n0\r\n\r\n"
                         + SMUGGLE)
            got = _drain(sock, 8)
        finally:
            sock.close()
        resps, rest = split_responses(got)
        assert [r[0] for r in resps] == [200] and rest == b"", got
        _assert_replacement_alone(s, rec, origin)
        # the pipelined request never ran as one
        assert "/SMUGGLED" not in s.access_log(), s.access_log()
    finally:
        rec.close()


# ---- invalid chunked body on the module's own answers ----

# the body is invalid from its first byte: nginx's discard (or read)
# fails it at once with 400 and turns keepalive off
BAD_CHUNKED = (b"POST /evil HTTP/1.1\r\nHost: x\r\n"
               b"Transfer-Encoding: chunked\r\n\r\nzz\r\n")

# a valid chunk over client_max_body_size 16: only a body read (the
# inspection read, or the upstream's) fails it, with 413
BIG_CHUNKED = (b"POST /evil HTTP/1.1\r\nHost: x\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n"
               b"20\r\n" + b"B" * 32 + b"\r\n0\r\n\r\n")

DENY = {"action": "deny", "status": 403}
DENY_BODY = dict(DENY, body="denied body", content_type="text/plain")
VERDICTS = {"allow": ({"action": "allow"}, {}),
            "deny": (DENY, {}),
            "deny_body": (DENY_BODY, {}),
            "deny_444": ({"action": "deny", "status": 444}, {}),
            # no verdict: xngin_fail close answers after the timeout
            "fail": ({"action": "allow"}, {"drop": True})}
INSPECT = "xngin_body_inspect on; client_max_body_size 16;"


def _evil(verdict, **behavior):
    r = {"match": {"uri_contains": "/evil"}, "verdict": verdict}
    if behavior:
        r["behavior"] = behavior
    return {"default": {"action": "allow"}, "rules": [r]}


def _exchange(port, data, limit=4.0):
    """Send data, read until the server closes.  Fails at `limit`
    seconds instead of waiting for the client timeout."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=limit)
    t0 = time.monotonic()
    got = b""
    try:
        sock.sendall(data)
        while True:
            d = sock.recv(65536)
            if not d:
                break
            got += d
            if time.monotonic() - t0 > limit:
                pytest.fail("no close after %.1fs: %r" % (limit, got[:80]))
    except socket.timeout:
        pytest.fail("no answer/close after %.1fs: %r" % (limit, got[:80]))
    except ConnectionResetError:
        pass
    finally:
        sock.close()
    return got


def _logged(s, status, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(ln.startswith(status + " ")
               for ln in s.access_log().splitlines()):
            return True
        time.sleep(0.05)
    return False


def _bad_body_stack(stack, path):
    if path == "ban":
        ban = {"default": {"action": "allow"}, "rules": [
            {"match": {"uri_contains": "/ban"}, "verdict": {"action": "allow"},
             "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                      "ttl": 60}}}]}
        s = stack(agents_rules=[ban]).start()
        assert s.request("/ban")[0] == 200
        deadline = time.monotonic() + 3.0
        while s.request("/")[0] != 403:
            assert time.monotonic() < deadline, "ban never applied"
            time.sleep(0.05)
        return s
    if path.startswith("cached_"):
        v = VERDICTS[path[len("cached_"):]][0]
        s = stack(agents_rules=[_evil(dict(v, cache_ttl=60))],
                  main_extra="xngin_cache_zone vc:1m;",
                  loc_extra="xngin_cache_key $remote_addr;").start()
        assert s.request("/evil")[0] == 403
        return s
    kw = {}
    if path.startswith("inspect_"):
        kw["loc_extra"] = INSPECT
        path = path[len("inspect_"):]
    v, b = VERDICTS[path]
    if path == "fail":
        # a dropped verdict: a short timeout ends it
        kw["timeout"] = "300ms"
    return stack(agents_rules=[_evil(v, **b)], **kw).start()


# path -> what the client gets for a body nginx can't parse.  The
# module's bare statuses keep their status and turn keepalive off, as
# stock `deny` and `return 403` do; a page of its own gets the discard's
# 400, as a stock content handler does; 444 sends nothing.
BAD_BODY_ANSWER = {
    "allow": b"HTTP/1.1 400", "deny": b"HTTP/1.1 403",
    "deny_body": b"HTTP/1.1 400", "fail": b"HTTP/1.1 503",
    "deny_444": b"", "ban": b"HTTP/1.1 403",
    "cached_deny": b"HTTP/1.1 403", "cached_deny_body": b"HTTP/1.1 400",
    "inspect_allow": b"HTTP/1.1 400", "inspect_deny": b"HTTP/1.1 400",
    "inspect_deny_body": b"HTTP/1.1 400", "inspect_fail": b"HTTP/1.1 400"}


@pytest.mark.parametrize("path", list(BAD_BODY_ANSWER))
def test_invalid_chunked_body_answered_at_once(stack, path):
    """A chunked body that is invalid from its first byte.  Whichever
    path answers the request (the upstream read, the module's own deny
    with or without a page, a fail-close, an agent-pushed ban, a cached
    deny, or the body read for inspection), the client gets its answer
    at once and the connection closes: no 500, no empty close, no hang
    until the client gives up."""
    s = _bad_body_stack(stack, path)
    if path.startswith("cached_"):
        n = s.agents[0].fresh_stats()["notifies"]
    got = _exchange(s.listen_port, BAD_CHUNKED)
    want = BAD_BODY_ANSWER[path]
    if want:
        assert got.startswith(want), got[:80]
        assert b"\r\nConnection: close\r\n" in got, got[:300]
    else:
        assert got == b"", got[:80]
    status = want[9:].decode() if want else "444"
    assert _logged(s, status), s.access_log()[-400:]
    assert "client sent invalid chunked body" in s.error_log() or not want
    if path.startswith("cached_"):
        assert s.agents[0].fresh_stats()["notifies"] == n, "not a cache hit"


@pytest.mark.parametrize("path", [
    "inspect_allow", "inspect_deny", "inspect_deny_body", "inspect_fail"])
def test_chunked_body_over_max_size_answered_413(stack, path):
    """The inspection read fails a chunked body over
    client_max_body_size with 413 whatever the verdict: the client gets
    it at once.  (A declared Content-Length over the limit is refused
    before the module runs, and a discarded body is never size-checked:
    the deny paths without inspection answer their own status.)"""
    s = _bad_body_stack(stack, path)
    got = _exchange(s.listen_port, BIG_CHUNKED)
    assert got.startswith(b"HTTP/1.1 413"), got[:80]
    assert _logged(s, "413"), s.access_log()[-400:]


@pytest.mark.skipif(not stacklib.HAVE_H2 or shutil.which("curl") is None,
                    reason="needs nginx http_v2 and curl")
@pytest.mark.parametrize("path", [
    "inspect_allow", "inspect_deny", "inspect_deny_body", "inspect_fail"])
def test_h2_body_over_max_size_answered_413(stack, path):
    """h2 variant: DATA frames without a content-length, over
    client_max_body_size, read for inspection — 413 at once."""
    v, b = VERDICTS[path[len("inspect_"):]]
    s = stack(agents_rules=[_evil(v, **b)], loc_extra=INSPECT,
              srv_extra="http2 on;").start()
    rc = subprocess.run(
        ["curl", "-s", "--http2-prior-knowledge", "-o", "/dev/null",
         "-m", "4", "-w", "%{http_code} %{http_version}",
         "-H", "Content-Length:", "-H", "Transfer-Encoding:",
         "--data-binary", "@-", s.url("/evil")],
        input=b"B" * 64, capture_output=True, timeout=10)
    assert rc.stdout == b"413 2", rc
    assert _logged(s, "413"), s.access_log()[-400:]


# ---- Expect: 100-continue on the module's own answers ----

def _read_for(sock, secs):
    """whatever the server sends within `secs`; (bytes, closed)"""
    buf = b""
    deadline = time.monotonic() + secs
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return buf, False
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except socket.timeout:
            return buf, False
        except ConnectionResetError:
            return buf, True
        if not d:
            return buf, True
        buf += d


def _no_answer_yet(sock):
    """nothing arrives within a short wait, the conn stays open"""
    got, closed = _read_for(sock, 0.3)
    assert (got, closed) == (b"", False), \
        f"answered mid-upload: {got[:200]!r} closed={closed}"
    sock.settimeout(5)


@pytest.mark.parametrize("path", [
    "deny", "deny_body", "deny_444", "fail", "ban", "cached_deny",
    "cached_deny_body"])
def test_expect_continue_not_sent_before_own_answer(stack, path):
    """A client that sends `Expect: 100-continue` and waits: the
    module's answer goes out without a `100 Continue` before it, so the
    client never uploads a body the module refuses.  444 sends nothing
    and closes."""
    s = _bad_body_stack(stack, path)
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    try:
        c.sendall(b"POST /evil HTTP/1.1\r\nHost: x\r\n"
                  b"Content-Length: 100000\r\nExpect: 100-continue\r\n\r\n")
        got, closed = _read_for(c, 1.5 if path == "fail" else 1.0)
        if path == "fail" and not got:
            got, closed = _read_for(c, 2.0)
    finally:
        c.close()
    assert b"100 Continue" not in got, got[:120]
    if path == "deny_444":
        assert (got, closed) == (b"", True)
    else:
        want = b"HTTP/1.1 503" if path == "fail" else b"HTTP/1.1 403"
        assert got.startswith(want), got[:80]


@pytest.mark.parametrize("late", [False, True], ids=["sent", "late"])
@pytest.mark.parametrize("path", ["deny", "deny_body", "cached_deny"])
def test_keepalive_after_deny_with_valid_chunked_body(stack, path, late):
    """A deny of a request with a valid chunked body: the body is
    drained and the next request on the same connection is answered.
    late: the body (and the next request) go out only after the deny
    has arrived, so nginx drains it after the deny was finalized."""
    s = _bad_body_stack(stack, path)
    head = (b"POST /evil HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n")
    rest = (b"5\r\nhello\r\n0\r\n\r\n"
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    try:
        if late:
            c.sendall(head)
            first, closed = _read_for(c, 1.5)
            assert first.startswith(b"HTTP/1.1 403") and not closed, first
            c.sendall(rest)
            got, closed = _read_for(c, 4.0)
            got = first + got
        else:
            c.sendall(head + rest)
            got, closed = _read_for(c, 4.0)
    finally:
        c.close()
    assert closed, got[-200:]
    assert got.startswith(b"HTTP/1.1 403"), got[:80]
    assert got.count(b"HTTP/1.1 ") == 2, got
    # the cached deny is keyed on the client address: the GET is
    # denied from the cache too
    second = b"HTTP/1.1 403" if path == "cached_deny" else b"HTTP/1.1 200"
    assert second in got.split(b"HTTP/1.1 403", 1)[1], got


def test_error_page_fallback_gets_the_body(stack):
    """error_page 403 = @fallback that proxies: a bare deny of the
    module's own hops there before any discard, as a stock deny does,
    so the upstream gets the client's body"""
    s = stack(agents_rules=[_evil(DENY)],
              loc_extra="error_page 403 = @fb;",
              loc_blocks="location @fb { xngin_enable off; "
                         "proxy_pass http://backend; }\n").start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    try:
        c.sendall(b"POST /evil HTTP/1.1\r\nHost: x\r\n"
                  b"Content-Length: 10\r\nConnection: close\r\n\r\n"
                  b"hello-body")
        got, closed = _read_for(c, 4.0)
    finally:
        c.close()
    assert closed, got[-200:]
    assert got.startswith(b"HTTP/1.1 200"), got[:80]
    assert json.loads(got.split(b"\r\n\r\n", 1)[1])["body"] == \
        "hello-body", got[-200:]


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


@pytest.mark.parametrize("buffer,cap", [("64k", 1024), ("2k", 1024),
                                        ("64k", 0)])
def test_chained_chunked_body_over_cap_pass(stack, buffer, cap):
    """A chunked POST over xngin_body_max into a two-step chain under
    xngin_body_uninspectable pass: a chain cannot stream, so the body
    is read in full first (in memory, or spilled to a temp file past
    client_body_buffer_size).  Each step's agent gets the first
    body_max bytes closed LAST|TRUNCATED (with a zero cap, one empty
    BODY frame carrying it, as a streamed body gets), and the upstream
    still gets the whole body."""
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra=f"xngin_body_inspect on; xngin_body_max {cap}; "
                        "xngin_body_uninspectable pass; "
                        f"client_body_buffer_size {buffer};",
              timeout="2s").start()
    body = b"".join(b"%05d." % i for i in range(2000))[:10000]
    st, _, got = _post_chunked(s.listen_port, b"/p", body)
    assert st == 200
    assert json.loads(got)["body"] == body.decode()
    for a in s.agents:
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 1, stats
        assert stats.get("aborts", 0) == 0, stats
        assert stats.get("bodies", 0) >= 1, stats
        assert stats.get("body_bytes", 0) == cap, stats
        assert stats.get("body_trunc", 0) == 1, stats
        assert stats["last_body"] == body[:cap].decode()
        # the read is complete before the NOTIFY: it is flagged too
        assert stats["last_notify"].get("body-truncated") is True


@pytest.mark.parametrize("file_only", [False, True])
def test_chained_empty_chunked_body_not_truncated(stack, file_only):
    """A chunked POST whose body is empty (just the last chunk) into a
    two-step chain: read in full, buffered.  Each step's agent gets the
    whole, empty, body: one empty BODY frame carrying LAST, neither the
    frame nor the NOTIFY flagged truncated.  Under
    client_body_in_file_only nginx creates the temp file but writes
    nothing to it: the saved last_buf still marks the empty body
    complete (freenginx frees that buf: the empty file marks it)."""
    extra = "xngin_body_inspect on;"
    if file_only:
        extra += (" client_body_in_file_only on;"
                  " proxy_set_header x-echo-file $request_body_file;")
    s = stack(agents_rules=[ALLOW, ALLOW],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra=extra, timeout="2s").start()
    st, _, got = _post_chunked(s.listen_port, b"/p", b"")
    assert st == 200
    echo = json.loads(got)
    assert echo["body"] == ""
    if file_only:
        # nginx took its empty-body file-only branch: a temp file exists
        assert echo["headers"].get("x-echo-file"), echo["headers"]
    for a in s.agents:
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 1, stats
        assert stats.get("aborts", 0) == 0, stats
        assert stats.get("bodies", 0) == 1, stats
        assert stats.get("req_last", 0) == 1, stats
        assert stats.get("body_bytes", 0) == 0, stats
        assert stats.get("body_trunc", 0) == 0, stats
        assert stats["last_body"] == ""
        assert "body-truncated" not in stats["last_notify"], stats


# ---- the agent dies during a streamed upload ----

PLAIN = ("location = /__hits__ { proxy_pass http://backend; }\n"
         "location /plain/ { proxy_pass http://backend; }\n")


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
    h0 = hits(s)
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
        _no_answer_yet(c)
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
    assert hits(s) == h0 + (1 if fail == "close" else 2)


LOST_STEP_TIMEOUT = 3
# past the step timer, so it has surely fired
TIMER_MARGIN = 0.5
# past the step timer with room to spare: the timer fires mid-upload
BODY_TIMEOUT = LOST_STEP_TIMEOUT + 3


def _lost_stack(stack, fail, rules, extra=""):
    return stack(agents_rules=rules, fail=fail,
                 timeout=f"{LOST_STEP_TIMEOUT}s", loglevel="info",
                 loc_extra="xngin_body_inspect on;" + extra,
                 loc_blocks=PLAIN).start()


def _lost_post(s, chunked):
    """a socket with a POST of /evil sent up to half its body; the rest
    of the body, to send later"""
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    head = (b"POST /evil HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
            b"Content-Type: text/plain\r\n")
    if chunked:
        sock.sendall(head + b"Transfer-Encoding: chunked\r\n\r\n"
                     + chunk(b"0123456789"))
        return sock, chunk(b"abcdefghij") + b"0\r\n\r\n"
    sock.sendall(head + b"Content-Length: 20\r\n\r\n0123456789")
    return sock, b"abcdefghij"


def _notified_agent(s, timeout):
    """the index of the one agent that got the NOTIFY"""
    got = stacklib.poll(
        lambda: [i for i, a in enumerate(s.agents)
                 if (a.stats().get("notifies") or 0) >= 1],
        bool, timeout)
    assert len(got) == 1, got
    return got[0]


def _kill_agent(s, idx):
    s.agents[idx].kill()
    _agent_gone(s, idx)


def _finish_lost_post(sock, rest, t_seen, timer):
    """after the loss: wait past the step timer armed at *t_seen* when
    it `fires`, check nothing is answered yet, send the rest of the
    body; the response"""
    if timer == "fires":
        time.sleep(max(0.0, t_seen + LOST_STEP_TIMEOUT + TIMER_MARGIN
                       - time.monotonic()))
    _no_answer_yet(sock)
    sock.sendall(rest)
    return _read_all(sock)


def _fail_policy_applied(s, fail, code, body, h0):
    """open passed the whole body upstream, close answered 503, both
    logged err=down; the worker serves on"""
    if fail == "open":
        assert code == 200, body[:200]
        assert json.loads(body)["body"] == "0123456789abcdefghij"
    else:
        assert code == 503, body[:200]
    log = s.wait_log("err=down")
    assert [ln.split(" act=")[0] for ln in log.splitlines()
            if "err=down" in ln] == [str(code)], log
    assert hits(s) == h0 + (1 if fail == "open" else 0)
    _worker_fine(s)


def _worker_fine(s):
    """the worker serves on (the agents allow this path), and neither
    crashed nor hit the status-less terminal answer"""
    nst, _, nbody = s.request("/next")
    assert nst == 200, nbody[:200]
    err = s.error_log()
    assert "exited on signal" not in err, err[-2000:]
    assert "terminal answer without a status" not in err, err[-2000:]


@pytest.mark.parametrize("fail,timer,drain,chunked", [
    pytest.param("open", "fires", True, False, id="open-fires"),
    pytest.param("close", "fires", True, False, id="close-fires"),
    pytest.param("open", "idle", True, False, id="open-idle"),
    pytest.param("close", "idle", True, False, id="close-idle"),
    pytest.param("open", "fires", False, False, id="open-fires-nodrain"),
    pytest.param("close", "fires", False, False, id="close-fires-nodrain"),
    pytest.param("open", "fires", True, True, id="open-fires-chunked")])
def test_conn_lost_mid_upload_applies_fail_policy(stack, fail, timer,
                                                  drain, chunked):
    """The conn that got the NOTIFY of a request dies while its body is
    still uploading (another agent of the group would deny the path).
    The stream can't be replayed with the body it lost, so no agent is
    asked again (no retry with a truncated body), whether or not the
    step timer fires before the upload ends, also under
    xngin_upload_drain off.  Nothing answers before the upload is in;
    then xngin_fail applies — open passes the whole body upstream,
    close answers 503 (err=down) — and the worker survives to serve
    the next request."""
    s = _lost_stack(stack, fail, [_evil(DENY), _evil(DENY)],
                    "" if drain else " xngin_upload_drain off;")
    h0 = hits(s)
    t0 = time.monotonic()
    sock, rest = _lost_post(s, chunked)
    try:
        idx = _notified_agent(s, LOST_STEP_TIMEOUT)
        # the step timer is armed by then
        t_seen = time.monotonic()
        _kill_agent(s, idx)
        assert time.monotonic() - t0 < LOST_STEP_TIMEOUT, \
            "precondition missed: loss after the step timer"
        code, _, body = _finish_lost_post(sock, rest, t_seen, timer)
    finally:
        sock.close()
    # no truncated retry: checked before any further request
    st = s.agents[1 - idx].fresh_stats()
    assert not st.get("notifies"), (st.get("notifies"), code)
    _fail_policy_applied(s, fail, code, body, h0)


@pytest.mark.parametrize("fail", ["open", "close"])
def test_agent_abort_mid_upload_applies_fail_policy(stack, fail):
    """The agent ABORTs a request's stream on its NOTIFY while the body
    is still uploading; its conn stays ready.  The stream is not
    replayed on that conn either once the step timer fires: the agent
    sees one NOTIFY, and xngin_fail applies once the upload is in."""
    s = _lost_stack(stack, fail, [_evil(DENY, early=True, abort=True)])
    h0 = hits(s)
    t0 = time.monotonic()
    sock, rest = _lost_post(s, False)
    try:
        idx = _notified_agent(s, LOST_STEP_TIMEOUT)
        t_seen = time.monotonic()
        st = wait_stats(s.agents[idx],
                        lambda x: (x.get("verdicts") or 0) >= 1)
        assert st.get("verdicts") == 1, st
        assert time.monotonic() - t0 < LOST_STEP_TIMEOUT, \
            "precondition missed: loss after the step timer"
        code, _, body = _finish_lost_post(sock, rest, t_seen, "fires")
    finally:
        sock.close()
    # no truncated retry: checked before any further request
    st = s.agents[idx].fresh_stats()
    assert st.get("notifies") == 1, (st.get("notifies"), code)
    _fail_policy_applied(s, fail, code, body, h0)


def test_conn_lost_mid_upload_client_body_timeout(stack):
    """Once the stream is lost mid-upload the step timer no longer ends
    the request, also when it fires before the upload does:
    client_body_timeout does, for a client that never sends the rest of
    its body.  The engine has nothing to answer then (nginx closes as
    on any body read timeout), no agent is asked again, and the worker
    serves on."""
    s = _lost_stack(stack, "close", [_evil(DENY), _evil(DENY)],
                    f" client_body_timeout {BODY_TIMEOUT}s;")
    h0 = hits(s)
    t0 = time.monotonic()
    sock, _ = _lost_post(s, False)
    try:
        idx = _notified_agent(s, LOST_STEP_TIMEOUT)
        # the step timer is armed by then
        t_seen = time.monotonic()
        _kill_agent(s, idx)
        assert time.monotonic() - t0 < LOST_STEP_TIMEOUT, \
            "precondition missed: loss after the step timer"
        # the step timer fires; nothing answers, the conn stays open
        got, closed = _read_for(sock, t_seen + LOST_STEP_TIMEOUT
                                + TIMER_MARGIN - time.monotonic())
        assert (got, closed) == (b"", False), \
            f"answered at the step timer: {got[:200]!r} closed={closed}"
        assert time.monotonic() - t0 < BODY_TIMEOUT, \
            "precondition missed: step timer after client_body_timeout"
        buf, closed = _read_for(sock, t0 + 2 * BODY_TIMEOUT
                                - time.monotonic())
        assert closed, "client_body_timeout did not end the request"
    finally:
        sock.close()
    resps, _ = split_responses(buf)
    assert [r[0] for r in resps] in ([], [408]), buf[:300]
    st = s.agents[1 - idx].fresh_stats()
    assert not st.get("notifies"), st.get("notifies")
    assert hits(s) == h0
    _worker_fine(s)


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


def _chain_stack(stack, step1, extra=""):
    return stack(agents_rules=[CAPPED, DENY_EVIL],
                 extra_groups={"s1": [0], "s2": [1]},
                 loc_group=f"xngin_group s1 {step1};\n"
                           "            xngin_group s2;",
                 timeout="5s", fail="close", loc_blocks=PLAIN,
                 loc_extra="xngin_body_inspect on; " + BIG_VARS + extra
                 ).start()


def test_chain_step_over_frame_cap_denied(stack):
    """Step 1's NOTIFY cannot fit its agent's 4 KiB frame cap, even
    slim: it is resolved locally, inside the phase handler, without
    sending anything.  xngin_head_uninspectable deny (the default)
    decides, not the step's fail=open: the request is answered 494
    (nginx's 400) at once, step 2 is never asked, the upstream never
    sees the request, and step 1's agent conn stays up."""
    s = _chain_stack(stack, "fail=open")
    h0 = hits(s)
    conns = [_conn_ids(a) for a in s.agents]
    st, _, _ = _post_inline(s.listen_port, b"harmless")
    assert st == 400
    log = s.wait_log("err=head-oversize")
    assert [ln.split(" rtt=")[0] for ln in log.splitlines()
            if "err=head-oversize" in ln] == \
        ["400 act=- score=0 err=head-oversize"], log
    assert hits(s) == h0
    for a, before in zip(s.agents, conns):
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 0, stats
        _same_conns(a, before)


def test_chain_step_over_frame_cap_passed(stack):
    """xngin_head_uninspectable pass skips step 1 the same way, even
    under its fail=close: step 2 decides alone.  Its agent gets the
    NOTIFY (big vars intact) and the whole body, its deny applies, and
    its allow passes the body upstream; step 1's agent gets nothing and
    its conn stays up.  $xngin_error keeps step 1's head-oversize."""
    s = _chain_stack(stack, "fail=close",
                     " xngin_head_uninspectable pass;")
    h0 = hits(s)
    conns = _conn_ids(s.agents[0])
    st, _, _ = _post_inline(s.listen_port, b"evil")
    assert st == 403
    st, _, body = _post_inline(s.listen_port, b"harmless")
    assert st == 200
    assert json.loads(body)["body"] == "harmless"
    assert hits(s) == h0 + 1
    stats = s.agents[1].fresh_stats()
    assert stats.get("notifies", 0) == 2, stats
    assert stats["last_body"] == "harmless"
    assert stats["last_notify"]["vars"] == [["big1", BIG], ["big2", BIG]]
    a0 = s.agents[0].fresh_stats()
    assert a0.get("notifies", 0) == 0, a0
    _same_conns(s.agents[0], conns)
    log = s.wait_log(lambda t: t.count("err=head-oversize") >= 2)
    assert [ln.split(" score=")[0] for ln in log.splitlines()
            if "err=head-oversize" in ln] == \
        ["403 act=deny", "200 act=allow"], log


# ---- a successful read: single buffer, body in a file, spilled ----

# xngin_body_max of spill_pass: the agent gets this many bytes
SPILL_CAP = 1024
READ_MODES = {
    # Content-Length within xngin_body_max: one contiguous buffer
    # (request_body_in_single_buf; a single step borrows its bytes)
    "single_buf": "xngin_body_max 16k;",
    # the whole body in a temp file
    "in_file": "xngin_body_max 16k; client_body_in_file_only on; "
               "proxy_set_header x-echo-file $request_body_file;",
    # over the cap under pass, read past client_body_buffer_size into
    # a temp file: the agent gets the capped prefix
    "spill_pass": f"xngin_body_max {SPILL_CAP}; "
                  "xngin_body_uninspectable pass; "
                  "client_body_buffer_size 2k;",
}


READ_BODY = b"".join(b"%05d." % i for i in range(2000))[:8000]


# a chain does not stream a capped prefix: see the test below
@pytest.mark.parametrize("mode,steps", [
    (m, n) for m in sorted(READ_MODES) for n in (1, 2)
    if (m, n) != ("spill_pass", 2)])
def test_read_body_streams_forwards_and_replaces(stack, mode, steps):
    """A body read in full reaches the agent and the upstream intact
    whether it sits in one buffer, in a file or spilled to a file, and
    a body-stream verdict still replaces it.  One step streams the
    body as it is read; a two-step chain reads it first and sends it
    from rb->bufs, and its second step gets the first one's
    replacement."""
    chain = ({"extra_groups": {"s1": [0], "s2": [1]},
              "loc_group": "xngin_group s1;\n            xngin_group s2;"}
             if steps == 2 else {})
    s = stack(agents_rules=[_stream_repl("STREAMED-REPL", uri="/repl")]
              * steps,
              loc_extra="xngin_body_inspect on; " + READ_MODES[mode],
              timeout="5s", **chain).start()
    st, _, got = s.request("/p", method="POST", data=READ_BODY,
                           headers={"content-type": "text/plain"})
    assert st == 200
    echo = json.loads(got)
    assert echo["body"] == READ_BODY.decode()
    if mode == "in_file":
        assert echo["headers"].get("x-echo-file")
    capped = mode == "spill_pass"
    if capped:
        assert "buffered to a temporary file" in s.error_log()
    seen = READ_BODY[:SPILL_CAP if capped else None].decode()
    for a in s.agents:
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 1, stats
        assert stats["last_body"] == seen
        assert stats.get("body_trunc", 0) == (1 if capped else 0), stats

    st, _, got = s.request("/repl", method="POST", data=READ_BODY,
                           headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(got)["body"] == "STREAMED-REPL"
    lasts = [a.fresh_stats().get("last_body") for a in s.agents]
    assert lasts[0] == seen, str(lasts[0])[:80]
    if steps == 2:
        assert lasts[1] == "STREAMED-REPL", str(lasts[1])[:80]


def test_chained_declared_over_cap_pass_fails_replacement(stack):
    """A two-step chain does not stream a capped prefix of a declared
    over-cap body under xngin_body_uninspectable pass: each step gets
    a headers-only NOTIFY flagged body-truncated (the chunked form is
    read and sent from rb->bufs, see
    test_chained_chunked_body_over_cap_pass).  A body-stream verdict
    then has no captured body to replace: the replacement is committed
    but cannot be applied, so the request fails closed (503) and the
    original never goes upstream."""
    s = stack(agents_rules=[_stream_repl("STREAMED-REPL", uri="/repl")] * 2,
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1;\n            xngin_group s2;",
              loc_extra="xngin_body_inspect on; " + READ_MODES["spill_pass"],
              timeout="5s").start()
    st, _, got = s.request("/p", method="POST", data=READ_BODY,
                           headers={"content-type": "text/plain"})
    assert st == 200
    assert json.loads(got)["body"] == READ_BODY.decode()
    assert "buffered to a temporary file" in s.error_log()
    for a in s.agents:
        stats = a.fresh_stats()
        assert stats.get("notifies", 0) == 1, stats
        assert stats["last_notify"].get("body-truncated") is True
        assert stats.get("bodies", 0) == 0, stats
        assert not stats.get("last_body"), stats
    st, _, got = s.request("/repl", method="POST", data=READ_BODY,
                           headers={"content-type": "text/plain"})
    assert st == 503
    assert READ_BODY not in got
    log = s.error_log()
    assert "req-body ignored, request body not captured" in log
    assert "replacement cannot be applied, failing the request" in log
