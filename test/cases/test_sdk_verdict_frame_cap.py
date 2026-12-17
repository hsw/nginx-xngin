"""nginx + xngin + the sink_gate example agent (Rust SDK): a verdict
whose frame exceeds the negotiated max-frame-size (16384, what the
engine announces). The engine closes an agent conn that sends a frame
over the cap (`bad frame len`): its in-flight streams are replayed
once on another conn or fall to `xngin_fail`, and the worker is
without that conn for the reconnect delay (1 s).
The SDK must never send such a frame. A deny whose body (block page)
does not fit is sent as a deny page: the VERDICT without the body, the
page as BODY frames within the cap, LAST on the final one, and the
client gets the page. Any other oversize verdict degrades on its own
stream, fail-closed: an allow with a replacement becomes a deny 500.
sink_gate's test helper flags make the verdicts: `--deny-body-bytes`
gives the marker deny a text/plain body, `--allow-req-body-bytes`
allows a clean request body with a `req-body` replacement."""

import re
import time

from resp_tap_util import Backend
from test_sdk_sink import (DENY, _agent_log, _fetch, _loc, _noise, _req,
                           _start, sink_gate_bin)

assert sink_gate_bin     # a fixture: imported for pytest to find

# a deny body or req-body this size makes a verdict frame well over 16384
BIG = 20 * 1024
# one this size fits: the flag works and the size alone decides
SMALL = 1000
STATUS = 403
BAD_FRAME = "bad frame len"

FC_MAIN = ("log_format fclog 'uri=$uri st=$status act=$xngin_action "
           "err=$xngin_error agent=$xngin_agent';")
FC_LOC = ("access_log logs/access.log xnginlog; "
          "access_log logs/fc.log fclog;")


def _gate(stack, binary, blocks, flags):
    """sink_gate with its test helper `flags`; two agent conns, as with
    the default `keepalive 2`, so the engine has one to replay on"""
    return _start(stack, binary, blocks, panic=False, main=FC_MAIN,
                  flags=flags, keepalive=2, status=STATUS)


def _fc_line(s, uri):
    """the fc.log line of `uri` once it is there"""
    def line(log):
        return next((ln for ln in log.splitlines()
                     if ln.startswith(f"uri={uri} ")), None)
    log = s.wait_log(lambda log: line(log) is not None, name="fc.log")
    got = line(log)
    assert got is not None, log
    return got


def _deny_body():
    return _noise(100, 3) + DENY.encode()


def _no_degrade(s):
    """the agent logged no oversize verdict: the page went as BODY
    frames, not through the degrade.  The SDK writes that line after it
    queued the degraded verdict, so one more verdict (the follow-up the
    caller got) is not proof enough: give a late line a moment"""
    log = _agent_log(s, "oversize verdicts so far", timeout=0.5)
    assert "oversize verdicts so far" not in log, log


def _page_then_next(s, be):
    """the deny's 20 KiB page reaches the client; a clean request sent
    right after, inside the 1 s reconnect window, is decided by the
    agent (its conn survived)"""
    st, hdrs, got = _fetch(s, "POST", "/q/deny", _deny_body())
    ctype = hdrs.get("content-type")
    t0 = time.monotonic()
    st2, got2 = _req(s, "GET", "/q/next")
    took = time.monotonic() - t0
    assert (st, ctype, len(got)) == (STATUS, "text/plain", BIG), \
        (st, ctype, got[:200])
    assert got == b"D" * BIG
    assert (st2, got2) == (200, b"ok")
    assert took < 1.0, took
    line = _fc_line(s, "/q/next")
    assert "act=allow" in line and "agent=-" not in line, line
    assert [(m, p) for m, p, _ in be.hits] == [("GET", "/next")]
    assert BAD_FRAME not in s.error_log()
    _no_degrade(s)


def _agent_denied(s, uri):
    """the fc.log line of `uri` shows a deny the agent sent, not the
    fail policy's (which leaves `$xngin_agent` empty)"""
    line = _fc_line(s, uri)
    assert "act=deny" in line and "agent=-" not in line, line


# ---- (a) fail close: the deny, then a request right after ----

def test_oversize_deny_keeps_conn_fail_close(stack, sink_gate_bin):
    """a deny with a 20 KiB body under `xngin_fail close`: the client
    gets the deny's status with that body as its page, the agent conn
    survives (no `bad frame len`), and a clean request sent right after
    is decided by the agent. Without the cap the conn dies: the deny
    turns into 503 and so does the next request, with no agent
    (`agent=-`)"""
    be = Backend({"/next": {"body": b"ok"}})
    try:
        s = _gate(stack, sink_gate_bin,
                  _loc("/q/", be, fail="close", extra=FC_LOC),
                  ["--deny-body-bytes", str(BIG)])
        _page_then_next(s, be)
    finally:
        be.close()


# ---- (b) fail open: the deny still holds ----

def test_oversize_deny_holds_fail_open(stack, sink_gate_bin):
    """the same deny under `xngin_fail open`: the client gets its status
    and page, the request never reaches the upstream, and the next
    request is decided by the agent. Without the cap the conn dies and
    fail open passes the request the agent denied"""
    be = Backend({"/deny": {"body": b"upstream"},
                  "/next": {"body": b"ok"}})
    try:
        s = _gate(stack, sink_gate_bin,
                  _loc("/q/", be, fail="open", extra=FC_LOC),
                  ["--deny-body-bytes", str(BIG)])
        _page_then_next(s, be)
        _agent_denied(s, "/q/deny")
    finally:
        be.close()


def test_deny_body_that_fits_is_sent(stack, sink_gate_bin):
    """control: a deny body well under the cap reaches the client as
    the agent sent it"""
    be = Backend({"/deny": {"body": b"upstream"}})
    try:
        s = _gate(stack, sink_gate_bin, _loc("/q/", be, fail="open"),
                  ["--deny-body-bytes", str(SMALL)])
        st, got = _req(s, "POST", "/q/deny", _deny_body())
        assert (st, got) == (STATUS, b"D" * SMALL)
        assert be.hits == []
    finally:
        be.close()


# ---- (c) fail open: an allow whose replacement does not fit ----

def test_oversize_req_body_allow_fails_closed(stack, sink_gate_bin):
    """an allow with a 20 KiB `req-body` replacement under `xngin_fail
    open`: the SDK cannot send it, and passing the original body would
    skip the agent's rewrite, so the client gets 500 and the upstream
    is never asked. Without the cap the conn dies and fail open sends
    the original body upstream"""
    be = Backend({"/up": {"body": b"upstream"}})
    try:
        s = _gate(stack, sink_gate_bin,
                  _loc("/q/", be, fail="open", body_max="64k",
                       extra=FC_LOC),
                  ["--allow-req-body-bytes", str(BIG)])
        body = _noise(3000, 13)
        st, got = _req(s, "POST", "/q/up", body)
        assert st == 500, (st, got[:200])
        assert be.hits == []
        _agent_denied(s, "/q/up")
        assert BAD_FRAME not in s.error_log()
    finally:
        be.close()


def test_req_body_that_fits_is_forwarded(stack, sink_gate_bin):
    """control: a `req-body` replacement well under the cap replaces
    the body the upstream gets"""
    be = Backend({"/up": {"body": b"upstream"}})
    try:
        s = _gate(stack, sink_gate_bin,
                  _loc("/q/", be, fail="open", body_max="64k"),
                  ["--allow-req-body-bytes", str(SMALL)])
        st, got = _req(s, "POST", "/q/up", _noise(3000, 13))
        assert (st, got) == (200, b"upstream")
        assert [(m, p, b) for m, p, b in be.hits] == [
            ("POST", "/up", b"R" * SMALL)]
    finally:
        be.close()


# ---- the SDK's own report of a degrade (post-fix only) ----

def test_sdk_logs_the_degrade(stack, sink_gate_bin):
    """the SDK's stderr line names the oversize frame, the cap the
    engine announced, what it sent instead and the count so far (the
    once-a-minute limit lets a fresh agent's first degrade through).
    An oversize deny page is streamed, not degraded: the deny tests
    above check that it logs nothing"""
    be = Backend({"/up": {"body": b"upstream"}})
    try:
        s = _gate(stack, sink_gate_bin,
                  _loc("/q/", be, fail="open", body_max="64k"),
                  ["--allow-req-body-bytes", str(BIG)])
        _req(s, "POST", "/q/up", _noise(3000, 13))
        log = _agent_log(s, "oversize verdicts so far")
        m = re.search(r"verdict frame of (\d+) bytes exceeds "
                      r"max-frame-size 16384, sent (\w+ \d+) instead "
                      r"\((\d+) oversize verdicts so far\)", log)
        assert m, log
        assert int(m.group(1)) > 16384, m.group(0)
        assert m.group(2) == "deny 500", m.group(0)
        assert m.group(3) == "1", m.group(0)
    finally:
        be.close()

