"""A deny page streamed as BODY frames (`body-stream` on a `deny`
verdict, SPEC §6).  The engine keeps the stream, collects the agent's
BODY frames up to LAST, and answers the deny status with that page and
the verdict's content-type.  A page that does not complete (xngin_timeout
between frames, the agent conn lost, the agent's ABORT, the page over
its cap, a second VERDICT) answers the deny status without a body under
either xngin_fail mode: nginx's page or the location's error_page,
never the 503 and never a pass.  $xngin_action stays deny and
$xngin_error names the cause.
"""

import gzip
import json
import socket
import struct
import threading
import time

import pytest

import stacklib
from resp_path_util import (chunk, hits, http_resp,  # noqa: F401
                            parse_head, raw_backend, rules, slow_handler,
                            split_responses, xloc)
from resp_tap_util import no_alerts, worker_pid
from stub_agent import stream_pattern

PLAIN = ("location = /__hits__ { proxy_pass http://backend; }\n"
         "location /plain/ { proxy_pass http://backend; }\n")
FALLBACK = PLAIN + 'location @fallback { return 299 "FALLBACK"; }\n'

PAGE_LEN = 40 * 1024        # over one 16 KiB frame: the page is split
PAGE = stream_pattern(PAGE_LEN)
CTYPE = "text/html; charset=utf-8"


def _deny(extra=None):
    v = {"action": "deny", "status": 403, "content_type": CTYPE,
         "body_stream": True}
    v.update(extra or {})
    return v


def _rules(behavior, verdict=None, early=False):
    """a deny (page) for /p; *early*: the stub answers on the NOTIFY,
    before the body"""
    if early:
        behavior = dict(behavior, early=True)
    return rules(req_rules=[{"match": {"uri_contains": "/p"},
                             "verdict": verdict or _deny(),
                             "behavior": behavior}])


def _stack(stack, behavior, verdict=None, fail="close", extra="",
           loc_blocks=PLAIN, early=False, body_inspect=True, **kw):
    if body_inspect:
        extra = "xngin_body_inspect on; " + extra
    return stack(agents_rules=[_rules(behavior, verdict, early)],
                 fail=fail, loglevel="info", loc_blocks=loc_blocks,
                 loc_extra=extra, **kw).start()


def _send(s, method):
    if method == "GET":
        return s.request("/p")
    return s.request("/p", method="POST", data=b"original",
                     headers={"content-type": "text/plain"})


def _logged(s, status, err, timeout=5.0):
    """the access log line of the denied request: status, act=deny and
    $xngin_error *err* ("" for none, logged as -), within *timeout*
    seconds"""
    err = err or "-"

    def pred(log):
        return any(ln.startswith(f"{status} act=deny ")
                   and f" err={err} " in ln
                   for ln in log.splitlines())
    log = s.wait_log(pred, timeout=timeout)
    assert pred(log), log


def _bare_deny(s, st, body, err, h0):
    """nginx's own 403 page answered (not the agent's bytes, not the
    503), logged as a deny with *err*; nothing went upstream; the fail
    policy never ran"""
    assert st == 403, (st, body[:300])
    assert b"403 Forbidden" in body, body[:300]
    assert PAGE[:64] not in body, body[:300]
    assert b"INLINE" not in body, body[:300]
    _logged(s, 403, err)
    assert hits(s) == h0, "the denied request went upstream"
    assert "fail open overridden" not in s.error_log()


def _no_alerts(s):
    no_alerts(s, crit=True)


def _lower(hdrs):
    """the headers with their names lowercased"""
    return {k.lower(): v for k, v in hdrs.items()}


# ---- the page completes ----

@pytest.mark.parametrize("method", ["GET", "POST"])
def test_deny_page_arrives_intact(stack, method):
    s = _stack(stack, {"stream_body_size": PAGE_LEN})
    h0 = hits(s)
    st, hdrs, body = _send(s, method)
    assert st == 403, body[:300]
    assert body == PAGE
    hl = _lower(hdrs)
    assert hl["content-type"] == CTYPE
    assert hl["content-length"] == str(PAGE_LEN)
    _logged(s, 403, "")
    assert hits(s) == h0, "the denied request went upstream"
    _no_alerts(s)


def test_deny_page_custom_status(stack):
    s = _stack(stack, {"stream_body": "teapot page"},
               verdict=_deny({"status": 451}))
    st, _, body = _send(s, "POST")
    assert (st, body) == (451, b"teapot page")


def test_empty_deny_page_is_bare_status(stack):
    s = _stack(stack, {"stream_body": ""})
    h0 = hits(s)
    st, _, body = _send(s, "POST")
    _bare_deny(s, st, body, "", h0)


def test_streamed_page_supersedes_inline_body(stack):
    s = _stack(stack, {"stream_body": "STREAMED-PAGE"},
               verdict=_deny({"body": "INLINE"}))
    st, _, body = _send(s, "POST")
    assert (st, body) == (403, b"STREAMED-PAGE")


def test_failed_page_does_not_fall_back_to_inline_body(stack):
    s = _stack(stack, {"stream_body": "STREAMED-PAGE",
                       "stream_stop_before_last": True},
               verdict=_deny({"body": "INLINE"}), timeout="500ms")
    h0 = hits(s)
    st, _, body = _send(s, "POST")
    _bare_deny(s, st, body, "timeout", h0)


# ---- the page fails: bare deny status under either fail mode ----

FAILS = {
    # the frames after the first come later than xngin_timeout
    "gap": ({"stream_body_size": PAGE_LEN, "stream_gap_ms": 1500},
            "timeout", {"timeout": "500ms"}, ""),
    # every byte, but never LAST
    "no-last": ({"stream_body_size": PAGE_LEN,
                 "stream_stop_before_last": True},
                "timeout", {"timeout": "500ms"}, ""),
    # the agent closes its conn after the first frame
    "conn-closed": ({"stream_body_size": PAGE_LEN, "stream_close_after": 1},
                    "down", {}, ""),
    # the agent ABORTs the stream after the first frame
    "abort": ({"stream_body_size": PAGE_LEN, "stream_abort_after": 1},
              "down", {}, ""),
    # the page is over xngin_body_max
    "over-cap": ({"stream_body_size": PAGE_LEN}, "repl-too-big", {},
                 "xngin_body_max 16k;"),
    # a second VERDICT before LAST
    "verdict2": ({"stream_body_size": PAGE_LEN,
                  "verdict2": {"action": "allow"}},
                 "proto", {}, ""),
}


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("how", list(FAILS))
def test_failed_deny_page_answers_bare_status(stack, how, fail):
    behavior, err, kw, extra = FAILS[how]
    s = _stack(stack, behavior, verdict=_deny_mixed(), fail=fail,
               extra=extra, **kw)
    h0 = hits(s)
    st, hdrs, body = _send(s, "POST")
    _bare_deny(s, st, body, err, h0)
    _entity_stripped(hdrs)
    if how == "verdict2":
        assert "during a streamed replacement" in s.error_log()
    _no_alerts(s)
    # the worker and the agent group still serve (a closed agent conn
    # reconnects first)
    s.wait_agents()
    st, _, _ = s.request("/ok")
    assert st == 200


# ---- the request page's cap: xngin_body_max ----

@pytest.mark.parametrize("size", [16384, 16385])
def test_request_page_cap_boundary(stack, size):
    """a page exactly at xngin_body_max is served; one byte over fails
    (repl-too-big) and answers the bare status"""
    s = _stack(stack, {"stream_body_size": size}, extra="xngin_body_max 16k;")
    h0 = hits(s)
    st, _, body = _send(s, "POST")
    if size == 16384:
        assert (st, body == stream_pattern(size)) == (403, True), body[:300]
        _logged(s, 403, "")
    else:
        _bare_deny(s, st, body, "repl-too-big", h0)


@pytest.mark.parametrize("page", ["", "P"])
def test_body_max_zero_allows_no_request_page(stack, page):
    """under xngin_body_max 0 any non-empty request page fails
    (repl-too-big); an empty one answers the bare status as always"""
    s = _stack(stack, {"stream_body": page}, extra="xngin_body_max 0;")
    h0 = hits(s)
    st, _, body = _send(s, "GET")
    _bare_deny(s, st, body, "repl-too-big" if page else "", h0)


# ---- the deny page's own answer: HEAD, a subrequest ----

def test_head_deny_page_sends_headers_only(stack):
    """HEAD: the page's status, content-type and length, no body"""
    s = _stack(stack, {"stream_body_size": PAGE_LEN})
    st, hdrs, body = s.request("/p", method="HEAD")
    assert (st, body) == (403, b"")
    hl = _lower(hdrs)
    assert hl["content-type"] == CTYPE, hl
    assert hl["content-length"] == str(PAGE_LEN), hl
    _logged(s, 403, "")
    _no_alerts(s)


def test_ssi_include_gets_deny_page(stack, tmp_path):
    """a deny page for an SSI include (a subrequest) lands in the page
    in place of the include, which goes on after it"""
    www = tmp_path / "www" / "page"
    www.mkdir(parents=True)
    (www / "s.html").write_text(
        'before <!--# include virtual="/sec/x" --> after\n')
    loc = (f"location /page/ {{ ssi on; root {tmp_path}/www; }}\n"
           "location /sec/ { xngin_enable on; xngin_group waf; "
           "xngin_internal on; proxy_pass http://backend; }\n")
    r = rules(req_rules=[{"match": {"uri_contains": "/sec/"},
                          "verdict": _deny(),
                          "behavior": {"stream_body_size": PAGE_LEN}}])
    s = stack(agents_rules=[r], loglevel="info",
              loc_blocks=PLAIN + loc).start()
    h0 = hits(s)
    st, _, body = s.request("/page/s.html")
    assert st == 200, body[:300]
    assert body == b"before " + PAGE + b" after\n", body[:300]
    assert hits(s) == h0
    _no_alerts(s)


# ---- error_page applies to a failed page only ----

def test_error_page_runs_on_failed_page(stack):
    s = _stack(stack, {"stream_body_size": PAGE_LEN,
                       "stream_stop_before_last": True},
               fail="open", extra="error_page 403 = @fallback;",
               loc_blocks=FALLBACK, timeout="500ms")
    h0 = hits(s)
    st, _, body = _send(s, "POST")
    assert (st, body) == (299, b"FALLBACK")
    assert hits(s) == h0


def test_error_page_skipped_for_completed_page(stack):
    s = _stack(stack, {"stream_body_size": PAGE_LEN},
               extra="error_page 403 = @fallback;", loc_blocks=FALLBACK)
    st, _, body = _send(s, "POST")
    assert st == 403
    assert body == PAGE


# ---- xngin_body_replace off gates replacements only ----

def test_body_replace_off_still_streams_deny_page(stack):
    s = _stack(stack, {"stream_body_size": PAGE_LEN},
               extra="xngin_body_replace off;")
    st, _, body = _send(s, "POST")
    assert st == 403
    assert body == PAGE
    assert "despite xngin_body_replace off" not in s.error_log()


# ---- an async step only logs ----

def test_async_step_ignores_deny_page(stack):
    """an async step's deny page verdict is only logged: the request
    passes, and the late VERDICT and BODY frames are dropped without an
    error.  A blocking request after them on the one agent conn is the
    barrier: its verdict comes after them, so they are processed by
    the time it is answered"""
    blk = "location /blk/ { xngin_enable on; xngin_group waf; " \
          "proxy_pass http://backend; }\n"
    s = _stack(stack, {"stream_body_size": PAGE_LEN},
               extra="xngin_mode async;", loc_blocks=PLAIN + blk)
    h0 = hits(s)
    st, _, body = _send(s, "POST")
    assert st == 200, body[:300]
    assert PAGE[:64] not in body
    assert hits(s) == h0 + 1
    _verdict_sent(s)
    st, _, _ = s.request("/blk/ok")
    assert st == 200
    bad = [ln for ln in s.error_log().splitlines()
           if "[error]" in ln or "[alert]" in ln or "[crit]" in ln]
    assert not bad, bad


# ---- the page vs the upload (an early verdict mid-upload) ----

def _chunked_head(uri="/p"):
    return (f"POST {uri} HTTP/1.1\r\nHost: x\r\n"
            "Content-Type: text/plain\r\n"
            "Transfer-Encoding: chunked\r\n\r\n").encode()


def _read_resp(sock):
    """(status, {lower name: value}, body) of one response read off a
    raw socket (Content-Length framed), or None on EOF before it"""
    buf = b""
    while b"\r\n\r\n" not in buf:
        got = sock.recv(65536)
        if not got:
            return None
        buf += got
    status, hl, body = parse_head(buf)
    hdrs = {k: v[-1] for k, v in hl.items()}
    want = int(hdrs.get("content-length", "0"))
    while len(body) < want:
        got = sock.recv(65536)
        if not got:
            break
        body += got
    assert len(body) == want, (len(body), want)
    return status, hdrs, body


def _quiet(sock, secs):
    """nothing arrives on sock for secs (no early answer)"""
    sock.settimeout(secs)
    try:
        got = sock.recv(65536)
    except socket.timeout:
        return
    finally:
        sock.settimeout(5)
    pytest.fail(f"early answer: {got[:200]!r}")


def _eof(sock):
    """the server closes the connection (no more bytes, then EOF)"""
    sock.settimeout(5)
    while True:
        try:
            got = sock.recv(65536)
        except socket.timeout:
            pytest.fail("connection not closed")
        if not got:
            return
        assert got == b"", got[:200]


def _verdict_sent(s, n=1):
    st = stacklib.poll(lambda: s.agents[0].fresh_stats(),
                       lambda x: x.get("verdicts", 0) >= n, 3.0)
    assert st.get("verdicts", 0) >= n, st


def _followup_post(sock):
    """a keep-alive POST on the same conn reaches upstream"""
    body = b"next"
    sock.sendall(b"POST /plain/next HTTP/1.1\r\nHost: x\r\n"
                 b"Content-Length: 4\r\n\r\n" + body)
    got = _read_resp(sock)
    assert got is not None, "conn closed instead of kept alive"
    assert got[0] == 200, got


# order: "last-first" = the page's LAST arrives while the upload is in
# flight; "upload-first" = the upload is in before the page's LAST
@pytest.mark.parametrize("order", ["last-first", "upload-first"])
@pytest.mark.parametrize("drain", ["on", "off"])
def test_mid_upload_deny_page(stack, tmp_path, drain, order):
    behavior, kw = {"stream_body_size": PAGE_LEN}, {}
    stream_gate = tmp_path / "page-go"
    if order == "upload-first":
        # the page's later frames wait on stream_gate until the upload
        # is in, and the step timer outlasts a slow _verdict_sent
        behavior["stream_gate"] = str(stream_gate)
        kw["timeout"] = "10s"
    s = _stack(stack, behavior, early=True,
               extra=f"xngin_upload_drain {drain};", **kw)
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(_chunked_head() + chunk(b"a" * 1000))
        _verdict_sent(s)

        if order == "last-first" and drain == "off":
            # the page answers at its LAST, the upload still in flight,
            # and the conn closes after it
            got = _read_resp(sock)
            assert got is not None
            st, hdrs, body = got
            assert (st, hdrs["content-type"]) == (403, CTYPE)
            assert body == PAGE
            _eof(sock)
            _logged(s, 403, "")
            assert hits(s) == h0
            _no_alerts(s)
            return

        if order == "last-first":
            # drain on: the page is in, the answer waits for the upload
            _quiet(sock, 0.5)
        sock.sendall(chunk(b"b" * 1000) + b"0\r\n\r\n")
        if order == "upload-first":
            # the upload is in, the answer waits for the page's LAST
            _quiet(sock, 0.5)
            open(stream_gate, "w").close()
        got = _read_resp(sock)
        assert got is not None, "conn closed before the page"
        st, hdrs, body = got
        assert (st, hdrs["content-type"]) == (403, CTYPE)
        assert hdrs["content-length"] == str(PAGE_LEN)
        assert body == PAGE
        _logged(s, 403, "")
        assert hits(s) == h0
        # the conn stays usable: the next POST on it is served
        _followup_post(sock)
    finally:
        sock.close()
    _no_alerts(s)


@pytest.mark.parametrize("drain", ["on", "off"])
@pytest.mark.parametrize("fail", ["open", "close"])
@pytest.mark.parametrize("how", ["conn-closed", "abort"])
def test_mid_upload_page_failure_answers_bare_status(stack, how, fail,
                                                     drain):
    """the agent conn lost or the stream ABORTed while the page is due
    and the upload still in flight: the bare deny status, never a pass
    (fail open) and never the 503.  Drain on answers once the upload is
    in and keeps the conn; drain off answers at once and closes it"""
    behavior = {"stream_body_size": PAGE_LEN,
                ("stream_close_after" if how == "conn-closed"
                 else "stream_abort_after"): 1}
    s = _stack(stack, behavior, fail=fail, early=True,
               extra=f"xngin_upload_drain {drain};")
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(_chunked_head() + chunk(b"a" * 1000))
        _verdict_sent(s)
        if drain == "on":
            _quiet(sock, 0.5)
            sock.sendall(chunk(b"b" * 1000) + b"0\r\n\r\n")
        got = _read_resp(sock)
        assert got is not None
        st, _, body = got
        _bare_deny(s, st, body, "down", h0)
        if drain == "on":
            _followup_post(sock)
        else:
            _eof(sock)
    finally:
        sock.close()
    _no_alerts(s)


def test_client_body_timeout_during_page_wait(stack):
    """client_body_timeout while the page is due: nginx's 408 (it
    closes the conn), no upstream request, no error_page hop"""
    s = _stack(stack, {"stream_body_size": PAGE_LEN, "stream_gap_ms": 3000},
               early=True, extra="client_body_timeout 1s; "
                                 "error_page 403 408 = @fallback;",
               loc_blocks=FALLBACK, timeout="5s")
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(_chunked_head() + chunk(b"a" * 1000))
        _verdict_sent(s)
        data = b""
        while True:
            try:
                got = sock.recv(65536)
            except socket.timeout:
                pytest.fail("client_body_timeout did not end the request")
            if not got:
                break
            data += got
    finally:
        sock.close()
    assert b"FALLBACK" not in data, data[:300]
    assert PAGE[:64] not in data, data[:300]
    assert data == b"" or data.startswith(b"HTTP/1.1 408"), data[:300]
    log = s.wait_log(lambda t: any(ln.startswith("408 ")
                                   for ln in t.splitlines()))
    assert any(ln.startswith("408 ") for ln in log.splitlines()), log
    assert hits(s) == h0
    _no_alerts(s)


def test_body_read_error_after_page_completes(stack):
    """the page completed while the upload is still read (xngin_upload_drain
    on): a 413 nginx raises from the read (client_max_body_size) answers
    as it is, with no error_page hop that could carry the request on"""
    s = _stack(stack, {"stream_body_size": PAGE_LEN}, early=True,
               extra="client_max_body_size 8k; "
                     "error_page 403 413 = @fallback;",
               loc_blocks=FALLBACK)
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(_chunked_head() + chunk(b"a" * 1000))
        _verdict_sent(s)
        _quiet(sock, 0.3)           # the page is in, the upload is not
        sock.sendall(chunk(b"b" * 16000) + b"0\r\n\r\n")
        got = _read_resp(sock)
    finally:
        sock.close()
    assert got is not None, "conn closed without an answer"
    st, _, body = got
    assert st == 413, (st, body[:300])
    assert b"FALLBACK" not in body and PAGE[:64] not in body, body[:300]
    assert hits(s) == h0
    _no_alerts(s)


# drain, and when the upload crosses xngin_body_max: "due" = while the
# page is still due, "done" = once it completed and waits for the upload
@pytest.mark.parametrize("drain,when", [("on", "due"), ("off", "due"),
                                        ("on", "done")])
def test_upload_past_body_max_while_page_pending(stack, tmp_path, drain,
                                                 when):
    """a chunked upload that grows past xngin_body_max after the deny
    page verdict: the deny answers with its page, not the 413 of
    xngin_body_uninspectable deny (the agent decided: nothing more is
    inspected).  Drain off answers at the page's LAST, the upload in
    flight, and closes; drain on answers once the upload is in"""
    size = 30000                # two frames
    behavior, kw = {"stream_body_size": size}, {}
    stream_gate = tmp_path / "page-go"
    if when == "due":
        # LAST 0.8 s after the upload crossed the cap; the step timer
        # outlasts a slow _verdict_sent
        behavior.update(stream_gate=str(stream_gate), stream_gap_ms=800)
        kw["timeout"] = "10s"
    s = _stack(stack, behavior, early=True,
               extra=f"xngin_body_max 32k; xngin_upload_drain {drain};",
               **kw)
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(_chunked_head() + chunk(b"a" * 1000))
        _verdict_sent(s)
        if when == "done":
            _quiet(sock, 0.3)
        sock.sendall(chunk(b"b" * 65536))
        if drain == "on":
            sock.sendall(b"0\r\n\r\n")
        open(stream_gate, "w").close()
        got = _read_resp(sock)
        assert got is not None, "conn closed before the page"
        st, hdrs, body = got
        assert (st, hdrs["content-type"]) == (403, CTYPE), (st, body[:300])
        assert body == stream_pattern(size)
        if drain == "on":
            _followup_post(sock)
        else:
            _eof(sock)
    finally:
        sock.close()
    _logged(s, 403, "")
    assert hits(s) == h0 + (1 if drain == "on" else 0)
    _no_alerts(s)


@pytest.mark.parametrize("ends", ["completes", "fails"])
def test_client_gone_mid_page(stack, tmp_path, ends):
    """the client leaves while the page is due: 499 logged, never the
    page or the deny status; a page that then fails is ABORTed"""
    # the page's later frames wait on stream_gate until the client is
    # gone, and the step timer (it runs from the verdict) outlasts the
    # slowest _verdict_sent (a 3 s poll, a fresh_stats call up to 5 s):
    # otherwise the page or its timeout could answer 403 before the close
    stream_gate = tmp_path / "page-go"
    behavior = {"stream_body_size": PAGE_LEN,
                "stream_gate": str(stream_gate)}
    if ends == "fails":
        behavior["stream_stop_before_last"] = True
    s = _stack(stack, behavior, timeout="10s")
    h0 = hits(s)
    a0 = s.agents[0].fresh_stats().get("aborts", 0)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.sendall(b"GET /p HTTP/1.1\r\nHost: x\r\n\r\n")
    _verdict_sent(s)
    sock.close()
    open(stream_gate, "w").close()
    # a failing page ends with the 10 s step timer
    _logged(s, 499, "" if ends == "completes" else "timeout", timeout=15.0)
    assert hits(s) == h0
    if ends == "fails":
        st = stacklib.poll(lambda: s.agents[0].fresh_stats(),
                           lambda x: x.get("aborts", 0) > a0, 3.0)
        assert st.get("aborts", 0) > a0, st
    _no_alerts(s)
    st, _, _ = s.request("/ok")
    assert st == 200


def _h2_mods():
    """the h2 modules (connection, config, events); the test is skipped
    without the h2 package"""
    return (pytest.importorskip("h2.connection"),
            pytest.importorskip("h2.config"),
            pytest.importorskip("h2.events"))


class _H2c:
    """an h2c client conn to 127.0.0.1:port; pump() collects each
    stream's response in resp[sid] = {headers, body, done} (and
    trailers, when a stream has them)"""

    def __init__(self, port):
        h2c, h2cfg, self.ev = _h2_mods()
        self.conn = h2c.H2Connection(
            config=h2cfg.H2Configuration(client_side=True,
                                         header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.sock = socket.create_connection(("127.0.0.1", port), 5)
        self.sock.settimeout(5)
        self.resp = {}

    def send_headers(self, sid, method, path, end_stream, extra=()):
        self.conn.send_headers(sid, [(":method", method),
                                     (":scheme", "http"),
                                     (":authority", "x"),
                                     (":path", path)] + list(extra),
                               end_stream=end_stream)

    def flush(self):
        self.sock.sendall(self.conn.data_to_send())

    def pump(self, until):
        ev_ = self.ev
        while not until():
            data = self.sock.recv(65535)
            assert data, "h2 conn closed"
            for ev in self.conn.receive_data(data):
                r = self.resp.setdefault(getattr(ev, "stream_id", 0),
                                         {"body": b"", "done": False})
                if isinstance(ev, ev_.ResponseReceived):
                    r["headers"] = dict(ev.headers)
                elif isinstance(ev, ev_.TrailersReceived):
                    r["trailers"] = dict(ev.headers)
                elif isinstance(ev, ev_.DataReceived):
                    r["body"] += ev.data
                    self.conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, (ev_.StreamEnded,
                                     ev_.StreamReset)):
                    r["done"] = True
            out = self.conn.data_to_send()
            if out:
                self.sock.sendall(out)

    def close(self):
        self.sock.close()


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="no http_v2_module")
def test_h2_mid_upload_deny_page(stack):
    """h2: an early deny page on one stream while its upload is in
    flight; a sibling stream on the conn is served meanwhile, and the
    page arrives intact once the upload is in"""
    s = _stack(stack, {"stream_body_size": PAGE_LEN}, early=True,
               srv_extra="http2 on;")
    h0 = hits(s)
    c = _H2c(s.listen_port)
    resp = c.resp
    try:
        c.send_headers(1, "POST", "/p", end_stream=False)
        c.conn.send_data(1, b"a" * 1000, end_stream=False)
        c.flush()
        _verdict_sent(s)
        # a sibling stream is served while the page waits
        c.send_headers(3, "GET", "/ok", end_stream=True)
        c.flush()
        c.pump(lambda: resp.get(3, {}).get("done"))
        assert resp[3]["headers"][":status"] == "200"
        assert "headers" not in resp.get(1, {}), "page before the upload"
        # the upload ends: the page goes out
        c.conn.send_data(1, b"b" * 1000, end_stream=True)
        c.flush()
        c.pump(lambda: resp.get(1, {}).get("done"))
    finally:
        c.close()
    h = resp[1]["headers"]
    assert h[":status"] == "403"
    assert h["content-type"] == CTYPE
    assert resp[1]["body"] == PAGE
    _logged(s, 403, "")
    assert hits(s) == h0 + 1, "the denied request went upstream"  # /ok
    _no_alerts(s)


# ---- a chain: step 1 streams a replacement, step 2 a deny page ----

def test_chain_replacement_then_deny_page(stack):
    step1 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": {"action": "allow", "body_stream": True},
         "behavior": {"stream_body": "A" * 20000}}]}
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": _deny(), "behavior": {"stream_body": "PAGE"}}]}
    s = stack(agents_rules=[step1, step2],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1; xngin_group s2;",
              loglevel="info", loc_blocks=PLAIN,
              loc_extra="xngin_body_inspect on;").start()
    h0 = hits(s)
    st, _, body = _send(s, "POST")
    assert (st, body) == (403, b"PAGE")
    # step 2 inspected step 1's replacement
    st2 = s.agents[1].fresh_stats()
    assert st2.get("last_body") == "A" * 20000, st2.get("last_body",
                                                        "")[:64]
    assert hits(s) == h0
    _no_alerts(s)


# step 2's deny: a plain one under xngin_upload_drain off, or a page that
# stalls before its LAST (xngin_timeout fails it to the bare status)
CHAIN_DENIES = {
    "plain-drain-off": ({"action": "deny", "status": 403}, {},
                        "xngin_upload_drain off;"),
    "failed-page": (_deny(), {"stream_body": "PAGE",
                              "stream_stop_before_last": True}, ""),
}


@pytest.mark.parametrize("how", list(CHAIN_DENIES))
def test_chain_replacement_then_deny_error_page_hop(stack, how):
    """a chain reads the whole upload before step 1 is dispatched (only
    a single-step location streams it early), so step 1's streamed
    replacement is in place before step 2 can answer.  Step 2's bare
    deny status hops to `error_page 403 = @fallback`, whose proxy_pass
    takes the replacement upstream — never the original upload"""
    verdict, behavior, extra = CHAIN_DENIES[how]
    repl = "R" * 20000
    step1 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": {"action": "allow", "body_stream": True},
         "behavior": {"stream_body": repl}}]}
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/p"},
         "verdict": verdict, "behavior": behavior}]}
    s = stack(agents_rules=[step1, step2],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1; xngin_group s2;",
              loglevel="info", timeout="1s",
              loc_blocks=PLAIN + "location @fallback { "
                                 "proxy_pass http://backend; }\n",
              loc_extra="xngin_body_inspect on; xngin_body_replace on; "
                        "error_page 403 = @fallback; " + extra).start()
    h0 = hits(s)
    sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(_chunked_head() + chunk(b"orig-" * 200))
        _quiet(sock, 0.5)
        # nothing dispatched while the upload is in flight
        st1 = s.agents[0].fresh_stats()
        assert st1.get("notifies", 0) == 0, st1
        sock.sendall(chunk(b"orig-" * 200) + b"0\r\n\r\n")
        got = _read_resp(sock)
    finally:
        sock.close()
    assert got is not None
    st, _, body = got
    assert st == 200, (st, body[:300])
    assert b"orig" not in body, body[:300]
    assert json.loads(body)["body"] == repl
    assert hits(s) == h0 + 1
    if how == "failed-page":
        assert "deny page did not complete" in s.error_log()
    _no_alerts(s)


# ---- the response stream: a held response denied with a streamed page ----

# a 200 the echo backend answers (JSON, x-backend-tag) for /r; the
# response deny replaces it
RES_BLOCKS = (PLAIN
              + 'location = /denied.html { internal; '
                'return 200 "denied\\n"; }\n'
              + 'location = /next { return 200 "SECOND\\n"; }\n')


def _res_rules(behavior, verdict=None, early=False, default=None):
    """a response deny (page) for /r; *early*: the stub answers on the
    NOTIFY, before the body; *default*: the request verdict"""
    if early:
        behavior = dict(behavior, early=True)
    return rules(default=default,
                 res_rules=[{"match": {"uri_contains": "/r"},
                             "verdict": verdict or _deny(),
                             "behavior": behavior}])


def _res_stack(stack, behavior, verdict=None, fail="close", extra="",
               loc_blocks=RES_BLOCKS, default=None, **kw):
    return stack(agents_rules=[_res_rules(behavior, verdict,
                                          default=default)], fail=fail,
                 loglevel="info", loc_blocks=loc_blocks,
                 loc_extra="xngin_response on; " + extra, **kw).start()


def _res_live_stack(stack, raw_backend, path, handler, behavior,
                    extra="", timeout="2s", res_max="64k"):
    """an early response deny (page) for *path* under /r/, which a raw
    backend answers with *handler*"""
    be = raw_backend({path: handler})
    blocks = xloc("/r/", f"proxy_pass http://{be.addr};", extra=extra,
                  timeout=timeout).replace("xngin_res_body_max 64k;",
                                           f"xngin_res_body_max {res_max};")
    return stack(agents_rules=[_res_rules(behavior, early=True)],
                 loglevel="info", loc_blocks=RES_BLOCKS + blocks).start()


def _page_then_next(s, path, gate=None, secs=8.0, stream_gate=None):
    """GET *path* and a pipelined /next on one conn: the deny answers
    the first (none of the upstream's bytes or headers), the conn then
    serves the second.  *gate* (the backend's) opens once the early
    response verdict is out (request allow, then the deny: two
    verdicts).  *stream_gate* holds the page's later frames until that
    body gate opens, so a slow stats poll cannot let the page finish
    first.  Returns the deny's (status, headers, body)"""
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: a\r\n\r\n"
              b"GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    if gate is not None:
        _verdict_sent(s, 2)
        gate.set()
        if stream_gate is not None:
            open(stream_gate, "w").close()
    buf = _read_all(c, secs)
    c.close()
    assert b"zzzz" not in buf
    resps, tail = split_responses(buf)
    assert [x[0] for x in resps] == [403, 200] and not tail, \
        (resps, tail[:60])
    assert "x-upstream-secret" not in resps[0][1], resps[0][1]
    assert resps[1][2] == b"SECOND\n"
    return resps[0]


def _page_or_bare(s, resp, ends, err):
    """the deny's *resp* is the page (*ends* "page") or nginx's bare
    403 page, logged with *err*"""
    _, h, body = resp
    if ends == "page":
        assert body == PAGE
        assert h.get("content-type") == [CTYPE], h
        _logged(s, 403, "")
    else:
        assert b"403 Forbidden" in body, body[:300]
        assert PAGE[:64] not in body
        _logged(s, 403, err)


def _res_page(s, st, hdrs, body):
    """the agent's page in place of the held response: the deny status,
    the page's own content-type and length, none of the upstream's
    headers"""
    assert st == 403, (st, body[:300])
    assert body == PAGE
    hl = _lower(hdrs)
    assert hl["content-type"] == CTYPE, hl
    assert hl["content-length"] == str(PAGE_LEN), hl
    assert "x-backend-tag" not in hl, hl
    _logged(s, 403, "")


def _res_bare(s, st, hdrs, body, err):
    """nginx's own 403 page in place of the held response (not the
    agent's bytes, not the upstream's, not the 503), logged as a deny
    with *err*; the fail policy never ran"""
    assert st == 403, (st, body[:300])
    assert b"403 Forbidden" in body, body[:300]
    assert PAGE[:64] not in body, body[:300]
    assert b"INLINE" not in body and b'"path"' not in body, body[:300]
    hl = _lower(hdrs)
    assert "x-backend-tag" not in hl, hl
    assert hl.get("content-type") == "text/html", hl
    _logged(s, 403, err)
    assert "fail open overridden" not in s.error_log()


def test_res_deny_page_replaces_held_response(stack):
    s = _res_stack(stack, {"stream_body_size": PAGE_LEN})
    st, hdrs, body = s.request("/r")
    _res_page(s, st, hdrs, body)
    _no_alerts(s)


def test_res_deny_page_custom_status(stack):
    s = _res_stack(stack, {"stream_body": "teapot page"},
                   verdict=_deny({"status": 451}))
    st, hdrs, body = s.request("/r")
    assert (st, body) == (451, b"teapot page")
    assert "x-backend-tag" not in {k.lower() for k in hdrs}
    _logged(s, 451, "")


def test_res_deny_page_without_content_type(stack):
    """a page verdict without content-type: the upstream's type does not
    survive the scrub either"""
    s = _res_stack(stack, {"stream_body": "UNTYPED-PAGE"},
                   verdict={"action": "deny", "status": 403,
                            "body_stream": True})
    st, hdrs, body = s.request("/r")
    assert (st, body) == (403, b"UNTYPED-PAGE")
    hl = _lower(hdrs)
    assert "x-backend-tag" not in hl, hl
    assert "content-type" not in hl, hl
    _logged(s, 403, "")


def _h2_get(port, path):
    """(headers, body) of one h2c GET"""
    c = _H2c(port)
    try:
        c.send_headers(1, "GET", path, end_stream=True)
        c.flush()
        c.pump(lambda: c.resp.get(1, {}).get("done"))
    finally:
        c.close()
    r = c.resp[1]
    return r.get("headers", {}), r["body"]


@pytest.mark.skipif(not stacklib.HAVE_H2, reason="no http_v2_module")
def test_h2_res_deny_page(stack):
    s = _res_stack(stack, {"stream_body_size": PAGE_LEN},
                   srv_extra="http2 on;")
    h, body = _h2_get(s.listen_port, "/r")
    assert h.get(":status") == "403", h
    assert h.get("content-type") == CTYPE, h
    assert "x-backend-tag" not in h, h
    assert body == PAGE
    _logged(s, 403, "")
    _no_alerts(s)


def test_res_empty_deny_page_is_bare_status(stack):
    s = _res_stack(stack, {"stream_body": ""})
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, "")


def test_res_streamed_page_supersedes_inline_body(stack):
    s = _res_stack(stack, {"stream_body": "STREAMED-PAGE"},
                   verdict=_deny({"body": "INLINE"}))
    st, _, body = s.request("/r")
    assert (st, body) == (403, b"STREAMED-PAGE")


def test_res_failed_page_does_not_fall_back_to_inline_body(stack):
    s = _res_stack(stack, {"stream_body": "STREAMED-PAGE",
                           "stream_stop_before_last": True},
                   verdict=_deny({"body": "INLINE"}), timeout="500ms")
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, "timeout")


RES_FAILS = dict(FAILS)
# the page over xngin_res_body_max: the response stream names it "repl"
RES_FAILS["over-cap"] = ({"stream_body_size": PAGE_LEN}, "repl", {},
                         "xngin_res_body_max 16k;")


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("how", list(RES_FAILS))
def test_res_failed_deny_page_answers_bare_status(stack, how, fail):
    behavior, err, kw, extra = RES_FAILS[how]
    s = _res_stack(stack, behavior, verdict=_deny_mixed(), fail=fail,
                   extra=extra, **kw)
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, err)
    _entity_stripped(hdrs)
    if how == "verdict2":
        assert "during a streamed replacement" in s.error_log()
    _no_alerts(s)
    s.wait_agents()
    st, _, _ = s.request("/ok")
    assert st == 200


def test_res_error_page_runs_on_failed_page(stack):
    s = _res_stack(stack, {"stream_body_size": PAGE_LEN,
                           "stream_stop_before_last": True},
                   fail="open", extra="error_page 403 /denied.html;",
                   timeout="500ms")
    st, hdrs, body = s.request("/r")
    assert (st, body) == (403, b"denied\n")
    assert "x-backend-tag" not in {k.lower() for k in hdrs}
    # $xngin_action does not follow an error_page hop (the hop resets
    # the module ctx); $xngin_error does
    log = s.wait_log(lambda log: "403 act=" in log and "err=timeout" in log)
    assert any(ln.startswith("403 act=") and " err=timeout " in ln
               for ln in log.splitlines()), log


def test_res_error_page_skipped_for_completed_page(stack):
    s = _res_stack(stack, {"stream_body_size": PAGE_LEN},
                   extra="error_page 403 /denied.html;")
    st, hdrs, body = s.request("/r")
    _res_page(s, st, hdrs, body)


# an early page: the verdict goes out on the NOTIFY, while the upstream
# is still sending its body (400000 bytes over ~1.6 s)
LIVE_RES_TOTAL = 400000
LIVE_RES_HEAD = (b"HTTP/1.1 200 OK\r\n"
                 b"Content-Type: application/octet-stream\r\n"
                 b"X-Upstream-Secret: s3cr3t\r\n"
                 b"Content-Length: %d\r\nConnection: close\r\n\r\n"
                 % LIVE_RES_TOTAL)


def _read_all(sock, secs):
    buf = b""
    sock.settimeout(secs)
    end = time.monotonic() + secs
    try:
        while time.monotonic() < end:
            d = sock.recv(65536)
            if not d:
                break
            buf += d
    except socket.timeout:
        pass
    return buf


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("ends", ["page", "abort", "no-last"])
def test_res_early_deny_page_while_download_in_flight(stack, raw_backend,
                                                     ends, fail):
    pieces = 8
    handler = slow_handler(LIVE_RES_HEAD,
                           [b"z" * (LIVE_RES_TOTAL // pieces)] * pieces, 0.2)
    behavior = {"stream_body_size": PAGE_LEN}
    if ends == "abort":
        behavior["stream_abort_after"] = 1
    elif ends == "no-last":
        behavior["stream_stop_before_last"] = True
    s = _res_live_stack(stack, raw_backend, "/r/ed", handler, behavior,
                        extra=f"xngin_fail {fail};", timeout="500ms",
                        res_max="1m")
    resp = _page_then_next(s, "/r/ed")
    _page_or_bare(s, resp, ends, "down" if ends == "abort" else "timeout")
    _no_alerts(s)


# ---- the response stream: the page due while the held body goes wrong ----

DIES_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
             b"X-Upstream-Secret: s3cr3t\r\n"
             b"Content-Length: 40000\r\n\r\n")


def _gated(head, pieces, gap):
    """slow_handler whose *pieces* wait for .gate: the test sets it once
    the early page verdict is out (_verdict_sent n=2), so the body never
    races the verdict"""
    gate = threading.Event()

    def h(c, _req):
        c.sendall(head)
        gate.wait(5)
        for i, p in enumerate(pieces):
            if i:
                time.sleep(gap)
            c.sendall(p)
    h.gate = gate
    return h


def _dying_upstream(how):
    """DIES_HEAD, then (once .gate is set: the early page verdict is
    out) 10000 of the 40000 declared bytes, then the upstream dies: a
    FIN short of the end (close) or a reset.  .dead is set after the
    socket is closed"""
    gate = threading.Event()
    dead = threading.Event()

    def h(c, _req):
        c.sendall(DIES_HEAD)
        gate.wait(5)
        c.sendall(b"z" * 10000)
        if how == "reset":
            time.sleep(0.2)     # a reset discards what nginx has not read
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                         struct.pack("ii", 1, 0))
        try:
            c.close()
        except OSError:
            pass
        dead.set()
        # RawBackend closes the socket again on return
    h.dead = dead
    h.gate = gate
    return h


def _page_ends(behavior, ends):
    b = dict(behavior)
    if ends == "no-last":
        b["stream_stop_before_last"] = True
    elif ends == "abort":
        b["stream_abort_after"] = 2
    return b


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("ends", ["page", "no-last", "abort"])
@pytest.mark.parametrize("how", ["close", "reset"])
def test_res_page_due_upstream_dies_mid_hold(stack, raw_backend, tmp_path,
                                             how, ends, fail):
    """an early deny page, then the upstream dies mid-body while the
    page is still due (later frames wait on stream_gate): the death
    neither fails the page nor answers the 503.  The page answers once
    it completes; a page that then fails (no LAST, ABORT) answers the
    bare deny status.  None of the upstream's bytes or headers"""
    h = _dying_upstream(how)
    be = raw_backend({"/r/d": h})
    # later frames wait on stream_gate, so the step timer must outlast
    # a slow verdict poll plus the upstream death
    blocks = xloc("/r/", f"proxy_pass http://{be.addr};",
                  extra=f"xngin_fail {fail};", timeout="10s")
    stream_gate = tmp_path / "page-go"
    behavior = _page_ends({"stream_body_size": PAGE_LEN,
                           "stream_gate": str(stream_gate)}, ends)
    s = stack(agents_rules=[_res_rules(behavior, early=True)],
              loglevel="info", loc_blocks=RES_BLOCKS + blocks).start()
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=15)
    c.sendall(b"GET /r/d HTTP/1.1\r\nHost: a\r\n\r\n")
    # request allow, then the response deny: the page is due
    _verdict_sent(s, 2)
    h.gate.set()
    assert h.dead.wait(5), "the upstream did not die"
    if how == "close":
        died = "upstream prematurely closed"
    else:
        died = "reset by peer"
    log = stacklib.poll(s.error_log, lambda t: died in t, 3.0)
    assert died in log, log
    # death did not answer: the page is still due
    c.settimeout(0.2)
    try:
        early = c.recv(65536)
    except socket.timeout:
        early = None
    finally:
        c.settimeout(15)
    assert not early, f"answered while the page was still due: {early[:200]!r}"
    open(stream_gate, "w").close()
    got = _read_resp(c)
    c.close()
    assert got is not None, "no answer"
    st, hl, body = got
    assert st == 403, (st, body[:300])
    assert "x-upstream-secret" not in hl, hl
    assert b"zzzz" not in body
    if ends == "page":
        assert body == PAGE
        assert hl["content-type"] == CTYPE, hl
        _logged(s, 403, "")
    else:
        assert b"403 Forbidden" in body, body[:300]
        assert PAGE[:64] not in body
        _logged(s, 403, "timeout" if ends == "no-last" else "down")
    _no_alerts(s)
    s.wait_agents()
    st, _, _ = s.request("/next")
    assert st == 200


CHUNKED_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"X-Upstream-Secret: s3cr3t\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n")


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("ends", ["page", "no-last"])
@pytest.mark.parametrize("up", ["ends-first", "live"])
def test_res_page_due_held_body_over_cap(stack, raw_backend, tmp_path, up,
                                         ends, fail):
    """an early deny page while the held body (chunked: an undeclared
    length is held up to the cap) goes over xngin_res_body_max: the hold
    swallows the rest and the page answers, or the bare deny status when
    the page fails.  The cap neither releases the original nor fails the
    page ($xngin_error stays - or names the page's own failure).  The
    upstream ends before the page is due (ends-first) or is still
    sending (live); either way the conn serves the next request"""
    # the body starts once the early verdict is out; from then: over
    # the cap at the third piece, the page's LAST at 0.8 s, its timeout
    # (no LAST) 5 s after the last frame; a live upstream sends until 2.4 s
    pieces = [chunk(b"z" * 30000)] * 16 + [b"0\r\n\r\n"]
    gap = 0.005 if up == "ends-first" else 0.15
    h = _gated(CHUNKED_HEAD, pieces, gap)
    stream_gate = tmp_path / "page-go"
    behavior = _page_ends({"stream_body_size": PAGE_LEN,
                           "stream_gap_ms": 400,
                           "stream_gate": str(stream_gate)}, ends)
    # stream_gate holds later frames until the body starts: the step
    # timer must outlast a slow verdict poll (no-LAST still fails
    # once the frames resume and then stall)
    s = _res_live_stack(stack, raw_backend, "/r/oc", h, behavior,
                        extra=f"xngin_fail {fail};", timeout="5s")
    resp = _page_then_next(s, "/r/oc", gate=h.gate, stream_gate=stream_gate)
    _page_or_bare(s, resp, ends, "timeout")
    _no_alerts(s)


@pytest.mark.parametrize("up", ["done", "live"])
def test_res_client_gone_mid_page(stack, raw_backend, up):
    """the client leaves while the response deny page is due.  With the
    upstream still sending, nginx sees the close: 499, the stream is
    ABORTed.  With the upstream done, nothing reads the client conn
    until the answer: the page (or its failure) goes out to the closed
    conn.  Either way no crash and the worker serves on.

    live: the close must be the only way out.  The page never ends (no
    LAST, the timeout far off) and the upstream outlives any test
    stall; a page that could end races the close: on a slow runner it
    ended first and went out (403) before the client left"""
    if up == "live":
        pieces = 8
        be = raw_backend({"/r/cg": slow_handler(
            LIVE_RES_HEAD,
            [b"z" * (LIVE_RES_TOTAL // pieces)] * pieces, 2.0)})
        blocks = xloc("/r/", f"proxy_pass http://{be.addr};",
                      timeout="30s").replace("xngin_res_body_max 64k;",
                                             "xngin_res_body_max 1m;")
        loc, uri = RES_BLOCKS + blocks, b"/r/cg"
        behavior = {"stream_body_size": PAGE_LEN,
                    "stream_stop_before_last": True}
    else:
        loc, uri = RES_BLOCKS, b"/r"
        behavior = {"stream_body_size": PAGE_LEN, "stream_gap_ms": 600}
    s = stack(agents_rules=[_res_rules(behavior, early=True)],
              loglevel="info", loc_blocks=loc,
              loc_extra="xngin_response on;").start()
    a0 = s.agents[0].fresh_stats().get("aborts", 0)
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=3)
    c.sendall(b"GET " + uri + b" HTTP/1.1\r\nHost: a\r\n\r\n")
    # the request's allow, then the response deny: the page is due
    _verdict_sent(s, 2)
    c.close()
    if up == "live":
        _logged(s, 499, "")
        st = stacklib.poll(lambda: s.agents[0].fresh_stats(),
                           lambda x: x.get("aborts", 0) > a0, 3.0)
        assert st.get("aborts", 0) > a0, st
    else:
        # nothing reads the client conn until the answer: the page
        # completes (no ABORT), then goes out to the closed conn (403)
        # or the answer finds the client gone (499)
        log = s.wait_log(lambda log: " act=deny " in log)
        assert any(ln.split(" ", 1)[0] in ("403", "499")
                   and " act=deny " in ln for ln in log.splitlines()), log
        assert s.agents[0].fresh_stats().get("aborts", 0) == a0
    _no_alerts(s)
    st, _, _ = s.request("/next")
    assert st == 200


@pytest.mark.parametrize("ends", ["page", "no-last"])
def test_res_keepalive_followup_after_deny_page(stack, ends):
    """h1 keep-alive: a request on the same conn after a response deny
    page (or its bare status) is served"""
    behavior = _page_ends({"stream_body_size": PAGE_LEN}, ends)
    s = _res_stack(stack, behavior, timeout="500ms")
    c = socket.create_connection(("127.0.0.1", s.listen_port), timeout=5)
    c.sendall(b"GET /r HTTP/1.1\r\nHost: a\r\n\r\n")
    got = _read_resp(c)
    assert got is not None and got[0] == 403, got
    if ends == "page":
        assert got[2] == PAGE
    else:
        assert b"403 Forbidden" in got[2], got[2][:300]
    c.sendall(b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n")
    got = _read_resp(c)
    c.close()
    assert got is not None, "conn closed instead of kept alive"
    assert got[:1] == (200,) and got[2] == b"SECOND\n", got
    _no_alerts(s)


# ---- the verdict cache: a deny page is stored once it completes ----

CACHE_ZONE = "xngin_cache_zone vc:1m;"
CACHE_KEY = "xngin_cache_key $uri; "


def _cache_stack(stack, behavior, verdict, extra="", **kw):
    return _stack(stack, behavior, verdict=verdict,
                  extra=CACHE_KEY + extra, main_extra=CACHE_ZONE, **kw)


def _notifies(s, i=0):
    return s.agents[i].fresh_stats()["notifies"]


def _caches(s, status, n):
    """the cache= field of the first *n* access log lines of a deny
    answered with *status*"""
    def lines(log):
        return [ln for ln in log.splitlines()
                if ln.startswith(f"{status} act=deny ")]
    log = s.wait_log(lambda log: len(lines(log)) >= n)
    return [ln.split(" cache=")[1].split(" ", 1)[0] for ln in lines(log)]


def _not_cached(s, first, i=0):
    """a second request for /p reaches the agent again and answers like
    *first* (status, body); neither is logged as a cache hit"""
    n0 = _notifies(s, i)
    st, _, body = s.request("/p")
    assert (st, body) == first[:2], (st, body[:300])
    st_ = stacklib.poll(lambda: _notifies(s, i), lambda n: n > n0, 3.0)
    assert st_ > n0, "the second request was answered from the cache"
    assert "hit" not in _caches(s, first[0], 2)


def test_cached_deny_page_replays_page(stack):
    """the miss streams the page; the hit replays status, page and
    content-type with no agent round-trip"""
    s = _cache_stack(stack, {"stream_body_size": PAGE_LEN},
                     _deny({"cache_ttl": 60}))
    st, hdrs, body = s.request("/p")
    assert (st, body == PAGE) == (403, True), body[:300]
    n0 = _notifies(s)
    h0 = hits(s)
    st, hdrs, body = s.request("/p")
    assert st == 403, body[:300]
    assert body == PAGE
    hl = _lower(hdrs)
    assert hl["content-type"] == CTYPE
    assert hl["content-length"] == str(PAGE_LEN)
    assert _caches(s, 403, 2) == ["miss", "hit"]
    assert _notifies(s) == n0, "the hit went to the agent"
    assert hits(s) == h0
    _no_alerts(s)


@pytest.mark.parametrize("size", [65536, 65537])
def test_deny_page_cache_body_max_boundary(stack, size):
    """a page of exactly 64 KiB (the cache's body cap) is stored and
    replayed; one byte more is served on the miss and never stored"""
    page = stream_pattern(size)
    s = _cache_stack(stack, {"stream_body_size": size},
                     _deny({"cache_ttl": 60}),
                     extra="xngin_body_max 128k;")
    first = s.request("/p")
    assert (first[0], first[2] == page) == (403, True), first[2][:300]
    if size == 65537:
        _not_cached(s, (403, page))
    else:
        n0 = _notifies(s)
        st, _, body = s.request("/p")
        assert (st, body == page) == (403, True), body[:300]
        assert _caches(s, 403, 2) == ["miss", "hit"]
        assert _notifies(s) == n0, "the hit went to the agent"
    _no_alerts(s)


def test_failed_deny_page_not_cached(stack):
    s = _cache_stack(stack, {"stream_body_size": PAGE_LEN,
                             "stream_stop_before_last": True},
                     _deny({"cache_ttl": 60}), timeout="500ms")
    st, _, body = s.request("/p")
    assert st == 403 and b"403 Forbidden" in body, (st, body[:300])
    _not_cached(s, (st, body))
    _no_alerts(s)


def test_mutable_deny_page_not_cached(stack):
    """a deny page whose verdict sets vars is not stored (the vars
    would be lost on a hit), as for an inline deny"""
    s = _cache_stack(stack, {"stream_body": "VARS-PAGE"},
                     _deny({"cache_ttl": 60, "vars": {"k": "v"}}))
    st, _, body = s.request("/p")
    assert (st, body) == (403, b"VARS-PAGE")
    _not_cached(s, (st, body))


def test_non_final_step_deny_page_not_cached(stack):
    """a chain step 1 deny page is not stored, as for an inline deny
    on a non-final step"""
    step1 = _rules({"stream_body": "STEP1-PAGE"}, _deny({"cache_ttl": 60}))
    step2 = {"default": {"action": "allow"}}
    s = stack(agents_rules=[step1, step2],
              extra_groups={"s1": [0], "s2": [1]},
              loc_group="xngin_group s1; xngin_group s2;",
              loglevel="info", loc_blocks=PLAIN, main_extra=CACHE_ZONE,
              loc_extra="xngin_body_inspect on; " + CACHE_KEY).start()
    st, _, body = s.request("/p")
    assert (st, body) == (403, b"STEP1-PAGE")
    _not_cached(s, (st, body), i=0)


def test_res_deny_page_not_cached(stack):
    """response verdicts are not cached (SPEC §4.5): a response deny
    page with cache-ttl reaches the agent again"""
    s = stack(agents_rules=[_res_rules({"stream_body": "RES-PAGE"},
                                       _deny({"cache_ttl": 60}))],
              loglevel="info", loc_blocks=RES_BLOCKS, main_extra=CACHE_ZONE,
              loc_extra="xngin_response on; " + CACHE_KEY).start()
    for _ in range(2):
        st, _, body = s.request("/r")
        assert (st, body) == (403, b"RES-PAGE")
    st_ = stacklib.poll(lambda: s.agents[0].fresh_stats(),
                        lambda x: x.get("res_notifies", 0) >= 2, 3.0)
    assert st_.get("res_notifies", 0) == 2, st_
    _no_alerts(s)


# ---- memory: one copy of a page, none of a denied original ----

BIG_PAGE = 24 * 1024 * 1024
BIG_ORIG = 32 * 1024 * 1024


def _hwm(pid):
    """the peak RSS of process *pid* in bytes (VmHWM)"""
    with open(f"/proc/{pid}/status") as f:
        for ln in f:
            if ln.startswith("VmHWM:"):
                return int(ln.split()[1]) * 1024
    pytest.skip("no VmHWM")


def _hwm_reset(pid):
    """restart the peak RSS count (clear_refs 5) and return the
    baseline; skip where the kernel does not allow it: growth against
    an older peak proves nothing.  None under a sanitizer: ASan
    redzones and shadow memory inflate every allocation by about as
    much as the margin the bounds leave, so only the behaviour counts
    there"""
    if stacklib.HAVE_SANITIZER:
        return None
    try:
        with open(f"/proc/{pid}/clear_refs", "w") as f:
            f.write("5")
    except OSError as e:
        pytest.skip(f"cannot reset the peak RSS: {e}")
    return _hwm(pid)


def _grown_under(pid, base, bound, what):
    """the worker's peak RSS grew less than *bound* since *base* (none
    checked when _hwm_reset gave None)"""
    if base is None:
        return
    grown = _hwm(pid) - base
    assert grown < bound, \
        f"worker peak RSS grew {grown >> 20} MiB for {what}"


def test_deny_page_held_once(stack):
    """a completed page goes out as the chain its BODY frames were
    collected in: the worker's peak RSS grows by about one page, not by
    two (a flattened second copy).  xngin_timeout bounds each frame
    gap, but the stub builds the whole page before its VERDICT: a long
    one keeps a slow runner from timing that out"""
    s = _stack(stack, {"stream_body_size": BIG_PAGE},
               extra="xngin_body_max 48m;", timeout="10s")
    pid = worker_pid(s)
    base = _hwm_reset(pid)
    st, hdrs, body = s.request("/p", timeout=30)
    assert st == 403, body[:300]
    assert len(body) == BIG_PAGE and body == stream_pattern(BIG_PAGE)
    hl = _lower(hdrs)
    assert hl["content-length"] == str(BIG_PAGE), hl
    assert hl["content-type"] == CTYPE, hl
    _logged(s, 403, "")
    _grown_under(pid, base, BIG_PAGE * 3 // 2,
                 f"a {BIG_PAGE >> 20} MiB page")
    _no_alerts(s)


@pytest.mark.parametrize("cap", ["64k", "64m"])
def test_res_page_due_original_not_held(stack, raw_backend, tmp_path, cap):
    """an early deny page while a large original arrives (chunked: an
    undeclared length is held up to the cap; the page's frames 400 ms
    apart, so the upstream is done before the page).  None of the
    original is copied: the worker's peak RSS stays far under its size
    even with the cap above it (64m), and over the cap (64k, under
    xngin_res_oversize fail) nothing goes over-cap — no oversize error,
    no release.  The page answers and the conn serves the next request"""
    pieces = [chunk(b"z" * (1 << 20))] * (BIG_ORIG >> 20) + [b"0\r\n\r\n"]
    h = _gated(CHUNKED_HEAD, pieces, 0)
    stream_gate = tmp_path / "page-go"
    behavior = {"stream_body_size": PAGE_LEN, "stream_gap_ms": 400,
                "stream_gate": str(stream_gate)}
    s = _res_live_stack(stack, raw_backend, "/r/big", h, behavior,
                        extra="xngin_res_oversize fail;", timeout="10s",
                        res_max=cap)
    pid = worker_pid(s)
    base = _hwm_reset(pid)
    resp = _page_then_next(s, "/r/big", gate=h.gate, secs=10.0,
                           stream_gate=stream_gate)
    _page_or_bare(s, resp, "page", "")
    _grown_under(pid, base, BIG_ORIG // 4,
                 f"a {BIG_ORIG >> 20} MiB denied original")
    _no_alerts(s)


# ---- the page through nginx's output filters (gzip); proxy_cache ----

# text/html is always in gzip_types (naming it again only warns)
GZIP = "gzip on; gzip_min_length 1; "
INLINE_PAGE = "<p>blocked</p>\n" * 400     # fits the VERDICT frame

# case -> (verdict, stub behavior, Accept-Encoding, compressed)
GZ_CASES = {
    "streamed": (_deny(), {"stream_body_size": PAGE_LEN}, "gzip", True),
    "inline": ({"action": "deny", "status": 403, "content_type": CTYPE,
                "body": INLINE_PAGE}, {}, "gzip", True),
    # nginx's gzip takes 200, 403 and 404 only
    "451": (_deny({"status": 451}), {"stream_body_size": PAGE_LEN},
            "gzip", False),
    "no-ae": (_deny(), {"stream_body_size": PAGE_LEN}, None, False),
}


@pytest.mark.skipif(not stacklib.HAVE_GZIP, reason="no http_gzip_module")
@pytest.mark.parametrize("case", list(GZ_CASES))
@pytest.mark.parametrize("side", ["req", "res"])
def test_deny_page_through_gzip(stack, side, case):
    """a deny page goes through gzip like any response: a 403 to a
    client that takes gzip is compressed, streamed or inline (the
    content-type's charset parameter does not keep it out of
    gzip_types); a 451, or a client that does not take gzip (urllib
    sends identity), gets the page as is"""
    verdict, behavior, ae, packed = GZ_CASES[case]
    page = PAGE if behavior else INLINE_PAGE.encode()
    if side == "req":
        s = _stack(stack, behavior, verdict=verdict, extra=GZIP)
        uri = "/p"
    else:
        s = _res_stack(stack, behavior, verdict=verdict, extra=GZIP)
        uri = "/r"
    st, hdrs, body = s.request(uri, headers={"Accept-Encoding": ae}
                               if ae else None)
    hl = _lower(hdrs)
    assert st == verdict["status"], (st, body[:300])
    assert hl.get("content-type") == CTYPE, hl
    if packed:
        assert hl.get("content-encoding") == "gzip", hl
        assert "content-length" not in hl, hl
        body = gzip.decompress(body)
    else:
        assert "content-encoding" not in hl, hl
        assert hl.get("content-length") == str(len(page)), hl
    assert body == page
    _logged(s, st, "")
    _no_alerts(s)


# what an upstream says about caching its response
UP_CACHE_HDRS = {"Content-Type": "text/html",
                 "Cache-Control": "public, max-age=60",
                 "Expires": "Thu, 31 Dec 2099 23:59:59 GMT",
                 "ETag": '"v1"',
                 "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                 "Set-Cookie": ["a=1; Path=/", "b=2; Path=/"]}
UP_BODY = b"z" * 20000
# nginx stores no response with Set-Cookie
UP_CACHEABLE = {k: v for k, v in UP_CACHE_HDRS.items() if k != "Set-Cookie"}


def _no_up_cache_hdrs(hdrs):
    hl = _lower(hdrs)
    for name in ("cache-control", "expires", "etag", "last-modified",
                 "set-cookie"):
        assert name not in hl, hdrs


def test_res_deny_page_drops_upstream_cache_headers(stack, raw_backend):
    """the page carries none of the upstream's caching headers (nor
    its cookies); the engine adds none of its own"""
    be = raw_backend({"/r/ch": http_resp(200, UP_CACHE_HDRS, UP_BODY)})
    s = stack(agents_rules=[_res_rules({"stream_body_size": PAGE_LEN})],
              loglevel="info", loc_blocks=RES_BLOCKS
              + xloc("/r/", f"proxy_pass http://{be.addr};")).start()
    st, hdrs, body = s.request("/r/ch")
    assert (st, body == PAGE) == (403, True), (st, body[:300])
    _no_up_cache_hdrs(hdrs)
    _logged(s, 403, "")
    _no_alerts(s)


@pytest.mark.parametrize("side", ["req", "res"])
def test_deny_page_agent_sets_cache_control(stack, side):
    """an agent that wants the page uncached says so with res-hdr-set
    on the deny"""
    v = _deny({"res_hdr_set": {"Cache-Control": "no-store"}})
    if side == "req":
        s = _stack(stack, {"stream_body_size": PAGE_LEN}, verdict=v)
        st, hdrs, body = s.request("/p")
    else:
        s = _res_stack(stack, {"stream_body_size": PAGE_LEN}, verdict=v)
        st, hdrs, body = s.request("/r")
    assert (st, body == PAGE) == (403, True), (st, body[:300])
    hl = _lower(hdrs)
    assert hl.get("cache-control") == "no-store", hl


@pytest.mark.skipif(not stacklib.HAVE_CACHE, reason="no http cache")
@pytest.mark.parametrize("when", ["early", "late"])
def test_res_deny_page_not_in_proxy_cache(stack, raw_backend, tmp_path,
                                          when):
    """proxy_cache stores what the upstream sent, never a deny page.
    An early page (the verdict while the body still downloads) keeps
    the response out of the cache: /o/ (same zone and key, no xngin)
    fetches it again, a MISS.  A page on the complete body leaves the
    original stored as fetched (config reference, *Responses and
    proxy_cache*): /o/ gets the original from the cache, and the held
    location's hit is inspected and denied with the page again"""
    cache = ("proxy_cache dc; proxy_cache_key dk; "
             "add_header X-Cache $upstream_cache_status always; ")
    head = http_resp(200, UP_CACHEABLE, UP_BODY)
    if when == "early":
        # the head and 4 KiB, the rest once the verdict is out
        cut = len(head) - len(UP_BODY) + 4096
        h = _gated(head[:cut], [head[cut:]], 0)
    else:
        h = head
    be = raw_backend({"/r/c": h, "/o/c": head})
    blocks = (xloc("/r/", cache + f"proxy_pass http://{be.addr};",
                   timeout="10s")
              + f"location /o/ {{ {cache} proxy_pass http://{be.addr}; }}\n")
    stream_gate = tmp_path / "page-go"
    behavior = {"stream_body_size": PAGE_LEN}
    if when == "early":
        # hold later frames until the rest of the body is released, so
        # a slow verdict poll cannot finish the page first
        behavior["stream_gate"] = str(stream_gate)
    s = stack(agents_rules=[_res_rules(behavior, early=when == "early")],
              loglevel="info", loc_blocks=RES_BLOCKS + blocks,
              main_extra=f"proxy_cache_path {tmp_path}/cache "
                         "keys_zone=dc:1m;").start()
    if when == "early":
        st, hl, body = _page_then_next(s, "/r/c", gate=h.gate,
                                       stream_gate=stream_gate)
        assert hl.get("content-type") == [CTYPE], hl
    else:
        st, hdrs, body = s.request("/r/c")
        _no_up_cache_hdrs({k: v for k, v in hdrs.items()
                           if k.lower() != "x-cache"})
    assert (st, body == PAGE) == (403, True), (st, body[:300])
    _logged(s, 403, "")

    st, hdrs, body = s.request("/o/c")
    hl = _lower(hdrs)
    assert (st, body == UP_BODY) == (200, True), (st, body[:300])
    paths = [x[1] for x in be.hits]
    if when == "early":
        assert hl.get("x-cache") == "MISS", hl
        assert paths == ["/r/c", "/o/c"], paths
    else:
        assert hl.get("x-cache") == "HIT", hl
        assert paths == ["/r/c"], paths
        st, _, body = s.request("/r/c")
        assert (st, body == PAGE) == (403, True), (st, body[:300])
        got = stacklib.poll(lambda: s.agents[0].fresh_stats(),
                            lambda x: x.get("res_notifies", 0) >= 2, 3.0)
        assert got.get("res_notifies", 0) == 2, got
        assert [x[1] for x in be.hits] == ["/r/c"], be.hits
    _no_alerts(s)


# ---- res-hdr entries on a deny whose page never completes ----

# a deny verdict describing its streamed page: entity headers meant
# for the page's own bytes (a Content-Encoding among them) next to
# status-level ones.  When the page never completes the bare answer
# must drop the entity entries — a leftover Content-Encoding would
# make nginx's own page undecodable — and keep the rest
MIXED_HDRS = {"Content-Encoding": "gzip",
              "Content-Type": "application/x-block-page",
              "ETag": '"blockpage-v1"',
              "Cache-Control": "no-store",
              "WWW-Authenticate": 'Basic realm="xngin"',
              "Set-Cookie": "sid=deadbeef",
              "X-Block-Reason": "waf-rules"}


def _deny_mixed():
    return _deny({"res_hdr_set": dict(MIXED_HDRS)})


def _entity_stripped(hdrs):
    """none of the page's entity headers, the status-level ones kept"""
    hl = _lower(hdrs)
    assert "content-encoding" not in hl, hdrs
    assert "etag" not in hl, hdrs
    assert hl.get("content-type") != "application/x-block-page", hdrs
    assert hl.get("cache-control") == "no-store", hdrs
    assert hl.get("www-authenticate") == 'Basic realm="xngin"', hdrs
    assert hl.get("set-cookie") == "sid=deadbeef", hdrs
    assert hl.get("x-block-reason") == "waf-rules", hdrs


def test_completed_deny_page_keeps_res_hdr_entries(stack):
    """the control: every res-hdr entry reaches the client while the
    page does"""
    s = _stack(stack, {"stream_body_size": PAGE_LEN},
               verdict=_deny_mixed())
    st, hdrs, body = s.request("/p", method="POST", data=b"x",
                               headers={"content-type": "text/plain"})
    assert (st, body == PAGE) == (403, True), (st, body[:300])
    hl = _lower(hdrs)
    assert hl.get("etag") == '"blockpage-v1"', hdrs
    assert hl.get("cache-control") == "no-store", hdrs
    assert hl.get("x-block-reason") == "waf-rules", hdrs
    _no_alerts(s)


def test_failed_deny_page_strips_entity_headers(stack):
    """the stream dies after the first frame: the bare deny answer
    carries none of the page's entity headers (the Content-Encoding
    would make it undecodable), the status-level entries still apply"""
    s = _stack(stack, {"stream_body_size": PAGE_LEN,
                       "stream_stop_before_last": True},
               verdict=_deny_mixed(), timeout="500ms")
    h0 = hits(s)
    st, hdrs, body = s.request("/p", method="POST", data=b"x",
                               headers={"content-type": "text/plain"})
    _bare_deny(s, st, body, "timeout", h0)
    _entity_stripped(hdrs)
    _no_alerts(s)


def test_empty_deny_page_strips_entity_headers(stack):
    """an empty page is no failure but no page either: the bare status
    answers without the entity headers, as a failed one does"""
    s = _stack(stack, {"stream_body": ""}, verdict=_deny_mixed())
    h0 = hits(s)
    st, hdrs, body = s.request("/p", method="POST", data=b"x",
                               headers={"content-type": "text/plain"})
    _bare_deny(s, st, body, "", h0)
    _entity_stripped(hdrs)
    _no_alerts(s)


def test_res_failed_deny_page_strips_entity_headers(stack):
    """same on the response stream: a held response whose deny page
    never completes answers the bare status without the page's entity
    headers"""
    s = _res_stack(stack, {"stream_body_size": PAGE_LEN,
                           "stream_stop_before_last": True},
                   verdict=_deny_mixed(), timeout="500ms")
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, "timeout")
    _entity_stripped(hdrs)
    _no_alerts(s)


def test_res_empty_deny_page_strips_entity_headers(stack):
    s = _res_stack(stack, {"stream_body": ""}, verdict=_deny_mixed())
    st, hdrs, body = s.request("/r")
    _res_bare(s, st, hdrs, body, "")
    _entity_stripped(hdrs)
    _no_alerts(s)


def test_ssi_include_failed_deny_page_is_bare(stack, tmp_path):
    """a failed deny page for an SSI include: the bare deny answer
    stands in for the include"""
    www = tmp_path / "www" / "page"
    www.mkdir(parents=True)
    (www / "s.html").write_text(
        'before <!--# include virtual="/sec/x" --> after\n')
    loc = (f"location /page/ {{ ssi on; root {tmp_path}/www; }}\n"
           "location /sec/ { xngin_enable on; xngin_group waf; "
           "xngin_internal on; proxy_pass http://backend; }\n")
    r = rules(req_rules=[{"match": {"uri_contains": "/sec/"},
                          "verdict": _deny_mixed(),
                          "behavior": {"stream_body_size": PAGE_LEN,
                                       "stream_stop_before_last": True}}])
    s = stack(agents_rules=[r], loglevel="info", timeout="500ms",
              loc_blocks=PLAIN + loc).start()
    h0 = hits(s)
    st, _, body = s.request("/page/s.html")
    assert st == 200, body[:300]
    assert body.startswith(b"before "), body[:300]
    assert body.endswith(b" after\n"), body[-300:]
    assert PAGE[:64] not in body
    assert b"403 Forbidden" in body, body[:300]
    assert hits(s) == h0
    _no_alerts(s)
    st, _, _ = s.request("/ok")
    assert st == 200


def test_cached_empty_deny_page_replays_without_entity_headers(stack):
    """an empty page is cached as the bare deny it answered with; the
    hit must not resurrect the entity headers the strip removed before
    the verdict was stored"""
    s = _cache_stack(stack, {"stream_body": ""},
                     _deny({"cache_ttl": 60,
                            "res_hdr_set": dict(MIXED_HDRS)}))
    for expect in ("miss", "hit"):
        h0 = hits(s)
        st, hdrs, body = s.request("/p")
        assert st == 403, (st, body[:300])
        assert b"403 Forbidden" in body, body[:300]
        _entity_stripped(hdrs)
        assert hits(s) == h0
    assert _caches(s, 403, 2) == ["miss", "hit"]
    _no_alerts(s)
