"""Response-tap failure paths through the module's fault hook
(module.h, built with -DXNGIN_FAULT).

A tap's terminal frame that cannot be queued: the empty BODY LAST
(`XNGIN_FAULT=conn_queue@tap-body:<n>`) or the ABORT that replaces it
(`conn_queue@tap-abort:<n>`), from tap_last/tap_finish or from the
request-cleanup ABORT. A frame that failed must not use up a frame id
(the ABORT after a failed LAST is the stream's next, SPEC 3.4), and an
ABORT that failed must reset the agent conn: the engine frees the
stream's slot either way, while the agent would keep the stream open
(and its tap permit) until the conn ends. The module once ignored the
failed ABORT and advanced the id of a failed LAST.

A static file with `sendfile on` ends its tap with an empty
LAST|TRUNCATED, the one tap BODY frame queued through conn_queue (a
filled frame goes through conn_pkt_commit, no fault site)."""

import hashlib
import re
import socket
import time

import pytest

from resp_tap_util import Backend, group_stat, raw_get, wait_stats
import stacklib

pytestmark = pytest.mark.skipif(
    not stacklib.HAVE_FAULT,
    reason="needs a build with -DXNGIN_FAULT (the fault hook)")

ALLOW = {"default": {"action": "allow"}, "rules": []}
SRC = bytes((i * 7 + 13) % 251 for i in range(96 * 1024)).replace(b"<",
                                                                  b"x")
HTML = b"<html><body>" + b"hello world " * 5 + b"</body></html>"
RESET = "conn reset: a stream could not be ended"
STATUS = "location = /status { xngin_status; }\n"


def _static(stack, tmp_path, fault):
    d = tmp_path / "www"
    d.mkdir()
    (d / "p.html").write_bytes(SRC)
    return stack(agents_rules=[ALLOW], nginx_env={"XNGIN_FAULT": fault},
                 loc_blocks=(
                     f"location /s/ {{ alias {d}/; sendfile on; "
                     "types { text/html html; } "
                     "xngin_group waf; xngin_response async; }\n"
                     + STATUS)).start()


def _injected(log, n):
    """n WARN lines name an injection, each its entry's first hit; no
    worker died"""
    hits = re.findall(r"\[(\w+)\] .*xngin fault (\S+) injected at hit (\d+)",
                      log)
    assert hits == [("warn", "conn_queue", "1")] * n, hits
    assert "exited on signal" not in log and "[alert]" not in log, log[-600:]


def _streams(s, uri):
    return [r for r in s.agents[0].stats()["res_streams"]
            if uri in (r.get("uri") or "")]


def _counts(s):
    g = group_stat(s)
    return {k: g[k] for k in ("tap_sent", "tap_trunc", "tap_trunc_file",
                              "tap_dropped")}


def _conn_streams(s):
    return [c["streams"] for c in group_stat(s)["agents"][0]["conns"]]


def _clean(st):
    """consecutive frame ids on every tap stream, and no frame for a
    stream the agent no longer has"""
    assert st["fid_gaps"] == [], "frame id skipped on the stream"
    assert st["orphan_bodies"] == 0 and st["orphan_aborts"] == 0, st


def _reset(s):
    """the engine closed the agent conn and connected again: the agent
    saw EOF on its first conn, the second is ready"""
    log = s.wait_log(RESET, name="error.log")
    assert log.count(RESET) == 1, log[-600:]
    st = wait_stats(s.agents[0], lambda x: x["conns"] >= 2
                    and x["live"] == [1])
    assert st["conns"] == 2 and st["live"] == [1], st
    ready = stacklib.poll(lambda: [c["ready"] for c in
                                   group_stat(s)["agents"][0]["conns"]],
                          lambda v: v == [True], 5.0)
    assert ready == [True]
    return st


def _next_file_tap(s, uri, n):
    """the next tap ends LAST|TRUNCATED on the freed slot: the conn
    takes streams again"""
    st, _, body, _ = raw_get(s.listen_port, uri)
    assert st == 200 and body == SRC
    stt = wait_stats(s.agents[0], lambda x: sum(
        uri in (r.get("uri") or "") and r["last"]
        for r in x["res_streams"]) >= 1)
    rs = [r for r in stt["res_streams"] if uri in (r.get("uri") or "")]
    assert len(rs) == n, rs
    r = rs[-1]
    assert r["last"] and r["trunc"] and r["len"] == 0, r
    assert not r["aborted"], r
    return stt


def test_tap_last_fault_aborts_with_next_frame_id(stack, tmp_path):
    """the empty LAST|TRUNCATED cannot be queued: the tap ends with
    ABORT, which is the stream's frame 1 (the NOTIFY is 0); the conn
    stays up, the tap counts no truncation reason, and the next tap on
    the conn completes"""
    s = _static(stack, tmp_path, "conn_queue@tap-body:1")
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html")
    assert st == 200 and body == SRC

    stt = wait_stats(s.agents[0], lambda x: x["aborts"] >= 1)
    rs = _streams(s, "/s/p.html")
    assert len(rs) == 1 and rs[0]["aborted"], rs
    assert not rs[0]["last"] and rs[0]["frames"] == 0, rs
    _clean(stt)
    assert stt["aborts"] == 1 and stt["conns"] == 1, stt
    assert _conn_streams(s) == [0]
    assert _counts(s) == {"tap_sent": 1, "tap_trunc": 0,
                          "tap_trunc_file": 0, "tap_dropped": 0}

    stt = _next_file_tap(s, "/s/p.html", 2)
    _clean(stt)
    assert stt["conns"] == 1 and stt["live"] == [0], stt
    assert _counts(s) == {"tap_sent": 2, "tap_trunc": 1,
                          "tap_trunc_file": 1, "tap_dropped": 0}
    log = s.error_log()
    assert RESET not in log
    _injected(log, 1)


def test_tap_last_and_abort_fault_resets_conn(stack, tmp_path):
    """neither the LAST nor the ABORT that replaces it can be queued:
    the engine frees the slot and resets the conn, so the stream ends
    with the conn (EOF) rather than stay open on the agent; the next
    tap goes out on the new conn. The NOTIFY, queued in the same event
    loop pass, does not reach the agent: the posted close comes before
    the flush"""
    s = _static(stack, tmp_path, "conn_queue@tap-body:1,"
                                 "conn_queue@tap-abort:1")
    st, _, body, _ = raw_get(s.listen_port, "/s/p.html")
    assert st == 200 and body == SRC

    stt = _reset(s)
    rs = _streams(s, "/s/p.html")
    assert rs == [], rs
    assert stt["aborts"] == 0, stt
    _clean(stt)
    assert _conn_streams(s) == [0]
    assert _counts(s) == {"tap_sent": 1, "tap_trunc": 0,
                          "tap_trunc_file": 0, "tap_dropped": 0}

    stt = _next_file_tap(s, "/s/p.html", 1)
    _clean(stt)
    assert stt["conns"] == 2 and stt["live"] == [1], stt
    assert _counts(s) == {"tap_sent": 2, "tap_trunc": 1,
                          "tap_trunc_file": 1, "tap_dropped": 0}
    _injected(s.error_log(), 2)


def test_tap_request_end_abort_fault_resets_conn(stack):
    """the client leaves mid-tap: the request cleanup's ABORT cannot be
    queued, the engine resets the conn, and the next tap goes out on
    the new conn"""
    ct = {"Content-Type": "text/html"}
    be = Backend({"/t/ab": {"headers": ct, "body": SRC * 4,
                            "chunk": 16384, "pace": 0.05},
                  "/t/ok": {"headers": ct, "body": HTML}})
    try:
        s = stack(agents_rules=[ALLOW],
                  nginx_env={"XNGIN_FAULT": "conn_queue@tap-abort:1"},
                  loc_blocks=(
                      "location /t/ { xngin_group waf; "
                      "xngin_response async; xngin_res_body_max 4m; "
                      f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
                      + STATUS)).start()
        c = socket.socket()
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        c.connect(("127.0.0.1", s.listen_port))
        c.sendall(b"GET /t/ab HTTP/1.1\r\nHost: x\r\n\r\n")
        assert c.recv(1000).startswith(b"HTTP/1.1 200")
        wait_stats(s.agents[0], lambda x: any(
            r["len"] > 0 for r in x["res_streams"]))
        time.sleep(0.2)
        c.close()

        stt = _reset(s)
        rs = _streams(s, "/t/ab")
        assert len(rs) == 1 and rs[0]["len"] > 0, rs
        assert not rs[0]["last"] and not rs[0]["aborted"], rs
        assert stt["aborts"] == 0, stt
        _clean(stt)
        assert _conn_streams(s) == [0]

        st, _, body, _ = raw_get(s.listen_port, "/t/ok")
        assert st == 200 and body == HTML
        stt = wait_stats(s.agents[0], lambda x: any(
            "/t/ok" in (r.get("uri") or "") and r["last"]
            for r in x["res_streams"]))
        r = _streams(s, "/t/ok")[-1]
        assert r["last"] and not r["trunc"] and r["len"] == len(HTML), r
        assert r["sha"] == hashlib.sha256(HTML).hexdigest(), r
        _clean(stt)
        assert stt["conns"] == 2 and stt["live"] == [1], stt
        assert _counts(s) == {"tap_sent": 2, "tap_trunc": 0,
                              "tap_trunc_file": 0, "tap_dropped": 0}
        _injected(s.error_log(), 1)
    finally:
        be.close()
