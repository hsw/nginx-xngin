"""A request already waiting for its verdict is the verdict's to answer.

The access handler returns NGX_DONE while a request waits, so the phase
checker stays on it and any writable edge on the client conn runs the
handler again.  An IP ban the agent pushed meanwhile must not answer the
request from there: its stream, verdict timer and suspend ref still
belong to the wait, and the verdict that lands later would finalize the
request a second time ("header already sent")."""

import os
import signal
import socket
import time

import pytest

import stacklib
import xnap

BIG = 8 << 20          # well past what the socket buffers hold
DELAY_MS = 3000        # the waiting request's verdict comes this late

BAN = xnap.enc_frame(
    xnap.FT_CONTROL, 0, 2, 0,
    xnap.enc_kv("op", "ban-ip") + xnap.enc_kv("ip", "127.0.0.1")
    + xnap.enc_kv("ttl", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(60))))

# tells whether the ban is stored without a NOTIFY: the ban check runs
# before the refusal of a declared body over xngin_body_max, so a POST
# over the cap gets the ban's 403 once it is in, the engine's 413 before
# (the agent's conn is busy with the waiting request's delay: a probe
# that reached it would wait out that delay)
PROBE = ("location = /banprobe { xngin_enable on; xngin_group waf; "
         "xngin_body_inspect on; xngin_body_max 1k; "
         "proxy_pass http://backend; }")



def _rules(verdict):
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": "/slow"},
                       "verdict": verdict,
                       "behavior": {"delay_ms": DELAY_MS}}],
            # SIGUSR1: the ban goes out while /slow's verdict is pending
            "usr1_hex": BAN.hex()}


def _read_response(c, timeout):
    """(status, body) of one Content-Length response on c; (0, b"") when
    the conn closes or times out first"""
    c.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            d = c.recv(65536)
            if not d:
                return 0, buf
            buf += d
        head, _, body = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        length = 0
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            if k.strip().lower() == "content-length":
                length = int(v)
        while len(body) < length:
            d = c.recv(1 << 20)
            if not d:
                break
            body += d
        return int(lines[0].split()[1]), body
    except socket.timeout:
        return 0, buf


# a deny is finalized by the module itself (the second finalize logs
# "header already sent"); an allow runs the phases on into the content
# handler, after the ban's 403 went out, without a word in the log
@pytest.mark.parametrize("verdict,want", [
    ({"action": "deny", "status": 409}, 409),
    ({"action": "allow"}, 200)], ids=["deny", "allow"])
@pytest.mark.parametrize("error_page", [False, True],
                         ids=["plain", "error_page"])
def test_ban_pushed_while_waiting_leaves_request_to_verdict(stack, tmp_path,
                                                            error_page,
                                                            verdict, want):
    html = tmp_path / "html"
    html.mkdir()
    with open(html / "big.bin", "wb") as f:
        f.write(b"x" * BIG)

    loc_blocks = (f"location = /big.bin {{ xngin_enable off; "
                  f"root {html}; }} {PROBE}")
    loc_extra = ""
    if error_page:
        # a 403 hop: the ban's answer would leave this location, and the
        # late verdict could no longer release the wait's request ref
        loc_extra = "error_page 403 /denied;"
        loc_blocks += " location = /denied { return 403 \"denied\\n\"; }"

    s = stack(agents_rules=[_rules(verdict)], timeout="15s", fail="close",
              loc_extra=loc_extra, loc_blocks=loc_blocks).start()
    a = s.agents[0]

    c = socket.socket()
    # a small receive window: nginx hits EAGAIN on the big response and
    # arms the conn's write event, which stays armed (edge-triggered)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.connect(("127.0.0.1", s.listen_port))
    try:
        c.sendall(b"GET /big.bin HTTP/1.1\r\nHost: t\r\n\r\n")
        time.sleep(0.3)
        st, body = _read_response(c, 10)
        assert st == 200 and len(body) == BIG, (st, len(body))

        # before the send: the agent's delay starts no earlier than this,
        # while the stats the poll below reads lag by up to a flush
        t0 = time.monotonic()
        c.sendall(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        got = stacklib.poll(a.stats, lambda x: x.get("notifies", 0) >= 1,
                            5.0)
        assert got.get("notifies", 0) >= 1, got

        os.kill(a.proc.pid, signal.SIGUSR1)
        # no fixed wait covers the ban's trip to the engine: poll for it,
        # leaving the re-entry below time before the verdict
        st = stacklib.poll(
            lambda: s.request("/banprobe", method="POST",
                              data=b"x" * 2048)[0],
            lambda v: v != 413, t0 + DELAY_MS / 1000 - 0.7 - time.monotonic())
        assert st == 403, st
        # the ban is in force: a new conn is refused before any NOTIFY
        assert s.request("/other")[0] == 403

        # the re-entry below must come while the verdict is still pending,
        # or the run proves nothing about the waiting handler
        assert time.monotonic() - t0 < DELAY_MS / 1000 - 0.5, "too late"

        # the first byte of a pipelined request: an EPOLLIN edge, which
        # also reports the armed write event and runs the phases again
        c.sendall(b"G")

        st, body = _read_response(c, 20)
        waited = time.monotonic() - t0
        # let a verdict that comes after an early answer land, so the
        # log shows what it did to the answered request
        time.sleep(max(0.0, t0 + DELAY_MS / 1000 + 0.5 - time.monotonic()))
        log = s.error_log()
        assert "header already sent" not in log, log
        assert "[alert]" not in log, log
        # the verdict answered it, after the agent's delay
        assert st == want, (st, body)
        assert waited >= DELAY_MS / 1000 - 0.1, waited

        # the conn is still usable, and the ban applies to the next one
        c.sendall(b"ET /after HTTP/1.1\r\nHost: t\r\n\r\n")
        st, _ = _read_response(c, 5)
        assert st == 403, st
    finally:
        c.close()

    st = a.fresh_stats()
    assert st["notifies"] == 1, st
