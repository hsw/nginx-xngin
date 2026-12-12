"""A DISCON from the agent is logged with its code and reason: info for
code 0 (normal), warn for any other code or none. The reason is the
agent's own text, so the log line shows it cut at 256 bytes and with
bytes outside printable ASCII as '?'. A payload that does not decode is
logged at warn with what was read before the bad entry."""

import pytest

import stacklib
import xnap


def _discon(code=None, reason=None):
    """a DISCON frame; `code` UINT32, `reason` STR of these bytes"""
    kv = b""
    if code is not None:
        kv += xnap.enc_kv("code",
                          xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(code)))
    if reason is not None:
        kv += xnap.enc_kv("reason", xnap.Raw(
            xnap.VT_STR, xnap.enc_varint(len(reason)) + reason))
    return xnap.enc_frame(xnap.FT_DISCON, 0, 0, 0, kv)


def _rules(frame):
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/discon"},
         "behavior": {"raw_hex": frame.hex()}}]}


LONG = b"r" * 300

CASES = {
    "overloaded": (_discon(2, b"overloaded-test"), "warn",
                   'code 2 (overloaded), reason "overloaded-test"'),
    "normal": (_discon(0, b"shutting down"), "info",
               'code 0 (normal), reason "shutting down"'),
    "protocol_error": (_discon(1, b"bad frame"), "warn",
                       'code 1 (protocol error), reason "bad frame"'),
    "unknown_code": (_discon(7), "warn", 'code 7 (unknown), reason ""'),
    "no_code": (_discon(reason=b"bye"), "warn",
                'without a code, reason "bye"'),
    "unsafe_reason": (_discon(2, b"a\nb\x1b[31mc\xff"), "warn",
                      'code 2 (overloaded), reason "a?b?[31mc?"'),
    # code 0, then a reason whose length runs past the frame
    "undecodable": (xnap.enc_frame(
        xnap.FT_DISCON, 0, 0, 0,
        xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(0)))
        + xnap.enc_kv("reason", xnap.Raw(xnap.VT_STR,
                                         xnap.enc_varint(50) + b"ab"))),
        "warn", 'code 0 (normal), reason "", the rest does not decode'),
    "long_reason": (_discon(2, LONG), "warn",
                    f'code 2 (overloaded), reason "{"r" * 256}"...'),
}


@pytest.mark.parametrize("case", list(CASES))
def test_discon_logs_code_and_reason(stack, case):
    """the request the DISCON answers gets the fail policy (fail close:
    503) once its xngin_timeout runs out: the draining conn takes no
    retry.  The error log has one line with the agent, its code and its
    reason, at the level the code calls for"""
    frame, level, want = CASES[case]
    s = stack(agents_rules=[_rules(frame)], fail="close", timeout="300ms",
              loglevel="info").start()
    assert s.request("/discon")[0] == 503
    agent = s.agents[0].addr
    log = stacklib.poll(s.error_log, lambda t: "sent DISCON" in t, 3.0)
    lines = [ln for ln in log.splitlines() if "sent DISCON" in ln]
    assert len(lines) == 1, lines
    assert f"[{level}]" in lines[0], lines[0]
    assert lines[0].split("xngin: ", 1)[1].split(", client")[0] == (
        f"agent {agent} sent DISCON {want}"), lines[0]
