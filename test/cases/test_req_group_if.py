"""The chain of a location's xngin_group lines: the steps run in the
order of the lines, each with its own group, timeout and fail policy,
and what one step did to the request is what the next one gets."""

import json
import time

import pytest

import xnap
from resp_path_util import dead_sock, req_notifies

ALLOW = {"default": {"action": "allow"}, "rules": []}
DENY451 = {"default": {"action": "deny", "status": 451}, "rules": []}

# sent by the stub in place of a verdict: its conn drains, no new stream
# goes to it, and the open one waits until the step's timeout
DISCON = xnap.enc_frame(
    xnap.FT_DISCON, 0, 0, 0,
    xnap.enc_kv("code", xnap.Raw(xnap.VT_UINT32, xnap.enc_varint(2)))
    + xnap.enc_kv("reason", "chain-test"))


def _behavior(**behavior):
    return {"default": {"action": "allow"},
            "rules": [{"match": {}, "behavior": behavior}]}


def _chain(*lines):
    return "\n            ".join(f"xngin_group {ln};" for ln in lines)


def _post(s, data=b"original"):
    return s.request("/p", method="POST", data=data,
                     headers={"content-type": "text/plain"}, timeout=30)


@pytest.mark.parametrize("how", ["dead", "timeout", "conn-lost"])
def test_middle_step_fails_open(stack, how):
    """the second of three steps fails under its own fail=open: the
    third still decides.  Its own timeout too: the location's is far
    longer"""
    step2 = _behavior(garbage=True) if how == "conn-lost" \
        else _behavior(drop=True)
    s = stack(agents_rules=[ALLOW, step2, DENY451], timeout="20s",
              fail="close",
              extra_groups={"s1": [0], "s3": [2],
                            "s2": [dead_sock("mid")] if how == "dead"
                            else [1]},
              loc_group=_chain("s1", "s2 fail=open timeout=300ms",
                               "s3")).start()
    t0 = time.monotonic()
    st, _, body = s.request("/p", timeout=30)
    took = time.monotonic() - t0
    assert st == 451, body[:200]
    assert took < 10, took
    if how == "timeout":
        assert took >= 0.3, took
    asked = [req_notifies(a.fresh_stats()) for a in s.agents]
    assert (asked[0], asked[2]) == (1, 1), asked
    assert (asked[1] == 0) == (how == "dead"), asked


@pytest.mark.parametrize("how", ["inline", "streamed"])
def test_later_steps_get_the_replaced_body(stack, how):
    """the first of three steps replaces the request body, with
    `req-body` in the verdict or with BODY frames after it: both later
    steps and the upstream get the replacement"""
    step1 = {"default": {"action": "allow", "req_body": "REPLACED"},
             "rules": []}
    if how == "streamed":
        step1 = {"default": {"action": "allow"}, "rules": [
            {"match": {}, "verdict": {"action": "allow",
                                      "body_stream": True},
             "behavior": {"stream_body": "REPLACED"}}]}
    s = stack(agents_rules=[step1, ALLOW, ALLOW], timeout="5s",
              extra_groups={"s1": [0], "s2": [1], "s3": [2]},
              loc_group=_chain("s1", "s2", "s3"),
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    st, _, body = _post(s)
    assert st == 200, body[:200]
    assert json.loads(body)["body"] == "REPLACED"
    stats = [a.fresh_stats() for a in s.agents]
    assert [x["last_body"] for x in stats] == ["original", "REPLACED",
                                               "REPLACED"]
    assert [x["notifies"] for x in stats] == [1, 1, 1]


@pytest.mark.parametrize("how", ["timeout", "conn-lost"])
def test_retry_in_the_second_step(stack, how):
    """the second step's first agent fails the stream: the retry goes to
    the other agent of the same group, with the whole body, and its
    verdict counts.  The first step is not asked again"""
    first = _behavior(garbage=True) if how == "conn-lost" \
        else _behavior(raw_hex=DISCON.hex())
    # a lost conn retries at once, well before the step's timeout
    limit = 10 if how == "conn-lost" else 1
    s = stack(agents_rules=[ALLOW, first, DENY451], timeout="20s",
              fail="open",
              extra_groups={"s1": [0], "s2": [1, 2]},
              loc_group=_chain("s1", f"s2 fail=close timeout={limit}s"),
              loc_extra="xngin_body_inspect on;").start()
    t0 = time.monotonic()
    st, _, body = _post(s)
    took = time.monotonic() - t0
    assert st == 451, body[:200]
    assert took < 10, took
    if how == "timeout":
        assert took >= 1.0, took
    stats = [a.fresh_stats() for a in s.agents]
    assert [x["notifies"] for x in stats] == [1, 1, 1]
    assert [x["last_body"] for x in stats] == ["original"] * 3
