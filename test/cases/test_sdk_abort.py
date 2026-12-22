"""nginx + xngin + a Go SDK agent whose handler outlives `xngin_timeout`:
the engine's ABORT must cancel the handler's ctx, the client gets what
`xngin_fail` says, and the agent conn goes on serving. The agent is a
test helper, `agents/go/internal/abortagent`."""

import os

import pytest

from resp_tap_util import Backend
from stacklib import poll
from test_sdk_body_stream import _build_go
from test_sdk_sink import ALLOW, _req

STARTED = "slow started"
CANCELLED = "slow cancelled"
ACCEPTED = "conn accepted"


@pytest.fixture(scope="module")
def abort_agent(tmp_path_factory):
    """the test agent; skip without a Go toolchain"""
    out = tmp_path_factory.mktemp("bin") / "abortagent"
    return _build_go(str(out), "abortagent")


def _loc(path, be, timeout, fail):
    return (f"location {path} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout {timeout}; xngin_fail {fail}; "
            f"proxy_pass http://127.0.0.1:{be.port}/; }}\n")


@pytest.mark.parametrize("fail,want", [
    ("close", (503, None)),
    ("open", (200, b"upstream")),
])
def test_abort_cancels_running_handler(stack, abort_agent, fail, want):
    """every handler the timeout left behind sees its ctx cancelled (the
    request and its one retry), the policy answers, and the same conn
    serves the next request"""
    be = Backend({"/slow": {"body": b"upstream"},
                  "/ok": {"body": b"upstream"}})
    try:
        # /q/ has a short timeout, as each of its requests waits it out;
        # /ok/ a long one, which a slow runner does not hit
        s = stack(agents_rules=[ALLOW],
                  go_agent=[abort_agent, "--listen", "{listen}"],
                  loc_blocks=_loc("/q/", be, "1s", fail)
                  + _loc("/ok/", be, "10s", "close")).start()

        def agent_log():
            with open(os.path.join(s.root, "agent0.log")) as f:
                return f.read()

        conns = agent_log().count(ACCEPTED)
        st, body = _req(s, "GET", "/q/slow", timeout=30)
        assert st == want[0], (st, body[:200])
        if want[1] is not None:
            assert body == want[1]

        st, body = _req(s, "GET", "/ok/ok", timeout=30)
        assert (st, body) == (200, b"upstream")

        log = poll(agent_log, lambda t: 0 < t.count(STARTED)
                   == t.count(CANCELLED), 10)
        # not "exactly 2": a stalled agent reads a NOTIFY and its ABORT
        # together and may skip the handler
        assert 0 < log.count(STARTED) == log.count(CANCELLED) <= 2, log
        assert log.count(ACCEPTED) == conns, log
        assert "handler error" not in log
    finally:
        be.close()
