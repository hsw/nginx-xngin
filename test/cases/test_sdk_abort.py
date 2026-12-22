"""nginx + xngin + an SDK agent whose handler outlives `xngin_timeout`:
the client gets what `xngin_fail` says and the agent conn goes on
serving. In the Go SDK the engine's ABORT must cancel the handler's ctx;
in the Rust SDK a running handler goes on, but a request aborted while
it waits for a request slot must never reach its handler. The agents
are test helpers, `agents/go/internal/abortagent` and the Rust
`abort_agent` example."""

import os

import pytest

from resp_tap_util import Backend
from stacklib import poll
from test_sdk_body_stream import _build_go, _build_rust
from test_sdk_sink import ALLOW, _req

STARTED = "slow started"
CANCELLED = "slow cancelled"
ACCEPTED = "conn accepted"
# the Rust agent's
ENDED = "slow ended"
CONNS = "conns accepted "
RETRY_QUEUED = "requests 2 open 2"
RETRY_GONE = "requests 2 open 1"


@pytest.fixture(scope="module")
def abort_agent(tmp_path_factory):
    """the test agent; skip without a Go toolchain"""
    out = tmp_path_factory.mktemp("bin") / "abortagent"
    return _build_go(str(out), "abortagent")


@pytest.fixture(scope="module")
def rust_abort_agent():
    """the Rust test agent; skip without a working cargo build"""
    return _build_rust("abort_agent")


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


@pytest.mark.parametrize("fail,want", [
    ("close", (503, None)),
    ("open", (200, b"upstream")),
])
def test_abort_skips_queued_handler(stack, rust_abort_agent, tmp_path,
                                    fail, want):
    """the first handler holds the agent's only request slot, so the
    engine's retry waits for it until its own ABORT: the policy answers,
    no handler runs for the retry once the slot is free, and the same
    conn serves the next request"""
    be = Backend({"/slow": {"body": b"upstream"},
                  "/ok": {"body": b"upstream"}})
    gate = tmp_path / "gate"
    try:
        s = stack(agents_rules=[ALLOW],
                  go_agent=[rust_abort_agent, "--listen", "{listen}",
                            "--gate", str(gate)],
                  loc_blocks=_loc("/q/", be, "1s", fail)
                  + _loc("/ok/", be, "10s", "close")).start()

        def agent_lines():
            with open(os.path.join(s.root, "agent0.log")) as f:
                return f.read().splitlines()

        st, body = _req(s, "GET", "/q/slow", timeout=30)
        assert st == want[0], (st, body[:200])
        if want[1] is not None:
            assert body == want[1]

        # the retry came and leaves the queue while the slot is taken.
        # Wait for it: the client's answer can overtake the ABORT, and
        # the gate must not free the slot before the agent read that
        waited = poll(agent_lines, lambda t: t[-1] == RETRY_GONE, 5)
        gate.touch()

        st, body = _req(s, "GET", "/ok/ok", timeout=30)
        assert (st, body) == (200, b"upstream")

        # one slot, first come first served: a handler of the retry
        # would have run before /ok/ok's
        log = agent_lines()
        assert log.count(STARTED) == log.count(ENDED) == 1, log
        assert waited[-1] == RETRY_GONE, log
        assert RETRY_QUEUED in waited, log
        # one line per call, /q/slow's and /ok/ok's
        conns = [ln for ln in log if ln.startswith(CONNS)]
        assert len(conns) == 2 and conns[0] == conns[1], log
    finally:
        gate.touch()
        be.close()
