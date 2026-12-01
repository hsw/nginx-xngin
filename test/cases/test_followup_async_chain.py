"""LAB-F1: an async step before a blocking step.

`xngin_group guard mode=async; xngin_group slowdeny;` sends the async
NOTIFY to `guard` and the blocking NOTIFY to `slowdeny` in one pass.
Stream ids are per agent connection, so both streams get the same id.
A verdict is matched on (state, stream id) only, not on the
connection it arrived on: the async agent's quick allow is taken as
the blocking step's verdict and the deny-all agent is bypassed. The
blocking agent's own (late) verdict then lands on a finished request.
"""

import time

GUARD = {"default": {"action": "allow", "reason": "guard-pass"},
         "rules": []}
SLOWDENY = {"default": {"action": "deny", "status": 403,
                        "reason": "slowdeny"},
            "rules": [{"match": {}, "behavior": {"delay_ms": 300},
                       "verdict": {"action": "deny", "status": 403,
                                   "reason": "slowdeny"}}]}


def test_async_step_verdict_not_applied_to_blocking_step(stack):
    """LAB-F1. Every request must get the blocking step's 403; the
    async step's verdict must never decide the request, and the late
    blocking verdict must not crash the worker."""
    s = stack(agents_rules=[GUARD, SLOWDENY],
              extra_groups={"guard": [0], "slowdeny": [1]},
              loc_group="xngin_group guard mode=async;\n"
                        "            xngin_group slowdeny;",
              timeout="2s", fail="close").start()
    got = [s.request(f"/r{i}")[0] for i in range(4)]
    time.sleep(0.5)          # let the late slowdeny verdicts arrive
    assert got == [403] * 4, f"deny-all blocking step bypassed: {got}"
    assert "exited on signal" not in s.error_log()
