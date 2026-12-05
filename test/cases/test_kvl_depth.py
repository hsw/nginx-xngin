"""KVL nesting cap (SPEC §3.2): a VERDICT whose `vars` KVL nests
exactly to the cap is decoded as usual; one level more is a malformed
frame, so the engine closes the agent conn and the request gets the
location's xngin_fail policy instead of the verdict."""

import xnap

KVL_DEPTH = xnap.MAX_KVL_DEPTH   # `vars` itself is level 1


def nested_kvl(levels):
    v = [("k", "v")]
    for _ in range(levels - 1):
        v = [("k", v)]
    return v


def _deep_vars_stack(stack, levels):
    deep = xnap.enc_kv("vars", nested_kvl(levels))
    rules = {"default": {"action": "allow", "raw_kv_hex": deep.hex()},
             "rules": []}
    return stack(agents_rules=[rules], timeout="500ms",
                 fail="close").start()


def test_verdict_kvl_at_cap_accepted(stack):
    s = _deep_vars_stack(stack, KVL_DEPTH)
    st, _, _ = s.request("/")
    assert st == 200
    assert "nested deeper" not in s.error_log()


def test_verdict_kvl_past_cap_rejected(stack):
    s = _deep_vars_stack(stack, KVL_DEPTH + 1)
    st, _, _ = s.request("/")
    assert st == 503
    # the conn was dropped, not the worker: a new conn fails the same way
    st, _, _ = s.request("/")
    assert st == 503
    log = s.error_log()
    assert "nested deeper" in log
    assert "exited on signal" not in log
    assert "exited with code" not in log
