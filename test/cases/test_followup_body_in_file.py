"""client_body_in_file_only: an in-cap body is never sent to the agent.

With client_body_in_file_only on, the body sits in a file buffer and
send_body skips in-file buffers (req.c:567): the NOTIFY carries
body-truncated with no BODY frames, although the body is under
xngin_body_max. The stub agent ignores body-truncated, so a body rule
never matches. Fixed: the body reaches the agent (403 here), or the
request is refused as uninspectable. A single step is inspected; a
two-step chain is not.
"""

import pytest

RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/post", "body_contains": "union select"},
     "verdict": {"action": "deny", "status": 403}}]}


@pytest.mark.parametrize("steps", [1, 2])
def test_body_in_file_only_is_inspected(stack, steps):
    chain = "xngin_group waf; " * (steps - 1)   # stack adds the first
    s = stack(agents_rules=[RULES],
              loc_extra=f"{chain}xngin_body_inspect on; xngin_body_max 64k; "
                        "client_body_in_file_only on;").start()
    st, _, _ = s.request("/post", method="POST",
                         data=b"a=" + b"x" * 4000 + b"&q=1 union select pw",
                         headers={"content-type": "text/plain"})
    assert st == 403
