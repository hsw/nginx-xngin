"""M-20 residual: config-reference.md documents `xngin_internal on`
(the default) as inspecting subrequests "like main requests", but the
module runs in the access phase, which nginx skips for subrequests.
An SSI include of an xngin location therefore sends no NOTIFY and
serves content the agent denies when it is requested directly.
"""

import time

DENY_SEC = {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": "/sec/"},
                       "verdict": {"action": "deny", "status": 403}}]}


def test_ssi_include_of_xngin_location_is_inspected(stack, tmp_path):
    """M-20. After the fix the SSI subrequest to an xngin location is
    sent to the agent, and the denied content does not appear in the
    page. (If upstream instead changes the docs to say subrequests are
    never inspected, this test does not apply.)"""
    www = tmp_path / "www" / "page"
    www.mkdir(parents=True)
    (www / "p.html").write_text(
        'before <!--# include virtual="/sec/secret" --> after\n')
    loc = (f"location /page/ {{ ssi on; root {tmp_path}/www; }}\n"
           f"location /sec/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_internal on; "
           f"proxy_pass http://backend; }}\n")
    s = stack(agents_rules=[DENY_SEC], loc_blocks=loc).start()
    # control: the location itself is denied
    assert s.request("/sec/secret")[0] == 403
    st, _, body = s.request("/page/p.html")
    assert st == 200
    assert b"before" in body
    assert b"/sec/secret" not in body, (
        "SSI include served the agent-denied location uninspected")


ALLOW = {"default": {"action": "allow"}, "rules": []}


def test_ssi_includes_of_static_xngin_files_complete(stack, tmp_path):
    """An allowed include of a file served from disk under an xngin
    location runs once. The first include is the active request when
    the verdict resumes it, the second is postponed behind it: the
    page has both fragments in order and nothing is sent twice."""
    www = tmp_path / "www"
    (www / "page").mkdir(parents=True)
    (www / "frag").mkdir()
    (www / "page" / "p.html").write_text(
        'A <!--# include virtual="/frag/one.html" --> B '
        '<!--# include virtual="/frag/two.html" --> C\n')
    (www / "frag" / "one.html").write_text("ONE")
    (www / "frag" / "two.html").write_text("TWO")
    loc = (f"location /page/ {{ ssi on; root {www}; }}\n"
           f"location /frag/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; root {www}; }}\n")
    s = stack(agents_rules=[ALLOW], loc_blocks=loc).start()
    st, _, body = s.request("/page/p.html")
    assert (st, body) == (200, b"A ONE B TWO C\n")
    deadline = time.monotonic() + 3
    while s.agents[0].stats().get("notifies", 0) < 2:
        assert time.monotonic() < deadline, "the includes were not inspected"
        time.sleep(0.05)
    log = s.error_log()
    assert "header already sent" not in log and "[alert]" not in log, log


def test_ssi_deny_first_allow_postponed_include_runs_once(stack, tmp_path):
    """The agent denies the active include and allows the postponed one
    in a single read, before the client write event runs. The deny
    hands the connection back to the page, the allow queues the second
    include, and the page's postpone filter then queues it again: it
    still runs once, so the page has the second fragment and nothing is
    sent twice."""
    www = tmp_path / "www"
    (www / "page").mkdir(parents=True)
    (www / "frag").mkdir()
    (www / "page" / "p.html").write_text(
        'A <!--# include virtual="/frag/one.html" --> B '
        '<!--# include virtual="/frag/two.html" --> C\n')
    (www / "frag" / "one.html").write_text("ONE")
    (www / "frag" / "two.html").write_text("TWO")
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/frag/one"},
                        "verdict": {"action": "deny", "status": 403},
                        "behavior": {"hold": True}}]}
    loc = (f"location /page/ {{ ssi on; root {www}; }}\n"
           f"location /frag/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; root {www}; }}\n")
    s = stack(agents_rules=[rules], loc_blocks=loc).start()
    st, _, body = s.request("/page/p.html")
    assert st == 200
    assert body.startswith(b"A ") and body.endswith(b" B TWO C\n"), body
    assert b"ONE" not in body, body
    deadline = time.monotonic() + 3
    while s.agents[0].stats().get("verdicts", 0) < 2:
        assert time.monotonic() < deadline, "the includes were not decided"
        time.sleep(0.05)
    assert s.agents[0].fresh_stats().get("notifies") == 2
    log = s.error_log()
    assert "header already sent" not in log and "[alert]" not in log, log
