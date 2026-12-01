"""M-20 residual: config-reference.md documents `xngin_internal on`
(the default) as inspecting subrequests "like main requests", but the
module runs in the access phase, which nginx skips for subrequests.
An SSI include of an xngin location therefore sends no NOTIFY and
serves content the agent denies when it is requested directly.
"""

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
