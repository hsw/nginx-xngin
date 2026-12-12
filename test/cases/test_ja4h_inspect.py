"""xngin_ja4h_inspect: per-request JA4H in the request NOTIFY.

Default off (neither ja4h nor ja4h-raw in the request NOTIFY). On sends
both; $xngin_ja4h computes on read either way.
"""

import time

import ja4h

ALLOW = {"default": {"action": "allow"}, "rules": []}
HVER = {"1.0": 1000, "1.1": 1001}
SRV_ON = "xngin_ja4h_inspect on;"     # off in a location must override it
HDRS = {"Cookie": "sid=9; theme=dark", "Referer": "https://ref/",
        "X-Trace": "t1"}


def _notify_for(agent, uri, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        n = agent.stats().get("last_notify") or {}
        if n.get("uri") == uri:
            return n
        time.sleep(0.05)
    raise AssertionError(f"no NOTIFY for {uri}")


def _want(n):
    return ja4h.compute_ja4h(n["method"], HVER[n["http-version"]],
                             [tuple(h) for h in n.get("headers") or []])


def test_ja4h_inspect_default_off(stack):
    """without the directive the request NOTIFY carries no JA4H"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="add_header X-JA4H $xngin_ja4h always;").start()
    st, hdrs, _ = s.request("/d", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/d")
    assert "ja4h" not in n and "ja4h-raw" not in n
    assert hdrs.get("X-JA4H") == _want(n)[0]          # var still works


def test_ja4h_inspect_server_on_inherited(stack):
    """on at server level reaches a location that does not set it"""
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_ja4h_inspect on;").start()
    st, _, _ = s.request("/i", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/i")
    want, want_raw = _want(n)
    assert n.get("ja4h") == want
    assert n.get("ja4h-raw") == want_raw


def test_ja4h_inspect_off_drops_notify_fields(stack):
    s = stack(agents_rules=[ALLOW], srv_extra=SRV_ON,
              loc_extra="xngin_ja4h_inspect off; "
                        "add_header X-JA4H $xngin_ja4h always;").start()
    st, hdrs, _ = s.request("/p", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/p")
    assert "ja4h" not in n
    assert "ja4h-raw" not in n
    assert "cookie" in [h[0] for h in n["headers"]]   # headers unchanged
    want, _ = _want(n)
    assert hdrs.get("X-JA4H") == want                 # var still works


def test_ja4h_inspect_on_explicit(stack):
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_ja4h_inspect on;").start()
    st, _, _ = s.request("/p", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/p")
    want, want_raw = _want(n)
    assert n.get("ja4h") == want
    assert n.get("ja4h-raw") == want_raw


def test_ja4h_inspect_server_off_location_on(stack):
    s = stack(agents_rules=[ALLOW],
              srv_extra="xngin_ja4h_inspect off;",
              loc_blocks="location /on { xngin_enable on; "
                         "xngin_group waf; xngin_ja4h_inspect on; "
                         "proxy_pass http://backend; }").start()
    st, _, _ = s.request("/off", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/off")
    assert "ja4h" not in n and "ja4h-raw" not in n
    st, _, _ = s.request("/on", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/on")
    assert n.get("ja4h") == _want(n)[0]


def test_ja4h_inspect_off_big_cookie_conn_survives(stack):
    """the NOTIFY bound must agree with the encoder when ja4h is off:
    a truncated frame would never parse at the agent, and a broken one
    would cost the agent conn (a reconnect raises conns)"""
    s = stack(agents_rules=[ALLOW], srv_extra=SRV_ON,
              loc_extra="xngin_ja4h_inspect off;").start()
    a = s.agents[0]
    st, _, _ = s.request("/a", headers={"Cookie": "sess=" + "y" * 2000})
    assert st == 200
    n = _notify_for(a, "/a")
    assert "ja4h" not in n
    conns = a.fresh_stats()["conns"]
    st, _, _ = s.request("/b")
    assert st == 200
    _notify_for(a, "/b")
    assert a.fresh_stats()["conns"] == conns


def test_ja4h_inspect_off_var_read_before_notify(stack):
    """an xngin_var reading $xngin_ja4h computes it on the request ctx
    while the NOTIFY is built; ja4h/ja4h-raw still stay out"""
    s = stack(agents_rules=[ALLOW], srv_extra=SRV_ON,
              loc_extra="xngin_ja4h_inspect off; "
                        "xngin_var j $xngin_ja4h;").start()
    st, _, _ = s.request("/v", headers=HDRS)
    assert st == 200
    n = _notify_for(s.agents[0], "/v")
    assert "ja4h" not in n and "ja4h-raw" not in n
    assert dict(n["vars"]).get("j") == _want(n)[0]
