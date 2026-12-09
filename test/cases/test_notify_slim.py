"""Over-cap request NOTIFY: the optional bulk fields (ch-raw, quic-tp,
ja4h-raw) are dropped when the full NOTIFY can't fit the negotiated
max-frame-size (the stub agent's 16 KiB), and kept when it fits.

Covers both dispatch branches: the bulk fields alone over the cap
(slim encoded straight away: a padded ClientHello) and the full NOTIFY
over the cap with the bulk fields under it (slim re-encode after the
full one)."""

import http.client
import ssl
import time

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}

BIG_HDRS = "large_client_header_buffers 4 32k;"


def _notify_for(agent, uri, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        n = agent.stats().get("last_notify") or {}
        if n.get("uri") == uri:
            return n
        time.sleep(0.05)
    raise AssertionError(f"no NOTIFY for {uri}")


def _tls_get(s, path, alpn_pad, headers=None):
    """GET over TLS with a ClientHello padded by ~alpn_pad bytes of
    ALPN names; http/1.1 last so nginx still selects it"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    protos = [f"x{i:04d}" + "p" * 245 for i in range(alpn_pad // 251)]
    ctx.set_alpn_protocols(protos + ["http/1.1"])
    c = http.client.HTTPSConnection("127.0.0.1", s.listen_port,
                                    context=ctx, timeout=5)
    try:
        c.request("GET", path, headers=headers or {})
        r = c.getresponse()
        r.read()
        return r.status
    finally:
        c.close()


def _conn_survived(s, a, conns):
    st, _, _ = s.request("/after")
    assert st == 200
    _notify_for(a, "/after")
    assert a.fresh_stats()["conns"] == conns


def test_cookie_over_cap_drops_ja4h_raw(stack):
    """~9 KiB of cookies: the cookie ships in the headers KVL and again
    in ja4h-raw, so the full NOTIFY is over the cap while ja4h-raw alone
    is not — the slim NOTIFY still reaches the agent"""
    s = stack(agents_rules=[ALLOW], srv_extra=BIG_HDRS).start()
    a = s.agents[0]
    cookie = "; ".join(f"c{i}=" + "v" * 890 for i in range(10))
    st, _, _ = s.request("/c", headers={"Cookie": cookie})
    assert st == 200
    n = _notify_for(a, "/c")
    assert n["ja4h"]
    assert "ja4h-raw" not in n
    assert any(h[0] == "cookie" and h[1] == cookie for h in n["headers"])
    _conn_survived(s, a, a.fresh_stats()["conns"])


def test_notify_under_cap_keeps_ja4h_raw(stack):
    """a cookie that makes the fast-path bound exceed the cap while the
    encoded NOTIFY still fits: ja4h-raw must stay"""
    s = stack(agents_rules=[ALLOW], srv_extra=BIG_HDRS).start()
    a = s.agents[0]
    cookie = "sess=" + "y" * 7500
    st, _, _ = s.request("/k", headers={"Cookie": cookie})
    assert st == 200
    n = _notify_for(a, "/k")
    assert n["ja4h"]
    assert "sess=" + "y" * 7500 in n["ja4h-raw"]
    _conn_survived(s, a, a.fresh_stats()["conns"])


def test_big_client_hello_drops_ch_raw(stack):
    """a ~10 KiB ClientHello against an 8 KiB max-frame-size: ch-raw
    alone exceeds the cap — the NOTIFY goes out slim, with ja4 but
    without ch-raw.  The agent lowers the cap instead of the hello
    growing past 16 KiB: some TLS libraries refuse a bigger hello"""
    rules = dict(ALLOW, hello_seq=[{"max_frame": 8192}] * 16)
    s = stack(agents_rules=[rules], ssl=True,
              srv_extra="xngin_tls_inspect on;").start()
    a = s.agents[0]
    assert _tls_get(s, "/h", 10000) == 200
    n = _notify_for(a, "/h")
    assert n["ja4"]
    assert n["alpn"] == "http/1.1"
    assert "ch-raw" not in n
    assert "fp-skipped" not in n
    _conn_survived(s, a, a.fresh_stats()["conns"])


def test_client_hello_and_cookie_over_cap(stack):
    """ch-raw and ja4h-raw each under the cap, the full NOTIFY over it:
    both bulk fields are dropped, the fingerprints stay"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on; " + BIG_HDRS).start()
    a = s.agents[0]
    cookie = "sess=" + "y" * 5000
    assert _tls_get(s, "/hc", 6000, headers={"Cookie": cookie}) == 200
    n = _notify_for(a, "/hc")
    assert n["ja4"] and n["ja4h"]
    assert "ch-raw" not in n
    assert "ja4h-raw" not in n
    assert any(h[0] == "cookie" and h[1] == cookie for h in n["headers"])


def test_client_hello_under_cap_keeps_ch_raw(stack):
    """a ~8 KiB ClientHello fits: ch-raw is sent in full"""
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra="xngin_tls_inspect on;").start()
    a = s.agents[0]
    assert _tls_get(s, "/u", 8000) == 200
    n = _notify_for(a, "/u")
    assert n["ja4"]
    raw = bytes.fromhex(n["ch-raw"]["bin"])
    assert raw[0] == 0x01                      # client_hello msg type
    assert int.from_bytes(raw[1:4], "big") == len(raw) - 4
    assert len(raw) > 8000


def test_async_body_slim_over_cap_sends_no_body(stack):
    """async + body_inspect: the slim NOTIFY of a POST is still over the
    cap (a big plain header), so the step fails locally and is shed.
    No BODY frame may follow on the stream that never got a NOTIFY"""
    rules = dict(ALLOW, hello_seq=[{"max_frame": 4096}] * 16)
    s = stack(agents_rules=[rules], srv_extra=BIG_HDRS,
              loc_extra="xngin_mode async; xngin_body_inspect on; "
                        "xngin_body_max 128k;").start()
    a = s.agents[0]
    assert s.request("/before")[0] == 200
    _notify_for(a, "/before")
    conns = a.fresh_stats()["conns"]
    st, _, _ = s.request("/up", method="POST", data=b"a=" + b"1" * 4000,
                         headers={"x-pad": "p" * 6000, "content-type":
                                  "application/x-www-form-urlencoded"})
    assert st == 200
    _conn_survived(s, a, conns)
    assert s.status()["groups"][0]["shed"] == 1
    st = a.fresh_stats()
    assert st["notifies"] == 2                  # /before and /after
    assert st["bodies"] == 0 and st["orphan_bodies"] == 0, st


def test_excluded_header_not_charged_to_send_queue(stack):
    """a header xngin_header_exclude keeps off the wire must not size
    the NOTIFY's send pkt: a 20 KiB excluded header would charge each
    queued NOTIFY over 20 KiB against send_queue and shed async steps
    while a few KiB are queued"""
    rules = dict(ALLOW, rcvbuf=4096,
                 rules=[{"match": {"uri_contains": "/stall"},
                         "verdict": {"action": "allow"},
                         "behavior": {"stall": True}}])
    s = stack(agents_rules=[rules], srv_extra=BIG_HDRS,
              group_extra="send_queue 256k;",
              loc_extra="xngin_mode async; "
                        "xngin_header_exclude x-pad;").start()
    assert s.request("/stall")[0] == 200
    _notify_for(s.agents[0], "/stall")

    def conn():
        return s.status()["groups"][0]["agents"][0]["conns"][0]

    for _ in range(200):                 # back the conn's queue up
        if conn()["out_bytes"] > 0:
            break
        assert s.request("/fill", headers={"x-fill": "f" * 12000})[0] \
            == 200
    assert conn()["out_bytes"] > 0
    shed = s.status()["groups"][0]["shed"]
    for _ in range(20):
        assert s.request("/pad", headers={"x-pad": "p" * 20000})[0] == 200
    assert s.status()["groups"][0]["shed"] == shed


def test_excluded_content_encoding_not_charged_to_tap_notify(stack):
    """the response NOTIFY's req-headers never carry an excluded
    Content-Encoding, body inspection or not, so it must not size the
    NOTIFY's send pkt: with send_queue 12k a tap may queue a pkt under
    6k (half the mark: the group also serves blocking steps).  The
    NOTIFY fits a 4 KiB pkt; a 6000-byte excluded Content-Encoding
    counted in its bound would take an 8 KiB one and drop the tap"""
    s = stack(agents_rules=[ALLOW], srv_extra=BIG_HDRS,
              group_extra="send_queue 12k;",
              loc_blocks="location /tap/ { xngin_response async; "
                         "xngin_response_group waf; "
                         "xngin_body_inspect on; "
                         "xngin_header_exclude content-encoding; "
                         "proxy_pass http://backend; }\n").start()
    st, _, _ = s.request("/tap/ce", headers={"Content-Encoding": "g" * 6000})
    assert st == 200

    def tap(g):
        return g["tap_sent"] + g["tap_dropped"] >= 1

    g = stacklib.poll(lambda: s.status()["groups"][0], tap, 2.0)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g


def test_long_content_encoding_under_body_inspect(stack):
    """under body inspection Content-Encoding passes
    `xngin_header_exclude content-encoding` and counts toward the cap
    like any header that is sent: a ~9 KiB one still reaches the agent,
    a ~20 KiB one puts the NOTIFY over the cap, so the step fails
    (503 under fail close) with no NOTIFY sent and the agent conn kept.
    Without body inspection the exclude applies and the same 20 KiB
    header never reaches the NOTIFY"""
    ex = "xngin_header_exclude content-encoding;"
    s = stack(agents_rules=[ALLOW], srv_extra=BIG_HDRS,
              loc_extra="xngin_body_inspect on; " + ex,
              loc_blocks="location /plain/ { xngin_enable on; "
                         "xngin_group waf; xngin_fail close; "
                         f"{ex} proxy_pass http://backend; }}\n").start()
    a = s.agents[0]
    assert s.request("/before")[0] == 200
    _notify_for(a, "/before")
    conns = a.fresh_stats()["conns"]

    ce9 = "g" * 9000
    assert s.request("/ce9", headers={"Content-Encoding": ce9})[0] == 200
    n = _notify_for(a, "/ce9")
    assert [h[1] for h in n["headers"]
            if h[0] == "content-encoding"] == [ce9]

    ce20 = "g" * 20000
    assert s.request("/ce20", headers={"Content-Encoding": ce20})[0] == 503

    assert s.request("/plain/ce20",
                     headers={"Content-Encoding": ce20})[0] == 200
    n = _notify_for(a, "/plain/ce20")
    assert all(h[0] != "content-encoding" for h in n["headers"])

    _conn_survived(s, a, conns)
    # /before, /ce9, /plain/ce20 and /after: none for /ce20
    assert a.fresh_stats()["notifies"] == 4
