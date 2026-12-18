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
from resp_path_util import http_resp, raw_backend, raw_exchange  # noqa

ALLOW = {"default": {"action": "allow"}, "rules": []}

BIG_HDRS = "large_client_header_buffers 4 32k; xngin_ja4h_inspect on;"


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
    cap (a big plain header), so the step is shed (a head oversize, not
    counted as a shed of a full or lost conn).  No BODY frame may follow
    on the stream that never got a NOTIFY"""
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
    g = s.status()["groups"][0]
    assert (g["shed"], g["head_oversize"]) == (0, 1), g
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


# a tap location whose NOTIFY fits a 4 KiB send pkt: with send_queue
# 12k a tap may queue a pkt under 6k (half the mark: the group also
# serves blocking steps), so a tap NOTIFY held in a pkt sized by an
# over-counting bound (8 or 16 KiB), or by its fixed allowances on top
# of a NOTIFY of a few KiB, is dropped
TAP_12K = "send_queue 12k;"

# bytes of a send pkt before its payload, for the frame header
XNAP_PKT_HEADROOM = 32


def _tap_loc(path, extra=""):
    return (f"location {path} {{ xngin_response async; "
            "xngin_response_group waf; " + extra +
            " proxy_pass http://backend; }\n")


def _taps(s, n):
    """group counters once n taps were sent or dropped"""
    return stacklib.poll(lambda: s.status()["groups"][0],
                         lambda g: g["tap_sent"] + g["tap_dropped"] >= n,
                         2.0)


def test_excluded_content_encoding_not_charged_to_tap_notify(stack,
                                                            raw_backend):
    """the response NOTIFY must be sized by the headers it encodes.
    Its req-headers never carry an excluded Content-Encoding, body
    inspection or not; its headers never carry an excluded upstream
    response header.  A 6000-byte one of either counted for the tap's
    pkt would drop the tap (see TAP_12K)"""
    tap = ("xngin_body_inspect on; "
           "xngin_header_exclude content-encoding x-big; "
           "proxy_buffer_size 8k;")
    # /tap/pad/ answers with a 6000-byte x-big response header
    be = raw_backend({"/": http_resp(200, headers={"X-Big": "b" * 6000},
                                     body=b"ok\n")})
    s = stack(agents_rules=[ALLOW], srv_extra=BIG_HDRS,
              group_extra=TAP_12K,
              loc_blocks=_tap_loc("/tap/", tap)
              + _tap_loc("/tap/pad/", tap).replace(
                  "http://backend", f"http://{be.addr}")).start()
    st, _, _ = s.request("/tap/ce", headers={"Content-Encoding": "g" * 6000})
    assert st == 200
    g = _taps(s, 1)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g

    st, hdrs, _ = s.request("/tap/pad/")
    hdrs = {k.lower(): v for k, v in hdrs.items()}
    assert st == 200 and len(hdrs["x-big"]) == 6000
    g = _taps(s, 2)
    assert g["tap_sent"] == 2 and g["tap_dropped"] == 0, g
    res = s.agents[0].fresh_stats()["last_response"]
    assert res["uri"] == "/tap/pad/"
    assert "x-big" not in res["headers"]


def test_xngin_vars_sized_by_value(stack):
    """the NOTIFY bound counts each xngin_var at its evaluated size, not
    a flat budget per var: 24 one-byte vars fit the tap's 4 KiB pkt
    (a 280-byte budget each would take an 8 KiB one and drop the tap,
    see TAP_12K).  A 3000-byte var still fits a 4 KiB pkt once
    encoded, and the tap holds it in one: the bound's fixed allowances
    on top of it would take a 16 KiB pkt and drop the tap.  A
    5000-byte value reaches both NOTIFYs whole"""
    many = " ".join(f"xngin_var v{i:02d} x;" for i in range(24))
    s = stack(agents_rules=[ALLOW], group_extra=TAP_12K,
              loc_extra="xngin_response on; xngin_var long $http_x_long;",
              loc_blocks=_tap_loc("/tap/", many)
              + _tap_loc("/tapm/", "xngin_header_exclude x-mid; "
                                   "xngin_var mid $http_x_mid;")).start()
    a = s.agents[0]
    assert s.request("/tap/v")[0] == 200
    g = _taps(s, 1)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g
    res = a.fresh_stats()["last_response"]
    assert res["uri"] == "/tap/v"
    assert dict(res["kvs"]["vars"]) == {f"v{i:02d}": "x" for i in range(24)}

    mid = "M" * 3000
    assert s.request("/tapm/v", headers={"X-Mid": mid})[0] == 200
    g = _taps(s, 2)
    assert g["tap_sent"] == 2 and g["tap_dropped"] == 0, g
    res = a.fresh_stats()["last_response"]
    assert res["uri"] == "/tapm/v"
    assert dict(res["kvs"]["vars"]) == {"mid": mid}

    long = "L" * 5000
    assert s.request("/long", headers={"X-Long": long})[0] == 200
    st = stacklib.poll(a.fresh_stats,
                       lambda st: (st["last_response"] or {}).get("uri")
                       == "/long", 2.0)
    assert dict(st["last_request"]["vars"]) == {"long": long}
    assert dict(st["last_response"]["kvs"]["vars"]) == {"long": long}


def test_xngin_var_tap_leaves_uncached_pkt(stack):
    """sized by value, an xngin_var can put a tap's NOTIFY a little under
    the 16 KiB pkt class while its bound, the fixed allowances on top,
    reserves an exact pkt past that class: the encoded NOTIFY moves to
    a 16 KiB pkt and the exact one is freed, and the tap goes out whole.
    Half of send_queue 34600 (the group also inspects requests at /)
    holds the 16 KiB pkt but not the exact one (about 1.7 KiB more), so
    a tap left in the bound's pkt is dropped.  Two header lines under
    nginx's default 8 KiB each make the var"""
    s = stack(agents_rules=[ALLOW], group_extra="send_queue 34600;",
              loc_blocks=_tap_loc("/tapx/", "xngin_header_exclude x-a x-b; "
                                  "xngin_var big $http_x_a$http_x_b;"))
    s.start()
    a = s.agents[0]

    def tap(n, b):
        assert s.request("/tapx/v", headers={"X-A": "a" * 8000,
                                             "X-B": "b" * b})[0] == 200
        g = _taps(s, n)
        assert g["tap_sent"] == n and g["tap_dropped"] == 0, g
        # tap_sent counts a queued NOTIFY: wait until the stub has it
        st = stacklib.poll(a.stats,
                           lambda st: st.get("res_notifies", 0) >= n, 2.0)
        assert st["res_notifies"] == n, st
        assert dict(st["last_response"]["kvs"]["vars"]) == {
            "big": "a" * 8000 + "b" * b}
        return st["last_notify_len"]

    # a NOTIFY 128 bytes short of the 16 KiB class: its bound, over
    # 256 bytes above what is encoded, is past the class
    want = 16384 - XNAP_PKT_HEADROOM - 128
    n = tap(1, 100)
    assert tap(2, 100 + want - n) == want


def test_response_notify_sized_by_original_uri(stack):
    """the response NOTIFY carries the original request target, also
    after an internal redirect, and is sized by it: a redirect from a
    short URI to a 5000-byte target keeps the tap in its 4 KiB pkt (the
    target's size counted would drop it, see TAP_12K); one from a
    1000-byte URI to a short target reports the long one"""
    # the target comes from a header the NOTIFY leaves out
    s = stack(agents_rules=[ALLOW], group_extra=TAP_12K,
              loc_blocks=_tap_loc("/tap/", "xngin_header_exclude x-to;")
              + "location = /short { rewrite ^ /tap/$http_x_to last; }\n"
              + "location /long/ { rewrite ^ /tap/s last; }\n").start()
    a = s.agents[0]
    assert s.request("/short", headers={"X-To": "t" * 5000})[0] == 200
    g = _taps(s, 1)
    assert g["tap_sent"] == 1 and g["tap_dropped"] == 0, g
    assert a.fresh_stats()["last_response"]["uri"] == "/short"

    orig = "/long/" + "o" * 1000
    assert s.request(orig)[0] == 200
    g = _taps(s, 2)
    assert g["tap_sent"] == 2 and g["tap_dropped"] == 0, g
    assert a.fresh_stats()["last_response"]["uri"] == orig


def test_content_encoding_at_default_header_limit(stack):
    """under nginx's default large_client_header_buffers (4 8k) one
    header line fits 8 KiB, so a Content-Encoding value is at most 8172
    bytes: that one passes `xngin_header_exclude content-encoding`
    under body inspection and reaches the agent whole, a NOTIFY under
    the 16 KiB frame cap.  One byte more is nginx's own 400.  The cap
    bounds the whole NOTIFY, not one line: the buffers admit several
    such lines, and every one is forwarded, so two put the NOTIFY over
    the cap, and so does one next to an 8180-byte header that fits
    alone; each time the head is uninspectable (nginx's own 400 under
    xngin_head_uninspectable deny, whatever xngin_fail says) with no
    NOTIFY sent"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="xngin_body_inspect on; "
                        "xngin_header_exclude content-encoding;").start()
    a = s.agents[0]
    ce = "g" * 8172
    assert s.request("/ce", headers={"Content-Encoding": ce})[0] == 200
    n = _notify_for(a, "/ce")
    assert [h[1] for h in n["headers"]
            if h[0] == "content-encoding"] == [ce]
    assert s.request("/over", headers={"Content-Encoding": ce + "g"})[0] \
        == 400
    conns = a.fresh_stats()["conns"]
    two = (f"GET /two HTTP/1.1\r\nHost: a\r\nContent-Encoding: {ce}\r\n"
           f"Content-Encoding: {ce}\r\nConnection: close\r\n\r\n")
    buf, _, _ = raw_exchange(s.listen_port, two.encode())
    assert buf.startswith(b"HTTP/1.1 400 "), buf[:40]

    pad = "p" * 8180
    assert s.request("/pad", headers={"X-Pad": pad})[0] == 200
    n = _notify_for(a, "/pad")
    assert [h[1] for h in n["headers"] if h[0] == "x-pad"] == [pad]
    assert s.request("/padce", headers={"X-Pad": pad,
                                        "Content-Encoding": ce})[0] == 400
    _conn_survived(s, a, conns)
    # /ce, /pad and /after: none for /two or /padce
    assert a.fresh_stats()["notifies"] == 3


def test_long_content_encoding_under_body_inspect(stack):
    """models a raised large_client_header_buffers (BIG_HDRS, 4 32k):
    only past the default limit can one header line alone, with no
    other large field beside it, push a NOTIFY over the 16 KiB cap.  Under body inspection Content-Encoding passes
    `xngin_header_exclude content-encoding` and counts toward the cap
    like any header that is sent: a ~9 KiB one still reaches the agent,
    a ~20 KiB one puts the NOTIFY over the cap, so the head is
    uninspectable (nginx's own 400 under xngin_head_uninspectable deny)
    with no NOTIFY sent and the agent conn kept.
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
    assert s.request("/ce20", headers={"Content-Encoding": ce20})[0] == 400

    assert s.request("/plain/ce20",
                     headers={"Content-Encoding": ce20})[0] == 200
    n = _notify_for(a, "/plain/ce20")
    assert all(h[0] != "content-encoding" for h in n["headers"])

    _conn_survived(s, a, conns)
    # /before, /ce9, /plain/ce20 and /after: none for /ce20
    assert a.fresh_stats()["notifies"] == 4
