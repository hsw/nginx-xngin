"""Where xngin_response takes effect: hold mode needs xngin_enable on and
a group, so elsewhere it leaves the request, the config load and the TLS
ban scope as with xngin_response off; request picks count open streams
as without taps; a tap does not depend on xngin_enable."""

import socket
import ssl
import time

import pytest

from resp_path_util import req_notifies
from resp_tap_util import Backend, raw_get, res_streams, wait_stats

ALLOW = {"default": {"action": "allow"}, "rules": []}
BODY = b"0123456789" * 10


def _range_hit(be, path, timeout=2.0):
    """headers the backend got for path (waits for a mirror's hit)"""
    end = time.time() + timeout
    while time.time() < end:
        for (_, p, _), h in zip(list(be.hits), list(be.req_headers)):
            if p.split("?")[0] == path:
                return h
        time.sleep(0.05)
    raise AssertionError(f"no backend hit for {path}: {be.hits}")


# where hold can't happen the client's Range reaches the upstream
RANGE_CASES = {
    "enable_off": ("", "xngin_enable off; xngin_group waf; "
                       "xngin_response on;", True),
    "inherit_enable_off": ("xngin_response on;", "xngin_enable off;",
                           True),
    "no_group": ("", "xngin_enable on; xngin_response on;", True),
    "hold": ("", "xngin_enable on; xngin_group waf; xngin_response on;",
             False),
    "hold_response_group": ("", "xngin_enable on; xngin_response on; "
                                "xngin_response_group waf;", True),
    # async never holds: Range reaches the upstream, with or without a
    # request step
    "async_enable": ("", "xngin_enable on; xngin_group waf; "
                         "xngin_response async;", True),
    "async_response_group": ("", "xngin_enable on; xngin_response async; "
                                 "xngin_response_group waf;", True),
}


@pytest.mark.parametrize("case", list(RANGE_CASES))
def test_hold_range_strip_only_where_held(stack, case):
    srv, loc, forwarded = RANGE_CASES[case]
    be = Backend({"/r/a": {"headers": {"Content-Type": "text/html"},
                           "body": BODY}})
    try:
        s = stack(agents_rules=[ALLOW], srv_extra=srv, loc_group="",
                  loc_blocks=f"location /r/ {{ {loc} proxy_pass "
                             f"http://127.0.0.1:{be.port}; }}\n").start()
        st, _, _, _ = raw_get(s.listen_port, "/r/a",
                              headers={"Range": "bytes=0-9"})
        assert st in (200, 206), st
        h = _range_hit(be, "/r/a")
        if forwarded:
            assert h.get("range") == "bytes=0-9", h
        else:
            assert "range" not in h, h
    finally:
        be.close()


def test_hold_range_kept_for_subrequests(stack):
    """a subrequest is never held: a mirror into a hold location keeps
    the client's Range"""
    be = Backend({"/r/a": {"body": BODY}, "/mh": {"body": BODY}})
    try:
        s = stack(agents_rules=[ALLOW], loc_blocks=(
            f"location /r/ {{ mirror /mirror; "
            f"proxy_pass http://127.0.0.1:{be.port}; }}\n"
            "location = /mirror { internal; xngin_enable on; "
            "xngin_group waf; xngin_response on; "
            f"proxy_pass http://127.0.0.1:{be.port}/mh; }}\n")).start()
        raw_get(s.listen_port, "/r/a", headers={"Range": "bytes=0-9"})
        assert _range_hit(be, "/mh").get("range") == "bytes=0-9"
        assert _range_hit(be, "/r/a").get("range") == "bytes=0-9"
    finally:
        be.close()


@pytest.mark.parametrize("loc", [
    "xngin_enable off; xngin_group nope; xngin_response on;",
    "xngin_response on; xngin_response_group nope;"])
def test_hold_without_enable_resolves_no_group(stack, loc):
    """xngin_response on without xngin_enable on never holds: its group
    names are not looked up, as with xngin_response off"""
    s = stack(agents_rules=[ALLOW],
              loc_blocks=f"location /r/ {{ {loc} return 204; }}\n")
    rc, err = s.nginx_t()
    assert rc == 0, err


def _tls_get(port, sni, path="/"):
    ctx = ssl._create_unverified_context()
    sock = socket.create_connection(("127.0.0.1", port), 5)
    conn = ctx.wrap_socket(sock, server_hostname=sni)
    try:
        conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {sni}\r\n"
                     "Connection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        conn.close()
    return int(data.split(b" ", 2)[1])


@pytest.mark.parametrize("mode", ["on", "async", "inherited"])
def test_response_without_enable_binds_no_ja4_ban(stack, mode):
    """a server whose locations only name a group for responses
    (xngin_enable off) is out of that group's ban-ja4 scope"""
    srv, loc = "", f"xngin_group waf; xngin_response {mode};"
    if mode == "inherited":
        srv, loc = "xngin_group waf; xngin_response async;", ""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/banja4"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ja4", "ja4": "$hello",
                                  "ttl": 60}}}]}

    def vhost(s):
        return f"""
    server {{
        listen {s.listen_port} ssl;
        server_name b.example;
        ssl_certificate {s.cert};
        ssl_certificate_key {s.key};
        {srv}
        location / {{
            xngin_enable off;
            {loc}
            proxy_pass http://backend;
        }}
    }}"""

    s = stack(agents_rules=[rules], ssl=True,
              srv_extra="server_name a.example;\n"
                        "        xngin_tls_inspect on;",
              server_blocks=vhost).start()
    assert _tls_get(s.listen_port, "a.example", "/banja4") == 200
    time.sleep(0.3)
    with pytest.raises(OSError):
        _tls_get(s.listen_port, "a.example")
    assert _tls_get(s.listen_port, "b.example") == 200


def test_tap_independent_of_enable(stack):
    """xngin_enable is request inspection only: an inherited
    xngin_response async still taps under xngin_enable off, without a
    request NOTIFY; xngin_response off stops it (also nested)"""
    paths = ("/r/a", "/r/n/a", "/r/n/m/a", "/t/a")
    be = Backend({p: {"headers": {"Content-Type": "text/html"},
                      "body": BODY} for p in paths})
    pp = f"proxy_pass http://127.0.0.1:{be.port};"
    try:
        s = stack(agents_rules=[ALLOW],
                  srv_extra="xngin_enable on; xngin_group waf; "
                            "xngin_response async;",
                  loc_blocks=(
                      f"location /r/ {{ xngin_enable off; {pp} "
                      f"location /r/n/ {{ xngin_response off; {pp} "
                      f"location /r/n/m/ {{ {pp} }} }} }}\n"
                      f"location /t/ {{ {pp} }}\n")).start()
        for p in paths:
            st, _, body, _ = raw_get(s.listen_port, p)
            assert st == 200 and body == BODY, (p, st)
        # one agent conn: the last request's tap ends after every frame
        # of the requests before it
        assert s.keepalive == 1
        st = wait_stats(s.agents[0], lambda x: any(
            r["uri"] == "/t/a" and r["last"] for r in x["res_streams"]))
        rs = sorted((r["uri"], r["len"], r["last"])
                    for r in res_streams(s.agents[0])
                    if r["uri"][:3] in ("/r/", "/t/"))
        assert rs == [("/r/a", len(BODY), True),
                      ("/t/a", len(BODY), True)], rs
        # request inspection only where xngin_enable is on
        assert req_notifies(st) == 1, st
    finally:
        be.close()


def test_request_pick_counts_streams_only(stack):
    """least-loaded request picks compare open streams: at equal streams
    the first agent wins even with bytes still queued to it"""
    stall = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/stall"},
         "behavior": {"stall": True}}]}
    # a log of its own with the URI: the shared format has none
    s = stack(agents_rules=[stall, ALLOW], timeout="200ms", fail="open",
              main_extra="log_format pickuri '$uri $status "
                         "err=$xngin_error';",
              loc_extra="xngin_body_inspect on; xngin_body_max 4m; "
                        "client_max_body_size 8m; "
                        "access_log logs/uri.log pickuri;").start()
    s.request("/stall")                 # agent 0 stops reading
    # times out on agent 0 too, its body still queued there
    s.request("/big", method="POST", data=b"x" * (3 << 20))
    time.sleep(0.6)
    a1 = s.agents[1].fresh_stats()["notifies"]
    s.request("/x")
    time.sleep(0.6)
    assert s.agents[1].fresh_stats()["notifies"] == a1 == 0
    # /x's own line: it timed out on agent 0 as well
    def x_lines(log):
        return [ln for ln in log.splitlines() if ln.startswith("/x ")]
    log = s.wait_log(x_lines, name="uri.log")
    assert len(x_lines(log)) == 1, log
    assert " err=timeout" in x_lines(log)[0], log
