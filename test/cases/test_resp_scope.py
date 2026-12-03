"""Where xngin_response takes effect: hold mode needs xngin_enable on and
a group, so elsewhere it leaves the request, the config load and the TLS
ban scope as with xngin_response off; request picks count open streams
as without taps; xngin_enable off also stops an inherited tap."""

import socket
import ssl
import subprocess
import time

import pytest

from resp_tap_util import Backend, raw_get, res_streams, wait_stats
from stacklib import NGINX_BIN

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
                                "xngin_response_group waf;", False),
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


def _nginx_t(s):
    p = subprocess.run([NGINX_BIN, "-t", "-c", s.conf, "-p", s.root],
                       capture_output=True, text=True)
    return p.returncode, p.stderr


@pytest.mark.parametrize("loc", [
    "xngin_enable off; xngin_group nope; xngin_response on;",
    "xngin_response on; xngin_response_group nope;"])
def test_hold_without_enable_resolves_no_group(stack, loc):
    """xngin_response on without xngin_enable on never holds: its group
    names are not looked up, as with xngin_response off"""
    s = stack(agents_rules=[ALLOW],
              loc_blocks=f"location /r/ {{ {loc} return 204; }}\n")
    rc, err = _nginx_t(s)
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


@pytest.mark.parametrize("mode", ["on", "async"])
def test_response_without_enable_binds_no_ja4_ban(stack, mode):
    """a server whose locations only name a group for responses
    (xngin_enable off) is out of that group's ban-ja4 scope"""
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
        location / {{
            xngin_enable off;
            xngin_group waf;
            xngin_response {mode};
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


def test_tap_stops_where_enable_off(stack):
    """xngin_enable off stops an inherited xngin_response async (also in
    nested locations); written next to it, the location taps without
    request inspection; xngin_enable unset taps"""
    be = Backend({p: {"headers": {"Content-Type": "text/html"},
                      "body": BODY}
                  for p in ("/r/a", "/r/n/a", "/s/a", "/t/a")})
    pp = f"proxy_pass http://127.0.0.1:{be.port};"
    try:
        s = stack(agents_rules=[ALLOW],
                  srv_extra="xngin_group waf; xngin_response async;",
                  loc_blocks=(
                      f"location /r/ {{ xngin_enable off; {pp} "
                      f"location /r/n/ {{ {pp} }} }}\n"
                      f"location /s/ {{ xngin_enable off; "
                      f"xngin_response async; {pp} }}\n"
                      f"location /t/ {{ {pp} }}\n")).start()
        for p in ("/r/a", "/r/n/a", "/s/a", "/t/a"):
            st, _, body, _ = raw_get(s.listen_port, p)
            assert st == 200 and body == BODY, (p, st)
        wait_stats(s.agents[0], lambda x: len(x["res_streams"]) >= 2)
        time.sleep(0.6)
        uris = sorted(r["uri"] for r in res_streams(s.agents[0])
                      if r["uri"][:3] in ("/r/", "/s/", "/t/"))
        assert uris == ["/s/a", "/t/a"], uris
    finally:
        be.close()


def test_request_pick_counts_streams_only(stack):
    """least-loaded request picks compare open streams: at equal streams
    the first agent wins even with bytes still queued to it"""
    stall = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/stall"},
         "behavior": {"stall": True}}]}
    s = stack(agents_rules=[stall, ALLOW], timeout="200ms", fail="open",
              loc_extra="xngin_body_inspect on; xngin_body_max 4m; "
                        "client_max_body_size 8m;").start()
    s.request("/stall")                 # agent 0 stops reading
    # times out on agent 0 too, its body still queued there
    s.request("/big", method="POST", data=b"x" * (3 << 20))
    time.sleep(0.6)
    a1 = s.agents[1].stats()["notifies"]
    s.request("/x")
    time.sleep(0.6)
    assert s.agents[1].stats()["notifies"] == a1 == 0
    log = s.access_log().strip().splitlines()
    assert "err=timeout" in log[-1], log[-3:]
