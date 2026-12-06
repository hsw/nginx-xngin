"""RP-12 residual: 412 whose error_page target holds the response.

A precondition failure on a static file (If-Unmodified-Since older
than the mtime) makes not_modified finalize the request with 412; error_page sends it
to a location with xngin_response on. The agent sees the response
NOTIFY and allows it, but the client gets 0 bytes and the connection
closes (access log: 412). Same without xngin on the target: 412 with
the custom page. Fixed: 412 with the custom page. Pre-existing (also
at 57114cc).
"""

import pytest

import stacklib
from resp_path_util import dead_sock, raw_exchange, rules, xloc
from resp_tap_util import res_streams, wait_stats

IUS = "Mon, 01 Jan 2001 00:00:00 GMT"


def _run(stack, tmp_path, target_xngin, r=None, extra="", groups=None):
    www = tmp_path / "www" / "p"
    www.mkdir(parents=True)
    (www / "f").write_bytes(b"ORIGIN\n")
    (tmp_path / "www" / "e412.html").write_bytes(b"CUSTOM-412\n")
    # static target (stock nginx cannot serve a 412 error_page through
    # proxy_pass); etag off keeps RP-1 (#8) out of the picture
    target = f"alias {tmp_path}/www/e412.html; etag off;"
    # source: plain static file (no xngin; etag off keeps it simple)
    blocks = (f"location /p/ {{ root {tmp_path}/www; etag off; "
              f"error_page 412 /e412; }}\n"
              + (xloc("= /e412", target, extra) if target_xngin
                 else f"location = /e412 {{ {target} }}\n"))
    s = stack(agents_rules=[r or rules()], loc_blocks=blocks,
              extra_groups=groups).start()
    buf, _, _ = raw_exchange(
        s.listen_port,
        (f"GET /p/f HTTP/1.1\r\nHost: example.test\r\n"
         f"If-Unmodified-Since: {IUS}\r\nConnection: close\r\n\r\n").encode())
    return buf, s


def test_412_error_page_control(stack, tmp_path):
    buf, _ = _run(stack, tmp_path, target_xngin=False)
    assert buf.startswith(b"HTTP/1.1 412") and b"CUSTOM-412" in buf


def test_412_error_page_target_under_xngin_response(stack, tmp_path):
    """the page of a filter-finalized 412 is observed, not held: the
    agent gets a headers-only NOTIFY, and its deny (under fail close)
    does not reach the client"""
    deny = rules(res_default={"action": "deny", "status": 403})
    buf, s = _run(stack, tmp_path, target_xngin=True, r=deny)
    assert buf.startswith(b"HTTP/1.1 412"), buf[:80]
    assert b"CUSTOM-412" in buf
    wait_stats(s.agents[0], lambda x: x["res_streams"])
    rs = res_streams(s.agents[0])
    assert len(rs) == 1, rs
    r = rs[0]
    assert r["status"] == 412 and not r["has_body"], r
    assert r["frames"] == 0 and not r["last"] and not r["aborted"], r


@pytest.mark.parametrize("fail", ["close", "open"])
def test_412_error_page_target_response_group_down(stack, tmp_path, fail):
    """the observe-only page needs the NOTIFY to go out: with the
    response group unavailable the page follows the fail policy, a 503
    under fail close and the page itself under fail open"""
    dead = dead_sock(stacklib.free_port())
    buf, s = _run(stack, tmp_path, target_xngin=True,
                  extra=f"xngin_fail {fail}; xngin_response_group dead;",
                  groups={"dead": [dead]})
    if fail == "close":
        assert buf.startswith(b"HTTP/1.1 503"), buf[:80]
        assert b"CUSTOM-412" not in buf
    else:
        assert buf.startswith(b"HTTP/1.1 412"), buf[:80]
        assert b"CUSTOM-412" in buf
    # no NOTIFY reached the live group either
    assert res_streams(s.agents[0]) == []
    log = s.error_log()
    assert "[alert]" not in log and "[emerg]" not in log, log[-2000:]
