"""xngin_bypass: skip the request steps (no request NOTIFY) when any
value is non-empty and not "0" — e.g. everything but form POSTs."""

import socket
import time

from minwaf_util import (LOGLEVEL, WAF_SKIP_MAP, Backend, group_stat,
                         raw_get, res_streams, wait_stats)

ALLOW = {"default": {"action": "allow"}, "rules": []}
DENY = {"default": {"action": "deny", "status": 403}, "rules": []}


def _stack(stack, port, extra="", rules=None, path="/f/", loc_tail=""):
    blocks = (f"location {path} {{ xngin_enable on; xngin_group waf; "
              f"xngin_bypass $waf_skip; {extra} "
              f"{loc_tail or f'proxy_pass http://127.0.0.1:{port};'} }}\n"
              "location = /status { xngin_status; }\n")
    return stack(agents_rules=[rules or ALLOW], main_extra=WAF_SKIP_MAP,
                 loc_blocks=blocks, loglevel=LOGLEVEL).start()


def _post(s, path, ctype, body):
    return s.request(path, method="POST", data=body,
                     headers={"Content-Type": ctype})


def _req_notifies(st):
    return st.get("notifies", 0) - st.get("res_notifies", 0)


def test_bypass_blocking_skips_agent(stack):
    be = Backend({"/f/x": {"body": b"ok"}})
    try:
        s = _stack(stack, be.port, rules=DENY)
        assert s.request("/f/x")[0] == 200                       # bypassed
        assert _post(s, "/f/x", "application/json", b"{}")[0] == 200
        assert _post(s, "/f/x", "application/x-www-form-urlencoded",
                     b"a=1")[0] == 403                            # inspected
        time.sleep(0.7)
        assert _req_notifies(s.agents[0].stats()) == 1
        assert group_stat(s)["bypassed"] == 2
    finally:
        be.close()


def test_bypass_async_form_bodies_reach_agent(stack):
    be = Backend({"/f/x": {"body": b"ok"}})
    try:
        s = _stack(stack, be.port, extra=(
            "xngin_mode async; xngin_body_inspect on; xngin_body_max 128k; "
            "xngin_body_uninspectable pass; xngin_body_replace off;"))
        mp = (b"--BB\r\nContent-Disposition: form-data; name=\"PHPSESSID\""
              b"\r\n\r\nabc\r\n--BB--\r\n")
        cases = [
            ("GET", None, None),
            ("POST", "application/json", b'{"PHPSESSID":"x"}'),
            ("POST", "application/x-www-form-urlencoded", b"PHPSESSID=1"),
            ("POST", "multipart/form-data; boundary=BB", mp),
        ]
        for m, ct, body in cases:
            st, _, out = s.request("/f/x", method=m, data=body,
                                   headers={"Content-Type": ct} if ct else {})
            assert st == 200 and out == b"ok"
        # the upstream got every body intact
        assert [h[2] for h in be.hits] == [b"", cases[1][2], cases[2][2], mp]
        st = wait_stats(s.agents[0], lambda x: x["req_last"] >= 2)
        assert _req_notifies(st) == 2 and st["req_last"] == 2
        assert st["aborts"] == 0
        assert group_stat(s)["bypassed"] == 2
    finally:
        be.close()


def test_bypass_async_big_multipart_truncated(stack):
    be = Backend({"/f/x": {"body": b"ok"}})
    try:
        s = _stack(stack, be.port, extra=(
            "xngin_mode async; xngin_body_inspect on; xngin_body_max 128k; "
            "xngin_body_uninspectable pass; xngin_body_replace off; "
            "client_max_body_size 20m;"))
        mp = (b"--BB\r\nContent-Disposition: form-data; name=\"PHPSESSID\""
              b"\r\n\r\nabc\r\n--BB\r\nContent-Disposition: form-data; "
              b"name=\"f\"; filename=\"a.bin\"\r\n\r\n" + b"z" * (3 << 20)
              + b"\r\n--BB--\r\n")
        t0 = time.time()
        st, _, out = _post(s, "/f/x", "multipart/form-data; boundary=BB", mp)
        assert st == 200 and out == b"ok" and time.time() - t0 < 3
        assert be.hits[-1][2] == mp
        st = wait_stats(s.agents[0], lambda x: x["req_last"] >= 1)
        assert st["req_last"] == 1 and st["body_trunc"] == 1
        assert st["aborts"] == 0
        assert "PHPSESSID" in st["last_body"]
    finally:
        be.close()


def test_bypassed_request_response_still_tapped(stack):
    be = Backend({"/f/x": {"headers": {"Content-Type": "text/html"},
                           "body": b"<p>hi</p>"}})
    try:
        s = _stack(stack, be.port, extra="xngin_response async;")
        st, _, body, _ = raw_get(s.listen_port, "/f/x")
        assert st == 200 and body == b"<p>hi</p>"
        st = wait_stats(s.agents[0], lambda x: any(
            r["last"] for r in x["res_streams"]))
        assert _req_notifies(st) == 0 and st["res_notifies"] == 1
        assert res_streams(s.agents[0])[0]["len"] == len(b"<p>hi</p>")
    finally:
        be.close()


def test_async_body_on_body_discarding_location(stack, tmp_path):
    """a static file discards the POST body in the content phase, so no
    BODY LAST ever goes out: the module must ABORT the stream instead of
    leaving it open on the agent (upstream ef349cd leaves it dangling)"""
    d = tmp_path / "www"
    d.mkdir()
    (d / "x").write_bytes(b"static")
    s = _stack(stack, 0, extra=(
        "xngin_mode async; xngin_body_inspect on; xngin_body_max 128k; "
        "xngin_body_uninspectable pass;"), loc_tail=f"alias {d}/;")
    st, _, out = _post(s, "/f/x", "application/x-www-form-urlencoded",
                       b"PHPSESSID=1&a=2")
    assert st == 405           # static: POST not allowed, body discarded
    st = wait_stats(s.agents[0], lambda x: x["aborts"] >= 1)
    assert _req_notifies(st) == 1
    assert st["aborts"] == 1 and st["req_last"] == 0


def test_bypass_does_not_skip_ip_ban(stack):
    """the bypass predicate is client-controlled (method, content
    type): an agent-pushed IP ban must still deny a bypassed request"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    be = Backend({"/f/x": {"body": b"ok"}, "/f/ban": {"body": b"ok"}})
    try:
        s = _stack(stack, be.port, rules=rules)
        assert s.request("/f/x")[0] == 200                       # bypassed
        assert _post(s, "/f/ban", "application/x-www-form-urlencoded",
                     b"a=1")[0] == 200                            # inspected
        time.sleep(0.3)
        assert s.request("/f/x")[0] == 403                       # banned
        assert _post(s, "/f/x", "application/json", b"{}")[0] == 403
    finally:
        be.close()


def test_async_body_client_gone_mid_upload_aborts(stack):
    """the client leaves mid-upload on an async body stream: no BODY
    LAST will come, so the agent gets ABORT"""
    be = Backend({"/f/x": {"body": b"ok"}})
    try:
        s = _stack(stack, be.port, extra=(
            "xngin_mode async; xngin_body_inspect on; xngin_body_max 128k; "
            "xngin_body_uninspectable pass; xngin_body_replace off;"))
        c = socket.create_connection(("127.0.0.1", s.listen_port))
        c.sendall(b"POST /f/x HTTP/1.1\r\nHost: x\r\n"
                  b"Content-Type: application/x-www-form-urlencoded\r\n"
                  b"Content-Length: 100000\r\n\r\n" + b"a=" + b"1" * 20000)
        st = wait_stats(s.agents[0], lambda x: _req_notifies(x) >= 1)
        c.close()
        st = wait_stats(s.agents[0], lambda x: x["aborts"] >= 1)
        assert _req_notifies(st) == 1
        assert st["aborts"] == 1 and st["req_last"] == 0
        assert be.hits == []
    finally:
        be.close()


def test_bypass_keeps_hold_mode_response_inspection(stack):
    """bypass skips only the request steps: under xngin_response on a
    bypassed response is still held and inspected, and a response deny
    still applies (no silent fail-open of the response policy)"""
    rules = dict(ALLOW, res_rules=[
        {"match": {"body_contains": "LEAK"},
         "verdict": {"action": "deny", "status": 403}}])
    be = Backend({"/f/x": {"headers": {"Content-Type": "text/html"},
                           "body": b"<p>LEAK</p>"},
                  "/f/y": {"headers": {"Content-Type": "text/html"},
                           "body": b"<p>hi</p>"}})
    try:
        s = _stack(stack, be.port, rules=rules,
                   extra="xngin_response on;")
        st, _, body = s.request("/f/y")
        assert st == 200 and body == b"<p>hi</p>"
        st, _, body = s.request("/f/x")
        assert st == 403 and b"LEAK" not in body
        st = wait_stats(s.agents[0], lambda x: x["res_notifies"] >= 2)
        assert _req_notifies(st) == 0 and st["res_notifies"] == 2
        assert group_stat(s)["bypassed"] == 2
    finally:
        be.close()


def test_ip_ban_response_not_tapped(stack):
    """the engine's own ban 403 is module-generated content, like a
    cached or verdict deny: no http-response NOTIFY, no tap slot"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/ban"},
         "verdict": {"action": "allow"},
         "behavior": {"control": {"op": "ban-ip", "ip": "127.0.0.1",
                                  "ttl": 60}}}]}
    be = Backend({"/f/x": {"headers": {"Content-Type": "text/html"},
                           "body": b"<p>hi</p>"},
                  "/f/ban": {"body": b"ok"}})
    try:
        s = _stack(stack, be.port, rules=rules,
                   extra="xngin_response async;")
        st, _, body, _ = raw_get(s.listen_port, "/f/x")
        assert st == 200 and body == b"<p>hi</p>"
        assert _post(s, "/f/ban", "application/x-www-form-urlencoded",
                     b"a=1")[0] == 200
        time.sleep(0.3)
        for _ in range(3):
            st, hdrs, _, _ = raw_get(s.listen_port, "/f/x")
            assert st == 403 and "text/html" in hdrs["content-type"]
        time.sleep(0.7)
        assert s.agents[0].stats()["res_notifies"] == 1
        g = group_stat(s)
        assert g["tap_sent"] == 1 and g["tap_dropped"] == 0
    finally:
        be.close()
