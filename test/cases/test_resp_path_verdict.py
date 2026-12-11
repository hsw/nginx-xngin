"""Response NOTIFY contents and verdict handling (issue items 6, 9, 10).
"""

import http.client

import pytest

import xnap
from resp_path_util import rules, wait_stat, xloc


def _get(s, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, hdrs, body


def _retry_case(stack, path):
    # the deny rule matches the decoded body only; the agent answers it
    # after 450 ms, past xngin_timeout 300ms, so the engine retries
    r = rules(res_rules=[{"match": {"body_contains": "LEAK-MARKER-RP9"},
                          "behavior": {"delay_ms": 450},
                          "verdict": {"action": "deny", "status": 403}}])
    blocks = xloc(f"= {path}", "proxy_pass http://backend;",
                  extra="xngin_fail close;", timeout="300ms")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    return _get(s, path, {"x-m": "LEAK-MARKER-RP9"})


def test_retry_after_timeout_gzip_not_allowed(stack):
    """Item 6 / RP-9: after a verdict timeout the retry stream resends
    the held wire bytes verbatim — the agent decodes again and the body
    rule re-matches: 403 or the fail-close 503, never the marker 200."""
    st, _, body = _retry_case(stack, "/gzip")
    assert st in (403, 503), (st, body[:60])


def test_retry_after_timeout_br_not_allowed(stack):
    """Item 6 / RP-9: same for a brotli upstream: 403 or 503, never
    200."""
    st, _, body = _retry_case(stack, "/br")
    assert st in (403, 503), (st, body[:60])


def _notify(stack):
    s = stack(agents_rules=[rules()],
              loc_blocks=xloc("/n/", "proxy_pass http://backend;")).start()
    st, _, _ = _get(s, "/n/x")
    assert st == 200
    lr = wait_stat(s.agents[0], "last_response",
                   lambda v: v and v.get("uri", "").startswith("/n/"))
    assert lr, "no http-response NOTIFY"
    return lr


def test_response_notify_has_content_type(stack):
    """Item 9 / RP-13: the response NOTIFY must carry the response
    Content-Type (`application/json` from the echo backend), in the
    headers KVL or as a field. Today only the header list is sent and
    nginx keeps Content-Type in a dedicated slot."""
    lr = _notify(stack)
    ct = lr["headers"].get("content-type") or [lr["kvs"].get("content-type")]
    assert ct and ct[0] and ct[0].startswith("application/json"), lr


def test_response_notify_has_content_length(stack):
    """Item 9 / RP-13: the response NOTIFY must carry the response
    Content-Length, in the headers KVL or as a field (today only
    `body-len`)."""
    lr = _notify(stack)
    cl = lr["headers"].get("content-length") \
        or [lr["kvs"].get("content-length")]
    assert cl and cl[0] not in (None, ""), lr


def test_response_notify_wire_no_decompressed(stack):
    """XNAP v2 wire contract: no `decompressed` field in the NOTIFY,
    content-encoding stays in the headers KVL, and BODY frames are the
    exact wire bytes the client received."""
    s = stack(agents_rules=[rules()],
              loc_blocks=xloc("= /gzip", "proxy_pass http://backend;")
              ).start()
    st, _, body = _get(s, "/gzip")
    assert st == 200
    lr = wait_stat(s.agents[0], "last_response",
                   lambda v: v and v.get("uri") == "/gzip")
    assert lr, "no http-response NOTIFY"
    assert "decompressed" not in lr["kvs"], lr["kvs"]
    assert lr["headers"].get("content-encoding") == ["gzip"], lr
    wire = wait_stat(s.agents[0], "last_body_wire", bool)
    assert bytes.fromhex(wire) == body


def test_response_redirect_verdict(stack):
    """Item 10 / RP-14: SPEC 4.5 says a response `redirect` verdict
    behaves like the request one. Today it is rejected as malformed and
    fail open delivers the original. After the fix: 302 with the
    agent's Location."""
    r = rules(res_default={"action": "redirect", "status": 302,
                           "location": "http://example.test/blocked"})
    blocks = xloc("/rd/", "proxy_pass http://backend;",
                  extra="xngin_fail open;")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, h, body = _get(s, "/rd/x")
    assert st == 302, (st, body[:60])
    assert h.get("location") == "http://example.test/blocked"


UNSAFE_LOCATION = "http://example.test/x\r\nx-injected: 1"
LOCATION_FORMS = {
    # the only location carries CR/LF: as if there were none
    "unsafe": {"raw_kv_hex": xnap.enc_kv("location",
                                         UNSAFE_LOCATION).hex()},
    # an unsafe later entry is skipped: the earlier location stands
    "safe-then-unsafe": {"location": "http://example.test/blocked",
                         "raw_kv_hex": xnap.enc_kv(
                             "location", UNSAFE_LOCATION).hex()},
}


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("form", list(LOCATION_FORMS))
def test_response_redirect_unsafe_location(stack, form, fail):
    """A `location` with CR/LF/NUL never becomes the Location header.
    Without a usable location the redirect is rejected and the fail
    policy answers (close: 503, open: the upstream's response)"""
    r = rules(res_default=dict({"action": "redirect", "status": 302},
                               **LOCATION_FORMS[form]))
    blocks = xloc("/rd/", "proxy_pass http://backend;",
                  extra=f"xngin_fail {fail};")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, h, body = _get(s, "/rd/x")
    assert "x-injected" not in h, h
    if form == "safe-then-unsafe":
        assert st == 302, (st, body[:60])
        assert h.get("location") == "http://example.test/blocked", h
    elif fail == "close":
        assert st == 503, (st, body[:60])
        assert "location" not in h, h
    else:
        assert st == 200, (st, body[:60])
        assert "location" not in h and "x-backend-tag" in h, h
