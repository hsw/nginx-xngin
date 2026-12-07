"""NEW-vars-crlf: verdict `vars` values skip the CR/LF/NUL check that
hdr-set, res-hdr-set and Location already get. A value surfaces as
$xngin_<name>, so a CR/LF in it splits headers wherever the variable
is used in add_header or proxy_set_header.

NEW-reason-crlf: the verdict `reason` (request and response verdicts,
and its verdict-cache replay) surfaces as $xngin_reason with the same
exposure.
"""

import json
import socket

import pytest

INJECT = {"default": {"action": "allow",
                      "vars": {"rule": "x\r\nX-Injected: 1"}},
          "rules": []}


def test_vars_crlf_not_injected_into_headers(stack):
    """NEW-vars-crlf. After the fix neither the client response nor
    the upstream request carries an `X-Injected` header (the unsafe
    value is dropped or rejected)."""
    s = stack(agents_rules=[INJECT],
              loc_extra="add_header X-Rule $xngin_rule always; "
                        "proxy_set_header X-Rule $xngin_rule;").start()
    st, hdrs, body = s.request("/")
    assert st in (200, 403, 503)
    where = []
    if any(k.lower() == "x-injected" for k in hdrs):
        where.append("client response")
    if st == 200 and "x-injected" in json.loads(body)["headers"]:
        where.append("upstream request")
    assert not where, f"X-Injected header in: {', '.join(where)}"


# NEW-reason-crlf: the verdict `reason` surfaces as $xngin_reason and
# has the same exposure as `vars`. The tests read the raw response
# bytes, so a bare CR that a lenient client would split on is caught.

REASONS = ["x\r\nX-Injected: 1", "x\nX-Injected: 1", "x\rX-Injected: 1"]
REASON_IDS = ["crlf", "lf", "cr"]

REASON_HDRS = ("add_header X-Reason $xngin_reason always; "
               "proxy_set_header X-Reason $xngin_reason;")


def _raw_get(port, path="/"):
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
              .encode())
    buf = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
    except socket.timeout:
        pass
    s.close()
    return buf


def _injected(buf):
    """Where an `X-Injected` header (or the raw text of one) shows up:
    the client response head, or the upstream request headers that the
    echo backend returns as JSON."""
    head, _, body = buf.partition(b"\r\n\r\n")
    where = []
    if b"x-injected" in head.lower():
        where.append("client response")
    try:
        up = json.loads(body)["headers"]
    except ValueError:
        up = {}
    if "x-injected" in json.dumps(up).lower():
        where.append("upstream request")
    return head, where


@pytest.mark.parametrize("reason", REASONS, ids=REASON_IDS)
def test_reason_crlf_allow_not_injected(stack, reason):
    """Request-verdict allow: like `vars`, a `reason` with CR or LF
    is dropped, so neither add_header nor proxy_set_header carries
    an `X-Injected` header."""
    rules = {"default": {"action": "allow", "reason": reason},
             "rules": []}
    s = stack(agents_rules=[rules], loc_extra=REASON_HDRS).start()
    head, where = _injected(_raw_get(s.listen_port))
    assert head.startswith(b"HTTP/1.1 200"), head
    assert not where, f"X-Injected header in: {', '.join(where)}"


@pytest.mark.parametrize("reason", REASONS, ids=REASON_IDS)
def test_reason_crlf_deny_not_injected(stack, reason):
    """Request-verdict deny: the 403 is still sent, without an
    `X-Injected` header from the reason."""
    rules = {"default": {"action": "deny", "status": 403,
                         "reason": reason}, "rules": []}
    s = stack(agents_rules=[rules], loc_extra=REASON_HDRS).start()
    head, where = _injected(_raw_get(s.listen_port))
    assert head.startswith(b"HTTP/1.1 403"), head
    assert not where, f"X-Injected header in: {', '.join(where)}"


@pytest.mark.parametrize("reason", REASONS, ids=REASON_IDS)
def test_reason_crlf_response_verdict_not_injected(stack, reason):
    """Response verdict: the reason it sets for $xngin_reason is
    dropped the same way."""
    rules = {"default": {"action": "allow"}, "rules": [],
             "res_default": {"action": "allow", "reason": reason},
             "res_rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_response on; "
                        "add_header X-Reason $xngin_reason always;").start()
    head, where = _injected(_raw_get(s.listen_port))
    assert head.startswith(b"HTTP/1.1 200"), head
    assert not where, f"X-Injected header in: {', '.join(where)}"


def test_reason_crlf_cache_replay_not_injected(stack):
    """A cached verdict replays its reason on a hit: neither the
    first response nor the cache hit carries `X-Injected`."""
    rules = {"default": {"action": "allow", "reason": REASONS[0],
                         "cache_ttl": 60}, "rules": []}
    s = stack(agents_rules=[rules],
              main_extra="xngin_cache_zone vcache:1m;",
              loc_extra="xngin_cache_key $remote_addr; "
                        + REASON_HDRS).start()
    for n in ("first", "cache hit"):
        head, where = _injected(_raw_get(s.listen_port))
        assert head.startswith(b"HTTP/1.1 200"), (n, head)
        assert not where, f"{n}: X-Injected header in: {', '.join(where)}"
    assert "cache=hit" in s.wait_log("cache=hit")


def test_reason_clean_still_surfaces(stack):
    """Control: a reason without CR/LF still reaches $xngin_reason."""
    rules = {"default": {"action": "deny", "status": 403,
                         "reason": "blocked by rule 7"}, "rules": []}
    s = stack(agents_rules=[rules], loc_extra=REASON_HDRS).start()
    st, hdrs, _ = s.request("/")
    assert st == 403
    assert hdrs.get("X-Reason") == "blocked by rule 7"
