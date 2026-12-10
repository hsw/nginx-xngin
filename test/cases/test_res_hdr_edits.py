"""Agent response-header edits against the response the client gets:
framing headers stay the engine's, an unset removes only the header it
names, and a status-only response deny carries none of the upstream's
headers.
"""

import socket
import time

import pytest

import stacklib
from resp_path_util import (http_resp, raw_backend, raw_exchange,  # noqa: F401
                            req_notifies, rules, slow_handler,
                            split_responses, xloc)


def _read_until_eof(sock, timeout):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return bytes(buf)
        sock.settimeout(left)
        try:
            d = sock.recv(65536)
        except socket.timeout:
            return bytes(buf)
        except ConnectionResetError:
            return bytes(buf)
        if not d:
            return bytes(buf)
        buf.extend(d)


def _pipelined(port, path):
    """GET `path` then GET /u/plain on one keep-alive connection"""
    c = socket.create_connection(("127.0.0.1", port), timeout=3)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"
              f"GET /u/plain HTTP/1.1\r\nHost: x\r\n"
              f"Connection: close\r\n\r\n".encode())
    buf = _read_until_eof(c, 3.0)
    c.close()
    return split_responses(buf)


def _assert_framing(resps, tail):
    assert resps, tail[:200]
    for _, hdrs, _ in resps:
        assert not ("content-length" in hdrs
                    and "transfer-encoding" in hdrs), hdrs
        assert len(hdrs.get("transfer-encoding", [])) <= 1, hdrs
        assert hdrs.get("content-length") in (None, ["9"]), hdrs
    assert [(st, body) for st, _, body in resps] == \
        [(200, b"upstream\n")] * 2 and not tail, (resps, tail[:60])


# ------------------------------------------------ framing headers

_FRAMING = {"cl": {"content-length": "3"},
            "te": {"transfer-encoding": "chunked"},
            "mixed": {"Content-Length": "3",
                      "Transfer-Encoding": "chunked",
                      "x-kept": "yes"}}


def _framing_stack(stack, resp, verdict_side, cache=False):
    """`/u/<hdr>` answers with res-hdr-set `_FRAMING[hdr]`, from the
    request verdict or from the response verdict"""
    up = stacklib.free_port()
    upstream = (f"server {{ listen 127.0.0.1:{up}; location / {{ "
                f"return 200 \"upstream\\n\"; }} }}\n")
    req, res = [], []
    for k, v in _FRAMING.items():
        rule = {"match": {"uri_contains": f"/u/{k}"},
                "verdict": {"action": "allow", "res_hdr_set": v}}
        if cache:
            rule["verdict"]["cache_ttl"] = 60
        (req if verdict_side == "request" else res).append(rule)
    dflt = {"action": "allow"}
    if cache:
        dflt["cache_ttl"] = 60
    r = rules(req_rules=req, res_rules=res, default=dflt)
    extra = "xngin_cache_key $uri; " if cache else ""
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; xngin_response {resp}; {extra}"
           f"proxy_pass http://127.0.0.1:{up}/; }}\n")
    main = "xngin_cache_zone vc:1m;\n" if cache else ""
    return stack(agents_rules=[r], server_blocks=upstream,
                 loc_blocks=loc, main_extra=main).start()


@pytest.mark.parametrize("resp", ["off", "on"])
@pytest.mark.parametrize("hdr", ["cl", "te", "mixed"])
def test_res_hdr_set_framing_from_request_verdict(stack, hdr, resp):
    """A request verdict's res-hdr-set of Content-Length or
    Transfer-Encoding is ignored on a held (`on`) and a non-held (`off`)
    response: two pipelined responses both parse with the real body,
    and CL and TE never appear together. Other names still apply."""
    s = _framing_stack(stack, resp, "request")
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    if hdr == "mixed":
        assert resps[0][1].get("x-kept") == ["yes"], resps[0][1]
    assert "ignoring agent res-hdr-set of framing header" in s.error_log()


@pytest.mark.parametrize("hdr", ["cl", "te", "mixed"])
def test_res_hdr_set_framing_from_response_verdict(stack, hdr):
    """The same names from a response verdict on a held response"""
    s = _framing_stack(stack, "on", "response")
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    if hdr == "mixed":
        assert resps[0][1].get("x-kept") == ["yes"], resps[0][1]


@pytest.mark.parametrize("resp", ["off", "on"])
@pytest.mark.parametrize("hdr", ["cl", "te"])
def test_res_hdr_set_framing_cached_replay(stack, hdr, resp):
    """A cached request verdict replays its res-hdr-set without an
    agent round-trip: the framing names stay ignored on the hit"""
    s = _framing_stack(stack, resp, "request", cache=True)
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    n0 = req_notifies(s.agents[0].fresh_stats())
    resps, tail = _pipelined(s.listen_port, f"/u/{hdr}")
    _assert_framing(resps, tail)
    # both requests were cache hits: no request NOTIFY (a held
    # response still sends its http-response NOTIFY)
    assert req_notifies(s.agents[0].fresh_stats()) == n0


# ------------------------------------------ unset of a slot header

_VALIDATORS = {"ETag": '"v1"',
               "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
               "Cache-Control": "max-age=60",
               "Link": "</style.css>; rel=preload",
               "Accept-Ranges": "bytes",
               "Content-Type": "text/plain"}


def _unset_stack(stack, raw_backend):
    be = raw_backend({"/": http_resp(200, _VALIDATORS, b"payload\n")})
    names = ["date", "link", "cache-control", "content-range",
             "accept-ranges", "ETag", "last-modified"]
    r = rules(req_rules=[
        {"match": {"uri_contains": f"/u/{n.lower()}"},
         "verdict": {"action": "allow", "res_hdr_unset": [n]}}
        for n in names])
    loc = (f"location /u/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 2s; proxy_pass http://{be.addr}/; }}\n")
    return stack(agents_rules=[r], loc_blocks=loc).start()


def _wire(port, path):
    wire, _, _ = raw_exchange(port, (
        f"GET {path} HTTP/1.1\r\nHost: x\r\n"
        f"Connection: close\r\n\r\n").encode())
    resps, _ = split_responses(wire)
    assert resps and resps[0][0] == 200, wire[:300]
    return resps[0][1]


@pytest.mark.parametrize("name", ["date", "link", "cache-control",
                                  "content-range", "accept-ranges"])
def test_res_hdr_unset_keeps_validators(stack, raw_backend, name):
    """Unsetting a header whose name is as long as ETag (date, link) or
    Last-Modified (cache-control, content-range, accept-ranges) removes
    that header only: both validators stay"""
    s = _unset_stack(stack, raw_backend)
    h = _wire(s.listen_port, f"/u/{name}")
    assert name not in h, h
    assert h.get("etag") == ['"v1"'], h
    assert h.get("last-modified") == [_VALIDATORS["Last-Modified"]], h


def test_res_hdr_unset_etag(stack, raw_backend):
    """control: unset ETag (any case) drops ETag, keeps Last-Modified"""
    s = _unset_stack(stack, raw_backend)
    h = _wire(s.listen_port, "/u/etag")
    assert "etag" not in h, h
    assert h.get("last-modified") == [_VALIDATORS["Last-Modified"]], h


def test_res_hdr_unset_last_modified(stack, raw_backend):
    """control: unset last-modified drops Last-Modified, keeps ETag"""
    s = _unset_stack(stack, raw_backend)
    h = _wire(s.listen_port, "/u/last-modified")
    assert "last-modified" not in h, h
    assert h.get("etag") == ['"v1"'], h
