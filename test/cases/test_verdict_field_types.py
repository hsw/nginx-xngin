"""Verdict fields of the wrong type are ignored.

`hdr-set`, `res-hdr-set` and `vars` are KVLs and `hdr-unset` /
`res-hdr-unset` STRLISTs.  A STR or BIN carrying the bytes of a valid
KVL must not be parsed as one: an agent bug would otherwise apply
headers and vars it never meant to send.

An entry of a value type the engine does not know is skipped; an entry
that does not decode fails the whole verdict.
"""

import json

import pytest

import stacklib
import xnap


def _as(tag, inner):
    """a typed field whose payload is length-prefixed *inner*"""
    return (tag, (xnap.enc_varint(len(inner)) + inner).hex())


HDR = xnap.enc_kv("x-injected", "1")
VAR = xnap.enc_kv("xinj", "1")


def _rules(fields):
    return {"default": {"action": "allow",
                        "raw_kv": [[n, *_as(t, VAR if n == "vars" else HDR)]
                                   for n, t in fields]},
            "rules": []}


def test_str_typed_kvl_fields_are_ignored(stack):
    s = stack(agents_rules=[_rules([("hdr-set", xnap.VT_STR),
                                    ("res-hdr-set", xnap.VT_BIN),
                                    ("vars", xnap.VT_STR)])],
              loc_extra="add_header x-var $xngin_xinj;").start()
    st, hdrs, body = s.request("/t")
    assert st == 200
    echoed = {k.lower() for k in json.loads(body)["headers"]}
    assert "x-injected" not in echoed, "STR hdr-set applied to the request"
    names = {k.lower() for k in hdrs}
    assert "x-injected" not in names, "BIN res-hdr-set applied"
    assert "x-var" not in names, "STR vars parsed as vars"


def test_kvl_typed_fields_still_apply(stack):
    s = stack(agents_rules=[_rules([("hdr-set", xnap.VT_KVL),
                                    ("res-hdr-set", xnap.VT_KVL),
                                    ("vars", xnap.VT_KVL)])],
              loc_extra="add_header x-var $xngin_xinj;").start()
    st, hdrs, body = s.request("/t")
    assert st == 200
    echoed = {k.lower() for k in json.loads(body)["headers"]}
    assert "x-injected" in echoed
    names = {k.lower() for k in hdrs}
    assert "x-injected" in names and "x-var" in names


# Response verdicts (xngin_response on) go through their own parser.
# The echo backend answers with `x-backend-tag`, which an unset can
# remove.  A STRLIST is a count and its items, not one length-prefixed
# blob: the STR/BIN forms below carry those bytes as their payload.

def _strlist(*names):
    out = xnap.enc_varint(len(names))
    for n in names:
        out += xnap.enc_varint(len(n)) + n.encode()
    return out


def _res_notified(s, deadline=3.0):
    """the agent saw the http-response stream"""
    return stacklib.poll(
        lambda: s.agents[0].stats().get("res_notifies", 0),
        lambda n: n >= 1, deadline) >= 1


def _resp_stack(stack, req_verdict, res_verdict):
    rules = {"default": req_verdict, "rules": [],
             "res_default": res_verdict, "res_rules": []}
    return stack(agents_rules=[rules],
                 loc_extra="xngin_response on; "
                           "add_header x-var $xngin_xinj always;").start()


def test_wrong_typed_fields_ignored_in_response_verdict(stack):
    """...and a STRLIST `body-stream` (its item count is no opt-in) or
    `res-body` replaces nothing: the upstream's response goes out at
    once, no replacement is waited for"""
    req = {"action": "allow",
           "raw_kv": [["hdr-unset", *_as(xnap.VT_STR,
                                          _strlist("x-keep"))]]}
    res = {"action": "allow",
           "raw_kv": [["res-hdr-set",
                       *_as(xnap.VT_STR, xnap.enc_kv("x-inj-str", "1"))],
                      ["res-hdr-set",
                       *_as(xnap.VT_BIN, xnap.enc_kv("x-inj-bin", "1"))],
                      ["res-hdr-unset",
                       *_as(xnap.VT_STR, _strlist("x-backend-tag"))],
                      ["vars", *_as(xnap.VT_STR, VAR)],
                      ["body-stream", xnap.VT_STRLIST,
                       _strlist("1").hex()],
                      ["res-body", xnap.VT_STRLIST,
                       _strlist("REPLACED").hex()]]}
    s = _resp_stack(stack, req, res)
    st, hdrs, body = s.request("/t", headers={"x-keep": "1"})
    assert st == 200, (st, body[:200])
    assert _res_notified(s), "response verdict path not reached"
    names = {k.lower() for k in hdrs}
    assert "x-inj-str" not in names, "STR res-hdr-set applied"
    assert "x-inj-bin" not in names, "BIN res-hdr-set applied"
    assert "x-var" not in names, "STR vars parsed as vars"
    assert "x-backend-tag" in names, "STR res-hdr-unset applied"
    assert b"REPLACED" not in body, "STRLIST res-body applied"
    echoed = {k.lower() for k in json.loads(body)["headers"]}
    assert "x-keep" in echoed, "STR hdr-unset applied"


# a field that decides the held response (action, location, res-body)
# counts only with a string type: a value of another type carries
# bytes (IPV4, a KVL's entries) or nothing (UINT32) the agent never
# sent as a string.
# The upstream's response goes out unchanged, or, for a redirect left
# without a location, the verdict is rejected (err=proto) and the fail
# policy answers (close here: 503)
WRONG_TYPED = {
    "action-ipv4": ({"action": "allow",
                     "raw_kv": [["action", xnap.VT_IPV4,
                                 b"deny".hex()]]}, 200),
    "res-body-kvl": ({"action": "allow",
                      "raw_kv": [["res-body",
                                  *_as(xnap.VT_KVL,
                                       xnap.enc_kv("REPLACED", "1"))]]},
                     200),
    "res-body-uint": ({"action": "allow",
                       "raw_kv": [["res-body", xnap.VT_UINT32,
                                   xnap.enc_varint(7).hex()]]}, 200),
    "location-ipv4": ({"action": "redirect",
                       "raw_kv": [["location", xnap.VT_IPV4,
                                   b"/x/y".hex()]]}, 503),
}


@pytest.mark.parametrize("form", list(WRONG_TYPED))
def test_wrong_typed_deciding_field_ignored_in_response_verdict(stack,
                                                                form):
    res, want = WRONG_TYPED[form]
    s = _resp_stack(stack, {"action": "allow"}, res)
    st, hdrs, body = s.request("/t")
    assert _res_notified(s), "response verdict path not reached"
    assert st == want, (form, st, body[:200])
    names = {k.lower() for k in hdrs}
    assert "location" not in names, hdrs
    assert b"REPLACED" not in body, body[:200]
    if want == 200:
        assert "x-backend-tag" in names, hdrs
        assert "headers" in json.loads(body), body[:200]


# `status` and `score` are INT32/INT64: an entry of another type is
# skipped and the earlier value stands (UINT and STR carry no v.i)
WRONG_INT = (xnap.enc_kv("status", xnap.Raw(xnap.VT_UINT32,
                                            xnap.enc_varint(302)))
             + xnap.enc_kv("status", "302")
             + xnap.enc_kv("score", "7")
             + xnap.enc_kv("score", xnap.Raw(xnap.VT_UINT32,
                                             xnap.enc_varint(7)))).hex()


def _score_stack(stack, req, res):
    rules = {"default": req, "rules": [], "res_default": res,
             "res_rules": []}
    return stack(agents_rules=[rules], main_extra=V_LOG_FORMAT,
                 loc_extra="xngin_response on; "
                           "access_log logs/v.log vlog;").start()


def test_wrong_typed_status_score_skipped_in_response_verdict(stack):
    """a deny's status and score survive later wrong-typed entries"""
    s = _score_stack(stack, {"action": "allow"},
                     {"action": "deny", "status": 451, "score": 42,
                      "raw_kv_hex": WRONG_INT})
    st, _, _, line = _seen(s, "/r")
    assert _res_notified(s), "response verdict path not reached"
    assert st == 451, line
    assert "score=42" in line and "err=proto" not in line, line


def test_wrong_typed_score_keeps_request_score(stack):
    """a response verdict whose only score is wrong-typed leaves the
    request verdict's score in place"""
    s = _score_stack(stack, {"action": "allow", "score": 42},
                     {"action": "allow",
                      "raw_kv_hex": xnap.enc_kv("score", "7").hex()})
    st, _, _, line = _seen(s, "/r")
    assert _res_notified(s), "response verdict path not reached"
    assert st == 200, line
    assert "score=42" in line, line


def test_typed_fields_still_apply_in_response_verdict(stack):
    res = {"action": "allow", "res_hdr_unset": ["x-backend-tag"],
           "raw_kv": [["res-hdr-set", *_as(xnap.VT_KVL, HDR)],
                      ["vars", *_as(xnap.VT_KVL, VAR)]]}
    s = _resp_stack(stack, {"action": "allow"}, res)
    st, hdrs, _ = s.request("/t")
    assert st == 200
    assert _res_notified(s), "response verdict path not reached"
    names = {k.lower() for k in hdrs}
    assert "x-injected" in names and "x-var" in names
    assert "x-backend-tag" not in names


# ---- verdict entries that do not decode, value types the engine does
# not know.  A reserved type tag (0x0D-0xFF) is framed like STR and BIN
# (SPEC §2.2): the engine skips that entry and applies the rest.  An
# entry that does not decode fails the whole verdict as a protocol
# error: nothing of it applies and the step's fail policy answers.

def _entry(name, tag, value):
    """one KV entry with its value bytes as given"""
    return xnap.enc_varint(len(name)) + name.encode() + bytes([tag]) + value


def _lp(data):
    """length-prefixed data, as STR/BIN/KVL and the reserved types"""
    return xnap.enc_varint(len(data)) + data


# build_verdict puts these before raw_kv ...
BEFORE = {"hdr_set": {"x-before": "1"}, "vars": {"xbefore": "1"},
          "res_hdr_set": {"x-res-before": "1"}}


HDR_AFTER = xnap.enc_kv("x-after", "1")
# ... and these after it, with score after raw_kv
AFTER = [["hdr-set", *_as(xnap.VT_KVL, HDR_AFTER)],
         ["vars", *_as(xnap.VT_KVL, xnap.enc_kv("xafter", "1"))]]

V_LOG_FORMAT = ("log_format vlog '$uri $status score=$xngin_score "
                "err=$xngin_error';")
V_LOC = ("add_header x-var-before $xngin_xbefore always; "
         "add_header x-var-after $xngin_xafter always; "
         "access_log logs/v.log vlog;")


def _verdict(mid=None, last=None, after=AFTER):
    """allow with BEFORE, then *mid* (a raw_kv entry), AFTER and score,
    then *last* (raw entry bytes) as the frame's last entry"""
    v = dict(BEFORE, action="allow", score=42,
             raw_kv=([mid] if mid else []) + after)
    if last is not None:
        v["raw_kv_hex"] = last.hex()
    return v


def _path_rules(paths):
    """a verdict per path; /ok gets the verdict with nothing under
    test"""
    return {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": p}, "verdict": v}
        for p, v in [("/ok", _verdict())] + list(paths.items())]}


def _v_stack(stack, paths, **kw):
    return stack(agents_rules=[_path_rules(paths)], main_extra=V_LOG_FORMAT,
                 loc_extra=V_LOC, **kw).start()


def _seen(s, path):
    """(status, header names the upstream got, response headers, the
    request's v.log line) for a request of *path*"""
    st, hdrs, body = s.request(path)
    try:
        echoed = {k.lower() for k in json.loads(body)["headers"]}
    except (ValueError, KeyError, TypeError):
        echoed = set()
    log = s.wait_log(lambda t: stacklib.uri_lines(t, path), name="v.log")
    lines = stacklib.uri_lines(log, path)
    assert lines, f"no v.log line for {path}"
    return st, echoed, {k.lower(): v for k, v in hdrs.items()}, lines[-1]


def _all_applied(s, path):
    st, echoed, hdrs, line = _seen(s, path)
    assert st == 200, (path, line)
    assert {"x-before", "x-after"} <= echoed, (path, echoed)
    assert hdrs.get("x-var-before") == "1", (path, hdrs)
    assert hdrs.get("x-var-after") == "1", (path, hdrs)
    assert "x-res-before" in hdrs, (path, hdrs)
    assert "score=42" in line and "err=proto" not in line, (path, line)


UNKNOWN = {
    # an empty value of the first reserved tag, mid-verdict
    "/u-mid": _verdict(mid=["x-future", 0x0d, "00"]),
    # the last tag, a value with bytes in it
    "/u-high": _verdict(mid=["x-future", 0xff, _lp(b"abc").hex()]),
    # the frame's last entry
    "/u-last": _verdict(last=_entry("x-future", 0x0e, _lp(b"zz"))),
    # inside the hdr-set KVL, before the header it sets
    "/u-nested": _verdict(after=[
        ["hdr-set", *_as(xnap.VT_KVL,
                         _entry("x-future", 0x0d, _lp(b"q")) + HDR_AFTER)],
        AFTER[1]]),
}


def test_unknown_value_type_entry_skipped(stack):
    """An entry of a reserved type is skipped wherever it is: the
    fields before and after it apply.  A debug build logs the skip"""
    debug = stacklib.HAVE_DEBUG
    s = _v_stack(stack, UNKNOWN, loglevel="debug" if debug else "warn")
    _all_applied(s, "/ok")
    for path in UNKNOWN:
        _all_applied(s, path)
    if debug:
        log = s.error_log()
        for tag in ("0d", "ff", "0e"):
            assert (f'KV entry "x-future" of unknown type 0x{tag} '
                    "skipped") in log, tag


# entries that do not decode; mid: a raw_kv entry with AFTER behind it,
# last: the frame's last entry
MALFORMED = {
    # 11 varint bytes: past what a 64-bit value takes
    "overlong-varint": {"mid": ["x", xnap.VT_UINT32, "80" * 10 + "00"]},
    # a STR length far past the frame end
    "str-past-end": {"mid": ["x", xnap.VT_STR,
                             xnap.enc_varint(100000).hex() + "61"]},
    # an entry inside the hdr-set KVL runs past the KVL's end
    "kvl-entry-past-end": {"mid": ["hdr-set", *_as(
        xnap.VT_KVL, xnap.enc_kv("x-nested", "1")
        + _entry("y", xnap.VT_STR, xnap.enc_varint(50) + b"ab"))]},
    # a varint cut off by the frame end
    "truncated-varint": {"last": _entry("x", xnap.VT_INT32, b"\x80")},
    # 3 of an IPV6's 16 bytes
    "truncated-ipv6": {"last": _entry("x", xnap.VT_IPV6, b"\x01\x02\x03")},
    # a name length past the frame end
    "name-past-end": {"last": xnap.enc_varint(100000) + b"x"},
    # a reserved type whose length runs past the frame end: not
    # skippable, so malformed
    "reserved-past-end": {"last": _entry("x", 0x0d,
                                         xnap.enc_varint(100000) + b"a")},
}


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("form", list(MALFORMED))
def test_malformed_verdict_is_protocol_error(stack, form, fail):
    """A verdict with an entry that does not decode applies nothing:
    not the fields before the entry, not those after it.  The step's
    fail policy answers (close: 503; open: the request goes upstream
    unchanged), the access log has err=proto and error.log says why"""
    s = _v_stack(stack, {"/m": _verdict(**MALFORMED[form])}, fail=fail)
    _all_applied(s, "/ok")
    conns = s.agents[0].fresh_stats()["conns"]
    err0 = len(s.error_log())
    st, echoed, hdrs, line = _seen(s, "/m")
    assert st == (503 if fail == "close" else 200), line
    assert "err=proto" in line, line
    assert "score=42" not in line, line
    assert not {"x-before", "x-after", "x-nested"} & echoed, echoed
    assert not {"x-var-before", "x-var-after", "x-res-before"} & set(hdrs), \
        hdrs
    new = s.error_log()[err0:]
    assert "does not decode" in new, new
    _same_conn(s, conns, "/ok2")


def _same_conn(s, conns, path):
    """a request after the malformed verdict gets its verdict on the
    same agent conn: the stub accepted no new one"""
    st, _, _, line = _seen(s, path)
    assert st == 200 and "err=-" in line, line
    assert s.agents[0].fresh_stats()["conns"] == conns, "agent reconnected"


# the response verdict's parser: res-hdr-set and vars before the entry
# under test, the same and score after it
RES_BEFORE = {"res_hdr_set": {"x-res-before": "1"}, "vars": {"xbefore": "1"}}
RES_AFTER = [["res-hdr-set",
              *_as(xnap.VT_KVL, xnap.enc_kv("x-res-after", "1"))],
             ["vars", *_as(xnap.VT_KVL, xnap.enc_kv("xafter", "1"))]]


def _res_v_stack(stack, mid, res_rules=(), **kw):
    res = dict(RES_BEFORE, action="allow", score=42,
               raw_kv=[mid] + RES_AFTER)
    rules = {"default": {"action": "allow"}, "rules": [],
             "res_default": res, "res_rules": list(res_rules)}
    return stack(agents_rules=[rules], main_extra=V_LOG_FORMAT,
                 loc_extra="xngin_response on; " + V_LOC, **kw).start()


def test_unknown_value_type_skipped_in_response_verdict(stack):
    s = _res_v_stack(stack, ["x-future", 0x0d, _lp(b"abc").hex()])
    st, _, hdrs, line = _seen(s, "/r")
    assert _res_notified(s), "response verdict path not reached"
    assert st == 200, line
    assert {"x-res-before", "x-res-after"} <= set(hdrs), hdrs
    assert hdrs.get("x-var-before") == "1", hdrs
    assert hdrs.get("x-var-after") == "1", hdrs
    assert "score=42" in line and "err=proto" not in line, line


@pytest.mark.parametrize("fail", ["close", "open"])
def test_malformed_response_verdict_is_protocol_error(stack, fail):
    """close: 503 instead of the held response; open: the upstream
    response as it was.  Either way nothing of the verdict applies"""
    s = _res_v_stack(stack, MALFORMED["overlong-varint"]["mid"], fail=fail,
                     res_rules=[{"match": {"uri_contains": "/ok"},
                                 "verdict": {"action": "allow"}}])
    conns = s.agents[0].fresh_stats()["conns"]
    err0 = len(s.error_log())
    st, _, hdrs, line = _seen(s, "/r")
    assert _res_notified(s), "response verdict path not reached"
    if fail == "close":
        assert st == 503, line
    else:
        assert st == 200 and "x-backend-tag" in hdrs, (line, hdrs)
    assert "err=proto" in line and "score=42" not in line, line
    assert not {"x-res-before", "x-res-after", "x-var-before",
                "x-var-after"} & set(hdrs), hdrs
    new = s.error_log()[err0:]
    assert "does not decode" in new, new
    _same_conn(s, conns, "/ok")


# ---- request verdicts: fields of the wrong type are skipped too.
# action, body, content-type, location, req-body, res-body and reason
# count only as STR or BIN, status and score as INT, cache-ttl as UINT,
# body-stream as TRUE, FALSE or UINT.  Each wrong-typed entry below
# comes after a valid one of the same name, or stands alone

REQ_WRONG = {
    # an IPV4 "deny" after the allow is no deny
    "/action-ipv4": ({"action": "allow",
                      "raw_kv": [["action", xnap.VT_IPV4,
                                  b"deny".hex()]]}, 200),
    # alone it is no action at all: a missing action is deny 500
    "/action-only-ipv4": ({"action": None,
                           "raw_kv": [["action", xnap.VT_IPV4,
                                       b"deny".hex()]]}, 500),
    # a req-body of a KVL's bytes, or of nothing (UINT, STRLIST)
    "/req-body-kvl": ({"action": "allow",
                       "raw_kv": [["req-body",
                                   *_as(xnap.VT_KVL,
                                        xnap.enc_kv("REPLACED", "1"))]]},
                      200),
    "/req-body-uint": ({"action": "allow",
                        "raw_kv": [["req-body", xnap.VT_UINT32,
                                    xnap.enc_varint(7).hex()]]}, 200),
    "/res-body-kvl": ({"action": "allow",
                       "raw_kv": [["res-body",
                                   *_as(xnap.VT_KVL,
                                        xnap.enc_kv("REPLACED", "1"))]]},
                      200),
    "/res-body-strlist": ({"action": "allow",
                           "raw_kv": [["res-body", xnap.VT_STRLIST,
                                       _strlist("REPLACED").hex()]]}, 200),
    # a redirect left without a location is no redirect: deny 500
    "/location-ipv4": ({"action": "redirect",
                        "raw_kv": [["location", xnap.VT_IPV4,
                                    b"/x/y".hex()]]}, 500),
    # the deny page and its type: nginx's own 403 page
    "/body-kvl": ({"action": "deny",
                   "raw_kv": [["body",
                               *_as(xnap.VT_KVL,
                                    xnap.enc_kv("REPLACED", "1"))]]}, 403),
    "/ctype-ipv4": ({"action": "deny", "body": "DENY-PAGE\n",
                     "content_type": "text/plain",
                     "raw_kv": [["content-type", xnap.VT_IPV4,
                                 b"x/yz".hex()]]}, 403),
}


REQ_V_FORMAT = ("log_format rvlog '$uri $status score=$xngin_score "
                "reason=$xngin_reason err=$xngin_error';")


def _req_wrong_stack(stack, paths, **kw):
    return stack(agents_rules=[_path_rules(paths)], main_extra=REQ_V_FORMAT,
                 loc_extra="xngin_body_inspect on; "
                           "access_log logs/rv.log rvlog;", **kw).start()


def _rv_line(s, path):
    log = s.wait_log(lambda t: stacklib.uri_lines(t, path), name="rv.log")
    lines = stacklib.uri_lines(log, path)
    assert lines, f"no rv.log line for {path}"
    return lines[-1]


@pytest.mark.parametrize("path", list(REQ_WRONG))
def test_wrong_typed_field_ignored_in_request_verdict(stack, path):
    v, want = REQ_WRONG[path]
    s = _req_wrong_stack(stack, {path: v})
    st, hdrs, body = s.request(path, method="POST", data=b"original",
                               headers={"content-type": "text/plain"})
    hdrs = {k.lower(): v for k, v in hdrs.items()}
    assert st == want, (st, hdrs, body[:200])
    assert "location" not in hdrs, hdrs
    assert b"REPLACED" not in body, body[:200]
    if want == 200:
        echo = json.loads(body)
        assert echo["body"] == "original", echo
    if path == "/ctype-ipv4":
        assert body == b"DENY-PAGE\n", body[:200]
        assert hdrs.get("content-type") == "text/plain", hdrs
    if path == "/body-kvl":
        assert b"403 Forbidden" in body, body[:200]
    if want == 500:
        assert "malformed verdict action" in s.error_log()


def test_wrong_typed_status_score_reason_skipped_in_request_verdict(stack):
    """a deny's status, score and reason survive later wrong-typed
    entries: UINT and STR status and score, an IPV4 reason"""
    wrong = (bytes.fromhex(WRONG_INT)
             + xnap.enc_kv("reason", xnap.Raw(xnap.VT_IPV4, b"abcd")))
    s = _req_wrong_stack(stack, {"/r": {"action": "deny", "status": 451,
                                        "score": 42, "reason": "ok",
                                        "raw_kv_hex": wrong.hex()}})
    st, _, _ = s.request("/r")
    line = _rv_line(s, "/r")
    assert st == 451, line
    assert "score=42" in line and "reason=ok " in line, line
    assert "err=-" in line, line


def test_wrong_typed_cache_ttl_ignored_in_request_verdict(stack):
    """a STRLIST cache-ttl's item count is no TTL: nothing is cached and
    the next request goes to the agent"""
    rules = {"default": {"action": "allow",
                         "raw_kv": [["cache-ttl", xnap.VT_STRLIST,
                                     _strlist("a", "b", "c").hex()]]},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_cache_key $binary_remote_addr;",
              main_extra="xngin_cache_zone vcache:1m;").start()
    for _ in range(2):
        st, _, _ = s.request("/c")
        assert st == 200
    assert s.agents[0].fresh_stats()["notifies"] == 2
    assert "cache=hit" not in s.access_log()


@pytest.mark.parametrize("fail", ["close", "open"])
def test_strlist_body_stream_ignored_in_request_verdict(stack, fail):
    """a STRLIST body-stream's item count is no opt-in: the allow goes
    upstream with the original body at once instead of waiting
    xngin_timeout for a replacement (then: err=timeout, 503 under fail
    close)"""
    rules = {"default": {"action": "allow",
                         "raw_kv": [["body-stream", xnap.VT_STRLIST,
                                     _strlist("1").hex()]]},
             "rules": []}
    s = stack(agents_rules=[rules], timeout="1s", fail=fail,
              loc_extra="xngin_body_inspect on; "
                        "xngin_body_replace on;").start()
    st, _, body = s.request("/p", method="POST", data=b"original",
                            headers={"content-type": "text/plain"})
    assert st == 200, body[:200]
    assert json.loads(body)["body"] == "original"
    log = s.wait_log(lambda t: "\n200 " in t)
    lines = [ln for ln in log.splitlines() if ln.startswith("200 ")]
    assert len(lines) == 1 and "err=-" in lines[0], log
