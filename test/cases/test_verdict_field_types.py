"""Verdict fields of the wrong type are ignored.

`hdr-set`, `res-hdr-set` and `vars` are KVLs and `hdr-unset` /
`res-hdr-unset` STRLISTs.  A STR or BIN carrying the bytes of a valid
KVL must not be parsed as one: an agent bug would otherwise apply
headers and vars it never meant to send.

An entry of a value type the engine does not know is skipped; an entry
that does not decode fails the whole verdict.
"""

import json
import socket
import time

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


def _score_stack(stack, req, res):
    rules = {"default": req, "rules": [], "res_default": res,
             "res_rules": []}
    return stack(agents_rules=[rules], main_extra=V_LOG_FORMAT,
                 loc_extra="xngin_response on; "
                           "access_log logs/v.log vlog;").start()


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


# ---- every field of the verdict field table against a wrong type ----
# The engine looks every VERDICT field up in one table (SPEC §4.3) that
# gives the types it counts as: action, body, content-type, location,
# req-body, res-body, reason and cache-key STR or BIN; status and score
# INT; cache-ttl UINT; body-stream TRUE, FALSE or UINT; hdr-set,
# res-hdr-set and vars KVL; hdr-unset and res-hdr-unset STRLIST.  Each
# row below sends a valid entry, then one of the same name and a type
# the decoder still fills a value for (v.s for IPV4/KVL/STR, v.u for a
# STRLIST's item count, nothing in v.i for a UINT), and checks that the
# valid one stands.  A wrong-typed hdr-unset/res-hdr-unset carries no
# item count, so it could not clear anything even if taken, and
# cache-key has no effect either way: for those rows a debug build's
# skip log line is the check (_skips_logged, every row).  One stack per path (request, held response, async log),
# one URI per row.

def _raw(name, tag, data):
    """a raw KV entry: *data* is the value's bytes after the tag"""
    return xnap.enc_kv(name, xnap.Raw(tag, data))


def _wrong(name, tag, inner):
    """a wrong-typed entry whose payload is length-prefixed *inner*"""
    return _raw(name, tag, _lp(inner))


EMPTY_STRLIST = xnap.enc_varint(0)

# field -> (valid verdict, wrong-typed entry)
F_ACTION = ({"action": "allow"}, _raw("action", xnap.VT_IPV4, b"deny"))
F_STATUS = ({"action": "deny", "status": 451},
            _raw("status", xnap.VT_UINT32, xnap.enc_varint(302)))
F_BODY = ({"action": "deny", "body": "DENY-PAGE\n"},
          _wrong("body", xnap.VT_KVL, xnap.enc_kv("WRONG", "1")))
F_CTYPE = ({"action": "deny", "body": "P\n", "content_type": "text/plain"},
           _raw("content-type", xnap.VT_IPV4, b"x/yz"))
F_LOCATION = ({"action": "redirect", "location": "/good"},
              _raw("location", xnap.VT_IPV4, b"/x/y"))
F_HDR_SET = ({"action": "allow", "hdr_set": {"x-hs": "1"}},
             _wrong("hdr-set", xnap.VT_STR, xnap.enc_kv("x-hs-wrong", "1")))
F_HDR_UNSET = ({"action": "allow", "hdr_unset": ["x-del"]},
               _wrong("hdr-unset", xnap.VT_STR, _strlist("x-keep")))
F_REQ_BODY = ({"action": "allow", "req_body": "VALID-BODY"},
              _raw("req-body", xnap.VT_UINT32, xnap.enc_varint(7)))
F_RES_HDR_SET = ({"action": "allow", "res_hdr_set": {"x-rhs": "1"}},
                 _wrong("res-hdr-set", xnap.VT_BIN,
                        xnap.enc_kv("x-rhs-wrong", "1")))
F_RES_HDR_UNSET = ({"action": "allow", "res_hdr_unset": ["x-backend-tag"]},
                   _wrong("res-hdr-unset", xnap.VT_STR,
                          _strlist("content-type")))
F_RES_BODY = ({"action": "allow", "res_body": "VALID-RES"},
              _wrong("res-body", xnap.VT_KVL, xnap.enc_kv("WRONG", "1")))
F_VARS = ({"action": "allow", "vars": {"xv": "1"}},
          _wrong("vars", xnap.VT_STR, xnap.enc_kv("xvw", "1")))
F_CACHE_KEY = ({"action": "allow",
                "raw_kv": [["cache-key", *_as(xnap.VT_STR, b"k")]]},
               _raw("cache-key", xnap.VT_IPV4, b"abcd"))
F_CACHE_TTL = ({"action": "allow", "cache_ttl": 60},
               _raw("cache-ttl", xnap.VT_STRLIST, EMPTY_STRLIST))
F_REASON = ({"action": "allow", "reason": "ok"},
            _raw("reason", xnap.VT_IPV4, b"abcd"))
F_SCORE = ({"action": "allow", "score": 42},
           _raw("score", xnap.VT_UINT32, xnap.enc_varint(7)))
F_BODY_STREAM = ({"action": "allow", "body_stream": True},
                 _raw("body-stream", xnap.VT_STRLIST, EMPTY_STRLIST))

F_LOG_FORMAT = ("log_format flog '$uri $status act=$xngin_action "
                "score=$xngin_score reason=$xngin_reason v=$xngin_xv "
                "vw=$xngin_xvw cache=$xngin_cache err=$xngin_error';")
F_LOC = ("add_header x-v $xngin_xv always; "
         "add_header x-vw $xngin_xvw always; "
         "access_log logs/f.log flog;")


class _Seen:
    """one request's outcome: status, response headers (lowercase),
    body, the upstream's echo (or None) and the f.log line"""

    def __init__(self, st, hdrs, body, line):
        self.st, self.body, self.line = st, body, line
        self.hdrs = {k.lower(): v for k, v in hdrs.items()}
        try:
            self.echo = json.loads(body)
        except (ValueError, TypeError):
            self.echo = None

    def echoed(self):
        return {k.lower(): v for k, v in self.echo["headers"].items()}


def _f_count(s, path):
    """how many f.log lines *path* has so far"""
    return len(stacklib.uri_lines(s.log("f.log"), path))


def _f_line(s, path, before):
    """the f.log line of the request sent once *path* had *before*
    lines: nginx writes it after the response, so a repeated path
    would otherwise read the previous request's line"""
    log = s.wait_log(lambda t: len(stacklib.uri_lines(t, path)) > before,
                     name="f.log")
    lines = stacklib.uri_lines(log, path)
    assert len(lines) > before, f"no new f.log line for {path}"
    return lines[before]


def _f_request(s, path, **kw):
    before = _f_count(s, path)
    st, hdrs, body = s.request(path, **kw)
    return _Seen(st, hdrs, body, _f_line(s, path, before))


def _f_rows(rows):
    """per-URI rules for *rows*"""
    out = []
    for field, (valid, wrong, behavior, _) in rows.items():
        v = dict(valid, raw_kv_hex=wrong.hex())
        out.append({"match": {"uri_contains": f"/v/{field}/"},
                    "verdict": v, "behavior": behavior})
    return out


def _run_rows(s, rows, send, extra=None):
    """every row, then *extra* (a check of its own); all failures are
    reported together"""
    bad = []
    for field, (_, _, _, check) in rows.items():
        seen = send(s, f"/v/{field}/")
        try:
            check(seen)
        except AssertionError as e:
            bad.append(f"{field}: {e} ({seen.st} {seen.line})")
    if extra is not None:
        try:
            extra()
        except AssertionError as e:
            bad.append(str(e))
    assert not bad, "\n".join(bad)


def _skips_logged(s, rows):
    """a debug build logs every skipped wrong-typed entry: the check
    that also covers the rows whose wrong entry has no effect to see
    (hdr-unset, res-hdr-unset, cache-key)"""
    if not stacklib.HAVE_DEBUG:
        return
    log = s.error_log()
    for field, (_, wrong, _, _) in rows.items():
        tag = wrong[1 + len(field)]
        line = f'verdict field "{field}" of type 0x{tag:02x} skipped'
        assert line in log, line


def _ok_echo(seen):
    assert seen.st == 200 and seen.echo is not None, seen.body[:200]


REQ_ROWS = {
    "action": (*F_ACTION, {}, _ok_echo),
    "status": (*F_STATUS, {}, lambda x: _eq(x.st, 451)),
    "body": (*F_BODY, {}, lambda x: _eq(x.body, b"DENY-PAGE\n")),
    "content-type": (*F_CTYPE, {},
                     lambda x: _eq(x.hdrs.get("content-type"),
                                   "text/plain")),
    "location": (*F_LOCATION, {},
                 lambda x: (_eq(x.st, 302),
                            _eq(x.hdrs.get("location", "").rsplit(
                                "/", 1)[-1], "good"))),
    "hdr-set": (*F_HDR_SET, {},
                lambda x: (_ok_echo(x), _eq(x.echoed().get("x-hs"), "1"),
                           _eq("x-hs-wrong" in x.echoed(), False))),
    "hdr-unset": (*F_HDR_UNSET, {},
                  lambda x: (_ok_echo(x),
                             _eq("x-del" in x.echoed(), False),
                             _eq("x-keep" in x.echoed(), True))),
    "req-body": (*F_REQ_BODY, {},
                 lambda x: (_ok_echo(x),
                            _eq(x.echo["body"], "VALID-BODY"))),
    "res-hdr-set": (*F_RES_HDR_SET, {},
                    lambda x: (_eq(x.hdrs.get("x-rhs"), "1"),
                               _eq("x-rhs-wrong" in x.hdrs, False))),
    "res-hdr-unset": (*F_RES_HDR_UNSET, {},
                      lambda x: (_eq("x-backend-tag" in x.hdrs, False),
                                 _eq("content-type" in x.hdrs, True))),
    "res-body": (*F_RES_BODY, {}, lambda x: _eq(x.body, b"VALID-RES")),
    "vars": (*F_VARS, {},
             lambda x: (_eq(x.hdrs.get("x-v"), "1"),
                        _eq("x-vw" in x.hdrs, False))),
    "cache-key": (*F_CACHE_KEY, {}, _ok_echo),
    # checked below: the second request is a cache hit
    "cache-ttl": (*F_CACHE_TTL, {}, _ok_echo),
    "reason": (*F_REASON, {}, lambda x: _eq("reason=ok " in x.line, True)),
    "score": (*F_SCORE, {}, lambda x: _eq("score=42 " in x.line, True)),
    "body-stream": (*F_BODY_STREAM, {"stream_body": "STREAMED"},
                    lambda x: (_ok_echo(x),
                               _eq(x.echo["body"], "STREAMED"))),
}


def _eq(got, want):
    assert got == want, f"{got!r} != {want!r}"


def test_every_field_wrong_type_skipped_in_request_verdict(stack):
    rules = {"default": {"action": "allow"},
             "rules": _f_rows(REQ_ROWS)}
    s = stack(agents_rules=[rules],
              loglevel="debug" if stacklib.HAVE_DEBUG else "warn",
              main_extra=F_LOG_FORMAT + " xngin_cache_zone vcache:1m;",
              loc_extra="xngin_body_inspect on; xngin_body_replace on; "
                        "xngin_cache_key $uri; " + F_LOC).start()

    def send(s, path):
        return _f_request(s, path, method="POST", data=b"original",
                          headers={"content-type": "text/plain",
                                   "x-del": "1", "x-keep": "1"})
    def cached():
        # the valid cache-ttl stands: the verdict was stored
        again = send(s, "/v/cache-ttl/")
        assert "cache=hit" in again.line, f"cache-ttl: {again.line}"
    _run_rows(s, REQ_ROWS, send, cached)
    _skips_logged(s, REQ_ROWS)


RES_ROWS = {k: REQ_ROWS[k] for k in (
    "action", "status", "body", "content-type", "location",
    "res-hdr-set", "res-hdr-unset", "res-body", "vars", "reason",
    "score")}
RES_ROWS["action"] = (*F_ACTION, {},
                      lambda x: (_ok_echo(x),
                                 _eq("x-backend-tag" in x.hdrs, True)))
RES_ROWS["body-stream"] = (*F_BODY_STREAM, {"stream_body": "STREAMED"},
                           lambda x: _eq(x.body, b"STREAMED"))


def test_every_field_wrong_type_skipped_in_response_verdict(stack):
    """the response verdict applies the response fields of the table;
    request-only ones (hdr-set, hdr-unset, req-body, cache-*) are not
    applied there whatever their type"""
    rules = {"default": {"action": "allow"}, "rules": [],
             "res_default": {"action": "allow"},
             "res_rules": _f_rows(RES_ROWS)}
    s = stack(agents_rules=[rules], main_extra=F_LOG_FORMAT,
              loglevel="debug" if stacklib.HAVE_DEBUG else "warn",
              loc_extra="xngin_response on; " + F_LOC).start()
    _run_rows(s, RES_ROWS, lambda s, p: _f_request(s, p))
    _skips_logged(s, RES_ROWS)
    assert s.agents[0].fresh_stats().get("res_notifies", 0) >= len(RES_ROWS)


ASYNC_ROWS = {
    "action": (*F_ACTION, {}, lambda x: _eq(" act=allow " in x.line, True)),
    "reason": REQ_ROWS["reason"],
    "score": REQ_ROWS["score"],
    "vars": (*F_VARS, {},
             lambda x: (_eq(" v=1 " in x.line, True),
                        _eq(" vw=- " in x.line, True))),
    # not a wrong type: a BIN action counts on the async path as on
    # the blocking ones, and the last one decides, an unknown one too
    "action-bin": ({"action": "allow"},
                   _wrong("action", xnap.VT_BIN, b"deny"), {},
                   lambda x: _eq(" act=deny " in x.line, True)),
    "action-unknown": ({"action": "allow"},
                       _wrong("action", xnap.VT_STR, b"bogus"), {},
                       lambda x: _eq(" act=- " in x.line, True)),
}


def test_every_logged_field_wrong_type_skipped_in_async_verdict(stack):
    """an async step's verdict is only logged: its action, reason,
    score and vars go through the same table.  Each request holds its
    body back until the verdict landed, so the log line sees it"""
    rules = {"default": {"action": "allow"},
             "rules": _f_rows(ASYNC_ROWS)}
    s = stack(agents_rules=[rules], timeout="5s", main_extra=F_LOG_FORMAT,
              loc_extra="xngin_mode async; " + F_LOC).start()
    a = s.agents[0]

    def send(s, path):
        before = _f_count(s, path)
        n = a.stats().get("verdicts", 0)
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        sock.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\n"
                     "Content-Length: 5\r\nConnection: close\r\n\r\n"
                     .encode())
        stacklib.poll(lambda: a.stats().get("verdicts", 0),
                      lambda v: v > n, 3)
        time.sleep(0.1)
        sock.sendall(b"x" * 5)
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        sock.close()
        st = int(data.split(None, 2)[1])
        return _Seen(st, {}, b"", _f_line(s, path, before))
    _run_rows(s, ASYNC_ROWS, send)


def test_lone_wrong_typed_deciding_field(stack):
    """a wrong-typed entry with no valid one before it: an IPV4 action
    is a missing action (deny 500), a redirect whose only location is
    IPV4 is left without one (deny 500), a UINT req-body is no empty
    body (the original goes upstream)"""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/lone-action"},
         "verdict": {"action": None, "raw_kv_hex":
                     _raw("action", xnap.VT_IPV4, b"deny").hex()}},
        {"match": {"uri_contains": "/lone-location"},
         "verdict": {"action": "redirect", "raw_kv_hex":
                     _raw("location", xnap.VT_IPV4, b"/x/y").hex()}},
        {"match": {"uri_contains": "/lone-req-body"},
         "verdict": {"action": "allow", "raw_kv_hex":
                     F_REQ_BODY[1].hex()}}]}
    s = stack(agents_rules=[rules], main_extra=F_LOG_FORMAT,
              loc_extra="xngin_body_inspect on; " + F_LOC).start()
    for path in ("/lone-action", "/lone-location"):
        seen = _f_request(s, path)
        assert seen.st == 500, (path, seen.st)
        assert "location" not in seen.hdrs, seen.hdrs
        # a redirect left without a location is no redirect in the log
        assert " act=- " in seen.line, seen.line
    assert "malformed verdict action" in s.error_log()
    st, _, body = s.request("/lone-req-body", method="POST",
                            data=b"original",
                            headers={"content-type": "text/plain"})
    assert st == 200 and json.loads(body)["body"] == "original", body[:200]


def test_lone_wrong_typed_location_in_response_verdict(stack):
    """a held response's redirect whose only location is IPV4 is left
    without one and rejected (err=proto): the fail policy answers, close
    here.  A stack of its own: two in one test share tmp_path, and the
    second's nginx takes over the first's prefix and pid file"""
    rules = {"default": {"action": "allow"}, "rules": [],
             "res_default": {"action": "redirect", "raw_kv_hex":
                             _raw("location", xnap.VT_IPV4,
                                  b"/x/y").hex()},
             "res_rules": []}
    s = stack(agents_rules=[rules], main_extra=F_LOG_FORMAT,
              loc_extra="xngin_response on; " + F_LOC).start()
    seen = _f_request(s, "/t")
    assert _res_notified(s), "response verdict path not reached"
    assert seen.st == 503, seen.st
    assert "location" not in seen.hdrs, seen.hdrs
    assert " act=- " in seen.line, seen.line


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


def test_unknown_action_not_in_xngin_action(stack):
    """$xngin_action holds the engine's name of a known action, never
    the agent's bytes: an unknown action (deny 500 on the request
    stream, rejected on a held response) leaves it empty, so the value
    cannot reach add_header"""
    bogus = "bogus\r\nx-inj: 1"
    rules = {"default": {"action": "allow"},
             "rules": [{"match": {"uri_contains": "/u-req"},
                        "verdict": {"action": bogus}}],
             "res_default": {"action": "allow"},
             "res_rules": [{"match": {"uri_contains": "/u-res"},
                            "verdict": {"action": bogus}}]}
    s = stack(agents_rules=[rules], main_extra=F_LOG_FORMAT,
              loc_extra="xngin_response on; "
                        "add_header x-act $xngin_action always; "
                        + F_LOC).start()
    for path, want in (("/u-req", 500), ("/u-res", 503)):
        seen = _f_request(s, path)
        assert seen.st == want, (path, seen.st, seen.line)
        assert "x-act" not in seen.hdrs and "x-inj" not in seen.hdrs, \
            (path, seen.hdrs)
        assert " act=- " in seen.line, (path, seen.line)
    assert _res_notified(s), "response verdict path not reached"
