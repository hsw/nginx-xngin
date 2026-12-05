"""Verdict fields of the wrong type are ignored.

`hdr-set`, `res-hdr-set` and `vars` are KVLs and `hdr-unset` /
`res-hdr-unset` STRLISTs.  A STR or BIN carrying the bytes of a valid
KVL must not be parsed as one: an agent bug would otherwise apply
headers and vars it never meant to send.
"""

import json
import time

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
    """the agent saw the http-response stream (stats lag ~0.5s)"""
    end = time.time() + deadline
    while time.time() < end:
        if s.agents[0].stats().get("res_notifies", 0) >= 1:
            return True
        time.sleep(0.1)
    return False


def _resp_stack(stack, req_verdict, res_verdict):
    rules = {"default": req_verdict, "rules": [],
             "res_default": res_verdict, "res_rules": []}
    return stack(agents_rules=[rules],
                 loc_extra="xngin_response on; "
                           "add_header x-var $xngin_xinj always;").start()


def test_wrong_typed_fields_ignored_in_response_verdict(stack):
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
                      ["vars", *_as(xnap.VT_STR, VAR)]]}
    s = _resp_stack(stack, req, res)
    st, hdrs, body = s.request("/t", headers={"x-keep": "1"})
    assert st == 200
    assert _res_notified(s), "response verdict path not reached"
    names = {k.lower() for k in hdrs}
    assert "x-inj-str" not in names, "STR res-hdr-set applied"
    assert "x-inj-bin" not in names, "BIN res-hdr-set applied"
    assert "x-var" not in names, "STR vars parsed as vars"
    assert "x-backend-tag" in names, "STR res-hdr-unset applied"
    echoed = {k.lower() for k in json.loads(body)["headers"]}
    assert "x-keep" in echoed, "STR hdr-unset applied"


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
