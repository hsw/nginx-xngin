"""Verdict fields of the wrong type are ignored.

`hdr-set`, `res-hdr-set` and `vars` are KVLs and `hdr-unset` /
`res-hdr-unset` STRLISTs.  A STR or BIN carrying the bytes of a valid
KVL must not be parsed as one: an agent bug would otherwise apply
headers and vars it never meant to send.
"""

import json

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
