"""Python codec conformance vs shared vectors.json."""

import ipaddress
import json
import os

import pytest

import xnap

VECTORS = os.path.join(os.path.dirname(__file__), "..",
                       "conformance", "vectors.json")


def load_vectors():
    with open(VECTORS) as f:
        return json.load(f)["vectors"]


def norm(v):
    """Normalize a decoded value to the JSON-native 'expect' shape."""
    if isinstance(v, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return {"$ip": str(v)}
    if isinstance(v, bytes):
        return {"$bytes": v.hex()}
    if isinstance(v, tuple):
        return norm(list(v))
    if isinstance(v, list):
        if all(isinstance(e, (list, tuple)) and len(e) == 2
               and isinstance(e[0], str) for e in v):
            return {"$pairs": [[k, norm(x)] for k, x in v]}
        return [norm(e) for e in v]
    return v


@pytest.mark.parametrize("vec", load_vectors(),
                         ids=lambda v: v["name"])
def test_vector(vec):
    wire = bytes.fromhex(vec["hex"])
    kind = vec["kind"]

    if kind == "varint":
        r = xnap.Reader(wire)
        assert r.varint() == vec["value"]
        assert xnap.enc_varint(vec["value"]) == wire

    elif kind == "svarint":
        r = xnap.Reader(wire)
        assert r.svarint() == vec["value"]
        assert xnap.enc_svarint(vec["value"]) == wire

    elif kind == "value":
        r = xnap.Reader(wire)
        assert r.pos < r.end
        dec = r.val()
        assert norm(dec) == vec["expect"]

    elif kind == "kv":
        r = xnap.Reader(wire)
        name, dec = r.kv()
        assert name == vec["kname"]
        assert norm(dec) == vec["expect"]

    elif kind == "frame":
        frames, rest = xnap.feed(wire)
        assert rest == b""
        assert len(frames) == 1
        f = frames[0]
        assert f.type == vec["ftype"]
        assert f.flags == vec["flags"]
        assert f.sid == vec["sid"]
        assert f.fid == vec["fid"]
        kvs = [(k, norm(v)) for k, v in f.kvs()]
        exp = [(k, e) for k, e in vec["expect_kv"]]
        assert kvs == exp

    elif kind == "malformed-frame":
        frames, rest = xnap.feed(wire)
        assert rest == b""
        assert len(frames) == 1
        assert frames[0].type == vec["ftype"]
        with pytest.raises(xnap.ProtoError):
            frames[0].kvs()

    else:
        pytest.fail(f"unknown kind {kind}")


def test_notify_full_body_flag():
    """FULL_BODY is NOTIFY bit 10, apart from HAS_BODY and ASYNC, and a
    frame keeps it (and any bit the codec does not know)"""
    assert xnap.FL_NOTIFY_FULL_BODY == 1 << 10
    assert not xnap.FL_NOTIFY_FULL_BODY & (xnap.FL_NOTIFY_HAS_BODY
                                           | xnap.FL_NOTIFY_ASYNC)
    for fl in (xnap.FL_NOTIFY_ASYNC | xnap.FL_NOTIFY_HAS_BODY
               | xnap.FL_NOTIFY_FULL_BODY, xnap.FL_NOTIFY_ASYNC | 1 << 15):
        frames, rest = xnap.feed(xnap.enc_frame(xnap.FT_NOTIFY, fl, 1, 0,
                                                b""))
        assert rest == b"" and len(frames) == 1
        assert frames[0].flags == fl


# ---------- entries of a reserved value type (SPEC 2.2) ----------

def reserved(tag=0x0D, data=b"xyz"):
    """a value of a reserved type: varint byte-len + bytes"""
    return xnap.Raw(tag, xnap.enc_varint(len(data)) + data)


def payload(*entries):
    return b"".join(xnap.enc_kv(k, v) for k, v in entries)


def read(data):
    return list(xnap.Reader(data).kv_iter())


# id -> (entries, what a reader gives for them)
RESERVED_LISTS = {
    "first": ([("x", reserved()), ("a", 1), ("b", "s")],
              [("a", 1), ("b", "s")]),
    "middle": ([("a", 1), ("x", reserved()), ("b", "s")],
               [("a", 1), ("b", "s")]),
    "last": ([("a", 1), ("b", "s"), ("x", reserved())],
             [("a", 1), ("b", "s")]),
    "in-a-row": ([("x", reserved()), ("y", reserved()), ("a", 1)],
                 [("a", 1)]),
    "alone": ([("x", reserved())], []),
    "no-bytes": ([("x", reserved(data=b"")), ("a", 1)], [("a", 1)]),
    "two-byte-len": ([("x", reserved(data=b"\xff" * 200)), ("a", 1)],
                     [("a", 1)]),
    "name-not-utf8": ([(b"\xff\xfe", reserved()), ("a", 1)], [("a", 1)]),
    "empty-name": ([("", reserved()), ("a", 1)], [("a", 1)]),
    # neither sets nor clears the field it names
    "same-name-before": ([("a", reserved()), ("a", 1)], [("a", 1)]),
    "same-name-after": ([("a", 1), ("a", reserved())], [("a", 1)]),
}


@pytest.mark.parametrize("nested", [False, True], ids=["top", "kvl"])
@pytest.mark.parametrize("name", RESERVED_LISTS)
def test_reserved_entry_skipped(name, nested):
    entries, want = RESERVED_LISTS[name]
    if nested:
        entries = [("l", entries), ("after", True)]
        want = [("l", want), ("after", True)]
    assert read(payload(*entries)) == want


@pytest.mark.parametrize("nested", [False, True], ids=["top", "kvl"])
def test_reserved_every_tag(nested):
    for tag in range(0x0D, 0x100):
        entries, want = [("x", reserved(tag)), ("a", 1)], [("a", 1)]
        if nested:
            entries, want = [("l", entries)], [("l", want)]
        assert read(payload(*entries)) == want, hex(tag)


# id -> the bytes of an entry that does not decode
RESERVED_CUT = {
    "no-tag": b"\x01x",
    "no-byte-len": b"\x01x\x0d",
    "byte-len-cut": b"\x01x\x0d\x80",
    "past-end": b"\x01x\x0d\x03ab",
    "past-end-huge": b"\x01x\x0d" + b"\xff" * 9 + b"\x01",
}


@pytest.mark.parametrize("name", RESERVED_CUT)
def test_reserved_entry_cut(name):
    bad = payload(("a", 1)) + RESERVED_CUT[name]
    with pytest.raises(xnap.ProtoError):
        read(bad)
    # in a KVL the KVL's own end counts: the payload goes on after it
    # with more bytes than "past-end" lacks
    kvl = xnap.Raw(xnap.VT_KVL, xnap.enc_varint(len(bad)) + bad)
    with pytest.raises(xnap.ProtoError):
        read(payload(("l", kvl), ("after", "0123456789")))


def test_reserved_lone_value():
    """a value alone has no entry to skip: still an error"""
    for tag in (0x0D, 0xFF):
        with pytest.raises(xnap.ProtoError):
            xnap.Reader(xnap.enc_val(reserved(tag))).val()


def notify(*entries):
    msg = b"http-request"
    return xnap.Frame(xnap.FT_NOTIFY, 0, 1, 0,
                      xnap.enc_varint(len(msg)) + msg + payload(*entries))


def test_notify_types_reserved():
    f = notify(("", reserved()), ("host", "h"), (b"\xff", reserved()),
               ("host", reserved()), ("headers", [("x", reserved())]),
               ("last", reserved()))
    assert f.notify_types() == {"host": xnap.VT_STR,
                                "headers": xnap.VT_KVL}
    assert f.notify_msg() == ("http-request",
                              [("host", "h"), ("headers", [])])


@pytest.mark.parametrize("name", RESERVED_CUT)
def test_notify_types_reserved_cut(name):
    f = notify(("host", "h"))
    f.payload += RESERVED_CUT[name]
    with pytest.raises(xnap.ProtoError):
        f.notify_types()
