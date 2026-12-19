"""JA4H hashes at most 256 cookie fields.

The field count is client-controlled: a Cookie of ';' is one field per
byte, and every field is sorted.  Past the cap, JA4H_c/d cover the first
256 fields in wire order, so extra fields don't change the fingerprint
and don't cost a sort.
"""

import http.client

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _ja4h(s, *cookies):
    """$xngin_ja4h for a GET with one Cookie header per argument"""
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=5)
    try:
        c.putrequest("GET", "/c")
        for v in cookies:
            c.putheader("Cookie", v)
        c.endheaders()
        r = c.getresponse()
        r.read()
        assert r.status == 200
        return r.getheader("x-ja4h")
    finally:
        c.close()


def _fields(lo, hi):
    return "; ".join(f"c{i:03d}=v" for i in range(lo, hi))


def test_cookie_fields_past_the_cap_are_ignored(stack):
    """'a=1' sorts before every capped field: truncating after the sort
    would keep it and drop c255"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="add_header x-ja4h $xngin_ja4h;").start()
    base = _fields(0, 256)
    fp = _ja4h(s, base)
    assert fp == _ja4h(s, base + "; a=1; zz=1"), \
        "fields past the cap changed the fingerprint"
    assert fp != _ja4h(s, _fields(0, 255))
    assert fp != _ja4h(s, _fields(0, 255) + "; a=1")


def test_cap_spans_cookie_headers(stack):
    """the cap counts fields across Cookie headers, in wire order"""
    s = stack(agents_rules=[ALLOW],
              loc_extra="add_header x-ja4h $xngin_ja4h;").start()
    fp = _ja4h(s, _fields(0, 200), _fields(200, 256))
    assert fp == _ja4h(s, _fields(0, 200), _fields(200, 256) + "; a=1")
    assert fp == _ja4h(s, _fields(0, 200), _fields(200, 256), "a=1")
    assert fp != _ja4h(s, _fields(0, 200), _fields(200, 255) + "; a=1")


def test_empty_fields_count_toward_the_cap(stack):
    """a Cookie of ';' is one empty field per byte: 300 of them fill
    the cap, so a named field after them is not hashed. The 32 KiB
    Cookie puts the NOTIFY over the 16 KiB frame cap: pass lets the
    request through uninspected, $xngin_ja4h is still computed"""
    s = stack(agents_rules=[ALLOW],
              srv_extra="large_client_header_buffers 4 64k;",
              loc_extra="add_header x-ja4h $xngin_ja4h;"
                        " xngin_head_uninspectable pass;").start()
    fp = _ja4h(s, ";" * 255)                  # 256 empty fields
    assert fp == _ja4h(s, ";" * 300 + "a=1")
    assert fp == _ja4h(s, ";" * 32768 + "a=1")
    assert fp != _ja4h(s, ";" * 254 + "a=1")  # a=1 is field 256
