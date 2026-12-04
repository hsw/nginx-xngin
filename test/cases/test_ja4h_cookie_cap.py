"""JA4H hashes at most 256 cookie fields.

The field count is client-controlled: a Cookie of ';' is one field per
byte, and every field is sorted.  Past the cap, JA4H_c/d cover the first
256 fields in wire order, so extra fields don't change the fingerprint
and don't cost a sort.
"""

import time


def _ja4h(s, cookie):
    st, hdrs, _ = s.request("/c", headers={"cookie": cookie})
    assert st == 200
    return {k.lower(): v for k, v in hdrs.items()}["x-ja4h"]


def test_cookie_fields_past_the_cap_are_ignored(stack):
    s = stack(agents_rules=[{"default": {"action": "allow"}, "rules": []}],
              loc_extra="add_header x-ja4h $xngin_ja4h;").start()
    base = "; ".join(f"c{i:03d}=v" for i in range(256))
    fp = _ja4h(s, base)
    assert fp == _ja4h(s, base + "; zz=1; zy=2"), \
        "fields past the cap changed the fingerprint"
    assert fp != _ja4h(s, "; ".join(f"c{i:03d}=v" for i in range(255)))


def test_cookie_of_separators_is_cheap(stack):
    """32 KiB of ';' (32k empty fields) is answered quickly"""
    s = stack(agents_rules=[{"default": {"action": "allow"}, "rules": []}],
              srv_extra="large_client_header_buffers 4 64k;", fail="open",
              loc_extra="add_header x-ja4h $xngin_ja4h;").start()
    t0 = time.monotonic()
    for _ in range(20):
        _ja4h(s, ";" * 32768)
    assert time.monotonic() - t0 < 5
