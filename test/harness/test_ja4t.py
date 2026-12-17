"""JA4T oracle unit tests — parser semantics against synthetic SYNs."""

import ja4t


def test_linux_typical():
    """canonical Linux SYN: mss,sack-ok,ts,nop,ws → 2-4-8-1-3 — a
    20-byte options area with no pad, like the real packet."""
    pkt = ja4t.mk_syn(win=64240, options=ja4t.mk_tcp_options(
        (2, b"\x05\xb4"), (4, b""), (8, b"\x00" * 8),
        1, (3, b"\x07")))
    assert ja4t.compute_ja4t(pkt) == "64240_2-4-8-1-3_1460_7"


def test_no_options():
    """bare TCP header: every tail section is '00'."""
    pkt = ja4t.mk_syn(win=8192, options=b"")
    assert ja4t.compute_ja4t(pkt) == "8192_00_00_00"


def test_eol_kinds_listed_values_not():
    """kinds after EOL still list (including the 0 itself and any
    trailing padding), but MSS/wscale after EOL are ignored."""
    # options: EOL, NOP, then an MSS that must NOT be captured;
    # the 2-byte pad also reads as two more EOL kinds
    opts = ja4t.mk_tcp_options(0, 1, (2, b"\x05\xb4"))
    pkt = ja4t.mk_syn(win=65535, options=opts)
    assert ja4t.compute_ja4t(pkt) == "65535_0-1-2-0-0_00_00"


def test_zero_wscale_renders_00():
    """a present-but-zero window scale renders '00' (absent form);
    the 1-byte option pad lists as a trailing EOL kind."""
    pkt = ja4t.mk_syn(win=65535, options=ja4t.mk_tcp_options(
        (2, b"\x05\xb4"), (3, b"\x00")))
    assert ja4t.compute_ja4t(pkt) == "65535_2-3-0_1460_00"


def test_nop_no_mss():
    """nop,nop,wscale + 3-byte pad: pad bytes list as EOL kinds."""
    pkt = ja4t.mk_syn(win=29200, options=ja4t.mk_tcp_options(1, 1, (3, b"\x08")))
    assert ja4t.compute_ja4t(pkt) == "29200_1-1-3-0-0-0_00_8"


def test_ipv4_options_ihl():
    """IHL > 20 with IP options still lands on the TCP header."""
    base = ja4t.mk_syn(win=65535, options=ja4t.mk_tcp_options((2, b"\x05\xb4")))
    # rebuild: bump IHL to 6 and insert 4 bytes of IP options
    pkt = bytearray(base)
    pkt[0] = 0x46
    pkt[2:4] = (24 + 20 + 4).to_bytes(2, "big")
    pkt = bytes(pkt[:20]) + b"\x01\x01\x01\x00" + bytes(pkt[20:])
    assert ja4t.compute_ja4t(pkt) == "65535_2_1460_00"


def test_ipv6_plain():
    pkt = ja4t.mk_syn(v6=True, win=65535,
                      options=ja4t.mk_tcp_options((2, b"\x05\xb4"), (3, b"\x07")))
    assert ja4t.compute_ja4t(pkt) == "65535_2-3-0_1460_7"


def test_ipv6_ext_chain():
    """hop-by-hop + dest-opts headers are walked to reach TCP."""
    # hopopts: nexthdr=60, len=0 (8B), 6 bytes payload
    hop = bytes([60, 0]) + b"\x00" * 6
    # dstopts: nexthdr=6, len=0, 6 bytes payload
    dst = bytes([6, 0]) + b"\x00" * 6
    pkt = ja4t.mk_syn(v6=True, ext_headers=hop + dst, first_nxt=0,
                      win=65535,
                      options=ja4t.mk_tcp_options((2, b"\x05\xb4")))
    assert ja4t.compute_ja4t(pkt) == "65535_2_1460_00"


def test_ipv6_unknown_nexthdr_declined():
    frag = bytes([99, 0]) + b"\x00" * 6   # claims nexthdr 99 — unknown
    pkt = ja4t.mk_syn(v6=True, ext_headers=frag, first_nxt=0)
    assert ja4t.compute_ja4t(pkt) is None


def test_ipv6_direct_tcp_truncated_declined():
    """next header TCP straight after the fixed header: a 40-59 byte
    packet has no room for the 20-byte TCP header (the module declines)."""
    pkt = ja4t.mk_syn(v6=True)
    assert len(pkt) == 60
    for n in (40, 50, 59):
        assert ja4t.compute_ja4t(pkt[:n]) is None
    assert ja4t.compute_ja4t(pkt) == "65535_00_00_00"


def test_truncated():
    assert ja4t.compute_ja4t(b"\x45" + b"\x00" * 10) is None
    pkt = ja4t.mk_syn()
    assert ja4t.compute_ja4t(pkt[:10]) is None      # under min ip hdr
    # tcp doff longer than the packet
    bad = bytearray(pkt)
    bad[20 + 12] = 0xF0                           # doff = 60B hdr
    assert ja4t.compute_ja4t(bytes(bad)) is None


def test_non_ip_declined():
    assert ja4t.compute_ja4t(b"\x75" + b"\x00" * 30) is None
