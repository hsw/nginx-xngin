"""JA4T oracle — raw SYN packet -> "window_kinds_mss_wscale".

Mirrors module/ngx_http_xngin_ja4t.c exactly: every option kind lists
in wire order INCLUDING EOL (kind 0) and any post-EOL kinds, but the
MSS/wscale values are taken only from before EOL.  Empty kind list ->
"00"; absent MSS -> "00"; absent-or-zero wscale -> "00".
"""

IPPROTO_TCP = 6
_EXT_LEN8 = {0, 43, 60}          # HOPOPTS / ROUTING / DSTOPTS: (len+1)*8
_EXT_FRAG = 44                   # fixed 8
_EXT_AH = 51                     # (len+2)*4


def compute_ja4t(pkt: bytes):
    """return the ja4t string, or None when the packet can't be a SYN."""
    if len(pkt) < 20:
        return None

    ver = pkt[0] >> 4
    if ver == 4:
        off = (pkt[0] & 0x0F) * 4
        if off < 20 or off + 20 > len(pkt):
            return None
    elif ver == 6:
        if len(pkt) < 40:
            return None
        nxt = pkt[6]
        off = 40
        while nxt != IPPROTO_TCP:
            if off + 2 > len(pkt):
                return None
            if nxt in _EXT_LEN8:
                adv = (pkt[off + 1] + 1) * 8
            elif nxt == _EXT_FRAG:
                adv = 8
            elif nxt == _EXT_AH:
                adv = (pkt[off + 1] + 2) * 4
            else:
                return None
            nxt = pkt[off]
            off += adv
            if adv < 8 or off + 20 > len(pkt):
                return None
        # no extension headers: only the 40-byte fixed header was
        # checked; the TCP header itself may be truncated
        if off + 20 > len(pkt):
            return None
    else:
        return None

    tcp = pkt[off:]
    tcp_hlen = (tcp[12] >> 4) * 4
    if tcp_hlen < 20 or off + tcp_hlen > len(pkt):
        return None

    win = (tcp[14] << 8) | tcp[15]
    kinds = []
    mss = None
    wscale = None
    eol = False

    opt, opt_end = 20, tcp_hlen
    while opt < opt_end:
        kind = tcp[opt]
        if len(kinds) == 40:
            break                     # kinds seen still fingerprint
        kinds.append(kind)
        if kind == 0:
            eol = True
            opt += 1
            continue
        if kind == 1:
            opt += 1
            continue
        if opt_end - opt < 2:
            break
        olen = tcp[opt + 1]
        if olen < 2 or olen > opt_end - opt:
            break                     # truncated option — keep kinds
        if not eol and kind == 2 and olen == 4:
            mss = (tcp[opt + 2] << 8) | tcp[opt + 3]
        if not eol and kind == 3 and olen == 3:
            wscale = tcp[opt + 2]
        opt += olen

    kinds_s = "-".join(str(k) for k in kinds) if kinds else "00"
    mss_s = "%02d" % mss if mss is not None else "00"
    ws_s = str(wscale) if wscale else "00"
    return f"{win}_{kinds_s}_{mss_s}_{ws_s}"


def mk_syn(win=65535, options=b"", src_port=12345, dst_port=443,
           v6=False, ext_headers=b"", first_nxt=6):
    """build a minimal IPv4/IPv6 SYN packet for tests.

    `options` is the raw TCP options area (padded to a multiple of 4).
    For v6, `ext_headers` is the extension-header blob placed between the
    fixed header and TCP; `first_nxt` is the fixed header's nexthdr
    byte naming that blob's first header type.
    """
    data_off = 5 + (len(options) + 3) // 4
    pad = data_off * 4 - 20 - len(options)
    options += b"\x00" * pad
    tcp = (src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big")
           + b"\x00" * 8                          # seq + ack
           + bytes([data_off << 4, 0x02])         # doff, SYN flag
           + win.to_bytes(2, "big") + b"\x00" * 4  # win + csum + urg
           + options)
    if v6:
        ip = (bytes([0x60]) + b"\x00" * 3
              + len(tcp + ext_headers).to_bytes(2, "big")
              + bytes([first_nxt]) + b"\x40" + b"\x00" * 32)
        return ip + ext_headers + tcp
    ihl = 5
    ip = (bytes([0x40 | ihl, 0]) + (20 + len(tcp)).to_bytes(2, "big")
          + b"\x00" * 4 + bytes([64, 6]) + b"\x00" * 2 + b"\x00" * 8)
    return ip + tcp


def mk_tcp_options(*opts):
    """opts: ints for kinds 0/1 or (kind, len, value-bytes) tuples."""
    out = b""
    for o in opts:
        if isinstance(o, int):
            out += bytes([o])
        else:
            kind, body = o
            out += bytes([kind, len(body) + 2]) + body
    return out
