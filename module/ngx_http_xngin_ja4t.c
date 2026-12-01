/*
 * JA4T: fingerprint of the client's TCP stack from its SYN packet —
 * "<window>_<option kinds>_<mss>_<window scale>".  The raw SYN is not
 * reachable through nginx's accept path, so on Linux the module sets
 * TCP_SAVE_SYN on inspected listeners and reads it back per accepted
 * conn with TCP_SAVED_SYN (see ngx_http_xngin_h2fp.c, which owns the
 * ls->handler seam and the per-conn ctx this lands on).  This file is
 * the pure packet -> fingerprint parser; it has no platform deps.
 *
 * Conformance notes (JA4T spec): every option kind lists in wire
 * order INCLUDING the EOL marker and any kinds after it — but the
 * MSS/wscale values are taken only from before EOL.  Empty kind list
 * renders "00"; absent MSS renders "00"; absent-or-zero wscale "00".
 */

#include "ngx_http_xngin_module.h"

#include <netinet/in.h>

#define XNAP_JA4T_MAX_KINDS   40

/* ipv6 extension header types we can step over */
#ifndef IPPROTO_HOPOPTS
#define IPPROTO_HOPOPTS   0
#endif
#ifndef IPPROTO_ROUTING
#define IPPROTO_ROUTING   43
#endif
#ifndef IPPROTO_FRAGMENT
#define IPPROTO_FRAGMENT  44
#endif
#ifndef IPPROTO_AH
#define IPPROTO_AH        51
#endif
#ifndef IPPROTO_DSTOPTS
#define IPPROTO_DSTOPTS   60
#endif


ngx_int_t
ngx_http_xngin_ja4t_parse(u_char *pkt, size_t len, ngx_pool_t *pool,
    ngx_str_t *out)
{
    u_char      *tcp, *opt, *opt_end, *p, *last;
    u_char       kind, olen, eol, nxt;
    u_char       kinds[XNAP_JA4T_MAX_KINDS];
    size_t       off, tcp_hlen, nkinds, i;
    unsigned     win, mss, wscale;
    int          mss_set, ws_set;

    out->data = NULL;
    out->len = 0;

    if (pkt == NULL || len < 20) {
        return NGX_DECLINED;
    }

    switch (pkt[0] >> 4) {

    case 4:
        off = (pkt[0] & 0x0f) * 4;
        if (off < 20 || off + 20 > len) {
            return NGX_DECLINED;
        }
        break;

    case 6:
        if (len < 40) {
            return NGX_DECLINED;
        }

        nxt = pkt[6];
        off = 40;

        while (nxt != IPPROTO_TCP) {
            size_t adv;

            if (off + 2 > len) {
                return NGX_DECLINED;
            }

            switch (nxt) {
            case IPPROTO_HOPOPTS:
            case IPPROTO_ROUTING:
            case IPPROTO_DSTOPTS:
                adv = ((size_t) pkt[off + 1] + 1) * 8;
                break;
            case IPPROTO_FRAGMENT:
                adv = 8;
                break;
            case IPPROTO_AH:
                adv = ((size_t) pkt[off + 1] + 2) * 4;
                break;
            default:
                return NGX_DECLINED;
            }

            nxt = pkt[off];
            off += adv;

            /* every extension header advances by at least 8 bytes */
            if (adv < 8 || off + 20 > len) {
                return NGX_DECLINED;
            }
        }

        /* no extension headers: only the 40-byte fixed header was
           checked — the TCP header itself may be truncated */
        if (off + 20 > len) {
            return NGX_DECLINED;
        }
        break;

    default:
        return NGX_DECLINED;
    }

    tcp = pkt + off;
    tcp_hlen = ((tcp[12] >> 4) & 0x0f) * 4;
    if (tcp_hlen < 20 || off + tcp_hlen > len) {
        return NGX_DECLINED;
    }

    win = ((unsigned) tcp[14] << 8) | tcp[15];
    nkinds = 0;
    mss = 0;
    wscale = 0;
    mss_set = 0;
    ws_set = 0;
    eol = 0;

    for (opt = tcp + 20, opt_end = tcp + tcp_hlen; opt < opt_end; ) {
        if (nkinds == XNAP_JA4T_MAX_KINDS) {
            break;   /* kinds seen still fingerprint */
        }

        kind = *opt;
        kinds[nkinds++] = kind;

        if (kind == 0) {
            eol = 1;
            opt++;
            continue;
        }

        if (kind == 1) {
            opt++;
            continue;
        }

        if (opt_end - opt < 2) {
            break;
        }

        olen = opt[1];
        if (olen < 2 || (size_t) (opt_end - opt) < olen) {
            break;   /* truncated option — keep the kinds already read */
        }

        /* kinds after EOL stay in the list; MSS / wscale do not */
        if (!eol && kind == 2 && olen == 4) {
            mss = ((unsigned) opt[2] << 8) | opt[3];
            mss_set = 1;
        }

        if (!eol && kind == 3 && olen == 3) {
            wscale = opt[2];
            ws_set = 1;
        }

        opt += olen;
    }

    /* win(5)+_+kinds(<=160)+_+mss(5)+_+wscale(3), slack for seps */
    out->data = ngx_pnalloc(pool, 32 + XNAP_JA4T_MAX_KINDS * 4);
    if (out->data == NULL) {
        return NGX_ERROR;
    }

    p = out->data;
    last = p + 32 + XNAP_JA4T_MAX_KINDS * 4;

    p = ngx_slprintf(p, last, "%ud_", win);

    if (nkinds == 0) {
        p = ngx_slprintf(p, last, "00");
    } else {
        for (i = 0; i < nkinds; i++) {
            if (i) {
                *p++ = '-';
            }
            p = ngx_slprintf(p, last, "%ud", (unsigned) kinds[i]);
        }
    }

    *p++ = '_';

    if (mss_set) {
        p = ngx_slprintf(p, last, "%02ud", mss);
    } else {
        p = ngx_slprintf(p, last, "00");
    }

    *p++ = '_';

    if (ws_set && wscale != 0) {
        p = ngx_slprintf(p, last, "%ud", wscale);
    } else {
        p = ngx_slprintf(p, last, "00");
    }

    out->len = p - out->data;

    return NGX_OK;
}
