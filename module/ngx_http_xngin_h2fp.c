/*
 * HTTP/2 (Akamai-style) and HTTP/3 connection fingerprints, without
 * patching nginx: the v2/v3 parsers discard the client SETTINGS /
 * PRIORITY / pseudo-header ordering, so we tee the cleartext byte
 * stream off c->recv and parse the fingerprint ourselves.
 *
 * Install seams:
 *  - TLS h2: the ClientHello cb (tls.c) marks hello->h2fp; the msg
 *    callback swaps c->ssl->handler on the client's Finished — our
 *    swap runs right after nginx assigns c->recv = ngx_ssl_recv and
 *    before the first app-data read, so we wrap the recv fn there.
 *    ngx_http_xngin_h2fp_defer() in tls.c makes the first handshake
 *    call return before it reads the Finished, so nginx has assigned
 *    c->ssl->handler by then.
 *  - h2c / h3 streams: ls->handler swapped for inspected addrs.  Both
 *    TCP accepts and QUIC stream conns dispatch through it; QUIC
 *    stream conns already have c->recv = ngx_quic_stream_recv.
 *
 * Per-conn state hangs off c->pool cleanups (no ex_data on
 * ngx_connection_t); h3 pieces aggregate on the session conn's ctx.
 */

#include "ngx_http_xngin_module.h"
#include "ngx_http_xngin_quic.h"

#include <ngx_proxy_protocol.h>

#ifndef NGX_PROXY_PROTOCOL_V1_MAX_HEADER
#define NGX_PROXY_PROTOCOL_V1_MAX_HEADER  NGX_PROXY_PROTOCOL_MAX_HEADER
#endif

#if (NGX_LINUX)
#include <netinet/in.h>
#include <netinet/tcp.h>

/* stock nginx has no autoconf probe for these (FoxIO's lives in their
   core patch) — the numbers are kernel ABI since 2.6.x */
#ifndef TCP_SAVE_SYN
#define TCP_SAVE_SYN    27
#endif
#ifndef TCP_SAVED_SYN
#define TCP_SAVED_SYN   28
#endif
#endif


#define XNAP_FP_CAP      8192   /* buffered cleartext per conn */
#define XNAP_FP_H3_CAP   2048   /* per h3 stream: SETTINGS / first HEADERS
                                   prefix (pseudo-headers lead the block) */
#define XNAP_FP_SET_CAP  512    /* settings "id:val,..." text */
#define XNAP_FP_HBLK_CAP 65536  /* assembled header block cap */
#define XNAP_FP_PRI_CAP  256    /* "sid:excl:dep:weight,..." text */
#define XNAP_FP_H3_CTRL_CAP 128 /* post-SETTINGS control frame types */
#define XNAP_FP_H3_UNI_CAP  128 /* unidirectional stream types */
#define XNAP_FP_MAX_SETTINGS   32

/* protos */
#define XNFP_H2   0   /* h2-over-TLS conn or h2c conn */
#define XNFP_H3S  1   /* quic stream conn */
#define XNFP_H3A  2   /* quic session conn aggregate */

/* parse states */
#define XFPS_PREFACE  0
#define XFPS_HDR      1
#define XFPS_PAY      2
#define XFPS_H3_TYPE  3
#define XFPS_DONE     4
#define XFPS_BAD      5
#define XFPS_PROXY    6


typedef struct ngx_http_xngin_h2fp_s ngx_http_xngin_h2fp_t;

struct ngx_http_xngin_h2fp_s {
    ngx_recv_pt               saved;
    void                    (*saved_ssl)(ngx_connection_t *c);
    ngx_http_xngin_h2fp_t    *agg;      /* XNFP_H3S → session ctx */
    ngx_connection_t         *agg_conn; /* XNFP_H3A → session conn */

    u_char                   *buf;      /* captured stream prefix */
    size_t                    cap;
    size_t                    len;      /* bytes captured */
    size_t                    pos;      /* bytes consumed by parser */
    ngx_uint_t                state;
    ngx_uint_t                proto;

    u_char                    ppbuf[16]; /* partial v1/v2 prefix */
    size_t                    pp_len;   /* prefix bytes held, then v1 len */
    size_t                    pp_skip;  /* v2 header bytes left to drop */

    uint64_t                  need;     /* payload bytes wanted */
    uint64_t                  ftype, fflags, fsid;

    u_char                    set[XNAP_FP_SET_CAP];
    ngx_uint_t                set_len;
    u_char                    pri[XNAP_FP_PRI_CAP];
    ngx_uint_t                pri_len;
    u_char                    ord[XNAP_FP_ORD_CAP];
    ngx_uint_t                ord_len;
    u_char                    ctrl[XNAP_FP_H3_CTRL_CAP];
    ngx_uint_t                ctrl_len;
    u_char                    uni[XNAP_FP_H3_UNI_CAP];
    ngx_uint_t                uni_len;
    uint32_t                  winupd;

    uint64_t                  qpack_eric;        /* encoded RIC */
    int64_t                   qpack_delta_base;
    uint32_t                  qpack_indexed;
    uint32_t                  qpack_name_ref;
    uint32_t                  qpack_literal;
    uint32_t                  qpack_post_indexed;
    uint32_t                  qpack_post_name_ref;
    uint32_t                  qpack_huffman;
    uint32_t                  qpack_raw;
    uint32_t                  qpack_not_shortest;

    unsigned                  winupd_seen:1;
    unsigned                  seen_settings:1;
    unsigned                  seen_headers:1;
    unsigned                  cont_needed:1;
    unsigned                  done:1;
    unsigned                  h3_is_control:1;
    unsigned                  trunc:1;  /* h3 HEADERS larger than buf */
    unsigned                  fp_skip:1;  /* window exceeded → no fp;
                                             on h3 stream ctxs set on
                                             the session agg instead */
    unsigned                  qpack_seen:1;
    unsigned                  qpack_dyn:1;
    unsigned                  qpack_trunc:1;
    unsigned                  qpack_huff_bad:1;
    unsigned                  pp_v1:1;    /* matched "PROXY " */
    unsigned                  pp_cr:1;    /* previous v1 byte was CR */

    ngx_str_t                 fp;       /* result */
    ngx_str_t                 ja4t;     /* JA4T from the conn's SYN */
    ngx_int_t                 syn_ttl;  /* TTL/hop-limit from the saved SYN */

    u_char                    dyn[64];  /* dyn-table name letters, newest
                                           first (HPACK idx 62 = dyn[0]) */
    unsigned                  dyn_n;
    u_char                   *hblk;     /* header block across fragments */
    size_t                    hblk_len;
    size_t                    hblk_cap;
};


typedef struct {
    ngx_listening_t          *ls;
    void                    (*handler)(ngx_connection_t *c);
    unsigned                  tee:1;    /* wrap conns for the h2/h3 tee */
    unsigned                  syn:1;    /* conn SYNs are being saved */
} ngx_http_xngin_ls_wrap_t;


/* JA4T-only ctx: conns that save SYNs but never tee an h2 stream get
   this slim node instead of a full ngx_http_xngin_h2fp_t */
typedef struct {
    ngx_str_t                 ja4t;
    ngx_int_t                 syn_ttl;
} ngx_http_xngin_syn_t;


typedef struct {
    u_char                 *data;
    uint64_t                len;
    unsigned                huffman:1;
} ngx_http_xngin_qpack_str_t;


static ngx_array_t *ngx_http_xngin_ls_wraps;   /* ngx_http_xngin_ls_wrap_t */

static void     ngx_http_xngin_h2fp_cleanup(void *data);
static ssize_t  ngx_http_xngin_h2fp_recv(ngx_connection_t *c, u_char *buf,
                    size_t size);
static void     ngx_http_xngin_h2fp_feed(ngx_connection_t *c,
                    ngx_http_xngin_h2fp_t *f);
static size_t   ngx_http_xngin_h2fp_proxy_input(ngx_http_xngin_h2fp_t *f,
                    u_char *p, size_t n);
static void     ngx_http_xngin_h2fp_frame(ngx_connection_t *c,
                    ngx_http_xngin_h2fp_t *f, u_char *p, uint32_t n);
static void     ngx_http_xngin_hpack(ngx_http_xngin_h2fp_t *f, u_char *p,
                    u_char *end);
static void     ngx_http_xngin_h3_stream(ngx_connection_t *c,
                    ngx_http_xngin_h2fp_t *f);
static void     ngx_http_xngin_qpack(ngx_http_xngin_h2fp_t *agg, u_char *p,
                    u_char *end, ngx_uint_t trunc);
static void     ngx_http_xngin_h3_list_add(u_char *dst, ngx_uint_t *len,
                    size_t cap, uint64_t id);
static void     ngx_http_xngin_ls_handler(ngx_connection_t *c);
#if (NGX_LINUX)
static ngx_uint_t ngx_http_xngin_syn_eligible(ngx_listening_t *ls);
static void     ngx_http_xngin_syn_read(ngx_connection_t *c);
#endif
#if (NGX_SSL)
static void     ngx_http_xngin_ssl_wrap(ngx_connection_t *c);
#endif
static ngx_http_xngin_h2fp_t *ngx_http_xngin_h2fp_new(ngx_connection_t *c,
                    ngx_uint_t proto);
static void     ngx_http_xngin_h2fp_ord(ngx_http_xngin_h2fp_t *f, u_char ch);
static void     ngx_http_xngin_h2fp_done(ngx_connection_t *c,
                    ngx_http_xngin_h2fp_t *f);
static void     ngx_http_xngin_h3_agg_done(ngx_http_xngin_h2fp_t *agg);
static ngx_uint_t ngx_http_xngin_addr_wants(ngx_http_addr_conf_t *conf);
static ngx_int_t ngx_http_xngin_pfx_int(u_char **pp, u_char *end,
                    unsigned pfx, uint64_t *out);
static ngx_int_t ngx_http_xngin_lit_skip(u_char **pp, u_char *end,
                    unsigned pfx);
static ngx_int_t ngx_http_xngin_qpack_lit(ngx_http_xngin_h2fp_t *agg,
                    u_char **pp, u_char *end, unsigned pfx,
                    ngx_http_xngin_qpack_str_t *str);
static ngx_int_t ngx_http_xngin_lit_name(u_char **pp, u_char *end,
                    unsigned pfx, u_char *letter);
static u_char   ngx_http_xngin_h2_letter(uint64_t idx);
static u_char   ngx_http_xngin_qpack_letter(uint64_t idx);
static u_char   ngx_http_xngin_name_letter(u_char *p, size_t n);


/* h2 GREASE setting identifier: 0x?a?a (draft-bishop-httpbis-grease
   §4.2).  Unlike TLS GREASE the two high nibbles are independent —
   Chromium picks each at random (0x1a2a is GREASE) */
static ngx_inline ngx_uint_t
ngx_http_xngin_h2_is_grease(uint16_t id)
{
    return (id & 0x0f0f) == 0x0a0a;
}


/* h3 GREASE setting identifier: 0x1f*N + 0x21 (RFC 9114 §7.2.4.1) */
static ngx_inline ngx_uint_t
ngx_http_xngin_h3_is_grease(uint64_t id)
{
    return id >= 0x21 && (id - 0x21) % 0x1f == 0;
}


/* ---------- ctx storage: pool cleanup walk ---------- */

static void
ngx_http_xngin_h2fp_cleanup(void *data)
{
    /* everything lives in the connection pool; nothing to free */
    (void) data;
}


static void
ngx_http_xngin_syn_cleanup(void *data)
{
    (void) data;
}


static ngx_http_xngin_h2fp_t *
ngx_http_xngin_h2fp_find(ngx_connection_t *c)
{
    ngx_pool_cleanup_t *cln;

    if (c->pool == NULL) {
        return NULL;
    }

    for (cln = c->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_xngin_h2fp_cleanup) {
            return cln->data;
        }
    }

    return NULL;
}


static ngx_http_xngin_syn_t *
ngx_http_xngin_syn_find(ngx_connection_t *c)
{
    ngx_pool_cleanup_t *cln;

    if (c->pool == NULL) {
        return NULL;
    }

    for (cln = c->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_xngin_syn_cleanup) {
            return cln->data;
        }
    }

    return NULL;
}


static ngx_http_xngin_h2fp_t *
ngx_http_xngin_h2fp_new(ngx_connection_t *c, ngx_uint_t proto)
{
    ngx_pool_cleanup_t       *cln;
    ngx_http_xngin_h2fp_t    *f;
    ngx_http_xngin_syn_t     *syn;

    f = ngx_http_xngin_h2fp_find(c);
    if (f == NULL) {
        if (c->pool == NULL) {
            return NULL;
        }

        cln = ngx_pool_cleanup_add(c->pool, sizeof(ngx_http_xngin_h2fp_t));
        if (cln == NULL) {
            return NULL;
        }

        f = cln->data;
        ngx_memzero(f, sizeof(ngx_http_xngin_h2fp_t));
        f->syn_ttl = -1;
        cln->handler = ngx_http_xngin_h2fp_cleanup;

        /* a slim syn ctx from an earlier JA4T-only pass folds in */
        syn = ngx_http_xngin_syn_find(c);
        if (syn) {
            f->ja4t = syn->ja4t;
            f->syn_ttl = syn->syn_ttl;
        }
    }

    f->proto = proto;
    return f;
}


static ngx_int_t
ngx_http_xngin_h2fp_buf(ngx_connection_t *c, ngx_http_xngin_h2fp_t *f,
    size_t cap)
{
    if (f->buf == NULL) {
        f->buf = ngx_pnalloc(c->pool, cap);
        if (f->buf == NULL) {
            return NGX_ERROR;
        }
        f->cap = cap;
    }
    return NGX_OK;
}


/* ---------- recv tee ---------- */

void
ngx_http_xngin_h2fp_attach(ngx_connection_t *c, ngx_uint_t proxy)
{
    ngx_http_xngin_h2fp_t *f;

    if (c->recv == ngx_http_xngin_h2fp_recv) {
        return;
    }

    f = ngx_http_xngin_h2fp_new(c, XNFP_H2);
    if (f == NULL || ngx_http_xngin_h2fp_buf(c, f, XNAP_FP_CAP) != NGX_OK) {
        return;
    }

    if (proxy) {
        f->state = XFPS_PROXY;
    }
    f->saved = c->recv;
    c->recv = ngx_http_xngin_h2fp_recv;
}


#if (NGX_SSL)

/* ClientHello cb marked hello->h2fp; the Finished inbound handshake
   msg is the earliest point where c->ssl->handler is already assigned
   (nginx sets it once the first SSL_do_handshake returns WANT_READ,
   which ngx_http_xngin_h2fp_defer() in tls.c forces for ALPN h2) —
   swap it so we wrap c->recv once it becomes ngx_ssl_recv */
void
ngx_http_xngin_h2fp_ssl_hook(ngx_connection_t *c)
{
    ngx_http_xngin_h2fp_t *f;

    if (c->ssl == NULL || c->ssl->handler == NULL) {
        return;
    }

#if (XNGIN_QUIC)
    /* QUIC session conns init streams through ssl->handler — the h3
       path tees stream conns via the ls->handler swap instead */
    if (c->listening != NULL && c->listening->quic) {
        return;
    }
#endif

    f = ngx_http_xngin_h2fp_new(c, XNFP_H2);
    if (f == NULL || f->saved_ssl != NULL) {
        return;
    }

    f->saved_ssl = c->ssl->handler;
    c->ssl->handler = ngx_http_xngin_ssl_wrap;
}


static void
ngx_http_xngin_ssl_wrap(ngx_connection_t *c)
{
    ngx_http_xngin_h2fp_t   *f;
    void                   (*handler)(ngx_connection_t *c);

    f = ngx_http_xngin_h2fp_find(c);
    handler = f ? f->saved_ssl : NULL;

    /* c->recv is ngx_ssl_recv now — tee the decrypted stream */
    if (f) {
        ngx_http_xngin_h2fp_attach(c, 0);
    }

    if (handler) {
        handler(c);
    }
}

#else  /* !(NGX_SSL) */

void
ngx_http_xngin_h2fp_ssl_hook(ngx_connection_t *c)
{
}

#endif /* NGX_SSL */


static void
ngx_http_xngin_h2fp_proxy_plain(ngx_http_xngin_h2fp_t *f)
{
    size_t  m;

    m = ngx_min(f->pp_len, f->cap - f->len);
    ngx_memcpy(f->buf + f->len, f->ppbuf, m);
    f->len += m;

    if (m < f->pp_len) {
        f->fp_skip = 1;
        f->state = XFPS_BAD;
    } else {
        f->state = XFPS_PREFACE;
    }
    f->pp_len = 0;
    f->pp_v1 = 0;
    f->pp_cr = 0;
}


static size_t
ngx_http_xngin_h2fp_proxy_input(ngx_http_xngin_h2fp_t *f,
    u_char *p, size_t n)
{
    static const u_char  v1[] = "PROXY ";
    static const u_char  v2sig[] = "\r\n\r\n\0\r\nQUIT\n";

    size_t  idx, m, off = 0;

    while (off < n && f->state == XFPS_PROXY) {
        if (f->pp_skip) {
            m = ngx_min(n - off, f->pp_skip);
            f->pp_skip -= m;
            off += m;
            if (f->pp_skip == 0) {
                f->state = XFPS_PREFACE;
            }
            continue;
        }

        if (f->pp_len == 0 && p[off] != 'P' && p[off] != '\r') {
            f->state = XFPS_PREFACE;
            continue;
        }

        if (f->pp_v1) {
            u_char  ch = p[off++];

            f->pp_len++;
            if (f->pp_cr && ch == '\n') {
                f->pp_len = 0;
                f->pp_v1 = 0;
                f->pp_cr = 0;
                f->state = XFPS_PREFACE;
                continue;
            }

            f->pp_cr = (ch == '\r');
            if (f->pp_len == NGX_PROXY_PROTOCOL_V1_MAX_HEADER) {
                f->state = XFPS_BAD;
            }
            continue;
        }

        idx = f->pp_len;
        f->ppbuf[idx] = p[off++];
        f->pp_len++;

        if (f->ppbuf[0] == '\r') {
            if (idx < sizeof(v2sig) - 1) {
                if (f->ppbuf[idx] != v2sig[idx]) {
                    f->state = XFPS_BAD;
                }
                continue;
            }
            if (idx < 15) {
                continue;
            }
            if ((f->ppbuf[12] & 0xf0) != 0x20) {
                f->state = XFPS_BAD;
                continue;
            }

            f->pp_skip = ((size_t) f->ppbuf[14] << 8) + f->ppbuf[15];
            f->pp_len = 0;
            if (f->pp_skip == 0) {
                f->state = XFPS_PREFACE;
            }
            continue;
        }

        if (f->ppbuf[idx] != v1[idx]) {
            ngx_http_xngin_h2fp_proxy_plain(f);
            continue;
        }

        if (f->pp_len == sizeof(v1) - 1) {
            f->pp_v1 = 1;
        }
    }

    return off;
}


static ssize_t
ngx_http_xngin_h2fp_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    size_t                  m, avail, off = 0;
    ssize_t                 n;
    ngx_recv_pt             saved;
    ngx_http_xngin_h2fp_t  *f;

    f = ngx_http_xngin_h2fp_find(c);
    if (f == NULL || f->saved == NULL) {
        return NGX_ERROR;
    }

    saved = f->saved;
    n = saved(c, buf, size);

    if (n > 0 && !f->done && f->state != XFPS_BAD
        && f->state != XFPS_DONE)
    {
        if (f->state == XFPS_PROXY) {
            off = ngx_http_xngin_h2fp_proxy_input(f, buf, (size_t) n);
        }

        if (f->state != XFPS_BAD) {
            /* copy what fits: an h3 HEADERS prefix is still parseable */
            avail = (size_t) n - off;
            m = ngx_min(avail, f->cap - f->len);
            ngx_memcpy(f->buf + f->len, buf + off, m);
            f->len += m;
            ngx_http_xngin_h2fp_feed(c, f);
        } else {
            avail = m = 0;
        }

        if (m < avail && f->state != XFPS_DONE) {
            if (f->proto == XNFP_H3S && f->agg && f->agg->done) {
                /* trailing h3 traffic after the aggregate completed is
                   outside the fingerprint window, not an overflow */
                f->state = XFPS_DONE;
            } else {
                /* fingerprint window exceeded → no fp: mark it on the
                   durable ctx (h3 stream ctxs are transient — the agent
                   learns about them through the session agg) */
                if (f->agg) {
                    f->agg->fp_skip = 1;
                } else {
                    f->fp_skip = 1;
                }
                f->state = XFPS_BAD;
            }
        }
    }

    /* nothing more to learn — drop the tee for the rest of the conn
       (h2fp_done may have restored c->recv already).  The capture
       buffer (up to 8k) and the header-block buffer are large-pool
       allocs — free them now rather than pinning them until the
       connection closes; this is the tee's last call */
    if (f->state == XFPS_BAD || f->state == XFPS_DONE) {
        if (c->recv == ngx_http_xngin_h2fp_recv) {
            c->recv = saved;
            f->saved = NULL;
        }
        if (f->buf) {
            ngx_pfree(c->pool, f->buf);
            f->buf = NULL;
            f->cap = 0;
        }
        if (f->hblk) {
            ngx_pfree(c->pool, f->hblk);
            f->hblk = NULL;
            f->hblk_len = 0;
            f->hblk_cap = 0;
        }
    }

    return n;
}


/* ---------- shared fp assembly ---------- */

static void
ngx_http_xngin_h2fp_ord(ngx_http_xngin_h2fp_t *f, u_char ch)
{
    if (f->ord_len + 2 <= XNAP_FP_ORD_CAP) {
        if (f->ord_len) {
            f->ord[f->ord_len++] = ',';
        }
        f->ord[f->ord_len++] = ch;
    }
}


static void
ngx_http_xngin_h3_list_add(u_char *dst, ngx_uint_t *len, size_t cap,
    uint64_t id)
{
    u_char  tmp[24];
    size_t  tl;

    if (ngx_http_xngin_h3_is_grease(id)) {
        tl = ngx_snprintf(tmp, sizeof(tmp), "GREASE") - tmp;
    } else {
        tl = ngx_snprintf(tmp, sizeof(tmp), "%uL", id) - tmp;
    }

    if (*len + (*len ? 1 : 0) + tl > cap) {
        return;
    }
    if (*len) {
        dst[(*len)++] = ',';
    }
    ngx_memcpy(dst + *len, tmp, tl);
    *len += tl;
}


/* Akamai format: settings|window_update|priorities|pseudo_header_order */
static void
ngx_http_xngin_h2fp_done(ngx_connection_t *c, ngx_http_xngin_h2fp_t *f)
{
    u_char *p;
    size_t  len;

    if (f->done) {
        return;
    }
    f->done = 1;

    len = f->set_len + 1 + 12 + 1 + (f->pri_len ? f->pri_len : 1) + 1
          + f->ord_len;

    f->fp.data = ngx_pnalloc(c->pool, len);
    if (f->fp.data == NULL) {
        f->fp_skip = 1;
        return;
    }

    p = f->fp.data;
    p = ngx_cpymem(p, f->set, f->set_len);
    *p++ = '|';
    p = ngx_snprintf(p, 12, "%uD", f->winupd);
    *p++ = '|';
    if (f->pri_len) {
        p = ngx_cpymem(p, f->pri, f->pri_len);
    } else {
        *p++ = '0';
    }
    *p++ = '|';
    p = ngx_cpymem(p, f->ord, f->ord_len);

    f->fp.len = p - f->fp.data;

    /* nothing left to see — restore the conn's original recv fn */
    if (f->saved != NULL && c->recv == ngx_http_xngin_h2fp_recv) {
        c->recv = f->saved;
        f->saved = NULL;
    }
}


/* the header block cannot be assembled: no fingerprint, and marked,
   rather than one without its pseudo-header order.  The feed ends the
   tee on `done` */
static void
ngx_http_xngin_h2fp_lost(ngx_http_xngin_h2fp_t *f)
{
    f->fp_skip = 1;
    f->done = 1;
}


static void
ngx_http_xngin_h3_agg_done(ngx_http_xngin_h2fp_t *agg)
{
    u_char             *p, *q;
    u_char              qpack[96], huff[16];
    size_t              len, qlen, hlen;
    int64_t             base;
    uint64_t            mag;
    ngx_connection_t   *c;

    if (agg->done || agg->agg_conn == NULL) {
        return;
    }
    agg->done = 1;
    c = agg->agg_conn;

    if (!agg->qpack_seen || agg->qpack_trunc) {
        qpack[0] = 'u';
        qlen = 1;
    } else {
        /* the Base offset goes out as sign and magnitude: %L negates
           a negative value, which overflows at INT64_MIN (where
           ngx_http_xngin_qpack_delta_base saturates) */
        base = agg->qpack_delta_base;
        mag = base < 0 ? 0 - (uint64_t) base : (uint64_t) base;

        q = ngx_snprintf(qpack, sizeof(qpack),
                         "%uL:%s%uL:%uD:%uD:%uD:%uD:%uD:%uD",
                         agg->qpack_eric, base < 0 ? "-" : "", mag,
                         (uint32_t) agg->qpack_dyn,
                         agg->qpack_indexed, agg->qpack_name_ref,
                         agg->qpack_literal, agg->qpack_post_indexed,
                         agg->qpack_post_name_ref);
        qlen = q - qpack;
    }

    if (!agg->qpack_seen || agg->qpack_trunc || agg->qpack_huff_bad
        || agg->qpack_huffman + agg->qpack_raw == 0)
    {
        huff[0] = 'u';
        hlen = 1;
    } else if (agg->qpack_raw == 0) {
        ngx_memcpy(huff, "all", 3);
        hlen = 3;
    } else if (agg->qpack_huffman == 0) {
        ngx_memcpy(huff, "none", 4);
        hlen = 4;
    } else if (agg->qpack_not_shortest == 0) {
        ngx_memcpy(huff, "if_shorter", 10);
        hlen = 10;
    } else {
        ngx_memcpy(huff, "mixed", 5);
        hlen = 5;
    }

    len = agg->set_len + 1 + agg->ctrl_len + 1 + agg->uni_len + 1
          + qlen + 1 + agg->ord_len + 1 + hlen;
    agg->fp.data = ngx_pnalloc(c->pool, len);
    if (agg->fp.data == NULL) {
        return;
    }

    p = agg->fp.data;
    p = ngx_cpymem(p, agg->set, agg->set_len);
    *p++ = '|';
    p = ngx_cpymem(p, agg->ctrl, agg->ctrl_len);
    *p++ = '|';
    p = ngx_cpymem(p, agg->uni, agg->uni_len);
    *p++ = '|';
    p = ngx_cpymem(p, qpack, qlen);
    *p++ = '|';
    p = ngx_cpymem(p, agg->ord, agg->ord_len);
    *p++ = '|';
    p = ngx_cpymem(p, huff, hlen);
    agg->fp.len = p - agg->fp.data;
}


/* ---------- varint / prefix-int decoders ---------- */

/* HPACK/QPACK N-bit-prefix integer */
static ngx_int_t
ngx_http_xngin_pfx_int(u_char **pp, u_char *end, unsigned pfx,
    uint64_t *out)
{
    uint64_t  v, m;
    u_char   *p = *pp;
    unsigned  i;

    if (p >= end) {
        return NGX_ERROR;
    }

    v = *p & ((1 << pfx) - 1);
    p++;

    if (v < (uint64_t) ((1 << pfx) - 1)) {
        *pp = p;
        *out = v;
        return NGX_OK;
    }

    m = 0;
    for (i = 0; i < 10 && p < end; i++) {
        v += (uint64_t) (*p & 0x7f) << m;
        m += 7;
        if (!(*p++ & 0x80)) {
            *pp = p;
            *out = v;
            return NGX_OK;
        }
    }

    return NGX_ERROR;
}


/* skip one literal string (H flag + prefix len + bytes) */
static ngx_int_t
ngx_http_xngin_lit_skip(u_char **pp, u_char *end, unsigned pfx)
{
    uint64_t  n;
    u_char   *p = *pp;

    if (ngx_http_xngin_pfx_int(&p, end, pfx, &n) != NGX_OK) {
        return NGX_ERROR;
    }
    if ((uint64_t) (end - p) < n) {
        return NGX_ERROR;
    }

    *pp = p + n;
    return NGX_OK;
}


/* read one QPACK string literal and count the encoder's Huffman choice:
   H=1 is non-shortest when the coded form is longer than the decoded
   string, H=0 when Huffman coding it would have been shorter.  Ties are
   neutral.  The length-only decoder validates EOS/padding; a bad coded
   string makes the fingerprint component unknown but does not disturb
   the representation walk itself */
static ngx_int_t
ngx_http_xngin_qpack_lit(ngx_http_xngin_h2fp_t *agg, u_char **pp,
    u_char *end, unsigned pfx, ngx_http_xngin_qpack_str_t *str)
{
    uint64_t  n;
    size_t    raw, coded;
    u_char   *p = *pp;

    if (p >= end) {
        return NGX_ERROR;
    }

    str->huffman = (*p & (1u << pfx)) != 0;
    if (ngx_http_xngin_pfx_int(&p, end, pfx, &n) != NGX_OK) {
        return NGX_ERROR;
    }
    if ((uint64_t) (end - p) < n) {
        return NGX_ERROR;
    }

    str->data = p;
    str->len = n;

    if (str->huffman) {
        agg->qpack_huffman++;
        if (ngx_http_xngin_hpack_huffman_decode_len(p, (size_t) n, &raw)
            != NGX_OK)
        {
            agg->qpack_huff_bad = 1;
        } else if (n > (uint64_t) raw) {
            agg->qpack_not_shortest++;
        }
    } else {
        agg->qpack_raw++;
        coded = ngx_http_xngin_hpack_huffman_encode_len(p, (size_t) n);
        if ((uint64_t) coded < n) {
            agg->qpack_not_shortest++;
        }
    }

    *pp = p + n;
    return NGX_OK;
}


/* read a literal field name: plain names map to pseudo letters,
   huffman-coded names are skipped (letter 0).  consumes name bytes */
static ngx_int_t
ngx_http_xngin_lit_name(u_char **pp, u_char *end, unsigned pfx,
    u_char *letter)
{
    uint64_t  n;
    unsigned  huff;
    u_char   *p = *pp;

    *letter = 0;

    if (p >= end) {
        return NGX_ERROR;
    }

    huff = *p & 0x80;
    if (ngx_http_xngin_pfx_int(&p, end, pfx, &n) != NGX_OK) {
        return NGX_ERROR;
    }
    if ((uint64_t) (end - p) < n) {
        return NGX_ERROR;
    }

    if (!huff && n && n <= 10) {
        *letter = ngx_http_xngin_name_letter(p, n);
    }

    *pp = p + n;
    return NGX_OK;
}


/* ---------- h2 frame parser ---------- */

/* HPACK static-table indices for the four pseudo headers */
static u_char
ngx_http_xngin_h2_letter(uint64_t idx)
{
    switch (idx) {
        case 1:            return 'a';   /* :authority */
        case 2: case 3:    return 'm';   /* :method */
        case 4: case 5:    return 'p';   /* :path */
        case 6: case 7:    return 's';   /* :scheme */
    }
    return 0;
}


static u_char
ngx_http_xngin_name_letter(u_char *p, size_t n)
{
    static const u_char an[] = ":authority";
    static const u_char me[] = ":method";
    static const u_char pa[] = ":path";
    static const u_char sc[] = ":scheme";

    if (n == sizeof(an) - 1 && ngx_memcmp(p, an, n) == 0) { return 'a'; }
    if (n == sizeof(me) - 1 && ngx_memcmp(p, me, n) == 0) { return 'm'; }
    if (n == sizeof(pa) - 1 && ngx_memcmp(p, pa, n) == 0) { return 'p'; }
    if (n == sizeof(sc) - 1 && ngx_memcmp(p, sc, n) == 0) { return 's'; }
    return 0;
}


/* assemble one header block across HEADERS/CONTINUATION fragments so a
   field line split at a fragment boundary parses whole */
static ngx_int_t
ngx_http_xngin_hblk_add(ngx_connection_t *c, ngx_http_xngin_h2fp_t *f,
    u_char *p, size_t n)
{
    size_t   cap;
    u_char  *nb;

    if (f->hblk_len + n > XNAP_FP_HBLK_CAP) {
        return NGX_ERROR;
    }

    if (n == 0) {
        return NGX_OK;      /* empty fragment; hblk may still be NULL */
    }

    /* a hit per fragment, not per allocation: the buffer starts at 4k,
       so a CONTINUATION would rarely reach one */
    if (XNGIN_FAULT_HIT(H2FP_BLOCK, 0)) {
        return NGX_ERROR;
    }

    if (f->hblk_cap < f->hblk_len + n) {
        cap = f->hblk_cap ? f->hblk_cap : 4096;
        while (cap < f->hblk_len + n) {
            cap *= 2;
        }
        nb = ngx_pnalloc(c->pool, cap);
        if (nb == NULL) {
            return NGX_ERROR;
        }
        if (f->hblk_len) {
            ngx_memcpy(nb, f->hblk, f->hblk_len);
        }
        if (f->hblk) {
            ngx_pfree(c->pool, f->hblk);
        }
        f->hblk = nb;
        f->hblk_cap = cap;
    }

    ngx_memcpy(f->hblk + f->hblk_len, p, n);
    f->hblk_len += n;
    return NGX_OK;
}


/* HPACK-lite over one assembled header block: only pseudo-header order
   matters; everything else is skipped field-line by field-line.  The
   dynamic table (f->dyn, newest first) persists across fragments. */
static void
ngx_http_xngin_hpack(ngx_http_xngin_h2fp_t *f, u_char *p, u_char *end)
{
    uint64_t  idx, d;
    u_char    b, letter;

    while (p < end) {
        b = *p;

        if (b & 0x80) {                       /* indexed */
            if (ngx_http_xngin_pfx_int(&p, end, 7, &idx) != NGX_OK) {
                return;
            }
            if (idx > 61) {
                d = idx - 62;
                letter = (d < f->dyn_n) ? f->dyn[d] : 0;
            } else {
                letter = ngx_http_xngin_h2_letter(idx);
            }
            if (letter) {
                ngx_http_xngin_h2fp_ord(f, letter);
            }
            continue;
        }

        if ((b & 0xe0) == 0x20) {             /* dyn table size update */
            if (ngx_http_xngin_pfx_int(&p, end, 5, &idx) != NGX_OK) {
                return;
            }
            if (idx == 0) {
                f->dyn_n = 0;
            }
            continue;
        }

        /* 01xxxxxx incremental / 0000xxxx / 0001xxxx literal families */
        if (ngx_http_xngin_pfx_int(&p, end, (b & 0x40) ? 6 : 4, &idx)
            != NGX_OK)
        {
            return;
        }

        if (idx == 0) {
            if (ngx_http_xngin_lit_name(&p, end, 7, &letter) != NGX_OK) {
                return;
            }
        } else if (idx <= 61) {
            letter = ngx_http_xngin_h2_letter(idx);
        } else {
            d = idx - 62;
            letter = (d < f->dyn_n) ? f->dyn[d] : 0;
        }

        if (letter) {
            ngx_http_xngin_h2fp_ord(f, letter);
        }

        /* literal-with-incremental-indexing prepends the name to the
           dynamic table (HPACK idx 62 = newest) — the slot is occupied
           even for non-pseudo names */
        if (b & 0x40) {
            ngx_memmove(f->dyn + 1, f->dyn, sizeof(f->dyn) - 1);
            f->dyn[0] = letter;
            if (f->dyn_n < sizeof(f->dyn)) {
                f->dyn_n++;
            }
        }

        if (ngx_http_xngin_lit_skip(&p, end, 7) != NGX_OK) {  /* value */
            return;
        }
    }
}


static void
ngx_http_xngin_h2fp_frame(ngx_connection_t *c, ngx_http_xngin_h2fp_t *f,
    u_char *p, uint32_t n)
{
    uint64_t  sid = f->fsid & 0x7fffffff;

    if (f->seen_headers) {
        /* only CONTINUATION payloads still matter */
        if (f->ftype == 0x9 && f->cont_needed) {
            if (ngx_http_xngin_hblk_add(c, f, p, n) != NGX_OK) {
                ngx_http_xngin_h2fp_lost(f);
            } else if (f->fflags & 0x4) {
                ngx_http_xngin_hpack(f, f->hblk, f->hblk + f->hblk_len);
                f->hblk_len = 0;
                ngx_http_xngin_h2fp_done(c, f);
            }
        }
        return;
    }

    switch (f->ftype) {

    case 0x4:                                    /* SETTINGS */
        if (sid || f->seen_settings || (f->fflags & 0x1)) {
            break;
        }
        f->seen_settings = 1;
        {
            uint32_t  cnt = 0;
            u_char   *e = p + n;

            while (p + 6 <= e && cnt++ < XNAP_FP_MAX_SETTINGS) {
                uint16_t  id = ((uint16_t) p[0] << 8) | p[1];
                uint32_t  v  = ((uint32_t) p[2] << 24) | (p[3] << 16)
                               | (p[4] << 8) | p[5];
                u_char    tmp[16];
                size_t    tl;

                /* 0x?a?a settings are GREASE (draft-bishop-httpbis-
                   grease §4.2 — what Chromium sends): a bare token, not
                   the per-connection id:value */
                if (ngx_http_xngin_h2_is_grease(id)) {
                    tl = ngx_snprintf(tmp, sizeof(tmp), "GREASE") - tmp;
                } else {
                    tl = ngx_snprintf(tmp, sizeof(tmp), "%uD:%uD",
                                      (uint32_t) id, v) - tmp;
                }
                if (f->set_len + 1 + tl <= XNAP_FP_SET_CAP) {
                    if (f->set_len) {
                        f->set[f->set_len++] = ';';
                    }
                    ngx_memcpy(f->set + f->set_len, tmp, tl);
                    f->set_len += tl;
                }
                p += 6;
            }
        }
        break;

    case 0x8:                                    /* WINDOW_UPDATE */
        if (sid == 0 && !f->winupd_seen && n >= 4) {
            f->winupd = (((uint32_t) p[0] & 0x7f) << 24) | (p[1] << 16)
                        | ((uint32_t) p[2] << 8) | p[3];
            f->winupd_seen = 1;
        }
        break;

    case 0x2:                                    /* PRIORITY */
        if (n >= 5) {
            u_char    tmp[32];
            size_t    tl;
            uint32_t  dep;

            dep = ((uint32_t) p[0] << 24) | (p[1] << 16)
                  | ((uint32_t) p[2] << 8) | p[3];
            tl = ngx_snprintf(tmp, sizeof(tmp), "%uD:%d:%uD:%d",
                              (uint32_t) sid, (dep & 0x80000000) ? 1 : 0,
                              dep & 0x7fffffff, p[4] + 1) - tmp;
            if (f->pri_len + (f->pri_len ? 1 : 0) + tl
                <= XNAP_FP_PRI_CAP)
            {
                if (f->pri_len) {
                    f->pri[f->pri_len++] = ',';
                }
                ngx_memcpy(f->pri + f->pri_len, tmp, tl);
                f->pri_len += tl;
            }
        }
        break;

    case 0x1:                                    /* HEADERS */
        {
            uint64_t pad = 0;

            f->seen_headers = 1;
            f->cont_needed = !(f->fflags & 0x4);
            f->hblk_len = 0;                     /* fresh header block */

            if (f->fflags & 0x8) {               /* PADDED */
                if (n < 1) {
                    break;
                }
                pad = *p++;
                n--;
            }
            if (f->fflags & 0x20) {              /* PRIORITY section */
                if (n < 5) {
                    break;
                }
                p += 5;
                n -= 5;
            }
            if (pad < n) {
                if (f->fflags & 0x4) {
                    ngx_http_xngin_hpack(f, p, p + n - pad);
                    ngx_http_xngin_h2fp_done(c, f);
                } else if (ngx_http_xngin_hblk_add(c, f, p, n - pad)
                           != NGX_OK)
                {
                    ngx_http_xngin_h2fp_lost(f);
                }
            } else if (f->fflags & 0x4) {
                ngx_http_xngin_h2fp_done(c, f);
            }
        }
        break;
    }
}


static void
ngx_http_xngin_h2fp_feed(ngx_connection_t *c, ngx_http_xngin_h2fp_t *f)
{
    static const u_char preface[] =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";          /* 24 bytes */

    if (f->proto == XNFP_H3S) {
        ngx_http_xngin_h3_stream(c, f);
        return;
    }

    /* a zero-length payload is complete as soon as its frame header
       is: run XFPS_PAY even when the read ended right at that header */
    while ((f->pos < f->len || (f->state == XFPS_PAY && f->need == 0))
           && f->state != XFPS_DONE && f->state != XFPS_BAD)
    {
        if (f->state == XFPS_PREFACE) {
            while (f->pos < f->len && f->pos < sizeof(preface) - 1) {
                if (f->buf[f->pos] != preface[f->pos]) {
                    f->state = XFPS_BAD;
                    return;
                }
                f->pos++;
            }
            if (f->pos == sizeof(preface) - 1) {
                f->state = XFPS_HDR;
            }
            continue;
        }

        if (f->state == XFPS_HDR) {
            u_char *h;

            if (f->len - f->pos < 9) {
                return;
            }
            h = f->buf + f->pos;
            f->need   = ((uint64_t) h[0] << 16) | (h[1] << 8) | h[2];
            f->ftype  = h[3];
            f->fflags = h[4];
            f->fsid   = ((uint64_t) (h[5] & 0x7f) << 24)
                        | ((uint64_t) h[6] << 16)
                        | ((uint64_t) h[7] << 8) | h[8];
            f->pos   += 9;

            if (f->need > f->cap - f->pos) {
                /* a single frame bigger than the remaining window →
                   no fp: same fp-skipped mark as byte overflow */
                if (f->agg) {
                    f->agg->fp_skip = 1;
                } else {
                    f->fp_skip = 1;
                }
                f->state = XFPS_BAD;   /* frame won't fit the window */
                return;
            }
            f->state = XFPS_PAY;
            continue;
        }

        /* XFPS_PAY */
        if (f->len - f->pos < f->need) {
            return;
        }
        ngx_http_xngin_h2fp_frame(c, f, f->buf + f->pos,
                                (uint32_t) f->need);
        f->pos += f->need;
        f->state = (f->done ? XFPS_DONE : XFPS_HDR);
    }
}


/* ---------- h3 stream parser (quic varint frames) ---------- */

/* RFC 9204 static-table pseudo-header entries */
static u_char
ngx_http_xngin_qpack_letter(uint64_t idx)
{
    if (idx == 0)               { return 'a'; }   /* :authority */
    if (idx == 1)               { return 'p'; }   /* :path / */
    if (idx >= 15 && idx <= 21) { return 'm'; }   /* :method */
    if (idx == 22 || idx == 23) { return 's'; }   /* :scheme */
    return 0;
}


/* QPACK-lite over one field section: pseudo-header order plus the
   representation mix.  Dynamic/post-base refs can't be pseudo entries on
   a first request (the dyn table starts empty), so they are skipped for
   ordering but still counted */
/* the field-section prefix as sent: decoding the Required Insert Count
   (RFC 9204 §4.5.1.1) needs the decoder's table state, so the fp keeps
   the encoded count and the signed Base offset — Base = decoded RIC +
   delta_base (S=0: +DeltaBase, S=1: -(DeltaBase + 1), §4.5.1.2) */
static int64_t
ngx_http_xngin_qpack_delta_base(uint64_t delta, unsigned sign)
{
    if (!sign) {
        return delta > (uint64_t) INT64_MAX ? INT64_MAX : (int64_t) delta;
    }

    if (delta >= (uint64_t) INT64_MAX) {
        return INT64_MIN;
    }

    return -(int64_t) delta - 1;
}


static void
ngx_http_xngin_qpack(ngx_http_xngin_h2fp_t *agg, u_char *p, u_char *end,
    ngx_uint_t trunc)
{
    uint64_t  ric, delta;
    u_char    b, letter;
    unsigned  sign;

    agg->qpack_trunc = trunc ? 1 : 0;

    /* field-section prefix: RequiredInsertCount(8), then the Base sign
       bit packed above the Base delta's 7-bit prefix */
    if (ngx_http_xngin_pfx_int(&p, end, 8, &ric) != NGX_OK) {
        return;
    }
    if (p >= end) {
        return;
    }
    sign = *p & 0x80;
    if (ngx_http_xngin_pfx_int(&p, end, 7, &delta) != NGX_OK) {
        return;
    }

    agg->qpack_seen = 1;
    agg->qpack_eric = ric;
    agg->qpack_delta_base = ngx_http_xngin_qpack_delta_base(delta, sign);
    if (ric) {
        agg->qpack_dyn = 1;
    }

    while (p < end) {
        uint64_t                    v;
        ngx_http_xngin_qpack_str_t  str;

        b = *p;

        if (b & 0x80) {                       /* indexed field line */
            if (ngx_http_xngin_pfx_int(&p, end, 6, &v) != NGX_OK) {
                return;
            }
            agg->qpack_indexed++;
            if (b & 0x40) {                   /* static */
                letter = ngx_http_xngin_qpack_letter(v);
                if (letter) {
                    ngx_http_xngin_h2fp_ord(agg, letter);
                }
            } else {
                agg->qpack_dyn = 1;
            }
            continue;
        }

        if (b & 0x40) {                       /* literal, name ref */
            if (ngx_http_xngin_pfx_int(&p, end, 4, &v) != NGX_OK) {
                return;
            }
            agg->qpack_name_ref++;
            if (b & 0x10) {                   /* static */
                letter = ngx_http_xngin_qpack_letter(v);
                if (letter) {
                    ngx_http_xngin_h2fp_ord(agg, letter);
                }
            } else {
                agg->qpack_dyn = 1;
            }
            if (ngx_http_xngin_qpack_lit(agg, &p, end, 7, &str)
                != NGX_OK)
            {
                return;
            }
            continue;
        }

        if ((b & 0xe0) == 0x20) {             /* literal, literal name */
            agg->qpack_literal++;
            if (ngx_http_xngin_qpack_lit(agg, &p, end, 3, &str)
                != NGX_OK)
            {
                return;
            }
            letter = 0;
            if (!str.huffman && str.len && str.len <= 10) {
                letter = ngx_http_xngin_name_letter(str.data,
                                                    (size_t) str.len);
            }
            if (letter) {
                ngx_http_xngin_h2fp_ord(agg, letter);
            }
            if (ngx_http_xngin_qpack_lit(agg, &p, end, 7, &str)
                != NGX_OK)
            {
                return;
            }
            continue;
        }

        if ((b & 0xf0) == 0x10) {             /* indexed post-base */
            if (ngx_http_xngin_pfx_int(&p, end, 4, &v) != NGX_OK) {
                return;
            }
            agg->qpack_post_indexed++;
            agg->qpack_dyn = 1;
            continue;
        }

        /* 0000Nxxx literal with post-base name ref */
        if (ngx_http_xngin_pfx_int(&p, end, 3, &v) != NGX_OK) {
            return;
        }
        agg->qpack_post_name_ref++;
        agg->qpack_dyn = 1;
        if (ngx_http_xngin_qpack_lit(agg, &p, end, 7, &str) != NGX_OK) {
            return;
        }
    }
}

static void
ngx_http_xngin_h3_stream(ngx_connection_t *c, ngx_http_xngin_h2fp_t *f)
{
    ngx_http_xngin_h2fp_t  *agg = f->agg;

    /* a zero-length payload is complete as soon as its frame header
       is: run XFPS_PAY even when the read ended right at that header */
    while ((f->pos < f->len || (f->state == XFPS_PAY && f->need == 0))
           && f->state != XFPS_DONE && f->state != XFPS_BAD)
    {
        if (f->state == XFPS_H3_TYPE) {
            u_char   *p;
            uint64_t  t;

#if (XNGIN_QUIC)
            {
                ngx_quic_stream_t *qs = c->quic;

                if (qs && !(qs->id & NGX_QUIC_STREAM_UNIDIRECTIONAL)) {
                    /* request stream: no type varint, straight to frames */
                    f->state = XFPS_HDR;
                    continue;
                }
            }
#endif
            p = f->buf + f->pos;
            t = ngx_http_xngin_qvarint(&p, f->buf + f->len);
            if (t == (uint64_t) -1) {
                return;
            }
            f->pos = p - f->buf;
            f->h3_is_control = (t == 0x00);
            if (agg) {
                ngx_http_xngin_h3_list_add(agg->uni, &agg->uni_len,
                                           XNAP_FP_H3_UNI_CAP, t);
            }

            /* encoder(0x02)/decoder(0x03)/push streams carry no fp data */
            if (!f->h3_is_control) {
                f->state = XFPS_DONE;
                return;
            }
            f->state = XFPS_HDR;
            continue;
        }

        if (f->state == XFPS_HDR) {
            u_char   *p;
            uint64_t  t, n;

            p = f->buf + f->pos;
            t = ngx_http_xngin_qvarint(&p, f->buf + f->len);
            if (t == (uint64_t) -1) {
                return;
            }
            n = ngx_http_xngin_qvarint(&p, f->buf + f->len);
            if (n == (uint64_t) -1) {
                return;
            }
            f->ftype = t;
            f->need  = n;
            f->pos   = p - f->buf;

            if (f->need > f->cap - f->pos) {
                if (f->h3_is_control || f->ftype != 0x01) {
                    /* control SETTINGS / non-HEADERS over the stream
                       window → no fp; mark the session agg so the
                       agent gets an fp-skipped, not silence */
                    if (agg) {
                        agg->fp_skip = 1;
                    }
                    f->state = XFPS_BAD;
                    return;
                }
                /* oversized first HEADERS: pseudo-headers lead the
                   field section, so the buffered prefix suffices */
                f->trunc = 1;
            }
            f->state = XFPS_PAY;
            continue;
        }

        /* XFPS_PAY */
        if (f->len - f->pos < f->need) {
            if (!f->trunc || f->len < f->cap) {
                return;
            }
            f->need = f->len - f->pos;
        }

        if (agg == NULL) {
            f->state = XFPS_BAD;
            return;
        }

        if (f->h3_is_control) {
            if (f->ftype == 0x04 && !agg->seen_settings) {   /* SETTINGS */
                u_char   *p, *e;
                unsigned  cnt = 0;

                agg->seen_settings = 1;
                p = f->buf + f->pos;
                e = p + f->need;
                while (p < e && cnt++ < XNAP_FP_MAX_SETTINGS) {
                    uint64_t  id, v;
                    u_char    tmp[24];
                    size_t    tl;

                    id = ngx_http_xngin_qvarint(&p, e);
                    if (id == (uint64_t) -1) {
                        break;
                    }
                    v = ngx_http_xngin_qvarint(&p, e);
                    if (v == (uint64_t) -1) {
                        break;
                    }
                    /* GREASE settings normalize to a bare token —
                       raw ids differ per connection (BrowserLeaks
                       reference format) */
                    if (ngx_http_xngin_h3_is_grease(id)) {
                        tl = ngx_snprintf(tmp, sizeof(tmp), "GREASE") - tmp;
                    } else {
                        tl = ngx_snprintf(tmp, sizeof(tmp), "%uL:%uL",
                                          id, v) - tmp;
                    }
                    if (agg->set_len + 1 + tl <= XNAP_FP_SET_CAP) {
                        if (agg->set_len) {
                            agg->set[agg->set_len++] = ';';
                        }
                        ngx_memcpy(agg->set + agg->set_len, tmp, tl);
                        agg->set_len += tl;
                    }
                }
            }
            if (agg->seen_settings && f->ftype != 0x04) {
                ngx_http_xngin_h3_list_add(agg->ctrl, &agg->ctrl_len,
                                           XNAP_FP_H3_CTRL_CAP, f->ftype);
            }
        } else if (f->ftype == 0x01) {                       /* HEADERS */
            if (!agg->seen_headers) {
                agg->seen_headers = 1;
                ngx_http_xngin_qpack(agg, f->buf + f->pos,
                                     f->buf + f->pos + f->need, f->trunc);
            }
        }

        if (agg->seen_settings && agg->seen_headers) {
            ngx_http_xngin_h3_agg_done(agg);
        }

        f->pos += f->need;

        /* request streams only contribute their first HEADERS; control
           streams stay open until the aggregate completes at a HEADERS
           frame so post-SETTINGS control frames are captured */
        if ((!f->h3_is_control && f->ftype == 0x01)
            || (f->h3_is_control && agg->done))
        {
            f->state = XFPS_DONE;
            return;
        }
        f->state = XFPS_HDR;
    }
}


#if (XNGIN_QUIC || XNGIN_FUZZ)

/* tee QUIC stream conn `c` of session conn `pc`: the stream's
   fingerprint state starts at `state` and aggregates on the session
   conn's ctx.  NGX_DECLINED when the stream can add nothing: the
   aggregate completed, or a request stream (`bidi`) after the first
   HEADERS.  Uni streams stay tee'd until the aggregate completes:
   stream-type ordering and post-SETTINGS control frames arrive exactly
   there */
static ngx_int_t
ngx_http_xngin_h3_tee(ngx_connection_t *c, ngx_connection_t *pc,
    ngx_uint_t bidi, ngx_uint_t state)
{
    ngx_http_xngin_h2fp_t  *f, *agg;

    agg = ngx_http_xngin_h2fp_find(pc);
    if (agg != NULL && (agg->done || (bidi && agg->seen_headers))) {
        return NGX_DECLINED;
    }

    f = ngx_http_xngin_h2fp_new(c, XNFP_H3S);
    agg = ngx_http_xngin_h2fp_new(pc, XNFP_H3A);
    if (f == NULL || agg == NULL) {
        return NGX_ERROR;
    }

    agg->agg_conn = pc;
    f->agg = agg;
    f->state = state;

    if (ngx_http_xngin_h2fp_buf(c, f, XNAP_FP_H3_CAP) != NGX_OK) {
        return NGX_ERROR;
    }

    if (c->recv != ngx_http_xngin_h2fp_recv) {
        f->saved = c->recv;
        c->recv = ngx_http_xngin_h2fp_recv;
    }

    return NGX_OK;
}

#endif


#if (XNGIN_FUZZ)

/* ---------- test/fuzz/module/fuzz_h2fp.c entry points ---------- */

/* HPACK-lite over one header block: the pseudo-header order */
void
ngx_http_xngin_fuzz_hpack(ngx_connection_t *c, u_char *p, size_t len,
    ngx_str_t *ord)
{
    ngx_http_xngin_h2fp_t  *f;

    ngx_str_null(ord);

    f = ngx_pcalloc(c->pool, sizeof(ngx_http_xngin_h2fp_t));
    if (f == NULL) {
        return;
    }

    ngx_http_xngin_hpack(f, p, p + len);

    ord->data = f->ord;
    ord->len = f->ord_len;
}


/* QPACK-lite over one field section, rendered as an h3 fingerprint of
   a session with no SETTINGS: "|||<qpack>|<order>|<huff>" */
ngx_str_t *
ngx_http_xngin_fuzz_qpack(ngx_connection_t *c, u_char *p, size_t len,
    ngx_uint_t trunc)
{
    ngx_http_xngin_h2fp_t  *agg;

    agg = ngx_pcalloc(c->pool, sizeof(ngx_http_xngin_h2fp_t));
    if (agg == NULL) {
        return NULL;
    }

    agg->agg_conn = c;

    ngx_http_xngin_qpack(agg, p, p + len, trunc);
    ngx_http_xngin_h3_agg_done(agg);

    return &agg->fp;
}


/* the QUIC branch of ngx_http_xngin_ls_handler for stream conn `c` of
   session conn `pc`, without a quic stream object: h3_stream cannot
   tell a request stream from its id, so `bidi` starts at its frames,
   a unidirectional one at its type */
ngx_int_t
ngx_http_xngin_fuzz_h3_attach(ngx_connection_t *c,
    ngx_connection_t *pc, ngx_uint_t bidi)
{
    return ngx_http_xngin_h3_tee(c, pc, bidi,
                                 bidi ? XFPS_HDR : XFPS_H3_TYPE);
}

#endif /* XNGIN_FUZZ */


/* ---------- ls->handler swap ---------- */

static ngx_http_addr_conf_t *
ngx_http_xngin_conn_addr_conf(ngx_connection_t *c)
{
    ngx_uint_t               i;
    ngx_http_port_t         *port;
    ngx_http_in_addr_t      *addr;
    struct sockaddr_in      *sin;
#if (NGX_HAVE_INET6)
    ngx_http_in6_addr_t     *addr6;
    struct sockaddr_in6     *sin6;
#endif

    port = c->listening->servers;
    if (port == NULL || port->naddrs == 0) {
        return NULL;
    }

    if (port->naddrs > 1
        && ngx_connection_local_sockaddr(c, NULL, 0) != NGX_OK)
    {
        return NULL;
    }

    switch (c->local_sockaddr->sa_family) {

#if (NGX_HAVE_INET6)
    case AF_INET6:
        addr6 = port->addrs;
        if (port->naddrs == 1) {
            return &addr6[0].conf;
        }

        sin6 = (struct sockaddr_in6 *) c->local_sockaddr;
        for (i = 0; i < port->naddrs - 1; i++) {
            if (ngx_memcmp(&addr6[i].addr6, &sin6->sin6_addr, 16) == 0) {
                break;
            }
        }
        return &addr6[i].conf;
#endif

    default:
        addr = port->addrs;
        if (port->naddrs == 1) {
            return &addr[0].conf;
        }

        sin = (struct sockaddr_in *) c->local_sockaddr;
        for (i = 0; i < port->naddrs - 1; i++) {
            if (addr[i].addr == sin->sin_addr.s_addr) {
                break;
            }
        }
        return &addr[i].conf;
    }
}


static void
ngx_http_xngin_ls_handler(ngx_connection_t *c)
{
    ngx_uint_t                 i;
    ngx_http_xngin_ls_wrap_t  *w = NULL, *elts;
    void                     (*handler)(ngx_connection_t *c) = NULL;

    if (ngx_http_xngin_ls_wraps) {
        elts = ngx_http_xngin_ls_wraps->elts;
        for (i = 0; i < ngx_http_xngin_ls_wraps->nelts; i++) {
            if (elts[i].ls == c->listening) {
                w = &elts[i];
                handler = w->handler;
                break;
            }
        }
    }

#if (XNGIN_QUIC)
    if (c->listening->quic) {
        if (c->quic && (w == NULL || w->tee)) {
            /* stream conn: tee the quic stream recv; the fingerprint
               aggregates on the session conn's pool ctx.  h3_stream
               sends a request stream from XFPS_H3_TYPE straight to its
               frames */
            ngx_uint_t          bidi;
            ngx_quic_stream_t  *qs = c->quic;

            if (qs->parent) {
                bidi = !(qs->id & NGX_QUIC_STREAM_UNIDIRECTIONAL);
                (void) ngx_http_xngin_h3_tee(c, qs->parent, bidi,
                                             XFPS_H3_TYPE);
            }
        }
        /* c->quic == NULL: the session conn itself — datagram-level
           recv, nothing to fingerprint */
    } else
#endif
    {
        if (w == NULL || w->tee) {
            ngx_uint_t             proxy;
            ngx_http_addr_conf_t  *addr_conf;

            addr_conf = ngx_http_xngin_conn_addr_conf(c);
            proxy = addr_conf && addr_conf->proxy_protocol;
            ngx_http_xngin_h2fp_attach(c, proxy);
        }

#if (NGX_LINUX)
        if (w && w->syn) {
            ngx_http_xngin_syn_read(c);
        }
#endif
    }

    if (handler) {
        handler(c);
    }
}


#if (NGX_LINUX)

/* the exclusions FoxIO's ngx_tcp_save_syn_eligible enumerates */
static ngx_uint_t
ngx_http_xngin_syn_eligible(ngx_listening_t *ls)
{
    if (ls->type != SOCK_STREAM) {
        return 0;
    }

    /* MPTCP ("listen ... multipath") rejects TCP_SAVE_SYN */
#if (defined angie_version || defined freenginx)
    if (ls->multipath) {
        return 0;
    }
#elif (XNGIN_NGX_API >= 1029007)
    if (ls->protocol != 0) {
        return 0;
    }
#endif

#if (XNGIN_QUIC)
    if (ls->quic) {
        return 0;
    }
#endif

    if (ls->sockaddr != NULL && ls->sockaddr->sa_family == AF_UNIX) {
        return 0;
    }

    return 1;
}


/* the kernel hands back the client's raw SYN (IP header included) —
   parse it onto the conn ctx; nothing is emitted when the SYN was
   eaten by SYN cookies or never reached us (L4 proxy in front) */
static void
ngx_http_xngin_syn_read(ngx_connection_t *c)
{
    u_char                   pkt[512];
    socklen_t                n;
    ngx_int_t                ttl;
    ngx_pool_cleanup_t      *cln;
    ngx_http_xngin_h2fp_t   *f;
    ngx_http_xngin_syn_t    *syn;

    if (c->fd == (ngx_socket_t) -1 || c->pool == NULL) {
        return;
    }

    n = sizeof(pkt);
    if (getsockopt(c->fd, IPPROTO_TCP, TCP_SAVED_SYN, pkt, &n) == -1
        || n == 0)
    {
        return;
    }

    /* IP header TTL (v4) / hop limit (v6): JA4L's TTL comes only from
       the saved SYN */
    ttl = -1;
    if (n > 0) {
        switch (pkt[0] >> 4) {
        case 4: if (n > 8) { ttl = pkt[8]; } break;
        case 6: if (n > 7) { ttl = pkt[7]; } break;
        }
    }

    /* the tee already parked a full ctx here when it ran — use it;
       JA4T-only conns get the slim node instead */
    f = ngx_http_xngin_h2fp_find(c);
    if (f == NULL) {
        syn = ngx_http_xngin_syn_find(c);
        if (syn == NULL) {
            cln = ngx_pool_cleanup_add(c->pool,
                                       sizeof(ngx_http_xngin_syn_t));
            if (cln == NULL) {
                return;
            }
            syn = cln->data;
            syn->ja4t.data = NULL;
            syn->ja4t.len = 0;
            cln->handler = ngx_http_xngin_syn_cleanup;
        }

        syn->syn_ttl = ttl;
        (void) ngx_http_xngin_ja4t_parse(pkt, n, c->pool, &syn->ja4t);
        return;
    }

    f->syn_ttl = ttl;
    (void) ngx_http_xngin_ja4t_parse(pkt, n, c->pool, &f->ja4t);
}

#endif /* NGX_LINUX */


/* OR one server's inspect flags into *flags */
static void
ngx_http_xngin_srv_wants(ngx_http_core_srv_conf_t *cscf, unsigned *flags)
{
    ngx_http_xngin_srv_conf_t  *xscf;

    xscf = cscf->ctx->srv_conf[ngx_http_xngin_module.ctx_index];
    if (xscf != NULL) {
        if (xscf->h2_inspect) {
            *flags |= 1;
        }
        if (xscf->tcp_inspect) {
            *flags |= 2;
        }
    }
}


/* walk a server-name hash's packed buckets.  `wc` marks a wildcard
   hash (ngx_hash_wildcard_init): its values carry a tag in the two
   low bits — 0/1 a server conf, 2/3 a nested ngx_hash_wildcard_t
   (ngx_hash_find_wc_head/_tail) whose own `value`, when set, is an
   untagged server conf.  Exact-name hashes hold plain server confs */
static void
ngx_http_xngin_each_hash(ngx_hash_t *hash, ngx_uint_t wc, unsigned *flags)
{
    void                 *value;
    ngx_uint_t            i;
    ngx_hash_elt_t       *e;
    ngx_hash_wildcard_t  *nested;

    if (hash == NULL || hash->buckets == NULL) {
        return;
    }

    for (i = 0; i < hash->size; i++) {
        e = hash->buckets[i];
        if (e == NULL) {
            continue;
        }

        while (e->value) {
            value = e->value;

            if (wc && ((uintptr_t) value & 2)) {
                nested = (ngx_hash_wildcard_t *)
                             ((uintptr_t) value & (uintptr_t) ~3);
                if (nested->value) {
                    ngx_http_xngin_srv_wants(nested->value, flags);
                }
                ngx_http_xngin_each_hash(&nested->hash, 1, flags);

            } else {
                if (wc) {
                    value = (void *) ((uintptr_t) value & (uintptr_t) ~3);
                }
                ngx_http_xngin_srv_wants(value, flags);
            }

            e = (ngx_hash_elt_t *)
                ((u_char *) e
                 + ngx_align(sizeof(void *) + sizeof(u_short) + e->len,
                             sizeof(void *)));
        }
    }
}


/* bitmask of the inspect flags (bit0 h2_inspect, bit1 tcp_inspect)
   wanted by ANY server bound to the addr — the runtime conf only
   exposes default_server, so name/regex vhosts must be walked via
   virtual_names or their flags are silently ignored */
static ngx_uint_t
ngx_http_xngin_addr_wants(ngx_http_addr_conf_t *conf)
{
    unsigned                    flags = 0;
    ngx_http_virtual_names_t   *vn;
#if (NGX_PCRE)
    ngx_uint_t                  i;
#endif

    ngx_http_xngin_srv_wants(conf->default_server, &flags);

    vn = conf->virtual_names;
    if (vn == NULL || flags == 3) {
        return flags;
    }

    ngx_http_xngin_each_hash(&vn->names.hash, 0, &flags);
    if (vn->names.wc_head) {
        ngx_http_xngin_each_hash(&vn->names.wc_head->hash, 1, &flags);
    }
    if (vn->names.wc_tail) {
        ngx_http_xngin_each_hash(&vn->names.wc_tail->hash, 1, &flags);
    }

#if (NGX_PCRE)
    for (i = 0; i < vn->nregex; i++) {
        ngx_http_xngin_srv_wants(vn->regex[i].server, &flags);
    }
#endif

    return flags;
}


/* init_module hook: listeners exist (ngx_http_optimize_servers runs
   after http postconfig), ls->handler and ls->servers are populated */
ngx_int_t
ngx_http_xngin_h2fp_init(ngx_cycle_t *cycle)
{
    ngx_listening_t               *ls;
    ngx_http_port_t               *hport;
    ngx_http_in_addr_t            *addr;
#if (NGX_HAVE_INET6)
    ngx_http_in6_addr_t           *addr6;
#endif
    ngx_http_xngin_ls_wrap_t      *w;
    ngx_uint_t                     i, a, want, clr, wsyn;

    ngx_http_xngin_ls_wraps = NULL;

    ls = cycle->listening.elts;

    for (i = 0; i < cycle->listening.nelts; i++) {
        /* http listeners only — a stream{} ls->servers is a different
           port struct type */
        if (ls[i].handler != ngx_http_init_connection) {
            continue;
        }

        hport = ls[i].servers;
        if (hport == NULL || hport->naddrs == 0) {
            continue;
        }

        want = 0;
        clr = 0;
        wsyn = 0;

#if (NGX_HAVE_INET6)
        if (ls[i].sockaddr->sa_family == AF_INET6) {
            addr6 = hport->addrs;
            for (a = 0; a < hport->naddrs; a++) {
                unsigned f = ngx_http_xngin_addr_wants(&addr6[a].conf);
                if (f & 1) {
                    want = 1;
                }
                if (f & 2) {
                    wsyn = 1;
                }
#if (NGX_HTTP_SSL)
                if (!addr6[a].conf.ssl) {
                    clr = 1;
                }
#else
                clr = 1;
#endif
            }
        } else
#endif
        {
            addr = hport->addrs;
            for (a = 0; a < hport->naddrs; a++) {
                unsigned f = ngx_http_xngin_addr_wants(&addr[a].conf);
                if (f & 1) {
                    want = 1;
                }
                if (f & 2) {
                    wsyn = 1;
                }
#if (NGX_HTTP_SSL)
                if (!addr[a].conf.ssl) {
                    clr = 1;
                }
#else
                clr = 1;
#endif
            }
        }

        /* TLS addrs are covered by the ssl->handler swap instead —
           wrapping ngx_recv at init would only see ciphertext; on QUIC
           listeners the stream conns dispatch through ls->handler */
#if (XNGIN_QUIC)
        want = want && (ls[i].quic || clr);
#else
        want = want && clr;
#endif

#if (NGX_LINUX)
        /* `nginx -t` runs init_module without opening the listen
           sockets — ls[i].fd is -1 and the setsockopt would emit a
           bogus WARN */
        if (wsyn && !ngx_test_config
            && ngx_http_xngin_syn_eligible(&ls[i]))
        {
            int one = 1;

            if (setsockopt(ls[i].fd, IPPROTO_TCP, TCP_SAVE_SYN,
                           &one, sizeof(one))
                == -1)
            {
                ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                              "xngin: setsockopt(TCP_SAVE_SYN) %V "
                              "failed, ignored", &ls[i].addr_text);
                wsyn = 0;
            }
        } else {
            int zero = 0;

            /* TCP_SAVE_SYN survives reload on the inherited listen
               fd — clear it when tcp_inspect went away (harmless
               when it was never set) */
            if (!ngx_test_config
                && ngx_http_xngin_syn_eligible(&ls[i]))
            {
                (void) setsockopt(ls[i].fd, IPPROTO_TCP, TCP_SAVE_SYN,
                                  &zero, sizeof(zero));
            }
            wsyn = 0;
        }
#else
        wsyn = 0;
#endif

        if (!want && !wsyn) {
            continue;
        }

        if (ngx_http_xngin_ls_wraps == NULL) {
            ngx_http_xngin_ls_wraps =
                ngx_array_create(cycle->pool, 4,
                                 sizeof(ngx_http_xngin_ls_wrap_t));
            if (ngx_http_xngin_ls_wraps == NULL) {
                return NGX_ERROR;
            }
        }

        w = ngx_array_push(ngx_http_xngin_ls_wraps);
        if (w == NULL) {
            return NGX_ERROR;
        }

        w->ls = &ls[i];
        w->handler = ls[i].handler;
        w->tee = want;
        w->syn = wsyn;
        ls[i].handler = ngx_http_xngin_ls_handler;
    }

    return NGX_OK;
}


/* ---------- accessors ---------- */

ngx_str_t *
ngx_http_xngin_h2fp_get(ngx_connection_t *c)
{
    ngx_http_xngin_h2fp_t *f;

    f = ngx_http_xngin_h2fp_find(c);
    if (f == NULL || f->fp.len == 0) {
        return NULL;
    }
    return &f->fp;
}


ngx_str_t *
ngx_http_xngin_ja4t_get(ngx_connection_t *c)
{
    ngx_http_xngin_h2fp_t  *f;
    ngx_http_xngin_syn_t   *syn;

    f = ngx_http_xngin_h2fp_find(c);
    if (f) {
        return f->ja4t.len ? &f->ja4t : NULL;
    }

    syn = ngx_http_xngin_syn_find(c);
    if (syn == NULL || syn->ja4t.len == 0) {
        return NULL;
    }
    return &syn->ja4t;
}


ngx_int_t
ngx_http_xngin_syn_ttl(ngx_connection_t *c)
{
    ngx_http_xngin_h2fp_t  *f;
    ngx_http_xngin_syn_t   *syn;

    f = ngx_http_xngin_h2fp_find(c);
    if (f) {
        return f->syn_ttl;
    }

    syn = ngx_http_xngin_syn_find(c);
    return syn ? syn->syn_ttl : -1;
}


ngx_str_t *
ngx_http_xngin_h3fp_get(ngx_connection_t *c)
{
#if (XNGIN_QUIC)
    ngx_connection_t       *pc;
    ngx_http_xngin_h2fp_t  *agg;

    if (c->quic == NULL) {
        return NULL;
    }

    pc = ((ngx_quic_stream_t *) c->quic)->parent;
    if (pc == NULL) {
        return NULL;
    }

    agg = ngx_http_xngin_h2fp_find(pc);
    if (agg == NULL || agg->fp.len == 0) {
        return NULL;
    }
    return &agg->fp;
#else
    return NULL;
#endif
}


/* fp was asked for (xngin_h2_inspect on the ctx owner) but the capture
   window overflowed before it could be produced — the notify should
   carry an fp-skipped signal rather than silent absence */
ngx_uint_t
ngx_http_xngin_h2fp_skipped(ngx_connection_t *c)
{
    ngx_http_xngin_h2fp_t *f = ngx_http_xngin_h2fp_find(c);
    return (f && f->fp_skip) ? 1 : 0;
}


/* as above, also while the aggregate has no fingerprint yet: it takes
   the client's SETTINGS, and a request can come before them (0-RTT, a
   lost packet, a client that sends none) */
ngx_uint_t
ngx_http_xngin_h3fp_skipped(ngx_connection_t *c)
{
#if (XNGIN_QUIC)
    ngx_connection_t       *pc;
    ngx_http_xngin_h2fp_t  *agg;

    if (c->quic == NULL) {
        return 0;
    }

    pc = ((ngx_quic_stream_t *) c->quic)->parent;
    if (pc == NULL) {
        return 0;
    }

    agg = ngx_http_xngin_h2fp_find(pc);
    return (agg && (agg->fp_skip || agg->fp.len == 0)) ? 1 : 0;
#else
    return 0;
#endif
}
