/*
 * HTTP/2 (Akamai-format) connection fingerprint, without patching
 * nginx: the v2 parser discards the client SETTINGS / priority /
 * pseudo-header ordering, so we tee the cleartext byte stream off
 * c->recv and parse the fingerprint ourselves.
 *
 * Install seam: the client-Finished msg cb (ngx_ssl_fingerprint.c)
 * swaps c->ssl->handler — our swap runs right after nginx assigns
 * c->recv = ngx_ssl_recv and before the first app-data read, so we
 * wrap the recv fn there.  Per-conn state hangs off c->pool cleanups.
 *
 * Emit format matches phuslu/nginx-ssl-fingerprint:
 *     id:value;id:value|winupd|sid:excl:dep:weight|m,s,a,p
 *     - first 8 client SETTINGS pairs, GREASE ids filtered at emit
 *     - last conn-level WINDOW_UPDATE seen before the request
 *     - the request HEADERS' embedded priority (or "0"; standalone
 *       PRIORITY frames are not part of their fingerprint either)
 *     - first 4 pseudo-header letters: name[1] of ':'-names
 */

#include "ngx_ssl_fingerprint.h"

#if (NGX_SSL)


#define NGX_SSL_FP_CAP        8192   /* buffered cleartext per conn */
#define NGX_SSL_FP_HBLK_CAP   65536  /* assembled header block cap */
#define NGX_SSL_FP_SET_MAX    8      /* phuslu NGX_FP_V2_SETTINGS_MAX */
#define NGX_SSL_FP_ORD_MAX    4      /* phuslu fp_pseudoheaders cap */

/* parse states */
#define NGXF_PREFACE  0
#define NGXF_HDR      1
#define NGXF_PAY      2
#define NGXF_DONE     4
#define NGXF_BAD      5


/* h2 GREASE setting identifier: 0x?a?a (draft-bishop-httpbis-grease
   §4.2).  Unlike TLS GREASE the two high nibbles are independent —
   Chromium picks each at random (0x1a2a is GREASE) */
static ngx_inline ngx_int_t
ngx_ssl_fp_h2_is_grease(uint16_t id)
{
    return (id & 0x0f0f) == 0x0a0a;
}


typedef struct {
    ngx_recv_pt   saved;
    void        (*saved_ssl)(ngx_connection_t *c);

    u_char       *buf;        /* captured stream prefix */
    size_t        cap;
    size_t        len;        /* bytes captured */
    size_t        pos;        /* bytes consumed by parser */
    ngx_uint_t    state;

    uint64_t      need;       /* payload bytes wanted */
    uint64_t      ftype, fflags, fsid;

    uint16_t      set_ids[NGX_SSL_FP_SET_MAX];
    uint32_t      set_val[NGX_SSL_FP_SET_MAX];
    ngx_uint_t    set_n;

    uint32_t      winupd;     /* last sid==0 WINDOW_UPDATE */

    uint32_t      pri_sid, pri_dep;
    u_char        pri_excl, pri_w;
    unsigned      pri_set:1;

    u_char        ord[NGX_SSL_FP_ORD_MAX];
    ngx_uint_t    ord_n;

    unsigned      seen_settings:1;
    unsigned      seen_headers:1;
    unsigned      cont_needed:1;
    unsigned      done:1;
    unsigned      fp_skip:1;  /* window exceeded → no fp */

    ngx_str_t     fp;         /* result */

    u_char        dyn[64];    /* dyn-table name letters, newest first
                               (HPACK idx 62 = dyn[0]) */
    unsigned      dyn_n;
    u_char       *hblk;       /* header block across fragments */
    size_t        hblk_len;
    size_t        hblk_cap;
} ngx_ssl_fp_h2_t;


static void         ngx_ssl_fp_h2_cleanup(void *data);
static ssize_t      ngx_ssl_fp_h2_recv(ngx_connection_t *c, u_char *buf,
                        size_t size);
static void         ngx_ssl_fp_h2_feed(ngx_connection_t *c,
                        ngx_ssl_fp_h2_t *f);
static void         ngx_ssl_fp_h2_frame(ngx_connection_t *c,
                        ngx_ssl_fp_h2_t *f, u_char *p, uint32_t n);
static void         ngx_ssl_fp_hpack(ngx_ssl_fp_h2_t *f, u_char *p,
                        u_char *end);
static void         ngx_ssl_fp_ssl_wrap(ngx_connection_t *c);
static ngx_ssl_fp_h2_t *ngx_ssl_fp_h2_new(ngx_connection_t *c);
static void         ngx_ssl_fp_h2_ord(ngx_ssl_fp_h2_t *f, u_char ch);
static void         ngx_ssl_fp_h2_done(ngx_connection_t *c,
                        ngx_ssl_fp_h2_t *f);
static ngx_int_t    ngx_ssl_fp_pfx_int(u_char **pp, u_char *end,
                        unsigned pfx, uint64_t *out);
static ngx_int_t    ngx_ssl_fp_lit_skip(u_char **pp, u_char *end,
                        unsigned pfx);
static ngx_int_t    ngx_ssl_fp_lit_name(u_char **pp, u_char *end,
                        unsigned pfx, u_char *letter);
static u_char       ngx_ssl_fp_h2_letter(uint64_t idx);


/* ---------- ctx storage: pool cleanup walk ---------- */

static void
ngx_ssl_fp_h2_cleanup(void *data)
{
    /* everything lives in the connection pool; nothing to free */
    (void) data;
}


static ngx_ssl_fp_h2_t *
ngx_ssl_fp_h2_find(ngx_connection_t *c)
{
    ngx_pool_cleanup_t *cln;

    if (c->pool == NULL) {
        return NULL;
    }

    for (cln = c->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_ssl_fp_h2_cleanup) {
            return cln->data;
        }
    }

    return NULL;
}


static ngx_ssl_fp_h2_t *
ngx_ssl_fp_h2_new(ngx_connection_t *c)
{
    ngx_pool_cleanup_t *cln;
    ngx_ssl_fp_h2_t    *f;

    f = ngx_ssl_fp_h2_find(c);
    if (f == NULL) {
        if (c->pool == NULL) {
            return NULL;
        }

        cln = ngx_pool_cleanup_add(c->pool, sizeof(ngx_ssl_fp_h2_t));
        if (cln == NULL) {
            return NULL;
        }

        f = cln->data;
        ngx_memzero(f, sizeof(ngx_ssl_fp_h2_t));
        cln->handler = ngx_ssl_fp_h2_cleanup;
    }

    return f;
}


/* ---------- recv tee ---------- */

static void
ngx_ssl_fp_h2_attach(ngx_connection_t *c)
{
    ngx_ssl_fp_h2_t  *f;

    if (c->recv == ngx_ssl_fp_h2_recv) {
        return;
    }

    f = ngx_ssl_fp_h2_new(c);
    if (f == NULL) {
        return;
    }

    if (f->buf == NULL) {
        f->buf = ngx_pnalloc(c->pool, NGX_SSL_FP_CAP);
        if (f->buf == NULL) {
            return;
        }
        f->cap = NGX_SSL_FP_CAP;
    }

    f->saved = c->recv;
    c->recv = ngx_ssl_fp_h2_recv;
}


/* the Finished inbound handshake msg is the earliest point where
   c->ssl->handler is already assigned (the server flight arms a read
   deferral that guarantees it) — swap it so we wrap c->recv once it
   becomes ngx_ssl_recv */
void
ngx_ssl_fp_h2_hook(ngx_connection_t *c)
{
    ngx_ssl_fp_h2_t  *f;

    if (c->ssl == NULL || c->ssl->handler == NULL) {
        return;
    }

#if (NGX_QUIC)
    /* QUIC session conns init streams through ssl->handler — h3 is
       out of scope for this module */
    if (c->listening != NULL && c->listening->quic) {
        return;
    }
#endif

    f = ngx_ssl_fp_h2_new(c);
    if (f == NULL || f->saved_ssl != NULL) {
        return;
    }

    f->saved_ssl = c->ssl->handler;
    c->ssl->handler = ngx_ssl_fp_ssl_wrap;
}


static void
ngx_ssl_fp_ssl_wrap(ngx_connection_t *c)
{
    ngx_ssl_fp_h2_t    *f;
    void              (*handler)(ngx_connection_t *c);

    f = ngx_ssl_fp_h2_find(c);
    handler = f ? f->saved_ssl : NULL;

    /* c->recv is ngx_ssl_recv now — tee the decrypted stream */
    if (f) {
        ngx_ssl_fp_h2_attach(c);
    }

    if (handler) {
        handler(c);
    }
}


static ssize_t
ngx_ssl_fp_h2_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    size_t           m;
    ssize_t          n;
    ngx_recv_pt      saved;
    ngx_ssl_fp_h2_t *f;

    f = ngx_ssl_fp_h2_find(c);
    if (f == NULL || f->saved == NULL) {
        return NGX_ERROR;
    }

    saved = f->saved;
    n = saved(c, buf, size);

    if (n > 0 && !f->done && f->state != NGXF_BAD
        && f->state != NGXF_DONE)
    {
        m = ngx_min((size_t) n, f->cap - f->len);
        ngx_memcpy(f->buf + f->len, buf, m);
        f->len += m;
        ngx_ssl_fp_h2_feed(c, f);

        if (m < (size_t) n && f->state != NGXF_DONE) {
            /* fingerprint window exceeded → no fp */
            f->fp_skip = 1;
            f->state = NGXF_BAD;
        }
    }

    /* nothing more to learn — drop the tee for the rest of the conn.
       The capture buffer (up to 8k) and the header-block buffer are
       large-pool allocs — free them now rather than pinning them until
       the connection closes; this is the tee's last call */
    if (f->state == NGXF_BAD || f->state == NGXF_DONE) {
        if (c->recv == ngx_ssl_fp_h2_recv) {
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
ngx_ssl_fp_h2_ord(ngx_ssl_fp_h2_t *f, u_char ch)
{
    if (f->ord_n < NGX_SSL_FP_ORD_MAX) {
        f->ord[f->ord_n++] = ch;
    }
}


/* Akamai/phuslu format: settings|window_update|priority|pseudo order */
static void
ngx_ssl_fp_h2_done(ngx_connection_t *c, ngx_ssl_fp_h2_t *f)
{
    u_char   *p;
    size_t    len, i, j;

    if (f->done) {
        return;
    }
    f->done = 1;

    /* 8 * "65535:4294967295;" + '|' + 10 + '|' + ~25 + '|' + "x,x,x,x" */
    len = NGX_SSL_FP_SET_MAX * 17 + 1 + 10 + 1 + 30 + 1
          + NGX_SSL_FP_ORD_MAX * 2;

    f->fp.data = ngx_pnalloc(c->pool, len);
    if (f->fp.data == NULL) {
        return;
    }

    p = f->fp.data;

    /* settings — GREASE ids filtered at emit (phuslu semantics);
       their buffer stores the first 8 raw pairs */
    for (i = 0, j = 0; i < f->set_n; i++) {
        if (ngx_ssl_fp_h2_is_grease(f->set_ids[i])) {
            continue;
        }
        if (j++ > 0) {
            *p++ = ';';
        }
        p = ngx_snprintf(p, 17, "%uD:%uD",
                         (uint32_t) f->set_ids[i], f->set_val[i]);
    }
    *p++ = '|';

    p = ngx_snprintf(p, 12, "%uD", f->winupd);
    *p++ = '|';

    if (f->pri_set) {
        p = ngx_snprintf(p, 30, "%uD:%d:%uD:%d",
                         (uint32_t) f->pri_sid, f->pri_excl,
                         f->pri_dep, f->pri_w);
    } else {
        *p++ = '0';
    }
    *p++ = '|';

    for (i = 0; i < f->ord_n; i++) {
        if (i) {
            *p++ = ',';
        }
        *p++ = f->ord[i];
    }

    f->fp.len = p - f->fp.data;

    /* nothing left to see — restore the conn's original recv fn */
    if (f->saved != NULL && c->recv == ngx_ssl_fp_h2_recv) {
        c->recv = f->saved;
        f->saved = NULL;
    }
}


ngx_int_t
ngx_ssl_fp_h2fp(ngx_connection_t *c, ngx_str_t *out)
{
    ngx_ssl_fp_h2_t  *f;

    f = ngx_ssl_fp_h2_find(c);
    if (f == NULL || f->fp.data == NULL || f->fp.len == 0) {
        return NGX_DECLINED;
    }

    *out = f->fp;
    return NGX_OK;
}


/* ---------- varint / prefix-int decoders ---------- */

/* HPACK N-bit-prefix integer */
static ngx_int_t
ngx_ssl_fp_pfx_int(u_char **pp, u_char *end, unsigned pfx,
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
ngx_ssl_fp_lit_skip(u_char **pp, u_char *end, unsigned pfx)
{
    uint64_t  n;
    u_char   *p = *pp;

    if (ngx_ssl_fp_pfx_int(&p, end, pfx, &n) != NGX_OK) {
        return NGX_ERROR;
    }
    if ((uint64_t) (end - p) < n) {
        return NGX_ERROR;
    }

    *pp = p + n;
    return NGX_OK;
}


/* read a literal field name: phuslu takes name[1] of ':'-prefixed
   names; huffman-coded names are skipped (letter 0).  consumes name
   bytes */
static ngx_int_t
ngx_ssl_fp_lit_name(u_char **pp, u_char *end, unsigned pfx,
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
    if (ngx_ssl_fp_pfx_int(&p, end, pfx, &n) != NGX_OK) {
        return NGX_ERROR;
    }
    if ((uint64_t) (end - p) < n) {
        return NGX_ERROR;
    }

    if (!huff && n > 1 && p[0] == ':') {
        *letter = p[1];
    }

    *pp = p + n;
    return NGX_OK;
}


/* ---------- h2 frame parser ---------- */

/* HPACK static-table indices for the four pseudo headers; the letters
   are name[1] of ":authority/:method/:path/:scheme" */
static u_char
ngx_ssl_fp_h2_letter(uint64_t idx)
{
    switch (idx) {
        case 1:            return 'a';   /* :authority */
        case 2: case 3:    return 'm';   /* :method */
        case 4: case 5:    return 'p';   /* :path */
        case 6: case 7:    return 's';   /* :scheme */
    }
    return 0;
}


/* assemble one header block across HEADERS/CONTINUATION fragments so a
   field line split at a fragment boundary parses whole */
static ngx_int_t
ngx_ssl_fp_hblk_add(ngx_connection_t *c, ngx_ssl_fp_h2_t *f,
    u_char *p, size_t n)
{
    size_t   cap;
    u_char  *nb;

    if (f->hblk_len + n > NGX_SSL_FP_HBLK_CAP) {
        return NGX_ERROR;
    }

    if (n == 0) {
        return NGX_OK;      /* empty fragment; hblk may still be NULL */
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
ngx_ssl_fp_hpack(ngx_ssl_fp_h2_t *f, u_char *p, u_char *end)
{
    uint64_t  idx, d;
    u_char    b, letter;

    while (p < end) {
        b = *p;

        if (b & 0x80) {                       /* indexed */
            if (ngx_ssl_fp_pfx_int(&p, end, 7, &idx) != NGX_OK) {
                return;
            }
            if (idx > 61) {
                d = idx - 62;
                letter = (d < f->dyn_n) ? f->dyn[d] : 0;
            } else {
                letter = ngx_ssl_fp_h2_letter(idx);
            }
            if (letter) {
                ngx_ssl_fp_h2_ord(f, letter);
            }
            continue;
        }

        if ((b & 0xe0) == 0x20) {             /* dyn table size update */
            if (ngx_ssl_fp_pfx_int(&p, end, 5, &idx) != NGX_OK) {
                return;
            }
            if (idx == 0) {
                f->dyn_n = 0;
            }
            continue;
        }

        /* 01xxxxxx incremental / 0000xxxx / 0001xxxx literal families */
        if (ngx_ssl_fp_pfx_int(&p, end, (b & 0x40) ? 6 : 4, &idx)
            != NGX_OK)
        {
            return;
        }

        if (idx == 0) {
            if (ngx_ssl_fp_lit_name(&p, end, 7, &letter) != NGX_OK) {
                return;
            }
        } else if (idx <= 61) {
            letter = ngx_ssl_fp_h2_letter(idx);
        } else {
            d = idx - 62;
            letter = (d < f->dyn_n) ? f->dyn[d] : 0;
        }

        if (letter) {
            ngx_ssl_fp_h2_ord(f, letter);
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

        if (ngx_ssl_fp_lit_skip(&p, end, 7) != NGX_OK) {  /* value */
            return;
        }
    }
}


static void
ngx_ssl_fp_h2_frame(ngx_connection_t *c, ngx_ssl_fp_h2_t *f,
    u_char *p, uint32_t n)
{
    uint64_t  sid = f->fsid & 0x7fffffff;

    if (f->seen_headers) {
        /* only CONTINUATION payloads still matter */
        if (f->ftype == 0x9 && f->cont_needed) {
            if (ngx_ssl_fp_hblk_add(c, f, p, n) != NGX_OK) {
                ngx_ssl_fp_h2_done(c, f);
            } else if (f->fflags & 0x4) {
                ngx_ssl_fp_hpack(f, f->hblk, f->hblk + f->hblk_len);
                f->hblk_len = 0;
                ngx_ssl_fp_h2_done(c, f);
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
            u_char   *e = p + n;

            while (p + 6 <= e && f->set_n < NGX_SSL_FP_SET_MAX) {
                f->set_ids[f->set_n] = ((uint16_t) p[0] << 8) | p[1];
                f->set_val[f->set_n] = ((uint32_t) p[2] << 24)
                                       | ((uint32_t) p[3] << 16)
                                       | ((uint32_t) p[4] << 8) | p[5];
                f->set_n++;
                p += 6;
            }
        }
        break;

    case 0x8:                                    /* WINDOW_UPDATE */
        /* phuslu overwrites on every conn-level update — the LAST
           one before the request wins */
        if (sid == 0 && n >= 4) {
            f->winupd = (((uint32_t) p[0] & 0x7f) << 24) | (p[1] << 16)
                        | ((uint32_t) p[2] << 8) | p[3];
        }
        break;

    case 0x1:                                    /* HEADERS */
        {
            uint64_t  pad = 0;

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
            if (f->fflags & 0x20 && !f->pri_set) {   /* PRIORITY */
                if (n < 5) {
                    break;
                }
                f->pri_dep = (((uint32_t) p[0] << 24) | (p[1] << 16)
                              | ((uint32_t) p[2] << 8) | p[3])
                             & 0x7fffffff;
                f->pri_excl = (p[0] & 0x80) ? 1 : 0;
                f->pri_w = p[4] + 1;
                f->pri_sid = (uint32_t) sid;
                f->pri_set = 1;
                p += 5;
                n -= 5;
            } else if (f->fflags & 0x20) {
                if (n < 5) {
                    break;
                }
                p += 5;
                n -= 5;
            }
            if (pad < n) {
                if (f->fflags & 0x4) {
                    ngx_ssl_fp_hpack(f, p, p + n - pad);
                    ngx_ssl_fp_h2_done(c, f);
                } else if (ngx_ssl_fp_hblk_add(c, f, p, n - pad)
                           != NGX_OK)
                {
                    ngx_ssl_fp_h2_done(c, f);
                }
            } else if (f->fflags & 0x4) {
                ngx_ssl_fp_h2_done(c, f);
            }
        }
        break;
    }
}


static void
ngx_ssl_fp_h2_feed(ngx_connection_t *c, ngx_ssl_fp_h2_t *f)
{
    static const u_char preface[] =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";          /* 24 bytes */

    /* a zero-length payload is complete as soon as its frame header
       is: run NGXF_PAY even when the read ended right at that header */
    while ((f->pos < f->len || (f->state == NGXF_PAY && f->need == 0))
           && f->state != NGXF_DONE && f->state != NGXF_BAD)
    {
        if (f->state == NGXF_PREFACE) {
            while (f->pos < f->len && f->pos < sizeof(preface) - 1) {
                if (f->buf[f->pos] != preface[f->pos]) {
                    f->state = NGXF_BAD;
                    return;
                }
                f->pos++;
            }
            if (f->pos == sizeof(preface) - 1) {
                f->state = NGXF_HDR;
            }
            continue;
        }

        if (f->state == NGXF_HDR) {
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
                   no fp */
                f->fp_skip = 1;
                f->state = NGXF_BAD;
                return;
            }

            f->state = NGXF_PAY;
            continue;
        }

        /* NGXF_PAY */
        if (f->len - f->pos < f->need) {
            return;
        }
        ngx_ssl_fp_h2_frame(c, f, f->buf + f->pos, (uint32_t) f->need);
        f->pos += f->need;
        f->state = (f->done ? NGXF_DONE : NGXF_HDR);
    }
}


#endif /* NGX_SSL */
