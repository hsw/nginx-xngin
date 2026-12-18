/*
 * h2/h3 fingerprint harness: ngx_http_xngin_h2fp.c and
 * ngx_http_xngin_huffman.c over the bytes a client sends.
 *
 * The first input byte picks the mode (byte % 6), the rest is:
 *
 *   0 h2     <chunk> <cleartext h2 conn bytes: preface + frames>, read
 *            through the recv tee in chunks (<chunk> 0: one read)
 *   1 h3     <order|chunk> <len A: 2 bytes BE> <uni stream A>
 *            <len B: 1 byte> <uni stream B> <request stream>, each read
 *            through its stream conn's tee; order bit 0 feeds the
 *            request stream first, bit 1 stream B before A
 *   2 hpack  <one header block>
 *   3 qpack  <trunc> <one field section>
 *   4 rt     <kind> <encoder ops>: the harness HPACK (kind bit 0 clear)
 *            or QPACK encoder writes a block from the ops and knows the
 *            pseudo-header order (and for QPACK the representation and
 *            Huffman counts) the module must read back
 *   5 huff   <bytes>: Huffman-coded by the harness, the module's
 *            decode_len gives their count and encode_len the coded
 *            length; as coded bytes, decode_len agrees with the
 *            harness's canonical-code decoder
 *
 * The fingerprints are checked for shape.  With XNGIN_FUZZ_PRINT=1 each
 * input prints "<hex>\t<result>"; h2fp_diff.py compares that with
 * test/harness/h2fp.py and fp_oracle.py.
 */

#include "fz_common.h"
#include "ngx_http_xngin_module.h"


#define FZ_H2      0
#define FZ_H3      1
#define FZ_HPACK   2
#define FZ_QPACK   3
#define FZ_RT      4
#define FZ_HUFF    5
#define FZ_MODES   6

#define FZ_BLK     16384    /* round-trip block */
#define FZ_ORD_MAX (XNAP_FP_ORD_CAP / 2)    /* letters ord holds */
#define FZ_OUT     2048     /* a mode's result text */


/* module symbol h2fp.c references outside the parsers */

ngx_module_t  ngx_http_xngin_module;


/* ---------- input reader ---------- */

typedef struct {
    const u_char  *p;
    const u_char  *end;
} fz_rd_t;


static ngx_uint_t
fz_next(fz_rd_t *rd)
{
    return rd->p < rd->end ? *rd->p++ : 0;
}


/* ---------- conns fed from a buffer through c->recv ---------- */

typedef struct {
    u_char      *p;
    u_char      *end;
    ngx_uint_t   chunk;
    ngx_uint_t   n;
} fz_feed_t;


static ssize_t
fz_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    size_t      n;
    fz_feed_t  *fd = c->data;

    n = ngx_min(size, (size_t) (fd->end - fd->p));
    ngx_memcpy(buf, fd->p, n);
    fd->p += n;

    return n;
}


static void
fz_conn(ngx_connection_t *c, fz_feed_t *fd, u_char *p, size_t len,
    ngx_uint_t chunk)
{
    ngx_memzero(c, sizeof(ngx_connection_t));
    c->pool = fz_pool();
    c->log = c->pool->log;
    c->recv = fz_recv;
    c->data = fd;

    if (fd == NULL) {
        return;             /* a conn nothing reads from */
    }

    fd->p = p;
    fd->end = p + len;
    fd->chunk = chunk;
    fd->n = 0;
}


/* read the conn dry through whatever c->recv is (the tee, or the
   plain recv once the tee let go) */
static void
fz_drain(ngx_connection_t *c)
{
    u_char      buf[8192 + 64];
    size_t      want;
    fz_feed_t  *fd = c->data;

    for ( ;; ) {
        want = fd->chunk ? 1 + (fd->chunk * ++fd->n) % 61 : sizeof(buf);

        if (c->recv(c, buf, want) <= 0) {
            return;
        }
    }
}


/* ---------- fingerprint shape ---------- */

static int
fz_num(u_char *p, size_t n, int sign)
{
    size_t  i;

    if (sign && n > 1 && p[0] == '-') {
        p++;
        n--;
    }

    if (n == 0) {
        return 0;
    }

    for (i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return 0;
        }
    }

    return 1;
}


static int
fz_is(u_char *p, size_t n, const char *s)
{
    return n == ngx_strlen(s) && ngx_memcmp(p, s, n) == 0;
}


/* one list token: 'S' a setting (GREASE or id:value), 'I' an id
   (GREASE or a number), 'P' a priority sid:0|1:dep:weight, 'L' a
   pseudo-header letter */
static int
fz_token(u_char *p, size_t n, int kind)
{
    size_t  i, k, s;

    switch (kind) {

    case 'S':
    case 'I':
        if (fz_is(p, n, "GREASE")) {
            return 1;
        }

        if (kind == 'I') {
            return fz_num(p, n, 0);
        }

        for (i = 0; i < n && p[i] != ':'; i++) { /* void */ }

        return i < n && fz_num(p, i, 0) && fz_num(p + i + 1, n - i - 1, 0);

    case 'P':
        for (i = 0, s = 0, k = 0; i <= n; i++) {
            if (i < n && p[i] != ':') {
                continue;
            }
            if (!fz_num(p + s, i - s, 0)
                || (k == 1 && (i - s != 1 || p[s] > '1')))
            {
                return 0;
            }
            k++;
            s = i + 1;
        }
        return k == 4;

    default:   /* 'L' */
        return n == 1 && ngx_strchr("masp", p[0]) != NULL;
    }
}


static int
fz_list(u_char *p, size_t n, u_char sep, int kind)
{
    size_t  i, s;

    if (n == 0) {
        return 1;
    }

    for (i = 0, s = 0; i <= n; i++) {
        if (i < n && p[i] != sep) {
            continue;
        }
        if (!fz_token(p + s, i - s, kind)) {
            return 0;
        }
        s = i + 1;
    }

    return 1;
}


/* split s at '|' into exactly n parts */
static int
fz_parts(ngx_str_t *s, ngx_str_t *part, ngx_uint_t n)
{
    size_t      i, st;
    ngx_uint_t  k;

    for (i = 0, st = 0, k = 0; i <= s->len; i++) {
        if (i < s->len && s->data[i] != '|') {
            continue;
        }
        if (k == n) {
            return 0;
        }
        part[k].data = s->data + st;
        part[k].len = i - st;
        k++;
        st = i + 1;
    }

    return k == n;
}


/* settings|window_update|priorities|order */
static void
fz_check_h2(ngx_str_t *fp)
{
    ngx_str_t  part[4];

    if (!fz_parts(fp, part, 4)
        || !fz_list(part[0].data, part[0].len, ';', 'S')
        || !fz_num(part[1].data, part[1].len, 0)
        || !(fz_is(part[2].data, part[2].len, "0")
             || fz_list(part[2].data, part[2].len, ',', 'P'))
        || !fz_list(part[3].data, part[3].len, ',', 'L'))
    {
        abort();
    }
}


/* settings|control frames|uni streams|qpack|order|huffman */
static void
fz_check_h3(ngx_str_t *fp)
{
    size_t      i, s;
    ngx_uint_t  k;
    ngx_str_t   part[6], *q;

    if (!fz_parts(fp, part, 6)
        || !fz_list(part[0].data, part[0].len, ';', 'S')
        || !fz_list(part[1].data, part[1].len, ',', 'I')
        || !fz_list(part[2].data, part[2].len, ',', 'I')
        || !fz_list(part[4].data, part[4].len, ',', 'L'))
    {
        abort();
    }

    /* "u", or eight numbers ric:delta_base:dyn:counts */
    q = &part[3];

    if (!fz_is(q->data, q->len, "u")) {
        for (i = 0, s = 0, k = 0; i <= q->len; i++) {
            if (i < q->len && q->data[i] != ':') {
                continue;
            }
            if (!fz_num(q->data + s, i - s, k == 1)) {
                abort();
            }
            k++;
            s = i + 1;
        }

        if (k != 8) {
            abort();
        }
    }

    q = &part[5];

    if (!fz_is(q->data, q->len, "u") && !fz_is(q->data, q->len, "all")
        && !fz_is(q->data, q->len, "none")
        && !fz_is(q->data, q->len, "if_shorter")
        && !fz_is(q->data, q->len, "mixed"))
    {
        abort();
    }
}


/* ---------- Huffman: harness encoder and canonical decoder ---------- */

static uint32_t    fz_code[257];
static ngx_uint_t  fz_clen[257];

/* canonical decoding by code length: the codes of one length are
   consecutive, first[n] is the smallest, sym[] lists the symbols by
   (length, code) and off[n] where length n starts */
static uint32_t    fz_first[32];
static ngx_uint_t  fz_count[32], fz_off[32];
static uint16_t    fz_sym[257];


static void
fz_huff_init(void)
{
    static int  done;
    uint32_t    code;
    ngx_uint_t  i, n, k;

    if (done) {
        return;
    }

    done = 1;

    for (i = 0; i < 257; i++) {
        ngx_http_xngin_fuzz_huff_code(i, &fz_code[i], &fz_clen[i]);
        if (fz_clen[i] < 5 || fz_clen[i] > 30) {
            abort();
        }
        fz_count[fz_clen[i]]++;
    }

    /* RFC 7541's code is canonical: rebuild it from the lengths alone
       and require every code to match */
    code = 0;
    k = 0;

    for (n = 1; n < 32; n++) {
        fz_first[n] = code;
        fz_off[n] = k;

        for (i = 0; i < 257; i++) {
            if (fz_clen[i] != n) {
                continue;
            }
            if (fz_code[i] != code) {
                abort();
            }
            fz_sym[k++] = (uint16_t) i;
            code++;
        }

        code <<= 1;
    }
}


static size_t
fz_huff_enc(const u_char *src, size_t len, u_char *dst)
{
    size_t      i, o;
    uint64_t    acc;
    ngx_uint_t  bits;

    acc = 0;
    bits = 0;
    o = 0;

    for (i = 0; i < len; i++) {
        acc = (acc << fz_clen[src[i]]) | fz_code[src[i]];
        bits += fz_clen[src[i]];

        while (bits >= 8) {
            bits -= 8;
            dst[o++] = (u_char) (acc >> bits);
        }
    }

    if (bits) {
        /* pad with the most significant bits of EOS: all ones */
        dst[o++] = (u_char) ((acc << (8 - bits)) | (0xff >> bits));
    }

    return o;
}


static ngx_int_t
fz_huff_dec(const u_char *src, size_t len, size_t *out)
{
    size_t      i, raw;
    uint32_t    code;
    ngx_uint_t  n, bit, b;

    raw = 0;
    code = 0;
    n = 0;

    for (i = 0; i < len; i++) {
        for (b = 0; b < 8; b++) {
            bit = (src[i] >> (7 - b)) & 1;
            code = (code << 1) | bit;
            n++;

            if (n > 30) {
                return NGX_ERROR;
            }

            if (fz_count[n] && code >= fz_first[n]
                && code - fz_first[n] < fz_count[n])
            {
                if (fz_sym[fz_off[n] + code - fz_first[n]] == 256) {
                    return NGX_ERROR;           /* EOS */
                }
                raw++;
                code = 0;
                n = 0;
            }
        }
    }

    /* padding: under 8 bits, all ones */
    if (n > 7 || code != ((uint32_t) 1 << n) - 1) {
        return NGX_ERROR;
    }

    *out = raw;
    return NGX_OK;
}


static size_t
fz_huff_bits(const u_char *src, size_t len)
{
    size_t  i, bits;

    for (i = 0, bits = 0; i < len; i++) {
        bits += fz_clen[src[i]];
    }

    return (bits + 7) / 8;
}


/* ---------- HPACK / QPACK encoder ---------- */

typedef struct {
    u_char      buf[FZ_BLK];
    size_t      len;
    u_char      ord[2 * FZ_ORD_MAX];
    size_t      ord_len;
    ngx_uint_t  letters;

    /* QPACK string-literal Huffman use */
    ngx_uint_t  huffman, raw, not_shortest;
} fz_enc_t;


static void
fz_put(fz_enc_t *e, u_char b)
{
    if (e->len >= FZ_BLK) {
        abort();            /* the op loop leaves room */
    }
    e->buf[e->len++] = b;
}


/* RFC 7541 5.1 integer, `flags` in the first byte above the prefix */
static void
fz_put_int(fz_enc_t *e, ngx_uint_t flags, ngx_uint_t pfx, uint64_t v)
{
    uint64_t  max = ((uint64_t) 1 << pfx) - 1;

    if (v < max) {
        fz_put(e, (u_char) (flags | v));
        return;
    }

    fz_put(e, (u_char) (flags | max));
    v -= max;

    while (v >= 0x80) {
        fz_put(e, (u_char) (0x80 | (v & 0x7f)));
        v >>= 7;
    }

    fz_put(e, (u_char) v);
}


/* a string literal with a `pfx`-bit length, the H bit just above it */
static void
fz_put_str(fz_enc_t *e, ngx_uint_t flags, ngx_uint_t pfx, const u_char *s,
    size_t n, ngx_uint_t huff)
{
    u_char  tmp[512];
    size_t  cn;

    if (huff) {
        cn = fz_huff_enc(s, n, tmp);
        fz_put_int(e, flags | (1u << pfx), pfx, cn);
        ngx_memcpy(e->buf + e->len, tmp, cn);
        e->len += cn;

        e->huffman++;
        e->not_shortest += cn > n;

    } else {
        fz_put_int(e, flags, pfx, n);
        ngx_memcpy(e->buf + e->len, s, n);
        e->len += n;

        e->raw++;
        e->not_shortest += fz_huff_bits(s, n) < n;
    }
}


static void
fz_letter(fz_enc_t *e, u_char ch)
{
    if (ch == 0 || e->letters == FZ_ORD_MAX) {
        return;
    }

    if (e->ord_len) {
        e->ord[e->ord_len++] = ',';
    }

    e->ord[e->ord_len++] = ch;
    e->letters++;
}


static const char  *fz_names[] = {
    ":authority", ":method", ":path", ":scheme", ":status", "host", "",
    ":path ", ":authoritx", "user-agent", ":protocol", ":"
};


static u_char
fz_name_letter(const char *name, ngx_uint_t huff)
{
    if (huff) {
        return 0;
    }
    if (ngx_strcmp(name, ":authority") == 0) { return 'a'; }
    if (ngx_strcmp(name, ":method") == 0) { return 'm'; }
    if (ngx_strcmp(name, ":path") == 0) { return 'p'; }
    if (ngx_strcmp(name, ":scheme") == 0) { return 's'; }
    return 0;
}


/* a name from the list, plain or Huffman-coded, and its letter */
static u_char
fz_put_name(fz_enc_t *e, fz_rd_t *rd, ngx_uint_t flags, ngx_uint_t pfx)
{
    ngx_uint_t   b, huff;
    const char  *name;

    b = fz_next(rd);
    name = fz_names[(b >> 1) % (sizeof(fz_names) / sizeof(fz_names[0]))];
    huff = b & 1;

    fz_put_str(e, flags, pfx, (u_char *) name, ngx_strlen(name), huff);

    return fz_name_letter(name, huff);
}


/* a value: up to 63 input bytes, plain or Huffman-coded */
static void
fz_put_value(fz_enc_t *e, fz_rd_t *rd, ngx_uint_t pfx)
{
    size_t      n;
    ngx_uint_t  b;

    b = fz_next(rd);
    n = ngx_min((size_t) (b >> 2), (size_t) (rd->end - rd->p));

    fz_put_str(e, 0, pfx, rd->p, n, b & 1);
    rd->p += n;
}


static u_char
fz_h2_letter(uint64_t idx)
{
    switch (idx) {
    case 1:          return 'a';
    case 2: case 3:  return 'm';
    case 4: case 5:  return 'p';
    case 6: case 7:  return 's';
    }
    return 0;
}


static u_char
fz_qpack_letter(uint64_t idx)
{
    if (idx == 0) { return 'a'; }
    if (idx == 1) { return 'p'; }
    if (idx >= 15 && idx <= 21) { return 'm'; }
    if (idx == 22 || idx == 23) { return 's'; }
    return 0;
}


/* HPACK block from the ops; the dynamic table mirror keeps the letter
   of each inserted name, newest first, 64 slots like the module */
static void
fz_rt_hpack(fz_enc_t *e, fz_rd_t *rd, ngx_connection_t *c)
{
    u_char      dyn[64], ch;
    uint64_t    idx, d;
    ngx_str_t   ord;
    ngx_uint_t  b, nd, lines;

    nd = 0;

    for (lines = 0; rd->p < rd->end && lines < 200; lines++) {

        if (e->len > FZ_BLK - 1024) {
            break;
        }

        b = fz_next(rd);
        ch = 0;

        switch (b % 8) {

        case 0:                          /* indexed, static pseudo */
            idx = 1 + fz_next(rd) % 7;
            fz_put_int(e, 0x80, 7, idx);
            ch = fz_h2_letter(idx);
            break;

        case 1:                          /* indexed, static other */
            idx = 8 + fz_next(rd) % 54;
            fz_put_int(e, 0x80, 7, idx);
            break;

        case 2:                          /* indexed, dynamic */
            d = fz_next(rd);
            d = (b & 0x80) ? d * 257 + fz_next(rd) : d % (nd + 3);
            fz_put_int(e, 0x80, 7, 62 + d);
            ch = d < nd ? dyn[d] : 0;
            break;

        case 3:                          /* incremental, static name */
        case 4:                          /* incremental, literal name */
            if (b % 8 == 3) {
                idx = 1 + fz_next(rd) % 61;
                fz_put_int(e, 0x40, 6, idx);
                ch = fz_h2_letter(idx);

            } else {
                fz_put(e, 0x40);
                ch = fz_put_name(e, rd, 0, 7);
            }

            fz_put_value(e, rd, 7);

            ngx_memmove(dyn + 1, dyn, sizeof(dyn) - 1);
            dyn[0] = ch;
            if (nd < sizeof(dyn)) {
                nd++;
            }
            break;

        case 5:                          /* without / never indexed */
            idx = fz_next(rd) % 62;
            fz_put_int(e, (b & 0x80) ? 0x10 : 0x00, 4, idx);
            ch = idx ? fz_h2_letter(idx) : fz_put_name(e, rd, 0, 7);
            fz_put_value(e, rd, 7);
            break;

        case 6:                          /* dynamic table size update */
            idx = (b & 0x80) ? 0 : fz_next(rd) * 100;
            fz_put_int(e, 0x20, 5, idx);
            if (idx == 0) {
                nd = 0;
            }
            break;

        default:                         /* without, dynamic name */
            d = fz_next(rd) % (nd + 2);
            fz_put_int(e, (b & 0x80) ? 0x10 : 0x00, 4, 62 + d);
            ch = d < nd ? dyn[d] : 0;
            fz_put_value(e, rd, 7);
            break;
        }

        fz_letter(e, ch);
    }

    ngx_http_xngin_fuzz_hpack(c, e->buf, e->len, &ord);

    if (ord.len != e->ord_len || ngx_memcmp(ord.data, e->ord, e->ord_len))
    {
        fprintf(stderr, "hpack order: module \"%.*s\", encoder \"%.*s\"\n",
                (int) ord.len, ord.data, (int) e->ord_len, e->ord);
        abort();
    }
}


/* QPACK field section from the ops: the module must read back the
   order, the representation counts and the Huffman use */
static void
fz_rt_qpack(fz_enc_t *e, fz_rd_t *rd, ngx_connection_t *c)
{
    u_char      want[256], *w, ch;
    uint64_t    ric, delta, idx;
    int64_t     base;
    ngx_str_t  *fp;
    ngx_uint_t  b, dyn, lines, sign;
    ngx_uint_t  indexed, name_ref, literal, post_indexed, post_name_ref;
    const char *huff;

    b = fz_next(rd);
    ric = (b & 3) ? 0 : (uint64_t) fz_next(rd) * fz_next(rd);
    sign = b & 4;
    delta = (b >> 3) | (fz_next(rd) & 0x80 ? 300 : 0);

    fz_put_int(e, 0, 8, ric);
    fz_put_int(e, sign ? 0x80 : 0, 7, delta);

    base = sign ? -(int64_t) delta - 1 : (int64_t) delta;
    dyn = ric != 0;
    indexed = name_ref = literal = post_indexed = post_name_ref = 0;

    for (lines = 0; rd->p < rd->end && lines < 200; lines++) {

        if (e->len > FZ_BLK - 1024) {
            break;
        }

        b = fz_next(rd);
        ch = 0;

        switch (b % 7) {

        case 0:                          /* indexed, static */
            idx = fz_next(rd) % 99;
            fz_put_int(e, 0xc0, 6, idx);
            indexed++;
            ch = fz_qpack_letter(idx);
            break;

        case 1:                          /* indexed, dynamic */
            fz_put_int(e, 0x80, 6, fz_next(rd) * 3);
            indexed++;
            dyn = 1;
            break;

        case 2:                          /* literal, static name ref */
            idx = fz_next(rd) % 99;
            fz_put_int(e, 0x50 | ((b & 0x80) ? 0x20 : 0), 4, idx);
            name_ref++;
            ch = fz_qpack_letter(idx);
            fz_put_value(e, rd, 7);
            break;

        case 3:                          /* literal, dynamic name ref */
            fz_put_int(e, 0x40 | ((b & 0x80) ? 0x20 : 0), 4, fz_next(rd));
            name_ref++;
            dyn = 1;
            fz_put_value(e, rd, 7);
            break;

        case 4:                          /* literal, literal name */
            literal++;
            ch = fz_put_name(e, rd, 0x20 | ((b & 0x80) ? 0x10 : 0), 3);
            fz_put_value(e, rd, 7);
            break;

        case 5:                          /* indexed, post-base */
            fz_put_int(e, 0x10, 4, fz_next(rd));
            post_indexed++;
            dyn = 1;
            break;

        default:                         /* literal, post-base name */
            fz_put_int(e, (b & 0x80) ? 0x08 : 0, 3, fz_next(rd));
            post_name_ref++;
            dyn = 1;
            fz_put_value(e, rd, 7);
            break;
        }

        fz_letter(e, ch);
    }

    if (e->huffman + e->raw == 0) {
        huff = "u";
    } else if (e->raw == 0) {
        huff = "all";
    } else if (e->huffman == 0) {
        huff = "none";
    } else if (e->not_shortest == 0) {
        huff = "if_shorter";
    } else {
        huff = "mixed";
    }

    w = ngx_snprintf(want, sizeof(want), "|||%uL:%L:%ui:%ui:%ui:%ui:%ui:%ui"
                     "|%*s|%s", ric, base, dyn, indexed, name_ref, literal,
                     post_indexed, post_name_ref, e->ord_len, e->ord, huff);

    fp = ngx_http_xngin_fuzz_qpack(c, e->buf, e->len, 0);

    if (fp == NULL || fp->len != (size_t) (w - want)
        || ngx_memcmp(fp->data, want, fp->len) != 0)
    {
        fprintf(stderr, "qpack: module \"%.*s\", encoder \"%.*s\"\n",
                fp ? (int) fp->len : 0, fp ? (char *) fp->data : "",
                (int) (w - want), want);
        abort();
    }
}


/* ---------- modes ---------- */

static void
fz_h2(u_char *p, size_t n, ngx_uint_t chunk, ngx_str_t *res, u_char *out)
{
    ngx_str_t         *fp;
    fz_feed_t          fd;
    ngx_uint_t         skip;
    ngx_connection_t   c;

    fz_conn(&c, &fd, p, n, chunk);

    ngx_http_xngin_h2fp_attach(&c, 0);
    fz_drain(&c);

    fp = ngx_http_xngin_h2fp_get(&c);
    skip = ngx_http_xngin_h2fp_skipped(&c);

    if (fp) {
        fz_check_h2(fp);
        if (skip) {
            abort();        /* an overflow ends the tee before the fp */
        }
    }

    res->data = out;
    res->len = ngx_snprintf(out, FZ_OUT, "%V %ui",
                            fp ? fp : &(ngx_str_t) ngx_string("NONE"), skip)
               - out;

    ngx_destroy_pool(c.pool);
}


static void
fz_h3(u_char *p, size_t n, ngx_uint_t flags, ngx_str_t *res, u_char *out)
{
    size_t             la, lb;
    u_char            *a, *b, *r;
    ngx_str_t         *fp;
    fz_feed_t          fd[3];
    ngx_uint_t         i, chunk, skip, order[3];
    ngx_connection_t   pc, sc[3];

    la = n >= 2 ? ngx_min((size_t) ((p[0] << 8) | p[1]), n - 2) : 0;
    a = p + ngx_min(n, 2);
    p = a + la;
    n -= ngx_min(n, 2) + la;

    lb = n >= 1 ? ngx_min((size_t) p[0], n - 1) : 0;
    b = p + ngx_min(n, 1);
    r = b + lb;
    n -= ngx_min(n, 1) + lb;

    chunk = flags >> 2;

    /* the session conn only carries the aggregate */
    fz_conn(&pc, NULL, NULL, 0, 0);

    fz_conn(&sc[0], &fd[0], a, la, chunk);
    fz_conn(&sc[1], &fd[1], b, lb, chunk);
    fz_conn(&sc[2], &fd[2], r, n, chunk);

    order[0] = (flags & 2) ? 1 : 0;
    order[1] = (flags & 2) ? 0 : 1;
    order[2] = 2;

    if (flags & 1) {
        order[2] = order[1];
        order[1] = order[0];
        order[0] = 2;
    }

    for (i = 0; i < 3; i++) {
        if (ngx_http_xngin_fuzz_h3_attach(&sc[order[i]], &pc, order[i] == 2)
            == NGX_OK)
        {
            fz_drain(&sc[order[i]]);
        }
    }

    fp = ngx_http_xngin_h2fp_get(&pc);
    skip = ngx_http_xngin_h2fp_skipped(&pc);

    if (fp) {
        fz_check_h3(fp);
    }

    res->data = out;
    res->len = ngx_snprintf(out, FZ_OUT, "%V %ui",
                            fp ? fp : &(ngx_str_t) ngx_string("NONE"), skip)
               - out;

    for (i = 0; i < 3; i++) {
        ngx_destroy_pool(sc[i].pool);
    }
    ngx_destroy_pool(pc.pool);
}


static void
fz_hpack(u_char *p, size_t n, ngx_str_t *res, u_char *out)
{
    ngx_connection_t  c;

    fz_conn(&c, NULL, NULL, 0, 0);
    ngx_http_xngin_fuzz_hpack(&c, p, n, res);

    /* FZ_ORD_MAX letters and the commas between them */
    if (!fz_list(res->data, res->len, ',', 'L')
        || res->len > 2 * FZ_ORD_MAX - 1)
    {
        abort();
    }

    res->len = ngx_cpymem(out, res->data, res->len) - out;
    res->data = out;

    if (res->len == 0) {
        ngx_str_set(res, "-");
    }

    ngx_destroy_pool(c.pool);
}


static void
fz_qpack(u_char *p, size_t n, ngx_uint_t trunc, ngx_str_t *res, u_char *out)
{
    ngx_str_t         *fp;
    ngx_connection_t   c;

    fz_conn(&c, NULL, NULL, 0, 0);
    fp = ngx_http_xngin_fuzz_qpack(&c, p, n, trunc & 1);

    if (fp == NULL || fp->len == 0) {
        abort();        /* a 1 KB pool never fails these allocs */
    }

    fz_check_h3(fp);

    res->len = ngx_cpymem(out, fp->data, fp->len) - out;
    res->data = out;

    ngx_destroy_pool(c.pool);
}


static void
fz_rt(u_char *p, size_t n, ngx_uint_t qpack)
{
    fz_rd_t           rd;
    fz_enc_t         *e;
    ngx_connection_t  c;

    fz_conn(&c, NULL, NULL, 0, 0);

    e = calloc(1, sizeof(fz_enc_t));
    if (e == NULL) {
        abort();
    }

    rd.p = p;
    rd.end = p + n;

    if (qpack & 1) {
        fz_rt_qpack(e, &rd, &c);
    } else {
        fz_rt_hpack(e, &rd, &c);
    }

    free(e);
    ngx_destroy_pool(c.pool);
}


static void
fz_huff(u_char *p, size_t n, ngx_str_t *res, u_char *out)
{
    u_char     *coded;
    size_t      cn, dl;
    ngx_int_t   rc, ref;

    coded = malloc(n * 4 + 1);
    if (coded == NULL) {
        abort();
    }

    /* round trip: the harness encodes, the module counts */
    cn = fz_huff_enc(p, n, coded);

    if (ngx_http_xngin_hpack_huffman_encode_len(p, n) != cn
        || ngx_http_xngin_hpack_huffman_decode_len(coded, cn, &dl) != NGX_OK
        || dl != n)
    {
        abort();
    }

    free(coded);

    /* the input as a coded string */
    rc = ngx_http_xngin_hpack_huffman_decode_len(p, n, &dl);
    ref = fz_huff_dec(p, n, &cn);

    if (rc != ref || (rc == NGX_OK && dl != cn)) {
        abort();
    }

    if (rc == NGX_OK) {
        res->len = ngx_snprintf(out, FZ_OUT, "%uz %uz", dl,
                       ngx_http_xngin_hpack_huffman_encode_len(p, n))
                   - out;
    } else {
        res->len = ngx_snprintf(out, FZ_OUT, "ERR %uz",
                       ngx_http_xngin_hpack_huffman_encode_len(p, n))
                   - out;
    }

    res->data = out;
}


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    u_char      *in, *p, out[FZ_OUT];
    size_t       n;
    ngx_str_t    res;
    ngx_uint_t   mode, arg;

    fz_init();
    fz_huff_init();

    if (size == 0) {
        return 0;
    }

    mode = data[0] % FZ_MODES;
    arg = size > 1 ? data[1] : 0;

    /* everything after the mode byte (and its argument byte), as an
       exact-size copy */
    n = size - 1;
    in = fz_copy(data + 1, n);
    p = in;

    if (mode != FZ_HPACK && mode != FZ_HUFF) {
        p = in + ngx_min(n, 1);
        n -= ngx_min(n, 1);
    }

    ngx_str_set(&res, "OK");

    switch (mode) {

    case FZ_H2:
        fz_h2(p, n, arg, &res, out);
        break;

    case FZ_H3:
        fz_h3(p, n, arg, &res, out);
        break;

    case FZ_HPACK:
        fz_hpack(p, n, &res, out);
        break;

    case FZ_QPACK:
        fz_qpack(p, n, arg, &res, out);
        break;

    case FZ_RT:
        fz_rt(p, n, arg);
        break;

    default:   /* FZ_HUFF */
        fz_huff(p, n, &res, out);
        break;
    }

    if (fz_print) {
        fz_print_result(data, size, (char *) res.data, res.len);
    }

    free(in);

    return 0;
}
