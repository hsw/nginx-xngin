/*
 * JA4H — per-request HTTP fingerprint (FoxIO technical_details/JA4H.md):
 *   a  = method(2) + version(2) + cookie c/n + referer r/n
 *        + header count(2) + accept-language(4)
 *   b  = sha12 of comma-joined header names in wire order
 *        (cookie/referer excluded — they flag in _a instead)
 *   c  = sha12 of comma-joined cookie names, sorted by name
 *   d  = sha12 of comma-joined cookie name=value pairs, same sort
 * Computed at NOTIFY-build time from r->headers_in, which preserves
 * wire order for h1/h2/h3 — no capture machinery needed.
 */

#include "ngx_ssl_fingerprint.h"

#include <ngx_http.h>

#if (NGX_SSL)

#include <openssl/evp.h>
#include <ctype.h>


#define NGX_SSL_FP_JA4H_FP_LEN   (12 + 1 + 12 + 1 + 12 + 1 + 12)
#define NGX_SSL_FP_JA4H_COOKIE_MAX  256    /* cookie fields hashed into c/d */


typedef struct {
    ngx_str_t   pair;      /* name[=value] */
    size_t      name_len;  /* name portion before '=' */
} ngx_ssl_fp_ja4h_ck_t;


/* method → 2-char code; unknown methods that still parse map to "00" */
static const struct {
    const char *name;
    u_char      code[2];
} ngx_ssl_fp_ja4h_methods[] = {
    { "ACL",               { 'a', 'c' } },
    { "BASELINE-CONTROL",  { 'b', 'a' } },
    { "BIND",              { 'b', 'i' } },
    { "CHECKIN",           { 'c', 'n' } },
    { "CHECKOUT",          { 'c', 't' } },
    { "CONNECT",           { 'c', 'o' } },
    { "COPY",              { 'c', 'y' } },
    { "DELETE",            { 'd', 'e' } },
    { "GET",               { 'g', 'e' } },
    { "HEAD",              { 'h', 'e' } },
    { "LABEL",             { 'l', 'a' } },
    { "LINK",              { 'l', 'i' } },
    { "LOCK",              { 'l', 'o' } },
    { "MERGE",             { 'm', 'e' } },
    { "MKACTIVITY",        { 'm', 'a' } },
    { "MKCALENDAR",        { 'm', 'c' } },
    { "MKCOL",             { 'm', 'l' } },
    { "MKREDIRECTREF",     { 'm', 'r' } },
    { "MKWORKSPACE",       { 'm', 'w' } },
    { "MOVE",              { 'm', 'o' } },
    { "M-SEARCH",          { 'm', 's' } },
    { "NOTIFY",            { 'n', 'o' } },
    { "OPTIONS",           { 'o', 'p' } },
    { "PATCH",             { 'p', 'a' } },
    { "POST",              { 'p', 'o' } },
    { "PRI",               { 'p', 'r' } },
    { "PROPFIND",          { 'p', 'f' } },
    { "PROPPATCH",         { 'p', 'p' } },
    { "PURGE",             { 'p', 'r' } },
    { "PUT",               { 'p', 'u' } },
    { "REBIND",            { 'r', 'b' } },
    { "REPORT",            { 'r', 'p' } },
    { "SEARCH",            { 's', 'e' } },
    { "SUBSCRIBE",         { 's', 'u' } },
    { "TRACE",             { 't', 'r' } },
    { "UNBIND",            { 'u', 'b' } },
    { "UNCHECKOUT",        { 'u', 'c' } },
    { "UNLINK",            { 'u', 'i' } },
    { "UNLOCK",            { 'u', 'o' } },
    { "UNSUBSCRIBE",       { 'u', 'n' } },
    { "UPDATE",            { 'u', 'p' } },
    { "UPDATEREDIRECTREF", { 'u', 'r' } },
    { "VERSION-CONTROL",   { 'v', 'e' } },
};


static void
ngx_ssl_fp_ja4h_sha12(const u_char *data, size_t len, u_char out[13])
{
    static const char   hex[] = "0123456789abcdef";
    static EVP_MD      *md;
    static EVP_MD_CTX  *mdctx;
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    static int          fetch_tried;
#endif
    u_char        digest[SHA256_DIGEST_LENGTH];
    unsigned int  dlen = SHA256_DIGEST_LENGTH;
    size_t        i;

    if (len == 0) {
        ngx_memcpy(out, "000000000000", 13);
        return;
    }

    /* EVP_Digest(EVP_sha256()) pays an implicit provider fetch plus a
       ctx alloc on every call under OpenSSL 3 — fetch the MD once per
       worker and reuse the ctx (workers are single-threaded).  <3.0,
       LibreSSL, BoringSSL/AWS-LC have no provider model (and no
       EVP_MD_fetch symbol); EVP_sha256() stays the fallback there. */
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    if (!fetch_tried) {
        fetch_tried = 1;
        md = EVP_MD_fetch(NULL, "SHA2-256", NULL);
    }
#endif
    if (mdctx == NULL) {
        mdctx = EVP_MD_CTX_new();
    }

    if (mdctx) {
        (void) EVP_DigestInit_ex(mdctx, md ? md : EVP_sha256(), NULL);
        (void) EVP_DigestUpdate(mdctx, data, len);
        (void) EVP_DigestFinal_ex(mdctx, digest, &dlen);
    } else {
        EVP_Digest(data, len, digest, &dlen,
                   md ? md : EVP_sha256(), NULL);
    }

    for (i = 0; i < 6; i++) {
        out[i * 2]     = (u_char) hex[(digest[i] >> 4) & 0x0f];
        out[i * 2 + 1] = (u_char) hex[digest[i] & 0x0f];
    }
    out[12] = '\0';
}


static ngx_uint_t
ngx_ssl_fp_ja4h_is_cr(ngx_table_elt_t *h)
{
    if (h->key.len == sizeof("cookie") - 1
        && ngx_strncasecmp(h->key.data, (u_char *) "cookie",
                           sizeof("cookie") - 1) == 0)
    {
        return 1;
    }

    if (h->key.len == sizeof("referer") - 1
        && ngx_strncasecmp(h->key.data, (u_char *) "referer",
                           sizeof("referer") - 1) == 0)
    {
        return 1;
    }

    return 0;
}


/* first 4 chars of the primary Accept-Language tag: letters lowercase,
   any other byte (digits included) becomes two lowercase hex digits so
   they can't be confused with hex nibbles; ' ' and '-' are skipped,
   ',' / ';' terminate; right-padded with '0' */
static void
ngx_ssl_fp_ja4h_lang(ngx_str_t *val, u_char out[4])
{
    static const u_char hex[] = "0123456789abcdef";
    size_t  i, n;

    ngx_memcpy(out, "0000", 4);

    for (i = 0, n = 0; n < 4 && i < val->len; i++) {
        u_char c = val->data[i];

        if (c == ',' || c == ';') {
            break;
        }

        if (c == '-' || c == ' ' || c == '\t' || c == '\n' || c == '\r'
            || c == '\f' || c == '\v')
        {
            continue;
        }

        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            out[n++] = (u_char) ngx_tolower(c);
            continue;
        }

        if (n < 4) {
            out[n++] = (u_char) hex[(c >> 4) & 0x0f];
        }
        if (n < 4) {
            out[n++] = (u_char) hex[c & 0x0f];
        }
    }
}




/* nginx 1.23 reworked repeated headers from arrays into linked lists;
   walk either representation as a sequence of Cookie header values */
typedef ngx_int_t (*ngx_ssl_fp_ja4h_cookie_pt)(void *data, u_char *start,
    u_char *end);

static ngx_int_t
ngx_ssl_fp_ja4h_cookie_headers(ngx_http_request_t *r,
    ngx_ssl_fp_ja4h_cookie_pt cb, void *data)
{
#if (NGX_SSL_FP_NGX_API >= 1023000)
    ngx_table_elt_t  *ck;

    for (ck = r->headers_in.cookie; ck; ck = ck->next) {
        if (cb(data, ck->value.data, ck->value.data + ck->value.len)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }
#else
    ngx_uint_t        i;
    ngx_table_elt_t  **ck;

    if (r->headers_in.cookies.elts == NULL) {
        return NGX_OK;
    }

    ck = r->headers_in.cookies.elts;
    for (i = 0; i < r->headers_in.cookies.nelts; i++) {
        if (cb(data, ck[i]->value.data, ck[i]->value.data + ck[i]->value.len)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }
#endif

    return NGX_OK;
}


static ngx_uint_t
ngx_ssl_fp_ja4h_has_cookie(ngx_http_request_t *r)
{
#if (NGX_SSL_FP_NGX_API >= 1023000)
    return r->headers_in.cookie != NULL;
#else
    return r->headers_in.cookies.nelts != 0;
#endif
}


/* cookies are split on ';' with leading whitespace trimmed; a field
   with no '=' has the whole text as its name */
static ngx_int_t
ngx_ssl_fp_ja4h_cookie(ngx_pool_t *pool, ngx_array_t *list,
    u_char *start, u_char *end, size_t *fields_len, size_t *pairs_len)
{
    ngx_ssl_fp_ja4h_ck_t  *item;
    u_char                    *eq;

    if (list->nelts >= NGX_SSL_FP_JA4H_COOKIE_MAX) {
        return NGX_OK;          /* past the cap: the first fields only */
    }

    while (start < end && isspace(*start)) {
        start++;
    }

    item = ngx_array_push(list);
    if (item == NULL) {
        return NGX_ERROR;
    }

    item->pair.len = end - start;
    item->pair.data = start;

    eq = ngx_strlchr(start, end, '=');
    item->name_len = eq ? (size_t) (eq - start) : item->pair.len;

    *fields_len += item->name_len + 1;
    *pairs_len += item->pair.len + 1;

    return NGX_OK;
}


/* sort by the cookie NAME, not the full pair: "a-b=1; a=2" → "a,a-b"
   ('-' sorts before '=') */
static int ngx_libc_cdecl
ngx_ssl_fp_ja4h_cmp(const void *one, const void *two)
{
    const ngx_ssl_fp_ja4h_ck_t  *a = one;
    const ngx_ssl_fp_ja4h_ck_t  *b = two;
    size_t  n;
    int     rc;

    n = ngx_min(a->name_len, b->name_len);
    rc = ngx_strncmp(a->pair.data, b->pair.data, n);
    if (rc != 0) {
        return rc;
    }

    return (a->name_len > b->name_len) - (a->name_len < b->name_len);
}


typedef struct {
    ngx_uint_t  n;
} ngx_ssl_fp_ja4h_count_t;

static ngx_int_t
ngx_ssl_fp_ja4h_count_cookie(void *data, u_char *start, u_char *end)
{
    ngx_ssl_fp_ja4h_count_t  *count = data;
    u_char                   *p;

    count->n++;
    for (p = start; p < end; p++) {
        count->n += (*p == ';');
    }

    return NGX_OK;
}


typedef struct {
    ngx_http_request_t  *r;
    ngx_array_t         *list;
    size_t               fields_len;
    size_t               pairs_len;
} ngx_ssl_fp_ja4h_cookies_t;

static ngx_int_t
ngx_ssl_fp_ja4h_cookie_header(void *data, u_char *start, u_char *end)
{
    ngx_ssl_fp_ja4h_cookies_t  *cookies = data;
    u_char                     *p, *field;

    field = start;
    for (p = start; p < end; p++) {
        if (*p == ';') {
            if (ngx_ssl_fp_ja4h_cookie(cookies->r->pool, cookies->list,
                                       field, p, &cookies->fields_len,
                                       &cookies->pairs_len)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            field = p + 1;
        }
    }

    return ngx_ssl_fp_ja4h_cookie(cookies->r->pool, cookies->list,
                                  field, end, &cookies->fields_len,
                                  &cookies->pairs_len);
}


ngx_int_t
ngx_ssl_fp_ja4h(ngx_http_request_t *r, ngx_str_t *fp, ngx_str_t *raw)
{
    ngx_list_part_t           *part;
    ngx_table_elt_t           *h, *lang;
    ngx_ssl_fp_ja4h_ck_t  *items;
    ngx_array_t               *list;
    ngx_uint_t                 i, n_headers, nck;
    size_t                     hn_len, cf_len, cp_len, len;
    u_char                     a[12], *p, *start, *end;
    u_char                     bh[13], ch[13], dh[13];
    ngx_str_t                  hn, cf, cp;
    ngx_ssl_fp_ja4h_count_t    count;
    ngx_ssl_fp_ja4h_cookies_t  cookies;

    fp->data = NULL;
    fp->len = 0;
    if (raw) {
        raw->data = NULL;
        raw->len = 0;
    }

    /* ---- JA4H_a ---- */

    a[0] = '0';
    a[1] = '0';
    for (i = 0;
         i < sizeof(ngx_ssl_fp_ja4h_methods)
             / sizeof(ngx_ssl_fp_ja4h_methods[0]);
         i++)
    {
        size_t nl = ngx_strlen(ngx_ssl_fp_ja4h_methods[i].name);
        if (r->method_name.len == nl
            && ngx_strncasecmp(r->method_name.data,
                               (u_char *) ngx_ssl_fp_ja4h_methods[i].name,
                               nl) == 0)
        {
            a[0] = ngx_ssl_fp_ja4h_methods[i].code[0];
            a[1] = ngx_ssl_fp_ja4h_methods[i].code[1];
            break;
        }
    }

    a[2] = (u_char) ('0' + r->http_version / 1000);
    /* minor is one digit: a version like HTTP/1.10 would smear ':'
       ('0'+10) into the fingerprint — clamp it */
    a[3] = (u_char) ('0' + ngx_min(r->http_version % 1000, 9));
    a[4] = ngx_ssl_fp_ja4h_has_cookie(r) ? 'c' : 'n';
    a[5] = r->headers_in.referer ? 'r' : 'n';

    n_headers = 0;
    hn_len = 0;
    lang = NULL;
    part = &r->headers_in.headers.part;
    h = part->elts;
    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (ngx_ssl_fp_ja4h_is_cr(&h[i])) {
            continue;
        }
        /* nginx has no dedicated accept_language slot — spot the first
           one in the wire-order walk.  JA4H digests lowercased names
           (h1 keys arrive in wire case; use lowcase_key) */
        if (lang == NULL && h[i].key.len == 15
            && ngx_strncasecmp(h[i].key.data, (u_char *) "accept-language",
                               15) == 0)
        {
            lang = &h[i];
        }
        n_headers++;
        hn_len += h[i].key.len + 1;
    }

    i = (n_headers > 99) ? 99 : n_headers;
    a[6] = (u_char) ('0' + i / 10);
    a[7] = (u_char) ('0' + i % 10);

    if (lang) {
        ngx_ssl_fp_ja4h_lang(&lang->value, a + 8);
    } else {
        ngx_memcpy(a + 8, "0000", 4);
    }

    /* ---- JA4H_b: header names, wire order ---- */

    hn.data = ngx_pnalloc(r->pool, hn_len + 1);
    if (hn.data == NULL) {
        return NGX_ERROR;
    }

    p = hn.data;
    part = &r->headers_in.headers.part;
    h = part->elts;
    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (ngx_ssl_fp_ja4h_is_cr(&h[i])) {
            continue;
        }
        if (p != hn.data) {
            *p++ = ',';
        }
        {
            u_char *name = h[i].lowcase_key ? h[i].lowcase_key
                                          : h[i].key.data;
            p = ngx_cpymem(p, name, h[i].key.len);
        }
    }
    hn.len = p - hn.data;
    *p = '\0';

    /* ---- JA4H_c / JA4H_d: sorted cookie names / name=value pairs ---- */

    cf_len = 0;
    cp_len = 0;

    /* the field count is client-controlled (a Cookie of ';' is one field
       per byte): cap it, and size the array once instead of doubling.
       Past the cap JA4H_c/d cover the first NGX_SSL_FP_JA4H_COOKIE_MAX fields
       in wire order */
    count.n = 0;
    if (ngx_ssl_fp_ja4h_cookie_headers(r, ngx_ssl_fp_ja4h_count_cookie,
                                       &count)
        != NGX_OK)
    {
        return NGX_ERROR;
    }
    nck = ngx_min(count.n, NGX_SSL_FP_JA4H_COOKIE_MAX);

    list = ngx_array_create(r->pool, nck ? nck : 1,
                            sizeof(ngx_ssl_fp_ja4h_ck_t));
    if (list == NULL) {
        return NGX_ERROR;
    }

    cookies.r = r;
    cookies.list = list;
    cookies.fields_len = 0;
    cookies.pairs_len = 0;
    if (ngx_ssl_fp_ja4h_cookie_headers(r, ngx_ssl_fp_ja4h_cookie_header,
                                       &cookies)
        != NGX_OK)
    {
        return NGX_ERROR;
    }
    cf_len = cookies.fields_len;
    cp_len = cookies.pairs_len;

    ngx_qsort(list->elts, list->nelts, sizeof(ngx_ssl_fp_ja4h_ck_t),
              ngx_ssl_fp_ja4h_cmp);

    cf.data = ngx_pnalloc(r->pool, cf_len + 1);
    cp.data = ngx_pnalloc(r->pool, cp_len + 1);
    if (cf.data == NULL || cp.data == NULL) {
        return NGX_ERROR;
    }

    items = list->elts;
    p = cf.data;
    end = cp.data;
    for (i = 0; i < list->nelts; i++) {
        if (p != cf.data) {
            *p++ = ',';
        }
        p = ngx_cpymem(p, items[i].pair.data, items[i].name_len);

        if (end != cp.data) {
            *end++ = ',';
        }
        end = ngx_cpymem(end, items[i].pair.data, items[i].pair.len);
    }
    cf.len = p - cf.data;
    *p = '\0';
    cp.len = end - cp.data;
    *end = '\0';

    ngx_ssl_fp_ja4h_sha12(hn.data, hn.len, bh);
    ngx_ssl_fp_ja4h_sha12(cf.data, cf.len, ch);
    ngx_ssl_fp_ja4h_sha12(cp.data, cp.len, dh);

    /* ---- emit ---- */

    fp->data = ngx_pnalloc(r->pool, NGX_SSL_FP_JA4H_FP_LEN + 1);
    if (fp->data == NULL) {
        return NGX_ERROR;
    }
    p = ngx_cpymem(fp->data, a, 12);
    *p++ = '_';
    p = ngx_cpymem(p, bh, 12);
    *p++ = '_';
    p = ngx_cpymem(p, ch, 12);
    *p++ = '_';
    p = ngx_cpymem(p, dh, 12);
    *p = '\0';
    fp->len = p - fp->data;

    if (raw) {
        /* the standalone module has no header include/exclude gate:
           raw is the main module's unfiltered default */
        size_t rb_len = 0;

        part = &r->headers_in.headers.part;
        h = part->elts;
        for (i = 0; /* void */; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }
                part = part->next;
                h = part->elts;
                i = 0;
            }
            if (ngx_ssl_fp_ja4h_is_cr(&h[i])) {
                continue;
            }
            rb_len += h[i].key.len + 1;
        }

        len = 12 + 1 + (rb_len ? rb_len - 1 : 0) + 1 + cf.len
              + 1 + cp.len;
        raw->data = ngx_pnalloc(r->pool, len + 1);
        if (raw->data == NULL) {
            return NGX_ERROR;
        }

        p = ngx_cpymem(raw->data, a, 12);
        *p++ = '_';

        start = p;
        part = &r->headers_in.headers.part;
        h = part->elts;
        for (i = 0; /* void */; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }
                part = part->next;
                h = part->elts;
                i = 0;
            }
            if (ngx_ssl_fp_ja4h_is_cr(&h[i])) {
                continue;
            }
            if (p != start) {
                *p++ = ',';
            }
            {
                u_char *name = h[i].lowcase_key ? h[i].lowcase_key
                                              : h[i].key.data;
                p = ngx_cpymem(p, name, h[i].key.len);
            }
        }

        *p++ = '_';
        p = ngx_cpymem(p, cf.data, cf.len);
        *p++ = '_';
        p = ngx_cpymem(p, cp.data, cp.len);
        *p = '\0';
        raw->len = p - raw->data;
    }

    return NGX_OK;
}

#else  /* !(NGX_SSL) */

/* no OpenSSL in this build: JA4H is disabled, the ja4h/ja4h-raw NOTIFY
   fields are simply absent (emit guards on ja4h.len) */
ngx_int_t
ngx_ssl_fp_ja4h(ngx_http_request_t *r, ngx_str_t *fp, ngx_str_t *raw)
{
    return NGX_DECLINED;
}

#endif /* NGX_SSL */
