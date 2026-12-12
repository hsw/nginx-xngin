#include "ngx_http_xngin_module.h"


void
ngx_xnap_wbuf_init(ngx_xnap_wbuf_t *wb, ngx_pool_t *pool, size_t cap)
{
    wb->start = ngx_palloc(pool, cap);
    wb->pos = wb->start;
    wb->end = wb->start ? wb->start + cap : wb->start;
    wb->pool = pool;
    wb->err = (wb->start == NULL);
}


/* fixed-bounds wbuf: encodes into caller memory; writers fail instead
   of growing (pool == NULL is the marker) */
void
ngx_xnap_wbuf_init_fixed(ngx_xnap_wbuf_t *wb, u_char *start, u_char *end)
{
    wb->start = start;
    wb->pos = start;
    wb->end = end;
    wb->pool = NULL;
    wb->err = 0;
}


static ngx_int_t
ngx_xnap_wbuf_ensure(ngx_xnap_wbuf_t *wb, size_t n)
{
    size_t   size, used;
    u_char  *p;

    if (wb->err) {
        return NGX_ERROR;
    }

    if ((size_t) (wb->end - wb->pos) >= n) {
        return NGX_OK;
    }

    if (wb->pool == NULL) {
        wb->err = 1;
        return NGX_ERROR;   /* fixed buffer: no growth allowed */
    }

    used = wb->pos - wb->start;
    size = (wb->end - wb->start) * 2;

    while (size - used < n) {
        size *= 2;
    }

    p = ngx_palloc(wb->pool, size);
    if (p == NULL) {
        wb->err = 1;
        return NGX_ERROR;
    }

    ngx_memcpy(p, wb->start, used);
    wb->start = p;
    wb->pos = p + used;
    wb->end = p + size;

    return NGX_OK;
}


ngx_int_t
ngx_xnap_wbuf_u8(ngx_xnap_wbuf_t *wb, u_char b)
{
    if (ngx_xnap_wbuf_ensure(wb, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    *wb->pos++ = b;
    return NGX_OK;
}


ngx_int_t
ngx_xnap_wbuf_bytes(ngx_xnap_wbuf_t *wb, const void *p, size_t n)
{
    /* empty fields often have data == NULL; memcpy(NULL, 0) is UB */
    if (n == 0) {
        return NGX_OK;
    }

    if (ngx_xnap_wbuf_ensure(wb, n) != NGX_OK) {
        return NGX_ERROR;
    }

    wb->pos = ngx_cpymem(wb->pos, p, n);
    return NGX_OK;
}


size_t
ngx_xnap_varint_len(uint64_t v)
{
    size_t n = 1;

    while (v >= 0x80) {
        v >>= 7;
        n++;
    }

    return n;
}


ngx_int_t
ngx_xnap_wbuf_varint(ngx_xnap_wbuf_t *wb, uint64_t v)
{
    if (ngx_xnap_wbuf_ensure(wb, 10) != NGX_OK) {
        return NGX_ERROR;
    }

    while (v >= 0x80) {
        *wb->pos++ = (u_char) (v | 0x80);
        v >>= 7;
    }

    *wb->pos++ = (u_char) v;
    return NGX_OK;
}


ngx_int_t
ngx_xnap_wbuf_svarint(ngx_xnap_wbuf_t *wb, int64_t v)
{
    return ngx_xnap_wbuf_varint(wb, ((uint64_t) v << 1) ^ (uint64_t) (v >> 63));
}


ngx_int_t
ngx_xnap_wbuf_kv_name(ngx_xnap_wbuf_t *wb, const char *name)
{
    size_t len = ngx_strlen(name);

    if (ngx_xnap_wbuf_varint(wb, len) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_bytes(wb, name, len);
}


ngx_int_t
ngx_xnap_wbuf_kv_str(ngx_xnap_wbuf_t *wb, const char *name,
    const void *val, size_t len)
{
    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK
        || ngx_xnap_wbuf_u8(wb, XNAP_VT_STR) != NGX_OK
        || ngx_xnap_wbuf_varint(wb, len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_bytes(wb, val, len);
}


ngx_int_t
ngx_xnap_wbuf_kv_uint(ngx_xnap_wbuf_t *wb, const char *name, uint64_t v)
{
    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK
        || ngx_xnap_wbuf_u8(wb, XNAP_VT_UINT64) != NGX_OK)
    {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_varint(wb, v);
}


ngx_int_t
ngx_xnap_wbuf_kv_int(ngx_xnap_wbuf_t *wb, const char *name, int64_t v)
{
    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK
        || ngx_xnap_wbuf_u8(wb, XNAP_VT_INT64) != NGX_OK)
    {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_svarint(wb, v);
}


ngx_int_t
ngx_xnap_wbuf_kv_bool(ngx_xnap_wbuf_t *wb, const char *name, unsigned v)
{
    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_u8(wb, v ? XNAP_VT_TRUE : XNAP_VT_FALSE);
}


/* an IP address KV; NGX_DECLINED with nothing written for an address of
   another family (a unix-socket peer), so the caller leaves the field
   out */
ngx_int_t
ngx_xnap_wbuf_kv_ip(ngx_xnap_wbuf_t *wb, const char *name, struct sockaddr *sa)
{
    u_char       vt;
    size_t       len;
    const void  *addr;

    switch (sa->sa_family) {

    case AF_INET:
        vt = XNAP_VT_IPV4;
        addr = &((struct sockaddr_in *) sa)->sin_addr;
        len = 4;
        break;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        vt = XNAP_VT_IPV6;
        addr = &((struct sockaddr_in6 *) sa)->sin6_addr;
        len = 16;
        break;
#endif

    default:
        return NGX_DECLINED;
    }

    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK
        || ngx_xnap_wbuf_u8(wb, vt) != NGX_OK)
    {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_bytes(wb, addr, len);
}


/* ---------- reader ---------- */

uint64_t
ngx_xnap_rbuf_varint(ngx_xnap_rbuf_t *rb)
{
    uint64_t  v = 0;
    unsigned  shift = 0;
    u_char    b;

    while (rb->pos < rb->end && shift < 70) {
        b = *rb->pos++;
        v |= (uint64_t) (b & 0x7f) << shift;

        if (!(b & 0x80)) {
            return v;
        }

        shift += 7;
    }

    rb->err = 1;
    return 0;
}


int64_t
ngx_xnap_rbuf_svarint(ngx_xnap_rbuf_t *rb)
{
    uint64_t v = ngx_xnap_rbuf_varint(rb);

    return (int64_t) (v >> 1) ^ -(int64_t) (v & 1);
}


static ngx_int_t
ngx_xnap_rbuf_need(ngx_xnap_rbuf_t *rb, size_t n)
{
    if ((size_t) (rb->end - rb->pos) < n) {
        rb->err = 1;
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* same bound for wire-declared 64-bit lengths: compare BEFORE the
   size_t cast — on ILP32 a >4G varint must fail, not wrap to a small n */
static ngx_int_t
ngx_xnap_rbuf_need64(ngx_xnap_rbuf_t *rb, uint64_t n)
{
    if (n > (uint64_t) (rb->end - rb->pos)) {
        rb->err = 1;
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_xnap_rbuf_val(ngx_xnap_rbuf_t *rb, ngx_xnap_val_t *v)
{
    uint64_t n;

    if (ngx_xnap_rbuf_need(rb, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_memzero(v, sizeof(ngx_xnap_val_t));
    v->type = *rb->pos++;

    switch (v->type) {

    case XNAP_VT_NULL:
    case XNAP_VT_TRUE:
    case XNAP_VT_FALSE:
        return NGX_OK;

    case XNAP_VT_INT32:
    case XNAP_VT_INT64:
        v->i = ngx_xnap_rbuf_svarint(rb);
        return rb->err ? NGX_ERROR : NGX_OK;

    case XNAP_VT_UINT32:
    case XNAP_VT_UINT64:
        v->u = ngx_xnap_rbuf_varint(rb);
        return rb->err ? NGX_ERROR : NGX_OK;

    case XNAP_VT_IPV4:
        if (ngx_xnap_rbuf_need(rb, 4) != NGX_OK) {
            return NGX_ERROR;
        }
        v->s.data = rb->pos;
        v->s.len = 4;
        rb->pos += 4;
        return NGX_OK;

    case XNAP_VT_IPV6:
        if (ngx_xnap_rbuf_need(rb, 16) != NGX_OK) {
            return NGX_ERROR;
        }
        v->s.data = rb->pos;
        v->s.len = 16;
        rb->pos += 16;
        return NGX_OK;

    case XNAP_VT_STR:
    case XNAP_VT_BIN:
    case XNAP_VT_KVL:
        n = ngx_xnap_rbuf_varint(rb);
        if (rb->err || ngx_xnap_rbuf_need64(rb, n) != NGX_OK) {
            return NGX_ERROR;
        }
        v->s.data = rb->pos;
        v->s.len = (size_t) n;
        v->sub = rb->pos;
        v->sub_len = (size_t) n;
        rb->pos += n;
        return NGX_OK;

    case XNAP_VT_STRLIST:
        n = ngx_xnap_rbuf_varint(rb);  /* count */
        if (rb->err) {
            return NGX_ERROR;
        }
        v->u = n;
        v->sub = rb->pos;
        /* validate + measure */
        {
            ngx_xnap_rbuf_t  tmp;
            ngx_str_t        s;
            uint64_t         i;

            tmp.pos = rb->pos;
            tmp.end = rb->end;
            tmp.err = 0;

            for (i = 0; i < n; i++) {
                if (ngx_xnap_rbuf_strlist_next(&tmp, &s) != NGX_OK) {
                    rb->err = 1;
                    return NGX_ERROR;
                }
            }

            v->sub_len = tmp.pos - rb->pos;
            rb->pos = tmp.pos;
        }
        return NGX_OK;

    default:
        /* a reserved tag: a type this engine does not know, framed as
           STR/BIN are (SPEC §2.2).  The value is stepped over and left
           zero; the caller skips the entry by its type */
        n = ngx_xnap_rbuf_varint(rb);
        if (rb->err || ngx_xnap_rbuf_need64(rb, n) != NGX_OK) {
            return NGX_ERROR;
        }
        rb->pos += n;
        return NGX_OK;
    }
}


ngx_int_t
ngx_xnap_rbuf_kv(ngx_xnap_rbuf_t *rb, ngx_str_t *name, ngx_xnap_val_t *v)
{
    uint64_t n;

    if (rb->pos >= rb->end) {
        return NGX_DECLINED;   /* no more entries */
    }

    n = ngx_xnap_rbuf_varint(rb);
    if (rb->err || ngx_xnap_rbuf_need64(rb, n) != NGX_OK) {
        return NGX_ERROR;
    }

    name->data = rb->pos;
    name->len = (size_t) n;
    rb->pos += n;

    return ngx_xnap_rbuf_val(rb, v);
}


/* an entry of a reserved type (SPEC §2.2): its value was stepped over
   and left zero, so a parser that dispatches by name must skip it
   before the name is looked at */
ngx_uint_t
ngx_xnap_kv_reserved(ngx_log_t *log, ngx_str_t *name, ngx_xnap_val_t *v)
{
    if (!XNAP_VT_RESERVED(v->type)) {
        return 0;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                   "xngin: KV entry \"%V\" of unknown type 0x%02xd "
                   "skipped", name, (int) v->type);

    return 1;
}


/*
 * VERDICT fields (SPEC §4.3): each name with the value types it counts
 * as.  The decoder fills v.s for STR, BIN, KVL, IPV4 and IPV6 and v.u
 * for UINT and a STRLIST's item count, so only the type tells what the
 * agent sent.  The request, response and async-log parsers all look a
 * field up here and apply it by id; what a field does stays theirs
 */
#define XNAP_VT_M(t)        (1u << (t))
#define XNAP_VM_STRING      (XNAP_VT_M(XNAP_VT_STR) | XNAP_VT_M(XNAP_VT_BIN))
#define XNAP_VM_INT         (XNAP_VT_M(XNAP_VT_INT32)                        \
                             | XNAP_VT_M(XNAP_VT_INT64))
#define XNAP_VM_UINT        (XNAP_VT_M(XNAP_VT_UINT32)                       \
                             | XNAP_VT_M(XNAP_VT_UINT64))
#define XNAP_VM_BOOL        (XNAP_VT_M(XNAP_VT_TRUE) | XNAP_VT_M(XNAP_VT_FALSE))

typedef struct {
    ngx_str_t   name;
    ngx_uint_t  id;
    uint32_t    types;
} ngx_xnap_vfield_t;

static ngx_xnap_vfield_t  ngx_xnap_vfields[] = {
    { ngx_string("action"),        XNAP_VF_ACTION,        XNAP_VM_STRING },
    { ngx_string("status"),        XNAP_VF_STATUS,        XNAP_VM_INT },
    { ngx_string("body"),          XNAP_VF_BODY,          XNAP_VM_STRING },
    { ngx_string("content-type"),  XNAP_VF_CONTENT_TYPE,  XNAP_VM_STRING },
    { ngx_string("location"),      XNAP_VF_LOCATION,      XNAP_VM_STRING },
    { ngx_string("hdr-set"),       XNAP_VF_HDR_SET,
      XNAP_VT_M(XNAP_VT_KVL) },
    { ngx_string("hdr-unset"),     XNAP_VF_HDR_UNSET,
      XNAP_VT_M(XNAP_VT_STRLIST) },
    { ngx_string("req-body"),      XNAP_VF_REQ_BODY,      XNAP_VM_STRING },
    { ngx_string("res-hdr-set"),   XNAP_VF_RES_HDR_SET,
      XNAP_VT_M(XNAP_VT_KVL) },
    { ngx_string("res-hdr-unset"), XNAP_VF_RES_HDR_UNSET,
      XNAP_VT_M(XNAP_VT_STRLIST) },
    { ngx_string("res-body"),      XNAP_VF_RES_BODY,      XNAP_VM_STRING },
    { ngx_string("vars"),          XNAP_VF_VARS,
      XNAP_VT_M(XNAP_VT_KVL) },
    { ngx_string("cache-key"),     XNAP_VF_CACHE_KEY,     XNAP_VM_STRING },
    { ngx_string("cache-ttl"),     XNAP_VF_CACHE_TTL,     XNAP_VM_UINT },
    { ngx_string("reason"),        XNAP_VF_REASON,        XNAP_VM_STRING },
    { ngx_string("score"),         XNAP_VF_SCORE,         XNAP_VM_INT },
    { ngx_string("body-stream"),   XNAP_VF_BODY_STREAM,
      XNAP_VM_BOOL | XNAP_VM_UINT },
    { ngx_string("req-uri"),       XNAP_VF_REQ_URI,       XNAP_VM_STRING },
    { ngx_string("req-args"),      XNAP_VF_REQ_ARGS,      XNAP_VM_STRING },
};


/*
 * The id of a VERDICT entry, or XNAP_VF_NONE when it is to be skipped:
 * a name the table does not know, a value of a reserved type, or a
 * known field of another type than its own.  A skipped entry neither
 * sets nor clears its field, so an earlier entry of the same name
 * stands (duplicates are legal)
 */
ngx_uint_t
ngx_xnap_verdict_field(ngx_log_t *log, ngx_str_t *name, ngx_xnap_val_t *v)
{
    ngx_uint_t          i;
    ngx_xnap_vfield_t  *f;

    if (ngx_xnap_kv_reserved(log, name, v)) {
        return XNAP_VF_NONE;
    }

    for (i = 0; i < sizeof(ngx_xnap_vfields) / sizeof(ngx_xnap_vfields[0]);
         i++)
    {
        f = &ngx_xnap_vfields[i];

        if (f->name.len != name->len
            || ngx_memcmp(f->name.data, name->data, name->len) != 0)
        {
            continue;
        }

        if (f->types & XNAP_VT_M(v->type)) {
            return f->id;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "xngin: verdict field \"%V\" of type 0x%02xd "
                       "skipped", name, (int) v->type);

        return XNAP_VF_NONE;
    }

    return XNAP_VF_NONE;
}


/* a verdict's action (a string-typed `action` entry) as one of the
   three the engine knows, XNAP_ACT_NONE for any other value */
ngx_uint_t
ngx_xnap_action(ngx_str_t *a)
{
    if (a->len == 5 && ngx_memcmp(a->data, "allow", 5) == 0) {
        return XNAP_ACT_ALLOW;
    }
    if (a->len == 4 && ngx_memcmp(a->data, "deny", 4) == 0) {
        return XNAP_ACT_DENY;
    }
    if (a->len == 8 && ngx_memcmp(a->data, "redirect", 8) == 0) {
        return XNAP_ACT_REDIRECT;
    }
    return XNAP_ACT_NONE;
}


/* $xngin_action for a known action: the engine's own copy of the name,
   never the agent's bytes; empty for XNAP_ACT_NONE */
ngx_str_t *
ngx_xnap_action_name(ngx_uint_t act)
{
    static ngx_str_t  names[] = {
        ngx_null_string,
        ngx_string("allow"),
        ngx_string("deny"),
        ngx_string("redirect"),
    };

    return &names[act <= XNAP_ACT_REDIRECT ? act : XNAP_ACT_NONE];
}


ngx_int_t
ngx_xnap_rbuf_strlist_next(ngx_xnap_rbuf_t *rb, ngx_str_t *s)
{
    uint64_t n;

    n = ngx_xnap_rbuf_varint(rb);
    if (rb->err || ngx_xnap_rbuf_need64(rb, n) != NGX_OK) {
        return NGX_ERROR;
    }

    s->data = rb->pos;
    s->len = (size_t) n;
    rb->pos += n;

    return NGX_OK;
}


/*
 * Walk a KV payload and every KVL in it.  NGX_ERROR: a KVL nested
 * deeper than XNAP_MAX_KVL_DEPTH, a top-level KVL value being level 1
 * (SPEC §3.2).  NGX_DECLINED: an entry does not decode, at any level.
 * The walk keeps an explicit stack of parent ends instead of
 * recursing.  An entry that does not decode ends the walk of its KVL
 * (or of the payload) but not of the parent, so the depth found is the
 * same whether or not some entry is malformed.
 */

ngx_int_t
ngx_xnap_kv_check(u_char *payload, size_t len)
{
    u_char           *ends[XNAP_MAX_KVL_DEPTH];
    ngx_int_t         rc;
    ngx_str_t         name;
    ngx_uint_t        depth, bad;
    ngx_xnap_val_t    v;
    ngx_xnap_rbuf_t   rb;

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    depth = 0;   /* KVLs enclosing the entries rb walks */
    bad = 0;

    for ( ;; ) {

        rc = ngx_xnap_rbuf_kv(&rb, &name, &v);

        if (rc == NGX_OK) {

            if (v.type != XNAP_VT_KVL) {
                continue;
            }

            if (depth == XNAP_MAX_KVL_DEPTH) {
                return NGX_ERROR;
            }

            /* rb.pos is already past the child: resume there later */
            ends[depth++] = rb.end;
            rb.pos = v.sub;
            rb.end = v.sub + v.sub_len;
            continue;
        }

        /* end of this KVL, or an entry that does not decode */

        if (rc == NGX_ERROR) {
            bad = 1;
        }

        if (depth == 0) {
            return bad ? NGX_DECLINED : NGX_OK;
        }

        rb.pos = rb.end;
        rb.end = ends[--depth];
        rb.err = 0;
    }
}
