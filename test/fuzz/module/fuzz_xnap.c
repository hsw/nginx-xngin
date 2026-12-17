/*
 * XNAP harness: the agent-frame payload decoder of
 * ngx_http_xngin_proto.c (varints, typed values, KV entries, nested
 * KVLs and STRLISTs, the KVL depth check, VERDICT field and action
 * lookup) over bytes an agent sends.
 *
 * The first input byte picks the mode (byte % 3), the rest is:
 *
 *   0 kv      a KV payload, as a frame's payload follows its header:
 *             walked entry by entry with ngx_xnap_rbuf_kv, KVL values
 *             descended (an entry that does not decode ends its level,
 *             not the parent's), STRLIST items read, top-level entries
 *             looked up as VERDICT fields
 *   1 value   one typed value (ngx_xnap_rbuf_val), then its contents
 *   2 varint  varints to the end (ngx_xnap_rbuf_varint, and
 *             ngx_xnap_rbuf_svarint over the same bytes)
 *
 * Beyond ASan/UBSan it checks that ngx_xnap_kv_check, the iterative
 * walk the conn runs before any parser, agrees with the recursive one
 * here: NGX_ERROR exactly when a KVL sits deeper than
 * XNAP_MAX_KVL_DEPTH, else NGX_DECLINED exactly when an entry at some
 * level does not decode; that a VERDICT field is never one of a
 * reserved type; and that a known action reads back as its name.
 *
 * With XNGIN_FUZZ_PRINT=1 each input prints "<hex>\t<rendering>",
 * which xnap_diff.py compares with the same rendering built on
 * test/harness/xnap.py's reader.  Rendering: n t f, i<int64>,
 * u<uint64>, 4<hex> 6<hex>, s<hex> b<hex>, {<entries>} or {!D} (too
 * deep), [<hex>,...], r<tag> (a reserved type, stepped over); an entry
 * is <name hex>=<value>, entries are ';'-joined, !E marks where a
 * level stopped on bytes that do not decode; a value read alone is
 * followed by +<bytes left>.
 */

#include "fz_common.h"
#include "ngx_http_xngin_module.h"


#define FZ_KV      0
#define FZ_VALUE   1
#define FZ_VARINT  2
#define FZ_MODES   3


typedef struct {
    u_char      *start;
    u_char      *pos;
    u_char      *end;
    ngx_uint_t   deep;
    ngx_uint_t   bad;
    ngx_log_t   *log;
} fz_out_t;


static void
fz_put(fz_out_t *o, const char *s, size_t n)
{
    if ((size_t) (o->end - o->pos) < n) {
        abort();            /* sized for the worst case below */
    }

    o->pos = ngx_cpymem(o->pos, s, n);
}


static void
fz_hex(fz_out_t *o, u_char *p, size_t n)
{
    if ((size_t) (o->end - o->pos) < 2 * n) {
        abort();
    }

    o->pos = ngx_hex_dump(o->pos, p, n);
}


static void
fz_fmt_u(fz_out_t *o, char tag, uint64_t v)
{
    u_char   tmp[32];
    u_char  *p = tmp;

    if (tag) {
        *p++ = tag;
    }

    fz_put(o, (char *) tmp, ngx_sprintf(p, "%uL", v) - tmp);
}


static void fz_entries(fz_out_t *o, u_char *p, u_char *end,
    ngx_uint_t depth, ngx_uint_t top);


static void
fz_value(fz_out_t *o, ngx_xnap_val_t *v, ngx_uint_t depth)
{
    u_char           tmp[32];
    uint64_t         i;
    ngx_str_t        s;
    ngx_xnap_rbuf_t  rb;

    switch (v->type) {

    case XNAP_VT_NULL:
        fz_put(o, "n", 1);
        return;

    case XNAP_VT_TRUE:
        fz_put(o, "t", 1);
        return;

    case XNAP_VT_FALSE:
        fz_put(o, "f", 1);
        return;

    case XNAP_VT_INT32:
    case XNAP_VT_INT64:
        /* sign and magnitude: %L negates, which overflows at
           INT64_MIN */
        if (v->i < 0) {
            fz_put(o, "i-", 2);
            fz_fmt_u(o, 0, (uint64_t) -(v->i + 1) + 1);
        } else {
            fz_fmt_u(o, 'i', (uint64_t) v->i);
        }
        return;

    case XNAP_VT_UINT32:
    case XNAP_VT_UINT64:
        fz_fmt_u(o, 'u', v->u);
        return;

    case XNAP_VT_IPV4:
    case XNAP_VT_IPV6:
        fz_put(o, v->type == XNAP_VT_IPV4 ? "4" : "6", 1);
        fz_hex(o, v->s.data, v->s.len);
        return;

    case XNAP_VT_STR:
    case XNAP_VT_BIN:
        if (v->sub != v->s.data || v->sub_len != v->s.len) {
            abort();
        }
        fz_put(o, v->type == XNAP_VT_STR ? "s" : "b", 1);
        fz_hex(o, v->s.data, v->s.len);
        return;

    case XNAP_VT_KVL:
        if (depth == XNAP_MAX_KVL_DEPTH) {
            fz_put(o, "{!D}", 4);
            o->deep = 1;
            return;
        }
        fz_put(o, "{", 1);
        fz_entries(o, v->sub, v->sub + v->sub_len, depth + 1, 0);
        fz_put(o, "}", 1);
        return;

    case XNAP_VT_STRLIST:
        /* rbuf_val validated the items: reading them again succeeds
           and ends exactly at the end of the value */
        rb.pos = v->sub;
        rb.end = v->sub + v->sub_len;
        rb.err = 0;

        fz_put(o, "[", 1);

        for (i = 0; i < v->u; i++) {
            if (ngx_xnap_rbuf_strlist_next(&rb, &s) != NGX_OK) {
                abort();
            }
            if (i) {
                fz_put(o, ",", 1);
            }
            fz_hex(o, s.data, s.len);
        }

        if (rb.pos != rb.end) {
            abort();
        }

        fz_put(o, "]", 1);
        return;

    default:
        /* a reserved tag: stepped over, nothing kept */
        if (!XNAP_VT_RESERVED(v->type) || v->s.len || v->sub || v->u
            || v->i)
        {
            abort();
        }
        fz_put(o, (char *) tmp, ngx_sprintf(tmp, "r%02xd", v->type) - tmp);
        return;
    }
}


static void
fz_verdict_field(fz_out_t *o, ngx_str_t *name, ngx_xnap_val_t *v)
{
    ngx_str_t   *an;
    ngx_uint_t   id, act;

    id = ngx_xnap_verdict_field(o->log, name, v);

    if (id != XNAP_VF_NONE && XNAP_VT_RESERVED(v->type)) {
        abort();
    }

    if (id != XNAP_VF_ACTION) {
        return;
    }

    act = ngx_xnap_action(&v->s);
    an = ngx_xnap_action_name(act);

    if (act == XNAP_ACT_NONE) {
        if (an->len != 0) {
            abort();
        }

    } else if (an->len != v->s.len
               || ngx_memcmp(an->data, v->s.data, an->len) != 0)
    {
        abort();
    }
}


static void
fz_entries(fz_out_t *o, u_char *p, u_char *end, ngx_uint_t depth,
    ngx_uint_t top)
{
    ngx_int_t        rc;
    ngx_str_t        name;
    ngx_uint_t       n;
    ngx_xnap_val_t   v;
    ngx_xnap_rbuf_t  rb;

    rb.pos = p;
    rb.end = end;
    rb.err = 0;

    for (n = 0; /* void */; n++) {

        rc = ngx_xnap_rbuf_kv(&rb, &name, &v);

        if (rc == NGX_DECLINED) {
            if (rb.pos != rb.end || rb.err) {
                abort();
            }
            return;
        }

        if (n) {
            fz_put(o, ";", 1);
        }

        if (rc != NGX_OK) {
            if (!rb.err) {
                abort();
            }
            fz_put(o, "!E", 2);
            o->bad = 1;
            return;
        }

        if (rb.pos > rb.end) {
            abort();
        }

        fz_hex(o, name.data, name.len);
        fz_put(o, "=", 1);
        fz_value(o, &v, depth);

        if (top) {
            fz_verdict_field(o, &name, &v);
        }
    }
}


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    u_char           *in, *p, *end, tmp[32];
    size_t            n, cap;
    int64_t           sv;
    uint64_t          uv;
    fz_out_t          o;
    ngx_int_t         rc, want;
    ngx_pool_t       *pool;
    ngx_xnap_val_t    v;
    ngx_xnap_rbuf_t   rb, rs;

    fz_init();

    if (size == 0) {
        return 0;
    }

    n = size - 1;
    in = fz_copy(data + 1, n);
    p = in;
    end = in + n;

    /* every input byte renders as at most a few dozen output bytes (a
       varint byte as a number, a bracket per nesting level) */
    cap = 64 * n + 256;
    o.start = malloc(cap);
    if (o.start == NULL) {
        abort();
    }
    o.pos = o.start;
    o.end = o.start + cap;
    o.deep = 0;
    o.bad = 0;

    pool = fz_pool();
    o.log = pool->log;

    switch (data[0] % FZ_MODES) {

    case FZ_KV:
        fz_entries(&o, p, end, 0, 1);

        rc = ngx_xnap_kv_check(p, n);
        want = o.deep ? NGX_ERROR : (o.bad ? NGX_DECLINED : NGX_OK);

        if (rc != want) {
            fprintf(stderr, "kv_check %d, walk %d\n", (int) rc, (int) want);
            abort();
        }

        fz_put(&o, (char *) tmp, ngx_sprintf(tmp, " check=%s",
                                             rc == NGX_OK ? "OK"
                                             : rc == NGX_ERROR ? "ERROR"
                                             : "DECLINED") - tmp);
        break;

    case FZ_VALUE:
        rb.pos = p;
        rb.end = end;
        rb.err = 0;

        if (ngx_xnap_rbuf_val(&rb, &v) == NGX_OK) {
            if (rb.err || rb.pos > rb.end) {
                abort();
            }
            fz_value(&o, &v, 0);

            /* bytes after the value (where a failed read stopped is
               not part of the contract) */
            fz_fmt_u(&o, '+', rb.end - rb.pos);

        } else {
            if (!rb.err) {
                abort();
            }
            fz_put(&o, "!E", 2);
        }
        break;

    default:   /* FZ_VARINT */
        rb.pos = p;
        rb.end = end;
        rb.err = 0;

        while (rb.pos < rb.end) {
            rs = rb;

            uv = ngx_xnap_rbuf_varint(&rb);
            sv = ngx_xnap_rbuf_svarint(&rs);

            if (rb.err != rs.err || rb.pos != rs.pos) {
                abort();
            }

            if (o.pos != o.start) {
                fz_put(&o, ",", 1);
            }

            if (rb.err) {
                fz_put(&o, "!E", 2);
                break;
            }

            /* zigzag: the same bits, read signed */
            if (sv != ((int64_t) (uv >> 1) ^ -(int64_t) (uv & 1))) {
                abort();
            }

            fz_fmt_u(&o, 'u', uv);
        }
        break;
    }

    if (fz_print) {
        fz_print_result(data, size, (char *) o.start, o.pos - o.start);
    }

    ngx_destroy_pool(pool);
    free(o.start);
    free(in);

    return 0;
}
