#include "ngx_http_xngin_module.h"

#include <zlib.h>
#include <brotli/decode.h>


/* nonzero if any buf in the chain still holds undecoded input */
static ngx_int_t
ngx_http_xngin_chain_data(ngx_chain_t *cl)
{
    for (; cl; cl = cl->next) {
        if (cl->buf && cl->buf->last > cl->buf->pos) {
            return 1;
        }
    }
    return 0;
}


/* double out's buffer (bounded by cap) and move produced bytes over;
   NULL when already at cap (caller reports NGX_BUSY) or OOM */
static u_char *
ngx_http_xngin_inflate_grow(ngx_http_request_t *r, ngx_str_t *out,
    size_t *have, size_t cap)
{
    u_char *nb;
    size_t  nh;

    nh = (*have < cap / 2) ? *have * 2 : cap;
    if (nh <= *have) {
        return NULL;
    }

    nb = ngx_pnalloc(r->pool, nh);
    if (nb == NULL) {
        return NULL;
    }

    ngx_memcpy(nb, out->data, out->len);

    /* the superseded buffer is a leak until pool teardown — peak is
       ~2x cap across the doubling series.  ngx_pfree only releases
       LARGE allocs (small ones stay until the pool dies), which is
       exactly where the peak lives; it declines anything else */
    (void) ngx_pfree(r->pool, out->data);

    out->data = nb;
    *have = nh;

    return nb + out->len;
}


/* inflate an entire buffered chain into one pool buffer.
   enc: XNAP_DEC_GZIP (gzip + deflate via zlib autodetect) or
   XNAP_DEC_BR.  out->len > cap fails with NGX_BUSY — the caller
   bypasses inspection and passes the original chain through, while
   NGX_ERROR (corrupt input, or undecodable bytes past the stream end)
   runs the fail policy.  A gzip body is a series of members: every
   member is decoded — the client's decoder sees them all, so the
   agent must too.  The output buffer seeds at the compressed size and
   grows geometrically — preallocating cap up front multiplies
   res_body_max by every held response. */
ngx_int_t
ngx_http_xngin_inflate(ngx_http_request_t *r, ngx_chain_t *in,
    ngx_str_t *out, unsigned enc, size_t cap)
{
    ngx_chain_t *cl;
    u_char      *np;
    size_t       have, insz = 0;

    out->len = 0;

    for (cl = in; cl; cl = cl->next) {
        if (cl->buf) {
            insz += cl->buf->last - cl->buf->pos;
        }
    }

    have = insz ? insz : 1024;
    if (have > cap) {
        have = cap ? cap : 1;
    }

    out->data = ngx_pnalloc(r->pool, have);
    if (out->data == NULL) {
        return NGX_ERROR;
    }

    if (enc == XNAP_DEC_BR) {
        BrotliDecoderState *st;
        BrotliDecoderResult res = BROTLI_DECODER_RESULT_SUCCESS;
        const uint8_t      *next_in = NULL;
        uint8_t            *next_out = out->data;
        size_t              avail_in = 0, avail_out = have;

        st = BrotliDecoderCreateInstance(NULL, NULL, NULL);
        if (st == NULL) {
            return NGX_ERROR;
        }

        for (cl = in; cl; cl = cl->next) {
            if (cl->buf == NULL) {
                continue;
            }
            next_in = (const uint8_t *) cl->buf->pos;
            avail_in = cl->buf->last - cl->buf->pos;
            if (avail_in == 0) {
                continue;
            }

            for (;;) {
                res = BrotliDecoderDecompressStream(st, &avail_in,
                                                    &next_in,
                                                    &avail_out,
                                                    &next_out, NULL);
                out->len = next_out - out->data;
                if (res == BROTLI_DECODER_RESULT_ERROR) {
                    BrotliDecoderDestroyInstance(st);
                    return NGX_ERROR;
                }
                if (res == BROTLI_DECODER_RESULT_SUCCESS) {
                    goto br_done;
                }
                if (res == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
                    np = ngx_http_xngin_inflate_grow(r, out, &have, cap);
                    if (np == NULL) {
                        BrotliDecoderDestroyInstance(st);
                        return (have == cap) ? NGX_BUSY : NGX_ERROR;
                    }
                    next_out = (uint8_t *) np;
                    avail_out = have - out->len;
                    continue;
                }
                break;   /* NEEDS_MORE_INPUT: next chain link */
            }
        }

br_done:

        if (res == BROTLI_DECODER_RESULT_SUCCESS) {
            /* bytes past the stream end are undecodable — the
               client may still act on them, so this body is
               uninspectable: error, not partial plaintext */
            if (avail_in > 0
                || ngx_http_xngin_chain_data(cl ? cl->next : NULL))
            {
                BrotliDecoderDestroyInstance(st);
                return NGX_ERROR;
            }
            BrotliDecoderDestroyInstance(st);
            return NGX_OK;
        }

        /* input consumed without SUCCESS: truncated compressed body */
        BrotliDecoderDestroyInstance(st);
        return NGX_ERROR;
    }

    /* gzip / deflate: windowBits 15+32 autodetects zlib and gzip */
    {
        z_stream  z;
        int       zrc = Z_OK;
        int       mid = 1;   /* a member is still mid-decode */

        ngx_memzero(&z, sizeof(z));
        if (inflateInit2(&z, 15 + 32) != Z_OK) {
            return NGX_ERROR;
        }

        z.next_out = out->data;
        z.avail_out = (uInt) have;

        for (cl = in; cl; cl = cl->next) {
            if (cl->buf == NULL) {
                continue;
            }
            z.next_in = cl->buf->pos;
            z.avail_in = (uInt) (cl->buf->last - cl->buf->pos);

            while (z.avail_in > 0) {
                if (z.avail_out == 0) {
                    np = ngx_http_xngin_inflate_grow(r, out, &have, cap);
                    if (np == NULL) {
                        inflateEnd(&z);
                        return (have == cap) ? NGX_BUSY : NGX_ERROR;
                    }
                    z.next_out = np;
                    z.avail_out = (uInt) (have - out->len);
                }
                zrc = inflate(&z, Z_NO_FLUSH);
                out->len = z.next_out - out->data;
                if (zrc == Z_STREAM_END) {
                    /* next member of the series — inflateReset keeps
                       next_out/avail_out but zeroes total_out, so the
                       length below comes from the pointer diff */
                    if (inflateReset(&z) != Z_OK) {
                        inflateEnd(&z);
                        return NGX_ERROR;
                    }
                    mid = 0;
                    continue;
                }
                mid = 1;
                if (zrc != Z_OK) {
                    inflateEnd(&z);
                    return NGX_ERROR;
                }
            }
        }

        if (mid) {
            /* input consumed without STREAM_END */
            for (;;) {
                if (z.avail_out == 0) {
                    np = ngx_http_xngin_inflate_grow(r, out, &have, cap);
                    if (np == NULL) {
                        inflateEnd(&z);
                        return (have == cap) ? NGX_BUSY : NGX_ERROR;
                    }
                    z.next_out = np;
                    z.avail_out = (uInt) (have - out->len);
                }
                zrc = inflate(&z, Z_FINISH);
                out->len = z.next_out - out->data;
                if (zrc == Z_STREAM_END) {
                    break;
                }
                if (z.avail_out == 0
                    && (zrc == Z_OK || zrc == Z_BUF_ERROR))
                {
                    continue;   /* full — grow on the next pass */
                }
                inflateEnd(&z);
                return NGX_ERROR;
            }
        }

        out->len = z.next_out - out->data;
        inflateEnd(&z);
    }

    return NGX_OK;
}


/* ---------- incremental decode (streamed held bodies) ---------- */

#define XNAP_DEC_CHUNK   16384

typedef struct {
    unsigned    enc;       /* XNAP_DEC_GZIP / XNAP_DEC_BR */
    z_stream    z;         /* used when enc == XNAP_DEC_GZIP */
    void       *st;        /* BrotliDecoderState* when XNAP_DEC_BR */
    unsigned    mid:1;     /* gzip: a member is mid-decode */
    unsigned    ended:1;   /* br: terminal SUCCESS seen */
} ngx_http_xngin_dec_t;


static void
ngx_http_xngin_dec_cleanup(void *data)
{
    ngx_http_xngin_dec_t *d = data;

    if (d->enc == XNAP_DEC_BR) {
        if (d->st) {
            BrotliDecoderDestroyInstance(d->st);
        }
    } else {
        inflateEnd(&d->z);
    }
}


void *
ngx_http_xngin_dec_new(ngx_http_request_t *r, unsigned enc)
{
    ngx_pool_cleanup_t     *cln;
    ngx_http_xngin_dec_t   *d;

    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_xngin_dec_t));
    if (cln == NULL) {
        return NULL;
    }

    d = cln->data;
    ngx_memzero(d, sizeof(ngx_http_xngin_dec_t));
    d->enc = enc;

    if (enc == XNAP_DEC_BR) {
        d->st = BrotliDecoderCreateInstance(NULL, NULL, NULL);
        if (d->st == NULL) {
            return NULL;
        }
    } else if (inflateInit2(&d->z, 15 + 32) != Z_OK) {
        return NULL;
    }

    cln->handler = ngx_http_xngin_dec_cleanup;
    return d;
}


/* feed in[..in_len) of compressed input; each produced chunk arrives
   at emit() in a freshly pool-allocated buffer — the callback may
   retain (queue-borrow) it.  last=1 ends the input: a stream still
   mid-decode is a truncation error.  *total counts produced bytes and
   NGX_BUSY fires when it would exceed cap — same over-cap policy as
   the whole-body path.  NGX_ERROR: corrupt input, or bytes past the
   stream end (undecodable — uninspectable, never partial) */
ngx_int_t
ngx_http_xngin_dec_feed(void *dec, ngx_http_request_t *r,
    const u_char *in, size_t in_len, unsigned last,
    ngx_int_t (*emit)(void *data, u_char *p, size_t n), void *edata,
    size_t cap, size_t *total)
{
    ngx_http_xngin_dec_t *d = dec;
    u_char               *np;
    size_t                produced;
    ngx_int_t             rc;

    if (d->enc == XNAP_DEC_BR) {
        BrotliDecoderResult   res = BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT;
        const uint8_t        *next_in = in;
        uint8_t              *next_out;
        size_t                avail_in = in_len, avail_out;

        for (;;) {
            if (d->ended) {
                return (avail_in > 0) ? NGX_ERROR : NGX_OK;
            }

            if (avail_in == 0
                && res != BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT)
            {
                /* NEEDS_MORE_INPUT — normal mid-stream; pending
                   OUTPUT means the decoder still holds produced
                   bytes and must be drained with no new input */
                return last ? NGX_ERROR : NGX_OK;
            }

            np = ngx_pnalloc(r->pool, XNAP_DEC_CHUNK);
            if (np == NULL) {
                return NGX_ERROR;
            }
            next_out = np;
            avail_out = XNAP_DEC_CHUNK;

            res = BrotliDecoderDecompressStream(d->st, &avail_in,
                                                &next_in, &avail_out,
                                                &next_out, NULL);
            produced = XNAP_DEC_CHUNK - avail_out;

            if (res == BROTLI_DECODER_RESULT_ERROR) {
                return NGX_ERROR;
            }

            if (produced) {
                *total += produced;
                if (*total > cap) {
                    return NGX_BUSY;
                }
                rc = emit(edata, np, produced);
                if (rc != NGX_OK) {
                    return rc;
                }
            }

            if (res == BROTLI_DECODER_RESULT_SUCCESS) {
                d->ended = 1;
                if (avail_in > 0) {
                    return NGX_ERROR;   /* trailing garbage */
                }
                return NGX_OK;
            }
            /* NEEDS_MORE_INPUT / NEEDS_MORE_OUTPUT: loop */
        }
    }

    /* gzip / deflate — members continue until input ends */
    {
        z_stream   *z = &d->z;
        int         zrc;

        z->next_in = (u_char *) in;
        z->avail_in = (uInt) in_len;

        while (z->avail_in > 0) {
            np = ngx_pnalloc(r->pool, XNAP_DEC_CHUNK);
            if (np == NULL) {
                return NGX_ERROR;
            }
            z->next_out = np;
            z->avail_out = XNAP_DEC_CHUNK;

            zrc = inflate(z, Z_NO_FLUSH);
            produced = XNAP_DEC_CHUNK - z->avail_out;

            if (produced) {
                *total += produced;
                if (*total > cap) {
                    return NGX_BUSY;
                }
                rc = emit(edata, np, produced);
                if (rc != NGX_OK) {
                    return rc;
                }
            }

            if (zrc == Z_STREAM_END) {
                /* next member of the series */
                if (inflateReset(z) != Z_OK) {
                    return NGX_ERROR;
                }
                d->mid = 0;
                continue;
            }
            d->mid = 1;
            if (zrc != Z_OK) {
                return NGX_ERROR;
            }
        }

        if (last && d->mid) {
            /* input consumed without STREAM_END — finish like the
               whole path: truncated gzip is undecodable */
            for (;;) {
                np = ngx_pnalloc(r->pool, XNAP_DEC_CHUNK);
                if (np == NULL) {
                    return NGX_ERROR;
                }
                z->next_out = np;
                z->avail_out = XNAP_DEC_CHUNK;

                zrc = inflate(z, Z_FINISH);
                produced = XNAP_DEC_CHUNK - z->avail_out;

                if (produced) {
                    *total += produced;
                    if (*total > cap) {
                        return NGX_BUSY;
                    }
                    rc = emit(edata, np, produced);
                    if (rc != NGX_OK) {
                        return rc;
                    }
                }

                if (zrc == Z_STREAM_END) {
                    d->mid = 0;
                    break;
                }
                if (z->avail_out == 0
                    && (zrc == Z_OK || zrc == Z_BUF_ERROR))
                {
                    continue;
                }
                return NGX_ERROR;
            }
        }
    }

    return NGX_OK;
}


/* append an agent-pushed BODY frame to the replacement accumulator;
   on FL_BODY_LAST hand off to the direction-specific finalizer */
ngx_int_t
ngx_http_xngin_repl_body(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *ctx, uint32_t flags,
    u_char *payload, size_t len)
{
    ngx_http_request_t        *r = ctx->r;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_chain_t               *nl;
    ngx_buf_t                 *nb;
    u_char                    *data;
    size_t                     cap;
    ngx_int_t                  rc;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    cap = ctx->is_resp ? lcf->res_body_max : lcf->body_max;

    if (ctx->repl_len + len > cap) {
        /* oversized replacement: drop the stream, fail policy decides */
        ngx_http_xngin_stream_del(c, ctx->stream_id);
        ctx->conn = NULL;
        ctx->repl_wait = 0;
        ngx_str_set(&ctx->error, "repl-too-big");
        if (ctx->is_resp) {
            /* agent-event context: release + finalize like a verdict */
            rc = ngx_http_xngin_resp_fail(ctx, "repl");
            if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
                ngx_http_finalize_request(r, rc);
                return NGX_OK;
            }
            ngx_http_xngin_resp_finish(ctx->parent);
        } else {
            ngx_http_xngin_fail(ctx, "repl");
        }
        return NGX_OK;
    }

    if (len) {
        nb = ngx_calloc_buf(r->pool);
        nl = ngx_alloc_chain_link(r->pool);
        data = ngx_pnalloc(r->pool, len);
        if (nb == NULL || nl == NULL || data == NULL) {
            /* per-request alloc failure must not kill the shared agent
               conn — drop this stream and run the request's fail
               policy, same as the oversize path */
            ngx_http_xngin_stream_del(c, ctx->stream_id);
            ctx->conn = NULL;
            ctx->repl_wait = 0;
            ngx_str_set(&ctx->error, "repl-alloc");
            if (ctx->is_resp) {
                rc = ngx_http_xngin_resp_fail(ctx, "repl");
                if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
                    ngx_http_finalize_request(r, rc);
                    return NGX_OK;
                }
                ngx_http_xngin_resp_finish(ctx->parent);
            } else {
                ngx_http_xngin_fail(ctx, "repl");
            }
            return NGX_OK;
        }
        ngx_memcpy(data, payload, len);
        nb->pos = data;
        nb->last = data + len;
        nb->memory = 1;
        nl->buf = nb;
        nl->next = NULL;
        if (ctx->repl_tail == NULL) {
            ctx->repl_tail = &ctx->repl;
        }
        *ctx->repl_tail = nl;
        ctx->repl_tail = &nl->next;
        ctx->repl_len += len;
    }

    if (!(flags & XNAP_FL_BODY_LAST)) {
        /* xngin_timeout bounds the gap between replacement frames, not
           the whole streamed body — re-arm per frame so a slow agent
           isn't judged dead mid-replacement */
        if (ctx->timer) {
            if (ctx->timer->timer_set) {
                ngx_del_timer(ctx->timer);
            }
            ngx_add_timer(ctx->timer, lcf->timeout);
        }
        return NGX_OK;
    }

    ctx->repl_wait = 0;
    ngx_http_xngin_stream_del(c, ctx->stream_id);
    ctx->conn = NULL;
    ctx->state = XNAP_ST_DONE;

    if (ctx->timer && ctx->timer->timer_set) {
        ngx_del_timer(ctx->timer);
    }

    if (ctx->is_resp) {
        ngx_http_xngin_resp_repl_done(ctx);
    } else {
        ngx_http_xngin_req_repl_done(ctx);
    }

    return NGX_OK;
}
