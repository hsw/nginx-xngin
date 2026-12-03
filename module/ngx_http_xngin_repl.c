#include "ngx_http_xngin_module.h"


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
