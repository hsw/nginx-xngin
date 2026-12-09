#include "ngx_http_xngin_module.h"


/*
 * the engine gives up a stream whose streamed replacement is due (the
 * replacement over its cap, no memory for it, a second VERDICT):
 * unregister it, ABORT it so the agent stops streaming BODY frames the
 * engine would drop, and run the fail policy.  Agent-event context (a
 * frame of conn c is being dispatched): the ABORT is queued and flushed
 * on the posted event, not written inline under the frame parser.  Only
 * while the stream is still ours on a live conn, as the timeout path
 */
void
ngx_http_xngin_repl_drop(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *ctx, const char *err)
{
    ngx_uint_t  ours = (ctx->conn == c);

    ngx_http_xngin_stream_del(c, ctx->stream_id);
    ctx->conn = NULL;
    ctx->repl_wait = 0;

    if (ours) {
        /* best effort, as on the timeout path: a failed queue leaves
           the stream to the conn's end */
        if (ngx_http_xngin_conn_queue(c, XNAP_FRAME_ABORT, 0,
                                      ctx->stream_id, ctx->frame_id,
                                      NULL, 0)
            == NGX_OK)
        {
            ctx->frame_id++;
            ngx_http_xngin_conn_post(c);
        }
    }

    if (ctx->is_resp) {
        /* release + finalize like a verdict */
        ngx_http_xngin_resp_fail_finish(ctx, err);
    } else {
        ngx_http_xngin_fail(ctx, err);
    }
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

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    cap = ctx->is_resp ? lcf->res_body_max : lcf->body_max;

    if (ctx->repl_len + len > cap) {
        /* oversized replacement: drop the stream, fail policy decides */
        ngx_str_set(&ctx->error, "repl-too-big");
        ngx_http_xngin_repl_drop(c, ctx, "repl");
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
            ngx_str_set(&ctx->error, "repl-alloc");
            ngx_http_xngin_repl_drop(c, ctx, "repl");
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
