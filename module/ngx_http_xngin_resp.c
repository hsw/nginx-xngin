#include "ngx_http_xngin_module.h"


/*
 * Response side: verdict-time response mutations (res-hdr-set/unset,
 * res-body) applied in the output filter chain, plus the optional
 * http-response agent round-trip (xngin_response) that holds the
 * response while the agent inspects it.
 *
 * Holding: as top header filter we may return NGX_OK without calling
 * the next filter — headers_out stays mutable and nothing reaches the
 * client. Upstream keeps feeding the body filter; we copy each buf into
 * pool-owned memory (upstream reuses its buffers once consumed) until
 * last_buf, then dispatch a NOTIFY and release on verdict/timeout.
 */


static ngx_http_output_header_filter_pt ngx_http_xngin_next_header;
static ngx_http_output_header_filter_pt ngx_http_xngin_next_hints;
static ngx_http_output_body_filter_pt   ngx_http_xngin_next_body;
static ngx_uint_t                       ngx_http_xngin_store_warned;
static ngx_uint_t                       ngx_http_xngin_slice_warned;

/* resolves NULL when the running nginx lacks --with-http_slice_module */
extern ngx_module_t ngx_http_slice_filter_module __attribute__((weak));


static ngx_int_t ngx_http_xngin_early_hints_filter(ngx_http_request_t *r);
static void    ngx_http_xngin_resp_terminate(ngx_http_request_t *r);
static void    ngx_http_xngin_resp_timeout(ngx_event_t *ev);
static void    ngx_http_xngin_resp_finalize_ev(ngx_event_t *ev);
static ngx_int_t ngx_http_xngin_resp_dispatch(ngx_http_xngin_ctx_t *rctx);
ngx_int_t      ngx_http_xngin_resp_fail(ngx_http_xngin_ctx_t *rctx,
                   const char *err);
static ngx_int_t ngx_http_xngin_resp_collect(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *ctx, ngx_chain_t *in);
static ngx_int_t ngx_http_xngin_resp_dec_feed(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_ctx_t *rctx,
                   u_char *data, size_t n, unsigned last,
                   ngx_http_xngin_loc_conf_t *lcf);
static ngx_http_xngin_ctx_t *ngx_http_xngin_tap_start(ngx_http_request_t *r,
                   ngx_http_xngin_loc_conf_t *lcf);
static void ngx_http_xngin_tap_body(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *rctx, ngx_chain_t *in);
static void ngx_http_xngin_tap_drop(ngx_http_xngin_ctx_t *rctx);
static void ngx_http_xngin_tap_finish(ngx_http_xngin_ctx_t *rctx,
                   ngx_uint_t send_abort);
static ngx_int_t ngx_http_xngin_tap_commit(ngx_http_xngin_ctx_t *rctx,
                   uint32_t flags);
static ngx_int_t ngx_http_xngin_tap_last(ngx_http_xngin_ctx_t *rctx,
                   uint32_t fl);


void
ngx_http_xngin_filters_init(void)
{
    ngx_http_xngin_next_header = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_xngin_header_filter;

    ngx_http_xngin_next_body = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_xngin_body_filter;

    ngx_http_xngin_next_hints = ngx_http_top_early_hints_filter;
    ngx_http_top_early_hints_filter = ngx_http_xngin_early_hints_filter;
}


/* a 103 carries upstream headers to the client BEFORE the response
   verdict lands — res-hdr ops can never apply to what already went
   out, so under xngin_response on the early hints are suppressed.  An
   async tap's verdict changes nothing: its 103s pass */
static ngx_int_t
ngx_http_xngin_early_hints_filter(ngx_http_request_t *r)
{
    ngx_http_xngin_loc_conf_t *lcf;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (lcf->response == XNAP_RESP_ON) {
        return NGX_OK;
    }

    return ngx_http_xngin_next_hints(r);
}


/*
 * The output filters install from a SEPARATE ngx_module_t declared
 * HTTP_FILTER in module/config: an HTTP module's postconfiguration
 * runs before the stock filter modules', so installing there is
 * clobbered by ngx_http_header_filter/ngx_http_write_filter in static
 * builds (they overwrite the top pointers) and lands above
 * copy_filter in dynamic builds (in_file bufs never materialize).
 * As an HTTP_FILTER module ordered before ngx_http_copy_filter_module
 * we sit directly below it — file-backed bodies arrive as memory.
 */

static ngx_int_t
ngx_http_xngin_filter_postconfig(ngx_conf_t *cf)
{
    ngx_http_xngin_filters_init();
    return NGX_OK;
}


static ngx_http_module_t ngx_http_xngin_filter_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_xngin_filter_postconfig,      /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


static ngx_command_t ngx_http_xngin_filter_commands[] = {
    ngx_null_command
};


ngx_module_t ngx_http_xngin_filter_module = {
    NGX_MODULE_V1,
    &ngx_http_xngin_filter_module_ctx,     /* module context */
    ngx_http_xngin_filter_commands,        /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


/* ---------- response header set/unset ---------- */

/*
 * Dedicated headers_out elt-pointer slots: the header filter (and the
 * relative-Location rewrite) emits these names from the slot, not just
 * from the headers list, so list suppression alone leaves them on the
 * wire.  `generated` marks slots stock fills in itself when NULL
 * (Server/Date) — unset must point them at a suppressed elt instead.
 */
typedef struct {
    ngx_str_t    name;
    uintptr_t    off;
    ngx_uint_t   generated;
} ngx_http_xngin_res_slot_t;

static ngx_http_xngin_res_slot_t  ngx_http_xngin_res_slots[] = {
    { ngx_string("server"),   offsetof(ngx_http_headers_out_t, server), 1 },
    { ngx_string("date"),     offsetof(ngx_http_headers_out_t, date), 1 },
    { ngx_string("location"), offsetof(ngx_http_headers_out_t, location), 0 },
    { ngx_string("refresh"),  offsetof(ngx_http_headers_out_t, refresh), 0 },
    { ngx_string("etag"),     offsetof(ngx_http_headers_out_t, etag), 0 },
    { ngx_string("last-modified"),
      offsetof(ngx_http_headers_out_t, last_modified), 0 },
    { ngx_string("expires"),  offsetof(ngx_http_headers_out_t, expires), 0 },
    { ngx_string("cache-control"),
      offsetof(ngx_http_headers_out_t, cache_control), 0 },
    { ngx_string("content-range"),
      offsetof(ngx_http_headers_out_t, content_range), 0 },
    { ngx_string("accept-ranges"),
      offsetof(ngx_http_headers_out_t, accept_ranges), 0 },
    { ngx_string("content-encoding"),
      offsetof(ngx_http_headers_out_t, content_encoding), 0 },
    { ngx_string("www-authenticate"),
      offsetof(ngx_http_headers_out_t, www_authenticate), 0 },
    { ngx_string("proxy-authenticate"),
      offsetof(ngx_http_headers_out_t, proxy_authenticate), 0 },
    { ngx_string("link"),     offsetof(ngx_http_headers_out_t, link), 0 }
};


static ngx_table_elt_t **
ngx_http_xngin_res_slot(ngx_http_request_t *r, ngx_str_t *name)
{
    ngx_http_xngin_res_slot_t  *s;
    ngx_uint_t                  i;

    for (i = 0; i < sizeof(ngx_http_xngin_res_slots)
                    / sizeof(ngx_http_xngin_res_slot_t); i++)
    {
        s = &ngx_http_xngin_res_slots[i];

        if (s->name.len == name->len
            && ngx_strncasecmp(s->name.data, name->data, name->len) == 0)
        {
            return (ngx_table_elt_t **)
                       ((char *) &r->headers_out + s->off);
        }
    }

    return NULL;
}


static ngx_uint_t
ngx_http_xngin_res_slot_generated(ngx_str_t *name)
{
    ngx_http_xngin_res_slot_t  *s;
    ngx_uint_t                  i;

    for (i = 0; i < sizeof(ngx_http_xngin_res_slots)
                    / sizeof(ngx_http_xngin_res_slot_t); i++)
    {
        s = &ngx_http_xngin_res_slots[i];

        if (s->name.len == name->len
            && ngx_strncasecmp(s->name.data, name->data, name->len) == 0)
        {
            return s->generated;
        }
    }

    return 0;
}


/* point a dedicated slot at the just-set elt when it has no owner yet
   (keeps stock's generated Server/Date quiet, keeps Location rewrite
   and the multi-header chains consistent) */
static void
ngx_http_xngin_res_slot_set(ngx_http_request_t *r, ngx_str_t *name,
    ngx_table_elt_t *elt)
{
    ngx_table_elt_t  **slot;

    slot = ngx_http_xngin_res_slot(r, name);
    if (slot != NULL && *slot == NULL) {
        *slot = elt;
    }
}


static void
ngx_http_xngin_res_hdr_unset_one(ngx_http_request_t *r, ngx_str_t *name)
{
    ngx_list_part_t   *part;
    ngx_table_elt_t   *h, *dead, **slot;
    ngx_uint_t         i;

    part = &r->headers_out.headers.part;
    h = part->elts;

    for (i = 0; ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len == name->len
            && ngx_strncasecmp(h[i].key.data, name->data, name->len) == 0)
        {
            h[i].hash = 0;
            h[i].key.len = 0;
        }
    }

    /* dedicated headers_out fields drive the wire form */
    if (name->len == sizeof("content-length") - 1
        && ngx_strncasecmp(name->data, (u_char *) "content-length",
                           name->len) == 0)
    {
        ngx_http_clear_content_length(r);
        return;
    }

    if (name->len == sizeof("content-type") - 1
        && ngx_strncasecmp(name->data, (u_char *) "content-type",
                           name->len) == 0)
    {
        ngx_str_null(&r->headers_out.content_type);
        r->headers_out.content_type_len = 0;
        ngx_str_null(&r->headers_out.charset);
        r->headers_out.override_charset = NULL;
        r->headers_out.content_type_lowcase = NULL;
        r->headers_out.content_type_hash = 0;
        return;
    }

    slot = ngx_http_xngin_res_slot(r, name);
    if (slot == NULL) {
        return;
    }

    if (name->len == sizeof("etag") - 1) {
        ngx_http_clear_etag(r);

    } else if (name->len == sizeof("last-modified") - 1) {
        ngx_http_clear_last_modified(r);
    }

    if (ngx_http_xngin_res_slot_generated(name)) {
        /*
         * NULL slot → the header filter emits a generated Server/Date.
         * Leave a suppressed elt in the slot to keep both quiet.  When
         * the slot already points at a list elt the walk above killed it.
         */
        if (*slot == NULL) {
            dead = ngx_list_push(&r->headers_out.headers);
            if (dead == NULL) {
                return;
            }
            ngx_memzero(dead, sizeof(ngx_table_elt_t));
            *slot = dead;
        }

    } else {
        *slot = NULL;
    }
}


static ngx_int_t
ngx_http_xngin_res_hdr_set_one(ngx_http_request_t *r, ngx_str_t *name,
    ngx_str_t *value)
{
    ngx_list_part_t   *part;
    ngx_table_elt_t   *h, *new;
    ngx_uint_t         i;
    u_char            *low;

    if (ngx_http_xngin_hdr_sane(name, value) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: dropping unsafe agent res-hdr-set "
                      "(name %V)", name);
        return NGX_ERROR;
    }

    /*
     * Dedicated-slot names: the header filter emits
     * headers_out.content_type / content_length_n itself — a parallel
     * headers-list entry duplicates the header on the wire (upstream
     * keeps them in the slots, so the list walk below can also never
     * find and replace them).  Suppress any stray list copy and set
     * only the slot.
     */
    if ((name->len == sizeof("content-type") - 1
         && ngx_strncasecmp(name->data, (u_char *) "content-type",
                            name->len) == 0)
        || (name->len == sizeof("content-length") - 1
            && ngx_strncasecmp(name->data, (u_char *) "content-length",
                               name->len) == 0))
    {
        ngx_str_t nv;

        part = &r->headers_out.headers.part;
        h = part->elts;

        for (i = 0; ; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }
                part = part->next;
                h = part->elts;
                i = 0;
            }

            if (h[i].key.len == name->len
                && ngx_strncasecmp(h[i].key.data, name->data, name->len)
                   == 0)
            {
                h[i].hash = 0;
            }
        }

        if (ngx_http_xngin_pool_copy(r->pool, &nv,
                                   value->data, value->len)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (name->len == sizeof("content-type") - 1) {
            r->headers_out.content_type = nv;
            r->headers_out.content_type_len = nv.len;
            /* stale upstream charset would be appended to the wire form */
            ngx_str_null(&r->headers_out.charset);
            r->headers_out.override_charset = NULL;
            r->headers_out.content_type_lowcase = NULL;
            r->headers_out.content_type_hash = 0;
        } else {
            off_t n = ngx_atoof(nv.data, nv.len);
            r->headers_out.content_length_n = (n == NGX_ERROR) ? -1 : n;
        }

        return NGX_OK;
    }

    part = &r->headers_out.headers.part;
    h = part->elts;

    for (i = 0; ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len == name->len
            && ngx_strncasecmp(h[i].key.data, name->data, name->len) == 0)
        {
            h[i].value.data = ngx_pnalloc(r->pool, value->len);
            if (h[i].value.data == NULL) {
                return NGX_ERROR;
            }
            ngx_memcpy(h[i].value.data, value->data, value->len);
            h[i].value.len = value->len;
            h[i].hash = 1;
            ngx_http_xngin_res_slot_set(r, name, &h[i]);
            return NGX_OK;
        }
    }

    low = ngx_pnalloc(r->pool, name->len);
    if (low == NULL) {
        return NGX_ERROR;
    }

    new = ngx_list_push(&r->headers_out.headers);
    if (new == NULL) {
        return NGX_ERROR;
    }

    ngx_strlow(low, name->data, name->len);
    new->hash = 1;
    new->key.len = name->len;
    new->key.data = ngx_pnalloc(r->pool, name->len);
    if (new->key.data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(new->key.data, name->data, name->len);
    new->value.len = value->len;
    new->value.data = ngx_pnalloc(r->pool, value->len);
    if (new->value.data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(new->value.data, value->data, value->len);
    new->lowcase_key = low;
    new->next = NULL;

    ngx_http_xngin_res_slot_set(r, name, new);

    return NGX_OK;
}


/*
 * Module-generated bodies (deny page, fail-close 503, res-body
 * replacement) carry none of the upstream's representation: its
 * encoding, cookies, cache policy, disposition, type, validators and
 * trailers describe bytes the client never receives.  Drop them once —
 * before any agent res-hdr ops, so verdict mutations still apply.
 */
static ngx_int_t
ngx_http_xngin_resp_entity_name(ngx_str_t *name)
{
    static const char *names[] = {
        "content-encoding", "content-language", "content-location",
        "content-md5", "content-range", "content-disposition",
        "content-length", "content-type", "etag", "last-modified",
        "set-cookie", "cache-control", "expires", "pragma", "vary",
        "trailer", "www-authenticate", "proxy-authenticate",
        "accept-ranges", "link", "location", "refresh", NULL
    };
    ngx_uint_t i;

    for (i = 0; names[i]; i++) {
        size_t n = ngx_strlen(names[i]);
        if (name->len == n
            && ngx_strncasecmp(name->data, (u_char *) names[i], n) == 0)
        {
            return 1;
        }
    }
    return 0;
}


static void
ngx_http_xngin_resp_entity_scrub(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;

    if (ctx->entity_scrubbed) {
        return;
    }
    ctx->entity_scrubbed = 1;

    part = &r->headers_out.headers.part;
    h = part->elts;

    for (i = 0; ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].hash && ngx_http_xngin_resp_entity_name(&h[i].key)) {
            h[i].hash = 0;
            h[i].key.len = 0;
        }
    }

    /* dedicated slots the header filter emits / lookups consult */
    r->headers_out.content_encoding = NULL;
    r->headers_out.location = NULL;
    r->headers_out.refresh = NULL;
    r->headers_out.content_range = NULL;
    r->headers_out.accept_ranges = NULL;
    r->headers_out.www_authenticate = NULL;
    r->headers_out.proxy_authenticate = NULL;
    r->headers_out.expires = NULL;
    r->headers_out.etag = NULL;
    r->headers_out.cache_control = NULL;
    r->headers_out.link = NULL;

    r->headers_out.content_type.len = 0;
    r->headers_out.content_type_len = 0;
    r->headers_out.charset.len = 0;
    r->headers_out.charset.data = NULL;
    r->headers_out.content_type_hash = 0;

    /* upstream trailers announced or already collected */
    r->headers_out.trailers.part.nelts = 0;
    r->headers_out.trailers.part.next = NULL;
    r->headers_out.trailers.last = &r->headers_out.trailers.part;
    r->expect_trailers = 0;
}


/* apply res_hdr_set + res_hdr_unset stored on ctx */
ngx_int_t
ngx_http_xngin_res_hdr_apply(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_var_t  *kv;
    ngx_str_t             *name;
    ngx_uint_t             i;

    if (ctx->res_hdr_unset) {
        name = ctx->res_hdr_unset->elts;
        for (i = 0; i < ctx->res_hdr_unset->nelts; i++) {
            ngx_http_xngin_res_hdr_unset_one(r, &name[i]);
        }
    }

    if (ctx->res_hdr_set) {
        kv = ctx->res_hdr_set->elts;
        for (i = 0; i < ctx->res_hdr_set->nelts; i++) {
            ngx_http_xngin_res_hdr_set_one(r, &kv[i].name, &kv[i].value);
        }
    }

    return NGX_OK;
}


/* ---------- release: emit held/replacement response ---------- */

/*
 * resp_release emits the response the agent (or fail policy) decided on.
 * `body` is the chain to send; verdict-time res-* ops on the parent ctx
 * are applied here so every release path behaves the same.  Returns the
 * next body filter's rc so filter-context callers can propagate it.
 */
ngx_int_t
ngx_http_xngin_resp_release(ngx_http_xngin_ctx_t *ctx, ngx_chain_t *body)
{
    ngx_http_request_t *r = ctx->r;
    ngx_int_t           rc;

    if (ctx->resp_sent) {
        return NGX_OK;
    }

    ctx->resp_hold = 0;
    ctx->resp_sent = 1;
    ctx->res_done = 1;   /* stray filter calls must not re-emit res_body */

    if (ctx->res_body_set) {
        /* module-generated body — upstream representation headers go
           first so res-hdr ops below apply to the emitted response */
        ngx_http_xngin_resp_entity_scrub(r, ctx);
        ngx_http_clear_content_length(r);
        ngx_http_clear_etag(r);
        ngx_http_clear_last_modified(r);
    }

    ngx_http_xngin_res_hdr_apply(r, ctx);

    if (r->header_only || r->method == NGX_HTTP_HEAD) {
        /* HEAD: the bottom header filter marks r->header_only and
           upstream suppresses body delivery, but it only SETS
           header_only when the headers actually emit — below our
           filter — so check the method too: our release path emits
           held/replacement/deny bytes directly, and they would leak
           onto the wire ahead of the next pipelined response */
        body = NULL;
    } else if (body == NULL) {
        body = ctx->resp_held;
    }

    rc = ngx_http_xngin_next_header(r);

    if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        /* a filter below answered the held headers with a special
           response (the range header filter's 416 is the live case):
           emitting the held bytes now would put body data on the wire
           with no status line at all.  The caller must finalize with
           this rc so the special-response machinery renders the page. */
        return rc;
    }

    return ngx_http_xngin_next_body(r, body);
}


/*
 * drop the hold's count ref from inside the filter stack.  When the
 * producer is still running (upstream live, or a local content handler
 * owns the stack) its pending ngx_http_finalize_request consumes a ref —
 * ours is dropped so that close reaches 0.  When upstream is already
 * finalizing (u->cleanup NULLed at the top of finalize_request — the
 * terminal-buf push through ngx_http_send_special calls this filter from
 * inside it) or fully done, no producer close is (or will be) pending —
 * arm a deferred finalize to consume our ref; harmless in both cases
 * because two pending closes consume two refs exactly.
 */
static void
ngx_http_xngin_resp_unhold_filter(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_t     *r = ctx->r;
    ngx_http_xngin_ctx_t   *rctx = ctx->resp_ctx;

    if (!ctx->resp_counted) {
        return;
    }

    if (r->upstream == NULL || r->upstream->cleanup != NULL) {
        r->main->count--;
        ctx->resp_counted = 0;
        return;
    }

    if (rctx != NULL && rctx->timer != NULL) {
        if (rctx->timer->timer_set) {
            ngx_del_timer(rctx->timer);
        }
        rctx->timer->data = rctx;
        rctx->timer->handler = ngx_http_xngin_resp_finalize_ev;
        rctx->timer->log = r->connection->log;
        ngx_add_timer(rctx->timer, 1);
    }
}


/* body-filter-context release: a special rc (e.g. the range filter's
   416) can't be honored from inside the body chain — ngx_http_output_
   filter's caller only stops on NGX_ERROR.  Degrade so the request
   finalizes instead of stalling with no headers ever emitted. */
static ngx_int_t
ngx_http_xngin_resp_release_filter(ngx_http_xngin_ctx_t *ctx,
    ngx_chain_t *body)
{
    ngx_int_t  rc;

    ngx_http_xngin_resp_unhold_filter(ctx);

    rc = ngx_http_xngin_resp_release(ctx, body);

    return (rc >= NGX_HTTP_SPECIAL_RESPONSE) ? NGX_ERROR : rc;
}


/* armed on the stream timer to fire immediately: finalize the request
   outside the filter stack, which frees the pool and kills the
   upstream conn.  A posted conn event can't be used — send_response
   overwrites r->write_event_handler AFTER the header filter returns. */
static void
ngx_http_xngin_resp_abort_ev(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t *rctx = ev->data;

    ngx_http_xngin_resp_terminate(rctx->parent->r);
}


/* EVENT-CONTEXT finalize that can reach ngx_http_terminate_request on
   a request whose upstream is still live (error rc's directly, any
   other via c->error).  terminate's cleanup sweep fires a still-armed
   upstream_cleanup whose nested finalize drops a count ref — at
   count==1 the request pool frees mid-sweep (ASan: UAF on cln->next).
   Stock paths never see this: they reach terminate through
   ngx_http_upstream_finalize_request, which disarms the hook first.
   A spare ref while an upstream finalize is pending keeps the pool
   alive — terminate_handler's count force-reset reaps it, and on a
   clean close upstream's own pending finalize consumes it. */
static void
ngx_http_xngin_resp_finalize(ngx_http_request_t *r, ngx_int_t rc)
{
    if (r->upstream != NULL && r->upstream->cleanup != NULL) {
        r->main->count++;
    }

    ngx_http_finalize_request(r, rc);
}


/* EVENT-CONTEXT ONLY — the same contexts as resp_finish.  An NGX_ERROR
   finalize while a producer write handler exists only parks the close
   on a posted terminate_handler, which the next client conn event
   drains; edge-triggered I/O may never deliver one (an already-
   writable socket gives no write edge), leaving the conn pinned until
   upstream EOF or keepalive timeout.  Post the write event so the
   queued terminate runs on the next loop turn.  Only post while a
   producer handler exists — without one terminate closes inline and
   the event's conn dies with it. */
static void
ngx_http_xngin_resp_terminate(ngx_http_request_t *r)
{
    if (r->main->write_event_handler != NULL) {
        ngx_post_event(r->connection->write, &ngx_posted_events);
    }
    ngx_http_xngin_resp_finalize(r, NGX_ERROR);
}


/* armed when a dead upstream can never finalize the held request:
   runs the close that consumes the hold's count ref, outside the
   filter stack */
static void
ngx_http_xngin_resp_finalize_ev(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t *rctx = ev->data;

    rctx->parent->resp_counted = 0;
    ngx_http_xngin_resp_finalize(rctx->parent->r, NGX_OK);
}


/* filter-context fail policy: emit the release, then — when a terminal
   answer (fail-close 503) went out while upstream is still delivering —
   arm an immediate abort so the conn frees instead of downloading the
   rest.  Finalizing inline would free the request under upstream's
   caller. */
static ngx_int_t
ngx_http_xngin_resp_fail_filter(ngx_http_xngin_ctx_t *rctx,
    const char *err)
{
    ngx_http_xngin_ctx_t  *ctx = rctx->parent;
    ngx_http_request_t    *r = ctx->r;
    ngx_int_t              rc;

    rc = ngx_http_xngin_resp_fail(rctx, err);

    ngx_http_xngin_resp_unhold_filter(ctx);

    if (ctx->res_body_set && rctx->timer != NULL
        && r->upstream != NULL
        && r->upstream->peer.connection != NULL)
    {
        if (rctx->timer->timer_set) {
            ngx_del_timer(rctx->timer);
        }
        rctx->timer->data = rctx;
        rctx->timer->handler = ngx_http_xngin_resp_abort_ev;
        rctx->timer->log = r->connection->log;
        ngx_add_timer(rctx->timer, 1);
    }

    return (rc >= NGX_HTTP_SPECIAL_RESPONSE) ? NGX_ERROR : rc;
}


/*
 * async completion: emit the release, then re-run request finalization.
 * The hold parks on a count ref — this finalize consumes it via
 * ngx_http_close_request (or terminates, which force-resets the count).
 *
 * EVENT-CONTEXT ONLY: verdicts, timers and conn failures may call this —
 * never from inside a header/body filter, where finalizing frees the
 * request while upstream is still on the stack (use-after-free).
 */
void
ngx_http_xngin_resp_finish(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_t *r = ctx->r;

    if (!ctx->resp_body_done) {
        if (ctx->res_body_set) {
            /* terminal answer (deny/503/redirect/replacement) emitted
               while upstream is still delivering: the original is
               void, so terminate now — its cleanup sweep kills the
               upstream conn and releases the keep-alive slot instead
               of pinning it until upstream EOF (and terminate's own
               handler force-resets count, reaping the request) */
            ctx->resp_counted = 0;
            ngx_http_xngin_resp_terminate(r);
        }
        /* no terminal answer: if upstream is still running its own
           finalize completes the request — drop the hold ref so that
           close reaches 0; if the producer is gone the ref is consumed
           by a finalize here (this is event context — safe to close) */
        if (ctx->resp_counted) {
            ctx->resp_counted = 0;
            if (r->upstream != NULL && r->upstream->cleanup != NULL) {
                r->main->count--;
            } else {
                ngx_http_xngin_resp_finalize(r, NGX_OK);
            }
        }
        return;
    }

    ctx->resp_counted = 0;
    ngx_http_xngin_resp_finalize(r, NGX_OK);
}


/* single memory buf around s */
static ngx_chain_t *
ngx_http_xngin_mem_chain(ngx_http_request_t *r, ngx_str_t *s)
{
    ngx_buf_t    *b;
    ngx_chain_t  *cl;

    b = ngx_calloc_buf(r->pool);
    cl = ngx_alloc_chain_link(r->pool);
    if (b == NULL || cl == NULL) {
        return NULL;
    }

    if (s && s->len) {
        b->pos = s->data;
        b->last = s->data + s->len;
        b->memory = 1;
    }

    b->last_buf = 1;
    b->last_in_chain = 1;

    cl->buf = b;
    cl->next = NULL;

    return cl;
}


/* ---------- header filter ---------- */

/* pick_caps failed: -2 = the group can't serve — conns that
   negotiated RESP but are down/saturated, or agents that never
   completed hello at all (a dead group is a down agent, not a
   RESP-less one); 0 = some agent hello'd without RESP — it really
   can't inspect */
static ngx_int_t
ngx_http_xngin_resp_negotiated(ngx_http_xngin_group_t *g)
{
    ngx_uint_t              i;
    ngx_http_xngin_agent_t *a = g->agents.elts;
    ngx_http_xngin_conn_t  *c;

    for (i = 0; i < g->agents.nelts; i++) {
        for (c = a[i].conns; c; c = c->next) {
            if (c->ready) {
                return (c->agent_caps & XNAP_CAP_RESP) ? -2 : 0;
            }
        }
    }

    return -2;
}


/* the group whose agents see responses */
static ngx_inline ngx_http_xngin_group_t *
ngx_http_xngin_resp_group(ngx_http_xngin_loc_conf_t *lcf)
{
    return lcf->response_group ? lcf->response_group : lcf->group;
}


/* a new tap's per-conn send-queue limit: XNAP_TAP_QUEUE_WINDOWS full
   windows of this location's res_body_max, at least XNAP_TAP_QUEUE_MIN
   (see there) — a 64k window keeps the fixed 4 MiB, a 1m window
   admits taps up to 8 MiB of backlog */
static ngx_inline size_t
ngx_http_xngin_tap_qmax(ngx_http_xngin_loc_conf_t *lcf)
{
    if (lcf->res_body_max > NGX_MAX_SIZE_T_VALUE / XNAP_TAP_QUEUE_WINDOWS) {
        return NGX_MAX_SIZE_T_VALUE;
    }

    return ngx_max((size_t) XNAP_TAP_QUEUE_MIN,
                   XNAP_TAP_QUEUE_WINDOWS * lcf->res_body_max);
}


/* responses neither mode inspects: a resp stream already exists,
   a verdict replaced the body or output was already released, the
   module generated the response (also when an error_page renders
   the module's deny), or there is no body (HEAD, or a status without
   one).  HEAD: header_only is set by the bottom header filter only,
   so check the method.  `ctx` may be NULL (response-only tap) */
static ngx_uint_t
ngx_http_xngin_resp_skip(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    ngx_uint_t  st = r->headers_out.status;

    if (ctx && (ctx->resp_ctx || ctx->own_resp || ctx->res_body_set
                || ctx->resp_sent))
    {
        return 1;
    }

    if (r->header_only || r->method == NGX_HTTP_HEAD
        || st < NGX_HTTP_OK || st == NGX_HTTP_NO_CONTENT
        || st == NGX_HTTP_NOT_MODIFIED)
    {
        return 1;
    }

    return ngx_http_xngin_redirected_own_resp(r);
}


/* 1 = hold for inspection, 0 = pass through, -1 = declared length is
   over res_body_max under xngin_res_oversize=fail, -2 = RESP agents
   exist but none can serve (both negatives run the fail policy) */
static ngx_int_t
ngx_http_xngin_resp_eligible(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_xngin_group_t  *g;

    /* upstream AND local responses are inspected — the only exclusion
       is content the module itself generated (resp_skip).  Hold mode
       belongs to request inspection: locations without xngin_enable
       on + xngin_group hold nothing */
    if (!lcf->enable || lcf->group == NULL
        || ngx_http_xngin_resp_skip(r, ctx))
    {
        return 0;
    }

    /* a streaming response (proxy_buffering off / X-Accel-Buffering:
       no) can't be held — the client must see chunks as they arrive,
       so the hold is bypassed entirely rather than buffered to EOF */
    if (r->upstream && !r->upstream->buffering) {
        return 0;
    }

    /* inherently-streamed content types: SSE is an unbounded event
       stream the client must see live, and gRPC bodies are
       length-prefixed-message frames whose semantics complete only in
       the trailers — both are uninspectable as buffered entities, so
       pass through like !buffering rather than holding to EOF */
    {
        ngx_str_t *ct = &r->headers_out.content_type;

        if (ct->len == sizeof("text/event-stream") - 1
            && ngx_strncasecmp(ct->data, (u_char *) "text/event-stream",
                               ct->len) == 0)
        {
            return 0;
        }

        if (ct->len > sizeof("application/grpc") - 1
            && ngx_strncasecmp(ct->data, (u_char *) "application/grpc",
                               sizeof("application/grpc") - 1) == 0
            && (ct->data[sizeof("application/grpc") - 1] == '+'
                || ct->data[sizeof("application/grpc") - 1] == '-'
                || ct->data[sizeof("application/grpc") - 1] == ';'))
        {
            return 0;
        }

        if (ct->len == sizeof("application/grpc") - 1
            && ngx_strncasecmp(ct->data, (u_char *) "application/grpc",
                               ct->len) == 0)
        {
            return 0;
        }
    }

    /* a sliced response reassembles through subrequests whose bodies
       enter the chain at postpone — below our filter — so the hold
       only ever sees slice 1 and its release collides with the slice
       filter's sync markers ("zero size buf in writer"); uninspectable
       like a streaming body: pass through under every fail mode —
       xngin_fail governs agent health, not structural
       uninspectability */
    if (&ngx_http_slice_filter_module != NULL
        && ngx_http_get_module_ctx(r->main,
                                   ngx_http_slice_filter_module)
           != NULL)
    {
        if (!ngx_http_xngin_slice_warned) {
            ngx_http_xngin_slice_warned = 1;
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: sliced responses bypass xngin_response "
                          "inspection (incl. under xngin_fail close)");
        }
        return 0;
    }

    /* hold mode holds every type unless xngin_response_types is set */
    if (lcf->res_types_set
        && ngx_http_test_content_type(r, &lcf->res_types) == NULL)
    {
        return 0;
    }

    g = ngx_http_xngin_resp_group(lcf);

    /* hold only if some ready conn negotiated RESP — conns that did
       but can't serve (down, saturated, over the send-queue hwm) run
       the fail policy instead of silently skipping inspection */
    if (ngx_http_xngin_conn_pick_caps(g, XNAP_CAP_RESP) == NULL) {
        return ngx_http_xngin_resp_negotiated(g);
    }

    /* declared length already over the cap: the body can never be
       inspected in full — xngin_res_oversize picks pass-through vs
       the fail policy */
    if (r->headers_out.content_length_n > (off_t) lcf->res_body_max) {
        return (lcf->res_oversize == XNAP_RESOVER_FAIL) ? -1 : 0;
    }

    return 1;
}


/* response Content-Encoding → XNAP_DEC_*; name kept for the NOTIFY.
   Only an exact single token is decodable: stacked codings
   ("gzip, gzip"), a second Content-Encoding header, or an unknown
   token yield XNAP_DEC_BAD — the wire bytes the client decodes can't
   be reproduced for the agent, so the caller runs the fail policy
   rather than forwarding raw bytes nobody inspected. */
static unsigned
ngx_http_xngin_content_enc(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;
    ngx_str_t        *v;
    unsigned          enc = XNAP_DEC_NONE;
    ngx_uint_t        seen = 0;

    part = &r->headers_out.headers.part;
    h = part->elts;

    for (i = 0; ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len != sizeof("content-encoding") - 1
            || h[i].hash == 0
            || ngx_strncasecmp(h[i].key.data,
                               (u_char *) "content-encoding",
                               h[i].key.len) != 0)
        {
            continue;
        }

        if (seen) {
            return XNAP_DEC_BAD;   /* second Content-Encoding header */
        }
        seen = 1;

        v = &h[i].value;
        ctx->dec_name = *v;

        if ((v->len == 4 && ngx_strncasecmp(v->data, (u_char *) "gzip", 4)
             == 0)
            || (v->len == 6
                && ngx_strncasecmp(v->data, (u_char *) "x-gzip", 6) == 0)
            || (v->len == 7
                && ngx_strncasecmp(v->data, (u_char *) "deflate", 7) == 0))
        {
            enc = XNAP_DEC_GZIP;
            continue;
        }

        if (v->len == 2
            && ngx_strncasecmp(v->data, (u_char *) "br", 2) == 0)
        {
            enc = XNAP_DEC_BR;
            continue;
        }

        if (v->len == 8
            && ngx_strncasecmp(v->data, (u_char *) "identity", 8) == 0)
        {
            continue;   /* no transform: wire bytes are the plaintext */
        }

        return XNAP_DEC_BAD;
    }

    return enc;
}


/* spawn the response-inspection stream ctx + timer */
static ngx_http_xngin_ctx_t *
ngx_http_xngin_resp_ctx_new(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_ctx_t *rctx;

    rctx = ngx_pcalloc(r->pool, sizeof(ngx_http_xngin_ctx_t));
    if (rctx == NULL) {
        return NULL;
    }

    rctx->is_resp = 1;
    rctx->parent = ctx;
    rctx->r = r;

    rctx->timer = ngx_pcalloc(r->pool, sizeof(ngx_event_t));
    if (rctx->timer == NULL) {
        return NULL;
    }
    rctx->timer->handler = ngx_http_xngin_resp_timeout;
    rctx->timer->data = rctx;
    rctx->timer->log = r->connection->log;

    ctx->resp_ctx = rctx;
    return rctx;
}


ngx_int_t
ngx_http_xngin_header_filter(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t      *ctx, *rctx;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_int_t                  rc;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (r != r->main) {
        return ngx_http_xngin_next_header(r);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (lcf->response == XNAP_RESP_ASYNC) {
        ctx = ngx_http_xngin_tap_start(r, lcf);

    } else if (ctx == NULL && lcf->response == XNAP_RESP_ON) {
        /* a local `return`/`rewrite`-phase answer (or any path that
           never ran an xngin phase handler) still owns an inspectable
           response — plant the ctx here rather than skipping the hold
           entirely */
        ctx = ngx_http_xngin_ctx_new(r);
    }

    if (ctx == NULL) {
        return ngx_http_xngin_next_header(r);
    }

    rc = (lcf->response == XNAP_RESP_ON)
         ? ngx_http_xngin_resp_eligible(r, ctx, lcf) : 0;

    if (rc < 0) {
        /* never inspectable — rc -1: declared Content-Length over
           res_body_max under xngin_res_oversize=fail; rc -2: RESP
           conns exist but none usable.  Run the fail policy instead
           of releasing uninspected bytes */
        rctx = ngx_http_xngin_resp_ctx_new(r, ctx);
        if (rctx == NULL) {
            ngx_http_xngin_res_hdr_apply(r, ctx);
            return ngx_http_xngin_next_header(r);
        }
        /* filter context: the fail policy releases inline; a terminal
           answer additionally aborts the still-running upstream */
        return ngx_http_xngin_resp_fail_filter(rctx,
                   rc == -1 ? "oversize" : "down");
    }

    if (rc > 0)
    {
        /*
         * Early dispatch: the http-response NOTIFY (headers + status)
         * goes out now; body frames stream through resp_collect as
         * chunks arrive — the agent analyzes while the response is
         * still downloading.  The held copy is kept for release/deny.
         */
        rctx = ngx_http_xngin_resp_ctx_new(r, ctx);
        if (rctx != NULL) {
            ctx->decompress = ngx_http_xngin_content_enc(r, ctx);
            if (ctx->decompress == XNAP_DEC_BAD) {
                /* Content-Encoding the engine can't decode exactly:
                   what the client receives is uninspectable — run the
                   fail policy, never forward the bytes blind */
                return ngx_http_xngin_resp_fail_filter(rctx,
                           "content-enc");
            }
            /* stream body frames only when a body is coming:
               CL > 0 or unknown (chunked); CL == 0 means none */
            rctx->body_stream = (r->headers_out.content_length_n != 0
                                 && !r->main->filter_finalize);
            if (ngx_http_xngin_resp_dispatch(rctx) != NGX_OK) {
                /* NOTIFY couldn't be sent — the response is
                   uninspectable; run the fail policy rather than
                   releasing the bytes blind */
                return ngx_http_xngin_resp_fail_filter(rctx, "down");
            }
        }

        if (rctx == NULL) {
            /* no agent stream: don't hold at all */
            ngx_http_xngin_res_hdr_apply(r, ctx);
            return ngx_http_xngin_next_header(r);
        }

        if (r->main->filter_finalize) {
            /* observe-only: a filter-triggered special response (the
               not_modified filter's 412 is the live case) maps its
               error_page hop's NGX_DONE back to NGX_ERROR on unwind —
               the request is then terminated whether it parked on a
               verdict or not.  The NOTIFY already went out; detach the
               stream so a late verdict is a clean no-op and emit */
            if (rctx->timer->timer_set) {
                ngx_del_timer(rctx->timer);
            }
            if (rctx->conn) {
                ngx_http_xngin_stream_del(rctx->conn, rctx->stream_id);
                rctx->conn = NULL;
            }
            rctx->state = XNAP_ST_DONE;
            ngx_http_xngin_res_hdr_apply(r, ctx);
            return ngx_http_xngin_next_header(r);
        }

        /* proxy_store would write the upstream body to disk as it
           arrives — before any verdict; a denied body must never
           reach the store, so the write path is disarmed while held.
           It cannot be re-armed on allow: p->cacheable is fixed right
           after send_header and the rename only fires inside
           process_request at upstream_done — *_store is dead for any
           held response, allowed or denied */
        if (r->upstream && r->upstream->store) {
            r->upstream->store = 0;
            if (!ngx_http_xngin_store_warned) {
                ngx_http_xngin_store_warned = 1;
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                              "xngin: *_store is disabled while a response "
                              "is held for verdict; allowed held responses "
                              "are not stored either");
            }
        }

        ctx->resp_hold = 1;
        ctx->resp_held_tail = &ctx->resp_held;
        /* park on a count ref, NOT the buffered bit: the divert installs
           test_reading, which 499s a half-closed client mid-hold even
           under proxy_ignore_client_abort.  A count ref parks with the
           read handler upstream left (block_reading / broken-conn check)
           and each finalize consumes it like the buffered divert's. */
        r->main->count++;
        ctx->resp_counted = 1;
        /* held bodies must be memory bufs — copy_filter only reads
           in_file ranges when a filter asked for it */
        r->filter_need_in_memory = 1;
        return NGX_OK;
    }

    if (ctx->res_body_set) {
        ngx_http_xngin_resp_entity_scrub(r, ctx);
        ngx_http_clear_content_length(r);
        ngx_http_clear_etag(r);
        ngx_http_clear_last_modified(r);
    }

    ngx_http_xngin_res_hdr_apply(r, ctx);

    return ngx_http_xngin_next_header(r);
}


/* ---------- body filter ---------- */

ngx_int_t
ngx_http_xngin_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_http_xngin_ctx_t *ctx;
    ngx_chain_t          *cl;
    ngx_chain_t          *out;
    ngx_int_t             rc;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (ctx == NULL || r != r->main) {
        return ngx_http_xngin_next_body(r, in);
    }

    /* async tap: copy a prefix to the agent, pass everything on */
    if (ctx->resp_ctx && ctx->resp_ctx->tap && !ctx->resp_ctx->tap_done
        && in)
    {
        ngx_http_xngin_tap_body(r, ctx->resp_ctx, in);
    }

    /* response round-trip buffering */
    if (ctx->resp_hold) {
        return ngx_http_xngin_resp_collect(r, ctx, in);
    }


    /* verdict-time res-body: swallow upstream body, emit replacement once */
    if (ctx->res_body_set) {
        for (cl = in; cl; cl = cl->next) {
            if (cl->buf) {
                cl->buf->pos = cl->buf->last;
                /* in_file bufs are positioned by file offsets, not
                   pos/last — consume the range too, or a forwarded
                   chain would re-emit it from the start */
                if (cl->buf->in_file) {
                    cl->buf->file_pos = cl->buf->file_last;
                }
            }
        }

        if (ctx->res_done) {
            return NGX_OK;
        }

        ctx->res_done = 1;

        if (r->header_only || r->method == NGX_HTTP_HEAD) {
            return NGX_OK;
        }

        out = ngx_http_xngin_mem_chain(r, &ctx->res_body);
        if (out == NULL) {
            return NGX_ERROR;
        }

        rc = ngx_http_xngin_next_body(r, out);
        ctx->resp_sent = 1;
        return rc;
    }

    return ngx_http_xngin_next_body(r, in);
}


/* ---------- async response tap (xngin_response async) ---------- */

/*
 * The tap sends the http-response NOTIFY (flag ASYNC) from the header
 * filter and copies the first res_body_max body bytes as BODY frames
 * from the body filter, while every buffer passes on unchanged.  It
 * never holds, never decompresses (the agent decodes), ignores the
 * verdict and has no timer or fail policy.  A request without a
 * request step gets a minimal ctx here (response-only configuration).
 * Returns the request's ctx (NULL when it has none).
 */
static ngx_http_xngin_ctx_t *
ngx_http_xngin_tap_start(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_xngin_ctx_t   *ctx, *rctx;
    ngx_http_xngin_group_t *g;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    g = ngx_http_xngin_resp_group(lcf);
    if (g == NULL || ngx_http_xngin_resp_skip(r, ctx)) {
        return ctx;
    }

    /* Range: the client's Range never reaches the upstream server
       (the access handler strips it), so a 206 here is a window an
       upstream sent on its own (or for a Range the operator forwards)
       and is tapped as what the client gets: status 206, its own
       length.  A Range request nginx answers itself is tapped too —
       skipping it would let one client header hide the body:
       resp_dispatch claims no length for it (see there).
       ngx_http_not_modified_filter runs BEFORE this filter: a local
       304 arrives here as 304, a 412 as its own error page */

    /* no Content-Type never matches a type list (`*` taps it) */
    if (ngx_http_test_content_type(r, &lcf->res_types) == NULL) {
        return ctx;
    }

    if (ctx == NULL) {
        ctx = ngx_http_xngin_ctx_new(r);
        if (ctx == NULL) {
            return NULL;
        }
    }

    rctx = ngx_http_xngin_resp_ctx_new(r, ctx);
    if (rctx == NULL) {
        return ctx;
    }

    rctx->tap = 1;
    rctx->body_stream = (r->headers_out.content_length_n != 0);

    if (ngx_http_xngin_resp_dispatch(rctx) != NGX_OK) {
        /* no conn that negotiated the tap's caps and has spare
           capacity, or encode failure: skip, never fail */
        ctx->resp_ctx = NULL;
        g->tap_dropped++;
        return ctx;
    }

    g->tap_sent++;
    return ctx;
}


/* drop a half-filled tap frame (stream ends, aborts or its conn
   died): the pkt was never queued, so it is plain ngx_alloc memory —
   free it directly rather than into a possibly dead conn's freelist */
static void
ngx_http_xngin_tap_drop(ngx_http_xngin_ctx_t *rctx)
{
    if (rctx->tap_pkt) {
        ngx_free(rctx->tap_pkt);
        rctx->tap_pkt = NULL;
    }
}


/*
 * Every way a tap ends comes through here: LAST queued, an agent
 * verdict, the conn failing, or a local failure (`send_abort`: the agent
 * got no LAST, so tell it the stream is gone).  The engine needs
 * nothing back once LAST is queued (the verdict is optional — an
 * agent sends one only to stop a tap early), so the stream slot is
 * freed now rather than at request end.  A tap that still holds
 * rctx->conn is therefore open on the agent: resp_abort ABORTs it.
 */
static void
ngx_http_xngin_tap_finish(ngx_http_xngin_ctx_t *rctx, ngx_uint_t send_abort)
{
    ngx_http_xngin_conn_t *conn = rctx->conn;

    ngx_http_xngin_tap_drop(rctx);

    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    rctx->tap_done = 1;
    rctx->state = XNAP_ST_DONE;

    if (conn == NULL) {
        return;
    }

    rctx->conn = NULL;
    ngx_http_xngin_stream_del(conn, rctx->stream_id);

    if (send_abort) {
        /* queue, not send: this may run inside the body filter */
        (void) ngx_http_xngin_conn_queue(conn, XNAP_FRAME_ABORT, 0,
                                         rctx->stream_id, rctx->frame_id++,
                                         NULL, 0);
    }

    ngx_http_xngin_conn_post(conn);
}


/* queue the tap's terminal BODY frame (`fl`: LAST, maybe TRUNCATED)
   and finish the tap; on error the caller finishes it with ABORT */
static ngx_int_t
ngx_http_xngin_tap_last(ngx_http_xngin_ctx_t *rctx, uint32_t fl)
{
    ngx_http_xngin_conn_t *conn = rctx->conn;

    if (rctx->tap_pkt) {
        if (ngx_http_xngin_tap_commit(rctx, fl) != NGX_OK) {
            return NGX_ERROR;
        }

    } else if (ngx_http_xngin_conn_queue(conn, XNAP_FRAME_BODY, fl,
                   rctx->stream_id, rctx->frame_id++, NULL, 0)
               != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* conn was picked from the group tap_start counted on */
    if (fl & XNAP_FL_BODY_TRUNCATED) {
        conn->agent->group->tap_trunc++;
    }

    ngx_http_xngin_tap_finish(rctx, 0);
    return NGX_OK;
}


/* queue the pending tap frame with `flags` */
static ngx_int_t
ngx_http_xngin_tap_commit(ngx_http_xngin_ctx_t *rctx, uint32_t flags)
{
    ngx_xnap_pkt_t  *pkt = rctx->tap_pkt;

    rctx->tap_pkt = NULL;

    /* commit frees the pkt itself on error */
    return ngx_http_xngin_conn_pkt_commit(rctx->conn, pkt, XNAP_FRAME_BODY,
                                          flags, rctx->stream_id,
                                          rctx->frame_id++, rctx->tap_fill);
}


/*
 * Copy the tapped prefix of the body into BODY frames.  Bytes are
 * packed into one send pkt up to the frame cap (max_frame - 32) across
 * bufs and across body-filter calls, so small proxy buffers cost a
 * frame per ~max_frame bytes instead of one per buf.  Bytes are copied
 * (upstream recycles its buffers once the write filter consumed them);
 * file ranges are read straight into the pkt.  A frame goes out when
 * the next byte finds it full, on the terminal buf (LAST, or
 * LAST|TRUNCATED at the cap), or at the end of a call that carried a
 * flush buf (unbuffered/streaming responses).  An unfinished frame is
 * dropped when the stream aborts.
 */
static void
ngx_http_xngin_tap_body(ngx_http_request_t *r, ngx_http_xngin_ctx_t *rctx,
    ngx_chain_t *in)
{
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_xngin_conn_t     *conn = rctx->conn;
    ngx_chain_t               *cl;
    ngx_buf_t                 *b;
    size_t                     chunk_max, room, n, want, left, est, k;
    off_t                      fpos, cl_n;
    ssize_t                    got;
    uint32_t                   fl;
    unsigned                   last, chain_last, flush;
    u_char                    *mpos, *p;

    /* conn != NULL: every path that clears it either finishes the tap
       (tap_done) or detaches resp_ctx, and the body filter calls us
       for neither */

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    chunk_max = ngx_http_xngin_chunk_max(conn);

    /* bytes this call carries, and whether the body ends in it: sizes
       a new pkt so small bodies don't take a max_frame pkt */
    left = 0;
    chain_last = 0;
    flush = 0;
    for (cl = in; cl; cl = cl->next) {
        b = cl->buf;
        if (b == NULL) {
            continue;
        }
        if (ngx_buf_in_memory(b)) {
            left += b->last - b->pos;
        } else if (b->in_file) {
            left += (size_t) (b->file_last - b->file_pos);
        }
        chain_last |= b->last_buf || b->last_in_chain;
        flush |= b->flush;
    }

    cl_n = r->headers_out.content_length_n;

    for (cl = in; cl && !rctx->tap_done; cl = cl->next) {
        b = cl->buf;
        if (b == NULL) {
            continue;
        }

        last = b->last_buf || b->last_in_chain;
        room = (lcf->res_body_max > rctx->tap_len)
               ? lcf->res_body_max - rctx->tap_len : 0;

        if (ngx_buf_in_memory(b)) {
            n = b->last - b->pos;
        } else if (b->in_file) {
            n = (size_t) (b->file_last - b->file_pos);
        } else {
            n = 0;
        }

        if (n > room) {
            /* cap reached inside this buf: send what fits, then stop */
            fl = XNAP_FL_BODY_LAST | XNAP_FL_BODY_TRUNCATED;
            want = room;
        } else {
            fl = last ? XNAP_FL_BODY_LAST : 0;
            want = n;
        }

        mpos = b->pos;
        fpos = b->file_pos;

        while (want) {
            /* a full frame ships only once more bytes need room, so
               the terminal flags can still ride on it */
            if (rctx->tap_pkt && rctx->tap_fill == rctx->tap_pcap
                && ngx_http_xngin_tap_commit(rctx, 0) != NGX_OK)
            {
                goto failed;
            }

            if (rctx->tap_pkt == NULL) {
                /* expected bytes still to come: this call's when the
                   body ends here, else the declared remainder (at
                   least this call's), else unknown — a full frame */
                if (chain_last) {
                    est = left;
                } else if (cl_n >= 0) {
                    est = (cl_n > (off_t) rctx->tap_len)
                          ? (size_t) (cl_n - rctx->tap_len) : 0;
                    est = ngx_max(est, left);
                } else {
                    est = chunk_max;
                }

                rctx->tap_pcap = ngx_min(chunk_max, ngx_min(room, est));
                rctx->tap_fill = 0;

                if (ngx_http_xngin_conn_pkt_reserve(conn, rctx->tap_pcap,
                                                    &rctx->tap_pkt)
                    == NULL)
                {
                    rctx->tap_pkt = NULL;
                    goto failed;
                }
            }

            p = rctx->tap_pkt->data + XNAP_PKT_HEADROOM + rctx->tap_fill;
            k = ngx_min(want, rctx->tap_pcap - rctx->tap_fill);

            if (ngx_buf_in_memory(b)) {
                ngx_memcpy(p, mpos, k);
                mpos += k;

            } else {
                /* file-backed (static file, proxy temp file, cache):
                   read the prefix straight into the frame.  This is a
                   blocking pread in the event loop, outside aio/aio
                   threads: at most res_body_max per response, but a
                   cold page cache stalls the worker for its duration */
                got = ngx_read_file(b->file, p, k, fpos);
                if (got <= 0) {
                    goto failed;
                }
                k = (size_t) got;
                fpos += got;
            }

            rctx->tap_fill += k;
            rctx->tap_len += k;
            want -= k;
            room -= k;
            left -= k;
        }

        if (fl == 0) {
            continue;
        }

        if (ngx_http_xngin_tap_last(rctx, fl) != NGX_OK) {
            goto failed;
        }
    }

    if (flush && rctx->tap_pkt && rctx->tap_fill
        && ngx_http_xngin_tap_commit(rctx, 0) != NGX_OK)
    {
        goto failed;
    }

    /* tap_last already posted (and released conn) when the tap ended */
    if (!rctx->tap_done) {
        ngx_http_xngin_conn_post(conn);
    }

    return;

failed:

    /* read, alloc or queue failure, or the conn died under us
       (conn_failed may already have run): the agent has no LAST —
       ABORT the stream and free its slot */
    ngx_http_xngin_tap_finish(rctx, 1);
}


/* ---------- http-response round-trip ---------- */

/* queue one response-body chunk as BODY frames on the open resp stream */
static void
ngx_http_xngin_resp_stream_send(ngx_http_xngin_ctx_t *rctx,
    u_char *pos, size_t len, unsigned last)
{
    ngx_http_xngin_conn_t *conn = rctx->conn;
    size_t                 chunk_max, n;
    uint32_t               flags;

    chunk_max = ngx_http_xngin_chunk_max(conn);

    if (len == 0) {
        if (last) {
            ngx_http_xngin_conn_queue(conn, XNAP_FRAME_BODY,
                                      XNAP_FL_BODY_LAST,
                                      rctx->stream_id, rctx->frame_id++,
                                      NULL, 0);
        }
        return;
    }

    while (len) {
        n = (len > chunk_max) ? chunk_max : len;
        flags = (last && n == len) ? XNAP_FL_BODY_LAST : 0;

        /* pos points into the resp_held pool copy: stable until request
           cleanup, safe to borrow */
        if (ngx_http_xngin_conn_queue_ref(conn, XNAP_FRAME_BODY, flags,
                                          rctx->stream_id,
                                          rctx->frame_id++, pos, n,
                                          rctx->r->pool)
            != NGX_OK)
        {
            return;   /* conn_failed resolves the stream */
        }

        pos += n;
        len -= n;
    }
}


/* emit() for the incremental decoder: each plaintext chunk arrives in
   a fresh request-pool buffer — stream_send borrows it, stable until
   request cleanup like the resp_held copy */
static ngx_int_t
ngx_http_xngin_resp_dec_emit(void *data, u_char *p, size_t n)
{
    ngx_http_xngin_ctx_t *rctx = data;

    if (rctx->conn == NULL) {
        /* conn died mid-stream — stop producing; conn_failed resolves */
        return NGX_ABORT;
    }

    ngx_http_xngin_resp_stream_send(rctx, p, n, 0);
    return NGX_OK;
}


/* feed a collected wire chunk through the incremental decoder (created
   on first use); the last flag ends input so a truncated stream is a
   decode error, and NGX_BUSY applies the res_body_max over-cap policy —
   both mirror the last_buf whole-inflate semantics */
static ngx_int_t
ngx_http_xngin_resp_dec_feed(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_ctx_t *rctx,
    u_char *data, size_t n, unsigned last,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_xngin_conn_t  *conn;
    ngx_int_t               irc;

    if (ctx->dec == NULL) {
        ctx->dec = ngx_http_xngin_dec_new(r, ctx->decompress);
        if (ctx->dec == NULL) {
            rctx->body_stream = 0;
            rctx->stream_failed = 1;
            return ngx_http_xngin_resp_fail_filter(rctx, "inflate");
        }
    }

    irc = ngx_http_xngin_dec_feed(ctx->dec, r, data, n, last,
                                  ngx_http_xngin_resp_dec_emit, rctx,
                                  lcf->res_body_max, &ctx->dec_len);

    if (irc == NGX_OK || irc == NGX_ABORT) {
        /* NGX_ABORT: emit found the conn gone — conn_failed already
           flagged stream_failed; collect keeps buffering for the
           client-side release */
        return NGX_OK;
    }

    if (irc == NGX_BUSY) {
        /* decoded plaintext exceeds res_body_max: same over-cap policy
           as the undeclared-length path — pass releases the original
           compressed bytes untouched, fail runs the fail policy */
        if (rctx->repl_wait) {
            /* the stream carries a streamed replacement — deleting it
               or its timer would lose the incoming BODY frames.  The
               original is being discarded anyway, so the decoded cap
               is moot; let collect drop the tail for repl_done */
            return NGX_BUSY;
        }
        if (rctx->conn != NULL) {
            conn = rctx->conn;
            ngx_http_xngin_stream_del(conn, rctx->stream_id);
            rctx->conn = NULL;
            ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                   rctx->stream_id, rctx->frame_id++,
                                   NULL, 0);
        }
        rctx->body_stream = 0;
        if (lcf->res_oversize == XNAP_RESOVER_FAIL) {
            return ngx_http_xngin_resp_fail_filter(rctx, "oversize");
        }
        rctx->state = XNAP_ST_DONE;
        if (rctx->timer && rctx->timer->timer_set) {
            ngx_del_timer(rctx->timer);
        }
        /* dec_feed can be called mid-chain: part of "in" may still be
           unconsumed.  Leave resp_pass to the caller so it can forward
           the remainder of "in" after the held release — dropping it
           truncates the wire stream (a downstream inflater like
           ngx_http_gunzip sees a terminal marker with an unfinished
           stream and errors the request out). */
        return NGX_BUSY;
    }

    /* NGX_ERROR = corrupt compressed input: fail policy */
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "xngin: response inflate failed (rc=%i)", irc);
    rctx->body_stream = 0;
    rctx->stream_failed = 1;
    return ngx_http_xngin_resp_fail_filter(rctx, "inflate");
}


static ngx_int_t
ngx_http_xngin_resp_collect(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_chain_t *in)
{
    ngx_http_xngin_ctx_t      *rctx;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_chain_t               *cl, *nl;
    ngx_buf_t                 *nb;
    u_char                    *data;
    size_t                     n;
    int64_t                    t0;
    ngx_int_t                  rc;
    unsigned                   last = 0, send_last = 0;

    if (ctx->resp_pass) {
        return ngx_http_xngin_next_body(r, in);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    rctx = ctx->resp_ctx;

    if (r->upstream != NULL && r->upstream->cleanup == NULL
        && !ctx->resp_body_done)
    {
        /*
         * upstream already finalized (u->cleanup NULLed at the top of
           ngx_http_upstream_finalize_request — peer.conn clears even
           earlier) yet the body isn't marked done.  A terminal marker
           can legitimately arrive here: event_pipe pushes LAST through
           ngx_http_send_special AFTER finalize — those bufs must run
           the normal path so resp_body_done gets set.  Anything else
           (a FLUSH marker, or the write handler re-filtering NULL)
           means upstream died mid-hold — nothing ever reached the
           client (held headers included), so emit the fail-policy
           answer ourselves: partial held response under fail open,
           the 503 under fail close.
         */
        for (cl = in; cl; cl = cl->next) {
            if (cl->buf && cl->buf->last_buf) {
                break;
            }
        }

        if (cl == NULL) {
            if (rctx != NULL) {
                if (rctx->conn != NULL) {
                    ngx_http_xngin_conn_t *conn = rctx->conn;
                    ngx_http_xngin_stream_del(conn, rctx->stream_id);
                    rctx->conn = NULL;
                    ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                           rctx->stream_id,
                                           rctx->frame_id++, NULL, 0);
                }
                rctx->body_stream = 0;
                if (rctx->timer && rctx->timer->timer_set) {
                    ngx_del_timer(rctx->timer);
                }
                if (rctx->state == XNAP_ST_SENT) {
                    rctx->state = XNAP_ST_DONE;
                    ngx_str_set(&rctx->error, "down");
                }
            }
            ctx->resp_hold = 0;

            if (rctx != NULL) {
                rc = ngx_http_xngin_resp_fail(rctx, "down");
            } else {
                rc = ngx_http_xngin_resp_release(ctx, ctx->resp_held);
            }

            /* pass the marker through so the emitted release (or any
               postponed bytes) actually reaches the socket */
            (void) ngx_http_xngin_next_body(r, in);

            /* upstream is gone — nothing will ever finalize this
               request on its own again; defer a close to consume the
               hold ref (a filter-context finalize frees the request
               under the caller's stack) */
            ngx_http_xngin_resp_unhold_filter(ctx);

            return (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE)
                   ? NGX_ERROR : rc;
        }
    }

    for (cl = in; cl; cl = cl->next) {
        if (cl->buf == NULL) {
            continue;
        }

        /* static-file bodies arrive as file-reference bufs (NULL
           pos/last) — no copy_filter sits in this chain to put them
           in memory, so measure and read the file window directly */
        if (cl->buf->in_file && cl->buf->file != NULL) {
            n = (size_t) (cl->buf->file_last - cl->buf->file_pos);
        } else {
            n = cl->buf->last - cl->buf->pos;
        }

        if (n == 0) {
            /*
             * empty buf: drop it, unless it carries the terminal flags —
             * upstream often sends last_buf as a standalone empty marker,
             * and without it the write filter postpones the held chain
             * (size < postpone_output) and nothing ever reaches the wire.
             */
            if (cl->buf->last_buf || cl->buf->last_in_chain) {
                nb = ngx_calloc_buf(r->pool);
                nl = ngx_alloc_chain_link(r->pool);
                if (nb == NULL || nl == NULL) {
                    return NGX_ERROR;
                }
                nb->last_buf = cl->buf->last_buf;
                nb->last_in_chain = cl->buf->last_in_chain;
                nl->buf = nb;
                nl->next = NULL;
                *ctx->resp_held_tail = nl;
                ctx->resp_held_tail = &nl->next;
                last = 1;
                send_last = 1;   /* body ends without trailing data */
            }
            continue;
        }

        nb = ngx_calloc_buf(r->pool);
        nl = ngx_alloc_chain_link(r->pool);
        data = ngx_pnalloc(r->pool, n);

        if (nb == NULL || nl == NULL || data == NULL) {
            return NGX_ERROR;
        }

        if (cl->buf->in_file && cl->buf->file != NULL) {
            if (ngx_read_file(cl->buf->file, data, n,
                              cl->buf->file_pos) == NGX_ERROR)
            {
                return NGX_ERROR;
            }
            cl->buf->file_pos += n;
        } else {
            ngx_memcpy(data, cl->buf->pos, n);
        }
        nb->pos = data;
        nb->last = data + n;
        nb->memory = 1;
        nb->last_buf = cl->buf->last_buf;
        nb->last_in_chain = cl->buf->last_in_chain;

        nl->buf = nb;
        nl->next = NULL;
        *ctx->resp_held_tail = nl;
        ctx->resp_held_tail = &nl->next;
        ctx->resp_held_len += n;

        /* stream this chunk to the agent while the download continues;
           a compressed wire body feeds the incremental decoder — BODY
           frames carry plaintext, matching the NOTIFY's decompressed
           label */
        if (rctx != NULL && rctx->body_stream && rctx->conn != NULL) {
            t0 = ngx_http_xngin_t0();
            if (ctx->decompress == XNAP_DEC_NONE) {
                ngx_http_xngin_resp_stream_send(rctx, data, n,
                    nb->last_buf || nb->last_in_chain);
            } else {
                rc = ngx_http_xngin_resp_dec_feed(r, ctx, rctx,
                    data, n, nb->last_buf || nb->last_in_chain, lcf);
                if (rc == NGX_BUSY) {
                    if (rctx->repl_wait) {
                        /* a streamed replacement is already inbound on
                           the agent stream: the original must never
                           reach the client — drop held, swallow the
                           rest, and let repl_done emit the replacement
                           (same ordering as the wire-cap check below) */
                        cl->buf->pos = cl->buf->last;
                        if (cl->buf->in_file) {
                            cl->buf->file_pos = cl->buf->file_last;
                        }
                        ctx->resp_hold = 0;
                        ctx->res_done = 1;
                        return NGX_OK;
                    }
                    /* decoded-size over-cap mid-chain: release the held
                       prefix, then hand the rest of "in" downstream —
                       cl is consumed (its data is in held + the decoder)
                       so the pass starts at cl->next */
                    cl->buf->pos = cl->buf->last;
                    if (cl->buf->in_file) {
                        cl->buf->file_pos = cl->buf->file_last;
                    }
                    ctx->resp_pass = 1;
                    rc = ngx_http_xngin_resp_release_filter(ctx,
                                                          ctx->resp_held);
                    if (rc != NGX_ERROR && rc < NGX_HTTP_SPECIAL_RESPONSE
                        && cl->next != NULL)
                    {
                        rc = ngx_http_xngin_next_body(r, cl->next);
                    }
                    return (rc >= NGX_HTTP_SPECIAL_RESPONSE)
                           ? NGX_ERROR : rc;
                }
                if (rc != NGX_OK) {
                    return rc;
                }
            }
            if (t0) {
                rctx->enc_us += ngx_http_xngin_now_us() - t0;
            }
        }

        cl->buf->pos = cl->buf->last;   /* consumed */

        if (nb->last_buf || nb->last_in_chain) {
            last = 1;
        }
    }

    if (ctx->resp_held_len > lcf->res_body_max) {
        if (rctx != NULL && rctx->repl_wait) {
            /* a streamed replacement is already inbound on the agent
               stream: the original must never reach the client — drop
               held, swallow the rest (res_done under res_body_set), and
               let repl_done emit the replacement */
            ctx->resp_hold = 0;
            ctx->res_done = 1;
            return NGX_OK;
        }

        /*
         * cap hit on an undeclared-length body: release everything held,
         * pass through the rest.  Every buf in "in" was already consumed
         * into resp_held, so we must NOT forward it (zero-size
         * non-special bufs error the write filter); if this "in" ended
         * the response, carry the terminal flag on a special empty buf
         * appended to held.
         */
        if (last) {
            nb = ngx_calloc_buf(r->pool);
            nl = ngx_alloc_chain_link(r->pool);
            if (nb == NULL || nl == NULL) {
                return NGX_ERROR;
            }
            nb->last_buf = 1;
            nb->last_in_chain = 1;
            nl->buf = nb;
            nl->next = NULL;
            *ctx->resp_held_tail = nl;
            ctx->resp_held_tail = &nl->next;
        }

        /* the agent saw a partial stream: close it out — del + detach
           first: a failing send may close the conn synchronously and
           re-enter through conn_failed */
        if (rctx != NULL && rctx->conn != NULL) {
            ngx_http_xngin_conn_t *conn = rctx->conn;
            ngx_http_xngin_stream_del(conn, rctx->stream_id);
            rctx->conn = NULL;
            ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                   rctx->stream_id, rctx->frame_id++,
                                   NULL, 0);
        }
        if (rctx != NULL) {
            rctx->body_stream = 0;
        }

        if (rctx != NULL && lcf->res_oversize == XNAP_RESOVER_FAIL) {
            /* xngin_res_oversize=fail: the uninspected tail must not
               reach the client — run the fail policy */
            return ngx_http_xngin_resp_fail_filter(rctx, "oversize");
        }

        ctx->resp_pass = 1;
        return ngx_http_xngin_resp_release_filter(ctx, ctx->resp_held);
    }

    if (!last) {
        if (rctx != NULL && rctx->body_stream && rctx->conn != NULL) {
            t0 = ngx_http_xngin_t0();
            ngx_http_xngin_conn_post(rctx->conn);
            if (t0) {
                rctx->sys_us += ngx_http_xngin_now_us() - t0;
            }
        }
        return NGX_OK;
    }

    /* body complete: the stream is fully delivered */
    ctx->resp_body_done = 1;

    if (rctx != NULL && rctx->body_stream && rctx->conn != NULL
        && ctx->decompress != XNAP_DEC_NONE)
    {
        /* compressed body: plaintext already streamed incrementally —
           the empty feed runs the truncation check, then the LAST flag
           goes out on an empty frame; the wire bytes stay compressed */
        ngx_int_t   irc;

        t0 = ngx_http_xngin_t0();
        if (ctx->dec == NULL) {
            /* no data bufs ever arrived — nothing to finish */
            irc = NGX_OK;
        } else {
            irc = ngx_http_xngin_dec_feed(ctx->dec, r, NULL, 0, 1,
                        ngx_http_xngin_resp_dec_emit, rctx,
                        lcf->res_body_max, &ctx->dec_len);
        }
        if (t0) {
            rctx->enc_us += ngx_http_xngin_now_us() - t0;
        }

        if (irc == NGX_ABORT) {
            /* conn died mid-emit — conn_failed resolves via
               stream_failed; nothing more to send */
            rctx->body_stream = 0;
        } else if (irc == NGX_OK) {
            ngx_http_xngin_resp_stream_send(rctx, NULL, 0, 1);
            t0 = ngx_http_xngin_t0();
            ngx_http_xngin_conn_post(rctx->conn);
            if (t0) {
                rctx->sys_us += ngx_http_xngin_now_us() - t0;
            }
            rctx->body_stream = 0;
            send_last = 0;
        } else if (irc == NGX_BUSY) {
            /* decoded plaintext exceeds res_body_max: same over-cap
               policy as the undeclared-length path — pass releases
               the original compressed bytes untouched, fail runs the
               fail policy */
            if (rctx->repl_wait) {
                /* the stream carries a streamed replacement — deleting
                   it or its timer would lose the incoming BODY frames.
                   The original is being discarded anyway; res_done
                   under res_body_set swallows the tail while repl_done
                   produces the streamed body */
                ctx->resp_hold = 0;
                ctx->res_done = 1;
                return NGX_OK;
            }
            if (rctx->conn != NULL) {
                ngx_http_xngin_conn_t *conn = rctx->conn;
                ngx_http_xngin_stream_del(conn, rctx->stream_id);
                rctx->conn = NULL;
                ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                         rctx->stream_id,
                                         rctx->frame_id++, NULL, 0);
            }
            rctx->body_stream = 0;
            if (lcf->res_oversize == XNAP_RESOVER_FAIL) {
                return ngx_http_xngin_resp_fail_filter(rctx, "oversize");
            }
            rctx->state = XNAP_ST_DONE;
            if (rctx->timer && rctx->timer->timer_set) {
                ngx_del_timer(rctx->timer);
            }
            ctx->resp_pass = 1;
            /* filter context: release inline; upstream finalize
               completes the request */
            return ngx_http_xngin_resp_release_filter(ctx,
                                                      ctx->resp_held);
        } else {
            /* NGX_ERROR = corrupt compressed input: fail policy */
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: response inflate failed (rc=%i)", irc);
            rctx->body_stream = 0;
            rctx->stream_failed = 1;
            return ngx_http_xngin_resp_fail_filter(rctx, "inflate");
        }

    } else if (rctx != NULL && rctx->body_stream && rctx->conn != NULL) {
        if (send_last) {
            /* the final buf carried no data — the LAST flag still
               has to reach the agent */
            ngx_http_xngin_resp_stream_send(rctx, NULL, 0, 1);
        }
        t0 = ngx_http_xngin_t0();
        ngx_http_xngin_conn_post(rctx->conn);
        if (t0) {
            rctx->sys_us += ngx_http_xngin_now_us() - t0;
        }
    }
    if (rctx != NULL) {
        rctx->body_stream = 0;
    }

    if (rctx == NULL) {
        /* dispatch failed at header time: nothing held should exist,
           but release defensively */
        (void) ngx_http_xngin_resp_release_filter(ctx, ctx->resp_held);
        return NGX_OK;
    }

    if (rctx->stream_failed) {
        /* conn died / timed out mid-download; the body is fully
           buffered now, so the fail policy can run safely */
        return ngx_http_xngin_resp_fail_filter(rctx, "down");
    }

    if (rctx->state == XNAP_ST_DONE) {
        /* early verdict already handled release/deny */
        return NGX_OK;
    }

    if (rctx->conn != NULL && !rctx->timer->timer_set) {
        ngx_add_timer(rctx->timer, lcf->timeout);
    }

    return NGX_OK;
}


/* build the http-response NOTIFY payload; body_len is the declared
   Content-Length (>0), 0 when none/unknown, -1 when the declared one
   is not what the BODY frames carry (content-length omitted too) */
static ngx_int_t
ngx_http_xngin_resp_notify(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_xnap_wbuf_t *wb, off_t body_len,
    unsigned slim)
{
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_str_t                  msg = ngx_string("http-response");
    u_char                     vbuf[8], *v;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (ngx_xnap_wbuf_varint(wb, msg.len) != NGX_OK
        || ngx_xnap_wbuf_bytes(wb, msg.data, msg.len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_xnap_wbuf_kv_name(wb, "status");
    ngx_xnap_wbuf_u8(wb, XNAP_VT_UINT32);
    ngx_xnap_wbuf_varint(wb, r->headers_out.status);

    v = ngx_snprintf(vbuf, sizeof(vbuf), "%d.%d",
                     (int) (r->http_version / 1000),
                     (int) (r->http_version % 1000));
    ngx_xnap_wbuf_kv_str(wb, "http-version", vbuf, v - vbuf);

    ngx_xnap_wbuf_kv_str(wb, "method",
                       r->method_name.data, r->method_name.len);
    ngx_xnap_wbuf_kv_str(wb, "uri", r->unparsed_uri.data,
                       r->unparsed_uri.len);

    if (ctx->request_id.len) {
        ngx_xnap_wbuf_kv_str(wb, "request-id", ctx->request_id.data,
                           ctx->request_id.len);
    }

    if (r->connection->sockaddr->sa_family == AF_INET
#if (NGX_HAVE_INET6)
        || r->connection->sockaddr->sa_family == AF_INET6
#endif
        )
    {
        ngx_xnap_wbuf_kv_ip(wb, "src-ip", r->connection->sockaddr);
    }

    /* response headers as a filtered KVL (the classification headers
       are kept whatever xngin_header_include/exclude say) */
    if (ngx_http_xngin_emit_headers(wb, "headers", &r->headers_out.headers,
                                    lcf, 1) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* Content-Type/Content-Length live in dedicated headers_out slots,
       never in the headers list — emit them explicitly or the agent
       can't see them.  No content-length when body_len < 0: the BODY
       frames carry a range window, not the declared body */
    if (r->headers_out.content_type.len) {
        ngx_xnap_wbuf_kv_str(wb, "content-type",
                             r->headers_out.content_type.data,
                             r->headers_out.content_type.len);
    }
    if (r->headers_out.content_length_n >= 0 && body_len >= 0) {
        ngx_xnap_wbuf_kv_name(wb, "content-length");
        ngx_xnap_wbuf_u8(wb, XNAP_VT_UINT32);
        ngx_xnap_wbuf_varint(wb,
                             (uint64_t) r->headers_out.content_length_n);
    }

    /* request context the response-side message lacks by default:
       filtered request headers, JA4, and operator vars let a stateless
       agent correlate this response with the caller — optional bulk,
       first to go when the frame is over the negotiated cap */
    if (!slim
        && ngx_http_xngin_emit_headers(wb, "req-headers",
                                       &r->headers_in.headers, lcf, 0)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

#if (NGX_SSL)
    {
        ngx_http_xngin_hello_t *hello;

        hello = ngx_http_xngin_tls_hello(r->connection);
        ngx_http_xngin_ja4_ensure(r->connection, hello,
            XNAP_JA4_JA4 | XNAP_JA4_JA4ONE);
        if (hello && hello->ja4.len) {
            ngx_xnap_wbuf_kv_str(wb, "ja4", hello->ja4.data,
                                 hello->ja4.len);
        }
        if (hello && hello->ja4one.len) {
            ngx_xnap_wbuf_kv_str(wb, "ja4one", hello->ja4one.data,
                                 hello->ja4one.len);
        }
    }
#endif

    if (ngx_http_xngin_emit_vars(r, wb, lcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (body_len > 0) {
        ngx_xnap_wbuf_kv_name(wb, "body-len");
        ngx_xnap_wbuf_u8(wb, XNAP_VT_UINT32);
        ngx_xnap_wbuf_varint(wb, body_len);
    }

    /* compressed wire body: the BODY frames carry the inflated bytes,
       this field names the encoding the client actually receives */
    if (ctx->decompress && ctx->dec_name.len) {
        ngx_xnap_wbuf_kv_str(wb, "decompressed", ctx->dec_name.data,
                             ctx->dec_name.len);
    }

    return wb->err ? NGX_ERROR : NGX_OK;
}


/* stream a body chain to the agent as chunked BODY frames */
static ngx_int_t
ngx_http_xngin_resp_send_body(ngx_http_xngin_ctx_t *rctx,
    ngx_chain_t *body, size_t len)
{
    ngx_chain_t           *cl;
    size_t                 chunk_max, n, remaining;
    u_char                *pos;
    uint32_t               flags;

    chunk_max = ngx_http_xngin_chunk_max(rctx->conn);

    remaining = len;

    for (cl = body; cl && remaining; cl = cl->next) {
        pos = cl->buf->pos;

        while (pos < cl->buf->last) {
            n = cl->buf->last - pos;
            if (n > chunk_max) {
                n = chunk_max;
            }
            remaining -= n;
            flags = remaining ? 0 : XNAP_FL_BODY_LAST;

            /* held-chain bytes are pool memory; borrow, caller flushes */
            if (ngx_http_xngin_conn_queue_ref(rctx->conn, XNAP_FRAME_BODY,
                                              flags, rctx->stream_id,
                                              rctx->frame_id++, pos, n,
                                              rctx->r->pool)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            pos += n;
        }
    }

    ngx_http_xngin_conn_post(rctx->conn);

    return NGX_OK;
}


/* resp_notify fast-path bound: the request-side bound plus the
   headers_out "headers" KVL the response message adds */
static size_t
ngx_http_xngin_resp_notify_bound(ngx_http_request_t *r)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;
    size_t            bound;

    /* no ctx: resp_notify never emits ja4h/ja4h-raw, so the request-
       side bound must not compute JA4H just to size them */
    bound = ngx_http_xngin_notify_bound(r, NULL);

    part = &r->headers_out.headers.part;
    h = part->elts;
    for (i = 0; ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (h[i].hash == 0) {
            continue;
        }
        bound += h[i].key.len + h[i].value.len + 24;
    }

    /* content-type / content-length fields */
    bound += r->headers_out.content_type.len + 24 + NGX_OFF_T_LEN + 24;

    return bound + 256;
}


static ngx_int_t
ngx_http_xngin_resp_dispatch(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_request_t        *r = rctx->r;
    ngx_http_xngin_ctx_t      *ctx = rctx->parent;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_xngin_conn_t     *conn;
    ngx_xnap_wbuf_t            wb;
    ngx_xnap_pkt_t            *pkt;
    u_char                    *buf;
    off_t                      blen;
    int64_t                    t0;
    size_t                     bound;
    ngx_int_t                  rc, sent_notify = 0;
    ngx_str_t                  dec;
    ngx_chain_t               *dec_chain;
    uint32_t                   flags = 0, caps;

    t0 = ngx_http_xngin_t0();

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    /* a tap goes only to a conn that negotiated everything it
       sends — the ASYNC NOTIFY flag and, with a body, BODY frames —
       and has spare capacity (see ngx_http_xngin_conn_usable) */
    caps = XNAP_CAP_RESP;
    if (rctx->tap) {
        caps |= XNAP_CAP_ASYNC | (rctx->body_stream ? XNAP_CAP_BODY : 0);
    }

    conn = ngx_http_xngin_pick(ngx_http_xngin_resp_group(lcf), caps, r,
                               rctx->tap ? ngx_http_xngin_tap_qmax(lcf)
                                         : 0);
    if (conn == NULL) {
        return NGX_BUSY;
    }

    /* same invariant as req-side dispatch: only one (conn, sid) pair
       is tracked — a stale slot left behind would point at the rctx
       after the request pool is gone */
    if (rctx->conn) {
        ngx_http_xngin_stream_del(rctx->conn, rctx->stream_id);
        rctx->conn = NULL;
    }

    rctx->conn = conn;
    rctx->stream_id = conn->next_sid;
    conn->next_sid += 2;
    rctx->frame_id = 0;

    dec.data = NULL;
    dec.len = 0;
    dec_chain = NULL;

    if (!rctx->body_stream && ctx->resp_held_len
        && ctx->decompress != XNAP_DEC_NONE)
    {
        /* a retry after the first stream died: resp_held still holds
           the compressed wire form — BODY frames must carry the
           inflated bytes the NOTIFY's `decompressed` label promises,
           or the agent's body rules scan raw gzip */
        if (ngx_http_xngin_inflate(r, ctx->resp_held, &dec,
                                   ctx->decompress, lcf->res_body_max)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
        dec_chain = ngx_http_xngin_mem_chain(r, &dec);
        if (dec_chain == NULL) {
            return NGX_ERROR;
        }
    }

    blen = dec.data ? (off_t) dec.len
          : rctx->body_stream ? r->headers_out.content_length_n
                              : (off_t) ctx->resp_held_len;

    /* a Range request nginx answers itself: the range header filter
       runs after this header filter (still 200 + full length here),
       the range body filter before the body filter, so the tap copies
       the window (or a multipart body), not the declared body.  Claim
       no length at all (the access handler took Range out of the
       request headers the upstream server and req-headers see) */
    if (rctx->tap && r->headers_in.range && r->allow_ranges
        && r->headers_out.status == NGX_HTTP_OK)
    {
        blen = -1;
    }

    if (blen > (off_t) NGX_MAX_UINT32_VALUE) {
        blen = 0;                 /* UINT32 field: omit when larger */
    }

    if (rctx->body_stream || ctx->resp_held_len) {
        flags |= XNAP_FL_NOTIFY_HAS_BODY;
    }

    if (rctx->tap) {
        flags |= XNAP_FL_NOTIFY_ASYNC;
    }

    /* fast path: encode the NOTIFY straight into a send pkt — no
       staging buffer, no payload memcpy */
    bound = ngx_http_xngin_resp_notify_bound(r);
    buf = ngx_http_xngin_conn_pkt_reserve(conn, bound, &pkt);
    if (buf) {
        ngx_xnap_wbuf_init_fixed(&wb, buf, buf + bound);
        if (ngx_http_xngin_resp_notify(r, ctx, &wb, blen, 0) == NGX_OK
            && ngx_http_xngin_frame_fits(conn, rctx->stream_id,
                                         rctx->frame_id,
                                         wb.pos - buf) == NGX_OK)
        {
            ngx_http_xngin_stream_add(conn, rctx->stream_id, rctx);

            rc = ngx_http_xngin_conn_pkt_commit(conn, pkt,
                        XNAP_FRAME_NOTIFY, flags,
                        rctx->stream_id, rctx->frame_id++,
                        wb.pos - buf);
            if (rc == NGX_OK) {
                sent_notify = 1;
            } else {
                ngx_http_xngin_stream_del(conn, rctx->stream_id);
                rctx->conn = NULL;
                return rc;
            }
        } else {
            /* bound miss, encode error, or over-cap frame — the pool
               path re-encodes (slim if needed) */
            ngx_http_xngin_pkt_discard(conn, pkt);
        }
    }

    if (!sent_notify) {
        ngx_xnap_wbuf_init(&wb, r->pool, 2048);
        if (ngx_http_xngin_resp_notify(r, ctx, &wb, blen, 0)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (ngx_http_xngin_frame_fits(conn, rctx->stream_id,
                                      rctx->frame_id,
                                      wb.pos - wb.start) != NGX_OK)
        {
            /* over the negotiated frame cap: drop the optional bulk
               field (req-headers) and re-encode; if it still doesn't
               fit, fail locally — emitting it would get the conn
               killed */
            ngx_xnap_wbuf_init(&wb, r->pool, 2048);
            if (ngx_http_xngin_resp_notify(r, ctx, &wb, blen, 1)
                    != NGX_OK
                || ngx_http_xngin_frame_fits(conn, rctx->stream_id,
                        rctx->frame_id, wb.pos - wb.start) != NGX_OK)
            {
                return NGX_ERROR;
            }
        }

        ngx_http_xngin_stream_add(conn, rctx->stream_id, rctx);

        if (ngx_http_xngin_conn_queue(conn, XNAP_FRAME_NOTIFY, flags,
                                     rctx->stream_id, rctx->frame_id++,
                                     wb.start, wb.pos - wb.start)
            != NGX_OK)
        {
            ngx_http_xngin_stream_del(conn, rctx->stream_id);
            rctx->conn = NULL;
            return NGX_ERROR;
        }
    }

    if (!rctx->body_stream && ctx->resp_held_len
        && ngx_http_xngin_resp_send_body(rctx,
            dec_chain ? dec_chain : ctx->resp_held,
            dec.data ? dec.len : ctx->resp_held_len) != NGX_OK)
    {
        ngx_http_xngin_stream_del(conn, rctx->stream_id);
        rctx->conn = NULL;
        return NGX_ERROR;
    }

    if (t0) {
        rctx->enc_us += ngx_http_xngin_now_us() - t0;
    }

    t0 = ngx_http_xngin_t0();
    ngx_http_xngin_conn_post(conn);
    if (t0) {
        rctx->sys_us += ngx_http_xngin_now_us() - t0;
    }

    rctx->state = XNAP_ST_SENT;
    rctx->sent_at = ngx_http_xngin_t0();

    /* for streamed bodies the verdict wait starts when the LAST frame
       goes out (resp_collect arms the timer there); a tap never waits */
    if (rctx->tap) {
        if (!rctx->body_stream) {
            /* no body: the NOTIFY is everything */
            ngx_http_xngin_tap_finish(rctx, 0);
        } else {
            ngx_add_timer(rctx->timer, XNAP_TAP_DEADLINE);
        }
    } else if (!rctx->body_stream) {
        ngx_add_timer(rctx->timer, lcf->timeout);
    }

    return NGX_OK;
}


static void
ngx_http_xngin_resp_timeout(ngx_event_t *ev)
{
    ngx_int_t             rc;
    ngx_http_xngin_ctx_t *rctx = ev->data;

    if (rctx->state != XNAP_ST_SENT) {
        return;
    }

    if (rctx->tap) {
        /* tap deadline: end it with the prefix the agent already has */
        if (ngx_http_xngin_tap_last(rctx, XNAP_FL_BODY_LAST
                                          | XNAP_FL_BODY_TRUNCATED)
            != NGX_OK)
        {
            ngx_http_xngin_tap_finish(rctx, 1);
        }
        return;
    }

    rctx->state = XNAP_ST_TIMEDOUT;

    if (rctx->body_stream) {
        /* response still downloading — the verdict wait hasn't really
           started; defer to last_buf in resp_collect */
        if (rctx->conn) {
            ngx_http_xngin_conn_t *conn = rctx->conn;
            ngx_http_xngin_stream_del(conn, rctx->stream_id);
            rctx->conn = NULL;
            ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                     rctx->stream_id, rctx->frame_id++,
                                     NULL, 0);
        }
        rctx->body_stream = 0;
        rctx->stream_failed = 1;
        return;
    }

    if (rctx->conn) {
        ngx_http_xngin_conn_t *conn = rctx->conn;
        ngx_http_xngin_stream_del(conn, rctx->stream_id);
        rctx->conn = NULL;
        ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                 rctx->stream_id, rctx->frame_id++, NULL, 0);
    }

    if (!rctx->retried) {
        rctx->retried = 1;
        if (ngx_http_xngin_resp_dispatch(rctx) == NGX_OK) {
            return;
        }
    }

    rc = ngx_http_xngin_resp_fail(rctx, "timeout");
    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(rctx->parent->r);
        return;
    }
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(rctx->parent->r, rc);
        return;
    }
    ngx_http_xngin_resp_finish(rctx->parent);
}


void
ngx_http_xngin_resp_conn_failed(ngx_http_xngin_ctx_t *rctx)
{
    ngx_int_t  rc;

    rctx->conn = NULL;

    if (rctx->tap) {
        /* agent gone or agent ABORT: nothing to retry, nothing held */
        ngx_http_xngin_tap_finish(rctx, 0);
        return;
    }

    if (rctx->state != XNAP_ST_SENT) {
        return;
    }

    if (rctx->body_stream) {
        /* mid-download: held bytes can't be replayed mid-flight on a
           new stream; defer to resp_collect's completion path */
        rctx->body_stream = 0;
        rctx->stream_failed = 1;
        return;
    }

    if (!rctx->retried) {
        rctx->retried = 1;
        if (ngx_http_xngin_resp_dispatch(rctx) == NGX_OK) {
            return;
        }
    }

    rc = ngx_http_xngin_resp_fail(rctx, "down");
    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(rctx->parent->r);
        return;
    }
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(rctx->parent->r, rc);
        return;
    }
    ngx_http_xngin_resp_finish(rctx->parent);
}


/*
 * fail policy on the response path.  Releases (fail open) or emits the
 * fail-close 503 and returns the release rc for filter-context callers.
 * Event-context callers (timers, conn failures, verdicts, replacements)
 * must additionally call ngx_http_xngin_resp_finish() — finalizing from
 * inside a filter frees the request under its caller.
 */
ngx_int_t
ngx_http_xngin_resp_fail(ngx_http_xngin_ctx_t *rctx, const char *err)
{
    ngx_http_xngin_ctx_t      *ctx = rctx->parent;
    ngx_http_request_t        *r = ctx->r;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_str_t                  body;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    rctx->state = XNAP_ST_DONE;
    rctx->error.data = (u_char *) err;
    rctx->error.len = ngx_strlen(err);
    ctx->error = rctx->error;

    if (lcf->fail == XNAP_FAIL_OPEN) {
        return ngx_http_xngin_resp_release(ctx, ctx->resp_held);
    }

    /* headers never reached the wire: same fail-close reply as the
       request path (503) */
    r->headers_out.status = NGX_HTTP_SERVICE_UNAVAILABLE;
    r->headers_out.status_line.len = 0;
    r->headers_out.status_line.data = NULL;
    ngx_str_set(&body, "503 Service Unavailable\n");

    ctx->res_body_set = 1;   /* release path clears C-L/ETag */
    return ngx_http_xngin_resp_release(ctx,
        ngx_http_xngin_mem_chain(r, &body));
}


/* verdict on an http-response stream */
ngx_int_t
ngx_http_xngin_resp_verdict(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *rctx, uint64_t sid, u_char *payload, size_t len)
{
    ngx_http_request_t     *r;
    ngx_http_xngin_ctx_t   *ctx;
    ngx_xnap_rbuf_t         rb;
    ngx_str_t               name;
    ngx_xnap_val_t          v;
    ngx_str_t               action = ngx_null_string;
    ngx_int_t               status = 0;
    ngx_str_t               body = ngx_null_string;
    ngx_str_t               ctype = ngx_null_string;
    ngx_str_t               res_body = ngx_null_string;
    ngx_str_t               reason = ngx_null_string;
    ngx_str_t               location = ngx_null_string;
    ngx_int_t               rc;
    ngx_chain_t            *out;
    ngx_http_xngin_loc_conf_t *lcf;
    unsigned                 bstream = 0;

    if (rctx->tap) {
        /* async tap: the verdict is informational — it only stops the
           copy early; drop the stream */
        if (rctx->conn == c && rctx->stream_id == sid) {
            ngx_http_xngin_tap_finish(rctx, 0);
        }
        return NGX_OK;
    }

    if (rctx->state != XNAP_ST_SENT || rctx->stream_id != sid) {
        return NGX_OK;
    }

    ctx = rctx->parent;
    r = ctx->r;

    if (rctx->sent_at) {
        rctx->agent_rtt = ngx_http_xngin_now_us() - rctx->sent_at;
        rctx->sys_us += rctx->rx_us;
        rctx->agent_us = rctx->agent_rtt - rctx->rx_us;
    }

    ctx->agent_rtt = rctx->agent_rtt;
    ctx->enc_us += rctx->enc_us;
    ctx->sys_us += rctx->sys_us;
    ctx->agent_us += rctx->agent_us;

    ngx_http_xngin_stream_del(c, rctx->stream_id);
    rctx->conn = NULL;
    rctx->state = XNAP_ST_DONE;
    rctx->body_stream = 0;

    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    while ((rc = ngx_xnap_rbuf_kv(&rb, &name, &v)) == NGX_OK) {

        if (name.len == 6 && ngx_memcmp(name.data, "action", 6) == 0) {
            (void) ngx_http_xngin_pool_copy(r->pool, &action,
                                            v.s.data, v.s.len);
        }
        else if (name.len == 6 && ngx_memcmp(name.data, "status", 6) == 0) {
            status = (ngx_int_t) v.i;
        }
        else if (name.len == 4 && ngx_memcmp(name.data, "body", 4) == 0) {
            (void) ngx_http_xngin_pool_copy(r->pool, &body,
                                            v.s.data, v.s.len);
        }
        else if (name.len == 12
                 && ngx_memcmp(name.data, "content-type", 12) == 0)
        {
            (void) ngx_http_xngin_pool_copy(r->pool, &ctype,
                                            v.s.data, v.s.len);
        }
        else if (name.len == 11
                 && ngx_memcmp(name.data, "res-hdr-set", 11) == 0)
        {
            ngx_http_xngin_parse_res_hdr_set(r, rctx, v.sub, v.sub_len);
        }
        else if (name.len == 13
                 && ngx_memcmp(name.data, "res-hdr-unset", 13) == 0)
        {
            ngx_http_xngin_parse_res_hdr_unset(r, rctx, v.sub, v.sub_len,
                                               v.u);
        }
        else if (name.len == 8
                 && ngx_memcmp(name.data, "res-body", 8) == 0)
        {
            (void) ngx_http_xngin_pool_copy(r->pool, &res_body,
                                            v.s.data, v.s.len);
        }
        else if (name.len == 4 && ngx_memcmp(name.data, "vars", 4) == 0) {
            /* response vars land on the parent ctx → $xngin_<name> */
            ngx_http_xngin_parse_vars(r, ctx, v.sub, v.sub_len);
        }
        else if (name.len == 8
                 && ngx_memcmp(name.data, "location", 8) == 0)
        {
            (void) ngx_http_xngin_pool_copy(r->pool, &location,
                                            v.s.data, v.s.len);
        }
        else if (name.len == 6 && ngx_memcmp(name.data, "reason", 6) == 0) {
            /* surfaces as $xngin_reason: same CR/LF/NUL check as vars */
            if (ngx_http_xngin_hdr_sane(NULL, &v.s) == NGX_OK
                && ngx_http_xngin_pool_copy(r->pool, &reason,
                                            v.s.data, v.s.len) == NGX_OK)
            {
                ctx->reason = reason;
            }
        }
        else if (name.len == 5 && ngx_memcmp(name.data, "score", 5) == 0) {
            ctx->score = v.i;
        }
        else if (name.len == 11
                 && ngx_memcmp(name.data, "body-stream", 11) == 0)
        {
            /* TRUE or any nonzero uint opts in; FALSE/0 opts out */
            bstream = (v.type == XNAP_VT_TRUE || v.u != 0);
        }
    }

    /* the response outcome IS the request's xngin action — a resp deny
       must log act=deny, not the request verdict's allow */
    ctx->action = action;

    /* a module-generated body (deny, res-body, streamed replacement)
       voids the upstream's representation headers — scrub them before
       any res-hdr ops so agent mutations still apply */
    if ((action.len == 4 && ngx_memcmp(action.data, "deny", 4) == 0)
        || (action.len == 8
            && ngx_memcmp(action.data, "redirect", 8) == 0
            && location.len)
        || res_body.data != NULL || bstream)
    {
        ctx->res_body_set = 1;
        ngx_http_xngin_resp_entity_scrub(r, ctx);
    }

    /* resp verdict res-hdr ops apply first, parent's second (parent wins
       on conflict — it was the request-time decision) */
    ngx_http_xngin_res_hdr_apply(r, rctx);

    if (action.len == 4 && ngx_memcmp(action.data, "deny", 4) == 0) {
        r->headers_out.status = (status >= 400 && status < 600)
                                ? status : NGX_HTTP_FORBIDDEN;
        r->headers_out.status_line.len = 0;   /* regenerate status line */
        r->headers_out.status_line.data = NULL;

        if (ctype.len) {
            ngx_str_t ctn = ngx_string("content-type");
            ngx_http_xngin_res_hdr_set_one(r, &ctn, &ctype);
        }

        if (body.len == 0) {
            /* no supplied page — hand the status to nginx's
               special-response machinery so error_page can answer.
               Tear the hold down first: res_body_set must clear too
               (verdict set it early for the scrub), else the body
               filter swallows the generated page.  The finalize
               consumes the hold's count ref. */
            ctx->resp_hold = 0;
            ctx->resp_sent = 1;
            ctx->res_body_set = 0;
            ctx->resp_counted = 0;
            ngx_http_xngin_resp_finalize(r, r->headers_out.status);
            return NGX_OK;
        }

        out = ngx_http_xngin_mem_chain(r, &body);
        if (out == NULL) {
            /* per-request alloc failure must not kill the shared agent
               conn — answer via the fail path and keep parsing */
            (void) ngx_http_xngin_resp_fail(rctx, "error");
            ngx_http_xngin_resp_finish(ctx);
            return NGX_OK;
        }

        rc = ngx_http_xngin_resp_release(ctx, out);
        if (rc == NGX_ERROR) {
            ngx_http_xngin_resp_terminate(r);
            return NGX_OK;
        }
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            ngx_http_xngin_resp_finalize(r, rc);
            return NGX_OK;
        }
        ngx_http_xngin_resp_finish(ctx);
        return NGX_OK;
    }

    if (action.len == 8 && ngx_memcmp(action.data, "redirect", 8) == 0
        && location.len)
    {
        ngx_table_elt_t  *loch;

        /* same terminal answer as the request-side redirect: 3xx +
           Location; status is clamped to a real redirect code */
        loch = ngx_list_push(&r->headers_out.headers);
        if (loch == NULL) {
            (void) ngx_http_xngin_resp_fail(rctx, "error");
            ngx_http_xngin_resp_finish(ctx);
            return NGX_OK;
        }

        loch->hash = 1;
        ngx_str_set(&loch->key, "Location");
        loch->value = location;
        loch->next = NULL;
        r->headers_out.location = loch;

        if (status != NGX_HTTP_MOVED_PERMANENTLY
            && status != NGX_HTTP_MOVED_TEMPORARILY
            && status != NGX_HTTP_SEE_OTHER
            && status != NGX_HTTP_TEMPORARY_REDIRECT)
        {
            status = NGX_HTTP_MOVED_TEMPORARILY;
        }
        r->headers_out.status = status;
        r->headers_out.status_line.len = 0;
        r->headers_out.status_line.data = NULL;

        out = ngx_http_xngin_mem_chain(r, &body);
        if (out == NULL) {
            (void) ngx_http_xngin_resp_fail(rctx, "error");
            ngx_http_xngin_resp_finish(ctx);
            return NGX_OK;
        }

        rc = ngx_http_xngin_resp_release(ctx, out);
        if (rc == NGX_ERROR) {
            ngx_http_xngin_resp_terminate(r);
            return NGX_OK;
        }
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            ngx_http_xngin_resp_finalize(r, rc);
            return NGX_OK;
        }
        ngx_http_xngin_resp_finish(ctx);
        return NGX_OK;
    }

    if (action.len != 5 || ngx_memcmp(action.data, "allow", 5) != 0) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: malformed resp verdict action \"%V\"", &action);
        (void) ngx_http_xngin_resp_fail(rctx, "proto");
        ngx_http_xngin_resp_finish(ctx);
        return NGX_OK;
    }

    if (bstream) {
        /*
         * agent wants to stream the replacement body back on this
         * stream: keep the stream registered (the early teardown above
         * is undone) and wait for BODY frames terminated by LAST.
         */
        lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

        ngx_http_xngin_stream_add(c, rctx->stream_id, rctx);
        rctx->conn = c;
        rctx->state = XNAP_ST_SENT;
        rctx->repl_wait = 1;
        rctx->retried = 1;   /* mid-replacement loss → fail, no retry */
        ngx_add_timer(rctx->timer, lcf->timeout);
        return NGX_OK;
    }

    /* allow: optional status override / res-body replacement */
    if (status >= 200 && status < 600) {
        r->headers_out.status = status;
        r->headers_out.status_line.len = 0;
        r->headers_out.status_line.data = NULL;
    }

    if (res_body.data) {
        ctx->res_body = res_body;
        ctx->res_body_set = 1;
        out = ngx_http_xngin_mem_chain(r, &res_body);
    } else {
        out = ctx->resp_held;
    }

    if (out == NULL) {
        /* same: alloc failure in a per-request verdict must not kill
           the shared agent conn nor hang the held request */
        (void) ngx_http_xngin_resp_fail(rctx, "error");
        ngx_http_xngin_resp_finish(ctx);
        return NGX_OK;
    }

    rc = ngx_http_xngin_resp_release(ctx, out);
    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(r);
        return NGX_OK;
    }
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(r, rc);
        return NGX_OK;
    }
    ngx_http_xngin_resp_finish(ctx);

    return NGX_OK;
}


/* streamed replacement complete (BODY LAST arrived): emit it */
void
ngx_http_xngin_resp_repl_done(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_ctx_t *ctx = rctx->parent;
    ngx_http_request_t   *r = ctx->r;
    ngx_chain_t          *cl;
    ngx_int_t             rc;

    if (rctx->repl == NULL) {
        ngx_str_t empty = ngx_null_string;
        rctx->repl = ngx_http_xngin_mem_chain(r, &empty);
        if (rctx->repl == NULL) {
            /* per-request alloc failure: release the held original —
               a bare return parks the request on the count ref forever */
            rc = ngx_http_xngin_resp_release(ctx, ctx->resp_held);
            if (rc == NGX_ERROR) {
                ngx_http_xngin_resp_terminate(r);
                return;
            }
            if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
                ngx_http_xngin_resp_finalize(r, rc);
                return;
            }
            ngx_http_xngin_resp_finish(ctx);
            return;
        }
    } else {
        /* mark the terminal buf so the write filter flushes */
        for (cl = rctx->repl; cl->next; cl = cl->next) { }
        cl->buf->last_buf = 1;
        cl->buf->last_in_chain = 1;
    }

    ctx->res_body_set = 1;   /* release clears C-L/ETag */
    rc = ngx_http_xngin_resp_release(ctx, rctx->repl);
    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(r);
        return;
    }
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(r, rc);
        return;
    }
    ngx_http_xngin_resp_finish(ctx);
}


/* abort any in-flight resp stream (request cleanup path) */
void
ngx_http_xngin_resp_abort(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_ctx_t *rctx = ctx->resp_ctx;

    if (ctx->resp_counted && ctx->r->main->count > 1) {
        /* teardown while other refs own the request (terminate with
           upstream still alive): drop the hold's suspend ref — the
           surviving refs must not pin the request on a dead ctx.
           count==1: ours was the last ref — the in-flight teardown's
           close_request consumes it (and terminate force-resets to 1) */
        ctx->r->main->count--;
        ctx->resp_counted = 0;
    }

    if (rctx == NULL) {
        return;
    }

    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    ngx_http_xngin_tap_drop(rctx);

    if (rctx->conn) {
        ngx_http_xngin_conn_t *conn = rctx->conn;
        ngx_int_t              st = rctx->state;

        /* drop the stream + mark dead BEFORE the best-effort ABORT: a
           send failure fails every queued stream — including this one —
           and would re-enter the request through conn_failed while it
           is being torn down */
        rctx->state = XNAP_ST_ABORTED;
        ngx_http_xngin_stream_del(conn, rctx->stream_id);
        /* a tap still holding its conn never queued LAST (tap_finish
           clears conn on every other end) */
        if (st == XNAP_ST_SENT) {
            ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT,
                                     0, rctx->stream_id,
                                     rctx->frame_id++, NULL, 0);
        }
    }

    rctx->state = XNAP_ST_ABORTED;
    rctx->conn = NULL;
    ctx->resp_ctx = NULL;
}
