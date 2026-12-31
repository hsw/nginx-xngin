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
#if (XNGIN_NGX_API >= 1029000)
static ngx_http_output_header_filter_pt ngx_http_xngin_next_hints;
#endif
static ngx_http_output_body_filter_pt   ngx_http_xngin_next_body;
static ngx_uint_t                       ngx_http_xngin_store_warned;
static ngx_uint_t                       ngx_http_xngin_slice_warned;


/* the async taps' hook at the upstream input: a pool cleanup record
   (no-op handler) of the request, found by walking r->pool->cleanup,
   never through r->ctx, which a filter-finalized response resets while
   the pipe still runs.  One per upstream, for all taps of its response;
   it outlives them, so a later header pass on the same upstream
   installs no second one */
struct ngx_http_xngin_tap_hook_s {
    ngx_http_upstream_t             *u;
    ngx_event_pipe_t                *pipe;
    ngx_int_t                      (*input_filter_init)(void *data);
    ngx_event_pipe_input_filter_pt   input_filter;
    ngx_queue_t                      taps;  /* ngx_http_xngin_ctx_t.tap_q:
                                               the open taps it feeds */
    ngx_queue_t                     *next;  /* where a walk of `taps` goes
                                               on (tap_input_filter), NULL
                                               outside of one */
};


/* what one call of a tap source carries, for sizing a new pkt */
typedef struct {
    size_t      left;       /* memory bytes still to copy in this call */
    off_t       declared;   /* the body's declared length, -1: unknown */
    unsigned    ends:1;     /* the body ends in this call */
    unsigned    flush:1;    /* a flush buf sends the frame unfilled */
} ngx_http_xngin_tap_in_t;

/* offset of the status varint in an http-response NOTIFY payload */
#define XNAP_RESP_STATUS_OFF                                              \
    (1 + sizeof("http-response") - 1 + 1 + sizeof("status") - 1 + 1)

/* resolves NULL when the running nginx lacks --with-http_slice_module */
extern ngx_module_t ngx_http_slice_filter_module __attribute__((weak));
extern ngx_module_t ngx_http_range_body_filter_module;


#if (XNGIN_NGX_API >= 1029000)
static ngx_int_t ngx_http_xngin_early_hints_filter(ngx_http_request_t *r);
#endif
static void    ngx_http_xngin_resp_terminate(ngx_http_xngin_ctx_t *ctx);
static void    ngx_http_xngin_resp_timeout(ngx_event_t *ev);
static void    ngx_http_xngin_resp_finalize_ev(ngx_event_t *ev);
static void    ngx_http_xngin_resp_finalize(ngx_http_xngin_ctx_t *ctx,
                   ngx_int_t rc);
static void    ngx_http_xngin_resp_finalize_now(ngx_http_xngin_ctx_t *ctx,
                   ngx_int_t rc);
static void    ngx_http_xngin_resp_stop(ngx_http_xngin_ctx_t *ctx,
                   ngx_int_t rc);
static void    ngx_http_xngin_resp_settle(ngx_http_xngin_ctx_t *ctx,
                   ngx_int_t rc);
static ngx_int_t ngx_http_xngin_resp_void_copied(ngx_http_xngin_ctx_t *ctx);
static void    ngx_http_xngin_resp_deny_bare(ngx_http_xngin_ctx_t *rctx,
                   ngx_int_t status);
static void    ngx_http_xngin_resp_stream_end(ngx_http_xngin_ctx_t *rctx,
                   const char *err);
static void    ngx_http_xngin_resp_repl_wait(ngx_http_xngin_conn_t *c,
                   ngx_http_xngin_ctx_t *rctx);
static void    ngx_http_xngin_resp_aio_wait(ngx_http_request_t *r);
static ngx_int_t ngx_http_xngin_resp_dispatch(ngx_http_xngin_ctx_t *rctx);
ngx_int_t      ngx_http_xngin_resp_fail(ngx_http_xngin_ctx_t *rctx,
                   const char *err);
static ngx_int_t ngx_http_xngin_resp_collect(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *ctx, ngx_chain_t *in);
static ngx_http_xngin_ctx_t *ngx_http_xngin_taps_start(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf,
                   ngx_http_xngin_resp_line_t *ln, ngx_array_t *more);
static void ngx_http_xngin_tap_body(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *rctx, ngx_chain_t *in);
static void ngx_http_xngin_tap_drop(ngx_http_xngin_ctx_t *rctx);
static void ngx_http_xngin_taps_open(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *ctx, ngx_int_t rc);
static void ngx_http_xngin_tap_open(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *rctx, ngx_uint_t sent);
static void ngx_http_xngin_tap_pend(ngx_http_xngin_ctx_t *rctx,
                   ngx_xnap_pkt_t *pkt, size_t len);
static void ngx_http_xngin_tap_finish(ngx_http_xngin_ctx_t *rctx,
                   ngx_uint_t send_abort);
static ngx_int_t ngx_http_xngin_tap_commit(ngx_http_xngin_ctx_t *rctx,
                   uint32_t flags);
static void ngx_http_xngin_tap_last(ngx_http_xngin_ctx_t *rctx,
                   ngx_http_xngin_trunc_e reason);
static ngx_uint_t ngx_http_xngin_tap_input_ok(ngx_http_request_t *r,
                   ngx_http_xngin_loc_conf_t *lcf);
static ngx_uint_t ngx_http_xngin_tap_entity_same(ngx_http_request_t *r,
                   ngx_http_upstream_t *u);
static void ngx_http_xngin_tap_hook_add(ngx_http_request_t *r,
                   ngx_http_xngin_ctx_t *rctx);
static void ngx_http_xngin_tap_unhook(ngx_http_xngin_ctx_t *rctx);
static ngx_uint_t ngx_http_xngin_tap_hook_done(ngx_http_xngin_ctx_t *rctx,
                   ngx_http_xngin_trunc_e *end);
static ngx_http_xngin_trunc_e ngx_http_xngin_tap_pipe_end(
                   ngx_http_xngin_ctx_t *rctx);
static ngx_int_t ngx_http_xngin_tap_input_init(void *data);
static ngx_int_t ngx_http_xngin_tap_input_filter(ngx_event_pipe_t *p,
                   ngx_buf_t *buf);
static void ngx_http_xngin_tap_input_copy(ngx_event_pipe_t *p,
                   ngx_http_xngin_ctx_t *tap, ngx_chain_t *in,
                   ngx_http_xngin_tap_in_t tin);
static ngx_uint_t ngx_http_xngin_resp_upstream_live(ngx_http_request_t *r);
static ngx_uint_t ngx_http_xngin_pipe_done(ngx_http_upstream_t *u);
static ngx_uint_t ngx_http_xngin_resp_from_cache(ngx_http_request_t *r);
static ngx_uint_t ngx_http_xngin_resp_upstream_done(ngx_http_request_t *r);
static void ngx_http_xngin_resp_nostore(ngx_http_request_t *r);


void
ngx_http_xngin_filters_init(void)
{
    ngx_http_xngin_next_header = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_xngin_header_filter;

    ngx_http_xngin_next_body = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_xngin_body_filter;

#if (XNGIN_NGX_API >= 1029000)
    ngx_http_xngin_next_hints = ngx_http_top_early_hints_filter;
    ngx_http_top_early_hints_filter = ngx_http_xngin_early_hints_filter;
#endif
}


#if (XNGIN_NGX_API >= 1029000)

/* a 103 carries upstream headers to the client BEFORE the response
   verdict lands — res-hdr ops can never apply to what already went
   out, so where a response may be held the early hints are suppressed.
   An async tap's verdict changes nothing: its 103s pass */
static ngx_int_t
ngx_http_xngin_early_hints_filter(ngx_http_request_t *r)
{
    ngx_http_xngin_loc_conf_t *lcf;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (lcf->resp_may_hold) {
        return NGX_OK;
    }

    return ngx_http_xngin_next_hints(r);
}

#endif


/*
 * The output filters install from a SEPARATE ngx_module_t declared
 * HTTP_FILTER in module/config: an HTTP module's postconfiguration
 * runs before the stock filter modules', so installing there is
 * clobbered by ngx_http_header_filter/ngx_http_write_filter in static
 * builds (they overwrite the top pointers) and lands above
 * copy_filter in dynamic builds (in_file bufs never materialize).
 * As an HTTP_FILTER module ordered before ngx_http_copy_filter_module
 * we sit directly below it, so copy_filter reads file-backed bodies into
 * memory when a filter asks (hold sets filter_need_in_memory).  A tap
 * does not ask: with sendfile it still sees file bufs.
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


/* r->ctx slot reserved for the main mark: see
   ngx_http_xngin_main_mark_handler (ngx_http_xngin_module.c) */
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
#if (XNGIN_NGX_API >= 1029007)
    { ngx_string("proxy-authenticate"),
      offsetof(ngx_http_headers_out_t, proxy_authenticate), 0 },
#endif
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

        if (h[i].hash
            && h[i].key.len == name->len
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

    /* res_slot matched the whole name: Date and Link are as long as
       ETag, Cache-Control and two more as long as Last-Modified */
    if (slot == &r->headers_out.etag) {
        ngx_http_clear_etag(r);

    } else if (slot == &r->headers_out.last_modified) {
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


/*
 * Content-Length and Transfer-Encoding frame the body nginx sends, and
 * nginx sets both for the bytes it actually has.  An agent value says
 * nothing about those bytes: a length that differs from the body, or
 * a Transfer-Encoding next to a Content-Length, desyncs the client's
 * keep-alive connection.  The request side refuses the same names.
 */
static ngx_uint_t
ngx_http_xngin_res_hdr_framing(ngx_str_t *name)
{
    return (name->len == sizeof("content-length") - 1
            && ngx_strncasecmp(name->data, (u_char *) "content-length",
                               name->len) == 0)
        || (name->len == sizeof("transfer-encoding") - 1
            && ngx_strncasecmp(name->data,
                               (u_char *) "transfer-encoding",
                               name->len) == 0);
}


/*
 * Set an agent's content-type (a res-hdr-set, a response deny, and the
 * request deny in ngx_http_xngin_deny_content), taken the way nginx
 * takes an upstream's (ngx_http_upstream_copy_content_type): the value
 * goes out verbatim, but content_type_len stops at a "; charset="
 * parameter and the charset lands in headers_out.charset, so
 * gzip_types, ssi_types, charset_types and the like match the media
 * type.  A stale upstream charset is dropped (it would be appended to
 * the wire form), and the type lookup cache is reset for the new
 * length.  *value* need not be NUL-terminated.
 */
void
ngx_http_xngin_set_content_type(ngx_http_request_t *r, ngx_str_t *value)
{
    u_char  *p, *last, *end;

    r->headers_out.content_type = *value;
    r->headers_out.content_type_len = value->len;
    ngx_str_null(&r->headers_out.charset);
    r->headers_out.override_charset = NULL;
    r->headers_out.content_type_lowcase = NULL;
    r->headers_out.content_type_hash = 0;

    end = value->data + value->len;

    for (p = value->data; p < end; p++) {

        if (*p != ';') {
            continue;
        }

        last = p;

        while (++p < end && *p == ' ') { /* void */ }

        if (p == end) {
            return;
        }

        if (end - p < 8
            || ngx_strncasecmp(p, (u_char *) "charset=", 8) != 0)
        {
            continue;
        }

        p += 8;

        r->headers_out.content_type_len = last - value->data;

        if (p < end && *p == '"') {
            p++;
        }

        if (end > p && *(end - 1) == '"') {
            end--;
        }

        r->headers_out.charset.len = end - p;
        r->headers_out.charset.data = p;

        return;
    }
}


/* the cookie name of a Set-Cookie value, as a client reads it: what
   precedes the first '=' of the part before any ';', less the spaces
   and tabs around it; empty for a value without '=' (a nameless
   cookie) */
static ngx_str_t
ngx_http_xngin_cookie_name(ngx_str_t *value)
{
    u_char     *p, *end;
    ngx_str_t   name;

    p = value->data;
    end = p + value->len;

    while (p < end && (*p == ' ' || *p == '\t')) {
        p++;
    }

    name.data = p;

    while (p < end && *p != '=' && *p != ';') {
        p++;
    }

    if (p == end || *p == ';') {
        name.len = 0;
        return name;
    }

    while (p > name.data && (*(p - 1) == ' ' || *(p - 1) == '\t')) {
        p--;
    }

    name.len = p - name.data;

    return name;
}


static ngx_int_t
ngx_http_xngin_res_hdr_set_one(ngx_http_request_t *r, ngx_str_t *name,
    ngx_str_t *value)
{
    ngx_list_part_t   *part;
    ngx_table_elt_t   *h, *new, *first, **slot;
    ngx_uint_t         i, cookie, dups;
    size_t             n;
    ngx_str_t          nk, nv, cname, other;
    u_char            *low, shown[64];

    /* every source ends here: request and response verdicts, held and
       non-held responses, verdict-cache replays.  The token check
       comes first: it also refuses the CR, LF, NUL and colon
       hdr_sane looks for, and only a token is logged as given */
    if (!ngx_http_xngin_hdr_token(name)) {
        n = ngx_http_xngin_hdr_shown(name, shown, sizeof(shown));
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: ignoring agent res-hdr-set with an invalid "
                      "name \"%*s\"", n, shown);
        return NGX_DECLINED;
    }

    if (ngx_http_xngin_hdr_sane(name, value) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: dropping unsafe agent res-hdr-set "
                      "(name %V)", name);
        return NGX_ERROR;
    }

    if (ngx_http_xngin_res_hdr_framing(name)) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: ignoring agent res-hdr-set of framing "
                      "header %V", name);
        return NGX_DECLINED;
    }

    /*
     * Dedicated-slot name: the header filter emits
     * headers_out.content_type itself — a parallel headers-list entry
     * duplicates the header on the wire (upstream keeps it in the
     * slot, so the list walk below can also never find and replace
     * it).  Suppress any stray list copy and set only the slot.
     */
    if (name->len == sizeof("content-type") - 1
        && ngx_strncasecmp(name->data, (u_char *) "content-type",
                           name->len) == 0)
    {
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

        ngx_http_xngin_set_content_type(r, &nv);

        return NGX_OK;
    }

    if (ngx_http_xngin_pool_copy(r->pool, &nv, value->data, value->len)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    /*
     * Replace: the first elt of the name takes the value and any others
     * go, or the client would get the agent's X-Frame-Options and the
     * upstream's.  A Set-Cookie replaces the ones of its cookie name
     * (case-sensitive) only (SPEC 6): the others are cookies of their
     * own, the application's among them, and stay.
     */
    cookie = (name->len == sizeof("set-cookie") - 1
              && ngx_strncasecmp(name->data, (u_char *) "set-cookie",
                                 name->len) == 0);
    if (cookie) {
        cname = ngx_http_xngin_cookie_name(&nv);

    } else {
        ngx_str_null(&cname);
    }

    first = NULL;
    dups = 0;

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

        if (h[i].key.len != name->len
            || ngx_strncasecmp(h[i].key.data, name->data, name->len) != 0)
        {
            continue;
        }

        if (cookie) {
            other = ngx_http_xngin_cookie_name(&h[i].value);

            if (other.len != cname.len
                || ngx_strncmp(other.data, cname.data, cname.len) != 0)
            {
                continue;
            }
        }

        if (first == NULL) {
            first = &h[i];
            continue;
        }

        h[i].hash = 0;
        h[i].key.len = 0;
        dups = 1;
    }

    if (first) {
        first->value = nv;
        first->hash = 1;

        if (dups) {
            /* the slot, or a ->next chain from it, may name an elt
               just dropped */
            first->next = NULL;

            slot = ngx_http_xngin_res_slot(r, name);
            if (slot) {
                *slot = first;
            }
        }

        ngx_http_xngin_res_slot_set(r, name, first);

        return NGX_OK;
    }

    /* allocate everything before the entry is published: a half-filled
       list entry (NULL key or value with a length) is walked by every
       later res-hdr op and by the header filter */
    low = ngx_pnalloc(r->pool, name->len);
    if (low == NULL
        || ngx_http_xngin_pool_copy(r->pool, &nk, name->data, name->len)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    new = ngx_list_push(&r->headers_out.headers);
    if (new == NULL) {
        return NGX_ERROR;
    }

    ngx_strlow(low, name->data, name->len);
    new->hash = 1;
    new->key = nk;
    new->value = nv;
    new->lowcase_key = low;
    new->next = NULL;

    ngx_http_xngin_res_slot_set(r, name, new);

    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_hdr_name_in(ngx_str_t *name, const char **names)
{
    ngx_uint_t  i;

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


/* headers describing a body's own representation: its encoding,
   language, disposition, type, length, validators, digests, trailers */
static const char  *ngx_http_xngin_repr_hdr_names[] = {
    "content-encoding", "content-language", "content-location",
    "content-md5", "content-range", "content-disposition",
    "content-length", "content-type", "etag", "last-modified",
    "content-digest", "repr-digest", "digest", "trailer", NULL
};

/* headers of the answer, not of its body: cookies, cache policy, auth
   challenges, ranges, links, redirect targets */
static const char  *ngx_http_xngin_status_hdr_names[] = {
    "set-cookie", "cache-control", "expires", "pragma", "vary",
    "www-authenticate", "proxy-authenticate", "accept-ranges", "link",
    "location", "refresh", NULL
};

static const char  *ngx_http_xngin_framing_hdr_names[] = {
    "transfer-encoding", NULL
};


/*
 * Module-generated bodies (deny page, fail-close 503, res-body
 * replacement) carry none of the upstream's representation: its
 * encoding, cookies, cache policy, disposition, type, validators and
 * trailers describe bytes the client never receives.  Drop them from
 * the upstream headers once — before any agent res-hdr ops, so verdict
 * mutations still apply.  The module's own fail-close and refusal
 * answers (503/500, 413, 403) drop the verdict's res-hdr-set entries
 * this list names too (ngx_http_xngin_res_hdr_strip_entity).
 */
static ngx_int_t
ngx_http_xngin_resp_entity_name(ngx_str_t *name)
{
    return ngx_http_xngin_hdr_name_in(name, ngx_http_xngin_repr_hdr_names)
           || ngx_http_xngin_hdr_name_in(name,
                                         ngx_http_xngin_status_hdr_names);
}


/* headers describing a deny page's own body representation (not
   status-level headers like WWW-Authenticate or Cache-Control), plus
   a verdict-set Transfer-Encoding: the page's framing is nginx's */
static ngx_int_t
ngx_http_xngin_resp_body_hdr_name(ngx_str_t *name)
{
    return ngx_http_xngin_hdr_name_in(name, ngx_http_xngin_repr_hdr_names)
           || ngx_http_xngin_hdr_name_in(name,
                                         ngx_http_xngin_framing_hdr_names);
}


static void
ngx_http_xngin_resp_trailers_clear(ngx_http_request_t *r)
{
    /* upstream trailers announced or already collected */
    r->headers_out.trailers.part.nelts = 0;
    r->headers_out.trailers.part.next = NULL;
    r->headers_out.trailers.last = &r->headers_out.trailers.part;
    r->expect_trailers = 0;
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
#if (XNGIN_NGX_API >= 1029007)
    r->headers_out.proxy_authenticate = NULL;
#endif
    r->headers_out.expires = NULL;
    r->headers_out.etag = NULL;
    r->headers_out.cache_control = NULL;
    r->headers_out.link = NULL;

    r->headers_out.content_type.len = 0;
    r->headers_out.content_type_len = 0;
    r->headers_out.charset.len = 0;
    r->headers_out.charset.data = NULL;
    r->headers_out.content_type_hash = 0;

    ngx_http_xngin_resp_trailers_clear(r);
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


/* drop the res-hdr-set entries *drop* names from ctx, in place: the
   array belongs to this request alone (persisted ops key on r, so a
   subrequest never holds the main request's array) */
static void
ngx_http_xngin_res_hdr_strip(ngx_http_xngin_ctx_t *ctx,
    ngx_int_t (*drop)(ngx_str_t *name))
{
    ngx_http_xngin_var_t  *kv;
    ngx_uint_t             i, n, adopted;

    if (ctx->res_hdr_set == NULL || ctx->res_hdr_set->nelts == 0) {
        return;
    }

    kv = ctx->res_hdr_set->elts;

    n = 0;
    adopted = 0;
    for (i = 0; i < ctx->res_hdr_set->nelts; i++) {
        if (!drop(&kv[i].name)) {
            if (i < ctx->res_hdr_set_adopted) {
                adopted++;
            }
            kv[n++] = kv[i];
        }
    }
    ctx->res_hdr_set->nelts = n;
    ctx->res_hdr_set_adopted = adopted;
}


/* a deny answered by its bare status (no page, an empty or failed
   one): drop the body-representation res-hdr-set entries
   (Content-Encoding, digests, ...) before either header emission or
   verdict caching; status-level ones (WWW-Authenticate, Set-Cookie,
   Cache-Control) are the decision's and stay */
void
ngx_http_xngin_res_hdr_strip_body(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_res_hdr_strip(ctx, ngx_http_xngin_resp_body_hdr_name);
}


/* a fail-close or refusal answer of the module's own (503/500, 413,
   403) is no decision of the agent's: it takes none of the
   representation the verdict described, status-level entries too */
void
ngx_http_xngin_res_hdr_strip_entity(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_res_hdr_strip(ctx, ngx_http_xngin_resp_entity_name);
}


/*
 * A module body complete in memory (it ends in last_buf) is framed by
 * its own Content-Length: left at -1, nginx chunks it, or with
 * chunked_transfer_encoding off closes the keep-alive connection to
 * delimit it.  A held chain still short of its end keeps -1.  Ranges
 * stay off as before, when the unknown length kept the range filter out.
 */
static void
ngx_http_xngin_resp_body_length(ngx_http_request_t *r, ngx_chain_t *body)
{
    off_t         n;
    ngx_uint_t    st;
    ngx_chain_t  *cl;

    st = r->headers_out.status;
    if (st < NGX_HTTP_OK || st == NGX_HTTP_NO_CONTENT
        || st == NGX_HTTP_NOT_MODIFIED)
    {
        return;
    }

    n = 0;
    for (cl = body; cl; cl = cl->next) {
        n += ngx_buf_size(cl->buf);
        if (cl->buf->last_buf) {
            r->headers_out.content_length_n = n;
            r->allow_ranges = 0;
            return;
        }
    }
}


/* ---------- release: emit held/replacement response ---------- */

/*
 * resp_release emits the response the agent (or fail policy) decided on.
 * `body` is the chain to send; verdict-time res-* ops on the parent ctx
 * are applied here so every release path behaves the same.  Returns the
 * next body filter's rc so filter-context callers can propagate it.
 * fail_body: `body` is the fail-close 503, which takes none of the
 * request verdict's representation edits (they describe the upstream's
 * response, a Content-Encoding among them).
 */
static ngx_int_t
ngx_http_xngin_resp_release_body(ngx_http_xngin_ctx_t *ctx,
    ngx_chain_t *body, ngx_uint_t fail_body)
{
    ngx_http_request_t *r = ctx->r;
    ngx_int_t           rc;
    ngx_chain_t        *cl;

    static ngx_str_t    cl_name = ngx_string("content-length");
    static ngx_str_t    te_name = ngx_string("transfer-encoding");

    if (ctx->resp_sent) {
        return NGX_OK;
    }

    ctx->resp_hold = 0;
    ctx->resp_sent = 1;
    ctx->res_done = 1;   /* stray filter calls must not re-emit res_body */

    if (ctx->res_body_set) {
        /* module-generated body — upstream representation headers go
           first so res-hdr ops below apply to the emitted response.
           Clear trailers again even if entity_scrub already ran at an
           early verdict: an upstream finishing while a streamed body
           was in flight can still populate r->headers_out.trailers */
        ngx_http_xngin_resp_entity_scrub(r, ctx);
        ngx_http_xngin_resp_trailers_clear(r);
        ngx_http_clear_content_length(r);
        ngx_http_clear_etag(r);
        ngx_http_clear_last_modified(r);
    }

    if (fail_body) {
        ngx_http_xngin_res_hdr_strip_entity(ctx);
    }
    ngx_http_xngin_res_hdr_apply(r, ctx);

    if (ctx->res_body_set) {
        /* the module frames its own body: a request-time res-hdr-set
           of Content-Length or Transfer-Encoding was meant for the
           upstream's response, and a wrong length on this one desyncs
           the keep-alive connection */
        ngx_http_xngin_res_hdr_unset_one(r, &cl_name);
        ngx_http_xngin_res_hdr_unset_one(r, &te_name);
        ngx_http_xngin_resp_body_length(r, body);
    }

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

    if (r->header_only) {
        /* the header filter ended the response at the headers: an
           agent status of 204 or 304 sets header_only only now */
        body = NULL;
    }

    /* whole answer or not: a held chain short of the upstream's end
       (an early allow, or fail open before any verdict, while the
       upstream still sends) has no last_buf */
    ctx->resp_sent_end = r->header_only;
    for (cl = body; cl; cl = cl->next) {
        if (cl->buf->last_buf) {
            ctx->resp_sent_end = 1;
            break;
        }
    }

    return ngx_http_xngin_next_body(r, body);
}


ngx_int_t
ngx_http_xngin_resp_release(ngx_http_xngin_ctx_t *ctx, ngx_chain_t *body)
{
    return ngx_http_xngin_resp_release_body(ctx, body, 0);
}


/*
 * drop the hold's count ref from inside the filter stack; `in` is the
 * chain the body filter was called with (NULL from the header filter).
 * When the producer is still running (upstream live, or a local content
 * handler owns the stack) its pending ngx_http_finalize_request consumes
 * a ref — ours is dropped so that close reaches 0.  The same holds while
 * upstream is finalizing (u->cleanup NULLed at the top of
 * ngx_http_upstream_finalize_request): its terminal LAST or FLUSH push
 * through ngx_http_send_special is the `in` here, and its
 * ngx_http_finalize_request follows on the same stack.  A deferred
 * finalize there would not consume a second ref when the answer is
 * still queued for a slow client: both closes just install the same
 * writer, which closes once and leaves the request pinned.  Only a
 * flush call (in == NULL) after upstream is fully done arms a deferred
 * finalize to consume our ref.
 */
static void
ngx_http_xngin_resp_unhold_filter(ngx_http_xngin_ctx_t *ctx,
    ngx_chain_t *in)
{
    ngx_http_request_t     *r = ctx->r;
    ngx_http_xngin_ctx_t   *rctx = ctx->resp_ctx;

    if (!ctx->resp_counted) {
        return;
    }

    if (r->upstream == NULL || r->upstream->cleanup != NULL || in != NULL) {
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


/* body-filter-context release: a special rc from a filter below can't
   be honored from inside the body chain — ngx_http_output_filter's
   caller only stops on NGX_ERROR.  Degrade so the request
   finalizes instead of stalling with no headers ever emitted. */
static ngx_int_t
ngx_http_xngin_resp_release_filter(ngx_http_xngin_ctx_t *ctx,
    ngx_chain_t *body, ngx_chain_t *in)
{
    ngx_int_t  rc;

    ngx_http_xngin_resp_unhold_filter(ctx, in);

    rc = ngx_http_xngin_resp_release(ctx, body);

    return (rc >= NGX_HTTP_SPECIAL_RESPONSE) ? NGX_ERROR : rc;
}


/* armed on the stream timer to fire immediately: end the still-running
   upstream outside the filter stack, then finalize the request as
   upstream's own end would, so the fail policy's answer still queued
   for a slow (or rate-limited) client drains before the close.  A
   posted conn event can't be used — send_response overwrites
   r->write_event_handler AFTER the header filter returns.

   An upstream that ended meanwhile has finalized the request itself
   (the body filter keeps the 503's keep-alive if that end was
   premature) */
static void
ngx_http_xngin_resp_abort_ev(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t  *rctx = ev->data;
    ngx_http_request_t    *r = rctx->parent->r;

    if (r->upstream == NULL || r->upstream->cleanup == NULL) {
        return;
    }

    ngx_http_xngin_resp_stop(rctx->parent, NGX_OK);
}


/* EVENT-CONTEXT finalize that can reach ngx_http_terminate_request on
   a request whose upstream is still live (error rc's directly, any
   other via c->error).  terminate's cleanup sweep fires a still-armed
   upstream_cleanup whose nested finalize drops a count ref — at
   count==1 the request pool frees mid-sweep (ASan: UAF on cln->next).
   Stock paths never see this: they reach terminate through
   ngx_http_upstream_finalize_request, which disarms the hook first.

   Ref accounting while upstream is live: one ref belongs to
   upstream's own pending finalize; this finalize needs one more.
   - hold ref still counted (resp_counted): it backs this finalize.
     A clean close (the special-response page, a release rc) consumes
     it in close_request and upstream's finalize then reaches the
     keep-alive at count 1.  A spare here would never be consumed and
     pins the conn.  Clear the flag first so resp_abort can't drop the
     same ref again in a terminate sweep.
   - hold ref already dropped (unhold_filter): take a spare, consumed
     by this finalize's close or reaped by terminate_handler's count
     force-reset.
   - terminate-bound rc (NGX_ERROR, c->error): spare too, as before —
     terminate_handler force-resets the count, so it can't leak. */
static void
ngx_http_xngin_resp_finalize(ngx_http_xngin_ctx_t *ctx, ngx_int_t rc)
{
    ngx_http_request_t  *r = ctx->r;
    ngx_uint_t           live;

    if (ctx->resp_counted && !r->connection->error) {
        live = (r->upstream != NULL && r->upstream->cleanup != NULL);

        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            /* the module answers in place of a held response (a
               status-only deny, a special rc from a filter below): end
               a still-running upstream first, as proxy_intercept_errors
               does, or the rest of its body is passed on after the
               page; and the page must not carry what the copy filter
               still has of the original (resp_settle).  The hold ref
               backs the finalize */
            if (live) {
                ngx_http_xngin_resp_stop(ctx, rc);
            } else {
                ngx_http_xngin_resp_settle(ctx, rc);
            }
            return;
        }

        if (rc == NGX_OK && !live && ctx->resp_sent && ctx->resp_sent_end
            && (ctx->res_body_set || r->header_only))
        {
            /* a whole answer of the module's own replaced the response
               (a body, or headers that end it), and no upstream is
               left to stop — a cache hit, or one that finished: the
               copy filter may still be reading the void original */
            ngx_http_xngin_resp_settle(ctx, rc);
            return;
        }
    }

    ngx_http_xngin_resp_finalize_now(ctx, rc);
}


/* resp_finalize past the special-answer check: resp_settle ends here */
static void
ngx_http_xngin_resp_finalize_now(ngx_http_xngin_ctx_t *ctx, ngx_int_t rc)
{
    ngx_http_request_t  *r = ctx->r;
    ngx_connection_t    *c = r->connection;
    ngx_connection_t    *hc = ngx_http_xngin_h2_conn(r);
    ngx_uint_t           held = ctx->resp_counted;

    ctx->resp_counted = 0;

    if (ctx->resp_writer) {
        /* one finalize for two refs, the hold's and the producer's
           (resp_settle): drop the hold's */
        ctx->resp_writer = 0;
        if (held) {
            r->main->count--;
            held = 0;
        }
    }

    if (r->upstream != NULL && r->upstream->cleanup != NULL
        && (!held || rc == NGX_ERROR || r->connection->error))
    {
        r->main->count++;
    }

    ngx_http_finalize_request(r, rc);

    /* a terminate-bound finalize (408/444/499, NGX_ERROR, c->error set
       by the page write) only queues terminate_handler on
       posted_requests; nothing on this foreign event runs it */
    ngx_http_run_posted_requests(c);
    ngx_http_xngin_h2_flush(hc);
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
ngx_http_xngin_resp_terminate(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_t  *r = ctx->r;

    if (r->main->write_event_handler != NULL) {
        ngx_post_event(r->connection->write, &ngx_posted_events);
    }
    ngx_http_xngin_resp_finalize(ctx, NGX_ERROR);
}


/* armed when a dead upstream can never finalize the held request:
   runs the close that consumes the hold's count ref, outside the
   filter stack */
static void
ngx_http_xngin_resp_finalize_ev(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t *rctx = ev->data;

    ngx_http_xngin_resp_finalize(rctx->parent, NGX_OK);
}


/* EVENT-CONTEXT: end a still-running upstream whose rest is void (the
   module answers in its place), then finalize with rc as upstream's
   own end would, so the answer still queued for a slow client drains.
   The cleanup finalizes with NGX_DONE, which drops upstream's own count
   ref and clears u->cleanup; the hold ref backs the finalize, or a
   spare taken here when it is gone (counted as the hold's) */
static void
ngx_http_xngin_resp_stop(ngx_http_xngin_ctx_t *ctx, ngx_int_t rc)
{
    ngx_http_request_t  *r = ctx->r;

    if (!ctx->resp_counted) {
        r->main->count++;
        ctx->resp_counted = 1;
    }

    (*r->upstream->cleanup)(r);

    ngx_http_xngin_resp_settle(ctx, rc);
}


/* EVENT-CONTEXT, the hold ref counted, nothing more to come from the
   producer: finalize with rc once the request's file I/O is done and
   the copy filter has no original left (resp_void_copied).

   With aio_write the upstream's cache temp file write may still run in
   a thread, and with aio threads the copy filter's read of an in-file
   buf: the task lives in the request pool, and nothing else holds the
   request for it — stock nginx never ends the upstream while it writes
   (process_request returns on p->writing), and terminate waits on a
   blocked request.  Finalizing now would free the pool under the
   thread (keep-alive), or drop the count to 0 while blocked, after
   which no one closes the request.  Keep the hold ref and finalize from
   the I/O's completion handler, which calls r->write_event_handler:
   upstream's own would re-enter the stopped event pipe */
static void
ngx_http_xngin_resp_settle(ngx_http_xngin_ctx_t *ctx, ngx_int_t rc)
{
    ngx_http_request_t  *r = ctx->r;

    if (r->http_state == NGX_HTTP_WRITING_REQUEST_STATE
        && r->write_event_handler != ngx_http_request_empty_handler
        && r->write_event_handler != ngx_http_xngin_resp_aio_wait)
    {
        /* the producer's finalize found output buffered (a cache hit
           whose file the copy filter still reads) and left
           ngx_http_writer to close with its count ref.  The finalize
           here stands in for it: the handler is replaced while parked,
           and once the copy filter is drained nothing wakes it */
        ctx->resp_writer = 1;
    }

    switch (ngx_http_xngin_resp_void_copied(ctx)) {

    case NGX_AGAIN:
        ctx->resp_aio_rc = rc;
        r->write_event_handler = ngx_http_xngin_resp_aio_wait;
        return;

    case NGX_ERROR:
        rc = NGX_ERROR;
        break;
    }

    ngx_http_xngin_resp_finalize_now(ctx, rc);
}


/* the copy filter sits above this module's body filter, and may still
   have bytes of the original body it has not passed down when the
   module answers in its place: an in-file buf (temp or cache file)
   whose aio read is in flight, or whose completed thread read nothing
   has pulled on yet (the event pipe calls the filters again only for
   new upstream data).  The next output — the answer's page among
   them — would push those bytes on ahead of it.  Pull them through here, swallowed (resp_void), reading
   what is left of the buf to discard it.  NGX_AGAIN while a read (or
   another aio op of the request) is in flight: its completion handler
   calls r->write_event_handler; resp_void stays set until then */
static ngx_int_t
ngx_http_xngin_resp_void_copied(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_t  *r = ctx->r;
    ngx_int_t            rc;

    rc = NGX_OK;

    if (!r->aio && (r->buffered & NGX_HTTP_COPY_BUFFERED)) {
        ctx->resp_void = 1;
        rc = ngx_http_output_filter(r, NULL);
    }

    if (rc != NGX_ERROR && r->aio) {
        return NGX_AGAIN;
    }

    ctx->resp_void = 0;

    return (rc == NGX_ERROR) ? NGX_ERROR : NGX_OK;
}


/* r->write_event_handler while resp_settle waits for the request's aio
   op: its completion handler calls it, and so may a client write event
   before then */
static void
ngx_http_xngin_resp_aio_wait(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t  *ctx;
    ngx_int_t              rc;

    if (r->aio) {
        return;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);
    if (ctx == NULL || !ctx->resp_counted) {
        /* not expected: no hold ref to finalize with */
        ngx_http_finalize_request(r, NGX_ERROR);
        return;
    }

    rc = ngx_http_xngin_resp_void_copied(ctx);
    if (rc == NGX_AGAIN) {
        /* the copy filter posted the next read */
        return;
    }

    /* a client write event or an expired limit_rate delay that came
       while parked ended here, and an already-writable socket gives no
       new edge: an answer still buffered would wait in the writer the
       finalize installs until send_timeout.  Post a write pass first —
       a close drops it, a keep-alive conn runs its empty handler, the
       writer re-arms an event still delayed.  The wait is over: the
       finalize sets the handler the pass runs */
    r->write_event_handler = ngx_http_request_empty_handler;
    ngx_post_event(r->connection->write, &ngx_posted_events);

    ngx_http_xngin_resp_finalize_now(ctx,
                                     rc == NGX_ERROR ? NGX_ERROR
                                                     : ctx->resp_aio_rc);
}


/* filter-context fail policy: emit the release, then — when a terminal
   answer (fail-close 503) went out while upstream is still delivering —
   arm an immediate abort that stops the upstream instead of
   downloading the rest.  Finalizing inline would free the request
   under upstream's caller.  Header-filter context: the release rc is
   returned as is — a special rc from a filter below (the range header
   filter's 416 on a fail-open release) reaches ngx_http_send_header's
   caller, which finalizes with it as without xngin.  `in` is the body
   filter's chain, NULL from the header filter; called from there no
   hold ref exists yet, so the unhold below is a no-op; via
   resp_fail_filter it drops the hold ref */
static ngx_int_t
ngx_http_xngin_resp_fail_header(ngx_http_xngin_ctx_t *rctx,
    const char *err, ngx_chain_t *in)
{
    ngx_http_xngin_ctx_t  *ctx = rctx->parent;
    ngx_http_request_t    *r = ctx->r;
    ngx_int_t              rc;

    rc = ngx_http_xngin_resp_fail(rctx, err);

    ngx_http_xngin_resp_unhold_filter(ctx, in);

    if (ctx->res_body_set && rctx->timer != NULL
        && r->upstream != NULL
        && r->upstream->peer.connection != NULL)
    {
        ctx->fail_keepalive = r->keepalive;

        if (rctx->timer->timer_set) {
            ngx_del_timer(rctx->timer);
        }
        rctx->timer->data = rctx;
        rctx->timer->handler = ngx_http_xngin_resp_abort_ev;
        rctx->timer->log = r->connection->log;
        ngx_add_timer(rctx->timer, 1);
    }

    return rc;
}


/* body-filter-context fail policy: a special rc can't be honored from
   inside the body chain (see resp_release_filter) — degrade it to
   NGX_ERROR */
static ngx_int_t
ngx_http_xngin_resp_fail_filter(ngx_http_xngin_ctx_t *rctx,
    const char *err, ngx_chain_t *in)
{
    ngx_int_t  rc;

    rc = ngx_http_xngin_resp_fail_header(rctx, err, in);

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

    if (!ctx->resp_body_done && ctx->res_body_set && ctx->resp_sent_end
        && r->upstream != NULL && r->upstream->cleanup == NULL)
    {
        /* the upstream finished, but outside the hold: a held body
           over the cap while a streamed replacement was due stops
           collecting, so its end never set resp_body_done.  Nothing is
           left to stop — finalize as for a body seen to the end, so the
           answer drains and the keep-alive survives.  Under
           res_body_set the answer is the replacement or the fail-close
           503 (sent under either fail mode once a verdict voided the
           original), never held bytes, and each ends in last_buf;
           the resp_sent_end term is defensive */
        ngx_http_xngin_resp_finalize(ctx, NGX_OK);
        return;
    }

    if (!ctx->resp_body_done && ctx->res_body_set && ctx->resp_sent_end
        && r->upstream == NULL && !r->connection->error)
    {
        /* a whole answer in place of a local body (a static file): no
           upstream to stop, but the copy filter may still read the
           void original (an aio threads read in flight).  Finalize as
           for a body seen to the end: resp_finalize settles that read
           first, so the answer still queued for a slow or rate-limited
           client drains and the keep-alive survives */
        ngx_http_xngin_resp_finalize(ctx, NGX_OK);
        return;
    }

    if (!ctx->resp_body_done && (ctx->res_body_set || r->header_only)
        && ctx->resp_sent_end && !r->connection->error
        && ngx_http_xngin_resp_upstream_live(r))
    {
        /* a whole terminal answer (deny/503/redirect/replacement, or
           headers that end the response: a 204/304 status, HEAD) went
           out while the upstream is still delivering: the rest of its
           body is void.  Stop the upstream, then finalize as for a
           body seen to the end, so the answer still queued for a slow
           or rate-limited client drains and the keep-alive survives —
           as resp_abort_ev does for the filter-context fail policy.
           The aborted fill is not stored (the cache update runs only at the
           upstream's own end); nostore also has the cleanup delete a
           proxy_cache_bypass fill's temp file, which a header-only
           answer has not marked yet */
        ngx_http_xngin_resp_nostore(r);
        ngx_http_xngin_resp_stop(ctx, NGX_OK);
        return;
    }

    if (!ctx->resp_body_done) {
        if (ctx->res_body_set) {
            /* terminal answer emitted while the producer is still
               delivering, and it cannot drain: a client conn error, or
               an upstream this location did not start.  The original
               is void, so terminate now — its cleanup sweep kills the
               upstream conn and releases the keep-alive slot instead
               of pinning it until upstream EOF (and terminate's own
               handler force-resets count, reaping the request) */
            ngx_http_xngin_resp_terminate(ctx);
            return;
        }
        /* no terminal answer: if upstream is still running its own
           finalize completes the request — drop the hold ref so that
           close reaches 0; if the producer is gone the ref is consumed
           by a finalize here (this is event context — safe to close) */
        if (ctx->resp_counted) {
            if (r->upstream != NULL && r->upstream->cleanup != NULL) {
                r->main->count--;
                ctx->resp_counted = 0;
            } else {
                ngx_http_xngin_resp_finalize(ctx, NGX_OK);
            }
        }
        return;
    }

    ngx_http_xngin_resp_finalize(ctx, NGX_OK);
}


/* EVENT-CONTEXT: a response deny answered with the bare status (no
   page, or a streamed page that failed): hand the status to nginx's
   special-response machinery so error_page can answer.  Neither
   verdict's body headers describe that page: the response verdict's
   ops go on stripped, and the request verdict's (which the header
   filter applies during the special response) are stripped too.  Tear
   the hold down first: res_body_set must clear too (the verdict set it
   early for the scrub), else the body filter swallows the generated
   page.  The finalize consumes the hold's count ref */
static void
ngx_http_xngin_resp_deny_bare(ngx_http_xngin_ctx_t *rctx, ngx_int_t status)
{
    ngx_http_xngin_ctx_t  *ctx = rctx->parent;

    ngx_http_xngin_res_hdr_strip_body(rctx);
    ngx_http_xngin_res_hdr_apply(ctx->r, rctx);
    ngx_http_xngin_res_hdr_strip_body(ctx);
    ctx->resp_hold = 0;
    ctx->resp_sent = 1;
    ctx->own_resp = 1;      /* also past an error_page hop */
    ctx->res_body_set = 0;
    ngx_http_xngin_resp_trailers_clear(ctx->r);
    ngx_http_xngin_resp_finalize(ctx, status);
}


/* the response stream's wait is over (a failure): no timer, state DONE,
   the cause in $xngin_error */
static void
ngx_http_xngin_resp_stream_end(ngx_http_xngin_ctx_t *rctx, const char *err)
{
    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    rctx->state = XNAP_ST_DONE;
    rctx->error.data = (u_char *) err;
    rctx->error.len = ngx_strlen(err);
    rctx->parent->error = rctx->error;
}


/* a body-stream response verdict accepted (a replacement on allow, the
   deny page on deny): keep the stream registered (the verdict's early
   teardown is undone) and wait for the agent's BODY frames up to LAST,
   each gap bounded by the line's timeout.  A loss mid-body is not retried:
   the 503, or a deny page's bare status */
static void
ngx_http_xngin_resp_repl_wait(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_repl_reset(rctx);
    ngx_http_xngin_stream_add(c, rctx->stream_id, rctx);
    rctx->conn = c;
    rctx->state = XNAP_ST_SENT;
    rctx->repl_wait = 1;
    rctx->retried = 1;
    ngx_add_timer(rctx->timer, rctx->line->timeout);
}


/* EVENT-CONTEXT fail policy (a verdict or a streamed replacement that
   failed): run resp_fail, then end the request — terminate on NGX_ERROR
   (a lost 503 allocation among others), the special-response page on a
   special rc, resp_finish otherwise.  A streamed deny page that failed
   answers the bare deny status here instead (every failure of a page
   due ends in this function) */
void
ngx_http_xngin_resp_fail_finish(ngx_http_xngin_ctx_t *rctx,
    const char *err)
{
    ngx_int_t  rc;

    if (rctx->repl_deny) {
        /* a deny page that did not complete (timeout, conn lost or
           ABORT, over its cap, no memory, a second VERDICT): the
           decision stands, only the page is lost — the bare deny
           status under either fail mode, never the policy */
        ngx_http_xngin_resp_stream_end(rctx, err);
        rctx->repl_deny = 0;
        rctx->repl_wait = 0;

        ngx_log_error(NGX_LOG_INFO, rctx->r->connection->log, 0,
                      "xngin: response deny page did not complete (%V), "
                      "answering the deny status without it",
                      &rctx->error);

        ngx_http_xngin_resp_deny_bare(rctx, rctx->deny_status);
        return;
    }

    rc = ngx_http_xngin_resp_fail(rctx, err);

    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(rctx->parent);
        return;
    }

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(rctx->parent, rc);
        return;
    }

    ngx_http_xngin_resp_finish(rctx->parent);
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

/* pick_caps failed: 0 = the group can't inspect responses — every
   conn of every agent completed a handshake without RESP (at its last
   hello, so one that is down counts too) and one of them is up; -2 =
   an agent can't serve — a conn negotiated RESP at its last hello
   (saturated, draining, being reset, over the send-queue hwm or down
   now) or never completed a handshake, or no conn is up (a dead agent
   or group is a down one, not a RESP-less one: it may come back with
   RESP).  Every conn decides, not the first ready one.  Kept per conn,
   not per agent: one server entry may front agents that differ
   (resolve, a VIP) */
static ngx_int_t
ngx_http_xngin_resp_negotiated(ngx_http_xngin_group_t *g)
{
    ngx_uint_t              i, up;
    ngx_http_xngin_agent_t *a = g->agents.elts;
    ngx_http_xngin_conn_t  *c;

    up = 0;

    for (i = 0; i < g->agents.nelts; i++) {
        for (c = a[i].conns; c; c = c->next) {
            if (!c->hello_seen || (c->hello_caps & XNAP_CAP_RESP)) {
                return -2;
            }

            if (ngx_http_xngin_conn_up(c)) {
                up = 1;
            }
        }
    }

    return up ? 0 : -2;
}


/* request state that evaluating a variable can change: nginx caches
   what it evaluates, and a regex map overwrites the captures ($1..).
   vars_save keeps it, vars_restore puts it back (as often as needed),
   vars_free ends it */
typedef struct {
    ngx_http_variable_value_t  *vars;      /* r->variables, then the
                                              captures' contents; NULL:
                                              nothing is saved */
    size_t                      vlen;
    size_t                      clen;
#if (NGX_PCRE)
    int                        *captures;
    u_char                     *captures_data;
    ngx_uint_t                  ncaptures;
    unsigned                    realloc_captures:1;
#endif
} ngx_http_xngin_saved_vars_t;


static ngx_int_t
ngx_http_xngin_vars_save(ngx_http_request_t *r,
    ngx_http_xngin_saved_vars_t *sv)
{
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);

    sv->vlen = cmcf->variables.nelts * sizeof(ngx_http_variable_value_t);
    sv->clen = 0;

#if (NGX_PCRE)
    sv->captures = r->captures;
    sv->captures_data = r->captures_data;
    sv->ncaptures = r->ncaptures;
    sv->realloc_captures = r->realloc_captures;

    if (r->captures) {
        sv->clen = cmcf->ncaptures * sizeof(int);
    }
#endif

    sv->vars = ngx_alloc(sv->vlen + sv->clen, r->connection->log);
    if (sv->vars == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(sv->vars, r->variables, sv->vlen);

#if (NGX_PCRE)
    if (sv->clen) {
        ngx_memcpy((u_char *) sv->vars + sv->vlen, sv->captures, sv->clen);
    }
#endif

    return NGX_OK;
}


static void
ngx_http_xngin_vars_restore(ngx_http_request_t *r,
    ngx_http_xngin_saved_vars_t *sv)
{
    ngx_int_t                    rid;
    ngx_uint_t                   keep;
    ngx_http_variable_value_t    ridv;
    ngx_http_xngin_main_conf_t  *mmcf;

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);
    rid = mmcf->request_id_index;

    /* $request_id generated since the save stays: a NOTIFY may carry
       it already, or will */
    ridv = r->variables[rid];
    keep = !sv->vars[rid].valid && ridv.valid;

    ngx_memcpy(r->variables, sv->vars, sv->vlen);

    if (keep) {
        r->variables[rid] = ridv;
    }

#if (NGX_PCRE)
    if (sv->clen) {
        ngx_memcpy(sv->captures, (u_char *) sv->vars + sv->vlen, sv->clen);
    }

    r->captures = sv->captures;
    r->captures_data = sv->captures_data;
    r->ncaptures = sv->ncaptures;
    r->realloc_captures = sv->realloc_captures;
#endif
}


static void
ngx_http_xngin_vars_free(ngx_http_xngin_saved_vars_t *sv)
{
    ngx_free(sv->vars);
    sv->vars = NULL;
}


/* an if= condition: NGX_OK true, NGX_DECLINED false (an empty value or
   "0"), NGX_ERROR not evaluated for lack of memory, also when `sv`
   holds nothing.  A variable whose own handler fails, for lack of
   memory too, is no NGX_ERROR: nginx takes an empty value for it.  The
   variables are back as `sv` has them on return */
static ngx_int_t
ngx_http_xngin_cond_eval(ngx_http_request_t *r, ngx_http_complex_value_t *cv,
    ngx_http_xngin_saved_vars_t *sv)
{
    ngx_int_t  rc;
    ngx_str_t  val;

    if (sv->vars == NULL) {
        return NGX_ERROR;
    }

    if (XNGIN_FAULT_HIT(RESP_COND, 0)
        || ngx_http_complex_value(r, cv, &val) != NGX_OK)
    {
        rc = NGX_ERROR;

    } else if (val.len == 0 || (val.len == 1 && val.data[0] == '0')) {
        rc = NGX_DECLINED;

    } else {
        rc = NGX_OK;
    }

    ngx_http_xngin_vars_restore(r, sv);

    return rc;
}


/* is the group among the ones that take the response already: that of
   the line `first` or of one in `more`? */
static ngx_uint_t
ngx_http_xngin_resp_taken(ngx_http_xngin_group_t *g,
    ngx_http_xngin_resp_line_t *first, ngx_array_t *more)
{
    ngx_uint_t                 i;
    ngx_http_xngin_tap_out_t  *out;

    if (first->group == g) {
        return 1;
    }

    out = more->elts;
    for (i = 0; i < more->nelts; i++) {
        if (out[i].line->group == g) {
            return 1;
        }
    }

    return 0;
}


/* the lines this response goes to, one per group: the first line of the
   group in effect without a condition or with a true one.  Returns the
   first such line, NULL when there is none, and puts the others into
   `more` (ngx_http_xngin_tap_out_t, in line order): async ones, next
   to an async first one.  A matching line with `break` ends the check,
   and so does a blocking one, which is alone.  A later line of a group
   that has the response never takes it again: it is passed over, its
   condition not evaluated, unless it has `break`, which ends the check
   where the line matches.  A condition that could not be evaluated is
   true for a blocking line, or a lack of memory would end the hold, and
   false for an async one.  Without a condition nothing is saved or
   evaluated */
static ngx_http_xngin_resp_line_t *
ngx_http_xngin_resp_select(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf, ngx_array_t *more)
{
    ngx_int_t                     rc;
    ngx_uint_t                    i, taken, tried;
    ngx_http_xngin_resp_line_t   *ln, *found;
    ngx_http_xngin_tap_out_t     *out;
    ngx_http_xngin_saved_vars_t   sv;

    ln = lcf->resp_lines->elts;
    found = NULL;
    more->elts = NULL;
    more->nelts = 0;
    tried = 0;
    sv.vars = NULL;

    for (i = 0; i < lcf->resp_lines->nelts; i++) {
        taken = found != NULL
                && ngx_http_xngin_resp_taken(ln[i].group, found, more);

        if (taken && !ln[i].brk) {
            continue;
        }

        rc = NGX_OK;

        if (ln[i].cond != NULL) {
            if (!tried) {
                tried = 1;

                /* on failure sv stays empty: every condition fails */
                if (!XNGIN_FAULT_HIT(RESP_COND, 0)) {
                    (void) ngx_http_xngin_vars_save(r, &sv);
                }
            }

            rc = ngx_http_xngin_cond_eval(r, ln[i].cond, &sv);
        }

        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "xngin: response line %ui \"%V\": %s",
                       i, &ln[i].group->name,
                       rc == NGX_OK ? "true"
                       : rc == NGX_DECLINED ? "false" : "failed");

        if (rc == NGX_DECLINED
            || (rc == NGX_ERROR && ln[i].mode != XNAP_MODE_BLOCKING))
        {
            continue;
        }

        if (taken) {
            /* only its `break` counts, also on a blocking line: the
               group has its copy by the line that matched first */
            break;
        }

        if (ln[i].mode == XNAP_MODE_BLOCKING) {
            /* the only one: a line that matched before it would be of
               another group and without `break`, which check_resp_lines
               refuses, whatever the conditions */
            found = &ln[i];
            break;
        }

        if (found == NULL) {
            found = &ln[i];

        } else {
            /* memory only for a second group */
            if (more->nelts == 0
                && (XNGIN_FAULT_HIT(RESP_STATE, 0)
                    || ngx_array_init(more, r->pool, lcf->tap_groups - 1,
                                      sizeof(ngx_http_xngin_tap_out_t))
                       != NGX_OK))
            {
                /* the first group's tap goes on alone */
                break;
            }

            /* cannot fail: there is room for every group */
            out = ngx_array_push(more);
            if (out == NULL) {
                break;
            }

            out->line = &ln[i];
            out->outcome = NGX_HTTP_XNGIN_TAP_NONE;
        }

        /* no other async group, and no blocking line of another one
           either (as above): nothing left that may take it */
        if (ln[i].brk || more->nelts + 1 >= lcf->tap_groups) {
            break;
        }
    }

    ngx_http_xngin_vars_free(&sv);

    return found;
}


/* a new tap's per-conn send-queue limit (see XNAP_TAP_QUEUE_MIN) */
static ngx_inline size_t
ngx_http_xngin_tap_qmax(ngx_http_xngin_loc_conf_t *lcf)
{
    if (lcf->res_body_max > NGX_MAX_SIZE_T_VALUE / XNAP_TAP_QUEUE_WINDOWS) {
        return NGX_MAX_SIZE_T_VALUE;
    }

    return ngx_max((size_t) XNAP_TAP_QUEUE_MIN,
                   XNAP_TAP_QUEUE_WINDOWS * lcf->res_body_max);
}


/* responses neither mode inspects: already streamed, replaced or
   released, generated by the module (also via error_page), or without
   a body (header_only is set later for HEAD: check the method).
   `ctx` may be NULL (response-only tap) */
static ngx_uint_t
ngx_http_xngin_resp_skip(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    ngx_uint_t  st = r->headers_out.status;

    if (ctx && (ctx->resp_ctx || ctx->taps || ctx->tap_opened
                || ctx->own_resp || ctx->res_body_set || ctx->resp_sent))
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


/* a sliced response: neither held nor tapped (warns once).  It
   reassembles through subrequests whose bodies enter the chain at
   postpone — below our filter — so the hold only ever sees slice 1 and
   its release collides with the slice filter's sync markers ("zero size
   buf in writer"); uninspectable like a streaming body: pass through
   under every fail mode — the fail policy governs agent health, not
   structural uninspectability */
static ngx_uint_t
ngx_http_xngin_resp_sliced(ngx_http_request_t *r)
{
    if (&ngx_http_slice_filter_module == NULL
        || ngx_http_get_module_ctx(r->main, ngx_http_slice_filter_module)
           == NULL)
    {
        return 0;
    }

    if (!ngx_http_xngin_slice_warned) {
        ngx_http_xngin_slice_warned = 1;
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: sliced responses bypass xngin_response "
                      "inspection (incl. under xngin_fail close)");
    }

    return 1;
}


/* a multipart/byteranges Content-Type: a prefix match on the whole
   value, not the media type.  It errs toward caution: under
   xngin_res_range fail such a 206 stays subject to the range fail
   policy whatever the conditions say, and a tap of a multi-range body
   is dropped rather than misframed.  An exact media-type compare could
   only exempt more */
static ngx_uint_t
ngx_http_xngin_ct_byteranges(ngx_str_t *ct)
{
    return ct->len >= sizeof("multipart/byteranges") - 1
           && ngx_strncasecmp(ct->data, (u_char *) "multipart/byteranges",
                              sizeof("multipart/byteranges") - 1) == 0;
}


/* the media type of a Content-Type value: the bytes before the first
   `;`, trailing SP/HTAB trimmed (RFC 9110 8.3.1: parameters are not
   part of it).  $xngin_response_media_type and the SSE/gRPC skip use
   it */
void
ngx_http_xngin_media_type(ngx_str_t *ct, ngx_str_t *mt)
{
    u_char  *q;

    mt->data = ct->data;

    /* no Content-Type: data may be NULL, and NULL + 0 is undefined */
    if (ct->len == 0) {
        mt->len = 0;
        return;
    }

    q = ngx_strlchr(ct->data, ct->data + ct->len, ';');
    mt->len = q ? (size_t) (q - ct->data) : ct->len;

    while (mt->len && (mt->data[mt->len - 1] == ' '
                       || mt->data[mt->len - 1] == '\t'))
    {
        mt->len--;
    }
}


/* an inherently streamed media type: SSE, or gRPC (application/grpc,
   +proto/-web and similar variants) */
static ngx_uint_t
ngx_http_xngin_ct_streamed(ngx_str_t *mt)
{
    size_t  n;

    if (mt->len == sizeof("text/event-stream") - 1
        && ngx_strncasecmp(mt->data, (u_char *) "text/event-stream",
                           mt->len) == 0)
    {
        return 1;
    }

    n = sizeof("application/grpc") - 1;

    return mt->len >= n
           && ngx_strncasecmp(mt->data, (u_char *) "application/grpc", n)
              == 0
           && (mt->len == n || mt->data[n] == '+' || mt->data[n] == '-');
}


/* the upstream's own 206 to the client's Range (nginx ranges below
   this filter): a window can't stand for the whole body.  Under strip,
   or with no client Range forwarded (a local 206, an unprompted one,
   Range stripped by an earlier location, added by an agent, a 206 after
   an X-Accel-Redirect hop; under pass also a cacheable request or one
   that passes no client headers), it is held as any other response; see
   range_forwarded for what is assumed.  r->upstream outlives a hop: a
   local 206 after an upstream's error still has one, its status is the
   error's */
static ngx_uint_t
ngx_http_xngin_resp_ranged(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf)
{
    return r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT
           && lcf->res_range != XNAP_RESRANGE_STRIP
           && ngx_http_xngin_range_forwarded(r,
                  lcf->res_range == XNAP_RESRANGE_FAIL)
           && r->upstream->headers_in.status_n == NGX_HTTP_PARTIAL_CONTENT;
}


/* the response goes to the blocking line `ln` and passed resp_skip and
   resp_sliced.
   1 = hold for inspection, 0 = pass through, -1 = declared length is
   over res_body_max under xngin_res_oversize=fail, -2 = RESP agents
   exist but none can serve, -3 = upstream 206 to a client Range under
   xngin_res_range=fail that would be held, or that passes only for its
   declared length (every negative runs the fail policy) */
static ngx_int_t
ngx_http_xngin_resp_eligible(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf, ngx_http_xngin_resp_line_t *ln)
{
    ngx_int_t   rc;
    ngx_str_t   mt;
    ngx_uint_t  ranged;

    /* a streaming response (proxy_buffering off / X-Accel-Buffering:
       no) can't be held — the client must see chunks as they arrive,
       so the hold is bypassed entirely rather than buffered to EOF.
       Only a body from a live upstream connection streams: a cache
       file (a HIT filled by a buffered location on the zone, a STALE
       or REVALIDATED answer) or a local body after an internal
       redirect is held like any other */
    if (r->upstream && !r->upstream->buffering
        && ngx_http_xngin_resp_upstream_live(r)
        && !ngx_http_xngin_resp_from_cache(r))
    {
        return 0;
    }

    /* inherently-streamed content types: SSE is an unbounded event
       stream the client must see live, and gRPC bodies are
       length-prefixed-message frames whose semantics complete only in
       the trailers — both are uninspectable as buffered entities, so
       pass through like !buffering rather than holding to EOF.  Matched
       on the media type, whatever the parameters */
    ngx_http_xngin_media_type(&r->headers_out.content_type, &mt);

    if (ngx_http_xngin_ct_streamed(&mt)) {
        return 0;
    }

    ranged = ngx_http_xngin_resp_ranged(r, lcf);

    /* xngin_res_range pass releases a ranged 206 uninspected under
       every fail mode and agent state, like a sliced response */
    if (ranged && lcf->res_range == XNAP_RESRANGE_PASS) {
        return 0;
    }

    /* hold only if some conn can take the response — an agent that
       negotiated RESP but can't serve (down, saturated, over the
       send-queue hwm), or has not completed a handshake, runs the
       fail policy instead of silently skipping inspection */
    if (ngx_http_xngin_conn_pick_caps(ln->group, XNAP_CAP_RESP) == NULL) {
        rc = ngx_http_xngin_resp_negotiated(ln->group);

        /* under xngin_res_oversize pass a body declared over the cap
           passes uninspected whether an agent could take it or not:
           an agent that is down changes nothing for it.  Not a ranged
           206, which gets no oversize pass (below) */
        if (rc != -2 || ranged
            || r->headers_out.content_length_n <= (off_t) lcf->res_body_max
            || lcf->res_oversize == XNAP_RESOVER_FAIL)
        {
            return rc;
        }
    }

    /* declared length already over the cap: the body can never be
       inspected in full — xngin_res_oversize picks pass-through vs
       the fail policy.  A ranged 206 (fail only here) gets no
       oversize pass: the client picks the window's length (one window
       over the cap, overlapping multipart ranges), which says nothing
       about the entity */
    if (r->headers_out.content_length_n > (off_t) lcf->res_body_max) {
        if (lcf->res_oversize == XNAP_RESOVER_FAIL) {
            return -1;
        }

        if (!ranged) {
            /* passed through uninspected: not stored */
            ngx_http_xngin_resp_nostore(r);
            return 0;
        }
    }

    /* xngin_res_range fail: a ranged 206 runs the fail policy instead
       of the hold or the oversize pass; one that passes unheld above
       for reasons independent of its size (every conn negotiated
       without RESP) still passes, and agents down or oversize fail run it with
       their own error */
    if (ranged) {
        return -3;
    }

    return 1;
}



/* a new response stream's ctx + timer, for a hold or a tap: the caller
   puts it into ctx->resp_ctx or on ctx->taps.  The stream keeps its line:
   r->loc_conf may be another location's by the time it ends */
static ngx_http_xngin_ctx_t *
ngx_http_xngin_resp_ctx_new(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_resp_line_t *ln)
{
    ngx_http_xngin_ctx_t *rctx;

    rctx = XNGIN_FAULT_HIT(RESP_STATE, 0)
           ? NULL : ngx_pcalloc(r->pool, sizeof(ngx_http_xngin_ctx_t));
    if (rctx == NULL) {
        return NULL;
    }

    rctx->is_resp = 1;
    rctx->parent = ctx;
    rctx->line = ln;
    rctx->r = r;

    rctx->timer = ngx_pcalloc(r->pool, sizeof(ngx_event_t));
    if (rctx->timer == NULL) {
        return NULL;
    }
    rctx->timer->handler = ngx_http_xngin_resp_timeout;
    rctx->timer->data = rctx;
    rctx->timer->log = r->connection->log;

    return rctx;
}


/* hold: no memory for the module's state of this response.  It is not
   inspected: keep it out of the cache, and under `fail` close (there is
   no stream yet to take it from) end the request rather than send it
   (the fail-close answer needs that state too) */
static ngx_int_t
ngx_http_xngin_resp_nomem(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_uint_t fail)
{
    ngx_http_xngin_resp_nostore(r);

    if (fail != XNAP_FAIL_OPEN) {
        return NGX_ERROR;
    }

    if (ctx != NULL) {
        ngx_http_xngin_res_hdr_apply(r, ctx);
    }

    return ngx_http_xngin_next_header(r);
}


ngx_int_t
ngx_http_xngin_header_filter(ngx_http_request_t *r)
{
    const char                 *err;
    ngx_http_xngin_ctx_t       *ctx, *rctx;
    ngx_http_xngin_loc_conf_t  *lcf;
    ngx_http_xngin_resp_line_t *ln;
    ngx_array_t                 more;
    ngx_int_t                   rc;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (r != r->main) {
        return ngx_http_xngin_next_header(r);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (lcf->resp_may_hold) {
        if (ctx == NULL) {
            /* a local `return`/`rewrite`-phase answer (or any path that
               never ran an xngin phase handler) still owns an
               inspectable response — plant the ctx here rather than
               skipping the hold entirely.  Also when no line is in
               effect or a tap takes the response: the header ops an
               earlier hop persisted apply */
            ctx = XNGIN_FAULT_HIT(RESP_STATE, 0)
                  ? NULL : ngx_http_xngin_ctx_new(r);
            if (ctx == NULL) {
                /* no memory for the ctx: the response can be neither
                   held nor failed, so fail close ends the request with
                   an error rather than release it uninspected; fail
                   open releases.  No line is selected yet: close if any
                   blocking line says so */
                return ngx_http_xngin_resp_nomem(r, NULL,
                                                 lcf->range_line
                                                 ? lcf->range_line->fail
                                                 : lcf->fail);
            }
        }

        if (ctx->res_body_set) {
            /* the request verdict replaced the body: the upstream body
               is neither held nor inspected, keep it out of the cache */
            ngx_http_xngin_resp_nostore(r);
        }
    }

    /* upstream and local responses are inspected, except what
       resp_skip excludes */
    ln = NULL;
    if (lcf->resp_lines && !ngx_http_xngin_resp_skip(r, ctx)
        && !ngx_http_xngin_resp_sliced(r))
    {
        ln = ngx_http_xngin_resp_select(r, lcf, &more);

        /* a multipart/byteranges 206 carries parts of the entity,
           whatever the conditions say of it: under xngin_res_range fail
           a multi-range Range must not slip past the blocking lines.
           Such a response is never held: resp_eligible gives the fail
           policy or lets it pass.  No async line gets it either */
        if ((ln == NULL || ln->mode != XNAP_MODE_BLOCKING)
            && lcf->range_line != NULL
            && lcf->res_range == XNAP_RESRANGE_FAIL
            && ngx_http_xngin_ct_byteranges(&r->headers_out.content_type)
            && ngx_http_xngin_resp_ranged(r, lcf))
        {
            ln = lcf->range_line;
        }
    }

    if (ln && ln->mode == XNAP_MODE_ASYNC) {
        ctx = ngx_http_xngin_taps_start(r, ctx, lcf, ln, &more);
    }

    if (ctx == NULL) {
        return ngx_http_xngin_next_header(r);
    }

    rc = (ln && ln->mode == XNAP_MODE_BLOCKING)
         ? ngx_http_xngin_resp_eligible(r, lcf, ln) : 0;

    if (rc < 0) {
        /* never inspectable — rc -1: declared Content-Length over
           res_body_max under xngin_res_oversize=fail; rc -2: an
           agent that negotiated RESP, or never completed a handshake,
           can't serve, or no conn is up; rc -3: upstream 206 to the
           client's Range under xngin_res_range=fail.  Run the fail
           policy instead of releasing uninspected bytes */
        if (rc == -1) {
            err = "oversize";

        } else if (rc == -3) {
            /* the fail policy keeps the window out of the cache too */
            err = "range";

        } else {
            err = "down";
        }

        rctx = ngx_http_xngin_resp_ctx_new(r, ctx, ln);
        if (rctx == NULL) {
            /* no memory for the fail policy's own answer: fail open
               releases as it would; fail close must not, so the
               request ends with an error instead */
            ctx->error.data = (u_char *) err;
            ctx->error.len = ngx_strlen(err);

            return ngx_http_xngin_resp_nomem(r, ctx, ln->fail);
        }

        ctx->resp_ctx = rctx;

        /* header-filter context: the fail policy releases inline (a
           416 from the range filter below is returned as is); a
           terminal answer additionally aborts the still-running
           upstream */
        return ngx_http_xngin_resp_fail_header(rctx, err, NULL);
    }

    if (rc > 0)
    {
        /*
         * Early dispatch: the http-response NOTIFY (headers + status)
         * goes out now; body frames stream through resp_collect as
         * chunks arrive — the agent analyzes while the response is
         * still downloading.  The held copy is kept for release/deny.
         */
        rctx = ngx_http_xngin_resp_ctx_new(r, ctx, ln);
        if (rctx == NULL) {
            /* no memory for the agent stream: fail open releases
               without a hold; fail close must not, so the request
               ends with an error instead */
            ngx_str_set(&ctx->error, "error");

            return ngx_http_xngin_resp_nomem(r, ctx, ln->fail);
        }

        ctx->resp_ctx = rctx;

        /* stream body frames only when a body is coming:
           CL > 0 or unknown (chunked); CL == 0 means none */
        rctx->body_stream = (r->headers_out.content_length_n != 0
                             && !r->main->filter_finalize);
        if (ngx_http_xngin_resp_dispatch(rctx) != NGX_OK) {
            /* NOTIFY couldn't be sent — the response is
               uninspectable; run the fail policy rather than
               releasing the bytes blind */
            return ngx_http_xngin_resp_fail_header(rctx, "down", NULL);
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
        /* a held response ignores the client's Range (200, full body):
           the range body filter above us passes the body unranged before
           the range header filter below us runs at release, which would
           otherwise send a 206 header over the whole held body */
        r->allow_ranges = 0;
        /* park on a count ref, NOT the buffered bit: the divert installs
           test_reading, which 499s a half-closed client mid-hold even
           under proxy_ignore_client_abort.  A count ref parks with the
           read handler upstream left (block_reading / broken-conn check)
           and each finalize consumes it like the buffered divert's. */
        r->main->count++;
        ctx->resp_counted = 1;
        /* only a body read from a live upstream connection can be cut
           short by that upstream: a cache file or a local body after an
           internal redirect (X-Accel-Redirect, error_page) is not read
           from the upstream */
        ctx->resp_upstream_live = ngx_http_xngin_resp_upstream_live(r);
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

    rc = ngx_http_xngin_next_header(r);

    if (ctx->taps) {
        ngx_http_xngin_taps_open(r, ctx, rc);
    }

    return rc;
}


/* ---------- body filter ---------- */

/* mark every buf of a swallowed upstream chain consumed */
static void
ngx_http_xngin_chain_consume(ngx_chain_t *in)
{
    ngx_chain_t  *cl;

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
}


ngx_int_t
ngx_http_xngin_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_http_xngin_ctx_t *ctx, *tap, *next;
    ngx_chain_t          *out;
    ngx_int_t             rc;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (ctx == NULL || r != r->main) {
        return ngx_http_xngin_next_body(r, in);
    }

    if (ctx->resp_void) {
        /* resp_void_copied pulls the original the copy filter still
           has: none of it goes on, and nothing is flushed — the
           headers of the answer may not be out yet */
        ngx_http_xngin_chain_consume(in);
        return NGX_OK;
    }

    /* async taps: copy a prefix to each agent, pass everything on */
    for (tap = in ? ctx->taps : NULL; tap; tap = next) {
        next = tap->tap_next;

        if (tap->state == XNAP_ST_SENT && tap->conn != NULL) {
            ngx_http_xngin_tap_body(r, tap, in);
        }
    }

    /* response round-trip buffering */
    if (ctx->resp_hold) {
        return ngx_http_xngin_resp_collect(r, ctx, in);
    }

    /* a released response that ended at the headers (agent status 204
       or 304): upstream bytes still arriving after an early verdict
       must not follow them */
    if (ctx->resp_sent && r->header_only) {
        if (in == NULL) {
            /* a flush call: ngx_http_writer pushes headers still
               queued for a slow or rate-limited client this way */
            return ngx_http_xngin_next_body(r, NULL);
        }
        ngx_http_xngin_chain_consume(in);
        return NGX_OK;
    }

    /* verdict-time res-body: swallow upstream body, emit replacement once */
    if (ctx->res_body_set) {
        if (in == NULL && ctx->res_done) {
            /* nothing more to emit, but the call still flushes what
               the write filter holds: ngx_http_writer drains a slow
               or rate-limited client with in == NULL */
            return ngx_http_xngin_next_body(r, NULL);
        }

        ngx_http_xngin_chain_consume(in);

        if (ctx->res_done) {
            if (ctx->fail_keepalive && r->upstream != NULL
                && r->upstream->cleanup == NULL)
            {
                /* the upstream ended short of its length before the
                   fail-close abort stopped it: its finalize clears
                   keepalive for the body it cut short, then pushes
                   this flush — but what went out is the module's 503,
                   complete, and it promised keep-alive */
                r->keepalive = 1;
            }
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

/* the request's taps, in the order they were started */
static void
ngx_http_xngin_tap_link(ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_ctx_t  **p;

    for (p = &ctx->taps; *p; p = &(*p)->tap_next) { /* void */ }

    *p = rctx;
}


/* a tap that ended leaves the list; one that is not on it (resp_abort
   took it off) is left alone.  Its own link stays (see tap_next) */
static void
ngx_http_xngin_tap_unlink(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_ctx_t  **p;

    for (p = &rctx->parent->taps; *p; p = &(*p)->tap_next) {
        if (*p == rctx) {
            *p = rctx->tap_next;
            return;
        }
    }
}


/*
 * The tap sends the http-response NOTIFY (flag ASYNC) here and copies
 * the first res_body_max wire bytes as BODY frames: from the upstream
 * input for a live buffered upstream (tap_input_ok), else from the body
 * filter; every buffer passes on unchanged.  A verdict only stops the
 * copy; there is no fail policy.  The response goes to the async line
 * of `out`, which gets the tap's outcome, and passed resp_skip and
 * resp_sliced.  `input` is tap_input_ok, asked once per response: the
 * same for all its taps.  No memory for the tap's own state: no tap and
 * no outcome, and tap_dropped does not count it.
 */
static void
ngx_http_xngin_tap_start(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf, ngx_http_xngin_tap_out_t *out,
    ngx_uint_t input)
{
    ngx_int_t                   rc;
    ngx_http_xngin_ctx_t       *rctx;
    ngx_http_xngin_resp_line_t *ln = out->line;
    ngx_http_xngin_saved_vars_t sv;

    rctx = ngx_http_xngin_resp_ctx_new(r, ctx, ln);
    if (rctx == NULL) {
        return;
    }

    rctx->tap = 1;
    rctx->tap_out = out;
    rctx->body_stream = (r->headers_out.content_length_n != 0);
    rctx->tap_max = lcf->res_body_max;
    rctx->tap_input = input;

    /* the NOTIFY's xngin_var values and the pick key are evaluated now;
       nginx caches what it evaluates and a regex map overwrites the
       location's captures ($1..), so both are restored after: later
       header filters and the access log read every variable as with
       xngin_response off.  Except $request_id: generated once, it
       stays the id the NOTIFY carries */
    sv.vars = NULL;

    if (((lcf->vars && lcf->vars->nelts) || ln->group->balance_cv)
        && ngx_http_xngin_vars_save(r, &sv) != NGX_OK)
    {
        goto dropped;
    }

    rc = ngx_http_xngin_resp_dispatch(rctx);

    if (sv.vars) {
        ngx_http_xngin_vars_restore(r, &sv);
        ngx_http_xngin_vars_free(&sv);
    }

    if (rc != NGX_OK) {
        /* no conn that negotiated the tap's caps and has spare
           capacity, or encode failure: skip, never fail */
        goto dropped;
    }

    /* the NOTIFY waits in tap_pkt for tap_open */
    ngx_http_xngin_tap_link(ctx, rctx);
    return;

dropped:

    out->outcome = NGX_HTTP_XNGIN_TAP_DROPPED;
    (void) ngx_http_xngin_stat_inc(&ln->group->stats->tap_dropped);
}


/*
 * Starts a tap for the line `ln` and for each one in `more`, in line
 * order.  A tap that cannot start leaves the others alone.  Each NOTIFY
 * is encoded with the request's variables as they were before the first
 * (tap_start puts them back), and with the same request-id.  The entries
 * of `more` hold the outcomes from here on.  A request without a ctx (no
 * request step, and no line that may hold) gets a minimal one.  Returns
 * the request's ctx (NULL when none).
 */
static ngx_http_xngin_ctx_t *
ngx_http_xngin_taps_start(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf, ngx_http_xngin_resp_line_t *ln,
    ngx_array_t *more)
{
    ngx_uint_t  i, input;

    input = ngx_http_xngin_tap_input_ok(r, lcf);

    if (ctx == NULL) {
        ctx = ngx_http_xngin_tap_ctx_new(r);
        if (ctx == NULL) {
            return NULL;
        }
    }

    /* the ctx may have the outcomes of a response whose header did not
       go out, before this one took its place (a 416 of the range filter).
       With one async group that outcome stays until this response's tap
       sets one; a list is of one response */
    ctx->tap_named = (lcf->tap_groups > 1);
    if (ctx->tap_named) {
        ctx->tap_first.outcome = NGX_HTTP_XNGIN_TAP_NONE;
    }

    ctx->tap_first.line = ln;
    ctx->tap_more = more->elts;
    ctx->tap_more_n = more->nelts;

    ngx_http_xngin_tap_start(r, ctx, lcf, &ctx->tap_first, input);

    for (i = 0; i < ctx->tap_more_n; i++) {
        ngx_http_xngin_tap_start(r, ctx, lcf, &ctx->tap_more[i], input);
    }

    return ctx;
}


/* nginx's range filter answered the Range with a 206 it cuts from a
   200 (an upstream's own 206 never gets the range ctx) */
static ngx_uint_t
ngx_http_xngin_tap_ranged(ngx_http_request_t *r)
{
    return r->headers_out.status == NGX_HTTP_PARTIAL_CONTENT
           && ngx_http_get_module_ctx(r, ngx_http_range_body_filter_module)
              != NULL;
}


/* ... as a multipart/byteranges body */
static ngx_uint_t
ngx_http_xngin_tap_multirange(ngx_http_request_t *r)
{
    return ngx_http_xngin_tap_ranged(r)
           && ngx_http_xngin_ct_byteranges(&r->headers_out.content_type);
}


/*
 * Runs once the header filters below ours are done (`rc`: theirs): opens
 * the pending taps of `ctx`, the request's ctx before they ran.  A
 * header that did not go out (a special response follows, or a filter
 * finalized the request and dropped our ctx) is not tapped here; the
 * response that replaces it passes the header filter again.
 */
static void
ngx_http_xngin_taps_open(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_int_t rc)
{
    ngx_uint_t             sent;
    ngx_http_xngin_ctx_t  *tap, *next;

    sent = rc != NGX_ERROR && rc <= NGX_OK
           && ngx_http_get_module_ctx(r, ngx_http_xngin_module) == ctx;

    for (tap = ctx->taps; tap; tap = next) {
        next = tap->tap_next;

        if (tap->tap_pending) {
            ngx_http_xngin_tap_open(r, tap, sent);
        }
    }
}


/*
 * Opens one pending tap, or drops it when the header did not go out
 * (`sent` 0).  The status the filters below ours left is the one the
 * client gets: it goes into the pending NOTIFY, which is queued now.
 */
static void
ngx_http_xngin_tap_open(ngx_http_request_t *r, ngx_http_xngin_ctx_t *rctx,
    ngx_uint_t sent)
{
    ngx_http_xngin_ctx_t       *ctx = rctx->parent;
    ngx_http_xngin_conn_t      *conn = rctx->conn;
    ngx_xnap_pkt_t             *pkt;
    ngx_xnap_wbuf_t             wb;
    uint32_t                    flags;

    rctx->tap_pending = 0;

    if (!sent) {
        goto drop;
    }

    /* a Range window nginx cuts from the upstream body: a tap at the
       upstream input copies that body from byte 0, whatever window the
       client gets, and says so (FULL_BODY) */
    rctx->tap_full_body = rctx->tap_input && ngx_http_xngin_tap_ranged(r);

    /* the NOTIFY takes the tap share of the send queue like any tap
       frame (conn_tap_room); the pick saw the queue without it.  A
       multipart/byteranges body nginx's range filter built below us
       would follow a NOTIFY with the original Content-Type and no
       boundary: not tapped, unless the tap carries the upstream body */
    if (conn->down || conn->pc.connection == NULL
        || !ngx_http_xngin_conn_tap_room(conn, rctx->tap_pkt)
        || (!rctx->tap_full_body && ngx_http_xngin_tap_multirange(r)))
    {
        rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_DROPPED;
        (void) ngx_http_xngin_stat_inc(
                                 &conn->agent->group->stats->tap_dropped);
        goto drop;
    }

    pkt = rctx->tap_pkt;
    rctx->tap_pkt = NULL;

    ngx_xnap_wbuf_init_fixed(&wb, pkt->data + XNAP_PKT_HEADROOM
                                  + XNAP_RESP_STATUS_OFF,
                             pkt->data + XNAP_PKT_HEADROOM + rctx->tap_fill);
    ngx_xnap_wbuf_varint(&wb, r->headers_out.status);

    flags = XNAP_FL_NOTIFY_ASYNC
            | (rctx->body_stream ? XNAP_FL_NOTIFY_HAS_BODY : 0)
            | (rctx->tap_full_body ? XNAP_FL_NOTIFY_FULL_BODY : 0);

    ngx_http_xngin_stream_add(conn, rctx->stream_id, rctx);

    /* commit frees the pkt itself on error.  A tap frame takes its
       frame id only once queued: the ABORT that may follow a failed
       frame is the next one in the stream's sequence */
    if (ngx_http_xngin_conn_pkt_commit(conn, pkt,
                                       XNAP_FRAME_NOTIFY | XNAP_FRAME_TAP,
                                       flags, rctx->stream_id,
                                       rctx->frame_id, rctx->tap_fill)
        != NGX_OK)
    {
        ngx_http_xngin_stream_del(conn, rctx->stream_id);
        rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_DROPPED;
        (void) ngx_http_xngin_stat_inc(
                                 &conn->agent->group->stats->tap_dropped);
        goto drop;
    }

    rctx->frame_id++;
    (void) ngx_http_xngin_stat_inc(&conn->agent->group->stats->tap_sent);
    ctx->tap_opened = 1;
    rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_SENT;
    ngx_http_xngin_conn_post(conn);

    rctx->state = XNAP_ST_SENT;
    rctx->sent_at = ngx_http_xngin_t0();
    rctx->tap_fill = 0;

    if (!rctx->body_stream) {
        /* no body: the NOTIFY is everything */
        rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_DONE;
        ngx_http_xngin_tap_finish(rctx, 0);
        return;
    }

    ngx_add_timer(rctx->timer, rctx->line->timeout);

    if (rctx->tap_input) {
        ngx_http_xngin_tap_hook_add(r, rctx);
    }

    return;

drop:

    rctx->conn = NULL;
    ngx_http_xngin_tap_finish(rctx, 0);
}


/* drop a half-filled tap frame (stream ends, aborts or its conn
   died): the pkt was never queued, so it is plain malloc memory —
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
 * Every way a tap ends: LAST queued, a verdict, conn failure, or a
 * local failure (`send_abort`: the agent got no LAST).  The tap leaves
 * the request's list: a loop over it reads the next one first.  Nothing
 * is awaited after LAST, so the stream slot is freed now; a tap still
 * holding rctx->conn is open on the agent and resp_abort ABORTs it.
 * An ABORT that cannot be queued resets the conn (posted close): the
 * agent would keep the stream, and its tap permit, until the conn
 * ends, while the freed slot takes the next stream.
 */
static void
ngx_http_xngin_tap_finish(ngx_http_xngin_ctx_t *rctx, ngx_uint_t send_abort)
{
    ngx_http_xngin_conn_t  *conn = rctx->conn;

    ngx_http_xngin_tap_unlink(rctx);
    ngx_http_xngin_tap_drop(rctx);
    ngx_http_xngin_tap_unhook(rctx);

    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    rctx->state = XNAP_ST_DONE;

    if (conn == NULL) {
        return;
    }

    rctx->conn = NULL;
    ngx_http_xngin_stream_del(conn, rctx->stream_id);

    if (send_abort) {
        /* queue, not send: this may run inside the body filter */
        ngx_http_xngin_stream_abort(conn, XNAP_FRAME_ABORT | XNAP_FRAME_TAP,
                                    rctx->stream_id, &rctx->frame_id, 0);
    }

    ngx_http_xngin_conn_post(conn);
}


/* a local failure ends the tap: the agent has no LAST, ABORT the stream
   and free its slot */
static void
ngx_http_xngin_tap_abort(ngx_http_xngin_ctx_t *rctx)
{
    rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_ABORTED;
    ngx_http_xngin_tap_finish(rctx, 1);
}


/* queue the tap's terminal BODY frame (LAST, and TRUNCATED unless
   `reason` is NONE) and finish the tap, with ABORT when that fails.  A
   pending frame past the tap share of the send queue (conn_tap_room) is
   dropped: the LAST goes out empty, TRUNCATED, and counts as QUEUE
   whatever the caller's reason, as the agent lost bytes it would have
   had */
static void
ngx_http_xngin_tap_last(ngx_http_xngin_ctx_t *rctx,
    ngx_http_xngin_trunc_e reason)
{
    uint32_t                       flags;
    ngx_http_xngin_conn_t         *conn = rctx->conn;
    ngx_http_xngin_group_stats_t  *st;

    if (rctx->tap_pkt
        && !ngx_http_xngin_conn_tap_room(conn, rctx->tap_pkt))
    {
        ngx_http_xngin_tap_drop(rctx);
        reason = NGX_HTTP_XNGIN_TRUNC_QUEUE;
    }

    flags = XNAP_FL_BODY_LAST;
    if (reason != NGX_HTTP_XNGIN_TRUNC_NONE) {
        flags |= XNAP_FL_BODY_TRUNCATED;
    }

    if (rctx->tap_pkt) {
        if (ngx_http_xngin_tap_commit(rctx, flags) != NGX_OK) {
            goto failed;
        }

    } else {
        if (ngx_http_xngin_conn_queue(conn, XNAP_FRAME_BODY | XNAP_FRAME_TAP,
                                      flags, rctx->stream_id, rctx->frame_id,
                                      NULL, 0)
            != NGX_OK)
        {
            goto failed;
        }

        rctx->frame_id++;
    }

    /* conn was picked from the group tap_start counted on */
    st = conn->agent->group->stats;

    switch (reason) {
    case NGX_HTTP_XNGIN_TRUNC_CAP:
        (void) ngx_http_xngin_stat_inc(&st->tap_trunc_cap);
        break;
    case NGX_HTTP_XNGIN_TRUNC_FILE:
        (void) ngx_http_xngin_stat_inc(&st->tap_trunc_file);
        break;
    case NGX_HTTP_XNGIN_TRUNC_QUEUE:
        (void) ngx_http_xngin_stat_inc(&st->tap_trunc_queue);
        break;
    case NGX_HTTP_XNGIN_TRUNC_TIMEOUT:
        (void) ngx_http_xngin_stat_inc(&st->tap_trunc_timeout);
        break;
    default: /* NGX_HTTP_XNGIN_TRUNC_NONE */
        break;
    }

    rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_DONE + reason;
    ngx_http_xngin_tap_finish(rctx, 0);
    return;

failed:

    ngx_http_xngin_tap_abort(rctx);
}


/* queue the pending tap frame with `flags`; its frame id is used only
   once it is queued */
static ngx_int_t
ngx_http_xngin_tap_commit(ngx_http_xngin_ctx_t *rctx, uint32_t flags)
{
    ngx_xnap_pkt_t  *pkt = rctx->tap_pkt;

    rctx->tap_pkt = NULL;

    /* commit frees the pkt itself on error */
    if (ngx_http_xngin_conn_pkt_commit(rctx->conn, pkt,
                                       XNAP_FRAME_BODY | XNAP_FRAME_TAP,
                                       flags, rctx->stream_id,
                                       rctx->frame_id, rctx->tap_fill)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    rctx->frame_id++;

    return NGX_OK;
}


/*
 * Copy the tapped prefix into BODY frames, packed up to the frame cap
 * across bufs and calls.  A frame goes out when full and more bytes
 * follow, or on the terminal bytes (`last`: LAST; LAST|TRUNCATED at the
 * cap).  The copy also ends LAST|TRUNCATED where a frame would take the
 * send queue past the tap share of it (conn_tap_room).  `tin` sizes
 * the pkt (conn_pkt_stage): without a declared length it is the
 * freelist class for the bytes at hand and moves to a larger class when
 * a call's bytes do not fit, so an open tap waiting for the next body
 * bytes holds under twice what it has (plus the pkt headroom; 512 bytes
 * at least).  With a declared length and no flush buf (a buffered body)
 * a frame's pkt is the class for the declared rest of the frame, taken
 * at once: at most one frame.  Both tap sources (the body filter and
 * the upstream input) copy through here; the tap may end inside (state
 * no longer SENT), the caller checks
 */
static void
ngx_http_xngin_tap_copy(ngx_http_xngin_ctx_t *rctx, u_char *pos, size_t n,
    ngx_uint_t last, ngx_http_xngin_tap_in_t *tin)
{
    ngx_http_xngin_conn_t  *conn = rctx->conn;
    size_t                  chunk_max, room, want, est, need, k;
    ngx_uint_t              end, stage;
    ngx_http_xngin_trunc_e  reason;
    u_char                 *p;

    chunk_max = ngx_http_xngin_chunk_max(conn);

    room = (rctx->tap_max > rctx->tap_len)
           ? rctx->tap_max - rctx->tap_len : 0;

    if (n > room) {
        /* cap reached inside these bytes: send what fits, then stop */
        end = 1;
        reason = NGX_HTTP_XNGIN_TRUNC_CAP;
        want = room;
    } else {
        end = last;
        reason = NGX_HTTP_XNGIN_TRUNC_NONE;
        want = n;
    }

    while (want) {
        /* a full frame ships only once more bytes need room, so
           the terminal flags can still ride on it */
        if (rctx->tap_pkt && rctx->tap_fill == rctx->tap_pcap) {
            if (!ngx_http_xngin_conn_tap_room(conn, rctx->tap_pkt)) {
                end = 1;
                reason = NGX_HTTP_XNGIN_TRUNC_QUEUE;
                break;
            }

            if (ngx_http_xngin_tap_commit(rctx, 0) != NGX_OK) {
                goto failed;
            }
        }

        if (rctx->tap_pkt == NULL) {
            /* the send queue is at the tap share: stop the copy */
            if (!ngx_http_xngin_conn_tap_room(conn, NULL)) {
                end = 1;
                reason = NGX_HTTP_XNGIN_TRUNC_QUEUE;
                break;
            }

            /* expected bytes still to come: this call's when the
               body ends here, else the declared remainder (at
               least this call's), else unknown — a full frame */
            if (tin->ends) {
                est = tin->left;
            } else if (tin->declared >= 0) {
                est = (tin->declared > (off_t) rctx->tap_len)
                      ? (size_t) (tin->declared - rctx->tap_len) : 0;
                est = ngx_max(est, tin->left);
            } else {
                est = chunk_max;
            }

            rctx->tap_pcap = ngx_min(chunk_max, ngx_min(room, est));
            rctx->tap_fill = 0;

            /* the bytes at hand, or for a buffered body the declared
               rest of the frame (a flush buf sends the frame with what
               it has): a tap idle between body chunks keeps about
               those */
            need = ngx_min(tin->declared >= 0 && !tin->flush
                           ? rctx->tap_pcap : tin->left, rctx->tap_pcap);
            stage = 1;

        } else {
            /* this call's bytes do not fit, the frame not full yet:
               move to the class for them all */
            k = rctx->tap_pkt->cap - XNAP_PKT_HEADROOM;
            stage = (k < rctx->tap_pcap && rctx->tap_fill + tin->left > k);
            need = ngx_min(rctx->tap_fill + tin->left, rctx->tap_pcap);
        }

        if (stage) {
            /* a new pkt moves nothing (tap_fill 0) */
            if (ngx_http_xngin_conn_pkt_stage(conn, &rctx->tap_pkt,
                                              rctx->tap_fill, need,
                                              rctx->tap_pcap)
                != NGX_OK)
            {
                goto failed;
            }

            ngx_log_debug3(NGX_LOG_DEBUG_HTTP, rctx->r->connection->log, 0,
                           "xngin: tap pkt %uz for %uz bytes, %uz moved",
                           rctx->tap_pkt->cap, need, rctx->tap_fill);
        }

        p = rctx->tap_pkt->data + XNAP_PKT_HEADROOM + rctx->tap_fill;
        k = ngx_min(want, ngx_min(rctx->tap_pcap,
                                  rctx->tap_pkt->cap - XNAP_PKT_HEADROOM)
                          - rctx->tap_fill);

        ngx_memcpy(p, pos, k);
        pos += k;

        rctx->tap_fill += k;
        rctx->tap_len += k;
        want -= k;
        room -= k;
        tin->left -= k;
    }

    if (end) {
        ngx_http_xngin_tap_last(rctx, reason);
    }

    return;

failed:

    /* alloc or queue failure, or the conn died under us
       (conn_failed may already have run) */
    ngx_http_xngin_tap_abort(rctx);
}


/*
 * The body-filter source: copy the memory bufs through tap_copy.  A
 * file-backed buf (sendfile) would need a disk read nginx doesn't do
 * here, so the copy ends there LAST|TRUNCATED.  A flush buf sends a
 * partial frame.  An unfinished frame is dropped on abort.
 * With the upstream-input source (tap_src_pipe) the pipe filter copies
 * and ends the tap where the upstream body ends; this only watches for
 * the end of a body the pipe filter cannot see end (one delimited by
 * the upstream's close): the body's last buf ends the tap once the
 * upstream read its body to the end.  A last buf before that (the end
 * of a Range window nginx cut) leaves it open; request cleanup ends it
 * then (resp_abort).
 */
static void
ngx_http_xngin_tap_body(ngx_http_request_t *r, ngx_http_xngin_ctx_t *rctx,
    ngx_chain_t *in)
{
    ngx_http_xngin_conn_t      *conn = rctx->conn;
    ngx_http_xngin_tap_in_t     tin;
    ngx_http_xngin_trunc_e      end;
    ngx_chain_t                *cl;
    ngx_buf_t                  *b;
    ngx_uint_t                  last;

    /* conn != NULL: the body filter skips a tap that ended or that a
       worker exit detached from its conn */

    if (rctx->tap_src_pipe) {
        for (cl = in; cl; cl = cl->next) {
            b = cl->buf;
            if (b && (b->last_buf || b->last_in_chain)) {
                if (ngx_http_xngin_tap_hook_done(rctx, &end)) {
                    ngx_http_xngin_tap_last(rctx, end);
                }
                break;
            }
        }

        return;
    }

    if (rctx->tap_full_body) {
        /* the NOTIFY promised the upstream body from byte 0, but the
           upstream input was never hooked (no memory for the hook, or
           nginx ended the upstream before its input filter init): the
           body filter sees only the client's window, which never goes
           out under the marker.  Counted as file: the source side has
           no bytes for the tap, as at a file-backed buf */
        ngx_http_xngin_tap_last(rctx, NGX_HTTP_XNGIN_TRUNC_FILE);
        return;
    }

    /* bytes this call carries, and whether the body ends in it */
    tin.left = 0;
    tin.ends = 0;
    tin.declared = r->headers_out.content_length_n;
    tin.flush = 0;
    for (cl = in; cl; cl = cl->next) {
        b = cl->buf;
        if (b == NULL) {
            continue;
        }
        if (ngx_buf_in_memory(b)) {
            tin.left += b->last - b->pos;
        } else if (b->in_file && b->file_last > b->file_pos) {
            tin.ends = 1;     /* the copy ends here */
            break;
        }
        tin.ends |= b->last_buf || b->last_in_chain;
        tin.flush |= b->flush;
    }

    for (cl = in; cl && rctx->state == XNAP_ST_SENT; cl = cl->next) {
        b = cl->buf;
        if (b == NULL) {
            continue;
        }

        last = b->last_buf || b->last_in_chain;

        if (ngx_buf_in_memory(b)) {
            ngx_http_xngin_tap_copy(rctx, b->pos, b->last - b->pos, last,
                                    &tin);

        } else if (b->in_file && b->file_last > b->file_pos) {
            ngx_http_xngin_tap_last(rctx, NGX_HTTP_XNGIN_TRUNC_FILE);
            break;

        } else {
            ngx_http_xngin_tap_copy(rctx, NULL, 0, last, &tin);
        }
    }

    if (rctx->state != XNAP_ST_SENT) {
        /* tap_last or tap_finish already posted (and released conn) */
        return;
    }

    if (tin.flush && rctx->tap_pkt && rctx->tap_fill) {
        if (!ngx_http_xngin_conn_tap_room(conn, rctx->tap_pkt)) {
            ngx_http_xngin_tap_last(rctx, NGX_HTTP_XNGIN_TRUNC_QUEUE);
            return;
        }

        if (ngx_http_xngin_tap_commit(rctx, 0) != NGX_OK) {
            ngx_http_xngin_tap_abort(rctx);
            return;
        }
    }

    ngx_http_xngin_conn_post(conn);
}


/* ---------- async tap at the upstream input ---------- */

/*
 * A buffered upstream body reaches the body filters as file bufs once
 * nginx writes it to a file first (a cacheable MISS, a body spilled to
 * the temp path for a slow client), and the module never reads files.
 * The tap then copies the body where it arrives: in the event pipe's
 * input filter, at upstream pace, before nginx writes it anywhere.  The
 * pipe filter is final only after u->input_filter_init ran (the proxy
 * module installs its chunked filter there), so tap_open wraps that
 * init, and the init wrapper wraps the pipe filter.  Both call the
 * original and return its result unchanged; the client path is not
 * touched.
 */

static void
ngx_http_xngin_tap_hook_noop(void *data)
{
    /* the handler address marks the hook */
}


/* the hook installed on upstream `u` (or on its pipe `p`).  Hooks are
   installed on main requests only; a subrequest shares the pool but
   never runs a wrapper.  The init wrapper looks up by r->upstream, the
   pipe wrapper by its pipe: r->upstream may by then be another
   upstream of the request (an error_page), the pipe is the one that
   calls */
static ngx_http_xngin_tap_hook_t *
ngx_http_xngin_tap_hook_find(ngx_http_request_t *r, ngx_http_upstream_t *u,
    ngx_event_pipe_t *p)
{
    ngx_pool_cleanup_t         *cln;
    ngx_http_xngin_tap_hook_t  *h;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_xngin_tap_hook_noop) {
            h = cln->data;
            if ((u && h->u == u) || (p && h->pipe == p)) {
                return h;
            }
        }
    }

    return NULL;
}


/*
 * Can the taps of this response copy at the upstream input?  The main
 * request's response with a body from a live, buffered upstream
 * connection (not a cache file, not a body inherited through an
 * internal redirect, not a page a filter put in place of the upstream
 * response) whose pipe filter takes the request as its context, as the
 * proxy, fastcgi, uwsgi and scgi modules set it, that is still the
 * upstream's entity (tap_entity_same), and that has no hook yet: a
 * later header pass on the same upstream (the error page of a
 * filter-finalized response) taps through the body filter
 */
static ngx_uint_t
ngx_http_xngin_tap_input_ok(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_upstream_t  *u = r->upstream;

    return r == r->main
           && r->headers_out.content_length_n != 0
           && lcf->res_body_max > 0
           && r->method != NGX_HTTP_HEAD
           && !r->filter_finalize
           && ngx_http_xngin_resp_upstream_live(r)
           && !ngx_http_xngin_resp_from_cache(r)
           && u->buffering
           && u->pipe != NULL
           && u->pipe->input_ctx == r
           && u->input_filter_init != NULL
           && ngx_http_xngin_tap_entity_same(r, u)
           && ngx_http_xngin_tap_hook_find(r, u, NULL) == NULL;
}


/*
 * tap_input_ok: the response this header filter sees still declares
 * the upstream's entity, its Content-Length and Content-Encoding as
 * the upstream sent them, so the bytes the pipe reads are the bytes
 * that reach xngin's body filter.  nginx's own body-changing filters
 * all run below xngin's; a filter module that runs above it (one
 * loaded or added after xngin) and recodes or resizes the body
 * changes one of them, and so does proxy_hide_header Content-Encoding:
 * the body filter stays the source.  A filter above xngin that changes
 * the bytes and neither header is not seen here (the module order
 * rule in the docs)
 */
static ngx_uint_t
ngx_http_xngin_tap_entity_same(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h, *up, *out;

    if (r->headers_out.content_length_n != u->headers_in.content_length_n) {
        return 0;
    }

    /* the upstream's last Content-Encoding line, the one nginx copies
       to headers_out.content_encoding */
    up = NULL;
    part = &u->headers_in.headers.part;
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

        if (h[i].hash != 0
            && h[i].key.len == sizeof("Content-Encoding") - 1
            && ngx_strncasecmp(h[i].key.data, (u_char *) "Content-Encoding",
                               sizeof("Content-Encoding") - 1)
               == 0)
        {
            up = &h[i];
        }
    }

    out = r->headers_out.content_encoding;

    if (out != NULL && out->hash == 0) {
        out = NULL;
    }

    if (up == NULL || out == NULL) {
        return up == out;
    }

    return up->value.len == out->value.len
           && ngx_strncmp(up->value.data, out->value.data, up->value.len)
              == 0;
}


/*
 * tap_open, once the NOTIFY is queued: the first tap of the response
 * wraps u->input_filter_init, the others join its hook.  All of them
 * open inside the header filter, before that init: none misses a byte,
 * and the init makes the pipe the source of all at once.  Without
 * memory for the hook the body filter is the source of every tap of the
 * response, also of one opened later: no two of them see different
 * bytes.  A hook whose wrapper is not in place takes nobody: the body
 * may have started, and the tap would begin in the middle of it
 */
static void
ngx_http_xngin_tap_hook_add(ngx_http_request_t *r, ngx_http_xngin_ctx_t *rctx)
{
    ngx_pool_cleanup_t         *cln;
    ngx_http_xngin_tap_hook_t  *h;
    ngx_http_upstream_t        *u = r->upstream;

    if (rctx->parent->tap_no_hook) {
        return;
    }

    h = ngx_http_xngin_tap_hook_find(r, u, NULL);

    if (h == NULL) {
        cln = XNGIN_FAULT_HIT(TAP_HOOK, 0)
              ? NULL : ngx_pool_cleanup_add(r->pool,
                                            sizeof(ngx_http_xngin_tap_hook_t));
        if (cln == NULL) {
            rctx->parent->tap_no_hook = 1;
            return;
        }

        cln->handler = ngx_http_xngin_tap_hook_noop;
        h = cln->data;
        h->u = u;
        h->pipe = u->pipe;
        h->input_filter_init = u->input_filter_init;
        h->input_filter = NULL;
        h->next = NULL;
        ngx_queue_init(&h->taps);

        u->input_filter_init = ngx_http_xngin_tap_input_init;

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "xngin: tap hook installed");

    } else if (u->input_filter_init != ngx_http_xngin_tap_input_init) {
        return;
    }

    rctx->tap_hook = h;
    ngx_queue_insert_tail(&h->taps, &rctx->tap_q);
}


/*
 * The tap ended (every end path: tap_finish, resp_abort): the hook
 * stops feeding it.  With the last one the original init and pipe
 * filter go back in place, so taps that ended cost the upstream reads
 * nothing
 */
static void
ngx_http_xngin_tap_unhook(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_tap_hook_t  *h = rctx->tap_hook;

    if (h == NULL) {
        return;
    }

    rctx->tap_hook = NULL;

    /* a guard: a walk that was to go on with this tap goes on after
       it.  Today only the tap whose turn it is leaves (tap_input_filter) */
    if (h->next == &rctx->tap_q) {
        h->next = ngx_queue_next(&rctx->tap_q);
    }

    ngx_queue_remove(&rctx->tap_q);

    if (!ngx_queue_empty(&h->taps)) {
        return;
    }

    if (h->u->input_filter_init == ngx_http_xngin_tap_input_init) {
        h->u->input_filter_init = h->input_filter_init;
    }

    if (h->input_filter
        && h->pipe->input_filter == ngx_http_xngin_tap_input_filter)
    {
        h->pipe->input_filter = h->input_filter;
    }
}


/*
 * A tap at the upstream input (tap_src_pipe) whose upstream read its
 * body to the end: 1, and how the tap ends in *end (tap_pipe_end).  A
 * read error after the body's end (the upstream reset the connection
 * once it sent the body) leaves upstream_error set beside
 * upstream_done, and nginx, which tests upstream_done first, still
 * finalizes the fetch as done: an end here too when the tap has the
 * whole declared body.  fastcgi_keep_conn's "prematurely closed
 * FastCGI stdout" sets both on a body short of its Content-Length:
 * no end here, the tap ends ABORT (LAST|TRUNCATED at its deadline)
 */
static ngx_uint_t
ngx_http_xngin_tap_hook_done(ngx_http_xngin_ctx_t *rctx,
    ngx_http_xngin_trunc_e *end)
{
    ngx_http_upstream_t  *u;

    if (!rctx->tap_src_pipe || rctx->tap_hook == NULL) {
        return 0;
    }

    u = rctx->tap_hook->u;
    *end = ngx_http_xngin_tap_pipe_end(rctx);

    if (ngx_http_xngin_pipe_done(u)) {
        return 1;
    }

    return u->buffering && u->pipe != NULL && u->pipe->upstream_error
           && u->pipe->upstream_done && *end == NGX_HTTP_XNGIN_TRUNC_NONE;
}


/*
 * How a tap at the upstream input ends once its upstream read the body
 * to the end (tap_hook set): LAST when it copied the whole body, else
 * LAST|TRUNCATED, counted as file (the source had no bytes for the
 * tap): it has fewer bytes than the upstream declared, and nginx ended
 * the fetch with no upstream error (proxy_method HEAD for a client's
 * GET, a pipe filter that appends its payload other than through
 * p->last_in).  After an upstream error the callers end the tap here
 * only on NONE: a body short of its Content-Length ends ABORT instead
 * (LAST|TRUNCATED at the tap deadline).  A body
 * over the cap never gets here: the copy ended it at the cap.  Never a
 * plain LAST over a body the agent does not have
 */
static ngx_http_xngin_trunc_e
ngx_http_xngin_tap_pipe_end(ngx_http_xngin_ctx_t *rctx)
{
    off_t  declared;

    declared = rctx->tap_hook->u->headers_in.content_length_n;

    if (declared >= 0 && (off_t) rctx->tap_len < declared) {
        return NGX_HTTP_XNGIN_TRUNC_FILE;
    }

    return NGX_HTTP_XNGIN_TRUNC_NONE;
}


/*
 * u->input_filter_init of a hooked upstream, called as the buffered
 * body starts (data: p->input_ctx, the request).  Puts the original
 * back and calls it; once it set the final pipe filter, wraps that and
 * makes the pipe the source of the taps.  An init that never runs (the
 * body comes from elsewhere: a stale or revalidated cache answer) leaves
 * the body filter the source
 */
static ngx_int_t
ngx_http_xngin_tap_input_init(void *data)
{
    ngx_http_request_t         *r = data;
    ngx_http_xngin_tap_hook_t  *h;
    ngx_http_xngin_ctx_t       *tap;
    ngx_http_upstream_t        *u;
    ngx_event_pipe_t           *p;
    ngx_queue_t                *q;
    ngx_int_t                   rc;

    /* nginx calls it as r->upstream->input_filter_init */
    h = ngx_http_xngin_tap_hook_find(r, r->upstream, NULL);
    if (h == NULL) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                      "xngin: tap hook lost");
        return NGX_ERROR;
    }

    u = h->u;
    u->input_filter_init = h->input_filter_init;

    rc = h->input_filter_init(data);
    if (rc != NGX_OK) {
        return rc;
    }

    p = h->pipe;

    /* the last tap to end unhooked this wrapper; tap_input_ok checked
       the rest (a buffered pipe in the request's context).  Should
       nginx ever run this init on an unbuffered body, the body filter
       stays the source: the pipe would see no body */
    if (ngx_queue_empty(&h->taps) || !u->buffering || p->input_ctx != r) {
        return rc;
    }

    h->input_filter = p->input_filter;
    p->input_filter = ngx_http_xngin_tap_input_filter;

    for (q = ngx_queue_head(&h->taps);
         q != ngx_queue_sentinel(&h->taps);
         q = ngx_queue_next(q))
    {
        tap = ngx_queue_data(q, ngx_http_xngin_ctx_t, tap_q);
        tap->tap_src_pipe = 1;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "xngin: tap at the upstream input");

    return rc;
}


/*
 * p->input_filter of a hooked pipe.  The original runs once, whatever
 * the number of taps.  It appends the payload it decoded from `buf` to
 * p->in through p->last_in, as every in-tree pipe filter does; the links
 * past the old tail are new, and every tap copies their memory bytes
 * (tap_input_copy).  Returns the original's result unchanged; a failed
 * original ends the taps ABORT.
 *
 * A tap may end in its turn of the walk (the cap, the body's end, a full
 * send queue) and leaves h->taps then, so the next one is read first.
 * No other tap leaves during that turn: frames and ABORTs are only
 * queued here, a conn is closed from a posted event, and each tap of a
 * response is on a conn of its own group.  That the next one is kept in
 * the hook, where tap_unhook moves it on, is a guard: should a turn ever
 * end another tap too, the walk is not left at a removed element, whose
 * links a debug build clears.  No tap joins during a walk (tap_hook_add)
 */
static ngx_int_t
ngx_http_xngin_tap_input_filter(ngx_event_pipe_t *p, ngx_buf_t *buf)
{
    ngx_http_request_t         *r = p->input_ctx;
    ngx_http_xngin_tap_hook_t  *h;
    ngx_http_xngin_ctx_t       *tap;
    ngx_http_xngin_tap_in_t     tin;
    ngx_chain_t               **tail, *in, *cl;
    ngx_queue_t                *q;
    ngx_int_t                   rc;

    h = ngx_http_xngin_tap_hook_find(r, NULL, p);
    if (h == NULL) {
        ngx_log_error(NGX_LOG_ALERT, p->log, 0, "xngin: tap hook lost");
        return NGX_ERROR;
    }

    /* the last tap to end puts the original filter back (tap_unhook);
       with another wrapper on top of this one it still comes here */
    if (ngx_queue_empty(&h->taps)) {
        return h->input_filter(p, buf);
    }

    tail = p->in ? p->last_in : &p->in;

    rc = h->input_filter(p, buf);

    in = NULL;
    tin.left = 0;
    tin.ends = 0;
    tin.flush = 0;
    tin.declared = h->u->headers_in.content_length_n;

    if (rc == NGX_OK) {
        in = *tail;

        for (cl = in; cl; cl = cl->next) {
            if (ngx_buf_in_memory(cl->buf)) {
                tin.left += cl->buf->last - cl->buf->pos;
            }
        }
    }

    for (q = ngx_queue_head(&h->taps);
         q != ngx_queue_sentinel(&h->taps);
         q = h->next)
    {
        h->next = ngx_queue_next(q);
        tap = ngx_queue_data(q, ngx_http_xngin_ctx_t, tap_q);

        if (tap->conn == NULL) {
            /* a worker exit detached it */
            continue;
        }

        if (rc != NGX_OK) {
            /* the original rejected the upstream's bytes (a malformed
               FastCGI record, no memory): the pipe aborts the fetch,
               which nginx finalizes as an error without setting
               upstream_error, and the payload of `buf` never reaches
               the tap.  End it ABORT now: after the upstream's close
               (upstream_eof, p->length -1) every later end check would
               take the fetch as complete.  tap_abort only queues the
               frame, as tap_last does in tap_input_copy */
            ngx_http_xngin_tap_abort(tap);
            continue;
        }

        ngx_http_xngin_tap_input_copy(p, tap, in, tin);
    }

    h->next = NULL;

    return rc;
}


/*
 * One tap's share of a pipe filter call: copies the memory bytes of the
 * new links `in`.  `tin` is the call's totals, by value: tap_copy counts
 * `left` down as it copies, and the next tap needs all of it.  A new
 * link not in memory would leave a hole: the tap ends there
 * LAST|TRUNCATED.
 * The tap ends LAST here once the upstream body ended: the filter set
 * upstream_done (fastcgi's END_REQUEST, data past the declared end),
 * left p->length at 0 (Content-Length reached, the last chunk), which
 * the pipe turns into upstream_done once the read loop is over, or the
 * upstream closed the connection without an error on a body the filter
 * gives no length (p->length -1: no Content-Length nor chunking), which
 * nginx finalizes as complete; the pipe calls the filter once more
 * after that close, with the bytes still buffered.  The
 * fastcgi filter keeps p->length at the bytes it still wants (1 at
 * least) until END_REQUEST.  One corner: the pipe never turns a length
 * 0 into upstream_done after the call that passes the bytes still
 * buffered at a read error or the upstream's close, and nginx fails
 * the fetch while the tap has ended LAST with the whole body.  Only a
 * filter that keeps p->length at -1 and sets 0 at a parsed end gets
 * there (Angie's HTTP/3 proxy without a declared length: a trailers
 * frame); with p->length above 0 the pipe passes those bytes in an
 * earlier call once there are that many.  Ending here, not at the
 * body's last buf, keeps the agent off the client's pace: without
 * sendfile (TLS without kTLS, sendfile off) the copy filter holds the
 * last buf until the client has drained the body.  A tap the pipe
 * never calls this wrapper for at the body's end (kqueue reports the
 * close without a read, and no buffer is left to pass) ends at the
 * last buf, the tap deadline or request cleanup
 */
static void
ngx_http_xngin_tap_input_copy(ngx_event_pipe_t *p, ngx_http_xngin_ctx_t *tap,
    ngx_chain_t *in, ngx_http_xngin_tap_in_t tin)
{
    ngx_http_xngin_trunc_e   end;
    ngx_chain_t             *cl;
    ngx_buf_t               *b;

    for (cl = in; cl && tap->state == XNAP_ST_SENT; cl = cl->next) {
        b = cl->buf;

        if (ngx_buf_in_memory(b)) {
            if (b->last > b->pos) {
                ngx_http_xngin_tap_copy(tap, b->pos, b->last - b->pos, 0,
                                        &tin);
            }

        } else if (ngx_buf_size(b)) {
            ngx_http_xngin_tap_last(tap, NGX_HTTP_XNGIN_TRUNC_FILE);
        }
    }

    if (tap->state != XNAP_ST_SENT) {
        /* tap_last or tap_finish posted the conn */
        return;
    }

    /* a read error after the body's end (tap_hook_done): only when the
       tap has the whole declared body.  Without a declared length,
       error and an end come together only from a parsed end (the last
       chunk, the HTTP/2 or HTTP/3 stream end), but for the corner
       above.  The upstream's close without an error ends a body the
       pipe filter gives no length (p->length -1), as nginx's
       finalize(0) takes it; tap_pipe_end still holds it to a declared
       length (fastcgi without keep_conn keeps -1 under one) */
    if (p->upstream_done || p->length == 0
        || (p->upstream_eof && p->length == -1 && !p->upstream_error))
    {
        end = ngx_http_xngin_tap_pipe_end(tap);

        if (!p->upstream_error || end == NGX_HTTP_XNGIN_TRUNC_NONE) {
            ngx_http_xngin_tap_last(tap, end);
            return;
        }
    }

    ngx_http_xngin_conn_post(tap->conn);
}


/* ---------- http-response round-trip ---------- */

/*
 * a BODY frame could not be queued on the live conn (no memory): the
 * agent would inspect a body with a hole in it.  End the stream now and
 * leave the fail policy to the body's end, as for a conn lost
 * mid-download (a retry that replays a held body runs it at once);
 * keep the body out of the cache.  The ABORT is queued and flushed on
 * the posted event, not sent: this runs inside the response filters,
 * and a failing write would close the conn and finalize its other
 * streams from here
 */
static void
ngx_http_xngin_resp_stream_lost(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_conn_t  *conn = rctx->conn;

    ngx_http_xngin_resp_nostore(rctx->r);

    if (conn != NULL) {
        ngx_http_xngin_stream_del(conn, rctx->stream_id);
        rctx->conn = NULL;
        ngx_http_xngin_stream_abort(conn, XNAP_FRAME_ABORT, rctx->stream_id,
                                    &rctx->frame_id, 0);
    }

    rctx->body_stream = 0;
    rctx->stream_failed = 1;
}


/* queue one response-body chunk as BODY frames on the open resp stream;
   on failure the stream is ended (resp_stream_lost) */
static void
ngx_http_xngin_resp_stream_send(ngx_http_xngin_ctx_t *rctx,
    u_char *pos, size_t len, unsigned last)
{
    ngx_http_xngin_conn_t *conn = rctx->conn;
    size_t                 chunk_max, n;
    uint32_t               flags;

    chunk_max = ngx_http_xngin_chunk_max(conn);

    /* a frame id is used only by a queued frame: the ABORT that
       follows a failure takes the next one in sequence */

    if (len == 0) {
        if (!last) {
            return;
        }

        if (ngx_http_xngin_conn_queue(conn, XNAP_FRAME_BODY,
                                      XNAP_FL_BODY_LAST, rctx->stream_id,
                                      rctx->frame_id, NULL, 0)
            != NGX_OK)
        {
            ngx_http_xngin_resp_stream_lost(rctx);
            return;
        }

        rctx->frame_id++;
        return;
    }

    while (len) {
        n = (len > chunk_max) ? chunk_max : len;
        flags = (last && n == len) ? XNAP_FL_BODY_LAST : 0;

        /* pos points into the resp_held pool copy: stable until request
           cleanup, safe to borrow */
        if (ngx_http_xngin_conn_queue_ref(conn, XNAP_FRAME_BODY, flags,
                                          rctx->stream_id, rctx->frame_id,
                                          pos, n, rctx->parent)
            != NGX_OK)
        {
            ngx_http_xngin_resp_stream_lost(rctx);
            return;
        }

        rctx->frame_id++;
        pos += n;
        len -= n;
    }
}


/*
 * the body comes from a proxy_cache file (HIT, STALE, UPDATING,
 * REVALIDATED), not from an upstream connection.  A HIT is served
 * before the upstream module registers u->cleanup, and a revalidated or
 * stale-on-error answer may still be read from the file after the
 * upstream was finalized, so u->cleanup says nothing about the body.
 * r->cached alone may be left over from a cached response that was
 * redirected internally to an uncached location; that location's fresh
 * upstream has no such cache status.
 */
static ngx_uint_t
ngx_http_xngin_resp_from_cache(ngx_http_request_t *r)
{
#if (NGX_HTTP_CACHE)
    if (r->upstream == NULL || !r->cached) {
        return 0;
    }

    switch (r->upstream->cache_status) {
    case NGX_HTTP_CACHE_HIT:
    case NGX_HTTP_CACHE_STALE:
    case NGX_HTTP_CACHE_UPDATING:
    case NGX_HTTP_CACHE_REVALIDATED:
        return 1;
    }
#endif

    return 0;
}


/*
 * what a location entered by an internal redirect inherits from the
 * locations before it: r->upstream.  r->ctx is cleared on each
 * redirect, so this lives in a pool cleanup, one per request, rewritten
 * on each entry.  A request never redirected has none
 */
typedef struct {
    ngx_http_request_t   *r;
    ngx_http_upstream_t  *upstream;
} ngx_http_xngin_resp_entry_t;


static void
ngx_http_xngin_resp_entry_noop(void *data)
{
    /* the handler address marks the entry */
}


static ngx_http_xngin_resp_entry_t *
ngx_http_xngin_resp_entry_find(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t           *cln;
    ngx_http_xngin_resp_entry_t  *e;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_xngin_resp_entry_noop) {
            e = cln->data;
            if (e->r == r) {
                return e;
            }
        }
    }

    return NULL;
}


/*
 * rewrite phase, every location: remember what a redirected request
 * brings into it.  Runs ahead of the rewrite module, so a `return` in
 * the location sees it too.  An allocation failure only costs the
 * classification below (a local body may be taken for a live upstream
 * one).
 * Only the main request reads the entry (the response filters pass
 * subrequests through); a subrequest, always internal, shares the main
 * pool and would walk its whole cleanup list on every location entry
 */
ngx_int_t
ngx_http_xngin_resp_entry_handler(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t           *cln;
    ngx_http_xngin_resp_entry_t  *e;

    if (!r->internal || r != r->main) {
        return NGX_DECLINED;
    }

    e = ngx_http_xngin_resp_entry_find(r);

    if (e == NULL) {
        if (r->upstream == NULL) {
            return NGX_DECLINED;
        }

        cln = ngx_pool_cleanup_add(r->pool,
                                   sizeof(ngx_http_xngin_resp_entry_t));
        if (cln == NULL) {
            return NGX_DECLINED;
        }

        cln->handler = ngx_http_xngin_resp_entry_noop;
        e = cln->data;
        e->r = r;
    }

    e->upstream = r->upstream;

    return NGX_DECLINED;
}


/*
 * this location's upstream connection is live: u->cleanup is armed
 * until upstream finalize.  The error_page of a filter-finalized
 * response (the not-modified filter's 412 of a proxied response) is
 * entered before the upstream that answered is finalized: that
 * location inherits the armed upstream but sends a body of its own
 */
static ngx_uint_t
ngx_http_xngin_resp_upstream_live(ngx_http_request_t *r)
{
    ngx_http_xngin_resp_entry_t  *e;

    if (r->upstream == NULL || r->upstream->cleanup == NULL) {
        return 0;
    }

    e = ngx_http_xngin_resp_entry_find(r);

    return e == NULL || e->upstream != r->upstream;
}


/*
 * the upstream read its body to the end, as ngx_http_upstream_process_
 * request decides before its finalize(0): upstream_done, or EOF on a
 * close-delimited body.  With aio threads copy_filter may still be
 * reading what the event pipe wrote to a temp file, and passes those
 * bufs on after that finalize
 */
static ngx_uint_t
ngx_http_xngin_resp_upstream_done(ngx_http_request_t *r)
{
    return r->upstream != NULL && ngx_http_xngin_pipe_done(r->upstream);
}


static ngx_uint_t
ngx_http_xngin_pipe_done(ngx_http_upstream_t *u)
{
    ngx_event_pipe_t  *p;

    if (!u->buffering) {
        return 0;
    }

    p = u->pipe;

    if (p == NULL || p->upstream_error) {
        return 0;
    }

    return p->upstream_done || (p->upstream_eof && p->length == -1);
}


/*
 * hold: the module answers in place of the upstream body (fail policy,
 * deny, replacement) or passes it through uninspected (over the cap):
 * keep it out of proxy_cache.  Only before the cache commit.  In the
 * header filter this runs before the cacheable block of
 * ngx_http_upstream_send_response, which then frees the cache node
 * itself.  Mid-body the commit in ngx_http_upstream_process_request is
 * gated on u->cacheable, and upstream finalize frees the node and
 * deletes the cache temp file.  The commit happens before the body's
 * terminal buf reaches the filters, so p->upstream_done says nothing;
 * r->cache->updated is set by the commit and by the free.  A body read
 * from the cache file is already stored.
 */
static void
ngx_http_xngin_resp_nostore(ngx_http_request_t *r)
{
#if (NGX_HTTP_CACHE)
    ngx_http_upstream_t  *u = r->upstream;

    if (u == NULL || !u->cacheable || r->cache == NULL
        || r->cache->updated || ngx_http_xngin_resp_from_cache(r))
    {
        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "xngin: held response not stored");

    u->cacheable = 0;

    /* a proxy_cache_bypass fill (ngx_http_file_cache_create) leaves
       c->temp_file unset, and ngx_http_file_cache_free deletes the
       persistent temp file only when it is set */
    r->cache->temp_file = 1;
#endif
}


static ngx_int_t
ngx_http_xngin_resp_collect(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_chain_t *in)
{
    ngx_http_xngin_ctx_t      *rctx;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_chain_t               *cl, *nl, *out;
    ngx_buf_t                 *nb;
    u_char                    *data;
    size_t                     n;
    int64_t                    t0;
    ngx_int_t                  rc;
    unsigned                   last = 0, send_last = 0, dead, page_due;

    if (ctx->resp_pass) {
        return ngx_http_xngin_next_body(r, in);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    rctx = ctx->resp_ctx;

    page_due = (rctx != NULL && rctx->repl_deny && rctx->repl_wait);
    dead = 0;

    if (ctx->resp_upstream_live && r->upstream->cleanup == NULL
        && !ctx->resp_body_done && !ngx_http_xngin_resp_from_cache(r)
        && !ngx_http_xngin_resp_upstream_done(r))
    {
        /*
         * upstream already finalized (u->cleanup NULLed at the top of
           ngx_http_upstream_finalize_request — peer.conn clears even
           earlier) yet the body isn't marked done.  A terminal marker
           can legitimately arrive here: event_pipe pushes LAST through
           ngx_http_send_special AFTER finalize — those bufs must run
           the normal path so resp_body_done gets set.  So do body bufs
           of an upstream that ended cleanly (aio threads: copy_filter
           still reading the temp file).  Anything else (a FLUSH
           marker, or the write handler re-filtering NULL) means
           upstream died mid-hold — nothing ever reached the client
           (held headers included), so emit the fail-policy answer
           ourselves: the partial held response under fail open, the
           503 under fail close or once a response verdict (an early
           body-stream) voided the original.
         */
        for (cl = in; cl; cl = cl->next) {
            if (cl->buf && cl->buf->last_buf) {
                break;
            }
        }

        dead = (cl == NULL);

        if (dead && !page_due) {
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
               postponed bytes) actually reaches the socket; after a
               failed release nothing went out to push.  After a
               fail-close answer (res_body_set) the 503 already carried
               last_buf: body bytes in "in" must not follow it — consume
               them and flush with an empty call instead.  "in" itself
               still tells the unhold below who called */
            if (rc != NGX_ERROR) {
                out = in;
                if (ctx->res_body_set) {
                    ngx_http_xngin_chain_consume(in);
                    out = NULL;
                }
                (void) ngx_http_xngin_next_body(r, out);
            }

            /* upstream is gone: under its marker, its finalize is still
               on the stack and closes the request — the hold ref is
               dropped; a write-handler flush (in == NULL) defers a
               close instead (a filter-context finalize frees the
               request under the caller's stack) */
            ngx_http_xngin_resp_unhold_filter(ctx, in);

            return (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE)
                   ? NGX_ERROR : rc;
        }
    }

    if (page_due) {
        /*
         * a deny page is due (SPEC §6): the original is void and none
         * of it reaches the client or the agent, so none of it is
         * copied — swallow it as it arrives.  The hold stays (its ref,
         * the stream and its timer): the page's LAST or its failure
         * answers from event context.  Never finalize here: the pool
         * would go under upstream's caller.  An upstream death fails
         * nothing (the decision does not rest on the original): the
         * hold's ref keeps the request for the page, and upstream's
         * finalize on this stack (or the write handler's flush)
         * consumes only its own ref.  Otherwise the end of the body
         * still counts, so resp_finish ends the request as for a body
         * seen to the end.  Never over the cap: nothing is held
         */
        if (dead) {
            ctx->resp_hold = 0;
            ctx->res_done = 1;

        } else {
            for (cl = in; cl; cl = cl->next) {
                if (cl->buf
                    && (cl->buf->last_buf || cl->buf->last_in_chain))
                {
                    ctx->resp_body_done = 1;
                }
            }
        }

        ngx_http_xngin_chain_consume(in);
        return NGX_OK;
    }

    for (cl = in; cl; cl = cl->next) {
        if (cl->buf == NULL) {
            continue;
        }

        /* copy_filter has read the body into memory (the hold sets
           filter_need_in_memory); with sendfile it leaves the file
           range on the buf as well, and those bytes are not read
           again.  A buf with only a file range (none expected) is
           read here */
        if (!ngx_buf_in_memory(cl->buf) && cl->buf->in_file
            && cl->buf->file != NULL)
        {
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
                    goto failed;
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
            goto failed;
        }

        if (!ngx_buf_in_memory(cl->buf) && cl->buf->in_file
            && cl->buf->file != NULL)
        {
            /* a short read (the file cut under us) would leave
               uninitialized bytes in the copy: fail like copy_filter */
            if (ngx_read_file(cl->buf->file, data, n, cl->buf->file_pos)
                != (ssize_t) n)
            {
                goto failed;
            }
        } else {
            ngx_memcpy(data, cl->buf->pos, n);
        }

        if (cl->buf->in_file) {
            cl->buf->file_pos = cl->buf->file_last;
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
           BODY frames carry the wire bytes — the same bytes the held
           copy releases to the client, so what the agent inspects is
           byte-identical to what the client decodes */
        if (rctx != NULL && rctx->body_stream && rctx->conn != NULL) {
            t0 = ngx_http_xngin_t0();
            ngx_http_xngin_resp_stream_send(rctx, data, n,
                nb->last_buf || nb->last_in_chain);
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
                goto failed;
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
            return ngx_http_xngin_resp_fail_filter(rctx, "oversize", in);
        }

        /* the rest passes through uninspected: not stored */
        ngx_http_xngin_resp_nostore(r);
        ctx->resp_pass = 1;
        return ngx_http_xngin_resp_release_filter(ctx, ctx->resp_held, in);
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

    if (send_last && rctx != NULL && rctx->body_stream
        && rctx->conn != NULL)
    {
        /* the final buf carried no data — the LAST flag still has to
           reach the agent */
        ngx_http_xngin_resp_stream_send(rctx, NULL, 0, 1);
    }

    if (rctx != NULL && rctx->body_stream && rctx->conn != NULL) {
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
        (void) ngx_http_xngin_resp_release_filter(ctx, ctx->resp_held, in);
        return NGX_OK;
    }

    if (rctx->stream_failed) {
        /* conn died / timed out mid-download; the body is fully
           buffered now, so the fail policy can run safely */
        return ngx_http_xngin_resp_fail_filter(rctx, "down", in);
    }

    if (rctx->state == XNAP_ST_DONE) {
        /* early verdict already handled release/deny */
        return NGX_OK;
    }

    if (rctx->conn != NULL && !rctx->timer->timer_set) {
        ngx_add_timer(rctx->timer, rctx->line->timeout);
    }

    return NGX_OK;

failed:

    /* the body cannot be held: nothing more of it is inspected, and the
       error ends the request.  Keep it out of the cache (a bypass fill
       would leave its temp file behind) */
    ngx_http_xngin_resp_nostore(r);

    return NGX_ERROR;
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

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (ngx_xnap_wbuf_varint(wb, msg.len) != NGX_OK
        || ngx_xnap_wbuf_bytes(wb, msg.data, msg.len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* status stays the first field: tap_open rewrites it in place at
       XNAP_RESP_STATUS_OFF (a tapped status, 200-999, is always a
       2-byte varint) */
    ngx_xnap_wbuf_kv_name(wb, "status");
    ngx_xnap_wbuf_u8(wb, XNAP_VT_UINT32);
    ngx_xnap_wbuf_varint(wb, r->headers_out.status);

    ngx_http_xngin_emit_version(r, wb);
    ngx_xnap_wbuf_kv_str(wb, "method",
                       r->method_name.data, r->method_name.len);
    ngx_xnap_wbuf_kv_str(wb, "uri", r->unparsed_uri.data,
                       r->unparsed_uri.len);

    if (ctx->request_id.len) {
        ngx_xnap_wbuf_kv_str(wb, "request-id", ctx->request_id.data,
                           ctx->request_id.len);
    }

    /* absent for a non-IP (unix-socket) client */
    ngx_xnap_wbuf_kv_ip(wb, "src-ip", r->connection->sockaddr);

    /* response headers as a filtered KVL; content-encoding bypasses
       the filters, as in the request NOTIFY "headers" under body
       inspection */
    if (ngx_http_xngin_emit_headers(r, wb, "headers",
                                    &r->headers_out.headers, lcf, 1, NULL)
        != NGX_OK)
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
        ngx_xnap_wbuf_kv_uint(wb, "content-length",
                              (uint64_t) r->headers_out.content_length_n);
    }

    /* request context the response-side message lacks by default:
       filtered request headers, JA4, and operator vars let a stateless
       agent correlate this response with the caller — optional bulk,
       first to go when the frame is over the negotiated cap */
    if (!slim
        && ngx_http_xngin_emit_headers(r, wb, "req-headers",
                                       &r->headers_in.headers, lcf, 0,
                                       NULL)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

#if (NGX_SSL)
    {
        ngx_http_xngin_hello_t *hello;

        /* as in the request NOTIFY: only under xngin_tls_inspect, not
           for a hello captured for h2_inspect or tls_deny alone */
        hello = ngx_http_xngin_tls_hello(r->connection);
        if (hello && !hello->tlsfp) {
            hello = NULL;
        }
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

    if (ngx_http_xngin_emit_vars(r, ctx, wb, lcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (body_len > 0) {
        ngx_xnap_wbuf_kv_uint(wb, "body-len", (uint64_t) body_len);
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

            /* held-chain bytes are pool memory; borrow, caller flushes.
               The id is used only once the frame is queued: the
               caller's ABORT takes the next one in sequence */
            if (ngx_http_xngin_conn_queue_ref(rctx->conn, XNAP_FRAME_BODY,
                                              flags, rctx->stream_id,
                                              rctx->frame_id, pos, n,
                                              rctx->parent)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            rctx->frame_id++;
            pos += n;
        }
    }

    ngx_http_xngin_conn_post(rctx->conn);

    return NGX_OK;
}


/* resp_notify fast-path bound: the request-side bound in its
   response form plus the headers_out "headers" KVL the response
   message adds, selected as resp_notify encodes it (filters, with the
   content-encoding exemption) */
static size_t
ngx_http_xngin_resp_notify_bound(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_loc_conf_t *lcf;
    size_t                     bound;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    bound = ngx_http_xngin_notify_bound(r, ctx, NULL, 1)
            + ngx_http_xngin_headers_bound(&r->headers_out.headers, lcf, 1);

    /* content-type / content-length fields */
    bound += r->headers_out.content_type.len + 24 + NGX_OFF_T_LEN + 24;

    return bound + 256;
}


/* keep a tap's encoded NOTIFY in tap_pkt (tap_fill: its length) for
   tap_open, which queues it; tap_pkt then holds BODY frames */
static void
ngx_http_xngin_tap_pend(ngx_http_xngin_ctx_t *rctx, ngx_xnap_pkt_t *pkt,
    size_t len)
{
    rctx->tap_pkt = pkt;
    rctx->tap_fill = len;
    rctx->tap_pending = 1;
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
    size_t                     bound, len;
    ngx_int_t                  rc, sent_notify = 0;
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

    conn = ngx_http_xngin_pick(rctx->line->group, caps, r,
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

    /* a retry after the first stream died resends resp_held verbatim —
       the held copy is already the wire form BODY frames carry */
    blen = rctx->body_stream ? r->headers_out.content_length_n
                             : (off_t) ctx->resp_held_len;

    /* a Range nginx answers itself: still 200 + full length here, but
       the body filter sees the window (a multipart one is not tapped,
       tap_open): claim no length.  A tap at the upstream input carries
       the upstream body from byte 0 (FULL_BODY, tap_open): its length
       stays */
    if (rctx->tap && !rctx->tap_input && r->headers_in.range
        && r->allow_ranges && r->headers_out.status == NGX_HTTP_OK)
    {
        blen = -1;
    }

    if (rctx->body_stream || ctx->resp_held_len) {
        flags |= XNAP_FL_NOTIFY_HAS_BODY;
    }

    /* xngin_var values: evaluated once per dispatch, for the bound
       and every encode */
    if (ngx_http_xngin_vars_prepare(r, ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    /* fast path: encode the NOTIFY straight into a send pkt — no
       staging buffer, no payload memcpy */
    bound = ngx_http_xngin_resp_notify_bound(r, ctx);
    buf = ngx_http_xngin_conn_pkt_reserve(conn, bound, &pkt);
    if (buf) {
        ngx_xnap_wbuf_init_fixed(&wb, buf, buf + bound);
        rc = ngx_http_xngin_resp_notify(r, ctx, &wb, blen, 0);
        len = wb.pos - buf;

        if (rc == NGX_OK
            && ngx_http_xngin_frame_fits(conn, rctx->stream_id,
                                         rctx->frame_id, len) == NGX_OK)
        {
            if (rctx->tap) {
                /* charged by its pkt's cap until tap_open: a pkt sized
                   from what was encoded, not from the bound; without
                   memory for one the bound's pkt stays */
                (void) ngx_http_xngin_conn_tap_pkt(conn, &pkt, buf, len);
                ngx_http_xngin_tap_pend(rctx, pkt, len);
                return NGX_OK;
            }

            ngx_http_xngin_stream_add(conn, rctx->stream_id, rctx);

            rc = ngx_http_xngin_conn_pkt_commit(conn, pkt,
                        XNAP_FRAME_NOTIFY, flags,
                        rctx->stream_id, rctx->frame_id++, len);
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

        if (rctx->tap) {
            /* a pkt of the class of what was encoded: not one the
               fast path discarded, sized from the bound */
            len = wb.pos - wb.start;
            pkt = NULL;
            if (ngx_http_xngin_conn_tap_pkt(conn, &pkt, wb.start, len)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            ngx_http_xngin_tap_pend(rctx, pkt, len);
            return NGX_OK;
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
        && ngx_http_xngin_resp_send_body(rctx, ctx->resp_held,
                                         ctx->resp_held_len) != NGX_OK)
    {
        /* the NOTIFY is queued: the agent would wait for the LAST */
        ngx_http_xngin_resp_stream_lost(rctx);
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
       goes out (resp_collect arms the timer there) */
    if (!rctx->body_stream) {
        ngx_add_timer(rctx->timer, rctx->line->timeout);
    }

    return NGX_OK;
}


static void
ngx_http_xngin_resp_timeout(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t    *rctx = ev->data;
    ngx_http_xngin_trunc_e   end;

    if (rctx->state != XNAP_ST_SENT) {
        return;
    }

    if (rctx->tap) {
        /* tap deadline: end it with the prefix the agent already has.
           A tap at the upstream input whose upstream read its body to
           the end has all of it up to the cap: LAST.  The pipe wrapper
           ends such a tap at that end; this is for an end it did not
           see (kqueue reports a close without a read, and no buffer is
           left to pass) */
        if (!ngx_http_xngin_tap_hook_done(rctx, &end)) {
            end = NGX_HTTP_XNGIN_TRUNC_TIMEOUT;
        }

        ngx_http_xngin_tap_last(rctx, end);
        return;
    }

    rctx->state = XNAP_ST_TIMEDOUT;

    if (rctx->body_stream) {
        /* response still downloading — the verdict wait hasn't really
           started; defer to last_buf in resp_collect.  That runs after
           the cache commit: keep the body out of the cache now.  Not
           reached today (a streamed body arms this timer at its LAST
           frame); kept for safety */
        ngx_http_xngin_resp_nostore(rctx->r);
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

    ngx_http_xngin_resp_fail_finish(rctx, "timeout");
}


void
ngx_http_xngin_resp_conn_failed(ngx_http_xngin_ctx_t *rctx)
{
    rctx->conn = NULL;

    if (rctx->tap) {
        /* agent gone or agent ABORT: nothing to retry, nothing held */
        rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_ABORTED;
        ngx_http_xngin_tap_finish(rctx, 0);
        return;
    }

    if (rctx->state != XNAP_ST_SENT) {
        return;
    }

    if (rctx->body_stream) {
        /* mid-download: held bytes can't be replayed mid-flight on a
           new stream; defer to resp_collect's completion path, which
           runs after the cache commit: keep the body out of the cache
           now */
        ngx_http_xngin_resp_nostore(rctx->r);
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

    ngx_http_xngin_resp_fail_finish(rctx, "down");
}


/*
 * fail policy on the response path, the line's.  Releases the held
 * original (fail open, while no response verdict replaced it) or emits
 * the fail-close 503 and returns the release rc; NGX_ERROR when the 503
 * can't be built.  Only filter-context callers use it directly (they
 * must not finalize: that frees the request under its caller).
 * Event-context callers (timers, conn failures, verdicts,
 * replacements) use ngx_http_xngin_resp_fail_finish() instead, which
 * also ends the request as the rc requires.
 */
ngx_int_t
ngx_http_xngin_resp_fail(ngx_http_xngin_ctx_t *rctx, const char *err)
{
    ngx_http_xngin_ctx_t      *ctx = rctx->parent;
    ngx_http_request_t        *r = ctx->r;
    ngx_str_t                  body;
    ngx_chain_t               *out;

    /* not inspected, whatever the fail mode */
    ngx_http_xngin_resp_nostore(r);

    ngx_http_xngin_resp_stream_end(rctx, err);

    /*
     * fail open passes the original only while no valid response
     * verdict voided it (a committed decision: res_body_set, see
     * resp_verdict and ngx_http_xngin_committed).  After one, nothing
     * is on the wire yet — a streamed replacement goes out only at its
     * BODY LAST — so the fail-close 503 answers instead
     */
    if (ngx_http_xngin_fail_policy(rctx, err) == XNAP_FAIL_OPEN) {
        return ngx_http_xngin_resp_release(ctx, ctx->resp_held);
    }

    /* headers never reached the wire: same fail-close reply as the
       request path (503).  nginx's own answer carries none of the
       upstream's headers, nor those of a verdict whose answer failed;
       the request verdict's res-hdr ops still apply at release */
    if (!ctx->resp_sent) {
        ngx_http_clean_header(r);
    }

    r->headers_out.status = NGX_HTTP_SERVICE_UNAVAILABLE;
    r->headers_out.status_line.len = 0;
    r->headers_out.status_line.data = NULL;
    ngx_str_set(&body, "503 Service Unavailable\n");

    out = ngx_http_xngin_mem_chain(r, &body);
    if (out == NULL) {
        /* release would fall back to the held, uninspected upstream
           bytes: send nothing and never reuse the conn — callers
           terminate on NGX_ERROR.  Until then nothing is held or
           released any more, and the conn error keeps every later
           byte off the wire */
        ctx->resp_hold = 0;
        ctx->resp_sent = 1;
        r->keepalive = 0;
        r->connection->error = 1;
        return NGX_ERROR;
    }

    /* a verdict that already scrubbed for its own body (a replacement,
       a deny page) then set that body's headers, Content-Encoding
       among them: none describe the 503, so scrub again */
    ctx->entity_scrubbed = 0;
    ctx->res_body_set = 1;   /* release path clears C-L/ETag */
    return ngx_http_xngin_resp_release_body(ctx, out, 1);
}


/* verdict on an http-response stream */
ngx_int_t
ngx_http_xngin_resp_verdict(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *rctx, uint64_t sid, u_char *payload, size_t len,
    ngx_uint_t malformed)
{
    ngx_http_request_t     *r;
    ngx_http_xngin_ctx_t   *ctx;
    ngx_xnap_rbuf_t         rb;
    ngx_str_t               name;
    ngx_xnap_val_t          v;
    ngx_str_t               action = ngx_null_string;  /* for the log */
    ngx_uint_t              kind = XNAP_ACT_NONE;
    ngx_int_t               status = 0;
    ngx_str_t               body = ngx_null_string;
    ngx_str_t               ctype = ngx_null_string;
    ngx_str_t               res_body = ngx_null_string;
    ngx_str_t               reason = ngx_null_string;
    ngx_str_t               location = ngx_null_string;
    ngx_int_t               rc;
    ngx_chain_t            *out;
    unsigned                 bstream = 0;
    unsigned                 nomem = 0;
    unsigned                 has_res_body = 0;
    unsigned                 has_location = 0;
    unsigned                 voids;

    if (rctx->tap) {
        /* async tap: the verdict is informational — it only stops the
           copy early; drop the stream */
        if (rctx->conn == c && rctx->stream_id == sid) {
            if (malformed) {
                ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                              "xngin: response tap verdict from %V does "
                              "not decode, the tap ends",
                              &c->agent->url_text);
            }
            /* the agent ended it: nothing it wanted is missing */
            rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_DONE;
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

    if (malformed) {
        /* an entry does not decode: none of the verdict applies (its
           fields are applied as they are read), the fail policy
           answers */
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: response verdict from %V does not decode, "
                      "failing the response as a protocol error",
                      &c->agent->url_text);
        ngx_http_xngin_resp_fail_finish(rctx, "proto");
        return NGX_OK;
    }

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    while ((rc = ngx_xnap_rbuf_kv(&rb, &name, &v)) == NGX_OK) {

        /* the field table skips an entry of another type than its
           field's: an earlier entry of the same name stands.  An IPV4
           "deny", a STRLIST's item count or a UINT status (v.i 0) must
           not decide the response (wrong-typed action: rejected as a
           missing one) */
        switch (ngx_xnap_verdict_field(r->connection->log, &name, &v)) {

        case XNAP_VF_ACTION:
            /* the last one decides; any other value than the three
               known ones is rejected below */
            action = v.s;
            kind = ngx_xnap_action(&v.s);
            break;

        case XNAP_VF_STATUS:
            status = (ngx_int_t) v.i;
            break;

        case XNAP_VF_BODY:
            /* a deny whose page (or its content-type) is lost still
               denies, with the status page */
            (void) ngx_http_xngin_pool_copy(r->pool, &body,
                                            v.s.data, v.s.len);
            break;

        case XNAP_VF_CONTENT_TYPE:
            (void) ngx_http_xngin_pool_copy(r->pool, &ctype,
                                            v.s.data, v.s.len);
            break;

        case XNAP_VF_RES_HDR_SET:
            ngx_http_xngin_parse_res_hdr_set(r, rctx, v.sub, v.sub_len);
            break;

        case XNAP_VF_RES_HDR_UNSET:
            ngx_http_xngin_parse_res_hdr_unset(r, rctx, v.sub, v.sub_len,
                                               v.u);
            break;

        case XNAP_VF_RES_BODY:
            has_res_body = 1;
            if (ngx_http_xngin_pool_copy(r->pool, &res_body,
                                         v.s.data, v.s.len) != NGX_OK)
            {
                nomem = 1;
            }
            break;

        case XNAP_VF_VARS:
            /* response vars land on the parent ctx → $xngin_<name> */
            ngx_http_xngin_parse_vars(r, ctx, v.sub, v.sub_len);
            break;

        case XNAP_VF_LOCATION:
            /* becomes the Location header: a value with CR/LF/NUL is
               skipped like a wrong-typed one, as on the request
               stream (no location: the redirect is rejected) */
            if (ngx_http_xngin_hdr_sane(NULL, &v.s) != NGX_OK) {
                break;
            }
            has_location = (v.s.len != 0);
            if (ngx_http_xngin_pool_copy(r->pool, &location,
                                         v.s.data, v.s.len) != NGX_OK)
            {
                nomem = 1;
            }
            break;

        case XNAP_VF_REASON:
            /* surfaces as $xngin_reason: same CR/LF/NUL check as vars */
            if (ngx_http_xngin_hdr_sane(NULL, &v.s) == NGX_OK
                && ngx_http_xngin_pool_copy(r->pool, &reason,
                                            v.s.data, v.s.len) == NGX_OK)
            {
                ctx->reason = reason;
            }
            break;

        case XNAP_VF_SCORE:
            ctx->score = v.i;
            break;

        case XNAP_VF_BODY_STREAM:
            /* TRUE or a nonzero UINT opts in, FALSE or 0 opts out */
            bstream = (v.type == XNAP_VT_TRUE
                       || (v.type != XNAP_VT_FALSE && v.u != 0));
            break;

        default:
            /* request-only fields (hdr-set, req-body, cache-ttl, ...),
               skipped and unknown entries */
            break;
        }
    }

    /* a valid verdict that voids the upstream's body: deny, redirect
       with a location, allow with res-body or body-stream.  A rejected
       one (unknown action, redirect without location) does not void
       it: the fail policy answers it as if no body decision had come
       (its res-hdr ops still apply, as before) */
    voids = kind == XNAP_ACT_DENY
            || (kind == XNAP_ACT_REDIRECT && has_location)
            || (kind == XNAP_ACT_ALLOW
                && (has_res_body || bstream));

    if (nomem) {
        /* the verdict can't be applied as sent: a lost res-body would
           pass the upstream body as a plain allow.  Fail policy, as for
           the other per-request alloc failures below, before the
           verdict touches the response — but the agent decided: a
           verdict that voids the original gets the 503 under fail open
           too (untestable: no fault injection) */
        if (voids) {
            ctx->res_body_set = 1;
        }
        ngx_http_xngin_resp_fail_finish(rctx, "error");
        return NGX_OK;
    }

    /* the response outcome IS the request's xngin action — a resp deny
       must log act=deny, not the request verdict's allow.  A late async
       request verdict leaves these log fields alone from now on */
    ctx->action = *ngx_xnap_action_name(
                      (kind == XNAP_ACT_REDIRECT && !has_location)
                      ? XNAP_ACT_NONE : kind);
    ctx->resp_logged = 1;

    if (!ctx->resp_sent
        && (kind == XNAP_ACT_DENY
            || (kind == XNAP_ACT_REDIRECT && has_location)))
    {
        /* a deny (the agent's page, or nginx's error page and any
           error_page hop for a bare status) or a redirect answers in
           place of the upstream's response and describes nothing of
           it: like proxy_intercept_errors it carries none of its
           headers — internal ones included, not just the
           representation the scrub below knows.  Before the res-hdr
           ops, so the verdict's own still apply; the status is set
           below */
        ngx_http_clean_header(r);
    }

    /* a module-generated body (deny, res-body, streamed replacement)
       voids the upstream's representation headers — scrub them before
       any res-hdr ops so agent mutations still apply */
    if (voids) {
        ctx->res_body_set = 1;
        ngx_http_xngin_resp_entity_scrub(r, ctx);
        /* denied or replaced: the upstream body is not stored.  An
           early verdict also aborts the upstream, whose finalize frees
           the entry; this call is what deletes the temp file of a
           proxy_cache_bypass fill */
        ngx_http_xngin_resp_nostore(r);
    }

    /* resp verdict res-hdr ops apply first, parent's second (parent wins
       on conflict — it was the request-time decision).  A deny without
       a body or with a streamed one defers them to resp_deny_bare or
       the page's completion: nginx's page for the bare status takes
       none of the body headers */
    if (!(kind == XNAP_ACT_DENY && (bstream || body.len == 0))) {
        ngx_http_xngin_res_hdr_apply(r, rctx);
    }

    if (kind == XNAP_ACT_DENY) {
        r->headers_out.status = (status >= 400 && status < 600)
                                ? status : NGX_HTTP_FORBIDDEN;
        r->headers_out.status_line.len = 0;   /* regenerate status line */
        r->headers_out.status_line.data = NULL;

        if (bstream) {
            /*
             * streamed deny page (SPEC §6): keep the stream registered
             * and collect the agent's BODY frames up to LAST, as for a
             * streamed replacement; the inline body is superseded.
             * resp_repl_done answers with the page and the verdict's
             * content-type (applied only then: a failed page answers
             * nginx's page or the error_page, which it does not
             * describe).  A page that fails answers the bare deny
             * status (resp_fail_finish), never the fail policy.
             * res_body_set stays set: a missed failure path answers
             * the fail-close 503, never the original.  The rest of
             * the original is swallowed as it arrives, not held
             * (resp_collect), and no longer streamed to the agent
             * (body_stream was cleared above)
             */
            rctx->deny_status = r->headers_out.status;
            rctx->deny_ctype = ctype;
            rctx->repl_deny = 1;
            ngx_http_xngin_resp_repl_wait(c, rctx);
            return NGX_OK;
        }

        if (ctype.len) {
            ngx_str_t ctn = ngx_string("content-type");
            ngx_http_xngin_res_hdr_set_one(r, &ctn, &ctype);
        }

        if (body.len == 0) {
            ngx_http_xngin_resp_deny_bare(rctx, r->headers_out.status);
            return NGX_OK;
        }

        out = ngx_http_xngin_mem_chain(r, &body);
        if (out == NULL) {
            /* per-request alloc failure must not kill the shared agent
               conn — answer via the fail path and keep parsing */
            ngx_http_xngin_resp_fail_finish(rctx, "error");
            return NGX_OK;
        }

        rc = ngx_http_xngin_resp_release(ctx, out);
        if (rc == NGX_ERROR) {
            ngx_http_xngin_resp_terminate(ctx);
            return NGX_OK;
        }
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            ngx_http_xngin_resp_finalize(ctx, rc);
            return NGX_OK;
        }
        ngx_http_xngin_resp_finish(ctx);
        return NGX_OK;
    }

    if (kind == XNAP_ACT_REDIRECT && has_location) {
        ngx_table_elt_t  *loch;

        /* same terminal answer as the request-side redirect: 3xx +
           Location; status is clamped to a real redirect code.  The
           upstream's Location went with its headers above, so one that
           is here now is the verdict's own res-hdr-set: it wins over
           location, as on the request stream (SPEC 6) */
        if (r->headers_out.location == NULL) {
            loch = ngx_list_push(&r->headers_out.headers);
            if (loch == NULL) {
                ngx_http_xngin_resp_fail_finish(rctx, "error");
                return NGX_OK;
            }

            loch->hash = 1;
            ngx_str_set(&loch->key, "Location");
            loch->value = location;
            loch->next = NULL;
            r->headers_out.location = loch;
        }

        if (!ngx_http_xngin_redirect_status(status)) {
            status = NGX_HTTP_MOVED_TEMPORARILY;
        }
        r->headers_out.status = status;
        r->headers_out.status_line.len = 0;
        r->headers_out.status_line.data = NULL;

        out = ngx_http_xngin_mem_chain(r, &body);
        if (out == NULL) {
            ngx_http_xngin_resp_fail_finish(rctx, "error");
            return NGX_OK;
        }

        rc = ngx_http_xngin_resp_release(ctx, out);
        if (rc == NGX_ERROR) {
            ngx_http_xngin_resp_terminate(ctx);
            return NGX_OK;
        }
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            ngx_http_xngin_resp_finalize(ctx, rc);
            return NGX_OK;
        }
        ngx_http_xngin_resp_finish(ctx);
        return NGX_OK;
    }

    if (kind != XNAP_ACT_ALLOW) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: malformed resp verdict action \"%V\"", &action);
        ngx_http_xngin_resp_fail_finish(rctx, "proto");
        return NGX_OK;
    }

    if (bstream) {
        /*
         * agent wants to stream the replacement body back on this
         * stream: keep the stream registered (the early teardown above
         * is undone) and wait for BODY frames terminated by LAST.
         */
        ngx_http_xngin_resp_repl_wait(c, rctx);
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

        if (out == NULL) {
            /* same: alloc failure in a per-request verdict must not
               kill the shared agent conn nor hang the held request */
            ngx_http_xngin_resp_fail_finish(rctx, "error");
            return NGX_OK;
        }

    } else {
        /* the held body; none yet when an early verdict lands before
           the first body byte: the headers go out alone (a 204 or 304
           status ends the response there) and the body passes as it
           arrives */
        out = ctx->resp_held;
    }

    rc = ngx_http_xngin_resp_release(ctx, out);
    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(ctx);
        return NGX_OK;
    }
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(ctx, rc);
        return NGX_OK;
    }
    ngx_http_xngin_resp_finish(ctx);

    return NGX_OK;
}


/*
 * streamed replacement or response deny page complete (BODY LAST
 * arrived): emit it.  A deny page puts its content-type on here, and
 * an empty one answers the bare deny status (resp_deny_bare).  The
 * request side has its own ngx_http_xngin_req_deny_done; the response
 * page is folded in here because it shares the release tail with a
 * replacement (both are the held response's new body)
 */
void
ngx_http_xngin_resp_repl_done(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_ctx_t *ctx = rctx->parent;
    ngx_http_request_t   *r = ctx->r;
    ngx_chain_t          *cl;
    ngx_int_t             rc;

    if (rctx->repl_deny) {
        rctx->repl_deny = 0;

        if (rctx->repl == NULL) {
            /* an empty page: the bare deny status, as without one */
            ngx_http_xngin_resp_deny_bare(rctx, rctx->deny_status);
            return;
        }

        ngx_http_xngin_res_hdr_apply(r, rctx);

        /* the page is due: its content-type goes on now */
        if (rctx->deny_ctype.len) {
            ngx_str_t  ctn = ngx_string("content-type");

            ngx_http_xngin_res_hdr_set_one(r, &ctn, &rctx->deny_ctype);
        }
    }

    if (rctx->repl == NULL) {
        ngx_str_t empty = ngx_null_string;
        rctx->repl = ngx_http_xngin_mem_chain(r, &empty);
        if (rctx->repl == NULL) {
            /* per-request alloc failure: the fail-close 503 answers
               whatever the fail policy says (the body-stream verdict voided
               the held original) and ends the request — a bare return
               parks it on the count ref forever */
            ngx_http_xngin_resp_fail_finish(rctx, "repl");
            return;
        }
    } else {
        /* mark the terminal buf so the write filter flushes */
        for (cl = rctx->repl; cl->next; cl = cl->next) { }
        cl->buf->last_buf = 1;
        cl->buf->last_in_chain = 1;
    }

    /* set already by the body-stream verdict; release clears C-L/ETag */
    ctx->res_body_set = 1;
    rc = ngx_http_xngin_resp_release(ctx, rctx->repl);
    if (rc == NGX_ERROR) {
        ngx_http_xngin_resp_terminate(ctx);
        return;
    }
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_xngin_resp_finalize(ctx, rc);
        return;
    }
    ngx_http_xngin_resp_finish(ctx);
}


/* the request is torn down: end one of its response streams, the
   hold's or a tap's */
static void
ngx_http_xngin_resp_stream_teardown(ngx_http_xngin_ctx_t *rctx)
{
    ngx_http_xngin_trunc_e   end;

    /* tap_hook: the tap is open (SENT); conn: worker exit detaches
       streams without ending their taps */
    if (rctx->conn && ngx_http_xngin_tap_hook_done(rctx, &end)) {
        /* the tap copies at the upstream input, and the upstream read
           its body to the end: the agent has all of it, whether the
           client got it or not (a cacheable or stored fetch completes
           after the client left; a Range window or a filter-finalized
           response ended the client's body early).  Queued, not sent,
           as from the body filter */
        ngx_http_xngin_tap_last(rctx, end);
    }

    if (rctx->timer && rctx->timer->timer_set) {
        ngx_del_timer(rctx->timer);
    }

    ngx_http_xngin_tap_drop(rctx);
    ngx_http_xngin_tap_unhook(rctx);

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
            if (rctx->tap) {
                rctx->tap_out->outcome = NGX_HTTP_XNGIN_TAP_ABORTED;
            }

            ngx_http_xngin_stream_abort(conn, XNAP_FRAME_ABORT
                                        | (rctx->tap ? XNAP_FRAME_TAP : 0),
                                        rctx->stream_id, &rctx->frame_id, 1);
        }
    }

    rctx->state = XNAP_ST_ABORTED;
    rctx->conn = NULL;
}


/* abort the in-flight resp streams, a hold's and the taps' (request
   cleanup path) */
void
ngx_http_xngin_resp_abort(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_ctx_t  *tap;

    if (ctx->resp_counted && ctx->r->main->count > 1) {
        /* teardown while other refs own the request (terminate with
           upstream still alive): drop the hold's suspend ref — the
           surviving refs must not pin the request on a dead ctx.
           count==1: ours was the last ref — the in-flight teardown's
           close_request consumes it (and terminate force-resets to 1) */
        ctx->r->main->count--;
        ctx->resp_counted = 0;
    }

    if (ctx->resp_ctx) {
        ngx_http_xngin_resp_stream_teardown(ctx->resp_ctx);
        ctx->resp_ctx = NULL;
    }

    /* an ABORT that cannot be sent closes its conn at once, which fails
       the conn's other streams.  No tap of this list is among them, each
       is on a conn of its own group; taking them off one by one does not
       depend on that */
    while (ctx->taps) {
        tap = ctx->taps;
        ctx->taps = tap->tap_next;
        ngx_http_xngin_resp_stream_teardown(tap);
    }
}
