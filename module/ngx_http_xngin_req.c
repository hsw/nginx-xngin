#include "ngx_http_xngin_module.h"


void         ngx_http_xngin_fail(ngx_http_xngin_ctx_t *ctx,
                const char *err);
static ngx_int_t ngx_http_xngin_chain_next(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx,
                ngx_http_xngin_loc_conf_t *lcf);
static off_t ngx_http_xngin_body_chain_size(ngx_http_request_t *r);
static ngx_chain_t *ngx_http_xngin_body_chain(ngx_http_request_t *r);
static ngx_int_t ngx_http_xngin_body_partial(ngx_http_request_t *r);
static ngx_uint_t ngx_http_xngin_body_replaced(ngx_http_request_body_t *rb);
static ngx_uint_t ngx_http_xngin_body_present(ngx_http_request_t *r);
static ngx_int_t ngx_http_xngin_hdr_set(ngx_http_request_t *r,
                ngx_str_t *name, ngx_str_t *value);
static ngx_uint_t ngx_http_xngin_hdr_count(ngx_http_request_t *r,
                ngx_str_t *name, ngx_uint_t *gone);
static void  ngx_http_xngin_hdr_remove(ngx_http_request_t *r,
                ngx_str_t *name, ngx_uint_t n, ngx_uint_t gone,
                ngx_uint_t keep, ngx_table_elt_t **map);
static ngx_table_elt_t *ngx_http_xngin_hdr_first(ngx_http_request_t *r,
                ngx_str_t *name);
ngx_int_t    ngx_http_xngin_hdr_unset(ngx_http_request_t *r,
                ngx_str_t *name);
static void  ngx_http_xngin_hdr_in_derive(ngx_http_request_t *r,
                ngx_str_t *name, ngx_table_elt_t *new);
static ngx_int_t ngx_http_xngin_hdr_own(ngx_http_request_t *r);
static void  ngx_http_xngin_req_repl_wait(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf);
static void  ngx_http_xngin_req_deny_answer(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf);
static void  ngx_http_xngin_deny_bare(ngx_http_xngin_ctx_t *ctx,
                ngx_http_xngin_loc_conf_t *lcf);
static void  ngx_http_xngin_head_fail(ngx_http_xngin_ctx_t *ctx);
static ngx_http_xngin_step_t *ngx_http_xngin_cur_step(
                ngx_http_xngin_loc_conf_t *lcf, ngx_http_xngin_ctx_t *ctx);
static void  ngx_http_xngin_fail_step(ngx_http_xngin_ctx_t *ctx,
                const char *err, ngx_uint_t head);
ngx_int_t    ngx_http_xngin_apply_req_body(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);

/* ---------- NOTIFY construction ---------- */

/* the fields a trimmed NOTIFY adds (build_notify), sized by head_trim */
#define XNGIN_HDRS_TRUNCATED  "headers-truncated"
#define XNGIN_HDRS_DROPPED    "headers-dropped"

/* head_trim's info-line text after the number of drops */
#define XNGIN_TRIM_FITS                                                      \
    "headers dropped to fit (xngin_head_uninspectable trim)"


/* include/exclude gate for one header name (headers_in keys are already
   lowercase; configured names are stored lowercase too) */
unsigned
ngx_http_xngin_hdr_pass(ngx_http_xngin_loc_conf_t *lcf, ngx_str_t *key)
{
    ngx_str_t   *f;
    ngx_uint_t   i;

    if (lcf->hdr_include) {
        unsigned found = 0;

        f = lcf->hdr_include->elts;
        for (i = 0; i < lcf->hdr_include->nelts; i++) {
            if (f[i].len == key->len
                && ngx_strncasecmp(f[i].data, key->data, key->len) == 0)
            {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }

    if (lcf->hdr_exclude) {
        f = lcf->hdr_exclude->elts;
        for (i = 0; i < lcf->hdr_exclude->nelts; i++) {
            if (f[i].len == key->len
                && ngx_strncasecmp(f[i].data, key->data, key->len) == 0)
            {
                return 0;
            }
        }
    }

    return 1;
}


/* hdr_emit sends it whatever the filters say where "coding" is set */
static ngx_str_t  ngx_http_xngin_content_encoding =
    ngx_string("content-encoding");

/* the headers an agent reads BODY frames by: content-encoding, and for
   a request body the framing and parser ones, which trim keeps under
   body inspection */
static ngx_str_t  ngx_http_xngin_body_hdrs[] = {
    ngx_string("content-encoding"),
    ngx_string("content-type"),
    ngx_string("content-length"),
    ngx_string("transfer-encoding")
};


static ngx_inline unsigned
ngx_http_xngin_hdr_is(ngx_str_t *key, ngx_str_t *name)
{
    return key->len == name->len
           && ngx_strncasecmp(key->data, name->data, key->len) == 0;
}


/* the filter gate for emit_headers: with "coding" set (the
   http-response "headers" KVL, and the http-request one in a location
   with xngin_body_inspect on) content-encoding always passes — BODY
   frames carry the coded bytes and the agent decodes them by it, so a
   filter hiding it would make the agent inspect compressed bytes as
   plaintext */
static unsigned
ngx_http_xngin_hdr_emit(ngx_http_xngin_loc_conf_t *lcf, ngx_str_t *key,
    ngx_uint_t coding)
{
    if (coding && ngx_http_xngin_hdr_is(key, &ngx_http_xngin_content_encoding))
    {
        return 1;
    }

    return ngx_http_xngin_hdr_pass(lcf, key);
}


/* the "coding" argument for the http-request "headers" KVL: under body
   inspection the BODY frames carry the coded request body, so
   content-encoding bypasses the filters.  build_notify and
   notify_bound both take it from here */
static ngx_inline ngx_uint_t
ngx_http_xngin_req_hdr_coding(ngx_http_xngin_loc_conf_t *lcf)
{
    return lcf->body_inspect;
}


/* a list element emit_headers encodes with this "coding": a live entry
   (nginx zeroes hash to delete one) the filters let through */
static ngx_inline unsigned
ngx_http_xngin_hdr_sent(ngx_http_xngin_loc_conf_t *lcf, ngx_table_elt_t *h,
    ngx_uint_t coding)
{
    return h->hash != 0 && h->key.len != 0
           && ngx_http_xngin_hdr_emit(lcf, &h->key, coding);
}


/* the encoded bytes of one "headers" KVL entry: name, STR type byte,
   value */
static ngx_inline size_t
ngx_http_xngin_hdr_entry_len(ngx_table_elt_t *h)
{
    return ngx_xnap_varint_len(h->key.len) + h->key.len
           + 1 + ngx_xnap_varint_len(h->value.len) + h->value.len;
}


/* a "headers" entry xngin_head_uninspectable trim may drop: one the
   NOTIFY encodes, except under body inspection the ones the agent
   reads the BODY frames by: content-encoding (it decodes them),
   content-type (it picks the body parser), content-length and
   transfer-encoding (its framing rules).  A padded Content-Type is
   kept: if it alone does not fit, the request is denied */
static unsigned
ngx_http_xngin_trim_candidate(ngx_http_xngin_loc_conf_t *lcf,
    ngx_table_elt_t *h, ngx_uint_t coding)
{
    ngx_uint_t  i;

    if (!ngx_http_xngin_hdr_sent(lcf, h, coding)) {
        return 0;
    }

    if (coding) {
        for (i = 0; i < XNAP_NELTS(ngx_http_xngin_body_hdrs); i++) {
            if (ngx_http_xngin_hdr_is(&h->key, &ngx_http_xngin_body_hdrs[i]))
            {
                return 0;
            }
        }
    }

    return 1;
}


/* shared two-pass KVL header emitter (http-request "headers" and
   http-response "headers"/"req-headers"): exact payload length first,
   then entries straight into wb — no staging buffer, no copy.  "skip"
   (xngin_head_uninspectable trim, http-request "headers" only; NULL
   everywhere else) leaves out the list elements it marks, indexed in
   list order over every element */
ngx_int_t
ngx_http_xngin_emit_headers(ngx_xnap_wbuf_t *wb, const char *kvl_name,
    ngx_list_t *list, ngx_http_xngin_loc_conf_t *lcf, ngx_uint_t coding,
    const u_char *skip)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i, n;
    size_t            kvl_len = 0;

    part = &list->part;
    h = part->elts;

    for (i = 0, n = 0; ; i++, n++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if ((skip && skip[n])
            || !ngx_http_xngin_hdr_sent(lcf, &h[i], coding))
        {
            continue;
        }

        kvl_len += ngx_http_xngin_hdr_entry_len(&h[i]);
    }

    if (ngx_xnap_wbuf_kv_name(wb, kvl_name) != NGX_OK
        || ngx_xnap_wbuf_u8(wb, XNAP_VT_KVL) != NGX_OK
        || ngx_xnap_wbuf_varint(wb, kvl_len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    part = &list->part;
    h = part->elts;

    for (i = 0, n = 0; ; i++, n++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if ((skip && skip[n])
            || !ngx_http_xngin_hdr_sent(lcf, &h[i], coding))
        {
            continue;
        }

        /* lowcase_key is not set on headers_out entries nginx creates
           itself (ETag, WWW-Authenticate, ...): lower-case key in place */
        if (ngx_xnap_wbuf_varint(wb, h[i].key.len) != NGX_OK
            || ngx_xnap_wbuf_bytes(wb, h[i].key.data, h[i].key.len)
               != NGX_OK)
        {
            return NGX_ERROR;
        }

        ngx_strlow(wb->pos - h[i].key.len, wb->pos - h[i].key.len,
                   h[i].key.len);

        if (ngx_xnap_wbuf_u8(wb, XNAP_VT_STR) != NGX_OK
            || ngx_xnap_wbuf_varint(wb, h[i].value.len) != NGX_OK
            || ngx_xnap_wbuf_bytes(wb, h[i].value.data, h[i].value.len)
               != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/* the xngin_var snapshot of the NOTIFY a dispatch encodes: evaluated
   once, before its bound, into ctx->vars_vals; the bound and every
   (re-)encode read only that snapshot, so they see the same values.
   NGX_ERROR (no memory) fails the dispatch before a pkt is reserved */
ngx_int_t
ngx_http_xngin_vars_prepare(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_xngin_named_cv_t *v;
    ngx_str_t                 *vals;
    ngx_uint_t                 i;

    ctx->vars_vals = NULL;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (lcf->vars == NULL || lcf->vars->nelts == 0) {
        return NGX_OK;
    }

    vals = ngx_palloc(r->pool, lcf->vars->nelts * sizeof(ngx_str_t));
    if (vals == NULL) {
        return NGX_ERROR;
    }

    v = lcf->vars->elts;

    for (i = 0; i < lcf->vars->nelts; i++) {
        if (ngx_http_complex_value(r, v[i].cv, &vals[i]) != NGX_OK) {
            vals[i].len = 0;
            vals[i].data = NULL;
        }
    }

    ctx->vars_vals = vals;

    return NGX_OK;
}


/* xngin_var entries as a "vars" KVL — forwarded nginx variables */
ngx_int_t
ngx_http_xngin_emit_vars(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_xnap_wbuf_t *wb, ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_xngin_named_cv_t *v;
    ngx_str_t                 *vals;
    ngx_uint_t                 i;
    size_t                     kvl_len = 0;

    if (lcf->vars == NULL || lcf->vars->nelts == 0) {
        return NGX_OK;
    }

    /* only the dispatch's snapshot (vars_prepare): a second
       evaluation could differ from what the bound counted */
    vals = ctx ? ctx->vars_vals : NULL;
    if (vals == NULL) {
        return NGX_ERROR;
    }

    v = lcf->vars->elts;

    for (i = 0; i < lcf->vars->nelts; i++) {
        kvl_len += ngx_xnap_varint_len(v[i].name.len) + v[i].name.len
                   + 1 + ngx_xnap_varint_len(vals[i].len) + vals[i].len;
    }

    if (ngx_xnap_wbuf_kv_name(wb, "vars") != NGX_OK
        || ngx_xnap_wbuf_u8(wb, XNAP_VT_KVL) != NGX_OK
        || ngx_xnap_wbuf_varint(wb, kvl_len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    for (i = 0; i < lcf->vars->nelts; i++) {
        if (ngx_xnap_wbuf_varint(wb, v[i].name.len) != NGX_OK
            || ngx_xnap_wbuf_bytes(wb, v[i].name.data, v[i].name.len)
               != NGX_OK
            || ngx_xnap_wbuf_u8(wb, XNAP_VT_STR) != NGX_OK
            || ngx_xnap_wbuf_varint(wb, vals[i].len) != NGX_OK
            || (vals[i].len
                && ngx_xnap_wbuf_bytes(wb, vals[i].data, vals[i].len)
                   != NGX_OK))
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/* request-scoped JA4H pair — computed once per request and cached on
   ctx, so notify_bound and every (re-)encode share the result */
void
ngx_http_xngin_req_ja4h(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    if (!ctx->ja4h_done) {
        ctx->ja4h_done = 1;
        (void) ngx_http_xngin_ja4h(r, &ctx->ja4h, &ctx->ja4h_raw);
    }
}


/* the host nginx routed the request by, as $host returns it: the
   absolute-form authority or the Host header (headers_in.server is
   lower-cased, without port and trailing dot), else the matched
   server's first server_name as nginx stores it (the default one is
   ""), so the agent rules on the key nginx matched server names
   against — not necessarily a name of the server that serves it (no
   match: the default server; xngin_var $server_name names that one).
   An earlier chain step's hdr-set host rewrote headers_in.server.
   Subrequests share headers_in: they report the main request's host */
static void
ngx_http_xngin_routed_host(ngx_http_request_t *r, ngx_str_t *host)
{
    ngx_http_core_srv_conf_t  *cscf;

    if (r->headers_in.server.len) {
        *host = r->headers_in.server;
        return;
    }

    cscf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);
    *host = cscf->server_name;
}


static ngx_uint_t
ngx_http_xngin_notify_has_h3fp(ngx_http_request_t *r)
{
    ngx_str_t  *fp;

    fp = ngx_http_xngin_h3fp_get(r->connection);

    return (fp && fp->len) ? 1 : 0;
}


ngx_int_t
ngx_http_xngin_build_notify(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_xnap_wbuf_t *wb, unsigned slim, ngx_http_xngin_hdr_trim_t *trim)
{
    struct sockaddr        *sa;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_str_t                  scheme, host;
    unsigned                   h3fp_dropped = 0;

    /* message name */
    ngx_str_t msg = ngx_string("http-request");
    if (ngx_xnap_wbuf_varint(wb, msg.len) != NGX_OK
        || ngx_xnap_wbuf_bytes(wb, msg.data, msg.len) != NGX_OK)
    {
        return NGX_ERROR;
    }

    scheme = r->schema;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    /* r->schema is only set for absolute-form request lines (and h2/h3);
       ordinary HTTP/1.x still has a scheme the agent needs to see */
    if (scheme.len == 0) {
#if (NGX_HTTP_SSL)
        if (r->connection->ssl) {
            ngx_str_set(&scheme, "https");
        } else
#endif
        {
            ngx_str_set(&scheme, "http");
        }
    }

    ngx_xnap_wbuf_kv_str(wb, "method",
                       r->method_name.data, r->method_name.len);
    ngx_xnap_wbuf_kv_str(wb, "scheme", scheme.data, scheme.len);

    ngx_http_xngin_routed_host(r, &host);
    if (host.len) {
        ngx_xnap_wbuf_kv_str(wb, "host", host.data, host.len);
    }

    if (r != r->main || r->internal || !r->valid_unparsed_uri) {
        /* sr->unparsed_uri is the PARENT's request target, and after
           any internal redirect (try_files, error_page, index,
           rewrite...last) unparsed_uri still names hop 0 — as it does
           after a rewrite that cleared valid_unparsed_uri (set $args,
           a verdict's req-uri/req-args) without marking the request
           internal — emit the effective uri (+args) or rules match the
           wrong location.  Escape r->uri as proxy_pass does so a
           decoded '?' (%3F), '#', '%' or space stays in the path */
        size_t  esc = 2 * ngx_escape_uri(NULL, r->uri.data, r->uri.len,
                                         NGX_ESCAPE_URI);

        if (esc || r->args.len) {
            size_t  ulen = r->uri.len + esc
                           + (r->args.len ? 1 + r->args.len : 0);
            u_char *u = ngx_pnalloc(r->pool, ulen);
            u_char *p;
            if (u == NULL) {
                return NGX_ERROR;
            }
            if (esc) {
                p = (u_char *) ngx_escape_uri(u, r->uri.data, r->uri.len,
                                              NGX_ESCAPE_URI);
            } else {
                p = ngx_cpymem(u, r->uri.data, r->uri.len);
            }
            if (r->args.len) {
                *p++ = '?';
                ngx_memcpy(p, r->args.data, r->args.len);
            }
            ngx_xnap_wbuf_kv_str(wb, "uri", u, ulen);
        } else {
            ngx_xnap_wbuf_kv_str(wb, "uri", r->uri.data, r->uri.len);
        }
    } else {
        ngx_xnap_wbuf_kv_str(wb, "uri", r->unparsed_uri.data,
                           r->unparsed_uri.len);
    }

    /* http-version — http_major/minor are 0/0 on h2/h3; http_version
       carries the real version (1000/1001/2000/3000/9) */
    {
        u_char vbuf[8];
        u_char *v = ngx_snprintf(vbuf, sizeof(vbuf), "%d.%d",
                                 (int) (r->http_version / 1000),
                                 (int) (r->http_version % 1000));
        ngx_xnap_wbuf_kv_str(wb, "http-version", vbuf, v - vbuf);
    }

    /* request headers as a filtered KVL (content-encoding exemption:
       req_hdr_coding); under xngin_head_uninspectable trim without the
       entries head_trim dropped, flagged and named */
    if (ngx_http_xngin_emit_headers(wb, "headers", &r->headers_in.headers,
                                    lcf, ngx_http_xngin_req_hdr_coding(lcf),
                                    trim ? trim->skip : NULL)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (trim) {
        ngx_xnap_wbuf_kv_bool(wb, XNGIN_HDRS_TRUNCATED, 1);
        ngx_xnap_wbuf_kv_str(wb, XNGIN_HDRS_DROPPED, trim->dropped.data,
                             trim->dropped.len);
    }

    /* connection info: each address with its port, both left out for
       a non-IP address (a unix-socket listener or client) */
    sa = r->connection->sockaddr;
    if (ngx_xnap_wbuf_kv_ip(wb, "src-ip", sa) == NGX_OK) {
        ngx_xnap_wbuf_kv_uint(wb, "src-port", ngx_inet_get_port(sa));
    }

    sa = r->connection->local_sockaddr;
    if (sa && ngx_xnap_wbuf_kv_ip(wb, "dst-ip", sa) == NGX_OK) {
        ngx_xnap_wbuf_kv_uint(wb, "dst-port", ngx_inet_get_port(sa));
    }

#if (NGX_SSL)
    {
        SSL *ssl = r->connection->ssl ? r->connection->ssl->connection : NULL;

        /* not ssl->handshaked: QUIC sets it at the client's Finished,
           after a 0-RTT request, and by then the version, SNI and ALPN
           are long negotiated */
        ngx_xnap_wbuf_kv_bool(wb, "tls", ssl != NULL);

        if (ssl) {
            const char           *ver;
            const char           *sni;
            const unsigned char  *alpn = NULL;
            unsigned int          alpn_len = 0;

            ver = SSL_get_version(ssl);
            ngx_xnap_wbuf_kv_str(wb, "tls-version", ver, ngx_strlen(ver));

            sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
            if (sni) {
                ngx_xnap_wbuf_kv_str(wb, "sni", sni, ngx_strlen(sni));
            }

            SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
            if (alpn && alpn_len) {
                ngx_xnap_wbuf_kv_str(wb, "alpn", alpn, alpn_len);
            }
        }

        {
            ngx_http_xngin_hello_t *hello;

            hello = ngx_http_xngin_tls_hello(r->connection);
            if (hello && hello->tlsfp) {
                ngx_http_xngin_ja4_ensure(r->connection, hello,
                    XNAP_JA4_JA4 | XNAP_JA4_JA4ONE);

                if (hello->ja4.len) {
                    ngx_xnap_wbuf_kv_str(wb, "ja4", hello->ja4.data,
                                         hello->ja4.len);
                }
                if (hello->ja4one.len) {
                    ngx_xnap_wbuf_kv_str(wb, "ja4one",
                                         hello->ja4one.data,
                                         hello->ja4one.len);
                }
                if (hello->ja4l.len) {
                    ngx_xnap_wbuf_kv_str(wb, "ja4l",
                                         hello->ja4l.data,
                                         hello->ja4l.len);
                }
                if (!slim && hello->ch_raw.len) {
                    ngx_xnap_wbuf_kv_name(wb, "ch-raw");
                    ngx_xnap_wbuf_u8(wb, XNAP_VT_BIN);
                    ngx_xnap_wbuf_varint(wb, hello->ch_raw.len);
                    ngx_xnap_wbuf_bytes(wb, hello->ch_raw.data,
                                        hello->ch_raw.len);
                }
                if (hello->quic_tps.len) {
                    ngx_xnap_wbuf_kv_str(wb, "quic-tps",
                                         hello->quic_tps.data,
                                         hello->quic_tps.len);
                }
                if (hello->quic_gir) {
                    ngx_xnap_wbuf_kv_bool(wb, "quic-gir", 1);
                }
                if (!slim && hello->quic_tp.len) {
                    ngx_xnap_wbuf_kv_name(wb, "quic-tp");
                    ngx_xnap_wbuf_u8(wb, XNAP_VT_BIN);
                    ngx_xnap_wbuf_varint(wb, hello->quic_tp.len);
                    ngx_xnap_wbuf_bytes(wb, hello->quic_tp.data,
                                        hello->quic_tp.len);
                }
            }

        }
    }
#else
    ngx_xnap_wbuf_kv_bool(wb, "tls", 0);
#endif

    /* h2c conns have no ssl — fingerprint emission lives outside.
       fp presence is itself the scope: the tee only installs when the
       listen/ctx owner asked for xngin_h2_inspect */
    {
        ngx_str_t *fp;

        fp = ngx_http_xngin_h2fp_get(r->connection);
        if (fp && fp->len) {
            ngx_xnap_wbuf_kv_str(wb, "h2-fp", fp->data, fp->len);
        }

        fp = ngx_http_xngin_h3fp_get(r->connection);
        if (fp && fp->len) {
            if (slim < XNGIN_NOTIFY_NO_H3FP) {
                ngx_xnap_wbuf_kv_str(wb, "h3-fp", fp->data, fp->len);
            } else {
                h3fp_dropped = 1;
            }
        }

        fp = ngx_http_xngin_ja4t_get(r->connection);
        if (fp && fp->len) {
            ngx_xnap_wbuf_kv_str(wb, "ja4t", fp->data, fp->len);
        }
    }

    /* fp-skipped: fingerprints the operator asked for that could not
       be produced (capture window overflow, CH over the cap, a
       shadowed msg cb under QUIC openssl-compat, or a request that
       came before what the fingerprint is taken from: 0-RTT data, h3
       SETTINGS still missing) — lets the agent distinguish "absent"
       from "lost" */
    {
        u_char                     skb[64], *e = skb;
        ngx_http_xngin_hello_t    *hello = NULL;
        static const struct {
            ngx_uint_t  bit;
            ngx_str_t   name;
        } skips[] = {
            { XFP_SKIP_CH,      ngx_string("ch-raw") },
            { XFP_SKIP_JA4,     ngx_string("ja4") },
            { XFP_SKIP_JA4L,    ngx_string("ja4l") },
            { XFP_SKIP_QUIC_TP, ngx_string("quic-tp") },
        };
        ngx_uint_t                 i, skip, h2_lost = 0;

#if (NGX_SSL)
        hello = ngx_http_xngin_tls_hello(r->connection);
#endif
        if (hello && hello->tlsfp) {
            skip = hello->fp_skip;

            if (hello->ja4l.len == 0) {
                /* computed at the client's Finished, which a 0-RTT
                   request precedes */
                skip |= XFP_SKIP_JA4L;
            }

            for (i = 0; i < 4; i++) {
                if (skip & skips[i].bit) {
                    if (e != skb) {
                        *e++ = ',';
                    }
                    e = ngx_cpymem(e, skips[i].name.data,
                                   skips[i].name.len);
                }
            }
        }
        if (hello && hello->h2fp
            && r->http_version == NGX_HTTP_VERSION_20
            && ngx_http_xngin_h2fp_get(r->connection) == NULL)
        {
            /* no tee, for the whole connection: accepted 0-RTT over TCP
               delivers the preface before the Finished installs it */
            h2_lost = 1;
        }
        if (h2_lost || ngx_http_xngin_h2fp_skipped(r->connection)) {
            if (e != skb) {
                *e++ = ',';
            }
            e = ngx_cpymem(e, "h2-fp", 5);
        }
        if (h3fp_dropped || ngx_http_xngin_h3fp_skipped(r->connection)) {
            if (e != skb) {
                *e++ = ',';
            }
            e = ngx_cpymem(e, "h3-fp", 5);
        }
        if (e != skb) {
            ngx_xnap_wbuf_kv_str(wb, "fp-skipped", skb, e - skb);
        }
    }

    /* JA4H: per-request HTTP fingerprint — computed once per request
       (cached on ctx); the request-level counterpart of the conn-level
       h2/h3 fps.  Only xngin_ja4h_inspect on puts it in the NOTIFY;
       $xngin_ja4h still computes on read */
    if (ctx && lcf->ja4h_inspect) {
        ngx_http_xngin_req_ja4h(r, ctx);
        if (ctx->ja4h.len) {
            ngx_xnap_wbuf_kv_str(wb, "ja4h", ctx->ja4h.data,
                                 ctx->ja4h.len);
            if (!slim && ctx->ja4h_raw.len) {
                ngx_xnap_wbuf_kv_str(wb, "ja4h-raw",
                                     ctx->ja4h_raw.data,
                                     ctx->ja4h_raw.len);
            }
        }
    }

    /* request-id: shared NOTIFY correlation id — nginx>=1.31 generates
       $request_id lazily, so we synthesize conn number + per-worker seq
       and mint it once per request: retries and sequential steps re-emit
       the stored id (SPEC: the id identifies the request) */
    {
        static ngx_uint_t seq;

        if (ctx) {
            if (ctx->request_id.data == NULL) {
                ctx->request_id.data = ngx_pnalloc(r->pool, 32);
                if (ctx->request_id.data) {
                    ctx->request_id.len
                        = ngx_snprintf(ctx->request_id.data, 32, "%uA-%ui",
                                       r->connection->number, ++seq)
                          - ctx->request_id.data;
                }
            }
            if (ctx->request_id.len) {
                ngx_xnap_wbuf_kv_str(wb, "request-id",
                                     ctx->request_id.data,
                                     ctx->request_id.len);
            }
        }
    }

    if (r->headers_in.content_length_n > 0) {
        ngx_xnap_wbuf_kv_uint(wb, "body-len",
                              (uint64_t) r->headers_in.content_length_n);
    }

    {
        unsigned has_body;

        has_body = ctx->body_stream || ngx_http_xngin_body_present(r);

        if (lcf->body_inspect
            && (r->headers_in.content_length_n > (off_t) lcf->body_max
                || ((r->headers_in.content_length_n > 0
                     || r->headers_in.chunked)
                    && !has_body)
                || (!ctx->body_stream && has_body
                    && ngx_http_xngin_body_partial(r))))
        {
            /* body exists but was not — or will not be — captured in
               full: over the capture cap, not captured at all, or only
               the prefix of a read nginx failed.  The body_stream
               clause relies on r->ctx being zeroed on an internal
               redirect: a hop starts with body_stream 0, so a partial
               body is flagged there; keeping ctx across redirects
               would silently drop that flag */
            ngx_xnap_wbuf_kv_bool(wb, "body-truncated", 1);
        }
    }

    /* operator-configured variable forwarding */
    if (ngx_http_xngin_emit_vars(r, ctx, wb, lcf) != NGX_OK || wb->err) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* off_t, not size_t: a file extent past 4 GiB must not wrap on a
   32-bit build before send_body caps it at body_max */
static off_t
ngx_http_xngin_body_chain_size(ngx_http_request_t *r)
{
    off_t         size = 0;
    ngx_chain_t  *cl;

    for (cl = ngx_http_xngin_body_chain(r); cl; cl = cl->next) {
        if (cl->buf == NULL) {
            continue;
        }
        if (cl->buf->in_file) {
            size += cl->buf->file_last - cl->buf->file_pos;

        } else if (cl->buf->pos != NULL && cl->buf->last != NULL) {
            /* a data-less special buf (the terminal last_buf of a
               chunked or Content-Length: 0 body) has NULL pointers:
               zero bytes, no subtraction */
            size += cl->buf->last - cl->buf->pos;
        }
    }

    return size;
}


/* the body from its start: rb->bufs, never rb->buf.  After a failed
   read or an unbuffered upstream send rb->buf holds raw wire bytes:
   chunk framing, data never decoded, a pipelined request.
   Unbuffered (proxy_request_buffering off), the upstream takes
   rb->bufs piece by piece as it reads, and a read that fails or a
   send that fails leaves whatever piece came last: never known to be
   the start, so no body.  request_body_no_buffering marks that only
   until the next read call (an error_page target's proxy resets it);
   reading_body stays set until the unbuffered read completes.  After
   a spill nginx moves rb->bufs into the
   temp file and empties it; only a save that completes links the
   file back in front.  A failed read, or a failed final write, leaves
   just the chunks saved since the spill: not the start, so no body.
   A replacement the module installed is the whole body, whatever the
   read that came before left in the flags */
static ngx_chain_t *
ngx_http_xngin_body_chain(ngx_http_request_t *r)
{
    ngx_http_request_body_t *rb = r->request_body;

    if (rb == NULL) {
        return NULL;
    }

    if (ngx_http_xngin_body_replaced(rb)) {
        return rb->bufs;
    }

    if (r->request_body_no_buffering || r->main->reading_body) {
        return NULL;
    }

    if (rb->temp_file && rb->temp_file->file.offset > 0
        && !(rb->bufs && rb->bufs->buf && rb->bufs->buf->in_file))
    {
        return NULL;
    }

    return rb->bufs;
}


/* the body read stopped part-way: nginx failed it (bad chunk 400,
   client_max_body_size 413) and error_page kept the request alive.
   rb->bufs then holds only what was saved so far (after a spill: not
   the start, see body_chain); nginx itself treats a body as read once
   rest is 0 and the last buf saved.  The save filter sets last_saved
   before it links that buf, so a link allocation failing there (500)
   leaves an in-memory chain without its end: a complete in-memory
   chain ends with last_buf, a complete spilled one starts with the
   file buf */
static ngx_int_t
ngx_http_xngin_body_partial(ngx_http_request_t *r)
{
    ngx_http_request_body_t *rb = r->request_body;
    ngx_chain_t             *cl;

    if (rb == NULL || ngx_http_xngin_body_replaced(rb)) {
        return 0;
    }

    if (rb->rest != 0 || !rb->last_saved) {
        return 1;
    }

    if (rb->bufs == NULL || rb->bufs->buf == NULL
        || rb->bufs->buf->in_file)
    {
        return 0;
    }

    for (cl = rb->bufs; cl->next; cl = cl->next) { /* void */ }

    return cl->buf == NULL || !cl->buf->last_buf;
}


/* rb->bufs is the replacement apply_req_body installed: the buf with
   the module's tag.  The tag lives on the buf, not in r->ctx, which an
   internal redirect zeroes.  Nothing is ever linked behind it: the
   request body filter drops what a read still delivers */
static ngx_uint_t
ngx_http_xngin_body_replaced(ngx_http_request_body_t *rb)
{
    return rb->bufs && rb->bufs->buf
           && rb->bufs->buf->tag == (ngx_buf_tag_t) &ngx_http_xngin_module;
}


/* a body to frame: saved bytes, or a chunked body read in full that
   turned out empty.  For the latter only nginx's own proof counts, the
   saved terminal last_buf: a chain an unbuffered upstream took away
   (rb->bufs NULL) is no empty body.  The NOTIFY then says HAS_BODY
   and an empty LAST ends the stream, so the agent sees the whole,
   empty, body rather than body-truncated.  Content-Length: 0 keeps
   its headers-only NOTIFY.  Under client_body_in_file_only nginx and
   Angie create the temp file for an empty body but write nothing: the
   terminal last_buf stays in rb->bufs and no file buf is linked.
   freenginx writes that last_buf (zero bytes) and frees the chain:
   rb->bufs NULL, and the proof is the empty temp file, which only a
   buffered save that reached its last_buf leaves (an unbuffered read
   never writes one, a spill leaves bytes in it) */
static ngx_uint_t
ngx_http_xngin_body_present(ngx_http_request_t *r)
{
    ngx_http_request_body_t *rb = r->request_body;

    if (ngx_http_xngin_body_chain_size(r) != 0) {
        return 1;
    }

    if (!r->headers_in.chunked || ngx_http_xngin_body_partial(r)) {
        return 0;
    }

    if (ngx_http_xngin_body_chain(r) != NULL) {
        return 1;
    }

    return rb != NULL && rb->bufs == NULL
           && !r->request_body_no_buffering && !r->main->reading_body
           && rb->temp_file != NULL && rb->temp_file->file.offset == 0;
}


ngx_int_t
ngx_http_xngin_send_body(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_loc_conf_t   *lcf;
    ngx_chain_t                 *cl;
    off_t                        size, fsize;
    size_t                       chunk_max, n, flen, remaining;
    ssize_t                      nrd;
    u_char                      *pos, *last;
    uint32_t                     flags;
    unsigned                     trunc = 0;

    /* count bytes so LAST lands on the final chunk */
    size = ngx_http_xngin_body_chain_size(r);

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    if (size > (off_t) lcf->body_max) {
        /* buffered read ran past the cap (client_body_buffer_size was
           raised above body_max): ship the prefix, flag it truncated */
        trunc = 1;
        remaining = lcf->body_max;

    } else {
        remaining = (size_t) size;
    }

    if (ngx_http_xngin_body_partial(r)) {
        /* error_page hop after a failed read: the prefix is all there
           is, and the agent must not take it for the whole body */
        trunc = 1;
    }

    if (remaining == 0) {
        /* an empty chunked body, or xngin_body_max 0: the NOTIFY said
           HAS_BODY, so the stream still ends with an empty LAST
           (TRUNCATED under the zero cap), as streamed */
        if (ngx_http_xngin_conn_queue(ctx->conn, XNAP_FRAME_BODY,
                                      XNAP_FL_BODY_LAST
                                      | (trunc ? XNAP_FL_BODY_TRUNCATED
                                               : 0),
                                      ctx->stream_id, ctx->frame_id,
                                      NULL, 0)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        /* the id is used only once the frame is queued: the caller's
           ABORT takes the next one, with no gap (SPEC 3.4) */
        ctx->frame_id++;
        return NGX_OK;
    }

    /* frame payload must fit the negotiated max-frame-size */
    chunk_max = ngx_http_xngin_chunk_max(ctx->conn);

    for (cl = ngx_http_xngin_body_chain(r); cl && remaining;
         cl = cl->next)
    {
        if (cl->buf == NULL) {
            continue;
        }

        pos = cl->buf->pos;
        last = cl->buf->last;

        if (cl->buf->in_file) {
            /* client_body_in_file_only: the body lives in a temp file —
               read the window back (bounded by remaining/body_max) so
               the agent sees the same bytes a memory buffer would carry */
            fsize = cl->buf->file_last - cl->buf->file_pos;
            flen = (fsize > (off_t) remaining) ? remaining
                                               : (size_t) fsize;
            pos = ngx_pnalloc(r->pool, flen ? flen : 1);
            if (pos == NULL) {
                return NGX_ERROR;
            }
            /* read on until the window is in: a read can come back
               short.  An error, or the file ending early, fails the
               send: the caller aborts the announced stream */
            for (n = 0; n < flen; n += nrd) {
                nrd = ngx_read_file(cl->buf->file, pos + n, flen - n,
                                    cl->buf->file_pos + (off_t) n);
                if (nrd == NGX_ERROR || nrd == 0) {
                    if (nrd == 0) {
                        ngx_log_error(NGX_LOG_ALERT, r->connection->log,
                                      0, "xngin: request body file \"%V\" "
                                      "ended at %O of %O",
                                      &cl->buf->file->name,
                                      cl->buf->file_pos + (off_t) n,
                                      cl->buf->file_pos + (off_t) flen);
                    }
                    return NGX_ERROR;
                }
            }
            last = pos + flen;
        }

        if (pos == NULL || pos >= last) {
            continue;
        }

        while (pos < last && remaining) {
            n = last - pos;
            if (n > chunk_max) {
                n = chunk_max;
            }
            if (n > remaining) {
                n = remaining;
            }
            remaining -= n;
            flags = remaining ? 0
                              : (XNAP_FL_BODY_LAST
                                 | (trunc ? XNAP_FL_BODY_TRUNCATED : 0));

            if (ngx_http_xngin_conn_queue_ref(ctx->conn, XNAP_FRAME_BODY,
                                              flags, ctx->stream_id,
                                              ctx->frame_id, pos, n,
                                              r->pool)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
            ctx->frame_id++;
            pos += n;
        }
    }

    return NGX_OK;
}


/* upper bound for a headers KVL emit_headers encodes with the same
   "coding": only what it puts on the wire — an excluded header would
   size (and charge to the send queue) a pkt far over the encoded
   frame */
size_t
ngx_http_xngin_headers_bound(ngx_list_t *list,
    ngx_http_xngin_loc_conf_t *lcf, ngx_uint_t coding)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;
    size_t            bound = 0;

    part = &list->part;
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
        if (!ngx_http_xngin_hdr_sent(lcf, &h[i], coding)) {
            continue;
        }
        bound += h[i].key.len + h[i].value.len + 24;
    }

    return bound;
}


/* upper bound for the encoded NOTIFY payload — cheap over-estimate so
   the frame can be encoded straight into a send pkt without a staging
   copy; a miss just falls back to the pool wbuf + copy path.
   *slimmable (may be NULL) gets the raw bytes of the optional bulk
   fields a slim NOTIFY drops (ch-raw, quic-tp, ja4h-raw): only those
   the full encode emits and the bound counts, so it is a lower bound
   for what slim saves and bound - *slimmable still bounds the slim
   NOTIFY.  "resp" sizes the request part of the http-response NOTIFY
   instead (resp_notify_bound adds its "headers"): its uri is the
   original request target, its "req-headers" are filtered without
   the content-encoding exemption, and it has no ja4h.  The xngin_var
   values come from ctx->vars_vals, which vars_prepare filled */
size_t
ngx_http_xngin_notify_bound(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    size_t *slimmable, ngx_uint_t resp)
{
    ngx_uint_t                 i;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_xngin_named_cv_t *v;
    ngx_str_t                 *vals, host;
    size_t                     bound = 1024;   /* fixed fields + TLS strings */
    size_t                     opt = 0;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    /* xngin_var values at their real size (a value has no length
       cap), from the dispatch's snapshot (vars_prepare) */
    vals = ctx ? ctx->vars_vals : NULL;
    if (vals) {
        v = lcf->vars->elts;
        for (i = 0; i < lcf->vars->nelts; i++) {
            bound += v[i].name.len + vals[i].len + 24;
        }
    }

    /* the uri each encoder emits: build_notify the effective one
       (escaped as proxy_pass does) on a subrequest, after an internal
       redirect, or after a rewrite that cleared valid_unparsed_uri
       (set $args, req-uri/req-args); resp_notify always the original
       target */
    if (!resp && (r != r->main || r->internal || !r->valid_unparsed_uri)) {
        bound += r->uri.len
                 + 2 * ngx_escape_uri(NULL, r->uri.data, r->uri.len,
                                      NGX_ESCAPE_URI)
                 + 1 + r->args.len;
    } else {
        bound += r->unparsed_uri.len;
    }
    ngx_http_xngin_routed_host(r, &host);
    bound += r->method_name.len + r->schema.len + host.len;

    bound += ngx_http_xngin_headers_bound(&r->headers_in.headers, lcf,
                 resp ? 0 : ngx_http_xngin_req_hdr_coding(lcf));

#if (NGX_SSL)
    if (r->connection->ssl) {
        ngx_http_xngin_hello_t *hello;

        bound += 256;   /* tls-version / sni / alpn strings */

        hello = ngx_http_xngin_tls_hello(r->connection);
        if (hello) {
            /* ja4 and ja4one are 36 bytes each: counted whether or not
               they are computed yet, so the bound computes neither */
            bound += 2 * 36 + hello->ja4l.len
                     + hello->ch_raw.len
                     + hello->quic_tp.len + hello->quic_tps.len;

            if (hello->tlsfp) {
                opt += hello->ch_raw.len + hello->quic_tp.len;
            }
        }
    }
#endif

    /* conn-level fingerprints at their real size — the old flat slack
       undercounted ja4h-raw, which re-emits every header name, every
       cookie name, and every cookie name=value pair */
    {
        ngx_str_t *fp;

        fp = ngx_http_xngin_h2fp_get(r->connection);
        if (fp) {
            bound += fp->len;
        }
        fp = ngx_http_xngin_h3fp_get(r->connection);
        if (fp) {
            bound += fp->len;
        }
        fp = ngx_http_xngin_ja4t_get(r->connection);
        if (fp) {
            bound += fp->len;
        }
    }

    /* resp_notify never emits ja4h/ja4h-raw: no JA4H just to size them */
    if (!resp && ctx && lcf->ja4h_inspect) {
        ngx_http_xngin_req_ja4h(r, ctx);
        bound += ctx->ja4h.len + ctx->ja4h_raw.len;

        if (ctx->ja4h.len) {
            opt += ctx->ja4h_raw.len;
        }
    }

    bound += 512;   /* kv name/type/len overhead */

    if (slimmable) {
        *slimmable = opt;
    }

    return bound;
}


/* ---------- streaming request-body dispatch ---------- */

/*
 * Chained into ngx_http_top_request_body_filter (nginx >= 1.28).  Each
 * call hands us the body bytes nginx just read; while ctx->body_stream
 * is set we forward them as BODY frames on the already-open stream, so
 * the agent sees the request body as it arrives instead of after the
 * whole upload is buffered.  In single-buf mode the in-memory regions
 * are stable (rb->buf is sized for the whole body and never recycled;
 * the preread chunk lives in the connection's header_in buffer), so the
 * frames borrow them; otherwise the chunks may be recycled after we
 * return and we fall back to copying into send pkts.
 */

static ngx_http_request_body_filter_pt ngx_http_xngin_next_body_filter;


/*
 * a BODY frame could not be queued on the live conn (no memory): the
 * agent would judge a body with a hole in it, the next chunk taking the
 * lost frame's place.  End the stream now: free the slot and ABORT it,
 * queued and flushed on the posted event (this runs inside the request
 * body filter, and a failing write would close the conn and fail its
 * other streams from here), or reset the conn when the ABORT cannot be
 * queued either.  A blocking step is then resolved by body_post under
 * the fail policy, as for a conn lost mid-upload; an async step has
 * nothing left to resolve.  The response side does the same
 * (resp_stream_lost)
 */
static void
ngx_http_xngin_req_stream_lost(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_conn_t  *conn = ctx->conn;

    if (ctx->stream_async && ctx->atimer && ctx->atimer->timer_set) {
        ngx_del_timer(ctx->atimer);
    }

    ngx_http_xngin_stream_del(conn, ctx->stream_id);
    ctx->conn = NULL;
    ngx_http_xngin_stream_abort(conn, XNAP_FRAME_ABORT, ctx->stream_id,
                                &ctx->frame_id, 0);

    ctx->body_stream = 0;

    if (ctx->stream_async) {
        ctx->stream_async = 0;
        return;
    }

    ctx->stream_failed = 1;
}


static ngx_int_t
ngx_http_xngin_request_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_int_t                  qrc;
    ngx_chain_t               *cl;
    ngx_buf_t                 *b;
    ngx_http_xngin_ctx_t      *ctx;
    ngx_http_xngin_conn_t     *conn;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_request_body_t   *rb;
    size_t                     chunk_max, n, want, give, avail;
    u_char                    *pos;
    uint32_t                   flags;
    int64_t                    t0;
    unsigned                   last, over, qfail;

    rb = r->request_body;

    if (rb && ngx_http_xngin_body_replaced(rb)) {
        /* the replacement is the whole body: what a read of the
           original still delivers is consumed here, never saved behind
           it.  apply_req_body stops such reads; this keeps rb->bufs
           the replacement alone should one run anyway */
        for (cl = in; cl; cl = cl->next) {
            b = cl->buf;
            if (b->last_buf) {
                rb->last_saved = 1;
            }
            if (b->in_file) {
                b->file_pos = b->file_last;
            }
            b->pos = b->last;
        }

        return NGX_OK;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);
    if (ctx == NULL || !ctx->body_track) {
        return ngx_http_xngin_next_body_filter(r, in);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    /*
     * Inspect BEFORE handing "in" to the save filter: when rb->buf
     * fills and spills to a temp file, ngx_http_request_body_save_filter
     * marks every buf written (pos = last) — after it runs, the bytes
     * are gone from the chain.  Count and stream first; on the 413
     * path the read is being failed anyway, so the save filter is
     * skipped entirely.
     */
    if (lcf->body_uninspect == XNAP_BODYUNSPEC_DENY) {
        /* bodies with a declared length >cap never get here (refused
           in the phase handler); chunked/undeclared lengths can only
           be caught mid-read, so count what actually arrives and fail
           the read like client_max_body_size does */
        for (cl = in; cl; cl = cl->next) {
            b = cl->buf;
            if (b) {
                ctx->body_seen += b->last - b->pos;
            }
        }

        if (ctx->body_seen > lcf->body_max) {
            ctx->body_track = 0;
            ctx->body_capped = 1;

            /* tear down the verdict wait now — the request is being
               finalized out from under the normal resume path.  An
               async step is DONE but its stream still owes the LAST
               it will never get: ABORT it as well */
            ngx_http_xngin_unpark(ctx);
            if (ctx->timer && ctx->timer->timer_set) {
                ngx_del_timer(ctx->timer);
            }
            if (ctx->conn
                && (ctx->state == XNAP_ST_SENT
                    || (ctx->async && ctx->body_stream)))
            {
                ngx_http_xngin_conn_t *conn = ctx->conn;
                ngx_http_xngin_stream_del(conn, ctx->stream_id);
                ctx->conn = NULL;
                ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                       ctx->stream_id, ctx->frame_id++,
                                       NULL, 0);
            }
            ctx->body_stream = 0;
            ctx->state = XNAP_ST_DONE;
            ctx->status = NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
            ctx->own_resp = 1;
            /* not the answer an allow (or a deny) stashed meanwhile
               described */
            ngx_http_xngin_own_answer_strip(r, ctx, ctx->status);
            if (ctx->counted) {
                r->main->count--;
                ctx->counted = 0;
            }

            /* the client may keep uploading past the refusal */
            r->lingering_close = 1;
            return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
        }
    }

    conn = (ctx->body_stream) ? ctx->conn : NULL;
    if (conn == NULL) {
        /* no streaming (or stream_failed): drain via the save filter */
        return ngx_http_xngin_next_body_filter(r, in);
    }

    chunk_max = ngx_http_xngin_chunk_max(conn);
    qfail = 0;

    t0 = ngx_http_xngin_t0();

    for (cl = in; cl && ctx->body_stream; cl = cl->next) {
        b = cl->buf;
        if (b == NULL || b->in_file) {
            continue;
        }

        last = b->last_buf && cl->next == NULL;
        pos = b->pos;

        if (pos == b->last) {
            if (last) {
                /* empty final buf: zero-length BODY carries LAST */
                if (ngx_http_xngin_conn_queue(conn, XNAP_FRAME_BODY,
                                              XNAP_FL_BODY_LAST,
                                              ctx->stream_id,
                                              ctx->frame_id, NULL, 0)
                    != NGX_OK)
                {
                    qfail = 1;
                    goto done;
                }
                ctx->frame_id++;
                ctx->body_stream = 0;
            }
            continue;
        }

        while (pos < b->last) {
            /* xngin_body_uninspectable=pass: forward at most body_max
               bytes, then close the stream truncated */
            avail = (lcf->body_max > ctx->body_fwd)
                    ? lcf->body_max - ctx->body_fwd : 0;

            want = b->last - pos;
            give = (avail < chunk_max) ? avail : chunk_max;
            n = (want < give) ? want : give;

            /* cap — not max-frame-size — bound the frame and data
               remains: this is the last frame the agent gets */
            over = want > give && give == avail;

            flags = over ? (XNAP_FL_BODY_LAST | XNAP_FL_BODY_TRUNCATED)
                         : ((last && pos + n == b->last)
                            ? XNAP_FL_BODY_LAST : 0);

            if (r->request_body_in_single_buf) {
                qrc = ngx_http_xngin_conn_queue_ref(
                    conn, XNAP_FRAME_BODY, flags, ctx->stream_id,
                    ctx->frame_id, pos, n, r->pool);
            } else {
                /* read buffer may be recycled mid-upload: copy */
                qrc = ngx_http_xngin_conn_queue(
                    conn, XNAP_FRAME_BODY, flags, ctx->stream_id,
                    ctx->frame_id, pos, n);
            }

            if (qrc != NGX_OK) {
                qfail = 1;
                goto done;
            }

            /* the id is used only once the frame is queued: a later
               ABORT takes the next one, with no gap (SPEC 3.4) */
            ctx->frame_id++;
            ctx->body_fwd += n;
            pos += n;

            if (flags & XNAP_FL_BODY_LAST) {
                ctx->body_stream = 0;
                if (flags & XNAP_FL_BODY_TRUNCATED) {
                    ctx->body_capped = 1;
                }
                break;
            }
        }
    }

done:

    if (qfail && ctx->conn == conn) {
        /* a lost frame, blocking or async step alike: no later BODY
           or LAST may go out on the stream */
        ngx_http_xngin_req_stream_lost(ctx);

    } else if (!ctx->body_stream && ctx->stream_async && ctx->conn == conn
               && ctx->state == XNAP_ST_DONE)
    {
        /* an async stream got its LAST: the agent's answer is due
           from now on */
        ngx_http_xngin_async_arm(r, ctx, ctx->atimeout);
    }

    if (t0) {
        ctx->enc_us += ngx_http_xngin_now_us() - t0;
    }

    t0 = ngx_http_xngin_t0();
    ngx_http_xngin_conn_post(conn);
    if (t0) {
        ctx->sys_us += ngx_http_xngin_now_us() - t0;
    }

    return ngx_http_xngin_next_body_filter(r, in);
}


void
ngx_http_xngin_stream_filter_init(void)
{
    ngx_http_xngin_next_body_filter = ngx_http_top_request_body_filter;
    ngx_http_top_request_body_filter = ngx_http_xngin_request_body_filter;
}


/* ---------- dispatch ---------- */

static ngx_inline size_t
ngx_http_xngin_frame_hdr_len(uint64_t sid, uint64_t fid)
{
    return 1 + 4 + ngx_xnap_varint_len(sid) + ngx_xnap_varint_len(fid);
}


/* receivers MUST reject frames over the negotiated max-frame-size —
   an over-cap NOTIFY kills the agent conn and every co-tenant stream
   on it, so a frame that doesn't fit is never emitted at all */
ngx_int_t
ngx_http_xngin_frame_fits(ngx_http_xngin_conn_t *conn, uint64_t sid,
    uint64_t fid, size_t payload_len)
{
    return (ngx_http_xngin_frame_hdr_len(sid, fid) + payload_len
            <= conn->max_frame) ? NGX_OK : NGX_ERROR;
}


/* once per over-cap NOTIFY, whatever xngin_head_uninspectable did:
   the info line (pre-trim frame size, the conn's cap, what happened),
   the group's head_oversize counter and $xngin_error */
static void
ngx_http_xngin_head_note(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_group_t *g, ngx_http_xngin_conn_t *conn, size_t len,
    const char *what)
{
    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "xngin: request NOTIFY frame of %uz bytes is over the "
                  "max-frame-size %uz of agent \"%V\" in group \"%V\", "
                  "%s",
                  ngx_http_xngin_frame_hdr_len(ctx->stream_id, ctx->frame_id)
                  + len,
                  conn->max_frame, &conn->agent->url_text, &g->name, what);

    (void) ngx_http_xngin_stat_inc(&g->stats->head_oversize);

    ngx_str_set(&ctx->error, "head-oversize");
}


/*
 * The NOTIFY is still over the picked conn's negotiated max-frame-size
 * after the slim drops: it is never sent (the agent would kill the conn
 * and every stream on it), and xngin_head_uninspectable decides what
 * happens to the request, not xngin_fail — the caller applies it on
 * NGX_DECLINED.  An agent that lowers its max-frame-size turns ordinary
 * heads into these, so the info line (client-triggered, like nginx's
 * own header-size errors) names the conn's cap
 */
static ngx_int_t
ngx_http_xngin_head_oversize(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf,
    ngx_http_xngin_group_t *g, ngx_http_xngin_conn_t *conn, size_t len,
    unsigned nomem)
{
    const char  *what;

    /* trim gets here once every droppable header is dropped, or with
       no memory to trim (nomem): the request is denied either way */
    if (nomem) {
        what = ctx->async
               ? "async step shed, no memory to trim "
                 "(xngin_head_uninspectable trim)"
               : "request denied, no memory to trim "
                 "(xngin_head_uninspectable trim)";

    } else if (ctx->async) {
        what = (lcf->head_uninspect == XNAP_HEADUNSPEC_TRIM)
               ? "async step shed, still over with every droppable "
                 "header dropped (xngin_head_uninspectable trim)"
               : "async step shed";

    } else if (lcf->head_uninspect == XNAP_HEADUNSPEC_PASS) {
        what = "step passed uninspected (xngin_head_uninspectable pass)";

    } else if (lcf->head_uninspect == XNAP_HEADUNSPEC_TRIM) {
        what = "request denied, still over with every droppable header "
               "dropped (xngin_head_uninspectable trim)";

    } else {
        what = "request denied (xngin_head_uninspectable deny)";
    }

    ngx_http_xngin_head_note(r, ctx, g, conn, len, what);

    ctx->cache_status = XNAP_CACHE_BYPASS;

    /* no stream was added (see failed: in dispatch) */
    ctx->conn = NULL;
    return NGX_DECLINED;
}


/* one droppable "headers" entry of a NOTIFY head_trim shrinks */
typedef struct {
    ngx_table_elt_t  *h;
    ngx_uint_t        pos;     /* list-order index: the skip mask slot */
    ngx_uint_t        name;    /* same number for the same lower-cased
                                  name: listed once in headers-dropped */
    size_t            enc;     /* encoded entry bytes */
} ngx_http_xngin_trim_ent_t;


static int ngx_libc_cdecl
ngx_http_xngin_trim_name_cmp(const void *one, const void *two)
{
    ngx_table_elt_t  *a = ((const ngx_http_xngin_trim_ent_t *) one)->h;
    ngx_table_elt_t  *b = ((const ngx_http_xngin_trim_ent_t *) two)->h;
    ngx_int_t         rc;

    rc = ngx_strncasecmp(a->key.data, b->key.data,
                         ngx_min(a->key.len, b->key.len));
    if (rc) {
        return rc < 0 ? -1 : 1;
    }

    return (a->key.len > b->key.len) - (a->key.len < b->key.len);
}


/* largest encoded entry first; equal sizes in list order */
static int ngx_libc_cdecl
ngx_http_xngin_trim_size_cmp(const void *one, const void *two)
{
    const ngx_http_xngin_trim_ent_t  *a = one;
    const ngx_http_xngin_trim_ent_t  *b = two;

    if (a->enc != b->enc) {
        return a->enc > b->enc ? -1 : 1;
    }

    return (a->pos > b->pos) - (a->pos < b->pos);
}


/*
 * xngin_head_uninspectable trim: the slim NOTIFY in *wb is still over
 * the conn's frame cap.  Drop whole "headers" entries, largest encoded
 * entry first, one at a time, until it fits.  Each drop also lists its
 * name (once per name) in headers-dropped, so a long name with a short
 * value saves little: the drops are counted one by one, never picked
 * in one pass.  Not candidates: entries the filters never encode, and
 * under body inspection the headers the agent reads the BODY frames by
 * (trim_candidate).  A re-encode runs only once the drops so far could
 * possibly fit: the length lower bound counts the dropped entries
 * whole (the KVL length varint shrinks by at most 4 bytes) and the
 * added fields and names at their minimum.  The re-encode reuses
 * *wb's memory.  NGX_OK: *wb holds a NOTIFY that fits; NGX_DECLINED:
 * still over with every candidate dropped; NGX_ERROR: no memory (the
 * caller denies both, each with its own info line).  The head_trim
 * fault site fails the allocations
 */
static ngx_int_t
ngx_http_xngin_head_trim(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf, ngx_http_xngin_group_t *g,
    ngx_http_xngin_conn_t *conn, ngx_xnap_wbuf_t *wb, unsigned slim)
{
    size_t                       len, room, saved, cost, names_len;
    u_char                      *p, *named;
    u_char                       what[NGX_INT_T_LEN
                                      + sizeof(" " XNGIN_TRIM_FITS)];
    ngx_uint_t                   i, k, n, total, cand, coding;
    ngx_list_part_t             *part;
    ngx_table_elt_t             *h;
    ngx_http_xngin_trim_ent_t   *ents;
    ngx_http_xngin_hdr_trim_t    trim;

    coding = ngx_http_xngin_req_hdr_coding(lcf);

    /* count the list elements (the mask) and the candidates */
    total = 0;
    cand = 0;
    names_len = 0;

    part = &r->headers_in.headers.part;
    h = part->elts;

    for (i = 0; ; i++, total++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (ngx_http_xngin_trim_candidate(lcf, &h[i], coding)) {
            cand++;
            names_len += h[i].key.len + 1;
        }
    }

    if (cand == 0) {
        return NGX_DECLINED;
    }

    trim.skip = ngx_pcalloc(r->pool, total);
    ents = ngx_palloc(r->pool, cand * sizeof(ngx_http_xngin_trim_ent_t));
    named = ngx_pcalloc(r->pool, cand);
    trim.dropped.data = ngx_pnalloc(r->pool, names_len);
    if (XNGIN_FAULT_HIT(HEAD_TRIM, 0)
        || trim.skip == NULL || ents == NULL || named == NULL
        || trim.dropped.data == NULL)
    {
        return NGX_ERROR;
    }
    trim.dropped.len = 0;

    part = &r->headers_in.headers.part;
    h = part->elts;
    k = 0;

    for (i = 0, n = 0; ; i++, n++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (!ngx_http_xngin_trim_candidate(lcf, &h[i], coding)) {
            continue;
        }

        ents[k].h = &h[i];
        ents[k].pos = n;
        ents[k].enc = ngx_http_xngin_hdr_entry_len(&h[i]);
        k++;
    }

    /* number the names in name order (equal caseless names share
       one), then put the entries in drop order: pos keeps the mask
       slot whatever the order */
    ngx_qsort(ents, cand, sizeof(ngx_http_xngin_trim_ent_t),
              ngx_http_xngin_trim_name_cmp);

    for (k = 0, n = 0; k < cand; k++) {
        if (k && ngx_http_xngin_trim_name_cmp(&ents[k - 1], &ents[k])) {
            n++;
        }
        ents[k].name = n;
    }

    ngx_qsort(ents, cand, sizeof(ngx_http_xngin_trim_ent_t),
              ngx_http_xngin_trim_size_cmp);

    len = wb->pos - wb->start;
    room = conn->max_frame
           - ngx_http_xngin_frame_hdr_len(ctx->stream_id, ctx->frame_id);

    /* headers-truncated (name length, name, TRUE type byte) and
       headers-dropped before the names (name length, name, STR type
       byte, a one-byte value length) */
    cost = (1 + sizeof(XNGIN_HDRS_TRUNCATED) - 1 + 1)
           + (1 + sizeof(XNGIN_HDRS_DROPPED) - 1 + 1 + 1);
    saved = 0;
    p = trim.dropped.data;

    for (k = 0; k < cand; k++) {
        trim.skip[ents[k].pos] = 1;
        saved += ents[k].enc;

        if (!named[ents[k].name]) {
            named[ents[k].name] = 1;
            if (p != trim.dropped.data) {
                *p++ = ',';
                cost++;
            }
            ngx_strlow(p, ents[k].h->key.data, ents[k].h->key.len);
            p += ents[k].h->key.len;
            cost += ents[k].h->key.len;
        }

        trim.dropped.len = p - trim.dropped.data;

        if (len + cost > room + saved + 4) {
            continue;   /* cannot fit yet: no re-encode */
        }

        wb->pos = wb->start;
        wb->err = 0;
        if (ngx_http_xngin_build_notify(r, ctx, wb, slim, &trim) != NGX_OK) {
            return NGX_ERROR;
        }

        if (ngx_http_xngin_frame_fits(conn, ctx->stream_id, ctx->frame_id,
                                      wb->pos - wb->start)
            == NGX_OK)
        {
            (void) ngx_snprintf(what, sizeof(what),
                                "%ui " XNGIN_TRIM_FITS "%Z", k + 1);
            ngx_http_xngin_head_note(r, ctx, g, conn, len, (char *) what);
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


ngx_int_t
ngx_http_xngin_dispatch(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_loc_conf_t  *lcf;
    ngx_xnap_wbuf_t             wb;
    ngx_http_xngin_conn_t      *conn;
    ngx_http_xngin_group_t     *g;
    ngx_xnap_pkt_t             *pkt;
    u_char                     *buf;
    size_t                      bound, opt;
    uint32_t                    flags = 0;
    ngx_int_t                   rc;
    int64_t                     t0, t1;
    unsigned                    has_body = 0;
    unsigned                    sent_notify = 0;
    unsigned                    slim;

    t0 = ngx_http_xngin_t0();

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    g = ngx_http_xngin_cur_step(lcf, ctx)->group;
    conn = ngx_http_xngin_pick(g, 0, r, 0);
    if (conn == NULL) {
        return NGX_BUSY;
    }

    /* an earlier async step's stream may still occupy its slot — only
       one (conn, sid) pair is tracked on ctx, so del it before
       overwriting: an orphaned slot points at the ctx after the
       request pool is gone (conn_free_worker/fail_streams UAF) */
    if (ctx->conn) {
        ngx_http_xngin_async_drop(ctx);
    }

    has_body = lcf->body_inspect
               && (ctx->body_stream || ngx_http_xngin_body_present(r));

    ctx->conn = conn;
    ctx->agent_name = conn->agent->url_text;
    /* a new stream owes no replacement: the VERDICT gate in conn.c
       must not take this stream's verdict for a second one.  A failed
       replacement (timeout, lost conn) leaves repl_wait set, but its
       committed decision fails the request closed, so no later step
       dispatches after it; this clear is defensive */
    ctx->repl_wait = 0;
    ctx->stream_id = conn->next_sid;
    conn->next_sid += 2;
    ctx->frame_id = 0;

    if (has_body) {
        flags |= XNAP_FL_NOTIFY_HAS_BODY;
    }
    if (ctx->async) {
        flags |= XNAP_FL_NOTIFY_ASYNC;
    }

    /* xngin_var values: evaluated once per dispatch, for the bound
       and every encode */
    if (ngx_http_xngin_vars_prepare(r, ctx) != NGX_OK) {
        goto failed;
    }

    /* fast path: encode the NOTIFY straight into a send pkt — no
       staging buffer, no payload memcpy.  Over the negotiated frame
       cap the optional bulk fields (ch-raw, ja4h-raw, quic-tp) are
       dropped and the slim NOTIFY goes into a new pkt; when those
       fields alone exceed the cap the full one can never fit, so
       slim is encoded straight away */
    bound = ngx_http_xngin_notify_bound(r, ctx, &opt, 0);
    slim = (ngx_http_xngin_frame_fits(conn, ctx->stream_id, ctx->frame_id,
                                      opt) != NGX_OK);
    if (slim) {
        bound -= opt;
    }

    for ( ;; ) {
        buf = ngx_http_xngin_conn_pkt_reserve(conn, bound, &pkt);
        if (buf == NULL) {
            break;
        }

        ngx_xnap_wbuf_init_fixed(&wb, buf, buf + bound);
        if (ngx_http_xngin_build_notify(r, ctx, &wb, slim, NULL) != NGX_OK) {
            /* bound miss or encode error — the pool path re-encodes */
            ngx_http_xngin_pkt_discard(conn, pkt);
            break;
        }

        if (ngx_http_xngin_frame_fits(conn, ctx->stream_id, ctx->frame_id,
                                      wb.pos - buf) == NGX_OK)
        {
            ngx_http_xngin_stream_add(conn, ctx->stream_id, ctx);

            rc = ngx_http_xngin_conn_pkt_commit(conn, pkt,
                        XNAP_FRAME_NOTIFY, flags,
                        ctx->stream_id, ctx->frame_id++,
                        wb.pos - buf);
            if (rc == NGX_OK) {
                sent_notify = 1;
                break;
            }

            ngx_http_xngin_stream_del(conn, ctx->stream_id);
            ctx->conn = NULL;
            return rc;
        }

        ngx_http_xngin_pkt_discard(conn, pkt);

        if (slim) {
            /* over the cap even without the optional fields: last
               resort drops h3-fp (reported in fp-skipped) — it fits
               the same bound; else the step can't be inspected,
               emitting it would get the conn killed by the agent */
            if (slim == XNGIN_NOTIFY_NO_H3FP
                || !ngx_http_xngin_notify_has_h3fp(r))
            {
                if (lcf->head_uninspect == XNAP_HEADUNSPEC_TRIM) {
                    break;   /* the pool path trims */
                }
                return ngx_http_xngin_head_oversize(r, ctx, lcf, g, conn,
                                                    wb.pos - buf, 0);
            }
            slim = XNGIN_NOTIFY_NO_H3FP;
            continue;
        }

        /* the full encode fit the pkt, so bound - opt holds the slim
           one; it never goes through the request pool */
        slim = 1;
        bound -= opt;
    }

    if (!sent_notify) {
        ngx_xnap_wbuf_init(&wb, r->pool, 2048);
        if (ngx_http_xngin_build_notify(r, ctx, &wb, slim, NULL) != NGX_OK) {
            goto failed;
        }

        /* over the negotiated frame cap: drop the optional bulk
           fields (ch-raw, ja4h-raw, quic-tp), then h3-fp (reported in
           fp-skipped), re-encoding each time; if it still doesn't
           fit, xngin_head_uninspectable trim drops headers, else the
           step can't be inspected — emitting it would get the conn
           killed by the agent */
        while (ngx_http_xngin_frame_fits(conn, ctx->stream_id,
                                         ctx->frame_id, wb.pos - wb.start)
               != NGX_OK)
        {
            if (slim == XNGIN_NOTIFY_NO_H3FP
                || (slim && !ngx_http_xngin_notify_has_h3fp(r)))
            {
                size_t  len = wb.pos - wb.start;

                rc = NGX_DECLINED;

                if (lcf->head_uninspect == XNAP_HEADUNSPEC_TRIM) {
                    rc = ngx_http_xngin_head_trim(r, ctx, lcf, g, conn, &wb,
                                                  slim);
                    if (rc == NGX_OK) {
                        break;
                    }
                }

                /* still over: with nothing left to drop, or with no
                   memory to trim — the policy denies either, never
                   xngin_fail, whose open would pass the head */
                return ngx_http_xngin_head_oversize(r, ctx, lcf, g, conn,
                                                    len, rc == NGX_ERROR);
            }
            slim++;

            ngx_xnap_wbuf_init(&wb, r->pool, 2048);
            if (ngx_http_xngin_build_notify(r, ctx, &wb, slim, NULL)
                != NGX_OK)
            {
                goto failed;
            }
        }

        ngx_http_xngin_stream_add(conn, ctx->stream_id, ctx);

        rc = ngx_http_xngin_conn_queue(conn, XNAP_FRAME_NOTIFY, flags,
                                       ctx->stream_id, ctx->frame_id++,
                                       wb.start, wb.pos - wb.start);
        if (rc != NGX_OK) {
            ngx_http_xngin_stream_del(conn, ctx->stream_id);
            ctx->conn = NULL;
            return rc;
        }
    }

    if (has_body && !ctx->body_stream) {
        /* streaming dispatch sends BODY frames from the request body
           filter instead; send_body is the buffered/replay path */
        rc = ngx_http_xngin_send_body(r, ctx);
        if (rc != NGX_OK) {
            /* the NOTIFY (and maybe some BODY) is queued: ABORT the
               stream, or the agent waits for a LAST that never comes.
               Queued and posted, not written inline: a failed write
               closes the conn and fails its streams under our caller */
            ngx_http_xngin_stream_del(conn, ctx->stream_id);
            ctx->conn = NULL;
            if (ngx_http_xngin_conn_queue(conn, XNAP_FRAME_ABORT, 0,
                                          ctx->stream_id, ctx->frame_id,
                                          NULL, 0)
                == NGX_OK)
            {
                ctx->frame_id++;
                ngx_http_xngin_conn_post(conn);

            } else {
                ngx_http_xngin_conn_reset(conn);
            }
            return rc;
        }
    }

    if (t0) {
        ctx->enc_us += ngx_http_xngin_now_us() - t0;
    }

    /* NOTIFY + queued BODY frames flush at end of the event pass —
       every dispatch in the batch shares one writev */
    t1 = ngx_http_xngin_t0();
    ngx_http_xngin_conn_post(conn);
    if (t1) {
        ctx->sys_us += ngx_http_xngin_now_us() - t1;
    }

    ctx->state = XNAP_ST_SENT;
    ctx->stream_async = ctx->async;
    ctx->sent_at = ngx_http_xngin_t0();

    return NGX_OK;

failed:

    /* no stream was added: drop the conn, or the request body filter
       would stream BODY frames (and ctx_abort an ABORT) on a sid the
       agent never got a NOTIFY for */
    ctx->conn = NULL;
    return NGX_ERROR;
}


/* ---------- abort / cleanup ---------- */

/* a later step takes ctx over from an earlier async step's stream:
   free the slot without an ABORT (the agent may still answer; the
   verdict then finds no stream) and stop its timer */
void
ngx_http_xngin_async_drop(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_stream_del(ctx->conn, ctx->stream_id);
    ctx->conn = NULL;
    ctx->stream_async = 0;

    if (ctx->atimer && ctx->atimer->timer_set) {
        ngx_del_timer(ctx->atimer);
    }
}


/* an async step's stream is done with: free its slot.  ABORT tells
   the agent to stop (timeout); a verdict needs no ABORT.

   The ABORT send is the last thing done here, and a caller that sends
   one must not touch ctx or the request afterwards: a failed write
   closes the conn and fails its other streams inline, and when one of
   them is this request's held response the failure can finalize the
   request and free its pool, ctx included */
void
ngx_http_xngin_async_release(ngx_http_xngin_ctx_t *ctx, ngx_uint_t abort)
{
    ngx_http_xngin_conn_t  *conn = ctx->conn;

    if (ctx->atimer && ctx->atimer->timer_set) {
        ngx_del_timer(ctx->atimer);
    }

    ngx_http_xngin_stream_del(conn, ctx->stream_id);
    ctx->conn = NULL;
    ctx->stream_async = 0;

    if (abort) {
        ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0, ctx->stream_id,
                                 ctx->frame_id++, NULL, 0);
    }
}


/* can the rest of the request body still pass the request body
   filter?  Not once nginx discards it: an HTTP/1 discard either
   finishes at once (content_length_n drops to 0) or runs in the
   background (discard_body), an HTTP/2 one skips the DATA frames
   (skip_data), and a response under way with no body read started
   (HTTP/3 discards by ignoring the body) never reads it.  Nor once a
   started read is over (rest 0): the filter saw the last buf then,
   and a stream still open missed its LAST */
static ngx_uint_t
ngx_http_xngin_body_feedable(ngx_http_request_t *r)
{
    if (r->request_body) {
        return r->request_body->rest != 0;
    }

    if (r->discard_body || r->header_sent
        || r->headers_in.content_length_n == 0)
    {
        return 0;
    }

#if (NGX_HTTP_V2)
    if (r->stream && r->stream->skip_data) {
        return 0;
    }
#endif

    return 1;
}


/* an async step's stream has no verdict wait of its own: this timer
   frees its slot when the agent does not answer.  Kept apart from
   ctx->timer, which a later blocking step and resume() own */
static void
ngx_http_xngin_async_timeout(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t  *ctx = ev->data;

    if (!ctx->stream_async || ctx->conn == NULL
        || ctx->state != XNAP_ST_DONE)
    {
        return;
    }

    if (ctx->body_stream
        && ngx_http_get_module_ctx(ctx->r, ngx_http_xngin_module) == ctx
        && ngx_http_xngin_body_feedable(ctx->r))
    {
        /* the upload still feeds the stream: the request body filter
           re-arms with a fresh deadline when it sends LAST.  Check
           again later all the same: a later internal redirect (an
           error_page after nginx fails the body read) leaves this ctx
           behind, its filter never runs again and nothing else would
           free the slot before the request ends.  The checks above
           stop the re-arming once the slot is freed */
        ngx_add_timer(ev, ctx->atimeout);
        return;
    }

    ngx_str_set(&ctx->error, "timeout");

    /* last statement: the ABORT can finalize this request (see
       ngx_http_xngin_async_release) */
    ngx_http_xngin_async_release(ctx, 1);
}


void
ngx_http_xngin_async_arm(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_msec_t timeout)
{
    /* saved first: when the event can't be had now, a later arm (the
       body filter's, at LAST) still has the configured deadline */
    ctx->atimeout = timeout;

    if (ctx->atimer == NULL) {
        ctx->atimer = ngx_pcalloc(r->pool, sizeof(ngx_event_t));
        if (ctx->atimer == NULL) {
            return;   /* the slot frees at request end, as before */
        }
        ctx->atimer->handler = ngx_http_xngin_async_timeout;
        ctx->atimer->data = ctx;
        ctx->atimer->log = r->connection->log;
    }

    if (ctx->atimer->timer_set) {
        ngx_del_timer(ctx->atimer);   /* not lazy: the new deadline wins */
    }

    ngx_add_timer(ctx->atimer, timeout);
}


void
ngx_http_xngin_ctx_abort(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_main_conf_t  *mmcf;
    ngx_http_xngin_group_t     **g;
    ngx_uint_t                   i;

    ngx_http_xngin_unpark(ctx);

    if (ctx->timer && ctx->timer->timer_set) {
        ngx_del_timer(ctx->timer);
    }

    if (ctx->atimer && ctx->atimer->timer_set) {
        ngx_del_timer(ctx->atimer);
    }

    if (ctx->resp_ctx) {
        ngx_http_xngin_resp_abort(ctx);
    }

    if (ctx->conn) {
        ngx_http_xngin_conn_t *conn = ctx->conn;
        ngx_int_t              st = ctx->state;

        /* drop the stream + mark dead BEFORE the best-effort ABORT: a
           send failure fails every queued stream — including this one —
           and would re-enter this request through conn_failed while it
           is being torn down */
        ctx->state = XNAP_ST_ABORTED;
        ngx_http_xngin_stream_del(conn, ctx->stream_id);
        /* an async step is DONE right after dispatch; if body_stream
           is still set, its stream never got BODY LAST (the content
           phase discarded the body or the client left mid-upload) */
        if (st == XNAP_ST_SENT || (ctx->async && ctx->body_stream)) {
            ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT,
                                     0, ctx->stream_id, ctx->frame_id++,
                                     NULL, 0);
        }
    }

    /*
     * Request teardown: any still-queued BODY pkts that borrow memory
     * from this request's pool must become owned copies now — cleanup
     * handlers run while the pool is still valid.  The frames may sit
     * on any conn of any group (a retry may have picked another conn,
     * or ctx->conn was already detached by a verdict), so sweep them
     * all rather than just ctx->conn.  The global borrowed count
     * keeps this O(1) in the common no-borrow case.
     */
    if (ctx->r && ngx_http_xngin_borrowed_pkts != 0) {
        mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                                 ngx_http_xngin_module);
        if (mmcf->groups) {
            g = mmcf->groups->elts;
            for (i = 0; i < mmcf->groups->nelts; i++) {
                ngx_http_xngin_group_materialize(g[i], ctx->r->pool);
            }
        }
    }

    ctx->state = XNAP_ST_ABORTED;
    ctx->conn = NULL;
}


/* ---------- sequential-step helpers ---------- */

static ngx_http_xngin_step_t *
ngx_http_xngin_cur_step(ngx_http_xngin_loc_conf_t *lcf,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_step_t *st = lcf->steps->elts;

    if (ctx->step >= lcf->steps->nelts) {
        return &st[lcf->steps->nelts - 1];
    }
    return &st[ctx->step];
}


ngx_msec_t
ngx_http_xngin_step_timeout(ngx_http_xngin_loc_conf_t *lcf,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_step_t *st = ngx_http_xngin_cur_step(lcf, ctx);

    return (st->timeout != NGX_CONF_UNSET_MSEC) ? st->timeout
                                                : lcf->timeout;
}


ngx_uint_t
ngx_http_xngin_step_fail(ngx_http_xngin_loc_conf_t *lcf,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_step_t *st = ngx_http_xngin_cur_step(lcf, ctx);

    return (st->fail != NGX_CONF_UNSET_UINT) ? st->fail : lcf->fail;
}


ngx_uint_t
ngx_http_xngin_step_mode(ngx_http_xngin_loc_conf_t *lcf,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_step_t *st = ngx_http_xngin_cur_step(lcf, ctx);

    return (st->mode != NGX_CONF_UNSET_UINT) ? st->mode : lcf->mode;
}


/* ---------- timeout / failure ---------- */

/* the request left the location that dispatched ctx (error_page or
   another internal redirect).  Comparing steps alone misses a target
   that shares the steps array (same location, or a server-level
   xngin_group every location inherits); the redirect also zeroed
   r->ctx, so r's module ctx is now the target's own (or NULL) and a
   late event for ctx must not resolve it. */
static ngx_inline ngx_uint_t
ngx_http_xngin_ctx_moved(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf)
{
    return lcf->steps != ctx->steps
           || ngx_http_get_module_ctx(r, ngx_http_xngin_module) != ctx;
}


/* ---------- held requests (no conn ready yet) ---------- */

/*
 * A blocking step whose group has no ready conn but a conn still on
 * its way to AGENT_HELLO waits for it instead of failing at once
 * (ngx_http_xngin_group_can_hold).  The request is held on the group's
 * list in state SENT with no conn; the step timer bounds the wait.  The
 * live exits unlink it: the wake (dispatch or fail), the timer, request
 * teardown (ctx_abort) and worker exit (conn_free_worker).  The unparks
 * in fail(), resume() and on the request body cap 413 are defensive: a
 * held request reaches those only through one of the exits above.
 */
void
ngx_http_xngin_park(ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_group_t *g)
{
    /* an earlier async step's stream still on ctx: dispatch dels it
       before reusing the slot, a held ctx has to do it here */
    if (ctx->conn) {
        ngx_http_xngin_async_drop(ctx);
    }

    ngx_queue_insert_tail(&g->waiting, &ctx->wait_q);
    g->nwaiting++;
    ctx->wait_group = g;
    ctx->state = XNAP_ST_SENT;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, ctx->r->connection->log, 0,
                   "xngin: request held for a connecting conn of "
                   "group \"%V\" (%ui held)", &g->name, g->nwaiting);
}


void
ngx_http_xngin_unpark(ngx_http_xngin_ctx_t *ctx)
{
    if (ctx->wait_group == NULL) {
        return;
    }

    ngx_queue_remove(&ctx->wait_q);
    ctx->wait_group->nwaiting--;
    ctx->wait_group = NULL;
}


/* take a ctx off the wait list; 0 when it is no longer ours to
   resolve: it left the wait (not SENT) or its xngin location (the
   still-armed timer retires it) */
static ngx_uint_t
ngx_http_xngin_held_take(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_loc_conf_t *lcf;

    ngx_http_xngin_unpark(ctx);

    lcf = ngx_http_get_module_loc_conf(ctx->r, ngx_http_xngin_module);

    return ctx->state == XNAP_ST_SENT
           && !ngx_http_xngin_ctx_moved(ctx->r, ctx, lcf);
}


static void
ngx_http_xngin_held_fail(ngx_http_xngin_ctx_t *ctx, const char *why)
{
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ctx->r->connection->log, 0,
                   "xngin: held request fails by policy: %s", why);

    ngx_str_set(&ctx->error, "down");
    ctx->cache_status = XNAP_CACHE_BYPASS;
    ngx_http_xngin_fail(ctx, "down");
}


/*
 * Posted when a conn of the group got ready or a conn attempt ended.
 * Still no ready conn: keep the oldest held requests, as many as the
 * pending conns have slots, and fail the newest by policy.  A ready
 * conn: dispatch the held requests in arrival order; those it can't
 * take fail by policy like any request finding every ready conn full.
 * Each round takes the list end afresh and runs at most the count at
 * entry: fail -> resume may finalize a request (and unlink others)
 * inline, and a fail-open step may hold again on the next step.
 */
void
ngx_http_xngin_group_wake_handler(ngx_event_t *ev)
{
    ngx_http_xngin_group_t    *g = ev->data;
    ngx_http_xngin_ctx_t      *ctx;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_uint_t                 n, slots;
    ngx_int_t                  rc;

    if (!ngx_http_xngin_group_ready(g)) {
        slots = ngx_http_xngin_group_pending_slots(g);

        for (n = g->nwaiting; n && g->nwaiting > slots; n--) {
            ctx = ngx_queue_data(ngx_queue_last(&g->waiting),
                                 ngx_http_xngin_ctx_t, wait_q);
            if (ngx_http_xngin_held_take(ctx)) {
                ngx_http_xngin_held_fail(ctx, slots
                                         ? "more held than pending slots"
                                         : "no conn of the group can "
                                           "become ready");
            }
        }

        return;
    }

    for (n = g->nwaiting; n && !ngx_queue_empty(&g->waiting); n--) {

        ctx = ngx_queue_data(ngx_queue_head(&g->waiting),
                             ngx_http_xngin_ctx_t, wait_q);
        if (!ngx_http_xngin_held_take(ctx)) {
            continue;
        }

        rc = ngx_http_xngin_dispatch(ctx->r, ctx);

        if (rc == NGX_OK) {
            /* the hold is over: the verdict gets a full step timeout.
               del first — ngx_add_timer ignores a change of less than
               NGX_TIMER_LAZY_DELAY on an armed timer */
            lcf = ngx_http_get_module_loc_conf(ctx->r,
                                               ngx_http_xngin_module);
            if (ctx->timer->timer_set) {
                ngx_del_timer(ctx->timer);
            }
            ngx_add_timer(ctx->timer, ngx_http_xngin_step_timeout(lcf, ctx));
            continue;
        }

        if (rc == NGX_DECLINED) {
            /* over the ready conn's frame cap */
            ngx_http_xngin_head_fail(ctx);
            continue;
        }

        ngx_http_xngin_held_fail(ctx, rc == NGX_BUSY
                                      ? "every ready conn is full"
                                      : "dispatch failed");
    }
}


void
ngx_http_xngin_timeout(ngx_event_t *ev)
{
    ngx_http_xngin_ctx_t      *ctx = ev->data;
    ngx_http_request_t        *r = ctx->r;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_int_t                  rc;

    if (ctx->state != XNAP_ST_SENT) {
        /* stale timer: the verdict wait already resolved — re-running
           fail/resume would re-enter phases on a live request */
        return;
    }

    if ((ctx->body_stream || ctx->stream_failed)
        && !ctx->body_read && !ctx->repl_wait)
    {
        /* the step timer bounds the verdict wait, not the upload —
           client_body_timeout already bounds the read.  The agent is
           still being fed BODY frames; leave the stream live and let
           body_post arm the real verdict timer when the read ends,
           instead of failing an upload for being slow.  A stream lost
           before its body's LAST waits the same way: the body can't be
           replayed on another conn, so it is never retried — body_post
           applies the fail policy once the upload is in. */
        return;
    }

    if (ctx->repl_wait && !ctx->body_read) {
        /* a committed replacement the agent did not finish in time
           while the upload is still in flight: the verdict is in, so
           the timer bounds the replacement, not the upload.  The slot
           goes now; the 503 answers once the upload is in */
        ctx->body_stream = 0;
    }

    /* held for a connecting conn that did not get ready in time: the
       retry below re-picks once but never holds again */
    if (ctx->wait_group) {
        (void) ngx_http_xngin_stat_inc(
                                &ctx->wait_group->stats->held_timeout);
        ngx_http_xngin_unpark(ctx);
    }

    ctx->state = XNAP_ST_TIMEDOUT;
    ngx_str_set(&ctx->error, "timeout");

    if (ctx->conn) {
        ngx_http_xngin_conn_t *conn = ctx->conn;
        ngx_http_xngin_stream_del(conn, ctx->stream_id);
        ctx->conn = NULL;
        ngx_http_xngin_conn_send(conn, XNAP_FRAME_ABORT, 0,
                                 ctx->stream_id, ctx->frame_id++, NULL, 0);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    if (ngx_http_xngin_ctx_moved(r, ctx, lcf)) {
        /* error_page/internal redirect already moved the request off
           its xngin location — it is no longer ours to resolve */
        return;
    }

    if (!ctx->retried) {
        ctx->retried = 1;
        rc = ngx_http_xngin_dispatch(r, ctx);
        if (rc == NGX_OK) {
            if (!ctx->async) {
                ngx_add_timer(ctx->timer,
                              ngx_http_xngin_step_timeout(lcf, ctx));
            }
            return;
        }

        if (rc == NGX_DECLINED) {
            /* the retry's conn negotiated a lower frame cap */
            ngx_http_xngin_head_fail(ctx);
            return;
        }
    }

    ngx_http_xngin_fail(ctx, "timeout");
}


void
ngx_http_xngin_ctx_conn_failed(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *ctx, uint64_t sid)
{
    ngx_http_request_t *r = ctx->r;

    if (ctx->stream_id != sid || ctx->conn != c) {
        /* stale stream from an earlier chain step — the ctx moved on */
        return;
    }

    ctx->conn = NULL;

    if (ctx->is_resp) {
        ngx_http_xngin_resp_conn_failed(ctx);
        return;
    }

    if (ctx->state != XNAP_ST_SENT) {
        return;
    }

    if (ctx->async) {
        ctx->state = XNAP_ST_ABORTED;
        return;   /* nothing to resume; request already proceeded */
    }

    if (ctx->body_stream && !ctx->body_read) {
        /* mid-upload: the body can't be replayed on another conn.
           Defer to body_post — same place a slow upload already waits. */
        ctx->body_stream = 0;
        ctx->stream_failed = 1;
        return;
    }

    {
        ngx_http_xngin_loc_conf_t *lcf;

        lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
        if (ngx_http_xngin_ctx_moved(r, ctx, lcf)) {
            /* request moved off its xngin location (error_page) —
               resolving it now would re-enter foreign phases */
            return;
        }
    }

    if (!ctx->retried) {
        ngx_int_t  rc;

        ctx->retried = 1;
        rc = ngx_http_xngin_dispatch(r, ctx);
        if (rc == NGX_OK) {
            return;   /* timer still armed from original dispatch */
        }

        if (rc == NGX_DECLINED) {
            /* the retry's conn negotiated a lower frame cap */
            ngx_http_xngin_head_fail(ctx);
            return;
        }
    }

    ngx_str_set(&ctx->error, "down");
    ngx_http_xngin_fail(ctx, "down");
}


void
ngx_http_xngin_fail(ngx_http_xngin_ctx_t *ctx, const char *err)
{
    ngx_http_xngin_fail_step(ctx, err, 0);
}


/* the NOTIFY of a dispatch from an event (a held request's first one,
   a retry onto a conn with a lower cap) is over the conn's frame cap:
   xngin_head_uninspectable decides, not xngin_fail */
static void
ngx_http_xngin_head_fail(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_fail_step(ctx, "head-oversize", 1);
}


static void
ngx_http_xngin_fail_step(ngx_http_xngin_ctx_t *ctx, const char *err,
    ngx_uint_t head)
{
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_request_t        *r = ctx->r;
    ngx_uint_t                 mode;
    ngx_int_t                  status;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    ngx_http_xngin_unpark(ctx);

    /* the wait is over — a still-armed timer would fire later and
       re-enter phases on the resolved request (duplicate upstream) */
    if (ctx->timer && ctx->timer->timer_set) {
        ngx_del_timer(ctx->timer);
    }

    ctx->state = XNAP_ST_DONE;

    if (ctx->async) {
        return;
    }

    if (ngx_http_xngin_ctx_moved(r, ctx, lcf)) {
        /* request moved off its xngin location (error_page/internal
           redirect) — resolving it would re-enter foreign phases */
        return;
    }

    if (ctx->repl_deny) {
        /* a deny page that did not complete (timeout, conn lost or
           ABORT, over its cap, no memory, a second VERDICT): the
           decision stands, only the page is lost — under either fail
           mode */
        ngx_http_xngin_deny_bare(ctx, lcf);
        return;
    }

    if (head && !ngx_http_xngin_committed(ctx)) {
        /* deny answers 494 (nginx's "400 Request Header Or Cookie Too
           Large") as advance() does: the body is drained before
           resume, so the special response's error_page hop gets none;
           trim gets here only with nothing droppable left, and
           denies.  The committed test is defensive: a commit sets
           retried (repl_wait), so no retry dispatch follows one, and
           a held request's first dispatch has committed nothing; a
           committed decision would answer the fail-close 503 below */
        if (lcf->head_uninspect == XNAP_HEADUNSPEC_PASS) {
            mode = XNAP_FAIL_OPEN;

        } else {
            mode = XNAP_FAIL_CLOSE;
            ngx_http_xngin_own_refusal(r, ctx,
                                       NGX_HTTP_REQUEST_HEADER_TOO_LARGE);
        }

        status = NGX_HTTP_REQUEST_HEADER_TOO_LARGE;

    } else {
        mode = ngx_http_xngin_fail_policy(lcf, ctx, err);
        status = NGX_HTTP_SERVICE_UNAVAILABLE;
    }

    if (mode == XNAP_FAIL_OPEN) {
        /* a mid-chain fail-open step doesn't block the request —
           later steps still apply */
        if (ctx->step + 1 < lcf->steps->nelts) {
            ngx_http_xngin_chain_next(r, ctx, lcf);
            return;
        }
        ngx_http_xngin_resume(r, NGX_DECLINED);
    } else {
        ngx_http_xngin_resume(r, status);
    }
}


/* streamed request-body replacement complete (BODY LAST arrived):
   flatten the accumulated chain into req_body and continue like an
   allow verdict at the current step */
void
ngx_http_xngin_req_repl_done(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_t        *r = ctx->r;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_chain_t               *cl;
    u_char                    *p;
    unsigned                   final_step;

    ctx->req_body.data = ngx_pnalloc(r->pool,
                                     ctx->repl_len ? ctx->repl_len : 1);
    if (ctx->req_body.data == NULL) {
        /* still committed: the 503 answers */
        ngx_str_set(&ctx->error, "repl-alloc");
        ngx_http_xngin_fail(ctx, "nomem");
        return;
    }

    p = ctx->req_body.data;
    for (cl = ctx->repl; cl; cl = cl->next) {
        if (cl->buf) {
            p = ngx_cpymem(p, cl->buf->pos, cl->buf->last - cl->buf->pos);
        }
    }
    ctx->req_body.len = p - ctx->req_body.data;
    ctx->req_body_set = 1;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    if (ngx_http_xngin_ctx_moved(r, ctx, lcf)) {
        /* request left its xngin location — drop the replacement */
        return;
    }
    final_step = (ctx->step + 1 >= lcf->steps->nelts);

    /* the decision stays committed until the replacement is in place
       (req_body_put): a body the engine did not capture, or no memory
       to swap it in, answers the 503.  While the upload is still in
       flight body_post puts it in once the read is done */

    if (!final_step) {
        /* later steps must inspect the replacement, not the original:
           swap rb->bufs before the next NOTIFY frames its BODY */
        if (ctx->body_read && ngx_http_xngin_req_body_put(r, ctx) != NGX_OK) {
            ngx_http_xngin_fail(ctx, "repl");
            return;
        }
        ngx_http_xngin_chain_next(r, ctx, lcf);
        return;
    }

    if (ctx->body_read && ngx_http_xngin_req_body_put(r, ctx) != NGX_OK) {
        ngx_http_xngin_fail(ctx, "repl");
        return;
    }

    ngx_http_xngin_resume(r, NGX_DECLINED);
}


/*
 * streamed deny page complete (BODY LAST arrived): keep the collected
 * chain as the page and answer the deny like a deny verdict with a
 * body — terminal sends the chain as it is (no flattened second copy)
 * with the verdict's content-type.  An empty page leaves no chain: the
 * bare status, as without a page
 */
void
ngx_http_xngin_req_deny_done(ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_t        *r = ctx->r;
    ngx_http_xngin_loc_conf_t *lcf;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    if (ngx_http_xngin_ctx_moved(r, ctx, lcf)) {
        /* request left its xngin location — drop the page */
        return;
    }

    /* repl_body links only bufs with data: no zero-size buf is ever
       sent, and an empty page has no chain at all */
    ctx->deny_page = ctx->repl_len ? ctx->repl : NULL;
    ctx->deny_page_len = ctx->repl_len;
    if (ctx->deny_page == NULL) {
        ngx_http_xngin_res_hdr_strip_body(ctx);
    }

    ngx_http_xngin_repl_reset(ctx);
    ctx->repl_deny = 0;
    ctx->committed = 0;

    /* the verdict was cacheable (final step, ttl, nothing mutable):
       store the completed page now.  cache_store refuses a page over
       XNAP_CACHE_BODY_MAX whole; a failed page never gets here */
    if (ctx->deny_cacheable) {
        ctx->deny_cacheable = 0;
        ngx_http_xngin_cache_store(r, ctx, &ctx->cache_key_val,
                                   ctx->cache_ttl,
                            &ngx_http_xngin_cur_step(lcf, ctx)->group->name);
    }

    ngx_http_xngin_req_deny_answer(r, ctx, lcf);
}


/* answer a deny: under xngin_upload_drain off at once, the conn closing
   after it (the upload is still in flight), else once the upload is in
   (resume stashes it for body_post).  A seal a completed deny page kept
   ends only with the read (here or in body_post): no error nginx raises
   from the read meanwhile may hop to an error_page */
static void
ngx_http_xngin_req_deny_answer(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf)
{
    if (!ctx->body_read && !lcf->upload_drain) {
        ctx->early_close = 1;
    }

    if (ctx->body_read || ctx->early_close) {
        ngx_http_xngin_req_unseal(r, ctx);
    }

    ngx_http_xngin_resume(r, ctx->deny_status);
}


/* a deny page that did not complete (event context: a verdict, timer
   or agent conn event): no page and no inline body is sent, and never
   the fail policy.  The committed decision and the seal end, so the
   bare deny status answers as a plain deny does (error_page applies) */
static void
ngx_http_xngin_deny_bare(ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_request_t  *r = ctx->r;

    ngx_http_xngin_repl_reset(ctx);
    ctx->repl_wait = 0;
    ctx->repl_deny = 0;
    ctx->committed = 0;
    ctx->deny_cacheable = 0;
    ngx_http_xngin_res_hdr_strip_body(ctx);
    ngx_str_null(&ctx->deny_body);
    ngx_http_xngin_req_unseal(r, ctx);

    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "xngin: deny page did not complete (%V), answering "
                  "the deny status without it", &ctx->error);

    ngx_http_xngin_req_deny_answer(r, ctx, lcf);
}


/* ---------- deny content handler (custom body) ---------- */

ngx_int_t
ngx_http_xngin_deny_content(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t *ctx;
    ngx_buf_t            *b;
    ngx_chain_t           out, *cl;
    ngx_int_t             rc;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* the caller (ngx_http_xngin_terminal) has already discarded the
       unread client body */

    ctx->own_resp = 1;
    r->headers_out.status = ctx->deny_status;
    r->headers_out.content_length_n = ctx->deny_page
                                      ? (off_t) ctx->deny_page_len
                                      : (off_t) ctx->deny_body.len;

    if (ctx->deny_ctype.len) {
        ngx_http_xngin_set_content_type(r, &ctx->deny_ctype);
    }

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    if (ctx->deny_page) {
        /* a streamed page goes out as the chain its BODY frames were
           collected in: every buf holds data, the last one ends the
           response */
        for (cl = ctx->deny_page; cl->next; cl = cl->next) { /* void */ }
        cl->buf->last_buf = (r == r->main) ? 1 : 0;
        cl->buf->last_in_chain = 1;

        /* single use: the write filter consumes the bufs, and a second
           pass would emit zero-size non-special ones */
        cl = ctx->deny_page;
        ctx->deny_page = NULL;

        return ngx_http_output_filter(r, cl);
    }

    b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_ERROR;
    }

    b->pos = ctx->deny_body.data;
    b->last = ctx->deny_body.data + ctx->deny_body.len;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/* ---------- verdict ---------- */

void
ngx_http_xngin_parse_vars(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    u_char *data, size_t len)
{
    ngx_xnap_rbuf_t        rb;
    ngx_str_t              name, vn, vv;
    ngx_xnap_val_t         v;
    ngx_http_xngin_var_t  *kv;

    rb.pos = data;
    rb.end = data + len;
    rb.err = 0;

    while (ngx_xnap_rbuf_kv(&rb, &name, &v) == NGX_OK) {
        if (ngx_xnap_kv_reserved(r->connection->log, &name, &v)
            || v.type != XNAP_VT_STR)
        {
            continue;
        }

        /* values surface as $xngin_<name> — a CR/LF/NUL in one splits
           headers wherever the variable is used (add_header,
           proxy_set_header); same check hdr-set and Location get */
        if (ngx_http_xngin_hdr_sane(&name, &v.s) != NGX_OK) {
            continue;
        }

        if (ctx->vars == NULL) {
            ctx->vars = ngx_array_create(r->pool, 4,
                                         sizeof(ngx_http_xngin_var_t));
            if (ctx->vars == NULL) {
                return;
            }
        }

        if (ngx_http_xngin_pool_copy(r->pool, &vn, name.data, name.len)
                != NGX_OK
            || ngx_http_xngin_pool_copy(r->pool, &vv, v.s.data, v.s.len)
                != NGX_OK)
        {
            return;
        }

        kv = ngx_array_push(ctx->vars);
        if (kv == NULL) {
            return;
        }

        kv->name = vn;
        kv->value = vv;
    }
}


/* Agent-supplied header sanity: a compromised agent must not smuggle
   CR/LF/NUL (header or response splitting) or ':' in a name (h2-style
   pseudo headers) into emitted headers.  name may be NULL when only a
   value is checked (e.g. deny location/content-type). */
ngx_int_t
ngx_http_xngin_hdr_sane(ngx_str_t *name, ngx_str_t *value)
{
    ngx_uint_t i;

    if (name) {
        if (name->len == 0) {
            return NGX_ERROR;
        }
        for (i = 0; i < name->len; i++) {
            if (name->data[i] == '\r' || name->data[i] == '\n'
                || name->data[i] == '\0' || name->data[i] == ':')
            {
                return NGX_ERROR;
            }
        }
    }
    if (value) {
        for (i = 0; i < value->len; i++) {
            if (value->data[i] == '\r' || value->data[i] == '\n'
                || value->data[i] == '\0')
            {
                return NGX_ERROR;
            }
        }
    }
    return NGX_OK;
}


/*
 * RFC 9110 field-name: a token.  A name with whitespace, a control,
 * a separator or a non-ASCII byte is malformed on the wire, and a
 * lenient peer may still read "Content-Length " as Content-Length,
 * past the exact-name framing checks (hdr_framing, res_hdr_framing).
 * Used for agent hdr-set (toward the upstream) and res-hdr-set
 * (toward the client).
 */
ngx_uint_t
ngx_http_xngin_hdr_token(ngx_str_t *name)
{
    u_char      ch;
    ngx_uint_t  i;

    if (name->len == 0) {
        return 0;
    }

    for (i = 0; i < name->len; i++) {
        ch = name->data[i];

        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9'))
        {
            continue;
        }

        switch (ch) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            continue;
        }

        return 0;
    }

    return 1;
}


/* a name that failed hdr_token, safe to log: at most `size` bytes,
   controls, spaces and non-ASCII bytes shown as '?' */
size_t
ngx_http_xngin_hdr_shown(ngx_str_t *name, u_char *buf, size_t size)
{
    size_t  i, n;

    n = ngx_min(name->len, size);
    for (i = 0; i < n; i++) {
        buf[i] = (name->data[i] > 0x20 && name->data[i] < 0x7f)
                 ? name->data[i] : '?';
    }

    return n;
}


static ngx_int_t
ngx_http_xngin_hdr_framing(ngx_str_t *name)
{
    /* hop framing headers must not be agent-rewritten piecemeal: the
       body bytes are fixed upstream of the verdict, so changing
       content-length/transfer-encoding alone desyncs the wire
       (request smuggling toward the next hop).  Internal rewrites
       (req_body replace) bypass this and fix both sides together. */
    return (name->len == sizeof("content-length") - 1
            && ngx_strncasecmp(name->data, (u_char *) "content-length",
                               name->len) == 0)
        || (name->len == sizeof("transfer-encoding") - 1
            && ngx_strncasecmp(name->data,
                               (u_char *) "transfer-encoding",
                               name->len) == 0);
}


/* NGX_ERROR: no memory for an entry, it and the later ones are not
   applied; refused entries are only logged */
static ngx_int_t
ngx_http_xngin_parse_hdr_set(ngx_http_request_t *r,
    u_char *data, size_t len)
{
    size_t          n;
    ngx_xnap_rbuf_t rb;
    ngx_str_t       name;
    ngx_xnap_val_t  v;
    u_char          shown[64];

    rb.pos = data;
    rb.end = data + len;
    rb.err = 0;

    while (ngx_xnap_rbuf_kv(&rb, &name, &v) == NGX_OK) {
        if (ngx_xnap_kv_reserved(r->connection->log, &name, &v)
            || v.type != XNAP_VT_STR)
        {
            continue;
        }
        /* the token check comes first: it also refuses the CR, LF,
           NUL and colon hdr_sane looks for, and only a token is
           logged as given */
        if (!ngx_http_xngin_hdr_token(&name)) {
            n = ngx_http_xngin_hdr_shown(&name, shown, sizeof(shown));
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: ignoring agent hdr-set with an invalid "
                          "name \"%*s\"", n, shown);
            continue;
        }
        if (ngx_http_xngin_hdr_framing(&name)) {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: ignoring agent hdr-set of framing "
                          "header %V", &name);
            continue;
        }
        if (ngx_http_xngin_hdr_set(r, &name, &v.s) == NGX_ERROR) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/*
 * The headers_in member nginx points at the list elt of a header named
 * in its ngx_http_headers_in[] table, as built into the running binary;
 * NULL for an entry without one (offset 0, the header list itself:
 * Proxy-Connection in nginx 1.31 and Angie is handler-only).  Only the
 * names and offsets are used; the entries' handlers are never called
 * here: they finalize the request with 400 on a duplicate or a bad
 * value, which a verdict's edit must not do.  Each offset appears once
 * in the table (nginx, Angie, freenginx): ngx_http_xngin_hdr_reloc_slots
 * moves each slot once, and a second entry for it would read the moved
 * pointer as an old one.
 */
static ngx_table_elt_t **
ngx_http_xngin_hdr_in_slot(ngx_http_request_t *r, ngx_http_header_t *hh)
{
    if (hh->offset == 0) {
        return NULL;
    }

    return (ngx_table_elt_t **) ((u_char *) &r->headers_in + hh->offset);
}


/* point name's headers_in dedicated slot at new, the elt hdr-set just
   wrote or added, and update the derived scalars */
static void
ngx_http_xngin_hdr_in_sync(ngx_http_request_t *r, ngx_str_t *name,
    ngx_table_elt_t *new)
{
    ngx_table_elt_t    **slot;
    ngx_http_header_t   *hh;

    for (hh = ngx_http_headers_in; hh->name.len; hh++) {
        if (name->len == hh->name.len
            && ngx_strncasecmp(name->data, hh->name.data, name->len) == 0)
        {
            slot = ngx_http_xngin_hdr_in_slot(r, hh);
            if (slot) {
                *slot = new;
            }

            break;
        }
    }

    ngx_http_xngin_hdr_in_derive(r, name, new);
}


/* length of the host part of a Host value, port and trailing dot
   stripped; 0 when nginx would reject it from a client.  The rules of
   nginx's ngx_http_validate_host, kept here rather than calling it:
   freenginx's copy takes any port number (nginx's stops at 65535, and
   so does this one on every server), and the signature differs between
   servers */
static size_t
ngx_http_xngin_host_len(u_char *h, size_t len)
{
    u_char      ch;
    size_t      i, dot_pos, host_len;
    ngx_int_t   port;

    enum {
        sw_host_start = 0,
        sw_host,
        sw_host_ip_literal,
        sw_host_end,
        sw_port,
    } state;

    dot_pos = len;
    host_len = len;
    port = 0;

    state = sw_host_start;

    for (i = 0; i < len; i++) {
        ch = h[i];

        switch (state) {

        case sw_host_start:

            if (ch == '[') {
                state = sw_host_ip_literal;
                break;
            }

            state = sw_host;

            /* fall through */

        case sw_host:

            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
                || (ch >= '0' && ch <= '9'))
            {
                break;
            }

            switch (ch) {
            case ':':
                host_len = i;
                state = sw_port;
                break;
            case '.':
                if (dot_pos == i - 1) {
                    return 0;
                }
                dot_pos = i;
                break;
            case '-': case '_': case '~':              /* unreserved */
            case '!': case '$': case '&': case '\'':   /* sub-delims */
            case '(': case ')': case '*': case '+':
            case ',': case ';': case '=':
            case '%':                                  /* pct-encoded */
                break;
            default:
                return 0;
            }
            break;

        case sw_host_ip_literal:

            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
                || (ch >= '0' && ch <= '9'))
            {
                break;
            }

            switch (ch) {
            case ':':
                break;
            case ']':
                host_len = i + 1;
                state = sw_host_end;
                break;
            case '.':
                if (dot_pos == i - 1) {
                    return 0;
                }
                dot_pos = i;
                break;
            case '-': case '_': case '~':              /* unreserved */
            case '!': case '$': case '&': case '\'':   /* sub-delims */
            case '(': case ')': case '*': case '+':
            case ',': case ';': case '=':
                break;
            default:
                return 0;
            }
            break;

        case sw_host_end:

            if (ch == ':') {
                state = sw_port;
                break;
            }
            return 0;

        case sw_port:

            if (ch >= '0' && ch <= '9') {
                if (port >= 6553 && (port > 6553 || (ch - '0') > 5)) {
                    return 0;
                }

                port = port * 10 + (ch - '0');
                break;
            }
            return 0;
        }
    }

    if (state == sw_host_ip_literal) {
        return 0;
    }

    if (dot_pos == host_len - 1) {
        host_len--;
    }

    return host_len;
}


/* drop the cached values of the variables that read header name: one
   read before the verdict (rewrite's set, an if, the NOTIFY's
   xngin_var) would keep the client's header for the rest of the
   request.  $http_<name>, $host, $content_type match name as nginx
   matches $http_ names: lowercase, '-' as '_'; so "request_body"
   names that variable itself */
static void
ngx_http_xngin_hdr_vars_flush(ngx_http_request_t *r, ngx_str_t *name)
{
    u_char                       ch;
    ngx_str_t                    vn;
    ngx_uint_t                   i, k, *idx;
    ngx_http_variable_t         *v;
    ngx_http_core_main_conf_t   *cmcf;
    ngx_http_xngin_main_conf_t  *mmcf;

    /* a subrequest shares its parent's r->variables, not its edited
       headers (ngx_http_xngin_hdr_own): a refresh would put its own
       values in the parent's cache.  It goes on reading the parent's */
    if (r != r->main) {
        return;
    }

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);
    if (mmcf->hdr_vars == NULL) {
        return;
    }

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    v = cmcf->variables.elts;
    idx = mmcf->hdr_vars->elts;

    for (i = 0; i < mmcf->hdr_vars->nelts; i++) {
        vn = v[idx[i]].name;

        if (vn.len > 7 && ngx_strncmp(vn.data, "cookie_", 7) == 0) {
            vn.len = sizeof("cookie") - 1;

        } else if (vn.len > 5 && ngx_strncmp(vn.data, "http_", 5) == 0) {
            vn.data += 5;
            vn.len -= 5;
        }

        if (vn.len != name->len) {
            continue;
        }

        for (k = 0; k < vn.len; k++) {
            ch = name->data[k];

            if (ch >= 'A' && ch <= 'Z') {
                ch |= 0x20;

            } else if (ch == '-') {
                ch = '_';
            }

            if (vn.data[k] != ch) {
                break;
            }
        }

        if (k == vn.len) {
            r->variables[idx[i]].valid = 0;
            r->variables[idx[i]].not_found = 0;
        }
    }
}


/* derived headers_in scalars for name; new = the elt now in force
   (NULL once the header is gone) */
static void
ngx_http_xngin_hdr_in_derive(ngx_http_request_t *r, ngx_str_t *name,
    ngx_table_elt_t *new)
{
    ngx_http_xngin_hdr_vars_flush(r, name);

    if (name->len == sizeof("host") - 1
        && ngx_strncasecmp(name->data, (u_char *) "host", name->len)
           == 0)
    {
        /* $host reads headers_in.server, not the header elt — keep it
           in step, derived as nginx derives it from a client Host, so
           a rewritten Host propagates to proxy_pass upstream names.  A
           value nginx would reject leaves no server name: $host falls
           back to server_name, as with no Host at all */
        u_char *p;
        size_t  n = 0;

        if (new != NULL) {
            n = ngx_http_xngin_host_len(new->value.data, new->value.len);
            if (n == 0 && new->value.len) {
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                              "xngin: agent hdr-set Host \"%V\" is not a "
                              "valid host, $host falls back to "
                              "server_name", &new->value);
            }
        }

        if (n == 0) {
            r->headers_in.server.len = 0;
            r->headers_in.server.data = NULL;
        } else {
            p = ngx_pnalloc(r->pool, n);
            if (p != NULL) {
                r->headers_in.server.len = n;
                r->headers_in.server.data = p;
                ngx_strlow(p, new->value.data, n);
            }
        }

    } else if (name->len == sizeof("content-length") - 1
        && ngx_strncasecmp(name->data, (u_char *) "content-length",
                           name->len) == 0)
    {
        r->headers_in.content_length_n =
            new ? ngx_atoof(new->value.data, new->value.len) : -1;

    } else if (name->len == sizeof("transfer-encoding") - 1
               && ngx_strncasecmp(name->data,
                                  (u_char *) "transfer-encoding",
                                  name->len) == 0)
    {
        r->headers_in.chunked =
            new && new->value.len == sizeof("chunked") - 1
            && ngx_strncasecmp(new->value.data, (u_char *) "chunked",
                               new->value.len) == 0;

    } else if (name->len == sizeof("connection") - 1
               && ngx_strncasecmp(name->data, (u_char *) "connection",
                                  name->len) == 0)
    {
        r->headers_in.connection_type = 0;
        if (new) {
            if (new->value.len == sizeof("close") - 1
                && ngx_strncasecmp(new->value.data, (u_char *) "close",
                                   new->value.len) == 0)
            {
                r->headers_in.connection_type = NGX_HTTP_CONNECTION_CLOSE;
            } else if (new->value.len == sizeof("keep-alive") - 1
                       && ngx_strncasecmp(new->value.data,
                                          (u_char *) "keep-alive",
                                          new->value.len) == 0)
            {
                r->headers_in.connection_type =
                    NGX_HTTP_CONNECTION_KEEP_ALIVE;
            }
        }
    }
}


/* list index of elt p, or -1 when p is no live elt of the list: a slot
   may name a copy kept outside it, and a never-linked elt's ->next is
   uninitialized */
static ngx_int_t
ngx_http_xngin_hdr_index(ngx_list_part_t *part, ngx_table_elt_t *p)
{
    uintptr_t   a, lo, hi;
    ngx_uint_t  base;

    a = (uintptr_t) p;

    for (base = 0; part; part = part->next) {
        lo = (uintptr_t) part->elts;
        hi = lo + part->nelts * sizeof(ngx_table_elt_t);

        if (a >= lo && a < hi) {
            if ((a - lo) % sizeof(ngx_table_elt_t)) {
                return -1;
            }

            return base + (a - lo) / sizeof(ngx_table_elt_t);
        }

        base += part->nelts;
    }

    return -1;
}


/* where p points after a relocation: map[i] is the new address of the
   list's elt i (NULL once removed); pointers that name no elt of the
   list stay as they are */
static ngx_table_elt_t *
ngx_http_xngin_hdr_reloc(ngx_list_part_t *part, ngx_table_elt_t **map,
    ngx_table_elt_t *p)
{
    ngx_int_t  i;

    if (p == NULL) {
        return NULL;
    }

    i = ngx_http_xngin_hdr_index(part, p);

    return i < 0 ? p : map[i];
}


static void
ngx_http_xngin_hdr_reloc_slots(ngx_http_request_t *r,
    ngx_list_part_t *part, ngx_table_elt_t **map)
{
    ngx_table_elt_t    **slot;
    ngx_http_header_t   *hh;

    for (hh = ngx_http_headers_in; hh->name.len; hh++) {
        slot = ngx_http_xngin_hdr_in_slot(r, hh);
        if (slot) {
            *slot = ngx_http_xngin_hdr_reloc(part, map, *slot);
        }
    }
}


/*
 * Relocation scratch for a list of n elts: map[0..n) gets the new
 * home of each elt, map[n..2n) its new ->next.  Lists up to
 * NGX_HTTP_XNGIN_HDR_STACK elts use the caller's stack array (2 * that
 * many pointers); longer ones share one array kept on the request's
 * module ctx and grown on demand, so a verdict unsetting many names
 * costs one allocation, not one per name.  Without a ctx (hold mode's
 * Range removal runs before one exists) the array is a one-off.
 */
#define NGX_HTTP_XNGIN_HDR_STACK  64

static ngx_table_elt_t **
ngx_http_xngin_hdr_scratch(ngx_http_request_t *r, ngx_uint_t n,
    ngx_table_elt_t **stack)
{
    ngx_uint_t             cap;
    ngx_table_elt_t      **map;
    ngx_http_xngin_ctx_t  *ctx;

    if (n <= NGX_HTTP_XNGIN_HDR_STACK) {
        return stack;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (ctx && ctx->hdr_scratch_n >= n) {
        return ctx->hdr_scratch;
    }

    cap = ctx ? ngx_max(n, 2 * ctx->hdr_scratch_n) : n;

    map = ngx_palloc(r->pool, 2 * cap * sizeof(ngx_table_elt_t *));
    if (map == NULL) {
        return NULL;
    }

    if (ctx) {
        ctx->hdr_scratch = map;
        ctx->hdr_scratch_n = cap;
    }

    return map;
}


/*
 * nxt[i] = the new ->next of the list's elt i after a relocation
 * described by map (see ngx_http_xngin_hdr_reloc), NULL for a removed
 * elt.  Computed from the old list before anything moves.
 *
 * nginx sets ->next only on headers its handlers chain into a
 * headers_in slot, until ngx_http_link_multi_headers() links the whole
 * list and sets multi_linked; every other elt's ->next is left
 * uninitialized.  So unless the list is linked, only the chains
 * reachable from the slots are read (a walk stops at the first elt
 * outside the list, such as a slot naming a copy kept elsewhere) and
 * every other link becomes NULL.  Elts this module pushes start with
 * ->next = NULL.
 */
static void
ngx_http_xngin_hdr_links(ngx_http_request_t *r, ngx_list_part_t *part,
    ngx_table_elt_t **map, ngx_table_elt_t **nxt, ngx_uint_t n)
{
    ngx_int_t            k;
    ngx_uint_t           i, g;
    ngx_list_part_t     *pt;
    ngx_table_elt_t     *h, *p, **slot;
    ngx_http_header_t   *hh;

    if (r->headers_in.multi_linked) {
        g = 0;
        for (pt = part; pt; pt = pt->next) {
            h = pt->elts;
            for (i = 0; i < pt->nelts; i++, g++) {
                nxt[g] = map[g] ? ngx_http_xngin_hdr_reloc(part, map,
                                                           h[i].next)
                                : NULL;
            }
        }

        return;
    }

    for (g = 0; g < n; g++) {
        nxt[g] = NULL;
    }

    for (hh = ngx_http_headers_in; hh->name.len; hh++) {
        slot = ngx_http_xngin_hdr_in_slot(r, hh);
        if (slot == NULL) {
            continue;
        }

        for (p = *slot; p; p = p->next) {
            k = ngx_http_xngin_hdr_index(part, p);
            if (k < 0) {
                break;
            }

            nxt[k] = map[k] ? ngx_http_xngin_hdr_reloc(part, map, p->next)
                            : NULL;
        }
    }
}


/*
 * A subrequest starts with a struct copy of its parent's headers_in:
 * its first part copies the parent's (same elts array), the later
 * parts and often headers.last are the parent's own, and a sibling
 * created from the same parent shares the same storage.  A verdict
 * writing through that list rewrites the others' headers, and a push
 * lands in a part they read.  Before the first change, give the
 * subrequest a list of its own (ngx_http_xngin_hdr_copy).  Whether it
 * shares cannot be told from the pointers (the parent may have taken
 * its own list since, the siblings still share theirs): a subrequest
 * that has not copied yet always does.  A ctx lost to an internal
 * redirect only costs another copy.
 */
static ngx_int_t
ngx_http_xngin_hdr_own(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t  *ctx;

    if (r == r->main) {
        return NGX_OK;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (ctx != NULL && ctx->hdr_owned) {
        return NGX_OK;
    }

    if (ngx_http_xngin_hdr_copy(r) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ctx != NULL) {
        ctx->hdr_owned = 1;
    }

    return NGX_OK;
}


/*
 * Give r a header list of its own: one part with copies of every elt,
 * the dedicated slots and ->next links moved to the copies.  The old
 * storage is left as it was for whoever else still reads it (a
 * subrequest's struct copy of the list, see ngx_http_xngin_hdr_own).
 */
ngx_int_t
ngx_http_xngin_hdr_copy(ngx_http_request_t *r)
{
    ngx_uint_t           i, j, n, nalloc;
    ngx_list_t           old;
    ngx_list_part_t     *part;
    ngx_table_elt_t     *h, *elts, **map, **nxt;
    ngx_table_elt_t     *stack_map[2 * NGX_HTTP_XNGIN_HDR_STACK];

    old = r->headers_in.headers;

    n = 0;
    for (part = &old.part; part; part = part->next) {
        n += part->nelts;
    }

    nalloc = ngx_max(n, old.nalloc);

    elts = ngx_palloc(r->pool, nalloc * sizeof(ngx_table_elt_t));
    map = ngx_http_xngin_hdr_scratch(r, n, stack_map);

    if (elts == NULL || map == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "xngin: no memory for the request's own header "
                      "list, header change skipped");
        return NGX_ERROR;
    }

    nxt = map + n;

    for (i = 0; i < n; i++) {
        map[i] = &elts[i];
    }

    /* the source is the parent's storage: links are read from it and
       written to the copies only */
    ngx_http_xngin_hdr_links(r, &old.part, map, nxt, n);

    i = 0;
    for (part = &old.part; part; part = part->next) {
        h = part->elts;
        for (j = 0; j < part->nelts; j++) {
            elts[i] = h[j];
            elts[i].next = nxt[i];
            i++;
        }
    }

    ngx_http_xngin_hdr_reloc_slots(r, &old.part, map);

    r->headers_in.headers.part.elts = elts;
    r->headers_in.headers.part.nelts = n;
    r->headers_in.headers.part.next = NULL;
    r->headers_in.headers.last = &r->headers_in.headers.part;
    r->headers_in.headers.nalloc = nalloc;
    r->headers_in.headers.pool = r->pool;

    return NGX_OK;
}


/* as ngx_http_xngin_parse_hdr_set */
static ngx_int_t
ngx_http_xngin_parse_hdr_unset(ngx_http_request_t *r,
    u_char *data, size_t len, uint64_t count)
{
    ngx_xnap_rbuf_t rb;
    ngx_str_t       s;
    uint64_t        i;

    rb.pos = data;
    rb.end = data + len;
    rb.err = 0;

    for (i = 0; i < count; i++) {
        if (ngx_xnap_rbuf_strlist_next(&rb, &s) != NGX_OK) {
            break;
        }
        if (ngx_http_xngin_hdr_framing(&s)) {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: ignoring agent hdr-unset of framing "
                          "header %V", &s);
            continue;
        }
        if (ngx_http_xngin_hdr_unset(r, &s) == NGX_ERROR) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/*
 * Give the request header name the one value: the first elt of that
 * name takes it and any others go (SPEC 4.3 "replaced": a copy left
 * behind would carry the client's own value upstream), or a new elt is
 * added.  Everything is allocated before the list is touched, so a
 * failure leaves the header as it was.
 *
 * NGX_OK: set.  NGX_DECLINED: refused, an unsafe name or value.
 * NGX_ERROR: no memory, the client's own header still stands
 */
static ngx_int_t
ngx_http_xngin_hdr_set(ngx_http_request_t *r, ngx_str_t *name,
    ngx_str_t *value)
{
    u_char            *low;
    ngx_str_t          nk, nv;
    ngx_uint_t         n, found;
    ngx_table_elt_t   *h, **map;
    ngx_table_elt_t   *stack_map[2 * NGX_HTTP_XNGIN_HDR_STACK];

    if (ngx_http_xngin_hdr_sane(name, value) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: dropping unsafe agent hdr-set "
                      "(name %V)", name);
        return NGX_DECLINED;
    }

    if (ngx_http_xngin_hdr_own(r) != NGX_OK) {
        return NGX_ERROR;
    }

    if (XNGIN_FAULT_HIT(HDR_EDIT, 0)
        || ngx_http_xngin_pool_copy(r->pool, &nv, value->data, value->len)
           != NGX_OK)
    {
        goto nomem;
    }

    n = ngx_http_xngin_hdr_count(r, name, &found);

    if (found) {

        if (found > 1) {
            map = ngx_http_xngin_hdr_scratch(r, n, stack_map);
            if (map == NULL) {
                goto nomem;
            }

            ngx_http_xngin_hdr_remove(r, name, n, found, 1, map);
        }

        /* the removal may have moved it */
        h = ngx_http_xngin_hdr_first(r, name);

        h->value = nv;
        h->next = NULL;
        h->hash = ngx_hash_key_lc(h->lowcase_key ? h->lowcase_key
                                                 : h->key.data,
                                  h->key.len);
        ngx_http_xngin_hdr_in_sync(r, name, h);

        return NGX_OK;
    }

    low = ngx_pnalloc(r->pool, name->len);
    if (low == NULL
        || ngx_http_xngin_pool_copy(r->pool, &nk, name->data, name->len)
           != NGX_OK)
    {
        goto nomem;
    }

    h = ngx_list_push(&r->headers_in.headers);
    if (h == NULL) {
        goto nomem;
    }

    ngx_strlow(low, name->data, name->len);

    h->next = NULL;
    h->key = nk;
    h->value = nv;
    /* real lookup hash — headers_in consumers compare against
       ngx_hash_key_lc values, a placeholder 1 breaks them */
    h->hash = ngx_hash_key_lc(low, name->len);
    h->lowcase_key = low;

    /* a Range the client did not send: its 206 is no answer to the
       client (ngx_http_xngin_range_forwarded) */
    if (name->len == sizeof("range") - 1
        && ngx_strncmp(low, "range", name->len) == 0)
    {
        h->lowcase_key = ngx_http_xngin_range_agent;
    }
#if (XNGIN_NGX_API >= 1029008)
    r->headers_in.count++;
#endif

    ngx_http_xngin_hdr_in_sync(r, name, h);

    return NGX_OK;

nomem:

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "xngin: no memory for agent hdr-set of %V", name);

    return NGX_ERROR;
}


/* elts in the request's header list; *gone = those named name */
static ngx_uint_t
ngx_http_xngin_hdr_count(ngx_http_request_t *r, ngx_str_t *name,
    ngx_uint_t *gone)
{
    ngx_uint_t         i, n;
    ngx_list_part_t   *part;
    ngx_table_elt_t   *h;

    n = 0;
    *gone = 0;

    for (part = &r->headers_in.headers.part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            n++;
            if (h[i].key.len == name->len
                && ngx_strncasecmp(h[i].key.data, name->data, name->len)
                   == 0)
            {
                (*gone)++;
            }
        }
    }

    return n;
}


/*
 * Remove every elt named name from a list the request owns (see
 * ngx_http_xngin_hdr_own), given n and gone from hdr_count and a
 * relocation scratch for at least n elts.  Cannot fail.  With keep the
 * first of them stays, for the caller to give its new value and derive
 * from (ngx_http_xngin_hdr_set).
 *
 * The elts go outright: upstream request builders skip headers only
 * via their conf hide-hash — a mark-suppressed elt misses that lookup
 * and is still emitted as ": <value>" (the suppressed secret reaching
 * upstream).
 *
 * Survivors slide forward in list order, so repeated headers (Cookie,
 * X-Forwarded-For, Via) keep their order upstream, and chains rebuilt
 * in list order (ngx_http_link_multi_headers) still start at the
 * dedicated slot.  map[g] is the new home of elt g: the same parts
 * filled in order, each to capacity; NULL for a removed elt.  A
 * survivor's new home never lies past its old one, so the slide reads
 * each elt before anything overwrites it; the new links are worked out
 * before the slide starts.
 */
static void
ngx_http_xngin_hdr_remove(ngx_http_request_t *r, ngx_str_t *name,
    ngx_uint_t n, ngx_uint_t gone, ngx_uint_t keep, ngx_table_elt_t **map)
{
    ngx_uint_t         i, k, g, seen;
    ngx_list_t        *list;
    ngx_list_part_t   *part, *dst;
    ngx_table_elt_t   *h, e, **nxt;

    if (gone <= keep) {
        return;
    }

    nxt = map + n;

    list = &r->headers_in.headers;
    dst = &list->part;
    k = 0;
    g = 0;
    seen = 0;

    for (part = &list->part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++, g++) {
            if (h[i].key.len == name->len
                && ngx_strncasecmp(h[i].key.data, name->data, name->len)
                   == 0
                && seen++ >= keep)
            {
                map[g] = NULL;
                continue;
            }

            if (k == list->nalloc) {
                dst = dst->next;
                k = 0;
            }

            map[g] = (ngx_table_elt_t *) dst->elts + k++;
        }
    }

    /* a ->next chain links same-named elts only, so a removed elt's
       whole chain goes with it: its slot becomes NULL (a kept first
       elt stays in its slot, its ->next becomes NULL) */
    ngx_http_xngin_hdr_links(r, &list->part, map, nxt, n);
    ngx_http_xngin_hdr_reloc_slots(r, &list->part, map);

    g = 0;
    for (part = &list->part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++, g++) {
            if (map[g] == NULL) {
                continue;
            }

            e = h[i];
            e.next = nxt[g];
            *map[g] = e;
        }
    }

    /* the old part sizes are no longer read: every part before the new
       tail is full, the ones after it are dropped (the embedded first
       part stays, possibly empty) */
    for (part = &list->part; part != dst; part = part->next) {
        part->nelts = list->nalloc;
    }

    dst->nelts = k;
    dst->next = NULL;
    list->last = dst;

#if (XNGIN_NGX_API >= 1029008)
    r->headers_in.count -= ngx_min(gone - keep, r->headers_in.count);
#endif

    if (!keep) {
        ngx_http_xngin_hdr_in_derive(r, name, NULL);
    }
}


/* NGX_OK: no elt named name is left in the list.  Otherwise some may
   be: NGX_DECLINED: refused, an unsafe name; NGX_ERROR: no memory */
ngx_int_t
ngx_http_xngin_hdr_unset(ngx_http_request_t *r, ngx_str_t *name)
{
    ngx_uint_t         n, gone;
    ngx_table_elt_t   *stack_map[2 * NGX_HTTP_XNGIN_HDR_STACK], **map;
    u_char             shown[64];

    if (ngx_http_xngin_hdr_sane(name, NULL) != NGX_OK) {
        n = ngx_http_xngin_hdr_shown(name, shown, sizeof(shown));
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: dropping unsafe agent hdr-unset "
                      "(name \"%*s\")", n, shown);
        return NGX_DECLINED;
    }

    n = ngx_http_xngin_hdr_count(r, name, &gone);

    if (gone == 0) {
        return NGX_OK;
    }

    if (ngx_http_xngin_hdr_own(r) != NGX_OK) {
        return NGX_ERROR;
    }

    map = XNGIN_FAULT_HIT(HDR_EDIT, 0)
          ? NULL : ngx_http_xngin_hdr_scratch(r, n, stack_map);
    if (map == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "xngin: no memory for agent hdr-unset of %V", name);
        return NGX_ERROR;
    }

    ngx_http_xngin_hdr_remove(r, name, n, gone, 0, map);

    return NGX_OK;
}


void
ngx_http_xngin_parse_res_hdr_set(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, u_char *data, size_t len)
{
    ngx_xnap_rbuf_t        rb;
    ngx_str_t              name, vn, vv;
    ngx_xnap_val_t         v;
    ngx_http_xngin_var_t  *kv;

    rb.pos = data;
    rb.end = data + len;
    rb.err = 0;

    while (ngx_xnap_rbuf_kv(&rb, &name, &v) == NGX_OK) {
        if (ngx_xnap_kv_reserved(r->connection->log, &name, &v)
            || v.type != XNAP_VT_STR)
        {
            continue;
        }

        if (ngx_http_xngin_pool_copy(r->pool, &vn, name.data, name.len)
                != NGX_OK
            || ngx_http_xngin_pool_copy(r->pool, &vv, v.s.data, v.s.len)
                != NGX_OK)
        {
            return;
        }

        if (ctx->res_hdr_set == NULL) {
            ctx->res_hdr_set = ngx_array_create(r->pool, 4,
                                              sizeof(ngx_http_xngin_var_t));
            if (ctx->res_hdr_set == NULL) {
                return;
            }
        }

        kv = ngx_array_push(ctx->res_hdr_set);
        if (kv == NULL) {
            return;
        }

        kv->name = vn;
        kv->value = vv;
    }
}


void
ngx_http_xngin_parse_res_hdr_unset(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, u_char *data, size_t len, uint64_t count)
{
    ngx_xnap_rbuf_t  rb;
    ngx_str_t        s, *name;
    uint64_t         i;

    rb.pos = data;
    rb.end = data + len;
    rb.err = 0;

    for (i = 0; i < count; i++) {
        if (ngx_xnap_rbuf_strlist_next(&rb, &s) != NGX_OK) {
            return;
        }

        if (ctx->res_hdr_unset == NULL) {
            ctx->res_hdr_unset = ngx_array_create(r->pool, 4,
                                                sizeof(ngx_str_t));
            if (ctx->res_hdr_unset == NULL) {
                return;
            }
        }

        name = ngx_array_push(ctx->res_hdr_unset);
        if (name == NULL) {
            return;
        }

        if (ngx_http_xngin_pool_copy(r->pool, name, s.data, s.len)
            != NGX_OK)
        {
            ctx->res_hdr_unset->nelts--;
            return;
        }
    }
}


/* first elt named name in the request's header list, or NULL */
static ngx_table_elt_t *
ngx_http_xngin_hdr_first(ngx_http_request_t *r, ngx_str_t *name)
{
    ngx_uint_t         i;
    ngx_list_part_t   *part;
    ngx_table_elt_t   *h;

    for (part = &r->headers_in.headers.part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].key.len == name->len
                && ngx_strncasecmp(h[i].key.data, name->data, name->len)
                   == 0)
            {
                return &h[i];
            }
        }
    }

    return NULL;
}


/*
 * Swap in the agent's request body and rewrite the framing headers to
 * match: no Transfer-Encoding, Content-Length = the new length (none
 * for an empty body).  Everything this needs is allocated first —
 * the subrequest's own header list, the new buf, a private body
 * object for a subrequest, the Content-Length value and elt, and the
 * relocation scratch for both removals — so a failure leaves the body
 * and its framing as they were, and nothing after the swap can fail.
 *
 * A subrequest starts with its parent's request_body pointer: writing
 * the new body through it would replace the parent's body, and every
 * later subrequest's, with this one's.  Such a subrequest gets its own
 * copy of the body object first.
 *
 * freenginx: after an unbuffered read (proxy_request_buffering off,
 * rb->no_buffering) every later ngx_http_read_client_request_body call
 * sets discard_body and clears rb->bufs.  In an error_page hop the
 * hop's proxy makes that call after this step, so a replacement
 * installed there is dropped and the upstream gets the request with
 * no body.  Later agent steps still see the replacement.
 *
 * NGX_OK: the body is swapped.  NGX_DECLINED: it cannot be (not
 * captured, xngin_body_replace off).  NGX_ERROR: no memory for it.
 * Either way short of NGX_OK the original body and framing stand.
 */
ngx_int_t
ngx_http_xngin_apply_req_body(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_request_body_t   *rb = r->request_body, *own;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_http_request_t        *pr;
    ngx_chain_t               *cl;
    ngx_buf_t                 *b;
    ngx_str_t                  cl_val, cl_key, te_name, cl_name;
    ngx_str_t                  rb_name, rbf_name;
    ngx_uint_t                 n, gone;
    ngx_table_elt_t           *h, **map;
    ngx_table_elt_t           *stack_map[2 * NGX_HTTP_XNGIN_HDR_STACK];

    if (rb == NULL) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: req-body ignored, request body not captured");
        return NGX_DECLINED;
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (!lcf->body_replace) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: agent sent req-body despite "
                      "xngin_body_replace off");
        return NGX_DECLINED;
    }

    ngx_str_set(&te_name, "transfer-encoding");
    ngx_str_set(&cl_name, "content-length");
    ngx_str_set(&rb_name, "request_body");
    ngx_str_set(&rbf_name, "request_body_file");

    /* the framing headers change with the body: a subrequest that
       cannot get its own header list keeps both as they are */
    if (ngx_http_xngin_hdr_own(r) != NGX_OK) {
        return NGX_ERROR;
    }

    b = ngx_calloc_buf(r->pool);
    cl = ngx_alloc_chain_link(r->pool);
    if (b == NULL || cl == NULL) {
        return NGX_ERROR;
    }

    own = NULL;

    for (pr = r->parent; pr; pr = pr->parent) {
        if (pr->request_body == rb) {
            own = ngx_palloc(r->pool, sizeof(ngx_http_request_body_t));
            if (own == NULL) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "xngin: no memory for the subrequest's own "
                              "request body, req-body ignored");
                return NGX_ERROR;
            }

            *own = *rb;
            break;
        }
    }

    ngx_str_null(&cl_val);
    ngx_str_null(&cl_key);

    if (ctx->req_body.len) {
        cl_val.data = ngx_pnalloc(r->pool, NGX_OFF_T_LEN);
        if (cl_val.data == NULL) {
            return NGX_ERROR;
        }
        cl_val.len = ngx_snprintf(cl_val.data, NGX_OFF_T_LEN, "%O",
                                 (off_t) ctx->req_body.len) - cl_val.data;

        if (ngx_http_xngin_hdr_first(r, &cl_name) == NULL) {
            if (ngx_http_xngin_pool_copy(r->pool, &cl_key, cl_name.data,
                                         cl_name.len)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
        }
    }

    /* the removals below only shrink the list: room for the elts there
       are now, plus the Content-Length about to be added */
    n = ngx_http_xngin_hdr_count(r, &te_name, &gone);

    map = ngx_http_xngin_hdr_scratch(r, n + 1, stack_map);
    if (map == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "xngin: no memory for the req-body framing headers, "
                      "req-body ignored");
        return NGX_ERROR;
    }

    if (cl_key.len) {
        /* the last step that can fail; the new elt stays out of the
           headers_in slot until the swap below */
        h = ngx_list_push(&r->headers_in.headers);
        if (h == NULL) {
            return NGX_ERROR;
        }

        h->next = NULL;
        h->key = cl_key;
        h->lowcase_key = cl_key.data;
        h->hash = ngx_hash_key(cl_key.data, cl_key.len);
        h->value = cl_val;
#if (XNGIN_NGX_API >= 1029008)
        r->headers_in.count++;
#endif
    }

    /* publish: nothing below can fail */

    /* start/end too: an upstream retry rewinds every request buf to
       its start (ngx_http_upstream_reinit) */
    b->start = ctx->req_body.data;
    b->pos = b->start;
    b->last = ctx->req_body.data + ctx->req_body.len;
    b->end = b->last;
    b->memory = 1;
    b->last_buf = 1;
    b->last_in_chain = 1;
    /* marks the body complete for later steps (body_replaced) */
    b->tag = (ngx_buf_tag_t) &ngx_http_xngin_module;

    cl->buf = b;
    cl->next = NULL;

    if (own) {
        r->request_body = own;
        rb = own;
    }

    rb->bufs = cl;
    rb->buf = NULL;

    /* the body is in memory now: $request_body_file must not name the
       original's file.  Upstream sends rb->bufs; the file's cleanup is
       a pool cleanup of its own and stays */
    rb->temp_file = NULL;

    /* the replacement is the whole body, so a read of the original
       that is still open must deliver nothing more: an unbuffered read
       whose upstream failed into an error_page hop, or a read an early
       answer cut short.  h2 pushes DATA into the body as it arrives,
       whoever reads it (and rb->buf is gone): skip it, as nginx does
       after a failed read.  The bytes left unread end the connection */
    if (r == r->main
        && (r->reading_body
            || (rb->rest >= 0 && !(rb->rest == 0 && rb->last_saved))))
    {
        r->reading_body = 0;
        r->request_body_no_buffering = 0;
        r->keepalive = 0;
        r->lingering_close = 1;
#if (NGX_HTTP_V2)
        if (r->stream) {
            r->stream->skip_data = 1;
        }
#endif
    }

    n = ngx_http_xngin_hdr_count(r, &te_name, &gone);
    ngx_http_xngin_hdr_remove(r, &te_name, n, gone, 0, map);
    r->headers_in.chunked = 0;

    if (ctx->req_body.len == 0) {
        n = ngx_http_xngin_hdr_count(r, &cl_name, &gone);
        ngx_http_xngin_hdr_remove(r, &cl_name, n, gone, 0, map);
        r->headers_in.content_length_n = -1;

    } else {
        /* there or pushed above; the removal may have moved it */
        h = ngx_http_xngin_hdr_first(r, &cl_name);
        if (h) {
            h->value = cl_val;
        }
        r->headers_in.content_length = h;
        r->headers_in.content_length_n = (off_t) ctx->req_body.len;
    }

    ngx_http_xngin_hdr_vars_flush(r, &cl_name);
    ngx_http_xngin_hdr_vars_flush(r, &rb_name);
    ngx_http_xngin_hdr_vars_flush(r, &rbf_name);

    return NGX_OK;
}


/* a request-target rewrite value carries only bytes that can go on the
   wire as they are: no control or space (they would break the request
   line), no '#' (it ends the URI at the upstream parse — the wire form
   is %23) */
static ngx_int_t
ngx_http_xngin_uri_sane(ngx_str_t *v)
{
    ngx_uint_t  i;

    for (i = 0; i < v->len; i++) {
        if (v->data[i] <= 0x20 || v->data[i] == 0x7f
            || v->data[i] == '#')
        {
            return NGX_DECLINED;
        }
    }

    return NGX_OK;
}


/*
 * Swap in the agent's request-target rewrite: req-uri (the whole
 * "/path[?args]") or req-args (the query alone), applied at verdict
 * time — after the verdict arrives, before the resumed phases evaluate
 * the URI for upstream, so rewrite-phase directives (set/rewrite) can
 * no longer express it.  req-uri wins when both are present.
 *
 * req-args replaces r->args verbatim — escaping is the agent's
 * responsibility, an empty value clears the query — and is otherwise
 * a `set $args`: valid_unparsed_uri clears so upstream modules rebuild
 * the target from r->uri/r->args.
 *
 * req-uri applies like a rewrite...break: the path decodes as a
 * request-line URI does (ngx_http_parse_complex_uri — %XX, dot
 * segments, merge_slashes), args after a '?' replace verbatim, no '?'
 * keeps the request's args ("/path?" clears them), internal sets and
 * valid_location/valid_unparsed_uri clear: no re-routing, upstream
 * modules build the target from r->uri/r->args (a proxy_pass URI part
 * no longer strips or prefixes), and $request_uri still names what the
 * client asked for.  A value that is not "/..." or fails the parse is
 * ignored with a warning — the original target stands, as for a denied
 * body's bad content-type.
 *
 * NGX_OK: applied or ignored; NGX_ERROR: no memory, nothing applied.
 */
static ngx_int_t
ngx_http_xngin_apply_req_uri(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_core_srv_conf_t  *cscf;
    ngx_str_t                  path, args, uri_save, exten_save;
    u_char                    *p, *src, *decoded, *uri_ext_save;
    u_char                    *args_start_save, *uri_start_save, *uri_end_save;
    ngx_uint_t                 plus_save, quoted_save, empty_path_save;
    ngx_int_t                  rc;

    ngx_str_null(&args);

    if (!ctx->req_uri_set) {

        if (ctx->req_args_set) {
            if (ngx_http_xngin_uri_sane(&ctx->req_args) != NGX_OK) {
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                              "xngin: req-args carries an unescaped "
                              "control, space or '#', ignored");
                return NGX_OK;
            }
            r->args = ctx->req_args;
            r->valid_unparsed_uri = 0;
        }

        return NGX_OK;
    }

    if (ctx->req_uri.len == 0 || ctx->req_uri.data[0] != '/') {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: req-uri \"%V\" does not start with '/', "
                      "ignored", &ctx->req_uri);
        return NGX_OK;
    }

    if (ngx_http_xngin_uri_sane(&ctx->req_uri) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: req-uri carries an unescaped control, "
                      "space or '#', ignored");
        return NGX_OK;
    }

    p = ngx_strlchr(ctx->req_uri.data, ctx->req_uri.data + ctx->req_uri.len,
                    '?');
    if (p) {
        path.data = ctx->req_uri.data;
        path.len = p - ctx->req_uri.data;
        args.data = p + 1;
        args.len = ctx->req_uri.data + ctx->req_uri.len - (p + 1);

    } else {
        path = ctx->req_uri;
    }

    /* ngx_http_parse_complex_uri reads one byte past r->uri_end
       (ch = *p++ while p <= r->uri_end), expecting a trailing delimiter
       as on the client request line — copy path with a NUL sentinel */
    src = ngx_pnalloc(r->pool, path.len + 1);
    if (src == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(src, path.data, path.len);
    src[path.len] = '\0';

    decoded = ngx_pnalloc(r->pool, path.len);
    if (decoded == NULL) {
        return NGX_ERROR;
    }

    /* ngx_http_parse_complex_uri reads r->uri_start..r->uri_end and
       decodes into r->uri.data, overwriting r->uri_ext, r->args_start,
       r->plus_in_uri and r->quoted_uri — point it at the verdict's
       bytes and keep the request's own state for a restore */
    cscf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);

    uri_save = r->uri;
    exten_save = r->exten;
    uri_ext_save = r->uri_ext;
    args_start_save = r->args_start;
    uri_start_save = r->uri_start;
    uri_end_save = r->uri_end;
    plus_save = r->plus_in_uri;
    quoted_save = r->quoted_uri;
    empty_path_save = r->empty_path_in_uri;

    r->uri_start = src;
    r->uri_end = src + path.len;
    r->uri.data = decoded;
    r->empty_path_in_uri = 0;
    r->plus_in_uri = 0;
    r->quoted_uri = 0;

    rc = ngx_http_parse_complex_uri(r, cscf->merge_slashes);

    r->uri_start = uri_start_save;
    r->uri_end = uri_end_save;
    r->args_start = args_start_save;
    r->empty_path_in_uri = empty_path_save;

    if (rc != NGX_OK) {
        r->uri = uri_save;
        r->exten = exten_save;
        r->uri_ext = uri_ext_save;
        r->plus_in_uri = plus_save;
        r->quoted_uri = quoted_save;
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: req-uri \"%V\" does not parse as a URI, "
                      "ignored", &ctx->req_uri);
        return NGX_OK;
    }

    /* r->uri (decoded) and r->uri.len are the parser's; r->plus_in_uri
       and r->uri_ext describe it now — the request's flags go with it */
    if (p) {
        r->args = args;
    }
    r->valid_unparsed_uri = 0;
    r->valid_location = 0;
    r->internal = 1;
    ngx_http_set_exten(r);

    return NGX_OK;
}


/*
 * Put the replacement request body in place: a req-body, or a streamed
 * one that completed.  A streamed replacement voided the original
 * (ctx->committed), so one that cannot be applied — the body was not
 * captured, or no memory to swap it in — must not let the original
 * through: NGX_ERROR, and the caller answers the fail-close 503
 * ($xngin_error repl).  A plain req-body that cannot be applied is
 * ignored as before (SPEC §6): NGX_OK.  The committed decision ends
 * once the replacement is in place
 */
ngx_int_t
ngx_http_xngin_req_body_put(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    if (ngx_http_xngin_apply_req_body(r, ctx) == NGX_OK) {
        ctx->committed = 0;
        ngx_http_xngin_req_unseal(r, ctx);
        return NGX_OK;
    }

    if (!ctx->committed) {
        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "xngin: streamed request body replacement cannot be "
                  "applied, failing the request");
    ngx_str_set(&ctx->error, "repl");
    return NGX_ERROR;
}


/*
 * While a request replacement is committed the original body is void,
 * but the special response handler follows error_page before it
 * discards the body: a named location keeps the method, and its
 * proxy_pass sends r->request_body.  The error can be the module's 503
 * or one nginx raises itself from the body read (413, 408, 400).  Seal
 * the request with the flag nginx sets once it served an error page, so
 * the error answers as it is; unseal once the replacement is in place
 */
void
ngx_http_xngin_req_seal(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    if (ctx->sealed) {
        return;
    }

    ctx->sealed = 1;
    ctx->seal_error_page = r->error_page;
    r->error_page = 1;
}


void
ngx_http_xngin_req_unseal(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    if (!ctx->sealed) {
        return;
    }

    ctx->sealed = 0;
    r->error_page = ctx->seal_error_page;
}


/*
 * a body-stream verdict accepted on the request stream (a replacement
 * on allow, the deny page on deny): keep the stream registered (undoing
 * the verdict's early teardown) and wait for the agent's BODY frames up
 * to LAST.  The decision is committed: until the body is in place a
 * failure answers the fail-close 503 whatever xngin_fail says
 * (fail_policy; a deny page answers its bare status first), and no
 * error_page hop may carry the request on (seal).  Each step's body
 * stands alone: what an earlier step streamed (already applied to
 * rb->bufs) is dropped.  No retry: a loss mid-body fails
 */
static void
ngx_http_xngin_req_repl_wait(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_xngin_stream_add(c, ctx->stream_id, ctx);
    ctx->conn = c;
    ctx->state = XNAP_ST_SENT;
    ctx->repl_wait = 1;
    ctx->committed = 1;
    ngx_http_xngin_req_seal(ctx->r, ctx);
    ngx_http_xngin_repl_reset(ctx);
    ctx->retried = 1;
    ngx_add_timer(ctx->timer, ngx_http_xngin_step_timeout(lcf, ctx));
}



/* advance a sequential group chain past the just-allowed step: dispatch
   the next step while the request stays suspended.  Always consumes
   the verdict — returns 1 so the caller can simply return NGX_OK. */
static ngx_int_t
ngx_http_xngin_chain_next(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ctx->step++;

    if (ngx_http_xngin_advance(r, ctx, lcf)) {
        return 1;      /* suspended on the new step */
    }

    /* chain resolved inline (async tail / fail-open skips) */
    ngx_http_xngin_resume(r, ctx->status);
    return 1;
}


/* the log fields of an async step's verdict: $xngin_action,
   $xngin_reason, $xngin_score and the vars.  The values reach
   add_header, proxy_set_header and map as well as the log, so they get
   the type and value checks of the fields that become headers: the
   field table's types (ngx_xnap_verdict_field), an action only when it
   names a known one (the engine's copy of the name, never the agent's
   bytes), a reason free of CR/LF/NUL, vars checked value by value
   (parse_vars).  A field that fails its check is ignored.

   A response verdict that has already landed (xngin_response on)
   decided what the client got, and its action, reason and score stay:
   the late request verdict only adds its vars, and for a name both set
   the earlier value wins, as for any two verdicts */
static void
ngx_http_xngin_verdict_log(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    u_char *payload, size_t len)
{
    ngx_xnap_rbuf_t  rb;
    ngx_str_t        name;
    ngx_xnap_val_t   v;
    ngx_uint_t       fields, act, seen;

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    fields = !ctx->resp_logged;
    act = XNAP_ACT_NONE;
    seen = 0;

    while (ngx_xnap_rbuf_kv(&rb, &name, &v) == NGX_OK) {

        switch (ngx_xnap_verdict_field(r->connection->log, &name, &v)) {

        case XNAP_VF_ACTION:
            /* the last one decides, as on the blocking paths */
            act = ngx_xnap_action(&v.s);
            seen = 1;
            break;

        case XNAP_VF_REASON:
            if (fields && ngx_http_xngin_hdr_sane(NULL, &v.s) == NGX_OK) {
                (void) ngx_http_xngin_pool_copy(r->pool, &ctx->reason,
                                                v.s.data, v.s.len);
            }
            break;

        case XNAP_VF_SCORE:
            if (fields) {
                ctx->score = v.i;
            }
            break;

        case XNAP_VF_VARS:
            ngx_http_xngin_parse_vars(r, ctx, v.sub, v.sub_len);
            break;

        default:
            /* the rest is not logged: the request already went on */
            break;
        }
    }

    /* an unknown action leaves $xngin_action empty, as on the blocking
       paths; a verdict with no action entry leaves it alone */
    if (fields && seen) {
        ctx->action = *ngx_xnap_action_name(act);
    }
}


/*
 * malformed: an entry of the verdict does not decode (SPEC §2.2, §3.2).
 * Nothing of it is applied — the fields are applied as they are read,
 * hdr-set and hdr-unset straight to the request, so the whole payload
 * is checked before the first one — and the step's fail policy answers
 * as for a dead agent, logged as err=proto.
 */
ngx_int_t
ngx_http_xngin_verdict(ngx_http_xngin_conn_t *c, ngx_http_xngin_ctx_t *ctx,
    uint64_t sid, u_char *payload, size_t len, ngx_uint_t malformed)
{
    ngx_http_request_t        *r = ctx->r;
    ngx_http_xngin_loc_conf_t *lcf;
    ngx_xnap_rbuf_t            rb;
    ngx_str_t                  name;
    ngx_xnap_val_t             v;
    ngx_str_t                  action = ngx_null_string;  /* for the log */
    ngx_uint_t                 act = XNAP_ACT_NONE;
    ngx_int_t                  status = 0;
    ngx_str_t                  location = ngx_null_string;
    uint64_t                   cache_ttl = 0;
    unsigned                   mutable = 0;   /* verdict has side effects */
    unsigned                   bstream = 0;
    unsigned                   req_body = 0;  /* this verdict's req-body */
    unsigned                   nomem = 0;     /* a header edit was lost */
    unsigned                   final_step;
    ngx_int_t                  rc;

    if (ctx->state == XNAP_ST_DONE && ctx->stream_async
        && ctx->stream_id == sid && ctx->conn == c)
    {
        /* an async step's verdict: the request already went on, so
           only the log fields are taken — the request and response
           stay as nginx made them.  It may land before or after a
           response verdict: the agent time adds up as the response
           verdict's does, so the total is the same in either order,
           and a landed response verdict keeps its RTT, as it keeps
           its action */
        if (ctx->sent_at) {
            int64_t  rtt = ngx_http_xngin_now_us() - ctx->sent_at;

            if (!ctx->resp_logged) {
                ctx->agent_rtt = rtt;
            }
            ctx->sys_us += ctx->rx_us;
            ctx->agent_us += rtt - ctx->rx_us;
        }

        ngx_http_xngin_async_release(ctx, 0);

        if (malformed) {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: async verdict from %V does not decode, "
                          "none of it logged", &c->agent->url_text);
            ngx_str_set(&ctx->error, "proto");
            return NGX_OK;
        }

        ngx_http_xngin_verdict_log(r, ctx, payload, len);
        return NGX_OK;
    }

    if (ctx->state != XNAP_ST_SENT || ctx->stream_id != sid
        || ctx->conn != c)
    {
        /* stale frame: an earlier step's stream — e.g. an async step's
           late verdict landing after the chain moved to another conn's
           stream (stream ids collide across connections) */
        return NGX_OK;
    }

    if (ctx->sent_at) {
        ctx->agent_rtt = ngx_http_xngin_now_us() - ctx->sent_at;
        ctx->sys_us += ctx->rx_us;
        ctx->agent_us = ctx->agent_rtt - ctx->rx_us;
    }

    ngx_http_xngin_stream_del(c, ctx->stream_id);
    ctx->conn = NULL;
    ctx->state = XNAP_ST_DONE;

    if (ctx->timer && ctx->timer->timer_set) {
        ngx_del_timer(ctx->timer);
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);
    if (ngx_http_xngin_ctx_moved(r, ctx, lcf)) {
        /* error_page/internal redirect moved the request off the
           location that dispatched this step — the verdict is stale */
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: late verdict dropped, request left its "
                      "xngin location");
        ctx->status = NGX_DECLINED;
        return NGX_OK;
    }

    if (malformed) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "xngin: verdict from %V does not decode, failing "
                      "the request as a protocol error",
                      &c->agent->url_text);
        ngx_str_set(&ctx->error, "proto");
        ngx_http_xngin_fail(ctx, "proto");
        return NGX_OK;
    }

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    while ((rc = ngx_xnap_rbuf_kv(&rb, &name, &v)) == NGX_OK) {

        /* the field table skips an entry of another type than its
           field's: an earlier entry of the same name stands.  An IPV4
           "deny", a KVL's entries as a req-body, a UINT req-body (an
           empty body upstream) or a STRLIST's item count as a TTL or a
           body-stream opt-in must not decide the request */
        switch (ngx_xnap_verdict_field(r->connection->log, &name, &v)) {

        case XNAP_VF_ACTION:
            /* the last one decides; any other value than the three
               known ones is an unknown action (deny 500 below) */
            action = v.s;
            act = ngx_xnap_action(&v.s);
            break;

        case XNAP_VF_STATUS:
            status = (ngx_int_t) v.i;
            break;

        case XNAP_VF_BODY:
            (void) ngx_http_xngin_pool_copy(r->pool, &ctx->deny_body,
                                            v.s.data, v.s.len);
            break;

        case XNAP_VF_CONTENT_TYPE:
            if (ngx_http_xngin_hdr_sane(NULL, &v.s) == NGX_OK) {
                (void) ngx_http_xngin_pool_copy(r->pool, &ctx->deny_ctype,
                                                v.s.data, v.s.len);
            }
            break;

        case XNAP_VF_LOCATION:
            if (ngx_http_xngin_hdr_sane(NULL, &v.s) == NGX_OK
                && ngx_http_xngin_pool_copy(r->pool, &location,
                                            v.s.data, v.s.len) == NGX_OK)
            {
                mutable = 1;
            }
            break;

        case XNAP_VF_HDR_SET:
            if (ngx_http_xngin_parse_hdr_set(r, v.sub, v.sub_len)
                != NGX_OK)
            {
                nomem = 1;
            }
            mutable = 1;
            break;

        case XNAP_VF_HDR_UNSET:
            if (ngx_http_xngin_parse_hdr_unset(r, v.sub, v.sub_len, v.u)
                != NGX_OK)
            {
                nomem = 1;
            }
            mutable = 1;
            break;

        case XNAP_VF_REQ_BODY:
            if (ngx_http_xngin_pool_copy(r->pool, &ctx->req_body,
                                         v.s.data, v.s.len) == NGX_OK)
            {
                ctx->req_body_set = 1;
                req_body = 1;
                mutable = 1;
            }
            break;

        case XNAP_VF_REQ_URI:
            if (ngx_http_xngin_pool_copy(r->pool, &ctx->req_uri,
                                         v.s.data, v.s.len) == NGX_OK)
            {
                ctx->req_uri_set = 1;
                mutable = 1;
            }
            break;

        case XNAP_VF_REQ_ARGS:
            if (ngx_http_xngin_pool_copy(r->pool, &ctx->req_args,
                                         v.s.data, v.s.len) == NGX_OK)
            {
                ctx->req_args_set = 1;
                mutable = 1;
            }
            break;

        case XNAP_VF_RES_HDR_SET:
            ngx_http_xngin_parse_res_hdr_set(r, ctx, v.sub, v.sub_len);
            break;

        case XNAP_VF_RES_HDR_UNSET:
            ngx_http_xngin_parse_res_hdr_unset(r, ctx, v.sub, v.sub_len, v.u);
            break;

        case XNAP_VF_RES_BODY:
            if (ngx_http_xngin_pool_copy(r->pool, &ctx->res_body,
                                         v.s.data, v.s.len) == NGX_OK)
            {
                ctx->res_body_set = 1;
                mutable = 1;
            }
            break;

        case XNAP_VF_VARS:
            ngx_http_xngin_parse_vars(r, ctx, v.sub, v.sub_len);
            mutable = 1;   /* vars would be lost on a cache hit */
            break;

        case XNAP_VF_CACHE_TTL:
            /* past 32 bits: the longest TTL, not a wrapped one */
            cache_ttl = ngx_min(v.u, NGX_MAX_UINT32_VALUE);
            break;

        case XNAP_VF_REASON:
            /* surfaces as $xngin_reason (and is replayed from the
               verdict cache): same CR/LF/NUL check as vars */
            if (ngx_http_xngin_hdr_sane(NULL, &v.s) == NGX_OK) {
                (void) ngx_http_xngin_pool_copy(r->pool, &ctx->reason,
                                                v.s.data, v.s.len);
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
            /* cache-key: accepted for forward-compat, the engine key is
               authoritative; skipped and unknown entries */
            break;
        }
    }

    /* $xngin_action: the engine's name of a known action, never the
       agent's bytes: empty for an unknown one and for a redirect left
       without a location (it answers as one, deny 500) */
    ctx->action = *ngx_xnap_action_name(
                      (act == XNAP_ACT_REDIRECT && location.len == 0)
                      ? XNAP_ACT_NONE : act);

    /* body and content-type describe a deny's page and nothing else:
       kept past an allow or a redirect they would turn this answer or
       a later one (a next step's plain deny, a fail-close 503) into a
       page, sent with no status of its own (ngx_http_xngin_terminal
       takes the page path on deny_body alone) */
    if (act != XNAP_ACT_DENY) {
        ngx_str_null(&ctx->deny_body);
        ngx_str_null(&ctx->deny_ctype);
    }

    /* res-hdr ops / res-body must survive an internal redirect: the
       hop zeroes r->ctx but a later ctx still owes the client these
       mutations */
    ngx_http_xngin_persist_save(r, ctx);

    if (ctx->async) {
        /* request already proceeded; store outcome for logging only */
        return NGX_OK;
    }

    /*
     * xngin_upload_drain off: a terminal verdict (deny/redirect/error)
     * that lands while the upload is still in flight answers right away
     * and closes the connection instead of draining the body to keep it
     * alive.  Resume treats early_close as "run phases now".
     */
    final_step = (ctx->step + 1 >= lcf->steps->nelts);

    /* apply */
    if (act == XNAP_ACT_ALLOW) {
        if (nomem) {
            /* a lost hdr-set or hdr-unset: the request still carries
               the client's own header where the agent wanted another
               or none, so this is no allow.  Fail policy, as for the
               URI rewrite below; the rest of the verdict's request
               edits go with it.  A deny or redirect sends nothing
               upstream and stands */
            ctx->req_uri_set = 0;
            ctx->req_args_set = 0;
            if (req_body) {
                ctx->req_body_set = 0;
            }
            ngx_str_set(&ctx->error, "nomem");
            ngx_http_xngin_fail(ctx, "nomem");
            return NGX_OK;
        }

        /* xngin_body_replace gates replacements only: a deny's
           streamed page replaces nothing upstream sees */
        if (bstream && !lcf->body_replace) {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "xngin: agent sent body-stream despite "
                          "xngin_body_replace off");
            bstream = 0;
        }

        /* the URI rewrite goes in at verdict time: a later step's
           NOTIFY must carry it, and the resumed phases evaluate it for
           upstream — no connection, cache or output state depends on
           it yet, so nothing needs unwinding.  Each verdict's rewrite
           applies once — the flags clear with it; a rewrite survives
           on r->uri/r->args themselves */
        if (ctx->req_uri_set || ctx->req_args_set) {
            rc = ngx_http_xngin_apply_req_uri(r, ctx);
            ctx->req_uri_set = 0;
            ctx->req_args_set = 0;
            if (rc != NGX_OK) {
                ngx_str_set(&ctx->error, "nomem");
                ngx_http_xngin_fail(ctx, "nomem");
                return NGX_OK;
            }
        }
        if (bstream) {
            /*
             * streamed request-body replacement: keep the stream
             * registered (undoing the early teardown above) and wait
             * for the agent's BODY frames, terminated by LAST.
             */
            /* the streamed body supersedes a req-body of the same
               verdict: body_post must not apply it after a mid-upload
               verdict */
            if (req_body) {
                ctx->req_body_set = 0;
            }
            ngx_http_xngin_req_repl_wait(c, ctx, lcf);
            return NGX_OK;
        }
        if (!final_step) {
            /* swap before the next step's BODY frames are framed */
            if (ctx->req_body_set && ctx->body_read
                && ngx_http_xngin_req_body_put(r, ctx) != NGX_OK)
            {
                ngx_http_xngin_fail(ctx, "repl");
                return NGX_OK;
            }
            ngx_http_xngin_chain_next(r, ctx, lcf);
            return NGX_OK;
        }
        /* mid-upload early verdict: body_post applies once the read
           machinery has finished with rb->bufs.  A streamed body an
           earlier step deferred there goes in here when this step's
           verdict comes after the read */
        if (ctx->req_body_set && ctx->body_read
            && ngx_http_xngin_req_body_put(r, ctx) != NGX_OK)
        {
            ngx_http_xngin_fail(ctx, "repl");
            return NGX_OK;
        }
        if (ctx->cache_key_val.len && cache_ttl && !mutable) {
            ngx_http_xngin_cache_store(r, ctx, &ctx->cache_key_val,
                                       (uint32_t) cache_ttl,
                            &ngx_http_xngin_cur_step(lcf, ctx)->group->name);
        }
        ngx_http_xngin_resume(r, NGX_DECLINED);
        return NGX_OK;
    }

    if (act == XNAP_ACT_DENY) {
        unsigned  cacheable;

        ctx->deny_status = (status >= 400 && status < 600)
                           ? status : NGX_HTTP_FORBIDDEN;
        cacheable = (ctx->cache_key_val.len && cache_ttl && !mutable
                     && final_step);

        if (bstream) {
            /*
             * streamed deny page (SPEC §6): keep the stream registered
             * and collect the agent's BODY frames up to LAST, as for a
             * replacement.  ngx_http_xngin_req_deny_done answers with
             * the page; a page that fails answers the bare deny status
             * (ngx_http_xngin_deny_bare, from ngx_http_xngin_fail),
             * never the fail policy: the decision is the deny.
             */
            ctx->repl_deny = 1;
            /* the streamed page supersedes an inline body (also on its
               failure), and a deny's req-body must not be put in place
               by body_post (that would unseal) */
            ngx_str_null(&ctx->deny_body);
            ctx->req_body_set = 0;
            /* the agent decided: stop feeding it the upload, so a
               timeout or a lost conn takes ngx_http_xngin_fail, not
               the stream_failed wait for the upload's end; and stop
               counting it against xngin_body_max, so a chunked upload
               growing past it while the page is due does not turn the
               deny into a 413 */
            ctx->body_stream = 0;
            ctx->body_track = 0;
            /* the cache stores the page once it completes, never at
               the verdict (early_close is decided then too) */
            ctx->cache_ttl = (uint32_t) cache_ttl;
            ctx->deny_cacheable = cacheable;
            /* committed is the safety net: a failure path that misses
               repl_deny answers the fail-close 503, never a pass; and
               a re-dispatch (retried) could turn the deny into an
               allow */
            ngx_http_xngin_req_repl_wait(c, ctx, lcf);
            return NGX_OK;
        }

        if (cacheable) {
            ngx_http_xngin_cache_store(r, ctx, &ctx->cache_key_val,
                                       (uint32_t) cache_ttl,
                            &ngx_http_xngin_cur_step(lcf, ctx)->group->name);
        }

        /* deny is terminal: resume finalizes it directly (deny_content
           emits the custom body) — DECLINED through phases leaked it to
           try_files fallbacks, named locations and mirror subrequests */
        ngx_http_xngin_req_deny_answer(r, ctx, lcf);
        return NGX_OK;
    }

    if (act == XNAP_ACT_REDIRECT && location.len) {
        ngx_table_elt_t  *loch;

        loch = ngx_list_push(&r->headers_out.headers);
        if (loch == NULL) {
            /* per-request alloc failure must not kill the shared agent
               conn — NGX_OK here, the request got its 500 */
            ngx_http_xngin_resume(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return NGX_OK;
        }

        loch->hash = 1;
        ngx_str_set(&loch->key, "Location");
        loch->value = location;
        loch->next = NULL;
        r->headers_out.location = loch;

        if (!ngx_http_xngin_redirect_status(status)) {
            status = NGX_HTTP_MOVED_TEMPORARILY;
        }

        if (!ctx->body_read && !lcf->upload_drain) {
            ctx->early_close = 1;
        }

        ngx_http_xngin_resume(r, status);
        return NGX_OK;
    }

    /* missing/unknown action: deny 500 (spec fail-closed) */
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "xngin: malformed verdict action \"%V\"", &action);
    if (!ctx->body_read && !lcf->upload_drain) {
        ctx->early_close = 1;
    }
    ngx_http_xngin_resume(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
    return NGX_OK;
}
