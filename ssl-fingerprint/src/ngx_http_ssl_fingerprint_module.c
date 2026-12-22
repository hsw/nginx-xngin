/*
 * ngx_http_ssl_fingerprint_module — patch-free fingerprinting:
 * JA4/JA4one/JA4L, JA4H, JA4T, HTTP/2 and HTTP/3 fingerprints.
 *
 * The fingerprint formats and parsing semantics track the xngin module.
 * No nginx or OpenSSL source patches are needed: ClientHello bytes are
 * captured via SSL_CTX_set_msg_callback at postconfiguration, h2/h3
 * streams are teed off c->recv, and JA4T reads the kernel-saved SYN on
 * Linux listeners with xngin_tcp_inspect on.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (NGX_HTTP_SSL)
#include <ngx_http_ssl_module.h>
#endif

#include "ngx_ssl_fingerprint.h"


extern ngx_int_t ngx_ssl_fp_ja4h(ngx_http_request_t *r, ngx_str_t *fp,
    ngx_str_t *raw);


static ngx_int_t ngx_http_ssl_fingerprint_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_ssl_fingerprint_postconfig(ngx_conf_t *cf);
static void *ngx_http_ssl_fingerprint_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_ssl_fingerprint_merge_srv_conf(ngx_conf_t *cf,
    void *parent, void *child);
static void *ngx_http_ssl_fingerprint_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_ssl_fingerprint_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);

static ngx_int_t ngx_http_ssl_greased(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_ssl_ja4(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_ssl_ja4one(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_ssl_ja4l(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_http2_fingerprint(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_h2_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_h3_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_ja4h_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_ja4t_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_quic_tps_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_quic_gir_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_fp_skipped_var(ngx_http_request_t *r,
                            ngx_http_variable_value_t *v, uintptr_t data);

typedef struct {
    ngx_flag_t  ja4;
} ngx_http_ssl_fingerprint_conf_t;

typedef struct {
    ngx_str_t   fp;
    ngx_str_t   raw;
    unsigned    fp_done:1;
    unsigned    raw_done:1;
} ngx_http_ssl_fp_ja4h_cache_t;

static ngx_command_t  ngx_http_ssl_fingerprint_commands[] = {
    { ngx_string("ja4"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
      |NGX_HTTP_LIF_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_ssl_fingerprint_conf_t, ja4),
      NULL },

    { ngx_string("xngin_tls_inspect"),
      NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_ssl_fp_srv_conf_t, tls_inspect),
      NULL },

    { ngx_string("xngin_h2_inspect"),
      NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_ssl_fp_srv_conf_t, h2_inspect),
      NULL },

    { ngx_string("xngin_tcp_inspect"),
      NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_ssl_fp_srv_conf_t, tcp_inspect),
      NULL },

      ngx_null_command
};

static ngx_http_module_t ngx_http_ssl_fingerprint_module_ctx = {
    ngx_http_ssl_fingerprint_init,        /* preconfiguration */
    ngx_http_ssl_fingerprint_postconfig,  /* postconfiguration */
    NULL,                           /* create main configuration */
    NULL,                           /* init main configuration */
    ngx_http_ssl_fingerprint_create_srv_conf,   /* create server configuration */
    ngx_http_ssl_fingerprint_merge_srv_conf,    /* merge server configuration */
    ngx_http_ssl_fingerprint_create_loc_conf,   /* create location configuration */
    ngx_http_ssl_fingerprint_merge_loc_conf     /* merge location configuration */
};

ngx_module_t ngx_http_ssl_fingerprint_module = {
    NGX_MODULE_V1,
    &ngx_http_ssl_fingerprint_module_ctx, /* module context */
    ngx_http_ssl_fingerprint_commands,    /* module directives */
    NGX_HTTP_MODULE,                      /* module type */
    NULL,                                 /* init master */
    ngx_ssl_fp_h2fp_init,                 /* init module */
    NULL,                                 /* init process */
    NULL,                                 /* init thread */
    NULL,                                 /* exit thread */
    NULL,                                 /* exit process */
    NULL,                                 /* exit master */
    NGX_MODULE_V1_PADDING};

static ngx_http_variable_t ngx_http_ssl_fingerprint_variables_list[] = {
    {ngx_string("http_ssl_greased"), NULL, ngx_http_ssl_greased,
     0, 0, 0},
    {ngx_string("http_ssl_ja4"), NULL, ngx_http_ssl_ja4,
     0, 0, 0},
    {ngx_string("http2_fingerprint"), NULL, ngx_http_http2_fingerprint,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},

    {ngx_string("xngin_ja4"), NULL, ngx_http_ssl_ja4,
     1, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_ja4one"), NULL, ngx_http_ssl_ja4one,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_ja4l"), NULL, ngx_http_ssl_ja4l,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_h2fp"), NULL, ngx_http_fp_h2_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_h3fp"), NULL, ngx_http_fp_h3_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_ja4h"), NULL, ngx_http_fp_ja4h_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_ja4h_raw"), NULL, ngx_http_fp_ja4h_var,
     1, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_ja4t"), NULL, ngx_http_fp_ja4t_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_quic_tps"), NULL, ngx_http_fp_quic_tps_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_quic_gir"), NULL, ngx_http_fp_quic_gir_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    {ngx_string("xngin_fp_skipped"), NULL, ngx_http_fp_skipped_var,
     0, NGX_HTTP_VAR_NOCACHEABLE, 0},
    ngx_http_null_variable
};


static void
ngx_http_fp_value(ngx_http_variable_value_t *v, ngx_str_t *fp)
{
    if (fp == NULL || fp->len == 0) {
        v->not_found = 1;
        return;
    }

    v->data = fp->data;
    v->len = fp->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
}


static ngx_int_t
ngx_http_ssl_greased(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_ssl_fingerprint_conf_t  *lcf;
    ngx_flag_t                        greased;

    v->not_found = 1;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_ssl_fingerprint_module);
    if (lcf->ja4 == 0) {
        return NGX_OK;
    }

    if (r->connection->ssl == NULL) {
        return NGX_OK;
    }

#if (NGX_SSL)
    if (ngx_ssl_fp_greased(r->connection, &greased) != NGX_OK) {
        return NGX_OK;
    }

    v->len = 1;
    v->data = (u_char*) (greased ? "1" : "0");
    v->not_found = 0;
    v->valid = 1;
#endif

    return NGX_OK;
}

static ngx_int_t
ngx_http_ssl_ja4(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_ssl_fingerprint_conf_t  *lcf;
    ngx_str_t                         fp;

    v->not_found = 1;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_ssl_fingerprint_module);
    if (!data && lcf->ja4 == 0) {
        return NGX_OK;
    }

    if (r->connection->ssl == NULL) {
        return NGX_OK;
    }

#if (NGX_SSL)
    if (ngx_ssl_fp_ja4(r->connection, &fp) != NGX_OK) {
        return NGX_OK;
    }

    ngx_http_fp_value(v, &fp);
#endif

    return NGX_OK;
}

static ngx_int_t
ngx_http_ssl_ja4one(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t  fp;

    v->not_found = 1;

    if (r->connection->ssl == NULL) {
        return NGX_OK;
    }

#if (NGX_SSL)
    if (ngx_ssl_fp_ja4one(r->connection, &fp) != NGX_OK) {
        return NGX_OK;
    }

    ngx_http_fp_value(v, &fp);
#endif

    return NGX_OK;
}

static ngx_int_t
ngx_http_ssl_ja4l(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t  fp;

    v->not_found = 1;

    if (r->connection->ssl == NULL) {
        return NGX_OK;
    }

#if (NGX_SSL)
    if (ngx_ssl_fp_ja4l(r->connection, &fp) != NGX_OK) {
        return NGX_OK;
    }

    ngx_http_fp_value(v, &fp);
#endif

    return NGX_OK;
}

static ngx_int_t
ngx_http_http2_fingerprint(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_ssl_fingerprint_conf_t  *lcf;
    ngx_str_t                         fp;

    v->not_found = 1;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_ssl_fingerprint_module);
    if (lcf->ja4 == 0) {
        return NGX_OK;
    }

    if (r->stream == NULL) {
        return NGX_OK;
    }

    if (ngx_ssl_fp_h2fp(r->connection, &fp) != NGX_OK) {
        return NGX_OK;
    }

    ngx_http_fp_value(v, &fp);
    return NGX_OK;
}

static ngx_int_t
ngx_http_fp_h2_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    v->not_found = 1;
    ngx_http_fp_value(v, ngx_ssl_fp_h2fp_get(r->connection));
    return NGX_OK;
}

static ngx_int_t
ngx_http_fp_h3_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    v->not_found = 1;
    ngx_http_fp_value(v, ngx_ssl_fp_h3fp_get(r->connection));
    return NGX_OK;
}


static void
ngx_http_ssl_fp_ja4h_cache_noop(void *data)
{
}


static ngx_http_ssl_fp_ja4h_cache_t *
ngx_http_ssl_fp_ja4h_cache(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t               *cln;
    ngx_http_ssl_fp_ja4h_cache_t     *jc;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_ssl_fp_ja4h_cache_noop) {
            return cln->data;
        }
    }

    jc = ngx_pcalloc(r->pool, sizeof(ngx_http_ssl_fp_ja4h_cache_t));
    if (jc == NULL) {
        return NULL;
    }
    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NULL;
    }
    cln->handler = ngx_http_ssl_fp_ja4h_cache_noop;
    cln->data = jc;
    return jc;
}

static ngx_int_t
ngx_http_fp_ja4h_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_request_t            *mr;
    ngx_http_ssl_fp_ja4h_cache_t  *jc;

    v->not_found = 1;

    mr = r->main;
    jc = ngx_http_ssl_fp_ja4h_cache(mr);
    if (jc == NULL) {
        return NGX_OK;
    }

    if (data) {
        if (!jc->raw_done) {
            jc->raw_done = 1;
            (void) ngx_ssl_fp_ja4h(mr, &jc->fp, &jc->raw);
            jc->fp_done = 1;
        }
        ngx_http_fp_value(v, &jc->raw);
        return NGX_OK;
    }

    if (!jc->fp_done) {
        jc->fp_done = 1;
        (void) ngx_ssl_fp_ja4h(mr, &jc->fp, NULL);
    }
    ngx_http_fp_value(v, &jc->fp);
    return NGX_OK;
}

static ngx_int_t
ngx_http_fp_ja4t_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
    v->not_found = 1;
    ngx_http_fp_value(v, ngx_ssl_fp_ja4t_get(r->connection));
    return NGX_OK;
}

static ngx_int_t
ngx_http_fp_quic_tps_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
#if (NGX_SSL)
    ngx_str_t  fp;

    v->not_found = 1;
    if (ngx_ssl_fp_quic_tps(r->connection, &fp) == NGX_OK) {
        ngx_http_fp_value(v, &fp);
    }
#else
    v->not_found = 1;
#endif
    return NGX_OK;
}

static ngx_int_t
ngx_http_fp_quic_gir_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
#if (NGX_SSL)
    ngx_flag_t  gir;

    v->not_found = 1;
    if (ngx_ssl_fp_quic_gir(r->connection, &gir) == NGX_OK && gir) {
        v->data = (u_char *) "1";
        v->len = 1;
        v->valid = 1;
        v->not_found = 0;
    }
#else
    v->not_found = 1;
#endif
    return NGX_OK;
}


static ngx_int_t
ngx_http_fp_skipped_var(ngx_http_request_t *r,
                 ngx_http_variable_value_t *v, uintptr_t data)
{
#if (NGX_SSL)
    u_char              buf[96], *p, *out;
    ngx_uint_t          skip;
    size_t              len;
    ngx_ssl_fp_hello_t  *hello;

    p = buf;
    skip = ngx_ssl_fp_tls_skipped(r->connection);

#define NGX_HTTP_FP_SKIP_ADD(bit, name)                                      \
    if (skip & (bit)) {                                                      \
        if (p != buf) { *p++ = ','; }                                        \
        p = ngx_cpymem(p, name, sizeof(name) - 1);                           \
    }

    NGX_HTTP_FP_SKIP_ADD(NGX_SSL_FP_SKIP_CH, "ch-raw")
    NGX_HTTP_FP_SKIP_ADD(NGX_SSL_FP_SKIP_JA4, "ja4")
    NGX_HTTP_FP_SKIP_ADD(NGX_SSL_FP_SKIP_JA4L, "ja4l")
    NGX_HTTP_FP_SKIP_ADD(NGX_SSL_FP_SKIP_QUIC_TP, "quic-tp")

#undef NGX_HTTP_FP_SKIP_ADD

    /* h2 without a tee, for the whole connection: accepted 0-RTT over
       TCP delivers the preface before the Finished installs it */
    hello = ngx_ssl_fp_hello(r->connection);
    if ((hello && hello->h2fp
         && r->http_version == NGX_HTTP_VERSION_20
         && ngx_ssl_fp_h2fp_get(r->connection) == NULL)
        || ngx_ssl_fp_h2fp_skipped(r->connection))
    {
        if (p != buf) { *p++ = ','; }
        p = ngx_cpymem(p, "h2-fp", 5);
    }
    if (ngx_ssl_fp_h3fp_skipped(r->connection)) {
        if (p != buf) { *p++ = ','; }
        p = ngx_cpymem(p, "h3-fp", 5);
    }

    if (p == buf) {
        v->not_found = 1;
        return NGX_OK;
    }

    len = p - buf;
    out = ngx_pnalloc(r->pool, len);
    if (out == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }
    ngx_memcpy(out, buf, len);

    v->data = out;
    v->len = len;
    v->valid = 1;
    v->not_found = 0;
#else
    v->not_found = 1;
#endif
    return NGX_OK;
}

static void *
ngx_http_ssl_fingerprint_create_srv_conf(ngx_conf_t *cf)
{
    ngx_ssl_fp_srv_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_ssl_fp_srv_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->tls_inspect = NGX_CONF_UNSET;
    conf->h2_inspect = NGX_CONF_UNSET;
    conf->tcp_inspect = NGX_CONF_UNSET;

    return conf;
}

static char *
ngx_http_ssl_fingerprint_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child)
{
    ngx_ssl_fp_srv_conf_t *prev = parent;
    ngx_ssl_fp_srv_conf_t *conf = child;

    /* the standalone module's historic behavior is fingerprint-on-load;
       tcp inspect stays opt-in because it flips TCP_SAVE_SYN on listeners */
    ngx_conf_merge_value(conf->tls_inspect, prev->tls_inspect, 1);
    ngx_conf_merge_value(conf->h2_inspect, prev->h2_inspect, 1);
    ngx_conf_merge_value(conf->tcp_inspect, prev->tcp_inspect, 0);

    return NGX_CONF_OK;
}

static void *
ngx_http_ssl_fingerprint_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_ssl_fingerprint_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_ssl_fingerprint_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->ja4 = NGX_CONF_UNSET;

    return conf;
}

static char *
ngx_http_ssl_fingerprint_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child)
{
    ngx_http_ssl_fingerprint_conf_t *prev = parent;
    ngx_http_ssl_fingerprint_conf_t *conf = child;

    ngx_conf_merge_value(conf->ja4, prev->ja4, 1);

    return NGX_CONF_OK;
}

static ngx_int_t
ngx_http_ssl_fingerprint_init(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_ssl_fingerprint_variables_list; v->name.len; v++) {

        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }
        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_ssl_fingerprint_postconfig(ngx_conf_t *cf)
{
#if (NGX_SSL) && (NGX_HTTP_SSL)
    /* every server block's SSL_CTX exists by now (created at
       merge_srv_conf); install the msg callback where TLS and/or h2
       inspection is enabled.  TLS capture costs ~a memcpy per hello;
       JA4/h2 compute stays lazy. */
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_core_srv_conf_t  **cscfp;
    ngx_http_ssl_srv_conf_t    *sscf;
    ngx_ssl_fp_srv_conf_t      *xscf;
    ngx_uint_t                  s;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;
    for (s = 0; s < cmcf->servers.nelts; s++) {
        sscf = cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
        if (sscf == NULL || sscf->ssl.ctx == NULL) {
            continue;
        }

        xscf = cscfp[s]->ctx
               ->srv_conf[ngx_http_ssl_fingerprint_module.ctx_index];
        if (xscf == NULL || (!xscf->tls_inspect && !xscf->h2_inspect)) {
            continue;
        }

        if (xscf->h2_inspect) {
            if (xscf->tls_inspect) {
                ngx_ssl_fp_msg_cb_set_h2(sscf->ssl.ctx);
            } else {
                ngx_ssl_fp_msg_cb_set_h2_only(sscf->ssl.ctx);
            }
        } else {
            ngx_ssl_fp_msg_cb_set(sscf->ssl.ctx);
        }

        if (ngx_ssl_fp_quic_ch_hook(sscf->ssl.ctx, cf->pool,
                                    xscf->tls_inspect,
                                    xscf->h2_inspect)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }
#endif

    return NGX_OK;
}
