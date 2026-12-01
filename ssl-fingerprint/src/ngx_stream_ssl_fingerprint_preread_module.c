/*
 * ngx_stream_ssl_fingerprint_preread_module — $stream_ssl_greased,
 * $stream_ssl_ja4.  Feature-compatible with phuslu's stream preread
 * module (minus JA3) but patch-free: the ClientHello capture rides
 * SSL_CTX_set_msg_callback installed at stream postconfiguration.
 *
 * Only compiled when nginx is built --with-stream + stream_ssl.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

#if (NGX_STREAM_SSL)
#include <ngx_stream_ssl_module.h>
#endif

#include "ngx_ssl_fingerprint.h"


static ngx_int_t ngx_stream_ssl_fingerprint_preread_init(ngx_conf_t *cf);
static void *ngx_stream_ssl_fingerprint_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_ssl_fingerprint_merge_srv_conf(ngx_conf_t *cf,
    void *parent, void *child);

typedef struct {
    ngx_flag_t  ja4;
} ngx_stream_ssl_fingerprint_conf_t;

static ngx_command_t  ngx_stream_ssl_fingerprint_commands[] = {
    { ngx_string("ja4"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_ssl_fingerprint_conf_t, ja4),
      NULL },

      ngx_null_command
};

static ngx_stream_module_t  ngx_stream_ssl_fingerprint_preread_module_ctx = {
    NULL,                                     /* preconfiguration */
    ngx_stream_ssl_fingerprint_preread_init,  /* postconfiguration */
    NULL,                                     /* create main configuration */
    NULL,                                     /* init main configuration */
    ngx_stream_ssl_fingerprint_create_srv_conf,       /* create server configuration */
    ngx_stream_ssl_fingerprint_merge_srv_conf         /* merge server configuration */
};

ngx_module_t  ngx_stream_ssl_fingerprint_preread_module = {
    NGX_MODULE_V1,
    &ngx_stream_ssl_fingerprint_preread_module_ctx,      /* module context */
    ngx_stream_ssl_fingerprint_commands,                /* module directives */
    NGX_STREAM_MODULE,                                   /* module type */
    NULL,                                                /* init master */
    NULL,                                                /* init module */
    NULL,                                                /* init process */
    NULL,                                                /* init thread */
    NULL,                                                /* exit thread */
    NULL,                                                /* exit process */
    NULL,                                                /* exit master */
    NGX_MODULE_V1_PADDING
};

static ngx_int_t
ngx_stream_ssl_greased(ngx_stream_session_t *s,
                 ngx_stream_variable_value_t *v, uintptr_t data)
{
    ngx_stream_ssl_fingerprint_conf_t  *scf;
    ngx_flag_t                          greased;

    v->not_found = 1;

    scf = ngx_stream_get_module_srv_conf(s,
        ngx_stream_ssl_fingerprint_preread_module);
    if (scf->ja4 == 0) {
        return NGX_OK;
    }

    if (s->connection == NULL)
    {
        return NGX_OK;
    }

    if (s->connection->ssl == NULL)
    {
        return NGX_OK;
    }

#if (NGX_SSL)
    if (ngx_ssl_fp_greased(s->connection, &greased) != NGX_OK)
    {
        return NGX_OK;
    }

    v->len = 1;
    v->data = (u_char*)(greased ? "1" : "0");

    v->valid = 1;
    v->not_found = 0;
#endif

    return NGX_OK;
}

static ngx_int_t
ngx_stream_ssl_ja4(ngx_stream_session_t *s,
                 ngx_stream_variable_value_t *v, uintptr_t data)
{
    ngx_stream_ssl_fingerprint_conf_t  *scf;
    ngx_str_t                           fp;

    v->not_found = 1;

    scf = ngx_stream_get_module_srv_conf(s,
        ngx_stream_ssl_fingerprint_preread_module);
    if (scf->ja4 == 0) {
        return NGX_OK;
    }

    if (s->connection == NULL)
    {
        return NGX_OK;
    }

    if (s->connection->ssl == NULL)
    {
        return NGX_OK;
    }

#if (NGX_SSL)
    if (ngx_ssl_fp_ja4(s->connection, &fp) != NGX_OK)
    {
        return NGX_OK;
    }

    v->data = fp.data;
    v->len = fp.len;
    v->valid = 1;
    v->not_found = 0;
#endif

    return NGX_OK;
}

static ngx_stream_variable_t  ngx_stream_ssl_fingerprint_variables_list[] = {

    {   ngx_string("stream_ssl_greased"),
        NULL,
        ngx_stream_ssl_greased,
        0, 0, 0
    },

    {   ngx_string("stream_ssl_ja4"),
        NULL,
        ngx_stream_ssl_ja4,
        0, 0, 0
    },

};

static ngx_int_t
ngx_stream_ssl_fingerprint_preread_init(ngx_conf_t *cf)
{
    ngx_stream_variable_t          *v;
    size_t                        l = 0;
    size_t                        vars_len;
#if (NGX_STREAM_SSL)
    ngx_stream_core_main_conf_t    *cmcf;
    ngx_stream_core_srv_conf_t    **cscfp;
    ngx_stream_ssl_srv_conf_t      *sscf;
    ngx_uint_t                      s;
#endif

    vars_len = (sizeof(ngx_stream_ssl_fingerprint_variables_list) /
            sizeof(ngx_stream_ssl_fingerprint_variables_list[0]));

    /* Register variables */
    for (l = 0; l < vars_len ; ++l) {
        v = ngx_stream_add_variable(cf,
                &ngx_stream_ssl_fingerprint_variables_list[l].name,
                ngx_stream_ssl_fingerprint_variables_list[l].flags);
        if (v == NULL) {
            continue;
        }
        *v = ngx_stream_ssl_fingerprint_variables_list[l];
    }

#if (NGX_STREAM_SSL)
    /* install the ClientHello msg callback on every stream server's
       SSL_CTX (created at merge_srv_conf, before postconfiguration) */
    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    cscfp = cmcf->servers.elts;
    for (s = 0; s < cmcf->servers.nelts; s++) {
        sscf = cscfp[s]->ctx->srv_conf[ngx_stream_ssl_module.ctx_index];
        if (sscf == NULL || sscf->ssl.ctx == NULL) {
            continue;
        }
        ngx_ssl_fp_msg_cb_set(sscf->ssl.ctx);
    }
#endif

    return NGX_OK;
}


static void *
ngx_stream_ssl_fingerprint_create_srv_conf(ngx_conf_t *cf)
{
    ngx_stream_ssl_fingerprint_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_stream_ssl_fingerprint_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->ja4 = NGX_CONF_UNSET;

    return conf;
}

static char *
ngx_stream_ssl_fingerprint_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child)
{
    ngx_stream_ssl_fingerprint_conf_t *prev = parent;
    ngx_stream_ssl_fingerprint_conf_t *conf = child;

    ngx_conf_merge_value(conf->ja4, prev->ja4, 1);

    return NGX_CONF_OK;
}
