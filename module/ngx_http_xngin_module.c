#include "ngx_http_xngin_module.h"
#include "ngx_http_xngin_quic.h"


static void *ngx_http_xngin_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_xngin_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_xngin_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_xngin_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child);
static void *ngx_http_xngin_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_xngin_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_xngin_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_xngin_init_module(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_xngin_init_process(ngx_cycle_t *cycle);
static void ngx_http_xngin_exit_process(ngx_cycle_t *cycle);

static char *ngx_http_xngin_agent_group(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_agent_conf(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_cache_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_ban_zone_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_bans_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_group_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_mode(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_fail_mode(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_body_uninspectable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_xngin_head_uninspectable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_xngin_res_oversize(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_xngin_res_range(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_xngin_response_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_resp_group_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_cache_key_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_tls_deny_add(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_var_add(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_header_add(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_status_loc(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_xngin_group_ssl(ngx_conf_t *cf,
    ngx_http_xngin_group_t *g);
static char *ngx_http_xngin_group_arg(ngx_conf_t *cf, ngx_str_t *field,
    ngx_uint_t ispath);


static ngx_int_t ngx_http_xngin_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_xngin_range_strip(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf);
static void ngx_http_xngin_body_post(ngx_http_request_t *r);
static void ngx_http_xngin_post_phases(ngx_http_request_t *r);
#if (XNGIN_POST_REQUEST_DUPS)
static void ngx_http_xngin_run_phases_once(ngx_http_request_t *r);
#endif
static ngx_int_t ngx_http_xngin_terminal(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx);
static void ngx_http_xngin_req_cleanup(void *data);
static void ngx_http_xngin_launch(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_loc_conf_t *lcf);

static ngx_int_t ngx_http_xngin_var_action(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_score(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_reason(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_error(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_rtt(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_us(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_tap(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_res_media_type(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_cache(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_ja4(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_ja4one(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_ja4l(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_h2fp(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_h3fp(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_ja4h(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_ja4t(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_prefix(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_xngin_var_agent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);


static char *ngx_http_xngin_timeout_check(ngx_conf_t *cf, void *post,
    void *data);
static ngx_int_t ngx_http_xngin_check_conns(ngx_conf_t *cf);
static ngx_int_t ngx_http_xngin_hdr_vars_init(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_http_xngin_main_conf_t *mmcf);

static ngx_conf_post_t  ngx_http_xngin_timeout_post =
    { ngx_http_xngin_timeout_check };

static ngx_conf_enum_t  ngx_http_xngin_response_modes[] = {
    { ngx_string("off"),   XNAP_RESP_OFF },
    { ngx_string("on"),    XNAP_RESP_ON },
    { ngx_string("async"), XNAP_RESP_ASYNC },
    { ngx_null_string, 0 }
};


static ngx_command_t ngx_http_xngin_commands[] = {

    { ngx_string("xngin_agent_group"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_BLOCK|NGX_CONF_TAKE1,
      ngx_http_xngin_agent_group,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_cache_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_cache_zone,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_ban_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_ban_zone_set,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_ip_bans"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_bans_set,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_xngin_main_conf_t, bans[XNAP_BAN_IP]),
      NULL },

    { ngx_string("xngin_ja4_bans"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_bans_set,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_xngin_main_conf_t, bans[XNAP_BAN_JA4]),
      NULL },

    { ngx_string("xngin_enable"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, enable),
      NULL },

    { ngx_string("xngin_group"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_xngin_group_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_response_group"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
      |NGX_CONF_1MORE,
      ngx_http_xngin_resp_group_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_mode"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_mode,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, mode),
      NULL },

    { ngx_string("xngin_timeout"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, timeout),
      &ngx_http_xngin_timeout_post },

    { ngx_string("xngin_fail"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_fail_mode,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, fail),
      NULL },

    { ngx_string("xngin_body_inspect"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, body_inspect),
      NULL },

    { ngx_string("xngin_ja4h_inspect"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, ja4h_inspect),
      NULL },

    { ngx_string("xngin_body_max"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, body_max),
      NULL },

    { ngx_string("xngin_body_uninspectable"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_body_uninspectable,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, body_uninspect),
      NULL },

    { ngx_string("xngin_head_uninspectable"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_head_uninspectable,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, head_uninspect),
      NULL },

    { ngx_string("xngin_body_replace"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, body_replace),
      NULL },

    { ngx_string("xngin_upload_drain"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, upload_drain),
      NULL },

    { ngx_string("xngin_response"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
      |NGX_CONF_TAKE1,
      ngx_http_xngin_response_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, response),
      &ngx_http_xngin_response_modes },

    { ngx_string("xngin_res_body_max"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, res_body_max),
      NULL },

    { ngx_string("xngin_res_oversize"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_res_oversize,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, res_oversize),
      NULL },

    { ngx_string("xngin_res_range"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_res_range,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, res_range),
      NULL },

    { ngx_string("xngin_tap_timeout"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, tap_timeout),
      &ngx_http_xngin_timeout_post },

    { ngx_string("xngin_cache_key"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_cache_key_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_tls_inspect"),
      NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_xngin_srv_conf_t, tls_inspect),
      NULL },

    { ngx_string("xngin_h2_inspect"),
      NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_xngin_srv_conf_t, h2_inspect),
      NULL },

    { ngx_string("xngin_tcp_inspect"),
      NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_xngin_srv_conf_t, tcp_inspect),
      NULL },

    { ngx_string("xngin_var"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_xngin_var_add,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_header_include"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_xngin_header_add,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, hdr_include),
      NULL },

    { ngx_string("xngin_internal"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, internal_req),
      NULL },

    { ngx_string("xngin_status"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS|NGX_CONF_TAKE1,
      ngx_http_xngin_status_loc,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("xngin_header_exclude"),
      NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_xngin_header_add,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_xngin_loc_conf_t, hdr_exclude),
      NULL },

    { ngx_string("xngin_tls_deny"),
      NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_xngin_tls_deny_add,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t ngx_http_xngin_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_xngin_init,                   /* postconfiguration */

    ngx_http_xngin_create_main_conf,       /* create main configuration */
    ngx_http_xngin_init_main_conf,         /* init main configuration */

    ngx_http_xngin_create_srv_conf,        /* create server configuration */
    ngx_http_xngin_merge_srv_conf,         /* merge server configuration */

    ngx_http_xngin_create_loc_conf,        /* create location configuration */
    ngx_http_xngin_merge_loc_conf          /* merge location configuration */
};


ngx_module_t ngx_http_xngin_module = {
    NGX_MODULE_V1,
    &ngx_http_xngin_module_ctx,            /* module context */
    ngx_http_xngin_commands,               /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    ngx_http_xngin_init_module,            /* init module */
    ngx_http_xngin_init_process,           /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    ngx_http_xngin_exit_process,           /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t ngx_http_xngin_vars[] = {

    { ngx_string("xngin_action"), NULL,
      ngx_http_xngin_var_action, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_score"), NULL,
      ngx_http_xngin_var_score, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_reason"), NULL,
      ngx_http_xngin_var_reason, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_error"), NULL,
      ngx_http_xngin_var_error, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_agent_rtt_us"), NULL,
      ngx_http_xngin_var_rtt, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_encode_us"), NULL,
      ngx_http_xngin_var_us, offsetof(ngx_http_xngin_ctx_t, enc_us),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_syscall_us"), NULL,
      ngx_http_xngin_var_us, offsetof(ngx_http_xngin_ctx_t, sys_us),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_agent_us"), NULL,
      ngx_http_xngin_var_us, offsetof(ngx_http_xngin_ctx_t, agent_us),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_cache"), NULL,
      ngx_http_xngin_var_cache, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_tap"), NULL,
      ngx_http_xngin_var_tap, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_response_media_type"), NULL,
      ngx_http_xngin_var_res_media_type, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_ja4"), NULL,
      ngx_http_xngin_var_ja4, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_ja4one"), NULL,
      ngx_http_xngin_var_ja4one, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_ja4l"), NULL,
      ngx_http_xngin_var_ja4l, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_h2fp"), NULL,
      ngx_http_xngin_var_h2fp, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_h3fp"), NULL,
      ngx_http_xngin_var_h3fp, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_ja4h"), NULL,
      ngx_http_xngin_var_ja4h, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_ja4t"), NULL,
      ngx_http_xngin_var_ja4t, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_agent"), NULL,
      ngx_http_xngin_var_agent, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("xngin_"), NULL,
      ngx_http_xngin_var_prefix, 0,
      NGX_HTTP_VAR_PREFIX|NGX_HTTP_VAR_NOCACHEABLE|NGX_HTTP_VAR_CHANGEABLE,
      0 },

      ngx_http_null_variable
};


/* ---------- conf ---------- */

static void *
ngx_http_xngin_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_xngin_main_conf_t *mmcf;

    mmcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_xngin_main_conf_t));
    if (mmcf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     mmcf->bans[].mode = XNGIN_BANS_UNSET;
     *     mmcf->bans[].set_by = 0;
     */

    return mmcf;
}


/* every http-level directive has run: a kind no directive set keeps
   its bans per worker */
static char *
ngx_http_xngin_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_xngin_main_conf_t *mmcf = conf;
    ngx_uint_t                  k;

    for (k = 0; k < XNAP_BAN_KINDS; k++) {
        if (mmcf->bans[k].mode == XNGIN_BANS_UNSET) {
            mmcf->bans[k].mode = XNGIN_BANS_LOCAL;
            mmcf->bans[k].cap = XNGIN_BANS_LOCAL_CAP;
        }
    }

    return NGX_CONF_OK;
}


static void *
ngx_http_xngin_create_srv_conf(ngx_conf_t *cf)
{
    ngx_http_xngin_srv_conf_t *xscf;

    xscf = ngx_pcalloc(cf->pool, sizeof(ngx_http_xngin_srv_conf_t));
    if (xscf == NULL) {
        return NULL;
    }

    xscf->tls_inspect = NGX_CONF_UNSET;
    xscf->h2_inspect = NGX_CONF_UNSET;
    xscf->tcp_inspect = NGX_CONF_UNSET;

    return xscf;
}


static char *
ngx_http_xngin_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_xngin_srv_conf_t *prev = parent;
    ngx_http_xngin_srv_conf_t *conf = child;

    ngx_conf_merge_value(conf->tls_inspect, prev->tls_inspect, 0);
    ngx_conf_merge_value(conf->h2_inspect, prev->h2_inspect, 0);
    ngx_conf_merge_value(conf->tcp_inspect, prev->tcp_inspect, 0);

    if (conf->tls_deny == NULL) {
        conf->tls_deny = prev->tls_deny;
    }

    return NGX_CONF_OK;
}


static void *
ngx_http_xngin_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_xngin_loc_conf_t *lcf;

    lcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_xngin_loc_conf_t));
    if (lcf == NULL) {
        return NULL;
    }

    lcf->enable = NGX_CONF_UNSET;
    lcf->mode = NGX_CONF_UNSET_UINT;
    lcf->timeout = NGX_CONF_UNSET_MSEC;
    lcf->fail = NGX_CONF_UNSET_UINT;
    lcf->body_inspect = NGX_CONF_UNSET;
    lcf->ja4h_inspect = NGX_CONF_UNSET;
    lcf->body_max = NGX_CONF_UNSET_SIZE;
    lcf->body_uninspect = NGX_CONF_UNSET_UINT;
    lcf->head_uninspect = NGX_CONF_UNSET_UINT;
    lcf->body_replace = NGX_CONF_UNSET;
    lcf->upload_drain = NGX_CONF_UNSET;
    lcf->response = NGX_CONF_UNSET_UINT;
    lcf->tap_timeout = NGX_CONF_UNSET_MSEC;
    lcf->res_body_max = NGX_CONF_UNSET_SIZE;
    lcf->res_oversize = NGX_CONF_UNSET_UINT;
    lcf->res_range = NGX_CONF_UNSET_UINT;
    lcf->cache_key = NGX_CONF_UNSET_PTR;
    lcf->internal_req = NGX_CONF_UNSET;
    lcf->steps = NGX_CONF_UNSET_PTR;
    lcf->vars = NGX_CONF_UNSET_PTR;
    lcf->hdr_include = NGX_CONF_UNSET_PTR;
    lcf->hdr_exclude = NGX_CONF_UNSET_PTR;

    return lcf;
}


/* xngin_agent_group by name; NULL when undefined */
static ngx_http_xngin_group_t *
ngx_http_xngin_group_find(ngx_http_xngin_main_conf_t *mmcf, ngx_str_t *name)
{
    ngx_http_xngin_group_t  **g;
    ngx_uint_t                i;

    if (mmcf->groups == NULL) {
        return NULL;
    }

    g = mmcf->groups->elts;
    for (i = 0; i < mmcf->groups->nelts; i++) {
        if (g[i]->name.len == name->len
            && ngx_memcmp(g[i]->name.data, name->data, name->len) == 0)
        {
            return g[i];
        }
    }

    return NULL;
}


/* "server ... resolve" uses the resolver effective where the group is
   referenced: a server{}/location{} resolver reaches only this loc conf */
static void
ngx_http_xngin_group_resolver(ngx_conf_t *cf, ngx_http_xngin_group_t *g)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    if (ngx_http_xngin_resolver_set(clcf->resolver)
        && !ngx_http_xngin_resolver_set(g->resolver))
    {
        g->resolver = clcf->resolver;
    }
}


#define XNGIN_LINE_NO_MATCH  1
#define XNGIN_LINE_NO_HOLD   2

/* a line ln[i] without effect, whatever the conditions give, because of
   one without a condition above it.  NO_MATCH: that one has "break", or
   it is a blocking one of the same group, below which no other group may
   stand, or its group has the response and ln[i] is passed over.  With
   "break" ln[i] is not passed over and may keep the response from the
   groups below, so there is nothing to warn about, but a blocking line
   never holds one then (NO_HOLD) */
static ngx_uint_t
ngx_http_xngin_resp_line_dead(ngx_http_xngin_resp_line_t *ln, ngx_uint_t i)
{
    ngx_uint_t  j, taken;

    taken = 0;

    for (j = 0; j < i; j++) {
        if (ln[j].cond != NULL) {
            continue;
        }

        if (ln[j].brk) {
            return XNGIN_LINE_NO_MATCH;
        }

        if (ln[j].group == ln[i].group) {
            if (ln[j].mode == XNAP_MODE_BLOCKING) {
                return XNGIN_LINE_NO_MATCH;
            }

            taken = 1;
        }
    }

    if (!taken) {
        return 0;
    }

    if (!ln[i].brk) {
        return XNGIN_LINE_NO_MATCH;
    }

    return ln[i].mode == XNAP_MODE_BLOCKING ? XNGIN_LINE_NO_HOLD : 0;
}


/* the checks between the lines in effect.  A line without "break" may
   match together with a later line of another group: both get the
   response when both are async, but a held one goes to one group only.
   This check is all that keeps a blocking line from matching together
   with a line of another group (resp_select).  `here`: the lines are
   written on this level, warn about those that can never match or never
   hold.  Such a line stays in effect: a blocking one has set
   resp_may_hold and range_line */
static char *
ngx_http_xngin_check_resp_lines(ngx_conf_t *cf, ngx_array_t *lines,
    ngx_uint_t here)
{
    ngx_uint_t                   i, j, dead;
    ngx_http_xngin_resp_line_t  *ln;

    ln = lines->elts;

    for (i = 0; i < lines->nelts; i++) {
        for (j = 0; j < i; j++) {
            if (ln[j].brk || ln[j].group == ln[i].group
                || (ln[j].mode != XNAP_MODE_BLOCKING
                    && ln[i].mode != XNAP_MODE_BLOCKING))
            {
                continue;
            }

            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "xngin: \"xngin_response_group %V\" "
                               "without \"break\" is followed by a "
                               "line of group \"%V\": add \"break\" "
                               "to the line of \"%V\"",
                               &ln[j].group->name, &ln[i].group->name,
                               &ln[j].group->name);
            return NGX_CONF_ERROR;
        }

        dead = here ? ngx_http_xngin_resp_line_dead(ln, i) : 0;

        if (dead) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "xngin: \"xngin_response_group %V\" never "
                               "%s%s", &ln[i].group->name,
                               dead == XNGIN_LINE_NO_HOLD
                               ? "holds a response: a line before it takes "
                                 "every one"
                               : "matches: a line before it takes every "
                                 "response",
                               ln[i].mode == XNAP_MODE_BLOCKING
                               ? "; it still counts as a line that may "
                                 "hold one" : "");
        }
    }

    return NGX_CONF_OK;
}


/* the xngin_group lines of this level.  Sets conf->steps_select if one
   has if= or break: only then ngx_http_xngin_handler calls
   ngx_http_xngin_step_select, else it takes every line as it is.
   `here`: they are written on this level, warn about those that can
   never match */
static void
ngx_http_xngin_check_steps(ngx_conf_t *cf, ngx_http_xngin_loc_conf_t *conf,
    ngx_uint_t here)
{
    ngx_uint_t              i, dead;
    ngx_http_xngin_step_t  *st;

    st = conf->steps->elts;
    dead = 0;               /* a "break" without a condition was seen */

    for (i = 0; i < conf->steps->nelts; i++) {
        if (dead && here) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "xngin: \"xngin_group %V\" never matches: "
                               "a line before it ends the check of every "
                               "request", &st[i].group_name);
        }

        if (st[i].cond != NULL || st[i].brk) {
            conf->steps_select = 1;
        }

        if (st[i].cond == NULL && st[i].brk) {
            dead = 1;
        }
    }
}


/* the group an xngin_group or xngin_response_group line names, with the
   resolver of this level */
static ngx_http_xngin_group_t *
ngx_http_xngin_conf_group(ngx_conf_t *cf,
    ngx_http_xngin_main_conf_t *mmcf, ngx_str_t *name)
{
    ngx_http_xngin_group_t  *g;

    g = ngx_http_xngin_group_find(mmcf, name);
    if (g == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "xngin: unknown agent group \"%V\"", name);
        return NULL;
    }

    ngx_http_xngin_group_resolver(cf, g);

    return g;
}


/* a line in effect from the line as written, with this level's values
   for what it leaves out; a blocking one also counts for range_line, an
   async one for tap_groups */
static ngx_int_t
ngx_http_xngin_add_resp_line(ngx_conf_t *cf, ngx_http_xngin_loc_conf_t *conf,
    ngx_http_xngin_resp_conf_t *rc, ngx_http_xngin_group_t *g,
    ngx_uint_t mode)
{
    ngx_uint_t                   i;
    ngx_http_xngin_resp_line_t  *ln;

    if (conf->resp_lines == NULL) {
        conf->resp_lines = ngx_array_create(cf->pool, 2,
                                          sizeof(ngx_http_xngin_resp_line_t));
        if (conf->resp_lines == NULL) {
            return NGX_ERROR;
        }
    }

    ln = ngx_array_push(conf->resp_lines);
    if (ln == NULL) {
        return NGX_ERROR;
    }

    ln->group = g;
    ln->mode = mode;
    ln->cond = rc->cond;
    ln->brk = rc->brk;
    ln->timeout = rc->timeout;
    if (ln->timeout == NGX_CONF_UNSET_MSEC) {
        ln->timeout = (mode == XNAP_MODE_BLOCKING) ? conf->timeout
                                                   : conf->tap_timeout;
    }
    ln->fail = (rc->fail != NGX_CONF_UNSET_UINT) ? rc->fail : conf->fail;

    if (mode != XNAP_MODE_BLOCKING) {
        /* counted already by an async line before this one? */
        ln = conf->resp_lines->elts;

        for (i = 0; i < conf->resp_lines->nelts - 1; i++) {
            if (ln[i].group == g && ln[i].mode == mode) {
                return NGX_OK;
            }
        }

        conf->tap_groups++;

        return NGX_OK;
    }

    g->blocking = 1;

    if (conf->range_line == NULL) {
        conf->range_line = ngx_palloc(cf->pool,
                                      sizeof(ngx_http_xngin_resp_line_t));
        if (conf->range_line == NULL) {
            return NGX_ERROR;
        }
        *conf->range_line = *ln;

    } else if (ln->fail == XNAP_FAIL_CLOSE) {
        conf->range_line->fail = XNAP_FAIL_CLOSE;
    }

    return NGX_OK;
}


/* the lines in effect on this level from those written here or
   inherited, after the merge of everything they take defaults from.
   No line at all: the first xngin_group, as xngin_response says */
static char *
ngx_http_xngin_merge_resp_lines(ngx_conf_t *cf,
    ngx_http_xngin_main_conf_t *mmcf, ngx_http_xngin_loc_conf_t *prev,
    ngx_http_xngin_loc_conf_t *conf, ngx_uint_t resp_here)
{
    ngx_str_t                   *idle;
    ngx_uint_t                   i, n, mode, here, own_mode, first, idle_on;
    ngx_http_core_loc_conf_t    *clcf;
    ngx_http_xngin_step_t       *st;
    ngx_http_xngin_group_t      *g;
    ngx_http_xngin_resp_conf_t  *rc, dflt;

    here = (conf->resp_conf != NULL && conf->resp_conf->nelts != 0);

    if (conf->resp_conf != NULL) {
        conf->resp_cancelled = 0;

    } else {
        conf->resp_conf = prev->resp_conf;
        conf->resp_cancelled = resp_here ? (conf->response == XNAP_RESP_OFF)
                                         : prev->resp_cancelled;
    }

    first = (conf->resp_conf == NULL || conf->resp_conf->nelts == 0);

    if (first) {
        if (conf->response == XNAP_RESP_OFF) {
            return NGX_CONF_OK;
        }

        ngx_memzero(&dflt, sizeof(ngx_http_xngin_resp_conf_t));
        dflt.mode = NGX_CONF_UNSET_UINT;
        dflt.timeout = NGX_CONF_UNSET_MSEC;
        dflt.fail = NGX_CONF_UNSET_UINT;
        rc = &dflt;
        n = 1;

    } else {
        rc = conf->resp_conf->elts;
        n = conf->resp_conf->nelts;
    }

    own_mode = 0;           /* lines with mode= */
    idle_on = 0;            /* xngin_response on without effect */
    idle = NULL;            /* the group of the first mode=blocking line
                               without effect */

    for (i = 0; i < n; i++) {
        mode = rc[i].mode;

        if (mode != NGX_CONF_UNSET_UINT) {
            if (conf->resp_cancelled) {
                continue;
            }
            own_mode++;

        } else if (conf->response == XNAP_RESP_OFF) {
            /* not in effect.  Under request inspection its group has to
               exist all the same and gets this level's resolver, which
               may be the only one it has */
            if (conf->enable && conf->steps
                && ngx_http_xngin_conf_group(cf, mmcf, &rc[i].group_name)
                   == NULL)
            {
                return NGX_CONF_ERROR;
            }
            continue;

        } else {
            mode = (conf->response == XNAP_RESP_ON) ? XNAP_MODE_BLOCKING
                                                    : XNAP_MODE_ASYNC;
        }

        if (mode == XNAP_MODE_BLOCKING) {
            conf->resp_may_hold = 1;

            /* a tap needs no xngin_group; hold mode does */
            if (!conf->enable || conf->steps == NULL) {
                if (rc[i].mode == NGX_CONF_UNSET_UINT) {
                    idle_on = 1;
                } else if (idle == NULL) {
                    idle = &rc[i].group_name;
                }
                continue;
            }
        }

        if (first) {
            g = conf->group;
            if (g == NULL) {
                continue;
            }

            /* it is not clear whether the condition of a request line is
               meant for the responses too */
            st = conf->steps->elts;
            if (st[0].cond != NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "xngin: \"xngin_response\" without "
                                   "\"xngin_response_group\" takes the group "
                                   "of the first \"xngin_group\", but "
                                   "\"xngin_group %V\" has \"if=\": add an "
                                   "\"xngin_response_group\"",
                                   &st[0].group_name);
                return NGX_CONF_ERROR;
            }

        } else {
            g = ngx_http_xngin_conf_group(cf, mmcf, &rc[i].group_name);
            if (g == NULL) {
                return NGX_CONF_ERROR;
            }
        }

        if (ngx_http_xngin_add_resp_line(cf, conf, &rc[i], g, mode)
            != NGX_OK)
        {
            return NGX_CONF_ERROR;
        }
    }

    if (conf->resp_lines != NULL
        && ngx_http_xngin_check_resp_lines(cf, conf->resp_lines, here)
           != NGX_CONF_OK)
    {
        return NGX_CONF_ERROR;
    }

    /* warn, don't fail: nested locations may complete the config.
       Locations only, where the directives are written: a location or
       an "if" block that inherits them says nothing */
    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

    if ((!here && !resp_here) || clcf->name.len == 0) {
        return NGX_CONF_OK;
    }

    if (first && conf->steps == NULL) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "xngin: \"xngin_response\" has no effect "
                           "in this location: no \"xngin_group\" or "
                           "\"xngin_response_group\"");

    } else if (idle_on) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "xngin: \"xngin_response on\" has no "
                           "effect in this location: it needs \"%s\" "
                           "(\"xngin_response async\" taps without it)",
                           conf->enable ? "xngin_group" : "xngin_enable on");

    } else if (idle != NULL) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "xngin: \"mode=blocking\" of "
                           "\"xngin_response_group %V\" has no effect in "
                           "this location: it needs \"%s\" (\"mode=async\" "
                           "taps without it)", idle,
                           conf->enable ? "xngin_group" : "xngin_enable on");
    }

    /* under an outer `xngin_response off` it turns the lines on again */
    if (resp_here && !here && own_mode == n && !prev->resp_cancelled) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "xngin: \"xngin_response\" has no effect in "
                           "this location: every inherited "
                           "\"xngin_response_group\" has its own "
                           "\"mode=\"");
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_xngin_loc_conf_t  *prev = parent;
    ngx_http_xngin_loc_conf_t  *conf = child;
    ngx_http_xngin_main_conf_t *mmcf;
    ngx_http_core_loc_conf_t   *clcf;
    ngx_uint_t                  resp_here, steps_here, tap;

    /* before the merge: were xngin_response and xngin_group written on
       this level */
    resp_here = (conf->response != NGX_CONF_UNSET_UINT);
    steps_here = (conf->steps != NGX_CONF_UNSET_PTR);

    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    ngx_conf_merge_str_value(conf->group_name, prev->group_name, "");
    ngx_conf_merge_uint_value(conf->mode, prev->mode, XNAP_MODE_BLOCKING);
    ngx_conf_merge_msec_value(conf->timeout, prev->timeout, 50);
    ngx_conf_merge_uint_value(conf->fail, prev->fail, XNAP_FAIL_CLOSE);
    ngx_conf_merge_value(conf->body_inspect, prev->body_inspect, 0);
    ngx_conf_merge_value(conf->ja4h_inspect, prev->ja4h_inspect, 0);
    ngx_conf_merge_size_value(conf->body_max, prev->body_max, 64 * 1024);
    ngx_conf_merge_uint_value(conf->body_uninspect, prev->body_uninspect,
                              XNAP_BODYUNSPEC_DENY);
    ngx_conf_merge_uint_value(conf->head_uninspect, prev->head_uninspect,
                              XNAP_HEADUNSPEC_DENY);
    ngx_conf_merge_value(conf->body_replace, prev->body_replace, 1);
    ngx_conf_merge_value(conf->upload_drain, prev->upload_drain, 1);
    ngx_conf_merge_uint_value(conf->response, prev->response,
                              XNAP_RESP_OFF);
    ngx_conf_merge_msec_value(conf->tap_timeout, prev->tap_timeout,
                              XNAP_TAP_TIMEOUT);

    ngx_conf_merge_size_value(conf->res_body_max, prev->res_body_max,
                              64 * 1024);
    ngx_conf_merge_uint_value(conf->res_oversize, prev->res_oversize,
                              XNAP_RESOVER_PASS);
    ngx_conf_merge_uint_value(conf->res_range, prev->res_range,
                              XNAP_RESRANGE_STRIP);
    ngx_conf_merge_ptr_value(conf->cache_key, prev->cache_key, NULL);

    ngx_conf_merge_ptr_value(conf->vars, prev->vars, NULL);
    ngx_conf_merge_ptr_value(conf->hdr_include, prev->hdr_include, NULL);
    ngx_conf_merge_ptr_value(conf->hdr_exclude, prev->hdr_exclude, NULL);
    ngx_conf_merge_value(conf->internal_req, prev->internal_req, 1);
    ngx_conf_merge_ptr_value(conf->steps, prev->steps, NULL);

    if (conf->steps != NULL) {
        ngx_http_xngin_check_steps(cf, conf, steps_here);
    }

    /* resolve group names → group pointers */
    mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_xngin_module);

    /* the one main-conf flag set here, not derived in
       ngx_http_xngin_init like mmcf->timing: that would walk every
       location.  Every merge precedes postconfiguration (ngx_http_block),
       which registers the main mark handler only when this is set */
    if (!conf->internal_req) {
        mmcf->internal_off = 1;
    }

    tap = (conf->response == XNAP_RESP_ASYNC);

    if ((conf->enable || tap) && conf->steps) {
        ngx_http_xngin_step_t   *st = conf->steps->elts;
        ngx_uint_t               s;

        for (s = 0; s < conf->steps->nelts; s++) {
            st[s].group = ngx_http_xngin_conf_group(cf, mmcf,
                                                    &st[s].group_name);
            if (st[s].group == NULL) {
                return NGX_CONF_ERROR;
            }

            if (conf->enable) {
                st[s].group->blocking = 1;
            }
        }

        /* groups the CONTROL bans of these steps can affect; a tap
           alone binds no bans */
        if (conf->enable) {
            conf->groups = ngx_array_create(cf->pool, conf->steps->nelts,
                                            sizeof(ngx_http_xngin_group_t *));
            if (conf->groups == NULL) {
                return NGX_CONF_ERROR;
            }
            for (s = 0; s < conf->steps->nelts; s++) {
                ngx_http_xngin_group_t **gp = ngx_array_push(conf->groups);
                if (gp == NULL) {
                    return NGX_CONF_ERROR;
                }
                *gp = st[s].group;
            }
        }

        conf->group = st[0].group;
        conf->group_name = st[0].group_name;
    }

    if (ngx_http_xngin_merge_resp_lines(cf, mmcf, prev, conf, resp_here)
        != NGX_CONF_OK)
    {
        return NGX_CONF_ERROR;
    }

    /* ensure bodies up to body_max stay in a single in-memory buffer */
    if (conf->body_inspect) {
        clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

        if ((size_t) clcf->client_body_buffer_size < conf->body_max) {
            clcf->client_body_buffer_size = (ssize_t) conf->body_max;
        }
    }

    return NGX_CONF_OK;
}


/* ---------- directive handlers ---------- */

/* s is valid UTF-8 (no overlong forms, surrogates or code points past
   U+10FFFF): group names and server addresses go into xngin_status as
   they are, and JSON and Prometheus text are UTF-8 */
static ngx_uint_t
ngx_http_xngin_utf8_valid(ngx_str_t *s)
{
    u_char      *p, *last;
    uint32_t     u, min;
    ngx_uint_t   n;

    p = s->data;
    last = p + s->len;

    while (p < last) {
        u = *p++;

        if (u < 0x80) {
            continue;
        }

        if (u >= 0xc2 && u <= 0xdf) {
            n = 1;
            u &= 0x1f;
            min = 0x80;

        } else if (u >= 0xe0 && u <= 0xef) {
            n = 2;
            u &= 0x0f;
            min = 0x800;

        } else if (u >= 0xf0 && u <= 0xf4) {
            n = 3;
            u &= 0x07;
            min = 0x10000;

        } else {
            return 0;
        }

        if ((size_t) (last - p) < n) {
            return 0;
        }

        while (n--) {
            if ((*p & 0xc0) != 0x80) {
                return 0;
            }
            u = (u << 6) | (*p++ & 0x3f);
        }

        if (u < min || u > 0x10ffff || (u >= 0xd800 && u <= 0xdfff)) {
            return 0;
        }
    }

    return 1;
}


static char *
ngx_http_xngin_agent_group(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_main_conf_t *mmcf = conf;
    ngx_http_xngin_group_t     *g, **gp;
    ngx_str_t                  *value;
    ngx_conf_t                  save;
    char                       *rv;

    if (mmcf->groups == NULL) {
        mmcf->groups = ngx_array_create(cf->pool, 4,
                                        sizeof(ngx_http_xngin_group_t *));
        if (mmcf->groups == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    value = cf->args->elts;

    /* the verdict cache and the ban store keep the name with each
       entry they store for the group */
    if (value[1].len > XNGIN_GROUP_NAME_MAX) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "xngin_agent_group name is %uz bytes long, "
                           "over the limit of %d", value[1].len,
                           XNGIN_GROUP_NAME_MAX);
        return NGX_CONF_ERROR;
    }

    if (!ngx_http_xngin_utf8_valid(&value[1])) {
        return "name is not valid UTF-8";
    }

    if (ngx_http_xngin_group_find(mmcf, &value[1])) {
        return "duplicate xngin agent group";
    }

    /* a group of its own: agents and locations keep its address while
       later groups grow the table */
    g = ngx_pcalloc(cf->pool, sizeof(ngx_http_xngin_group_t));
    if (g == NULL) {
        return NGX_CONF_ERROR;
    }

    gp = ngx_array_push(mmcf->groups);
    if (gp == NULL) {
        return NGX_CONF_ERROR;
    }

    *gp = g;
    g->name = value[1];
    g->keepalive = 2;
    g->ping_interval = 10000;
    g->max_streams = XNAP_DEFAULT_MAX_STREAM;
    g->resolve_interval = 30000;

    if (ngx_array_init(&g->agents, cf->pool, 4,
                       sizeof(ngx_http_xngin_agent_t))
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    save = *cf;
    cf->handler = ngx_http_xngin_agent_conf;
    cf->handler_conf = g;

    rv = ngx_conf_parse(cf, NULL);

    *cf = save;

    if (rv != NGX_CONF_OK) {
        return rv;
    }

    if (g->agents.nelts == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "xngin: agent group \"%V\" has no servers",
                           &g->name);
        return NGX_CONF_ERROR;
    }

    return ngx_http_xngin_group_ssl(cf, g);
}


static char *
ngx_http_xngin_agent_conf(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_group_t *g = cf->handler_conf;
    ngx_str_t              *value = cf->args->elts;
    ngx_http_xngin_agent_t *a;
    ngx_url_t               u;
    ngx_uint_t              i;

    if (cf->args->nelts < 2) {
        return "invalid number of arguments";
    }

    if (ngx_strcmp(value[0].data, "server") == 0) {
        if (!ngx_http_xngin_utf8_valid(&value[1])) {
            return "xngin: server address is not valid UTF-8";
        }

        a = ngx_array_push(&g->agents);
        if (a == NULL) {
            return NGX_CONF_ERROR;
        }

        ngx_memzero(a, sizeof(ngx_http_xngin_agent_t));
        a->weight = 1;
        a->group = g;
        a->url_text = value[1];

        /* two independent 32-bit hashes: agents of a group draw apart
           unless their urls collide in both */
        a->hash_seed = (uint64_t) ngx_crc32_long(value[1].data,
                                                 value[1].len) << 32
                       | ngx_murmur_hash2(value[1].data, value[1].len);

        /* pre-scan: "resolve" tolerates names that don't resolve at
           config load (k8s Service etc.) */
        for (i = 2; i < cf->args->nelts; i++) {
            if (ngx_strcmp(value[i].data, "resolve") == 0) {
                a->resolve = 1;
            }
        }

        ngx_memzero(&u, sizeof(ngx_url_t));
        u.url = value[1];
        u.no_resolve = 0;

        if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
            if (a->resolve && u.err
                && ngx_strstr(u.err, "host not found"))
            {
                u.naddrs = 0;
            } else {
                if (u.err) {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "xngin: %s in server \"%V\"",
                                       u.err, &value[1]);
                }
                return NGX_CONF_ERROR;
            }
        }

        if (a->resolve) {
            if (u.family == AF_UNIX) {
                return "resolve not allowed for unix socket";
            }
            a->host = u.host;
            a->port = u.port;
            g->has_resolve = 1;
        }

        if (u.naddrs) {
            a->naddrs = ngx_min(u.naddrs, XNAP_MAX_ADDRS);
            for (i = 0; i < a->naddrs; i++) {
                if (u.addrs[i].socklen
                    > sizeof(struct sockaddr_storage))
                {
                    a->naddrs = i;
                    break;
                }
                ngx_memcpy(&a->ss[i], u.addrs[i].sockaddr,
                           u.addrs[i].socklen);
                a->addrs[i].sockaddr = (struct sockaddr *) &a->ss[i];
                a->addrs[i].socklen = u.addrs[i].socklen;
                a->addrs[i].name = a->url_text;
            }
            a->addr = a->addrs[0];
        } else if (u.family == AF_UNIX) {
            /* unix socket path: sockaddr lives inside the stack url,
               copy it into the config pool */
            a->addr.sockaddr = ngx_palloc(cf->pool, u.socklen);
            if (a->addr.sockaddr == NULL) {
                return NGX_CONF_ERROR;
            }
            ngx_memcpy(a->addr.sockaddr, &u.sockaddr, u.socklen);
            a->addr.socklen = u.socklen;
            a->addr.name = u.url;
        } else if (!a->resolve) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "xngin: cannot resolve server \"%V\"",
                               &value[1]);
            return NGX_CONF_ERROR;
        }
        /* else: resolve with 0 addrs — first DNS refresh fills them in */

        for (i = 2; i < cf->args->nelts; i++) {
            if (ngx_strncmp(value[i].data, "weight=", 7) == 0) {
                a->weight = ngx_atoi(value[i].data + 7,
                                     value[i].len - 7);
                if (a->weight == (ngx_uint_t) NGX_ERROR || a->weight == 0
                    || a->weight > XNAP_MAX_WEIGHT)
                {
                    return "invalid weight";
                }
            } else if (ngx_strncmp(value[i].data, "max_streams=", 12) == 0) {
                a->max_streams = ngx_atoi(value[i].data + 12,
                                          value[i].len - 12);
                if (a->max_streams == (ngx_uint_t) NGX_ERROR
                    || a->max_streams == 0
                    || a->max_streams > XNAP_MAX_STREAMS)
                {
                    return "invalid max_streams";
                }
            } else if (ngx_strcmp(value[i].data, "backup") == 0) {
                a->backup = 1;
            } else if (ngx_strcmp(value[i].data, "resolve") == 0) {
                /* handled in pre-scan */
            } else {
                return "invalid server parameter";
            }
        }

        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "keepalive") == 0) {
        g->keepalive = ngx_atoi(value[1].data, value[1].len);
        if (g->keepalive == (ngx_uint_t) NGX_ERROR || g->keepalive == 0
            || g->keepalive > 64)
        {
            return "invalid keepalive";
        }
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "control_rate") == 0) {
        if (value[1].len == 3 && ngx_strncmp(value[1].data, "off", 3) == 0) {
            g->control_rate = 0;
            return NGX_CONF_OK;
        }
        g->control_rate = ngx_atoi(value[1].data, value[1].len);
        if (g->control_rate == (ngx_uint_t) NGX_ERROR
            || g->control_rate == 0)
        {
            return "invalid control_rate";
        }
        return NGX_CONF_OK;
    }

    /* upstream_control <upstream> ...: the upstreams (each with a zone,
       checked at postconfiguration) this group's peer-down / peer-up
       CONTROL ops may touch */
    if (ngx_strcmp(value[0].data, "upstream_control") == 0) {
        char  *rv;

        for (i = 1; i < cf->args->nelts; i++) {
            if (!ngx_http_xngin_utf8_valid(&value[i])) {
                return "upstream name is not valid UTF-8";
            }

            rv = ngx_http_xngin_peer_group_add(cf, g, &value[i]);
            if (rv != NGX_CONF_OK) {
                return rv;
            }
        }

        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "ping_interval") == 0) {
        g->ping_interval = ngx_parse_time(&value[1], 0);
        if (g->ping_interval == (ngx_msec_t) NGX_ERROR
            || g->ping_interval < 1000)
        {
            return "invalid ping_interval";
        }
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "balance") == 0) {
        ngx_http_compile_complex_value_t  ccv;

        if (cf->args->nelts != 3
            || ngx_strcmp(value[1].data, "hash") != 0)
        {
            return "expected \"balance hash <value>\"";
        }
        if (g->balance_cv) {
            return "is duplicate";
        }
        g->balance_cv = ngx_palloc(cf->pool,
                                 sizeof(ngx_http_complex_value_t));
        if (g->balance_cv == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
        ccv.cf = cf;
        ccv.value = &value[2];
        ccv.complex_value = g->balance_cv;
        if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "resolve_interval") == 0) {
        g->resolve_interval = ngx_parse_time(&value[1], 0);
        if (g->resolve_interval == (ngx_msec_t) NGX_ERROR
            || g->resolve_interval < 5000)
        {
            return "invalid resolve_interval";
        }
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "max_streams") == 0) {
        g->max_streams = ngx_atoi(value[1].data, value[1].len);
        if (g->max_streams == (ngx_uint_t) NGX_ERROR || g->max_streams == 0
            || g->max_streams > XNAP_MAX_STREAMS)
        {
            return "invalid max_streams";
        }
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "send_queue") == 0) {
        ssize_t sz = ngx_parse_size(&value[1]);
        if (sz == NGX_ERROR || sz == 0) {
            return "invalid send_queue";
        }
        g->send_queue = (size_t) sz;
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "ssl") == 0) {
        if (cf->args->nelts != 2
            || ngx_strcmp(value[1].data, "on") != 0)
        {
            return "expected \"ssl on\"";
        }
        g->ssl_on = 1;
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[0].data, "ssl_certificate") == 0) {
        return ngx_http_xngin_group_arg(cf, &g->ssl_cert, 1);
    }

    if (ngx_strcmp(value[0].data, "ssl_certificate_key") == 0) {
        return ngx_http_xngin_group_arg(cf, &g->ssl_key, 1);
    }

    if (ngx_strcmp(value[0].data, "ssl_trusted_certificate") == 0) {
        return ngx_http_xngin_group_arg(cf, &g->ssl_trusted, 1);
    }

    if (ngx_strcmp(value[0].data, "ssl_server_name") == 0) {
        return ngx_http_xngin_group_arg(cf, &g->ssl_server_name, 0);
    }

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "xngin: invalid directive \"%V\" in agent group",
                       &value[0]);
    return NGX_CONF_ERROR;
}


/* single-argument group directive; ispath resolves relative to prefix */
static char *
ngx_http_xngin_group_arg(ngx_conf_t *cf, ngx_str_t *field, ngx_uint_t ispath)
{
    ngx_str_t *value = cf->args->elts;

    if (cf->args->nelts != 2) {
        return "invalid number of arguments";
    }
    if (field->len) {
        return "is duplicate";
    }

    *field = value[1];
    if (ispath
        && ngx_conf_full_name(cf->cycle, field, 1) != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


#if (NGX_SSL)

/* finalize an agent group's mTLS ctx: engine is the TLS client and must
   verify the agent cert (ssl_trusted_certificate is mandatory); a
   configured ssl_certificate/key turns it into mutual TLS */
static char *
ngx_http_xngin_group_ssl(ngx_conf_t *cf, ngx_http_xngin_group_t *g)
{
    ngx_ssl_t           *ssl;
    ngx_pool_cleanup_t  *cln;

    if (!g->ssl_on) {
        if (g->ssl_cert.len || g->ssl_key.len || g->ssl_trusted.len
            || g->ssl_server_name.len)
        {
            return "ssl_* directives require \"ssl on\"";
        }
        return NGX_CONF_OK;
    }

    if (!g->ssl_trusted.len) {
        return "\"ssl on\" requires ssl_trusted_certificate";
    }

    ssl = ngx_pcalloc(cf->pool, sizeof(ngx_ssl_t));
    if (ssl == NULL) {
        return NGX_CONF_ERROR;
    }

    ssl->log = cf->log;

    if (ngx_ssl_create(ssl, NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3, cf->log)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    /* free the OpenSSL heap ctx with the config pool (reload cycle),
       also when a cert or CA file below fails to load */
    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        ngx_ssl_cleanup_ctx(ssl);
        return NGX_CONF_ERROR;
    }
    cln->handler = ngx_ssl_cleanup_ctx;
    cln->data = ssl;

    if (g->ssl_cert.len) {
        if (!g->ssl_key.len) {
            return "ssl_certificate requires ssl_certificate_key";
        }
        if (ngx_ssl_certificate(cf, ssl, &g->ssl_cert, &g->ssl_key, NULL)
            != NGX_OK)
        {
            return NGX_CONF_ERROR;
        }

    } else if (g->ssl_key.len) {
        return "ssl_certificate_key requires ssl_certificate";
    }

    if (ngx_ssl_trusted_certificate(cf, ssl, &g->ssl_trusted, 1)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    /* client mode: handshake must fail on an unverifiable agent cert */
    SSL_CTX_set_verify(ssl->ctx, SSL_VERIFY_PEER, NULL);

    g->ssl = ssl;
    return NGX_CONF_OK;
}

#else  /* !(NGX_SSL) */

static char *
ngx_http_xngin_group_ssl(ngx_conf_t *cf, ngx_http_xngin_group_t *g)
{
    if (g->ssl_on || g->ssl_cert.len || g->ssl_key.len
        || g->ssl_trusted.len || g->ssl_server_name.len)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "xngin: ssl directives require nginx built "
                           "--with-http_ssl_module");
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}

#endif


static char *
ngx_http_xngin_cache_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_main_conf_t *mmcf = conf;
    ngx_str_t                  *value, name, s;
    ssize_t                     size;
    u_char                     *p;

    if (mmcf->cache_zone) {
        return "is duplicate";
    }

    value = cf->args->elts;

    /* arg form: name:size  e.g. xngin_cache_zone verdicts:8m */
    p = ngx_strlchr(value[1].data, value[1].data + value[1].len, ':');
    if (p == NULL) {
        return "expected name:size";
    }

    name.data = value[1].data;
    name.len = p - value[1].data;

    s.data = p + 1;
    s.len = value[1].data + value[1].len - (p + 1);

    size = ngx_parse_size(&s);
    if (size == NGX_ERROR || size < 81920) {
        return "invalid zone size (min 80k)";
    }

    /* per-kind tag: a same-named zone of the other kind (or another
       module) errors out instead of silently sharing the segment */
    mmcf->cache_zone = ngx_shared_memory_add(cf, &name, size,
                                             &ngx_http_xngin_cache_zone);
    if (mmcf->cache_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    mmcf->cache_zone->init = ngx_http_xngin_cache_zone_init;
    mmcf->cache_zone->data = NULL;

    return NGX_CONF_OK;
}


/* declare a ban zone.  All three ban directives share ONE tag, so a
   name given to both kinds (or to the alias and, across a reload, to
   the new directives) is one zone with one pool, nginx refuses the
   name at another size, and xngin_cache_zone / xngin_stats under the
   same name are "a different use".  spec: the "name:size" part of the
   directive's value; expected: its form, for the error */
static ngx_shm_zone_t *
ngx_http_xngin_ban_shared(ngx_conf_t *cf, ngx_str_t *value, ngx_str_t *spec,
    const char *expected)
{
    u_char          *p;
    ssize_t          size;
    ngx_str_t        name, s;
    ngx_shm_zone_t  *zone;

    p = ngx_strlchr(spec->data, spec->data + spec->len, ':');
    if (p == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\", expected %s",
                           value, expected);
        return NULL;
    }

    name.data = spec->data;
    name.len = p - spec->data;
    s.data = p + 1;
    s.len = spec->data + spec->len - s.data;

    if (name.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "empty ban zone name");
        return NULL;
    }

    size = ngx_parse_size(&s);
    if (size == NGX_ERROR || size < 81920) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid zone size (min 80k)");
        return NULL;
    }

    zone = ngx_shared_memory_add(cf, &name, size,
                                 &ngx_http_xngin_ban_zone_set);
    if (zone == NULL) {
        return NULL;
    }

    zone->init = ngx_http_xngin_ban_zone_init;
    zone->data = NULL;

    return zone;
}


/* xngin_ban_zone name:size — alias of shared:name:size on both kinds */
static char *
ngx_http_xngin_ban_zone_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_main_conf_t *mmcf = conf;
    ngx_str_t                  *value;
    ngx_shm_zone_t             *zone;
    ngx_uint_t                  k;

    if (mmcf->bans[XNAP_BAN_IP].set_by == XNGIN_BANS_BY_ALIAS) {
        return "is duplicate";
    }

    if (mmcf->bans[XNAP_BAN_IP].set_by) {
        return "is combined with xngin_ip_bans";
    }

    if (mmcf->bans[XNAP_BAN_JA4].set_by) {
        return "is combined with xngin_ja4_bans";
    }

    value = cf->args->elts;

    zone = ngx_http_xngin_ban_shared(cf, &value[1], &value[1], "name:size");
    if (zone == NULL) {
        return NGX_CONF_ERROR;
    }

    for (k = 0; k < XNAP_BAN_KINDS; k++) {
        mmcf->bans[k].mode = XNGIN_BANS_SHARED;
        mmcf->bans[k].zone = zone;
        mmcf->bans[k].set_by = XNGIN_BANS_BY_ALIAS;
    }

    return NGX_CONF_OK;
}


/* xngin_ip_bans / xngin_ja4_bans off | local[:N] | shared:name:size */
static char *
ngx_http_xngin_bans_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_bans_t  *b;
    ngx_str_t              *value, v, spec;
    ngx_int_t               n;

    b = (ngx_http_xngin_bans_t *) ((u_char *) conf + cmd->offset);

    if (b->set_by == XNGIN_BANS_BY_ALIAS) {
        return "is combined with xngin_ban_zone";
    }

    if (b->set_by) {
        return "is duplicate";
    }

    value = cf->args->elts;
    v = value[1];

    if (v.len == 3 && ngx_strncmp(v.data, "off", 3) == 0) {
        b->mode = XNGIN_BANS_OFF;

    } else if (v.len == 5 && ngx_strncmp(v.data, "local", 5) == 0) {
        b->mode = XNGIN_BANS_LOCAL;
        b->cap = XNGIN_BANS_LOCAL_CAP;

    } else if (v.len > 6 && ngx_strncmp(v.data, "local:", 6) == 0) {
        /* a count, like ssl_session_cache builtin:N: entries are
           allocated per ban, nothing up front */
        n = ngx_atoi(v.data + 6, v.len - 6);
        if (n == NGX_ERROR || n > XNGIN_BANS_LOCAL_MAX) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid local ban count \"%V\" "
                               "(1..%d)", &v, XNGIN_BANS_LOCAL_MAX);
            return NGX_CONF_ERROR;
        }

        if (n == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid local ban count \"%V\", "
                               "use \"off\" to turn the bans off", &v);
            return NGX_CONF_ERROR;
        }

        b->mode = XNGIN_BANS_LOCAL;
        b->cap = n;

    } else if (v.len >= 7 && ngx_strncmp(v.data, "shared:", 7) == 0) {
        spec.data = v.data + 7;
        spec.len = v.len - 7;

        b->zone = ngx_http_xngin_ban_shared(cf, &v, &spec,
                                            "shared:name:size");
        if (b->zone == NULL) {
            return NGX_CONF_ERROR;
        }

        b->mode = XNGIN_BANS_SHARED;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\", expected off, "
                           "local[:N] or shared:name:size", &v);
        return NGX_CONF_ERROR;
    }

    b->set_by = XNGIN_BANS_BY_KIND;

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_mode(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;

    if (lcf->mode != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "blocking") == 0) {
        lcf->mode = XNAP_MODE_BLOCKING;
    } else if (ngx_strcmp(value[1].data, "async") == 0) {
        lcf->mode = XNAP_MODE_ASYNC;
    } else {
        return "expected blocking|async";
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_fail_mode(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;

    if (lcf->fail != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "open") == 0) {
        lcf->fail = XNAP_FAIL_OPEN;
    } else if (ngx_strcmp(value[1].data, "close") == 0) {
        lcf->fail = XNAP_FAIL_CLOSE;
    } else {
        return "expected open|close";
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_body_uninspectable(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;

    if (lcf->body_uninspect != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "deny") == 0) {
        lcf->body_uninspect = XNAP_BODYUNSPEC_DENY;
    } else if (ngx_strcmp(value[1].data, "pass") == 0) {
        lcf->body_uninspect = XNAP_BODYUNSPEC_PASS;
    } else {
        return "expected deny|pass";
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_head_uninspectable(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;

    if (lcf->head_uninspect != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "deny") == 0) {
        lcf->head_uninspect = XNAP_HEADUNSPEC_DENY;
    } else if (ngx_strcmp(value[1].data, "pass") == 0) {
        lcf->head_uninspect = XNAP_HEADUNSPEC_PASS;
    } else if (ngx_strcmp(value[1].data, "trim") == 0) {
        lcf->head_uninspect = XNAP_HEADUNSPEC_TRIM;
    } else {
        return "expected deny|pass|trim";
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_res_oversize(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;

    if (lcf->res_oversize != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "pass") == 0) {
        lcf->res_oversize = XNAP_RESOVER_PASS;
    } else if (ngx_strcmp(value[1].data, "fail") == 0) {
        lcf->res_oversize = XNAP_RESOVER_FAIL;
    } else {
        return "expected pass|fail";
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_res_range(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;

    if (lcf->res_range != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "strip") == 0) {
        lcf->res_range = XNAP_RESRANGE_STRIP;
    } else if (ngx_strcmp(value[1].data, "pass") == 0) {
        lcf->res_range = XNAP_RESRANGE_PASS;
    } else if (ngx_strcmp(value[1].data, "fail") == 0) {
        lcf->res_range = XNAP_RESRANGE_FAIL;
    } else {
        return "expected strip|pass|fail";
    }

    return NGX_CONF_OK;
}


/* "timeout=T" of a group line; 0: no time, or out of range */
static ngx_msec_t
ngx_http_xngin_param_timeout(ngx_str_t *value)
{
    ngx_str_t   s;
    ngx_msec_t  msec;

    s.data = value->data + (sizeof("timeout=") - 1);
    s.len = value->len - (sizeof("timeout=") - 1);

    msec = ngx_parse_time(&s, 0);
    if (msec == (ngx_msec_t) NGX_ERROR || msec > XNAP_MAX_TIMEOUT) {
        return 0;
    }

    return msec;
}


/* "fail=open|close" of a group line; NGX_CONF_UNSET_UINT: neither */
static ngx_uint_t
ngx_http_xngin_param_fail(ngx_str_t *value)
{
    u_char  *p = value->data + (sizeof("fail=") - 1);

    if (ngx_strcmp(p, "open") == 0) {
        return XNAP_FAIL_OPEN;
    }

    if (ngx_strcmp(p, "close") == 0) {
        return XNAP_FAIL_CLOSE;
    }

    return NGX_CONF_UNSET_UINT;
}


/* "mode=blocking|async" of a group line; NGX_CONF_UNSET_UINT: neither */
static ngx_uint_t
ngx_http_xngin_param_mode(ngx_str_t *value)
{
    u_char  *p = value->data + (sizeof("mode=") - 1);

    if (ngx_strcmp(p, "blocking") == 0) {
        return XNAP_MODE_BLOCKING;
    }

    if (ngx_strcmp(p, "async") == 0) {
        return XNAP_MODE_ASYNC;
    }

    return NGX_CONF_UNSET_UINT;
}


/* "if=condition" of a group line */
static char *
ngx_http_xngin_param_if(ngx_conf_t *cf, ngx_str_t *value,
    ngx_http_complex_value_t **cond)
{
    ngx_str_t                          s;
    ngx_http_compile_complex_value_t   ccv;

    s.data = value->data + (sizeof("if=") - 1);
    s.len = value->len - (sizeof("if=") - 1);
    if (s.len == 0) {
        return "has an empty \"if=\"";
    }

    *cond = ngx_palloc(cf->pool, sizeof(ngx_http_complex_value_t));
    if (*cond == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &s;
    ccv.complex_value = *cond;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_param_duplicate(ngx_conf_t *cf, ngx_command_t *cmd,
    ngx_str_t *value)
{
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "xngin: duplicate parameter \"%V\" of \"%V\"",
                       value, &cmd->name);
    return NGX_CONF_ERROR;
}


/* xngin_group name [timeout=T] [fail=open|close] [mode=blocking|async]
   [if=condition] [break] — repeatable: each line is one sequential
   step of the requests it matches */
static char *
ngx_http_xngin_group_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value = cf->args->elts;
    ngx_http_xngin_step_t     *st;
    ngx_uint_t                 i;
    char                      *rv;

    if (lcf->steps == NULL || lcf->steps == NGX_CONF_UNSET_PTR) {
        lcf->steps = ngx_array_create(cf->pool, 2,
                                      sizeof(ngx_http_xngin_step_t));
        if (lcf->steps == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    st = ngx_array_push(lcf->steps);
    if (st == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(st, sizeof(ngx_http_xngin_step_t));
    st->group_name = value[1];
    st->timeout = NGX_CONF_UNSET_MSEC;
    st->fail = NGX_CONF_UNSET_UINT;
    st->mode = NGX_CONF_UNSET_UINT;

    for (i = 2; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "timeout=", 8) == 0) {
            st->timeout = ngx_http_xngin_param_timeout(&value[i]);
            if (st->timeout == 0) {
                return "invalid step timeout";
            }
        } else if (ngx_strncmp(value[i].data, "fail=", 5) == 0) {
            st->fail = ngx_http_xngin_param_fail(&value[i]);
            if (st->fail == NGX_CONF_UNSET_UINT) {
                return "expected fail=open|close";
            }
        } else if (ngx_strncmp(value[i].data, "mode=", 5) == 0) {
            st->mode = ngx_http_xngin_param_mode(&value[i]);
            if (st->mode == NGX_CONF_UNSET_UINT) {
                return "expected mode=blocking|async";
            }
        } else if (ngx_strncmp(value[i].data, "if=", 3) == 0) {
            if (st->cond != NULL) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            rv = ngx_http_xngin_param_if(cf, &value[i], &st->cond);
            if (rv != NGX_CONF_OK) {
                return rv;
            }
        } else if (ngx_strcmp(value[i].data, "break") == 0) {
            if (st->brk) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            st->brk = 1;
        } else {
            return "invalid step parameter";
        }
    }

    return NGX_CONF_OK;
}


/* `xngin_response off` and a line with its own mode= on one level
   contradict each other.  Checked as each directive is read, whichever
   comes first: the http level is only ever a merge parent */
static char *
ngx_http_xngin_resp_off_check(ngx_conf_t *cf, ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_uint_t                   i;
    ngx_http_xngin_resp_conf_t  *rc;

    if (lcf->response != XNAP_RESP_OFF || lcf->resp_conf == NULL) {
        return NGX_CONF_OK;
    }

    rc = lcf->resp_conf->elts;

    for (i = 0; i < lcf->resp_conf->nelts; i++) {
        if (rc[i].mode != NGX_CONF_UNSET_UINT) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "xngin: \"xngin_response off\" and "
                               "\"mode=\" of \"xngin_response_group %V\" "
                               "on the same level", &rc[i].group_name);
            return NGX_CONF_ERROR;
        }
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_response_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char  *rv;

    rv = ngx_conf_set_enum_slot(cf, cmd, conf);
    if (rv != NGX_CONF_OK) {
        return rv;
    }

    return ngx_http_xngin_resp_off_check(cf, conf);
}


/* xngin_response_group name [mode=blocking|async] [timeout=T]
   [fail=open|close] [if=condition] [break] — repeatable: the first
   line whose condition holds takes a response; after an async one each
   further group with a matching async line gets a copy too, until a
   matching line has `break` (resp_select).  An empty name alone on its
   level drops the inherited lines */
static char *
ngx_http_xngin_resp_group_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t   *lcf = conf;
    ngx_str_t                   *value = cf->args->elts;
    ngx_http_xngin_resp_conf_t  *rc;
    ngx_uint_t                   i;
    char                        *rv;

    if (lcf->resp_conf != NULL
        && (value[1].len == 0 || lcf->resp_conf->nelts == 0))
    {
        return "is duplicate: an empty name must be alone on its level";
    }

    if (value[1].len == 0 && cf->args->nelts > 2) {
        return "takes no parameters with an empty name";
    }

    if (lcf->resp_conf == NULL) {
        lcf->resp_conf = ngx_array_create(cf->pool, 2,
                                          sizeof(ngx_http_xngin_resp_conf_t));
        if (lcf->resp_conf == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    if (value[1].len == 0) {
        return NGX_CONF_OK;
    }

    rc = ngx_array_push(lcf->resp_conf);
    if (rc == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(rc, sizeof(ngx_http_xngin_resp_conf_t));
    rc->group_name = value[1];
    rc->timeout = NGX_CONF_UNSET_MSEC;
    rc->fail = NGX_CONF_UNSET_UINT;
    rc->mode = NGX_CONF_UNSET_UINT;

    for (i = 2; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "timeout=", 8) == 0) {
            if (rc->timeout != NGX_CONF_UNSET_MSEC) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            rc->timeout = ngx_http_xngin_param_timeout(&value[i]);
            if (rc->timeout == 0) {
                return "has an invalid \"timeout=\"";
            }

        } else if (ngx_strncmp(value[i].data, "fail=", 5) == 0) {
            if (rc->fail != NGX_CONF_UNSET_UINT) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            rc->fail = ngx_http_xngin_param_fail(&value[i]);
            if (rc->fail == NGX_CONF_UNSET_UINT) {
                return "expected fail=open|close";
            }

        } else if (ngx_strncmp(value[i].data, "mode=", 5) == 0) {
            if (rc->mode != NGX_CONF_UNSET_UINT) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            rc->mode = ngx_http_xngin_param_mode(&value[i]);
            if (rc->mode == NGX_CONF_UNSET_UINT) {
                return "expected mode=blocking|async";
            }

        } else if (ngx_strncmp(value[i].data, "if=", 3) == 0) {
            if (rc->cond != NULL) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            rv = ngx_http_xngin_param_if(cf, &value[i], &rc->cond);
            if (rv != NGX_CONF_OK) {
                return rv;
            }

        } else if (ngx_strcmp(value[i].data, "break") == 0) {
            if (rc->brk) {
                return ngx_http_xngin_param_duplicate(cf, cmd, &value[i]);
            }
            rc->brk = 1;

        } else {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "xngin: invalid parameter \"%V\" of "
                               "\"xngin_response_group\"", &value[i]);
            return NGX_CONF_ERROR;
        }
    }

    if (rc->mode == XNAP_MODE_ASYNC && rc->fail != NGX_CONF_UNSET_UINT) {
        return "takes no \"fail=\" with \"mode=async\"";
    }

    return ngx_http_xngin_resp_off_check(cf, lcf);
}


static char *
ngx_http_xngin_cache_key_set(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t       *lcf = conf;
    ngx_str_t                       *value = cf->args->elts;
    ngx_http_compile_complex_value_t ccv;

    if (lcf->cache_key != NGX_CONF_UNSET_PTR) {
        return "is duplicate";
    }

    lcf->cache_key = ngx_palloc(cf->pool,
                              sizeof(ngx_http_complex_value_t));
    if (lcf->cache_key == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &value[1];
    ccv.complex_value = lcf->cache_key;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_xngin_tls_deny_add(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_srv_conf_t *xscf = conf;
    ngx_str_t                 *value, *d;

    value = cf->args->elts;

    /* JA4 canonical form: a(10) '_' b(12) '_' c(12) = 36 chars */
    if (value[1].len != 36 || value[1].data[10] != '_'
        || value[1].data[23] != '_')
    {
        return "expected a 36-char JA4 fingerprint (a_b_c)";
    }

    if (xscf->tls_deny == NULL) {
        xscf->tls_deny = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (xscf->tls_deny == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    d = ngx_array_push(xscf->tls_deny);
    if (d == NULL) {
        return NGX_CONF_ERROR;
    }

    *d = value[1];

    return NGX_CONF_OK;
}


/* xngin_var <name> <complex value>: extra KV pairs the NOTIFY carries —
   lets operators forward nginx variables (client cert DN, GeoIP, userid,
   session data) that the agent can't otherwise see */
static char *
ngx_http_xngin_var_add(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t       *lcf = conf;
    ngx_str_t                       *value;
    ngx_http_xngin_named_cv_t       *v;
    ngx_http_compile_complex_value_t ccv;

    value = cf->args->elts;

    if (value[1].len == 0) {
        return "empty variable name";
    }

    if (lcf->vars == NULL || lcf->vars == NGX_CONF_UNSET_PTR) {
        lcf->vars = ngx_array_create(cf->pool, 4,
                                     sizeof(ngx_http_xngin_named_cv_t));
        if (lcf->vars == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    v = ngx_array_push(lcf->vars);
    if (v == NULL) {
        return NGX_CONF_ERROR;
    }

    v->name = value[1];
    v->cv = ngx_palloc(cf->pool, sizeof(ngx_http_complex_value_t));
    if (v->cv == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &value[2];
    ccv.complex_value = v->cv;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* RFC 9110 tchar: a header field-name character */
static ngx_uint_t
ngx_http_xngin_is_tchar(u_char c)
{
    static u_char  punct[] = "!#$%&'*+-.^_`|~";

    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9'))
    {
        return 1;
    }

    return ngx_strlchr(punct, punct + sizeof(punct) - 1, c) != NULL;
}


/* xngin_header_include/exclude <name> ...: allowlist for request/response
   headers forwarded to the agent (Cookie/Authorization hygiene) */
static char *
ngx_http_xngin_header_add(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_xngin_loc_conf_t *lcf = conf;
    ngx_str_t                 *value, *f;
    ngx_uint_t                 i, j;
    ngx_array_t              **a;

    value = cf->args->elts;

    a = (ngx_array_t **) ((u_char *) lcf + cmd->offset);

    if (*a == NULL || *a == NGX_CONF_UNSET_PTR) {
        *a = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (*a == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    for (i = 1; i < cf->args->nelts; i++) {

        if (value[i].len == 0) {
            return "empty header name";
        }

        for (j = 0; j < value[i].len; j++) {
            if (!ngx_http_xngin_is_tchar(value[i].data[j])) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "xngin: invalid header name \"%V\"",
                                   &value[i]);
                return NGX_CONF_ERROR;
            }
        }

        f = ngx_array_push(*a);
        if (f == NULL) {
            return NGX_CONF_ERROR;
        }

        f->len = value[i].len;
        f->data = ngx_pnalloc(cf->pool, value[i].len);
        if (f->data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_strlow(f->data, value[i].data, value[i].len);
    }

    return NGX_CONF_OK;
}


/* xngin_status [json|prometheus]: stub_status-style content handler */
static char *
ngx_http_xngin_status_loc(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t                *value;
    ngx_http_core_loc_conf_t *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_xngin_status_handler;

    if (cf->args->nelts == 1) {
        return NGX_CONF_OK;
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "prometheus") == 0) {
        clcf->handler = ngx_http_xngin_status_prom_handler;

    } else if (ngx_strcmp(value[1].data, "json") != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* access-phase handlers are skipped for subrequests entirely
   (ngx_http_core_access_phase: r != r->main jumps to the next phase),
   so this preaccess hook is the only way an xngin location reached
   through an SSI include / auth_request / internal subrequest gets
   inspected.  Main requests still flow through the access phase so
   satisfy-any and stock access modules keep their ordering. */
static ngx_int_t
ngx_http_xngin_subrequest_handler(ngx_http_request_t *r)
{
    if (r == r->main) {
        return NGX_DECLINED;
    }

    return ngx_http_xngin_handler(r);
}


/* marks the main request before any rewrite: a rewrite keeps r->ctx
   (and sets r->internal), an internal redirect or named location zeroes
   it, and a subrequest starts with its own zeroed array — so under
   xngin_internal off the mark tells a rewritten request (inspect) from
   a hop (skip).  POST_READ runs once per main request: internal ones
   enter the phase engine at server_rewrite_index.  The mark lives in
   the filter module's ctx slot, which holds nothing else: the main
   module's slot means "resolved ctx" to every reader, and a request
   variable would survive the hops.  Only the two accessors below touch
   that slot.  Registered only when some location has xngin_internal
   off.  A POST_READ handler of a module whose postconfiguration runs
   after ours runs first, and its NGX_OK ends the phase before the
   mark: off then skips rewritten requests again */
static u_char  ngx_http_xngin_main_mark;    /* address only */


static ngx_inline void
ngx_http_xngin_main_mark_set(ngx_http_request_t *r)
{
    ngx_http_set_ctx(r, &ngx_http_xngin_main_mark,
                     ngx_http_xngin_filter_module);
}


static ngx_inline ngx_uint_t
ngx_http_xngin_main_marked(ngx_http_request_t *r)
{
    return ngx_http_get_module_ctx(r, ngx_http_xngin_filter_module)
           == &ngx_http_xngin_main_mark;
}


static ngx_int_t
ngx_http_xngin_main_mark_handler(ngx_http_request_t *r)
{
    ngx_http_xngin_main_mark_set(r);

    return NGX_DECLINED;
}


/* ---------- init ---------- */

static ngx_int_t
ngx_http_xngin_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_xngin_main_conf_t *mmcf;
    ngx_http_variable_t        *v, *nv;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_xngin_module);

    /* master_process off: refuse a reload that replaces the module
       binary.  Where a second image keeps its own data symbols
       (Mach-O — no interposition), ngx_http_xngin_running there is
       empty, so it cannot take the running config off the zone; the
       tag mismatch (the module object's address) then unmaps
       xngin_stats under the live agent conns.  Refusing at parse time
       aborts the reload and keeps the running cycle — unlike
       init_module, whose failure nginx treats as fatal.
       cycle->modules holds the images' own module structs (no copy —
       ngx_load_module reuses them) and ngx_cycle is the running cycle
       through the whole parse, so a same-named module at a different
       address detects the swap.
       On ELF the check harmlessly never fires: dlsym resolves the
       second image's exported module object to the running image's —
       the new cycle's array holds the running image's structs, its
       hooks are the running image's code and statics, so
       ngx_http_xngin_running is seen set and the detach fires as on
       any single-process reload; the zone tag aliases to the same
       address besides.  A replacement is indistinguishable from a
       same-file reload — and just as safe, even across a resize. */
    if (ngx_process == NGX_PROCESS_SINGLE && ngx_cycle->modules) {
        ngx_uint_t     i;
        ngx_module_t  *m;

        for (i = 0; ngx_cycle->modules[i]; i++) {
            m = ngx_cycle->modules[i];

            if (m != (ngx_module_t *) &ngx_http_xngin_module
                && m->name
                && ngx_strcmp(m->name, "ngx_http_xngin_module") == 0)
            {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "a reload with master_process off cannot replace "
                    "the xngin module binary: the running cycle's agent "
                    "connections still count into its stats zone; "
                    "restart nginx to upgrade the module");
                return NGX_ERROR;
            }
        }
    }

    if (mmcf->internal_off) {
        h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
        if (h == NULL) {
            return NGX_ERROR;
        }

        *h = ngx_http_xngin_main_mark_handler;
    }

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_xngin_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_xngin_subrequest_handler;

    /* pushed after the rewrite module's: runs before it, so before a
       `return` in a location entered by a redirect */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_REWRITE_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_xngin_resp_entry_handler;

    /* the response header/body filters install from the separate
       ngx_http_xngin_filter_module (HTTP_FILTER) postconfiguration —
       ordering against the stock filter chain only works from there */
    ngx_http_xngin_stream_filter_init();

    for (v = ngx_http_xngin_vars; v->name.len; v++) {
        nv = ngx_http_add_variable(cf, &v->name, v->flags);
        if (nv == NULL) {
            return NGX_ERROR;
        }
        nv->get_handler = v->get_handler;
        nv->data = v->data;
    }

    /* the ~7 wall-clock reads per inspected request only pay off when
       a $xngin_*_us timing var is actually referenced — cmcf->variables
       holds every config-indexed var (xngin_var captures resolve
       through compile_complex_value → get_variable_index too) */
    {
        static const ngx_str_t  tvars[] = {
            ngx_string("xngin_encode_us"),
            ngx_string("xngin_syscall_us"),
            ngx_string("xngin_agent_rtt_us"),
            ngx_string("xngin_agent_us"),
        };
        ngx_uint_t              i, j;

        if (cmcf->variables.elts) {
            v = cmcf->variables.elts;
            for (i = 0; i < cmcf->variables.nelts; i++) {
                for (j = 0; j < 4; j++) {
                    if (v[i].name.len == tvars[j].len
                        && ngx_memcmp(v[i].name.data, tvars[j].data,
                                      tvars[j].len) == 0)
                    {
                        mmcf->timing = 1;
                        break;
                    }
                }
            }
        }
    }

    if (ngx_http_xngin_check_conns(cf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_xngin_stats_zone_add(cf, mmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_xngin_peer_conf(cf, mmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* a tap and an if= restore the variables they evaluated, except
       $request_id: generated once, it must stay the id the NOTIFY
       carries */
    {
        static ngx_str_t  rid = ngx_string("request_id");

        mmcf->request_id_index = ngx_http_get_variable_index(cf, &rid);
        if (mmcf->request_id_index == NGX_ERROR) {
            return NGX_ERROR;
        }
    }

    if (ngx_http_xngin_hdr_vars_init(cf, cmcf, mmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_xngin_tls_init(cf) != NGX_OK) {
        return NGX_ERROR;
    }

#if (NGX_API)
    /* /status/http/xngin in Angie's API tree */
    if (ngx_http_xngin_api_init(cf) != NGX_OK) {
        return NGX_ERROR;
    }
#endif

    return NGX_OK;
}


/* the indexed variables that read request headers or the body:
   $host, $content_type, $content_length, $http_*, $cookie_*,
   $request_body, $request_body_file.  nginx keeps a variable's first
   read for the rest of the request, so an agent header edit or body
   replacement drops their values (ngx_http_xngin_hdr_vars_flush).
   Not refreshed: a name with a `set` anywhere in the configuration
   (`set $http_x ...` holds the operator's value, not the header's),
   and a variable first indexed by a module whose postconfiguration
   runs after this one */
static ngx_int_t
ngx_http_xngin_hdr_vars_init(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_str_t            *n;
    ngx_uint_t            i, k, *ip;
    ngx_hash_key_t       *key;
    ngx_http_variable_t  *v, *av;

    v = cmcf->variables.elts;

    for (i = 0; i < cmcf->variables.nelts; i++) {
        n = &v[i].name;

        if (!((n->len > 5 && ngx_strncmp(n->data, "http_", 5) == 0)
              || (n->len > 7 && ngx_strncmp(n->data, "cookie_", 7) == 0)
              || (n->len == 4 && ngx_strncmp(n->data, "host", 4) == 0)
              || (n->len == 12
                  && ngx_strncmp(n->data, "content_type", 12) == 0)
              || (n->len == 14
                  && ngx_strncmp(n->data, "content_length", 14) == 0)
              || (n->len == 12
                  && ngx_strncmp(n->data, "request_body", 12) == 0)
              || (n->len == 17
                  && ngx_strncmp(n->data, "request_body_file", 17) == 0)))
        {
            continue;
        }

        if (cmcf->variables_keys) {
            key = cmcf->variables_keys->keys.elts;

            for (k = 0; k < cmcf->variables_keys->keys.nelts; k++) {
                av = key[k].value;

                if ((av->flags & NGX_HTTP_VAR_CHANGEABLE)
                    && key[k].key.len == n->len
                    && ngx_strncmp(key[k].key.data, n->data, n->len) == 0)
                {
                    break;
                }
            }

            if (k < cmcf->variables_keys->keys.nelts) {
                continue;
            }
        }

        if (mmcf->hdr_vars == NULL) {
            mmcf->hdr_vars = ngx_array_create(cf->pool, 4,
                                              sizeof(ngx_uint_t));
            if (mmcf->hdr_vars == NULL) {
                return NGX_ERROR;
            }
        }

        ip = ngx_array_push(mmcf->hdr_vars);
        if (ip == NULL) {
            return NGX_ERROR;
        }

        *ip = i;
    }

    return NGX_OK;
}


/* every worker dials keepalive x weight conns per agent at start, each
   one an nginx connection slot: a set that does not fit
   worker_connections leaves no room for clients, or ends the worker */
static ngx_int_t
ngx_http_xngin_check_conns(ngx_conf_t *cf)
{
    ngx_uint_t                   i, j, n;
    ngx_event_conf_t            *ecf;
    ngx_http_xngin_agent_t      *a;
    ngx_http_xngin_group_t      *g, **gp;
    ngx_http_xngin_main_conf_t  *mmcf;

    mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_xngin_module);
    if (mmcf == NULL || mmcf->groups == NULL) {
        return NGX_OK;
    }

    if (cf->cycle->conf_ctx[ngx_events_module.index] == NULL) {
        /* events{} after http{}: worker_connections is not parsed yet,
           and no later hook can fail the load without ending the master
           on reload (init_module failure is fatal) */
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "xngin: \"events\" follows \"http\", agent "
                           "connections are not checked against "
                           "worker_connections");
        return NGX_OK;
    }

    ecf = ngx_event_get_conf(cf->cycle->conf_ctx, ngx_event_core_module);
    if (ecf == NULL || ecf->connections == NGX_CONF_UNSET_UINT) {
        return NGX_OK;
    }

    n = 0;
    gp = mmcf->groups->elts;
    for (i = 0; i < mmcf->groups->nelts; i++) {
        g = gp[i];
        a = g->agents.elts;
        for (j = 0; j < g->agents.nelts; j++) {
            n += g->keepalive * a[j].weight;
        }
    }

    if (n >= ecf->connections) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "xngin: agent groups open %ui connections per "
                           "worker (keepalive x weight per server), "
                           "worker_connections is %ui",
                           n, ecf->connections);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static char *
ngx_http_xngin_timeout_check(ngx_conf_t *cf, void *post, void *data)
{
    ngx_msec_t  *ms = data;

    if (*ms == 0 || *ms > XNAP_MAX_TIMEOUT) {
        return "must be between 1ms and 10m";
    }

    return NGX_CONF_OK;
}


/* the config whose agent conns this process runs (init_process).  With
   master_process off a reload leaves it running: nginx keeps the old
   cycle with its connections and timers, and runs no init_process for
   the new one */
static ngx_http_xngin_main_conf_t  *ngx_http_xngin_running;


/* listeners + ls->handler only exist after ngx_http_optimize_servers,
   which runs after http postconfig — hook the ls swap at init_module */
static ngx_int_t
ngx_http_xngin_init_module(ngx_cycle_t *cycle)
{
    ngx_http_xngin_main_conf_t  *mmcf;

    if (ngx_http_xngin_h2fp_init(cycle) != NGX_OK) {
        return NGX_ERROR;
    }

    /* a ban zone this config inherited may still hold live entries of
       a kind the config no longer keeps there */
    mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_xngin_module);
    if (mmcf != NULL) {
        ngx_http_xngin_ban_reclaim(mmcf);
    }

    /* a reload with master_process off, past the point where it can
       fail: the old xngin_stats zone is unmapped next when the new
       config resizes or drops it */
    if (ngx_process == NGX_PROCESS_SINGLE && ngx_http_xngin_running) {
        ngx_http_xngin_stats_detach(ngx_http_xngin_running);
    }

    return NGX_OK;
}


/* master_process off: once a reload leaves the running config's cycle
   without an open connection (no listening socket, its agents down),
   ngx_clean_old_cycles frees that cycle's pool with the config in it.
   Its conn and resolve timers would fire into the freed pool, and a
   later reload or the stop would reach it through
   ngx_http_xngin_running: cancel them and forget the config first */
static void
ngx_http_xngin_running_cleanup(void *data)
{
    ngx_http_xngin_main_conf_t  *mmcf = data;

    ngx_uint_t                   i, j;
    ngx_http_xngin_group_t     **g;
    ngx_http_xngin_agent_t      *a;

    if (ngx_http_xngin_running != mmcf) {
        /* exit_process ran */
        return;
    }

    ngx_http_xngin_running = NULL;

    /* no gauge release: the reload took the config off the zone, or
       dropped the module and with it the zone */
    ngx_http_xngin_conn_free_worker(mmcf, (ngx_cycle_t *) ngx_cycle);

    if (mmcf->groups == NULL) {
        return;
    }

    g = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        if (g[i]->resolve_timer && g[i]->resolve_timer->timer_set) {
            ngx_del_timer(g[i]->resolve_timer);
        }

        a = g[i]->agents.elts;
        for (j = 0; j < g[i]->agents.nelts; j++) {
            if (a[j].rctx) {
                ngx_resolve_name_done(a[j].rctx);
                a[j].rctx = NULL;
                a[j].resolving = 0;
            }
        }
    }
}


#if (XNGIN_FAULT)

/* the fault hook (module.h): the entries of XNGIN_FAULT, per worker */

#define XNGIN_FAULT_MAX  8

typedef struct {
    ngx_uint_t  site;
    ngx_uint_t  frame;          /* conn_queue*: the frame type, 0 any */
    ngx_uint_t  n;
    ngx_uint_t  hits;
} ngx_http_xngin_fault_t;


typedef struct {
    ngx_str_t   name;
    ngx_uint_t  type;
} ngx_http_xngin_fault_frame_t;


/* indexed by the XNGIN_FAULT_<site> numbers (module.h) */
static ngx_str_t  ngx_http_xngin_fault_sites[] = {
    [XNGIN_FAULT_PKT_RESERVE] = ngx_string("pkt_reserve"),
    [XNGIN_FAULT_CONN_QUEUE] = ngx_string("conn_queue"),
    [XNGIN_FAULT_CONN_QUEUE_REF] = ngx_string("conn_queue_ref"),
    [XNGIN_FAULT_CACHE_TAIL] = ngx_string("cache_tail"),
    [XNGIN_FAULT_HEAD_TRIM] = ngx_string("head_trim"),
    [XNGIN_FAULT_HDR_EDIT] = ngx_string("hdr_edit"),
    [XNGIN_FAULT_MATERIALIZE] = ngx_string("materialize"),
    [XNGIN_FAULT_H2FP_BLOCK] = ngx_string("h2fp_block"),
    [XNGIN_FAULT_RESP_COND] = ngx_string("resp_cond"),
    [XNGIN_FAULT_RESP_STATE] = ngx_string("resp_state"),
    [XNGIN_FAULT_TAP_HOOK] = ngx_string("tap_hook"),
    [XNGIN_FAULT_REQ_STEPS] = ngx_string("req_steps")
};


static ngx_http_xngin_fault_frame_t  ngx_http_xngin_fault_frames[] = {
    { ngx_string("notify"), XNAP_FRAME_NOTIFY },
    { ngx_string("body"), XNAP_FRAME_BODY },
    { ngx_string("abort"), XNAP_FRAME_ABORT },
    { ngx_string("tap-body"), XNAP_FRAME_TAP | XNAP_FRAME_BODY },
    { ngx_string("tap-abort"), XNAP_FRAME_TAP | XNAP_FRAME_ABORT }
};


static ngx_http_xngin_fault_t  ngx_http_xngin_faults[XNGIN_FAULT_MAX];
static ngx_uint_t              ngx_http_xngin_nfaults;


static ngx_int_t
ngx_http_xngin_fault_parse(u_char *p, u_char *last)
{
    u_char                        *colon, *at, *q;
    ngx_int_t                      n;
    ngx_uint_t                     i;
    ngx_http_xngin_fault_t        *f;
    ngx_http_xngin_fault_frame_t  *fr;

    colon = NULL;

    for (q = p; q < last; q++) {
        if (*q == ':') {
            colon = q;
        }
    }

    if (colon == NULL) {
        return NGX_ERROR;
    }

    n = ngx_atoi(colon + 1, last - colon - 1);
    if (n == NGX_ERROR || n == 0) {
        return NGX_ERROR;
    }

    f = &ngx_http_xngin_faults[ngx_http_xngin_nfaults];
    f->n = n;
    f->hits = 0;
    f->frame = 0;

    at = ngx_strlchr(p, colon, '@');
    q = at ? at : colon;

    for (i = 0; i < XNAP_NELTS(ngx_http_xngin_fault_sites); i++) {
        if ((size_t) (q - p) == ngx_http_xngin_fault_sites[i].len
            && ngx_strncmp(p, ngx_http_xngin_fault_sites[i].data, q - p) == 0)
        {
            break;
        }
    }

    if (i == XNAP_NELTS(ngx_http_xngin_fault_sites)) {
        return NGX_ERROR;
    }

    f->site = i;

    if (at) {
        if (f->site != XNGIN_FAULT_CONN_QUEUE
            && f->site != XNGIN_FAULT_CONN_QUEUE_REF)
        {
            return NGX_ERROR;
        }

        at++;

        for (i = 0; i < XNAP_NELTS(ngx_http_xngin_fault_frames); i++) {
            fr = &ngx_http_xngin_fault_frames[i];

            if ((size_t) (colon - at) == fr->name.len
                && ngx_strncmp(at, fr->name.data, colon - at) == 0)
            {
                f->frame = fr->type;
                break;
            }
        }

        if (f->frame == 0) {
            return NGX_ERROR;
        }
    }

    ngx_http_xngin_nfaults++;

    return NGX_OK;
}


static void
ngx_http_xngin_fault_init(ngx_cycle_t *cycle)
{
    char        *env;
    u_char      *p, *last, *comma;
    ngx_uint_t   i;

    ngx_http_xngin_nfaults = 0;

    env = getenv("XNGIN_FAULT");
    if (env == NULL || *env == '\0') {
        return;
    }

    p = (u_char *) env;
    last = p + ngx_strlen(p);

    /* the cap counts entries in the list, valid or not; an empty one
       (",," or a trailing comma) is invalid */

    for (i = 0; /* void */ ; i++) {
        comma = ngx_strlchr(p, last, ',');
        if (comma == NULL) {
            comma = last;
        }

        if (i >= XNGIN_FAULT_MAX) {
            ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                          "xngin: XNGIN_FAULT entry \"%*s\" ignored: "
                          "more than %d entries",
                          comma - p, p, XNGIN_FAULT_MAX);

        } else if (ngx_http_xngin_fault_parse(p, comma) != NGX_OK) {
            ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                          "xngin: invalid XNGIN_FAULT entry \"%*s\"",
                          comma - p, p);
        }

        if (comma == last) {
            break;
        }

        p = comma + 1;
    }
}


/* does this hit of `site` fail?  `frame`: conn_queue*'s frame type */
ngx_uint_t
ngx_http_xngin_fault_hit(ngx_uint_t site, ngx_uint_t frame)
{
    ngx_uint_t               i, fire;
    ngx_http_xngin_fault_t  *f;

    fire = 0;

    for (i = 0; i < ngx_http_xngin_nfaults; i++) {
        f = &ngx_http_xngin_faults[i];

        if (f->site != site || (f->frame && f->frame != frame)) {
            continue;
        }

        if (++f->hits == f->n) {
            ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                          "xngin: fault %V injected at hit %ui",
                          &ngx_http_xngin_fault_sites[site], f->hits);
            fire = 1;
        }
    }

    return fire;
}

#endif


static ngx_int_t
ngx_http_xngin_init_process(ngx_cycle_t *cycle)
{
    ngx_http_xngin_main_conf_t *mmcf;
    ngx_pool_cleanup_t         *cln;

    if (ngx_process != NGX_PROCESS_WORKER
        && ngx_process != NGX_PROCESS_SINGLE)
    {
        return NGX_OK;
    }

#if (XNGIN_FAULT)
    ngx_http_xngin_fault_init(cycle);
#endif

    mmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_xngin_module);
    if (mmcf == NULL) {
        return NGX_OK;
    }

    /* before the conns exist: they publish into the slots */
    ngx_http_xngin_gauges_claim(mmcf, cycle);

    ngx_http_xngin_running = mmcf;

    if (ngx_process == NGX_PROCESS_SINGLE) {
        /* added after load_module's: runs before the module's unload */
        cln = ngx_pool_cleanup_add(cycle->pool, 0);
        if (cln == NULL) {
            return NGX_ERROR;
        }

        cln->handler = ngx_http_xngin_running_cleanup;
        cln->data = mmcf;
    }

    ngx_http_xngin_peer_worker_init(mmcf);

    return ngx_http_xngin_conn_init_worker(mmcf, cycle);
}


static void
ngx_http_xngin_exit_process(ngx_cycle_t *cycle)
{
    ngx_http_xngin_main_conf_t *mmcf;

    /* the running config, not the cycle's: with master_process off
       the cycle may be a reload's, whose conns were never started */
    mmcf = ngx_http_xngin_running;
    if (mmcf == NULL) {
        return;
    }

    ngx_http_xngin_running = NULL;

    ngx_http_xngin_conn_free_worker(mmcf, cycle);
    ngx_http_xngin_gauges_release(mmcf);
}


/* ---------- request context / cleanup ---------- */

static void
ngx_http_xngin_req_cleanup(void *data)
{
    ngx_http_xngin_ctx_t *ctx = data;

    ngx_http_xngin_ctx_abort(ctx);
}


/* an internal redirect clears the module ctx, but the cleanups of
   earlier ctxs survive: did one of this request's (not a subrequest's)
   answer it itself (ban, deny, 413)?  Then the page is that answer */
ngx_uint_t
ngx_http_xngin_redirected_own_resp(ngx_http_request_t *r)
{
    ngx_http_cleanup_t   *cln;
    ngx_http_xngin_ctx_t *c;

    if (!r->internal) {
        return 0;
    }

    for (cln = r->cleanup; cln; cln = cln->next) {
        if (cln->handler != ngx_http_xngin_req_cleanup) {
            continue;
        }
        c = cln->data;
        if (c && c->r == r && c->own_resp) {
            return 1;
        }
    }

    return 0;
}


/* verdict response mutations that must survive an internal redirect:
   ngx_http_internal_redirect() zeroes r->ctx, so a hop after the
   verdict (try_files, error_page) loses the agent's res-hdr ops and
   res-body.  The payloads themselves live on r->pool already — this
   node only keeps a findable copy of the pointers.  Nodes key on the
   request, not the pool: a subrequest shares its parent's pool but is
   a distinct r, so it neither adopts nor overwrites the main request's
   ops (a hop keeps the same r and finds its own node again). */
typedef struct {
    ngx_http_request_t       *r;
    ngx_array_t              *res_hdr_set;
    ngx_array_t              *res_hdr_unset;
    ngx_str_t                 res_body;
    unsigned                  res_body_set:1;
} ngx_http_xngin_persist_t;


static void
ngx_http_xngin_persist_noop(void *data)
{
    /* presence is the point — the handler address IS the marker */
}


static ngx_http_xngin_persist_t *
ngx_http_xngin_persist_find(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t        *cln;
    ngx_http_xngin_persist_t  *p;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_xngin_persist_noop) {
            p = cln->data;
            if (p->r == r) {
                return p;
            }
        }
    }
    return NULL;
}


void
ngx_http_xngin_persist_save(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_pool_cleanup_t       *cln;
    ngx_http_xngin_persist_t *p;

    p = ngx_http_xngin_persist_find(r);

    if (p == NULL) {
        p = ngx_pcalloc(r->pool, sizeof(ngx_http_xngin_persist_t));
        if (p == NULL) {
            return;
        }
        cln = ngx_pool_cleanup_add(r->pool, 0);
        if (cln == NULL) {
            return;
        }
        p->r = r;
        cln->handler = ngx_http_xngin_persist_noop;
        cln->data = p;
    }

    p->res_hdr_set = ctx->res_hdr_set;
    p->res_hdr_unset = ctx->res_hdr_unset;
    p->res_body = ctx->res_body;
    p->res_body_set = ctx->res_body_set;
}


/* a findable pointer to each of the request's ctxs, for
   $xngin_error after an internal redirect: the hop zeroes r->ctx, and
   the request's cleanups have run by the time the access log is
   written.  The pool's cleanups run after that */
static void
ngx_http_xngin_ctx_mark(void *data)
{
    /* presence is the point — the handler address IS the marker */
}


/* allocate + register the request ctx — shared by the phase handler
   and the header filter (local `return` answers never reach the
   handler but their responses are still inspectable) */
ngx_http_xngin_ctx_t *
ngx_http_xngin_ctx_new(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t  *ctx;
    ngx_http_cleanup_t    *cln;
    ngx_pool_cleanup_t    *pcln;

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_xngin_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }

    ctx->r = r;

    ctx->timer = ngx_pcalloc(r->pool, sizeof(ngx_event_t));
    if (ctx->timer == NULL) {
        return NULL;
    }
    ctx->timer->handler = ngx_http_xngin_timeout;
    ctx->timer->data = ctx;
    ctx->timer->log = r->connection->log;

    cln = ngx_http_cleanup_add(r, 0);
    if (cln == NULL) {
        return NULL;
    }
    cln->handler = ngx_http_xngin_req_cleanup;
    cln->data = ctx;

    pcln = ngx_pool_cleanup_add(r->pool, 0);
    if (pcln == NULL) {
        return NULL;
    }
    pcln->handler = ngx_http_xngin_ctx_mark;
    pcln->data = ctx;

    ngx_http_set_ctx(r, ctx, ngx_http_xngin_module);

    {
        ngx_http_xngin_persist_t *p = ngx_http_xngin_persist_find(r);

        if (p != NULL) {
            ctx->res_hdr_set = p->res_hdr_set;
            ctx->res_hdr_unset = p->res_hdr_unset;
            ctx->res_hdr_set_adopted = p->res_hdr_set
                                       ? p->res_hdr_set->nelts : 0;
            ctx->res_hdr_unset_adopted = p->res_hdr_unset
                                         ? p->res_hdr_unset->nelts : 0;
            ctx->res_body = p->res_body;
            ctx->res_body_set = p->res_body_set;
        }
    }

    return ctx;
}


/* a ctx with no request inspection behind it (a tap, a ban outside
   hold mode): it must not pick up response mutations an earlier hop
   persisted */
static void
ngx_http_xngin_ctx_tap_only(ngx_http_xngin_ctx_t *ctx)
{
    ctx->res_hdr_set = NULL;
    ctx->res_hdr_unset = NULL;
    ctx->res_hdr_set_adopted = 0;
    ctx->res_hdr_unset_adopted = 0;
    ngx_str_null(&ctx->res_body);
    ctx->res_body_set = 0;
    ctx->tap_only = 1;
}


ngx_http_xngin_ctx_t *
ngx_http_xngin_tap_ctx_new(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t  *ctx;

    ctx = ngx_http_xngin_ctx_new(r);
    if (ctx == NULL) {
        return NULL;
    }

    ngx_http_xngin_ctx_tap_only(ctx);

    return ctx;
}


/* the module answers the request itself: no upstream body exists for
   a verdict's res-body to replace.  Also in the persisted node, so an
   error_page hop for the answer does not get it back */
static void
ngx_http_xngin_res_body_drop(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_http_xngin_persist_t  *p;

    ngx_str_null(&ctx->res_body);
    ctx->res_body_set = 0;

    p = ngx_http_xngin_persist_find(r);
    if (p != NULL) {
        ngx_str_null(&p->res_body);
        p->res_body_set = 0;
    }
}


/* the module answers *status* with nginx's page (or an error_page hop
   for it), which the header filter still applies ctx's res-hdr ops
   to: a deny or a redirect keeps the status-level entries, any other
   status (fail-close, a refusal) none of the representation.  In
   place, so the persisted ops a hop restores are stripped too */
void
ngx_http_xngin_own_answer_strip(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_int_t status)
{
    if (status == ctx->deny_status
        || ngx_http_xngin_redirect_status(status))
    {
        ngx_http_xngin_res_hdr_strip_body(ctx);

    } else {
        ngx_http_xngin_res_hdr_strip_entity(ctx);
    }

    ngx_http_xngin_res_body_drop(r, ctx);
}


/* ---------- phase handler ---------- */

/* marks the copy of Range that range_strip leaves in headers_in.range:
   nginx reads only its value */
static u_char  ngx_http_xngin_range_stripped[] = "range";

/* lowcase_key of a Range elt an agent's hdr-set added to the list: a
   real lowercase name (upstream builders look it up), unlike the
   strip marker it stays in the list and range_strip still removes it */
u_char  ngx_http_xngin_range_agent[] = "range";


/* xngin_res_range strip: upstream must never see the client's Range
   while responses are held: a 206 window would be inspected alone and
   windows still reassemble client-side.  headers_in.range keeps a copy
   of the elt, so nginx's range filter still answers the client on a
   response that is not held (a held one ignores Range, see the header
   filter).  Main request only: a subrequest is never held and shares
   the main request's header list.  Async leaves the upstream request
   alone, and so do pass/fail.  Once stripped the list has no Range and
   headers_in.range is the marked copy; a later location of the same
   request (a hop into a pass location) has nothing left to forward,
   so the first location that strips wins */
static ngx_int_t
ngx_http_xngin_range_strip(ngx_http_request_t *r,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_str_t         range = ngx_string("range");
    ngx_table_elt_t  *keep;

    if (lcf->res_range != XNAP_RESRANGE_STRIP
        || !lcf->resp_may_hold || lcf->group == NULL
        || r->headers_in.range == NULL || r != r->main
        || r->headers_in.range->lowcase_key == ngx_http_xngin_range_stripped)
    {
        return NGX_OK;
    }

    /* a subrequest started before this (a mirror an earlier location of
       a redirected request started, still to run) reads the list
       through its struct copy of headers_in: compact a copy instead,
       or the subrequest sees the slid elts under its old length.  Any
       live subrequest holds a count ref */
    if (r->main->count > 1 && ngx_http_xngin_hdr_copy(r) != NGX_OK) {
        return NGX_ERROR;
    }

    /* hdr_unset compacts the list: the surviving headers slide
       forward, so a pointer into it would name another header */
    keep = ngx_palloc(r->pool, sizeof(ngx_table_elt_t));
    if (keep == NULL) {
        return NGX_ERROR;
    }
    *keep = *r->headers_in.range;
    keep->next = NULL;
    keep->lowcase_key = ngx_http_xngin_range_stripped;

    /* no memory to compact the list: Range would still go upstream */
    if (ngx_http_xngin_hdr_unset(r, &range) != NGX_OK) {
        return NGX_ERROR;
    }
    r->headers_in.range = keep;

    return NGX_OK;
}


/* the response comes from a live upstream of a request that carries
   the client's Range: it is in the list, not only the copy a strip left
   for nginx's range filter, and no agent's hdr-set added it.  The
   upstream is still the producer (an X-Accel-Redirect or error_page
   hop finalizes it but leaves r->upstream, with its status).  Under
   pass (fail == 0) the upstream must also get the client's headers and
   the request must not be cacheable (proxy and fastcgi build a
   cacheable request without Range): a 206 there may answer no client
   Range, and pass errs toward inspection.  Under fail those two are
   not checked: proxy_set_header Range can forward the client's Range
   in either case, and fail errs toward the fail policy.  Beyond that
   the location is assumed to forward the client's Range: config that
   drops or rewrites it is not seen, and an upstream 206 there counts
   as the answer to the client's Range.  Not a bypass the client
   controls: under pass the client opted out of inspection by sending
   Range, under fail the 206 gets the fail policy.  Such locations use
   strip.  Under fail a 206 this upstream serves from its cache (a
   hit, a stale or updating entry: sent before the upstream goes live)
   counts as well, or a window cached by one request would reach the
   next one held and inspected alone.  r->cached survives a hop, the
   cache status is that of r->upstream: a hop into another upstream
   gets a fresh one, and a cached X-Accel-Redirect is the one hop on a
   hit that keeps both (error_page needs an error status, not 206) */
ngx_uint_t
ngx_http_xngin_range_forwarded(ngx_http_request_t *r, ngx_uint_t fail)
{
    ngx_table_elt_t      *range;
    ngx_http_upstream_t  *u;

    range = r->headers_in.range;
    u = r->upstream;

    if (u == NULL
        || range == NULL
        || range->lowcase_key == ngx_http_xngin_range_stripped
        || range->lowcase_key == ngx_http_xngin_range_agent)
    {
        return 0;
    }

    if (u->cleanup == NULL) {
#if (NGX_HTTP_CACHE)
        if (fail
            && r->cached
            && (u->cache_status == NGX_HTTP_CACHE_HIT
                || u->cache_status == NGX_HTTP_CACHE_STALE
                || u->cache_status == NGX_HTTP_CACHE_UPDATING)
            && (u->headers_in.x_accel_redirect == NULL
                || (u->conf->ignore_headers
                    & NGX_HTTP_UPSTREAM_IGN_XA_REDIRECT)))
        {
            return 1;
        }
#endif
        return 0;
    }

    if (fail) {
        return 1;
    }

    if (!r->upstream->conf->pass_request_headers) {
        return 0;
    }

#if (NGX_HTTP_CACHE)
    if (r->upstream->cacheable) {
        return 0;
    }
#endif

    return 1;
}


/* the lines of this request, for a location where one has if= or break:
   ctx->run gets copies of those without a condition or with a true one,
   up to the first match with `break`.  NGX_DECLINED: no line matches,
   ctx->run stays NULL.  NGX_ERROR: no memory for the list.

   A condition that could not be evaluated must not end an inspection:
   a blocking line runs, and its `break` does not count, or it would
   drop the blocking lines below that the request gets when the
   condition is false.  An async line does not run */
static ngx_int_t
ngx_http_xngin_step_select(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_int_t                     rc;
    ngx_uint_t                    i, mode, tried;
    ngx_array_t                  *run;
    ngx_http_xngin_step_t        *st, *to;
    ngx_http_xngin_saved_vars_t   sv;

    st = lcf->steps->elts;
    run = NULL;
    tried = 0;
    sv.vars = NULL;

    for (i = 0; i < lcf->steps->nelts; i++) {
        rc = NGX_OK;

        if (st[i].cond != NULL) {
            if (!tried) {
                tried = 1;

                /* on failure sv stays empty: every condition fails */
                if (!XNGIN_FAULT_HIT(RESP_COND, 0)) {
                    (void) ngx_http_xngin_vars_save(r, &sv);
                }
            }

            rc = ngx_http_xngin_cond_eval(r, st[i].cond, &sv);
        }

        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "xngin: request line %ui \"%V\": %s",
                       i, &st[i].group_name,
                       rc == NGX_OK ? "true"
                       : rc == NGX_DECLINED ? "false" : "failed");

        if (rc == NGX_DECLINED) {
            continue;
        }

        if (rc == NGX_ERROR) {
            /* the rule of ngx_http_xngin_step_mode, which takes the
               step from ctx->run: not there yet */
            mode = (st[i].mode != NGX_CONF_UNSET_UINT) ? st[i].mode
                                                       : lcf->mode;
            if (mode == XNAP_MODE_ASYNC) {
                continue;
            }
        }

        if (run == NULL) {
            run = XNGIN_FAULT_HIT(REQ_STEPS, 0)
                  ? NULL : ngx_array_create(r->pool, lcf->steps->nelts - i,
                                            sizeof(ngx_http_xngin_step_t));
            if (run == NULL) {
                ngx_http_xngin_vars_free(&sv);
                return NGX_ERROR;
            }
        }

        /* room for every line left: the push allocates nothing */
        to = ngx_array_push(run);
        *to = st[i];

        if (rc == NGX_OK && st[i].brk) {
            break;
        }
    }

    ngx_http_xngin_vars_free(&sv);

    ctx->run = run;

    return (run != NULL) ? NGX_OK : NGX_DECLINED;
}


static ngx_int_t
ngx_http_xngin_handler(ngx_http_request_t *r)
{
    ngx_http_xngin_loc_conf_t  *lcf;
    ngx_http_xngin_main_conf_t *mmcf;
    ngx_http_xngin_ctx_t       *ctx;
    ngx_int_t                   rc;
    ngx_str_t                   key;
    ngx_int_t                   cstatus;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (!lcf->enable || lcf->steps == NULL || lcf->steps->nelts == 0) {
        return NGX_DECLINED;
    }

    /* xngin_internal off: the REQUEST stays uninspected on internal
       redirects, named locations and subrequests (auth_request
       double-counting a rate limiter, e.g.) — but hold mode still
       applies, so Range follows xngin_res_range (range_strip) and a
       resolved ctx is planted for the header filter to pick up.  A
       rewritten main request is inspected: see
       ngx_http_xngin_main_mark_handler */
    if (!lcf->internal_req
        && (r != r->main
            || (r->internal && !ngx_http_xngin_main_marked(r))))
    {
        if (!lcf->resp_may_hold) {
            return NGX_DECLINED;
        }

        if (ngx_http_xngin_range_strip(r, lcf) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);
        if (ctx == NULL) {
            ctx = ngx_http_xngin_ctx_new(r);
            if (ctx == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }
            ctx->state = XNAP_ST_DONE;
            ctx->status = NGX_DECLINED;
        }
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    /* already dispatched, awaiting verdict (or fire-and-forget).  The
       checker stays on this handler while it waits, so any writable
       edge on the client conn runs it again: nothing below may answer
       or change the request then — its stream, timer and suspend ref
       belong to the wait, and the verdict would finalize it a second
       time.  A ban pushed meanwhile is the verdict's to weigh, as for
       a resolved request below */
    if (ctx != NULL && ctx->dispatched && ctx->state != XNAP_ST_DONE) {
        return ctx->async ? NGX_DECLINED : NGX_DONE;
    }

    if (ngx_http_xngin_range_strip(r, lcf) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* resumed after verdict/timeout: return stored rc — a resolved
       request must not be re-checked against bans that its own
       verdict's control frames just pushed — but a module answer
       finalizes here, it never returns through the checker */
    if (ctx != NULL && ctx->state == XNAP_ST_DONE) {
        if (ctx->terminal) {
            return ngx_http_xngin_terminal(r, ctx);
        }
        return ctx->status;
    }

    /* agent-pushed IP bans only bind groups this location consults;
       a ban is a hard deny — finalize it here rather than returning
       403 through the checker, where `satisfy any` can soften it.
       The store comes from the current cycle's config (ngx_cycle),
       where CONTROL adds bans: with master_process off a conn opened
       before a reload runs its requests on the old config, whose
       shared zone the reload may have unmapped */
    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);
    if (mmcf && lcf->groups
        && ngx_http_xngin_ban_check_ip(mmcf, r->connection->sockaddr,
                                       lcf->groups))
    {
        unsigned  unheld;

        /* the 403 page is the module's own answer: never held or
           tapped, here or after an error_page hop (which finds own_resp
           on this ctx's cleanup).  Outside hold mode the ctx carries
           nothing else, like a tap's */
        unheld = 0;
        if (ctx == NULL) {
            ctx = ngx_http_xngin_ctx_new(r);
            if (ctx == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }
            unheld = !lcf->resp_may_hold;
        }
        ctx->own_resp = 1;
        /* ops an earlier hop's verdict persisted are not for it; in
           place, so an error_page hop on from the 403 restores them
           stripped too */
        ngx_http_xngin_own_answer_strip(r, ctx, NGX_HTTP_FORBIDDEN);
        if (unheld) {
            ngx_http_xngin_ctx_tap_only(ctx);
        }
        /* finalized as a stock deny is: the special response handler
           discards the unread body after any error_page hop */
        ngx_http_finalize_request(r, NGX_HTTP_FORBIDDEN);
        return NGX_DONE;
    }

    if (ctx == NULL) {
        ctx = ngx_http_xngin_ctx_new(r);
        if (ctx == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ctx->steps = lcf->steps;
        ctx->async = (lcf->mode == XNAP_MODE_ASYNC);
        ctx->cache_status = XNAP_CACHE_BYPASS;

        if (!lcf->steps_select) {
            ctx->run = lcf->steps;

        } else {
            /* once per ctx (an internal redirect makes a new one, also
               back into the same location), before the first step and
               before the body is read: a verdict changes no condition */
            rc = ngx_http_xngin_step_select(r, ctx, lcf);

            if (rc == NGX_DECLINED) {
                /* not inspected: resolved, so the response is still
                   held or tapped, as under xngin_internal off above.
                   Here the ctx is kept in every location, also without
                   a hold: it carries the response edits an earlier
                   hop's verdict persisted (ctx_new) */
                ctx->state = XNAP_ST_DONE;
                ctx->status = NGX_DECLINED;
                return NGX_DECLINED;
            }

            if (rc == NGX_ERROR) {
                /* which lines match is lost: no request passes then.
                   Resolved too, for a run of this handler again */
                ngx_str_set(&ctx->error, "nomem");
                ctx->own_resp = 1;
                ctx->state = XNAP_ST_DONE;
                ctx->terminal = 1;
                ctx->status = NGX_HTTP_INTERNAL_SERVER_ERROR;
                return ngx_http_xngin_terminal(r, ctx);
            }
        }
    }

    /* a declared body already over the inspection cap is refused
       before any round-trip or cache lookup: a cached verdict was
       never made on this body.  The unread upload is drained so the
       keep-alive conn does not desynchronize.  Not for a subrequest:
       it inherits the parent's Content-Length but has no body */
    if (lcf->body_inspect && lcf->body_uninspect == XNAP_BODYUNSPEC_DENY
        && !ctx->body_read && r == r->main && r->request_body == NULL
        && r->headers_in.content_length_n > (off_t) lcf->body_max)
    {
        ngx_http_xngin_own_refusal(r, ctx, NGX_HTTP_REQUEST_ENTITY_TOO_LARGE);
        return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
    }

    /*
     * Engine-side verdict cache.  Only consulted in a location with
     * one configured line, by requests that line matches: the entry
     * replays one step's verdict, so on a chain it would let a trailing
     * group's cache-ttl skip every earlier group.  Not ctx->run: with
     * several lines the one that matches differs by request.
     */
    if (lcf->steps->nelts == 1
        && lcf->cache_key && lcf->cache_key != NGX_CONF_UNSET_PTR)
    {
        if (ngx_http_complex_value(r, lcf->cache_key, &key) == NGX_OK
            && key.len)
        {
            ctx->cache_key_val = key;

            /* the node identity is (group, key): only a verdict the
               location's own step group stored may replay here */
            rc = ngx_http_xngin_cache_lookup(r, ctx, &key,
                                             &lcf->group->name, &cstatus);
            if (rc == NGX_ERROR) {
                /* a cached deny that could not be read fails closed:
                   the 500 is no deny, it keeps none of the
                   representation an earlier hop's verdict set */
                ngx_str_set(&ctx->error, "nomem");
                ctx->own_resp = 1;
                ctx->status = NGX_HTTP_INTERNAL_SERVER_ERROR;
                return ngx_http_xngin_terminal(r, ctx);
            }
            if (rc == NGX_OK) {
                /* the replayed res-hdr ops survive a later hop as a
                   live verdict's do (a deny strips them in place) */
                ngx_http_xngin_persist_save(r, ctx);

                if (cstatus == NGX_DECLINED) {
                    ngx_str_set(&ctx->action, "allow");
                    /* a chunked or undeclared body is read later, by
                       the content handler: the request body filter
                       still fails it with 413 once it grows past
                       body_max */
                    if (lcf->body_inspect
                        && lcf->body_uninspect == XNAP_BODYUNSPEC_DENY
                        && r->request_body == NULL)
                    {
                        ctx->body_track = 1;
                    }
                    return NGX_DECLINED;
                }
                ngx_str_set(&ctx->action, "deny");
                ctx->deny_status = cstatus;
                ctx->own_resp = 1;
                ctx->status = cstatus;
                /* emit and finalize here as a live deny is, with its
                   page or the bare status (its replayed body headers
                   stripped); DECLINED would expose it to try_files
                   fallbacks */
                return ngx_http_xngin_terminal(r, ctx);
            }
        }
    }

    /* optional body capture — also covers bodies without a declared
       length (h1 chunked, h2/h3 DATA frames): those stream through the
       same body filter and are cut off at xngin_body_max */
    /* a subrequest inherits the parent's Content-Length (or chunked)
       but never reads a body of its own (nginx runs the post handler
       at once): no over-cap 413 and no capture for it — the NOTIFY
       goes headers-only, flagged body-truncated.  HAS_BODY there would
       promise BODY frames that never come */
    if (lcf->body_inspect && !ctx->body_read && r == r->main
        && r->request_body == NULL
        && (r->headers_in.content_length_n > 0 || r->headers_in.chunked))
    {
        unsigned over_cap;

        /* under deny a declared over-cap body was refused above */
        over_cap = r->headers_in.content_length_n > (off_t) lcf->body_max;

        /* under pass, several steps of one request can't stream a
           capped prefix, async ones neither, and a >cap body can never
           be captured in full: fall through to a headers-only notify
           (body-truncated marks it) instead of buffering a body the
           agent never sees */
        if (!over_cap || ctx->run->nelts == 1) {

            /* one contiguous capture buf is only needed when the agent
               may replace the body upstream — and only when the whole
               body is known to fit it (single-buf mode is never entered
               for chunked reads or bodies past body_max, so forcing the
               flag there would borrow read buffers that get recycled
               mid-upload) */
            if (lcf->body_replace
                && !r->headers_in.chunked
                && r->headers_in.content_length_n > 0
                && r->headers_in.content_length_n <= (off_t) lcf->body_max)
            {
                r->request_body_in_single_buf = 1;
            }
            r->request_body_in_persistent_file = 0;
            r->request_body_in_clean_file = 0;

            /* the request body filter enforces the cap from here on:
               under body_uninspectable=deny a body that grows past
               body_max fails the read outright with 413 (chunked and
               undeclared lengths can't be checked up front); under
               pass the BODY stream truncates at the cap instead */
            ctx->body_track = 1;

            /*
             * Early dispatch: the NOTIFY goes out before the upload is
             * buffered; BODY frames stream through the request body
             * filter as chunks arrive, overlapping the upload with
             * agent analysis.  If dispatch fails inline (state DONE)
             * the body is skipped entirely — same as any other early
             * deny.  Several steps can't stream: each one needs the
             * whole body, so the chain waits for the buffered read to
             * finish.  What counts is the lines that match this
             * request, not those of the location.
             */
            if (ctx->run->nelts == 1) {
                ctx->body_stream = 1;
                ctx->in_handler = 1;
                ngx_http_xngin_launch(r, ctx, lcf);
            }

            if (ctx->state == XNAP_ST_DONE) {
                ctx->in_handler = 0;
                if (!(ctx->async && ctx->status == NGX_DECLINED
                      && ctx->conn != NULL))
                {
                    ctx->body_stream = 0;
                }
                /* an async step that dispatched a HAS_BODY notify keeps
                   body_stream: the content phase reads the body through
                   the same filter, which streams the declared BODY
                   frames instead of leaving a dangling agent stream */
                return ctx->status;
            }

            ctx->body_reader = 1;
            rc = ngx_http_read_client_request_body(r,
                                                 ngx_http_xngin_body_post);
            ctx->in_handler = 0;

            if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
                return rc;
            }

            /*
             * ngx_http_read_client_request_body() takes a request
             * reference that stock callers get released when the
             * content-phase checker finalizes NGX_DONE.  The
             * access-phase checker does not finalize NGX_DONE — our
             * handler is re-entered on the verdict path instead — so
             * release the reference here or the request ends with
             * count 2, keepalive never re-arms, and the next request on
             * this connection stalls in test_reading.  Before the
             * terminal finalize below: with the reference still held,
             * that finalize would only drop it, and the request would
             * never be freed (a stream that lost a BODY frame fails
             * closed in the inline body_post)
             */
            r->main->count--;

            /*
             * Body post handler semantics: it IS the continuation — the
             * machinery never re-enters phases.  For NGX_OK the post
             * handler already ran inline (dispatch may have happened);
             * for NGX_DONE/AGAIN the read completes later and the post
             * handler drives resumption itself.  Either way the outcome
             * now lives in ctx: decide the return code from it.
             */
            if (ctx->state == XNAP_ST_DONE && ctx->terminal) {
                rc = ngx_http_xngin_terminal(r, ctx);
            } else if (ctx->state == XNAP_ST_DONE) {
                rc = ctx->status;         /* dispatch failed inline */
            } else if (rc == NGX_AGAIN || rc == NGX_DONE) {
                rc = NGX_DONE;            /* body read still in flight */
            } else if (ctx->async) {
                rc = NGX_DECLINED;        /* body consumed; fire+forget */
            } else {
                rc = NGX_DONE;            /* suspended: awaiting verdict */
            }

            return rc;
        }
    }

    ctx->body_read = 1;

    ngx_http_xngin_launch(r, ctx, lcf);

    if (ctx->state == XNAP_ST_DONE) {
        return ctx->status;
    }

    return ctx->async ? NGX_DECLINED : NGX_DONE;
}


/* the module refuses the request before inspecting it (the up-front
   413 of xngin_body_uninspectable, the 494 of xngin_head_uninspectable
   deny): never offered to xngin_response, stripped of the verdict's
   response ops as every answer of the module's own, and, as nginx's
   own 413 for client_max_body_size, the body is not invited (no 100
   Continue) and an unread one is drained now, before the special
   response handler can follow an error_page hop, so neither the
   keep-alive conn nor the hop's location (a proxy_pass) gets it.  Also
   from event context, ahead of resume */
void
ngx_http_xngin_own_refusal(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_int_t status)
{
    ctx->own_resp = 1;
    ngx_http_xngin_own_answer_strip(r, ctx, status);
    r->expect_tested = 1;
    if (ngx_http_discard_request_body(r) != NGX_OK) {
        r->keepalive = 0;
    }
}


/* dispatch + suspend bookkeeping shared by phase handler and body post */

/* walk the step chain from ctx->step: dispatch each step, skipping
   fail-open/async steps that can't block the request.  Returns 1 when
   suspended on a blocking step (or, for an early body_stream launch,
   undone: ctx->state NEW, dispatched 0 — the body is read buffered
   first); 0 when the chain resolved inline (ctx->state DONE,
   ctx->status set — count ref NOT released, callers own it) */
ngx_int_t
ngx_http_xngin_advance(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_int_t                rc;
    ngx_http_xngin_group_t  *g;

    while (ctx->step < ctx->run->nelts) {

        ctx->retried = 0;
        ctx->stream_failed = 0;
        /* observe-only under filter_finalize: a filter-triggered
           special response (e.g. the not_modified filter's 412) maps
           its error_page hop's NGX_DONE back to NGX_ERROR — the unwind
           then terminates any request still parked on a verdict.  All
           steps must run fire-and-forget so the hop completes inline */
        ctx->async = (r->main->filter_finalize
                      || ngx_http_xngin_step_mode(lcf, ctx)
                         == XNAP_MODE_ASYNC);

        /* while body_stream the in-flight body read pins the request;
           taking the suspend ref here would leave count>1 when nginx
           itself raises a 400/413 mid-read — the request would leak
           (cleanups never run: no ABORT, no stream_del, stream slot
           pinned).  body_post takes it once the read completed and the
           verdict wait begins */
        if (!ctx->async && !ctx->counted && !ctx->body_stream) {
            r->main->count++;
            ctx->counted = 1;
        }

        rc = ngx_http_xngin_dispatch(r, ctx);

        g = ((ngx_http_xngin_step_t *) ctx->run->elts)[ctx->step].group;

        if (rc == NGX_BUSY && !ctx->async
            && ngx_http_xngin_group_can_hold(g))
        {
            /* no conn of the group ready, but one still connecting
               (worker start, reload): wait for it — the step timer
               below bounds the wait — instead of failing at once */

            if (ctx->body_stream) {
                /* early dispatch has no conn to stream BODY frames to:
                   undo it — the body is buffered and the chain
                   launches from body_post, where it may hold */
                ctx->body_stream = 0;
                ctx->dispatched = 0;
                return 1;
            }

            ngx_http_xngin_park(ctx, g);
            (void) ngx_http_xngin_stat_inc(&g->stats->held);

        } else if (rc == NGX_DECLINED) {
            /* the NOTIFY is over the conn's frame cap (dispatch logged
               it and set $xngin_error): xngin_head_uninspectable
               decides, not xngin_fail — trim gets here only with
               nothing droppable left, and denies.  An async step is
               shed (never counted as a shed of a full or lost conn) */
            if (ctx->async || lcf->head_uninspect == XNAP_HEADUNSPEC_PASS) {
                ctx->step++;
                continue;
            }

            /* 494 goes out as nginx's "400 Request Header Or Cookie
               Too Large" */
            ngx_http_xngin_own_refusal(r, ctx,
                                       NGX_HTTP_REQUEST_HEADER_TOO_LARGE);
            ctx->state = XNAP_ST_DONE;
            ctx->status = NGX_HTTP_REQUEST_HEADER_TOO_LARGE;
            return 0;

        } else if (rc != NGX_OK) {
            ngx_str_set(&ctx->error, "down");
            ctx->cache_status = XNAP_CACHE_BYPASS;
            if (ctx->async) {
                /* shed the notify — every conn is full, down, or over
                   its send-queue high-water; count it for status */
                (void) ngx_http_xngin_stat_inc(&g->stats->shed);
                ctx->step++;   /* async can't block — move on */
                continue;
            }
            if (ngx_http_xngin_step_fail(lcf, ctx) == XNAP_FAIL_OPEN) {
                ctx->step++;   /* step can't block — move on */
                continue;
            }
            ctx->state = XNAP_ST_DONE;
            ctx->status = NGX_HTTP_SERVICE_UNAVAILABLE;
            /* returned through the phase handler, not terminal */
            ngx_http_xngin_own_answer_strip(r, ctx, ctx->status);
            return 0;
        }

        if (!ctx->async) {
            /*
             * The step timer bounds the verdict wait, not the upload
             * (client_body_timeout does): it never retries while the
             * body still streams to the agent (before its LAST).  A
             * stream lost then flags stream_failed and body_post
             * resolves the request by the fail policy — the body can't
             * be replayed on a fresh conn.
             * block_reading, not test_reading: test_reading 499s a
             * half-closed client even under ignore_client_abort (a FIN
             * can't be told from a close), while a truly dead client
             * still aborts at upstream init's broken-connection check.
             */
            ngx_add_timer(ctx->timer,
                          ngx_http_xngin_step_timeout(lcf, ctx));
            r->read_event_handler = ngx_http_block_reading;
            return 1;
        }

        /* async step: fire-and-forget, keep walking.  The stream stays
           on ctx until its verdict (logged only) or the step timeout
           frees the slot; a later dispatch dels it first */
        ngx_http_xngin_async_arm(r, ctx,
                                 ngx_http_xngin_step_timeout(lcf, ctx));
        ctx->step++;
    }

    ctx->state = XNAP_ST_DONE;
    ctx->status = NGX_DECLINED;
    return 0;
}


static void
ngx_http_xngin_launch(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ctx->dispatched = 1;

    if (!ngx_http_xngin_advance(r, ctx, lcf) && ctx->counted) {
        /* resolved inline — release the suspend ref */
        r->main->count--;
        ctx->counted = 0;
    }
}


static void
ngx_http_xngin_body_post(ngx_http_request_t *r)
{
    ngx_http_xngin_ctx_t     *ctx;
    ngx_http_xngin_loc_conf_t *lcf;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    /*
     * Only the ctx that started the read is resolved by its end.  nginx
     * may go on reading after an error it raised from the body (the 413
     * of one that grew past a limit) took the request to an error_page
     * target.  r->ctx is the target's then, or one the header filter
     * made there: that request is past the phases or waits for its own
     * verdict, and no step of it counts on this call (the handler sets
     * body_read before it launches a chain that reads no body)
     */
    if (ctx == NULL || !ctx->body_reader || ctx->early_close) {
        return;
    }

    ctx->body_reader = 0;
    ctx->body_read = 1;
    ctx->body_stream = 0;
    ctx->body_track = 0;
    lcf = ngx_http_get_module_loc_conf(r, ngx_http_xngin_module);

    if (!ctx->committed) {
        /* a deny page that completed while the upload was in flight
           kept the seal until now, so no error nginx raised from the
           read could hop to an error_page meanwhile */
        ngx_http_xngin_req_unseal(r, ctx);
    }

    if (ctx->req_body_set && ctx->state == XNAP_ST_DONE
        && ngx_http_xngin_req_body_put(r, ctx) != NGX_OK
        && ctx->status == NGX_DECLINED)
    {
        /* early verdict replaced the body while the upload was in
           flight; safe to swap rb->bufs now that the read is done.  A
           streamed replacement that cannot be put in place voided the
           original: the fail-close 503 instead of the original body */
        ctx->status = NGX_HTTP_SERVICE_UNAVAILABLE;
        ctx->cache_status = XNAP_CACHE_BYPASS;
        /* the module's own answer, as resume marks one: never offered
           to xngin_response, and finalized by terminal (which voids
           the original body) */
        ctx->own_resp = 1;
        ctx->terminal = 1;
    }

    if (!ctx->dispatched) {
        ngx_http_xngin_launch(r, ctx, lcf);

    } else if (ctx->stream_failed) {
        /* the stream died mid-upload: apply the fail policy now that
           the request body has been fully consumed */
        ctx->state = XNAP_ST_DONE;
        ctx->status = (ctx->async
                       || ngx_http_xngin_fail_policy(ctx, "down")
                          == XNAP_FAIL_OPEN)
                      ? NGX_DECLINED : NGX_HTTP_SERVICE_UNAVAILABLE;
        ngx_str_set(&ctx->error, "down");
        ctx->cache_status = XNAP_CACHE_BYPASS;

        /* the policy decides alone: a pass must not keep a terminal
           answer marked, or terminal would finalize NGX_DECLINED */
        ctx->own_resp = (ctx->status != NGX_DECLINED);
        ctx->terminal = ctx->own_resp;
    }

    /*
     * The read completed: a blocking step still waiting on the agent
     * takes its suspend ref + verdict timer now (deferred from advance
     * while body_stream was set, so an nginx-raised read failure closes
     * the request cleanly instead of leaking it).  Covers both the
     * event-driven path and an inline read that completed inside the
     * phase handler.
     */
    if (ctx->dispatched && !ctx->async && ctx->state == XNAP_ST_SENT) {
        /* block_reading, not test_reading — same reasoning as in
           advance: the wait must not 499 a half-closed client that
           upstream (ignore_client_abort) would keep serving */
        r->read_event_handler = ngx_http_block_reading;
        if (!ctx->counted) {
            r->main->count++;
            ctx->counted = 1;
        }
        if (!ctx->timer->timer_set) {
            ngx_add_timer(ctx->timer,
                          ngx_http_xngin_step_timeout(lcf, ctx));
        }
    }

    if (ctx->in_handler) {
        /* invoked inline inside the phase handler; the handler picks up
           ctx state and returns the right code — no re-entrant run_phases */
        return;
    }

    /* invoked from the body-read event: drive resumption where needed —
       posted so downstream phases can post subrequests (auth_request)
       back through the request conn handler */
    if (ctx->async || ctx->state == XNAP_ST_DONE) {
        ngx_http_xngin_post_phases(r);
        return;
    }
}


/* ---------- resume ---------- */

/* emit the module's own answer and finalize the request directly —
   bypasses the access checker (satisfy any softening) and the
   precontent phase (try_files/named fallbacks, mirror) that a stored
   status returned through run_phases would leak the denied request to */
static ngx_int_t
ngx_http_xngin_terminal(ngx_http_request_t *r, ngx_http_xngin_ctx_t *ctx)
{
    ngx_int_t  rc;

    if (ctx->deny_body.len || ctx->deny_page) {
        /* a page of the module's own, sent like a content handler's:
           the body the client still owes is discarded first, or the
           next keep-alive request desynchronizes.  It is never invited
           (no 100 Continue), and a body nginx can't parse (invalid
           chunked) gets the discard's 400 instead of the page */
        r->expect_tested = 1;
        rc = ngx_http_discard_request_body(r);

        if (rc != NGX_OK) {
            ngx_http_xngin_own_answer_strip(r, ctx, rc);
            ngx_http_finalize_request(r, rc);
            return NGX_DONE;
        }

        ngx_http_xngin_res_body_drop(r, ctx);
        rc = ngx_http_xngin_deny_content(r);

    } else {
        /* a bare status is finalized as a stock deny is: the special
           response handler discards the body after any error_page hop
           (no 100 Continue, keepalive off when it can't be parsed, the
           status kept), and a terminate-bound status (444, 408, 499)
           closes without reading it */
        rc = ctx->status;

        if (rc == NGX_DECLINED) {
            /* a bug: a pass marked terminal answers nothing and runs
               the phases into this handler again, recursing until the
               stack overflows */
            ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                          "xngin: terminal answer without a status");
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ngx_http_xngin_own_answer_strip(r, ctx, rc);
    }

    ngx_http_finalize_request(r, rc);
    return NGX_DONE;
}


/* the HTTP/2 connection a request's stream runs on, or NULL.  Taken
   before a finalize from a foreign event, for ngx_http_xngin_h2_flush
   after it */
ngx_connection_t *
ngx_http_xngin_h2_conn(ngx_http_request_t *r)
{
#if (NGX_HTTP_V2)
    if (r->stream) {
        return r->stream->connection->connection;
    }
#endif

    return NULL;
}


/* a stream finalized from a foreign event (verdict, timer, agent conn)
   only queues its RST_STREAM: ngx_http_v2_close_stream leaves the
   output queue to the connection's next event while other streams are
   open, so a reset waited for a sibling stream's answer.  Stock nginx
   closes such streams inside the connection's own handlers, which send
   the queue on their way out.  Post the connection's write event to do
   the same; with nothing queued it only runs the idle check a close
   would run anyway.  An event already posted moves to the tail: it
   must run after the events posted before this call (a subrequest's
   parent, which ends the stream when it runs) */
void
ngx_http_xngin_h2_flush(ngx_connection_t *hc)
{
    if (hc == NULL || hc->destroyed || hc->fd == (ngx_socket_t) -1) {
        return;
    }

    if (hc->write->posted) {
        ngx_delete_posted_event(hc->write);
    }

    ngx_post_event(hc->write, &ngx_posted_events);
}


/* has the client already gone?  Mirrors the detection in
   ngx_http_test_reading without installing a handler — a parked
   request resolved by a foreign event (agent conn fail, timeout)
   for a dead client should log 499, not the fail/deny status */
static ngx_int_t
ngx_http_xngin_client_gone(ngx_http_request_t *r)
{
    ngx_connection_t  *c = r->connection;
    ngx_event_t       *rev = c->read;
    char               buf[1];
    ssize_t            n;

#if (XNGIN_QUIC)
    /* h3: rev->eof means that the request was read to its end, not that
       the client left.  A client that gives a request up resets its
       side of the stream (rev->error) or, when that has ended already,
       only asks to stop ours (STOP_SENDING: nginx resets it,
       c->write->error); a closed connection sets both */
    if (c->quic) {
        return c->error || rev->error || c->write->error;
    }
#endif

    if (c->error || rev->eof || rev->error) {
        return 1;
    }

    /* multiplexed: MSG_PEEK on the shared conn could consume a sibling
       stream's bytes — only the conn-level checks above apply */
#if (NGX_HTTP_V2)
    if (r->stream) {
        return 0;
    }
#endif

#if (NGX_HAVE_KQUEUE)
    if ((ngx_event_flags & NGX_USE_KQUEUE_EVENT) && rev->pending_eof) {
        return 1;
    }
#endif

#if (NGX_HAVE_EPOLLRDHUP)
    if ((ngx_event_flags & NGX_USE_EPOLL_EVENT) && ngx_use_epoll_rdhup
        && rev->pending_eof)
    {
        return 1;
    }
#endif

    n = recv(c->fd, buf, 1, MSG_PEEK);
    if (n == 0) {
        return 1;
    }
    if (n < 0 && ngx_socket_errno != NGX_EAGAIN) {
        return 1;
    }

    return 0;
}


void
ngx_http_xngin_resume(ngx_http_request_t *r, ngx_int_t status)
{
    ngx_http_xngin_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);
    if (ctx == NULL || ctx->state == XNAP_ST_ABORTED) {
        /* ABORTED: request teardown is in progress — never resume it
           (a fail_streams re-entry from ctx_abort's own ABORT send) */
        return;
    }

    ngx_http_xngin_unpark(ctx);

    /* the verdict wait is resolved — drop a still-armed timer before
       it can fire a stale timeout into a resumed request */
    if (ctx->timer && ctx->timer->timer_set) {
        ngx_del_timer(ctx->timer);
    }

    ctx->status = status;
    ctx->state = XNAP_ST_DONE;

    /* the module is answering the request itself — the response it
       generates must not be offered to xngin_response inspection, and
       the answer must not re-enter the phase machine */
    if (status != NGX_DECLINED && status != NGX_DONE) {
        ctx->own_resp = 1;
        ctx->terminal = 1;
    }

    if (ctx->counted) {
        r->main->count--;
        ctx->counted = 0;
    }

    if (!ctx->body_read) {
        if (!ctx->early_close) {
            /* early verdict while the upload is still streaming: stash
               the outcome; ngx_http_xngin_body_post resumes when the
               body read completes.  A terminal one is decided: the
               rest of the upload is drained, no longer streamed or
               counted against xngin_body_max, or a chunked one growing
               past it would turn the answer into a 413 */
            if (ctx->terminal) {
                ctx->body_stream = 0;
                ctx->body_track = 0;
            }
            return;
        }

        /*
         * xngin_upload_drain off: answer immediately and let the
         * connection close.  Stop BODY streaming, disarm the pending
         * body read (its count ref was already released in the
         * handler's first run), and force the same outcome finalize
         * derives for an in-flight unbuffered read: keepalive off +
         * lingering close → the response goes out, then the conn dies.
         */
        ctx->body_stream = 0;
        ctx->body_track = 0;
        r->read_event_handler = ngx_http_test_reading;
        r->keepalive = 0;
        r->lingering_close = 1;
    }

    if (ctx->terminal) {
        if (ngx_http_xngin_client_gone(r)) {
            /* fail/deny resolved from a foreign event for a client
               that already left: emitting a 503 is wasted work and
               mislabels the log — record the close as 499 instead */
            ngx_connection_t *c = r->connection;
            ngx_connection_t *hc = ngx_http_xngin_h2_conn(r);

            /* finalize only posts terminate_handler (the request has a
               write handler); from this foreign event nothing else runs
               posted requests — without this the request, its log line
               and the client fd stay until the next client event */
            ngx_http_finalize_request(r, NGX_HTTP_CLIENT_CLOSED_REQUEST);
            ngx_http_run_posted_requests(c);
            ngx_http_xngin_h2_flush(hc);
            return;
        }

        if (r != r->main) {
            ngx_connection_t *c = r->connection;
            ngx_connection_t *hc = ngx_http_xngin_h2_conn(r);
            ngx_uint_t        background = r->background;

            /* the subrequest finalize only posts the parent into
               posted_requests — from this foreign event nothing else
               drives ngx_http_run_posted_requests, so the parent (and
               the whole SSI page) would stall until client timeout.
               terminal frees r — the captured conn carries the post.
               A terminate-bound status ends the main request when that
               event runs: the h2 flush, posted after it, sends the
               reset.
               A background subrequest (mirror) finalizes through
               ngx_http_finalize_connection: holding the last ref of a
               finished main request it closes the conn, and a post
               would run on the freed conn.  It posts no parent; run
               what it queued (a terminate) as stock nginx does after
               a foreign event (ngx_http_upstream_handler):
               ngx_http_run_posted_requests stops on c->destroyed */
            (void) ngx_http_xngin_terminal(r, ctx);

            if (background) {
                ngx_http_run_posted_requests(c);

            } else {
                ngx_post_event(c->write, &ngx_posted_events);
            }

            ngx_http_xngin_h2_flush(hc);
            return;
        }

        {
            ngx_connection_t *c = r->connection;
            ngx_connection_t *hc = ngx_http_xngin_h2_conn(r);

            /* a terminate-bound finalize (408/444/499, NGX_ERROR from
               the deny page write) only posts terminate_handler, as
               above.  Resume always runs from a foreign event (verdict,
               timer, agent conn), never inside this request's own
               handler: an inline outcome returns through the phase
               handler instead */
            (void) ngx_http_xngin_terminal(r, ctx);
            ngx_http_run_posted_requests(c);
            ngx_http_xngin_h2_flush(hc);
        }
        return;
    }

    /*
     * The verdict wait installed test_reading; restore the stock
     * "headers done" handler before re-entering phases — upstream init
     * under proxy_ignore_client_abort or *_store leaves whatever handler
     * it finds, and test_reading would 499 (terminate_request, UAF) a
     * proxying request whose client went away.
     */
    r->read_event_handler = ngx_http_block_reading;

    /*
     * Resume runs from foreign events (agent conn read/write, timers,
     * conn close): post the resumption instead of running phases here.
     * The posted write event re-enters through ngx_http_request_handler,
     * which also runs posted requests — a synchronous run_phases from a
     * foreign event left auth_request/mirror subrequests parked forever.
     */
    ngx_http_xngin_post_phases(r);
}


/* re-enter the phases from the request's posted write event */
static void
ngx_http_xngin_post_phases(ngx_http_request_t *r)
{
    r->write_event_handler = ngx_http_core_run_phases;

    if (r != r->main && r->connection->data != r) {
        /* a suspended subrequest that is not c->data (one postponed
           behind another) has no conn event of its own: park it on the
           main request's posted_requests so the write event's
           ngx_http_run_posted_requests picks it up — posting the conn
           event alone leaves it parked forever.  The active one (an
           auth_request, a first SSI include) is run by the write event
           itself: posting it too runs it again after it finished, and
           nginx before 1.31.3 and freenginx 1.30 leave a finished
           subrequest's run_phases handler in place, so a file it served
           is sent twice */
#if (XNGIN_POST_REQUEST_DUPS)
        r->write_event_handler = ngx_http_xngin_run_phases_once;
#endif
        (void) ngx_http_post_request(r, NULL);
    }

    ngx_post_event(r->connection->write, &ngx_posted_events);
}


#if (XNGIN_POST_REQUEST_DUPS)

/*
 * Here ngx_http_post_request() queues a request that is already queued
 * once more (nginx 1.31.3+ and Angie skip it).  The postpone filter
 * that makes the subrequest active before its posted run queues it
 * again, and nginx 1.30 and freenginx 1.30 then serve it twice.  The
 * first run drops the entries still queued for it: it stands for them,
 * as the one entry nginx 1.31.3+ keeps does.
 */
static void
ngx_http_xngin_run_phases_once(ngx_http_request_t *r)
{
    ngx_http_posted_request_t  **p;

    r->write_event_handler = ngx_http_core_run_phases;

    p = &r->main->posted_requests;

    while (*p) {
        if ((*p)->request == r) {
            *p = (*p)->next;

        } else {
            p = &(*p)->next;
        }
    }

    ngx_http_core_run_phases(r);
}

#endif

static ngx_http_xngin_ctx_t *
ngx_http_xngin_get_ctx(ngx_http_request_t *r, ngx_http_variable_value_t *v)
{
    ngx_http_xngin_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (ctx == NULL) {
        v->not_found = 1;
        return NULL;
    }

    return ctx;
}


static ngx_int_t
ngx_http_xngin_var_action(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    if (ctx == NULL || ctx->action.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }
    v->data = ctx->action.data;
    v->len = ctx->action.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_score(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    u_char *p;

    if (ctx == NULL || ctx->tap_only) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_INT64_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%L", ctx->score) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_reason(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    if (ctx == NULL || ctx->reason.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }
    v->data = ctx->reason.data;
    v->len = ctx->reason.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


/* $xngin_error after an internal redirect (error_page, try_files): the
   hop zeroes r->ctx.  Without an error of the current location's own,
   the newest earlier ctx of this request (not a subrequest's) with one
   gives the request's error.  Only this variable reads the earlier
   ctxs: everything else goes on the current ctx alone */
static ngx_str_t *
ngx_http_xngin_redirected_error(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *cur)
{
    ngx_pool_cleanup_t   *cln;
    ngx_http_xngin_ctx_t *c;

    if (!r->internal) {
        return NULL;
    }

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler != ngx_http_xngin_ctx_mark) {
            continue;
        }
        c = cln->data;
        if (c != cur && c->r == r && c->error.len) {
            return &c->error;
        }
    }

    return NULL;
}


static ngx_int_t
ngx_http_xngin_var_error(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx;
    ngx_str_t            *err;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);

    if (ctx && ctx->error.len) {
        err = &ctx->error;
    } else {
        err = ngx_http_xngin_redirected_error(r, ctx);
    }

    if (err == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }
    v->data = err->data;
    v->len = err->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_rtt(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    u_char *p;

    if (ctx == NULL || ctx->sent_at == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_INT64_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%L", ctx->agent_rtt) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_us(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    int64_t             *field;
    u_char              *p;

    if (ctx == NULL || !ctx->dispatched) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_INT64_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    field = (int64_t *) ((u_char *) ctx + data);

    v->len = ngx_sprintf(p, "%L", *field) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


/* the word for a tap's outcome; NULL without one: the response was not
   tapped, there was no memory for the tap, or its response's header did
   not go out (yet) */
static ngx_str_t *
ngx_http_xngin_tap_name(ngx_uint_t outcome)
{
    static ngx_str_t  names[] = {
        ngx_null_string,                /* NGX_HTTP_XNGIN_TAP_NONE */
        ngx_string("dropped"),
        ngx_string("sent"),
        ngx_string("aborted"),
        ngx_string("done"),             /* + NGX_HTTP_XNGIN_TRUNC_* */
        ngx_string("trunc_cap"),
        ngx_string("trunc_file"),
        ngx_string("trunc_queue"),
        ngx_string("trunc_timeout")
    };

    if (outcome == NGX_HTTP_XNGIN_TAP_NONE
        || outcome >= sizeof(names) / sizeof(names[0]))
    {
        return NULL;
    }

    return &names[outcome];
}


/* the response taps' outcomes so far (ngx_http_xngin_tap_e): one word
   where the location the response was tapped in has one async group,
   else `group:outcome, ...` with each group whose line took the response;
   not found without a tap.  Read from the ctx of the request it is
   evaluated on: taps run on the main request only, so a subrequest (or a
   request whose ctx an internal redirect cleared) has none */
static ngx_int_t
ngx_http_xngin_var_tap(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t      *ctx = ngx_http_xngin_get_ctx(r, v);
    size_t                     len;
    u_char                    *p;
    ngx_str_t                 *s;
    ngx_uint_t                 i;
    ngx_http_xngin_tap_out_t  *out;

    if (ctx == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (!ctx->tap_named) {
        s = ngx_http_xngin_tap_name(ctx->tap_first.outcome);

        if (s == NULL) {
            v->not_found = 1;
            return NGX_OK;
        }

        v->data = s->data;
        v->len = s->len;

    } else {
        len = 0;

        for (i = 0; i <= ctx->tap_more_n; i++) {
            out = i ? &ctx->tap_more[i - 1] : &ctx->tap_first;
            s = ngx_http_xngin_tap_name(out->outcome);

            if (s != NULL) {
                len += out->line->group->name.len + sizeof(":") - 1
                       + s->len + sizeof(", ") - 1;
            }
        }

        if (len == 0) {
            v->not_found = 1;
            return NGX_OK;
        }

        p = ngx_pnalloc(r->pool, len);
        if (p == NULL) {
            return NGX_ERROR;
        }

        v->data = p;

        for (i = 0; i <= ctx->tap_more_n; i++) {
            out = i ? &ctx->tap_more[i - 1] : &ctx->tap_first;
            s = ngx_http_xngin_tap_name(out->outcome);

            if (s != NULL) {
                p = ngx_cpymem(p, out->line->group->name.data,
                               out->line->group->name.len);
                *p++ = ':';
                p = ngx_cpymem(p, s->data, s->len);
                *p++ = ',';
                *p++ = ' ';
            }
        }

        /* the last one has no separator after it */
        v->len = p - v->data - (sizeof(", ") - 1);
    }

    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


/* $xngin_response_media_type: the media type of the response's
   Content-Type, lowercase.  It is the response as it is now: not found
   before there is one, and not cached, or a rewrite rule that reads it
   would pin that */
static ngx_int_t
ngx_http_xngin_var_res_media_type(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    size_t     i;
    ngx_str_t  mt;

    if (r->headers_out.content_type.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    ngx_http_xngin_media_type(&r->headers_out.content_type, &mt);

    for (i = 0; i < mt.len; i++) {
        if (mt.data[i] != ngx_tolower(mt.data[i])) {
            break;
        }
    }

    if (i < mt.len) {
        /* the header's own bytes go to the client as they are */
        v->data = ngx_pnalloc(r->pool, mt.len);
        if (v->data == NULL) {
            return NGX_ERROR;
        }

        ngx_strlow(v->data, mt.data, mt.len);

    } else {
        v->data = mt.data;
    }

    v->len = mt.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_cache(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    static const char *names[] = {
        "disabled", "miss", "hit", "bypass"
    };
    ngx_str_t s;

    if (ctx == NULL || ctx->tap_only) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (ctx->cache_status > XNAP_CACHE_BYPASS) {
        v->not_found = 1;
        return NGX_OK;
    }

    s.data = (u_char *) names[ctx->cache_status];
    s.len = ngx_strlen(names[ctx->cache_status]);

    v->data = s.data;
    v->len = s.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_ja4(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_hello_t *hello;

    hello = ngx_http_xngin_tls_hello(r->connection);
    if (hello != NULL && hello->tlsfp) {
        ngx_http_xngin_ja4_ensure(r->connection, hello, XNAP_JA4_JA4);
    }
    if (hello == NULL || !hello->tlsfp || hello->ja4.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = hello->ja4.data;
    v->len = hello->ja4.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_ja4one(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_hello_t *hello;

    hello = ngx_http_xngin_tls_hello(r->connection);
    if (hello != NULL && hello->tlsfp) {
        ngx_http_xngin_ja4_ensure(r->connection, hello, XNAP_JA4_JA4ONE);
    }
    if (hello == NULL || !hello->tlsfp || hello->ja4one.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = hello->ja4one.data;
    v->len = hello->ja4one.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_ja4l(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_hello_t *hello;

    hello = ngx_http_xngin_tls_hello(r->connection);
    if (hello == NULL || !hello->tlsfp || hello->ja4l.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = hello->ja4l.data;
    v->len = hello->ja4l.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_h2fp(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t *fp;

    fp = ngx_http_xngin_h2fp_get(r->connection);
    if (fp == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = fp->data;
    v->len = fp->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_h3fp(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t *fp;

    fp = ngx_http_xngin_h3fp_get(r->connection);
    if (fp == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = fp->data;
    v->len = fp->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


/* var eval without an xngin ctx still gets a per-request cache slot —
   a JA4H costs three SHA-256 digests and log_format can read the var
   several times per request.  Stashed as a marked pool-cleanup node,
   keyed by pool, unlike persist_save's per-request nodes: a
   subrequest shares the pool and reads the fingerprint cached there. */
typedef struct {
    ngx_str_t  fp;
    unsigned   done:1;
} ngx_http_xngin_ja4h_cache_t;

static void
ngx_http_xngin_ja4h_cache_noop(void *data)
{
}

static ngx_http_xngin_ja4h_cache_t *
ngx_http_xngin_ja4h_cache(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t            *cln;
    ngx_http_xngin_ja4h_cache_t   *jc;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_xngin_ja4h_cache_noop) {
            return cln->data;
        }
    }

    jc = ngx_pcalloc(r->pool, sizeof(ngx_http_xngin_ja4h_cache_t));
    if (jc == NULL) {
        return NULL;
    }
    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NULL;
    }
    cln->handler = ngx_http_xngin_ja4h_cache_noop;
    cln->data = jc;
    return jc;
}


static ngx_int_t
ngx_http_xngin_var_ja4h(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t                    fp;
    ngx_http_request_t          *mr;
    ngx_http_xngin_ctx_t        *ctx;
    ngx_http_xngin_ja4h_cache_t *jc;

    mr = r->main;
    ctx = ngx_http_get_module_ctx(mr, ngx_http_xngin_module);

    if (ctx != NULL) {
        ngx_http_xngin_req_ja4h(mr, ctx);
        fp = ctx->ja4h;
    } else {
        jc = ngx_http_xngin_ja4h_cache(mr);
        if (jc == NULL) {
            v->not_found = 1;
            return NGX_OK;
        }
        if (!jc->done) {
            jc->done = 1;
            (void) ngx_http_xngin_ja4h(mr, &jc->fp, NULL);
        }
        fp = jc->fp;
    }

    if (fp.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = fp.data;
    v->len = fp.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_ja4t(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t *fp = ngx_http_xngin_ja4t_get(r->connection);

    if (fp == NULL || fp->len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = fp->data;
    v->len = fp->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_agent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_xngin_ctx_t *ctx = ngx_http_xngin_get_ctx(r, v);
    if (ctx == NULL || ctx->agent_name.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }
    v->data = ctx->agent_name.data;
    v->len = ctx->agent_name.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
ngx_http_xngin_var_prefix(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t              *name = (ngx_str_t *) data;
    ngx_str_t               key;
    ngx_http_xngin_ctx_t   *ctx;
    ngx_http_xngin_var_t   *var;
    ngx_uint_t              i;

    ctx = ngx_http_get_module_ctx(r, ngx_http_xngin_module);
    if (ctx == NULL || ctx->vars == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    key.data = name->data + sizeof("xngin_") - 1;
    key.len = name->len - (sizeof("xngin_") - 1);

    var = ctx->vars->elts;
    for (i = 0; i < ctx->vars->nelts; i++) {
        if (var[i].name.len == key.len
            && ngx_memcmp(var[i].name.data, key.data, key.len) == 0)
        {
            v->data = var[i].value.data;
            v->len = var[i].value.len;
            v->valid = 1;
            v->no_cacheable = 0;
            v->not_found = 0;
            return NGX_OK;
        }
    }

    v->not_found = 1;
    return NGX_OK;
}
