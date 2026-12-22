/*
 * Shared state/helpers for the standalone SSL fingerprint modules:
 * raw ClientHello capture (SSL msg callback), lazy JA4/JA4one compute,
 * JA4L/QUIC transport-parameter extraction, and declarations for the
 * h2/h3 recv-tee fingerprinting in ngx_ssl_fp_h2.c.  Patch-free:
 * nothing here needs an nginx or OpenSSL source patch; TLS capture
 * needs the TLS library's msg-callback API (OpenSSL >= 1.1.1 is the
 * supported floor).
 *
 * Two modules consume this file:
 *   ngx_http_ssl_fingerprint_module          — xngin-format TLS/TCP/
 *                                              h2/h3/HTTP variables
 *                                              plus legacy aliases
 *   ngx_stream_ssl_fingerprint_preread_module — $stream_ssl_greased,
 *                                              $stream_ssl_ja4
 * Each dynamic module compiles its own copy into its own .so.
 */

#ifndef NGX_SSL_FINGERPRINT_H_
#define NGX_SSL_FINGERPRINT_H_ 1

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

/* the nginx API level the code targets: freenginx keeps its own
   version numbers and stays at the nginx API it forked from (1.25.x) */
#if (defined freenginx)
#define NGX_SSL_FP_NGX_API  1025005
#else
#define NGX_SSL_FP_NGX_API  nginx_version
#endif

/* c->quic and ls->quic exist in every --with-compat build of nginx 1.25+,
   and the module signature does not tell a build with HTTP/3 from one
   without: a module built without it can be loaded by an nginx that has
   it.  Code that reads these fields goes under NGX_SSL_FP_QUIC, never
   under NGX_QUIC or NGX_HTTP_V3, and must not call ngx_quic_*() or
   ngx_http_v3_*(): an nginx without HTTP/3 does not have them */
#if (NGX_QUIC || (NGX_COMPAT && NGX_SSL_FP_NGX_API >= 1025000))
#include <ngx_event_quic.h>
#define NGX_SSL_FP_QUIC  1
#endif

#define NGX_SSL_FP_ORD_CAP       128   /* h2/h3 "m,a,s,p" text */
#define NGX_SSL_FP_JA4T_MAX_KINDS 40   /* TCP options listed */
#define NGX_SSL_FP_JA4T_CAP        (32 + NGX_SSL_FP_JA4T_MAX_KINDS * 4)


typedef struct {
    ngx_flag_t  tls_inspect;
    ngx_flag_t  h2_inspect;
    ngx_flag_t  tcp_inspect;
} ngx_ssl_fp_srv_conf_t;


#if (NGX_SSL)
#include <ngx_event_openssl.h>


static ngx_inline ngx_int_t
ngx_ssl_fp_is_grease(uint16_t v)
{
    return ((v & 0x0f0f) == 0x0a0a) && ((v >> 8) == (v & 0xff));
}


/* fingerprints whose capture was requested but failed */
#define NGX_SSL_FP_SKIP_CH       0x01
#define NGX_SSL_FP_SKIP_JA4      0x02
#define NGX_SSL_FP_SKIP_JA4L     0x04
#define NGX_SSL_FP_SKIP_QUIC_TP  0x08


/* QUIC varint: 2-bit length prefix; (uint64_t)-1 on truncation */
static ngx_inline uint64_t
ngx_ssl_fp_qvarint(u_char **pp, u_char *end)
{
    uint64_t  v;
    unsigned  n;
    u_char   *p = *pp;

    if (p >= end) {
        return (uint64_t) -1;
    }

    n = 1 << (*p >> 6);
    if ((size_t) (end - p) < n) {
        return (uint64_t) -1;
    }

    v = *p++ & 0x3f;
    while (--n) {
        v = (v << 8) | *p++;
    }

    *pp = p;
    return v;
}


/* per-connection hello storage — hung on SSL_set_app_data (slot 0,
   never handed out dynamically, so it cannot collide with ex_data
   indices allocated by either copy of the TLS library) */
typedef struct {
    ngx_str_t    ch_raw;      /* raw ClientHello incl. 4-byte hs header */
    ngx_str_t    ja4;         /* computed JA4 string */
    ngx_str_t    ja4one;      /* computed JA4one string */
    ngx_str_t    ja4l;        /* computed JA4L string */
    ngx_str_t    quic_tp;     /* raw QUIC transport-parameters ext body */
    ngx_str_t    quic_tps;    /* ordered transport-parameter id list */
    void        *parse;       /* ngx_ssl_fp_parse_t, parse-once state */
    int64_t      ts_ch_us;    /* latest ClientHello timestamp, usec */
    uint16_t     greased;     /* first GREASE cipher offered, 0 = none */
    unsigned     fp_skip;     /* NGX_SSL_FP_SKIP_* bitmask */
    unsigned     tlsfp:1;     /* hello was captured for TLS fps */
    unsigned     h2fp:1;      /* this ctx also wants the h2 recv tee */
    unsigned     h2fp_defer:1;/* first-handshake read deferral is armed */
    unsigned     quic_tp_seen:1;
    unsigned     quic_gir:1;  /* google_initial_rtt param was present */
} ngx_ssl_fp_hello_t;


ngx_ssl_fp_hello_t *ngx_ssl_fp_hello(ngx_connection_t *c);

/* install the msg callback on a server SSL_CTX (postconfiguration) */
void              ngx_ssl_fp_msg_cb_set(SSL_CTX *ctx);
void              ngx_ssl_fp_msg_cb_set_h2(SSL_CTX *ctx);
void              ngx_ssl_fp_msg_cb_set_h2_only(SSL_CTX *ctx);
ngx_int_t         ngx_ssl_fp_quic_ch_hook(SSL_CTX *ctx, ngx_pool_t *pool,
                      ngx_uint_t tls, ngx_uint_t h2);

/* lazy compute: NGX_OK and *out set, NGX_DECLINED when unavailable */
ngx_int_t         ngx_ssl_fp_ja4(ngx_connection_t *c, ngx_str_t *out);
ngx_int_t         ngx_ssl_fp_ja4one(ngx_connection_t *c, ngx_str_t *out);
ngx_int_t         ngx_ssl_fp_ja4l(ngx_connection_t *c, ngx_str_t *out);
ngx_int_t         ngx_ssl_fp_greased(ngx_connection_t *c, ngx_flag_t *out);
ngx_int_t         ngx_ssl_fp_quic_tps(ngx_connection_t *c, ngx_str_t *out);
ngx_int_t         ngx_ssl_fp_quic_gir(ngx_connection_t *c, ngx_flag_t *out);
ngx_uint_t        ngx_ssl_fp_tls_skipped(ngx_connection_t *c);

/* called from the client-Finished msg_cb: swaps c->ssl->handler so the
   h2 recv tee installs right after nginx assigns c->recv = ngx_ssl_recv */
void              ngx_ssl_fp_h2_hook(ngx_connection_t *c);

/* NGX_OK and *out set once the fingerprint completed, else DECLINED */
ngx_int_t         ngx_ssl_fp_h2fp(ngx_connection_t *c, ngx_str_t *out);

/* h2/h3/JA4T connection fingerprinting (also usable on cleartext h2c) */
ngx_int_t         ngx_ssl_fp_h2fp_init(ngx_cycle_t *cycle);
ngx_str_t        *ngx_ssl_fp_h2fp_get(ngx_connection_t *c);
ngx_str_t        *ngx_ssl_fp_h3fp_get(ngx_connection_t *c);
ngx_str_t        *ngx_ssl_fp_ja4t_get(ngx_connection_t *c);
ngx_int_t         ngx_ssl_fp_syn_ttl(ngx_connection_t *c);
ngx_uint_t        ngx_ssl_fp_h2fp_skipped(ngx_connection_t *c);
ngx_uint_t        ngx_ssl_fp_h3fp_skipped(ngx_connection_t *c);
ngx_int_t         ngx_ssl_fp_ja4t_parse(u_char *pkt, size_t len,
                      ngx_pool_t *pool, ngx_str_t *out);

size_t            ngx_ssl_fp_hpack_huffman_encode_len(u_char *src,
                      size_t len);
ngx_int_t         ngx_ssl_fp_hpack_huffman_decode_len(u_char *src,
                      size_t len, size_t *out);


#endif /* NGX_SSL */

#endif /* NGX_SSL_FINGERPRINT_H_ */
