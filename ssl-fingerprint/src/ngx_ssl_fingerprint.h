/*
 * Shared state/helpers for the standalone SSL fingerprint modules:
 * raw ClientHello capture (SSL msg callback), lazy JA4 compute, and
 * the HTTP/2 recv-tee fingerprint.  Patch-free: nothing here needs
 * an nginx or OpenSSL source patch, so it works with any TLS library
 * that provides SSL_CTX_set_msg_callback (OpenSSL 1.x/3.x, LibreSSL,
 * BoringSSL, AWS-LC).
 *
 * Two modules consume this file:
 *   ngx_http_ssl_fingerprint_module          — $http_ssl_greased,
 *                                              $http_ssl_ja4,
 *                                              $http2_fingerprint
 *   ngx_stream_ssl_fingerprint_preread_module — $stream_ssl_greased,
 *                                              $stream_ssl_ja4
 * Each compiles its own copy into its own .so.
 */

#ifndef NGX_SSL_FINGERPRINT_H_
#define NGX_SSL_FINGERPRINT_H_ 1

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#if (NGX_SSL)
#include <ngx_event_openssl.h>


static ngx_inline ngx_int_t
ngx_ssl_fp_is_grease(uint16_t v)
{
    return ((v & 0x0f0f) == 0x0a0a) && ((v >> 8) == (v & 0xff));
}


/* per-connection hello storage — hung on SSL_set_app_data (slot 0,
   never handed out dynamically, so it cannot collide with ex_data
   indices allocated by either copy of the TLS library) */
typedef struct {
    ngx_str_t    ch_raw;      /* raw ClientHello incl. 4-byte hs header */
    ngx_str_t    ja4;         /* computed JA4 string */
    void        *parse;       /* ngx_ssl_fp_parse_t, parse-once state */
    uint16_t     greased;     /* first GREASE cipher offered, 0 = none */
    unsigned     fp_skip:1;   /* CH over capture cap — no fingerprint */
    unsigned     h2fp:1;      /* this ctx also wants the h2 recv tee */
    unsigned     h2fp_defer:1;/* first-handshake read deferral is armed */
} ngx_ssl_fp_hello_t;


ngx_ssl_fp_hello_t *ngx_ssl_fp_hello(ngx_connection_t *c);

/* install the msg callback on a server SSL_CTX (postconfiguration) */
void              ngx_ssl_fp_msg_cb_set(SSL_CTX *ctx);
void              ngx_ssl_fp_msg_cb_set_h2(SSL_CTX *ctx);

/* lazy compute: NGX_OK and *out set, NGX_DECLINED when unavailable */
ngx_int_t         ngx_ssl_fp_ja4(ngx_connection_t *c, ngx_str_t *out);
ngx_int_t         ngx_ssl_fp_greased(ngx_connection_t *c, ngx_flag_t *out);

/* called from the client-Finished msg_cb: swaps c->ssl->handler so the
   h2 recv tee installs right after nginx assigns c->recv = ngx_ssl_recv */
void              ngx_ssl_fp_h2_hook(ngx_connection_t *c);

/* NGX_OK and *out set once the fingerprint completed, else DECLINED */
ngx_int_t         ngx_ssl_fp_h2fp(ngx_connection_t *c, ngx_str_t *out);


#endif /* NGX_SSL */

#endif /* NGX_SSL_FINGERPRINT_H_ */
