/*
 * JA4 harness: the ClientHello byte walks of ngx_http_xngin_tls.c over
 * a raw ClientHello handshake message (4-byte handshake header + body),
 * what the msg callback captures into hello->ch_raw.
 *
 * ngx_http_xngin_ja4_ensure() runs the lazy path a NOTIFY or a
 * $xngin_ja4* read takes: ja4_parse over ch_raw with no SSL object.
 * With NGX_QUIC the transport-parameter walk (quic_tp) runs over the
 * same bytes.
 *
 * Beyond ASan/UBSan it checks: a fingerprint comes out exactly when
 * ch_raw is a ClientHello of at least 42 bytes; JA4 and JA4one are 36
 * bytes of "<t><ver><d|i><nn><nn><alpn>_<hex12>_<hex12>", share the
 * cipher hash and differ in the head only in the extension count;
 * asking for them one at a time gives the same strings (the parse-once
 * state); quic-tps is a ','-joined list of decimal ids and GREASE.
 * With XNGIN_FUZZ_PRINT=1 each input prints
 * "<hex>\t<ja4> <ja4one> <quic-tps> <gir>" (NONE / - when absent),
 * which ja4_diff.py compares with test/harness/ja4.py and fp_oracle.py.
 */

#include "fz_common.h"
#include "ngx_http_xngin_module.h"


/* module symbols tls.c and h2fp.c reference outside the parsers */

ngx_module_t  ngx_http_xngin_module;


ngx_int_t
ngx_http_xngin_ban_check(ngx_http_xngin_main_conf_t *mmcf, ngx_uint_t kind,
    ngx_str_t *key, ngx_array_t *groups)
{
    return NGX_DECLINED;
}


#if (NGX_HTTP_SSL) && defined(SSL_CLIENT_HELLO_SUCCESS)

static int
fz_hex(u_char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
}


static void
fz_check_ja4(ngx_str_t *s)
{
    size_t   i;
    u_char  *p;

    if (s->len != 36 || s->data == NULL) {
        abort();
    }

    p = s->data;

    if (p[0] != 't' || (p[3] != 'd' && p[3] != 'i')
        || p[10] != '_' || p[23] != '_' || p[36] != '\0')
    {
        abort();
    }

    for (i = 4; i < 8; i++) {
        if (p[i] < '0' || p[i] > '9') {
            abort();
        }
    }

    for (i = 8; i < 10; i++) {
        if (!isalnum(p[i])) {
            abort();
        }
    }

    for (i = 11; i < 36; i++) {
        if (i != 23 && !fz_hex(p[i])) {
            abort();
        }
    }
}


#endif


#if (NGX_QUIC) && defined(SSL_CLIENT_HELLO_SUCCESS)

static void
fz_check_tps(ngx_str_t *s)
{
    size_t  i, tok;

    if (s->len > XNAP_QUIC_TPS_CAP) {
        abort();
    }

    tok = 0;

    for (i = 0; i <= s->len; i++) {
        if (i == s->len || s->data[i] == ',') {
            if (tok == 0) {
                abort();            /* empty token */
            }
            tok = 0;
            continue;
        }

        if ((s->data[i] < '0' || s->data[i] > '9')
            && ngx_strchr("GREAS", s->data[i]) == NULL)
        {
            abort();
        }

        tok++;
    }
}


#endif


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    u_char                   out[96 + XNAP_QUIC_TPS_CAP], *o;
    ngx_uint_t               want;
    ngx_connection_t         c;
    ngx_http_xngin_hello_t   h, h2;

    fz_init();

    ngx_memzero(&c, sizeof(ngx_connection_t));
    c.pool = fz_pool();
    c.log = c.pool->log;

    ngx_memzero(&h, sizeof(ngx_http_xngin_hello_t));
    h.ch_raw.data = fz_copy(data, size);
    h.ch_raw.len = size;

    ngx_http_xngin_ja4_ensure(&c, &h, XNAP_JA4_JA4 | XNAP_JA4_JA4ONE);

#if (NGX_HTTP_SSL) && defined(SSL_CLIENT_HELLO_SUCCESS)

    want = (size >= 42 && data[0] == 1);

    if ((h.ja4.data != NULL) != want || (h.ja4one.data != NULL) != want) {
        abort();
    }

    if (want) {
        fz_check_ja4(&h.ja4);
        fz_check_ja4(&h.ja4one);

        /* same head but for the extension count, same cipher hash */
        if (ngx_memcmp(h.ja4.data, h.ja4one.data, 6) != 0
            || ngx_memcmp(h.ja4.data + 8, h.ja4one.data + 8, 15) != 0
            || ngx_atoi(h.ja4one.data + 6, 2) > ngx_atoi(h.ja4.data + 6, 2))
        {
            abort();
        }

        /* one at a time: the second emit comes from the stashed parse */
        ngx_memzero(&h2, sizeof(ngx_http_xngin_hello_t));
        h2.ch_raw = h.ch_raw;

        ngx_http_xngin_ja4_ensure(&c, &h2, XNAP_JA4_JA4ONE);
        if (h2.ja4.data != NULL || h2.ja4_parse == NULL) {
            abort();
        }

        ngx_http_xngin_ja4_ensure(&c, &h2, XNAP_JA4_JA4);
        if (h2.ja4.len != h.ja4.len || h2.ja4one.len != h.ja4one.len
            || ngx_memcmp(h2.ja4.data, h.ja4.data, h.ja4.len) != 0
            || ngx_memcmp(h2.ja4one.data, h.ja4one.data, h.ja4one.len) != 0)
        {
            abort();
        }
    }

#endif

#if (NGX_QUIC) && defined(SSL_CLIENT_HELLO_SUCCESS)

    h.tlsfp = 1;
    ngx_http_xngin_fuzz_quic_tp(&c, &h);

    if (h.quic_tps.len) {
        fz_check_tps(&h.quic_tps);
    }

    /* quic_tp aliases ch_raw on this path */
    if (h.quic_tp.len
        && (h.quic_tp.data < h.ch_raw.data
            || h.quic_tp.data + h.quic_tp.len > h.ch_raw.data + size))
    {
        abort();
    }

#endif

    if (fz_print) {
        o = out;

        if (h.ja4.data) {
            o = ngx_slprintf(o, out + sizeof(out), "%V %V", &h.ja4,
                             &h.ja4one);
        } else {
            o = ngx_slprintf(o, out + sizeof(out), "NONE NONE");
        }

#if (NGX_QUIC) && defined(SSL_CLIENT_HELLO_SUCCESS)
        if (h.quic_tps.len) {
            o = ngx_slprintf(o, out + sizeof(out), " %V %ui", &h.quic_tps,
                             (ngx_uint_t) h.quic_gir);
        } else {
            o = ngx_slprintf(o, out + sizeof(out), " NONE %ui",
                             (ngx_uint_t) h.quic_gir);
        }
#else
        o = ngx_slprintf(o, out + sizeof(out), " - -");
#endif

        fz_print_result(data, size, (char *) out, o - out);
    }

    ngx_destroy_pool(c.pool);
    free(h.ch_raw.data);

    return 0;
}
