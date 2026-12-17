/*
 * ClientHello capture + lazy JA4, without touching nginx or OpenSSL
 * internals:
 *
 *   - SSL_CTX_set_msg_callback() sees full inbound handshake messages
 *     (4-byte header included) before the state machine consumes them;
 *     the first ClientHello is memcpy'd into the connection pool.
 *   - The client's Finished is the earliest point where nginx has
 *     already assigned c->ssl->handler (the server flight arms a read
 *     deferral that guarantees it) — swap it there to install the h2
 *     recv tee, then drop the per-SSL msg callback so the rest of the
 *     connection's lifetime skips this dispatch entirely.
 *   - JA4 is computed lazily on first variable access: ch_raw is
 *     byte-parsed once (the SSL_client_hello accessor family reports
 *     only extensions the TLS library knows — ECH, ALPS and friends
 *     are silently dropped — skewing both the count and the list).
 */

#include "ngx_ssl_fingerprint.h"

#if (NGX_SSL)
#if (NGX_QUIC)
#include <ngx_event_quic.h>
#endif
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <ctype.h>


#define NGX_SSL_FP_CH_CAP      65536   /* ClientHello capture cap */

#define NGX_SSL_FP_EXT_SNI     0x0000
#define NGX_SSL_FP_EXT_SIG     0x000d
#define NGX_SSL_FP_EXT_ALPN    0x0010
#define NGX_SSL_FP_EXT_VER     0x002b

#if defined(OPENSSL_IS_BORINGSSL) \
    || (defined(LIBRESSL_VERSION_NUMBER) \
        && LIBRESSL_VERSION_NUMBER < 0x30500000L)
#define NGX_SSL_FP_BIO_CB_EX  0
#else
#define NGX_SSL_FP_BIO_CB_EX  1
#endif


static void ngx_ssl_fp_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg);
static void ngx_ssl_fp_msg_cb_h2(int write_p, int version,
    int content_type, const void *buf, size_t len, SSL *ssl, void *arg);
static void ngx_ssl_fp_msg_cb_body(int write_p, int version,
    int content_type, const void *buf, size_t len, SSL *ssl,
    ngx_uint_t h2);
static void ngx_ssl_fp_h2_defer(ngx_connection_t *c, SSL *ssl);
#if (NGX_SSL_FP_BIO_CB_EX)
static long ngx_ssl_fp_rbio_cb(BIO *b, int oper, const char *argp,
    size_t len, int argi, long argl, int ret, size_t *processed);
#endif


ngx_ssl_fp_hello_t *
ngx_ssl_fp_hello(ngx_connection_t *c)
{
    if (c->ssl == NULL || c->ssl->connection == NULL) {
        return NULL;
    }

    return SSL_get_app_data(c->ssl->connection);
}


static ngx_ssl_fp_hello_t *
ngx_ssl_fp_hello_new(ngx_connection_t *c, SSL *s)
{
    ngx_ssl_fp_hello_t *h;

    h = SSL_get_app_data(s);
    if (h) {
        return h;
    }

    h = ngx_pcalloc(c->pool, sizeof(ngx_ssl_fp_hello_t));
    if (h == NULL) {
        return NULL;
    }

    SSL_set_app_data(s, h);
    return h;
}


/* ngx_ssl_fp_h2.o is only linked into the http .so — in the stream .so
   this resolves to NULL and the recv tee is simply never installed */
extern void ngx_ssl_fp_h2_hook(ngx_connection_t *c) __attribute__((weak));


void
ngx_ssl_fp_msg_cb_set(SSL_CTX *ctx)
{
    SSL_CTX_set_msg_callback(ctx, ngx_ssl_fp_msg_cb);
}


void
ngx_ssl_fp_msg_cb_set_h2(SSL_CTX *ctx)
{
    SSL_CTX_set_msg_callback(ctx, ngx_ssl_fp_msg_cb_h2);
}


static void
ngx_ssl_fp_msg_cb_h2(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    ngx_ssl_fp_msg_cb_body(write_p, version, content_type, buf, len,
                           ssl, 1);
}


static void
ngx_ssl_fp_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    ngx_ssl_fp_msg_cb_body(write_p, version, content_type, buf, len,
                           ssl, 0);
}


static void
ngx_ssl_fp_msg_cb_body(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, ngx_uint_t h2)
{
    const u_char        *p = buf;
    ngx_connection_t    *c;
    ngx_ssl_fp_hello_t  *h;

    if (content_type != SSL3_RT_HANDSHAKE || len == 0) {
        return;
    }

    if (write_p) {
        c = ngx_ssl_get_connection(ssl);
        if (c != NULL) {
            ngx_ssl_fp_h2_defer(c, ssl);
        }
        return;
    }

    if (p[0] == SSL3_MT_FINISHED) {
        c = ngx_ssl_get_connection(ssl);
        if (c != NULL && h2 && ngx_ssl_fp_h2_hook != NULL
            && ngx_ssl_fp_hello(c) != NULL) {
            ngx_ssl_fp_h2_hook(c);
        }

        /* post-handshake messages (NewSessionTicket, KeyUpdate) have
           nothing for us — drop the per-SSL cb so the rest of the
           connection's lifetime skips this dispatch entirely */
        SSL_set_msg_callback(ssl, NULL);
        return;
    }

    if (p[0] != SSL3_MT_CLIENT_HELLO) {
        return;
    }

    c = ngx_ssl_get_connection(ssl);
    if (c == NULL || c->pool == NULL) {
        return;
    }

    h = ngx_ssl_fp_hello_new(c, ssl);
    if (h == NULL) {
        return;
    }

    if (h2) {
        h->h2fp = 1;
    }

    if (h->ch_raw.data) {
        /* keep the FIRST ClientHello — an HRR second hello replaces
           it only in the transcript, not in the fingerprint */
        return;
    }

    if (len > NGX_SSL_FP_CH_CAP) {
        h->fp_skip = 1;
        return;
    }

    h->ch_raw.data = ngx_pnalloc(c->pool, len);
    if (h->ch_raw.data == NULL) {
        return;
    }

    ngx_memcpy(h->ch_raw.data, buf, len);
    h->ch_raw.len = len;
}


/* nginx assigns c->ssl->handler only when the first ngx_ssl_handshake()
   call returns NGX_AGAIN.  If the client's Finished is already in the
   socket when that call reads again after sending the server flight,
   the handshake completes inside it, nginx runs the handshake handler
   directly and h2 reads the preface before the Finished hook can install
   the tee.  Called for each outbound handshake message: arm a one-shot
   rbio callback that fails the next read of the first call with a retry
   (unless the peer has already closed), so the Finished is always
   processed with the handler assigned. */
static void
ngx_ssl_fp_h2_defer(ngx_connection_t *c, SSL *ssl)
{
#if (NGX_SSL_FP_BIO_CB_EX)
    BIO                   *rbio;
    unsigned int           alen;
    const unsigned char   *alpn;
    ngx_ssl_fp_hello_t    *h;
#if !defined(OPENSSL_IS_AWSLC) && !defined(OPENSSL_NO_DEPRECATED_3_0)
    BIO_callback_fn        old_cb;
#endif

    if (c->ssl == NULL || c->ssl->handler != NULL) {
        return;
    }

#if (NGX_QUIC)
    if (c->listening != NULL && c->listening->quic) {
        return;
    }
#endif

    h = ngx_ssl_fp_hello(c);
    if (h == NULL || !h->h2fp || h->h2fp_defer) {
        return;
    }

    /* nginx starts h2 on TLS only for ALPN "h2" */
    SSL_get0_alpn_selected(ssl, &alpn, &alen);
    if (alen != 2 || alpn[0] != 'h' || alpn[1] != '2') {
        return;
    }

#ifdef SSL_READ_EARLY_DATA_SUCCESS
    /* accepted 0-RTT delivers the preface before the Finished: the tee
       cannot see it, a deferral would only delay the early data */
    if (SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED) {
        return;
    }
#endif

    rbio = SSL_get_rbio(ssl);
    if (rbio == NULL) {
        return;
    }

    /* never displace a callback someone else set on the rbio; AWS-LC
       has no getter for the callback itself, only for its arg */
    if (BIO_get_callback_arg(rbio) != NULL) {
        return;
    }

#ifndef OPENSSL_IS_AWSLC
    if (BIO_get_callback_ex(rbio) != NULL) {
        return;
    }
#ifndef OPENSSL_NO_DEPRECATED_3_0
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    old_cb = BIO_get_callback(rbio);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    if (old_cb != NULL) {
        return;
    }
#endif
#endif

    BIO_set_callback_arg(rbio, (char *) c);
    BIO_set_callback_ex(rbio, ngx_ssl_fp_rbio_cb);

    /* set only once armed: if the rbio could not take the callback,
       the next outbound message of the first call tries again */
    h->h2fp_defer = 1;
#endif
}


#if (NGX_SSL_FP_BIO_CB_EX)
static long
ngx_ssl_fp_rbio_cb(BIO *b, int oper, const char *argp, size_t len,
    int argi, long argl, int ret, size_t *processed)
{
    u_char             ch;
    ssize_t            n;
    ngx_err_t          err;
    ngx_connection_t  *c;

    if (oper != BIO_CB_READ) {
        return ret;
    }

    c = (ngx_connection_t *) BIO_get_callback_arg(b);

    BIO_set_callback_ex(b, NULL);
    BIO_set_callback_arg(b, NULL);

    /* retry only while still inside the first ngx_ssl_handshake() call */
    if (c == NULL || c->ssl->handler != NULL || c->ssl->handshaked) {
        return ret;
    }

    /* the client's answer to the flight sent in this call arrives after
       the event that started the call, so the event loop reports it
       with a new read event.  A FIN or error that was already in the
       socket before the call brings no new event: let the real read
       report it, or the connection would wait for the timeout */
    if (c->read->eof || c->read->pending_eof) {
        return ret;
    }

    n = recv(c->fd, (char *) &ch, 1, MSG_PEEK);

    if (n == 0) {
        return ret;
    }

    if (n == -1) {
        err = ngx_socket_errno;

        if (err != NGX_EAGAIN) {
            return ret;
        }
    }

    BIO_clear_retry_flags(b);
    BIO_set_retry_read(b);

    return -1;
}
#endif


static int
ngx_ssl_fp_cmp_u16(const void *a, const void *b)
{
    uint16_t va = *(const uint16_t *) a;
    uint16_t vb = *(const uint16_t *) b;
    return (va > vb) - (va < vb);
}


static void
ngx_ssl_fp_map_version(uint16_t ver, u_char out[2])
{
    switch (ver) {
        case 0x0304: out[0] = '1'; out[1] = '3'; break;
        case 0x0303: out[0] = '1'; out[1] = '2'; break;
        case 0x0302: out[0] = '1'; out[1] = '1'; break;
        case 0x0301: out[0] = '1'; out[1] = '0'; break;
        case 0x0300: out[0] = 's'; out[1] = '3'; break;
        case 0x0002: out[0] = 's'; out[1] = '2'; break;
        case 0xfeff: out[0] = 'd'; out[1] = '1'; break;
        case 0xfefd: out[0] = 'd'; out[1] = '2'; break;
        case 0xfefc: out[0] = 'd'; out[1] = '3'; break;
        default:     out[0] = '0'; out[1] = '0'; break;
    }
}


static void
ngx_ssl_fp_sha256_hex12(const u_char *data, size_t len, u_char out[13])
{
    static const char   hex[] = "0123456789abcdef";
    static EVP_MD      *md;
    static EVP_MD_CTX  *mdctx;
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    static int          fetch_tried;
#endif
    u_char        digest[SHA256_DIGEST_LENGTH];
    unsigned int  dlen = SHA256_DIGEST_LENGTH;
    size_t        i;

    if (len == 0 || data == NULL) {
        ngx_memcpy(out, "000000000000", 13);
        return;
    }

    /* EVP_Digest(EVP_sha256()) pays an implicit provider fetch plus a
       ctx alloc on every call under OpenSSL 3 — fetch the MD once per
       worker and reuse the ctx (workers are single-threaded).  <3.0,
       LibreSSL, BoringSSL/AWS-LC have no provider model (and no
       EVP_MD_fetch symbol); EVP_sha256() stays the fallback there. */
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    if (!fetch_tried) {
        fetch_tried = 1;
        md = EVP_MD_fetch(NULL, "SHA2-256", NULL);
    }
#endif
    if (mdctx == NULL) {
        mdctx = EVP_MD_CTX_new();
    }

    if (mdctx) {
        (void) EVP_DigestInit_ex(mdctx, md ? md : EVP_sha256(), NULL);
        (void) EVP_DigestUpdate(mdctx, data, len);
        (void) EVP_DigestFinal_ex(mdctx, digest, &dlen);
    } else {
        EVP_Digest(data, len, digest, &dlen,
                   md ? md : EVP_sha256(), NULL);
    }

    for (i = 0; i < 6; i++) {
        out[i * 2]     = (u_char) hex[(digest[i] >> 4) & 0x0f];
        out[i * 2 + 1] = (u_char) hex[digest[i] & 0x0f];
    }
    out[12] = '\0';
}


/* parse-once state — stashed on hello->parse so a second lazy emit
   (greased after ja4 or vice versa) never re-parses the ClientHello.
   Only the fingerprint pieces are kept: the sorted lists and their
   joined text are as large as the hello's and are freed before the
   parse returns */
typedef struct {
    u_char     a[11];   /* ja4_a head */
    u_char     b[13];   /* cipher-list hash */
    u_char     c[13];   /* extensions, then sig-algs */
} ngx_ssl_fp_parse_t;


static ngx_ssl_fp_parse_t *
ngx_ssl_fp_parse(ngx_connection_t *c, ngx_ssl_fp_hello_t *h)
{
    ngx_ssl_fp_parse_t  *ps;
    u_char              *bp, *be;
    u_char              *sv = NULL, *al = NULL, *sg = NULL;
    size_t               sv_len = 0, al_len = 0, sg_len = 0;
    u_char              *p;
    u_char               sni_char = 'i';
    u_char               alpn_chars[2] = {'0', '0'};
    u_char               ver_chars[2];
    u_char               tchar = 't';
    u_char              *b_raw = NULL, *e_raw = NULL, *d_raw = NULL;
    u_char              *c_in = NULL;
    size_t               b_len = 0, e_len = 0, d_len = 0, c_len;
    size_t               u, clen, i;
    uint16_t             highest_ver;
    uint16_t            *ciphers = NULL;
    size_t               cipher_count = 0;
    uint16_t            *extensions = NULL;
    size_t               ext_total = 0, ext_filtered = 0;
    uint16_t            *sig_algs = NULL;
    size_t               sig_count = 0;
    ngx_uint_t           success = 0;

    if (h->ch_raw.data == NULL || h->ch_raw.len < 4 + 38
        || h->ch_raw.data[0] != SSL3_MT_CLIENT_HELLO)
    {
        return NULL;
    }

    ps = ngx_pcalloc(c->pool, sizeof(ngx_ssl_fp_parse_t));
    if (ps == NULL) {
        return NULL;
    }

    bp = h->ch_raw.data + 4;
    be = h->ch_raw.data + h->ch_raw.len;

    /* spec: supported_versions wins; else the ClientHello
       legacy_version (FoxIO/Wireshark semantics — the record
       version is not part of the fingerprint) */
    highest_ver = ((uint16_t) bp[0] << 8) | bp[1];
    bp += 2 + 32;                                   /* ver + random */

    if ((size_t) (be - bp) < 1) {
        goto done;  /* malformed ClientHello */
    }
    u = bp[0];
    bp += 1;
    if ((size_t) (be - bp) < u) {
        goto done;  /* malformed ClientHello */
    }
    bp += u;                                        /* session id */

    if ((size_t) (be - bp) < 2) {
        goto done;  /* malformed ClientHello */
    }
    clen = ((size_t) bp[0] << 8) | bp[1];
    bp += 2;
    if ((size_t) (be - bp) < clen) {
        goto done;  /* malformed ClientHello */
    }
    if (clen >= 2) {
        ciphers = ngx_alloc((clen / 2) * sizeof(uint16_t), c->log);
        if (ciphers == NULL) {
            goto done;
        }
        for (i = 0; i + 1 < clen; i += 2) {
            uint16_t cs = ((uint16_t) bp[i] << 8) | bp[i + 1];
            if (ngx_ssl_fp_is_grease(cs)) {
                if (h->greased == 0) {
                    h->greased = cs;
                }
            } else {
                ciphers[cipher_count++] = cs;
            }
        }
    }
    bp += clen;

    if (bp >= be) {
        goto done;  /* malformed ClientHello */
    }
    u = bp[0];
    bp += 1;
    if ((size_t) (be - bp) < u) {
        goto done;  /* malformed ClientHello */
    }
    bp += u;                                        /* compression */

    if ((size_t) (be - bp) < 2) {
        goto done;  /* malformed ClientHello */
    }
    u = ((size_t) bp[0] << 8) | bp[1];
    bp += 2;
    if ((size_t) (be - bp) < u) {
        u = be - bp;
    }
    be = bp + u;                                    /* bound ext block */

    extensions = ngx_alloc((u / 4 + 1) * sizeof(uint16_t), c->log);
    if (extensions == NULL) {
        goto done;
    }

    while ((size_t) (be - bp) >= 4) {
        u_char    *ed;
        size_t     el;
        uint16_t   et;

        et = ((uint16_t) bp[0] << 8) | bp[1];
        el = ((size_t) bp[2] << 8) | bp[3];
        ed = bp + 4;
        if ((size_t) (be - ed) < el) {
            break;
        }
        bp = ed + el;

        if (ngx_ssl_fp_is_grease(et)) {
            continue;
        }
        ext_total++;

        if (et == NGX_SSL_FP_EXT_SNI) {
            sni_char = 'd';
            continue;
        }
        if (et == NGX_SSL_FP_EXT_ALPN) {
            al = ed;
            al_len = el;
            continue;
        }

        if (et == NGX_SSL_FP_EXT_VER) {
            sv = ed;
            sv_len = el;
        } else if (et == NGX_SSL_FP_EXT_SIG) {
            sg = ed;
            sg_len = el;
        }

        /* SNI and ALPN count toward JA4_a but are excluded
           from JA4_c */
        extensions[ext_filtered++] = et;
    }

    if (sv != NULL && sv_len >= 3) {
        size_t    list_len = sv[0];
        uint16_t  max_v = 0;

        for (i = 1; i + 1 < sv_len && i < 1 + list_len; i += 2) {
            uint16_t v = ((uint16_t) sv[i] << 8) | sv[i + 1];
            if (!ngx_ssl_fp_is_grease(v) && v > max_v) {
                max_v = v;
            }
        }
        if (max_v > 0) {
            highest_ver = max_v;
        }
    }

    if (al != NULL && al_len >= 3) {
        /* spec: first+last char of the FIRST ALPN value — an empty
           first value stays "00"; GREASE hex-encodes rather than
           skipping to the next value */
        size_t list_len = ((size_t) al[0] << 8) | al[1];
        size_t plen = al[2];

        if (plen > 0 && plen <= list_len && 3 + plen <= al_len) {
            u_char first = al[3];
            u_char last  = al[3 + plen - 1];

            if (isalnum(first) && isalnum(last)) {
                alpn_chars[0] = first;
                alpn_chars[1] = last;
            } else {
                static const char hex[] = "0123456789abcdef";
                alpn_chars[0] = (u_char) hex[(first >> 4) & 0x0f];
                alpn_chars[1] = (u_char) hex[last & 0x0f];
            }
        }
    }

    if (sg != NULL && sg_len >= 2) {
        size_t list_len = ((size_t) sg[0] << 8) | sg[1];

        sig_algs = ngx_alloc((sg_len / 2) * sizeof(uint16_t), c->log);
        if (sig_algs == NULL) {
            goto done;
        }
        for (i = 2; i + 1 < sg_len && i < 2 + list_len; i += 2) {
            uint16_t sa = ((uint16_t) sg[i] << 8) | sg[i + 1];
            if (!ngx_ssl_fp_is_grease(sa)) {
                sig_algs[sig_count++] = sa;
            }
        }
    }

    if (cipher_count > 1) {
        qsort(ciphers, cipher_count, sizeof(uint16_t),
              ngx_ssl_fp_cmp_u16);
    }
    if (ext_filtered > 1) {
        qsort(extensions, ext_filtered, sizeof(uint16_t),
              ngx_ssl_fp_cmp_u16);
    }

    ngx_ssl_fp_map_version(highest_ver, ver_chars);

#if (NGX_QUIC)
    if (c->quic != NULL
        || (c->listening != NULL && c->listening->quic))
    {
        tchar = 'q';
    }
#endif

    ngx_snprintf(ps->a, sizeof(ps->a) - 1, "%c%c%c%c%02ui%02ui%c%c",
                 tchar,
                 ver_chars[0], ver_chars[1], sni_char,
                 (ngx_uint_t) (cipher_count > 99 ? 99 : cipher_count),
                 (ngx_uint_t) (ext_total > 99 ? 99 : ext_total),
                 alpn_chars[0], alpn_chars[1]);
    ps->a[10] = '\0';

    if (cipher_count) {
        b_raw = ngx_alloc(cipher_count * 5, c->log);
        if (b_raw == NULL) {
            goto done;
        }
        p = b_raw;
        for (i = 0; i < cipher_count; i++) {
            if (i) {
                *p++ = ',';
            }
            p = ngx_snprintf(p, 5, "%04xd", ciphers[i]);
        }
        b_len = p - b_raw;
    }

    if (ext_filtered) {
        e_raw = ngx_alloc(ext_filtered * 5, c->log);
        if (e_raw == NULL) {
            goto done;
        }
        p = e_raw;
        for (i = 0; i < ext_filtered; i++) {
            if (i) {
                *p++ = ',';
            }
            p = ngx_snprintf(p, 5, "%04xd", extensions[i]);
        }
        e_len = p - e_raw;
    }

    if (sig_count) {
        d_raw = ngx_alloc(sig_count * 5, c->log);
        if (d_raw == NULL) {
            goto done;
        }
        p = d_raw;
        for (i = 0; i < sig_count; i++) {
            if (i) {
                *p++ = ',';
            }
            p = ngx_snprintf(p, 5, "%04xd", sig_algs[i]);
        }
        d_len = p - d_raw;
    }

    ngx_ssl_fp_sha256_hex12(b_raw, b_len, ps->b);

    /* spec: sig_algs join the extension list with a '_' delimiter only
       when present; an empty sorted ext list yields 000000000000
       regardless */
    if (e_len == 0) {
        ngx_memcpy(ps->c, "000000000000", 13);
    } else {
        c_in = ngx_alloc(e_len + 1 + d_len + 1, c->log);
        if (c_in == NULL) {
            goto done;
        }
        p = ngx_cpymem(c_in, e_raw, e_len);
        if (d_len) {
            *p++ = '_';
            p = ngx_cpymem(p, d_raw, d_len);
        }
        c_len = p - c_in;
        ngx_ssl_fp_sha256_hex12(c_in, c_len, ps->c);
    }

    success = 1;

done:

    ngx_free(ciphers);
    ngx_free(extensions);
    ngx_free(sig_algs);
    ngx_free(b_raw);
    ngx_free(e_raw);
    ngx_free(d_raw);
    ngx_free(c_in);

    if (!success) {
        return NULL;
    }

    h->parse = ps;
    return ps;
}


/* emit ja4 from the parse state — spec: sig_algs join the extension
   list with a '_' delimiter only when present; an empty sorted ext
   list yields 000000000000 regardless */
static void
ngx_ssl_fp_ja4_emit(ngx_connection_t *c, ngx_ssl_fp_hello_t *h,
    ngx_ssl_fp_parse_t *ps)
{
    h->ja4.data = ngx_pnalloc(c->pool, 37);
    if (h->ja4.data) {
        h->ja4.len = ngx_snprintf(h->ja4.data, 37, "%s_%s_%s",
                                  ps->a, ps->b, ps->c) - h->ja4.data;
        h->ja4.data[h->ja4.len] = '\0';
    }
}


static ngx_ssl_fp_parse_t *
ngx_ssl_fp_parse_ensure(ngx_connection_t *c, ngx_ssl_fp_hello_t *h)
{
    if (h->parse == NULL) {
        ngx_connection_t *pc = c;

#if (NGX_QUIC)
        /* h lives on the SESSION ssl's app_data — an h3 stream conn's
           pool dies with the stream, so allocs must go to the parent
           conn's pool */
        if (pc->quic) {
            pc = ((ngx_quic_stream_t *) pc->quic)->parent;
            if (pc == NULL || pc->pool == NULL) {
                return NULL;
            }
        }
#endif
        if (pc->pool == NULL) {
            return NULL;
        }
        h->parse = ngx_ssl_fp_parse(pc, h);
    }

    return h->parse;
}


ngx_int_t
ngx_ssl_fp_ja4(ngx_connection_t *c, ngx_str_t *out)
{
    ngx_ssl_fp_hello_t  *h;
    ngx_ssl_fp_parse_t  *ps;

    h = ngx_ssl_fp_hello(c);
    if (h == NULL || h->ch_raw.data == NULL || h->fp_skip) {
        return NGX_DECLINED;
    }

    if (h->ja4.data == NULL) {
        ngx_connection_t  *pc = c;

#if (NGX_QUIC)
        if (pc->quic) {
            pc = ((ngx_quic_stream_t *) pc->quic)->parent;
            if (pc == NULL) {
                return NGX_DECLINED;
            }
        }
#endif
        ps = ngx_ssl_fp_parse_ensure(c, h);
        if (ps == NULL) {
            return NGX_DECLINED;
        }
        ngx_ssl_fp_ja4_emit(pc, h, ps);
    }

    if (h->ja4.data == NULL) {
        return NGX_DECLINED;
    }

    *out = h->ja4;
    return NGX_OK;
}


ngx_int_t
ngx_ssl_fp_greased(ngx_connection_t *c, ngx_flag_t *out)
{
    ngx_ssl_fp_hello_t  *h;

    h = ngx_ssl_fp_hello(c);
    if (h == NULL || h->ch_raw.data == NULL || h->fp_skip) {
        return NGX_DECLINED;
    }

    if (ngx_ssl_fp_parse_ensure(c, h) == NULL) {
        return NGX_DECLINED;
    }

    *out = (h->greased != 0);
    return NGX_OK;
}


#endif /* NGX_SSL */
