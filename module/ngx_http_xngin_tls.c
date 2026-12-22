#include "ngx_http_xngin_module.h"

/* NGX_HTTP_SSL (not just NGX_SSL): a stream_ssl/mail_ssl-only build has
   OpenSSL and ngx_ssl_t but no ngx_http_ssl_module — referencing its
   ctx_index below would dlopen-fail the .so */
#if (NGX_HTTP_SSL) && defined(SSL_CLIENT_HELLO_SUCCESS)

#include <ngx_event_openssl.h>
#include <ngx_http_ssl_module.h>
#include "ngx_http_xngin_quic.h"
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <ctype.h>
#include <netinet/in.h>
#if (NGX_LINUX)
#include <netinet/tcp.h>
#include <stddef.h>
#endif


#define XNAP_CH_CAP  65536

/* JA4one drops the "dynamic" extensions that vary between fresh and
   resumed handshakes: pre_shared_key (0x0029) and padding (0x0015) */
#define XNAP_JA4_EXT_PSK   0x0029
#define XNAP_JA4_EXT_PAD   0x0015

/*
 * nginx >= 1.29.2 installs ngx_ssl_client_hello_callback() as the ctx
 * client_hello_cb and keeps the real work behind an ngx_ssl_client_hello_arg
 * { servername } stored at ngx_ssl_client_hello_arg_index in ctx ex_data.
 * We hook *that* extension point: replace the stored arg with ours whose
 * first member is layout-compatible, so nginx keeps its cb slot and SNI
 * validation, then calls our function which chains to the saved arg.
 * On older nginx nothing occupied the cb slot, so a plain
 * SSL_CTX_set_client_hello_cb() is safe there.
 */
#if (XNGIN_NGX_API >= 1029002)
#define NGX_XNGIN_TLS_ARG  1
#endif


/* one entry per server block on the ctx owner's listen addrs: the
   ClientHello cb resolves the SNI to an entry, so a JA4 ban only
   binds the groups (and static deny list) of the server the client
   actually asked for */
typedef struct {
    ngx_http_core_srv_conf_t  *cscf;
    ngx_array_t               *deny;    /* ngx_str_t, JA4 fingerprints */
    ngx_array_t               *groups;  /* ngx_http_xngin_group_t* this
                                           server's locations can reach:
                                           scopes pushed JA4 bans; NULL
                                           with ja4 bans off */
} ngx_http_xngin_tls_srv_t;

typedef struct {
    ngx_array_t *servers;       /* ngx_http_xngin_tls_srv_t; elts[0] is
                                   the ctx owner's own (default) entry */
    unsigned     tls:1;         /* ctx owner asked xngin_tls_inspect */
    unsigned     h2:1;          /* ctx owner asked xngin_h2_inspect */
} ngx_http_xngin_tls_ctx_t;

#if (NGX_XNGIN_TLS_ARG)

typedef struct {
    ngx_ssl_servername_pt        servername;   /* MUST be first member */
    ngx_ssl_client_hello_arg    *saved;        /* previous arg to chain */
    ngx_array_t                 *servers;  /* same scope as
                                              tctx->servers */
    unsigned                     tls:1;    /* ctx owner's inspect flags */
    unsigned                     h2:1;
} ngx_http_xngin_tls_arg_t;

#endif


/* hello storage: SSL_set_app_data (ex_data slot 0, reserved for the
   application).  NOT SSL_get_ex_new_index — when nginx and this .so
   link separate copies of the TLS library (static AWS-LC/BoringSSL)
   each copy keeps its own ex-index counter, so a dynamically allocated
   index can collide with one nginx already owns (e.g.
   ngx_ssl_connection_index) and ex_data slots get type-confused.
   Slot 0 can never be handed out dynamically, so it cannot collide. */
static void ngx_http_xngin_msg_cb(int write_p, int version,
    int content_type, const void *buf, size_t len, SSL *ssl, void *arg);
static void ngx_http_xngin_h2fp_defer(ngx_connection_t *c, SSL *ssl);
static long ngx_http_xngin_rbio_cb(BIO *b, int oper, const char *argp,
    size_t len, int argi, long argl, int ret, size_t *processed);
static int  ngx_http_xngin_ch_cb(SSL *s, int *al, void *arg);
#if (NGX_XNGIN_TLS_ARG)
static int  ngx_http_xngin_ssl_servername(ngx_ssl_conn_t *s, int *ad,
    void *arg);
#endif
static ngx_http_xngin_hello_t *ngx_http_xngin_hello_new(ngx_connection_t *c,
    SSL *s);
static void ngx_http_xngin_ja4_compute(SSL *s, ngx_connection_t *c,
    ngx_http_xngin_hello_t *h, ngx_uint_t want);
static void ngx_http_xngin_ja4l(ngx_connection_t *c,
    ngx_http_xngin_hello_t *h);
static ngx_int_t ngx_http_xngin_denied(ngx_http_xngin_hello_t *h,
    ngx_array_t *deny, ngx_array_t *groups);
static ngx_int_t ngx_http_xngin_hello_sni(SSL *s, ngx_str_t *host);
#if (XNGIN_QUIC)
static void ngx_http_xngin_quic_tp(ngx_connection_t *c,
    ngx_http_xngin_hello_t *h);
#endif
static ngx_http_xngin_tls_srv_t *ngx_http_xngin_tls_pick(
    ngx_connection_t *c, ngx_array_t *servers, ngx_str_t *sni);


ngx_http_xngin_hello_t *
ngx_http_xngin_tls_hello(ngx_connection_t *c)
{
    if (c->ssl == NULL || c->ssl->connection == NULL) {
        return NULL;
    }

    return SSL_get_app_data(c->ssl->connection);
}


static ngx_http_xngin_hello_t *
ngx_http_xngin_hello_new(ngx_connection_t *c, SSL *s)
{
    ngx_http_xngin_hello_t *h;

    h = SSL_get_app_data(s);
    if (h) {
        return h;
    }

    h = ngx_pcalloc(c->pool, sizeof(ngx_http_xngin_hello_t));
    if (h == NULL) {
        return NULL;
    }

    SSL_set_app_data(s, h);
    return h;
}


/* raw ClientHello capture: msg_callback sees full handshake messages
   (4-byte header included) before the state machine consumes them.
   The client's Finished is the earliest point where nginx has already
   assigned c->ssl->handler (the server flight arms a read deferral
   that guarantees it) — swap it there to install the h2 recv tee */
static void
ngx_http_xngin_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    const u_char           *p = buf;
    ngx_connection_t       *c;
    ngx_http_xngin_hello_t *h;

    if (content_type != SSL3_RT_HANDSHAKE || len == 0) {
        return;
    }

    if (write_p) {
        c = ngx_ssl_get_connection(ssl);
        if (c != NULL) {
            ngx_http_xngin_h2fp_defer(c, ssl);
        }
        return;
    }

    if (p[0] == SSL3_MT_FINISHED) {
        c = ngx_ssl_get_connection(ssl);
        if (c == NULL) {
            return;
        }
        h = ngx_http_xngin_tls_hello(c);
        if (h != NULL) {
            if (h->h2fp) {
                ngx_http_xngin_h2fp_ssl_hook(c);
            }
            ngx_http_xngin_ja4l(c, h);
        }

        /* post-handshake messages (NewSessionTicket, KeyUpdate) have
           nothing for us — drop the per-SSL cb copy so the rest of
           the conn's lifetime skips this dispatch entirely */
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

    h = ngx_http_xngin_hello_new(c, ssl);
    if (h == NULL) {
        return;
    }

    {
        struct timeval tv;

        /* every ClientHello restarts the JA4L span — an HRR second
           hello replaces the first one's timestamp; the first CH
           bytes stay authoritative for JA4 */
        ngx_gettimeofday(&tv);
        h->ts_ch_us = (int64_t) tv.tv_sec * 1000000 + tv.tv_usec;
    }

    if (h->ch_raw.data) {
        return;
    }

    if (len > XNAP_CH_CAP) {
        /* ClientHello over the capture cap: no ch_raw (and no ja4 —
           it byte-parses ch_raw).  ja4l still works: the Finished
           hook only needs the timestamp above. */
        h->fp_skip |= XFP_SKIP_CH | XFP_SKIP_JA4 | XFP_SKIP_QUIC_TP;
        return;
    }

    h->ch_raw.data = ngx_pnalloc(c->pool, len);
    if (h->ch_raw.data == NULL) {
        return;
    }

    ngx_memcpy(h->ch_raw.data, buf, len);
    h->ch_raw.len = len;
    h->rec_ver = (uint16_t) version;
}


/* nginx assigns c->ssl->handler only when the first ngx_ssl_handshake()
   call returns NGX_AGAIN.  If the client's Finished is already in the
   socket when that call reads again after sending the server flight,
   the handshake completes inside it, nginx runs
   ngx_http_ssl_handshake_handler() directly and h2 reads the preface
   before the Finished hook can install the tee.  Called for each
   outbound handshake message: arm a one-shot rbio callback that fails
   the next read of the first call with a retry (unless the peer has
   already closed), so the Finished is always processed with the
   handler assigned. */
static void
ngx_http_xngin_h2fp_defer(ngx_connection_t *c, SSL *ssl)
{
    BIO                    *rbio;
    unsigned int            alen;
    const unsigned char    *alpn;
    ngx_http_xngin_hello_t *h;

    if (c->ssl == NULL || c->ssl->handler != NULL) {
        return;
    }

#if (XNGIN_QUIC)
    if (c->listening != NULL && c->listening->quic) {
        return;
    }
#endif

    h = ngx_http_xngin_tls_hello(c);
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
       cannot see it, a deferral would only delay the early data.  The
       NOTIFY lists h2-fp in fp-skipped */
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
    if (BIO_get_callback(rbio) != NULL) {
        return;
    }
#endif
#endif

    BIO_set_callback_arg(rbio, (char *) c);
    BIO_set_callback_ex(rbio, ngx_http_xngin_rbio_cb);

    /* set only once armed: if the rbio could not take the callback,
       the next outbound message of the first call tries again */
    h->h2fp_defer = 1;
}


static long
ngx_http_xngin_rbio_cb(BIO *b, int oper, const char *argp, size_t len,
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


/* JA4L: on Linux the kernel's own RTT estimate (TCP_INFO.tcpi_rtt)
   times the real SYN↔SYN/ACK exchange; elsewhere CH→client-Finished
   is the closest observable span.  Both are halved per the spec's
   one-way convention and paired with the receive-side TTL: the saved
   SYN's own IP TTL when TCP_SAVE_SYN captured one (xngin_tcp_inspect),
   else `00` — the conn's getsockopt TTL is our outbound value */
static void
ngx_http_xngin_ja4l(ngx_connection_t *c, ngx_http_xngin_hello_t *h)
{
    u_char          *p;
    int              ttl = 0;
    ngx_int_t        syn_ttl;
    int64_t          rtt_us = -1;
    struct timeval   tv;

    if (h->ts_ch_us == 0 || c->pool == NULL) {
        return;
    }

#if (NGX_LINUX)
    {
        struct tcp_info  ti;
        socklen_t        optlen;

        optlen = sizeof(ti);
        if (c->fd != (ngx_socket_t) -1
            && getsockopt(c->fd, IPPROTO_TCP, TCP_INFO, &ti, &optlen)
               != -1
            && optlen >= offsetof(struct tcp_info, tcpi_rtt)
                         + sizeof(ti.tcpi_rtt))
        {
            rtt_us = (int64_t) ti.tcpi_rtt;
        }
    }
#endif

    if (rtt_us < 0) {
        ngx_gettimeofday(&tv);
        rtt_us = (int64_t) tv.tv_sec * 1000000 + tv.tv_usec - h->ts_ch_us;
        if (rtt_us < 0) {
            return;
        }
    }

    /* the receive TTL is only observable from the saved SYN —
       getsockopt(IP_TTL) on the accepted socket returns OUR outbound
       TTL, which would be bogus data in a client fingerprint */
    syn_ttl = ngx_http_xngin_syn_ttl(c);

    p = ngx_pnalloc(c->pool, 32);
    if (p == NULL) {
        return;
    }

    if (syn_ttl >= 0) {
        ttl = (int) syn_ttl;
        h->ja4l.len = ngx_snprintf(p, 32, "%uA_%ud",
                                   (ngx_atomic_uint_t) (rtt_us / 2),
                                   (unsigned) ttl) - p;
    } else {
        h->ja4l.len = ngx_snprintf(p, 32, "%uA_00",
                                   (ngx_atomic_uint_t) (rtt_us / 2)) - p;
    }
    h->ja4l.data = p;
}


static int
ngx_http_xngin_cmp_u16(const void *a, const void *b)
{
    uint16_t va = *(const uint16_t *) a;
    uint16_t vb = *(const uint16_t *) b;
    return (va > vb) - (va < vb);
}


static void
ngx_http_xngin_map_version(uint16_t ver, u_char out[2])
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
ngx_http_xngin_sha256_hex12(const u_char *data, size_t len, u_char out[13])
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

    if (len == 0) {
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


/* parse-once state for JA4/JA4one — stashed on hello->ja4_parse so a
   lazy second emit (e.g. $xngin_ja4one after $xngin_ja4) never
   re-parses the ClientHello.  Only the heads and hashes are kept: the
   sorted lists and their joined text are as large as the hello's and
   are freed before the parse returns */
typedef struct {
    u_char     a[11];   /* ja4_a head */
    u_char     a1[11];  /* ja4one_a head */
    u_char     b[13];   /* cipher-list hash, shared by both */
    u_char     c[13];   /* JA4_c: extensions, then sig-algs */
    u_char     o[13];   /* JA4one_c: extensions without psk, padding */
} ngx_http_xngin_ja4_parse_t;


/* hash12 of the u16 list `a` joined as "%04x,", then '_' and the list
   `b` joined the same way when `b` has any; an empty `a` hashes to
   000000000000 whatever `b` holds */
static ngx_int_t
ngx_http_xngin_ja4_hash_lists(ngx_log_t *log, uint16_t *a, size_t na,
    uint16_t *b, size_t nb, u_char out[13])
{
    u_char  *buf, *p;
    size_t   i;

    if (na == 0) {
        ngx_memcpy(out, "000000000000", 13);
        return NGX_OK;
    }

    buf = ngx_alloc(na * 5 + 1 + nb * 5, log);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    p = buf;
    for (i = 0; i < na; i++) {
        if (i) {
            *p++ = ',';
        }
        p = ngx_snprintf(p, 5, "%04xd", a[i]);
    }

    if (nb) {
        *p++ = '_';
        for (i = 0; i < nb; i++) {
            if (i) {
                *p++ = ',';
            }
            p = ngx_snprintf(p, 5, "%04xd", b[i]);
        }
    }

    ngx_http_xngin_sha256_hex12(buf, p - buf, out);
    ngx_free(buf);

    return NGX_OK;
}


static ngx_http_xngin_ja4_parse_t *
ngx_http_xngin_ja4_parse(SSL *s, ngx_connection_t *c,
    ngx_http_xngin_hello_t *h)
{
    ngx_http_xngin_ja4_parse_t *ps, st;
    const unsigned char *cipher_bytes = NULL;
    const unsigned char *ext_data = NULL;
    size_t               cipher_len = 0, ext_data_len = 0, i;
    int                 *ext_list = NULL;
    size_t               ext_len = 0;
    uint16_t             highest_ver;
    u_char               sni_char = 'i';
    u_char               alpn_chars[2] = {'0', '0'};
    u_char               ver_chars[2];
    u_char               tchar = 't';
    uint16_t            *ciphers = NULL;
    size_t               cipher_count = 0;
    uint16_t            *extensions = NULL;
    size_t               ext_total = 0, ext_filtered = 0;
    uint16_t            *ext_one = NULL;
    size_t               ext_one_count = 0;
    uint16_t            *sig_algs = NULL;
    size_t               sig_count = 0;

    ps = NULL;

    /* JA4 fingerprints the wire bytes: the OpenSSL client-hello API
       reports only the extensions it knows (ECH 0xfe0d, ALPS 0x44cd
       and friends are silently dropped), skewing both the extension
       count and the JA4_c list — so ch_raw is byte-parsed here and
       the API is kept only as a fallback for a missing capture. */
    if (h->ch_raw.data != NULL && h->ch_raw.len >= 4 + 38
        && h->ch_raw.data[0] == SSL3_MT_CLIENT_HELLO)
    {
        u_char  *bp, *be;
        size_t   u, clen;
        u_char  *sv = NULL, *al = NULL, *sg = NULL;
        size_t   sv_len = 0, al_len = 0, sg_len = 0;

        bp = h->ch_raw.data + 4;
        be = h->ch_raw.data + h->ch_raw.len;

        /* spec: supported_versions wins; else the ClientHello
           legacy_version (FoxIO/Wireshark semantics — the record
           version is not part of the fingerprint) */
        highest_ver = ((uint16_t) bp[0] << 8) | bp[1];
        bp += 2 + 32;                                /* ver + random */

        if ((size_t) (be - bp) < 1) {
            goto parsed;
        }
        u = bp[0];
        bp += 1;
        if ((size_t) (be - bp) < u) {
            goto parsed;
        }
        bp += u;                                     /* session id */

        if ((size_t) (be - bp) < 2) {
            goto parsed;
        }
        clen = ((size_t) bp[0] << 8) | bp[1];
        bp += 2;
        if ((size_t) (be - bp) < clen) {
            goto parsed;
        }
        if (clen >= 2) {
            ciphers = ngx_alloc((clen / 2) * sizeof(uint16_t), c->log);
            if (ciphers == NULL) {
                goto done;
            }
            for (i = 0; i + 1 < clen; i += 2) {
                uint16_t cs = ((uint16_t) bp[i] << 8) | bp[i + 1];
                if (!ngx_http_xngin_is_grease(cs)) {
                    ciphers[cipher_count++] = cs;
                }
            }
        }
        bp += clen;

        if (bp >= be) {
            goto parsed;
        }
        u = bp[0];
        bp += 1;
        if ((size_t) (be - bp) < u) {
            goto parsed;
        }
        bp += u;                                     /* compression */

        if ((size_t) (be - bp) < 2) {
            goto parsed;
        }
        u = ((size_t) bp[0] << 8) | bp[1];
        bp += 2;
        if ((size_t) (be - bp) < u) {
            u = be - bp;
        }
        be = bp + u;                                 /* bound ext block */

        extensions = ngx_alloc((u / 4 + 1) * sizeof(uint16_t), c->log);
        ext_one = ngx_alloc((u / 4 + 1) * sizeof(uint16_t), c->log);
        if (extensions == NULL || ext_one == NULL) {
            goto done;
        }

        while ((size_t) (be - bp) >= 4) {
            u_char   *ed;
            size_t    el;
            uint16_t  et;

            et = ((uint16_t) bp[0] << 8) | bp[1];
            el = ((size_t) bp[2] << 8) | bp[3];
            ed = bp + 4;
            if ((size_t) (be - ed) < el) {
                break;
            }
            bp = ed + el;

            if (ngx_http_xngin_is_grease(et)) {
                continue;
            }
            ext_total++;

            if (et == TLSEXT_TYPE_server_name) {
                sni_char = 'd';
                continue;
            }
            if (et == TLSEXT_TYPE_application_layer_protocol_negotiation) {
                al = ed;
                al_len = el;
                continue;
            }

            if (et == TLSEXT_TYPE_supported_versions) {
                sv = ed;
                sv_len = el;
            } else if (et == TLSEXT_TYPE_signature_algorithms) {
                sg = ed;
                sg_len = el;
            }

            /* SNI and ALPN count toward JA4_a but are excluded
               from JA4_c */
            extensions[ext_filtered++] = et;
            if (et != XNAP_JA4_EXT_PSK && et != XNAP_JA4_EXT_PAD) {
                ext_one[ext_one_count++] = et;
            }
        }

        if (sv != NULL && sv_len >= 3) {
            size_t    list_len = sv[0];
            uint16_t  max_v = 0;

            for (i = 1; i + 1 < sv_len && i < 1 + list_len; i += 2) {
                uint16_t v = ((uint16_t) sv[i] << 8) | sv[i + 1];
                if (!ngx_http_xngin_is_grease(v) && v > max_v) {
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
                if (!ngx_http_xngin_is_grease(sa)) {
                    sig_algs[sig_count++] = sa;
                }
            }
        }

parsed:
        ;

    } else if (s != NULL) {

        highest_ver = (uint16_t) SSL_client_hello_get0_legacy_version(s);

        cipher_len = SSL_client_hello_get0_ciphers(s, &cipher_bytes);
        if (cipher_len >= 2) {
            ciphers = ngx_alloc((cipher_len / 2) * sizeof(uint16_t),
                                c->log);
            if (ciphers == NULL) {
                goto done;
            }
            for (i = 0; i + 1 < cipher_len; i += 2) {
                uint16_t cs = ((uint16_t) cipher_bytes[i] << 8)
                              | cipher_bytes[i + 1];
                if (!ngx_http_xngin_is_grease(cs)) {
                    ciphers[cipher_count++] = cs;
                }
            }
        }

        if (SSL_client_hello_get1_extensions_present(s, &ext_list,
                                                   &ext_len)
            == 1)
        {
            extensions = ngx_alloc(ext_len * sizeof(uint16_t) + 1, c->log);
            ext_one = ngx_alloc(ext_len * sizeof(uint16_t) + 1, c->log);
            if (extensions == NULL || ext_one == NULL) {
                OPENSSL_free(ext_list);
                goto done;
            }
            for (i = 0; i < ext_len; i++) {
                uint16_t et = (uint16_t) ext_list[i];
                if (ngx_http_xngin_is_grease(et)) {
                    continue;
                }
                ext_total++;

                /* SNI and ALPN count toward JA4_a but are excluded
                   from JA4_c */
                if (et != TLSEXT_TYPE_server_name
                    && et != TLSEXT_TYPE_application_layer_protocol_negotiation)
                {
                    extensions[ext_filtered++] = et;

                    /* JA4one additionally drops the dynamic extensions
                       from both its count and its hash */
                    if (et != XNAP_JA4_EXT_PSK && et != XNAP_JA4_EXT_PAD) {
                        ext_one[ext_one_count++] = et;
                    }
                }
            }
            OPENSSL_free(ext_list);
        }

        /* spec: presence of the SNI extension flags 'd' */
        if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_server_name,
                                      &ext_data, &ext_data_len)
            == 1)
        {
            sni_char = 'd';
        }

        if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_supported_versions,
                                      &ext_data, &ext_data_len)
            == 1
            && ext_data_len >= 3)
        {
            size_t   list_len = ext_data[0];
            uint16_t max_v = 0;

            for (i = 1; i + 1 < ext_data_len && i < 1 + list_len; i += 2) {
                uint16_t v = ((uint16_t) ext_data[i] << 8)
                             | ext_data[i + 1];
                if (!ngx_http_xngin_is_grease(v) && v > max_v) {
                    max_v = v;
                }
            }
            if (max_v > 0) {
                highest_ver = max_v;
            }
        }

        if (SSL_client_hello_get0_ext(s,
                TLSEXT_TYPE_application_layer_protocol_negotiation,
                &ext_data, &ext_data_len)
            == 1
            && ext_data_len >= 3)
        {
            size_t list_len = ((size_t) ext_data[0] << 8) | ext_data[1];
            size_t plen = ext_data[2];

            if (plen > 0 && plen <= list_len && 3 + plen <= ext_data_len) {
                u_char first = ext_data[3];
                u_char last  = ext_data[3 + plen - 1];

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

        if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_signature_algorithms,
                                      &ext_data, &ext_data_len)
            == 1
            && ext_data_len >= 2)
        {
            size_t list_len = ((size_t) ext_data[0] << 8) | ext_data[1];

            sig_algs = ngx_alloc((ext_data_len / 2) * sizeof(uint16_t),
                                 c->log);
            if (sig_algs == NULL) {
                goto done;
            }
            for (i = 2; i + 1 < ext_data_len && i < 2 + list_len; i += 2) {
                uint16_t sa = ((uint16_t) ext_data[i] << 8)
                              | ext_data[i + 1];
                if (!ngx_http_xngin_is_grease(sa)) {
                    sig_algs[sig_count++] = sa;
                }
            }
        }
    } else {
        /* lazy path (s == NULL) with no ch_raw — nothing to parse;
           emit no fingerprint rather than a zero-count bogus one */
        return NULL;
    }

    if (cipher_count > 1) {
        qsort(ciphers, cipher_count, sizeof(uint16_t),
              ngx_http_xngin_cmp_u16);
    }
    if (ext_filtered > 1) {
        qsort(extensions, ext_filtered, sizeof(uint16_t),
              ngx_http_xngin_cmp_u16);
    }
    if (ext_one_count > 1) {
        qsort(ext_one, ext_one_count, sizeof(uint16_t),
              ngx_http_xngin_cmp_u16);
    }

    ngx_http_xngin_map_version(highest_ver, ver_chars);

#if (XNGIN_QUIC)
    if (c->listening != NULL && c->listening->quic) {
        tchar = 'q';
    }
#endif

    ngx_memzero(&st, sizeof(ngx_http_xngin_ja4_parse_t));

    ngx_snprintf(st.a, sizeof(st.a) - 1, "%c%c%c%c%02ui%02ui%c%c",
                 tchar,
                 ver_chars[0], ver_chars[1], sni_char,
                 (ngx_uint_t) (cipher_count > 99 ? 99 : cipher_count),
                 (ngx_uint_t) (ext_total > 99 ? 99 : ext_total),
                 alpn_chars[0], alpn_chars[1]);
    st.a[10] = '\0';

    /* JA4one_a: same head but the extension count is the JA4one list */
    ngx_snprintf(st.a1, sizeof(st.a1) - 1, "%c%c%c%c%02ui%02ui%c%c",
                 tchar,
                 ver_chars[0], ver_chars[1], sni_char,
                 (ngx_uint_t) (cipher_count > 99 ? 99 : cipher_count),
                 (ngx_uint_t) (ext_one_count > 99 ? 99 : ext_one_count),
                 alpn_chars[0], alpn_chars[1]);
    st.a1[10] = '\0';

    if (ngx_http_xngin_ja4_hash_lists(c->log, ciphers, cipher_count,
                                      NULL, 0, st.b)
           != NGX_OK
        || ngx_http_xngin_ja4_hash_lists(c->log, extensions, ext_filtered,
                                         sig_algs, sig_count, st.c)
           != NGX_OK
        || ngx_http_xngin_ja4_hash_lists(c->log, ext_one, ext_one_count,
                                         NULL, 0, st.o)
           != NGX_OK)
    {
        goto done;
    }

    ps = ngx_palloc(c->pool, sizeof(ngx_http_xngin_ja4_parse_t));
    if (ps == NULL) {
        goto done;
    }

    *ps = st;
    h->ja4_parse = ps;

done:

    ngx_free(ciphers);
    ngx_free(extensions);
    ngx_free(ext_one);
    ngx_free(sig_algs);

    return ps;
}


/* emit ja4 from the parse state — spec: sig_algs join the extension
   list with a '_' delimiter only when present; an empty sorted ext
   list yields 000000000000 regardless */
static void
ngx_http_xngin_ja4_emit(ngx_connection_t *c, ngx_http_xngin_hello_t *h,
    ngx_http_xngin_ja4_parse_t *ps)
{
    h->ja4.data = ngx_pnalloc(c->pool, 37);
    if (h->ja4.data) {
        h->ja4.len = ngx_snprintf(h->ja4.data, 37, "%s_%s_%s",
                                  ps->a, ps->b, ps->c) - h->ja4.data;
        h->ja4.data[h->ja4.len] = '\0';
        /* produced after all (accessor fallback — ch_raw was over-cap
           or the msg cb was shadowed): unmark it */
        h->fp_skip &= ~XFP_SKIP_JA4;
    }
}


/* emit ja4one — its _c hashes the filtered extension list alone
   (sig_algs do NOT join, unlike JA4_c); empty list is 000000000000 */
static void
ngx_http_xngin_ja4one_emit(ngx_connection_t *c,
    ngx_http_xngin_hello_t *h, ngx_http_xngin_ja4_parse_t *ps)
{
    h->ja4one.data = ngx_pnalloc(c->pool, 37);
    if (h->ja4one.data) {
        h->ja4one.len = ngx_snprintf(h->ja4one.data, 37, "%s_%s_%s",
                                     ps->a1, ps->b, ps->o)
                        - h->ja4one.data;
        h->ja4one.data[h->ja4one.len] = '\0';
    }
}


static void
ngx_http_xngin_ja4_compute(SSL *s, ngx_connection_t *c,
    ngx_http_xngin_hello_t *h, ngx_uint_t want)
{
    ngx_http_xngin_ja4_parse_t *ps;

    ps = h->ja4_parse;
    if (ps == NULL) {
        ps = ngx_http_xngin_ja4_parse(s, c, h);
        if (ps == NULL) {
            return;
        }
    }

    if ((want & XNAP_JA4_JA4) && h->ja4.data == NULL) {
        ngx_http_xngin_ja4_emit(c, h, ps);
    }
    if ((want & XNAP_JA4_JA4ONE) && h->ja4one.data == NULL) {
        ngx_http_xngin_ja4one_emit(c, h, ps);
    }
}


/* lazy JA4: the ClientHello cb only captures ch_raw unless a ban can
   fire at hello time (deny list / reachable groups while ja4 bans are
   on) — the byte-parse + hashes run on first consumer read (notify
   encode, $xngin_ja4*) instead of inside the handshake.  ch_raw-only:
   the SSL_client_hello accessor fallback is cb-scope and never valid
   here.
   h lives on the SESSION ssl's app_data — an h3 request arrives on a
   stream conn whose pool dies with the stream, so allocs must go to
   the parent conn's pool. */
void
ngx_http_xngin_ja4_ensure(ngx_connection_t *c, ngx_http_xngin_hello_t *h,
    ngx_uint_t want)
{
    if (h == NULL || h->ch_raw.data == NULL) {
        return;
    }

    if ((want & XNAP_JA4_JA4) && h->ja4.data == NULL) {
        goto compute;
    }
    if ((want & XNAP_JA4_JA4ONE) && h->ja4one.data == NULL) {
        goto compute;
    }
    return;

compute:

#if (XNGIN_QUIC)
    if (c->quic) {
        c = ((ngx_quic_stream_t *) c->quic)->parent;
        if (c == NULL) {
            return;
        }
    }
#endif

    if (c->pool == NULL) {
        return;
    }

    ngx_http_xngin_ja4_compute(NULL, c, h, want);
}


#if (XNGIN_QUIC)
/* QUIC transport parameters live in TLS extension 0x0039 inside the
   ClientHello.  Wire params are {varint id, varint len, value} tuples —
   keep the raw ext body plus the ordered param-id list.  Caller paths:
   ch_raw byte-walk (normal: p points into ch_raw, which lives as long
   as the hello, so quic_tp aliases it) and the SSL_client_hello
   accessor (QUIC openssl-compat, where the per-SSL msg cb is shadowed
   and ch_raw never fills: p is OpenSSL memory, valid only inside the
   hello cb, so quic_tp is a copy).  Runs once per hello, and only for
   xngin_tls_inspect: nothing else reads these fields.

   The id list renders at most 7 bytes ("GREASE,") per 2 input bytes —
   a zero-length param with a 1-byte GREASE id; longer ids render
   fewer bytes per input byte — so it is built in a fixed buffer of
   XNAP_QUIC_TPS_CAP bytes, cut before the first id that does not fit,
   and copied out at its exact length.  The walk itself goes on to the
   end, so quic_gir does not depend on the cut. */
static void
ngx_http_xngin_quic_tp_parse(ngx_connection_t *c,
    ngx_http_xngin_hello_t *h, u_char *p, size_t n, ngx_uint_t copy)
{
    u_char      *e, buf[XNAP_QUIC_TPS_CAP];
    size_t       len;
    uint64_t     v;
    ngx_uint_t   cut;

    if (h->quic_tp_seen || !h->tlsfp) {
        return;
    }
    h->quic_tp_seen = 1;

    if (copy) {
        h->quic_tp.data = ngx_pnalloc(c->pool, n);
        if (h->quic_tp.data == NULL) {
            return;
        }
        ngx_memcpy(h->quic_tp.data, p, n);

    } else {
        h->quic_tp.data = p;
    }
    h->quic_tp.len = n;

    /* ordered id list, decimal; GREASE ids (RFC 9000 §18.1: 31*N+27)
       normalize to the literal token so the fingerprint is stable
       across connections */
    len = 0;
    cut = 0;
    e = p + n;

    while (p < e) {
        uint64_t  id;
        u_char    tmp[24];
        size_t    tl;

        id = ngx_http_xngin_qvarint(&p, e);
        if (id == (uint64_t) -1) {
            break;
        }
        v = ngx_http_xngin_qvarint(&p, e);
        if (v == (uint64_t) -1 || (uint64_t) (e - p) < v) {
            break;
        }
        p += v;

        if (id == 0x3127) {
            /* google_initial_rtt: Chrome sends it only with a cached
               RTT estimate — a returning-client signal, surfaced as
               the quic-gir notify flag */
            h->quic_gir = 1;
        }

        if (cut) {
            continue;
        }

        if (id >= 27 && (id - 27) % 31 == 0) {
            tl = ngx_snprintf(tmp, sizeof(tmp), "GREASE") - tmp;
        } else {
            tl = ngx_snprintf(tmp, sizeof(tmp), "%uL", id) - tmp;
        }

        if (len + (len ? 1 : 0) + tl > sizeof(buf)) {
            cut = 1;
            continue;
        }
        if (len) {
            buf[len++] = ',';
        }
        ngx_memcpy(buf + len, tmp, tl);
        len += tl;
    }

    if (len == 0) {
        return;
    }

    h->quic_tps.data = ngx_pnalloc(c->pool, len);
    if (h->quic_tps.data == NULL) {
        return;
    }
    ngx_memcpy(h->quic_tps.data, buf, len);
    h->quic_tps.len = len;
}


static void
ngx_http_xngin_quic_tp(ngx_connection_t *c, ngx_http_xngin_hello_t *h)
{
    u_char   *p, *end, *e;
    size_t    n;

    if (h->quic_tp_seen || !h->tlsfp || h->ch_raw.len < 4 + 2 + 32 + 1) {
        return;
    }

    p = h->ch_raw.data + 4;
    end = h->ch_raw.data + h->ch_raw.len;

    p += 2 + 32;                                /* version + random */
    if (p >= end || p + 1 + p[0] > end) { return; }
    p += 1 + p[0];                              /* session id */
    if (p + 2 > end) { return; }
    n = ((size_t) p[0] << 8) | p[1];
    if (p + 2 + n + 1 > end) { return; }
    p += 2 + n + 1 + p[2 + n];                  /* ciphers + comp */
    if (p + 2 > end) { return; }
    n = ((size_t) p[0] << 8) | p[1];
    p += 2;
    if (p + n > end) { return; }
    e = p + n;                                  /* extensions range */

    while (p + 4 <= e) {
        uint16_t  et = ((uint16_t) p[0] << 8) | p[1];
        n = ((size_t) p[2] << 8) | p[3];
        p += 4;
        if (p + n > e) { return; }
        if (et == 0x0039) {
            ngx_http_xngin_quic_tp_parse(c, h, p, n, 0);
            return;
        }
        p += n;
    }
}


#if (XNGIN_FUZZ)

/* test/fuzz/module/fuzz_ja4.c: the transport-parameter walk over a
   hello's ch_raw */
void
ngx_http_xngin_fuzz_quic_tp(ngx_connection_t *c, ngx_http_xngin_hello_t *h)
{
    ngx_http_xngin_quic_tp(c, h);
}

#endif


#if (NGX_QUIC_OPENSSL_COMPAT)
/* QUIC on OpenSSL without the QUIC API (NGX_QUIC_OPENSSL_COMPAT):
   nginx installs its own ngx_quic_compat_message_callback per-SSL,
   shadowing the ctx-level msg cb — and no getter exists to chain it.
   ch_raw/JA4/JA4L are unrecoverable here (mark them skipped); the TP
   extension IS still reachable through the SSL_client_hello accessors
   while the hello cb runs. */
static void
ngx_http_xngin_quic_compat_hello(SSL *s, ngx_connection_t *c,
    ngx_http_xngin_hello_t *h)
{
    const unsigned char  *p = NULL;
    size_t                len = 0;

    h->fp_skip |= XFP_SKIP_CH | XFP_SKIP_JA4 | XFP_SKIP_JA4L;

    if (SSL_client_hello_get0_ext(s, 0x0039, &p, &len) == 1 && p) {
        ngx_http_xngin_quic_tp_parse(c, h, (u_char *) p, len, 1);
    } else {
        h->fp_skip |= XFP_SKIP_QUIC_TP;
    }
}
#endif /* NGX_QUIC_OPENSSL_COMPAT */

#endif /* XNGIN_QUIC */


/* pull the SNI hostname out of the ClientHello — same wire decode as
   ngx_ssl_client_hello_callback() */
static ngx_int_t
ngx_http_xngin_hello_sni(SSL *s, ngx_str_t *host)
{
    const unsigned char *p = NULL;
    size_t               len = 0;

    if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_server_name, &p, &len)
            != 1
        || len < 5
        || (size_t) (p[0] << 8) + p[1] + 2 != len
        || p[2] != TLSEXT_NAMETYPE_host_name
        || (size_t) (p[3] << 8) + p[4] + 2 + 3 != len)
    {
        return NGX_DECLINED;
    }

    host->len = len - 5;
    host->data = (u_char *) p + 5;

    if (host->len == 0 || host->len > TLSEXT_MAXLEN_host_name
        || ngx_strlchr(host->data, host->data + host->len, '\0'))
    {
        return NGX_DECLINED;
    }

    return NGX_OK;
}


/* the ClientHello cb runs on the default server's ctx pre-SNI: resolve
   the name to a server ourselves so a ban only binds that server's
   groups.  This mirrors ngx_http_find_virtual_server() — static inside
   ngx_http_request.c, so not linkable — walking the same virtual_names
   in the same order: combined hash (exact + wildcard), then regexes. */
static ngx_http_core_srv_conf_t *
ngx_http_xngin_find_vserver(ngx_connection_t *c, ngx_str_t *host)
{
    ngx_http_connection_t     *hc;
    ngx_http_virtual_names_t  *vn;
    ngx_http_core_srv_conf_t  *cscf;
#if (NGX_PCRE)
    ngx_http_server_name_t    *sn;
    ngx_int_t                  n;
    ngx_uint_t                 i;
#endif

    hc = c->data;
    if (hc == NULL || hc->addr_conf == NULL) {
        return NULL;
    }

    vn = hc->addr_conf->virtual_names;
    if (vn == NULL) {
        return NULL;
    }

    cscf = ngx_hash_find_combined(&vn->names,
                                  ngx_hash_key(host->data, host->len),
                                  host->data, host->len);
    if (cscf) {
        return cscf;
    }

#if (NGX_PCRE)
    if (host->len && vn->nregex) {
        sn = vn->regex;
        for (i = 0; i < vn->nregex; i++) {
            n = ngx_regex_exec(sn[i].regex->regex, host, NULL, 0);
            if (n == NGX_REGEX_NO_MATCHED) {
                continue;
            }
            if (n >= 0) {
                return sn[i].server;
            }
            /* regex exec error: nginx's own servername pass will fail
               the handshake — fall through to the default server */
            return NULL;
        }
    }
#endif

    return NULL;
}


/* map the hello's SNI to the per-server entry collected at config
   time; no SNI, an unusable name, or no match selects the default
   server — elts[0] */
static ngx_http_xngin_tls_srv_t *
ngx_http_xngin_tls_pick(ngx_connection_t *c, ngx_array_t *servers,
    ngx_str_t *sni)
{
    ngx_http_xngin_tls_srv_t  *ts = servers->elts;
    ngx_http_core_srv_conf_t  *cscf;
    ngx_str_t                  host;
    ngx_uint_t                 i;

    /* single-server listener: SNI can't change the pick — skip the
       validate + virtual-name hash/regex walk per handshake */
    if (servers->nelts <= 1) {
        return &ts[0];
    }
    if (sni != NULL && sni->len != 0 && sni->data != NULL) {
        host = *sni;

        /* validate + lowercase exactly like ngx_http_ssl_servername
           does before its own virtual-server match */
#if (XNGIN_NGX_API >= 1029004)
        if (ngx_http_validate_host(&host, NULL, c->pool, 1) == NGX_OK
            && host.len != 0)
#else
        if (ngx_http_validate_host(&host, c->pool, 1) == NGX_OK
            && host.len != 0)
#endif
        {
            cscf = ngx_http_xngin_find_vserver(c, &host);
            if (cscf) {
                for (i = 0; i < servers->nelts; i++) {
                    if (ts[i].cscf == cscf) {
                        return &ts[i];
                    }
                }
            }
        }
    }

    return &ts[0];
}


static ngx_int_t
ngx_http_xngin_denied(ngx_http_xngin_hello_t *h, ngx_array_t *deny,
    ngx_array_t *groups)
{
    ngx_str_t                   *d;
    ngx_uint_t                   i;
    ngx_http_xngin_main_conf_t  *mmcf;

    if (h == NULL || h->ja4.len == 0) {
        /* configured deny rules cannot be evaluated without the
           fingerprint — fail closed so an alloc-failure DoS cannot
           bypass a JA4 deny */
        return (deny != NULL && deny->nelts) ? 1 : 0;
    }

    /* agent-pushed JA4 bans bind the groups this server's locations
       actually use — a foreign group's push must not abort unrelated
       handshakes; the check stays local + synchronous */
    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);
    if (mmcf && groups && groups->nelts
        && ngx_http_xngin_ban_check(mmcf, XNAP_BAN_JA4, &h->ja4, groups))
    {
        return 1;
    }

    if (deny == NULL) {
        return 0;
    }

    d = deny->elts;
    for (i = 0; i < deny->nelts; i++) {
        if (d[i].len == h->ja4.len
            && ngx_strncasecmp(d[i].data, h->ja4.data, h->ja4.len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


#if (NGX_XNGIN_TLS_ARG)

/*
 * servername hook on nginx >= 1.29.2: invoked from inside nginx's
 * ngx_ssl_client_hello_callback (arg slot), so the parsed host arrives
 * in arg and the SSL_client_hello_* accessors are still valid here.
 */
static int
ngx_http_xngin_ssl_servername(ngx_ssl_conn_t *s, int *ad, void *arg)
{
    ngx_connection_t          *c;
    ngx_http_xngin_tls_arg_t  *targ = NULL;
    ngx_http_xngin_tls_srv_t  *ts;
    ngx_http_xngin_hello_t    *h = NULL;
    ngx_str_t                 sni, *sp;

    c = ngx_ssl_get_connection(s);
    if (c != NULL && c->pool != NULL) {
        targ = SSL_CTX_get_ex_data(c->ssl->session_ctx,
                                   ngx_ssl_client_hello_arg_index);

        h = ngx_http_xngin_hello_new(c, s);
    }

    if (targ && c != NULL && c->pool != NULL) {
        /* arg is the ngx_str_t host nginx already parsed out of the
           hello (NULL on BoringSSL's select-certificate path — decode
           the extension ourselves there) */
        sp = arg;
        if (sp == NULL
            && ngx_http_xngin_hello_sni(s, &sni) == NGX_OK)
        {
            sp = &sni;
        }

        ts = ngx_http_xngin_tls_pick(c, targ->servers, sp);
        if (h != NULL) {
            h->tlsfp = targ->tls;
            h->h2fp = targ->h2;

            /* JA4 stays LAZY unless the deny check below needs it at
               hello time: a static tls_deny list, or groups that an
               agent ban-ja4 push could target (none are collected
               with xngin_ja4_bans off).  tls_inspect emission
               and $xngin_ja4* vars compute on first read via
               ngx_http_xngin_ja4_ensure — off the handshake path.
               ch_raw absent (compat-shadowed cb or over-cap hello)
               doesn't block it here: ja4_parse's SSL_client_hello
               accessor fallback is still valid inside the cb */
            if (h->ja4.data == NULL
                && ((ts->deny && ts->deny->nelts)
                    || (ts->groups && ts->groups->nelts)))
            {
                ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                               "xngin: ja4 computed at hello time");
                ngx_http_xngin_ja4_compute(s, c, h, XNAP_JA4_JA4);
            }
#if (XNGIN_QUIC)
            if (c->listening != NULL && c->listening->quic) {
                if (h->ch_raw.data) {
                    ngx_http_xngin_quic_tp(c, h);
                }
#if (NGX_QUIC_OPENSSL_COMPAT)
                else {
                    ngx_http_xngin_quic_compat_hello(s, c, h);
                }
#endif
            }
#endif
        }
        if (ngx_http_xngin_denied(h, ts->deny, ts->groups)) {
            *ad = SSL_AD_ILLEGAL_PARAMETER;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
    }

    if (targ && targ->saved && targ->saved->servername) {
        return targ->saved->servername(s, ad, arg);
    }

    return SSL_TLSEXT_ERR_OK;
}

#endif /* NGX_XNGIN_TLS_ARG */


/* client_hello_cb path for nginx < 1.29.2: nothing else uses the slot */
static int
ngx_http_xngin_ch_cb(SSL *s, int *al, void *arg)
{
    ngx_http_xngin_tls_ctx_t *tctx = arg;
    ngx_http_xngin_tls_srv_t *ts;
    ngx_connection_t         *c;
    ngx_http_xngin_hello_t   *h = NULL;
    ngx_str_t                 sni, *sp = NULL;

    c = ngx_ssl_get_connection(s);

    if (c != NULL && c->pool != NULL) {
        h = ngx_http_xngin_hello_new(c, s);

        if (ngx_http_xngin_hello_sni(s, &sni) == NGX_OK) {
            sp = &sni;
        }

        ts = ngx_http_xngin_tls_pick(c, tctx->servers, sp);
        if (h != NULL) {
            h->tlsfp = tctx->tls;
            h->h2fp = tctx->h2;

            /* same lazy gate as the arg path — JA4 computed at hello
               only when the deny check needs it; no ch_raw still falls
               back to the SSL_client_hello accessors inside the cb */
            if (h->ja4.data == NULL
                && ((ts->deny && ts->deny->nelts)
                    || (ts->groups && ts->groups->nelts)))
            {
                ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                               "xngin: ja4 computed at hello time");
                ngx_http_xngin_ja4_compute(s, c, h, XNAP_JA4_JA4);
            }
#if (XNGIN_QUIC)
            if (c->listening != NULL && c->listening->quic) {
                if (h->ch_raw.data) {
                    ngx_http_xngin_quic_tp(c, h);
                }
#if (NGX_QUIC_OPENSSL_COMPAT)
                else {
                    ngx_http_xngin_quic_compat_hello(s, c, h);
                }
#endif
            }
#endif
        }
        if (ngx_http_xngin_denied(h, ts->deny, ts->groups)) {
            *al = SSL_AD_ILLEGAL_PARAMETER;
            return SSL_CLIENT_HELLO_ERROR;
        }
    }

    /* nginx's own SNI still runs via the tlsext_servername_callback
       it installs — chaining into ngx_ssl_client_hello_callback would
       fetch the (absent) arg slot and NULL-deref cb->servername, which
       is exactly the case this fallback covers */
    return SSL_CLIENT_HELLO_SUCCESS;
}


/* every group this location's step chain can reach → server's ban scope;
   recurses into the location sets it owns (runs in postconfiguration,
   after ngx_http_init_locations split the sets) */
static void
ngx_http_xngin_tls_collect_one(ngx_conf_t *cf, ngx_array_t *groups,
    ngx_http_core_loc_conf_t *clcf);

static void
ngx_http_xngin_tls_collect_tree(ngx_conf_t *cf, ngx_array_t *groups,
    ngx_http_location_tree_node_t *node)
{
    if (node == NULL) {
        return;
    }

    ngx_http_xngin_tls_collect_one(cf, groups,
                                   ngx_http_xngin_loc_clcf(node->exact));
    ngx_http_xngin_tls_collect_one(cf, groups,
                                   ngx_http_xngin_loc_clcf(node->inclusive));

    ngx_http_xngin_tls_collect_tree(cf, groups, node->left);
    ngx_http_xngin_tls_collect_tree(cf, groups, node->right);
    ngx_http_xngin_tls_collect_tree(cf, groups, node->tree);
}


static void
ngx_http_xngin_tls_collect_lcf(ngx_array_t *groups,
    ngx_http_xngin_loc_conf_t *lcf)
{
    ngx_http_xngin_group_t  **gp, **np, **elts;
    ngx_uint_t                i, j;

    if (lcf == NULL || lcf->groups == NULL) {
        return;
    }

    gp = lcf->groups->elts;
    elts = groups->elts;
    for (i = 0; i < lcf->groups->nelts; i++) {
        for (j = 0; j < groups->nelts; j++) {
            if (elts[j] == gp[i]) {
                break;
            }
        }
        if (j == groups->nelts) {
            np = ngx_array_push(groups);
            if (np) {
                *np = gp[i];
                elts = groups->elts;
            }
        }
    }
}


static void
ngx_http_xngin_tls_collect_one(ngx_conf_t *cf, ngx_array_t *groups,
    ngx_http_core_loc_conf_t *clcf)
{
#if (NGX_PCRE || XNGIN_NGX_API >= 1031005)
    ngx_http_xngin_loc_t  **locp;
#endif

    /* the server-level core loc conf has loc_conf == NULL — nginx sets
       the back-pointer only for location{} blocks */
    if (clcf == NULL || clcf->loc_conf == NULL) {
        return;
    }

    ngx_http_xngin_tls_collect_lcf(groups,
        clcf->loc_conf[ngx_http_xngin_module.ctx_index]);

    /* nested locations reachable through this one */
    ngx_http_xngin_tls_collect_tree(cf, groups, clcf->static_locations);

#if (NGX_PCRE)
    for (locp = clcf->regex_locations; locp && *locp; locp++) {
        ngx_http_xngin_tls_collect_one(cf, groups,
                                       ngx_http_xngin_loc_clcf(*locp));
    }
#endif
#if (XNGIN_NGX_API >= 1031005)
    for (locp = clcf->predicate_locations; locp && *locp; locp++) {
        ngx_http_xngin_tls_collect_one(cf, groups,
                                       ngx_http_xngin_loc_clcf(*locp));
    }
#endif
}


static void
ngx_http_xngin_tls_collect_server(ngx_conf_t *cf, ngx_array_t *groups,
    ngx_http_core_srv_conf_t *cscf)
{
    ngx_http_core_loc_conf_t  *pclcf;
    ngx_http_xngin_loc_t     **locp;

    pclcf = cscf->ctx->loc_conf[ngx_http_core_module.ctx_index];

    /* server-level xngin loc conf (xngin_group written in server{}) —
       pclcf->loc_conf is NULL so index the ctx array directly */
    ngx_http_xngin_tls_collect_lcf(groups,
        cscf->ctx->loc_conf[ngx_http_xngin_module.ctx_index]);

    ngx_http_xngin_tls_collect_tree(cf, groups, pclcf->static_locations);

#if (NGX_PCRE)
    for (locp = pclcf->regex_locations; locp && *locp; locp++) {
        ngx_http_xngin_tls_collect_one(cf, groups,
                                       ngx_http_xngin_loc_clcf(*locp));
    }
#endif
#if (XNGIN_NGX_API >= 1031005)
    for (locp = pclcf->predicate_locations; locp && *locp; locp++) {
        ngx_http_xngin_tls_collect_one(cf, groups,
                                       ngx_http_xngin_loc_clcf(*locp));
    }
#endif
    for (locp = cscf->named_locations; locp && *locp; locp++) {
        ngx_http_xngin_tls_collect_one(cf, groups,
                                       ngx_http_xngin_loc_clcf(*locp));
    }
}


/* one entry per server block (deduped by cscf): own tls_deny list +
   own group reach — the hello-time ban check binds only the server
   the client's SNI resolves to */
static ngx_int_t
ngx_http_xngin_tls_server_add(ngx_conf_t *cf, ngx_array_t *servers,
    ngx_http_core_srv_conf_t *cscf)
{
    ngx_http_xngin_tls_srv_t    *ts, *elts;
    ngx_http_xngin_srv_conf_t   *xscf;
    ngx_http_xngin_main_conf_t  *mmcf;
    ngx_uint_t                   i;

    elts = servers->elts;
    for (i = 0; i < servers->nelts; i++) {
        if (elts[i].cscf == cscf) {
            return NGX_OK;
        }
    }

    ts = ngx_array_push(servers);
    if (ts == NULL) {
        return NGX_ERROR;
    }

    ts->cscf = cscf;

    xscf = cscf->ctx->srv_conf[ngx_http_xngin_module.ctx_index];
    ts->deny = (xscf != NULL) ? xscf->tls_deny : NULL;

    /* the groups exist only for the ban-ja4 check: with ja4 bans off
       none is collected, so nothing forces JA4 at hello time for them
       and the check is skipped */
    mmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_xngin_module);
    if (mmcf->bans[XNAP_BAN_JA4].mode == XNGIN_BANS_OFF) {
        ts->groups = NULL;
        return NGX_OK;
    }

    ts->groups = ngx_array_create(cf->pool, 4,
                                  sizeof(ngx_http_xngin_group_t *));
    if (ts->groups == NULL) {
        return NGX_ERROR;
    }

    ngx_http_xngin_tls_collect_server(cf, ts->groups, cscf);

    return NGX_OK;
}


/* the ClientHello cb runs on the default server's ctx per listen addr,
   pre-SNI — collect one entry for every server on the addrs where this
   server is default, so the cb can scope a ban to the server the SNI
   resolves to.  elts[0] is the owner's own entry: the no-SNI fallback */
static ngx_array_t *
ngx_http_xngin_tls_server_list(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_http_core_srv_conf_t *cscf)
{
    ngx_array_t                 *servers;
    ngx_http_conf_port_t        *port;
    ngx_http_conf_addr_t        *addr;
    ngx_http_core_srv_conf_t   **srv;
    ngx_uint_t                   p, a, i;

    servers = ngx_array_create(cf->pool, 4,
                               sizeof(ngx_http_xngin_tls_srv_t));
    if (servers == NULL) {
        return NULL;
    }

    if (ngx_http_xngin_tls_server_add(cf, servers, cscf) != NGX_OK) {
        return NULL;
    }

    if (cmcf->ports) {
        port = cmcf->ports->elts;
        for (p = 0; p < cmcf->ports->nelts; p++) {
            addr = port[p].addrs.elts;
            for (a = 0; a < port[p].addrs.nelts; a++) {
                if (addr[a].default_server != cscf) {
                    continue;
                }
                srv = addr[a].servers.elts;
                for (i = 0; i < addr[a].servers.nelts; i++) {
                    if (ngx_http_xngin_tls_server_add(cf, servers,
                                                      srv[i])
                        != NGX_OK)
                    {
                        return NULL;
                    }
                }
            }
        }
    }

    return servers;
}


#define NGX_XNGIN_TLS_DIR_INSPECT  0x01
#define NGX_XNGIN_TLS_DIR_H2       0x02
#define NGX_XNGIN_TLS_DIR_DENY     0x04


/* the xngin TLS directives a server sets (NGX_XNGIN_TLS_DIR_*) */
static ngx_uint_t
ngx_http_xngin_tls_dirs(ngx_http_core_srv_conf_t *cscf)
{
    ngx_uint_t                  dirs = 0;
    ngx_http_xngin_srv_conf_t  *xscf;

    xscf = cscf->ctx->srv_conf[ngx_http_xngin_module.ctx_index];
    if (xscf == NULL) {
        return 0;
    }

    if (xscf->tls_inspect == 1) {
        dirs |= NGX_XNGIN_TLS_DIR_INSPECT;
    }
    if (xscf->h2_inspect == 1) {
        dirs |= NGX_XNGIN_TLS_DIR_H2;
    }
    if (xscf->tls_deny != NULL) {
        dirs |= NGX_XNGIN_TLS_DIR_DENY;
    }

    return dirs;
}


/* does tls_init install the ClientHello hooks on this server's
   SSL_CTX: an xngin TLS directive plus an SSL_CTX of its own */
static ngx_uint_t
ngx_http_xngin_tls_hooked(ngx_http_core_srv_conf_t *cscf)
{
    ngx_http_ssl_srv_conf_t  *sscf;

    if (ngx_http_xngin_tls_dirs(cscf) == 0) {
        return 0;
    }

    sscf = cscf->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

    return (sscf != NULL && sscf->ssl.ctx != NULL);
}


/* OpenSSL runs the ClientHello callbacks on the connection's initial
   SSL_CTX only: the default server's of the listen address, before
   SNI picks a vhost.  A vhost's xngin TLS directives on a TLS addr
   whose default server installed no hook are therefore dead — say so
   once per (server, addr) at config load: postconfiguration runs once
   per parse (`nginx -t`, start, reload), never in workers.  cmcf->ports
   already holds every addr with its default server and server list
   here, as in ngx_http_ssl_module's own postconfiguration check.
   A hooked default server still decides capture by its own inspect
   flags (h->tlsfp / h->h2fp): a vhost's inspect flag the default
   server lacks is dead too, and gets its own line. */
static void
ngx_http_xngin_tls_warn_dead(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf)
{
    u_char                     *p, buf[64];
    char                       *suffix;
    ngx_str_t                   names, srv_name;
    ngx_uint_t                  pi, a, i, dirs, ddirs, hooked, n;
    ngx_http_conf_port_t       *port;
    ngx_http_conf_addr_t       *addr;
    ngx_http_core_srv_conf_t  **srv, *dflt;

    if (cmcf->ports == NULL) {
        return;
    }

    port = cmcf->ports->elts;
    for (pi = 0; pi < cmcf->ports->nelts; pi++) {

        addr = port[pi].addrs.elts;
        for (a = 0; a < port[pi].addrs.nelts; a++) {

            if (!addr[a].opt.ssl && !addr[a].opt.quic) {
                continue;
            }

            dflt = addr[a].default_server;
            if (dflt == NULL) {
                continue;
            }

            /* a hooked default server's ctx applies its own inspect
               flags to every vhost on the addr */
            hooked = ngx_http_xngin_tls_hooked(dflt);
            ddirs = hooked ? ngx_http_xngin_tls_dirs(dflt) : 0;

            srv = addr[a].servers.elts;
            for (i = 0; i < addr[a].servers.nelts; i++) {

                if (srv[i] == dflt) {
                    continue;
                }

                dirs = ngx_http_xngin_tls_dirs(srv[i]);

                /* h3-fp on a QUIC listen comes from the ls->handler
                   tee, which any server on the addr turns on (h2fp.c)
                   — no ClientHello hook involved */
                if (addr[a].opt.quic) {
                    dirs &= ~NGX_XNGIN_TLS_DIR_H2;
                }

                if (hooked) {
                    dirs &= (NGX_XNGIN_TLS_DIR_INSPECT
                             |NGX_XNGIN_TLS_DIR_H2) & ~ddirs;
                }

                if (dirs == 0) {
                    continue;
                }

                p = buf;
                n = 0;
                if (dirs & NGX_XNGIN_TLS_DIR_INSPECT) {
                    p = ngx_cpymem(p, "xngin_tls_inspect",
                                   sizeof("xngin_tls_inspect") - 1);
                    n++;
                }
                if (dirs & NGX_XNGIN_TLS_DIR_H2) {
                    if (n++) {
                        p = ngx_cpymem(p, ", ", 2);
                    }
                    p = ngx_cpymem(p, "xngin_h2_inspect",
                                   sizeof("xngin_h2_inspect") - 1);
                }
                if (dirs & NGX_XNGIN_TLS_DIR_DENY) {
                    if (n++) {
                        p = ngx_cpymem(p, ", ", 2);
                    }
                    p = ngx_cpymem(p, "xngin_tls_deny",
                                   sizeof("xngin_tls_deny") - 1);
                }

                names.data = buf;
                names.len = p - buf;

                srv_name = srv[i]->server_name;

                if (hooked) {
                    ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                                  "xngin: %V of server%s%V%s in %s:%ui "
                                  "%s no effect on \"listen %V %s\": "
                                  "capture there follows the default "
                                  "server of that listen (in %s:%ui), "
                                  "which does not set %V",
                                  &names,
                                  srv_name.len ? " \"" : "", &srv_name,
                                  srv_name.len ? "\"" : "",
                                  srv[i]->file_name, srv[i]->line,
                                  n > 1 ? "have" : "has",
                                  &addr[a].opt.addr_text,
                                  addr[a].opt.quic ? "quic" : "ssl",
                                  dflt->file_name, dflt->line, &names);
                    continue;
                }

                /* inspection follows the default server's own flags —
                   on QUIC only JA4/ClientHello capture does, h3-fp is
                   the listener tee's */
                if (!(dirs & (NGX_XNGIN_TLS_DIR_INSPECT
                              |NGX_XNGIN_TLS_DIR_H2)))
                {
                    suffix = "";

                } else if (addr[a].opt.quic) {
                    suffix = "; capture then follows the default "
                             "server's own xngin_tls_inspect";

                } else {
                    suffix = "; capture then follows the default "
                             "server's own xngin_tls_inspect and "
                             "xngin_h2_inspect";
                }

                ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                              "xngin: %V of server%s%V%s in %s:%ui "
                              "%s no effect on \"listen %V %s\" until "
                              "the default server of that listen "
                              "(in %s:%ui) sets xngin_tls_inspect, "
                              "xngin_h2_inspect or xngin_tls_deny%s",
                              &names,
                              srv_name.len ? " \"" : "", &srv_name,
                              srv_name.len ? "\"" : "",
                              srv[i]->file_name, srv[i]->line,
                              n > 1 ? "have" : "has",
                              &addr[a].opt.addr_text,
                              addr[a].opt.quic ? "quic" : "ssl",
                              dflt->file_name, dflt->line,
                              suffix);
            }
        }
    }
}


ngx_int_t
ngx_http_xngin_tls_init(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_core_srv_conf_t  **cscfp;
    ngx_http_ssl_srv_conf_t    *sscf;
    ngx_http_xngin_srv_conf_t  *xscf;
    ngx_http_xngin_tls_ctx_t   *tctx;
    ngx_uint_t                  s;
#if (NGX_XNGIN_TLS_ARG)
    ngx_ssl_client_hello_arg   *saved;
    ngx_http_xngin_tls_arg_t   *targ;
#endif

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    ngx_http_xngin_tls_warn_dead(cf, cmcf);

    for (s = 0; s < cmcf->servers.nelts; s++) {
        if (!ngx_http_xngin_tls_hooked(cscfp[s])) {
            continue;
        }

        xscf = cscfp[s]->ctx->srv_conf[ngx_http_xngin_module.ctx_index];
        sscf = cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        SSL_CTX_set_msg_callback(sscf->ssl.ctx, ngx_http_xngin_msg_cb);

#if (NGX_XNGIN_TLS_ARG)

        saved = SSL_CTX_get_ex_data(sscf->ssl.ctx,
                                    ngx_ssl_client_hello_arg_index);
        if (saved == NULL) {
            goto raw_cb;
        }

        targ = ngx_pcalloc(cf->pool, sizeof(ngx_http_xngin_tls_arg_t));
        if (targ == NULL) {
            return NGX_ERROR;
        }

        targ->servername = ngx_http_xngin_ssl_servername;
        targ->saved = saved;
        targ->tls = (xscf->tls_inspect == 1);
        targ->h2 = (xscf->h2_inspect == 1);
        targ->servers = ngx_http_xngin_tls_server_list(cf, cmcf,
                                                       cscfp[s]);
        if (targ->servers == NULL) {
            return NGX_ERROR;
        }

        if (SSL_CTX_set_ex_data(sscf->ssl.ctx,
                                ngx_ssl_client_hello_arg_index, targ) == 0)
        {
            return NGX_ERROR;
        }

        continue;

raw_cb:

#endif
        {
            tctx = ngx_pcalloc(cf->pool,
                               sizeof(ngx_http_xngin_tls_ctx_t));
            if (tctx == NULL) {
                return NGX_ERROR;
            }

            tctx->tls = (xscf->tls_inspect == 1);
            tctx->h2 = (xscf->h2_inspect == 1);
            tctx->servers = ngx_http_xngin_tls_server_list(cf, cmcf,
                                                           cscfp[s]);
            if (tctx->servers == NULL) {
                return NGX_ERROR;
            }

            SSL_CTX_set_client_hello_cb(sscf->ssl.ctx,
                                        ngx_http_xngin_ch_cb, tctx);
        }
    }

    return NGX_OK;
}

#else /* !(NGX_HTTP_SSL && SSL_CLIENT_HELLO_SUCCESS) */


ngx_int_t
ngx_http_xngin_tls_init(ngx_conf_t *cf)
{
    /* xngin_tls_inspect / xngin_tls_deny still parse under this stub —
       warn once instead of silently dead directives.  Lands here when
       nginx lacks --with-http_ssl_module, the TLS lib is OpenSSL <
       1.1.1, or the stack is BoringSSL/LibreSSL/AWS-LC < 1.56 (no
       SSL_CTX_set_client_hello_cb — JA4/JA4L capture and tls_deny are
       disabled there) */
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_core_srv_conf_t  **cscfp;
    ngx_http_xngin_srv_conf_t  *xscf;
    ngx_uint_t                  s, has_ssl;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    for (s = 0; s < cmcf->servers.nelts; s++) {
        xscf = cscfp[s]->ctx->srv_conf[ngx_http_xngin_module.ctx_index];
        if (xscf == NULL) {
            continue;
        }

#if (NGX_HTTP_SSL)
        {
            ngx_http_ssl_srv_conf_t  *sscf;

            sscf = cscfp[s]->ctx
                   ->srv_conf[ngx_http_ssl_module.ctx_index];
            has_ssl = (sscf != NULL && sscf->ssl.ctx != NULL);
        }
#else
        has_ssl = 0;
#endif

        /* h2_inspect on a cleartext-only server still tees the raw
           stream — only TLS listeners lose it on this build */
        if (xscf->tls_inspect == 1 || xscf->tls_deny != NULL
            || (has_ssl && xscf->h2_inspect == 1))
        {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "xngin: TLS fingerprinting directives "
                               "configured but "
#if (NGX_HTTP_SSL)
                               "the TLS library lacks "
                               "SSL_CTX_set_client_hello_cb (BoringSSL/"
                               "LibreSSL/AWS-LC < 1.56 or OpenSSL < "
                               "1.1.1) — "
#else
                               "nginx was built without "
                               "--with-http_ssl_module — "
#endif
                               "JA4/JA4L capture and xngin_tls_deny "
                               "are disabled%s",
                               (has_ssl && xscf->h2_inspect == 1)
                                   ? "; xngin_h2_inspect on TLS "
                                     "listeners is disabled (cleartext "
                                     "listeners still tee)"
                                   : "");
            break;
        }
    }

    return NGX_OK;
}


ngx_http_xngin_hello_t *
ngx_http_xngin_tls_hello(ngx_connection_t *c)
{
    return NULL;
}


void
ngx_http_xngin_ja4_ensure(ngx_connection_t *c, ngx_http_xngin_hello_t *h,
    ngx_uint_t want)
{
    /* no TLS capture on this build — nothing to compute */
}


#endif /* NGX_HTTP_SSL && SSL_CLIENT_HELLO_SUCCESS */
