#ifndef _NGX_HTTP_XNGIN_MODULE_H_INCLUDED_
#define _NGX_HTTP_XNGIN_MODULE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (NGX_SSL)
#include <ngx_event_openssl.h>
#endif

#define XNAP_VERSION 1

/* frame types */
#define XNAP_FRAME_ENGINE_HELLO 0x01
#define XNAP_FRAME_AGENT_HELLO  0x02
#define XNAP_FRAME_DISCON       0x03
#define XNAP_FRAME_NOTIFY       0x04
#define XNAP_FRAME_VERDICT      0x05
#define XNAP_FRAME_BODY         0x06
#define XNAP_FRAME_ABORT        0x07
#define XNAP_FRAME_PING         0x08
#define XNAP_FRAME_PONG         0x09
#define XNAP_FRAME_CONTROL      0x0A

/* CONTROL ops target these ban stores */
#define XNAP_BAN_IP             0
#define XNAP_BAN_JA4            1

/* held response content-encoding */
#define XNAP_DEC_NONE           0
#define XNAP_DEC_GZIP           1
#define XNAP_DEC_BR             2
#define XNAP_DEC_BAD            3   /* uninspectable: run fail policy */

/* value types */
#define XNAP_VT_NULL    0x00
#define XNAP_VT_TRUE    0x01
#define XNAP_VT_FALSE   0x02
#define XNAP_VT_INT32   0x03
#define XNAP_VT_INT64   0x04
#define XNAP_VT_UINT32  0x05
#define XNAP_VT_UINT64  0x06
#define XNAP_VT_IPV4    0x07
#define XNAP_VT_IPV6    0x08
#define XNAP_VT_STR     0x09
#define XNAP_VT_BIN     0x0A
#define XNAP_VT_KVL     0x0B
#define XNAP_VT_STRLIST 0x0C

/* generic stream flags */
#define XNAP_FL_FIN    0x01
#define XNAP_FL_ABORT  0x02

/* frame-specific flags */
#define XNAP_FL_NOTIFY_HAS_BODY (1 << 8)
#define XNAP_FL_NOTIFY_ASYNC    (1 << 9)
#define XNAP_FL_BODY_LAST       (1 << 8)
#define XNAP_FL_BODY_TRUNCATED  (1 << 9)

/* capabilities */
#define XNAP_CAP_BODY   0x01
#define XNAP_CAP_ASYNC  0x02
#define XNAP_CAP_VCACHE 0x04
#define XNAP_CAP_RESP   0x08
#define XNAP_CAP_PUSH   0x10

#define XNAP_DEFAULT_MAX_FRAME  16384
/* absolute ceiling on a frame we will emit: keeps the frame-len arithmetic
 * in ngx_http_xngin_conn_queue() far away from a size_t wrap */
#define XNAP_MAX_FRAME_HARD     (16 * 1024 * 1024)
#define XNAP_DEFAULT_MAX_STREAM 256
#define XNAP_STREAM_TABLE_CAP   512
#define XNAP_PKT_NCLASS         3   /* freelist size classes */
#define XNAP_RBUF_SIZE          65536
#define XNAP_MAX_PONG_MISSES    2
#define XNAP_RECONNECT_DELAY    1000

/* mTLS handshake bound for agent conns (SSL is client-side here) */
#define XNAP_SSL_HANDSHAKE_TIMEOUT  10000
#define XNAP_CONNECT_TIMEOUT        10000
#define XNAP_DRAIN_TIMEOUT          30000

/* verdict cache results */
#define XNAP_CACHE_DISABLED 0
#define XNAP_CACHE_MISS     1
#define XNAP_CACHE_HIT      2
#define XNAP_CACHE_BYPASS   3

/* ctx states */
#define XNAP_ST_NEW       0
#define XNAP_ST_SENT      1
#define XNAP_ST_DONE      2
#define XNAP_ST_TIMEDOUT  3
#define XNAP_ST_ABORTED   4

/* fail modes */
#define XNAP_FAIL_CLOSE 0
#define XNAP_FAIL_OPEN  1

/* modes */
#define XNAP_MODE_BLOCKING 0
#define XNAP_MODE_ASYNC    1

/* xngin_body_uninspectable: bodies exceeding the capture cap */
#define XNAP_BODYUNSPEC_DENY 0
#define XNAP_BODYUNSPEC_PASS 1

/* xngin_res_oversize: response bodies exceeding xngin_res_body_max */
#define XNAP_RESOVER_PASS 0
#define XNAP_RESOVER_FAIL 1

/* xngin_response off|on|async: async = tap (copy a prefix to the agent
   while the response streams on, never hold) */
#define XNAP_RESP_OFF   0
#define XNAP_RESP_ON    1
#define XNAP_RESP_ASYNC 2

/* the tap is best effort: a new tap is admitted only while the conn's
   send queue is at most
       max(XNAP_TAP_QUEUE_MIN, XNAP_TAP_QUEUE_WINDOWS * res_body_max)
   (res_body_max of the tapped location), so a slow agent sheds taps
   instead of building an unbounded backlog in the worker, and a
   larger window (e.g. 1m) still admits a few taps' worth of backlog.
   The conn's send-queue high-water mark (send_queue=, or its default)
   bounds every pick, taps included.  Admission is checked once per
   tap: taps already open keep queueing their window, so the queue may
   pass the limit by up to one window per open tap */
#define XNAP_TAP_QUEUE_MIN      (4 * 1024 * 1024)
#define XNAP_TAP_QUEUE_WINDOWS  8

/* a tap's stream holds a max-streams slot until LAST, and a client
   reading slowly paces the body filter: a tap still open after this
   long is ended with LAST|TRUNCATED (ms).  Fixed, not scaled with
   res_body_max: it bounds how long a slow client pins a slot — a 1m
   window needs a client reading >= ~100 KB/s to be copied in full */
#define XNAP_TAP_DEADLINE   10000

extern ngx_module_t ngx_http_xngin_module;

/* ---------- codec ---------- */

typedef struct {
    u_char      *start;
    u_char      *pos;
    u_char      *end;
    ngx_pool_t  *pool;
    unsigned     err:1;    /* sticky: any failed write poisons the wbuf —
                            a partially-written kv is corrupt payload,
                            never silently commit it */
} ngx_xnap_wbuf_t;

typedef struct {
    u_char  *pos;
    u_char  *end;
    unsigned err:1;
} ngx_xnap_rbuf_t;

typedef struct {
    u_char       type;
    int64_t      i;
    uint64_t     u;
    ngx_str_t    s;                 /* STR/BIN/IPV4/IPV6 bytes */
    u_char      *sub;               /* KVL / STRLIST raw payload */
    size_t       sub_len;
} ngx_xnap_val_t;

void       ngx_xnap_wbuf_init(ngx_xnap_wbuf_t *wb, ngx_pool_t *pool, size_t cap);
void       ngx_xnap_wbuf_init_fixed(ngx_xnap_wbuf_t *wb, u_char *start,
                u_char *end);
ngx_int_t  ngx_xnap_wbuf_u8(ngx_xnap_wbuf_t *wb, u_char b);
ngx_int_t  ngx_xnap_wbuf_bytes(ngx_xnap_wbuf_t *wb, const void *p, size_t n);
ngx_int_t  ngx_xnap_wbuf_varint(ngx_xnap_wbuf_t *wb, uint64_t v);
ngx_int_t  ngx_xnap_wbuf_svarint(ngx_xnap_wbuf_t *wb, int64_t v);
ngx_int_t  ngx_xnap_wbuf_kv_name(ngx_xnap_wbuf_t *wb, const char *name);
ngx_int_t  ngx_xnap_wbuf_kv_str(ngx_xnap_wbuf_t *wb, const char *name,
            const void *val, size_t len);
ngx_int_t  ngx_xnap_wbuf_kv_uint(ngx_xnap_wbuf_t *wb, const char *name,
            uint64_t v);
ngx_int_t  ngx_xnap_wbuf_kv_int(ngx_xnap_wbuf_t *wb, const char *name,
            int64_t v);
ngx_int_t  ngx_xnap_wbuf_kv_bool(ngx_xnap_wbuf_t *wb, const char *name,
            unsigned v);
ngx_int_t  ngx_xnap_wbuf_kv_ip(ngx_xnap_wbuf_t *wb, const char *name,
            struct sockaddr *sa);

uint64_t   ngx_xnap_rbuf_varint(ngx_xnap_rbuf_t *rb);
int64_t    ngx_xnap_rbuf_svarint(ngx_xnap_rbuf_t *rb);
ngx_int_t  ngx_xnap_rbuf_val(ngx_xnap_rbuf_t *rb, ngx_xnap_val_t *v);
ngx_int_t  ngx_xnap_rbuf_kv(ngx_xnap_rbuf_t *rb, ngx_str_t *name,
            ngx_xnap_val_t *v);
ngx_int_t  ngx_xnap_rbuf_strlist_next(ngx_xnap_rbuf_t *rb, ngx_str_t *s);

size_t     ngx_xnap_varint_len(uint64_t v);

/* ---------- structures ---------- */

typedef struct ngx_http_xngin_ctx_s   ngx_http_xngin_ctx_t;
typedef struct ngx_http_xngin_conn_s  ngx_http_xngin_conn_t;
typedef struct ngx_http_xngin_agent_s ngx_http_xngin_agent_t;
typedef struct ngx_http_xngin_group_s ngx_http_xngin_group_t;

typedef struct ngx_xnap_pkt_s {
    struct ngx_xnap_pkt_s *next;
    u_char                *pos;
    u_char                *last;
    u_char                *frame;    /* frame start — pos != frame means
                                        the head pkt is mid-write */
    size_t                 cap;      /* bytes allocated in data[] */
    size_t                 charge;   /* bytes charged to conn->out_mem */
    ngx_pool_t            *owner;    /* non-NULL: pos..last is borrowed
                                        memory owned by this pool and
                                        must be materialized before the
                                        pool dies (cap==0, never cached) */
    u_char                 data[];
} ngx_xnap_pkt_t;

typedef struct {
    uint64_t              id;
    ngx_http_xngin_ctx_t *ctx;
} ngx_xnap_stream_t;


struct ngx_http_xngin_conn_s {
    ngx_peer_connection_t   pc;
    ngx_http_xngin_agent_t *agent;
    ngx_http_xngin_conn_t  *next;

    ngx_event_t            *timer;      /* ping / reconnect timer */
    ngx_event_t             post_ev;    /* posted flush event (module-
                                           owned: outlives conn_close,
                                           unlike pc.connection->write) */

    ngx_xnap_stream_t      *streams;
    ngx_uint_t              streams_cap;
    ngx_uint_t              nstreams;
    uint64_t                next_sid;   /* odd ids */
    ngx_uint_t              max_streams;
    size_t                  max_frame;
    uint32_t                agent_caps;

    ngx_xnap_pkt_t         *out;
    ngx_xnap_pkt_t        **out_tail;
    size_t                  out_bytes;   /* bytes still owed to the wire */
    size_t                  out_mem;     /* allocated bytes held by out */
    ngx_uint_t              nborrowed;   /* queued pkts with owner set */
    ngx_msec_t              write_since; /* out went empty->non-empty */
    ngx_xnap_pkt_t         *free_pkts[XNAP_PKT_NCLASS];
    ngx_uint_t              nfree_pkts[XNAP_PKT_NCLASS];
    ngx_xnap_pkt_t         *free_ext;    /* cap==0 zero-copy descriptors */
    ngx_uint_t              nfree_ext;

    u_char                 *rbuf;
    u_char                 *rpos;
    u_char                 *rlast;
    u_char                 *sbuf;        /* TLS send-coalesce staging */

    ngx_msec_t              ping_sent_at;
    ngx_msec_t              last_rtt;
    ngx_uint_t              missed_pongs;

    struct sockaddr_storage bound;      /* sockaddr this conn dialed */
    socklen_t               bound_len;

    int64_t                 rx_us;      /* µs inside recv this read event */

    unsigned                ready:1;
    unsigned                hello_sent:1;
    unsigned                down:1;
    unsigned                ssl:1;        /* group requires TLS */
    unsigned                ssl_ready:1;  /* TLS handshake complete */
};

#define XNAP_MAX_ADDRS          8

struct ngx_http_xngin_agent_s {
    ngx_str_t                url_text;
    ngx_addr_t               addr;
    ngx_uint_t               weight;
    ngx_uint_t               max_streams;
    ngx_http_xngin_group_t  *group;
    ngx_http_xngin_conn_t   *conns;

    /* "server ... resolve": DNS set refreshed by the group timer */
    ngx_str_t                host;
    in_port_t                port;
    ngx_addr_t               addrs[XNAP_MAX_ADDRS];
    struct sockaddr_storage  ss[XNAP_MAX_ADDRS];
    ngx_uint_t               naddrs;
    ngx_uint_t               rr;         /* connect addr cursor */
    ngx_resolver_ctx_t      *rctx;       /* in-flight query */

    unsigned                 backup:1;   /* used only when primaries out */
    unsigned                 resolve:1;
    unsigned                 resolving:1;
};

struct ngx_http_xngin_group_s {
    ngx_str_t                name;
    ngx_array_t              agents;      /* ngx_http_xngin_agent_t */
    ngx_uint_t               keepalive;
    ngx_msec_t               ping_interval;
    ngx_uint_t               max_streams;
    size_t                   send_queue;  /* per-conn out_bytes high-water
                                             (0 = 4*max_frame*max_streams) */
    ngx_uint_t               shed;        /* async notifies dropped at the
                                             high-water mark */
    ngx_uint_t               tap_sent;    /* async response taps opened */
    ngx_uint_t               tap_trunc;   /* ... ended LAST|TRUNCATED: cut
                                             at res_body_max or at
                                             XNAP_TAP_DEADLINE */
    ngx_uint_t               tap_dropped; /* ... shed, never opened: no
                                             conn with the tap's caps
                                             (RESP+ASYNC, +BODY with a
                                             body), its send queue within
                                             the tap limit (see
                                             XNAP_TAP_QUEUE_MIN) and under
                                             half its streams; or NOTIFY
                                             encode failure */
    ngx_uint_t               bypassed;    /* requests skipped by
                                             xngin_bypass */

    ngx_http_complex_value_t *balance_cv; /* hash pick expr (NULL: least-
                                             loaded pick) */
    ngx_msec_t               resolve_interval; /* DNS refresh cadence */
    ngx_resolver_t          *resolver;    /* http-level resolver */
    ngx_event_t             *resolve_timer; /* per-worker refresh */
    unsigned                 has_resolve:1;

    /* mTLS transport (SPEC.md §1.1): engine is the TLS client */
    unsigned                 ssl_on:1;
    void                    *ssl;         /* ngx_ssl_t* client ctx (NULL=plain) */
    ngx_str_t                ssl_cert;    /* engine client cert (mTLS) */
    ngx_str_t                ssl_key;
    ngx_str_t                ssl_trusted; /* CA verifying agent certs */
    ngx_str_t                ssl_server_name; /* SNI + verify hostname */
};

typedef struct {
    ngx_str_t                name;
    ngx_str_t                value;
} ngx_http_xngin_var_t;

typedef struct {
    ngx_str_t                name;
    ngx_http_complex_value_t *cv;
} ngx_http_xngin_named_cv_t;

struct ngx_http_xngin_ctx_s {
    ngx_http_request_t       *r;
    ngx_http_xngin_conn_t    *conn;
    uint64_t                  stream_id;
    uint64_t                  frame_id;
    ngx_event_t              *timer;

    ngx_int_t                 status;     /* rc returned when resumed */
    ngx_uint_t                state;

    unsigned                  async:1;
    unsigned                  body_wait:1;
    unsigned                  body_read:1;
    unsigned                  body_track:1;    /* body read is ours:
                                                enforce body_max mid-read */
    unsigned                  body_capped:1;   /* body exceeded body_max:
                                                stream truncated / read
                                                refused at the cap */
    size_t                    body_seen;       /* body bytes observed by
                                                the request body filter */
    size_t                    body_fwd;        /* body bytes forwarded to
                                                the agent (pass-mode cap) */
    unsigned                  body_stream:1;   /* NOTIFY sent, BODY frames
                                                stream via the request
                                                body filter (req) or
                                                resp_collect (resp) */
    unsigned                  stream_failed:1; /* agent conn died while
                                                streaming; resolve in
                                                body_post/resp_collect */
    unsigned                  resp_body_done:1; /* upstream finished the
                                                response body */
    unsigned                  early_close:1;   /* terminal verdict while
                                                the upload is in flight:
                                                answer now, drop the body
                                                read, close the conn */
    unsigned                  terminal:1;      /* the module answers the
                                                request itself — finalize
                                                directly, never re-enter
                                                phases (access softening,
                                                try_files, mirror bypass) */
    unsigned                  in_handler:1;
    unsigned                  retried:1;
    unsigned                  dispatched:1;
    unsigned                  counted:1;   /* r->main->count ref held */
    ngx_uint_t                step;      /* chain position (lcf->steps) */
    ngx_array_t              *steps;     /* the lcf->steps this chain was
                                            dispatched under — a
                                            mismatch at verdict/timeout
                                            means the request moved off
                                            its xngin location
                                            (error_page redirect) */

    int64_t                   sent_at;    /* µs, from ngx_timeofday */
    int64_t                   agent_rtt;  /* µs */
    int64_t                   enc_us;     /* µs encode+queue (engine CPU) */
    int64_t                   sys_us;     /* µs inside send/recv calls */
    int64_t                   agent_us;   /* µs rtt not in engine recv */
    int64_t                   rx_us;      /* µs recv attributed to verdict */
    ngx_flag_t                cache_status;

    ngx_str_t                 action;     /* allow/deny/redirect string */
    int64_t                   score;
    ngx_str_t                 reason;
    ngx_str_t                 error;      /* "", timeout, down, proto */
    ngx_str_t                 agent_name; /* group server url ($xngin_agent) */
    ngx_array_t              *vars;       /* ngx_http_xngin_var_t */
    ngx_int_t                 deny_status;
    ngx_str_t                 deny_body;
    ngx_str_t                 deny_ctype;
    ngx_str_t                 cache_key_val; /* computed engine key */
    uint32_t                  cache_ttl;

    ngx_str_t                 request_id; /* shared NOTIFY correlation id */
    ngx_str_t                 ja4h;       /* request-scoped JA4H pair,
                                             computed once per request */
    ngx_str_t                 ja4h_raw;
    unsigned                  ja4h_done:1;

    /* verdict-time mutations */
    ngx_str_t                 req_body;
    ngx_str_t                 res_body;
    ngx_array_t              *res_hdr_set;   /* ngx_http_xngin_var_t */
    ngx_array_t              *res_hdr_unset; /* ngx_str_t */
    ngx_str_t                 dec_name;      /* content-encoding seen */

    unsigned                  req_body_set:1;
    unsigned                  res_body_set:1;
    unsigned                  res_done:1;    /* replacement body emitted */
    unsigned                  entity_scrubbed:1; /* upstream representation
                                            headers already dropped for a
                                            module-generated body */

    /* streamed replacement: verdict asked for BODY frames back on the
       same stream; the agent streams the new body and terminates with
       FL_BODY_LAST.  Applies to both req_body and res_body. */
    unsigned                  repl_wait:1;   /* awaiting agent BODY frames */
    ngx_chain_t              *repl;
    ngx_chain_t             **repl_tail;
    size_t                    repl_len;

    /* held upstream response is compressed: agent gets the inflated
       copy, the client gets the original wire bytes */
    unsigned                  decompress;    /* XNAP_DEC_* */
    void                     *dec;           /* incremental decoder
                                                (ngx_http_xngin_dec_t) */
    size_t                    dec_len;       /* inflated bytes emitted */

    /* http-response round-trip (see ngx_http_xngin_resp.c) */
    unsigned                  is_resp:1;     /* this ctx is a resp stream */
    unsigned                  resp_hold:1;   /* headers held for verdict */
    unsigned                  resp_pass:1;   /* cap exceeded: passthrough */
    unsigned                  resp_sent:1;   /* output released */
    unsigned                  resp_counted:1;/* hold's r->main->count ref */
    unsigned                  own_resp:1;    /* module generated this
                                                response — never inspect */
    unsigned                  tap:1;         /* resp ctx is an async tap */
    unsigned                  tap_done:1;    /* tap sent LAST (or gave up) */
    size_t                    tap_len;       /* bytes copied to the agent */
    ngx_xnap_pkt_t           *tap_pkt;       /* BODY frame being filled
                                                across body-filter calls
                                                (malloc'd, not queued) */
    size_t                    tap_fill;      /* ... payload bytes in it */
    size_t                    tap_pcap;      /* ... its payload capacity */
    ngx_http_xngin_ctx_t     *parent;        /* req ctx, when is_resp */
    ngx_http_xngin_ctx_t     *resp_ctx;      /* resp ctx, when !is_resp */
    ngx_chain_t              *resp_held;
    ngx_chain_t             **resp_held_tail;
    size_t                    resp_held_len;
};

typedef struct {
    ngx_array_t              *groups;     /* ngx_http_xngin_group_t */
    ngx_shm_zone_t           *cache_zone;
    ngx_shm_zone_t           *ban_zone;
    unsigned                  timing:1;   /* a $xngin_*_us var is
                                             configured → measure */
} ngx_http_xngin_main_conf_t;

typedef struct {
    ngx_flag_t                tls_inspect;
    ngx_flag_t                h2_inspect;
    ngx_flag_t                tcp_inspect;
    ngx_array_t              *tls_deny;   /* ngx_str_t, JA4 fingerprints */
} ngx_http_xngin_srv_conf_t;

typedef struct {
    ngx_str_t                 ch_raw;    /* raw ClientHello handshake msg */
    uint16_t                  rec_ver;   /* record-layer version of the CH
                                            record (JA4 "Protocol Version") */
    ngx_str_t                 ja4;       /* 36-char JA4 fingerprint */
    ngx_str_t                 ja4one;    /* JA4one: JA4 minus the
                                            "dynamic" extensions
                                            (psk, padding) */
    ngx_str_t                 quic_tp;   /* raw QUIC transport params ext */
    ngx_str_t                 quic_tps;  /* ordered param-id list */
    int64_t                   ts_ch_us;  /* ClientHello arrival, µs (JA4L) */
    ngx_str_t                 ja4l;      /* "rtt/2_ttl" from CH→Finished */
    void                     *ja4_parse; /* ngx_http_xngin_ja4_parse_t:
                                            parse-once state shared by
                                            the lazy ja4/ja4one emits */
    ngx_uint_t                fp_skip;   /* XFP_SKIP_* — asked-for fps
                                            that couldn't be produced */
    unsigned                  tlsfp:1;   /* hello was captured for
                                            xngin_tls_inspect */
    unsigned                  h2fp:1;    /* conn wants the h2 recv tee */
} ngx_http_xngin_hello_t;

/* fp-skipped bits: fingerprints the operator asked for (inspect
   directive on) that the engine could not produce — emitted as the
   `fp-skipped` NOTIFY field so the agent can tell "absent" from
   "skipped" */
#define XFP_SKIP_CH       0x01   /* ch-raw (and ja4): CH over capture cap,
                                    or msg cb shadowed (QUIC compat) */
#define XFP_SKIP_JA4      0x02   /* ja4/ja4one: no ch_raw to parse */
#define XFP_SKIP_JA4L     0x04   /* ja4l: Finished hook shadowed */
#define XFP_SKIP_QUIC_TP  0x08   /* quic-tp/quic-tps: CH unavailable */

/* want-mask bits for ngx_http_xngin_ja4_ensure: which fingerprints to
   emit on first read (parse is shared; emit is per-fingerprint) */
#define XNAP_JA4_JA4      0x01
#define XNAP_JA4_JA4ONE   0x02

/* one leg of a sequential group chain: `xngin_group name [params]` */
typedef struct {
    ngx_str_t                 group_name;
    ngx_http_xngin_group_t   *group;
    ngx_msec_t                timeout;   /* NGX_CONF_UNSET_MSEC: inherit */
    ngx_uint_t                fail;      /* NGX_CONF_UNSET_UINT: inherit */
    ngx_uint_t                mode;      /* NGX_CONF_UNSET_UINT: inherit */
} ngx_http_xngin_step_t;

typedef struct {
    ngx_flag_t                enable;
    ngx_str_t                 group_name;
    ngx_http_xngin_group_t   *group;
    ngx_array_t              *steps;       /* ngx_http_xngin_step_t */
    ngx_array_t              *groups;      /* ngx_http_xngin_group_t* —
                                              every group the steps can
                                              reach; scopes CONTROL bans */
    ngx_str_t                 response_group_name;
    ngx_http_xngin_group_t   *response_group;
    ngx_uint_t                mode;
    ngx_msec_t                timeout;
    ngx_uint_t                fail;
    ngx_flag_t                body_inspect;
    size_t                    body_max;
    ngx_uint_t                body_uninspect;  /* XNAP_BODYUNSPEC_* */
    ngx_flag_t                body_replace;
    ngx_flag_t                upload_drain;
    ngx_uint_t                response;      /* XNAP_RESP_* */
    ngx_array_t              *res_types_keys;
    ngx_hash_t                res_types;
    ngx_flag_t                res_types_set; /* xngin_response_types given
                                                at this level or above */
    ngx_array_t              *bypass;        /* complex values */
    size_t                    res_body_max;
    ngx_uint_t                res_oversize;  /* XNAP_RESOVER_* */
    ngx_http_complex_value_t *cache_key;   /* engine-side cache key tpl */
    ngx_array_t              *vars;        /* ngx_http_xngin_named_cv_t */
    ngx_array_t              *hdr_include; /* ngx_str_t (lowercase) */
    ngx_array_t              *hdr_exclude; /* ngx_str_t (lowercase) */
    ngx_flag_t                internal_req; /* consult agent on internal
                                               redirects/subrequests */
} ngx_http_xngin_loc_conf_t;

typedef struct {
    ngx_rbtree_t              rbtree;
    ngx_rbtree_node_t         sentinel;
    ngx_queue_t               queue;
    ngx_uint_t                nhit;
    ngx_uint_t                nmiss;
    ngx_uint_t                nentries;
    ngx_uint_t                sweep_ctr;  /* expire-call count → periodic
                                             full-queue sweep */
    uintptr_t                 tag;        /* kind marker, verified on
                                             inherited-zone reuse */
} ngx_http_xngin_cache_shctx_t;

/* ---------- conn layer ---------- */

ngx_int_t   ngx_http_xngin_conn_init_worker(ngx_http_xngin_main_conf_t *mmcf,
                ngx_cycle_t *cycle);
void        ngx_http_xngin_conn_free_worker(ngx_http_xngin_main_conf_t *mmcf,
                ngx_cycle_t *cycle);
ngx_http_xngin_conn_t *ngx_http_xngin_conn_pick(ngx_http_xngin_group_t *g);
ngx_http_xngin_conn_t *ngx_http_xngin_conn_pick_caps(
                ngx_http_xngin_group_t *g, uint32_t caps);
ngx_http_xngin_conn_t *ngx_http_xngin_pick(ngx_http_xngin_group_t *g,
                uint32_t caps, ngx_http_request_t *r, size_t tap_qmax);
/* headroom reserved in every pkt for the frame-length varint + frame
   header fields (flen varint ≤9, type 1, flags 4, sid varint ≤9,
   fid varint ≤9) */
#define XNAP_PKT_HEADROOM       32

ngx_int_t   ngx_http_xngin_conn_send(ngx_http_xngin_conn_t *c, u_char type,
                uint32_t flags, uint64_t sid, uint64_t fid,
                u_char *payload, size_t len);

/* queue-only variant: caller must end the batch with conn_flush_conn()
   or conn_post() */
ngx_int_t   ngx_http_xngin_conn_queue(ngx_http_xngin_conn_t *c, u_char type,
                uint32_t flags, uint64_t sid, uint64_t fid,
                u_char *payload, size_t len);

/* head-of-queue variant for conn-scoped control frames (PING): inserted
   behind any partially-written head pkt, never inside a frame */
ngx_int_t   ngx_http_xngin_conn_queue_head(ngx_http_xngin_conn_t *c,
                u_char type, uint32_t flags, uint64_t sid, uint64_t fid,
                u_char *payload, size_t len);

/* zero-copy variant: payload is borrowed memory owned by `owner` (a
   request pool); queued pkts are materialized into owned copies by
   conn_materialize() before that pool can die */
ngx_int_t   ngx_http_xngin_conn_queue_ref(ngx_http_xngin_conn_t *c,
                u_char type, uint32_t flags, uint64_t sid, uint64_t fid,
                u_char *payload, size_t len, ngx_pool_t *owner);
void        ngx_http_xngin_conn_materialize(ngx_http_xngin_conn_t *c,
                ngx_pool_t *owner);
void        ngx_http_xngin_group_materialize(ngx_http_xngin_group_t *g,
                ngx_pool_t *owner);

/* total borrowed pkts queued across all conns — request cleanup skips
   the whole materialize sweep when this is 0 (the common case) */
extern ngx_atomic_uint_t  ngx_http_xngin_borrowed_pkts;

/* BODY payload per frame: max_frame less slack for the frame header */
static ngx_inline size_t
ngx_http_xngin_chunk_max(ngx_http_xngin_conn_t *c)
{
    return (c->max_frame > 64) ? c->max_frame - 32 : c->max_frame;
}

/* encode-in-place: reserve `cap` payload bytes in a fresh pkt; the
   returned pkt's data[] starts XNAP_PKT_HEADROOM before the write ptr.
   Commit finishes the frame header in place and queues the pkt. */
u_char     *ngx_http_xngin_conn_pkt_reserve(ngx_http_xngin_conn_t *c,
                size_t cap, ngx_xnap_pkt_t **pkt_out);
ngx_int_t   ngx_http_xngin_conn_pkt_commit(ngx_http_xngin_conn_t *c,
                ngx_xnap_pkt_t *pkt, u_char type, uint32_t flags,
                uint64_t sid, uint64_t fid, size_t payload_len);

void        ngx_http_xngin_conn_flush_conn(ngx_http_xngin_conn_t *c);
void        ngx_http_xngin_conn_post(ngx_http_xngin_conn_t *c);
void        ngx_http_xngin_pkt_discard(ngx_http_xngin_conn_t *c,
                ngx_xnap_pkt_t *pkt);
void        ngx_http_xngin_stream_add(ngx_http_xngin_conn_t *c, uint64_t sid,
                ngx_http_xngin_ctx_t *ctx);
ngx_http_xngin_ctx_t *ngx_http_xngin_stream_find(ngx_http_xngin_conn_t *c,
                uint64_t sid);
void        ngx_http_xngin_stream_del(ngx_http_xngin_conn_t *c, uint64_t sid);

/* ---------- request layer ---------- */

ngx_int_t   ngx_http_xngin_dispatch(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_advance(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx,
                ngx_http_xngin_loc_conf_t *lcf);
void        ngx_http_xngin_ctx_abort(ngx_http_xngin_ctx_t *ctx);
ngx_http_xngin_ctx_t *ngx_http_xngin_ctx_new(ngx_http_request_t *r);
void        ngx_http_xngin_persist_save(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_timeout(ngx_event_t *ev);
void        ngx_http_xngin_hdr_unset(ngx_http_request_t *r,
                                           ngx_str_t *name);
ngx_int_t   ngx_http_xngin_verdict(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint64_t sid,
                u_char *payload, size_t len);
ngx_msec_t  ngx_http_xngin_step_timeout(ngx_http_xngin_loc_conf_t *lcf,
                ngx_http_xngin_ctx_t *ctx);
ngx_uint_t  ngx_http_xngin_step_fail(ngx_http_xngin_loc_conf_t *lcf,
                ngx_http_xngin_ctx_t *ctx);
ngx_uint_t  ngx_http_xngin_step_mode(ngx_http_xngin_loc_conf_t *lcf,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_build_notify(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_xnap_wbuf_t *wb,
                unsigned slim);
ngx_int_t   ngx_http_xngin_frame_fits(ngx_http_xngin_conn_t *conn,
                uint64_t sid, uint64_t fid, size_t payload_len);
size_t      ngx_http_xngin_notify_bound(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
unsigned    ngx_http_xngin_hdr_pass(ngx_http_xngin_loc_conf_t *lcf,
                ngx_str_t *key);
ngx_int_t   ngx_http_xngin_emit_headers(ngx_xnap_wbuf_t *wb,
                const char *kvl_name, ngx_list_t *list,
                ngx_http_xngin_loc_conf_t *lcf, unsigned resp);
ngx_int_t   ngx_http_xngin_emit_vars(ngx_http_request_t *r,
                ngx_xnap_wbuf_t *wb, ngx_http_xngin_loc_conf_t *lcf);
ngx_int_t   ngx_http_xngin_send_body(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_req_ja4h(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_apply_req_body(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_deny_content(ngx_http_request_t *r);
void        ngx_http_xngin_parse_vars(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, u_char *data, size_t len);
void        ngx_http_xngin_parse_res_hdr_set(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, u_char *data, size_t len);
void        ngx_http_xngin_parse_res_hdr_unset(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, u_char *data, size_t len,
                uint64_t count);
ngx_int_t   ngx_http_xngin_hdr_sane(ngx_str_t *name, ngx_str_t *value);

/* ---------- response layer ---------- */

void        ngx_http_xngin_filters_init(void);
void        ngx_http_xngin_stream_filter_init(void);
ngx_int_t   ngx_http_xngin_res_hdr_apply(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_header_filter(ngx_http_request_t *r);
ngx_int_t   ngx_http_xngin_body_filter(ngx_http_request_t *r,
                ngx_chain_t *in);
ngx_int_t   ngx_http_xngin_resp_verdict(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint64_t sid,
                u_char *payload, size_t len);
void        ngx_http_xngin_resp_conn_failed(ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_resp_release(ngx_http_xngin_ctx_t *ctx,
                ngx_chain_t *body);
void        ngx_http_xngin_resp_finish(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_resp_abort(ngx_http_xngin_ctx_t *ctx);

/* ---------- tls ---------- */

ngx_int_t   ngx_http_xngin_tls_init(ngx_conf_t *cf);
ngx_http_xngin_hello_t *ngx_http_xngin_tls_hello(ngx_connection_t *c);
void        ngx_http_xngin_ja4_ensure(ngx_connection_t *c,
                ngx_http_xngin_hello_t *h, ngx_uint_t want);

/* ---------- h2/h3 fingerprint ---------- */

ngx_int_t   ngx_http_xngin_h2fp_init(ngx_cycle_t *cycle);
void        ngx_http_xngin_h2fp_attach(ngx_connection_t *c);
void        ngx_http_xngin_h2fp_ssl_hook(ngx_connection_t *c);
ngx_str_t  *ngx_http_xngin_h2fp_get(ngx_connection_t *c);
ngx_str_t  *ngx_http_xngin_h3fp_get(ngx_connection_t *c);
ngx_uint_t  ngx_http_xngin_h2fp_skipped(ngx_connection_t *c);
ngx_uint_t  ngx_http_xngin_h3fp_skipped(ngx_connection_t *c);

/* ---------- fingerprints (ja4h.c / ja4t.c / h2fp.c) ---------- */

ngx_int_t   ngx_http_xngin_ja4h(ngx_http_request_t *r, ngx_str_t *fp,
                ngx_str_t *raw);
ngx_int_t   ngx_http_xngin_ja4t_parse(u_char *pkt, size_t len,
                ngx_pool_t *pool, ngx_str_t *out);
ngx_str_t  *ngx_http_xngin_ja4t_get(ngx_connection_t *c);
ngx_int_t   ngx_http_xngin_syn_ttl(ngx_connection_t *c);

/* ---------- cache ---------- */

ngx_int_t   ngx_http_xngin_cache_lookup(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_str_t *key,
                ngx_str_t *group, ngx_int_t *out_status);
void        ngx_http_xngin_cache_store(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_str_t *key, uint32_t ttl,
                ngx_str_t *group);
void        ngx_http_xngin_cache_drop(ngx_http_xngin_main_conf_t *mmcf,
                ngx_str_t *key, ngx_str_t *group);

/* ---------- ban store + CONTROL ---------- */

ngx_int_t   ngx_http_xngin_ban_zone_init(ngx_shm_zone_t *shm_zone,
                void *data);
void        ngx_http_xngin_ban_add(ngx_http_xngin_main_conf_t *mmcf,
                ngx_uint_t kind, ngx_str_t *key, uint64_t ttl,
                ngx_http_xngin_group_t *group);
ngx_int_t   ngx_http_xngin_ban_check(ngx_http_xngin_main_conf_t *mmcf,
                ngx_uint_t kind, ngx_str_t *key, ngx_array_t *groups);
ngx_int_t   ngx_http_xngin_control(ngx_http_xngin_conn_t *c,
                u_char *payload, size_t len);

/* ---------- streamed replacement / decompress ---------- */

ngx_int_t   ngx_http_xngin_repl_body(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint32_t flags,
                u_char *payload, size_t len);
ngx_int_t   ngx_http_xngin_inflate(ngx_http_request_t *r,
                ngx_chain_t *in, ngx_str_t *out, unsigned enc,
                size_t cap);

/* incremental decode for a streamed held body: dec_new builds the
   state (pool-lifetime, zlib/brotli handle freed by pool cleanup);
   dec_feed consumes compressed input and hands each produced
   plaintext chunk to emit() in a fresh pool buffer */
void       *ngx_http_xngin_dec_new(ngx_http_request_t *r, unsigned enc);
ngx_int_t   ngx_http_xngin_dec_feed(void *dec, ngx_http_request_t *r,
                const u_char *in, size_t in_len, unsigned last,
                ngx_int_t (*emit)(void *data, u_char *p, size_t n),
                void *edata, size_t cap, size_t *total);
void        ngx_http_xngin_req_repl_done(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_resp_repl_done(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_fail(ngx_http_xngin_ctx_t *ctx,
                const char *err);
ngx_int_t   ngx_http_xngin_resp_fail(ngx_http_xngin_ctx_t *ctx,
                const char *err);
ngx_int_t   ngx_http_xngin_cache_zone_init(ngx_shm_zone_t *shm_zone,
                void *data);

/* ---------- status endpoint ---------- */

ngx_int_t   ngx_http_xngin_status_handler(ngx_http_request_t *r);

/* ---------- module glue ---------- */

extern ngx_str_t ngx_http_xngin_uri_arg_sep;
void ngx_http_xngin_resume(ngx_http_request_t *r, ngx_int_t status);
ngx_uint_t  ngx_http_xngin_redirected_own_resp(ngx_http_request_t *r);

/* wall-clock µs for agent-RTT measurement (cached time quantizes) */
static ngx_inline int64_t
ngx_http_xngin_now_us(void)
{
    struct timeval tv;
    ngx_gettimeofday(&tv);
    return (int64_t) tv.tv_sec * 1000000 + tv.tv_usec;
}

/* gated variant: the ~7 clock reads per inspected request only pay
   when a $xngin_*_us var is actually configured (mmcf->timing).
   Pair "if (t0)" before accumulating; a zero t0 means skip. */
static ngx_inline int64_t
ngx_http_xngin_t0(void)
{
    ngx_http_xngin_main_conf_t *mmcf;

    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);
    if (mmcf == NULL || !mmcf->timing) {
        return 0;
    }
    return ngx_http_xngin_now_us();
}

/* pool-alloc + copy into an ngx_str_t; len=0 + NGX_ERROR on OOM —
   verdict parsers must never memcpy into an unchecked ngx_pnalloc */
static ngx_inline ngx_int_t
ngx_http_xngin_pool_copy(ngx_pool_t *pool, ngx_str_t *dst,
    u_char *src, size_t len)
{
    dst->data = ngx_pnalloc(pool, len);
    if (dst->data == NULL) {
        dst->len = 0;
        return NGX_ERROR;
    }
    ngx_memcpy(dst->data, src, len);
    dst->len = len;
    return NGX_OK;
}

/* QUIC varint: 2-bit length prefix; (uint64_t)-1 on truncation */
static ngx_inline uint64_t
ngx_http_xngin_qvarint(u_char **pp, u_char *end)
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

#endif /* _NGX_HTTP_XNGIN_MODULE_H_INCLUDED_ */
