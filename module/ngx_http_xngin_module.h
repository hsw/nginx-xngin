#ifndef _NGX_HTTP_XNGIN_MODULE_H_INCLUDED_
#define _NGX_HTTP_XNGIN_MODULE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* the nginx API level the code targets: freenginx keeps its own
   version numbers and stays at the nginx API it forked from (1.25.x) */
#if (defined freenginx)
#define XNGIN_NGX_API  1025005
#else
#define XNGIN_NGX_API  nginx_version
#endif

/* ngx_http_post_request() queues a request that is already queued once
   more, and a finished active subrequest keeps its write handler:
   nginx before 1.31.3 and freenginx.  Angie 1.12 has the 1.31.3 fix */
#if (!defined angie_version && XNGIN_NGX_API < 1031003)
#define XNGIN_POST_REQUEST_DUPS  1
#else
#define XNGIN_POST_REQUEST_DUPS  0
#endif

/* the element count of an array */
#define XNAP_NELTS(a)  (sizeof(a) / sizeof((a)[0]))

/* a resolver with configured servers: nginx keeps them in an array,
   Angie in a linked list.  Angie gives a location without `resolver`
   one built from the literal `conf`, which reads /etc/resolv.conf: its
   only server in the list is the 127.0.0.1:53 fallback, then both the
   head and last_conf_connection.  That one does not count, as nginx's
   empty implicit resolver does not; a resolver with inline servers or
   `conf=` naming another file does.  A bare `resolver conf;` (or
   `conf=/etc/resolv.conf`) has the implicit one's shape and counts as
   none */
#if (defined angie_version)
#define XNGIN_ANGIE_RESOLV_CONF  "/etc/resolv.conf"
#define ngx_http_xngin_resolver_set(rs)                                      \
    ((rs) && (rs)->connections != NULL                                       \
     && ((rs)->resolv_conf.len == 0                                          \
         || (rs)->connections != (rs)->last_conf_connection                  \
         || (rs)->resolv_conf.len != sizeof(XNGIN_ANGIE_RESOLV_CONF) - 1     \
         || ngx_strncmp((rs)->resolv_conf.data, XNGIN_ANGIE_RESOLV_CONF,     \
                        sizeof(XNGIN_ANGIE_RESOLV_CONF) - 1) != 0))
#else
#define ngx_http_xngin_resolver_set(rs)  ((rs) && (rs)->connections.nelts)
#endif

/* the location tree and location lists: nginx points at the core loc
   conf, Angie at a ngx_http_core_loc_t that holds it */
#if (defined angie_version)
typedef ngx_http_core_loc_t  ngx_http_xngin_loc_t;
#define ngx_http_xngin_loc_clcf(l)  ((l) ? (l)->conf : NULL)
#else
typedef ngx_http_core_loc_conf_t  ngx_http_xngin_loc_t;
#define ngx_http_xngin_loc_clcf(l)  (l)
#endif

#if (NGX_SSL)
#include <ngx_event_openssl.h>
#endif


/*
 * Fault hook, for tests of failure paths.  Compiled in only by
 * -DXNGIN_FAULT (the coverage and ASan CI lanes): otherwise
 * XNGIN_FAULT_HIT() is 0 and nothing of the hook is left in the .so.
 *
 *     XNGIN_FAULT=<site>[@<frame>]:<n>[,...]
 *
 * in the environment (nginx.conf needs `env XNGIN_FAULT;`), read once
 * per worker at init_process.  An entry counts the hits of its site in
 * that worker and fires at the n-th one only (n >= 1); entries of one
 * site count independently, so "conn_queue:1,conn_queue:2" fails the
 * first two, and two entries that match one hit both fire.  Every
 * fired entry logs "xngin: fault <site> injected" at WARN: a test
 * asserts the line, or a fault that never fired passes.  An invalid
 * entry (an empty one too: ",," or a trailing comma) and every entry
 * past the 8th in the list, valid or not, is logged at ALERT and
 * ignored.  Sites:
 *
 *   pkt_reserve        conn_pkt_reserve() returns NULL: the encode-in-
 *                      place pkt of a request or response NOTIFY
 *   conn_queue         conn_queue() returns NGX_ERROR, as on a failed
 *                      pkt allocation.  Only stream frames count (sid
 *                      not 0): ENGINE_HELLO and PONG never consume a
 *                      hit (PING is queued by conn_queue_head, no
 *                      site).  "@<frame>" counts one frame type only:
 *                      notify, body or abort, or tap-body, tap-abort
 *                      for a response tap's frames.  Frames queued by
 *                      conn_pkt_commit (a NOTIFY's fast path, a tap's
 *                      filled BODY) or conn_queue_ref never get here
 *   conn_queue_ref     conn_queue_ref() returns NGX_ERROR, as on a
 *                      failed pkt allocation: the zero-copy BODY data
 *                      frames of a request body read into one buffer
 *                      and of a held response.  Stream frames only;
 *                      "@<frame>" as for conn_queue.  An empty frame
 *                      goes to conn_queue and counts there
 *   cache_tail         cache_lookup() gets no memory for its copy of
 *                      an entry whose reason, body and header ops are
 *                      over 512 bytes.  A deny fails closed with 500
 *   head_trim          head_trim()'s allocations fail, as on a full
 *                      pool: an over-cap request NOTIFY under
 *                      xngin_head_uninspectable trim, once it has
 *                      candidates to drop
 *   hdr_edit           hdr_set()'s or hdr_unset()'s allocations fail:
 *                      a request verdict's hdr-set or hdr-unset, one
 *                      hit per entry that passed the name and value
 *                      checks (an hdr-unset one only when the request
 *                      has the header; the Range removal of a held
 *                      response counts as one too)
 *   materialize        ctx_materialize() gets no memory for the copy of
 *                      a zero-copy BODY pkt whose request ends before
 *                      it is sent; the conn it is queued on is reset.
 *                      A hit per copy, the pkt queued last first; what
 *                      the request has left on a conn that is reset is
 *                      dropped without one
 *   h2fp_block         hblk_add() fails: a non-empty fragment of a first
 *                      HTTP/2 header block split into CONTINUATION
 *                      frames, a hit each; the connection has no
 *                      h2-fp and fp-skipped lists it
 *   resp_cond          the conditions of the xngin_group and the
 *                      xngin_response_group lines: one hit for the copy
 *                      of the variables made before the first condition
 *                      of a request or a response, then one per
 *                      condition evaluated.  Without the copy no
 *                      condition is evaluated, all of them fail
 *   resp_state         no memory for the module's state of a response: a
 *                      hit for the request's ctx where the header
 *                      filter of a location that may hold makes one (no
 *                      request step ran, such as before a `return`),
 *                      then one for the ctx of the response's stream (a
 *                      hold, a tap, the fail policy's answer).  A
 *                      response that would be held, or answered by the
 *                      fail policy, passes under the line's fail=open;
 *                      close ends the request.  A response that would
 *                      be tapped passes without a tap.  One that goes to
 *                      several taps has a hit for the list of the lines
 *                      after the first (a failure leaves the first tap
 *                      only), then one for each tap's stream (a failure
 *                      leaves out that tap)
 *   tap_hook           no memory for the hook at the upstream input that
 *                      feeds a response's taps, a hit per response that
 *                      would have one: the body filter feeds all its
 *                      taps instead
 *   req_steps          no memory for the list of the xngin_group lines
 *                      that match a request, in a location where one has
 *                      if= or break: a hit when the first line matches.
 *                      The request is answered 500
 */
#if (XNGIN_FAULT)

/* site indexes: ngx_http_xngin_fault_sites[] (module.c) names each */
#define XNGIN_FAULT_PKT_RESERVE        0
#define XNGIN_FAULT_CONN_QUEUE         1
#define XNGIN_FAULT_CONN_QUEUE_REF     2
#define XNGIN_FAULT_CACHE_TAIL         3
#define XNGIN_FAULT_HEAD_TRIM          4
#define XNGIN_FAULT_HDR_EDIT           5
#define XNGIN_FAULT_MATERIALIZE        6
#define XNGIN_FAULT_H2FP_BLOCK         7
#define XNGIN_FAULT_RESP_COND          8
#define XNGIN_FAULT_RESP_STATE         9
#define XNGIN_FAULT_TAP_HOOK           10
#define XNGIN_FAULT_REQ_STEPS          11

#define XNGIN_FAULT_HIT(site, frame)                                         \
    ngx_http_xngin_fault_hit(XNGIN_FAULT_ ## site, frame)

ngx_uint_t ngx_http_xngin_fault_hit(ngx_uint_t site, ngx_uint_t frame);

#else

#define XNGIN_FAULT_HIT(site, frame)  0

#endif


#define XNAP_VERSION 2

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

/* a frame of an async response tap, queued behind request frames:
   or'ed into the type passed to conn_queue, conn_send or
   conn_pkt_commit, which strip it (the other queue functions don't) */
#define XNAP_FRAME_TAP          0x80

/* CONTROL ops target these ban stores */
#define XNAP_BAN_IP             0
#define XNAP_BAN_JA4            1
#define XNAP_BAN_KINDS          2

/* xngin_ip_bans / xngin_ja4_bans: where a kind's bans live */
#define XNGIN_BANS_UNSET        0
#define XNGIN_BANS_OFF          1
#define XNGIN_BANS_LOCAL        2       /* per worker, capped count */
#define XNGIN_BANS_SHARED       3       /* shm zone */

/* which directive set a kind: the alias excludes the others */
#define XNGIN_BANS_BY_KIND      1       /* xngin_ip_bans/xngin_ja4_bans */
#define XNGIN_BANS_BY_ALIAS     2       /* xngin_ban_zone */

#define XNGIN_BANS_LOCAL_CAP    1024    /* local: default count */
#define XNGIN_BANS_LOCAL_MAX    1048576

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

/* tags above the last known type are reserved for later ones, framed
   as STR/BIN (SPEC §2.2): a decoder steps over the value */
#define XNAP_VT_RESERVED(t)  ((t) > XNAP_VT_STRLIST)

/* a string field (STR or BIN; v.s also carries IPV4/IPV6/KVL bytes),
   an unsigned one (v.u also carries a STRLIST's item count) and a
   signed one (v.i: 0 for every other type) */
#define XNAP_VT_STRING(t)    ((t) == XNAP_VT_STR || (t) == XNAP_VT_BIN)
#define XNAP_VT_UINT(t)      ((t) == XNAP_VT_UINT32 || (t) == XNAP_VT_UINT64)
#define XNAP_VT_INT(t)       ((t) == XNAP_VT_INT32 || (t) == XNAP_VT_INT64)

/* generic stream flags */
#define XNAP_FL_FIN    0x01
#define XNAP_FL_ABORT  0x02

/* frame-specific flags */
#define XNAP_FL_NOTIFY_HAS_BODY  (1 << 8)
#define XNAP_FL_NOTIFY_ASYNC     (1 << 9)
/* BODY is the upstream body from byte 0, not the client's Range window */
#define XNAP_FL_NOTIFY_FULL_BODY (1 << 10)
#define XNAP_FL_BODY_LAST        (1 << 8)
#define XNAP_FL_BODY_TRUNCATED   (1 << 9)

/* capabilities */
#define XNAP_CAP_BODY   0x01
#define XNAP_CAP_ASYNC  0x02
#define XNAP_CAP_VCACHE 0x04
#define XNAP_CAP_RESP   0x08
#define XNAP_CAP_PUSH   0x10

#define XNAP_DEFAULT_MAX_FRAME  16384
/* deepest KVL nesting in an agent frame (SPEC §3.2); a payload's KVL
   value is level 1 */
#define XNAP_MAX_KVL_DEPTH      32
/* smallest max-frame-size an AGENT_HELLO may set: a NOTIFY with no
 * request headers is ~240 bytes, so this leaves room for a few */
#define XNAP_MIN_MAX_FRAME      1024
/* absolute ceiling on a frame we will emit: keeps the frame-len arithmetic
 * in ngx_http_xngin_conn_queue() far away from a size_t wrap */
#define XNAP_MAX_FRAME_HARD     (16 * 1024 * 1024)
#define XNAP_DEFAULT_MAX_STREAM 4096
/* max_streams bound; each conn's stream table is the next power of two
   >= 2 x its max_streams (16 B a slot: 2 MiB at this bound) */
#define XNAP_MAX_STREAMS        65536
/* longest xngin_group name: the verdict cache and the ban store keep it
   with each entry */
#define XNGIN_GROUP_NAME_MAX    256
/* default send_queue: 4 x max_frame x max_streams, at most this (the
   value at 512 streams and 16 KiB frames): it bounds what a stalled
   agent costs, it is no reservation per stream */
#define XNAP_SEND_QUEUE_DEFAULT_MAX  ((size_t) 32 * 1024 * 1024)
#define XNAP_PKT_NCLASS         6   /* freelist size classes */
#define XNAP_RBUF_SIZE          65536
#define XNAP_MAX_WEIGHT         256  /* server weight= upper bound */
#define XNAP_MAX_TIMEOUT        600000 /* bound of xngin_timeout and of
                                          timeout= (xngin_group,
                                          xngin_response_group), ms: a
                                          step timeout also covers a
                                          streamed upload */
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

/* xngin_head_uninspectable: a request NOTIFY still over the conn's
   negotiated max-frame-size after the slim drops */
#define XNAP_HEADUNSPEC_DENY 0
#define XNAP_HEADUNSPEC_PASS 1
#define XNAP_HEADUNSPEC_TRIM 2

/* xngin_res_oversize: response bodies exceeding xngin_res_body_max */
#define XNAP_RESOVER_PASS 0
#define XNAP_RESOVER_FAIL 1

/* xngin_res_range: the client's Range in hold mode */
#define XNAP_RESRANGE_STRIP 0
#define XNAP_RESRANGE_PASS  1
#define XNAP_RESRANGE_FAIL  2

/* xngin_response off|on|async: async = tap (copy a prefix to the agent
   while the response streams on, never hold) */
#define XNAP_RESP_OFF   0
#define XNAP_RESP_ON    1
#define XNAP_RESP_ASYNC 2

/* a new tap is admitted only while the conn's send queue is at most
   max(XNAP_TAP_QUEUE_MIN, XNAP_TAP_QUEUE_WINDOWS * res_body_max): a
   slow agent sheds taps instead of growing a backlog.  Checked once
   per tap; open taps may pass it by one window each.  Every tap frame
   also stays under the send-queue mark, under half of it on a group
   that also serves blocking steps (conn_tap_room) */
#define XNAP_TAP_QUEUE_MIN      (4 * 1024 * 1024)
#define XNAP_TAP_QUEUE_WINDOWS  8

/* a conn that carried a tap keeps at most this many unsent bytes in
   its TCP socket: tap bytes the kernel holds can't be overtaken by
   request frames */
#define XNAP_TAP_NOTSENT_LOWAT  (64 * 1024)

/* xngin_tap_timeout default (ms): a tap still open after this long (a
   slow upstream or client paces it) ends LAST|TRUNCATED, freeing its
   stream slot */
#define XNAP_TAP_TIMEOUT    10000

extern ngx_module_t ngx_http_xngin_module;
extern ngx_module_t ngx_http_xngin_filter_module;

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
ngx_int_t  ngx_xnap_wbuf_grow(ngx_xnap_wbuf_t *wb, size_t n);
ngx_int_t  ngx_xnap_wbuf_kv_ip(ngx_xnap_wbuf_t *wb, const char *name,
            struct sockaddr *sa);
ngx_int_t  ngx_xnap_wbuf_kvl_open(ngx_xnap_wbuf_t *wb, const char *name,
            size_t *off);
ngx_int_t  ngx_xnap_wbuf_kvl_close(ngx_xnap_wbuf_t *wb, size_t off);

uint64_t   ngx_xnap_rbuf_varint(ngx_xnap_rbuf_t *rb);
int64_t    ngx_xnap_rbuf_svarint(ngx_xnap_rbuf_t *rb);
ngx_int_t  ngx_xnap_rbuf_val(ngx_xnap_rbuf_t *rb, ngx_xnap_val_t *v);
ngx_int_t  ngx_xnap_rbuf_kv(ngx_xnap_rbuf_t *rb, ngx_str_t *name,
            ngx_xnap_val_t *v);
ngx_int_t  ngx_xnap_rbuf_strlist_next(ngx_xnap_rbuf_t *rb, ngx_str_t *s);
ngx_int_t  ngx_xnap_kv_check(u_char *payload, size_t len);
ngx_uint_t ngx_xnap_kv_reserved(ngx_log_t *log, ngx_str_t *name,
            ngx_xnap_val_t *v);

/* VERDICT field ids (SPEC §4.3), from ngx_xnap_verdict_field() */
#define XNAP_VF_NONE            0   /* skip: unknown name or wrong type */
#define XNAP_VF_ACTION          1
#define XNAP_VF_STATUS          2
#define XNAP_VF_BODY            3
#define XNAP_VF_CONTENT_TYPE    4
#define XNAP_VF_LOCATION        5
#define XNAP_VF_HDR_SET         6
#define XNAP_VF_HDR_UNSET       7
#define XNAP_VF_REQ_BODY        8
#define XNAP_VF_RES_HDR_SET     9
#define XNAP_VF_RES_HDR_UNSET   10
#define XNAP_VF_RES_BODY        11
#define XNAP_VF_VARS            12
#define XNAP_VF_CACHE_KEY       13
#define XNAP_VF_CACHE_TTL       14
#define XNAP_VF_REASON          15
#define XNAP_VF_SCORE           16
#define XNAP_VF_BODY_STREAM     17
#define XNAP_VF_REQ_URI         18
#define XNAP_VF_REQ_ARGS        19

/* a verdict's action, from ngx_xnap_action() */
#define XNAP_ACT_NONE           0   /* missing or unknown */
#define XNAP_ACT_ALLOW          1
#define XNAP_ACT_DENY           2
#define XNAP_ACT_REDIRECT       3

ngx_uint_t ngx_xnap_verdict_field(ngx_log_t *log, ngx_str_t *name,
            ngx_xnap_val_t *v);
ngx_uint_t ngx_xnap_action(ngx_str_t *a);
ngx_str_t *ngx_xnap_action_name(ngx_uint_t act);

size_t     ngx_xnap_varint_len(uint64_t v);

/*
 * The writers are inline: a NOTIFY is dozens of writes of a few bytes,
 * and most names are literals, so a compiler folds their lengths and
 * copies.  Each asks for room once, for all it writes at the longest
 * varints: up to XNAP_KV_OVERHEAD bytes more than it then uses, which
 * the NOTIFY bounds leave free.
 */

#define XNAP_VARINT_MAX         10

/* around a name and its STR value: two lengths and the type byte */
#define XNAP_KV_OVERHEAD        (2 * XNAP_VARINT_MAX + 1)


static ngx_inline ngx_int_t
ngx_xnap_wbuf_ensure(ngx_xnap_wbuf_t *wb, size_t n)
{
    if (!wb->err && (size_t) (wb->end - wb->pos) >= n) {
        return NGX_OK;
    }

    return ngx_xnap_wbuf_grow(wb, n);
}


/* v at p, where the caller has XNAP_VARINT_MAX bytes of room */
static ngx_inline u_char *
xnap_enc_varint(u_char *p, uint64_t v)
{
    while (v >= 0x80) {
        *p++ = (u_char) (v | 0x80);
        v >>= 7;
    }

    *p++ = (u_char) v;

    return p;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_u8(ngx_xnap_wbuf_t *wb, u_char b)
{
    if (ngx_xnap_wbuf_ensure(wb, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    *wb->pos++ = b;

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_bytes(ngx_xnap_wbuf_t *wb, const void *p, size_t n)
{
    /* empty fields often have data == NULL; memcpy(NULL, 0) is UB */
    if (n == 0) {
        return NGX_OK;
    }

    if (ngx_xnap_wbuf_ensure(wb, n) != NGX_OK) {
        return NGX_ERROR;
    }

    wb->pos = ngx_cpymem(wb->pos, p, n);

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_varint(ngx_xnap_wbuf_t *wb, uint64_t v)
{
    if (ngx_xnap_wbuf_ensure(wb, XNAP_VARINT_MAX) != NGX_OK) {
        return NGX_ERROR;
    }

    wb->pos = xnap_enc_varint(wb->pos, v);

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_kv_name(ngx_xnap_wbuf_t *wb, const char *name)
{
    size_t  len = ngx_strlen(name);

    if (ngx_xnap_wbuf_ensure(wb, XNAP_VARINT_MAX + len) != NGX_OK) {
        return NGX_ERROR;
    }

    wb->pos = xnap_enc_varint(wb->pos, len);
    wb->pos = ngx_cpymem(wb->pos, name, len);

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_kv_str(ngx_xnap_wbuf_t *wb, const char *name,
    const void *val, size_t len)
{
    u_char  *p;
    size_t   nlen = ngx_strlen(name);

    if (ngx_xnap_wbuf_ensure(wb, XNAP_KV_OVERHEAD + nlen + len) != NGX_OK) {
        return NGX_ERROR;
    }

    p = xnap_enc_varint(wb->pos, nlen);
    p = ngx_cpymem(p, name, nlen);
    *p++ = XNAP_VT_STR;
    p = xnap_enc_varint(p, len);

    /* as in wbuf_bytes: val may be NULL */
    wb->pos = len ? ngx_cpymem(p, val, len) : p;

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_kv_uint(ngx_xnap_wbuf_t *wb, const char *name, uint64_t v)
{
    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK
        || ngx_xnap_wbuf_ensure(wb, 1 + XNAP_VARINT_MAX) != NGX_OK)
    {
        return NGX_ERROR;
    }

    *wb->pos++ = XNAP_VT_UINT64;
    wb->pos = xnap_enc_varint(wb->pos, v);

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_xnap_wbuf_kv_bool(ngx_xnap_wbuf_t *wb, const char *name, unsigned v)
{
    if (ngx_xnap_wbuf_kv_name(wb, name) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_xnap_wbuf_u8(wb, v ? XNAP_VT_TRUE : XNAP_VT_FALSE);
}


/* ---------- structures ---------- */

typedef struct ngx_http_xngin_ctx_s   ngx_http_xngin_ctx_t;
typedef struct ngx_http_xngin_conn_s  ngx_http_xngin_conn_t;
typedef struct ngx_http_xngin_agent_s ngx_http_xngin_agent_t;
typedef struct ngx_http_xngin_group_s ngx_http_xngin_group_t;
typedef struct ngx_http_xngin_tap_hook_s ngx_http_xngin_tap_hook_t;
typedef struct ngx_http_xngin_resp_line_s ngx_http_xngin_resp_line_t;

typedef struct ngx_xnap_pkt_s {
    struct ngx_xnap_pkt_s *next;
    u_char                *pos;
    u_char                *last;
    u_char                *frame;    /* frame start — pos != frame means
                                        the head pkt is mid-write */
    size_t                 cap;      /* bytes allocated in data[] */
    size_t                 charge;   /* bytes charged to conn->out_mem */

    /* set for the pkts of conn_queue_ref only (cap 0) */
    ngx_http_xngin_conn_t *conn;     /* the conn it is queued on */
    struct ngx_xnap_pkt_s *bnext;    /* ctx->borrowed list: pos..last is
                                        memory of the request's pool */
    struct ngx_xnap_pkt_s **bprev;   /* the link that points here; NULL:
                                        not on a list */
    unsigned               heap:1;    /* the request ended: `frame` is a
                                         malloced copy of its bytes */

    unsigned               tap:1;     /* part of a tap frame */
    unsigned               cont:1;    /* continues the previous pkt's
                                         frame (not a frame start) */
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
    ngx_event_t             drain_ev;   /* posted when a draining conn
                                           may have nothing left */

    ngx_xnap_stream_t      *streams;
    ngx_uint_t              streams_cap;
    ngx_uint_t              streams_shift; /* 64 - log2(streams_cap) */
    ngx_uint_t              nstreams;
    uint64_t                next_sid;   /* odd ids */
    ngx_uint_t              max_streams; /* negotiated: the smaller of
                                            max_streams_conf and the
                                            agent's */
    ngx_uint_t              max_streams_conf; /* configured; sizes the
                                            table, sent in ENGINE_HELLO */
    size_t                  max_frame;
    uint32_t                agent_caps;
    uint32_t                hello_caps;  /* agent_caps of the last
                                            AGENT_HELLO, kept while the
                                            conn is down */

    ngx_xnap_pkt_t         *out;
    ngx_xnap_pkt_t        **out_tail;
    ngx_xnap_pkt_t        **tap_link;    /* non-NULL: queued tap frames
                                            start here; other frames
                                            are linked in ahead */
    size_t                  out_busy;    /* head bytes of a TLS record
                                            that must be resent as is */
    size_t                  out_bytes;   /* bytes still owed to the wire */
    size_t                  out_mem;     /* allocated bytes held by out */
    size_t                  out_req;     /* out_bytes of non-tap frames */
    ngx_msec_t              write_progress; /* last write to the agent,
                                               or out_req went 0 -> non-0:
                                               the stall clock */
    ngx_xnap_pkt_t         *pong;        /* the queued PONG, if any */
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

    /* what this conn last added to its agent's gauge slot (this
       worker's share of the instance-wide agent gauges) */
    ngx_uint_t              gauge_streams;
    size_t                  gauge_queued;

    time_t                  ctl_sec;    /* CONTROL budget second ... */
    ngx_uint_t              nctl;       /* ... and the ops applied in it */

    unsigned                ready:1;
    unsigned                hello_sent:1;
    unsigned                down:1;
    unsigned                ssl:1;        /* group requires TLS */
    unsigned                ssl_ready:1;  /* TLS handshake complete */
    unsigned                tap_lowat:1;  /* TCP_NOTSENT_LOWAT set */
    unsigned                attempt_failed:1; /* last attempt ended
                                             before AGENT_HELLO: later
                                             attempts hold no requests */
    unsigned                draining:1;   /* the agent sent DISCON: no
                                             new streams; closed once
                                             the last one ends */
    unsigned                reset:1;      /* close on the posted event,
                                             no writes and no picks
                                             until then (conn_reset) */
    unsigned                hello_seen:1; /* hello_caps is set: some
                                             attempt completed the
                                             handshake */
    unsigned                gauge_ready:1;
    unsigned                gauge_down:1;
};

#define XNAP_MAX_ADDRS          8

/* ---------- instance-wide counters (shm zone "xngin_stats") ---------- */

/* one counter per 128-byte cache-line pair, as stub_status does:
   workers bumping different counters of a group share no line, and
   the adjacent-line prefetcher pulls lines in pairs.  Gauge slots
   below have the same size */
#define XNAP_LINE_PAIR          128

typedef union {
    ngx_atomic_t             n;
    u_char                   line[XNAP_LINE_PAIR];
} ngx_http_xngin_stat_t;

/* why a response tap ended LAST|TRUNCATED; keep the order:
   NGX_HTTP_XNGIN_TAP_DONE + reason is the outcome, and a new reason
   needs its word in names[] of ngx_http_xngin_tap_name() */
typedef enum {
    NGX_HTTP_XNGIN_TRUNC_NONE = 0,      /* not truncated */
    NGX_HTTP_XNGIN_TRUNC_CAP,
    NGX_HTTP_XNGIN_TRUNC_FILE,
    NGX_HTTP_XNGIN_TRUNC_QUEUE,
    NGX_HTTP_XNGIN_TRUNC_TIMEOUT
} ngx_http_xngin_trunc_e;

/* how a response tap went, for $xngin_tap */
typedef enum {
    NGX_HTTP_XNGIN_TAP_NONE = 0,        /* no tap */
    NGX_HTTP_XNGIN_TAP_DROPPED,         /* never opened (tap_dropped) */
    NGX_HTTP_XNGIN_TAP_SENT,            /* opened, still open */
    NGX_HTTP_XNGIN_TAP_ABORTED,         /* ended without LAST */
    NGX_HTTP_XNGIN_TAP_DONE             /* LAST; + ngx_http_xngin_trunc_e:
                                           LAST|TRUNCATED by reason */
} ngx_http_xngin_tap_e;

/* a line of the location that took the response, and how its tap went */
typedef struct {
    ngx_http_xngin_resp_line_t  *line;
    ngx_uint_t                   outcome;   /* ngx_http_xngin_tap_e, or
                                               TAP_DONE + the reason */
} ngx_http_xngin_tap_out_t;

/* per group, shared by every worker; survives a reload while the
   group keeps its name.  A plain struct of ngx_atomic_t (field .n at
   a fixed offset) so an API module can point at single counters.
   A new counter also goes into ngx_http_xngin_status_handler() (JSON
   keys; ngx_http_xngin_status_bound() allows 24 chars a key),
   ngx_http_xngin_prom_groups[] (Prometheus families),
   ngx_http_xngin_api_group[], _api_taps[] or _api_taps_truncated[]
   (Angie API tree), module/prometheus_xngin.conf (its family for
   Angie), the metrics tables in docs/metrics.md and the key lists in
   test/cases/test_status_metrics.py, test_angie_api.py and
   test/harness/resp_tap_util.py */
typedef struct {
    ngx_http_xngin_stat_t    shed;        /* async notifies not sent: no
                                             conn ready with a free stream
                                             and send-queue room, or the
                                             NOTIFY failed to build or
                                             queue (over the frame cap:
                                             head_oversize only) */
    ngx_http_xngin_stat_t    held;        /* requests held while no conn
                                             was ready yet */
    ngx_http_xngin_stat_t    held_timeout; /* of them: xngin_timeout ran
                                             out while still held */
    ngx_http_xngin_stat_t    head_oversize; /* request NOTIFYs still over
                                             the conn's max-frame-size
                                             after the slim drops, once
                                             each whatever
                                             xngin_head_uninspectable
                                             did (a trim that fit
                                             included) */
    ngx_http_xngin_stat_t    tap_sent;    /* async response taps opened */
    /* ... ended LAST|TRUNCATED, one reason each (status prints
       tap_trunc as their sum): */
    ngx_http_xngin_stat_t    tap_trunc_cap;   /* res_body_max reached */
    ngx_http_xngin_stat_t    tap_trunc_file;  /* a file-backed buf
                                                 (sendfile) */
    ngx_http_xngin_stat_t    tap_trunc_queue; /* a frame dropped at the
                                                 tap share of the send
                                                 queue */
    ngx_http_xngin_stat_t    tap_trunc_timeout; /* xngin_tap_timeout, or
                                                 the line's timeout=,
                                                 ran out */
    ngx_http_xngin_stat_t    tap_dropped; /* ... shed, never opened: no
                                             conn with caps and room, or
                                             NOTIFY encode failure */
    ngx_http_xngin_stat_t    control_dropped; /* CONTROL ops over
                                             control_rate, and bans the
                                             store had no room for */
} ngx_http_xngin_group_stats_t;

/* returns the new value */
static ngx_inline ngx_atomic_uint_t
ngx_http_xngin_stat_inc(ngx_http_xngin_stat_t *st)
{
    return (ngx_atomic_uint_t) ngx_atomic_fetch_add(&st->n, 1) + 1;
}

/*
 * Agent conn gauges.  A gauge cannot be an instance-wide atomic delta:
 * what a crashed worker added never comes back.  So each agent has a
 * slot per worker process in the xngin_stats zone; a worker claims one
 * (CAS on pid) at init_process, is the only writer of its slot (plain
 * stores) and frees it at exit_process.  A reader sums the slots of
 * live pids and frees those of dead ones.  A slot is one line pair,
 * like the counters: neighbouring slots belong to other workers.
 */

typedef struct {
    ngx_atomic_t             pid;         /* owner; 0: free */
    ngx_atomic_t             ready;       /* conns past AGENT_HELLO */
    ngx_atomic_t             down;        /* conns waiting to reconnect */
    ngx_atomic_t             streams;     /* open streams */
    ngx_atomic_t             queued;      /* bytes queued to the agent */
    u_char                   pad[XNAP_LINE_PAIR
                                 - 5 * sizeof(ngx_atomic_t)];
} ngx_http_xngin_gauge_t;

struct ngx_http_xngin_agent_s {
    ngx_str_t                url_text;
    uint64_t                 hash_seed;  /* balance hash: from url_text */
    ngx_addr_t               addr;
    ngx_uint_t               weight;
    ngx_uint_t               max_streams;
    ngx_http_xngin_group_t  *group;
    ngx_http_xngin_conn_t   *conns;
    ngx_http_xngin_gauge_t  *gauges;     /* NGX_MAX_PROCESSES slots in the
                                            xngin_stats zone, set at zone
                                            init */
    ngx_http_xngin_gauge_t  *gauge;      /* this worker's slot (NULL: none
                                            claimed) */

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
    ngx_http_xngin_group_stats_t *stats; /* instance-wide counters in
                                             the xngin_stats zone, set at
                                             zone init; a process-local
                                             block, never reported, when
                                             the group has no node */
    ngx_uint_t               control_rate;  /* CONTROL ops a conn applies
                                             per second; 0: no limit */
    time_t                   control_log; /* last control_dropped log */
    ngx_array_t             *peer_ctl;    /* upstream_control: ngx_str_t
                                             names of the upstreams the
                                             group's peer-down/peer-up
                                             ops may touch (NULL: none) */

    unsigned                 blocking:1;  /* serves request inspection
                                             or hold: taps leave it half
                                             the streams and half the
                                             send queue */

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

    /* per-worker: requests held while no conn of the group is ready
       and one is still connecting; woken by wake_ev */
    ngx_queue_t              waiting;     /* ngx_http_xngin_ctx_t.wait_q */
    ngx_uint_t               nwaiting;
    ngx_event_t              wake_ev;     /* posted when a conn gets
                                             ready or an attempt ends */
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
    ngx_event_t              *atimer;     /* async step's stream: frees
                                             its slot if no verdict */
    ngx_msec_t                atimeout;

    ngx_xnap_pkt_t           *borrowed;   /* queued pkts, on any conn,
                                             that reference this
                                             request's memory */

    ngx_int_t                 status;     /* rc returned when resumed */
    ngx_uint_t                state;

    unsigned                  async:1;
    unsigned                  body_wait:1;
    unsigned                  body_read:1;
    unsigned                  body_reader:1;   /* this ctx started the
                                                body read that is still
                                                open: body_post is its
                                                continuation, not that of
                                                an error_page target's
                                                ctx */
    unsigned                  body_track:1;    /* enforce body_max mid-read
                                                (our read, or the content
                                                handler's after a cached
                                                allow) */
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
    unsigned                  stream_async:1;  /* the stream on ctx->conn
                                                is an async step's: the
                                                chain moved on (state
                                                DONE) but its verdict is
                                                still read, log fields
                                                only */
    unsigned                  stream_failed:1; /* agent conn died while
                                                streaming; resolve in
                                                body_post/resp_collect,
                                                never retried */
    unsigned                  resp_body_done:1; /* upstream finished the
                                                response body */
    unsigned                  resp_upstream_live:1; /* held at a live
                                                upstream connection */
    unsigned                  resp_logged:1;   /* a response verdict set
                                                the log fields; an async
                                                request verdict keeps
                                                off them */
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
    unsigned                  hdr_owned:1; /* a subrequest's header list
                                            is its own copy, see
                                            ngx_http_xngin_hdr_own */
    ngx_uint_t                step;      /* chain position in run */
    ngx_array_t              *run;       /* the steps of this request,
                                            ngx_http_xngin_step_t: what
                                            the chain walks.  The
                                            location's own array, or,
                                            when a line there has if= or
                                            break, copies of the lines
                                            that match.  NULL: this ctx
                                            has no chain, as no line
                                            matches (or their list got no
                                            memory), or it was made for a
                                            ban, a tap, a hop that
                                            xngin_internal off skips, the
                                            header filter or a response
                                            stream */
    ngx_queue_t               wait_q;    /* on wait_group->waiting */
    ngx_http_xngin_group_t   *wait_group; /* held for a connecting conn
                                            of this group (NULL: not) */
    ngx_array_t              *steps;     /* not the chain (that is run):
                                            the lcf->steps it was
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
    ngx_chain_t              *deny_page;  /* a completed streamed deny
                                             page: the BODY frames' chain,
                                             sent as it is (no flattened
                                             copy); deny_page_len bytes */
    size_t                    deny_page_len;
    ngx_str_t                 deny_ctype;
    ngx_str_t                 cache_key_val; /* computed engine key */
    uint32_t                  cache_ttl;

    ngx_str_t                 request_id; /* shared NOTIFY correlation id */
    ngx_str_t                 ja4h;       /* request-scoped JA4H pair,
                                             computed once per request */
    ngx_str_t                 ja4h_raw;
    unsigned                  ja4h_done:1;
    ngx_str_t                *vars_vals;  /* xngin_var values of the
                                             NOTIFY a dispatch encodes
                                             (vars_prepare): its bound
                                             and every (re-)encode read
                                             only these */

    /* verdict-time mutations */
    ngx_str_t                 req_body;
    ngx_str_t                 res_body;
    ngx_str_t                 req_uri;
    ngx_str_t                 req_args;
    ngx_array_t              *res_hdr_set;   /* ngx_http_xngin_var_t */
    ngx_array_t              *res_hdr_unset; /* ngx_str_t */
    /* leading entries adopted from an earlier hop's verdict (persisted
       ops): the verdict cache stores only the entries after them */
    ngx_uint_t                res_hdr_set_adopted;
    ngx_uint_t                res_hdr_unset_adopted;

    /* request-header relocation scratch, kept across a verdict's
       hdr-unsets: 2 * hdr_scratch_n pointers */
    ngx_table_elt_t         **hdr_scratch;
    ngx_uint_t                hdr_scratch_n;

    unsigned                  req_body_set:1;
    unsigned                  res_body_set:1;
    unsigned                  req_uri_set:1;
    unsigned                  req_args_set:1;
    unsigned                  res_done:1;    /* replacement body emitted */
    unsigned                  entity_scrubbed:1; /* upstream representation
                                            headers already dropped for a
                                            module-generated body */

    /* streamed replacement: verdict asked for BODY frames back on the
       same stream; the agent streams the new body and terminates with
       FL_BODY_LAST.  Applies to both req_body and res_body. */
    unsigned                  repl_wait:1;   /* awaiting agent BODY frames */
    unsigned                  committed:1;   /* request stream: a body-stream
                                            verdict voided the original
                                            body and its replacement or
                                            deny page is not in place
                                            yet (req_body_put, or
                                            req_deny_done / deny_bare
                                            clear it; see
                                            ngx_http_xngin_committed) */
    unsigned                  repl_deny:1;   /* request or response
                                            stream: the BODY frames due
                                            are a deny page (body-stream
                                            on a deny): its failure
                                            answers the bare deny
                                            status */
    unsigned                  deny_cacheable:1; /* the deny page's verdict
                                            may be cached once the page
                                            completes (ttl in cache_ttl) */
    unsigned                  sealed:1;      /* req_seal: no error_page
                                            hop while committed */
    unsigned                  seal_error_page:1;  /* r->error_page before */
    ngx_chain_t              *repl;
    ngx_chain_t             **repl_tail;
    size_t                    repl_len;

    /* http-response round-trip (see ngx_http_xngin_resp.c) */
    unsigned                  is_resp:1;     /* this ctx is a resp stream */
    unsigned                  resp_hold:1;   /* headers held for verdict */
    unsigned                  resp_pass:1;   /* cap exceeded: passthrough */
    unsigned                  resp_sent:1;   /* output released */
    unsigned                  resp_sent_end:1; /* the released body
                                                ended in last_buf (or
                                                headers only) */
    unsigned                  resp_counted:1;/* hold's r->main->count ref */
    unsigned                  resp_void:1;   /* the body filter swallows
                                                all: the copy filter's
                                                leftover original is
                                                pulled through */
    unsigned                  resp_writer:1; /* resp_settle took over
                                                the producer's pending
                                                ngx_http_writer */
    unsigned                  fail_keepalive:1; /* the fail-close 503 went
                                                out keep-alive while the
                                                upstream still ran */
    unsigned                  own_resp:1;    /* module generated this
                                                response — never inspect */
    unsigned                  tap:1;         /* resp ctx is an async tap */
    unsigned                  tap_only:1;    /* planted for a tap: no
                                                request step decided */
    unsigned                  tap_opened:1;  /* req ctx: a tap was
                                                opened.  Never cleared, as
                                                `taps` is empty again once
                                                the taps ended: a second
                                                header pass on this ctx
                                                (a third-party module that
                                                sends the header twice)
                                                starts none */
    unsigned                  tap_pending:1; /* NOTIFY in tap_pkt, not
                                                queued yet (tap_open) */
    unsigned                  tap_input:1;   /* the body can be tapped at
                                                the upstream input: a
                                                live buffered upstream
                                                (tap_input_ok, asked once
                                                per response) */
    /* the copy runs at the upstream input (the pipe filter); the body
       filter only watches for the end */
    unsigned                  tap_src_pipe:1;
    /* NOTIFY FULL_BODY: a Range window nginx cut from the upstream
       body, tapped from byte 0 */
    unsigned                  tap_full_body:1;
    unsigned                  tap_no_hook:1; /* req ctx: no memory for
                                                the upstream-input hook of
                                                this response: no tap of
                                                it tries again */
    unsigned                  tap_named:1;   /* req ctx: $xngin_tap names
                                                the groups: the location
                                                the taps were started in
                                                has several async ones */
    /* req ctx: the outcomes of the taps started last, in line order, for
       $xngin_tap.  Not in the taps themselves: one that ended is off
       `taps`, one that did not start was never on it */
    ngx_http_xngin_tap_out_t  tap_first;
    ngx_http_xngin_tap_out_t *tap_more;      /* those after the first */
    ngx_uint_t                tap_more_n;
    ngx_http_xngin_tap_out_t *tap_out;       /* resp ctx of a tap: its
                                                entry among them, never
                                                NULL */
    size_t                    tap_len;       /* bytes copied to the agent */
    size_t                    tap_max;       /* xngin_res_body_max at
                                                tap_start */
    ngx_http_xngin_tap_hook_t *tap_hook;     /* the upstream-input hook
                                                feeding this tap, until
                                                the tap ends */
    ngx_queue_t               tap_q;         /* on tap_hook->taps, while
                                                tap_hook is set */
    ngx_xnap_pkt_t           *tap_pkt;       /* not queued: the pending
                                                NOTIFY until tap_open,
                                                then the BODY frame being
                                                filled across calls */
    size_t                    tap_fill;      /* ... payload bytes in it */
    size_t                    tap_pcap;      /* ... the frame's payload
                                                once full: the pkt is the
                                                class for the bytes at
                                                hand or (buffered) the
                                                declared rest of the
                                                frame (conn_pkt_stage) */
    ngx_http_xngin_ctx_t     *parent;        /* req ctx, when is_resp */
    ngx_http_xngin_resp_line_t *line;        /* the line this stream was
                                                started for, when is_resp:
                                                its group, timeout and fail
                                                policy (configuration
                                                memory, never NULL) */
    ngx_http_xngin_ctx_t     *resp_ctx;      /* the resp ctx of a hold,
                                                when !is_resp; never a
                                                tap's */
    ngx_http_xngin_ctx_t     *taps;          /* the resp ctxs of the taps
                                                pending or open, one per
                                                group and in line order,
                                                when !is_resp: a tap
                                                leaves the list as it ends
                                                (tap_finish) */
    ngx_http_xngin_ctx_t     *tap_next;      /* a tap's link in `taps`;
                                                kept when the tap leaves
                                                the list, for a loop that
                                                is at it */
    ngx_chain_t              *resp_held;
    ngx_chain_t             **resp_held_tail;
    size_t                    resp_held_len;
    ngx_int_t                 resp_aio_rc;   /* the finalize parked until
                                                an aio write or read of
                                                the request completes */
};

typedef struct {
    ngx_uint_t                mode;       /* XNGIN_BANS_* */
    ngx_uint_t                cap;        /* local: entries per worker */
    ngx_shm_zone_t           *zone;       /* shared */
    ngx_uint_t                set_by;     /* XNGIN_BANS_BY_* */
} ngx_http_xngin_bans_t;

typedef struct {
    ngx_array_t              *groups;     /* ngx_http_xngin_group_t *: a
                                             group never moves once parsed */
    ngx_shm_zone_t           *cache_zone;
    ngx_shm_zone_t           *peer_zone;  /* peer-down marks: declared when
                                             a group sets upstream_control
                                             (peer.c) */
    ngx_http_xngin_bans_t     bans[XNAP_BAN_KINDS]; /* by XNAP_BAN_* */
    /* $request_id: a tap keeps it once generated */
    ngx_int_t                 request_id_index;
    /* ngx_uint_t: indexes of the variables that read request headers,
       NULL when none is indexed (ngx_http_xngin_hdr_vars_flush) */
    ngx_array_t              *hdr_vars;
    unsigned                  timing:1;   /* a $xngin_*_us var is
                                             configured → measure */
    unsigned                  internal_off:1; /* some location has
                                                 xngin_internal off */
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
    ngx_str_t                 quic_tp;   /* raw QUIC transport params ext
                                            (points into ch_raw; a copy
                                            under QUIC openssl-compat) */
    ngx_str_t                 quic_tps;  /* ordered param-id list, at
                                            most 512 bytes */
    int64_t                   ts_ch_us;  /* ClientHello arrival, µs (JA4L) */
    ngx_str_t                 ja4l;      /* "rtt/2_ttl" from CH→Finished */
    void                     *ja4_parse; /* ngx_http_xngin_ja4_parse_t:
                                            parse-once state shared by
                                            the lazy ja4/ja4one emits */
    ngx_uint_t                fp_skip;   /* XFP_SKIP_* — asked-for fps
                                            that couldn't be produced */
    unsigned                  quic_gir:1; /* transport params carried
                                            google_initial_rtt (0x3127):
                                            a cached-RTT / returning-
                                            client signal */
    unsigned                  quic_tp_seen:1; /* 0x39 ext parsed (an HRR
                                            hello re-runs the cb) */
    unsigned                  tlsfp:1;   /* hello was captured for
                                            xngin_tls_inspect */
    unsigned                  h2fp:1;    /* conn wants the h2 recv tee */
    unsigned                  h2fp_defer:1; /* first-call read deferral
                                            armed on the rbio */
} ngx_http_xngin_hello_t;

/* fp-skipped bits: fingerprints the operator asked for (inspect
   directive on) that the engine could not produce — emitted as the
   `fp-skipped` NOTIFY field so the agent can tell "absent" from
   "skipped" */
#define XFP_SKIP_CH       0x01   /* ch-raw (and ja4): CH over capture cap,
                                    or msg cb shadowed (QUIC compat) */
#define XFP_SKIP_JA4      0x02   /* ja4/ja4one: no ch_raw to parse */
#define XFP_SKIP_JA4L     0x04   /* ja4l: Finished hook shadowed; the
                                    NOTIFY also adds it itself while
                                    ja4l is empty (0-RTT) */
#define XFP_SKIP_QUIC_TP  0x08   /* quic-tp/quic-tps: CH unavailable */

/* want-mask bits for ngx_http_xngin_ja4_ensure: which fingerprints to
   emit on first read (parse is shared; emit is per-fingerprint) */
#define XNAP_JA4_JA4      0x01
#define XNAP_JA4_JA4ONE   0x02

/* one `xngin_group name [params]` line: a leg of the sequential group
   chain of the requests it matches */
typedef struct {
    ngx_str_t                 group_name;
    ngx_http_xngin_group_t   *group;
    ngx_msec_t                timeout;   /* NGX_CONF_UNSET_MSEC: inherit */
    ngx_uint_t                fail;      /* NGX_CONF_UNSET_UINT: inherit */
    ngx_uint_t                mode;      /* NGX_CONF_UNSET_UINT: inherit */
    ngx_http_complex_value_t *cond;      /* if=; NULL: every request */
    ngx_uint_t                brk;       /* break */
} ngx_http_xngin_step_t;

/* one `xngin_response_group name [params]` line as written.  A level
   without lines of its own inherits the whole array and resolves it
   again: never write to a line after the parser */
typedef struct {
    ngx_str_t                 group_name;
    ngx_uint_t                mode;      /* XNAP_MODE_*; NGX_CONF_UNSET_UINT:
                                            from xngin_response */
    ngx_msec_t                timeout;   /* NGX_CONF_UNSET_MSEC: inherit */
    ngx_uint_t                fail;      /* NGX_CONF_UNSET_UINT: inherit */
    ngx_http_complex_value_t *cond;      /* if=; NULL: every response */
    ngx_uint_t                brk;       /* break */
} ngx_http_xngin_resp_conf_t;

/* a line in effect in a location, everything resolved at merge */
struct ngx_http_xngin_resp_line_s {
    ngx_http_xngin_group_t   *group;
    ngx_uint_t                mode;      /* XNAP_MODE_*: blocking = hold,
                                            async = tap */
    ngx_msec_t                timeout;   /* the hold's or the tap's */
    ngx_uint_t                fail;      /* XNAP_FAIL_*; hold only */
    ngx_http_complex_value_t *cond;
    ngx_uint_t                brk;
};

/* request state that evaluating a variable can change: nginx caches
   what it evaluates, and a regex map overwrites the captures ($1..).
   vars_save keeps it, vars_restore (cond_eval calls it) puts it back,
   as often as needed, vars_free ends it */
typedef struct {
    ngx_http_variable_value_t  *vars;      /* r->variables, then the
                                              captures' contents; NULL:
                                              nothing is saved */
    size_t                      vlen;
    size_t                      clen;
#if (NGX_PCRE)
    int                        *captures;
    u_char                     *captures_data;
    ngx_uint_t                  ncaptures;
    unsigned                    realloc_captures:1;
#endif
} ngx_http_xngin_saved_vars_t;

typedef struct {
    ngx_flag_t                enable;
    ngx_str_t                 group_name;
    ngx_http_xngin_group_t   *group;
    ngx_array_t              *steps;       /* ngx_http_xngin_step_t */
    ngx_uint_t                steps_select; /* a line of steps has if= or
                                              break */
    ngx_array_t              *groups;      /* ngx_http_xngin_group_t* —
                                              every group the steps can
                                              reach; scopes CONTROL bans */
    ngx_array_t              *resp_conf;   /* ngx_http_xngin_resp_conf_t:
                                              the lines as written here or
                                              inherited; empty after
                                              `xngin_response_group "";` */
    ngx_array_t              *resp_lines;  /* ngx_http_xngin_resp_line_t:
                                              the lines in effect; NULL:
                                              none */
    ngx_uint_t                tap_groups;  /* how many groups the async
                                              lines in effect name: the
                                              most taps of one response */
    ngx_http_xngin_resp_line_t *range_line; /* the first blocking line in
                                              effect (a copy), fail close
                                              if any such line has it;
                                              NULL: none */
    ngx_uint_t                resp_cancelled; /* `xngin_response off` over
                                              inherited lines */
    ngx_uint_t                resp_may_hold; /* a blocking line, also one
                                              not in effect for want of
                                              xngin_enable or
                                              xngin_group */
    ngx_uint_t                mode;
    ngx_msec_t                timeout;
    ngx_uint_t                fail;
    ngx_flag_t                body_inspect;
    ngx_flag_t                ja4h_inspect;
    size_t                    body_max;
    ngx_uint_t                body_uninspect;  /* XNAP_BODYUNSPEC_* */
    ngx_uint_t                head_uninspect;  /* XNAP_HEADUNSPEC_* */
    ngx_flag_t                body_replace;
    ngx_flag_t                upload_drain;
    ngx_uint_t                response;      /* XNAP_RESP_* */
    ngx_msec_t                tap_timeout;   /* xngin_tap_timeout */
    size_t                    res_body_max;
    ngx_uint_t                res_oversize;  /* XNAP_RESOVER_* */
    ngx_uint_t                res_range;     /* XNAP_RESRANGE_* */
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
    ngx_uint_t                sweep_ctr;  /* unused; kept so an inherited
                                             zone's layout (tag) matches */
    uintptr_t                 tag;        /* kind marker, verified on
                                             inherited-zone reuse */
} ngx_http_xngin_cache_shctx_t;

/* ---------- conn layer ---------- */

ngx_int_t   ngx_http_xngin_conn_init_worker(ngx_http_xngin_main_conf_t *mmcf,
                ngx_cycle_t *cycle);
void        ngx_http_xngin_conn_free_worker(ngx_http_xngin_main_conf_t *mmcf,
                ngx_cycle_t *cycle);
ngx_http_xngin_conn_t *ngx_http_xngin_conn_pick_caps(
                ngx_http_xngin_group_t *g, uint32_t caps);
ngx_http_xngin_conn_t *ngx_http_xngin_pick(ngx_http_xngin_group_t *g,
                uint32_t caps, ngx_http_request_t *r, size_t tap_qmax);
ngx_uint_t  ngx_http_xngin_conn_tap_room(ngx_http_xngin_conn_t *c,
                ngx_xnap_pkt_t *pkt);
ngx_uint_t  ngx_http_xngin_group_ready(ngx_http_xngin_group_t *g);
ngx_uint_t  ngx_http_xngin_group_pending_slots(ngx_http_xngin_group_t *g);
ngx_uint_t  ngx_http_xngin_group_can_hold(ngx_http_xngin_group_t *g);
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

/* zero-copy variant: payload is memory of ctx's request; what is still
   queued when the request ends is copied by ctx_materialize().  `ctx`
   is a request ctx (ctx_new registers its cleanup), never a response
   one */
ngx_int_t   ngx_http_xngin_conn_queue_ref(ngx_http_xngin_conn_t *c,
                u_char type, uint32_t flags, uint64_t sid, uint64_t fid,
                u_char *payload, size_t len, ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_ctx_materialize(ngx_http_xngin_ctx_t *ctx);

/* the conn takes new streams, limits aside: past its handshake, not
   closed, not about to be (DISCON, conn_reset) */
static ngx_inline ngx_uint_t
ngx_http_xngin_conn_up(ngx_http_xngin_conn_t *c)
{
    return c->ready && !c->down && !c->draining && !c->reset;
}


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
ngx_int_t   ngx_http_xngin_conn_pkt_stage(ngx_http_xngin_conn_t *c,
                ngx_xnap_pkt_t **pkt, size_t fill, size_t need, size_t full);
ngx_int_t   ngx_http_xngin_conn_tap_pkt(ngx_http_xngin_conn_t *c,
                ngx_xnap_pkt_t **pkt, u_char *src, size_t len);

void        ngx_http_xngin_conn_flush_conn(ngx_http_xngin_conn_t *c);
void        ngx_http_xngin_conn_post(ngx_http_xngin_conn_t *c);
void        ngx_http_xngin_conn_reset(ngx_http_xngin_conn_t *c);
void        ngx_http_xngin_pkt_discard(ngx_http_xngin_conn_t *c,
                ngx_xnap_pkt_t *pkt);
void        ngx_http_xngin_stream_add(ngx_http_xngin_conn_t *c, uint64_t sid,
                ngx_http_xngin_ctx_t *ctx);
ngx_http_xngin_ctx_t *ngx_http_xngin_stream_find(ngx_http_xngin_conn_t *c,
                uint64_t sid);
void        ngx_http_xngin_stream_del(ngx_http_xngin_conn_t *c, uint64_t sid);
void        ngx_http_xngin_stream_abort(ngx_http_xngin_conn_t *c,
                u_char type, uint64_t sid, uint64_t *fid, ngx_uint_t send);

/* ---------- request layer ---------- */

/* dispatch: NGX_OK sent; NGX_BUSY no usable conn; NGX_DECLINED the
   NOTIFY is over the picked conn's frame cap (xngin_head_uninspectable
   applies); NGX_ERROR any other failure */
ngx_int_t   ngx_http_xngin_dispatch(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_advance(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx,
                ngx_http_xngin_loc_conf_t *lcf);
void        ngx_http_xngin_ctx_abort(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_async_release(ngx_http_xngin_ctx_t *ctx,
                ngx_uint_t abort);
void        ngx_http_xngin_async_drop(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_async_arm(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_msec_t timeout);
void        ngx_http_xngin_park(ngx_http_xngin_ctx_t *ctx,
                ngx_http_xngin_group_t *g);
void        ngx_http_xngin_unpark(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_group_wake_handler(ngx_event_t *ev);
ngx_http_xngin_ctx_t *ngx_http_xngin_ctx_new(ngx_http_request_t *r);
ngx_http_xngin_ctx_t *ngx_http_xngin_tap_ctx_new(ngx_http_request_t *r);
void        ngx_http_xngin_persist_save(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_own_answer_strip(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_int_t status);
void        ngx_http_xngin_timeout(ngx_event_t *ev);
ngx_connection_t *ngx_http_xngin_h2_conn(ngx_http_request_t *r);
void        ngx_http_xngin_h2_flush(ngx_connection_t *hc);
ngx_int_t   ngx_http_xngin_hdr_unset(ngx_http_request_t *r,
                                           ngx_str_t *name);
ngx_int_t   ngx_http_xngin_hdr_copy(ngx_http_request_t *r);
ngx_uint_t  ngx_http_xngin_range_forwarded(ngx_http_request_t *r,
                ngx_uint_t fail);
extern u_char  ngx_http_xngin_range_agent[];
ngx_int_t   ngx_http_xngin_verdict(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint64_t sid,
                u_char *payload, size_t len, ngx_uint_t malformed);
ngx_msec_t  ngx_http_xngin_step_timeout(ngx_http_xngin_loc_conf_t *lcf,
                ngx_http_xngin_ctx_t *ctx);
ngx_uint_t  ngx_http_xngin_step_fail(ngx_http_xngin_loc_conf_t *lcf,
                ngx_http_xngin_ctx_t *ctx);
ngx_uint_t  ngx_http_xngin_step_mode(ngx_http_xngin_loc_conf_t *lcf,
                ngx_http_xngin_ctx_t *ctx);
/* build_notify slim levels: full; without the optional bulk fields
   (ch-raw, quic-tp, ja4h-raw); additionally without h3-fp */
#define XNGIN_NOTIFY_FULL      0
#define XNGIN_NOTIFY_SLIM      1
#define XNGIN_NOTIFY_NO_H3FP   2

/* xngin_head_uninspectable trim: the request "headers" entries a
   NOTIFY leaves out (skip[i] for the i-th element of
   headers_in.headers, in list order) and the comma-joined lower-cased
   names it reports in headers-dropped */
typedef struct {
    u_char      *skip;
    ngx_str_t    dropped;
} ngx_http_xngin_hdr_trim_t;

ngx_int_t   ngx_http_xngin_build_notify(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_xnap_wbuf_t *wb,
                unsigned slim, ngx_http_xngin_hdr_trim_t *trim);
ngx_int_t   ngx_http_xngin_frame_fits(ngx_http_xngin_conn_t *conn,
                uint64_t sid, uint64_t fid, size_t payload_len);
size_t      ngx_http_xngin_notify_bound(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, size_t *slimmable,
                ngx_uint_t resp);
size_t      ngx_http_xngin_headers_bound(ngx_list_t *list,
                ngx_http_xngin_loc_conf_t *lcf, ngx_uint_t coding);
unsigned    ngx_http_xngin_hdr_pass(ngx_http_xngin_loc_conf_t *lcf,
                ngx_str_t *key);
ngx_int_t   ngx_http_xngin_emit_headers(ngx_http_request_t *r,
                ngx_xnap_wbuf_t *wb, const char *kvl_name,
                ngx_list_t *list, ngx_http_xngin_loc_conf_t *lcf,
                ngx_uint_t coding, const u_char *skip);
void        ngx_http_xngin_emit_version(ngx_http_request_t *r,
                ngx_xnap_wbuf_t *wb);
ngx_int_t   ngx_http_xngin_vars_prepare(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_emit_vars(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx, ngx_xnap_wbuf_t *wb,
                ngx_http_xngin_loc_conf_t *lcf);
ngx_int_t   ngx_http_xngin_send_body(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_req_ja4h(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_apply_req_body(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_req_body_put(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_req_seal(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_req_unseal(ngx_http_request_t *r,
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
ngx_uint_t  ngx_http_xngin_hdr_token(ngx_str_t *name);
size_t      ngx_http_xngin_hdr_shown(ngx_str_t *name, u_char *buf,
    size_t size);

/* ---------- response layer ---------- */

void        ngx_http_xngin_filters_init(void);
void        ngx_http_xngin_stream_filter_init(void);
ngx_int_t   ngx_http_xngin_res_hdr_apply(ngx_http_request_t *r,
                ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_res_hdr_strip_body(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_res_hdr_strip_entity(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_set_content_type(ngx_http_request_t *r,
                ngx_str_t *value);
ngx_int_t   ngx_http_xngin_header_filter(ngx_http_request_t *r);
ngx_int_t   ngx_http_xngin_body_filter(ngx_http_request_t *r,
                ngx_chain_t *in);
/* the conditions of the xngin_group and the xngin_response_group lines */
ngx_int_t   ngx_http_xngin_vars_save(ngx_http_request_t *r,
                ngx_http_xngin_saved_vars_t *sv);
void        ngx_http_xngin_vars_free(ngx_http_xngin_saved_vars_t *sv);
ngx_int_t   ngx_http_xngin_cond_eval(ngx_http_request_t *r,
                ngx_http_complex_value_t *cv,
                ngx_http_xngin_saved_vars_t *sv);
ngx_int_t   ngx_http_xngin_resp_verdict(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint64_t sid,
                u_char *payload, size_t len, ngx_uint_t malformed);
void        ngx_http_xngin_resp_conn_failed(ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_resp_release(ngx_http_xngin_ctx_t *ctx,
                ngx_chain_t *body);
void        ngx_http_xngin_resp_finish(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_resp_abort(ngx_http_xngin_ctx_t *ctx);
ngx_int_t   ngx_http_xngin_resp_entry_handler(ngx_http_request_t *r);
void        ngx_http_xngin_media_type(ngx_str_t *ct, ngx_str_t *mt);

/* ---------- tls ---------- */

ngx_int_t   ngx_http_xngin_tls_init(ngx_conf_t *cf);
ngx_http_xngin_hello_t *ngx_http_xngin_tls_hello(ngx_connection_t *c);
void        ngx_http_xngin_ja4_ensure(ngx_connection_t *c,
                ngx_http_xngin_hello_t *h, ngx_uint_t want);

/* ---------- h2/h3 fingerprint ---------- */

ngx_int_t   ngx_http_xngin_h2fp_init(ngx_cycle_t *cycle);
void        ngx_http_xngin_h2fp_attach(ngx_connection_t *c,
                ngx_uint_t proxy);
void        ngx_http_xngin_h2fp_ssl_hook(ngx_connection_t *c);
ngx_str_t  *ngx_http_xngin_h2fp_get(ngx_connection_t *c);
ngx_str_t  *ngx_http_xngin_h3fp_get(ngx_connection_t *c);
ngx_uint_t  ngx_http_xngin_h2fp_skipped(ngx_connection_t *c);
ngx_uint_t  ngx_http_xngin_h3fp_skipped(ngx_connection_t *c);

/* RFC 7541 Huffman lengths, shared by HPACK and QPACK */

size_t      ngx_http_xngin_hpack_huffman_encode_len(u_char *src,
                size_t len);
ngx_int_t   ngx_http_xngin_hpack_huffman_decode_len(u_char *src,
                size_t len, size_t *out);

#if (XNGIN_FUZZ)
/* entry points to static parsers for test/fuzz/module/, compiled only
   with -DXNGIN_FUZZ (test/fuzz/module/build.sh) */
#if (NGX_QUIC)
void        ngx_http_xngin_fuzz_quic_tp(ngx_connection_t *c,
                ngx_http_xngin_hello_t *h);
#endif
void        ngx_http_xngin_fuzz_hpack(ngx_connection_t *c, u_char *p,
                size_t len, ngx_str_t *ord);
ngx_str_t  *ngx_http_xngin_fuzz_qpack(ngx_connection_t *c, u_char *p,
                size_t len, ngx_uint_t trunc);
ngx_int_t   ngx_http_xngin_fuzz_h3_attach(ngx_connection_t *c,
                ngx_connection_t *pc, ngx_uint_t bidi);
void        ngx_http_xngin_fuzz_huff_code(ngx_uint_t sym, uint32_t *code,
                ngx_uint_t *len);
#endif

/* ---------- fingerprints (ja4h.c / ja4t.c / h2fp.c) ---------- */

/* output bounds, here for the test/fuzz/module harnesses too */
#define XNAP_JA4T_MAX_KINDS  40     /* TCP options listed */
/* win(5)+_+kinds(<=160)+_+mss(5)+_+wscale(3), slack for seps */
#define XNAP_JA4T_CAP        (32 + XNAP_JA4T_MAX_KINDS * 4)
#define XNAP_FP_ORD_CAP      128    /* h2/h3 "m,a,s,p" text */
#define XNAP_QUIC_TPS_CAP    512    /* rendered quic-tps id list, bytes
                                       (cut at a whole id) */

ngx_int_t   ngx_http_xngin_ja4h(ngx_http_request_t *r, ngx_str_t *fp,
                ngx_str_t *raw);
ngx_int_t   ngx_http_xngin_ja4t_parse(u_char *pkt, size_t len,
                ngx_pool_t *pool, ngx_str_t *out);
ngx_str_t  *ngx_http_xngin_ja4t_get(ngx_connection_t *c);
ngx_int_t   ngx_http_xngin_syn_ttl(ngx_connection_t *c);

/* ---------- cache ---------- */

/* NGX_OK: a hit, *out_status its action; NGX_DECLINED: a miss;
   NGX_ERROR: a cached deny that could not be read (no memory) */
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
void        ngx_http_xngin_ban_reclaim(ngx_http_xngin_main_conf_t *mmcf);
ngx_int_t   ngx_http_xngin_ban_add(ngx_http_xngin_main_conf_t *mmcf,
                ngx_uint_t kind, ngx_str_t *key, uint64_t ttl,
                ngx_http_xngin_group_t *group);
ngx_int_t   ngx_http_xngin_ban_check(ngx_http_xngin_main_conf_t *mmcf,
                ngx_uint_t kind, ngx_str_t *key, ngx_array_t *groups);
ngx_int_t   ngx_http_xngin_ban_check_ip(ngx_http_xngin_main_conf_t *mmcf,
                struct sockaddr *sa, ngx_array_t *groups);
ngx_int_t   ngx_http_xngin_control(ngx_http_xngin_conn_t *c,
                u_char *payload, size_t len, ngx_uint_t malformed);
void        ngx_http_xngin_control_drop(ngx_http_xngin_conn_t *c,
                ngx_uint_t level, const char *why);

/* ---------- peer marks (CONTROL peer-down / peer-up) ---------- */

/* ngx_http_xngin_peer_op() results */
#define XNGIN_PEER_OK            0
#define XNGIN_PEER_NOT_ALLOWED   1   /* upstream not in the group's
                                        upstream_control list */
#define XNGIN_PEER_NO_SERVER     2   /* the upstream has no such server */
#define XNGIN_PEER_ALREADY_DOWN  3   /* down by configuration, or held
                                        down by another mark */
#define XNGIN_PEER_FULL          4   /* the mark store has no room */
#define XNGIN_PEER_ERROR         5   /* store not set up */

#define XNGIN_PEER_NAME_MAX      255 /* upstream / server text */
#define XNGIN_PEER_TTL_DEFAULT   30
#define XNGIN_PEER_TTL_MAX       86400

char       *ngx_http_xngin_peer_group_add(ngx_conf_t *cf,
                ngx_http_xngin_group_t *g, ngx_str_t *name);
ngx_int_t   ngx_http_xngin_peer_conf(ngx_conf_t *cf,
                ngx_http_xngin_main_conf_t *mmcf);
ngx_int_t   ngx_http_xngin_peer_zone_init(ngx_shm_zone_t *shm_zone,
                void *data);
void        ngx_http_xngin_peer_worker_init(ngx_http_xngin_main_conf_t *mmcf);
ngx_int_t   ngx_http_xngin_peer_op(ngx_http_xngin_main_conf_t *mmcf,
                ngx_http_xngin_group_t *group, ngx_uint_t down,
                ngx_str_t *upstream, ngx_str_t *server, uint64_t ttl);

/* ---------- streamed replacement ---------- */

ngx_int_t   ngx_http_xngin_repl_body(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint32_t flags,
                u_char *payload, size_t len);
void        ngx_http_xngin_repl_drop(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, const char *err);
void        ngx_http_xngin_req_repl_done(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_req_deny_done(ngx_http_xngin_ctx_t *ctx);
ngx_uint_t  ngx_http_xngin_committed(ngx_http_xngin_ctx_t *ctx);
ngx_uint_t  ngx_http_xngin_fail_policy(ngx_http_xngin_ctx_t *ctx,
                const char *err);
ngx_uint_t  ngx_http_xngin_repl_verdict(ngx_http_xngin_conn_t *c,
                ngx_http_xngin_ctx_t *ctx, uint64_t sid);
void        ngx_http_xngin_resp_repl_done(ngx_http_xngin_ctx_t *ctx);
void        ngx_http_xngin_fail(ngx_http_xngin_ctx_t *ctx,
                const char *err);
ngx_int_t   ngx_http_xngin_resp_fail(ngx_http_xngin_ctx_t *ctx,
                const char *err);
void        ngx_http_xngin_resp_fail_finish(ngx_http_xngin_ctx_t *rctx,
                const char *err);
ngx_int_t   ngx_http_xngin_cache_zone_init(ngx_shm_zone_t *shm_zone,
                void *data);

/* ---------- status endpoint ---------- */

ngx_int_t   ngx_http_xngin_status_handler(ngx_http_request_t *r);
ngx_int_t   ngx_http_xngin_status_prom_handler(ngx_http_request_t *r);
ngx_int_t   ngx_http_xngin_stats_zone_add(ngx_conf_t *cf,
                ngx_http_xngin_main_conf_t *mmcf);
void        ngx_http_xngin_gauges_claim(ngx_http_xngin_main_conf_t *mmcf,
                ngx_cycle_t *cycle);
void        ngx_http_xngin_gauges_release(ngx_http_xngin_main_conf_t *mmcf);
void        ngx_http_xngin_stats_detach(ngx_http_xngin_main_conf_t *mmcf);
ngx_uint_t  ngx_http_xngin_stats_reported(ngx_http_xngin_group_t *g);
#if (NGX_API)
ngx_int_t   ngx_http_xngin_api_init(ngx_conf_t *cf);
#endif

/* ---------- module glue ---------- */

extern ngx_str_t ngx_http_xngin_uri_arg_sep;
void ngx_http_xngin_resume(ngx_http_request_t *r, ngx_int_t status);
void ngx_http_xngin_own_refusal(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_int_t status);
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

/* forget the BODY frames a streamed replacement or deny page
   collected (the pool keeps the memory) */
static ngx_inline void
ngx_http_xngin_repl_reset(ngx_http_xngin_ctx_t *ctx)
{
    ctx->repl = NULL;
    ctx->repl_tail = NULL;
    ctx->repl_len = 0;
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

/* a status a redirect verdict answers with (others clamp to 302) */
static ngx_inline ngx_int_t
ngx_http_xngin_redirect_status(ngx_int_t status)
{
    return status == NGX_HTTP_MOVED_PERMANENTLY
           || status == NGX_HTTP_MOVED_TEMPORARILY
           || status == NGX_HTTP_SEE_OTHER
           || status == NGX_HTTP_TEMPORARY_REDIRECT;
}

/* TLS GREASE value (RFC 8701): 0x?a?a with both bytes equal (0x0a0a,
   0x1a1a, ... 0xfafa).  HTTP/2 SETTINGS GREASE is looser — see
   ngx_http_xngin_h2_is_grease */
static ngx_inline ngx_int_t
ngx_http_xngin_is_grease(uint16_t v)
{
    return ((v & 0x0f0f) == 0x0a0a) && ((v >> 8) == (v & 0xff));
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
