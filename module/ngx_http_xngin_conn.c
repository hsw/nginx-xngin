#include "ngx_http_xngin_module.h"


#define XNAP_RBUF_MAX       (1024 * 1024)


static void ngx_http_xngin_conn_read(ngx_event_t *ev);
static void ngx_http_xngin_conn_write(ngx_event_t *ev);
static void ngx_http_xngin_conn_posted_flush(ngx_event_t *ev);
static void ngx_http_xngin_conn_drained(ngx_event_t *ev);
static ngx_inline void ngx_http_xngin_conn_drain_check(
    ngx_http_xngin_conn_t *c);
static void ngx_http_xngin_conn_timer(ngx_event_t *ev);
static void ngx_http_xngin_conn_close(ngx_http_xngin_conn_t *c);
static void ngx_http_xngin_conn_connect(ngx_http_xngin_conn_t *c);
static void ngx_http_xngin_conn_fail_streams(ngx_http_xngin_conn_t *c);
static ngx_int_t ngx_http_xngin_conn_flush(ngx_http_xngin_conn_t *c);
static void ngx_http_xngin_resolve_timer(ngx_event_t *ev);
static void ngx_http_xngin_group_wake(ngx_http_xngin_group_t *g);
static ngx_inline size_t ngx_http_xngin_out_hwm(ngx_http_xngin_conn_t *c);

void ngx_http_xngin_ctx_conn_failed(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_ctx_t *ctx,
    uint64_t sid);


/* ---------- raw stack encoders (handshake path) ---------- */

static u_char *
xnap_enc_varint(u_char *p, uint64_t v)
{
    while (v >= 0x80) {
        *p++ = (u_char) (v | 0x80);
        v >>= 7;
    }
    *p++ = (u_char) v;
    return p;
}


static u_char *
xnap_enc_kv_name(u_char *p, const char *name, size_t len)
{
    p = xnap_enc_varint(p, len);
    p = ngx_cpymem(p, name, len);
    return p;
}


static u_char *
xnap_enc_kv_uint(u_char *p, const char *name, uint64_t v)
{
    p = xnap_enc_kv_name(p, name, ngx_strlen(name));
    *p++ = XNAP_VT_UINT64;
    return xnap_enc_varint(p, v);
}


static u_char *
xnap_enc_kv_str(u_char *p, const char *name, u_char *val, size_t len)
{
    p = xnap_enc_kv_name(p, name, ngx_strlen(name));
    *p++ = XNAP_VT_STR;
    p = xnap_enc_varint(p, len);
    return ngx_cpymem(p, val, len);
}


/* ---------- agent conn gauges ---------- */

/* move this worker's gauge slot of the conn's agent by what changed
   since the last call: idempotent, so it is called after every change
   of ready, down, nstreams or out_bytes.  Single writer: plain
   stores; unsigned wrap-around makes a negative delta a subtraction */
static ngx_inline void
ngx_http_xngin_conn_gauge(ngx_http_xngin_conn_t *c)
{
    ngx_http_xngin_gauge_t  *s;

    s = c->agent->gauge;
    if (s == NULL) {
        return;
    }

    if (c->gauge_ready != c->ready) {
        s->ready += c->ready ? 1 : (ngx_atomic_uint_t) -1;
        c->gauge_ready = c->ready;
    }

    if (c->gauge_down != c->down) {
        s->down += c->down ? 1 : (ngx_atomic_uint_t) -1;
        c->gauge_down = c->down;
    }

    if (c->gauge_streams != c->nstreams) {
        s->streams += (ngx_atomic_uint_t) c->nstreams
                      - (ngx_atomic_uint_t) c->gauge_streams;
        c->gauge_streams = c->nstreams;
    }

    if (c->gauge_queued != c->out_bytes) {
        s->queued += (ngx_atomic_uint_t) c->out_bytes
                     - (ngx_atomic_uint_t) c->gauge_queued;
        c->gauge_queued = c->out_bytes;
    }
}


/* ---------- drain after DISCON ---------- */

/* a draining conn may have nothing left: check from a posted event,
   not here, where the caller may still queue a frame on the conn (an
   ABORT after a timeout) or add its stream back (a streamed body
   replacement), and a close would wake held requests inside the
   caller's frame */
static ngx_inline void
ngx_http_xngin_conn_drain_check(ngx_http_xngin_conn_t *c)
{
    if (!c->drain_ev.posted) {
        ngx_post_event(&c->drain_ev, &ngx_posted_events);
    }
}


static void
ngx_http_xngin_conn_drained(ngx_event_t *ev)
{
    ngx_http_xngin_conn_t  *c = ev->data;

    if (!c->draining || c->down || c->reset || c->nstreams || c->out) {
        /* reset: the posted flush closes it, with its own warning */
        return;
    }

    ngx_log_error(NGX_LOG_INFO, ngx_cycle->log, 0,
                  "xngin: agent %V conn drained after DISCON, closing",
                  &c->agent->url_text);
    ngx_http_xngin_conn_close(c);
}


/* ---------- stream table (open addressing, backward-shift del) ---------- */

/* the table is a power of two >= 2 x max_streams_conf, so it is never
   more than half full.  Stream ids are odd and consecutive (1, 3, 5,
   ...), so sid / 2 as the home slot would put the open streams side by
   side, in one run as long as their number: a delete in front of it
   walks it to its end (the backward shift).  Fibonacci hashing (the
   top bits of sid / 2 times 2^64 / golden ratio) spreads consecutive
   ids evenly over the table, which keeps the runs short.
   test_conn_fail_streams.py picks its ids for the slots they get and
   reads those from stream_add's debug line: another hash needs other
   ids there */
static ngx_inline ngx_uint_t
ngx_http_xngin_stream_home(ngx_http_xngin_conn_t *c, uint64_t sid)
{
    return (ngx_uint_t) (((sid >> 1) * 0x9E3779B97F4A7C15ULL)
                         >> c->streams_shift);
}


void
ngx_http_xngin_stream_add(ngx_http_xngin_conn_t *c, uint64_t sid,
    ngx_http_xngin_ctx_t *ctx)
{
    ngx_uint_t          i, home, mask;
    ngx_xnap_stream_t  *st;

    home = ngx_http_xngin_stream_home(c, sid);
    mask = c->streams_cap - 1;

    for (i = 0; i < c->streams_cap; i++) {
        st = &c->streams[(home + i) & mask];

        if (st->id == 0) {
            st->id = sid;
            st->ctx = ctx;
            c->nstreams++;
            ngx_http_xngin_conn_gauge(c);
            ngx_log_debug3(NGX_LOG_DEBUG_HTTP, ngx_cycle->log, 0,
                           "xngin: stream %uL home %ui slot %ui",
                           sid, home, (home + i) & mask);
            return;
        }
    }
}


ngx_http_xngin_ctx_t *
ngx_http_xngin_stream_find(ngx_http_xngin_conn_t *c, uint64_t sid)
{
    ngx_uint_t          i, home, mask;
    ngx_xnap_stream_t  *st;

    home = ngx_http_xngin_stream_home(c, sid);
    mask = c->streams_cap - 1;

    for (i = 0; i < c->streams_cap; i++) {
        st = &c->streams[(home + i) & mask];

        if (st->id == 0) {
            return NULL;
        }

        if (st->id == sid) {
            return st->ctx;
        }
    }

    return NULL;
}


void
ngx_http_xngin_stream_del(ngx_http_xngin_conn_t *c, uint64_t sid)
{
    ngx_uint_t          i, g, j, r, cap, mask, home, idx;
    ngx_xnap_stream_t  *st = NULL;

    if (c == NULL || c->streams == NULL) {
        return;
    }

    cap = c->streams_cap;
    mask = cap - 1;
    home = ngx_http_xngin_stream_home(c, sid);
    idx = 0;

    /* locate sid in its probe chain */
    for (i = 0; i < cap; i++) {
        idx = (home + i) & mask;
        st = &c->streams[idx];

        if (st->id == 0) {
            return;
        }

        if (st->id == sid) {
            break;
        }
    }

    if (i == cap) {
        return;
    }

    st->id = 0;
    st->ctx = NULL;
    if (c->nstreams) {
        c->nstreams--;
        ngx_http_xngin_conn_gauge(c);
    }

    if (c->draining && c->nstreams == 0) {
        ngx_http_xngin_conn_drain_check(c);
    }

    /* backward-shift the rest of the cluster (Knuth 6.4R): an entry
       at j can slide into the gap g iff probing from its home r
       reaches g at-or-before j — keeps every probe chain contiguous
       so no tombstones are needed */
    for (g = idx, j = idx; ; ) {
        j = (j + 1) & mask;
        st = &c->streams[j];

        if (st->id == 0) {
            return;
        }

        r = ngx_http_xngin_stream_home(c, st->id);

        if (((g + cap - r) & mask) <= ((j + cap - r) & mask)) {
            c->streams[g] = *st;
            st->id = 0;
            st->ctx = NULL;
            g = j;
        }
    }
}


/* ---------- worker lifecycle ---------- */

static ngx_addr_t *
ngx_http_xngin_agent_addr(ngx_http_xngin_agent_t *a)
{
    if (a->naddrs) {
        return &a->addrs[a->rr++ % a->naddrs];
    }
    if (a->resolve) {
        return NULL;   /* DNS pending — stays down until first refresh */
    }
    return &a->addr;
}


ngx_int_t
ngx_http_xngin_conn_init_worker(ngx_http_xngin_main_conf_t *mmcf,
    ngx_cycle_t *cycle)
{
    ngx_uint_t               i, j, k, cap, shift;
    ngx_event_t             *rev;
    ngx_http_xngin_group_t  *g, **gp;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_conn_t   *c;

    if (mmcf->groups == NULL) {
        return NGX_OK;
    }

    gp = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        g = gp[i];

        ngx_queue_init(&g->waiting);
        g->nwaiting = 0;
        g->wake_ev.handler = ngx_http_xngin_group_wake_handler;
        g->wake_ev.data = g;
        g->wake_ev.log = cycle->log;

        if (g->has_resolve) {
            if (ngx_http_xngin_resolver_set(g->resolver)) {
                rev = ngx_pcalloc(cycle->pool, sizeof(ngx_event_t));
                if (rev == NULL) {
                    return NGX_ERROR;
                }
                rev->handler = ngx_http_xngin_resolve_timer;
                rev->data = g;
                rev->log = cycle->log;
                rev->cancelable = 1;
                g->resolve_timer = rev;
                ngx_add_timer(rev, 1000);
            } else {
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                              "xngin: group \"%V\" has resolve servers "
                              "but no resolver is configured",
                              &g->name);
            }
        }

        a = g->agents.elts;

        for (j = 0; j < g->agents.nelts; j++) {
            for (k = 0; k < g->keepalive * a[j].weight; k++) {

                c = ngx_pcalloc(cycle->pool,
                                sizeof(ngx_http_xngin_conn_t));
                if (c == NULL) {
                    return NGX_ERROR;
                }

                c->agent = &a[j];
                c->out_tail = &c->out;
                c->max_streams_conf = a[j].max_streams
                                      ? a[j].max_streams
                                      : g->max_streams;
                c->max_streams = c->max_streams_conf;

                /* a power of two >= 2 x max_streams: never over half
                   full (stream_home).  At least 2 slots: the shift
                   stays below 64 */
                shift = 63;
                for (cap = 2; cap < 2 * c->max_streams_conf; cap <<= 1) {
                    shift--;
                }

                c->streams_cap = cap;
                c->streams_shift = shift;
                c->streams = ngx_pcalloc(cycle->pool,
                            c->streams_cap * sizeof(ngx_xnap_stream_t));
                c->rbuf = ngx_alloc(XNAP_RBUF_SIZE, cycle->log);
                c->timer = ngx_pcalloc(cycle->pool, sizeof(ngx_event_t));

                if (c->streams == NULL || c->rbuf == NULL
                    || c->timer == NULL)
                {
                    if (c->rbuf) {
                        ngx_free(c->rbuf);
                    }
                    return NGX_ERROR;
                }

                c->rpos = c->rlast = c->rbuf;
                c->next_sid = 1;
                c->max_frame = XNAP_DEFAULT_MAX_FRAME;
                c->ssl = g->ssl_on;
                c->down = 1;

                c->timer->handler = ngx_http_xngin_conn_timer;
                c->timer->data = c;
                c->timer->log = cycle->log;
                c->timer->cancelable = 1;   /* don't stall graceful exit */

                c->post_ev.handler = ngx_http_xngin_conn_posted_flush;
                c->post_ev.data = c;
                c->post_ev.log = cycle->log;
                c->drain_ev.handler = ngx_http_xngin_conn_drained;
                c->drain_ev.data = c;
                c->drain_ev.log = cycle->log;

                c->next = a[j].conns;
                a[j].conns = c;

                ngx_http_xngin_conn_connect(c);
            }
        }
    }

    return NGX_OK;
}


void
ngx_http_xngin_conn_free_worker(ngx_http_xngin_main_conf_t *mmcf,
    ngx_cycle_t *cycle)
{
    ngx_uint_t               i, j, k;
    ngx_http_xngin_group_t  *g, **gp;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_conn_t   *c;
    ngx_http_xngin_ctx_t    *ctx;
    ngx_connection_t        *nc;
    ngx_queue_t             *q;

    /*
     * Worker exit.  The conn timers are cancelable so a graceful
     * shutdown doesn't wait on them — but canceling leaves the agent
     * sockets open: ngx_close_connections then trips "open socket #N
     * left in connection" (+ "aborting" under debug_points).  Close
     * every conn here instead.  Stream ctxs are request-owned and get
     * reaped by the request teardown — don't re-enter request code.
     */
    if (mmcf->groups == NULL) {
        return;
    }

    gp = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        g = gp[i];

        /* held requests: unlink only, as for stream ctxs below */
        if (g->wake_ev.posted) {
            ngx_delete_posted_event(&g->wake_ev);
        }

        while (!ngx_queue_empty(&g->waiting)) {
            q = ngx_queue_head(&g->waiting);
            ngx_queue_remove(q);
            ctx = ngx_queue_data(q, ngx_http_xngin_ctx_t, wait_q);
            ctx->wait_group = NULL;
        }
        g->nwaiting = 0;

        a = g->agents.elts;

        for (j = 0; j < g->agents.nelts; j++) {

            for (c = a[j].conns; c; c = c->next) {

                if (c->timer->timer_set) {
                    ngx_del_timer(c->timer);
                }

                if (c->post_ev.posted) {
                    ngx_delete_posted_event(&c->post_ev);
                }

                if (c->drain_ev.posted) {
                    ngx_delete_posted_event(&c->drain_ev);
                }

                for (k = 0; k < c->streams_cap; k++) {
                    if (c->streams[k].ctx) {
                        c->streams[k].ctx->conn = NULL;
                        c->streams[k].ctx = NULL;
                    }
                    c->streams[k].id = 0;
                }
                c->nstreams = 0;
                c->draining = 0;

                nc = c->pc.connection;
                if (nc) {
#if (NGX_SSL)
                    if (nc->ssl && nc->ssl->connection) {
                        SSL_free(nc->ssl->connection);
                        nc->ssl->connection = NULL;
                    }
#endif
                    if (nc->pool) {
                        ngx_destroy_pool(nc->pool);
                        nc->pool = NULL;
                    }
                    ngx_close_connection(nc);
                    c->pc.connection = NULL;
                }

                ngx_free(c->rbuf);
                c->rbuf = NULL;
                c->down = 1;
            }

            a[j].conns = NULL;
        }
    }
}


static void
ngx_http_xngin_conn_connect(ngx_http_xngin_conn_t *c)
{
    ngx_int_t            rc;
    ngx_peer_connection_t *pc;
    ngx_addr_t           *addr = ngx_http_xngin_agent_addr(c->agent);

    if (addr == NULL) {
        c->down = 1;
        ngx_http_xngin_conn_gauge(c);
        ngx_add_timer(c->timer, XNAP_RECONNECT_DELAY);
        return;
    }

    c->down = 0;   /* attempting connect */
    ngx_http_xngin_conn_gauge(c);

    pc = &c->pc;
    ngx_memzero(pc, sizeof(ngx_peer_connection_t));

    pc->sockaddr = addr->sockaddr;
    pc->socklen = addr->socklen;
    pc->name = &c->agent->url_text;

    if (addr->socklen <= sizeof(c->bound)) {
        ngx_memcpy(&c->bound, addr->sockaddr, addr->socklen);
        c->bound_len = addr->socklen;
    } else {
        c->bound_len = 0;
    }
    pc->get = ngx_event_get_peer;
    pc->log = ngx_cycle->log;
    pc->log_error = NGX_ERROR_ERR;

    rc = ngx_event_connect_peer(pc);

    if (rc == NGX_ERROR || rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_ERR, pc->log, 0,
                      "xngin: connect to agent %V failed", &c->agent->url_text);
        c->down = 1;
        c->attempt_failed = 1;
        ngx_http_xngin_conn_gauge(c);
        ngx_add_timer(c->timer, XNAP_RECONNECT_DELAY);
        return;
    }

    /* rc == NGX_OK or NGX_AGAIN */

    /* no Nagle on agent RPC conns (no-op for AF_UNIX) */
    ngx_tcp_nodelay(pc->connection);

    pc->connection->data = c;
    pc->connection->read->handler = ngx_http_xngin_conn_read;
    pc->connection->write->handler = ngx_http_xngin_conn_write;

    /* connect + TLS handshake + AGENT_HELLO deadline: a conn that never
       reaches ready must be recycled, not pinned open forever */
    ngx_add_timer(c->timer, XNAP_CONNECT_TIMEOUT);

    if (rc == NGX_OK) {
        ngx_http_xngin_conn_write(pc->connection->write);
    }
}


/* ---------- send ---------- */

/* freelist size classes (data[], the headroom included): they double,
   so tap staging (conn_pkt_stage) takes a pkt under twice its bytes.
   Other pkts, whose sizes vary per request, normalize up to the coarse
   classes 512, 4 KiB and 16 KiB (ngx_xnap_pkt_coarse) so a returned pkt
   fits a future request; the send queue charges a pkt its class.  Pkts
   above the last class are exact allocs and never cached */
static const size_t     ngx_xnap_pkt_class_cap[XNAP_PKT_NCLASS] = {
    512, 1024, 2048, 4096, 8192, 16384
};
static const ngx_uint_t ngx_xnap_pkt_class_max[XNAP_PKT_NCLASS] = {
    32, 16, 16, 16, 8, 8
};
static const ngx_uint_t ngx_xnap_pkt_coarse[XNAP_PKT_NCLASS] = {
    0, 3, 3, 3, 5, 5
};

/* the 4 KiB class: the smallest a tap's NOTIFY waits in (conn_tap_pkt) */
#define XNAP_PKT_TAP_MIN  3


/* the smallest class whose pkt holds `cap` bytes of data[];
   XNAP_PKT_NCLASS above the last class */
static ngx_inline ngx_uint_t
ngx_http_xngin_pkt_class(size_t cap)
{
    ngx_uint_t  i;

    for (i = 0; i < XNAP_PKT_NCLASS; i++) {
        if (cap <= ngx_xnap_pkt_class_cap[i]) {
            break;
        }
    }

    return i;
}


/* a pkt of class i: off its freelist, else a fresh one */
static ngx_xnap_pkt_t *
ngx_http_xngin_pkt_class_get(ngx_http_xngin_conn_t *c, ngx_uint_t i)
{
    ngx_xnap_pkt_t  *pkt;

    pkt = c->free_pkts[i];

    if (pkt) {
        c->free_pkts[i] = pkt->next;
        c->nfree_pkts[i]--;

    } else {
        pkt = ngx_alloc(sizeof(ngx_xnap_pkt_t) + ngx_xnap_pkt_class_cap[i],
                        ngx_cycle->log);
        if (pkt == NULL) {
            return NULL;
        }
        pkt->cap = ngx_xnap_pkt_class_cap[i];
    }

    return pkt;
}


static ngx_xnap_pkt_t *
ngx_http_xngin_pkt_get(ngx_http_xngin_conn_t *c, size_t cap)
{
    ngx_xnap_pkt_t  *pkt;
    ngx_uint_t       i, j;

    i = ngx_http_xngin_pkt_class(cap);

    if (i == XNAP_PKT_NCLASS) {
        pkt = ngx_alloc(sizeof(ngx_xnap_pkt_t) + cap, ngx_cycle->log);
        if (pkt) {
            pkt->cap = cap;
        }
        return pkt;
    }

    i = ngx_xnap_pkt_coarse[i];

    /* own class first, then any larger class */
    for (j = i; j < XNAP_PKT_NCLASS; j++) {
        if (c->free_pkts[j]) {
            return ngx_http_xngin_pkt_class_get(c, j);
        }
    }

    return ngx_http_xngin_pkt_class_get(c, i);
}


/* take a borrowed pkt off its ctx's list */
static void
ngx_http_xngin_pkt_unborrow(ngx_xnap_pkt_t *pkt)
{
    *pkt->bprev = pkt->bnext;

    if (pkt->bnext) {
        pkt->bnext->bprev = pkt->bprev;
    }

    pkt->bprev = NULL;
}


/* a pkt of conn_queue_ref (cap 0) leaves the out queue: off its ctx's
   list, or, once that request ended, free the copy of its bytes */
static void
ngx_http_xngin_pkt_ref_done(ngx_xnap_pkt_t *pkt)
{
    if (pkt->bprev) {
        ngx_http_xngin_pkt_unborrow(pkt);
    }

    if (pkt->heap) {
        ngx_free(pkt->frame);
    }
}


#define XNAP_EXT_FREE_MAX   32

static void
ngx_http_xngin_pkt_put(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t *pkt)
{
    ngx_uint_t  i;

    if (pkt->cap == 0) {
        ngx_http_xngin_pkt_ref_done(pkt);

        /* header-only descriptor pkt (zero-copy queue_ref): freelist
           it too — every BODY frame was a malloc+free otherwise */
        if (c->nfree_ext < XNAP_EXT_FREE_MAX) {
            pkt->next = c->free_ext;
            c->free_ext = pkt;
            c->nfree_ext++;
            return;
        }
        ngx_free(pkt);
        return;
    }

    i = ngx_http_xngin_pkt_class(pkt->cap);

    if (i == XNAP_PKT_NCLASS
        || pkt->cap != ngx_xnap_pkt_class_cap[i]
        || c->nfree_pkts[i] >= ngx_xnap_pkt_class_max[i])
    {
        ngx_free(pkt);
        return;
    }

    pkt->next = c->free_pkts[i];
    c->free_pkts[i] = pkt;
    c->nfree_pkts[i]++;
}


static ngx_int_t
ngx_http_xngin_conn_flush(ngx_http_xngin_conn_t *c);


void
ngx_http_xngin_pkt_discard(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t *pkt)
{
    ngx_http_xngin_pkt_put(c, pkt);
}


/* bound the tap bytes the kernel holds ahead of request frames: once
   per conn, before its first tap frame is queued */
static void
ngx_http_xngin_tap_lowat(ngx_http_xngin_conn_t *c)
{
#ifdef TCP_NOTSENT_LOWAT
    int  v = XNAP_TAP_NOTSENT_LOWAT;

    if (c->tap_lowat) {
        return;
    }

    c->tap_lowat = 1;

#if (NGX_HAVE_UNIX_DOMAIN)
    if (c->pc.sockaddr->sa_family == AF_UNIX) {
        return;
    }
#endif

    if (setsockopt(c->pc.connection->fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT,
                   (const void *) &v, sizeof(int))
        == -1)
    {
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, ngx_socket_errno,
                      "xngin: setsockopt(TCP_NOTSENT_LOWAT) to %V failed",
                      &c->agent->url_text);
    }
#endif
}


/* the first frame start at or after `link` that no partly sent bytes
   precede: past a mid-write head pkt, the bytes of a TLS record
   awaiting its retry, and the rest of a frame split over pkts */
static ngx_xnap_pkt_t **
ngx_http_xngin_out_boundary(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t **link)
{
    ngx_xnap_pkt_t  **pp;
    size_t            busy, off;

    busy = c->out_busy;
    if (c->out && c->out->pos != c->out->frame) {
        busy = ngx_max(busy, (size_t) (c->out->last - c->out->pos));
    }

    off = 0;

    for (pp = &c->out; pp != link && off < busy; pp = &(*pp)->next) {
        off += (*pp)->last - (*pp)->pos;
    }

    while (*link && (off < busy || (*link)->cont)) {
        off += (*link)->last - (*link)->pos;
        link = &(*link)->next;
    }

    return link;
}


/* link one frame (pkts first..last) into the out queue.  A tap frame
   goes to the tail; any other frame goes ahead of the queued tap
   frames not yet on the wire (a tap frame is one pkt, so that is a
   frame boundary).  No tap frames queued: a plain tail append.  The
   stall clock (write_progress) runs while non-tap bytes are queued */
static void
ngx_http_xngin_out_link(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t *first,
    ngx_xnap_pkt_t *last, ngx_uint_t tap)
{
    ngx_xnap_pkt_t  **link, *p;
    size_t            n;

    n = 0;

    for (p = first; /* void */; p = p->next) {
        p->tap = tap ? 1 : 0;
        p->cont = (p != first);
        n += p->last - p->pos;
        if (p == last) {
            break;
        }
    }

    if (tap) {
        if (c->tap_link == NULL) {
            c->tap_link = c->out_tail;
        }
        link = c->out_tail;

    } else {
        if (c->out_req == 0) {
            c->write_progress = ngx_current_msec;
        }
        c->out_req += n;

        if (c->tap_link == NULL) {
            link = c->out_tail;

        } else {
            link = ngx_http_xngin_out_boundary(c, c->tap_link);
            c->tap_link = &last->next;
        }
    }

    last->next = *link;
    *link = first;

    if (c->out_tail == link) {
        c->out_tail = &last->next;
    }
}


/* drop `n` written bytes off the queue head; 1: stopped mid-pkt */
static ngx_uint_t
ngx_http_xngin_out_consume(ngx_http_xngin_conn_t *c, size_t n)
{
    ngx_xnap_pkt_t  *pkt;
    size_t           i;

    c->out_bytes -= n;
    ngx_http_xngin_conn_gauge(c);

    /* the agent is reading: restart the stall clock */
    if (n > 0) {
        c->write_progress = ngx_current_msec;
    }

    while (c->out && n > 0) {
        pkt = c->out;
        i = pkt->last - pkt->pos;

        if (n < i) {
            pkt->pos += n;
            if (!pkt->tap) {
                c->out_req -= n;
            }
            return 1;
        }

        n -= i;
        if (!pkt->tap) {
            c->out_req -= i;
        }

        c->out = pkt->next;
        if (c->tap_link == &pkt->next) {
            c->tap_link = &c->out;
        }
        if (c->out == NULL) {
            c->out_tail = &c->out;
            c->tap_link = NULL;
            if (c->draining && c->nstreams == 0) {
                ngx_http_xngin_conn_drain_check(c);
            }
        }
        c->out_mem -= pkt->charge;
        if (pkt == c->pong) {
            c->pong = NULL;
        }
        ngx_http_xngin_pkt_put(c, pkt);
    }

    return 0;
}


ngx_int_t
ngx_http_xngin_conn_queue(ngx_http_xngin_conn_t *c, u_char type,
    uint32_t flags, uint64_t sid, uint64_t fid, u_char *payload, size_t len)
{
    ngx_xnap_pkt_t *pkt;
    size_t          flen, hlen;
    u_char         *p;
    ngx_uint_t      tap;

    if (c->down || c->pc.connection == NULL) {
        return NGX_ERROR;
    }

    tap = type & XNAP_FRAME_TAP;
    type &= ~XNAP_FRAME_TAP;

    flen = 1 + 4 + ngx_xnap_varint_len(sid) + ngx_xnap_varint_len(fid);

    if (len > XNAP_MAX_FRAME_HARD - flen || flen + len > c->max_frame) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "xngin: refusing to send %uz byte %d frame to %V",
                      len, type, &c->agent->url_text);
        return NGX_ERROR;
    }

    flen += len;
    hlen = ngx_xnap_varint_len(flen);

    if (sid && XNGIN_FAULT_HIT(CONN_QUEUE, type | tap)) {
        return NGX_ERROR;
    }

    pkt = ngx_http_xngin_pkt_get(c, hlen + flen);
    if (pkt == NULL) {
        return NGX_ERROR;
    }

    p = pkt->data;
    p = xnap_enc_varint(p, flen);
    *p++ = type;
    *p++ = (u_char) (flags >> 24);
    *p++ = (u_char) (flags >> 16);
    *p++ = (u_char) (flags >> 8);
    *p++ = (u_char) flags;
    p = xnap_enc_varint(p, sid);
    p = xnap_enc_varint(p, fid);

    if (len) {
        p = ngx_cpymem(p, payload, len);
    }

    pkt->pos = pkt->data;
    pkt->last = p;
    pkt->frame = pkt->data;

    c->out_bytes += pkt->last - pkt->pos;
    ngx_http_xngin_conn_gauge(c);
    pkt->charge = sizeof(ngx_xnap_pkt_t) + pkt->cap;
    c->out_mem += pkt->charge;

    if (tap) {
        ngx_http_xngin_tap_lowat(c);
    }

    ngx_http_xngin_out_link(c, pkt, pkt, tap);

    if (type == XNAP_FRAME_PONG) {
        c->pong = pkt;
    }

    return NGX_OK;
}


/* conn-scoped control frames (PING) jump the data queue, to its
   first frame boundary (see ngx_http_xngin_out_boundary) */
ngx_int_t
ngx_http_xngin_conn_queue_head(ngx_http_xngin_conn_t *c, u_char type,
    uint32_t flags, uint64_t sid, uint64_t fid, u_char *payload,
    size_t len)
{
    ngx_xnap_pkt_t *pkt, **link;
    size_t          flen, hlen;
    u_char         *p;

    if (c->down || c->pc.connection == NULL) {
        return NGX_ERROR;
    }

    flen = 1 + 4 + ngx_xnap_varint_len(sid) + ngx_xnap_varint_len(fid);

    if (len > XNAP_MAX_FRAME_HARD - flen || flen + len > c->max_frame) {
        return NGX_ERROR;
    }

    flen += len;
    hlen = ngx_xnap_varint_len(flen);

    pkt = ngx_http_xngin_pkt_get(c, hlen + flen);
    if (pkt == NULL) {
        return NGX_ERROR;
    }

    p = pkt->data;
    p = xnap_enc_varint(p, flen);
    *p++ = type;
    *p++ = (u_char) (flags >> 24);
    *p++ = (u_char) (flags >> 16);
    *p++ = (u_char) (flags >> 8);
    *p++ = (u_char) flags;
    p = xnap_enc_varint(p, sid);
    p = xnap_enc_varint(p, fid);

    if (len) {
        p = ngx_cpymem(p, payload, len);
    }

    pkt->pos = pkt->data;
    pkt->last = p;
    pkt->frame = pkt->data;

    if (c->out_req == 0) {
        c->write_progress = ngx_current_msec;
    }
    c->out_req += pkt->last - pkt->pos;
    c->out_bytes += pkt->last - pkt->pos;
    ngx_http_xngin_conn_gauge(c);
    pkt->charge = sizeof(ngx_xnap_pkt_t) + pkt->cap;
    c->out_mem += pkt->charge;
    pkt->tap = 0;
    pkt->cont = 0;

    link = ngx_http_xngin_out_boundary(c, &c->out);

    pkt->next = *link;
    *link = pkt;

    if (c->out_tail == link) {
        c->out_tail = &pkt->next;
    }

    if (c->tap_link == link) {
        c->tap_link = &pkt->next;
    }

    return NGX_OK;
}


ngx_int_t
ngx_http_xngin_conn_send(ngx_http_xngin_conn_t *c, u_char type,
    uint32_t flags, uint64_t sid, uint64_t fid, u_char *payload, size_t len)
{
    ngx_int_t rc;

    rc = ngx_http_xngin_conn_queue(c, type, flags, sid, fid, payload, len);
    if (rc != NGX_OK) {
        return rc;
    }

    ngx_http_xngin_conn_write(c->pc.connection->write);

    return NGX_OK;
}


/* zero-copy queue: the frame is emitted as two pkts — an owned header
   pkt followed by a borrowed pkt that references `payload` directly.
   The borrowed pkt is linked on ctx->borrowed until it is written or
   the conn closes; the caller guarantees the memory stays valid until
   then, or until ngx_http_xngin_ctx_materialize() runs for `ctx`
   (ctx_abort, from the request cleanup: before the pool memory can be
   freed).  So `ctx` is the one that has a cleanup: a response ctx has
   none, its callers pass rctx->parent */
ngx_int_t
ngx_http_xngin_conn_queue_ref(ngx_http_xngin_conn_t *c, u_char type,
    uint32_t flags, uint64_t sid, uint64_t fid, u_char *payload,
    size_t len, ngx_http_xngin_ctx_t *ctx)
{
    ngx_xnap_pkt_t  *pkt, *ext;
    size_t           flen, hlen;
    u_char          *p;

    if (len == 0 || payload == NULL) {
        return ngx_http_xngin_conn_queue(c, type, flags, sid, fid,
                                         payload, len);
    }

    if (c->down || c->pc.connection == NULL) {
        return NGX_ERROR;
    }

    flen = 1 + 4 + ngx_xnap_varint_len(sid) + ngx_xnap_varint_len(fid);

    if (len > XNAP_MAX_FRAME_HARD - flen || flen + len > c->max_frame) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "xngin: refusing to send %uz byte %d frame to %V",
                      len, type, &c->agent->url_text);
        return NGX_ERROR;
    }

    flen += len;
    hlen = ngx_xnap_varint_len(flen);

    if (sid && XNGIN_FAULT_HIT(CONN_QUEUE_REF, type)) {
        return NGX_ERROR;
    }

    pkt = ngx_http_xngin_pkt_get(c, hlen + flen - len);
    if (pkt == NULL) {
        return NGX_ERROR;
    }

    p = pkt->data;
    p = xnap_enc_varint(p, flen);
    *p++ = type;
    *p++ = (u_char) (flags >> 24);
    *p++ = (u_char) (flags >> 16);
    *p++ = (u_char) (flags >> 8);
    *p++ = (u_char) flags;
    p = xnap_enc_varint(p, sid);
    p = xnap_enc_varint(p, fid);

    pkt->pos = pkt->data;
    pkt->last = p;
    pkt->frame = pkt->data;

    ext = c->free_ext;
    if (ext) {
        c->free_ext = ext->next;
        c->nfree_ext--;
    } else {
        ext = ngx_alloc(sizeof(ngx_xnap_pkt_t), ngx_cycle->log);
        if (ext == NULL) {
            ngx_http_xngin_pkt_put(c, pkt);
            return NGX_ERROR;
        }
    }

    ext->pos = payload;
    ext->last = payload + len;
    ext->frame = payload;
    ext->cap = 0;
    ext->heap = 0;
    ext->conn = c;

    ext->bnext = ctx->borrowed;
    ext->bprev = &ctx->borrowed;
    if (ext->bnext) {
        ext->bnext->bprev = &ext->bnext;
    }
    ctx->borrowed = ext;

    c->out_bytes += (pkt->last - pkt->pos) + (ext->last - ext->pos);
    ngx_http_xngin_conn_gauge(c);
    pkt->charge = sizeof(ngx_xnap_pkt_t) + pkt->cap;
    ext->charge = sizeof(ngx_xnap_pkt_t) + len;
    c->out_mem += pkt->charge + ext->charge;

    pkt->next = ext;
    ngx_http_xngin_out_link(c, pkt, ext, 0);

    return NGX_OK;
}


/*
 * The request ends: give each of its borrowed pkts still queued, on
 * whatever conn (a retry picks another one), its own copy of the bytes
 * left to send.  In place: the pkt keeps its slot in the out queue and
 * its charge, and no queue is walked, so the cost is the request's own
 * pkts however long the backlog of a stalled agent is.  `cont` stays
 * set: the copy of a partly sent pkt is still the middle of a frame
 * (out_boundary).
 *
 * No memory for a copy: the frame's header, queued ahead of it and
 * maybe sent, promised the bytes, so nothing more can go out on that
 * conn.  It is reset (conn_reset: closed on the posted event, as this
 * can run under the conn's own parser or a request filter), and the
 * request's other pkts on it are dropped with it.  A dropped pkt stays
 * queued, empty: nothing is written before the close, which frees it
 * and settles the counters
 */
void
ngx_http_xngin_ctx_materialize(ngx_http_xngin_ctx_t *ctx)
{
    size_t                  n;
    u_char                 *p;
    ngx_xnap_pkt_t         *pkt;
    ngx_http_xngin_conn_t  *c;

    while (ctx->borrowed) {
        pkt = ctx->borrowed;
        ngx_http_xngin_pkt_unborrow(pkt);

        c = pkt->conn;

        if (!c->reset) {
            n = pkt->last - pkt->pos;

            p = XNGIN_FAULT_HIT(MATERIALIZE, 0)
                ? NULL : ngx_alloc(n, ngx_cycle->log);

            if (p) {
                pkt->last = ngx_cpymem(p, pkt->pos, n);
                pkt->pos = p;
                pkt->frame = p;
                pkt->heap = 1;
                continue;
            }

            ngx_log_error(NGX_LOG_CRIT, ngx_cycle->log, 0,
                          "xngin: materialize alloc failed (%uz), "
                          "resetting the conn to agent %V",
                          n, &c->agent->url_text);

            ngx_http_xngin_conn_reset(c);
        }

        /* must not point at the request's memory any more */
        pkt->pos = pkt->data;
        pkt->last = pkt->data;
        pkt->frame = pkt->data;
    }
}


u_char *
ngx_http_xngin_conn_pkt_reserve(ngx_http_xngin_conn_t *c, size_t cap,
    ngx_xnap_pkt_t **pkt_out)
{
    ngx_xnap_pkt_t *pkt;

    if (c->down || c->pc.connection == NULL) {
        return NULL;
    }

    if (XNGIN_FAULT_HIT(PKT_RESERVE, 0)) {
        return NULL;
    }

    pkt = ngx_http_xngin_pkt_get(c, XNAP_PKT_HEADROOM + cap);
    if (pkt == NULL) {
        return NULL;
    }

    *pkt_out = pkt;
    return pkt->data + XNAP_PKT_HEADROOM;
}


/*
 * Tap staging: the BODY frame a tap fills across calls holds the bytes
 * it has, not the frame it will be.  The pkt is the smallest freelist
 * class for `need` payload bytes (at most `full`, the frame's payload)
 * and the headroom, so it is under 2 x (bytes + XNAP_PKT_HEADROOM), or
 * the 512-byte class.  *pkt NULL: a new pkt; else the first `fill`
 * payload bytes move to the new one and the old pkt goes back to its
 * freelist.  On failure *pkt is unchanged and still the caller's.
 * A frame's payload always fits the last (16 KiB) class: max_frame
 * cannot grow past the 16 KiB default (an agent can only lower it) and
 * `full` is at most max_frame less the headroom.  A pkt past the last
 * class is refused with an alert: a larger frame size needs a staging
 * path for exact pkts first
 */
ngx_int_t
ngx_http_xngin_conn_pkt_stage(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t **pkt,
    size_t fill, size_t need, size_t full)
{
    size_t           cap;
    ngx_uint_t       i;
    ngx_xnap_pkt_t  *old = *pkt, *np;

    if (c->down || c->pc.connection == NULL) {
        return NGX_ERROR;
    }

    need = ngx_min(need, full);
    cap = XNAP_PKT_HEADROOM + need;

    i = ngx_http_xngin_pkt_class(cap);

    if (i == XNAP_PKT_NCLASS) {
        /* unreachable while max_frame <= 16 KiB (see above) */
        ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, 0,
                      "xngin: tap pkt of %uz bytes past the last class",
                      cap);
        return NGX_ERROR;
    }

    np = ngx_http_xngin_pkt_class_get(c, i);
    if (np == NULL) {
        return NGX_ERROR;
    }

    if (old) {
        ngx_memcpy(np->data + XNAP_PKT_HEADROOM,
                   old->data + XNAP_PKT_HEADROOM, fill);
        ngx_http_xngin_pkt_put(c, old);
    }

    *pkt = np;

    return NGX_OK;
}


/*
 * The pkt a tap's NOTIFY of `len` payload bytes at `src` waits in
 * until tap_open queues it.  The tap is charged that pkt's cap against
 * the tap share of the send queue (conn_tap_room) meanwhile, so it is
 * sized from the encoded length, never from a bound: the coarse class
 * of `len` (as conn_pkt_reserve picks it) but at least the 4 KiB
 * class, which every fast-path bound reserves (its fixed allowance
 * alone is past 512 bytes), so a NOTIFY is charged the same on either
 * dispatch path; past the last class an exact pkt of `len` and the
 * headroom.  A class pkt comes from that class, never from a larger
 * freelist.  *pkt: the pkt `src` was encoded into, or NULL; it is kept
 * when no larger than the target, else `src` is copied into a new pkt
 * first and the old one goes back to its freelist.  On failure *pkt
 * is unchanged
 */
ngx_int_t
ngx_http_xngin_conn_tap_pkt(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t **pkt,
    u_char *src, size_t len)
{
    size_t           cap;
    ngx_uint_t       i;
    ngx_xnap_pkt_t  *np;

    if (c->down || c->pc.connection == NULL) {
        return NGX_ERROR;
    }

    cap = XNAP_PKT_HEADROOM + len;
    i = ngx_http_xngin_pkt_class(cap);

    if (i < XNAP_PKT_NCLASS) {
        i = ngx_max(ngx_xnap_pkt_coarse[i], XNAP_PKT_TAP_MIN);
        cap = ngx_xnap_pkt_class_cap[i];
    }

    if (*pkt && (*pkt)->cap <= cap) {
        return NGX_OK;
    }

    if (i < XNAP_PKT_NCLASS) {
        np = ngx_http_xngin_pkt_class_get(c, i);

    } else {
        np = ngx_alloc(sizeof(ngx_xnap_pkt_t) + cap, ngx_cycle->log);
        if (np) {
            np->cap = cap;
        }
    }

    if (np == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(np->data + XNAP_PKT_HEADROOM, src, len);

    if (*pkt) {
        ngx_http_xngin_pkt_put(c, *pkt);
    }

    *pkt = np;

    return NGX_OK;
}


ngx_int_t
ngx_http_xngin_conn_pkt_commit(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t *pkt,
    u_char type, uint32_t flags, uint64_t sid, uint64_t fid,
    size_t payload_len)
{
    size_t      flen;
    u_char     *payload, *p;
    ngx_uint_t  tap;

    tap = type & XNAP_FRAME_TAP;
    type &= ~XNAP_FRAME_TAP;

    payload = pkt->data + XNAP_PKT_HEADROOM;
    flen = 1 + 4 + ngx_xnap_varint_len(sid) + ngx_xnap_varint_len(fid)
           + payload_len;

    if (flen > c->max_frame) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "xngin: refusing to send %uz byte %d frame to %V",
                      flen, type, &c->agent->url_text);
        ngx_http_xngin_pkt_put(c, pkt);
        return NGX_ERROR;
    }

    /* whole header is written back-to-front into the headroom gap:
       flen varint lands first, so back up the total header size */
    p = payload - ngx_xnap_varint_len(flen) - 1 - 4
        - ngx_xnap_varint_len(sid) - ngx_xnap_varint_len(fid);
    pkt->pos = p;
    pkt->frame = p;

    p = xnap_enc_varint(p, flen);
    *p++ = type;
    *p++ = (u_char) (flags >> 24);
    *p++ = (u_char) (flags >> 16);
    *p++ = (u_char) (flags >> 8);
    *p++ = (u_char) flags;
    p = xnap_enc_varint(p, sid);
    p = xnap_enc_varint(p, fid);

    pkt->last = payload + payload_len;

    c->out_bytes += pkt->last - pkt->pos;
    ngx_http_xngin_conn_gauge(c);
    pkt->charge = sizeof(ngx_xnap_pkt_t) + pkt->cap;
    c->out_mem += pkt->charge;

    if (tap) {
        ngx_http_xngin_tap_lowat(c);
    }

    ngx_http_xngin_out_link(c, pkt, pkt, tap);

    return NGX_OK;
}


void
ngx_http_xngin_conn_flush_conn(ngx_http_xngin_conn_t *c)
{
    if (c->pc.connection) {
        ngx_http_xngin_conn_write(c->pc.connection->write);
    }
}


/* posted flush for the dispatch/stream paths: a request's enqueues
   drain in one writev at the end of the event-loop pass instead of a
   writev per dispatch.  post_ev is module-owned — pc.connection->write
   dies with conn_close, which a posted-event UAF would follow. */
static void
ngx_http_xngin_conn_posted_flush(ngx_event_t *ev)
{
    ngx_http_xngin_conn_t *c = ev->data;

    if (c->reset) {
        c->reset = 0;
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: agent %V conn reset: no memory for its "
                      "send queue", &c->agent->url_text);
        ngx_http_xngin_conn_close(c);
        return;
    }

    if (!c->down && c->pc.connection && c->out) {
        ngx_http_xngin_conn_write(c->pc.connection->write);
    }
}


void
ngx_http_xngin_conn_post(ngx_http_xngin_conn_t *c)
{
    if (!c->down && c->pc.connection && c->out) {
        ngx_post_event(&c->post_ev, &ngx_posted_events);
    }
}


/* no memory for the conn's send queue: a stream's ABORT could not be
   queued (the agent would keep the half-sent stream until the conn
   ends), or the bytes of a queued frame were lost with their request
   (ctx_materialize).  Close the conn on the posted event, not here —
   the caller may be inside a request filter, and conn_close fails the
   other streams synchronously.  Until then nothing is written to it
   (conn_write) and no pick returns it (conn_usable) */
void
ngx_http_xngin_conn_reset(ngx_http_xngin_conn_t *c)
{
    if (c->down || c->pc.connection == NULL) {
        return;     /* already closed: the agent has seen the EOF */
    }

    c->reset = 1;
    ngx_post_event(&c->post_ev, &ngx_posted_events);
}


/*
 * End a stream whose slot the caller has freed: ABORT it (`type` is
 * XNAP_FRAME_ABORT, with XNAP_FRAME_TAP for a tap) at the stream's next
 * frame id, which advances only when the frame was queued.  `send`
 * writes at once, for event context; otherwise the flush is posted, as
 * the caller may be inside a request or response filter, where a
 * failing write would close the conn and fail its other streams.  An
 * ABORT that cannot be queued resets the conn (conn_reset): the agent
 * would keep the stream until the conn ends, while the freed slot here
 * takes the next stream.
 */
void
ngx_http_xngin_stream_abort(ngx_http_xngin_conn_t *c, u_char type,
    uint64_t sid, uint64_t *fid, ngx_uint_t send)
{
    ngx_int_t  rc;

    if (send) {
        rc = ngx_http_xngin_conn_send(c, type, 0, sid, *fid, NULL, 0);

    } else {
        rc = ngx_http_xngin_conn_queue(c, type, 0, sid, *fid, NULL, 0);
    }

    if (rc != NGX_OK) {
        ngx_http_xngin_conn_reset(c);
        return;
    }

    (*fid)++;

    if (!send) {
        ngx_http_xngin_conn_post(c);
    }
}


static ngx_int_t
ngx_http_xngin_conn_flush(ngx_http_xngin_conn_t *c)
{
    ssize_t           n;
    ngx_xnap_pkt_t   *pkt;
    ngx_connection_t *nc = c->pc.connection;
    struct iovec      iov[NGX_IOVS_PREALLOCATE];   /* ≤ IOV_MAX on Solaris */
    ngx_iovec_t       vec;

    vec.iovs = iov;
    vec.nalloc = NGX_IOVS_PREALLOCATE;

    if (c->ssl) {
        /* TLS conns can't writev — coalesce queued pkts into sbuf so
           one nc->send carries a whole batch (one SSL record) instead
           of a record per pkt.  sbuf holds the largest frame cap a
           conn can negotiate (16k ≈ TLS record max: max_frame starts
           there on every conn and HELLO only lowers it) and is
           allocated lazily. */
        if (c->sbuf == NULL) {
            c->sbuf = ngx_alloc(XNAP_DEFAULT_MAX_FRAME, ngx_cycle->log);
            if (c->sbuf == NULL) {
                return NGX_ERROR;
            }
        }

        while (c->out) {
            size_t  fill = 0;

            for (pkt = c->out; pkt && fill < c->max_frame;
                 pkt = pkt->next)
            {
                size_t avail = pkt->last - pkt->pos;
                size_t chunk = ngx_min(avail, c->max_frame - fill);

                ngx_memcpy(c->sbuf + fill, pkt->pos, chunk);
                fill += chunk;
                if (chunk < avail) {
                    break;   /* sbuf full mid-pkt */
                }
            }

            if (fill == 0) {
                return NGX_ERROR;   /* empty pkt queued — desync */
            }

            n = nc->send(nc, c->sbuf, fill);

            if (n == NGX_ERROR) {
                return NGX_ERROR;
            }

            if (n == NGX_AGAIN) {
                /* SSL_write is retried with these bytes */
                c->out_busy = fill;
                nc->write->ready = 0;
                return NGX_AGAIN;
            }

            c->out_busy = 0;

            /* SSL_write took the whole batch (no partial writes), even
               one that ended mid-pkt: the socket may take more, and no
               write event would come for the rest — keep going */
            (void) ngx_http_xngin_out_consume(c, n);
        }

        return NGX_OK;
    }

    while (c->out) {
        /* gather the whole out queue into one writev */
        vec.count = 0;
        vec.size = 0;
        for (pkt = c->out; pkt && vec.count < vec.nalloc; pkt = pkt->next) {
            iov[vec.count].iov_base = pkt->pos;
            iov[vec.count].iov_len = pkt->last - pkt->pos;
            vec.size += pkt->last - pkt->pos;
            vec.count++;
        }

        n = ngx_writev(nc, &vec);

        /* ngx_writev (unlike ngx_unix_send) does not clear wev->ready on a
           short write; do it ourselves or the write event never re-arms
           and the queue stalls */
        if (n < (ssize_t) vec.size) {
            nc->write->ready = 0;
        }

        if (n == NGX_ERROR) {
            return NGX_ERROR;
        }

        if (n == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (ngx_http_xngin_out_consume(c, n)) {
            return NGX_AGAIN;
        }
    }

    return NGX_OK;
}


#if (NGX_SSL)

static void ngx_http_xngin_conn_ssl_done(ngx_http_xngin_conn_t *c);
static ngx_int_t ngx_http_xngin_ssl_check_name(ngx_connection_t *nc,
    ngx_str_t *name);


/* SNI: skip empty names, literals, and IPs (RFC 6066) */
static ngx_int_t
ngx_http_xngin_ssl_name(ngx_http_xngin_conn_t *c)
{
    ngx_connection_t *nc = c->pc.connection;
    ngx_str_t        *name = &c->agent->group->ssl_server_name;
    u_char           *p;

#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME

    if (name->len == 0 || *name->data == '['
        || ngx_inet_addr(name->data, name->len) != INADDR_NONE)
    {
        return NGX_OK;
    }

    /* SSL_set_tlsext_host_name() needs a null-terminated string */
    p = ngx_pnalloc(nc->pool, name->len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    (void) ngx_cpystrn(p, name->data, name->len + 1);

    if (SSL_set_tlsext_host_name(nc->ssl->connection, (char *) p) == 0) {
        ngx_ssl_error(NGX_LOG_ERR, nc->log, 0,
                      "SSL_set_tlsext_host_name(\"%s\") failed", p);
        return NGX_ERROR;
    }
#endif

    return NGX_OK;
}


static void
ngx_http_xngin_conn_ssl_handshake_handler(ngx_connection_t *nc)
{
    ngx_http_xngin_conn_t *c = nc->data;

    /* openssl hijacked rev/wev handlers during the handshake — restore */
    nc->read->handler = ngx_http_xngin_conn_read;
    nc->write->handler = ngx_http_xngin_conn_write;

    if (nc->write->timer_set) {
        ngx_del_timer(nc->write);
    }

    if (!nc->ssl->handshaked) {
        ngx_log_error(NGX_LOG_ERR, nc->log, 0,
                      "xngin: ssl handshake to agent %V failed",
                      &c->agent->url_text);
        ngx_http_xngin_conn_close(c);
        return;
    }

    ngx_http_xngin_conn_ssl_done(c);
}


/* engine is the TLS client: create the connection ctx and drive the
   handshake; on completion verify the agent cert before HELLO */
static void
ngx_http_xngin_conn_ssl_handshake(ngx_http_xngin_conn_t *c)
{
    ngx_connection_t *nc = c->pc.connection;
    ngx_int_t         rc;

    if (nc->ssl == NULL) {
        /* ngx_ssl_create_connection allocates from c->pool; agent conns
           have none by default (upstream does the same) */
        if (nc->pool == NULL) {
            nc->pool = ngx_create_pool(256, nc->log);
            if (nc->pool == NULL) {
                ngx_http_xngin_conn_close(c);
                return;
            }
            nc->pool->log = nc->log;
        }

        if (ngx_ssl_create_connection(c->agent->group->ssl, nc,
                                      NGX_SSL_BUFFER|NGX_SSL_CLIENT)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, nc->log, 0,
                          "xngin: ssl init for agent %V failed",
                          &c->agent->url_text);
            ngx_http_xngin_conn_close(c);
            return;
        }

        if (ngx_http_xngin_ssl_name(c) != NGX_OK) {
            ngx_http_xngin_conn_close(c);
            return;
        }
    }

    nc->ssl->handler = ngx_http_xngin_conn_ssl_handshake_handler;

    rc = ngx_ssl_handshake(nc);

    if (rc == NGX_AGAIN) {
        if (!nc->write->timer_set) {
            ngx_add_timer(nc->write, XNAP_SSL_HANDSHAKE_TIMEOUT);
        }
        return;
    }

    if (rc == NGX_ERROR) {
        ngx_http_xngin_conn_close(c);
        return;
    }

    /* NGX_OK/NGX_DONE — handshaked inline (unlikely but cheap) */
    ngx_http_xngin_conn_ssl_done(c);
}


static void
ngx_http_xngin_conn_ssl_done(ngx_http_xngin_conn_t *c)
{
    ngx_connection_t *nc = c->pc.connection;
    long              rc;

    rc = SSL_get_verify_result(nc->ssl->connection);
    if (rc != X509_V_OK) {
        ngx_log_error(NGX_LOG_ERR, nc->log, 0,
                      "xngin: agent %V certificate verify failed (%l)",
                      &c->agent->url_text, rc);
        ngx_http_xngin_conn_close(c);
        return;
    }

    if (c->agent->group->ssl_server_name.len
        && ngx_http_xngin_ssl_check_name(nc,
                                         &c->agent->group->ssl_server_name)
           != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, nc->log, 0,
                      "xngin: agent %V certificate name mismatch",
                      &c->agent->url_text);
        ngx_http_xngin_conn_close(c);
        return;
    }

    c->ssl_ready = 1;
    ngx_http_xngin_conn_write(nc->write);
}


/*
 * The agent certificate against ssl_server_name: the server's own
 * ngx_ssl_check_host() first.  Angie's, and nginx's before 1.31.7,
 * match an IP address against the DNS SANs only and never take an
 * address named in an iPAddress SAN alone; an IP address that check
 * rejects is matched against the iPAddress SANs too.
 */
static ngx_int_t
ngx_http_xngin_ssl_check_name(ngx_connection_t *nc, ngx_str_t *name)
{
#ifdef X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT
    X509       *cert;
    u_char     *addr;
    size_t      alen;
    ngx_int_t   rc;
    in_addr_t   addr4;
#if (NGX_HAVE_INET6)
    u_char      addr6[16];
#endif

    if (ngx_ssl_check_host(nc, name) == NGX_OK) {
        return NGX_OK;
    }

    addr4 = ngx_inet_addr(name->data, name->len);

    if (addr4 != INADDR_NONE) {
        addr = (u_char *) &addr4;
        alen = 4;

#if (NGX_HAVE_INET6)
    } else if (name->len > 2 && name->data[0] == '['
               && name->data[name->len - 1] == ']'
               && ngx_inet6_addr(name->data + 1, name->len - 2, addr6)
                  == NGX_OK)
    {
        addr = addr6;
        alen = 16;
#endif

    } else {
        return NGX_ERROR;
    }

    cert = SSL_get_peer_certificate(nc->ssl->connection);
    if (cert == NULL) {
        return NGX_ERROR;
    }

    rc = (X509_check_ip(cert, addr, alen, 0) == 1) ? NGX_OK : NGX_ERROR;

    X509_free(cert);

    return rc;

#else

    return ngx_ssl_check_host(nc, name);

#endif
}

#endif  /* NGX_SSL */


/* PUSH only when a CONTROL op can take effect: some ban kind stores
   bans, a verdict cache exists for cache-drop, or a group lists an
   upstream for peer-down / peer-up.  A CONTROL frame that arrives
   anyway is still read and dropped op by op */
static ngx_uint_t
ngx_http_xngin_conn_caps(void)
{
    ngx_uint_t                   caps;
    ngx_http_xngin_main_conf_t  *mmcf;

    caps = XNAP_CAP_BODY | XNAP_CAP_ASYNC | XNAP_CAP_VCACHE | XNAP_CAP_RESP;

    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);
    if (mmcf == NULL
        || mmcf->bans[XNAP_BAN_IP].mode != XNGIN_BANS_OFF
        || mmcf->bans[XNAP_BAN_JA4].mode != XNGIN_BANS_OFF
        || mmcf->cache_zone != NULL
        || mmcf->peer_zone != NULL)
    {
        caps |= XNAP_CAP_PUSH;
    }

    return caps;
}


static void
ngx_http_xngin_conn_write(ngx_event_t *ev)
{
    ngx_connection_t      *nc = ev->data;
    ngx_http_xngin_conn_t *c = nc->data;

    if (c->down || c->reset) {
        /* reset: a queued frame may be cut short, and the posted event
           closes the conn */
        return;
    }

#if (NGX_SSL)

    if (c->ssl && !c->ssl_ready) {
        ngx_http_xngin_conn_ssl_handshake(c);
        return;
    }

#endif

    if (!c->hello_sent) {
        u_char     payload[256], eid[64], *p;
        ngx_str_t  e;

        e.len = ngx_snprintf(eid, sizeof(eid), "nginx/%d.%d.%d w%P",
                             nginx_version / 1000000,
                             (nginx_version / 1000) % 1000,
                             nginx_version % 1000,
                             ngx_pid) - eid;
        e.data = eid;

        p = payload;
        p = xnap_enc_kv_uint(p, "version", XNAP_VERSION);
        p = xnap_enc_kv_uint(p, "max-frame-size", XNAP_DEFAULT_MAX_FRAME);
        /* the configured value; AGENT_HELLO may lower it (the conn
           uses the smaller of the two) */
        p = xnap_enc_kv_uint(p, "max-streams", c->max_streams_conf);
        p = xnap_enc_kv_uint(p, "capabilities",
                             ngx_http_xngin_conn_caps());
        p = xnap_enc_kv_str(p, "engine-id", e.data, e.len);

        c->hello_sent = 1;

        if (ngx_http_xngin_conn_send(c, XNAP_FRAME_ENGINE_HELLO, 0, 0, 0,
                                   payload, p - payload)
            != NGX_OK)
        {
            ngx_http_xngin_conn_close(c);
            return;
        }
        if (c->down || c->pc.connection != nc) {
            /* conn_send reports OK even when the inline flush closed
               the conn — nc is freed below this point */
            return;
        }
        /* conn_send flushed already; just ensure watch */
    } else {
        if (ngx_http_xngin_conn_flush(c) == NGX_ERROR) {
            ngx_http_xngin_conn_close(c);
            return;
        }
    }

    if (nc->write->ready == 0
        && ngx_handle_write_event(nc->write, 0) != NGX_OK)
    {
        ngx_http_xngin_conn_close(c);
    }
}


/* ---------- recv / frame dispatch ---------- */

#define XNAP_DISCON_REASON_MAX  256

/* Log the code and reason of an agent's DISCON (SPEC §4.4).  A payload
 * that does not decode is logged up to where it stops, at warn.  The reason is
 * the agent's own text: it is cut at XNAP_DISCON_REASON_MAX bytes and
 * bytes outside printable ASCII are logged as '?'. */
static void
ngx_http_xngin_discon_log(ngx_http_xngin_conn_t *c, u_char *payload,
    size_t len)
{
    u_char            reason[XNAP_DISCON_REASON_MAX];
    size_t            n, i;
    uint64_t          code = 0;
    ngx_int_t         rc;
    ngx_uint_t        level, has_code = 0;
    ngx_str_t         name, text = ngx_null_string;
    ngx_xnap_val_t    v;
    ngx_xnap_rbuf_t   rb;
    const char       *bad;
    static const char *names[] = { "normal", "protocol error", "overloaded" };

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    while ((rc = ngx_xnap_rbuf_kv(&rb, &name, &v)) == NGX_OK) {
        if (name.len == 4 && ngx_memcmp(name.data, "code", 4) == 0
            && (v.type == XNAP_VT_UINT32 || v.type == XNAP_VT_UINT64))
        {
            code = v.u;
            has_code = 1;

        } else if (name.len == 6 && ngx_memcmp(name.data, "reason", 6) == 0
                   && v.type == XNAP_VT_STR)
        {
            text = v.s;
        }
    }

    n = ngx_min(text.len, XNAP_DISCON_REASON_MAX);
    for (i = 0; i < n; i++) {
        reason[i] = (text.data[i] >= 0x20 && text.data[i] < 0x7f)
                    ? text.data[i] : '?';
    }

    bad = (rc == NGX_ERROR) ? ", the rest does not decode" : "";

    if (!has_code) {
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: agent %V sent DISCON without a code, "
                      "reason \"%*s\"%s%s", &c->agent->url_text,
                      n, reason, text.len > n ? "..." : "", bad);
        return;
    }

    level = (code == 0 && rc != NGX_ERROR) ? NGX_LOG_INFO : NGX_LOG_WARN;

    ngx_log_error(level, ngx_cycle->log, 0,
                  "xngin: agent %V sent DISCON code %uL (%s), "
                  "reason \"%*s\"%s%s", &c->agent->url_text, code,
                  code < 3 ? names[code] : "unknown",
                  n, reason, text.len > n ? "..." : "", bad);
}


static ngx_int_t
ngx_http_xngin_conn_frame(ngx_http_xngin_conn_t *c, u_char type,
    uint32_t flags, uint64_t sid, uint64_t fid,
    u_char *payload, size_t len)
{
    ngx_http_xngin_ctx_t  *ctx;
    ngx_xnap_rbuf_t        rb;
    ngx_str_t              name;
    ngx_xnap_val_t         v;
    uint64_t               ver = 0;
    uint64_t               ms = 0;
    uint64_t               mf = XNAP_DEFAULT_MAX_FRAME;
    uint32_t               caps = 0;
    ngx_int_t              kv = NGX_OK;

    /* the KV frames the engine decodes: a KVL past the nesting cap
       makes the frame malformed (SPEC §3.2), like a bad header.  A
       VERDICT or CONTROL with an entry that does not decode is dropped
       instead, a VERDICT failing its request (the frame boundary still
       holds, the conn stays); an AGENT_HELLO fails the handshake.  A
       DISCON is checked for depth only: it decodes its own payload */
    if (type == XNAP_FRAME_AGENT_HELLO || type == XNAP_FRAME_VERDICT
        || type == XNAP_FRAME_CONTROL || type == XNAP_FRAME_DISCON)
    {
        kv = ngx_xnap_kv_check(payload, len);
    }

    if (kv == NGX_ERROR) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "xngin: KVL nested deeper than %d levels in "
                      "frame type %d from %V",
                      XNAP_MAX_KVL_DEPTH, (int) type, &c->agent->url_text);
        return NGX_ERROR;
    }

    switch (type) {

    case XNAP_FRAME_AGENT_HELLO:
        if (c->ready) {
            /* the handshake is once per conn: a later HELLO would
               renegotiate under live streams and reset liveness */
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "xngin: agent %V sent a second AGENT_HELLO",
                          &c->agent->url_text);
            return NGX_ERROR;
        }

        rb.pos = payload;
        rb.end = payload + len;
        rb.err = 0;

        while (ngx_xnap_rbuf_kv(&rb, &name, &v) == NGX_OK) {
            if (ngx_xnap_kv_reserved(ngx_cycle->log, &name, &v)) {
                continue;
            }

            if (name.len == 7 && ngx_memcmp(name.data, "version", 7) == 0) {
                ver = v.u;
            } else if (name.len == 11
                       && ngx_memcmp(name.data, "max-streams", 11) == 0)
            {
                ms = v.u;
            } else if (name.len == 14
                       && ngx_memcmp(name.data, "max-frame-size", 14) == 0)
            {
                mf = v.u;
            } else if (name.len == 12
                       && ngx_memcmp(name.data, "capabilities", 12) == 0)
            {
                caps = (uint32_t) v.u;
            }
        }

        if (kv == NGX_DECLINED) {
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "xngin: AGENT_HELLO from %V does not decode",
                          &c->agent->url_text);
            return NGX_ERROR;
        }

        if (rb.err || ver != XNAP_VERSION) {
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "xngin: agent %V protocol version mismatch",
                          &c->agent->url_text);
            return NGX_ERROR;
        }

        if (mf < XNAP_MIN_MAX_FRAME) {
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "xngin: agent %V max-frame-size %uL is below "
                          "%d", &c->agent->url_text, mf,
                          XNAP_MIN_MAX_FRAME);
            return NGX_ERROR;
        }

        if (ms && ms < c->max_streams) {
            c->max_streams = (ngx_uint_t) ms;
        }
        if (mf < c->max_frame) {
            c->max_frame = (size_t) mf;
        }
        c->agent_caps = caps;
        c->hello_caps = caps;
        c->hello_seen = 1;

        c->ready = 1;
        c->down = 0;
        c->attempt_failed = 0;
        ngx_http_xngin_conn_gauge(c);
        c->missed_pongs = 0;
        ngx_add_timer(c->timer, c->agent->group->ping_interval);

        ngx_http_xngin_group_wake(c->agent->group);

        ngx_log_error(NGX_LOG_INFO, ngx_cycle->log, 0,
                      "xngin: agent %V ready (max_streams=%ui)",
                      &c->agent->url_text, c->max_streams);
        return NGX_OK;

    case XNAP_FRAME_VERDICT:
        ctx = ngx_http_xngin_stream_find(c, sid);
        if (ctx == NULL) {
            return NGX_OK;  /* late verdict for aborted stream */
        }
        ctx->rx_us = c->rx_us;  /* recv time of the delivering read event */
        /* a second VERDICT while a streamed replacement is due: one
           gate for both streams, as for BODY below */
        if (ngx_http_xngin_repl_verdict(c, ctx, sid)) {
            return NGX_OK;
        }
        if (ctx->is_resp) {
            return ngx_http_xngin_resp_verdict(c, ctx, sid, payload, len,
                                               kv == NGX_DECLINED);
        }
        return ngx_http_xngin_verdict(c, ctx, sid, payload, len,
                                      kv == NGX_DECLINED);

    case XNAP_FRAME_PING:
        /* one PONG queued at a time, and none over the send-queue
           mark: an agent that floods PINGs and stops reading would
           otherwise grow the queue by a PONG per PING.  The PINGs that
           arrive meanwhile get no PONG of their own */
        if (c->pong || c->out_mem >= ngx_http_xngin_out_hwm(c)) {
            return NGX_OK;
        }
        return ngx_http_xngin_conn_send(c, XNAP_FRAME_PONG, 0, 0, fid,
                                      payload, len);

    case XNAP_FRAME_PONG:
        c->missed_pongs = 0;
        c->last_rtt = ngx_current_msec - c->ping_sent_at;
        return NGX_OK;

    case XNAP_FRAME_CONTROL:
        if (!c->ready) {
            ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                          "xngin: ignoring CONTROL from %V before "
                          "AGENT_HELLO", &c->agent->url_text);
            return NGX_OK;
        }
        return ngx_http_xngin_control(c, payload, len, kv == NGX_DECLINED);

    case XNAP_FRAME_BODY:
        /* agent-pushed replacement body on a body-stream stream */
        ctx = ngx_http_xngin_stream_find(c, sid);
        if (ctx == NULL || !ctx->repl_wait) {
            return NGX_OK;
        }
        return ngx_http_xngin_repl_body(c, ctx, flags, payload, len);

    case XNAP_FRAME_ABORT:
        ctx = ngx_http_xngin_stream_find(c, sid);
        if (ctx) {
            ngx_http_xngin_stream_del(c, sid);
            ngx_http_xngin_ctx_conn_failed(c, ctx, sid);
        }
        return NGX_OK;

    case XNAP_FRAME_DISCON:
        /* the agent is leaving: no new streams go to this conn.  The
           ones in flight still get their verdicts; the engine closes
           the conn once the last of them ends (verdict, xngin_timeout,
           abort) and the frames queued for the agent (a response
           tap's tail) are written, or at once when there is neither.
           An agent that closes first fails or retries them like on
           any lost conn */
        ngx_http_xngin_discon_log(c, payload, len);

        if (c->nstreams == 0 && c->out == NULL) {
            return NGX_ERROR;
        }

        c->draining = 1;
        return NGX_OK;

    default:
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: unknown frame type %d from %V",
                      type, &c->agent->url_text);
        return NGX_OK;
    }

    /* unreachable */
    return NGX_OK;
}


/* Decode one varint from [*pp, end).  Returns NGX_ERROR on a truncated or
 * overlong (> 10 byte / > 63 bit shift) encoding; *pp is advanced on OK. */
static ngx_int_t
ngx_http_xngin_frame_varint(u_char **pp, u_char *end, uint64_t *out)
{
    u_char   *p = *pp;
    uint64_t  v = 0;
    unsigned  shift = 0;

    while (p < end) {
        u_char b = *p++;

        v |= (uint64_t) (b & 0x7f) << shift;

        if (!(b & 0x80)) {
            *pp = p;
            *out = v;
            return NGX_OK;
        }

        shift += 7;
        if (shift > 63) {
            return NGX_ERROR;       /* overlong varint */
        }
    }

    return NGX_ERROR;               /* truncated inside the frame */
}


static ngx_int_t
ngx_http_xngin_conn_parse(ngx_http_xngin_conn_t *c)
{
    u_char    *p, *frame, *fend;
    uint64_t   flen, sid, fid;
    u_char     type;
    uint32_t   flags;
    unsigned   shift;
    ngx_int_t  rc;

    for (;;) {

        /* peek frame-len varint */
        flen = 0;
        shift = 0;
        frame = NULL;
        {
            u_char   *q = c->rpos;
            unsigned  done = 0;

            while (q < c->rlast && shift < 70) {
                u_char b = *q++;
                flen |= (uint64_t) (b & 0x7f) << shift;
                shift += 7;
                if (!(b & 0x80)) {
                    done = 1;
                    break;
                }
            }

            if (!done) {
                if (q - c->rpos >= 10) {
                    return NGX_ERROR;   /* overlong varint */
                }
                return NGX_AGAIN;       /* need more bytes */
            }
            frame = q;
        }

        if (flen < 6 || flen > c->max_frame) {
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "xngin: bad frame len %uL from %V",
                          flen, &c->agent->url_text);
            return NGX_ERROR;
        }

        if ((uint64_t) (c->rlast - frame) < flen) {
            return NGX_AGAIN;
        }

        /* frame = type(1) + flags(4) + sid varint + fid varint + payload */
        p = frame;
        fend = frame + flen;

        type = *p++;
        flags = ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16)
                | ((uint32_t) p[2] << 8) | p[3];
        p += 4;

        /* sid and fid are read strictly inside the declared frame */
        if (ngx_http_xngin_frame_varint(&p, fend, &sid) != NGX_OK
            || ngx_http_xngin_frame_varint(&p, fend, &fid) != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                          "xngin: bad frame header (stream-id/frame-id) "
                          "in %uL byte frame from %V",
                          flen, &c->agent->url_text);
            return NGX_ERROR;
        }

        c->rpos = fend;

        rc = ngx_http_xngin_conn_frame(c, type, flags, sid, fid,
                                       p, (size_t) (fend - p));
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }
    }
}


static void
ngx_http_xngin_conn_read(ngx_event_t *ev)
{
    ngx_connection_t      *nc = ev->data;
    ngx_http_xngin_conn_t *c = nc->data;
    ssize_t                n;
    ngx_int_t              rc;
    size_t                 used, space;
    int64_t                t0;

    if (c->down) {
        return;
    }

    c->rx_us = 0;   /* recv-call time accumulates across this read event */

    for (;;) {
        /* compact read buffer */
        if (c->rpos > c->rbuf) {
            used = c->rlast - c->rpos;
            ngx_memmove(c->rbuf, c->rpos, used);
            c->rpos = c->rbuf;
            c->rlast = c->rbuf + used;
        }

        space = XNAP_RBUF_SIZE - (c->rlast - c->rbuf);
        if (space == 0) {
            ngx_log_error(NGX_LOG_ERR, nc->log, 0,
                          "xngin: read buffer overflow from %V",
                          &c->agent->url_text);
            ngx_http_xngin_conn_close(c);
            return;
        }

        t0 = ngx_http_xngin_now_us();
        n = nc->recv(nc, c->rlast, space);
        c->rx_us += ngx_http_xngin_now_us() - t0;

        if (n > 0) {
            c->rlast += n;

            rc = ngx_http_xngin_conn_parse(c);
            if (rc == NGX_ERROR) {
                ngx_http_xngin_conn_close(c);
                return;
            }
            if (c->down || c->pc.connection != nc) {
                /* a frame handler closed the conn inline (PING->PONG
                   flush error, verdict->resume flush error) — nc is
                   freed, its pool and c->ssl gone; touching it here is
                   a UAF on mTLS (ngx_ssl_recv writes into the dead
                   pool's SSL*) */
                return;
            }
            continue;
        }

        if (n == NGX_AGAIN) {
            break;
        }

        /* n == 0 or NGX_ERROR: agent closed / error */
        ngx_http_xngin_conn_close(c);
        return;
    }

    if (ngx_handle_read_event(nc->read, 0) != NGX_OK) {
        ngx_http_xngin_conn_close(c);
    }
}


/* ---------- failure / reconnect ---------- */

static void
ngx_http_xngin_conn_close(ngx_http_xngin_conn_t *c)
{
    ngx_xnap_pkt_t *pkt, *next;
    ngx_uint_t      i;

    if (c->down) {
        return;
    }

    if (!c->ready) {
        /* the attempt never reached AGENT_HELLO: until one does, this
           conn's reconnects are not worth holding requests for */
        c->attempt_failed = 1;
    }

    c->down = 1;
    c->reset = 0;
    c->ready = 0;
    c->draining = 0;
    c->hello_sent = 0;
    c->missed_pongs = 0;

    /* HELLO values hold for one conn: the next AGENT_HELLO negotiates
       from the configured ones again */
    c->max_frame = XNAP_DEFAULT_MAX_FRAME;
    c->max_streams = c->max_streams_conf;
    c->agent_caps = 0;

    if (c->post_ev.posted) {
        ngx_delete_posted_event(&c->post_ev);
    }

    if (c->drain_ev.posted) {
        ngx_delete_posted_event(&c->drain_ev);
    }

    c->ssl_ready = 0;

    if (c->pc.connection) {
#if (NGX_SSL)
        /* ngx_close_connection never frees the SSL* — ngx_ssl_shutdown
           does — so a hard teardown leaked one SSL* per mTLS conn.
           close_notify is pointless on a conn already being discarded */
        if (c->pc.connection->ssl
            && c->pc.connection->ssl->connection)
        {
            SSL_free(c->pc.connection->ssl->connection);
            c->pc.connection->ssl->connection = NULL;
        }
#endif
        if (c->pc.connection->pool) {
            ngx_destroy_pool(c->pc.connection->pool);
            c->pc.connection->pool = NULL;
        }
        ngx_close_connection(c->pc.connection);
        c->pc.connection = NULL;
    }

    for (pkt = c->out; pkt; pkt = next) {
        next = pkt->next;
        if (pkt->cap == 0) {
            ngx_http_xngin_pkt_ref_done(pkt);
        }
        ngx_free(pkt);
    }
    c->out = NULL;
    c->out_tail = &c->out;
    c->tap_link = NULL;
    c->out_busy = 0;
    c->tap_lowat = 0;
    c->out_bytes = 0;
    c->out_req = 0;
    c->out_mem = 0;
    c->write_progress = 0;
    c->pong = NULL;

    for (i = 0; i < XNAP_PKT_NCLASS; i++) {
        for (pkt = c->free_pkts[i]; pkt; pkt = next) {
            next = pkt->next;
            ngx_free(pkt);
        }
        c->free_pkts[i] = NULL;
        c->nfree_pkts[i] = 0;
    }

    for (pkt = c->free_ext; pkt; pkt = next) {
        next = pkt->next;
        ngx_free(pkt);
    }
    c->free_ext = NULL;
    c->nfree_ext = 0;

    c->rpos = c->rlast = c->rbuf;

    /* fail in-flight streams, then wipe the table */
    ngx_http_xngin_conn_fail_streams(c);
    ngx_http_xngin_conn_gauge(c);

    if (c->timer->timer_set) {
        ngx_del_timer(c->timer);
    }
    ngx_add_timer(c->timer, XNAP_RECONNECT_DELAY);

    /* requests held for this conn: keep as many as the group's other
       pending conns can take, fail the rest by policy */
    ngx_http_xngin_group_wake(c->agent->group);
}


/*
 * A failed stream's callback can end other requests inline: a fail
 * close that finds its client gone terminates the main request, which
 * runs the cleanup of every ctx on it (sibling subrequests) and frees
 * the pool.  Their cleanups stream_del their own streams on this conn.
 * So each stream leaves the table through stream_del before its
 * callback: the table stays a valid probe table, and a delete from a
 * callback finds its stream wherever its probe chain put it.  Clearing
 * the slot in place broke the chains through it, and such a delete
 * stopped there and left its slot pointing at the freed ctx.
 *
 * stream_del's backward shift can move a later entry into slot i, so
 * slot i is tested again until it is empty.  It never moves one into a
 * slot below i: those are all empty, and a shift stops at an empty
 * slot.  Nothing is added meanwhile: the conn is down, so no pick
 * returns it.
 */
static void
ngx_http_xngin_conn_fail_streams(ngx_http_xngin_conn_t *c)
{
    uint64_t               id;
    ngx_uint_t             i;
    ngx_http_xngin_ctx_t  *ctx;

    for (i = 0; i < c->streams_cap; i++) {
        while (c->streams[i].id) {
            id = c->streams[i].id;
            ctx = c->streams[i].ctx;

            ngx_http_xngin_stream_del(c, id);

            if (c->streams[i].id == id && c->streams[i].ctx == ctx) {
                /* its probe chain did not reach it: clear it in place
                   rather than spin on it */
                c->streams[i].id = 0;
                c->streams[i].ctx = NULL;
            }

            if (ctx) {
                ngx_http_xngin_ctx_conn_failed(c, ctx, id);
            }
        }
    }

    c->nstreams = 0;
}


static void
ngx_http_xngin_conn_timer(ngx_event_t *ev)
{
    ngx_http_xngin_conn_t *c = ev->data;
    u_char                 payload[8], *p;

    if (ngx_quit || ngx_exiting) {
        return;
    }

    if (c->down) {
        /* reconnect attempt */
        c->down = 0;
        ngx_http_xngin_conn_connect(c);
        return;
    }

    if (!c->ready) {
        /* connect / TLS / AGENT_HELLO deadline expired — without this
           a conn that connects but never completes hello is pinned
           open forever */
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: agent %V handshake deadline, closing",
                      &c->agent->url_text);
        ngx_http_xngin_conn_close(c);
        return;
    }

    /* drain timeout: the agent stopped reading without dying — nothing
       was written to it for the timeout while requests are queued for
       it.  Recycle rather than buffering requests against it forever.
       A slow agent that keeps reading is left alone (send_queue bounds
       its backlog).  Queued tap frames alone don't count (a stalled
       agent misses pongs) */
    if (c->out_req > 0
        && (ngx_msec_t) (ngx_current_msec - c->write_progress)
           > XNAP_DRAIN_TIMEOUT)
    {
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: agent %V send queue stalled (%uz bytes), "
                      "closing", &c->agent->url_text, c->out_bytes);
        ngx_http_xngin_conn_close(c);
        return;
    }

    if (c->missed_pongs >= XNAP_MAX_PONG_MISSES) {
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: agent %V missed pongs, closing",
                      &c->agent->url_text);
        ngx_http_xngin_conn_close(c);
        return;
    }

    p = xnap_enc_kv_name(payload, "data", 4);
    /* echo 4-byte timestamp-ish data */
    *p++ = XNAP_VT_BIN;
    *p++ = 1;
    *p++ = (u_char) (ngx_current_msec & 0xff);

    c->ping_sent_at = ngx_current_msec;
    c->missed_pongs++;

    /* PING goes out at the head of the queue — behind a stalled backlog
       every keepalive misses and the conn needs 2x ping_interval to
       recycle */
    if (ngx_http_xngin_conn_queue_head(c, XNAP_FRAME_PING, 0, 0, 0,
                                       payload, p - payload)
        != NGX_OK)
    {
        ngx_http_xngin_conn_close(c);
        return;
    }

    ngx_http_xngin_conn_flush_conn(c);
    if (c->down) {
        return;   /* flush killed it */
    }

    ngx_add_timer(c->timer, c->agent->group->ping_interval);
}


/* ---------- requests held for connecting conns ---------- */

/* a conn that is still on its way to AGENT_HELLO (connect, TLS, HELLO
   sent) and whose previous attempt did not fail */
static ngx_inline ngx_uint_t
ngx_http_xngin_conn_pending(ngx_http_xngin_conn_t *c)
{
    return !c->ready && !c->down && c->pc.connection != NULL
           && !c->attempt_failed;
}


/* some conn of the group, in either tier, is ready: pick() serves
   from it or the group is saturated — nothing to hold for */
ngx_uint_t
ngx_http_xngin_group_ready(ngx_http_xngin_group_t *g)
{
    ngx_uint_t              i;
    ngx_http_xngin_agent_t *a = g->agents.elts;
    ngx_http_xngin_conn_t  *c;

    for (i = 0; i < g->agents.nelts; i++) {
        for (c = a[i].conns; c; c = c->next) {
            if (ngx_http_xngin_conn_up(c)) {
                return 1;
            }
        }
    }

    return 0;
}


/* stream slots (configured max_streams) the group's pending conns will
   offer once ready: the bound on held requests */
ngx_uint_t
ngx_http_xngin_group_pending_slots(ngx_http_xngin_group_t *g)
{
    ngx_uint_t              i, n = 0;
    ngx_http_xngin_agent_t *a = g->agents.elts;
    ngx_http_xngin_conn_t  *c;

    for (i = 0; i < g->agents.nelts; i++) {
        for (c = a[i].conns; c; c = c->next) {
            if (ngx_http_xngin_conn_pending(c)) {
                n += c->max_streams;
            }
        }
    }

    return n;
}


/* a request that found no usable conn may wait for one: only when no
   conn of the group is ready (a ready but full or backed-up conn sheds
   by policy as before) and a pending conn has a slot left for it */
ngx_uint_t
ngx_http_xngin_group_can_hold(ngx_http_xngin_group_t *g)
{
    return !ngx_http_xngin_group_ready(g)
           && ngx_http_xngin_group_pending_slots(g) > g->nwaiting;
}


/* posted, not inline: AGENT_HELLO is handled inside conn_read ->
   conn_parse, and dispatching there could flush or close the conn
   under the parser */
static void
ngx_http_xngin_group_wake(ngx_http_xngin_group_t *g)
{
    if (!ngx_queue_empty(&g->waiting)) {
        ngx_post_event(&g->wake_ev, &ngx_posted_events);
    }
}


/* ---------- pick a connection ---------- */

/* per-conn send-queue high-water: allocated bytes held by queued pkts
   (wire-byte counting would under-charge ~12x — a 16k-class pkt holding
   a 1k frame still costs its full cap).  A slow agent must not grow the
   queue without bound — above this, pick treats the conn as busy and
   the fail policy takes over */
static ngx_inline size_t
ngx_http_xngin_out_hwm(ngx_http_xngin_conn_t *c)
{
    size_t  per;

    if (c->agent->group->send_queue) {
        return c->agent->group->send_queue;
    }

    /* 4 frames per stream, capped; compared by division so the product
       cannot wrap a 32-bit size_t (max_frame and max_streams can each
       be large) */
    per = 4 * c->max_frame;

    return (c->max_streams > XNAP_SEND_QUEUE_DEFAULT_MAX / per)
           ? XNAP_SEND_QUEUE_DEFAULT_MAX : per * c->max_streams;
}


/* taps keep the send queue under its high-water mark, counting `pkt`
   (a tap frame about to be queued) when given.  On a group that also
   serves blocking steps they keep it under half the mark: the other
   half stays with request inspection or hold, whose picks need
   out_mem < the mark */
ngx_uint_t
ngx_http_xngin_conn_tap_room(ngx_http_xngin_conn_t *c, ngx_xnap_pkt_t *pkt)
{
    size_t  mem, hwm;

    mem = c->out_mem;

    if (pkt) {
        mem += sizeof(ngx_xnap_pkt_t) + pkt->cap;
    }

    hwm = ngx_http_xngin_out_hwm(c);

    return mem < (c->agent->group->blocking ? hwm / 2 : hwm);
}


/* usable-for-pick test shared by the hash and least-loaded paths.
   A tap (tap_qmax != 0) takes spare capacity only: queued bytes within
   tap_qmax and the tap share of the send queue (conn_tap_room), and
   under half the streams of a group that also serves blocking steps,
   so taps never use up the room request inspection needs */
static ngx_inline ngx_int_t
ngx_http_xngin_conn_usable(ngx_http_xngin_conn_t *c, uint32_t caps,
    size_t tap_qmax)
{
    if (tap_qmax && (c->out_bytes > tap_qmax
                     || !ngx_http_xngin_conn_tap_room(c, NULL)
                     || (c->agent->group->blocking
                         && c->nstreams >= c->max_streams / 2)))
    {
        return 0;
    }

    return ngx_http_xngin_conn_up(c)
           && c->nstreams < c->max_streams
           && c->out_mem < ngx_http_xngin_out_hwm(c)
           && (c->agent_caps & caps) == caps;
}


/* least-loaded order.  Request picks: open streams per max_streams.
   Tap picks: streams (each weighted as its share of the send-queue
   high-water mark) plus queued bytes, relative to that mark — a
   finished tap leaves the table before the agent read it, so streams
   alone would keep a backlogged conn winning */
static ngx_inline ngx_int_t
ngx_http_xngin_conn_lighter(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_conn_t *best, size_t tap_qmax)
{
    uint64_t  hc, hb, lc, lb;

    if (tap_qmax == 0) {
        return (uint64_t) c->nstreams * best->max_streams
               < (uint64_t) best->nstreams * c->max_streams;
    }

    hc = ngx_http_xngin_out_hwm(c);
    hb = ngx_http_xngin_out_hwm(best);

    lc = (uint64_t) c->nstreams * (hc / ngx_max(c->max_streams, 1))
         + c->out_bytes;
    lb = (uint64_t) best->nstreams * (hb / ngx_max(best->max_streams, 1))
         + best->out_bytes;

    return lc * hb < lb * hc;
}


/* murmur3's 64-bit finalizer: every input bit flips each output bit
   with probability about 1/2 */
static ngx_inline uint64_t
ngx_http_xngin_mix64(uint64_t k)
{
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;

    return k;
}


/* -log2(h / 2^64) in fixed point with 24 fraction bits: 1 (2^-24) for
   h near 2^64 up to 64 << 24 for h == 1, 65 << 24 for h == 0.  The
   fraction comes from repeated squaring of the 32-bit mantissa, so the
   result is monotonic in h with an error under 2^-23 */
static uint64_t
ngx_http_xngin_neglog2(uint64_t h)
{
    uint64_t    x, frac, b;
    ngx_uint_t  e, i;

    if (h == 0) {
        return (uint64_t) 65 << 24;
    }

    /* h = x * 2^(e - 63) with the top bit of x set */
    e = 63;

    for (i = 32; i; i >>= 1) {
        if ((h >> (64 - i)) == 0) {
            h <<= i;
            e -= i;
        }
    }

    x = h >> 32;                /* the mantissa in [1, 2), 31 fraction bits */
    frac = 0;

    for (i = 0; i < 24; i++) {
        /* x^2 in [1, 4): the bit above the mantissa is the next
           fraction bit; take it without a branch */
        x = (x * x) >> 31;
        b = x >> 32;
        frac = (frac << 1) | b;
        x >>= b;
    }

    return ((uint64_t) (64 - e) << 24) - frac;
}


/* two tiers: primary servers first, "backup" servers only when no
   primary conn can serve */
static ngx_http_xngin_conn_t *
ngx_http_xngin_pick_tier(ngx_http_xngin_group_t *g, uint32_t caps,
    ngx_str_t *key, ngx_uint_t backup, size_t tap_qmax)
{
    ngx_uint_t              i;
    ngx_http_xngin_agent_t *a = g->agents.elts;
    ngx_http_xngin_agent_t *ba = NULL;
    ngx_http_xngin_conn_t  *c, *best = NULL;
    uint64_t                kh, h, bh, l, bl;

    if (key) {
        /*
         * Weighted rendezvous (highest random weight) hashing: each
         * agent that can serve right now draws h, uniform over 64 bits,
         * from (key, agent url), and the agent with the least
         * -ln(h / 2^64) / weight wins.  Each agent wins a key with the
         * probability weight / (sum of the weights); only the keys of
         * an agent that drops out remap, and they spread over the rest
         * in the same proportion.  Agents of equal weight compare h
         * alone, which orders them the same way, so the logarithm is
         * only taken between agents of different weights.  keepalive
         * conns of one agent share its keys.
         */
        kh = ngx_crc32_long(key->data, key->len);
        bh = 0;
        bl = 0;

        for (i = 0; i < g->agents.nelts; i++) {
            if (!!a[i].backup != backup) {
                continue;
            }

            for (c = a[i].conns; c; c = c->next) {
                if (ngx_http_xngin_conn_usable(c, caps, tap_qmax)) {
                    break;
                }
            }
            if (c == NULL) {
                continue;
            }

            h = ngx_http_xngin_mix64(kh ^ a[i].hash_seed);

            if (ba == NULL) {
                ba = &a[i];
                bh = h;
                bl = 0;
                continue;
            }

            if (a[i].weight == ba->weight) {
                /* -ln(h) falls as h grows: compare h (ties: earlier) */
                if (h <= bh) {
                    continue;
                }

                l = 0;

            } else {
                /* l / w < bl / bw, cross-multiplied: l < 2^31 and
                   w <= 256, so neither product overflows */
                l = ngx_http_xngin_neglog2(h);

                if (bl == 0) {
                    bl = ngx_http_xngin_neglog2(bh);
                }

                if (l * ba->weight > bl * a[i].weight
                    || (l * ba->weight == bl * a[i].weight && h <= bh))
                {
                    continue;
                }
            }

            ba = &a[i];
            bh = h;
            bl = l;
        }

        if (ba == NULL) {
            return NULL;
        }

        for (c = ba->conns; c; c = c->next) {
            if (!ngx_http_xngin_conn_usable(c, caps, tap_qmax)) {
                continue;
            }
            if (best == NULL
                || ngx_http_xngin_conn_lighter(c, best, tap_qmax))
            {
                best = c;
            }
        }

        return best;
    }

    for (i = 0; i < g->agents.nelts; i++) {
        if (!!a[i].backup != backup) {
            continue;
        }
        for (c = a[i].conns; c; c = c->next) {
            if (!ngx_http_xngin_conn_usable(c, caps, tap_qmax)) {
                continue;
            }
            if (best == NULL
                || ngx_http_xngin_conn_lighter(c, best, tap_qmax))
            {
                best = c;
            }
        }
    }

    return best;
}


static ngx_http_xngin_conn_t *
ngx_http_xngin_pick_key(ngx_http_xngin_group_t *g, uint32_t caps,
    ngx_str_t *key, size_t tap_qmax)
{
    ngx_http_xngin_conn_t *c;

    c = ngx_http_xngin_pick_tier(g, caps, key, 0, tap_qmax);
    if (c) {
        return c;
    }
    return ngx_http_xngin_pick_tier(g, caps, key, 1, tap_qmax);
}


ngx_http_xngin_conn_t *
ngx_http_xngin_conn_pick_caps(ngx_http_xngin_group_t *g, uint32_t caps)
{
    return ngx_http_xngin_pick_key(g, caps, NULL, 0);
}


/* tap_qmax != 0: pick for an async response tap (see conn_usable) */
ngx_http_xngin_conn_t *
ngx_http_xngin_pick(ngx_http_xngin_group_t *g, uint32_t caps,
    ngx_http_request_t *r, size_t tap_qmax)
{
    ngx_str_t key;

    if (g->balance_cv && r
        && ngx_http_complex_value(r, g->balance_cv, &key) == NGX_OK
        && key.len)
    {
        return ngx_http_xngin_pick_key(g, caps, &key, tap_qmax);
    }

    return ngx_http_xngin_pick_key(g, caps, NULL, tap_qmax);
}


/* ---------- DNS re-resolution (server ... resolve) ---------- */

static void
ngx_http_xngin_resolve_done(ngx_resolver_ctx_t *rctx)
{
    ngx_http_xngin_agent_t *a = rctx->data;
    ngx_http_xngin_conn_t  *c;
    ngx_uint_t              i, j, n = 0, changed, found;
    unsigned                failed;
    struct sockaddr        *sa;
    struct sockaddr_storage newss[XNAP_MAX_ADDRS];
    socklen_t               newlen[XNAP_MAX_ADDRS];

    a->resolving = 0;
    a->rctx = NULL;

    if (rctx->state == NGX_OK && rctx->naddrs) {
        for (i = 0; i < rctx->naddrs && n < XNAP_MAX_ADDRS; i++) {
            sa = rctx->addrs[i].sockaddr;
            if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6) {
                continue;
            }
            if (rctx->addrs[i].socklen > sizeof(struct sockaddr_storage)) {
                continue;
            }
            ngx_memcpy(&newss[n], sa, rctx->addrs[i].socklen);
            ngx_inet_set_port((struct sockaddr *) &newss[n], a->port);
            newlen[n] = rctx->addrs[i].socklen;
            n++;
        }
    }

    if (n == 0) {
        if (rctx->state != NGX_OK) {
            ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                          "xngin: resolve of agent %V failed: %s",
                          &a->url_text, ngx_resolver_strerror(rctx->state));
        }
        ngx_resolve_name_done(rctx);
        return;
    }

    changed = (n != a->naddrs);
    if (!changed) {
        for (i = 0; i < n && !changed; i++) {
            found = 0;
            for (j = 0; j < a->naddrs; j++) {
                if (ngx_cmp_sockaddr((struct sockaddr *) &newss[i],
                                     newlen[i], a->addrs[j].sockaddr,
                                     a->addrs[j].socklen, 1) == NGX_OK)
                {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                changed = 1;
            }
        }
    }

    if (changed) {
        ngx_memcpy(a->ss, newss, n * sizeof(struct sockaddr_storage));
        for (i = 0; i < n; i++) {
            a->addrs[i].sockaddr = (struct sockaddr *) &a->ss[i];
            a->addrs[i].socklen = newlen[i];
            a->addrs[i].name = a->url_text;
        }
        a->naddrs = n;
        a->rr = 0;

        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "xngin: agent %V re-resolved to %ui address(es)",
                      &a->url_text, n);

        /* conns bound to an address that left the set reconnect */
        for (c = a->conns; c; c = c->next) {
            if (c->bound_len == 0) {
                continue;
            }
            for (i = 0; i < n; i++) {
                if (ngx_cmp_sockaddr((struct sockaddr *) &c->bound,
                                     c->bound_len, a->addrs[i].sockaddr,
                                     a->addrs[i].socklen, 1) == NGX_OK)
                {
                    break;
                }
            }
            if (i == n) {
                /* moving to another address is not a failed attempt:
                   the next one may hold requests again */
                failed = c->attempt_failed;
                ngx_http_xngin_conn_close(c);
                c->attempt_failed = failed;
            }
        }
    }

    ngx_resolve_name_done(rctx);
}


static void
ngx_http_xngin_resolve_timer(ngx_event_t *ev)
{
    ngx_http_xngin_group_t *g = ev->data;
    ngx_http_xngin_agent_t *a = g->agents.elts;
    ngx_resolver_ctx_t     *rctx;
    ngx_uint_t              i;

    if (ngx_quit || ngx_exiting) {
        return;
    }

    for (i = 0; i < g->agents.nelts; i++) {
        if (!a[i].resolve || a[i].resolving) {
            continue;
        }

        rctx = ngx_resolve_start(g->resolver, NULL);
        if (rctx == NULL || rctx == NGX_NO_RESOLVER) {
            break;
        }

        rctx->name = a[i].host;
        rctx->handler = ngx_http_xngin_resolve_done;
        rctx->data = &a[i];
        rctx->timeout = g->resolve_interval;

        a[i].resolving = 1;
        a[i].rctx = rctx;

        if (ngx_resolve_name(rctx) != NGX_OK) {
            a[i].resolving = 0;
            a[i].rctx = NULL;
        }
    }

    ngx_add_timer(ev, g->resolve_interval);
}
