#include "ngx_http_xngin_module.h"


/*
 * Agent-pushed peer marks (CONTROL ops peer-down / peer-up).
 *
 * An agent group that lists an upstream in `upstream_control` can take
 * one of its servers out of rotation for a while: the op sets the
 * `down` flag nginx's own balancers already honour (round robin,
 * least_conn, hash, ip_hash, random: all pick from the round-robin
 * peer lists, and `keepalive` wraps them), and the module remembers
 * the mark so it can lift it again.
 *
 * Only upstreams with a `zone` qualify: their peer lists live in shared
 * memory, so one op reaches every worker.  The marks live in a small
 * zone of their own (xngin_peer_marks, declared when a group sets
 * upstream_control), a queue of records ordered by expiry.  The zone is
 * `noreuse`, like nginx's upstream zones: a reload gets a fresh, empty
 * store along with the fresh peer lists nginx builds from the new
 * config, and workers still draining keep the pair they started with.
 *
 * A mark is only ever the module's own: a peer that is `down` in the
 * configuration is never marked, and a mark's expiry or peer-up clears
 * `down` only on servers that have a record.
 *
 * Lock order, everywhere: the store's mutex first, then a peer list's
 * rwlock (the request path takes only the rwlock, so no cycle).
 */

#if (NGX_HTTP_UPSTREAM_ZONE)

typedef struct {
    ngx_queue_t        queue;           /* expire-ascending */
    time_t             expire;
    uint16_t           ulen;
    uint16_t           slen;
    u_char             data[];          /* upstream, then server */
} ngx_xngin_peer_mark_t;

typedef struct {
    uintptr_t          tag;
    ngx_queue_t        marks;
    ngx_uint_t         n;
} ngx_xngin_peer_shctx_t;

#define XNGIN_PEER_ZONE_NAME   "xngin_peer_marks"
#define XNGIN_PEER_ZONE_SIZE   (512 * 1024)
#define XNGIN_PEER_MARKS_MAX   1024      /* live marks, all groups */
#define XNGIN_PEER_TAG         0x786e7072 /* "xnpr" */

#define XNGIN_PEER_CLEAR       0
#define XNGIN_PEER_SET         1
#define XNGIN_PEER_PEEK        2


static ngx_event_t   ngx_xngin_peer_ev;
static ngx_uint_t    ngx_xngin_peer_armed;

static void ngx_xngin_peer_sweep(ngx_event_t *ev);


/* the upstream block `name` of the running cycle, when its peers are in
   a zone; NULL otherwise */
static ngx_http_upstream_srv_conf_t *
ngx_xngin_peer_upstream(ngx_cycle_t *cycle, u_char *name, size_t len)
{
    ngx_uint_t                      i;
    ngx_http_upstream_srv_conf_t   *u, **up;
    ngx_http_upstream_main_conf_t  *umcf;

    umcf = ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_upstream_module);
    if (umcf == NULL) {
        return NULL;
    }

    up = umcf->upstreams.elts;

    for (i = 0; i < umcf->upstreams.nelts; i++) {
        u = up[i];

        if (u->host.len == len && ngx_memcmp(u->host.data, name, len) == 0
            && u->shm_zone != NULL && u->peer.data != NULL)
        {
            return u;
        }
    }

    return NULL;
}


/* `srv` names the peer: its `server` text as written, or the address
   it resolved to.  A server line that resolved to several addresses
   names several peers by its text */
static ngx_uint_t
ngx_xngin_peer_names(ngx_http_upstream_rr_peer_t *peer, u_char *srv,
    size_t slen)
{
    return (peer->server.len == slen
            && ngx_memcmp(peer->server.data, srv, slen) == 0)
           || (peer->name.len == slen
               && ngx_memcmp(peer->name.data, srv, slen) == 0);
}


/* the peer comes from a `server ... down` line of `uscf`.  Peers carry
   their line's text as `server` (a `resolve` peer its template's), so
   this holds whatever addresses the resolver gives it since */
static ngx_uint_t
ngx_xngin_peer_conf_down(ngx_http_upstream_srv_conf_t *uscf,
    ngx_http_upstream_rr_peer_t *peer)
{
    ngx_uint_t                   i;
    ngx_http_upstream_server_t  *us;

    if (uscf->servers == NULL) {
        return 0;
    }

    us = uscf->servers->elts;

    for (i = 0; i < uscf->servers->nelts; i++) {
        if (us[i].down
            && us[i].name.len == peer->server.len
            && ngx_memcmp(us[i].name.data, peer->server.data,
                          peer->server.len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


/* a mark of upstream `ups` names the peer: the store's mutex is held */
static ngx_uint_t
ngx_xngin_peer_covered(ngx_xngin_peer_shctx_t *sh, ngx_str_t *ups,
    ngx_http_upstream_rr_peer_t *peer)
{
    ngx_queue_t            *q;
    ngx_xngin_peer_mark_t  *m;

    for (q = ngx_queue_head(&sh->marks);
         q != ngx_queue_sentinel(&sh->marks);
         q = ngx_queue_next(q))
    {
        m = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);

        if (m->ulen == ups->len
            && ngx_memcmp(m->data, ups->data, ups->len) == 0
            && ngx_xngin_peer_names(peer, m->data + m->ulen, m->slen))
        {
            return 1;
        }
    }

    return 0;
}


/* walk the servers of `uscf` that `srv` names, primary and backup
   lists, each under its own list lock.  act: SET / CLEAR the down
   flag, or PEEK (count only).  *matched: servers named; *ndown: those
   that were down when seen, less (with `sh`) the ones a mark of `ups`
   holds down: down in the configuration, or by someone else.  A peer
   down in the configuration counts as down even under a mark (a
   resolve may have moved it onto a marked address), and CLEAR never
   brings it up */
static void
ngx_xngin_peer_scan(ngx_http_upstream_srv_conf_t *uscf, u_char *srv,
    size_t slen, ngx_uint_t act, ngx_uint_t *matched, ngx_uint_t *ndown,
    ngx_xngin_peer_shctx_t *sh, ngx_str_t *ups)
{
    ngx_http_upstream_rr_peer_t   *peer;
    ngx_http_upstream_rr_peers_t  *peers, *list;

    *matched = 0;
    *ndown = 0;

    peers = uscf->peer.data;

    for (list = peers; list; list = list->next) {

        ngx_http_upstream_rr_peers_wlock(list);

        for (peer = list->peer; peer; peer = peer->next) {

            if (!ngx_xngin_peer_names(peer, srv, slen)) {
                continue;
            }

            (*matched)++;

            if (peer->down
                && (sh == NULL
                    || ngx_xngin_peer_conf_down(uscf, peer)
                    || !ngx_xngin_peer_covered(sh, ups, peer)))
            {
                (*ndown)++;
            }

            if (act == XNGIN_PEER_SET) {
                peer->down = 1;

            } else if (act == XNGIN_PEER_CLEAR
                       && !ngx_xngin_peer_conf_down(uscf, peer))
            {
                peer->down = 0;
            }
        }

        ngx_http_upstream_rr_peers_unlock(list);
    }
}


/* some server of `uscf` is named by both `a` and `b` (one by its text,
   the other by its address, say) */
static ngx_uint_t
ngx_xngin_peer_overlap(ngx_http_upstream_srv_conf_t *uscf, u_char *a,
    size_t alen, u_char *b, size_t blen)
{
    ngx_uint_t                     hit = 0;
    ngx_http_upstream_rr_peer_t   *peer;
    ngx_http_upstream_rr_peers_t  *list;

    for (list = uscf->peer.data; list && !hit; list = list->next) {

        ngx_http_upstream_rr_peers_rlock(list);

        for (peer = list->peer; peer; peer = peer->next) {
            if (ngx_xngin_peer_names(peer, a, alen)
                && ngx_xngin_peer_names(peer, b, blen))
            {
                hit = 1;
                break;
            }
        }

        ngx_http_upstream_rr_peers_unlock(list);
    }

    return hit;
}


/* set the flag again for every live mark of `ups` (all upstreams when
   NULL): a lift or an expiry cleared every server its spelling names,
   and another mark may still hold one of them.  The store's mutex is
   held */
static void
ngx_xngin_peer_reapply(ngx_xngin_peer_shctx_t *sh, ngx_str_t *ups)
{
    ngx_uint_t                      matched, ndown;
    ngx_queue_t                    *q;
    ngx_xngin_peer_mark_t          *m;
    ngx_http_upstream_srv_conf_t   *uscf;

    for (q = ngx_queue_head(&sh->marks);
         q != ngx_queue_sentinel(&sh->marks);
         q = ngx_queue_next(q))
    {
        m = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);

        if (ups != NULL
            && (m->ulen != ups->len
                || ngx_memcmp(m->data, ups->data, ups->len) != 0))
        {
            continue;
        }

        uscf = ngx_xngin_peer_upstream((ngx_cycle_t *) ngx_cycle, m->data,
                                       m->ulen);
        if (uscf != NULL) {
            ngx_xngin_peer_scan(uscf, m->data + m->ulen, m->slen,
                                XNGIN_PEER_SET, &matched, &ndown, NULL, NULL);
        }
    }
}


static ngx_xngin_peer_mark_t *
ngx_xngin_peer_find(ngx_xngin_peer_shctx_t *sh, ngx_str_t *ups,
    ngx_str_t *srv)
{
    ngx_queue_t            *q;
    ngx_xngin_peer_mark_t  *m;

    for (q = ngx_queue_head(&sh->marks);
         q != ngx_queue_sentinel(&sh->marks);
         q = ngx_queue_next(q))
    {
        m = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);

        if (m->ulen == ups->len && m->slen == srv->len
            && ngx_memcmp(m->data, ups->data, ups->len) == 0
            && ngx_memcmp(m->data + m->ulen, srv->data, srv->len) == 0)
        {
            return m;
        }
    }

    return NULL;
}


/* keep the queue expire-ascending: scanned from the tail, a fresh mark
   usually carries the latest expiry */
static void
ngx_xngin_peer_insert(ngx_xngin_peer_shctx_t *sh, ngx_xngin_peer_mark_t *m)
{
    ngx_queue_t            *q;
    ngx_xngin_peer_mark_t  *o;

    for (q = ngx_queue_last(&sh->marks);
         q != ngx_queue_sentinel(&sh->marks);
         q = ngx_queue_prev(q))
    {
        o = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);
        if (o->expire <= m->expire) {
            break;
        }
    }

    ngx_queue_insert_after(q, &m->queue);
}


static void
ngx_xngin_peer_free(ngx_xngin_peer_shctx_t *sh, ngx_slab_pool_t *shpool,
    ngx_xngin_peer_mark_t *m)
{
    ngx_queue_remove(&m->queue);
    sh->n--;
    ngx_slab_free_locked(shpool, m);
}


/* lift every expired mark: the store's mutex is held */
static void
ngx_xngin_peer_expire(ngx_xngin_peer_shctx_t *sh, ngx_slab_pool_t *shpool)
{
    time_t                          now = ngx_time();
    ngx_uint_t                      matched, ndown, expired;
    ngx_str_t                       ups, srv;
    ngx_queue_t                    *q;
    ngx_xngin_peer_mark_t          *m;
    ngx_http_upstream_srv_conf_t   *uscf;

    expired = 0;

    while (!ngx_queue_empty(&sh->marks)) {
        q = ngx_queue_head(&sh->marks);
        m = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);

        if (m->expire > now) {
            break;
        }

        ups.data = m->data;
        ups.len = m->ulen;
        srv.data = m->data + m->ulen;
        srv.len = m->slen;

        uscf = ngx_xngin_peer_upstream((ngx_cycle_t *) ngx_cycle, ups.data,
                                       ups.len);
        if (uscf != NULL) {
            ngx_xngin_peer_scan(uscf, srv.data, srv.len, XNGIN_PEER_CLEAR,
                                &matched, &ndown, NULL, NULL);

            ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                          "xngin: server \"%V\" of upstream \"%V\" is back "
                          "up (mark expired)", &srv, &ups);
        }

        ngx_xngin_peer_free(sh, shpool, m);
        expired = 1;
    }

    if (expired) {
        ngx_xngin_peer_reapply(sh, NULL);
    }
}


ngx_int_t
ngx_http_xngin_peer_zone_init(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t         *shpool;
    ngx_xngin_peer_shctx_t  *sh;

    /* noreuse: `data` is the old cycle's store, which stays with the
       workers still serving from it; this cycle starts empty */
    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    sh = ngx_slab_alloc(shpool, sizeof(ngx_xngin_peer_shctx_t));
    if (sh == NULL) {
        return NGX_ERROR;
    }

    sh->tag = XNGIN_PEER_TAG;
    ngx_queue_init(&sh->marks);
    sh->n = 0;

    /* a full store drops the op and says so: no CRIT per failed alloc */
    shpool->log_nomem = 0;

    shm_zone->data = sh;

    return NGX_OK;
}


/* postconfiguration: check every upstream_control name, and declare the
   mark store when any group has one */
ngx_int_t
ngx_http_xngin_peer_conf(ngx_conf_t *cf, ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t                      i, j, k, any = 0;
    ngx_str_t                      *name, zname;
    ngx_http_xngin_group_t        **gp, *g;
    ngx_http_upstream_srv_conf_t   *u, **up;
    ngx_http_upstream_main_conf_t  *umcf;
#if (XNGIN_NGX_API >= 1027003)
    ngx_http_upstream_server_t     *us;
#endif

    if (mmcf->groups == NULL) {
        return NGX_OK;
    }

    umcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_upstream_module);

    gp = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        g = gp[i];

        if (g->peer_ctl == NULL) {
            continue;
        }

        any = 1;
        name = g->peer_ctl->elts;

        for (j = 0; j < g->peer_ctl->nelts; j++) {

            u = NULL;
            up = umcf->upstreams.elts;

            for (k = 0; k < umcf->upstreams.nelts; k++) {
                if (up[k]->host.len == name[j].len
                    && ngx_memcmp(up[k]->host.data, name[j].data,
                                  name[j].len) == 0
                    && (up[k]->flags & NGX_HTTP_UPSTREAM_CREATE))
                {
                    u = up[k];
                    break;
                }
            }

            if (u == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "xngin: group \"%V\": upstream_control "
                                   "names upstream \"%V\", which is not "
                                   "defined", &g->name, &name[j]);
                return NGX_ERROR;
            }

            if (u->shm_zone == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "xngin: group \"%V\": upstream_control "
                                   "names upstream \"%V\", which has no "
                                   "\"zone\": its servers are per worker, "
                                   "and an op would reach one worker only",
                                   &g->name, &name[j]);
                return NGX_ERROR;
            }

#if (XNGIN_NGX_API >= 1027003)
            /* a `service=` server's peers carry the SRV targets as their
               server text, not the line as written: no name an agent
               can know would match them */
            us = u->servers->elts;

            for (k = 0; k < u->servers->nelts; k++) {
                if (us[k].service.len) {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "xngin: group \"%V\": "
                                       "upstream_control names upstream "
                                       "\"%V\", whose server \"%V\" uses "
                                       "\"service=\"", &g->name, &name[j],
                                       &us[k].name);
                    return NGX_ERROR;
                }
            }
#endif
        }
    }

    if (!any) {
        return NGX_OK;
    }

    ngx_str_set(&zname, XNGIN_PEER_ZONE_NAME);

    mmcf->peer_zone = ngx_shared_memory_add(cf, &zname, XNGIN_PEER_ZONE_SIZE,
                                            &ngx_http_xngin_peer_zone_init);
    if (mmcf->peer_zone == NULL) {
        return NGX_ERROR;
    }

    mmcf->peer_zone->init = ngx_http_xngin_peer_zone_init;
    mmcf->peer_zone->data = NULL;
    mmcf->peer_zone->noreuse = 1;

    return NGX_OK;
}


/* one `upstream_control` argument */
char *
ngx_http_xngin_peer_group_add(ngx_conf_t *cf, ngx_http_xngin_group_t *g,
    ngx_str_t *name)
{
    ngx_uint_t  i;
    ngx_str_t  *n;

    if (name->len == 0 || name->len > XNGIN_PEER_NAME_MAX) {
        return "invalid upstream name";
    }

    if (g->peer_ctl == NULL) {
        g->peer_ctl = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (g->peer_ctl == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    n = g->peer_ctl->elts;

    for (i = 0; i < g->peer_ctl->nelts; i++) {
        if (n[i].len == name->len
            && ngx_memcmp(n[i].data, name->data, name->len) == 0)
        {
            return "names an upstream twice";
        }
    }

    n = ngx_array_push(g->peer_ctl);
    if (n == NULL) {
        return NGX_CONF_ERROR;
    }

    *n = *name;

    return NGX_CONF_OK;
}


static ngx_xngin_peer_shctx_t *
ngx_xngin_peer_store(ngx_http_xngin_main_conf_t *mmcf)
{
    if (mmcf == NULL || mmcf->peer_zone == NULL
        || mmcf->peer_zone->data == NULL)
    {
        return NULL;
    }

    return mmcf->peer_zone->data;
}


static void
ngx_xngin_peer_arm(void)
{
    if (ngx_xngin_peer_armed || ngx_exiting) {
        return;
    }

    ngx_xngin_peer_ev.handler = ngx_xngin_peer_sweep;
    ngx_xngin_peer_ev.log = ngx_cycle->log;
    ngx_xngin_peer_ev.data = NULL;
    ngx_xngin_peer_ev.cancelable = 1;

    ngx_add_timer(&ngx_xngin_peer_ev, 1000);
    ngx_xngin_peer_armed = 1;
}


/* once a second: lift the marks that ran out.  Every worker runs one,
   so a mark outlives neither the worker that took it nor any other.
   The store is the running cycle's, looked up on each tick (a reload
   with master_process off moves the process to a new cycle without an
   init_process) */
static void
ngx_xngin_peer_sweep(ngx_event_t *ev)
{
    ngx_slab_pool_t             *shpool;
    ngx_xngin_peer_shctx_t      *sh;
    ngx_http_xngin_main_conf_t  *mmcf;

    ngx_xngin_peer_armed = 0;

    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);
    sh = ngx_xngin_peer_store(mmcf);
    if (sh == NULL) {
        return;
    }

    /* unlocked peek: a racy zero is picked up by the next tick */
    if (sh->n != 0) {
        shpool = (ngx_slab_pool_t *) mmcf->peer_zone->shm.addr;

        ngx_shmtx_lock(&shpool->mutex);
        ngx_xngin_peer_expire(sh, shpool);
        ngx_shmtx_unlock(&shpool->mutex);
    }

    ngx_xngin_peer_arm();
}


void
ngx_http_xngin_peer_worker_init(ngx_http_xngin_main_conf_t *mmcf)
{
    if (mmcf->peer_zone != NULL) {
        ngx_xngin_peer_arm();
    }
}


/* a peer-down (down = 1) or peer-up (down = 0) from `group`; ttl is
   the mark's lifetime, ignored by peer-up */
ngx_int_t
ngx_http_xngin_peer_op(ngx_http_xngin_main_conf_t *mmcf,
    ngx_http_xngin_group_t *group, ngx_uint_t down, ngx_str_t *ups,
    ngx_str_t *srv, uint64_t ttl)
{
    size_t                          size;
    ngx_int_t                       rc;
    ngx_uint_t                      i, matched, ndown, lifted, added = 0;
    ngx_str_t                      *allowed, mtext;
    ngx_queue_t                    *q, *next;
    ngx_slab_pool_t                *shpool;
    ngx_xngin_peer_mark_t          *m;
    ngx_xngin_peer_shctx_t         *sh;
    ngx_http_upstream_srv_conf_t   *uscf;

    if (group->peer_ctl == NULL) {
        return XNGIN_PEER_NOT_ALLOWED;
    }

    allowed = group->peer_ctl->elts;

    for (i = 0; i < group->peer_ctl->nelts; i++) {
        if (allowed[i].len == ups->len
            && ngx_memcmp(allowed[i].data, ups->data, ups->len) == 0)
        {
            break;
        }
    }

    if (i == group->peer_ctl->nelts) {
        return XNGIN_PEER_NOT_ALLOWED;
    }

    sh = ngx_xngin_peer_store(mmcf);
    if (sh == NULL) {
        return XNGIN_PEER_ERROR;
    }

    uscf = ngx_xngin_peer_upstream((ngx_cycle_t *) ngx_cycle, ups->data,
                                   ups->len);
    if (uscf == NULL) {
        /* checked at configuration time: not reachable unless the
           upstream's peers are not set up */
        return XNGIN_PEER_ERROR;
    }

    ttl = ngx_min(ttl, (uint64_t) XNGIN_PEER_TTL_MAX);

    shpool = (ngx_slab_pool_t *) mmcf->peer_zone->shm.addr;
    rc = XNGIN_PEER_OK;

    ngx_shmtx_lock(&shpool->mutex);

    ngx_xngin_peer_expire(sh, shpool);

    if (!down) {
        /* lift every mark that names one of the servers `srv` names,
           under whichever spelling it was taken.  A server with no mark
           of ours is left as it is (no error: an agent may say "up"
           every time it sees the server healthy) */
        lifted = 0;

        for (q = ngx_queue_head(&sh->marks);
             q != ngx_queue_sentinel(&sh->marks);
             q = next)
        {
            next = ngx_queue_next(q);
            m = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);

            if (m->ulen != ups->len
                || ngx_memcmp(m->data, ups->data, ups->len) != 0)
            {
                continue;
            }

            mtext.data = m->data + m->ulen;
            mtext.len = m->slen;

            if (!(mtext.len == srv->len
                  && ngx_memcmp(mtext.data, srv->data, srv->len) == 0)
                && !ngx_xngin_peer_overlap(uscf, mtext.data, mtext.len,
                                           srv->data, srv->len))
            {
                continue;
            }

            ngx_xngin_peer_scan(uscf, mtext.data, mtext.len,
                                XNGIN_PEER_CLEAR, &matched, &ndown,
                                NULL, NULL);

            ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                          "xngin: server \"%V\" of upstream \"%V\" lifted "
                          "by group \"%V\"", &mtext, ups, &group->name);

            ngx_xngin_peer_free(sh, shpool, m);
            lifted = 1;
        }

        if (lifted) {
            ngx_xngin_peer_reapply(sh, ups);
        }

        goto done;
    }

    m = ngx_xngin_peer_find(sh, ups, srv);

    ngx_xngin_peer_scan(uscf, srv->data, srv->len, XNGIN_PEER_PEEK,
                        &matched, &ndown, sh, ups);

    if (matched == 0) {
        /* a mark whose server left the upstream (the resolver dropped
           it) stays until it expires: the server may come back, and a
           dropped op changes no mark */
        rc = XNGIN_PEER_NO_SERVER;
        goto done;
    }

    if (ndown) {
        /* down in the configuration, not by a mark: not the module's to
           mark, nor to lift */
        rc = XNGIN_PEER_ALREADY_DOWN;
        goto done;
    }

    if (ttl == 0) {
        /* stores nothing: a mark born expired, and an existing one
           keeps its expiry (a re-mark never shortens) */
        goto done;
    }

    if (m != NULL) {
        /* a re-mark extends and never shortens, and puts the flag back
           on a server the resolver has re-created since */
        m->expire = ngx_max(m->expire, ngx_time() + (time_t) ttl);
        ngx_queue_remove(&m->queue);
        ngx_xngin_peer_insert(sh, m);

        ngx_xngin_peer_scan(uscf, srv->data, srv->len, XNGIN_PEER_SET,
                            &matched, &ndown, NULL, NULL);
        goto done;
    }

    /* a server another spelling's mark holds down gets a mark of its
       own here: each lasts its own ttl, and a peer-up under either
       spelling lifts both */

    if (sh->n >= XNGIN_PEER_MARKS_MAX) {
        rc = XNGIN_PEER_FULL;
        goto done;
    }

    size = offsetof(ngx_xngin_peer_mark_t, data) + ups->len + srv->len;

    m = ngx_slab_alloc_locked(shpool, size);
    if (m == NULL) {
        rc = XNGIN_PEER_FULL;
        goto done;
    }

    m->expire = ngx_time() + (time_t) ttl;
    m->ulen = (uint16_t) ups->len;
    m->slen = (uint16_t) srv->len;
    ngx_memcpy(m->data, ups->data, ups->len);
    ngx_memcpy(m->data + ups->len, srv->data, srv->len);

    ngx_xngin_peer_insert(sh, m);
    sh->n++;

    ngx_xngin_peer_scan(uscf, srv->data, srv->len, XNGIN_PEER_SET,
                        &matched, &ndown, NULL, NULL);
    added = 1;

done:

    ngx_shmtx_unlock(&shpool->mutex);

    if (added) {
        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "xngin: server \"%V\" of upstream \"%V\" marked down "
                      "by group \"%V\" (ttl %uL)", srv, ups, &group->name,
                      ttl);
    }

    if (rc == XNGIN_PEER_OK && down) {
        /* a store that can hold a mark has a sweep running: a process
           that came to the config with a reload (master_process off)
           has none yet */
        ngx_xngin_peer_arm();
    }

    return rc;
}

#else  /* !NGX_HTTP_UPSTREAM_ZONE */

/* built without the upstream zone module: upstream_control is refused at
   parse time, so no group has a list and no store exists */

char *
ngx_http_xngin_peer_group_add(ngx_conf_t *cf, ngx_http_xngin_group_t *g,
    ngx_str_t *name)
{
    return "requires nginx built with the upstream zone module "
           "(not --without-http_upstream_zone_module)";
}


ngx_int_t
ngx_http_xngin_peer_conf(ngx_conf_t *cf, ngx_http_xngin_main_conf_t *mmcf)
{
    return NGX_OK;
}


ngx_int_t
ngx_http_xngin_peer_zone_init(ngx_shm_zone_t *shm_zone, void *data)
{
    return NGX_OK;
}


void
ngx_http_xngin_peer_worker_init(ngx_http_xngin_main_conf_t *mmcf)
{
}


ngx_int_t
ngx_http_xngin_peer_op(ngx_http_xngin_main_conf_t *mmcf,
    ngx_http_xngin_group_t *group, ngx_uint_t down, ngx_str_t *ups,
    ngx_str_t *srv, uint64_t ttl)
{
    return XNGIN_PEER_NOT_ALLOWED;
}

#endif
