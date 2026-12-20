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


/* walk the servers of `uscf` that `srv` names (its `server` text as
   written, or the address it resolved to), primary and backup lists,
   each under its own list lock.  act: SET / CLEAR the down flag, or
   PEEK (count only).  *matched: servers named; *ndown: those that were
   down when seen */
static void
ngx_xngin_peer_scan(ngx_http_upstream_srv_conf_t *uscf, u_char *srv,
    size_t slen, ngx_uint_t act, ngx_uint_t *matched, ngx_uint_t *ndown)
{
    ngx_http_upstream_rr_peer_t   *peer;
    ngx_http_upstream_rr_peers_t  *peers, *list;

    *matched = 0;
    *ndown = 0;

    peers = uscf->peer.data;

    for (list = peers; list; list = list->next) {

        ngx_http_upstream_rr_peers_wlock(list);

        for (peer = list->peer; peer; peer = peer->next) {

            if (!((peer->server.len == slen
                   && ngx_memcmp(peer->server.data, srv, slen) == 0)
                  || (peer->name.len == slen
                      && ngx_memcmp(peer->name.data, srv, slen) == 0)))
            {
                continue;
            }

            (*matched)++;

            if (peer->down) {
                (*ndown)++;
            }

            if (act == XNGIN_PEER_SET) {
                peer->down = 1;

            } else if (act == XNGIN_PEER_CLEAR) {
                peer->down = 0;
            }
        }

        ngx_http_upstream_rr_peers_unlock(list);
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
    ngx_uint_t                      matched, ndown;
    ngx_str_t                       ups, srv;
    ngx_queue_t                    *q;
    ngx_xngin_peer_mark_t          *m;
    ngx_http_upstream_srv_conf_t   *uscf;

    while (!ngx_queue_empty(&sh->marks)) {
        q = ngx_queue_head(&sh->marks);
        m = ngx_queue_data(q, ngx_xngin_peer_mark_t, queue);

        if (m->expire > now) {
            return;
        }

        ups.data = m->data;
        ups.len = m->ulen;
        srv.data = m->data + m->ulen;
        srv.len = m->slen;

        uscf = ngx_xngin_peer_upstream((ngx_cycle_t *) ngx_cycle, ups.data,
                                       ups.len);
        if (uscf != NULL) {
            ngx_xngin_peer_scan(uscf, srv.data, srv.len, XNGIN_PEER_CLEAR,
                                &matched, &ndown);

            ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                          "xngin: server \"%V\" of upstream \"%V\" is back "
                          "up (mark expired)", &srv, &ups);
        }

        ngx_xngin_peer_free(sh, shpool, m);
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
    ngx_uint_t                      i, matched, ndown, added = 0;
    ngx_str_t                      *allowed;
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

    /* ttl 0 stores nothing: a mark that is born expired, and an existing
       one keeps its expiry (a re-mark never shortens) */
    if (down && ttl == 0) {
        return XNGIN_PEER_OK;
    }

    ttl = ngx_min(ttl, (uint64_t) XNGIN_PEER_TTL_MAX);

    shpool = (ngx_slab_pool_t *) mmcf->peer_zone->shm.addr;
    rc = XNGIN_PEER_OK;

    ngx_shmtx_lock(&shpool->mutex);

    ngx_xngin_peer_expire(sh, shpool);

    m = ngx_xngin_peer_find(sh, ups, srv);

    if (!down) {
        /* lift: a server with no mark of ours is left as it is (no
           error: an agent may say "up" every time it sees the server
           healthy) */
        if (m != NULL) {
            ngx_xngin_peer_scan(uscf, srv->data, srv->len, XNGIN_PEER_CLEAR,
                                &matched, &ndown);
            ngx_xngin_peer_free(sh, shpool, m);

            ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                          "xngin: server \"%V\" of upstream \"%V\" lifted "
                          "by group \"%V\"", srv, ups, &group->name);
        }

        goto done;
    }

    ngx_xngin_peer_scan(uscf, srv->data, srv->len, XNGIN_PEER_PEEK,
                        &matched, &ndown);

    if (matched == 0) {
        if (m != NULL) {
            /* the server left the upstream (the resolver dropped it) */
            ngx_xngin_peer_free(sh, shpool, m);
        }

        rc = XNGIN_PEER_NO_SERVER;
        goto done;
    }

    if (m != NULL) {
        /* a re-mark extends and never shortens, and puts the flag back
           on a server the resolver has re-created since */
        m->expire = ngx_max(m->expire, ngx_time() + (time_t) ttl);
        ngx_queue_remove(&m->queue);
        ngx_xngin_peer_insert(sh, m);

        ngx_xngin_peer_scan(uscf, srv->data, srv->len, XNGIN_PEER_SET,
                            &matched, &ndown);
        goto done;
    }

    if (ndown) {
        /* down in the configuration (or held down by a mark under
           another spelling): not the module's to mark, nor to lift */
        rc = XNGIN_PEER_ALREADY_DOWN;
        goto done;
    }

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
                        &matched, &ndown);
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
