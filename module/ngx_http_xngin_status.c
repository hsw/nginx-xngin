#include "ngx_http_xngin_module.h"


/*
 * xngin_status content handler: JSON dump of the instance-wide group
 * counters and agent conn gauges (xngin_stats zone), this worker's
 * agent connections (per-worker view — each worker owns its own conns)
 * and the shared verdict-cache counters.
 */


/* ---------- xngin_stats zone ---------- */

/*
 * One node per group name, allocated from the zone's slab pool.  A
 * reload that keeps the zone size gets the same segment back: a group
 * keeps its node by name, so old workers still draining and the new
 * ones bump the same counters, and nothing that old workers can still
 * reach moves.  A new name gets a new node (a rename resets that group
 * only); nodes of names no longer configured stay until the zone needs
 * their room.  A size change (groups added or removed) gives a new
 * segment: the counters are copied from the old one by name, and what
 * old workers count after that is lost.  A restart starts from zero.
 *
 * Agents get a node each too, keyed by group name, place in the group
 * and address: NGX_MAX_PROCESSES gauge slots, one per worker process
 * (see ngx_http_xngin_gauge_t).  Old workers still draining keep their
 * slots in a node the new config shares, so the gauges count their
 * conns until they exit.  An agent node is freed for room only when no
 * live process holds a slot in it: unlike a counter, a slot is written
 * with plain stores.
 */

typedef struct {
    ngx_http_xngin_group_stats_t  st;     /* first: a slab chunk is
                                             aligned to its size, so
                                             the counters stay on
                                             their own cache lines */
    ngx_queue_t                   queue;
    size_t                        len;
    u_char                        name[1];
} ngx_http_xngin_stats_node_t;

typedef struct {
    ngx_http_xngin_gauge_t        slot[NGX_MAX_PROCESSES]; /* first:
                                             page aligned */
    ngx_queue_t                   queue;
    ngx_uint_t                    index;  /* the agent's place in its
                                             group */
    size_t                        glen;   /* group name length */
    size_t                        len;    /* glen + address length */
    u_char                        name[1]; /* group name, address */
} ngx_http_xngin_agent_node_t;

typedef struct {
    ngx_queue_t                   nodes;  /* ngx_http_xngin_stats_node_t */
    ngx_queue_t                   agents; /* ngx_http_xngin_agent_node_t */
} ngx_http_xngin_stats_sh_t;


static ngx_int_t ngx_http_xngin_stats_zone_init(ngx_shm_zone_t *zone,
    void *data);


static size_t
ngx_http_xngin_stats_node_size(ngx_str_t *name)
{
    return offsetof(ngx_http_xngin_stats_node_t, name) + name->len;
}


static size_t
ngx_http_xngin_agent_node_size(ngx_http_xngin_agent_t *a)
{
    return offsetof(ngx_http_xngin_agent_node_t, name)
           + a->group->name.len + a->url_text.len;
}


/* a slot holder is alive: anything but a pid kill() says is gone */
static ngx_uint_t
ngx_http_xngin_pid_alive(ngx_atomic_uint_t pid)
{
    if (pid == 0 || pid > (ngx_atomic_uint_t) NGX_MAX_INT32_VALUE) {
        return 0;
    }

    if ((ngx_pid_t) pid == ngx_pid) {
        return 1;
    }

    return !(kill((ngx_pid_t) pid, 0) == -1 && ngx_errno == NGX_ESRCH);
}


ngx_int_t
ngx_http_xngin_stats_zone_add(ngx_conf_t *cf,
    ngx_http_xngin_main_conf_t *mmcf)
{
    static ngx_str_t         name = ngx_string("xngin_stats");
    size_t                   size;
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t  *g;
    ngx_http_xngin_agent_t  *a;

    if (mmcf->groups == NULL || mmcf->groups->nelts == 0) {
        return NGX_OK;
    }

    /* the pages of every node, three times over: room for the nodes
       of names a reload dropped while old workers may still use them */
    size = 0;
    g = mmcf->groups->elts;
    for (i = 0; i < mmcf->groups->nelts; i++) {
        size += 3 * ngx_align(ngx_http_xngin_stats_node_size(&g[i].name),
                              ngx_pagesize);
        a = g[i].agents.elts;
        for (j = 0; j < g[i].agents.nelts; j++) {
            size += 3 * ngx_align(ngx_http_xngin_agent_node_size(&a[j]),
                                  ngx_pagesize);
        }
    }

    /* + their entries in the slab page table; the slab pool header,
       the rest of the page table and the zone header */
    size += ngx_align(size / ngx_pagesize * sizeof(ngx_slab_page_t),
                      ngx_pagesize)
            + 8 * ngx_pagesize;

    mmcf->stats_zone = ngx_shared_memory_add(cf, &name, size,
                                             &ngx_http_xngin_module);
    if (mmcf->stats_zone == NULL) {
        return NGX_ERROR;
    }

    mmcf->stats_zone->init = ngx_http_xngin_stats_zone_init;
    mmcf->stats_zone->data = mmcf;

    return NGX_OK;
}


static ngx_http_xngin_stats_node_t *
ngx_http_xngin_stats_find(ngx_http_xngin_stats_sh_t *sh, ngx_str_t *name)
{
    ngx_queue_t                  *q;
    ngx_http_xngin_stats_node_t  *node;

    for (q = ngx_queue_head(&sh->nodes);
         q != ngx_queue_sentinel(&sh->nodes);
         q = ngx_queue_next(q))
    {
        node = ngx_queue_data(q, ngx_http_xngin_stats_node_t, queue);
        if (node->len == name->len
            && ngx_memcmp(node->name, name->data, name->len) == 0)
        {
            return node;
        }
    }

    return NULL;
}


static ngx_http_xngin_agent_node_t *
ngx_http_xngin_agent_find(ngx_http_xngin_stats_sh_t *sh,
    ngx_http_xngin_agent_t *a, ngx_uint_t index)
{
    ngx_str_t                    *gn;
    ngx_queue_t                  *q;
    ngx_http_xngin_agent_node_t  *node;

    gn = &a->group->name;

    for (q = ngx_queue_head(&sh->agents);
         q != ngx_queue_sentinel(&sh->agents);
         q = ngx_queue_next(q))
    {
        node = ngx_queue_data(q, ngx_http_xngin_agent_node_t, queue);
        if (node->index == index
            && node->glen == gn->len
            && node->len == gn->len + a->url_text.len
            && ngx_memcmp(node->name, gn->data, gn->len) == 0
            && ngx_memcmp(node->name + gn->len, a->url_text.data,
                          a->url_text.len) == 0)
        {
            return node;
        }
    }

    return NULL;
}


/* the zone of the running cycle when it is not the segment being
   initialized (a size change): still mapped in the master until the
   new cycle is up.  ngx_cycle is the old cycle during ngx_init_cycle */
static ngx_http_xngin_stats_sh_t *
ngx_http_xngin_stats_old(ngx_shm_zone_t *zone)
{
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_shm_zone_t   *oz;

    part = &((ngx_cycle_t *) ngx_cycle)->shared_memory.part;
    oz = part->elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                return NULL;
            }
            part = part->next;
            oz = part->elts;
            i = 0;
        }

        if (oz[i].tag == zone->tag
            && oz[i].init == zone->init
            && oz[i].shm.addr != NULL
            && oz[i].shm.name.len == zone->shm.name.len
            && ngx_strncmp(oz[i].shm.name.data, zone->shm.name.data,
                           zone->shm.name.len) == 0)
        {
            return oz[i].data;
        }
    }
}


/* a live process holds a slot in the node */
static ngx_uint_t
ngx_http_xngin_agent_node_live(ngx_http_xngin_agent_node_t *anode)
{
    ngx_uint_t  k;

    for (k = 0; k < NGX_MAX_PROCESSES; k++) {
        if (ngx_http_xngin_pid_alive(anode->slot[k].pid)) {
            return 1;
        }
    }

    return 0;
}


/* a live process may still write into the node of group `name`: it
   holds a slot in one of that group's agent nodes (a group always has
   agents, and every worker claims a slot in each of its agents) */
static ngx_uint_t
ngx_http_xngin_stats_node_live(ngx_http_xngin_stats_sh_t *sh,
    ngx_http_xngin_stats_node_t *node)
{
    ngx_queue_t                  *q;
    ngx_http_xngin_agent_node_t  *anode;

    for (q = ngx_queue_head(&sh->agents);
         q != ngx_queue_sentinel(&sh->agents);
         q = ngx_queue_next(q))
    {
        anode = ngx_queue_data(q, ngx_http_xngin_agent_node_t, queue);
        if (anode->glen == node->len
            && ngx_memcmp(anode->name, node->name, node->len) == 0
            && ngx_http_xngin_agent_node_live(anode))
        {
            return 1;
        }
    }

    return 0;
}


/* free the nodes neither this config nor a live process (old workers
   still draining) uses: what is still written to must not be handed
   out again, a slab page could come back as another node's header */
static void
ngx_http_xngin_stats_drop_unused(ngx_slab_pool_t *shpool,
    ngx_http_xngin_stats_sh_t *sh, ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t                    i, j;
    ngx_queue_t                  *q, *next;
    ngx_http_xngin_group_t       *g;
    ngx_http_xngin_agent_t       *a;
    ngx_http_xngin_stats_node_t  *node;
    ngx_http_xngin_agent_node_t  *anode;

    g = mmcf->groups->elts;

    for (q = ngx_queue_head(&sh->nodes);
         q != ngx_queue_sentinel(&sh->nodes);
         q = next)
    {
        next = ngx_queue_next(q);
        node = ngx_queue_data(q, ngx_http_xngin_stats_node_t, queue);

        for (i = 0; i < mmcf->groups->nelts; i++) {
            if (g[i].stats == &node->st) {
                break;
            }
        }

        if (i == mmcf->groups->nelts
            && !ngx_http_xngin_stats_node_live(sh, node))
        {
            ngx_queue_remove(q);
            ngx_slab_free(shpool, node);
        }
    }

    for (q = ngx_queue_head(&sh->agents);
         q != ngx_queue_sentinel(&sh->agents);
         q = next)
    {
        next = ngx_queue_next(q);
        anode = ngx_queue_data(q, ngx_http_xngin_agent_node_t, queue);

        for (i = 0; i < mmcf->groups->nelts; i++) {
            a = g[i].agents.elts;
            for (j = 0; j < g[i].agents.nelts; j++) {
                if (a[j].gauges == anode->slot) {
                    goto used;
                }
            }
        }

        /* old workers write their slots until they exit */
        if (ngx_http_xngin_agent_node_live(anode)) {
            continue;
        }

        ngx_queue_remove(q);
        ngx_slab_free(shpool, anode);

    used:

        continue;
    }
}


static ngx_int_t
ngx_http_xngin_stats_zone_init(ngx_shm_zone_t *zone, void *data)
{
    size_t                        size;
    ngx_uint_t                    i, j, k;
    ngx_slab_pool_t              *shpool;
    ngx_http_xngin_stat_t        *dst, *src;
    ngx_http_xngin_group_t       *g;
    ngx_http_xngin_agent_t       *a;
    ngx_http_xngin_main_conf_t   *mmcf;
    ngx_http_xngin_stats_sh_t    *sh, *osh;
    ngx_http_xngin_stats_node_t  *node, *onode;
    ngx_http_xngin_agent_node_t  *anode;

    mmcf = zone->data;
    shpool = (ngx_slab_pool_t *) zone->shm.addr;

    osh = data ? data : ngx_http_xngin_stats_old(zone);

    if ((u_char *) osh >= zone->shm.addr
        && (u_char *) osh < zone->shm.addr + zone->shm.size)
    {
        /* the same segment, kept over the reload */
        sh = osh;
        osh = NULL;

    } else {
        sh = ngx_slab_alloc(shpool, sizeof(ngx_http_xngin_stats_sh_t));
        if (sh == NULL) {
            return NGX_ERROR;
        }

        ngx_queue_init(&sh->nodes);
        ngx_queue_init(&sh->agents);
        shpool->data = sh;
        shpool->log_nomem = 0;
    }

    g = mmcf->groups->elts;

    /* names that already have a node first: a node freed below for
       room is never one this config uses */
    for (i = 0; i < mmcf->groups->nelts; i++) {
        node = ngx_http_xngin_stats_find(sh, &g[i].name);
        g[i].stats = node ? &node->st : NULL;

        a = g[i].agents.elts;
        for (j = 0; j < g[i].agents.nelts; j++) {
            anode = ngx_http_xngin_agent_find(sh, &a[j], j);
            a[j].gauges = anode ? anode->slot : NULL;
        }
    }

    for (i = 0; i < mmcf->groups->nelts; i++) {
        if (g[i].stats) {
            continue;
        }

        size = ngx_http_xngin_stats_node_size(&g[i].name);

        node = ngx_slab_calloc(shpool, size);
        if (node == NULL) {
            ngx_http_xngin_stats_drop_unused(shpool, sh, mmcf);
            node = ngx_slab_calloc(shpool, size);
        }

        if (node == NULL) {
            ngx_log_error(NGX_LOG_EMERG, ngx_cycle->log, 0,
                          "xngin: no room in the \"%V\" zone for "
                          "group \"%V\"", &zone->shm.name, &g[i].name);
            return NGX_ERROR;
        }

        node->len = g[i].name.len;
        ngx_memcpy(node->name, g[i].name.data, g[i].name.len);
        ngx_queue_insert_tail(&sh->nodes, &node->queue);

        onode = osh ? ngx_http_xngin_stats_find(osh, &g[i].name) : NULL;
        if (onode) {
            dst = (ngx_http_xngin_stat_t *) &node->st;
            src = (ngx_http_xngin_stat_t *) &onode->st;
            for (k = 0;
                 k < sizeof(ngx_http_xngin_group_stats_t)
                     / sizeof(ngx_http_xngin_stat_t);
                 k++)
            {
                dst[k].n = src[k].n;
            }
        }

        g[i].stats = &node->st;
    }

    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i].agents.elts;

        for (j = 0; j < g[i].agents.nelts; j++) {
            if (a[j].gauges) {
                continue;
            }

            size = ngx_http_xngin_agent_node_size(&a[j]);

            anode = ngx_slab_calloc(shpool, size);
            if (anode == NULL) {
                ngx_http_xngin_stats_drop_unused(shpool, sh, mmcf);
                anode = ngx_slab_calloc(shpool, size);
            }

            if (anode == NULL) {
                ngx_log_error(NGX_LOG_EMERG, ngx_cycle->log, 0,
                              "xngin: no room in the \"%V\" zone for "
                              "agent %V of group \"%V\"", &zone->shm.name,
                              &a[j].url_text, &g[i].name);
                return NGX_ERROR;
            }

            anode->index = j;
            anode->glen = g[i].name.len;
            anode->len = g[i].name.len + a[j].url_text.len;
            ngx_memcpy(ngx_cpymem(anode->name, g[i].name.data,
                                  g[i].name.len),
                       a[j].url_text.data, a[j].url_text.len);
            ngx_queue_insert_tail(&sh->agents, &anode->queue);

            a[j].gauges = anode->slot;
        }
    }

    zone->data = sh;

    return NGX_OK;
}


/* ---------- agent conn gauges: per-worker slots ---------- */

static ngx_http_xngin_gauge_t *
ngx_http_xngin_gauge_claim(ngx_http_xngin_gauge_t *slot)
{
    ngx_uint_t          k, pass;
    ngx_atomic_uint_t   pid, me;

    me = (ngx_atomic_uint_t) ngx_pid;

    /* a slot of a dead process this pid was reused from, then a free
       one, then one of a dead process no reader has freed yet */
    for (k = 0; k < NGX_MAX_PROCESSES; k++) {
        if (slot[k].pid == me) {
            return &slot[k];
        }
    }

    for (pass = 0; pass < 2; pass++) {
        for (k = 0; k < NGX_MAX_PROCESSES; k++) {
            pid = slot[k].pid;

            if (pass == 0 ? pid != 0 : ngx_http_xngin_pid_alive(pid)) {
                continue;
            }

            if (ngx_atomic_cmp_set(&slot[k].pid, pid, me)) {
                return &slot[k];
            }
        }
    }

    return NULL;
}


void
ngx_http_xngin_gauges_claim(ngx_http_xngin_main_conf_t *mmcf,
    ngx_cycle_t *cycle)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t  *g;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_gauge_t  *s;

    if (mmcf->groups == NULL) {
        return;
    }

    g = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i].agents.elts;

        for (j = 0; j < g[i].agents.nelts; j++) {
            a[j].gauge = NULL;

            if (a[j].gauges == NULL) {
                continue;
            }

            s = ngx_http_xngin_gauge_claim(a[j].gauges);
            if (s == NULL) {
                /* not fatal: a failed init_process makes the master
                   respawn the worker over and over */
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                              "xngin: no free gauge slot for agent %V "
                              "of group \"%V\", its conns are left out "
                              "of the instance-wide gauges",
                              &a[j].url_text, &g[i].name);
                continue;
            }

            /* only the owner writes the values */
            s->ready = 0;
            s->down = 0;
            s->streams = 0;
            s->queued = 0;

            a[j].gauge = s;
        }
    }
}


void
ngx_http_xngin_gauges_release(ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t  *g;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_gauge_t  *s;

    if (mmcf->groups == NULL) {
        return;
    }

    g = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i].agents.elts;

        for (j = 0; j < g[i].agents.nelts; j++) {
            s = a[j].gauge;
            if (s == NULL) {
                continue;
            }

            a[j].gauge = NULL;

            s->ready = 0;
            s->down = 0;
            s->streams = 0;
            s->queued = 0;

            ngx_memory_barrier();

            /* the last write: the slot is free, and when every slot
               of the node is, the node may be reused for room */
            (void) ngx_atomic_cmp_set(&s->pid, (ngx_atomic_uint_t) ngx_pid,
                                      0);
        }
    }
}


typedef struct {
    ngx_atomic_uint_t        ready;
    ngx_atomic_uint_t        down;
    ngx_atomic_uint_t        streams;
    ngx_atomic_uint_t        queued;
} ngx_http_xngin_gauge_sum_t;


/* the agent's gauges over the slots of live processes; the slot of a
   dead one (a crashed worker) is freed for the next claim */
static void
ngx_http_xngin_gauge_sum(ngx_http_xngin_agent_t *a,
    ngx_http_xngin_gauge_sum_t *sum)
{
    ngx_uint_t               k;
    ngx_atomic_uint_t        pid;
    ngx_http_xngin_gauge_t  *s;

    ngx_memzero(sum, sizeof(ngx_http_xngin_gauge_sum_t));

    if (a->gauges == NULL) {
        return;
    }

    for (k = 0; k < NGX_MAX_PROCESSES; k++) {
        s = &a->gauges[k];
        pid = s->pid;

        if (pid == 0) {
            continue;
        }

        if (!ngx_http_xngin_pid_alive(pid)) {
            /* the values are the claimer's to reset */
            (void) ngx_atomic_cmp_set(&s->pid, pid, 0);
            continue;
        }

        sum->ready += s->ready;
        sum->down += s->down;
        sum->streams += s->streams;
        sum->queued += s->queued;
    }
}

static size_t
ngx_http_xngin_status_bound(ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t  *g;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_conn_t   *c;
    size_t                   n = 1024;

    if (mmcf->groups == NULL) {
        return n;
    }

    g = mmcf->groups->elts;
    for (i = 0; i < mmcf->groups->nelts; i++) {
        /* 11 counters, each a key of at most 24 chars + a number */
        n += g[i].name.len + 64 + 11 * (24 + NGX_ATOMIC_T_LEN);
        a = g[i].agents.elts;
        for (j = 0; j < g[i].agents.nelts; j++) {
            /* the address, keys, 4 gauges */
            n += a[j].url_text.len + 160 + 4 * NGX_ATOMIC_T_LEN;
            for (c = a[j].conns; c; c = c->next) {
                n += 192;
            }
        }
    }

    return n;
}


ngx_int_t
ngx_http_xngin_status_handler(ngx_http_request_t *r)
{
    ngx_http_xngin_main_conf_t   *mmcf;
    ngx_http_xngin_group_t       *g;
    ngx_http_xngin_group_stats_t *st;
    ngx_http_xngin_agent_t       *a;
    ngx_http_xngin_conn_t        *c;
    ngx_http_xngin_cache_shctx_t *sh;
    ngx_slab_pool_t              *shpool;
    ngx_buf_t                    *b;
    ngx_chain_t                   out;
    ngx_int_t                     rc;
    ngx_uint_t                    i, j, gi, ci;
    u_char                       *p;
    size_t                        size;
    ngx_uint_t                    nhit = 0, nmiss = 0, nent = 0;
    ngx_atomic_uint_t             tcap, tfile, tqueue, ttimeout;
    ngx_http_xngin_gauge_sum_t    gs;

    if (!(r->method & (NGX_HTTP_GET | NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    /* consume any client body — an undrained request body on the
       keep-alive conn is parsed as the next request (smuggling) */
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);

    if (mmcf->cache_zone) {
        sh = mmcf->cache_zone->data;
        if (sh) {
            shpool = (ngx_slab_pool_t *) mmcf->cache_zone->shm.addr;
            ngx_shmtx_lock(&shpool->mutex);
            nhit = sh->nhit;
            nmiss = sh->nmiss;
            nent = sh->nentries;
            ngx_shmtx_unlock(&shpool->mutex);
        }
    }

    size = ngx_http_xngin_status_bound(mmcf);

    b = ngx_pcalloc(r->pool, sizeof(ngx_buf_t));
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->start = ngx_pnalloc(r->pool, size);
    if (b->start == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    b->pos = b->start;
    b->end = b->start + size;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    p = b->pos;
    p = ngx_cpymem(p, "{\"worker\":", sizeof("{\"worker\":") - 1);
    p = ngx_sprintf(p, "%P", ngx_pid);
    p = ngx_cpymem(p, ",\"groups\":[", sizeof(",\"groups\":[") - 1);

    gi = 0;
    if (mmcf->groups) {
        g = mmcf->groups->elts;
        for (i = 0; i < mmcf->groups->nelts; i++) {
            if (gi++) {
                *p++ = ',';
            }
            st = g[i].stats;
            /* read once: tap_trunc is the sum of what is printed */
            tcap = st->tap_trunc_cap.n;
            tfile = st->tap_trunc_file.n;
            tqueue = st->tap_trunc_queue.n;
            ttimeout = st->tap_trunc_timeout.n;
            p = ngx_sprintf(p, "{\"name\":\"%V\",\"shed\":%uA,"
                               "\"held\":%uA,\"held_timeout\":%uA,"
                               "\"tap_sent\":%uA,\"tap_trunc\":%uA,"
                               "\"tap_trunc_cap\":%uA,"
                               "\"tap_trunc_file\":%uA,"
                               "\"tap_trunc_queue\":%uA,"
                               "\"tap_trunc_timeout\":%uA,"
                               "\"tap_dropped\":%uA,"
                               "\"control_dropped\":%uA,"
                               "\"agents\":[",
                          &g[i].name, st->shed.n, st->held.n,
                          st->held_timeout.n, st->tap_sent.n,
                          tcap + tfile + tqueue + ttimeout,
                          tcap, tfile, tqueue, ttimeout,
                          st->tap_dropped.n, st->control_dropped.n);
            a = g[i].agents.elts;
            for (j = 0; j < g[i].agents.nelts; j++) {
                if (j) {
                    *p++ = ',';
                }
                ngx_http_xngin_gauge_sum(&a[j], &gs);
                p = ngx_sprintf(p, "{\"addr\":\"%V\","
                                   "\"conns_ready\":%uA,"
                                   "\"conns_down\":%uA,"
                                   "\"streams\":%uA,"
                                   "\"queued_bytes\":%uA,"
                                   "\"conns\":[",
                                &a[j].url_text, gs.ready, gs.down,
                                gs.streams, gs.queued);
                for (c = a[j].conns, ci = 0; c; c = c->next, ci++) {
                    if (ci) {
                        *p++ = ',';
                    }
                    p = ngx_sprintf(p,
                        "{\"ready\":%s,\"down\":%s,\"ssl\":%s,"
                        "\"streams\":%ui,\"max_streams\":%ui,"
                        "\"out_bytes\":%uz,\"rtt_ms\":%M,"
                        "\"missed_pongs\":%ui}",
                        c->ready ? "true" : "false",
                        c->down ? "true" : "false",
                        c->ssl ? "true" : "false",
                        c->nstreams, c->max_streams, c->out_bytes,
                        c->last_rtt, c->missed_pongs);
                }
                p = ngx_cpymem(p, "]}", sizeof("]}") - 1);
            }
            p = ngx_cpymem(p, "]}", sizeof("]}") - 1);
        }
    }

    p = ngx_sprintf(p, "],\"cache\":{\"enabled\":%s,\"hits\":%ui,"
                       "\"misses\":%ui,\"entries\":%ui}}",
                    mmcf->cache_zone ? "true" : "false",
                    nhit, nmiss, nent);

    b->last = p;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;
    ngx_str_set(&r->headers_out.content_type, "application/json");
    r->headers_out.content_type_len = sizeof("application/json") - 1;
    r->headers_out.content_type_lowcase = NULL;

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}
