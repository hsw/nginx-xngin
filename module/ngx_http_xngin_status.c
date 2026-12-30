#include "ngx_http_xngin_module.h"


/*
 * xngin_status content handler: JSON dump of the instance-wide group
 * counters and agent conn gauges (xngin_stats zone), this worker's
 * agent connections (per-worker view — each worker owns its own conns)
 * and the shared verdict-cache counters.  "xngin_status prometheus"
 * gives the instance-wide part in the Prometheus text format.  On
 * Angie that part is also in its API tree under /status/http/xngin/
 * (the "Angie API" section at the end, built only #if (NGX_API)).
 */


#define XNAP_NSTATS                                                           \
    (sizeof(ngx_http_xngin_group_stats_t) / sizeof(ngx_http_xngin_stat_t))


/* ---------- xngin_stats zone ---------- */

/*
 * One node per group name, allocated from the zone's slab pool.  A
 * reload that keeps the zone size gets the same segment back: a group
 * keeps its node by name, so old workers still draining and the new
 * ones bump the same counters.  A new name gets a new node (a rename
 * resets that group only); nodes of names no longer configured stay
 * until the zone needs their room.  A size change (see
 * ngx_http_xngin_stats_zone_add) gives a new segment: the counters are
 * copied from the old one by name, and what old workers count after
 * that is lost.  A restart starts from zero.
 *
 * Agents get a node each too, keyed by group name, place in the group
 * and address: NGX_MAX_PROCESSES gauge slots, one per worker process
 * (see ngx_http_xngin_gauge_t).  Old workers still draining keep their
 * slots in a node the new config shares, so the gauges count their
 * conns until they exit.
 *
 * Room is taken back only from a node that neither the new config nor
 * the running one (the config a reload replaces: a respawned worker
 * gets it) uses, and in which no live process holds a slot: the slots
 * of live workers keep a group node too, so a worker that got no slot
 * in any agent of a group does not count into the group's node
 * (ngx_http_xngin_gauges_claim).  A process is told apart by its pid
 * only: a slot left by a crashed worker whose pid a new worker got
 * again is taken over by that worker, and until then it counts as live.
 *
 * The master cannot see every pointer into a node: a worker of an
 * older generation may not have claimed its slots yet, and one that
 * found no free slot keeps none.  So a node is never given back to the
 * slab pool: it goes on a free list of its kind and is reused only as
 * a node of that kind, with the counters (and the slots) at the same
 * offsets.  Workers and status readers write only those: a group's
 * counters (st), an agent's slots (pid, ready, down, streams, queued);
 * never a queue link, a name, a length or slab metadata.  A writer that
 * missed the reuse can at worst count into the wrong group or agent
 * until it exits; the reuse resets a group node's counters, and an
 * agent node is reused only while no live process holds one of its
 * slots.
 *
 * A reload never fails for room.  When old workers still hold the nodes
 * a reload would need the room of (renames or reorders while they drain
 * long requests), what does not fit is left out with a warning: such an
 * agent has no gauges, such a group counts into a process-local block
 * that is never reported (xngin_status marks both "stats":false).  A
 * group also goes without its node when none of its agents got one.
 * The next reload with room brings them back.
 */

typedef struct {
    ngx_http_xngin_group_stats_t  st;     /* first: a slab chunk is
                                             aligned to its size, so
                                             the counters stay on
                                             their own cache lines */
    ngx_queue_t                   queue;  /* in nodes or free_nodes */
    size_t                        room;   /* bytes allocated */
    size_t                        len;
    u_char                        name[1];
} ngx_http_xngin_stats_node_t;

typedef struct {
    ngx_http_xngin_gauge_t        slot[NGX_MAX_PROCESSES]; /* first:
                                             page aligned */
    ngx_queue_t                   queue;  /* in agents or free_agents */
    size_t                        room;   /* bytes allocated */
    ngx_uint_t                    index;  /* the agent's place in its
                                             group */
    size_t                        glen;   /* group name length */
    size_t                        len;    /* glen + address length */
    u_char                        name[1]; /* group name, address */
} ngx_http_xngin_agent_node_t;

typedef struct {
    ngx_queue_t                   nodes;  /* ngx_http_xngin_stats_node_t */
    ngx_queue_t                   agents; /* ngx_http_xngin_agent_node_t */
    ngx_queue_t                   free_nodes;  /* dropped, for reuse */
    ngx_queue_t                   free_agents;
} ngx_http_xngin_stats_sh_t;


/* the counters of a group without a zone node: counted, never
   reported */
static ngx_http_xngin_group_stats_t  ngx_http_xngin_stats_void;


/* the group counts into the zone (its counters are reported) */
ngx_uint_t
ngx_http_xngin_stats_reported(ngx_http_xngin_group_t *g)
{
    return g->stats != &ngx_http_xngin_stats_void;
}


/* a gauge slot being reset: the pid of the process resetting it, with
   this bit (above any pid) set */
#define XNAP_GAUGE_BUSY  ((ngx_atomic_uint_t) NGX_MAX_INT32_VALUE + 1)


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
    pid &= ~XNAP_GAUGE_BUSY;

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
    ngx_shm_zone_t          *zone;
    ngx_http_xngin_group_t **g;
    ngx_http_xngin_agent_t  *a;

    if (mmcf->groups == NULL || mmcf->groups->nelts == 0) {
        return NGX_OK;
    }

    /* the pages of every node, three times over: room for the nodes
       of names a reload dropped while old workers may still use them */
    size = 0;
    g = mmcf->groups->elts;
    for (i = 0; i < mmcf->groups->nelts; i++) {
        size += 3 * ngx_align(ngx_http_xngin_stats_node_size(&g[i]->name),
                              ngx_pagesize);
        a = g[i]->agents.elts;
        for (j = 0; j < g[i]->agents.nelts; j++) {
            size += 3 * ngx_align(ngx_http_xngin_agent_node_size(&a[j]),
                                  ngx_pagesize);
        }
    }

    /* + their entries in the slab page table; the slab pool header,
       the rest of the page table and the zone header */
    size += ngx_align(size / ngx_pagesize * sizeof(ngx_slab_page_t),
                      ngx_pagesize)
            + 8 * ngx_pagesize;

    zone = ngx_shared_memory_add(cf, &name, size, &ngx_http_xngin_module);
    if (zone == NULL) {
        return NGX_ERROR;
    }

    /* the conf, also once initialized: the next reload's init gets it
       as the running config */
    zone->init = ngx_http_xngin_stats_zone_init;
    zone->data = mmcf;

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
            return ((ngx_slab_pool_t *) oz[i].shm.addr)->data;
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
   agents, and a worker counts into a group node only while it holds a
   slot in one of them) */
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


/* the config points a group's counters or an agent's slots at `p` */
static ngx_uint_t
ngx_http_xngin_stats_conf_uses(ngx_http_xngin_main_conf_t *conf, void *p)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t **g;
    ngx_http_xngin_agent_t  *a;

    if (conf == NULL || conf->groups == NULL) {
        return 0;
    }

    g = conf->groups->elts;

    for (i = 0; i < conf->groups->nelts; i++) {
        if ((void *) g[i]->stats == p) {
            return 1;
        }

        a = g[i]->agents.elts;
        for (j = 0; j < g[i]->agents.nelts; j++) {
            if ((void *) a[j].gauges == p) {
                return 1;
            }
        }
    }

    return 0;
}


/* move the nodes neither this config, nor the running one (omcf), nor
   a live process (old workers still draining) uses to the free lists */
static void
ngx_http_xngin_stats_drop_unused(ngx_http_xngin_stats_sh_t *sh,
    ngx_http_xngin_main_conf_t *mmcf, ngx_http_xngin_main_conf_t *omcf)
{
    ngx_queue_t                  *q, *next;
    ngx_http_xngin_stats_node_t  *node;
    ngx_http_xngin_agent_node_t  *anode;

    for (q = ngx_queue_head(&sh->nodes);
         q != ngx_queue_sentinel(&sh->nodes);
         q = next)
    {
        next = ngx_queue_next(q);
        node = ngx_queue_data(q, ngx_http_xngin_stats_node_t, queue);

        if (ngx_http_xngin_stats_conf_uses(mmcf, &node->st)
            || ngx_http_xngin_stats_conf_uses(omcf, &node->st)
            || ngx_http_xngin_stats_node_live(sh, node))
        {
            continue;
        }

        ngx_queue_remove(q);
        ngx_queue_insert_tail(&sh->free_nodes, q);
    }

    for (q = ngx_queue_head(&sh->agents);
         q != ngx_queue_sentinel(&sh->agents);
         q = next)
    {
        next = ngx_queue_next(q);
        anode = ngx_queue_data(q, ngx_http_xngin_agent_node_t, queue);

        if (ngx_http_xngin_stats_conf_uses(mmcf, anode->slot)
            || ngx_http_xngin_stats_conf_uses(omcf, anode->slot)
            || ngx_http_xngin_agent_node_live(anode))
        {
            continue;
        }

        ngx_queue_remove(q);
        ngx_queue_insert_tail(&sh->free_agents, q);
    }
}


/* what the slab pool hands out for `size`: whole pages, or a
   power-of-two chunk up to half a page.  A node asks for all of it, so
   its room fits any name a new node of that room would hold */
static size_t
ngx_http_xngin_stats_room(size_t size)
{
    size_t  room;

    if (size > ngx_pagesize / 2) {
        return ngx_align(size, ngx_pagesize);
    }

    for (room = 8; room < size; room <<= 1) { /* void */ }

    return room;
}


/* a group node with room for `size` bytes, counters zeroed: a free one
   first, else from the pool */
static ngx_http_xngin_stats_node_t *
ngx_http_xngin_stats_node_new(ngx_slab_pool_t *shpool,
    ngx_http_xngin_stats_sh_t *sh, size_t size)
{
    ngx_queue_t                  *q;
    ngx_http_xngin_stats_node_t  *node;

    for (q = ngx_queue_head(&sh->free_nodes);
         q != ngx_queue_sentinel(&sh->free_nodes);
         q = ngx_queue_next(q))
    {
        node = ngx_queue_data(q, ngx_http_xngin_stats_node_t, queue);
        if (node->room >= size) {
            ngx_queue_remove(q);
            ngx_memzero(&node->st, sizeof(ngx_http_xngin_group_stats_t));
            return node;
        }
    }

    size = ngx_http_xngin_stats_room(size);

    node = ngx_slab_calloc(shpool, size);
    if (node) {
        node->room = size;
    }

    return node;
}


/* an agent node with room for `size` bytes: a free one no live process
   holds a slot in first (its slots are left as they are: a slot a
   late worker claimed stays its own, those of dead pids are freed by
   the next claim or read), else a new one, slots zeroed */
static ngx_http_xngin_agent_node_t *
ngx_http_xngin_agent_node_new(ngx_slab_pool_t *shpool,
    ngx_http_xngin_stats_sh_t *sh, size_t size)
{
    ngx_queue_t                  *q;
    ngx_http_xngin_agent_node_t  *anode;

    for (q = ngx_queue_head(&sh->free_agents);
         q != ngx_queue_sentinel(&sh->free_agents);
         q = ngx_queue_next(q))
    {
        anode = ngx_queue_data(q, ngx_http_xngin_agent_node_t, queue);
        if (anode->room >= size && !ngx_http_xngin_agent_node_live(anode)) {
            ngx_queue_remove(q);
            return anode;
        }
    }

    size = ngx_http_xngin_stats_room(size);

    anode = ngx_slab_calloc(shpool, size);
    if (anode) {
        anode->room = size;
    }

    return anode;
}


static ngx_int_t
ngx_http_xngin_stats_zone_init(ngx_shm_zone_t *zone, void *data)
{
    size_t                        size;
    ngx_uint_t                    i, j, k;
    ngx_slab_pool_t              *shpool;
    ngx_http_xngin_stat_t        *dst, *src;
    ngx_http_xngin_group_t      **g;
    ngx_http_xngin_agent_t       *a;
    ngx_http_xngin_main_conf_t   *mmcf, *omcf;
    ngx_http_xngin_stats_sh_t    *sh, *osh;
    ngx_http_xngin_stats_node_t  *node, *onode;
    ngx_http_xngin_agent_node_t  *anode;

    mmcf = zone->data;
    shpool = (ngx_slab_pool_t *) zone->shm.addr;

    /* data: the running config, whose segment a reload with the same
       zone size keeps */
    omcf = data;

    if (omcf) {
        sh = shpool->data;
        osh = NULL;

    } else {
        osh = ngx_http_xngin_stats_old(zone);

        sh = ngx_slab_alloc(shpool, sizeof(ngx_http_xngin_stats_sh_t));
        if (sh == NULL) {
            return NGX_ERROR;
        }

        ngx_queue_init(&sh->nodes);
        ngx_queue_init(&sh->agents);
        ngx_queue_init(&sh->free_nodes);
        ngx_queue_init(&sh->free_agents);
        shpool->data = sh;
        shpool->log_nomem = 0;
    }

    g = mmcf->groups->elts;

    /* names that already have a node first: a node dropped below for
       room is never one this config uses */
    for (i = 0; i < mmcf->groups->nelts; i++) {
        node = ngx_http_xngin_stats_find(sh, &g[i]->name);
        g[i]->stats = node ? &node->st : NULL;

        a = g[i]->agents.elts;
        for (j = 0; j < g[i]->agents.nelts; j++) {
            anode = ngx_http_xngin_agent_find(sh, &a[j], j);
            a[j].gauges = anode ? anode->slot : NULL;
        }
    }

    /* agent nodes first: a group keeps its node only when one of its
       agents has one (see the top of this file) */
    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i]->agents.elts;

        for (j = 0; j < g[i]->agents.nelts; j++) {
            if (a[j].gauges) {
                continue;
            }

            size = ngx_http_xngin_agent_node_size(&a[j]);

            anode = ngx_http_xngin_agent_node_new(shpool, sh, size);
            if (anode == NULL) {
                ngx_http_xngin_stats_drop_unused(sh, mmcf, omcf);
                anode = ngx_http_xngin_agent_node_new(shpool, sh, size);
            }

            if (anode == NULL) {
                ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                              "xngin: no room in the \"%V\" zone for "
                              "agent %V of group \"%V\" while old workers "
                              "still use it, its gauges are left out until "
                              "a reload with room", &zone->shm.name,
                              &a[j].url_text, &g[i]->name);
                continue;
            }

            anode->index = j;
            anode->glen = g[i]->name.len;
            anode->len = g[i]->name.len + a[j].url_text.len;
            ngx_memcpy(ngx_cpymem(anode->name, g[i]->name.data,
                                  g[i]->name.len),
                       a[j].url_text.data, a[j].url_text.len);
            ngx_queue_insert_tail(&sh->agents, &anode->queue);

            a[j].gauges = anode->slot;
        }
    }

    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i]->agents.elts;
        for (j = 0; j < g[i]->agents.nelts; j++) {
            if (a[j].gauges) {
                break;
            }
        }

        if (j == g[i]->agents.nelts) {
            ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                          "xngin: no agent of group \"%V\" has room in "
                          "the \"%V\" zone, its counters are left out "
                          "until a reload with room",
                          &g[i]->name, &zone->shm.name);
            g[i]->stats = &ngx_http_xngin_stats_void;
            continue;
        }

        if (g[i]->stats) {
            continue;
        }

        size = ngx_http_xngin_stats_node_size(&g[i]->name);

        node = ngx_http_xngin_stats_node_new(shpool, sh, size);
        if (node == NULL) {
            ngx_http_xngin_stats_drop_unused(sh, mmcf, omcf);
            node = ngx_http_xngin_stats_node_new(shpool, sh, size);
        }

        if (node == NULL) {
            ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                          "xngin: no room in the \"%V\" zone for group "
                          "\"%V\" while old workers still use it, its "
                          "counters are left out until a reload with room",
                          &zone->shm.name, &g[i]->name);
            g[i]->stats = &ngx_http_xngin_stats_void;
            continue;
        }

        node->len = g[i]->name.len;
        ngx_memcpy(node->name, g[i]->name.data, g[i]->name.len);
        ngx_queue_insert_tail(&sh->nodes, &node->queue);

        onode = osh ? ngx_http_xngin_stats_find(osh, &g[i]->name) : NULL;
        if (onode) {
            dst = (ngx_http_xngin_stat_t *) &node->st;
            src = (ngx_http_xngin_stat_t *) &onode->st;
            for (k = 0; k < XNAP_NSTATS; k++) {
                dst[k].n = src[k].n;
            }
        }

        g[i]->stats = &node->st;
    }

    return NGX_OK;
}


/* ---------- agent conn gauges: per-worker slots ---------- */

static void
ngx_http_xngin_gauge_zero(ngx_http_xngin_gauge_t *s)
{
    s->ready = 0;
    s->down = 0;
    s->streams = 0;
    s->queued = 0;
}


/* take the slot from `old` (free, or a dead process's) and hand it to
   `pid` (0: free it) with its values zeroed first: a reader never sums
   a dead process's values under a live pid, and a free slot is always
   zeroed */
static ngx_uint_t
ngx_http_xngin_gauge_take(ngx_http_xngin_gauge_t *s, ngx_atomic_uint_t old,
    ngx_atomic_uint_t pid)
{
    if (!ngx_atomic_cmp_set(&s->pid, old,
                            (ngx_atomic_uint_t) ngx_pid | XNAP_GAUGE_BUSY))
    {
        return 0;
    }

    ngx_http_xngin_gauge_zero(s);
    ngx_memory_barrier();
    s->pid = pid;

    return 1;
}


static ngx_http_xngin_gauge_t *
ngx_http_xngin_gauge_claim(ngx_http_xngin_gauge_t *slot)
{
    ngx_uint_t          k, pass;
    ngx_atomic_uint_t   pid, me;

    me = (ngx_atomic_uint_t) ngx_pid;

    /* a slot of a dead process this pid was reused from, then a free
       one, then one of a dead process no reader has freed yet */
    for (k = 0; k < NGX_MAX_PROCESSES; k++) {
        if (slot[k].pid == me
            && ngx_http_xngin_gauge_take(&slot[k], me, me))
        {
            return &slot[k];
        }
    }

    for (pass = 0; pass < 2; pass++) {
        for (k = 0; k < NGX_MAX_PROCESSES; k++) {
            pid = slot[k].pid;

            if (pass == 0 ? pid != 0 : ngx_http_xngin_pid_alive(pid)) {
                continue;
            }

            if (ngx_http_xngin_gauge_take(&slot[k], pid, me)) {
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
    ngx_uint_t               i, j, claimed;
    ngx_http_xngin_group_t **g;
    ngx_http_xngin_agent_t  *a;

    if (mmcf->groups == NULL) {
        return;
    }

    g = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i]->agents.elts;
        claimed = 0;

        for (j = 0; j < g[i]->agents.nelts; j++) {
            a[j].gauge = NULL;

            if (a[j].gauges == NULL) {
                continue;
            }

            /* only the owner writes the values */
            a[j].gauge = ngx_http_xngin_gauge_claim(a[j].gauges);
            if (a[j].gauge == NULL) {
                /* not fatal: a failed init_process makes the master
                   respawn the worker over and over */
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                              "xngin: no free gauge slot for agent %V "
                              "of group \"%V\", its conns are left out "
                              "of the instance-wide gauges",
                              &a[j].url_text, &g[i]->name);

                /* no slot keeps the node from being reused for another
                   agent: this worker neither reads nor writes it */
                a[j].gauges = NULL;
                continue;
            }

            claimed = 1;
        }

        /* no slot keeps the group node from being reused for another
           group while this worker counts into it */
        if (!claimed && g[i]->stats != &ngx_http_xngin_stats_void) {
            ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                          "xngin: no gauge slot for any agent of group "
                          "\"%V\", this worker's counts of it are left "
                          "out", &g[i]->name);
            g[i]->stats = &ngx_http_xngin_stats_void;
        }
    }
}


void
ngx_http_xngin_gauges_release(ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t **g;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_gauge_t  *s;

    if (mmcf->groups == NULL) {
        return;
    }

    g = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        a = g[i]->agents.elts;

        for (j = 0; j < g[i]->agents.nelts; j++) {
            s = a[j].gauge;
            if (s == NULL) {
                continue;
            }

            a[j].gauge = NULL;

            ngx_http_xngin_gauge_zero(s);
            ngx_memory_barrier();

            /* the last write: the slot is free, and when every slot
               of the node is, the node may be reused for room */
            (void) ngx_atomic_cmp_set(&s->pid, (ngx_atomic_uint_t) ngx_pid,
                                      0);
        }
    }
}


/* master_process off: nginx keeps the cycle a reload replaces running
   (its agent conns and their timers, its client connections), yet
   unmaps its xngin_stats zone when the new config resizes or drops it.
   Called while the zone is still mapped: frees this process's slots
   and takes the config off the zone; its counters and gauges are left
   out from here on ("stats":false) */
void
ngx_http_xngin_stats_detach(ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t **g;
    ngx_http_xngin_agent_t  *a;

    if (mmcf->groups == NULL) {
        return;
    }

    ngx_http_xngin_gauges_release(mmcf);

    g = mmcf->groups->elts;

    for (i = 0; i < mmcf->groups->nelts; i++) {
        g[i]->stats = &ngx_http_xngin_stats_void;

        a = g[i]->agents.elts;
        for (j = 0; j < g[i]->agents.nelts; j++) {
            a[j].gauges = NULL;
        }
    }
}


typedef struct {
    ngx_atomic_uint_t        ready;
    ngx_atomic_uint_t        down;
    ngx_atomic_uint_t        streams;
    ngx_atomic_uint_t        queued;
} ngx_http_xngin_gauge_sum_t;


/* adds the agent's gauges over the slots of live processes to *sum;
   the slot of a dead one (a crashed worker) is zeroed and freed */
static void
ngx_http_xngin_gauge_sum(ngx_http_xngin_agent_t *a,
    ngx_http_xngin_gauge_sum_t *sum)
{
    ngx_uint_t               k;
    ngx_atomic_uint_t        pid;
    ngx_http_xngin_gauge_t  *s;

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
            (void) ngx_http_xngin_gauge_take(s, pid, 0);
            continue;
        }

        if (pid & XNAP_GAUGE_BUSY) {
            /* being zeroed */
            continue;
        }

        sum->ready += s->ready;
        sum->down += s->down;
        sum->streams += s->streams;
        sum->queued += s->queued;
    }
}


static ngx_uint_t
ngx_http_xngin_agent_same_addr(ngx_http_xngin_agent_t *a,
    ngx_http_xngin_agent_t *b)
{
    return a->url_text.len == b->url_text.len
           && ngx_memcmp(a->url_text.data, b->url_text.data,
                         a->url_text.len) == 0;
}


/* the agent reported for its address: the first with a zone node (a
   group may list an address twice; Prometheus needs one series, the
   API one key) */
static ngx_uint_t
ngx_http_xngin_agent_first(ngx_http_xngin_group_t *g, ngx_uint_t j)
{
    ngx_uint_t               k;
    ngx_http_xngin_agent_t  *a;

    a = g->agents.elts;

    if (a[j].gauges == NULL) {
        return 0;
    }

    for (k = 0; k < j; k++) {
        if (a[k].gauges && ngx_http_xngin_agent_same_addr(&a[k], &a[j])) {
            return 0;
        }
    }

    return 1;
}


/* the instance-wide gauges of agent j of the group as xngin_status
   prometheus and the Angie API report them: 0 when another agent is
   reported for its address (or it has no zone node), else 1 with the
   gauges of every agent of the group with that address added to *sum */
static ngx_uint_t
ngx_http_xngin_agent_gauges(ngx_http_xngin_group_t *g, ngx_uint_t j,
    ngx_http_xngin_gauge_sum_t *sum)
{
    ngx_uint_t               k;
    ngx_http_xngin_agent_t  *a;

    if (!ngx_http_xngin_agent_first(g, j)) {
        return 0;
    }

    a = g->agents.elts;

    for (k = j; k < g->agents.nelts; k++) {
        if (a[k].gauges && ngx_http_xngin_agent_same_addr(&a[k], &a[j])) {
            ngx_http_xngin_gauge_sum(&a[k], sum);
        }
    }

    return 1;
}


/* ---------- output ---------- */

typedef struct {
    ngx_uint_t               nhit;
    ngx_uint_t               nmiss;
    ngx_uint_t               nent;
} ngx_http_xngin_cache_stats_t;


/* the cache counters, read together under the zone's mutex; all zero
   without a cache zone */
static void
ngx_http_xngin_cache_snapshot(ngx_http_xngin_main_conf_t *mmcf,
    ngx_http_xngin_cache_stats_t *cs)
{
    ngx_slab_pool_t               *shpool;
    ngx_http_xngin_cache_shctx_t  *sh;

    ngx_memzero(cs, sizeof(ngx_http_xngin_cache_stats_t));

    if (mmcf->cache_zone == NULL) {
        return;
    }

    sh = mmcf->cache_zone->data;
    if (sh == NULL) {
        return;
    }

    shpool = (ngx_slab_pool_t *) mmcf->cache_zone->shm.addr;
    ngx_shmtx_lock(&shpool->mutex);
    cs->nhit = sh->nhit;
    cs->nmiss = sh->nmiss;
    cs->nent = sh->nentries;
    ngx_shmtx_unlock(&shpool->mutex);
}


/* the method check, the body discard and the cache counters both
   formats start with */
static ngx_int_t
ngx_http_xngin_status_prepare(ngx_http_request_t *r,
    ngx_http_xngin_cache_stats_t *cs)
{
    ngx_int_t                    rc;
    ngx_http_xngin_main_conf_t  *mmcf;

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

    ngx_http_xngin_cache_snapshot(mmcf, cs);

    return NGX_OK;
}


static ngx_buf_t *
ngx_http_xngin_status_buf(ngx_http_request_t *r, size_t size)
{
    ngx_buf_t  *b;

    b = ngx_create_temp_buf(r->pool, size);
    if (b == NULL) {
        return NULL;
    }

    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    return b;
}


static ngx_int_t
ngx_http_xngin_status_send(ngx_http_request_t *r, ngx_buf_t *b,
    ngx_str_t *type)
{
    ngx_int_t    rc;
    ngx_chain_t  out;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;
    r->headers_out.content_type = *type;
    r->headers_out.content_type_len = type->len;
    r->headers_out.content_type_lowcase = NULL;

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    if (b->last == b->pos) {
        /* prometheus with neither groups nor a cache: no body */
        return ngx_http_send_special(r, NGX_HTTP_LAST);
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/* ---------- JSON ---------- */

static size_t
ngx_http_xngin_json_len(ngx_str_t *s)
{
    return s->len + ngx_escape_json(NULL, s->data, s->len);
}


static u_char *
ngx_http_xngin_json_str(u_char *p, ngx_str_t *s)
{
    *p++ = '"';
    p = (u_char *) ngx_escape_json(p, s->data, s->len);
    *p++ = '"';

    return p;
}


static size_t
ngx_http_xngin_status_bound(ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t               i, j;
    ngx_http_xngin_group_t  *g, **gp;
    ngx_http_xngin_agent_t  *a;
    ngx_http_xngin_conn_t   *c;
    size_t                   n = 1024;

    if (mmcf->groups == NULL) {
        return n;
    }

    gp = mmcf->groups->elts;
    for (i = 0; i < mmcf->groups->nelts; i++) {
        g = gp[i];
        /* the counters and tap_trunc, each a key of at most 24 chars
           + a number */
        n += ngx_http_xngin_json_len(&g->name) + 64
             + (XNAP_NSTATS + 1) * (24 + NGX_ATOMIC_T_LEN);
        a = g->agents.elts;
        for (j = 0; j < g->agents.nelts; j++) {
            /* the address, keys, 4 gauges */
            n += ngx_http_xngin_json_len(&a[j].url_text) + 160
                 + 4 * NGX_ATOMIC_T_LEN;
            for (c = a[j].conns; c; c = c->next) {
                n += 224;
            }
        }
    }

    return n;
}


ngx_int_t
ngx_http_xngin_status_handler(ngx_http_request_t *r)
{
    ngx_http_xngin_main_conf_t   *mmcf;
    ngx_http_xngin_group_t       *g, **gp;
    ngx_http_xngin_group_stats_t *st;
    ngx_http_xngin_agent_t       *a;
    ngx_http_xngin_conn_t        *c;
    ngx_buf_t                    *b;
    ngx_int_t                     rc;
    ngx_uint_t                    i, j, ci;
    u_char                       *p;
    ngx_atomic_uint_t             tcap, tfile, tqueue, ttimeout;
    ngx_http_xngin_gauge_sum_t    gs;
    ngx_http_xngin_cache_stats_t  cs;

    static ngx_str_t  type = ngx_string("application/json");

    rc = ngx_http_xngin_status_prepare(r, &cs);
    if (rc != NGX_OK) {
        return rc;
    }

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);

    b = ngx_http_xngin_status_buf(r, ngx_http_xngin_status_bound(mmcf));
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    p = b->last;
    p = ngx_cpymem(p, "{\"worker\":", sizeof("{\"worker\":") - 1);
    p = ngx_sprintf(p, "%P", ngx_pid);
    p = ngx_cpymem(p, ",\"groups\":[", sizeof(",\"groups\":[") - 1);

    if (mmcf->groups) {
        gp = mmcf->groups->elts;
        for (i = 0; i < mmcf->groups->nelts; i++) {
            g = gp[i];

            if (i) {
                *p++ = ',';
            }

            p = ngx_cpymem(p, "{\"name\":", sizeof("{\"name\":") - 1);
            p = ngx_http_xngin_json_str(p, &g->name);

            st = g->stats;

            if (st == &ngx_http_xngin_stats_void) {
                /* no room in the zone: no instance-wide counters */
                p = ngx_cpymem(p, ",\"stats\":false",
                               sizeof(",\"stats\":false") - 1);

            } else {
                /* read once: tap_trunc is the sum of what is printed */
                tcap = st->tap_trunc_cap.n;
                tfile = st->tap_trunc_file.n;
                tqueue = st->tap_trunc_queue.n;
                ttimeout = st->tap_trunc_timeout.n;
                p = ngx_sprintf(p, ",\"shed\":%uA,"
                                   "\"held\":%uA,\"held_timeout\":%uA,"
                                   "\"head_oversize\":%uA,"
                                   "\"tap_sent\":%uA,\"tap_trunc\":%uA,"
                                   "\"tap_trunc_cap\":%uA,"
                                   "\"tap_trunc_file\":%uA,"
                                   "\"tap_trunc_queue\":%uA,"
                                   "\"tap_trunc_timeout\":%uA,"
                                   "\"tap_dropped\":%uA,"
                                   "\"control_dropped\":%uA",
                                st->shed.n, st->held.n,
                                st->held_timeout.n, st->head_oversize.n,
                                st->tap_sent.n,
                                tcap + tfile + tqueue + ttimeout,
                                tcap, tfile, tqueue, ttimeout,
                                st->tap_dropped.n, st->control_dropped.n);
            }

            p = ngx_cpymem(p, ",\"agents\":[", sizeof(",\"agents\":[") - 1);

            a = g->agents.elts;
            for (j = 0; j < g->agents.nelts; j++) {
                if (j) {
                    *p++ = ',';
                }

                p = ngx_cpymem(p, "{\"addr\":", sizeof("{\"addr\":") - 1);
                p = ngx_http_xngin_json_str(p, &a[j].url_text);

                if (a[j].gauges == NULL) {
                    p = ngx_cpymem(p, ",\"stats\":false",
                                   sizeof(",\"stats\":false") - 1);

                } else {
                    ngx_memzero(&gs, sizeof(ngx_http_xngin_gauge_sum_t));
                    ngx_http_xngin_gauge_sum(&a[j], &gs);
                    p = ngx_sprintf(p, ",\"conns_ready\":%uA,"
                                       "\"conns_down\":%uA,"
                                       "\"streams\":%uA,"
                                       "\"queued_bytes\":%uA",
                                    gs.ready, gs.down, gs.streams,
                                    gs.queued);
                }

                p = ngx_cpymem(p, ",\"conns\":[", sizeof(",\"conns\":[") - 1);

                for (c = a[j].conns, ci = 0; c; c = c->next, ci++) {
                    if (ci) {
                        *p++ = ',';
                    }
                    p = ngx_sprintf(p,
                        "{\"ready\":%s,\"draining\":%s,\"down\":%s,"
                        "\"ssl\":%s,"
                        "\"streams\":%ui,\"max_streams\":%ui,"
                        "\"out_bytes\":%uz,\"rtt_ms\":%M,"
                        "\"missed_pongs\":%ui}",
                        c->ready ? "true" : "false",
                        c->draining ? "true" : "false",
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
                    cs.nhit, cs.nmiss, cs.nent);

    b->last = p;

    return ngx_http_xngin_status_send(r, b, &type);
}


/* ---------- Prometheus text exposition format 0.0.4 ---------- */

/* a family: HELP and TYPE once, then its samples.  label/value pairs
   name the samples of a group family (an offset into the group stats)
   or an agent family (an offset into ngx_http_xngin_gauge_sum_t).
   module/prometheus_xngin.conf repeats the families of the tables
   below (names, labels, types, HELP texts) for Angie's API tree;
   test/cases/test_angie_api.py compares the two outputs */
typedef struct {
    ngx_str_t                name;
    ngx_str_t                help;
    ngx_str_t                type;
    ngx_str_t                label;      /* empty: one sample per group
                                            or agent */
    ngx_uint_t               nsamples;
    struct {
        ngx_str_t            value;
        size_t               off;
    }                        sample[4];
} ngx_http_xngin_prom_family_t;


#define XNAP_PROM_STAT(f)  offsetof(ngx_http_xngin_group_stats_t, f)
#define XNAP_PROM_GAUGE(f) offsetof(ngx_http_xngin_gauge_sum_t, f)

static ngx_http_xngin_prom_family_t  ngx_http_xngin_prom_groups[] = {

    { ngx_string("xngin_shed_total"),
      ngx_string("Async inspections not sent: no agent connection was "
                 "ready with a free stream and send queue room, or the "
                 "NOTIFY could not be built or queued."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_STAT(shed) } } },

    { ngx_string("xngin_held_total"),
      ngx_string("Requests held while no agent connection was ready."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_STAT(held) } } },

    { ngx_string("xngin_held_timeout_total"),
      ngx_string("Held requests whose xngin_timeout ran out while still "
                 "held."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_STAT(held_timeout) } } },

    { ngx_string("xngin_head_oversize_total"),
      ngx_string("Request NOTIFYs still over the max-frame-size of the "
                 "agent connection after the optional fields were "
                 "dropped: denied, passed, shed or trimmed by "
                 "xngin_head_uninspectable."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_STAT(head_oversize) } } },

    { ngx_string("xngin_control_dropped_total"),
      ngx_string("CONTROL ops from agents that were dropped: over "
                 "control_rate, a frame that does not decode, a ban of "
                 "a kind that is off, a ban with no key, an ip that is "
                 "not an address, a ja4 over 256 bytes, a ttl that is "
                 "not unsigned, or no room in a shared ban store after "
                 "evicting up to four of its bans (they stay evicted)."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_STAT(control_dropped) } } },

    { ngx_string("xngin_tap_total"),
      ngx_string("Async response taps: sent (opened) or dropped (never "
                 "opened)."),
      ngx_string("counter"), ngx_string("result"), 2,
      { { ngx_string("sent"), XNAP_PROM_STAT(tap_sent) },
        { ngx_string("dropped"), XNAP_PROM_STAT(tap_dropped) } } },

    { ngx_string("xngin_tap_truncated_total"),
      ngx_string("Response taps that ended truncated, by reason: cap "
                 "(xngin_res_body_max), file (a file-backed buffer, or "
                 "no upstream bytes for the tap), queue (no room in the "
                 "send queue), timeout (xngin_tap_timeout, or the "
                 "timeout= of an xngin_response_group line)."),
      ngx_string("counter"), ngx_string("reason"), 4,
      { { ngx_string("cap"), XNAP_PROM_STAT(tap_trunc_cap) },
        { ngx_string("file"), XNAP_PROM_STAT(tap_trunc_file) },
        { ngx_string("queue"), XNAP_PROM_STAT(tap_trunc_queue) },
        { ngx_string("timeout"), XNAP_PROM_STAT(tap_trunc_timeout) } } }
};

static ngx_http_xngin_prom_family_t  ngx_http_xngin_prom_agents[] = {

    { ngx_string("xngin_agent_conns"),
      ngx_string("Agent connections of all workers: ready (past "
                 "AGENT_HELLO) or down (waiting to reconnect)."),
      ngx_string("gauge"), ngx_string("state"), 2,
      { { ngx_string("ready"), XNAP_PROM_GAUGE(ready) },
        { ngx_string("down"), XNAP_PROM_GAUGE(down) } } },

    { ngx_string("xngin_agent_streams"),
      ngx_string("Open streams on the agent connections of all workers."),
      ngx_string("gauge"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_GAUGE(streams) } } },

    { ngx_string("xngin_agent_queued_bytes"),
      ngx_string("Bytes queued to the agent on the connections of all "
                 "workers."),
      ngx_string("gauge"), ngx_null_string, 1,
      { { ngx_null_string, XNAP_PROM_GAUGE(queued) } } }
};

static ngx_http_xngin_prom_family_t  ngx_http_xngin_prom_cache[] = {

    { ngx_string("xngin_cache_hits_total"),
      ngx_string("Verdict cache hits."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, offsetof(ngx_http_xngin_cache_stats_t, nhit) } } },

    { ngx_string("xngin_cache_misses_total"),
      ngx_string("Verdict cache misses."),
      ngx_string("counter"), ngx_null_string, 1,
      { { ngx_null_string, offsetof(ngx_http_xngin_cache_stats_t, nmiss) } } },

    { ngx_string("xngin_cache_entries"),
      ngx_string("Verdicts in the cache."),
      ngx_string("gauge"), ngx_null_string, 1,
      { { ngx_null_string, offsetof(ngx_http_xngin_cache_stats_t, nent) } } }
};


/* a label value: \ " and newline escaped; stops at last */
static u_char *
ngx_http_xngin_prom_label(u_char *p, u_char *last, ngx_str_t *v)
{
    u_char  *s, *end;

    for (s = v->data, end = s + v->len; s < end && p + 2 <= last; s++) {
        switch (*s) {
        case '\\':
        case '"':
            *p++ = '\\';
            *p++ = *s;
            break;
        case '\n':
            *p++ = '\\';
            *p++ = 'n';
            break;
        default:
            *p++ = *s;
        }
    }

    return p;
}


static u_char *
ngx_http_xngin_prom_head(u_char *p, u_char *last,
    ngx_http_xngin_prom_family_t *f)
{
    return ngx_slprintf(p, last, "# HELP %V %V\n# TYPE %V %V\n",
                        &f->name, &f->help, &f->name, &f->type);
}


/* name{group="..."[,agent="..."][,label="value"]} n\n */
static u_char *
ngx_http_xngin_prom_sample(u_char *p, u_char *last,
    ngx_http_xngin_prom_family_t *f, ngx_uint_t k, ngx_str_t *group,
    ngx_str_t *agent, ngx_atomic_uint_t n)
{
    p = ngx_slprintf(p, last, "%V{group=\"", &f->name);
    p = ngx_http_xngin_prom_label(p, last, group);

    if (agent) {
        p = ngx_slprintf(p, last, "\",agent=\"");
        p = ngx_http_xngin_prom_label(p, last, agent);
    }

    if (f->label.len) {
        p = ngx_slprintf(p, last, "\",%V=\"%V", &f->label,
                         &f->sample[k].value);
    }

    return ngx_slprintf(p, last, "\"} %uA\n", n);
}


/* the HELP and TYPE lines of n families; *nsamples: their samples
   per group or agent */
static size_t
ngx_http_xngin_prom_heads(ngx_http_xngin_prom_family_t *f, ngx_uint_t n,
    ngx_uint_t *nsamples)
{
    size_t  size = 0;

    *nsamples = 0;

    while (n--) {
        size += sizeof("# HELP  \n# TYPE  \n") - 1
                + 2 * f->name.len + f->help.len + f->type.len;
        *nsamples += f->nsamples;
        f++;
    }

    return size;
}


ngx_int_t
ngx_http_xngin_status_prom_handler(ngx_http_request_t *r)
{
    size_t                         size, line;
    u_char                        *p, *last;
    ngx_int_t                      rc;
    ngx_buf_t                     *b;
    ngx_uint_t                     i, j, f, s, nagents, ngs, nas;
    ngx_atomic_uint_t              n;
    ngx_http_xngin_group_t       **g;
    ngx_http_xngin_agent_t        *a;
    ngx_http_xngin_main_conf_t    *mmcf;
    ngx_http_xngin_gauge_sum_t    *sums, *gs;
    ngx_http_xngin_cache_stats_t   cs;
    ngx_http_xngin_prom_family_t  *fam;

    static ngx_str_t  type =
        ngx_string("text/plain; version=0.0.4; charset=utf-8");

    rc = ngx_http_xngin_status_prepare(r, &cs);
    if (rc != NGX_OK) {
        return rc;
    }

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);

    /* the bound: every HELP/TYPE pair, then per sample line the longest
       fixed part, the label values escaped (at most twice their length)
       and a number */
    line = 96 + NGX_ATOMIC_T_LEN;
    size = ngx_http_xngin_prom_heads(ngx_http_xngin_prom_cache,
                                     XNAP_NELTS(ngx_http_xngin_prom_cache),
                                     &ngs);
    size += ngs * line;

    nagents = 0;
    g = NULL;

    if (mmcf->groups && mmcf->groups->nelts) {
        size += ngx_http_xngin_prom_heads(ngx_http_xngin_prom_groups,
                                      XNAP_NELTS(ngx_http_xngin_prom_groups),
                                      &ngs)
                + ngx_http_xngin_prom_heads(ngx_http_xngin_prom_agents,
                                      XNAP_NELTS(ngx_http_xngin_prom_agents),
                                      &nas);

        g = mmcf->groups->elts;
        for (i = 0; i < mmcf->groups->nelts; i++) {
            size += ngs * (line + 2 * g[i]->name.len);
            a = g[i]->agents.elts;
            for (j = 0; j < g[i]->agents.nelts; j++) {
                size += nas * (line
                               + 2 * (g[i]->name.len + a[j].url_text.len));
            }
            nagents += g[i]->agents.nelts;
        }
    }

    b = ngx_http_xngin_status_buf(r, size);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    p = b->last;
    last = b->end;

    if (g) {
        for (f = 0; f < XNAP_NELTS(ngx_http_xngin_prom_groups); f++) {
            fam = &ngx_http_xngin_prom_groups[f];
            p = ngx_http_xngin_prom_head(p, last, fam);

            for (i = 0; i < mmcf->groups->nelts; i++) {
                if (g[i]->stats == &ngx_http_xngin_stats_void) {
                    continue;
                }

                for (s = 0; s < fam->nsamples; s++) {
                    n = ((ngx_http_xngin_stat_t *)
                         ((u_char *) g[i]->stats + fam->sample[s].off))->n;
                    p = ngx_http_xngin_prom_sample(p, last, fam, s,
                                                   &g[i]->name, NULL, n);
                }
            }
        }

        /* the agents' gauges summed once over the slots, duplicate
           addresses folded into the first */
        sums = ngx_pcalloc(r->pool,
                           nagents * sizeof(ngx_http_xngin_gauge_sum_t));
        if (sums == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        gs = sums;
        for (i = 0; i < mmcf->groups->nelts; i++) {
            for (j = 0; j < g[i]->agents.nelts; j++, gs++) {
                (void) ngx_http_xngin_agent_gauges(g[i], j, gs);
            }
        }

        for (f = 0; f < XNAP_NELTS(ngx_http_xngin_prom_agents); f++) {
            fam = &ngx_http_xngin_prom_agents[f];
            p = ngx_http_xngin_prom_head(p, last, fam);

            gs = sums;
            for (i = 0; i < mmcf->groups->nelts; i++) {
                a = g[i]->agents.elts;
                for (j = 0; j < g[i]->agents.nelts; j++, gs++) {
                    if (!ngx_http_xngin_agent_first(g[i], j)) {
                        continue;
                    }

                    for (s = 0; s < fam->nsamples; s++) {
                        n = *(ngx_atomic_uint_t *)
                                ((u_char *) gs + fam->sample[s].off);
                        p = ngx_http_xngin_prom_sample(p, last, fam, s,
                                                       &g[i]->name,
                                                       &a[j].url_text, n);
                    }
                }
            }
        }
    }

    if (mmcf->cache_zone) {
        for (f = 0; f < XNAP_NELTS(ngx_http_xngin_prom_cache); f++) {
            fam = &ngx_http_xngin_prom_cache[f];
            p = ngx_http_xngin_prom_head(p, last, fam);
            p = ngx_slprintf(p, last, "%V %ui\n", &fam->name,
                             *(ngx_uint_t *) ((u_char *) &cs
                                              + fam->sample[0].off));
        }
    }

    b->last = p;

    return ngx_http_xngin_status_send(r, b, &type);
}


#if (NGX_API)

/* ---------- Angie API ---------- */

/*
 * /status/http/xngin/ in Angie's API tree: the instance-wide part of
 * xngin_status, keyed by group name.
 *
 *   groups/<group>/   shed, held, held_timeout, head_oversize,
 *                     control_dropped,
 *                     taps/{sent,dropped},
 *                     taps_truncated/{cap,file,queue,timeout},
 *                     agents/<address>/{conns/{ready,down},streams,
 *                                       queued_bytes}
 *   cache/            hits, misses, entries (with xngin_cache_zone)
 *
 * The keys are the label values of the xngin_status prometheus
 * families (group, agent, result, reason, state): keep them so.  A
 * group without a zone node has no counters, an agent without one no
 * key, and an address listed twice in a group is one key with the
 * sum, all as in xngin_status prometheus.  Angie joins the keys with
 * '/' into the paths a GET names and a template matches, so a group
 * whose name holds a '/' is left out: its paths could be those of
 * another group's keys (agent <a> of group "x/agents/unix:/d" would
 * be agent "unix:/d/agents/<a>" of group "x").  xngin_status shows
 * it.  With no '/' in a group key the group is one path segment, and
 * an agent's address is everything between "agents/" and its leaf
 * names.  An address with a '/' (a unix socket) is a key Angie splits
 * a GET path at: such an agent is read through its group or the
 * agents object.  The handlers read the config of ngx_cycle on every
 * request, so a reload needs nothing here (with master_process off
 * that is the config of the last reload, not the one serving the
 * request).  Something absent is left out (an iterator skips it, a
 * handler declines): Angie's Prometheus renders the whole /status
 * tree on every scrape, and one NGX_ERROR fails all of it.
 */

typedef struct {
    ngx_api_iter_ctx_t         ictx;     /* first: an iterator gets it */
    ngx_http_xngin_group_t   **group;
    ngx_http_xngin_group_t   **last;
} ngx_http_xngin_api_groups_t;

typedef struct {
    ngx_api_iter_ctx_t         ictx;     /* first: an iterator gets it */
    ngx_http_xngin_group_t    *group;
    ngx_uint_t                 next;     /* the agent to look at next */
    ngx_http_xngin_gauge_sum_t sum;      /* the agent's: its leaves copy
                                            it before the next step */
} ngx_http_xngin_api_agents_t;


static ngx_int_t ngx_http_xngin_api_stat_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx);
static ngx_int_t ngx_http_xngin_api_uint_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx);
static ngx_int_t ngx_http_xngin_api_groups_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx);
static ngx_int_t ngx_http_xngin_api_groups_iter(ngx_api_iter_ctx_t *ictx,
    ngx_api_ctx_t *actx);
static ngx_int_t ngx_http_xngin_api_agents_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx);
static ngx_int_t ngx_http_xngin_api_agents_iter(ngx_api_iter_ctx_t *ictx,
    ngx_api_ctx_t *actx);
static ngx_int_t ngx_http_xngin_api_cache_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx);


/* a counter of the group (the ctx) */
#define XNAP_API_STAT(n, f)                                                  \
    { .name = ngx_string(n),                                                 \
      .handler = ngx_http_xngin_api_stat_handler,                            \
      .data.off = offsetof(ngx_http_xngin_group_stats_t, f) }

/* a gauge of the agent (the ctx: its ngx_http_xngin_gauge_sum_t) */
#define XNAP_API_GAUGE(n, f)                                                 \
    { .name = ngx_string(n),                                                 \
      .handler = ngx_api_struct_atomic_handler,                              \
      .data.off = offsetof(ngx_http_xngin_gauge_sum_t, f) }

/* a cache counter (the ctx: an ngx_http_xngin_cache_stats_t) */
#define XNAP_API_CACHE(n, f)                                                 \
    { .name = ngx_string(n),                                                 \
      .handler = ngx_http_xngin_api_uint_handler,                            \
      .data.off = offsetof(ngx_http_xngin_cache_stats_t, f) }

static ngx_api_entry_t  ngx_http_xngin_api_agent_conns[] = {
    XNAP_API_GAUGE("ready", ready),
    XNAP_API_GAUGE("down", down),
    ngx_api_null_entry
};

static ngx_api_entry_t  ngx_http_xngin_api_agent[] = {

    {
        .name      = ngx_string("conns"),
        .handler   = ngx_api_object_handler,
        .data.ents = ngx_http_xngin_api_agent_conns
    },

    XNAP_API_GAUGE("streams", streams),
    XNAP_API_GAUGE("queued_bytes", queued),
    ngx_api_null_entry
};

static ngx_api_entry_t  ngx_http_xngin_api_taps[] = {
    XNAP_API_STAT("sent", tap_sent),
    XNAP_API_STAT("dropped", tap_dropped),
    ngx_api_null_entry
};

static ngx_api_entry_t  ngx_http_xngin_api_taps_truncated[] = {
    XNAP_API_STAT("cap", tap_trunc_cap),
    XNAP_API_STAT("file", tap_trunc_file),
    XNAP_API_STAT("queue", tap_trunc_queue),
    XNAP_API_STAT("timeout", tap_trunc_timeout),
    ngx_api_null_entry
};

/* a group with a zone node */
static ngx_api_entry_t  ngx_http_xngin_api_group[] = {
    XNAP_API_STAT("shed", shed),
    XNAP_API_STAT("held", held),
    XNAP_API_STAT("held_timeout", held_timeout),
    XNAP_API_STAT("head_oversize", head_oversize),
    XNAP_API_STAT("control_dropped", control_dropped),

    {
        .name      = ngx_string("taps"),
        .handler   = ngx_api_object_handler,
        .data.ents = ngx_http_xngin_api_taps
    },

    {
        .name      = ngx_string("taps_truncated"),
        .handler   = ngx_api_object_handler,
        .data.ents = ngx_http_xngin_api_taps_truncated
    },

    {
        .name      = ngx_string("agents"),
        .handler   = ngx_http_xngin_api_agents_handler
    },

    ngx_api_null_entry
};

/* a group without one: its counters are never reported, the gauges
   of its agents that have a node are */
static ngx_api_entry_t  ngx_http_xngin_api_group_void[] = {

    {
        .name      = ngx_string("agents"),
        .handler   = ngx_http_xngin_api_agents_handler
    },

    ngx_api_null_entry
};

static ngx_api_entry_t  ngx_http_xngin_api_cache[] = {
    XNAP_API_CACHE("hits", nhit),
    XNAP_API_CACHE("misses", nmiss),
    XNAP_API_CACHE("entries", nent),
    ngx_api_null_entry
};

static ngx_api_entry_t  ngx_http_xngin_api_entries[] = {

    {
        .name      = ngx_string("groups"),
        .handler   = ngx_http_xngin_api_groups_handler
    },

    {
        .name      = ngx_string("cache"),
        .handler   = ngx_http_xngin_api_cache_handler,
        .data.ents = ngx_http_xngin_api_cache
    },

    ngx_api_null_entry
};

static ngx_api_entry_t  ngx_http_xngin_api_entry = {
    .name      = ngx_string("xngin"),
    .handler   = ngx_api_object_handler,
    .data.ents = ngx_http_xngin_api_entries
};


/* postconfiguration: each cycle has its own API tree */
ngx_int_t
ngx_http_xngin_api_init(ngx_conf_t *cf)
{
    return ngx_api_add(cf->cycle, "/status/http", &ngx_http_xngin_api_entry);
}


static ngx_int_t
ngx_http_xngin_api_stat_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx)
{
    ngx_http_xngin_group_t  *g = ctx;

    data.num = ((ngx_http_xngin_stat_t *)
                ((u_char *) g->stats + data.off))->n;

    return ngx_api_number_handler(data, actx, ctx);
}


/* an ngx_uint_t of the ctx, read unsigned: Angie's
   ngx_api_struct_int_handler reads an ngx_int_t, which turns a count
   past 2^31 negative on a 32-bit build */
static ngx_int_t
ngx_http_xngin_api_uint_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx)
{
    data.num = *(ngx_uint_t *) ((u_char *) ctx + data.off);

    return ngx_api_number_handler(data, actx, ctx);
}


static ngx_int_t
ngx_http_xngin_api_groups_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx)
{
    ngx_http_xngin_main_conf_t   *mmcf;
    ngx_http_xngin_api_groups_t   it;

    ngx_memzero(&it, sizeof(ngx_http_xngin_api_groups_t));

    /* the names live in the config */
    it.ictx.entry.handler = ngx_api_object_handler;
    it.ictx.read_only = 1;

    /* Angie walks ngx_cycle's tree, which has this entry only if the
       cycle's http block ran this module's postconfiguration */
    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);

    if (mmcf->groups) {
        it.group = mmcf->groups->elts;
        it.last = it.group + mmcf->groups->nelts;
    }

    return ngx_api_object_iterate(ngx_http_xngin_api_groups_iter, &it.ictx,
                                  actx);
}


static ngx_int_t
ngx_http_xngin_api_groups_iter(ngx_api_iter_ctx_t *ictx, ngx_api_ctx_t *actx)
{
    ngx_http_xngin_group_t       *g;
    ngx_http_xngin_api_groups_t  *it;

    it = (ngx_http_xngin_api_groups_t *) ictx;

    for ( ;; ) {
        if (it->group == it->last) {
            return NGX_DECLINED;
        }

        g = *it->group++;

        /* not a group with a '/' in its name (see above) */
        if (ngx_strlchr(g->name.data, g->name.data + g->name.len, '/')
            == NULL)
        {
            break;
        }
    }

    ictx->entry.name = g->name;
    ictx->entry.data.ents = ngx_http_xngin_stats_reported(g)
                            ? ngx_http_xngin_api_group
                            : ngx_http_xngin_api_group_void;
    ictx->ctx = g;

    return NGX_OK;
}


/* the agents of the group (the ctx) that xngin_status prometheus
   reports, keyed by address */
static ngx_int_t
ngx_http_xngin_api_agents_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx)
{
    ngx_http_xngin_api_agents_t  it;

    ngx_memzero(&it, sizeof(ngx_http_xngin_api_agents_t));

    /* the addresses live in the config */
    it.ictx.entry.handler = ngx_api_object_handler;
    it.ictx.entry.data.ents = ngx_http_xngin_api_agent;
    it.ictx.read_only = 1;
    it.group = ctx;

    return ngx_api_object_iterate(ngx_http_xngin_api_agents_iter, &it.ictx,
                                  actx);
}


static ngx_int_t
ngx_http_xngin_api_agents_iter(ngx_api_iter_ctx_t *ictx, ngx_api_ctx_t *actx)
{
    ngx_uint_t                    j;
    ngx_http_xngin_agent_t       *a;
    ngx_http_xngin_api_agents_t  *it;

    it = (ngx_http_xngin_api_agents_t *) ictx;
    a = it->group->agents.elts;

    ngx_memzero(&it->sum, sizeof(ngx_http_xngin_gauge_sum_t));

    while (it->next < it->group->agents.nelts) {
        j = it->next++;

        if (ngx_http_xngin_agent_gauges(it->group, j, &it->sum)) {
            ictx->entry.name = a[j].url_text;
            ictx->ctx = &it->sum;
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


/* the verdict cache's counters, read together as xngin_status reads
   them; no key without a cache zone */
static ngx_int_t
ngx_http_xngin_api_cache_handler(ngx_api_entry_data_t data,
    ngx_api_ctx_t *actx, void *ctx)
{
    ngx_http_xngin_main_conf_t    *mmcf;
    ngx_http_xngin_cache_stats_t   cs;

    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);

    if (mmcf->cache_zone == NULL) {
        return NGX_DECLINED;
    }

    /* the leaves copy the counters */
    ngx_http_xngin_cache_snapshot(mmcf, &cs);

    return ngx_api_object_handler(data, actx, &cs);
}

#endif
