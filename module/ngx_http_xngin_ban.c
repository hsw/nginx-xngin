#include "ngx_http_xngin_module.h"


/*
 * Agent-pushed bans (CONTROL frame ops ban-ip / ban-ja4).  Each kind
 * has its own store (xngin_ip_bans / xngin_ja4_bans): off, a per-worker
 * rbtree capped at a count (local, the default), or a shm zone shared
 * by all workers (shared, or the xngin_ban_zone alias for both kinds).
 * Two kinds naming one zone share its slab pool.  An ip ban keys on
 * the binary address (ngx_xngin_ban_ip_key), a ja4 ban on its text.
 *
 * Every ban records the group that pushed it; a lookup only matches
 * entries owned by one of the supplied groups, so an agent can only
 * affect locations/servers that actually use its group.
 */

typedef struct {
    ngx_rbtree_node_t  node;
    time_t             expire;
    ngx_queue_t        queue;
    uint16_t           key_len;
    uint16_t           group_len;
    u_char             data[];      /* key bytes, then group name */
} ngx_xngin_ban_node_t;

typedef struct {
    ngx_rbtree_t       rbtree;
    ngx_rbtree_node_t  sentinel;
    ngx_queue_t        queue;           /* expire-ascending: head is
                                           the soonest to expire */
    ngx_uint_t         nentries;
} ngx_xngin_ban_store_t;

typedef struct {
    ngx_xngin_ban_store_t  stores[XNAP_BAN_KINDS]; /* by XNAP_BAN_* */
    uintptr_t              tag;         /* kind marker, verified on
                                           inherited-zone reuse */
} ngx_xngin_ban_shctx_t;

#define XNAP_BAN_MAX_KEY     256
#define XNAP_BAN_IP_KEY      16         /* longest ip key: IPv6 */
#define XNAP_BAN_TTL_MAX     86400      /* one day; bounds zone pinning */
#define XNAP_BAN_EVICT_MAX   4          /* evictions per ban in a full
                                           shared store */
#define XNAP_BAN_TAG         0x786e626e /* "xnbn" */


static ngx_xngin_ban_shctx_t ngx_xngin_ban_local;
static ngx_uint_t            ngx_xngin_ban_local_ready;


static void
ngx_xngin_ban_rbtree_insert(ngx_rbtree_node_t *root,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t    **p;
    ngx_xngin_ban_node_t *n, *t;

    for ( ;; ) {
        n = (ngx_xngin_ban_node_t *) node;
        t = (ngx_xngin_ban_node_t *) root;

        if (node->key != root->key) {
            p = (node->key < root->key) ? &root->left : &root->right;
        } else {
            /* equal tree key: byte compare key then group */
            ngx_int_t rc = ngx_memn2cmp(n->data, t->data,
                                      n->key_len, t->key_len);
            if (rc == 0) {
                rc = ngx_memn2cmp(n->data + n->key_len,
                                  t->data + t->key_len,
                                  n->group_len, t->group_len);
            }
            p = (rc < 0) ? &root->left : &root->right;
        }

        if (*p == sentinel) {
            break;
        }
        root = *p;
    }

    *p = node;
    node->parent = root;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


static void
ngx_xngin_ban_store_init(ngx_xngin_ban_store_t *st)
{
    ngx_rbtree_init(&st->rbtree, &st->sentinel,
                    ngx_xngin_ban_rbtree_insert);
    ngx_queue_init(&st->queue);
    st->nentries = 0;
}


/* the rbtree key: an IPv4 ban's address itself (no hash, so no two
   addresses share one), else the crc32 of the key bytes.  An IPv6 crc
   may equal an IPv4 address: the (bytes, group) tiebreak still orders
   them, the lengths differ */
static uint32_t
ngx_xngin_ban_hash(ngx_uint_t kind, u_char *key, size_t len)
{
    if (kind == XNAP_BAN_IP && len == 4) {
        return ((uint32_t) key[0] << 24) | ((uint32_t) key[1] << 16)
               | ((uint32_t) key[2] << 8) | key[3];
    }

    return ngx_crc32_long(key, len);
}


/* ip keys are the binary address: 4 bytes for IPv4, 16 for IPv6, and
   an IPv4-mapped IPv6 address folds to its 4 IPv4 bytes, so a ban on
   ::ffff:1.2.3.4 and a client at 1.2.3.4 (or one on a dual-stack
   listener, seen as ::ffff:1.2.3.4) meet on one key.  The one fold
   every side uses: the client address, an ip text and an IPV6 value.
   Bytes, not a struct in6_addr: an IPV6 value is not aligned */
static size_t
ngx_xngin_ban_ip6_key(const u_char *a16, u_char *key)
{
    static const u_char  v4mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                          0xff, 0xff };

    if (ngx_memcmp(a16, v4mapped, 12) == 0) {
        ngx_memcpy(key, a16 + 12, 4);
        return 4;
    }

    ngx_memcpy(key, a16, 16);
    return 16;
}


/* the client's key; 0: it has no IP address (a unix socket) */
static size_t
ngx_xngin_ban_ip_key(struct sockaddr *sa, u_char *key)
{
    switch (sa->sa_family) {

    case AF_INET:
        ngx_memcpy(key, &((struct sockaddr_in *) sa)->sin_addr, 4);
        return 4;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        return ngx_xngin_ban_ip6_key(
                   ((struct sockaddr_in6 *) sa)->sin6_addr.s6_addr, key);
#endif

    default:
        return 0;
    }
}


/* a CONTROL op's ip text to its key; 0 when it is not a bare IPv4 or
   IPv6 address (no brackets, port, zone id, prefix or name).  nginx's
   own parsers, as allow/deny and set_real_ip_from use them: they are
   lenient on malformed text (an empty or zero-padded octet reads as a
   number) and take 255.255.255.255 for their error value, so that
   address, mapped too, is not an address here (SPEC 4.6) */
static size_t
ngx_xngin_ban_ip_parse(ngx_str_t *ip, u_char *key)
{
    in_addr_t  a4;
#if (NGX_HAVE_INET6)
    u_char     a6[16];
#endif

    if (ip->len == 0 || ip->len > NGX_INET6_ADDRSTRLEN) {
        return 0;
    }

    a4 = ngx_inet_addr(ip->data, ip->len);

    if (a4 != INADDR_NONE) {
        ngx_memcpy(key, &a4, 4);
        return 4;
    }

#if (NGX_HAVE_INET6)
    if (ngx_inet6_addr(ip->data, ip->len, a6) == NGX_OK) {
        return ngx_xngin_ban_ip6_key(a6, key);
    }
#endif

    return 0;
}


/* a CONTROL op's ip value of XNAP type `type` to its key: text, or the
   binary address an IPV4/IPV6 value carries; 0 when it is not an
   address (a value of any other type never is) */
static size_t
ngx_xngin_ban_ip_value(ngx_uint_t type, ngx_str_t *v, u_char *key)
{
    switch (type) {

    case XNAP_VT_STR:
        return ngx_xngin_ban_ip_parse(v, key);

    case XNAP_VT_IPV4:
        ngx_memcpy(key, v->data, 4);
        return 4;

    case XNAP_VT_IPV6:
        return ngx_xngin_ban_ip6_key(v->data, key);

    default:
        return 0;
    }
}


/* the stores the kind's bans live in, its own at stores[kind]: the
   zone's ctx with *shpool_out its pool (shared), or the worker's
   static pair with *shpool_out NULL (local).  NULL when the kind's bans
   are off, or a shared zone is not set up */
static ngx_xngin_ban_shctx_t *
ngx_xngin_ban_stores(ngx_http_xngin_main_conf_t *mmcf, ngx_uint_t kind,
    ngx_slab_pool_t **shpool_out)
{
    ngx_http_xngin_bans_t *b = &mmcf->bans[kind];

    *shpool_out = NULL;

    if (b->mode == XNGIN_BANS_SHARED) {
        if (b->zone == NULL || b->zone->data == NULL) {
            return NULL;
        }

        *shpool_out = (ngx_slab_pool_t *) b->zone->shm.addr;
        return b->zone->data;
    }

    if (b->mode != XNGIN_BANS_LOCAL) {
        return NULL;
    }

    if (!ngx_xngin_ban_local_ready) {
        ngx_xngin_ban_store_init(&ngx_xngin_ban_local.stores[0]);
        ngx_xngin_ban_store_init(&ngx_xngin_ban_local.stores[1]);
        ngx_xngin_ban_local_ready = 1;
    }

    return &ngx_xngin_ban_local;
}


/* the rbtree orders equal-hash nodes by (key, group) — the same
   sequence the insert comparator applies, so find is a directed
   descent */
static ngx_xngin_ban_node_t *
ngx_xngin_ban_find(ngx_xngin_ban_store_t *st, uint32_t hash,
    u_char *key, uint16_t len, u_char *group, uint16_t glen)
{
    ngx_rbtree_node_t        *node;
    ngx_xngin_ban_node_t     *n;
    ngx_int_t                 rc;

    node = st->rbtree.root;
    while (node != &st->sentinel) {
        if (hash < node->key) {
            node = node->left;
            continue;
        }
        if (hash > node->key) {
            node = node->right;
            continue;
        }

        n = (ngx_xngin_ban_node_t *) node;
        rc = ngx_memn2cmp(key, n->data, len, n->key_len);
        if (rc == 0) {
            rc = ngx_memn2cmp(group, n->data + n->key_len,
                              glen, n->group_len);
        }
        if (rc == 0) {
            return n;
        }
        node = (rc < 0) ? node->left : node->right;
    }

    return NULL;
}


/* insert keeping the queue sorted by expire ascending — the head is
   always the soonest to expire — and behind the bans of the same
   expire.  Scanned from both ends at once: a ban that outlasts the
   others or expires before them is placed in one step, one in between
   costs the walk to the nearer end, under the shm mutex */
static void
ngx_xngin_ban_queue_insert(ngx_xngin_ban_store_t *st,
    ngx_xngin_ban_node_t *n)
{
    ngx_queue_t           *h, *t;
    ngx_xngin_ban_node_t  *o;

    h = ngx_queue_head(&st->queue);
    t = ngx_queue_last(&st->queue);

    /* both ends look for the same gap, so one of them finds it before
       either gets to the sentinel: only an empty queue ends the loop */
    while (h != ngx_queue_sentinel(&st->queue)) {

        o = ngx_queue_data(t, ngx_xngin_ban_node_t, queue);
        if (o->expire <= n->expire) {
            ngx_queue_insert_after(t, &n->queue);
            return;
        }

        o = ngx_queue_data(h, ngx_xngin_ban_node_t, queue);
        if (o->expire > n->expire) {
            /* insert_tail puts the node in front of h */
            ngx_queue_insert_tail(h, &n->queue);
            return;
        }

        t = ngx_queue_prev(t);
        h = ngx_queue_next(h);
    }

    ngx_queue_insert_head(&st->queue, &n->queue);
}


static void
ngx_xngin_ban_node_free(ngx_xngin_ban_store_t *st,
    ngx_slab_pool_t *shpool, ngx_xngin_ban_node_t *n)
{
    ngx_rbtree_delete(&st->rbtree, &n->node);
    ngx_queue_remove(&n->queue);
    st->nentries--;
    if (shpool) {
        ngx_slab_free_locked(shpool, n);
    } else {
        ngx_free(n);
    }
}


/* reap expired entries — the queue is expire-ascending so the pass
   stops at the first live node */
static void
ngx_xngin_ban_expire(ngx_xngin_ban_store_t *st, ngx_slab_pool_t *shpool)
{
    ngx_queue_t           *q;
    ngx_xngin_ban_node_t  *n;
    time_t                 now = ngx_time();

    while (!ngx_queue_empty(&st->queue)) {
        q = ngx_queue_head(&st->queue);
        n = ngx_queue_data(q, ngx_xngin_ban_node_t, queue);
        if (n->expire > now) {
            return;
        }
        ngx_xngin_ban_node_free(st, shpool, n);
    }
}


/* both stores of a pair: in a zone the two kinds share one pool, so
   expired entries of the other kind would pin slab pages the incoming
   kind needs until a ban of their own kind came along.  The queues
   are expire-ordered, so a pass with nothing expired stops at once */
static void
ngx_xngin_ban_expire_zone(ngx_xngin_ban_shctx_t *sh,
    ngx_slab_pool_t *shpool)
{
    ngx_xngin_ban_expire(&sh->stores[XNAP_BAN_IP], shpool);
    ngx_xngin_ban_expire(&sh->stores[XNAP_BAN_JA4], shpool);
}


/* drop the soonest-expiring entry — the queue head (zone-full and
   local-cap fallback) */
static void
ngx_xngin_ban_evict_one(ngx_xngin_ban_store_t *st, ngx_slab_pool_t *shpool)
{
    if (!ngx_queue_empty(&st->queue)) {
        ngx_xngin_ban_node_free(st, shpool,
            ngx_queue_data(ngx_queue_head(&st->queue),
                           ngx_xngin_ban_node_t, queue));
    }
}


ngx_int_t
ngx_http_xngin_ban_zone_init(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_xngin_ban_shctx_t *sh;
    ngx_slab_pool_t       *shpool;

    if (data) {
        /* inherited zone across reload — verify the ctx is really a
           ban ctx before trusting it */
        sh = data;
        if (sh->tag != XNAP_BAN_TAG) {
            return NGX_ERROR;
        }
        shm_zone->data = data;
        return NGX_OK;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    sh = ngx_slab_alloc(shpool, sizeof(ngx_xngin_ban_shctx_t));
    if (sh == NULL) {
        return NGX_ERROR;
    }

    sh->tag = XNAP_BAN_TAG;

    /* a full zone evicts and retries: no CRIT per failed alloc */
    shpool->log_nomem = 0;
    ngx_xngin_ban_store_init(&sh->stores[0]);
    ngx_xngin_ban_store_init(&sh->stores[1]);
    shm_zone->data = sh;

    return NGX_OK;
}


static void
ngx_xngin_ban_drain(ngx_xngin_ban_store_t *st, ngx_slab_pool_t *shpool)
{
    while (!ngx_queue_empty(&st->queue)) {
        ngx_xngin_ban_evict_one(st, shpool);
    }
}


/* once per cycle, after the zones are set up (init_module): free every
   entry of a kind the new config does not keep in that zone — its bans
   now live elsewhere or are off, and eviction is per kind, so they
   would crowd out the kind the zone still serves for up to a day.  Old
   workers still draining may add a few back; they expire as usual.
   With master_process off the process keeps its local stores across
   the reload: a kind no longer local drops its bans there, so a later
   reload back to local does not bring them back */
void
ngx_http_xngin_ban_reclaim(ngx_http_xngin_main_conf_t *mmcf)
{
    ngx_uint_t              z, k;
    ngx_shm_zone_t         *zone;
    ngx_slab_pool_t        *shpool;
    ngx_xngin_ban_shctx_t  *sh;

    for (z = 0; z < XNAP_BAN_KINDS; z++) {
        if (mmcf->bans[z].mode != XNGIN_BANS_SHARED) {
            continue;
        }

        zone = mmcf->bans[z].zone;
        if (zone == NULL || zone->data == NULL) {
            continue;
        }

        shpool = (ngx_slab_pool_t *) zone->shm.addr;
        sh = zone->data;

        ngx_shmtx_lock(&shpool->mutex);

        for (k = 0; k < XNAP_BAN_KINDS; k++) {
            if (mmcf->bans[k].mode != XNGIN_BANS_SHARED
                || mmcf->bans[k].zone != zone)
            {
                ngx_xngin_ban_drain(&sh->stores[k], shpool);
            }
        }

        ngx_shmtx_unlock(&shpool->mutex);
    }

    if (ngx_process == NGX_PROCESS_SINGLE && ngx_xngin_ban_local_ready) {
        for (k = 0; k < XNAP_BAN_KINDS; k++) {
            if (mmcf->bans[k].mode != XNGIN_BANS_LOCAL) {
                ngx_xngin_ban_drain(&ngx_xngin_ban_local.stores[k], NULL);
            }
        }
    }
}


/* key: an ip key (4 or 16 bytes, v4-mapped folded) or a ja4 text.
   NGX_DECLINED: no room for the ban (zone full even after
   XNAP_BAN_EVICT_MAX evictions of its kind); NGX_ERROR: bad key, or
   out of memory for the local store */
ngx_int_t
ngx_http_xngin_ban_add(ngx_http_xngin_main_conf_t *mmcf, ngx_uint_t kind,
    ngx_str_t *key, uint64_t ttl, ngx_http_xngin_group_t *group)
{
    ngx_xngin_ban_store_t *st;
    ngx_xngin_ban_shctx_t *sh;
    ngx_xngin_ban_node_t  *n;
    ngx_slab_pool_t       *shpool;
    uint32_t               hash;
    size_t                 size;
    ngx_uint_t             i, added = 0;
    time_t                 expire;
    ngx_int_t              rc = NGX_OK;
    u_char                 text[NGX_INET6_ADDRSTRLEN];
    ngx_str_t              shown;

    if (key == NULL || key->len == 0 || key->len > XNAP_BAN_MAX_KEY
        || group == NULL)
    {
        return NGX_ERROR;
    }

    if (ttl == 0) {
        /* stores nothing: a new ban would be born expired, and an
           existing one keeps its expiry (a re-ban never shortens).
           Not an unban — no op lifts a ban early */
        return NGX_OK;
    }

    /* widen before clamp — a >2^32 ttl must saturate the cap, not
       wrap to a small value */
    ttl = ngx_min(ttl, (uint64_t) XNAP_BAN_TTL_MAX);

    sh = ngx_xngin_ban_stores(mmcf, kind, &shpool);
    if (sh == NULL) {
        /* the CONTROL path drops an off kind before getting here; a
           shared zone that is not set up stores nothing */
        return NGX_ERROR;
    }

    st = &sh->stores[kind];
    hash = ngx_xngin_ban_hash(kind, key->data, key->len);

    if (shpool) {
        ngx_shmtx_lock(&shpool->mutex);
    }

    ngx_xngin_ban_expire_zone(sh, shpool);

    expire = ngx_time() + (time_t) ttl;

    n = ngx_xngin_ban_find(st, hash, key->data, key->len,
                           group->name.data, (uint16_t) group->name.len);
    if (n) {
        /* a re-ban extends, never shortens — an agent racing its own
           refresh must not weaken an operator's longer ban.  One that
           does not extend leaves the queue alone: an agent pushes an
           op on all its conns, so in a shared store most are copies */
        if (expire > n->expire) {
            n->expire = expire;
            ngx_queue_remove(&n->queue);
            ngx_xngin_ban_queue_insert(st, n);
        }
        goto done;
    }

    size = offsetof(ngx_xngin_ban_node_t, data) + key->len
           + group->name.len;

    /* local cap: evict the soonest-expiring entries BEFORE allocating
       so the cap bounds even a never-failing ngx_alloc.  A loop: with
       master_process off the store outlives a reload to a lower cap */
    while (!shpool && st->nentries >= mmcf->bans[kind].cap
           && st->nentries > 0)
    {
        ngx_xngin_ban_evict_one(st, shpool);
    }

    n = shpool ? ngx_slab_alloc_locked(shpool, size)
               : ngx_alloc(size, ngx_cycle->log);

    /* zone full: evict the soonest-expiring entries of the kind, at
       most XNAP_BAN_EVICT_MAX of them.  One eviction may not do: the
       freed chunk can be of another slab size (ja4 keys differ in
       length, and so do group names), and a page goes back to the pool
       only once all of its chunks are free.  Unbounded, one ban of a
       rare size could wipe the kind's store under the mutex */
    for (i = 0; n == NULL && shpool && i < XNAP_BAN_EVICT_MAX; i++) {
        if (ngx_queue_empty(&st->queue)) {
            break;
        }
        ngx_xngin_ban_evict_one(st, shpool);
        n = ngx_slab_alloc_locked(shpool, size);
    }
    if (n == NULL) {
        /* shm: still no room after the evictions (the bans they took
           stay gone); local: ngx_alloc failed (out of memory, already
           logged) */
        rc = shpool ? NGX_DECLINED : NGX_ERROR;
        goto done;
    }

    n->node.key = hash;
    n->expire = expire;
    n->key_len = (uint16_t) key->len;
    n->group_len = (uint16_t) group->name.len;
    ngx_memcpy(n->data, key->data, key->len);
    ngx_memcpy(n->data + key->len, group->name.data, group->name.len);

    ngx_rbtree_insert(&st->rbtree, &n->node);
    ngx_xngin_ban_queue_insert(st, n);
    st->nentries++;
    added = 1;

done:
    if (shpool) {
        ngx_shmtx_unlock(&shpool->mutex);
    }

    if (added) {
        /* an ip shows in its canonical form, not as the agent spelt it */
        shown = *key;
        if (kind == XNAP_BAN_IP) {
            shown.data = text;
            shown.len = ngx_inet_ntop(key->len == 4 ? AF_INET : AF_INET6,
                                      key->data, text, sizeof(text));
        }

        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "xngin: %s ban added for \"%V\" by group \"%V\" "
                      "(ttl %uL)",
                      kind == XNAP_BAN_IP ? "ip" : "ja4", &shown,
                      &group->name, ttl);
    }

    return rc;
}


/* banned iff any group in `groups` pushed a live ban for `key` (for
   XNAP_BAN_IP the binary key ngx_xngin_ban_ip_key builds) */
ngx_int_t
ngx_http_xngin_ban_check(ngx_http_xngin_main_conf_t *mmcf, ngx_uint_t kind,
    ngx_str_t *key, ngx_array_t *groups)
{
    ngx_xngin_ban_store_t   *st;
    ngx_xngin_ban_shctx_t   *sh;
    ngx_xngin_ban_node_t    *n;
    ngx_slab_pool_t         *shpool;
    ngx_http_xngin_group_t **gp;
    ngx_uint_t               i;
    uint32_t                 hash;
    time_t                   now;
    ngx_int_t                banned = 0;

    if (key == NULL || key->len == 0 || key->len > XNAP_BAN_MAX_KEY
        || groups == NULL || groups->nelts == 0)
    {
        return 0;
    }

    sh = ngx_xngin_ban_stores(mmcf, kind, &shpool);
    if (sh == NULL) {
        /* off: no lookup */
        return 0;
    }

    st = &sh->stores[kind];

    /* unlocked fast path: the local store cannot race; for the shm
       store a racy zero just means taking the lock anyway, and a racy
       nonzero means we lock to double-check — either way no ban is
       skipped for longer than a race window */
    if (st->nentries == 0) {
        return 0;
    }

    hash = ngx_xngin_ban_hash(kind, key->data, key->len);
    now = ngx_time();
    gp = groups->elts;

    if (shpool) {
        ngx_shmtx_lock(&shpool->mutex);
    }

    /* expired nodes are otherwise reaped only in ban_add — without
       this, once a single ban has ever existed nentries stays >0 and
       every request takes the shm lock forever */
    ngx_xngin_ban_expire_zone(sh, shpool);

    for (i = 0; i < groups->nelts; i++) {
        if (gp[i] == NULL) {
            continue;
        }

        n = ngx_xngin_ban_find(st, hash, key->data, key->len,
                               gp[i]->name.data,
                               (uint16_t) gp[i]->name.len);
        if (n == NULL) {
            continue;
        }
        if (n->expire <= now) {
            ngx_xngin_ban_node_free(st, shpool, n);
            continue;
        }
        banned = 1;
        break;
    }

    if (shpool) {
        ngx_shmtx_unlock(&shpool->mutex);
    }

    return banned;
}


/* banned iff any group in `groups` pushed a live ban for the client
   address `sa`; never for a client with no IP address */
ngx_int_t
ngx_http_xngin_ban_check_ip(ngx_http_xngin_main_conf_t *mmcf,
    struct sockaddr *sa, ngx_array_t *groups)
{
    u_char     buf[XNAP_BAN_IP_KEY];
    ngx_str_t  key;

    key.len = ngx_xngin_ban_ip_key(sa, buf);
    if (key.len == 0) {
        return 0;
    }

    key.data = buf;

    return ngx_http_xngin_ban_check(mmcf, XNAP_BAN_IP, &key, groups);
}


/* ---------- CONTROL frame (agent-pushed ops, even sids) ---------- */

/* count a dropped CONTROL op; log at most once a second
   per group.  A line error_log filters out does not take the second's
   slot, so an info drop does not hide a warn one */
void
ngx_http_xngin_control_drop(ngx_http_xngin_conn_t *c, ngx_uint_t level,
    const char *why)
{
    ngx_http_xngin_group_t  *g = c->agent->group;
    ngx_atomic_uint_t        n;

    n = ngx_http_xngin_stat_inc(&g->stats->control_dropped);

    if (g->control_log == ngx_time()
        || ngx_cycle->log->log_level < level)
    {
        return;
    }

    g->control_log = ngx_time();

    if (!ngx_http_xngin_stats_reported(g)) {
        /* no zone node: n is a count shared with other such groups */
        ngx_log_error(level, ngx_cycle->log, 0,
                      "xngin: CONTROL op from %V %s (group \"%V\")",
                      &c->agent->url_text, why, &g->name);
        return;
    }

    ngx_log_error(level, ngx_cycle->log, 0,
                  "xngin: CONTROL op from %V %s; CONTROL ops "
                  "dropped in group \"%V\": %uA", &c->agent->url_text,
                  why, &g->name, n);
}


/* peer-down (down = 1) / peer-up: the drop cases in the order SPEC §4.6
   lists them.  ttl is peer-down's alone (default 30 s), a peer-up's is
   not read */
static ngx_int_t
ngx_http_xngin_control_peer(ngx_http_xngin_conn_t *c,
    ngx_http_xngin_main_conf_t *mmcf, ngx_uint_t down, ngx_str_t *ups,
    ngx_str_t *srv, ngx_uint_t ttl_bad, ngx_uint_t ttl_set, uint64_t ttl)
{
    if (ups->len == 0 || ups->len > XNGIN_PEER_NAME_MAX
        || srv->len == 0 || srv->len > XNGIN_PEER_NAME_MAX)
    {
        ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                    "not applied: no upstream or server");
        return NGX_OK;
    }

    if (down && ttl_bad) {
        ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                    "not applied: ttl is not UINT32/UINT64");
        return NGX_OK;
    }

    if (down && !ttl_set) {
        ttl = XNGIN_PEER_TTL_DEFAULT;
    }

    switch (ngx_http_xngin_peer_op(mmcf, c->agent->group, down, ups, srv,
                                   ttl))
    {
    case XNGIN_PEER_OK:
        break;

    case XNGIN_PEER_NOT_ALLOWED:
        ngx_http_xngin_control_drop(c, NGX_LOG_WARN,
                                    "not applied: upstream is not in the "
                                    "group's upstream_control");
        break;

    case XNGIN_PEER_NO_SERVER:
        ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                    "not applied: no such server in the "
                                    "upstream");
        break;

    case XNGIN_PEER_ALREADY_DOWN:
        ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                    "not applied: server is already down "
                                    "(configuration, or another mark)");
        break;

    case XNGIN_PEER_FULL:
        ngx_http_xngin_control_drop(c, NGX_LOG_WARN,
                                    "not stored: no room for the mark");
        break;

    default:
        ngx_http_xngin_control_drop(c, NGX_LOG_WARN,
                                    "not applied: peer mark store is not "
                                    "set up");
        break;
    }

    return NGX_OK;
}


/* malformed: an entry of the frame does not decode (SPEC §2.2, §3.2);
   the frame is dropped as a whole, like a verdict that does not */
ngx_int_t
ngx_http_xngin_control(ngx_http_xngin_conn_t *c, u_char *payload,
    size_t len, ngx_uint_t malformed)
{
    ngx_http_xngin_main_conf_t *mmcf;
    ngx_xnap_rbuf_t             rb;
    ngx_str_t                   name;
    ngx_xnap_val_t              v;
    ngx_str_t                   op = ngx_null_string;
    ngx_str_t                   ip = ngx_null_string;
    ngx_str_t                   ja4 = ngx_null_string;
    ngx_str_t                   key = ngx_null_string;
    ngx_str_t                   ups = ngx_null_string;
    ngx_str_t                   srv = ngx_null_string;
    ngx_str_t                   bkey;
    ngx_uint_t                  ip_type = XNAP_VT_STR;
    ngx_uint_t                  ttl_bad = 0;
    ngx_uint_t                  ttl_set = 0;
    ngx_uint_t                  kind;
    u_char                      ipbuf[XNAP_BAN_IP_KEY];
    uint64_t                    ttl = 300;
    ngx_int_t                   rc;

    /* control_rate: ops per conn and second.  A ban in a shared store
       takes that zone's mutex, which every worker's lookups in the zone
       share; over the rate a flood is dropped, not applied op by op */
    if (c->agent->group->control_rate) {
        if (c->ctl_sec != ngx_time()) {
            c->ctl_sec = ngx_time();
            c->nctl = 0;
        }

        if (c->nctl >= c->agent->group->control_rate) {
            ngx_http_xngin_control_drop(c, NGX_LOG_WARN, "over control_rate");
            return NGX_OK;
        }

        c->nctl++;
    }

    if (malformed) {
        ngx_http_xngin_control_drop(c, NGX_LOG_WARN, "does not decode");
        return NGX_OK;
    }

    rb.pos = payload;
    rb.end = payload + len;
    rb.err = 0;

    while ((rc = ngx_xnap_rbuf_kv(&rb, &name, &v)) == NGX_OK) {

        if (ngx_xnap_kv_reserved(ngx_cycle->log, &name, &v)) {
            continue;
        }

        if (name.len == 2 && ngx_memcmp(name.data, "op", 2) == 0) {
            op = v.s;
        } else if (name.len == 2 && ngx_memcmp(name.data, "ip", 2) == 0) {
            ip = v.s;
            ip_type = v.type;
        } else if (name.len == 3 && ngx_memcmp(name.data, "ja4", 3) == 0) {
            ja4 = v.s;
        } else if (name.len == 3 && ngx_memcmp(name.data, "key", 3) == 0) {
            key = v.s;
        } else if (name.len == 3 && ngx_memcmp(name.data, "ttl", 3) == 0) {
            /* only an unsigned ttl: v.u holds nothing for most other
               types, and a STRLIST's entry count */
            ttl_bad = (v.type != XNAP_VT_UINT32 && v.type != XNAP_VT_UINT64);
            if (!ttl_bad) {
                ttl = v.u;
                ttl_set = 1;
            }
        } else if (name.len == 8 && ngx_memcmp(name.data, "upstream", 8) == 0)
        {
            /* peer ops: a name is a STR or BIN, nothing else */
            if (XNAP_VT_STRING(v.type)) {
                ups = v.s;
            }
        } else if (name.len == 6 && ngx_memcmp(name.data, "server", 6) == 0) {
            if (XNAP_VT_STRING(v.type)) {
                srv = v.s;
            }
        }
    }

    mmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle,
                                               ngx_http_xngin_module);
    if (mmcf == NULL || op.len == 0) {
        return NGX_OK;
    }

    if (op.len == 6 && ngx_memcmp(op.data, "ban-ip", 6) == 0) {
        kind = XNAP_BAN_IP;

    } else if (op.len == 7 && ngx_memcmp(op.data, "ban-ja4", 7) == 0) {
        kind = XNAP_BAN_JA4;

    } else if (op.len == 10 && ngx_memcmp(op.data, "cache-drop", 10) == 0) {
        ngx_http_xngin_cache_drop(mmcf, &key, &c->agent->group->name);
        return NGX_OK;

    } else if ((op.len == 9 && ngx_memcmp(op.data, "peer-down", 9) == 0)
               || (op.len == 7 && ngx_memcmp(op.data, "peer-up", 7) == 0))
    {
        return ngx_http_xngin_control_peer(c, mmcf, op.len == 9, &ups, &srv,
                                           ttl_bad, ttl_set, ttl);

    } else {
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "xngin: unknown CONTROL op \"%V\" from %V",
                      &op, &c->agent->url_text);
        return NGX_OK;
    }

    /* a ban: the drop cases in the order SPEC §4.6 lists them */

    if (mmcf->bans[kind].mode == XNGIN_BANS_OFF) {
        ngx_http_xngin_control_drop(c, NGX_LOG_WARN,
                                    kind == XNAP_BAN_IP
                                    ? "not applied: ip bans are off"
                                    : "not applied: ja4 bans are off");
        return NGX_OK;
    }

    if (kind == XNAP_BAN_IP) {
        if (ip_type == XNAP_VT_STR && ip.len == 0) {
            ngx_http_xngin_control_drop(c, NGX_LOG_INFO, "not stored: no ip");
            return NGX_OK;
        }

        bkey.len = ngx_xngin_ban_ip_value(ip_type, &ip, ipbuf);
        if (bkey.len == 0) {
            ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                        "not stored: ip is not an address");
            return NGX_OK;
        }

        bkey.data = ipbuf;

    } else {
        if (ja4.len == 0) {
            ngx_http_xngin_control_drop(c, NGX_LOG_INFO, "not stored: no ja4");
            return NGX_OK;
        }

        if (ja4.len > XNAP_BAN_MAX_KEY) {
            ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                        "not stored: ja4 over 256 bytes");
            return NGX_OK;
        }

        bkey = ja4;
    }

    if (ttl_bad) {
        ngx_http_xngin_control_drop(c, NGX_LOG_INFO,
                                    "not stored: ttl is not an unsigned "
                                    "integer");
        return NGX_OK;
    }

    if (ngx_http_xngin_ban_add(mmcf, kind, &bkey, ttl, c->agent->group)
        == NGX_DECLINED)
    {
        ngx_http_xngin_control_drop(c, NGX_LOG_WARN,
                                    "not stored: ban store full");
    }

    return NGX_OK;
}
