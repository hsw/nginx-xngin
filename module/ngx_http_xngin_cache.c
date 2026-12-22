#include "ngx_http_xngin_module.h"


/* a verdict is stored whole or not at all, so a hit replays what the
   miss sent; the caps keep one slab entry sane next to an 80KB-minimum
   zone, and a larger payload simply isn't cached */
#define XNAP_CACHE_BODY_MAX    (64 * 1024)
#define XNAP_CACHE_NODE_MAX    (80 * 1024)
#define XNAP_CACHE_TTL_MAX     86400
#define XNAP_CACHE_TAG         0x786e6361  /* "xnca" */
#define XNAP_CACHE_SCAN        32          /* expired-node probe window */
#define XNAP_CACHE_REAP_MAX    64          /* expired tail nodes per store */
#define XNAP_CACHE_EVICT_MAX   64          /* LRU evictions per store */
#define XNAP_CACHE_STAGE       4096        /* lookup's stack buffer: a tail
                                              up to this size is copied out
                                              under one lock */
#define XNAP_CACHE_FAULT_TAIL  512         /* cache_tail fault site: tails
                                              over this size count a hit */


/* node->data layout:
   [key      key_len]
   [group    group_len]   name of the group whose agent stored it;
                          scopes CONTROL cache-drop to the owner
   [reason   reason_len]
   [body     body_len]      deny body (0 for plain allows)
   [ctype    ctype_len]
   [hdrset   hdrset_len]    u16 count + count*(u16 nlen, name, u16 vlen, val)
   [hdrunset hdrunset_len]  u16 count + count*(u16 nlen, name) */
typedef struct {
    ngx_rbtree_node_t   node;
    ngx_queue_t         queue;
    uint64_t            key_h;
    time_t              expire;
    ngx_int_t           action;     /* NGX_DECLINED (allow) or HTTP status */
    int64_t             score;
    u_short             key_len;
    u_short             group_len;
    u_short             reason_len;
    uint32_t            body_len;
    u_short             ctype_len;
    uint32_t            hdrset_len;
    uint32_t            hdrunset_len;
    uint32_t            tail_cap;   /* alloc'd tail bytes beyond key+group */
    u_char              data[];
} ngx_http_xngin_cache_node_t;


/* equal-hash ordering shared by insert + find: lexicographic on the
   stored "key|group" blob, ties broken on the (key_len, group_len)
   split — a total order, so equal-crc32 nodes have a unique slot and
   find is a directed descent instead of a two-subtree walk */
static ngx_int_t
ngx_http_xngin_cache_cmp(ngx_http_xngin_cache_node_t *n,
    u_char *kdata, size_t klen, u_char *gdata, size_t glen)
{
    u_char   fb;
    size_t   i, nlen = (size_t) n->key_len + n->group_len;
    size_t   flen = klen + glen, m = ngx_min(nlen, flen);

    for (i = 0; i < m; i++) {
        fb = (i < klen) ? kdata[i] : gdata[i - klen];
        if (fb != n->data[i]) {
            return (fb < n->data[i]) ? -1 : 1;
        }
    }

    if (flen != nlen) {
        return (flen > nlen) ? 1 : -1;
    }
    if (klen != n->key_len) {
        return (klen > n->key_len) ? 1 : -1;
    }

    return 0;
}


static void
ngx_http_xngin_cache_rbtree_insert(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t            **p;
    ngx_http_xngin_cache_node_t  *n, *t;
    ngx_int_t                     rc;

    for ( ;; ) {
        n = (ngx_http_xngin_cache_node_t *) node;
        t = (ngx_http_xngin_cache_node_t *) temp;

        if (node->key != temp->key) {
            p = (node->key < temp->key) ? &temp->left : &temp->right;
        } else {
            rc = ngx_memn2cmp(n->data, t->data,
                              (size_t) n->key_len + n->group_len,
                              (size_t) t->key_len + t->group_len);
            if (rc == 0) {
                if (n->key_len != t->key_len) {
                    rc = (n->key_len < t->key_len) ? -1 : 1;
                }
            }
            p = (rc < 0) ? &temp->left : &temp->right;
        }

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


static ngx_http_xngin_cache_shctx_t *
ngx_http_xngin_cache_sh(ngx_http_xngin_main_conf_t *mmcf)
{
    if (mmcf->cache_zone == NULL) {
        return NULL;
    }

    return mmcf->cache_zone->data;
}


/* find the node whose stored (key, group) pair byte-matches — the
   rbtree orders equal-hash nodes by the same comparator used here,
   so this is a directed descent.  Caller holds the slab mutex. */
static ngx_http_xngin_cache_node_t *
ngx_http_xngin_cache_find(ngx_http_xngin_cache_shctx_t *sh,
    ngx_rbtree_node_t *node, uint64_t key_h, u_char *kdata, size_t klen,
    u_char *gdata, size_t glen)
{
    ngx_http_xngin_cache_node_t *n;
    ngx_int_t                    rc;

    while (node != sh->rbtree.sentinel) {
        if ((ngx_rbtree_key_t) key_h < node->key) {
            node = node->left;
            continue;
        }
        if ((ngx_rbtree_key_t) key_h > node->key) {
            node = node->right;
            continue;
        }

        n = (ngx_http_xngin_cache_node_t *) node;
        rc = ngx_http_xngin_cache_cmp(n, kdata, klen, gdata, glen);
        if (rc == 0) {
            return n;
        }
        node = (rc < 0) ? node->left : node->right;
    }

    return NULL;
}


static void
ngx_http_xngin_cache_node_free(ngx_http_xngin_cache_shctx_t *sh,
    ngx_slab_pool_t *shpool, ngx_http_xngin_cache_node_t *n)
{
    ngx_queue_remove(&n->queue);
    ngx_rbtree_delete(&sh->rbtree, &n->node);
    ngx_slab_free_locked(shpool, n);
    if (sh->nentries) {
        sh->nentries--;
    }
}


/* free the expired nodes among the XNAP_CACHE_SCAN oldest */
static void
ngx_http_xngin_cache_reap_window(ngx_http_xngin_cache_shctx_t *sh,
    ngx_slab_pool_t *shpool, time_t now)
{
    ngx_uint_t                    i;
    ngx_queue_t                  *q, *qp;
    ngx_http_xngin_cache_node_t  *n;

    for (q = ngx_queue_last(&sh->queue), i = 0;
         q != ngx_queue_sentinel(&sh->queue) && i < XNAP_CACHE_SCAN;
         q = qp, i++)
    {
        qp = ngx_queue_prev(q);
        n = ngx_queue_data(q, ngx_http_xngin_cache_node_t, queue);

        if (n->expire <= now) {
            ngx_http_xngin_cache_node_free(sh, shpool, n);
        }
    }
}


static void
ngx_http_xngin_cache_expire_locked(ngx_http_xngin_cache_shctx_t *sh,
    ngx_slab_pool_t *shpool)
{
    ngx_http_xngin_cache_node_t *n;
    ngx_queue_t                 *q;
    time_t                       now = ngx_time();
    ngx_uint_t                   i;

    /* fast path: the LRU tail is the most likely to be expired.  At most
       XNAP_CACHE_REAP_MAX nodes: after an idle spell the whole zone may
       have expired, and freeing it in one go holds the mutex for
       milliseconds.  The next stores free the rest, each more than it
       adds, and a lookup checks the expiry itself */
    for (i = 0; i < XNAP_CACHE_REAP_MAX && !ngx_queue_empty(&sh->queue);
         i++)
    {
        q = ngx_queue_last(&sh->queue);
        n = ngx_queue_data(q, ngx_http_xngin_cache_node_t, queue);

        if (n->expire > now) {
            break;
        }

        ngx_http_xngin_cache_node_free(sh, shpool, n);
    }

    /* the queue is recency-ordered, not expiry-ordered: an expired node
       can sit behind a live tail.  Probe a bounded window above the
       tail instead of walking the zone under the mutex (a full walk
       of a large zone holds it for milliseconds).  Deeper nodes drift
       toward the tail as newer entries go in at the head, and a lookup
       frees an expired node it finds, so all of them are reached */
    ngx_http_xngin_cache_reap_window(sh, shpool, now);
}


/* populate ctx (deny payload + res-hdr ops) from a node's staged tail
   copy; runs after the slab mutex is released */
static void
ngx_http_xngin_cache_unpack(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_http_xngin_cache_node_t *n,
    u_char *tail)
{
    u_char               *p, *end;
    ngx_http_xngin_var_t *kv;
    ngx_str_t            *nm;
    uint64_t              cnt;

    p = tail;
    end = tail + n->reason_len + n->body_len + n->ctype_len
          + n->hdrset_len + n->hdrunset_len;

    ctx->reason.len = n->reason_len;
    ctx->reason.data = p;
    p += n->reason_len;

    ctx->deny_body.len = n->body_len;
    ctx->deny_body.data = p;
    p += n->body_len;

    ctx->deny_ctype.len = n->ctype_len;
    ctx->deny_ctype.data = p;
    p += n->ctype_len;

    if (n->hdrset_len >= 2) {
        cnt = ((uint64_t) p[0] << 8) | p[1];
        p += 2;

        while (cnt-- && p + 2 <= end) {
            size_t nl = ((size_t) p[0] << 8) | p[1];
            size_t vl;
            p += 2;
            if (p + nl + 2 > end) {
                break;
            }
            if (ctx->res_hdr_set == NULL) {
                ctx->res_hdr_set = ngx_array_create(r->pool, 4,
                                          sizeof(ngx_http_xngin_var_t));
            }
            if (ctx->res_hdr_set) {
                kv = ngx_array_push(ctx->res_hdr_set);
            } else {
                kv = NULL;
            }
            if (kv) {
                kv->name.len = nl;
                kv->name.data = p;
            }
            p += nl;
            vl = ((size_t) p[0] << 8) | p[1];
            p += 2;
            if (p + vl > end) {
                break;
            }
            if (kv) {
                kv->value.len = vl;
                kv->value.data = p;
            }
            p += vl;
        }
    }

    if (n->hdrunset_len >= 2) {
        cnt = ((uint64_t) p[0] << 8) | p[1];
        p += 2;

        while (cnt-- && p + 2 <= end) {
            size_t nl = ((size_t) p[0] << 8) | p[1];
            p += 2;
            if (p + nl > end) {
                break;
            }
            nm = NULL;
            if (ctx->res_hdr_unset == NULL) {
                ctx->res_hdr_unset = ngx_array_create(r->pool, 4,
                                                    sizeof(ngx_str_t));
            }
            if (ctx->res_hdr_unset) {
                nm = ngx_array_push(ctx->res_hdr_unset);
            }
            if (nm) {
                nm->len = nl;
                nm->data = p;
            }
            p += nl;
        }
    }
}


/* the request's own copy of an entry tail; never under the slab mutex */
static u_char *
ngx_http_xngin_cache_tail_alloc(ngx_http_request_t *r, size_t len)
{
    if (len > XNAP_CACHE_FAULT_TAIL && XNGIN_FAULT_HIT(CACHE_TAIL, 0)) {
        return NULL;
    }

    return ngx_pnalloc(r->pool, len);
}


ngx_int_t
ngx_http_xngin_cache_lookup(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_str_t *key, ngx_str_t *group,
    ngx_int_t *out_status)
{
    ngx_http_xngin_main_conf_t   *mmcf;
    ngx_http_xngin_cache_shctx_t *sh;
    ngx_http_xngin_cache_node_t  *n, hn;
    ngx_slab_pool_t              *shpool;
    uint64_t                      key_h;
    size_t                        tail_len, tail_cap;
    u_char                       *tail, *gdata;
    size_t                        glen;
    ngx_uint_t                    tries;
    u_char                        stage[XNAP_CACHE_STAGE];

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);
    sh = ngx_http_xngin_cache_sh(mmcf);

    if (sh == NULL) {
        ctx->cache_status = XNAP_CACHE_DISABLED;
        return NGX_DECLINED;
    }

    key_h = ngx_crc32_long(key->data, key->len);
    shpool = (ngx_slab_pool_t *) mmcf->cache_zone->shm.addr;

    gdata = (group != NULL) ? group->data : (u_char *) "";
    glen = (group != NULL) ? group->len : 0;

    /* the pool buffer of an entry too big for the stack one */
    tail = NULL;
    tail_cap = 0;

    for (tries = 0; tries < 3; tries++) {

        ngx_shmtx_lock(&shpool->mutex);

        /* re-find each round: the node may have been evicted or
           refreshed by another worker while the lock was dropped;
           an entry owned by another group stays a miss */
        n = ngx_http_xngin_cache_find(sh, sh->rbtree.root, key_h,
                                      key->data, key->len, gdata, glen);

        if (n && n->expire <= ngx_time()) {
            ngx_http_xngin_cache_node_free(sh, shpool, n);
            n = NULL;
        }

        if (n == NULL) {
            sh->nmiss++;
            ngx_shmtx_unlock(&shpool->mutex);
            ctx->cache_status = XNAP_CACHE_MISS;
            return NGX_DECLINED;
        }

        ngx_queue_remove(&n->queue);
        ngx_queue_insert_head(&sh->queue, &n->queue);

        hn = *n;   /* header copy under lock — node may be freed after it */

        tail_len = (size_t) n->reason_len + n->body_len + n->ctype_len
                   + n->hdrset_len + n->hdrunset_len;

        if (tail_len > ngx_max(tail_cap, sizeof(stage))) {
            /* allocate outside the lock — a pool-growth malloc must not
               stall every worker's cache traffic — and look up again */
            ngx_shmtx_unlock(&shpool->mutex);
            tail = ngx_http_xngin_cache_tail_alloc(r, tail_len);
            if (tail == NULL) {
                goto nomem;
            }
            tail_cap = tail_len;
            continue;
        }

        ngx_memcpy(tail_len > tail_cap ? stage : tail,
                   n->data + n->key_len + n->group_len, tail_len);

        sh->nhit++;
        ngx_shmtx_unlock(&shpool->mutex);

        if (tail_len > tail_cap) {
            /* ctx keeps pointers into the tail: off the stack with it,
               allocated after the unlock for the same reason */
            tail = ngx_http_xngin_cache_tail_alloc(r, tail_len);
            if (tail == NULL) {
                goto nomem;
            }
            ngx_memcpy(tail, stage, tail_len);
        }

        *out_status = hn.action;
        ctx->score = hn.score;

        ngx_http_xngin_cache_unpack(r, ctx, &hn, tail);

        ctx->cache_status = XNAP_CACHE_HIT;
        return NGX_OK;
    }

    /* node kept mutating between rounds — treat as a miss rather than
       replaying a half-read entry */
    ctx->cache_status = XNAP_CACHE_MISS;
    return NGX_DECLINED;

nomem:

    /* a cached deny must fail closed; an allow can just re-dispatch as
       a miss */
    if (hn.action != NGX_DECLINED) {
        return NGX_ERROR;
    }

    ctx->cache_status = XNAP_CACHE_MISS;
    return NGX_DECLINED;
}


/* hdr-set blob length: u16 count + per entry u16 nlen + name + u16 vlen + val;
   entries from *from* on */
static size_t
ngx_http_xngin_kv_tail_len(ngx_array_t *a, ngx_uint_t from)
{
    ngx_http_xngin_var_t  *kv;
    ngx_uint_t             i;
    size_t                 n = 2;

    if (a == NULL) {
        return n;
    }

    kv = a->elts;
    for (i = from; i < a->nelts; i++) {
        n += 2 + kv[i].name.len + 2 + kv[i].value.len;
    }

    return n;
}


/* hdr-unset blob length: u16 count + per entry u16 nlen + name;
   entries from *from* on */
static size_t
ngx_http_xngin_str_tail_len(ngx_array_t *a, ngx_uint_t from)
{
    ngx_str_t   *nm;
    ngx_uint_t   i;
    size_t       n = 2;

    if (a == NULL) {
        return n;
    }

    nm = a->elts;
    for (i = from; i < a->nelts; i++) {
        n += 2 + nm[i].len;
    }

    return n;
}


void
ngx_http_xngin_cache_store(ngx_http_request_t *r,
    ngx_http_xngin_ctx_t *ctx, ngx_str_t *key, uint32_t ttl,
    ngx_str_t *group)
{
    ngx_http_xngin_main_conf_t   *mmcf;
    ngx_http_xngin_cache_shctx_t *sh;
    ngx_http_xngin_cache_node_t  *n;
    ngx_slab_pool_t              *shpool;
    size_t                        size, tail_len, body_len, set_len,
                                  unset_len;
    uint64_t                      key_h;
    ngx_int_t                     action;
    u_short                       rlen, ctlen;
    u_char                       *p;
    ngx_http_xngin_var_t         *kv;
    ngx_str_t                    *nm;
    ngx_chain_t                  *cl;
    ngx_uint_t                    i, set_from, unset_from, nset, nunset;

    mmcf = ngx_http_get_module_main_conf(r, ngx_http_xngin_module);
    sh = ngx_http_xngin_cache_sh(mmcf);

    if (sh == NULL || key == NULL || key->len == 0
        || key->len > 1024 || ttl == 0)
    {
        return;
    }

    ttl = ngx_min(ttl, XNAP_CACHE_TTL_MAX);

    action = ctx->deny_status ? ctx->deny_status : (ngx_int_t) NGX_DECLINED;

    if (ctx->reason.len > 0xffff || ctx->deny_ctype.len > 0xffff) {
        return;
    }

    rlen = (u_short) ctx->reason.len;
    ctlen = (u_short) ctx->deny_ctype.len;

    /* this verdict's ops only: the ones an earlier hop's verdict left
       (persisted across try_files / error_page) are that request's,
       not the key's */
    set_from = ctx->res_hdr_set_adopted;
    unset_from = ctx->res_hdr_unset_adopted;
    nset = ctx->res_hdr_set ? ctx->res_hdr_set->nelts - set_from : 0;
    nunset = ctx->res_hdr_unset ? ctx->res_hdr_unset->nelts - unset_from : 0;
    set_len = ngx_http_xngin_kv_tail_len(ctx->res_hdr_set, set_from);
    unset_len = ngx_http_xngin_str_tail_len(ctx->res_hdr_unset, unset_from);

    /* a streamed deny page is a chain of the BODY frames: the node
       takes the only copy of it */
    body_len = ctx->deny_page ? ctx->deny_page_len : ctx->deny_body.len;

    tail_len = rlen + body_len + ctlen + set_len + unset_len;

    if (body_len > XNAP_CACHE_BODY_MAX
        || tail_len > XNAP_CACHE_NODE_MAX)
    {
        return;
    }

    if (group == NULL || group->len > XNGIN_GROUP_NAME_MAX) {
        group = NULL;
    }

    key_h = ngx_crc32_long(key->data, key->len);
    size = sizeof(ngx_http_xngin_cache_node_t) + key->len
           + (group ? group->len : 0) + tail_len;

    shpool = (ngx_slab_pool_t *) mmcf->cache_zone->shm.addr;

    ngx_shmtx_lock(&shpool->mutex);

    ngx_http_xngin_cache_expire_locked(sh, shpool);

    /* replace this group's byte-equal key in place — never park a dead
       duplicate behind it (a same-key second verdict arrives e.g. when
       requests for the key interleave across the agent round-trip).
       A same-key node owned by another group is simply not found and
       stays in the tree untouched. */
    n = ngx_http_xngin_cache_find(sh, sh->rbtree.root, key_h,
                                  key->data, key->len,
                                  group ? group->data : (u_char *) "",
                                  group ? group->len : 0);

    if (n && tail_len <= n->tail_cap) {
        n->expire = ngx_time() + ttl;
        n->action = action;
        n->score = ctx->score;

        ngx_queue_remove(&n->queue);
        ngx_queue_insert_head(&sh->queue, &n->queue);

        goto fill;
    }

    if (n) {
        /* same (group, key), bigger tail: out with the old node */
        ngx_http_xngin_cache_node_free(sh, shpool, n);
    }

    n = ngx_slab_alloc_locked(shpool, size);

    for (i = 0; n == NULL && i < XNAP_CACHE_EVICT_MAX; i++) {

        if (ngx_queue_empty(&sh->queue)) {
            break;
        }

        /*
         * the zone is full even after expire_locked freed what it may
         * of the expired nodes near the tail: the LRU tail goes, live
         * or (behind a long expired tail) expired.  One node per
         * round, no walk of the zone under the mutex.  A node in a size
         * class with no free slot needs a whole free page (or a run of
         * them), and freeing a small node frees its page only once all
         * its page-mates are gone: with LRU order unrelated to page
         * placement that can take most of the zone.  Give up after
         * XNAP_CACHE_EVICT_MAX rounds and don't cache this verdict
         */
        ngx_http_xngin_cache_node_free(sh, shpool,
            ngx_queue_data(ngx_queue_last(&sh->queue),
                           ngx_http_xngin_cache_node_t, queue));

        n = ngx_slab_alloc_locked(shpool, size);
    }

    if (n == NULL) {
        ngx_shmtx_unlock(&shpool->mutex);
        return;
    }

    n->node.key = (ngx_rbtree_key_t) key_h;
    n->key_h = key_h;
    n->expire = ngx_time() + ttl;
    n->action = action;
    n->score = ctx->score;
    n->key_len = (u_short) key->len;
    n->group_len = (u_short) (group ? group->len : 0);
    n->tail_cap = tail_len;

    p = n->data;
    ngx_memcpy(p, key->data, key->len);
    p += key->len;
    if (group) {
        ngx_memcpy(p, group->data, group->len);
    }

    ngx_rbtree_insert(&sh->rbtree, &n->node);
    ngx_queue_insert_head(&sh->queue, &n->queue);
    sh->nentries++;

fill:

    n->reason_len = rlen;
    n->body_len = body_len;
    n->ctype_len = ctlen;
    n->hdrset_len = set_len;
    n->hdrunset_len = unset_len;

    p = n->data + n->key_len + n->group_len;

    /* empty strings may have data == NULL: skip, memcpy(NULL, 0) is UB */
    if (rlen) {
        p = ngx_cpymem(p, ctx->reason.data, rlen);
    }
    if (ctx->deny_page) {
        for (cl = ctx->deny_page; cl; cl = cl->next) {
            p = ngx_cpymem(p, cl->buf->pos, cl->buf->last - cl->buf->pos);
        }
    } else if (ctx->deny_body.len) {
        p = ngx_cpymem(p, ctx->deny_body.data, ctx->deny_body.len);
    }
    if (ctlen) {
        p = ngx_cpymem(p, ctx->deny_ctype.data, ctlen);
    }

    /* res-hdr-set blob */
    *p++ = (u_char) (nset >> 8);
    *p++ = (u_char) (nset & 0xff);
    if (ctx->res_hdr_set) {
        kv = ctx->res_hdr_set->elts;
        for (i = set_from; i < ctx->res_hdr_set->nelts; i++) {
            *p++ = (u_char) (kv[i].name.len >> 8);
            *p++ = (u_char) (kv[i].name.len & 0xff);
            p = ngx_cpymem(p, kv[i].name.data, kv[i].name.len);
            *p++ = (u_char) (kv[i].value.len >> 8);
            *p++ = (u_char) (kv[i].value.len & 0xff);
            p = ngx_cpymem(p, kv[i].value.data, kv[i].value.len);
        }
    }

    /* res-hdr-unset blob */
    *p++ = (u_char) (nunset >> 8);
    *p++ = (u_char) (nunset & 0xff);
    if (ctx->res_hdr_unset) {
        nm = ctx->res_hdr_unset->elts;
        for (i = unset_from; i < ctx->res_hdr_unset->nelts; i++) {
            *p++ = (u_char) (nm[i].len >> 8);
            *p++ = (u_char) (nm[i].len & 0xff);
            p = ngx_cpymem(p, nm[i].data, nm[i].len);
        }
    }

    ngx_shmtx_unlock(&shpool->mutex);
}


/* CONTROL cache-drop: delete a verdict-cache entry by its raw key —
   only when the requesting group is the one that stored it */
void
ngx_http_xngin_cache_drop(ngx_http_xngin_main_conf_t *mmcf, ngx_str_t *key,
    ngx_str_t *group)
{
    ngx_http_xngin_cache_shctx_t *sh;
    ngx_http_xngin_cache_node_t  *n;
    ngx_slab_pool_t              *shpool;
    uint64_t                      key_h;

    sh = ngx_http_xngin_cache_sh(mmcf);
    if (sh == NULL || key == NULL || key->len == 0 || key->len > 1024
        || group == NULL)
    {
        return;
    }

    key_h = ngx_crc32_long(key->data, key->len);
    shpool = (ngx_slab_pool_t *) mmcf->cache_zone->shm.addr;

    ngx_shmtx_lock(&shpool->mutex);

    n = ngx_http_xngin_cache_find(sh, sh->rbtree.root, key_h,
                                  key->data, key->len,
                                  group->data, group->len);
    if (n) {
        ngx_http_xngin_cache_node_free(sh, shpool, n);
    }

    ngx_shmtx_unlock(&shpool->mutex);
}


ngx_int_t
ngx_http_xngin_cache_zone_init(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_http_xngin_cache_shctx_t *sh;
    ngx_slab_pool_t              *shpool;

    if (data) {
        /* inherited zone across reload — verify the ctx is really a
           cache ctx before trusting it */
        sh = data;
        if (sh->tag != XNAP_CACHE_TAG) {
            return NGX_ERROR;
        }
        shm_zone->data = data;
        return NGX_OK;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    sh = ngx_slab_alloc(shpool, sizeof(ngx_http_xngin_cache_shctx_t));

    if (sh == NULL) {
        return NGX_ERROR;
    }

    sh->tag = XNAP_CACHE_TAG;

    /* a full zone is the steady state of a miss-heavy key space: each
       store's failed alloc evicts and retries — don't log a CRIT for
       every one of them (nginx's own zones do the same) */
    shpool->log_nomem = 0;

    ngx_rbtree_init(&sh->rbtree, &sh->sentinel,
                    ngx_http_xngin_cache_rbtree_insert);

    ngx_queue_init(&sh->queue);
    sh->nhit = 0;
    sh->nmiss = 0;
    sh->nentries = 0;

    shm_zone->data = sh;

    return NGX_OK;
}
