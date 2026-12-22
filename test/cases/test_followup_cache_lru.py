"""L-22 residual: expired cache entries behind a live LRU tail.

The expire fast path stops at the live tail (cache.c:182); the full
sweep runs only every 64th store (cache.c:192). When the zone is full,
a store force-evicts the tail (cache.c:536-541) - the live entry -
while expired entries keep their space, and the new entry is not
stored either. Fixed: expired entries are reclaimed first; the live
entry and the new one are both cache hits.
"""

import os
import random
import re
import time

# Node pages must be whole-page slab allocs or the zone-full trigger
# below is page-size dependent: > pagesize/2 forces ngx_slab's page
# path on every supported platform (16384 on Apple Silicon, 4096 on
# Linux).  The zone then fits exactly NODES node pages + the slab
# metadata page + one small-alloc page — storing the next node MUST
# evict.  The module enforces an 80k zone minimum, which on 4k-page
# hosts means the zone holds more nodes than on 16k-page hosts.
PAGE = os.sysconf("SC_PAGESIZE")
BODY = PAGE // 2 + 1024
NODE = BODY + 512                      # struct + key/group + tail slack
NODE_PAGES = -(-NODE // PAGE)
MIN_ZONE = 80 * 1024                   # xngin_cache_zone minimum
NODES = max(9, (MIN_ZONE // PAGE - 2) // NODE_PAGES)
ZONE = PAGE * (NODES * NODE_PAGES + 2)


def _deny(key, status, ttl):
    return {"match": {"header": {"x-key": key}},
            "verdict": {"action": "deny", "status": status,
                        "body": key[0].lower() * BODY, "cache_ttl": ttl}}


def _rules():
    rules = [_deny("L", 451, 60)]
    rules += [_deny(f"E{i}", 452, 1) for i in range(NODES - 1)]
    rules += [_deny("N", 453, 60)]
    return {"default": {"action": "allow"}, "rules": rules}


def _cache_stack(stack, rules):
    return stack(agents_rules=[rules], timeout="1s",
                 main_extra=f"xngin_cache_zone vc:{ZONE // 1024}k;",
                 loc_extra="xngin_cache_key $http_x_key;").start()


def _hit(s, key, status):
    """one request for key: True on a cache hit (status counters, so no
    race with the access log)"""
    before = s.status()["cache"]["hits"]
    assert s.request("/a", headers={"x-key": key})[0] == status
    return s.status()["cache"]["hits"] == before + 1


def test_expired_entries_reclaimed_before_live_tail(stack):
    s = _cache_stack(stack, _rules())

    def get(k):
        return s.request("/a", headers={"x-key": k})[0]

    assert get("L") == 451
    for i in range(NODES - 1):
        assert get(f"E{i}") == 452
    time.sleep(2.2)                      # E0..E7 expire, L stays live
    assert get("N") == 453               # store into a full zone
    assert get("L") == 451
    assert get("N") == 453
    log = s.wait_log(lambda t: len(re.findall(r"^451 ", t, re.M)) >= 2
                     and len(re.findall(r"^453 ", t, re.M)) >= 2)
    lines = log.splitlines()
    last = {st: l for l in lines
            for st in re.findall(r"^(\d{3}) ", l)}
    assert "cache=hit" in last["451"], "live entry L was evicted"
    assert "cache=hit" in last["453"], "new entry N was not stored"


def test_full_zone_evicts_lru_tail_without_crit(stack):
    """live entries only: a store into a full zone evicts the LRU tail,
    the oldest key, and keeps every newer one.  A full zone is the
    steady state of a miss-heavy key space, not an error: no
    "ngx_slab_alloc() failed" CRIT per store"""
    keys = [f"K{i}" for i in range(NODES)]
    rules = {"default": {"action": "allow"},
             "rules": [_deny(k, 452, 60) for k in keys] + [_deny("N", 453, 60)]}
    s = _cache_stack(stack, rules)
    for k in keys:                       # fills the zone exactly
        assert not _hit(s, k, 452)
    assert s.status()["cache"]["entries"] == NODES
    assert not _hit(s, "N", 453)         # evicts K0
    assert s.status()["cache"]["entries"] == NODES
    assert _hit(s, "N", 453), "new entry N was not stored"
    for k in keys[1:]:
        assert _hit(s, k, 452), f"live entry {k} was evicted"
    assert not _hit(s, "K0", 452), "the LRU tail K0 was not the victim"
    time.sleep(0.3)
    assert "no memory" not in s.error_log()


E0_TTL = 2


def test_expired_entry_near_tail_reclaimed_before_live_one(stack):
    """an expired entry parked just above a live LRU tail (inside the
    window a store probes) is freed on the next store, before the zone
    is full, and its space then takes a new entry: no live entry is
    evicted"""
    fills = [f"F{i}" for i in range(NODES - 3)]
    rules = {"default": {"action": "allow"},
             "rules": [_deny("L", 451, 60), _deny("E0", 452, E0_TTL)]
             + [_deny(k, 454, 60) for k in fills]
             + [_deny("N", 453, 60), _deny("M", 455, 60)]}
    s = _cache_stack(stack, rules)
    assert not _hit(s, "L", 451)         # LRU tail, live
    for k in fills:
        assert not _hit(s, k, 454)
    # E0 is stored last and the fills are then hit, which moves them
    # above it: E0 ends up next above the tail.  Only a store reclaims
    # an expired entry, so E0 stays resident however long this takes
    assert not _hit(s, "E0", 452)        # expires
    stored = time.monotonic()
    for k in fills:
        assert _hit(s, k, 454)
    assert s.status()["cache"]["entries"] == NODES - 1   # one node free
    time.sleep(max(0.0, stored + E0_TTL + 1.2 - time.monotonic()))
    assert not _hit(s, "N", 453)         # fits without eviction
    assert s.status()["cache"]["entries"] == NODES - 1, \
        "the store did not reclaim the expired entry above the tail"
    assert not _hit(s, "M", 455)         # takes E0's space
    assert s.status()["cache"]["entries"] == NODES
    for k, st in [("L", 451)] + [(k, 454) for k in fills] \
            + [("N", 453), ("M", 455)]:
        assert _hit(s, k, st), f"live entry {k} was evicted"
    time.sleep(0.3)
    assert "no memory" not in s.error_log()


def test_store_gives_up_after_64_evictions(stack):
    """a node over half a page takes whole pages.  In a zone full of
    small entries whose LRU order is unrelated to their page placement,
    a page frees only once every entry on it is gone, which can take
    most of the zone.  The store gives up after 64 evictions and the
    verdict is not cached, instead of flushing the zone for it"""
    rules = {"default": {"action": "allow", "cache_ttl": 60},
             "rules": [_deny("BIG", 451, 60)]}
    s = stack(agents_rules=[rules], timeout="1s",
              main_extra=f"xngin_cache_zone vc:{MIN_ZONE // 1024}k;",
              loc_extra="xngin_cache_key $http_x_key;").start()
    keys = [f"k{i:03d}" for i in range(400)]
    for k in keys:
        assert s.request("/a", headers={"x-key": k})[0] == 200
    full = s.status()["cache"]["entries"]
    assert 100 < full < len(keys), full          # the zone is full
    resident = keys[-full:]                      # FIFO so far
    random.Random(7).shuffle(resident)
    for k in resident:                           # LRU order != pages
        assert _hit(s, k, 200), f"{k} was not resident"
    assert not _hit(s, "BIG", 451)
    left = s.status()["cache"]["entries"]
    assert left >= full - 64, f"one store evicted {full - left} entries"
    assert not _hit(s, "BIG", 451), "BIG was cached"


REAP_MAX = 64   # XNAP_CACHE_REAP_MAX
SCAN = 32       # XNAP_CACHE_SCAN
FILL_TTL = 10   # the fill has to finish within it, on slow lanes too


def test_store_frees_bounded_run_of_expired(stack):
    """a store frees at most REAP_MAX + SCAN expired entries, however
    many there are; the next stores free the rest, and an expired entry
    still in the zone is a miss"""
    n = 200      # more than two stores free
    rules = {"default": {"action": "allow", "cache_ttl": 600},
             "rules": [{"match": {"header": {"x-key": f"E{i:03d}"}},
                        "verdict": {"action": "allow",
                                    "cache_ttl": FILL_TTL}}
                       for i in range(n)]}
    s = stack(agents_rules=[rules], timeout="1s",
              main_extra="xngin_cache_zone vc:1m;",
              loc_extra="xngin_cache_key $http_x_key;").start()

    def entries():
        return s.status()["cache"]["entries"]

    for i in range(n):
        assert s.request("/a", headers={"x-key": f"E{i:03d}"})[0] == 200
    assert entries() == n, "entries expired during the fill"
    time.sleep(FILL_TTL + 1.2)
    left = n
    assert not _hit(s, "N0", 200)
    left += 1 - (REAP_MAX + SCAN)
    assert entries() == left
    # the newest expired entry is still there: a miss, freed by the
    # lookup, then stored again by a store that frees its share
    assert not _hit(s, f"E{n - 1:03d}", 200)
    left += -1 + 1 - (REAP_MAX + SCAN)
    assert entries() == left
    assert not _hit(s, "N1", 200)
    assert entries() == 3                # N0, N1 and the renewed entry
    for k in ("N0", "N1"):
        assert _hit(s, k, 200)
