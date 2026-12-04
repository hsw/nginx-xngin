"""L-22 residual: expired cache entries behind a live LRU tail.

The expire fast path stops at the live tail (cache.c:182); the full
sweep runs only every 64th store (cache.c:192). When the zone is full,
a store force-evicts the tail (cache.c:536-541) - the live entry -
while expired entries keep their space, and the new entry is not
stored either. Fixed: expired entries are reclaimed first; the live
entry and the new one are both cache hits.
"""

import os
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


def _rules():
    rules = [{"match": {"header": {"x-key": "L"}},
              "verdict": {"action": "deny", "status": 451,
                          "body": "l" * BODY, "cache_ttl": 60}}]
    for i in range(NODES - 1):
        rules.append({"match": {"header": {"x-key": f"E{i}"}},
                      "verdict": {"action": "deny", "status": 452,
                                  "body": "e" * BODY, "cache_ttl": 1}})
    rules.append({"match": {"header": {"x-key": "N"}},
                  "verdict": {"action": "deny", "status": 453,
                              "body": "n" * BODY, "cache_ttl": 60}})
    return {"default": {"action": "allow"}, "rules": rules}


def test_expired_entries_reclaimed_before_live_tail(stack):
    s = stack(agents_rules=[_rules()], timeout="1s",
              main_extra=f"xngin_cache_zone vc:{ZONE // 1024}k;",
              loc_extra="xngin_cache_key $http_x_key;").start()

    def get(k):
        return s.request("/a", headers={"x-key": k})[0]

    assert get("L") == 451
    for i in range(NODES - 1):
        assert get(f"E{i}") == 452
    time.sleep(2.2)                      # E0..E7 expire, L stays live
    assert get("N") == 453               # store into a full zone
    assert get("L") == 451
    assert get("N") == 453
    time.sleep(0.3)
    lines = s.access_log().splitlines()
    last = {st: l for l in lines
            for st in re.findall(r"^(\d{3}) ", l)}
    assert "cache=hit" in last["451"], "live entry L was evicted"
    assert "cache=hit" in last["453"], "new entry N was not stored"


def test_full_zone_stores_log_no_crit(stack):
    """a miss-heavy key space keeps the zone full: every store evicts
    the LRU tail and retries.  That is the steady state, not an error —
    no "ngx_slab_alloc() failed" CRIT per store, and new keys still go
    in (the newest is a hit)"""
    s = stack(agents_rules=[_rules()], timeout="1s",
              main_extra=f"xngin_cache_zone vc:{ZONE // 1024}k;",
              loc_extra="xngin_cache_key $http_x_key;").start()
    for _ in range(3):
        for i in range(NODES - 1):
            assert s.request("/a", headers={"x-key": f"E{i}"})[0] == 452
        assert s.request("/a", headers={"x-key": "L"})[0] == 451
        assert s.request("/a", headers={"x-key": "N"})[0] == 453
    assert s.request("/a", headers={"x-key": "N"})[0] == 453
    time.sleep(0.3)
    assert "no memory" not in s.error_log()
    assert "cache=hit" in s.access_log().splitlines()[-1]
