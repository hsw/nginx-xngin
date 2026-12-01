"""L-22 residual: expired cache entries behind a live LRU tail.

The expire fast path stops at the live tail (cache.c:182); the full
sweep runs only every 64th store (cache.c:192). When the zone is full,
a store force-evicts the tail (cache.c:536-541) - the live entry -
while expired entries keep their space, and the new entry is not
stored either. Fixed: expired entries are reclaimed first; the live
entry and the new one are both cache hits.
"""

import re
import time

BODY = 8000


def _rules():
    rules = [{"match": {"header": {"x-key": "L"}},
              "verdict": {"action": "deny", "status": 451, "body": "live",
                          "cache_ttl": 60}}]
    for i in range(8):
        rules.append({"match": {"header": {"x-key": f"E{i}"}},
                      "verdict": {"action": "deny", "status": 452,
                                  "body": "e" * BODY, "cache_ttl": 1}})
    rules.append({"match": {"header": {"x-key": "N"}},
                  "verdict": {"action": "deny", "status": 453,
                              "body": "n" * BODY, "cache_ttl": 60}})
    return {"default": {"action": "allow"}, "rules": rules}


def test_expired_entries_reclaimed_before_live_tail(stack):
    s = stack(agents_rules=[_rules()], timeout="1s",
              main_extra="xngin_cache_zone vc:80k;",
              loc_extra="xngin_cache_key $http_x_key;").start()

    def get(k):
        return s.request("/a", headers={"x-key": k})[0]

    assert get("L") == 451
    for i in range(8):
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
