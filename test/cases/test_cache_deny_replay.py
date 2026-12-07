"""A cached deny replays what the live deny it was stored from sent:
the same status, body, Content-Type and $xngin_reason, however long
they are."""

import stacklib

KB_LOG_FORMAT = "log_format kb '$uri $status cache=$xngin_cache';"
KB_LOG = "access_log logs/kb.log kb;"


def _stack(stack, verdict):
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"}, "verdict": verdict}]}
    return stack(agents_rules=[rules],
                 main_extra="xngin_cache_zone vc:1m;\n" + KB_LOG_FORMAT,
                 loc_extra="xngin_cache_key $uri; "
                           "add_header x-reason $xngin_reason always; "
                           + KB_LOG).start()


def _caches(s, n):
    """the cache= field of the first `n` /evil lines of kb.log"""
    log = s.wait_log(lambda t: len(stacklib.uri_lines(t, "/evil")) >= n,
                     name="kb.log")
    return [ln.split("cache=")[1] for ln in stacklib.uri_lines(log, "/evil")]


def test_cached_deny_replays_full_content_type_and_reason(stack):
    """a Content-Type over 256 bytes and a reason over 1024: the hit
    sends both whole, as the miss did"""
    ct = "text/plain; x=" + "c" * 300
    reason = "r" * 1100
    s = _stack(stack, {"action": "deny", "status": 403, "body": "nope",
                       "content_type": ct, "reason": reason,
                       "cache_ttl": 60})
    miss = s.request("/evil")
    assert (miss[0], miss[1].get("Content-Type"), miss[1].get("x-reason"),
            miss[2]) == (403, ct, reason, b"nope"), miss[:2]
    n0 = s.agents[0].fresh_stats()["notifies"]
    hit = s.request("/evil")
    assert s.agents[0].fresh_stats()["notifies"] == n0
    assert _caches(s, 2) == ["miss", "hit"]
    assert (hit[0], hit[2]) == (403, b"nope")
    assert hit[1].get("Content-Type") == ct
    assert hit[1].get("x-reason") == reason

