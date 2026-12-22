"""A cached deny replays what the live deny it was stored from sent:
the same status, body, Content-Type and $xngin_reason, however long
they are."""

import pytest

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



# an entry's data is the body plus 4 bytes (the counts of its two empty
# header op lists): the lookup copies up to 4096 bytes on the stack, more
# in a second locked round
@pytest.mark.parametrize("size", [508, 509, 4092, 4093, 12000])
def test_cached_deny_replays_body_of_any_size(stack, size):
    body = (b"0123456789abcdef" * (size // 16 + 1))[:size]
    s = _stack(stack, {"action": "deny", "status": 403,
                       "body": body.decode(), "cache_ttl": 60})
    for _ in range(3):
        st, _, got = s.request("/evil")
        assert (st, got) == (403, body), (st, len(got))
    assert _caches(s, 3) == ["miss", "hit", "hit"]


@pytest.mark.skipif(not stacklib.HAVE_FAULT,
                    reason="needs a build with -DXNGIN_FAULT (the fault hook)")
@pytest.mark.parametrize("size", [1024, 8000])
@pytest.mark.parametrize("action", ["deny", "allow"])
def test_cached_entry_copy_nomem(stack, action, size):
    """no memory for the copy of a cached entry, under and over the
    lookup's stack buffer: a deny fails closed with 500, an allow goes
    to the agent again.  The next lookup is a hit"""
    big = "v" * size
    if action == "deny":
        verdict = {"action": "deny", "status": 403, "body": big,
                   "cache_ttl": 60}
    else:
        verdict = {"action": "allow", "res_hdr_set": {"x-big": big},
                   "cache_ttl": 60}
    s = stack(agents_rules=[{"default": verdict, "rules": []}],
              main_extra="xngin_cache_zone vc:1m;",
              loc_extra="xngin_cache_key $uri;",
              nginx_env={"XNGIN_FAULT": "cache_tail:1"}).start()
    ok = 403 if action == "deny" else 200

    def get():
        st, hdrs, body = s.request("/k")
        if st == ok:
            assert (body.decode() if action == "deny"
                    else hdrs.get("x-big")) == big
        return st, s.agents[0].fresh_stats()["notifies"]

    assert get() == (ok, 1)
    assert get() == ((500, 1) if action == "deny" else (200, 2))
    assert get()[0] == ok
    assert s.agents[0].fresh_stats()["notifies"] == \
        (1 if action == "deny" else 2)
    stacklib.assert_injected(s.error_log(), [("cache_tail", 1)])
