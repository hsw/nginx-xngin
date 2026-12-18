"""Response hold with a response group whose agents differ in CAP_RESP.

When no conn can take the response, the hold asks the group why: a
group whose every agent completed a handshake without CAP_RESP cannot
inspect responses, and they pass through (and may be cached); an agent
that negotiated CAP_RESP but cannot serve now (saturated, its conns
gone) or has not completed a handshake yet is a down agent, and the
response runs xngin_fail. Conn order in the group must not matter."""

import os
import threading
import time

import pytest

import stacklib

_NOCAP = {"default": {"action": "allow"}, "res_default": {"action": "allow"},
          "no_resp_cap": True, "rules": [], "res_rules": []}
_DENY_RES = {"default": {"action": "allow"},
             "res_default": {"action": "deny", "status": 403},
             "rules": [], "res_rules": []}
# denies every response it inspects, /u/slow after 5 s: that response
# holds the agent's single stream
_SLOW_DENY_RES = dict(_DENY_RES, res_rules=[
    {"match": {"uri_contains": "/slow"}, "behavior": {"delay_ms": 5000},
     "verdict": {"action": "deny", "status": 403}}])


def _upstream(tmp_path):
    up = stacklib.free_port()
    www = tmp_path / "www"
    www.mkdir()
    (www / "small").write_bytes(b"small\n")
    (www / "slow").write_bytes(b"slow\n")
    return up, (f"server {{ listen 127.0.0.1:{up}; "
                f"location / {{ root {www}; }} }}\n")


def _cache(tmp_path):
    """(main_extra, location directives, cache dir) of a proxy cache"""
    d = tmp_path / "cache"
    d.mkdir()
    # a held response is stored once the upstream ends, before its
    # verdict (a hit is held again): requests with ?nc=1 stay out
    return (f"proxy_cache_path {d} levels=1 keys_zone=rn:1m;\n",
            "proxy_cache rn; proxy_cache_valid 200 1m; "
            "proxy_no_cache $arg_nc; ", d)


def _cached_files(d):
    return [os.path.join(p, f) for p, _, fs in os.walk(d) for f in fs]


def _kill_and_wait_down(s, *idx):
    """kill agents, then wait until no conn of theirs is ready"""
    addrs = {s.agents[i].addr for i in idx}
    for i in idx:
        s.agents[i].kill()

    def conns():
        return [c for g in s.status()["groups"] for a in g["agents"]
                if a["addr"] in addrs for c in a["conns"]]

    cs = stacklib.poll(conns, lambda cs: not any(c["ready"] for c in cs),
                       3.0)
    assert cs and not any(c["ready"] for c in cs), cs


def _loc(up, fail="close", extra="", timeout="2s"):
    """requests go to agent 0 alone (group req), responses to group
    resp"""
    return (f"location /u/ {{ xngin_enable on; xngin_group req; "
            f"xngin_timeout {timeout}; xngin_fail {fail}; "
            f"xngin_response on; "
            f"xngin_res_body_max 64k; xngin_response_group resp; "
            f"{extra}proxy_pass http://127.0.0.1:{up}/; }}\n")


@pytest.mark.parametrize("variant", ["plain", "ranged", "cached"])
def test_mixed_resp_group_resp_agent_dead_fails_closed(stack, tmp_path,
                                                       variant):
    """Response group mixing an agent without RESP and one with RESP:
    once the RESP agent is gone no conn can inspect responses, so fail
    close must answer 503, not pass the body uninspected (nor store
    it). The same for the upstream's 206 to a client Range under
    `xngin_res_range fail` (503, `down`), which the RESP agent's
    presence fails as `range`"""
    up, upstream = _upstream(tmp_path)
    ranged = variant == "ranged"
    main, cache, cdir = _cache(tmp_path) if variant == "cached" \
        else ("", "", None)
    s = stack(agents_rules=[_NOCAP, _DENY_RES], server_blocks=upstream,
              extra_groups={"req": [0], "resp": [0, 1]}, main_extra=main,
              loc_blocks=_loc(up, extra="xngin_res_range fail; "
                              + cache)).start()
    assert s.request("/u/small?nc=1")[0] == 403     # RESP agent inspects
    hdrs = {"Range": "bytes=0-2"} if ranged else {}
    if ranged:
        assert s.request("/u/small?nc=1", headers=hdrs)[0] == 503
    _kill_and_wait_down(s, 1)
    st, _, body = s.request("/u/small", headers=hdrs)
    leak = b"sma" if ranged else b"small"
    assert leak not in body, f"uninspected body passed ({st})"
    assert st == 503, st
    if cdir is not None:
        time.sleep(0.3)
        assert not _cached_files(cdir), "uninspected response stored"


@pytest.mark.parametrize("fail", ["close", "open"])
@pytest.mark.parametrize("order", ["nocap_first", "resp_first"])
def test_mixed_resp_group_saturated_runs_fail_policy(stack, tmp_path,
                                                     order, fail):
    """The RESP agent's only stream is busy (max_streams 1): a second
    response cannot be inspected and runs xngin_fail — close 503, open
    the body uninspected — whichever agent the group lists first. The
    uninspected response is never stored"""
    up, upstream = _upstream(tmp_path)
    main, cache, cdir = _cache(tmp_path)
    servers = [0, 1] if order == "nocap_first" else [1, 0]
    s = stack(agents_rules=[_NOCAP, _SLOW_DENY_RES], server_blocks=upstream,
              extra_groups={"req": [0],
                            "resp": {"servers": servers,
                                     "extra": "max_streams 1;"}},
              main_extra=main,
              loc_blocks=_loc(up, fail=fail, extra=cache,
                              timeout="8s")).start()
    r1 = {}

    def slow():
        try:
            r1["rc"] = s.request("/u/slow?nc=1", timeout=12)
        except Exception as e:          # reported by the assert below
            r1["rc"] = (repr(e),)

    t = threading.Thread(target=slow)
    t.start()
    try:
        # the RESP agent holds /u/slow's stream for 5 s
        t0 = time.monotonic()
        while not s.agents[1].stats().get("res_notifies") \
                and time.monotonic() - t0 < 3.0:
            time.sleep(0.05)
        assert s.agents[1].stats().get("res_notifies") == 1
        st, _, body = s.request("/u/small")
        assert time.monotonic() - t0 < 4.0, "window missed"
    finally:
        t.join(timeout=14)
    assert r1.get("rc", ("unfinished",))[0] == 403  # inspected, denied
    # /u/small never reached the RESP agent
    assert s.agents[1].fresh_stats().get("res_notifies") == 1
    if fail == "close":
        assert st == 503, st
        assert b"small" not in body, "uninspected body passed"
    else:
        assert (st, body) == (200, b"small\n")
    time.sleep(0.3)
    assert not _cached_files(cdir), "uninspected response stored"


def test_mixed_resp_group_agent_never_ready_fails_closed(stack, tmp_path):
    """An agent that never completed a handshake may well negotiate
    RESP: next to a RESP-less agent it is a down agent, so fail close
    answers 503"""
    up, upstream = _upstream(tmp_path)
    # nothing listens (on Linux free_port holds the port until the
    # test ends)
    dead = f"127.0.0.1:{stacklib.free_port()}"
    s = stack(agents_rules=[_NOCAP], server_blocks=upstream,
              extra_groups={"req": [0], "resp": [0, dead]},
              loc_blocks=_loc(up)).start()
    st, _, body = s.request("/u/small")
    assert b"small" not in body, f"uninspected body passed ({st})"
    assert st == 503, st


def test_resp_less_group_agent_down_passes_and_caches(stack, tmp_path):
    """Every agent completed a handshake without RESP: the group cannot
    inspect responses, also once one of them is gone. Responses pass
    through and stay cacheable"""
    up, upstream = _upstream(tmp_path)
    main, cache, cdir = _cache(tmp_path)
    s = stack(agents_rules=[_NOCAP, _NOCAP], server_blocks=upstream,
              extra_groups={"req": [0], "resp": [0, 1]}, main_extra=main,
              loc_blocks=_loc(up, extra=cache)).start()
    _kill_and_wait_down(s, 1)
    st, _, body = s.request("/u/small")
    assert (st, body) == (200, b"small\n")
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not _cached_files(cdir):
        time.sleep(0.05)
    assert _cached_files(cdir), "pass-through response not stored"
    assert s.agents[0].fresh_stats().get("res_notifies", 0) == 0


def test_resp_less_group_all_down_fails_closed(stack, tmp_path):
    """Every conn of the response group is down: an agent that comes
    back may negotiate RESP, so fail close answers 503 even though all
    of them last negotiated without it"""
    up, upstream = _upstream(tmp_path)
    s = stack(agents_rules=[_NOCAP, _NOCAP, _NOCAP], server_blocks=upstream,
              extra_groups={"req": [2], "resp": [0, 1]},
              loc_blocks=_loc(up)).start()
    st, _, body = s.request("/u/small")
    assert (st, body) == (200, b"small\n")
    _kill_and_wait_down(s, 0, 1)
    st, _, body = s.request("/u/small")
    assert b"small" not in body, f"uninspected body passed ({st})"
    assert st == 503, st
