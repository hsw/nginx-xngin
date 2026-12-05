"""config-time bounds on values that size per-worker state: server
weight=, the agent conns all groups open per worker against
worker_connections (512 in the harness), the per-conn stream count
(`max_streams`, which sizes each conn's stream table), and the verdict
and tap timeouts; also the `xngin_res_range` keywords.
Each bad value fails `nginx -t`; the boundary value passes.
Also the parsing of `xngin_response_cached` (on|off at every level)."""

import subprocess

import pytest

import stacklib
from resp_path_util import rules


def _conf_test(s):
    return subprocess.run([stacklib.NGINX_BIN, "-t", "-c", s.conf,
                           "-p", s.root], capture_output=True, text=True,
                          timeout=10)


def _ok(s):
    out = _conf_test(s)
    assert out.returncode == 0, out.stderr
    return out


def _fails(s, msg):
    out = _conf_test(s)
    assert out.returncode != 0, out.stderr
    assert msg in out.stderr, out.stderr
    return out


def _group(weight, keepalive):
    # an extra group the worker dials at start, like any other
    return (f"xngin_agent_group big {{ server 127.0.0.1:1 weight={weight};"
            f" keepalive {keepalive}; }}")


@pytest.mark.parametrize("weight", ["0", "257", "1000000", "x"])
def test_weight_out_of_range_rejected(stack, weight):
    _fails(stack(agents_rules=[rules()], main_extra=_group(weight, 1)),
           "invalid weight")


def test_weight_at_cap_accepted(stack):
    # 1 (waf) + 1 x 256 = 257 conns per worker, under 512
    _ok(stack(agents_rules=[rules()], main_extra=_group(256, 1)))


def test_agent_conns_over_worker_connections_rejected(stack):
    # 1 (waf) + 2 x 256 = 513 conns per worker, 512 slots
    out = _fails(stack(agents_rules=[rules()], main_extra=_group(256, 2)),
                 "worker_connections is 512")
    assert "open 513 connections per worker" in out.stderr, out.stderr


def test_agent_conns_count_every_server(stack):
    # 1 (waf) + 3 servers x 2 x 85 = 511 conns: fits; one more weight
    # unit on one server makes 513
    srv = "server 127.0.0.1:{} weight={};"
    fit = " ".join(srv.format(p, 85) for p in (1, 2, 3))
    _ok(stack(agents_rules=[rules()],
              main_extra=f"xngin_agent_group big {{ {fit} keepalive 2; }}"))
    over = " ".join(srv.format(p, w) for p, w in ((1, 86), (2, 85), (3, 85)))
    _fails(stack(agents_rules=[rules()],
                 main_extra=f"xngin_agent_group big {{ {over} "
                            f"keepalive 2; }}"),
           "open 513 connections per worker")


@pytest.mark.parametrize("value", ["0", "0ms", "601s", "1h"])
def test_xngin_timeout_out_of_range_rejected(stack, value):
    _fails(stack(agents_rules=[rules()], timeout=value),
           "must be between 1ms and 10m")


@pytest.mark.parametrize("value", ["1ms", "10m"])
def test_xngin_timeout_bounds_accepted(stack, value):
    _ok(stack(agents_rules=[rules()], timeout=value))


@pytest.mark.parametrize("value", ["0", "601s"])
def test_step_timeout_out_of_range_rejected(stack, value):
    _fails(stack(agents_rules=[rules()],
                 loc_group=f"xngin_group waf timeout={value};"),
           "invalid step timeout")


def test_step_timeout_at_cap_accepted(stack):
    _ok(stack(agents_rules=[rules()],
              loc_group="xngin_group waf timeout=10m;"))


def test_agent_conns_unchecked_when_events_follows_http(stack):
    # worker_connections is parsed after http{}: the load passes with a
    # warning instead of a silent skip
    s = stack(agents_rules=[rules()], main_extra=_group(256, 2))
    conf = open(s.conf).read()
    ev = "events { worker_connections 512; }"
    assert ev in conf
    with open(s.conf, "w") as f:
        f.write(conf.replace(ev, "") + "\n" + ev + "\n")
    if stacklib.IS_ANGIE:
        # Angie ends the http block after the whole file is parsed:
        # worker_connections is known, and 513 >= 512 is rejected
        _fails(s, "worker_connections is 512")
        return
    out = _ok(s)
    assert '"events" follows "http"' in out.stderr, out.stderr


@pytest.mark.parametrize("value", ["0", "65537", "1000000", "x"])
def test_group_max_streams_out_of_range_rejected(stack, value):
    _fails(stack(agents_rules=[rules()],
                 group_extra=f"max_streams {value};"),
           "invalid max_streams")


@pytest.mark.parametrize("value", ["0", "65537", "1000000", "x"])
def test_server_max_streams_out_of_range_rejected(stack, value):
    _fails(stack(agents_rules=[rules()],
                 server_suffix=[f" max_streams={value}"]),
           "invalid max_streams")


@pytest.mark.parametrize("value", ["1", "513", "65536"])
def test_max_streams_bounds_accepted(stack, value):
    # past the old 512 cap: the stream table follows max_streams
    _ok(stack(agents_rules=[rules()], group_extra=f"max_streams {value};"))
    _ok(stack(agents_rules=[rules()],
              server_suffix=[f" max_streams={value}"]))


def _tap_timeout(value):
    return f"location /tap/ {{ xngin_response async; " \
           f"xngin_response_group waf; " \
           f"xngin_tap_timeout {value}; proxy_pass http://127.0.0.1:1; }}"


@pytest.mark.parametrize("value", ["0", "0ms", "601s", "1h"])
def test_tap_timeout_out_of_range_rejected(stack, value):
    _fails(stack(agents_rules=[rules()], loc_blocks=_tap_timeout(value)),
           "must be between 1ms and 10m")


def test_tap_timeout_junk_rejected(stack):
    _fails(stack(agents_rules=[rules()], loc_blocks=_tap_timeout("x")),
           "invalid value")


@pytest.mark.parametrize("value", ["1ms", "10s", "10m"])
def test_tap_timeout_bounds_accepted(stack, value):
    _ok(stack(agents_rules=[rules()], loc_blocks=_tap_timeout(value)))
    # server level, as xngin_response
    _ok(stack(agents_rules=[rules()],
              srv_extra=f"xngin_tap_timeout {value};"))


def _cached_loc(value):
    return (f"location /tap/ {{ xngin_response async; "
            f"xngin_response_group waf; xngin_response_cached {value}; "
            f"proxy_pass http://127.0.0.1:1; }}")


@pytest.mark.parametrize("level", ["http", "server", "location"])
@pytest.mark.parametrize("value", ["on", "off"])
def test_response_cached_accepted(stack, level, value):
    d = f"xngin_response_cached {value};"
    if level == "http":
        kw = {"main_extra": d}
    elif level == "server":
        kw = {"srv_extra": d}
    else:
        kw = {"loc_blocks": _cached_loc(value)}
    _ok(stack(agents_rules=[rules()], **kw))


def test_response_cached_invalid_rejected(stack):
    _fails(stack(agents_rules=[rules()], loc_blocks=_cached_loc("yes")),
           "invalid value")


def _res_range(*values):
    dirs = " ".join(f"xngin_res_range {v};" for v in values)
    return f"location /held/ {{ xngin_response on; " \
           f"xngin_response_group waf; {dirs} " \
           f"proxy_pass http://127.0.0.1:1; }}"


@pytest.mark.parametrize("value", ["strip", "pass", "fail"])
def test_res_range_values_accepted(stack, value):
    _ok(stack(agents_rules=[rules()], loc_blocks=_res_range(value)))
    # server level, as xngin_res_oversize
    _ok(stack(agents_rules=[rules()],
              srv_extra=f"xngin_res_range {value};"))


@pytest.mark.parametrize("value", ["off", "on", "Strip", "x"])
def test_res_range_junk_rejected(stack, value):
    _fails(stack(agents_rules=[rules()], loc_blocks=_res_range(value)),
           "expected strip|pass|fail")


@pytest.mark.parametrize("first,second", [("strip", "pass"),
                                          ("pass", "strip")])
def test_res_range_duplicate_rejected(stack, first, second):
    # strip is the zero value: a truthiness check would miss it
    _fails(stack(agents_rules=[rules()],
                 loc_blocks=_res_range(first, second)),
           "is duplicate")
