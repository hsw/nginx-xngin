"""The configuration of response inspection: the parameters of an
xngin_response_group line, which lines are in effect on a level
(inheritance, xngin_response on the same level or around it,
xngin_enable and xngin_group), and the checks `nginx -t` makes between
the lines.

Most cases load a configuration and read nginx's messages. The group
`nope` does not exist: a line in effect that names it fails the load. So
does a line without `mode=` under `xngin_response off` (or without any
xngin_response) where the location has xngin_enable and xngin_group; any
other line that is not in effect loads. What the lines do to a response
is in test_resp_group_lines.py."""

import threading

import pytest

from resp_path_util import (EARLY_HINTS, http_resp,  # noqa: F401
                            raw_backend, raw_exchange, rules, wait_until)
from resp_tap_util import group_stat, res_streams, wait_stats
from stacklib import HAVE_EARLY_HINTS

UNKNOWN = 'unknown agent group "nope"'
NO_EFFECT = "has no effect in this location"
NEVER = "never matches"
INSPECT = "xngin_enable on; xngin_group waf;"
RET = "return 200;"

UP = b"UPSTREAM\n"
PLAIN = http_resp(200, {"Content-Type": "text/plain"}, UP)


def _g(args):
    return f"xngin_response_group {args};"


def _load(stack, locs="", **kw):
    """(loaded, stderr, [warn] lines) of `nginx -t`; the groups a, b and
    c exist next to waf"""
    kw.setdefault("extra_groups", {"a": [0], "b": [0], "c": [0]})
    s = stack(agents_rules=[rules()], loc_blocks=locs, **kw)
    rc, err = s.nginx_t()
    assert "signal" not in err and "Sanitizer" not in err, err
    return rc == 0, err, [ln for ln in err.splitlines() if "[warn]" in ln]


def _loads(stack, locs="", warns=(), **kw):
    """the configuration loads with exactly the warnings *warns* (a
    substring of each, in order)"""
    ok, err, got = _load(stack, locs, **kw)
    assert ok, err
    assert len(got) == len(warns), err
    for ln, want in zip(got, warns):
        assert want in ln, err


def _fails(stack, msg, locs="", **kw):
    ok, err, _ = _load(stack, locs, **kw)
    assert not ok, err
    emerg = [ln for ln in err.splitlines() if "[emerg]" in ln]
    assert len(emerg) == 1 and msg in emerg[0], err


def _loc(*inner):
    """one location with request inspection"""
    return f"location /l/ {{ {INSPECT} {' '.join(inner)} {RET} }}\n"


# ---- parameters ----

@pytest.mark.parametrize("params", [
    "",
    "mode=blocking", "mode=async",
    "timeout=1ms", "timeout=600s",
    "fail=open", "fail=close",
    "mode=blocking fail=open", "mode=async timeout=5s",
    "if=$arg_x", "if=1", '"if=$arg_x$arg_y"', "break",
    "break if=$arg_x fail=close timeout=20ms mode=blocking",
])
@pytest.mark.parametrize("mode", ["on", "async"])
def test_parameters_accepted(stack, mode, params):
    """every parameter alone and all of them in any order. `fail=` on a
    line without `mode=` is accepted under `xngin_response async` too:
    the line may be inherited where the mode is another"""
    _loads(stack, _loc(f"xngin_response {mode};", _g(f"a {params}")))


BAD = {
    "unknown": ("a bogus=1", 'invalid parameter "bogus=1"'),
    "second_name": ("a b", 'invalid parameter "b"'),
    "break_value": ("a break=1", 'invalid parameter "break=1"'),
    "mode_value": ("a mode=on", "expected mode=blocking|async"),
    "mode_empty": ("a mode=", "expected mode=blocking|async"),
    "fail_value": ("a fail=pass", "expected fail=open|close"),
    "timeout_0": ("a timeout=0", 'has an invalid "timeout="'),
    "timeout_empty": ("a timeout=", 'has an invalid "timeout="'),
    "timeout_junk": ("a timeout=x", 'has an invalid "timeout="'),
    "timeout_over": ("a timeout=601s", 'has an invalid "timeout="'),
    "if_empty": ("a if=", 'has an empty "if="'),
    "if_unknown_var": ("a if=$nosuchvar", 'unknown "nosuchvar" variable'),
    "dup_mode": ("a mode=async mode=async",
                 'duplicate parameter "mode=async"'),
    "dup_timeout": ("a timeout=1s timeout=2s",
                    'duplicate parameter "timeout=2s"'),
    "dup_fail": ("a fail=open fail=open", 'duplicate parameter "fail=open"'),
    "dup_if": ("a if=$arg_x if=$arg_y", 'duplicate parameter "if=$arg_y"'),
    "dup_break": ("a break break", 'duplicate parameter "break"'),
    "async_fail": ("a mode=async fail=open",
                   'takes no "fail=" with "mode=async"'),
    "fail_async": ("a fail=close mode=async",
                   'takes no "fail=" with "mode=async"'),
    "no_name": ("", "invalid number of arguments"),
    "empty_name_params": ('"" mode=async',
                          "takes no parameters with an empty name"),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_bad_parameter_rejected(stack, case):
    """a line with a parameter that is unknown, repeated, empty or out
    of range fails the load, also where the line would not be in effect
    (no xngin_response, no xngin_enable)"""
    args, msg = BAD[case]
    _fails(stack, msg, f"location /l/ {{ {_g(args)} {RET} }}\n")


@pytest.mark.parametrize("lines", [
    ('""', '""'), ('""', "a"), ("a", '""'), ("a mode=async", '""')])
def test_empty_name_is_alone_on_its_level(stack, lines):
    """`xngin_response_group "";` next to any other line of the level"""
    _fails(stack, '"xngin_response_group" directive is duplicate',
           _loc("xngin_response on;", *map(_g, lines)))


def test_response_still_one_per_level(stack):
    """xngin_response itself stays a single directive with its three
    values"""
    _fails(stack, '"xngin_response" directive is duplicate',
           _loc("xngin_response on; xngin_response on;"))


def test_response_types_is_unknown(stack):
    """xngin_response_types is gone: a config that still has it does not
    load, so its type list is never silently ignored"""
    _fails(stack, 'unknown directive "xngin_response_types"',
           _loc("xngin_response on; xngin_response_types text/html;"))


def test_response_bad_value(stack):
    _fails(stack, 'invalid value "maybe"', _loc("xngin_response maybe;"))


# ---- xngin_response off next to mode= ----

@pytest.mark.parametrize("order", ["off_first", "off_last"])
@pytest.mark.parametrize("level", ["http", "server", "location"])
@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_off_next_to_mode_rejected(stack, level, order, mode):
    """`xngin_response off` and a line with `mode=` on one level, in both
    orders. The http level counts too, though no location uses it here"""
    both = ["xngin_response off;", _g("b") + " " + _g(f"a mode={mode}")]
    conf = " ".join(both if order == "off_first" else reversed(both))
    kw = {"http": {"main_extra": conf}, "server": {"srv_extra": conf},
          "location": {"locs": f"location /l/ {{ {conf} {RET} }}\n"}}[level]
    _fails(stack, '"xngin_response off" and "mode=" of '
                  '"xngin_response_group a" on the same level', **kw)


@pytest.mark.parametrize("level", ["http", "server", "location"])
def test_off_next_to_line_without_mode_loads(stack, level):
    """without `mode=` such a line waits for an `xngin_response` further
    in"""
    conf = "xngin_response off; " + _g("a fail=open")
    kw = {"http": {"main_extra": conf}, "server": {"srv_extra": conf},
          "location": {"locs": _loc(conf)}}[level]
    _loads(stack, **kw)


# {name: (request inspection of the location, unknown group refused)}
INSPECTED = {
    "enable_and_group": (INSPECT, True),
    "no_group": ("xngin_enable on;", False),
    "no_enable": ("xngin_group waf;", False),
    "enable_off": ("xngin_enable off; xngin_group waf;", False),
    "nothing": ("", False),
}


@pytest.mark.parametrize("case", sorted(INSPECTED))
@pytest.mark.parametrize("line", ["written", "inherited"])
@pytest.mark.parametrize("off", ["off", "unset"])
def test_unknown_group_of_a_line_under_off(stack, off, line, case):
    """a line without `mode=` that `xngin_response off` (or no
    xngin_response) leaves without effect: its group has to exist where
    the location has both xngin_enable and xngin_group"""
    inspect, refused = INSPECTED[case]
    resp = OFF if off == "off" else ""
    if line == "written":
        locs = f"location /l/ {{ {inspect} {resp} {_g('nope')} {RET} }}\n"
    else:
        locs = (f"location /o/ {{ {_g('nope')} {RET} "
                f"location /o/in/ {{ {inspect} {resp} {RET} }} }}\n")
    if refused:
        _fails(stack, UNKNOWN, locs)
    else:
        _loads(stack, locs)


@pytest.mark.parametrize("mode", ["blocking", "async"])
def test_unknown_group_of_a_cancelled_line_with_mode(stack, mode):
    """a line with `mode=` under a nested `xngin_response off` is not
    looked up, with request inspection there or without. It is written
    in http{}, where no line is in effect, and every server says `off`,
    the harness's own one too"""
    s = stack(agents_rules=[rules()], main_extra=_g(f"nope mode={mode}"),
              srv_extra=OFF,
              loc_blocks=_loc() + f"location /m/ {{ {RET} }}\n")
    with open(s.conf) as f:
        conf = f.read()
    assert conf.count("listen unix:") == 1
    with open(s.conf, "w") as f:
        f.write(conf.replace("listen unix:", OFF + " listen unix:"))
    rc, err = s.nginx_t()
    assert rc == 0 and "[warn]" not in err, err


@pytest.mark.parametrize("lines", [
    ("a if=$arg_x", "b"),                      # would overlap
    ("a break", "b"),                          # b would never match
])
@pytest.mark.parametrize("inner", ["xngin_response off;", ""])
def test_lines_without_effect_are_not_checked(stack, lines, inner):
    """lines without `mode=` under `off`, written or inherited, are not
    compared with each other, though their groups are looked up"""
    lines = " ".join(map(_g, lines))
    _loads(stack, _loc("xngin_response off;", lines)
           + f"location /o/ {{ {lines} {RET} "
             f"location /o/in/ {{ {INSPECT} {inner} {RET} }} }}\n")


# ---- inheritance ----

BLK, ASY = "mode=blocking", "mode=async"
ON, OFF, ASYNC = (f"xngin_response {m};" for m in ("on", "off", "async"))
RESET = _g('""')


def _two_levels(stack, outer, out, inner, inspect):
    """(loaded, stderr) with *out* on the *outer* level and *inner* in a
    location with *inspect*. The outer location has no request
    inspection, so its blocking lines are not in effect there and an
    unknown group is no error yet"""
    kw = {}
    if outer == "http":
        # no xngin_group on the server or in the default location
        kw = dict(main_extra=out, loc_group="", loc_extra=OFF)
        locs = f"location /l/ {{ {inspect} {inner} {RET} }}\n"
    else:
        locs = (f"location /o/ {{ {out} {RET} "
                f"location /o/in/ {{ {inspect} {inner} {RET} }} }}\n")
    ok, err, _ = _load(stack, locs, **kw)
    assert ok or UNKNOWN in err, err
    return ok, err


# {name: (outer, inner, the inner location has the line of `nope`)}; the
# inner location has request inspection
LEVELS = {
    # nothing written: the outer lines
    "inherit_mode": (_g(f"nope {BLK}"), "", True),
    "second_line": (_g(f"a {BLK} break") + _g(f"nope {BLK}"), "", True),
    # only xngin_response off: nothing, lines with mode= included
    "off_over_mode": (_g(f"nope {BLK}"), OFF, False),
    "on_no_lines": ("", ON, False),
    # only lines: they replace the outer ones, and those with mode= are
    # in effect under an outer off
    "blocking_under_off": (OFF, _g(f"nope {BLK}"), True),
    "async_under_off": (OFF, _g(f"nope {ASY}"), True),
    "replace_mode": (_g(f"nope {BLK}"), _g(f"a {BLK}"), False),
    "replace_line": (ON + _g("nope"), _g("a"), False),
    "replace_all": (_g(f"a {BLK} break") + _g(f"nope {BLK}"),
                    _g(f"a {BLK}"), False),
    # the empty name: no line, the first xngin_group again
    "reset_mode": (_g(f"nope {BLK}"), RESET, False),
    "reset_on": (ON + _g("nope"), RESET, False),
    "reset_with_on": (_g("nope"), ON + RESET, False),
    "reset_with_off": (_g(f"nope {BLK}"), OFF + RESET, False),
}


@pytest.mark.parametrize("outer", ["location", "http"])
@pytest.mark.parametrize("case", sorted(LEVELS))
def test_lines_in_effect(stack, case, outer):
    """which lines a location has, from what it writes itself and what
    the level around it has: the group `nope` is an error only where its
    line is in effect"""
    out, inner, used = LEVELS[case]
    ok, err = _two_levels(stack, outer, out, inner, INSPECT)
    assert ok != used, err


# the same for lines without `mode=`, which take the merged
# xngin_response. Without request inspection the group of such a line is
# looked up only where the line is in effect: under `async`
FOLLOW = {
    "inherit_dormant": (_g("nope"), "", False),
    "inherit_dormant_off": (OFF + _g("nope"), "", False),
    "async_over_dormant": (_g("nope"), ASYNC, True),
    "async_over_off": (OFF + _g("nope"), ASYNC, True),
    "async_over_on": (ON + _g("nope"), ASYNC, True),
    "line_under_off": (OFF, _g("nope"), False),
    "line_under_nothing": ("", _g("nope"), False),
    "line_under_async": (ASYNC + _g("a"), _g("nope"), True),
}


@pytest.mark.parametrize("outer", ["location", "http"])
@pytest.mark.parametrize("case", sorted(FOLLOW))
def test_lines_without_mode_in_effect(stack, case, outer):
    """a line without `mode=` follows the nearest xngin_response"""
    out, inner, used = FOLLOW[case]
    ok, err = _two_levels(stack, outer, out, inner, "")
    assert ok != used, err


# with request inspection the group is looked up whatever xngin_response
# says: these show the lookup, not that the line is in effect. What such
# lines do under `on` is in test_resp_group_lines.py (NESTED)
LOOKED_UP = {
    "inherit_on": (ON + _g("nope"), ""),
    "inherit_dormant": (_g("nope"), ""),
    "inherit_dormant_off": (OFF + _g("nope"), ""),
    "off_over_on": (ON + _g("nope"), OFF),
    "on_over_dormant": (_g("nope"), ON),
    "async_over_dormant": (_g("nope"), ASYNC),
    "async_over_on": (ON + _g("nope"), ASYNC),
    "on_over_off": (OFF + _g("nope"), ON),
    "line_under_off": (OFF, _g("nope")),
    "line_under_nothing": ("", _g("nope")),
    "line_under_on": (ON, _g("nope")),
    "line_under_async": (ASYNC + _g("a"), _g("nope")),
}


@pytest.mark.parametrize("outer", ["location", "http"])
@pytest.mark.parametrize("case", sorted(LOOKED_UP))
def test_group_of_a_line_without_mode_is_looked_up(stack, case, outer):
    """in a location with xngin_enable and xngin_group the group of a
    line without `mode=` has to exist, in effect or not"""
    ok, err = _two_levels(stack, outer, *LOOKED_UP[case], INSPECT)
    assert not ok, err


# {name: (what /o/in/ writes, what /o/in/deep/ writes, `nope` used)}
DEEPER = {
    "off_stays": (OFF, "", False),
    "off_then_on": (OFF, ON, True),
    "off_then_async": (OFF, ASYNC, True),
    "off_then_off": (OFF, OFF, False),
    "off_then_known": (OFF, _g(f"a {BLK}"), False),
    "off_then_lines": (OFF, _g(f"nope {ASY}"), True),
    "off_then_line": (OFF, _g("nope"), True),
    "reset_stays": (RESET, "", False),
    "reset_then_on": (RESET, ON, False),
}


@pytest.mark.parametrize("case", sorted(DEEPER))
def test_lines_in_effect_two_levels_in(stack, case):
    """`xngin_response off` over lines with `mode=` holds further in
    until a level writes its own lines or `xngin_response on|async`,
    which turns the same lines on again; after the empty name there is
    nothing left to turn on"""
    mid, deep, used = DEEPER[case]
    ok, err, warns = _load(stack, (
        f"location /o/ {{ {_g('nope ' + BLK)} {RET} "
        f"location /o/in/ {{ {INSPECT} {mid} {RET} "
        f"location /o/in/deep/ {{ {deep} {RET} }} }} }}\n"))
    assert ok != used and (UNKNOWN in err) == used, err
    # `on` after `off` does something: no warning about it
    assert not any('own "mode="' in w for w in warns), err


def test_http_level_lines_reach_responses(stack, raw_backend):
    """xngin_response and xngin_response_group in http{}: a server's
    location uses them, one with its own `xngin_response off` does not"""
    be = raw_backend({"/": PLAIN})
    pp = f"proxy_pass http://{be.addr};"
    s = stack(agents_rules=[rules(), rules()], extra_groups={"b": [1]},
              main_extra="xngin_response async; " + _g("b"),
              loc_blocks=f"location /i/ {{ {pp} }}\n"
                         f"location /off/ {{ {OFF} {pp} }}\n").start()
    for path in ("/i/a", "/off/a", "/i/b"):
        st, _, body = s.request(path)
        assert (st, body) == (200, UP), path
    # the harness's own server is tapped too: its probes are left out
    wait_stats(s.agents[1], lambda x: any(
        r["uri"] == "/i/b" and r["last"] for r in x["res_streams"]))
    assert [(r["uri"], r["async"]) for r in res_streams(s.agents[1])
            if "__xngin" not in r["uri"]] == [("/i/a", True), ("/i/b", True)]
    assert s.agents[0].fresh_stats()["notifies"] == 0


@pytest.mark.parametrize("mode", ["on", "async"])
def test_if_and_limit_except_inherit_the_lines(stack, raw_backend, mode):
    """a request that ends up in an `if` block or a limit_except block
    of the location has its response sent to the location's group"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules(), rules()], extra_groups={"b": [1]},
              loc_blocks=(
                  f"location /i/ {{ {INSPECT} xngin_response {mode}; "
                  f"{_g('b')} proxy_pass http://{be.addr}; "
                  "if ($arg_x) { set $y 1; } "
                  "limit_except GET { allow all; } }\n"))
    rc, err = s.nginx_t()
    assert rc == 0 and "[warn]" not in err, err
    s.start()
    for path, method in (("/i/a", "GET"), ("/i/if?x=1", "GET"),
                         ("/i/del", "DELETE")):
        st, _, body = s.request(path, method=method)
        assert (st, body) == (200, UP), path
    wait_stats(s.agents[1], lambda x: x["res_last"] >= 3)
    assert [r["uri"].split("?")[0] for r in res_streams(s.agents[1])] == [
        "/i/a", "/i/if", "/i/del"]
    assert not res_streams(s.agents[0])


# ---- between the lines ----

def _overlap(first, second):
    return (f'"xngin_response_group {first}" without "break" is followed by '
            f'a line of group "{second}": add "break" to the line of '
            f'"{first}"')


OVERLAP = _overlap("a", "b")


@pytest.mark.parametrize("lines", [
    ("a", "b"),
    ("a if=$arg_x", "b"),
    ("a if=$arg_x", "b if=$arg_y"),
    ("a mode=async", "b mode=blocking"),
    ("a mode=blocking", "b mode=async"),
    ("c break if=$arg_z", "a if=$arg_x", "b"),
    # not only the next line
    ("a if=$arg_x", "a if=$arg_y break", "b"),
])
def test_two_groups_without_break_rejected(stack, lines):
    """a line without `break` before a line of another group, one of
    them blocking: both could match one response"""
    _fails(stack, OVERLAP, _loc(ON, *map(_g, lines)))


@pytest.mark.parametrize("lines,first,second", [
    # the two that overlap, not the async ones around them
    (("a mode=async", "b mode=async", "c"), "a", "c"),
    (("a mode=async break if=$arg_x", "b mode=async", "c"), "b", "c"),
    (("a mode=async if=$arg_x", "b break", "c mode=async"), "a", "b"),
    (("a if=$arg_x break", "b if=$arg_y", "c mode=async"), "b", "c"),
    # a group with lines of both modes
    (("a mode=async if=$arg_x", "a", "b mode=async"), "a", "b"),
    (("a mode=async", "b mode=async", "a"), "b", "a"),
    # the blocking line can never match, and is in effect all the same
    (("a mode=async", "a", "b mode=async"), "a", "b"),
])
def test_overlap_names_the_two_lines(stack, lines, first, second):
    """async lines of several groups with a blocking one among them: the
    message names the groups of two lines that may match together and of
    which one is blocking"""
    _fails(stack, _overlap(first, second), _loc(ON, *map(_g, lines)))


@pytest.mark.parametrize("lines", [
    ("a break if=$arg_x", "b"),
    ("a if=$arg_x break", "b if=$arg_y break", "c"),
    ("a mode=async if=$arg_x break", "b mode=blocking"),
    # one group on several lines needs none
    ("a if=$arg_x timeout=1s", "a if=$arg_y", "a"),
    ("a if=$arg_x mode=async", "a mode=blocking"),
    # nor do async lines of several groups
    ("a mode=async", "b mode=async"),
    ("a mode=async", "b mode=async if=$arg_x", "c mode=async"),
    ("a mode=async if=$arg_x", "b mode=async", "a mode=async"),
    # a blocking line that ends the check, or that only follows `break`
    ("a break if=$arg_x", "b mode=async", "c mode=async"),
    ("a mode=async break if=$arg_x", "b mode=async break if=$arg_x", "c"),
])
def test_lines_that_do_not_overlap_load(stack, lines):
    _loads(stack, _loc(ON, *map(_g, lines)))


@pytest.mark.parametrize("level", ["http", "server"])
def test_inherited_async_lines_of_two_groups_load(stack, level):
    """the same lines further out: async under `xngin_response async`,
    an overlap in the location that turns them into blocking ones"""
    kw = {"http": "main_extra", "server": "srv_extra"}[level]
    lines = {kw: _g("a if=$arg_x") + _g("b")}
    _loads(stack, _loc(ASYNC), **lines)
    _fails(stack, OVERLAP, _loc(ASYNC) + f"location /h/ {{ {INSPECT} {ON} "
           f"{RET} }}\n", **lines)


@pytest.mark.parametrize("level", ["http", "server"])
def test_overlap_of_inherited_lines(stack, level):
    """lines without `break` written further out fail the load where
    they are in effect"""
    kw = {"http": "main_extra", "server": "srv_extra"}[level]
    _fails(stack, OVERLAP, _loc(ON),
           **{kw: _g("a if=$arg_x") + _g("b")})


@pytest.mark.parametrize("first", [f"a {BLK}", f"a {BLK} break"])
def test_line_not_in_effect_is_not_in_the_way(stack, first):
    """a blocking line in a location without request inspection takes no
    part in the checks: neither an overlap nor a `break` that would hide
    the next line. The one warning is about the line itself"""
    _loads(stack, f"location /l/ {{ {_g(first)} {_g('b ' + ASY)} {RET} }}\n",
           warns=['"mode=blocking" of "xngin_response_group a" '
                  + NO_EFFECT])


@pytest.mark.parametrize("lines,dead", [
    (("a break", "b"), "b"),
    (("a", "a if=$arg_x"), "a"),
    (("a if=$arg_x break", "b break", "c"), "c"),
])
def test_line_that_never_matches_warns_once(stack, lines, dead):
    """a line after an unconditional one with `break` or of the same
    group: one warning where the lines are written, none in the nested
    location, `if` and limit_except blocks that inherit them. It says
    that a blocking one still counts for what is decided before there is
    a response (Range, 103)"""
    _loads(stack, (
        f"location /l/ {{ {INSPECT} {ON} {' '.join(map(_g, lines))} {RET} "
        "if ($arg_q) { return 204; } limit_except GET { deny all; } "
        f"location /l/in/ {{ {RET} }} }}\n"),
        warns=[f'"xngin_response_group {dead}" {NEVER}: a line before it '
               "takes every response; it still counts as a line that may "
               "hold one"])


def test_line_that_never_matches_on_the_server(stack):
    """the same for lines of the server level, which has no name; an
    async line counts for nothing else"""
    _loads(stack, f"location /l/ {{ {RET} }}\n",
           srv_extra=_g(f"a {ASY} break") + _g(f"b {ASY}"),
           warns=[f'"xngin_response_group b" {NEVER}: a line before it '
                  "takes every response in "])


DEAD = ('"xngin_response_group {}" ' + NEVER + ": a line before it takes "
        "every response{}")


@pytest.mark.parametrize("lines,dead", [
    # an async line takes nothing from other groups
    (("a", "b"), []),
    (("a", "b if=$arg_x", "c break"), []),
    # but everything from the later lines of its own
    (("a", "b", "a if=$arg_x"), ["a"]),
    # one with `break` has an effect still: it ends the check
    (("a", "b", "a break", "c"), ["c"]),
    (("a", "b", "a if=$arg_x break", "c"), []),
    (("a", "b break", "c"), ["c"]),
    (("a", "b", "b", "a"), ["b", "a"]),
    # `a` has the response by either line, and nothing goes on to `b`
    (("a if=$arg_x", "a break", "b"), ["b"]),
    (("a if=$arg_x", "a break", "b", "a if=$arg_y"), ["b", "a"]),
    (("a if=$arg_x break", "a break", "b"), ["b"]),
    (("c if=$arg_x", "a break", "b"), ["b"]),
])
def test_async_lines_that_never_match_warn(stack, lines, dead):
    """async lines of several groups: a warning for each line that
    matches under no condition, and for no other"""
    _loads(stack, f"location /l/ {{ {ASYNC} {' '.join(map(_g, lines))} "
                  f"{RET} }}\n",
           warns=[DEAD.format(g, " in ") for g in dead])


NO_HOLD = ('"xngin_response_group {}" never holds a response: a line before '
           "it takes every one{}")
STILL = "; it still counts as a line that may hold one in "


@pytest.mark.parametrize("lines,warns", [
    # the check never gets to the line
    ((f"a {ASY} break", f"b {ASY}"), [DEAD.format("b", " in ")]),
    ((f"a {ASY} if=$arg_x", f"a {ASY} break", f"b {ASY}"),
     [DEAD.format("b", " in ")]),
    ((f"a {ASY} break", f"a {BLK} break"), [DEAD.format("a", STILL)]),
    # ... nor past a blocking line, with or without `break`
    ((f"a {BLK}", f"a {ASY} if=$arg_y break"), [DEAD.format("a", " in ")]),
    ((f"a {BLK}", f"a {BLK} break"), [DEAD.format("a", STILL)]),
    # the group has the response, and the line has no `break`
    ((f"a {ASY}", f"a {ASY} if=$arg_x"), [DEAD.format("a", " in ")]),
    ((f"a {ASY}", f"a {ASY}"), [DEAD.format("a", " in ")]),
    ((f"a {ASY}", f"a {BLK}"), [DEAD.format("a", STILL)]),
    # with `break` it keeps the response from the groups below
    ((f"a {ASY}", f"a {ASY} if=$arg_y break", f"b {ASY}"), []),
    ((f"a {ASY}", f"a {ASY} break", f"b {ASY}"), [DEAD.format("b", " in ")]),
    # but a blocking one holds nothing
    ((f"a {ASY}", f"a {BLK} break"), [NO_HOLD.format("a", STILL)]),
    ((f"a {ASY}", f"a {BLK} break", f"b {ASY}"),
     [NO_HOLD.format("a", STILL), DEAD.format("b", " in ")]),
    ((f"a {ASY}", f"a {BLK} if=$arg_y break", f"b {ASY}"),
     [NO_HOLD.format("a", STILL)]),
    # it holds where the first line does not match
    ((f"a {ASY} if=$arg_x", f"a {BLK} break"), []),
])
def test_line_without_effect_warns(stack, lines, warns):
    """what a line is told that a line above leaves nothing to: that it
    never matches, that it never holds, or nothing where its `break`
    decides about other groups"""
    _loads(stack, _loc(*map(_g, lines)), warns=warns)


# ---- directives without effect ----

IDLE_ON = '"xngin_response on" ' + NO_EFFECT
IDLE_LINE = '"mode=blocking" of "xngin_response_group a" ' + NO_EFFECT
NEEDS_ENABLE = 'it needs "xngin_enable on"'
NEEDS_GROUP = 'it needs "xngin_group"'
IDLE = {
    "on_no_enable": (f"xngin_group waf; {ON}", IDLE_ON, NEEDS_ENABLE),
    "on_line_no_enable": (ON + _g("a"), IDLE_ON, NEEDS_ENABLE),
    "on_line_no_group": (f"xngin_enable on; {ON}" + _g("a"), IDLE_ON,
                         NEEDS_GROUP),
    "on_nothing": (f"xngin_enable on; {ON}", '"xngin_response" ' + NO_EFFECT,
                   'no "xngin_group" or "xngin_response_group"'),
    "blocking_no_enable": ("xngin_group waf;" + _g(f"a {BLK}"), IDLE_LINE,
                           NEEDS_ENABLE),
    "blocking_no_group": ("xngin_enable on;" + _g(f"a {BLK}"), IDLE_LINE,
                          NEEDS_GROUP),
    # one warning for a location, not one for a line
    "blocking_twice": (_g(f"a {BLK} break") + _g(f"b {BLK}"), IDLE_LINE,
                       NEEDS_ENABLE),
}


@pytest.mark.parametrize("case", sorted(IDLE))
def test_hold_without_effect_warns_once(stack, case):
    """a hold that request inspection is missing for: one warning in the
    location that writes it, none in what inherits it"""
    conf, what, needs = IDLE[case]
    ok, err, warns = _load(stack, (
        f"location /l/ {{ {conf} {RET} if ($arg_q) {{ return 204; }} "
        "limit_except GET { deny all; } "
        f"location /l/in/ {{ {RET} }} }}\n"))
    assert ok and len(warns) == 1, err
    assert what in warns[0] and needs in warns[0], err


@pytest.mark.parametrize("inspect,needs", [
    ("", NEEDS_ENABLE), ("xngin_group waf;", NEEDS_ENABLE),
    ("xngin_enable on;", NEEDS_GROUP),
], ids=["nothing", "no_enable", "no_group"])
def test_line_alone_without_effect_warns_once(stack, inspect, needs):
    """a location that writes only a line, without `mode=`, under an
    inherited `xngin_response on`: the warning names what the hold
    lacks. It does not repeat in what inherits the line, nor in
    locations that write neither"""
    ok, err, warns = _load(stack, (
        f"location /l/ {{ {inspect} {_g('a')} {RET} "
        "if ($arg_q) { return 204; } limit_except GET { deny all; } "
        f"location /l/in/ {{ {RET} }} }}\n"
        f"location /m/ {{ {RET} }}\n"), srv_extra=ON)
    assert ok and len(warns) == 1, err
    assert IDLE_ON in warns[0] and needs in warns[0], err


@pytest.mark.parametrize("conf", [
    _g("a"),                                  # dormant
    _g(f"a {ASY}"),
    ON + _g(f"a {ASY}"),
    "xngin_enable on;" + _g(f"a {ASY}"),
    ASYNC + _g("a"),
])
def test_no_warning_without_a_hold(stack, conf):
    """a tap needs neither xngin_enable nor xngin_group"""
    _loads(stack, f"location /l/ {{ {conf} {RET} }}\n")


@pytest.mark.parametrize("resp", [ON, ASYNC])
def test_response_over_lines_with_own_mode_warns_once(stack, resp):
    """`xngin_response on|async` where every inherited line has `mode=`
    changes nothing"""
    _loads(stack, (
        f"location /l/ {{ {INSPECT} {_g(f'a {BLK} break if=$arg_x')} "
        f"{_g(f'b {ASY}')} {RET} "
        f"location /l/in/ {{ {resp} {RET} if ($arg_q) {{ return 204; }} "
        f"location /l/in/deep/ {{ {RET} }} }} }}\n"),
        warns=['"xngin_response" ' + NO_EFFECT + ": every inherited"])


@pytest.mark.parametrize("lines,resp", [
    # one line takes its mode from it
    ((f"a {BLK} break if=$arg_x", "b"), ON),
    ((f"a {BLK} break if=$arg_x", "b"), ASYNC),
    # off is never without effect
    ((f"a {BLK}",), OFF),
])
def test_response_over_lines_with_effect_no_warning(stack, lines, resp):
    _loads(stack, (
        f"location /l/ {{ {INSPECT} {' '.join(map(_g, lines))} {RET} "
        f"location /l/in/ {{ {resp} {RET} }} }}\n"))


# ---- xngin_response off over lines with mode= ----

HOLD = f"{INSPECT} {ON} {_g('waf ' + BLK)}"


def _hold_and_off(be, extra=""):
    pp = f"{extra} proxy_pass http://{be.addr};"
    return (f"location /i/ {{ {pp} location /i/off/ {{ {OFF} {pp} "
            f"location /i/off/deep/ {{ {pp} }} }} }}\n")


def test_off_over_blocking_line_keeps_range(stack, raw_backend):
    """where the inherited blocking line is in effect the client's Range
    is stripped; under a nested `xngin_response off`, and further in, it
    reaches the upstream and no response goes to the agent"""
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules()], srv_extra=HOLD,
              loc_blocks=_hold_and_off(be)).start()
    paths = ("/i/a", "/i/off/a", "/i/off/deep/a")
    for path in paths:
        assert s.request(path, headers={"Range": "bytes=0-3"})[0] in (200,
                                                                      206)
    assert [(p, h.get("range")) for _, p, h in be.hits] == [
        ("/i/a", None), ("/i/off/a", "bytes=0-3"),
        ("/i/off/deep/a", "bytes=0-3")]
    wait_stats(s.agents[0], lambda x: x["res_last"] >= 1)
    assert [r["uri"] for r in res_streams(s.agents[0])] == ["/i/a"]


@pytest.mark.skipif(not HAVE_EARLY_HINTS,
                    reason="no early hints in this server")
def test_off_over_blocking_line_passes_early_hints(stack, raw_backend):
    """the same for an upstream's 103: suppressed under the hold, passed
    under the nested `off`"""
    be = raw_backend({"/": EARLY_HINTS + PLAIN})
    s = stack(agents_rules=[rules()], srv_extra=HOLD,
              loc_blocks=_hold_and_off(be, "early_hints 1;")).start()
    for path, passed in (("/i/a", False), ("/i/off/a", True),
                         ("/i/off/deep/a", True)):
        buf, _, _ = raw_exchange(
            s.listen_port, f"GET {path} HTTP/1.1\r\nHost: a\r\n"
            "Connection: close\r\n\r\n".encode(), timeout=10)
        assert buf.startswith(b"HTTP/1.1 103 ") == passed, (path, buf)
        assert b"HTTP/1.1 200 " in buf and buf.endswith(UP), (path, buf)


# ---- a blocking line that is not in effect leaves the group to taps ----

@pytest.mark.parametrize("other,held", [
    (f"{INSPECT} {_g('tap ' + BLK)}", True),
    (_g("tap " + BLK), False),
    (f"{INSPECT} {OFF} {_g('tap')}", False),
    (f"{_g('tap ' + BLK)} {RET} location /h/in/ {{ {INSPECT} {OFF} }}",
     False),
], ids=["in_effect", "no_inspection", "under_off", "cancelled"])
def test_group_shared_with_a_blocking_line(stack, raw_backend, other, held):
    """taps take at most half the streams of a group that a blocking
    line in effect names too, and all of them when that line is not in
    effect: no request inspection to go with, or `xngin_response off`"""
    go = threading.Event()

    def h(c, _req):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                  b"Content-Length: 8\r\n\r\nabcd")
        go.wait(30)
        c.sendall(b"efgh")
    be = raw_backend({"/": h})
    s = stack(agents_rules=[rules()], extra_groups={
                  "tap": {"servers": [0], "extra": "max_streams 4;"}},
              loc_blocks=(
                  f"location /t/ {{ {_g('tap ' + ASY)} {ASYNC} "
                  f"proxy_pass http://{be.addr}; }}\n"
                  f"location /h/ {{ {other} }}\n"
                  "location = /status { xngin_status; }\n")).start()
    got = []
    ts = [threading.Thread(target=lambda i=i: got.append(
        s.request(f"/t/{i}", timeout=60))) for i in range(4)]

    def seen():
        g = group_stat(s, "tap")
        return g["tap_sent"] + g["tap_dropped"]
    try:
        for i, t in enumerate(ts):
            t.start()
            assert wait_until(lambda: seen() == i + 1, 15), i
        g = group_stat(s, "tap")
        assert (g["tap_sent"], g["tap_dropped"]) == (
            (2, 2) if held else (4, 0)), g
    finally:
        go.set()
        for t in ts:
            if t.ident:
                t.join(60)
    assert [(st, body) for st, _, body in got] == [(200, b"abcdefgh")] * 4


# ---- the resolver of a location whose line is not in effect ----

def test_line_not_in_effect_still_gives_the_resolver(dns_stub, stack,
                                                     raw_backend):
    """a group with a `resolve` server is used in a location without a
    resolver; the only resolver is that of an inspected location whose
    line for the group waits for an `xngin_response`. The group takes it
    from there: its agent comes up once DNS answers"""
    dns = dns_stub(lambda: "127.0.0.1")
    be = raw_backend({"/": PLAIN})
    s = stack(agents_rules=[rules()], tcp_agents=True,
              server_hosts=["agent.test"], server_suffix=[" resolve"],
              group_extra="resolve_interval 5s;",
              extra_groups={"req": ["127.0.0.1:1"]},
              loc_group="xngin_group req;", loc_blocks=(
                  f"location /use/ {{ {ASYNC} {_g('waf')} "
                  f"proxy_pass http://{be.addr}; }}\n"
                  f"location /l/ {{ resolver 127.0.0.1:{dns.port} valid=1s; "
                  f"xngin_enable on; xngin_group req; {_g('waf')} {RET} }}\n"
              )).start()
    assert "no resolver is configured" not in s.error_log()

    def tapped():
        st, _, body = s.request("/use/a")
        assert (st, body) == (200, UP)
        return s.agents[0].stats().get("res_notifies")
    assert wait_until(tapped, 20), "the agent never came up"
    assert dns.queries >= 1
